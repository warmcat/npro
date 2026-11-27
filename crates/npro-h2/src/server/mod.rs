//! One h2 server connection and its streams: C's `lws_h2_parser()`, its
//! frame and end-of-frame handling, the protocol sends and the per-stream
//! transaction, sans-IO.
//!
//! Bytes from the peer go in through [`Server::rx`], which takes at most
//! one thing from them each call and says how much it took: a stream the
//! peer opened ([`Event::StreamOpened`], which the host adopts with
//! storage or refuses before anything more is taken), a request's head
//! ([`Event::Request`]), a piece of its body ([`Event::Body`], borrowed
//! from the input) or the body's end ([`Event::BodyEnd`]).  The
//! connection's own frames, SETTINGS, PING answers, `WINDOW_UPDATE`, GOAWAY
//! and `RST_STREAM`, are queued as C queues them and go first from
//! [`Server::tx`], then every stream's composed frames, then the payload
//! of the stream the pull names, as DATA within the peer's credit.
//!
//! A stream's life is inside the connection: it is a slot of the
//! connection's table ([`MAX_STREAMS`]), its request's headers decoded
//! into storage the host lends it, given back through
//! [`Server::take_closed`] once it is over.  Time is an input: the calls
//! that can start a timer take `now`, [`Server::next_deadline`] says when
//! the connection next needs telling the time, and
//! [`Server::deadline_passed`] tells it.  Where the port follows C against
//! the RFC, and where it departs from C, docs/port-plan.md's phase 2 says.

mod pps;
mod stream;
#[cfg(feature = "ws")]
mod ws;

use core::time::Duration;

use npro_core::close::Close;
use npro_core::log::Cx;
use npro_core::time::Instant;
use npro_h1::Storage;
use npro_h1::fields::content_length;
use npro_h1::server::TxSource;
use npro_h1::table::HeaderTable;
use npro_h1::token::Token;
use npro_h1::transaction::{Body, DEFAULT_MAX_BODY, Response, Settlement, Timeouts, Transaction};

use crate::ConnError;
use crate::frame::{
    self, ErrorCode, Fixed, Flags, FrameType, HEADER_LEN, Header, HeaderBytes, Kind, StreamId,
};
use crate::hpack::{self, Block, Decoder};
use crate::settings::{self, Applied, Entry, Id, Settings};
use pps::{Pps, Queue};
use stream::{Phase as StreamPhase, Stream};

pub use pps::MAX_PENDING;
pub use stream::{Closed, MIN_OUT, RespondError, State};
#[cfg(feature = "ws")]
pub use ws::{AcceptWsError, MAX_WS_STREAMS};

/// The most streams a connection holds at once: the stock
/// `MAX_CONCURRENT_STREAMS`, which [`Config`] may not exceed.
pub const MAX_STREAMS: usize = 24;

/// The most streams that may hold storage while still waiting on the
/// peer for more of their request: C's `max_http_header_pool_per_mux`, 8.
/// A new such stream past it is refused, `RST_STREAM` `REFUSED_STREAM`, which
/// tells the peer it is safe to retry (G-028).
pub const MAX_WAITING: usize = 8;

/// How many recently closed streams are remembered, whose late HEADERS
/// are decoded into nothing rather than refused: C's
/// `LWS_H2_RECENT_CLOSED`.
pub const RECENT_CLOSED: usize = 8;

/// The credit a new stream is given, on it and on the connection: C's
/// `LWS_H2_STREAM_RX_CREDIT`.
pub const STREAM_RX_CREDIT: u32 = 4 * 65536;

/// How much a stream's credit is replenished by, over what it took, once
/// what is left falls to that: C's `n + 65536`.
const REPLENISH: u32 = 65536;

/// The most CONTINUATION frames one block may take: C's 64.
const MAX_CONTINUATIONS: u8 = 64;

/// The connection preface the peer sends (RFC 9113 3.4).
const PREFACE: &[u8; 24] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";

/// C's answer to an h2c upgrade, which goes before anything of h2's.
const H2C_101: &[u8] =
    b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: h2c\r\n\r\n";

/// How many streams a server connection's peer may reset without having
/// been answered, per window, before the connection is ended with
/// `ENHANCE_YOUR_CALM`: C's vhost `mux_reset_limit`, 200, and
/// `mux_reset_window_secs`, 10 (G-646, CVE-2023-44487).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ResetLimit {
    /// How many.
    pub count: u32,
    /// Per this long.
    pub window: Duration,
}

impl ResetLimit {
    /// C's default.
    pub const DEFAULT: Self = Self {
        count: 200,
        window: Duration::from_secs(10),
    };
}

/// How a server takes its connections.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Config {
    settings: Settings,
    max_body: u64,
    timeouts: Timeouts,
    reset_limit: Option<ResetLimit>,
}

/// Why a [`Config`] is refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConfigError {
    /// `MAX_CONCURRENT_STREAMS` over [`MAX_STREAMS`].
    TooManyStreams,
    /// `MAX_FRAME_SIZE` under the RFC's least, 16384, or over its most.
    FrameSize,
}

impl core::fmt::Display for ConfigError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::TooManyStreams => {
                write!(f, "MAX_CONCURRENT_STREAMS is at most {MAX_STREAMS}")
            }
            Self::FrameSize => f.write_str("MAX_FRAME_SIZE is 16384 to 16777215"),
        }
    }
}

impl core::error::Error for ConfigError {}

impl Default for Config {
    fn default() -> Self {
        Self::new()
    }
}

impl Config {
    /// C's stock settings ([`Settings::STOCK`]), bodies at most
    /// [`DEFAULT_MAX_BODY`], C's timeouts and reset limit.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            settings: Settings::STOCK,
            max_body: DEFAULT_MAX_BODY,
            timeouts: Timeouts::DEFAULT,
            reset_limit: Some(ResetLimit::DEFAULT),
        }
    }

    /// Advertises `s` instead of the stock settings: a device sizes its
    /// `HEADER_TABLE_SIZE` to the storage it has, say.
    ///
    /// # Errors
    ///
    /// [`ConfigError`] for a value the server cannot keep to.
    pub fn with_settings(mut self, s: Settings) -> Result<Self, ConfigError> {
        if usize::try_from(s.get(Id::MaxConcurrentStreams)).is_ok_and(|n| n > MAX_STREAMS) {
            return Err(ConfigError::TooManyStreams);
        }
        let mfs = s.get(Id::MaxFrameSize);
        if !(16384..=frame::MAX_LENGTH).contains(&mfs) {
            return Err(ConfigError::FrameSize);
        }
        self.settings = s;
        Ok(self)
    }

    /// Waits as long as `t` says, rather than [`Timeouts::DEFAULT`].
    #[must_use]
    pub const fn with_timeouts(mut self, t: Timeouts) -> Self {
        self.timeouts = t;
        self
    }

    /// Bodies longer than `max` are refused 413: C's vhost
    /// `max_http_body_size`.
    #[must_use]
    pub const fn with_max_body(mut self, max: u64) -> Self {
        self.max_body = max;
        self
    }

    /// Ends the connection once the peer has reset more streams than
    /// `limit` says, or never with `None`: C's `mux_reset_limit`.
    #[must_use]
    pub const fn with_reset_limit(mut self, limit: Option<ResetLimit>) -> Self {
        self.reset_limit = limit;
        self
    }

    /// The settings advertised.
    #[must_use]
    pub const fn settings(&self) -> &Settings {
        &self.settings
    }

    /// The timeouts.
    #[must_use]
    pub const fn timeouts(&self) -> &Timeouts {
        &self.timeouts
    }

    /// The most a body may be.
    #[must_use]
    pub const fn max_body(&self) -> u64 {
        self.max_body
    }
}

/// What the peer's bytes were, on the stream the event names.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Event<'a> {
    /// The peer opened the stream with a HEADERS: nothing more is taken
    /// until the host adopts it with storage ([`Server::adopt`]) or
    /// refuses it ([`Server::refuse`]), which answers `RST_STREAM`
    /// `REFUSED_STREAM`.  C's `LWS_WSIEV_STREAM_OPENED`.
    StreamOpened,
    /// Its request's head is in: [`Server::request`] has it.  C's
    /// `LWS_CALLBACK_HTTP`.
    Request,
    /// The next piece of its body: C's `LWS_CALLBACK_HTTP_BODY`.
    Body(&'a [u8]),
    /// Its body is over: C's `LWS_CALLBACK_HTTP_BODY_COMPLETION`.  Not
    /// after the application completed the transaction.
    BodyEnd,
    /// It carries ws (RFC 8441): what the ws connection made of the DATA.
    #[cfg(feature = "ws")]
    Ws(npro_ws::conn::Event<'a>),
}

/// What [`Server::rx`] took.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Rx<'a> {
    /// How many bytes it took.  The rest are the caller's to hand in again.
    pub consumed: usize,
    /// What they were, if they came to something, and on which stream.
    pub event: Option<(StreamId, Event<'a>)>,
}

/// What [`Server::tx`] wrote.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Tx {
    /// How many bytes of the buffer it used.
    pub written: usize,
    /// Whether it has more of the connection's own to write now, or of
    /// some stream's.
    pub more: bool,
}

/// Why a server cannot be made.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NewError {
    /// The dynamic table's storage is not the length of the advertised
    /// `HEADER_TABLE_SIZE`, or longer than a table may be.
    TableSize,
    /// A stream's table storage is too large for a table.
    Capacity,
    /// A stream's `out` is shorter than [`MIN_OUT`].
    OutTooSmall,
    /// The h2c upgrade's `HTTP2-Settings` could not be taken.
    Http2Settings(settings::Http2SettingsError),
}

impl core::fmt::Display for NewError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::TableSize => f.write_str(
                "the dynamic table's storage must be as long as the advertised HEADER_TABLE_SIZE",
            ),
            Self::Capacity => f.write_str("a stream's table storage is too large for a table"),
            Self::OutTooSmall => write!(f, "a stream's out storage is at least {MIN_OUT} bytes"),
            Self::Http2Settings(e) => write!(f, "HTTP2-Settings: {e}"),
        }
    }
}

impl core::error::Error for NewError {}

/// A call that is not for now: no stream opened waits to be adopted, or
/// the storage given cannot carry one.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NotNow;

impl core::fmt::Display for NotNow {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("no stream waits to be adopted, or the storage cannot carry one")
    }
}

impl core::error::Error for NotNow {}

/// Where the connection is: C's carrier states for an h2 server.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Phase {
    /// The preface, this far in: `H2_AWAIT_PREFACE`.
    AwaitPreface { at: u8 },
    /// Frames come, and our ACK of the peer's SETTINGS has not gone:
    /// `H2_AWAIT_SETTINGS`.
    AwaitSettings,
    /// Our ACK has gone: `ESTABLISHED`.
    Established,
    /// Done with.
    Closed(Close),
}

/// Whose a frame's payload is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Target {
    /// Taken and dropped: an unknown type, or anything after a verdict.
    Ignore,
    /// The connection's own.
    Conn,
    /// A stream's, by slot.
    Stream(usize),
    /// A header block decoded into nothing: for a stream that is gone,
    /// refused, or trailers.
    Sink,
    /// A HEADERS for a new stream, waiting for the host to adopt or
    /// refuse it.
    AwaitAdopt,
}

/// A fixed payload gathered a byte at a time, up to eight: SETTINGS
/// entries, a `RST_STREAM`'s code, a `WINDOW_UPDATE`'s increment, a PRIORITY,
/// a PING's payload.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Gather {
    buf: [u8; 8],
    len: u8,
}

impl Gather {
    const fn new() -> Self {
        Self {
            buf: [0; 8],
            len: 0,
        }
    }

    /// Takes `c`: how many are gathered now.
    fn push(&mut self, c: u8) -> usize {
        if let Some(b) = self.buf.get_mut(usize::from(self.len)) {
            *b = c;
            self.len = self.len.saturating_add(1);
        }
        usize::from(self.len)
    }

    fn taken(&self) -> &[u8] {
        self.buf.get(..usize::from(self.len)).unwrap_or_default()
    }

    const fn reset(&mut self) {
        self.len = 0;
    }
}

/// A frame's payload being taken, C's `h2n` through a frame.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct InFrame {
    hdr: Header,
    /// Payload bytes taken.
    count: u32,
    /// Of them, the pad length byte and the priority preamble.
    preamble: u32,
    padding: u8,
    pad_taken: bool,
    /// The HEADERS PRIORITY preamble, gathered.
    priority: Fixed<5>,
    priority_done: bool,
    target: Target,
    fixed: Gather,
}

impl InFrame {
    const fn new(hdr: Header) -> Self {
        Self {
            hdr,
            count: 0,
            preamble: 0,
            padding: 0,
            pad_taken: false,
            priority: Fixed::new(),
            priority_done: false,
            target: Target::Conn,
            fixed: Gather::new(),
        }
    }
}

/// Where the frame parser is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum FrameState {
    Header(HeaderBytes),
    Payload(InFrame),
}

/// A header block expected to continue: C's `cont_exp`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Continuing {
    sid: StreamId,
    /// Into a stream's table, or nothing.
    target: Target,
}

/// A new stream's HEADERS, waiting for the host: [`Event::StreamOpened`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Opening {
    sid: StreamId,
    flags: Flags,
    /// The slot it will take.
    slot: usize,
}

/// Something to tell at the next [`Server::rx`], before any input: a
/// request whose dispatch followed a write, or the host's adoption of a
/// stream whose block was already whole.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Pending {
    Request(StreamId),
}

/// The reset budget: C's `lws_mux_reset_budget_t`, a leaky bucket in
/// microseconds, each reset worth a window.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Bucket {
    level: u64,
    last: Option<Instant>,
}

impl Bucket {
    /// Spends one reset at `now`: whether that was too many.
    fn spend(&mut self, now: Instant, limit: ResetLimit) -> bool {
        let win = u64::try_from(limit.window.as_micros()).unwrap_or(u64::MAX);
        if let Some(last) = self.last {
            if now > last {
                let drain = u64::try_from(now.saturating_duration_since(last).as_micros())
                    .unwrap_or(u64::MAX)
                    .min(win)
                    .saturating_mul(u64::from(limit.count));
                self.level = self.level.saturating_sub(drain);
            }
        }
        self.last = Some(now);
        self.level = self.level.saturating_add(win);
        self.level > u64::from(limit.count).saturating_mul(win)
    }
}

/// What a stream makes of a piece of DATA.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Took {
    /// A connection error, with C's reason.
    Goaway(&'static str),
    /// Dropped.
    Dropped,
    /// Taken: whether it is the application's, and the body after it.
    Taken { gives: bool, body: Body<()> },
}

/// What a verdict on the peer's bytes comes to for the connection.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Fail {
    /// Dropped with nothing said to the peer: C's parser returning 1.
    /// What was wrong, for the log.
    Drop(&'static str),
    /// The peer ended the connection itself, with a GOAWAY of this code.
    PeerGoaway(u32),
}

/// What the end of a request's block comes to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Dispatch {
    /// The request is given.
    Request,
    /// The stream answers with this status page itself: what the
    /// request had that it may not, for the log.
    Status(u16, &'static [u8], &'static str),
    /// A connection error.
    Goaway(ErrorCode, &'static str),
    /// A stream error, and what it was, for the log.
    Rst(ErrorCode, &'static str),
    /// The connection is dropped with nothing said.
    Drop,
}

/// One h2 server connection.
///
/// ```
/// use npro_core::time::Instant;
/// use npro_h1::server::NoPayload;
/// use npro_h2::server::{Config, Server};
///
/// let now = Instant::from_micros(1_000_000);
/// // the dynamic table's storage is the advertised `HEADER_TABLE_SIZE`
/// let mut s = Server::new(vec![0u8; 65536], Config::new(), now).map_err(|(e, _)| e)?;
/// let mut input = *b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n\x00\x00\x00\x04\x00\x00\x00\x00\x00";
/// let len = input.len();
/// let rx = s.rx(now, &mut input, &mut []);
/// assert_eq!((rx.consumed, rx.event), (len, None));
/// // our SETTINGS, then the ACK of theirs
/// let mut out = [0u8; 256];
/// let tx = s.tx(now, &mut out, &mut NoPayload, None);
/// assert_eq!(tx.written, 9 + 36 + 9);
/// assert_eq!(&out[45..54], [0, 0, 0, 4, 1, 0, 0, 0, 0]);
/// # Ok::<(), Box<dyn core::error::Error>>(())
/// ```
#[derive(Clone, Debug)]
pub struct Server<S> {
    config: Config,
    peer: Settings,
    phase: Phase,
    frame: FrameState,
    decoder: Decoder<S>,
    streams: [Option<Stream<S>>; MAX_STREAMS],
    #[cfg(feature = "ws")]
    ws: [Option<ws::WsStream>; MAX_WS_STREAMS],
    pps: Queue,
    continuing: Option<Continuing>,
    continuations: u8,
    opening: Option<Opening>,
    pending: Option<Pending>,
    recent_closed: [u32; RECENT_CLOSED],
    recent_next: u8,
    highest_sid: u32,
    highest_sid_opened: u32,
    /// Our credit to send on the connection.
    tx_cr: i64,
    /// What we gave the peer to send on the connection.
    peer_cr_est: i64,
    budget: Bucket,
    /// The GOAWAY is queued: every frame is taken and ignored until it
    /// goes.
    goaway_queued: bool,
    /// An ACK of the peer's SETTINGS is queued and not yet gone: C's
    /// `h2_acked_settings`.
    ack_queued: bool,
    /// The keep-alive idle deadline, renewed by what the peer sends.
    idle_until: Option<Instant>,
    /// The h2c upgrade's stream 1 is yet to be dispatched.
    h2c_due: bool,
    /// Where it says what happens to it.
    cx: Cx,
}

impl<S: AsRef<[u8]> + AsMut<[u8]>> Server<S> {
    /// A connection the peer speaks h2 on from the start, by prior
    /// knowledge or ALPN: it awaits the preface.  The dynamic table is
    /// kept in `table`, whose length must be the advertised
    /// `HEADER_TABLE_SIZE`.
    ///
    /// # Errors
    ///
    /// [`NewError::TableSize`], with `table` back.
    pub fn new(table: S, config: Config, now: Instant) -> Result<Self, (NewError, S)> {
        Self::make(table, config, now, Settings::DEFAULTS, false)
    }

    /// A connection upgraded from http/1.1 (h2c): C's 101 goes first, the
    /// peer's `HTTP2-Settings` are its SETTINGS, and the request that
    /// asked, `request` as the h1 server parsed it
    /// ([`npro_h1::server::Server::into_request`]) with `out` to compose
    /// its answer in, is stream 1, half-closed on the peer's side, given
    /// as [`Event::Request`] once our SETTINGS ACK has gone, as C
    /// dispatches it then.  Stream 1 is given no window: its request came
    /// whole.
    ///
    /// # Errors
    ///
    /// [`NewError`], with the storage back: a bad `HTTP2-Settings` is the
    /// peer's, which C answers by dropping the connection; the rest are
    /// the host's.
    #[expect(
        clippy::result_large_err,
        reason = "the request's table comes back with the error, as every storage given here does: the host lent it"
    )]
    pub fn from_h2c(
        table: S,
        config: Config,
        request: HeaderTable<S>,
        out: S,
        http2_settings: &[u8],
        now: Instant,
    ) -> Result<Self, (NewError, S, HeaderTable<S>, S)> {
        let mut peer = Settings::DEFAULTS;
        if let Err(e) = settings::http2_settings(http2_settings, &mut peer, &config.settings) {
            return Err((NewError::Http2Settings(e), table, request, out));
        }
        if out.as_ref().len() < MIN_OUT {
            return Err((NewError::OutTooSmall, table, request, out));
        }
        let mut s = match Self::make(table, config, now, peer, true) {
            Ok(s) => s,
            Err((e, table)) => return Err((e, table, request, out)),
        };
        let sid = StreamId::new(1).unwrap_or(StreamId::MAX);
        let mut st = Stream::new(
            sid,
            State::HalfClosedRemote,
            request,
            out,
            i64::from(s.peer.get(Id::InitialWindowSize)),
            i64::from(s.config.settings.get(Id::InitialWindowSize)),
        );
        st.peer_ended = true;
        st.end_headers = true;
        // the request came whole, with no body (the h1 handshake refused
        // one): its transaction waits for the ACK to go
        let head_request = st.table.is_present(Token::HeadUri);
        st.phase = StreamPhase::Http {
            txn: Transaction::new(Body::Over, head_request, now, &s.config.timeouts),
            budget: 0,
            end_due: false,
        };
        s.highest_sid_opened = 1;
        s.highest_sid = 3;
        s.h2c_due = true;
        if let Some(slot) = s.streams.first_mut() {
            *slot = Some(st);
        }
        Ok(s)
    }

    fn make(
        table: S,
        config: Config,
        now: Instant,
        peer: Settings,
        h2c_101: bool,
    ) -> Result<Self, (NewError, S)> {
        let mut pps = Queue::new();
        if h2c_101 {
            // the queue is empty: it fits
            let _ = pps.push(Pps::H2c101);
        }
        let advertised = usize::try_from(config.settings.get(Id::HeaderTableSize)).ok();
        if advertised != Some(table.as_ref().len()) {
            return Err((NewError::TableSize, table));
        }
        let decoder = match Decoder::new(table, config.settings.get(Id::MaxHeaderListSize)) {
            Ok(d) => d,
            Err((_, table)) => return Err((NewError::TableSize, table)),
        };
        Ok(Self {
            config,
            peer,
            phase: Phase::AwaitPreface { at: 0 },
            frame: FrameState::Header(HeaderBytes::new()),
            decoder,
            streams: [const { None }; MAX_STREAMS],
            #[cfg(feature = "ws")]
            ws: [const { None }; MAX_WS_STREAMS],
            pps,
            continuing: None,
            continuations: 0,
            opening: None,
            pending: None,
            recent_closed: [0; RECENT_CLOSED],
            recent_next: 0,
            highest_sid: 0,
            highest_sid_opened: 0,
            tx_cr: 0,
            peer_cr_est: 0,
            budget: Bucket {
                level: 0,
                last: None,
            },
            goaway_queued: false,
            ack_queued: false,
            idle_until: config.timeouts.keepalive.map(|k| now.saturating_add(k)),
            h2c_due: false,
            cx: Cx::none(),
        })
    }

    /// What happens to the connection is said to `cx` from here
    /// ([`npro_core::log`](mod@npro_core::log)): what the peer sent that
    /// h2 does not allow and the GOAWAY or reset it was answered with, a
    /// stream whose deadline passed, the peer's own GOAWAY.  Until then
    /// nothing is said.
    pub const fn set_log(&mut self, cx: Cx) {
        self.cx = cx;
    }

    /// The dynamic table's storage back, the connection being done with.
    /// Streams not yet taken ([`Server::take_closed`]) go with it.
    #[must_use]
    pub fn into_storage(self) -> S {
        self.decoder.into_storage()
    }

    /// The settings the peer sent, the RFC's defaults where it said
    /// nothing.
    #[must_use]
    pub const fn peer_settings(&self) -> &Settings {
        &self.peer
    }

    /// What the connection asks of its carrier, once it is done with.
    #[must_use]
    pub const fn close(&self) -> Option<Close> {
        match self.phase {
            Phase::Closed(c) => Some(c),
            Phase::AwaitPreface { .. } | Phase::AwaitSettings | Phase::Established => None,
        }
    }

    /// Whether the connection has something of its own, or of a stream's,
    /// to write: the queued frames, a stream's composed answer or own
    /// payload, a stream's `END_STREAM` owed.
    #[must_use]
    pub fn wants_write(&self) -> bool {
        if !self.pps.is_empty() {
            return true;
        }
        if !matches!(self.phase, Phase::Established) {
            return false;
        }
        #[cfg(feature = "ws")]
        if self.ws_wants_write() {
            return true;
        }
        self.streams.iter().flatten().any(|s| {
            s.done.is_none()
                && (s.has_own() || matches!(s.phase, StreamPhase::Http { end_due: true, .. }))
        })
    }

    /// Whether [`Server::rx`] has something to give without more input:
    /// the end of a body that came with the bytes already taken, the end
    /// of a frame a host's adoption completed, or the h2c upgrade's
    /// request once our ACK has gone.  A caller that hands in input only
    /// as it arrives must call `rx` again, with none, while this holds.
    #[must_use]
    pub fn rx_pending(&self) -> bool {
        if self.pending.is_some() || self.frame_whole() {
            return true;
        }
        #[cfg(feature = "ws")]
        if self.ws_rx_pending() {
            return true;
        }
        self.streams.iter().flatten().any(|s| {
            s.done.is_none()
                && s.txn()
                    .is_some_and(|t| matches!(t.body(), Body::EndDue) && t.gives_body())
        })
    }

    /// Whether the frame in hand is whole and its end not yet handled: a
    /// frame with no payload whose stream was just adopted.
    const fn frame_whole(&self) -> bool {
        match self.frame {
            FrameState::Payload(f) => {
                !matches!(f.target, Target::AwaitAdopt) && f.count >= f.hdr.length
            }
            FrameState::Header(_) => false,
        }
    }

    /// When the connection next needs [`Server::deadline_passed`], if it
    /// is waiting on anything: the keep-alive idle, and each stream's
    /// transaction.
    #[must_use]
    pub fn next_deadline(&self) -> Option<Instant> {
        if let Phase::Closed(_) = self.phase {
            return None;
        }
        let mut next = self.idle_until;
        #[cfg(feature = "ws")]
        {
            // the idle is held off while a ws stream lives
            if self.immortal() {
                next = None;
            }
            next = earliest(next, self.ws_next_deadline());
        }
        for s in self.streams.iter().flatten() {
            if s.done.is_none() {
                next = earliest(next, s.next_deadline());
            }
        }
        next
    }

    /// Tells the connection it is `now`, which may be past its
    /// [`Server::next_deadline`]: an idle connection closes, with no
    /// GOAWAY, as C's keep-alive timeout closes it; a stream past its
    /// transaction's deadline is dropped, `RST_STREAM` CANCEL, as C closes
    /// the stream.
    pub fn deadline_passed(&mut self, now: Instant) {
        if let Phase::Closed(_) = self.phase {
            return;
        }
        #[cfg(feature = "ws")]
        let idle = !self.immortal();
        #[cfg(not(feature = "ws"))]
        let idle = true;
        if idle && self.idle_until.is_some_and(|u| now >= u) {
            let kept = self.config.timeouts.keepalive.map_or(0, |k| k.as_secs());
            // with nothing going on it is how connections end; with
            // streams live, they are lost to it
            if self.streams.iter().flatten().any(|s| s.done.is_none()) {
                npro_core::warn!(
                    in self.cx,
                    "nothing came from the peer for the {kept}s it is kept alive: closing, its streams with it"
                );
            } else {
                npro_core::debug!(
                    in self.cx,
                    "nothing came from the peer for the {kept}s it is kept alive: closing"
                );
            }
            self.pps.clear();
            self.closed(Close::Shutdown);
            self.end_every_stream(now);
            return;
        }
        #[cfg(feature = "ws")]
        self.ws_deadline_passed(now);
        for i in 0..MAX_STREAMS {
            let due = self
                .streams
                .get(i)
                .and_then(Option::as_ref)
                .is_some_and(|s| s.done.is_none() && s.next_deadline().is_some_and(|d| now >= d));
            if due {
                let timeouts = self.config.timeouts;
                if let Some((sid, Some(what))) = self
                    .streams
                    .get(i)
                    .and_then(Option::as_ref)
                    .map(|s| (s.sid, s.txn().and_then(|t| t.overdue(&timeouts))))
                {
                    npro_core::warn!(in self.cx, "stream {}: {what}: reset", sid.value());
                }
                self.close_stream(i, now, true, None);
            }
        }
    }

    /// The application drops the connection: nothing more is written, and
    /// it asks to be aborted, as C closes a connection whose user returned
    /// -1.  Every stream is over.
    pub fn abort(&mut self, now: Instant) {
        if let Phase::Closed(_) = self.phase {
            return;
        }
        self.pps.clear();
        self.closed(Close::Abort);
        self.end_every_stream(now);
    }

    /// The peer closed its side, at `now`: C's zero-length rx, which its
    /// h2 server answers by closing.  Every stream is over.
    pub fn rx_closed(&mut self, now: Instant) {
        if let Phase::Closed(_) = self.phase {
            return;
        }
        self.pps.clear();
        self.closed(Close::Shutdown);
        self.end_every_stream(now);
    }

    /// The connection is closed: nothing more is acted on, an event
    /// waiting to be given among it.
    const fn closed(&mut self, c: Close) {
        self.phase = Phase::Closed(c);
        self.pending = None;
    }

    /// Every stream is done with, the connection going.
    fn end_every_stream(&mut self, now: Instant) {
        for i in 0..MAX_STREAMS {
            if self
                .streams
                .get(i)
                .and_then(Option::as_ref)
                .is_some_and(|s| s.done.is_none())
            {
                self.close_stream(i, now, false, None);
            }
        }
    }

    /// A stream that is over, with its storage: `None` once none is.
    /// Ask after every call that could end one, as C closes a stream at
    /// any of them.
    pub fn take_closed(&mut self) -> Option<(Closed, Storage<S>)> {
        for slot in &mut self.streams {
            if slot.as_ref().is_some_and(|s| s.done.is_some()) {
                let s = slot.take()?;
                let c = s.done?;
                return Some((c, s.into_storage()));
            }
        }
        None
    }

    fn slot_of(&self, sid: StreamId) -> Option<usize> {
        self.streams
            .iter()
            .position(|s| s.as_ref().is_some_and(|s| s.done.is_none() && s.sid == sid))
    }

    fn stream(&self, sid: StreamId) -> Option<&Stream<S>> {
        let i = self.slot_of(sid)?;
        self.streams.get(i)?.as_ref()
    }

    fn stream_mut(&mut self, sid: StreamId) -> Option<&mut Stream<S>> {
        let i = self.slot_of(sid)?;
        self.streams.get_mut(i)?.as_mut()
    }

    fn at(&mut self, slot: usize) -> Option<&mut Stream<S>> {
        self.streams.get_mut(slot)?.as_mut()
    }

    /// How many streams live.
    fn live_count(&self) -> usize {
        self.streams
            .iter()
            .flatten()
            .filter(|s| s.done.is_none())
            .count()
    }

    /// How many hold storage while waiting on the peer.
    fn waiting_count(&self) -> usize {
        self.streams
            .iter()
            .flatten()
            .filter(|s| s.done.is_none() && s.waits_on_peer())
            .count()
    }

    /// The request in hand on the stream, its headers: `:method`,
    /// `:path` and the rest as C's ah has them, `Host` aliased to
    /// `:authority` if none came, and the method's own URI token aliased
    /// to `:path`, so it reads as an h1 request's does.
    #[must_use]
    pub fn request(&self, sid: StreamId) -> Option<&HeaderTable<S>> {
        let s = self.stream(sid)?;
        match s.phase {
            StreamPhase::Http { .. } => Some(&s.table),
            StreamPhase::Headers => None,
            #[cfg(feature = "ws")]
            StreamPhase::Ws(_) => Some(&s.table),
        }
    }

    /// Whether a request is in hand on the stream and not yet answered.
    #[must_use]
    pub fn is_awaiting_answer(&self, sid: StreamId) -> bool {
        self.stream(sid)
            .and_then(Stream::txn)
            .is_some_and(Transaction::is_awaiting_answer)
    }

    /// The status the stream's request was answered with, if it was:
    /// the last composed for it, for the access log.
    #[must_use]
    pub fn answered(&self, sid: StreamId) -> Option<u16> {
        self.stream(sid)?.answered
    }

    /// How many bytes the connection wrote for the stream so far.
    #[must_use]
    pub fn sent(&self, sid: StreamId) -> Option<u64> {
        Some(self.stream(sid)?.sent)
    }

    /// Whether [`Server::tx`] for the stream, with `room` bytes to write
    /// into, would ask the source for its payload now, once the
    /// connection's queued frames and the stream's own have gone before
    /// it: the connection established, or to be by the `SETTINGS` ACK it
    /// has queued; the stream answered and owing payload, or carrying ws
    /// and not closing; and room for a DATA frame with credit on the
    /// stream and the connection for at least a byte of it, unless
    /// nothing is owed, when the source is asked only to say it is done.
    /// For a host deciding whether to offer the stream's application the
    /// chance to write, as C answers `lws_callback_on_writable()` on a
    /// stream only once it has tx credit: a stream waiting on the peer's
    /// window is not asked until the window comes, and is asked then.
    /// (What goes before may not all fit the room, and then the source is
    /// not reached: the host offers the chance again once it has gone.)
    #[must_use]
    pub fn takes_payload(&self, sid: StreamId, room: usize) -> bool {
        let established = match self.phase {
            Phase::Established => true,
            Phase::AwaitSettings => self.ack_queued,
            Phase::AwaitPreface { .. } | Phase::Closed(_) => false,
        };
        if !established {
            return false;
        }
        let Some(s) = self.stream(sid) else {
            return false;
        };
        if s.we_ended || room < HEADER_LEN {
            return false;
        }
        let credit = data_cap(s.tx_cr, self.tx_cr, self.peer_max_frame(), room) > 0;
        match &s.phase {
            StreamPhase::Headers => false,
            StreamPhase::Http { txn, .. } => {
                txn.is_answered() && !txn.is_completed() && (txn.owed() == Some(0) || credit)
            }
            #[cfg(feature = "ws")]
            StreamPhase::Ws(w) => {
                credit
                    && self
                        .ws
                        .get(*w)
                        .and_then(Option::as_ref)
                        .is_some_and(|w| w.ws.close().is_none())
            }
        }
    }

    /// The peer's `MAX_FRAME_SIZE`, under which the port frames.
    fn peer_max_frame(&self) -> u32 {
        self.peer.get(Id::MaxFrameSize).max(16384)
    }

    /// Answers the request in hand on the stream: its HEADERS composed
    /// into the stream's storage, `END_STREAM` on them if nothing is owed.
    /// Its payload, if any, is pulled by [`Server::tx`] for the stream.
    ///
    /// # Errors
    ///
    /// [`RespondError`] if there is no such request unanswered, the head
    /// is too long for the storage, or a header is refused.  The request
    /// is then still unanswered.
    pub fn respond(&mut self, sid: StreamId, r: &Response<'_>) -> Result<(), RespondError> {
        let max = self.peer_max_frame();
        let s = self.stream_mut(sid).ok_or(RespondError::NotNow)?;
        s.respond(r, max)
    }

    /// Answers the request in hand on the stream with C's status page for
    /// `code`, `headers` after its own, and is done with it: HEADERS,
    /// then the page as DATA ending the stream, as C's
    /// `lws_return_http_status()` on a stream.  A HEAD gets the head
    /// alone.
    ///
    /// # Errors
    ///
    /// [`RespondError`], and the request is still unanswered.
    pub fn status(
        &mut self,
        sid: StreamId,
        now: Instant,
        code: u16,
        headers: &[(&[u8], &[u8])],
    ) -> Result<(), RespondError> {
        let max = self.peer_max_frame();
        let s = self.stream_mut(sid).ok_or(RespondError::NotNow)?;
        s.status(code, b"", headers, max)?;
        self.settle_stream(sid, now);
        Ok(())
    }

    /// Answers the request in hand on the stream with a redirect to
    /// `location`, as C's `lws_http_redirect()` composes it, `headers`
    /// after; and is done with it.
    ///
    /// # Errors
    ///
    /// [`RespondError`], and the request is still unanswered.
    pub fn redirect(
        &mut self,
        sid: StreamId,
        now: Instant,
        code: u16,
        location: &[u8],
        headers: &[(&[u8], &[u8])],
    ) -> Result<(), RespondError> {
        let max = self.peer_max_frame();
        let s = self.stream_mut(sid).ok_or(RespondError::NotNow)?;
        s.redirect(code, location, headers, max)?;
        self.settle_stream(sid, now);
        Ok(())
    }

    /// The application may take `d` from `now` to begin its answer on
    /// the stream, instead of [`Timeouts::content`]: see
    /// [`Transaction::answer_within`].
    pub fn answer_within(&mut self, sid: StreamId, now: Instant, d: Duration) {
        if let Some(t) = self.stream_mut(sid).and_then(Stream::txn_mut) {
            t.answer_within(now, d);
        }
    }

    /// The application is done with the stream's transaction, at `now`:
    /// C's `lws_http_transaction_completed()` on a stream.  Once the
    /// answer has gone, the stream ends: with an empty DATA carrying
    /// `END_STREAM` if the answer gave no length, and `RST_STREAM` `NO_ERROR` if
    /// the peer had not ended its side.
    pub fn complete(&mut self, sid: StreamId, now: Instant) {
        if let Some(s) = self.stream_mut(sid) {
            let we_ended = s.we_ended;
            if let StreamPhase::Http { txn, end_due, .. } = &mut s.phase {
                txn.complete();
                if txn.is_answered() && txn.owed().is_none() && !we_ended {
                    *end_due = true;
                }
            }
        }
        self.settle_stream(sid, now);
    }

    /// The application drops the stream, at `now`: nothing more is
    /// written for it, and the peer is told with `RST_STREAM` CANCEL, as C
    /// closes a stream whose user returned -1.
    pub fn abort_stream(&mut self, sid: StreamId, now: Instant) {
        if let Some(i) = self.slot_of(sid) {
            self.close_stream(i, now, true, None);
        }
    }

    /// The host adopts the stream just opened ([`Event::StreamOpened`]),
    /// lending it `storage`: its request's block is decoded into the
    /// storage's table, and its answer composed in its `out`.
    ///
    /// # Errors
    ///
    /// [`NotNow`] if no stream waits to be adopted, or `storage` cannot
    /// carry one, and `storage` comes back with it.
    pub fn adopt(&mut self, storage: Storage<S>, now: Instant) -> Result<(), (NotNow, Storage<S>)> {
        let Some(o) = self.opening else {
            return Err((NotNow, storage));
        };
        if storage.out.as_ref().len() < MIN_OUT {
            return Err((NotNow, storage));
        }
        let table = match HeaderTable::new(storage.table) {
            Ok(t) => t,
            Err((_, t)) => {
                return Err((
                    NotNow,
                    Storage {
                        table: t,
                        out: storage.out,
                    },
                ));
            }
        };
        self.opening = None;
        let mut st = Stream::new(
            o.sid,
            State::Idle,
            table,
            storage.out,
            i64::from(self.peer.get(Id::InitialWindowSize)),
            i64::from(self.config.settings.get(Id::InitialWindowSize)),
        );
        // the peer's END_STREAM is in the HEADERS; END_HEADERS says
        // whether CONTINUATION follows
        st.peer_ended = o.flags.end_stream();
        st.end_headers = o.flags.end_headers();
        if let Some(slot) = self.streams.get_mut(o.slot) {
            *slot = Some(st);
        }
        // only a stream we take on gets its window
        self.grant(Some(o.slot), STREAM_RX_CREDIT);
        let _ = self.decoder.begin_block(Block::Request);
        self.continuing = (!o.flags.end_headers()).then_some(Continuing {
            sid: o.sid,
            target: Target::Stream(o.slot),
        });
        if let FrameState::Payload(f) = &mut self.frame {
            f.target = Target::Stream(o.slot);
        }
        self.finish_whole_frame(now);
        Ok(())
    }

    /// The host refuses the stream just opened ([`Event::StreamOpened`]):
    /// `RST_STREAM` `REFUSED_STREAM`, which tells the peer it is safe to retry
    /// (RFC 9113 8.7), and its block decoded into nothing, so the
    /// connection's dynamic table stays in step.  Not counted on the
    /// reset budget: nothing was started for it (G-028).
    ///
    /// # Errors
    ///
    /// [`NotNow`] if no stream waits to be adopted.
    pub fn refuse(&mut self, now: Instant) -> Result<(), NotNow> {
        let o = self.opening.take().ok_or(NotNow)?;
        self.refuse_opening(o);
        self.finish_whole_frame(now);
        Ok(())
    }

    /// A frame with no payload, whole as soon as its header was: its end,
    /// once the host has said whose it is.
    fn finish_whole_frame(&mut self, now: Instant) {
        if !self.frame_whole() {
            return;
        }
        match self.end_of_frame(now) {
            Ok(Some((sid, Event::Request))) => self.pending = Some(Pending::Request(sid)),
            Ok(Some((_, Event::StreamOpened | Event::Body(_) | Event::BodyEnd)) | None) => {}
            #[cfg(feature = "ws")]
            Ok(Some((_, Event::Ws(_)))) => {}
            Err(why @ (Fail::Drop(_) | Fail::PeerGoaway(_))) => self.fail(now, why),
        }
    }

    fn refuse_opening(&mut self, o: Opening) {
        self.queue(Pps::RstStream {
            sid: o.sid,
            code: ErrorCode::RefusedStream,
        });
        self.sid_closed(o.sid);
        self.sink_block(o.sid, o.flags);
    }

    /// A header block for no stream: decoded into nothing, as C's
    /// `lws_h2_hpack_sink_start()`.
    fn sink_block(&mut self, sid: StreamId, flags: Flags) {
        let _ = self.decoder.begin_block(Block::Nowhere);
        self.continuing = (!flags.end_headers()).then_some(Continuing {
            sid,
            target: Target::Sink,
        });
        if let FrameState::Payload(f) = &mut self.frame {
            f.target = Target::Sink;
        }
    }

    /// Queues one of the connection's own frames, as C's
    /// `lws_pps_schedule()`: over the cap, the connection is ended with
    /// `ENHANCE_YOUR_CALM`.
    fn queue(&mut self, p: Pps) {
        if self.pps.push(p).is_err() {
            self.goaway(ErrorCode::EnhanceYourCalm, "too many pending pps");
        }
    }

    /// Queues a `WINDOW_UPDATE` of `credit` on `sid`, added to one already
    /// waiting for it if that fits.
    fn window_update(&mut self, sid: StreamId, credit: u32) {
        if !self.pps.coalesce_window(sid, credit) {
            self.queue(Pps::WindowUpdate { sid, credit });
        }
    }

    /// Gives the peer `bump` more credit on the stream at `slot`, if one,
    /// and on the connection: C's `lws_h2_update_peer_txcredit()`.
    fn grant(&mut self, slot: Option<usize>, bump: u32) {
        if bump == 0 {
            return;
        }
        if let Some(s) = slot.and_then(|i| self.at(i)) {
            s.peer_cr_est = s.peer_cr_est.saturating_add(i64::from(bump));
            let sid = s.sid;
            self.window_update(sid, bump);
        }
        self.peer_cr_est = self.peer_cr_est.saturating_add(i64::from(bump));
        self.window_update(StreamId::CONNECTION, bump);
    }

    /// The connection is ended with a GOAWAY: C's `lws_h2_goaway()`.  Only
    /// the first verdict goes; after it every frame is taken and ignored,
    /// and nothing is acted on, until the GOAWAY has been written.
    fn goaway(&mut self, code: ErrorCode, reason: &'static str) {
        if self.goaway_queued {
            return;
        }
        // the reason is C's word for it, which goes in the GOAWAY too
        npro_core::warn!(
            in self.cx,
            "ending the connection with a GOAWAY, {code}: {reason}"
        );
        self.goaway_queued = true;
        if let FrameState::Payload(f) = &mut self.frame {
            f.target = Target::Ignore;
        }
        let last = StreamId::masked(self.highest_sid);
        // the queue keeps a place for it
        let _ = self.pps.push(Pps::Goaway { code, last, reason });
    }

    /// A verdict on the connection, from the decoder or settings.
    fn verdict(&mut self, e: ConnError) {
        self.goaway(e.code, e.reason);
    }

    /// Resets the stream at `slot` with `code`: C's `lws_h2_rst_stream()`.
    /// A stream already reset gets no other.  One reset with other than
    /// `NO_ERROR` counts on the connection's reset budget.
    fn rst_stream(&mut self, slot: usize, code: ErrorCode, why: &str, now: Instant) {
        let Some(s) = self.at(slot) else {
            return;
        };
        if s.rst_queued {
            return;
        }
        s.rst_queued = true;
        s.state = State::Closed;
        let sid = s.sid;
        npro_core::warn!(in self.cx, "stream {}: {why}: reset with {code}", sid.value());
        self.queue(Pps::RstStream { sid, code });
        if code != ErrorCode::NoError {
            self.spend_reset(now);
        }
    }

    /// Spends one of the reset budget at `now`, ending the connection if
    /// that was too many: C's `lws_h2_reset_budget_spend()`.
    fn spend_reset(&mut self, now: Instant) {
        if let Some(limit) = self.config.reset_limit {
            if self.budget.spend(now, limit) {
                self.goaway(ErrorCode::EnhanceYourCalm, "too many streams reset");
            }
        }
    }

    /// A stream the peer opened is closed: its sid is remembered, so its
    /// late HEADERS are decoded into nothing rather than refused.
    fn sid_closed(&mut self, sid: StreamId) {
        let i = usize::from(self.recent_next) % RECENT_CLOSED;
        if let Some(r) = self.recent_closed.get_mut(i) {
            *r = sid.value();
        }
        self.recent_next = u8::try_from(i.saturating_add(1) % RECENT_CLOSED).unwrap_or(0);
    }

    fn recently_closed(&self, sid: StreamId) -> bool {
        !sid.is_connection() && self.recent_closed.contains(&sid.value())
    }

    /// Ends the stream at `slot`, at `now`: C's close path for a stream,
    /// `rops_close_kill_connection_h2()`.  `abandoned` says the stream is
    /// going before its answer ended for a reason of ours, and `by_peer`
    /// that the peer reset it.  The storage waits in
    /// [`Server::take_closed`].
    fn close_stream(&mut self, slot: usize, now: Instant, abandoned: bool, by_peer: Option<u32>) {
        let conn_closed = matches!(self.phase, Phase::Closed(_));
        let Some(s) = self.at(slot) else {
            return;
        };
        if s.done.is_some() {
            return;
        }
        let sid = s.sid;
        let rst = if by_peer.is_some() || conn_closed {
            None
        } else {
            stream::close_rst(s.we_ended, s.peer_ended, s.state, abandoned)
        };
        #[cfg(feature = "ws")]
        let rst = if s.ws_refused && !matches!(s.state, State::Closed) {
            // RFC 8441 5: the peer knows the stream was never processed
            Some(ErrorCode::RefusedStream)
        } else {
            rst
        };
        s.done = Some(s.closed(by_peer));
        s.state = State::Closed;
        #[cfg(feature = "ws")]
        self.ws_release(slot);
        self.sid_closed(sid);
        // closing in the middle of its own header block: the rest is
        // still decoded, into nothing, since the dynamic table is the
        // whole connection's
        let mid_block = self.continuing.is_some_and(|c| c.sid == sid)
            || matches!(&self.frame, FrameState::Payload(f) if f.hdr.stream == sid
                && matches!(f.hdr.kind, Kind::Known(FrameType::Headers | FrameType::Continuation))
                && f.target == Target::Stream(slot));
        if mid_block {
            if let Some(c) = &mut self.continuing {
                c.target = Target::Sink;
            }
            if let FrameState::Payload(f) = &mut self.frame {
                if f.target == Target::Stream(slot) {
                    f.target = Target::Sink;
                }
            }
        } else if let FrameState::Payload(f) = &mut self.frame {
            // the rest of its DATA is dropped
            if f.target == Target::Stream(slot) {
                f.target = Target::Ignore;
            }
        }
        if let Some(code) = rst {
            let queued = self.at(slot).is_some_and(|st| st.rst_queued);
            if !queued {
                if let Some(st) = self.at(slot) {
                    st.rst_queued = true;
                }
                self.queue(Pps::RstStream { sid, code });
                if code != ErrorCode::NoError {
                    self.spend_reset(now);
                }
            }
        }
    }

    /// Whether the stream's transaction is over and it is to close.
    fn settle_stream(&mut self, sid: StreamId, now: Instant) {
        let Some(i) = self.slot_of(sid) else {
            return;
        };
        let Some(s) = self.streams.get(i).and_then(Option::as_ref) else {
            return;
        };
        let abandoned = match s.settlement() {
            Settlement::NotYet => return,
            Settlement::Done => false,
            // completed without answering, or short of its length: the
            // peer is told the rest is not coming
            Settlement::Unanswered | Settlement::Short => !s.we_ended,
        };
        if !s.we_ended && !abandoned {
            // the answer's last frame has not gone yet
            return;
        }
        self.close_stream(i, now, abandoned, None);
    }

    /// The keep-alive idle is renewed by the peer's frames: C's
    /// `lws_h2_nwsi_rx_renew_timeout()`.
    fn renew_idle(&mut self, now: Instant) {
        self.idle_until = self
            .config
            .timeouts
            .keepalive
            .map(|k| now.saturating_add(k));
    }

    /// Takes bytes from the peer, at `now`: see [`Event`].  Nothing of
    /// `input` is changed; `out` is for a role that inflates into it, and
    /// is not used.
    pub fn rx<'a>(&mut self, now: Instant, input: &'a mut [u8], out: &'a mut [u8]) -> Rx<'a> {
        #[cfg(not(feature = "ws"))]
        let _ = out;
        if let Some(ev) = self.pending_event() {
            return Rx {
                consumed: 0,
                event: Some(ev),
            };
        }
        if self.frame_whole() {
            match self.end_of_frame(now) {
                Err(why @ (Fail::Drop(_) | Fail::PeerGoaway(_))) => self.fail(now, why),
                Ok(Some(ev)) => {
                    return Rx {
                        consumed: 0,
                        event: Some(ev),
                    };
                }
                Ok(None) => {}
            }
        }
        #[cfg(feature = "ws")]
        if self.ws_rx_pending() {
            return self.ws_pending_rx(now, out);
        }
        let mut i = 0usize;
        while let Some(c) = input.get(i).copied() {
            let step = match self.phase {
                Phase::Closed(_) => break,
                Phase::AwaitPreface { at } => {
                    i = i.saturating_add(1);
                    if self.preface_byte(at, c) {
                        continue;
                    }
                    Err(Fail::Drop("what came is not the h2 preface"))
                }
                Phase::AwaitSettings | Phase::Established => match self.frame {
                    FrameState::Header(hb) => {
                        i = i.saturating_add(1);
                        self.header_byte(now, hb, c)
                    }
                    FrameState::Payload(f) => {
                        if f.target == Target::AwaitAdopt {
                            // held until the host adopts or refuses
                            return Rx {
                                consumed: i,
                                event: None,
                            };
                        }
                        // DATA body is taken as a piece, the rest a byte
                        // at a time
                        let available = input.len().saturating_sub(i);
                        if let Some(n) = Self::data_piece_len(&f, available) {
                            let end = i.saturating_add(n);
                            #[cfg(feature = "ws")]
                            if let Some((slot, w)) = self.ws_of_target(f.target) {
                                return self.ws_piece(now, &f, input, i, end, out, slot, w);
                            }
                            match self.data_piece(now, &f, i, end) {
                                Err(why @ (Fail::Drop(_) | Fail::PeerGoaway(_))) => {
                                    self.fail(now, why);
                                    break;
                                }
                                Ok(event) => {
                                    let input: &'a [u8] = input;
                                    let piece = input.get(i..end).unwrap_or_default();
                                    let event = event.map(|(sid, gives)| {
                                        if gives {
                                            (sid, Event::Body(piece))
                                        } else {
                                            (sid, Event::BodyEnd)
                                        }
                                    });
                                    return Rx {
                                        consumed: end,
                                        event,
                                    };
                                }
                            }
                        }
                        i = i.saturating_add(1);
                        self.payload_byte(now, c)
                    }
                },
            };
            match step {
                Err(why @ (Fail::Drop(_) | Fail::PeerGoaway(_))) => {
                    self.fail(now, why);
                    break;
                }
                Ok(Some(ev)) => {
                    return Rx {
                        consumed: i,
                        event: Some(ev),
                    };
                }
                Ok(None) => {}
            }
        }
        Rx {
            consumed: i,
            event: None,
        }
    }

    /// A byte of the preface, this far in: whether it is the preface's.
    fn preface_byte(&mut self, at: u8, c: u8) -> bool {
        if PREFACE.get(usize::from(at)).copied() != Some(c) {
            return false;
        }
        let at = at.saturating_add(1);
        if usize::from(at) >= PREFACE.len() {
            self.preface_done();
        } else {
            self.phase = Phase::AwaitPreface { at };
        }
        true
    }

    /// A byte of a frame header, `hb` being the header so far: what the
    /// header, once whole, comes to.
    fn header_byte(
        &mut self,
        now: Instant,
        mut hb: HeaderBytes,
        c: u8,
    ) -> Result<Option<(StreamId, Event<'static>)>, Fail> {
        let Some(hdr) = hb.feed(c) else {
            self.frame = FrameState::Header(hb);
            return Ok(None);
        };
        self.frame = FrameState::Payload(InFrame::new(hdr));
        if let Some(ev) = self.frame_header(now, hdr)? {
            return Ok(Some(ev));
        }
        if hdr.length == 0 {
            // no payload byte is coming to end it: every type gets its
            // end, an empty SETTINGS or an empty HEADERS ending a block
            return self.end_of_frame(now);
        }
        Ok(None)
    }

    /// Something to tell before any input: see [`Pending`], and a body
    /// whose end is due.
    fn pending_event(&mut self) -> Option<(StreamId, Event<'static>)> {
        if let Some(Pending::Request(sid)) = self.pending.take() {
            if let Some(s) = self.stream_mut(sid) {
                s.told = true;
            }
            return Some((sid, Event::Request));
        }
        for s in self.streams.iter_mut().flatten() {
            if s.done.is_some() {
                continue;
            }
            let sid = s.sid;
            if let Some(t) = s.txn_mut() {
                if matches!(t.body(), Body::EndDue) && t.end_due() {
                    return Some((sid, Event::BodyEnd));
                }
            }
        }
        None
    }

    /// The connection is dropped with nothing said: C's parser failing.
    fn fail(&mut self, now: Instant, why: Fail) {
        match why {
            Fail::Drop(what) => {
                npro_core::warn!(in self.cx, "{what}: closing, with no GOAWAY");
            }
            Fail::PeerGoaway(code) => match ErrorCode::from_u32(code) {
                Some(ErrorCode::NoError) => {
                    npro_core::debug!(in self.cx, "the peer ended the connection with a GOAWAY");
                }
                Some(known) => npro_core::warn!(
                    in self.cx,
                    "the peer ended the connection with a GOAWAY, {known}"
                ),
                None => npro_core::warn!(
                    in self.cx,
                    "the peer ended the connection with a GOAWAY, its error code {code:#x}"
                ),
            },
        }
        self.pps.clear();
        self.closed(Close::Shutdown);
        self.end_every_stream(now);
    }

    /// The whole preface is in: our SETTINGS goes, and frames may come.
    fn preface_done(&mut self) {
        self.phase = Phase::AwaitSettings;
        self.tx_cr = 65535;
        self.queue(Pps::MySettings);
    }

    /// How much of a DATA frame's body may be taken as one piece now, if
    /// the frame in hand is at its body.
    fn data_piece_len(f: &InFrame, available: usize) -> Option<usize> {
        if f.hdr.kind != Kind::Known(FrameType::Data) || f.target == Target::Ignore {
            return None;
        }
        if f.hdr.flags.padded() && !f.pad_taken {
            return None;
        }
        let body_end = f.hdr.length.saturating_sub(u32::from(f.padding));
        if f.count >= body_end {
            return None;
        }
        let left = usize::try_from(body_end.saturating_sub(f.count)).unwrap_or(usize::MAX);
        let n = left.min(available);
        (n > 0).then_some(n)
    }

    /// A piece of a DATA frame's body, `n` bytes at `at..end` of the
    /// input, at `now`: the stream it is for and whether it is given to
    /// the application (else the body's end is), or nothing to tell.
    fn data_piece(
        &mut self,
        now: Instant,
        f: &InFrame,
        at: usize,
        end: usize,
    ) -> Result<Option<(StreamId, bool)>, Fail> {
        let n = end.saturating_sub(at);
        let n32 = u32::try_from(n).unwrap_or(u32::MAX);
        let n64 = u64::try_from(n).unwrap_or(u64::MAX);
        self.renew_idle(now);
        let body_end = f.hdr.length.saturating_sub(u32::from(f.padding));
        let last_of_body = f.count.saturating_add(n32) >= body_end;
        let ends_stream = f.hdr.flags.end_stream() && last_of_body;
        let timeouts = self.config.timeouts;
        let Target::Stream(slot) = f.target else {
            // a stream that is gone, or none: the bytes are dropped, and
            // only the connection's window repaired
            self.advance(n32);
            return Ok(None);
        };
        // what the stream makes of it, decided with the stream borrowed,
        // acted on after
        let took = match self.at(slot) {
            None => Took::Dropped,
            Some(s) => match &mut s.phase {
                // DATA before its request was whole: the state table
                // refused it at the header
                StreamPhase::Headers => Took::Dropped,
                // a ws stream's DATA went to the ws connection
                #[cfg(feature = "ws")]
                StreamPhase::Ws(_) => Took::Dropped,
                StreamPhase::Http { txn, budget, .. } => match txn.body() {
                    // a request whose body is over has no more of it (RFC
                    // 9113 8.1.1)
                    Body::Over | Body::EndDue => Took::Goaway("DATA after the request body"),
                    Body::Length(left) => {
                        if u64::from(body_end.saturating_sub(f.count)) > left {
                            Took::Goaway("More rx than content_length told")
                        } else {
                            let rest = left.saturating_sub(n64);
                            Took::Taken {
                                gives: txn.gives_body(),
                                body: if rest == 0 {
                                    Body::EndDue
                                } else {
                                    Body::Length(rest)
                                },
                            }
                        }
                    }
                    Body::Framed(()) => {
                        if n64 > *budget {
                            Took::Goaway("More rx than content_length told")
                        } else {
                            *budget = budget.saturating_sub(n64);
                            Took::Taken {
                                gives: txn.gives_body(),
                                body: if ends_stream {
                                    Body::EndDue
                                } else {
                                    Body::Framed(())
                                },
                            }
                        }
                    }
                },
            },
        };
        let (gives, body) = match took {
            Took::Goaway(reason) => {
                self.goaway(ErrorCode::ProtocolError, reason);
                self.advance(n32);
                return Ok(None);
            }
            Took::Dropped => {
                self.advance(n32);
                return Ok(None);
            }
            Took::Taken { gives, body } => (gives, body),
        };
        let replenish = {
            let Some(s) = self.at(slot) else {
                return Ok(None);
            };
            if ends_stream {
                s.peer_ended = true;
            }
            s.body_taken(body, true, now, &timeouts);
            s.peer_cr_est = s.peer_cr_est.saturating_sub(i64::from(n32));
            // C keeps cranking the peer's credit back up, for bulk
            // transfer as fast as it can take it
            let m = n32.saturating_add(REPLENISH);
            (s.peer_cr_est <= i64::from(m)).then_some(m)
        };
        self.peer_cr_est = self.peer_cr_est.saturating_sub(i64::from(n32));
        if let Some(m) = replenish {
            self.grant(Some(slot), m);
        }
        self.advance_frame(n32);
        let sid = self.at(slot).map(|s| s.sid);
        // the frame may end with this piece: its end is acted on now, and
        // anything it has to tell waits for the next call
        if self.frame_whole() {
            if let Some((told, Event::Request)) = self.end_of_frame(now)? {
                self.pending = Some(Pending::Request(told));
            }
        }
        Ok(sid.map(|id| (id, gives)).filter(|(_, g)| *g))
    }

    /// Payload bytes for no stream were taken: the connection's window is
    /// repaired for them, as C does for straggling DATA.
    fn advance(&mut self, n: u32) {
        if n == 0 {
            return;
        }
        self.peer_cr_est = self.peer_cr_est.saturating_sub(i64::from(n));
        if self.peer_cr_est <= 0 {
            let bump = REPLENISH.saturating_add(n);
            self.peer_cr_est = self.peer_cr_est.saturating_add(i64::from(bump));
            self.window_update(StreamId::CONNECTION, bump);
        }
        self.advance_frame(n);
    }

    /// `n` payload bytes were taken.
    const fn advance_frame(&mut self, n: u32) {
        if let FrameState::Payload(f) = &mut self.frame {
            f.count = f.count.saturating_add(n);
        }
    }

    /// One byte of a frame's payload, at `now`: C's parser past the
    /// frame header.
    fn payload_byte(
        &mut self,
        now: Instant,
        c: u8,
    ) -> Result<Option<(StreamId, Event<'static>)>, Fail> {
        let FrameState::Payload(mut f) = self.frame else {
            return Ok(None);
        };
        f.count = f.count.saturating_add(1);
        self.frame = FrameState::Payload(f);
        let kind = f.hdr.kind;
        if f.target == Target::Ignore {
            return self.frame_end_if_whole(now);
        }
        // flags with no meaning for the type are ignored (RFC 9113 4.1):
        // PADDED is DATA's, HEADERS' and PUSH_PROMISE's, PRIORITY is
        // HEADERS'
        let paddable = matches!(
            kind,
            Kind::Known(FrameType::Data | FrameType::Headers | FrameType::PushPromise)
        );
        if f.hdr.flags.padded() && paddable && !f.pad_taken {
            f.padding = c;
            f.pad_taken = true;
            f.preamble = f.preamble.saturating_add(1);
            self.frame = FrameState::Payload(f);
            if u32::from(c) > f.hdr.length.saturating_sub(1) {
                self.goaway(ErrorCode::ProtocolError, "execssive padding");
            }
            return self.frame_end_if_whole(now);
        }
        if f.hdr.flags.priority() && kind == Kind::Known(FrameType::Headers) && !f.priority_done {
            f.preamble = f.preamble.saturating_add(1);
            if let Some(p) = f.priority.feed(c) {
                f.priority_done = true;
                self.frame = FrameState::Payload(f);
                let pri = frame::Priority::parse(&p);
                if pri.dependency == f.hdr.stream {
                    self.goaway(ErrorCode::ProtocolError, "depends on own sid");
                }
                return self.frame_end_if_whole(now);
            }
            self.frame = FrameState::Payload(f);
            return self.frame_end_if_whole(now);
        }
        if f.padding > 0 && f.count > f.hdr.length.saturating_sub(u32::from(f.padding)) {
            if c != 0 {
                self.goaway(ErrorCode::ProtocolError, "nonzero padding");
            }
            return self.frame_end_if_whole(now);
        }
        match kind {
            Kind::Known(FrameType::Settings) => {
                if f.fixed.push(c) >= 6 {
                    let mut e = [0u8; 6];
                    e.copy_from_slice(f.fixed.taken().get(..6).unwrap_or(&[0; 6]));
                    f.fixed.reset();
                    self.frame = FrameState::Payload(f);
                    self.apply_setting(Entry::parse(&e));
                } else {
                    self.frame = FrameState::Payload(f);
                }
            }
            Kind::Known(FrameType::Headers | FrameType::Continuation) => {
                self.block_byte(c);
            }
            Kind::Known(
                FrameType::Priority
                | FrameType::RstStream
                | FrameType::WindowUpdate
                | FrameType::Ping
                // its last stream and its code are kept, to say why the
                // peer went; the debug data after them finds no room
                | FrameType::Goaway,
            ) => {
                f.fixed.push(c);
                self.frame = FrameState::Payload(f);
            }
            // body bytes are taken as pieces; the rest were refused at
            // their header
            Kind::Known(FrameType::Data | FrameType::PushPromise) | Kind::Unknown(_) => {}
        }
        self.frame_end_if_whole(now)
    }

    /// The peer's SETTINGS entry, applied as it arrives: C's
    /// `lws_h2_settings()`, whose refusals are the connection's.
    fn apply_setting(&mut self, e: Entry) {
        match self.peer.apply(e, &self.config.settings) {
            Ok(Applied::Stored | Applied::Ignored) => {}
            Ok(Applied::InitialWindowDelta(delta)) => {
                // every stream's window moves by the difference, in 64 bits
                // (RFC 9113 6.9.2); past the maximum is a connection error
                let overflow = self.streams.iter().flatten().any(|s| {
                    let cr = s.tx_cr.saturating_add(delta);
                    s.done.is_none() && !(-0x8000_0000..=0x7fff_ffff).contains(&cr)
                });
                if overflow {
                    self.goaway(ErrorCode::FlowControlError, "Initial Window delta overflow");
                    return;
                }
                for s in self.streams.iter_mut().flatten() {
                    if s.done.is_none() {
                        s.tx_cr = s.tx_cr.saturating_add(delta);
                    }
                }
            }
            Err(e) => self.verdict(e),
        }
    }

    /// A byte of a header block, to the stream's table or nothing.
    fn block_byte(&mut self, c: u8) {
        let FrameState::Payload(f) = self.frame else {
            return;
        };
        let r = match f.target {
            Target::Stream(i) => {
                let Some(s) = self.streams.get_mut(i).and_then(Option::as_mut) else {
                    return;
                };
                self.decoder.feed(c, Some(&mut s.table))
            }
            Target::Sink => self.decoder.feed::<S>(c, None),
            Target::Ignore | Target::Conn | Target::AwaitAdopt => return,
        };
        if let Err(e) = r {
            self.verdict(e);
        }
    }

    /// The frame is whole: its end.
    fn frame_end_if_whole(
        &mut self,
        now: Instant,
    ) -> Result<Option<(StreamId, Event<'static>)>, Fail> {
        if !self.frame_whole() {
            return Ok(None);
        }
        self.end_of_frame(now)
    }

    const fn set_target(&mut self, t: Target) {
        if let FrameState::Payload(f) = &mut self.frame {
            f.target = t;
        }
    }

    /// A verdict at a frame's header: the GOAWAY, and the frame ignored.
    fn refuse_frame(&mut self, code: ErrorCode, reason: &'static str) {
        self.goaway(code, reason);
        self.set_target(Target::Ignore);
    }

    /// The frame header is in: C's `lws_h2_parse_frame_header()`, in its
    /// order.  Returns the event to tell, if any.
    fn frame_header(
        &mut self,
        now: Instant,
        hdr: Header,
    ) -> Result<Option<(StreamId, Event<'static>)>, Fail> {
        let sid = hdr.stream;
        if !sid.is_connection() && !sid.is_client_initiated() {
            self.refuse_frame(ErrorCode::ProtocolError, "Even Stream ID");
            return Ok(None);
        }
        self.renew_idle(now);
        let slot = self.slot_of(sid);
        let known = match hdr.kind {
            Kind::Known(k) => Some(k),
            Kind::Unknown(_) => None,
        };
        // the connection is dead and its GOAWAY queued: what the peer
        // sends is consumed until it goes, and none of it acted on
        let mut ignore = self.goaway_queued || known.is_none();
        if hdr.length > self.config.settings.get(Id::MaxFrameSize) {
            self.goaway(
                ErrorCode::FrameSizeError,
                "Peer ignored our frame size setting",
            );
            ignore = true;
        }
        let Some(kind) = known.filter(|_| !ignore) else {
            self.set_target(Target::Ignore);
            return Ok(None);
        };
        // sid 0 is the connection's own, which is always there
        if slot.is_none() && !sid.is_connection() {
            if kind == FrameType::Data {
                if sid.value() <= self.highest_sid_opened {
                    // the stream went away with the peer's DATA for it in
                    // flight: dropped, the connection's window repaired
                    self.set_target(Target::Ignore);
                } else {
                    self.refuse_frame(ErrorCode::ProtocolError, "Data for nonexistent sid");
                }
                return Ok(None);
            }
            // a sid above any opened is idle, where only HEADERS or
            // PRIORITY may arrive (RFC 9113 5.1)
            if sid.value() > self.highest_sid_opened
                && !matches!(kind, FrameType::Headers | FrameType::Priority)
            {
                self.refuse_frame(ErrorCode::ProtocolError, "Frame for idle sid");
                return Ok(None);
            }
        }
        if let Some(i) = slot {
            let state = self
                .streams
                .get(i)
                .and_then(Option::as_ref)
                .map_or(State::Closed, |s| s.state);
            if !state.takes(kind) {
                let code = if matches!(state, State::Closed | State::HalfClosedRemote) {
                    ErrorCode::StreamClosed
                } else {
                    ErrorCode::ProtocolError
                };
                self.refuse_frame(code, "invalid rx for state");
                return Ok(None);
            }
        }
        if let Some(c) = self.continuing {
            if c.sid != sid || kind != FrameType::Continuation {
                self.continuing = None;
                let code = match c.target {
                    Target::Sink | Target::Stream(_) => ErrorCode::CompressionError,
                    Target::Ignore | Target::Conn | Target::AwaitAdopt => ErrorCode::ProtocolError,
                };
                self.refuse_frame(code, "Continuation hdrs State");
                return Ok(None);
            }
        }
        self.header_of_type(hdr, kind, slot)
    }

    /// What a frame header comes to for its type, in C's order.
    fn header_of_type(
        &mut self,
        hdr: Header,
        kind: FrameType,
        slot: Option<usize>,
    ) -> Result<Option<(StreamId, Event<'static>)>, Fail> {
        let sid = hdr.stream;
        match kind {
            FrameType::Data => {
                if sid.is_connection() {
                    self.refuse_frame(ErrorCode::ProtocolError, "DATA 0 sid");
                    return Ok(None);
                }
                let Some(i) = slot else {
                    self.set_target(Target::Ignore);
                    return Ok(None);
                };
                let state = self
                    .streams
                    .get(i)
                    .and_then(Option::as_ref)
                    .map_or(State::Closed, |s| s.state);
                if matches!(state, State::HalfClosedRemote | State::Closed) {
                    self.refuse_frame(ErrorCode::StreamClosed, "conn closed");
                    return Ok(None);
                }
                self.set_target(Target::Stream(i));
            }
            FrameType::Priority => {
                if sid.is_connection() {
                    self.refuse_frame(ErrorCode::ProtocolError, "Priority has 0 sid");
                } else if hdr.length != 5 {
                    self.refuse_frame(
                        ErrorCode::FrameSizeError,
                        "Priority has length other than 5",
                    );
                }
            }
            FrameType::PushPromise => {
                self.refuse_frame(ErrorCode::ProtocolError, "Server only");
            }
            FrameType::Goaway => {}
            FrameType::RstStream => {
                if sid.is_connection() {
                    return Err(Fail::Drop(
                        "a RST_STREAM for stream 0, the connection itself",
                    ));
                }
                let Some(i) = slot else {
                    if sid.value() <= self.highest_sid_opened {
                        self.set_target(Target::Ignore);
                    } else {
                        self.refuse_frame(ErrorCode::ProtocolError, "crazy sid on RST_STREAM");
                    }
                    return Ok(None);
                };
                if hdr.length != 4 {
                    self.refuse_frame(ErrorCode::FrameSizeError, "RST_STREAM can only be length 4");
                    return Ok(None);
                }
                if let Some(s) = self.at(i) {
                    s.state = State::Closed;
                }
                self.set_target(Target::Stream(i));
            }
            FrameType::Settings => {
                if !sid.is_connection() {
                    self.refuse_frame(ErrorCode::ProtocolError, "Settings has nonzero sid");
                    return Ok(None);
                }
                if hdr.flags.ack() {
                    if hdr.length != 0 {
                        self.refuse_frame(
                            ErrorCode::FrameSizeError,
                            "Settings with ACK not allowed payload",
                        );
                    }
                    return Ok(None);
                }
                if hdr.length % 6 != 0 {
                    self.refuse_frame(ErrorCode::FrameSizeError, "Settings length error");
                    return Ok(None);
                }
                if !self.ack_queued {
                    self.ack_queued = true;
                    self.queue(Pps::AckSettings);
                }
            }
            FrameType::Ping => {
                if !sid.is_connection() {
                    self.refuse_frame(ErrorCode::ProtocolError, "Ping has nonzero sid");
                } else if hdr.length != 8 {
                    self.refuse_frame(ErrorCode::FrameSizeError, "Ping payload can only be 8");
                }
            }
            FrameType::Continuation => self.continuation_header(hdr, sid),
            FrameType::Headers => return Ok(self.headers_frame(hdr, slot)),
            FrameType::WindowUpdate => {
                if hdr.length != 4 {
                    self.refuse_frame(ErrorCode::FrameSizeError, "window update frame not 4");
                }
            }
        }
        Ok(None)
    }

    /// A CONTINUATION's header: it must be the one expected, for the
    /// block in hand.
    fn continuation_header(&mut self, hdr: Header, sid: StreamId) {
        self.continuations = self.continuations.saturating_add(1);
        if self.continuations > MAX_CONTINUATIONS {
            self.refuse_frame(ErrorCode::EnhanceYourCalm, "CONTINUATION flood");
            return;
        }
        let Some(c) = self
            .continuing
            .filter(|c| c.sid == sid && !sid.is_connection())
        else {
            self.refuse_frame(ErrorCode::ProtocolError, "unexpected CONTINUATION");
            return;
        };
        match c.target {
            Target::Sink => {
                if hdr.flags.end_headers() {
                    self.continuing = None;
                }
                self.set_target(Target::Sink);
            }
            Target::Stream(i) => {
                let already = self
                    .streams
                    .get(i)
                    .and_then(Option::as_ref)
                    .is_some_and(|s| s.end_headers);
                if already {
                    self.refuse_frame(ErrorCode::ProtocolError, "END_HEADERS already seen");
                    return;
                }
                // END_STREAM is HEADERS' alone: a CONTINUATION's
                // flags say nothing about it
                if let Some(s) = self.at(i) {
                    s.end_headers = hdr.flags.end_headers();
                }
                if hdr.flags.end_headers() {
                    self.continuing = None;
                }
                self.set_target(Target::Stream(i));
            }
            Target::Ignore | Target::Conn | Target::AwaitAdopt => {
                self.refuse_frame(ErrorCode::ProtocolError, "unexpected CONTINUATION");
            }
        }
    }

    /// A HEADERS frame's header: a new stream, or trailers on one.
    fn headers_frame(
        &mut self,
        hdr: Header,
        slot: Option<usize>,
    ) -> Option<(StreamId, Event<'static>)> {
        let sid = hdr.stream;
        self.continuations = 0;
        // a HEADERS begins a block: the decoder must be at a field
        // boundary, since its state is the connection's and the table it
        // decodes into a stream's
        if !self.decoder.at_boundary() {
            self.refuse_frame(ErrorCode::CompressionError, "HEADERS mid hpack field");
            return None;
        }
        if sid.is_connection() {
            self.refuse_frame(ErrorCode::ProtocolError, "sid 0");
            return None;
        }
        if let Some(i) = slot {
            let extra = self
                .at(i)
                .is_some_and(|s| !s.peer_ended && s.end_headers && !hdr.flags.end_stream());
            if extra {
                self.refuse_frame(ErrorCode::ProtocolError, "extra HEADERS together");
                return None;
            }
            // a stream that moved away from http has no table to decode
            // into, and the block cannot be dropped, since the dynamic
            // table is the whole connection's
            #[cfg(feature = "ws")]
            if self.carries_ws(i) {
                self.refuse_frame(ErrorCode::ProtocolError, "HEADERS on non-http stream");
                return None;
            }
            // trailers, on a stream that was dispatched: nothing in them
            // is kept, they are decoded for the dynamic table, and their
            // END_STREAM goes on as usual (G-028)
            if let Some(s) = self.at(i) {
                if hdr.flags.end_stream() {
                    s.peer_ended = true;
                }
                s.end_headers = hdr.flags.end_headers();
            }
            let _ = self.decoder.begin_block(Block::Trailers);
            self.continuing = (!hdr.flags.end_headers()).then_some(Continuing {
                sid,
                target: Target::Sink,
            });
            self.set_target(Target::Sink);
            return None;
        }
        // a stream of the peer's we finished with, its trailers on their
        // way when we did: decoded into nothing
        if self.recently_closed(sid) {
            self.sink_block(sid, hdr.flags);
            return None;
        }
        let limit = usize::try_from(self.config.settings.get(Id::MaxConcurrentStreams))
            .unwrap_or(MAX_STREAMS);
        if self.live_count().saturating_add(1) > limit {
            self.refuse_frame(ErrorCode::ProtocolError, "Another stream not allowed");
            return None;
        }
        if sid.value() <= self.highest_sid_opened {
            self.refuse_frame(ErrorCode::ProtocolError, "Bad sid");
            return None;
        }
        self.highest_sid_opened = sid.value();
        if sid.value() >= self.highest_sid {
            self.highest_sid = sid.value().saturating_add(2);
        }
        let opening = Opening {
            sid,
            flags: hdr.flags,
            slot: 0,
        };
        // a slot held by a stream not yet taken back is no slot: the
        // stream is refused, which the peer may retry
        let Some(free) = self.streams.iter().position(Option::is_none) else {
            self.refuse_opening(opening);
            return None;
        };
        // a request the peer has more to send for holds its storage
        // until it does: only so many of those per connection (G-028)
        if !hdr.flags.end_stream() && self.waiting_count() >= MAX_WAITING {
            self.refuse_opening(opening);
            return None;
        }
        self.opening = Some(Opening {
            slot: free,
            ..opening
        });
        self.set_target(Target::AwaitAdopt);
        Some((sid, Event::StreamOpened))
    }

    /// The last byte of the frame has been handled: C's
    /// `lws_h2_parse_end_of_frame()`.
    fn end_of_frame(&mut self, now: Instant) -> Result<Option<(StreamId, Event<'static>)>, Fail> {
        let FrameState::Payload(f) = self.frame else {
            return Ok(None);
        };
        self.frame = FrameState::Header(HeaderBytes::new());
        let sid = f.hdr.stream;
        if sid.value() > self.highest_sid {
            self.highest_sid = sid.value();
        }
        if f.target == Target::Ignore {
            return Ok(None);
        }
        let Kind::Known(kind) = f.hdr.kind else {
            return Ok(None);
        };
        match kind {
            FrameType::Settings | FrameType::PushPromise => Ok(None),
            FrameType::Headers | FrameType::Continuation => self.block_frame_end(now, &f),
            FrameType::Data => {
                let Target::Stream(i) = f.target else {
                    return Ok(None);
                };
                // a frame with no body byte, or all padding, carries its
                // END_STREAM here
                if f.hdr.flags.end_stream() {
                    if let Some(s) = self.at(i) {
                        s.peer_ended = true;
                    }
                }
                self.peer_ended_stream(i, now);
                Ok(None)
            }
            FrameType::Ping => {
                if !f.hdr.flags.ack() {
                    let mut p = [0u8; 8];
                    p.copy_from_slice(f.fixed.taken().get(..8).unwrap_or(&[0; 8]));
                    self.queue(Pps::Pong(p));
                }
                Ok(None)
            }
            FrameType::WindowUpdate => {
                let mut four = [0u8; 4];
                four.copy_from_slice(f.fixed.taken().get(..4).unwrap_or(&[0; 4]));
                let inc = frame::window_increment(&four);
                self.window_update_rx(sid, inc, now);
                Ok(None)
            }
            FrameType::Goaway => {
                // the last stream it took, then its error code
                let code = f
                    .fixed
                    .taken()
                    .get(4..8)
                    .and_then(|c| <[u8; 4]>::try_from(c).ok())
                    .map_or(0, u32::from_be_bytes);
                Err(Fail::PeerGoaway(code))
            }
            FrameType::RstStream => {
                let Target::Stream(i) = f.target else {
                    return Ok(None);
                };
                let mut four = [0u8; 4];
                four.copy_from_slice(f.fixed.taken().get(..4).unwrap_or(&[0; 4]));
                let code = frame::error_code(&four);
                // reset before we were done answering it counts against
                // the peer (G-646)
                let spend = self.at(i).is_some_and(|s| !s.we_ended);
                if let Some(s) = self.at(i) {
                    s.peer_rst = Some(code);
                }
                self.close_stream(i, now, false, Some(code));
                if spend {
                    self.spend_reset(now);
                }
                Ok(None)
            }
            FrameType::Priority => {
                let mut five = [0u8; 5];
                five.copy_from_slice(f.fixed.taken().get(..5).unwrap_or(&[0; 5]));
                let p = frame::Priority::parse(&five);
                if p.dependency == sid {
                    self.goaway(ErrorCode::ProtocolError, "cant depend on own sid");
                }
                Ok(None)
            }
        }
    }

    /// The peer's `END_STREAM` is in on the stream at `slot`: C's checks
    /// and transitions at a DATA's or trailers' end.
    fn peer_ended_stream(&mut self, slot: usize, now: Instant) {
        let timeouts = self.config.timeouts;
        let Some(s) = self.at(slot) else {
            return;
        };
        if !s.peer_ended {
            return;
        }
        // a body with no length ends with the stream
        if let Some(Body::Framed(())) = s.body() {
            s.body_taken(Body::EndDue, false, now, &timeouts);
        }
        // it ended its side owing body its content-length promised
        if let Some(Body::Length(left)) = s.body() {
            if left > 0 {
                self.rst_stream(
                    slot,
                    ErrorCode::ProtocolError,
                    "it ended its side short of the body its content-length promised",
                    now,
                );
                return;
            }
        }
        match s.state {
            State::Open => s.state = State::HalfClosedRemote,
            State::HalfClosedLocal => s.state = State::Closed,
            State::Idle | State::HalfClosedRemote | State::Closed => {}
        }
        let sid = s.sid;
        // both sides ended: over, unless its answer is still going
        let over = s.state == State::Closed && s.we_ended && !s.has_own();
        if over {
            self.close_stream(slot, now, false, None);
            return;
        }
        self.settle_stream(sid, now);
    }

    /// A `WINDOW_UPDATE`'s increment, on `sid` or the connection.
    fn window_update_rx(&mut self, sid: StreamId, inc: u32, now: Instant) {
        let slot = if sid.is_connection() {
            None
        } else {
            let Some(i) = self.slot_of(sid) else {
                if sid.value() > self.highest_sid_opened {
                    self.goaway(ErrorCode::ProtocolError, "alien sid");
                }
                return;
            };
            Some(i)
        };
        let cr = match slot {
            None => self.tx_cr,
            Some(i) => self
                .streams
                .get(i)
                .and_then(Option::as_ref)
                .map_or(0, |s| s.tx_cr),
        };
        if cr.saturating_add(i64::from(inc)) > 0x7fff_ffff {
            match slot {
                Some(i) => self.rst_stream(
                    i,
                    ErrorCode::FlowControlError,
                    "a WINDOW_UPDATE takes its window past the most there is",
                    now,
                ),
                None => self.goaway(ErrorCode::FlowControlError, "Flow control exceeded max"),
            }
            return;
        }
        if inc == 0 {
            self.goaway(ErrorCode::ProtocolError, "Zero length window update");
            return;
        }
        match slot {
            None => self.tx_cr = self.tx_cr.saturating_add(i64::from(inc)),
            Some(i) => {
                if let Some(s) = self.at(i) {
                    s.tx_cr = s.tx_cr.saturating_add(i64::from(inc));
                }
            }
        }
    }

    /// A HEADERS or CONTINUATION ended.
    fn block_frame_end(
        &mut self,
        now: Instant,
        f: &InFrame,
    ) -> Result<Option<(StreamId, Event<'static>)>, Fail> {
        let sid = f.hdr.stream;
        match f.target {
            Target::Sink => {
                if self.continuing.is_some_and(|c| c.sid == sid) {
                    // CONTINUATION still to come
                    return Ok(None);
                }
                let ended = match self.decoder.end_block() {
                    Ok(e) => e,
                    Err(e) => {
                        self.verdict(e);
                        return Ok(None);
                    }
                };
                // trailers on a live stream
                if let Some(i) = self.slot_of(sid) {
                    if ended.list_overflow {
                        self.rst_stream(
                            i,
                            ErrorCode::EnhanceYourCalm,
                            "its trailers are more than a header list may hold",
                            now,
                        );
                        return Ok(None);
                    }
                    self.peer_ended_stream(i, now);
                }
                Ok(None)
            }
            Target::Stream(i) => {
                let whole = self.at(i).is_some_and(|s| s.end_headers);
                if !whole {
                    return Ok(None);
                }
                let ended = match self.decoder.end_block() {
                    Ok(e) => e,
                    Err(e) => {
                        self.verdict(e);
                        return Ok(None);
                    }
                };
                self.dispatch(i, ended, now)
            }
            Target::Ignore | Target::Conn | Target::AwaitAdopt => Ok(None),
        }
    }

    /// The request's block is whole on the stream at `slot`: C's checks
    /// at the end of HEADERS, then the request is given, or answered by
    /// the stream itself.
    fn dispatch(
        &mut self,
        slot: usize,
        ended: hpack::Ended,
        now: Instant,
    ) -> Result<Option<(StreamId, Event<'static>)>, Fail> {
        let timeouts = self.config.timeouts;
        let max_body = self.config.max_body;
        let max_frame = self.peer_max_frame();
        let Some(s) = self.at(slot) else {
            return Ok(None);
        };
        let sid = s.sid;
        let verdict = checks(s, ended, max_body, now, &timeouts);
        match verdict {
            Dispatch::Drop => Err(Fail::Drop("a request's content-length is not one number")),
            Dispatch::Goaway(code, reason) => {
                self.goaway(code, reason);
                Ok(None)
            }
            Dispatch::Rst(code, why) => {
                self.rst_stream(slot, code, why, now);
                Ok(None)
            }
            Dispatch::Status(code, text, why) => {
                npro_core::warn!(
                    in self.cx,
                    "stream {}: request refused: {why}; answering {code}",
                    sid.value()
                );
                if let Some(st) = self.at(slot) {
                    let _ = st.status(code, text, &[], max_frame);
                }
                self.settle_stream(sid, now);
                Ok(None)
            }
            Dispatch::Request => {
                if let Some(st) = self.at(slot) {
                    st.told = true;
                }
                Ok(Some((sid, Event::Request)))
            }
        }
    }

    /// Writes what is owed the peer into `out`, at `now`: the connection's
    /// own frames, oldest first, then, once our SETTINGS ACK has gone,
    /// every stream's composed frames and own payload, then the payload of
    /// the stream `for_stream` names, pulled from `src` into DATA frames
    /// within the peer's credit on the stream and the connection, the
    /// peer's `MAX_FRAME_SIZE` and the room.
    pub fn tx(
        &mut self,
        now: Instant,
        out: &mut [u8],
        src: &mut dyn TxSource,
        for_stream: Option<StreamId>,
    ) -> Tx {
        let mut written = 0usize;
        // the protocol sends, each whole or not at all
        while let Some(p) = self.pps.peek() {
            let room = out.get_mut(written..).unwrap_or_default();
            let Some(n) = self.write_pps(p, room) else {
                break;
            };
            self.pps.pop();
            written = written.saturating_add(n);
            self.pps_done(p, now);
            if let Phase::Closed(_) = self.phase {
                return Tx {
                    written,
                    more: false,
                };
            }
        }
        if !self.pps.is_empty() || !matches!(self.phase, Phase::Established) {
            return Tx {
                written,
                more: !self.pps.is_empty(),
            };
        }
        // every stream's own: composed frames, then a status page's body
        // and an END_STREAM owed, within credit
        for i in 0..MAX_STREAMS {
            let room = out.get_mut(written..).unwrap_or_default();
            if room.is_empty() {
                break;
            }
            let n = self.stream_own_tx(i, room, now);
            written = written.saturating_add(n);
        }
        let target = for_stream.and_then(|sid| self.slot_of(sid));
        #[cfg(feature = "ws")]
        self.ws_own_tx(out, &mut written, target, now);
        // the named stream's payload
        if let Some(i) = target {
            let room = out.get_mut(written..).unwrap_or_default();
            let n = self.stream_payload_tx(i, room, src, now);
            written = written.saturating_add(n);
        }
        Tx {
            written,
            more: self.wants_write(),
        }
    }

    /// Composes `p` into `room`: how much, or `None` if it does not fit.
    fn write_pps(&self, p: Pps, room: &mut [u8]) -> Option<usize> {
        match p {
            Pps::H2c101 => {
                let dst = room.get_mut(..H2C_101.len())?;
                dst.copy_from_slice(H2C_101);
                Some(H2C_101.len())
            }
            Pps::MySettings => settings::write_settings(room, &self.config.settings).ok(),
            Pps::AckSettings => frame::write_settings_ack(room).ok(),
            Pps::Pong(payload) => frame::write_ping(room, true, &payload).ok(),
            Pps::Goaway { code, last, reason } => {
                frame::write_goaway(room, last, code, reason.as_bytes()).ok()
            }
            Pps::RstStream { sid, code } => frame::write_rst_stream(room, sid, code).ok(),
            Pps::WindowUpdate { sid, credit } => frame::write_window_update(room, sid, credit).ok(),
        }
    }

    /// `p`'s bytes are the carrier's: whatever follows from having sent
    /// it, C's `lws_h2_pps_done()`.
    fn pps_done(&mut self, p: Pps, now: Instant) {
        match p {
            Pps::AckSettings => {
                self.ack_queued = false;
                if self.phase == Phase::AwaitSettings {
                    // the end of the preface dance: the upgraded request
                    // of an h2c connection is the first job
                    self.phase = Phase::Established;
                    if self.h2c_due {
                        self.h2c_due = false;
                        self.pending = StreamId::new(1).map(Pending::Request);
                    }
                }
            }
            Pps::Goaway { .. } => {
                // we said goodbye: nothing more goes on this connection,
                // and it closes politely once that has gone
                self.pps.clear();
                self.closed(Close::Shutdown);
                self.end_every_stream(now);
            }
            Pps::RstStream { sid, .. } => {
                // the stream is done with, as C closes the child when its
                // RST_STREAM has gone
                if let Some(i) = self.slot_of(sid) {
                    self.close_stream(i, now, false, None);
                }
            }
            Pps::H2c101 | Pps::MySettings | Pps::Pong(_) | Pps::WindowUpdate { .. } => {}
        }
    }

    /// What the stream at `slot` owes of its own, into `room`: how much.
    fn stream_own_tx(&mut self, slot: usize, room: &mut [u8], now: Instant) -> usize {
        let conn_cr = self.tx_cr;
        let max_frame = self.peer_max_frame();
        let timeouts = self.config.timeouts;
        let Some(s) = self.at(slot) else {
            return 0;
        };
        if s.done.is_some() {
            return 0;
        }
        let mut written = 0usize;
        if s.frames_pending() {
            written = s.drain_frames(room);
            if s.frames_pending() {
                return written;
            }
            // the head went: the answer is watched from now
            if let Some(t) = s.txn_mut() {
                t.sent(0, now, &timeouts);
            }
            let ended_on_headers = s.answered.is_some()
                && s.txn().is_some_and(|t| t.owed() == Some(0))
                && s.own_payload_left() == 0;
            if ended_on_headers {
                self.stream_ended_by_us(slot, now);
                return written;
            }
        }
        let Some(st) = self.at(slot) else {
            return written;
        };
        // a status page's body, as DATA within credit
        if st.own_payload_left() > 0 {
            let room = room.get_mut(written..).unwrap_or_default();
            let cap = data_cap(st.tx_cr, conn_cr, max_frame, room.len());
            if cap == 0 || room.len() < HEADER_LEN {
                return written;
            }
            let (head, body) = room.split_at_mut(HEADER_LEN);
            let n = st.take_own_payload(body.get_mut(..cap).unwrap_or_default());
            let end = st.own_payload_left() == 0;
            if n == 0 || !stream::data_header(head, st.sid, n, end) {
                return written;
            }
            let total = HEADER_LEN.saturating_add(n);
            let n32 = u32::try_from(n).unwrap_or(u32::MAX);
            st.sent = st
                .sent
                .saturating_add(u64::try_from(total).unwrap_or(u64::MAX));
            st.tx_cr = st.tx_cr.saturating_sub(i64::from(n32));
            if let Some(t) = st.txn_mut() {
                t.sent(0, now, &timeouts);
            }
            self.tx_cr = self.tx_cr.saturating_sub(i64::from(n32));
            written = written.saturating_add(total);
            if end {
                self.stream_ended_by_us(slot, now);
            }
            return written;
        }
        // an empty DATA with END_STREAM owed: allowed with no credit
        let owed_end = matches!(st.phase, StreamPhase::Http { end_due: true, .. }) && !st.we_ended;
        if owed_end {
            let room = room.get_mut(written..).unwrap_or_default();
            if room.len() < HEADER_LEN || !stream::data_header(room, st.sid, 0, true) {
                return written;
            }
            st.sent = st
                .sent
                .saturating_add(u64::try_from(HEADER_LEN).unwrap_or(u64::MAX));
            if let StreamPhase::Http { end_due, .. } = &mut st.phase {
                *end_due = false;
            }
            written = written.saturating_add(HEADER_LEN);
            self.stream_ended_by_us(slot, now);
        }
        written
    }

    /// The named stream's payload, pulled from `src` into DATA frames
    /// within credit: how much was written.
    fn stream_payload_tx(
        &mut self,
        slot: usize,
        room: &mut [u8],
        src: &mut dyn TxSource,
        now: Instant,
    ) -> usize {
        let conn_cr = self.tx_cr;
        let max_frame = self.peer_max_frame();
        let timeouts = self.config.timeouts;
        let Some(s) = self.at(slot) else {
            return 0;
        };
        if s.done.is_some() || s.has_own() || s.we_ended {
            return 0;
        }
        #[cfg(feature = "ws")]
        if let StreamPhase::Ws(w) = s.phase {
            return self.ws_payload_tx(slot, w, room, src, now);
        }
        let (cap, owed) = {
            let Some(t) = s.txn() else {
                return 0;
            };
            if !t.is_answered() {
                return 0;
            }
            let cap = data_cap(s.tx_cr, conn_cr, max_frame, room.len());
            (t.payload_cap(cap), t.owed())
        };
        if room.len() < HEADER_LEN {
            return 0;
        }
        let (head, body) = room.split_at_mut(HEADER_LEN);
        // asked even with no room for it, so the source can say its last
        let n = src.fill(body.get_mut(..cap).unwrap_or_default()).min(cap);
        let n64 = u64::try_from(n).unwrap_or(u64::MAX);
        let end = owed.map(|o| o.saturating_sub(n64)) == Some(0);
        if n == 0 && !end {
            return 0;
        }
        if !stream::data_header(head, s.sid, n, end) {
            return 0;
        }
        let total = HEADER_LEN.saturating_add(n);
        let n32 = u32::try_from(n).unwrap_or(u32::MAX);
        s.sent = s
            .sent
            .saturating_add(u64::try_from(total).unwrap_or(u64::MAX));
        s.tx_cr = s.tx_cr.saturating_sub(i64::from(n32));
        if let Some(t) = s.txn_mut() {
            t.sent(n, now, &timeouts);
        }
        self.tx_cr = self.tx_cr.saturating_sub(i64::from(n32));
        if end {
            self.stream_ended_by_us(slot, now);
        }
        total
    }

    /// Our `END_STREAM` went on the stream at `slot`: the state moves as C
    /// moves it after the write, and the stream settles.
    fn stream_ended_by_us(&mut self, slot: usize, now: Instant) {
        let Some(s) = self.at(slot) else {
            return;
        };
        s.we_ended = true;
        match s.state {
            State::Open | State::Idle => s.state = State::HalfClosedLocal,
            State::HalfClosedRemote => s.state = State::Closed,
            State::HalfClosedLocal | State::Closed => {}
        }
        let sid = s.sid;
        let over = s.state == State::Closed && s.settlement() != Settlement::NotYet;
        if over {
            self.close_stream(slot, now, false, None);
            return;
        }
        self.settle_stream(sid, now);
    }
}

/// C's checks on a request's whole block, in C's order, with what each
/// comes to; the stream is left with its request in hand on
/// [`Dispatch::Request`] or [`Dispatch::Status`].
fn checks<S: AsRef<[u8]> + AsMut<[u8]>>(
    s: &mut Stream<S>,
    ended: hpack::Ended,
    max_body: u64,
    now: Instant,
    timeouts: &Timeouts,
) -> Dispatch {
    let mut oversized = ended.oversized;
    // h2 carries the authority in :authority; server code reads Host, and
    // it is aliased rather than copied, so a request that just fits is
    // not refused over a Host the peer never sent
    if !oversized && !s.table.is_present(Token::Host) && s.table.is_present(Token::ColonAuthority) {
        oversized = s.table.alias(Token::Host, Token::ColonAuthority).is_err();
    }
    if s.state == State::Idle {
        s.state = State::Open;
    }
    // the body's framing, from the head: a bad Content-Length fails the
    // connection, as C's parser returns 1
    let cl = if s.table.is_present(Token::ContentLength) {
        match s.table.first(Token::ContentLength).map(content_length) {
            Some(Ok(n)) => Some(n),
            Some(Err(_)) | None => return Dispatch::Drop,
        }
    } else {
        None
    };
    if matches!(s.state, State::HalfClosedRemote | State::Closed) && !s.peer_ended {
        return Dispatch::Goaway(ErrorCode::StreamClosed, "Banning service on CLOSED_REMOTE");
    }
    if s.peer_ended && s.state == State::Open {
        s.state = State::HalfClosedRemote;
    }
    if oversized {
        // the block did not fit and none of it was kept: nothing to
        // check, the stream answers 431
        s.phase = StreamPhase::Http {
            txn: Transaction::new(Body::Over, false, now, timeouts),
            budget: 0,
            end_due: false,
        };
        return Dispatch::Status(
            431,
            b"Oversized headers",
            "a head with more in it than its table takes",
        );
    }
    let t = &s.table;
    if !t.is_present(Token::ColonPath)
        || !t.is_present(Token::ColonMethod)
        || !t.is_present(Token::ColonScheme)
        || t.is_present(Token::ColonStatus)
        || t.is_present(Token::Connection)
    {
        return Dispatch::Goaway(ErrorCode::ProtocolError, "Pseudoheader checks");
    }
    // RFC 9113 8.2.2: connection-specific fields must not be used; a
    // transfer-encoding is the h2 to h1 downgrade smuggling primitive
    if t.is_present(Token::TransferEncoding) {
        return Dispatch::Goaway(ErrorCode::ProtocolError, "Transfer-Encoding in h2 request");
    }
    // ... and so is Upgrade: a ws upgrade on h2 is an extended CONNECT
    // (RFC 8441), never this.  C read it as an h1 ws upgrade wherever it
    // found it, and once routed such a request past the mount its path is
    // in (lws b17a91485); the h2c upgrade's own request, which has it by
    // right, is stream 1's without coming through here
    if t.is_present(Token::Upgrade) {
        return Dispatch::Goaway(ErrorCode::ProtocolError, "Upgrade in h2 request");
    }
    if t.is_present(Token::Te) && t.first(Token::Te) != Some(b"trailers") {
        return Dispatch::Goaway(ErrorCode::ProtocolError, "Illegal TE");
    }
    // RFC 9113 8.3.1: a Host naming another authority than :authority
    // makes the request malformed, a stream error
    if t.is_present(Token::Host)
        && t.is_present(Token::ColonAuthority)
        && t.first(Token::Host) != t.first(Token::ColonAuthority)
    {
        return Dispatch::Rst(
            ErrorCode::ProtocolError,
            "a Host naming another authority than its :authority",
        );
    }
    // :path into the method's own URI token, so the request reads as an
    // h1 one does
    let method = METHODS
        .iter()
        .find(|(_, name)| {
            t.first(Token::ColonMethod)
                .is_some_and(|m| m.eq_ignore_ascii_case(name))
        })
        .map(|(tok, _)| *tok);
    if let Some(tok) = method {
        if s.table.alias(tok, Token::ColonPath).is_err() {
            s.phase = StreamPhase::Http {
                txn: Transaction::new(Body::Over, false, now, timeouts),
                budget: 0,
                end_due: false,
            };
            return Dispatch::Status(
                431,
                b"Oversized headers",
                "a head with more in it than its table takes",
            );
        }
    }
    let head_request = s.table.is_present(Token::HeadUri);
    // C's request body framing, as lws_http_action_gates() runs it for a
    // stream: the refusals are status pages from the stream
    let refusal = gates(&s.table, cl, max_body);
    let body = body_of(s, cl);
    s.phase = StreamPhase::Http {
        txn: Transaction::new(body, head_request, now, timeouts),
        budget: if cl.is_none() { max_body } else { 0 },
        end_due: false,
    };
    if let Some((code, why)) = refusal {
        return Dispatch::Status(code, b"", why);
    }
    // the peer ended its side owing the body its content-length promised
    if s.peer_ended && matches!(body, Body::Length(n) if n > 0) {
        return Dispatch::Rst(
            ErrorCode::ProtocolError,
            "it ended its side short of the body its content-length promised",
        );
    }
    Dispatch::Request
}

/// C's `lws_http_action_gates()` for a stream's request: the status it
/// is refused with, if it is, and what it had that it may not, for the
/// log.
fn gates<S: AsRef<[u8]> + AsMut<[u8]>>(
    tbl: &HeaderTable<S>,
    cl: Option<u64>,
    max_body: u64,
) -> Option<(u16, &'static str)> {
    if tbl.fragments(Token::Host).nth(1).is_some() {
        Some((400, "more than one Host"))
    } else if tbl.is_present(Token::Expect)
        && tbl
            .first(Token::Expect)
            .is_none_or(|e| !e.eq_ignore_ascii_case(b"100-continue"))
    {
        Some((417, "an Expect that is not 100-continue"))
    } else if tbl.fragments(Token::ContentLength).nth(1).is_some() {
        Some((400, "more than one content-length"))
    } else if cl.is_some_and(|n| n > max_body) {
        Some((413, "a body longer than is taken"))
    } else {
        None
    }
}

/// The request methods, each with the token holding its target: C's
/// `method_names[]` and `method_index[]`.
const METHODS: [(Token, &[u8]); 8] = [
    (Token::GetUri, b"GET"),
    (Token::PostUri, b"POST"),
    (Token::OptionsUri, b"OPTIONS"),
    (Token::PutUri, b"PUT"),
    (Token::PatchUri, b"PATCH"),
    (Token::DeleteUri, b"DELETE"),
    (Token::Connect, b"CONNECT"),
    (Token::HeadUri, b"HEAD"),
];

/// The body a request has, from its head and the peer's `END_STREAM`: C's
/// `lws_http_request_body_framing()` for a stream, where a body with no
/// Content-Length is read until the stream ends, bounded by the body
/// limit.
fn body_of<S: AsRef<[u8]> + AsMut<[u8]>>(s: &Stream<S>, cl: Option<u64>) -> Body<()> {
    match cl {
        Some(0) => {
            if s.peer_ended {
                Body::EndDue
            } else {
                // no body, but the peer has not ended its side: that is
                // still awaited
                Body::Framed(())
            }
        }
        Some(n) => Body::Length(n),
        None => {
            if s.peer_ended {
                let has_body = [Token::PostUri, Token::PutUri, Token::PatchUri]
                    .iter()
                    .any(|m| s.table.is_present(*m));
                if has_body { Body::EndDue } else { Body::Over }
            } else {
                Body::Framed(())
            }
        }
    }
}

/// How much DATA payload may go now: within the stream's credit, the
/// connection's, the peer's frame size and the room after a header.
fn data_cap(stream_cr: i64, conn_cr: i64, max_frame: u32, room: usize) -> usize {
    let cr = stream_cr.min(conn_cr).max(0);
    let cr = usize::try_from(cr).unwrap_or(usize::MAX);
    let mf = usize::try_from(max_frame).unwrap_or(usize::MAX);
    cr.min(mf).min(room.saturating_sub(HEADER_LEN))
}

/// The earlier of two deadlines, if either.
fn earliest(a: Option<Instant>, b: Option<Instant>) -> Option<Instant> {
    match (a, b) {
        (Some(x), Some(y)) => Some(if x <= y { x } else { y }),
        (Some(x), None) | (None, Some(x)) => Some(x),
        (None, None) => None,
    }
}

#[cfg(test)]
mod tests;
