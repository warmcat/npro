//! One h2 server connection and its streams, sans-IO: what a server
//! makes of the connection `crate::conn` keeps for either end (C's
//! `lws_h2_parser()`, its frame and end-of-frame handling, the protocol
//! sends), which is the streams the peer opens, C's checks on a request's
//! block, and the per-stream transaction and its answer.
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

use crate::conn::pps::Pps;
use crate::conn::stream::data_header;
use crate::conn::{
    Conn, Continuing, Fail, FrameState, Hooks, Phase, Piece, Raw, Role, TableSize, Target, Took,
    data_cap,
};
use crate::frame::{self, ErrorCode, Flags, HEADER_LEN, Header, StreamId};
use crate::hpack::{self, Block};
use crate::settings::{self, Id, Settings};
use stream::{Phase as StreamPhase, Serving, Stream};

pub use crate::conn::pps::MAX_PENDING;
pub use crate::conn::stream::State;
#[cfg(feature = "ws")]
pub use crate::conn::ws::MAX_WS_STREAMS;
pub use crate::conn::{MAX_STREAMS, RECENT_CLOSED, ResetLimit, STREAM_RX_CREDIT, Tx};
pub use stream::{Closed, MIN_OUT, RespondError};
#[cfg(feature = "ws")]
pub use ws::AcceptWsError;

/// The most streams that may hold storage while still waiting on the
/// peer for more of their request: C's `max_http_header_pool_per_mux`, 8.
/// A new such stream past it is refused, `RST_STREAM` `REFUSED_STREAM`, which
/// tells the peer it is safe to retry (G-028).
pub const MAX_WAITING: usize = 8;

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
    /// The connection, as a server has it.
    c: Conn<S, AsServer>,
}

/// What a server keeps of its connection, beyond what either end does.
#[derive(Clone, Copy, Debug)]
pub(crate) struct AsServer {
    config: Config,
    /// A stream the peer opened, waiting for the host.
    opening: Option<Opening>,
    pending: Option<Pending>,
    /// The keep-alive idle deadline, renewed by what the peer sends.
    idle_until: Option<Instant>,
    /// The h2c upgrade's stream 1 is yet to be dispatched.
    h2c_due: bool,
}

impl Role for AsServer {
    type Stream = Serving;
    type Told = Event<'static>;
    #[cfg(feature = "ws")]
    type Ws = npro_ws::conn::AsServer;
}

impl<S: AsRef<[u8]> + AsMut<[u8]>> Hooks<S> for AsServer {
    fn peer_spoke(c: &mut Conn<S, Self>, now: Instant) {
        c.renew_idle(now);
    }

    fn idle_until(c: &Conn<S, Self>) -> Option<Instant> {
        c.role.idle_until
    }

    fn idle_passed(c: &Conn<S, Self>) {
        let kept = c.role.config.timeouts.keepalive.map_or(0, |k| k.as_secs());
        // with nothing going on it is how connections end; with
        // streams live, they are lost to it
        if c.streams.iter().flatten().any(|s| s.done.is_none()) {
            npro_core::warn!(
                in c.cx,
                "nothing came from the peer for the {kept}s it is kept alive: closing, its streams with it"
            );
        } else {
            npro_core::debug!(
                in c.cx,
                "nothing came from the peer for the {kept}s it is kept alive: closing"
            );
        }
    }

    fn closing(c: &mut Conn<S, Self>) {
        c.role.pending = None;
    }

    fn pending(c: &mut Conn<S, Self>) -> Option<(StreamId, Self::Told)> {
        c.pending_event()
    }

    fn rx_pending(c: &Conn<S, Self>) -> bool {
        c.role.pending.is_some()
            || c.streams.iter().flatten().any(|s| {
                s.done.is_none()
                    && s.txn()
                        .is_some_and(|t| matches!(t.body(), Body::EndDue) && t.gives_body())
            })
    }

    fn told_late(c: &mut Conn<S, Self>, sid: StreamId, told: Self::Told) {
        if matches!(told, Event::Request) {
            c.role.pending = Some(Pending::Request(sid));
        }
    }

    fn headers(
        c: &mut Conn<S, Self>,
        hdr: Header,
        slot: Option<usize>,
    ) -> Option<(StreamId, Self::Told)> {
        c.headers_opening(hdr, slot)
    }

    fn block_end(
        c: &mut Conn<S, Self>,
        slot: usize,
        ended: hpack::Ended,
        now: Instant,
    ) -> Result<Option<(StreamId, Self::Told)>, Fail> {
        c.dispatch(slot, ended, now)
    }

    fn data(c: &mut Conn<S, Self>, slot: usize, piece: Piece, now: Instant) -> Took {
        c.data_taken(slot, piece, now)
    }

    fn peer_ended(c: &mut Conn<S, Self>, slot: usize, now: Instant) {
        c.peer_ended_stream(slot, now);
    }

    fn we_ended(c: &mut Conn<S, Self>, slot: usize, now: Instant) {
        let Some(s) = c.at(slot) else {
            return;
        };
        let sid = s.sid;
        let over = s.state == State::Closed && s.settlement() != Settlement::NotYet;
        if over {
            c.close_stream(slot, now, false, None);
            return;
        }
        c.settle_stream(sid, now);
    }

    fn established(c: &mut Conn<S, Self>) {
        // the end of the preface dance: the upgraded request of an h2c
        // connection is the first job
        if c.role.h2c_due {
            c.role.h2c_due = false;
            c.role.pending = StreamId::new(1).map(Pending::Request);
        }
    }

    fn close_rst(s: &Stream<S>, abandoned: bool, quiet: bool) -> Option<ErrorCode> {
        let rst = if quiet {
            None
        } else {
            stream::close_rst(s.we_ended, s.peer_ended, s.state, abandoned)
        };
        #[cfg(feature = "ws")]
        let rst = if s.role.ws_refused && !matches!(s.state, State::Closed) {
            // RFC 8441 5: the peer knows the stream was never processed
            Some(ErrorCode::RefusedStream)
        } else {
            rst
        };
        rst
    }

    fn stream_owes(s: &Stream<S>) -> bool {
        s.has_own() || matches!(s.role.phase, StreamPhase::Http { end_due: true, .. })
    }

    fn stream_deadline(s: &Stream<S>) -> Option<Instant> {
        s.next_deadline()
    }

    fn stream_overdue(c: &Conn<S, Self>, slot: usize) {
        let timeouts = c.role.config.timeouts;
        if let Some((sid, Some(what))) = c
            .streams
            .get(slot)
            .and_then(Option::as_ref)
            .map(|s| (s.sid, s.txn().and_then(|t| t.overdue(&timeouts))))
        {
            npro_core::warn!(in c.cx, "stream {}: {what}: reset", sid.value());
        }
    }

    fn own_tx(c: &mut Conn<S, Self>, slot: usize, room: &mut [u8], now: Instant) -> usize {
        c.stream_own_tx(slot, room, now)
    }

    fn payload_tx(
        c: &mut Conn<S, Self>,
        slot: usize,
        room: &mut [u8],
        src: &mut dyn TxSource,
        now: Instant,
    ) -> usize {
        c.stream_payload_tx(slot, room, src, now)
    }

    #[cfg(feature = "ws")]
    fn ws_index(s: &Stream<S>) -> Option<usize> {
        match s.role.phase {
            StreamPhase::Ws(w) => Some(w),
            StreamPhase::Headers | StreamPhase::Http { .. } => None,
        }
    }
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
            i64::from(s.c.peer.get(Id::InitialWindowSize)),
            i64::from(config.settings.get(Id::InitialWindowSize)),
            Serving::new(),
        );
        st.peer_ended = true;
        st.end_headers = true;
        // the request came whole, with no body (the h1 handshake refused
        // one): its transaction waits for the ACK to go
        let head_request = st.table.is_present(Token::HeadUri);
        st.role.phase = StreamPhase::Http {
            txn: Transaction::new(Body::Over, head_request, now, &config.timeouts),
            budget: 0,
            end_due: false,
        };
        s.c.highest_sid_opened = 1;
        s.c.highest_sid = 3;
        s.c.role.h2c_due = true;
        if let Some(slot) = s.c.streams.first_mut() {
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
        let role = AsServer {
            config,
            opening: None,
            pending: None,
            idle_until: config.timeouts.keepalive.map(|k| now.saturating_add(k)),
            h2c_due: false,
        };
        let mut c = Conn::new(
            table,
            config.settings,
            config.reset_limit,
            peer,
            Phase::AwaitPreface { at: 0 },
            role,
        )
        .map_err(|(TableSize, table)| (NewError::TableSize, table))?;
        if h2c_101 {
            // the queue is empty: it fits
            let _ = c.pps.push(Pps::H2c101);
        }
        Ok(Self { c })
    }

    /// What happens to the connection is said to `cx` from here
    /// ([`npro_core::log`](mod@npro_core::log)): what the peer sent that
    /// h2 does not allow and the GOAWAY or reset it was answered with, a
    /// stream whose deadline passed, the peer's own GOAWAY.  Until then
    /// nothing is said.
    pub const fn set_log(&mut self, cx: Cx) {
        self.c.set_log(cx);
    }

    /// The dynamic table's storage back, the connection being done with.
    /// Streams not yet taken ([`Server::take_closed`]) go with it.
    #[must_use]
    pub fn into_storage(self) -> S {
        self.c.into_storage()
    }

    /// The settings the peer sent, the RFC's defaults where it said
    /// nothing.
    #[must_use]
    pub const fn peer_settings(&self) -> &Settings {
        self.c.peer_settings()
    }

    /// What the connection asks of its carrier, once it is done with.
    #[must_use]
    pub const fn close(&self) -> Option<Close> {
        self.c.close()
    }

    /// Whether the connection has something of its own, or of a stream's,
    /// to write: the queued frames, a stream's composed answer or own
    /// payload, a stream's `END_STREAM` owed.
    #[must_use]
    pub fn wants_write(&self) -> bool {
        self.c.wants_write()
    }

    /// Whether [`Server::rx`] has something to give without more input:
    /// the end of a body that came with the bytes already taken, the end
    /// of a frame a host's adoption completed, or the h2c upgrade's
    /// request once our ACK has gone.  A caller that hands in input only
    /// as it arrives must call `rx` again, with none, while this holds.
    #[must_use]
    pub fn rx_pending(&self) -> bool {
        self.c.rx_pending()
    }

    /// When the connection next needs [`Server::deadline_passed`], if it
    /// is waiting on anything: the keep-alive idle, and each stream's
    /// transaction.
    #[must_use]
    pub fn next_deadline(&self) -> Option<Instant> {
        self.c.next_deadline()
    }

    /// Tells the connection it is `now`, which may be past its
    /// [`Server::next_deadline`]: an idle connection closes, with no
    /// GOAWAY, as C's keep-alive timeout closes it; a stream past its
    /// transaction's deadline is dropped, `RST_STREAM` CANCEL, as C closes
    /// the stream.
    pub fn deadline_passed(&mut self, now: Instant) {
        self.c.deadline_passed(now);
    }

    /// The application drops the connection: nothing more is written, and
    /// it asks to be aborted, as C closes a connection whose user returned
    /// -1.  Every stream is over.
    pub fn abort(&mut self, now: Instant) {
        self.c.abort(now);
    }

    /// The peer closed its side, at `now`: C's zero-length rx, which its
    /// h2 server answers by closing.  Every stream is over.
    pub fn rx_closed(&mut self, now: Instant) {
        self.c.rx_closed(now);
    }

    /// A stream that is over, with its storage: `None` once none is.
    /// Ask after every call that could end one, as C closes a stream at
    /// any of them.
    pub fn take_closed(&mut self) -> Option<(Closed, Storage<S>)> {
        let s = self.c.take_over()?;
        let closed = Closed {
            stream: s.sid,
            by_peer: s.done?.by_peer,
            answered: s.role.answered,
            sent: s.sent,
            told: s.role.told,
        };
        Some((closed, s.into_storage()))
    }

    /// The request in hand on the stream, its headers: `:method`,
    /// `:path` and the rest as C's ah has them, `Host` aliased to
    /// `:authority` if none came, and the method's own URI token aliased
    /// to `:path`, so it reads as an h1 request's does.
    #[must_use]
    pub fn request(&self, sid: StreamId) -> Option<&HeaderTable<S>> {
        self.c.request(sid)
    }

    /// Whether a request is in hand on the stream and not yet answered.
    #[must_use]
    pub fn is_awaiting_answer(&self, sid: StreamId) -> bool {
        self.c.is_awaiting_answer(sid)
    }

    /// The status the stream's request was answered with, if it was:
    /// the last composed for it, for the access log.
    #[must_use]
    pub fn answered(&self, sid: StreamId) -> Option<u16> {
        self.c.answered(sid)
    }

    /// How many bytes the connection wrote for the stream so far.
    #[must_use]
    pub fn sent(&self, sid: StreamId) -> Option<u64> {
        self.c.sent(sid)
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
        self.c.takes_payload(sid, room)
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
        self.c.respond(sid, r)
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
        self.c.status(sid, now, code, headers)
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
        self.c.redirect(sid, now, code, location, headers)
    }

    /// The application may take `d` from `now` to begin its answer on
    /// the stream, instead of [`Timeouts::content`]: see
    /// [`Transaction::answer_within`].
    pub fn answer_within(&mut self, sid: StreamId, now: Instant, d: Duration) {
        self.c.answer_within(sid, now, d);
    }

    /// The application is done with the stream's transaction, at `now`:
    /// C's `lws_http_transaction_completed()` on a stream.  Once the
    /// answer has gone, the stream ends: with an empty DATA carrying
    /// `END_STREAM` if the answer gave no length, and `RST_STREAM` `NO_ERROR` if
    /// the peer had not ended its side.
    pub fn complete(&mut self, sid: StreamId, now: Instant) {
        self.c.complete(sid, now);
    }

    /// The application drops the stream, at `now`: nothing more is
    /// written for it, and the peer is told with `RST_STREAM` CANCEL, as C
    /// closes a stream whose user returned -1.
    pub fn abort_stream(&mut self, sid: StreamId, now: Instant) {
        self.c.abort_stream(sid, now);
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
        self.c.adopt(storage, now)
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
        self.c.refuse(now)
    }

    /// Takes bytes from the peer, at `now`: see [`Event`].  Nothing of
    /// `input` is changed; `out` is for a role that inflates into it, and
    /// is not used.
    pub fn rx<'a>(&mut self, now: Instant, input: &'a mut [u8], out: &'a mut [u8]) -> Rx<'a> {
        let r = self.c.rx(now, input, out);
        Rx {
            consumed: r.consumed,
            event: r.event.map(|(sid, e)| {
                let e = match e {
                    Raw::Told(told) => told,
                    Raw::Body(piece) => Event::Body(piece),
                    #[cfg(feature = "ws")]
                    Raw::Ws(e) => Event::Ws(e),
                };
                (sid, e)
            }),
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
        self.c.tx(now, out, src, for_stream)
    }
}

impl<S: AsRef<[u8]> + AsMut<[u8]>> Conn<S, AsServer> {
    /// How many hold storage while waiting on the peer.
    fn waiting_count(&self) -> usize {
        self.streams
            .iter()
            .flatten()
            .filter(|s| s.done.is_none() && s.waits_on_peer())
            .count()
    }

    /// [`Server::request`].
    fn request(&self, sid: StreamId) -> Option<&HeaderTable<S>> {
        let s = self.stream(sid)?;
        match s.role.phase {
            StreamPhase::Http { .. } => Some(&s.table),
            StreamPhase::Headers => None,
            #[cfg(feature = "ws")]
            StreamPhase::Ws(_) => Some(&s.table),
        }
    }

    /// [`Server::is_awaiting_answer`].
    fn is_awaiting_answer(&self, sid: StreamId) -> bool {
        self.stream(sid)
            .and_then(Stream::txn)
            .is_some_and(Transaction::is_awaiting_answer)
    }

    /// [`Server::answered`].
    fn answered(&self, sid: StreamId) -> Option<u16> {
        self.stream(sid)?.role.answered
    }

    /// [`Server::sent`].
    fn sent(&self, sid: StreamId) -> Option<u64> {
        Some(self.stream(sid)?.sent)
    }

    /// [`Server::takes_payload`].
    fn takes_payload(&self, sid: StreamId, room: usize) -> bool {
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
        match &s.role.phase {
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

    /// [`Server::respond`].
    fn respond(&mut self, sid: StreamId, r: &Response<'_>) -> Result<(), RespondError> {
        let max = self.peer_max_frame();
        let s = self.stream_mut(sid).ok_or(RespondError::NotNow)?;
        s.respond(r, max)
    }

    /// [`Server::status`].
    fn status(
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

    /// [`Server::redirect`].
    fn redirect(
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

    /// [`Server::answer_within`].
    fn answer_within(&mut self, sid: StreamId, now: Instant, d: Duration) {
        if let Some(t) = self.stream_mut(sid).and_then(Stream::txn_mut) {
            t.answer_within(now, d);
        }
    }

    /// [`Server::complete`].
    fn complete(&mut self, sid: StreamId, now: Instant) {
        if let Some(s) = self.stream_mut(sid) {
            let we_ended = s.we_ended;
            if let StreamPhase::Http { txn, end_due, .. } = &mut s.role.phase {
                txn.complete();
                if txn.is_answered() && txn.owed().is_none() && !we_ended {
                    *end_due = true;
                }
            }
        }
        self.settle_stream(sid, now);
    }

    /// [`Server::adopt`].
    fn adopt(&mut self, storage: Storage<S>, now: Instant) -> Result<(), (NotNow, Storage<S>)> {
        let Some(o) = self.role.opening else {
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
        self.role.opening = None;
        let mut st = Stream::new(
            o.sid,
            State::Idle,
            table,
            storage.out,
            i64::from(self.peer.get(Id::InitialWindowSize)),
            i64::from(self.settings.get(Id::InitialWindowSize)),
            Serving::new(),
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

    /// [`Server::refuse`].
    fn refuse(&mut self, now: Instant) -> Result<(), NotNow> {
        let o = self.role.opening.take().ok_or(NotNow)?;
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
            Ok(Some((sid, Event::Request))) => self.role.pending = Some(Pending::Request(sid)),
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
        self.role.idle_until = self
            .role
            .config
            .timeouts
            .keepalive
            .map(|k| now.saturating_add(k));
    }

    /// Something to tell before any input: see [`Pending`], and a body
    /// whose end is due.
    fn pending_event(&mut self) -> Option<(StreamId, Event<'static>)> {
        if let Some(Pending::Request(sid)) = self.role.pending.take() {
            if let Some(s) = self.stream_mut(sid) {
                s.role.told = true;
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

    /// The peer's `END_STREAM` is in on the stream at `slot`: C's checks
    /// and transitions at a DATA's or trailers' end.
    fn peer_ended_stream(&mut self, slot: usize, now: Instant) {
        let timeouts = self.role.config.timeouts;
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

    /// The request's block is whole on the stream at `slot`: C's checks
    /// at the end of HEADERS, then the request is given, or answered by
    /// the stream itself.
    fn dispatch(
        &mut self,
        slot: usize,
        ended: hpack::Ended,
        now: Instant,
    ) -> Result<Option<(StreamId, Event<'static>)>, Fail> {
        let timeouts = self.role.config.timeouts;
        let max_body = self.role.config.max_body;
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
                    st.role.told = true;
                }
                Ok(Some((sid, Event::Request)))
            }
        }
    }

    /// What the stream at `slot` owes of its own, into `room`: how much.
    fn stream_own_tx(&mut self, slot: usize, room: &mut [u8], now: Instant) -> usize {
        let conn_cr = self.tx_cr;
        let max_frame = self.peer_max_frame();
        let timeouts = self.role.config.timeouts;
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
            let ended_on_headers = s.role.answered.is_some()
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
            if n == 0 || !data_header(head, st.sid, n, end) {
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
        let owed_end =
            matches!(st.role.phase, StreamPhase::Http { end_due: true, .. }) && !st.we_ended;
        if owed_end {
            let room = room.get_mut(written..).unwrap_or_default();
            if room.len() < HEADER_LEN || !data_header(room, st.sid, 0, true) {
                return written;
            }
            st.sent = st
                .sent
                .saturating_add(u64::try_from(HEADER_LEN).unwrap_or(u64::MAX));
            if let StreamPhase::Http { end_due, .. } = &mut st.role.phase {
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
        let timeouts = self.role.config.timeouts;
        let Some(s) = self.at(slot) else {
            return 0;
        };
        if s.done.is_some() || s.has_own() || s.we_ended {
            return 0;
        }
        #[cfg(feature = "ws")]
        if let StreamPhase::Ws(w) = s.role.phase {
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
        if !data_header(head, s.sid, n, end) {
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

    /// A HEADERS frame's header, on a live stream or none: a new stream,
    /// or trailers on one.
    fn headers_opening(
        &mut self,
        hdr: Header,
        slot: Option<usize>,
    ) -> Option<(StreamId, Event<'static>)> {
        let sid = hdr.stream;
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
        let limit =
            usize::try_from(self.settings.get(Id::MaxConcurrentStreams)).unwrap_or(MAX_STREAMS);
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
        self.role.opening = Some(Opening {
            slot: free,
            ..opening
        });
        self.set_target(Target::AwaitAdopt);
        Some((sid, Event::StreamOpened))
    }

    /// What the stream at `slot` makes of a piece of its request's body,
    /// its transaction told of it if it is taken.
    fn data_taken(&mut self, slot: usize, piece: Piece, now: Instant) -> Took {
        let timeouts = self.role.config.timeouts;
        let Some(s) = self.at(slot) else {
            return Took::Dropped;
        };
        let (gives, body) = match &mut s.role.phase {
            // DATA before its request was whole: the state table
            // refused it at the header
            StreamPhase::Headers => return Took::Dropped,
            // a ws stream's DATA went to the ws connection
            #[cfg(feature = "ws")]
            StreamPhase::Ws(_) => return Took::Dropped,
            StreamPhase::Http { txn, budget, .. } => match txn.body() {
                // a request whose body is over has no more of it (RFC
                // 9113 8.1.1)
                Body::Over | Body::EndDue => return Took::Goaway("DATA after the request body"),
                Body::Length(left) => {
                    if u64::from(piece.left_in_frame) > left {
                        return Took::Goaway("More rx than content_length told");
                    }
                    let rest = left.saturating_sub(piece.len);
                    (
                        txn.gives_body(),
                        if rest == 0 {
                            Body::EndDue
                        } else {
                            Body::Length(rest)
                        },
                    )
                }
                Body::Framed(()) => {
                    if piece.len > *budget {
                        return Took::Goaway("More rx than content_length told");
                    }
                    *budget = budget.saturating_sub(piece.len);
                    (
                        txn.gives_body(),
                        if piece.ends_stream {
                            Body::EndDue
                        } else {
                            Body::Framed(())
                        },
                    )
                }
            },
        };
        s.body_taken(body, true, now, &timeouts);
        Took::Taken { gives }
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
        s.role.phase = StreamPhase::Http {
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
            s.role.phase = StreamPhase::Http {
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
    s.role.phase = StreamPhase::Http {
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

#[cfg(test)]
mod tests;
