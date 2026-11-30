//! One h2 connection and its streams, whichever end of it we are: C's
//! `lws_h2_parser()`, its frame and end-of-frame handling, the protocol
//! sends and the credit each way, sans-IO.
//!
//! C has one parser for a server's connections and a client's, with the
//! role asked at the points where they differ, and so has the port:
//! [`Conn`] is the frames, SETTINGS, the header blocks and their
//! CONTINUATIONs, flow control, the queued sends and each stream's h2
//! state, and a [`Role`], with its [`Hooks`], is what an end makes of them: which streams may
//! begin and how, what a whole header block comes to, whose a body is,
//! what a stream owes and when it is over.  [`crate::server::Server`] is
//! a `Conn` with the server's role; a client's is the same `Conn` with
//! its own.  A fix to how frames are taken is then made once.
//!
//! Nothing here is public: an end's own type is, and says what it does.

pub(crate) mod pps;
pub(crate) mod stream;
#[cfg(feature = "ws")]
pub(crate) mod ws;

use core::fmt::Debug;
use core::time::Duration;

use npro_core::close::Close;
use npro_core::log::Cx;
use npro_core::time::Instant;
use npro_h1::server::TxSource;

use crate::ConnError;
use crate::frame::{
    self, ErrorCode, Fixed, Flags, FrameType, HEADER_LEN, Header, HeaderBytes, Kind, StreamId,
};
use crate::hpack::{self, Block, Decoder};
use crate::settings::{self, Applied, Entry, Id, Settings};
use pps::{Pps, Queue};
use stream::{Over, State, Stream};

/// An end of the connection: what it keeps, of the connection in itself
/// and of each stream in [`Role::Stream`].
pub(crate) trait Role: Sized + Clone + Debug {
    /// The role's part of a stream: what it carries.
    type Stream: Clone + Debug;
    /// What it tells its host of, apart from the bytes of a body.
    type Told: Copy + Debug + PartialEq + Eq;
    /// Which end of a ws connection a stream of it carries.
    #[cfg(feature = "ws")]
    type Ws: npro_ws::conn::Role + Clone + Debug;
}

/// What an end of the connection makes of what the frames bring: C's
/// `lwsi_role_client()` and `lwsi_role_server()` branches, each a
/// function here.  They are given the connection, since what they decide
/// is acted on with its own means: a GOAWAY, a reset, a queued frame.
pub(crate) trait Hooks<S>: Role {
    /// A frame came from the peer, at `now`.
    fn peer_spoke(c: &mut Conn<S, Self>, now: Instant);
    /// When the connection is done with for want of anything going on.
    fn idle_until(c: &Conn<S, Self>) -> Option<Instant>;
    /// That time has come, and the connection closes: said to the log.
    fn idle_passed(c: &Conn<S, Self>);
    /// The connection is closed: what waited to be told is not.
    fn closing(c: &mut Conn<S, Self>);
    /// Something to tell before any input is taken.
    fn pending(c: &mut Conn<S, Self>) -> Option<(StreamId, Self::Told)>;
    /// Whether there is, or will be with no more input.
    fn rx_pending(c: &Conn<S, Self>) -> bool;
    /// What the end of a frame had to tell, when the call that reached it
    /// had something else to return: kept for [`Hooks::pending`].
    fn told_late(c: &mut Conn<S, Self>, sid: StreamId, told: Self::Told);
    /// A HEADERS frame's header, on the live stream at `slot` or on none:
    /// the frame's target is the role's to set.
    fn headers(
        c: &mut Conn<S, Self>,
        hdr: Header,
        slot: Option<usize>,
    ) -> Option<(StreamId, Self::Told)>;
    /// The header block decoded into the stream at `slot` is whole.
    ///
    /// # Errors
    ///
    /// [`Fail`], and the connection is dropped.
    fn block_end(
        c: &mut Conn<S, Self>,
        slot: usize,
        ended: hpack::Ended,
        now: Instant,
    ) -> Result<Option<(StreamId, Self::Told)>, Fail>;
    /// A piece of a DATA frame's body for the stream at `slot`.
    fn data(c: &mut Conn<S, Self>, slot: usize, piece: Piece, now: Instant) -> Took;
    /// The peer's `END_STREAM` is in on the stream at `slot`.
    fn peer_ended(c: &mut Conn<S, Self>, slot: usize, now: Instant);
    /// Ours has gone on it, and its state has moved.
    fn we_ended(c: &mut Conn<S, Self>, slot: usize, now: Instant);
    /// Our ACK of the peer's SETTINGS has gone: streams may write.
    fn established(c: &mut Conn<S, Self>);
    /// The code the close path resets the stream with, if any; `quiet`
    /// when the peer reset it or the connection is gone.
    fn close_rst(s: &Stream<S, Self::Stream>, abandoned: bool, quiet: bool) -> Option<ErrorCode>;
    /// Whether the stream has something to write beyond its composed
    /// frames.
    fn stream_owes(s: &Stream<S, Self::Stream>) -> bool;
    /// When what the stream carries next needs telling the time.
    fn stream_deadline(s: &Stream<S, Self::Stream>) -> Option<Instant>;
    /// That time has come, and the stream is reset: said to the log.
    fn stream_overdue(c: &Conn<S, Self>, slot: usize);
    /// Writes what the stream at `slot` owes of its own: how much.
    fn own_tx(c: &mut Conn<S, Self>, slot: usize, room: &mut [u8], now: Instant) -> usize;
    /// Writes the payload of the stream at `slot`, pulled from `src`: how
    /// much.
    fn payload_tx(
        c: &mut Conn<S, Self>,
        slot: usize,
        room: &mut [u8],
        src: &mut dyn TxSource,
        now: Instant,
    ) -> usize;
    /// The ws table's index of the ws connection the stream carries.
    #[cfg(feature = "ws")]
    fn ws_index(s: &Stream<S, Self::Stream>) -> Option<usize>;
}

/// A piece of a DATA frame's body, for [`Hooks::data`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Piece {
    /// How much of the frame's body is still to come, this piece
    /// included.
    pub(crate) left_in_frame: u32,
    /// How long the piece is.
    pub(crate) len: u64,
    /// The piece is the last of a frame with `END_STREAM`.
    pub(crate) ends_stream: bool,
}

/// What [`Conn::rx`] took, before an end puts it in its own words.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct RawRx<'a, T> {
    /// How many bytes it took.
    pub(crate) consumed: usize,
    /// What they were, and on which stream.
    pub(crate) event: Option<(StreamId, Raw<'a, T>)>,
}

/// What the peer's bytes were.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Raw<'a, T> {
    /// What the role says of them.
    Told(T),
    /// A piece of the stream's body, the application's.
    Body(&'a [u8]),
    /// What the ws connection the stream carries made of them.
    #[cfg(feature = "ws")]
    Ws(npro_ws::conn::Event<'a>),
}

impl<T> RawRx<'_, T> {
    /// `consumed` bytes that came to what the role tells, if anything.
    fn told(consumed: usize, told: Option<(StreamId, T)>) -> Self {
        Self {
            consumed,
            event: told.map(|(sid, t)| (sid, Raw::Told(t))),
        }
    }
}

/// The dynamic table's storage is not the length of the advertised
/// `HEADER_TABLE_SIZE`, or longer than a table may be: [`Conn::new`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct TableSize;

/// The most streams a connection holds at once: the stock
/// `MAX_CONCURRENT_STREAMS`, which what an end advertises may not exceed.
pub const MAX_STREAMS: usize = 24;

/// How many recently closed streams are remembered, whose late HEADERS
/// are decoded into nothing rather than refused: C's
/// `LWS_H2_RECENT_CLOSED`.
pub const RECENT_CLOSED: usize = 8;

/// The credit a new stream is given, on it and on the connection: C's
/// `LWS_H2_STREAM_RX_CREDIT`.
pub const STREAM_RX_CREDIT: u32 = 4 * 65536;

/// How much a stream's credit is replenished by, over what it took, once
/// what is left falls to that: C's `n + 65536`.
pub(crate) const REPLENISH: u32 = 65536;

/// The most CONTINUATION frames one block may take: C's 64.
pub(crate) const MAX_CONTINUATIONS: u8 = 64;

/// The connection preface the peer sends (RFC 9113 3.4).
pub(crate) const PREFACE: &[u8; 24] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";

/// C's answer to an h2c upgrade, which goes before anything of h2's.
pub(crate) const H2C_101: &[u8] =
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

/// What [`Server::tx`](crate::server::Server::tx) wrote.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Tx {
    /// How many bytes of the buffer it used.
    pub written: usize,
    /// Whether it has more of the connection's own to write now, or of
    /// some stream's.
    pub more: bool,
}

/// Where the connection is: C's carrier states for h2.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Phase {
    /// The peer's preface, this far in, which only a server awaits:
    /// `H2_AWAIT_PREFACE`.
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
pub(crate) enum Target {
    /// Taken and dropped: an unknown type, or anything after a verdict.
    Ignore,
    /// The connection's own.
    Conn,
    /// A stream's, by slot.
    Stream(usize),
    /// A header block decoded into nothing: for a stream that is gone,
    /// refused, or trailers.
    Sink,
    /// A HEADERS the role holds until its host has said whose it is.
    AwaitAdopt,
}

/// A fixed payload gathered a byte at a time, up to eight: SETTINGS
/// entries, a `RST_STREAM`'s code, a `WINDOW_UPDATE`'s increment, a PRIORITY,
/// a PING's payload.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Gather {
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
pub(crate) struct InFrame {
    pub(crate) hdr: Header,
    /// Payload bytes taken.
    pub(crate) count: u32,
    /// Of them, the pad length byte and the priority preamble.
    pub(crate) preamble: u32,
    pub(crate) padding: u8,
    pub(crate) pad_taken: bool,
    /// The HEADERS PRIORITY preamble, gathered.
    pub(crate) priority: Fixed<5>,
    pub(crate) priority_done: bool,
    pub(crate) target: Target,
    pub(crate) fixed: Gather,
}

impl InFrame {
    pub(crate) const fn new(hdr: Header) -> Self {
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
pub(crate) enum FrameState {
    Header(HeaderBytes),
    Payload(InFrame),
}

/// A header block expected to continue: C's `cont_exp`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Continuing {
    pub(crate) sid: StreamId,
    /// Into a stream's table, or nothing.
    pub(crate) target: Target,
}

/// The reset budget: C's `lws_mux_reset_budget_t`, a leaky bucket in
/// microseconds, each reset worth a window.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Bucket {
    pub(crate) level: u64,
    pub(crate) last: Option<Instant>,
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

/// What a stream makes of a piece of DATA: [`Hooks::data`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Took {
    /// A connection error, with C's reason.
    Goaway(&'static str),
    /// Dropped.
    Dropped,
    /// Taken: whether it is the application's.
    Taken { gives: bool },
}

/// What a verdict on the peer's bytes comes to for the connection.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Fail {
    /// Dropped with nothing said to the peer: C's parser returning 1.
    /// What was wrong, for the log.
    Drop(&'static str),
    /// The peer ended the connection itself, with a GOAWAY of this code.
    PeerGoaway(u32),
}

/// One h2 connection: what both ends of one do alike, and `role`, the
/// end this is.
#[derive(Clone, Debug)]
pub(crate) struct Conn<S, R: Role> {
    /// What we advertise.
    pub(crate) settings: Settings,
    /// How many resets the peer is allowed, if it is held to any.
    pub(crate) reset_limit: Option<ResetLimit>,
    pub(crate) peer: Settings,
    pub(crate) phase: Phase,
    pub(crate) frame: FrameState,
    pub(crate) decoder: Decoder<S>,
    pub(crate) streams: [Option<Stream<S, R::Stream>>; MAX_STREAMS],
    #[cfg(feature = "ws")]
    pub(crate) ws: [Option<ws::WsStream<R::Ws>>; ws::MAX_WS_STREAMS],
    pub(crate) pps: Queue,
    pub(crate) continuing: Option<Continuing>,
    pub(crate) continuations: u8,
    pub(crate) recent_closed: [u32; RECENT_CLOSED],
    pub(crate) recent_next: u8,
    pub(crate) highest_sid: u32,
    pub(crate) highest_sid_opened: u32,
    /// Our credit to send on the connection.
    pub(crate) tx_cr: i64,
    /// What we gave the peer to send on the connection.
    pub(crate) peer_cr_est: i64,
    pub(crate) budget: Bucket,
    /// The GOAWAY is queued: every frame is taken and ignored until it
    /// goes.
    pub(crate) goaway_queued: bool,
    /// An ACK of the peer's SETTINGS is queued and not yet gone: C's
    /// `h2_acked_settings`.
    pub(crate) ack_queued: bool,
    /// Where it says what happens to it.
    pub(crate) cx: Cx,
    /// What the end we are keeps.
    pub(crate) role: R,
}

impl<S: AsRef<[u8]> + AsMut<[u8]>, R: Hooks<S>> Conn<S, R> {
    /// A connection in `phase`, advertising `settings`, its peer's taken
    /// to be `peer` until it says, the dynamic table kept in `table`,
    /// whose length must be the advertised `HEADER_TABLE_SIZE`.
    ///
    /// # Errors
    ///
    /// [`TableSize`], with `table` back.
    pub(crate) fn new(
        table: S,
        settings: Settings,
        reset_limit: Option<ResetLimit>,
        peer: Settings,
        phase: Phase,
        role: R,
    ) -> Result<Self, (TableSize, S)> {
        let advertised = usize::try_from(settings.get(Id::HeaderTableSize)).ok();
        if advertised != Some(table.as_ref().len()) {
            return Err((TableSize, table));
        }
        let decoder = match Decoder::new(table, settings.get(Id::MaxHeaderListSize)) {
            Ok(d) => d,
            Err((_, table)) => return Err((TableSize, table)),
        };
        Ok(Self {
            settings,
            reset_limit,
            peer,
            phase,
            frame: FrameState::Header(HeaderBytes::new()),
            decoder,
            streams: [const { None }; MAX_STREAMS],
            #[cfg(feature = "ws")]
            ws: [const { None }; ws::MAX_WS_STREAMS],
            pps: Queue::new(),
            continuing: None,
            continuations: 0,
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
            cx: Cx::none(),
            role,
        })
    }

    /// What happens to the connection is said to `cx` from here
    /// ([`npro_core::log`](mod@npro_core::log)): what the peer sent that
    /// h2 does not allow and the GOAWAY or reset it was answered with, a
    /// stream whose deadline passed, the peer's own GOAWAY.  Until then
    /// nothing is said.
    pub(crate) const fn set_log(&mut self, cx: Cx) {
        self.cx = cx;
    }

    /// The dynamic table's storage back, the connection being done with.
    /// Streams not yet taken ([`Conn::take_over`]) go with it.
    #[must_use]
    pub(crate) fn into_storage(self) -> S {
        self.decoder.into_storage()
    }

    /// The settings the peer sent, the RFC's defaults where it said
    /// nothing.
    #[must_use]
    pub(crate) const fn peer_settings(&self) -> &Settings {
        &self.peer
    }

    /// What the connection asks of its carrier, once it is done with.
    #[must_use]
    pub(crate) const fn close(&self) -> Option<Close> {
        match self.phase {
            Phase::Closed(c) => Some(c),
            Phase::AwaitPreface { .. } | Phase::AwaitSettings | Phase::Established => None,
        }
    }

    /// Whether the connection has something of its own, or of a stream's,
    /// to write: the queued frames, a stream's composed answer or own
    /// payload, a stream's `END_STREAM` owed.
    #[must_use]
    pub(crate) fn wants_write(&self) -> bool {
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
        self.streams
            .iter()
            .flatten()
            .any(|s| s.done.is_none() && (s.frames_pending() || R::stream_owes(s)))
    }

    /// Whether [`Conn::rx`] has something to give without more input:
    /// the end of a body that came with the bytes already taken, the end
    /// of a frame a host's adoption completed, or the h2c upgrade's
    /// request once our ACK has gone.  A caller that hands in input only
    /// as it arrives must call `rx` again, with none, while this holds.
    #[must_use]
    pub(crate) fn rx_pending(&self) -> bool {
        if R::rx_pending(self) || self.frame_whole() {
            return true;
        }
        #[cfg(feature = "ws")]
        if self.ws_rx_pending() {
            return true;
        }
        false
    }

    /// Whether the frame in hand is whole and its end not yet handled: a
    /// frame with no payload whose stream was just adopted.
    pub(crate) const fn frame_whole(&self) -> bool {
        match self.frame {
            FrameState::Payload(f) => {
                !matches!(f.target, Target::AwaitAdopt) && f.count >= f.hdr.length
            }
            FrameState::Header(_) => false,
        }
    }

    /// When the connection next needs [`Conn::deadline_passed`], if it
    /// is waiting on anything: the keep-alive idle, and each stream's
    /// transaction.
    #[must_use]
    pub(crate) fn next_deadline(&self) -> Option<Instant> {
        if let Phase::Closed(_) = self.phase {
            return None;
        }
        let mut next = R::idle_until(self);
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
                next = earliest(next, R::stream_deadline(s));
            }
        }
        next
    }

    /// The application drops the connection: nothing more is written, and
    /// it asks to be aborted, as C closes a connection whose user returned
    /// -1.  Every stream is over.
    pub(crate) fn abort(&mut self, now: Instant) {
        if let Phase::Closed(_) = self.phase {
            return;
        }
        self.pps.clear();
        self.closed(Close::Abort);
        self.end_every_stream(now);
    }

    /// The peer closed its side, at `now`: C's zero-length rx, which its
    /// h2 server answers by closing.  Every stream is over.
    pub(crate) fn rx_closed(&mut self, now: Instant) {
        if let Phase::Closed(_) = self.phase {
            return;
        }
        self.pps.clear();
        self.closed(Close::Shutdown);
        self.end_every_stream(now);
    }

    /// Every stream is done with, the connection going.
    pub(crate) fn end_every_stream(&mut self, now: Instant) {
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

    pub(crate) fn slot_of(&self, sid: StreamId) -> Option<usize> {
        self.streams
            .iter()
            .position(|s| s.as_ref().is_some_and(|s| s.done.is_none() && s.sid == sid))
    }

    pub(crate) fn stream(&self, sid: StreamId) -> Option<&Stream<S, R::Stream>> {
        let i = self.slot_of(sid)?;
        self.streams.get(i)?.as_ref()
    }

    pub(crate) fn stream_mut(&mut self, sid: StreamId) -> Option<&mut Stream<S, R::Stream>> {
        let i = self.slot_of(sid)?;
        self.streams.get_mut(i)?.as_mut()
    }

    pub(crate) fn at(&mut self, slot: usize) -> Option<&mut Stream<S, R::Stream>> {
        self.streams.get_mut(slot)?.as_mut()
    }

    /// How many streams live.
    pub(crate) fn live_count(&self) -> usize {
        self.streams
            .iter()
            .flatten()
            .filter(|s| s.done.is_none())
            .count()
    }

    /// The peer's `MAX_FRAME_SIZE`, under which the port frames.
    pub(crate) fn peer_max_frame(&self) -> u32 {
        self.peer.get(Id::MaxFrameSize).max(16384)
    }

    /// The application drops the stream, at `now`: nothing more is
    /// written for it, and the peer is told with `RST_STREAM` CANCEL, as C
    /// closes a stream whose user returned -1.
    pub(crate) fn abort_stream(&mut self, sid: StreamId, now: Instant) {
        if let Some(i) = self.slot_of(sid) {
            self.close_stream(i, now, true, None);
        }
    }

    /// A header block for no stream: decoded into nothing, as C's
    /// `lws_h2_hpack_sink_start()`.
    pub(crate) fn sink_block(&mut self, sid: StreamId, flags: Flags) {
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
    pub(crate) fn queue(&mut self, p: Pps) {
        if self.pps.push(p).is_err() {
            self.goaway(ErrorCode::EnhanceYourCalm, "too many pending pps");
        }
    }

    /// Queues a `WINDOW_UPDATE` of `credit` on `sid`, added to one already
    /// waiting for it if that fits.
    pub(crate) fn window_update(&mut self, sid: StreamId, credit: u32) {
        if !self.pps.coalesce_window(sid, credit) {
            self.queue(Pps::WindowUpdate { sid, credit });
        }
    }

    /// Gives the peer `bump` more credit on the stream at `slot`, if one,
    /// and on the connection: C's `lws_h2_update_peer_txcredit()`.
    pub(crate) fn grant(&mut self, slot: Option<usize>, bump: u32) {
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
    pub(crate) fn goaway(&mut self, code: ErrorCode, reason: &'static str) {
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
    pub(crate) fn verdict(&mut self, e: ConnError) {
        self.goaway(e.code, e.reason);
    }

    /// Resets the stream at `slot` with `code`: C's `lws_h2_rst_stream()`.
    /// A stream already reset gets no other.  One reset with other than
    /// `NO_ERROR` counts on the connection's reset budget.
    pub(crate) fn rst_stream(&mut self, slot: usize, code: ErrorCode, why: &str, now: Instant) {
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
    pub(crate) fn spend_reset(&mut self, now: Instant) {
        if let Some(limit) = self.reset_limit {
            if self.budget.spend(now, limit) {
                self.goaway(ErrorCode::EnhanceYourCalm, "too many streams reset");
            }
        }
    }

    /// A stream the peer opened is closed: its sid is remembered, so its
    /// late HEADERS are decoded into nothing rather than refused.
    pub(crate) fn sid_closed(&mut self, sid: StreamId) {
        let i = usize::from(self.recent_next) % RECENT_CLOSED;
        if let Some(r) = self.recent_closed.get_mut(i) {
            *r = sid.value();
        }
        self.recent_next = u8::try_from(i.saturating_add(1) % RECENT_CLOSED).unwrap_or(0);
    }

    pub(crate) fn recently_closed(&self, sid: StreamId) -> bool {
        !sid.is_connection() && self.recent_closed.contains(&sid.value())
    }

    /// Ends the stream at `slot`, at `now`: C's close path for a stream,
    /// `rops_close_kill_connection_h2()`.  `abandoned` says the stream is
    /// going before its answer ended for a reason of ours, and `by_peer`
    /// that the peer reset it.  The storage waits in
    /// [`Conn::take_over`].
    pub(crate) fn close_stream(
        &mut self,
        slot: usize,
        now: Instant,
        abandoned: bool,
        by_peer: Option<u32>,
    ) {
        let conn_closed = matches!(self.phase, Phase::Closed(_));
        let Some(s) = self.at(slot) else {
            return;
        };
        if s.done.is_some() {
            return;
        }
        let sid = s.sid;
        let rst = R::close_rst(s, abandoned, by_peer.is_some() || conn_closed);
        s.done = Some(Over { by_peer });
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

    /// A byte of the preface, this far in: whether it is the preface's.
    pub(crate) fn preface_byte(&mut self, at: u8, c: u8) -> bool {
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
    pub(crate) fn header_byte(
        &mut self,
        now: Instant,
        mut hb: HeaderBytes,
        c: u8,
    ) -> Result<Option<(StreamId, R::Told)>, Fail> {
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

    /// The connection is dropped with nothing said: C's parser failing.
    pub(crate) fn fail(&mut self, now: Instant, why: Fail) {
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
    pub(crate) fn preface_done(&mut self) {
        self.phase = Phase::AwaitSettings;
        self.tx_cr = 65535;
        self.queue(Pps::MySettings);
    }

    /// How much of a DATA frame's body may be taken as one piece now, if
    /// the frame in hand is at its body.
    pub(crate) fn data_piece_len(f: &InFrame, available: usize) -> Option<usize> {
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

    /// Payload bytes for no stream were taken: the connection's window is
    /// repaired for them, as C does for straggling DATA.
    pub(crate) fn advance(&mut self, n: u32) {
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
    pub(crate) const fn advance_frame(&mut self, n: u32) {
        if let FrameState::Payload(f) = &mut self.frame {
            f.count = f.count.saturating_add(n);
        }
    }

    /// One byte of a frame's payload, at `now`: C's parser past the
    /// frame header.
    pub(crate) fn payload_byte(
        &mut self,
        now: Instant,
        c: u8,
    ) -> Result<Option<(StreamId, R::Told)>, Fail> {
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
    pub(crate) fn apply_setting(&mut self, e: Entry) {
        match self.peer.apply(e, &self.settings) {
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
    pub(crate) fn block_byte(&mut self, c: u8) {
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
    pub(crate) fn frame_end_if_whole(
        &mut self,
        now: Instant,
    ) -> Result<Option<(StreamId, R::Told)>, Fail> {
        if !self.frame_whole() {
            return Ok(None);
        }
        self.end_of_frame(now)
    }

    pub(crate) const fn set_target(&mut self, t: Target) {
        if let FrameState::Payload(f) = &mut self.frame {
            f.target = t;
        }
    }

    /// A verdict at a frame's header: the GOAWAY, and the frame ignored.
    pub(crate) fn refuse_frame(&mut self, code: ErrorCode, reason: &'static str) {
        self.goaway(code, reason);
        self.set_target(Target::Ignore);
    }

    /// The frame header is in: C's `lws_h2_parse_frame_header()`, in its
    /// order.  Returns the event to tell, if any.
    pub(crate) fn frame_header(
        &mut self,
        now: Instant,
        hdr: Header,
    ) -> Result<Option<(StreamId, R::Told)>, Fail> {
        let sid = hdr.stream;
        if !sid.is_connection() && !sid.is_client_initiated() {
            self.refuse_frame(ErrorCode::ProtocolError, "Even Stream ID");
            return Ok(None);
        }
        R::peer_spoke(self, now);
        let slot = self.slot_of(sid);
        let known = match hdr.kind {
            Kind::Known(k) => Some(k),
            Kind::Unknown(_) => None,
        };
        // the connection is dead and its GOAWAY queued: what the peer
        // sends is consumed until it goes, and none of it acted on
        let mut ignore = self.goaway_queued || known.is_none();
        if hdr.length > self.settings.get(Id::MaxFrameSize) {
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
    pub(crate) fn header_of_type(
        &mut self,
        hdr: Header,
        kind: FrameType,
        slot: Option<usize>,
    ) -> Result<Option<(StreamId, R::Told)>, Fail> {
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
    pub(crate) fn continuation_header(&mut self, hdr: Header, sid: StreamId) {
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

    /// The last byte of the frame has been handled: C's
    /// `lws_h2_parse_end_of_frame()`.
    pub(crate) fn end_of_frame(
        &mut self,
        now: Instant,
    ) -> Result<Option<(StreamId, R::Told)>, Fail> {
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
                R::peer_ended(self, i, now);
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

    /// A `WINDOW_UPDATE`'s increment, on `sid` or the connection.
    pub(crate) fn window_update_rx(&mut self, sid: StreamId, inc: u32, now: Instant) {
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
    pub(crate) fn block_frame_end(
        &mut self,
        now: Instant,
        f: &InFrame,
    ) -> Result<Option<(StreamId, R::Told)>, Fail> {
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
                    R::peer_ended(self, i, now);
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
                R::block_end(self, i, ended, now)
            }
            Target::Ignore | Target::Conn | Target::AwaitAdopt => Ok(None),
        }
    }

    /// Writes what is owed the peer into `out`, at `now`: the connection's
    /// own frames, oldest first, then, once our SETTINGS ACK has gone,
    /// every stream's composed frames and own payload, then the payload of
    /// the stream `for_stream` names, pulled from `src` into DATA frames
    /// within the peer's credit on the stream and the connection, the
    /// peer's `MAX_FRAME_SIZE` and the room.
    pub(crate) fn tx(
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
            let n = R::own_tx(self, i, room, now);
            written = written.saturating_add(n);
        }
        let target = for_stream.and_then(|sid| self.slot_of(sid));
        #[cfg(feature = "ws")]
        self.ws_own_tx(out, &mut written, target, now);
        // the named stream's payload
        if let Some(i) = target {
            let room = out.get_mut(written..).unwrap_or_default();
            let n = R::payload_tx(self, i, room, src, now);
            written = written.saturating_add(n);
        }
        Tx {
            written,
            more: self.wants_write(),
        }
    }

    /// Composes `p` into `room`: how much, or `None` if it does not fit.
    pub(crate) fn write_pps(&self, p: Pps, room: &mut [u8]) -> Option<usize> {
        match p {
            Pps::H2c101 => {
                let dst = room.get_mut(..H2C_101.len())?;
                dst.copy_from_slice(H2C_101);
                Some(H2C_101.len())
            }
            Pps::MySettings => settings::write_settings(room, &self.settings).ok(),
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
    pub(crate) fn pps_done(&mut self, p: Pps, now: Instant) {
        match p {
            Pps::AckSettings => {
                self.ack_queued = false;
                if self.phase == Phase::AwaitSettings {
                    // the end of the preface dance
                    self.phase = Phase::Established;
                    R::established(self);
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

    /// Tells the connection it is `now`, which may be past its
    /// [`Conn::next_deadline`]: a connection past the time its role
    /// gives it closes, with no GOAWAY; a stream past the deadline of
    /// what it carries is dropped, as C closes the stream.
    pub(crate) fn deadline_passed(&mut self, now: Instant) {
        if let Phase::Closed(_) = self.phase {
            return;
        }
        #[cfg(feature = "ws")]
        let idle = !self.immortal();
        #[cfg(not(feature = "ws"))]
        let idle = true;
        if idle && R::idle_until(self).is_some_and(|u| now >= u) {
            R::idle_passed(self);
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
                .is_some_and(|s| {
                    s.done.is_none() && R::stream_deadline(s).is_some_and(|d| now >= d)
                });
            if due {
                R::stream_overdue(self, i);
                self.close_stream(i, now, true, None);
            }
        }
    }

    /// The connection is closed: nothing more is acted on, an event
    /// waiting to be given among it.
    pub(crate) fn closed(&mut self, c: Close) {
        self.phase = Phase::Closed(c);
        R::closing(self);
    }

    /// A stream that is over, to be taken apart for its storage: `None`
    /// once none is.
    pub(crate) fn take_over(&mut self) -> Option<Stream<S, R::Stream>> {
        self.streams
            .iter_mut()
            .find(|slot| slot.as_ref().is_some_and(|s| s.done.is_some()))?
            .take()
    }

    /// Takes bytes from the peer, at `now`: at most one thing of them,
    /// saying how much it took.  Nothing of `input` is changed; `out` is
    /// for a ws stream that inflates into it.
    pub(crate) fn rx<'a>(
        &mut self,
        now: Instant,
        input: &'a mut [u8],
        out: &'a mut [u8],
    ) -> RawRx<'a, R::Told> {
        #[cfg(not(feature = "ws"))]
        let _ = out;
        if let Some(ev) = R::pending(self) {
            return RawRx::told(0, Some(ev));
        }
        if self.frame_whole() {
            match self.end_of_frame(now) {
                Err(why @ (Fail::Drop(_) | Fail::PeerGoaway(_))) => self.fail(now, why),
                Ok(Some(ev)) => return RawRx::told(0, Some(ev)),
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
                            // held until the host says whose it is
                            return RawRx::told(i, None);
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
                            match self.data_piece(now, &f, n) {
                                Err(why @ (Fail::Drop(_) | Fail::PeerGoaway(_))) => {
                                    self.fail(now, why);
                                    break;
                                }
                                Ok(given) => {
                                    let input: &'a [u8] = input;
                                    let piece = input.get(i..end).unwrap_or_default();
                                    return RawRx {
                                        consumed: end,
                                        event: given.map(|sid| (sid, Raw::Body(piece))),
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
                Ok(Some(ev)) => return RawRx::told(i, Some(ev)),
                Ok(None) => {}
            }
        }
        RawRx::told(i, None)
    }

    /// A piece of a DATA frame's body, `n` bytes, at `now`: the stream
    /// whose application it is given to, if it is given.
    fn data_piece(
        &mut self,
        now: Instant,
        f: &InFrame,
        n: usize,
    ) -> Result<Option<StreamId>, Fail> {
        let n32 = u32::try_from(n).unwrap_or(u32::MAX);
        R::peer_spoke(self, now);
        let body_end = f.hdr.length.saturating_sub(u32::from(f.padding));
        let last_of_body = f.count.saturating_add(n32) >= body_end;
        let ends_stream = f.hdr.flags.end_stream() && last_of_body;
        let Target::Stream(slot) = f.target else {
            // a stream that is gone, or none: the bytes are dropped, and
            // only the connection's window repaired
            self.advance(n32);
            return Ok(None);
        };
        let piece = Piece {
            left_in_frame: body_end.saturating_sub(f.count),
            len: u64::from(n32),
            ends_stream,
        };
        let gives = match R::data(self, slot, piece, now) {
            Took::Goaway(reason) => {
                self.goaway(ErrorCode::ProtocolError, reason);
                self.advance(n32);
                return Ok(None);
            }
            Took::Dropped => {
                self.advance(n32);
                return Ok(None);
            }
            Took::Taken { gives } => gives,
        };
        let replenish = {
            let Some(s) = self.at(slot) else {
                return Ok(None);
            };
            if ends_stream {
                s.peer_ended = true;
            }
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
            if let Some((told_sid, told)) = self.end_of_frame(now)? {
                R::told_late(self, told_sid, told);
            }
        }
        Ok(sid.filter(|_| gives))
    }

    /// A HEADERS frame's header: what any HEADERS must be, then the
    /// role's say on this one.
    fn headers_frame(&mut self, hdr: Header, slot: Option<usize>) -> Option<(StreamId, R::Told)> {
        self.continuations = 0;
        // a HEADERS begins a block: the decoder must be at a field
        // boundary, since its state is the connection's and the table it
        // decodes into a stream's
        if !self.decoder.at_boundary() {
            self.refuse_frame(ErrorCode::CompressionError, "HEADERS mid hpack field");
            return None;
        }
        if hdr.stream.is_connection() {
            self.refuse_frame(ErrorCode::ProtocolError, "sid 0");
            return None;
        }
        R::headers(self, hdr, slot)
    }

    /// Our `END_STREAM` went on the stream at `slot`: the state moves as C
    /// moves it after the write, and the role says what follows.
    pub(crate) fn stream_ended_by_us(&mut self, slot: usize, now: Instant) {
        let Some(s) = self.at(slot) else {
            return;
        };
        s.we_ended = true;
        match s.state {
            State::Open | State::Idle => s.state = State::HalfClosedLocal,
            State::HalfClosedRemote => s.state = State::Closed,
            State::HalfClosedLocal | State::Closed => {}
        }
        R::we_ended(self, slot, now);
    }
}

/// How much DATA payload may go now: within the stream's credit, the
/// connection's, the peer's frame size and the room after a header.
pub(crate) fn data_cap(stream_cr: i64, conn_cr: i64, max_frame: u32, room: usize) -> usize {
    let cr = stream_cr.min(conn_cr).max(0);
    let cr = usize::try_from(cr).unwrap_or(usize::MAX);
    let mf = usize::try_from(max_frame).unwrap_or(usize::MAX);
    cr.min(mf).min(room.saturating_sub(HEADER_LEN))
}

/// The earlier of two deadlines, if either.
pub(crate) fn earliest(a: Option<Instant>, b: Option<Instant>) -> Option<Instant> {
    match (a, b) {
        (Some(x), Some(y)) => Some(if x <= y { x } else { y }),
        (Some(x), None) | (None, Some(x)) => Some(x),
        (None, None) => None,
    }
}
