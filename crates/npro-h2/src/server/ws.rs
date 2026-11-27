//! A stream carrying ws (RFC 8441): an extended CONNECT answered 200 with
//! no `END_STREAM`, the stream's DATA then being ws frames both ways, as C
//! carries a ws role on an h2 child wsi.
//!
//! The ws connection is `npro_ws`'s, made by the host once it has checked
//! the request ([`npro_ws::handshake::server_h2`]), and lives in a table
//! of its own, bounded apart from the streams since each is several
//! hundred bytes: an extended CONNECT past [`MAX_WS_STREAMS`] is refused,
//! `RST_STREAM` `REFUSED_STREAM`, which RFC 8441 5 lets the peer retry
//! elsewhere.  Its rx is the stream's DATA payload, its tx is pulled into
//! DATA within the peer's credit, and its close ends the stream as C's
//! close path ends it: `END_STREAM` on the DATA that finishes our close,
//! then `NO_ERROR` if the peer had not ended its side, CANCEL if the stream
//! was abandoned, nothing if both sides ended.

use npro_core::close::Close;
use npro_core::time::Instant;
use npro_h1::server::{NoPayload, TxSource};
use npro_h1::token::Token;
use npro_h1::transaction::Transaction;
use npro_ws::conn::{AsServer, Ws};

use super::stream::{self, Phase as StreamPhase, RespondError};
use super::{
    Event, HEADER_LEN, InFrame, REPLENISH, Rx, Server, StreamId, Target, data_cap, earliest,
};

/// The most streams carrying ws at once.
pub const MAX_WS_STREAMS: usize = 4;

/// A ws connection carried by a stream.
#[derive(Clone, Debug)]
pub(super) struct WsStream {
    /// The stream's slot.
    pub(super) slot: usize,
    pub(super) ws: Ws<AsServer>,
}

/// Why a stream cannot carry ws now: [`Server::accept_ws`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AcceptWsError {
    /// The stream has no request in hand unanswered that asks for ws.
    NotNow,
    /// [`MAX_WS_STREAMS`] carry ws already: the stream was refused,
    /// `RST_STREAM` `REFUSED_STREAM`.
    Full,
    /// The answer does not fit the stream's storage, or a header is
    /// refused: the request is still unanswered.
    Respond(RespondError),
}

impl core::fmt::Display for AcceptWsError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::NotNow => f.write_str("no request asking for ws is in hand on the stream"),
            Self::Full => write!(f, "{MAX_WS_STREAMS} streams carry ws already"),
            Self::Respond(e) => write!(f, "{e}"),
        }
    }
}

impl core::error::Error for AcceptWsError {}

impl<S: AsRef<[u8]> + AsMut<[u8]>> Server<S> {
    /// Whether the request in hand on the stream asks for ws: an extended
    /// CONNECT with `:protocol websocket` (RFC 8441), on a connection
    /// that advertised `ENABLE_CONNECT_PROTOCOL`, as C's
    /// `rops_check_upgrades_h2()` sees it.  The host then checks it with
    /// [`npro_ws::handshake::server_h2`] and answers with
    /// [`Server::accept_ws`] or [`Server::refuse_ws`].
    #[must_use]
    pub fn asks_ws(&self, sid: StreamId) -> bool {
        if self
            .config
            .settings
            .get(crate::settings::Id::EnableConnectProtocol)
            != 1
        {
            return false;
        }
        let Some(s) = self.stream(sid) else {
            return false;
        };
        if !matches!(s.phase, StreamPhase::Http { .. })
            || !s.txn().is_some_and(Transaction::is_awaiting_answer)
        {
            return false;
        }
        s.table.first(Token::ColonMethod) == Some(b"CONNECT")
            && s.table.first(Token::ColonProtocol) == Some(b"websocket")
    }

    /// The stream carries `ws` from here: its request's answer is
    /// `:status 200`, with `sec-websocket-protocol: protocol` if one was
    /// agreed and `sec-websocket-extensions: extensions` if any were, and
    /// no `END_STREAM`.  The host makes `ws` with [`Ws::server`] and the
    /// extensions it accepted, as it does for h1.
    ///
    /// # Errors
    ///
    /// [`AcceptWsError`]; `ws` is dropped, the host making another if it
    /// tries again.
    pub fn accept_ws(
        &mut self,
        sid: StreamId,
        mut ws: Ws<AsServer>,
        protocol: Option<&[u8]>,
        extensions: Option<&[u8]>,
        now: Instant,
    ) -> Result<(), AcceptWsError> {
        // what it has to say is the connection's to say
        ws.set_log(self.cx);
        if !self.asks_ws(sid) {
            return Err(AcceptWsError::NotNow);
        }
        let Some(slot) = self.slot_of(sid) else {
            return Err(AcceptWsError::NotNow);
        };
        let Some(w) = self.ws.iter().position(Option::is_none) else {
            // RFC 8441 5: refused, which the peer may retry elsewhere
            if let Some(s) = self.at(slot) {
                s.ws_refused = true;
            }
            self.close_stream(slot, now, false, None);
            return Err(AcceptWsError::Full);
        };
        let max = self.peer_max_frame();
        let Some(s) = self.at(slot) else {
            return Err(AcceptWsError::NotNow);
        };
        s.ws_accepted(protocol, extensions, max)
            .map_err(AcceptWsError::Respond)?;
        s.phase = StreamPhase::Ws(w);
        if let Some(place) = self.ws.get_mut(w) {
            *place = Some(WsStream { slot, ws });
        }
        Ok(())
    }

    /// Refuses the request in hand's extended CONNECT with C's status
    /// page for `code`, and `extra` as a header of it, as
    /// `ws_upgrade_refuse()` answers it, a 426 saying
    /// `sec-websocket-version: 13`: once the page has gone the stream is
    /// reset, `RST_STREAM` `REFUSED_STREAM`, as C's close path resets a
    /// stream whose ws handshake failed.
    ///
    /// # Errors
    ///
    /// [`RespondError`], and the request is still unanswered.
    pub fn refuse_ws(
        &mut self,
        sid: StreamId,
        now: Instant,
        code: u16,
        extra: Option<(&[u8], &[u8])>,
    ) -> Result<(), RespondError> {
        let max = self.peer_max_frame();
        let s = self.stream_mut(sid).ok_or(RespondError::NotNow)?;
        let one;
        let headers: &[(&[u8], &[u8])] = match extra {
            Some(h) => {
                one = [h];
                &one
            }
            None => &[],
        };
        s.status(code, b"", headers, max)?;
        s.ws_refused = true;
        self.settle_stream(sid, now);
        Ok(())
    }

    /// The ws connection the stream carries, to look at.
    #[must_use]
    pub fn ws(&self, sid: StreamId) -> Option<&Ws<AsServer>> {
        let s = self.stream(sid)?;
        let StreamPhase::Ws(w) = s.phase else {
            return None;
        };
        self.ws.get(w)?.as_ref().map(|w| &w.ws)
    }

    /// The ws connection the stream carries, to act on: to send a message
    /// ([`Ws::send`]), whose payload [`Server::tx`] pulls for the stream,
    /// or to close ([`Ws::close_with`], [`Ws::close_when_flushed`]).
    pub fn ws_mut(&mut self, sid: StreamId) -> Option<&mut Ws<AsServer>> {
        let slot = self.slot_of(sid)?;
        let w = match self.streams.get(slot)?.as_ref()?.phase {
            StreamPhase::Ws(w) => w,
            StreamPhase::Headers | StreamPhase::Http { .. } => return None,
        };
        self.ws.get_mut(w)?.as_mut().map(|w| &mut w.ws)
    }

    /// The ws connection at `w`, if the stream at `slot` carries it.
    fn ws_at(&mut self, w: usize) -> Option<&mut WsStream> {
        self.ws.get_mut(w)?.as_mut()
    }

    /// The ws table's index for the frame target, if it is a stream
    /// carrying ws.
    pub(super) fn ws_of_target(&self, target: Target) -> Option<(usize, usize)> {
        let Target::Stream(slot) = target else {
            return None;
        };
        let s = self.streams.get(slot)?.as_ref()?;
        match s.phase {
            StreamPhase::Ws(w) => Some((slot, w)),
            StreamPhase::Headers | StreamPhase::Http { .. } => None,
        }
    }

    /// Whether a ws stream has something of its own to write.
    pub(super) fn ws_wants_write(&self) -> bool {
        self.ws.iter().flatten().any(|w| {
            w.ws.wants_write()
                || (w.ws.close().is_some()
                    && self
                        .streams
                        .get(w.slot)
                        .and_then(Option::as_ref)
                        .is_some_and(|s| !s.we_ended && s.done.is_none()))
        })
    }

    /// Whether a ws stream has more to give with no input: a deflated
    /// message inflating.
    pub(super) fn ws_rx_pending(&self) -> bool {
        self.ws.iter().flatten().any(|w| w.ws.rx_pending())
    }

    /// What an inflating ws stream gives with no input.
    pub(super) fn ws_pending_rx<'a>(&mut self, now: Instant, out: &'a mut [u8]) -> Rx<'a> {
        let Some(w) = self
            .ws
            .iter()
            .position(|w| w.as_ref().is_some_and(|w| w.ws.rx_pending()))
        else {
            return Rx {
                consumed: 0,
                event: None,
            };
        };
        let sid = self
            .ws
            .get(w)
            .and_then(Option::as_ref)
            .and_then(|w| self.streams.get(w.slot))
            .and_then(Option::as_ref)
            .map(|s| s.sid);
        let Some(ws) = self.ws_at(w) else {
            return Rx {
                consumed: 0,
                event: None,
            };
        };
        let r = ws.ws.rx(now, &mut [], out);
        Rx {
            consumed: 0,
            event: sid.and_then(|sid| r.event.map(|e| (sid, Event::Ws(e)))),
        }
    }

    /// Whether a ws stream lives, which holds the keep-alive idle off:
    /// C's `immortal_substream_count`.
    pub(super) fn immortal(&self) -> bool {
        self.ws.iter().any(Option::is_some)
    }

    /// The earliest of the ws streams' deadlines.
    pub(super) fn ws_next_deadline(&self) -> Option<Instant> {
        self.ws
            .iter()
            .flatten()
            .fold(None, |a, w| earliest(a, w.ws.next_deadline()))
    }

    /// It is `now` for every ws stream.
    pub(super) fn ws_deadline_passed(&mut self, now: Instant) {
        for w in 0..MAX_WS_STREAMS {
            let Some(ws) = self.ws_at(w) else {
                continue;
            };
            ws.ws.deadline_passed(now);
            let slot = ws.slot;
            self.ws_settle(slot, w, now);
        }
    }

    /// A piece of a DATA frame's body, `input[at..end]`, for the stream
    /// at `slot` carrying the ws at `w`: the ws connection's rx, as C's
    /// `lws_read_h1()` on the child.
    #[expect(
        clippy::too_many_arguments,
        reason = "the piece's window in the input, both buffers the ws role takes, and the stream it is for"
    )]
    pub(super) fn ws_piece<'a>(
        &mut self,
        now: Instant,
        frame: &InFrame,
        input: &'a mut [u8],
        at: usize,
        end: usize,
        out: &'a mut [u8],
        slot: usize,
        index: usize,
    ) -> Rx<'a> {
        let offered = end.saturating_sub(at);
        self.renew_idle(now);
        let sid = self.at(slot).map(|s| s.sid);
        let (_, tail) = input.split_at_mut(at.min(input.len()));
        let (piece, _) = tail.split_at_mut(offered.min(tail.len()));
        let Some(ws) = self.ws_at(index) else {
            self.advance(u32::try_from(offered).unwrap_or(u32::MAX));
            return Rx {
                consumed: end,
                event: None,
            };
        };
        let rx = ws.ws.rx(now, piece, out);
        let mut taken = rx.consumed.min(offered);
        if taken == 0 && rx.event.is_none() {
            // the ws connection takes nothing more: the rest of the
            // frame is dropped, as C drops the rest of a read
            taken = offered;
        }
        let taken32 = u32::try_from(taken).unwrap_or(u32::MAX);
        let body_end = frame.hdr.length.saturating_sub(u32::from(frame.padding));
        let ends_stream =
            frame.hdr.flags.end_stream() && frame.count.saturating_add(taken32) >= body_end;
        let replenish = {
            let Some(s) = self.at(slot) else {
                return Rx {
                    consumed: at.saturating_add(taken),
                    event: None,
                };
            };
            if ends_stream {
                s.peer_ended = true;
            }
            s.peer_cr_est = s.peer_cr_est.saturating_sub(i64::from(taken32));
            let bump = taken32.saturating_add(REPLENISH);
            (s.peer_cr_est <= i64::from(bump)).then_some(bump)
        };
        self.peer_cr_est = self.peer_cr_est.saturating_sub(i64::from(taken32));
        if let Some(bump) = replenish {
            self.grant(Some(slot), bump);
        }
        self.advance_frame(taken32);
        if self.frame_whole() {
            // the end of a DATA frame on a ws stream tells nothing
            if let Err(why) = self.end_of_frame(now) {
                self.fail(now, why);
            }
        }
        self.ws_settle(slot, index, now);
        Rx {
            consumed: at.saturating_add(taken),
            event: sid.and_then(|sid| rx.event.map(|e| (sid, Event::Ws(e)))),
        }
    }

    /// What the ws streams owe of their own, each into `out` after
    /// `written`: C's `lws_ws_mux_child_pollout()`, the close, the pong,
    /// before the app's turn.
    pub(super) fn ws_own_tx(
        &mut self,
        out: &mut [u8],
        written: &mut usize,
        for_stream: Option<usize>,
        now: Instant,
    ) {
        for w in 0..MAX_WS_STREAMS {
            let Some(slot) = self.ws_at(w).map(|ws| ws.slot) else {
                continue;
            };
            // the named stream's turn comes with its payload, so a
            // message begun goes whole, as C's lws_write() writes it
            if for_stream == Some(slot) {
                continue;
            }
            let room = out.get_mut(*written..).unwrap_or_default();
            if room.is_empty() {
                return;
            }
            let n = self.ws_data_frame(slot, w, room, &mut NoPayload, now);
            *written = written.saturating_add(n);
        }
    }

    /// The ws stream's payload, pulled from `src`: the named stream's
    /// turn.
    pub(super) fn ws_payload_tx(
        &mut self,
        slot: usize,
        w: usize,
        room: &mut [u8],
        src: &mut dyn TxSource,
        now: Instant,
    ) -> usize {
        self.ws_data_frame(slot, w, room, src, now)
    }

    /// Pulls what the ws connection writes, its own frames and `src`'s
    /// payload, into one DATA frame within the peer's credit, `END_STREAM`
    /// on it if that finished our close: how much of `room` went.
    fn ws_data_frame(
        &mut self,
        slot: usize,
        w: usize,
        room: &mut [u8],
        src: &mut dyn TxSource,
        now: Instant,
    ) -> usize {
        let conn_cr = self.tx_cr;
        let max_frame = self.peer_max_frame();
        let Some(s) = self.at(slot) else {
            return 0;
        };
        if s.done.is_some() || s.we_ended || s.frames_pending() {
            return 0;
        }
        let sid = s.sid;
        let cap = data_cap(s.tx_cr, conn_cr, max_frame, room.len());
        let Some(ws) = self.ws_at(w) else {
            return 0;
        };
        if room.len() < HEADER_LEN {
            return 0;
        }
        let (head, body) = room.split_at_mut(HEADER_LEN);
        let n = if cap > 0 {
            ws.ws
                .tx(now, body.get_mut(..cap).unwrap_or_default(), src)
                .min(cap)
        } else {
            0
        };
        // our close went, or nothing more will: the stream ends with it
        let end = ws.ws.close().is_some() && !ws.ws.wants_write();
        if n == 0 && !end {
            return 0;
        }
        if !stream::data_header(head, sid, n, end) {
            return 0;
        }
        let total = HEADER_LEN.saturating_add(n);
        let n32 = u32::try_from(n).unwrap_or(u32::MAX);
        if let Some(st) = self.at(slot) {
            st.sent = st
                .sent
                .saturating_add(u64::try_from(total).unwrap_or(u64::MAX));
            st.tx_cr = st.tx_cr.saturating_sub(i64::from(n32));
        }
        self.tx_cr = self.tx_cr.saturating_sub(i64::from(n32));
        if end {
            self.stream_ended_by_us(slot, now);
            self.ws_settle(slot, w, now);
        }
        total
    }

    /// The stream's ws connection is done with: the stream closes as C's
    /// close path closes it.
    fn ws_settle(&mut self, slot: usize, w: usize, now: Instant) {
        let Some(close) = self.ws_at(w).and_then(|ws| ws.ws.close()) else {
            return;
        };
        let Some(s) = self.at(slot) else {
            return;
        };
        if s.done.is_some() {
            return;
        }
        match close {
            // failed, or past its close's deadline: abandoned
            Close::Abort => self.close_stream(slot, now, true, None),
            // closed in good order once our END_STREAM has gone; until
            // then the empty DATA that carries it is owed
            Close::Shutdown | Close::Release => {
                if s.we_ended {
                    self.close_stream(slot, now, false, None);
                }
            }
        }
    }

    /// The ws table's place of a closing stream is freed.
    pub(super) fn ws_release(&mut self, slot: usize) {
        for place in &mut self.ws {
            if place.as_ref().is_some_and(|w| w.slot == slot) {
                *place = None;
            }
        }
    }

    /// Whether the frame in hand's stream carries ws, and the rest of a
    /// HEADERS for it is not a block it could take.
    pub(super) fn carries_ws(&self, slot: usize) -> bool {
        self.streams
            .get(slot)
            .and_then(Option::as_ref)
            .is_some_and(|s| matches!(s.phase, StreamPhase::Ws(_)))
    }
}
