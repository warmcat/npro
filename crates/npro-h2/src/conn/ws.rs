//! A stream carrying ws (RFC 8441): once the extended CONNECT has been
//! answered 200 the stream's DATA is ws frames both ways, as C carries a
//! ws role on an h2 child wsi, at either end.
//!
//! The ws connection is `npro_ws`'s and lives in a table of its own,
//! bounded apart from the streams since each is several hundred bytes
//! ([`MAX_WS_STREAMS`]).  Its rx is the stream's DATA payload, its tx is
//! pulled into DATA within the peer's credit, and its close ends the
//! stream as C's close path ends it: `END_STREAM` on the DATA that
//! finishes our close, then what the role's close path resets it with.

use npro_core::close::Close;
use npro_core::time::Instant;
use npro_h1::server::{NoPayload, TxSource};
use npro_ws::conn::Ws;

use super::stream;
use super::{Conn, HEADER_LEN, Hooks, InFrame, REPLENISH, Raw, RawRx, Target, data_cap, earliest};

/// The most streams carrying ws at once.
pub const MAX_WS_STREAMS: usize = 4;

/// A ws connection carried by a stream.
#[derive(Clone, Debug)]
pub(crate) struct WsStream<P> {
    /// The stream's slot.
    pub(crate) slot: usize,
    pub(crate) ws: Ws<P>,
}

impl<S: AsRef<[u8]> + AsMut<[u8]>, R: Hooks<S>> Conn<S, R> {
    /// The ws connection at `w`, if the stream at `slot` carries it.
    pub(crate) fn ws_at(&mut self, w: usize) -> Option<&mut WsStream<R::Ws>> {
        self.ws.get_mut(w)?.as_mut()
    }

    /// The ws table's index for the frame target, if it is a stream
    /// carrying ws.
    pub(crate) fn ws_of_target(&self, target: Target) -> Option<(usize, usize)> {
        let Target::Stream(slot) = target else {
            return None;
        };
        let s = self.streams.get(slot)?.as_ref()?;
        R::ws_index(s).map(|w| (slot, w))
    }

    /// Whether a ws stream has something of its own to write.
    pub(crate) fn ws_wants_write(&self) -> bool {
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
    pub(crate) fn ws_rx_pending(&self) -> bool {
        self.ws.iter().flatten().any(|w| w.ws.rx_pending())
    }

    /// What an inflating ws stream gives with no input.
    pub(crate) fn ws_pending_rx<'a>(
        &mut self,
        now: Instant,
        out: &'a mut [u8],
    ) -> RawRx<'a, R::Told> {
        let Some(w) = self
            .ws
            .iter()
            .position(|w| w.as_ref().is_some_and(|w| w.ws.rx_pending()))
        else {
            return RawRx {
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
            return RawRx {
                consumed: 0,
                event: None,
            };
        };
        let r = ws.ws.rx(now, &mut [], out);
        RawRx {
            consumed: 0,
            event: sid.and_then(|sid| r.event.map(|e| (sid, Raw::Ws(e)))),
        }
    }

    /// Whether a ws stream lives, which holds the keep-alive idle off:
    /// C's `immortal_substream_count`.
    pub(crate) fn immortal(&self) -> bool {
        self.ws.iter().any(Option::is_some)
    }

    /// The earliest of the ws streams' deadlines.
    pub(crate) fn ws_next_deadline(&self) -> Option<Instant> {
        self.ws
            .iter()
            .flatten()
            .fold(None, |a, w| earliest(a, w.ws.next_deadline()))
    }

    /// It is `now` for every ws stream.
    pub(crate) fn ws_deadline_passed(&mut self, now: Instant) {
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
    pub(crate) fn ws_piece<'a>(
        &mut self,
        now: Instant,
        frame: &InFrame,
        input: &'a mut [u8],
        at: usize,
        end: usize,
        out: &'a mut [u8],
        slot: usize,
        index: usize,
    ) -> RawRx<'a, R::Told> {
        let offered = end.saturating_sub(at);
        R::peer_spoke(self, now);
        let sid = self.at(slot).map(|s| s.sid);
        let (_, tail) = input.split_at_mut(at.min(input.len()));
        let (piece, _) = tail.split_at_mut(offered.min(tail.len()));
        let Some(ws) = self.ws_at(index) else {
            self.advance(u32::try_from(offered).unwrap_or(u32::MAX));
            return RawRx {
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
                return RawRx {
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
        RawRx {
            consumed: at.saturating_add(taken),
            event: sid.and_then(|sid| rx.event.map(|e| (sid, Raw::Ws(e)))),
        }
    }

    /// What the ws streams owe of their own, each into `out` after
    /// `written`: C's `lws_ws_mux_child_pollout()`, the close, the pong,
    /// before the app's turn.
    pub(crate) fn ws_own_tx(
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
    pub(crate) fn ws_payload_tx(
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
    pub(crate) fn ws_data_frame(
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
    pub(crate) fn ws_settle(&mut self, slot: usize, w: usize, now: Instant) {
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
    pub(crate) fn ws_release(&mut self, slot: usize) {
        for place in &mut self.ws {
            if place.as_ref().is_some_and(|w| w.slot == slot) {
                *place = None;
            }
        }
    }

    /// Whether the frame in hand's stream carries ws, and the rest of a
    /// HEADERS for it is not a block it could take.
    pub(crate) fn carries_ws(&self, slot: usize) -> bool {
        self.streams
            .get(slot)
            .and_then(Option::as_ref)
            .is_some_and(|s| R::ws_index(s).is_some())
    }
}
