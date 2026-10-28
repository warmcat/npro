//! One stream of a server connection: C's child wsi, its h2 state, its
//! credit each way, the storage the host lent it, and the transaction it
//! carries.

use npro_core::time::Instant;
use npro_h1::table::HeaderTable;
use npro_h1::transaction::{
    Body, RESERVED, Response, Settlement, StatusPage, Timeouts, Transaction, check_header,
};
use npro_h1::{Storage, transaction};

use crate::frame::{ErrorCode, Flags, FrameType, HEADER_LEN, Header, Kind, StreamId};
use crate::hpack::{EncodeError, Encoder};

/// RFC 9113 5.1's stream states a server reaches, C's `lws_h2_states`:
/// no stream is reserved, since the server pushes nothing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum State {
    /// Opened by the peer's HEADERS, its block not yet whole.
    Idle,
    /// Both sides may send.
    Open,
    /// The peer ended its side.
    HalfClosedRemote,
    /// We ended ours.
    HalfClosedLocal,
    /// Both ended, or it was reset.
    Closed,
}

impl State {
    /// Whether a frame of `kind` may arrive in this state: C's
    /// `http2_rx_validity[]`, which takes some the RFC does not, and
    /// refuses some it allows, deliberately (port-plan, phase 2).
    #[must_use]
    pub const fn takes(self, kind: FrameType) -> bool {
        use FrameType as F;
        match self {
            Self::Idle => matches!(
                kind,
                F::Settings | F::Priority | F::Headers | F::Continuation
            ),
            Self::Open | Self::HalfClosedLocal => matches!(
                kind,
                F::Data
                    | F::Headers
                    | F::Priority
                    | F::RstStream
                    | F::Settings
                    | F::PushPromise
                    | F::Ping
                    | F::Goaway
                    | F::WindowUpdate
                    | F::Continuation
            ),
            Self::HalfClosedRemote | Self::Closed => matches!(
                kind,
                F::Settings | F::WindowUpdate | F::Priority | F::RstStream
            ),
        }
    }
}

/// Why a response cannot be composed on a stream.
pub use npro_h1::transaction::RespondError;

/// Where the stream's own payload is: a status page's body, kept in its
/// storage after the frames, sent as DATA within credit.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum OwnPayload {
    None,
    /// `out[at..end]` is still to go.
    Page {
        at: usize,
        end: usize,
    },
}

/// What the stream carries.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Phase {
    /// Its request's block is being decoded into its table.
    Headers,
    /// Its request is in hand: the transaction, and whether an empty DATA
    /// with `END_STREAM` is owed to end it.
    Http {
        txn: Transaction<()>,
        /// A body with no length is bounded by this much more.
        budget: u64,
        end_due: bool,
    },
    /// It carries ws (RFC 8441), in the connection's ws table at this
    /// index.
    #[cfg(feature = "ws")]
    Ws(usize),
}

/// How the stream ended: [`crate::server::Server::take_closed`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Closed {
    /// Which stream.
    pub stream: StreamId,
    /// The peer reset it, with this code.
    pub by_peer: Option<u32>,
    /// The status it was answered with, if it was: the last composed for
    /// it, for the access log.
    pub answered: Option<u16>,
    /// How many bytes the connection wrote for it, frames and all.
    pub sent: u64,
    /// The request was given to the application.
    pub told: bool,
}

/// A stream of the connection.
#[derive(Clone, Debug)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "C's per-stream flags, each a fact of its own that no state implies: the peer's END_STREAM, the block's END_HEADERS, our END_STREAM, our RST_STREAM, the request told, a ws handshake refused"
)]
pub(super) struct Stream<S> {
    pub(super) sid: StreamId,
    pub(super) state: State,
    /// The peer's `END_STREAM` was taken: C's `END_STREAM`, the one source
    /// of "the peer closed its side".
    pub(super) peer_ended: bool,
    /// The request's block is whole.
    pub(super) end_headers: bool,
    /// Our `END_STREAM` has been written.
    pub(super) we_ended: bool,
    /// Our `RST_STREAM` for it is queued or sent.
    pub(super) rst_queued: bool,
    /// Our credit to send on it.
    pub(super) tx_cr: i64,
    /// What we gave the peer to send on it.
    pub(super) peer_cr_est: i64,
    /// Its request's headers.
    pub(super) table: HeaderTable<S>,
    /// Its composed frames, and a status page's body after them.
    out: S,
    out_len: usize,
    out_sent: usize,
    own: OwnPayload,
    pub(super) phase: Phase,
    /// Bytes written for it.
    pub(super) sent: u64,
    pub(super) answered: Option<u16>,
    /// The request was given to the application.
    pub(super) told: bool,
    pub(super) peer_rst: Option<u32>,
    /// Its extended CONNECT was refused, or could not be carried: the
    /// close path resets it with `REFUSED_STREAM`, as C's does for a ws
    /// handshake that failed.
    #[cfg(feature = "ws")]
    pub(super) ws_refused: bool,
    /// It is over, and its storage is to be taken.
    pub(super) done: Option<Closed>,
}

impl<S: AsRef<[u8]> + AsMut<[u8]>> Stream<S> {
    pub(super) const fn new(
        sid: StreamId,
        state: State,
        table: HeaderTable<S>,
        out: S,
        tx_cr: i64,
        peer_cr_est: i64,
    ) -> Self {
        Self {
            sid,
            state,
            peer_ended: false,
            end_headers: false,
            we_ended: false,
            rst_queued: false,
            tx_cr,
            peer_cr_est,
            table,
            out,
            out_len: 0,
            out_sent: 0,
            own: OwnPayload::None,
            phase: Phase::Headers,
            sent: 0,
            answered: None,
            told: false,
            peer_rst: None,
            #[cfg(feature = "ws")]
            ws_refused: false,
            done: None,
        }
    }

    /// The storage back, the stream being done with.
    pub(super) fn into_storage(self) -> Storage<S> {
        Storage {
            table: self.table.into_storage(),
            out: self.out,
        }
    }

    /// Whether it holds storage while still waiting on the peer: what
    /// C's `lws_mux_ah_cap_reached()` counts.
    pub(super) const fn waits_on_peer(&self) -> bool {
        !self.peer_ended && !matches!(self.state, State::Closed)
    }

    /// The transaction, if a request is in hand.
    pub(super) const fn txn(&self) -> Option<&Transaction<()>> {
        match &self.phase {
            Phase::Http { txn, .. } => Some(txn),
            Phase::Headers => None,
            #[cfg(feature = "ws")]
            Phase::Ws(_) => None,
        }
    }

    pub(super) const fn txn_mut(&mut self) -> Option<&mut Transaction<()>> {
        match &mut self.phase {
            Phase::Http { txn, .. } => Some(txn),
            Phase::Headers => None,
            #[cfg(feature = "ws")]
            Phase::Ws(_) => None,
        }
    }

    /// Whether the stream has composed frames, or its own payload, still
    /// to write.
    pub(super) const fn has_own(&self) -> bool {
        self.out_sent < self.out_len || !matches!(self.own, OwnPayload::None)
    }

    /// Whether composed frames are still to go, before anything else of
    /// the stream's.
    pub(super) const fn frames_pending(&self) -> bool {
        self.out_sent < self.out_len
    }

    /// Writes what is left of the composed frames into `room`: how much.
    pub(super) fn drain_frames(&mut self, room: &mut [u8]) -> usize {
        let rest = self
            .out
            .as_ref()
            .get(self.out_sent..self.out_len)
            .unwrap_or_default();
        let n = rest.len().min(room.len());
        if let (Some(d), Some(s)) = (room.get_mut(..n), rest.get(..n)) {
            d.copy_from_slice(s);
        }
        self.out_sent = self.out_sent.saturating_add(n);
        self.sent = self
            .sent
            .saturating_add(u64::try_from(n).unwrap_or(u64::MAX));
        n
    }

    /// The stream's own payload still to go, if any: how much.
    pub(super) const fn own_payload_left(&self) -> usize {
        match self.own {
            OwnPayload::None => 0,
            OwnPayload::Page { at, end } => end.saturating_sub(at),
        }
    }

    /// Copies up to `n` bytes of the stream's own payload into `room`,
    /// taking them: how many.
    pub(super) fn take_own_payload(&mut self, room: &mut [u8]) -> usize {
        let OwnPayload::Page { at, end } = self.own else {
            return 0;
        };
        let piece = self.out.as_ref().get(at..end).unwrap_or_default();
        let n = piece.len().min(room.len());
        if let (Some(d), Some(s)) = (room.get_mut(..n), piece.get(..n)) {
            d.copy_from_slice(s);
        }
        let at = at.saturating_add(n);
        self.own = if at >= end {
            OwnPayload::None
        } else {
            OwnPayload::Page { at, end }
        };
        n
    }

    /// Composes a header block with `f` into the stream's storage, framed
    /// as HEADERS and what CONTINUATION it needs under `max_frame`, with
    /// `END_STREAM` on the HEADERS if `end_stream`; `after` bytes are left
    /// free after the frames for the stream's own payload.  All or
    /// nothing: on an error the storage holds nothing.
    fn compose(
        &mut self,
        max_frame: u32,
        end_stream: bool,
        f: impl FnOnce(&mut Encoder<'_>) -> Result<(), EncodeError>,
    ) -> Result<usize, RespondError> {
        self.out_len = 0;
        self.out_sent = 0;
        self.own = OwnPayload::None;
        let out = self.out.as_mut();
        let block_len = {
            let room = out.get_mut(HEADER_LEN..).ok_or(RespondError::TooLong)?;
            let mut e = Encoder::new(room);
            f(&mut e).map_err(|err| match err {
                EncodeError::TooSmall => RespondError::TooLong,
                EncodeError::Name => RespondError::Header(transaction::HeaderRefused::Name),
                EncodeError::Value | EncodeError::DuplicatePseudo => {
                    RespondError::Header(transaction::HeaderRefused::Value)
                }
            })?;
            e.len()
        };
        let total = frame_block(out, block_len, max_frame, self.sid, end_stream)?;
        self.out_len = total;
        Ok(total)
    }

    /// Answers the request with `r`: the HEADERS, `END_STREAM` on them if
    /// nothing is owed.
    pub(super) fn respond(&mut self, r: &Response<'_>, max_frame: u32) -> Result<(), RespondError> {
        let Phase::Http { txn, .. } = &self.phase else {
            return Err(RespondError::NotNow);
        };
        if !txn.is_awaiting_answer() {
            return Err(RespondError::NotNow);
        }
        for (name, value) in r.headers {
            check_header(name, value, &RESERVED).map_err(RespondError::Header)?;
        }
        let bodiless = r.is_bodiless() || txn.is_head();
        let owed_nothing = bodiless || r.content_length == Some(0);
        self.compose(max_frame, owed_nothing, |e| {
            e.status(r.status)?;
            if let Some(ct) = r.content_type {
                e.header(b"content-type", ct)?;
            }
            if let Some(n) = r.content_length {
                let mut d = [0u8; 20];
                e.header(b"content-length", transaction::decimal(n, &mut d))?;
            }
            for (name, value) in r.headers {
                e.header(name, value)?;
            }
            Ok(())
        })?;
        let Phase::Http { txn: t, .. } = &mut self.phase else {
            return Err(RespondError::NotNow);
        };
        t.respond(r)?;
        self.answered = Some(r.status);
        Ok(())
    }

    /// Answers with C's status page for `code`, `headers` after its own:
    /// the HEADERS, and the page's body as the stream's own payload, none
    /// for a HEAD.  The transaction is done with.
    pub(super) fn status(
        &mut self,
        code: u16,
        text: &[u8],
        headers: &[(&[u8], &[u8])],
        max_frame: u32,
    ) -> Result<(), RespondError> {
        let Phase::Http { txn, .. } = &self.phase else {
            return Err(RespondError::NotNow);
        };
        if !txn.is_awaiting_answer() {
            return Err(RespondError::NotNow);
        }
        for (name, value) in headers {
            check_header(name, value, &RESERVED).map_err(RespondError::Header)?;
        }
        let head_only = txn.is_head();
        let page = StatusPage::new(code, text);
        let page_len = page.len().ok_or(RespondError::TooLong)?;
        let frames = self.compose(max_frame, head_only, |e| {
            e.status(code)?;
            e.header(b"content-type", b"text/html")?;
            // C adds the extra headers here, before the length
            for (name, value) in headers {
                e.header(name, value)?;
            }
            let mut d = [0u8; 20];
            let len = u64::try_from(page_len).map_err(|_| EncodeError::TooSmall)?;
            e.header(b"content-length", transaction::decimal(len, &mut d))?;
            Ok(())
        })?;
        if !head_only {
            let end = frames.checked_add(page_len).ok_or(RespondError::TooLong)?;
            let room = self
                .out
                .as_mut()
                .get_mut(frames..end)
                .ok_or(RespondError::TooLong)?;
            if page.write(room) != Some(page_len) {
                self.out_len = 0;
                return Err(RespondError::TooLong);
            }
            self.own = OwnPayload::Page { at: frames, end };
        }
        let Phase::Http { txn: t, .. } = &mut self.phase else {
            return Err(RespondError::NotNow);
        };
        t.answered_whole()?;
        self.answered = Some(code);
        Ok(())
    }

    /// Answers with a redirect to `location`, as C's `lws_http_redirect()`
    /// composes it, `headers` after; and is done with the transaction.
    pub(super) fn redirect(
        &mut self,
        code: u16,
        location: &[u8],
        headers: &[(&[u8], &[u8])],
        max_frame: u32,
    ) -> Result<(), RespondError> {
        let Phase::Http { txn, .. } = &self.phase else {
            return Err(RespondError::NotNow);
        };
        if !txn.is_awaiting_answer() {
            return Err(RespondError::NotNow);
        }
        check_header(b"location", location, &[]).map_err(RespondError::Header)?;
        for (name, value) in headers {
            check_header(name, value, &RESERVED).map_err(RespondError::Header)?;
        }
        self.compose(max_frame, true, |e| {
            e.status(code)?;
            e.header(b"location", location)?;
            e.header(b"content-type", b"text/html")?;
            e.header(b"content-length", b"0")?;
            for (name, value) in headers {
                e.header(name, value)?;
            }
            Ok(())
        })?;
        let Phase::Http { txn: t, .. } = &mut self.phase else {
            return Err(RespondError::NotNow);
        };
        t.answered_whole()?;
        self.answered = Some(code);
        Ok(())
    }

    /// Composes the HEADERS of a ws stream's answer, `:status 200`, the
    /// subprotocol if one was agreed and the extensions if any, with no
    /// `END_STREAM`: C's `lws_h2_ws_handshake()`.
    #[cfg(feature = "ws")]
    pub(super) fn ws_accepted(
        &mut self,
        protocol: Option<&[u8]>,
        extensions: Option<&[u8]>,
        max_frame: u32,
    ) -> Result<(), RespondError> {
        self.compose(max_frame, false, |e| {
            e.status(200)?;
            if let Some(p) = protocol {
                e.header(b"sec-websocket-protocol", p)?;
            }
            if let Some(x) = extensions {
                e.header(b"sec-websocket-extensions", x)?;
            }
            Ok(())
        })?;
        self.answered = Some(200);
        self.told = true;
        Ok(())
    }

    /// Whether the transaction is over and the stream has nothing more of
    /// its own to write: see [`Settlement`].
    pub(super) const fn settlement(&self) -> Settlement {
        match self.phase {
            // the END_STREAM that ends it is still to go
            Phase::Http { end_due: true, .. } => Settlement::NotYet,
            Phase::Http { txn, .. } if !self.has_own() => txn.answer_settlement(),
            Phase::Http { .. } | Phase::Headers => Settlement::NotYet,
            // a ws stream settles by its close
            #[cfg(feature = "ws")]
            Phase::Ws(_) => Settlement::NotYet,
        }
    }

    /// The next deadline of what the stream carries.
    pub(super) const fn next_deadline(&self) -> Option<Instant> {
        match self.txn() {
            Some(t) => t.next_deadline(),
            None => None,
        }
    }

    /// The request's body, as the transaction has it.
    pub(super) const fn body(&self) -> Option<Body<()>> {
        match self.txn() {
            Some(t) => Some(t.body()),
            None => None,
        }
    }

    /// The transaction's timers renewed as `t` says: see
    /// [`Transaction::body_taken`].
    pub(super) fn body_taken(
        &mut self,
        body: Body<()>,
        consumed: bool,
        now: Instant,
        t: &Timeouts,
    ) {
        if let Phase::Http { txn, .. } = &mut self.phase {
            txn.body_taken(body, consumed, now, t);
        }
    }

    /// The stream's end, as far as it is known now.
    pub(super) const fn closed(&self, by_peer: Option<u32>) -> Closed {
        Closed {
            stream: self.sid,
            by_peer,
            answered: self.answered,
            sent: self.sent,
            told: self.told,
        }
    }
}

/// Frames a header block of `block_len` bytes lying at `out[HEADER_LEN..]`
/// in place: a HEADERS of at most `max_frame` bytes with `END_HEADERS` if
/// it is all, else CONTINUATION frames after it, each needing its own
/// header, for which the later pieces are moved up.  Returns the frames'
/// total length.
fn frame_block(
    out: &mut [u8],
    block_len: usize,
    max_frame: u32,
    sid: StreamId,
    end_stream: bool,
) -> Result<usize, RespondError> {
    let max = usize::try_from(max_frame).map_err(|_| RespondError::TooLong)?;
    if max == 0 {
        return Err(RespondError::TooLong);
    }
    // how many frames, and the last piece's length
    let frames = block_len.div_ceil(max).max(1);
    let total = frames
        .checked_mul(HEADER_LEN)
        .and_then(|h| h.checked_add(block_len))
        .ok_or(RespondError::TooLong)?;
    if total > out.len() {
        return Err(RespondError::TooLong);
    }
    // move the later pieces up, last first, so none is overwritten
    for i in (1..frames).rev() {
        let src = HEADER_LEN
            .checked_add(i.checked_mul(max).ok_or(RespondError::TooLong)?)
            .ok_or(RespondError::TooLong)?;
        let len = block_len.saturating_sub(i.saturating_mul(max)).min(max);
        let dst = src
            .checked_add(i.checked_mul(HEADER_LEN).ok_or(RespondError::TooLong)?)
            .ok_or(RespondError::TooLong)?;
        let src_end = src.checked_add(len).ok_or(RespondError::TooLong)?;
        if src_end > out.len() || dst.checked_add(len).is_none_or(|e| e > out.len()) {
            return Err(RespondError::TooLong);
        }
        out.copy_within(src..src_end, dst);
    }
    for i in 0..frames {
        let at = i
            .checked_mul(max.saturating_add(HEADER_LEN))
            .ok_or(RespondError::TooLong)?;
        let len = block_len.saturating_sub(i.saturating_mul(max)).min(max);
        let last = i.saturating_add(1) == frames;
        let mut flags = Flags::NONE;
        if last {
            flags = flags | Flags::END_HEADERS;
        }
        if i == 0 && end_stream {
            flags = flags | Flags::END_STREAM;
        }
        let kind = if i == 0 {
            FrameType::Headers
        } else {
            FrameType::Continuation
        };
        let hdr = Header {
            length: u32::try_from(len).map_err(|_| RespondError::TooLong)?,
            kind: Kind::Known(kind),
            flags,
            stream: sid,
        };
        hdr.write(out.get_mut(at..).ok_or(RespondError::TooLong)?)
            .map_err(|_| RespondError::TooLong)?;
    }
    Ok(total)
}

/// The least storage a stream's `out` may have, for the status pages the
/// stream composes itself: as the h1 server's [`npro_h1::server::MIN_OUT`].
pub const MIN_OUT: usize = npro_h1::server::MIN_OUT;

/// The error code the close path resets a stream with, C's
/// `rops_close_kill_connection_h2()`: `None` when nothing is to be sent.
pub(super) const fn close_rst(
    we_ended: bool,
    peer_ended: bool,
    state: State,
    abandoned: bool,
) -> Option<ErrorCode> {
    if matches!(state, State::Closed) {
        return None;
    }
    if we_ended && !peer_ended {
        // the whole answer went before the peer finished its request:
        // tell it to stop sending, without error (RFC 9113 8.1)
        return Some(ErrorCode::NoError);
    }
    if !we_ended && !matches!(state, State::Idle) && abandoned {
        // going away before its answer ended: nothing else would tell
        // the peer the rest is not coming
        return Some(ErrorCode::Cancel);
    }
    None
}

/// A DATA frame's header for `len` payload bytes on `sid`, `END_STREAM` if
/// `end`.
pub(super) fn data_header(out: &mut [u8], sid: StreamId, len: usize, end: bool) -> bool {
    let Ok(length) = u32::try_from(len) else {
        return false;
    };
    let flags = if end { Flags::END_STREAM } else { Flags::NONE };
    Header {
        length,
        kind: Kind::Known(FrameType::Data),
        flags,
        stream: sid,
    }
    .write(out)
    .is_ok()
}

#[cfg(test)]
mod tests {
    extern crate alloc;

    use super::*;
    use alloc::vec;
    use alloc::vec::Vec;
    use npro_core::time::Instant;
    use npro_h1::table::DEFAULT_CAPACITY;

    const T0: Instant = Instant::from_micros(1_000_000);

    fn stream() -> Stream<Vec<u8>> {
        let table = HeaderTable::new(vec![0u8; DEFAULT_CAPACITY]).unwrap();
        let mut s = Stream::new(
            StreamId::new(1).unwrap(),
            State::Open,
            table,
            vec![0u8; 1024],
            65535,
            0,
        );
        s.phase = Phase::Http {
            txn: Transaction::new(Body::Over, false, T0, &Timeouts::DEFAULT),
            budget: 0,
            end_due: false,
        };
        s
    }

    #[test]
    fn the_status_page_is_cs_frames_then_its_body_within_credit() {
        let mut s = stream();
        s.status(431, b"Oversized headers", &[], 16384).unwrap();
        // the HEADERS of h2-oversized-headers, 57 bytes, END_HEADERS alone
        let mut room = [0u8; 256];
        let n = s.drain_frames(&mut room);
        assert_eq!(n, 9 + 57);
        assert_eq!(&room[..9], [0, 0, 57, 1, 4, 0, 0, 0, 1]);
        assert!(room[9..n].starts_with(b"\x00\x07:status\x03431\x00\x0ccontent-type\x09text/html"));
        assert!(room[..n].ends_with(b"\x00\x0econtent-length\x03190"));
        assert!(!s.frames_pending());
        assert_eq!(s.own_payload_left(), 190);
        let mut piece = [0u8; 100];
        assert_eq!(s.take_own_payload(&mut piece), 100);
        assert!(piece.starts_with(b"<html>"));
        assert_eq!(s.take_own_payload(&mut piece), 90);
        assert_eq!(s.own_payload_left(), 0);
        assert_eq!(s.settlement(), Settlement::Done);
        assert_eq!(s.answered, Some(431));
    }

    #[test]
    fn a_block_over_the_peers_frame_size_is_continued() {
        let mut out = vec![0u8; 64];
        // a block of 10 bytes, framed at 4
        for (i, b) in out[HEADER_LEN..HEADER_LEN + 10].iter_mut().enumerate() {
            *b = u8::try_from(i).unwrap();
        }
        let total = frame_block(&mut out, 10, 4, StreamId::new(3).unwrap(), true).unwrap();
        assert_eq!(total, 3 * 9 + 10);
        assert_eq!(&out[..13], [0, 0, 4, 1, 1, 0, 0, 0, 3, 0, 1, 2, 3]);
        assert_eq!(&out[13..26], [0, 0, 4, 9, 0, 0, 0, 0, 3, 4, 5, 6, 7]);
        assert_eq!(&out[26..37], [0, 0, 2, 9, 4, 0, 0, 0, 3, 8, 9]);
        // no room for the extra headers
        let mut small = vec![0u8; 9 + 10 + 8];
        assert_eq!(
            frame_block(&mut small, 10, 4, StreamId::new(3).unwrap(), false),
            Err(RespondError::TooLong)
        );
        // an empty block is one empty HEADERS
        let mut empty = vec![0u8; 16];
        assert_eq!(
            frame_block(&mut empty, 0, 4, StreamId::new(3).unwrap(), false),
            Ok(9)
        );
    }

    #[test]
    fn a_response_ends_the_stream_on_its_headers_only_when_nothing_is_owed() {
        let r = Response {
            status: 200,
            content_type: Some(b"text/plain"),
            content_length: Some(3),
            headers: &[],
        };
        let mut s = stream();
        s.respond(&r, 16384).unwrap();
        let mut room = [0u8; 256];
        let n = s.drain_frames(&mut room);
        // h2c-upgrade's HEADERS: 56 bytes, END_HEADERS
        assert_eq!(&room[..9], [0, 0, 56, 1, 4, 0, 0, 0, 1]);
        assert!(room[..n].ends_with(b"content-length\x013"));
        assert_eq!(s.respond(&r, 16384), Err(RespondError::NotNow));
        let mut none = stream();
        none.respond(
            &Response {
                content_length: Some(0),
                ..r
            },
            16384,
        )
        .unwrap();
        let m = none.drain_frames(&mut room);
        assert_eq!(room[4], 5);
        assert!(m > 9);
        let mut head = stream();
        if let Phase::Http { txn, .. } = &mut head.phase {
            *txn = Transaction::new(Body::Over, true, T0, &Timeouts::DEFAULT);
        }
        head.respond(&r, 16384).unwrap();
        head.drain_frames(&mut room);
        assert_eq!(room[4], 5);
    }

    #[test]
    fn a_refused_header_leaves_the_request_unanswered() {
        let mut s = stream();
        let r = Response {
            status: 200,
            content_type: None,
            content_length: Some(0),
            headers: &[(b"content-length", b"1")],
        };
        assert!(matches!(s.respond(&r, 16384), Err(RespondError::Header(_))));
        assert!(!s.has_own());
        assert!(s.txn().unwrap().is_awaiting_answer());
        let mut long = stream();
        let big = [b'a'; 2000];
        let r = Response {
            headers: &[(b"x", &big)],
            ..r
        };
        assert_eq!(long.respond(&r, 16384), Err(RespondError::TooLong));
        assert!(!long.has_own());
        assert!(long.txn().unwrap().is_awaiting_answer());
    }

    #[test]
    fn the_close_paths_rst_is_cs() {
        use State as St;
        assert_eq!(
            close_rst(true, false, St::HalfClosedLocal, false),
            Some(ErrorCode::NoError)
        );
        assert_eq!(close_rst(true, true, St::Closed, false), None);
        assert_eq!(
            close_rst(false, false, St::Open, true),
            Some(ErrorCode::Cancel)
        );
        assert_eq!(close_rst(false, false, St::Idle, true), None);
        assert_eq!(close_rst(false, true, St::HalfClosedRemote, false), None);
    }
}
