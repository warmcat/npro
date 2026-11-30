//! What a server's stream carries: its request's transaction and the
//! answer composed for it, or a ws connection.

use npro_core::time::Instant;
use npro_h1::transaction;
use npro_h1::transaction::{
    Body, RESERVED, Response, Settlement, StatusPage, Timeouts, Transaction, check_header,
};

use crate::conn::stream::State;
use crate::frame::{ErrorCode, StreamId};
use crate::hpack::EncodeError;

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

/// What a server keeps of a stream.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Serving {
    pub(super) phase: Phase,
    own: OwnPayload,
    pub(super) answered: Option<u16>,
    /// The request was given to the application.
    pub(super) told: bool,
    /// Its extended CONNECT was refused, or could not be carried: the
    /// close path resets it with `REFUSED_STREAM`, as C's does for a ws
    /// handshake that failed.
    #[cfg(feature = "ws")]
    pub(super) ws_refused: bool,
}

impl Serving {
    /// A stream whose request's block is still to come.
    pub(super) const fn new() -> Self {
        Self {
            phase: Phase::Headers,
            own: OwnPayload::None,
            answered: None,
            told: false,
            #[cfg(feature = "ws")]
            ws_refused: false,
        }
    }
}

/// A stream of a server's connection.
pub(super) type Stream<S> = crate::conn::stream::Stream<S, Serving>;

impl<S: AsRef<[u8]> + AsMut<[u8]>> Stream<S> {
    /// Whether it holds storage while still waiting on the peer: what
    /// C's `lws_mux_ah_cap_reached()` counts.
    pub(super) const fn waits_on_peer(&self) -> bool {
        !self.peer_ended && !matches!(self.state, State::Closed)
    }

    /// The transaction, if a request is in hand.
    pub(super) const fn txn(&self) -> Option<&Transaction<()>> {
        match &self.role.phase {
            Phase::Http { txn, .. } => Some(txn),
            Phase::Headers => None,
            #[cfg(feature = "ws")]
            Phase::Ws(_) => None,
        }
    }

    pub(super) const fn txn_mut(&mut self) -> Option<&mut Transaction<()>> {
        match &mut self.role.phase {
            Phase::Http { txn, .. } => Some(txn),
            Phase::Headers => None,
            #[cfg(feature = "ws")]
            Phase::Ws(_) => None,
        }
    }

    /// Whether the stream has composed frames, or its own payload, still
    /// to write.
    pub(super) const fn has_own(&self) -> bool {
        self.out_sent < self.out_len || !matches!(self.role.own, OwnPayload::None)
    }

    /// The stream's own payload still to go, if any: how much.
    pub(super) const fn own_payload_left(&self) -> usize {
        match self.role.own {
            OwnPayload::None => 0,
            OwnPayload::Page { at, end } => end.saturating_sub(at),
        }
    }

    /// Copies up to `n` bytes of the stream's own payload into `room`,
    /// taking them: how many.
    pub(super) fn take_own_payload(&mut self, room: &mut [u8]) -> usize {
        let OwnPayload::Page { at, end } = self.role.own else {
            return 0;
        };
        let piece = self.out.as_ref().get(at..end).unwrap_or_default();
        let n = piece.len().min(room.len());
        if let (Some(d), Some(s)) = (room.get_mut(..n), piece.get(..n)) {
            d.copy_from_slice(s);
        }
        let at = at.saturating_add(n);
        self.role.own = if at >= end {
            OwnPayload::None
        } else {
            OwnPayload::Page { at, end }
        };
        n
    }

    /// Answers the request with `r`: the HEADERS, `END_STREAM` on them if
    /// nothing is owed.
    pub(super) fn respond(&mut self, r: &Response<'_>, max_frame: u32) -> Result<(), RespondError> {
        let Phase::Http { txn, .. } = &self.role.phase else {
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
        self.role.own = OwnPayload::None;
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
        let Phase::Http { txn: t, .. } = &mut self.role.phase else {
            return Err(RespondError::NotNow);
        };
        t.respond(r)?;
        self.role.answered = Some(r.status);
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
        let Phase::Http { txn, .. } = &self.role.phase else {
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
        self.role.own = OwnPayload::None;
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
            self.role.own = OwnPayload::Page { at: frames, end };
        }
        let Phase::Http { txn: t, .. } = &mut self.role.phase else {
            return Err(RespondError::NotNow);
        };
        t.answered_whole()?;
        self.role.answered = Some(code);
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
        let Phase::Http { txn, .. } = &self.role.phase else {
            return Err(RespondError::NotNow);
        };
        if !txn.is_awaiting_answer() {
            return Err(RespondError::NotNow);
        }
        check_header(b"location", location, &[]).map_err(RespondError::Header)?;
        for (name, value) in headers {
            check_header(name, value, &RESERVED).map_err(RespondError::Header)?;
        }
        self.role.own = OwnPayload::None;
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
        let Phase::Http { txn: t, .. } = &mut self.role.phase else {
            return Err(RespondError::NotNow);
        };
        t.answered_whole()?;
        self.role.answered = Some(code);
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
        self.role.own = OwnPayload::None;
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
        self.role.answered = Some(200);
        self.role.told = true;
        Ok(())
    }

    /// Whether the transaction is over and the stream has nothing more of
    /// its own to write: see [`Settlement`].
    pub(super) const fn settlement(&self) -> Settlement {
        match self.role.phase {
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
        if let Phase::Http { txn, .. } = &mut self.role.phase {
            txn.body_taken(body, consumed, now, t);
        }
    }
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

#[cfg(test)]
mod tests {
    extern crate alloc;

    use super::*;
    use alloc::vec;
    use alloc::vec::Vec;
    use npro_core::time::Instant;
    use npro_h1::table::{DEFAULT_CAPACITY, HeaderTable};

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
            Serving::new(),
        );
        s.role.phase = Phase::Http {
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
        assert_eq!(s.role.answered, Some(431));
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
        if let Phase::Http { txn, .. } = &mut head.role.phase {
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
