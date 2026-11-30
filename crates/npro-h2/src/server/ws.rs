//! The server's side of a stream carrying ws (RFC 8441): an extended
//! CONNECT, which the host checks ([`npro_ws::handshake::server_h2`]) and
//! answers 200 with no `END_STREAM`, the ws connection it made being the
//! stream's from there, or refuses.  One past [`MAX_WS_STREAMS`] is
//! refused, `RST_STREAM` `REFUSED_STREAM`, which RFC 8441 5 lets the peer
//! retry elsewhere.  How the stream then carries it is the connection's,
//! the same at either end.

use npro_core::time::Instant;
use npro_h1::token::Token;
use npro_h1::transaction::Transaction;
use npro_ws::conn::{AsServer as WsServer, Ws};

use super::stream::{Phase as StreamPhase, RespondError};
use super::{AsServer, Server, StreamId};
use crate::conn::Conn;
use crate::conn::ws::{MAX_WS_STREAMS, WsStream};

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
        self.c.asks_ws(sid)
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
        ws: Ws<WsServer>,
        protocol: Option<&[u8]>,
        extensions: Option<&[u8]>,
        now: Instant,
    ) -> Result<(), AcceptWsError> {
        self.c.accept_ws(sid, ws, protocol, extensions, now)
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
        self.c.refuse_ws(sid, now, code, extra)
    }

    /// The ws connection the stream carries, to look at.
    #[must_use]
    pub fn ws(&self, sid: StreamId) -> Option<&Ws<WsServer>> {
        self.c.ws(sid)
    }

    /// The ws connection the stream carries, to act on: to send a message
    /// ([`Ws::send`]), whose payload [`Server::tx`] pulls for the stream,
    /// or to close ([`Ws::close_with`], [`Ws::close_when_flushed`]).
    pub fn ws_mut(&mut self, sid: StreamId) -> Option<&mut Ws<WsServer>> {
        self.c.ws_mut(sid)
    }
}

impl<S: AsRef<[u8]> + AsMut<[u8]>> Conn<S, AsServer> {
    /// [`Server::asks_ws`].
    fn asks_ws(&self, sid: StreamId) -> bool {
        if self
            .settings
            .get(crate::settings::Id::EnableConnectProtocol)
            != 1
        {
            return false;
        }
        let Some(s) = self.stream(sid) else {
            return false;
        };
        if !matches!(s.role.phase, StreamPhase::Http { .. })
            || !s.txn().is_some_and(Transaction::is_awaiting_answer)
        {
            return false;
        }
        s.table.first(Token::ColonMethod) == Some(b"CONNECT")
            && s.table.first(Token::ColonProtocol) == Some(b"websocket")
    }

    /// [`Server::accept_ws`].
    fn accept_ws(
        &mut self,
        sid: StreamId,
        mut ws: Ws<WsServer>,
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
                s.role.ws_refused = true;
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
        s.role.phase = StreamPhase::Ws(w);
        if let Some(place) = self.ws.get_mut(w) {
            *place = Some(WsStream { slot, ws });
        }
        Ok(())
    }

    /// [`Server::refuse_ws`].
    fn refuse_ws(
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
        s.role.ws_refused = true;
        self.settle_stream(sid, now);
        Ok(())
    }

    /// [`Server::ws`].
    fn ws(&self, sid: StreamId) -> Option<&Ws<WsServer>> {
        let s = self.stream(sid)?;
        let StreamPhase::Ws(w) = s.role.phase else {
            return None;
        };
        self.ws.get(w)?.as_ref().map(|w| &w.ws)
    }

    /// [`Server::ws_mut`].
    fn ws_mut(&mut self, sid: StreamId) -> Option<&mut Ws<WsServer>> {
        let slot = self.slot_of(sid)?;
        let w = match self.streams.get(slot)?.as_ref()?.role.phase {
            StreamPhase::Ws(w) => w,
            StreamPhase::Headers | StreamPhase::Http { .. } => return None,
        };
        self.ws.get_mut(w)?.as_mut().map(|w| &mut w.ws)
    }
}
