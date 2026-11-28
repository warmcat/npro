//! What a stream is told, and the handles some events lend to answer them.
//!
//! [`crate::ss::Ss::poll_event`] gives one [`Event`] at a time: which
//! stream, its `&mut U`, and what happened.  An event may lend a handle
//! to act on it there and then: a request's [`Txn`] to read the request
//! and answer it, or a [`Tx`] to fill with payload.  Anything else is a
//! call made on the [`crate::ss::Ss`] after the event.

use core::net::SocketAddr;
use core::time::Duration;

use npro_core::random::Random;
use npro_core::time::Instant;
use npro_h1::client::Client;
use npro_h1::head;
use npro_h1::server::{self, Response as H1Response, Server, TxSource};
use npro_h1::table::{Fragments, HeaderTable};
use npro_h1::token::{Lookup, Token, lookup};
use npro_h2::frame::StreamId as Sid;
use npro_h2::server::{self as h2, Server as H2Server};
use npro_io::conn::{RoleMut, TxTarget};
use npro_io::driver::Driver;
use npro_io::tls::RecordLayer;
use npro_ws::conn::Kind as WsKind;

use crate::id::StreamId;
use crate::policy::{Listener, Payload, Route, Vhost, Ws};

/// Something that happened to a stream.
#[derive(Debug)]
pub struct Event<'a, U, S, R, T> {
    /// The stream.
    pub stream: StreamId,
    /// The stream's own state, given when it was made.
    pub user: &'a mut U,
    /// What happened.
    pub kind: Kind<'a, S, R, T>,
}

/// What happened to a stream.
#[derive(Debug)]
pub enum Kind<'a, S, R, T> {
    /// A request's head is in, C's `SERVER_TXN`: read it, and answer it,
    /// through the [`Txn`].
    ServerTxn(Txn<'a, S>),
    /// The request became ws, with this subprotocol, C's
    /// `SERVER_UPGRADE`: from here the stream's payload is messages.
    ServerUpgrade {
        /// The subprotocol agreed, of the route's.
        protocol: &'a [u8],
        /// The route it was on, whose `to` says what serves it.
        route: &'a Route<'a>,
    },
    /// The request asked to switch its connection, to ws, or with
    /// `CONNECT` to a tunnel, which npro makes nowhere, and was refused as
    /// C refuses it: the connection closes once the refusal has gone.
    UpgradeRefused(Refusal),
    /// A stream that asked for ws on connecting has the server's
    /// agreement, C's `CLIENT_ESTABLISHED`: from here its payload is
    /// messages.
    ClientUpgraded {
        /// The subprotocol the server chose, of those offered, if one.
        protocol: Option<&'a [u8]>,
    },
    /// A stream that asked for ws on connecting
    /// ([`crate::ss::Ss::connect_ws`]) was not switched: the server's
    /// status, or 101 for an agreement the key did not accept.  The
    /// connection is dropped, as C drops it, and the stream is told it
    /// is gone.
    NotUpgraded {
        /// What the server answered.
        status: u16,
    },
    /// The request's transaction is over: what it was answered with, and
    /// what that took.  Told once for every request told, as
    /// [`Kind::ServerTxn`], [`Kind::ServerUpgrade`] or
    /// [`Kind::UpgradeRefused`]: when its answer has been handed to the
    /// connection whole, or, if the connection goes first, or carried
    /// ws from it, before [`Kind::Disconnected`].  For the access log,
    /// whose line is written at C's `lws_http_transaction_completed()`
    /// ([`crate::access`]).
    ServerTxnEnd(Ended),
    /// A stream that connected out has its answer's head, C's
    /// `ESTABLISHED_CLIENT_HTTP`, and so is connected, as the peer has
    /// agreed: read it through the [`Resp`].  Its body follows as
    /// [`Kind::Rx`].
    Response(Resp<'a, S>),
    /// A stream that connected out could not be: the address did not
    /// resolve, the connect was refused, or its tls could not be made.
    /// The stream is gone, as after [`Kind::Disconnected`].
    ConnectFailed,
    /// The peer's payload: a piece of a request's body, or of a ws
    /// message.
    Rx {
        /// The piece.
        data: &'a [u8],
        /// Whether it ends the body or the message.
        end: End,
    },
    /// The stream asked to write, and can: fill the [`Tx`].
    Tx(Tx<'a, S, R, T>),
    /// A pong came, for a ping npro sent.
    Pong,
    /// The peer closed: the stream is told [`Kind::Disconnected`] once the
    /// connection is done with.
    PeerClose {
        /// The ws close's status code, if it gave one.
        code: Option<u16>,
    },
    /// The stream's connection is gone, and so is the stream: its id is
    /// refused from here, and its `U` dropped before the next event.  So
    /// too when a request on a connection that served the stream before
    /// takes the h2c upgrade: the request is another stream's, on the
    /// connection now h2, and this one is told first.
    Disconnected,
}

/// A transaction over: [`Kind::ServerTxnEnd`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Ended {
    /// The status it was answered with, the last status line composed
    /// for it, 101 for ws agreed; or `None` if its connection went
    /// unanswered.  C's `access_log.response`, which is 0 then.
    pub status: Option<u16>,
    /// How many bytes the connection wrote from the request's head to
    /// the end: the answer's head and payload, the plaintext before any
    /// tls; for ws, the 101 and every frame.  C's `access_log.sent`.
    pub sent: u64,
}

/// Whether what a stream's peer sends is given to it: [`crate::ss::Ss::flow`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Flow {
    /// It is, as it comes.
    Given,
    /// It waits in the connection's buffer, and the peer is held back
    /// once that is full.
    Held,
}

/// A response's head, in hand: [`Kind::Response`].
#[derive(Debug)]
pub struct Resp<'a, S> {
    pub(crate) client: &'a Client<S>,
}

impl<S: AsRef<[u8]> + AsMut<[u8]>> Resp<'_, S> {
    /// The status.
    #[must_use]
    pub fn status(&self) -> u16 {
        self.client.status().unwrap_or(0)
    }

    /// The value of the response's header `name`, any case, without its
    /// `:`, as [`Txn::header`] finds a request's: the first, of one that
    /// came more than once.
    #[must_use]
    pub fn header(&self, name: &[u8]) -> Option<&[u8]> {
        header(self.client.response(), name)
    }

    /// Every value of the response's header `name`, in order, for one
    /// that may come more than once, `set-cookie` say: each, for a
    /// header npro knows by name, without the SP the parser keeps to
    /// join it to the one before; the first alone for any other.
    #[must_use]
    pub fn values(&self, name: &[u8]) -> Values<'_> {
        values(self.client.response(), name)
    }
}

/// Every value of the header `name` in `t`, as [`Resp::values`] gives
/// them.
fn values<'t, S: AsRef<[u8]> + AsMut<[u8]>>(t: &'t HeaderTable<S>, name: &[u8]) -> Values<'t> {
    let mut key = [0u8; MAX_NAME];
    let known = name
        .len()
        .checked_add(1)
        .and_then(|len| key.get_mut(..len))
        .and_then(|key| {
            let (body, colon) = key.split_at_mut(name.len());
            body.copy_from_slice(name);
            body.make_ascii_lowercase();
            colon.copy_from_slice(b":");
            match lookup(key) {
                Lookup::Matched(tok) => Some(tok),
                Lookup::Prefix | Lookup::Nothing => None,
            }
        });
    match known {
        Some(tok) => Values::Each(t.fragments(tok)),
        None => Values::One(header(t, name)),
    }
}

/// The values of a header: [`Resp::values`] and [`Txn::values`].
#[derive(Debug)]
pub enum Values<'a> {
    /// Each, of a header npro knows by name.
    Each(Fragments<'a>),
    /// The first alone, of any other.
    One(Option<&'a [u8]>),
}

impl<'a> Iterator for Values<'a> {
    type Item = &'a [u8];

    fn next(&mut self) -> Option<&'a [u8]> {
        match self {
            Self::Each(f) => f.next().map(|v| v.strip_prefix(b" ").unwrap_or(v)),
            Self::One(v) => v.take(),
        }
    }
}

/// The value of the header `name` in `t`, as [`Txn::header`] finds it.
fn header<'t, S: AsRef<[u8]> + AsMut<[u8]>>(
    t: &'t HeaderTable<S>,
    name: &[u8],
) -> Option<&'t [u8]> {
    let mut key = [0u8; MAX_NAME];
    let len = name.len().checked_add(1)?;
    let key = key.get_mut(..len)?;
    let (body, colon) = key.split_at_mut(name.len());
    body.copy_from_slice(name);
    body.make_ascii_lowercase();
    colon.copy_from_slice(b":");
    match lookup(key) {
        Lookup::Matched(tok) => t.first(tok),
        Lookup::Prefix | Lookup::Nothing => t.unknown(key),
    }
}

/// Whether a piece of payload ends what it is a piece of.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum End {
    /// More of it follows.
    More,
    /// It is the last of the body or message.
    Last,
}

/// Why an upgrade to ws was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refusal {
    /// It was answered with this status, as C answers it.
    Status(u16),
    /// The connection was dropped, as C drops it: an extension offer too
    /// long, or a 101 that would not fit.
    Dropped,
}

/// Why a request was not upgraded to ws when its stream asked
/// ([`crate::ss::Ss::upgrade`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UpgradeError {
    /// The stream is gone, or is not a server's.
    Gone,
    /// No request for ws awaits its answer on the stream, on a route
    /// that takes ws: nothing is done, and what is in hand is as it was.
    NotAsked,
    /// It was refused, as a request on a route with no guard is: the
    /// refusal is its answer.
    Refused(Refusal),
}

impl core::fmt::Display for UpgradeError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Gone => f.write_str("no such stream, or not a server's"),
            Self::NotAsked => f.write_str("no request for ws awaits its answer"),
            Self::Refused(Refusal::Status(code)) => write!(f, "refused, with a {code}"),
            Self::Refused(Refusal::Dropped) => f.write_str("refused, and dropped"),
        }
    }
}

impl core::error::Error for UpgradeError {}

/// The most headers a response carries, the vhost's, the route's and the
/// application's together.
pub const MAX_HEADERS: usize = 64;

/// An answer to a request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Response<'a> {
    /// The status.
    pub status: u16,
    /// Its `content-type`, if it has payload.
    pub content_type: Option<&'a [u8]>,
    /// How long its payload is, or `None` for as long as it goes on, which
    /// the connection's close ends.
    pub content_length: Option<u64>,
    /// The application's own headers, after the vhost's and the route's.
    /// The ones the connection writes itself (its framing, `connection`,
    /// `upgrade`) are refused.
    pub headers: &'a [(&'a [u8], &'a [u8])],
}

/// Why a response was refused.  The request is still unanswered.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RespondError {
    /// The stream is gone, or is not one a response is made on.
    Gone,
    /// More than [`MAX_HEADERS`], the vhost's, the route's and the
    /// application's.
    TooManyHeaders,
    /// As the connection refused it.
    Refused(server::RespondError),
}

impl core::fmt::Display for RespondError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Gone => f.write_str("no such stream, or not a server's"),
            Self::TooManyHeaders => write!(f, "more than {MAX_HEADERS} headers"),
            Self::Refused(e) => write!(f, "{e}"),
        }
    }
}

impl core::error::Error for RespondError {}

/// The role a request is in hand on.
#[derive(Debug)]
pub(crate) enum On<'a, S> {
    /// The h1 server, whose one request it is.
    H1(&'a mut Server<S>),
    /// An h2 server, on this stream of its.
    H2 {
        server: &'a mut H2Server<S>,
        sid: Sid,
    },
}

/// The protocol a request came in on: [`Txn::version`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Version {
    /// HTTP/1.0.
    Http10,
    /// HTTP/1.1, which a later 1.x is answered as (RFC 9110 2.5).
    Http11,
    /// HTTP/2, on a stream of an h2 connection.
    Http2,
}

/// A request in hand: [`Kind::ServerTxn`].  The same whichever protocol
/// carries it: h1's one request at a time, or a stream of an h2
/// connection, each stream a stream of npro-ss's own.
#[derive(Debug)]
pub struct Txn<'a, S> {
    pub(crate) on: On<'a, S>,
    pub(crate) listener: &'a Listener<'a>,
    /// The vhost, among the listener's.
    pub(crate) vhost: usize,
    /// The route the request's path matched, among the vhost's, and how
    /// much of the path that was.
    pub(crate) route: Option<(usize, usize)>,
    pub(crate) now: Instant,
    /// Where the connection was accepted from, if it has an address.
    pub(crate) peer: Option<SocketAddr>,
}

/// Where a request was routed: [`Txn::route`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Routed<'a> {
    /// The route, whose `to` says what serves it.
    pub route: &'a Route<'a>,
    /// Its place among the vhost's.
    pub index: usize,
    /// The rest of the path under the route's, without the `/` between:
    /// `a/b` for `/x/a/b` on `/x`.  Decoded and made safe as
    /// [`Txn::path`] is.
    pub rest: &'a [u8],
}

/// The request methods, each with the token holding its target.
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

/// The longest header name looked up.
const MAX_NAME: usize = 64;

impl<'a, S: AsRef<[u8]> + AsMut<[u8]>> Txn<'a, S> {
    /// The request's headers.  `None` only if the stream went while the
    /// request was in hand, which an h2 server's peer can do with a
    /// `RST_STREAM` the server took before the handle was made: then
    /// there is nothing to read, and nothing answers.
    fn table(&self) -> Option<&HeaderTable<S>> {
        match &self.on {
            On::H1(s) => Some(s.request()),
            On::H2 { server, sid } => server.request(*sid),
        }
    }

    fn method_token(&self) -> Option<(Token, &'static [u8])> {
        let t = self.table()?;
        METHODS.iter().copied().find(|(tok, _)| t.is_present(*tok))
    }

    /// The request's method, uppercase.
    #[must_use]
    pub fn method(&self) -> Option<&'static [u8]> {
        self.method_token().map(|(_, m)| m)
    }

    /// The request's path, decoded and made safe as the parser does
    /// (`//`, `/./` and `/../` taken out, never above the root), without
    /// its arguments.  (A `CONNECT`, whose target is an authority, never
    /// reaches a stream: npro-ss refuses it, [`Kind::UpgradeRefused`].)
    #[must_use]
    pub fn path(&self) -> Option<&[u8]> {
        request_path(self.table()?)
    }

    /// The listener the request came in on.
    #[must_use]
    pub const fn listener(&self) -> &'a Listener<'a> {
        self.listener
    }

    /// The address the connection was accepted from, if it has one: a
    /// unix domain socket's has none.  C's `lws_get_peer_simple()`.
    #[must_use]
    pub const fn peer(&self) -> Option<SocketAddr> {
        self.peer
    }

    /// The protocol the request came in on, for the access log's line.
    #[must_use]
    pub const fn version(&self) -> Version {
        match &self.on {
            On::H1(s) => match s.version() {
                head::Version::Http10 => Version::Http10,
                head::Version::Http11 => Version::Http11,
            },
            On::H2 { .. } => Version::Http2,
        }
    }

    /// The stream may take `d` from now to begin its answer, instead of
    /// the connection's content timeout: for a script spawned to answer,
    /// C's `cgi-timeout`.
    pub fn answer_within(&mut self, d: Duration) {
        match &mut self.on {
            On::H1(s) => s.answer_within(self.now, d),
            On::H2 { server, sid } => server.answer_within(*sid, self.now, d),
        }
    }

    /// The vhost the request is for: the one its `Host` named, or the
    /// listener's first.
    #[must_use]
    pub fn vhost(&self) -> &'a Vhost<'a> {
        // checked by Ss::new: a listener has a vhost, and the first is
        // the fallback
        self.listener
            .vhosts
            .get(self.vhost)
            .or(self.listener.vhosts.first())
            .unwrap_or(&NO_VHOST)
    }

    /// The route the request's path matched, of the vhost's, or `None`
    /// if none did: C's `lws_find_mount()`.  Then nothing serves it, and
    /// the stream answers as it chooses, [`Txn::status`] with 404 say.
    #[must_use]
    pub fn route(&self) -> Option<Routed<'_>> {
        let (index, len) = self.route?;
        let route = self.vhost().routes.get(index)?;
        let rest = self.path()?.get(len..).unwrap_or_default();
        Some(Routed {
            route,
            index,
            rest: rest.strip_prefix(b"/").unwrap_or(rest),
        })
    }

    /// Whether the request asks for ws on a route that takes it, and
    /// was left for the stream because the route has a guard
    /// ([`Route::guard`]): the stream answers it as any request, or
    /// takes it with [`crate::ss::Ss::upgrade`].
    #[must_use]
    pub fn asks_ws(&self) -> bool {
        let takes = self.route().is_some_and(|r| match r.route.ws {
            Ws::Taken(_) => true,
            Ws::NotTaken => false,
        });
        takes
            && match &self.on {
                On::H1(server) => crate::ss::asks_for_ws(server),
                On::H2 { server, sid } => server.asks_ws(*sid),
            }
    }

    /// The request's arguments, each decoded, in order: the query split at
    /// `&`.
    #[must_use]
    pub fn args(&self) -> Fragments<'_> {
        self.table()
            .map_or(Fragments::none(), |t| t.fragments(Token::UriArgs))
    }

    /// The request's arguments put back together as a query, `?a=1&b=2`,
    /// into `out`, to pass on or to redirect with: how long it is, 0 for
    /// none.  Each name and value is encoded on its own
    /// ([`crate::query`]).
    ///
    /// # Errors
    ///
    /// [`crate::query::TooLong`]: it does not fit `out`.
    pub fn query(&self, out: &mut [u8]) -> Result<usize, crate::query::TooLong> {
        crate::query::requery(self.args(), out)
    }

    /// The value of the request's header `name`, any case, without its
    /// `:`.  A header that came more than once gives its first; one that
    /// npro knows by name is found as C's lextable finds it, any other
    /// as C's custom headers are.
    #[must_use]
    pub fn header(&self, name: &[u8]) -> Option<&[u8]> {
        header(self.table()?, name)
    }

    /// Every value of the request's header `name`, in order, for one
    /// that may come more than once, as [`Resp::values`] gives a
    /// response's: `cookie` on h2, where each of a client's cookies may
    /// be a field of its own (RFC 9113 8.2.3).  None if the stream went
    /// while the request was in hand.
    #[must_use]
    pub fn values(&self, name: &[u8]) -> Values<'_> {
        self.table().map_or(Values::One(None), |t| values(t, name))
    }

    /// Answers the request: the vhost's headers, then the route's, then
    /// the application's.  Its payload, if it has any, is the stream's to
    /// give when it is asked ([`Kind::Tx`]), the last of it saying so.
    /// A stream that answers later, once it has the body, say, does so
    /// with [`crate::ss::Ss::respond`].
    ///
    /// # Errors
    ///
    /// [`RespondError`], and the request is still unanswered.
    pub fn respond(&mut self, r: Response<'_>) -> Result<(), RespondError> {
        let own = self.own_headers();
        respond(&mut self.on, own, r)
    }

    /// Answers the request with C's status page for `code`, under the
    /// vhost's and the route's headers, and is done with it: what
    /// `lws_return_http_status()` answers for a request nothing serves,
    /// the connection kept for the next.  A HEAD gets the page's head
    /// alone.  A 404 on a vhost with a [`Vhost::not_found`] document is
    /// a redirect to it instead, as C's is, unless the request was for
    /// the document itself.
    ///
    /// # Errors
    ///
    /// [`RespondError`], and the request is still unanswered.
    pub fn status(&mut self, code: u16) -> Result<(), RespondError> {
        if code == 404 {
            if let Some(doc) = self.vhost().not_found {
                let is_doc = self.path().is_some_and(|p| {
                    p.strip_prefix(b"/").unwrap_or(p)
                        == doc.as_bytes().strip_prefix(b"/").unwrap_or(doc.as_bytes())
                });
                if !is_doc {
                    return self.redirect(302, doc.as_bytes());
                }
            }
        }
        let own = self.own_headers();
        let mut all: [(&[u8], &[u8]); MAX_HEADERS] = [(&[], &[]); MAX_HEADERS];
        let n = gather(&mut all, own, &[])?;
        let headers = all.get(..n).unwrap_or_default();
        match &mut self.on {
            On::H1(s) => s
                .status(self.now, code, headers)
                .map_err(RespondError::Refused),
            On::H2 { server, sid } => server
                .status(*sid, self.now, code, headers)
                .map_err(|e| RespondError::Refused(as_h1(e))),
        }
    }

    /// Answers the request with a redirect to `location`, with `code`
    /// (301, 302, 307, 308), as C's `lws_http_redirect()` composes it,
    /// under the vhost's and the route's headers, and is done with it.
    ///
    /// # Errors
    ///
    /// [`RespondError`], and the request is still unanswered.
    pub fn redirect(&mut self, code: u16, location: &[u8]) -> Result<(), RespondError> {
        let own = self.own_headers();
        let mut all: [(&[u8], &[u8]); MAX_HEADERS] = [(&[], &[]); MAX_HEADERS];
        let n = gather(&mut all, own, &[])?;
        let headers = all.get(..n).unwrap_or_default();
        match &mut self.on {
            On::H1(s) => s
                .redirect(self.now, code, location, headers)
                .map_err(RespondError::Refused),
            On::H2 { server, sid } => server
                .redirect(*sid, self.now, code, location, headers)
                .map_err(|e| RespondError::Refused(as_h1(e))),
        }
    }

    /// The vhost's headers and the route's.
    fn own_headers(&self) -> Own<'a> {
        let vhost = self.vhost();
        Own {
            vhost: vhost.headers,
            route: self
                .route
                .and_then(|(i, _)| vhost.routes.get(i))
                .map_or(&[][..], |r| r.headers),
        }
    }
}

/// A vhost for a listener that has none, which [`crate::ss::Ss::new`]
/// refuses: never served.
static NO_VHOST: Vhost<'static> = Vhost {
    name: "",
    routes: &[],
    headers: &[],
    not_found: None,
};

/// The headers a response carries before the application's.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Own<'a> {
    pub(crate) vhost: &'a [(&'a [u8], &'a [u8])],
    pub(crate) route: &'a [(&'a [u8], &'a [u8])],
}

/// The request's path, as [`Txn::path`] gives it.
pub(crate) fn request_path<S: AsRef<[u8]> + AsMut<[u8]>>(t: &HeaderTable<S>) -> Option<&[u8]> {
    let (tok, _) = METHODS.iter().copied().find(|(t_, _)| t.is_present(*t_))?;
    t.first(tok)
}

/// Fills `all` with `own`'s headers then `app`'s: how many.
fn gather<'a>(
    all: &mut [(&'a [u8], &'a [u8]); MAX_HEADERS],
    own: Own<'a>,
    app: &'a [(&'a [u8], &'a [u8])],
) -> Result<usize, RespondError> {
    let n = own
        .vhost
        .len()
        .checked_add(own.route.len())
        .and_then(|n| n.checked_add(app.len()))
        .filter(|n| *n <= MAX_HEADERS)
        .ok_or(RespondError::TooManyHeaders)?;
    let each = own.vhost.iter().chain(own.route).chain(app);
    for (slot, h) in all.iter_mut().zip(each) {
        *slot = *h;
    }
    Ok(n)
}

/// Answers the request in hand `on` with `r`, after its `own` headers.
pub(crate) fn respond<S: AsRef<[u8]> + AsMut<[u8]>>(
    on: &mut On<'_, S>,
    own: Own<'_>,
    r: Response<'_>,
) -> Result<(), RespondError> {
    let mut all: [(&[u8], &[u8]); MAX_HEADERS] = [(&[], &[]); MAX_HEADERS];
    let n = gather(&mut all, own, r.headers)?;
    let r = H1Response {
        status: r.status,
        content_type: r.content_type,
        content_length: r.content_length,
        headers: all.get(..n).unwrap_or_default(),
    };
    match on {
        On::H1(s) => s.respond(r).map_err(RespondError::Refused),
        On::H2 { server, sid } => server
            .respond(*sid, &r)
            .map_err(|e| RespondError::Refused(as_h1(e))),
    }
}

/// An h2 stream's refusal of a response, which says what the h1 server's
/// says, as the h1 server's: one error for the application, whichever
/// carries the request.
const fn as_h1(e: h2::RespondError) -> server::RespondError {
    match e {
        h2::RespondError::NotNow => server::RespondError::NotNow,
        h2::RespondError::TooLong => server::RespondError::TooLong,
        h2::RespondError::Header(h) => server::RespondError::Header(h),
    }
}

/// How much of its payload a stream gave, and whether that was the last.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Filled {
    /// This much, and more is to come.
    More(usize),
    /// This much, and it is the last: the response's payload is over.
    Last(usize),
}

/// What a stream wants to write.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum TxWant {
    /// Nothing.
    Idle,
    /// Payload: the response's, or the ws message's going.
    Wanted,
    /// A ws message this long, to start once the one going is done.
    Message(u64),
}

/// A stream's chance to write: [`Kind::Tx`].  The chance takes the
/// stream's asking with it: let go without [`Tx::fill`], it is declined,
/// and the stream is offered another only once it asks again with
/// [`crate::ss::Ss::request_tx`].
#[derive(Debug)]
pub struct Tx<'a, S, R, T> {
    pub(crate) driver: &'a mut Driver<S, R, S, T>,
    /// The stream's want, `Idle` while the chance is held: the chance
    /// took it, and [`Tx::fill`] gives back what is still wanted after.
    pub(crate) want: &'a mut TxWant,
    /// What was wanted when the chance was offered.
    pub(crate) asked: TxWant,
    pub(crate) payload: Payload,
    pub(crate) now: Instant,
    /// Which stream of the connection's the payload is for.
    pub(crate) target: TxTarget,
}

/// The stream's payload, pulled by the connection through `f`.
struct Pull<F> {
    f: F,
    /// The connection asked.
    asked: bool,
    /// The stream said it gave the last.
    last: bool,
    total: usize,
}

impl<F: FnMut(&mut [u8]) -> Filled> TxSource for Pull<F> {
    fn fill(&mut self, buf: &mut [u8]) -> usize {
        self.asked = true;
        if self.last {
            return 0;
        }
        let n = match (self.f)(buf) {
            Filled::More(n) => n,
            Filled::Last(n) => {
                self.last = true;
                n
            }
        }
        .min(buf.len());
        self.total = self.total.saturating_add(n);
        n
    }
}

impl<S, R, T> Tx<'_, S, R, T>
where
    S: AsRef<[u8]> + AsMut<[u8]>,
    R: Random,
    T: RecordLayer,
{
    /// Fills what the connection has room for from `f`, which is given
    /// the room, as often as the connection takes more now, and says how
    /// much of it it filled and whether that was the last.  Returns how
    /// much it gave in all.
    ///
    /// What the connection owes of its own (a response's head) goes
    /// first, then the payload.  The last of a response's payload ends its
    /// transaction.  Giving nothing, or the connection taking no payload
    /// now (a response not yet made, a connection closing), ends the
    /// stream's asking to write: it asks again when it has more.  Asked
    /// with no room left, the connection's own bytes having filled the
    /// buffer, a stream that gave nothing is still asking: it is asked
    /// again once what was written has gone.
    pub fn fill(self, f: impl FnMut(&mut [u8]) -> Filled) -> usize {
        let Self {
            driver,
            want,
            asked,
            payload,
            now,
            target,
        } = self;
        // what is still wanted after, unless this fill ends the asking
        let mut next = asked;
        let mut pull = Pull {
            f,
            asked: false,
            last: false,
            total: 0,
        };
        // A message asked for is begun, then the connection takes what
        // it will.  One not begun because the connection's own bytes
        // were still in its way, the 101 or a pong, is begun once that
        // has moved them on: the second pass.  Busy with a message
        // going, that one is pulled, and this one waits
        let mut begun_now = false;
        for _ in 0..2 {
            if let TxWant::Message(len) = next {
                let kind = match payload {
                    Payload::Text => WsKind::Text,
                    Payload::Binary => WsKind::Binary,
                };
                let begun = match (driver.conn().role_mut(), target) {
                    (RoleMut::WsServer(ws), _) => ws.send(kind, len).is_ok(),
                    (RoleMut::WsClient(ws), _) => ws.send(kind, len).is_ok(),
                    (RoleMut::H2Server(s), TxTarget::Stream(sid)) => {
                        s.ws_mut(sid).is_some_and(|ws| ws.send(kind, len).is_ok())
                    }
                    (RoleMut::H1Server(_) | RoleMut::H1Client(_) | RoleMut::Raw(_), _)
                    | (RoleMut::H2Server(_), TxTarget::Connection) => false,
                };
                if begun {
                    next = TxWant::Wanted;
                    begun_now = true;
                }
            }
            driver.request_write_for(target);
            // what it wants of the adapter is the adapter's to ask
            let _ = driver.want(now, &mut pull);
            if pull.asked || next == TxWant::Wanted || next == TxWant::Idle {
                break;
            }
        }
        if pull.last {
            match (driver.conn().role_mut(), target) {
                (RoleMut::H1Server(s), _) => s.complete(now),
                (RoleMut::H2Server(s), TxTarget::Stream(sid)) => s.complete(sid, now),
                (
                    RoleMut::H1Client(_)
                    | RoleMut::WsServer(_)
                    | RoleMut::WsClient(_)
                    | RoleMut::Raw(_),
                    _,
                )
                | (RoleMut::H2Server(_), TxTarget::Connection) => {}
            }
            *want = TxWant::Idle;
        } else if pull.asked && pull.total == 0 && driver.is_writable() {
            // it had nothing.  With no room left it was asked only so
            // that it could say its last (a request's head may fill the
            // buffer by itself): it keeps asking, and is offered the room
            // once there is some
            *want = TxWant::Idle;
        } else if !pull.asked && !driver.conn().wants_write() && !begun_now {
            // the connection takes no payload now
            *want = TxWant::Idle;
        } else {
            // it gave some, or the connection's own bytes went first and
            // filled the room, a message just begun's frame header among
            // them: it is asked again once there is more
            *want = next;
        }
        pull.total
    }
}
