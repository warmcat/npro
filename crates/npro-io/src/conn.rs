//! The connection the driver carries, whichever its role.
//!
//! A [`Conn`] is one of the roles the protocol crates have: an h1 server or
//! client ([`npro_h1::server::Server`], [`npro_h1::client::Client`]), ws
//! at either end ([`npro_ws::conn::Ws`]), raw bytes
//! ([`crate::raw::Raw`]), or, with the `h2` feature, an h2 server and its
//! streams (`npro_h2::server::Server`).  It answers what the driver asks
//! of any connection, whatever its role: take these bytes ([`Conn::rx`]),
//! write into this buffer ([`Conn::tx`]), the peer closed
//! ([`Conn::rx_closed`]), what do you want ([`Conn::wants_write`],
//! [`Conn::close`]), and when do you next need the time
//! ([`Conn::next_deadline`]).  Each is one `match` over the roles.
//!
//! The role changes as C's does, h1 to ws, only through
//! [`Conn::accept_ws`] and [`Conn::upgraded_ws`], or h1 to raw through
//! [`Conn::switch_raw`], which check the h1 role is where the change may
//! happen, and give back its storage: as C drops a connection's ah when the user returns from
//! ESTABLISHED, the h1 role's request or response event is the last time
//! its headers are seen.  Bytes after the h1 head were never taken by the
//! h1 role, so they are the new role's.  With `h2`, h1 becomes h2 through
//! `Conn::accept_h2c`, the request that asked becoming stream 1, or
//! `Conn::select_h2`, for a connection whose tls chose h2 by ALPN before
//! the h1 role took anything.
//!
//! The application acts on the role through [`Conn::role`] and
//! [`Conn::role_mut`], views that borrow it: it can answer, send and close
//! as the role allows, but not put a different role in its place.

use npro_core::close::Close;
use npro_core::log::Cx;
use npro_core::random::Random;
use npro_core::time::Instant;
use npro_h1::Storage;
use npro_h1::client::{self, Client};
use npro_h1::server::{self, Server, TxSource};
use npro_ws::conn::{self as ws, AsClient, AsServer, Ws};

use crate::raw::{self, Raw};

#[cfg(feature = "h2")]
use npro_h2::server::{self as h2, Server as H2Server};

/// Which of a connection's streams a write is for: the connection's own,
/// or, on a multiplexed role, one stream's payload.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TxTarget {
    /// The connection's own, or the one stream an h1 or ws connection
    /// is.
    Connection,
    /// The payload of this stream of an h2 connection.
    #[cfg(feature = "h2")]
    Stream(npro_h2::frame::StreamId),
}

/// The role a connection has now.
#[derive(Clone, Debug)]
#[expect(
    clippy::large_enum_variant,
    reason = "a connection is one value, the size of its largest role: boxing the large ones needs alloc, which a device without one lacks"
)]
enum Inner<S, R> {
    H1Server(Server<S>),
    H1Client(Client<S>),
    WsServer(Ws<AsServer>),
    WsClient(Ws<AsClient<R>>),
    Raw(Raw),
    #[cfg(feature = "h2")]
    H2Server(H2Server<S>),
}

/// One connection, whichever its role, `S` the storage of an h1 role's
/// header table, and `R` a ws client's random source.
///
/// A server's connection begins h1, and becomes ws when the application
/// accepts a request's upgrade:
///
/// ```
/// use npro_core::random::SeededRandom;
/// use npro_core::time::Instant;
/// use npro_h1::Storage;
/// use npro_h1::server::{Config, Server};
/// use npro_io::conn::{Conn, Event, Role};
/// use npro_ws::conn::Ws;
/// use npro_ws::handshake::{self, MAX_101};
///
/// let now = Instant::from_micros(1_000_000);
/// let server = Server::new(Storage { table: [0u8; 1024], out: [0u8; 1024] }, Config::default(), now)?;
/// // a server's connection: the random is a ws client's, unused here
/// let mut conn: Conn<_, SeededRandom> = Conn::h1_server(server);
///
/// let mut input = *b"GET /chat HTTP/1.1\r\nHost: x\r\nUpgrade: websocket\r\n\
///                    Connection: Upgrade\r\nSec-WebSocket-Version: 13\r\n\
///                    Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n";
/// let len = input.len();
/// let rx = conn.rx(now, &mut input, &mut []);
/// assert_eq!(rx.consumed, len);
/// assert!(matches!(rx.event, Some(Event::H1Server(_))));
///
/// // the application accepts the upgrade: the 101, then the connection is ws
/// let Role::H1Server(s) = conn.role() else { unreachable!() };
/// let a = handshake::server(s.request(), &[b"chat"], Some(0)).unwrap();
/// let mut first = [0u8; MAX_101];
/// let n = handshake::response_101(&a, b"chat", b"", &mut first).unwrap();
/// let storage = conn.accept_ws(Ws::server(&first[..n], now))?;
/// assert_eq!((storage.table.len(), storage.out.len()), (1024, 1024));
/// assert!(matches!(conn.role(), Role::WsServer(_)));
/// # Ok::<(), Box<dyn core::error::Error>>(())
/// ```
#[derive(Clone, Debug)]
pub struct Conn<S, R> {
    inner: Inner<S, R>,
    /// Where its role says what happens to it, whichever it is.
    cx: Cx,
}

/// What the peer's bytes were: the role's event.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Event<'a> {
    /// An h1 server's: a request's head, a piece of its body, or its end.
    H1Server(server::Event<'a>),
    /// An h1 client's: the response's head, a piece of its body, or its
    /// end.
    H1Client(client::Event<'a>),
    /// ws, either end's: a piece of a message, a pong, or the peer's
    /// close.
    Ws(ws::Event<'a>),
    /// Raw: bytes as they came, or the peer's close.
    Raw(raw::Event<'a>),
    /// An h2 server's, on one of its streams: a stream opened, a
    /// request's head, a piece of its body or its end, or what a stream
    /// carrying ws made of its DATA.
    #[cfg(feature = "h2")]
    H2Server {
        /// The stream.
        sid: npro_h2::frame::StreamId,
        /// What happened on it.
        event: h2::Event<'a>,
    },
}

impl<'a> Event<'a> {
    /// The bytes the event carries, if it is one that carries any.
    pub(crate) const fn data(&self) -> Option<&'a [u8]> {
        match self {
            Self::H1Server(server::Event::Body(d))
            | Self::H1Client(client::Event::Body(d))
            | Self::Ws(ws::Event::Message { data: d, .. })
            | Self::Raw(raw::Event::Data(d)) => Some(d),
            Self::H1Server(server::Event::Request | server::Event::BodyEnd)
            | Self::H1Client(client::Event::Response | client::Event::BodyEnd)
            | Self::Ws(ws::Event::Pong(_) | ws::Event::PeerClose(_))
            | Self::Raw(raw::Event::PeerClosed) => None,
            #[cfg(feature = "h2")]
            Self::H2Server { event, .. } => match event {
                h2::Event::Body(d) | h2::Event::Ws(ws::Event::Message { data: d, .. }) => Some(d),
                h2::Event::StreamOpened
                | h2::Event::Request
                | h2::Event::BodyEnd
                | h2::Event::Ws(ws::Event::Pong(_) | ws::Event::PeerClose(_)) => None,
            },
        }
    }

    /// The same event, carrying `data` in place of its bytes, if it is one
    /// that carries any.
    pub(crate) const fn with_data(self, data: &[u8]) -> Event<'_> {
        match self {
            #[cfg(feature = "h2")]
            Self::H2Server { sid, event } => Event::H2Server {
                sid,
                event: match event {
                    h2::Event::Body(_) => h2::Event::Body(data),
                    h2::Event::Ws(ws::Event::Message {
                        kind, first, last, ..
                    }) => h2::Event::Ws(ws::Event::Message {
                        kind,
                        data,
                        first,
                        last,
                    }),
                    h2::Event::StreamOpened => h2::Event::StreamOpened,
                    h2::Event::Request => h2::Event::Request,
                    h2::Event::BodyEnd => h2::Event::BodyEnd,
                    h2::Event::Ws(ws::Event::Pong(c)) => h2::Event::Ws(ws::Event::Pong(c)),
                    h2::Event::Ws(ws::Event::PeerClose(c)) => {
                        h2::Event::Ws(ws::Event::PeerClose(c))
                    }
                },
            },
            Self::H1Server(server::Event::Body(_)) => Event::H1Server(server::Event::Body(data)),
            Self::H1Server(server::Event::Request) => Event::H1Server(server::Event::Request),
            Self::H1Server(server::Event::BodyEnd) => Event::H1Server(server::Event::BodyEnd),
            Self::H1Client(client::Event::Body(_)) => Event::H1Client(client::Event::Body(data)),
            Self::H1Client(client::Event::Response) => Event::H1Client(client::Event::Response),
            Self::H1Client(client::Event::BodyEnd) => Event::H1Client(client::Event::BodyEnd),
            Self::Ws(ws::Event::Message {
                kind, first, last, ..
            }) => Event::Ws(ws::Event::Message {
                kind,
                data,
                first,
                last,
            }),
            Self::Ws(ws::Event::Pong(c)) => Event::Ws(ws::Event::Pong(c)),
            Self::Ws(ws::Event::PeerClose(c)) => Event::Ws(ws::Event::PeerClose(c)),
            Self::Raw(raw::Event::Data(_)) => Event::Raw(raw::Event::Data(data)),
            Self::Raw(raw::Event::PeerClosed) => Event::Raw(raw::Event::PeerClosed),
        }
    }
}

/// What [`Conn::rx`] took.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Rx<'a> {
    /// How many bytes it took.  The rest are the caller's to hand in again.
    pub consumed: usize,
    /// What they were, if they came to something.  It borrows the input
    /// and the inflate buffer, not the connection.
    pub event: Option<Event<'a>>,
}

/// The connection's role, borrowed to look at: [`Conn::role`].
#[derive(Debug)]
pub enum Role<'c, S, R> {
    /// An h1 server.
    H1Server(&'c Server<S>),
    /// An h1 client.
    H1Client(&'c Client<S>),
    /// A ws server.
    WsServer(&'c Ws<AsServer>),
    /// A ws client.
    WsClient(&'c Ws<AsClient<R>>),
    /// Raw.
    Raw(&'c Raw),
    /// An h2 server.
    #[cfg(feature = "h2")]
    H2Server(&'c H2Server<S>),
}

/// The connection's role, borrowed to act on: [`Conn::role_mut`].
#[derive(Debug)]
pub enum RoleMut<'c, S, R> {
    /// An h1 server: to answer, refuse an upgrade, complete.
    H1Server(&'c mut Server<S>),
    /// An h1 client.
    H1Client(&'c mut Client<S>),
    /// A ws server: to send, close when flushed.
    WsServer(&'c mut Ws<AsServer>),
    /// A ws client.
    WsClient(&'c mut Ws<AsClient<R>>),
    /// Raw: to close.
    Raw(&'c mut Raw),
    /// An h2 server: to adopt or refuse a stream, answer on one, complete
    /// it, act on the ws it carries.
    #[cfg(feature = "h2")]
    H2Server(&'c mut H2Server<S>),
}

/// A role change asked for where it cannot happen: the connection is not
/// the h1 role it changes from, or that role is not at the point of the
/// change.  The connection is as it was.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NotNow;

impl core::fmt::Display for NotNow {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("the connection's role cannot change now")
    }
}

impl core::error::Error for NotNow {}

impl<S, R> Conn<S, R> {
    /// An h1 server's connection.
    #[must_use]
    pub const fn h1_server(s: Server<S>) -> Self {
        Self {
            inner: Inner::H1Server(s),
            cx: Cx::none(),
        }
    }

    /// An h1 client's connection.
    #[must_use]
    pub const fn h1_client(c: Client<S>) -> Self {
        Self {
            inner: Inner::H1Client(c),
            cx: Cx::none(),
        }
    }

    /// A ws server's connection from its start, its handshake done
    /// elsewhere.
    #[must_use]
    pub const fn ws_server(ws: Ws<AsServer>) -> Self {
        Self {
            inner: Inner::WsServer(ws),
            cx: Cx::none(),
        }
    }

    /// A ws client's connection from its start, its handshake done
    /// elsewhere.
    #[must_use]
    pub const fn ws_client(ws: Ws<AsClient<R>>) -> Self {
        Self {
            inner: Inner::WsClient(ws),
            cx: Cx::none(),
        }
    }

    /// An h2 server's connection from its start: the peer speaks h2 by
    /// prior knowledge, or chose it by ALPN before the connection was
    /// made.
    #[cfg(feature = "h2")]
    #[must_use]
    pub const fn h2_server(s: H2Server<S>) -> Self {
        Self {
            inner: Inner::H2Server(s),
            cx: Cx::none(),
        }
    }

    /// What happens to the connection is said to `cx` from here
    /// ([`npro_core::log`](mod@npro_core::log)), by whichever role it has
    /// and whichever it comes to have: a request refused and what was
    /// wrong with it, which deadline passed, what the peer sent that the
    /// protocol does not allow.  Until then nothing is said.
    ///
    /// ```
    /// use npro_core::log::{Cx, Log, Tag};
    /// use npro_core::random::SeededRandom;
    /// use npro_core::time::Instant;
    /// use npro_io::conn::Conn;
    /// use npro_ws::conn::Ws;
    ///
    /// let mut conn: Conn<[u8; 0], SeededRandom> =
    ///     Conn::ws_server(Ws::server(b"", Instant::from_micros(0)));
    /// // a sink in place of none, and its lines begin "[conn 3.1]"
    /// conn.set_log(Cx::new(Log::none(), Tag::new("conn", 3, 1)));
    /// ```
    pub const fn set_log(&mut self, cx: Cx)
    where
        S: AsRef<[u8]> + AsMut<[u8]>,
        R: Random,
    {
        self.cx = cx;
        self.tell_role();
    }

    /// Gives the role the connection has now the log the connection has.
    const fn tell_role(&mut self)
    where
        S: AsRef<[u8]> + AsMut<[u8]>,
        R: Random,
    {
        match &mut self.inner {
            Inner::H1Server(s) => s.set_log(self.cx),
            Inner::H1Client(c) => c.set_log(self.cx),
            Inner::WsServer(ws) => ws.set_log(self.cx),
            Inner::WsClient(ws) => ws.set_log(self.cx),
            // it has nothing of its own to say: what goes through it is
            // the application's
            Inner::Raw(_) => {}
            #[cfg(feature = "h2")]
            Inner::H2Server(s) => s.set_log(self.cx),
        }
    }

    /// The connection done with, its h1 role's storage back, as
    /// [`Server::into_storage`] gives it; `None` once the role changed,
    /// since the change gave it back then.
    ///
    /// ```
    /// use npro_core::random::SeededRandom;
    /// use npro_core::time::Instant;
    /// use npro_h1::Storage;
    /// use npro_h1::server::{Config, Server};
    /// use npro_io::conn::Conn;
    ///
    /// let now = Instant::from_micros(1_000_000);
    /// let s = Server::new(Storage { table: [0u8; 1024], out: [0u8; 1024] }, Config::default(), now)?;
    /// let conn: Conn<_, SeededRandom> = Conn::h1_server(s);
    /// assert!(conn.into_storage().is_some());
    /// # Ok::<(), Box<dyn core::error::Error>>(())
    /// ```
    #[must_use]
    pub fn into_storage(self) -> Option<Storage<S>>
    where
        S: AsRef<[u8]> + AsMut<[u8]>,
    {
        match self.inner {
            Inner::H1Server(s) => Some(s.into_storage()),
            Inner::H1Client(c) => Some(c.into_storage()),
            Inner::WsServer(_) | Inner::WsClient(_) | Inner::Raw(_) => None,
            // its dynamic table's: Conn::into_h2_storage
            #[cfg(feature = "h2")]
            Inner::H2Server(_) => None,
        }
    }

    /// The connection done with, its h2 role's dynamic table storage
    /// back; `None` for any other role.  The streams' storage came back
    /// as each closed (`npro_h2::server::Server::take_closed`).
    #[cfg(feature = "h2")]
    #[must_use]
    pub fn into_h2_storage(self) -> Option<S>
    where
        S: AsRef<[u8]> + AsMut<[u8]>,
    {
        match self.inner {
            Inner::H2Server(s) => Some(s.into_storage()),
            Inner::H1Server(_)
            | Inner::H1Client(_)
            | Inner::WsServer(_)
            | Inner::WsClient(_)
            | Inner::Raw(_) => None,
        }
    }

    /// The role, to look at.
    #[must_use]
    pub const fn role(&self) -> Role<'_, S, R> {
        match &self.inner {
            Inner::H1Server(s) => Role::H1Server(s),
            Inner::H1Client(c) => Role::H1Client(c),
            Inner::WsServer(w) => Role::WsServer(w),
            Inner::WsClient(w) => Role::WsClient(w),
            Inner::Raw(r) => Role::Raw(r),
            #[cfg(feature = "h2")]
            Inner::H2Server(s) => Role::H2Server(s),
        }
    }

    /// The role, to act on.
    #[must_use]
    pub const fn role_mut(&mut self) -> RoleMut<'_, S, R> {
        match &mut self.inner {
            Inner::H1Server(s) => RoleMut::H1Server(s),
            Inner::H1Client(c) => RoleMut::H1Client(c),
            Inner::WsServer(w) => RoleMut::WsServer(w),
            Inner::WsClient(w) => RoleMut::WsClient(w),
            Inner::Raw(r) => RoleMut::Raw(r),
            #[cfg(feature = "h2")]
            Inner::H2Server(s) => RoleMut::H2Server(s),
        }
    }
}

impl<S: AsRef<[u8]> + AsMut<[u8]>, R: Random> Conn<S, R> {
    /// Whether [`Conn::rx`] has more to give without more input: the end
    /// of an h1 body that came with the bytes already taken, or a ws
    /// message deflated, inflating to more than one call gives.
    #[must_use]
    pub fn rx_pending(&self) -> bool {
        match &self.inner {
            Inner::H1Server(s) => s.rx_pending(),
            Inner::H1Client(c) => c.rx_pending(),
            Inner::WsServer(w) => w.rx_pending(),
            Inner::WsClient(w) => w.rx_pending(),
            Inner::Raw(_) => false,
            #[cfg(feature = "h2")]
            Inner::H2Server(s) => s.rx_pending(),
        }
    }

    /// Whether the connection has something of its own to write.  What
    /// the application has is the driver's to know.
    #[must_use]
    #[cfg_attr(
        not(feature = "h2"),
        expect(
            clippy::missing_const_for_fn,
            reason = "with h2 it asks the h2 server, which walks its streams; the API is one"
        )
    )]
    pub fn wants_write(&self) -> bool {
        match &self.inner {
            Inner::H1Server(s) => s.wants_write(),
            Inner::H1Client(c) => c.wants_write(),
            Inner::WsServer(w) => w.wants_write(),
            Inner::WsClient(w) => w.wants_write(),
            Inner::Raw(_) => false,
            #[cfg(feature = "h2")]
            Inner::H2Server(s) => s.wants_write(),
        }
    }

    /// What the connection asks of whatever carries it, once it is done
    /// with.
    #[must_use]
    pub const fn close(&self) -> Option<Close> {
        match &self.inner {
            Inner::H1Server(s) => s.close(),
            Inner::H1Client(c) => c.close(),
            Inner::WsServer(w) => w.close(),
            Inner::WsClient(w) => w.close(),
            Inner::Raw(r) => r.closing(),
            #[cfg(feature = "h2")]
            Inner::H2Server(s) => s.close(),
        }
    }

    /// When the connection next needs [`Conn::deadline_passed`].
    #[must_use]
    #[cfg_attr(
        not(feature = "h2"),
        expect(
            clippy::missing_const_for_fn,
            reason = "with h2 it asks the h2 server, which walks its streams; the API is one"
        )
    )]
    pub fn next_deadline(&self) -> Option<Instant> {
        match &self.inner {
            Inner::H1Server(s) => s.next_deadline(),
            Inner::H1Client(c) => c.next_deadline(),
            Inner::WsServer(w) => w.next_deadline(),
            Inner::WsClient(w) => w.next_deadline(),
            Inner::Raw(_) => None,
            #[cfg(feature = "h2")]
            Inner::H2Server(s) => s.next_deadline(),
        }
    }

    /// Takes bytes from the peer at `now`.  A ws payload is unmasked where
    /// it lies in `input`, and a deflated message inflated into `out`,
    /// which with permessage-deflate must not be empty
    /// ([`npro_ws::conn::Ws::rx`]); the h1 roles leave both as they are.
    ///
    /// An h1 client's failure takes nothing and gives nothing: it is in
    /// [`Conn::close`], which asks for [`Close::Abort`], and the client's
    /// own `failed()`.
    pub fn rx<'a>(&mut self, now: Instant, input: &'a mut [u8], out: &'a mut [u8]) -> Rx<'a> {
        match &mut self.inner {
            Inner::H1Server(s) => {
                let r = s.rx(now, input);
                Rx {
                    consumed: r.consumed,
                    event: r.event.map(Event::H1Server),
                }
            }
            Inner::H1Client(c) => match c.rx(now, input) {
                Ok(r) => Rx {
                    consumed: r.consumed,
                    event: r.event.map(Event::H1Client),
                },
                Err(_) => Rx {
                    consumed: 0,
                    event: None,
                },
            },
            Inner::WsServer(w) => {
                let r = w.rx(now, input, out);
                Rx {
                    consumed: r.consumed,
                    event: r.event.map(Event::Ws),
                }
            }
            Inner::WsClient(w) => {
                let r = w.rx(now, input, out);
                Rx {
                    consumed: r.consumed,
                    event: r.event.map(Event::Ws),
                }
            }
            Inner::Raw(r) => {
                let (consumed, event) = r.rx(input);
                Rx {
                    consumed,
                    event: event.map(Event::Raw),
                }
            }
            #[cfg(feature = "h2")]
            Inner::H2Server(s) => {
                let r = s.rx(now, input, out);
                Rx {
                    consumed: r.consumed,
                    event: r.event.map(|(sid, event)| Event::H2Server { sid, event }),
                }
            }
        }
    }

    /// The peer closed its side, at `now`, after everything it sent was
    /// taken.  An h1 client whose response body runs to the close is given
    /// its end; any other role closes as it does.
    pub fn rx_closed(&mut self, now: Instant) -> Option<Event<'static>> {
        match &mut self.inner {
            Inner::H1Server(s) => {
                s.rx_closed();
                None
            }
            Inner::H1Client(c) => c.rx_closed().ok().flatten().map(Event::H1Client),
            Inner::WsServer(w) => {
                w.rx_closed(now);
                None
            }
            Inner::WsClient(w) => {
                w.rx_closed(now);
                None
            }
            Inner::Raw(r) => r.rx_closed().map(Event::Raw),
            #[cfg(feature = "h2")]
            Inner::H2Server(s) => {
                s.rx_closed(now);
                None
            }
        }
    }

    /// Writes what is owed the peer into `out`, at `now`, the
    /// application's payload pulled from `src` for `target`, returning how
    /// much.  Every role but h2's is one stream, for which the target
    /// says nothing.
    pub fn tx(
        &mut self,
        now: Instant,
        out: &mut [u8],
        src: &mut dyn TxSource,
        target: TxTarget,
    ) -> usize {
        #[cfg(not(feature = "h2"))]
        let _ = target;
        match &mut self.inner {
            Inner::H1Server(s) => s.tx(now, out, src).written,
            Inner::H1Client(c) => c.tx(now, out, src),
            Inner::WsServer(w) => w.tx(now, out, src),
            Inner::WsClient(w) => w.tx(now, out, src),
            Inner::Raw(r) => r.tx(out, src),
            #[cfg(feature = "h2")]
            Inner::H2Server(s) => {
                let for_stream = match target {
                    TxTarget::Connection => None,
                    TxTarget::Stream(sid) => Some(sid),
                };
                s.tx(now, out, src, for_stream).written
            }
        }
    }

    /// The transport is up at `now`, its own handshake done: what the
    /// connection counts from its start is counted from here, which is an
    /// h1 server's wait for its first request
    /// ([`Server::transport_up`]).
    pub(crate) fn transport_up(&mut self, now: Instant) {
        match &mut self.inner {
            Inner::H1Server(s) => s.transport_up(now),
            // a client writes nothing, and so waits on nothing, until its
            // transport is up; the others are what an h1 connection
            // becomes, with the transport long up
            Inner::H1Client(_) | Inner::WsServer(_) | Inner::WsClient(_) | Inner::Raw(_) => {}
            #[cfg(feature = "h2")]
            Inner::H2Server(_) => {}
        }
    }

    /// Tells the connection it is `now`, which may be past its
    /// [`Conn::next_deadline`].
    pub fn deadline_passed(&mut self, now: Instant) {
        match &mut self.inner {
            Inner::H1Server(s) => s.deadline_passed(now),
            Inner::H1Client(c) => c.deadline_passed(now),
            Inner::WsServer(w) => w.deadline_passed(now),
            Inner::WsClient(w) => w.deadline_passed(now),
            // no deadline of its own
            Inner::Raw(_) => {}
            #[cfg(feature = "h2")]
            Inner::H2Server(s) => s.deadline_passed(now),
        }
    }

    /// The h1 server's request in hand asked for ws, and the application
    /// takes it: the connection becomes `ws`, made with the 101 to go
    /// first and the extensions agreed.  The h1 role's storage comes
    /// back.
    ///
    /// # Errors
    ///
    /// [`NotNow`], and the connection is as it was, if it is not an h1
    /// server with a request awaiting its answer.
    pub fn accept_ws(&mut self, ws: Ws<AsServer>) -> Result<Storage<S>, NotNow> {
        let changed = self.accept_ws_role(ws);
        // whichever role it has now says what happens to it where the
        // last did
        self.tell_role();
        changed
    }

    /// [`Conn::accept_ws`], without giving the new role the log.
    fn accept_ws_role(&mut self, ws: Ws<AsServer>) -> Result<Storage<S>, NotNow> {
        match &self.inner {
            Inner::H1Server(s) if s.is_awaiting_answer() => {}
            Inner::H1Server(_)
            | Inner::H1Client(_)
            | Inner::WsServer(_)
            | Inner::WsClient(_)
            | Inner::Raw(_) => {
                return Err(NotNow);
            }
            #[cfg(feature = "h2")]
            Inner::H2Server(_) => return Err(NotNow),
        }
        match core::mem::replace(&mut self.inner, Inner::WsServer(ws)) {
            Inner::H1Server(s) => Ok(s.into_storage()),
            // not so, as just seen: put it back
            was
            @ (Inner::H1Client(_) | Inner::WsServer(_) | Inner::WsClient(_) | Inner::Raw(_)) => {
                self.inner = was;
                Err(NotNow)
            }
            #[cfg(feature = "h2")]
            Inner::H2Server(h) => {
                self.inner = Inner::H2Server(h);
                Err(NotNow)
            }
        }
    }

    /// The h1 client's request for ws was answered with a final response,
    /// which the application checked
    /// ([`npro_ws::handshake::ClientKey::check`]): the connection becomes
    /// `ws`.  The h1 role's storage comes back.
    ///
    /// # Errors
    ///
    /// [`NotNow`], and the connection is as it was, if it is not an h1
    /// client whose request for an upgrade has had its final response.
    pub fn upgraded_ws(&mut self, ws: Ws<AsClient<R>>) -> Result<Storage<S>, NotNow> {
        let changed = self.upgraded_ws_role(ws);
        // whichever role it has now says what happens to it where the
        // last did
        self.tell_role();
        changed
    }

    /// [`Conn::upgraded_ws`], without giving the new role the log.
    fn upgraded_ws_role(&mut self, ws: Ws<AsClient<R>>) -> Result<Storage<S>, NotNow> {
        match &self.inner {
            Inner::H1Client(c) if c.is_upgraded() => {}
            Inner::H1Server(_)
            | Inner::H1Client(_)
            | Inner::WsServer(_)
            | Inner::WsClient(_)
            | Inner::Raw(_) => {
                return Err(NotNow);
            }
            #[cfg(feature = "h2")]
            Inner::H2Server(_) => return Err(NotNow),
        }
        match core::mem::replace(&mut self.inner, Inner::WsClient(ws)) {
            Inner::H1Client(c) => Ok(c.into_storage()),
            // not so, as just seen: put it back
            was
            @ (Inner::H1Server(_) | Inner::WsServer(_) | Inner::WsClient(_) | Inner::Raw(_)) => {
                self.inner = was;
                Err(NotNow)
            }
            #[cfg(feature = "h2")]
            Inner::H2Server(h) => {
                self.inner = Inner::H2Server(h);
                Err(NotNow)
            }
        }
    }

    /// Both ends agreed an upgrade to a protocol the application carries
    /// itself: the connection becomes [`Raw`], and the h1 role's storage
    /// comes back.  An h1 server's 101 has gone ([`Server::switch`],
    /// [`Server::is_switched`]), or an h1 client's request for an upgrade
    /// was answered 101.  Bytes after the h1 head were never taken by the
    /// h1 role, so they are the raw role's.
    ///
    /// # Errors
    ///
    /// [`NotNow`], and the connection is as it was, if it is neither.
    pub fn switch_raw(&mut self) -> Result<Storage<S>, NotNow> {
        let changed = self.switch_raw_role();
        // whichever role it has now says what happens to it where the
        // last did
        self.tell_role();
        changed
    }

    /// [`Conn::switch_raw`], without giving the new role the log.
    fn switch_raw_role(&mut self) -> Result<Storage<S>, NotNow> {
        match &self.inner {
            Inner::H1Server(s) if s.is_switched() => {}
            Inner::H1Client(c) if c.is_upgraded() && c.status() == Some(101) => {}
            Inner::H1Server(_)
            | Inner::H1Client(_)
            | Inner::WsServer(_)
            | Inner::WsClient(_)
            | Inner::Raw(_) => return Err(NotNow),
            #[cfg(feature = "h2")]
            Inner::H2Server(_) => return Err(NotNow),
        }
        match core::mem::replace(&mut self.inner, Inner::Raw(Raw::new())) {
            Inner::H1Server(s) => Ok(s.into_storage()),
            Inner::H1Client(c) => Ok(c.into_storage()),
            // not so, as just seen: put it back
            was @ (Inner::WsServer(_) | Inner::WsClient(_) | Inner::Raw(_)) => {
                self.inner = was;
                Err(NotNow)
            }
            #[cfg(feature = "h2")]
            Inner::H2Server(h) => {
                self.inner = Inner::H2Server(h);
                Err(NotNow)
            }
        }
    }

    /// The h1 server's request in hand asks to upgrade to h2c, and the
    /// host takes it: the connection becomes an h2 server with the
    /// request as stream 1 and `table` as its dynamic table, under
    /// `config`, at `now`; C's 101 goes first, then it awaits the
    /// preface.  The request's storage moves to stream 1, and comes back
    /// as that stream closes.
    ///
    /// # Errors
    ///
    /// [`NotNow`] with `table` back, the connection as it was, if the h1
    /// server has no such request, `table` is not the length `config`
    /// advertises, or the request's `HTTP2-Settings` cannot be taken,
    /// which C answers by dropping the connection: the host aborts it.
    #[cfg(feature = "h2")]
    pub fn accept_h2c(
        &mut self,
        table: S,
        config: h2::Config,
        now: Instant,
    ) -> Result<(), (NotNow, S)> {
        let changed = self.accept_h2c_role(table, config, now);
        self.tell_role();
        changed
    }

    /// [`Conn::accept_h2c`], without giving the new role the log.
    #[cfg(feature = "h2")]
    fn accept_h2c_role(
        &mut self,
        table: S,
        config: h2::Config,
        now: Instant,
    ) -> Result<(), (NotNow, S)> {
        let mut settings = [0u8; npro_h2::settings::MAX_HTTP2_SETTINGS];
        let n = match &self.inner {
            Inner::H1Server(s) => match s.h2c_asked().flatten() {
                Some(field) if field.len() <= settings.len() => {
                    let n = field.len();
                    if let Some(d) = settings.get_mut(..n) {
                        d.copy_from_slice(field);
                    }
                    n
                }
                Some(_) | None => return Err((NotNow, table)),
            },
            Inner::H1Client(_)
            | Inner::WsServer(_)
            | Inner::WsClient(_)
            | Inner::Raw(_)
            | Inner::H2Server(_) => return Err((NotNow, table)),
        };
        let field = settings.get(..n).unwrap_or_default();
        // what the h2 server would refuse, checked before the h1 role is
        // taken apart, so a refusal leaves the connection as it was
        let mut peer = npro_h2::settings::Settings::DEFAULTS;
        if npro_h2::settings::http2_settings(field, &mut peer, config.settings()).is_err() {
            return Err((NotNow, table));
        }
        let advertised = config
            .settings()
            .get(npro_h2::settings::Id::HeaderTableSize);
        if usize::try_from(advertised).ok() != Some(table.as_ref().len()) {
            return Err((NotNow, table));
        }
        let h1 = match core::mem::replace(&mut self.inner, Inner::Raw(Raw::new())) {
            Inner::H1Server(h1) => h1,
            // not so, as just seen: put it back
            was @ (Inner::H1Client(_)
            | Inner::WsServer(_)
            | Inner::WsClient(_)
            | Inner::Raw(_)
            | Inner::H2Server(_)) => {
                self.inner = was;
                return Err((NotNow, table));
            }
        };
        let (request, out) = h1.into_request();
        match H2Server::from_h2c(table, config, request, out, field, now) {
            Ok(s) => {
                self.inner = Inner::H2Server(s);
                Ok(())
            }
            // not so, as just checked: the connection is dropped, as C
            // drops one whose upgrade failed
            Err((_, table, _, _)) => {
                npro_core::warn!(
                    in self.cx,
                    "the request's upgrade to h2c could not be made: dropped"
                );
                let mut raw = Raw::new();
                raw.close(Close::Abort);
                self.inner = Inner::Raw(raw);
                Err((NotNow, table))
            }
        }
    }

    /// The connection's tls chose h2 by ALPN before the h1 server took
    /// anything: the connection becomes an h2 server with `table` as its
    /// dynamic table, under `config`, at `now`, awaiting the preface.
    /// The h1 role's storage comes back.
    ///
    /// # Errors
    ///
    /// [`NotNow`] with `table` back, the connection as it was, if it is
    /// not an h1 server, or `table` is not the length `config`
    /// advertises.
    #[cfg(feature = "h2")]
    pub fn select_h2(
        &mut self,
        table: S,
        config: h2::Config,
        now: Instant,
    ) -> Result<Storage<S>, (NotNow, S)> {
        let changed = self.select_h2_role(table, config, now);
        // whichever role it has now says what happens to it where the
        // last did
        self.tell_role();
        changed
    }

    /// [`Conn::select_h2`], without giving the new role the log.
    #[cfg(feature = "h2")]
    fn select_h2_role(
        &mut self,
        table: S,
        config: h2::Config,
        now: Instant,
    ) -> Result<Storage<S>, (NotNow, S)> {
        let h1 = match core::mem::replace(&mut self.inner, Inner::Raw(Raw::new())) {
            Inner::H1Server(h1) => h1,
            was @ (Inner::H1Client(_)
            | Inner::WsServer(_)
            | Inner::WsClient(_)
            | Inner::Raw(_)
            | Inner::H2Server(_)) => {
                self.inner = was;
                return Err((NotNow, table));
            }
        };
        match H2Server::new(table, config, now) {
            Ok(s) => {
                self.inner = Inner::H2Server(s);
                Ok(h1.into_storage())
            }
            Err((_, table)) => {
                self.inner = Inner::H1Server(h1);
                Err((NotNow, table))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    #[cfg(feature = "h2")]
    extern crate alloc;

    use super::*;
    #[cfg(feature = "h2")]
    use alloc::vec;
    #[cfg(feature = "h2")]
    use alloc::vec::Vec;
    use npro_core::random::SeededRandom;
    use npro_h1::client::{Connection, Request, RequestBody, Scheme};
    use npro_h1::server::Config;

    const T0: Instant = Instant::from_micros(1_000_000);

    type ServerConn = Conn<[u8; 1024], SeededRandom>;

    fn server() -> ServerConn {
        Conn::h1_server(
            Server::new(
                Storage {
                    table: [0u8; 1024],
                    out: [0u8; 1024],
                },
                Config::default(),
                T0,
            )
            .unwrap(),
        )
    }

    #[test]
    fn the_bytes_after_the_head_are_the_new_roles() {
        let mut c = server();
        // a request, and a masked ws "Hi" right behind it
        let mut input = *b"GET / HTTP/1.1\r\n\r\n\x81\x82\0\0\0\0Hi";
        let rx = c.rx(T0, &mut input, &mut []);
        assert!(matches!(
            rx.event,
            Some(Event::H1Server(server::Event::Request))
        ));
        let at = rx.consumed;
        assert_eq!(at, 18);
        assert!(c.accept_ws(Ws::server(b"", T0)).is_ok());
        let after = c.rx(T0, &mut input[at..], &mut []);
        assert_eq!(
            after.event,
            Some(Event::Ws(ws::Event::Message {
                kind: ws::Kind::Text,
                data: b"Hi",
                first: true,
                last: true
            }))
        );
    }

    #[test]
    fn ws_is_accepted_only_for_a_request_awaiting_its_answer() {
        let mut c = server();
        assert_eq!(c.accept_ws(Ws::server(b"", T0)), Err(NotNow));
        assert!(matches!(c.role(), Role::H1Server(_)));
        let mut input = *b"GET / HTTP/1.1\r\n\r\n";
        c.rx(T0, &mut input, &mut []);
        let RoleMut::H1Server(s) = c.role_mut() else {
            panic!("not h1");
        };
        s.respond(server::Response {
            status: 200,
            content_type: None,
            content_length: Some(0),
            headers: &[],
        })
        .unwrap();
        assert_eq!(c.accept_ws(Ws::server(b"", T0)), Err(NotNow));
        assert!(matches!(c.role(), Role::H1Server(_)));
        // nor from a client
        let mut client: ServerConn = Conn::h1_client(
            Client::new(
                Storage {
                    table: [0u8; 1024],
                    out: [0u8; 1024],
                },
                Request {
                    method: b"GET",
                    path: b"/",
                    host: None,
                    origin: None,
                    scheme: Scheme::Http,
                    no_cache: false,
                    connection: Connection::Upgrade(b""),
                    headers: &[],
                    body: RequestBody::None,
                },
            )
            .unwrap(),
        );
        assert_eq!(client.accept_ws(Ws::server(b"", T0)), Err(NotNow));
    }

    #[test]
    fn a_client_becomes_ws_only_after_its_final_response() {
        let mut c: ServerConn = Conn::h1_client(
            Client::new(
                Storage {
                    table: [0u8; 1024],
                    out: [0u8; 1024],
                },
                Request {
                    method: b"GET",
                    path: b"/",
                    host: None,
                    origin: None,
                    scheme: Scheme::Http,
                    no_cache: false,
                    connection: Connection::Upgrade(b""),
                    headers: &[],
                    body: RequestBody::None,
                },
            )
            .unwrap(),
        );
        let ws = || Ws::client(SeededRandom::new(1), T0);
        assert_eq!(c.upgraded_ws(ws()), Err(NotNow));
        let mut out = [0u8; 256];
        c.tx(T0, &mut out, &mut Nothing, TxTarget::Connection);
        let mut input = *b"HTTP/1.1 101 Switching Protocols\r\n\r\n";
        c.rx(T0, &mut input, &mut []);
        assert!(c.upgraded_ws(ws()).is_ok());
        assert!(matches!(c.role(), Role::WsClient(_)));
    }

    struct Nothing;
    impl TxSource for Nothing {
        fn fill(&mut self, _: &mut [u8]) -> usize {
            0
        }
    }

    #[test]
    fn a_failed_client_takes_nothing_and_asks_to_abort() {
        let mut c: ServerConn = Conn::h1_client(
            Client::new(
                Storage {
                    table: [0u8; 1024],
                    out: [0u8; 1024],
                },
                Request {
                    method: b"GET",
                    path: b"/",
                    host: None,
                    origin: None,
                    scheme: Scheme::Http,
                    no_cache: false,
                    connection: Connection::Close,
                    headers: &[],
                    body: RequestBody::None,
                },
            )
            .unwrap(),
        );
        let mut out = [0u8; 256];
        c.tx(T0, &mut out, &mut Nothing, TxTarget::Connection);
        let mut input = *b"HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip\r\n\r\n";
        let rx = c.rx(T0, &mut input, &mut []);
        assert_eq!((rx.consumed, rx.event), (0, None));
        assert_eq!(c.close(), Some(Close::Abort));
    }

    fn upgrading_client() -> ServerConn {
        Conn::h1_client(
            Client::new(
                Storage {
                    table: [0u8; 1024],
                    out: [0u8; 1024],
                },
                Request {
                    method: b"GET",
                    path: b"/",
                    host: None,
                    origin: None,
                    scheme: Scheme::Http,
                    no_cache: false,
                    connection: Connection::Upgrade(b"upgrade: x\r\nconnection: upgrade\r\n"),
                    headers: &[],
                    body: RequestBody::None,
                },
            )
            .unwrap(),
        )
    }

    #[test]
    fn a_server_becomes_raw_once_its_101_has_gone_and_the_rest_is_the_raws() {
        let mut c = server();
        // the request, and the client's first bytes of the new protocol
        let mut input = *b"GET / HTTP/1.1\r\nUpgrade: x\r\nConnection: upgrade\r\n\r\nfirst";
        let rx = c.rx(T0, &mut input, &mut []);
        let at = rx.consumed;
        assert_eq!(&input[at..], b"first");
        let RoleMut::H1Server(s) = c.role_mut() else {
            panic!("not h1");
        };
        s.switch(T0, b"x", &[(b"x-a", b"1")]).unwrap();
        // not until the 101 has gone
        assert_eq!(c.switch_raw(), Err(NotNow));
        let mut out = [0u8; 256];
        let n = c.tx(T0, &mut out, &mut Nothing, TxTarget::Connection);
        assert_eq!(
            &out[..n],
            b"HTTP/1.1 101 Switching Protocols\r\nconnection: upgrade\r\nupgrade: x\r\nx-a: 1\r\n\r\n"
        );
        let storage = c.switch_raw().unwrap();
        assert_eq!(storage.table.len(), 1024);
        assert!(matches!(c.role(), Role::Raw(_)));
        let after = c.rx(T0, &mut input[at..], &mut []);
        assert_eq!(
            (after.consumed, after.event),
            (5, Some(Event::Raw(raw::Event::Data(b"first"))))
        );
        assert_eq!(c.next_deadline(), None);
        assert_eq!(c.rx_closed(T0), Some(Event::Raw(raw::Event::PeerClosed)));
        let RoleMut::Raw(r) = c.role_mut() else {
            panic!("not raw");
        };
        r.close(Close::Shutdown);
        assert_eq!(c.close(), Some(Close::Shutdown));
    }

    #[test]
    fn a_client_becomes_raw_only_on_a_101() {
        for (response, raw) in [
            (&b"HTTP/1.1 101 Switching Protocols\r\n\r\n"[..], true),
            (b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n", false),
        ] {
            let mut c = upgrading_client();
            assert_eq!(c.switch_raw(), Err(NotNow));
            let mut out = [0u8; 256];
            c.tx(T0, &mut out, &mut Nothing, TxTarget::Connection);
            let mut input = [0u8; 64];
            input[..response.len()].copy_from_slice(response);
            c.rx(T0, &mut input[..response.len()], &mut []);
            assert_eq!(c.switch_raw().is_ok(), raw, "{}", response.escape_ascii());
            assert_eq!(matches!(c.role(), Role::Raw(_)), raw);
        }
    }

    /// An h2 connection through the driver: the preface and SETTINGS, a
    /// GET on stream 1 adopted and answered with the stream named for
    /// its payload, the stream's storage back once it is over.
    /// The payload of a 200.
    #[cfg(feature = "h2")]
    struct Text(&'static [u8]);
    #[cfg(feature = "h2")]
    impl TxSource for Text {
        fn fill(&mut self, buf: &mut [u8]) -> usize {
            let n = self.0.len().min(buf.len());
            buf[..n].copy_from_slice(&self.0[..n]);
            self.0 = &self.0[n..];
            n
        }
    }

    #[cfg(feature = "h2")]
    #[test]
    fn an_h2_server_answers_a_stream_named_for_its_payload() {
        use crate::driver::{Buffers, Driver, Want};
        use npro_h2::frame::StreamId;
        use npro_h2::server::{Config as H2Config, Event as H2};

        let h2 = npro_h2::server::Server::new(vec![0u8; 65536], H2Config::new(), T0)
            .map_err(|(e, _)| e)
            .unwrap();
        let conn: Conn<Vec<u8>, SeededRandom> = Conn::h2_server(h2);
        let mut d = Driver::new(
            conn,
            Buffers {
                rx: vec![0u8; 4096],
                tx: vec![0u8; 4096],
                inflate: Vec::new(),
            },
        );
        // the peer's preface and empty SETTINGS, then a GET / on stream 1:
        // :method GET, :scheme http, :path /, :authority a, each indexed
        // or a literal without indexing
        let mut input =
            b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n\x00\x00\x00\x04\x00\x00\x00\x00\x00".to_vec();
        input.extend_from_slice(b"\x00\x00\x06\x01\x05\x00\x00\x00\x01\x82\x86\x84\x01\x01a");
        assert_eq!(d.received(T0, &input), input.len());
        let mut app = Text(b"ok");
        let sid = StreamId::new(1).unwrap();
        let mut seen = Vec::new();
        while let Some(mut step) = d.poll_rx(T0) {
            let Event::H2Server { sid: on, event } = step.event() else {
                panic!("not an h2 event");
            };
            assert_eq!(on, sid);
            let RoleMut::H2Server(s) = step.conn().role_mut() else {
                panic!("not an h2 server");
            };
            match event {
                H2::StreamOpened => s
                    .adopt(
                        Storage {
                            table: vec![0u8; 1024],
                            out: vec![0u8; 1024],
                        },
                        T0,
                    )
                    .unwrap(),
                H2::Request => {
                    s.respond(
                        sid,
                        &server::Response {
                            status: 200,
                            content_type: None,
                            content_length: Some(2),
                            headers: &[],
                        },
                    )
                    .unwrap();
                    step.request_write_for(TxTarget::Stream(sid));
                }
                H2::Body(_) | H2::BodyEnd | H2::Ws(_) => panic!("unexpected"),
            }
            seen.push(matches!(event, H2::Request));
        }
        assert_eq!(seen, [false, true]);
        let Want::Io(io) = d.want(T0, &mut app) else {
            panic!("not io");
        };
        let out = io.write.unwrap().to_vec();
        // our SETTINGS and ACK, the window grants, the HEADERS, the DATA
        // ending the stream
        assert_eq!(&out[..9], [0, 0, 36, 4, 0, 0, 0, 0, 0]);
        assert_eq!(&out[45..54], [0, 0, 0, 4, 1, 0, 0, 0, 0]);
        assert_eq!(&out[54..63], [0, 0, 4, 8, 0, 0, 0, 0, 1]);
        assert!(out.ends_with(b"\x00\x00\x02\x00\x01\x00\x00\x00\x01ok"));
        let RoleMut::H2Server(s) = d.conn().role_mut() else {
            panic!("not an h2 server");
        };
        s.complete(sid, T0);
        let (closed, storage) = s.take_closed().unwrap();
        assert_eq!((closed.stream, closed.answered), (sid, Some(200)));
        assert_eq!(storage.table.len(), 1024);
    }

    #[test]
    fn nothing_but_a_switched_h1_role_becomes_raw() {
        let mut c = server();
        assert_eq!(c.switch_raw(), Err(NotNow));
        let mut input = *b"GET / HTTP/1.1\r\nUpgrade: x\r\nConnection: upgrade\r\n\r\n";
        c.rx(T0, &mut input, &mut []);
        assert!(c.accept_ws(Ws::server(b"", T0)).is_ok());
        assert_eq!(c.switch_raw(), Err(NotNow));
        assert!(matches!(c.role(), Role::WsServer(_)));
    }
}
