//! What an adapter drives when it carries many connections: a host.
//!
//! A [`crate::driver::Driver`] is one connection.  Something that holds
//! many, made as sockets are accepted on its listeners and named by ids
//! it hands out (npro-ss is one), is a host: the adapter accepts on the
//! host's listeners and drives each connection by its id, with the
//! driver's own calls.  It is a trait here, beside the driver, so the
//! adapters in this crate can carry a host from a crate that depends on
//! this one.
//!
//! The application is not the host's: it acts on the host between the
//! adapter's calls, as the adapter is told it may ([`crate::threads`]).

use core::fmt;
use core::net::SocketAddr;

use npro_core::log::Log;
use npro_core::time::Instant;

use crate::driver::Want;

/// A connection id the host does not have: its connection is gone, or
/// never was.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Gone;

impl fmt::Display for Gone {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("no such stream or connection")
    }
}

impl core::error::Error for Gone {}

/// A connection the host wants made: [`Host::next_connect`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Connect<'a> {
    /// Where to, as the adapter reads addresses: `unix:/path`, or a host
    /// and port, `example.com:443`, resolved by the adapter.
    pub address: &'a str,
    /// The server name to make the connection's tls for, or `None` for a
    /// plain connection.
    pub tls: Option<&'a str>,
    /// Which of the identities the adapter's tls has to present, by
    /// name, for a server that asks who the client is (mTLS); `None` to
    /// present none.  What the names are is between the application and
    /// what makes the tls.
    pub identity: Option<&'a str>,
}

/// Many connections, driven by id: see the module's description.  Each
/// call is the driver's of the same name, on the connection `conn`
/// names, and is [`Gone`] if it has gone.
///
/// A host that connects out as well says so with [`Host::next_connect`],
/// and is told how it went by [`Host::connected`] or
/// [`Host::connect_failed`]; one that only listens leaves those as they
/// are.
pub trait Host {
    /// A listener, as the host names it; as [`Display`](fmt::Display),
    /// what an adapter's log says of it.
    type Listener: Copy + fmt::Display;
    /// A connection, as the host names it; as [`Display`](fmt::Display),
    /// what an adapter's log says of it.
    type Conn: Copy + fmt::Display;
    /// A connection's tls, as the adapter makes it on accepting.
    type Tls;
    /// Why the host would not take a socket accepted.
    type Refused: fmt::Display;

    /// Where the host's log goes, for the adapter to say there what only
    /// it knows: why an accept, a connect, a read or a write failed.  The
    /// adapter asks once, before it starts.  A host with no log leaves
    /// this as it is, and its adapter says nothing.
    fn log(&self) -> Log {
        Log::none()
    }

    /// The adapter accepted a socket on `listener` at `now`, with `tls`
    /// its tls if the listener's connections are, and `peer` the address
    /// it was accepted from, if it has one (a unix domain socket's has
    /// none): the connection is made, and driven from here by the id
    /// returned.
    ///
    /// # Errors
    ///
    /// Why the host would not take it: the adapter closes the socket.
    fn accepted(
        &mut self,
        now: Instant,
        listener: Self::Listener,
        tls: Option<Self::Tls>,
        peer: Option<SocketAddr>,
    ) -> Result<Self::Conn, Self::Refused>;

    /// What the connection wants of the adapter now.  On
    /// [`Want::Release`], the adapter closes the socket and says so
    /// ([`Host::released`]).
    ///
    /// # Errors
    ///
    /// [`Gone`].
    fn want(&mut self, now: Instant, conn: Self::Conn) -> Result<Want<'_>, Gone>;

    /// The adapter read `n` bytes into what [`Host::want`] offered; 0 is
    /// the peer's FIN.
    ///
    /// # Errors
    ///
    /// [`Gone`].
    fn read_done(&mut self, now: Instant, conn: Self::Conn, n: usize) -> Result<(), Gone>;

    /// Bytes read elsewhere, copied in as far as there is room: how many
    /// were taken.
    ///
    /// # Errors
    ///
    /// [`Gone`].
    fn received(&mut self, now: Instant, conn: Self::Conn, bytes: &[u8]) -> Result<usize, Gone>;

    /// The adapter wrote `n` bytes of what [`Host::want`] offered.
    ///
    /// # Errors
    ///
    /// [`Gone`].
    fn write_done(&mut self, now: Instant, conn: Self::Conn, n: usize) -> Result<(), Gone>;

    /// The adapter half-closed the socket, as [`Want::HalfClose`] asked.
    ///
    /// # Errors
    ///
    /// [`Gone`].
    fn half_closed(&mut self, now: Instant, conn: Self::Conn) -> Result<(), Gone>;

    /// It is `now`, which may be past what [`Host::want`] said.
    ///
    /// # Errors
    ///
    /// [`Gone`].
    fn timer(&mut self, now: Instant, conn: Self::Conn) -> Result<(), Gone>;

    /// The socket hung up, or failed.
    ///
    /// # Errors
    ///
    /// [`Gone`].
    fn hangup(&mut self, now: Instant, conn: Self::Conn) -> Result<(), Gone>;

    /// The adapter closed the socket, as [`Want::Release`] asked, at
    /// `now`: the id is refused from here.
    ///
    /// # Errors
    ///
    /// [`Gone`].
    fn released(&mut self, now: Instant, conn: Self::Conn) -> Result<(), Gone>;

    /// A connection the host wants made, if there is one: the adapter
    /// takes it, connects off its loop, and says how it went.  Asked
    /// after every turn of the application, until `None`.
    fn next_connect(&mut self) -> Option<(Self::Conn, Connect<'_>)> {
        None
    }

    /// The adapter connected `conn`, at `now`, with `tls` its tls if the
    /// connect asked for it: the connection is driven from here.
    ///
    /// # Errors
    ///
    /// [`Gone`].
    fn connected(
        &mut self,
        _now: Instant,
        _conn: Self::Conn,
        tls: Option<Self::Tls>,
    ) -> Result<(), Gone> {
        drop(tls);
        Err(Gone)
    }

    /// The adapter could not connect `conn`: the address did not resolve
    /// or the connect was refused, or the tls it asked for could not be
    /// made.
    ///
    /// # Errors
    ///
    /// [`Gone`].
    fn connect_failed(&mut self, _now: Instant, _conn: Self::Conn) -> Result<(), Gone> {
        Err(Gone)
    }
}
