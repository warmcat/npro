//! The streams, their connections, and the two sides that drive them: the
//! adapter doing the IO, and the application told what happened.
//!
//! An [`Ss`] holds a table of slots, in storage the caller gives, each able
//! to carry one stream and one connection.  A server's accepted stream and
//! its connection share a slot for their life: the adapter accepts a
//! socket on a listener ([`Ss::accepted`]), is given a [`ConnId`] for it,
//! and drives it as it would a driver, by that id; the application loops on
//! [`Ss::poll_event`], and answers by the [`StreamId`] each event names.
//! When the connection is done with, the slot's storage carries the next.
//!
//! An h2 connection is one slot's, and each of its streams is a stream of
//! another slot's, a child of it: opened by the peer, a stream is adopted
//! into a free slot, whose h1 storage is lent to it for its request and
//! its answer, and refused if no slot is free, as a listener's accept is.
//! The child's events come from its connection's driver, and its payload
//! goes to it; its connection's end is its own.  A stream is a stream,
//! whichever carries it: the application sees the same events and makes
//! the same calls.
//!
//! Every limit is the caller's: how many slots, how large each buffer.
//! Each is refused when it is reached, never silently: a listener's accept
//! with no slot free is [`AcceptError::Full`], which the adapter answers
//! by closing the socket; a stream opened with no slot free is reset,
//! `REFUSED_STREAM`, which the peer may retry elsewhere.

use core::cmp::Ordering;
use core::mem;
use core::net::SocketAddr;

use npro_core::close::Close;
use npro_core::log::{Cx, Log};
use npro_core::random::Random;
use npro_core::time::Instant;
use npro_h1::client::{self as h1c, Client, Connection, Request, RequestBody, Scheme};
use npro_h1::server::{self, NoPayload, Server};
use npro_h1::table::MAX_CAPACITY;
use npro_h1::token::Token;
use npro_h2::frame::StreamId as Sid;
use npro_h2::server::{AcceptWsError, Event as H2Event, Server as H2Server};
use npro_h2::settings::Id as SettingId;
use npro_io::conn::{Conn, Event as ConnEvent, Role, RoleMut, TxTarget};
use npro_io::driver::{Buffers, Driver, NetBuffers, Parts, Want, Why};
use npro_io::host::{Connect, Host};
use npro_io::tls::{NoTls, RecordLayer};
use npro_ws::conn::{self as ws, Ws};
use npro_ws::handshake::{self, ClientKey, MAX_101, MAX_REQUEST_LINES};

use crate::event::{
    End, Ended, Event, Flow, Kind, On, Own, Refusal, Resp, RespondError, Response, Tx, TxWant, Txn,
    UpgradeError, request_path, respond,
};
use crate::id::{ConnId, ListenerId, StreamId};
use crate::policy::{
    Deflate, H2, Listener, MAX_ROUTES, MAX_VHOSTS, Payload, Route, Tls, Vhost, Ws as WsPolicy,
    WsServer, find_route, find_vhost,
};

/// The storage one connection is carried in, given back when it is done
/// with to carry the next.
#[derive(Clone, Debug)]
pub struct ConnStorage<S> {
    /// The h1 role's: its header table, and where it composes its own
    /// bytes, at least [`server::MIN_OUT`].
    pub h1: npro_h1::Storage<S>,
    /// The driver's: what is read and not yet taken, what is to be
    /// written, and with permessage-deflate, where messages are inflated.
    pub bufs: Buffers<S>,
    /// tls' records, for a tls listener's connections; empty otherwise.
    pub net: NetBuffers<S>,
    /// An h2 connection's dynamic table, as long as the `HEADER_TABLE_SIZE`
    /// an h2 listener advertises ([`npro_h2::server::Config::settings`]),
    /// which every h2 listener must agree on; empty when no listener takes
    /// h2.
    pub h2: S,
}

/// A slot: room for a stream and its connection.
#[derive(Debug)]
pub struct Slot<U, S, R, T = NoTls> {
    stream_generation: u32,
    conn_generation: u32,
    stream: Stream<U>,
    conn: Link<S, R, T>,
}

impl<U, S, R, T> Slot<U, S, R, T> {
    /// A slot whose connections are carried in `storage`.
    #[must_use]
    pub const fn new(storage: ConnStorage<S>) -> Self {
        Self {
            stream_generation: 0,
            conn_generation: 0,
            stream: Stream::Free,
            conn: Link::Free(storage),
        }
    }
}

/// Where a slot's stream is.
#[derive(Debug)]
enum Stream<U> {
    /// There is none.
    Free,
    /// Accepted on a listener, or connecting out, its connection in the
    /// same slot.
    Live {
        user: U,
        tx: TxWant,
        /// Whether what the peer sends is given to it.
        rx: Flow,
    },
    /// Its connection is gone, or was never made, which it is yet to be
    /// told.
    Ending { user: U, why: Loss },
    /// It was told, and is let go at the next event.
    Ended(U),
}

/// How a stream lost its connection.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Loss {
    /// It was gone, with a transaction still open if `ended` is given,
    /// which the stream is told of first.
    Disconnected { ended: Option<Ended> },
    /// It could not be made.
    ConnectFailed,
}

/// The longest address a stream connects to, as the adapter reads it,
/// and the longest server name its tls is for.
pub const MAX_ADDRESS: usize = 256;

/// Where a slot's connection is.
#[derive(Debug)]
#[expect(
    clippy::large_enum_variant,
    reason = "a slot carries one connection, the size of its largest role, an h2 server's with its stream table: boxing it needs alloc, which a device without one lacks"
)]
enum Link<S, R, T> {
    /// There is none: its storage waits for the next.
    Free(ConnStorage<S>),
    /// Asked of the adapter, with its request composed, until it is made
    /// or fails.
    Connecting(Connecting<S, R>),
    /// Carried by a driver.
    Live(Live<S, R, T>),
    /// A stream of an h2 connection in another slot: the slot's stream is
    /// that stream, and its h1 storage is lent to it.
    Child(Child<S>),
    /// Never so: the storage was lost making a connection that could not
    /// be made, which [`Ss::new`] checked could be.  The slot is not used
    /// again.
    Lost,
}

/// A slot carrying one stream of an h2 connection in another slot.
#[derive(Debug)]
struct Child<S> {
    /// The connection, by the id the adapter drives it by.
    parent: ConnId,
    /// Which of its streams.
    sid: Sid,
    /// The h1 role's storage: lent to the stream, or not, for an h2c
    /// upgrade's stream 1, which has its connection's.
    h1: Spare<npro_h1::Storage<S>>,
    bufs: Buffers<S>,
    net: NetBuffers<S>,
    h2: S,
    /// Where its request was routed, if one was.
    routed: Option<Routed>,
}

/// A connection the adapter is to make, and what it will carry.
#[derive(Debug)]
struct Connecting<S, R> {
    client: Client<S>,
    bufs: Buffers<S>,
    net: NetBuffers<S>,
    h2: S,
    address: Name,
    tls: Option<Name>,
    identity: Option<Short>,
    /// The ws the stream asked for, if it did.
    ws: ClientWs<R>,
    /// The adapter has taken it.
    asked: bool,
}

/// The tls a stream connects out with: [`Ss::connect`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ClientTls<'a> {
    /// The server name the connection's tls is for, its SNI and what
    /// its certificate must name.
    pub server_name: &'a str,
    /// The identity to present if the server asks who the client is
    /// (mTLS), by a name the adapter's tls knows; `None` for none.
    pub identity: Option<&'a str>,
}

/// The ws of a stream that connected out.
#[derive(Debug)]
enum ClientWs<R> {
    /// None was asked for: the stream is h1.
    None,
    /// Asked for in the request, and not yet answered.
    Asked(WsAsk<R>),
    /// Agreed by the server: the connection carries ws.
    Upgraded {
        /// The subprotocol the server chose, if one.
        protocol: Option<Short>,
        /// What the stream's messages are.
        payload: Payload,
    },
    /// Refused, or agreed in a way the key did not accept: the connection
    /// is hung up at the next look, as C drops it.
    Refused,
}

/// A ws asked for on connecting, until the server answers.
#[derive(Debug)]
struct WsAsk<R> {
    /// The key the request carried, which checks the server's accept.
    key: ClientKey,
    /// What masks the frames, once there are frames.
    random: R,
    /// The subprotocols offered, as the request listed them.
    offered: Option<Short>,
    /// What the stream's messages are.
    payload: Payload,
}

/// The longest identity name, and the longest list of subprotocols a
/// ws connect offers.
pub const MAX_NAME: usize = 64;

/// An address or a server name, copied in.
type Name = Copied<MAX_ADDRESS>;

/// An identity's name, or the subprotocols offered, copied in.
type Short = Copied<MAX_NAME>;

/// A string of at most `N` bytes, copied in.
#[derive(Clone, Copy, Debug)]
struct Copied<const N: usize> {
    bytes: [u8; N],
    len: usize,
}

impl<const N: usize> Copied<N> {
    fn of(s: &str) -> Option<Self> {
        let mut n = Self {
            bytes: [0; N],
            len: s.len(),
        };
        n.bytes.get_mut(..s.len())?.copy_from_slice(s.as_bytes());
        Some(n)
    }

    fn as_str(&self) -> &str {
        self.bytes
            .get(..self.len)
            .and_then(|b| core::str::from_utf8(b).ok())
            .unwrap_or_default()
    }

    fn as_bytes(&self) -> &[u8] {
        self.bytes.get(..self.len).unwrap_or_default()
    }
}

/// Which side a connection was made from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Side {
    /// Accepted on this listener.
    Accepted(ListenerId),
    /// Made out, to a stream's peer.
    Client,
}

/// A connection, and the storage it is not using.
#[derive(Debug)]
struct Live<S, R, T> {
    driver: Driver<S, R, S, T>,
    side: Side,
    keep: Keep<S, R>,
    /// tls' buffers, when the connection is not tls.
    net: Spare<NetBuffers<S>>,
    /// The request in hand, for its transaction's end to be told.
    open: Open,
}

/// What a connection keeps beside its driver.
#[derive(Debug)]
struct Keep<S, R> {
    /// Where its last request was routed, if one was.
    routed: Option<Routed>,
    /// The h1 role's storage, once a change of role gave it back.
    h1: Spare<npro_h1::Storage<S>>,
    /// The h2 role's dynamic table, while the connection is not h2; how
    /// its streams share its writes, while it is.
    h2: H2Keep<S>,
    /// Whether tls' ALPN is still to be asked what the peer chose.
    alpn: Alpn,
    /// Where it was accepted from, if that has an address.
    peer: Option<SocketAddr>,
    /// Its ws, for a stream that connected out.
    ws: ClientWs<R>,
}

/// What a connection keeps for h2: the role's dynamic table until the
/// connection is h2, and then, the table being its driver's, where its
/// streams' chances to write are looked for.
#[derive(Debug)]
enum H2Keep<S> {
    /// The connection is not h2: the table, for when it is.
    Table(S),
    /// It is h2, carrying streams: the slot the next chance to write is
    /// looked for from, round the slots, which is the one after the
    /// stream last given a chance.  C moves the child it serviced to the
    /// tail of its parent's children, with the same effect.
    Serving {
        /// That slot.
        next: usize,
    },
}

/// Whether tls' ALPN is still to be asked what the peer chose.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Alpn {
    /// It is, once the handshake is done: the listener takes h2 by it.
    Unasked,
    /// It was, or there is nothing to ask.
    Asked,
}

/// The request in hand on an accepted connection, as far as telling its
/// transaction's end goes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Open {
    /// None was told yet.
    Idle,
    /// One was told, and its transaction is over: the connection waits
    /// for the next.
    Between,
    /// One was told, when the driver had sent this many bytes: the
    /// difference at its end is what its answer took.
    Marked(u64),
    /// One is parsed and not yet told: the bytes that brought it ended
    /// the transaction before it, which the stream is told first.  It
    /// is told at the next look.
    Held,
}

/// Where a request was routed, by place in the listener's policy.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Routed {
    vhost: usize,
    /// The route, and how much of the path matched it; `None` if none
    /// did.
    route: Option<(usize, usize)>,
}

impl Routed {
    /// The vhost, and the route if there was one, of `l`'s.
    fn in_listener<'p>(
        self,
        l: &'p Listener<'p>,
    ) -> Option<(&'p Vhost<'p>, Option<&'p Route<'p>>)> {
        let v = l.vhosts.get(self.vhost)?;
        let r = match self.route {
            None => None,
            Some((i, _)) => Some(v.routes.get(i)?),
        };
        Some((v, r))
    }

    /// The headers a response on it carries before the application's.
    fn own<'p>(self, l: &'p Listener<'p>) -> Option<Own<'p>> {
        let (v, r) = self.in_listener(l)?;
        Some(Own {
            vhost: v.headers,
            route: r.map_or(&[][..], |r| r.headers),
        })
    }
}

/// Storage a connection may or may not be using.
#[derive(Debug)]
enum Spare<X> {
    /// It is.
    InUse,
    /// It is not, and here it is.
    Idle(X),
}

/// Why an [`Ss`] could not be made.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NewError {
    /// More slots or listeners than an id can name.
    TooMany,
    /// A listener is not as it must be.
    Listener {
        /// Which.
        listener: ListenerId,
        /// Why.
        why: ListenerError,
    },
    /// A vhost is not as it must be.
    Vhost {
        /// Its listener.
        listener: ListenerId,
        /// Which, by its place among the listener's.
        vhost: usize,
        /// Why.
        why: VhostError,
    },
    /// A route is not as it must be.
    Route {
        /// Its listener.
        listener: ListenerId,
        /// Its vhost, by its place among the listener's.
        vhost: usize,
        /// Which, by its place among the vhost's.
        route: usize,
        /// Why.
        why: RouteError,
    },
    /// A slot's storage cannot carry a connection.
    Slot {
        /// Which, by its place in the table.
        slot: u32,
        /// Why.
        why: SlotError,
    },
}

/// What is wrong with a listener.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ListenerError {
    /// It serves no vhost.
    NoVhosts,
    /// It serves more than [`MAX_VHOSTS`].
    TooManyVhosts,
    /// It is tls and takes h2 by prior knowledge, where tls' ALPN decides.
    PriorKnowledgeOverTls,
    /// It advertises another `HEADER_TABLE_SIZE` than an h2 listener before
    /// it: every slot's h2 storage is one length.
    H2TableSize,
}

/// What is wrong with a vhost.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VhostError {
    /// Its name is empty.
    NoName,
    /// Another on the listener has its name.
    Duplicate,
    /// It has more than [`MAX_ROUTES`].
    TooManyRoutes,
}

/// What is wrong with a route.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RouteError {
    /// Its path does not start with `/`.
    Path,
    /// Another of the vhost's has its path.
    Duplicate,
    /// It takes ws with no subprotocols.
    NoProtocols,
    /// Its default subprotocol is not one of them.
    NoSuchDefault,
    /// It takes permessage-deflate, which this build does not have: npro-ss'
    /// `pmd` feature.
    DeflateNotBuilt,
    /// Its guard has no name.
    NoGuardName,
}

/// What is wrong with a slot's storage.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SlotError {
    /// The h1 header table is larger than [`MAX_CAPACITY`].
    Table,
    /// The h1 role's own storage is under [`server::MIN_OUT`].
    Out,
    /// A listener takes permessage-deflate, and the inflate buffer is
    /// under `npro_ws::pmd::RX_CHUNK`.
    Inflate,
    /// A listener is tls, and there are no buffers for its records.
    Net,
    /// A listener takes h2, and the h2 storage is not the length its
    /// `HEADER_TABLE_SIZE` advertises.
    H2Table,
}

impl core::fmt::Display for NewError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::TooMany => f.write_str("more slots or listeners than ids"),
            Self::Listener { listener, why } => write!(f, "{listener}: {why:?}"),
            Self::Vhost {
                listener,
                vhost,
                why,
            } => write!(f, "{listener}, vhost {vhost}: {why:?}"),
            Self::Route {
                listener,
                vhost,
                route,
                why,
            } => write!(f, "{listener}, vhost {vhost}, route {route}: {why:?}"),
            Self::Slot { slot, why } => write!(f, "slot {slot}: {why:?}"),
        }
    }
}

impl core::error::Error for NewError {}

/// Why an accepted socket was not taken.  The adapter closes it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AcceptError {
    /// There is no such listener.
    NoListener,
    /// Every slot is in use.
    Full,
    /// The record layer given does not fit the listener: one for a plain
    /// listener, or none for a tls one.
    Tls,
}

impl core::fmt::Display for AcceptError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            Self::NoListener => "no such listener",
            Self::Full => "no slot free",
            Self::Tls => "tls does not fit the listener",
        })
    }
}

impl core::error::Error for AcceptError {}

/// Why a stream could not be made to connect.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConnectError {
    /// Every slot is in use.
    Full,
    /// The address or the server name is longer than [`MAX_ADDRESS`], or
    /// the identity or the protocols offered longer than [`MAX_NAME`].
    AddressTooLong,
    /// The request was refused, as the h1 client refuses it.
    Request(h1c::NewError),
    /// The random given for a ws connect could not draw its key.
    Random,
}

impl core::fmt::Display for ConnectError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Full => f.write_str("no slot free"),
            Self::AddressTooLong => write!(f, "an address longer than {MAX_ADDRESS}"),
            Self::Request(e) => write!(f, "request refused: {e}"),
            Self::Random => f.write_str("no random for the ws key"),
        }
    }
}

impl core::error::Error for ConnectError {}

/// An id whose stream or connection is gone: the adapter's, as a
/// [`Host`]'s.
pub use npro_io::host::Gone;

/// What the application asks of a stream: each method on [`Ss`] that acts
/// on one is [`Ss::call`] with one of these, the value a stream's calls
/// are carried as wherever the stream is fulfilled.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Call<'a> {
    /// It has payload to write: [`Ss::request_tx`].
    RequestTx,
    /// It has a ws message this long to write: [`Ss::request_tx_len`].
    RequestTxLen(u64),
    /// Whether what its peer sends is given to it: [`Ss::flow`].
    Flow(Flow),
    /// Its ws is to close with this code and reason: [`Ss::close`].
    Close {
        /// The close code.
        code: u16,
        /// The reason, cut to what a close frame carries.
        reason: &'a [u8],
    },
    /// It is done with: [`Ss::destroy`].
    Destroy,
}

/// Why a call was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CallError {
    /// The stream is gone.
    Gone,
    /// The stream's protocol has no use for it: a length asked for on h1,
    /// whose response says its own.
    Protocol,
}

impl core::fmt::Display for CallError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            Self::Gone => "no such stream",
            Self::Protocol => "not for the stream's protocol",
        })
    }
}

impl core::error::Error for CallError {}

impl From<Gone> for CallError {
    fn from(_: Gone) -> Self {
        Self::Gone
    }
}

/// Streams and their connections: see the module's description.
#[derive(Debug)]
pub struct Ss<'s, U, S, R, T = NoTls> {
    listeners: &'s [Listener<'s>],
    slots: &'s mut [Slot<U, S, R, T>],
    /// The slot whose stream was told it is gone, to let go of.
    ended: Option<usize>,
    /// Where what it has to say goes: nowhere, until told.
    log: Log,
}

/// Where a connection came from, as a log says it: nothing, for a
/// socket with no address, a unix domain socket's.
struct Peer(Option<SocketAddr>);

impl core::fmt::Display for Peer {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self.0 {
            Some(peer) => write!(f, " from {peer}"),
            None => Ok(()),
        }
    }
}

/// What the record layer has to add to "tls failed", as a log says it.
struct Detail<'a>(Option<&'a dyn core::fmt::Display>);

impl core::fmt::Display for Detail<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self.0 {
            Some(more) => write!(f, ": {more}"),
            None => Ok(()),
        }
    }
}

fn check_route(r: &Route<'_>, before: &[Route<'_>]) -> Result<(), RouteError> {
    if !r.path.starts_with('/') {
        return Err(RouteError::Path);
    }
    if before.iter().any(|b| b.path == r.path) {
        return Err(RouteError::Duplicate);
    }
    if r.guard == Some("") {
        return Err(RouteError::NoGuardName);
    }
    let WsPolicy::Taken(w) = r.ws else {
        return Ok(());
    };
    if w.protocols.is_empty() {
        return Err(RouteError::NoProtocols);
    }
    if w.default.is_some_and(|d| d >= w.protocols.len()) {
        return Err(RouteError::NoSuchDefault);
    }
    match w.deflate {
        Deflate::Off => Ok(()),
        Deflate::Offered if cfg!(feature = "pmd") => Ok(()),
        Deflate::Offered => Err(RouteError::DeflateNotBuilt),
    }
}

fn check_vhost(v: &Vhost<'_>, before: &[Vhost<'_>]) -> Result<(), VhostError> {
    if v.name.is_empty() {
        return Err(VhostError::NoName);
    }
    if before.iter().any(|b| b.name.eq_ignore_ascii_case(v.name)) {
        return Err(VhostError::Duplicate);
    }
    if v.routes.len() > MAX_ROUTES {
        return Err(VhostError::TooManyRoutes);
    }
    Ok(())
}

/// Checks the listener's policy, each error saying where.
fn check_listener(id: ListenerId, l: &Listener<'_>) -> Result<(), NewError> {
    let wrong = match (l.vhosts.len(), &l.tls, &l.h2) {
        (0, _, _) => Some(ListenerError::NoVhosts),
        (n, _, _) if n > MAX_VHOSTS => Some(ListenerError::TooManyVhosts),
        (_, Tls::Server { .. }, H2::PriorKnowledge(_)) => {
            Some(ListenerError::PriorKnowledgeOverTls)
        }
        (
            _,
            Tls::Plain | Tls::Server { .. },
            H2::Off | H2::Negotiated(_) | H2::PriorKnowledge(_),
        ) => None,
    };
    if let Some(why) = wrong {
        return Err(NewError::Listener { listener: id, why });
    }
    for (vi, v) in l.vhosts.iter().enumerate() {
        check_vhost(v, l.vhosts.get(..vi).unwrap_or_default()).map_err(|why| NewError::Vhost {
            listener: id,
            vhost: vi,
            why,
        })?;
        for (ri, r) in v.routes.iter().enumerate() {
            check_route(r, v.routes.get(..ri).unwrap_or_default()).map_err(|why| {
                NewError::Route {
                    listener: id,
                    vhost: vi,
                    route: ri,
                    why,
                }
            })?;
        }
    }
    Ok(())
}

/// Whether any route of the listener's takes permessage-deflate.
fn takes_deflate(l: &Listener<'_>) -> bool {
    l.vhosts.iter().flat_map(|v| v.routes).any(|r| {
        matches!(
            r.ws,
            WsPolicy::Taken(WsServer {
                deflate: Deflate::Offered,
                ..
            })
        )
    })
}

fn check_slot<S: AsRef<[u8]>>(
    c: &ConnStorage<S>,
    deflate: bool,
    tls: bool,
    h2_table: Option<usize>,
) -> Result<(), SlotError> {
    if c.h1.table.as_ref().len() > MAX_CAPACITY {
        return Err(SlotError::Table);
    }
    if c.h1.out.as_ref().len() < server::MIN_OUT {
        return Err(SlotError::Out);
    }
    // without the feature, no listener takes it: Ss::new refused it
    #[cfg(feature = "pmd")]
    if deflate && c.bufs.inflate.as_ref().len() < npro_ws::pmd::RX_CHUNK {
        return Err(SlotError::Inflate);
    }
    #[cfg(not(feature = "pmd"))]
    let _: bool = deflate;
    if tls && (c.net.rx.as_ref().is_empty() || c.net.tx.as_ref().is_empty()) {
        return Err(SlotError::Net);
    }
    if h2_table.is_some_and(|n| c.h2.as_ref().len() != n) {
        return Err(SlotError::H2Table);
    }
    Ok(())
}

/// The `HEADER_TABLE_SIZE` the h2 listeners advertise, if any takes h2:
/// one length, or which listener differs.
fn h2_table_size(listeners: &[Listener<'_>]) -> Result<Option<usize>, NewError> {
    let mut size = None;
    for (i, l) in (0..).zip(listeners) {
        let Some(c) = l.h2.config() else {
            continue;
        };
        let n = usize::try_from(c.settings().get(SettingId::HeaderTableSize)).unwrap_or(usize::MAX);
        if size.is_some_and(|s| s != n) {
            return Err(NewError::Listener {
                listener: ListenerId::new(i),
                why: ListenerError::H2TableSize,
            });
        }
        size = Some(n);
    }
    Ok(size)
}

impl<'s, U, S, R, T> Ss<'s, U, S, R, T>
where
    S: AsRef<[u8]> + AsMut<[u8]>,
    R: Random,
    T: RecordLayer,
{
    /// Streams for the policy's `listeners`, carried in `slots`.
    ///
    /// # Errors
    ///
    /// [`NewError`], if a listener is not as it must be, or a slot's
    /// storage could not carry a connection of the listeners'.
    pub fn new(
        listeners: &'s [Listener<'s>],
        slots: &'s mut [Slot<U, S, R, T>],
    ) -> Result<Self, NewError> {
        if u32::try_from(listeners.len()).is_err() || u32::try_from(slots.len()).is_err() {
            return Err(NewError::TooMany);
        }
        for (i, l) in (0..).zip(listeners) {
            check_listener(ListenerId::new(i), l)?;
        }
        let deflate = listeners.iter().any(takes_deflate);
        let tls = listeners
            .iter()
            .any(|l| matches!(l.tls, Tls::Server { .. }));
        let h2_table = h2_table_size(listeners)?;
        for (i, s) in (0..).zip(slots.iter()) {
            match &s.conn {
                Link::Free(c) => check_slot(c, deflate, tls, h2_table),
                // a slot is made free; one in use came from another Ss
                Link::Connecting(_) | Link::Live(_) | Link::Child(_) | Link::Lost => {
                    Err(SlotError::Table)
                }
            }
            .map_err(|why| NewError::Slot { slot: i, why })?;
        }
        Ok(Self {
            listeners,
            slots,
            ended: None,
            log: Log::none(),
        })
    }

    /// Where what the streams and their connections have to say goes
    /// from here: each connection accepted, refused and closed, and why
    /// ([`npro_core::log`](mod@npro_core::log)).  An adapter that carries this as its
    /// [`Host`] says what it knows there too.  Until this is called,
    /// nothing is said.
    ///
    /// ```
    /// use npro_core::log::Log;
    /// # use npro_core::random::SeededRandom;
    /// # use npro_ss::ss::{Slot, Ss};
    /// # let mut slots: [Slot<(), Vec<u8>, SeededRandom>; 0] = [];
    /// # let mut ss = Ss::new(&[], &mut slots).unwrap();
    /// ss.set_log(Log::none());
    /// ```
    pub const fn set_log(&mut self, log: Log) {
        self.log = log;
    }

    /// Where what is said goes: [`Ss::set_log`].
    #[must_use]
    pub const fn log(&self) -> Log {
        self.log
    }

    /// The listeners, for the adapter to bind each where it says.
    pub fn listeners(&self) -> impl Iterator<Item = (ListenerId, &Listener<'s>)> {
        (0..)
            .zip(self.listeners)
            .map(|(i, l)| (ListenerId::new(i), l))
    }

    fn listener(&self, id: ListenerId) -> Option<&'s Listener<'s>> {
        let listeners: &'s [Listener<'s>] = self.listeners;
        listeners.get(usize::try_from(id.index()).ok()?)
    }

    /// The adapter accepted a socket on `listener`, at `now`, with `tls`
    /// its record layer if the listener is tls, and `peer` the address it
    /// came from, if it has one (a unix domain socket's has none): the
    /// connection is made, and a stream on it with `U`'s default, and the
    /// adapter drives it by the id returned.  On a listener taking h2 by
    /// prior knowledge the connection is h2 from the start, and its
    /// streams are the peer's to open, each a stream of its own slot.
    ///
    /// # Errors
    ///
    /// [`AcceptError`], and the adapter closes the socket.
    pub fn accepted(
        &mut self,
        now: Instant,
        listener: ListenerId,
        tls: Option<T>,
        peer: Option<SocketAddr>,
    ) -> Result<ConnId, AcceptError>
    where
        U: Default,
    {
        let made = self.accept(now, listener, tls, peer);
        match &made {
            Ok(conn) => {
                npro_core::debug!(self.log, on conn, "accepted on {listener}{}", Peer(peer));
            }
            // what an operator must hear of: connections are being
            // turned away
            Err(why) => {
                npro_core::warn!(
                    self.log,
                    on listener,
                    "a connection{} was refused: {why}",
                    Peer(peer)
                );
            }
        }
        made
    }

    /// [`Ss::accepted`], without what it says of it.
    fn accept(
        &mut self,
        now: Instant,
        listener: ListenerId,
        tls: Option<T>,
        peer: Option<SocketAddr>,
    ) -> Result<ConnId, AcceptError>
    where
        U: Default,
    {
        let log = self.log;
        let l = self.listener(listener).ok_or(AcceptError::NoListener)?;
        match (&l.tls, &tls) {
            (Tls::Plain, None) | (Tls::Server { .. }, Some(_)) => {}
            (Tls::Plain, Some(_)) | (Tls::Server { .. }, None) => return Err(AcceptError::Tls),
        }
        let (index, slot) = (0u32..)
            .zip(self.slots.iter_mut())
            .find(|(_, s)| matches!((&s.stream, &s.conn), (Stream::Free, Link::Free(_))))
            .ok_or(AcceptError::Full)?;
        let Link::Free(storage) = mem::replace(&mut slot.conn, Link::Lost) else {
            return Err(AcceptError::Full);
        };
        let ConnStorage { h1, bufs, net, h2 } = storage;
        // checked by Ss::new, so not so; if it were, the slot is lost
        let (mut conn, h1, h2, stream) = match (&l.h2, &l.tls) {
            // h2 from the first byte: the connection carries streams, and
            // is none itself
            (H2::PriorKnowledge(c), Tls::Plain) => {
                let Ok(server) = H2Server::new(h2, *c, now) else {
                    return Err(AcceptError::Full);
                };
                (
                    Conn::h2_server(server),
                    Spare::Idle(h1),
                    H2Keep::Serving { next: 0 },
                    Stream::Free,
                )
            }
            (H2::Off | H2::Negotiated(_), Tls::Plain | Tls::Server { .. })
            | (H2::PriorKnowledge(_), Tls::Server { .. }) => {
                let Ok(server) = Server::new(h1, l.h1, now) else {
                    return Err(AcceptError::Full);
                };
                (
                    Conn::h1_server(server),
                    Spare::InUse,
                    H2Keep::Table(h2),
                    Stream::Live {
                        user: U::default(),
                        tx: TxWant::Idle,
                        rx: Flow::Given,
                    },
                )
            }
        };
        let id = ConnId {
            slot: index,
            generation: slot.conn_generation,
        };
        // its protocol says what happens to it itself, under its name
        conn.set_log(Cx::new(log, id.tag()));
        let alpn = match (&l.h2, &l.tls) {
            (H2::Negotiated(_), Tls::Server { .. }) => Alpn::Unasked,
            (H2::Off | H2::PriorKnowledge(_), _) | (H2::Negotiated(_), Tls::Plain) => Alpn::Asked,
        };
        let (driver, net) = match tls {
            None => (Driver::plain(conn, bufs), Spare::Idle(net)),
            Some(layer) => (Driver::with_tls(conn, bufs, layer, net, now), Spare::InUse),
        };
        slot.conn = Link::Live(Live {
            driver,
            side: Side::Accepted(listener),
            keep: Keep {
                routed: None,
                h1,
                h2,
                alpn,
                peer,
                ws: ClientWs::None,
            },
            net,
            open: Open::Idle,
        });
        slot.stream = stream;
        Ok(id)
    }

    /// A stream connecting out, to `address` (`unix:/path`, or a host and
    /// port, as the adapter reads them), over tls as `tls` says if given,
    /// asking `request` once connected, with `user` its own state.  The
    /// adapter is asked for the connection ([`Ss::next_connect`]); the
    /// stream is told the answer's head ([`Kind::Response`]), its body
    /// ([`Kind::Rx`]), or that the connection could not be made
    /// ([`Kind::ConnectFailed`]).  The request's body, if it has one, is
    /// pulled from the stream as it asks to write.  The first form of a
    /// client stream: no retry, no redirect followed, the connection
    /// closed after.
    ///
    /// # Errors
    ///
    /// [`ConnectError`], and no stream is made.
    pub fn connect(
        &mut self,
        address: &str,
        tls: Option<ClientTls<'_>>,
        request: Request<'_>,
        user: U,
    ) -> Result<StreamId, ConnectError> {
        self.start_connect(address, tls, request, ClientWs::None, user)
    }

    /// A stream connecting out for ws, to `address` over `tls` as
    /// [`Ss::connect`] does, asking `path` on `host` to be upgraded,
    /// offering `protocols` (a comma-separated list, or none), its
    /// messages `payload`, its frames masked with what `random` draws,
    /// which must be a source the server cannot predict: C's client
    /// connect with a protocol.  Once the server agrees, the stream is
    /// told so ([`Kind::ClientUpgraded`]) and from then it is ws:
    /// messages come as [`Kind::Rx`], and one is sent by
    /// [`Ss::request_tx_len`] and the [`Kind::Tx`] that follows.  A
    /// server that will not switch is told as [`Kind::UpgradeRefused`]
    /// with its status, and the connection is dropped, as C drops it.
    ///
    /// # Errors
    ///
    /// [`ConnectError`], and no stream is made.
    #[expect(
        clippy::too_many_arguments,
        reason = "what a ws connect is made of, each its own; a struct would be these fields again"
    )]
    pub fn connect_ws(
        &mut self,
        address: &str,
        tls: Option<ClientTls<'_>>,
        host: &[u8],
        path: &[u8],
        protocols: Option<&[u8]>,
        payload: Payload,
        mut random: R,
        user: U,
    ) -> Result<StreamId, ConnectError>
    where
        R: Random,
    {
        let key = ClientKey::new(&mut random).map_err(|_| ConnectError::Random)?;
        let mut lines = [0u8; MAX_REQUEST_LINES];
        let n = key
            .request_lines(protocols, None, &mut lines)
            .ok_or(ConnectError::Request(h1c::NewError::Header(
                h1c::HeaderRefused::Value,
            )))?;
        let offered = match protocols {
            None => None,
            Some(p) => Some(
                core::str::from_utf8(p)
                    .ok()
                    .and_then(Short::of)
                    .ok_or(ConnectError::AddressTooLong)?,
            ),
        };
        let request = Request {
            method: b"GET",
            path,
            host: Some(host),
            origin: Some(host),
            scheme: if tls.is_some() {
                Scheme::Https
            } else {
                Scheme::Http
            },
            no_cache: true,
            connection: Connection::Upgrade(lines.get(..n).unwrap_or_default()),
            headers: &[],
            body: RequestBody::None,
        };
        let ws = ClientWs::Asked(WsAsk {
            key,
            random,
            offered,
            payload,
        });
        self.start_connect(address, tls, request, ws, user)
    }

    /// What [`Ss::connect`] and [`Ss::connect_ws`] share: the slot, the
    /// request composed, and the stream made.
    fn start_connect(
        &mut self,
        address: &str,
        tls: Option<ClientTls<'_>>,
        request: Request<'_>,
        ws: ClientWs<R>,
        user: U,
    ) -> Result<StreamId, ConnectError> {
        let address = Name::of(address).ok_or(ConnectError::AddressTooLong)?;
        let (tls, identity) = match tls {
            None => (None, None),
            Some(t) => (
                Some(Name::of(t.server_name).ok_or(ConnectError::AddressTooLong)?),
                match t.identity {
                    None => None,
                    Some(i) => Some(Short::of(i).ok_or(ConnectError::AddressTooLong)?),
                },
            ),
        };
        let (index, slot) = (0u32..)
            .zip(self.slots.iter_mut())
            .find(|(_, s)| matches!((&s.stream, &s.conn), (Stream::Free, Link::Free(_))))
            .ok_or(ConnectError::Full)?;
        let Link::Free(storage) = mem::replace(&mut slot.conn, Link::Lost) else {
            return Err(ConnectError::Full);
        };
        let ConnStorage { h1, bufs, net, h2 } = storage;
        let client = match Client::new(h1, request) {
            Ok(c) => c,
            Err(h1c::RequestRefused { why, storage: back }) => {
                slot.conn = Link::Free(ConnStorage {
                    h1: back,
                    bufs,
                    net,
                    h2,
                });
                return Err(ConnectError::Request(why));
            }
        };
        slot.conn = Link::Connecting(Connecting {
            client,
            bufs,
            net,
            h2,
            address,
            tls,
            identity,
            ws,
            asked: false,
        });
        slot.stream = Stream::Live {
            user,
            tx: TxWant::Idle,
            rx: Flow::Given,
        };
        Ok(StreamId {
            slot: index,
            generation: slot.stream_generation,
        })
    }

    /// A connection a stream wants made, not yet given to the adapter,
    /// if there is one: the adapter connects, and says how it went
    /// ([`Ss::connected`], [`Ss::connect_failed`]).
    pub fn next_connect(&mut self) -> Option<(ConnId, Connect<'_>)> {
        let (index, slot) = (0u32..)
            .zip(self.slots.iter_mut())
            .find(|(_, s)| matches!(&s.conn, Link::Connecting(Connecting { asked: false, .. })))?;
        let Link::Connecting(c) = &mut slot.conn else {
            return None;
        };
        c.asked = true;
        let id = ConnId {
            slot: index,
            generation: slot.conn_generation,
        };
        npro_core::debug!(self.log, on id, "connecting to {}", c.address.as_str());
        Some((
            id,
            Connect {
                address: c.address.as_str(),
                tls: c.tls.as_ref().map(Name::as_str),
                identity: c.identity.as_ref().map(Short::as_str),
            },
        ))
    }

    /// The slot of a connection being made, by its id.
    fn connecting(&mut self, id: ConnId) -> Result<&mut Slot<U, S, R, T>, Gone> {
        self.slots
            .get_mut(usize::try_from(id.slot).map_err(|_| Gone)?)
            .filter(|s| s.conn_generation == id.generation && matches!(s.conn, Link::Connecting(_)))
            .ok_or(Gone)
    }

    /// The adapter made the connection, at `now`, with `tls` its record
    /// layer if it was asked for: it is driven from here by its id, and
    /// its request goes.
    ///
    /// # Errors
    ///
    /// [`Gone`], if no such connection was asked for.
    pub fn connected(&mut self, now: Instant, id: ConnId, tls: Option<T>) -> Result<(), Gone> {
        let log = self.log;
        let slot = self.connecting(id)?;
        let Link::Connecting(c) = mem::replace(&mut slot.conn, Link::Lost) else {
            return Err(Gone);
        };
        let mut conn = Conn::h1_client(c.client);
        conn.set_log(Cx::new(log, id.tag()));
        let (driver, net) = match (tls, c.tls) {
            (None, None) => (Driver::plain(conn, c.bufs), Spare::Idle(c.net)),
            (Some(layer), Some(_)) => (
                Driver::with_tls(conn, c.bufs, layer, c.net, now),
                Spare::InUse,
            ),
            // not what was asked for: the slot is lost rather than carry
            // a connection with the wrong security
            (None, Some(_)) | (Some(_), None) => {
                npro_core::error!(
                    log,
                    on id,
                    "connected with tls where none was asked for, or without where it was: its slot is lost"
                );
                return Err(Gone);
            }
        };
        npro_core::debug!(log, on id, "connected");
        let mut live = Live {
            driver,
            side: Side::Client,
            keep: Keep {
                routed: None,
                h1: Spare::InUse,
                h2: H2Keep::Table(c.h2),
                alpn: Alpn::Asked,
                peer: None,
                ws: c.ws,
            },
            net,
            open: Open::Idle,
        };
        // a stream destroyed while connecting: nothing to carry
        if !matches!(slot.stream, Stream::Live { .. }) {
            live.driver.hangup(now);
        }
        slot.conn = Link::Live(live);
        Ok(())
    }

    /// The adapter could not make the connection, at `now`: its storage
    /// is ready for the next, and its stream is told
    /// ([`Kind::ConnectFailed`]).
    ///
    /// # Errors
    ///
    /// [`Gone`], if no such connection was asked for.
    pub fn connect_failed(&mut self, _now: Instant, id: ConnId) -> Result<(), Gone> {
        // why is the adapter's to say: it has the system's error
        npro_core::debug!(self.log, on id, "could not be connected");
        let slot = self.connecting(id)?;
        let Link::Connecting(c) = mem::replace(&mut slot.conn, Link::Lost) else {
            return Err(Gone);
        };
        slot.conn = Link::Free(ConnStorage {
            h1: c.client.into_storage(),
            bufs: c.bufs,
            net: c.net,
            h2: c.h2,
        });
        slot.conn_generation = slot.conn_generation.wrapping_add(1);
        slot.stream = match mem::replace(&mut slot.stream, Stream::Free) {
            Stream::Live { user, .. } => Stream::Ending {
                user,
                why: Loss::ConnectFailed,
            },
            s @ (Stream::Free | Stream::Ending { .. } | Stream::Ended(_)) => s,
        };
        Ok(())
    }

    fn live(&mut self, id: ConnId) -> Result<&mut Live<S, R, T>, Gone> {
        let slot = self
            .slots
            .get_mut(usize::try_from(id.slot).map_err(|_| Gone)?)
            .filter(|s| s.conn_generation == id.generation)
            .ok_or(Gone)?;
        match &mut slot.conn {
            Link::Live(l) => Ok(l),
            Link::Free(_) | Link::Connecting(_) | Link::Child(_) | Link::Lost => Err(Gone),
        }
    }

    /// What the connection wants of the adapter now:
    /// [`npro_io::driver::Driver::want`].  On [`Want::Release`], the
    /// adapter closes the socket and says so ([`Ss::released`]).
    ///
    /// # Errors
    ///
    /// [`Gone`], if the connection is.
    pub fn want(&mut self, now: Instant, id: ConnId) -> Result<Want<'_>, Gone> {
        Ok(self.live(id)?.driver.want(now, &mut NoPayload))
    }

    /// The adapter read `n` bytes into what [`Ss::want`] offered, at
    /// `now`; 0 is the peer's FIN.
    ///
    /// # Errors
    ///
    /// [`Gone`], if the connection is.
    pub fn read_done(&mut self, now: Instant, id: ConnId, n: usize) -> Result<(), Gone> {
        self.live(id)?.driver.read_done(now, n);
        Ok(())
    }

    /// Bytes read elsewhere, copied in at `now`, as far as there is room:
    /// [`npro_io::driver::Driver::received`].
    ///
    /// # Errors
    ///
    /// [`Gone`], if the connection is.
    pub fn received(&mut self, now: Instant, id: ConnId, bytes: &[u8]) -> Result<usize, Gone> {
        Ok(self.live(id)?.driver.received(now, bytes))
    }

    /// The adapter wrote `n` bytes of what [`Ss::want`] offered.
    ///
    /// # Errors
    ///
    /// [`Gone`], if the connection is.
    pub fn write_done(&mut self, now: Instant, id: ConnId, n: usize) -> Result<(), Gone> {
        self.live(id)?.driver.write_done(now, n);
        Ok(())
    }

    /// The adapter half-closed the socket, as [`Want::HalfClose`] asked.
    ///
    /// # Errors
    ///
    /// [`Gone`], if the connection is.
    pub fn half_closed(&mut self, now: Instant, id: ConnId) -> Result<(), Gone> {
        self.live(id)?.driver.half_closed(now);
        Ok(())
    }

    /// It is `now`, which may be past what [`Ss::want`] said.
    ///
    /// # Errors
    ///
    /// [`Gone`], if the connection is.
    pub fn timer(&mut self, now: Instant, id: ConnId) -> Result<(), Gone> {
        self.live(id)?.driver.timer(now);
        Ok(())
    }

    /// The socket hung up, or failed, at `now`.
    ///
    /// # Errors
    ///
    /// [`Gone`], if the connection is.
    pub fn hangup(&mut self, now: Instant, id: ConnId) -> Result<(), Gone> {
        self.live(id)?.driver.hangup(now);
        Ok(())
    }

    /// The adapter closed the socket, as [`Want::Release`] asked, at
    /// `now`: the connection is gone, its id refused from here, its
    /// storage ready for the next, and its stream is told so.  An h2
    /// connection's streams end with it, each told, and each child slot
    /// has its storage back.
    ///
    /// # Errors
    ///
    /// [`Gone`], if the connection is.
    pub fn released(&mut self, now: Instant, id: ConnId) -> Result<(), Gone> {
        self.live(id)?;
        let p = usize::try_from(id.slot).map_err(|_| Gone)?;
        let slot = self.slots.get_mut(p).ok_or(Gone)?;
        let Link::Live(mut live) = mem::replace(&mut slot.conn, Link::Lost) else {
            return Err(Gone);
        };
        match live.driver.ended() {
            Some(why) if why.is_ordinary() => {
                npro_core::debug!(self.log, on id, "closed: {why}, {} bytes sent", live.driver.sent());
            }
            // its protocol said what happened, where it happened, and at
            // the level that deserves: this is only that it is gone
            Some(why @ Why::Aborted) => {
                npro_core::debug!(self.log, on id, "closed: {why}, {} bytes sent", live.driver.sent());
            }
            // what went wrong, with what tls has to say of it if it was
            // tls: "tls failed" alone leaves an operator guessing
            Some(why) => npro_core::warn!(
                self.log,
                on id,
                "closed: {why}{}",
                Detail(live.driver.tls().and_then(RecordLayer::failure))
            ),
            None => npro_core::debug!(self.log, on id, "released before it had ended"),
        }
        // a transaction still open ends with the connection: C's
        // lws_access_log() at close; a request parsed and not told has
        // no one to tell
        let ended = match live.open {
            Open::Marked(mark) => Some(Ended {
                status: match live.driver.conn().role() {
                    Role::H1Server(s) => s.answered(),
                    Role::WsServer(_) => Some(101),
                    Role::H1Client(_) | Role::WsClient(_) | Role::Raw(_) | Role::H2Server(_) => {
                        None
                    }
                },
                sent: live.driver.sent().saturating_sub(mark),
            }),
            Open::Idle | Open::Between | Open::Held => None,
        };
        // an h2 connection's streams are over with it: their storage
        // back, and each told
        if let RoleMut::H2Server(s) = live.driver.conn().role_mut() {
            s.abort(now);
            while let Some((closed, storage)) = s.take_closed() {
                let child = child_of(self.slots, p, closed.stream);
                give_back(
                    child.and_then(|c| self.slots.get_mut(c)),
                    &mut live.keep,
                    closed,
                    storage,
                );
            }
        }
        let Parts { conn, bufs, tls } = live.driver.into_parts();
        let (h1, h2) = match (live.keep.h1, live.keep.h2) {
            (Spare::Idle(h1), H2Keep::Table(h2)) => (Some(h1), Some(h2)),
            (Spare::InUse, H2Keep::Table(h2)) => (conn.into_storage(), Some(h2)),
            (Spare::Idle(h1), H2Keep::Serving { .. }) => (Some(h1), conn.into_h2_storage()),
            // never so: a role has one of them
            (Spare::InUse, H2Keep::Serving { .. }) => (None, None),
        };
        let net = match (live.net, tls) {
            (Spare::Idle(net), _) | (Spare::InUse, Some((_, net))) => Some(net),
            (Spare::InUse, None) => None,
        };
        let gone = self.slots.get_mut(p).ok_or(Gone)?;
        // each is somewhere; if one were not, the slot is lost
        if let (Some(h1), Some(net), Some(h2)) = (h1, net, h2) {
            gone.conn = Link::Free(ConnStorage { h1, bufs, net, h2 });
        }
        gone.conn_generation = gone.conn_generation.wrapping_add(1);
        gone.stream = match mem::replace(&mut gone.stream, Stream::Free) {
            Stream::Live { user, .. } => Stream::Ending {
                user,
                why: Loss::Disconnected { ended },
            },
            // a stream destroyed first has no one to tell
            s @ (Stream::Free | Stream::Ending { .. } | Stream::Ended(_)) => s,
        };
        Ok(())
    }

    fn live_stream(&mut self, id: StreamId) -> Result<&mut Slot<U, S, R, T>, Gone> {
        self.slots
            .get_mut(usize::try_from(id.slot).map_err(|_| Gone)?)
            .filter(|s| {
                s.stream_generation == id.generation && matches!(s.stream, Stream::Live { .. })
            })
            .ok_or(Gone)
    }

    /// The stream's own state.  A stream just told it is gone
    /// ([`Kind::Disconnected`], [`Kind::ConnectFailed`]) still has it,
    /// until the next [`Ss::poll_event`]: for what it holds to be taken
    /// out, as a proxy takes what the origin sent but the client has not
    /// yet been given.  Every other call on such a stream is refused.
    ///
    /// # Errors
    ///
    /// [`Gone`], if the stream is.
    pub fn user(&mut self, id: StreamId) -> Result<&mut U, Gone> {
        let slot = self
            .slots
            .get_mut(usize::try_from(id.slot).map_err(|_| Gone)?)
            .filter(|s| s.stream_generation == id.generation)
            .ok_or(Gone)?;
        match &mut slot.stream {
            Stream::Live { user, .. } | Stream::Ended(user) => Ok(user),
            Stream::Free | Stream::Ending { .. } => Err(Gone),
        }
    }

    /// Acts on a stream as `call` says, at `now`.
    ///
    /// # Errors
    ///
    /// [`CallError`], and nothing is done.
    pub fn call(&mut self, now: Instant, id: StreamId, call: Call<'_>) -> Result<(), CallError> {
        let slot = self.live_stream(id)?;
        let Stream::Live { tx, rx, .. } = &mut slot.stream else {
            return Err(CallError::Gone);
        };
        // what the stream asks of its connection, if anything, once the
        // connection is found: a child's is in another slot
        let ask = match (call, &mut slot.conn) {
            (Call::RequestTx, _) => {
                if *tx == TxWant::Idle {
                    *tx = TxWant::Wanted;
                }
                return Ok(());
            }
            (Call::Flow(f), _) => {
                *rx = f;
                return Ok(());
            }
            (Call::RequestTxLen(len), _) => Ask::Message(len),
            (Call::Close { code, reason }, _) => Ask::Close { code, reason },
            (Call::Destroy, _) => Ask::Destroy,
        };
        let at = match &mut slot.conn {
            Link::Live(live) => Some(Where::Own(live)),
            Link::Child(c) => Some(Where::Child(c.parent, c.sid)),
            Link::Connecting(_) => None,
            Link::Free(_) | Link::Lost => return Err(CallError::Gone),
        };
        let answered = match at {
            Some(Where::Own(live)) => asked_of(live, ask, now),
            Some(Where::Child(parent, sid)) => {
                let live = self.live(parent)?;
                let RoleMut::H2Server(s) = live.driver.conn().role_mut() else {
                    return Err(CallError::Gone);
                };
                asked_of_stream(s, sid, ask, now)
            }
            // still being made: a call waits on the connection, but a
            // destroy ends the stream now
            None => match ask {
                Ask::Destroy => Ok(true),
                Ask::Message(_) | Ask::Close { .. } => Err(CallError::Protocol),
            },
        }?;
        let asked = self.live_stream(id)?;
        match ask {
            Ask::Message(len) if answered => {
                if let Stream::Live { tx: want, .. } = &mut asked.stream {
                    *want = TxWant::Message(len);
                }
            }
            Ask::Destroy => {
                asked.stream = Stream::Free;
                asked.stream_generation = asked.stream_generation.wrapping_add(1);
            }
            Ask::Message(_) | Ask::Close { .. } => {}
        }
        Ok(())
    }

    /// Closes the stream's ws with `code` and `reason`, at `now`, as
    /// C's `lws_close_reason()` with the callback then returning -1: our
    /// close frame goes, the peer's answer is waited for, and the stream
    /// is told [`Kind::Disconnected`] once the connection is done.  The
    /// stream is still the application's until then.
    ///
    /// # Errors
    ///
    /// [`CallError::Protocol`] on a stream that is not ws.
    pub fn close(
        &mut self,
        now: Instant,
        id: StreamId,
        code: u16,
        reason: &[u8],
    ) -> Result<(), CallError> {
        self.call(now, id, Call::Close { code, reason })
    }

    /// Whether what the stream's peer sends is given to it: C's
    /// `lws_rx_flow_control()`.  Held, what comes stays in the
    /// connection's buffer, and once that is full nothing more is read
    /// from the socket, so the peer is held back; given again, it is
    /// told what waited.  For a proxy, which reads a side only when the
    /// other has room.
    ///
    /// # Errors
    ///
    /// [`CallError::Gone`], if the stream is.
    pub fn flow(&mut self, id: StreamId, flow: Flow) -> Result<(), CallError> {
        self.call(Instant::from_micros(0), id, Call::Flow(flow))
    }

    /// Answers the request in hand on the stream, as [`Txn::respond`]
    /// does: for a stream answering after its [`Kind::ServerTxn`], once
    /// it has the request's body, say.  C's `lws_ss_server_ack()`.
    ///
    /// # Errors
    ///
    /// [`RespondError`], and the request is still unanswered.
    pub fn respond(&mut self, id: StreamId, r: Response<'_>) -> Result<(), RespondError> {
        let listeners: &'s [Listener<'s>] = self.listeners;
        let slot = self.live_stream(id).map_err(|_| RespondError::Gone)?;
        let (parent, sid, at) = match &mut slot.conn {
            Link::Live(live) => {
                let Side::Accepted(listener) = live.side else {
                    return Err(RespondError::Gone);
                };
                let l = listeners
                    .get(usize::try_from(listener.index()).unwrap_or(usize::MAX))
                    .ok_or(RespondError::Gone)?;
                let own = live
                    .keep
                    .routed
                    .and_then(|at| at.own(l))
                    .ok_or(RespondError::Gone)?;
                let RoleMut::H1Server(server) = live.driver.conn().role_mut() else {
                    return Err(RespondError::Gone);
                };
                return respond(&mut On::H1(server), own, r);
            }
            Link::Child(c) => (c.parent, c.sid, c.routed.ok_or(RespondError::Gone)?),
            Link::Free(_) | Link::Connecting(_) | Link::Lost => return Err(RespondError::Gone),
        };
        let live = self.live(parent).map_err(|_| RespondError::Gone)?;
        let Side::Accepted(listener) = live.side else {
            return Err(RespondError::Gone);
        };
        let l = listeners
            .get(usize::try_from(listener.index()).unwrap_or(usize::MAX))
            .ok_or(RespondError::Gone)?;
        let own = at.own(l).ok_or(RespondError::Gone)?;
        let RoleMut::H2Server(server) = live.driver.conn().role_mut() else {
            return Err(RespondError::Gone);
        };
        respond(&mut On::H2 { server, sid }, own, r)
    }

    /// Takes the request for ws in hand on the stream, at `now`: the one
    /// a route with a guard left for it ([`Txn::asks_ws`]), once the
    /// guard has passed it.  It is answered as a request on a route with
    /// no guard is before its stream is told, by the route's
    /// [`WsServer`]: the subprotocol agreed is returned, and from here
    /// the stream's payload is messages, as after
    /// [`Kind::ServerUpgrade`].  C checks its interceptor before the
    /// mount's protocol is bound, with the same effect.
    ///
    /// # Errors
    ///
    /// [`UpgradeError::NotAsked`], and nothing is done, if no request
    /// for ws awaits its answer on a route that takes it;
    /// [`UpgradeError::Refused`] if it was refused as C refuses it,
    /// which is then its answer.
    pub fn upgrade(&mut self, now: Instant, id: StreamId) -> Result<&'s [u8], UpgradeError> {
        let listeners: &'s [Listener<'s>] = self.listeners;
        let listener_at = |listener: ListenerId| {
            listeners
                .get(usize::try_from(listener.index()).unwrap_or(usize::MAX))
                .ok_or(UpgradeError::Gone)
        };
        let slot = self.live_stream(id).map_err(|_| UpgradeError::Gone)?;
        let (parent, sid, at) = match &mut slot.conn {
            Link::Live(live) => {
                let Side::Accepted(listener) = live.side else {
                    return Err(UpgradeError::Gone);
                };
                let l = listener_at(listener)?;
                let w = live
                    .keep
                    .routed
                    .and_then(|at| ws_of(l, at))
                    .ok_or(UpgradeError::NotAsked)?;
                let conn = live.driver.conn();
                let RoleMut::H1Server(server) = conn.role_mut() else {
                    return Err(UpgradeError::NotAsked);
                };
                if !server.is_awaiting_answer() || !asks_for_ws(server) {
                    return Err(UpgradeError::NotAsked);
                }
                let (ws, protocol) = handshake(server, &w, now).map_err(UpgradeError::Refused)?;
                // never refused: the request was just found awaiting
                // its answer
                let storage = conn.accept_ws(ws).map_err(|_| UpgradeError::NotAsked)?;
                live.keep.h1 = Spare::Idle(storage);
                return Ok(protocol);
            }
            Link::Child(c) => (c.parent, c.sid, c.routed.ok_or(UpgradeError::NotAsked)?),
            Link::Free(_) | Link::Connecting(_) | Link::Lost => return Err(UpgradeError::Gone),
        };
        let live = self.live(parent).map_err(|_| UpgradeError::Gone)?;
        let Side::Accepted(listener) = live.side else {
            return Err(UpgradeError::Gone);
        };
        let w = ws_of(listener_at(listener)?, at).ok_or(UpgradeError::NotAsked)?;
        let RoleMut::H2Server(server) = live.driver.conn().role_mut() else {
            return Err(UpgradeError::Gone);
        };
        if !server.asks_ws(sid) {
            return Err(UpgradeError::NotAsked);
        }
        handshake_h2(server, sid, &w, now).map_err(UpgradeError::Refused)
    }

    /// Answers the request in hand on the stream with C's status page for
    /// `code`, at `now`, as [`Txn::status`] does: for a stream answering
    /// after its [`Kind::ServerTxn`], a proxy whose origin could not be
    /// reached, say.
    ///
    /// # Errors
    ///
    /// [`RespondError`], and the request is still unanswered.
    pub fn status(&mut self, now: Instant, id: StreamId, code: u16) -> Result<(), RespondError> {
        let listeners: &'s [Listener<'s>] = self.listeners;
        let slot = self.live_stream(id).map_err(|_| RespondError::Gone)?;
        let (parent, sid, at) = match &mut slot.conn {
            Link::Live(live) => {
                let Side::Accepted(listener) = live.side else {
                    return Err(RespondError::Gone);
                };
                let l = listeners
                    .get(usize::try_from(listener.index()).unwrap_or(usize::MAX))
                    .ok_or(RespondError::Gone)?;
                let at = live.keep.routed.ok_or(RespondError::Gone)?;
                let peer = live.keep.peer;
                let RoleMut::H1Server(server) = live.driver.conn().role_mut() else {
                    return Err(RespondError::Gone);
                };
                let mut txn = Txn {
                    on: On::H1(server),
                    listener: l,
                    vhost: at.vhost,
                    route: at.route,
                    now,
                    peer,
                };
                return txn.status(code);
            }
            Link::Child(c) => (c.parent, c.sid, c.routed.ok_or(RespondError::Gone)?),
            Link::Free(_) | Link::Connecting(_) | Link::Lost => return Err(RespondError::Gone),
        };
        let live = self.live(parent).map_err(|_| RespondError::Gone)?;
        let Side::Accepted(listener) = live.side else {
            return Err(RespondError::Gone);
        };
        let l = listeners
            .get(usize::try_from(listener.index()).unwrap_or(usize::MAX))
            .ok_or(RespondError::Gone)?;
        let peer = live.keep.peer;
        let RoleMut::H2Server(server) = live.driver.conn().role_mut() else {
            return Err(RespondError::Gone);
        };
        let mut txn = Txn {
            on: On::H2 { server, sid },
            listener: l,
            vhost: at.vhost,
            route: at.route,
            now,
            peer,
        };
        txn.status(code)
    }

    /// The stream has payload to write: once its connection can take it,
    /// it is given the chance ([`Kind::Tx`]), and is until it gives
    /// nothing or lets a chance go unfilled.  C's `lws_ss_request_tx()`.
    /// On ws, it goes on with a message begun; a message is begun with
    /// [`Ss::request_tx_len`].
    ///
    /// # Errors
    ///
    /// [`CallError`], and nothing is done.
    pub fn request_tx(&mut self, id: StreamId) -> Result<(), CallError> {
        // no call that asks to write needs the time
        self.call(Instant::from_micros(0), id, Call::RequestTx)
    }

    /// The stream has a ws message `len` long to write, begun when the
    /// message going, if any, is done, and given as
    /// [`Ss::request_tx`] gives it.  C's `lws_ss_request_tx_len()`.  If the
    /// stream gives nothing when it is asked, the message is not begun.
    ///
    /// # Errors
    ///
    /// [`CallError::Protocol`] on h1, whose response says its own length.
    pub fn request_tx_len(&mut self, id: StreamId, len: u64) -> Result<(), CallError> {
        self.call(Instant::from_micros(0), id, Call::RequestTxLen(len))
    }

    /// The stream is done with, at `now`: its id is refused from here, its
    /// `U` dropped, and its connection closed by its role's own close, an
    /// h1 transaction's by dropping it, as C's `lws_ss_destroy()`.  The
    /// adapter carries the connection to its end as ever.
    ///
    /// # Errors
    ///
    /// [`CallError::Gone`], if the stream is.
    pub fn destroy(&mut self, now: Instant, id: StreamId) -> Result<(), CallError> {
        self.call(now, id, Call::Destroy)
    }

    /// What happened next to a stream, at `now`, or `None` once nothing
    /// has.  Call it until `None` after the adapter's calls, as the
    /// driver's [`npro_io::driver::Driver::poll_rx`] is: what a stream is
    /// not told, its connection holds, and reads nothing more once that
    /// fills.  A stream an h2 peer opens is adopted here, into a free
    /// slot with `U`'s default, or refused if none is.
    pub fn poll_event(&mut self, now: Instant) -> Option<Event<'_, U, S, R, T>>
    where
        U: Default,
    {
        if let Some(i) = self.ended.take() {
            if let Some(slot) = self.slots.get_mut(i) {
                if let Stream::Ended(_) = slot.stream {
                    slot.stream = Stream::Free;
                    slot.stream_generation = slot.stream_generation.wrapping_add(1);
                }
            }
        }
        let listeners: &'s [Listener<'s>] = self.listeners;
        // the streams over on h2 connections since the last look: each
        // child slot has its storage back, and is told below
        for p in 0..self.slots.len() {
            settle_closed(self.slots, p);
        }
        // What is told is found first, by slot, and the event made from
        // it after: an event borrows a stream's slot and its connection's,
        // which an h2 stream's are two, and a borrow made inside the
        // search would outlast the search's next turn.
        for i in 0..self.slots.len() {
            if let Some(found) = decide(self.slots, listeners, i, now) {
                return make(self.slots, listeners, &mut self.ended, found, now);
            }
        }
        None
    }
}

/// What a stream asks of its connection, once the connection is found.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Ask<'a> {
    /// To begin a ws message this long.
    Message(u64),
    /// To close its ws with this code and reason.
    Close { code: u16, reason: &'a [u8] },
    /// To be done with.
    Destroy,
}

/// Where a stream's connection is, for a call on it.
enum Where<'a, S, R, T> {
    /// In its own slot.
    Own(&'a mut Live<S, R, T>),
    /// In another slot, carrying it as this stream.
    Child(ConnId, Sid),
}

/// `ask`, asked of the connection in the stream's own slot: whether it
/// was done, or why not.
fn asked_of<S, R, T>(
    live: &mut Live<S, R, T>,
    ask: Ask<'_>,
    now: Instant,
) -> Result<bool, CallError>
where
    S: AsRef<[u8]> + AsMut<[u8]>,
    R: Random,
    T: RecordLayer,
{
    match (ask, live.driver.conn().role_mut()) {
        (Ask::Message(_), RoleMut::WsServer(_) | RoleMut::WsClient(_)) => Ok(true),
        (Ask::Close { code, reason }, RoleMut::WsServer(w)) => {
            w.close_with(now, code, reason);
            Ok(true)
        }
        (Ask::Close { code, reason }, RoleMut::WsClient(w)) => {
            w.close_with(now, code, reason);
            Ok(true)
        }
        (
            Ask::Message(_) | Ask::Close { .. },
            RoleMut::H1Server(_) | RoleMut::H1Client(_) | RoleMut::Raw(_) | RoleMut::H2Server(_),
        ) => Err(CallError::Protocol),
        (Ask::Destroy, role) => {
            match role {
                RoleMut::H1Server(s) => s.abort(),
                RoleMut::WsServer(w) => w.close_when_flushed(now),
                RoleMut::WsClient(w) => w.close_when_flushed(now),
                RoleMut::Raw(r) => r.close(Close::Shutdown),
                // a client's transaction is dropped by closing
                RoleMut::H1Client(_) => live.driver.hangup(now),
                // never so: an h2 connection is no stream's own
                RoleMut::H2Server(s) => s.abort(now),
            }
            Ok(true)
        }
    }
}

/// `ask`, asked of the h2 connection carrying the stream `sid`: whether
/// it was done, or why not.
fn asked_of_stream<S: AsRef<[u8]> + AsMut<[u8]>>(
    s: &mut H2Server<S>,
    sid: Sid,
    ask: Ask<'_>,
    now: Instant,
) -> Result<bool, CallError> {
    match ask {
        Ask::Message(_) => s.ws(sid).map(|_| true).ok_or(CallError::Protocol),
        Ask::Close { code, reason } => {
            let ws = s.ws_mut(sid).ok_or(CallError::Protocol)?;
            ws.close_with(now, code, reason);
            Ok(true)
        }
        Ask::Destroy => {
            match s.ws_mut(sid) {
                Some(ws) => ws.close_when_flushed(now),
                // the stream is reset, as C's close of a child wsi
                None => s.abort_stream(sid, now),
            }
            Ok(true)
        }
    }
}

/// The adapter's side of [`Ss`], for an adapter carrying any host, as
/// npro-io's threads adapter does: each is the method of the same name.
impl<U, S, R, T> Host for Ss<'_, U, S, R, T>
where
    U: Default,
    S: AsRef<[u8]> + AsMut<[u8]>,
    R: Random,
    T: RecordLayer,
{
    type Listener = ListenerId;
    type Conn = ConnId;
    type Tls = T;
    type Refused = AcceptError;

    fn log(&self) -> Log {
        self.log
    }

    fn accepted(
        &mut self,
        now: Instant,
        listener: ListenerId,
        tls: Option<T>,
        peer: Option<SocketAddr>,
    ) -> Result<ConnId, AcceptError> {
        Ss::accepted(self, now, listener, tls, peer)
    }

    fn want(&mut self, now: Instant, conn: ConnId) -> Result<Want<'_>, Gone> {
        Ss::want(self, now, conn)
    }

    fn read_done(&mut self, now: Instant, conn: ConnId, n: usize) -> Result<(), Gone> {
        Ss::read_done(self, now, conn, n)
    }

    fn received(&mut self, now: Instant, conn: ConnId, bytes: &[u8]) -> Result<usize, Gone> {
        Ss::received(self, now, conn, bytes)
    }

    fn write_done(&mut self, now: Instant, conn: ConnId, n: usize) -> Result<(), Gone> {
        Ss::write_done(self, now, conn, n)
    }

    fn half_closed(&mut self, now: Instant, conn: ConnId) -> Result<(), Gone> {
        Ss::half_closed(self, now, conn)
    }

    fn timer(&mut self, now: Instant, conn: ConnId) -> Result<(), Gone> {
        Ss::timer(self, now, conn)
    }

    fn hangup(&mut self, now: Instant, conn: ConnId) -> Result<(), Gone> {
        Ss::hangup(self, now, conn)
    }

    fn released(&mut self, now: Instant, conn: ConnId) -> Result<(), Gone> {
        Ss::released(self, now, conn)
    }

    fn next_connect(&mut self) -> Option<(ConnId, Connect<'_>)> {
        Ss::next_connect(self)
    }

    fn connected(&mut self, now: Instant, conn: ConnId, tls: Option<T>) -> Result<(), Gone> {
        Ss::connected(self, now, conn, tls)
    }

    fn connect_failed(&mut self, now: Instant, conn: ConnId) -> Result<(), Gone> {
        Ss::connect_failed(self, now, conn)
    }
}

/// What [`Ss::poll_event`] found, by slot: the event is made from it once
/// the search is over.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Found {
    /// The stream at the slot is to be told its connection is gone, or
    /// first the transaction its connection took with it.
    Gone(usize),
    /// The stream at the slot has a transaction over.
    TxnOver(usize, Ended),
    /// A request held back at the slot while the transaction before it
    /// was told over: told now.
    HeldRequest(usize),
    /// The stream at `stream` may write to the connection at `conn`.
    Tx {
        stream: usize,
        conn: usize,
        target: TxTarget,
    },
    /// The connection at `conn` holds an event for the stream at `stream`.
    Rx { stream: usize, conn: usize },
}

/// The listener a connection was accepted on, if it was accepted.
fn listener_of<'a>(listeners: &'a [Listener<'a>], side: Side) -> Option<&'a Listener<'a>> {
    match side {
        Side::Accepted(l) => listeners.get(usize::try_from(l.index()).unwrap_or(usize::MAX)),
        Side::Client => None,
    }
}

/// A slot with no stream and storage to carry one, other than `not`.
fn free_slot<U, S, R, T>(slots: &[Slot<U, S, R, T>], not: usize) -> Option<usize> {
    (0..)
        .zip(slots)
        .find(|(i, s)| *i != not && matches!((&s.stream, &s.conn), (Stream::Free, Link::Free(_))))
        .map(|(i, _)| i)
}

/// Whether `c` is a child of the connection at `p`, in its `generation`.
fn is_child_of(c: &Child<impl Sized>, p: usize, generation: u32) -> bool {
    c.parent.generation == generation && usize::try_from(c.parent.slot).ok() == Some(p)
}

/// The slot carrying stream `sid` of the connection at `p`, if one does.
fn child_of<U, S, R, T>(slots: &[Slot<U, S, R, T>], p: usize, sid: Sid) -> Option<usize> {
    let generation = slots.get(p)?.conn_generation;
    (0..)
        .zip(slots)
        .find(|(_, s)| matches!(&s.conn, Link::Child(c) if is_child_of(c, p, generation) && c.sid == sid))
        .map(|(i, _)| i)
}

/// Two slots borrowed together: [`pair`].
type Pair<'a, U, S, R, T> = (&'a mut Slot<U, S, R, T>, &'a mut Slot<U, S, R, T>);

/// Two slots, `a` and `b`, borrowed together: `None` if they are one, or
/// either is not there.
fn pair<U, S, R, T>(
    slots: &mut [Slot<U, S, R, T>],
    a: usize,
    b: usize,
) -> Option<Pair<'_, U, S, R, T>> {
    match a.cmp(&b) {
        Ordering::Less => {
            let (left, right) = slots.split_at_mut_checked(b)?;
            Some((left.get_mut(a)?, right.first_mut()?))
        }
        Ordering::Greater => {
            let (left, right) = slots.split_at_mut_checked(a)?;
            Some((right.first_mut()?, left.get_mut(b)?))
        }
        Ordering::Equal => None,
    }
}

/// Makes the slot the child of the connection `parent`, carrying its
/// stream `sid`, with `U`'s default: its h1 storage `h1` is lent to the
/// stream, or kept, and the rest is idle.
fn bind_child<U: Default, S, R, T>(
    slot: &mut Slot<U, S, R, T>,
    parent: ConnId,
    sid: Sid,
    h1: Spare<npro_h1::Storage<S>>,
    bufs: Buffers<S>,
    net: NetBuffers<S>,
    h2: S,
) {
    slot.conn = Link::Child(Child {
        parent,
        sid,
        h1,
        bufs,
        net,
        h2,
        routed: None,
    });
    slot.stream = Stream::Live {
        user: U::default(),
        tx: TxWant::Idle,
        rx: Flow::Given,
    };
}

/// The id of the connection in the slot.
fn conn_id<U, S, R, T>(index: usize, slot: &Slot<U, S, R, T>) -> ConnId {
    ConnId {
        slot: u32::try_from(index).unwrap_or(u32::MAX),
        generation: slot.conn_generation,
    }
}

/// The id of the stream in the slot.
fn stream_id<U, S, R, T>(index: usize, slot: &Slot<U, S, R, T>) -> StreamId {
    StreamId {
        slot: u32::try_from(index).unwrap_or(u32::MAX),
        generation: slot.stream_generation,
    }
}

/// The h2 connection at `p`'s streams over since the last look, if it is
/// one: each child slot has its storage back, and its stream is told at
/// the next look.
fn settle_closed<U, S, R, T>(slots: &mut [Slot<U, S, R, T>], p: usize)
where
    S: AsRef<[u8]> + AsMut<[u8]>,
    R: Random,
    T: RecordLayer,
{
    loop {
        let Some(slot) = slots.get_mut(p) else {
            return;
        };
        let Link::Live(live) = &mut slot.conn else {
            return;
        };
        let RoleMut::H2Server(s) = live.driver.conn().role_mut() else {
            return;
        };
        let Some((closed, storage)) = s.take_closed() else {
            return;
        };
        let child = child_of(slots, p, closed.stream);
        let Some((child, parent)) = child.and_then(|c| pair(slots, c, p)) else {
            let Some(again) = slots.get_mut(p) else {
                return;
            };
            let Link::Live(conn) = &mut again.conn else {
                return;
            };
            give_back::<U, S, R, T>(None, &mut conn.keep, closed, storage);
            continue;
        };
        let Link::Live(conn) = &mut parent.conn else {
            return;
        };
        give_back(Some(child), &mut conn.keep, closed, storage);
    }
}

/// A stream over on an h2 connection: its storage back to the child slot
/// that lent it, or to the connection's keep for an h2c upgrade's stream
/// 1, which had the connection's; and the child's stream told, at the
/// next look, what the stream was answered with, if its request was
/// told, and that it is gone.
fn give_back<U, S, R, T>(
    child: Option<&mut Slot<U, S, R, T>>,
    keep: &mut Keep<S, R>,
    closed: npro_h2::server::Closed,
    storage: npro_h1::Storage<S>,
) {
    let Some(slot) = child else {
        // never so: a stream adopted here has a child slot; the storage
        // is the connection's if it is short of it
        if matches!(keep.h1, Spare::InUse) {
            keep.h1 = Spare::Idle(storage);
        }
        return;
    };
    let Link::Child(c) = mem::replace(&mut slot.conn, Link::Lost) else {
        return;
    };
    let h1 = match c.h1 {
        Spare::InUse => storage,
        Spare::Idle(own) => {
            keep.h1 = Spare::Idle(storage);
            own
        }
    };
    slot.conn = Link::Free(ConnStorage {
        h1,
        bufs: c.bufs,
        net: c.net,
        h2: c.h2,
    });
    slot.stream = match mem::replace(&mut slot.stream, Stream::Free) {
        Stream::Live { user, .. } => Stream::Ending {
            user,
            why: Loss::Disconnected {
                ended: closed.told.then_some(Ended {
                    status: closed.answered,
                    sent: closed.sent,
                }),
            },
        },
        // a stream destroyed first has no one to tell
        s @ (Stream::Free | Stream::Ending { .. } | Stream::Ended(_)) => s,
    };
}

/// What the slot at `i` has to tell, if anything, with whatever must
/// happen first done: tls' ALPN asked, an h2c upgrade taken, a stream
/// adopted or refused.
fn decide<U, S, R, T>(
    slots: &mut [Slot<U, S, R, T>],
    listeners: &[Listener<'_>],
    i: usize,
    now: Instant,
) -> Option<Found>
where
    U: Default,
    S: AsRef<[u8]> + AsMut<[u8]>,
    R: Random,
    T: RecordLayer,
{
    loop {
        let free = free_slot(slots, i);
        let slot = slots.get_mut(i)?;
        match (&slot.stream, &slot.conn) {
            // a stream whose connection is gone, or was never made, is
            // told so, after the transaction that went with it
            (Stream::Ending { .. }, _) => return Some(Found::Gone(i)),
            (Stream::Free | Stream::Live { .. } | Stream::Ended(_), Link::Live(_)) => {}
            // no connection to ask: one being made has nothing yet, and
            // a child's turn comes at its connection's slot
            (
                Stream::Free | Stream::Live { .. } | Stream::Ended(_),
                Link::Free(_) | Link::Connecting(_) | Link::Child(_) | Link::Lost,
            ) => return None,
        }
        let Link::Live(live) = &mut slot.conn else {
            return None;
        };
        let l = listener_of(listeners, live.side);
        // tls' ALPN, asked once the handshake is done: h2 chosen makes
        // the connection h2 before it takes anything
        if live.keep.alpn == Alpn::Unasked {
            let chose_h2 = match live.driver.tls() {
                Some(t) if t.is_established() => Some(t.alpn() == Some(b"h2")),
                Some(_) | None => None,
            };
            if let Some(chose) = chose_h2 {
                live.keep.alpn = Alpn::Asked;
                if chose {
                    if let Some(H2::Negotiated(cfg)) = l.map(|l| l.h2) {
                        select_h2(slot, cfg, now);
                    }
                    continue;
                }
            }
        }
        // an h2 connection: its streams' turns
        if matches!(live.driver.conn().role(), Role::H2Server(_)) {
            return decide_h2(slots, i, now);
        }
        let Stream::Live { tx, rx, .. } = &mut slot.stream else {
            // a destroyed stream's connection is the adapter's to carry
            // to its end
            return None;
        };
        // a ws the server would not switch to: the connection is
        // dropped, and the stream told it is gone
        if matches!(live.keep.ws, ClientWs::Refused) {
            live.keep.ws = ClientWs::None;
            live.driver.hangup(now);
            return None;
        }
        // a transaction over since the last look: told before anything
        // else of the stream's, so the next request's is its own
        if let Some(e) = transaction_over(&mut live.driver, &mut live.open) {
            return Some(Found::TxnOver(i, e));
        }
        // a request held back while the transaction before it was told
        // over: the h2c upgrade it asks for is taken now, or it is told
        if live.open == Open::Held {
            if let Some((f, cfg)) = h2c_wanted(live, l, free) {
                if take_h2c(slots, i, f, cfg, now) {
                    continue;
                }
            }
            return Some(Found::HeldRequest(i));
        }
        // the chance to write, if it asked and can
        if *tx != TxWant::Idle && live.driver.is_writable() {
            return Some(Found::Tx {
                stream: i,
                conn: i,
                target: TxTarget::Connection,
            });
        }
        // what the peer sent, if anything, unless the stream holds it
        // back
        if *rx == Flow::Held {
            return None;
        }
        let sent = live.driver.sent();
        if !live.driver.find_rx(now) {
            return None;
        }
        let request = matches!(
            live.driver.step().map(|s| s.event()),
            Some(ConnEvent::H1Server(server::Event::Request))
        );
        if request {
            // the same bytes may have ended the transaction before it,
            // whose end goes first: the request waits, an h2c upgrade it
            // asks for with it
            if let Some(e) = settled_by_the_same_bytes(live.driver.conn(), &mut live.open, sent) {
                live.open = Open::Held;
                return Some(Found::TxnOver(i, e));
            }
            if let Some((f, cfg)) = h2c_wanted(live, l, free) {
                if take_h2c(slots, i, f, cfg, now) {
                    continue;
                }
            }
        }
        let again = slots.get_mut(i)?;
        let Link::Live(conn) = &mut again.conn else {
            return None;
        };
        if request {
            // a request's transaction is open from its head
            conn.open = Open::Marked(sent);
        }
        return Some(Found::Rx { stream: i, conn: i });
    }
}

/// The connection in the slot, h1 until now, becomes h2 under `cfg`, as
/// tls' ALPN chose: its stream, told nothing yet, is let go, since the
/// connection is no stream's own from here.
fn select_h2<U, S, R, T>(slot: &mut Slot<U, S, R, T>, cfg: npro_h2::server::Config, now: Instant)
where
    S: AsRef<[u8]> + AsMut<[u8]>,
    R: Random,
    T: RecordLayer,
{
    let Link::Live(live) = &mut slot.conn else {
        return;
    };
    let H2Keep::Table(h2) = mem::replace(&mut live.keep.h2, H2Keep::Serving { next: 0 }) else {
        return;
    };
    match live.driver.conn().select_h2(h2, cfg, now) {
        Ok(h1) => {
            live.keep.h1 = Spare::Idle(h1);
            slot.stream = Stream::Free;
            slot.stream_generation = slot.stream_generation.wrapping_add(1);
        }
        // never so, as Ss::new checked the storage: the connection stays
        // h1, and the preface it is sent is a bad request
        Err((_, h2)) => live.keep.h2 = H2Keep::Table(h2),
    }
}

/// The upgrade to h2c the request in hand asks for, with its settings,
/// on a listener `l` that takes it: C's handshake takes it, the request
/// becoming stream 1, carried by the free slot `free`, under the
/// listener's config.  With none free the request is served as h1,
/// which RFC 7540 3.2 allows a server to do.
fn h2c_wanted<S, R, T>(
    live: &mut Live<S, R, T>,
    l: Option<&Listener<'_>>,
    free: Option<usize>,
) -> Option<(usize, npro_h2::server::Config)>
where
    S: AsRef<[u8]> + AsMut<[u8]>,
    R: Random,
    T: RecordLayer,
{
    match (live.driver.conn().role(), l.map(|l| l.h2)) {
        (Role::H1Server(s), Some(H2::Negotiated(cfg))) if s.h2c_asked().flatten().is_some() => {
            free.map(|f| (f, cfg))
        }
        (_, Some(H2::Off | H2::Negotiated(_) | H2::PriorKnowledge(_)) | None) => None,
    }
}

/// The h1 connection at `p` takes the h2c upgrade its request asks for,
/// under `cfg`, the request becoming stream 1, carried by the free slot
/// `f`: whether it did.  Its own stream, told nothing yet, is let go;
/// one a transaction before was told on, whose end it has been told, is
/// moved off it, as C's SS through DISCONNECTED: it is told it is gone.
fn take_h2c<U, S, R, T>(
    slots: &mut [Slot<U, S, R, T>],
    p: usize,
    f: usize,
    cfg: npro_h2::server::Config,
    now: Instant,
) -> bool
where
    U: Default,
    S: AsRef<[u8]> + AsMut<[u8]>,
    R: Random,
    T: RecordLayer,
{
    let Some((parent, child)) = pair(slots, p, f) else {
        return false;
    };
    let Link::Live(live) = &mut parent.conn else {
        return false;
    };
    let H2Keep::Table(h2) = mem::replace(&mut live.keep.h2, H2Keep::Serving { next: 0 }) else {
        return false;
    };
    if let Err((_, h2)) = live.driver.conn().accept_h2c(h2, cfg, now) {
        // not so, as just seen: the request is served as h1, or the
        // connection is dropped, as the connection chose
        live.keep.h2 = H2Keep::Table(h2);
        return false;
    }
    // the request's storage went with it to stream 1, and comes back
    // to the connection when that closes
    let first = match mem::replace(&mut live.open, Open::Idle) {
        Open::Idle => true,
        // never Marked: the transaction before was settled, and told,
        // before the request was taken
        Open::Between | Open::Held | Open::Marked(_) => false,
    };
    parent.stream = match (first, mem::replace(&mut parent.stream, Stream::Free)) {
        (false, Stream::Live { user, .. }) => Stream::Ending {
            user,
            why: Loss::Disconnected { ended: None },
        },
        (true, Stream::Live { .. }) => {
            parent.stream_generation = parent.stream_generation.wrapping_add(1);
            Stream::Free
        }
        (_, s @ (Stream::Free | Stream::Ending { .. } | Stream::Ended(_))) => s,
    };
    let id = conn_id(p, parent);
    let Link::Free(storage) = mem::replace(&mut child.conn, Link::Lost) else {
        // never so: the slot was found free; it is lost
        return true;
    };
    let Some(one) = Sid::new(1) else {
        return true;
    };
    bind_child(
        child,
        id,
        one,
        Spare::Idle(storage.h1),
        storage.bufs,
        storage.net,
        storage.h2,
    );
    true
}

/// What the h2 connection at `p` has to tell, if anything: a child's
/// chance to write, or what the peer sent on a stream, with a stream
/// opened adopted or refused on the way.
fn decide_h2<U, S, R, T>(slots: &mut [Slot<U, S, R, T>], p: usize, now: Instant) -> Option<Found>
where
    U: Default,
    S: AsRef<[u8]> + AsMut<[u8]>,
    R: Random,
    T: RecordLayer,
{
    loop {
        // a child's chance to write, if it asked and its payload can go
        if let Some(f) = child_tx(slots, p) {
            return Some(f);
        }
        // a child holding back what its peer sends holds the
        // connection's reads, as C's flow control caches on the network
        // connection (decided 2026-10-28)
        if child_held(slots, p) {
            return None;
        }
        let free = free_slot(slots, p);
        let (sid, opened) = {
            let slot = slots.get_mut(p)?;
            let Link::Live(live) = &mut slot.conn else {
                return None;
            };
            if !live.driver.find_rx(now) {
                // credit may have come with what was taken: a child's
                // chance again
                return child_tx(slots, p);
            }
            let step = live.driver.step()?;
            match step.event() {
                ConnEvent::H2Server { sid, event } => (sid, matches!(event, H2Event::StreamOpened)),
                // never so: an h2 connection's events are its streams'
                ConnEvent::H1Server(_)
                | ConnEvent::H1Client(_)
                | ConnEvent::Ws(_)
                | ConnEvent::Raw(_) => return None,
            }
        };
        if opened {
            adopt_or_refuse(slots, p, free, sid, now);
            continue;
        }
        if let Some(c) = child_of(slots, p, sid) {
            return Some(Found::Rx { stream: c, conn: p });
        }
        // no stream to tell: one destroyed, or an upgrade's stream 1
        // that found no slot; it is reset
        let slot = slots.get_mut(p)?;
        let Link::Live(live) = &mut slot.conn else {
            return None;
        };
        if let RoleMut::H2Server(s) = live.driver.conn().role_mut() {
            s.abort_stream(sid, now);
        }
    }
}

/// The stream `sid` the peer opened on the h2 connection at `p` is
/// adopted into the free slot `free`, if there is one, its h1 storage
/// lent to the stream; or refused.
fn adopt_or_refuse<U, S, R, T>(
    slots: &mut [Slot<U, S, R, T>],
    p: usize,
    free: Option<usize>,
    sid: Sid,
    now: Instant,
) where
    U: Default,
    S: AsRef<[u8]> + AsMut<[u8]>,
    R: Random,
    T: RecordLayer,
{
    if let Some((parent, child)) = free.and_then(|f| pair(slots, p, f)) {
        let Link::Live(live) = &mut parent.conn else {
            return;
        };
        let RoleMut::H2Server(s) = live.driver.conn().role_mut() else {
            return;
        };
        let Link::Free(storage) = mem::replace(&mut child.conn, Link::Lost) else {
            // never so: the slot was found free; it is lost
            return;
        };
        let ConnStorage { h1, bufs, net, h2 } = storage;
        match s.adopt(h1, now) {
            Ok(()) => {
                let id = conn_id(p, parent);
                bind_child(child, id, sid, Spare::InUse, bufs, net, h2);
            }
            // never so, as Ss::new checked the storage
            Err((_, h1)) => {
                child.conn = Link::Free(ConnStorage { h1, bufs, net, h2 });
                let _ = s.refuse(now);
            }
        }
        return;
    }
    let Some(slot) = slots.get_mut(p) else {
        return;
    };
    let Link::Live(live) = &mut slot.conn else {
        return;
    };
    if let RoleMut::H2Server(s) = live.driver.conn().role_mut() {
        let _ = s.refuse(now);
    }
}

/// A child of the h2 connection at `p` that asked to write and whose
/// payload can go now, if one: its chance.
///
/// The children are looked at from the slot after the one last given
/// a chance, round the slots, so that each asking gets its turn: C's
/// child serviced moved to the tail of its parent's.  A child that keeps
/// asking does not keep the others from the connection.
fn child_tx<U, S, R, T>(slots: &mut [Slot<U, S, R, T>], p: usize) -> Option<Found>
where
    S: AsRef<[u8]> + AsMut<[u8]>,
    R: Random,
    T: RecordLayer,
{
    let (generation, from) = {
        let slot = slots.get(p)?;
        let Link::Live(live) = &slot.conn else {
            return None;
        };
        let H2Keep::Serving { next } = live.keep.h2 else {
            return None;
        };
        (slot.conn_generation, next)
    };
    let n = slots.len();
    for k in 0..n {
        let c = from.checked_add(k)?.checked_rem(n)?;
        let sid = match slots.get(c).map(|s| (&s.stream, &s.conn)) {
            Some((Stream::Live { tx, .. }, Link::Child(ch)))
                if *tx != TxWant::Idle && is_child_of(ch, p, generation) =>
            {
                ch.sid
            }
            Some(_) | None => continue,
        };
        let slot = slots.get_mut(p)?;
        let Link::Live(live) = &mut slot.conn else {
            return None;
        };
        let room = live.driver.tx_room();
        let RoleMut::H2Server(s) = live.driver.conn().role_mut() else {
            return None;
        };
        if s.takes_payload(sid, room) {
            live.keep.h2 = H2Keep::Serving {
                next: c.checked_add(1)?.checked_rem(n)?,
            };
            return Some(Found::Tx {
                stream: c,
                conn: p,
                target: TxTarget::Stream(sid),
            });
        }
    }
    None
}

/// Whether a child of the h2 connection at `p` holds back what its peer
/// sends.
fn child_held<U, S, R, T>(slots: &[Slot<U, S, R, T>], p: usize) -> bool {
    let Some(generation) = slots.get(p).map(|s| s.conn_generation) else {
        return false;
    };
    slots.iter().any(|s| {
        matches!(
            (&s.stream, &s.conn),
            (Stream::Live { rx: Flow::Held, .. }, Link::Child(c)) if is_child_of(c, p, generation)
        )
    })
}

/// The event `found` made, borrowing the stream's slot and its
/// connection's.
fn make<'a, U, S, R, T>(
    slots: &'a mut [Slot<U, S, R, T>],
    listeners: &'a [Listener<'a>],
    ended: &mut Option<usize>,
    found: Found,
    now: Instant,
) -> Option<Event<'a, U, S, R, T>>
where
    S: AsRef<[u8]> + AsMut<[u8]>,
    R: Random,
    T: RecordLayer,
{
    match found {
        Found::Gone(i) => gone(slots.get_mut(i)?, i, ended),
        Found::TxnOver(i, e) => {
            let slot = slots.get_mut(i)?;
            let id = stream_id(i, slot);
            let Stream::Live { user, .. } = &mut slot.stream else {
                return None;
            };
            Some(Event {
                stream: id,
                user,
                kind: Kind::ServerTxnEnd(e),
            })
        }
        Found::HeldRequest(i) => held_request(slots.get_mut(i)?, i, listeners, now),
        Found::Tx {
            stream,
            conn,
            target,
        } if stream == conn => own_tx(slots.get_mut(stream)?, stream, listeners, now, target),
        Found::Tx {
            stream,
            conn,
            target,
        } => {
            let (child, parent) = pair(slots, stream, conn)?;
            child_tx_chance(child, stream, parent, listeners, now, target)
        }
        Found::Rx { stream, conn } if stream == conn => {
            own_rx(slots.get_mut(stream)?, stream, listeners, now)
        }
        Found::Rx { stream, conn } => {
            let (child, parent) = pair(slots, stream, conn)?;
            child_rx(child, stream, parent, listeners, now)
        }
    }
}

/// The stream in the slot told its connection is gone, or first the
/// transaction its connection took with it: [`Found::Gone`].
fn gone<'a, U, S, R, T>(
    slot: &'a mut Slot<U, S, R, T>,
    i: usize,
    ended: &mut Option<usize>,
) -> Option<Event<'a, U, S, R, T>> {
    let id = stream_id(i, slot);
    if has_transaction_to_tell(&slot.stream) {
        return transaction_taken_with(id, &mut slot.stream);
    }
    let Stream::Ending { user: told, why } = mem::replace(&mut slot.stream, Stream::Free) else {
        return None;
    };
    slot.stream = Stream::Ended(told);
    let Stream::Ended(user) = &mut slot.stream else {
        return None;
    };
    *ended = Some(i);
    Some(Event {
        stream: id,
        user,
        kind: match why {
            Loss::Disconnected { .. } => Kind::Disconnected,
            Loss::ConnectFailed => Kind::ConnectFailed,
        },
    })
}

/// The request held back in the slot, told: [`Found::HeldRequest`].
fn held_request<'a, U, S, R, T>(
    slot: &'a mut Slot<U, S, R, T>,
    i: usize,
    listeners: &'a [Listener<'a>],
    now: Instant,
) -> Option<Event<'a, U, S, R, T>>
where
    S: AsRef<[u8]> + AsMut<[u8]>,
    R: Random,
    T: RecordLayer,
{
    let id = stream_id(i, slot);
    let (Stream::Live { user, .. }, Link::Live(live)) = (&mut slot.stream, &mut slot.conn) else {
        return None;
    };
    let l = listener_of(listeners, live.side);
    live.open = Open::Marked(live.driver.sent());
    let Live { driver, keep, .. } = live;
    let request = ConnEvent::H1Server(server::Event::Request);
    Some(Event {
        stream: id,
        user,
        kind: told(request, driver.conn(), l, keep, now),
    })
}

/// The chance to write of the stream whose connection is in its own
/// slot: [`Found::Tx`].
fn own_tx<'a, U, S, R, T>(
    slot: &'a mut Slot<U, S, R, T>,
    i: usize,
    listeners: &'a [Listener<'a>],
    now: Instant,
    target: TxTarget,
) -> Option<Event<'a, U, S, R, T>> {
    let id = stream_id(i, slot);
    let (Stream::Live { user, tx, .. }, Link::Live(live)) = (&mut slot.stream, &mut slot.conn)
    else {
        return None;
    };
    let l = listener_of(listeners, live.side);
    let payload = match live.keep.ws {
        ClientWs::Upgraded { payload, .. } => payload,
        ClientWs::None | ClientWs::Asked(_) | ClientWs::Refused => payload_of(l, live.keep.routed),
    };
    Some(Event {
        stream: id,
        user,
        kind: Kind::Tx(Tx {
            driver: &mut live.driver,
            asked: mem::replace(tx, TxWant::Idle),
            want: tx,
            payload,
            now,
            target,
        }),
    })
}

/// The chance to write of the stream in `child`, to the h2 connection in
/// `parent`: [`Found::Tx`].
fn child_tx_chance<'a, U, S, R, T>(
    child: &'a mut Slot<U, S, R, T>,
    i: usize,
    parent: &'a mut Slot<U, S, R, T>,
    listeners: &'a [Listener<'a>],
    now: Instant,
    target: TxTarget,
) -> Option<Event<'a, U, S, R, T>> {
    let id = stream_id(i, child);
    let (Stream::Live { user, tx, .. }, Link::Child(c)) = (&mut child.stream, &child.conn) else {
        return None;
    };
    let Link::Live(live) = &mut parent.conn else {
        return None;
    };
    let l = listener_of(listeners, live.side);
    let payload = payload_of(l, c.routed);
    Some(Event {
        stream: id,
        user,
        kind: Kind::Tx(Tx {
            driver: &mut live.driver,
            asked: mem::replace(tx, TxWant::Idle),
            want: tx,
            payload,
            now,
            target,
        }),
    })
}

/// What the connection in the stream's own slot holds for it:
/// [`Found::Rx`].
fn own_rx<'a, U, S, R, T>(
    slot: &'a mut Slot<U, S, R, T>,
    i: usize,
    listeners: &'a [Listener<'a>],
    now: Instant,
) -> Option<Event<'a, U, S, R, T>>
where
    S: AsRef<[u8]> + AsMut<[u8]>,
    R: Random,
    T: RecordLayer,
{
    let id = stream_id(i, slot);
    let (Stream::Live { user, .. }, Link::Live(live)) = (&mut slot.stream, &mut slot.conn) else {
        return None;
    };
    let l = listener_of(listeners, live.side);
    let Live { driver, keep, .. } = live;
    let (event, c) = driver.step()?.into_parts();
    Some(Event {
        stream: id,
        user,
        kind: told(event, c, l, keep, now),
    })
}

/// What the h2 connection in `parent` holds for the stream in `child`:
/// [`Found::Rx`].
fn child_rx<'a, U, S, R, T>(
    child: &'a mut Slot<U, S, R, T>,
    i: usize,
    parent: &'a mut Slot<U, S, R, T>,
    listeners: &'a [Listener<'a>],
    now: Instant,
) -> Option<Event<'a, U, S, R, T>>
where
    S: AsRef<[u8]> + AsMut<[u8]>,
    R: Random,
    T: RecordLayer,
{
    let id = stream_id(i, child);
    let (Stream::Live { user, .. }, Link::Child(ch)) = (&mut child.stream, &mut child.conn) else {
        return None;
    };
    let Link::Live(live) = &mut parent.conn else {
        return None;
    };
    let l = listener_of(listeners, live.side)?;
    let peer = live.keep.peer;
    let (event, c) = live.driver.step()?.into_parts();
    let ConnEvent::H2Server { sid, event } = event else {
        return None;
    };
    Some(Event {
        stream: id,
        user,
        kind: told_h2(sid, event, c, l, &mut ch.routed, peer, now),
    })
}

/// What a stream's ws messages are, by the route its request was on:
/// binary on anything else.
fn payload_of(l: Option<&Listener<'_>>, routed: Option<Routed>) -> Payload {
    l.and_then(|l| routed.and_then(|r| r.in_listener(l)))
        .and_then(|(_, r)| r)
        .map_or(Payload::Binary, |r| match r.ws {
            WsPolicy::Taken(w) => w.payload,
            WsPolicy::NotTaken => Payload::Binary,
        })
}

/// Whether the stream's connection went with a transaction open, which
/// the stream is yet to be told.
const fn has_transaction_to_tell<U>(stream: &Stream<U>) -> bool {
    matches!(
        stream,
        Stream::Ending {
            why: Loss::Disconnected { ended: Some(_) },
            ..
        }
    )
}

/// The transaction the stream's gone connection took with it, told: what
/// [`has_transaction_to_tell`] said there is.
fn transaction_taken_with<U, S, R, T>(
    id: StreamId,
    stream: &mut Stream<U>,
) -> Option<Event<'_, U, S, R, T>> {
    let Stream::Ending {
        user,
        why: Loss::Disconnected { ended },
    } = stream
    else {
        return None;
    };
    Some(Event {
        stream: id,
        user,
        kind: Kind::ServerTxnEnd(ended.take()?),
    })
}

/// The transaction over on a live connection since the last look, if one
/// is and its request was told: one refused before any request was told
/// has no stream to tell.
fn transaction_over<S, R, T>(driver: &mut Driver<S, R, S, T>, open: &mut Open) -> Option<Ended>
where
    S: AsRef<[u8]> + AsMut<[u8]>,
    R: Random,
    T: RecordLayer,
{
    let sent = driver.sent();
    settled_by_the_same_bytes(driver.conn(), open, sent)
}

/// The transaction the connection's h1 server settled since it was last
/// asked, if one and its request was told: `sent` is the driver's count
/// now.  The request is then no longer open.
fn settled_by_the_same_bytes<S, R>(
    conn: &mut Conn<S, R>,
    open: &mut Open,
    sent: u64,
) -> Option<Ended>
where
    S: AsRef<[u8]> + AsMut<[u8]>,
    R: Random,
{
    let settled = match conn.role_mut() {
        RoleMut::H1Server(s) => s.take_settled(),
        RoleMut::H1Client(_)
        | RoleMut::WsServer(_)
        | RoleMut::WsClient(_)
        | RoleMut::Raw(_)
        | RoleMut::H2Server(_) => None,
    }?;
    let Open::Marked(mark) = *open else {
        return None;
    };
    *open = Open::Between;
    Some(Ended {
        status: settled.status,
        sent: sent.saturating_sub(mark),
    })
}

/// What a stream is told of its connection's event: `l` is the listener
/// an accepted one came in on, `keep` what the connection keeps beside
/// its driver.
fn told<'a, S, R, T>(
    event: ConnEvent<'a>,
    conn: &'a mut Conn<S, R>,
    l: Option<&'a Listener<'a>>,
    keep: &'a mut Keep<S, R>,
    now: Instant,
) -> Kind<'a, S, R, T>
where
    S: AsRef<[u8]> + AsMut<[u8]>,
    R: Random,
{
    // a ws asked for on connecting: the answer is its agreement, or not
    if matches!(
        (&event, &keep.ws),
        (
            ConnEvent::H1Client(h1c::Event::Response),
            ClientWs::Asked(_)
        )
    ) {
        return client_upgrade(conn, keep, now);
    }
    match (event, l) {
        (ConnEvent::H1Server(server::Event::Request), Some(l)) => {
            request(conn, l, &mut keep.routed, &mut keep.h1, now, keep.peer)
        }
        (
            ConnEvent::H1Server(server::Event::Body(data))
            | ConnEvent::H1Client(h1c::Event::Body(data))
            | ConnEvent::Raw(npro_io::raw::Event::Data(data)),
            _,
        ) => Kind::Rx {
            data,
            end: End::More,
        },
        (
            ConnEvent::H1Server(server::Event::BodyEnd) | ConnEvent::H1Client(h1c::Event::BodyEnd),
            _,
        ) => Kind::Rx {
            data: &[],
            end: End::Last,
        },
        (ConnEvent::H1Client(h1c::Event::Response), _) => match conn.role() {
            Role::H1Client(client) => Kind::Response(Resp { client }),
            // never so: the response came from an h1 client
            Role::H1Server(_)
            | Role::WsServer(_)
            | Role::WsClient(_)
            | Role::Raw(_)
            | Role::H2Server(_) => Kind::PeerClose { code: None },
        },
        (ConnEvent::Ws(ws::Event::Message { data, last, .. }), _) => Kind::Rx {
            data,
            end: if last { End::Last } else { End::More },
        },
        (ConnEvent::Ws(ws::Event::Pong(_)), _) => Kind::Pong,
        (ConnEvent::Ws(ws::Event::PeerClose(c)), _) => Kind::PeerClose {
            code: match c.payload() {
                [a, b, ..] => Some(u16::from_be_bytes([*a, *b])),
                [] | [_] => None,
            },
        },
        // a request on no listener is never so: it comes in on one; nor
        // is an h2 stream's event here, which is told to its own slot
        (ConnEvent::Raw(npro_io::raw::Event::PeerClosed) | ConnEvent::H2Server { .. }, _)
        | (ConnEvent::H1Server(server::Event::Request), None) => Kind::PeerClose { code: None },
    }
}

/// What a stream of an h2 connection is told of its event: `l` is the
/// listener the connection came in on, `routed` where the stream's
/// request went, `peer` where the connection was accepted from.
fn told_h2<'a, S, R, T>(
    sid: Sid,
    event: H2Event<'a>,
    conn: &'a mut Conn<S, R>,
    l: &'a Listener<'a>,
    routed: &mut Option<Routed>,
    peer: Option<SocketAddr>,
    now: Instant,
) -> Kind<'a, S, R, T>
where
    S: AsRef<[u8]> + AsMut<[u8]>,
    R: Random,
{
    match event {
        H2Event::Request => request_h2(sid, conn, l, routed, now, peer),
        H2Event::Body(data) => Kind::Rx {
            data,
            end: End::More,
        },
        H2Event::BodyEnd => Kind::Rx {
            data: &[],
            end: End::Last,
        },
        H2Event::Ws(ws::Event::Message { data, last, .. }) => Kind::Rx {
            data,
            end: if last { End::Last } else { End::More },
        },
        H2Event::Ws(ws::Event::Pong(_)) => Kind::Pong,
        H2Event::Ws(ws::Event::PeerClose(c)) => Kind::PeerClose {
            code: match c.payload() {
                [a, b, ..] => Some(u16::from_be_bytes([*a, *b])),
                [] | [_] => None,
            },
        },
        // never so: a stream opened is adopted before anything of it is
        // told
        H2Event::StreamOpened => Kind::PeerClose { code: None },
    }
}

/// A request's head is in on the stream `sid` of an h2 connection: it is
/// routed as an h1 request is ([`request`]), one asking for ws (an
/// extended `CONNECT`, RFC 8441) on a route that takes it answered here,
/// a plain `CONNECT` refused as h1's is, any other the stream's.
fn request_h2<'a, S, R, T>(
    sid: Sid,
    conn: &'a mut Conn<S, R>,
    l: &'a Listener<'a>,
    routed: &mut Option<Routed>,
    now: Instant,
    peer: Option<SocketAddr>,
) -> Kind<'a, S, R, T>
where
    S: AsRef<[u8]> + AsMut<[u8]>,
    R: Random,
{
    let RoleMut::H2Server(server) = conn.role_mut() else {
        // never so: the event came from an h2 server
        return Kind::PeerClose { code: None };
    };
    let asks_ws = server.asks_ws(sid);
    let (at, taken, tunnel) = {
        let Some(t) = server.request(sid) else {
            // never so: the request was just given
            return Kind::PeerClose { code: None };
        };
        let vhost = find_vhost(l.vhosts, t.first(Token::Host)).unwrap_or(0);
        let path = request_path(t).unwrap_or_default();
        let found = l.vhosts.get(vhost).and_then(|v| find_route(v.routes, path));
        let at = Routed {
            vhost,
            route: found.map(|(i, rest)| (i, path.len().saturating_sub(rest.len()))),
        };
        let taken = match at.in_listener(l).and_then(|(_, on)| on) {
            Some(on) if asks_ws => unguarded_ws(on),
            Some(_) | None => None,
        };
        (at, taken, !asks_ws && t.is_present(Token::Connect))
    };
    if tunnel {
        // asking for a tunnel, which npro makes nowhere: refused as C
        // refuses one with no CONNECT mount for it (G-002)
        return if server.status(sid, now, 405, &[(b"allow", b"")]).is_ok() {
            Kind::UpgradeRefused(Refusal::Status(405))
        } else {
            server.abort_stream(sid, now);
            Kind::UpgradeRefused(Refusal::Dropped)
        };
    }
    *routed = Some(at);
    let Some((route, w)) = taken else {
        return Kind::ServerTxn(Txn {
            on: On::H2 { server, sid },
            listener: l,
            vhost: at.vhost,
            route: at.route,
            now,
            peer,
        });
    };
    match handshake_h2(server, sid, &w, now) {
        Ok(protocol) => Kind::ServerUpgrade { protocol, route },
        Err(refusal) => Kind::UpgradeRefused(refusal),
    }
}

/// Answers a request for ws on the stream `sid` of an h2 connection as
/// `w` says, at `now`: the stream carries ws from here, and the
/// subprotocol agreed is returned; or the request is refused with a
/// status page and the stream reset, or the stream reset outright, as C
/// refuses it.  Reset outright is told as [`Refusal::Dropped`]: on h2 it
/// is the stream that goes, not the connection.
fn handshake_h2<'p, S: AsRef<[u8]> + AsMut<[u8]>>(
    server: &mut H2Server<S>,
    sid: Sid,
    w: &WsServer<'p>,
    now: Instant,
) -> Result<&'p [u8], Refusal> {
    let Some(t) = server.request(sid) else {
        return Err(Refusal::Dropped);
    };
    #[cfg(feature = "pmd")]
    let pmd = match w.deflate {
        Deflate::Off => None,
        Deflate::Offered => {
            let Ok(p) = npro_ws::pmd::server_accept(t) else {
                server.abort_stream(sid, now);
                return Err(Refusal::Dropped);
            };
            p
        }
    };
    let (index, named) = match handshake::server_h2(t, w.protocols, w.default) {
        Ok(a) => a,
        Err(r) => {
            if server.refuse_ws(sid, now, r.status(), r.header()).is_err() {
                server.abort_stream(sid, now);
                return Err(Refusal::Dropped);
            }
            return Err(Refusal::Status(r.status()));
        }
    };
    let Some(name) = w.protocols.get(index).copied() else {
        server.abort_stream(sid, now);
        return Err(Refusal::Dropped);
    };
    let ws = Ws::server(b"", now);
    #[cfg(feature = "pmd")]
    let ws = match &pmd {
        Some(p) => ws.with_pmd(p.params()),
        None => ws,
    };
    #[cfg(feature = "pmd")]
    let extensions = pmd.as_ref().map(npro_ws::pmd::ServerAccepted::value);
    #[cfg(not(feature = "pmd"))]
    let extensions = None;
    match server.accept_ws(sid, ws, named.then_some(name), extensions, now) {
        Ok(()) => Ok(name),
        // no room for another ws stream: reset, REFUSED_STREAM, so the
        // peer may try elsewhere (RFC 8441 5)
        Err(AcceptWsError::Full) => Err(Refusal::Dropped),
        // never so: the request was just found asking
        Err(AcceptWsError::NotNow | AcceptWsError::Respond(_)) => {
            server.abort_stream(sid, now);
            Err(Refusal::Dropped)
        }
    }
}

/// The server's answer to a ws asked for on connecting: a 101 the key
/// accepts makes the connection ws, and the stream is told it is
/// upgraded; anything else is told as not upgraded, and the connection
/// is dropped at the next look, as C drops it.
fn client_upgrade<'a, S, R, T>(
    conn: &'a mut Conn<S, R>,
    keep: &'a mut Keep<S, R>,
    now: Instant,
) -> Kind<'a, S, R, T>
where
    S: AsRef<[u8]> + AsMut<[u8]>,
    R: Random,
{
    let ClientWs::Asked(ask) = mem::replace(&mut keep.ws, ClientWs::Refused) else {
        // never so: just seen asked
        return Kind::NotUpgraded { status: 0 };
    };
    let agreed = match conn.role() {
        Role::H1Client(client) => {
            let status = client.status();
            ask.key
                .check(
                    status,
                    client.response(),
                    ask.offered.as_ref().map(Short::as_bytes),
                    None,
                )
                .map(|checked| {
                    checked
                        .protocol
                        .and_then(|p| core::str::from_utf8(p).ok())
                        .and_then(Short::of)
                })
                .map_err(|_| status.unwrap_or(0))
        }
        // never so: the response came from an h1 client
        Role::H1Server(_)
        | Role::WsServer(_)
        | Role::WsClient(_)
        | Role::Raw(_)
        | Role::H2Server(_) => Err(0),
    };
    let chosen = match agreed {
        Ok(p) => p,
        Err(status) => return Kind::NotUpgraded { status },
    };
    let ws = Ws::client(ask.random, now);
    match conn.upgraded_ws(ws) {
        Ok(storage) => {
            keep.h1 = Spare::Idle(storage);
            keep.ws = ClientWs::Upgraded {
                protocol: chosen,
                payload: ask.payload,
            };
            let protocol = match &keep.ws {
                ClientWs::Upgraded { protocol, .. } => protocol.as_ref().map(Short::as_bytes),
                ClientWs::None | ClientWs::Asked(_) | ClientWs::Refused => None,
            };
            Kind::ClientUpgraded { protocol }
        }
        // never so: the client is upgraded, as the key just checked
        Err(_) => Kind::NotUpgraded { status: 101 },
    }
}

/// A request's head is in: it is routed, to the vhost its `Host` names
/// and the route its path matches; one asking for ws on a route that
/// takes it is answered here, any other is the stream's.
fn request<'a, S, R, T>(
    conn: &'a mut Conn<S, R>,
    l: &'a Listener<'a>,
    routed: &mut Option<Routed>,
    spare: &mut Spare<npro_h1::Storage<S>>,
    now: Instant,
    peer: Option<SocketAddr>,
) -> Kind<'a, S, R, T>
where
    S: AsRef<[u8]> + AsMut<[u8]>,
    R: Random,
{
    // where it goes, and what it is, decided first from a look at it: the
    // role is borrowed to answer only once the answer is known
    let (at, taken) = match conn.role() {
        Role::H1Server(server) => {
            let t = server.request();
            if t.is_present(Token::Connect) {
                // asking for a tunnel, which npro makes nowhere: refused as
                // C refuses one with no CONNECT mount for it (G-002),
                // rather than handed to a stream that never asked for it
                return refuse_connect(conn, now);
            }
            let vhost = find_vhost(l.vhosts, t.first(Token::Host)).unwrap_or(0);
            let path = request_path(t).unwrap_or_default();
            let found = l.vhosts.get(vhost).and_then(|v| find_route(v.routes, path));
            let at = Routed {
                vhost,
                route: found.map(|(i, rest)| (i, path.len().saturating_sub(rest.len()))),
            };
            let taken = match at.in_listener(l).and_then(|(_, on)| on) {
                Some(on) if asks_for_ws(server) => unguarded_ws(on),
                Some(_) | None => None,
            };
            (at, taken)
        }
        Role::H1Client(_)
        | Role::WsServer(_)
        | Role::WsClient(_)
        | Role::Raw(_)
        | Role::H2Server(_) => {
            // never so: a request comes from an h1 server
            return Kind::PeerClose { code: None };
        }
    };
    *routed = Some(at);
    let Some((route, w)) = taken else {
        let RoleMut::H1Server(server) = conn.role_mut() else {
            return Kind::PeerClose { code: None };
        };
        return Kind::ServerTxn(Txn {
            on: On::H1(server),
            listener: l,
            vhost: at.vhost,
            route: at.route,
            now,
            peer,
        });
    };
    let RoleMut::H1Server(server) = conn.role_mut() else {
        return Kind::PeerClose { code: None };
    };
    let (ws, protocol) = match handshake(server, &w, now) {
        Ok(agreed) => agreed,
        Err(refusal) => return Kind::UpgradeRefused(refusal),
    };
    match conn.accept_ws(ws) {
        Ok(storage) => {
            *spare = Spare::Idle(storage);
            Kind::ServerUpgrade { protocol, route }
        }
        // never so: the request was just found awaiting its answer
        Err(_) => Kind::UpgradeRefused(Refusal::Dropped),
    }
}

/// A CONNECT refused, as C refuses one nothing is mounted for: 405 with
/// an empty `allow:` and C's status page, and the connection shut down
/// once that has gone.
fn refuse_connect<S, R, T>(conn: &mut Conn<S, R>, now: Instant) -> Kind<'_, S, R, T>
where
    S: AsRef<[u8]> + AsMut<[u8]>,
    R: Random,
{
    let RoleMut::H1Server(server) = conn.role_mut() else {
        return Kind::PeerClose { code: None };
    };
    if server
        .refuse_upgrade(now, 405, Some((b"allow", b"")))
        .is_ok()
    {
        Kind::UpgradeRefused(Refusal::Status(405))
    } else {
        // never so: the request was just found awaiting its answer, and
        // the page fits any storage that held its head
        server.abort();
        Kind::UpgradeRefused(Refusal::Dropped)
    }
}

/// The route and how it takes ws, if it does and nothing guards it: a
/// request for ws on it is answered before its stream is told.  One on
/// a guarded route is its stream's, to take once the guard has passed
/// it ([`Ss::upgrade`]).
const fn unguarded_ws<'p>(on: &'p Route<'p>) -> Option<(&'p Route<'p>, WsServer<'p>)> {
    match (on.ws, on.guard) {
        (WsPolicy::Taken(w), None) => Some((on, w)),
        (WsPolicy::Taken(_), Some(_)) | (WsPolicy::NotTaken, _) => None,
    }
}

/// How the route a request went to takes ws, if it does.
fn ws_of<'p>(l: &'p Listener<'p>, at: Routed) -> Option<WsServer<'p>> {
    match at.in_listener(l)?.1?.ws {
        WsPolicy::Taken(w) => Some(w),
        WsPolicy::NotTaken => None,
    }
}

/// Whether the request asks for ws: its `Upgrade` is `websocket`, any
/// case.  One asking for something else is the stream's to answer.
pub(crate) fn asks_for_ws<S: AsRef<[u8]> + AsMut<[u8]>>(server: &Server<S>) -> bool {
    let mut up = [0u8; 16];
    server
        .request()
        .copy(Token::Upgrade, &mut up)
        .ok()
        .and_then(|n| up.get(..n))
        .is_some_and(|u| u.eq_ignore_ascii_case(b"websocket"))
}

/// Answers a request for ws as `w` says, at `now`: the connection to
/// carry it, made with its 101, and the subprotocol agreed; or the
/// request refused, by a status page or by dropping the connection, as C
/// refuses it.
fn handshake<'p, S: AsRef<[u8]> + AsMut<[u8]>>(
    server: &mut Server<S>,
    w: &WsServer<'p>,
    now: Instant,
) -> Result<(Ws, &'p [u8]), Refusal> {
    let t = server.request();
    #[cfg(feature = "pmd")]
    let pmd = match w.deflate {
        Deflate::Off => None,
        Deflate::Offered => {
            let Ok(p) = npro_ws::pmd::server_accept(t) else {
                server.abort();
                return Err(Refusal::Dropped);
            };
            p
        }
    };
    let accepted = match handshake::server(t, w.protocols, w.default) {
        Ok(a) => a,
        Err(r) => {
            if server.refuse_upgrade(now, r.status(), r.header()).is_err() {
                server.abort();
                return Err(Refusal::Dropped);
            }
            return Err(Refusal::Status(r.status()));
        }
    };
    let Some(name) = w.protocols.get(accepted.protocol).copied() else {
        server.abort();
        return Err(Refusal::Dropped);
    };
    #[cfg(feature = "pmd")]
    let lines = pmd
        .as_ref()
        .map_or(&[][..], npro_ws::pmd::ServerAccepted::header_lines);
    #[cfg(not(feature = "pmd"))]
    let lines = &[][..];
    let mut first = [0u8; MAX_101];
    let Some(n) = handshake::response_101(&accepted, name, lines, &mut first) else {
        server.abort();
        return Err(Refusal::Dropped);
    };
    let ws = Ws::server(first.get(..n).unwrap_or_default(), now);
    #[cfg(feature = "pmd")]
    let ws = match pmd {
        Some(p) => ws.with_pmd(p.params()),
        None => ws,
    };
    Ok((ws, name))
}

#[cfg(test)]
mod tests {
    extern crate alloc;

    use super::*;
    use crate::access::{MAX_LINE, Record};
    use crate::event::{Filled, MAX_HEADERS};
    use crate::policy::Payload;
    use alloc::vec;
    use alloc::vec::Vec;
    use npro_core::random::SeededRandom;
    use npro_io::driver::Io;

    const T0: Instant = Instant::from_micros(1_000_000);

    type Slots = Vec<Slot<Vec<u8>, Vec<u8>, SeededRandom>>;
    type S<'s> = Ss<'s, Vec<u8>, Vec<u8>, SeededRandom>;

    fn storage(out: usize, net: usize) -> ConnStorage<Vec<u8>> {
        ConnStorage {
            h1: npro_h1::Storage {
                table: vec![0; 1024],
                out: vec![0; out],
            },
            bufs: Buffers {
                rx: vec![0; 1024],
                tx: vec![0; 1024],
                inflate: Vec::new(),
            },
            net: NetBuffers {
                rx: vec![0; net],
                tx: vec![0; net],
            },
            h2: Vec::new(),
        }
    }

    fn slots(n: usize) -> Slots {
        (0..n).map(|_| Slot::new(storage(512, 0))).collect()
    }

    const ECHO: [&[u8]; 2] = [b"chat", b"echo"];

    /// One route serving everything, taking ws as `ws` says.
    const fn routes(ws: WsPolicy<'static>) -> [Route<'static>; 1] {
        [Route {
            path: "/",
            matching: crate::policy::Match::Prefix,
            to: "app",
            ws,
            headers: &[],
            guard: None,
        }]
    }

    /// One vhost with `routes`, and a header of its own.
    const fn vhosts(routes: &'static [Route<'static>]) -> [Vhost<'static>; 1] {
        [Vhost {
            name: "test",
            routes,
            headers: &[(b"x-vhost", b"1")],
            not_found: None,
        }]
    }

    /// A plain listener on `vhosts`.
    fn listener(vhosts: &'static [Vhost<'static>]) -> Listener<'static> {
        Listener {
            name: "test",
            bind: "unix:/test",
            tls: Tls::Plain,
            h1: server::Config::default(),
            h2: H2::Off,
            vhosts,
        }
    }

    /// A listener on one vhost with one route serving everything, taking
    /// ws as `$ws` says: the policy is built at compile time, a reference
    /// to a const block being `'static`, so nothing is leaked for it
    /// (Miri counts a leak as a failure).
    macro_rules! listener {
        ($ws:expr) => {
            listener(&const { vhosts(&const { routes($ws) }) })
        };
    }

    /// [`routes`], behind a guard.
    const fn guarded(ws: WsPolicy<'static>) -> [Route<'static>; 1] {
        let [route] = routes(ws);
        [Route {
            guard: Some("login"),
            ..route
        }]
    }

    /// [`listener!`], its route behind a guard.
    macro_rules! guarded_listener {
        ($ws:expr) => {
            listener(&const { vhosts(&const { guarded($ws) }) })
        };
    }

    const fn ws(default: Option<usize>) -> WsPolicy<'static> {
        WsPolicy::Taken(WsServer {
            protocols: &ECHO,
            default,
            payload: Payload::Text,
            deflate: Deflate::Off,
        })
    }

    fn read(ss: &mut S<'_>, conn: ConnId, bytes: &[u8]) {
        let Ok(Want::Io(io)) = ss.want(T0, conn) else {
            panic!("not io");
        };
        let room = io.read.unwrap();
        room[..bytes.len()].copy_from_slice(bytes);
        ss.read_done(T0, conn, bytes.len()).unwrap();
    }

    fn written(ss: &mut S<'_>, conn: ConnId) -> Vec<u8> {
        let mut all = Vec::new();
        while let Ok(Want::Io(Io { write: Some(w), .. })) = ss.want(T0, conn) {
            let n = w.len();
            all.extend_from_slice(w);
            ss.write_done(T0, conn, n).unwrap();
        }
        all
    }

    /// What a stream was told, owned.
    #[derive(Clone, Debug, PartialEq, Eq)]
    enum Seen {
        Txn(StreamId, Vec<u8>),
        /// The subprotocol, and the route's `to`.
        Upgrade(Vec<u8>, alloc::string::String),
        Refused(Refusal),
        Rx(Vec<u8>, End),
        Tx,
        Pong,
        PeerClose(Option<u16>),
        /// A transaction over: its status, and what it took.
        End(Option<u16>, u64),
        /// A ws asked for on connecting, not switched: the status.
        NotUpgraded(u16),
        Disconnected(StreamId),
    }

    /// Takes every event, answering each request with 200 `ok` unless
    /// `answer` is false, and filling each chance to write with `ok`.
    fn serve(ss: &mut S<'_>, answer: bool) -> Vec<Seen> {
        let mut seen = Vec::new();
        while let Some(ev) = ss.poll_event(T0) {
            let stream = ev.stream;
            let mut tx = false;
            seen.push(match ev.kind {
                Kind::ServerTxn(mut t) => {
                    let path = t.path().unwrap_or_default().to_vec();
                    if answer {
                        t.respond(Response {
                            status: 200,
                            content_type: None,
                            content_length: Some(2),
                            headers: &[],
                        })
                        .unwrap();
                        tx = true;
                    }
                    Seen::Txn(stream, path)
                }
                Kind::ServerUpgrade { protocol, route } => {
                    Seen::Upgrade(protocol.to_vec(), route.to.into())
                }
                Kind::ClientUpgraded { protocol } => {
                    Seen::Upgrade(protocol.unwrap_or_default().to_vec(), "client".into())
                }
                Kind::NotUpgraded { status } => Seen::NotUpgraded(status),
                Kind::UpgradeRefused(r) => Seen::Refused(r),
                Kind::Rx { data, end } => Seen::Rx(data.to_vec(), end),
                Kind::Tx(t) => {
                    t.fill(|buf| {
                        buf[..2].copy_from_slice(b"ok");
                        Filled::Last(2)
                    });
                    Seen::Tx
                }
                Kind::Pong => Seen::Pong,
                Kind::PeerClose { code } => Seen::PeerClose(code),
                Kind::ServerTxnEnd(e) => Seen::End(e.status, e.sent),
                Kind::Response(_) | Kind::ConnectFailed | Kind::Disconnected => {
                    Seen::Disconnected(stream)
                }
            });
            if tx {
                ss.request_tx(stream).unwrap();
            }
        }
        seen
    }

    const OK: &[u8] = b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\nx-vhost: 1\r\n\r\nok";

    #[test]
    fn requests_are_answered_one_after_another_on_one_stream() {
        let ls = [listener!(WsPolicy::NotTaken)];
        let mut sl = slots(2);
        let mut ss = Ss::new(&ls, &mut sl).unwrap();
        let conn = ss.accepted(T0, ListenerId::new(0), None, None).unwrap();
        read(&mut ss, conn, b"GET /one HTTP/1.1\r\n\r\n");
        let seen = serve(&mut ss, true);
        let Some(Seen::Txn(stream, path)) = seen.first().cloned() else {
            panic!("{seen:?}");
        };
        assert_eq!(path, b"/one");
        let sent = u64::try_from(OK.len()).unwrap();
        assert_eq!(
            seen.get(1..),
            Some(&[Seen::Tx, Seen::End(Some(200), sent)][..])
        );
        assert_eq!(written(&mut ss, conn), OK);
        read(&mut ss, conn, b"GET /two HTTP/1.1\r\n\r\n");
        assert_eq!(
            serve(&mut ss, true),
            [
                Seen::Txn(stream, b"/two".to_vec()),
                Seen::Tx,
                Seen::End(Some(200), sent)
            ]
        );
        assert_eq!(written(&mut ss, conn), OK);
    }

    #[test]
    fn a_connection_gone_tells_its_stream_once_and_its_ids_are_refused() {
        let ls = [listener!(WsPolicy::NotTaken)];
        let mut sl = slots(1);
        let mut ss = Ss::new(&ls, &mut sl).unwrap();
        let conn = ss.accepted(T0, ListenerId::new(0), None, None).unwrap();
        read(&mut ss, conn, b"GET / HTTP/1.1\r\n\r\n");
        let Some(Seen::Txn(stream, _)) = serve(&mut ss, false).first().cloned() else {
            panic!("no request");
        };
        ss.hangup(T0, conn).unwrap();
        // nothing was owed, so nothing was dropped
        assert!(matches!(
            ss.want(T0, conn),
            Ok(Want::Release(npro_io::driver::Outcome::Delivered))
        ));
        ss.released(T0, conn).unwrap();
        // the request, unanswered, is over first; then the stream is gone
        {
            let over = ss.poll_event(T0).unwrap();
            assert!(matches!(
                over.kind,
                Kind::ServerTxnEnd(Ended {
                    status: None,
                    sent: 0
                })
            ));
            assert_eq!(over.stream, stream);
        }
        {
            let told = ss.poll_event(T0).unwrap();
            assert!(matches!(told.kind, Kind::Disconnected));
            assert_eq!(told.stream, stream);
        }
        // told, its state is still there until the next look, and no
        // call but that is taken
        assert_eq!(ss.request_tx(stream), Err(CallError::Gone));
        assert!(ss.user(stream).is_ok());
        assert_eq!(serve(&mut ss, true), []);
        assert!(ss.user(stream).is_err());
        assert!(ss.want(T0, conn).is_err());
        assert_eq!(ss.released(T0, conn), Err(Gone));
        // the slot carries the next, under new ids
        let next = ss.accepted(T0, ListenerId::new(0), None, None).unwrap();
        assert_ne!(next, conn);
        read(&mut ss, next, b"GET /again HTTP/1.1\r\n\r\n");
        let Some(Seen::Txn(again, path)) = serve(&mut ss, true).first().cloned() else {
            panic!("no request");
        };
        assert_ne!(again, stream);
        assert_eq!(path, b"/again");
        assert_eq!(written(&mut ss, next), OK);
    }

    #[test]
    fn a_chance_to_write_let_go_is_not_offered_again_unasked() {
        // a stream that asks to write and then lets the chance go
        // unfilled has declined it: it is offered another only once it
        // asks again, else an adapter that drops a Tx spins on it
        let ls = [listener!(WsPolicy::NotTaken)];
        let mut sl = slots(1);
        let mut ss = Ss::new(&ls, &mut sl).unwrap();
        let conn = ss.accepted(T0, ListenerId::new(0), None, None).unwrap();
        read(&mut ss, conn, b"GET /one HTTP/1.1\r\n\r\n");
        let stream = {
            let Some(Event {
                stream,
                kind: Kind::ServerTxn(mut t),
                ..
            }) = ss.poll_event(T0)
            else {
                panic!("no request");
            };
            t.respond(Response {
                status: 200,
                content_type: None,
                content_length: Some(2),
                headers: &[],
            })
            .unwrap();
            stream
        };
        ss.request_tx(stream).unwrap();
        // offered, and let go
        assert!(matches!(
            ss.poll_event(T0).map(|ev| ev.kind),
            Some(Kind::Tx(_))
        ));
        // not offered again, nor once the head has gone out
        assert!(ss.poll_event(T0).is_none());
        let head = written(&mut ss, conn);
        assert!(head.ends_with(b"\r\n\r\n"), "{head:?}");
        assert!(ss.poll_event(T0).is_none());
        // asked again, offered again
        ss.request_tx(stream).unwrap();
        let sent = u64::try_from(OK.len()).unwrap();
        assert_eq!(
            serve(&mut ss, false),
            [Seen::Tx, Seen::End(Some(200), sent)]
        );
        assert_eq!(written(&mut ss, conn), b"ok");
    }

    #[test]
    fn accepting_is_refused_when_full_or_when_tls_does_not_fit() {
        let ls = [
            listener!(WsPolicy::NotTaken),
            Listener {
                tls: Tls::Server {
                    cert: "c.pem",
                    key: "k.pem",
                },
                ..listener!(WsPolicy::NotTaken)
            },
        ];
        let mut sl: Slots = (0..2).map(|_| Slot::new(storage(512, 64))).collect();
        let mut ss = Ss::new(&ls, &mut sl).unwrap();
        assert_eq!(
            ss.accepted(T0, ListenerId::new(1), None, None),
            Err(AcceptError::Tls)
        );
        assert_eq!(
            ss.accepted(T0, ListenerId::new(2), None, None),
            Err(AcceptError::NoListener)
        );
        let a = ss.accepted(T0, ListenerId::new(0), None, None).unwrap();
        ss.accepted(T0, ListenerId::new(0), None, None).unwrap();
        assert_eq!(
            ss.accepted(T0, ListenerId::new(0), None, None),
            Err(AcceptError::Full)
        );
        // a stream destroyed leaves its slot busy until its connection goes
        read(&mut ss, a, b"GET / HTTP/1.1\r\n\r\n");
        let Some(Seen::Txn(stream, _)) = serve(&mut ss, false).first().cloned() else {
            panic!("no request");
        };
        ss.destroy(T0, stream).unwrap();
        assert_eq!(
            ss.accepted(T0, ListenerId::new(0), None, None),
            Err(AcceptError::Full)
        );
        assert!(matches!(ss.want(T0, a), Ok(Want::Release(_))));
        ss.released(T0, a).unwrap();
        ss.accepted(T0, ListenerId::new(0), None, None).unwrap();
    }

    #[test]
    fn destroyed_a_stream_is_gone_and_its_transaction_dropped_untold() {
        let ls = [listener!(WsPolicy::NotTaken)];
        let mut sl = slots(1);
        let mut ss = Ss::new(&ls, &mut sl).unwrap();
        let conn = ss.accepted(T0, ListenerId::new(0), None, None).unwrap();
        read(&mut ss, conn, b"GET / HTTP/1.1\r\n\r\n");
        let Some(Seen::Txn(stream, _)) = serve(&mut ss, false).first().cloned() else {
            panic!("no request");
        };
        ss.destroy(T0, stream).unwrap();
        assert_eq!(ss.destroy(T0, stream), Err(CallError::Gone));
        assert_eq!(ss.request_tx(stream), Err(CallError::Gone));
        assert_eq!(written(&mut ss, conn), b"");
        assert!(matches!(
            ss.want(T0, conn),
            Ok(Want::Release(npro_io::driver::Outcome::Dropped))
        ));
        ss.released(T0, conn).unwrap();
        assert_eq!(serve(&mut ss, true), []);
    }

    const ROUTES: [Route<'static>; 3] = [
        Route {
            path: "/",
            matching: crate::policy::Match::Prefix,
            to: "files",
            ws: WsPolicy::NotTaken,
            headers: &[],
            guard: None,
        },
        Route {
            path: "/sai",
            matching: crate::policy::Match::Prefix,
            to: "proxy",
            ws: WsPolicy::NotTaken,
            headers: &[(b"x-route", b"sai")],
            guard: None,
        },
        Route {
            path: "/chat",
            matching: crate::policy::Match::Exact,
            to: "echo",
            ws: WsPolicy::Taken(WsServer {
                protocols: &ECHO,
                default: None,
                payload: Payload::Text,
                deflate: Deflate::Off,
            }),
            headers: &[],
            guard: None,
        },
    ];

    /// Two vhosts: `a` with [`ROUTES`], `b` with none.
    fn two_vhosts() -> Listener<'static> {
        const VHOSTS: [Vhost<'static>; 2] = [
            Vhost {
                name: "a",
                routes: &ROUTES,
                headers: &[(b"x-vhost", b"a")],
                not_found: None,
            },
            Vhost {
                name: "b",
                routes: &[],
                headers: &[(b"x-vhost", b"b")],
                not_found: Some("/404.html"),
            },
        ];
        Listener {
            vhosts: &VHOSTS,
            ..listener!(WsPolicy::NotTaken)
        }
    }

    #[test]
    fn a_request_is_routed_by_host_and_path_and_answered_under_their_headers() {
        let ls = [two_vhosts()];
        let mut sl = slots(1);
        let mut ss = Ss::new(&ls, &mut sl).unwrap();
        let conn = ss.accepted(T0, ListenerId::new(0), None, None).unwrap();
        read(
            &mut ss,
            conn,
            b"GET /sai/x/y HTTP/1.1\r\nHost: A:8080\r\n\r\n\
              GET /nothing HTTP/1.1\r\nHost: b\r\n\r\n\
              GET /sai HTTP/1.1\r\nHost: other\r\n\r\n\
              GET /404.html HTTP/1.1\r\nHost: b\r\n\r\n",
        );
        let mut n = 0u32;
        let mut out = Vec::new();
        // each request's answer goes before the next is taken
        for _ in 0..100 {
            if n == 4 {
                break;
            }
            let Some(ev) = ss.poll_event(T0) else {
                out.extend(written(&mut ss, conn));
                continue;
            };
            let stream = ev.stream;
            let mut t = match ev.kind {
                Kind::ServerTxn(t) => t,
                Kind::Tx(tx) => {
                    // the empty answer's end, as C's EOM says it
                    tx.fill(|_| Filled::Last(0));
                    continue;
                }
                Kind::ServerUpgrade { .. }
                | Kind::UpgradeRefused(_)
                | Kind::ClientUpgraded { .. }
                | Kind::NotUpgraded { .. }
                | Kind::ServerTxnEnd(_)
                | Kind::Rx { .. }
                | Kind::Pong
                | Kind::PeerClose { .. }
                | Kind::Response(_)
                | Kind::ConnectFailed
                | Kind::Disconnected => continue,
            };
            match n {
                0 => {
                    assert_eq!(t.vhost().name, "a");
                    let r = t.route().unwrap();
                    assert_eq!((r.index, r.route.to, r.rest), (1, "proxy", &b"x/y"[..]));
                    t.respond(Response {
                        status: 200,
                        content_type: None,
                        content_length: Some(0),
                        headers: &[(b"x-app", b"1")],
                    })
                    .unwrap();
                    ss.request_tx(stream).unwrap();
                }
                1 => {
                    // b has no routes: nothing serves it, and the stream
                    // says so, which with b's 404 document is a redirect
                    // to it, the connection kept
                    assert_eq!(t.vhost().name, "b");
                    assert_eq!(t.route(), None);
                    t.status(404).unwrap();
                }
                2 => {
                    // a Host naming no vhost is the first's
                    assert_eq!(t.vhost().name, "a");
                    let r = t.route().unwrap();
                    assert_eq!((r.index, r.rest), (1, &b""[..]));
                    t.status(403).unwrap();
                }
                _ => {
                    // the document itself, not found, gets the page
                    assert_eq!(t.vhost().name, "b");
                    t.status(404).unwrap();
                }
            }
            n = n.checked_add(1).unwrap();
        }
        assert_eq!(n, 4);
        out.extend(written(&mut ss, conn));
        let text = alloc::string::String::from_utf8_lossy(&out);
        let mut answers = text.split("HTTP/1.1 ").filter(|a| !a.is_empty());
        assert_eq!(
            answers.next(),
            Some("200 OK\r\ncontent-length: 0\r\nx-vhost: a\r\nx-route: sai\r\nx-app: 1\r\n\r\n")
        );
        assert_eq!(
            answers.next(),
            Some(
                "302 Redirect\r\nlocation: /404.html\r\ncontent-type: text/html\r\n\
                 content-length: 0\r\nx-vhost: b\r\n\r\n"
            )
        );
        assert!(answers.next().unwrap().starts_with(
            "403 Forbidden\r\ncontent-type: text/html\r\nx-vhost: a\r\nx-route: sai\r\n\
             content-length: 173\r\n"
        ));
        let not_found = answers.next().unwrap();
        assert!(not_found.starts_with("404 Not Found\r\ncontent-type: text/html\r\n"));
        assert!(not_found.ends_with("<h1>404</h1></body></html>"));
        assert_eq!(answers.next(), None);
    }

    #[test]
    fn ws_is_taken_on_the_route_that_takes_it_and_on_no_other() {
        let ls = [two_vhosts()];
        let mut sl = slots(2);
        let mut ss = Ss::new(&ls, &mut sl).unwrap();
        let a = ss.accepted(T0, ListenerId::new(0), None, None).unwrap();
        read(&mut ss, a, UPGRADE);
        assert_eq!(
            serve(&mut ss, true),
            [Seen::Upgrade(b"echo".to_vec(), "echo".into())]
        );
        // the same request under /sai is the proxy's to answer
        let b = ss.accepted(T0, ListenerId::new(0), None, None).unwrap();
        let under_sai =
            alloc::string::String::from_utf8_lossy(UPGRADE).replace("/chat", "/sai/chat");
        read(&mut ss, b, under_sai.as_bytes());
        assert!(matches!(
            serve(&mut ss, true).first(),
            Some(Seen::Txn(_, p)) if p == b"/sai/chat"
        ));
    }

    #[test]
    fn the_listeners_headers_go_first_and_together_are_bounded() {
        let many = [(&b"x-a"[..], &b"1"[..]); MAX_HEADERS];
        let vhosts = [Vhost {
            name: "test",
            routes: &ROUTES,
            headers: &many,
            not_found: None,
        }];
        let ls = [Listener {
            vhosts: &vhosts,
            ..listener!(WsPolicy::NotTaken)
        }];
        let mut sl = slots(1);
        let mut ss = Ss::new(&ls, &mut sl).unwrap();
        let conn = ss.accepted(T0, ListenerId::new(0), None, None).unwrap();
        read(&mut ss, conn, b"GET / HTTP/1.1\r\n\r\n");
        let mut refused = None;
        while let Some(ev) = ss.poll_event(T0) {
            if let Kind::ServerTxn(mut t) = ev.kind {
                refused = Some(t.respond(Response {
                    status: 200,
                    content_type: None,
                    content_length: Some(0),
                    headers: &[(b"x-mine", b"2")],
                }));
            }
        }
        assert_eq!(refused, Some(Err(RespondError::TooManyHeaders)));
    }

    #[test]
    fn a_length_is_asked_for_a_ws_message_not_an_h1_answer() {
        let ls = [listener!(WsPolicy::NotTaken)];
        let mut sl = slots(1);
        let mut ss = Ss::new(&ls, &mut sl).unwrap();
        let conn = ss.accepted(T0, ListenerId::new(0), None, None).unwrap();
        read(&mut ss, conn, b"GET / HTTP/1.1\r\n\r\n");
        let Some(Seen::Txn(stream, _)) = serve(&mut ss, false).first().cloned() else {
            panic!("no request");
        };
        assert_eq!(ss.request_tx_len(stream, 2), Err(CallError::Protocol));
    }

    const UPGRADE: &[u8] = b"GET /chat HTTP/1.1\r\nHost: x\r\nUpgrade: websocket\r\n\
        Connection: Upgrade\r\nSec-WebSocket-Version: 13\r\n\
        Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\
        Sec-WebSocket-Protocol: echo\r\n\r\n";

    #[test]
    fn ws_is_taken_as_the_listener_says_and_carries_messages() {
        let ls = [listener!(ws(None))];
        let mut sl = slots(1);
        let mut ss = Ss::new(&ls, &mut sl).unwrap();
        let conn = ss.accepted(T0, ListenerId::new(0), None, None).unwrap();
        read(&mut ss, conn, UPGRADE);
        assert_eq!(
            serve(&mut ss, true),
            [Seen::Upgrade(b"echo".to_vec(), "app".into())]
        );
        let first = written(&mut ss, conn);
        assert!(first.starts_with(b"HTTP/1.1 101 Switching Protocols\r\n"));
        assert!(first.ends_with(b"Sec-WebSocket-Protocol: echo\r\n\r\n"));
        // a masked "Hi", in one frame
        read(&mut ss, conn, b"\x81\x82\0\0\0\0Hi");
        let seen = serve(&mut ss, true);
        assert_eq!(seen, [Seen::Rx(b"Hi".to_vec(), End::Last)]);
        let stream = StreamId {
            slot: 0,
            generation: 0,
        };
        // a message is said whole before it is given
        ss.request_tx_len(stream, 2).unwrap();
        assert_eq!(serve(&mut ss, true), [Seen::Tx]);
        assert_eq!(written(&mut ss, conn), b"\x81\x02ok");
        // the peer's close is told with its code, and answered
        read(&mut ss, conn, b"\x88\x82\0\0\0\0\x03\xe8");
        assert_eq!(serve(&mut ss, true), [Seen::PeerClose(Some(1000))]);
        assert_eq!(written(&mut ss, conn), b"\x88\x02\x03\xe8");
    }

    #[test]
    fn a_message_asked_for_behind_the_connections_own_bytes_still_goes() {
        let ls = [listener!(ws(None))];
        let mut sl = slots(1);
        let mut ss = Ss::new(&ls, &mut sl).unwrap();
        let conn = ss.accepted(T0, ListenerId::new(0), None, None).unwrap();
        read(&mut ss, conn, UPGRADE);
        assert_eq!(serve(&mut ss, true).len(), 1);
        let stream = StreamId {
            slot: 0,
            generation: 0,
        };
        // asked for at once, as a stream with something to say on
        // connecting asks: the 101 has not been written yet
        ss.request_tx_len(stream, 2).unwrap();
        assert_eq!(serve(&mut ss, true), [Seen::Tx]);
        let first = written(&mut ss, conn);
        assert!(first.starts_with(b"HTTP/1.1 101 Switching Protocols\r\n"));
        assert!(
            first.ends_with(b"\r\n\r\n\x81\x02ok"),
            "{}",
            first.escape_ascii()
        );
        // with a pong owed for a ping, both go
        read(&mut ss, conn, b"\x89\x80\0\0\0\0");
        assert_eq!(serve(&mut ss, true), []);
        ss.request_tx_len(stream, 2).unwrap();
        assert_eq!(serve(&mut ss, true), [Seen::Tx]);
        assert_eq!(written(&mut ss, conn), b"\x81\x02ok\x8a\x00");
        // nothing is asked of a stream with no more to say
        assert_eq!(serve(&mut ss, true), []);
    }

    #[test]
    fn a_message_whose_frame_header_took_the_last_room_is_still_asked_for() {
        // a message that, with its frame header of 4, leaves the tx
        // buffer of 1024 room for 2
        const LONG: usize = 1018;
        let ls = [listener!(ws(None))];
        let mut sl = slots(1);
        let mut ss = Ss::new(&ls, &mut sl).unwrap();
        let conn = ss.accepted(T0, ListenerId::new(0), None, None).unwrap();
        read(&mut ss, conn, UPGRADE);
        assert_eq!(serve(&mut ss, true).len(), 1);
        assert!(written(&mut ss, conn).starts_with(b"HTTP/1.1 101 "));
        let stream = StreamId {
            slot: 0,
            generation: 0,
        };
        // a slow peer's: given, and not written yet
        ss.request_tx_len(stream, u64::try_from(LONG).unwrap())
            .unwrap();
        let mut given = 0usize;
        while let Some(ev) = ss.poll_event(T0) {
            let Kind::Tx(t) = ev.kind else {
                panic!("not a chance to write");
            };
            t.fill(|buf| {
                buf.fill(b'a');
                given = given.saturating_add(buf.len());
                if given == LONG {
                    Filled::Last(buf.len())
                } else {
                    Filled::More(buf.len())
                }
            });
        }
        assert_eq!(given, LONG);
        // the next message's frame header is those 2: it is begun, and
        // there is no room to ask for its payload
        ss.request_tx_len(stream, 2).unwrap();
        assert_eq!(serve(&mut ss, true), [Seen::Tx]);
        let first = written(&mut ss, conn);
        assert_eq!(first.len(), 1024);
        assert!(first.ends_with(b"aa\x81\x02"));
        // so it is asked for once there is room, without asking again
        assert_eq!(serve(&mut ss, true), [Seen::Tx]);
        assert_eq!(written(&mut ss, conn), b"ok");
        assert_eq!(serve(&mut ss, true), []);
    }

    #[test]
    fn ws_not_taken_is_a_request_like_any_and_one_not_had_is_refused() {
        let ls = [listener!(WsPolicy::NotTaken), listener!(ws(None))];
        let mut sl = slots(2);
        let mut ss = Ss::new(&ls, &mut sl).unwrap();
        let a = ss.accepted(T0, ListenerId::new(0), None, None).unwrap();
        read(&mut ss, a, UPGRADE);
        assert!(matches!(
            serve(&mut ss, true).first(),
            Some(Seen::Txn(_, p)) if p == b"/chat"
        ));
        assert_eq!(written(&mut ss, a), OK);
        // a listener with no default refuses a request naming no protocol
        let b = ss.accepted(T0, ListenerId::new(1), None, None).unwrap();
        let none = b"GET / HTTP/1.1\r\nHost: x\r\nUpgrade: websocket\r\n\
            Connection: Upgrade\r\nSec-WebSocket-Version: 13\r\n\
            Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n";
        read(&mut ss, b, none);
        assert_eq!(serve(&mut ss, true), [Seen::Refused(Refusal::Status(400))]);
        assert!(written(&mut ss, b).starts_with(b"HTTP/1.1 400 Bad Request\r\n"));
    }

    /// The request in hand, as a guard's stream sees it: its stream,
    /// whether it asks for ws, and its route's guard.
    fn asked(ss: &mut S<'_>) -> (StreamId, bool, Option<&'static str>) {
        let ev = ss.poll_event(T0).unwrap();
        let Kind::ServerTxn(t) = &ev.kind else {
            panic!("{:?}", ev.kind);
        };
        let guard = t.route().and_then(|r| r.route.guard).map(|g| match g {
            "login" => "login",
            other => panic!("{other}"),
        });
        (ev.stream, t.asks_ws(), guard)
    }

    #[test]
    fn ws_on_a_guarded_route_waits_for_its_stream_to_take_it() {
        let ls = [guarded_listener!(ws(None))];
        let mut sl = slots(1);
        let mut ss = Ss::new(&ls, &mut sl).unwrap();
        let conn = ss.accepted(T0, ListenerId::new(0), None, None).unwrap();
        read(&mut ss, conn, UPGRADE);
        // the request is the stream's, unanswered
        let (stream, asks, guard) = asked(&mut ss);
        assert!(asks);
        assert_eq!(guard, Some("login"));
        assert_eq!(serve(&mut ss, true), []);
        assert_eq!(written(&mut ss, conn), b"");
        // passed, it is taken as the route says, and carries messages
        assert_eq!(ss.upgrade(T0, stream), Ok(&b"echo"[..]));
        let first = written(&mut ss, conn);
        assert!(first.starts_with(b"HTTP/1.1 101 Switching Protocols\r\n"));
        assert!(first.ends_with(b"Sec-WebSocket-Protocol: echo\r\n\r\n"));
        assert_eq!(ss.upgrade(T0, stream), Err(UpgradeError::NotAsked));
        read(&mut ss, conn, b"\x81\x82\0\0\0\0Hi");
        assert_eq!(serve(&mut ss, true), [Seen::Rx(b"Hi".to_vec(), End::Last)]);
        ss.request_tx_len(stream, 2).unwrap();
        assert_eq!(serve(&mut ss, true), [Seen::Tx]);
        assert_eq!(written(&mut ss, conn), b"\x81\x02ok");
        // and its end is told as any ws connection's is
        ss.hangup(T0, conn).unwrap();
        assert!(matches!(ss.want(T0, conn), Ok(Want::Release(_))));
        ss.released(T0, conn).unwrap();
        assert!(matches!(
            serve(&mut ss, true)[..],
            [Seen::End(Some(101), _), Seen::Disconnected(s)] if s == stream
        ));
        assert_eq!(ss.upgrade(T0, stream), Err(UpgradeError::Gone));
    }

    #[test]
    fn ws_on_a_guarded_route_is_refused_by_its_stream_as_any_request() {
        let ls = [guarded_listener!(ws(None))];
        let mut sl = slots(1);
        let mut ss = Ss::new(&ls, &mut sl).unwrap();
        let conn = ss.accepted(T0, ListenerId::new(0), None, None).unwrap();
        read(&mut ss, conn, UPGRADE);
        let (stream, asks, _) = asked(&mut ss);
        assert!(asks);
        ss.status(T0, stream, 401).unwrap();
        assert!(written(&mut ss, conn).starts_with(b"HTTP/1.1 401 Unauthorized\r\n"));
        // answered, there is nothing to take
        assert_eq!(ss.upgrade(T0, stream), Err(UpgradeError::NotAsked));
        assert!(matches!(
            serve(&mut ss, true)[..],
            [Seen::End(Some(401), _)]
        ));
    }

    #[test]
    fn only_a_request_for_ws_awaiting_its_answer_is_taken() {
        // a request for something else on the guarded route: the
        // stream's, and still its to answer after asking
        let ls = [guarded_listener!(ws(None)), listener!(WsPolicy::NotTaken)];
        let mut sl = slots(2);
        let mut ss = Ss::new(&ls, &mut sl).unwrap();
        let conn = ss.accepted(T0, ListenerId::new(0), None, None).unwrap();
        read(&mut ss, conn, b"GET /chat HTTP/1.1\r\nHost: x\r\n\r\n");
        let (stream, asks, guard) = asked(&mut ss);
        assert!(!asks);
        assert_eq!(guard, Some("login"));
        assert_eq!(ss.upgrade(T0, stream), Err(UpgradeError::NotAsked));
        ss.status(T0, stream, 200).unwrap();
        assert!(written(&mut ss, conn).starts_with(b"HTTP/1.1 200 OK\r\n"));
        // a request for ws on a route that takes none
        let plain = ss.accepted(T0, ListenerId::new(1), None, None).unwrap();
        read(&mut ss, plain, UPGRADE);
        // (told after the first's end)
        let other = serve(&mut ss, false)
            .iter()
            .find_map(|seen| match seen {
                Seen::Txn(told, _) => Some(*told),
                Seen::Upgrade(..)
                | Seen::Refused(_)
                | Seen::Rx(..)
                | Seen::Tx
                | Seen::Pong
                | Seen::PeerClose(_)
                | Seen::End(..)
                | Seen::NotUpgraded(_)
                | Seen::Disconnected(_) => None,
            })
            .unwrap();
        assert_eq!(ss.upgrade(T0, other), Err(UpgradeError::NotAsked));
        ss.status(T0, other, 200).unwrap();
        assert!(written(&mut ss, plain).starts_with(b"HTTP/1.1 200 OK\r\n"));
        // and no such stream
        let nowhere = StreamId {
            slot: 7,
            generation: 0,
        };
        assert_eq!(ss.upgrade(T0, nowhere), Err(UpgradeError::Gone));
    }

    #[test]
    fn ws_taken_by_its_stream_is_refused_as_the_route_refuses_it() {
        // no subprotocol named, and the route has no default
        let ls = [guarded_listener!(ws(None))];
        let mut sl = slots(1);
        let mut ss = Ss::new(&ls, &mut sl).unwrap();
        let conn = ss.accepted(T0, ListenerId::new(0), None, None).unwrap();
        read(
            &mut ss,
            conn,
            b"GET / HTTP/1.1\r\nHost: x\r\nUpgrade: websocket\r\n\
              Connection: Upgrade\r\nSec-WebSocket-Version: 13\r\n\
              Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n",
        );
        let (stream, asks, _) = asked(&mut ss);
        assert!(asks);
        assert_eq!(
            ss.upgrade(T0, stream),
            Err(UpgradeError::Refused(Refusal::Status(400)))
        );
        assert!(written(&mut ss, conn).starts_with(b"HTTP/1.1 400 Bad Request\r\n"));
        assert_eq!(ss.upgrade(T0, stream), Err(UpgradeError::NotAsked));
    }

    #[test]
    fn a_connect_is_refused_never_given_to_a_stream() {
        let ls = [listener!(WsPolicy::NotTaken)];
        let mut sl = slots(1);
        let mut ss = Ss::new(&ls, &mut sl).unwrap();
        let conn = ss.accepted(T0, ListenerId::new(0), None, None).unwrap();
        // a request behind it on the connection is not served either
        read(
            &mut ss,
            conn,
            b"CONNECT test:443 HTTP/1.1\r\nHost: test:443\r\n\r\nGET / HTTP/1.1\r\nHost: test\r\n\r\n",
        );
        assert_eq!(serve(&mut ss, true), [Seen::Refused(Refusal::Status(405))]);
        let out = written(&mut ss, conn);
        assert!(
            out.starts_with(
                b"HTTP/1.1 405 Method Not Allowed\r\ncontent-type: text/html\r\nallow: \r\n"
            ),
            "{}",
            out.escape_ascii()
        );
        assert!(out.ends_with(b"<h1>405</h1></body></html>"));
        // shut down once it has gone
        assert!(matches!(ss.want(T0, conn), Ok(Want::HalfClose)));
    }

    #[test]
    fn a_request_is_read_by_name() {
        let ls = [listener!(WsPolicy::NotTaken)];
        let mut sl = slots(1);
        let mut ss = Ss::new(&ls, &mut sl).unwrap();
        let conn = ss.accepted(T0, ListenerId::new(0), None, None).unwrap();
        read(
            &mut ss,
            conn,
            b"HEAD /p?a=1&b=2 HTTP/1.1\r\nUser-Agent: me\r\nX-Foo: bar\r\nCookie: a=1; b=2\r\n\
              Cookie: c=3\r\n\r\n",
        );
        let mut checked = false;
        while let Some(ev) = ss.poll_event(T0) {
            if let Kind::ServerTxn(t) = ev.kind {
                assert_eq!(t.method(), Some(&b"HEAD"[..]));
                assert_eq!(t.path(), Some(&b"/p"[..]));
                assert_eq!(t.args().collect::<Vec<_>>(), [&b"a=1"[..], b"b=2"]);
                assert_eq!(t.header(b"user-agent"), Some(&b"me"[..]));
                assert_eq!(t.header(b"USER-AGENT"), Some(&b"me"[..]));
                assert_eq!(t.header(b"x-foo"), Some(&b"bar"[..]));
                assert_eq!(t.header(b"x-none"), None);
                assert_eq!(t.header(&[b'x'; 100]), None);
                // one that came twice: its first, or each
                assert_eq!(t.header(b"cookie"), Some(&b"a=1; b=2"[..]));
                assert_eq!(
                    t.values(b"Cookie").collect::<Vec<_>>(),
                    [&b"a=1; b=2"[..], b"c=3"]
                );
                assert_eq!(t.values(b"x-foo").collect::<Vec<_>>(), [b"bar"]);
                assert_eq!(t.values(b"x-none").count(), 0);
                assert_eq!(t.values(&[b'x'; 100]).count(), 0);
                checked = true;
            }
        }
        assert!(checked);
    }

    /// A client request for `/x`, closing after.
    const fn get_x() -> Request<'static> {
        Request {
            method: b"GET",
            path: b"/x",
            host: Some(b"origin"),
            origin: None,
            scheme: Scheme::Http,
            no_cache: false,
            connection: Connection::Close,
            headers: &[],
            body: RequestBody::None,
        }
    }

    #[test]
    fn a_stream_connects_out_and_is_told_the_answer() {
        let ls = [listener!(WsPolicy::NotTaken)];
        let mut sl = slots(1);
        let mut ss = Ss::new(&ls, &mut sl).unwrap();
        let stream = ss
            .connect("unix:/origin", None, get_x(), b"mine".to_vec())
            .unwrap();
        // nothing is told before the connection is made
        assert!(ss.poll_event(T0).is_none());
        let (conn, c) = ss.next_connect().unwrap();
        assert_eq!((c.address, c.tls), ("unix:/origin", None));
        assert!(ss.next_connect().is_none());
        // a call that needs the connection waits; the user is there
        assert_eq!(ss.request_tx_len(stream, 1), Err(CallError::Protocol));
        assert_eq!(ss.user(stream).unwrap(), b"mine");
        ss.connected(T0, conn, None).unwrap();
        assert_eq!(
            written(&mut ss, conn),
            b"GET /x HTTP/1.1\r\nHost: origin\r\nconnection: close\r\n\r\n"
        );
        read(
            &mut ss,
            conn,
            b"HTTP/1.1 201 Created\r\nContent-Type: text/plain\r\nSet-Cookie: a=1\r\n\
              Set-Cookie: b=2\r\nContent-Length: 5\r\n\r\nhello",
        );
        let mut seen = Vec::new();
        while let Some(ev) = ss.poll_event(T0) {
            assert_eq!(ev.stream, stream);
            seen.push(match ev.kind {
                Kind::Response(r) => {
                    assert_eq!(r.status(), 201);
                    assert_eq!(r.header(b"Content-Type"), Some(&b"text/plain"[..]));
                    assert_eq!(
                        r.values(b"set-cookie").collect::<Vec<_>>(),
                        [&b"a=1"[..], b"b=2"]
                    );
                    assert_eq!(r.values(b"x-none").count(), 0);
                    Seen::Tx
                }
                Kind::Rx { data, end } => Seen::Rx(data.to_vec(), end),
                Kind::Disconnected => Seen::Disconnected(stream),
                Kind::ServerTxn(_)
                | Kind::ServerUpgrade { .. }
                | Kind::UpgradeRefused(_)
                | Kind::ClientUpgraded { .. }
                | Kind::NotUpgraded { .. }
                | Kind::ServerTxnEnd(_)
                | Kind::Tx(_)
                | Kind::Pong
                | Kind::PeerClose { .. }
                | Kind::ConnectFailed => panic!("{:?}", mem::discriminant(&ev.kind)),
            });
        }
        assert_eq!(
            seen,
            [
                Seen::Tx,
                Seen::Rx(b"hello".to_vec(), End::More),
                Seen::Rx(Vec::new(), End::Last)
            ]
        );
        // the origin closes, as asked: the connection is carried to its
        // end, the stream is told, and let go
        read(&mut ss, conn, b"");
        let mut released = false;
        for _ in 0..10 {
            // the FIN is seen as the connection is looked at
            while ss.poll_event(T0).is_some() {}
            match ss.want(T0, conn) {
                Ok(Want::HalfClose) => ss.half_closed(T0, conn).unwrap(),
                Ok(Want::Release(_)) => {
                    released = true;
                    break;
                }
                Ok(Want::Io(_)) => {}
                Err(e) => panic!("{e}"),
            }
        }
        assert!(released);
        ss.released(T0, conn).unwrap();
        let mut told = 0_usize;
        while let Some(ev) = ss.poll_event(T0) {
            assert!(matches!(ev.kind, Kind::Disconnected));
            told = told.checked_add(1).unwrap();
        }
        assert_eq!(told, 1);
        assert!(ss.user(stream).is_err());
        // the slot takes the next
        assert!(ss.connect("unix:/again", None, get_x(), Vec::new()).is_ok());
    }

    #[test]
    fn a_body_is_asked_for_again_once_a_head_that_filled_the_buffer_has_gone() {
        // the head alone is more than the connection's tx buffer: the
        // stream is asked for its body with no room for it, and must be
        // asked again once the head has been written out
        let ls = [listener!(WsPolicy::NotTaken)];
        let mut post = get_x();
        post.method = b"POST";
        post.path = b"/xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx";
        post.body = RequestBody::Length(4);
        // the head as the client writes it, which the buffer holds exactly
        let head_len = {
            let mut c = Client::new(storage(512, 0).h1, post).unwrap();
            c.tx(T0, &mut [0u8; 512], &mut NoPayload)
        };
        let mut st = storage(512, 0);
        st.bufs.tx = vec![0; head_len];
        let mut sl = vec![Slot::new(st)];
        let mut ss = Ss::new(&ls, &mut sl).unwrap();
        let stream = ss.connect("unix:/origin", None, post, Vec::new()).unwrap();
        // the body is there before the connection is, as a proxy's is
        ss.request_tx(stream).unwrap();
        let (conn, _) = ss.next_connect().unwrap();
        ss.connected(T0, conn, None).unwrap();
        let mut given = 0usize;
        let mut asked = 0usize;
        let mut all = Vec::new();
        for _ in 0..8 {
            while let Some(ev) = ss.poll_event(T0) {
                let Kind::Tx(tx) = ev.kind else {
                    panic!("{:?}", mem::discriminant(&ev.kind));
                };
                asked = asked.checked_add(1).unwrap();
                tx.fill(|buf| {
                    let n = buf.len().min(4_usize.checked_sub(given).unwrap());
                    buf[..n].copy_from_slice(&b"body"[given..given.checked_add(n).unwrap()]);
                    given = given.checked_add(n).unwrap();
                    if given == 4 {
                        Filled::Last(n)
                    } else {
                        Filled::More(n)
                    }
                });
            }
            all.extend(written(&mut ss, conn));
        }
        let text = alloc::string::String::from_utf8_lossy(&all);
        assert!(all.starts_with(b"POST /xxx"), "{text}");
        assert!(all.ends_with(b"\r\n\r\nbody"), "{text}");
        assert_eq!(all.len(), head_len.checked_add(4).unwrap(), "{text}");
        assert_eq!(given, 4);
        // asked once with no room, then with some
        assert_eq!(asked, 2);
    }

    #[test]
    fn a_connect_that_fails_tells_the_stream_and_frees_the_slot() {
        let ls = [listener!(WsPolicy::NotTaken)];
        let mut sl = slots(1);
        let mut ss = Ss::new(&ls, &mut sl).unwrap();
        let stream = ss
            .connect(
                "nowhere:1",
                Some(ClientTls {
                    server_name: "nowhere",
                    identity: None,
                }),
                get_x(),
                Vec::new(),
            )
            .unwrap();
        assert_eq!(
            ss.connect("x:1", None, get_x(), Vec::new()).err(),
            Some(ConnectError::Full)
        );
        let (conn, c) = ss.next_connect().unwrap();
        assert_eq!(c.tls, Some("nowhere"));
        ss.connect_failed(T0, conn).unwrap();
        assert_eq!(ss.connect_failed(T0, conn), Err(Gone));
        let mut seen = Vec::new();
        while let Some(ev) = ss.poll_event(T0) {
            seen.push(matches!(ev.kind, Kind::ConnectFailed));
        }
        assert_eq!(seen, [true]);
        assert!(ss.user(stream).is_err());
        assert_eq!(ss.request_tx(stream), Err(CallError::Gone));
        // the slot is free again, for a connection or an accept
        ss.accepted(T0, ListenerId::new(0), None, None).unwrap();
        // an address too long, and a request the client refuses, make no
        // stream and keep the slot
        let long = alloc::string::String::from_utf8(alloc::vec![b'a'; MAX_ADDRESS + 1]).unwrap();
        let mut sl2 = slots(1);
        let mut ss2 = Ss::new(&ls, &mut sl2).unwrap();
        assert_eq!(
            ss2.connect(&long, None, get_x(), Vec::new()).err(),
            Some(ConnectError::AddressTooLong)
        );
        let bad = Request {
            headers: &[(b"content-length", b"1")],
            ..get_x()
        };
        assert!(matches!(
            ss2.connect("x:1", None, bad, Vec::new()),
            Err(ConnectError::Request(_))
        ));
        assert!(ss2.connect("x:1", None, get_x(), Vec::new()).is_ok());
    }

    #[test]
    fn a_held_stream_is_told_nothing_until_it_is_given_again() {
        let ls = [listener!(WsPolicy::NotTaken)];
        let mut sl = slots(1);
        let mut ss = Ss::new(&ls, &mut sl).unwrap();
        let conn = ss.accepted(T0, ListenerId::new(0), None, None).unwrap();
        let stream = StreamId {
            slot: 0,
            generation: 0,
        };
        ss.flow(stream, Flow::Held).unwrap();
        read(&mut ss, conn, b"GET /one HTTP/1.1\r\n\r\n");
        // what came waits in the connection
        assert_eq!(serve(&mut ss, true), []);
        assert_eq!(serve(&mut ss, true), []);
        ss.flow(stream, Flow::Given).unwrap();
        assert!(matches!(
            serve(&mut ss, true).first(),
            Some(Seen::Txn(_, p)) if p == b"/one"
        ));
    }

    #[test]
    fn a_stream_destroyed_while_connecting_is_hung_up_once_made() {
        let ls = [listener!(WsPolicy::NotTaken)];
        let mut sl = slots(1);
        let mut ss = Ss::new(&ls, &mut sl).unwrap();
        let stream = ss
            .connect("unix:/origin", None, get_x(), Vec::new())
            .unwrap();
        let (conn, _) = ss.next_connect().unwrap();
        ss.destroy(T0, stream).unwrap();
        assert_eq!(ss.destroy(T0, stream), Err(CallError::Gone));
        ss.connected(T0, conn, None).unwrap();
        assert!(matches!(ss.want(T0, conn), Ok(Want::Release(_))));
        ss.released(T0, conn).unwrap();
        assert!(ss.poll_event(T0).is_none());
        assert!(ss.connect("unix:/again", None, get_x(), Vec::new()).is_ok());
    }

    #[test]
    fn the_policy_is_checked() {
        const NO_PROTOCOLS: WsPolicy<'static> = WsPolicy::Taken(WsServer {
            protocols: &[],
            default: None,
            payload: Payload::Text,
            deflate: Deflate::Off,
        });
        let at = |why| NewError::Route {
            listener: ListenerId::new(0),
            vhost: 0,
            route: 0,
            why,
        };
        for (l, want) in [
            (listener!(NO_PROTOCOLS), at(RouteError::NoProtocols)),
            (listener!(ws(Some(2))), at(RouteError::NoSuchDefault)),
            (
                Listener {
                    vhosts: &[],
                    ..listener!(WsPolicy::NotTaken)
                },
                NewError::Listener {
                    listener: ListenerId::new(0),
                    why: ListenerError::NoVhosts,
                },
            ),
        ] {
            let ls = [l];
            let mut sl = slots(1);
            assert_eq!(Ss::new(&ls, &mut sl).err(), Some(want));
        }
        let no_name = [Vhost {
            name: "",
            routes: &[],
            headers: &[],
            not_found: None,
        }];
        let twice = [
            Vhost {
                name: "a",
                routes: &[],
                headers: &[],
                not_found: None,
            },
            Vhost {
                name: "A",
                routes: &[],
                headers: &[],
                not_found: None,
            },
        ];
        for (vhosts, vhost, why) in [
            (&no_name[..], 0, VhostError::NoName),
            (&twice[..], 1, VhostError::Duplicate),
        ] {
            let ls = [Listener {
                vhosts,
                ..listener!(WsPolicy::NotTaken)
            }];
            let mut sl = slots(1);
            assert_eq!(
                Ss::new(&ls, &mut sl).err(),
                Some(NewError::Vhost {
                    listener: ListenerId::new(0),
                    vhost,
                    why
                })
            );
        }
        let no_slash = [Route {
            path: "x",
            ..ROUTES[0]
        }];
        let same_path = [ROUTES[0], ROUTES[1], ROUTES[1]];
        for (routes, route, why) in [
            (&no_slash[..], 0, RouteError::Path),
            (&same_path[..], 2, RouteError::Duplicate),
        ] {
            let vhosts = [Vhost {
                name: "a",
                routes,
                headers: &[],
                not_found: None,
            }];
            let ls = [Listener {
                vhosts: &vhosts,
                ..listener!(WsPolicy::NotTaken)
            }];
            let mut sl = slots(1);
            assert_eq!(
                Ss::new(&ls, &mut sl).err(),
                Some(NewError::Route {
                    listener: ListenerId::new(0),
                    vhost: 0,
                    route,
                    why
                })
            );
        }
    }

    #[test]
    fn a_guard_has_a_name() {
        let ls = [listener(
            &const {
                vhosts(
                    &const {
                        let [route] = routes(WsPolicy::NotTaken);
                        [Route {
                            guard: Some(""),
                            ..route
                        }]
                    },
                )
            },
        )];
        let mut sl = slots(1);
        assert_eq!(
            Ss::new(&ls, &mut sl).err(),
            Some(NewError::Route {
                listener: ListenerId::new(0),
                vhost: 0,
                route: 0,
                why: RouteError::NoGuardName
            })
        );
        let named = [guarded_listener!(WsPolicy::NotTaken)];
        assert!(Ss::new(&named, &mut sl).is_ok());
    }

    #[test]
    fn the_storage_is_checked() {
        let at = |why| NewError::Route {
            listener: ListenerId::new(0),
            vhost: 0,
            route: 0,
            why,
        };
        let ls = [listener!(WsPolicy::NotTaken)];
        let mut small: Slots = vec![Slot::new(storage(64, 0))];
        assert_eq!(
            Ss::new(&ls, &mut small).err(),
            Some(NewError::Slot {
                slot: 0,
                why: SlotError::Out
            })
        );
        let tls = [Listener {
            tls: Tls::Server {
                cert: "c.pem",
                key: "k.pem",
            },
            ..listener!(WsPolicy::NotTaken)
        }];
        let mut for_tls = slots(1);
        assert_eq!(
            Ss::new(&tls, &mut for_tls).err(),
            Some(NewError::Slot {
                slot: 0,
                why: SlotError::Net
            })
        );
        let deflate = [listener!(WsPolicy::Taken(WsServer {
            protocols: &ECHO,
            default: None,
            payload: Payload::Text,
            deflate: Deflate::Offered,
        }))];
        let mut for_deflate = slots(1);
        let want = if cfg!(feature = "pmd") {
            NewError::Slot {
                slot: 0,
                why: SlotError::Inflate,
            }
        } else {
            at(RouteError::DeflateNotBuilt)
        };
        assert_eq!(Ss::new(&deflate, &mut for_deflate).err(), Some(want));
    }

    #[test]
    fn a_transaction_over_is_told_with_its_status_and_what_it_took() {
        let ls = [listener!(WsPolicy::NotTaken)];
        let mut sl = slots(1);
        let mut ss = Ss::new(&ls, &mut sl).unwrap();
        let conn = ss.accepted(T0, ListenerId::new(0), None, None).unwrap();
        read(&mut ss, conn, b"GET /one HTTP/1.1\r\n\r\n");
        let seen = serve(&mut ss, true);
        let Some(Seen::Txn(stream, _)) = seen.first().cloned() else {
            panic!("{seen:?}");
        };
        // the answer went whole to the connection with the Tx: the end is
        // told at the next look, with what the answer took, before the
        // adapter has written any of it, as C logs when the transaction
        // is completed
        let sent = u64::try_from(OK.len()).unwrap();
        assert_eq!(
            seen.get(1..),
            Some(&[Seen::Tx, Seen::End(Some(200), sent)][..])
        );
        assert_eq!(written(&mut ss, conn), OK);
        // the next request's is its own, counted from its head
        read(&mut ss, conn, b"GET /two HTTP/1.1\r\n\r\n");
        assert_eq!(
            serve(&mut ss, true),
            [
                Seen::Txn(stream, b"/two".to_vec()),
                Seen::Tx,
                Seen::End(Some(200), sent)
            ]
        );
        assert_eq!(written(&mut ss, conn), OK);
        // a status page is an answer too, told once it has gone
        read(&mut ss, conn, b"GET /none HTTP/1.1\r\n\r\n");
        assert_eq!(serve(&mut ss, false).len(), 1);
        ss.status(T0, stream, 404).unwrap();
        let page = written(&mut ss, conn);
        assert!(page.starts_with(b"HTTP/1.1 404 Not Found\r\n"));
        assert_eq!(
            serve(&mut ss, false),
            [Seen::End(Some(404), u64::try_from(page.len()).unwrap())]
        );
    }

    #[test]
    fn a_connection_gone_with_a_request_open_tells_its_end_first() {
        let ls = [listener!(WsPolicy::NotTaken)];
        let mut sl = slots(1);
        let mut ss = Ss::new(&ls, &mut sl).unwrap();
        let conn = ss.accepted(T0, ListenerId::new(0), None, None).unwrap();
        read(&mut ss, conn, b"GET / HTTP/1.1\r\n\r\n");
        let Some(Seen::Txn(stream, _)) = serve(&mut ss, false).first().cloned() else {
            panic!("no request");
        };
        ss.hangup(T0, conn).unwrap();
        assert!(matches!(ss.want(T0, conn), Ok(Want::Release(_))));
        ss.released(T0, conn).unwrap();
        // unanswered: no status, nothing sent, as C logs 0
        assert_eq!(
            serve(&mut ss, true),
            [Seen::End(None, 0), Seen::Disconnected(stream)]
        );
        // and a stream destroyed first is told nothing
        let next = ss.accepted(T0, ListenerId::new(0), None, None).unwrap();
        read(&mut ss, next, b"GET / HTTP/1.1\r\n\r\n");
        let Some(Seen::Txn(destroyed, _)) = serve(&mut ss, false).first().cloned() else {
            panic!("no request");
        };
        ss.destroy(T0, destroyed).unwrap();
        drop(written(&mut ss, next));
        ss.hangup(T0, next).unwrap();
        assert!(matches!(ss.want(T0, next), Ok(Want::Release(_))));
        ss.released(T0, next).unwrap();
        assert_eq!(serve(&mut ss, true), []);
    }

    #[test]
    fn a_ws_connections_end_is_told_at_its_close_as_a_101() {
        let ls = [listener!(ws(Some(0)))];
        let mut sl = slots(1);
        let mut ss = Ss::new(&ls, &mut sl).unwrap();
        let conn = ss.accepted(T0, ListenerId::new(0), None, None).unwrap();
        read(
            &mut ss,
            conn,
            b"GET /chat HTTP/1.1\r\nHost: test\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\
              Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n",
        );
        let upgraded = serve(&mut ss, true);
        assert!(
            matches!(upgraded.first(), Some(Seen::Upgrade(..))),
            "{upgraded:?}"
        );
        let the_101 = written(&mut ss, conn);
        assert!(the_101.starts_with(b"HTTP/1.1 101"));
        // nothing is over while the connection carries ws
        assert_eq!(serve(&mut ss, true), []);
        // a masked text frame, "hi", echoed back unmasked: 4 bytes
        read(&mut ss, conn, &[0x81, 0x82, 1, 2, 3, 4, b'h' ^ 1, b'i' ^ 2]);
        let echoed = serve(&mut ss, true);
        assert!(
            echoed.iter().any(|s| matches!(s, Seen::Rx(..))),
            "{echoed:?}"
        );
        drop(written(&mut ss, conn));
        ss.hangup(T0, conn).unwrap();
        assert!(matches!(ss.want(T0, conn), Ok(Want::Release(_))));
        ss.released(T0, conn).unwrap();
        let closed = serve(&mut ss, true);
        let Some(Seen::End(Some(101), sent)) = closed.first() else {
            panic!("{closed:?}");
        };
        // the 101 and whatever frames went
        assert!(*sent >= u64::try_from(the_101.len()).unwrap(), "{sent}");
        assert!(matches!(closed.get(1), Some(Seen::Disconnected(_))));
    }

    #[test]
    fn the_access_log_line_is_cs_from_the_peer_to_the_user_agent() {
        let ls = [listener!(WsPolicy::NotTaken)];
        let mut sl = slots(1);
        let mut ss = Ss::new(&ls, &mut sl).unwrap();
        let peer: SocketAddr = "[::ffff:203.0.113.9]:4242".parse().unwrap();
        let conn = ss
            .accepted(T0, ListenerId::new(0), None, Some(peer))
            .unwrap();
        read(
            &mut ss,
            conn,
            b"GET /a%20b/../c?x=\"1\" HTTP/1.1\r\nHost: test\r\nReferer: https://x/\"q\"\r\n\
              User-Agent: ua \"q\" \x01\r\n\r\n",
        );
        let mut record = None;
        while let Some(ev) = ss.poll_event(T0) {
            if let Kind::ServerTxn(txn) = ev.kind {
                assert_eq!(txn.peer(), Some(peer));
                assert_eq!(txn.version(), crate::event::Version::Http11);
                // RFC 9110's date, in UTC; the path decoded and made safe
                // as the parser does, without its arguments; the peer's
                // fields sanitized, the v4-mapped address as v4
                record = Some(Record::of(&txn, 784_111_777));
            }
        }
        let record = record.unwrap();
        let mut out = [0u8; MAX_LINE];
        let n = record.line(
            Ended {
                status: Some(200),
                sent: 46,
            },
            &mut out,
        );
        assert_eq!(
            core::str::from_utf8(&out[..n]).unwrap(),
            "203.0.113.9 - - [06/Nov/1994:08:49:37 +0000] \"GET /c HTTP/1.1\" 200 46 \
             \"https://x/'q'\" \"ua 'q' _\"\n"
        );
        // unanswered, from nowhere, nothing known: still a whole line
        let m = record.line(
            Ended {
                status: None,
                sent: 0,
            },
            &mut out,
        );
        assert!(out[..m].ends_with(b"\" 0 0 \"https://x/'q'\" \"ua 'q' _\"\n"));
    }

    /// The access log record of the one request in `req`.
    fn access_record(req: &[u8], peer: Option<SocketAddr>) -> Record {
        let ls = [listener!(WsPolicy::NotTaken)];
        // a table and a read buffer with room for the longest of these
        // heads
        let mut st = storage(512, 0);
        st.h1.table = vec![0; 4096];
        st.bufs.rx = vec![0; 4096];
        let mut sl: Slots = vec![Slot::new(st)];
        let mut ss = Ss::new(&ls, &mut sl).unwrap();
        let conn = ss.accepted(T0, ListenerId::new(0), None, peer).unwrap();
        // as much as each read takes
        for piece in req.chunks(512) {
            read(&mut ss, conn, piece);
        }
        let mut record = None;
        while let Some(ev) = ss.poll_event(T0) {
            if let Kind::ServerTxn(txn) = ev.kind {
                record = Some(Record::of(&txn, 0));
            }
        }
        record.unwrap()
    }

    /// The access log line `record` comes to, checked to be one whole
    /// line whatever the peer sent: printable ASCII, every `\` the start
    /// of a whole escape, six quotes, the newline.
    fn access_line(record: &Record, sent: u64) -> alloc::string::String {
        let mut out = [0u8; MAX_LINE];
        let n = record.line(
            Ended {
                status: Some(200),
                sent,
            },
            &mut out,
        );
        let body = out[..n].strip_suffix(b"\n").unwrap();
        assert!(
            body.iter().all(|b| (0x20..0x7f).contains(b)),
            "{:?}",
            body.escape_ascii()
        );
        let line = core::str::from_utf8(body).unwrap();
        let mut rest = body;
        while let Some(i) = rest.iter().position(|b| *b == b'\\') {
            rest = match rest.get(i..).unwrap_or_default() {
                [_, b'\\', more @ ..] => more,
                [_, b'x', h, l, more @ ..] if h.is_ascii_hexdigit() && l.is_ascii_hexdigit() => {
                    more
                }
                _ => panic!("a part escape: {line}"),
            };
        }
        assert_eq!(line.matches('"').count(), 6, "{line}");
        line.into()
    }

    #[test]
    fn an_access_log_line_escapes_what_the_peer_sent() {
        let peer: SocketAddr = "[2001:db8::1]:4242".parse().unwrap();
        let record = access_record(
            b"GET /a%5cb%9b HTTP/1.1\r\nHost: test\r\nReferer: https://x/\\\r\n\
              User-Agent: ua \x9b \xc2\x9b \\\r\n\r\n",
            Some(peer),
        );
        // the path's decoded backslash and C1 byte, the referrer's and the
        // user agent's raw ones: none reaches the log as it came, and no
        // field's closing quote is escaped by the peer's backslash
        assert!(
            access_line(&record, 1).ends_with(
                r#""GET /a\\b\x9b HTTP/1.1" 200 1 "https://x/\\" "ua \x9b \xc2\x9b \\""#
            )
        );
        assert!(access_line(&record, 1).starts_with("2001:db8::1 - - ["));
    }

    #[test]
    fn an_access_log_line_keeps_its_request_and_shares_the_rest() {
        let long = |c: u8, n: usize| alloc::string::String::from_utf8(vec![c; n]).unwrap();
        // a path past C's 255 is cut, but the request line is whole, its
        // quote kept, however long the rest is
        let record = access_record(
            alloc::format!(
                "GET /{} HTTP/1.0\r\nReferer: {}\r\nUser-Agent: {}\r\n\r\n",
                long(b'p', 300),
                long(b'r', 900),
                long(b'u', 900)
            )
            .as_bytes(),
            None,
        );
        let cut = access_line(&record, u64::MAX);
        assert!(cut.starts_with(&alloc::format!(
            "- - - [01/Jan/1970:00:00:00 +0000] \"GET /{} HTTP/1.0\" 200 {} \"rrr",
            long(b'p', 254),
            u64::MAX
        )));
        // too long both: each is given half of the room
        let (r, u) = (cut.matches('r').count(), cut.matches('u').count());
        assert!(r.abs_diff(u) <= 1, "{r} {u}: {cut}");
        // a path of escapes is cut between them
        let escapes = access_record(
            alloc::format!("GET /{} HTTP/1.1\r\n\r\n", "%9b".repeat(100)).as_bytes(),
            None,
        );
        assert!(access_line(&escapes, 0).contains(&alloc::format!(
            "GET /{} HTTP/1.1\" 200 0 \"\" \"\"",
            r"\x9b".repeat(63)
        )));
        // as C's sweep: a 400 byte referrer and user agents of every
        // length, the referrer kept whole while the user agent needs less
        // than half of the room, and each cut fairly past that
        let mut room = None;
        for ul in (0..=700).step_by(7) {
            let swept = access_line(
                &access_record(
                    alloc::format!(
                        "GET / HTTP/1.1\r\nReferer: {}\r\nUser-Agent: {}\r\n\r\n",
                        long(b'r', 400),
                        long(b'u', ul)
                    )
                    .as_bytes(),
                    None,
                ),
                1,
            );
            assert!(swept.contains("\"GET / HTTP/1.1\" 200 1 \""), "{swept}");
            let (rs, us) = (swept.matches('r').count(), swept.matches('u').count());
            if rs == 400 && us == ul {
                continue;
            }
            // cut: the room is the same each time, and shared as C shares
            // it
            let both = rs.checked_add(us).unwrap();
            let all = *room.get_or_insert(both);
            assert_eq!(both, all, "{swept}");
            let half = all.checked_div(2).unwrap();
            assert_eq!(us, ul.min(all.checked_sub(rs).unwrap()), "{swept}");
            let fair = if ul < half {
                all.checked_sub(ul).unwrap()
            } else {
                half
            };
            assert_eq!(rs, fair, "{swept}");
        }
        assert!(room.is_some());
    }

    #[test]
    fn a_request_brought_by_the_bytes_that_ended_the_last_waits_for_its_end() {
        // the fuzzer's find: two POSTs whose bodies arrive together, the
        // first answered before its body is taken, so the bytes that end
        // its transaction also bring the second request
        let ls = [listener!(WsPolicy::NotTaken)];
        let mut sl = slots(1);
        let mut ss = Ss::new(&ls, &mut sl).unwrap();
        let conn = ss.accepted(T0, ListenerId::new(0), None, None).unwrap();
        read(
            &mut ss,
            conn,
            b"POST /p HTTP/1.1\r\nContent-Length: 5\r\n\r\n",
        );
        let Some(Seen::Txn(stream, _)) = serve(&mut ss, true).first().cloned() else {
            panic!("no request");
        };
        // answered whole, and over once its body is taken
        assert_eq!(written(&mut ss, conn), OK);
        read(
            &mut ss,
            conn,
            b"helloPOST /q HTTP/1.1\r\nContent-Length: 5\r\n\r\nhello",
        );
        let seen = serve(&mut ss, true);
        let sent = u64::try_from(OK.len()).unwrap();
        assert_eq!(seen.first(), Some(&Seen::End(Some(200), sent)), "{seen:?}");
        assert_eq!(seen.get(1), Some(&Seen::Txn(stream, b"/q".to_vec())));
        // the second is a transaction of its own, counted from its head
        assert!(seen.contains(&Seen::Tx), "{seen:?}");
        assert_eq!(written(&mut ss, conn), OK);
        let rest: Vec<Seen> = seen
            .into_iter()
            .skip(2)
            .chain(serve(&mut ss, true))
            .collect();
        assert_eq!(
            rest.iter().filter(|s| matches!(s, Seen::End(..))).count(),
            1,
            "{rest:?}"
        );
        assert!(rest.contains(&Seen::End(Some(200), sent)), "{rest:?}");
    }

    /// The server's accept for the key in `request`, as RFC 6455 has it.
    fn accept_for(request: &str) -> alloc::string::String {
        let (_, after) = request.split_once("Sec-WebSocket-Key: ").unwrap();
        let key = &after[..24];
        let mut hashed = npro_core::sha1::Sha1::new();
        hashed.update(key.as_bytes());
        hashed.update(b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11");
        let digest = hashed.finish();
        let mut out = [0u8; 28];
        npro_core::base64::encode(&digest, &mut out).unwrap();
        alloc::string::String::from_utf8(out.to_vec()).unwrap()
    }

    #[test]
    fn a_stream_connects_out_for_ws_and_exchanges_messages() {
        let ls = [listener!(WsPolicy::NotTaken)];
        let mut sl = slots(1);
        let mut ss = Ss::new(&ls, &mut sl).unwrap();
        let stream = ss
            .connect_ws(
                "unix:/dist",
                None,
                b"dist.example",
                b"/",
                Some(b"lws-cert-dist-server"),
                Payload::Text,
                SeededRandom::new(7),
                Vec::new(),
            )
            .unwrap();
        let (conn, c) = ss.next_connect().unwrap();
        assert_eq!((c.address, c.tls, c.identity), ("unix:/dist", None, None));
        ss.connected(T0, conn, None).unwrap();
        let request = alloc::string::String::from_utf8(written(&mut ss, conn)).unwrap();
        assert!(request.starts_with("GET / HTTP/1.1\r\n"), "{request}");
        assert!(request.contains("Host: dist.example\r\n"), "{request}");
        assert!(
            request.contains("Origin: http://dist.example\r\n"),
            "{request}"
        );
        assert!(
            request.contains("Upgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: "),
            "{request}"
        );
        assert!(
            request.contains(
                "Sec-WebSocket-Protocol: lws-cert-dist-server\r\nSec-WebSocket-Version: 13\r\n"
            ),
            "{request}"
        );
        let accept = accept_for(&request);
        read(
            &mut ss,
            conn,
            alloc::format!(
                "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\
                 Sec-WebSocket-Accept: {accept}\r\nSec-WebSocket-Protocol: lws-cert-dist-server\r\n\r\n"
            )
            .as_bytes(),
        );
        assert_eq!(
            serve(&mut ss, true),
            [Seen::Upgrade(
                b"lws-cert-dist-server".to_vec(),
                "client".into()
            )]
        );
        // a message sent: masked, as a client's are
        ss.request_tx_len(stream, 2).unwrap();
        assert_eq!(serve(&mut ss, true), [Seen::Tx]);
        let frame = written(&mut ss, conn);
        assert_eq!(frame.len(), 8, "{}", frame.escape_ascii());
        assert_eq!((frame[0], frame[1]), (0x81, 0x82));
        let mask = &frame[2..6];
        assert_eq!([frame[6] ^ mask[0], frame[7] ^ mask[1]], *b"ok");
        // and one received, unmasked, as a server's are
        read(&mut ss, conn, &[0x81, 2, b'h', b'i']);
        assert_eq!(serve(&mut ss, true), [Seen::Rx(b"hi".to_vec(), End::Last)]);
    }

    #[test]
    fn a_ws_connect_the_server_will_not_switch_is_refused_and_dropped() {
        let ls = [listener!(WsPolicy::NotTaken)];
        let mut sl = slots(1);
        let mut ss = Ss::new(&ls, &mut sl).unwrap();
        let stream = ss
            .connect_ws(
                "unix:/dist",
                None,
                b"dist.example",
                b"/",
                None,
                Payload::Text,
                SeededRandom::new(7),
                Vec::new(),
            )
            .unwrap();
        let (conn, _) = ss.next_connect().unwrap();
        ss.connected(T0, conn, None).unwrap();
        drop(written(&mut ss, conn));
        read(
            &mut ss,
            conn,
            b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n",
        );
        assert_eq!(serve(&mut ss, true), [Seen::NotUpgraded(403)]);
        // dropped at the next look: the adapter is asked to release it,
        // and the stream is told it is gone
        assert_eq!(serve(&mut ss, true), []);
        assert!(matches!(ss.want(T0, conn), Ok(Want::Release(_))));
        ss.released(T0, conn).unwrap();
        assert_eq!(serve(&mut ss, true), [Seen::Disconnected(stream)]);
        // a 101 whose accept is wrong is no better
        let stream2 = ss
            .connect_ws(
                "unix:/dist",
                None,
                b"dist.example",
                b"/",
                None,
                Payload::Text,
                SeededRandom::new(8),
                Vec::new(),
            )
            .unwrap();
        let (conn2, _) = ss.next_connect().unwrap();
        ss.connected(T0, conn2, None).unwrap();
        drop(written(&mut ss, conn2));
        read(
            &mut ss,
            conn2,
            b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\
              Sec-WebSocket-Accept: AAAAAAAAAAAAAAAAAAAAAAAAAAA=\r\n\r\n",
        );
        assert_eq!(serve(&mut ss, true), [Seen::NotUpgraded(101)]);
        assert_eq!(serve(&mut ss, true), []);
        assert!(matches!(ss.want(T0, conn2), Ok(Want::Release(_))));
        ss.released(T0, conn2).unwrap();
        assert_eq!(serve(&mut ss, true), [Seen::Disconnected(stream2)]);
    }

    #[test]
    fn a_connect_asks_for_its_tls_by_server_name_and_identity() {
        let ls = [listener!(WsPolicy::NotTaken)];
        let mut sl: Slots = (0..1).map(|_| Slot::new(storage(512, 64))).collect();
        let mut ss = Ss::new(&ls, &mut sl).unwrap();
        let stream = ss
            .connect(
                "dist.example:443",
                Some(ClientTls {
                    server_name: "dist.example",
                    identity: Some("npro.rs"),
                }),
                get_x(),
                Vec::new(),
            )
            .unwrap();
        let (conn, c) = ss.next_connect().unwrap();
        assert_eq!(
            (c.address, c.tls, c.identity),
            ("dist.example:443", Some("dist.example"), Some("npro.rs"))
        );
        // made without the tls asked for: not taken, and the slot is lost
        // rather than carry a connection with the wrong security
        assert_eq!(ss.connected(T0, conn, None), Err(Gone));
        assert_eq!(serve(&mut ss, true), []);
        assert!(ss.user(stream).is_ok());
        let long = alloc::string::String::from_utf8(vec![b'i'; MAX_NAME + 1]).unwrap();
        assert_eq!(
            ss.connect(
                "x:1",
                Some(ClientTls {
                    server_name: "x",
                    identity: Some(&long),
                }),
                get_x(),
                Vec::new(),
            )
            .err(),
            Some(ConnectError::AddressTooLong)
        );
    }

    #[test]
    fn a_ws_stream_closes_with_a_code_and_reason() {
        let ls = [listener!(ws(None))];
        let mut sl = slots(1);
        let mut ss = Ss::new(&ls, &mut sl).unwrap();
        let conn = ss.accepted(T0, ListenerId::new(0), None, None).unwrap();
        let stream = StreamId {
            slot: 0,
            generation: 0,
        };
        // not before it is ws
        assert_eq!(ss.close(T0, stream, 1001, b"bye"), Err(CallError::Protocol));
        read(&mut ss, conn, UPGRADE);
        serve(&mut ss, true);
        drop(written(&mut ss, conn));
        ss.close(T0, stream, 1001, b"bye").unwrap();
        assert_eq!(written(&mut ss, conn), b"\x88\x05\x03\xe9bye");
        // the peer's answer ends it, which is not a close of its own to
        // tell: the stream is told once the connection is released
        read(&mut ss, conn, b"\x88\x82\0\0\0\0\x03\xe9");
        assert_eq!(serve(&mut ss, true), []);
        // closed in good order: our FIN, the peer's, and the release
        assert!(matches!(ss.want(T0, conn), Ok(Want::HalfClose)));
        ss.half_closed(T0, conn).unwrap();
        read(&mut ss, conn, b"");
        assert!(matches!(ss.want(T0, conn), Ok(Want::Release(_))));
        ss.released(T0, conn).unwrap();
        assert!(matches!(
            serve(&mut ss, true)[..],
            [Seen::End(Some(101), _), Seen::Disconnected(s)] if s == stream
        ));
    }

    /// The streams of h2 connections, each a child slot's.
    mod h2 {
        use super::*;
        use npro_h2::frame::{ErrorCode, Flags, FrameType, write_frame};
        use npro_h2::hpack::Encoder;
        use npro_h2::server::Config as H2Config;
        use npro_h2::settings::{Id, Settings};

        /// The dynamic table the slots afford: C's stock is 64 KiB.
        const TABLE: usize = 4096;

        /// C's stock h2 configuration, with a table the slots afford.
        fn config() -> H2Config {
            let mut s = Settings::STOCK;
            s.set(Id::HeaderTableSize, u32::try_from(TABLE).unwrap());
            H2Config::new().with_settings(s).unwrap()
        }

        fn h2_slots(n: usize) -> Slots {
            (0..n)
                .map(|_| {
                    let mut c = storage(512, 0);
                    c.h2 = vec![0; TABLE];
                    Slot::new(c)
                })
                .collect()
        }

        fn listener_h2(h2: H2) -> Listener<'static> {
            Listener {
                h2,
                ..listener!(WsPolicy::NotTaken)
            }
        }

        const PREFACE: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";

        fn frame(kind: FrameType, flags: Flags, sid: u32, payload: &[u8]) -> Vec<u8> {
            let mut out = vec![0u8; payload.len().checked_add(9).unwrap()];
            let n = write_frame(&mut out, kind, flags, Sid::new(sid).unwrap(), payload).unwrap();
            out.truncate(n);
            out
        }

        /// The peer's SETTINGS, with `entries`.
        fn settings(entries: &[u8]) -> Vec<u8> {
            frame(FrameType::Settings, Flags::NONE, 0, entries)
        }

        /// A request's block, literal without indexing.
        fn block(method: &[u8], path: &[u8], fields: &[(&[u8], &[u8])]) -> Vec<u8> {
            let mut buf = vec![0u8; 512];
            let mut e = Encoder::new(&mut buf);
            e.header(b":method", method).unwrap();
            e.header(b":scheme", b"http").unwrap();
            e.header(b":path", path).unwrap();
            e.header(b":authority", b"test").unwrap();
            for (n, v) in fields {
                e.header(n, v).unwrap();
            }
            let n = e.len();
            buf.truncate(n);
            buf
        }

        /// A GET for `path` on `sid`, whole.
        fn get(sid: u32, path: &[u8]) -> Vec<u8> {
            frame(
                FrameType::Headers,
                Flags::END_HEADERS | Flags::END_STREAM,
                sid,
                &block(b"GET", path, &[]),
            )
        }

        /// A POST on `sid` whose body is still to come.
        fn post(sid: u32) -> Vec<u8> {
            frame(
                FrameType::Headers,
                Flags::END_HEADERS,
                sid,
                &block(b"POST", b"/", &[(b"content-length", b"2")]),
            )
        }

        /// A `WINDOW_UPDATE` on `sid` with `credit`.
        fn window(sid: u32, credit: u32) -> Vec<u8> {
            frame(
                FrameType::WindowUpdate,
                Flags::NONE,
                sid,
                &credit.to_be_bytes(),
            )
        }

        /// The peer's preface, empty SETTINGS and a GET for `path` on 1.
        fn preface_and_get(path: &[u8]) -> Vec<u8> {
            [PREFACE, &settings(&[]), &get(1, path)].concat()
        }

        /// A frame as written: type, flags, sid, payload.
        type Wire = (u8, u8, u32, Vec<u8>);

        /// The frames in `bytes`, after `skip` bytes of anything else.
        fn frames(bytes: &[u8], skip: usize) -> Vec<Wire> {
            let mut out = Vec::new();
            let mut rest = &bytes[skip..];
            while let Some((head, after)) = rest.split_first_chunk::<9>() {
                let len =
                    usize::from(head[2]) | usize::from(head[1]) << 8 | usize::from(head[0]) << 16;
                let stream = u32::from_be_bytes([head[5], head[6], head[7], head[8]]);
                let (payload, next) = after.split_at(len);
                out.push((head[3], head[4], stream, payload.to_vec()));
                rest = next;
            }
            assert!(rest.is_empty(), "a partial frame");
            out
        }

        /// What the connection wrote for stream `sid`: its HEADERS and
        /// DATA, as the stream counts what it took.
        fn sent_on(f: &[Wire], sid: u32) -> u64 {
            f.iter()
                .filter(|w| w.2 == sid && (w.0 == 0 || w.0 == 1))
                .map(|w| u64::try_from(w.3.len().checked_add(9).unwrap()).unwrap())
                .sum()
        }

        #[test]
        fn a_stream_the_peer_opens_is_a_child_slots_answered_and_let_go() {
            let ls = [listener_h2(H2::PriorKnowledge(config()))];
            let mut sl = h2_slots(2);
            let mut ss = Ss::new(&ls, &mut sl).unwrap();
            let conn = ss.accepted(T0, ListenerId::new(0), None, None).unwrap();
            read(&mut ss, conn, &preface_and_get(b"/one"));
            let seen = serve(&mut ss, true);
            let Some(Seen::Txn(stream, path)) = seen.first().cloned() else {
                panic!("{seen:?}");
            };
            // the stream is the other slot's: the connection's slot is no
            // stream's
            assert_eq!((path, stream.slot), (b"/one".to_vec(), 1));
            let f = frames(&written(&mut ss, conn), 0);
            // our SETTINGS and ACK, the window grants, then the stream's
            // HEADERS and the DATA ending it
            assert_eq!((f[0].0, f[1].0), (4, 4));
            assert_eq!(
                f.last().map(|w| (w.0, w.1, w.2, &w.3[..])),
                Some((0, 1, 1, &b"ok"[..]))
            );
            // answered whole, the stream is over: told its end, with
            // what it took, and that it is gone
            assert_eq!(
                seen.get(1..),
                Some(
                    &[
                        Seen::Tx,
                        Seen::End(Some(200), sent_on(&f, 1)),
                        Seen::Disconnected(stream)
                    ][..]
                )
            );
            assert!(ss.user(stream).is_err());
            // the connection stays, and the next stream takes the slot
            // again, as a stream of its own
            read(&mut ss, conn, &get(3, b"/two"));
            let more = serve(&mut ss, true);
            let Some(Seen::Txn(next, two)) = more.first().cloned() else {
                panic!("{more:?}");
            };
            assert_eq!((two, next.slot), (b"/two".to_vec(), 1));
            assert_ne!(next.generation, stream.generation);
            assert!(matches!(ss.want(T0, conn), Ok(Want::Io(_))));
        }

        #[test]
        fn a_stream_opened_with_no_slot_free_is_refused() {
            let ls = [listener_h2(H2::PriorKnowledge(config()))];
            let mut sl = h2_slots(1);
            let mut ss = Ss::new(&ls, &mut sl).unwrap();
            let conn = ss.accepted(T0, ListenerId::new(0), None, None).unwrap();
            read(&mut ss, conn, &preface_and_get(b"/one"));
            assert_eq!(serve(&mut ss, true), []);
            let f = frames(&written(&mut ss, conn), 0);
            let rst = ErrorCode::RefusedStream.to_u32().to_be_bytes().to_vec();
            assert!(f.contains(&(3, 0, 1, rst)), "{f:?}");
            // the connection goes on: a slot freed takes the next
            assert!(matches!(ss.want(T0, conn), Ok(Want::Io(_))));
        }

        const H2C: &[u8] =
            b"GET /h2c HTTP/1.1\r\nHost: test\r\nConnection: Upgrade, HTTP2-Settings\r\n\
                             Upgrade: h2c\r\nHTTP2-Settings: AAMAAABk\r\n\r\n";

        #[test]
        fn an_h2c_upgrade_makes_the_request_stream_1_of_a_child_slot() {
            let ls = [listener_h2(H2::Negotiated(config()))];
            let mut sl = h2_slots(2);
            let mut ss = Ss::new(&ls, &mut sl).unwrap();
            let conn = ss.accepted(T0, ListenerId::new(0), None, None).unwrap();
            read(&mut ss, conn, H2C);
            // the request waits for the h2 connection to be established
            assert_eq!(serve(&mut ss, true), []);
            // C's 101, and nothing more until the peer's preface
            assert_eq!(
                written(&mut ss, conn),
                b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: h2c\r\n\r\n"
            );
            read(&mut ss, conn, &[PREFACE, &settings(&[])].concat());
            // the request is told once our SETTINGS ACK has gone, as C
            // handles it then
            assert_eq!(serve(&mut ss, true), []);
            let dance = frames(&written(&mut ss, conn), 0);
            assert_eq!((dance[0].0, dance[1].0, dance[1].1), (4, 4, 1));
            let seen = serve(&mut ss, true);
            let Some(Seen::Txn(stream, path)) = seen.first().cloned() else {
                panic!("{seen:?}");
            };
            assert_eq!((path, stream.slot), (b"/h2c".to_vec(), 1));
            let f = frames(&written(&mut ss, conn), 0);
            assert_eq!(
                f.last().map(|w| (w.0, w.1, w.2, &w.3[..])),
                Some((0, 1, 1, &b"ok"[..]))
            );
            assert_eq!(
                seen.get(1..),
                Some(
                    &[
                        Seen::Tx,
                        Seen::End(Some(200), sent_on(&f, 1)),
                        Seen::Disconnected(stream)
                    ][..]
                )
            );
            // the connection goes on with the peer's streams
            read(&mut ss, conn, &get(3, b"/three"));
            assert!(matches!(
                serve(&mut ss, true).first(),
                Some(Seen::Txn(s, p)) if p == b"/three" && s.slot == 1
            ));
            drop(written(&mut ss, conn));
            // released, the request's storage is back with its
            // connection: the slot carries the next
            ss.hangup(T0, conn).unwrap();
            assert!(matches!(ss.want(T0, conn), Ok(Want::Release(_))));
            ss.released(T0, conn).unwrap();
            assert!(ss.accepted(T0, ListenerId::new(0), None, None).is_ok());
            assert!(ss.accepted(T0, ListenerId::new(0), None, None).is_ok());
        }

        #[test]
        fn each_of_a_requests_cookies_is_given_on_h2() {
            let ls = [listener_h2(H2::PriorKnowledge(config()))];
            let mut sl = h2_slots(2);
            let mut ss = Ss::new(&ls, &mut sl).unwrap();
            let conn = ss.accepted(T0, ListenerId::new(0), None, None).unwrap();
            // a cookie to a field, as browsers send them (RFC 9113 8.2.3)
            let request = frame(
                FrameType::Headers,
                Flags::END_HEADERS | Flags::END_STREAM,
                1,
                &block(b"GET", b"/", &[(b"cookie", b"a=1"), (b"cookie", b"b=2")]),
            );
            read(&mut ss, conn, &[PREFACE, &settings(&[]), &request].concat());
            let ev = ss.poll_event(T0).unwrap();
            let Kind::ServerTxn(t) = &ev.kind else {
                panic!("{:?}", ev.kind);
            };
            assert_eq!(
                t.values(b"cookie").collect::<Vec<_>>(),
                [&b"a=1"[..], b"b=2"]
            );
            assert_eq!(t.header(b"cookie"), Some(&b"a=1"[..]));
        }

        /// A request for ws on `sid`, RFC 8441's: its stream stays open.
        fn connect_ws(sid: u32, fields: &[(&[u8], &[u8])]) -> Vec<u8> {
            let mut all: Vec<(&[u8], &[u8])> = vec![(b":protocol", b"websocket")];
            all.extend_from_slice(fields);
            all.push((b"sec-websocket-version", b"13"));
            frame(
                FrameType::Headers,
                Flags::END_HEADERS,
                sid,
                &block(b"CONNECT", b"/chat", &all),
            )
        }

        #[test]
        fn ws_on_a_guarded_route_waits_for_its_stream_on_h2_too() {
            let ls = [Listener {
                h2: H2::PriorKnowledge(config()),
                ..guarded_listener!(ws(None))
            }];
            let mut sl = h2_slots(4);
            let mut ss = Ss::new(&ls, &mut sl).unwrap();
            let conn = ss.accepted(T0, ListenerId::new(0), None, None).unwrap();
            let echo: &[(&[u8], &[u8])] = &[(b"sec-websocket-protocol", b"echo")];
            read(&mut ss, conn, &[PREFACE, &settings(&[])].concat());
            assert_eq!(serve(&mut ss, true), []);
            drop(written(&mut ss, conn));
            // one passed, one refused, one that names no subprotocol
            let mut streams = Vec::new();
            for (sid, fields) in [(1, echo), (3, echo), (5, &[][..])] {
                read(&mut ss, conn, &connect_ws(sid, fields));
                let (stream, asks, guard) = asked(&mut ss);
                assert!(asks && guard == Some("login"), "{sid}");
                streams.push(stream);
            }
            // none is answered yet
            let before = frames(&written(&mut ss, conn), 0);
            assert!(before.iter().all(|w| w.0 != 1), "{before:?}");
            assert_eq!(ss.upgrade(T0, streams[0]), Ok(&b"echo"[..]));
            assert_eq!(ss.upgrade(T0, streams[0]), Err(UpgradeError::NotAsked));
            ss.status(T0, streams[1], 401).unwrap();
            assert_eq!(ss.upgrade(T0, streams[1]), Err(UpgradeError::NotAsked));
            assert_eq!(
                ss.upgrade(T0, streams[2]),
                Err(UpgradeError::Refused(Refusal::Status(400)))
            );
            let f = frames(&written(&mut ss, conn), 0);
            // each answered with its status, a literal in its block
            let answered = |sid: u32, status: &[u8]| {
                f.iter()
                    .any(|w| w.0 == 1 && w.2 == sid && w.3.windows(3).any(|at| at == status))
            };
            assert!(answered(1, b"200"), "{f:?}");
            assert!(answered(3, b"401"), "{f:?}");
            assert!(answered(5, b"400"), "{f:?}");
            // the one taken carries messages: a masked "Hi" in DATA
            read(
                &mut ss,
                conn,
                &frame(FrameType::Data, Flags::NONE, 1, b"\x81\x82\0\0\0\0Hi"),
            );
            assert!(serve(&mut ss, true).contains(&Seen::Rx(b"Hi".to_vec(), End::Last)),);
        }

        #[test]
        fn an_h2c_upgrade_after_a_keep_alive_transaction_tells_the_stream_it_is_gone() {
            const ONE: &[u8] = b"GET /one HTTP/1.1\r\nHost: test\r\n\r\n";
            let ls = [listener_h2(H2::Negotiated(config()))];
            // one by one, and both in the same bytes, the upgrade waiting
            // for the first transaction's end
            for pieces in [&[ONE, H2C][..], &[&[ONE, H2C].concat()[..]][..]] {
                let mut sl = h2_slots(2);
                let mut ss = Ss::new(&ls, &mut sl).unwrap();
                let conn = ss.accepted(T0, ListenerId::new(0), None, None).unwrap();
                let mut seen = Vec::new();
                for piece in pieces {
                    read(&mut ss, conn, piece);
                    seen.extend(serve(&mut ss, true));
                }
                let Some(Seen::Txn(stream, path)) = seen.first().cloned() else {
                    panic!("{seen:?}");
                };
                assert_eq!((path, stream.slot), (b"/one".to_vec(), 0));
                // the first transaction over, the stream is moved off the
                // connection, which is h2 now, and told so
                assert!(
                    matches!(
                        seen.get(1..),
                        Some([Seen::Tx, Seen::End(Some(200), _), Seen::Disconnected(s)])
                            if *s == stream
                    ),
                    "{seen:?}"
                );
                assert!(ss.user(stream).is_err());
                assert!(written(&mut ss, conn).ends_with(
                    b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: h2c\r\n\r\n"
                ));
                // the upgrade's request is stream 1, a stream of its own
                read(&mut ss, conn, &[PREFACE, &settings(&[])].concat());
                assert_eq!(serve(&mut ss, true), []);
                drop(written(&mut ss, conn));
                let more = serve(&mut ss, true);
                assert!(
                    matches!(more.first(), Some(Seen::Txn(s, p)) if p == b"/h2c" && s.slot == 1),
                    "{more:?}"
                );
            }
        }

        #[test]
        fn an_h2c_upgrade_with_no_slot_free_is_served_as_h1() {
            let ls = [listener_h2(H2::Negotiated(config()))];
            let mut sl = h2_slots(1);
            let mut ss = Ss::new(&ls, &mut sl).unwrap();
            let conn = ss.accepted(T0, ListenerId::new(0), None, None).unwrap();
            read(&mut ss, conn, H2C);
            let seen = serve(&mut ss, true);
            assert!(matches!(
                seen.first(),
                Some(Seen::Txn(s, p)) if p == b"/h2c" && s.slot == 0
            ));
            assert!(written(&mut ss, conn).starts_with(b"HTTP/1.1 200 OK\r\n"));
            // and a listener not taking h2 serves it so too
            let off = [listener_h2(H2::Off)];
            let mut two = h2_slots(2);
            let mut plain = Ss::new(&off, &mut two).unwrap();
            let h1 = plain.accepted(T0, ListenerId::new(0), None, None).unwrap();
            read(&mut plain, h1, H2C);
            assert!(matches!(
                serve(&mut plain, true).first(),
                Some(Seen::Txn(s, p)) if p == b"/h2c" && s.slot == 0
            ));
        }

        #[test]
        fn a_connection_released_tells_its_streams_and_frees_their_slots() {
            let ls = [listener_h2(H2::PriorKnowledge(config()))];
            let mut sl = h2_slots(2);
            let mut ss = Ss::new(&ls, &mut sl).unwrap();
            let conn = ss.accepted(T0, ListenerId::new(0), None, None).unwrap();
            read(&mut ss, conn, &[PREFACE, &settings(&[]), &post(1)].concat());
            let seen = serve(&mut ss, false);
            let Some(Seen::Txn(stream, _)) = seen.first().cloned() else {
                panic!("{seen:?}");
            };
            assert_eq!(seen.len(), 1);
            ss.hangup(T0, conn).unwrap();
            assert!(matches!(ss.want(T0, conn), Ok(Want::Release(_))));
            ss.released(T0, conn).unwrap();
            // unanswered: no status, nothing sent for it
            assert_eq!(
                serve(&mut ss, true),
                [Seen::End(None, 0), Seen::Disconnected(stream)]
            );
            assert!(ss.accepted(T0, ListenerId::new(0), None, None).is_ok());
            assert!(ss.accepted(T0, ListenerId::new(0), None, None).is_ok());
        }

        #[test]
        fn a_destroyed_stream_is_reset_and_its_slot_freed_once_that_went() {
            let ls = [listener_h2(H2::PriorKnowledge(config()))];
            let mut sl = h2_slots(2);
            let mut ss = Ss::new(&ls, &mut sl).unwrap();
            let conn = ss.accepted(T0, ListenerId::new(0), None, None).unwrap();
            read(&mut ss, conn, &[PREFACE, &settings(&[]), &post(1)].concat());
            let Some(Seen::Txn(stream, _)) = serve(&mut ss, false).first().cloned() else {
                panic!("no request");
            };
            ss.destroy(T0, stream).unwrap();
            assert!(ss.user(stream).is_err());
            let f = frames(&written(&mut ss, conn), 0);
            let rst = ErrorCode::Cancel.to_u32().to_be_bytes().to_vec();
            assert!(f.contains(&(3, 0, 1, rst)), "{f:?}");
            // nothing told; the slot carries the next stream
            assert_eq!(serve(&mut ss, true), []);
            read(&mut ss, conn, &get(3, b"/next"));
            assert!(matches!(
                serve(&mut ss, true).first(),
                Some(Seen::Txn(s, p)) if p == b"/next" && s.slot == 1
            ));
        }

        #[test]
        fn a_held_child_holds_the_connections_reads() {
            let ls = [listener_h2(H2::PriorKnowledge(config()))];
            let mut sl = h2_slots(3);
            let mut ss = Ss::new(&ls, &mut sl).unwrap();
            let conn = ss.accepted(T0, ListenerId::new(0), None, None).unwrap();
            read(
                &mut ss,
                conn,
                &[PREFACE, &settings(&[]), &post(1), &get(3, b"/two")].concat(),
            );
            let Some(ev) = ss.poll_event(T0) else {
                panic!("no request");
            };
            let (one, is_request) = (ev.stream, matches!(ev.kind, Kind::ServerTxn(_)));
            assert!(is_request);
            // held, the second stream's request stays in the connection
            ss.flow(one, Flow::Held).unwrap();
            assert_eq!(serve(&mut ss, false), []);
            assert_eq!(serve(&mut ss, false), []);
            ss.flow(one, Flow::Given).unwrap();
            assert!(matches!(
                serve(&mut ss, false).first(),
                Some(Seen::Txn(s, p)) if p == b"/two" && *s != one
            ));
        }

        #[test]
        fn a_child_is_asked_to_write_only_once_it_has_credit() {
            let ls = [listener_h2(H2::PriorKnowledge(config()))];
            let mut sl = h2_slots(2);
            let mut ss = Ss::new(&ls, &mut sl).unwrap();
            let conn = ss.accepted(T0, ListenerId::new(0), None, None).unwrap();
            // the peer's INITIAL_WINDOW_SIZE is 0: nothing may go on a
            // stream until it grants a window
            read(
                &mut ss,
                conn,
                &[PREFACE, &settings(&[0, 4, 0, 0, 0, 0]), &get(1, b"/")].concat(),
            );
            let seen = serve(&mut ss, true);
            let Some(Seen::Txn(stream, _)) = seen.first().cloned() else {
                panic!("{seen:?}");
            };
            // answered, and asking to write, but not asked: no credit
            assert_eq!(seen.len(), 1);
            let head = frames(&written(&mut ss, conn), 0);
            assert!(head.iter().any(|w| w.0 == 1 && w.2 == 1));
            assert!(!head.iter().any(|w| w.0 == 0));
            assert_eq!(serve(&mut ss, true), []);
            // the window comes: the stream is asked, and the DATA goes
            read(&mut ss, conn, &window(1, 10));
            let after = serve(&mut ss, true);
            let f = frames(&written(&mut ss, conn), 0);
            assert_eq!(
                f.last().map(|w| (w.0, w.1, w.2, &w.3[..])),
                Some((0, 1, 1, &b"ok"[..]))
            );
            assert_eq!(
                after,
                [
                    Seen::Tx,
                    Seen::End(Some(200), sent_on(&head, 1) + sent_on(&f, 1)),
                    Seen::Disconnected(stream)
                ]
            );
        }

        #[test]
        fn streams_asking_to_write_take_turns() {
            let ls = [listener_h2(H2::PriorKnowledge(config()))];
            let mut sl = h2_slots(3);
            let mut ss = Ss::new(&ls, &mut sl).unwrap();
            let conn = ss.accepted(T0, ListenerId::new(0), None, None).unwrap();
            read(
                &mut ss,
                conn,
                &[&preface_and_get(b"/one")[..], &get(3, b"/two")].concat(),
            );
            // both requests are told, and held; then each is answered
            // with 6 bytes, and both ask to write before either is given
            // a chance
            let told = serve(&mut ss, false);
            let streams: Vec<StreamId> = told
                .iter()
                .filter_map(|t| match t {
                    Seen::Txn(stream, _) => Some(*stream),
                    Seen::Upgrade(..)
                    | Seen::Refused(_)
                    | Seen::Rx(..)
                    | Seen::Tx
                    | Seen::Pong
                    | Seen::PeerClose(_)
                    | Seen::End(..)
                    | Seen::NotUpgraded(_)
                    | Seen::Disconnected(_) => None,
                })
                .collect();
            assert_eq!((streams.len(), told.len()), (2, 2), "{told:?}");
            for s in &streams {
                ss.respond(
                    *s,
                    Response {
                        status: 200,
                        content_type: None,
                        content_length: Some(6),
                        headers: &[],
                    },
                )
                .unwrap();
                ss.request_tx(*s).unwrap();
            }
            // each chance to write is filled with 2 of the 6, so each
            // stream takes three; they alternate, the stream given a
            // chance going to the back, rather than the first slot's
            // stream going on while it can
            let mut left = [6usize; 2];
            let mut ends = Vec::new();
            while let Some(ev) = ss.poll_event(T0) {
                let stream = ev.stream;
                let which = streams.iter().position(|s| *s == stream).unwrap();
                match ev.kind {
                    Kind::Tx(t) => {
                        let last = left[which] == 2;
                        let mut given = false;
                        t.fill(|buf| {
                            if given {
                                return Filled::More(0);
                            }
                            given = true;
                            buf[..2].copy_from_slice(b"ab");
                            if last {
                                Filled::Last(2)
                            } else {
                                Filled::More(2)
                            }
                        });
                        left[which] -= 2;
                    }
                    Kind::ServerTxnEnd(e) => ends.push((which, e.status)),
                    Kind::Disconnected => {}
                    Kind::ServerTxn(_)
                    | Kind::ServerUpgrade { .. }
                    | Kind::ClientUpgraded { .. }
                    | Kind::NotUpgraded { .. }
                    | Kind::UpgradeRefused(_)
                    | Kind::Rx { .. }
                    | Kind::Pong
                    | Kind::PeerClose { .. }
                    | Kind::Response(_)
                    | Kind::ConnectFailed => panic!("unexpected"),
                }
            }
            let data: Vec<u32> = frames(&written(&mut ss, conn), 0)
                .iter()
                .filter(|w| w.0 == 0)
                .map(|w| w.2)
                .collect();
            assert_eq!(data, [1, 3, 1, 3, 1, 3]);
            assert_eq!(left, [0, 0]);
            ends.sort_unstable();
            assert_eq!(ends, [(0, Some(200)), (1, Some(200))]);
        }

        #[test]
        fn the_h2_policy_and_storage_are_checked() {
            let tls = [Listener {
                tls: Tls::Server {
                    cert: "c.pem",
                    key: "k.pem",
                },
                ..listener_h2(H2::PriorKnowledge(config()))
            }];
            let mut sl = h2_slots(1);
            assert_eq!(
                Ss::new(&tls, &mut sl).err(),
                Some(NewError::Listener {
                    listener: ListenerId::new(0),
                    why: ListenerError::PriorKnowledgeOverTls
                })
            );
            let differ = [
                listener_h2(H2::Negotiated(config())),
                listener_h2(H2::Negotiated(H2Config::new())),
            ];
            assert_eq!(
                Ss::new(&differ, &mut sl).err(),
                Some(NewError::Listener {
                    listener: ListenerId::new(1),
                    why: ListenerError::H2TableSize
                })
            );
            let ls = [listener_h2(H2::Negotiated(config()))];
            let mut short = slots(1);
            assert_eq!(
                Ss::new(&ls, &mut short).err(),
                Some(NewError::Slot {
                    slot: 0,
                    why: SlotError::H2Table
                })
            );
            assert!(Ss::new(&ls, &mut sl).is_ok());
        }
    }
}
