//! The ss-server target: npro-ss' server streams, driven every which way.

use core::time::Duration;

use npro_core::random::SeededRandom;
use npro_core::time::Instant;
use npro_h1::client::{Connection, Request, RequestBody, Scheme};
use npro_h1::server::Config;
use npro_h2::server::Config as H2Config;
use npro_h2::settings::{Id, Settings};
use npro_io::driver::{Buffers, NetBuffers, Want};
use npro_io::tls::NoTls;
use npro_ss::access::{MAX_LINE, Record};
use npro_ss::event::{End, Ended, Filled, Kind, Resp, Response, Tx, Txn};
use npro_ss::id::{ConnId, ListenerId, StreamId};
use npro_ss::policy::{Deflate, H2, Listener, Match, Payload, Route, Tls, Vhost, Ws, WsServer};
use npro_ss::ss::{AcceptError, CallError, ConnStorage, ConnectError, Slot, Ss};

use crate::targets::{control, finding};

const TARGET: &str = "ss-server";

/// The slots: few, so they run out.
const SLOTS: usize = 3;

/// The most events one look at the streams may give before it is a
/// finding: the input is short, so a look that does not end is a loop.
const MAX_EVENTS: usize = 4096;

const T0: Instant = Instant::from_micros(1_000_000_000);

type S<'s> = Ss<'s, (), Vec<u8>, SeededRandom>;

pub(crate) const PROTOCOLS: [&[u8]; 1] = [b"echo"];

/// `a`, serving everything, with a route under it.
const VHOST_A: Vhost<'static> = Vhost {
    name: "a",
    routes: &[
        Route {
            path: "/",
            matching: Match::Prefix,
            to: "app",
            ws: Ws::NotTaken,
            headers: &[],
            guard: None,
        },
        Route {
            path: "/under",
            matching: Match::Prefix,
            to: "under",
            ws: Ws::NotTaken,
            headers: &[(b"x-route", b"under")],
            guard: None,
        },
    ],
    headers: &[(b"x-vhost", b"1")],
    not_found: None,
};

/// `b`, serving `/only` alone.
const VHOST_B: Vhost<'static> = Vhost {
    name: "b",
    routes: &[Route {
        path: "/only",
        matching: Match::Exact,
        to: "only",
        ws: Ws::NotTaken,
        headers: &[],
        guard: None,
    }],
    headers: &[],
    not_found: None,
};

/// `ws`, taking ws on `/`, with permessage-deflate.
const VHOST_WS: Vhost<'static> = Vhost {
    name: "ws",
    routes: &[Route {
        path: "/",
        matching: Match::Prefix,
        to: "echo",
        ws: Ws::Taken(WsServer {
            protocols: &PROTOCOLS,
            default: Some(0),
            payload: Payload::Binary,
            deflate: Deflate::Offered,
        }),
        headers: &[],
        guard: None,
    }],
    headers: &[],
    not_found: None,
};

/// The h1 listener's vhosts.
pub(crate) const H1_VHOSTS: [Vhost<'static>; 2] = [VHOST_A, VHOST_B];

/// The ws listener's vhost.
pub(crate) const WS_VHOSTS: [Vhost<'static>; 1] = [VHOST_WS];

/// The h2 listeners' vhosts: all three, so a request on h2 is routed as on
/// h1, and ws is taken over h2 (RFC 8441) on `ws`.
const H2_VHOSTS: [Vhost<'static>; 3] = [VHOST_A, VHOST_B, VHOST_WS];

/// The h2 listeners' dynamic table: C's default, not its stock 64K, so
/// the slots stay small.
pub(crate) const H2_TABLE: u32 = 4096;

/// How the h2 listeners take h2: C's stock settings, but the table.
pub(crate) fn h2_config(target: &str) -> H2Config {
    let mut s = Settings::STOCK;
    s.set(Id::HeaderTableSize, H2_TABLE);
    H2Config::new()
        .with_settings(s)
        .unwrap_or_else(|e| finding(target, format_args!("h2 settings refused: {e:?}")))
}

/// The listeners: h1, and ws, as `accept`'s `arg % 2` picks, and the two
/// taking h2 on all the vhosts, as `arg`'s bits 4 and 3 pick:
/// from the first byte, and by the h2c upgrade.
fn listeners() -> [Listener<'static>; 4] {
    [
        Listener {
            name: "h1",
            bind: "unix:/h1",
            tls: Tls::Plain,
            h1: Config::default(),
            h2: H2::Off,
            vhosts: &H1_VHOSTS,
        },
        Listener {
            name: "ws",
            bind: "unix:/ws",
            tls: Tls::Plain,
            h1: Config::default(),
            h2: H2::Off,
            vhosts: &WS_VHOSTS,
        },
        Listener {
            name: "h2",
            bind: "unix:/h2",
            tls: Tls::Plain,
            h1: Config::default(),
            h2: H2::PriorKnowledge(h2_config(TARGET)),
            vhosts: &H2_VHOSTS,
        },
        Listener {
            name: "h2c",
            bind: "unix:/h2c",
            tls: Tls::Plain,
            h1: Config::default(),
            h2: H2::Negotiated(h2_config(TARGET)),
            vhosts: &H2_VHOSTS,
        },
    ]
}

/// Small buffers, so they fill and hold the peer back.
fn slot() -> Slot<(), Vec<u8>, SeededRandom> {
    Slot::new(ConnStorage {
        h1: npro_h1::Storage {
            table: vec![0; 512],
            out: vec![0; npro_h1::server::MIN_OUT],
        },
        bufs: Buffers {
            rx: vec![0; 96],
            tx: vec![0; 96],
            inflate: vec![0; npro_ws::pmd::RX_CHUNK],
        },
        net: NetBuffers {
            rx: Vec::new(),
            tx: Vec::new(),
        },
        h2: vec![0; usize::try_from(H2_TABLE).unwrap_or(0)],
    })
}

/// What the model knows of a stream.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Known {
    Live,
    Destroyed,
    Disconnected,
}

/// The run: the streams, and what the model knows of them.
struct Run<'s> {
    ss: S<'s>,
    now: Instant,
    /// Connections accepted, and whether each was released.
    conns: Vec<(ConnId, bool)>,
    streams: Vec<(StreamId, Known)>,
    /// Streams told a request whose transaction's end they are owed.
    open: Vec<StreamId>,
    accepted: usize,
    /// Whether a connection was accepted on a listener taking h2, whose
    /// streams the peer opens, each in a slot of its own.
    h2: bool,
    /// How the application last chose to answer.
    how: u8,
}

/// A request routed as the policy says: the route's path leads the
/// request's, the rest is what is left of it, and on `a`, which serves
/// everything, nothing goes unrouted.
fn check_routed(txn: &Txn<'_, Vec<u8>>) {
    let path = txn.path().unwrap_or_default();
    match txn.route() {
        Some(r) => {
            let under = path.strip_prefix(r.route.path.as_bytes());
            let rest = under.map(|u| u.strip_prefix(b"/").unwrap_or(u));
            if rest != Some(r.rest) {
                finding(
                    TARGET,
                    format_args!(
                        "{} routed to {} with rest {}",
                        path.escape_ascii(),
                        r.route.path,
                        r.rest.escape_ascii()
                    ),
                );
            }
        }
        None => {
            if txn.vhost().name == "a" && path.starts_with(b"/") {
                finding(
                    TARGET,
                    format_args!("{} unrouted on a", path.escape_ascii()),
                );
            }
        }
    }
}

/// The access log's line for the request is whole and one line: the
/// peer's fields cannot add a record, hide the rest, break the quoting or
/// reach a terminal, however long or strange they are.  It is printable
/// ASCII and its newline, every `\` begins a whole escape, `\\` or `\xhh`,
/// and it has its six quotes.
fn check_access_line(txn: &Txn<'_, Vec<u8>>, how: u8) {
    let record = Record::of(txn, u64::from(how) << 24);
    let mut out = [0u8; MAX_LINE];
    let n = record.line(
        Ended {
            status: (how & 1 == 0).then_some(u16::from(how)),
            sent: u64::from(how).pow(4),
        },
        &mut out,
    );
    let line = out.get(..n).unwrap_or_default();
    let body = line.strip_suffix(b"\n").unwrap_or(line);
    let quotes = body.split(|b| *b == b'"').count().saturating_sub(1);
    let printable = body.iter().all(|b| (0x20..0x7f).contains(b));
    let mut escapes = true;
    let mut rest = body;
    while let Some(i) = rest.iter().position(|b| *b == b'\\') {
        rest = rest.get(i.saturating_add(1)..).unwrap_or_default();
        match rest {
            [b'\\', more @ ..] => rest = more,
            [b'x', h, l, more @ ..] if h.is_ascii_hexdigit() && l.is_ascii_hexdigit() => {
                rest = more;
            }
            _ => {
                escapes = false;
                break;
            }
        }
    }
    if n == 0 || n > MAX_LINE || body.len() == line.len() || quotes != 6 || !printable || !escapes {
        finding(
            TARGET,
            format_args!(
                "access line of {n}, {quotes} quotes: {}",
                line.escape_ascii()
            ),
        );
    }
}

/// The stream's chance to write, filled with `how >> 3` bytes, the last
/// of them said to be: it gave no more than it had.
fn filled(tx: Tx<'_, Vec<u8>, SeededRandom, NoTls>, how: u8) -> Then {
    let mut left = usize::from(how >> 3);
    let gave = tx.fill(|buf| {
        let n = left.min(buf.len());
        if let Some(b) = buf.get_mut(..n) {
            b.fill(b'x');
        }
        left = left.saturating_sub(n);
        if left == 0 {
            Filled::Last(n)
        } else {
            Filled::More(n)
        }
    });
    if gave > usize::from(how >> 3) {
        finding(TARGET, format_args!("gave {gave}, had {}", how >> 3));
    }
    Then::Nothing
}

/// A stream's transaction ended: it was open, and is no more.
fn ended(open: &mut Vec<StreamId>, stream: StreamId, e: Ended) {
    match open.iter().position(|s| *s == stream) {
        Some(i) => {
            open.swap_remove(i);
        }
        None => finding(TARGET, format_args!("{stream} ended, not open: {e:?}")),
    }
}

/// A stream is gone: its transaction, if one was open, was told over
/// first.
fn gone(open: &[StreamId], stream: StreamId) {
    if open.contains(&stream) {
        finding(
            TARGET,
            format_args!("{stream} gone, its transaction untold"),
        );
    }
}

/// A client stream's response head is in: its status and its headers
/// are readable, and the stream may ask to write, which gives nothing.
fn response_seen(r: &Resp<'_, Vec<u8>>, how: u8) -> Then {
    let _ = (
        r.status(),
        r.header(b"content-type"),
        r.values(b"set-cookie").count(),
    );
    if how & 1 == 0 {
        Then::Tx
    } else {
        Then::Nothing
    }
}

/// Takes the next byte of `ops`, or 0 once there are none.
fn take(ops: &mut &[u8]) -> u8 {
    let (b, rest) = ops.split_first().map_or((0, &[][..]), |(b, r)| (*b, r));
    *ops = rest;
    b
}

impl Run<'_> {
    fn conn(&self, pick: u8) -> Option<ConnId> {
        let live: Vec<ConnId> = self
            .conns
            .iter()
            .filter(|(_, released)| !released)
            .map(|(c, _)| *c)
            .collect();
        let at = usize::from(pick).checked_rem(live.len())?;
        live.get(at).copied()
    }

    fn known(&self, s: StreamId) -> Option<Known> {
        self.streams
            .iter()
            .find(|(id, _)| *id == s)
            .map(|(_, k)| *k)
    }

    /// A request was told on `s`: it is owed its transaction's end, and
    /// is told no other request before that.
    fn opened(&mut self, s: StreamId) {
        if self.open.contains(&s) {
            finding(TARGET, format_args!("{s} told a request, one open"));
        }
        self.open.push(s);
    }

    fn set(&mut self, s: StreamId, k: Known) {
        match self.streams.iter_mut().find(|(id, _)| *id == s) {
            Some(e) => e.1 = k,
            None => self.streams.push((s, k)),
        }
    }

    /// The most slots that may be held: by a connection not released, by
    /// a stream not yet destroyed or told it is gone, and by the one told
    /// last, whose slot is let go at the next look.  A stream on a
    /// connection not released is counted twice, so this is never less.
    ///
    /// Once h2 is in play it is not known: a stream the peer opened takes
    /// a slot before it is told anything, and is let go when its
    /// connection is done with it, so any number may be held.
    fn holding(&self) -> usize {
        if self.h2 {
            return usize::MAX;
        }
        let unreleased = self.conns.iter().filter(|(_, r)| !r).count();
        let ended = self
            .streams
            .iter()
            .filter(|(_, k)| *k != Known::Live)
            .count();
        unreleased
            .saturating_add(self.accepted.saturating_sub(ended))
            .saturating_add(1)
    }

    /// A stream connecting out, `arg` choosing its request's body: it
    /// takes a slot, as an accept does.
    fn connect(&mut self, arg: u8) {
        let must = self.holding() < SLOTS;
        let body = match arg & 3 {
            0 => RequestBody::None,
            1 => RequestBody::Length(u64::from(arg >> 2)),
            2 => RequestBody::Chunked,
            _ => RequestBody::Length(0),
        };
        let req = Request {
            method: if arg & 4 == 0 { b"GET" } else { b"POST" },
            path: b"/x",
            host: Some(b"origin"),
            origin: None,
            scheme: Scheme::Http,
            no_cache: false,
            connection: Connection::Close,
            headers: &[],
            body,
        };
        match self.ss.connect("unix:/origin", None, req, ()) {
            Ok(_) => self.accepted = self.accepted.saturating_add(1),
            Err(ConnectError::Full) if !must => {}
            Err(e) => finding(TARGET, format_args!("connect refused: {e}")),
        }
    }

    /// A stream connecting out for ws, offering the echo protocol or
    /// none as `arg` says: the input then plays the server.
    fn connect_ws(&mut self, arg: u8) {
        let must = self.holding() < SLOTS;
        let offered = (arg & 1 == 0).then_some(PROTOCOLS[0]);
        match self.ss.connect_ws(
            "unix:/dist",
            None,
            b"dist",
            b"/",
            offered,
            Payload::Text,
            SeededRandom::new(u64::from(arg)),
            (),
        ) {
            Ok(_) => self.accepted = self.accepted.saturating_add(1),
            Err(ConnectError::Full) if !must => {}
            Err(e) => finding(TARGET, format_args!("ws connect refused: {e}")),
        }
    }

    /// The adapter's answer to the next connect asked for, if one is:
    /// made, or failed, as `arg` says.
    fn answer_connect(&mut self, arg: u8) {
        let Some((conn, _)) = self.ss.next_connect() else {
            return;
        };
        if arg & 8 == 0 {
            if self.ss.connected(self.now, conn, None).is_err() {
                finding(TARGET, format_args!("{conn} asked for, not taken"));
            }
            self.conns.push((conn, false));
        } else if self.ss.connect_failed(self.now, conn).is_err() {
            finding(TARGET, format_args!("{conn} asked for, not failed"));
        }
    }

    fn accept(&mut self, listener: u8) {
        let must = self.holding() < SLOTS;
        let l = match (listener & 16 != 0, listener & 8 != 0) {
            (false, _) => listener % 2,
            (true, false) => 2,
            (true, true) => 3,
        };
        match self
            .ss
            .accepted(self.now, ListenerId::new(u32::from(l)), None, None)
        {
            Ok(c) => {
                self.conns.push((c, false));
                self.h2 |= l >= 2;
                // a connection h2 from the first byte has no stream of
                // its own: its streams are the peer's
                if l != 2 {
                    self.accepted = self.accepted.saturating_add(1);
                }
            }
            Err(AcceptError::Full) if !must => {}
            Err(e) => finding(TARGET, format_args!("accept refused: {e}")),
        }
    }

    fn feed(&mut self, pick: u8, mut bytes: &[u8]) {
        let Some(c) = self.conn(pick) else {
            return;
        };
        while !bytes.is_empty() {
            let Ok(n) = self.ss.received(self.now, c, bytes) else {
                finding(TARGET, format_args!("{c} gone before it was released"));
            };
            bytes = bytes.get(n..).unwrap_or_default();
            if bytes.is_empty() {
                return;
            }
            // full: what came is taken, as the application last chose,
            // making room, or the rest is not read
            let before = bytes.len();
            self.events(self.how);
            let Ok(again) = self.ss.received(self.now, c, bytes) else {
                finding(TARGET, format_args!("{c} gone before it was released"));
            };
            bytes = bytes.get(again..).unwrap_or_default();
            if bytes.len() == before {
                return;
            }
        }
    }

    /// Looks at what happened, answering as `how` says.
    fn events(&mut self, how: u8) {
        for _ in 0..MAX_EVENTS {
            let Some(ev) = self.ss.poll_event(self.now) else {
                return;
            };
            let stream = ev.stream;
            // a request told, to note once the event lets the streams go
            let mut opened = false;
            let then = match ev.kind {
                Kind::ServerTxn(mut txn) => {
                    let _ = (txn.method(), txn.header(b"host"));
                    check_routed(&txn);
                    check_access_line(&txn, how);
                    opened = true;
                    let length = (how & 2 == 0).then_some(u64::from(how >> 4));
                    if txn.route().is_none() {
                        // nothing serves it: C's page, as the stream says
                        let _ = txn.status(404);
                        Then::Nothing
                    } else if how & 1 == 0 {
                        // an answer may be refused, as the role says: the
                        // stream goes on, unanswered
                        let ok = txn
                            .respond(Response {
                                status: 200,
                                content_type: Some(b"text/plain"),
                                content_length: length,
                                headers: &[(b"x-app", b"2")],
                            })
                            .is_ok();
                        if ok { Then::Tx } else { Then::Nothing }
                    } else if how & 4 != 0 {
                        Then::Destroy
                    } else {
                        Then::Nothing
                    }
                }
                Kind::Rx { end, .. } => {
                    if end == End::Last && how & 8 != 0 {
                        Then::TxLen(u64::from(how >> 4))
                    } else {
                        Then::Nothing
                    }
                }
                Kind::Tx(tx) => filled(tx, how),
                Kind::Disconnected | Kind::ConnectFailed => {
                    gone(&self.open, stream);
                    Then::Gone
                }
                Kind::Response(r) => response_seen(&r, how),
                Kind::ServerUpgrade { .. } | Kind::UpgradeRefused(_) => {
                    opened = true;
                    Then::Nothing
                }
                Kind::ClientUpgraded { protocol } => {
                    // the server chose among what was offered, or nothing
                    if protocol.is_some_and(|p| p != PROTOCOLS[0]) {
                        finding(
                            TARGET,
                            format_args!("chose {}", protocol.unwrap_or_default().escape_ascii()),
                        );
                    }
                    Then::Nothing
                }
                Kind::ServerTxnEnd(e) => {
                    ended(&mut self.open, stream, e);
                    Then::Nothing
                }
                // a client stream the server would not switch is dropped,
                // with no transaction of its own to end
                Kind::NotUpgraded { .. } | Kind::Pong | Kind::PeerClose { .. } => Then::Nothing,
            };
            if opened {
                self.opened(stream);
            }
            match self.known(stream) {
                None | Some(Known::Live) => {}
                Some(k) => finding(TARGET, format_args!("{stream}, {k:?}, told more")),
            }
            self.set(stream, Known::Live);
            match then {
                Then::Nothing => {}
                Then::Tx => self.call(stream, |ss| ss.request_tx(stream)),
                Then::TxLen(n) => self.call(stream, |ss| ss.request_tx_len(stream, n)),
                Then::Destroy => {
                    let now = self.now;
                    self.call(stream, |ss| ss.destroy(now, stream));
                    self.set(stream, Known::Destroyed);
                    // destroyed, it is told nothing more
                    self.open.retain(|s| *s != stream);
                    if self.ss.request_tx(stream) != Err(CallError::Gone) {
                        finding(TARGET, format_args!("{stream} destroyed, still there"));
                    }
                }
                Then::Gone => {
                    self.set(stream, Known::Disconnected);
                    if self.ss.request_tx(stream) != Err(CallError::Gone) {
                        finding(TARGET, format_args!("{stream} gone, still there"));
                    }
                }
            }
        }
        finding(
            TARGET,
            format_args!("more than {MAX_EVENTS} events at once"),
        );
    }

    /// A call on a live stream: refused only as its protocol refuses it.
    fn call(&mut self, stream: StreamId, f: impl FnOnce(&mut S<'_>) -> Result<(), CallError>) {
        match f(&mut self.ss) {
            Ok(()) | Err(CallError::Protocol) => {}
            Err(CallError::Gone) => finding(TARGET, format_args!("{stream} live, refused")),
        }
    }

    /// Writes up to `max` of what a connection has.
    fn write(&mut self, pick: u8, max: usize) {
        let Some(c) = self.conn(pick) else {
            return;
        };
        if let Ok(Want::Io(io)) = self.ss.want(self.now, c) {
            if let Some(w) = io.write {
                let n = w.len().min(max);
                let _ = self.ss.write_done(self.now, c, n);
            }
        }
    }

    /// Carries every connection's close along: a half-close done, a release
    /// done and its id then refused.
    fn settle(&mut self) {
        for i in 0..self.conns.len() {
            let Some((c, false)) = self.conns.get(i).copied() else {
                continue;
            };
            match self.ss.want(self.now, c) {
                Ok(Want::HalfClose) => {
                    let _ = self.ss.half_closed(self.now, c);
                }
                Ok(Want::Release(_)) => {
                    if self.ss.released(self.now, c).is_err() {
                        finding(TARGET, format_args!("{c} not released"));
                    }
                    if self.ss.want(self.now, c).is_ok() {
                        finding(TARGET, format_args!("{c} released, still there"));
                    }
                    if let Some(e) = self.conns.get_mut(i) {
                        e.1 = true;
                    }
                }
                Ok(Want::Io(_)) => {}
                Err(_) => finding(TARGET, format_args!("{c} gone before it was released")),
            }
        }
    }
}

impl Run<'_> {
    /// Every id whose stream or connection ended stays refused, whatever
    /// its slot carries now.
    fn audit(&mut self) {
        for (c, released) in self.conns.clone() {
            if released && self.ss.want(self.now, c).is_ok() {
                finding(TARGET, format_args!("{c} released, taken for another"));
            }
        }
        for (s, k) in self.streams.clone() {
            if k != Known::Live && self.ss.request_tx(s) != Err(CallError::Gone) {
                finding(TARGET, format_args!("{s} {k:?}, taken for another"));
            }
        }
    }
}

/// What the application does after an event.
#[derive(Clone, Copy)]
enum Then {
    Nothing,
    Tx,
    TxLen(u64),
    Destroy,
    Gone,
}

/// npro-ss's server streams on four listeners, h1, ws with
/// permessage-deflate, and h2 from the first byte and by the h2c upgrade,
/// in three slots with small buffers, driven by the input: accepts, bytes
/// from peers, the application's answers and calls, short writes,
/// hangups, FINs, and time passing.
///
/// Nothing panics; no look at the streams goes on without end; a stream is
/// never told anything once destroyed or told it is gone, and its id is
/// refused from then; a released connection's id is refused; an accept is
/// refused only when the slots are in use, while no h2 connection has
/// streams that may hold slots untold; and an id whose stream or
/// connection ended is refused even once its slot carries another.  At the
/// end, every connection hung up and released, each stream accepted, and
/// with h2 each one the peer opened that was told anything, was destroyed
/// or told it is gone, once, and every slot takes a connection again.
pub fn ss_server(data: &[u8]) {
    let (_, mut ops) = control(data);
    let ls = listeners();
    let mut slots: Vec<_> = (0..SLOTS).map(|_| slot()).collect();
    let ss = Ss::new(&ls, &mut slots)
        .unwrap_or_else(|e| finding(TARGET, format_args!("policy refused: {e}")));
    let mut run = Run {
        ss,
        now: T0,
        conns: Vec::new(),
        streams: Vec::new(),
        open: Vec::new(),
        accepted: 0,
        h2: false,
        how: 0,
    };
    while !ops.is_empty() {
        let op = take(&mut ops);
        let arg = op >> 3;
        match op & 7 {
            0 => run.accept(arg),
            1 => {
                let len = usize::from(take(&mut ops) % 48).min(ops.len());
                let (bytes, rest) = ops.split_at(len);
                ops = rest;
                run.feed(arg, bytes);
            }
            2 => {
                run.how = take(&mut ops);
                run.events(run.how);
            }
            3 => run.write(arg, usize::from(take(&mut ops))),
            4 => {
                if let Some(c) = run.conn(arg) {
                    let _ = run.ss.hangup(run.now, c);
                }
            }
            5 => {
                run.now = run.now.saturating_add(Duration::from_secs(u64::from(arg)));
                for (c, released) in run.conns.clone() {
                    if !released {
                        let _ = run.ss.timer(run.now, c);
                    }
                }
            }
            6 => {
                if let Some(c) = run.conn(arg) {
                    let _ = run.ss.read_done(run.now, c, 0);
                }
            }
            _ => {
                if arg & 16 != 0 {
                    run.answer_connect(arg);
                } else if arg & 8 != 0 {
                    run.connect_ws(arg);
                } else {
                    run.connect(arg);
                }
            }
        }
        run.settle();
        run.audit();
    }
    // the end: a connect never answered fails; everything hung up,
    // carried to its release, and told
    while let Some((conn, _)) = run.ss.next_connect() {
        if run.ss.connect_failed(run.now, conn).is_err() {
            finding(TARGET, format_args!("{conn} asked for, not failed"));
        }
    }
    for (c, released) in run.conns.clone() {
        if !released {
            let _ = run.ss.hangup(run.now, c);
        }
    }
    run.settle();
    run.events(0);
    run.events(0);
    let ends = run
        .streams
        .iter()
        .filter(|(_, k)| *k != Known::Live)
        .count();
    // with h2, the peer's streams end too, as many as it opened: each one
    // told anything was told it is gone
    let bad = if run.h2 {
        ends < run.accepted || ends != run.streams.len()
    } else {
        ends != run.accepted
    };
    if bad {
        finding(
            TARGET,
            format_args!("{} accepted, {ends} ended: {:?}", run.accepted, run.streams),
        );
    }
    for i in 0..SLOTS {
        if let Err(e) = run.ss.accepted(run.now, ListenerId::new(0), None, None) {
            finding(TARGET, format_args!("slot {i} of {SLOTS} lost: {e}"));
        }
    }
    run.audit();
}
