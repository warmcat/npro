//! The xproto target: one request must mean the same over h1 and over h2.
//!
//! The request smuggling and path bypass class of bug lives where two ways
//! of saying one request do not arrive as one request: an h2 `:path` from
//! the dynamic table that missed the sanitiser, a header h1 refuses and h2
//! lets through, whitespace one keeps and the other cannot carry.  None of
//! them panic.  It is C's `fuzz-srv-xproto`, which found three such in C
//! within seconds of being written (lws b93883f89, 82ef664d9, ac9c837ae),
//! and its input is C's, so C's seeds are this target's:
//!
//! ```text
//! method byte: GET POST HEAD PUT DELETE OPTIONS PATCH, by value % 7
//! delivery byte: bits 0 - 4, the size of the pieces the bytes arrive in
//!     (0: as one)
//! path length, path
//! header count (% 7), then each header:
//!     name byte: below 0xc0, one of NAMES, else a custom name: its
//!         length and its bytes, made x-<token chars>
//!     style byte: bits 0 - 1 h1 name case, bits 2 - 3 h1 whitespace,
//!         bits 4 - 5 h2 representation, bit 6 h2 name by static index
//!     value length, value
//! body length (* 4, POST PUT and PATCH only), body
//! ```
//!
//! Every byte is taken into the alphabet of the place it is going, which
//! both h1 and h2 can carry, so every input is a valid request in both.
//! The request is sent to an application on npro-ss four ways: as h1; as
//! h2, each field represented as the input says; as h2 with every field
//! entered in the dynamic table; and, on that same connection, with every
//! field, the pseudo-headers too, a reference to its entry.  What the
//! application is told each time (its method, path, arguments, vhost,
//! route, every header the request may have and a few it may not, and its
//! body), and the status it is answered with, must be the same.

use npro_core::random::SeededRandom;
use npro_core::time::Instant;
use npro_h1::server::Config;
use npro_io::driver::{Buffers, NetBuffers, Want};
use npro_ss::event::{End, Filled, Kind, Response, Txn};
use npro_ss::id::{ConnId, ListenerId};
use npro_ss::policy::{H2, Listener, Match, Route, Tls, Vhost, Ws};
use npro_ss::ss::{ConnStorage, Slot, Ss};

use crate::ss::{H2_TABLE, h2_config};
use crate::targets::finding;

const TARGET: &str = "xproto";

const T0: Instant = Instant::from_micros(1_000_000_000);

/// C's limits on the request an input describes.
const PATH_MAX: usize = 200;
const HEADERS: usize = 6;
const NAME_MAX: u8 = 24;
const VALUE_MAX: usize = 96;
const BODY_MAX: usize = 512;

/// The most events one look at the streams may give, and the most turns
/// one piece of input may take, before it is a finding.
const MAX_EVENTS: usize = 4096;
const MAX_TURNS: usize = 4096;

const METHODS: [&[u8]; 7] = [
    b"GET", b"POST", b"HEAD", b"PUT", b"DELETE", b"OPTIONS", b"PATCH",
];

/// Request header names both h1 and h2 may carry, each with its hpack
/// static table index (RFC 7541 Appendix A) where it has one, in C's
/// order.  Not the ones h2 forbids (`connection`, `keep-alive`,
/// `transfer-encoding`, `upgrade`, `te`), nor `host` or `content-length`,
/// which the harness sends itself, nor `expect`, which gets an h1 interim
/// answer that h2 has no part in.
const NAMES: [(&[u8], u8); 20] = [
    (b"accept", 19),
    (b"accept-charset", 15),
    (b"accept-encoding", 16),
    (b"accept-language", 17),
    (b"authorization", 23),
    (b"cache-control", 24),
    (b"content-type", 31),
    (b"cookie", 32),
    (b"if-match", 39),
    (b"if-modified-since", 40),
    (b"if-none-match", 41),
    (b"if-range", 42),
    (b"range", 50),
    (b"referer", 51),
    (b"user-agent", 58),
    (b"origin", 0),
    (b"x-forwarded-for", 0),
    (b"forwarded", 0),
    (b"dnt", 0),
    (b"pragma", 0),
];

/// Headers no request the harness sends has, or has only as it sent them:
/// the application must see each the same way too.
const OTHERS: [&[u8]; 6] = [
    b"host",
    b"content-length",
    b"transfer-encoding",
    b"connection",
    b"upgrade",
    b"te",
];

/// The vhost, whose routes the paths of C's seeds and dictionary reach.
pub(crate) const VHOSTS: [Vhost<'static>; 1] = [Vhost {
    name: "fuzz",
    routes: &[
        route("/", Match::Prefix, "app"),
        route("/files", Match::Prefix, "files"),
        route("/files/sub/", Match::Prefix, "sub"),
        route("/status", Match::Exact, "status"),
        route("/post", Match::Prefix, "post"),
    ],
    headers: &[],
    not_found: None,
}];

const fn route(path: &'static str, matching: Match, to: &'static str) -> Route<'static> {
    Route {
        path,
        matching,
        to,
        ws: Ws::NotTaken,
        headers: &[],
        guard: None,
    }
}

/// What the application answers every request with.
const ANSWER: &[u8] = b"ok\n";

/// The h2 client's preface and its empty SETTINGS.
const PREFACE: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n\x00\x00\x00\x04\x00\x00\x00\x00\x00";

/// A header of the request.
struct Field {
    name: Vec<u8>,
    value: Vec<u8>,
    /// Its name's static table index, or 0.
    index: u8,
    style: u8,
}

/// The request, as the input describes it.
struct Request {
    method: &'static [u8],
    /// The size of the pieces it arrives in, or 0 for as one.
    piece: usize,
    path: Vec<u8>,
    fields: Vec<Field>,
    body: Vec<u8>,
}

/// The input, read without going past its end.
struct Input<'a>(&'a [u8]);

impl Input<'_> {
    fn byte(&mut self) -> u8 {
        let (b, rest) = self.0.split_first().map_or((0, self.0), |(b, r)| (*b, r));
        self.0 = rest;
        b
    }

    const fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

/// A byte into the range `lo` to `~`: as it is if it is there already, so
/// the dictionary's tokens and the seeds are what they look like.
fn within(c: u8, lo: u8) -> u8 {
    if (lo..=0x7e).contains(&c) {
        return c;
    }
    lo.saturating_add(c.checked_rem(0x7fu8.saturating_sub(lo)).unwrap_or(0))
}

/// The one of `of` that `by` picks, going round.
fn pick<T: Copy>(of: &[T], by: u8) -> Option<T> {
    of.get(usize::from(by).checked_rem(of.len())?).copied()
}

impl Request {
    fn parse(data: &[u8]) -> Self {
        const TCHAR: &[u8] = b"abcdefghijklmnopqrstuvwxyz0123456789-_";
        let mut r = Input(data);
        let method = pick(&METHODS, r.byte()).unwrap_or(b"GET");
        let piece = usize::from(r.byte() & 31);

        // the path: visible ASCII but '#', starting with '/'
        let mut path = vec![b'/'];
        let path_len = usize::from(r.byte()).min(PATH_MAX);
        for n in 0..path_len {
            if r.is_empty() {
                break;
            }
            let c = within(r.byte(), 0x21);
            if n == 0 && c == b'/' {
                continue;
            }
            path.push(if c == b'#' { b'/' } else { c });
        }

        let mut fields: Vec<Field> = Vec::new();
        for _ in 0..r.byte() % 7 {
            if fields.len() >= HEADERS || r.is_empty() {
                break;
            }
            let nb = r.byte();
            let (name, index) = if nb < 0xc0 {
                let (name, index) = pick(&NAMES, nb).unwrap_or((b"accept", 19));
                (name.to_vec(), index)
            } else {
                // a custom name, x- so it cannot be one h2 forbids
                let mut name = b"x-".to_vec();
                for _ in 0..=r.byte() % NAME_MAX {
                    name.push(pick(TCHAR, r.byte()).unwrap_or(b'a'));
                }
                (name, 0)
            };
            let style = r.byte();
            // the value: printable ASCII, with no space at either end
            let value_len = usize::from(r.byte()).min(VALUE_MAX);
            let value: Vec<u8> = (0..value_len).map(|_| within(r.byte(), 0x20)).collect();
            let value = value.trim_ascii().to_vec();
            // each name once: a repeat would be joined, differently
            if fields.iter().all(|f| f.name != name) {
                fields.push(Field {
                    name,
                    value,
                    index,
                    style,
                });
            }
        }

        let mut body = Vec::new();
        if matches!(method, b"POST" | b"PUT" | b"PATCH") {
            let body_len = usize::from(r.byte())
                .saturating_mul(4)
                .min(BODY_MAX)
                .min(r.0.len());
            body.extend_from_slice(r.0.get(..body_len).unwrap_or_default());
        }
        Self {
            method,
            piece,
            path,
            fields,
            body,
        }
    }

    /// The request as h1: each name's case and the whitespace around each
    /// value as its style says.
    fn h1(&self) -> Vec<u8> {
        const OWS: [&[u8]; 4] = [b"", b" ", b"\t", b" \t "];
        let mut b = Vec::new();
        b.extend_from_slice(self.method);
        b.push(b' ');
        b.extend_from_slice(&self.path);
        b.extend_from_slice(b" HTTP/1.1\r\nHost: fuzz\r\n");
        for f in &self.fields {
            // names are case insensitive in h1
            let mut after_dash = true;
            for c in &f.name {
                let upper = match f.style & 3 {
                    1 => after_dash,
                    2 => true,
                    _ => false,
                };
                b.push(if upper { c.to_ascii_uppercase() } else { *c });
                after_dash = *c == b'-';
            }
            // whitespace before the value, and the same after it
            let ows = OWS
                .get(usize::from((f.style >> 2) & 3))
                .copied()
                .unwrap_or_default();
            b.push(b':');
            b.extend_from_slice(ows);
            b.extend_from_slice(&f.value);
            b.extend_from_slice(ows);
            b.extend_from_slice(b"\r\n");
        }
        if !self.body.is_empty() {
            b.extend_from_slice(format!("Content-Length: {}\r\n", self.body.len()).as_bytes());
        }
        b.extend_from_slice(b"\r\n");
        b.extend_from_slice(&self.body);
        b
    }

    /// The request as h2 frames on stream `sid`: its HEADERS, each field
    /// as `how` says, then its body.
    fn h2(&self, sid: u32, how: How) -> Vec<u8> {
        let len = self.body.len().to_string();
        let mut all: Vec<(&[u8], &[u8], u8, Rep)> = vec![
            (b":method", self.method, 2, Rep::Literal),
            (b":scheme", b"http", 6, Rep::Literal),
            (b":authority", b"fuzz", 1, Rep::Literal),
            (b":path", &self.path, 4, Rep::Literal),
        ];
        for f in &self.fields {
            let index = if f.style & 0x40 == 0 { 0 } else { f.index };
            // nothing is in the dynamic table for it to be a reference
            let rep = match (f.style >> 4) & 3 {
                1 => Rep::Never,
                2 => Rep::Indexing,
                _ => Rep::Literal,
            };
            all.push((&f.name, &f.value, index, rep));
        }
        if !self.body.is_empty() {
            all.push((b"content-length", len.as_bytes(), 28, Rep::Literal));
        }
        let mut block = Vec::new();
        let count = all.len();
        for (i, (name, value, index, rep)) in all.into_iter().enumerate() {
            match how {
                How::AsSaid => field(&mut block, rep, index, name, value),
                How::Indexing => field(&mut block, Rep::Indexing, index, name, value),
                // the entry the same request sent with How::Indexing
                // made: the last field sent is entry 62
                How::FromTable => {
                    let entry = 61usize.saturating_add(count.saturating_sub(i));
                    integer(&mut block, 0x80, 7, entry);
                }
            }
        }
        let mut b = Vec::new();
        let end = u8::from(self.body.is_empty());
        frame(&mut b, 1, 4 | end, sid, &block);
        if !self.body.is_empty() {
            frame(&mut b, 0, 1, sid, &self.body);
        }
        b
    }
}

/// How a field is represented in a header block (RFC 7541 6).
#[derive(Clone, Copy)]
enum Rep {
    /// A literal, without indexing.
    Literal,
    /// A literal, never indexed.
    Never,
    /// A literal, with incremental indexing.
    Indexing,
}

/// How a request's fields are sent on h2.
#[derive(Clone, Copy)]
enum How {
    /// Each as the input says.
    AsSaid,
    /// Each entered in the dynamic table.
    Indexing,
    /// Each a reference to the entry [`How::Indexing`] made.
    FromTable,
}

/// An hpack integer (RFC 7541 5.1) of `bits` prefix bits under `first`.
fn integer(out: &mut Vec<u8>, first: u8, bits: u32, v: usize) {
    let lim = (1usize << bits).saturating_sub(1);
    if v < lim {
        out.push(first | u8::try_from(v).unwrap_or(0));
        return;
    }
    out.push(first | u8::try_from(lim).unwrap_or(0));
    let mut v = v.saturating_sub(lim);
    while v >= 128 {
        out.push(0x80 | u8::try_from(v & 0x7f).unwrap_or(0));
        v >>= 7;
    }
    out.push(u8::try_from(v).unwrap_or(0));
}

/// An hpack string, not Huffman coded.
fn string(out: &mut Vec<u8>, s: &[u8]) {
    integer(out, 0, 7, s.len());
    out.extend_from_slice(s);
}

/// A literal field as `rep` says, its name by its static index if it has
/// one.
fn field(out: &mut Vec<u8>, rep: Rep, index: u8, name: &[u8], value: &[u8]) {
    let (first, bits) = match rep {
        Rep::Literal => (0x00, 4),
        Rep::Never => (0x10, 4),
        Rep::Indexing => (0x40, 6),
    };
    integer(out, first, bits, usize::from(index));
    if index == 0 {
        string(out, name);
    }
    string(out, value);
}

fn frame(out: &mut Vec<u8>, kind: u8, flags: u8, sid: u32, payload: &[u8]) {
    let len = u32::try_from(payload.len()).unwrap_or(0).to_be_bytes();
    out.extend_from_slice(len.get(1..).unwrap_or_default());
    out.push(kind);
    out.push(flags);
    out.extend_from_slice(&sid.to_be_bytes());
    out.extend_from_slice(payload);
}

/// What the application was told of a request, and what it was answered.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct View {
    /// The application was told of it.
    seen: bool,
    /// What it was told, a line each.
    told: Vec<u8>,
    body: Vec<u8>,
    /// It was given all of the body.
    body_done: bool,
    status: Option<u16>,
}

impl View {
    fn line(&mut self, what: &str, a: &[u8]) {
        self.told.extend_from_slice(what.as_bytes());
        self.told.extend_from_slice(a);
        self.told.push(b'\n');
    }

    fn header(&mut self, txn: &Txn<'_, Vec<u8>>, name: &[u8]) {
        if let Some(v) = txn.header(name) {
            self.told.extend_from_slice(b"h ");
            self.told.extend_from_slice(name);
            self.line("=", v);
        }
    }

    /// Everything the request says to its application.
    fn tell(&mut self, txn: &Txn<'_, Vec<u8>>, req: &Request) {
        if self.seen {
            // a request the peer sent once was told twice
            self.line("told again", b"");
            return;
        }
        self.seen = true;
        self.line("method ", txn.method().unwrap_or(b"?"));
        self.line("path ", txn.path().unwrap_or(b"?"));
        for a in txn.args() {
            self.line("arg ", a);
        }
        self.line("vhost ", txn.vhost().name.as_bytes());
        match txn.route() {
            Some(r) => {
                self.line("route ", r.route.to.as_bytes());
                self.line("rest ", r.rest);
            }
            None => self.line("no route", b""),
        }
        for (name, _) in NAMES {
            self.header(txn, name);
        }
        for name in OTHERS {
            self.header(txn, name);
        }
        for f in req.fields.iter().filter(|f| f.name.starts_with(b"x-")) {
            self.header(txn, &f.name);
        }
    }

    /// Refused as too big.  Where each way of sending a request runs out
    /// of room is not the same place: h2's pseudo-headers take fragments
    /// h1's request line does not, so one at the edge is too big for one
    /// and not the other, which says nothing of what it means.
    const fn too_big(&self) -> bool {
        matches!(self.status, Some(413 | 414 | 431))
    }

    fn differs(&self, other: &Self) -> bool {
        if self.seen != other.seen {
            return true;
        }
        if !self.seen {
            // both refused before the application heard of it
            return false;
        }
        if self.status != other.status || self.told != other.told {
            return true;
        }
        if !self.body_done || !other.body_done {
            // each must have been given the start of the same body
            let n = self.body.len().min(other.body.len());
            return self.body.get(..n) != other.body.get(..n);
        }
        self.body != other.body
    }
}

/// A stream's state: which request it was told, and what it has yet to
/// send of its answer.
#[derive(Default)]
struct App {
    request: Option<usize>,
}

type S<'s> = Ss<'s, App, Vec<u8>, SeededRandom>;

fn slot() -> Slot<App, Vec<u8>, SeededRandom> {
    Slot::new(ConnStorage {
        h1: npro_h1::Storage {
            table: vec![0; npro_h1::table::DEFAULT_CAPACITY],
            out: vec![0; npro_h1::server::MIN_OUT],
        },
        bufs: Buffers {
            rx: vec![0; 1024],
            tx: vec![0; 1024],
            inflate: Vec::new(),
        },
        net: NetBuffers {
            rx: Vec::new(),
            tx: Vec::new(),
        },
        h2: vec![0; usize::try_from(H2_TABLE).unwrap_or(0)],
    })
}

/// One connection: its streams, the views of the requests sent on it, and
/// everything it wrote.
struct Session<'s, 'r> {
    ss: S<'s>,
    conn: ConnId,
    req: &'r Request,
    views: Vec<View>,
    /// Which request is arriving.
    arriving: usize,
    written: Vec<u8>,
}

const OK: Response<'static> = Response {
    status: 200,
    content_type: Some(b"text/plain"),
    content_length: Some(3),
    headers: &[],
};

impl Session<'_, '_> {
    /// The application: it notes what it is told, and answers 200 once it
    /// has all of the request, its body too.
    fn events(&mut self) {
        for _ in 0..MAX_EVENTS {
            let Some(ev) = self.ss.poll_event(T0) else {
                return;
            };
            let (stream, user) = (ev.stream, ev.user);
            match ev.kind {
                Kind::ServerTxn(mut txn) => {
                    user.request = Some(self.arriving);
                    if let Some(v) = self.views.get_mut(self.arriving) {
                        v.tell(&txn, self.req);
                    }
                    // a body is coming: the answer waits for its end
                    if txn.header(b"content-length").is_none() && txn.respond(OK).is_ok() {
                        let _ = self.ss.request_tx(stream);
                    }
                }
                Kind::Rx { data, end } => {
                    let view = user.request.and_then(|i| self.views.get_mut(i));
                    let done = end == End::Last;
                    if let Some(v) = view {
                        v.body.extend_from_slice(data);
                        v.body_done |= done;
                    }
                    if done && self.ss.respond(stream, OK).is_ok() {
                        let _ = self.ss.request_tx(stream);
                    }
                }
                Kind::Tx(tx) => {
                    tx.fill(|buf| {
                        let n = ANSWER.len().min(buf.len());
                        if let (Some(b), Some(a)) = (buf.get_mut(..n), ANSWER.get(..n)) {
                            b.copy_from_slice(a);
                        }
                        Filled::Last(n)
                    });
                }
                Kind::ServerUpgrade { .. }
                | Kind::UpgradeRefused(_)
                | Kind::ClientUpgraded { .. }
                | Kind::NotUpgraded { .. }
                | Kind::Pong
                | Kind::PeerClose { .. }
                | Kind::ServerTxnEnd(_)
                | Kind::Response(_)
                | Kind::ConnectFailed
                | Kind::Disconnected => {}
            }
        }
        finding(
            TARGET,
            format_args!("more than {MAX_EVENTS} events at once"),
        );
    }

    /// The peer sends `bytes`, and everything that comes of them happens.
    /// Whether the connection is still there.
    fn rx(&mut self, mut bytes: &[u8]) -> bool {
        for _ in 0..MAX_TURNS {
            let mut moved = false;
            if !bytes.is_empty() {
                if let Ok(n) = self.ss.received(T0, self.conn, bytes) {
                    bytes = bytes.get(n..).unwrap_or_default();
                    moved |= n > 0;
                }
            }
            self.events();
            match self.ss.want(T0, self.conn) {
                Ok(Want::Io(io)) => {
                    if let Some(w) = io.write {
                        let n = w.len();
                        self.written.extend_from_slice(w);
                        let _ = self.ss.write_done(T0, self.conn, n);
                        moved = true;
                    }
                }
                Ok(Want::HalfClose) => {
                    let _ = self.ss.half_closed(T0, self.conn);
                    moved = true;
                }
                Ok(Want::Release(_)) => {
                    let _ = self.ss.released(T0, self.conn);
                    self.events();
                    return false;
                }
                Err(_) => return false,
            }
            if !moved {
                return true;
            }
        }
        finding(TARGET, format_args!("a piece took {MAX_TURNS} turns"));
    }

    /// The peer sends `bytes` in the request's pieces.
    fn send(&mut self, bytes: &[u8]) -> bool {
        let piece = match self.req.piece {
            0 => bytes.len().max(1),
            n => n,
        };
        bytes.chunks(piece).all(|c| self.rx(c))
    }
}

/// The request sent on a connection accepted on `listener`, after
/// `prelude`, once for each of `sends`: the views of each, and what the
/// connection wrote.
fn session(
    listener: u32,
    prelude: &[u8],
    req: &Request,
    sends: &[Vec<u8>],
) -> (Vec<View>, Vec<u8>) {
    let listeners = [
        Listener {
            name: "h1",
            bind: "unix:/h1",
            tls: Tls::Plain,
            h1: Config::default(),
            h2: H2::Off,
            vhosts: &VHOSTS,
        },
        Listener {
            name: "h2",
            bind: "unix:/h2",
            tls: Tls::Plain,
            h1: Config::default(),
            h2: H2::PriorKnowledge(h2_config(TARGET)),
            vhosts: &VHOSTS,
        },
    ];
    // the connection's, and one for each stream of an h2 one
    let mut slots: Vec<_> = (0..=sends.len()).map(|_| slot()).collect();
    let mut ss: S<'_> = Ss::new(&listeners, &mut slots)
        .unwrap_or_else(|e| finding(TARGET, format_args!("policy refused: {e}")));
    let conn = ss
        .accepted(T0, ListenerId::new(listener), None, None)
        .unwrap_or_else(|e| finding(TARGET, format_args!("not accepted: {e}")));
    let mut s = Session {
        ss,
        conn,
        req,
        views: vec![View::default(); sends.len()],
        arriving: 0,
        written: Vec::new(),
    };
    let mut there = s.rx(prelude);
    for (i, bytes) in sends.iter().enumerate() {
        if !there {
            break;
        }
        s.arriving = i;
        there = s.send(bytes);
    }
    (s.views, s.written)
}

fn digits(d: &[u8]) -> Option<u16> {
    let [a, b, c] = *d else {
        return None;
    };
    if ![a, b, c].iter().all(u8::is_ascii_digit) {
        return None;
    }
    core::str::from_utf8(d).ok()?.parse().ok()
}

/// The status an h1 connection answered with, from its status line.
fn status_h1(written: &[u8]) -> Option<u16> {
    digits(written.strip_prefix(b"HTTP/1.1 ")?.get(..3)?)
}

/// The status an h2 connection answered stream `sid` with, from its first
/// HEADERS, which npro starts, as C does, with `:status` as a literal
/// with a literal name, not Huffman coded.
fn status_h2(mut written: &[u8], sid: u32) -> Option<u16> {
    while let Some((head, rest)) = written.split_at_checked(9) {
        let [l0, l1, l2, kind, flags, s0, s1, s2, s3] = *head else {
            return None;
        };
        let len = usize::try_from(u32::from_be_bytes([0, l0, l1, l2])).ok()?;
        let (payload, after) = rest.split_at_checked(len)?;
        let on = u32::from_be_bytes([s0 & 0x7f, s1, s2, s3]);
        if kind == 1 && on == sid && flags & 0x28 == 0 {
            if let Some(code) = payload.strip_prefix(b"\x00\x07:status\x03") {
                return digits(code.get(..3)?);
            }
        }
        written = after;
    }
    None
}

fn compare(req: &Request, an: &str, a: &View, bn: &str, b: &View) {
    if a.too_big() || b.too_big() || !a.differs(b) {
        return;
    }
    let show = |v: &View| {
        format!(
            "{}, status {:?}, body {}{}\n{}",
            if v.seen { "told" } else { "refused" },
            v.status,
            v.body.escape_ascii(),
            if v.body_done { "" } else { " (not all given)" },
            v.told.escape_ascii().to_string().replace("\\n", "\n"),
        )
    };
    finding(
        TARGET,
        format_args!(
            "{} {} meant different things:\n--- {an}: {}\n--- {bn}: {}",
            req.method.escape_ascii(),
            req.path.escape_ascii(),
            show(a),
            show(b)
        ),
    );
}

/// The four views of `req`: as h1, as h2, as h2 entering every field in
/// the dynamic table, and as h2 from the table.
fn views(req: &Request) -> [View; 4] {
    let (told, written) = session(0, b"", req, &[req.h1()]);
    let mut h1 = told.into_iter().next().unwrap_or_default();
    h1.status = status_h1(&written);

    let (told2, written2) = session(1, PREFACE, req, &[req.h2(1, How::AsSaid)]);
    let mut h2 = told2.into_iter().next().unwrap_or_default();
    h2.status = status_h2(&written2, 1);

    // the request with every field put in the dynamic table, then again
    // as references to those entries
    let sends = [req.h2(1, How::Indexing), req.h2(3, How::FromTable)];
    let (both, written3) = session(1, PREFACE, req, &sends);
    let mut both = both.into_iter();
    let mut indexing = both.next().unwrap_or_default();
    indexing.status = status_h2(&written3, 1);
    let mut from_table = both.next().unwrap_or_default();
    from_table.status = status_h2(&written3, 3);

    [h1, h2, indexing, from_table]
}

/// Runs the target: see the module's description.
pub fn xproto(data: &[u8]) {
    let req = Request::parse(data);
    let [h1, h2, indexing, from_table] = views(&req);
    compare(&req, "h1", &h1, "h2", &h2);
    compare(&req, "h2", &h2, "h2 indexing", &indexing);
    compare(
        &req,
        "h2 indexing",
        &indexing,
        "h2 from the table",
        &from_table,
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_request_reaches_the_application_all_four_ways() {
        // a POST to /files/sub/x?a=1 in pieces of 3, with user-agent
        // "ab c" in mixed case between " \t ", a custom x-vwx entered in
        // the table, and 8 bytes of body: the harness is not comparing
        // four refusals
        let data =
            b"\x01\x03\x0ffiles/sub/x?a=1\x02\x0e\x0d\x04ab c\xc0\x02abc\x20\x03xyz\x02abcdefgh";
        let all = views(&Request::parse(data));
        let told = "method POST\npath /files/sub/x\narg a=1\nvhost fuzz\nroute sub\nrest x\n\
                    h user-agent=ab c\nh host=fuzz\nh content-length=8\nh x-vwx=xyz\n";
        for v in &all {
            assert!(v.seen);
            assert_eq!(v.status, Some(200));
            assert_eq!(
                v.told.escape_ascii().to_string(),
                told.escape_default().to_string()
            );
            assert_eq!(v.body, b"abcdefgh");
            assert!(v.body_done);
            assert!(!v.differs(&all[0]));
        }
    }

    #[test]
    fn views_that_differ_are_told_apart() {
        let told = View {
            seen: true,
            told: b"path /\n".to_vec(),
            body: b"abcd".to_vec(),
            body_done: true,
            status: Some(200),
        };
        // refused one way and told another
        assert!(told.differs(&View::default()));
        assert!(!View::default().differs(&View::default()));
        for other in [
            View {
                status: Some(404),
                ..told.clone()
            },
            View {
                told: b"path /x\n".to_vec(),
                ..told.clone()
            },
            View {
                body: b"abc".to_vec(),
                ..told.clone()
            },
        ] {
            assert!(told.differs(&other));
        }
        // a body not all given need only be the start of the same one
        let early = View {
            body: b"ab".to_vec(),
            body_done: false,
            ..told.clone()
        };
        assert!(!told.differs(&early));
        let other = View {
            body: b"xb".to_vec(),
            ..early
        };
        assert!(told.differs(&other));
    }
}
