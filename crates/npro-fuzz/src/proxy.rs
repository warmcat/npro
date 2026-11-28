//! The proxy target: npro-proxy between a client the fuzzer plays and an
//! origin it plays too.
//!
//! The input is split by its control byte into the client's bytes and
//! the origin's: a request, or not, and a response, or not.  The client
//! is accepted on a vhost whose one route goes to the origin; the
//! origin's connect is made, or failed when the control byte says so,
//! and its bytes read in as the proxy takes them; the client's output
//! is written a few bytes at a time, so the buffers fill and the holds
//! happen.  A second control byte paces the origin, as the first does
//! the client: how much of what the proxy sends it is taken, and how
//! much of its own it gives, each turn, and how many turns the connect
//! to it waits for its answer; and whether the client, rather than
//! closing as soon as it has sent all it had, waits until nothing more
//! comes; 0 is an origin that takes and gives all it can and is
//! connected at once, and a client that closes at once.  The oracles: nothing panics; a request the proxy took on is
//! answered, with the origin's status or a page; the first answer's
//! body, read plainly on both sides, is the origin's in order, as far
//! as the client's answer goes, and all of it when the client is told
//! that is all; and the proxy's buffers never pass their capacity (their
//! type sees to it, so a panic there is a finding).

use npro_core::random::SeededRandom;
use npro_core::time::Instant;
use npro_h1::server::Config;
use npro_io::driver::{Buffers, Io, NetBuffers, Want};
use npro_proxy::{
    Act, Asked, Side, Storage, Upstream, answer, moved, on_event, origin_gone, start,
};
use npro_ss::event::{Filled, Kind};
use npro_ss::id::{ConnId, ListenerId, StreamId};
use npro_ss::policy::{H2, Listener, Match, Route, Tls, Vhost, Ws};
use npro_ss::ss::{ConnStorage, Slot, Ss};

use crate::targets::{control, finding};

const TARGET: &str = "proxy";

const T0: Instant = Instant::from_micros(1_000_000_000);

/// The most events one look at the streams may give before it is a
/// finding.
const MAX_EVENTS: usize = 4096;

pub(crate) const UP: Upstream<'static> = Upstream {
    address: "unix:/origin",
    path: "/o",
    host: "origin",
};

const ROUTES: [Route<'static>; 1] = [Route {
    path: "/",
    matching: Match::Prefix,
    to: "proxy",
    ws: Ws::NotTaken,
    headers: &[],
    guard: None,
}];

pub(crate) const VHOSTS: [Vhost<'static>; 1] = [Vhost {
    name: "fuzz",
    routes: &ROUTES,
    headers: &[],
    not_found: None,
}];

#[derive(Debug, Default)]
enum App {
    #[default]
    Idle,
    Answered,
    Proxy(Box<Side<Vec<u8>>>),
}

type S<'s> = Ss<'s, App, Vec<u8>, SeededRandom>;

fn side_of(u: &mut App) -> Option<&mut Side<Vec<u8>>> {
    match u {
        App::Proxy(s) => Some(s),
        App::Idle | App::Answered => None,
    }
}

/// A side's storage: small, so the holds come, with room for a held
/// giver's piece.
fn storage() -> Storage<Vec<u8>> {
    Storage {
        staging: vec![0; 2048],
        out: vec![0; 2048],
    }
}

/// Small buffers, so bodies are many pieces and the holds come.
fn slot() -> Slot<App, Vec<u8>, SeededRandom> {
    Slot::new(ConnStorage {
        h1: npro_h1::Storage {
            table: vec![0; 1024],
            out: vec![0; npro_h1::server::MIN_OUT],
        },
        bufs: Buffers {
            rx: vec![0; 256],
            tx: vec![0; 256],
            inflate: Vec::new(),
        },
        net: NetBuffers {
            rx: Vec::new(),
            tx: Vec::new(),
        },
        h2: Vec::new(),
    })
}

enum Then {
    Nothing,
    Start(StreamId, Box<Asked>),
    Status(StreamId, u16),
    Acts(npro_proxy::Acts),
}

/// The front, as the proxy's tests have it; counts the requests taken on.
fn events(ss: &mut S<'_>, taken: &mut usize) {
    for _ in 0..MAX_EVENTS {
        let Some(ev) = ss.poll_event(T0) else {
            return;
        };
        let (stream, user) = (ev.stream, ev.user);
        let then = match (user, ev.kind) {
            (App::Idle | App::Answered, Kind::ServerTxn(txn)) => match Asked::of(&UP, &txn) {
                Ok(asked) => Then::Start(stream, Box::new(asked)),
                Err(e) => Then::Status(stream, e.status()),
            },
            (App::Answered, Kind::Tx(tx)) => {
                tx.fill(|_| Filled::Last(0));
                Then::Nothing
            }
            (App::Proxy(side), kind) => Then::Acts(on_event(stream, side, kind)),
            (App::Idle | App::Answered, _) => Then::Nothing,
        };
        match then {
            Then::Nothing => {}
            Then::Status(s, code) => {
                if ss.status(T0, s, code).is_ok() {
                    if let Ok(u) = ss.user(s) {
                        *u = App::Answered;
                    }
                    let _ = ss.request_tx(s);
                }
            }
            Then::Start(client, asked) => {
                *taken = taken.saturating_add(1);
                match start(&UP, &asked, client, ss, storage(), storage(), |s| {
                    App::Proxy(Box::new(s))
                }) {
                    Ok(side) => {
                        if let Ok(u) = ss.user(client) {
                            *u = App::Proxy(Box::new(side));
                        }
                    }
                    Err(e) => {
                        if ss.status(T0, client, e.status()).is_ok() {
                            if let Ok(u) = ss.user(client) {
                                *u = App::Answered;
                            }
                            let _ = ss.request_tx(client);
                        }
                    }
                }
            }
            Then::Acts(acts) => {
                for a in acts.iter() {
                    apply(ss, a);
                }
            }
        }
    }
    finding(
        TARGET,
        format_args!("more than {MAX_EVENTS} events at once"),
    );
}

fn apply(ss: &mut S<'_>, a: Act) {
    match a {
        Act::Move { from, to } => moved(ss, from, to, side_of),
        // refused only for a stream that is gone
        Act::Answer { client, origin } => drop(answer(ss, T0, client, origin, side_of)),
        Act::Status(s, code) => {
            if ss.status(T0, s, code).is_ok() {
                if let Ok(u) = ss.user(s) {
                    *u = App::Answered;
                }
                let _ = ss.request_tx(s);
            }
        }
        Act::OriginGone { client, origin } => origin_gone(ss, T0, client, origin, side_of),
        Act::Over { client, origin } => {
            if let Ok(u) = ss.user(client) {
                *u = App::Idle;
            }
            let _ = ss.destroy(T0, origin);
        }
        Act::Destroy(s) => drop(ss.destroy(T0, s)),
        Act::RequestTx(s) => drop(ss.request_tx(s)),
        Act::Flow(s, f) => drop(ss.flow(s, f)),
    }
}

/// Carries a connection's close along, if it asks: whether it is gone.
fn settle(ss: &mut S<'_>, c: ConnId) -> bool {
    match ss.want(T0, c) {
        Ok(Want::HalfClose) => {
            let _ = ss.half_closed(T0, c);
            false
        }
        Ok(Want::Release(_)) => {
            let _ = ss.released(T0, c);
            true
        }
        Ok(Want::Io(_)) => false,
        Err(_) => true,
    }
}

/// The origin's turn: what the proxy sent it taken, its bytes read in,
/// its close once it has sent all it had, and its connection carried
/// along.  Whether anything moved, and whether the connection is gone.
fn origin_turn(
    ss: &mut S<'_>,
    oc: ConnId,
    pace: usize,
    from_origin: &mut &[u8],
    origin_fin: &mut bool,
    taken: &mut usize,
) -> (bool, bool) {
    let mut moved = false;
    if let Ok(Want::Io(io)) = ss.want(T0, oc) {
        if let Some(w) = io.write {
            let n = w.len().min(pace);
            let _ = ss.write_done(T0, oc, n);
            moved = true;
        }
    }
    if from_origin.is_empty() {
        if !*origin_fin {
            *origin_fin = true;
            if ss.read_done(T0, oc, 0).is_ok() {
                moved = true;
            }
        }
    } else if let Ok(n) = ss.received(
        T0,
        oc,
        from_origin
            .get(..pace.min(from_origin.len()))
            .unwrap_or_default(),
    ) {
        *from_origin = from_origin.get(n..).unwrap_or_default();
        moved |= n > 0;
    }
    events(ss, taken);
    let gone = settle(ss, oc);
    moved |= gone;
    events(ss, taken);
    (moved, gone)
}

/// The most of a body the reading below takes: the inputs are far
/// shorter.
const MAX_BODY: usize = 1 << 20;

/// How a response's body is framed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Framing {
    Length,
    Chunked,
    /// To the connection's close: where it ends is not in the bytes.
    Close,
}

/// A response, as a plain reading of RFC 9112 finds it.
#[derive(Debug)]
struct Read {
    status: u16,
    framing: Framing,
    body: Vec<u8>,
    /// The body's end was in the bytes: its length, or the last chunk.
    complete: bool,
}

/// `bytes` read as a response with a body: a status line and CRLF
/// header lines, framed by one `content-length` of digits, by
/// `transfer-encoding: chunked` alone with chunks with no extensions or
/// trailers, or by the close.  `None` for anything less plain, which
/// the oracle does not judge, rather than read it some way the proxy
/// may not, and for the statuses with no body.
fn read_response(bytes: &[u8]) -> Option<Read> {
    let end = bytes.windows(4).position(|w| w == b"\r\n\r\n")?;
    let (head, rest) = bytes.split_at(end.checked_add(4)?);
    let head = head.get(..end)?;
    let mut lines = head.split(|b| *b == b'\n');
    let line = lines.next()?.strip_suffix(b"\r")?;
    let status = match line.strip_prefix(b"HTTP/1.")? {
        [b'0' | b'1', b' ', d @ ..] => d.get(..3)?,
        _ => return None,
    };
    let status: u16 = core::str::from_utf8(status).ok()?.parse().ok()?;
    if !(200..600).contains(&status) || status == 204 || status == 304 {
        return None;
    }
    let (mut length, mut chunked) = (None::<usize>, false);
    for l in lines {
        let l = l.strip_suffix(b"\r").unwrap_or(l);
        let colon = l.iter().position(|b| *b == b':')?;
        let (name, value) = l.split_at(colon);
        let value = value.get(1..)?.trim_ascii();
        if name.is_empty() || !name.iter().all(u8::is_ascii_graphic) || l.contains(&b'\r') {
            return None;
        }
        if name.eq_ignore_ascii_case(b"content-length") {
            if length.is_some() || value.is_empty() || !value.iter().all(u8::is_ascii_digit) {
                return None;
            }
            length = Some(core::str::from_utf8(value).ok()?.parse().ok()?);
        } else if name.eq_ignore_ascii_case(b"transfer-encoding") {
            if chunked || !value.eq_ignore_ascii_case(b"chunked") {
                return None;
            }
            chunked = true;
        }
    }
    let read = |framing, body: &[u8], complete| Read {
        status,
        framing,
        body: body.to_vec(),
        complete,
    };
    match (length, chunked) {
        (Some(_), true) => None,
        (Some(n), false) => {
            if n > MAX_BODY {
                return None;
            }
            let body = rest.get(..n).unwrap_or(rest);
            Some(read(Framing::Length, body, body.len() == n))
        }
        (None, true) => {
            dechunk(rest).map(|(body, complete)| read(Framing::Chunked, &body, complete))
        }
        (None, false) => Some(read(Framing::Close, rest, false)),
    }
}

/// The chunked coding's data, and whether its last chunk was there; `None`
/// for a size line with anything but hex digits.
fn dechunk(mut rest: &[u8]) -> Option<(Vec<u8>, bool)> {
    let mut body = Vec::new();
    loop {
        let Some(eol) = rest.windows(2).position(|w| w == b"\r\n") else {
            return Some((body, false));
        };
        let size = rest.get(..eol)?;
        if size.is_empty() || size.len() > 6 || !size.iter().all(u8::is_ascii_hexdigit) {
            return None;
        }
        let n = usize::from_str_radix(core::str::from_utf8(size).ok()?, 16).ok()?;
        rest = rest.get(eol.checked_add(2)?..)?;
        if n == 0 {
            return Some((body, rest.starts_with(b"\r\n")));
        }
        let Some(data) = rest.get(..n) else {
            body.extend_from_slice(rest);
            return Some((body, false));
        };
        body.extend_from_slice(data);
        rest = rest.get(n..)?;
        match rest {
            [b'\r', b'\n', more @ ..] => rest = more,
            [] | [b'\r'] => return Some((body, false)),
            _ => return None,
        }
    }
}

/// The origin's body reached the client in order, as far as the
/// client's answer goes, and all of it if the client was told it was
/// all: judged for the first request, when it was not a HEAD, both
/// responses read plainly, and the client's status the origin's and
/// not one the proxy makes itself.
fn check_relayed(from_client: &[u8], from_origin: &[u8], out: &[u8]) {
    if from_client.starts_with(b"HEAD ") {
        return;
    }
    let (Some(o), Some(c)) = (read_response(from_origin), read_response(out)) else {
        return;
    };
    if c.status != o.status || c.status == 502 || c.status == 503 {
        return;
    }
    let prefix = o.body.starts_with(&c.body);
    // told it is all: then it is, and the origin's ended, or was cut
    // only by its close, which ends a body framed by it
    let whole = !c.complete || (c.body == o.body && (o.complete || o.framing == Framing::Close));
    if !prefix || !whole {
        finding(
            TARGET,
            format_args!(
                "origin's {:?} body of {}{}, the client's {:?} of {}{}",
                o.framing,
                o.body.len(),
                if o.complete { "" } else { " (cut)" },
                c.framing,
                c.body.len(),
                if c.complete { "" } else { " (cut)" },
            ),
        );
    }
}

/// The connect asked for, if one is, waits a turn, or is answered once
/// its waiting is done: made, its connection the origin's, or failed.
/// Whether anything moved.
fn connect_turn(
    ss: &mut S<'_>,
    asked: &mut Option<(ConnId, u8)>,
    fails: bool,
    origin: &mut Option<ConnId>,
) -> bool {
    match *asked {
        Some((conn, 0)) => {
            *asked = None;
            if fails {
                let _ = ss.connect_failed(T0, conn);
            } else if ss.connected(T0, conn, None).is_ok() {
                *origin = Some(conn);
            }
            true
        }
        Some((conn, waits)) => {
            *asked = Some((conn, waits.saturating_sub(1)));
            true
        }
        None => false,
    }
}

/// The client's turn: up to `pace` of what the proxy writes it taken
/// into `out`, or its connection carried along.  Whether anything moved,
/// and whether the connection is gone.
fn client_turn(ss: &mut S<'_>, client: ConnId, pace: usize, out: &mut Vec<u8>) -> (bool, bool) {
    match ss.want(T0, client) {
        Ok(Want::Io(Io { write: Some(w), .. })) => {
            let n = w.len().min(pace);
            out.extend_from_slice(w.get(..n).unwrap_or_default());
            let _ = ss.write_done(T0, client, n);
            (true, false)
        }
        Ok(Want::Io(_)) => (false, false),
        Ok(Want::HalfClose | Want::Release(_)) | Err(_) => {
            let gone = settle(ss, client);
            (gone, gone)
        }
    }
}

/// Nothing moved: a patient client closes now, once nothing more comes,
/// and a client that has closed may have been let go by what it was
/// told this turn.  Whether to go on.
fn client_quiet(ss: &mut S<'_>, client: ConnId, patient: bool, fin: &mut bool) -> bool {
    if patient && !*fin {
        *fin = true;
        let _ = ss.read_done(T0, client, 0);
        return true;
    }
    matches!(
        ss.want(T0, client),
        Ok(Want::HalfClose | Want::Release(_)) | Err(_)
    )
}

/// Runs the target: see the module's description.
pub fn proxy(data: &[u8]) {
    let (ctl, rest) = control(data);
    let (origin_ctl, rest) = control(rest);
    // the client's bytes, then the origin's, split where the control
    // byte says, in sixteenths
    let at = rest
        .len()
        .saturating_mul(usize::from(ctl & 15))
        .checked_div(16)
        .unwrap_or(0);
    let (client_bytes, origin_bytes) = rest.split_at(at.min(rest.len()));
    let (mut from_client, mut from_origin) = (client_bytes, origin_bytes);
    let connect_fails = ctl & 16 != 0;
    let pace = usize::from(ctl >> 5).saturating_add(1).saturating_mul(7);
    let origin_pace = match origin_ctl & 7 {
        0 => usize::MAX,
        n => usize::from(n).saturating_mul(5),
    };
    let connect_waits = (origin_ctl >> 3) & 3;
    let patient = origin_ctl & 0x20 != 0;

    let listeners = [Listener {
        name: "fuzz",
        bind: "unix:/fuzz",
        tls: Tls::Plain,
        h1: Config::default(),
        h2: H2::Off,
        vhosts: &VHOSTS,
    }];
    let mut slots = vec![slot(), slot()];
    let mut ss: S<'_> = Ss::new(&listeners, &mut slots)
        .unwrap_or_else(|e| finding(TARGET, format_args!("policy refused: {e}")));
    let client = ss
        .accepted(T0, ListenerId::new(0), None, None)
        .unwrap_or_else(|e| finding(TARGET, format_args!("not accepted: {e}")));
    let mut origin: Option<ConnId> = None;
    // a connect asked for, and how many more turns it waits
    let mut asked: Option<(ConnId, u8)> = None;
    let mut taken = 0;
    let mut out = Vec::new();
    let mut client_gone = false;
    // each side closes once it has sent all it had
    let mut client_fin = false;
    let mut origin_fin = false;
    for _ in 0..200_000 {
        let mut moved_any = false;
        if !client_gone && !from_client.is_empty() {
            if let Ok(n) = ss.received(T0, client, from_client) {
                from_client = from_client.get(n..).unwrap_or_default();
                moved_any |= n > 0;
            }
        } else if !client_gone && !client_fin && !patient {
            client_fin = true;
            if ss.read_done(T0, client, 0).is_ok() {
                moved_any = true;
            }
        }
        if asked.is_none() {
            asked = ss.next_connect().map(|(conn, _)| (conn, connect_waits));
        }
        moved_any |= connect_turn(&mut ss, &mut asked, connect_fails, &mut origin);
        events(&mut ss, &mut taken);
        if let Some(oc) = origin {
            let (moved, gone) = origin_turn(
                &mut ss,
                oc,
                origin_pace,
                &mut from_origin,
                &mut origin_fin,
                &mut taken,
            );
            moved_any |= moved;
            if gone {
                origin = None;
            }
        }
        if !client_gone {
            let (moved, gone) = client_turn(&mut ss, client, pace, &mut out);
            moved_any |= moved;
            client_gone = gone;
            events(&mut ss, &mut taken);
        }
        if !moved_any {
            if client_gone || !client_quiet(&mut ss, client, patient, &mut client_fin) {
                break;
            }
            client_gone = settle(&mut ss, client);
        }
    }
    // a client that went before its answer (one that stopped short of
    // its upload, say) got none; one still there must have one
    // answered in the version the request asked in
    if taken > 0 && !client_gone && !out.starts_with(b"HTTP/1.") {
        finding(
            TARGET,
            format_args!("a request taken on, {} bytes answered", out.len()),
        );
    }
    if taken > 0 && !connect_fails {
        check_relayed(client_bytes, origin_bytes, &out);
    }
}
