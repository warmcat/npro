//! npro-h2's server connection, driven by frames as C's `fuzz-h2` drives
//! its h2 parser: after an h2c upgrade, the peer's preface and an empty
//! SETTINGS, the input is whatever follows, arriving in pieces, the host
//! adopting every stream the peer opens with storage of its own and
//! answering every request with a short body.
//!
//! The control byte chooses the pieces and, so the host is not always
//! the same quick one, three things more, all off with a control byte
//! of 0, as C's corpus is seeded: its top two bits the room each write
//! is given, from 16K down to 80 bytes, a little more than its longest
//! send that cannot be split; bit 5 whether time passes, the connection
//! told of each deadline as it falls due: three seconds at each empty
//! piece, a read that found nothing, and once the input is all in, the
//! peer gone quiet rather than gone, until the connection closes; and
//! bit 4 whether a request is answered only once the next piece has
//! come, and with the peer quiet, not at all.  An answer's payload goes as the connection takes it, when the
//! stream can take it.
//!
//! What is checked: nothing panics; a look at the connection with no new
//! input comes to an end; what it writes fits the room it was given;
//! a deadline told is no longer due; a connection whose peer goes
//! quiet closes within its timeouts; every storage lent to a stream
//! comes back, by the end if not before, saying it was told its request
//! exactly when it was, and answered with the host's status when the
//! host answered it; and once the connection is closed nothing more is
//! told of what comes.

use core::time::Duration;

use npro_core::close::Close;
use npro_core::time::Instant;
use npro_h1::Storage;
use npro_h1::server::{self as h1, NoPayload, TxSource};
use npro_h1::transaction::Response;
use npro_h2::frame::StreamId;
use npro_h2::server::{Config, Event, Server};

use crate::targets::{Pieces, control, finding};

const TARGET: &str = "h2-server";

const MAX_INPUT: usize = 64 * 1024;

/// The h2c upgrade C's `fuzz-h2` sends first, with the settings of its
/// `HTTP2-Settings` (a table of 4096, 128 streams, a window of 65535,
/// frames of 16384), in the base64url RFC 7540 3.2.1 asks for, where
/// C's prelude has standard base64.
const H2C: &[u8] = b"GET / HTTP/1.1\r\nHost: fuzz\r\nConnection: Upgrade\r\n\
                   Upgrade: h2c\r\nHTTP2-Settings: AAEAABAAAAMAAACAAAQAAP__AAUAAEAA\r\n\r\n";

/// Then the preface and an empty SETTINGS.
const PREFACE: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n\x00\x00\x00\x04\x00\x00\x00\x00\x00";

/// The most looks the connection is given at what it has before it is
/// held never to stop: a bound on looking, not a tally of events.
const MAX_TURNS: usize = 4096;

/// The body every request is answered with.
const BODY: &[u8] = b"fuzzed";

/// The storage a stream is lent: its table this long, so that the limits
/// are within reach.
const TABLE: usize = 512;

/// The room each write is given, as the control byte's top two bits
/// choose: plenty, some, little, and the least that holds every send the
/// connection makes whole or not at all, the longest of which is the h2c
/// upgrade's 101, 71 bytes.
const ROOMS: [usize; 4] = [16 * 1024, 1024, 128, 80];

/// How much time passes at an empty read, and at each step once the peer
/// is quiet, when time passes.
const STEP: Duration = Duration::from_secs(3);

/// The steps a quiet peer's connection is given to close: two minutes,
/// four times the longest of C's timeouts.
const QUIET_STEPS: usize = 40;

/// The stream's payload: what is left of the body.
struct Payload(&'static [u8]);

impl TxSource for Payload {
    fn fill(&mut self, buf: &mut [u8]) -> usize {
        let n = self.0.len().min(buf.len());
        if let (Some(dst), Some(src)) = (buf.get_mut(..n), self.0.get(..n)) {
            dst.copy_from_slice(src);
        }
        self.0 = self.0.get(n..).unwrap_or_default();
        n
    }
}

/// The storage a stream is lent.
fn storage() -> Storage<Vec<u8>> {
    Storage {
        table: vec![0u8; TABLE],
        out: vec![0u8; h1::MIN_OUT],
    }
}

/// The h2 server past the h2c upgrade: C's `fuzz-h2` prelude, less the
/// preface, which goes in as input does.
fn upgraded(now: Instant) -> Option<Server<Vec<u8>>> {
    let mut h1 = h1::Server::new(storage(), h1::Config::default(), now).ok()?;
    if h1.rx(now, H2C).event != Some(h1::Event::Request) {
        finding(TARGET, format_args!("the h2c request was not taken"));
    }
    let settings = h1.h2c_asked().flatten()?.to_vec();
    let (request, out) = h1.into_request();
    Server::from_h2c(
        vec![0u8; 65536],
        Config::new(),
        request,
        out,
        &settings,
        now,
    )
    .ok()
}

/// The host: the connection, how many storages it has lent, where it
/// pulls output into and how much of that each write may have, and the
/// requests it has yet to answer and the answers whose payload is still
/// to go.
struct Host {
    s: Server<Vec<u8>>,
    lent: usize,
    out: Vec<u8>,
    room: usize,
    defer: bool,
    unanswered: Vec<StreamId>,
    owing: Vec<(StreamId, Payload)>,
    /// The streams told their request, and those of them answered.
    told: Vec<StreamId>,
    answered: Vec<StreamId>,
}

impl Host {
    /// Answers the request on `sid`: its payload goes as the stream can
    /// take it.
    fn answer(&mut self, sid: StreamId) {
        let len = u64::try_from(BODY.len()).unwrap_or(0);
        let r = Response {
            status: 200,
            content_type: Some(b"text/plain"),
            content_length: Some(len),
            headers: &[],
        };
        if self.s.respond(sid, &r).is_ok() {
            self.owing.push((sid, Payload(BODY)));
            self.answered.push(sid);
        }
    }

    /// Answers the requests held over.
    fn answer_held(&mut self) {
        for sid in core::mem::take(&mut self.unanswered) {
            self.answer(sid);
        }
    }

    /// Pulls what the connection writes, into the room it is given: how
    /// much.
    fn pull(
        &mut self,
        now: Instant,
        src: &mut dyn TxSource,
        for_stream: Option<StreamId>,
    ) -> usize {
        let room = self.out.get_mut(..self.room).unwrap_or_default();
        let tx = self.s.tx(now, room, src, for_stream);
        if tx.written > self.room {
            finding(
                TARGET,
                format_args!("wrote {} into {}", tx.written, self.room),
            );
        }
        tx.written
    }

    /// Pulls the payload of each stream that can take it, completing
    /// those whose payload has all gone: whether any went.
    fn pull_owed(&mut self, now: Instant) -> bool {
        let mut moved = false;
        for (sid, mut src) in core::mem::take(&mut self.owing) {
            if self.s.takes_payload(sid, self.room) {
                moved |= self.pull(now, &mut src, Some(sid)) > 0;
                if src.0.is_empty() {
                    self.s.complete(sid, now);
                    moved = true;
                    continue;
                }
            }
            self.owing.push((sid, src));
        }
        moved
    }

    /// What the host does with an event.
    fn on(&mut self, event: Option<(StreamId, Event<'_>)>, now: Instant) {
        match event {
            Some((_, Event::StreamOpened)) => {
                if self.s.adopt(storage(), now).is_err() {
                    finding(TARGET, format_args!("storage refused"));
                }
                self.lent = self.lent.saturating_add(1);
            }
            Some((sid, Event::Request)) => {
                self.told.push(sid);
                if self.defer {
                    self.unanswered.push(sid);
                } else {
                    self.answer(sid);
                }
            }
            Some((_, Event::Body(_) | Event::BodyEnd | Event::Ws(_))) | None => {}
        }
    }

    /// Takes back the streams over, forgetting what they were owed.
    fn take_closed(&mut self) -> bool {
        let mut any = false;
        while let Some((closed, back)) = self.s.take_closed() {
            let sid = closed.stream;
            self.lent = self.lent.saturating_sub(1);
            if back.table.len() != TABLE {
                finding(TARGET, format_args!("not the storage lent"));
            }
            let told = self.told.contains(&sid);
            let answered = self.answered.contains(&sid);
            if closed.told != told || (answered && closed.answered != Some(200)) {
                finding(
                    TARGET,
                    format_args!("{sid} over as {closed:?}, told {told}, answered {answered}"),
                );
            }
            self.told.retain(|s| *s != sid);
            self.answered.retain(|s| *s != sid);
            self.unanswered.retain(|s| *s != sid);
            self.owing.retain(|(s, _)| *s != sid);
            any = true;
        }
        any
    }

    /// The peer gone quiet after `now`: time passes in steps, the
    /// connection told of each deadline as it falls due and writing as it
    /// would, until it closes, which it must.  Answers held stay held, the
    /// application gone quiet too, so the timeouts must see to them.
    fn quiet(&mut self, mut now: Instant) {
        for _ in 0..QUIET_STEPS {
            now = now.saturating_add(STEP);
            self.deadlines(now);
            if self.drive(&mut [], now).is_none() {
                return;
            }
        }
        finding(
            TARGET,
            format_args!("the peer quiet, the connection never closed"),
        );
    }

    /// Tells the connection of a deadline that is due at `now`: once told,
    /// it is due no longer.
    fn deadlines(&mut self, now: Instant) {
        if self.s.next_deadline().is_some_and(|d| d <= now) {
            self.s.deadline_passed(now);
            if self.s.close().is_none() && self.s.next_deadline().is_some_and(|d| d <= now) {
                finding(TARGET, format_args!("a deadline told is still due"));
            }
        }
    }

    /// Gives the connection `input` until it takes nothing more and
    /// nothing moves: how much it took, or `None` once it is closed.
    fn drive(&mut self, input: &mut [u8], now: Instant) -> Option<usize> {
        let mut at = 0usize;
        for _ in 0..MAX_TURNS {
            let rest = input.get_mut(at..).unwrap_or_default();
            let rx = self.s.rx(now, rest, &mut []);
            let consumed = rx.consumed;
            let mut moved = consumed > 0 || rx.event.is_some();
            self.on(rx.event, now);
            at = at.saturating_add(consumed);
            if self.s.wants_write() {
                moved |= self.pull(now, &mut NoPayload, None) > 0;
            }
            moved |= self.pull_owed(now);
            moved |= self.take_closed();
            if let Some(c) = self.s.close() {
                // closed: what comes is dropped, as C keeps the read
                // drained, and nothing is told of it
                let mut more = [1u8, 2, 3];
                let again = self.s.rx(now, &mut more, &mut []);
                if let Some(e) = again.event {
                    finding(TARGET, format_args!("told {e:?} after {c:?}"));
                }
                return None;
            }
            if !moved {
                return Some(at);
            }
        }
        finding(TARGET, format_args!("the connection never stops moving"))
    }
}

/// The h2 server connection, driven by the frames in the input.
pub fn h2_server(data: &[u8]) {
    let (ctl, bytes) = control(data);
    if bytes.len() > MAX_INPUT {
        return;
    }
    let mut now = Instant::from_micros(1_000_000);
    let Some(s) = upgraded(now) else {
        finding(TARGET, format_args!("no server from the upgrade"));
    };
    let room = ROOMS
        .get(usize::from(ctl >> 6))
        .copied()
        .unwrap_or(16 * 1024);
    let timed = ctl & 0x20 != 0;
    let mut host = Host {
        s,
        lent: 0,
        out: vec![0u8; room],
        room,
        defer: ctl & 0x10 != 0,
        unanswered: Vec::new(),
        owing: Vec::new(),
        told: Vec::new(),
        answered: Vec::new(),
    };
    let mut input = [PREFACE, bytes].concat();
    // what arrived and is not yet taken: at..seen, as a driver holds it
    let (mut at, mut seen) = (0usize, 0usize);
    let mut live = true;
    let sizes: Vec<usize> = Pieces::new(ctl, &input).map(<[u8]>::len).collect();
    for n in sizes {
        if timed && n == 0 {
            now = now.saturating_add(STEP);
            host.deadlines(now);
        }
        host.answer_held();
        seen = seen.saturating_add(n);
        let Some(window) = input.get_mut(at..seen) else {
            break;
        };
        let Some(took) = host.drive(window, now) else {
            live = false;
            break;
        };
        at = at.saturating_add(took);
    }
    if live && timed {
        host.quiet(now);
        live = false;
    }
    if live {
        // the peer is gone: every stream ends, and its storage comes back
        host.s.rx_closed(now);
        if host.s.close() != Some(Close::Shutdown) {
            finding(TARGET, format_args!("not closing after the peer's FIN"));
        }
        host.pull(now, &mut NoPayload, None);
    }
    host.take_closed();
    if host.lent != 0 {
        finding(
            TARGET,
            format_args!("{} storages not given back", host.lent),
        );
    }
}
