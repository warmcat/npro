//! The server against C's behaviour, where no transcript pins it: the
//! transcripts replay in npro-test.

extern crate alloc;

use alloc::vec;
use alloc::vec::Vec;

use npro_h1::head::{Config as HeadConfig, Head, Side};
use npro_h1::server::NoPayload;

use super::*;
use crate::frame::FrameType;

const T0: Instant = Instant::from_micros(1_000_000);

/// The peer's preface and an empty SETTINGS.
const PREFACE_AND_SETTINGS: &[u8] =
    b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n\x00\x00\x00\x04\x00\x00\x00\x00\x00";

const SID1: StreamId = match StreamId::new(1) {
    Some(s) => s,
    None => StreamId::MAX,
};

fn sid(v: u32) -> StreamId {
    StreamId::new(v).unwrap()
}

fn server() -> Server<Vec<u8>> {
    Server::new(vec![0u8; 65536], Config::new(), T0).unwrap()
}

/// A connection with `config`, past its preface and settings, everything
/// written.
fn established_with(config: Config) -> Server<Vec<u8>> {
    let mut s = Server::new(vec![0u8; 65536], config, T0).unwrap();
    let mut input = PREFACE_AND_SETTINGS.to_vec();
    s.rx(T0, &mut input, &mut []);
    drain(&mut s, &mut NoPayload, None);
    s
}

/// A connection past its preface and settings, everything written.
fn established() -> Server<Vec<u8>> {
    established_with(Config::new())
}

/// Everything the server writes now, pulled with room to spare until it
/// writes nothing more, as a carrier pulls.
fn drain(s: &mut Server<Vec<u8>>, src: &mut dyn TxSource, for_stream: Option<StreamId>) -> Vec<u8> {
    let mut all = Vec::new();
    let mut out = vec![0u8; 65536];
    loop {
        let tx = s.tx(T0, &mut out, src, for_stream);
        if tx.written == 0 {
            return all;
        }
        all.extend_from_slice(&out[..tx.written]);
    }
}

/// A GOAWAY's reason as C sends it: at most 31 bytes of it.
fn reason(r: &[u8]) -> &[u8] {
    &r[..r.len().min(31)]
}

/// A frame, header and payload.
fn frame(kind: FrameType, flags: Flags, stream: u32, payload: &[u8]) -> Vec<u8> {
    let mut out = vec![0u8; payload.len().checked_add(9).unwrap()];
    let n = frame::write_frame(&mut out, kind, flags, sid(stream), payload).unwrap();
    out.truncate(n);
    out
}

/// A request's block, literal without indexing: `fields` after the
/// pseudo-headers of a `method` for `path`.
fn block(method: &[u8], path: &[u8], fields: &[(&[u8], &[u8])]) -> Vec<u8> {
    let mut buf = vec![0u8; 1024];
    let mut e = hpack::Encoder::new(&mut buf);
    e.header(b":method", method).unwrap();
    e.header(b":scheme", b"http").unwrap();
    e.header(b":path", path).unwrap();
    e.header(b":authority", b"a").unwrap();
    for (n, v) in fields {
        e.header(n, v).unwrap();
    }
    let n = e.len();
    buf.truncate(n);
    buf
}

/// A GET for `path`, whole in one HEADERS.
fn get(stream: u32, path: &[u8]) -> Vec<u8> {
    frame(
        FrameType::Headers,
        Flags::END_HEADERS | Flags::END_STREAM,
        stream,
        &block(b"GET", path, &[]),
    )
}

/// A POST whose body is still to come, `fields` in its head.
fn post(stream: u32, fields: &[(&[u8], &[u8])]) -> Vec<u8> {
    frame(
        FrameType::Headers,
        Flags::END_HEADERS,
        stream,
        &block(b"POST", b"/", fields),
    )
}

/// An event, its bytes owned.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Owned {
    Opened,
    Request,
    Body(Vec<u8>),
    BodyEnd,
}

fn storage() -> Storage<Vec<u8>> {
    Storage {
        table: vec![0u8; 4096],
        out: vec![0u8; 2048],
    }
}

/// Hands `input` to the server until it takes nothing more, adopting
/// every stream opened: the events, in order.
fn feed(s: &mut Server<Vec<u8>>, input: &[u8]) -> Vec<(StreamId, Owned)> {
    let mut input = input.to_vec();
    let mut at = 0usize;
    let mut events = Vec::new();
    loop {
        let rx = s.rx(T0, &mut input[at..], &mut []);
        at = at.checked_add(rx.consumed).unwrap();
        match rx.event {
            Some((id, Event::StreamOpened)) => {
                s.adopt(storage(), T0).unwrap();
                events.push((id, Owned::Opened));
            }
            Some((id, Event::Request)) => events.push((id, Owned::Request)),
            Some((id, Event::Body(b))) => events.push((id, Owned::Body(b.to_vec()))),
            Some((id, Event::BodyEnd)) => events.push((id, Owned::BodyEnd)),
            // the ws tests read the ws events themselves
            #[cfg(feature = "ws")]
            Some((_, Event::Ws(_))) => {}
            None => {
                if rx.consumed == 0 {
                    return events;
                }
            }
        }
    }
}

/// The payload of a 200.
struct Text(&'static [u8]);
impl TxSource for Text {
    fn fill(&mut self, buf: &mut [u8]) -> usize {
        let n = self.0.len().min(buf.len());
        buf[..n].copy_from_slice(&self.0[..n]);
        self.0 = &self.0[n..];
        n
    }
}

fn ok(len: u64) -> Response<'static> {
    Response {
        status: 200,
        content_type: Some(b"text/plain"),
        content_length: Some(len),
        headers: &[],
    }
}

/// A frame as written: type, flags, sid, payload.
type Wire = (u8, u8, u32, Vec<u8>);

/// The frames in `bytes`.
fn frames(bytes: &[u8]) -> Vec<Wire> {
    let mut out = Vec::new();
    let mut rest = bytes;
    while let Some((head, after)) = rest.split_first_chunk::<9>() {
        let len = usize::from(head[2]) | usize::from(head[1]) << 8 | usize::from(head[0]) << 16;
        let stream = u32::from_be_bytes([head[5], head[6], head[7], head[8]]);
        let (payload, next) = after.split_at(len);
        out.push((head[3], head[4], stream, payload.to_vec()));
        rest = next;
    }
    assert!(rest.is_empty(), "a partial frame");
    out
}

/// What an established connection answers `input` with, the frames
/// written after it.
fn answer(input: &[u8]) -> Vec<Wire> {
    let mut s = established();
    feed(&mut s, input);
    frames(&drain(&mut s, &mut NoPayload, None))
}

/// The GOAWAY `input` brings on an established connection: the reason it
/// carries, after the last sid and the code.
fn verdict(input: &[u8]) -> Vec<u8> {
    let f = answer(input);
    let last = f.last().expect("nothing written");
    assert_eq!(last.0, 7, "not a GOAWAY: {last:?}");
    last.3[8..].to_vec()
}

/// A `WINDOW_UPDATE` with `credit`.
fn window(stream: u32, credit: u32) -> Vec<u8> {
    frame(
        FrameType::WindowUpdate,
        Flags::NONE,
        stream,
        &credit.to_be_bytes(),
    )
}

/// A `RST_STREAM` as written.
fn rst(stream: u32, code: ErrorCode) -> Wire {
    (3, 0, stream, code.to_u32().to_be_bytes().to_vec())
}

#[test]
fn a_streams_payload_is_asked_for_only_with_credit_for_it() {
    // the peer's INITIAL_WINDOW_SIZE is 0: nothing may go on a stream
    // until it grants a window
    let mut s = server();
    let mut input = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n".to_vec();
    input.extend(frame(
        FrameType::Settings,
        Flags::NONE,
        0,
        &[0, 4, 0, 0, 0, 0],
    ));
    s.rx(T0, &mut input, &mut []);
    drain(&mut s, &mut NoPayload, None);
    feed(&mut s, &get(1, b"/"));
    assert!(!s.takes_payload(SID1, 4096), "not answered");
    s.respond(SID1, &ok(2)).unwrap();
    // the window grants, then the HEADERS
    let head = drain(&mut s, &mut NoPayload, Some(SID1));
    assert!(frames(&head).iter().any(|f| f.0 == 1));
    assert!(!s.takes_payload(SID1, 4096), "no credit on the stream");
    assert!(!s.takes_payload(sid(3), 4096), "no such stream");
    feed(&mut s, &window(1, 10));
    assert!(!s.takes_payload(SID1, 9), "no room for a byte of DATA");
    assert!(s.takes_payload(SID1, 10));
    let out = drain(&mut s, &mut Text(b"ok"), Some(SID1));
    assert_eq!(frames(&out), [(0, 1, 1, b"ok".to_vec())]);
    assert!(!s.takes_payload(SID1, 4096), "over");
}

#[test]
fn the_preface_brings_our_settings_and_the_peers_an_ack() {
    let mut s = server();
    let mut input = PREFACE_AND_SETTINGS.to_vec();
    let len = input.len();
    let rx = s.rx(T0, &mut input, &mut []);
    assert_eq!((rx.consumed, rx.event), (len, None));
    let out = drain(&mut s, &mut NoPayload, None);
    assert_eq!(out.len(), 9 + 36 + 9);
    assert_eq!(&out[..3], [0, 0, 36]);
    assert_eq!(&out[45..], [0, 0, 0, 4, 1, 0, 0, 0, 0]);
    assert!(!s.wants_write());
    assert_eq!(s.close(), None);
}

#[test]
fn a_wrong_preface_drops_the_connection_with_nothing_said() {
    let mut s = server();
    let mut input = *b"GET / HTTP/1.1\r\n";
    let rx = s.rx(T0, &mut input, &mut []);
    assert_eq!(rx.event, None);
    assert_eq!(s.close(), Some(Close::Shutdown));
    assert_eq!(drain(&mut s, &mut NoPayload, None), Vec::<u8>::new());
}

#[test]
fn a_ping_is_answered_with_its_payload_and_the_idle_renewed() {
    let mut s = established();
    let later = T0.saturating_add(Duration::from_secs(3));
    assert_eq!(
        s.next_deadline(),
        Some(T0.saturating_add(Duration::from_secs(5)))
    );
    let mut ping = *b"\x00\x00\x08\x06\x00\x00\x00\x00\x00abcdefgh";
    let rx = s.rx(later, &mut ping, &mut []);
    assert_eq!((rx.consumed, rx.event), (17, None));
    assert_eq!(
        s.next_deadline(),
        Some(later.saturating_add(Duration::from_secs(5)))
    );
    let out = drain(&mut s, &mut NoPayload, None);
    assert_eq!(out, b"\x00\x00\x08\x06\x01\x00\x00\x00\x00abcdefgh");
}

#[test]
fn past_the_idle_timeout_it_closes_with_no_goaway() {
    let mut s = established();
    s.deadline_passed(T0.saturating_add(Duration::from_secs(5)));
    assert_eq!(s.close(), Some(Close::Shutdown));
    assert_eq!(drain(&mut s, &mut NoPayload, None), Vec::<u8>::new());
}

#[test]
fn the_dynamic_tables_storage_must_be_the_advertised_size() {
    assert_eq!(
        Server::new(vec![0u8; 4096], Config::new(), T0)
            .map(|_| ())
            .map_err(|(e, t)| (e, t.len())),
        Err((NewError::TableSize, 4096))
    );
    let mut small = Settings::STOCK;
    small.set(Id::HeaderTableSize, 4096);
    let cfg = Config::new().with_settings(small).unwrap();
    assert!(Server::new(vec![0u8; 4096], cfg, T0).is_ok());
    let mut many = Settings::STOCK;
    many.set(Id::MaxConcurrentStreams, 25);
    assert_eq!(
        Config::new().with_settings(many).map(|_| ()),
        Err(ConfigError::TooManyStreams)
    );
}

#[test]
fn a_get_opens_a_stream_the_host_adopts_and_the_answer_ends_it() {
    let mut s = established();
    let got = feed(&mut s, &get(1, b"/x?a=1"));
    assert_eq!(got, [(SID1, Owned::Opened), (SID1, Owned::Request)]);
    let t = s.request(SID1).unwrap();
    // :path into the method's token, Host from :authority
    assert_eq!(t.first(Token::GetUri), Some(&b"/x"[..]));
    assert_eq!(t.first(Token::UriArgs), Some(&b"a=1"[..]));
    assert_eq!(t.first(Token::Host), Some(&b"a"[..]));
    assert!(s.is_awaiting_answer(SID1));
    s.respond(SID1, &ok(2)).unwrap();
    assert!(!s.is_awaiting_answer(SID1));
    let out = drain(&mut s, &mut Text(b"ok"), Some(SID1));
    let f = frames(&out);
    // the window grants at the open, then the answer
    assert_eq!(&f[0], &(8, 0, 1, 0x4_0000u32.to_be_bytes().to_vec()));
    assert_eq!(&f[1], &(8, 0, 0, 0x4_0000u32.to_be_bytes().to_vec()));
    assert_eq!((f[2].0, f[2].1, f[2].2), (1, 4, 1));
    assert_eq!(&f[3], &(0, 1, 1, b"ok".to_vec()));
    assert_eq!(f.len(), 4);
    // both sides ended: once the application is done with it, the
    // stream is over, its storage back
    assert!(s.take_closed().is_none());
    s.complete(SID1, T0);
    let (closed, storage) = s.take_closed().unwrap();
    assert_eq!(
        closed,
        Closed {
            stream: SID1,
            by_peer: None,
            answered: Some(200),
            sent: u64::try_from(f[2].3.len() + 9 + 11).unwrap(),
            told: true,
        }
    );
    assert_eq!(storage.table.len(), 4096);
    assert!(s.take_closed().is_none());
    assert!(s.request(SID1).is_none());
    assert!(!s.wants_write());
}

#[test]
fn a_refused_stream_is_rst_refused_stream_and_its_block_still_decoded() {
    let mut s = established();
    // the block adds user-agent: abc to the dynamic table, index 62
    let mut b = block(b"GET", b"/", &[]);
    b.extend_from_slice(b"\x7a\x03abc");
    let mut input = frame(
        FrameType::Headers,
        Flags::END_HEADERS | Flags::END_STREAM,
        1,
        &b,
    );
    let len = input.len();
    let rx = s.rx(T0, &mut input, &mut []);
    assert_eq!(rx.event, Some((SID1, Event::StreamOpened)));
    assert_eq!(rx.consumed, 9);
    // held until the host decides
    let held = s.rx(T0, &mut input[9..], &mut []);
    assert_eq!((held.consumed, held.event), (0, None));
    s.refuse(T0).unwrap();
    assert_eq!(s.refuse(T0), Err(NotNow));
    let rest = s.rx(T0, &mut input[9..], &mut []);
    assert_eq!((rest.consumed, rest.event), (len - 9, None));
    let out = drain(&mut s, &mut NoPayload, None);
    assert_eq!(frames(&out), [rst(1, ErrorCode::RefusedStream)]);
    assert!(s.take_closed().is_none());
    // the next stream names the entry: the table stayed in step
    let mut b3 = block(b"GET", b"/", &[]);
    b3.push(0xbe);
    let got = feed(
        &mut s,
        &frame(
            FrameType::Headers,
            Flags::END_HEADERS | Flags::END_STREAM,
            3,
            &b3,
        ),
    );
    assert_eq!(got, [(sid(3), Owned::Opened), (sid(3), Owned::Request)]);
    assert_eq!(
        s.request(sid(3)).unwrap().first(Token::UserAgent),
        Some(&b"abc"[..])
    );
}

#[test]
fn a_body_pending_stream_past_cs_cap_is_refused_by_the_connection() {
    let mut s = established();
    let cl: [(&[u8], &[u8]); 1] = [(b"content-length", b"1")];
    for i in 0..MAX_WAITING {
        let stream = u32::try_from(2 * i + 1).unwrap();
        assert_eq!(feed(&mut s, &post(stream, &cl)).len(), 2, "stream {stream}");
    }
    drain(&mut s, &mut NoPayload, None);
    // the ninth, waiting on its body, is refused without asking the host
    assert_eq!(feed(&mut s, &post(17, &cl)), []);
    let out = drain(&mut s, &mut NoPayload, None);
    assert_eq!(frames(&out), [rst(17, ErrorCode::RefusedStream)]);
    // one with its request whole is taken: the cap is on streams waiting
    assert_eq!(feed(&mut s, &get(19, b"/")).len(), 2);
    assert_eq!(s.close(), None);
}

#[test]
fn past_max_concurrent_streams_is_goaway_and_then_nothing_is_acted_on() {
    let mut small = Settings::STOCK;
    small.set(Id::MaxConcurrentStreams, 2);
    let mut s = established_with(Config::new().with_settings(small).unwrap());
    let cl: [(&[u8], &[u8]); 1] = [(b"content-length", b"1")];
    feed(&mut s, &post(1, &cl));
    feed(&mut s, &post(3, &cl));
    drain(&mut s, &mut NoPayload, None);
    let mut third = post(5, &cl);
    third.extend_from_slice(&frame(FrameType::Ping, Flags::NONE, 0, b"12345678"));
    assert_eq!(feed(&mut s, &third), []);
    assert_eq!(s.close(), None);
    let out = drain(&mut s, &mut NoPayload, None);
    let f = frames(&out);
    // the GOAWAY says the last sid, the next one a stream would have
    // taken as C counts it at a stream's creation, and C's reason; the
    // PING after it was not answered
    assert_eq!(f.len(), 1);
    assert_eq!((f[0].0, f[0].2), (7, 0));
    assert_eq!(&f[0].3[..8], [0, 0, 0, 5, 0, 0, 0, 1]);
    assert_eq!(&f[0].3[8..], b"Another stream not allowed");
    // the connection closes politely once it has gone
    assert_eq!(s.close(), Some(Close::Shutdown));
    assert_eq!(s.take_closed().map(|(c, _)| c.stream), Some(SID1));
    assert!(s.take_closed().is_some());
    assert!(s.take_closed().is_none());
}

#[test]
fn a_post_body_comes_in_pieces_then_its_end() {
    let mut s = established();
    let mut input = post(1, &[(b"content-length", b"5")]);
    input.extend_from_slice(&frame(FrameType::Data, Flags::NONE, 1, b"ab"));
    input.extend_from_slice(&frame(FrameType::Data, Flags::END_STREAM, 1, b"cde"));
    let got = feed(&mut s, &input);
    assert_eq!(
        got,
        [
            (SID1, Owned::Opened),
            (SID1, Owned::Request),
            (SID1, Owned::Body(b"ab".to_vec())),
            (SID1, Owned::Body(b"cde".to_vec())),
            (SID1, Owned::BodyEnd),
        ]
    );
    // answered after the body: the stream ends on our END_STREAM
    s.respond(SID1, &ok(0)).unwrap();
    let out = drain(&mut s, &mut NoPayload, Some(SID1));
    let f = frames(&out);
    assert_eq!((f[2].0, f[2].1), (1, 5));
    assert_eq!(f.len(), 3);
    s.complete(SID1, T0);
    assert_eq!(s.take_closed().map(|(c, _)| c.answered), Some(Some(200)));
}

#[test]
fn a_body_over_its_length_is_a_connection_error() {
    let mut input = post(1, &[(b"content-length", b"2")]);
    input.extend_from_slice(&frame(FrameType::Data, Flags::NONE, 1, b"abc"));
    assert_eq!(verdict(&input), reason(b"More rx than content_length told"));
}

#[test]
fn a_peer_ending_its_side_short_of_its_length_is_a_stream_error() {
    let f = answer(&frame(
        FrameType::Headers,
        Flags::END_HEADERS | Flags::END_STREAM,
        1,
        &block(b"POST", b"/", &[(b"content-length", b"2")]),
    ));
    assert_eq!(f[2], rst(1, ErrorCode::ProtocolError));
}

#[test]
fn data_waits_for_the_peers_credit() {
    let mut s = server();
    // the peer's INITIAL_WINDOW_SIZE is 0, as in the skint transcript
    let mut input = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n".to_vec();
    input.extend_from_slice(&frame(
        FrameType::Settings,
        Flags::NONE,
        0,
        &[0, 4, 0, 0, 0, 0],
    ));
    s.rx(T0, &mut input, &mut []);
    drain(&mut s, &mut NoPayload, None);
    feed(&mut s, &get(1, b"/"));
    s.respond(SID1, &ok(3)).unwrap();
    let mut text = Text(b"abc");
    let f = frames(&drain(&mut s, &mut text, Some(SID1)));
    // the HEADERS go, the DATA waits
    assert_eq!(f.len(), 3);
    assert_eq!(f[2].0, 1);
    assert!(s.take_closed().is_none());
    // a stream window update lets it go, within it
    feed(&mut s, &window(1, 2));
    assert_eq!(
        frames(&drain(&mut s, &mut text, Some(SID1))),
        [(0, 0, 1, b"ab".to_vec())]
    );
    feed(&mut s, &window(1, 100));
    assert_eq!(
        frames(&drain(&mut s, &mut text, Some(SID1))),
        [(0, 1, 1, b"c".to_vec())]
    );
    s.complete(SID1, T0);
    assert!(s.take_closed().is_some());
}

#[test]
fn window_updates_are_checked_as_c_checks_them() {
    assert_eq!(verdict(&window(0, 0)), b"Zero length window update");
    // an idle sid's is refused as any frame for one
    assert_eq!(verdict(&window(7, 1)), b"Frame for idle sid");
    // over 2^31-1 on a stream is the stream's error, on the connection
    // the connection's
    let mut s = established();
    feed(&mut s, &get(1, b"/"));
    drain(&mut s, &mut NoPayload, None);
    feed(&mut s, &window(1, 0x7fff_ffff));
    assert_eq!(
        frames(&drain(&mut s, &mut NoPayload, None)),
        [rst(1, ErrorCode::FlowControlError)]
    );
    feed(&mut s, &window(0, 0x7fff_ffff));
    let f = frames(&drain(&mut s, &mut NoPayload, None));
    assert_eq!(&f[0].3[8..], b"Flow control exceeded max");
}

#[test]
fn the_frame_header_checks_are_cs() {
    for (input, why) in [
        (
            frame(FrameType::Ping, Flags::NONE, 2, b"12345678"),
            &b"Even Stream ID"[..],
        ),
        (
            frame(FrameType::Ping, Flags::NONE, 1, b"12345678"),
            b"Frame for idle sid",
        ),
        (
            frame(FrameType::Ping, Flags::NONE, 0, b"1234"),
            b"Ping payload can only be 8",
        ),
        (
            frame(FrameType::Settings, Flags::ACK, 0, b"123456"),
            b"Settings with ACK not allowed payload",
        ),
        (
            frame(FrameType::Settings, Flags::NONE, 0, b"1234"),
            b"Settings length error",
        ),
        (frame(FrameType::Data, Flags::NONE, 0, b"x"), b"DATA 0 sid"),
        (
            frame(FrameType::Data, Flags::NONE, 1, b"x"),
            b"Data for nonexistent sid",
        ),
        (
            frame(FrameType::PushPromise, Flags::NONE, 0, b"x"),
            b"Server only",
        ),
        (
            frame(FrameType::Priority, Flags::NONE, 1, b"1234"),
            b"Priority has length other than 5",
        ),
        (
            frame(FrameType::Priority, Flags::NONE, 1, &[0, 0, 0, 1, 0]),
            b"cant depend on own sid",
        ),
        (
            frame(
                FrameType::Headers,
                Flags::PADDED | Flags::END_HEADERS,
                1,
                &[9, 0, 0],
            ),
            b"execssive padding",
        ),
        (
            frame(FrameType::Data, Flags::NONE, 0, &vec![0; 16385]),
            b"Peer ignored our frame size setting",
        ),
    ] {
        assert_eq!(verdict(&input), reason(why), "{}", why.escape_ascii());
    }
}

#[test]
fn a_continuation_out_of_place_is_refused_on_an_open_stream() {
    let mut input = post(1, &[]);
    input.extend_from_slice(&frame(FrameType::Continuation, Flags::NONE, 1, b""));
    assert_eq!(verdict(&input), b"unexpected CONTINUATION");
}

#[test]
fn an_unknown_frame_type_is_ignored_and_its_length_consumed() {
    let mut input = vec![0, 0, 3, 0x42, 0xff, 0, 0, 0, 1, 1, 2, 3];
    input.extend_from_slice(&frame(FrameType::Ping, Flags::NONE, 0, b"12345678"));
    assert_eq!(answer(&input), [(6, 1, 0, b"12345678".to_vec())]);
}

#[test]
fn zero_padding_is_not_body() {
    let mut s = established();
    let mut input = post(1, &[(b"content-length", b"2")]);
    input.extend_from_slice(&frame(
        FrameType::Data,
        Flags::PADDED | Flags::END_STREAM,
        1,
        &[2, b'a', b'b', 0, 0],
    ));
    let got = feed(&mut s, &input);
    assert_eq!(
        got[2..],
        [(SID1, Owned::Body(b"ab".to_vec())), (SID1, Owned::BodyEnd)]
    );
}

#[test]
fn nonzero_padding_is_refused() {
    let mut input = post(1, &[(b"content-length", b"2")]);
    input.extend_from_slice(&frame(
        FrameType::Data,
        Flags::PADDED,
        1,
        &[1, b'a', b'b', 7],
    ));
    assert_eq!(verdict(&input), b"nonzero padding");
}

#[test]
fn the_peers_rst_stream_ends_the_stream_and_spends_the_budget() {
    let limit = ResetLimit {
        count: 2,
        window: Duration::from_secs(10),
    };
    let mut s = established_with(Config::new().with_reset_limit(Some(limit)));
    for stream in [1u32, 3, 5] {
        let mut input = get(stream, b"/");
        input.extend_from_slice(&frame(
            FrameType::RstStream,
            Flags::NONE,
            stream,
            &8u32.to_be_bytes(),
        ));
        assert_eq!(feed(&mut s, &input).len(), 2);
        let (closed, _) = s.take_closed().unwrap();
        assert_eq!((closed.stream.value(), closed.by_peer), (stream, Some(8)));
    }
    let f = frames(&drain(&mut s, &mut NoPayload, None));
    assert_eq!(&f.last().unwrap().3[8..], b"too many streams reset");
}

#[test]
fn a_reset_after_the_answer_went_is_not_spent() {
    let limit = ResetLimit {
        count: 1,
        window: Duration::from_secs(10),
    };
    let mut s = established_with(Config::new().with_reset_limit(Some(limit)));
    for stream in [1u32, 3] {
        feed(&mut s, &get(stream, b"/"));
        s.respond(sid(stream), &ok(0)).unwrap();
        drain(&mut s, &mut NoPayload, Some(sid(stream)));
        s.complete(sid(stream), T0);
        assert!(s.take_closed().is_some());
        feed(
            &mut s,
            &frame(
                FrameType::RstStream,
                Flags::NONE,
                stream,
                &8u32.to_be_bytes(),
            ),
        );
    }
    assert_eq!(s.close(), None);
}

#[test]
fn a_stream_past_its_deadline_is_cancelled() {
    // with no keep-alive idle, which C's 5s would reach first: the
    // connection's idle is not held off by a stream waiting on the app,
    // as C's is not
    let cfg = Config::new().with_timeouts(Timeouts {
        keepalive: None,
        ..Timeouts::DEFAULT
    });
    let mut s = established_with(cfg);
    feed(&mut s, &get(1, b"/"));
    drain(&mut s, &mut NoPayload, None);
    let due = T0.saturating_add(Duration::from_secs(15));
    assert_eq!(s.next_deadline(), Some(due));
    s.deadline_passed(due);
    assert_eq!(s.close(), None);
    assert_eq!(
        frames(&drain(&mut s, &mut NoPayload, None)),
        [rst(1, ErrorCode::Cancel)]
    );
    assert_eq!(s.take_closed().map(|(c, _)| c.answered), Some(None));
}

#[test]
fn trailers_are_decoded_into_nothing_and_end_the_body() {
    let mut s = established();
    let mut input = post(1, &[]);
    input.extend_from_slice(&frame(FrameType::Data, Flags::NONE, 1, b"ab"));
    let mut trailers = vec![0u8; 64];
    let mut e = hpack::Encoder::new(&mut trailers);
    e.header(b"x-sum", b"1").unwrap();
    let n = e.len();
    input.extend_from_slice(&frame(
        FrameType::Headers,
        Flags::END_HEADERS | Flags::END_STREAM,
        1,
        &trailers[..n],
    ));
    let got = feed(&mut s, &input);
    assert_eq!(
        got,
        [
            (SID1, Owned::Opened),
            (SID1, Owned::Request),
            (SID1, Owned::Body(b"ab".to_vec())),
            (SID1, Owned::BodyEnd),
        ]
    );
    assert_eq!(s.request(SID1).unwrap().unknown(b"x-sum:"), None);
}

#[test]
fn a_goaway_from_the_peer_closes_at_once() {
    let mut s = established();
    feed(&mut s, &get(1, b"/"));
    let mut goaway = vec![0, 0, 0, 0, 0, 0, 0, 0];
    goaway.extend_from_slice(b"bye");
    feed(&mut s, &frame(FrameType::Goaway, Flags::NONE, 0, &goaway));
    assert_eq!(s.close(), Some(Close::Shutdown));
    assert_eq!(drain(&mut s, &mut NoPayload, None), Vec::<u8>::new());
    assert!(s.take_closed().is_some());
}

#[test]
fn completing_an_answer_with_no_length_ends_the_stream_with_an_empty_data() {
    let mut s = established();
    feed(&mut s, &get(1, b"/"));
    s.respond(
        SID1,
        &Response {
            content_length: None,
            ..ok(0)
        },
    )
    .unwrap();
    let f = frames(&drain(&mut s, &mut Text(b"ok"), Some(SID1)));
    assert_eq!(f[3], (0, 0, 1, b"ok".to_vec()));
    assert!(s.take_closed().is_none());
    s.complete(SID1, T0);
    assert_eq!(
        frames(&drain(&mut s, &mut NoPayload, None)),
        [(0, 1, 1, Vec::new())]
    );
    assert!(s.take_closed().is_some());
}

#[test]
fn an_answer_before_the_peer_ended_is_rst_no_error_and_late_data_dropped() {
    let mut s = established();
    feed(&mut s, &post(1, &[]));
    s.respond(SID1, &ok(0)).unwrap();
    s.complete(SID1, T0);
    let f = frames(&drain(&mut s, &mut NoPayload, Some(SID1)));
    assert_eq!(f[3], rst(1, ErrorCode::NoError));
    assert!(s.take_closed().is_some());
    // its late DATA is dropped, the connection's window repaired
    assert_eq!(
        feed(
            &mut s,
            &frame(FrameType::Data, Flags::END_STREAM, 1, b"late")
        ),
        []
    );
    assert_eq!(s.close(), None);
}

#[test]
fn completing_without_an_answer_abandons_the_stream() {
    let mut s = established();
    feed(&mut s, &get(3, b"/"));
    s.complete(sid(3), T0);
    let f = frames(&drain(&mut s, &mut NoPayload, None));
    assert_eq!(f[2], rst(3, ErrorCode::Cancel));
}

#[test]
fn a_status_page_answers_as_c_composes_it() {
    let mut s = established();
    feed(&mut s, &get(1, b"/none"));
    s.status(SID1, T0, 404, &[(b"x-vhost", b"1")]).unwrap();
    let f = frames(&drain(&mut s, &mut NoPayload, None));
    assert_eq!((f[2].0, f[2].1), (1, 4));
    assert!(f[2].3.starts_with(
        b"\x00\x07:status\x03404\x00\x0ccontent-type\x09text/html\x00\x07x-vhost\x011\x00\x0econtent-length\x03173"
    ));
    assert_eq!((f[3].0, f[3].1, f[3].3.len()), (0, 1, 173));
    assert!(s.take_closed().is_some());
}

#[test]
fn a_head_gets_the_status_pages_head_alone() {
    let mut s = established();
    feed(
        &mut s,
        &frame(
            FrameType::Headers,
            Flags::END_HEADERS | Flags::END_STREAM,
            3,
            &block(b"HEAD", b"/x", &[]),
        ),
    );
    s.status(sid(3), T0, 404, &[]).unwrap();
    let f = frames(&drain(&mut s, &mut NoPayload, None));
    assert_eq!((f[2].0, f[2].1), (1, 5));
    assert_eq!(f.len(), 3);
}

#[test]
fn a_redirect_is_composed_as_c_composes_it() {
    let mut s = established();
    feed(&mut s, &get(5, b"/old"));
    s.redirect(sid(5), T0, 302, b"/new", &[]).unwrap();
    let f = frames(&drain(&mut s, &mut NoPayload, None));
    assert_eq!((f[2].0, f[2].1), (1, 5));
    assert_eq!(
        f[2].3,
        b"\x00\x07:status\x03302\x00\x08location\x04/new\x00\x0ccontent-type\x09text/html\x00\x0econtent-length\x010"
    );
}

#[test]
fn too_many_pending_sends_is_enhance_your_calm() {
    let ping = frame(FrameType::Ping, Flags::NONE, 0, b"12345678");
    let mut input = Vec::new();
    for _ in 0..=MAX_PENDING {
        input.extend_from_slice(&ping);
    }
    let f = answer(&input);
    assert_eq!(f.len(), MAX_PENDING + 1);
    assert!(f[..MAX_PENDING].iter().all(|f| f.0 == 6));
    assert_eq!(&f[MAX_PENDING].3[8..], b"too many pending pps");
}

#[test]
fn the_pseudo_header_checks_are_connection_errors() {
    let mut no_path = vec![0u8; 256];
    let mut e = hpack::Encoder::new(&mut no_path);
    e.header(b":method", b"GET").unwrap();
    e.header(b":scheme", b"http").unwrap();
    let n = e.len();
    let input = frame(
        FrameType::Headers,
        Flags::END_HEADERS | Flags::END_STREAM,
        1,
        &no_path[..n],
    );
    assert_eq!(verdict(&input), b"Pseudoheader checks");
    for (field, why) in [
        (
            (&b"transfer-encoding"[..], &b"chunked"[..]),
            &b"Transfer-Encoding in h2 request"[..],
        ),
        ((b"upgrade", b"websocket"), b"Upgrade in h2 request"),
        ((b"te", b"gzip"), b"Illegal TE"),
        ((b"connection", b"close"), b"Pseudoheader checks"),
    ] {
        // the encoder drops transfer-encoding; the peer's does not
        let mut b = block(b"GET", b"/", &[]);
        b.push(0);
        b.push(u8::try_from(field.0.len()).unwrap());
        b.extend_from_slice(field.0);
        b.push(u8::try_from(field.1.len()).unwrap());
        b.extend_from_slice(field.1);
        let bad = frame(
            FrameType::Headers,
            Flags::END_HEADERS | Flags::END_STREAM,
            1,
            &b,
        );
        assert_eq!(verdict(&bad), reason(why), "{}", field.0.escape_ascii());
    }
}

#[test]
fn more_urlargs_than_the_table_holds_is_the_streams_431() {
    // a request too big to keep, as h1 has it; C took it for an evil URI
    // and failed every stream of the connection over one query string
    // (lws ac9c837ae)
    let mut s = established();
    let mut path = b"/x?".to_vec();
    for _ in 0..Token::COUNT {
        path.extend_from_slice(b"a&");
    }
    // the stream is adopted, as any is, and told of no request
    assert_eq!(feed(&mut s, &get(1, &path)), [(SID1, Owned::Opened)]);
    let f = frames(&drain(&mut s, &mut NoPayload, None));
    assert!(f[2].3.starts_with(b"\x00\x07:status\x03431"));
    assert_eq!(s.close(), None);
    // and the connection serves the next
    assert_eq!(
        feed(&mut s, &get(3, b"/y?a&b")),
        [(sid(3), Owned::Opened), (sid(3), Owned::Request)]
    );
}

#[test]
fn a_host_disagreeing_with_the_authority_is_a_stream_error() {
    let mut s = established();
    feed(
        &mut s,
        &frame(
            FrameType::Headers,
            Flags::END_HEADERS | Flags::END_STREAM,
            1,
            &block(b"GET", b"/", &[(b"host", b"other")]),
        ),
    );
    let f = frames(&drain(&mut s, &mut NoPayload, None));
    assert_eq!(f[2], rst(1, ErrorCode::ProtocolError));
    assert_eq!(s.close(), None);
}

#[test]
fn a_bad_content_length_drops_the_connection() {
    let mut s = established();
    feed(&mut s, &post(1, &[(b"content-length", b"12abc")]));
    assert_eq!(s.close(), Some(Close::Shutdown));
    assert_eq!(drain(&mut s, &mut NoPayload, None), Vec::<u8>::new());
}

#[test]
fn a_body_over_the_limit_is_413_and_the_stream_ends() {
    let mut s = established_with(Config::new().with_max_body(10));
    let got = feed(&mut s, &post(1, &[(b"content-length", b"11")]));
    assert_eq!(got, [(SID1, Owned::Opened)]);
    let f = frames(&drain(&mut s, &mut NoPayload, None));
    assert!(f[2].3.starts_with(b"\x00\x07:status\x03413"));
    assert_eq!((f[3].0, f[3].1), (0, 1));
    // the whole answer went before the peer ended: RST NO_ERROR
    assert_eq!(f[4], rst(1, ErrorCode::NoError));
    assert_eq!(
        s.take_closed().map(|(c, _)| (c.answered, c.told)),
        Some((Some(413), false))
    );
}

#[test]
fn the_h2c_request_is_given_once_the_ack_has_gone() {
    let mut head = Head::new(vec![0u8; 4096], Side::Server, HeadConfig::new()).unwrap();
    head.rx(b"GET /x HTTP/1.1\r\nHost: a\r\nUpgrade: h2c\r\nHTTP2-Settings: AAMAAABk\r\n\r\n")
        .unwrap();
    let mut s = Server::from_h2c(
        vec![0u8; 65536],
        Config::new(),
        head.into_table(),
        vec![0u8; 1024],
        b"AAMAAABk",
        T0,
    )
    .unwrap();
    assert_eq!(s.peer_settings().get(Id::MaxConcurrentStreams), 100);
    // the 101 first, before any of the peer's h2
    let out = drain(&mut s, &mut NoPayload, None);
    assert!(out.starts_with(
        b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: h2c\r\n\r\n"
    ));
    assert_eq!(out.len(), 71);
    // nothing until our ACK has gone
    assert_eq!(feed(&mut s, PREFACE_AND_SETTINGS), []);
    assert!(!s.rx_pending());
    assert_eq!(frames(&drain(&mut s, &mut NoPayload, None)).len(), 2);
    assert!(s.rx_pending());
    assert_eq!(feed(&mut s, &[]), [(SID1, Owned::Request)]);
    assert_eq!(
        s.request(SID1).unwrap().first(Token::GetUri),
        Some(&b"/x"[..])
    );
    // its Upgrade is the h1 request's, which an h2 one may not have
    assert_eq!(
        s.request(SID1).unwrap().first(Token::Upgrade),
        Some(&b"h2c"[..])
    );
}

#[test]
fn an_h2c_upgrade_with_bad_settings_is_refused() {
    let bad = Server::from_h2c(
        vec![0u8; 65536],
        Config::new(),
        Head::new(vec![0u8; 64], Side::Server, HeadConfig::new())
            .unwrap()
            .into_table(),
        vec![0u8; 1024],
        b"!!!",
        T0,
    );
    assert!(matches!(bad, Err((NewError::Http2Settings(_), ..))));
}

#[cfg(feature = "ws")]
mod ws_over_h2 {
    use super::*;
    use npro_ws::conn::{Event as WsEvent, Kind, Ws};
    use npro_ws::handshake;

    /// An extended CONNECT for `/echo` asking for the `echo` protocol,
    /// as the transcripts have it.
    fn connect(stream: u32, version: &[u8]) -> Vec<u8> {
        let mut buf = vec![0u8; 256];
        let mut e = hpack::Encoder::new(&mut buf);
        e.header(b":method", b"CONNECT").unwrap();
        e.header(b":protocol", b"websocket").unwrap();
        e.header(b":scheme", b"http").unwrap();
        e.header(b":path", b"/echo").unwrap();
        e.header(b":authority", b"sansio-h2ws").unwrap();
        e.header(b"sec-websocket-version", version).unwrap();
        e.header(b"sec-websocket-protocol", b"echo").unwrap();
        let n = e.len();
        frame(FrameType::Headers, Flags::END_HEADERS, stream, &buf[..n])
    }

    /// A connection carrying ws on stream 1, its answer written.
    fn ws_stream() -> Server<Vec<u8>> {
        let mut s = established();
        assert_eq!(
            feed(&mut s, &connect(1, b"13")),
            [(SID1, Owned::Opened), (SID1, Owned::Request)]
        );
        assert!(s.asks_ws(SID1));
        let (index, named) =
            handshake::server_h2(s.request(SID1).unwrap(), &[b"echo"], Some(0)).unwrap();
        assert_eq!((index, named), (0, true));
        s.accept_ws(SID1, Ws::server(b"", T0), Some(b"echo"), None, T0)
            .unwrap();
        let f = frames(&drain(&mut s, &mut NoPayload, None));
        // the transcripts' 42-byte :status 200 with the protocol, no
        // END_STREAM
        assert_eq!((f[2].0, f[2].1, f[2].3.len()), (1, 4, 42));
        assert!(!s.asks_ws(SID1));
        s
    }

    /// A masked text frame with `text`, zero key.
    fn text(text: &[u8]) -> Vec<u8> {
        let mut f = vec![0x81, 0x80 | u8::try_from(text.len()).unwrap(), 0, 0, 0, 0];
        f.extend_from_slice(text);
        f
    }

    #[test]
    fn a_message_is_echoed_and_the_idle_held_off() {
        let mut s = ws_stream();
        // the keep-alive idle, 5s, is held off: the ws validity check's
        // deadline is the connection's
        let idle = T0.saturating_add(Duration::from_secs(5));
        assert!(s.next_deadline().is_some_and(|d| d > idle));
        let mut input = frame(FrameType::Data, Flags::NONE, 1, &text(b"hi"));
        let rx = s.rx(T0, &mut input, &mut []);
        assert_eq!(
            rx.event,
            Some((
                SID1,
                Event::Ws(WsEvent::Message {
                    kind: Kind::Text,
                    data: b"hi",
                    first: true,
                    last: true
                })
            ))
        );
        assert_eq!(rx.consumed, input.len());
        s.ws_mut(SID1).unwrap().send(Kind::Text, 2).unwrap();
        let f = frames(&drain(&mut s, &mut Text(b"hi"), Some(SID1)));
        assert_eq!(f, [(0, 0, 1, b"\x81\x02hi".to_vec())]);
        assert_eq!(s.close(), None);
        assert!(s.take_closed().is_none());
    }

    #[test]
    fn the_apps_close_ends_the_stream_and_resets_it_if_the_peer_had_not_ended() {
        let mut s = ws_stream();
        s.ws_mut(SID1).unwrap().close_with(T0, 1001, b"bye");
        let f = frames(&drain(&mut s, &mut NoPayload, None));
        // our close goes, then the ack is awaited: nothing ends yet
        assert_eq!(f, [(0, 0, 1, b"\x88\x05\x03\xe9bye".to_vec())]);
        assert!(s.take_closed().is_none());
        // the peer's answer, its side not ended
        let mut input = frame(FrameType::Data, Flags::NONE, 1, b"\x88\x82\0\0\0\0\x03\xe9");
        s.rx(T0, &mut input, &mut []);
        let after = frames(&drain(&mut s, &mut NoPayload, None));
        assert_eq!(after, [(0, 1, 1, Vec::new()), rst(1, ErrorCode::NoError)]);
        assert_eq!(s.take_closed().map(|(c, _)| c.answered), Some(Some(200)));
        assert_eq!(s.close(), None);
    }

    #[test]
    fn a_refused_connect_gets_the_page_then_refused_stream() {
        let mut s = established();
        feed(&mut s, &connect(1, b"12"));
        assert!(s.asks_ws(SID1));
        let r = handshake::server_h2(s.request(SID1).unwrap(), &[b"echo"], Some(0)).unwrap_err();
        s.refuse_ws(SID1, T0, r.status(), r.header()).unwrap();
        let f = frames(&drain(&mut s, &mut NoPayload, None));
        assert!(f[2].3.starts_with(b"\x00\x07:status\x03426"));
        assert_eq!((f[3].0, f[3].1), (0, 1));
        assert_eq!(f[4], rst(1, ErrorCode::RefusedStream));
        assert!(s.take_closed().is_some());
    }

    #[test]
    fn past_the_ws_table_a_connect_is_refused() {
        let mut s = established();
        for i in 0..=MAX_WS_STREAMS {
            let stream = u32::try_from(2 * i + 1).unwrap();
            feed(&mut s, &connect(stream, b"13"));
            let r = s.accept_ws(sid(stream), Ws::server(b"", T0), None, None, T0);
            let f = frames(&drain(&mut s, &mut NoPayload, None));
            if i < MAX_WS_STREAMS {
                assert!(r.is_ok());
                assert_eq!((f[2].0, f[2].1), (1, 4));
            } else {
                assert_eq!(r, Err(AcceptWsError::Full));
                assert_eq!(f.last().unwrap(), &rst(stream, ErrorCode::RefusedStream));
            }
        }
    }

    #[test]
    fn headers_on_a_ws_stream_are_a_connection_error() {
        let mut s = ws_stream();
        // trailers, as far as the frame header knows: refused for the
        // stream's role before anything of the block is taken
        feed(
            &mut s,
            &frame(
                FrameType::Headers,
                Flags::END_HEADERS | Flags::END_STREAM,
                1,
                &block(b"GET", b"/", &[]),
            ),
        );
        let f = frames(&drain(&mut s, &mut NoPayload, None));
        assert_eq!(&f.last().unwrap().3[8..], b"HEADERS on non-http stream");
    }

    #[test]
    fn a_ws_stream_past_its_close_deadline_is_abandoned() {
        let mut s = ws_stream();
        s.ws_mut(SID1).unwrap().close_with(T0, 1000, b"");
        drain(&mut s, &mut NoPayload, None);
        let due = s.next_deadline().unwrap();
        s.deadline_passed(due);
        let f = frames(&drain(&mut s, &mut NoPayload, None));
        assert_eq!(f, [rst(1, ErrorCode::Cancel)]);
        assert!(s.take_closed().is_some());
    }
}
