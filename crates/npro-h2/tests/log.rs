//! What an h2 server says of its connection, to the log it is given: a
//! connection error with its code and what it was, a stream reset or a
//! request refused and for what, which deadline a stream missed, the
//! peer's own GOAWAY; and nothing until it is told where.

#![cfg_attr(
    feature = "ws",
    expect(
        unused_crate_dependencies,
        reason = "an integration test sees all of its crate's dependencies; this one uses npro-core, npro-h1 and npro-h2, not npro-ws, which only the ws feature brings"
    )
)]

// held to clippy's rules for tests
#[cfg(test)]
mod log {
    use core::time::Duration;
    use std::sync::Mutex;

    use npro_core::close::Close;
    use npro_core::log::{Cx, Level, Log, Record, Sink, Tag};
    use npro_core::time::Instant;
    use npro_h1::Storage;
    use npro_h1::server::NoPayload;
    use npro_h1::transaction::Timeouts;
    use npro_h2::frame::{self, Flags, FrameType, StreamId};
    use npro_h2::hpack;
    use npro_h2::server::{Config, Event, Server};

    const T0: Instant = Instant::from_micros(1_000_000);

    /// Long after every deadline.
    fn late() -> Instant {
        T0.checked_add(Duration::from_secs(3600)).unwrap()
    }

    /// Keeps what it is told.
    struct Said(Mutex<Vec<String>>);

    impl Said {
        const fn new() -> Self {
            Self(Mutex::new(Vec::new()))
        }

        fn take(&self) -> Vec<String> {
            core::mem::take(&mut *self.0.lock().unwrap())
        }
    }

    impl Sink for Said {
        fn enabled(&self, level: Level, _: &str) -> bool {
            Level::Debug.allows(level)
        }

        fn log(&self, record: &Record<'_>) {
            self.0.lock().unwrap().push(format!("{record:?}"));
        }
    }

    /// The peer's preface and an empty SETTINGS.
    const PREFACE_AND_SETTINGS: &[u8] =
        b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n\x00\x00\x00\x04\x00\x00\x00\x00\x00";

    /// A connection of `config` that has been given `bytes`, every
    /// stream opened adopted, and has written what it had to.
    fn given(said: &'static Said, config: Config, bytes: &[u8]) -> Server<Vec<u8>> {
        let mut s = Server::new(vec![0u8; 65536], config, T0).unwrap();
        s.set_log(Cx::new(Log::to(said), Tag::new("conn", 3, 1)));
        let mut input = bytes.to_vec();
        let mut rest = input.as_mut_slice();
        let mut out = vec![0u8; 65536];
        loop {
            let rx = s.rx(T0, rest, &mut []);
            let (n, opened, event) = (
                rx.consumed,
                matches!(rx.event, Some((_, Event::StreamOpened))),
                rx.event.is_some(),
            );
            if opened {
                let storage = Storage {
                    table: vec![0u8; 4096],
                    out: vec![0u8; 2048],
                };
                s.adopt(storage, T0).unwrap();
            }
            while s.tx(T0, &mut out, &mut NoPayload, None).written > 0 {}
            if n == 0 && !event {
                return s;
            }
            rest = rest.get_mut(n..).unwrap();
        }
    }

    /// A connection past its preface and settings, then given `frames`.
    fn established(said: &'static Said, frames: &[u8]) -> Server<Vec<u8>> {
        given(
            said,
            Config::new(),
            &[PREFACE_AND_SETTINGS, frames].concat(),
        )
    }

    /// A frame, header and payload.
    fn a_frame(kind: FrameType, flags: Flags, stream: u32, payload: &[u8]) -> Vec<u8> {
        let mut out = vec![0u8; payload.len().checked_add(9).unwrap()];
        let sid = StreamId::new(stream).unwrap();
        let n = frame::write_frame(&mut out, kind, flags, sid, payload).unwrap();
        out.truncate(n);
        out
    }

    /// A GET for `/`, whole in one HEADERS, `fields` after its
    /// pseudo-headers.
    fn get(stream: u32, fields: &[(&[u8], &[u8])]) -> Vec<u8> {
        let mut buf = vec![0u8; 1024];
        let mut e = hpack::Encoder::new(&mut buf);
        e.header(b":method", b"GET").unwrap();
        e.header(b":scheme", b"http").unwrap();
        e.header(b":path", b"/").unwrap();
        e.header(b":authority", b"a").unwrap();
        for (n, v) in fields {
            e.header(n, v).unwrap();
        }
        let n = e.len();
        buf.truncate(n);
        a_frame(
            FrameType::Headers,
            Flags::END_HEADERS | Flags::END_STREAM,
            stream,
            &buf,
        )
    }

    // what a server says of its requests and its waits
    const WARN: &str = "W npro_h2::server: [conn 3.1] ";
    const DEBUG: &str = "D npro_h2::server: [conn 3.1] ";
    // what the connection says of the frames, whichever end it is
    const CONN_WARN: &str = "W npro_h2::conn: [conn 3.1] ";
    const CONN_DEBUG: &str = "D npro_h2::conn: [conn 3.1] ";

    #[test]
    fn what_ends_the_connection_is_said_with_its_code_and_what_it_was() {
        static SAID: Said = Said::new();
        // not h2 at all: C's parser gives up, and so nothing is sent
        let not_h2 = given(&SAID, Config::new(), b"GET / HTTP/1.1\r\nHost: a\r\n\r\n");
        assert_eq!(
            SAID.take(),
            [format!(
                "{CONN_WARN}what came is not the h2 preface: closing, with no GOAWAY"
            )]
        );
        assert_eq!(not_h2.close(), Some(Close::Shutdown));

        // a connection error: the reason is the one the GOAWAY carries
        drop(established(
            &SAID,
            &a_frame(FrameType::WindowUpdate, Flags::NONE, 0, &[0, 0, 0, 0]),
        ));
        assert_eq!(
            SAID.take(),
            [format!(
                "{CONN_WARN}ending the connection with a GOAWAY, PROTOCOL_ERROR: Zero length window update"
            )]
        );

        // the peer's own: in order is nothing wrong, with an error is
        drop(established(
            &SAID,
            &a_frame(FrameType::Goaway, Flags::NONE, 0, &[0, 0, 0, 0, 0, 0, 0, 0]),
        ));
        assert_eq!(
            SAID.take(),
            [format!(
                "{CONN_DEBUG}the peer ended the connection with a GOAWAY"
            )]
        );
        drop(established(
            &SAID,
            &a_frame(
                FrameType::Goaway,
                Flags::NONE,
                0,
                &[0, 0, 0, 0, 0, 0, 0, 2, b'x'],
            ),
        ));
        assert_eq!(
            SAID.take(),
            [format!(
                "{CONN_WARN}the peer ended the connection with a GOAWAY, INTERNAL_ERROR"
            )]
        );
        drop(established(
            &SAID,
            &a_frame(
                FrameType::Goaway,
                Flags::NONE,
                0,
                &[0, 0, 0, 0, 0, 0, 0xab, 0xcd],
            ),
        ));
        assert_eq!(
            SAID.take(),
            [format!(
                "{CONN_WARN}the peer ended the connection with a GOAWAY, its error code 0xabcd"
            )]
        );
    }

    #[test]
    fn a_stream_reset_or_refused_is_said_with_which_and_for_what() {
        static SAID: Said = Said::new();
        drop(established(&SAID, &get(1, &[(b"host", b"other")])));
        assert_eq!(
            SAID.take(),
            [format!(
                "{CONN_WARN}stream 1: a Host naming another authority than its :authority: reset with PROTOCOL_ERROR"
            )]
        );
        drop(established(&SAID, &get(3, &[(b"expect", b"200-ok")])));
        assert_eq!(
            SAID.take(),
            [format!(
                "{WARN}stream 3: request refused: an Expect that is not 100-continue; answering 417"
            )]
        );
        // a request in order is nothing to say
        drop(established(&SAID, &get(1, &[])));
        assert_eq!(SAID.take(), Vec::<String>::new());
    }

    #[test]
    fn a_deadline_that_passed_is_said_and_whose_it_was() {
        static SAID: Said = Said::new();
        // a quiet connection with nothing on it going is how they end
        let mut idle = established(&SAID, &[]);
        idle.deadline_passed(late());
        assert_eq!(
            SAID.take(),
            [format!(
                "{DEBUG}nothing came from the peer for the 5s it is kept alive: closing"
            )]
        );
        assert_eq!(idle.close(), Some(Close::Shutdown));

        // with a request on it unanswered, that is lost with it
        let mut waiting = established(&SAID, &get(1, &[]));
        waiting.deadline_passed(late());
        assert_eq!(
            SAID.take(),
            [format!(
                "{WARN}nothing came from the peer for the 5s it is kept alive: closing, its streams with it"
            )]
        );

        // kept for ever, it is the stream's own deadline that passes
        let kept = Config::new().with_timeouts(Timeouts {
            keepalive: None,
            ..Timeouts::DEFAULT
        });
        let mut unanswered = given(&SAID, kept, &[PREFACE_AND_SETTINGS, &get(1, &[])].concat());
        unanswered.deadline_passed(late());
        assert_eq!(
            SAID.take(),
            [format!(
                "{WARN}stream 1: the application did not begin its answer to the request within 15s: reset"
            )]
        );
        assert_eq!(unanswered.close(), None);
    }

    #[test]
    fn nothing_is_said_until_it_is_told_where() {
        static SAID: Said = Said::new();
        let mut s = Server::new(vec![0u8; 65536], Config::new(), T0).unwrap();
        let mut not_h2 = *b"GET / HTTP/1.1\r\n\r\n";
        let _ = s.rx(T0, &mut not_h2, &mut []);
        assert_eq!(s.close(), Some(Close::Shutdown));
        assert_eq!(SAID.take(), Vec::<String>::new());
    }
}
