//! What the streams say of their connections, to a log given them: each
//! accepted, refused and closed, and why, with what tls has to add when
//! it was tls that failed; and nothing at all until they are told where.

#![expect(
    unused_crate_dependencies,
    reason = "an integration test sees all of its crate's dependencies; this one uses npro-core, npro-h1, npro-io and npro-ss"
)]

// held to clippy's rules for tests
#[cfg(test)]
mod log {
    use core::fmt;
    use core::time::Duration;
    use std::sync::Mutex;

    use npro_core::log::{Level, Log, Record, Sink};
    use npro_core::random::SeededRandom;
    use npro_core::time::Instant;
    use npro_h1::Storage;
    use npro_h1::server::Config;
    use npro_io::driver::{Buffers, NetBuffers, Want};
    use npro_io::tls::{Failed, Opened, RecordLayer, Sealed};
    use npro_ss::id::ListenerId;
    use npro_ss::policy::{H2, Listener, Match, Route, Tls, Vhost, Ws};
    use npro_ss::ss::{AcceptError, ConnStorage, Slot, Ss};

    const T0: Instant = Instant::from_micros(1_000_000);

    /// Keeps what it is told, at a threshold and above.
    struct Said {
        threshold: Level,
        lines: Mutex<Vec<String>>,
    }

    impl Said {
        const fn new(threshold: Level) -> Self {
            Self {
                threshold,
                lines: Mutex::new(Vec::new()),
            }
        }

        fn take(&self) -> Vec<String> {
            core::mem::take(&mut *self.lines.lock().unwrap())
        }
    }

    impl Sink for Said {
        fn enabled(&self, level: Level, _: &str) -> bool {
            self.threshold.allows(level)
        }

        fn log(&self, record: &Record<'_>) {
            self.lines.lock().unwrap().push(format!("{record:?}"));
        }
    }

    /// tls that fails on the first byte it is given, and says why.
    #[derive(Debug)]
    struct Refusing;

    impl RecordLayer for Refusing {
        fn open(&mut self, _: Instant, _: &mut [u8], _: &mut [u8]) -> Result<Opened, Failed> {
            Err(Failed)
        }

        fn seal(&mut self, _: Instant, _: &[u8], _: &mut [u8]) -> Result<Sealed, Failed> {
            Ok(Sealed {
                taken: 0,
                written: 0,
            })
        }

        fn wants_write(&self) -> bool {
            false
        }

        fn is_established(&self) -> bool {
            false
        }

        fn alpn(&self) -> Option<&[u8]> {
            None
        }

        fn close(&mut self) {}

        fn failure(&self) -> Option<&dyn fmt::Display> {
            Some(&"the peer's certificate has expired")
        }
    }

    const ROUTES: &[Route<'static>] = &[Route {
        path: "/",
        matching: Match::Prefix,
        to: "www",
        ws: Ws::NotTaken,
        headers: &[],
        guard: None,
    }];

    const VHOSTS: &[Vhost<'static>] = &[Vhost {
        name: "example.com",
        routes: ROUTES,
        headers: &[],
        not_found: None,
    }];

    fn listeners() -> [Listener<'static>; 2] {
        let plain = Listener {
            name: "http",
            bind: "[::]:80",
            tls: Tls::Plain,
            h1: Config::default(),
            h2: H2::Off,
            vhosts: VHOSTS,
        };
        [
            plain,
            Listener {
                name: "https",
                bind: "[::]:443",
                tls: Tls::Server {
                    cert: "c.pem",
                    key: "k.pem",
                },
                ..plain
            },
        ]
    }

    type Slots = Vec<Slot<(), Vec<u8>, SeededRandom, Refusing>>;

    fn slots(n: usize) -> Slots {
        (0..n)
            .map(|_| {
                Slot::new(ConnStorage {
                    h1: Storage {
                        table: vec![0u8; 1024],
                        out: vec![0u8; 512],
                    },
                    bufs: Buffers {
                        rx: vec![0u8; 1024],
                        tx: vec![0u8; 1024],
                        inflate: Vec::new(),
                    },
                    net: NetBuffers {
                        rx: vec![0u8; 1024],
                        tx: vec![0u8; 1024],
                    },
                    h2: Vec::new(),
                })
            })
            .collect()
    }

    const HTTP: ListenerId = ListenerId::new(0);
    const HTTPS: ListenerId = ListenerId::new(1);

    #[test]
    fn each_connection_accepted_refused_and_closed_is_said_with_why() {
        static SAID: Said = Said::new(Level::Debug);
        let ls = listeners();
        let mut sl = slots(1);
        let mut ss = Ss::new(&ls, &mut sl).unwrap();

        // until it is told where, nothing is said
        let quiet = ss.accepted(T0, HTTP, None, None).unwrap();
        ss.hangup(T0, quiet).unwrap();
        ss.released(T0, quiet).unwrap();
        while ss.poll_event(T0).is_some() {}
        assert_eq!(SAID.take(), Vec::<String>::new());

        ss.set_log(Log::to(&SAID));
        let peer = Some("192.0.2.7:4000".parse().unwrap());

        // accepted, and with every slot taken the next is refused: its
        // peer's address said, a unix socket's having none
        let a = ss.accepted(T0, HTTP, None, peer).unwrap();
        assert_eq!(ss.accepted(T0, HTTP, None, peer), Err(AcceptError::Full));
        assert_eq!(ss.accepted(T0, HTTP, None, None), Err(AcceptError::Full));
        // the peer goes: nothing is wrong
        ss.hangup(T0, a).unwrap();
        ss.released(T0, a).unwrap();
        while ss.poll_event(T0).is_some() {}
        assert_eq!(
            SAID.take(),
            [
                "D npro_ss::ss: [conn 0.1] accepted on listener 0 from 192.0.2.7:4000",
                "W npro_ss::ss: [listener 0] a connection from 192.0.2.7:4000 was refused: no slot free",
                "W npro_ss::ss: [listener 0] a connection was refused: no slot free",
                "D npro_ss::ss: [conn 0.1] closed: the socket hung up, 0 bytes sent",
            ]
        );

        // a request's head begun and never finished: its deadline passes
        let b = ss.accepted(T0, HTTP, None, None).unwrap();
        let Ok(Want::Io(io)) = ss.want(T0, b) else {
            panic!("not io");
        };
        let begun = b"GET / HT";
        io.read.unwrap()[..begun.len()].copy_from_slice(begun);
        ss.read_done(T0, b, begun.len()).unwrap();
        while ss.poll_event(T0).is_some() {}
        let late = T0.checked_add(Duration::from_secs(3600)).unwrap();
        ss.timer(late, b).unwrap();
        assert!(matches!(ss.want(late, b), Ok(Want::Release(_))));
        ss.released(late, b).unwrap();
        while ss.poll_event(late).is_some() {}
        assert_eq!(
            SAID.take(),
            [
                "D npro_ss::ss: [conn 0.2] accepted on listener 0",
                // its protocol says which deadline, where it passed, under
                // the connection's own name; that it is gone is no news
                "W npro_h1::server: [conn 0.2] a request's head was begun and not whole within 10s: dropped",
                "D npro_ss::ss: [conn 0.2] closed: given up by its protocol, 0 bytes sent",
            ]
        );

        // tls that fails: what the record layer knows of it is said too
        let c = ss.accepted(late, HTTPS, Some(Refusing), peer).unwrap();
        assert_eq!(ss.received(late, c, b"\x16\x03\x01").unwrap(), 3);
        assert!(matches!(ss.want(late, c), Ok(Want::Release(_))));
        ss.released(late, c).unwrap();
        while ss.poll_event(late).is_some() {}
        assert_eq!(
            SAID.take(),
            [
                "D npro_ss::ss: [conn 0.3] accepted on listener 1 from 192.0.2.7:4000",
                "W npro_ss::ss: [conn 0.3] closed: tls failed: the peer's certificate has expired",
            ]
        );
    }

    #[test]
    fn a_sink_at_warn_hears_only_what_went_wrong() {
        static SAID: Said = Said::new(Level::Warn);
        let ls = listeners();
        let mut sl = slots(1);
        let mut ss = Ss::new(&ls, &mut sl).unwrap();
        ss.set_log(Log::to(&SAID));
        let a = ss.accepted(T0, HTTP, None, None).unwrap();
        ss.hangup(T0, a).unwrap();
        ss.released(T0, a).unwrap();
        while ss.poll_event(T0).is_some() {}
        assert_eq!(SAID.take(), Vec::<String>::new());
        let b = ss.accepted(T0, HTTP, None, None).unwrap();
        assert_eq!(ss.accepted(T0, HTTP, None, None), Err(AcceptError::Full));
        ss.hangup(T0, b).unwrap();
        ss.released(T0, b).unwrap();
        assert_eq!(
            SAID.take(),
            ["W npro_ss::ss: [listener 0] a connection was refused: no slot free"]
        );
        while ss.poll_event(T0).is_some() {}

        // a request the server answers itself: why it got its 400 is
        // said by the protocol, under the connection's name
        let c = ss.accepted(T0, HTTP, None, None).unwrap();
        let Ok(Want::Io(io)) = ss.want(T0, c) else {
            panic!("not io");
        };
        let request = b"GET / HTTP/1.1\r\nHost: a\r\nHost: b\r\n\r\n";
        io.read.unwrap()[..request.len()].copy_from_slice(request);
        ss.read_done(T0, c, request.len()).unwrap();
        while ss.poll_event(T0).is_some() {}
        assert_eq!(
            SAID.take(),
            ["W npro_h1::server: [conn 0.2] request refused: more than one Host; answering 400"]
        );
    }
}
