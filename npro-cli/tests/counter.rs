//! Tasks over real sockets, through the front's counter: a ws stream's
//! task sending it counts in order, at the period its peer sets; a peer
//! that does not read holding its task, and its own periods, back with
//! nothing lost; the stream going, closed or just dropped, stopping its
//! task and freeing its thread; and a stream there is no thread for
//! closed saying so.

#![expect(
    unused_crate_dependencies,
    reason = "an integration test sees all of its crate's dependencies; this one uses npro-cli, npro-h1, npro-io and npro-ss"
)]

// held to clippy's rules for tests
#[cfg(test)]
mod counter {
    use core::net::SocketAddr;
    use core::time::Duration;
    use std::io::{Read, Write};
    use std::net::TcpStream;
    use std::thread;

    use npro_cli::counter::Counter;
    use npro_cli::front::{App, Front, Logs, Service, Services, act, check};
    use npro_cli::runner::{Streams, bind};
    use npro_h1::server::Config;
    use npro_io::threads::tasks::Tasks;
    use npro_io::threads::{Stop, Workers};
    use npro_ss::id::ListenerId;
    use npro_ss::policy::{Deflate, H2, Listener, Match, Payload, Route, Tls, Vhost, Ws, WsServer};

    /// As long as any period that is never to come.
    const NEVER: Duration = Duration::from_secs(3600);

    /// Serves a counter of `period` at `/count`, with `tasks`, while
    /// `client` runs against it.
    fn with_counter(period: Duration, tasks: Tasks, client: impl FnOnce(SocketAddr)) {
        let services: &'static [(&str, Service<'_>)] =
            vec![("count", Service::Counter(Counter { period }))].leak();
        let routes: &'static [Route<'static>] = vec![Route {
            path: "/count",
            matching: Match::Exact,
            to: "count",
            ws: Ws::Taken(WsServer {
                protocols: &[b"count"],
                default: Some(0),
                payload: Payload::Text,
                deflate: Deflate::Off,
            }),
            headers: &[],
            guard: None,
        }]
        .leak();
        let vhosts: &'static [Vhost<'static>] = vec![Vhost {
            name: "localhost",
            routes,
            headers: &[],
            not_found: None,
        }]
        .leak();
        let listeners = [Listener {
            name: "www",
            bind: "127.0.0.1:0",
            tls: Tls::Plain,
            h1: Config::default(),
            h2: H2::Off,
            vhosts,
        }];
        let services = Services { by_name: services };
        check(&services, &listeners).unwrap();
        let mut app = App {
            services,
            logs: Logs::open(&[]).unwrap(),
            dist: None,
            guards: npro_cli::login::Guards::NONE,
        };
        let bound = bind(&listeners).unwrap();
        let addr = bound.local_addr(ListenerId::new(0)).unwrap();
        let stop = Stop::new();
        thread::scope(|scope| {
            let server = scope.spawn(|| {
                bound.serve(
                    8,
                    |ss: &mut Streams<'_, Front>, now, jobs| act(&mut app, ss, now, jobs),
                    Workers::default(),
                    tasks,
                    &stop,
                )
            });
            // a failed assertion must still stop the server, or the scope
            // waits for it for ever
            let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| client(addr)));
            stop.stop();
            server.join().unwrap().unwrap();
            if let Err(e) = outcome {
                std::panic::resume_unwind(e);
            }
        });
    }

    const ONE: Tasks = Tasks {
        threads: 1,
        queue: 0,
    };

    /// A ws client of the counter's, upgraded.
    struct Peer(TcpStream, Option<Got>);

    /// What the server sent: a text message, or its close and code.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    enum Got {
        Count(u64),
        Close(u16),
    }

    impl Peer {
        fn connect(addr: SocketAddr) -> Self {
            let mut c = TcpStream::connect(addr).unwrap();
            c.set_read_timeout(Some(Duration::from_secs(20))).unwrap();
            c.write_all(
                b"GET /count HTTP/1.1\r\nHost: localhost\r\nUpgrade: websocket\r\n\
                  Connection: Upgrade\r\nSec-WebSocket-Version: 13\r\n\
                  Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n",
            )
            .unwrap();
            let mut head = Vec::new();
            let mut b = [0u8; 1];
            while !head.ends_with(b"\r\n\r\n") {
                c.read_exact(&mut b).unwrap();
                head.push(b[0]);
            }
            assert!(
                head.starts_with(b"HTTP/1.1 101 Switching Protocols\r\n"),
                "{}",
                head.escape_ascii()
            );
            Self(c, None)
        }

        /// The server's next frame: every one it sends here is short.
        fn next(&mut self) -> Got {
            let mut head = [0u8; 2];
            if let Err(e) = self.0.read_exact(&mut head) {
                panic!("after {:?}: {e}", self.1);
            }
            let mut payload = vec![0u8; usize::from(head[1])];
            assert!(payload.len() < 126, "a long frame");
            if let Err(e) = self.0.read_exact(&mut payload) {
                panic!("in the frame after {:?}: {e}", self.1);
            }
            let got = match head[0] {
                0x81 => Got::Count(core::str::from_utf8(&payload).unwrap().parse().unwrap()),
                0x88 => Got::Close(u16::from_be_bytes([payload[0], payload[1]])),
                other => panic!("frame {other:#x}"),
            };
            self.1 = Some(got);
            got
        }

        /// Sends a text message, masked with zeroes.
        fn say(&mut self, text: &str) {
            let mut frame = vec![0x81, 0x80 | u8::try_from(text.len()).unwrap(), 0, 0, 0, 0];
            frame.extend_from_slice(text.as_bytes());
            self.0.write_all(&frame).unwrap();
        }

        /// Closes, as a peer going away does.
        fn close(mut self) {
            self.0.write_all(b"\x88\x82\0\0\0\0\x03\xe9").unwrap();
            // whatever counts were on their way, then the close answered
            while self.next() != Got::Close(1001) {}
        }
    }

    #[test]
    #[cfg_attr(miri, ignore = "sockets: native runs keep it")]
    fn a_streams_task_counts_to_it_in_order() {
        with_counter(Duration::from_millis(2), ONE, |addr| {
            let mut p = Peer::connect(addr);
            for n in 1..=20 {
                assert_eq!(p.next(), Got::Count(n));
            }
            p.close();
        });
    }

    #[test]
    #[cfg_attr(miri, ignore = "sockets: native runs keep it")]
    fn the_peer_sets_its_tasks_period() {
        with_counter(NEVER, ONE, |addr| {
            let mut p = Peer::connect(addr);
            // nothing comes at a period of an hour
            p.0.set_read_timeout(Some(Duration::from_millis(300)))
                .unwrap();
            assert!(p.0.read_exact(&mut [0u8; 1]).is_err());
            p.0.set_read_timeout(Some(Duration::from_secs(20))).unwrap();
            // the task is told, in its wait, and counts from there
            p.say("3");
            for n in 1..=5 {
                assert_eq!(p.next(), Got::Count(n));
            }
            p.close();
        });
    }

    /// A peer that has its first count: connecting again while it is
    /// told there is no thread, which the stream before it going frees
    /// a moment after its close is answered, or its socket is found
    /// dropped.
    fn counting(addr: SocketAddr) -> Peer {
        counting_at(addr, None)
    }

    /// As [`counting`], each try saying `period` first.
    fn counting_at(addr: SocketAddr, period: Option<&str>) -> Peer {
        for _ in 0..500 {
            let mut p = Peer::connect(addr);
            if let Some(ms) = period {
                p.say(ms);
            }
            match p.next() {
                Got::Count(1) => return p,
                Got::Close(1013) => thread::sleep(Duration::from_millis(20)),
                other @ (Got::Count(_) | Got::Close(_)) => panic!("{other:?}"),
            }
        }
        panic!("no thread was freed in 10s");
    }

    #[test]
    #[cfg_attr(miri, ignore = "sockets: native runs keep it")]
    fn a_stream_closing_or_dropped_frees_its_tasks_thread() {
        with_counter(Duration::from_millis(1), ONE, |addr| {
            // the only thread is the first stream's; closed, it is the
            // second's; that one dropped without a word, the third's
            let mut first = Peer::connect(addr);
            assert_eq!(first.next(), Got::Count(1));
            first.close();
            let mut second = counting(addr);
            assert_eq!(second.next(), Got::Count(2));
            drop(second);
            let mut third = counting(addr);
            assert_eq!(third.next(), Got::Count(2));
            third.close();
        });
    }

    #[test]
    #[cfg_attr(miri, ignore = "sockets: native runs keep it")]
    fn a_stream_there_is_no_thread_for_is_closed_saying_so() {
        with_counter(NEVER, ONE, |addr| {
            let first = Peer::connect(addr);
            let mut second = Peer::connect(addr);
            assert_eq!(second.next(), Got::Close(1013));
            // and the first is none the worse
            let mut first = first;
            first.say("1");
            assert_eq!(first.next(), Got::Count(1));
            first.close();
        });
    }

    #[test]
    #[cfg_attr(miri, ignore = "sockets: native runs keep it")]
    fn a_peer_that_does_not_read_holds_its_task_and_loses_nothing() {
        // a period of 0: the task counts as fast as its peer reads
        with_counter(Duration::ZERO, ONE, |addr| {
            let mut p = Peer::connect(addr);
            assert_eq!(p.next(), Got::Count(1));
            // not reading: the socket fills, then the stream's buffer,
            // then the task's queue, and the task waits in send().
            // Periods sent meanwhile: the task takes none while it
            // waits, so past the one it has room for they hold this
            // peer back, and the socket's buffer takes them
            thread::sleep(Duration::from_millis(300));
            for _ in 0..50 {
                p.say("0");
            }
            // everything the task counted, in order, however much of it
            // was held where
            for n in 2..=30_000 {
                assert_eq!(p.next(), Got::Count(n));
            }
            p.close();
        });
    }

    #[test]
    #[cfg_attr(miri, ignore = "sockets: native runs keep it")]
    fn what_is_not_a_period_closes_the_stream_and_stops_its_task() {
        with_counter(NEVER, ONE, |addr| {
            let mut p = Peer::connect(addr);
            p.say("soon");
            assert_eq!(p.next(), Got::Close(1008));
            drop(p);
            // its thread is free for the next
            counting_at(addr, Some("1")).close();
        });
    }

    #[test]
    #[cfg_attr(miri, ignore = "sockets: native runs keep it")]
    fn a_request_that_is_not_ws_is_told_to_upgrade() {
        with_counter(NEVER, ONE, |addr| {
            let mut c = TcpStream::connect(addr).unwrap();
            c.write_all(b"GET /count HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
                .unwrap();
            let mut got = Vec::new();
            c.read_to_end(&mut got).unwrap();
            assert!(got.starts_with(b"HTTP/1.1 426 "), "{}", got.escape_ascii());
        });
    }
}
