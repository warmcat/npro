//! C's h2 server transcripts, replayed through npro-io's driver.
//!
//! The h2 role replays these on its own (`h2_server_replay`); here the
//! same connections go through the driver, which holds them, their change
//! of role from h1 at an h2c upgrade and their buffers, with the IO done
//! by an in-memory adapter: each `rx` is read into the room the driver
//! offers, at its time, and the driver's output written four bytes at a
//! time, so every write is short.  What is written must be the
//! transcript's `tx` bytes, and what a ws message gave the application its
//! `app_rx`; nothing may fall due between steps, as nothing did in C's
//! run.  The applications are C's `sansio-uri` and `echo`, as
//! `h2_server_replay` ports them, written against the driver, each stream
//! asking for its own write.

#![expect(
    unused_crate_dependencies,
    reason = "an integration test sees all of its crate's dependencies; this one uses npro-test, npro-core, npro-h1, npro-h2, npro-ws and npro-io"
)]

// held to clippy's rules for tests
#[cfg(test)]
mod h2_driver_replay {
    use npro_core::random::SeededRandom;
    use npro_core::time::Instant;
    use npro_h1::Storage;
    use npro_h1::server::{self as h1, Event as H1s, TxSource};
    use npro_h1::table::DEFAULT_CAPACITY;
    use npro_h1::token::Token;
    use npro_h1::transaction::Response;
    use npro_h2::frame::StreamId;
    use npro_h2::server::{Config, Event as H2, Server};
    use npro_io::conn::{Conn, Event, RoleMut, TxTarget};
    use npro_io::driver::{Buffers, Driver, Want};
    use npro_test::{StepKind, Transcript, vendored};
    use npro_ws::conn::{Event as WsEvent, Kind, Ws};
    use npro_ws::handshake;

    type D = Driver<Vec<u8>, SeededRandom, Vec<u8>>;

    /// How much the adapter writes at a time.
    const TX_LIMIT: usize = 4;

    /// The `sansio-h2ws` vhost's ws protocols: `echo` alone.
    const PROTOCOLS: [&[u8]; 1] = [b"echo"];

    fn driver(conn: Conn<Vec<u8>, SeededRandom>) -> D {
        Driver::new(
            conn,
            Buffers {
                rx: vec![0; 4096],
                tx: vec![0; 4096],
                inflate: Vec::new(),
            },
        )
    }

    /// A stream's storage, as the host lends it.
    fn storage() -> Storage<Vec<u8>> {
        Storage {
            table: vec![0u8; DEFAULT_CAPACITY],
            out: vec![0u8; 4096],
        }
    }

    /// The application: C's `callback_uri`, and `echo` on a ws stream.
    #[derive(Default)]
    struct UriApp {
        out: Vec<u8>,
        at: usize,
        /// The stream whose payload is going, if one.
        stream: Option<StreamId>,
        app_rx: Vec<u8>,
        msg: Vec<u8>,
    }

    impl TxSource for UriApp {
        fn fill(&mut self, buf: &mut [u8]) -> usize {
            let rest = &self.out[self.at..];
            let n = rest.len().min(buf.len());
            buf[..n].copy_from_slice(&rest[..n]);
            self.at = self.at.checked_add(n).unwrap();
            n
        }
    }

    impl UriApp {
        /// A request's head is in on `sid`: answered, or taken as ws.
        fn request(&mut self, s: &mut Server<Vec<u8>>, sid: StreamId, now: Instant) {
            if s.asks_ws(sid) {
                let (index, named) =
                    handshake::server_h2(s.request(sid).unwrap(), &PROTOCOLS, Some(0)).unwrap();
                let protocol = named.then_some(PROTOCOLS[index]);
                s.accept_ws(sid, Ws::server(b"", now), protocol, None, now)
                    .unwrap();
                return;
            }
            let t = s.request(sid).unwrap();
            let path = t
                .first(Token::GetUri)
                .or_else(|| t.first(Token::PostUri))
                .or_else(|| t.first(Token::HeadUri))
                .unwrap_or_default()
                .to_vec();
            let mut args = vec![0u8; t.total_len(Token::UriArgs)];
            t.copy(Token::UriArgs, &mut args).unwrap();
            let body = [path, b"\n".to_vec(), args].concat();
            let len = u64::try_from(body.len()).unwrap();
            s.respond(
                sid,
                &Response {
                    status: 200,
                    content_type: Some(b"text/plain"),
                    content_length: Some(len),
                    headers: &[],
                },
            )
            .unwrap();
            self.out = body;
            self.at = 0;
            self.stream = Some(sid);
        }

        /// A ws message's piece on `sid`: echoed whole, or `Close`
        /// starts the close.
        fn ws(&mut self, s: &mut Server<Vec<u8>>, sid: StreamId, ev: WsEvent<'_>, now: Instant) {
            let WsEvent::Message { data, last, .. } = ev else {
                return;
            };
            self.app_rx.extend_from_slice(data);
            self.msg.extend_from_slice(data);
            if !last {
                return;
            }
            let msg = core::mem::take(&mut self.msg);
            let ws = s.ws_mut(sid).unwrap();
            if msg == b"Close" {
                ws.close_with(now, 1001, b"bye");
                return;
            }
            ws.send(Kind::Text, u64::try_from(msg.len()).unwrap())
                .unwrap();
            self.out = msg;
            self.at = 0;
            self.stream = Some(sid);
        }
    }

    /// Reads `input` in and answers what comes, writing the driver's
    /// output a few bytes at a time, until nothing moves; returns what was
    /// written.  With `transport` false the driver is not asked what it
    /// wants, so nothing is pulled or written, and the input is copied in
    /// as read elsewhere: C's transport took nothing.
    fn pump(
        d: &mut D,
        app: &mut UriApp,
        mut input: &[u8],
        now: Instant,
        transport: bool,
    ) -> Vec<u8> {
        let mut wrote = Vec::new();
        for _ in 0..100_000 {
            let mut progress = false;
            if !input.is_empty() && !transport {
                let n = d.received(now, input);
                input = &input[n..];
                progress |= n > 0;
            } else if !input.is_empty() {
                if let Want::Io(io) = d.want(now, app) {
                    if let Some(room) = io.read {
                        let n = room.len().min(input.len());
                        room[..n].copy_from_slice(&input[..n]);
                        d.read_done(now, n);
                        input = &input[n..];
                        progress |= n > 0;
                    }
                }
            }
            for _ in 0..100_000 {
                let Some(mut step) = d.poll_rx(now) else {
                    break;
                };
                progress = true;
                match step.event() {
                    Event::H1Server(H1s::Request) => {
                        // C's handshake takes the h2c upgrade
                        let took = step.conn().accept_h2c(vec![0u8; 65536], Config::new(), now);
                        assert!(took.is_ok());
                    }
                    Event::H2Server { sid, event } => {
                        let RoleMut::H2Server(s) = step.conn().role_mut() else {
                            panic!("not an h2 server");
                        };
                        match event {
                            H2::StreamOpened => s.adopt(storage(), now).unwrap(),
                            H2::Request => app.request(s, sid, now),
                            H2::Ws(ev) => app.ws(s, sid, ev, now),
                            H2::Body(_) | H2::BodyEnd => {}
                        }
                        if app.stream == Some(sid) {
                            step.request_write_for(TxTarget::Stream(sid));
                        }
                    }
                    Event::H1Server(H1s::Body(_) | H1s::BodyEnd)
                    | Event::H1Client(_)
                    | Event::Ws(_)
                    | Event::Raw(_) => {}
                }
            }
            if transport {
                if let Want::Io(io) = d.want(now, app) {
                    if let Some(w) = io.write {
                        let n = w.len().min(TX_LIMIT);
                        wrote.extend_from_slice(&w[..n]);
                        d.write_done(now, n);
                        progress = true;
                    }
                }
            }
            // the payload went: the transaction is done
            if let Some(sid) = app.stream {
                if app.at == app.out.len() {
                    if let RoleMut::H2Server(s) = d.conn().role_mut() {
                        if s.ws(sid).is_none() {
                            s.complete(sid, now);
                        }
                        while s.take_closed().is_some() {}
                    }
                    app.stream = None;
                    progress = true;
                }
            }
            if let RoleMut::H2Server(s) = d.conn().role_mut() {
                while s.take_closed().is_some() {
                    progress = true;
                }
            }
            if !progress {
                return wrote;
            }
        }
        panic!("the driver never stops moving");
    }

    fn replay(t: &Transcript) {
        let time = |t_us: u64| Instant::from_micros(t.t0_us.checked_add(t_us).unwrap());
        let start = time(t.steps.first().map_or(0, |s| s.t_us));
        let conn = if t.case.starts_with("h2c") {
            Conn::h1_server(h1::Server::new(storage(), h1::Config::default(), start).unwrap())
        } else {
            Conn::h2_server(
                Server::new(vec![0u8; 65536], Config::new(), start)
                    .map_err(|(e, _)| e)
                    .unwrap(),
            )
        };
        let mut d = driver(conn);
        let mut app = UriApp::default();
        // whether the step before took nothing: then this one's bytes
        // are in before the driver is asked anything, as C's were
        let mut withheld = false;
        let mut steps = t.steps.iter().peekable();
        while let Some(step) = steps.next() {
            let StepKind::Rx(rx) = &step.kind else {
                panic!("{}: {:?} with no rx before it", t.case, step.kind);
            };
            let (mut want, mut want_app) = (Vec::new(), Vec::new());
            while let Some(next) = steps.peek() {
                match &next.kind {
                    StepKind::Tx(b) => want.extend_from_slice(b),
                    StepKind::AppRx(b) => want_app.extend_from_slice(b),
                    StepKind::Rx(_) => break,
                    StepKind::Close => panic!("{}: a close is not in this replay", t.case),
                }
                steps.next();
            }
            // C's transport took nothing while the closes crossed
            let transport = !(t.case == "h2-ws-close-crossed" && want.is_empty());
            // C's run had nothing fall due: nor may npro's; asked of the
            // connection, since asking the driver pulls, and a step after
            // one that withheld the transport pulls nothing before its
            // bytes are in
            let now = time(step.t_us);
            assert!(
                d.conn().next_deadline().is_none_or(|u| u > now),
                "{} at {}us: a deadline passed",
                t.case,
                step.t_us
            );
            let input: &[u8] = if withheld {
                assert_eq!(d.received(now, rx), rx.len(), "{}: no room", t.case);
                &[]
            } else {
                rx
            };
            withheld = !transport;
            let got = pump(&mut d, &mut app, input, now, transport);
            assert_eq!(
                got.escape_ascii().to_string(),
                want.escape_ascii().to_string(),
                "{} at {}us",
                t.case,
                step.t_us
            );
            assert_eq!(
                core::mem::take(&mut app.app_rx).escape_ascii().to_string(),
                want_app.escape_ascii().to_string(),
                "{} at {}us: app_rx",
                t.case,
                step.t_us
            );
        }
    }

    #[test]
    #[cfg_attr(miri, ignore = "reads the transcripts: native runs keep it")]
    fn cs_h2_server_transcripts_replay_through_the_driver() {
        let all = vendored().unwrap();
        for case in [
            "h2c-upgrade",
            "h2c-upgrade-with-body",
            "h2-oversized-headers",
            "h2-ws-peer-close",
            "h2-ws-peer-close-skint",
            "h2-ws-close-crossed",
        ] {
            let t = all
                .iter()
                .find(|t| t.case == case)
                .unwrap_or_else(|| panic!("no transcript {case}"));
            replay(t);
        }
    }
}
