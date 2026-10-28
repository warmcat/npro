//! npro's h2 server replays C's server transcripts byte for byte.
//!
//! Each transcript here is one connection to C's `sansio-uri` or
//! `sansio-h2` vhost, whose app is ported below as C's `api-test-sansio`
//! has it: it answers 200 `text/plain` with the path, a newline and the
//! urlargs.  Each `rx` is handed to npro's server at its time, the
//! connection starting at the first, and nothing may fall due between
//! them, as nothing did in C's run; what it writes before the next must be
//! the transcript's `tx` bytes.  `h2c-upgrade` begins on the h1 server,
//! which the host upgrades as C's handshake does; `h2c-upgrade-with-body`
//! never leaves it.

#![expect(
    unused_crate_dependencies,
    reason = "an integration test sees all of its crate's dependencies; this one uses npro-test, npro-core, npro-h1 and npro-h2"
)]

// held to clippy's rules for tests
#[cfg(test)]
mod h2_server_replay {
    use npro_core::close::Close;
    use npro_core::time::Instant;
    use npro_h1::Storage;
    use npro_h1::server::{self as h1, NoPayload, TxSource};
    use npro_h1::table::DEFAULT_CAPACITY;
    use npro_h1::token::Token;
    use npro_h1::transaction::Response;
    use npro_h2::frame::StreamId;
    use npro_h2::server::{Config, Event, Server};
    use npro_test::{StepKind, Transcript, vendored};

    /// The cases this replays: every h2 server transcript that needs no
    /// more of lws than this phase has.
    const CASES: [&str; 3] = [
        "h2c-upgrade",
        "h2c-upgrade-with-body",
        "h2-oversized-headers",
    ];

    /// C's `callback_uri`: the path, a newline and the urlargs, as the
    /// payload of a 200.
    #[derive(Default)]
    struct UriApp {
        /// The stream being answered, and its payload still to go.
        out: Vec<u8>,
        at: usize,
        stream: Option<StreamId>,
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
        fn request(&mut self, s: &mut Server<Vec<u8>>, sid: StreamId) {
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
    }

    /// A stream's storage, as the host lends it.
    fn storage() -> Storage<Vec<u8>> {
        Storage {
            table: vec![0u8; DEFAULT_CAPACITY],
            out: vec![0u8; 4096],
        }
    }

    /// Hands `input` to the server at `now`, with the app answering, until
    /// neither takes or writes anything more; returns what was written.
    fn feed(s: &mut Server<Vec<u8>>, app: &mut UriApp, input: &mut [u8], now: Instant) -> Vec<u8> {
        let mut wrote = Vec::new();
        let mut buf = [0u8; 4096];
        let mut at = 0usize;
        loop {
            let rx = s.rx(now, &mut input[at..], &mut []);
            let mut progress = rx.consumed > 0 || rx.event.is_some();
            at = at.checked_add(rx.consumed).unwrap();
            match rx.event {
                Some((_, Event::StreamOpened)) => s.adopt(storage(), now).unwrap(),
                Some((sid, Event::Request)) => app.request(s, sid),
                Some((_, Event::Body(_) | Event::BodyEnd)) | None => {}
            }
            loop {
                let for_stream = app.stream;
                let tx = s.tx(now, &mut buf, app, for_stream);
                wrote.extend_from_slice(&buf[..tx.written]);
                if let Some(sid) = app.stream {
                    if app.at == app.out.len() {
                        s.complete(sid, now);
                        app.stream = None;
                        progress = true;
                    }
                }
                while s.take_closed().is_some() {
                    progress = true;
                }
                if tx.written == 0 {
                    break;
                }
                progress = true;
            }
            if !progress {
                return wrote;
            }
        }
    }

    /// Where a replayed connection is: on the h1 server, until it
    /// upgrades.
    enum Conn {
        H1(Box<h1::Server<Vec<u8>>>),
        H2(Box<Server<Vec<u8>>>),
        Closed,
    }

    /// The h1 server's part: C's `sansio-uri` answers nothing here but
    /// the upgrade, or its refusal.
    fn feed_h1(c: &mut Conn, input: &[u8], now: Instant) -> Vec<u8> {
        let Conn::H1(s) = c else {
            return Vec::new();
        };
        let mut wrote = Vec::new();
        let mut buf = [0u8; 4096];
        // a refused request's body is left unread, as C leaves it
        let _ = s.rx(now, input);
        if let Some(Some(settings)) = s.h2c_asked().map(|f| f.map(<[u8]>::to_vec)) {
            let Conn::H1(h1) = core::mem::replace(c, Conn::Closed) else {
                panic!("not h1");
            };
            let (request, out) = h1.into_request();
            let h2 = Server::from_h2c(
                vec![0u8; 65536],
                Config::new(),
                request,
                out,
                &settings,
                now,
            )
            .unwrap();
            *c = Conn::H2(Box::new(h2));
            return wrote;
        }
        loop {
            let tx = s.tx(now, &mut buf, &mut NoPayload);
            wrote.extend_from_slice(&buf[..tx.written]);
            if tx.written == 0 {
                break;
            }
        }
        if s.close() == Some(Close::Shutdown) {
            *c = Conn::Closed;
        }
        wrote
    }

    fn replay(t: &Transcript) {
        let start = t.steps.first().map_or(0, |s| s.t_us);
        let time = |t_us: u64| Instant::from_micros(t.t0_us.checked_add(t_us).unwrap());
        let mut app = UriApp::default();
        let mut conn = if t.case.starts_with("h2c") {
            Conn::H1(Box::new(
                h1::Server::new(storage(), h1::Config::default(), time(start)).unwrap(),
            ))
        } else {
            Conn::H2(Box::new(
                Server::new(vec![0u8; 65536], Config::new(), time(start)).unwrap(),
            ))
        };
        let mut steps = t.steps.iter().peekable();
        while let Some(step) = steps.next() {
            let StepKind::Rx(rx) = &step.kind else {
                panic!("{}: {:?} with no rx before it", t.case, step.kind);
            };
            let mut want = Vec::new();
            while let Some(next) = steps.peek() {
                match &next.kind {
                    StepKind::Tx(b) => want.extend_from_slice(b),
                    StepKind::Rx(_) => break,
                    k @ (StepKind::AppRx(_) | StepKind::Close) => {
                        panic!("{}: {k:?} is not in this replay", t.case)
                    }
                }
                steps.next();
            }
            // C's run had nothing fall due: nor may npro's
            let now = time(step.t_us);
            let deadline = match &conn {
                Conn::H1(s) => s.next_deadline(),
                Conn::H2(s) => s.next_deadline(),
                Conn::Closed => None,
            };
            assert!(
                deadline.is_none_or(|d| d > now),
                "{} at {}us: a deadline passed",
                t.case,
                step.t_us
            );
            let mut input = rx.clone();
            let mut got = feed_h1(&mut conn, &input, now);
            if let Conn::H2(s) = &mut conn {
                // the 101 goes before the preface comes
                got.extend(feed(s, &mut app, &mut [], now));
                if !t.case.starts_with("h2c") || !got.starts_with(b"HTTP/1.1 101") {
                    got.extend(feed(s, &mut app, &mut input, now));
                }
            }
            assert_eq!(
                got.escape_ascii().to_string(),
                want.escape_ascii().to_string(),
                "{} at {}us",
                t.case,
                step.t_us
            );
        }
    }

    #[test]
    #[cfg_attr(miri, ignore = "reads the transcripts: native runs keep it")]
    fn cs_h2_server_transcripts_replay_byte_for_byte() {
        let all = vendored().unwrap();
        for case in CASES {
            let t = all
                .iter()
                .find(|t| t.case == case)
                .unwrap_or_else(|| panic!("no transcript {case}"));
            replay(t);
        }
    }
}
