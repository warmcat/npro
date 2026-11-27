//! What the h1 machines say of a connection, to the log they are given:
//! one line for each thing that happens to it, said where it happens,
//! saying which thing it was; and nothing until they are told where.

// held to clippy's rules for tests
#[cfg(test)]
mod log {
    use core::time::Duration;
    use std::sync::Mutex;

    use npro_core::close::Close;
    use npro_core::log::{Cx, Level, Log, Record, Sink, Tag};
    use npro_core::time::Instant;
    use npro_h1::Storage;
    use npro_h1::client::{Client, Connection, Failure, Request, RequestBody, Scheme};
    use npro_h1::server::{Config, NoPayload, Response, Server};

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

        /// The one line said since the last was taken, without where
        /// it was said from.
        fn one(&self, from: &str) -> String {
            let said = self.take();
            assert_eq!(said.len(), 1, "{said:?}");
            said[0]
                .strip_prefix(from)
                .unwrap_or_else(|| panic!("{said:?}"))
                .to_owned()
        }

        fn cx(&'static self) -> Cx {
            Cx::new(Log::to(self), Tag::new("conn", 3, 1))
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

    const WARN: &str = "W npro_h1::server: [conn 3.1] ";
    const DEBUG: &str = "D npro_h1::server: [conn 3.1] ";
    const CLIENT: &str = "W npro_h1::client: [conn 3.1] ";

    fn storage() -> Storage<Vec<u8>> {
        Storage {
            table: vec![0u8; 1024],
            out: vec![0u8; 1024],
        }
    }

    fn server(said: &'static Said, config: &Config) -> Server<Vec<u8>> {
        let mut s = Server::new(storage(), *config, T0).unwrap();
        s.set_log(said.cx());
        s
    }

    /// A server that has been given `bytes`.
    fn given(said: &'static Said, config: &Config, bytes: &[u8]) -> Server<Vec<u8>> {
        let mut s = server(said, config);
        let mut rest = bytes;
        while !rest.is_empty() {
            let n = s.rx(T0, rest).consumed;
            if n == 0 {
                break;
            }
            rest = rest.get(n..).unwrap();
        }
        s
    }

    const GET: &[u8] = b"GET / HTTP/1.1\r\nHost: a\r\n\r\n";

    const OK: Response<'static> = Response {
        status: 200,
        content_type: None,
        content_length: Some(5),
        headers: &[],
    };

    #[test]
    fn nothing_is_said_until_it_is_told_where() {
        static SAID: Said = Said::new();
        let mut s = Server::new(storage(), Config::default(), T0).unwrap();
        s.rx(T0, b"GET / HTTP/2.0\r\n\r\n");
        s.deadline_passed(late());
        assert_eq!(SAID.take(), Vec::<String>::new());
    }

    #[test]
    fn a_request_refused_is_said_with_what_was_wrong_with_it_and_its_answer() {
        static SAID: Said = Said::new();
        let d = Config::default();
        let long = [b"GET /".as_slice(), &[b'a'; 2000], b" HTTP/1.1\r\n\r\n"].concat();
        let cases: [(&[u8], &Config, &str); 12] = [
            (
                b"GET / HTTP/1.1\r\nBad Name: x\r\n\r\n",
                &d,
                "byte 0x20 in a header's name; closing without an answer",
            ),
            (
                b"\x16\x03\x01\x02\x00\x01\x00\r\n\r\n",
                &d,
                "no request line: this is not http; answering 400",
            ),
            (
                b"GET /a%zz HTTP/1.1\r\n\r\n",
                &d,
                "a request target with a % not followed by two hex digits; answering 403",
            ),
            (
                b"GET / HTTP/2.0\r\n\r\n",
                &d,
                "an http version that is not 1.x; answering 505",
            ),
            (
                &long,
                &d,
                "a request target longer than its limit; answering 414",
            ),
            (
                b"GET / HTTP/1.1\r\nHost: a\r\nHost: b\r\n\r\n",
                &d,
                "more than one Host; answering 400",
            ),
            (
                b"POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 3\r\nTransfer-Encoding: chunked\r\n\r\n",
                &d,
                "both a content-length and a transfer-encoding; answering 400",
            ),
            (
                b"POST / HTTP/1.1\r\nHost: a\r\nExpect: 200-ok\r\nContent-Length: 3\r\n\r\n",
                &d,
                "an Expect that is not 100-continue; answering 417",
            ),
            (
                b"POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: gzip\r\n\r\n",
                &d,
                "a transfer-encoding that is not chunked alone; answering 501",
            ),
            (
                b"POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 3x\r\n\r\n",
                &d,
                "a content-length that is not one number; answering 400",
            ),
            (
                b"POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 11\r\n\r\n",
                &d.with_max_body(10),
                "a body of 11 bytes, where at most 10 are taken; answering 413",
            ),
            (
                b"GET / HTTP/1.1\r\nHost: a\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nContent-Length: 3\r\n\r\n",
                &d,
                "an upgrade asked for by a request with a body; answering 400",
            ),
        ];
        for (request, config, what) in cases {
            drop(given(&SAID, config, request));
            assert_eq!(SAID.one(WARN), format!("request refused: {what}"));
        }
        // a body out of step is no request to refuse: the connection is
        drop(given(
            &SAID,
            &d,
            b"POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\n\r\nzz\r\n",
        ));
        assert_eq!(
            SAID.one(WARN),
            "the request's chunked body is malformed (chunk size not hex): closing"
        );
    }

    #[test]
    fn a_deadline_that_passed_is_said_and_which_it_was() {
        static SAID: Said = Said::new();
        let d = Config::default();
        // something connected and said nothing: not worth a warning
        let mut silent = server(&SAID, &d);
        silent.deadline_passed(late());
        assert_eq!(
            SAID.one(DEBUG),
            "no request came within 10s of its start: dropped"
        );
        assert_eq!(silent.close(), Some(Close::Abort));

        let mut begun = given(&SAID, &d, b"GET / HT");
        begun.deadline_passed(late());
        assert_eq!(
            SAID.one(WARN),
            "a request's head was begun and not whole within 10s: dropped"
        );

        let mut stalled = given(
            &SAID,
            &d,
            b"POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 3\r\n\r\na",
        );
        stalled.deadline_passed(late());
        assert_eq!(
            SAID.one(WARN),
            "the request's body stopped coming, for 15s: dropped"
        );

        let mut unanswered = given(&SAID, &d, GET);
        unanswered.deadline_passed(late());
        assert_eq!(
            SAID.one(WARN),
            "the application did not begin its answer to the request within 15s: dropped"
        );

        // the application's own allowance is the one said
        let mut allowed = given(&SAID, &d, GET);
        allowed.answer_within(T0, Duration::from_secs(60));
        allowed.deadline_passed(late());
        assert_eq!(
            SAID.one(WARN),
            "the application did not begin its answer to the request within 60s: dropped"
        );

        let mut ready = given(&SAID, &d, GET);
        ready.respond(OK).unwrap();
        ready.deadline_passed(late());
        assert_eq!(
            SAID.one(WARN),
            "the answer was ready and the peer took none of it within 15s: dropped"
        );

        // its head went, and no more of it was taken
        let mut going = given(&SAID, &d, GET);
        going.respond(OK).unwrap();
        let mut out = [0u8; 1024];
        assert!(going.tx(T0, &mut out, &mut NoPayload).written > 0);
        going.deadline_passed(late());
        assert_eq!(
            SAID.one(WARN),
            "the peer took nothing of the answer for 30s: dropped"
        );
    }

    #[test]
    fn a_connection_closing_in_order_says_why_at_debug_and_the_applications_faults_at_warn() {
        static SAID: Said = Said::new();
        let d = Config::default();
        let mut out = [0u8; 1024];
        let none = Response {
            content_length: Some(0),
            ..OK
        };

        // answered, the answer gone, and no next request
        let mut idle = given(&SAID, &d, GET);
        idle.respond(none).unwrap();
        idle.complete(T0);
        assert!(idle.tx(T0, &mut out, &mut NoPayload).written > 0);
        idle.deadline_passed(late());
        assert_eq!(
            SAID.one(DEBUG),
            "idle between requests for the 5s it is kept alive: closing"
        );
        assert_eq!(idle.close(), Some(Close::Shutdown));

        let mut unanswered = given(&SAID, &d, GET);
        unanswered.complete(T0);
        assert_eq!(
            SAID.one(WARN),
            "the application completed the request without answering it: closing"
        );

        let mut short = given(&SAID, &d, GET);
        short.respond(OK).unwrap();
        short.complete(T0);
        let _ = short.tx(T0, &mut out, &mut NoPayload);
        assert_eq!(
            SAID.one(WARN),
            "the application gave less of the answer than the length it declared: closing"
        );

        let mut aborted = given(&SAID, &d, GET);
        aborted.abort();
        assert_eq!(SAID.one(DEBUG), "dropped by the application");

        let mut left = given(&SAID, &d, GET);
        left.rx_closed();
        assert_eq!(
            SAID.one(DEBUG),
            "the peer closed with its request not yet answered in full"
        );

        // a peer that connects and goes is nothing to say
        let mut passing = server(&SAID, &d);
        passing.rx_closed();
        assert_eq!(SAID.take(), Vec::<String>::new());
    }

    const ASK: Request<'static> = Request {
        method: b"GET",
        path: b"/x",
        host: Some(b"test"),
        origin: None,
        scheme: Scheme::Http,
        no_cache: false,
        connection: Connection::Close,
        headers: &[],
        body: RequestBody::None,
    };

    /// A client whose request has gone.
    fn asked(said: &'static Said) -> Client<Vec<u8>> {
        let mut c = Client::new(storage(), ASK).unwrap();
        c.set_log(said.cx());
        let mut out = [0u8; 1024];
        assert!(c.tx(T0, &mut out, &mut NoPayload) > 0);
        c
    }

    #[test]
    fn a_response_that_fails_the_client_is_said_with_what_the_server_did() {
        static SAID: Said = Said::new();
        let cases: [(&[u8], &str); 3] = [
            (
                b"HTTP/1.1 200 OK\r\nContent-Length: 2x\r\n\r\n",
                "the response has a content-length that is not one number",
            ),
            (
                b"HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip\r\n\r\n",
                "the response has a transfer-encoding that is not chunked alone",
            ),
            (
                b"HTTP/1.1 200 OK\r\nX: \0\r\n\r\n",
                "the response's head has a NUL byte in the head",
            ),
        ];
        for (answer, what) in cases {
            let mut c = asked(&SAID);
            let failure = c.rx(T0, answer).unwrap_err();
            assert_eq!(c.failed(), Some(failure));
            assert_eq!(SAID.one(CLIENT), format!("{what}: dropped"));
            assert_eq!(c.close(), Some(Close::Abort));
        }

        // the head is taken, and then its body is not what it said
        let mut chunked = asked(&SAID);
        let head = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n";
        assert_eq!(chunked.rx(T0, head).unwrap().consumed, head.len());
        assert!(chunked.rx(T0, b"zz\r\n").is_err());
        assert_eq!(
            SAID.one(CLIENT),
            "the response's chunked body is malformed (chunk size not hex): dropped"
        );
    }

    #[test]
    fn a_server_that_goes_quiet_or_closes_is_said_with_what_was_awaited_of_it() {
        static SAID: Said = Said::new();
        // the request never went
        let mut unsent = Client::new(storage(), ASK).unwrap();
        unsent.set_log(SAID.cx());
        assert_eq!(unsent.rx_closed(), Err(Failure::Closed));
        assert_eq!(
            SAID.one(CLIENT),
            "the server closed when the request had not all gone: dropped"
        );

        let mut unanswered = asked(&SAID);
        assert_eq!(unanswered.rx_closed(), Err(Failure::Closed));
        assert_eq!(
            SAID.one(CLIENT),
            "the server closed when no response had come: dropped"
        );

        let mut partial = asked(&SAID);
        partial
            .rx(T0, b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nab")
            .unwrap();
        assert_eq!(partial.rx_closed(), Err(Failure::Closed));
        assert_eq!(
            SAID.one(CLIENT),
            "the server closed when the response's body was not whole: dropped"
        );

        let mut quiet = asked(&SAID);
        quiet.deadline_passed(late());
        assert_eq!(quiet.failed(), Some(Failure::TimedOut));
        assert_eq!(SAID.one(CLIENT), "no response had come after 15s: dropped");

        // a body framed by the close ends with it: nothing is wrong
        let mut framed = asked(&SAID);
        framed.rx(T0, b"HTTP/1.1 200 OK\r\n\r\nab").unwrap();
        assert!(framed.rx_closed().is_ok());
        assert_eq!(SAID.take(), Vec::<String>::new());
    }
}
