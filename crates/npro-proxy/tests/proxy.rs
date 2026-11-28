//! The proxy over npro-ss' streams, in memory: a request on a proxy
//! route made of an origin the test plays, its answer passed back, an
//! upload passed on, the origin unreachable or gone, and a slow client
//! holding the origin back.

// held to clippy's rules for tests
#[cfg(test)]
mod proxy {
    use npro_core::random::SeededRandom;
    use npro_core::time::Instant;
    use npro_h1::server::Config;
    use npro_io::driver::{Buffers, Io, NetBuffers, Want};
    use npro_proxy::{
        Act, AskError, Asked, Side, Storage, Upstream, answer, moved, on_event, origin_gone, start,
    };
    use npro_ss::event::{Filled, Kind};
    use npro_ss::id::{ConnId, ListenerId, StreamId};
    use npro_ss::policy::{H2, Listener, Match, Route, Tls, Vhost, Ws};
    use npro_ss::ss::{ConnStorage, Slot, Ss};

    const T0: Instant = Instant::from_micros(1_000_000);

    const UP: Upstream<'static> = Upstream {
        address: "unix:/origin",
        path: "/git",
        host: "origin",
    };

    const ROUTES: [Route<'static>; 2] = [
        Route {
            path: "/up",
            matching: Match::Prefix,
            to: "proxy",
            ws: Ws::NotTaken,
            headers: &[(b"x-route", b"up")],
            guard: None,
        },
        // the front says who is asking, as a guard would have it say
        Route {
            path: "/who",
            matching: Match::Prefix,
            to: "proxy",
            ws: Ws::NotTaken,
            headers: &[],
            guard: Some("who"),
        },
    ];

    /// What the front adds to a request on the guarded route.
    const WHO: [(&[u8], &[u8]); 2] = [(b"x-lws-login-state", b"2"), (b"x-lws-login-sub", b"")];

    /// The request copied out, with what the route's guard adds.
    fn asked(txn: &npro_ss::event::Txn<'_, Vec<u8>>) -> Result<Asked, AskError> {
        let guarded = txn.route().is_some_and(|r| r.route.guard.is_some());
        let added: &[(&[u8], &[u8])] = if guarded { &WHO } else { &[] };
        added
            .iter()
            .try_fold(Asked::of(&UP, txn)?, |asked, (name, value)| {
                asked.with_header(name, value)
            })
    }

    const VHOSTS: [Vhost<'static>; 1] = [Vhost {
        name: "test",
        routes: &ROUTES,
        headers: &[],
        not_found: None,
    }];

    /// A stream's state: the proxy's, or nothing.
    #[derive(Debug, Default)]
    enum App {
        #[default]
        Idle,
        Answered,
        Proxy(Box<Side<Vec<u8>>>),
    }

    type S<'s> = Ss<'s, App, Vec<u8>, SeededRandom>;

    thread_local! {
        /// The front leaves an origin to end on its own when the client's
        /// transaction is over, rather than destroying it: what it is
        /// then told must not reach the client's next request.
        static LEAVE_ORIGINS: core::cell::Cell<bool> = const { core::cell::Cell::new(false) };
    }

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
            staging: vec![0; 8192],
            out: vec![0; 8192],
        }
    }

    /// Small buffers, so a body is more than one piece.
    fn slots(n: usize) -> Vec<Slot<App, Vec<u8>, SeededRandom>> {
        (0..n)
            .map(|_| {
                Slot::new(ConnStorage {
                    h1: npro_h1::Storage {
                        table: vec![0; 2048],
                        out: vec![0; 1024],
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
                    h2: Vec::new(),
                })
            })
            .collect()
    }

    /// A proxied request copied out, to start after the event.
    enum Then {
        Nothing,
        Start(StreamId, Box<Asked>),
        Status(StreamId, u16),
        Acts(npro_proxy::Acts),
    }

    /// The front: proxy routes start the proxy, and its events are the
    /// proxy's.
    fn events(ss: &mut S<'_>, now: Instant) -> bool {
        let mut any = false;
        loop {
            let Some(ev) = ss.poll_event(now) else {
                return any;
            };
            any = true;
            let (stream, user) = (ev.stream, ev.user);
            let then = match (user, ev.kind) {
                (App::Idle | App::Answered, Kind::ServerTxn(txn)) => {
                    match txn.route().map(|r| r.route.to) {
                        Some("proxy") => match asked(&txn) {
                            Ok(asked) => Then::Start(stream, Box::new(asked)),
                            Err(e) => Then::Status(stream, e.status()),
                        },
                        Some(_) | None => Then::Status(stream, 404),
                    }
                }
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
                    ss.status(now, s, code).unwrap();
                    *ss.user(s).unwrap() = App::Answered;
                    ss.request_tx(s).unwrap();
                }
                Then::Start(client, asked) => {
                    match start(&UP, &asked, client, ss, storage(), storage(), |s| {
                        App::Proxy(Box::new(s))
                    }) {
                        Ok(side) => *ss.user(client).unwrap() = App::Proxy(Box::new(side)),
                        Err(e) => {
                            ss.status(now, client, e.status()).unwrap();
                            *ss.user(client).unwrap() = App::Answered;
                            ss.request_tx(client).unwrap();
                        }
                    }
                }
                Then::Acts(acts) => {
                    for a in acts.iter() {
                        apply(ss, now, a);
                    }
                }
            }
        }
    }

    fn apply(ss: &mut S<'_>, now: Instant, a: Act) {
        match a {
            Act::Move { from, to } => moved(ss, from, to, side_of),
            Act::Answer { client, origin } => answer(ss, now, client, origin, side_of).unwrap(),
            Act::Status(s, code) => {
                if ss.status(now, s, code).is_ok() {
                    if let Ok(u) = ss.user(s) {
                        *u = App::Answered;
                    }
                    ss.request_tx(s).unwrap();
                }
            }
            Act::OriginGone { client, origin } => origin_gone(ss, now, client, origin, side_of),
            Act::Over { client, origin } => {
                *ss.user(client).unwrap() = App::Idle;
                if !LEAVE_ORIGINS.get() {
                    let _ = ss.destroy(now, origin);
                }
            }
            Act::Destroy(s) => drop(ss.destroy(now, s)),
            Act::RequestTx(s) => drop(ss.request_tx(s)),
            Act::Flow(s, f) => drop(ss.flow(s, f)),
        }
    }

    /// When an origin the test plays closes its connection.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    enum Close {
        /// Never.
        No,
        /// Once its answer has gone.
        AfterSend,
        /// Once its answer has gone and the proxy has connected to the
        /// next origin: it lingers past its answer, into the client's
        /// next request.
        OnNextConnect,
    }

    /// An origin, as the test plays it: its connection, what it was
    /// sent, what it is to send back.
    struct Origin {
        conn: Option<ConnId>,
        got: Vec<u8>,
        send: Vec<u8>,
        close: Close,
        /// Whether it may close yet.
        may_close: bool,
    }

    /// What one origin does when it is connected to: answers this and
    /// closes as said.
    type Script<'r> = (&'r [u8], Close);

    /// One turn of everything: the client's bytes read in, a connect to
    /// an origin answered, as `connect` says, by the next of `scripts`,
    /// every origin's bytes exchanged, events taken, the client's output
    /// written `pace` bytes at a time.  Whether anything moved.
    #[expect(
        clippy::too_many_arguments,
        reason = "the test's whole world, each turn"
    )]
    fn turn(
        ss: &mut S<'_>,
        client: ConnId,
        input: &mut &[u8],
        out: &mut Vec<u8>,
        pace: usize,
        origins: &mut Vec<Origin>,
        scripts: &mut &[Script<'_>],
        connect: Result<(), ()>,
    ) -> bool {
        let mut moved = false;
        if !input.is_empty() {
            if let Ok(Want::Io(Io {
                read: Some(room), ..
            })) = ss.want(T0, client)
            {
                let n = room.len().min(input.len());
                room[..n].copy_from_slice(&input[..n]);
                ss.read_done(T0, client, n).unwrap();
                *input = &input[n..];
                moved |= n > 0;
            }
        }
        if let Some((conn, c)) = ss.next_connect() {
            assert_eq!(c.address, UP.address);
            match connect {
                Ok(()) => {
                    ss.connected(T0, conn, None).unwrap();
                    let ((send, close), rest) = scripts.split_first().unwrap();
                    *scripts = rest;
                    for o in origins.iter_mut() {
                        o.may_close = true;
                    }
                    origins.push(Origin {
                        conn: Some(conn),
                        got: Vec::new(),
                        send: send.to_vec(),
                        close: *close,
                        may_close: *close == Close::AfterSend,
                    });
                }
                Err(()) => ss.connect_failed(T0, conn).unwrap(),
            }
            moved = true;
        }
        moved |= events(ss, T0);
        for origin in origins.iter_mut() {
            moved |= exchange(ss, origin);
        }
        if let Ok(Want::Io(Io { write: Some(w), .. })) = ss.want(T0, client) {
            let n = w.len().min(pace);
            out.extend_from_slice(&w[..n]);
            ss.write_done(T0, client, n).unwrap();
            moved = true;
        }
        moved
    }

    /// One origin's bytes exchanged with the proxy, and its close: whether
    /// anything moved.
    fn exchange(ss: &mut S<'_>, origin: &mut Origin) -> bool {
        let Some(oc) = origin.conn else {
            return false;
        };
        let mut moved = false;
        // what the proxy sent the origin
        while let Ok(Want::Io(Io { write: Some(w), .. })) = ss.want(T0, oc) {
            let n = w.len();
            origin.got.extend_from_slice(w);
            ss.write_done(T0, oc, n).unwrap();
            moved = true;
        }
        // what the origin sends back, as far as the proxy reads it
        if !origin.send.is_empty() {
            if let Ok(n) = ss.received(T0, oc, &origin.send) {
                origin.send.drain(..n);
                moved |= n > 0;
            }
        } else if origin.close != Close::No && origin.may_close {
            origin.close = Close::No;
            ss.read_done(T0, oc, 0).unwrap();
            moved = true;
        }
        moved |= events(ss, T0);
        match ss.want(T0, oc) {
            Ok(Want::HalfClose) => {
                ss.half_closed(T0, oc).unwrap();
                moved = true;
            }
            Ok(Want::Release(_)) => {
                ss.released(T0, oc).unwrap();
                origin.conn = None;
                moved = true;
            }
            Ok(Want::Io(_)) | Err(_) => {}
        }
        moved |= events(ss, T0);
        moved
    }

    /// Serves `request` through the proxy to origins each answering as
    /// the next of `scripts` says, the client's output taken `pace` bytes
    /// at a time: what the client got, and what each origin was sent.
    fn proxied_by(
        request: &[u8],
        mut scripts: &[Script<'_>],
        pace: usize,
        connect: Result<(), ()>,
    ) -> (Vec<u8>, Vec<Vec<u8>>) {
        let listeners = [Listener {
            name: "test",
            bind: "unix:/test",
            tls: Tls::Plain,
            h1: Config::default(),
            h2: H2::Off,
            vhosts: &VHOSTS,
        }];
        let mut sl = slots(scripts.len().max(1).saturating_add(1));
        let mut ss = Ss::new(&listeners, &mut sl).unwrap();
        let client = ss.accepted(T0, ListenerId::new(0), None, None).unwrap();
        let mut input = request;
        let mut out = Vec::new();
        let mut origins = Vec::new();
        for _ in 0..100_000 {
            if !turn(
                &mut ss,
                client,
                &mut input,
                &mut out,
                pace,
                &mut origins,
                &mut scripts,
                connect,
            ) {
                break;
            }
        }
        (out, origins.into_iter().map(|o| o.got).collect())
    }

    /// Serves `request` through the proxy to an origin that answers
    /// `response` (and closes after if `close`): what the client got, and
    /// what the origin was sent.
    fn proxied(
        request: &[u8],
        response: &[u8],
        close: bool,
        pace: usize,
        connect: Result<(), ()>,
    ) -> (Vec<u8>, Vec<u8>) {
        let close = if close { Close::AfterSend } else { Close::No };
        let (out, mut sent) = proxied_by(request, &[(response, close)], pace, connect);
        (out, sent.pop().unwrap_or_default())
    }

    const GET: &[u8] = b"GET /up/repo.git/info?a=1&b=x%26y HTTP/1.1\r\nHost: test\r\nCookie: s=1\r\nX-Other: no\r\n\r\n";

    #[test]
    fn a_request_goes_on_and_its_answer_comes_back() {
        let (got, sent) = proxied(
            GET,
            b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nSet-Cookie: a=1\r\nSet-Cookie: b=2\r\n\
              X-Origin: hidden\r\nContent-Length: 5\r\n\r\nhello",
            true,
            4096,
            Ok(()),
        );
        assert_eq!(
            String::from_utf8_lossy(&sent),
            "GET /git/repo.git/info?a=1&b=x%26y HTTP/1.1\r\nHost: test\r\nconnection: close\r\n\
             cookie: s=1\r\n\r\n"
        );
        assert_eq!(
            String::from_utf8_lossy(&got),
            "HTTP/1.1 200 OK\r\ncontent-type: text/plain\r\ncontent-length: 5\r\nx-route: up\r\n\
             set-cookie: a=1\r\nset-cookie: b=2\r\n\r\nhello"
        );
    }

    #[test]
    fn what_the_front_adds_goes_on_and_what_the_client_called_the_same_does_not() {
        let (got, sent) = proxied(
            b"GET /who/is HTTP/1.1\r\nHost: test\r\nX-Lws-Login-State: 4\r\n\
              x-lws-login-admin: 1\r\nCookie: s=1\r\n\r\n",
            b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n",
            true,
            4096,
            Ok(()),
        );
        assert_eq!(
            String::from_utf8_lossy(&sent),
            "GET /git/is HTTP/1.1\r\nHost: test\r\nconnection: close\r\ncookie: s=1\r\n\
             x-lws-login-state: 2\r\nx-lws-login-sub: \r\n\r\n"
        );
        assert!(got.starts_with(b"HTTP/1.1 200 OK\r\n"));
    }

    #[test]
    fn cookies_that_came_a_field_each_go_on_as_one() {
        let (_, sent) = proxied(
            b"GET /up/x HTTP/1.1\r\nHost: test\r\nCookie: s=1\r\nAccept-Language: en\r\n\
              Cookie: t=2; u=3\r\n\r\n",
            b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n",
            true,
            4096,
            Ok(()),
        );
        assert_eq!(
            String::from_utf8_lossy(&sent),
            "GET /git/x HTTP/1.1\r\nHost: test\r\nconnection: close\r\naccept-language: en\r\n\
             cookie: s=1; t=2; u=3\r\n\r\n"
        );
    }

    #[test]
    fn an_upload_goes_on_and_an_empty_post_is_said_so() {
        let (got, sent) = proxied(
            b"POST /up HTTP/1.1\r\nHost: test\r\nContent-Type: text/plain\r\nContent-Length: 6\r\n\r\nhello!",
            b"HTTP/1.1 204 No Content\r\n\r\n",
            true,
            4096,
            Ok(()),
        );
        assert_eq!(
            String::from_utf8_lossy(&sent),
            "POST /git HTTP/1.1\r\nHost: test\r\nconnection: close\r\ncontent-type: text/plain\r\n\
             Content-Length: 6\r\n\r\nhello!"
        );
        // C has no text for a 204
        assert!(
            got.starts_with(b"HTTP/1.1 204 \r\n"),
            "{}",
            got.escape_ascii()
        );
        let (_, sent_empty) = proxied(
            b"POST /up HTTP/1.1\r\nHost: test\r\n\r\n",
            b"HTTP/1.1 204 No Content\r\n\r\n",
            true,
            4096,
            Ok(()),
        );
        assert!(
            sent_empty.ends_with(b"Content-Length: 0\r\n\r\n"),
            "{}",
            sent_empty.escape_ascii()
        );
    }

    #[test]
    fn an_origin_not_reached_is_503_and_one_gone_before_its_head_is_502() {
        let (got, _) = proxied(GET, b"", false, 4096, Err(()));
        assert!(
            got.starts_with(b"HTTP/1.1 503 Service Unavailable\r\n"),
            "{}",
            got.escape_ascii()
        );
        let (gone, _) = proxied(GET, b"", true, 4096, Ok(()));
        assert!(
            gone.starts_with(b"HTTP/1.1 502 Bad Gateway\r\n"),
            "{}",
            gone.escape_ascii()
        );
    }

    #[test]
    fn an_answer_whose_head_the_client_cannot_make_is_502() {
        // the cookies fit the proxy's head, and not the client
        // connection's storage, 1024 bytes; the body is more than the
        // proxy buffers, so the origin is held by a client not answered
        let mut response = b"HTTP/1.1 200 OK\r\n".to_vec();
        for i in 0..8 {
            response
                .extend_from_slice(format!("Set-Cookie: c{i}={}\r\n", "v".repeat(150)).as_bytes());
        }
        response.extend_from_slice(b"Content-Length: 20000\r\n\r\n");
        response.extend_from_slice(&vec![b'o'; 20000]);
        let (got, _) = proxied(GET, &response, true, 4096, Ok(()));
        assert!(
            got.starts_with(b"HTTP/1.1 502 Bad Gateway\r\n"),
            "{}",
            got.escape_ascii()
        );
        // one answer, whole: nothing of the origin's after it
        assert!(
            !got.windows(4).any(|w| w == b"oooo"),
            "{}",
            got.escape_ascii()
        );
    }

    #[test]
    fn a_body_with_no_length_goes_to_the_close_and_a_slow_client_holds_the_origin() {
        let body: Vec<u8> = (0..200_000u32)
            .map(|i| u8::try_from(i % 251).unwrap())
            .collect();
        let response = [
            b"HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\n\r\n".to_vec(),
            body.clone(),
        ]
        .concat();
        let (got, _) = proxied(GET, &response, true, 100, Ok(()));
        let at = got.windows(4).position(|w| w == b"\r\n\r\n").unwrap() + 4;
        assert!(got.starts_with(
            b"HTTP/1.1 200 OK\r\ncontent-type: application/octet-stream\r\nconnection: close\r\n"
        ));
        assert_eq!(got[at..], body[..]);
    }

    #[test]
    fn requests_on_one_connection_each_go_on_however_their_origins_linger() {
        let (a, b): (&[u8], &[u8]) = (
            b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 2\r\n\r\na!",
            b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 2\r\n\r\nb!",
        );
        let two =
            b"GET /up/a HTTP/1.1\r\nHost: test\r\n\r\nGET /up/b HTTP/1.1\r\nHost: test\r\n\r\n";
        let answers = "HTTP/1.1 200 OK\r\ncontent-type: text/plain\r\ncontent-length: 2\r\n\
                       x-route: up\r\n\r\n";
        let both = format!("{answers}a!{answers}b!");
        // the second request is routed afresh once the first is over,
        // rather than taken for more of the first; and an origin closing
        // only once the second has gone on does not answer it 502, nor
        // take its answer's place
        for leave in [false, true] {
            LEAVE_ORIGINS.set(leave);
            for close in [Close::AfterSend, Close::OnNextConnect, Close::No] {
                let (got, sent) =
                    proxied_by(two, &[(a, close), (b, Close::AfterSend)], 4096, Ok(()));
                let how = format!("{close:?}, origins left: {leave}");
                assert_eq!(String::from_utf8_lossy(&got), both, "{how}");
                assert_eq!(sent.len(), 2, "{how}");
                assert!(sent[0].starts_with(b"GET /git/a HTTP/1.1\r\n"), "{how}");
                assert!(sent[1].starts_with(b"GET /git/b HTTP/1.1\r\n"), "{how}");
            }
        }
        LEAVE_ORIGINS.set(false);
    }
}
