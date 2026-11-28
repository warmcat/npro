//! A route's guard over real sockets: sessions signed as the auth
//! server signs them, a request with none refused before its origin
//! hears of it, one with too little granted refused as that, one that
//! passes told onward to the origin as who it is, whatever the client
//! called itself, a guarded ws upgrade taken only once passed, and the
//! policy's `login` service and `guards` read, its key from a file.

#![expect(
    unused_crate_dependencies,
    reason = "an integration test sees all of its crate's dependencies; this one uses some of them"
)]

// held to clippy's rules for tests
#[cfg(test)]
mod login {
    use core::net::SocketAddr;
    use core::time::Duration;
    use std::io::{Read, Write};
    use std::net::{TcpListener, TcpStream};
    use std::path::PathBuf;
    use std::thread;
    use std::time::{SystemTime, UNIX_EPOCH};

    use npro_aws_lc::crypto::AwsLc;
    use npro_cli::counter::Counter;
    use npro_cli::front::{App, Front, Logs, Service, Services, act, check, check_guards};
    use npro_cli::login::{Gate, Guards, Login};
    use npro_cli::policy;
    use npro_cli::runner::{Streams, bind};
    use npro_gencrypto::Curve;
    use npro_h1::server::Config;
    use npro_io::threads::tasks::Tasks;
    use npro_io::threads::{Stop, Workers};
    use npro_jose::jwa::Signing;
    use npro_jose::jwk::{Jwk, Kind, Part};
    use npro_jose::jws::{self, Header, Signer};
    use npro_login::{Anonymous, Level, Rule};
    use npro_proxy::Upstream;
    use npro_ss::id::ListenerId;
    use npro_ss::policy::{Deflate, H2, Listener, Match, Payload, Route, Tls, Vhost, Ws, WsServer};

    /// A P-256 key, kept for the test's life.
    fn key() -> Jwk<'static> {
        let kind = Kind::Ec(Curve::P256);
        Jwk::generate(&AwsLc, kind, vec![0u8; kind.store_len()].leak()).unwrap()
    }

    /// A session as the lws auth server signs one, by `key`: `sub`'s,
    /// with `grants`, ending `life` seconds from now, or that long ago.
    fn session(key: &Jwk<'_>, sub: &str, grants: &str, life: i64) -> String {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let exp = now.checked_add_signed(life).unwrap();
        let claims = format!(
            r#"{{"iss":"auth.example","pur":"sso","sub":"{sub}","uid":7,"sec":3,"iat":{now},"auth_time":{now},"exp":{exp},"grants":{grants}}}"#
        );
        let signer = Signer::new(&AwsLc, key, Signing::Es256).unwrap();
        let header = Header::new();
        let mut token = vec![0u8; jws::compact_len(&signer, &header, claims.len()).unwrap()];
        let n = jws::sign(&AwsLc, &signer, &header, claims.as_bytes(), &mut token).unwrap();
        token.truncate(n);
        String::from_utf8(token).unwrap()
    }

    /// An origin the test plays: a connection accepted for each of
    /// `answers`, its request's head kept, and the answer sent back.
    fn origin(answers: usize) -> (&'static str, thread::JoinHandle<Vec<String>>) {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let address: &'static str = l.local_addr().unwrap().to_string().leak();
        let handle = thread::spawn(move || {
            let mut heads = Vec::new();
            for _ in 0..answers {
                let (mut s, _) = l.accept().unwrap();
                let mut head = Vec::new();
                let mut buf = [0u8; 1024];
                while !head.windows(4).any(|w| w == b"\r\n\r\n") {
                    let n = s.read(&mut buf).unwrap();
                    if n == 0 {
                        break;
                    }
                    head.extend_from_slice(&buf[..n]);
                }
                s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 6\r\n\r\norigin")
                    .unwrap();
                heads.push(String::from_utf8(head).unwrap());
            }
            heads
        });
        (address, handle)
    }

    fn gate(login: &'static Login, min: u32, anonymous: Anonymous) -> Gate<'static> {
        Gate {
            login,
            rule: Rule::new("sai", Level::new(min), anonymous).unwrap(),
        }
    }

    fn route(path: &'static str, to: &'static str, guard: Option<&'static str>) -> Route<'static> {
        Route {
            path,
            matching: Match::Prefix,
            to,
            ws: Ws::NotTaken,
            headers: &[],
            guard,
        }
    }

    /// Serves an origin at `up` behind guards whose sessions `public`
    /// verifies, and a counter, while `client` runs against it.
    fn with_front(public: &Jwk<'static>, up: &'static str, client: impl FnOnce(SocketAddr)) {
        let login: &'static Login = Box::leak(Box::new(
            Login::new(public, npro_login::Config::new("auth_session")).unwrap(),
        ));
        let guards = Guards {
            by_name: vec![
                ("users", gate(login, 1, Anonymous::Refused)),
                ("admins", gate(login, 2, Anonymous::Refused)),
                ("anyone", gate(login, 1, Anonymous::Allowed)),
            ]
            .leak(),
        };
        let services = Services {
            by_name: vec![
                (
                    "up",
                    Service::Proxy(Upstream {
                        address: up,
                        path: "/o",
                        host: "origin",
                    }),
                ),
                (
                    "count",
                    Service::Counter(Counter {
                        period: Duration::from_millis(2),
                    }),
                ),
            ]
            .leak(),
        };
        let routes: &'static [Route<'static>] = vec![
            route("/up", "up", Some("users")),
            route("/admin", "up", Some("admins")),
            route("/look", "up", Some("anyone")),
            route("/open", "up", None),
            Route {
                matching: Match::Exact,
                ws: Ws::Taken(WsServer {
                    protocols: &[b"count"],
                    default: Some(0),
                    payload: Payload::Text,
                    deflate: Deflate::Off,
                }),
                ..route("/count", "count", Some("users"))
            },
        ]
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
        check(&services, &listeners).unwrap();
        check_guards(&guards, &listeners).unwrap();
        let mut app = App {
            services,
            logs: Logs::open(&[]).unwrap(),
            dist: None,
            guards,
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
                    Tasks {
                        threads: 1,
                        queue: 0,
                    },
                    &stop,
                )
            });
            let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| client(addr)));
            stop.stop();
            server.join().unwrap().unwrap();
            if let Err(e) = outcome {
                std::panic::resume_unwind(e);
            }
        });
    }

    /// Everything the server answers a GET for `path` with, sent with
    /// `extra` header lines.
    fn get(addr: SocketAddr, path: &str, extra: &str) -> String {
        let mut c = TcpStream::connect(addr).unwrap();
        c.set_read_timeout(Some(Duration::from_secs(20))).unwrap();
        c.write_all(
            format!("GET {path} HTTP/1.1\r\nHost: localhost\r\n{extra}Connection: close\r\n\r\n")
                .as_bytes(),
        )
        .unwrap();
        let mut got = Vec::new();
        c.read_to_end(&mut got).unwrap();
        String::from_utf8(got).unwrap()
    }

    fn cookie(token: &str) -> String {
        format!("Cookie: theme=dark; auth_session={token}\r\n")
    }

    /// The `x-lws-login-*` lines of a request's head, in order.
    fn told(head: &str) -> Vec<&str> {
        head.lines()
            .filter(|l| l.starts_with("x-lws-login-"))
            .collect()
    }

    #[test]
    #[cfg_attr(miri, ignore = "sockets: native runs keep it")]
    fn a_guarded_route_is_served_to_those_its_guard_passes_and_its_origin_told_who() {
        let (auth, other) = (key(), key());
        let (up, origin) = origin(4);
        with_front(&auth.public().unwrap(), up, |addr| {
            let user = cookie(&session(&auth, "andy", r#"{"sai":1}"#, 600));
            // what is no session is asked to log in, and the origin
            // never hears of it
            let ended = cookie(&session(&auth, "andy", r#"{"sai":1}"#, -5));
            let forged = cookie(&session(&other, "andy", r#"{"sai":2,"*":2}"#, 600));
            for (what, extra) in [
                ("nobody", String::new()),
                ("a session ended", ended),
                ("another's signature", forged),
                ("no token", "Cookie: auth_session=a.b.c\r\n".to_owned()),
                // what a client calls itself is not who it is
                ("its own say-so", "X-Lws-Login-State: 4\r\n".to_owned()),
            ] {
                let got = get(addr, "/up/x", &extra);
                assert!(
                    got.starts_with("HTTP/1.1 401 Unauthorized\r\n"),
                    "{what}: {got}"
                );
            }
            // a user is not an admin: known, and refused as that
            let refused = get(addr, "/admin/x", &user);
            assert!(
                refused.starts_with("HTTP/1.1 403 Forbidden\r\n"),
                "{refused}"
            );
            // passed, the origin answers
            let claiming = format!("{user}X-Lws-Login-State: 4\r\nx-lws-login-admin: 1\r\n");
            let got = get(addr, "/up/x?q=1", &claiming);
            assert!(got.starts_with("HTTP/1.1 200 OK\r\n"), "{got}");
            assert!(got.ends_with("\r\n\r\norigin"), "{got}");
            let admin = cookie(&session(&auth, "root", r#"{"sai":3,"*":2}"#, 600));
            assert!(get(addr, "/admin/y", &admin).starts_with("HTTP/1.1 200 OK\r\n"));
            // anyone may look, and is passed as nobody
            assert!(get(addr, "/look/z", "").starts_with("HTTP/1.1 200 OK\r\n"));
            // and a route with no guard asks nothing, and tells nothing
            assert!(get(addr, "/open/w", &user).starts_with("HTTP/1.1 200 OK\r\n"));
        });
        let heads = origin.join().unwrap();
        let [as_user, as_admin, as_nobody, open] = &heads[..] else {
            panic!("{heads:?}");
        };
        assert!(
            as_user.starts_with("GET /o/x?q=1 HTTP/1.1\r\n"),
            "{as_user}"
        );
        assert_eq!(
            told(as_user),
            [
                "x-lws-login-state: 2",
                "x-lws-login-admin: 0",
                "x-lws-login-grant-level: 1",
                "x-lws-login-sub: andy",
                "x-lws-login-service: sai",
            ]
        );
        assert!(
            as_user.contains("cookie: theme=dark; auth_session="),
            "{as_user}"
        );
        assert_eq!(
            told(as_admin),
            [
                "x-lws-login-state: 4",
                "x-lws-login-admin: 1",
                "x-lws-login-grant-level: 3",
                "x-lws-login-sub: root",
                "x-lws-login-service: sai",
            ]
        );
        assert_eq!(
            told(as_nobody),
            [
                "x-lws-login-state: 0",
                "x-lws-login-admin: 0",
                "x-lws-login-grant-level: -1",
                "x-lws-login-sub: ",
                "x-lws-login-service: sai",
            ]
        );
        assert!(open.starts_with("GET /o/w HTTP/1.1\r\n"), "{open}");
        assert!(!open.to_ascii_lowercase().contains("x-lws-login"), "{open}");
    }

    /// Asks for ws at `/count` with `extra` header lines: the answer's
    /// head, and the connection.
    fn upgrade(addr: SocketAddr, extra: &str) -> (String, TcpStream) {
        let mut c = TcpStream::connect(addr).unwrap();
        c.set_read_timeout(Some(Duration::from_secs(20))).unwrap();
        c.write_all(
            format!(
                "GET /count HTTP/1.1\r\nHost: localhost\r\nUpgrade: websocket\r\n\
                 Connection: Upgrade\r\nSec-WebSocket-Version: 13\r\n\
                 Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n{extra}\r\n"
            )
            .as_bytes(),
        )
        .unwrap();
        let mut head = Vec::new();
        let mut b = [0u8; 1];
        while !head.ends_with(b"\r\n\r\n") {
            c.read_exact(&mut b).unwrap();
            head.push(b[0]);
        }
        (String::from_utf8(head).unwrap(), c)
    }

    #[test]
    #[cfg_attr(miri, ignore = "sockets: native runs keep it")]
    fn a_guarded_ws_upgrade_is_taken_only_for_those_its_guard_passes() {
        let auth = key();
        with_front(&auth.public().unwrap(), "127.0.0.1:1", |addr| {
            let (nobody, _) = upgrade(addr, "");
            assert!(
                nobody.starts_with("HTTP/1.1 401 Unauthorized\r\n"),
                "{nobody}"
            );
            let none = cookie(&session(&auth, "andy", r#"{"other":1}"#, 600));
            let (ungranted, _) = upgrade(addr, &none);
            assert!(
                ungranted.starts_with("HTTP/1.1 403 Forbidden\r\n"),
                "{ungranted}"
            );
            // passed, it is ws, and what serves the route has it
            let user = cookie(&session(&auth, "andy", r#"{"sai":1}"#, 600));
            let (head, mut c) = upgrade(addr, &user);
            assert!(
                head.starts_with("HTTP/1.1 101 Switching Protocols\r\n"),
                "{head}"
            );
            for n in 1..=3u8 {
                let mut frame = [0u8; 3];
                c.read_exact(&mut frame).unwrap();
                assert_eq!(frame, [0x81, 1, b'0' + n]);
            }
            // a subprotocol the route has not is refused as it is with
            // no guard, once the guard has passed it
            let (other, _) = upgrade(addr, &format!("{user}Sec-WebSocket-Protocol: other\r\n"));
            assert!(other.starts_with("HTTP/1.1 400 Bad Request\r\n"), "{other}");
        });
    }

    #[test]
    fn a_route_whose_guard_is_not_there_is_refused_when_checked() {
        let listeners = [Listener {
            name: "www",
            bind: "127.0.0.1:0",
            tls: Tls::Plain,
            h1: Config::default(),
            h2: H2::Off,
            vhosts: vec![Vhost {
                name: "localhost",
                routes: vec![route("/a", "up", None), route("/b", "up", Some("users"))].leak(),
                headers: &[],
                not_found: None,
            }]
            .leak(),
        }];
        let e = check_guards(&Guards::NONE, &listeners).unwrap_err();
        assert_eq!(e.to_string(), "www, localhost, /b: no guard \"users\"");
    }

    /// `key` as JSON in a file of the test's own.
    fn key_file(name: &str, key: &Jwk<'_>, part: Part) -> PathBuf {
        let path =
            std::env::temp_dir().join(format!("npro-login-{name}-{}.jwk", std::process::id()));
        let mut text = vec![0u8; 4096];
        let n = key.write(part, &mut text).unwrap();
        std::fs::write(&path, &text[..n]).unwrap();
        path
    }

    fn policy_of(text: &str) -> Result<policy::Policy, String> {
        let value = policy::parse("test", text.as_bytes()).map_err(|e| e.to_string())?;
        policy::policy(&value).map_err(|e| e.to_string())
    }

    #[test]
    fn the_policys_login_and_guards_are_read_and_its_key_from_a_file() {
        let auth = key();
        let public = key_file("public", &auth, Part::Public);
        let private = key_file("private", &auth, Part::Private);
        let with = |key: &str, guards: &str, route: &str| {
            format!(
                r#"{{"services": {{"up": {{"type": "proxy", "address": "127.0.0.1:1"}},
                                  "login": {{"type": "login", "key": "{key}", "issuer": "auth.example",
                                             "leeway": 5}}}},
                    "guards": {{{guards}}},
                    "vhosts": {{"v": {{"routes": [{route}]}}}}}}"#
            )
        };
        let users = r#""users": {"by": "login", "service": "sai"},
                       "anyone": {"by": "login", "service": "sai", "min-grant": 2, "anonymous": true}"#;
        let guarded = r#"{"path": "/", "to": "up", "guard": "users"}"#;
        let p = policy_of(&with(public.to_str().unwrap(), users, guarded)).unwrap();
        assert_eq!(p.guards.by_name.len(), 2);
        let gate = p.guards.find("users").unwrap();
        assert_eq!(
            gate.rule,
            Rule::new("sai", Level::new(1), Anonymous::Refused).unwrap()
        );
        assert_eq!(
            p.guards.find("anyone").unwrap().rule,
            Rule::new("sai", Level::new(2), Anonymous::Allowed).unwrap()
        );
        // the login is no service a route goes to: it guards them
        assert_eq!(p.services.by_name.len(), 1);
        // and it knows a session the key's owner signed, with the issuer
        // it was told
        let jar = format!(
            "auth_session={}",
            session(&auth, "andy", r#"{"sai":1}"#, 600)
        );
        assert!(matches!(
            gate.login.check([jar.as_bytes()], &gate.rule),
            npro_login::Verdict::Pass(who) if who.user().is_some_and(|u| u.sub() == "andy")
        ));

        // what is wrong is said, with where
        let public = public.to_str().unwrap();
        for (key, guards, route, why) in [
            (
                private.to_str().unwrap(),
                users,
                guarded,
                "a private key; a guard verifies, with the public one",
            ),
            (
                "/nowhere/key.jwk",
                users,
                guarded,
                "services.login.key: /nowhere/key.jwk: ",
            ),
            (
                public,
                r#""users": {"by": "sso", "service": "sai"}"#,
                guarded,
                "guards.users.by: no \"sso\"; there is login",
            ),
            (
                public,
                r#""users": {"by": "login", "service": "*"}"#,
                guarded,
                "guards.users.service: expected a service's name",
            ),
            (
                public,
                r#""users": {"by": "login"}"#,
                guarded,
                "guards.users.service: required, and not given",
            ),
            (
                public,
                r#""users": {"by": "login", "service": "sai", "level": 2}"#,
                guarded,
                "guards.users.level: nothing is declared under that name",
            ),
            (
                public,
                users,
                r#"{"path": "/", "to": "up", "guard": "admins"}"#,
                "vhosts.v.routes[0].guard: no \"admins\"; there is users, anyone",
            ),
            (
                public,
                users,
                r#"{"path": "/", "to": "login"}"#,
                "vhosts.v.routes[0].to: no \"login\"; there is up",
            ),
        ] {
            let e = policy_of(&with(key, guards, route)).unwrap_err();
            assert!(e.contains(why), "{e}");
        }
        // a file that is no key
        let junk = std::env::temp_dir().join(format!("npro-login-junk-{}.jwk", std::process::id()));
        std::fs::write(&junk, b"{}").unwrap();
        let e = policy_of(&with(junk.to_str().unwrap(), users, guarded)).unwrap_err();
        assert!(e.starts_with("services.login.key: "), "{e}");
        for file in [PathBuf::from(public), private, junk] {
            drop(std::fs::remove_file(file));
        }
    }
}
