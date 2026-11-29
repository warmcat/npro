//! The login flow over real sockets, against an auth server the test
//! plays over tls: someone navigating to a guarded route with no
//! session is sent to the auth server with a PKCE challenge, and
//! comes back to the login's own route with a code; the front asks
//! the auth server for the token, with the verifier the challenge was
//! made of, and only a token that is a session is planted; and what
//! is not that login come back, or not answered with a session, is
//! refused as what it is.  The certificates are npro-aws-lc's test
//! ones.

#![expect(
    unused_crate_dependencies,
    reason = "an integration test sees all of its crate's dependencies; this one uses some of them"
)]

// held to clippy's rules for tests
#[cfg(test)]
mod flow {
    use core::net::SocketAddr;
    use core::time::Duration;
    use std::io::{Read, Write};
    use std::net::{TcpListener, TcpStream};
    use std::path::PathBuf;
    use std::sync::Arc;
    use std::thread;
    use std::time::{SystemTime, UNIX_EPOCH};

    use npro_aws_lc::crypto::AwsLc;
    use npro_cli::front::{
        App, Front, Logs, Service, Services, act, check, check_guards, check_logins,
    };
    use npro_cli::login::{Gate, Guards, Login, Remote};
    use npro_cli::policy;
    use npro_cli::runner::{Identities, Streams, bind};
    use npro_cli::tls;
    use npro_gencrypto::{Curve, Digest, HashAlg};
    use npro_h1::server::Config;
    use npro_io::threads::tasks::Tasks;
    use npro_io::threads::{Stop, Workers};
    use npro_jose::jwa::Signing;
    use npro_jose::jwk::{Jwk, Kind, Part};
    use npro_jose::jws::{self, Header, Signer};
    use npro_login::page;
    use npro_login::{Anonymous, Level, Rule};
    use npro_proxy::Upstream;
    use npro_ss::id::ListenerId;
    use npro_ss::policy::{H2, Listener, Match, Route, Tls, Vhost, Ws};
    use npro_test::Scratch;
    use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
    use rustls::{ServerConfig, ServerConnection, StreamOwned};

    const CERTS: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../npro-aws-lc/tests/certs");

    fn der(name: &str) -> Vec<u8> {
        std::fs::read(format!("{CERTS}/{name}")).unwrap()
    }

    /// A directory of the test `name`'s own, there for as long as it is
    /// held.
    fn scratch(name: &str) -> Scratch {
        Scratch::new(&format!("flow-{name}")).unwrap()
    }

    /// The test CA as a PEM file in `dir`: what the auth server is
    /// trusted by.
    fn ca_file(dir: &Scratch) -> PathBuf {
        let der = der("ca.der");
        let mut b64 = vec![0u8; npro_core::base64::encoded_len(der.len()).unwrap()];
        let n = npro_core::base64::encode(&der, &mut b64).unwrap();
        let mut pem = String::from("-----BEGIN CERTIFICATE-----\n");
        for line in b64[..n].chunks(64) {
            pem.push_str(core::str::from_utf8(line).unwrap());
            pem.push('\n');
        }
        pem.push_str("-----END CERTIFICATE-----\n");
        let path = dir.join("ca.pem");
        std::fs::write(&path, pem).unwrap();
        path
    }

    /// A P-256 key, kept for the test's life.
    fn key() -> Jwk<'static> {
        let kind = Kind::Ec(Curve::P256);
        Jwk::generate(&AwsLc, kind, vec![0u8; kind.store_len()].leak()).unwrap()
    }

    /// A token as the lws auth server signs one, by `key`: `sub`'s,
    /// for `pur`, ending in ten minutes.
    fn token(key: &Jwk<'_>, sub: &str, pur: &str) -> String {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let exp = now.saturating_add(600);
        let claims = format!(
            r#"{{"iss":"auth.example","pur":"{pur}","sub":"{sub}","uid":7,"sec":3,"iat":{now},"auth_time":{now},"exp":{exp},"grants":{{"sai":1}}}}"#
        );
        let signer = Signer::new(&AwsLc, key, Signing::Es256).unwrap();
        let header = Header::new();
        let mut out = vec![0u8; jws::compact_len(&signer, &header, claims.len()).unwrap()];
        let n = jws::sign(&AwsLc, &signer, &header, claims.as_bytes(), &mut out).unwrap();
        out.truncate(n);
        String::from_utf8(out).unwrap()
    }

    /// The answer to a token request with `access` as its token.
    fn granted(access: &str) -> (u16, String) {
        (
            200,
            format!(r#"{{"access_token":"{access}","token_type":"Bearer","expires_in":600}}"#),
        )
    }

    /// The auth server the test plays, over tls as `localhost`: a
    /// connection accepted for each of `answers`, the request read
    /// whole and kept, and the answer sent back.  Then it is gone.
    fn auth_server(answers: Vec<(u16, String)>) -> (u16, thread::JoinHandle<Vec<String>>) {
        let config = ServerConfig::builder_with_provider(npro_aws_lc::provider())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![
                    CertificateDer::from(der("leaf.der")),
                    CertificateDer::from(der("ca.der")),
                ],
                PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(der("leaf-key.der"))),
            )
            .unwrap();
        let config = Arc::new(config);
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        let handle = thread::spawn(move || {
            let mut asked = Vec::new();
            for (status, body) in answers {
                let (s, _) = l.accept().unwrap();
                s.set_read_timeout(Some(Duration::from_secs(20))).unwrap();
                let conn = ServerConnection::new(Arc::clone(&config)).unwrap();
                let mut tls = StreamOwned::new(conn, s);
                let mut request = Vec::new();
                let mut buf = [0u8; 2048];
                let whole = |r: &[u8]| {
                    let Some(at) = r.windows(4).position(|w| w == b"\r\n\r\n") else {
                        return false;
                    };
                    let head = String::from_utf8_lossy(&r[..at]).to_ascii_lowercase();
                    let length: usize = head
                        .lines()
                        .find_map(|line| line.strip_prefix("content-length:"))
                        .map_or(0, |v| v.trim().parse().unwrap());
                    r.len() >= at.saturating_add(4).saturating_add(length)
                };
                while !whole(&request) {
                    let n = tls
                        .read(&mut buf)
                        .unwrap_or_else(|e| panic!("{e} after {}", request.escape_ascii()));
                    assert_ne!(n, 0, "the request cut short");
                    request.extend_from_slice(&buf[..n]);
                }
                let answer = format!(
                    "HTTP/1.1 {status} X\r\nContent-Type: application/json\r\n\
                     Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                tls.write_all(answer.as_bytes()).unwrap();
                tls.conn.send_close_notify();
                drop(tls.flush());
                asked.push(String::from_utf8(request).unwrap());
            }
            asked
        });
        (port, handle)
    }

    /// An origin the test plays: each connection answered `origin`.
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

    /// The auth server at `port`, as a login is told of it.
    fn remote(port: u16, ca: PathBuf) -> Remote {
        Remote {
            auth: format!("https://localhost:{port}"),
            client_id: "npro+test".to_owned(),
            redirect: "https://localhost/oauth/callback".to_owned(),
            issuer: Some(format!("https://localhost:{port}")),
            ca,
            domain: None,
        }
    }

    /// Serves an origin at `up` behind a guard whose login is `login`,
    /// and the login's own route, while `client` runs against it.
    fn with_front(login: Login, up: &'static str, client: impl FnOnce(SocketAddr)) {
        let login: &'static Login = Box::leak(Box::new(login));
        let guards = Guards {
            by_name: vec![(
                "users",
                Gate {
                    login,
                    rule: Rule::new("sai", Level::new(1), Anonymous::Refused).unwrap(),
                },
            )]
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
                ("login", Service::Login(login)),
            ]
            .leak(),
        };
        let routes: &'static [Route<'static>] = vec![
            route("/up", "up", Some("users")),
            Route {
                matching: Match::Exact,
                ..route("/oauth/callback", "login", None)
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
        check_logins(&services, &listeners).unwrap();
        // the login's own route, guarded, would send those coming back
        // with no session yet off to log in again
        let looped = [Listener {
            vhosts: vec![Vhost {
                routes: vec![route("/oauth/callback", "login", Some("users"))].leak(),
                ..vhosts[0]
            }]
            .leak(),
            ..listeners[0]
        }];
        assert_eq!(
            check_logins(&services, &looped).unwrap_err().to_string(),
            "www, localhost, /oauth/callback: a route to a login cannot have a guard: \
             logins come back to it with no session yet"
        );
        let mut identities = Identities::new();
        for (name, ca) in services.logins().filter_map(|l| l.trust()) {
            identities.add(name, tls::trust(ca).unwrap());
        }
        let mut app = App {
            services,
            logs: Logs::open(&[]).unwrap(),
            dist: None,
            guards,
        };
        let bound = bind(&listeners).unwrap().with_identities(identities);
        let addr = bound.local_addr(ListenerId::new(0)).unwrap();
        let stop = Stop::new();
        thread::scope(|scope| {
            let server = scope.spawn(|| {
                bound.serve(
                    8,
                    |ss: &mut Streams<'_, Front>, now, jobs| act(&mut app, ss, now, jobs),
                    Workers::default(),
                    Tasks::default(),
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

    /// Everything the server answers `method` for `path` with, sent
    /// with `extra` header lines.
    fn ask(addr: SocketAddr, method: &str, path: &str, extra: &str) -> String {
        let mut c = TcpStream::connect(addr).unwrap();
        c.set_read_timeout(Some(Duration::from_secs(20))).unwrap();
        c.write_all(
            format!(
                "{method} {path} HTTP/1.1\r\nHost: localhost\r\n{extra}Connection: close\r\n\r\n"
            )
            .as_bytes(),
        )
        .unwrap();
        let mut got = Vec::new();
        c.read_to_end(&mut got).unwrap();
        String::from_utf8(got).unwrap()
    }

    const NAVIGATE: &str = "Sec-Fetch-Mode: navigate\r\n";

    /// The values of the answer's header `name`, in order.
    fn header<'a>(answer: &'a str, name: &str) -> Vec<&'a str> {
        answer
            .split("\r\n\r\n")
            .next()
            .unwrap()
            .lines()
            .filter_map(|l| l.split_once(": "))
            .filter(|(n, _)| n.eq_ignore_ascii_case(name))
            .map(|(_, v)| v)
            .collect()
    }

    /// A login begun at `addr` by navigating to `path`: its `state`,
    /// its challenge, and the `Cookie` line that keeps it.
    fn begun(addr: SocketAddr, port: u16, path: &str) -> (String, String, String) {
        let got = ask(addr, "GET", path, NAVIGATE);
        assert!(got.starts_with("HTTP/1.1 302 "), "{got}");
        assert_eq!(header(&got, "cache-control"), ["no-store"]);
        let location = header(&got, "location");
        let rest = location[0]
            .strip_prefix(&format!(
                "https://localhost:{port}/api/authorize?client_id=npro%2Btest\
                 &redirect_uri=https%3A%2F%2Flocalhost%2Foauth%2Fcallback&state="
            ))
            .unwrap_or_else(|| panic!("{got}"));
        let (state, rest) = rest.split_once("&code_challenge=").unwrap();
        let challenge = rest
            .strip_suffix("&code_challenge_method=S256&response_type=code&service_name=sai")
            .unwrap_or_else(|| panic!("{got}"));
        let set = header(&got, "set-cookie");
        assert_eq!(set.len(), 1, "{got}");
        let (kept, how) = set[0].split_once("; ").unwrap();
        assert!(kept.starts_with("__Host-auth_oauth_state="), "{got}");
        assert_eq!(how, "Path=/; Max-Age=300; HttpOnly; Secure; SameSite=Lax");
        (
            state.to_owned(),
            challenge.to_owned(),
            format!("Cookie: theme=dark; {kept}\r\n"),
        )
    }

    /// The callback the auth server sends a browser back with.
    fn callback(port: u16, state: &str) -> String {
        format!("/oauth/callback?code=c0de%2F1&state={state}&iss=https%3A%2F%2Flocalhost%3A{port}")
    }

    #[test]
    #[cfg_attr(miri, ignore = "sockets, tls and threads: native runs keep it")]
    fn someone_with_no_session_is_sent_to_log_in_and_comes_back_with_one() {
        let auth = key();
        let session = token(&auth, "andy", "sso");
        let (port, asked) = auth_server(vec![granted(&session)]);
        let (up, origin) = origin(1);
        let dir = scratch("one");
        let login = Login::new(
            &auth.public().unwrap(),
            npro_login::Config::new("auth_session"),
        )
        .unwrap()
        .with_remote("login", &remote(port, ca_file(&dir)))
        .unwrap();
        with_front(login, up, |addr| {
            // only a browser going somewhere is sent anywhere
            for (what, method, extra) in [
                ("a script's request", "GET", "Sec-Fetch-Mode: cors\r\n"),
                (
                    "one that takes no page",
                    "GET",
                    "Accept: application/json\r\n",
                ),
                ("one that says nothing", "GET", ""),
                (
                    "a form's",
                    "POST",
                    "Sec-Fetch-Mode: navigate\r\nContent-Length: 0\r\n",
                ),
            ] {
                let got = ask(addr, method, "/up/x", extra);
                assert!(got.starts_with("HTTP/1.1 401 "), "{what}: {got}");
                assert_eq!(header(&got, "set-cookie").len(), 0, "{what}");
            }
            let by_accept = ask(addr, "GET", "/up/x", "Accept: text/html,*/*;q=0.8\r\n");
            assert!(by_accept.starts_with("HTTP/1.1 302 "), "{by_accept}");

            let (state, challenge, jar) = begun(addr, port, "/up/x?a=1&b=%2F");
            let got = ask(addr, "GET", &callback(port, &state), &jar);
            assert!(got.starts_with("HTTP/1.1 302 "), "{got}");
            // back where they were going, with the session the auth
            // server gave, and the login's own cookie forgotten
            assert_eq!(header(&got, "location"), ["/up/x?a=1&b=%2F"]);
            let set = header(&got, "set-cookie");
            assert_eq!(set.len(), 2, "{got}");
            let (planted, how) = set[0].split_once("; ").unwrap();
            assert_eq!(planted, format!("auth_session={session}"));
            assert!(how.starts_with("Path=/; Max-Age="), "{how}");
            assert!(how.ends_with("; HttpOnly; Secure; SameSite=Lax"), "{how}");
            assert_eq!(
                set[1],
                "__Host-auth_oauth_state=; Path=/; Max-Age=0; HttpOnly; Secure; SameSite=Lax"
            );

            // what the auth server was asked: the code, and the verifier
            // the challenge was the hash of
            let asked = asked.join().unwrap();
            let (head, form) = asked[0].split_once("\r\n\r\n").unwrap();
            assert!(head.starts_with("POST /api/token HTTP/1.1\r\n"), "{head}");
            let lower = head.to_ascii_lowercase();
            assert!(lower.contains("\r\nhost: localhost\r\n"), "{head}");
            assert!(
                lower.contains("\r\ncontent-type: application/x-www-form-urlencoded\r\n"),
                "{head}"
            );
            assert!(!lower.contains("\r\norigin:"), "{head}");
            let verifier = form
                .strip_prefix(
                    "grant_type=authorization_code&client_id=npro%2Btest\
                     &redirect_uri=https%3A%2F%2Flocalhost%2Foauth%2Fcallback\
                     &code=c0de%2F1&code_verifier=",
                )
                .unwrap_or_else(|| panic!("{form}"));
            let hashed = AwsLc.hash(HashAlg::Sha256, &[verifier.as_bytes()]).unwrap();
            let mut encoded = [0u8; 43];
            npro_core::base64::url::encode(hashed.as_ref(), &mut encoded).unwrap();
            assert_eq!(core::str::from_utf8(&encoded).unwrap(), challenge);

            // and with the session, the route is theirs
            let served = ask(
                addr,
                "GET",
                "/up/x?a=1",
                &format!("{NAVIGATE}Cookie: {planted}\r\n"),
            );
            assert!(served.starts_with("HTTP/1.1 200 "), "{served}");
            assert!(served.ends_with("origin"), "{served}");
        });
        let heads = origin.join().unwrap();
        assert!(
            heads[0].contains("\r\nx-lws-login-sub: andy\r\n"),
            "{}",
            heads[0]
        );
    }

    #[test]
    #[cfg_attr(miri, ignore = "sockets, tls and threads: native runs keep it")]
    fn what_is_not_a_login_come_back_never_reaches_the_auth_server() {
        let auth = key();
        // the auth server answers nobody: nothing here is to ask it
        let (port, asked) = auth_server(Vec::new());
        let dir = scratch("refused");
        let login = Login::new(
            &auth.public().unwrap(),
            npro_login::Config::new("auth_session"),
        )
        .unwrap()
        .with_remote("login", &remote(port, ca_file(&dir)))
        .unwrap();
        with_front(login, "127.0.0.1:1", |addr| {
            let (state, _, jar) = begun(addr, port, "/up/x");
            let (other, _, _) = begun(addr, port, "/up/y");
            let good = callback(port, &state);
            let of = |from: &str, to: &str| good.replace(from, to);
            for (what, method, path, extra, status) in [
                ("no cookie", "GET", good.clone(), String::new(), 400),
                (
                    "another login's state",
                    "GET",
                    callback(port, &other),
                    jar.clone(),
                    400,
                ),
                (
                    "a cookie changed",
                    "GET",
                    good.clone(),
                    jar.replace("state=", "state=A"),
                    400,
                ),
                ("no state", "GET", of("&state=", "&stat="), jar.clone(), 400),
                ("no code", "GET", of("code=", "cod="), jar.clone(), 400),
                (
                    "another issuer",
                    "GET",
                    of("localhost%3A", "evil.example%3A"),
                    jar.clone(),
                    400,
                ),
                ("no issuer", "GET", of("&iss=", "&is="), jar.clone(), 400),
                (
                    "refused at the auth server",
                    "GET",
                    of("code=c0de%2F1", "error=access_denied"),
                    jar.clone(),
                    403,
                ),
                (
                    "a state twice",
                    "GET",
                    format!("{good}&state={state}"),
                    jar.clone(),
                    400,
                ),
                (
                    "a POST",
                    "POST",
                    good.clone(),
                    format!("{jar}Content-Length: 0\r\n"),
                    405,
                ),
            ] {
                let got = ask(addr, method, &path, &extra);
                assert!(
                    got.starts_with(&format!("HTTP/1.1 {status} ")),
                    "{what}: {got}"
                );
                assert_eq!(header(&got, "set-cookie").len(), 0, "{what}");
            }
        });
        assert_eq!(asked.join().unwrap().len(), 0);
    }

    #[test]
    #[cfg_attr(miri, ignore = "sockets, tls and threads: native runs keep it")]
    fn only_a_session_the_auth_server_signed_is_planted() {
        let (auth, other) = (key(), key());
        let long = format!(r#"{{"access_token":"{}"}}"#, "a".repeat(10_000));
        let answers = vec![
            // signed by someone else
            granted(&token(&other, "andy", "sso")),
            // the auth server's, and not a session
            granted(&token(&auth, "andy", "device")),
            // no token
            (200, r#"{"token_type":"Bearer"}"#.to_owned()),
            (200, "<html>".to_owned()),
            // longer than any token's answer
            (200, long),
            (500, granted(&token(&auth, "andy", "sso")).1),
        ];
        let wrong = answers.len();
        let mut answers = answers;
        // the auth server will not have the code
        answers.push((400, r#"{"error":"invalid_grant"}"#.to_owned()));
        let (port, asked) = auth_server(answers);
        let dir = scratch("planted");
        let login = Login::new(
            &auth.public().unwrap(),
            npro_login::Config::new("auth_session"),
        )
        .unwrap()
        .with_remote("login", &remote(port, ca_file(&dir)))
        .unwrap();
        with_front(login, "127.0.0.1:1", |addr| {
            let (state, _, jar) = begun(addr, port, "/up/x");
            let back = callback(port, &state);
            for n in 0..wrong {
                let got = ask(addr, "GET", &back, &jar);
                assert!(got.starts_with("HTTP/1.1 502 "), "answer {n}: {got}");
                assert_eq!(header(&got, "set-cookie").len(), 0, "answer {n}");
            }
            let refused = ask(addr, "GET", &back, &jar);
            assert!(refused.starts_with("HTTP/1.1 403 "), "{refused}");
            // and with the auth server gone, there is nobody to ask
            let asked = asked.join().unwrap();
            assert_eq!(asked.len(), wrong + 1);
            let nobody = ask(addr, "GET", &back, &jar);
            assert!(nobody.starts_with("HTTP/1.1 502 "), "{nobody}");
            assert_eq!(header(&nobody, "set-cookie").len(), 0);
        });
    }

    #[test]
    #[cfg_attr(miri, ignore = "sockets: native runs keep it")]
    fn a_login_with_no_auth_server_sends_nobody_anywhere() {
        let auth = key();
        let login = Login::new(
            &auth.public().unwrap(),
            npro_login::Config::new("auth_session"),
        )
        .unwrap();
        with_front(login, "127.0.0.1:1", |addr| {
            let got = ask(addr, "GET", "/up/x", NAVIGATE);
            assert!(got.starts_with("HTTP/1.1 401 "), "{got}");
            let back = ask(addr, "GET", "/oauth/callback?code=c&state=s", "");
            assert!(back.starts_with("HTTP/1.1 404 "), "{back}");
            // nor does a page's script offer to: the status has no way
            // in, and there is none
            let status = ask(addr, "GET", "/up/.lws-login-status", "");
            assert!(status.ends_with(r#","login_url":""}"#), "{status}");
            let start = ask(addr, "GET", "/up/.lws-login-start", NAVIGATE);
            assert!(start.starts_with("HTTP/1.1 404 "), "{start}");
        });
    }

    /// A request with no payload saying so.
    const EMPTY: &str = "Content-Length: 0\r\n";

    /// The answer's payload.
    fn body(answer: &str) -> &str {
        answer.split_once("\r\n\r\n").unwrap().1
    }

    /// A login for `auth`'s sessions, with the auth server at `port`,
    /// that plants them for a domain.
    fn for_a_domain(auth: &Jwk<'static>, port: u16, dir: &Scratch) -> Login {
        Login::new(
            &auth.public().unwrap(),
            npro_login::Config::new("auth_session"),
        )
        .unwrap()
        .with_remote(
            "login",
            &Remote {
                domain: Some("example.test".to_owned()),
                ..remote(port, ca_file(dir))
            },
        )
        .unwrap()
    }

    #[test]
    #[cfg_attr(miri, ignore = "sockets, tls and threads: native runs keep it")]
    fn what_a_page_asks_of_its_guard_the_guard_answers() {
        let auth = key();
        let session = token(&auth, "andy", "sso");
        let (port, asked) = auth_server(vec![granted(&session), granted(&session)]);
        let dir = scratch("page");
        let login = for_a_domain(&auth, port, &dir);
        // nothing here is the origin's to answer: there is none
        with_front(login, "127.0.0.1:1", |addr| {
            // who is there: nobody, and then somebody
            let nobody = ask(addr, "GET", "/up/.lws-login-status", "");
            assert!(nobody.starts_with("HTTP/1.1 200 "), "{nobody}");
            assert_eq!(header(&nobody, "content-type"), ["application/json"]);
            assert_eq!(header(&nobody, "cache-control"), ["no-store"]);
            let json = body(&nobody);
            assert!(
                json.starts_with(r#"{"logged_in":0,"login_state":0,"server_now":"#),
                "{json}"
            );
            assert!(
                json.ends_with(r#","unauth_allow":0,"login_url":".lws-login-start"}"#),
                "{json}"
            );
            let jar = format!("Cookie: auth_session={session}\r\n");
            let somebody = ask(addr, "GET", "/up/deep/er/.lws-login-status", &jar);
            let theirs = body(&somebody);
            assert!(
                theirs.starts_with(r#"{"logged_in":1,"login_state":2,"#),
                "{theirs}"
            );
            assert!(
                theirs
                    .ends_with(r#","identity":"andy","grant_level":1,"has_grant":1,"is_admin":0}"#),
                "{theirs}"
            );

            // the script a page loads, and its stylesheet
            for (path, kind, text) in [
                ("/up/lws-login.js", "text/javascript", page::SCRIPT_TEXT),
                ("/up/a/lws-login.css", "text/css", page::STYLE_TEXT),
            ] {
                let got = ask(addr, "GET", path, "");
                assert!(got.starts_with("HTTP/1.1 200 "), "{got}");
                assert_eq!(header(&got, "content-type"), [kind]);
                assert_eq!(header(&got, "cache-control"), ["max-age=3600"]);
                assert_eq!(body(&got), text);
            }

            // a way in from a page: round the flow, and back to where
            // the page said, or with nothing said, to where it is
            for (start, back) in [
                (
                    "/up/.lws-login-start?back=%2Fup%2Fpage%3Fq%3D1",
                    "/up/page?q=1",
                ),
                ("/up/dir/.lws-login-start", "/up/dir/"),
            ] {
                let (state, _, kept) = begun(addr, port, start);
                let got = ask(addr, "GET", &callback(port, &state), &kept);
                assert!(got.starts_with("HTTP/1.1 302 "), "{got}");
                assert_eq!(header(&got, "location"), [back]);
            }
            // and never to another site
            for elsewhere in ["%2F%2Fevil.example", "https%3A%2F%2Fevil.example", ""] {
                let path = format!("/up/.lws-login-start?back={elsewhere}");
                let got = ask(addr, "GET", &path, NAVIGATE);
                assert!(got.starts_with("HTTP/1.1 400 "), "{elsewhere}: {got}");
                assert_eq!(header(&got, "set-cookie").len(), 0, "{got}");
            }
        });
        assert_eq!(asked.join().unwrap().len(), 2);
    }

    #[test]
    #[cfg_attr(miri, ignore = "sockets, tls and threads: native runs keep it")]
    fn only_the_sites_own_pages_log_anyone_out_and_by_a_post() {
        let auth = key();
        let (port, asked) = auth_server(Vec::new());
        let dir = scratch("out");
        let login = for_a_domain(&auth, port, &dir);
        with_front(login, "127.0.0.1:1", |addr| {
            // a way out: a POST, from one of the site's own pages
            for ours in [
                "Sec-Fetch-Site: same-origin\r\n",
                "Origin: http://localhost\r\n",
            ] {
                let out = ask(
                    addr,
                    "POST",
                    "/up/.lws-login-logout",
                    &format!("{ours}{EMPTY}"),
                );
                assert!(out.starts_with("HTTP/1.1 204 "), "{ours}: {out}");
                assert_eq!(header(&out, "cache-control"), ["no-store"]);
                assert_eq!(
                    header(&out, "set-cookie"),
                    [
                        "auth_session=; Path=/; Domain=example.test; Max-Age=0; HttpOnly; Secure; \
                      SameSite=Lax"
                    ]
                );
            }
            for (theirs, code) in [
                (
                    "Sec-Fetch-Site: cross-site\r\nOrigin: http://localhost\r\n",
                    "403",
                ),
                ("Sec-Fetch-Site: same-site\r\n", "403"),
                ("Origin: https://evil.example\r\n", "403"),
                ("Origin: null\r\n", "403"),
                ("", "403"),
            ] {
                let out = ask(
                    addr,
                    "POST",
                    "/up/.lws-login-logout",
                    &format!("{theirs}{EMPTY}"),
                );
                assert!(
                    out.starts_with(&format!("HTTP/1.1 {code} ")),
                    "{theirs}: {out}"
                );
                assert_eq!(header(&out, "set-cookie").len(), 0, "{out}");
            }

            // each by its own method only: a GET logs nobody out
            for (method, path) in [
                ("GET", "/up/.lws-login-logout"),
                ("POST", "/up/.lws-login-status"),
                ("POST", "/up/.lws-login-start"),
                ("POST", "/up/lws-login.js"),
                ("HEAD", "/up/lws-login.css"),
            ] {
                let extra = format!("Sec-Fetch-Site: same-origin\r\n{EMPTY}");
                let got = ask(addr, method, path, &extra);
                assert!(got.starts_with("HTTP/1.1 405 "), "{method} {path}: {got}");
                assert_eq!(header(&got, "set-cookie").len(), 0, "{got}");
            }
        });
        assert_eq!(asked.join().unwrap().len(), 0);
    }

    /// `key`'s public part as JSON in a file in `dir`.
    fn key_file(dir: &Scratch, key: &Jwk<'_>) -> PathBuf {
        let path = dir.join("public.jwk");
        let mut text = vec![0u8; 4096];
        let n = key.write(Part::Public, &mut text).unwrap();
        std::fs::write(&path, &text[..n]).unwrap();
        path
    }

    fn policy_of(text: &str) -> Result<policy::Policy, String> {
        let value = policy::parse("test", text.as_bytes()).map_err(|e| e.to_string())?;
        policy::policy(&value).map_err(|e| e.to_string())
    }

    #[test]
    fn the_policys_login_is_told_its_auth_server() {
        let dir = scratch("policy");
        let public = key_file(&dir, &key());
        let ca = ca_file(&dir);
        let with = |members: &str| {
            format!(
                r#"{{"services": {{"login": {{"type": "login", "key": "{}"{members}}}}},
                    "vhosts": {{"v": {{"routes": [{{"path": "/oauth/callback", "to": "login"}}]}}}}}}"#,
                public.display()
            )
        };
        let told = format!(
            r#", "auth": "https://auth.example/sso/", "client-id": "npro",
                "redirect": "https://npro.example/oauth/callback",
                "auth-issuer": "https://auth.example", "domain": "npro.example",
                "ca": "{}""#,
            ca.display()
        );
        let p = policy_of(&with(&told)).unwrap();
        let login = p.services.logins().next().unwrap();
        assert_eq!(login.trust(), Some(("login:login", ca.as_path())));
        let token = login.token().unwrap();
        assert_eq!(
            (token.address, token.host, token.path),
            ("auth.example:443", "auth.example", "/sso/api/token")
        );
        let begun = login.begin("sai", b"/x").unwrap();
        assert!(
            begun
                .location
                .starts_with("https://auth.example/sso/api/authorize?client_id=npro&"),
            "{}",
            begun.location
        );
        // a login with none is one still, and trusts nobody
        let bare = policy_of(&with("")).unwrap();
        assert!(bare.services.logins().all(|l| l.trust().is_none()));

        let ca = ca.display().to_string();
        let full = |auth: &str, more: &str| {
            format!(
                r#", "auth": "{auth}", "client-id": "npro",
                    "redirect": "https://npro.example/cb", "ca": "{ca}"{more}"#
            )
        };
        for (members, why) in [
            (
                r#", "client-id": "npro""#.to_owned(),
                "services.login.auth: required, and not given",
            ),
            (
                r#", "auth": "https://auth.example""#.to_owned(),
                "services.login.client-id: required, and not given",
            ),
            (
                full("http://auth.example", ""),
                "http://auth.example: not https://host[:port][/path]",
            ),
            (
                full("https://auth.example:port", ""),
                "not https://host[:port][/path]",
            ),
            (
                full("https://auth.example/?x=1", ""),
                "not https://host[:port][/path]",
            ),
            (
                full("https://auth.example", r#", "domain": "a b""#),
                "a b: not a host's name",
            ),
            (
                full("https://auth.example", r#", "auth-issuer": "a b""#),
                "not an oauth2 client's details",
            ),
            (
                full("https://auth.example", r#", "scope": "openid""#),
                "scope",
            ),
        ] {
            let e = policy_of(&with(&members)).unwrap_err();
            assert!(e.contains(why), "{members}: {e}");
        }
    }
}
