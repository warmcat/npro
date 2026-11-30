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
    use std::path::{Path, PathBuf};
    use std::sync::{Arc, mpsc};
    use std::thread;
    use std::time::{SystemTime, UNIX_EPOCH};

    use npro_aws_lc::crypto::AwsLc;
    use npro_cli::front::{
        App, Front, Logs, Service, Services, act, check, check_guards, check_logins,
    };
    use npro_cli::login::{Gate, Guards, Login, OpenId, Remote};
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
    use npro_login::openid::Names;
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
        auth_server_of(answers)
    }

    /// [`auth_server`], answering with each of `answers` as it comes:
    /// from a channel, with what the test learns as it goes.
    fn auth_server_of(
        answers: impl IntoIterator<Item = (u16, String)> + Send + 'static,
    ) -> (u16, thread::JoinHandle<Vec<String>>) {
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
    fn remote(port: u16, ca: &Path) -> Remote {
        Remote {
            issuer: Some(format!("https://localhost:{port}")),
            ..Remote::lws(
                &format!("https://localhost:{port}/"),
                "npro+test",
                "https://localhost/oauth/callback",
                ca,
            )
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
        .with_remote("login", &remote(port, &ca_file(&dir)))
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
        .with_remote("login", &remote(port, &ca_file(&dir)))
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
        .with_remote("login", &remote(port, &ca_file(&dir)))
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
                ..remote(port, &ca_file(dir))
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
                full("https://auth.example", r#", "scopes": "openid""#),
                "scopes",
            ),
            (
                full("https://auth.example", r#", "scope": "a  b""#),
                "not an oauth2 client's details",
            ),
            (
                full("https://auth.example", r#", "token": "http://t.example/t""#),
                "http://t.example/t: not https://host[:port][/path]",
            ),
            // what only someone else's provider has
            (
                full("https://auth.example", r#", "keys": "https://k.example/k""#),
                "services.login.provider: required, and not given",
            ),
            (
                full("https://auth.example", r#", "provider": "saml""#),
                "services.login.provider: no \"saml\"; there is lws, openid",
            ),
        ] {
            let e = policy_of(&with(&members)).unwrap_err();
            assert!(e.contains(why), "{members}: {e}");
        }
    }

    #[test]
    fn the_lws_auth_servers_endpoints_may_be_given_whole() {
        let dir = scratch("policy-whole");
        let public = key_file(&dir, &key());
        let ca = ca_file(&dir).display().to_string();
        let with = |members: &str| {
            format!(
                r#"{{"services": {{"login": {{"type": "login", "key": "{}"{members}}}}},
                    "vhosts": {{"v": {{"routes": [{{"path": "/oauth/callback", "to": "login"}}]}}}}}}"#,
                public.display()
            )
        };
        // with no url they are under; and its client may have a scope
        let whole = format!(
            r#", "authorize": "https://a.example/authorize", "token": "https://t.example:8443/t",
                "client-id": "npro", "redirect": "https://npro.example/cb", "scope": "a b",
                "ca": "{ca}""#
        );
        let p = policy_of(&with(&whole)).unwrap();
        let login = p.services.logins().next().unwrap();
        let token = login.token().unwrap();
        assert_eq!(
            (token.address, token.host, token.path, token.authorization),
            ("t.example:8443", "t.example", "/t", None)
        );
        assert!(login.keys().is_none());
        let begun = login.begin("sai", b"/x").unwrap();
        assert!(
            begun
                .location
                .starts_with("https://a.example/authorize?client_id=npro&"),
            "{}",
            begun.location
        );
        assert!(
            begun.location.ends_with("&service_name=sai&scope=a%20b"),
            "{}",
            begun.location
        );
    }

    /// A policy whose login is by a provider, with `members` more.
    fn by_a_provider(members: &str) -> String {
        format!(
            r#"{{"services": {{"login": {{"type": "login", "provider": "openid"{members}}}}},
                "guards": {{"users": {{"by": "login", "service": "rtr", "min-grant": 1}}}},
                "vhosts": {{"v": {{"routes": [{{"path": "/oauth/callback", "to": "login"}}]}}}}}}"#
        )
    }

    /// A login's members for Google, as its discovery document has it,
    /// with files in `dir`; and the path of the client's secret.
    fn google(dir: &Scratch) -> (String, String) {
        let ca = ca_file(dir).display().to_string();
        let secret = dir.join("client.secret");
        std::fs::write(&secret, "GOCSPX-abc\n").unwrap();
        let secret = secret.display().to_string();
        let members = format!(
            r#", "issuer": "https://accounts.google.com",
                "authorize": "https://accounts.google.com/o/oauth2/v2/auth",
                "token": "https://oauth2.googleapis.com/token",
                "keys": "https://www.googleapis.com/oauth2/v3/certs",
                "client-id": "407408718192.apps.googleusercontent.com",
                "client-secret": "{secret}",
                "redirect": "https://npro.example/oauth/callback", "ca": "{ca}""#
        );
        (members, secret)
    }

    #[test]
    fn the_policys_login_may_be_by_someone_elses_provider() {
        let dir = scratch("policy-provider");
        let (google, _) = google(&dir);
        let with = by_a_provider;
        let people = r#", "names": "email", "session": 28800, "leeway": 5,
            "users": {"Andy@Example.com": {"*": 2}, "bob@example.com": {"rtr": 1}},
            "everyone": {}"#;
        let p = policy_of(&with(&format!("{google}{people}"))).unwrap();
        let login = p.services.logins().next().unwrap();
        let token = login.token().unwrap();
        assert_eq!(
            (token.address, token.host, token.path),
            (
                "oauth2.googleapis.com:443",
                "oauth2.googleapis.com",
                "/token"
            )
        );
        assert!(
            token
                .authorization
                .is_some_and(|a| a.starts_with(b"Basic "))
        );
        let keys = login.keys().unwrap();
        assert_eq!(
            (keys.address, keys.path, keys.authorization),
            ("www.googleapis.com:443", "/oauth2/v3/certs", None)
        );
        // an address is asked for where people are named by theirs, and
        // the lws auth server's own word is not sent
        let begun = login.begin("rtr", b"/rtr/").unwrap();
        let (asks, nonce) = begun.location.split_once("&nonce=").unwrap();
        assert!(
            asks.starts_with(
                "https://accounts.google.com/o/oauth2/v2/auth\
                 ?client_id=407408718192.apps.googleusercontent.com&"
            ),
            "{asks}"
        );
        assert!(
            asks.ends_with("&response_type=code&scope=openid%20email"),
            "{asks}"
        );
        assert_eq!(nonce.len(), 43);
        // named by `sub`, nothing more than who they are is asked for
        let by_sub = policy_of(&with(&google)).unwrap();
        let asks_less = by_sub
            .services
            .logins()
            .next()
            .unwrap()
            .begin("rtr", b"/")
            .unwrap();
        assert!(
            asks_less.location.contains("&scope=openid&nonce="),
            "{}",
            asks_less.location
        );
    }

    #[test]
    fn a_provider_the_policy_cannot_have_is_refused() {
        let dir = scratch("policy-no-provider");
        let (google, secret) = google(&dir);
        let with = by_a_provider;
        for (members, why) in [
            (
                google.replace(r#""issuer": "https://accounts.google.com","#, ""),
                "services.login.issuer: required, and not given",
            ),
            (
                google.replace(
                    r#""keys": "https://www.googleapis.com/oauth2/v3/certs","#,
                    "",
                ),
                "services.login.keys: required, and not given",
            ),
            (
                google.replace(
                    "https://oauth2.googleapis.com/token",
                    "https://t.example/t?x=1",
                ),
                "https://t.example/t?x=1: not https://host[:port][/path]",
            ),
            (
                google.replace("https://www.googleapis.com/", "http://www.googleapis.com/"),
                "not https://host[:port][/path]",
            ),
            (
                format!(r#"{google}, "auth": "https://accounts.google.com""#),
                "services.login.auth: nothing is declared under that name",
            ),
            (
                format!(r#"{google}, "names": "phone""#),
                "services.login.names: no \"phone\"; there is sub, email",
            ),
            (
                format!(r#"{google}, "scope": "email profile""#),
                "services.login.scope: expected a scope with openid in it",
            ),
            (
                format!(r#"{google}, "users": {{"a\nb": {{"rtr": 1}}}}"#),
                "what \"a\\nb\" is granted",
            ),
            (
                format!(r#"{google}, "users": {{"andy": {{"a b": 1}}}}"#),
                "what \"andy\" is granted: not a service's name",
            ),
            (
                format!(r#"{google}, "everyone": {{"rtr": "1"}}"#),
                "services.login.everyone.rtr: expected a number",
            ),
            (
                format!(r#"{google}, "users": {{"andy": {{"rtr": 4294967296}}}}"#),
                "services.login.users.andy.rtr: expected a grant's level",
            ),
            (
                google.replace(&secret, "/nonexistent/secret"),
                "/nonexistent/secret: ",
            ),
            (
                // the key sessions are made with is a secret, and no
                // provider's public key
                format!(r#"{google}, "key": "{}""#, key_file(&dir, &key()).display()),
                "the key sessions are made with",
            ),
        ] {
            let e = policy_of(&with(&members)).unwrap_err();
            assert!(e.contains(why), "{members}: {e}");
        }
        // a secret that is no secret: two lines of it
        let two = dir.join("two.secret");
        std::fs::write(&two, "a\nb\n").unwrap();
        let e = policy_of(&with(&google.replace(&secret, &two.display().to_string()))).unwrap_err();
        assert!(e.contains("not a client's secret"), "{e}");
    }

    /// The provider's issuer, as its ID tokens say it.
    const PROVIDER: &str = "https://provider.example";

    /// An RSA key, as a provider signs with, named `kid`.
    fn provider_key(name: &'static str) -> Jwk<'static> {
        let kind = Kind::Rsa(2048);
        Jwk::generate(&AwsLc, kind, vec![0u8; kind.store_len()].leak())
            .unwrap()
            .with_kid(name)
            .unwrap()
    }

    /// The set a provider publishes `keys` in, among what else such a
    /// set may hold.
    fn published(keys: &[&Jwk<'_>]) -> (u16, String) {
        let mut set = String::from(
            r#"{"keys":[{"kty":"future","kid":"k0"},{"kty":"oct","kid":"k2","k":"GawgguFyGrWKav7AX4VKUg"}"#,
        );
        for key in keys {
            let mut out = vec![0u8; 2048];
            let n = key.write(Part::Public, &mut out).unwrap();
            set.push(',');
            set.push_str(core::str::from_utf8(&out[..n]).unwrap());
        }
        set.push_str("]}");
        (200, set)
    }

    /// The answer to a token request with an ID token for `email`, of
    /// the login whose nonce is `nonce`, signed by `key`.
    fn identified(key: &Jwk<'_>, email: &str, nonce: &str) -> (u16, String) {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let exp = now.saturating_add(3600);
        let claims = format!(
            r#"{{"iss":"{PROVIDER}","azp":"npro+test","aud":"npro+test","sub":"110169484474386276334","email":"{email}","email_verified":true,"at_hash":"HK6E_P6Dh8Y93mRNtsDB1Q","nonce":"{nonce}","iat":{now},"exp":{exp}}}"#
        );
        let signer = Signer::new(&AwsLc, key, Signing::Rs256).unwrap();
        let header = Header::new().with_typ("JWT").with_kid(key.kid().unwrap());
        let mut out = vec![0u8; jws::compact_len(&signer, &header, claims.len()).unwrap()];
        let n = jws::sign(&AwsLc, &signer, &header, claims.as_bytes(), &mut out).unwrap();
        let id = core::str::from_utf8(&out[..n]).unwrap();
        (
            200,
            format!(
                r#"{{"access_token":"ya29.opaque","expires_in":3599,"scope":"openid email","token_type":"Bearer","id_token":"{id}"}}"#
            ),
        )
    }

    /// A login by the provider the test plays at `port`: its client
    /// has a secret, and one address is granted the guarded service.
    fn by_provider(port: u16, dir: &Scratch) -> Login {
        let secret = dir.join("client.secret");
        std::fs::write(&secret, "GOCSPX-s3cr3t/+\n").unwrap();
        let remote = Remote {
            authorize: format!("https://localhost:{port}/o/authorize"),
            token: format!("https://localhost:{port}/token"),
            client_id: "npro+test".to_owned(),
            redirect: "https://localhost/oauth/callback".to_owned(),
            issuer: None,
            ca: ca_file(dir),
            domain: None,
            scope: Some("openid email".to_owned()),
            secret: Some(secret),
        };
        let openid = OpenId {
            issuer: PROVIDER.to_owned(),
            keys: format!("https://localhost:{port}/certs"),
            names: Names::Email,
            leeway: 0,
            users: vec![(
                "andy@example.com".to_owned(),
                vec![("sai".to_owned(), Level::new(1))],
            )],
            everyone: Some(Vec::new()),
            session: Some(900),
        };
        Login::provided("login", None, "npro_session", &remote, openid).unwrap()
    }

    /// A login begun at `addr` by navigating to `path`, for a provider:
    /// its `state`, its nonce, and the `Cookie` line that keeps it.
    fn begun_for_provider(addr: SocketAddr, port: u16, path: &str) -> (String, String, String) {
        let got = ask(addr, "GET", path, NAVIGATE);
        assert!(got.starts_with("HTTP/1.1 302 "), "{got}");
        let location = header(&got, "location");
        let rest = location[0]
            .strip_prefix(&format!(
                "https://localhost:{port}/o/authorize?client_id=npro%2Btest\
                 &redirect_uri=https%3A%2F%2Flocalhost%2Foauth%2Fcallback&state="
            ))
            .unwrap_or_else(|| panic!("{got}"));
        let (state, rest) = rest.split_once("&code_challenge=").unwrap();
        // a provider is asked who it is, and told nothing of the lws
        // auth server's own
        let (_, nonce) = rest
            .split_once(
                "&code_challenge_method=S256&response_type=code&scope=openid%20email&nonce=",
            )
            .unwrap_or_else(|| panic!("{got}"));
        assert_eq!(nonce.len(), 43, "{got}");
        let set = header(&got, "set-cookie");
        let (kept, _) = set[0].split_once("; ").unwrap();
        (
            state.to_owned(),
            nonce.to_owned(),
            format!("Cookie: {kept}\r\n"),
        )
    }

    /// What a provider answers a login with, given the login's nonce.
    type Answers<'a> = dyn Fn(&str) -> Vec<(u16, String)> + 'a;

    /// A login by the provider gone through at `addr`, from the
    /// navigation to `path` to what the callback is answered: the
    /// provider answers with what `answers` makes of the login's nonce.
    fn gone_through(
        addr: SocketAddr,
        port: u16,
        path: &str,
        script: &mpsc::Sender<(u16, String)>,
        answers: impl FnOnce(&str) -> Vec<(u16, String)>,
    ) -> String {
        let (state, nonce, jar) = begun_for_provider(addr, port, path);
        for answer in answers(&nonce) {
            script.send(answer).unwrap();
        }
        // a provider's callback: Google's has what was granted, and no
        // `iss`
        let back = format!("/oauth/callback?code=4%2F0Af&state={state}&scope=email+openid");
        ask(addr, "GET", &back, &jar)
    }

    /// The session a login that landed was given: its cookie, and how
    /// it is kept.
    fn session_of(landed: &str) -> (String, String) {
        assert!(landed.starts_with("HTTP/1.1 302 "), "{landed}");
        let set = header(landed, "set-cookie");
        assert_eq!(set.len(), 2, "{landed}");
        let (planted, how) = set[0].split_once("; ").unwrap();
        (planted.to_owned(), how.to_owned())
    }

    /// What the provider was asked, and that its client's secret went
    /// to its token endpoint and nowhere else.
    fn asked_as_a_client(asked: &[String], lines: &[&str]) {
        let firsts: Vec<&str> = asked.iter().map(|r| r.lines().next().unwrap()).collect();
        assert_eq!(firsts, lines);
        let (head, form) = asked[0].split_once("\r\n\r\n").unwrap();
        // "npro%2Btest:GOCSPX-s3cr3t%2F%2B"
        assert!(
            head.to_ascii_lowercase().contains(
                "\r\nauthorization: basic bnbybyuyqnrlc3q6r09du1bylxmzy3izdcuyriuyqg==\r\n"
            ),
            "{head}"
        );
        assert!(form.contains("&code=4%2F0Af&code_verifier="), "{form}");
        assert!(!form.contains("GOCSPX"), "{form}");
        assert!(!asked[1].to_ascii_lowercase().contains("authorization"));
    }

    #[test]
    #[cfg_attr(miri, ignore = "sockets, tls and threads: native runs keep it")]
    fn someone_a_provider_names_gets_a_session_made_here() {
        let (first, second) = (provider_key("k1"), provider_key("k2"));
        let (script, answers) = mpsc::channel();
        let (port, asked) = auth_server_of(answers);
        let (up, origin) = origin(1);
        let dir = scratch("provider");
        with_front(by_provider(port, &dir), up, |addr| {
            // the provider answers the code with who it was, and then,
            // its key not being known here, is asked for its keys
            let landed = gone_through(addr, port, "/up/x?a=1", &script, |nonce| {
                vec![
                    identified(&first, "Andy@Example.com", nonce),
                    published(&[&first]),
                ]
            });
            assert_eq!(header(&landed, "location"), ["/up/x?a=1"]);
            // the session is one made here, and lasts as the policy
            // says; nothing the provider sent is the browser's
            let (planted, how) = session_of(&landed);
            assert!(planted.starts_with("npro_session=eyJ"), "{planted}");
            assert!(!landed.contains("ya29.opaque"), "{landed}");
            assert_eq!(how, "Path=/; Max-Age=900; HttpOnly; Secure; SameSite=Lax");

            // with it, the route is theirs, as who the provider named
            let cookie = format!("Cookie: {planted}\r\n");
            let served = ask(addr, "GET", "/up/x", &format!("{NAVIGATE}{cookie}"));
            assert!(served.starts_with("HTTP/1.1 200 "), "{served}");
            let status = ask(addr, "GET", "/up/.lws-login-status", &cookie);
            assert!(
                status.contains(r#""identity":"andy@example.com","grant_level":1,"has_grant":1"#),
                "{status}"
            );

            // the next login is by a key now known: nothing is fetched.
            // Whom the policy does not name is logged in, with no grant
            let other = gone_through(addr, port, "/up/y", &script, |nonce| {
                vec![identified(&first, "someone@else.example", nonce)]
            });
            let stranger = format!("{NAVIGATE}Cookie: {}\r\n", session_of(&other).0);
            let refused = ask(addr, "GET", "/up/y", &stranger);
            assert!(refused.starts_with("HTTP/1.1 403 "), "{refused}");

            // the provider changes its key: its keys are fetched again
            let rotated = gone_through(addr, port, "/up/z", &script, |nonce| {
                vec![
                    identified(&second, "andy@example.com", nonce),
                    published(&[&first, &second]),
                ]
            });
            assert_eq!(header(&rotated, "location"), ["/up/z"]);
            session_of(&rotated);
        });
        drop(script);
        asked_as_a_client(
            &asked.join().unwrap(),
            &[
                "POST /token HTTP/1.1",
                "GET /certs HTTP/1.1",
                "POST /token HTTP/1.1",
                "POST /token HTTP/1.1",
                "GET /certs HTTP/1.1",
            ],
        );
        let heads = origin.join().unwrap();
        for told in [
            "\r\nx-lws-login-sub: andy@example.com\r\n",
            "\r\nx-lws-login-grant-level: 1\r\n",
        ] {
            assert!(heads[0].contains(told), "{}", heads[0]);
        }
    }

    #[test]
    #[cfg_attr(miri, ignore = "sockets, tls and threads: native runs keep it")]
    fn what_is_not_the_providers_word_is_no_session() {
        let (known, unknown) = (provider_key("k1"), provider_key("k9"));
        let (script, answers) = mpsc::channel();
        let (port, asked) = auth_server_of(answers);
        let (up, origin) = origin(0);
        let dir = scratch("not-provider");
        with_front(by_provider(port, &dir), up, |addr| {
            let other = "n".repeat(43);
            let cases: [(&str, &str, Box<Answers<'_>>); 5] = [
                (
                    "an ID token of another login",
                    "502",
                    Box::new(|_| {
                        vec![
                            identified(&known, "andy@example.com", &other),
                            published(&[&known]),
                        ]
                    }),
                ),
                (
                    // its keys are asked for, once, and have it not
                    "one signed by a key the provider does not publish",
                    "502",
                    Box::new(|nonce| {
                        vec![
                            identified(&unknown, "andy@example.com", nonce),
                            published(&[&known]),
                        ]
                    }),
                ),
                (
                    "an oauth2 server that is no provider: no ID token",
                    "502",
                    Box::new(|_| vec![granted("opaque")]),
                ),
                (
                    "a provider that will not have the code",
                    "403",
                    Box::new(|_| vec![(400, r#"{"error":"invalid_grant"}"#.to_owned())]),
                ),
                (
                    "keys that cannot be had",
                    "502",
                    Box::new(|nonce| {
                        vec![
                            identified(&unknown, "andy@example.com", nonce),
                            (503, String::new()),
                        ]
                    }),
                ),
            ];
            for (what, status, theirs) in cases {
                let got = gone_through(addr, port, "/up/x", &script, theirs);
                assert!(
                    got.starts_with(&format!("HTTP/1.1 {status} ")),
                    "{what}: {got}"
                );
                assert_eq!(header(&got, "set-cookie").len(), 0, "{what}: {got}");
            }
        });
        drop(script);
        assert_eq!(asked.join().unwrap().len(), 8);
        assert_eq!(origin.join().unwrap().len(), 0);
    }
}
