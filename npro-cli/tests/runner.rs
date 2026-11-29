//! The runner over real sockets: listeners bound from a policy, the
//! capabilities dropped, h1 answered plain and over tls with aws-lc, h2
//! by ALPN over tls and by prior knowledge plain, and what it refuses.
//! The certificates are npro-aws-lc's test ones, written out as PEM, as a
//! policy names them by path.

#![expect(
    unused_crate_dependencies,
    reason = "an integration test sees all of its crate's dependencies; this one uses npro-cli, npro-core, npro-ss, npro-test, rustls and, on Linux, caps"
)]

// held to clippy's rules for tests
#[cfg(test)]
mod runner {
    use std::io::{Read, Write};
    use std::net::TcpStream;
    use std::path::PathBuf;
    use std::sync::Arc;
    use std::thread;

    use npro_cli::policy::h2_config;
    use npro_cli::runner::{RunError, Streams, bind};
    use npro_cli::tls::{CHECK_EVERY, CertError, Certs, Offer, Presence};
    use npro_core::log::{Level, Log};
    use npro_core::time::Instant;
    use npro_h1::server::Config;
    use npro_io::log::Lines;
    use npro_io::threads::tasks::Tasks;
    use npro_io::threads::{Jobs, Stop, Workers};
    use npro_ss::event::{Filled, Kind, Response};
    use npro_ss::id::ListenerId;
    use npro_ss::policy::{H2, Listener, Match, Route, Tls, Vhost, Ws};
    use npro_test::Scratch;
    use rustls::pki_types::{CertificateDer, ServerName};
    use rustls::{ClientConfig, ClientConnection, RootCertStore, StreamOwned};

    const CERTS: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../npro-aws-lc/tests/certs");

    fn der(name: &str) -> Vec<u8> {
        std::fs::read(format!("{CERTS}/{name}")).unwrap()
    }

    fn pem(label: &str, der: &[u8]) -> String {
        let mut b64 = vec![0u8; npro_core::base64::encoded_len(der.len()).unwrap()];
        let n = npro_core::base64::encode(der, &mut b64).unwrap();
        let mut out = format!("-----BEGIN {label}-----\n");
        for line in b64[..n].chunks(64) {
            out.push_str(core::str::from_utf8(line).unwrap());
            out.push('\n');
        }
        out.push_str("-----END ");
        out.push_str(label);
        out.push_str("-----\n");
        out
    }

    /// The test chain and key as PEM files, in a directory of `name`'s
    /// that is there for as long as it is held: and their paths, as a
    /// policy names them.
    fn pem_files(name: &str) -> (Scratch, &'static str, &'static str) {
        let dir = Scratch::new(&format!("runner-{name}")).unwrap();
        let cert = dir.join("cert.pem");
        let key = dir.join("key.pem");
        let chain = pem("CERTIFICATE", &der("leaf.der")) + &pem("CERTIFICATE", &der("ca.der"));
        std::fs::write(&cert, chain).unwrap();
        std::fs::write(&key, pem("PRIVATE KEY", &der("leaf-key.der"))).unwrap();
        let leak = |p: PathBuf| -> &'static str { p.to_str().unwrap().to_owned().leak() };
        let (cert, key) = (leak(cert), leak(key));
        (dir, cert, key)
    }

    const VHOSTS: [Vhost<'static>; 1] = [Vhost {
        name: "localhost",
        routes: &[Route {
            path: "/",
            matching: Match::Prefix,
            to: "app",
            ws: Ws::NotTaken,
            headers: &[],
            guard: None,
        }],
        headers: &[(b"x-runner", b"1")],
        not_found: None,
    }];

    fn listener(name: &'static str, tls: Tls<'static>) -> Listener<'static> {
        Listener {
            name,
            bind: "127.0.0.1:0",
            tls,
            h1: Config::default(),
            h2: H2::Off,
            vhosts: &VHOSTS,
        }
    }

    /// A stream's state: its answer, and how much of it went.
    #[derive(Default)]
    struct App {
        out: Vec<u8>,
        at: usize,
    }

    /// Answers each request with its path.
    fn app(ss: &mut Streams<'_, App>, now: Instant, _: &Jobs<'_, Streams<'_, App>>) {
        while let Some(ev) = ss.poll_event(now) {
            let (stream, user) = (ev.stream, ev.user);
            let tx = match ev.kind {
                Kind::ServerTxn(mut txn) => {
                    user.out = txn.path().unwrap_or_default().to_vec();
                    user.at = 0;
                    txn.respond(Response {
                        status: 200,
                        content_type: Some(b"text/plain"),
                        content_length: Some(u64::try_from(user.out.len()).unwrap()),
                        headers: &[],
                    })
                    .unwrap();
                    true
                }
                Kind::Tx(t) => {
                    t.fill(|buf| {
                        let rest = &user.out[user.at..];
                        let n = rest.len().min(buf.len());
                        buf[..n].copy_from_slice(&rest[..n]);
                        user.at = user.at.checked_add(n).unwrap();
                        Filled::Last(n)
                    });
                    false
                }
                Kind::ServerUpgrade { .. }
                | Kind::UpgradeRefused(_)
                | Kind::ClientUpgraded { .. }
                | Kind::NotUpgraded { .. }
                | Kind::Rx { .. }
                | Kind::Pong
                | Kind::PeerClose { .. }
                | Kind::ServerTxnEnd(_)
                | Kind::Response(_)
                | Kind::ConnectFailed
                | Kind::Disconnected => false,
            };
            if tx {
                ss.request_tx(stream).unwrap();
            }
        }
    }

    const GET: &[u8] = b"GET /path HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n";

    fn answered(got: &[u8]) {
        assert!(
            got.starts_with(b"HTTP/1.1 200 OK\r\n"),
            "{}",
            got.escape_ascii()
        );
        assert!(
            got.ends_with(b"x-runner: 1\r\n\r\n/path"),
            "{}",
            got.escape_ascii()
        );
    }

    fn tls_client_offering(alpn: &[u8]) -> Arc<ClientConfig> {
        let mut roots = RootCertStore::empty();
        roots.add(CertificateDer::from(der("ca.der"))).unwrap();
        let mut c = ClientConfig::builder_with_provider(npro_aws_lc::provider())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
        c.alpn_protocols = vec![alpn.to_vec()];
        Arc::new(c)
    }

    fn tls_client() -> Arc<ClientConfig> {
        tls_client_offering(b"http/1.1")
    }

    /// An h2 client's preface, empty SETTINGS, and a GET for `/path` on
    /// stream 1: `:method GET` and `:scheme http` from the static table,
    /// `:path` and `:authority localhost` literal.
    const H2_GET: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n\
                           \x00\x00\x00\x04\x00\x00\x00\x00\x00\
                           \x00\x00\x14\x01\x05\x00\x00\x00\x01\
                           \x82\x86\x04\x05/path\x01\x09localhost";

    /// Asks `s` for `/path` over h2 and reads until the stream ends:
    /// what its DATA carried.
    fn h2_answered(s: &mut (impl Read + Write)) -> Vec<u8> {
        s.write_all(H2_GET).unwrap();
        let mut body = Vec::new();
        let mut buf = Vec::new();
        loop {
            // the next frame, read whole
            let mut head = [0u8; 9];
            s.read_exact(&mut head).unwrap();
            let len = usize::from(head[2]) | usize::from(head[1]) << 8 | usize::from(head[0]) << 16;
            buf.resize(len, 0);
            s.read_exact(&mut buf).unwrap();
            let sid = u32::from_be_bytes([head[5], head[6], head[7], head[8]]);
            match (head[3], sid) {
                // DATA on the stream, END_STREAM ending it
                (0, 1) => {
                    body.extend_from_slice(&buf);
                    if head[4] & 1 != 0 {
                        return body;
                    }
                }
                // a GOAWAY or RST_STREAM is a failure to answer
                (7 | 3, _) => panic!("frame type {} on {sid}: {buf:?}", head[3]),
                _ => {}
            }
        }
    }

    #[test]
    #[cfg_attr(miri, ignore = "sockets: native runs keep it")]
    fn h2_is_served_by_alpn_over_tls_and_by_prior_knowledge_plain() {
        let (_pems, cert, key) = pem_files("h2");
        let listeners = [
            Listener {
                h2: H2::PriorKnowledge(h2_config()),
                ..listener("plain", Tls::Plain)
            },
            Listener {
                h2: H2::Negotiated(h2_config()),
                ..listener("tls", Tls::Server { cert, key })
            },
        ];
        let bound = bind(&listeners).unwrap();
        let plain = bound.local_addr(ListenerId::new(0)).unwrap();
        let tls = bound.local_addr(ListenerId::new(1)).unwrap();
        let stop = Stop::new();
        thread::scope(|scope| {
            let server =
                scope.spawn(|| bound.serve(4, app, Workers::default(), Tasks::default(), &stop));

            // h2 from the first byte
            let mut c = TcpStream::connect(plain).unwrap();
            assert_eq!(h2_answered(&mut c), b"/path");
            drop(c);

            // h2 chosen by ALPN: the stream is a stream of its own, the
            // application the same code
            let conn = ClientConnection::new(
                tls_client_offering(b"h2"),
                ServerName::try_from("localhost").unwrap(),
            )
            .unwrap();
            let mut s = StreamOwned::new(conn, TcpStream::connect(tls).unwrap());
            assert_eq!(h2_answered(&mut s), b"/path");
            assert_eq!(s.conn.alpn_protocol(), Some(&b"h2"[..]));
            drop(s);

            // and a peer offering h1 alone is served h1
            let h1_conn =
                ClientConnection::new(tls_client(), ServerName::try_from("localhost").unwrap())
                    .unwrap();
            let mut h1 = StreamOwned::new(h1_conn, TcpStream::connect(tls).unwrap());
            h1.write_all(GET).unwrap();
            let mut over_tls = Vec::new();
            h1.read_to_end(&mut over_tls).unwrap();
            answered(&over_tls);
            assert_eq!(h1.conn.alpn_protocol(), Some(&b"http/1.1"[..]));

            stop.stop();
            server.join().unwrap().unwrap();
        });
    }

    #[test]
    #[cfg_attr(miri, ignore = "sockets: native runs keep it")]
    fn h1_is_answered_plain_and_over_tls() {
        let (_pems, cert, key) = pem_files("both");
        let listeners = [
            listener("plain", Tls::Plain),
            listener("tls", Tls::Server { cert, key }),
        ];
        let bound = bind(&listeners).unwrap();
        let plain = bound.local_addr(ListenerId::new(0)).unwrap();
        let tls = bound.local_addr(ListenerId::new(1)).unwrap();
        let stop = Stop::new();
        thread::scope(|scope| {
            let server =
                scope.spawn(|| bound.serve(4, app, Workers::default(), Tasks::default(), &stop));

            let mut c = TcpStream::connect(plain).unwrap();
            c.write_all(GET).unwrap();
            let mut got = Vec::new();
            c.read_to_end(&mut got).unwrap();
            answered(&got);

            let conn =
                ClientConnection::new(tls_client(), ServerName::try_from("localhost").unwrap())
                    .unwrap();
            let mut s = StreamOwned::new(conn, TcpStream::connect(tls).unwrap());
            s.write_all(GET).unwrap();
            let mut over_tls = Vec::new();
            // the server's close_notify ends it
            s.read_to_end(&mut over_tls).unwrap();
            answered(&over_tls);
            assert_eq!(s.conn.alpn_protocol(), Some(&b"http/1.1"[..]));

            stop.stop();
            server.join().unwrap().unwrap();
        });
    }

    /// What `said` has, once it has a line with `what` in it.
    fn said_with(said: &Lines<Vec<u8>>, what: &str) -> String {
        for _ in 0..500 {
            let all = said.with(|w| String::from_utf8_lossy(w).into_owned());
            if all.lines().any(|l| l.contains(what)) {
                return all;
            }
            thread::sleep(core::time::Duration::from_millis(10));
        }
        panic!(
            "{what:?} was not said in 5s: {}",
            said.with(|w| String::from_utf8_lossy(w).into_owned())
        );
    }

    #[test]
    #[cfg_attr(miri, ignore = "sockets: native runs keep it")]
    fn what_the_server_does_is_said_and_what_went_wrong_with_why() {
        let (_pems, cert, key) = pem_files("said");
        let listeners = [
            listener("plain", Tls::Plain),
            listener("tls", Tls::Server { cert, key }),
        ];
        let said: &'static Lines<Vec<u8>> =
            Box::leak(Box::new(Lines::new(Level::Debug, Vec::new())));
        let bound = bind(&listeners).unwrap().with_log(Log::to(said));
        let plain = bound.local_addr(ListenerId::new(0)).unwrap();
        let tls = bound.local_addr(ListenerId::new(1)).unwrap();
        let stop = Stop::new();
        thread::scope(|scope| {
            let server =
                scope.spawn(|| bound.serve(4, app, Workers::default(), Tasks::default(), &stop));

            // a request answered: the connection comes and goes, and
            // nothing is wrong
            let mut c = TcpStream::connect(plain).unwrap();
            let from = c.local_addr().unwrap();
            c.write_all(GET).unwrap();
            let mut got = Vec::new();
            c.read_to_end(&mut got).unwrap();
            answered(&got);
            drop(c);
            let all = said_with(said, "] closed: closed, ");
            let line = |what: &str| {
                all.lines()
                    .find(|l| l.contains(what))
                    .unwrap_or_else(|| panic!("{what:?} not said: {all}"))
                    .to_owned()
            };
            assert!(line("[listener 0] plain: listening on ").contains("] I: "));
            assert!(line("[listener 1] tls: listening on ").ends_with(", tls"));
            assert!(line("serving: 2 listeners, ").contains("] D: "));
            assert!(
                line(&format!("accepted on listener 0 from {from}")).contains("] D: [conn "),
                "{all}"
            );
            assert!(
                line("] closed: closed, ").ends_with(&format!(", {} bytes sent", got.len())),
                "{all}"
            );
            // so far, nothing a sink at warn would have heard
            assert!(!all.contains("] W: ") && !all.contains("] E: "), "{all}");

            // what is not tls, sent to the tls listener: the handshake
            // fails, and rustls' own account of why is said with it
            let mut bad = TcpStream::connect(tls).unwrap();
            bad.write_all(GET).unwrap();
            // it is closed on: an alert first, or a reset, as it falls
            let mut rest = Vec::new();
            drop(bad.read_to_end(&mut rest));
            let after = said_with(said, "] closed: tls failed");
            let failed = after
                .lines()
                .find(|l| l.contains("] closed: tls failed"))
                .unwrap();
            assert!(failed.contains("] W: [conn "), "{failed}");
            let why = failed.split("closed: tls failed").nth(1).unwrap();
            assert!(why.starts_with(": ") && why.len() > 8, "{failed}");

            stop.stop();
            server.join().unwrap().unwrap();
        });
        let all = said.with(|w| String::from_utf8_lossy(w).into_owned());
        assert!(
            all.lines().last().unwrap().ends_with("] D: stopped"),
            "{all}"
        );
    }

    #[test]
    fn certificates_changed_on_disk_are_taken_once_they_load() {
        let (_pems, cert, key) = pem_files("reload");
        let t0 = std::time::Instant::now();
        let later = |n: u32| t0.checked_add(CHECK_EVERY.checked_mul(n).unwrap()).unwrap();
        let mut c = Certs::load(
            cert.as_ref(),
            key.as_ref(),
            t0,
            Presence::Required,
            Offer::H1,
        )
        .unwrap();
        let first = c.config(t0).unwrap();
        let good = std::fs::read(cert).unwrap();
        // half written: kept as it was, and why said
        std::fs::write(cert, b"-----BEGIN CERTIFICATE-----\nnot base64\n").unwrap();
        // not looked at again until it is time
        assert!(Arc::ptr_eq(&c.config(t0).unwrap(), &first));
        assert!(c.failed().is_none());
        assert!(Arc::ptr_eq(&c.config(later(1)).unwrap(), &first));
        assert!(matches!(c.failed(), Some(CertError::Cert(_))));
        // whole again: a new config, for the connections after
        std::fs::write(cert, &good).unwrap();
        let renewed = c.config(later(2)).unwrap();
        assert!(!Arc::ptr_eq(&renewed, &first));
        assert!(c.failed().is_none());
        // unchanged since: the same one
        assert!(Arc::ptr_eq(&c.config(later(3)).unwrap(), &renewed));
    }

    #[test]
    #[cfg(target_os = "linux")]
    #[cfg_attr(miri, ignore = "capabilities: native runs keep it")]
    fn once_bound_no_capability_is_left() {
        let listeners = [listener("plain", Tls::Plain)];
        // on this thread, as the runner's caller does it
        let bound = bind(&listeners).unwrap();
        for set in [
            caps::CapSet::Permitted,
            caps::CapSet::Effective,
            caps::CapSet::Inheritable,
            caps::CapSet::Ambient,
        ] {
            assert!(caps::read(None, set).unwrap().is_empty(), "{set:?}");
        }
        drop(bound);
    }

    #[test]
    #[cfg_attr(miri, ignore = "sockets: native runs keep it")]
    fn a_listener_not_bound_or_without_its_certificate_is_refused() {
        let bad = [Listener {
            bind: "no-such-host.invalid:80",
            ..listener("bad", Tls::Plain)
        }];
        assert!(matches!(
            bind(&bad),
            Err(RunError::Bind { listener, .. }) if listener == "bad"
        ));
        let missing = [listener(
            "nocert",
            Tls::Server {
                cert: "/nonexistent/cert.pem",
                key: "/nonexistent/key.pem",
            },
        )];
        assert!(matches!(
            bind(&missing),
            Err(RunError::Certs { listener, .. }) if listener == "nocert"
        ));
    }
}
