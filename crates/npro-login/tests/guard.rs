//! The guard with no crypto library: cookies found, a session's claims
//! read and refused, a guard and a rule set up, and nothing passed as
//! anyone.  Whether a session verifies needs a library: that is
//! npro-test's suite (`npro_test::login`).

// held to clippy's rules for tests
#[cfg(test)]
mod guard {
    use npro_core as _;
    use npro_gencrypto::NoCrypto;
    use npro_jose::jwk::{Jwk, Key, Oct, Use};
    use npro_jose::jwt::NumericDate;
    use npro_json::{ErrorKind, Storage};
    use npro_login::{
        Anonymous, Claim, Config, Error, Guard, Level, ONWARD, Rule, SERVICE_MAX, Session, State,
        Verdict, Why, Work, cookie,
    };

    fn named<'h>(header: &'h [u8], name: &'h str) -> Vec<&'h [u8]> {
        cookie::named(header, name).collect()
    }

    #[test]
    fn a_cookie_is_found_by_its_name() {
        assert_eq!(named(b"a=1", "a"), [b"1"]);
        assert_eq!(named(b"a=1; b=2; a=3", "a"), [&b"1"[..], b"3"]);
        assert_eq!(named(b"a=1;b=2;a=3", "b"), [b"2"]);
        // white space around either, and none needed
        assert_eq!(named(b"  a = 1 ;\ta=2\t", "a"), [&b"1"[..], b"2"]);
        // a value is all that is after the first `=`, and may be quoted
        assert_eq!(named(b"a=b=c", "a"), [b"b=c"]);
        assert_eq!(
            named(b"a=\"q\"; a=\"; a=\"\"", "a"),
            [&b"q"[..], b"\"", b""]
        );
        assert_eq!(named(b"a=", "a"), [b""]);
        // names are exact: not a part of one, nor another case
        assert_eq!(named(b"aa=1; A=2; xa=3; a.b=4", "a").len(), 0);
        // what is no pair is passed over
        assert_eq!(named(b"a; ; =x; a=1;;", "a"), [b"1"]);
        assert_eq!(named(b"", "a").len(), 0);
        assert_eq!(named(b"=1", "a").len(), 0);
        assert_eq!(named(b"=1", ""), [b"1"]);
    }

    fn read(payload: &[u8], service: &str) -> Result<Session, Error> {
        let (mut token, mut names) = ([0u8; 64], [0u8; 256]);
        let scratch = Storage {
            token: &mut token[..],
            names: &mut names[..],
        };
        Session::read(payload, service, scratch)
    }

    #[test]
    fn a_session_says_what_it_grants() {
        let s1 = read(br#"{"pur":"sso","grants":{"a":1,"b":2,"*":3}}"#, "b").unwrap();
        assert_eq!(s1.granted().named(), Some(Level::new(2)));
        assert_eq!(s1.granted().any(), Some(Level::new(3)));
        assert_eq!(s1.granted().level(), Some(Level::new(2)));
        assert_eq!((s1.uid(), s1.sec()), (None, None));
        // `*` is the level where the service has none of its own
        let s2 = read(br#"{"grants":{"a":1,"*":3},"pur":"sso"}"#, "b").unwrap();
        assert_eq!(s2.granted().named(), None);
        assert_eq!(s2.granted().level(), Some(Level::new(3)));
        // nothing granted, in each way of saying so
        for payload in [&br#"{"pur":"sso"}"#[..], br#"{"pur":"sso","grants":{}}"#] {
            assert_eq!(read(payload, "b").unwrap().granted().level(), None);
        }
        // a service's name is exact
        let s3 = read(br#"{"pur":"sso","grants":{"B":1,"bb":1,"":1}}"#, "b").unwrap();
        assert_eq!(s3.granted().level(), None);
        // what else it says is passed over, whatever it is
        let s4 = read(
            br#"{"x":[{"pur":"no","grants":[1]}],"pur":"sso","uid":4294967295,"sec":0,
                 "y":{"uid":"z"},"did":"d","email":null}"#,
            "b",
        )
        .unwrap();
        assert_eq!((s4.uid(), s4.sec()), (Some(u32::MAX), Some(0)));
    }

    #[test]
    fn what_is_not_a_session_is_refused_as_what_it_is() {
        for (payload, why) in [
            (&br#"{"grants":{"b":1}}"#[..], Error::Missing(Claim::Pur)),
            (br#"{"pur":"lws-interceptor-pass"}"#, Error::Purpose),
            (br#"{"pur":"SSO"}"#, Error::Purpose),
            (br#"{"pur":""}"#, Error::Purpose),
            (br#"{"pur":1}"#, Error::Type(Claim::Pur)),
            (br#"{"pur":["sso"]}"#, Error::Type(Claim::Pur)),
            (br#"{"pur":"sso","uid":"1"}"#, Error::Type(Claim::Uid)),
            (br#"{"pur":"sso","uid":-1}"#, Error::Type(Claim::Uid)),
            (br#"{"pur":"sso","uid":1.5}"#, Error::Type(Claim::Uid)),
            (
                br#"{"pur":"sso","uid":4294967296}"#,
                Error::Type(Claim::Uid),
            ),
            (br#"{"pur":"sso","sec":null}"#, Error::Type(Claim::Sec)),
            (
                br#"{"pur":"sso","grants":["b"]}"#,
                Error::Type(Claim::Grants),
            ),
            (br#"{"pur":"sso","grants":1}"#, Error::Type(Claim::Grants)),
            (
                br#"{"pur":"sso","grants":{"b":"1"}}"#,
                Error::Type(Claim::Grants),
            ),
            (
                br#"{"pur":"sso","grants":{"b":true}}"#,
                Error::Type(Claim::Grants),
            ),
            // another service's too
            (
                br#"{"pur":"sso","grants":{"a":{},"b":1}}"#,
                Error::Type(Claim::Grants),
            ),
            (
                br#"{"pur":"sso","grants":{"a":1e3}}"#,
                Error::Type(Claim::Grants),
            ),
            (
                br#"{"pur":"sso","grants":{"a":-1}}"#,
                Error::Type(Claim::Grants),
            ),
            // said twice
            (
                br#"{"pur":"sso","pur":"sso"}"#,
                Error::Json(ErrorKind::Duplicate),
            ),
            (
                br#"{"pur":"sso","grants":{"b":1,"b":2}}"#,
                Error::Json(ErrorKind::Duplicate),
            ),
            (br#"["pur","sso"]"#, Error::Shape),
            (br#""sso""#, Error::Shape),
            (br#"{"pur":"sso""#, Error::Json(ErrorKind::Incomplete)),
            (b"", Error::Json(ErrorKind::Incomplete)),
        ] {
            assert_eq!(
                read(payload, "b"),
                Err(why),
                "{}",
                String::from_utf8_lossy(payload)
            );
        }
        // storage the parser cannot work in refuses, and does not panic
        let (mut token, mut names) = ([0u8; 2], [0u8; 4]);
        let scratch = Storage {
            token: &mut token[..],
            names: &mut names[..],
        };
        assert!(Session::read(br#"{"pur":"sso"}"#, "b", scratch).is_err());
    }

    #[test]
    fn a_rule_and_a_guard_are_what_can_be_asked() {
        let level = Level::new(1);
        assert_eq!(
            Rule::new("sai", level, Anonymous::Refused)
                .unwrap()
                .service(),
            "sai"
        );
        let longest = "s".repeat(SERVICE_MAX);
        assert!(Rule::new(&longest, level, Anonymous::Allowed).is_ok());
        for not in [
            "",
            "*",
            "a b",
            "a\n",
            "caf\u{e9}",
            &"s".repeat(SERVICE_MAX + 1),
        ] {
            assert_eq!(
                Rule::new(not, level, Anonymous::Refused),
                Err(Error::Service),
                "{not:?}"
            );
        }

        let key = Jwk::new(Key::Oct(Oct::new(&[7u8; 32]).unwrap())).unwrap();
        let guard = Guard::new(&NoCrypto, &key, Config::new("auth_session")).unwrap();
        assert_eq!(guard.cookie(), "auth_session");
        assert!(Guard::new(&NoCrypto, &key, Config::new("__Host-s.1")).is_ok());
        for not in ["", "a b", "a=b", "a;b", "a\"", "caf\u{e9}", &"c".repeat(64)] {
            assert!(
                matches!(
                    Guard::new(&NoCrypto, &key, Config::new(not)),
                    Err(Error::Cookie)
                ),
                "{not:?}"
            );
        }
        // a key that says it encrypts verifies nothing
        let for_enc = key.with_use(Use::Enc);
        assert!(matches!(
            Guard::new(&NoCrypto, &for_enc, Config::new("auth_session")),
            Err(Error::Key(npro_jose::Error::Refused(_)))
        ));
    }

    #[test]
    fn with_no_library_nobody_is_anybody() {
        let key = Jwk::new(Key::Oct(Oct::new(&[7u8; 32]).unwrap())).unwrap();
        let guard = Guard::new(&NoCrypto, &key, Config::new("auth_session")).unwrap();
        let (mut out, mut token, mut names) = ([0u8; 512], [0u8; 128], [0u8; 256]);
        let mut work = Work {
            out: &mut out,
            json: Storage {
                token: &mut token,
                names: &mut names,
            },
        };
        let now = NumericDate::new(1_800_000_000);
        // RFC 7515 A.1's token, which is signed by HS256, as a session
        let jar: &[u8] = b"auth_session=eyJ0eXAiOiJKV1QiLA0KICJhbGciOiJIUzI1NiJ9.\
            eyJpc3MiOiJqb2UiLA0KICJleHAiOjEzMDA4MTkzODAsDQogImh0dHA6Ly9leGFtcGxlLmNvbS9pc19yb290Ijp0cnVlfQ.\
            dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
        let users = Rule::new("sai", Level::new(1), Anonymous::Refused).unwrap();
        for cookies in [&[][..], &[&b""[..]], &[jar], &[jar, jar]] {
            assert_eq!(
                guard.check(&NoCrypto, cookies.iter().copied(), &users, now, &mut work),
                Verdict::Refuse(Why::NoSession)
            );
        }
        // where anyone may look, they pass as nobody, and are told on so
        let anyone = Rule::new("sai", Level::new(1), Anonymous::Allowed).unwrap();
        let Verdict::Pass(who) = guard.check(&NoCrypto, [jar], &anyone, now, &mut work) else {
            panic!("refused");
        };
        assert_eq!(who.state(), State::Anonymous);
        assert_eq!(who.service(), "sai");
        assert!(who.user().is_none());
        let mut told = Vec::new();
        who.headers(|name, value| told.push((name, value.to_vec())));
        let want: [&[u8]; 5] = [b"0", b"0", b"-1", b"", b"sai"];
        assert_eq!(told.len(), 5);
        for ((name, value), (onward, wanted)) in told.iter().zip(ONWARD.iter().zip(want)) {
            assert_eq!((name, &value[..]), (onward, wanted));
        }
        assert!(State::Anonymous < State::NoGrant && State::AppAdmin < State::GlobalAdmin);
        assert_eq!(State::GlobalAdmin.code(), 4);
    }
}
