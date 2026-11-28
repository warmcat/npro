//! The flow with no crypto library: a client's details held to what
//! can be sent, a callback's arguments read, a token response read and
//! refused, and nothing begun, there being no random.  A login begun
//! and come back needs a library: that is npro-test's suite
//! (`npro_test::login`).

// held to clippy's rules for tests
#[cfg(test)]
mod flow {
    use npro_core as _;
    use npro_gencrypto::NoCrypto;
    use npro_jose as _;
    use npro_json::{ErrorKind, Storage};
    use npro_login::Error;
    use npro_login::flow::{Callback, Client, Sealing, access_token};

    const AUTHORIZE: &str = "https://auth.example/api/authorize";
    const BACK: &str = "https://npro.rs/oauth/callback";

    #[test]
    fn a_client_is_what_can_be_sent() {
        let client = Client::new(AUTHORIZE, "npro-rs", BACK).unwrap();
        assert_eq!(client.redirect_uri(), BACK);
        assert!(client.with_service("sai").is_ok());
        assert!(client.with_issuer("https://auth.example").is_ok());
        // a redirect uri may have a query, as RFC 6749 3.1.2 lets it
        assert!(Client::new(AUTHORIZE, "a", "https://npro.rs/cb?x=1").is_ok());
        for (authorize, id, back) in [
            ("", "a", BACK),
            (AUTHORIZE, "", BACK),
            (AUTHORIZE, "a", ""),
            // not tls
            ("http://auth.example/api/authorize", "a", BACK),
            (AUTHORIZE, "a", "http://npro.rs/oauth/callback"),
            ("https://", "a", BACK),
            // what would end a header, or a url
            ("https://auth.example/a\r\nx: y", "a", BACK),
            (AUTHORIZE, "a b", BACK),
            (AUTHORIZE, "a\0", BACK),
            (AUTHORIZE, "caf\u{e9}", BACK),
            ("https://auth.example/api/authorize?x=1", "a", BACK),
            ("https://auth.example/api/authorize#x", "a", BACK),
            (AUTHORIZE, "a", "https://npro.rs/oauth/callback#x"),
        ] {
            assert_eq!(
                Client::new(authorize, id, back),
                Err(Error::Client),
                "{authorize:?} {id:?} {back:?}"
            );
        }
        for not in ["", "a b", "a\n", "caf\u{e9}"] {
            assert_eq!(client.with_service(not), Err(Error::Client), "{not:?}");
            assert_eq!(client.with_issuer(not), Err(Error::Client), "{not:?}");
        }
    }

    #[test]
    fn a_callbacks_arguments_are_read_once_each() {
        let none: [&[u8]; 0] = [];
        assert_eq!(Callback::of(none), Ok(Callback::default()));
        let full = Callback::of([&b"x=1"[..], b"code=c", b"state=s", b"iss=i", b"other"]).unwrap();
        assert_ne!(full, Callback::default());
        // a value is all that is after the first `=`, and may be empty
        assert_eq!(
            Callback::of([&b"code=a=b"[..], b"state="]),
            Callback::of([&b"state="[..], b"code=a=b"])
        );
        for twice in ["code", "state", "iss", "error"] {
            let (a, b) = (format!("{twice}=1"), format!("{twice}=2"));
            assert_eq!(
                Callback::of([a.as_bytes(), b"x=1", b.as_bytes()]),
                Err(Error::Callback),
                "{twice}"
            );
        }
        // what is read by none of them may come as often as it likes
        assert!(Callback::of([&b"x=1"[..], b"x=2", b"codes=1", b"Code=2"]).is_ok());
    }

    fn token(json: &[u8], room: usize) -> Result<String, Error> {
        let (mut out, mut text, mut names) = (vec![0u8; room], [0u8; 64], [0u8; 128]);
        let scratch = Storage {
            token: &mut text[..],
            names: &mut names[..],
        };
        access_token(json, &mut out, scratch).map(str::to_owned)
    }

    #[test]
    fn a_token_response_gives_its_access_token() {
        // as the lws auth server answers
        let answer = br#"{"access_token":"a.b.c","token_type":"Bearer","expires_in":86400,
            "refresh_token":"00ff","refresh_expires_in":2592000}"#;
        assert_eq!(token(answer, 16).unwrap(), "a.b.c");
        assert_eq!(token(answer, 5).unwrap(), "a.b.c");
        assert_eq!(token(answer, 4), Err(Error::TooLong));
        for (json, got) in [
            (&br#"{"access_token":"t"}"#[..], "t"),
            (br#"{"token_type":"bearer","access_token":"t"}"#, "t"),
            // what else it says is passed over, whatever it is
            (
                br#"{"x":{"access_token":"no","y":[1,{"z":null}]},"access_token":"t","scope":[]}"#,
                "t",
            ),
        ] {
            assert_eq!(token(json, 16).unwrap(), got);
        }
        for (json, why) in [
            (&br"{}"[..], Error::Token),
            (br#"{"token_type":"Bearer"}"#, Error::Token),
            (br#"{"access_token":""}"#, Error::Token),
            (br#"{"access_token":1}"#, Error::Token),
            (br#"{"access_token":null}"#, Error::Token),
            (br#"{"access_token":["t"]}"#, Error::Token),
            (br#"{"access_token":"t","token_type":"mac"}"#, Error::Token),
            (br#"{"access_token":"t","token_type":1}"#, Error::Token),
            // an error response (RFC 6749 5.2) has none
            (br#"{"error":"invalid_grant"}"#, Error::Token),
            (br#"["access_token","t"]"#, Error::Shape),
            (br#""t""#, Error::Shape),
            (
                br#"{"access_token":"t","access_token":"u"}"#,
                Error::Json(ErrorKind::Duplicate),
            ),
            (
                br#"{"access_token":"t""#,
                Error::Json(ErrorKind::Incomplete),
            ),
            (b"", Error::Json(ErrorKind::Incomplete)),
            (b"<html>", Error::Json(ErrorKind::Unexpected(b'<'))),
        ] {
            assert_eq!(
                token(json, 16),
                Err(why),
                "{}",
                String::from_utf8_lossy(json)
            );
        }
    }

    #[test]
    fn with_no_library_no_login_is_begun() {
        assert!(matches!(
            Sealing::new(&NoCrypto),
            Err(Error::Crypto(npro_gencrypto::Error::Unsupported(_)))
        ));
    }
}
