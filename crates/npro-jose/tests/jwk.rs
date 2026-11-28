//! JWKs read, written, named and found in sets: the RFCs' own keys, C's
//! tests of its `lws_jwk_*` (api-test-jose/jwk.c), and what C takes that
//! npro refuses.
//!
//! The keys in `keys/` are the texts C's test has, which are RFC 7517's
//! appendices A.1 to A.3, B and C.1 and RFC 7638 3.1's, and the `oct`
//! key C made for its own; npro-test's suite over a backend
//! (`npro_test::jose`) is over the same files.  What needs a crypto library (a thumbprint's
//! value, a key made) is npro-test's, run where there is one.

// held to clippy's rules for tests
#[cfg(test)]
mod jwk {
    extern crate alloc;

    use alloc::rc::Rc;
    use core::cell::RefCell;
    use core::fmt::Write as _;

    use npro_gencrypto::{
        Curve, Digest, Error as CryptoError, HashAlg, Hashed, Hasher, KeyError, NoCrypto, OkpCurve,
        Op,
    };
    use npro_jose::jwa::{Alg, KeyManagement, Signing};
    use npro_jose::jwk::{self, Jwk, Key, KeyOp, KeyOps, Keys, Kind, Kty, Part, Use};
    use npro_jose::{Error, Member, Refusal};
    use npro_json::{ErrorKind, Storage};

    const A1: &[u8] = include_bytes!("keys/rfc7517-a1.json");
    const A2: &[u8] = include_bytes!("keys/rfc7517-a2.json");
    const A3: &[u8] = include_bytes!("keys/rfc7517-a3.json");
    const B: &[u8] = include_bytes!("keys/rfc7517-b.json");
    const C1: &[u8] = include_bytes!("keys/rfc7517-c1.json");
    const RFC_7638: &[u8] = include_bytes!("keys/rfc7638-3.1.json");
    const C_OCT: &[u8] = include_bytes!("keys/c-oct.json");

    /// Scratch with room for a certificate, which RFC 7517 B's key carries.
    struct Scratch {
        token: Vec<u8>,
        names: Vec<u8>,
    }

    impl Scratch {
        fn new() -> Self {
            Self::of(2048)
        }

        fn of(token: usize) -> Self {
            Self {
                token: vec![0xee; token],
                names: vec![0; jwk::NAMES_LEN],
            }
        }

        fn storage(&mut self) -> Storage<&mut [u8]> {
            Storage {
                token: &mut self.token,
                names: &mut self.names,
            }
        }
    }

    /// A key read, in a store of its own.
    fn read<'a>(json: &[u8], store: &'a mut Vec<u8>) -> Result<Jwk<'a>, Error> {
        store.clear();
        store.resize(jwk::STORE_MAX, 0xee);
        Jwk::from_json(json, store, Scratch::new().storage())
    }

    fn written(key: &Jwk<'_>, part: Part) -> String {
        let mut out = vec![0u8; 4096];
        let n = key.write(part, &mut out).unwrap();
        out.truncate(n);
        String::from_utf8(out).unwrap()
    }

    /// The texts of a set's keys.
    fn keys_of(json: &[u8]) -> Vec<&[u8]> {
        let mut scratch = Scratch::new();
        Keys::new(json, scratch.storage())
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap()
    }

    fn refused(json: &str) -> Error {
        let mut store = Vec::new();
        read(json.as_bytes(), &mut store).unwrap_err()
    }

    const EC: &str = r#""crv":"P-256","x":"MKBCTNIcKUSDii11ySs3526iDZ8AiTo7Tu6KPAqv7D4","y":"4Etl6SRW2YiLUrN5vfvVHuhp7x8PxltmWWlbbM4IFyM""#;
    const EC_D: &str = r#""d":"870MB6gfuTJ4HtUnUvYMyJpr5eUZNP4Bk43bVdj3eAE""#;

    #[test]
    fn rfc_7517_a1_is_two_public_keys() {
        let keys = keys_of(A1);
        assert_eq!(keys.len(), 2);
        let (mut s0, mut s1) = (Vec::new(), Vec::new());

        let ec = read(keys[0], &mut s0).unwrap();
        let Key::EcPublic(point) = ec.key() else {
            panic!("{ec:?}")
        };
        assert_eq!(point.curve(), Curve::P256);
        assert_eq!(point.x()[..4], [0x30, 0xa0, 0x42, 0x4c]);
        assert_eq!(point.y().len(), 32);
        assert_eq!(
            (ec.kid(), ec.usage(), ec.alg()),
            (Some("1"), Some(Use::Enc), None)
        );
        assert!(!ec.key().is_secret());

        let rsa = read(keys[1], &mut s1).unwrap();
        let Key::RsaPublic(public) = rsa.key() else {
            panic!("{rsa:?}")
        };
        assert_eq!(public.bits(), 2048);
        assert_eq!(public.e(), [1, 0, 1]);
        assert_eq!(rsa.kid(), Some("2011-04-29"));
        assert_eq!(rsa.alg(), Some(Alg::Signing(Signing::Rs256)));
        assert_eq!(rsa.key().kty(), Kty::Rsa);
    }

    #[test]
    fn rfc_7517_a2_is_two_private_keys_whose_public_halves_are_a1s() {
        let (private, public) = (keys_of(A2), keys_of(A1));
        assert_eq!(private.len(), 2);
        for (private_text, public_text) in private.iter().zip(&public) {
            let (mut s0, mut s1) = (Vec::new(), Vec::new());
            let key = read(private_text, &mut s0).unwrap();
            assert!(key.key().is_secret());
            let known = read(public_text, &mut s1).unwrap();
            assert_eq!(key.key().public(), Ok(*known.key()));
            // and the same key has the same thumbprint input, which a public
            // key with nothing said of it is
            let bare = Jwk::new(key.key().public().unwrap()).unwrap();
            assert_eq!(
                written(&bare, Part::Public),
                written(&Jwk::new(*known.key()).unwrap(), Part::Private)
            );
        }
        let mut store = Vec::new();
        let rsa = read(private[1], &mut store).unwrap();
        let Key::RsaPrivate(k) = rsa.key() else {
            panic!("{rsa:?}")
        };
        let crt = k.crt().unwrap();
        assert_eq!(
            (k.d().len(), crt.p().len(), crt.qi().len()),
            (256, 128, 128)
        );
    }

    #[test]
    fn rfc_7517_a3_is_two_symmetric_keys() {
        let keys = keys_of(A3);
        assert_eq!(keys.len(), 2);
        let (mut s0, mut s1) = (Vec::new(), Vec::new());
        let kw = read(keys[0], &mut s0).unwrap();
        assert_eq!(kw.alg(), Some(Alg::KeyManagement(KeyManagement::A128Kw)));
        let Key::Oct(k) = kw.key() else {
            panic!("{kw:?}")
        };
        assert_eq!(k.bytes().len(), 16);
        // its Debug does not print it
        assert!(!format!("{kw:?}").contains("25"), "{kw:?}");

        let mac = read(keys[1], &mut s1).unwrap();
        assert_eq!(
            mac.kid(),
            Some("HMAC key used in JWS spec Appendix A.1 example")
        );
        let Key::Oct(hmac) = mac.key() else {
            panic!("{mac:?}")
        };
        assert_eq!(hmac.bytes().len(), 64);
    }

    #[test]
    fn rfc_7517_b_has_a_certificate_which_is_not_read() {
        let mut store = Vec::new();
        let key = read(B, &mut store).unwrap();
        assert_eq!((key.kid(), key.usage()), (Some("1b94c"), Some(Use::Sig)));
        assert!(!written(&key, Part::Public).contains("x5c"));
        // with scratch for a key's own members and no more, it is refused,
        // not cut short
        let mut small = vec![0u8; jwk::STORE_MAX];
        assert_eq!(
            Jwk::from_json(B, &mut small, Scratch::of(jwk::TOKEN_LEN).storage()),
            Err(Error::Json(ErrorKind::TokenTooLong))
        );
    }

    #[test]
    fn rfc_7517_c1_is_a_private_key_that_writes_back_as_c_writes_it() {
        let mut store = Vec::new();
        let key = read(C1, &mut store).unwrap();
        assert_eq!(key.kid(), Some("juliet@capulet.lit"));
        let text = written(&key, Part::Private);
        // C's order: every member by its name
        let names: Vec<&str> = text
            .split("\":")
            .filter_map(|piece| piece.rsplit('"').next())
            .filter(|name| !name.is_empty() && name.chars().all(char::is_alphabetic))
            .collect();
        assert_eq!(
            names,
            [
                "d", "dp", "dq", "e", "kid", "kty", "n", "p", "q", "qi", "use"
            ]
        );
        // and read again, it is the same key
        let mut again = Vec::new();
        assert_eq!(read(text.as_bytes(), &mut again), Ok(key));
        // the public half has none of the private members
        let public = written(&key, Part::Public);
        assert!(
            public.starts_with(r#"{"e":"AQAB","kid":"juliet@capulet.lit","kty":"RSA","n":"t6Q8"#)
        );
        assert!(public.ends_with(r#"","use":"enc"}"#), "{public}");
        assert_eq!(public.matches("\":").count(), 5);
    }

    /// A hash that is what was hashed, for as far as that fits, and says
    /// what it was.
    struct Told(Rc<RefCell<Vec<u8>>>);

    impl Hasher for Told {
        fn update(&mut self, data: &[u8]) {
            self.0.borrow_mut().extend_from_slice(data);
        }

        fn finish(self) -> Hashed {
            Hashed::truncated(&self.0.borrow())
        }
    }

    struct Tell(Rc<RefCell<Vec<u8>>>);

    impl Digest for Tell {
        type Hasher = Told;

        fn hasher(&self, _: HashAlg) -> Result<Told, CryptoError> {
            self.0.borrow_mut().clear();
            Ok(Told(Rc::clone(&self.0)))
        }
    }

    fn thumbprint_input(key: &Jwk<'_>) -> String {
        let tell = Tell(Rc::default());
        key.thumbprint(&tell, HashAlg::Sha256).unwrap();
        let input = tell.0.borrow().clone();
        String::from_utf8(input).unwrap()
    }

    #[test]
    fn a_thumbprint_is_over_rfc_7638s_members_in_its_order() {
        let mut store = Vec::new();
        let key = read(RFC_7638, &mut store).unwrap();
        // RFC 7638 3.1's, which is one line: the members that say which
        // key, by name, with nothing between them
        let text = core::str::from_utf8(RFC_7638).unwrap();
        let modulus = text.split('"').find(|piece| piece.len() > 300).unwrap();
        let input = thumbprint_input(&key);
        assert_eq!(
            input,
            format!(r#"{{"e":"AQAB","kty":"RSA","n":"{modulus}"}}"#)
        );
        assert!(modulus.starts_with("0vx7agoebGcQSuuPiLJXZptN9nndrQmbXEps2aiAFbWhM78LhWx4"));
        assert!(modulus.ends_with("csFCur-kEgU8awapJzKnqDKgw"));
        // `alg` and `kid`, which the key has, are no part of it
        assert!(!input.contains("RS256") && !input.contains("2011"));

        // C's own: an `oct` key's is over the key
        let mut oct = Vec::new();
        let symmetric = read(C_OCT, &mut oct).unwrap();
        assert_eq!(
            thumbprint_input(&symmetric),
            r#"{"k":"GawgguFyGrWKav7AX4VKUg","kty":"oct"}"#
        );

        // a private key's is its public key's (RFC 7638 3.2.1)
        let (mut s0, mut s1) = (Vec::new(), Vec::new());
        let private = read(keys_of(A2)[0], &mut s0).unwrap();
        let public = read(keys_of(A1)[0], &mut s1).unwrap();
        assert_eq!(thumbprint_input(&private), thumbprint_input(&public));
        assert_eq!(
            thumbprint_input(&public),
            format!(r#"{{"crv":"P-256","kty":"EC",{}}}"#, &EC[14..])
        );

        // RFC 8037 A.3's input
        let mut okp = Vec::new();
        let ed = read(
            br#"{"kty":"OKP","crv":"Ed25519","x":"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"}"#,
            &mut okp,
        )
        .unwrap();
        assert_eq!(
            thumbprint_input(&ed),
            r#"{"crv":"Ed25519","kty":"OKP","x":"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"}"#
        );
    }

    #[test]
    fn a_symmetric_key_has_no_public_export() {
        // C-633: and nothing is written
        let mut store = Vec::new();
        let key = read(C_OCT, &mut store).unwrap();
        let mut out = [b'x'; 512];
        assert_eq!(key.write(Part::Public, &mut out), Err(Error::Symmetric));
        assert!(out.iter().all(|b| *b == b'x'));
        assert_eq!(key.public(), Err(Error::Symmetric));
        assert_eq!(
            written(&key, Part::Private),
            r#"{"alg":"A128KW","k":"GawgguFyGrWKav7AX4VKUg","kid":"oct-1","kty":"oct"}"#
        );
    }

    #[test]
    fn an_rsa_numbers_leading_zeros_are_no_part_of_it() {
        // C's test_jwk_rsa_leading_zeros: the RFC 7638 key with a zero put
        // before its modulus is the same key
        let mut store = Vec::new();
        let key = read(RFC_7638, &mut store).unwrap();
        let Key::RsaPublic(k) = key.key() else {
            panic!()
        };
        let mut padded = vec![0u8];
        padded.extend_from_slice(k.n());
        let mut text = vec![0u8; 400];
        let n = npro_core::base64::url::encode(&padded, &mut text).unwrap();
        let json = format!(
            r#"{{"kty":"RSA","e":"AQAB","n":"{}"}}"#,
            core::str::from_utf8(&text[..n]).unwrap()
        );
        let mut other = Vec::new();
        let same = read(json.as_bytes(), &mut other).unwrap();
        assert_eq!(same.key(), key.key());
        assert_eq!(thumbprint_input(&same), thumbprint_input(&key));
    }

    #[test]
    fn rsa_is_from_2048_bits_to_4096() {
        let number = |bytes: usize| {
            let mut text = vec![0u8; bytes * 2];
            let n = npro_core::base64::url::encode(&vec![0xc5u8; bytes], &mut text).unwrap();
            String::from_utf8(text[..n].to_vec()).unwrap()
        };
        let key = |bytes: usize| format!(r#"{{"kty":"RSA","e":"AQAB","n":"{}"}}"#, number(bytes));
        assert_eq!(refused(&key(128)), Error::Weak);
        assert_eq!(refused(&key(255)), Error::Weak);
        let mut store = Vec::new();
        assert!(read(key(256).as_bytes(), &mut store).is_ok());
        assert!(read(key(512).as_bytes(), &mut store).is_ok());
        // C's cap, which C applies after dropping zeros; here a number
        // written longer is refused as it is read
        assert_eq!(refused(&key(513)), Error::TooLong(Member::N));
    }

    #[test]
    fn a_key_must_have_its_types_members() {
        for (json, why) in [
        (r#"{"k":"AAAA"}"#.to_owned(), Error::Missing(Member::Kty)),
        (r#"{"kty":"oct"}"#.to_owned(), Error::Missing(Member::K)),
        (r#"{"kty":"RSA","e":"AQAB"}"#.to_owned(), Error::Missing(Member::N)),
        (r#"{"kty":"RSA","n":"AQAB"}"#.to_owned(), Error::Missing(Member::E)),
        (r#"{"kty":"EC","x":"AA","y":"AA"}"#.to_owned(), Error::Missing(Member::Crv)),
        (r#"{"kty":"EC","crv":"P-256","y":"AA"}"#.to_owned(), Error::Missing(Member::X)),
        (r#"{"kty":"OKP","crv":"Ed25519"}"#.to_owned(), Error::Missing(Member::X)),
        // a curve of the other kind
        (format!(r#"{{"kty":"OKP",{EC}}}"#), Error::Unsupported(Member::Crv)),
        (
            r#"{"kty":"EC","crv":"X25519","x":"AA","y":"AA"}"#.to_owned(),
            Error::Unsupported(Member::Crv),
        ),
        // a coordinate that is not the curve's length, which C finds
        // when the key is first used
        (
            r#"{"kty":"EC","crv":"P-384","x":"MKBCTNIcKUSDii11ySs3526iDZ8AiTo7Tu6KPAqv7D4","y":"4Etl6SRW2YiLUrN5vfvVHuhp7x8PxltmWWlbbM4IFyM"}"#.to_owned(),
            Error::Key(KeyError::Length),
        ),
        (
            format!(r#"{{"kty":"EC",{EC},"d":"870MB6gfuTJ4HtUnUvYMyJpr5eUZNP4Bk43bVdj3"}}"#),
            Error::Key(KeyError::Length),
        ),
        (r#"{"kty":"OKP","crv":"Ed25519","x":"AAAA"}"#.to_owned(), Error::Key(KeyError::Length)),
        // nothing in a member
        (r#"{"kty":"oct","k":""}"#.to_owned(), Error::Key(KeyError::Empty)),
    ] {
        assert_eq!(refused(&json), why, "{json}");
    }
    }

    #[test]
    fn an_rsa_private_key_has_all_of_its_crt_terms_or_none() {
        let mut store = Vec::new();
        let whole = read(C1, &mut store).unwrap();
        let Key::RsaPrivate(k) = whole.key() else {
            panic!()
        };
        let crt = k.crt().unwrap();
        let b64 = |bytes: &[u8]| {
            let mut text = vec![0u8; 400];
            let n = npro_core::base64::url::encode(bytes, &mut text).unwrap();
            String::from_utf8(text[..n].to_vec()).unwrap()
        };
        let with = |members: &[(&str, &[u8])]| {
            let mut json = format!(r#"{{"kty":"RSA","e":"AQAB","n":"{}""#, b64(k.public().n()));
            for (name, bytes) in members {
                write!(json, r#","{name}":"{}""#, b64(bytes)).unwrap();
            }
            json.push('}');
            json
        };
        let all: [(&str, &[u8]); 6] = [
            ("d", k.d()),
            ("p", crt.p()),
            ("q", crt.q()),
            ("dp", crt.dp()),
            ("dq", crt.dq()),
            ("qi", crt.qi()),
        ];
        let mut other = Vec::new();
        assert_eq!(
            read(with(&all).as_bytes(), &mut other).unwrap().key(),
            whole.key()
        );

        // `d` alone is a key (RFC 7518 6.3.2), though C refuses it
        let alone = with(&all[..1]);
        let bare = read(alone.as_bytes(), &mut other).unwrap();
        assert!(matches!(bare.key(), Key::RsaPrivate(d) if d.crt().is_none()));
        assert_eq!(written(&bare, Part::Private).matches("\":").count(), 4);

        // any of the five without the rest is not: C takes d, p, q
        for (leave, missing) in [
            (1, Member::P),
            (2, Member::Q),
            (3, Member::Dp),
            (4, Member::Dq),
            (5, Member::Qi),
        ] {
            let some: Vec<_> = all
                .iter()
                .enumerate()
                .filter(|(n, _)| *n != leave)
                .map(|(_, m)| *m)
                .collect();
            assert_eq!(refused(&with(&some)), Error::Missing(missing));
        }
        assert_eq!(refused(&with(&all[..3])), Error::Missing(Member::Dp));
        // and none of them without `d`
        assert_eq!(refused(&with(&all[1..])), Error::Missing(Member::D));
        assert_eq!(refused(&with(&all[4..5])), Error::Missing(Member::D));
        // more than two primes
        let multi = with(&all).replace(
            r#""kty":"RSA""#,
            r#""kty":"RSA","oth":[{"r":"AQ","d":"AQ","t":"AQ"}]"#,
        );
        assert_eq!(refused(&multi), Error::Unsupported(Member::Oth));
    }

    #[test]
    fn members_not_known_are_ignored_whatever_they_are() {
        // RFC 7517 4, and C-634: the member after is still itself
        for ext in [
            r#""ext":"Zm9v""#,
            r#""ext":1"#,
            r#""ext":true"#,
            r#""ext":null"#,
            r#""ext":{"x":"Zm9v","y":[1,{"d":"AA"}]}"#,
            r#""ext":[]"#,
            r#""ext":{}"#,
            r#""x5c":["MIIB","MIIC"]"#,
            r#""keys":[{"kty":"oct"}]"#,
            r#""x5t#S256":"AA""#,
        ] {
            for json in [
                format!(r#"{{"kty":"EC",{ext},{EC}}}"#),
                format!(r#"{{{ext},"kty":"EC",{EC}}}"#),
                format!(r#"{{"kty":"EC",{EC},{ext}}}"#),
            ] {
                let mut store = Vec::new();
                let key = read(json.as_bytes(), &mut store).unwrap();
                assert_eq!(
                    written(&key, Part::Public),
                    format!(r#"{{"crv":"P-256","kty":"EC",{}}}"#, &EC[14..]),
                    "{json}"
                );
            }
        }
    }

    #[test]
    fn what_is_not_one_object_of_strings_is_refused() {
        for (json, why) in [
            ("", Error::Json(ErrorKind::Incomplete)),
            ("[]", Error::Shape),
            ("\"oct\"", Error::Shape),
            ("17", Error::Shape),
            ("null", Error::Shape),
            (
                r#"{"kty":"oct","k":"AAAA""#,
                Error::Json(ErrorKind::Incomplete),
            ),
            (
                r#"{"kty":"oct","k":"AAAA"}{"#,
                Error::Json(ErrorKind::Unexpected(b'{')),
            ),
            (
                r#"{"kty":"oct","k":"AAAA"} x"#,
                Error::Json(ErrorKind::Unexpected(b'x')),
            ),
            // named twice: C keeps the last
            (
                r#"{"kty":"oct","k":"AAAA","k":"AAAB"}"#,
                Error::Json(ErrorKind::Duplicate),
            ),
            (
                r#"{"kty":"oct","kty":"oct","k":"AAAA"}"#,
                Error::Json(ErrorKind::Duplicate),
            ),
            // not strings: C takes an array of them, and keeps the last
            (r#"{"kty":["oct"],"k":"AAAA"}"#, Error::Type(Member::Kty)),
            (r#"{"kty":"oct","k":["AAAA"]}"#, Error::Type(Member::K)),
            (r#"{"kty":"oct","k":1}"#, Error::Type(Member::K)),
            (r#"{"kty":"oct","k":{"k":"AAAA"}}"#, Error::Type(Member::K)),
            (
                r#"{"kty":"oct","k":"AAAA","kid":7}"#,
                Error::Type(Member::Kid),
            ),
            (
                r#"{"kty":"oct","k":"AAAA","use":null}"#,
                Error::Type(Member::Use),
            ),
            (
                r#"{"kty":"oct","k":"AAAA","alg":false}"#,
                Error::Type(Member::Alg),
            ),
            (
                r#"{"kty":"oct","k":"AAAA","key_ops":"sign verify"}"#,
                Error::Type(Member::KeyOps),
            ),
            (
                r#"{"kty":"oct","k":"AAAA","key_ops":["sign",1]}"#,
                Error::Type(Member::KeyOps),
            ),
            (
                r#"{"kty":"oct","k":"AAAA","key_ops":[["sign"]]}"#,
                Error::Type(Member::KeyOps),
            ),
            // not what npro has
            (
                r#"{"kty":"OCT","k":"AAAA"}"#,
                Error::Unsupported(Member::Kty),
            ),
            (
                r#"{"kty":"AKP","k":"AAAA"}"#,
                Error::Unsupported(Member::Kty),
            ),
            (
                r#"{"kty":"EC","crv":"secp256k1","x":"AA","y":"AA"}"#,
                Error::Unsupported(Member::Crv),
            ),
            (
                r#"{"kty":"oct","k":"AAAA","use":"tls"}"#,
                Error::Unsupported(Member::Use),
            ),
            (
                r#"{"kty":"oct","k":"AAAA","alg":"RSA1_5"}"#,
                Error::Unsupported(Member::Alg),
            ),
            (
                r#"{"kty":"oct","k":"AAAA","key_ops":["sign","sign"]}"#,
                Error::Repeated(Member::KeyOps),
            ),
        ] {
            assert_eq!(refused(json), why, "{json}");
        }
    }

    #[test]
    fn base64url_is_as_jose_writes_it() {
        // each of these C takes
        for k in [
            "GawgguFyGrWKav7AX4VKUg==",
            "Gawg guFyGrWKav7AX4VKUg",
            "GawgguFyGrWKav7AX4VKUg\\n",
            "Gawg+uFyGrWKav7AX4VKUg",
            "Gawg/uFyGrWKav7AX4VKUg",
            "GawgguFyGrWKav7AX4VKUh",
            "GawgguFyGrWKav7AX4VKU",
            "G",
        ] {
            let json = format!(r#"{{"kty":"oct","k":"{k}"}}"#);
            assert_eq!(refused(&json), Error::Encoding(Member::K), "{k}");
        }
        let mut store = Vec::new();
        let key = read(br#"{"kty":"oct","k":"Gawg-uFy_rWKav7AX4VKUg"}"#, &mut store).unwrap();
        assert!(matches!(key.key(), Key::Oct(k) if k.bytes().len() == 16));
    }

    #[test]
    fn a_kid_is_at_most_cs_256_bytes() {
        // F-026
        let key = |len: usize| format!(r#"{{"kty":"oct","k":"AAAA","kid":"{}"}}"#, "B".repeat(len));
        let mut store = Vec::new();
        let kept = read(key(256).as_bytes(), &mut store).unwrap();
        assert_eq!(kept.kid().map(str::len), Some(256));
        assert_eq!(refused(&key(257)), Error::TooLong(Member::Kid));
        assert_eq!(refused(&key(1024)), Error::TooLong(Member::Kid));
        let (short, long) = ("k".repeat(256), "k".repeat(257));
        let jwk = Jwk::new(*kept.key()).unwrap();
        assert!(jwk.with_kid(&short).is_ok());
        assert_eq!(jwk.with_kid(&long), Err(Error::TooLong(Member::Kid)));

        // and is written as JSON, whatever is in it
        let mut escaped = Vec::new();
        let odd = read(
            r#"{"kty":"oct","k":"AAAA","kid":"a\"b\\c\u0001\u00e9\/"}"#.as_bytes(),
            &mut escaped,
        )
        .unwrap();
        assert_eq!(odd.kid(), Some("a\"b\\c\u{1}é/"));
        let text = written(&odd, Part::Private);
        assert_eq!(
            text,
            "{\"k\":\"AAAA\",\"kid\":\"a\\\"b\\\\c\\u0001é/\",\"kty\":\"oct\"}"
        );
        let mut again = Vec::new();
        assert_eq!(read(text.as_bytes(), &mut again), Ok(odd));
    }

    #[test]
    fn what_a_key_says_it_is_for_is_what_it_may_be_used_for() {
        let hs256 = Alg::Signing(Signing::Hs256);
        let dir = Alg::KeyManagement(KeyManagement::Dir);
        let read_with = |meta: &str| {
            let mut store = Vec::new();
            let json = format!(r#"{{"kty":"oct","k":"AAAA"{meta}}}"#);
            let key = read(json.as_bytes(), &mut store).unwrap();
            (key.usage(), key.ops(), key.alg(), {
                let mut answers = Vec::new();
                for op in KeyOp::ALL {
                    for alg in [hs256, dir] {
                        answers.push(key.permits(op, alg));
                    }
                }
                answers
            })
        };
        // a key that says nothing is for anything
        let (.., free) = read_with("");
        assert!(free.iter().all(Result::is_ok));

        let (usage, .., sig) = read_with(r#","use":"sig""#);
        assert_eq!(usage, Some(Use::Sig));
        let use_refused = Err(Error::Refused(Refusal::Use));
        assert_eq!(sig[..4], [Ok(()); 4]);
        assert!(sig[4..].iter().all(|r| *r == use_refused));
        let (.., enc) = read_with(r#","use":"enc""#);
        assert!(enc[..4].iter().all(|r| *r == use_refused));
        assert!(enc[4..].iter().all(Result::is_ok));

        let (_, ops, _, verify) = read_with(r#","key_ops":["verify"]"#);
        assert_eq!(ops, Some(KeyOps::NONE.with(KeyOp::Verify)));
        let ops_refused = Err(Error::Refused(Refusal::KeyOps));
        assert_eq!(verify[..2], [ops_refused; 2]);
        assert_eq!(verify[2..4], [Ok(()); 2]);
        assert!(verify[4..].iter().all(|r| *r == ops_refused));

        // operations it names that npro has not are none it does; with
        // nothing left, it is for nothing
        let (_, unknown, _, none) = read_with(r#","key_ops":["teleport"]"#);
        assert_eq!(unknown, Some(KeyOps::NONE));
        assert!(none.iter().all(|r| *r == ops_refused));
        let (_, no_ops, _, empty) = read_with(r#","key_ops":[]"#);
        assert_eq!(no_ops, Some(KeyOps::NONE));
        assert!(empty.iter().all(|r| *r == ops_refused));

        let (.., alg, held) = read_with(r#","alg":"HS256""#);
        assert_eq!(alg, Some(hs256));
        for (n, answer) in held.iter().enumerate() {
            let want = if n % 2 == 0 {
                Ok(())
            } else {
                Err(Error::Refused(Refusal::Alg))
            };
            assert_eq!(*answer, want);
        }

        // all three: each must agree, and `use` is asked first
        let (.., all) = read_with(r#","use":"sig","key_ops":["sign"],"alg":"HS256""#);
        assert_eq!(all[0], Ok(()));
        assert_eq!(all[1], Err(Error::Refused(Refusal::Alg)));
        assert_eq!(all[2], ops_refused);
        assert_eq!(all[4], use_refused);
    }

    #[test]
    fn every_operation_is_read_and_written_in_rfc_7517s_order() {
        let mut store = Vec::new();
        let json = format!(
            r#"{{"kty":"EC",{EC},{EC_D},"key_ops":["deriveBits","deriveKey","unwrapKey","wrapKey","decrypt","encrypt","verify","sign"]}}"#
        );
        let key = read(json.as_bytes(), &mut store).unwrap();
        let ops = key.ops().unwrap();
        assert_eq!(ops.iter().collect::<Vec<_>>(), KeyOp::ALL);
        assert!(written(&key, Part::Private).contains(
        r#""key_ops":["sign","verify","encrypt","decrypt","wrapKey","unwrapKey","deriveKey","deriveBits"]"#
    ));
        // of them, what the public key does: C keeps `decrypt` and drops
        // `encrypt`
        let public = written(&key, Part::Public);
        assert!(
            public.contains(r#""key_ops":["verify","encrypt","wrapKey"]"#),
            "{public}"
        );
        assert!(!public.contains("\"d\""));
        assert_eq!(key.public().unwrap().ops(), Some(ops.public()));
        assert_eq!(written(&key.public().unwrap(), Part::Private), public);
    }

    #[test]
    fn a_set_gives_each_key_as_its_own_text_wherever_keys_is() {
        let set = br#" {"about": {"keys": [1, 2]}, "n": [ {"keys":[]} ],
        "keys" : [ {"kty":"oct","k":"AAAA","kid":"}{"} ,{"kty":"future","deep":[{"a":{}}]},
        {} ], "after": "keys" } "#;
        let keys = keys_of(set);
        assert_eq!(
            keys,
            [
                &br#"{"kty":"oct","k":"AAAA","kid":"}{"}"#[..],
                br#"{"kty":"future","deep":[{"a":{}}]}"#,
                b"{}"
            ]
        );
        let mut store = Vec::new();
        assert_eq!(read(keys[0], &mut store).unwrap().kid(), Some("}{"));
        // one npro has not is refused by itself
        assert_eq!(
            read(keys[1], &mut store),
            Err(Error::Unsupported(Member::Kty))
        );
        assert_eq!(read(keys[2], &mut store), Err(Error::Missing(Member::Kty)));

        assert_eq!(keys_of(br#"{"keys":[]}"#), [&b""[..]; 0]);
        // one key is a set of it
        assert_eq!(keys_of(C_OCT), [C_OCT]);
        assert_eq!(keys_of(b"{}"), [b"{}"]);
        // as its object alone, like a set's: what the fuzzer found given
        // with the white space around it
        assert_eq!(keys_of(b" \t\r\n{ } \n\n"), [b"{ }"]);
    }

    #[test]
    fn a_set_that_is_not_one_is_refused() {
        let try_set = |json: &[u8]| -> Result<Vec<Vec<u8>>, Error> {
            let mut scratch = Scratch::new();
            Keys::new(json, scratch.storage())?
                .map(|key| key.map(<[u8]>::to_vec))
                .collect()
        };
        for (json, why) in [
            (&b"[]"[..], Error::Shape),
            (b"7", Error::Shape),
            (b"", Error::Json(ErrorKind::Incomplete)),
            (
                br#"{"keys":[{"kty":"oct"}"#,
                Error::Json(ErrorKind::Incomplete),
            ),
            (
                br#"{"keys":[],"keys":[]}"#,
                Error::Json(ErrorKind::Duplicate),
            ),
            (br#"{"keys":{"kty":"oct"}}"#, Error::Type(Member::Keys)),
            (br#"{"keys":"oct"}"#, Error::Type(Member::Keys)),
            (
                br#"{"keys":[{"kty":"oct","k":"AAAA"},7]}"#,
                Error::Type(Member::Keys),
            ),
            (br#"{"keys":[[{"kty":"oct"}]]}"#, Error::Type(Member::Keys)),
        ] {
            assert_eq!(try_set(json), Err(why), "{}", String::from_utf8_lossy(json));
        }
    }

    #[test]
    fn a_set_ends_once_and_an_error_ends_it() {
        let mut scratch = Scratch::new();
        let mut keys = Keys::new(br#"{"keys":[{"a":1},"no",{"b":2}]}"#, scratch.storage()).unwrap();
        assert_eq!(keys.next(), Some(Ok(&br#"{"a":1}"#[..])));
        assert_eq!(keys.next(), Some(Err(Error::Type(Member::Keys))));
        assert_eq!(keys.next(), None);
        assert_eq!(keys.next(), None);
    }

    #[test]
    fn what_went_through_the_scratch_is_wiped() {
        let mut scratch = Scratch::new();
        let mut store = vec![0xeeu8; jwk::STORE_MAX];
        Jwk::from_json(C1, &mut store, scratch.storage()).unwrap();
        assert!(scratch.token.iter().all(|b| *b == 0));

        // a set's, when it is done with
        scratch.token.fill(0xee);
        let keys = Keys::new(A2, scratch.storage()).unwrap();
        assert_eq!(keys.count(), 2);
        assert!(scratch.token.iter().all(|b| *b == 0));

        // and what was kept of a key that turned out not to be one
        let json = format!(r#"{{"kty":"EC",{EC},{EC_D},"use":"neither"}}"#);
        let mut kept = vec![0xeeu8; 200];
        assert_eq!(
            Jwk::from_json(json.as_bytes(), &mut kept, scratch.storage()),
            Err(Error::Unsupported(Member::Use))
        );
        assert_eq!(kept[..96], [0u8; 96]);
        assert_eq!(kept[96..], [0xee; 104]);
        let no_curve = format!(r#"{{"kty":"EC",{},{EC_D}}}"#, &EC[14..]);
        assert_eq!(
            Jwk::from_json(no_curve.as_bytes(), &mut kept, scratch.storage()),
            Err(Error::Missing(Member::Crv))
        );
        assert_eq!(kept[..96], [0u8; 96]);
    }

    #[test]
    fn a_store_too_small_is_refused_and_one_just_big_enough_is_not() {
        let json = format!(r#"{{"kty":"EC","kid":"abc",{EC},{EC_D}}}"#);
        let mut scratch = Scratch::new();
        for len in 0..99 {
            let mut store = vec![0xeeu8; len];
            assert_eq!(
                Jwk::from_json(json.as_bytes(), &mut store, scratch.storage()),
                Err(Error::BufferTooSmall),
                "{len}"
            );
            assert!(store.iter().all(|b| *b == 0 || *b == 0xee));
        }
        let mut store = vec![0xeeu8; 99];
        let key = Jwk::from_json(json.as_bytes(), &mut store, scratch.storage()).unwrap();
        assert_eq!(key.kid(), Some("abc"));
    }

    #[test]
    fn writing_uses_what_it_says_and_refuses_less() {
        // C's F-026 export test: every size short of enough is refused, and
        // nothing past the buffer is touched
        let json = format!(
            r#"{{"kty":"oct","k":"GawgguFyGrWKav7AX4VKUg","key_ops":["sign","verify","encrypt","decrypt"],"kid":"{}"}}"#,
            "B".repeat(200)
        );
        let mut store = Vec::new();
        let key = read(json.as_bytes(), &mut store).unwrap();
        let whole = written(&key, Part::Private);
        let n = whole.len();
        for len in 0..=n + 8 {
            let mut out = vec![0xa5u8; n + 16];
            let got = key.write(Part::Private, &mut out[..len]);
            if len < n {
                assert_eq!(got, Err(Error::BufferTooSmall), "{len}");
                // and no half of a secret is left
                assert!(out[..len].iter().all(|b| *b == 0 || *b == 0xa5), "{len}");
            } else {
                assert_eq!(got, Ok(n));
                assert_eq!(&out[..n], whole.as_bytes());
            }
            assert!(out[len.max(n)..].iter().all(|b| *b == 0xa5));
            assert!(out[len..].iter().all(|b| *b == 0xa5));
        }
    }

    #[test]
    fn a_key_is_made_only_by_a_library_that_makes_them() {
        let unsupported = |op| Err(Error::Crypto(CryptoError::Unsupported(op)));
        let mut store = vec![0xeeu8; 4096];
        for (kind, len, why) in [
            (Kind::Oct(32), 32, unsupported(Op::Random)),
            (
                Kind::Rsa(2048),
                store.len(),
                unsupported(Op::RsaGenerate(2048)),
            ),
            (
                Kind::Ec(Curve::P384),
                144,
                unsupported(Op::EcGenerate(Curve::P384)),
            ),
            (
                Kind::Okp(OkpCurve::Ed25519),
                64,
                unsupported(Op::OkpGenerate(OkpCurve::Ed25519)),
            ),
            (Kind::Oct(0), 0, Err(Error::Key(KeyError::Empty))),
            (Kind::Oct(513), 513, Err(Error::TooLong(Member::K))),
            (Kind::Rsa(2047), store.len(), Err(Error::Weak)),
            (Kind::Rsa(4097), store.len(), Err(Error::TooLong(Member::N))),
        ] {
            assert!(kind.store_len() <= len, "{kind:?}");
            assert_eq!(
                Jwk::generate(&NoCrypto, kind, &mut store[..len]),
                why,
                "{kind:?}"
            );
        }
        assert_eq!(
            Jwk::generate(&NoCrypto, Kind::Ec(Curve::P256), &mut store[..95]),
            Err(Error::BufferTooSmall)
        );
    }

    /// What C's `lws-crypto-jwk` wrote: the private key, and the public.
    const C_MADE: [(&str, &[u8], &[u8]); 5] = [
        (
            "rsa-2048",
            include_bytes!("keys/c/rsa-2048.private.json"),
            include_bytes!("keys/c/rsa-2048.public.json"),
        ),
        (
            "rsa-4096",
            include_bytes!("keys/c/rsa-4096.private.json"),
            include_bytes!("keys/c/rsa-4096.public.json"),
        ),
        (
            "ec-p256",
            include_bytes!("keys/c/ec-p256.private.json"),
            include_bytes!("keys/c/ec-p256.public.json"),
        ),
        (
            "ec-p384",
            include_bytes!("keys/c/ec-p384.private.json"),
            include_bytes!("keys/c/ec-p384.public.json"),
        ),
        (
            "ec-p521",
            include_bytes!("keys/c/ec-p521.private.json"),
            include_bytes!("keys/c/ec-p521.public.json"),
        ),
    ];
    const C_MADE_OCT: &[u8] = include_bytes!("keys/c/oct-256.private.json");

    #[test]
    fn a_key_c_made_is_read_and_written_back_byte_for_byte() {
        for (name, private, _) in C_MADE {
            let mut store = Vec::new();
            let key = read(private, &mut store).unwrap();
            assert!(key.key().is_secret(), "{name}");
            assert_eq!(written(&key, Part::Private).as_bytes(), private, "{name}");
        }
        let mut store = Vec::new();
        let oct = read(C_MADE_OCT, &mut store).unwrap();
        assert_eq!(oct.kid(), Some("quote \" and \\ back"));
        assert_eq!(oct.alg(), Some(Alg::Signing(Signing::Hs256)));
        assert_eq!(written(&oct, Part::Private).as_bytes(), C_MADE_OCT);
    }

    #[test]
    fn the_public_key_of_one_c_made_is_cs_but_for_what_npro_keeps() {
        for (name, private, public) in C_MADE {
            let (mut s0, mut s1) = (Vec::new(), Vec::new());
            let key = read(private, &mut s0).unwrap();
            let theirs = read(public, &mut s1).unwrap();
            // the same key, whatever is said of it
            assert_eq!(key.key().public(), Ok(*theirs.key()), "{name}");
            assert_eq!(
                (key.kid(), key.alg()),
                (theirs.kid(), theirs.alg()),
                "{name}"
            );

            let ours = written(&key, Part::Public);
            let c = core::str::from_utf8(public).unwrap();
            match name {
                // C drops `use` from a public key; a verifier is who it
                // is for
                "rsa-2048" => assert_eq!(ours.replace(r#","use":"sig""#, ""), c),
                "ec-p384" => assert_eq!(ours.replace(r#","use":"enc""#, ""), c),
                // C keeps `decrypt` and drops `encrypt`
                "ec-p521" => {
                    assert!(c.contains(r#""key_ops":["verify","decrypt"]"#));
                    assert_eq!(
                        ours.replace(r#"["verify","encrypt"]"#, r#"["verify","decrypt"]"#),
                        c
                    );
                }
                // and where neither is said, the same bytes
                _ => assert_eq!(ours, c, "{name}"),
            }
        }
    }

    #[test]
    fn a_coordinate_keeps_its_leading_zeros_as_c_writes_them() {
        // on P-521 the first byte is 0 or 1: an x beginning 00 is still
        // 66 bytes, where an RSA number's zeros are no part of it
        let (_, private, _) = C_MADE[4];
        let mut store = Vec::new();
        let key = read(private, &mut store).unwrap();
        let Key::EcPrivate(k) = key.key() else {
            panic!()
        };
        assert_eq!(k.public().curve(), Curve::P521);
        assert_eq!((k.public().x().len(), k.d().len()), (66, 66));
        assert_eq!(k.public().x()[0], 0);
    }

    #[test]
    fn every_error_says_what_it_is() {
        for (e, text) in [
            (Error::Missing(Member::Kty), "\"kty\" is missing"),
            (
                Error::Type(Member::KeyOps),
                "\"key_ops\" is not the type it must be",
            ),
            (
                Error::Json(ErrorKind::Duplicate),
                "not JSON: a member is named twice",
            ),
            (
                Error::Refused(Refusal::Use),
                "the key's \"use\" is for something else",
            ),
            (Error::Symmetric, "a symmetric key has no public part"),
        ] {
            assert_eq!(e.to_string(), text);
        }
        assert_eq!(Error::from(KeyError::Length), Error::Key(KeyError::Length));
        assert_eq!(
            Error::from(CryptoError::BufferTooSmall),
            Error::BufferTooSmall
        );
        assert_eq!(
            Error::from(CryptoError::Failed),
            Error::Crypto(CryptoError::Failed)
        );
    }
}
