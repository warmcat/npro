//! JWSs and JWTs taken apart, read and refused, with no crypto library:
//! C's tests of the same (api-test-jose/jws.c) where they need none,
//! and what C takes that npro refuses.
//!
//! The tokens in `jws/` are RFC 7515's worked examples as C's test has
//! them, and what C's `lws-crypto-jws` signed (`jws/c/`).  Whether a
//! signature verifies needs a library: that is npro-test's suite
//! (`npro_test::jose`), over the same files.

// held to clippy's rules for tests
#[cfg(test)]
mod jws {
    use npro_core::base64::url;
    use npro_gencrypto::{Error as CryptoError, NoCrypto};
    use npro_jose::jwa::{Alg, Signing};
    use npro_jose::jwk::{self, Jwk, Key, Oct, Use};
    use npro_jose::jws::{self, Algs, Compact, Header, Signer, Verifier};
    use npro_jose::jwt::{self, AUD_MAX, CLAIM_MAX, Claims, Expect, NumericDate};
    use npro_jose::{Error, Member, Refusal};
    use npro_json::{ErrorKind, Storage};

    const A1: &[u8] = include_bytes!("jws/rfc7515-a1.jws");
    const A1_KEY: &[u8] = include_bytes!("jws/rfc7515-a1.key.json");
    const A2: &[u8] = include_bytes!("jws/rfc7515-a2.jws");
    const A2_KEY: &[u8] = include_bytes!("jws/rfc7515-a2.key.json");
    const A2_KEY_NO_CRT: &[u8] = include_bytes!("jws/rfc7515-a2.key-no-crt.json");
    const A3_KEY: &[u8] = include_bytes!("jws/rfc7515-a3.key.json");
    const A5: &[u8] = include_bytes!("jws/rfc7515-a5.jws");
    const C_ES256: &[u8] = include_bytes!("jws/c/es256.jws");
    const C_FLATTENED: &[u8] = include_bytes!("jws/c/es256.flattened.json");

    struct Scratch {
        token: Vec<u8>,
        names: Vec<u8>,
    }

    impl Scratch {
        fn new() -> Self {
            Self {
                // as long as the longest header there may be
                token: vec![0xee; jws::PROTECTED_MAX],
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

    fn key<'a>(json: &[u8], store: &'a mut Vec<u8>) -> Result<Jwk<'a>, Error> {
        store.clear();
        store.resize(jwk::STORE_MAX, 0);
        Jwk::from_json(json, store, Scratch::new().storage())
    }

    fn b64(bytes: &[u8]) -> String {
        let mut text = vec![0u8; url::encoded_len(bytes.len()).unwrap()];
        url::encode(bytes, &mut text).unwrap();
        String::from_utf8(text).unwrap()
    }

    /// A token whose header is `json`.
    fn with_header(json: &str) -> String {
        format!("{}.e30.AQ", b64(json.as_bytes()))
    }

    /// What the header `json` is read as: the algorithm, kid, typ, cty.
    type Said = (Signing, Option<String>, Option<String>, Option<String>);

    fn header_of(token: &[u8]) -> Result<Said, Error> {
        let mut store = [0u8; 600];
        let (alg, h) = Compact::parse(token)?.header(&mut store, Scratch::new().storage())?;
        let own = |s: Option<&str>| s.map(String::from);
        Ok((alg, own(h.kid()), own(h.typ()), own(h.cty())))
    }

    fn header(json: &str) -> Result<Said, Error> {
        header_of(with_header(json).as_bytes())
    }

    #[test]
    fn a_compact_jws_is_three_parts_and_signed() {
        let jws = Compact::parse(A1).unwrap();
        assert_eq!(jws.as_bytes(), A1);
        assert_eq!(jws.payload_len(), Some(70));
        // an empty payload is one
        assert_eq!(Compact::parse(b"e30..AQ").unwrap().payload_len(), Some(0));

        // C's test_jws_b64_map: cut to two, and with a fourth
        for not_three in [&b""[..], b"e30", b"e30.e30", b"e30.e30.AQ.x", b"a.b.c.d.e"] {
            assert_eq!(
                Compact::parse(not_three),
                Err(Error::Shape),
                "{not_three:?}"
            );
        }
        // which C's `_b64_map` variant takes when the fourth is empty
        assert_eq!(Compact::parse(b"e30.e30.AQ."), Err(Error::Shape));
        assert_eq!(
            Compact::parse(b".e30.AQ"),
            Err(Error::Missing(Member::Protected))
        );
        // RFC 7515 A.5, `none`, as it is sent: nothing signed it
        assert_eq!(Compact::parse(A5), Err(Error::Missing(Member::Signature)));
    }

    #[test]
    fn a_header_says_its_algorithm_and_what_a_key_is_found_by() {
        // A.1's, which has a line break in it
        assert_eq!(
            header_of(A1),
            Ok((Signing::Hs256, None, Some("JWT".into()), None))
        );
        assert_eq!(header_of(A2), Ok((Signing::Rs256, None, None, None)));
        assert_eq!(header_of(C_ES256), Ok((Signing::Es256, None, None, None)));
        assert_eq!(
            header(r#"{"cty":"a/b","kid":"k \" 1","alg":"PS384","typ":"at+jwt"}"#),
            Ok((
                Signing::Ps384,
                Some("k \" 1".into()),
                Some("at+jwt".into()),
                Some("a/b".into())
            ))
        );
        for alg in Signing::ALL {
            let said = header(&format!(r#"{{"alg":"{alg}"}}"#)).unwrap();
            assert_eq!(said.0, alg);
        }
    }

    #[test]
    fn a_header_with_no_algorithm_npro_does_is_refused() {
        // C's no_alg_jwt, which it once followed a null pointer for
        assert_eq!(
            header_of(b"eyJ0eXAiOiJKV1QifQ.e30.AQ"),
            Err(Error::Missing(Member::Alg))
        );
        assert_eq!(header("{}"), Err(Error::Missing(Member::Alg)));
        // `none`, which C reads and refuses to verify; a JWE's; another
        // case
        for name in ["none", "RSA-OAEP", "dir", "hs256", "HS257", ""] {
            assert_eq!(
                header(&format!(r#"{{"alg":"{name}"}}"#)),
                Err(Error::Unsupported(Member::Alg)),
                "{name}"
            );
        }
        for not_a_string in ["5", "null", "true", r#"["HS256"]"#, r#"{"a":"HS256"}"#] {
            assert_eq!(
                header(&format!(r#"{{"alg":{not_a_string}}}"#)),
                Err(Error::Type(Member::Alg)),
                "{not_a_string}"
            );
        }
        // named twice: in C the last wins
        assert!(matches!(
            header(r#"{"alg":"HS256","alg":"RS256"}"#),
            Err(Error::Json(_))
        ));
    }

    #[test]
    fn what_must_be_understood_and_is_not_is_refused() {
        for (json, m) in [
            (r#"{"alg":"HS256","crit":["exp"],"exp":1}"#, Member::Crit),
            (r#"{"alg":"HS256","crit":[]}"#, Member::Crit),
            (r#"{"crit":"b64","alg":"HS256"}"#, Member::Crit),
            // RFC 7797's, which C passes over when `crit` is not there
            (r#"{"alg":"HS256","b64":false}"#, Member::B64),
            (r#"{"alg":"HS256","zip":"DEF"}"#, Member::Zip),
        ] {
            assert_eq!(header(json), Err(Error::Unsupported(m)), "{json}");
        }
        assert_eq!(
            header(r#"{"alg":"HS256","b64":true}"#).unwrap().0,
            Signing::Hs256
        );
        assert_eq!(
            header(r#"{"alg":"HS256","b64":"false"}"#),
            Err(Error::Type(Member::B64))
        );
    }

    #[test]
    fn what_a_header_has_that_npro_does_not_read_is_passed_over() {
        // C-634's three headers: a key with a member no one knows
        for unknown in [r#""ext":"Zm9v""#, r#""ext":1"#, r#""ext":{"x":"Zm9v"}"#] {
            let json = format!(
                r#"{{"alg":"ES256","jwk":{{"kty":"EC","crv":"P-256","x":"AA",{unknown},"y":"AA"}}}}"#
            );
            assert_eq!(
                header(&json),
                Ok((Signing::Es256, None, None, None)),
                "{json}"
            );
        }
        // and a key in a header is not a key to verify by, whatever it
        // is: its `alg` and `kid` are not the header's
        assert_eq!(
            header(
                r#"{"jwk":{"alg":"HS256","kid":"theirs"},"x5c":["AA",["BB"]],"jku":"https://e/",
                    "epk":{"a":[{"b":[1,2,{"kid":"deep"}]}]},"alg":"RS256","kid":"mine","x":null}"#
            ),
            Ok((Signing::Rs256, Some("mine".into()), None, None))
        );
    }

    #[test]
    fn a_header_that_is_not_one_object_in_base64url_is_refused() {
        let enc = Err(Error::Encoding(Member::Protected));
        // padding, the other alphabet, white space, a lone character: C
        // takes each
        assert_eq!(header_of(b"e30=.e30.AQ"), enc);
        assert_eq!(header_of(b"e30\n.e30.AQ"), enc);
        assert_eq!(header_of(b"eyJhIjoiPz8/In0.e30.AQ"), enc);
        assert_eq!(header_of(b"e30AB.e30.AQ"), enc);
        assert_eq!(
            header_of(b"e31.e30.AQ"),
            enc,
            "spare bits that are not zero"
        );

        assert_eq!(header(r#"["alg","HS256"]"#), Err(Error::Shape));
        assert_eq!(header(r#""HS256""#), Err(Error::Shape));
        // something after it, which C takes
        assert!(matches!(header(r#"{"alg":"HS256"}x"#), Err(Error::Json(_))));
        assert!(matches!(
            header(r#"{"alg":"HS256"}{}"#),
            Err(Error::Json(_) | Error::Shape)
        ));
        assert_eq!(
            header(r#"{"alg":"HS256""#),
            Err(Error::Json(ErrorKind::Incomplete))
        );
    }

    #[test]
    fn a_header_is_held_to_its_limits() {
        let ok = |kid: usize, typ: usize| {
            header(&format!(
                r#"{{"alg":"HS256","kid":"{}","typ":"{}"}}"#,
                "k".repeat(kid),
                "t".repeat(typ)
            ))
        };
        let said = ok(jwk::KID_MAX, jws::TYPE_MAX).unwrap();
        assert_eq!(said.1.unwrap().len(), jwk::KID_MAX);
        assert_eq!(ok(jwk::KID_MAX + 1, 1), Err(Error::TooLong(Member::Kid)));
        assert_eq!(ok(1, jws::TYPE_MAX + 1), Err(Error::TooLong(Member::Typ)));

        // the text of it
        let pad = |n: usize| format!(r#"{{"alg":"HS256","x":"{}"}}"#, "x".repeat(n));
        let most = pad(jws::PROTECTED_MAX / 4 * 3 - 22);
        let token = with_header(&most);
        assert_eq!(token.find('.'), Some(jws::PROTECTED_MAX));
        assert_eq!(header_of(token.as_bytes()).unwrap().0, Signing::Hs256);
        assert_eq!(
            header(&pad(jws::PROTECTED_MAX / 4 * 3 - 21)),
            Err(Error::TooLong(Member::Protected))
        );

        // and the store it is given
        let jws = Compact::parse(A1).unwrap();
        let mut scratch = Scratch::new();
        assert_eq!(
            jws.header(&mut [0u8; 2], scratch.storage()).map(|_| ()),
            Err(Error::BufferTooSmall)
        );
        let mut exact = [0u8; 3];
        let (_, h) = jws.header(&mut exact, scratch.storage()).unwrap();
        assert_eq!(h.typ(), Some("JWT"));
    }

    #[test]
    fn a_key_is_for_the_algorithms_of_its_own_type() {
        use Signing::{Es256, Hs256, Hs384, Hs512, Ps256, Ps384, Ps512, Rs256, Rs384, Rs512};
        let (mut s0, mut s1, mut s2) = (Vec::new(), Vec::new(), Vec::new());
        let (oct, rsa, ec) = (
            key(A1_KEY, &mut s0).unwrap(),
            key(A2_KEY, &mut s1).unwrap(),
            key(A3_KEY, &mut s2).unwrap(),
        );
        // A.1's key is 64 bytes
        assert_eq!(jws::algs_of(oct.key()), Algs::of(&[Hs256, Hs384, Hs512]));
        assert_eq!(
            jws::algs_of(rsa.key()),
            Algs::of(&[Rs256, Rs384, Rs512, Ps256, Ps384, Ps512])
        );
        assert_eq!(jws::algs_of(ec.key()), Algs::of(&[Es256]));
        assert_eq!(
            jws::algs_of(&rsa.key().public().unwrap()),
            jws::algs_of(rsa.key())
        );
        // RFC 7518 3.2: a key as long as the hash, or longer
        for (len, algs) in [
            (31, Algs::NONE),
            (32, Algs::of(&[Hs256])),
            (48, Algs::of(&[Hs256, Hs384])),
        ] {
            let bytes = vec![7u8; len];
            assert_eq!(jws::algs_of(&Key::Oct(Oct::new(&bytes).unwrap())), algs);
        }

        // so a verifier accepts what was asked that the key does
        let c = &NoCrypto;
        let v = Verifier::new(c, &oct, Algs::ALL).unwrap();
        assert_eq!(v.accepts(), Algs::of(&[Hs256, Hs384, Hs512]));
        let only = Verifier::new(c, &oct, Algs::of(&[Hs384, Rs256])).unwrap();
        assert_eq!(only.accepts(), Algs::of(&[Hs384]));
        // and there is none of a key for what its type does not: an RSA
        // public key is never an HMAC's secret
        let public = rsa.public().unwrap();
        for (k, accept) in [
            (&public, Algs::of(&[Hs256, Hs384, Hs512, Es256])),
            (&oct, Algs::of(&[Rs256, Es256])),
            (
                &ec,
                Algs::of(&[Hs256, Rs256, Signing::Es384, Signing::EdDsa]),
            ),
            (&oct, Algs::NONE),
        ] {
            assert_eq!(
                Verifier::new(c, k, accept).map(|_| ()),
                Err(Error::Algorithm)
            );
        }
        assert_eq!(
            Signer::new(c, &oct, Rs256).map(|_| ()),
            Err(Error::Algorithm)
        );
        let short = [7u8; 16];
        let weak = Jwk::new(Key::Oct(Oct::new(&short).unwrap())).unwrap();
        assert_eq!(
            Signer::new(c, &weak, Hs256).map(|_| ()),
            Err(Error::Algorithm)
        );

        // what is accepted is checked before the library is asked
        assert_eq!(v.check(c, Rs256, b"a.b", &[0; 32]), Err(Error::Algorithm));
        assert!(matches!(
            v.check(c, Hs256, b"a.b", &[0; 32]),
            Err(Error::Crypto(CryptoError::Unsupported(_)))
        ));
        let signer = Signer::new(c, &oct, Hs512).unwrap();
        assert_eq!((signer.alg(), signer.signature_len()), (Hs512, 64));
    }

    #[test]
    fn a_key_is_held_to_what_it_says_it_is_for() {
        let c = &NoCrypto;
        let mut store = Vec::new();
        let oct = key(A1_KEY, &mut store).unwrap();
        let hs = Algs::of(&[Signing::Hs256, Signing::Hs384]);

        let for_enc = oct.with_use(Use::Enc);
        assert_eq!(
            Verifier::new(c, &for_enc, hs).map(|_| ()),
            Err(Error::Refused(Refusal::Use))
        );
        assert_eq!(
            Signer::new(c, &for_enc, Signing::Hs256).map(|_| ()),
            Err(Error::Refused(Refusal::Use))
        );

        let verify_only = oct.with_ops(jwk::KeyOps::NONE.with(jwk::KeyOp::Verify));
        assert!(Verifier::new(c, &verify_only, hs).is_ok());
        assert_eq!(
            Signer::new(c, &verify_only, Signing::Hs256).map(|_| ()),
            Err(Error::Refused(Refusal::KeyOps))
        );

        // a key with an `alg` is for that one, of those asked
        let hs384 = oct.with_alg(Alg::Signing(Signing::Hs384));
        assert_eq!(
            Verifier::new(c, &hs384, hs).unwrap().accepts(),
            Algs::of(&[Signing::Hs384])
        );
        assert_eq!(
            Verifier::new(c, &hs384, Algs::of(&[Signing::Hs256])).map(|_| ()),
            Err(Error::Refused(Refusal::Alg))
        );
        assert_eq!(
            Signer::new(c, &hs384, Signing::Hs512).map(|_| ()),
            Err(Error::Refused(Refusal::Alg))
        );
    }

    #[test]
    fn cs_key_with_two_primes_and_no_more_is_not_read() {
        // C's test_jws_RS256_no_crt signs with d, p and q; npro reads an
        // RSA key with all of its CRT terms or none (docs/crypto.md)
        let mut store = Vec::new();
        assert_eq!(
            key(A2_KEY_NO_CRT, &mut store).map(|_| ()),
            Err(Error::Missing(Member::Dp))
        );
    }

    #[test]
    fn a_signature_that_is_not_base64url_is_no_signature() {
        let c = &NoCrypto;
        let mut store = Vec::new();
        let oct = key(A1_KEY, &mut store).unwrap();
        let v = Verifier::new(c, &oct, Algs::ALL).unwrap();
        let mut out = [0u8; 256];
        // padding, the other alphabet, white space after it (which C's
        // tool is given by `echo`), spare bits
        for token in [
            &b"e30.e30.AQ=="[..],
            b"e30.e30.A+A",
            b"e30.e30.AQ\n",
            b"e30.e30.AR",
            b"e30.e30.A",
        ] {
            let jws = Compact::parse(token).unwrap();
            assert_eq!(
                jws.verify(c, &v, Signing::Hs256, &mut out),
                Err(Error::Signature),
                "{token:?}"
            );
        }
        // room for the signature is asked before the library is
        let jws = Compact::parse(A1).unwrap();
        assert_eq!(
            jws.verify(c, &v, Signing::Hs256, &mut [0u8; 31]),
            Err(Error::BufferTooSmall)
        );
        // and with no library nothing verifies
        assert!(matches!(
            jws.verify(c, &v, Signing::Hs256, &mut out),
            Err(Error::Crypto(CryptoError::Unsupported(_)))
        ));
        assert!(matches!(
            jwt::validate(
                c,
                &v,
                A1,
                &Expect::at(NumericDate::new(0)),
                &mut out,
                Scratch::new().storage()
            ),
            Err(Error::Crypto(CryptoError::Unsupported(_)))
        ));
    }

    fn compact_of(json: &[u8]) -> Result<Vec<u8>, Error> {
        let mut out = vec![0u8; json.len()];
        let mut scratch = Scratch::new();
        Compact::from_flattened(json, &mut out, scratch.storage()).map(|j| j.as_bytes().to_vec())
    }

    #[test]
    fn flattened_json_is_the_compact_form_in_any_order() {
        // what C wrote: the same header and payload as its compact one,
        // under another signature
        let from_c = compact_of(C_FLATTENED).unwrap();
        let dot = C_ES256.iter().rposition(|b| *b == b'.').unwrap();
        assert_eq!(from_c[..dot], C_ES256[..dot]);
        assert_eq!(from_c.len(), C_ES256.len());

        let members = [
            r#""protected":"eyJhbGciOiJFUzI1NiJ9""#,
            r#""payload":"UGF5bG9hZA""#,
            r#""signature":"c2ln""#,
        ];
        for order in [
            [0, 1, 2],
            [0, 2, 1],
            [1, 0, 2],
            [1, 2, 0],
            [2, 0, 1],
            [2, 1, 0],
        ] {
            let json = format!(
                r#"{{"a":[{{}}],{},"header":{{"alg":"none","kid":"x"}},{} , {}}}"#,
                members[order[0]], members[order[1]], members[order[2]]
            );
            assert_eq!(
                compact_of(json.as_bytes()).unwrap(),
                b"eyJhbGciOiJFUzI1NiJ9.UGF5bG9hZA.c2ln",
                "{json}"
            );
        }
        // the unprotected header's `alg` is not the header's
        let mut out = [0u8; 256];
        let mut scratch = Scratch::new();
        let json = format!(
            r#"{{"header":{{"alg":"HS256"}},{},{},{}}}"#,
            members[0], members[1], members[2]
        );
        let jws = Compact::from_flattened(json.as_bytes(), &mut out, scratch.storage()).unwrap();
        let mut store = [0u8; 64];
        assert_eq!(
            jws.header(&mut store, scratch.storage()).unwrap().0,
            Signing::Es256
        );

        // and back
        let mut text = [0u8; 256];
        let n = jws.write_flattened(&mut text).unwrap();
        assert_eq!(
            core::str::from_utf8(&text[..n]).unwrap(),
            r#"{"payload":"UGF5bG9hZA","protected":"eyJhbGciOiJFUzI1NiJ9","signature":"c2ln"}"#
        );
        assert_eq!(compact_of(&text[..n]).unwrap(), jws.as_bytes());
        assert_eq!(
            jws.write_flattened(&mut text[..n - 1]),
            Err(Error::BufferTooSmall)
        );
        // a part that is not base64url is not written: what the fuzzer
        // found, a NUL, which no JSON string of npro's has
        for (token, m) in [
            (&b"e3\0.e30.AQ"[..], Member::Protected),
            (b"e30.e3\".AQ", Member::Payload),
            (b"e30.e30.A=", Member::Signature),
            (b"e30.e3\xc3\xa9.AQ", Member::Payload),
        ] {
            let odd = Compact::parse(token).unwrap();
            assert_eq!(odd.write_flattened(&mut text), Err(Error::Encoding(m)));
        }
    }

    #[test]
    fn flattened_json_without_its_three_strings_is_refused() {
        let (p, y, s) = (
            r#""protected":"e30""#,
            r#""payload":"e30""#,
            r#""signature":"AQ""#,
        );
        let of = |members: &[&str]| compact_of(format!("{{{}}}", members.join(",")).as_bytes());
        assert_eq!(of(&[p, y, s]).unwrap(), b"e30.e30.AQ");
        assert_eq!(of(&[y, s]), Err(Error::Missing(Member::Protected)));
        // which C takes as an empty one
        assert_eq!(of(&[p, s]), Err(Error::Missing(Member::Payload)));
        assert_eq!(of(&[p, y]), Err(Error::Missing(Member::Signature)));
        assert_eq!(
            of(&[p, y, r#""signature":"""#]),
            Err(Error::Missing(Member::Signature))
        );
        // a number, which C appends as text
        assert_eq!(
            of(&[p, y, r#""signature":5"#]),
            Err(Error::Type(Member::Signature))
        );
        assert_eq!(
            of(&[p, r#""payload":null"#, s]),
            Err(Error::Type(Member::Payload))
        );
        assert_eq!(
            of(&[r#""protected":{"alg":"HS256"}"#, y, s]),
            Err(Error::Type(Member::Protected))
        );
        assert!(matches!(of(&[p, y, s, s]), Err(Error::Json(_))));
        // the general serialization, which C has not either
        assert_eq!(
            of(&[y, r#""signatures":[{"protected":"e30","signature":"AQ"}]"#]),
            Err(Error::Unsupported(Member::Signatures))
        );
        assert_eq!(compact_of(b"[]"), Err(Error::Shape));
        assert_eq!(compact_of(b"{"), Err(Error::Json(ErrorKind::Incomplete)));
        // a dot in a part is not three parts
        assert_eq!(of(&[r#""protected":"e30.e30""#, y, s]), Err(Error::Shape));

        let json = format!("{{{p},{y},{s}}}");
        let mut scratch = Scratch::new();
        let mut small = [0u8; 10];
        assert_eq!(
            Compact::from_flattened(json.as_bytes(), &mut small, scratch.storage()).map(|_| ()),
            Err(Error::BufferTooSmall)
        );
    }

    fn claims_of<'s>(json: &str, store: &'s mut [u8]) -> Result<Claims<'s>, Error> {
        Claims::read(json.as_bytes(), store, Scratch::new().storage())
    }

    #[test]
    fn the_registered_claims_are_read_and_the_rest_passed_over() {
        let mut store = [0u8; 256];
        // RFC 7519 3.1's, which is RFC 7515 A.1's payload
        let joe = claims_of(
            "{\"iss\":\"joe\",\r\n \"exp\":1300819380,\r\n \"http://example.com/is_root\":true}",
            &mut store,
        )
        .unwrap();
        assert_eq!(
            joe,
            Claims::new()
                .with_iss("joe")
                .with_exp(NumericDate::new(1_300_819_380))
        );

        let mut store2 = [0u8; 256];
        let all = claims_of(
            r#"{"ext":{"iss":"not this","exp":1,"aud":["nor","these"]},"iss":"i","sub":"s \" \\ ","jti":"j",
                "aud":"a","exp":20,"nbf":10,"iat":5,"csrf":"0123","pur":["x",{"sub":"nor this"}]}"#,
            &mut store2,
        )
        .unwrap();
        assert_eq!(
            (all.iss(), all.sub(), all.jti()),
            (Some("i"), Some("s \" \\ "), Some("j"))
        );
        assert_eq!(all.aud().collect::<Vec<_>>(), ["a"]);
        assert_eq!(
            (all.exp(), all.nbf(), all.iat()),
            (
                Some(NumericDate::new(20)),
                Some(NumericDate::new(10)),
                Some(NumericDate::new(5))
            )
        );

        // several audiences, which C does not read
        let mut store3 = [0u8; 256];
        let many = claims_of(r#"{"aud":["a","","c c"],"exp":1.999}"#, &mut store3).unwrap();
        assert_eq!(many.aud().collect::<Vec<_>>(), ["a", "", "c c"]);
        // a time with a fraction is its whole seconds
        assert_eq!(many.exp(), Some(NumericDate::new(1)));
        let mut store4 = [0u8; 16];
        let none = claims_of(r#"{"aud":[]}"#, &mut store4).unwrap();
        assert_eq!(none.aud().count(), 0);
        assert_eq!(claims_of("{}", &mut store4), Ok(Claims::new()));
    }

    #[test]
    fn claims_that_are_not_what_they_must_be_are_refused() {
        let mut store = [0u8; 4096];
        for (json, m) in [
            (r#"{"iss":5}"#, Member::Iss),
            (r#"{"sub":null}"#, Member::Sub),
            (r#"{"jti":["j"]}"#, Member::Jti),
            (r#"{"aud":{"a":"b"}}"#, Member::Aud),
            (r#"{"aud":["a",5]}"#, Member::Aud),
            (r#"{"aud":[["a"]]}"#, Member::Aud),
            // which C reads as 0, and so as never having begun
            (r#"{"nbf":"soon"}"#, Member::Nbf),
            (r#"{"exp":"1300819380"}"#, Member::Exp),
            (r#"{"exp":-1}"#, Member::Exp),
            (r#"{"exp":1e9}"#, Member::Exp),
            (r#"{"iat":18446744073709551616}"#, Member::Iat),
        ] {
            assert_eq!(claims_of(json, &mut store), Err(Error::Type(m)), "{json}");
        }
        let long = "x".repeat(CLAIM_MAX + 1);
        for (name, m) in [
            ("iss", Member::Iss),
            ("sub", Member::Sub),
            ("jti", Member::Jti),
            ("aud", Member::Aud),
        ] {
            let json = format!(r#"{{"{name}":"{long}"}}"#);
            assert_eq!(claims_of(&json, &mut store), Err(Error::TooLong(m)));
            let most = format!(r#"{{"{name}":"{}"}}"#, &long[1..]);
            assert!(claims_of(&most, &mut store).is_ok());
        }
        let auds = |n: usize| format!(r#"{{"aud":[{}]}}"#, vec![r#""a""#; n].join(","));
        assert_eq!(
            claims_of(&auds(AUD_MAX), &mut store).unwrap().aud().count(),
            AUD_MAX
        );
        assert_eq!(
            claims_of(&auds(AUD_MAX + 1), &mut store),
            Err(Error::TooLong(Member::Aud))
        );

        assert_eq!(claims_of("[]", &mut store), Err(Error::Shape));
        assert_eq!(claims_of("7", &mut store), Err(Error::Shape));
        assert!(matches!(
            claims_of(r#"{"exp":1,"exp":2}"#, &mut store),
            Err(Error::Json(_))
        ));
        assert_eq!(
            claims_of(r#"{"iss":"joe"}"#, &mut [0u8; 2]),
            Err(Error::BufferTooSmall)
        );
    }

    #[test]
    fn a_token_is_good_from_its_beginning_until_its_end() {
        let at = |secs: u64| Expect::at(NumericDate::new(secs));
        let claims = Claims::new()
            .with_nbf(NumericDate::new(100))
            .with_exp(NumericDate::new(200));
        assert_eq!(claims.check(&at(99)), Err(Error::NotYet));
        assert_eq!(claims.check(&at(100)), Ok(()));
        assert_eq!(claims.check(&at(199)), Ok(()));
        // RFC 7519 4.1.4: on or after; C takes it at its `exp`
        assert_eq!(claims.check(&at(200)), Err(Error::Expired));
        assert_eq!(claims.check(&at(u64::MAX)), Err(Error::Expired));

        assert_eq!(claims.check(&at(90).with_leeway(10)), Ok(()));
        assert_eq!(claims.check(&at(89).with_leeway(10)), Err(Error::NotYet));
        assert_eq!(claims.check(&at(209).with_leeway(10)), Ok(()));
        assert_eq!(claims.check(&at(210).with_leeway(10)), Err(Error::Expired));
        // the last time there is has nothing after it
        let last = Claims::new().with_exp(NumericDate::new(u64::MAX));
        assert_eq!(last.check(&at(u64::MAX - 1)), Ok(()));
        assert_eq!(
            last.check(&at(u64::MAX).with_leeway(5)),
            Err(Error::Expired)
        );

        // one with no end is not taken, and one with no beginning is
        assert_eq!(
            Claims::new().with_nbf(NumericDate::new(1)).check(&at(5)),
            Err(Error::Missing(Member::Exp))
        );
        assert_eq!(
            Claims::new().with_exp(NumericDate::new(9)).check(&at(0)),
            Ok(())
        );
    }

    #[test]
    fn a_token_is_from_its_issuer_and_for_its_audience() {
        let now = Expect::at(NumericDate::new(1));
        let mut store = [0u8; 64];
        let claims = claims_of(r#"{"iss":"i","aud":["a","b"],"exp":2}"#, &mut store).unwrap();
        assert_eq!(claims.check(&now), Ok(()));
        assert_eq!(claims.check(&now.with_iss("i").with_aud("b")), Ok(()));
        // the whole of it, not its beginning
        for other in ["", "I", "i ", "ii"] {
            assert_eq!(
                claims.check(&now.with_iss(other)),
                Err(Error::Claim(Member::Iss))
            );
        }
        for other in ["", "ab", "c", "a,b"] {
            assert_eq!(
                claims.check(&now.with_aud(other)),
                Err(Error::Claim(Member::Aud))
            );
        }
        // and a token that does not say is not from anyone asked for
        let silent = Claims::new().with_exp(NumericDate::new(2));
        assert_eq!(
            silent.check(&now.with_iss("i")),
            Err(Error::Missing(Member::Iss))
        );
        assert_eq!(
            silent.check(&now.with_aud("a")),
            Err(Error::Missing(Member::Aud))
        );
    }

    #[test]
    fn claims_written_are_the_claims_read() {
        let claims = Claims::new()
            .with_iss("https://auth.example/\"quoted\"\n")
            .with_sub("s")
            .with_jti("j")
            .with_aud("a")
            .with_iat(NumericDate::new(0))
            .with_nbf(NumericDate::new(7))
            .with_exp(NumericDate::new(u64::MAX));
        let mut out = [0u8; 256];
        let n = claims.write(&mut out).unwrap();
        assert_eq!(
            core::str::from_utf8(&out[..n]).unwrap(),
            r#"{"aud":"a","exp":18446744073709551615,"iat":0,"iss":"https://auth.example/\"quoted\"\u000a","jti":"j","nbf":7,"sub":"s"}"#
        );
        let mut store = [0u8; 256];
        let back = Claims::read(&out[..n], &mut store, Scratch::new().storage()).unwrap();
        assert_eq!(back.iss(), claims.iss());
        assert_eq!(
            back.aud().collect::<Vec<_>>(),
            claims.aud().collect::<Vec<_>>()
        );
        assert_eq!(
            (back.exp(), back.nbf(), back.iat()),
            (claims.exp(), claims.nbf(), claims.iat())
        );

        // several audiences are written as they were read
        let mut store2 = [0u8; 64];
        let many = claims_of(r#"{"aud":["a","b","c"]}"#, &mut store2).unwrap();
        let m = many.write(&mut out).unwrap();
        assert_eq!(&out[..m], br#"{"aud":["a","b","c"]}"#);
        let k = Claims::new().write(&mut out).unwrap();
        assert_eq!(&out[..k], b"{}");
        assert_eq!(claims.write(&mut [0u8; 20]), Err(Error::BufferTooSmall));
    }

    #[test]
    fn a_header_written_is_cs_and_the_rfcs() {
        // `{"alg":"…"}` and no more is what C signs, and what RFC 7515
        // A.2 to A.4 have: npro_test's suite signs A.2's again from it.
        // With no library the header cannot be seen signed, so its
        // length is what says it
        let c = &NoCrypto;
        let mut store = Vec::new();
        let oct = key(A1_KEY, &mut store).unwrap();
        let signer = Signer::new(c, &oct, Signing::Hs256).unwrap();
        let len = |h: &Header<'_>, payload: usize| jws::compact_len(&signer, h, payload).unwrap();
        // b64({"alg":"HS256"}) . b64(payload) . b64(32 bytes)
        assert_eq!(len(&Header::new(), 0), 20 + 1 + 1 + 43);
        assert_eq!(len(&Header::new(), 70), 20 + 1 + 94 + 1 + 43);
        // {"alg":"HS256","typ":"JWT"}: 27 bytes
        assert_eq!(len(&Header::new().with_typ("JWT"), 0), 36 + 1 + 1 + 43);
        let mut out = [0u8; 256];
        assert!(matches!(
            jws::sign(c, &signer, &Header::new(), b"{}", &mut out),
            Err(Error::Crypto(CryptoError::Unsupported(_)))
        ));
        assert!(matches!(
            jwt::sign(c, &signer, &Header::new(), &Claims::new(), &mut out),
            Err(Error::Crypto(CryptoError::Unsupported(_)))
        ));
    }
}
