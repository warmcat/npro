//! JWEs taken apart, read and refused, with no crypto library: C's
//! tests of the same (api-test-jose/jwe.c) where they need none, and
//! what C takes that npro refuses.
//!
//! The files in `jwe/` are RFC 7516's and RFC 7520's worked examples,
//! what C's test has of node-jose's, and what C's `lws-crypto-jwe`
//! encrypted (`jwe/c/`); `jwe/README.md` says where each is from.
//! Whether one decrypts needs a library: that is npro-test's suite
//! (`npro_test::jose`), over the same files.

// held to clippy's rules for tests
#[cfg(test)]
mod jwe {
    use npro_core::base64::url;
    use npro_gencrypto::{AeadAlg, Curve, Error as CryptoError, KeyError, NoCrypto, Op};
    use npro_jose::jwa::{Alg, Encryption, KeyManagement, Signing};
    use npro_jose::jwe::{self, Compact, Decrypter, Encrypter, Encs, Header, KeyAlgs};
    use npro_jose::jwk::{self, Jwk, Key, KeyOp, KeyOps, Oct, Use};
    use npro_jose::{Error, Member, Refusal};
    use npro_json::{ErrorKind, Storage};

    const A1: &[u8] = include_bytes!("jwe/rfc7516-a1.jwe");
    const A1_KEY: &[u8] = include_bytes!("jwe/rfc7516-a1.key.json");
    const A2: &[u8] = include_bytes!("jwe/rfc7516-a2.jwe");
    const A3: &[u8] = include_bytes!("jwe/rfc7516-a3.jwe");
    const A4_7: &[u8] = include_bytes!("jwe/rfc7516-a4.7.json");
    const RFC_7518_C_KEY: &[u8] = include_bytes!("jwe/rfc7518-c.key.json");
    const NODE_JOSE: &[u8] = include_bytes!("jwe/node-jose-a128kw.a128cbc-hs256.jwe");
    const C_ECDH: &[u8] = include_bytes!("jwe/c/ecdh-es-a256kw.p521.a256cbc-hs512.jwe");
    const C_ECDH_FLATTENED: &[u8] =
        include_bytes!("jwe/c/ecdh-es-a192kw.p384.a192cbc-hs384.flattened.json");
    const C_RSA_FLATTENED: &[u8] = include_bytes!("jwe/c/rsa-oaep.a256gcm.flattened.json");
    const C_SIGNING_PUBLIC: &[u8] = include_bytes!("keys/c/ec-p256.public.json");
    const C_SIGNING_PRIVATE: &[u8] = include_bytes!("keys/c/ec-p256.private.json");

    struct Scratch {
        token: Vec<u8>,
        names: Vec<u8>,
    }

    impl Scratch {
        fn new() -> Self {
            Self {
                // as long as the longest part of any of the files
                token: vec![0xee; 4096],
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

    fn oct(bytes: &[u8]) -> Jwk<'_> {
        Jwk::new(Key::Oct(Oct::new(bytes).unwrap())).unwrap()
    }

    fn b64(bytes: &[u8]) -> String {
        let mut text = vec![0u8; url::encoded_len(bytes.len()).unwrap()];
        url::encode(bytes, &mut text).unwrap();
        String::from_utf8(text).unwrap()
    }

    /// A JWE whose header is `json`, and the rest of it nothing much.
    fn with_header(json: &str) -> String {
        format!(
            "{}.AA.AAAAAAAAAAAAAAAA.AA.AAAAAAAAAAAAAAAAAAAAAA",
            b64(json.as_bytes())
        )
    }

    /// What a header is read as.
    #[derive(Debug, PartialEq, Eq)]
    struct Said {
        alg: KeyManagement,
        enc: Encryption,
        kid: Option<String>,
        apu: Vec<u8>,
        apv: Vec<u8>,
        /// The sender's key: its curve, and its `x`.
        epk: Option<(Curve, Vec<u8>)>,
    }

    fn said_by(token: &[u8]) -> Result<Said, Error> {
        let mut store = [0u8; 600];
        let said = Compact::parse(token)?.header(&mut store, Scratch::new().storage())?;
        Ok(Said {
            alg: said.alg(),
            enc: said.enc(),
            kid: said.header().kid().map(String::from),
            apu: said.apu().to_vec(),
            apv: said.apv().to_vec(),
            epk: said.epk().map(|k| (k.curve(), k.x().to_vec())),
        })
    }

    fn said(json: &str) -> Result<Said, Error> {
        said_by(with_header(json).as_bytes())
    }

    fn plain(alg: KeyManagement, enc: Encryption) -> Said {
        Said {
            alg,
            enc,
            kid: None,
            apu: Vec::new(),
            apv: Vec::new(),
            epk: None,
        }
    }

    #[test]
    fn a_compact_jwe_is_five_parts() {
        let jwe = Compact::parse(A1).unwrap();
        assert_eq!(jwe.as_bytes(), A1);
        // the longer of its encrypted key, 2048 bits, and its ciphertext
        assert_eq!(jwe.decrypt_len(), Some(256));
        assert_eq!(Compact::parse(A3).unwrap().decrypt_len(), Some(40));

        // no encrypted key, as where the key is shared, and nothing
        // encrypted
        let bare = Compact::parse(b"e30..AA..AA").unwrap();
        assert_eq!(bare.decrypt_len(), Some(0));

        // C's lws_jws_compact_decode() takes up to six and leaves its
        // callers to count them
        for not_five in [
            &b""[..],
            b"e30",
            b"e30.AA.AA",
            b"e30.AA.AA.AA",
            b"e30.AA.AA.AA.AA.AA",
            b"e30.AA.AA.AA.AA.",
        ] {
            assert_eq!(Compact::parse(not_five), Err(Error::Shape), "{not_five:?}");
        }
        for (token, m) in [
            (&b".AA.AA.AA.AA"[..], Member::Protected),
            (b"e30.AA..AA.AA", Member::Iv),
            (b"e30.AA.AA.AA.", Member::Tag),
        ] {
            assert_eq!(Compact::parse(token), Err(Error::Missing(m)), "{m}");
        }
    }

    #[test]
    fn a_header_says_how_the_key_is_come_by_and_what_it_encrypts_with() {
        use Encryption::{A128CbcHs256, A128Gcm, A256CbcHs512, A256Gcm};
        use KeyManagement::{A128Kw, Dir, EcdhEs, EcdhEsA128Kw, EcdhEsA256Kw, RsaOaep};

        assert_eq!(said_by(A1), Ok(plain(RsaOaep, A256Gcm)));
        assert_eq!(said_by(A3), Ok(plain(A128Kw, A128CbcHs256)));
        // node-jose names the key
        let node = said_by(NODE_JOSE).unwrap();
        assert_eq!((node.alg, node.enc), (A128Kw, A128CbcHs256));
        assert_eq!(
            node.kid.as_deref(),
            Some("-4WLJP5ckaLAPQE5y0axKOBTI9ENx1QpBkKh6GNcih8")
        );

        // RFC 7520's: 5.4 has the sender's key, on P-384
        let took = said_by(include_bytes!("jwe/rfc7520-5.4.jwe")).unwrap();
        assert_eq!((took.alg, took.enc), (EcdhEsA128Kw, A128Gcm));
        assert_eq!(
            took.kid.as_deref(),
            Some("peregrin.took@tuckborough.example")
        );
        assert_eq!(
            took.epk.map(|(curve, x)| (curve, x.len())),
            Some((Curve::P384, 48))
        );
        let merry = said_by(include_bytes!("jwe/rfc7520-5.5.jwe")).unwrap();
        assert_eq!((merry.alg, merry.enc), (EcdhEs, A128CbcHs256));
        assert_eq!(merry.epk.map(|(curve, _)| curve), Some(Curve::P256));
        let direct = said_by(include_bytes!("jwe/rfc7520-5.6.jwe")).unwrap();
        assert_eq!((direct.alg, direct.enc), (Dir, A128Gcm));
        assert_eq!(direct.epk, None);

        // C's, which has white space in it and a new line, and the key's
        // members in the order C writes a key's
        let c = said_by(C_ECDH).unwrap();
        assert_eq!((c.alg, c.enc), (EcdhEsA256Kw, A256CbcHs512));
        assert_eq!(
            c.epk.map(|(curve, x)| (curve, x.len())),
            Some((Curve::P521, 66))
        );

        // RFC 7518 C's, as C's test_jwa_c has it: who the two are
        let alice = said(
            r#"{"alg":"ECDH-ES","enc":"A128GCM","apu":"QWxpY2U","apv":"Qm9i","epk":
                {"kty":"EC","crv":"P-256",
                 "x":"gI0GAILBdu7T53akrFmMyGcsF3n5dO7MmwNBHKW5SV0",
                 "y":"SLW_xSffzlPWrHEVI30DHM_4egVwt3NQqeUD7nMFpps"}}"#,
        )
        .unwrap();
        assert_eq!((alice.alg, alice.enc), (EcdhEs, A128Gcm));
        assert_eq!(
            (&alice.apu[..], &alice.apv[..]),
            (&b"Alice"[..], &b"Bob"[..])
        );
        assert_eq!(alice.epk.unwrap().1[..4], [0x80, 0x8d, 0x06, 0x00]);

        // members npro has no use for are passed over, whatever is in
        // them, and `typ` and `cty` are kept
        let mut store = [0u8; 64];
        let token = with_header(
            r#"{"jku":"https://x.example/","x5c":["AA",["BB"]],"jwk":{"kty":"oct","k":"AA"},
                "typ":"JWT","enc":"A256GCM","cty":"json","alg":"dir","p2c":4096,"iv":"AA"}"#,
        );
        let jwe = Compact::parse(token.as_bytes()).unwrap();
        let read = jwe.header(&mut store, Scratch::new().storage()).unwrap();
        assert_eq!((read.alg(), read.enc()), (Dir, A256Gcm));
        assert_eq!(
            read.header(),
            Header::new().with_typ("JWT").with_cty("json")
        );
        assert!(read.epk().is_none() && read.apu().is_empty());
    }

    #[test]
    fn an_algorithm_that_is_not_done_is_refused_by_name() {
        // RFC 7516 A.2 and RFC 7520 5.1 are RSA1_5, which C refuses too
        // (test_jwe_a2); 5.3 derives its key from a password and 5.7
        // wraps it with GCM, which C has not either
        for token in [
            A2,
            include_bytes!("jwe/rfc7520-5.1.jwe"),
            include_bytes!("jwe/rfc7520-5.3.jwe"),
            include_bytes!("jwe/rfc7520-5.7.jwe"),
        ] {
            assert_eq!(said_by(token), Err(Error::Unsupported(Member::Alg)));
        }
        for (json, e) in [
            // a JWS's algorithm is not a JWE's
            (
                r#"{"alg":"HS256","enc":"A128GCM"}"#,
                Error::Unsupported(Member::Alg),
            ),
            (
                r#"{"alg":"none","enc":"A128GCM"}"#,
                Error::Unsupported(Member::Alg),
            ),
            (
                r#"{"alg":"a128kw","enc":"A128GCM"}"#,
                Error::Unsupported(Member::Alg),
            ),
            (
                r#"{"alg":"dir","enc":"A128CBC"}"#,
                Error::Unsupported(Member::Enc),
            ),
            (
                r#"{"alg":"dir","enc":"A128KW"}"#,
                Error::Unsupported(Member::Enc),
            ),
            (
                r#"{"alg":"dir","enc":"C20P"}"#,
                Error::Unsupported(Member::Enc),
            ),
            // C's test_jwe_create_side_guards
            (r#"{"enc":"A128GCM"}"#, Error::Missing(Member::Alg)),
            (r#"{"alg":"A128KW"}"#, Error::Missing(Member::Enc)),
            (
                r#"{"alg":["dir"],"enc":"A128GCM"}"#,
                Error::Type(Member::Alg),
            ),
            (r#"{"alg":"dir","enc":128}"#, Error::Type(Member::Enc)),
            (
                r#"{"alg":"dir","enc":"A128GCM","kid":7}"#,
                Error::Type(Member::Kid),
            ),
            (r#"["dir","A128GCM"]"#, Error::Shape),
            // C takes the last of two, here and of `enc`
            (
                r#"{"alg":"RSA-OAEP","alg":"dir","enc":"A128GCM"}"#,
                Error::Json(ErrorKind::Duplicate),
            ),
            (
                r#"{"alg":"dir","enc":"A128GCM","enc":"A256GCM"}"#,
                Error::Json(ErrorKind::Duplicate),
            ),
        ] {
            assert_eq!(said(json), Err(e), "{json}");
        }
        // what is not base64url is no header
        assert_eq!(
            said_by(b"e30=.AA.AA.AA.AA"),
            Err(Error::Encoding(Member::Protected))
        );
    }

    #[test]
    fn what_a_header_asks_that_is_not_done_is_refused() {
        // RFC 7520 5.9 is compressed.  C does not undo that either, and
        // gives what is compressed for the plaintext
        assert_eq!(
            said_by(include_bytes!("jwe/rfc7520-5.9.jwe")),
            Err(Error::Unsupported(Member::Zip))
        );
        for (json, m) in [
            (r#"{"alg":"dir","enc":"A128GCM","zip":"DEF"}"#, Member::Zip),
            (r#"{"alg":"dir","enc":"A128GCM","zip":null}"#, Member::Zip),
            // whatever must be understood is not, as in C
            (
                r#"{"alg":"dir","enc":"A128GCM","crit":["exp"],"exp":1}"#,
                Member::Crit,
            ),
            (r#"{"crit":[],"alg":"dir","enc":"A128GCM"}"#, Member::Crit),
        ] {
            assert_eq!(said(json), Err(Error::Unsupported(m)), "{json}");
        }
    }

    #[test]
    fn a_senders_key_is_a_whole_point_on_a_p_curve() {
        let with = |epk: &str| {
            said(&format!(
                r#"{{"alg":"ECDH-ES+A128KW","enc":"A128CBC-HS256","epk":{epk}}}"#
            ))
            .map(|said| said.epk.map(|(curve, _)| curve))
        };
        let (x, y) = (b64(&[0xa5; 32]), b64(&[0xa5; 32]));
        // whether it is on the curve is the library's to say: C's
        // test_ecdhes_malformed_epk, variant 1, which the suite tries
        assert_eq!(
            with(&format!(
                r#"{{"kty":"EC","crv":"P-256","x":"{x}","y":"{y}"}}"#
            )),
            Ok(Some(Curve::P256))
        );
        // and so is anything else in it
        assert_eq!(
            with(&format!(
                r#"{{"kid":"e","x5c":[["AA"]],"y":"{y}","crv":"P-256","x":"{x}","kty":"EC","use":"enc"}}"#
            )),
            Ok(Some(Curve::P256))
        );

        let (short, one, long) = (b64(&[0x11; 31]), b64(&[0xa5]), b64(&[1; 67]));
        for (epk, e) in [
            // variants 0 and 2 of C's test (F-040): a coordinate is the
            // curve's length
            (
                format!(r#"{{"kty":"EC","crv":"P-256","x":"{short}","y":"{y}"}}"#),
                Error::Key(KeyError::Length),
            ),
            (
                format!(r#"{{"kty":"EC","crv":"P-256","x":"{x}","y":"{one}"}}"#),
                Error::Key(KeyError::Length),
            ),
            (
                format!(r#"{{"kty":"EC","crv":"P-384","x":"{x}","y":"{y}"}}"#),
                Error::Key(KeyError::Length),
            ),
            (
                format!(r#"{{"kty":"EC","crv":"P-521","x":"{long}","y":"{y}"}}"#),
                Error::TooLong(Member::X),
            ),
            (
                format!(r#"{{"kty":"EC","crv":"P-256","x":"{x}","y":"{y}="}}"#),
                Error::Encoding(Member::Y),
            ),
            (
                format!(r#"{{"kty":"EC","crv":"P-256","x":"{x}","y":[1]}}"#),
                Error::Type(Member::Y),
            ),
            (
                format!(r#"{{"crv":"P-256","x":"{x}","y":"{y}"}}"#),
                Error::Missing(Member::Kty),
            ),
            (
                format!(r#"{{"kty":"EC","x":"{x}","y":"{y}"}}"#),
                Error::Missing(Member::Crv),
            ),
            (
                format!(r#"{{"kty":"EC","crv":"P-256","y":"{y}"}}"#),
                Error::Missing(Member::X),
            ),
            (
                format!(r#"{{"kty":"EC","crv":"P-256","x":"{x}"}}"#),
                Error::Missing(Member::Y),
            ),
            ("{}".to_owned(), Error::Missing(Member::Kty)),
            // an agreement on Curve25519 is not one npro makes, nor C
            (
                format!(r#"{{"kty":"OKP","crv":"X25519","x":"{x}"}}"#),
                Error::Unsupported(Member::Crv),
            ),
            (
                format!(r#"{{"kty":"OKP","crv":"P-256","x":"{x}","y":"{y}"}}"#),
                Error::Unsupported(Member::Kty),
            ),
            (
                format!(r#"{{"kty":"EC","crv":"X25519","x":"{x}","y":"{y}"}}"#),
                Error::Unsupported(Member::Crv),
            ),
            (
                format!(r#"{{"kty":"EC","crv":"secp256k1","x":"{x}","y":"{y}"}}"#),
                Error::Unsupported(Member::Crv),
            ),
            (
                format!(r#"{{"kty":"ec","crv":"P-256","x":"{x}","y":"{y}"}}"#),
                Error::Unsupported(Member::Kty),
            ),
            (format!(r#""{x}""#), Error::Type(Member::Epk)),
            ("[]".to_owned(), Error::Type(Member::Epk)),
            (
                format!(r#"{{"kty":"EC","crv":"P-256","x":"{x}","x":"{x}","y":"{y}"}}"#),
                Error::Json(ErrorKind::Duplicate),
            ),
        ] {
            assert_eq!(with(&epk), Err(e), "{epk}");
        }
    }

    #[test]
    fn what_is_said_of_the_parties_is_so_much_and_no_more() {
        let parties = |apu: &str| {
            said(&format!(
                r#"{{"alg":"ECDH-ES","enc":"A128GCM","apu":"{apu}"}}"#
            ))
            .map(|said| said.apu.len())
        };
        assert_eq!(parties(&b64(&[7; jwe::PARTY_MAX])), Ok(jwe::PARTY_MAX));
        assert_eq!(parties(&b64(&[7; 65])), Err(Error::TooLong(Member::Apu)));
        assert_eq!(parties("QWxpY2U="), Err(Error::Encoding(Member::Apu)));
        assert_eq!(
            said(r#"{"alg":"ECDH-ES","enc":"A128GCM","apv":{}}"#),
            Err(Error::Type(Member::Apv))
        );
    }

    fn compact_of(json: &[u8]) -> Result<Vec<u8>, Error> {
        let mut out = vec![0u8; json.len()];
        Compact::from_flattened(json, &mut out, Scratch::new().storage())
            .map(|jwe| jwe.as_bytes().to_vec())
    }

    #[test]
    fn flattened_json_is_the_five_parts_by_name() {
        // RFC 7520 gives each of its examples both ways
        for (json, compact) in [
            (
                &include_bytes!("jwe/rfc7520-5.2.flattened.json")[..],
                &include_bytes!("jwe/rfc7520-5.2.jwe")[..],
            ),
            (
                include_bytes!("jwe/rfc7520-5.4.flattened.json"),
                include_bytes!("jwe/rfc7520-5.4.jwe"),
            ),
            (
                include_bytes!("jwe/rfc7520-5.8.flattened.json"),
                include_bytes!("jwe/rfc7520-5.8.jwe"),
            ),
        ] {
            assert_eq!(compact_of(json).as_deref(), Ok(compact));
            // and written, it is read back as it was
            let mut written = vec![0u8; json.len()];
            let n = Compact::parse(compact)
                .unwrap()
                .write_flattened(&mut written)
                .unwrap();
            assert!(written.starts_with(br#"{"ciphertext":""#));
            assert_eq!(compact_of(&written[..n]).as_deref(), Ok(compact));
            // into no less than it is long
            let mut short = vec![0xffu8; n - 1];
            assert_eq!(
                Compact::parse(compact).unwrap().write_flattened(&mut short),
                Err(Error::BufferTooSmall)
            );
        }

        // C's, with a new line between its members
        let rsa = compact_of(C_RSA_FLATTENED).unwrap();
        assert_eq!(
            said_by(&rsa),
            Ok(plain(KeyManagement::RsaOaep, Encryption::A256Gcm))
        );
        let ecdh = said_by(&compact_of(C_ECDH_FLATTENED).unwrap()).unwrap();
        assert_eq!(ecdh.alg, KeyManagement::EcdhEsA192Kw);
        assert_eq!(ecdh.epk.map(|(curve, _)| curve), Some(Curve::P384));

        // there is no encrypted key where the key is shared: left out,
        // it is empty, and empty it is left out
        let direct = &include_bytes!("jwe/rfc7520-5.6.jwe")[..];
        let mut written = vec![0u8; direct.len() + 64];
        let n = Compact::parse(direct)
            .unwrap()
            .write_flattened(&mut written)
            .unwrap();
        assert!(!written[..n].windows(13).any(|w| w == b"encrypted_key"));
        assert_eq!(compact_of(&written[..n]).as_deref(), Ok(direct));

        // a part that is not base64url is no JWE's, and would not be
        // read back
        let odd = Compact::parse(b"e30.A\"A.AA.AA.AA").unwrap();
        assert_eq!(
            odd.write_flattened(&mut written),
            Err(Error::Encoding(Member::EncryptedKey))
        );
    }

    #[test]
    fn json_that_says_more_than_five_parts_can_is_refused() {
        // RFC 7520 5.10 authenticates more than the header: a compact
        // JWE has no place for that, and to drop it, as C does, is to
        // take it for authenticated when it is not
        assert_eq!(
            compact_of(include_bytes!("jwe/rfc7520-5.10.flattened.json")),
            Err(Error::Unsupported(Member::Aad))
        );
        // 5.11 has its `alg` where nothing authenticates it, and that is
        // not read, in C either: so it has none
        let unprotected = compact_of(include_bytes!("jwe/rfc7520-5.11.flattened.json")).unwrap();
        assert_eq!(said_by(&unprotected), Err(Error::Missing(Member::Alg)));
        // and 5.12 protects nothing
        assert_eq!(
            compact_of(include_bytes!("jwe/rfc7520-5.12.flattened.json")),
            Err(Error::Missing(Member::Protected))
        );
        // RFC 7516 A.4.7, to two recipients, as C's
        // test_jwe_json_complete has it: C counts them and decrypts
        // nothing
        assert_eq!(
            compact_of(A4_7),
            Err(Error::Unsupported(Member::Recipients))
        );

        for (json, e) in [
            (
                &br#"{"protected":"e30","iv":"AA","ciphertext":"AA"}"#[..],
                Error::Missing(Member::Tag),
            ),
            (
                br#"{"protected":"e30","ciphertext":"AA","tag":"AA"}"#,
                Error::Missing(Member::Iv),
            ),
            (
                br#"{"protected":"e30","iv":"AA","tag":"AA"}"#,
                Error::Missing(Member::Ciphertext),
            ),
            (
                br#"{"protected":"e30","iv":"AA","ciphertext":"AA","tag":["AA"]}"#,
                Error::Type(Member::Tag),
            ),
            (
                br#"{"protected":"e30","iv":"AA","ciphertext":"AA","tag":"AA","encrypted_key":7}"#,
                Error::Type(Member::EncryptedKey),
            ),
            // C refuses a part given twice too
            (
                br#"{"protected":"e30","iv":"AA","iv":"AA","ciphertext":"AA","tag":"AA"}"#,
                Error::Json(ErrorKind::Duplicate),
            ),
            // an empty one is as good as none
            (
                br#"{"protected":"e30","iv":"","ciphertext":"AA","tag":"AA"}"#,
                Error::Missing(Member::Iv),
            ),
            // a dot in a part does not make it two
            (
                br#"{"protected":"e30","iv":"A.A","ciphertext":"AA","tag":"AA"}"#,
                Error::Shape,
            ),
            (br#"["e30","","AA","AA","AA"]"#, Error::Shape),
        ] {
            assert_eq!(
                compact_of(json),
                Err(e),
                "{}",
                String::from_utf8_lossy(json)
            );
        }
        // the JSON is as long as its compact form and more
        let mut short = [0u8; 16];
        assert_eq!(
            Compact::from_flattened(
                br#"{"protected":"e30","iv":"AAAA","ciphertext":"AAAA","tag":"AAAA"}"#,
                &mut short,
                Scratch::new().storage()
            ),
            Err(Error::BufferTooSmall)
        );
    }

    #[test]
    fn a_key_does_the_algorithms_of_its_type() {
        use KeyManagement::{
            A128Kw, A192Kw, A256Kw, Dir, EcdhEs, EcdhEsA128Kw, EcdhEsA192Kw, EcdhEsA256Kw, RsaOaep,
            RsaOaep256,
        };
        let c = &NoCrypto;
        for (len, kw) in [
            (16, Some(A128Kw)),
            (24, Some(A192Kw)),
            (32, Some(A256Kw)),
            (48, None),
        ] {
            let bytes = vec![7u8; len];
            let key = oct(&bytes);
            // C takes the wrap from the key's length whatever the header
            // says: a key wraps by its own length alone
            let does = kw
                .map_or(KeyAlgs::NONE, |kw| KeyAlgs::NONE.with(kw))
                .with(Dir);
            assert_eq!(jwe::algs_of(key.key()), does, "{len}");
            let d = Decrypter::new(c, &key, KeyAlgs::ALL, Encs::ALL).unwrap();
            assert_eq!((d.accepts(), d.encs()), (does, Encs::ALL));
        }

        let (mut rsa_store, mut ec_store) = (Vec::new(), Vec::new());
        let rsa = key(A1_KEY, &mut rsa_store).unwrap();
        assert_eq!(jwe::algs_of(rsa.key()), KeyAlgs::of(&[RsaOaep, RsaOaep256]));
        let ec = key(RFC_7518_C_KEY, &mut ec_store).unwrap();
        let agreements = KeyAlgs::of(&[EcdhEs, EcdhEsA128Kw, EcdhEsA192Kw, EcdhEsA256Kw]);
        assert_eq!(jwe::algs_of(ec.key()), agreements);

        let sixteen = [7u8; 16];
        let short = oct(&sixteen);
        // what was asked that the key does
        let some = Decrypter::new(c, &short, KeyAlgs::of(&[A128Kw, RsaOaep]), Encs::ALL).unwrap();
        assert_eq!(some.accepts(), KeyAlgs::of(&[A128Kw]));
        for (k, algs, encs) in [
            (&short, KeyAlgs::of(&[A256Kw, RsaOaep, EcdhEs]), Encs::ALL),
            (&short, KeyAlgs::NONE, Encs::ALL),
            (&short, KeyAlgs::ALL, Encs::NONE),
            (&rsa, KeyAlgs::of(&[A128Kw, Dir, EcdhEs]), Encs::ALL),
            (&ec, KeyAlgs::of(&[A128Kw, Dir, RsaOaep]), Encs::ALL),
            // a public key decrypts nothing
            (&rsa.public().unwrap(), KeyAlgs::ALL, Encs::ALL),
            (&ec.public().unwrap(), KeyAlgs::ALL, Encs::ALL),
        ] {
            assert_eq!(
                Decrypter::new(c, k, algs, encs).map(|_| ()),
                Err(Error::Algorithm)
            );
        }
        for (k, alg, enc) in [
            (&short, A256Kw, Encryption::A128Gcm),
            (&short, RsaOaep, Encryption::A128Gcm),
            (&rsa, A128Kw, Encryption::A128Gcm),
            (&ec, RsaOaep256, Encryption::A128Gcm),
            // a key that is the content key is as long as one
            (&short, Dir, Encryption::A256Gcm),
            (&short, Dir, Encryption::A128CbcHs256),
        ] {
            assert_eq!(
                Encrypter::new(c, k, alg, enc).map(|_| ()),
                Err(Error::Algorithm),
                "{alg} {enc}"
            );
        }
        let direct = Encrypter::new(c, &short, Dir, Encryption::A128Gcm).unwrap();
        assert_eq!((direct.alg(), direct.enc()), (Dir, Encryption::A128Gcm));
    }

    #[test]
    fn a_key_is_held_to_what_it_says_it_is_for() {
        use KeyManagement::{A128Kw, Dir, EcdhEs};
        let c = &NoCrypto;
        let bytes = [7u8; 16];
        let free = oct(&bytes);
        let decrypter =
            |k: &Jwk<'_>| Decrypter::new(c, k, KeyAlgs::ALL, Encs::ALL).map(|d| d.accepts());
        let encrypter = |k: &Jwk<'_>, alg, enc| Encrypter::new(c, k, alg, enc).map(|_| ());
        let gcm = Encryption::A128Gcm;

        assert_eq!(
            decrypter(&free.with_use(Use::Sig)),
            Err(Error::Refused(Refusal::Use))
        );
        assert_eq!(
            encrypter(&free.with_use(Use::Sig), A128Kw, gcm),
            Err(Error::Refused(Refusal::Use))
        );
        assert_eq!(
            decrypter(&free.with_use(Use::Enc)),
            Ok(KeyAlgs::of(&[A128Kw, Dir]))
        );

        // a key is wrapped with, and content is encrypted with: each is
        // its own operation, and one way
        let ops =
            |ops: &[KeyOp]| free.with_ops(ops.iter().fold(KeyOps::NONE, |set, op| set.with(*op)));
        assert_eq!(
            decrypter(&ops(&[KeyOp::UnwrapKey])),
            Ok(KeyAlgs::of(&[A128Kw]))
        );
        assert_eq!(decrypter(&ops(&[KeyOp::Decrypt])), Ok(KeyAlgs::of(&[Dir])));
        for none in [
            &[KeyOp::WrapKey, KeyOp::Encrypt][..],
            &[KeyOp::Sign, KeyOp::Verify],
            &[],
        ] {
            assert_eq!(
                decrypter(&ops(none)),
                Err(Error::Refused(Refusal::KeyOps)),
                "{none:?}"
            );
        }
        assert_eq!(encrypter(&ops(&[KeyOp::WrapKey]), A128Kw, gcm), Ok(()));
        assert_eq!(encrypter(&ops(&[KeyOp::Encrypt]), Dir, gcm), Ok(()));
        for (only, alg) in [
            (KeyOp::UnwrapKey, A128Kw),
            (KeyOp::Encrypt, A128Kw),
            (KeyOp::WrapKey, Dir),
        ] {
            assert_eq!(
                encrypter(&ops(&[only]), alg, gcm),
                Err(Error::Refused(Refusal::KeyOps)),
                "{only:?} {alg}"
            );
        }

        // its `alg` is the one it is used by
        let wraps = free.with_alg(Alg::KeyManagement(A128Kw));
        assert_eq!(decrypter(&wraps), Ok(KeyAlgs::of(&[A128Kw])));
        assert_eq!(
            encrypter(&wraps, Dir, gcm),
            Err(Error::Refused(Refusal::Alg))
        );
        let signs = free.with_alg(Alg::Signing(Signing::Hs256));
        assert_eq!(decrypter(&signs), Err(Error::Refused(Refusal::Alg)));
        // and a key that is the content key may say what content it is
        // for, as RFC 7520 5.6's does: that, and by `dir` alone
        let mut store = Vec::new();
        let shared = key(include_bytes!("jwe/rfc7520-5.6.key.json"), &mut store).unwrap();
        assert_eq!(shared.alg(), Some(Alg::Encryption(gcm)));
        assert_eq!(decrypter(&shared), Ok(KeyAlgs::of(&[Dir])));
        assert_eq!(encrypter(&shared, Dir, gcm), Ok(()));
        assert_eq!(
            encrypter(&shared, A128Kw, gcm),
            Err(Error::Refused(Refusal::Alg))
        );
        assert_eq!(
            encrypter(
                &free.with_alg(Alg::Encryption(Encryption::A256Gcm)),
                Dir,
                gcm
            ),
            Err(Error::Refused(Refusal::Alg))
        );

        // C made this key to sign with, and says so; C's tool encrypts
        // to it all the same (`jwe/c/ecdh-es.signing-key.jwe`)
        let (mut public, mut private) = (Vec::new(), Vec::new());
        let signing = key(C_SIGNING_PUBLIC, &mut public).unwrap();
        assert_eq!(
            encrypter(&signing, EcdhEs, gcm),
            Err(Error::Refused(Refusal::Alg))
        );
        let c_private = key(C_SIGNING_PRIVATE, &mut private).unwrap();
        assert!(matches!(decrypter(&c_private), Err(Error::Refused(_))));
        // a public key to agree with has no operation of its own, and
        // is not asked for one
        let mut bobs = Vec::new();
        let bob = key(RFC_7518_C_KEY, &mut bobs).unwrap().public().unwrap();
        assert_eq!(encrypter(&bob.with_ops(KeyOps::NONE), EcdhEs, gcm), Ok(()));
        assert_eq!(
            encrypter(&bob.with_use(Use::Sig), EcdhEs, gcm),
            Err(Error::Refused(Refusal::Use))
        );
    }

    #[test]
    fn a_jwe_is_as_long_as_it_is_said_to_be() {
        let c = &NoCrypto;
        let bytes = [7u8; 32];
        let shared = oct(&bytes);
        let len = |n: usize| url::encoded_len(n).unwrap();

        let direct = Encrypter::new(c, &shared, KeyManagement::Dir, Encryption::A256Gcm).unwrap();
        let bare = r#"{"alg":"dir","enc":"A256GCM"}"#;
        assert_eq!(
            jwe::compact_len(&direct, &Header::new(), 100),
            Some(len(bare.len()) + len(12) + len(100) + len(16) + 4)
        );
        // CBC pads to the next block, a whole one when there is none to
        // fill, and its tag is half its hash; a wrapped key is eight
        // bytes more than the key
        let wrap =
            Encrypter::new(c, &shared, KeyManagement::A256Kw, Encryption::A192CbcHs384).unwrap();
        let named = r#"{"alg":"A256KW","enc":"A192CBC-HS384","kid":"k"}"#;
        for (plain, sealed) in [(0, 16), (15, 16), (16, 32), (100, 112)] {
            assert_eq!(
                jwe::compact_len(&wrap, &Header::new().with_kid("k"), plain),
                Some(len(named.len()) + len(56) + len(16) + len(sealed) + len(24) + 4),
                "{plain}"
            );
        }
        // the sender's key is in the header, and who the two are
        let mut store = Vec::new();
        let bob = key(RFC_7518_C_KEY, &mut store).unwrap();
        let agree = Encrypter::new(c, &bob, KeyManagement::EcdhEs, Encryption::A128Gcm)
            .unwrap()
            .with_parties(b"Alice", b"Bob")
            .unwrap();
        let header = concat!(
            r#"{"alg":"ECDH-ES","apu":"QWxpY2U","apv":"Qm9i","enc":"A128GCM","#,
            r#""epk":{"crv":"P-256","kty":"EC","#,
            r#""x":"0123456789012345678901234567890123456789012","#,
            r#""y":"0123456789012345678901234567890123456789012"}}"#
        );
        assert_eq!(
            jwe::compact_len(&agree, &Header::new(), 5),
            Some(len(header.len()) + len(12) + len(5) + len(16) + 4)
        );
        let long = [0u8; jwe::PARTY_MAX + 1];
        for (apu, apv, m) in [
            (&long[..], &b""[..], Member::Apu),
            (b"", &long, Member::Apv),
        ] {
            assert_eq!(
                Encrypter::new(c, &bob, KeyManagement::EcdhEs, Encryption::A128Gcm)
                    .unwrap()
                    .with_parties(apu, apv)
                    .map(|_| ()),
                Err(Error::TooLong(m))
            );
        }

        // with no library there is no key to encrypt with, and nothing
        // of the plaintext is left where it would have gone
        let mut out = [0xffu8; 256];
        assert!(matches!(
            jwe::encrypt(c, &wrap, &Header::new(), b"not to be seen", &mut out),
            Err(Error::Crypto(CryptoError::Unsupported(_)))
        ));
        assert_eq!(out, [0u8; 256]);
    }

    #[test]
    fn what_cannot_decrypt_is_refused_before_anything_is_tried() {
        let c = &NoCrypto;
        let bytes = [7u8; 16];
        let shared = oct(&bytes);
        let both = Decrypter::new(c, &shared, KeyAlgs::ALL, Encs::ALL).unwrap();
        let try_with = |d: &Decrypter<'_, NoCrypto>, token: &str, room: usize| {
            let mut store = [0u8; 64];
            let mut out = vec![0xffu8; room];
            let jwe = Compact::parse(token.as_bytes()).unwrap();
            let said = jwe.header(&mut store, Scratch::new().storage()).unwrap();
            let result = jwe.decrypt(c, d, &said, &mut out).map(<[u8]>::to_vec);
            // nothing is left in it of what did not decrypt
            assert!(result.is_ok() || out.iter().all(|b| *b == 0), "{token}");
            result
        };
        let direct = b64(br#"{"alg":"dir","enc":"A128GCM"}"#);
        let wrapped = b64(br#"{"alg":"A128KW","enc":"A128CBC-HS256"}"#);
        let (iv, tag) = (b64(&[0; 12]), b64(&[0; 16]));

        for (token, e) in [
            // a key that is shared is not also sent: C's tool sends one
            // with a key that is agreed, and C does not look
            (format!("{direct}.AA.{iv}.AAAA.{tag}"), Error::Decrypt),
            // an iv and a tag are their algorithm's length
            (
                format!("{direct}..{}.AAAA.{tag}", b64(&[0; 16])),
                Error::Decrypt,
            ),
            (
                format!("{direct}..{iv}.AAAA.{}", b64(&[0; 12])),
                Error::Decrypt,
            ),
            (
                format!("{direct}..{}.AAAA.{tag}", b64(&[0; 17])),
                Error::TooLong(Member::Iv),
            ),
            (
                format!("{direct}..{iv}.AAAA.{}", b64(&[0; 33])),
                Error::TooLong(Member::Tag),
            ),
            (
                format!("{direct}..{iv}=.AAAA.{tag}"),
                Error::Encoding(Member::Iv),
            ),
            (
                format!("{direct}..{iv}.AAAA.{tag}="),
                Error::Encoding(Member::Tag),
            ),
            (
                format!("{direct}.A+A.{iv}.AAAA.{tag}"),
                Error::Encoding(Member::EncryptedKey),
            ),
            (
                format!("{direct}..{iv}.AA A.{tag}"),
                Error::Encoding(Member::Ciphertext),
            ),
            // the key is the content key, and is as long as one
            (
                format!(
                    "{}..{iv}.AAAA.{tag}",
                    b64(br#"{"alg":"dir","enc":"A256GCM"}"#)
                ),
                Error::Decrypt,
            ),
            // a wrapped key is eight bytes more than the key, and no
            // other length: C's test_ecdhes_ekey_oversize (F-029)
            (
                format!(
                    "{wrapped}.{}.{}.AAAA.{tag}",
                    b64(&[0xa5; 576]),
                    b64(&[0; 16])
                ),
                Error::Decrypt,
            ),
            (
                format!(
                    "{wrapped}.{}.{}.AAAA.{tag}",
                    b64(&[0xa5; 32]),
                    b64(&[0; 16])
                ),
                Error::Decrypt,
            ),
            (
                format!("{wrapped}..{}.AAAA.{tag}", b64(&[0; 16])),
                Error::Decrypt,
            ),
        ] {
            assert_eq!(try_with(&both, &token, 600), Err(e), "{token}");
        }
        // with no library, what could decrypt gets as far as it
        assert_eq!(
            try_with(&both, &format!("{direct}..{iv}.AAAA.{tag}"), 16),
            Err(Error::Crypto(CryptoError::Unsupported(Op::Aead(
                AeadAlg::AesGcm
            ))))
        );
    }

    #[test]
    fn a_jwe_is_decrypted_by_what_was_accepted_and_into_room_enough() {
        use KeyManagement::{A128Kw, Dir};
        let c = &NoCrypto;
        let bytes = [7u8; 16];
        let shared = oct(&bytes);
        let both = Decrypter::new(c, &shared, KeyAlgs::ALL, Encs::ALL).unwrap();
        let try_with = |d: &Decrypter<'_, NoCrypto>, token: &str, room: usize| {
            let mut store = [0u8; 64];
            let mut out = vec![0xffu8; room];
            let jwe = Compact::parse(token.as_bytes()).unwrap();
            let said = jwe.header(&mut store, Scratch::new().storage()).unwrap();
            let result = jwe.decrypt(c, d, &said, &mut out).map(<[u8]>::to_vec);
            // nothing is left in it of what did not decrypt
            assert!(result.is_ok() || out.iter().all(|b| *b == 0), "{token}");
            result
        };
        let direct = b64(br#"{"alg":"dir","enc":"A128GCM"}"#);
        let (iv, tag) = (b64(&[0; 12]), b64(&[0; 16]));

        let token = format!("{direct}..{iv}.AAAA.{tag}");
        let wraps = Decrypter::new(c, &shared, KeyAlgs::of(&[A128Kw]), Encs::ALL).unwrap();
        assert_eq!(try_with(&wraps, &token, 16), Err(Error::Algorithm));
        let cbc = Encs::of(&[Encryption::A128CbcHs256, Encryption::A256Gcm]);
        let other = Decrypter::new(c, &shared, KeyAlgs::of(&[Dir]), cbc).unwrap();
        assert_eq!(try_with(&other, &token, 16), Err(Error::Algorithm));
        // a key that says what content it is for is for no other
        let named = shared.with_alg(Alg::Encryption(Encryption::A128CbcHs256));
        let held = Decrypter::new(c, &named, KeyAlgs::ALL, Encs::ALL).unwrap();
        assert_eq!(
            try_with(&held, &token, 16),
            Err(Error::Refused(Refusal::Alg))
        );

        // and `out` is to hold the longer of the key and the ciphertext
        let jwe = Compact::parse(token.as_bytes()).unwrap();
        assert_eq!(jwe.decrypt_len(), Some(3));
        assert_eq!(try_with(&both, &token, 2), Err(Error::BufferTooSmall));
    }
}
