//! The `npro jwk`, `jws` and `jwe` commands: keys made, what is signed
//! verified, what is encrypted decrypted, what C's tools made read, and
//! what they say and exit with when they cannot.

#![expect(
    unused_crate_dependencies,
    reason = "an integration test sees all of its crate's dependencies; this one runs the npro binary, with npro-test's scratch directory for its files"
)]

// held to clippy's rules for tests
#[cfg(test)]
mod jose {
    use std::io::Write;
    use std::path::Path;
    use std::process::{Command, Stdio};

    use npro_test::Scratch;

    /// What a run of `npro` came to.
    struct Ran {
        code: Option<i32>,
        out: Vec<u8>,
        err: String,
    }

    impl Ran {
        /// What it wrote, having exited 0.
        fn ok(self) -> Vec<u8> {
            assert_eq!(self.code, Some(0), "{}", self.err);
            self.out
        }

        /// Exited 1 having written nothing, and said something that
        /// begins as `begins`.
        fn failed_as(self, begins: &str) {
            let said = self.failed();
            assert!(said.starts_with(begins), "{said}");
        }

        /// Exited 1 having written nothing, and said something that
        /// ends as `ends`.
        fn failed_ending(self, ends: &str) {
            let said = self.failed();
            assert!(said.ends_with(ends), "{said}");
        }

        /// What it said, having exited 1 and written nothing.
        fn failed(self) -> String {
            assert_eq!(self.code, Some(1), "{}", self.err);
            assert_eq!(self.out, b"", "written, and failed");
            self.err
        }
    }

    fn npro(args: &[&str], stdin: &[u8]) -> Ran {
        let mut child = Command::new(env!("CARGO_BIN_EXE_npro"))
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        // it may have gone before it read: that is its to say
        drop(child.stdin.take().unwrap().write_all(stdin));
        let done = child.wait_with_output().unwrap();
        Ran {
            code: done.status.code(),
            out: done.stdout,
            err: String::from_utf8_lossy(&done.stderr).into_owned(),
        }
    }

    /// A directory of this test's own, there for as long as it is held.
    fn scratch(name: &str) -> Scratch {
        Scratch::new(&format!("jose-{name}")).unwrap()
    }

    /// A key made by `npro jwk` with `options`: its private and its
    /// public file, in `dir`.
    fn key(dir: &Path, name: &str, options: &[&str]) -> (String, String) {
        let private = dir.join(format!("{name}.private.json"));
        let public = dir.join(format!("{name}.public.json"));
        let mut args = vec!["jwk"];
        args.extend_from_slice(options);
        let symmetric = options.contains(&"OCT");
        if !symmetric {
            args.extend_from_slice(&["--public", public.to_str().unwrap()]);
        }
        std::fs::write(&private, npro(&args, b"").ok()).unwrap();
        let private = private.to_str().unwrap().to_owned();
        if symmetric {
            (private.clone(), private)
        } else {
            (private, public.to_str().unwrap().to_owned())
        }
    }

    /// npro-jose's tests' files, which C's tools made.
    fn fixture(path: &str) -> String {
        format!(
            "{}/../crates/npro-jose/tests/{path}",
            env!("CARGO_MANIFEST_DIR")
        )
    }

    const PAYLOAD: &[u8] = b"{\"iss\":\"npro\",\"sub\":\"signed by npro jws\"}";

    #[test]
    fn a_key_is_made_as_asked() {
        let scratch = scratch("jwk");
        let dir = scratch.path();
        for (name, options, has) in [
            ("rsa", &["-t", "RSA", "-b", "2048"][..], "\"kty\":\"RSA\""),
            ("oct", &["-t", "OCT", "-b", "128"], "\"kty\":\"oct\""),
            ("p256", &["-t", "EC"], "\"crv\":\"P-256\""),
            (
                "p384",
                &["-t", "EC", "--curve", "P-384"],
                "\"crv\":\"P-384\"",
            ),
            ("p521", &["-t", "EC", "-v", "P-521"], "\"crv\":\"P-521\""),
            ("ed", &["-t", "OKP"], "\"crv\":\"Ed25519\""),
            (
                "x",
                &["-t", "OKP", "--curve", "X25519"],
                "\"crv\":\"X25519\"",
            ),
        ] {
            let (private, public) = key(dir, name, options);
            let private = std::fs::read_to_string(private).unwrap();
            assert!(private.contains(has), "{private}");
            assert!(private.ends_with("}\n"), "{private}");
            let secret = if name == "oct" {
                "\"k\":\""
            } else {
                "\"d\":\""
            };
            assert!(private.contains(secret), "{name}");
            if name != "oct" {
                let public = std::fs::read_to_string(public).unwrap();
                assert!(public.contains(has), "{public}");
                assert!(!public.contains(secret), "{name}: a secret, in public");
            }
        }
        // what it is told to say of itself, it says, and its public
        // half says what a public key may
        let (private, public) = key(
            dir,
            "said",
            &[
                "-t",
                "EC",
                "--kid",
                "a \"key\"",
                "--use",
                "sig",
                "--alg",
                "ES256",
                "--key-ops",
                "sign verify",
            ],
        );
        let private = std::fs::read_to_string(private).unwrap();
        for member in [
            r#""alg":"ES256""#,
            r#""key_ops":["sign","verify"]"#,
            r#""kid":"a \"key\"""#,
            r#""use":"sig""#,
        ] {
            assert!(private.contains(member), "{member}: {private}");
        }
        let public = std::fs::read_to_string(public).unwrap();
        assert!(public.contains(r#""key_ops":["verify"]"#), "{public}");
        // a 128-bit symmetric key is 16 bytes: 22 characters
        let (oct, _) = key(dir, "oct16", &["-t", "OCT", "-b", "128"]);
        let oct = std::fs::read_to_string(oct).unwrap();
        let k = oct.split("\"k\":\"").nth(1).unwrap();
        assert_eq!(k.find('"'), Some(22), "{oct}");
    }

    #[test]
    fn a_key_the_library_has_not_is_not_made() {
        npro(&["jwk", "-t", "OKP", "--curve", "Ed448"], b"").failed_as("npro: making the key: ");
    }

    #[test]
    fn what_is_signed_verifies() {
        let scratch = scratch("jws");
        let dir = scratch.path();
        let rsa = key(dir, "rsa", &["-t", "RSA", "-b", "2048"]);
        let oct = key(dir, "oct", &["-t", "OCT", "-b", "512"]);
        let p256 = key(dir, "p256", &["-t", "EC", "--kid", "p256-1"]);
        let p384 = key(dir, "p384", &["-t", "EC", "--curve", "P-384"]);
        let p521 = key(dir, "p521", &["-t", "EC", "--curve", "P-521"]);
        let ed = key(dir, "ed", &["-t", "OKP"]);
        for (alg, (private, public)) in [
            ("HS256", &oct),
            ("HS384", &oct),
            ("HS512", &oct),
            ("RS256", &rsa),
            ("RS384", &rsa),
            ("RS512", &rsa),
            ("PS256", &rsa),
            ("PS384", &rsa),
            ("PS512", &rsa),
            ("ES256", &p256),
            ("ES384", &p384),
            ("ES512", &p521),
            ("EdDSA", &ed),
        ] {
            let token = npro(&["jws", "-s", alg, "-k", private], PAYLOAD).ok();
            assert_eq!(token.split(|b| *b == b'.').count(), 3, "{alg}");
            // nothing after it, as C's tools write one; white space
            // after one is passed over.  The last character is
            // base64url, so it may be '-' or '_' as well: an ES384 or
            // ES512 signature fills its last one's six bits
            assert!(
                token
                    .last()
                    .is_some_and(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_')),
                "{alg}"
            );
            let mut lined = token.clone();
            lined.extend_from_slice(b"\r\n");
            assert_eq!(npro(&["jws", "-k", public], &lined).ok(), PAYLOAD, "{alg}");
            for with in [private, public] {
                assert_eq!(npro(&["jws", "-k", with], &token).ok(), PAYLOAD, "{alg}");
            }
            let json = npro(&["jws", "-f", "-s", alg, "-k", private], PAYLOAD).ok();
            assert!(json.starts_with(b"{\"payload\":\""), "{alg}");
            assert_eq!(npro(&["jws", "-f", "-k", public], &json).ok(), PAYLOAD);
            // one form is not read as the other
            npro(&["jws", "-k", public], &json).failed();
            npro(&["jws", "-f", "-k", public], &token).failed();

            // a payload that is not what was signed
            let mut changed = token.clone();
            let at = changed.iter().position(|b| *b == b'.').unwrap() + 2;
            changed[at] = if changed[at] == b'A' { b'B' } else { b'A' };
            npro(&["jws", "-k", public], &changed)
                .failed_as("npro: verifying: the signature does not verify\n");
        }
        // the key's kid is the token's
        let token = npro(&["jws", "-s", "ES256", "-k", &p256.0], PAYLOAD).ok();
        assert!(
            token.starts_with(b"eyJhbGciOiJFUzI1NiIsImtpZCI6InAyNTYtMSJ9."),
            "{}",
            String::from_utf8_lossy(&token)
        );
        // another key's signature; a key of another kind; a public key
        // does not sign
        let other = key(dir, "other", &["-t", "EC"]);
        npro(&["jws", "-k", &other.1], &token).failed();
        npro(&["jws", "-k", &rsa.1], &token).failed_as("npro: verifying: ");
        npro(&["jws", "-s", "ES256", "-k", &p256.1], PAYLOAD).failed_as("npro: the key: ");
        npro(&["jws", "-s", "ES384", "-k", &p256.0], PAYLOAD).failed_as("npro: the key: ");
    }

    #[test]
    fn a_key_is_held_to_what_it_says() {
        let scratch = scratch("held");
        let dir = scratch.path();
        let enc = key(dir, "enc", &["-t", "EC", "--use", "enc"]);
        npro(&["jws", "-s", "ES256", "-k", &enc.0], PAYLOAD).failed_as("npro: the key: ");
        let sig = key(dir, "sig", &["-t", "EC", "--use", "sig"]);
        npro(&["jwe", "-e", "ECDH-ES A128GCM", "-k", &sig.1], PAYLOAD).failed_as("npro: the key: ");
        let kw = key(dir, "kw", &["-t", "OCT", "-b", "128", "--alg", "A128KW"]);
        npro(&["jwe", "-e", "A128KW A128GCM", "-k", &kw.0], PAYLOAD).ok();
        npro(&["jwe", "-e", "dir A128GCM", "-k", &kw.0], PAYLOAD).failed();
        npro(&["jws", "-s", "HS256", "-k", &kw.0], PAYLOAD).failed();
    }

    #[test]
    fn what_is_encrypted_decrypts() {
        let scratch = scratch("jwe");
        let dir = scratch.path();
        let rsa = key(dir, "rsa", &["-t", "RSA", "-b", "2048"]);
        let oct128 = key(dir, "oct128", &["-t", "OCT", "-b", "128"]);
        let oct192 = key(dir, "oct192", &["-t", "OCT", "-b", "192"]);
        let oct256 = key(dir, "oct256", &["-t", "OCT"]);
        let oct512 = key(dir, "oct512", &["-t", "OCT", "-b", "512"]);
        let p256 = key(dir, "p256", &["-t", "EC", "--use", "enc"]);
        let p521 = key(dir, "p521", &["-t", "EC", "--curve", "P-521"]);
        let plain = b"encrypted by npro jwe\n\0, and not only text";
        for (algs, (private, public)) in [
            ("RSA-OAEP A128CBC-HS256", &rsa),
            ("RSA-OAEP-256 A256GCM", &rsa),
            ("A128KW A128GCM", &oct128),
            ("A192KW A192CBC-HS384", &oct192),
            ("A256KW A256CBC-HS512", &oct256),
            ("dir A256GCM", &oct256),
            ("dir A256CBC-HS512", &oct512),
            ("ECDH-ES A192GCM", &p256),
            ("ECDH-ES+A128KW A128CBC-HS256", &p256),
            ("ECDH-ES+A192KW A256GCM", &p521),
            ("ECDH-ES+A256KW A256CBC-HS512", &p521),
        ] {
            let jwe = npro(&["jwe", "-e", algs, "-k", public], plain).ok();
            assert_eq!(jwe.split(|b| *b == b'.').count(), 5, "{algs}");
            assert_eq!(npro(&["jwe", "-k", private], &jwe).ok(), plain, "{algs}");
            // never the same twice
            assert_ne!(npro(&["jwe", "-e", algs, "-k", public], plain).ok(), jwe);
            let json = npro(&["jwe", "-f", "-e", algs, "-k", public], plain).ok();
            assert!(json.starts_with(b"{\"ciphertext\":\""), "{algs}");
            assert_eq!(npro(&["jwe", "-f", "-k", private], &json).ok(), plain);

            // its last part, the tag, changed
            let mut changed = jwe.clone();
            let at = changed.iter().rposition(|b| *b == b'.').unwrap() + 1;
            changed[at] = if changed[at] == b'A' { b'B' } else { b'A' };
            npro(&["jwe", "-k", private], &changed)
                .failed_as("npro: decrypting: does not decrypt\n");
        }
        // a public key does not decrypt, nor another's private one
        let jwe = npro(&["jwe", "-e", "ECDH-ES A128GCM", "-k", &p256.1], plain).ok();
        npro(&["jwe", "-k", &p256.1], &jwe).failed_as("npro: the key: ");
        let other = key(dir, "other", &["-t", "EC"]);
        npro(&["jwe", "-k", &other.0], &jwe).failed_as("npro: decrypting: does not decrypt\n");
        // nothing at all is encrypted, and decrypts to nothing
        let empty = npro(&["jwe", "-e", "dir A256GCM", "-k", &oct256.0], b"").ok();
        assert_eq!(npro(&["jwe", "-k", &oct256.0], &empty).ok(), b"");
    }

    #[test]
    fn what_c_made_is_read() {
        let payload = br#"{"iss":"c","exp":4102444800,"sub":"signed by lws-crypto-jws"}"#;
        for (token, key, flattened) in [
            ("jws/c/hs256.jws", "keys/c/oct-256.private.json", false),
            ("jws/c/rs256.jws", "keys/c/rsa-2048.public.json", false),
            ("jws/c/es256.jws", "keys/c/ec-p256.public.json", false),
            ("jws/c/es512.jws", "keys/c/ec-p521.public.json", false),
            (
                "jws/c/es256.flattened.json",
                "keys/c/ec-p256.public.json",
                true,
            ),
        ] {
            let text = std::fs::read(fixture(token)).unwrap();
            let key = fixture(key);
            let mut args = vec!["jws", "-k", &key];
            if flattened {
                args.push("-f");
            }
            assert_eq!(npro(&args, &text).ok(), payload, "{token}");
        }
        // signed by C with a key that says it is for encryption; C's
        // public half of it no longer says, so verifies
        let for_encryption = std::fs::read(fixture("jws/c/es384.jws")).unwrap();
        npro(
            &["jws", "-k", &fixture("keys/c/ec-p384.private.json")],
            &for_encryption,
        )
        .failed_as("npro: the key: the key's \"use\" is for something else\n");
        npro(
            &["jws", "-k", &fixture("keys/c/ec-p384.public.json")],
            &for_encryption,
        )
        .ok();

        let plain = b"encrypted by lws-crypto-jwe, for npro to decrypt";
        for (jwe, key, flattened) in [
            (
                "jwe/c/rsa-oaep.a128gcm.jwe",
                "keys/c/rsa-4096.private.json",
                false,
            ),
            (
                "jwe/c/rsa-oaep.a256gcm.flattened.json",
                "keys/c/rsa-4096.private.json",
                true,
            ),
            (
                "jwe/c/a128kw.a128cbc-hs256.jwe",
                "jwe/c/oct-128.key.json",
                false,
            ),
            (
                "jwe/c/ecdh-es-a256kw.p521.a256cbc-hs512.jwe",
                "jwe/c/ec-p521.private.json",
                false,
            ),
            (
                "jwe/c/ecdh-es-a192kw.p384.a192cbc-hs384.flattened.json",
                "keys/c/ec-p384.private.json",
                true,
            ),
        ] {
            let sealed = std::fs::read(fixture(jwe)).unwrap();
            let key = fixture(key);
            let mut args = vec!["jwe", "-k", &key];
            if flattened {
                args.push("-f");
            }
            assert_eq!(npro(&args, &sealed).ok(), plain, "{jwe}");
        }
        // C's ECDH-ES with a key in it that should not be there
        let keyed = std::fs::read(fixture("jwe/c/ecdh-es.p256.a128cbc-hs256.jwe")).unwrap();
        npro(
            &["jwe", "-k", &fixture("jwe/c/ec-p256.private.json")],
            &keyed,
        )
        .failed_as("npro: decrypting: does not decrypt\n");
    }

    #[test]
    fn what_cannot_be_done_says_why() {
        let scratch = scratch("refused");
        let dir = scratch.path();
        // not a command line: 2, and the help
        for args in [
            &["jwk"][..],
            &["jwk", "-t", "DSA"],
            &["jws"],
            &["jws", "-k", "key.json", "-s", "none"],
            &["jwe", "-k", "key.json", "-e", "RSA1_5 A128GCM"],
            &["jwe", "-k", "key.json", "--zip"],
        ] {
            let ran = npro(args, b"");
            assert_eq!(ran.code, Some(2), "{args:?}");
            assert_eq!(ran.out, b"");
            assert!(ran.err.starts_with("npro: "), "{}", ran.err);
            assert!(ran.err.contains("\nusage:\n"), "{}", ran.err);
        }
        for tool in ["jwk", "jws", "jwe"] {
            let help = String::from_utf8(npro(&[tool, "--help"], b"").ok()).unwrap();
            for said in [
                "npro jwk -t",
                "npro jws -k",
                "npro jwe -k",
                "--key-ops",
                "-e \"ALG ENC\"",
            ] {
                assert!(help.contains(said), "{said}");
            }
        }
        // no key, and what is not one
        let missing = dir.join("missing.json");
        npro(&["jws", "-k", missing.to_str().unwrap()], b"a.b.c").failed_as("npro: /");
        let not = dir.join("not.json");
        std::fs::write(&not, b"{\"kty\":\"EC\"}").unwrap();
        npro(&["jwe", "-k", not.to_str().unwrap()], b"a.b.c.d.e")
            .failed_ending("not.json: \"crv\" is missing\n");
        let long = dir.join("long.json");
        std::fs::write(&long, vec![b' '; 64 * 1024 + 1]).unwrap();
        npro(&["jws", "-k", long.to_str().unwrap()], b"a.b.c")
            .failed_ending("long.json: more than 65536 bytes\n");
        // what is no token, and more than is read
        let (oct, _) = key(dir, "oct", &["-t", "OCT"]);
        npro(&["jws", "-k", &oct], b"not a token")
            .failed_as("npro: stdin: not a compact token's parts; -f reads flattened JSON\n");
        npro(&["jwe", "-k", &oct], b"a.b.c").failed_as("npro: stdin: not a compact token");
        npro(&["jws", "-k", &oct], b"a.b.=").failed_as("npro: ");
        npro(&["jwe", "-f", "-k", &oct], b"[]").failed_as("npro: reading the JSON: ");
        npro(
            &["jws", "-s", "HS256", "-k", &oct],
            &vec![b'a'; 1024 * 1024 + 1],
        )
        .failed_as("npro: stdin: more than 1048576 bytes\n");
        npro(
            &["jws", "-s", "HS256", "-k", &oct],
            &vec![b'a'; 1024 * 1024],
        )
        .ok();
    }
}
