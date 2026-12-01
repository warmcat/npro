//! The key derivations a backend gets from its hash and its HMAC, held
//! to the RFCs' vectors with no crypto library: the backend here has
//! npro-core's SHA-1 and an HMAC written over it, and nothing else.
//!
//! The vectors are the SHA-1 ones each RFC gives.  Where there is none
//! (the concatenation KDF, the tls 1.3 label), the value is what
//! Python's `hashlib` and `hmac` make of the construction as its
//! standard writes it; the standards' own SHA-256 vectors are held to a
//! real backend by `npro_test::gencrypto`.

// held to clippy's rules for tests
#[cfg(test)]
mod kdf {
    use core::num::NonZeroU32;

    use npro_core::sha1::Sha1;
    use npro_gencrypto::{Digest, Error, HashAlg, Hashed, Hasher, Hmac, Kdf, Mac, Op};
    use zeroize as _;

    /// A backend of SHA-1 alone.
    struct Sha1Only;

    struct Hashing(Sha1);

    impl Hasher for Hashing {
        fn update(&mut self, data: &[u8]) {
            self.0.update(data);
        }

        fn finish(self) -> Hashed {
            Hashed::new(&self.0.finish()).unwrap()
        }
    }

    impl Digest for Sha1Only {
        type Hasher = Hashing;

        fn hasher(&self, alg: HashAlg) -> Result<Hashing, Error> {
            match alg {
                HashAlg::Sha1 => Ok(Hashing(Sha1::new())),
                HashAlg::Md5 | HashAlg::Sha256 | HashAlg::Sha384 | HashAlg::Sha512 => {
                    Err(Error::Unsupported(Op::Hash(alg)))
                }
            }
        }
    }

    /// HMAC (RFC 2104) over SHA-1.
    struct Hmacing {
        inner: Sha1,
        outer: Sha1,
    }

    impl Hmac for Hmacing {
        fn update(&mut self, data: &[u8]) {
            self.inner.update(data);
        }

        fn finish(mut self) -> Hashed {
            self.outer.update(&self.inner.finish());
            Hashed::new(&self.outer.finish()).unwrap()
        }
    }

    impl Mac for Sha1Only {
        type Hmac = Hmacing;

        fn hmac(&self, alg: HashAlg, key: &[u8]) -> Result<Hmacing, Error> {
            match alg {
                HashAlg::Sha1 => {}
                HashAlg::Md5 | HashAlg::Sha256 | HashAlg::Sha384 | HashAlg::Sha512 => {
                    return Err(Error::Unsupported(Op::Hmac(alg)));
                }
            }
            let mut block = [0u8; 64];
            if key.len() > block.len() {
                block[..20].copy_from_slice(&Sha1::digest(key));
            } else {
                block[..key.len()].copy_from_slice(key);
            }
            let (mut inner, mut outer) = (Sha1::new(), Sha1::new());
            inner.update(&block.map(|b| b ^ 0x36));
            outer.update(&block.map(|b| b ^ 0x5c));
            Ok(Hmacing { inner, outer })
        }
    }

    impl Kdf for Sha1Only {}

    fn hex(s: &str) -> Vec<u8> {
        s.as_bytes()
            .chunks(2)
            .map(|pair| u8::from_str_radix(core::str::from_utf8(pair).unwrap(), 16).unwrap())
            .collect()
    }

    #[test]
    fn the_hmac_these_tests_stand_on_is_rfc_2202s() {
        let c = Sha1Only;
        let mac = |key: &[u8], data: &[u8]| c.mac(HashAlg::Sha1, key, &[data]).unwrap();
        assert_eq!(
            mac(&[0x0b; 20], b"Hi There").as_ref(),
            hex("b617318655057264e28bc0b6fb378c8ef146be00")
        );
        assert_eq!(
            mac(b"Jefe", b"what do ya want for nothing?").as_ref(),
            hex("effcdf6ae5eb2fa2d27416d5f184df9c259a7c79")
        );
        assert_eq!(
            mac(
                &[0xaa; 80],
                b"Test Using Larger Than Block-Size Key - Hash Key First"
            )
            .as_ref(),
            hex("aa4ae5e15272d00e95705637ce8a3b55ed402112")
        );
        // in parts as whole
        assert_eq!(
            c.mac(
                HashAlg::Sha1,
                b"Jefe",
                &[b"what do ya ", b"", b"want for nothing?"]
            )
            .unwrap(),
            mac(b"Jefe", b"what do ya want for nothing?")
        );
    }

    #[test]
    fn an_hmac_verifies_its_own_tag_whole_and_nothing_else() {
        let c = Sha1Only;
        let tag = hex("effcdf6ae5eb2fa2d27416d5f184df9c259a7c79");
        let begin = || {
            let mut h = c.hmac(HashAlg::Sha1, b"Jefe").unwrap();
            h.update(b"what do ya want for nothing?");
            h
        };
        assert_eq!(begin().verify(&tag), Ok(()));
        // cut short is not it: a tag of no bytes would else verify
        assert_eq!(begin().verify(&tag[..19]), Err(Error::Failed));
        assert_eq!(begin().verify(&[]), Err(Error::Failed));
        let mut wrong = tag.clone();
        wrong[19] ^= 1;
        assert_eq!(begin().verify(&wrong), Err(Error::Failed));
    }

    #[test]
    fn hkdf_is_rfc_5869s() {
        let c = Sha1Only;
        // A.4: SHA-1, basic
        {
            let prk = c
                .hkdf_extract(
                    HashAlg::Sha1,
                    &hex("000102030405060708090a0b0c"),
                    &[0x0b; 11],
                )
                .unwrap();
            assert_eq!(
                prk.as_ref(),
                hex("9b6c18c432a7bf8f0e71c8eb88f4b30baa2ba243")
            );
            let mut okm = [0u8; 42];
            c.hkdf_expand(
                HashAlg::Sha1,
                prk.as_ref(),
                &[&hex("f0f1f2f3f4f5f6f7f8f9")],
                &mut okm,
            )
            .unwrap();
            assert_eq!(
                okm.to_vec(),
                hex(
                    "085a01ea1b10f36933068b56efa5ad81a4f14b822f5b091568a9cdd4f155fda2c22e422478d305f3f896"
                )
            );
        }

        // A.5: longer inputs and output, the info given in parts
        {
            let ikm: Vec<u8> = (0x00..0x50).collect();
            let salt: Vec<u8> = (0x60..0xb0).collect();
            let info: Vec<u8> = (0xb0..=0xff).collect();
            let prk = c.hkdf_extract(HashAlg::Sha1, &salt, &ikm).unwrap();
            assert_eq!(
                prk.as_ref(),
                hex("8adae09a2a307059478d309b26c4115a224cfaf6")
            );
            let mut okm = [0u8; 82];
            c.hkdf_expand(
                HashAlg::Sha1,
                prk.as_ref(),
                &[&info[..7], &info[7..]],
                &mut okm,
            )
            .unwrap();
            assert_eq!(
                okm.to_vec(),
                hex(
                    "0bd770a74d1160f7c9f12cd5912a06ebff6adcae899d92191fe4305673ba2ffe8fa3f1a4e5ad79f3f334b3b202b2173c486ea37ce3d397ed034c7f9dfeb15c5e927336d0441f4c4300e2cff0d0900b52d3b4"
                )
            );
        }

        // A.6: no salt, which is a hash's length of zeros, and no info
        {
            let prk = c.hkdf_extract(HashAlg::Sha1, &[], &[0x0b; 22]).unwrap();
            assert_eq!(
                prk.as_ref(),
                hex("da8c8a73c7fa77288ec6f5e7c297786aa0d32d01")
            );
            let mut okm = [0u8; 42];
            c.hkdf_expand(HashAlg::Sha1, prk.as_ref(), &[], &mut okm)
                .unwrap();
            assert_eq!(
                okm.to_vec(),
                hex(
                    "0ac1af7002b3d761d1e55298da9d0506b9ae52057220a306e07b6b87e8df21d0ea00033de03984d34918"
                )
            );
        }
    }

    #[test]
    fn hkdf_gives_255_hashes_and_no_more() {
        let c = Sha1Only;
        let mut most = vec![0u8; 255 * 20];
        assert_eq!(
            c.hkdf_expand(HashAlg::Sha1, &[1; 20], &[], &mut most),
            Ok(())
        );
        let mut more = vec![0u8; 255 * 20 + 1];
        assert_eq!(
            c.hkdf_expand(HashAlg::Sha1, &[1; 20], &[], &mut more),
            Err(Error::Length)
        );
        // nothing asked is nothing done
        assert_eq!(c.hkdf_expand(HashAlg::Sha1, &[1; 20], &[], &mut []), Ok(()));
    }

    #[test]
    fn the_tls13_label_is_rfc_8446s_structure() {
        let c = Sha1Only;
        let secret: Vec<u8> = (0..20).collect();
        let mut out = [0u8; 16];
        c.hkdf_expand_label(HashAlg::Sha1, &secret, b"key", b"ctx", &mut out)
            .unwrap();
        assert_eq!(out.to_vec(), hex("210f24a714bf72cf57c2f81a1b5523bf"));
        // "tls13 " and the label share one byte of length
        assert_eq!(
            c.hkdf_expand_label(HashAlg::Sha1, &secret, &[b'x'; 249], b"", &mut out),
            Ok(())
        );
        assert_eq!(
            c.hkdf_expand_label(HashAlg::Sha1, &secret, &[b'x'; 250], b"", &mut out),
            Err(Error::Length)
        );
        assert_eq!(
            c.hkdf_expand_label(HashAlg::Sha1, &secret, b"key", &[0; 256], &mut out),
            Err(Error::Length)
        );
    }

    #[test]
    fn pbkdf2_is_rfc_6070s() {
        let c = Sha1Only;
        let derive = |password: &[u8], salt: &[u8], iterations: u32, len: usize| {
            let mut out = vec![0u8; len];
            c.pbkdf2(
                HashAlg::Sha1,
                password,
                salt,
                NonZeroU32::new(iterations).unwrap(),
                &mut out,
            )
            .unwrap();
            out
        };
        assert_eq!(
            derive(b"password", b"salt", 1, 20),
            hex("0c60c80f961f0e71f3a9b524af6012062fe037a6")
        );
        assert_eq!(
            derive(b"password", b"salt", 2, 20),
            hex("ea6c014dc72d6f8ccd1ed92ace1d41f0d8de8957")
        );
        // Miri gives each allocation an address of its own: the thousands
        // of HMACs below run a 32-bit target out of them.  The 64-bit
        // Miri runs, big-endian among them, keep the rest
        if cfg!(all(miri, target_pointer_width = "32")) {
            return;
        }
        assert_eq!(
            derive(b"password", b"salt", 4096, 20),
            hex("4b007901b765489abead49d926f721d065a429c1")
        );
        // more than one hash of output
        assert_eq!(
            derive(
                b"passwordPASSWORDpassword",
                b"saltSALTsaltSALTsaltSALTsaltSALTsalt",
                4096,
                25
            ),
            hex("3d2eec4fe41c849b80c8d83662c0e44a8b291a964cf2f07038")
        );
        // a NUL is a byte like another
        assert_eq!(
            derive(b"pass\0word", b"sa\0lt", 4096, 16),
            hex("56fa6aa75548099dcc37d7f03425e0c3")
        );
    }

    #[test]
    fn the_concat_kdf_counts_from_one_before_the_secret() {
        let c = Sha1Only;
        let z: Vec<u8> = (0..32).collect();
        let mut out = [0u8; 45];
        c.concat_kdf(HashAlg::Sha1, &z, &[b"A128GCM", b"Alice", b"Bob"], &mut out)
            .unwrap();
        assert_eq!(
            out.to_vec(),
            hex(
                "4a7dedd39a46bf5af578ea13d7c18be85c6f337be7f362d9ec43ec67652dbfc0cfebf77aa93394a562a341ad4f"
            )
        );
    }

    #[test]
    fn what_the_backend_has_not_is_said_by_what_is_built_on_it() {
        let c = Sha1Only;
        let mut out = [0u8; 8];
        assert_eq!(
            c.hkdf_expand(HashAlg::Sha256, &[1; 32], &[], &mut out),
            Err(Error::Unsupported(Op::Hmac(HashAlg::Sha256)))
        );
        assert_eq!(
            c.concat_kdf(HashAlg::Sha512, &[1; 32], &[], &mut out),
            Err(Error::Unsupported(Op::Hash(HashAlg::Sha512)))
        );
    }
}
