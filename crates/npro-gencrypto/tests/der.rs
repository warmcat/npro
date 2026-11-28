//! Keys and signatures to and from DER, held to what OpenSSL writes:
//! `tests/keys/README.md` says how its keys were made.

// held to clippy's rules for tests
#[cfg(test)]
mod der {
    use npro_core as _;
    use npro_gencrypto::{
        Curve, EcPrivate, EcPublic, Error, KeyError, Op, RsaPrivate, RsaPublic, der,
    };
    use zeroize as _;

    const RSA_PRIVATE: &[u8] = include_bytes!("keys/rsa.private.der");
    const RSA_PKCS8: &[u8] = include_bytes!("keys/rsa.pkcs8.der");
    const RSA_SPKI: &[u8] = include_bytes!("keys/rsa.spki.der");
    const RSA_PUBLIC: &[u8] = include_bytes!("keys/rsa.public.der");

    /// A curve, and its key as OpenSSL wrote it: private, PKCS#8, public.
    type EcKey = (Curve, &'static [u8], &'static [u8], &'static [u8]);

    const EC: [EcKey; 3] = [
        (
            Curve::P256,
            include_bytes!("keys/p256.private.der"),
            include_bytes!("keys/p256.pkcs8.der"),
            include_bytes!("keys/p256.spki.der"),
        ),
        (
            Curve::P384,
            include_bytes!("keys/p384.private.der"),
            include_bytes!("keys/p384.pkcs8.der"),
            include_bytes!("keys/p384.spki.der"),
        ),
        (
            Curve::P521,
            include_bytes!("keys/p521.private.der"),
            include_bytes!("keys/p521.pkcs8.der"),
            include_bytes!("keys/p521.spki.der"),
        ),
    ];

    /// What `write` writes, given a buffer of `room` full of something
    /// else, which it must leave zeroed past what it wrote.
    fn written(room: usize, write: impl FnOnce(&mut [u8]) -> Result<usize, Error>) -> Vec<u8> {
        let mut out = vec![0xffu8; room];
        let n = write(&mut out).unwrap();
        assert!(out[n..].iter().all(|b| *b == 0));
        out.truncate(n);
        out
    }

    #[test]
    fn an_rsa_key_is_written_in_every_form_as_openssl_writes_it() {
        let key = der::rsa_from_private_key(RSA_PRIVATE).unwrap();
        assert_eq!(key.public().bits(), 2048);
        assert_eq!(key.public().e(), [1, 0, 1]);
        let room = der::rsa_pkcs8_max(key.public().size());
        assert_eq!(
            written(room, |out| der::rsa_private_key(&key, out)),
            RSA_PRIVATE
        );
        assert_eq!(written(room, |out| der::rsa_pkcs8(&key, out)), RSA_PKCS8);
        assert_eq!(
            written(room, |out| der::rsa_spki(&key.public(), out)),
            RSA_SPKI
        );
        assert_eq!(
            written(room, |out| der::rsa_public_key(&key.public(), out)),
            RSA_PUBLIC
        );
    }

    #[test]
    fn an_rsa_key_is_read_from_pkcs8_as_from_its_own_form() {
        let a = der::rsa_from_private_key(RSA_PRIVATE).unwrap();
        let b = der::rsa_from_pkcs8(RSA_PKCS8).unwrap();
        assert_eq!(a, b);
        assert!(b.crt().is_some());
    }

    #[test]
    fn what_is_not_an_rsa_key_in_der_is_refused() {
        let bad = Err(Error::Key(KeyError::Encoding));
        // cut short anywhere, or with something after it
        for cut in [0, 1, 4, 100, RSA_PKCS8.len() - 1] {
            assert_eq!(der::rsa_from_pkcs8(&RSA_PKCS8[..cut]), bad, "{cut}");
        }
        let mut longer = RSA_PKCS8.to_vec();
        longer.push(0);
        assert_eq!(der::rsa_from_pkcs8(&longer), bad);
        let mut trailed = RSA_PRIVATE.to_vec();
        trailed.push(0);
        assert_eq!(der::rsa_from_private_key(&trailed), bad);
        // the one form is not the other
        assert_eq!(der::rsa_from_pkcs8(RSA_PRIVATE), bad);
        assert_eq!(der::rsa_from_private_key(RSA_PKCS8), bad);
        // an EC key in PKCS#8 is not an RSA key
        assert_eq!(der::rsa_from_pkcs8(EC[0].2), bad);
        // version 1, which is more than two primes
        let mut multi = RSA_PRIVATE.to_vec();
        assert_eq!(multi[4..7], [0x02, 0x01, 0x00]);
        multi[6] = 1;
        assert_eq!(der::rsa_from_private_key(&multi), bad);
    }

    #[test]
    fn an_rsa_key_without_crt_terms_has_no_der() {
        let public = RsaPublic::new(&[0xc3, 0x01], &[1, 0, 1]).unwrap();
        let key = RsaPrivate::new(public, &[0x55], None).unwrap();
        let mut out = [0u8; 64];
        assert_eq!(
            der::rsa_pkcs8(&key, &mut out),
            Err(Error::Unsupported(Op::RsaNoCrt))
        );
        assert_eq!(
            der::rsa_private_key(&key, &mut out),
            Err(Error::Unsupported(Op::RsaNoCrt))
        );
    }

    #[test]
    fn a_buffer_too_small_is_said_and_left_holding_nothing() {
        let key = der::rsa_from_private_key(RSA_PRIVATE).unwrap();
        for len in [0, 1, 16, RSA_PRIVATE.len() - 1] {
            let mut out = vec![0xffu8; len];
            assert_eq!(
                der::rsa_private_key(&key, &mut out),
                Err(Error::BufferTooSmall),
                "{len}"
            );
            assert!(out.iter().all(|b| *b == 0), "{len}");
        }
        // and exactly enough is enough
        let mut out = vec![0u8; RSA_PRIVATE.len()];
        assert_eq!(der::rsa_private_key(&key, &mut out), Ok(RSA_PRIVATE.len()));
    }

    /// The secret number in an `ECPrivateKey` as OpenSSL writes one: after
    /// the sequence's header (longer on the two larger curves), the
    /// version and the octet string's header.
    fn secret(private: &[u8], curve: Curve) -> &[u8] {
        let rest = match curve {
            Curve::P256 => &private[2..],
            Curve::P384 | Curve::P521 => &private[3..],
        };
        assert_eq!(rest[..4], [0x02, 0x01, 0x01, 0x04]);
        assert_eq!(usize::from(rest[4]), curve.size());
        &rest[5..][..curve.size()]
    }

    #[test]
    fn an_ec_key_is_written_in_every_form_as_openssl_writes_it() {
        for (curve, private, pkcs8, spki) in EC {
            // the point is the last thing in each of OpenSSL's forms
            let point = spki.rchunks(curve.size() * 2 + 1).next().unwrap();
            let public = EcPublic::from_sec1(curve, point).unwrap();
            let key = EcPrivate::new(public, secret(private, curve)).unwrap();
            let room = der::EC_DER_MAX;

            assert_eq!(written(room, |out| der::ec_spki(&public, out)), spki);
            assert_eq!(
                written(room, |out| der::ec_private_key(&key, out)),
                private,
                "{curve}"
            );
            assert_eq!(
                written(room, |out| der::ec_pkcs8(&key, out)),
                pkcs8,
                "{curve}"
            );

            let mut again = [0u8; EcPublic::SEC1_MAX_LEN];
            let n = public.sec1(&mut again).unwrap();
            assert_eq!(&again[..n], point, "{curve}");
        }
    }

    #[test]
    fn a_point_that_is_not_uncompressed_or_not_the_curves_is_refused() {
        let (curve, _, _, spki) = EC[0];
        let point = &spki[spki.len() - 65..];
        let mut compressed = point.to_vec();
        compressed[0] = 2;
        assert_eq!(
            EcPublic::from_sec1(curve, &compressed),
            Err(KeyError::Encoding)
        );
        assert_eq!(
            EcPublic::from_sec1(curve, &point[..64]),
            Err(KeyError::Length)
        );
        assert_eq!(
            EcPublic::from_sec1(Curve::P384, point),
            Err(KeyError::Length)
        );
        assert_eq!(EcPublic::from_sec1(curve, &[]), Err(KeyError::Encoding));
    }

    /// R and S of `len` each, as DER and back.
    fn there_and_back(rs: &[u8], curve: Curve) -> Vec<u8> {
        let mut der = vec![0u8; der::ecdsa_der_max(curve)];
        let n = der::ecdsa_to_der(rs, &mut der).unwrap();
        let mut back = vec![0xffu8; rs.len()];
        assert_eq!(
            der::ecdsa_from_der(&der[..n], curve, &mut back),
            Ok(rs.len())
        );
        assert_eq!(back, rs);
        der.truncate(n);
        der
    }

    #[test]
    fn a_signature_goes_to_der_and_back_whatever_its_numbers() {
        for curve in [Curve::P256, Curve::P384, Curve::P521] {
            let n = curve.size();
            // the largest: a zero goes before each, and P-521's sequence
            // needs the long form of its length
            let der = there_and_back(&vec![0xff; 2 * n], curve);
            assert_eq!(der.len(), der::ecdsa_der_max(curve));
            // the smallest but zero, and zero
            let mut small = vec![0u8; 2 * n];
            small[n - 1] = 1;
            small[2 * n - 1] = 0x7f;
            assert_eq!(
                there_and_back(&small, curve),
                [0x30, 6, 2, 1, 1, 2, 1, 0x7f]
            );
            assert_eq!(
                there_and_back(&vec![0u8; 2 * n], curve),
                [0x30, 6, 2, 1, 0, 2, 1, 0]
            );
            // a top bit set after zeros
            let mut mixed = vec![0u8; 2 * n];
            mixed[n - 2] = 0x80;
            mixed[n] = 0x01;
            there_and_back(&mixed, curve);
        }
    }

    #[test]
    fn a_signature_not_in_der_does_not_verify() {
        let mut out = [0u8; 64];
        let from = |der: &[u8], to: &mut [u8]| der::ecdsa_from_der(der, Curve::P256, to);
        let good = [0x30, 6, 2, 1, 5, 2, 1, 7];
        assert_eq!(from(&good, &mut out), Ok(64));
        for (why, bad) in [
            ("empty", &[][..]),
            ("cut short", &good[..7]),
            ("more after it", &[0x30, 6, 2, 1, 5, 2, 1, 7, 0]),
            ("more inside it", &[0x30, 8, 2, 1, 5, 2, 1, 7, 5, 0]),
            ("one number", &[0x30, 3, 2, 1, 5]),
            ("not a sequence", &[0x31, 6, 2, 1, 5, 2, 1, 7]),
            ("not integers", &[0x30, 6, 4, 1, 5, 2, 1, 7]),
            ("a negative number", &[0x30, 6, 2, 1, 0x85, 2, 1, 7]),
            ("a zero not needed", &[0x30, 7, 2, 2, 0, 5, 2, 1, 7]),
            ("no bytes of number", &[0x30, 5, 2, 0, 2, 1, 7]),
            (
                "a long length not needed",
                &[0x30, 0x81, 6, 2, 1, 5, 2, 1, 7],
            ),
            (
                "a length with a zero at its front",
                &[0x30, 0x82, 0, 6, 2, 1, 5, 2, 1, 7],
            ),
            (
                "an indefinite length",
                &[0x30, 0x80, 2, 1, 5, 2, 1, 7, 0, 0],
            ),
        ] {
            assert_eq!(from(bad, &mut out), Err(Error::Failed), "{why}");
        }
        // a number longer than the curve's
        let mut long = vec![0x30, 37, 2, 33];
        long.extend([1u8; 33]);
        long.extend([2, 1, 7]);
        assert_eq!(from(&long, &mut out), Err(Error::Failed));
        // room for R and S is needed
        assert_eq!(from(&good, &mut out[..63]), Err(Error::BufferTooSmall));
        // and R and S are two halves
        assert_eq!(der::ecdsa_to_der(&[1, 2, 3], &mut out), Err(Error::Length));
        assert_eq!(der::ecdsa_to_der(&[], &mut out), Err(Error::Length));
    }
}
