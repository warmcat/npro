//! aws-lc-rs held to npro-gencrypto's traits by the suite every backend
//! is held to (`npro_test::gencrypto`): vectors no backend made, the
//! standards' own where there are any.
//!
//! [`LACKS`] is the whole of what aws-lc-rs does not do of what the
//! suite tries.  The suite fails if any of it works, if anything else
//! does not, or if `supports()` says otherwise: so this list changes
//! only by someone changing it.

use npro_aws_lc::crypto::AwsLc;
use npro_gencrypto::{AeadAlg, AesKey, AesMode, Curve, HashAlg, OkpCurve, Op, RsaEnc, RsaSig};
use npro_test::gencrypto::{self, Defaults};

/// What aws-lc-rs lacks: the module's own list, as operations.
const LACKS: &[Op] = &[
    // MD5 anywhere
    Op::Hash(HashAlg::Md5),
    Op::Hmac(HashAlg::Md5),
    Op::RsaVerify(RsaSig::Pkcs1, HashAlg::Md5),
    Op::RsaVerify(RsaSig::Pss, HashAlg::Md5),
    Op::RsaSign(RsaSig::Pkcs1, HashAlg::Md5),
    Op::RsaSign(RsaSig::Pss, HashAlg::Md5),
    Op::RsaCrypt(RsaEnc::Oaep(HashAlg::Md5)),
    // SHA-1 in a signature it makes, or in PSS at all
    Op::RsaSign(RsaSig::Pkcs1, HashAlg::Sha1),
    Op::RsaSign(RsaSig::Pss, HashAlg::Sha1),
    Op::RsaVerify(RsaSig::Pss, HashAlg::Sha1),
    // AES in the modes aws-lc-rs has no way in to
    Op::Aes(AesMode::Cfb8, AesKey::K128),
    Op::Aes(AesMode::Cfb8, AesKey::K192),
    Op::Aes(AesMode::Cfb8, AesKey::K256),
    Op::Aes(AesMode::Ofb, AesKey::K128),
    Op::Aes(AesMode::Ofb, AesKey::K192),
    Op::Aes(AesMode::Ofb, AesKey::K256),
    Op::Aes(AesMode::Xts, AesKey::K128),
    Op::Aes(AesMode::Xts, AesKey::K256),
    // a nonce not of 12 bytes or a tag not of 16, and the bare keystream
    Op::AeadLengths(AeadAlg::AesGcm),
    Op::AeadLengths(AeadAlg::ChaCha20Poly1305),
    Op::ChaCha20,
    // RSA under 2048 bits, and without the CRT terms
    Op::RsaBits(1024),
    Op::RsaGenerate(1024),
    Op::RsaNoCrt,
    // ECDSA with a hash that is not the curve's own
    Op::Ecdsa(Curve::P256, HashAlg::Md5),
    Op::Ecdsa(Curve::P256, HashAlg::Sha1),
    Op::Ecdsa(Curve::P256, HashAlg::Sha384),
    Op::Ecdsa(Curve::P256, HashAlg::Sha512),
    Op::Ecdsa(Curve::P384, HashAlg::Md5),
    Op::Ecdsa(Curve::P384, HashAlg::Sha1),
    Op::Ecdsa(Curve::P384, HashAlg::Sha256),
    Op::Ecdsa(Curve::P384, HashAlg::Sha512),
    Op::Ecdsa(Curve::P521, HashAlg::Md5),
    Op::Ecdsa(Curve::P521, HashAlg::Sha1),
    Op::Ecdsa(Curve::P521, HashAlg::Sha256),
    Op::Ecdsa(Curve::P521, HashAlg::Sha384),
    // the 448 bit curves
    Op::Okp(OkpCurve::Ed448),
    Op::Okp(OkpCurve::X448),
    Op::OkpGenerate(OkpCurve::Ed448),
    Op::OkpGenerate(OkpCurve::X448),
];

#[test]
fn aws_lc_does_all_the_suite_tries_but_what_it_is_known_to_lack() {
    let report = gencrypto::run(&AwsLc, LACKS).unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(report.unsupported.len(), LACKS.len());
    assert_eq!(report.passed.len() + LACKS.len(), gencrypto::ops().len());
    // what JOSE needs is among what passed
    for op in [
        Op::Hmac(HashAlg::Sha256),
        Op::RsaVerify(RsaSig::Pkcs1, HashAlg::Sha256),
        Op::RsaSign(RsaSig::Pss, HashAlg::Sha512),
        Op::Ecdsa(Curve::P521, HashAlg::Sha512),
        Op::Okp(OkpCurve::Ed25519),
        Op::RsaCrypt(RsaEnc::Oaep(HashAlg::Sha256)),
        Op::AesKw(AesKey::K192),
        Op::Ecdh(Curve::P256),
        Op::Aead(AeadAlg::AesGcm),
        Op::Aes(AesMode::Cbc, AesKey::K256),
    ] {
        assert!(report.passed.contains(&op), "{op}");
    }
}

/// aws-lc-rs wraps keys itself with 128 and 256 bit keys; npro's own
/// key wrap, and its KDFs, over AWS-LC's AES and hashes must give the
/// same.
#[test]
fn npros_own_constructions_over_aws_lcs_primitives_give_the_same() {
    let report = gencrypto::run(&Defaults(&AwsLc), LACKS).unwrap_or_else(|e| panic!("{e}"));
    for key in [AesKey::K128, AesKey::K192, AesKey::K256] {
        assert!(report.passed.contains(&Op::AesKw(key)), "{key}");
    }
}
