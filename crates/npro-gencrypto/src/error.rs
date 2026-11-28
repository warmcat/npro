//! What can go wrong, and what a backend may say it cannot do.

use core::fmt;

use crate::alg::{AeadAlg, AesKey, AesMode, Curve, HashAlg, KemAlg, OkpCurve, RsaEnc, RsaSig};

/// An operation, as a thing a backend has or has not: what
/// [`Error::Unsupported`] names and [`crate::Crypto::supports`] is asked.
///
/// C's tls libraries differ the same way (no OAEP on `GnuTLS`, no `EdDSA` on
/// `mbedTLS`), and say so by an error when the operation is tried.
///
/// ```
/// use npro_gencrypto::{AesKey, Op};
///
/// assert_eq!(
///     Op::AesKw(AesKey::K192).to_string(),
///     "AES key wrap with a 192 bit key"
/// );
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Op {
    /// A hash.
    Hash(HashAlg),
    /// HMAC over a hash.
    Hmac(HashAlg),
    /// AES in a mode with a key size.
    Aes(AesMode, AesKey),
    /// AES key wrap (RFC 3394) with a key size.
    AesKw(AesKey),
    /// An authenticated cipher.
    Aead(AeadAlg),
    /// An authenticated cipher with a nonce or a tag of a length other
    /// than its usual one.
    AeadLengths(AeadAlg),
    /// `ChaCha20` as a bare keystream.
    ChaCha20,
    /// Signing with RSA.
    RsaSign(RsaSig, HashAlg),
    /// Verifying an RSA signature.
    RsaVerify(RsaSig, HashAlg),
    /// Encrypting or decrypting with RSA.
    RsaCrypt(RsaEnc),
    /// Generating an RSA key of so many bits.
    RsaGenerate(u32),
    /// An RSA key of so many bits.
    RsaBits(u32),
    /// An RSA private key with no CRT terms: `d` alone.
    RsaNoCrt,
    /// A key on a curve: the curve at all.
    EcKey(Curve),
    /// ECDSA on a curve with a hash.
    Ecdsa(Curve, HashAlg),
    /// ECDH on a curve.
    Ecdh(Curve),
    /// Generating a key on a curve.
    EcGenerate(Curve),
    /// `EdDSA`, or a key agreement, on a curve of the octet kind.
    Okp(OkpCurve),
    /// Generating a key on a curve of the octet kind.
    OkpGenerate(OkpCurve),
    /// A key encapsulation mechanism.
    Kem(KemAlg),
    /// Random bytes.
    Random,
}

impl fmt::Display for Op {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Hash(h) => write!(f, "{h}"),
            Self::Hmac(h) => write!(f, "HMAC with {h}"),
            Self::Aes(mode, key) => write!(f, "AES-{mode} with a {key} bit key"),
            Self::AesKw(key) => write!(f, "AES key wrap with a {key} bit key"),
            Self::Aead(a) => write!(f, "{a}"),
            Self::AeadLengths(a) => write!(f, "{a} with a nonce or tag not of its usual length"),
            Self::ChaCha20 => f.write_str("ChaCha20 as a bare keystream"),
            Self::RsaSign(pad, h) => write!(f, "signing with RSA {pad} and {h}"),
            Self::RsaVerify(pad, h) => write!(f, "verifying RSA {pad} with {h}"),
            Self::RsaCrypt(pad) => write!(f, "RSA encryption, {pad}"),
            Self::RsaGenerate(bits) => write!(f, "generating a {bits} bit RSA key"),
            Self::RsaBits(bits) => write!(f, "an RSA key of {bits} bits"),
            Self::RsaNoCrt => f.write_str("an RSA private key without its CRT terms"),
            Self::EcKey(c) => write!(f, "a key on {c}"),
            Self::Ecdsa(c, h) => write!(f, "ECDSA on {c} with {h}"),
            Self::Ecdh(c) => write!(f, "ECDH on {c}"),
            Self::EcGenerate(c) => write!(f, "generating a key on {c}"),
            Self::Okp(c) => write!(f, "{c}"),
            Self::OkpGenerate(c) => write!(f, "generating a key on {c}"),
            Self::Kem(k) => write!(f, "{k}"),
            Self::Random => f.write_str("random bytes"),
        }
    }
}

/// Why a key is not one.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum KeyError {
    /// A part of it that must be there is empty, or is zero.
    Empty,
    /// A part of it is longer than any key npro takes.
    TooLong,
    /// A part of it is not of the length its curve or its algorithm
    /// fixes: a coordinate on P-256 that is not 32 bytes, an AES key of
    /// 20.
    Length,
    /// Its encoding is not the DER of a key of its kind.
    Encoding,
    /// The crypto library would not have it: a point not on its curve,
    /// parts of an RSA key that do not go together.
    Rejected,
}

impl fmt::Display for KeyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Empty => "a part of the key is empty or zero",
            Self::TooLong => "a part of the key is longer than any key taken",
            Self::Length => "a part of the key is not of the length its kind fixes",
            Self::Encoding => "not the DER of a key of this kind",
            Self::Rejected => "the key was refused by the crypto library",
        })
    }
}

impl core::error::Error for KeyError {}

/// What a crypto operation failed by.
///
/// ```
/// use npro_gencrypto::{Error, HashAlg, Op};
///
/// let e = Error::Unsupported(Op::Hash(HashAlg::Md5));
/// assert_eq!(e.to_string(), "not supported by the crypto backend: MD5");
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Error {
    /// The backend does not do this.
    Unsupported(Op),
    /// The key is not one.
    Key(KeyError),
    /// A signature, a tag or a wrapped key did not verify, or the
    /// library failed.  No more is said, as saying which is what a
    /// padding oracle is made from.
    Failed,
    /// The output does not fit where it was to go.
    BufferTooSmall,
    /// An input is of a length the operation does not take: data for CBC
    /// that is not whole blocks, an iv of the wrong size, more asked of a
    /// KDF than it can give.
    Length,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unsupported(op) => write!(f, "not supported by the crypto backend: {op}"),
            Self::Key(e) => write!(f, "bad key: {e}"),
            Self::Failed => f.write_str("the crypto operation failed, or did not verify"),
            Self::BufferTooSmall => {
                f.write_str("buffer too small for the crypto operation's output")
            }
            Self::Length => f.write_str("an input of a length the crypto operation does not take"),
        }
    }
}

impl core::error::Error for Error {}

impl From<KeyError> for Error {
    fn from(e: KeyError) -> Self {
        Self::Key(e)
    }
}
