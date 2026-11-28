//! npro-gencrypto's traits bound to aws-lc-rs: the crypto JOSE and the
//! rest of npro ask for by algorithm, done by AWS-LC.
//!
//! [`AwsLc`] is the backend.  What AWS-LC, or aws-lc-rs' way in to it,
//! does not do, it answers [`Error::Unsupported`], naming the operation,
//! and [`Crypto::supports`] says the same without trying:
//!
//! - MD5, in a hash or an HMAC;
//! - AES in CFB8, OFB and XTS;
//! - `ChaCha20` as a bare keystream, and an AEAD with a nonce not of 12
//!   bytes or a tag not of 16;
//! - an RSA key under 2048 bits or over 8192, and an RSA private key
//!   without its CRT terms;
//! - an RSA signature made over SHA-1, and any over MD5;
//! - ECDSA on a curve with a hash that is not its own (P-256 with
//!   SHA-256, P-384 with SHA-384, P-521 with SHA-512, as JOSE pairs
//!   them): an aws-lc-rs key is bound to its pair when it is made;
//! - Ed448 and X448.
//!
//! AES key wrap with a 192 bit key, which aws-lc-rs has not, is npro's
//! own ([`npro_gencrypto::kw`]) over AWS-LC's AES.  HKDF, PBKDF2 and the
//! concatenation KDF are npro's too, over AWS-LC's HMAC and hash:
//! aws-lc-rs has all three, but its HKDF and PBKDF2 panic on what they
//! will not do (a PRK over its limit, a derivation that fails), and
//! nothing here may panic on what it is given.  Its hash and HMAC,
//! which are used, panic only if AWS-LC itself fails, as when it cannot
//! allocate; aws-lc-rs has no other way to call them.
//!
//! ```
//! use npro_aws_lc::crypto::AwsLc;
//! use npro_gencrypto::{Digest, HashAlg, Mac};
//!
//! let hash = AwsLc.hash(HashAlg::Sha256, &[b"abc"])?;
//! assert_eq!(hash.as_ref()[..4], [0xba, 0x78, 0x16, 0xbf]);
//!
//! let mut mac = AwsLc.hmac(HashAlg::Sha256, b"key")?;
//! npro_gencrypto::Hmac::update(&mut mac, b"message");
//! let tag = npro_gencrypto::Hmac::finish(mac);
//! assert_eq!(tag.as_ref().len(), 32);
//! # Ok::<(), npro_gencrypto::Error>(())
//! ```

mod cipher;
mod ec;
mod hash;
mod kem;
mod okp;
mod rsa;

use npro_gencrypto::{AesMode, Crypto, Error, HashAlg, OkpCurve, Op, Random, RsaEnc, Zeroize};

pub use ec::{EcPrivateKey, EcPublicKey};
pub use hash::{Hashing, Hmacing};
pub use okp::{EdPrivateKey, EdPublicKey};
pub use rsa::{RsaPrivateKey, RsaPublicKey};

/// AWS-LC, through aws-lc-rs, as npro's crypto.
///
/// It holds nothing: AWS-LC's state is the library's own.
///
/// ```
/// use npro_aws_lc::crypto::AwsLc;
/// use npro_gencrypto::{Crypto, HashAlg, Op};
///
/// assert!(AwsLc.supports(Op::Hash(HashAlg::Sha256)));
/// assert!(!AwsLc.supports(Op::Hash(HashAlg::Md5)));
/// ```
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct AwsLc;

/// Bytes that are, or were worked out from, a secret, on the heap and
/// wiped when dropped.
struct Secret(Vec<u8>);

impl Secret {
    /// `len` zeros to write a secret into.
    fn zeros(len: usize) -> Self {
        Self(vec![0; len])
    }
}

impl Drop for Secret {
    fn drop(&mut self) {
        self.0.as_mut_slice().zeroize();
    }
}

/// `from` into the front of `to`: how many bytes that was.
fn put(to: &mut [u8], from: &[u8]) -> Result<usize, Error> {
    to.get_mut(..from.len())
        .ok_or(Error::BufferTooSmall)?
        .copy_from_slice(from);
    Ok(from.len())
}

impl Random for AwsLc {
    fn random(&self, out: &mut [u8]) -> Result<(), Error> {
        aws_lc_rs::rand::fill(out).map_err(|_| Error::Failed)
    }
}

impl Crypto for AwsLc {
    fn supports(&self, op: Op) -> bool {
        match op {
            Op::Hash(h) | Op::Hmac(h) => hash::digest_alg(h).is_some(),
            Op::Aes(mode, _) => match mode {
                AesMode::Cbc | AesMode::Cfb128 | AesMode::Ctr | AesMode::Ecb => true,
                AesMode::Cfb8 | AesMode::Ofb | AesMode::Xts => false,
            },
            Op::RsaSign(padding, h) => rsa::signing(padding, h).is_some(),
            Op::RsaVerify(padding, h) => rsa::verifying(padding, h).is_some(),
            Op::RsaCrypt(padding) => match padding {
                RsaEnc::Oaep(h) => rsa::oaep(h).is_some(),
                RsaEnc::Pkcs1 => true,
            },
            Op::RsaGenerate(bits) => rsa::key_size(bits).is_some(),
            Op::RsaBits(bits) => rsa::BITS.contains(&bits),
            Op::Ecdsa(curve, h) => h == curve.jose_hash(),
            Op::Okp(curve) | Op::OkpGenerate(curve) => match curve {
                OkpCurve::Ed25519 | OkpCurve::X25519 => true,
                OkpCurve::Ed448 | OkpCurve::X448 => false,
            },
            Op::AesKw(_)
            | Op::Aead(_)
            | Op::EcKey(_)
            | Op::Ecdh(_)
            | Op::EcGenerate(_)
            | Op::Kem(_)
            | Op::Random => true,
            Op::AeadLengths(_) | Op::ChaCha20 | Op::RsaNoCrt => false,
        }
    }
}

/// What every hash but MD5 is to aws-lc-rs, for the modules that are
/// handed a digest already made.
fn imported(hash: HashAlg, digest: &[u8]) -> Option<Result<aws_lc_rs::digest::Digest, Error>> {
    let alg = hash::digest_alg(hash)?;
    Some(aws_lc_rs::digest::Digest::import_less_safe(digest, alg).map_err(|_| Error::Length))
}

#[cfg(test)]
mod tests {
    use npro_gencrypto::RsaSig;

    use super::*;

    #[test]
    fn what_is_supported_is_what_the_tables_have() {
        assert!(AwsLc.supports(Op::RsaVerify(RsaSig::Pkcs1, HashAlg::Sha1)));
        assert!(!AwsLc.supports(Op::RsaSign(RsaSig::Pkcs1, HashAlg::Sha1)));
        assert!(!AwsLc.supports(Op::RsaVerify(RsaSig::Pss, HashAlg::Sha1)));
        assert!(AwsLc.supports(Op::RsaBits(2048)));
        assert!(!AwsLc.supports(Op::RsaBits(2047)));
        assert!(!AwsLc.supports(Op::RsaBits(8193)));
    }
}
