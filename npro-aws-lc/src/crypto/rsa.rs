//! RSA: signatures, encryption, and making a key.

use core::fmt;
use core::ops::RangeInclusive;

use aws_lc_rs::encoding::{AsDer, Pkcs8V1Der};
use aws_lc_rs::rsa::{
    KeyPair, KeySize, OAEP_SHA1_MGF1SHA1, OAEP_SHA256_MGF1SHA256, OAEP_SHA384_MGF1SHA384,
    OAEP_SHA512_MGF1SHA512, OaepAlgorithm, OaepPrivateDecryptingKey, OaepPublicEncryptingKey,
    Pkcs1PrivateDecryptingKey, Pkcs1PublicEncryptingKey, PrivateDecryptingKey, PublicEncryptingKey,
};
use aws_lc_rs::signature::{self, RsaEncoding, RsaParameters, UnparsedPublicKey};
use npro_gencrypto::{
    Error, HashAlg, KeyError, Op, Rsa, RsaEnc, RsaPrivate, RsaPublic, RsaSig, der,
};

use super::{AwsLc, Secret, imported, put};

/// The key sizes aws-lc-rs takes, in bits.
pub(super) const BITS: RangeInclusive<u32> = 2048..=8192;

/// aws-lc-rs' name for verifying a padding with a hash, if it has it.
pub(super) const fn verifying(padding: RsaSig, hash: HashAlg) -> Option<&'static RsaParameters> {
    match (padding, hash) {
        (RsaSig::Pkcs1, HashAlg::Sha1) => {
            Some(&signature::RSA_PKCS1_2048_8192_SHA1_FOR_LEGACY_USE_ONLY)
        }
        (RsaSig::Pkcs1, HashAlg::Sha256) => Some(&signature::RSA_PKCS1_2048_8192_SHA256),
        (RsaSig::Pkcs1, HashAlg::Sha384) => Some(&signature::RSA_PKCS1_2048_8192_SHA384),
        (RsaSig::Pkcs1, HashAlg::Sha512) => Some(&signature::RSA_PKCS1_2048_8192_SHA512),
        (RsaSig::Pss, HashAlg::Sha256) => Some(&signature::RSA_PSS_2048_8192_SHA256),
        (RsaSig::Pss, HashAlg::Sha384) => Some(&signature::RSA_PSS_2048_8192_SHA384),
        (RsaSig::Pss, HashAlg::Sha512) => Some(&signature::RSA_PSS_2048_8192_SHA512),
        (RsaSig::Pkcs1, HashAlg::Md5) | (RsaSig::Pss, HashAlg::Md5 | HashAlg::Sha1) => None,
    }
}

/// aws-lc-rs' name for signing with a padding and a hash, if it has it.
pub(super) fn signing(padding: RsaSig, hash: HashAlg) -> Option<&'static dyn RsaEncoding> {
    match (padding, hash) {
        (RsaSig::Pkcs1, HashAlg::Sha256) => Some(&signature::RSA_PKCS1_SHA256),
        (RsaSig::Pkcs1, HashAlg::Sha384) => Some(&signature::RSA_PKCS1_SHA384),
        (RsaSig::Pkcs1, HashAlg::Sha512) => Some(&signature::RSA_PKCS1_SHA512),
        (RsaSig::Pss, HashAlg::Sha256) => Some(&signature::RSA_PSS_SHA256),
        (RsaSig::Pss, HashAlg::Sha384) => Some(&signature::RSA_PSS_SHA384),
        (RsaSig::Pss, HashAlg::Sha512) => Some(&signature::RSA_PSS_SHA512),
        (RsaSig::Pkcs1 | RsaSig::Pss, HashAlg::Md5 | HashAlg::Sha1) => None,
    }
}

/// aws-lc-rs' name for OAEP with a hash, the mask's hash the same, if
/// it has it.
pub(super) const fn oaep(hash: HashAlg) -> Option<&'static OaepAlgorithm> {
    match hash {
        HashAlg::Md5 => None,
        HashAlg::Sha1 => Some(&OAEP_SHA1_MGF1SHA1),
        HashAlg::Sha256 => Some(&OAEP_SHA256_MGF1SHA256),
        HashAlg::Sha384 => Some(&OAEP_SHA384_MGF1SHA384),
        HashAlg::Sha512 => Some(&OAEP_SHA512_MGF1SHA512),
    }
}

/// aws-lc-rs' name for a size of key it makes.
pub(super) const fn key_size(bits: u32) -> Option<KeySize> {
    match bits {
        2048 => Some(KeySize::Rsa2048),
        3072 => Some(KeySize::Rsa3072),
        4096 => Some(KeySize::Rsa4096),
        8192 => Some(KeySize::Rsa8192),
        _ => None,
    }
}

/// An RSA public key, as aws-lc-rs holds it.
pub struct RsaPublicKey {
    /// `RSAPublicKey` DER, which is how aws-lc-rs takes a key to verify
    /// with: it is parsed for the padding and hash of each signature.
    der: Vec<u8>,
    oaep: OaepPublicEncryptingKey,
    pkcs1: Pkcs1PublicEncryptingKey,
}

impl fmt::Debug for RsaPublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "RsaPublicKey({} bits)", self.oaep.key_size_bits())
    }
}

/// An RSA private key, as aws-lc-rs holds it.
pub struct RsaPrivateKey {
    signing: KeyPair,
    oaep: OaepPrivateDecryptingKey,
    pkcs1: Pkcs1PrivateDecryptingKey,
}

impl fmt::Debug for RsaPrivateKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "RsaPrivateKey({} bits)", self.oaep.key_size_bits())
    }
}

/// Refuses a key of a size aws-lc-rs does not take.
fn sized(key: &RsaPublic<'_>) -> Result<(), Error> {
    let bits = key.bits();
    if BITS.contains(&bits) {
        Ok(())
    } else {
        Err(Error::Unsupported(Op::RsaBits(bits)))
    }
}

/// What `write` writes, given room for anything about a key of
/// `modulus_len`.
fn written(
    modulus_len: usize,
    write: impl FnOnce(&mut [u8]) -> Result<usize, Error>,
) -> Result<Secret, Error> {
    let mut out = Secret::zeros(der::rsa_pkcs8_max(modulus_len));
    let n = write(&mut out.0)?;
    out.0.truncate(n);
    Ok(out)
}

const REJECTED: Error = Error::Key(KeyError::Rejected);

impl Rsa for AwsLc {
    type RsaPublicKey = RsaPublicKey;
    type RsaPrivateKey = RsaPrivateKey;

    fn rsa_public(&self, key: &RsaPublic<'_>) -> Result<RsaPublicKey, Error> {
        sized(key)?;
        let spki = written(key.size(), |out| der::rsa_spki(key, out))?;
        let encrypting = PublicEncryptingKey::from_der(&spki.0).map_err(|_| REJECTED)?;
        let mut der = written(key.size(), |out| der::rsa_public_key(key, out))?;
        Ok(RsaPublicKey {
            // public: not a secret to wipe
            der: core::mem::take(&mut der.0),
            oaep: OaepPublicEncryptingKey::new(encrypting.clone()).map_err(|_| REJECTED)?,
            pkcs1: Pkcs1PublicEncryptingKey::new(encrypting).map_err(|_| REJECTED)?,
        })
    }

    fn rsa_private(&self, key: &RsaPrivate<'_>) -> Result<RsaPrivateKey, Error> {
        sized(&key.public())?;
        // Unsupported(RsaNoCrt) is the DER's to say: PKCS#8 has no way
        // to write a key without them, and aws-lc-rs no other way in
        let pkcs8 = written(key.public().size(), |out| der::rsa_pkcs8(key, out))?;
        let decrypting = PrivateDecryptingKey::from_pkcs8(&pkcs8.0).map_err(|_| REJECTED)?;
        Ok(RsaPrivateKey {
            signing: KeyPair::from_pkcs8(&pkcs8.0).map_err(|_| REJECTED)?,
            oaep: OaepPrivateDecryptingKey::new(decrypting.clone()).map_err(|_| REJECTED)?,
            pkcs1: Pkcs1PrivateDecryptingKey::new(decrypting).map_err(|_| REJECTED)?,
        })
    }

    fn rsa_verify(
        &self,
        key: &RsaPublicKey,
        padding: RsaSig,
        hash: HashAlg,
        digest: &[u8],
        signature: &[u8],
    ) -> Result<(), Error> {
        let unsupported = Error::Unsupported(Op::RsaVerify(padding, hash));
        let alg = verifying(padding, hash).ok_or(unsupported)?;
        let digest = imported(hash, digest).ok_or(unsupported)??;
        UnparsedPublicKey::new(alg, &key.der)
            .verify_digest(&digest, signature)
            .map_err(|_| Error::Failed)
    }

    fn rsa_sign(
        &self,
        key: &RsaPrivateKey,
        padding: RsaSig,
        hash: HashAlg,
        digest: &[u8],
        signature: &mut [u8],
    ) -> Result<usize, Error> {
        let unsupported = Error::Unsupported(Op::RsaSign(padding, hash));
        let alg = signing(padding, hash).ok_or(unsupported)?;
        let digest = imported(hash, digest).ok_or(unsupported)??;
        let len = key.signing.public_modulus_len();
        let out = signature.get_mut(..len).ok_or(Error::BufferTooSmall)?;
        key.signing
            .sign_digest(alg, &digest, out)
            .map_err(|_| Error::Failed)?;
        Ok(len)
    }

    fn rsa_encrypt(
        &self,
        key: &RsaPublicKey,
        padding: RsaEnc,
        plain: &[u8],
        out: &mut [u8],
    ) -> Result<usize, Error> {
        let (most, len) = match padding {
            RsaEnc::Oaep(hash) => {
                let alg = oaep(hash).ok_or(Error::Unsupported(Op::RsaCrypt(padding)))?;
                (key.oaep.max_plaintext_size(alg), key.oaep.ciphertext_size())
            }
            RsaEnc::Pkcs1 => (key.pkcs1.max_plaintext_size(), key.pkcs1.ciphertext_size()),
        };
        if plain.len() > most {
            return Err(Error::Length);
        }
        let out = out.get_mut(..len).ok_or(Error::BufferTooSmall)?;
        match padding {
            RsaEnc::Oaep(hash) => {
                let alg = oaep(hash).ok_or(Error::Unsupported(Op::RsaCrypt(padding)))?;
                key.oaep.encrypt(alg, plain, out, None)
            }
            RsaEnc::Pkcs1 => key.pkcs1.encrypt(plain, out),
        }
        .map(|sealed| sealed.len())
        .map_err(|_| Error::Failed)
    }

    fn rsa_decrypt(
        &self,
        key: &RsaPrivateKey,
        padding: RsaEnc,
        cipher: &[u8],
        out: &mut [u8],
    ) -> Result<usize, Error> {
        // aws-lc-rs wants room for the modulus whatever comes out, and
        // what comes out is as often a 16 byte key
        let mut room = Secret::zeros(key.oaep.min_output_size());
        let plain = match padding {
            RsaEnc::Oaep(hash) => {
                let alg = oaep(hash).ok_or(Error::Unsupported(Op::RsaCrypt(padding)))?;
                key.oaep.decrypt(alg, cipher, &mut room.0, None)
            }
            RsaEnc::Pkcs1 => key.pkcs1.decrypt(cipher, &mut room.0),
        }
        .map_err(|_| Error::Failed)?;
        put(out, plain)
    }

    fn rsa_generate(&self, bits: u32, pkcs8: &mut [u8]) -> Result<usize, Error> {
        let size = key_size(bits).ok_or(Error::Unsupported(Op::RsaGenerate(bits)))?;
        let key = KeyPair::generate(size).map_err(|_| Error::Failed)?;
        let der: Pkcs8V1Der<'_> = key.as_der().map_err(|_| Error::Failed)?;
        put(pkcs8, der.as_ref())
    }
}
