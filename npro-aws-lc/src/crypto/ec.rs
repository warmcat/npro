//! The NIST curves: ECDSA, ECDH, and making a key.

use core::fmt;

use aws_lc_rs::agreement;
use aws_lc_rs::encoding::{AsBigEndian, EcPrivateKeyBin};
use aws_lc_rs::signature::{
    self, EcdsaKeyPair, EcdsaSigningAlgorithm, EcdsaVerificationAlgorithm, ParsedPublicKey,
};
use npro_gencrypto::{Curve, Ec, EcPrivate, EcPublic, Error, HashAlg, KeyError, Op};

use super::{AwsLc, imported, put};

/// aws-lc-rs' name for verifying on a curve with the curve's own hash,
/// the signature R then S.
const fn verifying(curve: Curve) -> &'static EcdsaVerificationAlgorithm {
    match curve {
        Curve::P256 => &signature::ECDSA_P256_SHA256_FIXED,
        Curve::P384 => &signature::ECDSA_P384_SHA384_FIXED,
        Curve::P521 => &signature::ECDSA_P521_SHA512_FIXED,
    }
}

/// And for signing.
const fn signing(curve: Curve) -> &'static EcdsaSigningAlgorithm {
    match curve {
        Curve::P256 => &signature::ECDSA_P256_SHA256_FIXED_SIGNING,
        Curve::P384 => &signature::ECDSA_P384_SHA384_FIXED_SIGNING,
        Curve::P521 => &signature::ECDSA_P521_SHA512_FIXED_SIGNING,
    }
}

/// And for agreeing a key.
const fn agreeing(curve: Curve) -> &'static agreement::Algorithm {
    match curve {
        Curve::P256 => &agreement::ECDH_P256,
        Curve::P384 => &agreement::ECDH_P384,
        Curve::P521 => &agreement::ECDH_P521,
    }
}

/// A public key on a NIST curve, as aws-lc-rs holds it.
pub struct EcPublicKey {
    curve: Curve,
    key: ParsedPublicKey,
}

impl fmt::Debug for EcPublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "EcPublicKey({})", self.curve)
    }
}

/// A private key on a NIST curve, as aws-lc-rs holds it: once to sign
/// with and once to agree keys with, which are two kinds of key to it.
pub struct EcPrivateKey {
    curve: Curve,
    signing: EcdsaKeyPair,
    agreeing: agreement::PrivateKey,
}

impl fmt::Debug for EcPrivateKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "EcPrivateKey({})", self.curve)
    }
}

const REJECTED: Error = Error::Key(KeyError::Rejected);

/// A point as SEC1 has it uncompressed, which is how aws-lc-rs takes
/// one.
fn point(key: &EcPublic<'_>) -> Result<([u8; EcPublic::SEC1_MAX_LEN], usize), Error> {
    let mut sec1 = [0u8; EcPublic::SEC1_MAX_LEN];
    let len = key.sec1(&mut sec1).ok_or(Error::Failed)?;
    Ok((sec1, len))
}

/// The digest of a message to sign or verify on `curve`, which must be
/// by the curve's own hash.
fn digest(curve: Curve, hash: HashAlg, bytes: &[u8]) -> Result<aws_lc_rs::digest::Digest, Error> {
    let unsupported = Error::Unsupported(Op::Ecdsa(curve, hash));
    if hash != curve.jose_hash() {
        return Err(unsupported);
    }
    imported(hash, bytes).ok_or(unsupported)?
}

impl Ec for AwsLc {
    type EcPublicKey = EcPublicKey;
    type EcPrivateKey = EcPrivateKey;

    fn ec_public(&self, key: &EcPublic<'_>) -> Result<EcPublicKey, Error> {
        let (sec1, len) = point(key)?;
        let sec1 = sec1.get(..len).ok_or(Error::Failed)?;
        // parsing it is what checks the point is on the curve
        Ok(EcPublicKey {
            curve: key.curve(),
            key: ParsedPublicKey::new(verifying(key.curve()), sec1).map_err(|_| REJECTED)?,
        })
    }

    fn ec_private(&self, key: &EcPrivate<'_>) -> Result<EcPrivateKey, Error> {
        let curve = key.public().curve();
        let (sec1, len) = point(&key.public())?;
        let sec1 = sec1.get(..len).ok_or(Error::Failed)?;
        Ok(EcPrivateKey {
            curve,
            // which refuses a secret that is not the point's
            signing: EcdsaKeyPair::from_private_key_and_public_key(signing(curve), key.d(), sec1)
                .map_err(|_| REJECTED)?,
            agreeing: agreement::PrivateKey::from_private_key(agreeing(curve), key.d())
                .map_err(|_| REJECTED)?,
        })
    }

    fn ecdsa_verify(
        &self,
        key: &EcPublicKey,
        hash: HashAlg,
        bytes: &[u8],
        signature: &[u8],
    ) -> Result<(), Error> {
        let digest = digest(key.curve, hash, bytes)?;
        key.key
            .verify_digest_sig(&digest, signature)
            .map_err(|_| Error::Failed)
    }

    fn ecdsa_sign(
        &self,
        key: &EcPrivateKey,
        hash: HashAlg,
        bytes: &[u8],
        signature: &mut [u8],
    ) -> Result<usize, Error> {
        let digest = digest(key.curve, hash, bytes)?;
        let signed = key
            .signing
            .sign_digest(&digest)
            .map_err(|_| Error::Failed)?;
        put(signature, signed.as_ref())
    }

    fn ecdh(
        &self,
        ours: &EcPrivateKey,
        theirs: &EcPublic<'_>,
        secret: &mut [u8],
    ) -> Result<usize, Error> {
        if theirs.curve() != ours.curve {
            return Err(REJECTED);
        }
        if secret.len() < ours.curve.size() {
            return Err(Error::BufferTooSmall);
        }
        let (sec1, len) = point(theirs)?;
        let sec1 = sec1.get(..len).ok_or(Error::Failed)?;
        // refused if the point is not on the curve
        agreement::agree(
            &ours.agreeing,
            agreement::UnparsedPublicKey::new(agreeing(ours.curve), sec1),
            REJECTED,
            |shared| put(secret, shared),
        )
    }

    fn ec_generate(
        &self,
        curve: Curve,
        d: &mut [u8],
        x: &mut [u8],
        y: &mut [u8],
    ) -> Result<(), Error> {
        let size = curve.size();
        if d.len() < size || x.len() < size || y.len() < size {
            return Err(Error::BufferTooSmall);
        }
        let key = agreement::PrivateKey::generate(agreeing(curve)).map_err(|_| Error::Failed)?;
        let public = key.compute_public_key().map_err(|_| Error::Failed)?;
        let public = EcPublic::from_sec1(curve, public.as_ref()).map_err(|_| Error::Failed)?;
        let secret: EcPrivateKeyBin<'_> = key.as_be_bytes().map_err(|_| Error::Failed)?;
        // the secret is the curve's length, zeros at its front if need be
        let short = size
            .checked_sub(secret.as_ref().len())
            .ok_or(Error::Failed)?;
        let (zeros, number) = d
            .get_mut(..size)
            .and_then(|d| d.split_at_mut_checked(short))
            .ok_or(Error::BufferTooSmall)?;
        zeros.fill(0);
        number.copy_from_slice(secret.as_ref());
        put(x, public.x())?;
        put(y, public.y())?;
        Ok(())
    }
}
