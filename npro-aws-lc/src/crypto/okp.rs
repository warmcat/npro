//! The curves of the octet kind: Ed25519 to sign with, X25519 to agree
//! keys with.  AWS-LC has neither Ed448 nor X448.

use core::fmt;

use aws_lc_rs::agreement;
use aws_lc_rs::encoding::{AsBigEndian, Curve25519SeedBin};
use aws_lc_rs::signature::{self, Ed25519KeyPair, KeyPair, ParsedPublicKey};
use npro_gencrypto::{Error, KeyError, Okp, OkpCurve, OkpPrivate, OkpPublic, Op};

use super::{AwsLc, put};

/// An Ed25519 public key, as aws-lc-rs holds it.
pub struct EdPublicKey(ParsedPublicKey);

impl fmt::Debug for EdPublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("EdPublicKey(Ed25519)")
    }
}

/// An Ed25519 private key, as aws-lc-rs holds it.
pub struct EdPrivateKey(Ed25519KeyPair);

impl fmt::Debug for EdPrivateKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("EdPrivateKey(Ed25519)")
    }
}

const REJECTED: Error = Error::Key(KeyError::Rejected);

/// Whether Ed25519 is the curve to sign or verify on: a curve that
/// only agrees keys is no signing key, and AWS-LC has not Ed448.
const fn signs(curve: OkpCurve) -> Result<(), Error> {
    match curve {
        OkpCurve::Ed25519 => Ok(()),
        OkpCurve::Ed448 => Err(Error::Unsupported(Op::Okp(curve))),
        OkpCurve::X25519 | OkpCurve::X448 => Err(REJECTED),
    }
}

/// Whether X25519 is the curve to agree a key on: a curve that only
/// signs agrees none, and AWS-LC has not X448.
const fn agrees(curve: OkpCurve) -> Result<(), Error> {
    match curve {
        OkpCurve::X25519 => Ok(()),
        OkpCurve::X448 => Err(Error::Unsupported(Op::Okp(curve))),
        OkpCurve::Ed25519 | OkpCurve::Ed448 => Err(REJECTED),
    }
}

impl Okp for AwsLc {
    type EdPublicKey = EdPublicKey;
    type EdPrivateKey = EdPrivateKey;

    fn ed_public(&self, key: &OkpPublic<'_>) -> Result<EdPublicKey, Error> {
        signs(key.curve())?;
        ParsedPublicKey::new(&signature::ED25519, key.x())
            .map(EdPublicKey)
            .map_err(|_| REJECTED)
    }

    fn ed_private(&self, key: &OkpPrivate<'_>) -> Result<EdPrivateKey, Error> {
        signs(key.public().curve())?;
        // which refuses a secret that is not the public key's
        Ed25519KeyPair::from_seed_and_public_key(key.d(), key.public().x())
            .map(EdPrivateKey)
            .map_err(|_| REJECTED)
    }

    fn ed_verify(&self, key: &EdPublicKey, message: &[u8], signature: &[u8]) -> Result<(), Error> {
        key.0
            .verify_sig(message, signature)
            .map_err(|_| Error::Failed)
    }

    fn ed_sign(
        &self,
        key: &EdPrivateKey,
        message: &[u8],
        signature: &mut [u8],
    ) -> Result<usize, Error> {
        let signed = key.0.try_sign(message).map_err(|_| Error::Failed)?;
        put(signature, signed.as_ref())
    }

    fn dh(
        &self,
        ours: &OkpPrivate<'_>,
        theirs: &OkpPublic<'_>,
        secret: &mut [u8],
    ) -> Result<usize, Error> {
        let curve = ours.public().curve();
        agrees(curve)?;
        if theirs.curve() != curve {
            return Err(REJECTED);
        }
        if secret.len() < curve.size() {
            return Err(Error::BufferTooSmall);
        }
        let key = agreement::PrivateKey::from_private_key(&agreement::X25519, ours.d())
            .map_err(|_| REJECTED)?;
        // refused if what they share comes to all zeros: a point of
        // small order, which makes the secret no secret
        agreement::agree(
            &key,
            agreement::UnparsedPublicKey::new(&agreement::X25519, theirs.x()),
            REJECTED,
            |shared| put(secret, shared),
        )
    }

    fn okp_generate(&self, curve: OkpCurve, d: &mut [u8], x: &mut [u8]) -> Result<(), Error> {
        let unsupported = Error::Unsupported(Op::OkpGenerate(curve));
        if d.len() < curve.size() || x.len() < curve.size() {
            return match curve {
                OkpCurve::Ed25519 | OkpCurve::X25519 => Err(Error::BufferTooSmall),
                OkpCurve::Ed448 | OkpCurve::X448 => Err(unsupported),
            };
        }
        match curve {
            OkpCurve::Ed25519 => {
                let key = Ed25519KeyPair::generate().map_err(|_| Error::Failed)?;
                let seed: Curve25519SeedBin<'_> = key
                    .seed()
                    .and_then(|s| s.as_be_bytes())
                    .map_err(|_| Error::Failed)?;
                put(d, seed.as_ref())?;
                put(x, key.public_key().as_ref())?;
            }
            OkpCurve::X25519 => {
                let key = agreement::PrivateKey::generate(&agreement::X25519)
                    .map_err(|_| Error::Failed)?;
                let seed: Curve25519SeedBin<'_> = key.as_be_bytes().map_err(|_| Error::Failed)?;
                let public = key.compute_public_key().map_err(|_| Error::Failed)?;
                put(d, seed.as_ref())?;
                put(x, public.as_ref())?;
            }
            OkpCurve::Ed448 | OkpCurve::X448 => return Err(unsupported),
        }
        Ok(())
    }
}
