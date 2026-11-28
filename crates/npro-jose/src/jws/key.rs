//! A key made ready to sign or to verify with, once: a guard verifies a
//! token on every request, and the library's own form of the key is
//! not to be made each time.

use npro_gencrypto::{Crypto, Curve, HashAlg, Hmac, OkpCurve, RsaSig};

use crate::jwa::{Alg, Signing, SigningKind};
use crate::jwk::{Jwk, Key, KeyOp};
use crate::{Error, Refusal};

/// A set of signing algorithms: the ones a verifier accepts.  An enum's
/// values, where C's `lws_jwt_signed_validate()` takes a list of names
/// with commas.
///
/// ```
/// use npro_jose::jwa::Signing;
/// use npro_jose::jws::Algs;
///
/// let accept = Algs::NONE.with(Signing::Es256).with(Signing::EdDsa);
/// assert!(accept.has(Signing::Es256) && !accept.has(Signing::Hs256));
/// assert_eq!(accept.iter().count(), 2);
/// assert_eq!(Algs::of(&[Signing::Es256, Signing::EdDsa]), accept);
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Algs(u16);

/// An algorithm's bit in an [`Algs`].
const fn bit(alg: Signing) -> u16 {
    match alg {
        Signing::Hs256 => 0x0001,
        Signing::Hs384 => 0x0002,
        Signing::Hs512 => 0x0004,
        Signing::Rs256 => 0x0008,
        Signing::Rs384 => 0x0010,
        Signing::Rs512 => 0x0020,
        Signing::Es256 => 0x0040,
        Signing::Es384 => 0x0080,
        Signing::Es512 => 0x0100,
        Signing::Ps256 => 0x0200,
        Signing::Ps384 => 0x0400,
        Signing::Ps512 => 0x0800,
        Signing::EdDsa => 0x1000,
    }
}

impl Algs {
    /// None: nothing verifies.
    pub const NONE: Self = Self(0);

    /// Every one npro does.  Rarely what a verifier means: a key says
    /// which algorithms can use it, and what is accepted should be what
    /// the tokens expected are signed with.
    pub const ALL: Self = Self(0x1fff);

    /// These, and `alg`.
    #[must_use]
    pub const fn with(self, alg: Signing) -> Self {
        Self(self.0 | bit(alg))
    }

    /// The set of `algs`.
    #[must_use]
    pub const fn of(algs: &[Signing]) -> Self {
        let mut set = Self::NONE;
        let mut rest = algs;
        while let [alg, more @ ..] = rest {
            set = set.with(*alg);
            rest = more;
        }
        set
    }

    /// Whether `alg` is one of them.
    #[must_use]
    pub const fn has(self, alg: Signing) -> bool {
        self.0 & bit(alg) != 0
    }

    /// Whether there are none.
    #[must_use]
    pub const fn is_empty(self) -> bool {
        self.0 == 0
    }

    /// Those that are in both.
    #[must_use]
    pub const fn and(self, other: Self) -> Self {
        Self(self.0 & other.0)
    }

    /// Each of them, in [`Signing::ALL`]'s order.
    pub fn iter(self) -> impl Iterator<Item = Signing> {
        Signing::ALL.into_iter().filter(move |alg| self.has(*alg))
    }
}

/// The algorithms a key can be used with at all, by what it is: an RSA
/// key any of RSA's, a key on a curve that curve's one, a symmetric key
/// each HMAC whose hash is no longer than it (RFC 7518 3.2).
///
/// ```
/// use npro_jose::jwa::Signing;
/// use npro_jose::jwk::{Key, Oct};
/// use npro_jose::jws::{self, Algs};
///
/// let key = Key::Oct(Oct::new(&[7u8; 48])?);
/// assert_eq!(jws::algs_of(&key), Algs::of(&[Signing::Hs256, Signing::Hs384]));
/// # Ok::<(), npro_jose::Error>(())
/// ```
#[must_use]
pub fn algs_of(key: &Key<'_>) -> Algs {
    let fits = |alg: &Signing| match (alg.kind(), key) {
        (SigningKind::Hmac(hash), Key::Oct(k)) => k.bytes().len() >= hash.size(),
        (SigningKind::Rsa(..), Key::RsaPublic(_) | Key::RsaPrivate(_)) => true,
        (SigningKind::Ecdsa(curve), Key::EcPublic(k)) => k.curve() == curve,
        (SigningKind::Ecdsa(curve), Key::EcPrivate(k)) => k.public().curve() == curve,
        (SigningKind::EdDsa, Key::OkpPublic(k)) => k.curve().signature_len().is_some(),
        (SigningKind::EdDsa, Key::OkpPrivate(k)) => k.public().curve().signature_len().is_some(),
        (
            SigningKind::Hmac(_)
            | SigningKind::Rsa(..)
            | SigningKind::Ecdsa(_)
            | SigningKind::EdDsa,
            Key::Oct(_)
            | Key::RsaPublic(_)
            | Key::RsaPrivate(_)
            | Key::EcPublic(_)
            | Key::EcPrivate(_)
            | Key::OkpPublic(_)
            | Key::OkpPrivate(_),
        ) => false,
    };
    Signing::ALL
        .iter()
        .filter(|alg| fits(alg))
        .fold(Algs::NONE, |set, alg| set.with(*alg))
}

/// Of `wanted`, the algorithms `key` can do and lets itself be used
/// for, doing `op`.
fn usable(key: &Jwk<'_>, op: KeyOp, wanted: Algs) -> Result<Algs, Error> {
    let able = wanted.and(algs_of(key.key()));
    if able.is_empty() {
        return Err(Error::Algorithm);
    }
    let mut refusal = Refusal::Alg;
    let mut permitted = Algs::NONE;
    for alg in able.iter() {
        match key.permits(op, Alg::Signing(alg)) {
            Ok(()) => permitted = permitted.with(alg),
            Err(Error::Refused(why)) => refusal = why,
            Err(e) => return Err(e),
        }
    }
    if permitted.is_empty() {
        return Err(Error::Refused(refusal));
    }
    Ok(permitted)
}

/// The half of a key that verifies, as the library holds it.
enum Public<'k, C: Crypto> {
    Hmac(&'k [u8]),
    Rsa(C::RsaPublicKey),
    Ec(Curve, C::EcPublicKey),
    Ed(OkpCurve, C::EdPublicKey),
}

/// A key ready to verify signatures with, and the algorithms it will
/// verify them by.
///
/// The algorithm is the key's, not the token's: a token says which it
/// was signed with, and is refused unless that is one of those accepted
/// here, which are only ones the key's own type can do.  So an RSA
/// public key never verifies an HMAC made with its own bytes, whatever
/// a token claims.
pub struct Verifier<'k, C: Crypto> {
    key: Public<'k, C>,
    accept: Algs,
}

impl<C: Crypto> core::fmt::Debug for Verifier<'_, C> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Verifier")
            .field("accept", &self.accept)
            .finish_non_exhaustive()
    }
}

impl<'k, C: Crypto> Verifier<'k, C> {
    /// `key` made ready, to verify by those of `accept` that it can do
    /// and that it lets itself be used for.  A private key verifies by
    /// its public half.
    ///
    /// # Errors
    ///
    /// [`Error::Algorithm`] if the key's type does none of `accept`;
    /// [`Error::Refused`] if its `use`, `key_ops` or `alg` forbid
    /// verifying with those it does; [`Error::Key`] or [`Error::Crypto`]
    /// if the library will not have the key.
    pub fn new(c: &C, key: &Jwk<'k>, accept: Algs) -> Result<Self, Error> {
        let accept = usable(key, KeyOp::Verify, accept)?;
        let key = match key.key() {
            Key::Oct(k) => Public::Hmac(k.bytes()),
            Key::RsaPublic(k) => Public::Rsa(c.rsa_public(k)?),
            Key::RsaPrivate(k) => Public::Rsa(c.rsa_public(&k.public())?),
            Key::EcPublic(k) => Public::Ec(k.curve(), c.ec_public(k)?),
            Key::EcPrivate(k) => Public::Ec(k.public().curve(), c.ec_public(&k.public())?),
            Key::OkpPublic(k) => Public::Ed(k.curve(), c.ed_public(k)?),
            Key::OkpPrivate(k) => Public::Ed(k.public().curve(), c.ed_public(&k.public())?),
        };
        Ok(Self { key, accept })
    }

    /// The algorithms it verifies by.
    #[must_use]
    pub const fn accepts(&self) -> Algs {
        self.accept
    }

    /// Whether `signature` is `alg`'s over `input`, by this key.
    ///
    /// # Errors
    ///
    /// [`Error::Algorithm`] if `alg` is not one it accepts;
    /// [`Error::Signature`] if the signature is not the key's over
    /// `input`, with no more said; [`Error::Crypto`] if the library
    /// has not the algorithm.
    pub fn check(&self, c: &C, alg: Signing, input: &[u8], signature: &[u8]) -> Result<(), Error> {
        if !self.accept.has(alg) {
            return Err(Error::Algorithm);
        }
        let failed = |e: npro_gencrypto::Error| match e {
            npro_gencrypto::Error::Failed | npro_gencrypto::Error::Length => Error::Signature,
            npro_gencrypto::Error::Unsupported(_)
            | npro_gencrypto::Error::Key(_)
            | npro_gencrypto::Error::BufferTooSmall => Error::from(e),
        };
        match (&self.key, alg.kind()) {
            (Public::Hmac(key), SigningKind::Hmac(hash)) => {
                let mut mac = c.hmac(hash, key)?;
                mac.update(input);
                // in constant time, and in full
                mac.verify(signature).map_err(failed)
            }
            (Public::Rsa(key), SigningKind::Rsa(padding, hash)) => {
                let digest = c.hash(hash, &[input])?;
                c.rsa_verify(key, padding, hash, digest.as_ref(), signature)
                    .map_err(failed)
            }
            (Public::Ec(curve, key), SigningKind::Ecdsa(_)) => {
                // R and S, each the curve's length (RFC 7518 3.4)
                if signature.len() != curve.size().saturating_mul(2) {
                    return Err(Error::Signature);
                }
                let hash = curve.jose_hash();
                let digest = c.hash(hash, &[input])?;
                c.ecdsa_verify(key, hash, digest.as_ref(), signature)
                    .map_err(failed)
            }
            (Public::Ed(curve, key), SigningKind::EdDsa) => {
                if Some(signature.len()) != curve.signature_len() {
                    return Err(Error::Signature);
                }
                c.ed_verify(key, input, signature).map_err(failed)
            }
            // `accept` has only what the key's type does
            (
                Public::Hmac(_) | Public::Rsa(_) | Public::Ec(..) | Public::Ed(..),
                SigningKind::Hmac(_)
                | SigningKind::Rsa(..)
                | SigningKind::Ecdsa(_)
                | SigningKind::EdDsa,
            ) => Err(Error::Algorithm),
        }
    }
}

/// The half of a key that signs, as the library holds it.
enum Private<'k, C: Crypto> {
    Hmac(&'k [u8], HashAlg),
    Rsa(C::RsaPrivateKey, RsaSig, HashAlg, usize),
    Ec(C::EcPrivateKey, Curve),
    Ed(C::EdPrivateKey, OkpCurve),
}

/// A key ready to sign with, by one algorithm.
pub struct Signer<'k, C: Crypto> {
    key: Private<'k, C>,
    alg: Signing,
}

impl<C: Crypto> core::fmt::Debug for Signer<'_, C> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Signer")
            .field("alg", &self.alg)
            .finish_non_exhaustive()
    }
}

impl<'k, C: Crypto> Signer<'k, C> {
    /// `key` made ready to sign by `alg`.
    ///
    /// # Errors
    ///
    /// [`Error::Algorithm`] if the key is not of `alg`'s type, or is a
    /// public key; [`Error::Refused`] if its `use`, `key_ops` or `alg`
    /// forbid signing by it; [`Error::Key`] or [`Error::Crypto`] if the
    /// library will not have the key.
    pub fn new(c: &C, key: &Jwk<'k>, alg: Signing) -> Result<Self, Error> {
        usable(key, KeyOp::Sign, Algs::NONE.with(alg))?;
        let key = match (key.key(), alg.kind()) {
            (Key::Oct(k), SigningKind::Hmac(hash)) => Private::Hmac(k.bytes(), hash),
            (Key::RsaPrivate(k), SigningKind::Rsa(padding, hash)) => {
                Private::Rsa(c.rsa_private(k)?, padding, hash, k.public().size())
            }
            (Key::EcPrivate(k), SigningKind::Ecdsa(curve)) => Private::Ec(c.ec_private(k)?, curve),
            (Key::OkpPrivate(k), SigningKind::EdDsa) => {
                Private::Ed(c.ed_private(k)?, k.public().curve())
            }
            // a public key, which `usable` let through as of the type
            (
                Key::Oct(_)
                | Key::RsaPublic(_)
                | Key::RsaPrivate(_)
                | Key::EcPublic(_)
                | Key::EcPrivate(_)
                | Key::OkpPublic(_)
                | Key::OkpPrivate(_),
                SigningKind::Hmac(_)
                | SigningKind::Rsa(..)
                | SigningKind::Ecdsa(_)
                | SigningKind::EdDsa,
            ) => return Err(Error::Algorithm),
        };
        Ok(Self { key, alg })
    }

    /// The algorithm it signs by.
    #[must_use]
    pub const fn alg(&self) -> Signing {
        self.alg
    }

    /// How long its signatures are.
    #[must_use]
    pub fn signature_len(&self) -> usize {
        match &self.key {
            Private::Hmac(_, hash) => hash.size(),
            Private::Rsa(.., size) => *size,
            Private::Ec(_, curve) => curve.size().saturating_mul(2),
            Private::Ed(_, curve) => curve.signature_len().unwrap_or(0),
        }
    }

    /// Signs `input` into the front of `out`: how many bytes, which is
    /// [`Self::signature_len`].
    ///
    /// # Errors
    ///
    /// [`Error::BufferTooSmall`]; [`Error::Crypto`] if the library has
    /// not the algorithm, or fails.
    pub fn sign(&self, c: &C, input: &[u8], out: &mut [u8]) -> Result<usize, Error> {
        let len = self.signature_len();
        let out = out.get_mut(..len).ok_or(Error::BufferTooSmall)?;
        let made = match &self.key {
            Private::Hmac(key, hash) => {
                let mut mac = c.hmac(*hash, key)?;
                mac.update(input);
                let tag = mac.finish();
                if tag.as_ref().len() != len {
                    return Err(Error::Crypto(npro_gencrypto::Error::Failed));
                }
                out.copy_from_slice(tag.as_ref());
                len
            }
            Private::Rsa(key, padding, hash, _) => {
                let digest = c.hash(*hash, &[input])?;
                c.rsa_sign(key, *padding, *hash, digest.as_ref(), out)?
            }
            Private::Ec(key, curve) => {
                let hash = curve.jose_hash();
                let digest = c.hash(hash, &[input])?;
                c.ecdsa_sign(key, hash, digest.as_ref(), out)?
            }
            Private::Ed(key, _) => c.ed_sign(key, input, out)?,
        };
        if made == len {
            Ok(len)
        } else {
            Err(Error::Crypto(npro_gencrypto::Error::Failed))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_algorithm_has_its_own_bit_and_all_is_all_of_them() {
        let mut seen = Algs::NONE;
        for alg in Signing::ALL {
            assert!(!seen.has(alg), "{alg}");
            seen = seen.with(alg);
        }
        assert_eq!(seen, Algs::ALL);
        assert_eq!(Algs::ALL.iter().count(), 13);
        assert!(Algs::NONE.is_empty() && !seen.is_empty());
        assert_eq!(Algs::of(&Signing::ALL), Algs::ALL);
    }
}
