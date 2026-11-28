//! Keys, as values.
//!
//! C holds a key as an array of `lws_gencrypto_keyelem`, indexed by an
//! enum per key type, and checks when one is imported that the elements
//! there go together.  Here each kind of key is a type that cannot hold
//! what C's check refuses: CRT terms without the private exponent, a
//! coordinate of the wrong length for its curve.
//!
//! The numbers are big-endian bytes the caller owns, as a JWK carries
//! them once its base64url is undone.  A backend makes its own key of
//! one, once ([`crate::Rsa::rsa_public`] and the like), and checks then
//! what only arithmetic can: that a point is on its curve, that an RSA
//! key's parts are consistent.

use core::fmt;

use crate::alg::{Curve, OkpCurve};
use crate::error::KeyError;

/// The most bytes of an RSA modulus: 8192 bits.
pub const RSA_MAX_LEN: usize = 1024;

/// A big-endian number with no leading zero bytes: RFC 7518 6.3.1 has
/// them so, and a library may refuse one that is not.  C strips them at
/// import too.
const fn stripped(mut n: &[u8]) -> Result<&[u8], KeyError> {
    while let [0, rest @ ..] = n {
        n = rest;
    }
    if n.is_empty() {
        return Err(KeyError::Empty);
    }
    if n.len() > RSA_MAX_LEN {
        return Err(KeyError::TooLong);
    }
    Ok(n)
}

/// An RSA public key: its modulus and public exponent.
///
/// ```
/// use npro_gencrypto::RsaPublic;
///
/// // leading zeros are not part of the number
/// let k = RsaPublic::new(&[0, 0xc3, 0x01], &[1, 0, 1])?;
/// assert_eq!(k.n(), [0xc3, 0x01]);
/// assert_eq!(k.bits(), 16);
/// assert!(RsaPublic::new(&[0, 0], &[1, 0, 1]).is_err());
/// # Ok::<(), npro_gencrypto::KeyError>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RsaPublic<'a> {
    n: &'a [u8],
    e: &'a [u8],
}

impl<'a> RsaPublic<'a> {
    /// The key of modulus `n` and exponent `e`.
    ///
    /// # Errors
    ///
    /// [`KeyError::Empty`] if either is zero, [`KeyError::TooLong`] past
    /// [`RSA_MAX_LEN`].
    pub fn new(n: &'a [u8], e: &'a [u8]) -> Result<Self, KeyError> {
        Ok(Self {
            n: stripped(n)?,
            e: stripped(e)?,
        })
    }

    /// The modulus.
    #[must_use]
    pub const fn n(&self) -> &'a [u8] {
        self.n
    }

    /// The public exponent.
    #[must_use]
    pub const fn e(&self) -> &'a [u8] {
        self.e
    }

    /// The bytes of the modulus, which a signature and a ciphertext
    /// made with the key are too.
    #[must_use]
    pub const fn size(&self) -> usize {
        self.n.len()
    }

    /// The bits of the modulus: the key's size as it is spoken of.
    #[must_use]
    pub fn bits(&self) -> u32 {
        let top = self.n.first().map_or(8, |b| b.leading_zeros());
        u32::try_from(self.n.len())
            .unwrap_or(u32::MAX)
            .saturating_mul(8)
            .saturating_sub(top)
    }
}

/// The terms an RSA private key is used by with the Chinese remainder
/// theorem: the primes, and what is worked out from them once.
///
/// All five, or none: C's import refuses a key with some of them.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct RsaCrt<'a> {
    p: &'a [u8],
    q: &'a [u8],
    dp: &'a [u8],
    dq: &'a [u8],
    qi: &'a [u8],
}

impl<'a> RsaCrt<'a> {
    /// The terms: the primes `p` and `q`, `d mod (p-1)`, `d mod (q-1)`,
    /// and the inverse of `q` mod `p`.
    ///
    /// # Errors
    ///
    /// [`KeyError::Empty`] if any is zero, [`KeyError::TooLong`] past
    /// [`RSA_MAX_LEN`].
    pub fn new(
        p: &'a [u8],
        q: &'a [u8],
        dp: &'a [u8],
        dq: &'a [u8],
        qi: &'a [u8],
    ) -> Result<Self, KeyError> {
        Ok(Self {
            p: stripped(p)?,
            q: stripped(q)?,
            dp: stripped(dp)?,
            dq: stripped(dq)?,
            qi: stripped(qi)?,
        })
    }

    /// The first prime.
    #[must_use]
    pub const fn p(&self) -> &'a [u8] {
        self.p
    }

    /// The second prime.
    #[must_use]
    pub const fn q(&self) -> &'a [u8] {
        self.q
    }

    /// `d mod (p-1)`.
    #[must_use]
    pub const fn dp(&self) -> &'a [u8] {
        self.dp
    }

    /// `d mod (q-1)`.
    #[must_use]
    pub const fn dq(&self) -> &'a [u8] {
        self.dq
    }

    /// The inverse of `q` mod `p`.
    #[must_use]
    pub const fn qi(&self) -> &'a [u8] {
        self.qi
    }
}

impl fmt::Debug for RsaCrt<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("RsaCrt(..)")
    }
}

/// An RSA private key: the public key, the private exponent, and the
/// CRT terms where it has them.
///
/// `Debug` shows the public key alone.
///
/// ```
/// use npro_gencrypto::{RsaPrivate, RsaPublic};
///
/// let public = RsaPublic::new(&[0xc3, 0x01], &[1, 0, 1])?;
/// let k = RsaPrivate::new(public, &[0x12, 0x34], None)?;
/// assert!(k.crt().is_none());
/// assert!(!format!("{k:?}").contains("34"));
/// # Ok::<(), npro_gencrypto::KeyError>(())
/// ```
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct RsaPrivate<'a> {
    public: RsaPublic<'a>,
    d: &'a [u8],
    crt: Option<RsaCrt<'a>>,
}

impl<'a> RsaPrivate<'a> {
    /// The key of `public` with private exponent `d`.
    ///
    /// # Errors
    ///
    /// [`KeyError::Empty`] if `d` is zero, [`KeyError::TooLong`] past
    /// [`RSA_MAX_LEN`].
    pub fn new(
        public: RsaPublic<'a>,
        d: &'a [u8],
        crt: Option<RsaCrt<'a>>,
    ) -> Result<Self, KeyError> {
        Ok(Self {
            public,
            d: stripped(d)?,
            crt,
        })
    }

    /// Its public key.
    #[must_use]
    pub const fn public(&self) -> RsaPublic<'a> {
        self.public
    }

    /// The private exponent.
    #[must_use]
    pub const fn d(&self) -> &'a [u8] {
        self.d
    }

    /// The CRT terms, if it has them.
    #[must_use]
    pub const fn crt(&self) -> Option<RsaCrt<'a>> {
        self.crt
    }
}

impl fmt::Debug for RsaPrivate<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RsaPrivate")
            .field("public", &self.public)
            .finish_non_exhaustive()
    }
}

/// An EC public key: a point on one of NIST's curves.
///
/// Each coordinate is exactly the curve's length, padded with zeros at
/// its front, as RFC 7518 6.2.1.2 requires of a JWK; C refuses elements
/// whose lengths differ.  Whether the point is on the curve is the
/// backend's to say when it takes the key.
///
/// ```
/// use npro_gencrypto::{Curve, EcPublic, KeyError};
///
/// let (x, y) = ([1u8; 32], [2u8; 32]);
/// let k = EcPublic::new(Curve::P256, &x, &y)?;
/// let mut point = [0u8; 65];
/// assert_eq!(k.sec1(&mut point), Some(65));
/// assert_eq!(point[0], 4);
/// assert_eq!(EcPublic::new(Curve::P384, &x, &y), Err(KeyError::Length));
/// # Ok::<(), KeyError>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EcPublic<'a> {
    curve: Curve,
    x: &'a [u8],
    y: &'a [u8],
}

impl<'a> EcPublic<'a> {
    /// The most bytes of a point in its uncompressed form.
    pub const SEC1_MAX_LEN: usize = 133;

    /// The point `x`, `y` on `curve`.
    ///
    /// # Errors
    ///
    /// [`KeyError::Length`] if either coordinate is not the curve's
    /// length.
    pub const fn new(curve: Curve, x: &'a [u8], y: &'a [u8]) -> Result<Self, KeyError> {
        if x.len() != curve.size() || y.len() != curve.size() {
            return Err(KeyError::Length);
        }
        Ok(Self { curve, x, y })
    }

    /// The key that an uncompressed point (`04`, x, y: SEC 1 2.3.3) is,
    /// on `curve`.
    ///
    /// # Errors
    ///
    /// [`KeyError::Encoding`] if it does not begin `04`,
    /// [`KeyError::Length`] if it is not two coordinates of the curve's
    /// length after that.
    pub fn from_sec1(curve: Curve, point: &'a [u8]) -> Result<Self, KeyError> {
        let [4, both @ ..] = point else {
            return Err(KeyError::Encoding);
        };
        let (x, y) = both
            .split_at_checked(curve.size())
            .ok_or(KeyError::Length)?;
        Self::new(curve, x, y)
    }

    /// Its curve.
    #[must_use]
    pub const fn curve(&self) -> Curve {
        self.curve
    }

    /// The x coordinate.
    #[must_use]
    pub const fn x(&self) -> &'a [u8] {
        self.x
    }

    /// The y coordinate.
    #[must_use]
    pub const fn y(&self) -> &'a [u8] {
        self.y
    }

    /// Writes the point uncompressed (`04`, x, y) to the front of `out`:
    /// how many bytes that was, or `None` if they do not fit.
    #[must_use]
    pub fn sec1(&self, out: &mut [u8]) -> Option<usize> {
        let n = self.curve.size();
        let total = n.checked_mul(2)?.checked_add(1)?;
        let (lead, rest) = out.get_mut(..total)?.split_first_mut()?;
        let (x, y) = rest.split_at_mut_checked(n)?;
        *lead = 4;
        x.copy_from_slice(self.x);
        y.copy_from_slice(self.y);
        Some(total)
    }
}

/// An EC private key: the public point and the secret number.
///
/// `Debug` shows the public key alone.
///
/// ```
/// use npro_gencrypto::{Curve, EcPrivate, EcPublic, KeyError};
///
/// let (x, y, d) = ([1u8; 32], [2u8; 32], [3u8; 32]);
/// let public = EcPublic::new(Curve::P256, &x, &y)?;
/// assert!(EcPrivate::new(public, &d).is_ok());
/// assert_eq!(EcPrivate::new(public, &d[1..]), Err(KeyError::Length));
/// # Ok::<(), KeyError>(())
/// ```
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct EcPrivate<'a> {
    public: EcPublic<'a>,
    d: &'a [u8],
}

impl<'a> EcPrivate<'a> {
    /// The key of `public` whose secret number is `d`.
    ///
    /// # Errors
    ///
    /// [`KeyError::Length`] if `d` is not the curve's length.
    pub const fn new(public: EcPublic<'a>, d: &'a [u8]) -> Result<Self, KeyError> {
        if d.len() != public.curve.size() {
            return Err(KeyError::Length);
        }
        Ok(Self { public, d })
    }

    /// Its public key.
    #[must_use]
    pub const fn public(&self) -> EcPublic<'a> {
        self.public
    }

    /// The secret number.
    #[must_use]
    pub const fn d(&self) -> &'a [u8] {
        self.d
    }
}

impl fmt::Debug for EcPrivate<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EcPrivate")
            .field("public", &self.public)
            .finish_non_exhaustive()
    }
}

/// A public key of the octet kind (RFC 8037): Ed25519, X25519 and
/// their 448 bit relatives.
///
/// ```
/// use npro_gencrypto::{KeyError, OkpCurve, OkpPublic};
///
/// assert!(OkpPublic::new(OkpCurve::Ed25519, &[7u8; 32]).is_ok());
/// assert_eq!(
///     OkpPublic::new(OkpCurve::Ed448, &[7u8; 32]),
///     Err(KeyError::Length)
/// );
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OkpPublic<'a> {
    curve: OkpCurve,
    x: &'a [u8],
}

impl<'a> OkpPublic<'a> {
    /// The key `x` on `curve`.
    ///
    /// # Errors
    ///
    /// [`KeyError::Length`] if it is not the curve's length.
    pub const fn new(curve: OkpCurve, x: &'a [u8]) -> Result<Self, KeyError> {
        if x.len() != curve.size() {
            return Err(KeyError::Length);
        }
        Ok(Self { curve, x })
    }

    /// Its curve.
    #[must_use]
    pub const fn curve(&self) -> OkpCurve {
        self.curve
    }

    /// The key's bytes.
    #[must_use]
    pub const fn x(&self) -> &'a [u8] {
        self.x
    }
}

/// A private key of the octet kind: the public key and the secret
/// bytes (for Ed25519, the seed).
///
/// `Debug` shows the public key alone.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct OkpPrivate<'a> {
    public: OkpPublic<'a>,
    d: &'a [u8],
}

impl<'a> OkpPrivate<'a> {
    /// The key of `public` whose secret is `d`.
    ///
    /// # Errors
    ///
    /// [`KeyError::Length`] if `d` is not the curve's length.
    pub const fn new(public: OkpPublic<'a>, d: &'a [u8]) -> Result<Self, KeyError> {
        if d.len() != public.curve.size() {
            return Err(KeyError::Length);
        }
        Ok(Self { public, d })
    }

    /// Its public key.
    #[must_use]
    pub const fn public(&self) -> OkpPublic<'a> {
        self.public
    }

    /// The secret bytes.
    #[must_use]
    pub const fn d(&self) -> &'a [u8] {
        self.d
    }
}

impl fmt::Debug for OkpPrivate<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OkpPrivate")
            .field("public", &self.public)
            .finish_non_exhaustive()
    }
}
