//! JSON Web Keys (RFC 7517), their parameters (RFC 7518 6, RFC 8037 2)
//! and thumbprints (RFC 7638): C's `lws_jwk_*`.
//!
//! A [`Jwk`] is a key as [`npro_gencrypto`] has keys, with what the JWK
//! says the key is for.  Its bytes are borrowed from storage the caller
//! gave: C allocates each element.
//!
//! Where this differs from C, it is stricter:
//!
//! - **What a key says it is for is kept as what it means, and held
//!   to** ([`Jwk::permits`]).  C stores `use`, `key_ops` and `alg` as
//!   text and enforces none; a `use` or `alg` npro does not know is
//!   refused here, since the key is then for something npro cannot do.
//! - **`key_ops` is an array**, as RFC 7517 4.3 has it and C writes it.
//!   C reads an array as its last element alone.
//! - **A curve is checked when the key is read**, and a coordinate's
//!   length against it; C leaves both to the first use.
//! - **RSA from [`RSA_MIN_BITS`] bits**, and a private key has all five
//!   CRT terms or none: C takes `d`, `p`, `q` without the rest, and
//!   refuses `d` alone, which RFC 7518 6.3.2 allows.  A key of more than
//!   two primes (`oth`) is refused; C does not see the member.
//! - **base64url is JOSE's**: C takes either alphabet, white space and
//!   padding.
//! - **A member named twice is refused**; in C the last wins.
//! - **`x5c` is not read.**  Nothing here reads a certificate yet.
//!
//! The same: unknown members are ignored (RFC 7517 4); an element is at
//! most [`ELEMENT_MAX`] bytes and a `kid` [`KID_MAX`]; an RSA number's
//! leading zeros are dropped; a symmetric key has no public export; and
//! what is written has its members in the order of their names, which
//! is C's output byte for byte, and for a bare public key is RFC 7638's
//! input.

mod read;
mod set;
mod write;

use core::fmt;

use npro_gencrypto::{
    Crypto, Curve, EcPrivate, EcPublic, OkpCurve, OkpPrivate, OkpPublic, RsaPrivate, RsaPublic, der,
};

pub use set::Keys;

use crate::jwa::Alg;
use crate::{Error, Member, Refusal};

/// The most bytes of one element of a key, decoded: C's
/// `LWS_JWE_LIMIT_KEY_ELEMENT_BYTES`, an RSA modulus of 4096 bits.
pub const ELEMENT_MAX: usize = 512;

/// The most bytes of a `kid`, as C has it.
pub const KID_MAX: usize = 256;

/// The fewest bits of an RSA key.
pub const RSA_MIN_BITS: u32 = 2048;

/// Scratch for the longest string a key may have: an element of
/// [`ELEMENT_MAX`] bytes in base64url.  The `token` of the scratch
/// storage; with less, a key with a longer string is refused.
pub const TOKEN_LEN: usize = 684;

/// Scratch for the names of a key's members, the `names` of the scratch
/// storage: all that RFC 7517 and 7518 name, and room for others.
pub const NAMES_LEN: usize = 256;

/// The most storage any key takes when read ([`Jwk::from_json`]): a
/// private RSA key of the largest size, and its `kid`.
pub const STORE_MAX: usize = ELEMENT_MAX * 8 + KID_MAX;

/// A key's type: its `kty`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Kty {
    /// `oct`: a symmetric key.
    Oct,
    /// `RSA`.
    Rsa,
    /// `EC`: a point on one of the NIST curves.
    Ec,
    /// `OKP`: Ed25519 and its like (RFC 8037).
    Okp,
}

impl Kty {
    /// Its name, as `kty` has it.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Oct => "oct",
            Self::Rsa => "RSA",
            Self::Ec => "EC",
            Self::Okp => "OKP",
        }
    }

    /// The type of this name, exactly as written.
    #[must_use]
    pub fn from_name(name: &str) -> Option<Self> {
        [Self::Oct, Self::Rsa, Self::Ec, Self::Okp]
            .into_iter()
            .find(|k| k.name() == name)
    }
}

impl fmt::Display for Kty {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

/// A symmetric key: an `oct` key's `k`.
///
/// ```
/// use npro_jose::jwk::Oct;
///
/// let key = Oct::new(b"0123456789abcdef")?;
/// assert_eq!(key.bytes().len(), 16);
/// // it does not print itself
/// assert_eq!(format!("{key:?}"), "Oct(16 bytes)");
/// assert!(Oct::new(b"").is_err());
/// # Ok::<(), npro_jose::Error>(())
/// ```
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Oct<'a>(&'a [u8]);

impl<'a> Oct<'a> {
    /// The key that `bytes` are.
    ///
    /// # Errors
    ///
    /// [`Error::Key`] if there are none, [`Error::TooLong`] past
    /// [`ELEMENT_MAX`].
    pub const fn new(bytes: &'a [u8]) -> Result<Self, Error> {
        if bytes.is_empty() {
            return Err(Error::Key(npro_gencrypto::KeyError::Empty));
        }
        if bytes.len() > ELEMENT_MAX {
            return Err(Error::TooLong(Member::K));
        }
        Ok(Self(bytes))
    }

    /// The key.
    #[must_use]
    pub const fn bytes(&self) -> &'a [u8] {
        self.0
    }
}

impl fmt::Debug for Oct<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Oct({} bytes)", self.0.len())
    }
}

/// A key: one of the four types, and for the three that have halves,
/// which half.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Key<'a> {
    /// A symmetric key.
    Oct(Oct<'a>),
    /// An RSA public key.
    RsaPublic(RsaPublic<'a>),
    /// An RSA private key, which has its public key.
    RsaPrivate(RsaPrivate<'a>),
    /// A public key on a NIST curve.
    EcPublic(EcPublic<'a>),
    /// A private key on one.
    EcPrivate(EcPrivate<'a>),
    /// A public key of the octet kind.
    OkpPublic(OkpPublic<'a>),
    /// A private key of that kind.
    OkpPrivate(OkpPrivate<'a>),
}

impl Key<'_> {
    /// Its type.
    #[must_use]
    pub const fn kty(&self) -> Kty {
        match self {
            Self::Oct(_) => Kty::Oct,
            Self::RsaPublic(_) | Self::RsaPrivate(_) => Kty::Rsa,
            Self::EcPublic(_) | Self::EcPrivate(_) => Kty::Ec,
            Self::OkpPublic(_) | Self::OkpPrivate(_) => Kty::Okp,
        }
    }

    /// Whether it is something to keep secret: a private key, or a
    /// symmetric one.
    #[must_use]
    pub const fn is_secret(&self) -> bool {
        match self {
            Self::Oct(_) | Self::RsaPrivate(_) | Self::EcPrivate(_) | Self::OkpPrivate(_) => true,
            Self::RsaPublic(_) | Self::EcPublic(_) | Self::OkpPublic(_) => false,
        }
    }

    /// Its public half: itself, if that is what it is.
    ///
    /// # Errors
    ///
    /// [`Error::Symmetric`] for an `oct` key, which has none.
    pub const fn public(&self) -> Result<Self, Error> {
        match self {
            Self::Oct(_) => Err(Error::Symmetric),
            Self::RsaPublic(_) | Self::EcPublic(_) | Self::OkpPublic(_) => Ok(*self),
            Self::RsaPrivate(k) => Ok(Self::RsaPublic(k.public())),
            Self::EcPrivate(k) => Ok(Self::EcPublic(k.public())),
            Self::OkpPrivate(k) => Ok(Self::OkpPublic(k.public())),
        }
    }

    /// The key, if npro takes one like it.
    fn checked(self) -> Result<Self, Error> {
        let rsa = match &self {
            Self::RsaPublic(k) => *k,
            Self::RsaPrivate(k) => k.public(),
            Self::Oct(_)
            | Self::EcPublic(_)
            | Self::EcPrivate(_)
            | Self::OkpPublic(_)
            | Self::OkpPrivate(_) => return Ok(self),
        };
        if rsa.bits() < RSA_MIN_BITS {
            return Err(Error::Weak);
        }
        if rsa.size() > ELEMENT_MAX {
            return Err(Error::TooLong(Member::N));
        }
        Ok(self)
    }
}

/// What a public key is for: its `use` (RFC 7517 4.2).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Use {
    /// `sig`: signing and verifying.
    Sig,
    /// `enc`: encrypting, and agreeing or wrapping keys.
    Enc,
}

impl Use {
    /// Its name, as `use` has it.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Sig => "sig",
            Self::Enc => "enc",
        }
    }

    /// The use of this name, exactly as written.
    #[must_use]
    pub fn from_name(name: &str) -> Option<Self> {
        [Self::Sig, Self::Enc]
            .into_iter()
            .find(|u| u.name() == name)
    }
}

/// Something done with a key: one of `key_ops` (RFC 7517 4.3).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum KeyOp {
    /// `sign`: make a signature or MAC.
    Sign,
    /// `verify`: check one.
    Verify,
    /// `encrypt`: encrypt content.
    Encrypt,
    /// `decrypt`: decrypt content.
    Decrypt,
    /// `wrapKey`: encrypt a key.
    WrapKey,
    /// `unwrapKey`: decrypt one.
    UnwrapKey,
    /// `deriveKey`: agree on a key.
    DeriveKey,
    /// `deriveBits`: agree on bits that are not one.
    DeriveBits,
}

impl KeyOp {
    /// Every one, in RFC 7517 4.3's order.
    pub const ALL: [Self; 8] = [
        Self::Sign,
        Self::Verify,
        Self::Encrypt,
        Self::Decrypt,
        Self::WrapKey,
        Self::UnwrapKey,
        Self::DeriveKey,
        Self::DeriveBits,
    ];

    /// Its name, as `key_ops` has it.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Sign => "sign",
            Self::Verify => "verify",
            Self::Encrypt => "encrypt",
            Self::Decrypt => "decrypt",
            Self::WrapKey => "wrapKey",
            Self::UnwrapKey => "unwrapKey",
            Self::DeriveKey => "deriveKey",
            Self::DeriveBits => "deriveBits",
        }
    }

    /// The operation of this name, exactly as written.
    #[must_use]
    pub fn from_name(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|o| o.name() == name)
    }

    /// Its bit in a [`KeyOps`].
    const fn bit(self) -> u8 {
        match self {
            Self::Sign => 0x01,
            Self::Verify => 0x02,
            Self::Encrypt => 0x04,
            Self::Decrypt => 0x08,
            Self::WrapKey => 0x10,
            Self::UnwrapKey => 0x20,
            Self::DeriveKey => 0x40,
            Self::DeriveBits => 0x80,
        }
    }

    /// The `use` that has it.
    const fn usage(self) -> Use {
        match self {
            Self::Sign | Self::Verify => Use::Sig,
            Self::Encrypt
            | Self::Decrypt
            | Self::WrapKey
            | Self::UnwrapKey
            | Self::DeriveKey
            | Self::DeriveBits => Use::Enc,
        }
    }
}

/// The operations a key says it is for: its `key_ops`.
///
/// ```
/// use npro_jose::jwk::{KeyOp, KeyOps};
///
/// let ops = KeyOps::NONE.with(KeyOp::Sign).with(KeyOp::Verify);
/// assert!(ops.has(KeyOp::Verify) && !ops.has(KeyOp::Encrypt));
/// // what is left of them for someone with the public key alone
/// assert_eq!(ops.public(), KeyOps::NONE.with(KeyOp::Verify));
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct KeyOps(u8);

impl KeyOps {
    /// No operation at all: a key with these is for nothing.
    pub const NONE: Self = Self(0);

    /// These, and `op`.
    #[must_use]
    pub const fn with(self, op: KeyOp) -> Self {
        Self(self.0 | op.bit())
    }

    /// Whether `op` is one of them.
    #[must_use]
    pub const fn has(self, op: KeyOp) -> bool {
        self.0 & op.bit() != 0
    }

    /// Those of them a public key can do: verifying, encrypting, and
    /// wrapping a key.  C's public export drops `sign` and `encrypt`,
    /// and keeps `decrypt`.
    #[must_use]
    pub const fn public(self) -> Self {
        Self(self.0 & (KeyOp::Verify.bit() | KeyOp::Encrypt.bit() | KeyOp::WrapKey.bit()))
    }

    /// Each of them, in RFC 7517 4.3's order.
    pub fn iter(self) -> impl Iterator<Item = KeyOp> {
        KeyOp::ALL.into_iter().filter(move |op| self.has(*op))
    }
}

/// Which of a key is written: C's `LWSJWKF_EXPORT_PRIVATE`, or not.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Part {
    /// The public key alone, and of its `key_ops` those a public key
    /// does.
    Public,
    /// All the key has.
    Private,
}

/// A key to make ([`Jwk::generate`]): C's `lws_jwk_generate()`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Kind {
    /// A symmetric key of this many bytes.
    Oct(usize),
    /// An RSA key of this many bits.
    Rsa(u32),
    /// A key on a NIST curve.
    Ec(Curve),
    /// A key of the octet kind.
    Okp(OkpCurve),
}

impl Kind {
    /// How much storage making one needs.
    ///
    /// ```
    /// use npro_gencrypto::Curve;
    /// use npro_jose::jwk::Kind;
    ///
    /// // the secret number and two coordinates
    /// assert_eq!(Kind::Ec(Curve::P256).store_len(), 96);
    /// ```
    #[must_use]
    pub fn store_len(self) -> usize {
        match self {
            Self::Oct(len) => len,
            Self::Rsa(bits) => {
                usize::try_from(bits.div_ceil(8)).map_or(usize::MAX, der::rsa_pkcs8_max)
            }
            Self::Ec(curve) => curve.size().saturating_mul(3),
            Self::Okp(curve) => curve.size().saturating_mul(2),
        }
    }
}

/// A JSON Web Key: a key, and what it says it is for.
///
/// ```
/// use npro_jose::jwa::{Alg, Signing};
/// use npro_jose::jwk::{Jwk, Key, KeyOp, Oct, Part, Use};
/// use npro_jose::{Error, Refusal};
///
/// let key = Jwk::new(Key::Oct(Oct::new(b"a secret of some length")?))?
///     .with_kid("mac-1")?
///     .with_use(Use::Sig)
///     .with_alg(Alg::Signing(Signing::Hs256));
///
/// // it is held to what it says
/// let hs256 = Alg::Signing(Signing::Hs256);
/// assert_eq!(key.permits(KeyOp::Verify, hs256), Ok(()));
/// assert_eq!(
///     key.permits(KeyOp::Verify, Alg::Signing(Signing::Hs512)),
///     Err(Error::Refused(Refusal::Alg))
/// );
/// assert_eq!(
///     key.permits(KeyOp::Encrypt, hs256),
///     Err(Error::Refused(Refusal::Use))
/// );
///
/// let mut out = [0u8; 128];
/// let n = key.write(Part::Private, &mut out)?;
/// assert_eq!(
///     core::str::from_utf8(&out[..n]),
///     Ok(r#"{"alg":"HS256","k":"YSBzZWNyZXQgb2Ygc29tZSBsZW5ndGg","kid":"mac-1","kty":"oct","use":"sig"}"#)
/// );
/// // and has no public half to write
/// assert_eq!(key.write(Part::Public, &mut out), Err(Error::Symmetric));
/// # Ok::<(), Error>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Jwk<'a> {
    key: Key<'a>,
    kid: Option<&'a str>,
    usage: Option<Use>,
    ops: Option<KeyOps>,
    alg: Option<Alg>,
}

impl<'a> Jwk<'a> {
    /// The JWK of `key`, saying nothing of what it is for.
    ///
    /// # Errors
    ///
    /// [`Error::Weak`] for an RSA key of under [`RSA_MIN_BITS`] bits,
    /// [`Error::TooLong`] for one of over [`ELEMENT_MAX`] bytes.
    pub fn new(key: Key<'a>) -> Result<Self, Error> {
        Ok(Self {
            key: key.checked()?,
            kid: None,
            usage: None,
            ops: None,
            alg: None,
        })
    }

    /// The same key, named `kid`.
    ///
    /// # Errors
    ///
    /// [`Error::TooLong`] past [`KID_MAX`].
    pub const fn with_kid(mut self, kid: &'a str) -> Result<Self, Error> {
        if kid.len() > KID_MAX {
            return Err(Error::TooLong(Member::Kid));
        }
        self.kid = Some(kid);
        Ok(self)
    }

    /// The same key, for `usage` alone.
    #[must_use]
    pub const fn with_use(mut self, usage: Use) -> Self {
        self.usage = Some(usage);
        self
    }

    /// The same key, for `ops` alone.
    #[must_use]
    pub const fn with_ops(mut self, ops: KeyOps) -> Self {
        self.ops = Some(ops);
        self
    }

    /// The same key, for `alg` alone.
    #[must_use]
    pub const fn with_alg(mut self, alg: Alg) -> Self {
        self.alg = Some(alg);
        self
    }

    /// The key.
    #[must_use]
    pub const fn key(&self) -> &Key<'a> {
        &self.key
    }

    /// Its name, if it has one.
    #[must_use]
    pub const fn kid(&self) -> Option<&'a str> {
        self.kid
    }

    /// Its `use`, if it says.
    #[must_use]
    pub const fn usage(&self) -> Option<Use> {
        self.usage
    }

    /// Its `key_ops`, if it says.
    #[must_use]
    pub const fn ops(&self) -> Option<KeyOps> {
        self.ops
    }

    /// The algorithm it is for, if it says.
    #[must_use]
    pub const fn alg(&self) -> Option<Alg> {
        self.alg
    }

    /// Whether the key lets itself be used for `op` with `alg`: each of
    /// `use`, `key_ops` and `alg` that it states must agree.  What C
    /// stores and never asks.
    ///
    /// # Errors
    ///
    /// [`Error::Refused`], with the first of the three that does not.
    pub fn permits(&self, op: KeyOp, alg: Alg) -> Result<(), Error> {
        if self.usage.is_some_and(|u| u != op.usage()) {
            return Err(Error::Refused(Refusal::Use));
        }
        if self.ops.is_some_and(|ops| !ops.has(op)) {
            return Err(Error::Refused(Refusal::KeyOps));
        }
        if self.alg.is_some_and(|a| a != alg) {
            return Err(Error::Refused(Refusal::Alg));
        }
        Ok(())
    }

    /// The public key of this one, saying what this one says of what a
    /// public key can do.
    ///
    /// # Errors
    ///
    /// [`Error::Symmetric`] for an `oct` key.
    pub fn public(&self) -> Result<Self, Error> {
        Ok(Self {
            key: self.key.public()?,
            ops: self.ops.map(KeyOps::public),
            ..*self
        })
    }

    /// Makes a key, in `store`, of which [`Kind::store_len`] is needed:
    /// C's `lws_jwk_generate()`.  It says nothing of what it is for.
    ///
    /// ```
    /// use npro_gencrypto::{Curve, Error as Crypto, NoCrypto, Op};
    /// use npro_jose::jwk::{Jwk, Kind};
    /// use npro_jose::Error;
    ///
    /// let mut store = [0u8; 96];
    /// // with a crypto library in `NoCrypto`'s place, a key
    /// assert_eq!(
    ///     Jwk::generate(&NoCrypto, Kind::Ec(Curve::P256), &mut store),
    ///     Err(Error::Crypto(Crypto::Unsupported(Op::EcGenerate(Curve::P256))))
    /// );
    /// ```
    ///
    /// # Errors
    ///
    /// [`Error::BufferTooSmall`]; [`Error::Weak`], [`Error::TooLong`] or
    /// [`Error::Key`] for a size npro has no keys of; [`Error::Crypto`]
    /// if the library does not make such a key.  `store` is wiped then.
    pub fn generate<C: Crypto>(c: &C, kind: Kind, store: &'a mut [u8]) -> Result<Self, Error> {
        write::generate(c, kind, store)
    }
}
