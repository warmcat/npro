//! Key management (RFC 7518 4): how a JWE's content key is come by.  A
//! key is made ready for it once, as it is for signing.

use npro_gencrypto::{AesKey, Crypto, Curve, EcPrivate, EcPublic, HashAlg, RsaEnc, Zeroizing};

use super::content::refused;
use super::{Encs, KeyAlgs, Protected};
use crate::jwa::{Alg, Encryption, KeyManagement};
use crate::jwk::{Jwk, Key, KeyOp, Use};
use crate::{Error, Refusal};

/// The longest content key: A256CBC-HS512's two.
pub(super) const CEK_MAX: usize = 64;

/// The most that may be said of a party to a key agreement (`apu`,
/// `apv`).
pub const PARTY_MAX: usize = 64;

/// A content key, wiped when it is dropped.
pub(super) struct Cek {
    bytes: Zeroizing<[u8; CEK_MAX]>,
    len: usize,
}

impl Cek {
    fn new(len: usize) -> Result<Self, Error> {
        if len > CEK_MAX {
            return Err(Error::BufferTooSmall);
        }
        Ok(Self {
            bytes: Zeroizing::new([0u8; CEK_MAX]),
            len,
        })
    }

    pub(super) fn as_slice(&self) -> &[u8] {
        self.bytes.get(..self.len).unwrap_or_default()
    }

    fn as_mut(&mut self) -> &mut [u8] {
        self.bytes.get_mut(..self.len).unwrap_or_default()
    }
}

/// How an `alg` comes by the content key.
#[derive(Clone, Copy)]
enum Kind {
    /// Encrypted to an RSA key, with OAEP by this hash.
    RsaOaep(HashAlg),
    /// Wrapped with an AES key of this size.
    Kw(AesKey),
    /// It is the shared key itself.
    Dir,
    /// Agreed with an EC key: itself, or wrapped by what is agreed.
    Ecdh(Option<AesKey>),
}

const fn kind(alg: KeyManagement) -> Kind {
    match alg {
        KeyManagement::RsaOaep => Kind::RsaOaep(HashAlg::Sha1),
        KeyManagement::RsaOaep256 => Kind::RsaOaep(HashAlg::Sha256),
        KeyManagement::A128Kw => Kind::Kw(AesKey::K128),
        KeyManagement::A192Kw => Kind::Kw(AesKey::K192),
        KeyManagement::A256Kw => Kind::Kw(AesKey::K256),
        KeyManagement::Dir => Kind::Dir,
        KeyManagement::EcdhEs => Kind::Ecdh(None),
        KeyManagement::EcdhEsA128Kw => Kind::Ecdh(Some(AesKey::K128)),
        KeyManagement::EcdhEsA192Kw => Kind::Ecdh(Some(AesKey::K192)),
        KeyManagement::EcdhEsA256Kw => Kind::Ecdh(Some(AesKey::K256)),
    }
}

/// The algorithms a key can be used with at all, by what it is: an RSA
/// key either OAEP, a key on a P curve the four agreements, a symmetric
/// key `dir` and the key wrap of its own length.  C takes the wrap from
/// the key's length whatever the header says, so that `A128KW` with a
/// key of 32 bytes is AES-256.
///
/// ```
/// use npro_jose::jwa::KeyManagement;
/// use npro_jose::jwe::{self, KeyAlgs};
/// use npro_jose::jwk::{Key, Oct};
///
/// let key = Key::Oct(Oct::new(&[7u8; 24])?);
/// assert_eq!(
///     jwe::algs_of(&key),
///     KeyAlgs::of(&[KeyManagement::A192Kw, KeyManagement::Dir])
/// );
/// # Ok::<(), npro_jose::Error>(())
/// ```
#[must_use]
pub fn algs_of(key: &Key<'_>) -> KeyAlgs {
    let fits = |alg: &KeyManagement| match (kind(*alg), key) {
        (Kind::Kw(size), Key::Oct(k)) => k.bytes().len() == size.size(),
        (Kind::Dir, Key::Oct(_))
        | (Kind::RsaOaep(_), Key::RsaPublic(_) | Key::RsaPrivate(_))
        | (Kind::Ecdh(_), Key::EcPublic(_) | Key::EcPrivate(_)) => true,
        (
            Kind::RsaOaep(_) | Kind::Kw(_) | Kind::Dir | Kind::Ecdh(_),
            Key::Oct(_)
            | Key::RsaPublic(_)
            | Key::RsaPrivate(_)
            | Key::EcPublic(_)
            | Key::EcPrivate(_)
            | Key::OkpPublic(_)
            | Key::OkpPrivate(_),
        ) => false,
    };
    KeyManagement::ALL
        .iter()
        .filter(|alg| fits(alg))
        .fold(KeyAlgs::NONE, |set, alg| set.with(*alg))
}

/// Which side of a JWE a key is being made ready for.
#[derive(Clone, Copy)]
enum Side {
    Encrypt,
    Decrypt,
}

/// Whether `key` lets itself be used for `alg`, on `side`.
fn permits(key: &Jwk<'_>, side: Side, alg: KeyManagement) -> Result<(), Error> {
    // RFC 7517 4.3 has a key wrapped; a key that says it encrypts, as
    // WebCrypto has an RSA-OAEP key say, is taken for it too.  A public
    // key that is agreed with derives nothing itself, and its `key_ops`
    // have nothing in them (RFC 7518 has `deriveKey` of the private
    // key): it is held to its `use` and its `alg`
    let ops: &[KeyOp] = match (kind(alg), side) {
        (Kind::RsaOaep(_), Side::Encrypt) => &[KeyOp::WrapKey, KeyOp::Encrypt],
        (Kind::RsaOaep(_), Side::Decrypt) => &[KeyOp::UnwrapKey, KeyOp::Decrypt],
        (Kind::Kw(_), Side::Encrypt) => &[KeyOp::WrapKey],
        (Kind::Kw(_), Side::Decrypt) => &[KeyOp::UnwrapKey],
        (Kind::Dir, Side::Encrypt) => &[KeyOp::Encrypt],
        (Kind::Dir, Side::Decrypt) => &[KeyOp::Decrypt],
        (Kind::Ecdh(_), Side::Decrypt) => &[KeyOp::DeriveKey, KeyOp::DeriveBits],
        (Kind::Ecdh(_), Side::Encrypt) => &[],
    };
    if key.usage().is_some_and(|u| u != Use::Enc) {
        return Err(Error::Refused(Refusal::Use));
    }
    if !ops.is_empty()
        && key
            .ops()
            .is_some_and(|has| !ops.iter().any(|op| has.has(*op)))
    {
        return Err(Error::Refused(Refusal::KeyOps));
    }
    // a key that is the content key is for what the content is encrypted
    // by, and may say that (RFC 7520 5.6's does): which, it is held to
    // when the content's algorithm is known
    let named = |a: Alg| match (a, kind(alg)) {
        (Alg::KeyManagement(a), _) => a == alg,
        (Alg::Encryption(_), Kind::Dir) => true,
        (Alg::Encryption(_), Kind::RsaOaep(_) | Kind::Kw(_) | Kind::Ecdh(_))
        | (Alg::Signing(_), _) => false,
    };
    if key.alg().is_some_and(|a| !named(a)) {
        return Err(Error::Refused(Refusal::Alg));
    }
    Ok(())
}

/// The one content encryption a key that is the content key says it is
/// for, if it says.
const fn only(key: &Jwk<'_>) -> Option<Encryption> {
    match key.alg() {
        Some(Alg::Encryption(enc)) => Some(enc),
        Some(Alg::Signing(_) | Alg::KeyManagement(_)) | None => None,
    }
}

/// Of `wanted`, the algorithms `key` can do and lets itself be used
/// for, on `side`.
fn usable(key: &Jwk<'_>, side: Side, wanted: KeyAlgs) -> Result<KeyAlgs, Error> {
    let able = wanted.and(algs_of(key.key()));
    if able.is_empty() {
        return Err(Error::Algorithm);
    }
    let mut refusal = Refusal::Alg;
    let mut permitted = KeyAlgs::NONE;
    for alg in able.iter() {
        match permits(key, side, alg) {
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

/// RFC 7518 4.6.2's key derivation: the concat KDF with SHA-256, over
/// the agreed secret, what the key is for, what is said of the two
/// parties, and how long the key is.  C's `lws_jwa_concat_kdf()`.
fn derive<C: Crypto>(
    c: &C,
    z: &[u8],
    purpose: &str,
    apu: &[u8],
    apv: &[u8],
    out: &mut [u8],
) -> Result<(), Error> {
    let len = |n: usize| u32::try_from(n).map(u32::to_be_bytes);
    let too_long = |_| Error::BufferTooSmall;
    let bits = u32::try_from(out.len())
        .ok()
        .and_then(|n| n.checked_mul(8))
        .ok_or(Error::BufferTooSmall)?;
    c.concat_kdf(
        HashAlg::Sha256,
        z,
        &[
            &len(purpose.len()).map_err(too_long)?,
            purpose.as_bytes(),
            &len(apu.len()).map_err(too_long)?,
            apu,
            &len(apv.len()).map_err(too_long)?,
            apv,
            &bits.to_be_bytes(),
        ],
        out,
    )?;
    Ok(())
}

/// What an agreement gives: the content key itself, named for its
/// `enc`, or the key that wraps it, named for the `alg`.
fn agreed<C: Crypto>(
    c: &C,
    z: &[u8],
    alg: KeyManagement,
    enc: Encryption,
    wrap: Option<AesKey>,
    apu: &[u8],
    apv: &[u8],
) -> Result<Cek, Error> {
    let (purpose, len) = match wrap {
        None => (enc.name(), enc.key_len()),
        Some(size) => (alg.name(), size.size()),
    };
    let mut key = Cek::new(len)?;
    derive(c, z, purpose, apu, apv, key.as_mut())?;
    Ok(key)
}

/// The half of a key that decrypts, as the library holds it.
enum Private<'k, C: Crypto> {
    Rsa(C::RsaPrivateKey),
    /// The key, and the content encryption it is for alone, if it says.
    Oct(&'k [u8], Option<Encryption>),
    Ec(C::EcPrivateKey, Curve),
}

/// A key ready to decrypt JWEs with, and the algorithms it will decrypt
/// them by.
///
/// As a [`crate::jws::Verifier`]'s, the algorithms are the key's and
/// the recipient's choice: a JWE says which it used, and is refused
/// unless both its `alg` and its `enc` are among those accepted here.
///
/// ```
/// use npro_gencrypto::NoCrypto;
/// use npro_jose::jwa::KeyManagement;
/// use npro_jose::jwe::{Decrypter, Encs, KeyAlgs};
/// use npro_jose::jwk::{Jwk, Key, Oct};
///
/// // a crypto library goes where `NoCrypto` is: a symmetric key needs
/// // none to be made ready
/// let key = Jwk::new(Key::Oct(Oct::new(&[7u8; 32])?))?;
/// let decrypter = Decrypter::new(&NoCrypto, &key, KeyAlgs::ALL, Encs::ALL)?;
/// // of all that was asked, what a key of 32 bytes does
/// assert_eq!(
///     decrypter.accepts(),
///     KeyAlgs::of(&[KeyManagement::A256Kw, KeyManagement::Dir])
/// );
/// # Ok::<(), npro_jose::Error>(())
/// ```
pub struct Decrypter<'k, C: Crypto> {
    key: Private<'k, C>,
    algs: KeyAlgs,
    encs: Encs,
}

impl<C: Crypto> core::fmt::Debug for Decrypter<'_, C> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Decrypter")
            .field("algs", &self.algs)
            .field("encs", &self.encs)
            .finish_non_exhaustive()
    }
}

impl<'k, C: Crypto> Decrypter<'k, C> {
    /// `key` made ready, to decrypt by those of `algs` that it can do
    /// and that it lets itself be used for, content encrypted by any of
    /// `encs`.
    ///
    /// # Errors
    ///
    /// [`Error::Algorithm`] if the key's type does none of `algs`, is a
    /// public key, or `encs` is empty; [`Error::Refused`] if its `use`,
    /// `key_ops` or `alg` forbid those it does; [`Error::Key`] or
    /// [`Error::Crypto`] if the library will not have the key.
    pub fn new(c: &C, key: &Jwk<'k>, algs: KeyAlgs, encs: Encs) -> Result<Self, Error> {
        if encs.is_empty() {
            return Err(Error::Algorithm);
        }
        let algs = usable(key, Side::Decrypt, algs)?;
        let key = match key.key() {
            Key::Oct(k) => Private::Oct(k.bytes(), only(key)),
            Key::RsaPrivate(k) => Private::Rsa(c.rsa_private(k)?),
            Key::EcPrivate(k) => Private::Ec(c.ec_private(k)?, k.public().curve()),
            Key::RsaPublic(_) | Key::EcPublic(_) | Key::OkpPublic(_) | Key::OkpPrivate(_) => {
                return Err(Error::Algorithm);
            }
        };
        Ok(Self { key, algs, encs })
    }

    /// The key management algorithms it decrypts by.
    #[must_use]
    pub const fn accepts(&self) -> KeyAlgs {
        self.algs
    }

    /// The content encryption algorithms it accepts.
    #[must_use]
    pub const fn encs(&self) -> Encs {
        self.encs
    }

    /// The content key of a JWE with `header`, from its encrypted key.
    pub(super) fn cek(
        &self,
        c: &C,
        header: &Protected<'_>,
        encrypted_key: &[u8],
    ) -> Result<Cek, Error> {
        let (alg, enc) = (header.alg(), header.enc());
        if !self.algs.has(alg) || !self.encs.has(enc) {
            return Err(Error::Algorithm);
        }
        let mut cek = Cek::new(enc.key_len())?;
        let unwrap = |kek: &[u8], into: &mut Cek| {
            // the wrap is eight bytes more than the key
            if encrypted_key.len() != into.len.saturating_add(8) {
                return Err(Error::Decrypt);
            }
            match c.aes_kw_unwrap(kek, encrypted_key, into.as_mut()) {
                Ok(n) if n == into.len => Ok(()),
                Ok(_) => Err(Error::Decrypt),
                Err(e) => Err(refused(e)),
            }
        };
        match (&self.key, kind(alg)) {
            (Private::Rsa(key), Kind::RsaOaep(hash)) => {
                match c.rsa_decrypt(key, RsaEnc::Oaep(hash), encrypted_key, cek.as_mut()) {
                    Ok(n) if n == cek.len => {}
                    Ok(_) => return Err(Error::Decrypt),
                    Err(e) => return Err(refused(e)),
                }
            }
            (Private::Oct(kek, _), Kind::Kw(_)) => unwrap(kek, &mut cek)?,
            (Private::Oct(key, only), Kind::Dir) => {
                if only.is_some_and(|only| only != enc) {
                    return Err(Error::Refused(Refusal::Alg));
                }
                // the key is the content key, and there is none to send
                if !encrypted_key.is_empty() || key.len() != cek.len {
                    return Err(Error::Decrypt);
                }
                cek.as_mut().copy_from_slice(key);
            }
            (Private::Ec(key, curve), Kind::Ecdh(wrap)) => {
                let epk = header
                    .ephemeral()
                    .ok_or(Error::Missing(crate::Member::Epk))?;
                let epk = epk.public()?;
                if epk.curve() != *curve {
                    return Err(Error::Decrypt);
                }
                let mut z = Zeroizing::new([0u8; Curve::MAX_LEN]);
                let n = c.ecdh(key, &epk, z.as_mut_slice()).map_err(refused)?;
                let secret = z.get(..n).ok_or(Error::Decrypt)?;
                let got = agreed(c, secret, alg, enc, wrap, header.apu(), header.apv())?;
                match wrap {
                    None if encrypted_key.is_empty() => cek = got,
                    None => return Err(Error::Decrypt),
                    Some(_) => unwrap(got.as_slice(), &mut cek)?,
                }
            }
            // `algs` has only what the key's type does
            (
                Private::Rsa(_) | Private::Oct(..) | Private::Ec(..),
                Kind::RsaOaep(_) | Kind::Kw(_) | Kind::Dir | Kind::Ecdh(_),
            ) => return Err(Error::Algorithm),
        }
        Ok(cek)
    }
}

/// The half of a key that encrypts, as the library holds it.
enum Public<'k, C: Crypto> {
    Rsa(C::RsaPublicKey, usize),
    Oct(&'k [u8]),
    Ec(EcPublic<'k>),
}

/// The sender's half of a key agreement, as the header carries it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Ephemeral {
    curve: Curve,
    x: [u8; Curve::MAX_LEN],
    y: [u8; Curve::MAX_LEN],
}

impl Ephemeral {
    /// One on `curve` whose coordinates are zeros: as long, written,
    /// as any on it.
    pub(super) const fn sized(curve: Curve) -> Self {
        Self {
            curve,
            x: [0; Curve::MAX_LEN],
            y: [0; Curve::MAX_LEN],
        }
    }

    /// The point `x`, `y` on `curve`.
    pub(super) fn new(curve: Curve, x: &[u8], y: &[u8]) -> Result<Self, Error> {
        let mut made = Self::sized(curve);
        // a coordinate is the curve's length and no other: C's F-040
        EcPublic::new(curve, x, y)?;
        made.x
            .get_mut(..x.len())
            .ok_or(Error::BufferTooSmall)?
            .copy_from_slice(x);
        made.y
            .get_mut(..y.len())
            .ok_or(Error::BufferTooSmall)?
            .copy_from_slice(y);
        Ok(made)
    }

    /// It, as the library is given a key.
    pub(super) fn public(&self) -> Result<EcPublic<'_>, Error> {
        Ok(EcPublic::new(self.curve, self.x(), self.y())?)
    }

    pub(super) const fn curve(&self) -> Curve {
        self.curve
    }

    pub(super) fn x(&self) -> &[u8] {
        self.x.get(..self.curve.size()).unwrap_or_default()
    }

    pub(super) fn y(&self) -> &[u8] {
        self.y.get(..self.curve.size()).unwrap_or_default()
    }
}

/// What one encryption is made with.
pub(super) struct Made {
    /// The content key.
    pub(super) cek: Cek,
    /// The key that wraps it, where an agreement gave one.
    kek: Option<Cek>,
    /// The sender's half of the agreement, for the header.
    pub(super) epk: Option<Ephemeral>,
}

/// A key ready to encrypt JWEs to, by one `alg` and `enc`.
///
/// ```
/// use npro_gencrypto::NoCrypto;
/// use npro_jose::jwa::{Encryption, KeyManagement};
/// use npro_jose::jwe::{self, Encrypter, Header};
/// use npro_jose::jwk::{Jwk, Key, Oct};
///
/// // a crypto library goes where `NoCrypto` is
/// let key = Jwk::new(Key::Oct(Oct::new(&[7u8; 32])?))?;
/// let (alg, enc) = (KeyManagement::A256Kw, Encryption::A128CbcHs256);
/// let encrypter = Encrypter::new(&NoCrypto, &key, alg, enc)?;
/// // what `jwe::encrypt` will need to encrypt 100 bytes to it
/// assert_eq!(jwe::compact_len(&encrypter, &Header::new(), 100), Some(303));
/// # Ok::<(), npro_jose::Error>(())
/// ```
pub struct Encrypter<'k, C: Crypto> {
    key: Public<'k, C>,
    alg: KeyManagement,
    enc: Encryption,
    apu: &'k [u8],
    apv: &'k [u8],
}

impl<C: Crypto> core::fmt::Debug for Encrypter<'_, C> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Encrypter")
            .field("alg", &self.alg)
            .field("enc", &self.enc)
            .finish_non_exhaustive()
    }
}

impl<'k, C: Crypto> Encrypter<'k, C> {
    /// `key` made ready to encrypt to by `alg`, content encrypted by
    /// `enc`.  A private key is encrypted to by its public half.
    ///
    /// # Errors
    ///
    /// [`Error::Algorithm`] if the key is not of `alg`'s type, or for
    /// `dir` is not as long as `enc`'s key; [`Error::Refused`] if its
    /// `use`, `key_ops` or `alg` forbid it, the `alg` of a key for
    /// `dir` being that or `enc`; [`Error::Key`] or
    /// [`Error::Crypto`] if the library will not have the key.
    pub fn new(c: &C, key: &Jwk<'k>, alg: KeyManagement, enc: Encryption) -> Result<Self, Error> {
        usable(key, Side::Encrypt, KeyAlgs::NONE.with(alg))?;
        let key = match key.key() {
            Key::Oct(k) => {
                if matches!(kind(alg), Kind::Dir) {
                    if only(key).is_some_and(|only| only != enc) {
                        return Err(Error::Refused(Refusal::Alg));
                    }
                    if k.bytes().len() != enc.key_len() {
                        return Err(Error::Algorithm);
                    }
                }
                Public::Oct(k.bytes())
            }
            Key::RsaPublic(k) => Public::Rsa(c.rsa_public(k)?, k.size()),
            Key::RsaPrivate(k) => Public::Rsa(c.rsa_public(&k.public())?, k.public().size()),
            Key::EcPublic(k) => Public::Ec(*k),
            Key::EcPrivate(k) => Public::Ec(k.public()),
            Key::OkpPublic(_) | Key::OkpPrivate(_) => return Err(Error::Algorithm),
        };
        Ok(Self {
            key,
            alg,
            enc,
            apu: &[],
            apv: &[],
        })
    }

    /// With what a key agreement is to know of the two parties: the
    /// header's `apu` and `apv`, which the recipient derives the key
    /// from too.  They are nothing to the other algorithms, and are not
    /// then written.
    ///
    /// # Errors
    ///
    /// [`Error::TooLong`] past [`PARTY_MAX`].
    pub fn with_parties(mut self, apu: &'k [u8], apv: &'k [u8]) -> Result<Self, Error> {
        if apu.len() > PARTY_MAX {
            return Err(Error::TooLong(crate::Member::Apu));
        }
        if apv.len() > PARTY_MAX {
            return Err(Error::TooLong(crate::Member::Apv));
        }
        self.apu = apu;
        self.apv = apv;
        Ok(self)
    }

    /// The algorithm the content key is come by.
    #[must_use]
    pub const fn alg(&self) -> KeyManagement {
        self.alg
    }

    /// The algorithm the content is encrypted by.
    #[must_use]
    pub const fn enc(&self) -> Encryption {
        self.enc
    }

    /// What is said of the parties, where the algorithm is an
    /// agreement.
    pub(super) const fn parties(&self) -> (&'k [u8], &'k [u8]) {
        match kind(self.alg) {
            Kind::Ecdh(_) => (self.apu, self.apv),
            Kind::RsaOaep(_) | Kind::Kw(_) | Kind::Dir => (&[], &[]),
        }
    }

    /// The curve of the sender's half of an agreement, where there is
    /// one to write.
    pub(super) const fn agreement(&self) -> Option<Curve> {
        match &self.key {
            Public::Ec(k) => Some(k.curve()),
            Public::Rsa(..) | Public::Oct(_) => None,
        }
    }

    /// How long the encrypted key is.
    pub(super) const fn encrypted_key_len(&self) -> usize {
        match (&self.key, kind(self.alg)) {
            (Public::Rsa(_, size), _) => *size,
            (_, Kind::Kw(_) | Kind::Ecdh(Some(_))) => self.enc.key_len().saturating_add(8),
            (_, Kind::RsaOaep(_) | Kind::Dir | Kind::Ecdh(None)) => 0,
        }
    }

    /// A content key, with a new sender's half where the algorithm is an
    /// agreement: nothing of one encryption is another's.
    pub(super) fn make(&self, c: &C) -> Result<Made, Error> {
        let random = || -> Result<Cek, Error> {
            let mut cek = Cek::new(self.enc.key_len())?;
            c.random(cek.as_mut())?;
            Ok(cek)
        };
        match (&self.key, kind(self.alg)) {
            (Public::Rsa(..), Kind::RsaOaep(_)) | (Public::Oct(_), Kind::Kw(_)) => Ok(Made {
                cek: random()?,
                kek: None,
                epk: None,
            }),
            (Public::Oct(key), Kind::Dir) => {
                let mut cek = Cek::new(self.enc.key_len())?;
                if key.len() != cek.len {
                    return Err(Error::Algorithm);
                }
                cek.as_mut().copy_from_slice(key);
                Ok(Made {
                    cek,
                    kek: None,
                    epk: None,
                })
            }
            (Public::Ec(theirs), Kind::Ecdh(wrap)) => {
                let curve = theirs.curve();
                let mut epk = Ephemeral::sized(curve);
                let mut d = Zeroizing::new([0u8; Curve::MAX_LEN]);
                let size = curve.size();
                let (dn, xn, yn) = (
                    d.get_mut(..size).ok_or(Error::BufferTooSmall)?,
                    epk.x.get_mut(..size).ok_or(Error::BufferTooSmall)?,
                    epk.y.get_mut(..size).ok_or(Error::BufferTooSmall)?,
                );
                c.ec_generate(curve, dn, xn, yn)?;
                let public = EcPublic::new(curve, xn, yn)?;
                let ours = c.ec_private(&EcPrivate::new(public, dn)?)?;
                let mut z = Zeroizing::new([0u8; Curve::MAX_LEN]);
                let n = c.ecdh(&ours, theirs, z.as_mut_slice())?;
                let secret = z.get(..n).ok_or(Error::BufferTooSmall)?;
                let got = agreed(c, secret, self.alg, self.enc, wrap, self.apu, self.apv)?;
                Ok(match wrap {
                    None => Made {
                        cek: got,
                        kek: None,
                        epk: Some(epk),
                    },
                    Some(_) => Made {
                        cek: random()?,
                        kek: Some(got),
                        epk: Some(epk),
                    },
                })
            }
            // `new` took only a key of the algorithm's type
            (
                Public::Rsa(..) | Public::Oct(_) | Public::Ec(_),
                Kind::RsaOaep(_) | Kind::Kw(_) | Kind::Dir | Kind::Ecdh(_),
            ) => Err(Error::Algorithm),
        }
    }

    /// The content key of `made`, encrypted into `out`, which is
    /// [`Self::encrypted_key_len`] long.
    pub(super) fn wrap(&self, c: &C, made: &Made, out: &mut [u8]) -> Result<(), Error> {
        let cek = made.cek.as_slice();
        let n = match (&self.key, kind(self.alg), &made.kek) {
            (Public::Rsa(key, _), Kind::RsaOaep(hash), _) => {
                c.rsa_encrypt(key, RsaEnc::Oaep(hash), cek, out)?
            }
            (Public::Oct(kek), Kind::Kw(_), _) => c.aes_kw_wrap(kek, cek, out)?,
            (Public::Ec(_), Kind::Ecdh(Some(_)), Some(kek)) => {
                c.aes_kw_wrap(kek.as_slice(), cek, out)?
            }
            (Public::Oct(_), Kind::Dir, _) | (Public::Ec(_), Kind::Ecdh(None), _) => 0,
            (
                Public::Rsa(..) | Public::Oct(_) | Public::Ec(_),
                Kind::RsaOaep(_) | Kind::Kw(_) | Kind::Dir | Kind::Ecdh(_),
                _,
            ) => return Err(Error::Algorithm),
        };
        if n == out.len() {
            Ok(())
        } else {
            Err(Error::Crypto(npro_gencrypto::Error::Failed))
        }
    }
}
