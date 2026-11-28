//! JOSE over a crypto backend: what npro-jose does that needs a library
//! behind it, held to the RFCs' answers.
//!
//! As [`crate::gencrypto`] is for the traits, and for the same reason: a
//! backend is in a workspace of its own, so its tests call this.  What
//! npro-jose does with no library (reading, writing, refusing) is tested
//! in its own crate, over the same keys, which are [`keys`].
//!
//! JSON Web Keys, signatures and tokens so far: encryption joins it
//! when it is built.

use core::fmt::{self, Write as _};

use npro_gencrypto::{Crypto, Curve, Error as CryptoError, HashAlg, OkpCurve, RsaSig};
use npro_jose::Error;
use npro_jose::jwa::{Encryption, KeyManagement, Signing};
use npro_jose::jwk::{self, Jwk, Key, Keys, Kind, Part};
use npro_json::Storage;

/// The keys the tests are over, as JSON: the texts of C's
/// `api-test-jose/jwk.c`, which are the RFCs'.  The files are
/// npro-jose's own tests' (`crates/npro-jose/tests/keys/`), read from
/// there: npro-jose cannot depend on this crate for them, which depends
/// on it.
pub mod keys {
    /// RFC 7517 A.1: a set of two public keys, on P-256 and RSA.
    pub const RFC_7517_A1: &[u8] = include_bytes!("../../npro-jose/tests/keys/rfc7517-a1.json");
    /// RFC 7517 A.2: the same two, private.
    pub const RFC_7517_A2: &[u8] = include_bytes!("../../npro-jose/tests/keys/rfc7517-a2.json");
    /// RFC 7517 A.3: a set of two symmetric keys.
    pub const RFC_7517_A3: &[u8] = include_bytes!("../../npro-jose/tests/keys/rfc7517-a3.json");
    /// RFC 7517 B: an RSA public key with its certificate.
    pub const RFC_7517_B: &[u8] = include_bytes!("../../npro-jose/tests/keys/rfc7517-b.json");
    /// RFC 7517 C.1: an RSA private key.
    pub const RFC_7517_C1: &[u8] = include_bytes!("../../npro-jose/tests/keys/rfc7517-c1.json");
    /// RFC 7638 3.1: the RSA public key whose thumbprint it works out.
    pub const RFC_7638: &[u8] = include_bytes!("../../npro-jose/tests/keys/rfc7638-3.1.json");
    /// C's own symmetric key, of its thumbprint test.
    pub const C_OCT: &[u8] = include_bytes!("../../npro-jose/tests/keys/c-oct.json");
    /// RFC 8037 A.1: an Ed25519 private key.
    pub const RFC_8037_A1: &[u8] = br#"{"kty":"OKP","crv":"Ed25519","d":"nWGxne_9WmC6hEr0kuwsxERJxWl7MmkZcDusAxyuf2A","x":"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"}"#;
}

mod enc;
mod sig;

pub use enc::sealed;
pub use sig::tokens;

/// One thing the suite holds a backend to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Check {
    /// RFC 7638's thumbprint, RFC 8037 A.3's, and C's of its `oct` key.
    Thumbprint,
    /// RFC 7517's keys, taken by the backend: what A.2's private keys
    /// sign, A.1's public keys verify, as the RFC says they are the
    /// same keys.
    Rfc7517,
    /// RFC 8037 A.1's key, taken and signed with: A.4's signature.
    Rfc8037,
    /// A key of this kind made, written, read back, and used.
    Generate(Kind),
    /// A JWS by this algorithm: the RFC's worked example verified where
    /// there is one (RFC 7515 A.1 to A.4, RFC 8037 A.4), a token signed
    /// and verified, compact and as flattened JSON, and what must not
    /// verify refused.
    Jws(Signing),
    /// RS256 by a key that is `d` alone: RFC 7515 A.2's signature.
    JwsNoCrt,
    /// A public key's bytes used as an HMAC secret forge nothing: the
    /// algorithm is the key's, whatever a token says.
    Confusion,
    /// What C's `lws-crypto-jws` signed, with keys C's
    /// `lws-crypto-jwk` made, verified.
    CSigned,
    /// A JWT signed and validated, and its claims held to.
    Jwt,
    /// A JWE by this `alg` with this `enc`: the worked examples there
    /// are of the two (RFC 7516 A.1 and A.3, RFC 7520 5, node-jose's
    /// as C's test has them), a JWE made and decrypted, compact and as
    /// flattened JSON, and what must not decrypt refused.
    Jwe(KeyManagement, Encryption),
    /// AES-CBC under an HMAC by itself: RFC 7518 B.2 and B.3, and a
    /// padding that is wrong refused as a tag that is wrong is.
    JweContent,
    /// The key agreement: RFC 7518 C's key, the two parties named, and
    /// a sender's key that is not one refused.
    JweAgreement,
    /// What C's `lws-crypto-jwe` encrypted, to keys C's
    /// `lws-crypto-jwk` made, decrypted.
    CEncrypted,
}

impl fmt::Display for Check {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Thumbprint => f.write_str("a key's thumbprint"),
            Self::Rfc7517 => f.write_str("RFC 7517's keys"),
            Self::Rfc8037 => f.write_str("RFC 8037's key"),
            Self::Generate(kind) => write!(f, "making a key, {kind:?}"),
            Self::Jws(alg) => write!(f, "a JWS by {alg}"),
            Self::JwsNoCrt => f.write_str("a JWS by an RSA key without its CRT terms"),
            Self::Confusion => f.write_str("a key used for another type's algorithm"),
            Self::CSigned => f.write_str("what C signed"),
            Self::Jwt => f.write_str("a JWT"),
            Self::Jwe(alg, enc) => write!(f, "a JWE by {alg} with {enc}"),
            Self::JweContent => f.write_str("AES-CBC under an HMAC"),
            Self::JweAgreement => f.write_str("a JWE's key agreement"),
            Self::CEncrypted => f.write_str("what C encrypted"),
        }
    }
}

/// Everything [`run`] tries.
#[must_use]
pub fn checks() -> Vec<Check> {
    let mut all = vec![
        Check::Thumbprint,
        Check::Rfc7517,
        Check::Rfc8037,
        Check::Generate(Kind::Oct(32)),
        Check::Generate(Kind::Rsa(2048)),
    ];
    all.extend(
        [Curve::P256, Curve::P384, Curve::P521].map(|curve| Check::Generate(Kind::Ec(curve))),
    );
    all.extend(
        [
            OkpCurve::Ed25519,
            OkpCurve::Ed448,
            OkpCurve::X25519,
            OkpCurve::X448,
        ]
        .map(|curve| Check::Generate(Kind::Okp(curve))),
    );
    all.extend(Signing::ALL.map(Check::Jws));
    all.extend([
        Check::JwsNoCrt,
        Check::Confusion,
        Check::CSigned,
        Check::Jwt,
    ]);
    for alg in KeyManagement::ALL {
        all.extend(Encryption::ALL.map(|enc| Check::Jwe(alg, enc)));
    }
    all.extend([Check::JweContent, Check::JweAgreement, Check::CEncrypted]);
    all
}

/// Why a check did not pass.
#[derive(Debug)]
enum Why {
    /// npro-jose refused.
    Jose(Error),
    /// The answer was wrong.
    Wrong(String),
}

impl From<Error> for Why {
    fn from(e: Error) -> Self {
        Self::Jose(e)
    }
}

impl From<CryptoError> for Why {
    fn from(e: CryptoError) -> Self {
        Self::Jose(Error::from(e))
    }
}

impl From<npro_gencrypto::KeyError> for Why {
    fn from(e: npro_gencrypto::KeyError) -> Self {
        Self::Jose(Error::Key(e))
    }
}

type Checked = Result<(), Why>;

fn wrong(what: &str) -> Why {
    Why::Wrong(what.into())
}

/// A backend that did not do what it is held to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Failure {
    /// What was being tried.
    pub check: Check,
    /// What went wrong, for a person.
    pub why: String,
}

impl fmt::Display for Failure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.check, self.why)
    }
}

impl core::error::Error for Failure {}

/// What a backend did of [`checks`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Report {
    /// The checks it passed.
    pub passed: Vec<Check>,
    /// Those it said it has not the crypto for, as the caller said.
    pub unsupported: Vec<Check>,
}

/// Holds npro-jose over `c` to every one of [`checks`]: each passes,
/// unless it is in `lacks`, when it must end in the backend saying
/// [`npro_gencrypto::Error::Unsupported`].  So nothing is skipped
/// quietly, and a backend that starts doing something fails until the
/// list says so.
///
/// # Errors
///
/// The first check that did neither, or a member of `lacks` that is not
/// one of [`checks`].
pub fn run<C: Crypto>(c: &C, lacks: &[Check]) -> Result<Report, Failure> {
    let all = checks();
    if let Some(check) = lacks.iter().find(|check| !all.contains(check)) {
        return Err(Failure {
            check: *check,
            why: "is not something the suite tries".into(),
        });
    }
    let mut report = Report::default();
    for check in all {
        let expected = !lacks.contains(&check);
        let fail = |why: String| Err(Failure { check, why });
        match (try_one(c, check), expected) {
            (Ok(()), true) => report.passed.push(check),
            (Ok(()), false) => return fail("works, and was said not to".into()),
            (Err(Why::Jose(Error::Crypto(CryptoError::Unsupported(_)))), false) => {
                report.unsupported.push(check);
            }
            (Err(Why::Jose(e)), _) => return fail(format!("{e}")),
            (Err(Why::Wrong(what)), _) => return fail(what),
        }
    }
    Ok(report)
}

fn try_one<C: Crypto>(c: &C, check: Check) -> Checked {
    match check {
        Check::Thumbprint => thumbprints(c),
        Check::Rfc7517 => rfc_7517(c),
        Check::Rfc8037 => rfc_8037(c),
        Check::Generate(kind) => generate(c, kind),
        Check::Jws(alg) => sig::alg(c, alg),
        Check::JwsNoCrt => sig::no_crt(c),
        Check::Confusion => sig::confusion(c),
        Check::CSigned => sig::c_signed(c),
        Check::Jwt => sig::token(c),
        Check::Jwe(alg, enc) => enc::pair(c, alg, enc),
        Check::JweContent => enc::content(c),
        Check::JweAgreement => enc::agreement(c),
        Check::CEncrypted => enc::c_encrypted(c),
    }
}

/// Scratch for reading a key.
struct Scratch {
    token: Vec<u8>,
    names: Vec<u8>,
}

impl Scratch {
    fn new() -> Self {
        Self::of(jwk::TOKEN_LEN)
    }

    /// With a `token` of this length: what holds a payload's text.
    fn of(token: usize) -> Self {
        Self {
            token: vec![0; token],
            names: vec![0; jwk::NAMES_LEN],
        }
    }

    fn storage(&mut self) -> Storage<&mut [u8]> {
        Storage {
            token: &mut self.token,
            names: &mut self.names,
        }
    }
}

/// The key that `json` is, in `store`.
fn read<'a>(json: &[u8], store: &'a mut Vec<u8>) -> Result<Jwk<'a>, Why> {
    store.clear();
    store.resize(jwk::STORE_MAX, 0);
    Ok(Jwk::from_json(json, store, Scratch::new().storage())?)
}

/// The texts of the keys of a set.
fn set(json: &[u8]) -> Result<Vec<&[u8]>, Why> {
    let mut scratch = Scratch::new();
    Ok(Keys::new(json, scratch.storage())?.collect::<Result<_, _>>()?)
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().fold(String::new(), |mut text, b| {
        // writing to a `String` does not fail
        let _ = write!(text, "{b:02x}");
        text
    })
}

fn thumbprints<C: Crypto>(c: &C) -> Checked {
    for (json, want) in [
        // RFC 7638 3.1: NzbLsXh8uDCcd-6MNwXF4W_7noWXFZAfHkxZsRGC9Xs
        (
            keys::RFC_7638,
            "3736cbb1787cb8309c77ee8c3705c5e16ffb9e859715901f1e4c59b11182f57b",
        ),
        // C's test_jwk_oct_public_and_thumbprint
        (
            keys::C_OCT,
            "9352675917c2fb9cf398bef6bd722e0604cb7d544e5c16a44b83a619cacc0a87",
        ),
        // RFC 8037 A.3: kPrK_qmxVWaYVA9wwBF6Iuo3vVzz7TxHCTwXBygrS4k, and
        // a private key's is its public key's
        (
            keys::RFC_8037_A1,
            "90facafea9b1556698540f70c0117a22ea37bd5cf3ed3c47093c1707282b4b89",
        ),
    ] {
        let mut store = Vec::new();
        let key = read(json, &mut store)?;
        let got = hex(key.thumbprint(c, HashAlg::Sha256)?.as_ref());
        if got != want {
            return Err(Why::Wrong(format!("a thumbprint of {got}, not {want}")));
        }
    }
    // by another hash it is another length, and not the first one's start
    let mut store = Vec::new();
    let key = read(keys::RFC_7638, &mut store)?;
    let (longer, shorter) = (
        key.thumbprint(c, HashAlg::Sha512)?,
        key.thumbprint(c, HashAlg::Sha256)?,
    );
    if longer.as_ref().len() != 64 || longer.as_ref().starts_with(shorter.as_ref()) {
        return Err(wrong("a thumbprint by SHA-512 that is not SHA-512's"));
    }
    Ok(())
}

/// What is signed in these checks.
const MESSAGE: &[u8] = b"npro-jose, over a backend";

/// A private key signs, and the public key that is said to be its own
/// verifies; and does not verify another message.
fn sign_and_verify<C: Crypto>(c: &C, private: &Key<'_>, public: &Key<'_>) -> Checked {
    let hash = match private {
        Key::EcPrivate(k) => k.public().curve().jose_hash(),
        Key::Oct(_)
        | Key::RsaPublic(_)
        | Key::RsaPrivate(_)
        | Key::EcPublic(_)
        | Key::OkpPublic(_)
        | Key::OkpPrivate(_) => HashAlg::Sha256,
    };
    let digest = c.hash(hash, &[MESSAGE])?;
    let other = c.hash(hash, &[MESSAGE, b"."])?;
    let mut signature = vec![0u8; jwk::ELEMENT_MAX];
    let failed = Err(CryptoError::Failed);
    let verified = match (private, public) {
        (Key::RsaPrivate(mine), Key::RsaPublic(theirs)) => {
            let (signer, verifier) = (c.rsa_private(mine)?, c.rsa_public(theirs)?);
            let (padding, digest) = (RsaSig::Pkcs1, digest.as_ref());
            let n = c.rsa_sign(&signer, padding, hash, digest, &mut signature)?;
            let made = signature.get(..n).unwrap_or_default();
            c.rsa_verify(&verifier, padding, hash, digest, made)?;
            c.rsa_verify(&verifier, padding, hash, other.as_ref(), made) == failed
        }
        (Key::EcPrivate(mine), Key::EcPublic(theirs)) => {
            let (signer, verifier) = (c.ec_private(mine)?, c.ec_public(theirs)?);
            let n = c.ecdsa_sign(&signer, hash, digest.as_ref(), &mut signature)?;
            let made = signature.get(..n).unwrap_or_default();
            c.ecdsa_verify(&verifier, hash, digest.as_ref(), made)?;
            c.ecdsa_verify(&verifier, hash, other.as_ref(), made) == failed
        }
        (Key::OkpPrivate(mine), Key::OkpPublic(theirs)) => {
            let (signer, verifier) = (c.ed_private(mine)?, c.ed_public(theirs)?);
            let n = c.ed_sign(&signer, MESSAGE, &mut signature)?;
            let made = signature.get(..n).unwrap_or_default();
            c.ed_verify(&verifier, MESSAGE, made)?;
            c.ed_verify(&verifier, b"another", made) == failed
        }
        (
            Key::Oct(_)
            | Key::RsaPublic(_)
            | Key::RsaPrivate(_)
            | Key::EcPublic(_)
            | Key::EcPrivate(_)
            | Key::OkpPublic(_)
            | Key::OkpPrivate(_),
            _,
        ) => return Err(wrong("not a private key and a public key of its type")),
    };
    if verified {
        Ok(())
    } else {
        Err(wrong("a signature verified over another message"))
    }
}

fn rfc_7517<C: Crypto>(c: &C) -> Checked {
    let (private, public) = (set(keys::RFC_7517_A2)?, set(keys::RFC_7517_A1)?);
    if private.len() != 2 || public.len() != 2 {
        return Err(wrong("RFC 7517 A.1 and A.2 are sets of two keys"));
    }
    for (mine, theirs) in private.iter().zip(&public) {
        let (mut s0, mut s1) = (Vec::new(), Vec::new());
        let (mine, theirs) = (read(mine, &mut s0)?, read(theirs, &mut s1)?);
        sign_and_verify(c, mine.key(), theirs.key())?;
        // and the public key written from the private one is the other
        let mut s2 = Vec::new();
        let mut text = vec![0u8; 2048];
        let n = mine.write(Part::Public, &mut text)?;
        let derived = read(text.get(..n).unwrap_or_default(), &mut s2)?;
        sign_and_verify(c, mine.key(), derived.key())?;
        if derived.key() != theirs.key() {
            return Err(wrong("A.2's public half is not A.1's key"));
        }
    }
    // C.1's, which the backend must take as a key: its parts agree
    let mut store = Vec::new();
    let c1 = read(keys::RFC_7517_C1, &mut store)?;
    sign_and_verify(c, c1.key(), &c1.key().public()?)
}

fn rfc_8037<C: Crypto>(c: &C) -> Checked {
    let mut store = Vec::new();
    let key = read(keys::RFC_8037_A1, &mut store)?;
    sign_and_verify(c, key.key(), &key.key().public()?)?;
    // A.4: the signature of this, which is deterministic
    let Key::OkpPrivate(private) = key.key() else {
        return Err(wrong("RFC 8037 A.1 is a private key"));
    };
    let mut signature = [0u8; 64];
    let n = c.ed_sign(
        &c.ed_private(private)?,
        b"eyJhbGciOiJFZERTQSJ9.RXhhbXBsZSBvZiBFZDI1NTE5IHNpZ25pbmc",
        &mut signature,
    )?;
    let got = hex(signature.get(..n).unwrap_or_default());
    // as C's test has it (api-test-jose/jws.c):
    // hgyY0il_MGCjP0JzlnLWG1PPOt7-09PGcvMg3AIbQR6dWbhijcNR4ki4iylGjg5BhVsPt9g7sVvpAr_MuM0KAg
    let want = "860c98d2297f3060a33f42739672d61b53cf3adefed3d3c672f320dc021b411e\
                9d59b8628dc351e248b88b29468e0e41855b0fb7d83bb15be902bfccb8cd0a02";
    if got == want {
        Ok(())
    } else {
        Err(Why::Wrong(format!("RFC 8037 A.4's signature is {got}")))
    }
}

fn generate<C: Crypto>(c: &C, kind: Kind) -> Checked {
    let mut store = vec![0u8; kind.store_len()];
    let key = Jwk::generate(c, kind, &mut store)?;
    if !key.key().is_secret() {
        return Err(wrong("a made key is not a private one"));
    }
    // written and read, it is the same key
    let mut text = vec![0u8; 4096];
    let n = key.write(Part::Private, &mut text)?;
    let mut again = Vec::new();
    let back = read(text.get(..n).unwrap_or_default(), &mut again)?;
    if back != key {
        return Err(wrong("a made key, written and read, is another key"));
    }
    // and no two are
    let mut other = vec![0u8; kind.store_len()];
    if Jwk::generate(c, kind, &mut other)? == key {
        return Err(wrong("the same key was made twice"));
    }

    match (kind, key.key()) {
        (Kind::Oct(len), Key::Oct(k)) => {
            if k.bytes().len() != len || k.bytes().iter().all(|b| *b == 0) {
                return Err(wrong(
                    "a symmetric key not of the length asked, or of nothing",
                ));
            }
            Ok(())
        }
        (Kind::Rsa(bits), Key::RsaPrivate(k)) => {
            if k.public().bits() != bits || k.crt().is_none() {
                return Err(wrong(
                    "an RSA key not of the size asked, or without CRT terms",
                ));
            }
            sign_and_verify(c, key.key(), &key.key().public()?)
        }
        (Kind::Ec(_), Key::EcPrivate(_))
        | (Kind::Okp(OkpCurve::Ed25519 | OkpCurve::Ed448), Key::OkpPrivate(_)) => {
            sign_and_verify(c, key.key(), &key.key().public()?)
        }
        (Kind::Okp(OkpCurve::X25519 | OkpCurve::X448), Key::OkpPrivate(mine)) => {
            // agreed with a second key from both sides
            let mut theirs_store = vec![0u8; kind.store_len()];
            let theirs = Jwk::generate(c, kind, &mut theirs_store)?;
            let Key::OkpPrivate(theirs) = theirs.key() else {
                return Err(wrong("a made key is not of the kind asked"));
            };
            let (mut one, mut two) = ([0u8; 56], [0u8; 56]);
            let len = c.dh(mine, &theirs.public(), &mut one)?;
            if c.dh(theirs, &mine.public(), &mut two)? != len || one != two || one == [0u8; 56] {
                return Err(wrong("two made keys do not agree"));
            }
            Ok(())
        }
        (
            Kind::Oct(_) | Kind::Rsa(_) | Kind::Ec(_) | Kind::Okp(_),
            Key::Oct(_)
            | Key::RsaPublic(_)
            | Key::RsaPrivate(_)
            | Key::EcPublic(_)
            | Key::EcPrivate(_)
            | Key::OkpPublic(_)
            | Key::OkpPrivate(_),
        ) => Err(wrong("a made key is not of the kind asked")),
    }
}
