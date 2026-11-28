//! What a crypto backend is held to: npro-gencrypto's traits, run over
//! vectors no backend made.  C's `api-test-gencrypto`, as a library a
//! backend's own tests call, since a backend is not in npro's graph for
//! npro's tests to reach.
//!
//! [`run`] tries every operation [`ops`] lists.  A backend passes if
//! each one either gives what the vectors say, or is one the caller
//! said the backend does not do and answers [`Error::Unsupported`]
//! saying so, with [`Crypto::supports`] agreeing either way.  So the list a
//! backend's test passes in is the whole of what it lacks, written
//! down, and cannot grow without the test being changed.
//!
//! The vectors are in `vectors.rs`, made by `gencrypto/make.py` in this
//! crate, which says where each comes from: the standards' own where
//! there are any, the rest `OpenSSL`'s.
//!
//! ```
//! use npro_gencrypto::NoCrypto;
//! use npro_test::gencrypto;
//!
//! // the backend with no library lacks everything, and says so
//! let report = gencrypto::run(&NoCrypto, &gencrypto::ops())?;
//! assert!(report.passed.is_empty());
//! assert_eq!(report.unsupported, gencrypto::ops());
//! # Ok::<(), gencrypto::Failure>(())
//! ```

mod cipher;
mod defaults;
mod ec;
mod hash;
mod kem;
mod okp;
mod rsa;
mod vectors;

use core::fmt;

use npro_gencrypto::{
    AeadAlg, AesKey, AesMode, Crypto, Curve, Error, HashAlg, KemAlg, KeyError, OkpCurve, Op,
    RsaEnc, RsaSig,
};

pub use defaults::Defaults;

const HASHES: [HashAlg; 5] = [
    HashAlg::Md5,
    HashAlg::Sha1,
    HashAlg::Sha256,
    HashAlg::Sha384,
    HashAlg::Sha512,
];
const AES_KEYS: [AesKey; 3] = [AesKey::K128, AesKey::K192, AesKey::K256];
const AES_MODES: [AesMode; 7] = [
    AesMode::Cbc,
    AesMode::Cfb128,
    AesMode::Cfb8,
    AesMode::Ctr,
    AesMode::Ecb,
    AesMode::Ofb,
    AesMode::Xts,
];
const AEADS: [AeadAlg; 2] = [AeadAlg::AesGcm, AeadAlg::ChaCha20Poly1305];
const RSA_SIGS: [RsaSig; 2] = [RsaSig::Pkcs1, RsaSig::Pss];
const CURVES: [Curve; 3] = [Curve::P256, Curve::P384, Curve::P521];
const OKP_CURVES: [OkpCurve; 4] = [
    OkpCurve::Ed25519,
    OkpCurve::Ed448,
    OkpCurve::X25519,
    OkpCurve::X448,
];
const KEMS: [KemAlg; 3] = [KemAlg::MlKem512, KemAlg::MlKem768, KemAlg::MlKem1024];

/// The RSA key sizes there are vectors for: the first is smaller than a
/// backend should take.
const RSA_BITS: [u32; 3] = [1024, 2048, 4096];

/// The RSA key sizes a backend is asked to make a key of.  Not 4096,
/// which takes a debug build many seconds.
const RSA_GENERATE: [u32; 2] = [1024, 2048];

/// Every operation [`run`] tries, in the order it tries them.
///
/// It is every [`Op`] there is, but that RSA's sizes are the three
/// there are keys for, and AES-192 is left out of XTS, which IEEE 1619
/// does not have.
#[must_use]
pub fn ops() -> Vec<Op> {
    let mut ops = Vec::new();
    ops.extend(HASHES.map(Op::Hash));
    ops.extend(HASHES.map(Op::Hmac));
    for mode in AES_MODES {
        for key in AES_KEYS {
            match (mode, key) {
                (AesMode::Xts, AesKey::K192) => {}
                (
                    AesMode::Cbc
                    | AesMode::Cfb128
                    | AesMode::Cfb8
                    | AesMode::Ctr
                    | AesMode::Ecb
                    | AesMode::Ofb
                    | AesMode::Xts,
                    AesKey::K128 | AesKey::K192 | AesKey::K256,
                ) => ops.push(Op::Aes(mode, key)),
            }
        }
    }
    ops.extend(AES_KEYS.map(Op::AesKw));
    ops.extend(AEADS.map(Op::Aead));
    ops.extend(AEADS.map(Op::AeadLengths));
    ops.push(Op::ChaCha20);
    ops.extend(RSA_BITS.map(Op::RsaBits));
    ops.push(Op::RsaNoCrt);
    for padding in RSA_SIGS {
        ops.extend(HASHES.map(|h| Op::RsaVerify(padding, h)));
        ops.extend(HASHES.map(|h| Op::RsaSign(padding, h)));
    }
    ops.extend(HASHES.map(|h| Op::RsaCrypt(RsaEnc::Oaep(h))));
    ops.push(Op::RsaCrypt(RsaEnc::Pkcs1));
    ops.extend(RSA_GENERATE.map(Op::RsaGenerate));
    for curve in CURVES {
        ops.push(Op::EcKey(curve));
        ops.extend(HASHES.map(|h| Op::Ecdsa(curve, h)));
        ops.push(Op::Ecdh(curve));
        ops.push(Op::EcGenerate(curve));
    }
    ops.extend(OKP_CURVES.map(Op::Okp));
    ops.extend(OKP_CURVES.map(Op::OkpGenerate));
    ops.extend(KEMS.map(Op::Kem));
    ops.push(Op::Random);
    ops
}

/// Why an operation's check did not pass.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Why {
    /// The backend gave an error where it should have given an answer.
    Crypto(Error),
    /// It gave the wrong answer, or no error where it should have.
    Wrong(String),
}

impl From<Error> for Why {
    fn from(e: Error) -> Self {
        Self::Crypto(e)
    }
}

impl From<KeyError> for Why {
    fn from(e: KeyError) -> Self {
        Self::Crypto(Error::Key(e))
    }
}

/// How a check ends.
type Checked = Result<(), Why>;

/// A backend that did not do what it is held to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Failure {
    /// The operation being tried.
    pub op: Op,
    /// What went wrong, for a person.
    pub why: String,
}

impl fmt::Display for Failure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.op, self.why)
    }
}

impl core::error::Error for Failure {}

/// What a backend did of [`ops`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Report {
    /// The operations whose vectors it gave.
    pub passed: Vec<Op>,
    /// Those it said it does not do, as the caller said it would.
    pub unsupported: Vec<Op>,
}

/// Holds `c` to every operation in [`ops`]: each gives what its vectors
/// say, unless it is in `unsupported`, when it must say that it is.
///
/// # Errors
///
/// The first operation that did neither; one whose
/// [`Crypto::supports`] says otherwise than `unsupported` does; or a
/// name in `unsupported` that is not in [`ops`].
pub fn run<C: Crypto>(c: &C, unsupported: &[Op]) -> Result<Report, Failure> {
    let ops = ops();
    if let Some(op) = unsupported.iter().find(|op| !ops.contains(op)) {
        return Err(Failure {
            op: *op,
            why: "is not an operation the suite tries".into(),
        });
    }
    let mut report = Report::default();
    for op in ops {
        let expected = !unsupported.contains(&op);
        let fail = |why: String| Err(Failure { op, why });
        if c.supports(op) != expected {
            return fail(format!(
                "supports() says {}, and the list given says {expected}",
                !expected
            ));
        }
        match (check(c, op), expected) {
            (Ok(()), true) => report.passed.push(op),
            (Ok(()), false) => return fail("works, and was said not to be supported".into()),
            // what it lacks, or something it needs first and lacks too
            (Err(Why::Crypto(Error::Unsupported(said))), false)
                if said == op || unsupported.contains(&said) =>
            {
                report.unsupported.push(op);
            }
            (Err(Why::Crypto(e)), _) => return fail(format!("{e}")),
            (Err(Why::Wrong(what)), _) => return fail(what),
        }
    }
    Ok(report)
}

/// Everything there is to check of one operation.  Where the backend
/// has not got it, the first thing a check asks for is the thing it
/// lacks.
fn check<C: Crypto>(c: &C, op: Op) -> Checked {
    match op {
        Op::Hash(alg) => hash::hash(c, alg),
        Op::Hmac(alg) => hash::hmac(c, alg),
        Op::Aes(mode, key) => cipher::aes(c, mode, key),
        Op::AesKw(key) => cipher::key_wrap(c, key),
        Op::Aead(alg) => cipher::aead(c, alg),
        Op::AeadLengths(alg) => cipher::aead_lengths(c, alg),
        Op::ChaCha20 => cipher::chacha20(c),
        Op::RsaSign(padding, alg) => rsa::sign(c, padding, alg),
        Op::RsaVerify(padding, alg) => rsa::verify(c, padding, alg),
        Op::RsaCrypt(padding) => rsa::crypt(c, padding),
        Op::RsaGenerate(bits) => rsa::generate(c, bits),
        Op::RsaBits(bits) => rsa::bits(c, bits),
        Op::RsaNoCrt => rsa::no_crt(c),
        Op::EcKey(curve) => ec::key(c, curve),
        Op::Ecdsa(curve, alg) => ec::ecdsa(c, curve, alg),
        Op::Ecdh(curve) => ec::ecdh(c, curve),
        Op::EcGenerate(curve) => ec::generate(c, curve),
        Op::Okp(curve) => okp::okp(c, curve),
        Op::OkpGenerate(curve) => okp::generate(c, curve),
        Op::Kem(alg) => kem::kem(c, alg),
        Op::Random => random(c),
    }
}

/// Random bytes: all that can be said of them is that there are some.
fn random<C: Crypto>(c: &C) -> Checked {
    let (mut a, mut b) = ([0u8; 32], [0u8; 32]);
    c.random(&mut a)?;
    c.random(&mut b)?;
    c.random(&mut [])?;
    if a == b || a == [0; 32] {
        return Err(wrong("two draws of 32 bytes are the same, or all zero"));
    }
    Ok(())
}

/// The bytes `s` is the hex of.
fn hex(s: &str) -> Vec<u8> {
    s.as_bytes()
        .chunks(2)
        .filter_map(|pair| core::str::from_utf8(pair).ok())
        .filter_map(|pair| u8::from_str_radix(pair, 16).ok())
        .collect()
}

fn wrong(what: &str) -> Why {
    Why::Wrong(what.into())
}

/// `got` must be `want`.
fn is<T: PartialEq + fmt::Debug>(got: &T, want: &T, what: &str) -> Checked {
    if got == want {
        Ok(())
    } else {
        Err(Why::Wrong(format!("{what}: {got:?}, not {want:?}")))
    }
}

/// `got` must be the bytes `want`.
fn same(got: &[u8], want: &[u8], what: &str) -> Checked {
    if got == want {
        Ok(())
    } else {
        Err(Why::Wrong(format!("{what}: not what its vector says")))
    }
}

/// The first `len` of `buf`, which a call said it wrote.
fn front<'a>(buf: &'a [u8], len: usize, what: &str) -> Result<&'a [u8], Why> {
    buf.get(..len)
        .ok_or_else(|| Why::Wrong(format!("{what}: more written than there was room for")))
}

/// `bytes` with one bit of the byte at `at` changed.
fn changed(bytes: &[u8], at: usize) -> Vec<u8> {
    let mut out = bytes.to_vec();
    if let Some(b) = out.get_mut(at) {
        *b ^= 0x10;
    }
    out
}

/// There must be vectors for what is being checked: a filter that
/// matches none would pass anything.
fn some(count: usize, what: &str) -> Checked {
    if count == 0 {
        Err(Why::Wrong(format!("{what}: the suite has no vector")))
    } else {
        Ok(())
    }
}
