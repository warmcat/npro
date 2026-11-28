//! npro-gencrypto: generic crypto for npro.
//!
//! npro links no crypto library.  Its tls is rustls with whatever
//! provider the application binds, and a tls provider offers what tls
//! needs and little else: no hash or HMAC as such, no AES outside a tls
//! record, no key wrap, no RSA-OAEP, no key generation.  JOSE needs all
//! of those.  C has the same problem with each tls library it builds on
//! and answers it with gencrypto (`lws-genhash.h`, `lws-genaes.h`,
//! `lws-genrsa.h`, `lws-genec.h`, `lws-genchacha.h`, `lws-genkem.h`):
//! one api over whichever library is there.  This crate is that api for
//! npro (`docs/crypto.md`).
//!
//! It is in three parts:
//!
//! - **The traits** a crypto library is bound to, one per family
//!   ([`Digest`], [`Mac`], [`Kdf`], [`Aes`], [`Aead`], [`Rsa`], [`Ec`],
//!   [`Okp`], [`Kem`], [`Random`]) and [`Crypto`], all of them, which is
//!   what code that does crypto is generic over.  A binding is a
//!   *backend*: a crate outside npro's graph, such as `npro-aws-lc`.
//!   What a backend's library cannot do it answers
//!   [`Error::Unsupported`], naming the [`Op`], as C's tls libraries
//!   differ and say so.
//! - **Keys and algorithms as values** ([`RsaPublic`], [`EcPrivate`],
//!   [`HashAlg`], [`Curve`] and the rest), where C has an array of key
//!   elements indexed by an enum, and strings.  A key that C's import
//!   check refuses cannot be made.
//! - **What needs no library**, written once: an ECDSA signature and a
//!   key to and from DER ([`der`]); PKCS#7 padding ([`pad`]); constant
//!   time comparison ([`ct`]); and, as defaults a backend may replace
//!   with its library's own, HKDF, PBKDF2 and the concatenation KDF
//!   over its hash and HMAC ([`Kdf`]) and AES key wrap over its block
//!   cipher ([`Aes::aes_kw_wrap`]).
//!
//! Nothing here allocates: output goes into the caller's buffers.
//! Secrets this crate holds while it works are wiped
//! ([`Zeroize`], [`Zeroizing`]: the one dependency, since safe Rust
//! cannot promise a wipe is not optimised away); those it writes to a
//! caller's buffer are the caller's to wipe.
//!
//! [`NoCrypto`] is the backend with no library behind it.
//!
//! ```
//! use npro_gencrypto::{Crypto, Curve, EcPublic, Error, HashAlg, NoCrypto, Op};
//!
//! /// Whether `signature` (R then S) is `key`'s over `message`, as
//! /// JOSE's ES256, ES384 and ES512 have it.
//! fn verify<C: Crypto>(
//!     c: &C,
//!     key: &EcPublic<'_>,
//!     message: &[u8],
//!     signature: &[u8],
//! ) -> Result<(), Error> {
//!     let hash = key.curve().jose_hash();
//!     let key = c.ec_public(key)?;
//!     let digest = c.hash(hash, &[message])?;
//!     c.ecdsa_verify(&key, hash, digest.as_ref(), signature)
//! }
//!
//! let (x, y) = ([1u8; 32], [2u8; 32]);
//! let key = EcPublic::new(Curve::P256, &x, &y)?;
//! // with no library behind it, the answer is that it cannot be done
//! assert_eq!(
//!     verify(&NoCrypto, &key, b"message", &[0u8; 64]),
//!     Err(Error::Unsupported(Op::EcKey(Curve::P256)))
//! );
//! # Ok::<(), npro_gencrypto::KeyError>(())
//! ```

#![no_std]
#![forbid(unsafe_code)]
#![cfg_attr(
    test,
    expect(
        unused_crate_dependencies,
        reason = "npro-core is a dev-dependency for the tests in tests/, which the unit tests do not use"
    )
)]

mod alg;
pub mod ct;
pub mod der;
mod error;
mod key;
pub mod kw;
mod none;
pub mod pad;
mod traits;

pub use alg::{
    AeadAlg, AesKey, AesMode, Curve, Direction, HashAlg, KemAlg, OkpCurve, RsaEnc, RsaSig,
};
pub use error::{Error, KeyError, Op};
pub use key::{
    EcPrivate, EcPublic, OkpPrivate, OkpPublic, RSA_MAX_LEN, RsaCrt, RsaPrivate, RsaPublic,
};
pub use none::{Never, NoCrypto};
pub use traits::{
    Aead, Aes, Crypto, Digest, Ec, Hashed, Hasher, Hmac, Kdf, Kem, Mac, Okp, Random, Rsa,
};
pub use zeroize::{Zeroize, Zeroizing};
