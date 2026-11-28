//! npro-jose: JOSE for npro, sans-IO.
//!
//! JSON Web Keys (RFC 7517, [`jwk`]), signatures over them (RFC 7515,
//! [`jws`]), tokens (RFC 7519, [`jwt`]) and encryption to them (RFC
//! 7516, [`jwe`]), by the algorithms of RFC 7518 ([`jwa`]).  It is C's
//! `lib/jose`, over
//! [`npro_gencrypto`]'s traits as that is over `lws_gen*`: nothing here
//! knows which crypto library is behind them, and with
//! [`npro_gencrypto::NoCrypto`] everything that needs none still works,
//! which is what the parsing is tested and fuzzed with.
//!
//! JSON is read by [`npro_json`], so a member named twice is refused
//! everywhere, and base64url by [`npro_core::base64::url`], which takes
//! one spelling of each value.
//!
//! Nothing allocates.  A key's bytes live in storage the caller gives
//! and are borrowed from it; the parser works in scratch storage the
//! caller gives, which is wiped of what passed through it.
//!
//! ```
//! use npro_jose::jwk::{self, Jwk, Key, Part};
//!
//! // RFC 7517 A.1's first key
//! let json = br#"{"kty":"EC", "crv":"P-256",
//!     "x":"MKBCTNIcKUSDii11ySs3526iDZ8AiTo7Tu6KPAqv7D4",
//!     "y":"4Etl6SRW2YiLUrN5vfvVHuhp7x8PxltmWWlbbM4IFyM",
//!     "use":"enc", "kid":"1"}"#;
//!
//! let mut store = [0u8; 128];
//! let (mut token, mut names) = ([0u8; jwk::TOKEN_LEN], [0u8; jwk::NAMES_LEN]);
//! let key = Jwk::from_json(
//!     json,
//!     &mut store,
//!     npro_json::Storage { token: &mut token, names: &mut names },
//! )?;
//! assert_eq!(key.kid(), Some("1"));
//! assert!(matches!(key.key(), Key::EcPublic(_)));
//!
//! // written back, its members in the order of their names, as C's are
//! let mut out = [0u8; 256];
//! let n = key.write(Part::Public, &mut out)?;
//! assert!(out[..n].starts_with(
//!     br#"{"crv":"P-256","kid":"1","kty":"EC","use":"enc","x":"MKBC"#
//! ));
//! # Ok::<(), npro_jose::Error>(())
//! ```

#![no_std]
#![forbid(unsafe_code)]

mod error;
mod flat;
mod json;
pub mod jwa;
pub mod jwe;
pub mod jwk;
pub mod jws;
pub mod jwt;
mod out;

pub use error::{Error, Member, Refusal};
