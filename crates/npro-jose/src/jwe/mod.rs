//! JSON Web Encryption (RFC 7516): C's `lws_jwe_*`.
//!
//! A key is made ready once, as a [`Decrypter`] or an [`Encrypter`],
//! and says there which algorithms it is for.  A JWE is taken apart as
//! a [`Compact`], whose header says how its content key is come by
//! (`alg`) and what that key encrypts the content with (`enc`).  The
//! two are steps with the content key between them, so every `alg`
//! goes with every `enc`.

mod compact;
mod content;
mod flattened;
mod header;
mod key;

pub use compact::{Compact, compact_len, encrypt};
pub use content::open;
pub use header::Protected;
pub use key::{Decrypter, Encrypter, PARTY_MAX, algs_of};

use crate::jwa::{Encryption, KeyManagement};
/// What a JWE's header says besides its algorithms, which is what a
/// JWS's does.
pub use crate::jws::Header;

/// A set of key management algorithms: the ones a recipient accepts.
///
/// ```
/// use npro_jose::jwa::KeyManagement;
/// use npro_jose::jwe::KeyAlgs;
///
/// let accept = KeyAlgs::NONE.with(KeyManagement::EcdhEs).with(KeyManagement::A256Kw);
/// assert!(accept.has(KeyManagement::EcdhEs) && !accept.has(KeyManagement::Dir));
/// assert_eq!(KeyAlgs::of(&[KeyManagement::A256Kw, KeyManagement::EcdhEs]), accept);
/// assert_eq!(KeyAlgs::ALL.iter().count(), 10);
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct KeyAlgs(u16);

/// An algorithm's bit in a [`KeyAlgs`].
const fn key_bit(alg: KeyManagement) -> u16 {
    match alg {
        KeyManagement::RsaOaep => 0x001,
        KeyManagement::RsaOaep256 => 0x002,
        KeyManagement::A128Kw => 0x004,
        KeyManagement::A192Kw => 0x008,
        KeyManagement::A256Kw => 0x010,
        KeyManagement::Dir => 0x020,
        KeyManagement::EcdhEs => 0x040,
        KeyManagement::EcdhEsA128Kw => 0x080,
        KeyManagement::EcdhEsA192Kw => 0x100,
        KeyManagement::EcdhEsA256Kw => 0x200,
    }
}

impl KeyAlgs {
    /// None: nothing decrypts.
    pub const NONE: Self = Self(0);

    /// Every one npro does.
    pub const ALL: Self = Self(0x3ff);

    /// These, and `alg`.
    #[must_use]
    pub const fn with(self, alg: KeyManagement) -> Self {
        Self(self.0 | key_bit(alg))
    }

    /// The set of `algs`.
    #[must_use]
    pub const fn of(algs: &[KeyManagement]) -> Self {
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
    pub const fn has(self, alg: KeyManagement) -> bool {
        self.0 & key_bit(alg) != 0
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

    /// Each of them, in [`KeyManagement::ALL`]'s order.
    pub fn iter(self) -> impl Iterator<Item = KeyManagement> {
        KeyManagement::ALL
            .into_iter()
            .filter(move |alg| self.has(*alg))
    }
}

/// A set of content encryption algorithms: the ones a recipient
/// accepts.
///
/// ```
/// use npro_jose::jwa::Encryption;
/// use npro_jose::jwe::Encs;
///
/// let gcm = Encs::of(&[Encryption::A128Gcm, Encryption::A256Gcm]);
/// assert!(gcm.has(Encryption::A256Gcm) && !gcm.has(Encryption::A256CbcHs512));
/// assert_eq!(Encs::ALL.iter().count(), 6);
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Encs(u8);

/// An algorithm's bit in an [`Encs`].
const fn enc_bit(enc: Encryption) -> u8 {
    match enc {
        Encryption::A128CbcHs256 => 0x01,
        Encryption::A192CbcHs384 => 0x02,
        Encryption::A256CbcHs512 => 0x04,
        Encryption::A128Gcm => 0x08,
        Encryption::A192Gcm => 0x10,
        Encryption::A256Gcm => 0x20,
    }
}

impl Encs {
    /// None.
    pub const NONE: Self = Self(0);

    /// Every one npro does.
    pub const ALL: Self = Self(0x3f);

    /// These, and `enc`.
    #[must_use]
    pub const fn with(self, enc: Encryption) -> Self {
        Self(self.0 | enc_bit(enc))
    }

    /// The set of `encs`.
    #[must_use]
    pub const fn of(encs: &[Encryption]) -> Self {
        let mut set = Self::NONE;
        let mut rest = encs;
        while let [enc, more @ ..] = rest {
            set = set.with(*enc);
            rest = more;
        }
        set
    }

    /// Whether `enc` is one of them.
    #[must_use]
    pub const fn has(self, enc: Encryption) -> bool {
        self.0 & enc_bit(enc) != 0
    }

    /// Whether there are none.
    #[must_use]
    pub const fn is_empty(self) -> bool {
        self.0 == 0
    }

    /// Each of them, in [`Encryption::ALL`]'s order.
    pub fn iter(self) -> impl Iterator<Item = Encryption> {
        Encryption::ALL
            .into_iter()
            .filter(move |enc| self.has(*enc))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_algorithm_has_its_own_bit_and_all_is_all_of_them() {
        let mut algs = KeyAlgs::NONE;
        for alg in KeyManagement::ALL {
            assert!(!algs.has(alg), "{alg}");
            algs = algs.with(alg);
        }
        assert_eq!(algs, KeyAlgs::ALL);
        assert!(KeyAlgs::NONE.is_empty() && !algs.is_empty());
        assert_eq!(
            algs.and(KeyAlgs::of(&[KeyManagement::Dir])).iter().count(),
            1
        );

        let mut encs = Encs::NONE;
        for enc in Encryption::ALL {
            assert!(!encs.has(enc), "{enc}");
            encs = encs.with(enc);
        }
        assert_eq!(encs, Encs::ALL);
        assert!(Encs::NONE.is_empty() && !encs.is_empty());
    }
}
