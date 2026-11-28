//! The flattened JSON serialization (RFC 7516 7.2.2): the five parts of
//! a compact JWE as members of an object.  C's `lws_jwe_json_parse()`
//! and `lws_jwe_render_flattened()`.

use npro_json::Storage;

use super::Compact;
use crate::flat::{self, Needed, Part};
use crate::out::{self, Out, Sink};
use crate::{Error, Member};

/// A JWE's parts, in the compact form's order.
const PARTS: [Part; 5] = [
    Part {
        member: Member::Protected,
        needed: Needed::Yes,
    },
    // there is none where the key is shared or agreed
    Part {
        member: Member::EncryptedKey,
        needed: Needed::No,
    },
    Part {
        member: Member::Iv,
        needed: Needed::Yes,
    },
    Part {
        member: Member::Ciphertext,
        needed: Needed::Yes,
    },
    Part {
        member: Member::Tag,
        needed: Needed::Yes,
    },
];

impl<'t> Compact<'t> {
    /// The JWE that the flattened JSON `json` is, made compact in `out`,
    /// which is to be as long as `json`, to be decrypted as any other.
    ///
    /// `scratch` is the JSON parser's, and its `token` is to hold the
    /// longest of the parts, the ciphertext as it is encoded, and no
    /// less than a member's name.  The headers that are not protected
    /// (`unprotected`, `header`) are not read: nothing authenticates
    /// them, and C does not read them either.  So the algorithms are
    /// the protected header's, or there are none.
    ///
    /// ```
    /// use npro_jose::jwe::Compact;
    ///
    /// let json = br#"{"protected":"eyJhbGciOiJkaXIiLCJlbmMiOiJBMTI4R0NNIn0",
    ///     "unprotected":{"jku":"not authenticated"},
    ///     "iv":"AAAAAAAAAAAAAAAA","ciphertext":"c2VhbGVk","tag":"AAAAAAAAAAAAAAAAAAAAAA"}"#;
    /// let (mut out, mut token, mut names) = ([0u8; 256], [0u8; 64], [0u8; 64]);
    /// let jwe = Compact::from_flattened(
    ///     json,
    ///     &mut out,
    ///     npro_json::Storage { token: &mut token, names: &mut names },
    /// )?;
    /// assert_eq!(
    ///     jwe.as_bytes(),
    ///     &b"eyJhbGciOiJkaXIiLCJlbmMiOiJBMTI4R0NNIn0..AAAAAAAAAAAAAAAA.c2VhbGVk.AAAAAAAAAAAAAAAAAAAAAA"[..],
    /// );
    /// # Ok::<(), npro_jose::Error>(())
    /// ```
    ///
    /// # Errors
    ///
    /// [`Error::Json`] and [`Error::Shape`] for what is not one JSON
    /// object; [`Error::Type`] and [`Error::Missing`] with the part at
    /// fault; [`Error::Unsupported`] with [`Member::Recipients`] for the
    /// general serialization, which C does not decrypt either, and with
    /// [`Member::Aad`], which a compact JWE has no place for;
    /// [`Error::BufferTooSmall`] if `out` is.
    pub fn from_flattened(
        json: &[u8],
        out: &'t mut [u8],
        scratch: Storage<&mut [u8]>,
    ) -> Result<Self, Error> {
        // `aad` is authenticated with the header: one that is left out
        // of that, as C leaves it, is taken for authentic when it is not
        let refused = [Member::Recipients, Member::Aad];
        let used = flat::compact(json, out, scratch, &PARTS, &refused)?;
        let out: &'t [u8] = out;
        Self::parse(out.get(..used).ok_or(Error::Shape)?)
    }

    /// The JWE as flattened JSON, to the front of `out`: how long it is.
    /// The members are in the order of their names, as a key's are, and
    /// there is no `encrypted_key` where it is empty; C's
    /// `lws_jwe_render_flattened()` has them in the compact form's
    /// order, with a new line between.
    ///
    /// ```
    /// use npro_jose::jwe::Compact;
    ///
    /// let jwe = Compact::parse(b"eyJhbGciOiJkaXIiLCJlbmMiOiJBMTI4R0NNIn0..aXY.c2VhbGVk.dGFn")?;
    /// let mut out = [0u8; 128];
    /// let n = jwe.write_flattened(&mut out)?;
    /// assert_eq!(
    ///     out.get(..n),
    ///     Some(&br#"{"ciphertext":"c2VhbGVk","iv":"aXY","protected":"eyJhbGciOiJkaXIiLCJlbmMiOiJBMTI4R0NNIn0","tag":"dGFn"}"#[..]),
    /// );
    /// # Ok::<(), npro_jose::Error>(())
    /// ```
    ///
    /// # Errors
    ///
    /// [`Error::BufferTooSmall`]; [`Error::Encoding`] with a part that
    /// has what base64url has not: it is no JWE's, and would not be read
    /// back.
    pub fn write_flattened(&self, out: &mut [u8]) -> Result<usize, Error> {
        let mut to = Out::new(out);
        let written = self.flattened(&mut to);
        if written.is_err() {
            to.wipe();
        }
        written.map(|()| to.len())
    }

    fn flattened(&self, to: &mut Out<'_>) -> Result<(), Error> {
        let [protected, encrypted_key, iv, ciphertext, tag] = self.parts();
        let mut before: &[u8] = b"{";
        for (m, part) in [ciphertext, encrypted_key, iv, protected, tag] {
            if !flat::is_base64url(part) {
                return Err(Error::Encoding(m));
            }
            if part.is_empty() && m == Member::EncryptedKey {
                continue;
            }
            to.put(before)?;
            out::string(to, m.name())?;
            // base64url's alphabet, which needs no escaping
            to.put(b":\"")?;
            to.put(part)?;
            to.put(b"\"")?;
            before = b",";
        }
        to.put(b"}")
    }
}
