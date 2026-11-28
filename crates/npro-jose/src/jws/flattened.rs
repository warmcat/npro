//! The flattened JSON serialization (RFC 7515 7.2.2): the three parts
//! of a compact JWS as members of an object.  C's
//! `lws_jws_sig_confirm_json()` and `lws_jws_write_flattened_json()`.
//!
//! It is the same three texts, so it is read by making the compact form
//! of it, and written from one.

use npro_json::Storage;

use super::Compact;
use crate::flat::{self, Needed, Part};
use crate::out::{self, Out, Sink};
use crate::{Error, Member};

/// A JWS's parts, in the compact form's order.
const PARTS: [Part; 3] = [
    Part {
        member: Member::Protected,
        needed: Needed::Yes,
    },
    Part {
        member: Member::Payload,
        needed: Needed::Yes,
    },
    Part {
        member: Member::Signature,
        needed: Needed::Yes,
    },
];

impl<'t> Compact<'t> {
    /// The JWS that the flattened JSON `json` is, made compact in `out`,
    /// which is to be as long as `json`: C's
    /// `lws_jws_sig_confirm_json()` goes on to verify it, which here is
    /// [`Compact::verify`] as of any other.
    ///
    /// `scratch` is the JSON parser's, and its `token` is to hold the
    /// longest of the parts, the payload as it is encoded, and no less
    /// than a member's name.  An
    /// unprotected `header` is not read: nothing has signed it.
    ///
    /// ```
    /// use npro_jose::jws::Compact;
    ///
    /// let json = br#"{"payload":"UGF5bG9hZA","header":{"kid":"not signed"},
    ///     "signature":"c2ln","protected":"eyJhbGciOiJFUzI1NiJ9"}"#;
    /// let (mut out, mut token, mut names) = ([0u8; 128], [0u8; 64], [0u8; 64]);
    /// let jws = Compact::from_flattened(
    ///     json,
    ///     &mut out,
    ///     npro_json::Storage { token: &mut token, names: &mut names },
    /// )?;
    /// assert_eq!(jws.as_bytes(), b"eyJhbGciOiJFUzI1NiJ9.UGF5bG9hZA.c2ln");
    /// # Ok::<(), npro_jose::Error>(())
    /// ```
    ///
    /// # Errors
    ///
    /// [`Error::Json`] and [`Error::Shape`] for what is not one JSON
    /// object; [`Error::Type`] and [`Error::Missing`] with the part at
    /// fault; [`Error::Unsupported`] with [`Member::Signatures`] for the
    /// general serialization; [`Error::BufferTooSmall`] if `out` is.
    pub fn from_flattened(
        json: &[u8],
        out: &'t mut [u8],
        scratch: Storage<&mut [u8]>,
    ) -> Result<Self, Error> {
        // the general serialization, one payload under several
        // signatures, C has not either
        let used = flat::compact(json, out, scratch, &PARTS, &[Member::Signatures])?;
        let out: &'t [u8] = out;
        Self::parse(out.get(..used).ok_or(Error::Shape)?)
    }

    /// The JWS as flattened JSON, to the front of `out`: how long it is.
    /// The members are in the order of their names, as a key's are; C's
    /// `lws_jws_write_flattened_json()` has the same order, with white
    /// space between them.
    ///
    /// ```
    /// use npro_jose::jws::Compact;
    ///
    /// let jws = Compact::parse(b"eyJhbGciOiJFUzI1NiJ9.UGF5bG9hZA.c2ln")?;
    /// let mut out = [0u8; 128];
    /// let n = jws.write_flattened(&mut out)?;
    /// assert_eq!(
    ///     out.get(..n),
    ///     Some(&br#"{"payload":"UGF5bG9hZA","protected":"eyJhbGciOiJFUzI1NiJ9","signature":"c2ln"}"#[..]),
    /// );
    /// # Ok::<(), npro_jose::Error>(())
    /// ```
    ///
    /// # Errors
    ///
    /// [`Error::BufferTooSmall`]; [`Error::Encoding`] with a part that
    /// has what base64url has not: it is no JWS's, and would not be read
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
        for (before, m, part) in [
            (&b"{"[..], Member::Payload, self.payload_text()),
            (b",", Member::Protected, self.protected()),
            (b",", Member::Signature, self.signature_text()),
        ] {
            to.put(before)?;
            out::string(to, m.name())?;
            to.put(b":")?;
            // base64url's alphabet, which needs no escaping
            if !flat::is_base64url(part) {
                return Err(Error::Encoding(m));
            }
            to.put(b"\"")?;
            to.put(part)?;
            to.put(b"\"")?;
        }
        to.put(b"}")
    }
}
