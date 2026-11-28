//! The compact serialization (RFC 7515 7.1): three parts of base64url
//! with dots between, which is what a JWT is.  C's
//! `lws_jws_compact_decode()`, `lws_jws_sig_confirm_compact_b64()` and
//! `lws_jws_sign_from_b64()` with `lws_jws_write_compact()`.

use npro_core::base64::{DecodeError, url};
use npro_gencrypto::Crypto;
use npro_json::Storage;

use super::header::{self, Header};
use super::key::{Signer, Verifier};
use crate::jwa::Signing;
use crate::out::{B64, Out, Sink, b64_in_place};
use crate::{Error, Member};

/// A compact JWS, taken apart and nothing more: none of it is decoded,
/// and nothing it says is to be believed until [`Compact::verify`] has
/// said so.
///
/// ```
/// use npro_jose::jwa::Signing;
/// use npro_jose::jwk;
/// use npro_jose::jws::Compact;
///
/// // RFC 7515 A.1's
/// let token = b"eyJ0eXAiOiJKV1QiLA0KICJhbGciOiJIUzI1NiJ9.\
///     eyJpc3MiOiJqb2UiLA0KICJleHAiOjEzMDA4MTkzODAsDQogImh0dHA6Ly9leGFt\
///     cGxlLmNvbS9pc19yb290Ijp0cnVlfQ.\
///     dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
/// let jws = Compact::parse(token)?;
///
/// // what it says of itself, to find the key by
/// let (mut store, mut token_buf, mut names) = ([0u8; 64], [0u8; jwk::TOKEN_LEN], [0u8; 64]);
/// let (alg, header) = jws.header(
///     &mut store,
///     npro_json::Storage { token: &mut token_buf, names: &mut names },
/// )?;
/// assert_eq!((alg, header.typ(), header.kid()), (Signing::Hs256, Some("JWT"), None));
/// # Ok::<(), npro_jose::Error>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Compact<'t> {
    protected: &'t [u8],
    payload: &'t [u8],
    signature: &'t [u8],
    /// The header and the payload as they were sent, with their dot:
    /// what the signature is over.
    signed: &'t [u8],
    token: &'t [u8],
}

impl<'t> Compact<'t> {
    /// The header's text.
    pub(crate) const fn protected(&self) -> &'t [u8] {
        self.protected
    }

    /// The payload's text.
    pub(crate) const fn payload_text(&self) -> &'t [u8] {
        self.payload
    }

    /// The signature's text.
    pub(crate) const fn signature_text(&self) -> &'t [u8] {
        self.signature
    }

    /// The whole of it, as it is sent.
    #[must_use]
    pub const fn as_bytes(&self) -> &'t [u8] {
        self.token
    }
}

impl<'t> Compact<'t> {
    /// `token` as its three parts.  A JWE has five, and is not one.
    ///
    /// # Errors
    ///
    /// [`Error::Shape`] if it is not three parts; [`Error::Missing`] if
    /// the header or the signature is empty: what is not signed is not a
    /// JWS npro takes.
    pub fn parse(token: &'t [u8]) -> Result<Self, Error> {
        let mut parts = token.split(|b| *b == b'.');
        let (Some(protected), Some(payload), Some(signature), None) =
            (parts.next(), parts.next(), parts.next(), parts.next())
        else {
            return Err(Error::Shape);
        };
        if protected.is_empty() {
            return Err(Error::Missing(Member::Protected));
        }
        if signature.is_empty() {
            return Err(Error::Missing(Member::Signature));
        }
        let signed_len = protected
            .len()
            .checked_add(1)
            .and_then(|n| n.checked_add(payload.len()))
            .ok_or(Error::Shape)?;
        Ok(Self {
            protected,
            payload,
            signature,
            signed: token.get(..signed_len).ok_or(Error::Shape)?,
            token,
        })
    }

    /// What its header says: the algorithm, and what a key may be found
    /// by.  It is the token's own word, not yet verified.
    ///
    /// The header's strings are kept in `store`; `scratch` is the JSON
    /// parser's.
    ///
    /// # Errors
    ///
    /// [`Error::Encoding`] and [`Error::TooLong`] of
    /// [`Member::Protected`]; [`Error::Json`] and [`Error::Shape`] for
    /// what is not one JSON object; [`Error::Missing`] with
    /// [`Member::Alg`]; [`Error::Unsupported`] for an algorithm npro has
    /// not, `none` among them, and for `crit`, `zip` and a `b64` that is
    /// false; [`Error::Type`], [`Error::TooLong`] with the member at
    /// fault; [`Error::BufferTooSmall`] if `store` is.
    pub fn header<'s>(
        &self,
        store: &'s mut [u8],
        scratch: Storage<&mut [u8]>,
    ) -> Result<(Signing, Header<'s>), Error> {
        let scanned = header::scan(self.protected, store, scratch)?;
        Ok((scanned.alg, scanned.header(store)?))
    }

    /// How long the payload is, decoded: the least `out` that
    /// [`Self::verify`] can be given, if the signature is no longer.
    #[must_use]
    pub const fn payload_len(&self) -> Option<usize> {
        url::decoded_len(self.payload.len())
    }

    /// Whether the signature is `verifier`'s key's, by `alg`, which is
    /// what [`Self::header`] gave: the payload, in `out`, if it is.
    ///
    /// `out` holds the signature while it is checked, and so is to be as
    /// long as the longer of the two.  When this fails there is nothing
    /// of the payload in it.
    ///
    /// # Errors
    ///
    /// [`Error::Algorithm`] if `alg` is not one the verifier accepts;
    /// [`Error::Signature`] if the signature is not the key's, or is not
    /// base64url; [`Error::Encoding`] with [`Member::Payload`];
    /// [`Error::BufferTooSmall`]; [`Error::Crypto`].
    pub fn verify<'o, C: Crypto>(
        &self,
        c: &C,
        verifier: &Verifier<'_, C>,
        alg: Signing,
        out: &'o mut [u8],
    ) -> Result<&'o [u8], Error> {
        let len = url::decoded_len(self.signature.len()).ok_or(Error::Signature)?;
        let signature = out.get_mut(..len).ok_or(Error::BufferTooSmall)?;
        match url::decode(self.signature, signature) {
            Ok(_) => {}
            Err(DecodeError::BufferTooSmall) => return Err(Error::BufferTooSmall),
            Err(DecodeError::Symbol(_) | DecodeError::Length | DecodeError::Trailing) => {
                return Err(Error::Signature);
            }
        }
        verifier.check(c, alg, self.signed, signature)?;

        let room = self.payload_len().ok_or(Error::Encoding(Member::Payload))?;
        let payload = out.get_mut(..room).ok_or(Error::BufferTooSmall)?;
        match url::decode(self.payload, payload) {
            Ok(_) => Ok(payload),
            Err(DecodeError::BufferTooSmall) => Err(Error::BufferTooSmall),
            Err(DecodeError::Symbol(_) | DecodeError::Length | DecodeError::Trailing) => {
                Err(Error::Encoding(Member::Payload))
            }
        }
    }
}

/// How long the compact JWS of a payload of `payload_len` bytes is,
/// signed by `signer` with `header`: what [`sign`] needs of its `out`,
/// and no more.
#[must_use]
pub fn compact_len<C: Crypto>(
    signer: &Signer<'_, C>,
    header: &Header<'_>,
    payload_len: usize,
) -> Option<usize> {
    /// Counts what is written.
    struct Count(usize);
    impl Sink for Count {
        fn put(&mut self, bytes: &[u8]) -> Result<(), Error> {
            self.0 = self
                .0
                .checked_add(bytes.len())
                .ok_or(Error::BufferTooSmall)?;
            Ok(())
        }
    }
    let mut json = Count(0);
    header.write(signer.alg(), &mut json).ok()?;
    url::encoded_len(json.0)?
        .checked_add(url::encoded_len(payload_len)?)?
        .checked_add(url::encoded_len(signer.signature_len())?)?
        .checked_add(2)
}

/// Signs `payload` as a compact JWS, written to the front of `out`: how
/// long it is.  The header is `header` and the signer's algorithm.
///
/// # Errors
///
/// [`Error::BufferTooSmall`] if `out` is under [`compact_len`];
/// [`Error::Crypto`] if the library has not the algorithm, or fails.
pub fn sign<C: Crypto>(
    c: &C,
    signer: &Signer<'_, C>,
    header: &Header<'_>,
    payload: &[u8],
    out: &mut [u8],
) -> Result<usize, Error> {
    let mut text = Out::new(out);
    let mut protected = B64::new(&mut text);
    header.write(signer.alg(), &mut protected)?;
    protected.finish()?;
    text.put(b".")?;
    let mut encoded = B64::new(&mut text);
    encoded.put(payload)?;
    encoded.finish()?;
    let input_len = text.len();
    text.put(b".")?;
    let at = text.len();

    // the signature is made at the end of where its text goes, and
    // encoded where it is
    let len = signer.signature_len();
    let end = url::encoded_len(len)
        .and_then(|n| at.checked_add(n))
        .ok_or(Error::BufferTooSmall)?;
    let (front, region) = out
        .get_mut(..end)
        .and_then(|all| all.split_at_mut_checked(at))
        .ok_or(Error::BufferTooSmall)?;
    let input = front.get(..input_len).ok_or(Error::BufferTooSmall)?;
    let raw = region.len().checked_sub(len).ok_or(Error::BufferTooSmall)?;
    signer.sign(
        c,
        input,
        region.get_mut(raw..).ok_or(Error::BufferTooSmall)?,
    )?;
    b64_in_place(region, len)?;
    Ok(end)
}
