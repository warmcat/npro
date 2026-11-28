//! The compact serialization (RFC 7516 7.1): five parts of base64url
//! with dots between.  C's `lws_jws_compact_decode()` with
//! `lws_jwe_auth_and_decrypt()`, and `lws_jwe_encrypt()` with
//! `lws_jwe_render_compact()`.

use npro_core::base64::{DecodeError, url};
use npro_gencrypto::{Crypto, Zeroize as _};
use npro_json::Storage;

use super::content::{self, IV_MAX, TAG_MAX};
use super::header::{self, Protected};
use super::key::{Decrypter, Encrypter, Ephemeral};
use crate::jws::Header;
use crate::out::{B64, Count, Out, Sink, b64_in_place};
use crate::{Error, Member};

/// A compact JWE, taken apart and nothing more: none of it is decoded,
/// and nothing it says is to be believed until [`Compact::decrypt`] has
/// said so.
///
/// ```
/// use npro_jose::jwa::{Encryption, KeyManagement};
/// use npro_jose::jwe::Compact;
/// use npro_jose::jwk;
///
/// // the start of RFC 7516 A.3's, and parts that are not its
/// let jwe = Compact::parse(b"eyJhbGciOiJBMTI4S1ciLCJlbmMiOiJBMTI4Q0JDLUhTMjU2In0.AA.AA.AA.AA")?;
///
/// // what it says of itself, to find the key by
/// let (mut store, mut token, mut names) = ([0u8; 64], [0u8; jwk::TOKEN_LEN], [0u8; 64]);
/// let said = jwe.header(
///     &mut store,
///     npro_json::Storage { token: &mut token, names: &mut names },
/// )?;
/// assert_eq!(said.alg(), KeyManagement::A128Kw);
/// assert_eq!(said.enc(), Encryption::A128CbcHs256);
/// assert_eq!(said.header().kid(), None);
/// # Ok::<(), npro_jose::Error>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Compact<'t> {
    protected: &'t [u8],
    encrypted_key: &'t [u8],
    iv: &'t [u8],
    ciphertext: &'t [u8],
    tag: &'t [u8],
    token: &'t [u8],
}

/// What `text` is the base64url of, into the front of `out`: how long
/// it is.
fn decode(m: Member, text: &[u8], out: &mut [u8]) -> Result<usize, Error> {
    match url::decode(text, out) {
        Ok(n) => Ok(n),
        Err(DecodeError::BufferTooSmall) => Err(Error::BufferTooSmall),
        Err(DecodeError::Symbol(_) | DecodeError::Length | DecodeError::Trailing) => {
            Err(Error::Encoding(m))
        }
    }
}

/// A part that is short and of a length its algorithm fixes, decoded:
/// one longer than any is not one.
fn short<'b>(m: Member, text: &[u8], buf: &'b mut [u8]) -> Result<&'b [u8], Error> {
    let n = match decode(m, text, buf) {
        Err(Error::BufferTooSmall) => return Err(Error::TooLong(m)),
        decoded => decoded?,
    };
    buf.get(..n).ok_or(Error::TooLong(m))
}

impl<'t> Compact<'t> {
    /// The parts, in the order they are sent, with the member each is
    /// in JSON.
    pub(super) const fn parts(&self) -> [(Member, &'t [u8]); 5] {
        [
            (Member::Protected, self.protected),
            (Member::EncryptedKey, self.encrypted_key),
            (Member::Iv, self.iv),
            (Member::Ciphertext, self.ciphertext),
            (Member::Tag, self.tag),
        ]
    }

    /// The whole of it, as it is sent.
    #[must_use]
    pub const fn as_bytes(&self) -> &'t [u8] {
        self.token
    }

    /// `token` as its five parts.  A JWS has three, and is not one.
    ///
    /// The encrypted key may be empty, as it is where the key is shared
    /// or agreed, and the ciphertext, as it is of nothing under GCM.
    ///
    /// # Errors
    ///
    /// [`Error::Shape`] if it is not five parts; [`Error::Missing`] if
    /// the header, the iv or the tag is empty, which none npro reads
    /// has.
    pub fn parse(token: &'t [u8]) -> Result<Self, Error> {
        let mut parts = token.split(|b| *b == b'.');
        let (Some(protected), Some(encrypted_key), Some(iv), Some(ciphertext), Some(tag), None) = (
            parts.next(),
            parts.next(),
            parts.next(),
            parts.next(),
            parts.next(),
            parts.next(),
        ) else {
            return Err(Error::Shape);
        };
        for (m, part) in [
            (Member::Protected, protected),
            (Member::Iv, iv),
            (Member::Tag, tag),
        ] {
            if part.is_empty() {
                return Err(Error::Missing(m));
            }
        }
        Ok(Self {
            protected,
            encrypted_key,
            iv,
            ciphertext,
            tag,
            token,
        })
    }

    /// What its header says: the algorithms, and what a key may be
    /// found by.  It is the JWE's own word.
    ///
    /// The header's strings are kept in `store`; `scratch` is the JSON
    /// parser's, and its `token` is to hold a coordinate of a key where
    /// the header has one (88 bytes, on P-521).
    ///
    /// # Errors
    ///
    /// [`Error::Encoding`] and [`Error::TooLong`] of
    /// [`Member::Protected`]; [`Error::Json`] and [`Error::Shape`] for
    /// what is not one JSON object; [`Error::Missing`] with
    /// [`Member::Alg`] or [`Member::Enc`], or with what an `epk` has
    /// not; [`Error::Unsupported`] for an algorithm npro has not,
    /// `RSA1_5` among them, for `crit` and `zip`, and for an `epk` that
    /// is not on a P curve; [`Error::Key`] for one whose coordinates are
    /// not its curve's length; [`Error::Type`], [`Error::TooLong`] and
    /// [`Error::Encoding`] with the member at fault;
    /// [`Error::BufferTooSmall`] if `store` is.
    pub fn header<'s>(
        &self,
        store: &'s mut [u8],
        scratch: Storage<&mut [u8]>,
    ) -> Result<Protected<'s>, Error> {
        header::read(self.protected, store, scratch)
    }

    /// The least `out` that [`Self::decrypt`] can be given: as long as
    /// the ciphertext or the encrypted key, whichever is longer.  The
    /// plaintext is no longer than the ciphertext.
    #[must_use]
    pub const fn decrypt_len(&self) -> Option<usize> {
        let (Some(key), Some(text)) = (
            url::decoded_len(self.encrypted_key.len()),
            url::decoded_len(self.ciphertext.len()),
        ) else {
            return None;
        };
        Some(if key > text { key } else { text })
    }

    /// Decrypts it with `decrypter`'s key, as `said`, which is what
    /// [`Self::header`] gave: the plaintext, in `out`, if the key is the
    /// one it was encrypted to and nothing of it was changed, the header
    /// included.
    ///
    /// `out` holds the encrypted key and then the ciphertext, which is
    /// decrypted where it is, and so is to be [`Self::decrypt_len`]
    /// long.  When this fails `out` is wiped.
    ///
    /// # Errors
    ///
    /// [`Error::Algorithm`] if `said`'s `alg` or `enc` is not one the
    /// decrypter accepts; [`Error::Decrypt`] if it does not decrypt,
    /// and no more is said of why; [`Error::Missing`] with
    /// [`Member::Epk`] where an agreement has none; [`Error::Encoding`]
    /// and [`Error::TooLong`] with the part at fault;
    /// [`Error::BufferTooSmall`]; [`Error::Crypto`] if the library has
    /// not the algorithm.
    pub fn decrypt<'o, C: Crypto>(
        &self,
        c: &C,
        decrypter: &Decrypter<'_, C>,
        said: &Protected<'_>,
        out: &'o mut [u8],
    ) -> Result<&'o [u8], Error> {
        match self.opened(c, decrypter, said, out) {
            Ok(n) => {
                let out: &'o [u8] = out;
                out.get(..n).ok_or(Error::BufferTooSmall)
            }
            Err(e) => {
                out.zeroize();
                Err(e)
            }
        }
    }

    fn opened<C: Crypto>(
        &self,
        c: &C,
        decrypter: &Decrypter<'_, C>,
        said: &Protected<'_>,
        out: &mut [u8],
    ) -> Result<usize, Error> {
        let (mut iv, mut tag) = ([0u8; IV_MAX], [0u8; TAG_MAX]);
        let iv = short(Member::Iv, self.iv, &mut iv)?;
        let tag = short(Member::Tag, self.tag, &mut tag)?;

        let key_len = decode(Member::EncryptedKey, self.encrypted_key, out)?;
        let encrypted_key = out.get(..key_len).ok_or(Error::BufferTooSmall)?;
        let cek = decrypter.cek(c, said, encrypted_key)?;

        let len = decode(Member::Ciphertext, self.ciphertext, out)?;
        let data = out.get_mut(..len).ok_or(Error::BufferTooSmall)?;
        // what is authenticated with the content is the header's text as
        // it was sent, whatever it decodes to.  C's ECDH-ES encodes what
        // it decoded again, which is the same text only when it was sent
        // as it should be
        let (enc, aad) = (said.enc(), self.protected);
        content::open(c, enc, cek.as_slice(), iv, aad, data, tag)
    }
}

/// Writes at `at` in `out` with `write`: where that ends.
fn put(
    out: &mut [u8],
    at: usize,
    write: impl FnOnce(&mut Out<'_>) -> Result<(), Error>,
) -> Result<usize, Error> {
    let mut to = Out::new(out.get_mut(at..).ok_or(Error::BufferTooSmall)?);
    write(&mut to)?;
    at.checked_add(to.len()).ok_or(Error::BufferTooSmall)
}

/// A dot at `at`, and then the base64url of `bytes`: where that ends.
fn part(out: &mut [u8], at: usize, bytes: &[u8]) -> Result<usize, Error> {
    put(out, at, |to| {
        to.put(b".")?;
        let mut text = B64::new(to);
        text.put(bytes)?;
        text.finish()
    })
}

/// A dot at `at`, and then where the text of `len` bytes goes: what is
/// before it, it, and where it ends.  The bytes are made at its end and
/// encoded where they are.
fn region(out: &mut [u8], at: usize, len: usize) -> Result<(&[u8], &mut [u8], usize), Error> {
    let at = put(out, at, |to| to.put(b"."))?;
    let end = url::encoded_len(len)
        .and_then(|n| at.checked_add(n))
        .ok_or(Error::BufferTooSmall)?;
    let (front, region) = out
        .get_mut(..end)
        .and_then(|all| all.split_at_mut_checked(at))
        .ok_or(Error::BufferTooSmall)?;
    Ok((front, region, end))
}

/// How long the compact JWE of a plaintext of `plain_len` bytes is,
/// encrypted by `encrypter` with `header`: what [`encrypt`] needs of
/// its `out`, and no more.
#[must_use]
pub fn compact_len<C: Crypto>(
    encrypter: &Encrypter<'_, C>,
    header: &Header<'_>,
    plain_len: usize,
) -> Option<usize> {
    let enc = encrypter.enc();
    let mut json = Count(0);
    // a sender's key is as long, written, as any on its curve
    let epk = encrypter.agreement().map(Ephemeral::sized);
    header::write(
        header,
        encrypter.alg(),
        enc,
        encrypter.parties(),
        epk.as_ref(),
        &mut json,
    )
    .ok()?;
    url::encoded_len(json.0)?
        .checked_add(url::encoded_len(encrypter.encrypted_key_len())?)?
        .checked_add(url::encoded_len(content::iv_len(enc))?)?
        .checked_add(url::encoded_len(content::sealed_len(enc, plain_len)?)?)?
        .checked_add(url::encoded_len(content::tag_len(enc))?)?
        .checked_add(4)
}

/// Encrypts `plain` to `encrypter`'s key as a compact JWE, written to
/// the front of `out`: how long it is.  The header is `header` and the
/// encrypter's algorithms, with the sender's key where they are an
/// agreement.
///
/// The content key and the iv are new each time, and from the library's
/// random source; C has its caller bring the content key.  When this
/// fails `out` is wiped.
///
/// # Errors
///
/// [`Error::BufferTooSmall`] if `out` is under [`compact_len`];
/// [`Error::Crypto`] if the library has not the algorithms, or fails.
pub fn encrypt<C: Crypto>(
    c: &C,
    encrypter: &Encrypter<'_, C>,
    header: &Header<'_>,
    plain: &[u8],
    out: &mut [u8],
) -> Result<usize, Error> {
    let sealed = sealed(c, encrypter, header, plain, out);
    if sealed.is_err() {
        out.zeroize();
    }
    sealed
}

fn sealed<C: Crypto>(
    c: &C,
    encrypter: &Encrypter<'_, C>,
    header: &Header<'_>,
    plain: &[u8],
    out: &mut [u8],
) -> Result<usize, Error> {
    let enc = encrypter.enc();
    let made = encrypter.make(c)?;

    let aad_len = put(out, 0, |to| {
        let mut protected = B64::new(to);
        header::write(
            header,
            encrypter.alg(),
            enc,
            encrypter.parties(),
            made.epk.as_ref(),
            &mut protected,
        )?;
        protected.finish()
    })?;

    let key_len = encrypter.encrypted_key_len();
    let (_, key_text, key_end) = region(out, aad_len, key_len)?;
    let key_at = key_text
        .len()
        .checked_sub(key_len)
        .ok_or(Error::BufferTooSmall)?;
    let wrapped = key_text.get_mut(key_at..).ok_or(Error::BufferTooSmall)?;
    encrypter.wrap(c, &made, wrapped)?;
    b64_in_place(key_text, key_len)?;

    let mut iv = [0u8; IV_MAX];
    let iv = iv
        .get_mut(..content::iv_len(enc))
        .ok_or(Error::BufferTooSmall)?;
    c.random(iv)?;
    let iv_end = part(out, key_end, iv)?;

    // the plaintext is encrypted at the end of where its text goes
    let len = content::sealed_len(enc, plain.len()).ok_or(Error::BufferTooSmall)?;
    let (front, text, end) = region(out, iv_end, len)?;
    let raw = text.len().checked_sub(len).ok_or(Error::BufferTooSmall)?;
    let data = text.get_mut(raw..).ok_or(Error::BufferTooSmall)?;
    data.get_mut(..plain.len())
        .ok_or(Error::BufferTooSmall)?
        .copy_from_slice(plain);
    let aad = front.get(..aad_len).ok_or(Error::BufferTooSmall)?;
    let tag = content::seal(c, enc, made.cek.as_slice(), iv, aad, data, plain.len())?;
    b64_in_place(text, len)?;

    let tag = tag
        .get(..content::tag_len(enc))
        .ok_or(Error::BufferTooSmall)?;
    part(out, end, tag)
}
