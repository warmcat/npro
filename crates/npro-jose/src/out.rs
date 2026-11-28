//! JSON, written: into a buffer, or into a hash.

use npro_core::base64::url;
use npro_gencrypto::{Hasher, Zeroize, Zeroizing};

use crate::Error;

/// Where JSON being composed goes.
pub(crate) trait Sink {
    /// Takes the next bytes of it.
    fn put(&mut self, bytes: &[u8]) -> Result<(), Error>;
}

/// The front of a caller's buffer.
pub(crate) struct Out<'o> {
    buf: &'o mut [u8],
    used: usize,
}

impl<'o> Out<'o> {
    pub(crate) const fn new(buf: &'o mut [u8]) -> Self {
        Self { buf, used: 0 }
    }

    /// How much was written.
    pub(crate) const fn len(&self) -> usize {
        self.used
    }

    /// Wipes what was written: it may be half of a secret.
    pub(crate) fn wipe(&mut self) {
        if let Some(written) = self.buf.get_mut(..self.used) {
            written.zeroize();
        }
        self.used = 0;
    }
}

impl Sink for Out<'_> {
    fn put(&mut self, bytes: &[u8]) -> Result<(), Error> {
        let end = self
            .used
            .checked_add(bytes.len())
            .ok_or(Error::BufferTooSmall)?;
        self.buf
            .get_mut(self.used..end)
            .ok_or(Error::BufferTooSmall)?
            .copy_from_slice(bytes);
        self.used = end;
        Ok(())
    }
}

/// A hash under way: what is written is hashed, and kept nowhere.
pub(crate) struct Hashing<H>(pub(crate) H);

impl<H: Hasher> Sink for Hashing<H> {
    fn put(&mut self, bytes: &[u8]) -> Result<(), Error> {
        self.0.update(bytes);
        Ok(())
    }
}

/// How many bytes are encoded at a time: a multiple of three, so that
/// only the last piece ends short.
const PIECE: usize = 48;

/// `bytes` as a JSON string of base64url.
pub(crate) fn b64<S: Sink>(to: &mut S, bytes: &[u8]) -> Result<(), Error> {
    // what passes through may be a private key's
    let mut text = Zeroizing::new([0u8; 64]);
    to.put(b"\"")?;
    for piece in bytes.chunks(PIECE) {
        let n = url::encode(piece, text.as_mut_slice()).map_err(|_| Error::BufferTooSmall)?;
        to.put(text.get(..n).unwrap_or_default())?;
    }
    to.put(b"\"")
}

/// The hex digit for the low four bits of `v`.
const fn hex(v: u8) -> u8 {
    match v & 0xf {
        d @ 0..=9 => b'0'.wrapping_add(d),
        d => b'a'.wrapping_add(d.wrapping_sub(10)),
    }
}

/// `text` as a JSON string: quoted, with what RFC 8259 7 says must be
/// escaped, escaped.
pub(crate) fn string<S: Sink>(to: &mut S, text: &str) -> Result<(), Error> {
    to.put(b"\"")?;
    let mut rest = text.as_bytes();
    while !rest.is_empty() {
        let plain = rest
            .iter()
            .position(|b| matches!(b, b'"' | b'\\' | 0..=0x1f))
            .unwrap_or(rest.len());
        let (run, after) = rest.split_at_checked(plain).unwrap_or((rest, &[]));
        to.put(run)?;
        let Some((special, more)) = after.split_first() else {
            break;
        };
        match *special {
            b'"' => to.put(b"\\\"")?,
            b'\\' => to.put(b"\\\\")?,
            c => to.put(&[b'\\', b'u', b'0', b'0', hex(c >> 4), hex(c)])?,
        }
        rest = more;
    }
    to.put(b"\"")
}

#[cfg(test)]
mod tests {
    extern crate alloc;
    use alloc::string::String;
    use alloc::vec::Vec;

    use super::*;

    fn written(f: impl Fn(&mut Out<'_>) -> Result<(), Error>) -> String {
        let mut buf = [0xeeu8; 256];
        let mut out = Out::new(&mut buf);
        f(&mut out).unwrap();
        let n = out.len();
        String::from_utf8(buf[..n].to_vec()).unwrap()
    }

    #[test]
    fn a_string_is_escaped_as_rfc_8259_says_it_must_be() {
        assert_eq!(written(|o| string(o, "")), r#""""#);
        assert_eq!(written(|o| string(o, "2011-04-29")), r#""2011-04-29""#);
        assert_eq!(written(|o| string(o, "a\"b\\c")), r#""a\"b\\c""#);
        assert_eq!(
            written(|o| string(o, "\u{1}\n\u{1f} \u{7f}é")),
            "\"\\u0001\\u000a\\u001f \u{7f}é\""
        );
        assert_eq!(written(|o| string(o, "\"")), r#""\"""#);
    }

    #[test]
    fn base64_in_pieces_is_base64_in_one() {
        let all: Vec<u8> = (0..=255).collect();
        for len in [0, 1, 47, 48, 49, 95, 96, 97, 150] {
            let mut whole = [0u8; 256];
            let n = url::encode(&all[..len], &mut whole).unwrap();
            let want = alloc::format!("\"{}\"", core::str::from_utf8(&whole[..n]).unwrap());
            assert_eq!(written(|o| b64(o, &all[..len])), want, "{len}");
        }
    }

    #[test]
    fn what_does_not_fit_is_refused_and_can_be_wiped() {
        let mut buf = [0xeeu8; 8];
        let mut out = Out::new(&mut buf);
        assert_eq!(string(&mut out, "12345678"), Err(Error::BufferTooSmall));
        assert!(out.len() > 0);
        out.wipe();
        assert_eq!(out.len(), 0);
        assert_eq!(&buf[..1], [0]);
    }
}
