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

/// A sink that counts what is put: how long something will be.
pub(crate) struct Count(pub(crate) usize);

impl Sink for Count {
    fn put(&mut self, bytes: &[u8]) -> Result<(), Error> {
        self.0 = self
            .0
            .checked_add(bytes.len())
            .ok_or(Error::BufferTooSmall)?;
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

/// What of a base64 group is waiting for the rest of it.
#[derive(Clone, Copy)]
enum Held {
    None,
    One(u8),
    Two(u8, u8),
}

/// base64url of what is put, into another sink as it comes: a JOSE
/// header, composed straight into the token.  [`Self::finish`] writes
/// the end of it.
pub(crate) struct B64<'s, S> {
    to: &'s mut S,
    held: Held,
}

impl<'s, S: Sink> B64<'s, S> {
    pub(crate) const fn new(to: &'s mut S) -> Self {
        Self {
            to,
            held: Held::None,
        }
    }

    /// Encodes `group`, which is whole groups, or the last.
    fn encode(&mut self, group: &[u8]) -> Result<(), Error> {
        let mut text = [0u8; 64];
        let n = url::encode(group, &mut text).map_err(|_| Error::BufferTooSmall)?;
        self.to.put(text.get(..n).unwrap_or_default())
    }

    /// The last group, if it is a short one.
    pub(crate) fn finish(mut self) -> Result<(), Error> {
        match core::mem::replace(&mut self.held, Held::None) {
            Held::None => Ok(()),
            Held::One(a) => self.encode(&[a]),
            Held::Two(a, b) => self.encode(&[a, b]),
        }
    }
}

impl<S: Sink> Sink for B64<'_, S> {
    fn put(&mut self, bytes: &[u8]) -> Result<(), Error> {
        let mut rest = bytes;
        // what is held, made up to a group
        while let Some((next, more)) = rest.split_first() {
            match self.held {
                Held::None => break,
                Held::One(a) => self.held = Held::Two(a, *next),
                Held::Two(a, b) => {
                    self.held = Held::None;
                    self.encode(&[a, b, *next])?;
                }
            }
            rest = more;
        }
        let mut pieces = rest.chunks_exact(PIECE);
        for piece in &mut pieces {
            self.encode(piece)?;
        }
        let mut groups = pieces.remainder().chunks_exact(3);
        for group in &mut groups {
            self.encode(group)?;
        }
        match *groups.remainder() {
            [] => {}
            [a] => self.held = Held::One(a),
            [a, b] => self.held = Held::Two(a, b),
            // `chunks_exact(3)` leaves under three
            [..] => return Err(Error::BufferTooSmall),
        }
        Ok(())
    }
}

/// `region` ends in `len` bytes, and becomes their base64url, which is
/// all of it: `region` is as long as that is.  A signature is made at
/// the end of where its text goes, and needs no room of its own.
///
/// Each group is read before its text is written, and the text of the
/// groups so far never reaches the bytes not yet read: after `k` groups
/// it is `4k` long, and they begin at `(encoded - len) + 3k`, which is
/// at least `ceil(len / 3) + 3k`.
pub(crate) fn b64_in_place(region: &mut [u8], len: usize) -> Result<(), Error> {
    if url::encoded_len(len) != Some(region.len()) {
        return Err(Error::BufferTooSmall);
    }
    let mut from = region.len().saturating_sub(len);
    let mut to = 0usize;
    while from < region.len() {
        let end = from.saturating_add(3).min(region.len());
        let mut group = [0u8; 3];
        let taken = region.get(from..end).ok_or(Error::BufferTooSmall)?;
        let group = group.get_mut(..taken.len()).ok_or(Error::BufferTooSmall)?;
        group.copy_from_slice(taken);
        let mut text = [0u8; 4];
        let n = url::encode(group, &mut text).map_err(|_| Error::BufferTooSmall)?;
        let after = to.saturating_add(n);
        region
            .get_mut(to..after)
            .ok_or(Error::BufferTooSmall)?
            .copy_from_slice(text.get(..n).unwrap_or_default());
        to = after;
        from = end;
    }
    Ok(())
}

/// `n` as a JSON number.
pub(crate) fn number<S: Sink>(to: &mut S, n: u64) -> Result<(), Error> {
    // u64::MAX has twenty digits
    let mut digits = [0u8; 20];
    let mut rest = n;
    let mut at = digits.len();
    for digit in digits.iter_mut().rev() {
        *digit = b'0'.saturating_add(u8::try_from(rest % 10).unwrap_or(0));
        at = at.saturating_sub(1);
        rest /= 10;
        if rest == 0 {
            break;
        }
    }
    to.put(digits.get(at..).unwrap_or_default())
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

    #[test]
    fn base64_as_it_comes_is_base64_of_the_whole() {
        let bytes: Vec<u8> = (0u8..=200).collect();
        for len in 0..bytes.len() {
            for cut in [1usize, 2, 3, 5, 47, 48, 49, 200] {
                let mut buf = [0u8; 400];
                let mut out = Out::new(&mut buf);
                let mut b = B64::new(&mut out);
                for piece in bytes[..len].chunks(cut) {
                    b.put(piece).unwrap();
                }
                b.finish().unwrap();
                let n = out.len();
                let mut whole = [0u8; 400];
                let m = url::encode(&bytes[..len], &mut whole).unwrap();
                assert_eq!(buf[..n], whole[..m], "{len} by {cut}");
            }
        }
    }

    #[test]
    fn base64_in_place_is_base64() {
        let bytes: Vec<u8> = (0u8..=255).rev().collect();
        for len in 0..bytes.len() {
            let encoded = url::encoded_len(len).unwrap();
            let mut region = alloc::vec![0xeeu8; encoded];
            region[encoded - len..].copy_from_slice(&bytes[..len]);
            b64_in_place(&mut region, len).unwrap();
            let mut whole = [0u8; 400];
            let m = url::encode(&bytes[..len], &mut whole).unwrap();
            assert_eq!(region, whole[..m], "{len}");
        }
        // a region that is not exactly the text's length is refused
        assert_eq!(b64_in_place(&mut [0u8; 5], 3), Err(Error::BufferTooSmall));
        assert_eq!(b64_in_place(&mut [0u8; 3], 3), Err(Error::BufferTooSmall));
    }

    #[test]
    fn a_number_is_its_digits() {
        for n in [0u64, 7, 10, 1_300_819_380, u64::MAX] {
            assert_eq!(written(|o| number(o, n)), alloc::format!("{n}"));
        }
    }
}
