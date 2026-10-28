//! The hpack encoder, as C's is (`lws_add_http2_header_by_name()`):
//! every field a literal without indexing with a literal name, the name
//! lowercased, no Huffman, no table on the way out.  The h2 transcripts
//! pin that: `00 07 :status 03 431 ...`.
//!
//! Where C is open (its `.agents/library-traps.md`), the port is not:
//! each integer and each copy is bounded just before it is written
//! (G-154), a control byte in a value is refused in the encoder itself
//! rather than in a wrapper some callers skip (G-156), and only
//! `transfer-encoding` itself is dropped, where C's prefix match drops
//! any name that starts it.  A duplicate pseudo-header is an error, not
//! C's `assert()`.

use npro_h1::token::Token;

/// Why a field was not written.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EncodeError {
    /// The output buffer cannot hold it: the block is as it was, and what
    /// lies past the block is scratch.
    TooSmall,
    /// The name is empty, or has a byte a field name may not: a control,
    /// SP, DEL, a byte above ASCII, or `:` other than first.
    Name,
    /// The value has a control byte other than TAB, or DEL.
    Value,
    /// A pseudo-header already written in this block.
    DuplicatePseudo,
}

impl core::fmt::Display for EncodeError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::TooSmall => f.write_str("the buffer cannot hold the field"),
            Self::Name => f.write_str("not a field name"),
            Self::Value => f.write_str("a control byte in a field value"),
            Self::DuplicatePseudo => f.write_str("a pseudo-header twice"),
        }
    }
}

impl core::error::Error for EncodeError {}

/// What [`Encoder::header`] did with a field.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Added {
    /// Written.
    Written,
    /// `transfer-encoding`, which has no meaning in h2 and is dropped, as
    /// C drops it.
    Dropped,
}

/// A header block being written into a buffer, a field at a time.
///
/// ```
/// use npro_h2::hpack::{Added, Encoder};
///
/// // the 431 of C's h2-oversized-headers transcript
/// let mut buf = [0; 64];
/// let mut e = Encoder::new(&mut buf);
/// e.status(431)?;
/// e.header(b"Content-Type", b"text/html")?;
/// e.header(b"content-length", b"190")?;
/// assert_eq!(e.header(b"transfer-encoding", b"chunked")?, Added::Dropped);
/// let n = e.len();
/// assert_eq!(&buf[..n], b"\x00\x07:status\x03431\x00\x0ccontent-type\x09text/html\x00\x0econtent-length\x03190");
/// # Ok::<(), npro_h2::hpack::EncodeError>(())
/// ```
#[derive(Debug)]
pub struct Encoder<'o> {
    out: &'o mut [u8],
    len: usize,
    pseudo: u8,
}

impl<'o> Encoder<'o> {
    /// A block to be written at the start of `out`.
    #[must_use]
    pub const fn new(out: &'o mut [u8]) -> Self {
        Self {
            out,
            len: 0,
            pseudo: 0,
        }
    }

    /// How much of the buffer the block takes so far.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.len
    }

    /// Whether nothing was written.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// The block so far.
    #[must_use]
    pub fn block(&self) -> &[u8] {
        self.out.get(..self.len).unwrap_or_default()
    }

    /// `:status`, which comes first in a response.
    ///
    /// # Errors
    ///
    /// [`EncodeError`] as for [`Encoder::header`].
    pub fn status(&mut self, code: u16) -> Result<(), EncodeError> {
        let mut digits = [0u8; 5];
        let mut n = 0usize;
        let mut v = code;
        // at least one digit, most significant first
        let mut tmp = [0u8; 5];
        loop {
            if let Some(d) = tmp.get_mut(n) {
                *d = b'0'.wrapping_add(u8::try_from(v % 10).unwrap_or(0));
            }
            n = n.saturating_add(1);
            v /= 10;
            if v == 0 || n >= tmp.len() {
                break;
            }
        }
        for (i, d) in digits.iter_mut().take(n).enumerate() {
            *d = tmp
                .get(n.saturating_sub(1).saturating_sub(i))
                .copied()
                .unwrap_or(b'0');
        }
        let text = digits.get(..n).unwrap_or_default();
        self.header(b":status", text).map(|_| ())
    }

    /// Writes `name: value` as a literal without indexing, the name
    /// lowercased.  `transfer-encoding` is dropped, as C drops it on a
    /// stream.
    ///
    /// # Errors
    ///
    /// [`EncodeError`]: the block is as it was; the bytes past it are
    /// scratch.
    pub fn header(&mut self, name: &[u8], value: &[u8]) -> Result<Added, EncodeError> {
        let (first, rest) = name.split_first().ok_or(EncodeError::Name)?;
        if !(name_byte(*first) || *first == b':') || !rest.iter().all(|c| name_byte(*c)) {
            return Err(EncodeError::Name);
        }
        if value
            .iter()
            .any(|c| (*c < 0x20 && *c != b'\t') || *c == 0x7f)
        {
            return Err(EncodeError::Value);
        }
        if name.eq_ignore_ascii_case(b"transfer-encoding") {
            return Ok(Added::Dropped);
        }
        let pseudo = match name {
            b":method" => Some(1u8),
            b":path" => Some(2),
            b":scheme" => Some(4),
            b":authority" => Some(8),
            b":protocol" => Some(16),
            b":status" => Some(32),
            _ => None,
        };
        if let Some(bit) = pseudo {
            if self.pseudo & bit != 0 {
                return Err(EncodeError::DuplicatePseudo);
            }
        }
        let start = self.len;
        let r = self.put_field(name, value);
        match r {
            Ok(()) => {
                if let Some(bit) = pseudo {
                    self.pseudo |= bit;
                }
                Ok(Added::Written)
            }
            Err(e) => {
                self.len = start;
                Err(e)
            }
        }
    }

    fn put_field(&mut self, name: &[u8], value: &[u8]) -> Result<(), EncodeError> {
        // literal without indexing, literal name: 0000 0000
        self.put_byte(0x00)?;
        self.put_integer(7, 0, name.len())?;
        for c in name {
            self.put_byte(c.to_ascii_lowercase())?;
        }
        self.put_integer(7, 0, value.len())?;
        self.put_bytes(value)
    }

    fn put_byte(&mut self, c: u8) -> Result<(), EncodeError> {
        let slot = self.out.get_mut(self.len).ok_or(EncodeError::TooSmall)?;
        *slot = c;
        self.len = self.len.saturating_add(1);
        Ok(())
    }

    fn put_bytes(&mut self, b: &[u8]) -> Result<(), EncodeError> {
        let end = self.len.checked_add(b.len()).ok_or(EncodeError::TooSmall)?;
        self.out
            .get_mut(self.len..end)
            .ok_or(EncodeError::TooSmall)?
            .copy_from_slice(b);
        self.len = end;
        Ok(())
    }

    /// An integer with an `n`-bit prefix, the high bits of its first
    /// byte `high` (RFC 7541 5.1), each byte bounded as it goes.
    fn put_integer(&mut self, n: u8, high: u8, value: usize) -> Result<(), EncodeError> {
        let max = (1u8 << n).wrapping_sub(1);
        if value < usize::from(max) {
            return self.put_byte(high | u8::try_from(value).unwrap_or(max));
        }
        self.put_byte(high | max)?;
        let mut v = value.saturating_sub(usize::from(max));
        while v >= 128 {
            self.put_byte(u8::try_from(v % 128).unwrap_or(0) | 0x80)?;
            v /= 128;
        }
        self.put_byte(u8::try_from(v).unwrap_or(0))
    }
}

/// Whether a server would take `c` in a field name, past its first
/// byte: no controls, SP, DEL, non-ASCII or `:`.  Uppercase is taken and
/// lowercased.
const fn name_byte(c: u8) -> bool {
    c > 0x20 && c < 0x7f && c != b':'
}

/// Whether `t`'s spelling is a field name h2 carries: one ending in `:`
/// or a pseudo-header, not a method or a version.
#[must_use]
pub fn is_field_name(t: Token) -> bool {
    t.is_pseudo() || t.spelling().last() == Some(&b':')
}

#[cfg(test)]
mod tests {
    extern crate alloc;

    use alloc::vec::Vec;

    use super::*;

    #[test]
    fn the_transcripts_blocks() {
        let mut buf = [0; 128];
        let mut e = Encoder::new(&mut buf);
        e.status(200).unwrap();
        e.header(b"content-type", b"text/plain").unwrap();
        e.header(b"content-length", b"3").unwrap();
        // h2c-upgrade's answer on stream 1
        assert_eq!(
            e.block(),
            b"\x00\x07:status\x03200\x00\x0ccontent-type\x0atext/plain\x00\x0econtent-length\x013"
        );
        let mut ws = Encoder::new(&mut buf);
        ws.status(200).unwrap();
        ws.header(b"sec-websocket-protocol", b"echo").unwrap();
        // the ws over h2 transcripts' 200
        assert_eq!(
            ws.block(),
            b"\x00\x07:status\x03200\x00\x16sec-websocket-protocol\x04echo"
        );
    }

    #[test]
    fn integers_with_their_continuation_bytes() {
        // RFC 7541 C.1: 1337 with a 5-bit prefix is 1f 9a 0a; here the
        // 7-bit prefix of a length
        let mut buf = [0; 400];
        let mut e = Encoder::new(&mut buf);
        let long = [b'x'; 300];
        e.header(b"a", &long).unwrap();
        // 00, 01 'a', 7f + (300-127=173: ad 01), then the value
        assert_eq!(&e.block()[..6], [0x00, 0x01, b'a', 0x7f, 0xad, 0x01]);
        assert_eq!(e.len(), 6 + 300);
        let mut at_max = Encoder::new(&mut buf);
        at_max.header(b"a", &[b'y'; 127]).unwrap();
        assert_eq!(&at_max.block()[..5], [0x00, 0x01, b'a', 0x7f, 0x00]);
        let mut under = Encoder::new(&mut buf);
        under.header(b"a", &[b'y'; 126]).unwrap();
        assert_eq!(&under.block()[..4], [0x00, 0x01, b'a', 0x7e]);
    }

    #[test]
    fn a_field_that_does_not_fit_leaves_the_block_as_it_was() {
        let mut buf = [0xaa; 20];
        let block: Vec<u8> = {
            let mut e = Encoder::new(&mut buf);
            e.header(b"ab", b"cd").unwrap();
            assert_eq!(e.len(), 7);
            assert_eq!(
                e.header(b"name", b"a value too long"),
                Err(EncodeError::TooSmall)
            );
            assert_eq!(e.len(), 7);
            e.block().to_vec()
        };
        assert_eq!(block, b"\x00\x02ab\x02cd");
        assert_eq!(&buf[..7], b"\x00\x02ab\x02cd");
    }

    #[test]
    fn names_and_values_are_checked_in_the_encoder() {
        let mut buf = [0; 64];
        let mut e = Encoder::new(&mut buf);
        assert_eq!(e.header(b"", b"x"), Err(EncodeError::Name));
        assert_eq!(e.header(b"a b", b"x"), Err(EncodeError::Name));
        assert_eq!(e.header(b"a:b", b"x"), Err(EncodeError::Name));
        assert_eq!(e.header(b"\xc3\xa9", b"x"), Err(EncodeError::Name));
        assert_eq!(e.header(b"x", b"a\r\nb"), Err(EncodeError::Value));
        assert_eq!(e.header(b"x", b"a\0"), Err(EncodeError::Value));
        assert_eq!(e.header(b"x", b"a\x7f"), Err(EncodeError::Value));
        assert_eq!(e.header(b"x", b"a\tb"), Ok(Added::Written));
        assert_eq!(e.header(b"X-Thing", b"V"), Ok(Added::Written));
        assert!(e.block().ends_with(b"\x07x-thing\x01V"));
        assert_eq!(e.header(b"Transfer-Encoding", b"x"), Ok(Added::Dropped));
        // not every name that starts transfer-encoding, as C drops them
        assert_eq!(e.header(b"transfer", b"x"), Ok(Added::Written));
        assert_eq!(e.header(b":path", b"/"), Ok(Added::Written));
        assert_eq!(e.header(b":path", b"/"), Err(EncodeError::DuplicatePseudo));
        assert_eq!(e.status(200), Ok(()));
        assert_eq!(e.status(200), Err(EncodeError::DuplicatePseudo));
    }

    #[test]
    fn statuses_in_digits() {
        for (code, want) in [(0u16, &b"0"[..]), (7, b"7"), (99, b"99"), (65535, b"65535")] {
            let mut buf = [0; 32];
            let mut e = Encoder::new(&mut buf);
            e.status(code).unwrap();
            let len = u8::try_from(want.len()).unwrap();
            let want_block: Vec<u8> = [&[0x00, 0x07][..], b":status", &[len], want].concat();
            assert_eq!(e.block(), want_block);
        }
    }

    #[test]
    fn field_names_among_the_tokens() {
        assert!(is_field_name(Token::Host));
        assert!(is_field_name(Token::ColonPath));
        assert!(!is_field_name(Token::GetUri));
        assert!(!is_field_name(Token::UriArgs));
        assert!(!is_field_name(Token::Http));
    }
}
