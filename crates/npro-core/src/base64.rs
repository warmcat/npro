//! Base64 (RFC 4648): encoding with the standard alphabet and padding, for
//! the ws handshake's `Sec-WebSocket-Key` and `Sec-WebSocket-Accept`, and
//! decoding with either alphabet, for h2's `HTTP2-Settings`, which is
//! base64url without padding (RFC 9113 3.2.1).
//!
//! The output goes into the caller's buffer, as everything the protocols
//! compose does.

/// The standard alphabet.
const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/// Which alphabet a decoding reads: RFC 4648 4 or its URL-safe one of
/// section 5, which has `-` and `_` for `+` and `/`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Alphabet {
    /// `+` and `/`.
    Standard,
    /// `-` and `_`.
    Url,
}

/// Why a decoding failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DecodeError {
    /// A byte that is no symbol of the alphabet, nor padding where
    /// padding may be.
    Symbol(u8),
    /// The symbols do not make whole bytes: one left over after the
    /// last group of four.
    Length,
    /// The output buffer cannot hold the decoding.
    BufferTooSmall,
}

impl core::fmt::Display for DecodeError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Symbol(b) => write!(f, "byte {b:#04x} is not a base64 symbol"),
            Self::Length => f.write_str("a base64 symbol is left over"),
            Self::BufferTooSmall => f.write_str("buffer too small for the base64 decoding"),
        }
    }
}

impl core::error::Error for DecodeError {}

/// The output buffer cannot hold the encoding.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BufferTooSmall;

impl core::fmt::Display for BufferTooSmall {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("buffer too small for the base64 encoding")
    }
}

impl core::error::Error for BufferTooSmall {}

/// The length of the encoding of `n` bytes, or `None` if it would not fit
/// a `usize`.
#[must_use]
pub const fn encoded_len(n: usize) -> Option<usize> {
    n.div_ceil(3).checked_mul(4)
}

/// Encodes `src` into the start of `dst`, returning how many bytes of `dst`
/// it used.
///
/// ```
/// use npro_core::base64;
///
/// let mut out = [0; 8];
/// let n = base64::encode(b"foob", &mut out)?;
/// assert_eq!(&out[..n], b"Zm9vYg==");
/// # Ok::<(), base64::BufferTooSmall>(())
/// ```
///
/// # Errors
///
/// [`BufferTooSmall`] if `dst` is shorter than [`encoded_len`] of `src`;
/// nothing is written then.
pub fn encode(src: &[u8], dst: &mut [u8]) -> Result<usize, BufferTooSmall> {
    let len = encoded_len(src.len()).ok_or(BufferTooSmall)?;
    let out = dst.get_mut(..len).ok_or(BufferTooSmall)?;

    for (o, i) in out.chunks_exact_mut(4).zip(src.chunks(3)) {
        let (b0, b1, b2, have) = match *i {
            [a, b, c] => (a, b, c, 4),
            [a, b] => (a, b, 0, 3),
            [a] => (a, 0, 0, 2),
            _ => (0, 0, 0, 0),
        };
        let sextets = [b0 >> 2, (b0 << 4 | b1 >> 4), (b1 << 2 | b2 >> 6), b2];
        for (n, (d, s)) in o.iter_mut().zip(sextets).enumerate() {
            *d = if n < have { symbol(s) } else { b'=' };
        }
    }

    Ok(len)
}

/// The alphabet's symbol for the low six bits of `v`.
fn symbol(v: u8) -> u8 {
    // masked to six bits, the index is always inside the 64-symbol alphabet
    ALPHABET.get(usize::from(v & 0x3f)).copied().unwrap_or(b'=')
}

/// The value of symbol `c` in `alphabet`, if it is one.
const fn value(c: u8, alphabet: Alphabet) -> Option<u8> {
    match (c, alphabet) {
        (b'A'..=b'Z', _) => Some(c.wrapping_sub(b'A')),
        (b'a'..=b'z', _) => Some(c.wrapping_sub(b'a').wrapping_add(26)),
        (b'0'..=b'9', _) => Some(c.wrapping_sub(b'0').wrapping_add(52)),
        (b'+', Alphabet::Standard) | (b'-', Alphabet::Url) => Some(62),
        (b'/', Alphabet::Standard) | (b'_', Alphabet::Url) => Some(63),
        _ => None,
    }
}

/// Decodes `src` into the start of `dst`, returning how many bytes of
/// `dst` it used.  Padding at the end is taken or left out, as
/// `HTTP2-Settings` leaves it out; the bits of a final symbol that make
/// no byte are not checked.
///
/// ```
/// use npro_core::base64::{self, Alphabet};
///
/// let mut out = [0; 8];
/// let n = base64::decode(b"Zm9vYg==", &mut out, Alphabet::Standard)?;
/// assert_eq!(&out[..n], b"foob");
/// let n = base64::decode(b"AAMAAABk", &mut out, Alphabet::Url)?;
/// assert_eq!(&out[..n], [0, 3, 0, 0, 0, 100]);
/// # Ok::<(), base64::DecodeError>(())
/// ```
///
/// # Errors
///
/// [`DecodeError`]: a byte that is no symbol, a lone symbol at the end,
/// or `dst` too short for the whole decoding.  What was decoded before the
/// fault is in `dst`.
pub fn decode(src: &[u8], dst: &mut [u8], alphabet: Alphabet) -> Result<usize, DecodeError> {
    let mut written = 0usize;
    let mut acc: u32 = 0;
    let mut bits: u8 = 0;
    let mut padding = 0usize;
    for &c in src {
        if c == b'=' {
            padding = padding.saturating_add(1);
            continue;
        }
        if padding > 0 {
            return Err(DecodeError::Symbol(c));
        }
        let v = value(c, alphabet).ok_or(DecodeError::Symbol(c))?;
        acc = (acc << 6u8) | u32::from(v);
        bits = bits.saturating_add(6);
        if bits >= 8 {
            bits = bits.saturating_sub(8);
            let byte = u8::try_from((acc >> bits) & 0xff).map_err(|_| DecodeError::Length)?;
            let slot = dst.get_mut(written).ok_or(DecodeError::BufferTooSmall)?;
            *slot = byte;
            written = written.saturating_add(1);
            acc &= (1u32 << bits).wrapping_sub(1);
        }
    }
    // six bits left is one symbol past a whole number of bytes
    if bits >= 6 {
        return Err(DecodeError::Length);
    }
    Ok(written)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn enc(src: &[u8]) -> String {
        let mut out = vec![0; encoded_len(src.len()).unwrap()];
        let n = encode(src, &mut out).unwrap();
        assert_eq!(n, out.len());
        String::from_utf8(out).unwrap()
    }

    #[test]
    fn rfc_4648_vectors() {
        for (src, want) in [
            ("", ""),
            ("f", "Zg=="),
            ("fo", "Zm8="),
            ("foo", "Zm9v"),
            ("foob", "Zm9vYg=="),
            ("fooba", "Zm9vYmE="),
            ("foobar", "Zm9vYmFy"),
        ] {
            assert_eq!(enc(src.as_bytes()), want);
        }
    }

    fn dec(src: &[u8], alphabet: Alphabet) -> Result<Vec<u8>, DecodeError> {
        let mut out = vec![0; src.len()];
        let n = decode(src, &mut out, alphabet)?;
        out.truncate(n);
        Ok(out)
    }

    #[test]
    fn rfc_4648_vectors_decode_with_and_without_padding() {
        for (want, src) in [
            ("", ""),
            ("f", "Zg=="),
            ("fo", "Zm8="),
            ("foo", "Zm9v"),
            ("foob", "Zm9vYg=="),
            ("fooba", "Zm9vYmE="),
            ("foobar", "Zm9vYmFy"),
        ] {
            assert_eq!(
                dec(src.as_bytes(), Alphabet::Standard).unwrap(),
                want.as_bytes()
            );
            let bare = src.trim_end_matches('=');
            assert_eq!(
                dec(bare.as_bytes(), Alphabet::Standard).unwrap(),
                want.as_bytes()
            );
        }
    }

    #[test]
    fn every_byte_round_trips_through_either_alphabet() {
        let all: Vec<u8> = (0..=255).collect();
        let s = enc(&all);
        assert_eq!(dec(s.as_bytes(), Alphabet::Standard).unwrap(), all);
        let url: Vec<u8> = s
            .bytes()
            .map(|c| match c {
                b'+' => b'-',
                b'/' => b'_',
                c => c,
            })
            .collect();
        assert_eq!(dec(&url, Alphabet::Url).unwrap(), all);
        // each alphabet refuses the other's two symbols
        assert_eq!(
            dec(&url, Alphabet::Standard),
            Err(DecodeError::Symbol(b'-'))
        );
        assert_eq!(
            dec(s.as_bytes(), Alphabet::Url),
            Err(DecodeError::Symbol(b'+'))
        );
    }

    #[test]
    fn the_http2_settings_of_the_h2c_transcript() {
        // MAX_CONCURRENT_STREAMS (3) = 100, as C's h2c-upgrade transcript
        // sends it, base64url without padding
        assert_eq!(
            dec(b"AAMAAABk", Alphabet::Url).unwrap(),
            [0, 3, 0, 0, 0, 100]
        );
    }

    #[test]
    fn faults_are_refused() {
        assert_eq!(
            dec(b"Zg=x", Alphabet::Standard),
            Err(DecodeError::Symbol(b'x'))
        );
        assert_eq!(dec(b"Z", Alphabet::Standard), Err(DecodeError::Length));
        assert_eq!(dec(b"Zm9vY", Alphabet::Standard), Err(DecodeError::Length));
        assert_eq!(
            dec(b"Zm 9v", Alphabet::Standard),
            Err(DecodeError::Symbol(b' '))
        );
        let mut out = [0; 2];
        assert_eq!(
            decode(b"Zm9v", &mut out, Alphabet::Standard),
            Err(DecodeError::BufferTooSmall)
        );
        assert_eq!(out, *b"fo");
    }

    #[test]
    fn every_symbol_and_the_high_bits() {
        // 0x00..=0xff covers every sextet value in every position
        let all: Vec<u8> = (0..=255).collect();
        let s = enc(&all);
        for c in ALPHABET {
            assert!(s.as_bytes().contains(c));
        }
        assert!(s.starts_with("AAECAwQF"));
        assert!(s.ends_with("+/w=="));
    }

    #[test]
    fn a_short_buffer_is_refused_untouched() {
        let mut out = [b'x'; 7];
        assert_eq!(encode(b"foob", &mut out), Err(BufferTooSmall));
        assert_eq!(out, [b'x'; 7]);
    }

    #[test]
    fn the_ws_accept_of_rfc_6455() {
        // RFC 6455 1.3: base64(SHA-1(key + GUID))
        let mut h = crate::sha1::Sha1::new();
        h.update(b"dGhlIHNhbXBsZSBub25jZQ==");
        h.update(b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11");
        assert_eq!(enc(&h.finish()), "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=");
    }

    #[cfg(feature = "replay")]
    #[test]
    fn the_ws_client_transcripts_key() {
        // C's ws-client transcript: the key its client sends, drawn as the
        // first 16 bytes of lws' random seeded with 1
        use crate::random::{Random, SeededRandom};
        let mut key = [0; 16];
        SeededRandom::new(1).fill(&mut key).unwrap();
        assert_eq!(enc(&key), "OvomtQpKCWUnZW7tMR6Gqw==");
    }
}
