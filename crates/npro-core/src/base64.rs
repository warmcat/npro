//! Base64 (RFC 4648): encoding with the standard alphabet and padding, for
//! the ws handshake's `Sec-WebSocket-Key` and `Sec-WebSocket-Accept`, and
//! decoding with either alphabet, for h2's `HTTP2-Settings`, which is
//! base64url without padding (RFC 9113 3.2.1).  [`url`] is base64url as
//! JOSE has it, both ways and strictly.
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
    /// The bits of the last symbol that make no byte are not zero:
    /// another spelling of the same bytes, which [`url::decode`] refuses.
    Trailing,
}

impl core::fmt::Display for DecodeError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Symbol(b) => write!(f, "byte {b:#04x} is not a base64 symbol"),
            Self::Length => f.write_str("a base64 symbol is left over"),
            Self::BufferTooSmall => f.write_str("buffer too small for the base64 decoding"),
            Self::Trailing => f.write_str("the last base64 symbol has bits set that make no byte"),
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

/// base64url with no padding (RFC 4648 5, as RFC 7515 2 has it): what
/// JOSE writes keys, signatures and everything else in.
///
/// Stricter than [`decode`], since what is decoded here is
/// compared, hashed and signed over: only the alphabet's symbols, no
/// padding, and exactly one spelling for each string of bytes, so that
/// two tokens that decode alike are the same token.
///
/// A key's secret parts go through here, so neither way looks a symbol
/// up in a table by its value, or branches on one: what the time taken
/// says is the length, and whether a decoding was refused.
pub mod url {
    use super::{BufferTooSmall, DecodeError};

    /// The length of the encoding of `n` bytes, or `None` if it would not
    /// fit a `usize`.
    ///
    /// ```
    /// use npro_core::base64::url;
    ///
    /// assert_eq!(url::encoded_len(32), Some(43));
    /// assert_eq!(url::encoded_len(0), Some(0));
    /// ```
    #[must_use]
    pub const fn encoded_len(n: usize) -> Option<usize> {
        match n.checked_mul(4) {
            Some(quads) => Some(quads.div_ceil(3)),
            None => None,
        }
    }

    /// The bytes `n` symbols decode to, or `None` if no bytes encode to
    /// `n` symbols: one left over after the last group of four.
    ///
    /// ```
    /// use npro_core::base64::url;
    ///
    /// assert_eq!(url::decoded_len(43), Some(32));
    /// assert_eq!(url::decoded_len(5), None);
    /// ```
    #[must_use]
    pub const fn decoded_len(n: usize) -> Option<usize> {
        let whole = (n / 4).saturating_mul(3);
        match n % 4 {
            0 => Some(whole),
            2 => Some(whole.saturating_add(1)),
            3 => Some(whole.saturating_add(2)),
            _ => None,
        }
    }

    /// The symbol for the low six bits of `v`: `A` to `Z`, `a` to `z`,
    /// `0` to `9`, `-`, `_`.
    fn symbol(v: u8) -> u8 {
        let v = i16::from(v & 0x3f);
        // `by`, if `v` is past `last`: the runs of the alphabet are not
        // next to each other in ASCII, and each step is the gap
        let past = |last: i16, by: i16| (last.wrapping_sub(v) >> 8u8) & by;
        let c = v
            .wrapping_add(i16::from(b'A'))
            .wrapping_add(past(25, 6))
            .wrapping_sub(past(51, 75))
            .wrapping_sub(past(61, 13))
            .wrapping_add(past(62, 49));
        let [low, _] = c.to_le_bytes();
        low
    }

    /// The value of symbol `c`, or something negative if it is none.
    fn value(c: u8) -> i16 {
        let c = i16::from(c);
        // all ones if `c` is from `lo` to `hi`, else zero
        let within = |lo: u8, hi: u8| {
            (i16::from(lo).wrapping_sub(1).wrapping_sub(c)
                & c.wrapping_sub(i16::from(hi)).wrapping_sub(1))
                >> 8u8
        };
        // one more than the value, so that no symbol comes to zero
        let more = (within(b'A', b'Z') & c.wrapping_sub(i16::from(b'A')).wrapping_add(1))
            | (within(b'a', b'z') & c.wrapping_sub(i16::from(b'a')).wrapping_add(27))
            | (within(b'0', b'9') & c.wrapping_sub(i16::from(b'0')).wrapping_add(53))
            | (within(b'-', b'-') & 63)
            | (within(b'_', b'_') & 64);
        more.wrapping_sub(1)
    }

    /// Encodes `src` into the start of `dst`, returning how many bytes of
    /// `dst` it used.
    ///
    /// ```
    /// use npro_core::base64::url;
    ///
    /// // RFC 7515 appendix C
    /// let mut out = [0; 8];
    /// let n = url::encode(&[3, 236, 255, 224, 193], &mut out)?;
    /// assert_eq!(&out[..n], b"A-z_4ME");
    /// # Ok::<(), npro_core::base64::BufferTooSmall>(())
    /// ```
    ///
    /// # Errors
    ///
    /// [`BufferTooSmall`] if `dst` is shorter than [`encoded_len`] of
    /// `src`; nothing is written then.
    pub fn encode(src: &[u8], dst: &mut [u8]) -> Result<usize, BufferTooSmall> {
        let len = encoded_len(src.len()).ok_or(BufferTooSmall)?;
        let out = dst.get_mut(..len).ok_or(BufferTooSmall)?;
        for (o, i) in out.chunks_mut(4).zip(src.chunks(3)) {
            let (b0, b1, b2) = match *i {
                [a, b, c] => (a, b, c),
                [a, b] => (a, b, 0),
                [a] => (a, 0, 0),
                _ => (0, 0, 0),
            };
            let sextets = [b0 >> 2, (b0 << 4 | b1 >> 4), (b1 << 2 | b2 >> 6), b2];
            // a last group short of three bytes is short of four symbols
            for (d, s) in o.iter_mut().zip(sextets) {
                *d = symbol(s);
            }
        }
        Ok(len)
    }

    /// Decodes `src` into the start of `dst`, returning how many bytes of
    /// `dst` it used: [`decoded_len`] of `src`.
    ///
    /// ```
    /// use npro_core::base64::{DecodeError, url};
    ///
    /// let mut out = [0; 8];
    /// let n = url::decode(b"A-z_4ME", &mut out)?;
    /// assert_eq!(&out[..n], [3, 236, 255, 224, 193]);
    ///
    /// // padding is not base64url's, nor is the other alphabet
    /// assert_eq!(url::decode(b"Zg==", &mut out), Err(DecodeError::Symbol(b'=')));
    /// assert_eq!(url::decode(b"A+z/", &mut out), Err(DecodeError::Symbol(b'+')));
    /// // "Zg" is `f`; "Zh" would be too, and is refused
    /// assert_eq!(url::decode(b"Zh", &mut out), Err(DecodeError::Trailing));
    /// # Ok::<(), DecodeError>(())
    /// ```
    ///
    /// # Errors
    ///
    /// [`DecodeError`]: a byte that is no symbol, padding among them; a
    /// lone symbol at the end; bits set in the last symbol that make no
    /// byte; or `dst` too short, when nothing is written.  After any
    /// other error `dst` may hold part of a decoding.
    pub fn decode(src: &[u8], dst: &mut [u8]) -> Result<usize, DecodeError> {
        let len = decoded_len(src.len()).ok_or(DecodeError::Length)?;
        let out = dst.get_mut(..len).ok_or(DecodeError::BufferTooSmall)?;
        for (group, bytes) in src.chunks(4).zip(out.chunks_mut(3)) {
            let mut acc: u32 = 0;
            for &c in group {
                let v = u32::try_from(value(c)).map_err(|_| DecodeError::Symbol(c))?;
                acc = (acc << 6u8) | v;
            }
            // a last group of two or three symbols: as if zeros followed
            for _ in group.len()..4 {
                acc <<= 6u8;
            }
            let [_, b0, b1, b2] = acc.to_be_bytes();
            let mut decoded = [b0, b1, b2].into_iter();
            for (to, from) in bytes.iter_mut().zip(decoded.by_ref()) {
                *to = from;
            }
            // and what is left of them made no byte
            if decoded.any(|spare| spare != 0) {
                return Err(DecodeError::Trailing);
            }
        }
        Ok(len)
    }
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

    fn url_enc(src: &[u8]) -> String {
        let mut out = vec![0; url::encoded_len(src.len()).unwrap()];
        assert_eq!(url::encode(src, &mut out), Ok(out.len()));
        String::from_utf8(out).unwrap()
    }

    fn url_dec(src: &[u8]) -> Result<Vec<u8>, DecodeError> {
        let mut out = vec![0xee; src.len()];
        let n = url::decode(src, &mut out)?;
        // the length it says is the one `decoded_len` promises
        if Some(n) != url::decoded_len(src.len()) {
            return Err(DecodeError::Length);
        }
        out.truncate(n);
        Ok(out)
    }

    #[test]
    fn url_is_rfc_4648s_vectors_without_their_padding() {
        for (src, want) in [
            ("", ""),
            ("f", "Zg"),
            ("fo", "Zm8"),
            ("foo", "Zm9v"),
            ("foob", "Zm9vYg"),
            ("fooba", "Zm9vYmE"),
            ("foobar", "Zm9vYmFy"),
        ] {
            assert_eq!(url_enc(src.as_bytes()), want);
            assert_eq!(url_dec(want.as_bytes()).unwrap(), src.as_bytes());
        }
        // RFC 7515 appendix C, which has both of the url alphabet's own
        assert_eq!(url_enc(&[3, 236, 255, 224, 193]), "A-z_4ME");
        // and RFC 7515 A.1's protected header
        assert_eq!(
            url_enc(b"{\"typ\":\"JWT\",\r\n \"alg\":\"HS256\"}"),
            "eyJ0eXAiOiJKV1QiLA0KICJhbGciOiJIUzI1NiJ9"
        );
    }

    #[test]
    fn url_writes_and_reads_every_symbol_as_the_alphabet_has_it() {
        let mut alphabet = *ALPHABET;
        alphabet[62] = b'-';
        alphabet[63] = b'_';
        for (v, want) in (0u8..64).zip(alphabet) {
            // the sextet alone in the top of a byte: its symbol comes first
            assert_eq!(url_enc(&[v << 2]).as_bytes()[0], want, "{v}");
        }
        // and read back: every byte that is a symbol, and no other
        for c in 0..=255u8 {
            let at = alphabet.iter().position(|a| *a == c);
            match url_dec(&[c, b'A', b'A', b'A']) {
                Ok(bytes) => assert_eq!(Some(usize::from(bytes[0] >> 2)), at, "{c}"),
                Err(e) => {
                    assert_eq!(e, DecodeError::Symbol(c));
                    assert_eq!(at, None, "{c}");
                }
            }
        }
    }

    #[test]
    fn url_round_trips_every_length_and_byte() {
        let all: Vec<u8> = (0..=255).collect();
        for len in 0..all.len() {
            let text = url_enc(&all[..len]);
            assert_eq!(url_dec(text.as_bytes()).unwrap(), all[..len], "{len}");
            assert!(!text.contains(['=', '+', '/']));
        }
    }

    #[test]
    fn url_has_one_spelling_for_each_string_of_bytes() {
        // the last symbol of a short group carries 2 or 4 bits that make
        // no byte: every value of them but zero is refused
        let symbols = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
        for (n, last) in symbols.iter().enumerate() {
            let two = url_dec(&[b'Z', *last]);
            assert_eq!(two.is_ok(), n % 16 == 0, "{n}");
            let three = url_dec(&[b'Z', b'm', *last]);
            assert_eq!(three.is_ok(), n % 4 == 0, "{n}");
            if n % 4 != 0 {
                assert_eq!(three, Err(DecodeError::Trailing));
            }
        }
    }

    #[test]
    fn url_refuses_what_jose_does_not_write() {
        for (src, why) in [
            (&b"Zg=="[..], DecodeError::Symbol(b'=')),
            (b"Zm8=", DecodeError::Symbol(b'=')),
            (b"Zm9v=", DecodeError::Length),
            (b"A+z_", DecodeError::Symbol(b'+')),
            (b"A-z/", DecodeError::Symbol(b'/')),
            (b"Zm 9", DecodeError::Symbol(b' ')),
            (b"Zm9v\n", DecodeError::Length),
            (b"Zm9vYg\r\n", DecodeError::Symbol(b'\r')),
            (b"Z", DecodeError::Length),
            (b"Zm9vY", DecodeError::Length),
            (b"Zm\0v", DecodeError::Symbol(0)),
            (b"Zm\xffv", DecodeError::Symbol(0xff)),
        ] {
            assert_eq!(url_dec(src), Err(why), "{src:?}");
        }
    }

    #[test]
    fn url_refuses_a_short_buffer_untouched() {
        let mut out = [b'x'; 5];
        assert_eq!(url::encode(b"foob", &mut out), Err(BufferTooSmall));
        assert_eq!(out, [b'x'; 5]);
        let mut short = [b'x'; 3];
        assert_eq!(
            url::decode(b"Zm9vYg", &mut short),
            Err(DecodeError::BufferTooSmall)
        );
        assert_eq!(short, [b'x'; 3]);
        // and uses no more than it says
        let mut room = [b'x'; 8];
        assert_eq!(url::encode(b"foob", &mut room), Ok(6));
        assert_eq!(&room, b"Zm9vYgxx");
        assert_eq!(url::decode(b"Zm9vYg", &mut room), Ok(4));
        assert_eq!(&room, b"foobYgxx");
    }

    #[test]
    fn url_lengths_are_what_is_written_or_none() {
        assert_eq!(url::encoded_len(usize::MAX), None);
        for n in 0..40 {
            let len = url::encoded_len(n).unwrap();
            assert_eq!(url::decoded_len(len), Some(n));
            assert_eq!(url_enc(&vec![0xa5; n]).len(), len);
        }
        for n in [1, 5, 9, 41] {
            assert_eq!(url::decoded_len(n), None);
        }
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
