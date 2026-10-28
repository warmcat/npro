//! Huffman decoding for hpack (RFC 7541 5.2, the code of Appendix B).
//!
//! The code is a complete prefix code over 256 byte values and EOS, so a
//! decoding trie of 256 internal nodes takes one bit at a time, and a
//! string may end at any byte of the input: a [`Decoder`] keeps where it
//! is between calls.  C generates its `huftable.h` from the same table
//! (`minihuf.c`) and walks it the same way; here the trie is built from
//! the table when the crate is compiled.
//!
//! There is no encoder: C never sends Huffman-coded strings, and the
//! transcripts pin that.
//!
//! Two errors, both a `COMPRESSION_ERROR` for the connection in C: a
//! string that decodes EOS, which RFC 7541 5.2 forbids, and padding at
//! the end that is longer than seven bits or not all ones.

/// The code of RFC 7541 Appendix B: for each symbol, 0 to 255 and then
/// EOS, its code and the code's length in bits.
const CODES: [(u32, u8); 257] = [
    (0x1ff8, 13),
    (0x007f_ffd8, 23),
    (0x0fff_ffe2, 28),
    (0x0fff_ffe3, 28),
    (0x0fff_ffe4, 28),
    (0x0fff_ffe5, 28),
    (0x0fff_ffe6, 28),
    (0x0fff_ffe7, 28),
    (0x0fff_ffe8, 28),
    (0x00ff_ffea, 24),
    (0x3fff_fffc, 30),
    (0x0fff_ffe9, 28),
    (0x0fff_ffea, 28),
    (0x3fff_fffd, 30),
    (0x0fff_ffeb, 28),
    (0x0fff_ffec, 28),
    (0x0fff_ffed, 28),
    (0x0fff_ffee, 28),
    (0x0fff_ffef, 28),
    (0x0fff_fff0, 28),
    (0x0fff_fff1, 28),
    (0x0fff_fff2, 28),
    (0x3fff_fffe, 30),
    (0x0fff_fff3, 28),
    (0x0fff_fff4, 28),
    (0x0fff_fff5, 28),
    (0x0fff_fff6, 28),
    (0x0fff_fff7, 28),
    (0x0fff_fff8, 28),
    (0x0fff_fff9, 28),
    (0x0fff_fffa, 28),
    (0x0fff_fffb, 28),
    (0x14, 6),
    (0x3f8, 10),
    (0x3f9, 10),
    (0xffa, 12),
    (0x1ff9, 13),
    (0x15, 6),
    (0xf8, 8),
    (0x7fa, 11),
    (0x3fa, 10),
    (0x3fb, 10),
    (0xf9, 8),
    (0x7fb, 11),
    (0xfa, 8),
    (0x16, 6),
    (0x17, 6),
    (0x18, 6),
    (0x0, 5),
    (0x1, 5),
    (0x2, 5),
    (0x19, 6),
    (0x1a, 6),
    (0x1b, 6),
    (0x1c, 6),
    (0x1d, 6),
    (0x1e, 6),
    (0x1f, 6),
    (0x5c, 7),
    (0xfb, 8),
    (0x7ffc, 15),
    (0x20, 6),
    (0xffb, 12),
    (0x3fc, 10),
    (0x1ffa, 13),
    (0x21, 6),
    (0x5d, 7),
    (0x5e, 7),
    (0x5f, 7),
    (0x60, 7),
    (0x61, 7),
    (0x62, 7),
    (0x63, 7),
    (0x64, 7),
    (0x65, 7),
    (0x66, 7),
    (0x67, 7),
    (0x68, 7),
    (0x69, 7),
    (0x6a, 7),
    (0x6b, 7),
    (0x6c, 7),
    (0x6d, 7),
    (0x6e, 7),
    (0x6f, 7),
    (0x70, 7),
    (0x71, 7),
    (0x72, 7),
    (0xfc, 8),
    (0x73, 7),
    (0xfd, 8),
    (0x1ffb, 13),
    (0x0007_fff0, 19),
    (0x1ffc, 13),
    (0x3ffc, 14),
    (0x22, 6),
    (0x7ffd, 15),
    (0x3, 5),
    (0x23, 6),
    (0x4, 5),
    (0x24, 6),
    (0x5, 5),
    (0x25, 6),
    (0x26, 6),
    (0x27, 6),
    (0x6, 5),
    (0x74, 7),
    (0x75, 7),
    (0x28, 6),
    (0x29, 6),
    (0x2a, 6),
    (0x7, 5),
    (0x2b, 6),
    (0x76, 7),
    (0x2c, 6),
    (0x8, 5),
    (0x9, 5),
    (0x2d, 6),
    (0x77, 7),
    (0x78, 7),
    (0x79, 7),
    (0x7a, 7),
    (0x7b, 7),
    (0x7ffe, 15),
    (0x7fc, 11),
    (0x3ffd, 14),
    (0x1ffd, 13),
    (0x0fff_fffc, 28),
    (0x000f_ffe6, 20),
    (0x003f_ffd2, 22),
    (0x000f_ffe7, 20),
    (0x000f_ffe8, 20),
    (0x003f_ffd3, 22),
    (0x003f_ffd4, 22),
    (0x003f_ffd5, 22),
    (0x007f_ffd9, 23),
    (0x003f_ffd6, 22),
    (0x007f_ffda, 23),
    (0x007f_ffdb, 23),
    (0x007f_ffdc, 23),
    (0x007f_ffdd, 23),
    (0x007f_ffde, 23),
    (0x00ff_ffeb, 24),
    (0x007f_ffdf, 23),
    (0x00ff_ffec, 24),
    (0x00ff_ffed, 24),
    (0x003f_ffd7, 22),
    (0x007f_ffe0, 23),
    (0x00ff_ffee, 24),
    (0x007f_ffe1, 23),
    (0x007f_ffe2, 23),
    (0x007f_ffe3, 23),
    (0x007f_ffe4, 23),
    (0x001f_ffdc, 21),
    (0x003f_ffd8, 22),
    (0x007f_ffe5, 23),
    (0x003f_ffd9, 22),
    (0x007f_ffe6, 23),
    (0x007f_ffe7, 23),
    (0x00ff_ffef, 24),
    (0x003f_ffda, 22),
    (0x001f_ffdd, 21),
    (0x000f_ffe9, 20),
    (0x003f_ffdb, 22),
    (0x003f_ffdc, 22),
    (0x007f_ffe8, 23),
    (0x007f_ffe9, 23),
    (0x001f_ffde, 21),
    (0x007f_ffea, 23),
    (0x003f_ffdd, 22),
    (0x003f_ffde, 22),
    (0x00ff_fff0, 24),
    (0x001f_ffdf, 21),
    (0x003f_ffdf, 22),
    (0x007f_ffeb, 23),
    (0x007f_ffec, 23),
    (0x001f_ffe0, 21),
    (0x001f_ffe1, 21),
    (0x003f_ffe0, 22),
    (0x001f_ffe2, 21),
    (0x007f_ffed, 23),
    (0x003f_ffe1, 22),
    (0x007f_ffee, 23),
    (0x007f_ffef, 23),
    (0x000f_ffea, 20),
    (0x003f_ffe2, 22),
    (0x003f_ffe3, 22),
    (0x003f_ffe4, 22),
    (0x007f_fff0, 23),
    (0x003f_ffe5, 22),
    (0x003f_ffe6, 22),
    (0x007f_fff1, 23),
    (0x03ff_ffe0, 26),
    (0x03ff_ffe1, 26),
    (0x000f_ffeb, 20),
    (0x0007_fff1, 19),
    (0x003f_ffe7, 22),
    (0x007f_fff2, 23),
    (0x003f_ffe8, 22),
    (0x01ff_ffec, 25),
    (0x03ff_ffe2, 26),
    (0x03ff_ffe3, 26),
    (0x03ff_ffe4, 26),
    (0x07ff_ffde, 27),
    (0x07ff_ffdf, 27),
    (0x03ff_ffe5, 26),
    (0x00ff_fff1, 24),
    (0x01ff_ffed, 25),
    (0x0007_fff2, 19),
    (0x001f_ffe3, 21),
    (0x03ff_ffe6, 26),
    (0x07ff_ffe0, 27),
    (0x07ff_ffe1, 27),
    (0x03ff_ffe7, 26),
    (0x07ff_ffe2, 27),
    (0x00ff_fff2, 24),
    (0x001f_ffe4, 21),
    (0x001f_ffe5, 21),
    (0x03ff_ffe8, 26),
    (0x03ff_ffe9, 26),
    (0x0fff_fffd, 28),
    (0x07ff_ffe3, 27),
    (0x07ff_ffe4, 27),
    (0x07ff_ffe5, 27),
    (0x000f_ffec, 20),
    (0x00ff_fff3, 24),
    (0x000f_ffed, 20),
    (0x001f_ffe6, 21),
    (0x003f_ffe9, 22),
    (0x001f_ffe7, 21),
    (0x001f_ffe8, 21),
    (0x007f_fff3, 23),
    (0x003f_ffea, 22),
    (0x003f_ffeb, 22),
    (0x01ff_ffee, 25),
    (0x01ff_ffef, 25),
    (0x00ff_fff4, 24),
    (0x00ff_fff5, 24),
    (0x03ff_ffea, 26),
    (0x007f_fff4, 23),
    (0x03ff_ffeb, 26),
    (0x07ff_ffe6, 27),
    (0x03ff_ffec, 26),
    (0x03ff_ffed, 26),
    (0x07ff_ffe7, 27),
    (0x07ff_ffe8, 27),
    (0x07ff_ffe9, 27),
    (0x07ff_ffea, 27),
    (0x07ff_ffeb, 27),
    (0x0fff_fffe, 28),
    (0x07ff_ffec, 27),
    (0x07ff_ffed, 27),
    (0x07ff_ffee, 27),
    (0x07ff_ffef, 27),
    (0x07ff_fff0, 27),
    (0x03ff_ffee, 26),
    (0x3fff_ffff, 30),
];

/// EOS, the 257th symbol.
const EOS: u16 = 256;

/// The internal nodes of the trie: a complete binary code over 257
/// leaves has 256 of them.
const NODES: usize = 256;

/// A child entry naming a leaf rather than a node: the symbol is in the
/// low bits.
const LEAF: u16 = 0x8000;

/// The decoding trie, built from [`CODES`] when the crate is compiled.
/// Entry `[n][b]` is where bit `b` leads from node `n`: another node's
/// index, or [`LEAF`] with the symbol.
const TRIE: [[u16; 2]; NODES] = build();

#[expect(
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::as_conversions,
    clippy::cast_possible_truncation,
    reason = "evaluated when the crate is compiled, over a fixed table: an index out of range or an overflow fails the build, never a run, and every value cast is below 257"
)]
const fn build() -> [[u16; 2]; NODES] {
    let mut nodes = [[0u16; 2]; NODES];
    // node 0 is the root
    let mut used = 1usize;
    let mut sym = 0usize;
    while sym < CODES.len() {
        let (code, len) = CODES[sym];
        let mut node = 0usize;
        let mut i = len;
        while i > 0 {
            i -= 1;
            let bit = ((code >> i) & 1) as usize;
            if i == 0 {
                nodes[node][bit] = LEAF | sym as u16;
            } else {
                if nodes[node][bit] == 0 {
                    nodes[node][bit] = used as u16;
                    used += 1;
                }
                node = nodes[node][bit] as usize;
            }
        }
        sym += 1;
    }
    nodes
}

/// Why a string is refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    /// The string decodes EOS, which a string must not contain (RFC 7541
    /// 5.2).
    Eos,
    /// The bits after the last symbol are more than seven, or not all
    /// ones (RFC 7541 5.2).
    Padding,
}

impl core::fmt::Display for Error {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Eos => f.write_str("huffman EOS in a string"),
            Self::Padding => f.write_str("huffman padding longer than 7 bits or not all ones"),
        }
    }
}

impl core::error::Error for Error {}

/// A string being decoded, a byte of input at a time.
///
/// ```
/// use npro_h2::huffman::Decoder;
///
/// // RFC 7541 C.4.1: the :authority of the first request
/// let input = [0xf1, 0xe3, 0xc2, 0xe5, 0xf2, 0x3a, 0x6b, 0xa0, 0xab, 0x90, 0xf4, 0xff];
/// let mut d = Decoder::new();
/// let mut out = Vec::new();
/// for b in input {
///     out.extend(d.feed(b)?);
/// }
/// d.finish()?;
/// assert_eq!(out, b"www.example.com");
/// # Ok::<(), npro_h2::huffman::Error>(())
/// ```
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Decoder {
    /// The node the next bit leads from.
    node: u16,
    /// Bits taken since the last symbol: C's `huff_pad`.
    pad: u8,
    /// Whether any of them was 0: C's `zero_huff_padding`.
    zero_in_pad: bool,
}

/// What one byte of input decoded to: at most two symbols, since the
/// shortest code is five bits.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Symbols {
    buf: [u8; 2],
    n: u8,
    next: u8,
}

impl Symbols {
    fn push(&mut self, s: u8) {
        if let Some(slot) = self.buf.get_mut(usize::from(self.n)) {
            *slot = s;
            self.n = self.n.saturating_add(1);
        }
    }
}

impl Iterator for Symbols {
    type Item = u8;

    fn next(&mut self) -> Option<u8> {
        if self.next >= self.n {
            return None;
        }
        let s = self.buf.get(usize::from(self.next)).copied();
        self.next = self.next.saturating_add(1);
        s
    }
}

impl Decoder {
    /// At the start of a string.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            node: 0,
            pad: 0,
            zero_in_pad: false,
        }
    }

    /// Back to the start of a string.
    pub const fn reset(&mut self) {
        *self = Self::new();
    }

    /// Takes the next byte of the string, giving the symbols it
    /// completed.
    ///
    /// # Errors
    ///
    /// [`Error::Eos`] if a symbol completed was EOS; the decoder is then
    /// not to be fed again.
    pub fn feed(&mut self, byte: u8) -> Result<Symbols, Error> {
        let mut out = Symbols::default();
        for shift in (0..8u8).rev() {
            let bit = (byte >> shift) & 1;
            let child = TRIE
                .get(usize::from(self.node))
                .and_then(|n| n.get(usize::from(bit)))
                .copied()
                .unwrap_or(LEAF | EOS);
            if child & LEAF == 0 {
                self.node = child;
                self.pad = self.pad.saturating_add(1);
                self.zero_in_pad |= bit == 0;
                continue;
            }
            let sym = child & !LEAF;
            if sym >= EOS {
                return Err(Error::Eos);
            }
            out.push(u8::try_from(sym).map_err(|_| Error::Eos)?);
            self.node = 0;
            self.pad = 0;
            self.zero_in_pad = false;
        }
        Ok(out)
    }

    /// The string's bytes are all in: checks its padding.
    ///
    /// # Errors
    ///
    /// [`Error::Padding`] if more than seven bits follow the last symbol,
    /// or any of them is 0.
    pub const fn finish(&self) -> Result<(), Error> {
        if self.pad > 7 || (self.zero_in_pad && self.pad > 0) {
            Err(Error::Padding)
        } else {
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    extern crate alloc;

    use alloc::vec::Vec;

    use super::*;

    /// A test-side encoder from the same table.
    fn encode(s: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        let mut acc: u64 = 0;
        let mut bits = 0u32;
        for &c in s {
            let (code, len) = CODES[usize::from(c)];
            acc = (acc << len) | u64::from(code);
            bits = bits.checked_add(u32::from(len)).unwrap();
            while bits >= 8 {
                bits = bits.checked_sub(8).unwrap();
                out.push(u8::try_from((acc >> bits) & 0xff).unwrap());
            }
        }
        if bits > 0 {
            // EOS's leading ones as padding
            let pad = 8u32.checked_sub(bits).unwrap();
            acc = (acc << pad) | (1u64 << pad).checked_sub(1).unwrap();
            out.push(u8::try_from(acc & 0xff).unwrap());
        }
        out
    }

    fn decode(s: &[u8]) -> Result<Vec<u8>, Error> {
        let mut d = Decoder::new();
        let mut out = Vec::new();
        for &b in s {
            out.extend(d.feed(b)?);
        }
        d.finish()?;
        Ok(out)
    }

    #[test]
    fn the_code_is_complete_and_the_trie_uses_every_node() {
        // Kraft: sum of 2^-len over the symbols is exactly 1
        let kraft: u64 = CODES
            .iter()
            .map(|&(_, l)| 1u64 << 32u32.checked_sub(u32::from(l)).unwrap())
            .sum();
        assert_eq!(kraft, 1u64 << 32);
        for (n, node) in TRIE.iter().enumerate() {
            for (b, child) in node.iter().enumerate() {
                assert_ne!(*child, 0, "node {n} bit {b} leads nowhere");
            }
        }
        // EOS is where 30 ones lead
        let mut d = Decoder::new();
        for _ in 0..3 {
            assert_eq!(d.feed(0xff), Ok(Symbols::default()));
        }
        assert_eq!(d.feed(0xff), Err(Error::Eos));
    }

    #[test]
    fn rfc_7541_appendix_c_strings() {
        for (hex, want) in [
            ("f1e3c2e5f23a6ba0ab90f4ff", &b"www.example.com"[..]),
            ("a8eb10649cbf", b"no-cache"),
            ("25a849e95ba97d7f", b"custom-key"),
            ("25a849e95bb8e8b4bf", b"custom-value"),
            ("6402", b"302"),
            ("aec3771a4b", b"private"),
            (
                "d07abe941054d444a8200595040b8166e082a62d1bff",
                b"Mon, 21 Oct 2013 20:13:21 GMT",
            ),
            (
                "9d29ad171863c78f0b97c8e9ae82ae43d3",
                b"https://www.example.com",
            ),
            ("640eff", b"307"),
            ("9bd9ab", b"gzip"),
            (
                "94e7821dd7f2e6c7b335dfdfcd5b3960d5af27087f3672c1ab270fb5291f9587316065c003ed4ee5b1063d5007",
                b"foo=ASDJKHQKBZXOQWEOPIUAXQWEOIU; max-age=3600; version=1",
            ),
        ] {
            let bytes: Vec<u8> = (0..hex.len())
                .step_by(2)
                .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
                .collect();
            assert_eq!(decode(&bytes).unwrap(), want, "{hex}");
            assert_eq!(encode(want), bytes, "{hex}");
        }
    }

    #[test]
    fn every_byte_round_trips_alone_and_in_runs() {
        for c in 0..=255u8 {
            assert_eq!(decode(&encode(&[c])).unwrap(), [c]);
        }
        let all: Vec<u8> = (0..=255).collect();
        assert_eq!(decode(&encode(&all)).unwrap(), all);
        let mixed: Vec<u8> = (0..1000u32)
            .map(|i| u8::try_from(i.wrapping_mul(7919) % 256).unwrap())
            .collect();
        assert_eq!(decode(&encode(&mixed)).unwrap(), mixed);
        assert_eq!(decode(&[]).unwrap(), Vec::<u8>::new());
    }

    #[test]
    fn padding_is_at_most_seven_ones() {
        // 'a' is 00011: three ones of padding are fine
        assert_eq!(decode(&[0b0001_1111]).unwrap(), b"a");
        // a zero in the padding
        assert_eq!(decode(&[0b0001_1110]), Err(Error::Padding));
        assert_eq!(decode(&[0b0001_1011]), Err(Error::Padding));
        // eight ones with nothing before them: no symbol, eight bits of
        // padding
        assert_eq!(decode(&[0xff]), Err(Error::Padding));
        // a symbol cut short, its bits so far all ones but too many
        assert_eq!(decode(&[0xff, 0xff]), Err(Error::Padding));
    }

    #[test]
    fn a_decoder_resets() {
        let mut d = Decoder::new();
        assert_eq!(d.feed(0xff), Ok(Symbols::default()));
        assert_eq!(d.finish(), Err(Error::Padding));
        d.reset();
        assert_eq!(d.finish(), Ok(()));
        assert_eq!(d, Decoder::default());
    }
}
