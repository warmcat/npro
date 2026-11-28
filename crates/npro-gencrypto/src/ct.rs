//! Comparing without saying where two things differ.

use core::hint::black_box;

/// Whether `a` and `b` are the same bytes, in time that depends on
/// their lengths alone: C's `lws_timingsafe_bcmp()`.
///
/// A tag or a signature compared a byte at a time, stopping at the first
/// difference, tells whoever is forging it how far they have got.  Two
/// of different lengths are not the same, and that much is told.
///
/// ```
/// use npro_gencrypto::ct;
///
/// assert!(ct::eq(b"same", b"same"));
/// assert!(!ct::eq(b"same", b"sane"));
/// assert!(!ct::eq(b"same", b"sam"));
/// ```
#[must_use]
pub fn eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut differ = 0u8;
    for (x, y) in a.iter().zip(b) {
        // black_box: so the compiler does not turn the fold back into a
        // loop that leaves at the first difference
        differ = black_box(differ | (x ^ y));
    }
    black_box(differ) == 0
}
