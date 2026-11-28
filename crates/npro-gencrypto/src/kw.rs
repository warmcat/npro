//! AES key wrap (RFC 3394) over a backend's ECB.
//!
//! Key wrap is a short construction over the block cipher: six passes
//! over the key's 8 byte blocks, each block encrypted together with a
//! running 8 byte register that ends as the integrity check.  Not every
//! library has it at every key size (aws-lc-rs has no 192, `BoringSSL` in
//! C has none), and every one has the block cipher, so it is written
//! here once and is [`crate::Aes`]'s default.
//!
//! A backend whose library has key wrap at some key sizes answers those
//! with its library and the rest with these.

use zeroize::{Zeroize, Zeroizing};

use crate::alg::{AesMode, Direction};
use crate::ct;
use crate::error::Error;
use crate::traits::Aes;

/// The register's first value, and what it must end as (RFC 3394
/// 2.2.3.1).
const IV: [u8; 8] = [0xa6; 8];

/// The bytes of a block of key, and of the register.
const HALF: usize = 8;

/// One step: the register and a block of key through the cipher
/// together, the register then marked with the step's number.
fn step<A: Aes>(
    a: &A,
    direction: Direction,
    kek: &[u8],
    register: &mut [u8; HALF],
    block: &mut [u8],
    t: u64,
) -> Result<(), Error> {
    let mut b = Zeroizing::new([0u8; 16]);
    // an array of 16 splits at 8
    let (hi, lo) = b.split_at_mut(HALF);
    hi.copy_from_slice(register);
    lo.copy_from_slice(block);
    match direction {
        Direction::Encrypt => {}
        Direction::Decrypt => xor(hi, t),
    }
    a.aes(AesMode::Ecb, direction, kek, &[], b.as_mut_slice())?;
    let (marked, key) = b.split_at_mut(HALF);
    match direction {
        Direction::Encrypt => xor(marked, t),
        Direction::Decrypt => {}
    }
    register.copy_from_slice(marked);
    block.copy_from_slice(key);
    Ok(())
}

/// `register ^= t`, `t` big-endian.
fn xor(register: &mut [u8], t: u64) {
    for (r, b) in register.iter_mut().zip(t.to_be_bytes()) {
        *r ^= b;
    }
}

/// The bytes a key of `len` wraps to, if it can be wrapped: whole
/// blocks, two at least.
fn wrapped_len(len: usize) -> Result<usize, Error> {
    if len % HALF != 0 || len < HALF.saturating_mul(2) {
        return Err(Error::Length);
    }
    len.checked_add(HALF).ok_or(Error::Length)
}

/// Wraps `key` with `kek` into the front of `out`, through `a`'s ECB:
/// what [`Aes::aes_kw_wrap`] does unless a backend replaces it, and says
/// the same of its errors.
///
/// ```
/// use npro_gencrypto::{AesKey, AesMode, Error, NoCrypto, Op, kw};
///
/// let mut out = [0u8; 24];
/// // whole 8 byte blocks, two at least
/// assert_eq!(kw::wrap(&NoCrypto, &[0; 16], &[0; 15], &mut out), Err(Error::Length));
/// // and a block cipher to do it with
/// assert_eq!(
///     kw::wrap(&NoCrypto, &[0; 16], &[0; 16], &mut out),
///     Err(Error::Unsupported(Op::Aes(AesMode::Ecb, AesKey::K128)))
/// );
/// ```
///
/// # Errors
///
/// As [`Aes::aes_kw_wrap`].
pub fn wrap<A: Aes>(a: &A, kek: &[u8], key: &[u8], out: &mut [u8]) -> Result<usize, Error> {
    let total = wrapped_len(key.len())?;
    let out = out.get_mut(..total).ok_or(Error::BufferTooSmall)?;
    let (check, blocks) = out
        .split_at_mut_checked(HALF)
        .ok_or(Error::BufferTooSmall)?;
    blocks.copy_from_slice(key);
    let mut register = Zeroizing::new(IV);
    let mut t = 0u64;
    for _ in 0..6 {
        for block in blocks.chunks_exact_mut(HALF) {
            t = t.saturating_add(1);
            if let Err(e) = step(a, Direction::Encrypt, kek, &mut register, block, t) {
                // what is there is the key, part wrapped
                blocks.zeroize();
                return Err(e);
            }
        }
    }
    check.copy_from_slice(register.as_slice());
    Ok(total)
}

/// Unwraps `wrapped` with `kek` into the front of `out`, through `a`'s
/// ECB: what [`Aes::aes_kw_unwrap`] does unless a backend replaces it,
/// and says the same of its errors.
///
/// ```
/// use npro_gencrypto::{Error, NoCrypto, kw};
///
/// let mut out = [0u8; 16];
/// // 8 bytes more than a key that could have been wrapped
/// assert_eq!(kw::unwrap(&NoCrypto, &[0; 16], &[0; 16], &mut out), Err(Error::Length));
/// ```
///
/// # Errors
///
/// As [`Aes::aes_kw_unwrap`].
pub fn unwrap<A: Aes>(a: &A, kek: &[u8], wrapped: &[u8], out: &mut [u8]) -> Result<usize, Error> {
    let len = wrapped.len().checked_sub(HALF).ok_or(Error::Length)?;
    if wrapped_len(len)? != wrapped.len() {
        return Err(Error::Length);
    }
    let (check, body) = wrapped.split_at_checked(HALF).ok_or(Error::Length)?;
    let blocks = out.get_mut(..len).ok_or(Error::BufferTooSmall)?;
    blocks.copy_from_slice(body);
    let mut register = Zeroizing::new(IV);
    register.copy_from_slice(check);
    let count = u64::try_from(len / HALF).map_err(|_| Error::Length)?;
    let mut t = count.saturating_mul(6);
    let mut worked = Ok(());
    'passes: for _ in 0..6 {
        for block in blocks.chunks_exact_mut(HALF).rev() {
            worked = step(a, Direction::Decrypt, kek, &mut register, block, t);
            if worked.is_err() {
                break 'passes;
            }
            t = t.saturating_sub(1);
        }
    }
    if worked.is_ok() && !ct::eq(register.as_slice(), &IV) {
        worked = Err(Error::Failed);
    }
    if worked.is_err() {
        // not the key: nothing of what it came to is left
        blocks.zeroize();
    }
    worked.map(|()| len)
}
