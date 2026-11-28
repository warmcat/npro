//! Key wrap and CBC's padding over a backend's block cipher, with no
//! crypto library: the cipher here is a toy, a permutation of a block
//! that is nothing like AES and stands in its place.
//!
//! So these hold the constructions' structure: what goes through the
//! cipher, in what order, and what is refused.  The wrapped values are
//! what a second writing of RFC 3394 2.2.1 (in Python) makes over the
//! same toy.  RFC 3394's own vectors, over AES, are held to a real
//! backend, and to this construction over that backend's ECB, by
//! `npro_test::gencrypto`.

// held to clippy's rules for tests
#[cfg(test)]
mod kw {
    use npro_core as _;
    use npro_gencrypto::{Aes, AesKey, AesMode, Direction, Error, KeyError, Op, pad};
    use zeroize as _;

    /// Not AES: a block with the key over it, then passes that make each
    /// byte of itself and its neighbour, forwards and backwards, so that
    /// every byte of what comes out depends on every byte that went in,
    /// encrypting and decrypting alike.
    /// ECB, and CBC built on it.
    struct Toy;

    /// One pass over `bytes`, each made of itself and the one before.
    fn mix<'a>(bytes: impl Iterator<Item = &'a mut u8>, turn: u32) {
        let mut before = 0u8;
        for x in bytes {
            *x = x.wrapping_add(before).rotate_left(turn);
            before = *x;
        }
    }

    /// [`mix`], undone.
    fn unmix<'a>(bytes: impl Iterator<Item = &'a mut u8>, turn: u32) {
        let mut before = 0u8;
        for x in bytes {
            let was = *x;
            *x = x.rotate_right(turn).wrapping_sub(before);
            before = was;
        }
    }

    fn block(direction: Direction, key: &[u8], data: &mut [u8]) {
        let keyed = |b: &mut [u8]| {
            for (x, k) in b.iter_mut().zip(key.iter().cycle()) {
                *x ^= k;
            }
        };
        match direction {
            Direction::Encrypt => {
                keyed(data);
                mix(data.iter_mut(), 1);
                unmix(data.iter_mut().rev(), 3);
                mix(data.iter_mut().rev(), 5);
                unmix(data.iter_mut(), 7);
            }
            Direction::Decrypt => {
                mix(data.iter_mut(), 7);
                unmix(data.iter_mut().rev(), 5);
                mix(data.iter_mut().rev(), 3);
                unmix(data.iter_mut(), 1);
                keyed(data);
            }
        }
    }

    impl Aes for Toy {
        fn aes(
            &self,
            mode: AesMode,
            direction: Direction,
            key: &[u8],
            iv: &[u8],
            data: &mut [u8],
        ) -> Result<(), Error> {
            let size = AesKey::of(key).ok_or(KeyError::Length)?;
            if data.len() % 16 != 0 {
                return Err(Error::Length);
            }
            match mode {
                AesMode::Ecb => {
                    if !iv.is_empty() {
                        return Err(Error::Length);
                    }
                    for b in data.chunks_mut(16) {
                        block(direction, key, b);
                    }
                }
                AesMode::Cbc => {
                    let mut chain: [u8; 16] = iv.try_into().map_err(|_| Error::Length)?;
                    for b in data.chunks_mut(16) {
                        match direction {
                            Direction::Encrypt => {
                                b.iter_mut().zip(chain).for_each(|(x, c)| *x ^= c);
                                block(direction, key, b);
                                chain.copy_from_slice(b);
                            }
                            Direction::Decrypt => {
                                let next: [u8; 16] = (&*b).try_into().map_err(|_| Error::Length)?;
                                block(direction, key, b);
                                b.iter_mut().zip(chain).for_each(|(x, c)| *x ^= c);
                                chain = next;
                            }
                        }
                    }
                }
                AesMode::Cfb128 | AesMode::Cfb8 | AesMode::Ctr | AesMode::Ofb | AesMode::Xts => {
                    return Err(Error::Unsupported(Op::Aes(mode, size)));
                }
            }
            Ok(())
        }
    }

    fn hex(s: &str) -> Vec<u8> {
        s.as_bytes()
            .chunks(2)
            .map(|pair| u8::from_str_radix(core::str::from_utf8(pair).unwrap(), 16).unwrap())
            .collect()
    }

    /// A 192 bit key encryption key.
    fn kek() -> Vec<u8> {
        (16..40).collect()
    }

    #[test]
    fn a_key_wraps_as_rfc_3394_has_it_and_unwraps() {
        for (len, wrapped) in [
            (16, "3137fb72bbd3fa34ea753a7281ff15853b73e9fe0c2180aa"),
            (
                24,
                "8180c729fd5d50b78e85fdcd2c5a91efea91937c6d0222f103bad94a97956e7a",
            ),
            (
                40,
                "2f69dcffe68546312765d9eb06be027ca6960eff9bf788019682625bfd76ea1c3c4862c9f108a5b87493bbcf16c8f4f2",
            ),
        ] {
            let key: Vec<u8> = (0..len).collect();
            let mut out = [0xffu8; 64];
            let n = Toy.aes_kw_wrap(&kek(), &key, &mut out).unwrap();
            assert_eq!(n, key.len() + 8);
            assert_eq!(out[..n], hex(wrapped), "{len}");
            // nothing beyond it is touched
            assert!(out[n..].iter().all(|b| *b == 0xff));

            let mut back = [0xffu8; 64];
            assert_eq!(
                Toy.aes_kw_unwrap(&kek(), &out[..n], &mut back),
                Ok(key.len())
            );
            assert_eq!(back[..key.len()], key);
        }
    }

    #[test]
    fn a_wrapped_key_changed_anywhere_does_not_unwrap_and_leaves_nothing() {
        let key: Vec<u8> = (0..24).collect();
        let mut wrapped = [0u8; 32];
        Toy.aes_kw_wrap(&kek(), &key, &mut wrapped).unwrap();
        for at in 0..wrapped.len() {
            let mut changed = wrapped;
            changed[at] ^= 0x10;
            let mut out = [0xffu8; 24];
            assert_eq!(
                Toy.aes_kw_unwrap(&kek(), &changed, &mut out),
                Err(Error::Failed),
                "{at}"
            );
            assert!(out.iter().all(|b| *b == 0), "{at}");
        }
        // nor with another key
        let mut other = kek();
        other[0] ^= 1;
        let mut out = [0xffu8; 24];
        assert_eq!(
            Toy.aes_kw_unwrap(&other, &wrapped, &mut out),
            Err(Error::Failed)
        );
        assert!(out.iter().all(|b| *b == 0));
    }

    #[test]
    fn what_cannot_be_wrapped_or_unwrapped_is_refused() {
        let mut out = [0u8; 64];
        // whole 8 byte blocks, two at least
        for len in [0, 8, 15, 17, 20] {
            let key = vec![1u8; len];
            assert_eq!(
                Toy.aes_kw_wrap(&kek(), &key, &mut out),
                Err(Error::Length),
                "{len}"
            );
        }
        for len in [0, 7, 8, 16, 23, 25] {
            let wrapped = vec![1u8; len];
            assert_eq!(
                Toy.aes_kw_unwrap(&kek(), &wrapped, &mut out),
                Err(Error::Length),
                "{len}"
            );
        }
        // room for it
        assert_eq!(
            Toy.aes_kw_wrap(&kek(), &[1; 16], &mut out[..23]),
            Err(Error::BufferTooSmall)
        );
        assert_eq!(
            Toy.aes_kw_unwrap(&kek(), &[1; 24], &mut out[..15]),
            Err(Error::BufferTooSmall)
        );
        // the backend's refusal is the answer
        assert_eq!(
            Toy.aes_kw_wrap(&[1; 20], &[1; 16], &mut out),
            Err(Error::Key(KeyError::Length))
        );
        // and a wrap that failed leaves none of the key behind
        assert!(out[8..24].iter().all(|b| *b == 0));
    }

    #[test]
    fn a_message_is_padded_to_a_block_and_unpadded_as_pkcs7() {
        let (key, iv) = ([7u8; 16], [9u8; 16]);
        for len in [0usize, 1, 15, 16, 17, 31, 32] {
            let message: Vec<u8> = (0..len).map(|i| u8::try_from(i).unwrap()).collect();
            let mut buf = [0xeeu8; 64];
            buf[..len].copy_from_slice(&message);
            let total = pad::cbc_encrypt(&Toy, &key, &iv, &mut buf, len).unwrap();
            assert_eq!(Some(total), pad::padded_len(len));
            assert_eq!(total, (len / 16 + 1) * 16);
            assert!(buf[total..].iter().all(|b| *b == 0xee));
            assert_eq!(
                pad::cbc_decrypt(&Toy, &key, &iv, &mut buf[..total]),
                Ok(len),
                "{len}"
            );
            assert_eq!(buf[..len], message);
        }
        // no room for the padding
        let mut buf = [0u8; 16];
        assert_eq!(
            pad::cbc_encrypt(&Toy, &key, &iv, &mut buf, 16),
            Err(Error::BufferTooSmall)
        );
    }

    /// The last block of plaintext `last`, encrypted so that it decrypts
    /// to it.
    fn ending(last: [u8; 16]) -> [u8; 16] {
        let mut data = last;
        Toy.aes(
            AesMode::Cbc,
            Direction::Encrypt,
            &[7; 16],
            &[9; 16],
            &mut data,
        )
        .unwrap();
        data
    }

    #[test]
    fn padding_that_is_not_pkcs7s_is_refused() {
        let unpad = |last: [u8; 16]| {
            let mut data = ending(last);
            pad::cbc_decrypt(&Toy, &[7; 16], &[9; 16], &mut data)
        };
        let mut block = [0x41u8; 16];
        // good: three of three, sixteen of sixteen
        block[13..].fill(3);
        assert_eq!(unpad(block), Ok(13));
        assert_eq!(unpad([16; 16]), Ok(0));
        // none, more than a block, and bytes that do not all say the same
        block[15] = 0;
        assert_eq!(unpad(block), Err(Error::Failed));
        assert_eq!(unpad([17; 16]), Err(Error::Failed));
        block[15] = 3;
        block[13] = 2;
        assert_eq!(unpad(block), Err(Error::Failed));
        // not whole blocks, or nothing
        let mut short = [0u8; 15];
        assert_eq!(
            pad::cbc_decrypt(&Toy, &[7; 16], &[9; 16], &mut short),
            Err(Error::Length)
        );
        assert_eq!(
            pad::cbc_decrypt(&Toy, &[7; 16], &[9; 16], &mut []),
            Err(Error::Length)
        );
    }
}
