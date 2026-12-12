//! ChaCha20 (RFC 8439): the block function, the keystream, and the bare permutation.
//!
//! The permutation is also the core of [`crate::rng::Prg`].

/// `"expand 32-byte k"`.
pub const SIGMA: [u32; 4] = [0x6170_7865, 0x3320_646e, 0x7962_2d32, 0x6b20_6574];

#[inline(always)]
fn rounds(mut a: [u32; 4], mut b: [u32; 4], mut c: [u32; 4], mut d: [u32; 4], double_rounds: usize) -> [[u32; 4]; 4] {
    #[inline(always)]
    fn half(a: &mut [u32; 4], b: &mut [u32; 4], c: &mut [u32; 4], d: &mut [u32; 4]) {
        for i in 0..4 {
            a[i] = a[i].wrapping_add(b[i]);
            d[i] = (d[i] ^ a[i]).rotate_left(16);
        }
        for i in 0..4 {
            c[i] = c[i].wrapping_add(d[i]);
            b[i] = (b[i] ^ c[i]).rotate_left(12);
        }
        for i in 0..4 {
            a[i] = a[i].wrapping_add(b[i]);
            d[i] = (d[i] ^ a[i]).rotate_left(8);
        }
        for i in 0..4 {
            c[i] = c[i].wrapping_add(d[i]);
            b[i] = (b[i] ^ c[i]).rotate_left(7);
        }
    }
    for _ in 0..double_rounds {
        half(&mut a, &mut b, &mut c, &mut d);
        // Diagonal round: rotate the rows so the diagonals become columns.
        b = [b[1], b[2], b[3], b[0]];
        c = [c[2], c[3], c[0], c[1]];
        d = [d[3], d[0], d[1], d[2]];
        half(&mut a, &mut b, &mut c, &mut d);
        b = [b[3], b[0], b[1], b[2]];
        c = [c[2], c[3], c[0], c[1]];
        d = [d[1], d[2], d[3], d[0]];
    }
    [a, b, c, d]
}

/// The 20-round ChaCha permutation (no feed-forward).
#[inline]
pub fn permute(s: &mut [u32; 16]) {
    let r = rounds([s[0], s[1], s[2], s[3]], [s[4], s[5], s[6], s[7]], [s[8], s[9], s[10], s[11]], [s[12], s[13], s[14], s[15]], 10);
    for i in 0..4 {
        for j in 0..4 {
            s[4 * i + j] = r[i][j];
        }
    }
}

/// The block function on a full input state: permutation plus feed-forward.
#[inline]
#[must_use]
pub fn block_words(input: &[u32; 16]) -> [u32; 16] {
    let mut s = *input;
    permute(&mut s);
    for i in 0..16 {
        s[i] = s[i].wrapping_add(input[i]);
    }
    s
}

/// The RFC 8439 initial state for `(key, counter, nonce)`.
#[must_use]
pub fn init_state(key: &[u8; 32], counter: u32, nonce: &[u8; 12]) -> [u32; 16] {
    let mut s = [0u32; 16];
    s[..4].copy_from_slice(&SIGMA);
    for i in 0..8 {
        s[4 + i] = u32::from_le_bytes(key[4 * i..4 * i + 4].try_into().unwrap());
    }
    s[12] = counter;
    for i in 0..3 {
        s[13 + i] = u32::from_le_bytes(nonce[4 * i..4 * i + 4].try_into().unwrap());
    }
    s
}

/// One 64-byte keystream block.
#[must_use]
pub fn block(key: &[u8; 32], counter: u32, nonce: &[u8; 12]) -> [u8; 64] {
    words_to_bytes(&block_words(&init_state(key, counter, nonce)))
}

/// Little-endian serialisation of a state.
#[must_use]
pub fn words_to_bytes(w: &[u32; 16]) -> [u8; 64] {
    let mut out = [0u8; 64];
    for i in 0..16 {
        out[4 * i..4 * i + 4].copy_from_slice(&w[i].to_le_bytes());
    }
    out
}

/// XOR the keystream starting at block `counter` into `data`.
///
/// On x86, x86_64 and aarch64 this is RustCrypto's `chacha20` (four or eight blocks per step in
/// vector registers); elsewhere the rounds above, one block at a time.
///
/// # Panics
///
/// If the keystream would run past block `2^32 - 1`, RFC 8439's limit for one nonce.
#[cfg(any(target_arch = "x86", target_arch = "x86_64", target_arch = "aarch64"))]
pub fn xor_keystream(key: &[u8; 32], counter: u32, nonce: &[u8; 12], data: &mut [u8]) {
    use ::chacha20::cipher::{KeyIvInit as _, StreamCipher as _, StreamCipherSeek as _};
    let mut c = ::chacha20::ChaCha20::new(key.into(), nonce.into());
    c.seek(u64::from(counter) * 64);
    c.apply_keystream(data);
}

/// XOR the keystream starting at block `counter` into `data`.
///
/// # Panics
///
/// If the keystream would run past block `2^32 - 1`, RFC 8439's limit for one nonce.
#[cfg(not(any(target_arch = "x86", target_arch = "x86_64", target_arch = "aarch64")))]
pub fn xor_keystream(key: &[u8; 32], counter: u32, nonce: &[u8; 12], data: &mut [u8]) {
    assert!(data.len().div_ceil(64) as u64 <= (1u64 << 32) - u64::from(counter), "ChaCha20 block counter overflow");
    let mut st = init_state(key, counter, nonce);
    for chunk in data.chunks_mut(64) {
        let ks = words_to_bytes(&block_words(&st));
        for (d, k) in chunk.iter_mut().zip(ks.iter()) {
            *d ^= k;
        }
        st[12] = st[12].wrapping_add(1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{hex, unhex};

    #[test]
    fn rfc8439_block_function() {
        // RFC 8439 section 2.3.2.
        let key: [u8; 32] = core::array::from_fn(|i| i as u8);
        let nonce: [u8; 12] = unhex("000000090000004a00000000").try_into().unwrap();
        assert_eq!(
            hex(&block(&key, 1, &nonce)),
            "10f1e7e4d13b5915500fdd1fa32071c4c7d1f4c733c068030422aa9ac3d46c4e\
             d2826446079faa0914c2d705d98b02a2b5129cd1de164eb9cbd083e8a2503c4e"
        );
    }

    /// The keystream against the rounds above one block at a time, for every length around the
    /// vector backends' four- and eight-block steps and from a counter other than 1.
    #[test]
    fn keystream_matches_the_block_function() {
        let key: [u8; 32] = core::array::from_fn(|i| (7 * i + 3) as u8);
        let nonce: [u8; 12] = core::array::from_fn(|i| (11 * i + 5) as u8);
        for counter in [0u32, 1, 9, 0xffff_ff00] {
            for len in [0usize, 1, 63, 64, 65, 255, 256, 257, 511, 512, 513, 1500, 4096 + 17] {
                let data: Vec<u8> = (0..len).map(|i| (i * 31) as u8).collect();
                let mut want = data.clone();
                for (b, chunk) in want.chunks_mut(64).enumerate() {
                    let ks = block(&key, counter.wrapping_add(b as u32), &nonce);
                    chunk.iter_mut().zip(ks).for_each(|(d, k)| *d ^= k);
                }
                let mut got = data;
                xor_keystream(&key, counter, &nonce, &mut got);
                assert_eq!(got, want, "counter {counter}, {len} bytes");
            }
        }
    }

    #[test]
    fn rfc8439_encryption() {
        // RFC 8439 section 2.4.2.
        let key: [u8; 32] = core::array::from_fn(|i| i as u8);
        let nonce: [u8; 12] = unhex("000000000000004a00000000").try_into().unwrap();
        let mut msg = b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.".to_vec();
        xor_keystream(&key, 1, &nonce, &mut msg);
        assert_eq!(hex(&msg[..16]), "6e2e359a2568f98041ba0728dd0d6981");
        assert_eq!(hex(&msg[msg.len() - 18..]), "5af90bbf74a35be6b40b8eedf2785e42874d");
    }
}
