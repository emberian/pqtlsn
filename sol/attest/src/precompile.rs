//! Solana's secp256r1 precompile (SIMD-0075): the instruction a transaction carries so the
//! runtime verifies P-256 signatures before any program runs, built by a host and read back by
//! the program.
//!
//! Data: `num_signatures u8, 0u8`, then per signature seven `u16`s (signature offset, its
//! instruction index, public key offset, its instruction index, message offset, message size, its
//! instruction index), then the bytes. An index of `u16::MAX` names the precompile instruction
//! itself. Keys are compressed (33 bytes). The runtime refuses `s > n/2` ([`low_s`]).

use crate::{Error, Result};

pub const HEADER: usize = 2;
pub const ENTRY: usize = 14;
pub const SELF: u16 = u16::MAX;
pub const COMPRESSED_KEY: usize = 33;

/// P-256's group order n, big-endian.
const N: [u8; 32] = [
    0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xbc, 0xe6, 0xfa, 0xad, 0xa7, 0x17, 0x9e, 0x84,
    0xf3, 0xb9, 0xca, 0xc2, 0xfc, 0x63, 0x25, 0x51,
];

/// `(r, s)` with `s` replaced by `n − s` when `s > n/2`: the same signature in the form the
/// precompile takes. (`(r, n − s)` verifies whenever `(r, s)` does.)
#[must_use]
pub fn low_s(sig: &[u8; 64]) -> [u8; 64] {
    let s = &sig[32..];
    // n/2, rounded down, compared big-endian: s > n/2 iff 2s > n, i.e. s > (n − 1)/2.
    let mut half = [0u8; 32];
    let mut carry = 0u8;
    for (h, &b) in half.iter_mut().zip(N.iter()) {
        *h = (carry << 7) | (b >> 1);
        carry = b & 1;
    }
    if s <= &half[..] {
        return *sig;
    }
    let mut out = *sig;
    let mut borrow = 0i16;
    for i in (0..32).rev() {
        let d = i16::from(N[i]) - i16::from(s[i]) - borrow;
        out[32 + i] = d.rem_euclid(256) as u8;
        borrow = i16::from(d < 0);
    }
    out
}

/// The compressed form of an uncompressed key `x ‖ y`.
#[must_use]
pub fn compress(pk: &[u8; 64]) -> [u8; 33] {
    let mut c = [0u8; 33];
    c[0] = 2 | (pk[63] & 1);
    c[1..].copy_from_slice(&pk[..32]);
    c
}

/// One signature entry: where its signature, key and message are.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Entry {
    pub sig: (u16, u16),
    pub key: (u16, u16),
    pub msg: (u16, u16, u16),
}

/// The entries of a precompile instruction's data.
pub fn entries(data: &[u8]) -> Result<impl Iterator<Item = Entry> + '_> {
    let n = usize::from(*data.first().ok_or(Error::Malformed("precompile data"))?);
    let table = data.get(HEADER..HEADER + n * ENTRY).ok_or(Error::Malformed("precompile data"))?;
    let u = |e: &[u8], i: usize| u16::from_le_bytes([e[2 * i], e[2 * i + 1]]);
    Ok(table.chunks_exact(ENTRY).map(move |e| Entry { sig: (u(e, 1), u(e, 0)), key: (u(e, 3), u(e, 2)), msg: (u(e, 6), u(e, 4), u(e, 5)) }))
}

/// The bytes an entry's field names: `(instruction index, offset, len)` resolved by `ix_data`
/// (the data of a transaction's instruction by index; `self_data` for [`SELF`]).
pub fn resolve<'a>(self_data: &'a [u8], ix_data: impl Fn(u16) -> Option<&'a [u8]>, ix: u16, off: u16, len: usize) -> Option<&'a [u8]> {
    let d = if ix == SELF { self_data } else { ix_data(ix)? };
    d.get(usize::from(off)..usize::from(off) + len)
}

/// One signature a host asks the precompile to verify: the key (`x ‖ y`), the signature as signed
/// (either half of `s`; [`instruction_data`] writes the low one), and where its message lies in the
/// data of the instruction that carries it.
#[cfg(feature = "host")]
#[derive(Clone, Copy, Debug)]
pub struct Sig {
    pub key: [u8; 64],
    pub sig: [u8; 64],
    pub msg_off: usize,
    pub msg_len: usize,
}

/// The precompile instruction's data for `sigs`: compressed keys and low-S signatures inside it,
/// each message in the data of instruction `msg_ix` of the same transaction (so no message travels
/// twice). Both workspaces (`sol/client`, and `pqtlsn-mpc`'s transaction path inside a seat image)
/// build it here.
#[cfg(feature = "host")]
#[must_use]
pub fn instruction_data(sigs: &[Sig], msg_ix: u16) -> std::vec::Vec<u8> {
    let n = sigs.len();
    let mut data = std::vec![n as u8, 0];
    let body = HEADER + n * ENTRY;
    let mut bytes = std::vec::Vec::new();
    for s in sigs {
        let key_off = body + bytes.len();
        bytes.extend(compress(&s.key));
        let sig_off = body + bytes.len();
        bytes.extend(low_s(&s.sig));
        for v in [sig_off as u16, SELF, key_off as u16, SELF, s.msg_off as u16, s.msg_len as u16, msg_ix] {
            data.extend(v.to_le_bytes());
        }
    }
    data.extend(bytes);
    data
}
