//! The `SlotHashes` sysvar: the bank hashes of the cluster's most recent slots (up to 512, about
//! three minutes), newest first, as `count u64 || count x (slot u64 || hash (32))`, little-endian.
//!
//! A chain-ordered statement names one of them ([`crate::statement`]): the prover takes the newest
//! at finalized commitment inside the request's claim window when the session starts (waiting for
//! one at or after the claim), each seat finds it in the sysvar its own validator reports, and the
//! program finds it in the sysvar at `Commit`.

/// The sysvar's address, `SysvarS1otHashes111111111111111111111111111`.
pub const ID: [u8; 32] =
    [6, 167, 213, 23, 25, 47, 10, 175, 198, 242, 101, 227, 251, 119, 204, 122, 218, 130, 197, 41, 208, 190, 59, 19, 110, 45, 0, 85, 32, 0, 0, 0];

const ENTRY: usize = 8 + 32;

/// The entries of the sysvar's data `data`, newest first; `None` for a malformed one.
pub fn entries(data: &[u8]) -> Option<impl Iterator<Item = (u64, [u8; 32])> + '_> {
    let n = usize::try_from(u64::from_le_bytes(data.get(..8)?.try_into().ok()?)).ok()?;
    let body = data.get(8..8 + n.checked_mul(ENTRY)?)?;
    Some(body.chunks_exact(ENTRY).map(|e| {
        let mut h = [0u8; 32];
        h.copy_from_slice(&e[8..]);
        (u64::from_le_bytes(e[..8].try_into().expect("8 bytes")), h)
    }))
}

/// The hash of `slot`, if the sysvar still holds it.
#[must_use]
pub fn hash_of(data: &[u8], slot: u64) -> Option<[u8; 32]> {
    entries(data)?.find(|(s, _)| *s == slot).map(|(_, h)| h)
}

/// The newest entry.
#[must_use]
pub fn newest(data: &[u8]) -> Option<(u64, [u8; 32])> {
    entries(data)?.next()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_entries_and_refuses_a_short_sysvar() {
        let mut d = [0u8; 8 + 2 * ENTRY];
        d[..8].copy_from_slice(&2u64.to_le_bytes());
        d[8..16].copy_from_slice(&101u64.to_le_bytes());
        d[16..48].copy_from_slice(&[1; 32]);
        d[48..56].copy_from_slice(&100u64.to_le_bytes());
        d[56..88].copy_from_slice(&[2; 32]);
        assert_eq!(newest(&d), Some((101, [1; 32])));
        assert_eq!(hash_of(&d, 100), Some([2; 32]));
        assert_eq!(hash_of(&d, 99), None);
        assert_eq!(hash_of(&d[..d.len() - 1], 100), None, "a count beyond the data");
        assert!(entries(&d[..7]).is_none());
    }
}
