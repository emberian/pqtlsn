//! Idea K: one notarized fetch binds a source's keys to its domain, after which the source signs
//! its own values and the chain checks a signature.
//!
//! The source serves, at `https://<its name>/.well-known/pqtlsn-key`, a JSON string of 64
//! lowercase hex characters: the [`root`] of a Merkle tree over [`KEYS`] Jorts Everyday80 keys.
//! Seats notarize it into Latests of a key topic ([`is_key_template`]). The source then signs
//! each value with one leaf of one key ([`message`]), and `PostSigned` checks the signature, the
//! key's path to a root the Latests carry, and that the leaf was never used on-chain. One fetch
//! covers `64 × 1,024 = 65,536` signed values.

use pqtlsn_sol_wire::jorts;
use pqtlsn_wire::Keccak;

/// Keys under one root.
pub const KEYS: usize = 64;
/// The height of each source key: qsag's 10 (1,024 leaves), so a `PostSigned`, which carries its
/// signature in the transaction, stays within one v1 transaction beside the value and the path.
/// (A seat's key is taller, `jorts::SEAT_HEIGHT`: its endorsement rides in the buffer.)
pub const KEY_HEIGHT: usize = 10;
/// Leaves of a source key.
pub const KEY_LEAVES: usize = jorts::leaves(KEY_HEIGHT);
/// A source key's signature: `jorts::sig_len(KEY_HEIGHT)`, 868 bytes.
pub const SIG_LEN: usize = jorts::sig_len(KEY_HEIGHT);
/// The tree's height.
pub const DEPTH: usize = 6;
const _: () = assert!(1 << DEPTH == KEYS);
pub const LEAF_DOMAIN: &[u8] = b"pqtlsn-feeds/k/key";
pub const NODE_DOMAIN: &[u8] = b"pqtlsn-feeds/k/node";
pub const MESSAGE_DOMAIN: &[u8] = b"pqtlsn-feeds/k/v2";
/// What a key topic's request line must be.
pub const KEY_REQUEST_LINE: &[u8] = b"GET /.well-known/pqtlsn-key HTTP/1.1\r\n";

/// `Keccak(LEAF_DOMAIN ‖ index u8 ‖ pk_seed ‖ pk_root)`: key `index`'s leaf.
#[must_use]
pub fn leaf<H: Keccak>(h: &H, index: u8, pk: &[u8; jorts::PK_LEN]) -> [u8; 32] {
    h.hashv(&[LEAF_DOMAIN, &[index], pk])
}

#[must_use]
pub fn node<H: Keccak>(h: &H, left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
    h.hashv(&[NODE_DOMAIN, left, right])
}

/// The root key `index` (below [`KEYS`]) and its authentication path (siblings bottom-up) lead
/// to; `None` for an index out of range.
#[must_use]
pub fn root_of<H: Keccak>(h: &H, index: u8, pk: &[u8; jorts::PK_LEN], path: &[[u8; 32]; DEPTH]) -> Option<[u8; 32]> {
    if usize::from(index) >= KEYS {
        return None;
    }
    let mut cur = leaf(h, index, pk);
    for (level, sib) in path.iter().enumerate() {
        cur = if (index >> level) & 1 == 0 { node(h, &cur, sib) } else { node(h, sib, &cur) };
    }
    Some(cur)
}

/// The root of 64 keys and each key's path: what a source publishes and keeps.
#[must_use]
pub fn tree<H: Keccak>(h: &H, keys: &[[u8; jorts::PK_LEN]; KEYS]) -> ([u8; 32], [[[u8; 32]; DEPTH]; KEYS]) {
    let mut level = [[0u8; 32]; KEYS];
    for (i, k) in keys.iter().enumerate() {
        level[i] = leaf(h, i as u8, k);
    }
    let mut paths = [[[0u8; 32]; DEPTH]; KEYS];
    let mut width = KEYS;
    for d in 0..DEPTH {
        for (i, p) in paths.iter_mut().enumerate() {
            p[d] = level[(i >> d) ^ 1];
        }
        for j in 0..width / 2 {
            level[j] = node(h, &level[2 * j], &level[2 * j + 1]);
        }
        width /= 2;
    }
    (level[0], paths)
}

/// What a source signs with one leaf: `Keccak(MESSAGE_DOMAIN ‖ genesis ‖ feeds_program ‖ key_topic
/// ‖ label ‖ timestamp i64 ‖ len u8 ‖ value)`. Genesis and program are inside, so a signature for
/// one cluster or deployment is worthless on another.
#[must_use]
pub fn message<H: Keccak>(
    h: &H,
    genesis: &[u8; 32],
    feeds_program: &[u8; 32],
    key_topic: &[u8; 32],
    label: &[u8; 32],
    timestamp: i64,
    value: &[u8],
) -> [u8; 32] {
    let len = [value.len().min(crate::MAX_VALUE) as u8];
    h.hashv(&[MESSAGE_DOMAIN, genesis, feeds_program, key_topic, label, &timestamp.to_le_bytes(), &len, value])
}

/// Whether a topic is a key topic: its template is exactly a request whose request line is
/// [`KEY_REQUEST_LINE`], with no private bytes (`pqtlsn_tls::request::encode_template`: length
/// u32 BE, text, private-range count u32 BE), and its query extracts a JSON string.
#[must_use]
pub fn is_key_topic(template: &[u8], query: &[u8]) -> bool {
    is_key_template(template) && query.get(34) == Some(&pqtlsn_sol_extract::EXTRACT_JSON) && query.get(35) == Some(&pqtlsn_sol_extract::TYPE_STRING)
}

#[must_use]
pub fn is_key_template(template: &[u8]) -> bool {
    let Some(n) = template.get(..4).map(|b| u32::from_be_bytes([b[0], b[1], b[2], b[3]]) as usize) else { return false };
    let Some(text) = n.checked_add(4).and_then(|e| template.get(4..e)) else { return false };
    text.starts_with(KEY_REQUEST_LINE) && template.len() == n + 8 && template[4 + n..] == [0, 0, 0, 0]
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::H;

    #[test]
    fn every_key_leads_to_the_root_and_no_other_does() {
        let keys: [[u8; 40]; KEYS] = core::array::from_fn(|i| [i as u8 + 1; 40]);
        let (root, paths) = tree(&H, &keys);
        for i in 0..KEYS {
            assert_eq!(root_of(&H, i as u8, &keys[i], &paths[i]), Some(root), "key {i}");
            // Another position, another key, another path: another root.
            assert_ne!(root_of(&H, (i as u8) ^ 1, &keys[i], &paths[i]), Some(root));
            assert_ne!(root_of(&H, i as u8, &keys[(i + 1) % KEYS], &paths[i]), Some(root));
        }
        assert_eq!(root_of(&H, 64, &keys[0], &paths[0]), None);
    }

    #[test]
    fn a_key_template_is_the_well_known_path_with_nothing_private() {
        let text = b"GET /.well-known/pqtlsn-key HTTP/1.1\r\nHost: example.com\r\n\r\n";
        let t = [&(text.len() as u32).to_be_bytes()[..], text, &[0, 0, 0, 0]].concat();
        assert!(is_key_template(&t));
        let other = b"GET /.well-known/pqtlsn-keys HTTP/1.1\r\nHost: example.com\r\n\r\n";
        assert!(!is_key_template(&[&(other.len() as u32).to_be_bytes()[..], other, &[0, 0, 0, 0]].concat()));
        // A private range, or trailing bytes.
        assert!(!is_key_template(&[&(text.len() as u32).to_be_bytes()[..], text, &[0, 0, 0, 1], &[0; 8]].concat()));
        assert!(!is_key_template(&[&t[..], &[0]].concat()));
        assert!(!is_key_template(&t[..t.len() - 1]));
    }

    extern crate std;
}
