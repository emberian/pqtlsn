//! SHA3-512 transcript commitments and Merkleized selective disclosures.
//!
//! The Merkle root commits the *plaintext bytes of exactly one TLS record* in 64-byte leaves. A
//! disclosure reveals only the leaves it chooses plus authentication siblings; it never reveals a
//! traffic secret or neighbouring redacted bytes. The binding from this plaintext root to the TLS
//! ciphertext is attested by the MPC notary quorum (or proven by an attached MPC proof), which is
//! the correct trust boundary for zkTLS receipts.

use sha3::{Digest, Sha3_512};

use crate::error::{Error, Result};

pub const SHA3_512_BYTES: usize = 64;
pub const PLAINTEXT_LEAF_BYTES: usize = 64;

pub fn sha3_512(parts: &[&[u8]]) -> [u8; SHA3_512_BYTES] {
    let mut h = Sha3_512::new();
    for part in parts {
        h.update(part);
    }
    h.finalize().into()
}

fn leaf_hash(
    direction_tag: u8,
    sequence: u64,
    leaf_index: u64,
    chunk: &[u8],
) -> [u8; SHA3_512_BYTES] {
    sha3_512(&[
        b"pqtlsn plaintext leaf v1",
        &[direction_tag],
        &sequence.to_be_bytes(),
        &leaf_index.to_be_bytes(),
        &(chunk.len() as u32).to_be_bytes(),
        chunk,
    ])
}

fn node_hash(left: &[u8; SHA3_512_BYTES], right: &[u8; SHA3_512_BYTES]) -> [u8; SHA3_512_BYTES] {
    sha3_512(&[b"pqtlsn plaintext node v1", left, right])
}

fn largest_power_of_two_less_than(n: usize) -> usize {
    debug_assert!(n > 1);
    let mut k = 1usize;
    while k * 2 < n {
        k *= 2;
    }
    k
}

fn root_chunks(chunks: &[[u8; SHA3_512_BYTES]]) -> [u8; SHA3_512_BYTES] {
    match chunks.len() {
        0 => sha3_512(&[b"pqtlsn plaintext empty v1"]),
        1 => chunks[0],
        n => {
            let k = largest_power_of_two_less_than(n);
            node_hash(&root_chunks(&chunks[..k]), &root_chunks(&chunks[k..]))
        }
    }
}

fn leaf_hashes(direction_tag: u8, sequence: u64, plaintext: &[u8]) -> Vec<[u8; SHA3_512_BYTES]> {
    plaintext
        .chunks(PLAINTEXT_LEAF_BYTES)
        .enumerate()
        .map(|(i, chunk)| leaf_hash(direction_tag, sequence, i as u64, chunk))
        .collect()
}

/// Merkle root of a record plaintext, using RFC-6962-style unbalanced binary tree splitting.
pub fn plaintext_root(direction_tag: u8, sequence: u64, plaintext: &[u8]) -> [u8; SHA3_512_BYTES] {
    root_chunks(&leaf_hashes(direction_tag, sequence, plaintext))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum SiblingSide {
    Left,
    Right,
}

/// One bottom-up Merkle authentication sibling.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct MerkleSibling {
    pub side: SiblingSide,
    #[serde(with = "hex::serde")]
    pub hash: Vec<u8>,
}

fn prove_chunks(
    chunks: &[[u8; SHA3_512_BYTES]],
    start: usize,
    len: usize,
    leaf_index: usize,
    path: &mut Vec<MerkleSibling>,
) {
    if len == 1 {
        return;
    }
    let k = largest_power_of_two_less_than(len);
    if leaf_index < start + k {
        path.push(MerkleSibling {
            side: SiblingSide::Right,
            hash: root_chunks(&chunks[start + k..start + len]).to_vec(),
        });
        prove_chunks(chunks, start, k, leaf_index, path);
    } else {
        path.push(MerkleSibling {
            side: SiblingSide::Left,
            hash: root_chunks(&chunks[start..start + k]).to_vec(),
        });
        prove_chunks(chunks, start + k, len - k, leaf_index, path);
    }
}

/// Create a bottom-up Merkle authentication path for the leaf containing `byte_offset`.
pub fn plaintext_proof(
    direction_tag: u8,
    sequence: u64,
    plaintext: &[u8],
    byte_offset: usize,
) -> Result<(Vec<u8>, Vec<MerkleSibling>)> {
    if byte_offset >= plaintext.len() {
        return Err(Error::Receipt(
            "selective disclosure offset is outside the record plaintext".into(),
        ));
    }
    let leaves = leaf_hashes(direction_tag, sequence, plaintext);
    let leaf_index = byte_offset / PLAINTEXT_LEAF_BYTES;
    let mut path = Vec::new();
    prove_chunks(&leaves, 0, leaves.len(), leaf_index, &mut path);
    path.reverse();
    let start = leaf_index * PLAINTEXT_LEAF_BYTES;
    let end = (start + PLAINTEXT_LEAF_BYTES).min(plaintext.len());
    Ok((plaintext[start..end].to_vec(), path))
}

/// Verify a disclosed leaf chunk against `expected_root`.
pub fn verify_plaintext_leaf(
    direction_tag: u8,
    sequence: u64,
    leaf_index: u64,
    chunk: &[u8],
    path: &[MerkleSibling],
    expected_root: &[u8],
) -> bool {
    if chunk.len() > PLAINTEXT_LEAF_BYTES || expected_root.len() != SHA3_512_BYTES {
        return false;
    }
    let mut current = leaf_hash(direction_tag, sequence, leaf_index, chunk);
    for sibling in path {
        if sibling.hash.len() != SHA3_512_BYTES {
            return false;
        }
        let hash: &[u8; SHA3_512_BYTES] =
            sibling.hash.as_slice().try_into().expect("length checked");
        current = match sibling.side {
            SiblingSide::Left => node_hash(hash, &current),
            SiblingSide::Right => node_hash(&current, hash),
        };
    }
    current.as_slice() == expected_root
}

/// Direction of a TLS record as observed by the client/notary transcript.
#[derive(
    Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, serde::Serialize, serde::Deserialize,
)]
pub enum Direction {
    ClientToServer,
    ServerToClient,
}

impl Direction {
    pub fn tag(self) -> u8 {
        match self {
            Self::ClientToServer => 0,
            Self::ServerToClient => 1,
        }
    }
}

/// Key epoch of a record. Epoch numbers are application-traffic epochs; handshakes use the
/// dedicated variants because their sequence space is distinct.
#[derive(
    Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, serde::Serialize, serde::Deserialize,
)]
pub enum RecordEpoch {
    PlaintextHandshake,
    EncryptedHandshake,
    Application(u64),
}

/// A ciphertext record plus plaintext-commitment metadata. The ciphertext is included so that a
/// later key reveal or MPC proof can audit the exact bytes which crossed the wire; redacted plaintext
/// is never present.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct RecordObservation {
    pub direction: Direction,
    pub epoch: RecordEpoch,
    pub sequence: u64,
    pub outer_content_type: u8,
    pub inner_content_type: Option<u8>,
    pub plaintext_len: usize,
    #[serde(with = "hex::serde")]
    pub plaintext_root: Vec<u8>,
    #[serde(with = "hex::serde")]
    pub ciphertext_sha3_512: Vec<u8>,
    #[serde(with = "hex::serde")]
    pub ciphertext: Vec<u8>,
}

impl RecordObservation {
    pub fn new(
        direction: Direction,
        epoch: RecordEpoch,
        sequence: u64,
        outer_content_type: u8,
        inner_content_type: Option<u8>,
        plaintext: &[u8],
        ciphertext: &[u8],
    ) -> Self {
        Self {
            direction,
            epoch,
            sequence,
            outer_content_type,
            inner_content_type,
            plaintext_len: plaintext.len(),
            plaintext_root: plaintext_root(direction.tag(), sequence, plaintext).to_vec(),
            ciphertext_sha3_512: sha3_512(&[b"pqtlsn ciphertext v1", ciphertext]).to_vec(),
            ciphertext: ciphertext.to_vec(),
        }
    }

    /// Canonical bytes used by quorum commitments and notary signatures.
    pub fn canonical_commitment_bytes(&self) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(b"pqtlsn record commitment v1");
        out.push(self.direction.tag());
        match self.epoch {
            RecordEpoch::PlaintextHandshake => out.extend_from_slice(&[0, 0, 0, 0, 0, 0, 0, 0]),
            RecordEpoch::EncryptedHandshake => out.extend_from_slice(&[1, 0, 0, 0, 0, 0, 0, 0]),
            RecordEpoch::Application(epoch) => {
                out.push(2);
                out.extend_from_slice(&epoch.to_be_bytes())
            }
        }
        out.extend_from_slice(&self.sequence.to_be_bytes());
        out.push(self.outer_content_type);
        out.push(self.inner_content_type.unwrap_or(0));
        out.extend_from_slice(&(self.plaintext_len as u64).to_be_bytes());
        out.extend_from_slice(&self.plaintext_root);
        out.extend_from_slice(&self.ciphertext_sha3_512);
        out
    }
}

/// A disclosed 64-byte plaintext leaf and its authentication path.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct SelectiveCleartextDisclosure {
    pub direction: Direction,
    pub epoch: u64,
    pub record_sequence: u64,
    pub byte_offset: usize,
    pub leaf_index: u64,
    #[serde(with = "hex::serde")]
    pub cleartext_leaf: Vec<u8>,
    pub merkle_path: Vec<MerkleSibling>,
}

impl SelectiveCleartextDisclosure {
    pub fn verify(&self, observations: &[RecordObservation]) -> bool {
        let Some(record) = observations.iter().find(|r| {
            r.direction == self.direction
                && r.epoch == RecordEpoch::Application(self.epoch)
                && r.sequence == self.record_sequence
        }) else {
            return false;
        };
        if self.byte_offset / PLAINTEXT_LEAF_BYTES != self.leaf_index as usize {
            return false;
        }
        verify_plaintext_leaf(
            self.direction.tag(),
            self.record_sequence,
            self.leaf_index,
            &self.cleartext_leaf,
            &self.merkle_path,
            &record.plaintext_root,
        )
    }
}

/// Ordered commitment over a set of ciphertext records.
pub fn records_commitment(label: &[u8], records: &[RecordObservation]) -> [u8; SHA3_512_BYTES] {
    let mut ordered = records.to_vec();
    ordered.sort_by_key(|r| (r.direction, r.epoch, r.sequence));
    let mut parts = vec![b"pqtlsn records commitment v1".as_slice(), label];
    let canonical: Vec<Vec<u8>> = ordered
        .iter()
        .map(RecordObservation::canonical_commitment_bytes)
        .collect();
    for bytes in &canonical {
        parts.push(bytes);
    }
    sha3_512(&parts)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn merkle_leaf_proofs_verify_for_unbalanced_trees() {
        for len in [1usize, 2, 63, 64, 65, 4097] {
            let data: Vec<u8> = (0..len).map(|i| (i % 251) as u8).collect();
            let root = plaintext_root(1, 7, &data);
            for offset in [0, len / 2, len - 1] {
                let (chunk, path) = plaintext_proof(1, 7, &data, offset).unwrap();
                let leaf_index = (offset / PLAINTEXT_LEAF_BYTES) as u64;
                assert!(verify_plaintext_leaf(
                    1, 7, leaf_index, &chunk, &path, &root
                ));
                let mut bad = chunk.clone();
                bad[0] ^= 1;
                assert!(!verify_plaintext_leaf(1, 7, leaf_index, &bad, &path, &root));
            }
        }
    }
}
