//! A party's long-term ML-DSA-87 identity, wherever its key is held.
//!
//! Every use of a seat's identity key goes through [`Identity`]: authenticating its sealed links
//! ([`crate::net::Net::secure_links`], context [`LINK_CONTEXT`]) and signing the statement
//! ([`crate::quorum::STATEMENT_CONTEXT`]). The key can be in the process
//! ([`pqtlsn_crypto::mldsa::SigningKey`]) or in a separate signer process
//! ([`crate::signer::RemoteSigner`], Unix only), which signs only those two contexts.

use crate::error::{MpcError, Result};
use pqtlsn_crypto::jorts::JortsKey;
use pqtlsn_crypto::mldsa;
use pqtlsn_crypto::rng::Prg;
use pqtlsn_sol_wire::jorts;
use pqtlsn_sol_wire::release::SeatRelease;
use std::collections::HashMap;
use std::io::Write;
use std::path::Path;
use std::sync::Mutex;

/// The link-authentication context ([`crate::net::Net::secure_links`]).
pub const LINK_CONTEXT: &[u8] = b"pqtlsn/link/v1";

/// A party's long-term ML-DSA-87 identity: its verification key and signatures under it.
pub trait Identity: Send + Sync {
    fn public_key(&self) -> Vec<u8>;
    /// Sign `message` under the ML-DSA-87 context `ctx` (hedged). Under
    /// [`crate::quorum::STATEMENT_CONTEXT`], `message` is a whole statement message and the
    /// signature covers its signed part ([`crate::quorum::signed_part`]).
    fn sign(&self, message: &[u8], ctx: &[u8]) -> Result<Vec<u8>>;

    /// The Jorts Everyday80 public key a Solana program pins for this seat, if it holds one.
    fn jorts_public_key(&self) -> Option<[u8; jorts::PK_LEN]> {
        None
    }

    /// A Jorts Everyday80 signature releasing this seat's share ([`SeatRelease::digest`]) for the
    /// statement `message`, whose digest `rel` names; refused by a seat without such a key.
    fn release_jorts(&self, _message: &[u8], _rel: &SeatRelease) -> Result<Vec<u8>> {
        Err(MpcError::Refused("this seat holds no Jorts key"))
    }
}

/// The key in this process (the prover, tests, a notary run without a signer).
impl Identity for mldsa::SigningKey {
    fn public_key(&self) -> Vec<u8> {
        mldsa::SigningKey::public_key(self)
    }

    fn sign(&self, message: &[u8], ctx: &[u8]) -> Result<Vec<u8>> {
        Ok(mldsa::SigningKey::sign(self, to_sign(message, ctx)?, ctx, &mut Prg::from_os()))
    }
}

/// What a signature under `ctx` covers: under [`crate::quorum::STATEMENT_CONTEXT`] the signed part
/// of a statement message ([`crate::quorum::signed_part`], the fixed statement `H_C`; the rest of
/// the message is its preimage, checked against it when parsed); under any other context the bytes.
pub(crate) fn to_sign<'a>(message: &'a [u8], ctx: &[u8]) -> Result<&'a [u8]> {
    if ctx == crate::quorum::STATEMENT_CONTEXT {
        crate::quorum::SignedMessage::parse(message)?;
        Ok(crate::quorum::signed_part(message).expect("parsed").as_slice())
    } else {
        Ok(message)
    }
}

/// A seat's identity in this process: its ML-DSA-87 key and, for statements a Solana program
/// consumes, its Jorts Everyday80 key.
pub struct SeatIdentity {
    pub mldsa: mldsa::SigningKey,
    pub jorts: Option<JortsSeat>,
}

impl Identity for SeatIdentity {
    fn public_key(&self) -> Vec<u8> {
        self.mldsa.public_key()
    }

    fn sign(&self, message: &[u8], ctx: &[u8]) -> Result<Vec<u8>> {
        Identity::sign(&self.mldsa, message, ctx)
    }

    fn jorts_public_key(&self) -> Option<[u8; jorts::PK_LEN]> {
        self.jorts.as_ref().map(JortsSeat::public_key)
    }

    fn release_jorts(&self, _message: &[u8], rel: &SeatRelease) -> Result<Vec<u8>> {
        self.jorts.as_ref().ok_or(MpcError::Refused("this seat holds no Jorts key"))?.release(rel)
    }
}

/// A Jorts Everyday80 key ([`pqtlsn_crypto::jorts`]) with the journal that keeps it sound. The key
/// signs releases ([`SeatRelease`]): one per request account, ever, and each of its `2^10` leaves
/// once, in order. Before a signature leaves this process the journal holds it, synced (plan
/// attacks A5 and A14; coordinator #9752): a second release for an account is refused, and the same
/// release asked again (a seat retrying a post that did not land) gets the very signature
/// journaled, so a retry never spends a leaf. The journal is read back at start, and a journal it
/// cannot read entirely is an error, never an empty one; it is locked for the life of the key, so
/// two processes never sign with one key and journal.
pub struct JortsSeat {
    key: JortsKey,
    state: Mutex<JortsState>,
}

struct JortsState {
    next_leaf: u32,
    /// Per request account: the release digest signed and its signature (none for an account a
    /// former version of this journal bound by a statement signature).
    by_account: HashMap<[u8; 32], ([u8; 32], Option<Vec<u8>>)>,
    journal: Option<std::fs::File>,
}

/// The Jorts Everyday80 key of a 32-byte seed: secret seed `Keccak-256("pqtlsn/jorts/sk" ||
/// seed)`, public seed the first 20 bytes of `Keccak-256("pqtlsn/jorts/pk" || seed)`.
#[must_use]
pub fn jorts_key_from_seed(seed: &[u8; 32]) -> JortsKey {
    use pqtlsn_sol_wire::Keccak;
    let h = pqtlsn_crypto::keccak::Keccak256;
    let pk = h.hashv(&[b"pqtlsn/jorts/pk", seed]);
    JortsKey::generate(h.hashv(&[b"pqtlsn/jorts/sk", seed]), pk[..jorts::N].try_into().expect("20 of 32"))
}

fn unhex(s: &str) -> Option<Vec<u8>> {
    if !s.len().is_multiple_of(2) {
        return None;
    }
    (0..s.len()).step_by(2).map(|i| s.get(i..i + 2).and_then(|h| u8::from_str_radix(h, 16).ok())).collect()
}

fn unhex32(s: &str) -> Option<[u8; 32]> {
    unhex(s)?.try_into().ok()
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

impl JortsSeat {
    /// `key` with the journal at `journal`: lines `release <leaf> <request account> <digest>
    /// <signature>` (hex), and `leaf <n> <account> <digest>` from journals of the former
    /// statement-signing key, whose leaves stay spent and whose accounts stay bound. The file is
    /// locked exclusively until this value is dropped.
    pub fn new(key: JortsKey, journal: Option<&Path>) -> std::io::Result<Self> {
        let bad = |what: &str| std::io::Error::new(std::io::ErrorKind::InvalidData, format!("Jorts journal: {what}"));
        let mut st = JortsState { next_leaf: 0, by_account: HashMap::new(), journal: None };
        if let Some(p) = journal {
            let f = std::fs::OpenOptions::new().create(true).read(true).append(true).open(p)?;
            f.try_lock().map_err(|_| std::io::Error::new(std::io::ErrorKind::WouldBlock, "Jorts journal: held by another process"))?;
            let text = std::fs::read_to_string(p)?;
            for line in text.lines().filter(|l| !l.is_empty()) {
                let f: Vec<&str> = line.split(' ').collect();
                let (n, acct, digest, sig) = match f[..] {
                    ["release", n, acct, digest, sig] => {
                        (n, acct, digest, Some(unhex(sig).filter(|s| s.len() == jorts::SIG_LEN).ok_or_else(|| bad("signature"))?))
                    }
                    ["leaf", n, acct, digest] => (n, acct, digest, None),
                    _ => return Err(bad("unreadable line")),
                };
                let n: u32 = n.parse().map_err(|_| bad("leaf"))?;
                st.next_leaf = st.next_leaf.max(n + 1);
                st.by_account.insert(unhex32(acct).ok_or_else(|| bad("account"))?, (unhex32(digest).ok_or_else(|| bad("digest"))?, sig));
            }
            st.journal = Some(f);
        }
        Ok(Self { key, state: Mutex::new(st) })
    }

    /// The key of a 32-byte seed ([`jorts_key_from_seed`]) with its journal: how a seat's
    /// operator keeps it (`pqtlsn notary-key --jorts` prints the public key to pin on-chain).
    pub fn from_seed(seed: &[u8; 32], journal: Option<&Path>) -> std::io::Result<Self> {
        Self::new(jorts_key_from_seed(seed), journal)
    }

    #[must_use]
    pub fn public_key(&self) -> [u8; jorts::PK_LEN] {
        self.key.public_key()
    }

    /// Leaves left.
    #[must_use]
    pub fn remaining(&self) -> u32 {
        self.state.lock().map_or(0, |s| jorts::LEAVES as u32 - s.next_leaf.min(jorts::LEAVES as u32))
    }

    /// Sign `rel` with the next leaf, journaled first; the journaled signature again for the same
    /// release; refused for any other release for the same request account, and when every leaf
    /// but the last, which [`JortsSeat::rotate`] keeps for the rotation, is spent.
    pub fn release(&self, rel: &SeatRelease) -> Result<Vec<u8>> {
        let digest = rel.digest(&pqtlsn_crypto::keccak::Keccak256);
        let mut st = self.state.lock().map_err(|_| MpcError::Protocol("Jorts state"))?;
        match st.by_account.get(&rel.request) {
            Some((d, Some(sig))) if *d == digest => return Ok(sig.clone()),
            Some(_) => return Err(MpcError::Refused("this seat already released for this request account")),
            None => {}
        }
        let leaf = st.next_leaf;
        // The last leaf is kept for the rotation to the next key.
        if leaf as usize + 1 >= jorts::LEAVES {
            return Err(MpcError::Refused("the Jorts key's release leaves are spent: rotate its root"));
        }
        let mut salt = [0u8; jorts::N];
        Prg::from_os().fill(&mut salt);
        let sig = self.key.sign(leaf, &digest, &salt).map(|s| s.to_vec()).ok_or(MpcError::Protocol("Jorts signing"))?;
        if let Some(f) = st.journal.as_mut() {
            writeln!(f, "release {leaf} {} {} {}", hex(&rel.request), hex(&digest), hex(&sig))
                .and_then(|()| f.sync_data())
                .map_err(|_| MpcError::Protocol("Jorts journal"))?;
        }
        st.next_leaf = leaf + 1;
        st.by_account.insert(rel.request, (digest, Some(sig.clone())));
        Ok(sig)
    }

    /// Sign a root rotation ([`pqtlsn_sol_wire::ix::Rotation`]) with the next leaf, journaled first
    /// under the seat set's address. The new key takes over on-chain once the rotation lands.
    pub fn rotate(&self, rotation: &pqtlsn_sol_wire::ix::Rotation) -> Result<Vec<u8>> {
        let digest = rotation.digest(&pqtlsn_crypto::keccak::Keccak256);
        let mut st = self.state.lock().map_err(|_| MpcError::Protocol("Jorts state"))?;
        let leaf = st.next_leaf;
        if leaf as usize >= jorts::LEAVES {
            return Err(MpcError::Refused("the Jorts key's leaves are spent: no leaf left to sign its rotation"));
        }
        let mut salt = [0u8; jorts::N];
        Prg::from_os().fill(&mut salt);
        let sig = self.key.sign(leaf, &digest, &salt).map(|s| s.to_vec()).ok_or(MpcError::Protocol("Jorts signing"))?;
        if let Some(f) = st.journal.as_mut() {
            // Keyed by a digest of the rotation, never a request account: it binds nothing.
            writeln!(f, "leaf {leaf} {} {}", hex(&digest), hex(&digest))
                .and_then(|()| f.sync_data())
                .map_err(|_| MpcError::Protocol("Jorts journal"))?;
        }
        st.next_leaf = leaf + 1;
        Ok(sig)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use pqtlsn_crypto::keccak::Keccak256;

    fn rel(account: u8, resp: u8) -> SeatRelease {
        SeatRelease {
            program_id: [1; 32],
            request: [account; 32],
            statement_digest: [2; 32],
            resp_commit: [resp; 32],
            n_records: 3,
            seat: 0,
            share: [4; 32],
        }
    }

    fn verify(pk: &[u8; jorts::PK_LEN], r: &SeatRelease, sig: &[u8]) -> Option<u32> {
        jorts::verify(&Keccak256, pk, &r.digest(&Keccak256), sig.try_into().ok()?)
    }

    fn journal(name: &str) -> std::path::PathBuf {
        let path = std::env::temp_dir().join(format!("pqtlsn-jorts-{name}-{}", std::process::id()));
        let _ = std::fs::remove_file(&path);
        path
    }

    /// A5, A14 and coordinator #9752: one release per request account, the same one again is the
    /// journaled signature (no leaf spent), a leaf is never used twice, also across a restart.
    #[test]
    fn jorts_seat_releases_once_per_account_and_never_reuses_a_leaf() {
        let path = journal("release");
        let key = || JortsKey::generate([5; 32], [6; jorts::N]);
        let seat = JortsSeat::new(key(), Some(&path)).unwrap();
        let pk = seat.public_key();
        let (a, b, c) = (rel(1, 1), rel(1, 2), rel(2, 1));
        let sa = seat.release(&a).unwrap();
        assert_eq!(verify(&pk, &a, &sa), Some(0));
        // Another commitment for the same request account: refused.
        assert!(seat.release(&b).is_err());
        // The same release again: the very signature, no leaf spent; another account: the next leaf.
        assert_eq!(seat.release(&a).unwrap(), sa);
        assert_eq!(verify(&pk, &c, &seat.release(&c).unwrap()), Some(1));
        // Two processes never hold one journal.
        assert!(JortsSeat::new(key(), Some(&path)).is_err(), "the journal is locked");
        drop(seat);
        // Restarted from the journal: leaves 0 and 1 spent, both accounts bound, the signature kept.
        let seat = JortsSeat::new(key(), Some(&path)).unwrap();
        assert_eq!(seat.remaining(), 1024 - 2);
        assert!(seat.release(&b).is_err());
        assert_eq!(seat.release(&a).unwrap(), sa);
        assert_eq!(verify(&pk, &rel(3, 1), &seat.release(&rel(3, 1)).unwrap()), Some(2));
        let _ = std::fs::remove_file(&path);
    }

    /// sol-review-2 G3(a): a journal that cannot be read entirely is an error, never a fresh key.
    #[test]
    fn an_unreadable_journal_is_refused_not_restarted_at_leaf_zero() {
        let key = || JortsKey::generate([5; 32], [6; jorts::N]);
        let path = journal("bad");
        let seat = JortsSeat::new(key(), Some(&path)).unwrap();
        seat.release(&rel(1, 1)).unwrap();
        drop(seat);
        let mut bytes = std::fs::read(&path).unwrap();
        bytes.extend_from_slice(b"\xff\n");
        std::fs::write(&path, &bytes).unwrap();
        assert!(JortsSeat::new(key(), Some(&path)).is_err(), "a non-UTF-8 byte");
        std::fs::write(&path, b"leaf 5 zz zz\n").unwrap();
        assert!(JortsSeat::new(key(), Some(&path)).is_err(), "a malformed line");
        // A journal of the former statement-signing key: its leaves stay spent, its accounts bound.
        std::fs::write(&path, format!("leaf 5 {} {}\n", hex(&[1; 32]), hex(&[9; 32]))).unwrap();
        let seat = JortsSeat::new(key(), Some(&path)).unwrap();
        assert_eq!(seat.remaining(), 1024 - 6);
        assert!(seat.release(&rel(1, 1)).is_err());
        let _ = std::fs::remove_file(&path);
    }
}
