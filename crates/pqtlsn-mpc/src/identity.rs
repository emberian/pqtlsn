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
use pqtlsn_sol_wire::fact::FactRelease;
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

    /// A Jorts Everyday80 signature releasing this seat's masked secret ([`SeatRelease::digest`]) for the
    /// statement `message`, whose digest `rel` names; refused by a seat without such a key.
    fn release_jorts(&self, _message: &[u8], _rel: &SeatRelease) -> Result<Vec<u8>> {
        Err(MpcError::Refused("this seat holds no Jorts key"))
    }

    /// A Jorts Everyday80 signature releasing a fact ([`FactRelease::digest`], `crate::fact`) under
    /// the same once-per-request journal as [`Identity::release_jorts`]; refused by a seat without
    /// such a key. `message` is the statement message it releases for, as for
    /// [`Identity::release_jorts`].
    fn release_fact_jorts(&self, _message: &[u8], _rel: &FactRelease) -> Result<Vec<u8>> {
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

    fn release_fact_jorts(&self, _message: &[u8], rel: &FactRelease) -> Result<Vec<u8>> {
        self.jorts.as_ref().ok_or(MpcError::Refused("this seat holds no Jorts key"))?.release_fact(rel)
    }
}

/// A Jorts Everyday80 key ([`pqtlsn_crypto::jorts`]) with the journal that keeps it sound. The key
/// signs releases ([`SeatRelease`]): one per request account and statement digest (a session names
/// its statement, so this is one per session; a request address closed and created again is a new
/// session and another statement: sol-review-3 L5), and each of its `2^10` leaves once, in order. The journal is named by the public key, beside the
/// seed ([`JortsSeat::beside`]), and its first line names the key, so every process that holds the
/// seed finds the one journal (sol-review-3 L2). Before a signature leaves this process the journal holds it, synced (plan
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
    /// Per request account and statement digest: the release digest signed and its signature.
    by_statement: HashMap<([u8; 32], [u8; 32]), ([u8; 32], Vec<u8>)>,
    /// Accounts a former version of the journal bound (lines keyed by the account alone or by its
    /// claim slot), each bound for good: the release digests and their signatures (none for a
    /// statement signature's leaf).
    legacy: HashMap<[u8; 32], Vec<([u8; 32], Option<Vec<u8>>)>>,
    /// The rotation this key signed with its last leaf: the rotation's digest and signature.
    rotation: Option<([u8; 32], Vec<u8>)>,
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
    /// `key` with the journal at `journal`: a first line `key <public key>`, then lines
    /// `release-d <leaf> <request account> <statement digest> <digest> <signature>` (hex);
    /// `release <leaf> <account> <claim slot> <digest> <signature>`, `release <leaf> <account>
    /// <digest> <signature>` and `leaf <n> <account> <digest>` from former versions, whose leaves
    /// stay spent and whose accounts stay bound to what they signed; and `rotate <digest>
    /// <signature>`, the key's rotation (with its last leaf; the key signs nothing else after it).
    /// A journal that names another key, or none, is refused. The file is locked exclusively until
    /// this value is dropped.
    pub fn new(key: JortsKey, journal: Option<&Path>) -> std::io::Result<Self> {
        let bad = |what: &str| std::io::Error::new(std::io::ErrorKind::InvalidData, format!("Jorts journal: {what}"));
        let mut st = JortsState { next_leaf: 0, by_statement: HashMap::new(), legacy: HashMap::new(), rotation: None, journal: None };
        if let Some(p) = journal {
            let mut f = std::fs::OpenOptions::new().create(true).read(true).append(true).open(p)?;
            f.try_lock().map_err(|_| std::io::Error::new(std::io::ErrorKind::WouldBlock, "Jorts journal: held by another process"))?;
            let text = std::fs::read_to_string(p)?;
            let header = format!("key {}", hex(&key.public_key()));
            let mut lines = text.lines().filter(|l| !l.is_empty());
            match lines.next() {
                None => writeln!(f, "{header}").and_then(|()| f.sync_data())?,
                Some(first) if first == header => {}
                Some(first) if first.starts_with("key ") => return Err(bad("the journal of another key")),
                Some(_) => return Err(bad("no key line")),
            }
            for line in lines {
                let f: Vec<&str> = line.split(' ').collect();
                let sig_of = |s: &str| unhex(s).filter(|s| s.len() == jorts::SIG_LEN).ok_or_else(|| bad("signature"));
                if let ["rotate", digest, sig] = f[..] {
                    st.rotation = Some((unhex32(digest).ok_or_else(|| bad("rotation digest"))?, sig_of(sig)?));
                    st.next_leaf = jorts::LEAVES as u32;
                    continue;
                }
                let (n, acct, statement, digest, sig) = match f[..] {
                    ["release-d", n, acct, d, digest, sig] => {
                        (n, acct, Some(unhex32(d).ok_or_else(|| bad("statement digest"))?), digest, Some(sig_of(sig)?))
                    }
                    ["release", n, acct, claim, digest, sig] => {
                        claim.parse::<u64>().map_err(|_| bad("claim slot"))?;
                        (n, acct, None, digest, Some(sig_of(sig)?))
                    }
                    ["release", n, acct, digest, sig] => (n, acct, None, digest, Some(sig_of(sig)?)),
                    ["leaf", n, acct, digest] => (n, acct, None, digest, None),
                    _ => return Err(bad("unreadable line")),
                };
                let n: u32 = n.parse().map_err(|_| bad("leaf"))?;
                st.next_leaf = st.next_leaf.max(n + 1);
                let (acct, digest) = (unhex32(acct).ok_or_else(|| bad("account"))?, unhex32(digest).ok_or_else(|| bad("digest"))?);
                match (statement, sig) {
                    (Some(d), Some(s)) => {
                        st.by_statement.insert((acct, d), (digest, s));
                    }
                    (_, sig) => st.legacy.entry(acct).or_default().push((digest, sig)),
                }
            }
            st.journal = Some(f);
        }
        Ok(Self { key, state: Mutex::new(st) })
    }

    /// The journal of the key `pk` held with its seed at `seed_file`: `jorts-<first 16 bytes of
    /// the public key, hex>.journal` in the seed's directory, the one file for every process that
    /// holds the seed.
    #[must_use]
    pub fn journal_path(seed_file: &Path, pk: &[u8; jorts::PK_LEN]) -> std::path::PathBuf {
        seed_file.parent().unwrap_or_else(|| Path::new(".")).join(format!("jorts-{}.journal", hex(&pk[..16])))
    }

    /// The key of `seed` ([`jorts_key_from_seed`]), read from `seed_file`, with its journal at
    /// [`JortsSeat::journal_path`].
    pub fn beside(seed: &[u8; 32], seed_file: &Path) -> std::io::Result<Self> {
        let key = jorts_key_from_seed(seed);
        let path = Self::journal_path(seed_file, &key.public_key());
        Self::new(key, Some(&path))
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

    /// Releases this key can still sign: its leaves but the last, which no release takes.
    #[must_use]
    pub fn releases_left(&self) -> u32 {
        self.remaining().saturating_sub(1)
    }

    /// Sign `rel` with the next leaf, journaled first; the journaled signature again for the same
    /// release; refused for any other release for the same request account and statement digest
    /// (another response commitment, record count or masked secret), and when every leaf but the last,
    /// which [`JortsSeat::rotate`] keeps for the rotation, is spent. This is what makes a lying
    /// chain view only a liveness input to a session's one seat (`crate::chain`): a seat shown a
    /// commitment that never lands has released for that statement, and releases for it over
    /// nothing else.
    pub fn release(&self, rel: &SeatRelease) -> Result<Vec<u8>> {
        self.release_digest(&rel.request, &rel.statement_digest, rel.digest(&pqtlsn_crypto::keccak::Keccak256))
    }

    /// Sign a fact release ([`FactRelease`]) as [`JortsSeat::release`] signs a secret release: one
    /// release (of either kind) per request account and statement, journaled first.
    pub fn release_fact(&self, rel: &FactRelease) -> Result<Vec<u8>> {
        self.release_digest(&rel.request, &rel.statement_digest, rel.digest(&pqtlsn_crypto::keccak::Keccak256))
    }

    fn release_digest(&self, request: &[u8; 32], statement_digest: &[u8; 32], digest: [u8; 32]) -> Result<Vec<u8>> {
        let mut st = self.state.lock().map_err(|_| MpcError::Protocol("Jorts state"))?;
        if let Some(bound) = st.legacy.get(request) {
            return match bound.iter().find(|(d, s)| *d == digest && s.is_some()) {
                Some((_, Some(sig))) => Ok(sig.clone()),
                _ => Err(MpcError::Refused("this seat already released for this request account")),
            };
        }
        match st.by_statement.get(&(*request, *statement_digest)) {
            Some((d, sig)) if *d == digest => return Ok(sig.clone()),
            Some(_) => return Err(MpcError::Refused("this seat already released for this request and statement")),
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
            writeln!(f, "release-d {leaf} {} {} {} {}", hex(request), hex(statement_digest), hex(&digest), hex(&sig))
                .and_then(|()| f.sync_data())
                .map_err(|_| MpcError::Protocol("Jorts journal"))?;
        }
        st.next_leaf = leaf + 1;
        st.by_statement.insert((*request, *statement_digest), (digest, sig.clone()));
        Ok(sig)
    }

    /// Sign a root rotation ([`pqtlsn_sol_wire::ix::Rotation`]) with the key's last leaf, which no
    /// release ever takes, journaled first. Whatever the journal says of the other leaves (it may
    /// be lost or stale: then this is the recovery, docs/RUNNING_A_SEAT.md), the rotation never
    /// reuses a release's leaf (review K13). The same rotation again gets the journaled signature
    /// (a retry of a transaction that did not land); another rotation is refused, as a second
    /// message under the last leaf; after it the key signs no release. The new key takes over
    /// on-chain once the rotation lands.
    pub fn rotate(&self, rotation: &pqtlsn_sol_wire::ix::Rotation) -> Result<Vec<u8>> {
        let digest = rotation.digest(&pqtlsn_crypto::keccak::Keccak256);
        let mut st = self.state.lock().map_err(|_| MpcError::Protocol("Jorts state"))?;
        match &st.rotation {
            Some((d, sig)) if *d == digest => return Ok(sig.clone()),
            Some(_) => return Err(MpcError::Refused("this key signed another rotation: its last leaf signs once")),
            None => {}
        }
        let leaf = jorts::LEAVES as u32 - 1;
        let mut salt = [0u8; jorts::N];
        Prg::from_os().fill(&mut salt);
        let sig = self.key.sign(leaf, &digest, &salt).map(|s| s.to_vec()).ok_or(MpcError::Protocol("Jorts signing"))?;
        if let Some(f) = st.journal.as_mut() {
            writeln!(f, "rotate {} {}", hex(&digest), hex(&sig)).and_then(|()| f.sync_data()).map_err(|_| MpcError::Protocol("Jorts journal"))?;
        }
        st.next_leaf = jorts::LEAVES as u32;
        st.rotation = Some((digest, sig.clone()));
        Ok(sig)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use pqtlsn_crypto::keccak::Keccak256;

    fn rel(account: u8, resp: u8) -> SeatRelease {
        SeatRelease { program_id: [1; 32], request: [account; 32], statement_digest: [2; 32], resp_commit: [resp; 32], n_records: 3, masked: [4; 32] }
    }

    fn verify(pk: &[u8; jorts::PK_LEN], r: &SeatRelease, sig: &[u8]) -> Option<u32> {
        jorts::verify(&Keccak256, pk, &r.digest(&Keccak256), sig.try_into().ok()?)
    }

    fn journal(name: &str) -> std::path::PathBuf {
        let path = std::env::temp_dir().join(format!("pqtlsn-jorts-{name}-{}", std::process::id()));
        let _ = std::fs::remove_file(&path);
        path
    }

    /// A5, A14 and coordinator #9752: one release per request account and statement, the same one
    /// again is the journaled signature (no leaf spent), a leaf is never used twice, also across a
    /// restart.
    #[test]
    fn jorts_seat_releases_once_per_account_and_never_reuses_a_leaf() {
        let path = journal("release");
        let key = || JortsKey::generate([5; 32], [6; jorts::N]);
        let seat = JortsSeat::new(key(), Some(&path)).unwrap();
        let pk = seat.public_key();
        let (a, b, c) = (rel(1, 1), rel(1, 2), rel(2, 1));
        let sa = seat.release(&a).unwrap();
        assert_eq!(verify(&pk, &a, &sa), Some(0));
        // Another commitment for the same request account and statement: refused.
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

    /// A fact release shares the secret release's journal: one release of either kind per request
    /// account and statement; the same fact release again is the journaled signature; a fact
    /// release for another output (another posted fact) is refused.
    #[test]
    fn a_fact_release_is_journaled_with_the_share_releases() {
        let path = journal("fact");
        let seat = JortsSeat::new(JortsKey::generate([7; 32], [8; jorts::N]), Some(&path)).unwrap();
        let pk = seat.public_key();
        let fact = |r: SeatRelease, f: u8| FactRelease {
            program_id: r.program_id,
            request: r.request,
            statement_digest: r.statement_digest,
            resp_commit: r.resp_commit,
            n_records: r.n_records,
            fact: [f; 32],
        };
        let (a, b) = (rel(1, 1), rel(2, 1));
        let fa = fact(a, 1);
        let sig = seat.release_fact(&fa).unwrap();
        assert_eq!(jorts::verify(&Keccak256, &pk, &fa.digest(&Keccak256), sig.as_slice().try_into().unwrap()), Some(0));
        assert_eq!(seat.release_fact(&fa).unwrap(), sig);
        assert!(seat.release_fact(&fact(a, 2)).is_err(), "another fact for the same request and statement");
        assert!(seat.release(&a).is_err(), "a secret release after a fact release");
        seat.release(&b).unwrap();
        assert!(seat.release_fact(&fact(b, 1)).is_err(), "a fact release after a secret release");
        let _ = std::fs::remove_file(&path);
    }

    /// Design D7 and sol-review-3 L5, L2: a release is bound to (request account, statement
    /// digest): another statement for the address (another session, as after the address was
    /// closed and created again) gets a release of its own, the same statement over another
    /// commitment does not; journals of the former formats keep their accounts bound; the journal
    /// is named by the key beside its seed, and a journal of another key, or of no key, is refused.
    #[test]
    fn the_journal_is_the_keys_and_binds_a_request_per_statement() {
        let dir = std::env::temp_dir().join(format!("pqtlsn-jorts-beside-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let seed_file = dir.join("seat.seed");
        let seat = JortsSeat::beside(&[7; 32], &seed_file).unwrap();
        let path = JortsSeat::journal_path(&seed_file, &seat.public_key());
        assert!(path.exists() && path.starts_with(&dir));
        let (a, b) = (rel(1, 1), rel(1, 2));
        let sa = seat.release(&a).unwrap();
        assert!(seat.release(&b).is_err(), "the same request and statement, another commitment");
        assert!(seat.release(&SeatRelease { statement_digest: [8; 32], ..b }).is_ok(), "another session's statement");
        assert_eq!(seat.release(&a).unwrap(), sa);
        // Every process that holds the seed finds this journal, locked.
        assert!(JortsSeat::beside(&[7; 32], &seed_file).is_err(), "held by this process");
        drop(seat);
        let seat = JortsSeat::beside(&[7; 32], &seed_file).unwrap();
        assert_eq!(seat.release(&a).unwrap(), sa);
        assert!(seat.release(&b).is_err());
        drop(seat);
        // Another key's journal, or one without a key line, is refused.
        let other = JortsKey::generate([5; 32], [6; jorts::N]);
        assert!(JortsSeat::new(other, Some(&path)).is_err(), "the journal of another key");
        // A claim-keyed line of the former format binds its account to what it signed.
        let old = dir.join("old.journal");
        let k = JortsKey::generate([5; 32], [6; jorts::N]);
        let old_sig = vec![0xab; jorts::SIG_LEN];
        let d = rel(5, 1).digest(&Keccak256);
        std::fs::write(&old, format!("key {}\nrelease 3 {} 77 {} {}\n", hex(&k.public_key()), hex(&[5; 32]), hex(&d), hex(&old_sig))).unwrap();
        let seat = JortsSeat::new(k, Some(&old)).unwrap();
        assert_eq!(seat.remaining(), 1024 - 4);
        assert_eq!(seat.release(&rel(5, 1)).unwrap(), old_sig, "the journaled signature");
        assert!(seat.release(&SeatRelease { statement_digest: [8; 32], ..rel(5, 1) }).is_err(), "the account stays bound");
        drop(seat);
        let bare = dir.join("bare.journal");
        std::fs::write(&bare, format!("leaf 5 {} {}\n", hex(&[1; 32]), hex(&[9; 32]))).unwrap();
        assert!(JortsSeat::new(JortsKey::generate([5; 32], [6; jorts::N]), Some(&bare)).is_err(), "no key line");
        let _ = std::fs::remove_dir_all(&dir);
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
        let head = format!("key {}\n", hex(&key().public_key()));
        std::fs::write(&path, format!("{head}leaf 5 zz zz\n")).unwrap();
        assert!(JortsSeat::new(key(), Some(&path)).is_err(), "a malformed line");
        // A journal of the former statement-signing key: its leaves stay spent, its accounts bound.
        std::fs::write(&path, format!("{head}leaf 5 {} {}\n", hex(&[1; 32]), hex(&[9; 32]))).unwrap();
        let seat = JortsSeat::new(key(), Some(&path)).unwrap();
        assert_eq!(seat.remaining(), 1024 - 6);
        assert!(seat.release(&rel(1, 1)).is_err());
        let _ = std::fs::remove_file(&path);
    }

    /// Review K13 (Kimi, product path): after the journal is lost, the documented recovery (rotate
    /// with the reserved last leaf) signs with leaf 1023, not with the next leaf a fresh journal
    /// would give (leaf 0, which signed a release before the loss).
    #[test]
    fn a_rotation_after_a_lost_journal_signs_with_the_reserved_leaf() {
        let key = || JortsKey::generate([7; 32], [8; jorts::N]);
        let path = journal("lost");
        let seat = JortsSeat::new(key(), Some(&path)).unwrap();
        let first = seat.release(&rel(1, 1)).unwrap();
        assert_eq!(verify(&seat.public_key(), &rel(1, 1), &first), Some(0));
        drop(seat);
        std::fs::remove_file(&path).unwrap();
        let seat = JortsSeat::new(key(), Some(&path)).unwrap();
        let rotation = pqtlsn_sol_wire::ix::Rotation {
            program_id: [1; 32],
            seat: [2; 32],
            epoch: 0,
            new_pk_seed: [3; 20],
            new_pk_root: [4; 20],
            new_expiry: 99,
        };
        let sig = seat.rotate(&rotation).unwrap();
        assert_eq!(jorts::verify(&Keccak256, &seat.public_key(), &rotation.digest(&Keccak256), sig.as_slice().try_into().unwrap()), Some(1023));
        let _ = std::fs::remove_file(&path);
    }

    /// The last leaf is the rotation's: releases stop one short of it, the rotation signs with it
    /// (over `ix::Rotation::digest`, as the program checks), and nothing signs after it.
    #[test]
    fn the_last_leaf_is_kept_for_the_rotation() {
        let key = || JortsKey::generate([5; 32], [6; jorts::N]);
        let path = journal("rotate");
        std::fs::write(&path, format!("key {}\nleaf 1022 {} {}\n", hex(&key().public_key()), hex(&[9; 32]), hex(&[9; 32]))).unwrap();
        let seat = JortsSeat::new(key(), Some(&path)).unwrap();
        assert!(seat.release(&rel(1, 1)).is_err(), "leaf 1023 is not a release's");
        let rotation = pqtlsn_sol_wire::ix::Rotation {
            program_id: [1; 32],
            seat: [2; 32],
            epoch: 0,
            new_pk_seed: [3; 20],
            new_pk_root: [4; 20],
            new_expiry: 99,
        };
        let sig = seat.rotate(&rotation).unwrap();
        assert_eq!(jorts::verify(&Keccak256, &seat.public_key(), &rotation.digest(&Keccak256), sig.as_slice().try_into().unwrap()), Some(1023));
        // A retry of the same rotation, also after a restart, gets the same signature; another
        // rotation, or a release, gets nothing: the last leaf signs one message.
        assert_eq!(seat.rotate(&rotation).unwrap(), sig);
        drop(seat);
        let seat = JortsSeat::new(key(), Some(&path)).unwrap();
        assert_eq!(seat.rotate(&rotation).unwrap(), sig);
        assert!(seat.rotate(&pqtlsn_sol_wire::ix::Rotation { new_expiry: 100, ..rotation }).is_err(), "another rotation");
        assert!(seat.release(&rel(2, 2)).is_err(), "a release after the rotation");
        assert_eq!(seat.remaining(), 0);
        let _ = std::fs::remove_file(&path);
    }
}
