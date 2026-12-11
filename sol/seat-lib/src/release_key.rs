//! A seat's release key: the Jorts Everyday80 key ([`crate::jorts`]) the program pins for the
//! seat, with the journal that keeps it sound ([`JortsSeat`]), held in the serving process or in
//! the seat's signer process ([`crate::signer`]); both are a [`ReleaseKey`] to the seat's rule
//! ([`crate::chain::ChainSeat`]).

use crate::jorts::JortsKey;
use pqtlsn_crypto::rng::Prg;
use pqtlsn_crypto::{hex, parse_hex, parse_hex_array};
use pqtlsn_mpc::error::{MpcError, Result};
use pqtlsn_sol_wire::jorts;
use pqtlsn_sol_wire::release::SeatRelease;
use std::collections::HashMap;
use std::io::Write;
use std::path::Path;
use std::sync::Mutex;

/// The key a seat's releases are signed with, wherever it is held.
pub trait ReleaseKey: Send + Sync {
    /// The public key the seat account pins.
    fn public_key(&self) -> [u8; jorts::PK_LEN];
    /// The signature releasing `rel` ([`SeatRelease::digest`]) for the statement message
    /// `statement`, whose digest `rel` names.
    fn release(&self, statement: &[u8], rel: &SeatRelease) -> Result<Vec<u8>>;
}

/// The statement a release is for: the head of the statement message `message` is a deferred
/// statement (`pqtlsn/statement` kind 2) whose digest `rel` names. A release key signs for no
/// other.
pub fn released_statement(message: &[u8], rel: &SeatRelease) -> Result<pqtlsn_wire::statement::Statement> {
    use pqtlsn_wire::statement::{Kind, Statement};
    let st = pqtlsn_mpc::quorum::signed_part(message)
        .and_then(|s| Statement::from_bytes(s).ok())
        .filter(|s| s.kind() == Kind::SharedDeferred)
        .ok_or(MpcError::Refused("a release is for a deferred statement only"))?;
    if pqtlsn_mpc::quorum::statement_digest(message) != Some(rel.statement_digest) {
        return Err(MpcError::Refused("the release names another statement"));
    }
    Ok(st)
}

impl ReleaseKey for JortsSeat {
    fn public_key(&self) -> [u8; jorts::PK_LEN] {
        JortsSeat::public_key(self)
    }

    fn release(&self, statement: &[u8], rel: &SeatRelease) -> Result<Vec<u8>> {
        released_statement(statement, rel)?;
        JortsSeat::release(self, rel)
    }
}

/// A one-time-signature key's journal: a file named by the key, whose first line names the key
/// (`key <hex>`) and whose other lines record what each leaf signed. It is locked exclusively for
/// the life of this value (two processes never sign with one key and journal), every line is
/// synced before the signature it records leaves the process, and a journal that cannot be read
/// entirely, names another key or none, is an error, never an empty one. [`JortsSeat`] keeps its
/// releases here; a feeds source (`pqtlsn-sol feeds signed post`) its signed values.
pub struct LeafJournal {
    file: std::fs::File,
}

impl LeafJournal {
    /// Open (or create) the journal at `path` for the key `key` (hex): the journal and its
    /// records, each line split at spaces, in order.
    pub fn open(path: &Path, key: &str) -> std::io::Result<(Self, Vec<Vec<String>>)> {
        let bad = |what: &str| std::io::Error::new(std::io::ErrorKind::InvalidData, format!("Jorts journal: {what}"));
        let mut file = std::fs::OpenOptions::new().create(true).read(true).append(true).open(path)?;
        file.try_lock().map_err(|_| std::io::Error::new(std::io::ErrorKind::WouldBlock, "Jorts journal: held by another process"))?;
        let text = std::fs::read_to_string(path)?;
        let header = format!("key {key}");
        let mut lines = text.lines().filter(|l| !l.is_empty());
        match lines.next() {
            None => writeln!(file, "{header}").and_then(|()| file.sync_data())?,
            Some(first) if first == header => {}
            Some(first) if first.starts_with("key ") => return Err(bad("the journal of another key")),
            Some(_) => return Err(bad("no key line")),
        }
        Ok((Self { file }, lines.map(|l| l.split(' ').map(str::to_string).collect()).collect()))
    }

    /// Append one record, synced before this returns.
    pub fn append(&mut self, fields: &[&str]) -> std::io::Result<()> {
        writeln!(self.file, "{}", fields.join(" ")).and_then(|()| self.file.sync_data())
    }
}

/// A Jorts Everyday80 key ([`crate::jorts`]) with the journal that keeps it sound. The key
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
    /// The rotation this key signed with its last leaf: the rotation's digest and signature.
    rotation: Option<([u8; 32], Vec<u8>)>,
    journal: Option<LeafJournal>,
}

/// The Jorts Everyday80 key of a 32-byte seed: secret seed `Keccak-256("pqtlsn/jorts/sk" ||
/// seed)`, public seed the first 20 bytes of `Keccak-256("pqtlsn/jorts/pk" || seed)`.
#[must_use]
pub fn jorts_key_from_seed(seed: &[u8; 32]) -> JortsKey {
    use pqtlsn_wire::Keccak;
    let h = pqtlsn_crypto::keccak::Keccak256;
    let pk = h.hashv(&[b"pqtlsn/jorts/pk", seed]);
    JortsKey::generate(h.hashv(&[b"pqtlsn/jorts/sk", seed]), pk[..jorts::N].try_into().expect("20 of 32"))
}

impl JortsSeat {
    /// `key` with the journal at `journal`: a first line `key <public key>`, then lines
    /// `release-d <leaf> <request account> <statement digest> <digest> <signature>` (hex), and
    /// `rotate <digest> <signature>`, the key's rotation (with its last leaf; the key signs nothing else after it).
    /// A journal that names another key, or none, is refused. The file is locked exclusively until
    /// this value is dropped.
    pub fn new(key: JortsKey, journal: Option<&Path>) -> std::io::Result<Self> {
        let bad = |what: &str| std::io::Error::new(std::io::ErrorKind::InvalidData, format!("Jorts journal: {what}"));
        let mut st = JortsState { next_leaf: 0, by_statement: HashMap::new(), rotation: None, journal: None };
        if let Some(p) = journal {
            let (j, records) = LeafJournal::open(p, &hex(&key.public_key()))?;
            for r in records {
                let f: Vec<&str> = r.iter().map(String::as_str).collect();
                let sig_of = |s: &str| parse_hex(s).filter(|s| s.len() == jorts::SIG_LEN).ok_or_else(|| bad("signature"));
                if let ["rotate", digest, sig] = f[..] {
                    st.rotation = Some((parse_hex_array::<32>(digest).ok_or_else(|| bad("rotation digest"))?, sig_of(sig)?));
                    st.next_leaf = jorts::LEAVES as u32;
                    continue;
                }
                let ["release-d", n, acct, statement, digest, sig] = f[..] else { return Err(bad("unreadable line")) };
                let n: u32 = n.parse().map_err(|_| bad("leaf"))?;
                st.next_leaf = st.next_leaf.max(n + 1);
                let acct = parse_hex_array::<32>(acct).ok_or_else(|| bad("account"))?;
                let statement = parse_hex_array::<32>(statement).ok_or_else(|| bad("statement digest"))?;
                let digest = parse_hex_array::<32>(digest).ok_or_else(|| bad("digest"))?;
                st.by_statement.insert((acct, statement), (digest, sig_of(sig)?));
            }
            st.journal = Some(j);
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
    /// operator keeps it (its public key is the one the seat account pins).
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
    /// chain view only a liveness input to a session's one seat ([`crate::chain`]): a seat shown a
    /// commitment that never lands has released for that statement, and releases for it over
    /// nothing else.
    pub fn release(&self, rel: &SeatRelease) -> Result<Vec<u8>> {
        self.release_digest(&rel.request, &rel.statement_digest, rel.digest(&pqtlsn_crypto::keccak::Keccak256))
    }

    fn release_digest(&self, request: &[u8; 32], statement_digest: &[u8; 32], digest: [u8; 32]) -> Result<Vec<u8>> {
        let mut st = self.state.lock().map_err(|_| MpcError::Protocol("Jorts state"))?;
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
            f.append(&["release-d", &leaf.to_string(), &hex(request), &hex(statement_digest), &hex(&digest), &hex(&sig)])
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
            f.append(&["rotate", &hex(&digest), &hex(&sig)]).map_err(|_| MpcError::Protocol("Jorts journal"))?;
        }
        st.next_leaf = jorts::LEAVES as u32;
        st.rotation = Some((digest, sig.clone()));
        Ok(sig)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::jorts::JortsKey;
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

    /// Design D7 and sol-review-3 L5, L2: a release is bound to (request account, statement
    /// digest): another statement for the address (another session, as after the address was
    /// closed and created again) gets a release of its own, the same statement over another
    /// commitment does not; the journal is named by the key beside its seed, and a journal of
    /// another key, or of no key, or with a line of another format, is refused.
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
        // A line of a format this build does not write is refused, not skipped.
        let old = dir.join("old.journal");
        let k = JortsKey::generate([5; 32], [6; jorts::N]);
        let d = rel(5, 1).digest(&Keccak256);
        std::fs::write(&old, format!("key {}\nrelease 3 {} 77 {} {}\n", hex(&k.public_key()), hex(&[5; 32]), hex(&d), hex(&[0xab; jorts::SIG_LEN])))
            .unwrap();
        assert!(JortsSeat::new(k, Some(&old)).is_err(), "a line of another format");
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
        let spent = format!("release-d 1022 {} {} {} {}", hex(&[9; 32]), hex(&[9; 32]), hex(&[9; 32]), hex(&[0xab; jorts::SIG_LEN]));
        std::fs::write(&path, format!("key {}\n{spent}\n", hex(&key().public_key()))).unwrap();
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
