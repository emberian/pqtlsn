//! A seat's endorsing key: the Jorts Everyday80 key ([`crate::jorts`]) the program pins for the
//! seat, with the journal that keeps it sound ([`JortsSeat`]), held in the serving process or in
//! the seat's signer process ([`crate::signer`]); both are a [`ReleaseKey`] to the seat's rule
//! ([`crate::chain::ChainSeat`]). The key signs one [`Endorsement`] per session the seat accepts,
//! before the prover commits; the seat's release itself carries no signature (its token opens the
//! lock the endorsement signed).

use crate::jorts::JortsKey;
use pqtlsn_crypto::rng::Prg;
use pqtlsn_crypto::{hex, parse_hex, parse_hex_array};
use pqtlsn_mpc::error::{MpcError, Result};
use pqtlsn_sol_wire::jorts;
use pqtlsn_sol_wire::release::Endorsement;
use std::collections::HashMap;
use std::io::{Read, Write};
use std::path::Path;
use std::sync::Mutex;

/// The seat's Jorts key, wherever it is held.
pub trait ReleaseKey: Send + Sync {
    /// The public key the seat account pins.
    fn public_key(&self) -> [u8; jorts::PK_LEN];
    /// The key's height, which the seat account records (`account::seat::HEIGHT`).
    fn height(&self) -> usize;
    /// The signature on `e` ([`Endorsement::digest`]) for the statement message `statement`,
    /// whose digest `e` names, of a session `submitter` is to commit (which a signer process
    /// checks against the request itself, [`crate::signer`]).
    fn endorse(&self, statement: &[u8], submitter: &[u8; 32], e: &Endorsement) -> Result<Vec<u8>>;
}

/// The statement an endorsement is for: the head of the statement message `message` is a deferred
/// or sealed statement (`pqtlsn/statement` kind 2 or 4) whose digest `e` names. The key endorses
/// no other.
pub fn endorsed_statement(message: &[u8], e: &Endorsement) -> Result<pqtlsn_wire::statement::Statement> {
    use pqtlsn_wire::statement::{Kind, Statement};
    let st = pqtlsn_mpc::quorum::signed_part(message)
        .and_then(|s| Statement::from_bytes(s).ok())
        .filter(|s| matches!(s.kind(), Kind::SharedDeferred | Kind::SharedSealed))
        .ok_or(MpcError::Refused("an endorsement is for a deferred or sealed statement only"))?;
    if pqtlsn_mpc::quorum::statement_digest(message) != Some(e.statement_digest) {
        return Err(MpcError::Refused("the endorsement names another statement"));
    }
    Ok(st)
}

impl ReleaseKey for JortsSeat {
    fn public_key(&self) -> [u8; jorts::PK_LEN] {
        JortsSeat::public_key(self)
    }

    fn height(&self) -> usize {
        self.key.height()
    }

    fn endorse(&self, statement: &[u8], _submitter: &[u8; 32], e: &Endorsement) -> Result<Vec<u8>> {
        endorsed_statement(statement, e)?;
        JortsSeat::endorse(self, e)
    }
}

/// A one-time-signature key's journal: a file named by the key, whose first line names the key
/// (`key <hex>`) and whose other lines record what each leaf signed. It is locked exclusively for
/// the life of this value (two processes never sign with one key and journal), every line is
/// synced before the signature it records leaves the process, and a journal that cannot be read
/// entirely, names another key or none, is an error, never an empty one. [`JortsSeat`] keeps its
/// endorsements here; a feeds source (`pqtlsn-sol feeds signed post`) its signed values.
pub struct LeafJournal {
    file: std::fs::File,
}

impl LeafJournal {
    /// Open (or create) the journal at `path` for the key `key` (hex): the journal and its
    /// records, each line split at spaces, in order. Its owner's only (`pqtlsn_private_file`: 0600
    /// on Unix, an owner-only DACL on Windows), like the seeds beside it: what it signed is the
    /// seat's to tell. One an earlier build made under the umask (0664) is narrowed too.
    pub fn open(path: &Path, key: &str) -> std::io::Result<(Self, Vec<Vec<String>>)> {
        let bad = |what: &str| std::io::Error::new(std::io::ErrorKind::InvalidData, format!("Jorts journal: {what}"));
        #[cfg(not(all(target_arch = "wasm32", target_os = "unknown")))]
        let mut file = pqtlsn_private_file::open(path, pqtlsn_private_file::Create::Keep, pqtlsn_private_file::Access::ReadAppend)?;
        // A seat in a browser tab has no files: this fails as every file operation there does.
        #[cfg(all(target_arch = "wasm32", target_os = "unknown"))]
        let mut file = std::fs::OpenOptions::new().create(true).read(true).append(true).open(path)?;
        file.try_lock().map_err(|_| std::io::Error::new(std::io::ErrorKind::WouldBlock, "Jorts journal: held by another process"))?;
        // Read through the locked handle itself: on Windows, `LockFileEx` is mandatory per handle,
        // so opening `path` a second time (`fs::read_to_string`) fails with `ERROR_LOCK_VIOLATION`
        // (33), and reading the handle directly avoids any path-swap between lock and read.
        let mut text = String::new();
        file.read_to_string(&mut text)?;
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

/// What a seat keeps of a session it endorses, written before the endorsement's signature exists
/// ([`ReleaseJournal::record`]): enough to release the commitment the endorsement names after the
/// seat's process restarts.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Journaled {
    /// The endorsement as signed: the request, its instance and attempt, the statement digest,
    /// `R`, the lock and the commit-by slot (the program and seat are the journal's own).
    pub endorsement: Endorsement,
    /// The statement's engine byte (`pqtlsn_wire::statement::ENGINE_AUTHENTICATED` or
    /// `ENGINE_ASYMMETRIC`): only an authenticated-engine session is released after a restart.
    pub engine: u8,
    /// The release token whose lock the endorsement names.
    pub token: [u8; pqtlsn_sol_wire::release::TOKEN_LEN],
    /// This seat's `SATS_0 xor pad`, what its release posts.
    pub masked: [u8; pqtlsn_sol_wire::release::MASKED_LEN],
}

/// Where a seat keeps each endorsed session's [`Journaled`] before the signature exists: a file
/// ([`ReleaseJournal`]) for a seat process, the page's storage for a seat in a browser tab.
pub trait Journal: Send + Sync {
    /// Keep `j` durably (synced) before this returns; an error means it may not be kept, and the
    /// endorsement is not signed.
    fn record(&self, j: &Journaled) -> Result<()>;
    /// Every session kept, oldest first.
    fn entries(&self) -> Vec<Journaled>;
}

impl Journaled {
    /// The journal line of `self`: `endorsed <request> <instance> <attempt> <statement digest> <R>
    /// <lock> <commit_by> <engine> <token> <masked>` (hex; the slots, the attempt and the engine
    /// decimal). The program and the seat are the journal's own (its first line, `key <seat hex>`,
    /// names the seat).
    #[must_use]
    pub fn line(&self) -> String {
        let e = &self.endorsement;
        [
            "endorsed".to_string(),
            hex(&e.request),
            e.instance.to_string(),
            e.attempt.to_string(),
            hex(&e.statement_digest),
            hex(&e.resp_commit),
            hex(&e.lock),
            e.commit_by.to_string(),
            self.engine.to_string(),
            hex(&self.token),
            hex(&self.masked),
        ]
        .join(" ")
    }

    /// A journal line's fields read back, for seat `seat` of program `program`; `None` for a line
    /// of another format.
    #[must_use]
    pub fn parse(fields: &[&str], program: &[u8; 32], seat: &[u8; 32]) -> Option<Self> {
        let ["endorsed", request, instance, attempt, digest, resp, lock, commit_by, engine, token, masked] = fields[..] else { return None };
        let h32 = parse_hex_array::<32>;
        Some(Self {
            endorsement: Endorsement {
                program_id: *program,
                request: h32(request)?,
                instance: instance.parse().ok()?,
                attempt: attempt.parse().ok()?,
                seat: *seat,
                statement_digest: h32(digest)?,
                resp_commit: h32(resp)?,
                lock: h32(lock)?,
                commit_by: commit_by.parse().ok()?,
            },
            engine: engine.parse().ok()?,
            token: h32(token)?,
            masked: h32(masked)?,
        })
    }
}

/// A release journal's text read whole, for program `program`: the seat its first line names
/// (`key <seat hex>`) and its sessions. `None` unless every line reads. How a seat that reads its
/// journal from storage it does not hold open (a browser tab's) recovers it.
#[must_use]
pub fn parse_journal(text: &str, program: &[u8; 32]) -> Option<([u8; 32], Vec<Journaled>)> {
    let mut lines = text.lines().filter(|l| !l.is_empty());
    let seat = parse_hex_array::<32>(lines.next()?.strip_prefix("key ")?)?;
    let entries = lines.map(|l| Journaled::parse(&l.split(' ').collect::<Vec<_>>(), program, &seat)).collect::<Option<Vec<_>>>()?;
    Some((seat, entries))
}

/// The seat's release journal in a file: one line per endorsed session ([`Journaled::line`]), the
/// token and the masked secret with what the endorsement names, synced before the endorsement is
/// signed. It is the serving process's (the one that draws the token, holds the masked secret,
/// posts releases and restarts), never the signer's: the signer process holds the key and sees
/// only the lock, so it can endorse but never release, and a release after a restart needs
/// nothing from it. A [`LeafJournal`] whose first line names the seat account (`key <seat hex>`),
/// locked for the life of this value. The file is its owner's only (0600): its masked secrets
/// open the responses of commitments not yet released. A line is dropped once nothing can release
/// its session any more ([`ReleaseJournal::forget`], [`crate::chain::recover`]).
pub struct ReleaseJournal {
    seat: [u8; 32],
    program: [u8; 32],
    path: std::path::PathBuf,
    state: Mutex<(LeafJournal, Vec<Journaled>)>,
}

impl ReleaseJournal {
    /// The journal of seat account `seat` of program `program` at `path`, its lines read back; a
    /// journal of another seat, or with a line of another format, is refused.
    pub fn open(path: &Path, program: &[u8; 32], seat: &[u8; 32]) -> std::io::Result<Self> {
        let bad = || std::io::Error::new(std::io::ErrorKind::InvalidData, "release journal: unreadable line");
        let (journal, lines) = LeafJournal::open(path, &hex(seat))?;
        let entries = lines
            .iter()
            .map(|l| Journaled::parse(&l.iter().map(String::as_str).collect::<Vec<_>>(), program, seat).ok_or_else(bad))
            .collect::<std::io::Result<Vec<_>>>()?;
        Ok(Self { seat: *seat, program: *program, path: path.to_path_buf(), state: Mutex::new((journal, entries)) })
    }

    /// Drop the lines of the sessions whose release locks are `locks` (sessions nothing can release
    /// any more): the journal is written again without them to a file beside it, locked, synced
    /// and owner-only (0600), which then replaces it (a crash leaves the old journal or the new
    /// one, whole). Returns how many lines it dropped. The leaf journal ([`JortsSeat`]) is never
    /// rewritten: its lines are what keeps a leaf from signing twice.
    pub fn forget(&self, locks: &[[u8; 32]]) -> std::io::Result<usize> {
        let mut st = self.state.lock().map_err(|_| std::io::Error::other("release journal"))?;
        let kept: Vec<Journaled> = st.1.iter().filter(|j| !locks.contains(&j.endorsement.lock)).copied().collect();
        let dropped = st.1.len() - kept.len();
        if dropped == 0 {
            return Ok(0);
        }
        // A name no reader of journals takes for one (they look for `releases-*.journal`). Only
        // this value writes it (it holds the journal's lock): what a crash left there is stale.
        let name = self.path.file_name().and_then(|n| n.to_str()).unwrap_or("releases.journal");
        let next = self.path.with_file_name(format!(".{name}.next"));
        let _ = std::fs::remove_file(&next);
        #[cfg(not(all(target_arch = "wasm32", target_os = "unknown")))]
        let mut file = pqtlsn_private_file::open(&next, pqtlsn_private_file::Create::New, pqtlsn_private_file::Access::ReadAppend)?;
        #[cfg(all(target_arch = "wasm32", target_os = "unknown"))]
        let mut file = std::fs::OpenOptions::new().create_new(true).read(true).append(true).open(&next)?;
        file.try_lock().map_err(|_| std::io::Error::new(std::io::ErrorKind::WouldBlock, "release journal: held by another process"))?;
        let mut text = format!("key {}\n", hex(&self.seat));
        for j in &kept {
            text.push_str(&j.line());
            text.push('\n');
        }
        file.write_all(text.as_bytes())?;
        file.sync_all()?;
        std::fs::rename(&next, &self.path)?;
        #[cfg(unix)]
        if let Some(dir) = self.path.parent() {
            std::fs::File::open(dir)?.sync_all()?;
        }
        // The old file's lock goes with it; the new one is already held.
        *st = (LeafJournal { file }, kept);
        Ok(dropped)
    }

    /// The journal of seat `seat` in the directory `dir`: `releases-<first 16 bytes of the seat
    /// address, hex>.journal`.
    #[must_use]
    pub fn path_in(dir: &Path, seat: &[u8; 32]) -> std::path::PathBuf {
        dir.join(format!("releases-{}.journal", hex(&seat[..16])))
    }

    /// Read the journal's current on-disk contents through the locked handle itself (on Windows,
    /// `fs::read_to_string` on a second handle fails with `ERROR_LOCK_VIOLATION` while the lock is
    /// held).
    #[cfg(test)]
    pub(crate) fn read_text(&self) -> std::io::Result<String> {
        use std::io::{Seek, SeekFrom};
        let mut st = self.state.lock().map_err(|_| std::io::Error::other("release journal"))?;
        st.0.file.seek(SeekFrom::Start(0))?;
        let mut text = String::new();
        st.0.file.read_to_string(&mut text)?;
        Ok(text)
    }
}

impl Journal for ReleaseJournal {
    /// Append `j`, synced before this returns; refused for an endorsement of another seat or
    /// program than the journal's.
    fn record(&self, j: &Journaled) -> Result<()> {
        let e = &j.endorsement;
        if e.seat != self.seat || e.program_id != self.program {
            return Err(MpcError::Protocol("a release journal keeps its own seat's endorsements"));
        }
        let mut st = self.state.lock().map_err(|_| MpcError::Protocol("release journal"))?;
        let line = j.line();
        st.0.append(&line.split(' ').collect::<Vec<_>>()).map_err(|_| MpcError::Protocol("release journal"))?;
        st.1.push(*j);
        Ok(())
    }

    fn entries(&self) -> Vec<Journaled> {
        self.state.lock().map_or_else(|_| Vec::new(), |s| s.1.clone())
    }
}

/// A Jorts Everyday80 key ([`crate::jorts`]) with the journal that keeps it sound. The key
/// signs endorsements ([`Endorsement`]): one per request account and statement digest (a session
/// names its statement, so this is one per session; a request address closed and created again is
/// a new session and another statement: sol-review-3 L5), and each of its `2^h` leaves once, in
/// order. A leaf is spent when the seat endorses, whether or not the prover then commits. The
/// journal is named by the public key, beside the seed ([`JortsSeat::beside`]), and its first line
/// names the key, so every process that holds the seed finds the one journal (sol-review-3 L2).
/// Before a signature leaves this process the journal holds the leaf and what it signed (request,
/// statement digest, release lock), synced (plan attacks A5 and A14): an endorsement with another
/// lock for the same request and statement is refused, and the same endorsement asked again gets
/// the very signature journaled, so a retry never spends a leaf. The journal is read back at
/// start, and a journal it cannot read entirely is an error, never an empty one; it is locked for
/// the life of the key, so two processes never sign with one key and journal.
pub struct JortsSeat {
    key: JortsKey,
    state: Mutex<JortsState>,
}

/// What a leaf endorsed for one request and statement: the release lock, the endorsement's
/// digest and the signature.
type Endorsed = ([u8; 32], [u8; 32], Vec<u8>);

struct JortsState {
    next_leaf: u32,
    /// Per request account and statement digest: what the key endorsed for it.
    by_statement: HashMap<([u8; 32], [u8; 32]), Endorsed>,
    /// The rotation this key signed with its last leaf: the rotation's digest and signature.
    rotation: Option<([u8; 32], Vec<u8>)>,
    journal: Option<LeafJournal>,
}

/// The secret and public seeds of the Jorts key of `height` of a 32-byte seed: secret seed
/// `Keccak-256("pqtlsn/jorts/sk" || height || seed)`, public seed the first 20 bytes of
/// `Keccak-256("pqtlsn/jorts/pk" || height || seed)`. The height is in both: the addresses of a
/// leaf's hashes do not name the tree's height, so one seed's keys of two heights would otherwise
/// share every leaf's chains, and a leaf signing under each key would be one leaf signing twice.
#[must_use]
pub fn jorts_seeds(seed: &[u8; 32], height: usize) -> ([u8; 32], [u8; jorts::N]) {
    use pqtlsn_wire::Keccak;
    let h = pqtlsn_crypto::keccak::Keccak256;
    let tag = [height as u8];
    let pk = h.hashv(&[b"pqtlsn/jorts/pk", &tag, seed]);
    (h.hashv(&[b"pqtlsn/jorts/sk", &tag, seed]), pk[..jorts::N].try_into().expect("20 of 32"))
}

/// The Jorts Everyday80 key of `height` of a 32-byte seed ([`jorts_seeds`]), made now: about
/// `1,026 · 2^height` Keccak-256 calls on the machine's threads (height 16: 22 s on one M2 Max
/// core, 8.5 s on two, 2.5 s on twelve; about 13 s estimated on a 2-vCPU TD).
#[must_use]
pub fn jorts_key_from_seed(seed: &[u8; 32], height: usize) -> JortsKey {
    let (sk, pk) = jorts_seeds(seed, height);
    JortsKey::generate(sk, pk, height)
}

/// The key of `seed` and `height` ([`jorts_key_from_seed`]), its public tree kept in `dir`: the
/// leaf digests ([`JortsKey::leaf_digests`]) in `jorts-<first 16 bytes of pk_seed, hex>-h<height>.leaves`,
/// read back if they are there (the key is then rebuilt in `2^height` calls instead of made), made
/// and written (owner-only, then renamed into place) if not. The file holds nothing secret, and
/// leaves that are not the key's make a key of another root, which signs nothing under the seat's
/// (`JortsKey::from_leaves`); a file of the wrong length is made again. A seat process restarting,
/// and every command that reads the seat's key, thereby skips the key generation.
pub fn cached_key(seed: &[u8; 32], height: usize, dir: &Path) -> std::io::Result<JortsKey> {
    let (sk, pk) = jorts_seeds(seed, height);
    let path = dir.join(format!("jorts-{}-h{height}.leaves", hex(&pk[..16])));
    if let Ok(bytes) = std::fs::read(&path) {
        let leaves: Vec<[u8; jorts::N]> = bytes.chunks_exact(jorts::N).map(|c| c.try_into().expect("N bytes")).collect();
        if bytes.len() % jorts::N == 0 {
            if let Some(k) = JortsKey::from_leaves(sk, pk, height, leaves) {
                return Ok(k);
            }
        }
    }
    let key = JortsKey::generate(sk, pk, height);
    let next = dir.join(format!(".jorts-{}-h{height}.leaves.next", hex(&pk[..16])));
    #[cfg(not(all(target_arch = "wasm32", target_os = "unknown")))]
    let mut f = pqtlsn_private_file::open(&next, pqtlsn_private_file::Create::Truncate, pqtlsn_private_file::Access::Write)?;
    #[cfg(all(target_arch = "wasm32", target_os = "unknown"))]
    let mut f = std::fs::OpenOptions::new().create(true).write(true).truncate(true).open(&next)?;
    f.write_all(key.leaf_digests().as_flattened())?;
    f.sync_all()?;
    std::fs::rename(&next, &path)?;
    Ok(key)
}

impl JortsSeat {
    /// `key` with the journal at `journal`: a first line `key <public key>`, then lines
    /// `endorse <leaf> <request account> <statement digest> <lock> <digest> <signature>` (hex),
    /// and `rotate <digest> <signature>`, the key's rotation (with its last leaf; the key signs
    /// nothing else after it). A journal that names another key, or none, or holds a line of
    /// another format, is refused. The file is locked exclusively until this value is dropped.
    pub fn new(key: JortsKey, journal: Option<&Path>) -> std::io::Result<Self> {
        let bad = |what: &str| std::io::Error::new(std::io::ErrorKind::InvalidData, format!("Jorts journal: {what}"));
        let mut st = JortsState { next_leaf: 0, by_statement: HashMap::new(), rotation: None, journal: None };
        let leaves = jorts::leaves(key.height()) as u32;
        if let Some(p) = journal {
            let (j, records) = LeafJournal::open(p, &hex(&key.public_key()))?;
            for r in records {
                let f: Vec<&str> = r.iter().map(String::as_str).collect();
                let sig_len = jorts::sig_len(key.height());
                let sig_of = |s: &str| parse_hex(s).filter(|s| s.len() == sig_len).ok_or_else(|| bad("signature"));
                let h32 = |s: &str, what: &str| parse_hex_array::<32>(s).ok_or_else(|| bad(what));
                if let ["rotate", digest, sig] = f[..] {
                    st.rotation = Some((h32(digest, "rotation digest")?, sig_of(sig)?));
                    st.next_leaf = leaves;
                    continue;
                }
                let ["endorse", n, acct, statement, lock, digest, sig] = f[..] else { return Err(bad("unreadable line")) };
                let n: u32 = n.parse().ok().filter(|n| *n < leaves - 1).ok_or_else(|| bad("leaf"))?;
                st.next_leaf = st.next_leaf.max(n + 1);
                let key = (h32(acct, "account")?, h32(statement, "statement digest")?);
                st.by_statement.insert(key, (h32(lock, "lock")?, h32(digest, "digest")?, sig_of(sig)?));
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

    /// The key of `seed` and `height`, read from `seed_file`, its public tree kept beside it
    /// ([`cached_key`]), with its journal at [`JortsSeat::journal_path`].
    pub fn beside(seed: &[u8; 32], seed_file: &Path, height: usize) -> std::io::Result<Self> {
        let key = cached_key(seed, height, seed_file.parent().unwrap_or_else(|| Path::new(".")))?;
        let path = Self::journal_path(seed_file, &key.public_key());
        Self::new(key, Some(&path))
    }

    #[must_use]
    pub fn public_key(&self) -> [u8; jorts::PK_LEN] {
        self.key.public_key()
    }

    /// The key's height: `2^height` leaves.
    #[must_use]
    pub fn height(&self) -> usize {
        self.key.height()
    }

    /// Leaves left.
    #[must_use]
    pub fn remaining(&self) -> u32 {
        let leaves = jorts::leaves(self.key.height()) as u32;
        self.state.lock().map_or(0, |s| leaves - s.next_leaf.min(leaves))
    }

    /// Sessions this key can still endorse: its leaves but the last, which no endorsement takes.
    #[must_use]
    pub fn endorsements_left(&self) -> u32 {
        self.remaining().saturating_sub(1)
    }

    /// Sign `e` with the next leaf, journaled first; the journaled signature again for the same
    /// endorsement; refused for any other endorsement for the same request account and statement
    /// digest (another release lock above all: a second lock would let a second token release the
    /// one commitment), and when every leaf but the last, which [`JortsSeat::rotate`] keeps for
    /// the rotation, is spent.
    pub fn endorse(&self, e: &Endorsement) -> Result<Vec<u8>> {
        let digest = e.digest(&pqtlsn_crypto::keccak::Keccak256);
        let mut st = self.state.lock().map_err(|_| MpcError::Protocol("Jorts state"))?;
        match st.by_statement.get(&(e.request, e.statement_digest)) {
            Some((_, d, sig)) if *d == digest => return Ok(sig.clone()),
            Some((lock, _, _)) if *lock != e.lock => {
                return Err(MpcError::Refused("this seat endorsed this request and statement under another lock"))
            }
            Some(_) => return Err(MpcError::Refused("this seat endorsed this request and statement for another program or seat")),
            None => {}
        }
        let leaf = st.next_leaf;
        // The last leaf is kept for the rotation to the next key.
        if leaf as usize + 1 >= jorts::leaves(self.key.height()) {
            return Err(MpcError::Refused("the Jorts key's endorsing leaves are spent: rotate its root, or register a new seat if it is attested"));
        }
        let mut salt = [0u8; jorts::N];
        Prg::from_os().fill(&mut salt);
        let sig = self.key.sign(leaf, &digest, &salt).ok_or(MpcError::Protocol("Jorts signing"))?;
        if let Some(f) = st.journal.as_mut() {
            f.append(&["endorse", &leaf.to_string(), &hex(&e.request), &hex(&e.statement_digest), &hex(&e.lock), &hex(&digest), &hex(&sig)])
                .map_err(|_| MpcError::Protocol("Jorts journal"))?;
        }
        st.next_leaf = leaf + 1;
        st.by_statement.insert((e.request, e.statement_digest), (e.lock, digest, sig.clone()));
        Ok(sig)
    }

    /// Sign a root rotation ([`pqtlsn_sol_wire::ix::Rotation`]) with the key's last leaf, which no
    /// endorsement ever takes, journaled first. Whatever the journal says of the other leaves (it may
    /// be lost or stale: then this is the recovery, docs/RUNNING_A_SEAT.md), the rotation never
    /// reuses an endorsement's leaf (review K13). The same rotation again gets the journaled signature
    /// (a retry of a transaction that did not land); another rotation is refused, as a second
    /// message under the last leaf; after it the key endorses nothing. The new key takes over
    /// on-chain once the rotation lands.
    pub fn rotate(&self, rotation: &pqtlsn_sol_wire::ix::Rotation) -> Result<Vec<u8>> {
        let digest = rotation.digest(&pqtlsn_crypto::keccak::Keccak256);
        let mut st = self.state.lock().map_err(|_| MpcError::Protocol("Jorts state"))?;
        match &st.rotation {
            Some((d, sig)) if *d == digest => return Ok(sig.clone()),
            Some(_) => return Err(MpcError::Refused("this key signed another rotation: its last leaf signs once")),
            None => {}
        }
        let leaves = jorts::leaves(self.key.height()) as u32;
        let leaf = leaves - 1;
        let mut salt = [0u8; jorts::N];
        Prg::from_os().fill(&mut salt);
        let sig = self.key.sign(leaf, &digest, &salt).ok_or(MpcError::Protocol("Jorts signing"))?;
        if let Some(f) = st.journal.as_mut() {
            f.append(&["rotate", &hex(&digest), &hex(&sig)]).map_err(|_| MpcError::Protocol("Jorts journal"))?;
        }
        st.next_leaf = leaves;
        st.rotation = Some((digest, sig.clone()));
        Ok(sig)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::jorts::JortsKey;
    use pqtlsn_crypto::keccak::Keccak256;

    /// The journal is its owner's only, made so and narrowed so when an earlier build left it
    /// readable by others.
    #[cfg(unix)]
    #[test]
    fn the_journal_is_the_owners_only() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("pqtlsn-journal-mode-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let mode = |p: &Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
        let fresh = dir.join("fresh.journal");
        drop(LeafJournal::open(&fresh, "aa").unwrap());
        assert_eq!(mode(&fresh), 0o600);
        let old = dir.join("old.journal");
        std::fs::write(&old, "key aa\n").unwrap();
        std::fs::set_permissions(&old, std::fs::Permissions::from_mode(0o664)).unwrap();
        drop(LeafJournal::open(&old, "aa").unwrap());
        assert_eq!(mode(&old), 0o600);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// An endorsement of statement `[2; 32]` for request account `[account; 32]` under the lock
    /// `[lock; 32]`.
    fn end(account: u8, lock: u8) -> Endorsement {
        Endorsement {
            program_id: [1; 32],
            request: [account; 32],
            instance: 7,
            attempt: 2,
            seat: [3; 32],
            statement_digest: [2; 32],
            resp_commit: [4; 32],
            lock: [lock; 32],
            commit_by: 900,
        }
    }

    fn verify(pk: &[u8; jorts::PK_LEN], e: &Endorsement, sig: &[u8]) -> Option<u32> {
        jorts::verify(&Keccak256, pk, 10, &e.digest(&Keccak256), sig)
    }

    /// A key of a seat process's height (65,536 leaves): made once, then rebuilt from its leaves
    /// for each use (a `JortsSeat` owns its key).
    fn seat_key() -> JortsKey {
        static K: std::sync::OnceLock<JortsKey> = std::sync::OnceLock::new();
        let k = K.get_or_init(|| JortsKey::generate([0x16; 32], [0x61; jorts::N], jorts::SEAT_HEIGHT));
        JortsKey::from_leaves([0x16; 32], [0x61; jorts::N], jorts::SEAT_HEIGHT, k.leaf_digests().to_vec()).unwrap()
    }

    fn journal(name: &str) -> std::path::PathBuf {
        let path = std::env::temp_dir().join(format!("pqtlsn-jorts-{name}-{}", std::process::id()));
        let _ = std::fs::remove_file(&path);
        path
    }

    /// A5, A14: one endorsement per request account and statement, its lock fixed by the first:
    /// the same one again is the journaled signature (no leaf spent), another lock for the pair
    /// is refused, a leaf is never used twice, also across a restart.
    #[test]
    fn jorts_seat_endorses_once_per_account_and_statement_and_never_reuses_a_leaf() {
        let path = journal("endorse");
        let key = || JortsKey::generate([5; 32], [6; jorts::N], 10);
        let seat = JortsSeat::new(key(), Some(&path)).unwrap();
        let pk = seat.public_key();
        let (a, b, c) = (end(1, 1), end(1, 2), end(2, 1));
        let sa = seat.endorse(&a).unwrap();
        assert_eq!(verify(&pk, &a, &sa), Some(0));
        // Another lock for the same request account and statement: refused, no leaf spent.
        assert!(seat.endorse(&b).is_err());
        assert!(seat.endorse(&Endorsement { seat: [4; 32], ..a }).is_err(), "the same pair for another seat");
        assert_eq!(seat.remaining(), 1024 - 1);
        assert_eq!(ReleaseKey::height(&seat), 10);
        // The same endorsement again: the very signature, no leaf spent; another account: the next leaf.
        assert_eq!(seat.endorse(&a).unwrap(), sa);
        assert_eq!(verify(&pk, &c, &seat.endorse(&c).unwrap()), Some(1));
        // Two processes never hold one journal.
        assert!(JortsSeat::new(key(), Some(&path)).is_err(), "the journal is locked");
        drop(seat);
        // Restarted from the journal: leaves 0 and 1 spent, both pairs bound to their locks, the
        // signature kept.
        let seat = JortsSeat::new(key(), Some(&path)).unwrap();
        assert_eq!(seat.remaining(), 1024 - 2);
        assert_eq!(seat.endorsements_left(), 1024 - 3);
        assert!(seat.endorse(&b).is_err(), "another lock, after the restart");
        assert_eq!(seat.endorse(&a).unwrap(), sa);
        assert_eq!(verify(&pk, &end(3, 1), &seat.endorse(&end(3, 1)).unwrap()), Some(2));
        drop(seat);
        let _ = std::fs::remove_file(&path);
    }

    /// Design D7 and sol-review-3 L5, L2: an endorsement is bound to (request account, statement
    /// digest): another statement for the address (another session, as after the address was
    /// closed and created again) gets one of its own, the same statement under another lock does
    /// not; the journal is named by the key beside its seed, and a journal of another key, or of
    /// no key, or with a line of another format, is refused.
    #[test]
    fn the_journal_is_the_keys_and_binds_a_request_per_statement() {
        let dir = std::env::temp_dir().join(format!("pqtlsn-jorts-beside-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let seed_file = dir.join("seat.seed");
        let seat = JortsSeat::beside(&[7; 32], &seed_file, 10).unwrap();
        let path = JortsSeat::journal_path(&seed_file, &seat.public_key());
        assert!(path.exists() && path.starts_with(&dir));
        let (a, b) = (end(1, 1), end(1, 2));
        let sa = seat.endorse(&a).unwrap();
        assert!(seat.endorse(&b).is_err(), "the same request and statement, another lock");
        assert!(seat.endorse(&Endorsement { statement_digest: [8; 32], ..b }).is_ok(), "another session's statement");
        assert_eq!(seat.endorse(&a).unwrap(), sa);
        // Every process that holds the seed finds this journal, locked.
        assert!(JortsSeat::beside(&[7; 32], &seed_file, 10).is_err(), "held by this process");
        drop(seat);
        let seat = JortsSeat::beside(&[7; 32], &seed_file, 10).unwrap();
        assert_eq!(seat.endorse(&a).unwrap(), sa);
        assert!(seat.endorse(&b).is_err());
        drop(seat);
        // Another key's journal, or one without a key line, is refused.
        let other = JortsKey::generate([5; 32], [6; jorts::N], 10);
        assert!(JortsSeat::new(other, Some(&path)).is_err(), "the journal of another key");
        // A line of a format this build does not write (a signed release's) is refused, not skipped.
        let old = dir.join("old.journal");
        let k = JortsKey::generate([5; 32], [6; jorts::N], 10);
        let d = end(5, 1).digest(&Keccak256);
        let line = format!("release-d 3 {} {} {} {}", hex(&[5; 32]), hex(&[2; 32]), hex(&d), hex(&[0xab; jorts::sig_len(10)]));
        std::fs::write(&old, format!("key {}\n{line}\n", hex(&k.public_key()))).unwrap();
        assert!(JortsSeat::new(k, Some(&old)).is_err(), "a line of another format");
        let bare = dir.join("bare.journal");
        std::fs::write(&bare, format!("leaf 5 {} {}\n", hex(&[1; 32]), hex(&[9; 32]))).unwrap();
        assert!(JortsSeat::new(JortsKey::generate([5; 32], [6; jorts::N], 10), Some(&bare)).is_err(), "no key line");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Fix 4: a release journal keeps the token and the masked secret with everything the
    /// endorsement names, read back alike from its file and from its text (a browser tab reads its
    /// page storage's copy); a journal of another seat, or a line of another format, is refused.
    #[test]
    fn a_release_journal_reads_back_from_its_file_and_its_text() {
        let path = journal("releases");
        let (program, seat) = ([1; 32], [3; 32]);
        let j = |account: u8, engine: u8| Journaled {
            endorsement: end(account, account),
            engine,
            token: [account ^ 0x70; 32],
            masked: [account ^ 0x22; 32],
        };
        let written = [j(1, 1), j(2, 0)];
        {
            let rj = ReleaseJournal::open(&path, &program, &seat).unwrap();
            for w in &written {
                rj.record(w).unwrap();
            }
            assert!(
                rj.record(&Journaled { endorsement: Endorsement { seat: [4; 32], ..written[0].endorsement }, ..written[0] }).is_err(),
                "another seat's"
            );
            assert!(ReleaseJournal::open(&path, &program, &seat).is_err(), "held by this value");
        }
        assert_eq!(ReleaseJournal::open(&path, &program, &seat).unwrap().entries(), written);
        let text = std::fs::read_to_string(&path).unwrap();
        assert_eq!(parse_journal(&text, &program), Some((seat, written.to_vec())));
        assert!(ReleaseJournal::open(&path, &program, &[4; 32]).is_err(), "the journal of another seat");
        assert_eq!(parse_journal(&format!("{text}endorse 1 2\n"), &program), None, "a line of another format");
        let _ = std::fs::remove_file(&path);
    }

    /// sol-review-2 G3(a): a journal that cannot be read entirely is an error, never a fresh key.
    #[test]
    fn an_unreadable_journal_is_refused_not_restarted_at_leaf_zero() {
        let key = || JortsKey::generate([5; 32], [6; jorts::N], 10);
        let path = journal("bad");
        let seat = JortsSeat::new(key(), Some(&path)).unwrap();
        seat.endorse(&end(1, 1)).unwrap();
        drop(seat);
        let mut bytes = std::fs::read(&path).unwrap();
        bytes.extend_from_slice(b"\xff\n");
        std::fs::write(&path, &bytes).unwrap();
        assert!(JortsSeat::new(key(), Some(&path)).is_err(), "a non-UTF-8 byte");
        let head = format!("key {}\n", hex(&key().public_key()));
        std::fs::write(&path, format!("{head}leaf 5 zz zz\n")).unwrap();
        assert!(JortsSeat::new(key(), Some(&path)).is_err(), "a malformed line");
        // An endorsement on a leaf past the key's endorsing ones (the last is the rotation's).
        let past =
            format!("endorse 1023 {} {} {} {} {}", hex(&[9; 32]), hex(&[9; 32]), hex(&[9; 32]), hex(&[9; 32]), hex(&[0xab; jorts::sig_len(10)]));
        std::fs::write(&path, format!("{head}{past}\n")).unwrap();
        assert!(JortsSeat::new(key(), Some(&path)).is_err(), "the rotation's leaf as an endorsement's");
        let _ = std::fs::remove_file(&path);
    }

    /// Review K13 (Kimi, product path): after the journal is lost, the documented recovery (rotate
    /// with the reserved last leaf) signs with the last leaf (65,535 at the seat's height), not
    /// with the next leaf a fresh journal would give (leaf 0, which signed an endorsement before
    /// the loss).
    #[test]
    fn a_rotation_after_a_lost_journal_signs_with_the_reserved_leaf() {
        let key = seat_key;
        let verify =
            |pk: &[u8; jorts::PK_LEN], e: &Endorsement, sig: &[u8]| jorts::verify(&Keccak256, pk, jorts::SEAT_HEIGHT, &e.digest(&Keccak256), sig);
        let path = journal("lost");
        let seat = JortsSeat::new(key(), Some(&path)).unwrap();
        let first = seat.endorse(&end(1, 1)).unwrap();
        assert_eq!(verify(&seat.public_key(), &end(1, 1), &first), Some(0));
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
        assert_eq!(jorts::verify(&Keccak256, &seat.public_key(), jorts::SEAT_HEIGHT, &rotation.digest(&Keccak256), &sig), Some(65_535));
        drop(seat);
        let _ = std::fs::remove_file(&path);
    }

    /// The last leaf is the rotation's, at the seat's height: endorsements stop one short of it
    /// (65,534 of them: leaves 0 to 65,533), the rotation signs with leaf 65,535 (over
    /// `ix::Rotation::digest`, as the program checks), and nothing signs after it.
    #[test]
    fn the_last_leaf_is_kept_for_the_rotation() {
        let key = seat_key;
        let path = journal("rotate");
        const H: usize = jorts::SEAT_HEIGHT;
        let h = H;
        let fresh = JortsSeat::new(key(), None).unwrap();
        assert_eq!((fresh.remaining(), fresh.endorsements_left()), (65_536, 65_535));
        let spent =
            format!("endorse 65533 {} {} {} {} {}", hex(&[9; 32]), hex(&[9; 32]), hex(&[9; 32]), hex(&[9; 32]), hex(&[0xab; jorts::sig_len(H)]));
        std::fs::write(&path, format!("key {}\n{spent}\n", hex(&key().public_key()))).unwrap();
        let seat = JortsSeat::new(key(), Some(&path)).unwrap();
        assert_eq!((seat.remaining(), seat.endorsements_left()), (2, 1), "leaf 65,534 left to endorse, then the rotation's");
        let sig = seat.endorse(&end(1, 1)).unwrap();
        assert_eq!(jorts::verify(&Keccak256, &seat.public_key(), h, &end(1, 1).digest(&Keccak256), &sig), Some(65_534));
        assert!(seat.endorse(&end(3, 3)).is_err(), "leaf 65,535 is not an endorsement's");
        let rotation = pqtlsn_sol_wire::ix::Rotation {
            program_id: [1; 32],
            seat: [2; 32],
            epoch: 0,
            new_pk_seed: [3; 20],
            new_pk_root: [4; 20],
            new_expiry: 99,
        };
        let sig = seat.rotate(&rotation).unwrap();
        assert_eq!(jorts::verify(&Keccak256, &seat.public_key(), h, &rotation.digest(&Keccak256), &sig), Some(65_535));
        // A retry of the same rotation, also after a restart, gets the same signature; another
        // rotation, or an endorsement, gets nothing: the last leaf signs one message.
        assert_eq!(seat.rotate(&rotation).unwrap(), sig);
        drop(seat);
        let seat = JortsSeat::new(key(), Some(&path)).unwrap();
        assert_eq!(seat.rotate(&rotation).unwrap(), sig);
        assert!(seat.rotate(&pqtlsn_sol_wire::ix::Rotation { new_expiry: 100, ..rotation }).is_err(), "another rotation");
        assert!(seat.endorse(&end(2, 2)).is_err(), "an endorsement after the rotation");
        assert_eq!(seat.remaining(), 0);
        drop(seat);
        let _ = std::fs::remove_file(&path);
    }

    /// The key's public tree is kept beside the seed: made and written the first time, read back
    /// after (the same key, no generation), made again over a file of the wrong length. One seed's
    /// keys of two heights share no leaf: their seeds differ.
    #[test]
    fn the_public_tree_is_kept_beside_the_seed() {
        let dir = std::env::temp_dir().join(format!("pqtlsn-jorts-cache-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let made = cached_key(&[3; 32], 9, &dir).unwrap();
        assert_eq!(made.public_key(), jorts_key_from_seed(&[3; 32], 9).public_key());
        let files: Vec<_> = std::fs::read_dir(&dir).unwrap().map(|e| e.unwrap().path()).collect();
        assert_eq!(files.len(), 1, "one file, nothing left beside it: {files:?}");
        assert_eq!(std::fs::metadata(&files[0]).unwrap().len(), 512 * 20);
        #[cfg(unix)]
        assert_eq!(std::os::unix::fs::PermissionsExt::mode(&std::fs::metadata(&files[0]).unwrap().permissions()) & 0o777, 0o600);
        // Read back: a tree whose leaves are the file's (one flipped leaf gives another root).
        let mut bytes = std::fs::read(&files[0]).unwrap();
        bytes[0] ^= 1;
        std::fs::write(&files[0], &bytes).unwrap();
        assert_ne!(cached_key(&[3; 32], 9, &dir).unwrap().public_key(), made.public_key(), "read, not made");
        // A file of the wrong length is made again.
        std::fs::write(&files[0], &bytes[..bytes.len() - 1]).unwrap();
        assert_eq!(cached_key(&[3; 32], 9, &dir).unwrap().public_key(), made.public_key());
        assert_eq!(std::fs::metadata(&files[0]).unwrap().len(), 512 * 20);
        // Another height of the same seed: other seeds, so no leaf in common.
        assert_ne!(jorts_seeds(&[3; 32], 9), jorts_seeds(&[3; 32], 10));
        assert_ne!(jorts_seeds(&[3; 32], 9).0, jorts_seeds(&[3; 32], 10).0);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
