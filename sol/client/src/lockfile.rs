//! The client side of the lockfile attestation (`sol/lockfile`, `docs/LOCKFILE_ATTESTATION.md`):
//! a program's dependency closure from its `Cargo.lock` ([`crate::closure`]), the instruction
//! builders, the addresses.

use pqtlsn_crypto::keccak::Keccak256;
use pqtlsn_lockfile_attestation as la;
use pqtlsn_sol_seat::chain::base58;
use pqtlsn_sol_seat::soltx::{AccountMeta, Address, Instruction};

/// The `source` values under which `Cargo.lock` names crates.io.
pub const CRATES_IO_SOURCES: [&str; 2] = ["registry+https://github.com/rust-lang/crates.io-index", "sparse+https://index.crates.io/"];

/// One crates.io entry of a lockfile.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Entry {
    pub krate: String,
    pub version: String,
    pub checksum: [u8; 32],
}

/// A `Cargo.lock`, split as the attestation takes it: the dependency closure of its root package.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Lock {
    /// The root package (the program's), whose closure this is.
    pub root: String,
    /// crates.io packages the root reaches, with a checksum, sorted by (crate, version) bytes: what
    /// is attested.
    pub entries: Vec<Entry>,
    /// Packages the root reaches from anywhere else (git, other registries): `(name, version,
    /// source)`. Never attested.
    pub others: Vec<(String, String, String)>,
    /// Path packages the root reaches (its own workspace's), which a verified build covers.
    pub paths: Vec<String>,
    /// Reached path packages whose `Cargo.toml` was not found: their dev-dependencies are in the
    /// closure.
    pub unread: Vec<String>,
    /// crates.io entries in the whole lockfile.
    pub lockfile_entries: usize,
    /// SHA-256 of the file's bytes.
    pub sha256: [u8; 32],
}

/// The closure of `root` in the lockfile at `path` ([`crate::closure::closure`]), its workspace
/// members' manifests read from the lockfile's directory (where `Cargo.lock` sits: the workspace
/// root). The lockfile alone gives the closure when no member the root reaches lists a
/// dev-dependency only it pulls in; the manifests tell the rest.
pub fn read(path: &std::path::Path, root: &str) -> Result<Lock, String> {
    let text = std::fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
    let dir = path.parent().filter(|d| !d.as_os_str().is_empty()).unwrap_or(std::path::Path::new("."));
    let manifests = crate::closure::manifests_under(dir)?;
    of_text(&text, root, &manifests)
}

/// The closure of `root` in lockfile `text` under `manifests` (package name -> `Cargo.toml`).
pub fn of_text(text: &str, root: &str, manifests: &std::collections::HashMap<String, String>) -> Result<Lock, String> {
    let c = crate::closure::closure(text, root, manifests)?;
    Ok(Lock {
        root: root.to_string(),
        entries: c.entries,
        others: c.others,
        paths: c.paths,
        unread: c.unread,
        lockfile_entries: c.lockfile_entries,
        sha256: pqtlsn_crypto::sha2::sha256(text.as_bytes()),
    })
}

/// The lockfile's path packages, for `--package`'s default and its error.
pub fn path_packages(path: &std::path::Path) -> Result<Vec<String>, String> {
    let text = std::fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
    Ok(crate::closure::path_packages(&text))
}

impl Lock {
    /// The entries digest the program computes as they are posted.
    pub fn digest(&self) -> [u8; 32] {
        self.entries.iter().fold([0u8; 32], |d, e| la::digest_step(&Keccak256, &d, e.krate.as_bytes(), e.version.as_bytes(), &e.checksum))
    }
    pub fn heap_len(&self) -> usize {
        self.entries.iter().map(|e| e.krate.len() + e.version.len()).sum()
    }
    /// `Post` data (after the tag) for the entries, in batches of at most `max_bytes` each (see
    /// [`post_room`] for the most one transaction holds).
    pub fn post_batches(&self, max_bytes: usize) -> Vec<Vec<u8>> {
        let mut out: Vec<Vec<u8>> = Vec::new();
        for e in &self.entries {
            let one = [&[e.krate.len() as u8][..], e.krate.as_bytes(), &[e.version.len() as u8], e.version.as_bytes(), &e.checksum].concat();
            match out.last_mut() {
                Some(b) if b.len() + one.len() <= max_bytes && b[0] < u8::MAX => {
                    b[0] += 1;
                    b.extend(one);
                }
                _ => out.push([vec![1u8], one].concat()),
            }
        }
        out
    }
}

/// The most `Post` data bytes one transaction holds, where `fits(n)` says whether a transaction
/// of a `Post` with `n` bytes of data fits (the cluster's sender: a v1 transaction of 4,096 B
/// where the cluster takes one, else a legacy one of 1,232 B). At least the smallest batch.
pub fn post_room(fits: impl Fn(usize) -> bool) -> usize {
    // One entry at most: a count, two names of 64 bytes with their lengths, a checksum.
    let one = 1 + 2 * (1 + 64) + 32;
    let (mut lo, mut hi) = (one, pqtlsn_sol_seat::soltx::V1_MAX);
    if !fits(lo) {
        return lo;
    }
    while lo < hi {
        let mid = (lo + hi).div_ceil(2);
        if fits(mid) {
            lo = mid;
        } else {
            hi = mid - 1;
        }
    }
    lo
}

/// Why attestation `att` (its bytes) is not of `lock`, the closure a reader computed for the
/// package the attestation names (`None`: it is): its entries digest, and dependencies the closure
/// takes from outside crates.io unless `allow_others`.
#[must_use]
pub fn closure_objection(att: &[u8], lock: &Lock, allow_others: bool) -> Option<String> {
    let v = la::View::new(att)?;
    if v.root() != lock.root.as_bytes() {
        return Some(format!("it attests the closure of {}, not of {}", String::from_utf8_lossy(v.root()), lock.root));
    }
    if v.a32(la::layout::DIGEST) != lock.digest() {
        return Some(if lock.unread.is_empty() {
            format!("its entries digest differs from the closure of {} in this lockfile", lock.root)
        } else {
            format!(
                "its entries digest differs from the closure of {} in this lockfile, read without the Cargo.toml of {} (their dev-dependencies counted): run in the program's workspace",
                lock.root,
                lock.unread.join(", ")
            )
        });
    }
    if !lock.others.is_empty() && !allow_others {
        let names: Vec<String> = lock.others.iter().map(|(n, v, s)| format!("{n} {v} ({s})")).collect();
        return Some(format!(
            "the closure has dependencies from outside crates.io, which no attestation covers (--allow-others): {}",
            names.join("; ")
        ));
    }
    None
}

/// What a keeper pays out for one reading an attestation under `lists` counts, the least bounty
/// that never leaves it out of pocket: its share of the escrow of the batch request it reads in
/// (`request::escrow_total`, the fees and the builders' shares, at the stock floors
/// `pqtlsn_sol_wire::fees::Floors` of a checked request of [`crate::cli::sentry::stock_batch`]
/// readings, the batch a stock seat admits, of [`crate::cli::sentry::VERSION_RESPONSE`] bytes each,
/// declaring the largest byte limit, asking the crates.io sentry's queries), divided by the
/// readings. With no prover listed the keeper proves itself (a self
/// request); with provers listed it names one in a pool request, whose template list is priced
/// too. The default `--bounty` and `--flag-bounty` of `lockfile attest`.
#[must_use]
pub fn default_bounty(lists: &crate::sentry::Lists) -> u64 {
    use pqtlsn_sol_wire::account::request as rq;
    use pqtlsn_sol_wire::fees::{Asked, Floors};
    let n = crate::cli::sentry::stock_batch();
    let asked = |template_len| Asked {
        template_len,
        checked: true,
        requests: n as u8,
        max_records: (3 * n + 2).min(usize::from(rq::LARGEST_RECORDS)) as u16,
        max_bytes: rq::MAX_BUFFER,
        // The costlier suite to check: crates.io completes AES-128-GCM too, which its requests then
        // declare (`answer::chain_suites`), but the bounty is fixed before any request is made, and
        // never leaves the keeper out of pocket.
        suite: rq::SUITE_CHACHA20_POLY1305,
    };
    let (prover, template_len) = if lists.provers.is_empty() {
        (0, 0)
    } else {
        let len = n * (pqtlsn_registry_sentry::MAX_REQUEST + 8);
        (Floors::PROVER.floor(asked(len)).total, len)
    };
    let seat = Floors::SEAT.floor(asked(template_len)).total;
    rq::escrow_total(prover, seat).map_or(u64::MAX, |t| t.div_ceil(n as u64))
}

/// `Create`'s terms.
pub struct Terms<'a> {
    pub subject: Address,
    pub quorum: u8,
    /// The seats (by address, and by image on a platform) and provers whose readings count, fixed here.
    pub lists: &'a crate::sentry::Lists,
    pub bounty: u64,
    pub deadline_slots: u64,
    pub watch: Watch,
}

/// `Create`'s watch terms: flags of yanks and advisories (`pqtlsn_lockfile_attestation::flag`).
/// The default watches with no pool (flags are recorded, never paid) and no OSV sentry (no
/// advisory flags).
#[derive(Clone, Copy, Debug, Default)]
pub struct Watch {
    /// Paid to each counted reading's requester at a flag's confirmation.
    pub flag_bounty: u64,
    /// Deposited at `Seal` for flag bounties.
    pub pool: u64,
    /// How long after `Seal` flags are paid and the pool is kept.
    pub slots: u64,
    /// The sentry of source OSV whose keys advisory readings must be under.
    pub osv_sentry: Option<Address>,
}

use crate::{r, rs, w};

/// The instruction builders of one deployment of the attestation program, its escrows of the
/// deployment's DREGG mint.
#[derive(Clone, Copy, Debug)]
pub struct AttIx {
    pub program: Address,
    pub mint: Address,
}

impl AttIx {
    pub fn escrow(&self, att: &Address) -> Address {
        crate::pda(&[la::layout::ESCROW_SEED, att], &self.program)
    }

    fn ix(&self, accounts: Vec<AccountMeta>, data: Vec<u8>) -> Instruction {
        Instruction { program: self.program, accounts, data }
    }

    /// `Create` for `lock`; the attestation account must exist, this program's, of
    /// [`Self::account_len`] zero bytes. Refused if the lists are.
    #[allow(clippy::too_many_arguments)]
    pub fn create(
        &self,
        payer: Address,
        att: Address,
        sentry: Address,
        program_data: Address,
        authority: Option<Address>,
        t: &Terms<'_>,
        lock: &Lock,
    ) -> crate::profile::Res<Instruction> {
        let mut d = vec![0u8];
        d.extend(t.subject.as_ref());
        d.push(t.quorum);
        d.extend(t.lists.wire()?);
        d.extend(t.bounty.to_le_bytes());
        d.extend(t.deadline_slots.to_le_bytes());
        d.extend((lock.entries.len() as u16).to_le_bytes());
        d.extend((lock.heap_len() as u32).to_le_bytes());
        d.extend((lock.others.len().min(usize::from(u16::MAX)) as u16).to_le_bytes());
        d.extend(lock.sha256);
        d.extend(t.watch.flag_bounty.to_le_bytes());
        d.extend(t.watch.pool.to_le_bytes());
        d.extend(t.watch.slots.to_le_bytes());
        d.extend(t.watch.osv_sentry.unwrap_or([0; 32]));
        if lock.root.is_empty() || lock.root.len() > la::layout::MAX_ROOT {
            return Err(format!("the root package {:?}: 1 to {} bytes", lock.root, la::layout::MAX_ROOT));
        }
        d.push(lock.root.len() as u8);
        d.extend(lock.root.as_bytes());
        let mut accounts = vec![
            AccountMeta::writable_signer(payer),
            AccountMeta::writable_signer(att),
            r(sentry),
            r(t.subject),
            r(program_data),
            w(self.escrow(&att)),
            r(self.mint),
            r(crate::TOKEN_2022),
            r(crate::SYSTEM),
        ];
        if let Some(a) = authority {
            accounts.push(AccountMeta::readonly_signer(a));
        }
        Ok(self.ix(accounts, d))
    }

    /// The attestation's bytes for `lock` under `quorum` (each entry keeps the seats it counted)
    /// and `lists` (kept exactly their length); refused as [`crate::sentry::Lists::wire`] refuses.
    pub fn account_len(lock: &Lock, quorum: u8, lists: &crate::sentry::Lists) -> crate::profile::Res<usize> {
        Ok(la::len(lock.entries.len(), usize::from(quorum), lock.heap_len(), lists.wire()?.len()))
    }

    pub fn post(&self, payer: Address, att: Address, batch: &[u8]) -> Instruction {
        self.ix(vec![AccountMeta::readonly_signer(payer), w(att)], [&[1u8][..], batch].concat())
    }

    /// `Fill {index, at}` with response `at` of the open crates.io reading `request` under
    /// `sentry` (the attestation's), paying `requester_token` while OPEN.
    pub fn fill(&self, att: Address, sentry: Address, request: Address, requester_token: Address, index: u16, at: &crate::sentry::At) -> Instruction {
        let accounts =
            vec![w(att), r(sentry), r(request), r(at.results), w(self.escrow(&att)), w(requester_token), r(self.mint), r(crate::TOKEN_2022)];
        self.ix(accounts, [&[2u8][..], &index.to_le_bytes(), &at.bytes()].concat())
    }

    /// `Reuse {index, which}`: while POSTING, count the first (`latest` false) or latest reading of
    /// `artifact`, unpaid.
    pub fn reuse(&self, att: Address, artifact: Address, index: u16, latest: bool) -> Instruction {
        self.ix(vec![w(att), r(artifact)], [&[8u8][..], &index.to_le_bytes(), &[u8::from(latest)]].concat())
    }

    /// `Sweep {first, n}` with the OSV batch reading `request` of entries `first .. first + n`
    /// under `osv_sentry`.
    pub fn sweep(&self, caller: Address, att: Address, osv_sentry: Address, request: Address, first: u16, n: u16) -> Instruction {
        let accounts = vec![rs(caller), w(att), r(osv_sentry), r(request)];
        self.ix(accounts, [&[7u8][..], &first.to_le_bytes(), &n.to_le_bytes()].concat())
    }

    pub fn seal(&self, payer: Address, att: Address, payer_token: Address) -> Instruction {
        let accounts = vec![AccountMeta::readonly_signer(payer), w(att), w(payer_token), w(self.escrow(&att)), r(self.mint), r(crate::TOKEN_2022)];
        self.ix(accounts, vec![3])
    }

    pub fn reclaim(&self, att: Address, payer_token: Address) -> Instruction {
        let accounts = vec![w(att), w(self.escrow(&att)), w(payer_token), r(self.mint), r(crate::TOKEN_2022)];
        self.ix(accounts, vec![4])
    }

    pub fn close(&self, payer: Address, att: Address, payer_token: Address) -> Instruction {
        let accounts = vec![AccountMeta::writable_signer(payer), w(att), w(self.escrow(&att)), w(payer_token), r(self.mint), r(crate::TOKEN_2022)];
        self.ix(accounts, vec![5])
    }

    /// The flag `["flag", attestation, its created slot, index, kind]` of the attestation at `att`
    /// created at slot `made` (`la::layout::CREATED_SLOT`): an attestation made again at the same
    /// address has other flag addresses.
    pub fn flag_address(&self, att: &Address, made: u64, index: u16, kind: u8) -> Address {
        crate::pda(&[la::layout::FLAG_SEED, att, &made.to_le_bytes(), &index.to_le_bytes(), &[kind]], &self.program)
    }

    /// [`Self::flag_address`] of the attestation at `att` whose data is `d`.
    pub fn flag_of(&self, att: &Address, d: &[u8], index: u16, kind: u8) -> Address {
        self.flag_address(att, la::View(d).u64(la::layout::CREATED_SLOT), index, kind)
    }

    /// `Flag {index, kind}` of the attestation at `att` created at slot `made` with the reading
    /// `reading` of `request` under
    /// `source_sentry` (the attestation's sentry for a yank, its OSV sentry for an advisory),
    /// `payer` paying a new flag's rent. A flag's confirmation while
    /// the pool pays needs `requester_tokens`, one per counted seat in the order counted
    /// ([`flag_payees`]); otherwise they are not read.
    #[allow(clippy::too_many_arguments)]
    pub fn flag(
        &self,
        payer: Address,
        att: Address,
        made: u64,
        index: u16,
        kind: u8,
        source_sentry: Address,
        request: Address,
        reading: FlagReading<'_>,
        requester_tokens: &[Address],
    ) -> Instruction {
        // The results account is read for a yank's response of a list; an advisory's batch is one
        // request, and the request stands in its place.
        let results = match reading {
            FlagReading::Yank(at) => at.results,
            FlagReading::Advisory { .. } => request,
        };
        let mut accounts = vec![
            AccountMeta::writable_signer(payer),
            w(att),
            w(self.flag_address(&att, made, index, kind)),
            r(source_sentry),
            r(request),
            r(results),
            w(self.escrow(&att)),
            r(self.mint),
            r(crate::TOKEN_2022),
            r(crate::SYSTEM),
        ];
        accounts.extend(requester_tokens.iter().map(|&t| w(t)));
        let mut d = [&[6u8][..], &index.to_le_bytes(), &[kind]].concat();
        match reading {
            FlagReading::Yank(at) => d.extend(at.bytes()),
            FlagReading::Advisory { first, n } => {
                d.extend(first.to_le_bytes());
                d.extend(n.to_le_bytes());
            }
        }
        self.ix(accounts, d)
    }
}

/// The reading a `Flag` names: a crates.io response saying `yanked: true` (a yank), or an OSV
/// batch reading of the entries `first .. first + n` (an advisory).
#[derive(Clone, Copy, Debug)]
pub enum FlagReading<'a> {
    Yank(&'a crate::sentry::At),
    Advisory { first: u16, n: u16 },
}

/// The requesters a `Flag` with `request` (from a seat counting as `counts_as` under the
/// attestation's lists: its address if listed, its platform if attested; of `requester`) would pay
/// if it confirms the flag whose account is `flag` (None if not created yet), in the order counted:
/// the counted ones, then this one. Empty unless that reaches `quorum`.
pub fn flag_payees(att: &[u8], flag: Option<&[u8]>, counts_as: &[u8; 32], requester: &Address) -> Vec<Address> {
    let Some(v) = la::View::new(att) else { return vec![] };
    let fv = flag.and_then(la::FlagView::new);
    if fv.is_some_and(|f| f.confirmed() || f.counted(counts_as)) {
        return vec![];
    }
    let mut out: Vec<Address> = fv.map(|f| (0..f.n_counted()).filter_map(|k| f.evidence(k)).map(|e| e.requester).collect()).unwrap_or_default();
    out.push(*requester);
    if out.len() >= usize::from(v.quorum()) {
        out
    } else {
        vec![]
    }
}

/// The flags of `program` (the attestation program), of `attestation` if given (its address and
/// created slot: the flags of an attestation closed and made again at that address are not its):
/// `(address, data)`.
pub fn flags(chain: &crate::net::Chain, program: &Address, attestation: Option<(&Address, u64)>) -> crate::profile::Res<Vec<(Address, Vec<u8>)>> {
    let mut filters = vec![serde_json::json!({"memcmp": {"offset": 0, "bytes": base58(&la::layout::flag::MAGIC)}})];
    if let Some((a, made)) = attestation {
        filters.push(serde_json::json!({"memcmp": {"offset": la::layout::flag::ATTESTATION, "bytes": base58(a)}}));
        filters.push(serde_json::json!({"memcmp": {"offset": la::layout::flag::ATTESTATION_SLOT, "bytes": base58(&made.to_le_bytes())}}));
    }
    chain.program_accounts(program, serde_json::Value::Array(filters))
}

pub fn kind_name(k: u8) -> &'static str {
    match k {
        la::YANKED => "YANKED",
        la::ADVISORY => "ADVISORY",
        _ => "?",
    }
}

/// The sentry's artifact of (crate, version).
pub fn artifact(sentry_program: &Address, sentry: &Address, krate: &str, version: &str) -> Address {
    let key = pqtlsn_registry_sentry::artifact_key(&Keccak256, krate.as_bytes(), version.as_bytes());
    crate::pda(&[pqtlsn_registry_sentry::layout::artifact::SEED, sentry.as_ref(), &key], sentry_program)
}

/// The attestations of `program` (the attestation program), of `subject` if given:
/// `(address, data)`.
pub fn attestations(chain: &crate::net::Chain, program: &Address, subject: Option<&Address>) -> crate::profile::Res<Vec<(Address, Vec<u8>)>> {
    let mut filters = vec![serde_json::json!({"memcmp": {"offset": 0, "bytes": base58(&la::layout::MAGIC)}})];
    if let Some(s) = subject {
        filters.push(serde_json::json!({"memcmp": {"offset": la::layout::SUBJECT, "bytes": base58(s)}}));
    }
    chain.program_accounts(program, serde_json::Value::Array(filters))
}

pub fn state_name(s: u8) -> &'static str {
    match s {
        la::POSTING => "POSTING",
        la::OPEN => "OPEN",
        la::COMPLETE => "COMPLETE",
        la::FAILED => "FAILED",
        la::LAPSED => "LAPSED",
        _ => "?",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const LOCK: &str = r#"# This file is automatically @generated by Cargo.
version = 4

[[package]]
name = "serde"
version = "1.0.215"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "6513c1ad0b11a9376da888e3e0baa0077f1aed55c17f50e7b2397136129fb88f"

[[package]]
name = "my-program"
version = "0.1.0"
dependencies = [
 "serde",
]

[[package]]
name = "anyhow"
version = "1.0.93"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "4c95c10ba0b00a02636238b814946408b1322d5ac4760326e6fb8ec956d85775"

[[package]]
name = "forked"
version = "0.2.0"
source = "git+https://github.com/someone/forked?rev=abc#abcdef"
"#;

    /// The attested entries are the root's closure: anyhow and the git package are in the lockfile
    /// but not reached; a root that reaches them takes them.
    #[test]
    fn a_lock_is_its_roots_closure() {
        let none = std::collections::HashMap::new();
        let l = of_text(LOCK, "my-program", &none).unwrap();
        let names: Vec<_> = l.entries.iter().map(|e| (e.krate.as_str(), e.version.as_str())).collect();
        assert_eq!(names, [("serde", "1.0.215")]);
        assert_eq!((l.root.as_str(), l.paths.as_slice(), l.others.len(), l.lockfile_entries), ("my-program", &["my-program".to_string()][..], 0, 2));
        assert_eq!(l.unread, ["my-program"], "no manifest given: its dev-dependencies could not be told apart");
        let wide = LOCK.replace(" \"serde\",\n]", " \"anyhow\",\n \"forked\",\n \"serde\",\n]");
        let l = of_text(&wide, "my-program", &none).unwrap();
        assert_eq!(l.entries.iter().map(|e| e.krate.as_str()).collect::<Vec<_>>(), ["anyhow", "serde"], "sorted");
        assert_eq!(l.others, [("forked".to_string(), "0.2.0".to_string(), "git+https://github.com/someone/forked?rev=abc#abcdef".to_string())]);
        assert_eq!(l.heap_len(), "anyhow1.0.93serde1.0.215".len());
        let batches = l.post_batches(60);
        assert_eq!(batches.len(), 2, "one entry is 32 + names + 2 bytes");
        assert_eq!(batches.iter().map(|b| b[0] as usize).sum::<usize>(), 2);
    }

    /// The default bounty is what the keeper pays for the reading, so a keeper never loses by
    /// default: its share of one checked batch request of 12 readings (the batch a stock seat admits,
    /// `cli::sentry::stock_batch`), declaring ChaCha20-Poly1305, each term of the floor written out
    /// here (the checked session, 11 more requests, the 31 records beyond the allowance checked,
    /// the 57 started KiB beyond it of the largest limit and its crossing record, their traffic and
    /// opening), with the builders' 5%: at the stock floors 654.885 DREGG proving itself, 54.57375
    /// a reading; with a prover named, the prover's fee and the template list's 7 started KiB too,
    /// 1,409.52 DREGG, 117.46 a reading.
    #[test]
    fn the_default_bounty_covers_the_keepers_outlay() {
        use pqtlsn_sol_wire::account::request as rq;
        use pqtlsn_sol_wire::fees::{Floors, ALLOWANCE_KIB, ALLOWANCE_RECORDS, KIB};
        assert_eq!(crate::cli::sentry::stock_batch(), 12, "the batch a stock seat admits");
        let n = 12u64;
        let committed = u64::from(rq::MAX_BUFFER) + u64::from(rq::MAX_RECORD);
        let (records, kib) = (3 * n + 2, committed.div_ceil(KIB));
        let floor = |f: Floors, template_len: u64| {
            let t = f.of_suite(rq::SUITE_CHACHA20_POLY1305);
            t.checked.max(f.base)
                + f.per_kb * template_len.div_ceil(KIB)
                + f.per_request * (n - 1)
                + t.per_response_record * (records - ALLOWANCE_RECORDS)
                + t.per_response_kb * (kib - ALLOWANCE_KIB)
        };
        let share = |prover, seat| rq::escrow_total(prover, seat).unwrap().div_ceil(n);
        let open = crate::sentry::Lists { seats: vec![[1; 32]], ..Default::default() };
        assert_eq!(default_bounty(&open), share(0, floor(Floors::SEAT, 0)));
        let named = crate::sentry::Lists { provers: vec![[2; 32]], ..open };
        let len = n * (pqtlsn_registry_sentry::MAX_REQUEST as u64 + 8);
        assert_eq!(default_bounty(&named), share(floor(Floors::PROVER, len), floor(Floors::SEAT, len)));
        assert!(default_bounty(&named) > default_bounty(&crate::sentry::Lists { seats: vec![[1; 32]], ..Default::default() }));
        assert_eq!((records - ALLOWANCE_RECORDS, kib - ALLOWANCE_KIB, len.div_ceil(KIB)), (31, 57, 7));
        let seat_only = crate::sentry::Lists { seats: vec![[1; 32]], ..Default::default() };
        assert_eq!((default_bounty(&seat_only), default_bounty(&named)), (54_573_750, 117_460_000), "the numbers the CLI help and docs cite");
    }

    #[test]
    fn a_crates_io_package_without_a_checksum_is_refused() {
        let v1 = LOCK.replace("checksum = \"6513c1ad0b11a9376da888e3e0baa0077f1aed55c17f50e7b2397136129fb88f\"\n", "");
        assert!(of_text(&v1, "my-program", &std::collections::HashMap::new()).unwrap_err().contains("serde"));
    }
}
