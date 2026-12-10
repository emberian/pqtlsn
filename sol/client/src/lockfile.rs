//! The client side of the lockfile attestation (`sol/lockfile`, `docs/LOCKFILE_ATTESTATION.md`):
//! reading a `Cargo.lock`, the instruction builders, the addresses.

use pqtlsn_crypto::keccak::Keccak256;
use pqtlsn_lockfile_attestation as la;
use pqtlsn_registry_sentry::layout::seat_reading as SR;
use solana_address::Address;
use solana_instruction::{AccountMeta, Instruction};

/// The `source` values under which `Cargo.lock` names crates.io.
pub const CRATES_IO_SOURCES: [&str; 2] = ["registry+https://github.com/rust-lang/crates.io-index", "sparse+https://index.crates.io/"];

/// One crates.io entry of a lockfile.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Entry {
    pub krate: String,
    pub version: String,
    pub checksum: [u8; 32],
}

/// A `Cargo.lock`, split as the attestation takes it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Lock {
    /// crates.io packages with a checksum, sorted by (crate, version) bytes: what is attested.
    pub entries: Vec<Entry>,
    /// Packages from anywhere else (git, other registries): `(name, version, source)`. Never attested.
    pub others: Vec<(String, String, String)>,
    /// Packages with no source: the workspace's own (path) crates, which a verified build covers.
    pub paths: Vec<String>,
    /// SHA-256 of the file's bytes.
    pub sha256: [u8; 32],
}

fn unhex32(s: &str) -> Option<[u8; 32]> {
    if s.len() != 64 {
        return None;
    }
    let v: Option<Vec<u8>> = (0..64).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).ok()).collect();
    v?.try_into().ok()
}

/// A `key = "value"` line's value.
fn value<'a>(line: &'a str, key: &str) -> Option<&'a str> {
    let rest = line.strip_prefix(key)?.trim_start().strip_prefix('=')?.trim();
    rest.strip_prefix('"')?.strip_suffix('"')
}

/// Read a `Cargo.lock` (versions 1 to 4: `[[package]]` tables of `name`, `version`, `source`,
/// `checksum`; version 1's `[metadata]` checksums are not read, so its crates.io packages are refused).
pub fn parse(text: &str) -> Result<Lock, String> {
    let mut lock = Lock { sha256: pqtlsn_crypto::sha2::sha256(text.as_bytes()), ..Lock::default() };
    let mut pkgs: Vec<[Option<String>; 4]> = Vec::new();
    let mut in_pkg = false;
    for line in text.lines().map(str::trim) {
        if line.starts_with('[') {
            in_pkg = line == "[[package]]";
            if in_pkg {
                pkgs.push(Default::default());
            }
            continue;
        }
        let Some(p) = pkgs.last_mut().filter(|_| in_pkg) else { continue };
        for (k, key) in ["name", "version", "source", "checksum"].iter().enumerate() {
            if let Some(v) = value(line, key) {
                p[k] = Some(v.to_string());
            }
        }
    }
    for [name, version, source, checksum] in pkgs {
        let (name, version) = (name.ok_or("a [[package]] with no name")?, version.ok_or("a [[package]] with no version")?);
        match source {
            None => lock.paths.push(name),
            Some(s) if CRATES_IO_SOURCES.contains(&s.as_str()) => {
                let sum = checksum.as_deref().and_then(unhex32).ok_or(format!("{name} {version}: no crates.io checksum (Cargo.lock v1?)"))?;
                if !pqtlsn_registry_sentry::valid_crate(name.as_bytes()) || !pqtlsn_registry_sentry::valid_version(version.as_bytes()) {
                    return Err(format!("{name} {version}: not a name and version the sentry reads"));
                }
                lock.entries.push(Entry { krate: name, version, checksum: sum });
            }
            Some(s) => lock.others.push((name, version, s)),
        }
    }
    lock.entries.sort_by(|a, b| (a.krate.as_bytes(), a.version.as_bytes()).cmp(&(b.krate.as_bytes(), b.version.as_bytes())));
    lock.entries.dedup();
    if lock.entries.len() > la::layout::MAX_ENTRIES {
        return Err(format!("{} crates.io entries, at most {}", lock.entries.len(), la::layout::MAX_ENTRIES));
    }
    Ok(lock)
}

impl Lock {
    /// The entries digest the program computes as they are posted.
    pub fn digest(&self) -> [u8; 32] {
        self.entries.iter().fold([0u8; 32], |d, e| la::digest_step(&Keccak256, &d, e.krate.as_bytes(), e.version.as_bytes(), &e.checksum))
    }
    pub fn heap_len(&self) -> usize {
        self.entries.iter().map(|e| e.krate.len() + e.version.len()).sum()
    }
    /// `Post` data (after the tag) for the entries, in batches of at most `max_bytes` each.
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

/// `Create`'s terms.
pub struct Terms<'a> {
    pub subject: Address,
    pub quorum: u8,
    pub seats: &'a [Address],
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

fn w(a: Address) -> AccountMeta {
    AccountMeta::new(a, false)
}
fn r(a: Address) -> AccountMeta {
    AccountMeta::new_readonly(a, false)
}

/// The instruction builders of one deployment of the attestation program.
pub struct AttIx {
    pub program: Address,
}

impl AttIx {
    pub fn escrow(&self, att: &Address) -> Address {
        Address::find_program_address(&[la::layout::ESCROW_SEED, att.as_ref()], &self.program).0
    }

    fn ix(&self, accounts: Vec<AccountMeta>, data: Vec<u8>) -> Instruction {
        Instruction { program_id: self.program, accounts, data }
    }

    /// `Create` for `lock`; the attestation account must exist, this program's, of
    /// [`pqtlsn_lockfile_attestation::len`] zero bytes (see [`Self::account_len`]).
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
    ) -> Instruction {
        let mut d = vec![0u8];
        d.extend(t.subject.as_ref());
        d.push(t.quorum);
        d.push(t.seats.len() as u8);
        t.seats.iter().for_each(|s| d.extend(s.as_ref()));
        d.extend(t.bounty.to_le_bytes());
        d.extend(t.deadline_slots.to_le_bytes());
        d.extend((lock.entries.len() as u16).to_le_bytes());
        d.extend((lock.heap_len() as u32).to_le_bytes());
        d.extend((lock.others.len().min(usize::from(u16::MAX)) as u16).to_le_bytes());
        d.extend(lock.sha256);
        d.extend(t.watch.flag_bounty.to_le_bytes());
        d.extend(t.watch.pool.to_le_bytes());
        d.extend(t.watch.slots.to_le_bytes());
        d.extend(t.watch.osv_sentry.map_or([0; 32], |a| a.to_bytes()));
        let mut accounts = vec![
            AccountMeta::new(payer, true),
            AccountMeta::new(att, true),
            r(sentry),
            r(t.subject),
            r(program_data),
            w(self.escrow(&att)),
            r(crate::dregg_mint()),
            r(crate::token_2022()),
            r(crate::SYSTEM),
        ];
        if let Some(a) = authority {
            accounts.push(AccountMeta::new_readonly(a, true));
        }
        self.ix(accounts, d)
    }

    pub fn account_len(lock: &Lock) -> usize {
        la::len(lock.entries.len(), lock.heap_len())
    }

    pub fn post(&self, payer: Address, att: Address, batch: &[u8]) -> Instruction {
        self.ix(vec![AccountMeta::new_readonly(payer, true), w(att)], [&[1u8][..], batch].concat())
    }

    pub fn fill(&self, att: Address, seat_reading: Address, requester_token: Address, index: u16) -> Instruction {
        let accounts = vec![w(att), r(seat_reading), w(self.escrow(&att)), w(requester_token), r(crate::dregg_mint()), r(crate::token_2022())];
        self.ix(accounts, [&[2u8][..], &index.to_le_bytes()].concat())
    }

    pub fn seal(&self, payer: Address, att: Address, payer_token: Address) -> Instruction {
        let accounts = vec![
            AccountMeta::new_readonly(payer, true),
            w(att),
            w(payer_token),
            w(self.escrow(&att)),
            r(crate::dregg_mint()),
            r(crate::token_2022()),
        ];
        self.ix(accounts, vec![3])
    }

    pub fn reclaim(&self, att: Address, payer_token: Address) -> Instruction {
        let accounts = vec![w(att), w(self.escrow(&att)), w(payer_token), r(crate::dregg_mint()), r(crate::token_2022())];
        self.ix(accounts, vec![4])
    }

    pub fn close(&self, payer: Address, att: Address, payer_token: Address) -> Instruction {
        let accounts =
            vec![AccountMeta::new(payer, true), w(att), w(self.escrow(&att)), w(payer_token), r(crate::dregg_mint()), r(crate::token_2022())];
        self.ix(accounts, vec![5])
    }

    /// The flag `["flag", attestation, index, kind]`.
    pub fn flag_address(&self, att: &Address, index: u16, kind: u8) -> Address {
        Address::find_program_address(&[la::layout::FLAG_SEED, att.as_ref(), &index.to_le_bytes(), &[kind]], &self.program).0
    }

    /// `Flag {index, kind}` with the reading `request` under `source_sentry` (the attestation's
    /// sentry for a yank, its OSV sentry for an advisory), `payer` paying a new flag's rent. A
    /// flag's confirmation while the pool pays needs `requester_tokens`, one per counted seat in
    /// seat order ([`flag_payees`]); otherwise they are not read.
    #[allow(clippy::too_many_arguments)]
    pub fn flag(
        &self,
        payer: Address,
        att: Address,
        index: u16,
        kind: u8,
        source_sentry: Address,
        request: Address,
        requester_tokens: &[Address],
    ) -> Instruction {
        let mut accounts = vec![
            AccountMeta::new(payer, true),
            w(att),
            w(self.flag_address(&att, index, kind)),
            r(source_sentry),
            r(request),
            w(self.escrow(&att)),
            r(crate::dregg_mint()),
            r(crate::token_2022()),
            r(crate::SYSTEM),
        ];
        accounts.extend(requester_tokens.iter().map(|&t| w(t)));
        self.ix(accounts, [&[6u8][..], &index.to_le_bytes(), &[kind]].concat())
    }
}

/// The requesters a `Flag` with `request` (from `seat`, of `requester`) would pay if it confirms
/// the flag whose account is `flag` (None if not created yet), in seat order: the counted ones
/// and this one. Empty unless that reaches `quorum`.
pub fn flag_payees(att: &[u8], flag: Option<&[u8]>, seat: &Address, requester: &Address) -> Vec<Address> {
    let Some(v) = la::View::new(att) else { return vec![] };
    let Some(k) = v.seat_index(&seat.to_bytes()) else { return vec![] };
    let fv = flag.and_then(la::FlagView::new);
    if fv.is_some_and(|f| f.confirmed()) {
        return vec![];
    }
    let mut out = Vec::new();
    for j in 0..la::layout::MAX_SEATS {
        if j == k {
            out.push(*requester);
        } else if let Some((_, q, _, _)) = fv.and_then(|f| f.evidence(j)) {
            out.push(Address::new_from_array(q));
        }
    }
    if out.len() >= usize::from(v.quorum()) {
        out
    } else {
        vec![]
    }
}

/// The flags of `program` (the attestation program), of `attestation` if given: `(address, data)`.
pub fn flags(rpc: &crate::rpc::Rpc, program: &Address, attestation: Option<&Address>) -> crate::rpc::Res<Vec<(Address, Vec<u8>)>> {
    let mut filters = vec![serde_json::json!({"memcmp": {"offset": 0, "bytes": b58(&la::layout::flag::MAGIC)}})];
    if let Some(a) = attestation {
        filters.push(serde_json::json!({"memcmp": {"offset": la::layout::flag::ATTESTATION, "bytes": a.to_string()}}));
    }
    program_accounts(rpc, program, filters)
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
    Address::find_program_address(&[pqtlsn_registry_sentry::layout::artifact::SEED, sentry.as_ref(), &key], sentry_program).0
}

/// A seat's reading of an artifact.
pub fn seat_reading(sentry_program: &Address, artifact: &Address, seat: &Address) -> Address {
    Address::find_program_address(&[SR::SEED, artifact.as_ref(), seat.as_ref()], sentry_program).0
}

/// The upgradeable loader's ProgramData address of `program`.
pub fn program_data(program: &Address) -> Address {
    crate::program_data(program)
}

/// The associated token program's `CreateIdempotent` of `owner`'s DREGG account, `payer` paying.
pub fn create_ata(payer: Address, owner: Address) -> Instruction {
    let mint = crate::dregg_mint();
    Instruction {
        program_id: crate::ATA_PROGRAM,
        accounts: vec![
            AccountMeta::new(payer, true),
            w(crate::associated_token(&owner, &mint)),
            r(owner),
            r(mint),
            r(crate::SYSTEM),
            r(crate::token_2022()),
        ],
        data: vec![1],
    }
}

fn decode(v: &serde_json::Value) -> crate::rpc::Res<Fetched> {
    use base64::Engine;
    if v.is_null() {
        return Ok(None);
    }
    let owner: Address = v["owner"].as_str().ok_or("owner")?.parse().map_err(|_| "owner")?;
    let data = base64::engine::general_purpose::STANDARD.decode(v["data"][0].as_str().ok_or("data")?).map_err(|e| e.to_string())?;
    Ok(Some((owner, data)))
}

/// An account as fetched: `(owner, data)`, or `None` if there is none.
pub type Fetched = Option<(Address, Vec<u8>)>;

/// `getMultipleAccounts`, 100 at a time: `(owner, data)` of each, in order.
pub fn accounts(rpc: &crate::rpc::Rpc, addrs: &[Address]) -> crate::rpc::Res<Vec<Fetched>> {
    let mut out = Vec::with_capacity(addrs.len());
    for chunk in addrs.chunks(100) {
        let keys: Vec<String> = chunk.iter().map(ToString::to_string).collect();
        let r = rpc.call("getMultipleAccounts", serde_json::json!([keys, {"encoding": "base64", "commitment": "confirmed"}]))?;
        for v in r["value"].as_array().ok_or("getMultipleAccounts")? {
            out.push(decode(v)?);
        }
    }
    Ok(out)
}

/// The attestations of `program` (the attestation program), of `subject` if given:
/// `(address, data)`.
pub fn attestations(rpc: &crate::rpc::Rpc, program: &Address, subject: Option<&Address>) -> crate::rpc::Res<Vec<(Address, Vec<u8>)>> {
    let mut filters = vec![serde_json::json!({"memcmp": {"offset": 0, "bytes": b58(&la::layout::MAGIC)}})];
    if let Some(s) = subject {
        filters.push(serde_json::json!({"memcmp": {"offset": la::layout::SUBJECT, "bytes": s.to_string()}}));
    }
    program_accounts(rpc, program, filters)
}

/// Base58 of a short byte string (a magic): leading zeros are '1's.
fn b58(b: &[u8]) -> String {
    const A: &[u8] = b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
    let mut digits: Vec<u8> = Vec::new();
    for &x in b {
        let mut carry = u32::from(x);
        for d in &mut digits {
            carry += u32::from(*d) << 8;
            *d = (carry % 58) as u8;
            carry /= 58;
        }
        while carry > 0 {
            digits.push((carry % 58) as u8);
            carry /= 58;
        }
    }
    let zeros = b.iter().take_while(|&&x| x == 0).count();
    std::iter::repeat_n('1', zeros).chain(digits.iter().rev().map(|&d| A[usize::from(d)] as char)).collect()
}

/// `getProgramAccounts` of `program` under `filters`: `(address, data)`.
pub fn program_accounts(rpc: &crate::rpc::Rpc, program: &Address, filters: Vec<serde_json::Value>) -> crate::rpc::Res<Vec<(Address, Vec<u8>)>> {
    let r = rpc.call(
        "getProgramAccounts",
        serde_json::json!([program.to_string(), {"encoding": "base64", "commitment": "confirmed", "filters": filters}]),
    )?;
    let mut out = Vec::new();
    for v in r.as_array().ok_or("getProgramAccounts")? {
        let at: Address = v["pubkey"].as_str().ok_or("pubkey")?.parse().map_err(|_| "pubkey")?;
        if let Some((_, d)) = decode(&v["account"])? {
            out.push((at, d));
        }
    }
    Ok(out)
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
dependencies = [
 "serde_derive",
]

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

    #[test]
    fn a_lockfile_splits_into_crates_io_entries_paths_and_others() {
        let l = parse(LOCK).unwrap();
        let names: Vec<_> = l.entries.iter().map(|e| (e.krate.as_str(), e.version.as_str())).collect();
        assert_eq!(names, [("anyhow", "1.0.93"), ("serde", "1.0.215")], "sorted");
        assert_eq!(l.paths, ["my-program"]);
        assert_eq!(l.others, [("forked".to_string(), "0.2.0".to_string(), "git+https://github.com/someone/forked?rev=abc#abcdef".to_string())]);
        assert_eq!(l.heap_len(), "anyhow1.0.93serde1.0.215".len());
        let batches = l.post_batches(60);
        assert_eq!(batches.len(), 2, "one entry is 32 + names + 2 bytes");
        assert_eq!(batches.iter().map(|b| b[0] as usize).sum::<usize>(), 2);
    }

    #[test]
    fn a_crates_io_package_without_a_checksum_is_refused() {
        let v1 = LOCK.replace("checksum = \"6513c1ad0b11a9376da888e3e0baa0077f1aed55c17f50e7b2397136129fb88f\"\n", "");
        assert!(parse(&v1).unwrap_err().contains("serde 1.0.215"));
    }
}
