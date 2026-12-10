//! A dependency attestation keyed to a deployed Solana program (`docs/LOCKFILE_ATTESTATION.md`).
//!
//! A payer lists the crates.io entries of a `Cargo.lock` (crate, version, checksum) against a
//! program id, names the registry sentry (`sol/sentry`) whose readings count, the seats it accepts
//! and how many must agree per entry (`quorum`), and deposits a bounty in DREGG for every reading
//! still missing. An entry is **present** when `quorum` accepted seats each gave a reading
//! ([`pqtlsn_registry_sentry::SeatReading`]) naming its checksum; the attestation is **COMPLETE**
//! when every entry is. One accepted seat naming another checksum makes it **FAILED**, with the
//! entry and that reading kept. While it is OPEN, each reading counted pays the bounty to the
//! **requester** of the sol-pqtlsn request the reading came from, never to the sender of `Fill`.
//!
//! It attests "these are the registry's files", not that the program was built from them: that is
//! a verified build's claim, joined to this one by [`layout::DIGEST`], computed from the lockfile.
//!
//! Instructions (`tag u8` first):
//! * 0 `Create {subject 32, quorum u8, n_seats u8, n_seats x seat 32, bounty u64, deadline_slots
//!   u64, n_entries u16, heap_len u32, others u16, lockfile_sha256 32}` `[payer s w, attestation s w,
//!   sentry, subject, program_data, escrow w, mint, token, system]` and optionally `[authority s]`:
//!   the attestation is an account of this program of [`len`]`(n_entries, heap_len)` zero bytes,
//!   made by the payer's client in the same transaction; the escrow is `["escrow", attestation]`;
//! * 1 `Post {n u8, n x (crate_len u8, crate, version_len u8, version, checksum 32)}` `[payer s,
//!   attestation w]`: entries in strictly increasing (crate, version) order, while POSTING;
//! * 2 `Fill {index u16}` `[attestation w, seat_reading, escrow w, requester_token w, mint, token]`,
//!   anyone: count one seat's reading for entry `index`;
//! * 3 `Seal {}` `[payer s, attestation w, payer_token w, escrow w, mint, token]`: every entry
//!   posted; the payer deposits `bounty` for each reading still missing;
//! * 4 `Reclaim {}` `[attestation w, escrow w, payer_token w, mint, token]`, anyone: when FAILED,
//!   COMPLETE, or OPEN past its deadline (then LAPSED), the escrow's balance to the payer;
//! * 5 `Close {}` `[payer s w, attestation w, escrow w, payer_token w, mint, token]`: not OPEN; the
//!   escrow drained to the payer and both accounts closed, their rent to the payer.
#![cfg_attr(target_os = "solana", no_std)]

use pqtlsn_registry_sentry::{artifact_key, valid_crate, valid_version, SeatReading};
use pqtlsn_sol_wire::Keccak;

/// The attestation's layout: a head, `n_entries` entries of [`entry::LEN`] bytes, then the names.
pub mod layout {
    pub const MAGIC: [u8; 8] = *b"PQLKATT1";
    /// The program attested about.
    pub const SUBJECT: usize = 8; // 32
    /// Who created it and paid; the deposit's remainder and the rent return to it.
    pub const PAYER: usize = 40; // 32
    /// The registry sentry whose seats' readings count.
    pub const SENTRY: usize = 72; // 32
    /// The program that owns the sentry and its seat readings.
    pub const SENTRY_PROGRAM: usize = 104; // 32
    /// The subject's upgrade authority when it was created (zero if it has none or is not
    /// upgradeable).
    pub const AUTHORITY: usize = 136; // 32
    /// The entries digest, [`crate::digest_step`] over the entries in order from 32 zero bytes.
    pub const DIGEST: usize = 168; // 32
    /// The SHA-256 of the whole `Cargo.lock`, as the payer stated it (not checked on-chain).
    pub const LOCKFILE_SHA256: usize = 200; // 32
    /// The seat reading that disagreed (FAILED).
    pub const FAIL_ADDRESS: usize = 232; // 32
    /// The accepted seats.
    pub const SEATS: usize = 264; // MAX_SEATS x 32
    pub const STATE: usize = 520; // u8
    pub const QUORUM: usize = 521; // u8
    pub const N_SEATS: usize = 522; // u8
    /// 1 if the subject's upgrade authority signed `Create`.
    pub const AUTHORITY_SIGNED: usize = 523; // u8
    pub const ESCROW_BUMP: usize = 524; // u8
    pub const N_ENTRIES: usize = 528; // u16
    pub const POSTED: usize = 530; // u16
    pub const PRESENT: usize = 532; // u16
    /// Dependencies of the lockfile that are not crates.io's (git, other registries), as the payer
    /// stated it: never attested.
    pub const OTHERS: usize = 534; // u16
    /// The entry that failed ([`crate::NONE`] if none).
    pub const FAIL_ENTRY: usize = 536; // u32
    pub const HEAP_LEN: usize = 540; // u32
    pub const HEAP_USED: usize = 544; // u32
    /// DREGG base units per reading counted while OPEN.
    pub const BOUNTY: usize = 552; // u64
    /// What the escrow still owes in bounties: `bounty` x readings still wanted.
    pub const OWED: usize = 560; // u64
    /// Bounties paid.
    pub const PAID: usize = 568; // u64
    pub const DEADLINE_SLOTS: usize = 576; // u64
    /// Set at `Seal`: the slot after which an OPEN attestation lapses.
    pub const DEADLINE_SLOT: usize = 584; // u64
    pub const CREATED_SLOT: usize = 592; // u64
    /// The subject's ProgramData `slot` (last deployed) when it was created; 0 if not upgradeable.
    pub const DEPLOY_SLOT: usize = 600; // u64
    /// The slot it became COMPLETE, FAILED or LAPSED.
    pub const DONE_SLOT: usize = 608; // u64
    /// The seat reading that disagreed, copied ([`pqtlsn_registry_sentry::SeatReading`]).
    pub const FAIL_READING: usize = 616;
    pub const HEAD_LEN: usize = FAIL_READING + pqtlsn_registry_sentry::layout::seat_reading::LEN;
    pub const MAX_SEATS: usize = 8;
    pub const MAX_ENTRIES: usize = 4096;
    pub const ESCROW_SEED: &[u8] = b"escrow";

    /// One entry, at `HEAD_LEN + index * LEN`.
    pub mod entry {
        pub const CHECKSUM: usize = 0; // 32
        pub const STATE: usize = 32; // u8
        /// Bit `k`: accepted seat `k` gave a reading naming the checksum.
        pub const SEATS: usize = 33; // u8
        pub const CRATE_LEN: usize = 34; // u8
        pub const VERSION_LEN: usize = 35; // u8
        /// Offset of the crate name in the heap; the version follows it.
        pub const NAME: usize = 36; // u32
        pub const LEN: usize = 40;
    }
}

const _: () = assert!(layout::HEAD_LEN.is_multiple_of(8));

pub const POSTING: u8 = 0;
pub const OPEN: u8 = 1;
pub const COMPLETE: u8 = 2;
pub const FAILED: u8 = 3;
pub const LAPSED: u8 = 4;

pub const WANTED: u8 = 0;
pub const PRESENT: u8 = 1;
pub const MISMATCH: u8 = 2;

pub const NONE: u32 = u32::MAX;

/// Refusals, as `ProgramError::Custom` codes.
pub mod refuse {
    /// An account is not what the instruction names.
    pub const ACCOUNT: u32 = 1;
    /// Malformed instruction data or terms.
    pub const TERMS: u32 = 2;
    /// Not in a state that takes the instruction.
    pub const STATE: u32 = 3;
    pub const NOT_PAYER: u32 = 4;
    /// More entries or name bytes than declared.
    pub const FULL: u32 = 5;
    /// An entry that is not a crates.io name and version, or not after the one before it.
    pub const ORDER: u32 = 6;
    pub const INDEX: u32 = 7;
    /// The seat reading is not the attestation's sentry's.
    pub const SENTRY: u32 = 8;
    /// The seat reading is of another (crate, version).
    pub const SUBJECT: u32 = 9;
    /// The seat is not accepted.
    pub const SEAT: u32 = 10;
    /// This seat already counted for this entry.
    pub const COUNTED: u32 = 11;
    /// The entry is not wanted (present already).
    pub const NOT_WANTED: u32 = 12;
    /// `Seal` before every entry is posted.
    pub const INCOMPLETE: u32 = 13;
    /// `Reclaim` of an OPEN attestation before its deadline.
    pub const NOT_YET: u32 = 14;
    /// A token account is not the payer's, the requester's or the escrow.
    pub const TOKEN: u32 = 15;
    /// The subject is not a program, or the ProgramData is not its.
    pub const PROGRAM: u32 = 16;
}

/// Bytes of an attestation of `n_entries` entries and `heap_len` name bytes.
#[must_use]
pub const fn len(n_entries: usize, heap_len: usize) -> usize {
    layout::HEAD_LEN + n_entries * layout::entry::LEN + heap_len
}

/// One step of the entries digest: `Keccak(prev || crate_len || crate || version_len || version ||
/// checksum)`. A reader recomputes it from its lockfile.
#[must_use]
pub fn digest_step<H: Keccak>(h: &H, prev: &[u8; 32], krate: &[u8], version: &[u8], checksum: &[u8; 32]) -> [u8; 32] {
    h.hashv(&[prev, &[krate.len() as u8], krate, &[version.len() as u8], version, checksum])
}

fn u16_at(d: &[u8], at: usize) -> u16 {
    u16::from_le_bytes([d[at], d[at + 1]])
}
fn u32_at(d: &[u8], at: usize) -> u32 {
    u32::from_le_bytes(d[at..at + 4].try_into().unwrap_or([0; 4]))
}
fn u64_at(d: &[u8], at: usize) -> u64 {
    u64::from_le_bytes(d[at..at + 8].try_into().unwrap_or([0; 8]))
}
fn put(d: &mut [u8], at: usize, b: &[u8]) {
    d[at..at + b.len()].copy_from_slice(b);
}

/// Read access to an attestation's bytes (checked for length and magic by [`View::new`]).
pub struct View<'a>(pub &'a [u8]);

/// One entry as stored.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Entry<'a> {
    pub krate: &'a [u8],
    pub version: &'a [u8],
    pub checksum: [u8; 32],
    pub state: u8,
    pub seats: u8,
}

impl<'a> View<'a> {
    /// `None` unless `d` is an attestation of the length its counts give.
    #[must_use]
    pub fn new(d: &'a [u8]) -> Option<Self> {
        if d.len() < layout::HEAD_LEN || d[..8] != layout::MAGIC {
            return None;
        }
        let v = Self(d);
        (d.len() == len(v.n_entries(), v.heap_len())).then_some(v)
    }
    #[must_use]
    pub fn a32(&self, at: usize) -> [u8; 32] {
        self.0[at..at + 32].try_into().unwrap_or([0; 32])
    }
    #[must_use]
    pub fn state(&self) -> u8 {
        self.0[layout::STATE]
    }
    #[must_use]
    pub fn n_entries(&self) -> usize {
        usize::from(u16_at(self.0, layout::N_ENTRIES))
    }
    #[must_use]
    pub fn posted(&self) -> usize {
        usize::from(u16_at(self.0, layout::POSTED))
    }
    #[must_use]
    pub fn present(&self) -> usize {
        usize::from(u16_at(self.0, layout::PRESENT))
    }
    #[must_use]
    pub fn heap_len(&self) -> usize {
        u32_at(self.0, layout::HEAP_LEN) as usize
    }
    #[must_use]
    pub fn u64(&self, at: usize) -> u64 {
        u64_at(self.0, at)
    }
    #[must_use]
    pub fn quorum(&self) -> u8 {
        self.0[layout::QUORUM]
    }
    #[must_use]
    pub fn seats(&self) -> &'a [u8] {
        let n = usize::from(self.0[layout::N_SEATS]).min(layout::MAX_SEATS);
        &self.0[layout::SEATS..layout::SEATS + 32 * n]
    }
    /// The index of `seat` among the accepted seats.
    #[must_use]
    pub fn seat_index(&self, seat: &[u8; 32]) -> Option<usize> {
        self.seats().chunks_exact(32).position(|s| s == seat)
    }
    #[must_use]
    pub fn entry(&self, i: usize) -> Option<Entry<'a>> {
        use layout::entry as E;
        if i >= self.posted() {
            return None;
        }
        let at = layout::HEAD_LEN + i * E::LEN;
        let e = self.0.get(at..at + E::LEN)?;
        let heap = layout::HEAD_LEN + self.n_entries() * E::LEN;
        let name = heap + u32_at(e, E::NAME) as usize;
        let (cl, vl) = (usize::from(e[E::CRATE_LEN]), usize::from(e[E::VERSION_LEN]));
        Some(Entry {
            krate: self.0.get(name..name + cl)?,
            version: self.0.get(name + cl..name + cl + vl)?,
            checksum: e[E::CHECKSUM..E::CHECKSUM + 32].try_into().ok()?,
            state: e[E::STATE],
            seats: e[E::SEATS],
        })
    }
    /// Readings still wanted: `quorum` less the seats counted, over the wanted entries.
    #[must_use]
    pub fn readings_missing(&self) -> u64 {
        (0..self.posted())
            .filter_map(|i| self.entry(i))
            .filter(|e| e.state == WANTED)
            .map(|e| u64::from(self.quorum().saturating_sub(e.seats.count_ones() as u8)))
            .sum()
    }
}

/// The terms of `Create`, parsed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Terms<'a> {
    pub subject: [u8; 32],
    pub quorum: u8,
    pub seats: &'a [u8],
    pub bounty: u64,
    pub deadline_slots: u64,
    pub n_entries: u16,
    pub heap_len: u32,
    pub others: u16,
    pub lockfile_sha256: [u8; 32],
}

impl<'a> Terms<'a> {
    /// Parse `Create`'s data (after the tag).
    pub fn parse(d: &'a [u8]) -> Result<Self, u32> {
        let mut c = Cur(d);
        let subject = c.a32()?;
        let quorum = c.u8()?;
        let n_seats = usize::from(c.u8()?);
        let seats = c.take(32 * n_seats)?;
        let t = Self {
            subject,
            quorum,
            seats,
            bounty: c.u64()?,
            deadline_slots: c.u64()?,
            n_entries: c.u16()?,
            heap_len: c.u32()?,
            others: c.u16()?,
            lockfile_sha256: c.a32()?,
        };
        c.end()?;
        let distinct = seats.chunks_exact(32).enumerate().all(|(i, s)| seats.chunks_exact(32).take(i).all(|p| p != s));
        if n_seats == 0
            || n_seats > layout::MAX_SEATS
            || !distinct
            || quorum == 0
            || usize::from(quorum) > n_seats
            || t.n_entries == 0
            || usize::from(t.n_entries) > layout::MAX_ENTRIES
            || t.heap_len as usize > usize::from(t.n_entries) * 2 * 64
            || t.deadline_slots == 0
        {
            return Err(refuse::TERMS);
        }
        Ok(t)
    }

    /// The head of a new attestation in `d` (zeroed, [`len`] bytes for these terms).
    #[allow(clippy::too_many_arguments)]
    pub fn write(
        &self,
        d: &mut [u8],
        payer: &[u8; 32],
        sentry: &[u8; 32],
        sentry_program: &[u8; 32],
        authority: &[u8; 32],
        authority_signed: bool,
        deploy_slot: u64,
        escrow_bump: u8,
        slot: u64,
    ) -> Result<(), u32> {
        use layout as L;
        // Only this program writes an account it owns, and only `Create` writes a head: a head of
        // zeros is an account never created (the system program zeroes what it allocates).
        if d.len() != len(usize::from(self.n_entries), self.heap_len as usize) || d[..layout::HEAD_LEN].iter().any(|&b| b != 0) {
            return Err(refuse::ACCOUNT);
        }
        put(d, 0, &L::MAGIC);
        put(d, L::SUBJECT, &self.subject);
        put(d, L::PAYER, payer);
        put(d, L::SENTRY, sentry);
        put(d, L::SENTRY_PROGRAM, sentry_program);
        put(d, L::AUTHORITY, authority);
        put(d, L::LOCKFILE_SHA256, &self.lockfile_sha256);
        put(d, L::SEATS, self.seats);
        d[L::STATE] = POSTING;
        d[L::QUORUM] = self.quorum;
        d[L::N_SEATS] = (self.seats.len() / 32) as u8;
        d[L::AUTHORITY_SIGNED] = u8::from(authority_signed);
        d[L::ESCROW_BUMP] = escrow_bump;
        put(d, L::N_ENTRIES, &self.n_entries.to_le_bytes());
        put(d, L::OTHERS, &self.others.to_le_bytes());
        put(d, L::FAIL_ENTRY, &NONE.to_le_bytes());
        put(d, L::HEAP_LEN, &self.heap_len.to_le_bytes());
        put(d, L::BOUNTY, &self.bounty.to_le_bytes());
        put(d, L::DEADLINE_SLOTS, &self.deadline_slots.to_le_bytes());
        put(d, L::CREATED_SLOT, &slot.to_le_bytes());
        put(d, L::DEPLOY_SLOT, &deploy_slot.to_le_bytes());
        Ok(())
    }
}

/// Instruction data, front to back.
pub struct Cur<'a>(pub &'a [u8]);

impl<'a> Cur<'a> {
    pub fn take(&mut self, n: usize) -> Result<&'a [u8], u32> {
        if self.0.len() < n {
            return Err(refuse::TERMS);
        }
        let (h, t) = self.0.split_at(n);
        self.0 = t;
        Ok(h)
    }
    pub fn u8(&mut self) -> Result<u8, u32> {
        Ok(self.take(1)?[0])
    }
    pub fn u16(&mut self) -> Result<u16, u32> {
        Ok(u16_at(self.take(2)?, 0))
    }
    pub fn u32(&mut self) -> Result<u32, u32> {
        Ok(u32_at(self.take(4)?, 0))
    }
    pub fn u64(&mut self) -> Result<u64, u32> {
        Ok(u64_at(self.take(8)?, 0))
    }
    pub fn a32(&mut self) -> Result<[u8; 32], u32> {
        self.take(32)?.try_into().map_err(|_| refuse::TERMS)
    }
    pub fn end(&self) -> Result<(), u32> {
        if self.0.is_empty() {
            Ok(())
        } else {
            Err(refuse::TERMS)
        }
    }
}

/// `Post`: append the entries in `data` (after the tag) to attestation `d`.
pub fn post<H: Keccak>(h: &H, d: &mut [u8], data: &[u8]) -> Result<(), u32> {
    use layout::entry as E;
    let v = View::new(d).ok_or(refuse::ACCOUNT)?;
    if v.state() != POSTING {
        return Err(refuse::STATE);
    }
    let (n_entries, heap_len) = (v.n_entries(), v.heap_len());
    let mut posted = v.posted();
    let mut used = u32_at(d, layout::HEAP_USED) as usize;
    let heap = layout::HEAD_LEN + n_entries * E::LEN;
    let mut digest: [u8; 32] = d[layout::DIGEST..layout::DIGEST + 32].try_into().map_err(|_| refuse::ACCOUNT)?;
    let mut c = Cur(data);
    let n = c.u8()?;
    if n == 0 {
        return Err(refuse::TERMS);
    }
    for _ in 0..n {
        let cl = usize::from(c.u8()?);
        let krate = c.take(cl)?;
        let vl = usize::from(c.u8()?);
        let version = c.take(vl)?;
        let checksum = c.a32()?;
        if !valid_crate(krate) || !valid_version(version) {
            return Err(refuse::ORDER);
        }
        if posted >= n_entries || used + cl + vl > heap_len {
            return Err(refuse::FULL);
        }
        if posted > 0 {
            let prev = View(d).entry(posted - 1).ok_or(refuse::ACCOUNT)?;
            if (prev.krate, prev.version) >= (krate, version) {
                return Err(refuse::ORDER);
            }
        }
        let at = layout::HEAD_LEN + posted * E::LEN;
        put(d, at + E::CHECKSUM, &checksum);
        d[at + E::STATE] = WANTED;
        d[at + E::CRATE_LEN] = cl as u8;
        d[at + E::VERSION_LEN] = vl as u8;
        put(d, at + E::NAME, &(used as u32).to_le_bytes());
        put(d, heap + used, krate);
        put(d, heap + used + cl, version);
        used += cl + vl;
        posted += 1;
        put(d, layout::POSTED, &(posted as u16).to_le_bytes());
        digest = digest_step(h, &digest, krate, version, &checksum);
    }
    c.end()?;
    put(d, layout::HEAP_USED, &(used as u32).to_le_bytes());
    put(d, layout::DIGEST, &digest);
    Ok(())
}

/// What one `Fill` did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Filled {
    /// The reading named the entry's checksum.
    pub agreed: bool,
    /// The bounty to pay the reading's requester (0 unless OPEN).
    pub pay: u64,
    /// The attestation's state after it.
    pub state: u8,
}

/// `Fill`: count seat reading `sr` (at address `sr_at`, owned by the attestation's sentry program,
/// which the caller checked) for entry `index` of attestation `d`, at `slot`.
pub fn fill<H: Keccak>(h: &H, d: &mut [u8], index: usize, sr: &SeatReading, sr_at: &[u8; 32], slot: u64) -> Result<Filled, u32> {
    use layout::entry as E;
    let v = View::new(d).ok_or(refuse::ACCOUNT)?;
    let state = v.state();
    if state != POSTING && state != OPEN {
        return Err(refuse::STATE);
    }
    let e = v.entry(index).ok_or(refuse::INDEX)?;
    if sr.sentry != v.a32(layout::SENTRY) {
        return Err(refuse::SENTRY);
    }
    if sr.key != artifact_key(h, e.krate, e.version) {
        return Err(refuse::SUBJECT);
    }
    let k = v.seat_index(&sr.reading.seat).ok_or(refuse::SEAT)?;
    if e.state != WANTED {
        return Err(refuse::NOT_WANTED);
    }
    if e.seats & (1 << k) != 0 {
        return Err(refuse::COUNTED);
    }
    let quorum = v.quorum();
    let (n_entries, present) = (v.n_entries(), v.present());
    let (checksum, counted) = (e.checksum, e.seats);
    let pay = if state == OPEN { u64_at(d, layout::BOUNTY) } else { 0 };
    let at = layout::HEAD_LEN + index * E::LEN;
    let agreed = sr.reading.checksum == checksum;
    let mut new_state = state;
    if agreed {
        let seats = counted | (1 << k);
        d[at + E::SEATS] = seats;
        if seats.count_ones() as u8 >= quorum {
            d[at + E::STATE] = PRESENT;
            put(d, layout::PRESENT, &((present + 1) as u16).to_le_bytes());
            if present + 1 == n_entries && state == OPEN {
                new_state = COMPLETE;
            }
        }
    } else {
        d[at + E::STATE] = MISMATCH;
        put(d, layout::FAIL_ENTRY, &(index as u32).to_le_bytes());
        put(d, layout::FAIL_ADDRESS, sr_at);
        put(d, layout::FAIL_READING, &sr.to_bytes());
        new_state = FAILED;
    }
    if pay > 0 {
        let owed = u64_at(d, layout::OWED).checked_sub(pay).ok_or(refuse::ACCOUNT)?;
        put(d, layout::OWED, &owed.to_le_bytes());
        let paid = u64_at(d, layout::PAID).saturating_add(pay);
        put(d, layout::PAID, &paid.to_le_bytes());
    }
    if new_state != state {
        d[layout::STATE] = new_state;
        put(d, layout::DONE_SLOT, &slot.to_le_bytes());
    }
    Ok(Filled { agreed, pay, state: new_state })
}

/// `Seal` at `slot`: the deposit the payer owes (bounty x readings missing); OPEN, or COMPLETE if
/// nothing is missing.
pub fn seal(d: &mut [u8], slot: u64) -> Result<u64, u32> {
    let v = View::new(d).ok_or(refuse::ACCOUNT)?;
    if v.state() != POSTING {
        return Err(refuse::STATE);
    }
    if v.posted() != v.n_entries() {
        return Err(refuse::INCOMPLETE);
    }
    let missing = v.readings_missing();
    let deposit = missing.checked_mul(v.u64(layout::BOUNTY)).ok_or(refuse::TERMS)?;
    let deadline = slot.checked_add(v.u64(layout::DEADLINE_SLOTS)).ok_or(refuse::TERMS)?;
    put(d, layout::OWED, &deposit.to_le_bytes());
    put(d, layout::DEADLINE_SLOT, &deadline.to_le_bytes());
    if missing == 0 {
        d[layout::STATE] = COMPLETE;
        put(d, layout::DONE_SLOT, &slot.to_le_bytes());
    } else {
        d[layout::STATE] = OPEN;
    }
    Ok(deposit)
}

/// `Reclaim` at `slot`: allowed when FAILED, COMPLETE or LAPSED, or OPEN past its deadline (it then
/// lapses). Nothing more is owed afterwards.
pub fn reclaim(d: &mut [u8], slot: u64) -> Result<(), u32> {
    let v = View::new(d).ok_or(refuse::ACCOUNT)?;
    match v.state() {
        FAILED | COMPLETE | LAPSED => {}
        OPEN if slot > v.u64(layout::DEADLINE_SLOT) => {
            d[layout::STATE] = LAPSED;
            put(d, layout::DONE_SLOT, &slot.to_le_bytes());
        }
        OPEN => return Err(refuse::NOT_YET),
        _ => return Err(refuse::STATE),
    }
    put(d, layout::OWED, &0u64.to_le_bytes());
    Ok(())
}

#[cfg(target_os = "solana")]
mod program;

#[cfg(test)]
mod tests;
