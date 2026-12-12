//! A dependency attestation keyed to a deployed Solana program (`docs/LOCKFILE_ATTESTATION.md`).
//!
//! A payer lists the crates.io entries of a program's dependency closure (crate, version, checksum:
//! every crates.io package its root package reaches in the `Cargo.lock` by normal and build edges,
//! its workspace members' dev-dependencies left out) against a program id, with the root package's
//! name, names the registry sentry (`sol/sentry`) whose readings count, the seats and provers it
//! accepts (`pqtlsn_sol_wire::accept`: seats by address, or any attested seat of a listed image on a
//! listed platform meeting the floors; provers by key, or anyone), all fixed at creation, and how
//! many seats must agree per entry (`quorum`), and deposits a bounty in DREGG for every reading still
//! missing. An entry is **present** when `quorum` distinct accepted seats each gave a reading naming
//! its checksum, each seat counted as `pqtlsn_sol_wire::accept::Accept::seat` makes it: a listed seat
//! as its address, an attested one as its machine (two seat identities on one TDX host are one
//! machine, and count once); the entry keeps what it counted. The attestation is **COMPLETE** when every entry is. One accepted seat naming another
//! checksum makes it **FAILED**, with the entry and that reading kept. While it is OPEN, each reading
//! counted pays the bounty to the **requester** of the sol-pqtlsn request the reading came from,
//! never to the sender of `Fill`. A reading is counted from its request, read while it is open
//! (`Fill`); while POSTING, the sentry's first or latest reading of a version counts too, unpaid
//! (`Reuse`).
//!
//! It attests "these are the registry's files", not that the program was built from them: that is
//! a verified build's claim, joined to this one by [`layout::DIGEST`], computed from the lockfile.
//!
//! **Watch.** Anyone can **flag** a listed version ([`flag`]): [`YANKED`], with a crates.io reading
//! from an accepted seat saying `yanked: true`, or [`ADVISORY`], with an OSV batch reading
//! (`pqtlsn_registry_sentry::SOURCE_OSV`, one session over a run of entries) from an accepted seat
//! listing an advisory for it, whose first id is kept. The same batch reading **sweeps** the entries
//! it covers ([`sweep`]): each records the reading's `Date` and whether OSV listed an advisory, so
//! that "OSV listed none for this version on that date" is on-chain too. Neither changes the
//! attestation's state (an advisory is not a mismatch). A flag is an account of its own (`["flag",
//! attestation, attestation's created slot, index, kind]`, [`layout::flag`], sized by the quorum):
//! the attestation's, as created at that slot, so an attestation made again at the same address
//! (a later slot: `Close` waits for the slot after creation) finds none of an earlier one's flags
//! at its own flag addresses; it is CONFIRMED at
//! `quorum` accepted seats (counted as for an entry), and later readings, a yank undone or an advisory withdrawn included,
//! are recorded as its latest reading without erasing what was flagged. The first confirmation of
//! each (entry, kind) pays `flag_bounty` to the requester of each counted reading, from a watch pool
//! the payer deposits at `Seal` and cannot take back before the watch ends.
//!
//! Instructions (`tag u8` first):
//! * 0 `Create {subject 32, quorum u8, accept, bounty u64, deadline_slots u64, n_entries u16,
//!   heap_len u32, others u16, lockfile_sha256 32, flag_bounty u64, watch_pool u64, watch_slots
//!   u64, osv_sentry 32, root_len u8, root}` `[payer s w, attestation s w, sentry, subject,
//!   program_data, escrow w, mint, token, system]` and optionally `[authority s]`: `accept` the
//!   seats, images, platforms, floors and provers in `pqtlsn_sol_wire::accept`'s wire form; `root` the
//!   program's package, whose closure the entries are; the attestation is an account of this
//!   program of [`Terms::len`] zero bytes (the head, the entries, the names, the lists), made by
//!   the payer's client in the same transaction; the escrow is `["escrow", attestation]`;
//! * 1 `Post {n u8, n x (crate_len u8, crate, version_len u8, version, checksum 32)}` `[payer s,
//!   attestation w]`: entries in strictly increasing (crate, version) order, while POSTING;
//! * 2 `Fill {index u16, at}` `[attestation w, sentry, request, results, escrow w,
//!   requester_token w, mint, token]`, anyone: count the reading in response `at` of `request`
//!   (`pqtlsn_registry_sentry::at_of`: the response's index and the list's per-request template
//!   digests, the entry's template at that index; a whole crates.io response of the entry, every
//!   query matched, under the attestation's sentry's keys and age limit, from a seat and prover the
//!   attestation accepts; `results` the request's results account, read for a list of more than
//!   one; an attested seat by the appraisal `Commit` copied into the request) for entry `index`, while POSTING or OPEN
//!   (not past the deadline); while OPEN its requester is paid. One session's batch of readings
//!   fills one entry per response;
//! * 3 `Seal {}` `[payer s, attestation w, payer_token w, escrow w, mint, token]`: every entry
//!   posted; the payer deposits `bounty` for each reading still missing, and the watch pool;
//! * 4 `Reclaim {}` `[attestation w, escrow w, payer_token w, mint, token]`, anyone: when FAILED,
//!   COMPLETE, or OPEN past its deadline (then LAPSED), the escrow's balance to the payer, less the
//!   watch pool's unpaid rest until the watch ends ([`watch_reserve`]);
//! * 5 `Close {}` `[payer s w, attestation w, escrow w, payer_token w, mint, token]`: not OPEN, and
//!   no watch pool left unpaid before the watch ends, and not in the slot it was created in (so an
//!   attestation made again at the address has a later created slot, and other flag addresses); the
//!   escrow drained to the payer and both accounts closed, their rent to the payer. Flag accounts
//!   stay, the closed attestation's (its address and created slot);
//! * 6 `Flag {index u16, kind u8}` (and for [`YANKED`] `at`, for [`ADVISORY`] `first u16, n u16`)
//!   `[payer s w, attestation w, flag w, source_sentry, request, results, escrow w,
//!   mint, token, system]`
//!   and, on the flag's confirmation while the pool pays, one `requester_token w` per counted seat
//!   in the order they were counted, anyone: [`flag`]. `source_sentry` is the attestation's sentry
//!   for [`YANKED`], its OSV sentry for [`ADVISORY`]; `request` a concluded sol-pqtlsn request of
//!   the base program whose template the program recomputes: for [`YANKED`] the entry's crates.io
//!   reading in response `at` (as `Fill`'s), for [`ADVISORY`] an OSV batch reading of the entries `first .. first + n` (`index`
//!   among them);
//! * 7 `Sweep {first u16, n u16}` `[caller s, attestation w, osv_sentry, request]`,
//!   anyone: an OSV batch reading of the entries `first .. first + n` ([`sweep`]);
//! * 8 `Reuse {index u16, which u8}` `[attestation w, artifact]`, anyone, while POSTING: count the
//!   attestation's sentry's artifact of the entry's first (`which` 0) or latest (1) reading, unpaid.
#![cfg_attr(target_os = "solana", no_std)]

use pqtlsn_registry_sentry::{valid_crate, valid_version, Reading, MAX_ADVISORY_ID};
use pqtlsn_sol_wire::accept::{Accept, Refusal};
use pqtlsn_wire::Keccak;

/// The attestation's layout: a head, `n_entries` entries of [`entry::len`]`(quorum)` bytes, the
/// names, then the accepted seats, images, platforms, floors and provers in `pqtlsn_sol_wire::accept`'s
/// wire form, exactly their length (the account's last bytes, [`crate::accept_at`]).
pub mod layout {
    pub const MAGIC: [u8; 8] = *b"PQLKATT6";
    /// The program attested about.
    pub const SUBJECT: usize = 8; // 32
    /// Who created it and paid; the deposit's remainder and the rent return to it.
    pub const PAYER: usize = 40; // 32
    /// The registry sentry whose seats' readings count.
    pub const SENTRY: usize = 72; // 32
    /// The program that owns the sentry and its artifacts.
    pub const SENTRY_PROGRAM: usize = 104; // 32
    /// The subject's upgrade authority when it was created (zero if it has none or is not
    /// upgradeable).
    pub const AUTHORITY: usize = 136; // 32
    /// The entries digest, [`crate::digest_step`] over the entries in order from 32 zero bytes.
    pub const DIGEST: usize = 168; // 32
    /// The SHA-256 of the whole `Cargo.lock`, as the payer stated it (not checked on-chain).
    pub const LOCKFILE_SHA256: usize = 200; // 32
    /// The requester of the reading that disagreed (FAILED; zero for a reused artifact reading).
    pub const FAIL_REQUESTER: usize = 232; // 32
    pub const STATE: usize = 264; // u8
    pub const QUORUM: usize = STATE + 1; // u8
    /// 1 if the subject's upgrade authority signed `Create`.
    pub const AUTHORITY_SIGNED: usize = STATE + 2; // u8
    pub const ESCROW_BUMP: usize = STATE + 3; // u8
    pub const N_ENTRIES: usize = STATE + 4; // u16
    pub const POSTED: usize = N_ENTRIES + 2; // u16
    pub const PRESENT: usize = N_ENTRIES + 4; // u16
    /// Dependencies of the lockfile that are not crates.io's (git, other registries), as the payer
    /// stated it: never attested.
    pub const OTHERS: usize = N_ENTRIES + 6; // u16
    /// The entry that failed ([`crate::NONE`] if none).
    pub const FAIL_ENTRY: usize = N_ENTRIES + 8; // u32
    pub const HEAP_LEN: usize = N_ENTRIES + 12; // u32
    pub const HEAP_USED: usize = N_ENTRIES + 16; // u32
    /// DREGG base units per reading counted while OPEN.
    pub const BOUNTY: usize = N_ENTRIES + 20; // u64
    /// What the escrow still owes in bounties: `bounty` x readings still wanted.
    pub const OWED: usize = BOUNTY + 8; // u64
    /// Bounties paid.
    pub const PAID: usize = BOUNTY + 16; // u64
    pub const DEADLINE_SLOTS: usize = BOUNTY + 24; // u64
    /// Set at `Seal`: the slot after which an OPEN attestation lapses.
    pub const DEADLINE_SLOT: usize = BOUNTY + 32; // u64
    pub const CREATED_SLOT: usize = BOUNTY + 40; // u64
    /// The subject's ProgramData `slot` (last deployed) when it was created; 0 if not upgradeable.
    pub const DEPLOY_SLOT: usize = BOUNTY + 48; // u64
    /// The slot it became COMPLETE, FAILED or LAPSED.
    pub const DONE_SLOT: usize = BOUNTY + 56; // u64
    /// The reading that disagreed, copied ([`pqtlsn_registry_sentry::Reading`]).
    pub const FAIL_READING: usize = BOUNTY + 64;
    /// The sentry of source OSV whose keys an [`crate::ADVISORY`] reading must be under (zero:
    /// advisories are not read).
    pub const OSV_SENTRY: usize = (FAIL_READING + pqtlsn_registry_sentry::Reading::LEN).next_multiple_of(8); // 32
    /// DREGG base units per counted reading of a flag's first confirmation.
    pub const FLAG_BOUNTY: usize = OSV_SENTRY + 32; // u64
    /// What the payer deposits at `Seal` for flags.
    pub const WATCH_POOL: usize = FLAG_BOUNTY + 8; // u64
    pub const WATCH_SLOTS: usize = WATCH_POOL + 8; // u64
    /// Set at `Seal`: the last slot a flag is paid; the pool's rest is the payer's after it.
    pub const WATCH_UNTIL: usize = WATCH_SLOTS + 8; // u64
    /// Flag bounties paid.
    pub const FLAG_PAID: usize = WATCH_UNTIL + 8; // u64
    /// Flag accounts created.
    pub const N_FLAGS: usize = FLAG_PAID + 8; // u32
    /// Flags confirmed.
    pub const N_CONFIRMED: usize = N_FLAGS + 4; // u32
    /// The length of [`ROOT`].
    pub const ROOT_LEN: usize = N_CONFIRMED + 4; // u8
    /// The program's package whose dependency closure the entries are (a crate name).
    pub const ROOT: usize = ROOT_LEN + 1; // MAX_ROOT
    pub const MAX_ROOT: usize = 64;
    pub const HEAD_LEN: usize = (ROOT + MAX_ROOT).next_multiple_of(8);
    /// The largest quorum: an entry keeps that many seats, a flag that much evidence.
    pub const MAX_QUORUM: usize = 8;
    pub const MAX_ENTRIES: usize = 4096;
    pub const ESCROW_SEED: &[u8] = b"escrow";
    pub const FLAG_SEED: &[u8] = b"flag";

    /// A flag: `["flag", attestation, attestation's CREATED_SLOT u64 le, index u16 le, kind u8]`,
    /// this program's, [`len`]`(quorum)` bytes. The created slot in the seeds makes it the flag of
    /// one attestation as made, not of whatever is at that address later (review F4).
    pub mod flag {
        pub const MAGIC: [u8; 8] = *b"PQLKFLG5";
        pub const ATTESTATION: usize = 8; // 32
        pub const INDEX: usize = 40; // u16
        /// [`crate::YANKED`] or [`crate::ADVISORY`].
        pub const KIND: usize = 42; // u8
        pub const BUMP: usize = 43; // u8
        /// [`crate::PENDING`] or [`crate::CONFIRMED`].
        pub const STATE: usize = 44; // u8
        /// How many seats gave a reading showing it ([`EVIDENCE`] holds one record each, in the
        /// order they came).
        pub const N_COUNTED: usize = 45; // u8
        /// The length of [`ID`] (0 for [`crate::YANKED`]).
        pub const ID_LEN: usize = 46; // u8
        /// 1 if the latest reading ([`LATEST_REQUEST`]) still shows it: 0 records a yank undone
        /// or an advisory no longer listed.
        pub const LATEST_LISTED: usize = 47; // u8
        /// The attestation's `CREATED_SLOT` ([`super::CREATED_SLOT`]), as the seeds hold it: a
        /// reader that finds flags by [`ATTESTATION`] keeps those of the attestation as it is.
        pub const ATTESTATION_SLOT: usize = 48; // u64
        pub const CREATED_SLOT: usize = 56; // u64
        pub const CONFIRMED_SLOT: usize = 64; // u64
        /// The server `Date` of the latest reading, positive or negative.
        pub const LATEST_DATE: usize = 72; // u64
        pub const LATEST_SLOT: usize = 80; // u64
        /// The bounties this flag paid.
        pub const PAID: usize = 88; // u64
        /// The first advisory id of the first reading counted.
        pub const ID: usize = 96; // MAX_ADVISORY_ID
        pub const LATEST_REQUEST: usize = ID + pqtlsn_registry_sentry::MAX_ADVISORY_ID; // 32
        pub const LATEST_SEAT: usize = LATEST_REQUEST + 32; // 32
        /// One record per seat counted, [`EV_LEN`] bytes: the seat 32, the request 32, its requester
        /// 32, the server `Date` u64, the slot it concluded u64, what the seat counted as 32 (its
        /// address if listed, its machine's PPID hash if attested: one per machine). Never
        /// overwritten.
        pub const EVIDENCE: usize = LATEST_SEAT + 32;
        pub const EV_LEN: usize = 144;
        /// A flag's bytes under `quorum`: room for that many seats' evidence.
        #[must_use]
        pub const fn len(quorum: usize) -> usize {
            EVIDENCE + quorum * EV_LEN
        }
    }

    /// One entry, at `HEAD_LEN + index * len(quorum)`.
    pub mod entry {
        pub const CHECKSUM: usize = 0; // 32
        pub const STATE: usize = 32; // u8
        /// How many seats gave a reading naming the checksum ([`COUNTED`] lists what they counted as).
        pub const COUNT: usize = 33; // u8
        pub const CRATE_LEN: usize = 34; // u8
        pub const VERSION_LEN: usize = 35; // u8
        /// Offset of the crate name in the heap; the version follows it.
        pub const NAME: usize = 36; // u32
        /// The server `Date` of the latest OSV batch reading that covered it (0: none yet).
        pub const ADVISORY_DATE: usize = 40; // u64
        /// What that reading said: [`crate::ADV_NONE`] or [`crate::ADV_LISTED`] ([`crate::ADV_UNREAD`]
        /// before any).
        pub const ADVISORY: usize = 48; // u8
        /// What each counted seat counted as, in the order they were: `quorum` x 32, the first
        /// [`COUNT`] set; a listed seat's address, an attested seat's machine (its PPID hash).
        pub const COUNTED: usize = 49;
        /// An entry's bytes under `quorum`.
        #[must_use]
        pub const fn len(quorum: usize) -> usize {
            COUNTED + 32 * quorum
        }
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

/// A flag's kinds.
pub const YANKED: u8 = 1;
pub const ADVISORY: u8 = 2;
/// A flag's states.
pub const PENDING: u8 = 0;
pub const CONFIRMED: u8 = 1;

/// What an entry's latest OSV batch reading said ([`layout::entry::ADVISORY`]).
pub const ADV_UNREAD: u8 = 0;
pub const ADV_NONE: u8 = 1;
pub const ADV_LISTED: u8 = 2;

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
    /// The sentry, or the artifact, is not the attestation's sentry's.
    pub const SENTRY: u32 = 8;
    /// The artifact is of another (crate, version), or holds no such reading.
    pub const SUBJECT: u32 = 9;
    /// The seat is not accepted: neither listed nor attested.
    pub const SEAT: u32 = 10;
    /// This seat, or another identity of its machine, already counted for this entry.
    pub const COUNTED: u32 = 11;
    /// The entry is not wanted (present already).
    pub const NOT_WANTED: u32 = 12;
    /// `Seal` before every entry is posted.
    pub const INCOMPLETE: u32 = 13;
    /// `Reclaim` of an OPEN attestation before its deadline; `Close` while the watch pool is the
    /// keepers', or in the slot the attestation was created in.
    pub const NOT_YET: u32 = 14;
    /// A token account is not the payer's, the requester's or the escrow.
    pub const TOKEN: u32 = 15;
    /// The subject is not a program, or the ProgramData is not its.
    pub const PROGRAM: u32 = 16;
    /// `Fill` of an OPEN attestation past its deadline: bounties stop at the deadline.
    pub const LATE: u32 = 17;
    /// `Flag` with a reading that adds nothing: a negative with no flag to note, or a seat
    /// already counted with a reading no newer than the latest; `Sweep` with a reading no entry it
    /// covers lacks.
    pub const NOTHING_NEW: u32 = 18;
    /// `Flag` of an unknown kind, or of advisories by an attestation that names no OSV sentry.
    pub const KIND: u32 = 19;
    /// The request is not a reading of this entry (or batch) under the source's terms (the
    /// sentry's refusal code is not kept: see the transaction log); `Fill` refuses a seat or prover
    /// with the codes below.
    pub const EVIDENCE: u32 = 20;
    /// An attested seat whose image the attestation does not list.
    pub const IMAGE: u32 = 21;
    /// An attested seat of a listed image on a platform the attestation does not list.
    pub const PLATFORM: u32 = 24;
    /// An attested seat of a listed image on a listed platform, appraised below the attestation's
    /// floors.
    pub const FLOOR: u32 = 22;
    /// The reading's prover (its request's submitter) is not one the attestation lists.
    pub const PROVER: u32 = 23;
}

/// The refusal code of an [`Accept`] refusal.
#[must_use]
pub const fn refusal(r: Refusal) -> u32 {
    match r {
        Refusal::Seat => refuse::SEAT,
        Refusal::Image => refuse::IMAGE,
        Refusal::Platform => refuse::PLATFORM,
        Refusal::Floor => refuse::FLOOR,
        Refusal::Prover => refuse::PROVER,
    }
}

/// Where the accepted lists of an attestation of `n_entries` entries under `quorum` and `heap_len`
/// name bytes are: after the names.
#[must_use]
pub const fn accept_at(n_entries: usize, quorum: usize, heap_len: usize) -> usize {
    layout::HEAD_LEN + n_entries * layout::entry::len(quorum) + heap_len
}

/// Bytes of an attestation of `n_entries` entries under `quorum`, `heap_len` name bytes and lists
/// of `accept_len` bytes.
#[must_use]
pub const fn len(n_entries: usize, quorum: usize, heap_len: usize, accept_len: usize) -> usize {
    accept_at(n_entries, quorum, heap_len) + accept_len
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
#[derive(Clone, Copy)]
pub struct View<'a>(pub &'a [u8]);

/// One entry as stored.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Entry<'a> {
    pub krate: &'a [u8],
    pub version: &'a [u8],
    pub checksum: [u8; 32],
    pub state: u8,
    /// What the counted seats counted as (a listed seat's address, an attested seat's machine),
    /// 32 bytes each, in the order they were.
    pub counted: &'a [u8],
    /// The `Date` of the latest OSV batch reading that covered it (0: none), and what it said
    /// ([`ADV_NONE`], [`ADV_LISTED`]; [`ADV_UNREAD`] before any).
    pub advisory_date: u64,
    pub advisory: u8,
}

impl Entry<'_> {
    /// How many seats counted.
    #[must_use]
    pub fn count(&self) -> usize {
        self.counted.len() / 32
    }
}

impl<'a> View<'a> {
    /// `None` unless `d` is an attestation of the length its counts give: after the names, lists
    /// that are exactly the rest of it.
    #[must_use]
    pub fn new(d: &'a [u8]) -> Option<Self> {
        if d.len() < layout::HEAD_LEN || d[..8] != layout::MAGIC {
            return None;
        }
        let v = Self(d);
        (usize::from(v.quorum()) <= layout::MAX_QUORUM && Accept::kept(d.get(v.accept_at()..)?).is_some()).then_some(v)
    }
    fn accept_at(&self) -> usize {
        accept_at(self.n_entries(), usize::from(self.quorum()), self.heap_len())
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
    /// The program's package whose closure the entries are.
    #[must_use]
    pub fn root(&self) -> &'a [u8] {
        let n = usize::from(self.0[layout::ROOT_LEN]).min(layout::MAX_ROOT);
        &self.0[layout::ROOT..layout::ROOT + n]
    }
    /// The (crate, version) of entries `first .. first + n` (each one posted), in order: what an OSV
    /// batch of them names.
    #[must_use]
    pub fn names(&self, first: usize, n: usize) -> Option<impl Iterator<Item = (&'a [u8], &'a [u8])> + Clone + 'a> {
        let end = first.checked_add(n).filter(|&e| n > 0 && e <= self.posted())?;
        let v = View(self.0);
        Some((first..end).filter_map(move |i| v.entry(i).map(|e| (e.krate, e.version))))
    }
    /// The seats, images, platforms, floors and provers accepted, fixed at `Create` (none, which
    /// accepts no seat, for bytes [`Self::new`] refuses).
    #[must_use]
    pub fn accept(&self) -> Accept<'a> {
        self.0.get(self.accept_at()..).and_then(Accept::kept).unwrap_or_default()
    }
    fn entry_len(&self) -> usize {
        layout::entry::len(usize::from(self.quorum()))
    }
    #[must_use]
    pub fn entry(&self, i: usize) -> Option<Entry<'a>> {
        use layout::entry as E;
        if i >= self.posted() {
            return None;
        }
        let at = layout::HEAD_LEN + i * self.entry_len();
        let e = self.0.get(at..at + self.entry_len())?;
        let heap = layout::HEAD_LEN + self.n_entries() * self.entry_len();
        let name = heap + u32_at(e, E::NAME) as usize;
        let (cl, vl) = (usize::from(e[E::CRATE_LEN]), usize::from(e[E::VERSION_LEN]));
        let n = usize::from(e[E::COUNT]).min(usize::from(self.quorum()));
        Some(Entry {
            krate: self.0.get(name..name + cl)?,
            version: self.0.get(name + cl..name + cl + vl)?,
            checksum: e[E::CHECKSUM..E::CHECKSUM + 32].try_into().ok()?,
            state: e[E::STATE],
            counted: &e[E::COUNTED..E::COUNTED + 32 * n],
            advisory_date: u64_at(e, E::ADVISORY_DATE),
            advisory: e[E::ADVISORY],
        })
    }
    /// Readings still wanted: `quorum` less the seats counted, over the wanted entries.
    #[must_use]
    pub fn readings_missing(&self) -> u64 {
        (0..self.posted())
            .filter_map(|i| self.entry(i))
            .filter(|e| e.state == WANTED)
            .map(|e| (usize::from(self.quorum()).saturating_sub(e.count())) as u64)
            .sum()
    }
}

/// The terms of `Create`, parsed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Terms<'a> {
    pub subject: [u8; 32],
    pub quorum: u8,
    pub accept: Accept<'a>,
    pub bounty: u64,
    pub deadline_slots: u64,
    pub n_entries: u16,
    pub heap_len: u32,
    pub others: u16,
    pub lockfile_sha256: [u8; 32],
    pub flag_bounty: u64,
    pub watch_pool: u64,
    pub watch_slots: u64,
    pub osv_sentry: [u8; 32],
    /// The program's package whose closure the entries are.
    pub root: &'a [u8],
}

impl<'a> Terms<'a> {
    /// Parse `Create`'s data (after the tag).
    pub fn parse(d: &'a [u8]) -> Result<Self, u32> {
        let mut c = Cur(d);
        let subject = c.a32()?;
        let quorum = c.u8()?;
        let (accept, rest) = Accept::parse(c.0).ok_or(refuse::TERMS)?;
        c.0 = rest;
        let t = Self {
            subject,
            quorum,
            accept,
            bounty: c.u64()?,
            deadline_slots: c.u64()?,
            n_entries: c.u16()?,
            heap_len: c.u32()?,
            others: c.u16()?,
            lockfile_sha256: c.a32()?,
            flag_bounty: c.u64()?,
            watch_pool: c.u64()?,
            watch_slots: c.u64()?,
            osv_sentry: c.a32()?,
            root: {
                let n = usize::from(c.u8()?);
                c.take(n)?
            },
        };
        c.end()?;
        // Seats accepted by image are any number: a quorum past the listed addresses waits for
        // attested seats to show up.
        let reachable = if accept.images.is_empty() { accept.seats.len() / 32 } else { layout::MAX_QUORUM };
        if quorum == 0
            || usize::from(quorum) > layout::MAX_QUORUM
            || usize::from(quorum) > reachable
            || t.n_entries == 0
            || usize::from(t.n_entries) > layout::MAX_ENTRIES
            || t.heap_len as usize > usize::from(t.n_entries) * 2 * 64
            || t.deadline_slots == 0
            || (t.watch_pool > 0 && (t.flag_bounty == 0 || t.watch_slots == 0))
            || !valid_crate(t.root)
        {
            return Err(refuse::TERMS);
        }
        Ok(t)
    }

    /// The bytes of an attestation of these terms ([`len`]): an account's size, never zero, so
    /// there is no `is_empty` to go with it.
    #[must_use]
    #[allow(clippy::len_without_is_empty)]
    pub fn len(&self) -> usize {
        len(usize::from(self.n_entries), usize::from(self.quorum), self.heap_len as usize, self.accept.encoded_len())
    }

    /// The head and the lists of a new attestation in `d` (zeroed, [`Self::len`] bytes).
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
        if d.len() != self.len() || d[..layout::HEAD_LEN].iter().any(|&b| b != 0) {
            return Err(refuse::ACCOUNT);
        }
        put(d, 0, &L::MAGIC);
        put(d, L::SUBJECT, &self.subject);
        put(d, L::PAYER, payer);
        put(d, L::SENTRY, sentry);
        put(d, L::SENTRY_PROGRAM, sentry_program);
        put(d, L::AUTHORITY, authority);
        put(d, L::LOCKFILE_SHA256, &self.lockfile_sha256);
        self.accept
            .write(&mut d[accept_at(usize::from(self.n_entries), usize::from(self.quorum), self.heap_len as usize)..])
            .ok_or(refuse::ACCOUNT)?;
        d[L::STATE] = POSTING;
        d[L::QUORUM] = self.quorum;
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
        put(d, L::OSV_SENTRY, &self.osv_sentry);
        put(d, L::FLAG_BOUNTY, &self.flag_bounty.to_le_bytes());
        put(d, L::WATCH_POOL, &self.watch_pool.to_le_bytes());
        put(d, L::WATCH_SLOTS, &self.watch_slots.to_le_bytes());
        d[L::ROOT_LEN] = self.root.len() as u8;
        put(d, L::ROOT, self.root);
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
    let stride = E::len(usize::from(v.quorum()));
    let heap = layout::HEAD_LEN + n_entries * stride;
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
        let at = layout::HEAD_LEN + posted * stride;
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

/// `Fill` (`requester` the reading's request's) or `Reuse` (`requester` `None`): count reading `r`
/// for entry `index` of attestation `d`, at `slot`. The caller checked that `r` is a reading of the
/// entry's crate and version under the attestation's sentry (its request's template recomputed for
/// them, or the sentry's artifact of them). Its seat and prover must be accepted: the seat listed,
/// or attested with a listed image on a listed platform over the floors by the appraisal the
/// reading carries (the one its answer was committed under); its submitter listed, if any prover
/// is. The seat counts as what [`Accept::seat`] makes of it (its address if listed, else its
/// machine), once per entry. A reused reading counts only while
/// POSTING, and pays nobody.
pub fn fill(d: &mut [u8], index: usize, r: &Reading, requester: Option<&[u8; 32]>, slot: u64) -> Result<Filled, u32> {
    use layout::entry as E;
    let v = View::new(d).ok_or(refuse::ACCOUNT)?;
    let state = v.state();
    if state != POSTING && (state != OPEN || requester.is_none()) {
        return Err(refuse::STATE);
    }
    if state == OPEN && slot > v.u64(layout::DEADLINE_SLOT) {
        return Err(refuse::LATE);
    }
    let e = v.entry(index).ok_or(refuse::INDEX)?;
    let counts_as = v.accept().answer(&r.seat, &r.submitter, r.appraisal.as_ref()).map_err(refusal)?;
    if e.state != WANTED {
        return Err(refuse::NOT_WANTED);
    }
    if pqtlsn_sol_wire::accept::listed(e.counted, &counts_as) {
        return Err(refuse::COUNTED);
    }
    let quorum = usize::from(v.quorum());
    let (n_entries, present) = (v.n_entries(), v.present());
    let (checksum, count) = (e.checksum, e.count());
    let pay = if state == OPEN { u64_at(d, layout::BOUNTY) } else { 0 };
    let at = layout::HEAD_LEN + index * v.entry_len();
    let agreed = r.checksum == checksum;
    let mut new_state = state;
    if agreed {
        put(d, at + E::COUNTED + 32 * count, &counts_as);
        d[at + E::COUNT] = (count + 1) as u8;
        if count + 1 >= quorum {
            d[at + E::STATE] = PRESENT;
            put(d, layout::PRESENT, &((present + 1) as u16).to_le_bytes());
            if present + 1 == n_entries && state == OPEN {
                new_state = COMPLETE;
            }
        }
    } else {
        d[at + E::STATE] = MISMATCH;
        put(d, layout::FAIL_ENTRY, &(index as u32).to_le_bytes());
        put(d, layout::FAIL_REQUESTER, requester.unwrap_or(&[0; 32]));
        put(d, layout::FAIL_READING, &r.to_bytes());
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

/// `Seal` at `slot`: the deposit the payer owes (bounty x readings missing, and the watch pool);
/// OPEN, or COMPLETE if nothing is missing. The watch runs from now for `watch_slots`.
pub fn seal(d: &mut [u8], slot: u64) -> Result<u64, u32> {
    let v = View::new(d).ok_or(refuse::ACCOUNT)?;
    if v.state() != POSTING {
        return Err(refuse::STATE);
    }
    if v.posted() != v.n_entries() {
        return Err(refuse::INCOMPLETE);
    }
    let missing = v.readings_missing();
    let owed = missing.checked_mul(v.u64(layout::BOUNTY)).ok_or(refuse::TERMS)?;
    let deposit = owed.checked_add(v.u64(layout::WATCH_POOL)).ok_or(refuse::TERMS)?;
    let deadline = slot.checked_add(v.u64(layout::DEADLINE_SLOTS)).ok_or(refuse::TERMS)?;
    let watch_until = slot.checked_add(v.u64(layout::WATCH_SLOTS)).ok_or(refuse::TERMS)?;
    put(d, layout::OWED, &owed.to_le_bytes());
    put(d, layout::DEADLINE_SLOT, &deadline.to_le_bytes());
    put(d, layout::WATCH_UNTIL, &watch_until.to_le_bytes());
    if missing == 0 {
        d[layout::STATE] = COMPLETE;
        put(d, layout::DONE_SLOT, &slot.to_le_bytes());
    } else {
        d[layout::STATE] = OPEN;
    }
    Ok(deposit)
}

/// `Reclaim` at `slot`: allowed when FAILED, COMPLETE or LAPSED, or OPEN past its deadline (it then
/// lapses). No reading bounty is owed afterwards; what the escrow keeps is [`watch_reserve`].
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

/// What the escrow keeps for flags at `slot`: the watch pool's unpaid rest from `Seal` until the
/// watch ends, else 0.
#[must_use]
pub fn watch_reserve(d: &[u8], slot: u64) -> u64 {
    let Some(v) = View::new(d) else { return 0 };
    if v.state() == POSTING || slot > v.u64(layout::WATCH_UNTIL) {
        return 0;
    }
    v.u64(layout::WATCH_POOL).saturating_sub(v.u64(layout::FLAG_PAID))
}

/// One reading offered to [`flag`], checked by the caller against the source's terms for the
/// entry's crate and version (`pqtlsn_registry_sentry::reading_of`, `advisory_of`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Evidence {
    pub request: [u8; 32],
    pub seat: [u8; 32],
    /// What the seat counts as under the attestation's lists (`Accept::seat`): its address if
    /// listed, its machine's PPID hash if attested. A flag counts each once.
    pub counts_as: [u8; 32],
    pub requester: [u8; 32],
    /// The server's `Date`.
    pub date: u64,
    pub slot: u64,
    /// The reading shows it: yanked, or an advisory listed.
    pub listed: bool,
    /// The first advisory id ([`ADVISORY`] only).
    pub id: [u8; MAX_ADVISORY_ID],
    pub id_len: u8,
}

/// What one [`flag`] did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Flagged {
    /// The flag account was written for the first time.
    pub created: bool,
    /// The flag reached `quorum` seats with this reading.
    pub confirmed: bool,
    /// Paid to each of `payees` (0: nothing paid).
    pub pay_each: u64,
    pub payees: [[u8; 32]; layout::MAX_QUORUM],
    pub n_payees: usize,
}

/// `Flag` at `slot`: `ev` (a reading of `kind` of entry `index`) into flag account bytes `f`
/// (zero if new, [`layout::flag::len`]`(quorum)` bytes at its address with `bump`, the address of
/// the attestation's created slot), and attestation `d`'s counts. An existing flag must be this
/// attestation's as made: its address, its created slot ([`layout::flag::ATTESTATION_SLOT`]), the
/// entry and the kind.
/// * A positive reading from an accepted seat (and prover: the caller checked both against the
///   attestation's lists) whose [`Evidence::counts_as`] is not counted yet is kept as that seat's
///   evidence; at `quorum` seats the
///   flag is CONFIRMED, and if the attestation is sealed, the watch has not
///   ended and the pool holds `quorum x flag_bounty`, each counted reading's requester is owed
///   `flag_bounty` (once per flag: confirmation happens once).
/// * Any reading dated after the latest becomes the latest, positive or negative: a yank undone
///   or an advisory withdrawn is recorded, the evidence stays.
/// * A negative reading needs a flag to note; a reading that changes nothing is refused.
#[allow(clippy::too_many_arguments)]
pub fn flag(d: &mut [u8], f: &mut [u8], attestation: &[u8; 32], index: usize, kind: u8, bump: u8, ev: &Evidence, slot: u64) -> Result<Flagged, u32> {
    use layout::flag as F;
    let v = View::new(d).ok_or(refuse::ACCOUNT)?;
    if kind != YANKED && kind != ADVISORY {
        return Err(refuse::KIND);
    }
    let quorum = v.quorum();
    if f.len() != F::len(usize::from(quorum)) {
        return Err(refuse::ACCOUNT);
    }
    v.entry(index).ok_or(refuse::INDEX)?;
    let created = f[..8] == [0; 8];
    if created {
        if !ev.listed {
            return Err(refuse::NOTHING_NEW);
        }
        if f.iter().any(|&b| b != 0) {
            return Err(refuse::ACCOUNT);
        }
        put(f, 0, &F::MAGIC);
        put(f, F::ATTESTATION, attestation);
        put(f, F::INDEX, &(index as u16).to_le_bytes());
        f[F::KIND] = kind;
        f[F::BUMP] = bump;
        put(f, F::ATTESTATION_SLOT, &v.u64(layout::CREATED_SLOT).to_le_bytes());
        put(f, F::CREATED_SLOT, &slot.to_le_bytes());
    } else if f[..8] != F::MAGIC
        || f[F::ATTESTATION..F::ATTESTATION + 32] != *attestation
        || u64_at(f, F::ATTESTATION_SLOT) != v.u64(layout::CREATED_SLOT)
        || usize::from(u16_at(f, F::INDEX)) != index
        || f[F::KIND] != kind
    {
        return Err(refuse::ACCOUNT);
    }
    let n = usize::from(f[F::N_COUNTED]).min(usize::from(quorum));
    let seen = (0..n).any(|j| f[F::EVIDENCE + j * F::EV_LEN + 112..F::EVIDENCE + j * F::EV_LEN + 144] == ev.counts_as);
    let counts = ev.listed && !seen && n < usize::from(quorum);
    let newer = ev.date > u64_at(f, F::LATEST_DATE);
    if !counts && !newer {
        return Err(refuse::NOTHING_NEW);
    }
    let mut out = Flagged { created, confirmed: false, pay_each: 0, payees: [[0; 32]; layout::MAX_QUORUM], n_payees: 0 };
    if counts {
        if n == 0 && kind == ADVISORY {
            let m = usize::from(ev.id_len).min(MAX_ADVISORY_ID);
            put(f, F::ID, &ev.id[..m]);
            f[F::ID_LEN] = m as u8;
        }
        let at = F::EVIDENCE + n * F::EV_LEN;
        put(f, at, &ev.seat);
        put(f, at + 32, &ev.request);
        put(f, at + 64, &ev.requester);
        put(f, at + 96, &ev.date.to_le_bytes());
        put(f, at + 104, &ev.slot.to_le_bytes());
        put(f, at + 112, &ev.counts_as);
        let n = n + 1;
        f[F::N_COUNTED] = n as u8;
        if f[F::STATE] == PENDING && n >= usize::from(quorum) {
            f[F::STATE] = CONFIRMED;
            put(f, F::CONFIRMED_SLOT, &slot.to_le_bytes());
            out.confirmed = true;
            let (pool, paid, bounty) = (v.u64(layout::WATCH_POOL), v.u64(layout::FLAG_PAID), v.u64(layout::FLAG_BOUNTY));
            let total = bounty.checked_mul(u64::from(quorum)).ok_or(refuse::TERMS)?;
            let sealed = v.state() != POSTING;
            if sealed && bounty > 0 && slot <= v.u64(layout::WATCH_UNTIL) && paid.checked_add(total).is_some_and(|t| t <= pool) {
                out.pay_each = bounty;
                for j in 0..n {
                    let r = F::EVIDENCE + j * F::EV_LEN + 64;
                    out.payees[j] = f[r..r + 32].try_into().map_err(|_| refuse::ACCOUNT)?;
                }
                out.n_payees = n;
                put(f, F::PAID, &total.to_le_bytes());
                put(d, layout::FLAG_PAID, &(paid + total).to_le_bytes());
            }
            let n = u32_at(d, layout::N_CONFIRMED).saturating_add(1);
            put(d, layout::N_CONFIRMED, &n.to_le_bytes());
        }
    }
    if newer {
        put(f, F::LATEST_DATE, &ev.date.to_le_bytes());
        put(f, F::LATEST_SLOT, &ev.slot.to_le_bytes());
        put(f, F::LATEST_REQUEST, &ev.request);
        put(f, F::LATEST_SEAT, &ev.seat);
        f[F::LATEST_LISTED] = u8::from(ev.listed);
    }
    if created {
        let n = u32_at(d, layout::N_FLAGS).saturating_add(1);
        put(d, layout::N_FLAGS, &n.to_le_bytes());
    }
    Ok(out)
}

/// `Sweep`: an OSV batch reading dated `date` of entries `first .. first + n` of attestation `d`
/// (the caller checked it is one, under the OSV sentry's keys and the attestation's lists), `listed(i)`
/// whether it names an advisory for entry `first + i`. Each covered entry whose recorded reading is
/// older takes this one's date and answer: a version OSV lists nothing for is recorded as such, dated.
/// How many entries changed; refused if none did.
pub fn sweep(d: &mut [u8], first: usize, n: usize, date: u64, listed: &dyn Fn(usize) -> Result<bool, u32>) -> Result<usize, u32> {
    use layout::entry as E;
    let v = View::new(d).ok_or(refuse::ACCOUNT)?;
    let _ = v.names(first, n).ok_or(refuse::INDEX)?;
    let stride = v.entry_len();
    let mut changed = 0;
    for i in 0..n {
        let at = layout::HEAD_LEN + (first + i) * stride;
        if u64_at(d, at + E::ADVISORY_DATE) >= date {
            continue;
        }
        put(d, at + E::ADVISORY_DATE, &date.to_le_bytes());
        d[at + E::ADVISORY] = if listed(i)? { ADV_LISTED } else { ADV_NONE };
        changed += 1;
    }
    if changed == 0 {
        return Err(refuse::NOTHING_NEW);
    }
    Ok(changed)
}

/// A flag as stored.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FlagView<'a>(pub &'a [u8]);

impl<'a> FlagView<'a> {
    /// `None` unless `f` is a flag of a quorum from 1 to [`layout::MAX_QUORUM`] (its length says).
    #[must_use]
    pub fn new(f: &'a [u8]) -> Option<Self> {
        let q = f.len().checked_sub(layout::flag::EVIDENCE)? / layout::flag::EV_LEN;
        (f[..8.min(f.len())] == layout::flag::MAGIC && (1..=layout::MAX_QUORUM).contains(&q) && f.len() == layout::flag::len(q)).then_some(Self(f))
    }
    #[must_use]
    pub fn attestation(&self) -> [u8; 32] {
        self.0[layout::flag::ATTESTATION..layout::flag::ATTESTATION + 32].try_into().unwrap_or([0; 32])
    }
    /// The created slot of the attestation it is a flag of ([`layout::flag::ATTESTATION_SLOT`]).
    #[must_use]
    pub fn attestation_slot(&self) -> u64 {
        u64_at(self.0, layout::flag::ATTESTATION_SLOT)
    }
    #[must_use]
    pub fn index(&self) -> usize {
        usize::from(u16_at(self.0, layout::flag::INDEX))
    }
    #[must_use]
    pub fn kind(&self) -> u8 {
        self.0[layout::flag::KIND]
    }
    #[must_use]
    pub fn confirmed(&self) -> bool {
        self.0[layout::flag::STATE] == CONFIRMED
    }
    /// How many seats gave a reading showing it.
    #[must_use]
    pub fn n_counted(&self) -> usize {
        usize::from(self.0[layout::flag::N_COUNTED]).min((self.0.len() - layout::flag::EVIDENCE) / layout::flag::EV_LEN)
    }
    #[must_use]
    pub fn id(&self) -> &'a [u8] {
        let n = usize::from(self.0[layout::flag::ID_LEN]).min(MAX_ADVISORY_ID);
        &self.0[layout::flag::ID..layout::flag::ID + n]
    }
    #[must_use]
    pub fn u64(&self, at: usize) -> u64 {
        u64_at(self.0, at)
    }
    #[must_use]
    pub fn a32(&self, at: usize) -> [u8; 32] {
        self.0[at..at + 32].try_into().unwrap_or([0; 32])
    }
    #[must_use]
    pub fn latest_listed(&self) -> bool {
        self.0[layout::flag::LATEST_LISTED] != 0
    }
    /// The `k`th seat's evidence, in the order they were counted: (seat, request, requester,
    /// date, slot, what the seat counted as).
    #[must_use]
    pub fn evidence(&self, k: usize) -> Option<Evidenced> {
        if k >= self.n_counted() {
            return None;
        }
        let at = layout::flag::EVIDENCE + k * layout::flag::EV_LEN;
        Some(Evidenced {
            seat: self.a32(at),
            request: self.a32(at + 32),
            requester: self.a32(at + 64),
            date: self.u64(at + 96),
            slot: self.u64(at + 104),
            counts_as: self.a32(at + 112),
        })
    }
    /// Whether a seat counting as `counts_as` (`Accept::seat`: a listed seat's address, an
    /// attested seat's machine) gave a reading showing it.
    #[must_use]
    pub fn counted(&self, counts_as: &[u8; 32]) -> bool {
        (0..self.n_counted()).filter_map(|k| self.evidence(k)).any(|e| e.counts_as == *counts_as)
    }
}

/// One seat's evidence of a flag ([`FlagView::evidence`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Evidenced {
    pub seat: [u8; 32],
    pub request: [u8; 32],
    pub requester: [u8; 32],
    pub date: u64,
    pub slot: u64,
    pub counts_as: [u8; 32],
}

#[cfg(target_os = "solana")]
mod program;

#[cfg(test)]
mod tests;
