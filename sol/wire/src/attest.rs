//! Attested seats (Intel TDX), an option a consumer may choose: the accounts and instructions by
//! which the program checks a seat's TDX quote, [`attested_answer`], a consumer's check that the
//! seat which released a request's answer holds a key that measured code made inside a TD, and
//! [`attested_seat`], the check of a seat that is attested now, for whoever chooses one.
//!
//! The quote check itself is `pqtlsn-attest` (`verify::check`), run by the program and by readers
//! off-chain alike. Here are only the byte layouts the program, its client and consumers share.
//!
//! * Intel's collateral is posted by anyone, with nobody's permission: every byte of it is signed
//!   by Intel and checked on-chain, and an item already held is replaced only by a strictly newer
//!   one ([`POST_TDX_CA`], [`POST_TDX_CRL`], [`POST_TDX_TCB_INFO`], [`POST_TDX_QE_IDENTITY`]).
//! * A seat's owner registers its quote ([`REGISTER_ATTESTED_SEAT`]). The quote binds a recent
//!   slot hash, so it was made within minutes of the registration. The program checks it against
//!   the held collateral and writes the seat's [`attestation`] account, which counts for
//!   `pqtlsn_attest::ATTESTATION_PERIOD_S` (two days): the seat registers a fresh quote before
//!   then, or no commitment takes its endorsement until it does (`account::seat::ATTESTED_UNTIL`).
//! * A consumer reads the request's answer (`account::answer`, which names the seat) and that
//!   seat's attestation account, and calls [`attested_answer`]. Then it decides: a measurement it
//!   accepts, a TCB date and evaluation number at least those it requires, perhaps
//!   `status == STATUS_UP_TO_DATE`, no advisory it refuses, perhaps one platform. The verdict on
//!   an answer is fixed when its commitment lands (the seat's key never rotates, and `Commit` takes
//!   its endorsement only while the registration counts; the release that follows reveals a token
//!   under that endorsement and signs nothing): nothing the seat's owner does afterwards, and no
//!   passing of time, changes it.
//!
//! What an attested seat does not give (Intel and the cloud's firmware are trusted, physical
//! attacks break it, the attestation signatures are classical, the host controls the network and
//! clock) is in `docs/DESIGN.md`, "Attested seats".

/// `[payer s w, ca w, system, instructions]` an Intel intermediate CA certificate (DER), checked
/// under the Intel SGX Root CA the program pins: PCK Platform CA, PCK Processor CA or TCB Signing.
/// It is kept at [`ca_address`]'s seeds, once.
pub const POST_TDX_CA: u8 = 37;
/// `[payer s w, crl w, issuer, system, instructions]` a CRL (DER) of the Intel root (`issuer` is
/// then the instructions sysvar again, a placeholder) or of a held PCK CA (`issuer` its CA
/// account), checked under its issuer and current. It replaces a held CRL of that issuer only if
/// its thisUpdate is later.
pub const POST_TDX_CRL: u8 = 38;
/// `[payer s w, tcb w, tcb_signing_ca, root_crl, system, instructions]` `fmspc (6) ‖ signature (64) ‖ JSON`:
/// Intel's TDX TCB info of one FMSPC (the signed `tcbInfo` body), checked under a held TCB Signing
/// CA that the root CRL does not revoke, and current. It replaces a held one only if
/// strictly newer, with an evaluation number not lower (or if the held one's signer has since
/// been revoked or has expired). The FMSPC up front names its account and must be the document's.
/// The signer's certificate record is kept beside the document, and every registration checks it
/// against the root CRL again.
pub const POST_TDX_TCB_INFO: u8 = 39;
/// `[payer s w, qe w, tcb_signing_ca, root_crl, system, instructions]` `signature (64) ‖ JSON`:
/// Intel's TD QE identity, under the same rules.
pub const POST_TDX_QE_IDENTITY: u8 = 40;
/// `[owner s w, seat w, attestation w, pck_ca, root_crl, pck_crl, tcb_info, qe_identity,
/// slot_hashes, system, instructions]` [`register`] data. The seat's owner registers a TDX quote
/// whose `REPORTDATA` binds the seat's Jorts key, the seat's genesis, this program, the seat's
/// link key and the hash of a slot the `SlotHashes` sysvar still holds (so the quote is at most
/// about 3.4 minutes old). The quote's three P-256 signatures are verified by the secp256r1
/// precompile instruction earlier in the same transaction, which must name exactly the bytes the
/// check needs (see `pqtlsn-attest`'s `precompile`).
///
/// The first registration is the owner's (the first account), and only of a seat that never
/// rotated and of which no `Commit` took an endorsement (no leaf of `account::seat::LEAVES` set):
/// it makes the seat's [`attestation`] record and sets the seat's
/// `account::seat::ATTESTED_UNTIL`. What the record says of the TD (the key, the measurement and
/// its version, the link key, the root, the platform, the PPID hash, `MROWNER`) is fixed then,
/// for everyone: any TD can quote a seat's public key, and neither a stranger's quote nor the
/// owner's own may make the record name another.
///
/// The same instruction renews a registration, with a fresh quote of the same TD, signed by
/// anyone: a seat renews itself with a key that holds no authority, and its owner's key stays
/// offline. A renewal moves the validity window and the appraisal, and the appraisal only to one
/// no worse (a status no higher, a TCB date and an evaluation number no lower): a TD whose
/// platform Intel now rates worse does not renew, and a new seat is registered for it. Only the
/// owner's renewal may change the endpoint hint.
pub const REGISTER_ATTESTED_SEAT: u8 = 41;
/// `[poster s w, buffer w, system]` `hash (32) ‖ len (u32) ‖ offset (u32) ‖ bytes`: the poster
/// writes `bytes` at `offset` of a buffer holding an Intel-signed document of `len` bytes whose
/// SHA-256 is `hash`, created by the first write at [`BUFFER_SEED`]`‖poster‖hash` (rent paid by
/// the poster). For a document too large for one transaction (Intel's TDX TCB info is 5.5 KB as
/// of 2026-12): the secp256r1 precompile must see the message in its own transaction, so a
/// buffered document's signature is verified in software ([`TDX_BUFFER_POST`]).
pub const TDX_BUFFER_WRITE: u8 = 44;
/// `[poster s w, buffer w, held w, …]` `kind (u8) ‖ fmspc (6, TCB info only) ‖ signature (64, TCB
/// info and QE identity only; a CRL's is in its DER) ‖ w (32)`: the poster posts its complete
/// buffer (its SHA-256 the one it was created for) as the item [`buffer`]`::KIND_*` names, `w`
/// being the signature's `s⁻¹ mod n`. The signature is verified in software (P-256 over
/// `sol_sha256`, `pqtlsn_attest::ladder`), which takes about 10M compute units: each call runs as
/// much of it as its budget allows and keeps the state in the buffer, so the poster sends the same
/// instruction until the buffer is gone (about 9 transactions). The call that finishes it runs the
/// same checks as [`POST_TDX_CRL`], [`POST_TDX_TCB_INFO`] or [`POST_TDX_QE_IDENTITY`], writing the
/// same held account, and closes the buffer, its rent back to the poster. The accounts after
/// `held` are those instructions', without the instructions sysvar: a root CRL `[system]`, a PCK
/// CA's CRL `[issuer_ca, system]`, TCB info and QE identity `[tcb_signing_ca, root_crl, system]`.
pub const TDX_BUFFER_POST: u8 = 45;
/// `[poster s w, buffer w]`: the poster closes a buffer it will not post; its rent back.
pub const TDX_BUFFER_CLOSE: u8 = 46;

pub const CA_SEED: &[u8] = b"tdx-ca";
pub const CRL_SEED: &[u8] = b"tdx-crl";
pub const TCB_SEED: &[u8] = b"tdx-tcb";
pub const QE_SEED: &[u8] = b"tdx-qe";
pub const ATTEST_SEED: &[u8] = b"attest";
pub const BUFFER_SEED: &[u8] = b"tdx-buf";
/// The root CRL's issuer seed (the PCK CAs' CRLs use their CA account's address).
pub const ROOT_ISSUER: [u8; 32] = [0; 32];

/// The secp256r1 precompile's program id (`Secp256r1SigVerify1111111111111111111111111`).
pub const SECP256R1_PROGRAM: [u8; 32] = [
    0x06, 0x92, 0x0d, 0xec, 0x2f, 0xea, 0x71, 0xb5, 0xb7, 0x23, 0x81, 0x4d, 0x74, 0x2d, 0xa9, 0x03, 0x1c, 0x83, 0xe7, 0x5f, 0xdb, 0x79, 0x5d, 0x56,
    0x8e, 0x75, 0x47, 0x80, 0x20, 0x00, 0x00, 0x00,
];

/// A held Intel CA, PDA `[CA_SEED, SHA-256(key)]`: magic, then `pqtlsn-attest`'s `ca_record`.
pub mod ca {
    pub const MAGIC: [u8; 8] = *b"PQSLTCA1";
    pub const RECORD: usize = 8;
    pub const RECORD_LEN: usize = 102;
    pub const LEN: usize = RECORD + RECORD_LEN;
}

/// A held CRL, PDA `[CRL_SEED, issuer]`: magic, the issuer seed ([`super::ROOT_ISSUER`] or the
/// CA account's address), DER length (u16), DER.
pub mod crl {
    pub const MAGIC: [u8; 8] = *b"PQSLCRL1";
    pub const ISSUER: usize = 8;
    pub const DER_LEN: usize = 40;
    pub const DER: usize = 42;
    /// The largest CRL held: a PCK CA's is about 2.7 KB today, and a transaction carries at most
    /// 4,096 bytes.
    pub const MAX_DER: usize = 3800;
    pub const LEN: usize = DER + MAX_DER;
}

/// A buffered Intel-signed document ([`TDX_BUFFER_WRITE`]), PDA `[BUFFER_SEED, poster, hash]`:
/// magic, poster, the SHA-256 the document must have, its length (u32), the state of the software
/// P-256 verification of its signature (`pqtlsn_attest::ladder`, run by [`TDX_BUFFER_POST`] over
/// several transactions), the document.
pub mod buffer {
    pub const MAGIC: [u8; 8] = *b"PQSLTBF1";
    pub const POSTER: usize = 8; // 32
    pub const HASH: usize = 40; // 32
    pub const LEN: usize = 72; // u32
    /// `pqtlsn_attest::ladder::STATE_LEN` bytes.
    pub const LADDER: usize = 76;
    pub const LADDER_LEN: usize = 483;
    pub const BODY: usize = LADDER + LADDER_LEN;
    /// The largest buffered document: an account a program creates is at most 10,240 bytes.
    pub const MAX_BODY: usize = 10_240 - BODY;
    /// What [`super::TDX_BUFFER_POST`] posts a buffer as.
    pub const KIND_ROOT_CRL: u8 = 1;
    pub const KIND_PCK_CRL: u8 = 2;
    pub const KIND_TCB_INFO: u8 = 3;
    pub const KIND_QE_IDENTITY: u8 = 4;
}

/// A held TCB info, PDA `[TCB_SEED, fmspc (6)]`: magic, the `ca_record` of the TCB Signing
/// certificate it was verified under, then `pqtlsn-attest`'s `tcb_info` layout.
pub mod tcb {
    pub const MAGIC: [u8; 8] = *b"PQSLTCB2";
    pub const SIGNER: usize = 8; // ca::RECORD_LEN
    pub const BODY: usize = SIGNER + super::ca::RECORD_LEN;
}

/// The held TD QE identity, PDA `[QE_SEED]`: magic, its signer's `ca_record`, then
/// `pqtlsn-attest`'s `qe_identity` layout.
pub mod qe {
    pub const MAGIC: [u8; 8] = *b"PQSLQEI2";
    pub const SIGNER: usize = 8;
    pub const BODY: usize = SIGNER + super::ca::RECORD_LEN;
}

/// The `SlotHashes` sysvar (`SysvarS1otHashes111111111111111111111111111`): a count (u64), then
/// `(slot u64, hash 32)` for the most recent 512 slots, newest first.
pub const SLOT_HASHES: [u8; 32] =
    [6, 167, 213, 23, 25, 47, 10, 175, 198, 242, 101, 227, 251, 119, 204, 122, 218, 130, 197, 41, 208, 190, 59, 19, 110, 45, 0, 85, 32, 0, 0, 0];

/// The hash of `slot` in the `SlotHashes` sysvar's data, if it holds that slot.
#[must_use]
pub fn slot_hash(slot_hashes: &[u8], slot: u64) -> Option<&[u8; 32]> {
    let n = usize::try_from(u64::from_le_bytes(slot_hashes.get(..8)?.try_into().ok()?)).ok()?;
    let entries = slot_hashes.get(8..8usize.checked_add(n.checked_mul(40)?)?)?;
    let slot_at = |i: usize| u64::from_le_bytes(entries[40 * i..40 * i + 8].try_into().expect("8"));
    // Newest first: binary search over descending slots.
    let (mut lo, mut hi) = (0, n);
    while lo < hi {
        let mid = lo + (hi - lo) / 2;
        match slot_at(mid).cmp(&slot) {
            core::cmp::Ordering::Equal => return entries[40 * mid + 8..40 * mid + 40].try_into().ok(),
            core::cmp::Ordering::Greater => lo = mid + 1,
            core::cmp::Ordering::Less => hi = mid,
        }
    }
    None
}

/// The newest `(slot, hash)` of the `SlotHashes` sysvar's data: what a seat binds in a quote.
#[must_use]
pub fn newest_slot_hash(slot_hashes: &[u8]) -> Option<(u64, [u8; 32])> {
    if u64::from_le_bytes(slot_hashes.get(..8)?.try_into().ok()?) == 0 {
        return None;
    }
    Some((u64::from_le_bytes(slot_hashes.get(8..16)?.try_into().ok()?), slot_hashes.get(16..48)?.try_into().ok()?))
}

/// A seat's attestation, PDA `[ATTEST_SEED, seat]`: what the program found when it last checked
/// a quote of the seat, and until when that counts. Made at the seat's first registration and
/// never closed, so it is still there for the answers of a seat that expired or closed since.
/// Which TD it names never changes (`REGISTER_ATTESTED_SEAT`).
pub mod attestation {
    /// A record under the rules [`super::attested_answer`] rests on.
    pub const MAGIC: [u8; 8] = *b"PQSLATT3";
    pub const SEAT: usize = 8; // 32
    /// [`super::PLATFORM_TDX`].
    pub const PLATFORM: usize = 40; // u8
    /// The format of the evidence the program checked (`pqtlsn_attest::EVIDENCE_TDX_ECDSA_P256`),
    /// and the signature algorithm of the chain that vouches for it
    /// (`pqtlsn_attest::ALG_ECDSA_P256_SHA256`, classical). A later evidence format (Intel has
    /// said TDX gets ML-DSA attestation on later hardware only) takes new numbers here and may
    /// use [`RESERVED`]; no field of this layout moves.
    pub const EVIDENCE: usize = 41; // u8
    pub const ALGORITHM: usize = 42; // u8
    /// Intel's converged TCB status (`pqtlsn_attest::STATUS_*`): 0 UpToDate, 1 SWHardeningNeeded.
    pub const STATUS: usize = 43; // u8
    /// The version of [`MEASUREMENT`]'s definition (`pqtlsn_attest::binding::MEASUREMENT_VERSION`).
    pub const MEASUREMENT_VERSION: usize = 44; // u8
    /// Which Intel CA issued the platform's PCK certificate: 1 Platform, 2 Processor.
    pub const PCK_CA: usize = 45; // u8
    /// The PCK certificate's SGX type and configuration flags (`pqtlsn_attest::x509::FLAG_*`: 1 a
    /// dynamic platform, 2 cached keys, 4 SMT on, 0x80 the certificate states them at all).
    pub const SGX_TYPE: usize = 46; // u8
    pub const PLATFORM_FLAGS: usize = 47; // u8
    /// The Jorts key (seed ‖ root) the quote bound: the seat's key, which an attested seat keeps
    /// for good, so the key that signed every endorsement a `Commit` took of the seat.
    pub const PK: usize = 48; // 40
    /// `pqtlsn_attest::binding::measurement`: firmware, machine shape, seat image and the launch
    /// settings the host chose, together.
    pub const MEASUREMENT: usize = 88; // 32
    /// Keccak-256 of the seat's ML-DSA-87 link key, which the quote bound: a prover checks the key
    /// its link presents against this.
    pub const LINK_KEY_HASH: usize = 120; // 32
    /// SHA-256 of the root key the quote's chain ended at: [`super::INTEL_ROOT`] for a program
    /// that pins Intel's SGX Root CA, [`super::TEST_ROOT`] for a `attest-test-root` build. A
    /// consumer names the root it accepts ([`super::attested_answer`]), so a record a test root
    /// verified is never read as Intel's.
    pub const ROOT: usize = 152; // 32
    /// The earliest tcbDate of the matched platform, module and QE levels (Unix seconds).
    pub const TCB_DATE: usize = 184; // i64
    /// The smaller tcbEvaluationDataNumber of the TCB info and QE identity used. Intel serves two
    /// sets, `standard` (a year behind) and `early`; the program keeps whichever of the posted
    /// ones has the higher number.
    pub const TCB_EVAL: usize = 192; // u32
    /// How many of [`ADVISORIES`] are set; [`ADVISORIES_INCOMPLETE`] if more apply than are
    /// listed or one is not an `INTEL-SA` number.
    pub const N_ADVISORIES: usize = 196; // u8
    pub const ADVISORIES_INCOMPLETE: u8 = 0x80;
    pub const BUMP: usize = 197; // u8
    /// Slot and Unix time of the registration, and the Unix time after which it no longer counts
    /// (`UNIX + pqtlsn_attest::ATTESTATION_PERIOD_S`).
    pub const SLOT: usize = 200; // u64
    pub const UNIX: usize = 208; // i64
    pub const VALID_UNTIL: usize = 216; // i64
    /// The slot whose hash the quote bound: the quote was made after it.
    pub const QUOTE_SLOT: usize = 224; // u64
    /// The oldest issue date of the collateral the quote was checked against (TCB info, QE
    /// identity, PCK CRL): Intel's verdict as of then.
    pub const COLLATERAL_ISSUED: usize = 232; // i64
    /// SHA-256 of the quote's signed bytes (header and TD report): fetch the quote, compare.
    pub const QUOTE_DIGEST: usize = 240; // 32
    /// The platform's family, model, stepping and platform type, and the SHA-256 of its PPID
    /// (one per platform, from the PCK certificate Intel issued for it): where the seat runs, for
    /// a consumer that pins it. The PPID hash is the platform pin.
    pub const FMSPC: usize = 272; // 6
    pub const PPID_HASH: usize = 280; // 32
    /// The TD report's `MROWNER`, which the host sets (Google Cloud sets one per instance) and
    /// the measurement leaves out: a label the host chose, authentic as reported, never proof of
    /// one instance (a host can launch another TD with the same value).
    pub const MROWNER: usize = 312; // 48
    /// The advisories Intel lists on the matched TCB levels: `n` for `INTEL-SA-n`, u16 each.
    pub const ADVISORIES: usize = 360; // 16 × u16
    pub const MAX_ADVISORIES: usize = 16;
    /// A `host:port` hint the owner sets, zero-padded. Not attested: whoever answers there proves
    /// itself with the link key [`LINK_KEY_HASH`] names.
    pub const ENDPOINT: usize = 392; // 64
    /// Zero.
    pub const RESERVED: usize = 456; // 56
    pub const LEN: usize = 512;
}

pub const PLATFORM_TDX: u8 = 1;

/// The version of the measurement's definition a record holds today
/// ([`attestation::MEASUREMENT_VERSION`]; `pqtlsn_attest::binding::MEASUREMENT_VERSION`, tied by a
/// test): a consumer's list of accepted measurements is a list of this version's.
pub const MEASUREMENT_VERSION: u8 = 2;
/// [`attestation::ALGORITHM`] of a record whose chain is ECDSA P-256 with SHA-256
/// (`pqtlsn_attest::ALG_ECDSA_P256_SHA256`): classical, the only one today.
pub const ALG_ECDSA_P256_SHA256: u8 = 1;

/// SHA-256 of Intel's SGX Root CA key (`pqtlsn_attest::INTEL_SGX_ROOT_CA_KEY`, x ‖ y): the root a
/// consumer of real TDX seats accepts.
pub const INTEL_ROOT: [u8; 32] = [
    0x08, 0xcb, 0x53, 0x97, 0xa6, 0x28, 0x1b, 0xba, 0xcc, 0x9c, 0x42, 0x32, 0x85, 0x9b, 0x84, 0x0f, 0x56, 0x86, 0x8e, 0xd5, 0x92, 0xd6, 0x8c, 0x6e,
    0xae, 0x4c, 0xe2, 0x2c, 0xe2, 0x3e, 0xa3, 0x41,
];

/// SHA-256 of the test PKI's root key (`pqtlsn_attest::TEST_ROOT_KEY`): what a program built with
/// `attest-test-root` records. A seat under it proves the plumbing, not a TEE: nothing Intel signs
/// chains to it, and its private key is in this repository.
pub const TEST_ROOT: [u8; 32] = [
    0x61, 0xa4, 0x66, 0x6d, 0x8b, 0x3c, 0x14, 0x9c, 0xb5, 0xbd, 0xaf, 0x96, 0xce, 0xb7, 0xe9, 0x0b, 0x34, 0xd8, 0xa7, 0x44, 0xf4, 0x99, 0x82, 0xda,
    0x4a, 0xee, 0x1e, 0x20, 0x04, 0x28, 0xe4, 0xe3,
];

/// [`REGISTER_ATTESTED_SEAT`] data after the tag: the evidence format (u8), then what that format
/// carries. For `pqtlsn_attest::EVIDENCE_TDX_ECDSA_P256` (1), the only one: link key hash (32),
/// endpoint (64), the slot whose hash the quote binds (u64), PCK leaf length (u16), the PCK leaf
/// certificate (DER), then the compact quote (`pqtlsn-attest`'s `Quote::write_compact`). The
/// program refuses a format it does not know, so a later one is added without touching this one.
pub mod register {
    pub const FORMAT: usize = 0;
    pub const LINK_KEY_HASH: usize = 1;
    pub const ENDPOINT: usize = 33;
    pub const SLOT: usize = 97;
    pub const PCK_LEN: usize = 105;
    pub const PCK: usize = 107;
}

/// The parts of a TDX registration.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RegisterParts<'a> {
    pub link_key_hash: &'a [u8; 32],
    pub endpoint: &'a [u8; 64],
    pub slot: u64,
    pub pck: &'a [u8],
    pub compact_quote: &'a [u8],
}

/// The parts of [`REGISTER_ATTESTED_SEAT`] data whose format byte is TDX's (the caller has read
/// `d[register::FORMAT]`).
#[must_use]
pub fn register_parts(d: &[u8]) -> Option<RegisterParts<'_>> {
    let n = usize::from(u16::from_le_bytes(d.get(register::PCK_LEN..register::PCK)?.try_into().ok()?));
    Some(RegisterParts {
        link_key_hash: d[register::LINK_KEY_HASH..register::ENDPOINT].try_into().ok()?,
        endpoint: d[register::ENDPOINT..register::SLOT].try_into().ok()?,
        slot: u64::from_le_bytes(d[register::SLOT..register::PCK_LEN].try_into().ok()?),
        pck: d.get(register::PCK..register::PCK + n)?,
        compact_quote: &d[register::PCK + n..],
    })
}

/// What an attestation record says: the facts a consumer applies its policy to
/// ([`attested_answer`], [`attested_seat`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Attested<'a> {
    pub platform: u8,
    /// The evidence format and the signature algorithm of its chain ([`attestation::EVIDENCE`]).
    pub evidence: u8,
    pub algorithm: u8,
    pub status: u8,
    pub measurement_version: u8,
    pub measurement: &'a [u8; 32],
    pub link_key_hash: &'a [u8; 32],
    pub tcb_date: i64,
    pub tcb_eval: u32,
    /// The advisories Intel lists for the platform's TCB (`n` for `INTEL-SA-n`), and whether more
    /// apply than are listed here.
    pub advisories: &'a [u8],
    pub advisories_incomplete: bool,
    /// The seat's last registration: its slot and time, the time it stops counting, the slot the
    /// quote was made after, and the oldest issue date of the collateral it was checked against.
    pub slot: u64,
    pub unix: i64,
    pub valid_until: i64,
    pub quote_slot: u64,
    pub collateral_issued: i64,
    /// Where it runs: Intel's platform family, the hash of the platform's PPID, the PCK CA, the
    /// PCK certificate's flags, and the host-set `MROWNER`.
    pub fmspc: &'a [u8; 6],
    pub ppid_hash: &'a [u8; 32],
    pub pck_ca: u8,
    pub sgx_type: u8,
    pub platform_flags: u8,
    pub mrowner: &'a [u8; 48],
}

impl Attested<'_> {
    /// The advisory numbers (`n` of `INTEL-SA-n`).
    pub fn advisory_ids(&self) -> impl Iterator<Item = u16> + '_ {
        self.advisories.chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]]))
    }
}

/// The facts of the attestation record `a`, if it is one ([`attestation::MAGIC`],
/// [`attestation::LEN`]) verified under `root`.
fn facts<'a>(a: &'a [u8], root: &[u8; 32]) -> Option<Attested<'a>> {
    use attestation as at;
    if a.get(..8)? != at::MAGIC || a.len() != at::LEN || a[at::ROOT..at::ROOT + 32] != *root {
        return None;
    }
    let r8 = |at: usize| -> Option<[u8; 8]> { a.get(at..at + 8)?.try_into().ok() };
    let n = usize::from(a[at::N_ADVISORIES] & !at::ADVISORIES_INCOMPLETE).min(at::MAX_ADVISORIES);
    Some(Attested {
        platform: a[at::PLATFORM],
        evidence: a[at::EVIDENCE],
        algorithm: a[at::ALGORITHM],
        status: a[at::STATUS],
        measurement_version: a[at::MEASUREMENT_VERSION],
        measurement: a[at::MEASUREMENT..at::MEASUREMENT + 32].try_into().ok()?,
        link_key_hash: a[at::LINK_KEY_HASH..at::LINK_KEY_HASH + 32].try_into().ok()?,
        tcb_date: i64::from_le_bytes(r8(at::TCB_DATE)?),
        tcb_eval: u32::from_le_bytes(a[at::TCB_EVAL..at::TCB_EVAL + 4].try_into().ok()?),
        advisories: &a[at::ADVISORIES..at::ADVISORIES + 2 * n],
        advisories_incomplete: a[at::N_ADVISORIES] & at::ADVISORIES_INCOMPLETE != 0,
        slot: u64::from_le_bytes(r8(at::SLOT)?),
        unix: i64::from_le_bytes(r8(at::UNIX)?),
        valid_until: i64::from_le_bytes(r8(at::VALID_UNTIL)?),
        quote_slot: u64::from_le_bytes(r8(at::QUOTE_SLOT)?),
        collateral_issued: i64::from_le_bytes(r8(at::COLLATERAL_ISSUED)?),
        fmspc: a[at::FMSPC..at::FMSPC + 6].try_into().ok()?,
        ppid_hash: a[at::PPID_HASH..at::PPID_HASH + 32].try_into().ok()?,
        pck_ca: a[at::PCK_CA],
        sgx_type: a[at::SGX_TYPE],
        platform_flags: a[at::PLATFORM_FLAGS],
        mrowner: a[at::MROWNER..at::MROWNER + 48].try_into().ok()?,
    })
}

/// What the seat that released `request_data`'s answer is attested as, if it is: the facts of
/// its record `attestation_data`, verified under `root` ([`INTEL_ROOT`] for real TDX;
/// [`TEST_ROOT`] only in a test of the plumbing). For a consumer that takes an answer by what its
/// seat runs. The caller has checked that both accounts are owned by the program and that the
/// attestation account is at the address of `[ATTEST_SEED, seat]` for the request's seat
/// (`account::request::SEAT`, which [`crate::account::answer`] returns).
///
/// It reads no seat account and no clock: nothing that happens after a release (the seat's owner
/// expiring or closing it, its registration lapsing, its instance stopping) changes the verdict
/// on the answer, and an answer accepted once is accepted for as long as its request is there.
/// That is sound because of what the program keeps for every record (`REGISTER_ATTESTED_SEAT`,
/// `RotateSeatRoot`, `Commit`; `account::seat::ATTESTED_UNTIL`):
///
/// * a record is made only for a seat that never rotated and of which no `Commit` took an
///   endorsement, so no commitment the seat endorsed is older than its record;
/// * from then on the seat never rotates, so every endorsement a `Commit` takes of it, the one
///   its release opens included, is signed by the key the record names ([`attestation::PK`]), the
///   key the quote bound;
/// * a `Commit` takes its endorsement only while a registration of it counts, so each endorsement
///   an answer rests on was taken at most `pqtlsn_attest::ATTESTATION_PERIOD_S` after a fresh
///   quote of the TD holding that key was checked against the collateral held then, and a seat
///   that can no longer register (a platform Intel rates worse than accepted) is committed with
///   no more. The release that follows signs nothing: it reveals the token whose lock that
///   endorsement signed, so the registration need not count again when it lands (a lapse inside
///   the release window, a host withholding renewals among them, then costs nobody the answer);
/// * which TD the record names never changes (key, measurement and its version, link key, root,
///   platform, PPID hash, `MROWNER`), for its owner either, and a renewal never makes its
///   appraisal worse (status, TCB date, evaluation number): what is read here of a past answer's
///   seat is what was registered, or a later and no worse appraisal of the same TD.
///
/// So the request need only have been released: released or concluded, which only its seat's
/// release brings about. The caller then decides by its own policy: `measurement` one it accepts
/// (of `measurement_version` it knows), `tcb_date` and `tcb_eval` at least what it requires,
/// `status` perhaps `0` (UpToDate) only, the advisories, the platform. That policy is also how a
/// consumer stops taking the answers of a platform it no longer trusts, old ones included (a
/// measurement dropped, a floor raised): no clock does that for it.
#[must_use]
pub fn attested_answer<'a>(request_data: &[u8], attestation_data: &'a [u8], root: &[u8; 32]) -> Option<Attested<'a>> {
    use crate::account::request as rq;
    if !rq::is_request(request_data) {
        return None;
    }
    if !matches!(request_data[rq::STATE], rq::RELEASED | rq::FULFILLED | rq::UNANSWERED | rq::NO_ANSWER | rq::FAULTED) {
        return None;
    }
    let a = facts(attestation_data, root)?;
    (attestation_data[attestation::SEAT..attestation::SEAT + 32] == request_data[rq::SEAT..rq::SEAT + 32]).then_some(a)
}

/// The attestation of `seat_address` as it counts NOW, for whoever chooses a seat to ask: the
/// facts of its record `attestation_data`, if that is the record of this seat and its key,
/// verified under `root`, still counts at Unix time `now` (a registration counts for two days,
/// [`attestation::VALID_UNTIL`]), and the seat (`seat_data`) is live at `slot` (not past its
/// expiry, not closed). The caller has checked that both accounts are owned by the program.
///
/// A seat that passes can land a release now; whether an answer it gave is attested is
/// [`attested_answer`]'s question, which no later state of the seat changes.
#[must_use]
pub fn attested_seat<'a>(
    seat_address: &[u8; 32],
    seat_data: &[u8],
    attestation_data: &'a [u8],
    slot: u64,
    now: i64,
    root: &[u8; 32],
) -> Option<Attested<'a>> {
    use crate::account::seat as st;
    use attestation as at;
    if seat_data.get(..8)? != st::MAGIC || seat_data.len() != st::LEN {
        return None;
    }
    let a = facts(attestation_data, root)?;
    if attestation_data[at::SEAT..at::SEAT + 32] != *seat_address || attestation_data[at::PK..at::PK + 40] != seat_data[st::PK_SEED..st::PK_SEED + 40]
    {
        return None;
    }
    if slot > u64::from_le_bytes(seat_data[st::EXPIRY..st::EXPIRY + 8].try_into().ok()?) {
        return None;
    }
    // Not yet registered by the caller's clock, or lapsed.
    (a.unix <= now && now <= a.valid_until).then_some(a)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::account::seat as st;

    #[test]
    fn attested_only_while_the_key_the_seat_and_the_registration_hold() {
        let seat_addr = [7u8; 32];
        let mut s = [0u8; st::LEN];
        s[..8].copy_from_slice(&st::MAGIC);
        s[st::PK_SEED..st::PK_SEED + 40].copy_from_slice(&[9u8; 40]);
        s[st::EXPIRY..st::EXPIRY + 8].copy_from_slice(&100u64.to_le_bytes());
        let mut a = [0u8; attestation::LEN];
        a[..8].copy_from_slice(&attestation::MAGIC);
        a[attestation::SEAT..attestation::SEAT + 32].copy_from_slice(&seat_addr);
        a[attestation::PK..attestation::PK + 40].copy_from_slice(&[9u8; 40]);
        a[attestation::MEASUREMENT] = 0xab;
        a[attestation::ROOT..attestation::ROOT + 32].copy_from_slice(&INTEL_ROOT);
        a[attestation::UNIX..attestation::UNIX + 8].copy_from_slice(&1_000i64.to_le_bytes());
        a[attestation::VALID_UNTIL..attestation::VALID_UNTIL + 8].copy_from_slice(&2_000i64.to_le_bytes());
        a[attestation::N_ADVISORIES] = 2 | attestation::ADVISORIES_INCOMPLETE;
        a[attestation::ADVISORIES..attestation::ADVISORIES + 4].copy_from_slice(&[0x20, 0x05, 0x21, 0x05]);
        let got = attested_seat(&seat_addr, &s, &a, 100, 1_500, &INTEL_ROOT).unwrap();
        assert_eq!(got.measurement[0], 0xab);
        assert!(got.advisory_ids().eq([1312u16, 1313]));
        assert!(got.advisories_incomplete);
        assert!(attested_seat(&seat_addr, &s, &a, 100, 2_000, &INTEL_ROOT).is_some(), "the last second");
        assert!(attested_seat(&seat_addr, &s, &a, 100, 2_001, &INTEL_ROOT).is_none(), "a registration lapses");
        assert!(attested_seat(&seat_addr, &s, &a, 100, 999, &INTEL_ROOT).is_none(), "registered in the caller's future");
        assert!(attested_seat(&seat_addr, &s, &a, 100, 1_500, &TEST_ROOT).is_none(), "an Intel record is not a test one");
        assert!(attested_seat(&seat_addr, &s, &a, 101, 1_500, &INTEL_ROOT).is_none(), "expired");
        assert!(attested_seat(&[8u8; 32], &s, &a, 1, 1_500, &INTEL_ROOT).is_none(), "another seat");
        a[attestation::ROOT..attestation::ROOT + 32].copy_from_slice(&TEST_ROOT);
        assert!(attested_seat(&seat_addr, &s, &a, 1, 1_500, &INTEL_ROOT).is_none(), "a test-root record is never Intel's");
        assert!(attested_seat(&seat_addr, &s, &a, 1, 1_500, &TEST_ROOT).is_some());
        s[st::PK_ROOT] ^= 1;
        assert!(attested_seat(&seat_addr, &s, &a, 1, 1_500, &TEST_ROOT).is_none(), "rotated");
    }

    /// An answer is attested by its seat's record alone, with no seat account and no clock: only
    /// a request its seat released, only that seat's record, only under the root named, and never
    /// a record of the earlier magic.
    #[test]
    fn an_answer_is_attested_by_its_seats_record_alone() {
        use crate::account::request as rq;
        let seat = [7u8; 32];
        let mut r = [0u8; rq::HEAD_LEN];
        r[..8].copy_from_slice(&rq::MAGIC);
        r[rq::SEAT..rq::SEAT + 32].copy_from_slice(&seat);
        let mut a = [0u8; attestation::LEN];
        a[..8].copy_from_slice(&attestation::MAGIC);
        a[attestation::SEAT..attestation::SEAT + 32].copy_from_slice(&seat);
        a[attestation::MEASUREMENT] = 0xab;
        a[attestation::ROOT..attestation::ROOT + 32].copy_from_slice(&INTEL_ROOT);
        // A registration that lapsed long ago by any clock.
        a[attestation::VALID_UNTIL..attestation::VALID_UNTIL + 8].copy_from_slice(&2_000i64.to_le_bytes());
        for (state, released) in [
            (rq::OPEN, false),
            (rq::COMMITTED, false),
            (rq::RELEASED, true),
            (rq::FULFILLED, true),
            (rq::UNANSWERED, true),
            (rq::NO_ANSWER, true),
            (rq::EXPIRED, false),
            (rq::FAULTED, true),
        ] {
            r[rq::STATE] = state;
            assert_eq!(attested_answer(&r, &a, &INTEL_ROOT).map(|f| f.measurement[0]), released.then_some(0xab), "state {state}");
        }
        r[rq::STATE] = rq::FULFILLED;
        assert!(attested_answer(&r, &a, &TEST_ROOT).is_none(), "another root");
        assert!(attested_answer(&r[..rq::HEAD_LEN - 1], &a, &INTEL_ROOT).is_none(), "not a request");
        let mut other = a;
        other[attestation::SEAT] ^= 1;
        assert!(attested_answer(&r, &other, &INTEL_ROOT).is_none(), "another seat's record");
        let mut earlier = a;
        earlier[7] ^= 1;
        assert!(attested_answer(&r, &earlier, &INTEL_ROOT).is_none(), "another magic");
    }

    /// The layout's fields do not overlap and end at its length.
    #[test]
    fn attestation_layout_is_tiled() {
        use attestation::*;
        let fields = [
            (SEAT, 32),
            (PLATFORM, 1),
            (EVIDENCE, 1),
            (ALGORITHM, 1),
            (STATUS, 1),
            (MEASUREMENT_VERSION, 1),
            (PCK_CA, 1),
            (SGX_TYPE, 1),
            (PLATFORM_FLAGS, 1),
            (PK, 40),
            (MEASUREMENT, 32),
            (LINK_KEY_HASH, 32),
            (ROOT, 32),
            (TCB_DATE, 8),
            (TCB_EVAL, 4),
            (N_ADVISORIES, 1),
            (BUMP, 1),
            (198, 2),
            (SLOT, 8),
            (UNIX, 8),
            (VALID_UNTIL, 8),
            (QUOTE_SLOT, 8),
            (COLLATERAL_ISSUED, 8),
            (QUOTE_DIGEST, 32),
            (FMSPC, 6),
            (278, 2),
            (PPID_HASH, 32),
            (MROWNER, 48),
            (ADVISORIES, 2 * MAX_ADVISORIES),
            (ENDPOINT, 64),
            (RESERVED, 56),
        ];
        let mut at = 8;
        for (off, len) in fields {
            assert_eq!(off, at, "field at {off}");
            at += len;
        }
        assert_eq!(at, LEN);
    }

    #[test]
    fn slot_hashes_lookup() {
        let mut d = [0u8; 8 + 3 * 40];
        d[..8].copy_from_slice(&3u64.to_le_bytes());
        for (i, (slot, h)) in [(90u64, 9u8), (88, 8), (85, 5)].into_iter().enumerate() {
            d[8 + 40 * i..16 + 40 * i].copy_from_slice(&slot.to_le_bytes());
            d[16 + 40 * i..48 + 40 * i].copy_from_slice(&[h; 32]);
        }
        assert_eq!(slot_hash(&d, 88), Some(&[8u8; 32]));
        assert_eq!(slot_hash(&d, 90), Some(&[9u8; 32]));
        assert_eq!(slot_hash(&d, 85), Some(&[5u8; 32]));
        assert_eq!(slot_hash(&d, 89), None, "a skipped slot has no hash");
        assert_eq!(slot_hash(&d, 91), None);
        assert_eq!(slot_hash(&d, 84), None);
        assert_eq!(newest_slot_hash(&d), Some((90, [9u8; 32])));
        assert_eq!(slot_hash(&d[..d.len() - 1], 88), None, "truncated");
    }

    /// The root constants are the hashes of the keys the program pins.
    #[test]
    fn roots_are_the_pinned_keys_hashes() {
        assert_eq!(pqtlsn_crypto::sha2::sha256(&pqtlsn_attest::INTEL_SGX_ROOT_CA_KEY), INTEL_ROOT);
        assert_eq!(pqtlsn_crypto::sha2::sha256(&pqtlsn_attest::TEST_ROOT_KEY), TEST_ROOT);
    }

    /// The constants a consumer compares a record with are the checker's.
    #[test]
    fn consumer_constants_are_the_checkers() {
        assert_eq!(MEASUREMENT_VERSION, pqtlsn_attest::binding::MEASUREMENT_VERSION);
        assert_eq!(ALG_ECDSA_P256_SHA256, pqtlsn_attest::ALG_ECDSA_P256_SHA256);
    }

    #[test]
    fn register_parts_split() {
        let mut d = [0u8; register::PCK + 3 + 5];
        d[register::SLOT..register::SLOT + 8].copy_from_slice(&77u64.to_le_bytes());
        d[register::PCK_LEN..register::PCK].copy_from_slice(&3u16.to_le_bytes());
        let p = register_parts(&d).unwrap();
        assert_eq!((p.slot, p.pck.len(), p.compact_quote.len()), (77, 3, 5));
        assert!(register_parts(&d[..register::PCK + 2]).is_none());
    }
}
