//! Attested seats (Intel TDX), an option a consumer may choose: the accounts and instructions by
//! which the program checks a seat's TDX quote, and [`attested_seat`], a consumer's check that
//! a request's seat holds a key that measured code made inside a TD.
//!
//! The quote check itself is `pqtlsn-attest` (`verify::check`), run by the program and by readers
//! off-chain alike. Here are only the byte layouts the program, its client and consumers share.
//!
//! * Intel's collateral is posted by anyone, with nobody's permission: every byte of it is signed
//!   by Intel and checked on-chain, and an item already held is replaced only by a strictly newer
//!   one ([`POST_TDX_CA`], [`POST_TDX_CRL`], [`POST_TDX_TCB_INFO`], [`POST_TDX_QE_IDENTITY`]).
//! * A seat's owner registers its quote ([`REGISTER_ATTESTED_SEAT`]). The program checks it
//!   against the held collateral and writes the seat's [`attestation`] account.
//! * A consumer reads the request's answer (`account::answer`, which names the seat), the seat
//!   account and the attestation account, and calls [`attested_seat`]. Then it decides: a
//!   measurement it accepts, a TCB date at least the one it requires, perhaps
//!   `status == STATUS_UP_TO_DATE`.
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
/// strictly newer, with an evaluation number not lower. The FMSPC up front names its account and
/// must be the document's.
pub const POST_TDX_TCB_INFO: u8 = 39;
/// `[payer s w, qe w, tcb_signing_ca, root_crl, system, instructions]` `signature (64) ‖ JSON`:
/// Intel's TD QE identity, under the same rules.
pub const POST_TDX_QE_IDENTITY: u8 = 40;
/// `[owner s w, seat, attestation w, pck_ca, root_crl, pck_crl, tcb_info, qe_identity, system,
/// instructions]` [`register`] data. The seat's owner registers a TDX quote whose `REPORTDATA`
/// binds the seat's current Jorts key, the seat's genesis, this program and the seat's link key.
/// The quote's three P-256 signatures are verified by the secp256r1 precompile instruction
/// earlier in the same transaction, which must name exactly the bytes the check needs (see
/// `pqtlsn-attest`'s `precompile`). Only the owner writes or rewrites the attestation, so a
/// stranger cannot replace an honest seat's record with a worse one.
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

/// A held TCB info, PDA `[TCB_SEED, fmspc (6)]`: magic, then `pqtlsn-attest`'s `tcb_info` layout.
pub mod tcb {
    pub const MAGIC: [u8; 8] = *b"PQSLTCB1";
    pub const BODY: usize = 8;
}

/// The held TD QE identity, PDA `[QE_SEED]`: magic, then `pqtlsn-attest`'s `qe_identity` layout.
pub mod qe {
    pub const MAGIC: [u8; 8] = *b"PQSLQEI1";
    pub const BODY: usize = 8;
}

/// A seat's attestation, PDA `[ATTEST_SEED, seat]`.
pub mod attestation {
    pub const MAGIC: [u8; 8] = *b"PQSLATT1";
    pub const SEAT: usize = 8; // 32
    /// [`super::PLATFORM_TDX`].
    pub const PLATFORM: usize = 40; // u8
    /// Intel's merged TCB status (`pqtlsn_attest::STATUS_*`): 0 UpToDate, 1 SWHardeningNeeded.
    pub const STATUS: usize = 41; // u8
    /// The Jorts key (seed ‖ root) the quote bound: the seat counts as attested only while this is
    /// its current key.
    pub const PK: usize = 42; // 40
    /// `SHA-256(MRTD ‖ RTMR0 ‖ RTMR1 ‖ RTMR2)`: firmware, machine shape and seat image together.
    pub const MEASUREMENT: usize = 82; // 32
    /// Keccak-256 of the seat's ML-DSA-87 link key, which the quote bound: a prover checks the key
    /// its link presents against this.
    pub const LINK_KEY_HASH: usize = 114; // 32
    /// The earliest tcbDate of the matched platform, module and QE levels (Unix seconds).
    pub const TCB_DATE: usize = 146; // i64
    /// The smaller tcbEvaluationDataNumber of the TCB info and QE identity used.
    pub const TCB_EVAL: usize = 154; // u32
    /// Slot and Unix time of the registration.
    pub const SLOT: usize = 158; // u64
    pub const UNIX: usize = 166; // i64
    /// SHA-256 of the quote's signed bytes (header and TD report): fetch the quote, compare.
    pub const QUOTE_DIGEST: usize = 174; // 32
    pub const FMSPC: usize = 206; // 6
    /// A `host:port` hint the owner sets, zero-padded. Not attested: whoever answers there proves
    /// itself with the link key [`LINK_KEY_HASH`] names.
    pub const ENDPOINT: usize = 212; // 64
    pub const BUMP: usize = 276; // u8
    /// SHA-256 of the root key the quote's chain ended at: [`super::INTEL_ROOT`] for a program
    /// that pins Intel's SGX Root CA, [`super::TEST_ROOT`] for a `attest-test-root` build. A
    /// consumer names the root it accepts ([`super::attested_seat`]), so a record a test root
    /// verified is never read as Intel's.
    pub const ROOT: usize = 277; // 32
    pub const LEN: usize = 309;
}

pub const PLATFORM_TDX: u8 = 1;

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

/// [`REGISTER_ATTESTED_SEAT`] data after the tag: link key hash (32), endpoint (64), PCK leaf
/// length (u16), the PCK leaf certificate (DER), then the compact quote (`pqtlsn-attest`'s
/// `Quote::write_compact`).
pub mod register {
    pub const LINK_KEY_HASH: usize = 0;
    pub const ENDPOINT: usize = 32;
    pub const PCK_LEN: usize = 96;
    pub const PCK: usize = 98;
}

/// The parts of [`REGISTER_ATTESTED_SEAT`] data: (link key hash, endpoint, PCK leaf DER, compact quote).
#[must_use]
pub fn register_parts(d: &[u8]) -> Option<(&[u8; 32], &[u8; 64], &[u8], &[u8])> {
    let n = usize::from(u16::from_le_bytes(d.get(register::PCK_LEN..register::PCK)?.try_into().ok()?));
    let pck = d.get(register::PCK..register::PCK + n)?;
    Some((d[..32].try_into().ok()?, d[32..96].try_into().ok()?, pck, &d[register::PCK + n..]))
}

/// What a consumer reads of an attested seat ([`attested_seat`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Attested<'a> {
    pub platform: u8,
    pub status: u8,
    pub measurement: &'a [u8; 32],
    pub link_key_hash: &'a [u8; 32],
    pub tcb_date: i64,
    pub tcb_eval: u32,
    pub slot: u64,
    pub unix: i64,
}

/// The attestation of `seat_address`, if `attestation_data` is the attestation of that seat,
/// binds its current key, was verified under `root` ([`INTEL_ROOT`] for real TDX; [`TEST_ROOT`]
/// only in a test of the plumbing), and the seat (`seat_data`) is live at `slot` (not past its
/// expiry, not closed). The caller has checked that both accounts are owned by the program.
///
/// A consumer then decides: `measurement` one it accepts, `tcb_date` at least what it requires,
/// `status` perhaps `0` (UpToDate) only. A rotation of the seat's key ends its attestation until
/// a quote binding the new key is registered.
#[must_use]
pub fn attested_seat<'a>(seat_address: &[u8; 32], seat_data: &[u8], attestation_data: &'a [u8], slot: u64, root: &[u8; 32]) -> Option<Attested<'a>> {
    use crate::account::seat as st;
    use attestation as at;
    if seat_data.get(..8)? != st::MAGIC || seat_data.len() != st::LEN || attestation_data.get(..8)? != at::MAGIC || attestation_data.len() != at::LEN
    {
        return None;
    }
    if attestation_data[at::SEAT..at::SEAT + 32] != *seat_address || attestation_data[at::PK..at::PK + 40] != seat_data[st::PK_SEED..st::PK_SEED + 40]
    {
        return None;
    }
    if attestation_data[at::ROOT..at::ROOT + 32] != *root {
        return None;
    }
    if slot > u64::from_le_bytes(seat_data[st::EXPIRY..st::EXPIRY + 8].try_into().ok()?) {
        return None;
    }
    let a = attestation_data;
    let r8 = |at: usize| -> Option<[u8; 8]> { a.get(at..at + 8)?.try_into().ok() };
    Some(Attested {
        platform: a[at::PLATFORM],
        status: a[at::STATUS],
        measurement: a[at::MEASUREMENT..at::MEASUREMENT + 32].try_into().ok()?,
        link_key_hash: a[at::LINK_KEY_HASH..at::LINK_KEY_HASH + 32].try_into().ok()?,
        tcb_date: i64::from_le_bytes(r8(at::TCB_DATE)?),
        tcb_eval: u32::from_le_bytes(a[at::TCB_EVAL..at::TCB_EVAL + 4].try_into().ok()?),
        slot: u64::from_le_bytes(r8(at::SLOT)?),
        unix: i64::from_le_bytes(r8(at::UNIX)?),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::account::seat as st;

    #[test]
    fn attested_only_while_the_key_and_seat_hold() {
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
        assert_eq!(attested_seat(&seat_addr, &s, &a, 100, &INTEL_ROOT).unwrap().measurement[0], 0xab);
        assert!(attested_seat(&seat_addr, &s, &a, 100, &TEST_ROOT).is_none(), "an Intel record is not a test one");
        assert!(attested_seat(&seat_addr, &s, &a, 101, &INTEL_ROOT).is_none(), "expired");
        assert!(attested_seat(&[8u8; 32], &s, &a, 1, &INTEL_ROOT).is_none(), "another seat");
        a[attestation::ROOT..attestation::ROOT + 32].copy_from_slice(&TEST_ROOT);
        assert!(attested_seat(&seat_addr, &s, &a, 1, &INTEL_ROOT).is_none(), "a test-root record is never Intel's");
        assert!(attested_seat(&seat_addr, &s, &a, 1, &TEST_ROOT).is_some());
        s[st::PK_ROOT] ^= 1;
        assert!(attested_seat(&seat_addr, &s, &a, 1, &TEST_ROOT).is_none(), "rotated");
    }

    /// The root constants are the hashes of the keys the program pins.
    #[test]
    fn roots_are_the_pinned_keys_hashes() {
        assert_eq!(pqtlsn_crypto::sha2::sha256(&pqtlsn_attest::INTEL_SGX_ROOT_CA_KEY), INTEL_ROOT);
        assert_eq!(pqtlsn_crypto::sha2::sha256(&pqtlsn_attest::TEST_ROOT_KEY), TEST_ROOT);
    }

    #[test]
    fn register_parts_split() {
        let mut d = [0u8; 98 + 3 + 5];
        d[96..98].copy_from_slice(&3u16.to_le_bytes());
        let (_, _, pck, q) = register_parts(&d).unwrap();
        assert_eq!((pck.len(), q.len()), (3, 5));
    }
}
