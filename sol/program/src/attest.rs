//! Attested seats (Intel TDX): Intel's collateral, posted by anyone and checked here, and a
//! seat owner's registration of its TDX quote. The check is `pqtlsn-attest`'s, which readers
//! off-chain run too. This file supplies the chain's SHA-256 (`sol_sha256`) and P-256: a signature
//! counts only if the secp256r1 precompile verified that very key, message and signature in this
//! transaction. Layouts: `pqtlsn_sol_wire::attest`.
//!
//! A child module of `process`, for its account helpers.

use super::{check, create_canonical, e, err, rd_u32, signer, wr, BAD, SIGNER, STATE};
use crate::chain::{self, SolSha};
use pinocchio::account::{AccountView, Ref};
use pinocchio::address::Address;
use pinocchio::error::ProgramError;
use pinocchio::sysvars::instructions::Instructions;
use pinocchio::ProgramResult;
use pqtlsn_attest::collateral::{self as col, Ca, QeIdentity, TcbInfo};
use pqtlsn_attest::quote::Quote;
use pqtlsn_attest::verify::{self, Collateral};
use pqtlsn_attest::x509::{self, Crl};
use pqtlsn_attest::{binding, precompile, P256};
use pqtlsn_sbf_crypto::hkdf::Sha256 as _;
use pqtlsn_sol_wire::account::seat as st;
use pqtlsn_sol_wire::attest::{self as wa, appraisal as ap, attestation as at};
#[cfg(feature = "attest-test-root")]
use pqtlsn_sol_wire::base58_32;

/// The root every DCAP chain must end at, and its hash, which every attestation records
/// (`attestation::ROOT`). A build with `attest-test-root` pins the test PKI's root instead: it
/// proves the plumbing, not a TEE (the test root's private key is in this repository).
#[cfg(not(feature = "attest-test-root"))]
const ROOT: [u8; 64] = pqtlsn_attest::INTEL_SGX_ROOT_CA_KEY;
#[cfg(not(feature = "attest-test-root"))]
const ROOT_ID: [u8; 32] = wa::INTEL_ROOT;
#[cfg(feature = "attest-test-root")]
const ROOT: [u8; 64] = pqtlsn_attest::TEST_ROOT_KEY;
#[cfg(feature = "attest-test-root")]
const ROOT_ID: [u8; 32] = wa::TEST_ROOT;

/// A test-root build serves attested-seat instructions at one program id only,
/// `pqtlsn_sol_wire::cluster::TEST_ROOT_PROGRAM`: an address nobody holds a key for, so the build
/// can be loaded by LiteSVM or a local validator and deployed nowhere. Under any other id (a
/// production one) it refuses them all. A build that names another id in
/// `PQTLSN_TEST_ROOT_PROGRAM` (how the id used to be chosen) does not compile, nor does one with
/// mainnet's mint (`lib.rs`).
#[cfg(feature = "attest-test-root")]
const TEST_PROGRAM: [u8; 32] = base58_32(pqtlsn_sol_wire::cluster::TEST_ROOT_PROGRAM.as_bytes());
#[cfg(feature = "attest-test-root")]
const _: () = {
    const fn same(a: &[u8], b: &[u8]) -> bool {
        let mut i = 0;
        let mut same = a.len() == b.len();
        while same && i < a.len() {
            same = a[i] == b[i];
            i += 1;
        }
        same
    }
    let test = pqtlsn_sol_wire::cluster::TEST_ROOT_PROGRAM.as_bytes();
    if let Some(named) = option_env!("PQTLSN_TEST_ROOT_PROGRAM") {
        assert!(
            same(named.as_bytes(), test),
            "attest-test-root serves at one id only, pqtlsn_sol_wire::cluster::TEST_ROOT_PROGRAM: unset PQTLSN_TEST_ROOT_PROGRAM"
        );
    }
    let mut i = 0;
    while i < pqtlsn_sol_wire::cluster::CLUSTERS.len() {
        if let Some(p) = pqtlsn_sol_wire::cluster::CLUSTERS[i].program {
            assert!(!same(p.as_bytes(), test), "the test-root program id is a named cluster's program id");
        }
        i += 1;
    }
};

/// Attested-seat instructions are served at `id`: always for an Intel-root build; for a test-root
/// build only at [`TEST_PROGRAM`].
fn deployment(id: &Address) -> ProgramResult {
    #[cfg(feature = "attest-test-root")]
    if id.as_array() != &TEST_PROGRAM {
        return Err(refused(pqtlsn_attest::Error::Mismatch("a test-root build at a program id it was not built for")));
    }
    let _ = id;
    Ok(())
}

/// A check failed (`pqtlsn_attest::Error`): the error's kind is logged.
fn refused(why: pqtlsn_attest::Error) -> ProgramError {
    let what: &str = match why {
        pqtlsn_attest::Error::Malformed(s)
        | pqtlsn_attest::Error::Signature(s)
        | pqtlsn_attest::Error::Expired(s)
        | pqtlsn_attest::Error::Stale(s)
        | pqtlsn_attest::Error::Mismatch(s)
        | pqtlsn_attest::Error::Tcb(s)
        | pqtlsn_attest::Error::Attributes(s) => s,
        pqtlsn_attest::Error::Revoked => "revoked",
        pqtlsn_attest::Error::Binding => "REPORTDATA is not the seat's binding",
    };
    chain::log_data(&[&b"attestation refused"[..], what.as_bytes()]);
    e(err::ATTESTATION)
}

struct Sha;

impl pqtlsn_attest::Sha256 for Sha {
    fn hashv(&self, parts: &[&[u8]]) -> [u8; 32] {
        SolSha.hashv(parts)
    }
}

/// P-256 as this transaction's secp256r1 precompile instructions verified it: true iff one of
/// their entries names exactly `(compress(pk), msg, low_s(sig))`. The runtime refuses the whole
/// transaction if any entry fails, so an entry present is an entry verified.
struct Precompiled<'a> {
    ixs: &'a Instructions<Ref<'a, [u8]>>,
}

impl Precompiled<'_> {
    /// Whether field `(ix, off, len)` of an entry of precompile instruction `pre` holds `want`.
    fn holds(&self, pre: &[u8], ix: u16, off: u16, want: &[u8]) -> bool {
        let got = |d: &[u8]| d.get(usize::from(off)..usize::from(off) + want.len()) == Some(want);
        if ix == precompile::SELF {
            return got(pre);
        }
        self.ixs.load_instruction_at(usize::from(ix)).is_ok_and(|i| got(i.get_instruction_data()))
    }
}

impl P256 for Precompiled<'_> {
    fn verify(&self, pk: &[u8; 64], msg: &[u8], sig: &[u8; 64]) -> bool {
        let (key, sig) = (precompile::compress(pk), precompile::low_s(sig));
        let Ok(len) = u16::try_from(msg.len()) else { return false };
        (0..self.ixs.num_instructions()).any(|i| {
            let Ok(pre) = self.ixs.load_instruction_at(i) else { return false };
            if pre.get_program_id().as_array() != &wa::SECP256R1_PROGRAM {
                return false;
            }
            let data = pre.get_instruction_data();
            let Ok(mut entries) = precompile::entries(data) else { return false };
            entries.any(|en| {
                en.msg.2 == len
                    && self.holds(data, en.key.0, en.key.1, &key)
                    && self.holds(data, en.sig.0, en.sig.1, &sig)
                    && self.holds(data, en.msg.0, en.msg.1, msg)
            })
        })
    }
}

fn now() -> Result<(u64, i64), ProgramError> {
    chain::clock()
}

/// A held account of this program with `magic` and exactly `len` bytes.
fn held<'a>(a: &'a AccountView, id: &Address, len: usize, magic: &[u8; 8]) -> Result<Ref<'a, [u8]>, ProgramError> {
    check(a, id, len, magic)?;
    Ok(a.try_borrow()?)
}

/// A held CRL of issuer seed `issuer` (the stored issuer must be it): its DER.
fn held_crl<'a>(a: &'a AccountView, id: &Address, issuer: &[u8; 32]) -> Result<Ref<'a, [u8]>, ProgramError> {
    let d = held(a, id, wa::crl::LEN, &wa::crl::MAGIC)?;
    if d[wa::crl::ISSUER..wa::crl::ISSUER + 32] != *issuer {
        return Err(STATE);
    }
    Ok(d)
}

fn crl_der(d: &[u8]) -> Result<&[u8], ProgramError> {
    let n = usize::from(u16::from_le_bytes([d[wa::crl::DER_LEN], d[wa::crl::DER_LEN + 1]]));
    d.get(wa::crl::DER..wa::crl::DER + n).ok_or(STATE)
}

/// The held root CRL, current at `t`.
fn root_crl<'a>(d: &'a [u8], t: i64) -> Result<Crl<'a>, ProgramError> {
    let c = Crl::parse(crl_der(d)?).map_err(refused)?;
    if c.issuer_cn != x509::CN_ROOT || t < c.this_update || t > c.next_update {
        return Err(refused(pqtlsn_attest::Error::Expired("root CRL")));
    }
    Ok(c)
}

/// `POST_TDX_CA`: an Intel intermediate CA under the root, held once.
pub(super) fn post_ca(id: &Address, a: &mut [AccountView], d: &[u8]) -> ProgramResult {
    deployment(id)?;
    let [payer, ca, _system, ixs] = a else { return Err(ProgramError::NotEnoughAccountKeys) };
    let ixs = Instructions::try_from(&*ixs)?;
    let (_, t) = now()?;
    let record = col::ca_record(d, &ROOT, t, &Precompiled { ixs: &ixs }).map_err(refused)?;
    let key_hash = Sha.hashv_one(&record[col::ca_record::KEY..col::ca_record::KEY + 64]);
    create_canonical(id, payer, ca, &[wa::CA_SEED, &key_hash], wa::ca::LEN, id)?;
    let mut s = ca.try_borrow_mut()?;
    wr(&mut s, 0, &wa::ca::MAGIC)?;
    wr(&mut s, wa::ca::RECORD, &record)
}

trait HashOne {
    fn hashv_one(&self, b: &[u8]) -> [u8; 32];
}

impl HashOne for Sha {
    fn hashv_one(&self, b: &[u8]) -> [u8; 32] {
        pqtlsn_attest::Sha256::hashv(self, &[b])
    }
}

/// `POST_TDX_CRL`: the root's CRL, or a held PCK CA's; a held one is replaced only by a later one.
pub(super) fn post_crl(id: &Address, a: &mut [AccountView], d: &[u8]) -> ProgramResult {
    deployment(id)?;
    let [payer, crl, issuer, _system, ixs] = a else { return Err(ProgramError::NotEnoughAccountKeys) };
    let ixs_view = Instructions::try_from(&*ixs)?;
    let root = issuer.address() == ixs.address();
    crl_into(id, payer, crl, if root { None } else { Some(&*issuer) }, d, &Precompiled { ixs: &ixs_view })
}

/// The checks and the write of a CRL post, whichever way its signature was verified (`ecdsa`):
/// the root's CRL (`issuer` `None`) or the CRL of the held PCK CA `issuer`.
fn crl_into(id: &Address, payer: &AccountView, crl: &mut AccountView, issuer: Option<&AccountView>, d: &[u8], ecdsa: &dyn P256) -> ProgramResult {
    if d.len() > wa::crl::MAX_DER {
        return Err(BAD);
    }
    let (_, t) = now()?;
    let c = Crl::parse(d).map_err(refused)?;
    let (seed, cn, key) = match issuer {
        None => (wa::ROOT_ISSUER, x509::CN_ROOT, ROOT),
        Some(issuer) => {
            let r = held(issuer, id, wa::ca::LEN, &wa::ca::MAGIC)?;
            let ca = Ca::new(&r[wa::ca::RECORD..]).map_err(refused)?;
            if !matches!(ca.kind(), col::CA_PLATFORM | col::CA_PROCESSOR) {
                return Err(refused(pqtlsn_attest::Error::Mismatch("CRL issuer is not a PCK CA")));
            }
            (*issuer.address().as_array(), ca.cn(), ca.key())
        }
    };
    c.check(cn, &key, t, ecdsa).map_err(refused)?;
    if crl.data_len() == 0 {
        create_canonical(id, payer, crl, &[wa::CRL_SEED, &seed], wa::crl::LEN, id)?;
    } else {
        let old = held_crl(crl, id, &seed)?;
        let prev = Crl::parse(crl_der(&old)?).map_err(refused)?;
        if c.this_update <= prev.this_update {
            return Err(refused(pqtlsn_attest::Error::Stale("CRL")));
        }
    }
    let mut s = crl.try_borrow_mut()?;
    s.fill(0);
    wr(&mut s, 0, &wa::crl::MAGIC)?;
    wr(&mut s, wa::crl::ISSUER, &seed)?;
    wr(&mut s, wa::crl::DER_LEN, &(d.len() as u16).to_le_bytes())?;
    wr(&mut s, wa::crl::DER, d)
}

/// The TCB Signing CA of `ca`, usable at `t` under the root CRL `rc`: its record.
fn tcb_signing(ca: &AccountView, rc: &AccountView, id: &Address, t: i64) -> Result<[u8; wa::ca::RECORD_LEN], ProgramError> {
    let r = held(ca, id, wa::ca::LEN, &wa::ca::MAGIC)?;
    let record: [u8; wa::ca::RECORD_LEN] = r[wa::ca::RECORD..].try_into().map_err(|_| STATE)?;
    let ca = Ca::new(&record).map_err(refused)?;
    if ca.kind() != col::CA_TCB_SIGNING {
        return Err(refused(pqtlsn_attest::Error::Mismatch("not TCB Signing")));
    }
    let rd = held_crl(rc, id, &wa::ROOT_ISSUER)?;
    ca.usable(t, &root_crl(&rd, t)?).map_err(refused)?;
    Ok(record)
}

/// `POST_TDX_TCB_INFO` and `POST_TDX_QE_IDENTITY`: Intel's signed JSON, parsed into the held
/// layout; a held one is replaced only by a strictly newer one.
pub(super) fn post_tcb_info(id: &Address, a: &mut [AccountView], d: &[u8]) -> ProgramResult {
    post_json(id, a, d, true)
}

pub(super) fn post_qe_identity(id: &Address, a: &mut [AccountView], d: &[u8]) -> ProgramResult {
    post_json(id, a, d, false)
}

fn post_json(id: &Address, a: &mut [AccountView], d: &[u8], tcb: bool) -> ProgramResult {
    deployment(id)?;
    let [payer, acct, signing, rc, _system, ixs] = a else { return Err(ProgramError::NotEnoughAccountKeys) };
    let (fmspc, rest) = if tcb { (d.get(..6).ok_or(BAD)?, &d[6..]) } else { (&[][..], d) };
    let sig: [u8; 64] = rest.get(..64).ok_or(BAD)?.try_into().map_err(|_| BAD)?;
    let ixs = Instructions::try_from(&*ixs)?;
    json_into(id, payer, acct, signing, rc, fmspc, &sig, &rest[64..], tcb, &Precompiled { ixs: &ixs })
}

/// The checks and the write of a TCB info (`tcb`) or QE identity post, whichever way its
/// signature was verified (`ecdsa`).
#[allow(clippy::too_many_arguments)]
fn json_into(
    id: &Address,
    payer: &AccountView,
    acct: &mut AccountView,
    signing: &AccountView,
    rc: &AccountView,
    fmspc: &[u8],
    sig: &[u8; 64],
    doc: &[u8],
    tcb: bool,
    ecdsa: &dyn P256,
) -> ProgramResult {
    let (_, t) = now()?;
    let signer = tcb_signing(signing, rc, id, t)?;
    col::check_signed(doc, sig, &Ca::new(&signer).map_err(refused)?.key(), ecdsa).map_err(refused)?;
    let (magic, at_signer, body, len) = if tcb {
        (wa::tcb::MAGIC, wa::tcb::SIGNER, wa::tcb::BODY, col::tcb_info::LEN)
    } else {
        (wa::qe::MAGIC, wa::qe::SIGNER, wa::qe::BODY, col::qe_identity::LEN)
    };
    // (issue, evaluation number, signer) of what is held, if anything.
    let prev = if acct.data_len() == 0 {
        let seeds: [&[u8]; 2] = if tcb { [wa::TCB_SEED, fmspc] } else { [wa::QE_SEED, &[]] };
        create_canonical(id, payer, acct, &seeds[..if tcb { 2 } else { 1 }], body + len, id)?;
        None
    } else {
        let h = held(acct, id, body + len, &magic)?;
        let held_signer: [u8; wa::ca::RECORD_LEN] = h[at_signer..body].try_into().map_err(|_| STATE)?;
        Some(if tcb {
            let i = TcbInfo::new(&h[body..]).map_err(refused)?;
            if i.fmspc() != fmspc[..] {
                return Err(STATE);
            }
            (i.issue(), i.eval(), held_signer)
        } else {
            let i = QeIdentity::new(&h[body..]).map_err(refused)?;
            (i.issue(), i.eval(), held_signer)
        })
    };
    let mut s = acct.try_borrow_mut()?;
    wr(&mut s, 0, &magic)?;
    wr(&mut s, at_signer, &signer)?;
    let out = &mut s[body..body + len];
    let (issue, eval, next) = if tcb {
        col::parse_tcb_info(doc, out.try_into().map_err(|_| STATE)?).map_err(refused)?;
        let i = TcbInfo::new(out).map_err(refused)?;
        if i.fmspc() != fmspc[..] {
            return Err(BAD);
        }
        i.bounded().map_err(refused)?;
        (i.issue(), i.eval(), i.next_update())
    } else {
        col::parse_qe_identity(doc, out.try_into().map_err(|_| STATE)?).map_err(refused)?;
        let i = QeIdentity::new(out).map_err(refused)?;
        i.bounded().map_err(refused)?;
        (i.issue(), i.eval(), i.next_update())
    };
    if t < issue || t > next {
        return Err(refused(pqtlsn_attest::Error::Expired("collateral")));
    }
    if let Some((old_issue, old_eval, old_signer)) = prev {
        // Strictly newer with a number not lower; or anything valid, once the held document's
        // signer is revoked or expired (review A3).
        let newer = issue > old_issue && eval >= old_eval;
        let rd = held_crl(rc, id, &wa::ROOT_ISSUER)?;
        if !col::replaces(newer, &Ca::new(&old_signer).map_err(refused)?, t, &root_crl(&rd, t)?) {
            return Err(refused(pqtlsn_attest::Error::Stale("collateral")));
        }
    }
    Ok(())
}

/// `REGISTER_ATTESTED_SEAT`: the seat's owner registers evidence binding the seat's key, or anyone
/// renews its registration with fresh evidence of the same TD. The data's first byte names the
/// evidence format; one is known.
pub(super) fn register(id: &Address, a: &mut [AccountView], d: &[u8]) -> ProgramResult {
    deployment(id)?;
    match d.first() {
        Some(&pqtlsn_attest::EVIDENCE_TDX_ECDSA_P256) => register_tdx(id, a, d),
        _ => Err(refused(pqtlsn_attest::Error::Malformed("evidence format"))),
    }
}

/// A TDX DCAP quote (ECDSA P-256), checked against the held collateral.
fn register_tdx(id: &Address, a: &mut [AccountView], d: &[u8]) -> ProgramResult {
    let [owner, seat, att, pck_ca, rc, pck_crl, tcb, qe, slot_hashes, _system, ixs] = a else { return Err(ProgramError::NotEnoughAccountKeys) };
    signer(owner)?;
    let (slot, t) = now()?;
    // Until when this registration counts, as the seat account holds it: Unix seconds in a u32,
    // never zero (zero is a seat that was never attested).
    let valid_until = t.saturating_add(pqtlsn_attest::ATTESTATION_PERIOD_S);
    let attested_until = u32::try_from(valid_until)
        .ok()
        .filter(|u| *u != 0)
        .ok_or_else(|| refused(pqtlsn_attest::Error::Expired("the clock is outside a seat's range")))?;
    let (genesis, pk, link_key, by_owner, first) = {
        super::check_seat(seat, id)?;
        let s = seat.try_borrow()?;
        let by_owner = s[st::OWNER..st::OWNER + 32] == *owner.address().as_array();
        super::seat_live(&s, slot)?;
        // A seat is taken for the first time only if it never rotated and no `Commit` took an
        // endorsement of it (no leaf marked): its key is then the one it was created with, and no
        // commitment it endorsed is older than its record. With no rotation afterwards
        // (`RotateSeatRoot`) and no `Commit` or release while unregistered (`Commit`, `Release`),
        // a record's existence says that every endorsement a `Commit` took of its seat, and so
        // every answer it released, is the recorded key's, taken while a registration counted
        // (`pqtlsn_sol_wire::attest::attested_answer`). Otherwise a seat could have commitments
        // taken under a key of its owner's, rotate to a TD's key and register that TD's quote,
        // which binds the key and the link key but not the seat.
        let first = rd_u32(&s, st::ATTESTED_UNTIL)? == 0;
        if first && (rd_u32(&s, st::EPOCH)? != 0 || s[st::LEAVES..].iter().any(|&b| b != 0)) {
            return Err(refused(pqtlsn_attest::Error::Mismatch("a seat that rotated or endorsed a commitment is not attested afterwards")));
        }
        let g: [u8; 32] = s[st::GENESIS..st::GENESIS + 32].try_into().map_err(|_| STATE)?;
        let p: [u8; 40] = s[st::PK_SEED..st::PK_SEED + 40].try_into().map_err(|_| STATE)?;
        let l: [u8; 32] = s[st::LINK_KEY..st::LINK_KEY + 32].try_into().map_err(|_| STATE)?;
        (g, p, l, by_owner, first)
    };
    let p = wa::register_parts(d).ok_or(BAD)?;
    // The link key the quote binds is the one the seat account names, which a prover pins: an
    // attested seat's owner cannot point provers at a key made outside the TD.
    if *p.link_key_hash != link_key {
        return Err(refused(pqtlsn_attest::Error::Mismatch("the link key is not the seat account's")));
    }
    let quote = Quote::parse_compact(p.compact_quote).map_err(refused)?;
    // Freshness: the quote binds the hash of a slot the cluster still lists, so it was made
    // after that slot and at most 512 slots ago.
    if slot_hashes.address().as_array() != &wa::SLOT_HASHES {
        return Err(BAD);
    }
    let rd = {
        let sh = slot_hashes.try_borrow()?;
        let hash =
            wa::slot_hash(&sh, p.slot).ok_or_else(|| refused(pqtlsn_attest::Error::Expired("the quote's slot hash is not a recent slot's")))?;
        binding::report_data(&Sha, id.as_array(), &genesis, &pk, p.link_key_hash, hash)
    };

    let ixs = Instructions::try_from(&*ixs)?;
    let ca_d = held(pck_ca, id, wa::ca::LEN, &wa::ca::MAGIC)?;
    let rc_d = held_crl(rc, id, &wa::ROOT_ISSUER)?;
    let pc_d = held_crl(pck_crl, id, pck_ca.address().as_array())?;
    let tcb_d = held(tcb, id, wa::tcb::BODY + col::tcb_info::LEN, &wa::tcb::MAGIC)?;
    let qe_d = held(qe, id, wa::qe::BODY + col::qe_identity::LEN, &wa::qe::MAGIC)?;
    let c = Collateral {
        pck_ca: Ca::new(&ca_d[wa::ca::RECORD..]).map_err(refused)?,
        root_crl: Crl::parse(crl_der(&rc_d)?).map_err(refused)?,
        pck_crl: Crl::parse(crl_der(&pc_d)?).map_err(refused)?,
        tcb_info: TcbInfo::new(&tcb_d[wa::tcb::BODY..]).map_err(refused)?,
        tcb_signer: Ca::new(&tcb_d[wa::tcb::SIGNER..wa::tcb::BODY]).map_err(refused)?,
        qe_identity: QeIdentity::new(&qe_d[wa::qe::BODY..]).map_err(refused)?,
        qe_signer: Ca::new(&qe_d[wa::qe::SIGNER..wa::qe::BODY]).map_err(refused)?,
    };
    let r = verify::check(&quote, p.pck, &c, t, &rd, &Sha, &Precompiled { ixs: &ixs }).map_err(refused)?;

    let seat_addr = *seat.address().as_array();
    let bump = if first {
        // The owner makes the record: it is the owner's seat that the record speaks of.
        if !by_owner {
            return Err(SIGNER);
        }
        create_canonical(id, owner, att, &[wa::ATTEST_SEED, &seat_addr], at::LEN, id)?
    } else {
        let h = held(att, id, at::LEN, &at::MAGIC)?;
        if h[at::SEAT..at::SEAT + 32] != seat_addr {
            return Err(STATE);
        }
        // Which TD the record names is fixed at its creation, for the owner too. Any TD can quote
        // a seat's public key: a quote of another one, registered after a release, would change
        // what a consumer reads of the answers the seat already gave.
        let ap = &h[at::APPRAISAL..];
        let same_td = h[at::PK..at::PK + 40] == pk
            && ap[ap::MEASUREMENT_VERSION] == binding::MEASUREMENT_VERSION
            && ap[ap::IMAGE..ap::IMAGE + 32] == r.image
            && ap[ap::PLATFORM..ap::PLATFORM + 32] == r.platform
            && h[at::LINK_KEY_HASH..at::LINK_KEY_HASH + 32] == *p.link_key_hash
            && ap[ap::ROOT..ap::ROOT + 32] == ROOT_ID
            && ap[ap::TEE] == wa::TEE_TDX
            && ap[ap::PPID_HASH..ap::PPID_HASH + 32] == r.ppid_hash
            && ap[ap::MROWNER..ap::MROWNER + 48] == r.mrowner;
        if !same_td {
            return Err(refused(pqtlsn_attest::Error::Mismatch("the evidence is not of the TD the record names")));
        }
        // Nor does a renewal make the appraisal worse: the same TD quoted under an older TCB
        // level, or rated worse by newer collateral, does not renew (a new seat is registered for
        // it).
        let held_date = i64::from_le_bytes(ap[ap::TCB_DATE..ap::TCB_DATE + 8].try_into().map_err(|_| STATE)?);
        if r.status > ap[ap::STATUS] || r.tcb_date < held_date || r.tcb_eval < rd_u32(ap, ap::TCB_EVAL)? {
            return Err(refused(pqtlsn_attest::Error::Tcb("the appraisal is worse than the record's")));
        }
        // Anyone may renew: nothing in a renewal is the sender's to choose, but the endpoint
        // hint, which is the owner's.
        if !by_owner && h[at::ENDPOINT..at::ENDPOINT + 64] != *p.endpoint {
            return Err(SIGNER);
        }
        h[at::BUMP]
    };
    let mut s = att.try_borrow_mut()?;
    // Who paid the record's rent: the owner at the first registration, kept by every renewal.
    let payer: [u8; 32] = if first { *owner.address().as_array() } else { s[at::PAYER..at::PAYER + 32].try_into().map_err(|_| STATE)? };
    s.fill(0);
    wr(&mut s, 0, &at::MAGIC)?;
    wr(&mut s, at::SEAT, &seat_addr)?;
    wr(&mut s, at::PK, &pk)?;
    wr(&mut s, at::PAYER, &payer)?;
    wr(&mut s, at::LINK_KEY_HASH, p.link_key_hash)?;
    wr(&mut s, at::SLOT, &slot.to_le_bytes())?;
    wr(&mut s, at::VALID_UNTIL, &valid_until.to_le_bytes())?;
    wr(&mut s, at::QUOTE_SLOT, &p.slot.to_le_bytes())?;
    wr(&mut s, at::COLLATERAL_ISSUED, &r.collateral_issued.to_le_bytes())?;
    wr(&mut s, at::QUOTE_DIGEST, &r.quote_digest)?;
    wr(&mut s, at::ENDPOINT, p.endpoint)?;
    s[at::BUMP] = bump;
    {
        let a = &mut s[at::APPRAISAL..];
        a[ap::TEE] = wa::TEE_TDX;
        a[ap::EVIDENCE] = r.evidence;
        a[ap::ALGORITHM] = r.algorithm;
        a[ap::STATUS] = r.status;
        a[ap::MEASUREMENT_VERSION] = binding::MEASUREMENT_VERSION;
        a[ap::PCK_CA] = r.pck_ca;
        a[ap::SGX_TYPE] = r.sgx_type;
        a[ap::PLATFORM_FLAGS] = r.platform_flags;
        wr(a, ap::TCB_DATE, &r.tcb_date.to_le_bytes())?;
        wr(a, ap::UNIX, &t.to_le_bytes())?;
        wr(a, ap::TCB_EVAL, &r.tcb_eval.to_le_bytes())?;
        wr(a, ap::FMSPC, &r.fmspc)?;
        a[ap::N_ADVISORIES] = r.advisories.n | if r.advisories.incomplete { ap::ADVISORIES_INCOMPLETE } else { 0 };
        wr(a, ap::IMAGE, &r.image)?;
        wr(a, ap::PLATFORM, &r.platform)?;
        wr(a, ap::ROOT, &ROOT_ID)?;
        wr(a, ap::PPID_HASH, &r.ppid_hash)?;
        wr(a, ap::MROWNER, &r.mrowner)?;
        for (i, id) in r.advisories.ids().iter().enumerate() {
            wr(a, ap::ADVISORIES + 2 * i, &id.to_le_bytes())?;
        }
    }
    // The seat is committed with and releases until then, and from its first registration never
    // rotates.
    wr(&mut seat.try_borrow_mut()?, st::ATTESTED_UNTIL, &attested_until.to_le_bytes())?;
    chain::log_data(&[&b"attested"[..], &seat_addr, &r.image, &r.platform, &[r.status]]);
    Ok(())
}

const _: () = assert!(ap::MAX_ADVISORIES == pqtlsn_attest::collateral::AdvisorySet::CAP);

/// `record` is the attestation record of `seat`: the program's, of its layout, naming the seat,
/// at `[ATTEST_SEED, seat]` by the bump it stores (`Commit` of an attested seat, which copies its
/// appraisal into the request).
pub(super) fn check_record(id: &Address, record: &AccountView, seat: &Address) -> ProgramResult {
    let h = held(record, id, at::LEN, &at::MAGIC)?;
    if h[at::SEAT..at::SEAT + 32] != *seat.as_array()
        || Address::create_program_address(&[wa::ATTEST_SEED, seat.as_ref(), &[h[at::BUMP]]], id).ok().as_ref() != Some(record.address())
    {
        return Err(STATE);
    }
    Ok(())
}

/// `CLOSE_ATTESTATION`: anyone closes the record of a seat that can never commit or release again
/// (its account no longer the program's, or its expiry passed: `Commit` and `Release` both need a
/// live seat, an expiry only moves earlier and an attested seat never rotates), its rent to the
/// payer the record names. Every answer the seat gave carries its appraisal in its request
/// (`account::request::APPRAISAL`), so nothing reads the record after this. It is never made
/// again: its first registration needs a live seat whose `ATTESTED_UNTIL` is zero, and a renewal a
/// live seat and this record.
pub(super) fn close_attestation(id: &Address, a: &mut [AccountView], d: &[u8]) -> ProgramResult {
    let [record, seat, payer] = a else { return Err(ProgramError::NotEnoughAccountKeys) };
    if !d.is_empty() {
        return Err(BAD);
    }
    {
        let h = held(record, id, at::LEN, &at::MAGIC)?;
        if h[at::SEAT..at::SEAT + 32] != *seat.address().as_array() || h[at::PAYER..at::PAYER + 32] != *payer.address().as_array() {
            return Err(STATE);
        }
    }
    // The seat's address holds the program's seat until `CloseSeat`, and no seat ever again: its
    // contents carry the seat's first key, whose record refuses them (`CreateSeat`).
    if seat.owned_by(id) && seat.data_len() != 0 {
        let (slot, _) = now()?;
        if super::seat_live(&seat.try_borrow()?, slot).is_ok() {
            return Err(e(err::TOO_EARLY));
        }
    }
    super::close_into(record, payer)
}

// --- Buffered posts: documents too large for the precompile ----------------------------------------

use pqtlsn_attest::ladder;
use wa::buffer as bf;

const _: () = assert!(bf::LADDER_LEN == ladder::STATE_LEN);

/// Ladder bits one buffered post runs: a bit costs at most a doubling and an addition (about 22K
/// and 25K CU measured), so 22 bits leave room in 1.4M CU for the start or the finish (the parse
/// and write of the held account) of the same call.
const BITS_PER_POST: u32 = 22;

/// P-256 as a finished ladder verified it: true only for the exact key, message and signature
/// the ladder in the buffer ran for.
struct Laddered<'a>(&'a [u8; ladder::STATE_LEN]);

impl P256 for Laddered<'_> {
    fn verify(&self, pk: &[u8; 64], msg: &[u8], sig: &[u8; 64]) -> bool {
        ladder::verified(self.0).is_ok() && ladder::is_for(self.0, pk, &Sha.hashv_one(msg), sig)
    }
}

/// The poster's buffer at `[BUFFER_SEED, poster, hash]` (checked by its stored poster and owner).
fn buffer_of<'a>(b: &'a AccountView, id: &Address, poster: &AccountView) -> Result<Ref<'a, [u8]>, ProgramError> {
    if !b.owned_by(id) || b.data_len() < bf::BODY {
        return Err(STATE);
    }
    let d = b.try_borrow()?;
    if d[..8] != bf::MAGIC || d[bf::POSTER..bf::POSTER + 32] != *poster.address().as_array() {
        return Err(STATE);
    }
    Ok(d)
}

/// `TDX_BUFFER_WRITE`: the poster writes a piece of a document into its buffer, made by the
/// first write.
pub(super) fn buffer_write(id: &Address, a: &mut [AccountView], d: &[u8]) -> ProgramResult {
    deployment(id)?;
    let [poster, buffer, _system] = a else { return Err(ProgramError::NotEnoughAccountKeys) };
    signer(poster)?;
    let hash: [u8; 32] = d.get(..32).ok_or(BAD)?.try_into().map_err(|_| BAD)?;
    let len = u32::from_le_bytes(d.get(32..36).ok_or(BAD)?.try_into().map_err(|_| BAD)?) as usize;
    let off = u32::from_le_bytes(d.get(36..40).ok_or(BAD)?.try_into().map_err(|_| BAD)?) as usize;
    let bytes = &d[40..];
    if len == 0 || len > bf::MAX_BODY || off.checked_add(bytes.len()).is_none_or(|e| e > len) {
        return Err(BAD);
    }
    if buffer.data_len() == 0 {
        create_canonical(id, poster, buffer, &[wa::BUFFER_SEED, poster.address().as_array(), &hash], bf::BODY + len, id)?;
        let mut s = buffer.try_borrow_mut()?;
        wr(&mut s, 0, &bf::MAGIC)?;
        wr(&mut s, bf::POSTER, poster.address().as_array())?;
        wr(&mut s, bf::HASH, &hash)?;
        wr(&mut s, bf::LEN, &(len as u32).to_le_bytes())?;
    } else {
        let h = buffer_of(buffer, id, poster)?;
        if h[bf::HASH..bf::HASH + 32] != hash || h.len() != bf::BODY + len {
            return Err(STATE);
        }
    }
    let mut s = buffer.try_borrow_mut()?;
    if ladder_started(&s) {
        // Its document is fixed once its verification has begun.
        return Err(STATE);
    }
    wr(&mut s, bf::BODY + off, bytes)
}

fn ladder_started(buffer: &[u8]) -> bool {
    buffer[bf::LADDER..bf::BODY].iter().any(|&b| b != 0)
}

/// `TDX_BUFFER_CLOSE`: the poster closes its buffer unposted.
pub(super) fn buffer_close(id: &Address, a: &mut [AccountView], _d: &[u8]) -> ProgramResult {
    let [poster, buffer] = a else { return Err(ProgramError::NotEnoughAccountKeys) };
    signer(poster)?;
    drop(buffer_of(buffer, id, poster)?);
    super::close_into(buffer, poster)
}

/// `TDX_BUFFER_POST`: verify a buffered document's signature in software, a part per call; the
/// call that finishes posts it exactly as the precompile path would and closes the buffer.
pub(super) fn buffer_post(id: &Address, a: &mut [AccountView], d: &[u8]) -> ProgramResult {
    deployment(id)?;
    let (&kind, rest) = d.split_first().ok_or(BAD)?;
    let (fmspc, sig, w): (&[u8], Option<[u8; 64]>, &[u8]) = match kind {
        bf::KIND_ROOT_CRL | bf::KIND_PCK_CRL => (&[], None, rest),
        bf::KIND_TCB_INFO => (rest.get(..6).ok_or(BAD)?, Some(rest.get(6..70).ok_or(BAD)?.try_into().map_err(|_| BAD)?), &rest[70..]),
        bf::KIND_QE_IDENTITY => (&[], Some(rest.get(..64).ok_or(BAD)?.try_into().map_err(|_| BAD)?), &rest[64..]),
        _ => return Err(BAD),
    };
    let w: [u8; 32] = w.try_into().map_err(|_| BAD)?;
    let (poster, buffer, others) = match a {
        [poster, buffer, others @ ..] => (poster, buffer, others),
        _ => return Err(ProgramError::NotEnoughAccountKeys),
    };
    signer(poster)?;
    let (_, t) = now()?;

    // Start: the document complete (its hash the buffer's), the signer's key from held accounts.
    let mut state = [0u8; ladder::STATE_LEN];
    {
        let b = buffer_of(buffer, id, poster)?;
        state.copy_from_slice(&b[bf::LADDER..bf::BODY]);
        if !ladder_started(&b) {
            let body = &b[bf::BODY..];
            if Sha.hashv_one(body) != b[bf::HASH..bf::HASH + 32] {
                return Err(refused(pqtlsn_attest::Error::Malformed("buffer incomplete or not its hash")));
            }
            let (key, msg, sig) = match kind {
                bf::KIND_ROOT_CRL | bf::KIND_PCK_CRL => {
                    let c = Crl::parse(body).map_err(refused)?;
                    let key = if kind == bf::KIND_ROOT_CRL {
                        ROOT
                    } else {
                        let issuer = others.get(1).ok_or(ProgramError::NotEnoughAccountKeys)?;
                        let r = held(issuer, id, wa::ca::LEN, &wa::ca::MAGIC)?;
                        Ca::new(&r[wa::ca::RECORD..]).map_err(refused)?.key()
                    };
                    (key, c.tbs, c.sig)
                }
                _ => {
                    let [_, signing, rc, ..] = others else { return Err(ProgramError::NotEnoughAccountKeys) };
                    (Ca::new(&tcb_signing(signing, rc, id, t)?).map_err(refused)?.key(), body, sig.ok_or(BAD)?)
                }
            };
            ladder::start(&mut state, &key, &Sha.hashv_one(msg), &sig, &w).map_err(refused)?;
        }
    }
    // Run the ladder while the budget lasts, keeping enough to finish.
    let mut bits = 0;
    ladder::step(&mut state, || {
        bits += 1;
        bits <= BITS_PER_POST
    })
    .map_err(refused)?;
    if ladder::remaining(&state) != 0 {
        let mut s = buffer.try_borrow_mut()?;
        return wr(&mut s, bf::LADDER, &state);
    }
    ladder::verified(&state).map_err(refused)?;
    {
        let b = buffer_of(buffer, id, poster)?;
        let body = &b[bf::BODY..];
        let ecdsa = Laddered(&state);
        match (kind, &mut *others) {
            (bf::KIND_ROOT_CRL, [crl, _system]) => crl_into(id, poster, crl, None, body, &ecdsa)?,
            (bf::KIND_PCK_CRL, [crl, issuer, _system]) => crl_into(id, poster, crl, Some(&*issuer), body, &ecdsa)?,
            (bf::KIND_TCB_INFO | bf::KIND_QE_IDENTITY, [acct, signing, rc, _system]) => {
                json_into(id, poster, acct, signing, rc, fmspc, &sig.ok_or(BAD)?, body, kind == bf::KIND_TCB_INFO, &ecdsa)?;
            }
            _ => return Err(ProgramError::NotEnoughAccountKeys),
        }
    }
    super::close_into(buffer, poster)
}
