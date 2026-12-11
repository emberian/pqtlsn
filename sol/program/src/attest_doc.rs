//! `POST_ATTEST_DOC`: a seat's owner records where the seat's SNP or Nitro attestation document
//! is and its SHA-256 (`pqtlsn_sol_wire::attest_doc`). The program checks nothing of the document
//! (P-384, which it cannot verify): the record is the owner's claim, in its own account type, so
//! `attested_seat` never reads it. Readers check the document off-chain.

use super::{check, create_pda, seat_live, signer, wr, BAD, SIGNER, STATE};
use crate::chain;
use pinocchio::account::AccountView;
use pinocchio::address::Address;
use pinocchio::error::ProgramError;
use pinocchio::ProgramResult;
use pqtlsn_sol_wire::account::seat as st;
use pqtlsn_sol_wire::attest_doc::{self as wd, record as rc};

/// `[owner s w, seat, record w, system]`: only the seat's owner, while the seat is live. The record
/// takes the seat's current Jorts key, so it speaks for that key only, and names the seat
/// account's link key (as `RegisterAttestedSeat` requires of a quote): a document binding another
/// key would vouch for a seat provers never reach.
pub(super) fn post(id: &Address, a: &mut [AccountView], d: &[u8]) -> ProgramResult {
    let [owner, seat, record, _system] = a else { return Err(ProgramError::NotEnoughAccountKeys) };
    signer(owner)?;
    let (platform, link, digest, uri) = wd::post_parts(d).ok_or(BAD)?;
    let (slot, _) = chain::clock()?;
    let pk: [u8; 40] = {
        check(seat, id, st::LEN, &st::MAGIC)?;
        let s = seat.try_borrow()?;
        if s[st::OWNER..st::OWNER + 32] != *owner.address().as_array() {
            return Err(SIGNER);
        }
        seat_live(&s, slot)?;
        if s[st::LINK_KEY..st::LINK_KEY + 32] != *link {
            return Err(BAD);
        }
        s[st::PK_SEED..st::PK_SEED + 40].try_into().map_err(|_| STATE)?
    };
    let seat_addr = *seat.address().as_array();
    let bump = if record.data_len() == 0 {
        create_pda(id, owner, record, &[wd::DOC_SEED, &seat_addr], rc::LEN, id)?
    } else {
        check(record, id, rc::LEN, &rc::MAGIC)?;
        let h = record.try_borrow()?;
        if h[rc::SEAT..rc::SEAT + 32] != seat_addr {
            return Err(STATE);
        }
        h[rc::BUMP]
    };
    let mut r = record.try_borrow_mut()?;
    r.fill(0);
    wr(&mut r, 0, &rc::MAGIC)?;
    wr(&mut r, rc::SEAT, &seat_addr)?;
    r[rc::PLATFORM] = platform;
    wr(&mut r, rc::PK, &pk)?;
    wr(&mut r, rc::LINK_KEY_HASH, link)?;
    wr(&mut r, rc::DOC_DIGEST, digest)?;
    wr(&mut r, rc::SLOT, &slot.to_le_bytes())?;
    r[rc::URI_LEN] = u8::try_from(uri.len()).map_err(|_| BAD)?;
    wr(&mut r, rc::URI, uri)?;
    r[rc::BUMP] = bump;
    chain::log_data(&[&b"attest-doc"[..], &seat_addr, &[platform], digest]);
    Ok(())
}
