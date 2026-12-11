//! The off-chain attested seat's document record (`pqtlsn_sol_wire::attest_doc`): its address and
//! the owner's `POST_ATTEST_DOC` instruction. The document itself is checked off-chain
//! (`pqtlsn-tee-offchain`); the program records only where it is and its SHA-256.

use pqtlsn_sol_wire::attest_doc as wd;
use solana_address::Address;
use solana_instruction::{AccountMeta, Instruction};

/// The seat's document record, PDA `[DOC_SEED, seat]`.
#[must_use]
pub fn record_address(program: &Address, seat: &Address) -> Address {
    Address::find_program_address(&[wd::DOC_SEED, seat.as_ref()], program).0
}

/// `POST_ATTEST_DOC`: the seat's `owner` records that the seat's `platform` (`PLATFORM_SNP` or
/// `PLATFORM_NITRO`) document, binding the link key `link_key_hash`, has SHA-256 `doc_digest` and
/// is at `uri`. `None` if the platform is not one of the two or the URI is empty or longer than
/// `MAX_URI` bytes.
#[must_use]
pub fn post(
    program: &Address,
    owner: &Address,
    seat: &Address,
    platform: u8,
    link_key_hash: &[u8; 32],
    doc_digest: &[u8; 32],
    uri: &[u8],
) -> Option<Instruction> {
    let mut data = vec![wd::POST_ATTEST_DOC, platform];
    data.extend_from_slice(link_key_hash);
    data.extend_from_slice(doc_digest);
    data.push(u8::try_from(uri.len()).ok()?);
    data.extend_from_slice(uri);
    wd::post_parts(&data[1..])?;
    Some(Instruction {
        program_id: *program,
        accounts: vec![
            AccountMeta::new(*owner, true),
            AccountMeta::new_readonly(*seat, false),
            AccountMeta::new(record_address(program, seat), false),
            AccountMeta::new_readonly(crate::SYSTEM, false),
        ],
        data,
    })
}
