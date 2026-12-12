//! Writes `sol/seat-lib/tests/data/soltx_fixture.json`: transactions as `sol/client` builds
//! them (`solana-message`, `solana-transaction`), with the instructions, signer seeds and blockhash
//! that made them, so `pqtlsn_sol_seat::soltx` is tested byte for byte against
//! them (`cargo test -p pqtlsn-sol-seat --test soltx`).
//!
//! ```text
//! cd sol && cargo run -p pqtlsn-sol-client --example soltx_fixture -- seat-lib/tests/data/soltx_fixture.json
//! ```
//!
//! Ed25519 signing is deterministic, so a rerun writes the same file.

use pqtlsn_attest::host::HostSha;
use pqtlsn_attest::{binding, test_pki};
use pqtlsn_sol_client::{attest, Ix};
use serde_json::{json, Value};

#[path = "../tests/common/mod.rs"]
mod common;
use solana_address::Address;
use solana_compute_budget_interface::ComputeBudgetInstruction;
use solana_instruction::{AccountMeta, Instruction};
use solana_keypair::Keypair;
use solana_signer::Signer;
use solana_transaction::Transaction;

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn ix_json(ix: &Instruction) -> Value {
    json!({
        "program": hex(ix.program_id.as_ref()),
        "accounts": ix.accounts.iter().map(|a| json!([hex(a.pubkey.as_ref()), a.is_signer, a.is_writable])).collect::<Vec<_>>(),
        "data": hex(&ix.data),
    })
}

/// The v1 transaction of SDK instructions, as `common::v1_tx` makes it of the client's.
fn v1_sdk(ixs: &[Instruction], signers: &[&Keypair], bh: solana_message::Hash) -> solana_transaction::versioned::VersionedTransaction {
    let msg = solana_message::v1::Message::try_compile_with_config(&signers[0].pubkey(), ixs, bh, common::v1_config(pqtlsn_sol_seat::soltx::CU_MAX))
        .unwrap();
    solana_transaction::versioned::VersionedTransaction::try_new(solana_message::VersionedMessage::V1(msg), signers).unwrap()
}

fn case(name: &str, version: &str, ixs: &[Instruction], seeds: &[[u8; 32]], blockhash: [u8; 32]) -> Value {
    let kps: Vec<Keypair> = seeds.iter().map(|s| Keypair::new_from_array(*s)).collect();
    let signers: Vec<&Keypair> = kps.iter().collect();
    let bh = solana_message::Hash::new_from_array(blockhash);
    let bytes = match version {
        "legacy" => wincode::serialize(&Transaction::new_signed_with_payer(ixs, Some(&kps[0].pubkey()), &signers, bh)).unwrap(),
        _ => wincode::serialize(&v1_sdk(ixs, &signers, bh)).unwrap(),
    };
    json!({
        "name": name,
        "version": version,
        "signer_seeds": seeds.iter().map(|s| hex(s)).collect::<Vec<_>>(),
        "blockhash": hex(&blockhash),
        "instructions": ixs.iter().map(ix_json).collect::<Vec<_>>(),
        "transaction": hex(&bytes),
    })
}

fn main() {
    let out = std::env::args().nth(1).expect("output path");
    let (owner_seed, payer_seed) = ([0x11u8; 32], [0x22u8; 32]);
    let owner = Keypair::new_from_array(owner_seed).pubkey();
    let payer = Keypair::new_from_array(payer_seed).pubkey();
    let program = Address::new_from_array([0x9d; 32]);
    let genesis = [0x5e; 32];
    let pk = [7u8; 40];
    let link = [0x1c; 32];

    // An attested seat's one transaction: CreateSeat, the precompile, RegisterAttestedSeat.
    let (slot, slot_hash) = (77u64, [0x51u8; 32]);
    let rd = binding::report_data(&HostSha, &program.to_bytes(), &genesis, &pk, &link, &slot_hash);
    let spec = test_pki::Spec { report_data: rd, ..test_pki::Spec::default() };
    let (quote, _) = test_pki::make(&spec);
    let create = attest::SeatArg::Create { genesis, pk, height: 16, expiry: 1_000_000 };
    let ix = Ix::new(program.to_bytes(), pqtlsn_sol_client::DREGG_MINT_MAINNET, [0; 32]);
    let (seat, register) =
        attest::register_seat(&ix, &owner.to_bytes(), &create, &quote, &link, b"seat.example:47910", slot, &pqtlsn_attest::TEST_ROOT_KEY).unwrap();
    let register = common::sdk_ixs(&register);
    let alone = common::sdk_ixs(
        &attest::register(&program.to_bytes(), &owner.to_bytes(), &seat, &quote, &link, b"seat.example:47910", slot, &pqtlsn_attest::TEST_ROOT_KEY)
            .unwrap(),
    );

    // Keys named several times with different flags, a read-only signer, a program also an account.
    let other = Address::new_from_array([0x01; 32]);
    let mixed = vec![
        ComputeBudgetInstruction::set_compute_unit_limit(1_400_000),
        Instruction {
            program_id: program,
            accounts: vec![
                AccountMeta::new_readonly(other, false),
                AccountMeta::new_readonly(owner, true),
                AccountMeta::new(Address::new_from_array([0xf0; 32]), false),
                AccountMeta::new_readonly(program, false),
            ],
            data: vec![1, 2, 3],
        },
        Instruction {
            program_id: Address::new_from_array([0x00; 32]),
            accounts: vec![AccountMeta::new(other, false), AccountMeta::new(payer, true), AccountMeta::new_readonly(owner, true)],
            data: (0..200u8).collect(),
        },
    ];
    let bh = [0xab; 32];
    let cases = json!([
        case("mixed, two signers", "legacy", &mixed, &[payer_seed, owner_seed], bh),
        case("mixed, two signers", "v1", &mixed, &[payer_seed, owner_seed], bh),
        case("create seat, legacy", "legacy", &register[..1], &[owner_seed], bh),
        case("create seat and register attested seat", "v1", &register, &[owner_seed], bh),
        case("register, another payer", "v1", &alone, &[payer_seed, owner_seed], [0x07; 32]),
    ]);
    let doc = json!({
        "generated_by": "sol/client/examples/soltx_fixture.rs (solana-message 4.6, solana-transaction 4.3)",
        "cases": cases,
    });
    std::fs::write(&out, serde_json::to_string_pretty(&doc).unwrap() + "\n").unwrap();
    println!("wrote {out}");
}
