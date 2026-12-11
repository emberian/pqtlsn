//! `POST_ATTEST_DOC` in LiteSVM: only a seat's owner writes the seat's SNP/Nitro document record,
//! the record takes the seat's current key, and it is never read as a (TDX) attestation.
//!
//! Loads the production program (`SOL_PQTLSN_SO`, default `target/deploy/pqtlsn_sol_program.so`;
//! build it as `sol/DEPLOY.md` says).

use litesvm::LiteSVM;
use pqtlsn_sol_client::{attest_doc, v1_transaction, Ix};
use pqtlsn_sol_wire::attest as wa;
use pqtlsn_sol_wire::attest_doc::{self as wd, record as rc};
use solana_address::Address;
use solana_instruction::Instruction;
use solana_keypair::Keypair;
use solana_signer::Signer;
use std::path::PathBuf;

const GENESIS: [u8; 32] = [0x5e; 32];
const PK: [u8; 40] = [0x4b; 40];
const LINK: [u8; 32] = [0x1c; 32];
const URI: &[u8] = b"https://seat.example/attestation/nitro.cbor";

fn so() -> PathBuf {
    std::env::var_os("SOL_PQTLSN_SO")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../target/deploy/pqtlsn_sol_program.so"))
}

struct W {
    svm: LiteSVM,
    program: Address,
}

impl W {
    fn new() -> Self {
        let mut svm = LiteSVM::new();
        let program = Address::new_from_array([0x9d; 32]);
        let so = so();
        svm.add_program_from_file(program, &so).unwrap_or_else(|e| panic!("load {}: {e:?} (build it: see sol/DEPLOY.md)", so.display()));
        let mut clock: solana_clock::Clock = svm.get_sysvar();
        clock.slot = 1_000;
        svm.set_sysvar(&clock);
        Self { svm, program }
    }

    fn funded(&mut self) -> Keypair {
        let k = Keypair::new();
        self.svm.airdrop(&k.pubkey(), 10_000_000_000).unwrap();
        k
    }

    fn send(&mut self, signer: &Keypair, ixs: &[Instruction]) -> Result<u64, String> {
        self.svm.expire_blockhash();
        let tx = v1_transaction(ixs, &[signer], self.svm.latest_blockhash())?;
        self.svm.send_transaction(tx).map(|m| m.compute_units_consumed).map_err(|e| format!("{:?} {}", e.err, e.meta.logs.join("\n")))
    }

    fn seat(&mut self, owner: &Keypair, pk: &[u8; 40]) -> Address {
        let ix = Ix::new(self.program);
        let create = ix.create_seat(owner.pubkey(), &GENESIS, pk, 1_000_000, &[0x1c; 32]);
        self.send(owner, &[create]).unwrap();
        ix.pdas.seat(&owner.pubkey(), &GENESIS, pk, 1_000_000, &[0x1c; 32])
    }

    fn data(&self, a: &Address) -> Vec<u8> {
        self.svm.get_account(a).map(|a| a.data).unwrap_or_default()
    }
}

#[test]
fn only_the_owner_writes_a_document_record_and_it_is_no_attestation() {
    let mut w = W::new();
    let owner = w.funded();
    let stranger = w.funded();
    let seat = w.seat(&owner, &PK);
    let record = attest_doc::record_address(&w.program, &seat);
    let digest = [0xd0; 32];

    // A stranger can neither create the record nor name the owner without the owner's signature.
    let by_stranger = attest_doc::post(&w.program, &stranger.pubkey(), &seat, wd::PLATFORM_NITRO, &LINK, &digest, URI).unwrap();
    let err = w.send(&stranger, std::slice::from_ref(&by_stranger)).unwrap_err();
    assert!(err.contains("MissingRequiredSignature"), "{err}");
    assert!(w.data(&record).is_empty());

    // The owner writes it.
    let by_owner = attest_doc::post(&w.program, &owner.pubkey(), &seat, wd::PLATFORM_NITRO, &LINK, &digest, URI).unwrap();
    let cu = w.send(&owner, &[by_owner]).unwrap();
    println!("PostAttestDoc (create) {cu} CU");
    let r = w.data(&record);
    assert_eq!(r.len(), rc::LEN);
    assert_eq!(&r[..8], &rc::MAGIC);
    assert_eq!(&r[rc::SEAT..rc::SEAT + 32], seat.as_ref());
    assert_eq!(r[rc::PLATFORM], wd::PLATFORM_NITRO);
    assert_eq!(&r[rc::PK..rc::PK + 40], &PK[..], "the program took the seat's current key");
    assert_eq!(&r[rc::LINK_KEY_HASH..rc::LINK_KEY_HASH + 32], &LINK);
    assert_eq!(&r[rc::DOC_DIGEST..rc::DOC_DIGEST + 32], &digest);
    assert_eq!(&r[rc::URI..rc::URI + usize::from(r[rc::URI_LEN])], URI);
    assert_eq!(u64::from_le_bytes(r[rc::SLOT..rc::SLOT + 8].try_into().unwrap()), 1_000);

    // A reader finds the claim; the TDX consumer check never accepts it.
    let s = w.data(&seat);
    let claim = wd::claimed_document(seat.as_array(), &s, &r, 1_000).expect("a live claim");
    assert_eq!((claim.platform, claim.doc_digest, claim.uri), (wd::PLATFORM_NITRO, &digest, URI));
    let now = w.svm.get_sysvar::<solana_clock::Clock>().unix_timestamp;
    for root in [wa::INTEL_ROOT, wa::TEST_ROOT] {
        assert!(wa::attested_seat(seat.as_array(), &s, &r, 1_000, now, &root).is_none());
    }
    // Nor does the TDX attestation account exist for this seat.
    assert!(w.data(&pqtlsn_sol_client::attest::attestation_address(&w.program, &seat)).is_empty());

    // The stranger cannot overwrite it either; the owner can.
    let err = w.send(&stranger, &[by_stranger]).unwrap_err();
    assert!(err.contains("MissingRequiredSignature"), "{err}");
    let snp = attest_doc::post(&w.program, &owner.pubkey(), &seat, wd::PLATFORM_SNP, &LINK, &[0xd1; 32], b"https://seat.example/snp.bin").unwrap();
    w.send(&owner, &[snp]).unwrap();
    let r = w.data(&record);
    assert_eq!((r[rc::PLATFORM], r[rc::DOC_DIGEST], r[rc::URI_LEN]), (wd::PLATFORM_SNP, 0xd1, 28));
    assert!(r[rc::URI + 28..rc::BUMP].iter().all(|&b| b == 0), "the longer URI it replaced is gone");

    // The owner of another seat cannot write this seat's record through its own seat.
    let other_seat = w.seat(&stranger, &[0x4c; 40]);
    let mut cross = attest_doc::post(&w.program, &stranger.pubkey(), &other_seat, wd::PLATFORM_SNP, &LINK, &[0xd2; 32], URI).unwrap();
    cross.accounts[2].pubkey = record;
    let err = w.send(&stranger, &[cross]).unwrap_err();
    assert!(err.contains("InvalidAccountData"), "{err}");
    assert_eq!(w.data(&record)[rc::DOC_DIGEST], 0xd1);

    // A record naming a link key other than the seat account's is refused (Kimi money F8).
    let other_link = attest_doc::post(&w.program, &owner.pubkey(), &seat, wd::PLATFORM_SNP, &[0x1d; 32], &[0xd3; 32], URI).unwrap();
    assert!(w.send(&owner, &[other_link]).unwrap_err().contains("InvalidInstructionData"));
    assert_eq!(w.data(&record)[rc::DOC_DIGEST], 0xd1);

    // A platform that is not SNP or Nitro is refused (the builder refuses it too).
    assert!(attest_doc::post(&w.program, &owner.pubkey(), &seat, wa::PLATFORM_TDX, &LINK, &digest, URI).is_none());
    let mut tdx = attest_doc::post(&w.program, &owner.pubkey(), &seat, wd::PLATFORM_SNP, &LINK, &digest, URI).unwrap();
    tdx.data[1] = wa::PLATFORM_TDX;
    assert!(w.send(&owner, &[tdx]).unwrap_err().contains("InvalidInstructionData"));
}
