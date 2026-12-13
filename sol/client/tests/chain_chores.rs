//! Chores the client sends or reads against the chain, on the base program in LiteSVM behind
//! JSON-RPC (`common::rpc`): a prover's `close_buffer` when its buffer is already gone, and the
//! sponsorships a feeds keeper finds for its topic.
//!
//! ```text
//! (cd sol/program && cargo-build-sbf --arch v3)
//! (cd sol && cargo test -p pqtlsn-sol-client --test chain_chores)
//! ```

mod common;

use common::rpc::*;
use common::*;
use pqtlsn_feeds_read::layout::{latest as la, sponsorship as sp};
use pqtlsn_sol_client::ctx::{Ctx, Global};
use pqtlsn_sol_client::finish::close_buffer_as;
use pqtlsn_sol_client::out::Out;
use pqtlsn_sol_client::DREGG_MINT_MAINNET;
use pqtlsn_sol_seat::chain::base58;
use pqtlsn_sol_wire::account::request as rq;
use std::path::PathBuf;
use std::sync::Arc;

/// A cluster behind JSON-RPC and a profile on it whose keypair is funded.
fn cluster(tag: &str) -> (Arc<Validator>, Ctx) {
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!("chain-chores-{tag}-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    std::env::set_var("PQTLSN_SOL_HOME", dir.join("home"));
    let v = Validator::new();
    let rpc = v.serve();
    let kp_path = dir.join("me.json");
    let kp = pqtlsn_sol_client::keys::new_keypair(&kp_path).unwrap();
    v.svm.lock().unwrap().airdrop(&kp.address(), 1_000_000_000).unwrap();
    let profiles = dir.join("profiles.toml");
    std::fs::write(
        &profiles,
        format!(
            "default = \"me\"\n[me]\ncluster = \"local\"\nrpc = [\"{rpc}\"]\ngenesis = \"{}\"\ncommitment = \"confirmed\"\nkeypair = {:?}\nmint = \"{}\"\nbuilder = \"{}\"\nprograms = {{ base = \"{}\" }}\n",
            base58(&GENESIS),
            kp_path.display().to_string(),
            base58(&DREGG_MINT_MAINNET),
            rq::BUILDER_OWNER_MAINNET,
            base58(&PROGRAM),
        ),
    )
    .unwrap();
    let ctx = Ctx::load(&Global { profile: Some("me".into()), profiles: Some(profiles), yes: true, ..Global::default() }).unwrap();
    (v, ctx)
}

/// Devnet, 2026-12-12 (request oKXGrAuY): the requester's `open+settle+close` closed the prover's
/// buffer with the request, as the program lets anyone after settlement (the rent to the buffer's
/// maker); the prover's own `close_buffer` chore then named an account that no longer existed, the
/// program refused it as not its account (InvalidAccountData), and the prover logged FAILED. Its
/// buffer for a request whose account is gone closes, the rent back; asked again with the buffer
/// gone, the chore is done and sends nothing.
#[test]
fn a_prover_buffer_closed_by_another_is_done_not_failed() {
    let (v, ctx) = cluster("buffer");
    let me = ctx.keypair().unwrap();
    let req = unique();
    let buffer = ctx.ix().unwrap().pdas.buffer(&me.address(), &req);
    v.svm.lock().unwrap().set_account(buffer, account(&PROGRAM, 5_000_000, vec![0; rq::BUFFER_RECORDS + 64])).unwrap();
    let out = Out::new(true);
    let before = v.landed.lock().unwrap().len();
    let landed = close_buffer_as(&ctx, &me, &req, &out).expect("an orphan buffer closes");
    assert!(landed.is_some(), "the close landed");
    assert!(v.data(&buffer).is_none(), "the buffer is gone");
    assert_eq!(v.landed.lock().unwrap().len(), before + 1);
    let again = close_buffer_as(&ctx, &me, &req, &out);
    assert!(matches!(again, Ok(None)), "a buffer already closed is done: {:?}", again.map(|l| l.is_some()));
    assert_eq!(v.landed.lock().unwrap().len(), before + 1, "nothing more was sent");
}

/// Devnet, 2026-12-12 (run 09): `feeds keep --seat X` with no `--sponsorship` recorded its readings
/// with no sponsorship, and the topic's sponsorship paid nothing. The keeper now finds the topic's
/// sponsorships itself: every sponsorship account of the feeds program naming the topic, none of
/// another topic, nor the topic's other accounts (a Latest names it at the same offset), nor a
/// sponsorship-shaped account another program owns.
#[test]
fn a_feeds_keeper_finds_its_topics_sponsorships() {
    let (v, ctx) = cluster("sponsorships");
    let feeds = unique();
    let (topic, other) = (unique(), unique());
    let shaped = |magic: &[u8; 8], at: usize, t: &Address| {
        let mut d = vec![0u8; 400];
        d[..8].copy_from_slice(magic);
        d[at..at + 32].copy_from_slice(t);
        d
    };
    let mine: Vec<Address> = (0..3).map(|_| unique()).collect();
    {
        let mut svm = v.svm.lock().unwrap();
        for s in &mine {
            svm.set_account(*s, account(&feeds, 1_000_000, shaped(&sp::MAGIC, sp::TOPIC, &topic))).unwrap();
        }
        svm.set_account(unique(), account(&feeds, 1_000_000, shaped(&sp::MAGIC, sp::TOPIC, &other))).unwrap();
        svm.set_account(unique(), account(&feeds, 1_000_000, shaped(&la::MAGIC, la::TOPIC, &topic))).unwrap();
        svm.set_account(unique(), account(&unique(), 1_000_000, shaped(&sp::MAGIC, sp::TOPIC, &topic))).unwrap();
    }
    let mut want = mine.clone();
    want.sort_unstable();
    assert_eq!(pqtlsn_sol_client::feeds::sponsorships_of(&ctx.chain, &feeds, &topic).unwrap(), want);
    assert_eq!(pqtlsn_sol_client::feeds::sponsorships_of(&ctx.chain, &feeds, &unique()).unwrap(), Vec::<Address>::new());
}

/// Audit [F-05]: a malicious submitter (or seat owner) enables Token-2022 `MemoTransfer`
/// (`RequiredMemoTransfers`, extension 8) on its ATA after `Commit` to block `Reopen` and `Settle`.
/// Without changing on-chain program bytes, `finish::reopen_as` and `finish::settle_as` detect the
/// memo-gated ATA, create (or reuse) a clean 165-byte deterministic auxiliary Token-2022 account
/// owned by the payee via `AllocateWithSeed` + `InitializeAccount3`, and step forward to a fresh
/// slot if the payee subsequently enables `MemoTransfer` on an earlier auxiliary account too.
#[test]
fn memo_transfer_poisoned_atas_cannot_block_reopen_or_settle() {
    use pqtlsn_sol_client::finish::{reopen_as, settle_as};
    use pqtlsn_sol_client::{associated_token, token, TOKEN_2022};
    use pqtlsn_sol_wire::account::request::builder_share;

    let (v, ctx) = cluster("memo-transfer");
    let me = ctx.keypair().unwrap();
    let ix = ctx.ix().unwrap();
    let out = Out::new(true);

    let requester = me.address();
    let submitter = unique();
    let seat = unique();
    let seat_owner = unique();
    let builder_wallet = ctx.builder().unwrap();

    let (prover_fee, seat_fee) = (69_000_000u64, 67_000_000u64);
    let (bp, bs) = (builder_share(prover_fee), builder_share(seat_fee));
    let bond = seat_fee + bs;
    let escrow_total = prover_fee + seat_fee + bp + bs + bond;

    let requester_ata = associated_token(&requester, &DREGG_MINT_MAINNET);
    let builder_ata = associated_token(&builder_wallet, &DREGG_MINT_MAINNET);
    let submitter_ata = associated_token(&submitter, &DREGG_MINT_MAINNET);
    let seat_owner_ata = associated_token(&seat_owner, &DREGG_MINT_MAINNET);

    let memo_ata = |owner: &Address| {
        let mut d = token::associated_account(&DREGG_MINT_MAINNET, owner, 0);
        // Extension 8 = MemoTransfer, length 1, require_incoming_transfer_memos = 1.
        d.extend([8, 0, 1, 0, 1]);
        d
    };

    // Plant requester & builder clean ATAs, and memo-poisoned submitter & seat_owner ATAs.
    {
        let mut svm = v.svm.lock().unwrap();
        svm.set_account(requester_ata, account(&TOKEN_2022, 10_000_000, token::associated_account(&DREGG_MINT_MAINNET, &requester, 0))).unwrap();
        svm.set_account(builder_ata, account(&TOKEN_2022, 10_000_000, token::associated_account(&DREGG_MINT_MAINNET, &builder_wallet, 0))).unwrap();
        svm.set_account(submitter_ata, account(&TOKEN_2022, 10_000_000, memo_ata(&submitter))).unwrap();
        svm.set_account(seat_owner_ata, account(&TOKEN_2022, 10_000_000, memo_ata(&seat_owner))).unwrap();
    }

    let seed_request = |nonce: u64, state: u8, commit_by: u64, deadline: u64| -> Address {
        let (req, bumps) = ix.pdas.request_bumps(&requester, nonce);
        let escrow = ix.pdas.escrow(&req);
        let mut d = vec![0u8; pqtlsn_sol_program::tail::len(1, 1)];
        d[..8].copy_from_slice(&rq::MAGIC);
        d[rq::STATE] = state;
        d[rq::BUMP] = bumps.request;
        d[rq::ESCROW_BUMP] = bumps.escrow;
        d[rq::MODE] = rq::MODE_POOL;
        d[rq::ENGINE] = pqtlsn_wire::statement::ENGINE_AUTHENTICATED;
        d[rq::N_SEATS] = 1;
        d[rq::N_QUERIES] = 1;
        d[rq::N_REQUESTS] = 1;
        d[rq::CHECK] = rq::CHECK_TAGS;
        d[rq::NONCE..rq::NONCE + 8].copy_from_slice(&nonce.to_le_bytes());
        d[rq::REQUESTER..rq::REQUESTER + 32].copy_from_slice(&requester);
        d[rq::SEAT..rq::SEAT + 32].copy_from_slice(&seat);
        d[rq::SUBMITTER..rq::SUBMITTER + 32].copy_from_slice(&submitter);
        d[rq::SEAT_OWNER..rq::SEAT_OWNER + 32].copy_from_slice(&seat_owner);
        d[rq::PAYER..rq::PAYER + 32].copy_from_slice(&requester);
        d[rq::DEADLINE_SLOT..rq::DEADLINE_SLOT + 8].copy_from_slice(&deadline.to_le_bytes());
        d[rq::PROVER_FEE..rq::PROVER_FEE + 8].copy_from_slice(&prover_fee.to_le_bytes());
        d[rq::SEAT_FEE..rq::SEAT_FEE + 8].copy_from_slice(&seat_fee.to_le_bytes());
        d[rq::BUILDER_ON_PROVER..rq::BUILDER_ON_PROVER + 8].copy_from_slice(&bp.to_le_bytes());
        d[rq::BUILDER_ON_SEAT..rq::BUILDER_ON_SEAT + 8].copy_from_slice(&bs.to_le_bytes());
        d[rq::BUILDER_WALLET..rq::BUILDER_WALLET + 32].copy_from_slice(&builder_wallet);
        d[rq::SEATS..rq::SEATS + 32].copy_from_slice(&seat);
        d[rq::COMMIT_BY..rq::COMMIT_BY + 8].copy_from_slice(&commit_by.to_le_bytes());
        let mut svm = v.svm.lock().unwrap();
        svm.set_account(req, account(&PROGRAM, 10_000_000, d)).unwrap();
        svm.set_account(escrow, account(&TOKEN_2022, 10_000_000, token::account(&DREGG_MINT_MAINNET, &req, escrow_total))).unwrap();
        req
    };

    // 1. Reopen past release_end (before deadline): raw Reopen against memo-gated ATA fails in
    //    Token-2022 CPI, proving the attack is live; finish::reopen_as routes around it cleanly.
    let commit_by = 1_100;
    let release_end = rq::release_end(commit_by);
    let req1 = seed_request(1, rq::COMMITTED, commit_by, release_end + 500);
    v.warp(release_end + 1);
    let raw_err = ctx.chain.send("raw_reopen", &[ix.reopen(req1, submitter_ata)], &[&me]).unwrap_err().to_string();
    assert!(raw_err.contains("Custom(32)") || raw_err.contains("Memo") || raw_err.contains("memo"), "expected MemoRequired failure, got: {raw_err}");

    reopen_as(&ctx, &me, &req1, &out).expect("reopen_as bypasses MemoTransfer ATA");
    let d1 = v.data(&req1).unwrap();
    assert_eq!(d1[rq::STATE], rq::OPEN, "request reopened");
    assert_eq!(d1[rq::STRUCK], 1, "silent seat struck");
    let (prover_aux0, _) = token::aux_address(&requester, &submitter, &DREGG_MINT_MAINNET, 0);
    assert_eq!(token::amount(&v.data(&prover_aux0).unwrap()), bond, "bond returned to clean aux_0 owned by submitter");

    // 2. Settle of an expired unreleased commitment reuses prover_aux0 without creating a new
    //    account and returns bond + refunds requester.
    let req2 = seed_request(2, rq::COMMITTED, commit_by, release_end + 10);
    v.warp(release_end + 11);
    let req_before = token::amount(&v.data(&requester_ata).unwrap());
    settle_as(&ctx, &me, &req2, false, &out).expect("settle_as reuses clean prover aux_0");
    assert_eq!(v.data(&req2).unwrap()[rq::SETTLED], 1);
    assert_eq!(token::amount(&v.data(&prover_aux0).unwrap()), 2 * bond, "bond credited to reused aux_0");
    assert_eq!(token::amount(&v.data(&requester_ata).unwrap()) - req_before, prover_fee + seat_fee + bp + bs);

    // 3. Even if submitter subsequently enables MemoTransfer on aux_0 too, AND seat_owner also has
    //    MemoTransfer on its ATA, Settle of a FULFILLED request steps submitter to aux_1 and pays
    //    seat_owner into seat_owner's clean aux_0.
    {
        let mut poisoned_aux0 = v.data(&prover_aux0).unwrap();
        poisoned_aux0.push(2); // AccountType::Account
        poisoned_aux0.extend([8, 0, 1, 0, 1]); // MemoTransfer enabled
        let mut svm = v.svm.lock().unwrap();
        svm.set_account(prover_aux0, account(&TOKEN_2022, 10_000_000, poisoned_aux0)).unwrap();
    }
    let req3 = seed_request(3, rq::FULFILLED, commit_by, release_end + 500);
    settle_as(&ctx, &me, &req3, false, &out).expect("settle_as steps to aux_1 and pays memo-gated seat owner");
    assert_eq!(v.data(&req3).unwrap()[rq::SETTLED], 1);
    let (prover_aux1, _) = token::aux_address(&requester, &submitter, &DREGG_MINT_MAINNET, 1);
    let (seat_aux0, _) = token::aux_address(&requester, &seat_owner, &DREGG_MINT_MAINNET, 0);
    assert_eq!(token::amount(&v.data(&prover_aux1).unwrap()), prover_fee + bond, "prover fee + bond paid to aux_1");
    assert_eq!(token::amount(&v.data(&seat_aux0).unwrap()), seat_fee, "seat fee paid to clean seat_owner aux_0");
    assert_eq!(token::amount(&v.data(&builder_ata).unwrap()), bp + bs, "builders paid cleanly");
}
