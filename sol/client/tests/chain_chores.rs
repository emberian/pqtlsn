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
