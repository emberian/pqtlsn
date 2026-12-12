//! A keeper whose seat refuses its session at the hello, against a cluster in this process (the
//! base program built for SBF in LiteSVM behind JSON-RPC, `common::rpc`), a real seat served by
//! `pqtlsn-sol seat run`'s own code whose session cap is zero (every session refused as busy: the
//! verdict a seat holding a prepared session gives a batch sized for its whole budget, the devnet
//! keeper of 2026-12-12), and the stand-in TLS 1.3 servers of `pqtlsn-test-support`.
//!
//! * [`a_keeper_refused_at_the_hello_pays_for_one_request_and_backs_off`]: the batch's request is
//!   made once; the next round backs off from the seat instead of making another, a keeper started
//!   afresh answers the same request again, and one too near its deadline is waited out;
//! * [`request_create_takes_the_values_kind_from_its_probe`]: `request create` without `--type`
//!   declares the kind the probe's answer holds at the pointer (a string here), and with `--type`
//!   the one named.
//!
//! ```text
//! (cd sol && cargo test -p pqtlsn-sol-client --test keeper_refused -- <name> --exact)
//! ```

mod common;

use common::rpc::*;
use common::*;
use pqtlsn_cli::notarize::Request;
use pqtlsn_crypto::tls13::{CipherSuite, NamedGroup};
use pqtlsn_sol_client::answer::{self, Question};
use pqtlsn_sol_client::cli::sentry::{keep_batch, keeper_answer, Budgets, Held, KeptBatch, SeatMemory};
use pqtlsn_sol_client::ctx::{Ctx, Global};
use pqtlsn_sol_client::keeper::{self, KeepArgs, Keeper};
use pqtlsn_sol_client::out::{b58, Out};
use pqtlsn_sol_client::profile::Res;
use pqtlsn_sol_client::sentry::Proving;
use pqtlsn_sol_client::{cli, profile, token, DREGG_MINT_MAINNET, TOKEN_2022};
use pqtlsn_sol_seat::chain::base58;
use pqtlsn_sol_wire::account::request as rq;
use pqtlsn_test_support as support;
use serde_json::{json, Value};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::PathBuf;
use std::sync::{Arc, OnceLock};
use std::time::Duration;

const FUNDED: u64 = 1_000_000_000_000_000;
/// What the closing stand-in answers: a number at `/data/price`, a string at `/data/owner`.
const RESPONSE: &[u8] = b"HTTP/1.1 200 OK\r\nDate: Wed, 09 Dec 2026 07:00:00 GMT\r\nContent-Type: application/json\r\nContent-Length: 40\r\nConnection: close\r\n\r\n{\"data\":{\"price\":12345,\"owner\":\"alice\"}}";
/// The keep-alive stand-in's body length (`support::server::KeepAlive::three`).
const BATCH_BODY: usize = 200;
/// The readings of the keeper's batch.
const READINGS: usize = 4;

struct World {
    v: Arc<Validator>,
    profiles: PathBuf,
    /// The seat whose session cap is zero.
    busy: Address,
    /// The stand-in that answers with `close_notify`, and the one that keeps a connection alive.
    closing: u16,
    kept: u16,
    /// A stand-in that completes a handshake in either suite (the others take ChaCha20-Poly1305 only).
    both: u16,
}

fn free_port() -> u16 {
    TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port()
}

fn wait_listening(port: u16) {
    for _ in 0..600 {
        if TcpStream::connect(("127.0.0.1", port)).is_ok() {
            return;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    panic!("nothing listens on {port}");
}

const PARTIES: [&str; 4] = ["seats", "keeper", "creator", "typed"];

fn global(w: &World, party: &str) -> Global {
    Global { profile: Some(party.into()), profiles: Some(w.profiles.clone()), yes: true, ..Global::default() }
}

fn ctx(w: &World, party: &str) -> Ctx {
    Ctx::load(&global(w, party)).unwrap()
}

fn token_account(owner: &Address, amount: u64) -> solana_account::Account {
    account(&TOKEN_2022, 10_000_000, token::associated_account(&DREGG_MINT_MAINNET, owner, amount))
}

fn world() -> &'static World {
    static W: OnceLock<World> = OnceLock::new();
    W.get_or_init(|| {
        let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!("keeper-refused-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        std::env::set_var("PQTLSN_SOL_HOME", dir.join("home"));
        let v = Validator::new();
        let rpc = v.serve();
        let (pki, key_der) = support::server::pki_named(support::HOST);
        let root = dir.join("root.der");
        std::fs::write(&root, &pki.root_der).unwrap();
        let (g, s) = (NamedGroup::X25519MlKem768, CipherSuite::ChaCha20Poly1305Sha256);
        let closing = {
            let pki = support::server::pki_from_der(pki.root_der.clone(), pki.leaf_der().to_vec(), &key_der);
            let l = TcpListener::bind("127.0.0.1:0").unwrap();
            let port = l.local_addr().unwrap().port();
            std::thread::spawn(move || support::server::serve_forever_with(l, pki, g, s, Arc::new(|| RESPONSE.to_vec())));
            port
        };
        let kept = {
            let pki = support::server::pki_from_der(pki.root_der.clone(), pki.leaf_der().to_vec(), &key_der);
            let l = TcpListener::bind("127.0.0.1:0").unwrap();
            let port = l.local_addr().unwrap().port();
            let shape = support::server::Shape::KeepAlive(support::server::KeepAlive::three(BATCH_BODY));
            std::thread::spawn(move || support::server::serve_forever_shaped(l, pki, g, s, shape));
            port
        };
        let both = {
            let pki = support::server::pki_from_der(pki.root_der.clone(), pki.leaf_der().to_vec(), &key_der);
            let l = TcpListener::bind("127.0.0.1:0").unwrap();
            let port = l.local_addr().unwrap().port();
            std::thread::spawn(move || support::server::serve_forever_any_suite(l, pki, g, Arc::new(|| RESPONSE.to_vec())));
            port
        };
        let mut text = String::from("default = \"keeper\"\n");
        for party in PARTIES {
            let kp = dir.join(format!("{party}.json"));
            let k = pqtlsn_sol_client::keys::new_keypair(&kp).unwrap();
            {
                let mut svm = v.svm.lock().unwrap();
                svm.airdrop(&k.address(), 1_000_000_000_000).unwrap();
                svm.set_account(pqtlsn_sol_client::associated_token(&k.address(), &DREGG_MINT_MAINNET), token_account(&k.address(), FUNDED)).unwrap();
            }
            text.push_str(&format!(
                "[{party}]\ncluster = \"local\"\nrpc = [\"{rpc}\"]\ngenesis = \"{}\"\ncommitment = \"confirmed\"\nkeypair = {:?}\nmint = \"{}\"\nbuilder = \"{}\"\nprograms = {{ base = \"{}\" }}\nserver_roots = [{:?}]\n",
                base58(&GENESIS),
                kp.display().to_string(),
                base58(&DREGG_MINT_MAINNET),
                rq::BUILDER_OWNER_MAINNET,
                base58(&PROGRAM),
                root.display().to_string(),
            ));
        }
        let profiles = dir.join("profiles.toml");
        std::fs::write(&profiles, text).unwrap();
        let builder = pqtlsn_sol_wire::base58_32(rq::BUILDER_OWNER_MAINNET.as_bytes());
        v.svm.lock().unwrap().set_account(pqtlsn_sol_client::associated_token(&builder, &DREGG_MINT_MAINNET), token_account(&builder, 0)).unwrap();
        let mut w = World { v, profiles, busy: [0; 32], closing, kept, both };
        // The seat, made by `seat create`'s code; it serves no session at all (`max_sessions = 0`):
        // every hello it reaches its admission with is refused as busy.
        let port = free_port();
        {
            let mut c = ctx(&w, "seats");
            cli::seat::create(&mut c, "busy", &format!("127.0.0.1:{port}"), None, &mut Out::new(true)).unwrap();
        }
        let mut file = profile::Profiles::load(&w.profiles).unwrap();
        let mut seats = file.profiles["seats"].seats.clone();
        let s = seats.get_mut("busy").unwrap();
        let serve = s.serve.as_mut().unwrap();
        serve.roots = Some(pqtlsn_cli::daemon::RootsConfig::Files(vec![root.clone()]));
        serve.max_sessions = Some(0);
        serve.limits.get_or_insert_with(Default::default).prepared = None;
        w.busy = pqtlsn_sol_client::net::addr("seat", s.account.as_ref().unwrap()).unwrap();
        for p in file.profiles.values_mut() {
            p.seats.clone_from(&seats);
        }
        file.save(&w.profiles).unwrap();
        let g = global(&w, "seats");
        std::thread::spawn(move || {
            let c = <cli::Cli as clap::Parser>::try_parse_from(["pqtlsn-sol", "seat", "run", "busy"]).unwrap();
            let cli::Cmd::Seat(cmd) = c.cmd else { unreachable!() };
            let r = cli::seat::run(&g, cmd, &mut Out::new(true));
            panic!("seat busy stopped: {r:?}");
        });
        wait_listening(port);
        w
    })
}

/// A self-proving batch of [`READINGS`] requests to the keep-alive stand-in (`/v1/item/0` ..),
/// asked as a keeper asks its batches: the probe's check and the limits it declares for that many.
fn batch(w: &World, c: &Ctx, out: &Out) -> (Question, KeptBatch) {
    let requests: Vec<Request> = (0..READINGS)
        .map(|i| {
            let mut r = Request::get(&format!("https://{}:{}/v1/item/{i}", support::HOST, w.kept)).unwrap();
            r.url.pin = vec![SocketAddr::from(([127, 0, 0, 1], w.kept))];
            r
        })
        .collect();
    let p = answer::keeper_probe(c, &requests, out).unwrap();
    let q = Question {
        query: pqtlsn_sol_client::question::pointer_query("/n", pqtlsn_sol_extract::TYPE_NUMBER, "application/json", 1 << 16, false)
            .unwrap()
            .encode()
            .to_vec(),
        seats: vec![w.busy],
        pool: None,
        seat_fee: None,
        deadline_slots: None,
        limits: Some(p.limits_for(READINGS)),
        check: Some(p.check()),
        spki_sha256: None,
        template: None,
        sealed_to: None,
        requests,
    };
    let booked = answer::booking(&q.requests, p.limits_for(READINGS), p.check(), p.suite).unwrap();
    let kept = KeptBatch { template: q.template().unwrap().1, readings: READINGS, booked };
    (q, kept)
}

/// A keeper of one batch a round, asking it as both keepers do: [`keep_batch`] over
/// [`keeper_answer`] (what `sentry keep` and `lockfile keep` run under their sentry's question).
struct OneBatch<'a> {
    w: &'a World,
    c: Ctx,
    budgets: Budgets,
}

impl Keeper for OneBatch<'_> {
    type Entry = ();
    const EVERY_S: u64 = 0;

    fn wanted(&mut self, _: &Out) -> Res<Vec<()>> {
        Ok(vec![()])
    }

    fn label(&self, (): &()) -> String {
        format!("{READINGS} items")
    }

    fn work(&mut self, (): (), out: &Out) -> Res<Value> {
        let (q, kept) = batch(self.w, &self.c, out);
        let (c, seat) = (&self.c, self.w.busy);
        keep_batch(
            c,
            &mut self.budgets,
            &kept,
            || Ok(vec![seat]),
            |seats: &[Address], held: Option<&Held>| {
                let q = Question { seats: seats.to_vec(), ..q.clone() };
                let who = held.map_or(Proving::Myself, Held::proving);
                let (req, ans) = keeper_answer(c, &q, held.map(|h| h.request), &[], &who, out)?;
                Ok(json!({"request": b58(&req), "seat": b58(&ans.seat)}))
            },
            out,
        )
    }
}

/// This key's requests on the cluster.
fn requests_of(w: &World, me: &Address) -> Vec<Address> {
    let svm = w.v.svm.lock().unwrap();
    svm.get_program_accounts(&PROGRAM)
        .into_iter()
        .filter(|(_, a)| rq::is_request(&a.data) && a.data[rq::REQUESTER..rq::REQUESTER + 32] == me[..])
        .map(|(at, _)| at)
        .collect()
}

/// `rounds` rounds of `k`, back to back: the run's counts (its rows are printed).
fn run(k: &mut OneBatch<'_>, rounds: u64) -> Out {
    let mut out = Out::new(false);
    keeper::run(k, &KeepArgs { rounds: Some(rounds), every_s: Some(0) }, &mut out).unwrap();
    out
}

/// The devnet fault of 2026-12-12: a seat refuses the keeper's batch at the hello as busy; the
/// keeper made a new paid request every round (five in six minutes, ~2,060 DREGG and ~0.12 SOL
/// held until their deadlines). Now the first round makes one request and fails; the next backs
/// off from the seat (no hello, no request) and sizes a new batch for it at half the readings; a
/// keeper started afresh (no back-off in memory) finds that request open on the cluster and answers
/// it again, refused again, still one request; near its deadline it is waited out. The keeper's
/// DREGG moved by that one request's escrow, nothing more.
#[test]
fn a_keeper_refused_at_the_hello_pays_for_one_request_and_backs_off() {
    let w = world();
    let _g = support::serial();
    let c = ctx(w, "keeper");
    let me = c.keypair().unwrap().address();
    let dregg = |a: &Address| w.v.data(&pqtlsn_sol_client::associated_token(a, &DREGG_MINT_MAINNET)).map_or(0, |d| token::amount(&d));
    let start = dregg(&me);
    let mut k =
        OneBatch { w, c: ctx(w, "keeper"), budgets: Budgets::new(SeatMemory { seat_memory_mib: pqtlsn_cli::daemon::DEFAULT_MEMORY_BUDGET_MB }) };
    let out = run(&mut k, 2);
    assert_eq!((out.field("entries"), out.field("failed")), (Some(&json!(2)), Some(&json!(1))), "the first round failed, the second backed off");
    let made = requests_of(w, &me);
    assert_eq!(made.len(), 1, "one request across two rounds");
    let req = made[0];
    let d = w.v.data(&req).unwrap();
    assert_eq!(d[rq::STATE], rq::OPEN, "left open for its deadline, not settled early");
    assert!(k.budgets.waiting(&w.busy, std::time::Instant::now()).is_some(), "the seat is backed off from");
    assert_eq!(k.budgets.most(&[w.busy]), READINGS / 2, "and a new batch for it holds half the readings");
    let escrow = start - dregg(&me);
    assert!(escrow > 0, "the one request's escrow is held");

    // Started afresh: the open request is found by its template and answered again.
    let mut fresh = OneBatch { w, c: ctx(w, "keeper"), budgets: Budgets::new(SeatMemory { seat_memory_mib: 4_096 }) };
    let out = run(&mut fresh, 1);
    assert_eq!(out.field("failed"), Some(&json!(1)), "refused again");
    assert_eq!(requests_of(w, &me), vec![req], "the same request, none made");
    assert_eq!(start - dregg(&me), escrow, "no second escrow");

    // Too near its deadline for a session: waited out, nothing asked or made.
    let deadline = u64::from_le_bytes(d[rq::DEADLINE_SLOT..rq::DEADLINE_SLOT + 8].try_into().unwrap());
    w.v.warp(deadline - answer::session_slots(READINGS as u8));
    let mut late = OneBatch { w, c: ctx(w, "keeper"), budgets: Budgets::new(SeatMemory { seat_memory_mib: 4_096 }) };
    let out = run(&mut late, 1);
    assert_eq!(out.field("failed"), Some(&json!(0)), "waited out, not failed");
    assert_eq!(requests_of(w, &me), vec![req]);
}

/// `request create` against the stand-in whose `/data/owner` is a string: without `--type` the
/// request's query takes `string` from the probe's answer (it defaulted to number, and such a
/// request settled UNANSWERED with result code 0x2e, `TargetTypeMismatch`, on devnet); with
/// `--type number` it asks the number named.
#[test]
fn request_create_takes_the_values_kind_from_its_probe() {
    let w = world();
    let _g = support::serial();
    let create = |party: &str, extra: &[&str]| -> Address {
        let url = format!("https://{}:{}/v1/owner", support::HOST, w.closing);
        let to = format!("127.0.0.1:{}", w.closing);
        let mut args = vec!["pqtlsn-sol", "request", "create", &url, "--connect-to", &to, "--pointer", "/data/owner", "--seat", "busy"];
        args.extend_from_slice(extra);
        let c = <cli::Cli as clap::Parser>::try_parse_from(args).unwrap();
        let cli::Cmd::Request(cmd) = c.cmd else { unreachable!() };
        let mut out = Out::new(true);
        cli::request::run(&global(w, party), cmd, &mut out).unwrap();
        pqtlsn_sol_client::net::addr("request", out.field("request").unwrap().as_str().unwrap()).unwrap()
    };
    let kind = |req: &Address| {
        let d = w.v.data(req).unwrap();
        pqtlsn_sol_extract::Query::decode(&d[rq::QUERY..rq::QUERY + pqtlsn_sol_extract::Query::SIZE]).unwrap().expected_type
    };
    assert_eq!(kind(&create("creator", &[])), pqtlsn_sol_extract::TYPE_STRING, "the probe's answer holds a string there");
    assert_eq!(kind(&create("typed", &["--type", "number"])), pqtlsn_sol_extract::TYPE_NUMBER, "as named");
}

/// `request create --suite`: a checked request to a server that completes both suites declares
/// AES-128-GCM by default (its check costs less) and ChaCha20-Poly1305 when named; naming a suite
/// the server does not complete (the ChaCha20-only stand-in, AES-128-GCM) refuses the request
/// before anything is signed. The suite is the account's (`rq::SUITE`), which the session runs.
#[test]
fn request_create_declares_the_suite_named_or_refuses_it() {
    let w = world();
    let _g = support::serial();
    let create = |port: u16, extra: &[&str]| -> Res<Address> {
        let url = format!("https://{}:{}/v1/owner", support::HOST, port);
        let to = format!("127.0.0.1:{port}");
        let mut args =
            vec!["pqtlsn-sol", "request", "create", &url, "--connect-to", &to, "--pointer", "/data/owner", "--seat", "busy", "--check", "tags"];
        args.extend_from_slice(extra);
        let c = <cli::Cli as clap::Parser>::try_parse_from(args).unwrap();
        let cli::Cmd::Request(cmd) = c.cmd else { unreachable!() };
        let mut out = Out::new(true);
        cli::request::run(&global(w, "creator"), cmd, &mut out)?;
        Ok(pqtlsn_sol_client::net::addr("request", out.field("request").unwrap().as_str().unwrap()).unwrap())
    };
    let suite = |req: &Address| w.v.data(req).unwrap()[rq::SUITE];
    assert_eq!(suite(&create(w.both, &[]).unwrap()), rq::SUITE_AES_128_GCM, "a checked request's default");
    assert_eq!(suite(&create(w.both, &["--suite", "chacha20"]).unwrap()), rq::SUITE_CHACHA20_POLY1305, "as named");
    assert_eq!(suite(&create(w.both, &["--suite", "aes128"]).unwrap()), rq::SUITE_AES_128_GCM, "as named");
    let me = ctx(w, "creator").keypair().unwrap().address();
    let mine = requests_of(w, &me);
    let why = create(w.closing, &["--suite", "aes128"]).unwrap_err();
    assert!(why.contains("--suite"), "{why}");
    assert_eq!(requests_of(w, &me), mine, "nothing was created");
}
