//! Answering requests as the client does it, against a cluster in this process: the program built
//! for SBF in LiteSVM behind a JSON-RPC endpoint on 127.0.0.1 ([`Validator`]), so the client's own
//! chain code (`net::Chain`, the `soltx` sender, `TxCommitter`) talks to it as to a validator;
//! seats served by `pqtlsn-sol seat run`'s own code in this process, over TCP; the stand-in TLS 1.3
//! server of `pqtlsn-test-support` as the web server, one that ends its answers with
//! `close_notify` and one that does not. Every session is a real one (`answer::attempt`).
//!
//! Each test names what it shows (`RESPONSE_CHECK_STUDY_2026-12-11.md` deviations, the attribution
//! build's design sections 5 to 7):
//!
//! * [`two_provers_answer_one_request_and_the_second_loses_cleanly`] shows the race (two provers
//!   finish): one commitment lands, the other prover loses with nothing of its moved;
//! * [`a_sitter_reserves_nothing`] shows P8 (claim and sit) has no form: an upload and an idle
//!   connection to the seat hold nothing up;
//! * [`a_request_of_two_seats_is_answered_through_the_second_when_the_first_refuses`] shows any-of
//!   seats, S4 (a seat refusing) costs one attempt;
//! * [`a_prover_that_takes_the_endorsement_and_never_commits_holds_nothing`] shows P5: the request
//!   stays open and its requester's own session lands;
//! * [`a_checked_pool_request_made_with_defaults_is_served_by_the_stock_daemon`] shows the check on by
//!   default and priced (`min_fee_checked`, the default `max_bond`);
//! * [`the_probe_chooses_the_check_by_the_servers_close_notify`] shows `tags+close` against a server
//!   that sends `close_notify`, `tags` against one that does not;
//! * [`a_reopened_request_is_answered_through_its_second_seat`] shows reopen (round 3, design
//!   section 12.2): a seat that endorses and stays silent past its release end is struck, the
//!   committing prover's bond comes back, and the next listed seat answers;
//! * [`a_twelve_kilobyte_pool_template_is_served`] shows the template buffer: a pool request of one
//!   12 kB request record, read by a stranger from its buffer and sent in its own bytes;
//! * [`an_asymmetric_session_for_a_pool_request_is_refused_before_it_is_dialed`] shows the engine
//!   axis at the client: a pool request allows only the authenticated engine, and a prover asking
//!   for the asymmetric one is refused before anything is dialed or spent;
//! * [`a_keeper_follows_the_prover_it_named_and_an_absent_prover_costs_one_expiry`] shows the
//!   applications' keepers with no prover of their own: a pool request naming a listed prover,
//!   followed to its answer and settled (the prover and the seat paid), and a named prover that never
//!   commits given up on, its request expired, settled and closed with the escrow back.
//!
//! ```text
//! (cd sol/program && cargo-build-sbf --arch v3 -- --ignore-rust-version)
//! (cd sol && cargo test -p pqtlsn-sol-client --test answering -- <name>)
//! ```

mod common;

use common::*;
use litesvm::LiteSVM;
use pqtlsn_cli::notarize::Request;
use pqtlsn_crypto::tls13::{CipherSuite, NamedGroup};
use pqtlsn_sol_client::answer::{self, Outcome, Question};
use pqtlsn_sol_client::ctx::{Ctx, Global};
use pqtlsn_sol_client::out::Out;
use pqtlsn_sol_client::{cli, profile, token, DREGG_MINT_MAINNET, TOKEN_2022};
use pqtlsn_sol_seat::chain::{base58, base58_decode};
use pqtlsn_sol_seat::soltx::Keypair;
use pqtlsn_sol_wire::account::request as rq;
use pqtlsn_sol_wire::fees::{Asked, Floors};
use pqtlsn_sol_wire::policy::Check;
use pqtlsn_test_support as support;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::PathBuf;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

const GENESIS: [u8; 32] = [7; 32];
const PROGRAM: Address = [0x9d; 32];
/// Every key's DREGG at the start: fees, bonds and settlements of every test here.
const FUNDED: u64 = 1_000_000_000_000_000;
/// What the stand-in servers answer: a JSON number at `/data/price`, with the server's `Date`.
const RESPONSE: &[u8] = b"HTTP/1.1 200 OK\r\nDate: Wed, 09 Dec 2026 07:00:00 GMT\r\nContent-Type: application/json\r\nContent-Length: 40\r\nConnection: close\r\n\r\n{\"data\":{\"price\":12345,\"owner\":\"alice\"}}";
const PRICE: &[u8] = b"12345";

// ---------------------------------------------------------------------------------------------
// The cluster: LiteSVM behind the JSON-RPC methods the client and the seats call.

/// LiteSVM answering JSON-RPC as a validator does, for the methods `pqtlsn-sol` and the seats call:
/// every commitment is the same (what LiteSVM holds), a transaction lands when it is sent or is
/// refused as a failed preflight is, with its logs.
struct Validator {
    svm: Mutex<Svm>,
    /// Signatures that landed, with their compute units.
    landed: Mutex<HashMap<String, u64>>,
    /// A seat whose `Release` transactions are lost on the way (the cluster never sees them): a
    /// seat that endorses and then stays silent.
    silenced: Mutex<Option<Address>>,
}

fn so_path() -> PathBuf {
    std::env::var_os("SOL_PQTLSN_SO")
        .map_or_else(|| PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../target/deploy/pqtlsn_sol_program.so"), PathBuf::from)
}

fn account_json(a: &solana_account::Account, slice: Option<(usize, usize)>) -> Value {
    let data = match slice {
        Some((at, n)) => a.data.get(at..(at + n).min(a.data.len())).unwrap_or_default().to_vec(),
        None => a.data.clone(),
    };
    json!({
        "data": [pqtlsn_crypto::base64(&data), "base64"],
        "executable": a.executable,
        "lamports": a.lamports,
        "owner": base58(&raw(&a.owner)),
        "rentEpoch": 0,
        "space": a.data.len(),
    })
}

fn addr_of(v: &Value) -> Address {
    v.as_str().and_then(base58_decode).and_then(|b| b.try_into().ok()).expect("an address")
}

/// The JSON a validator gives for a failed transaction's error.
fn err_json(e: &solana_transaction_error::TransactionError) -> Value {
    use solana_instruction_error::InstructionError;
    use solana_transaction_error::TransactionError as T;
    match e {
        T::InstructionError(i, InstructionError::Custom(n)) => json!({"InstructionError": [i, {"Custom": n}]}),
        T::InstructionError(i, other) => json!({"InstructionError": [i, format!("{other:?}")]}),
        T::InsufficientFundsForRent { account_index } => json!({"InsufficientFundsForRent": {"account_index": account_index}}),
        other => json!(format!("{other:?}")),
    }
}

impl Validator {
    fn new() -> Arc<Self> {
        let mut svm = Svm(LiteSVM::new());
        let so = so_path();
        svm.add_program_from_file(PROGRAM, &so).unwrap_or_else(|e| panic!("load the SBF program {}: {e:?}", so.display()));
        // A statement's time is the session's wall clock; the program takes it within 300 s of
        // the chain's.
        let mut clock: solana_clock::Clock = svm.get_sysvar();
        clock.slot = 1_000;
        clock.unix_timestamp = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs() as i64;
        svm.set_sysvar(&clock);
        svm.set_account(DREGG_MINT_MAINNET, account(&TOKEN_2022, 10_000_000, token::mint(&DREGG_MINT_MAINNET, u64::MAX / 2))).unwrap();
        Arc::new(Self { svm: Mutex::new(svm), landed: Mutex::new(HashMap::new()), silenced: Mutex::new(None) })
    }

    /// The cluster at `slot`, its clock's time left as it is (a statement's time is the wall
    /// clock's).
    fn warp(&self, slot: u64) {
        let mut svm = self.svm.lock().unwrap();
        let mut clock: solana_clock::Clock = svm.get_sysvar();
        clock.slot = slot;
        svm.set_sysvar(&clock);
    }

    /// Whether `tx` carries a `Release` by the silenced seat.
    fn silenced(&self, tx: &solana_transaction::versioned::VersionedTransaction) -> bool {
        let Some(seat) = *self.silenced.lock().unwrap() else { return false };
        let keys = tx.message.static_account_keys();
        tx.message.instructions().iter().any(|i| {
            raw(&keys[usize::from(i.program_id_index)]) == PROGRAM
                && i.data.first() == Some(&pqtlsn_sol_wire::ix::RELEASE)
                && i.accounts.get(2).is_some_and(|a| raw(&keys[usize::from(*a)]) == seat)
        })
    }

    /// A funded key: SOL, and its associated DREGG account holding [`FUNDED`].
    fn fund(&self, owner: &Address) {
        let mut svm = self.svm.lock().unwrap();
        svm.airdrop(owner, 1_000_000_000_000).unwrap();
        svm.set_account(pqtlsn_sol_client::associated_token(owner, &DREGG_MINT_MAINNET), token_account(owner, FUNDED)).unwrap();
    }

    fn data(&self, a: &Address) -> Option<Vec<u8>> {
        self.svm.lock().unwrap().get_account(a).map(|a| a.data)
    }

    /// A key's DREGG balance in its associated account.
    fn dregg(&self, owner: &Address) -> u64 {
        self.data(&pqtlsn_sol_client::associated_token(owner, &DREGG_MINT_MAINNET)).map_or(0, |d| token::amount(&d))
    }

    /// The RPC endpoint, `http://127.0.0.1:<port>`.
    fn serve(self: &Arc<Self>) -> String {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        let me = self.clone();
        std::thread::spawn(move || {
            for s in l.incoming().flatten() {
                let me = me.clone();
                std::thread::spawn(move || me.connection(s));
            }
        });
        format!("http://127.0.0.1:{port}")
    }

    /// One HTTP/1.1 POST of a JSON-RPC call, answered and closed.
    fn connection(&self, mut s: TcpStream) {
        let mut buf = Vec::new();
        let mut b = [0u8; 8192];
        let body = loop {
            if let Some(end) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                let head = String::from_utf8_lossy(&buf[..end]).to_ascii_lowercase();
                let len = head.lines().find_map(|l| l.strip_prefix("content-length:")).and_then(|v| v.trim().parse::<usize>().ok()).unwrap_or(0);
                if buf.len() >= end + 4 + len {
                    break buf[end + 4..end + 4 + len].to_vec();
                }
            }
            match s.read(&mut b) {
                Ok(0) | Err(_) => return,
                Ok(n) => buf.extend_from_slice(&b[..n]),
            }
        };
        let Ok(call) = serde_json::from_slice::<Value>(&body) else { return };
        let params = call["params"].clone();
        let answer = match self.call(call["method"].as_str().unwrap_or(""), &params) {
            Ok(result) => json!({"jsonrpc": "2.0", "id": call["id"], "result": result}),
            Err(error) => json!({"jsonrpc": "2.0", "id": call["id"], "error": error}),
        };
        let text = answer.to_string();
        let _ = write!(s, "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{text}", text.len());
    }

    fn call(&self, method: &str, p: &Value) -> Result<Value, Value> {
        let slot = self.svm.lock().unwrap().get_sysvar::<solana_clock::Clock>().slot;
        let context = json!({"slot": slot});
        Ok(match method {
            "getGenesisHash" => json!(base58(&GENESIS)),
            "getSlot" => json!(slot),
            "getAccountInfo" => {
                let a = addr_of(&p[0]);
                let slice = p[1].get("dataSlice").map(|s| (s["offset"].as_u64().unwrap_or(0) as usize, s["length"].as_u64().unwrap_or(0) as usize));
                let acc = self.svm.lock().unwrap().get_account(&a);
                json!({"context": context, "value": acc.map(|a| account_json(&a, slice))})
            }
            "getMultipleAccounts" => {
                let svm = self.svm.lock().unwrap();
                let v: Vec<Value> =
                    p[0].as_array().unwrap().iter().map(|a| svm.get_account(&addr_of(a)).map_or(Value::Null, |a| account_json(&a, None))).collect();
                json!({"context": context, "value": v})
            }
            "getProgramAccounts" => {
                let program = addr_of(&p[0]);
                let filters = p[1]["filters"].as_array().cloned().unwrap_or_default();
                let all = self.svm.lock().unwrap().get_program_accounts(&program);
                let keep = |d: &[u8]| {
                    filters.iter().all(|f| {
                        if let Some(n) = f.get("dataSize").and_then(Value::as_u64) {
                            return d.len() as u64 == n;
                        }
                        let m = &f["memcmp"];
                        let at = m["offset"].as_u64().unwrap_or(0) as usize;
                        let want = m["bytes"].as_str().and_then(base58_decode).unwrap_or_default();
                        d.get(at..at + want.len()) == Some(&want[..])
                    })
                };
                Value::Array(
                    all.into_iter()
                        .filter(|(_, a)| keep(&a.data))
                        .map(|(k, a)| json!({"pubkey": base58(&k), "account": account_json(&a, None)}))
                        .collect(),
                )
            }
            "getBalance" => json!({"context": context, "value": self.svm.lock().unwrap().get_balance(&addr_of(&p[0])).unwrap_or(0)}),
            "getLatestBlockhash" => {
                let h = self.svm.lock().unwrap().latest_blockhash();
                json!({"context": context, "value": {"blockhash": h.to_string(), "lastValidBlockHeight": slot + 150}})
            }
            "getMinimumBalanceForRentExemption" => {
                json!(self.svm.lock().unwrap().minimum_balance_for_rent_exemption(p[0].as_u64().unwrap() as usize))
            }
            "requestAirdrop" => {
                self.svm.lock().unwrap().airdrop(&addr_of(&p[0]), p[1].as_u64().unwrap()).map_err(|e| json!({"code": -32000, "message": e}))?;
                json!(base58(&[1; 64]))
            }
            "sendTransaction" => {
                let bytes =
                    pqtlsn_crypto::base64_decode(p[0].as_str().unwrap().as_bytes()).ok_or_else(|| json!({"code": -32602, "message": "base64"}))?;
                let tx: solana_transaction::versioned::VersionedTransaction =
                    wincode::deserialize(&bytes).map_err(|e| json!({"code": -32602, "message": format!("{e:?}")}))?;
                let sig = tx.signatures[0].to_string();
                if self.silenced(&tx) {
                    return Err(json!({"code": -32005, "message": "node is behind: the transaction was not forwarded"}));
                }
                let mut svm = self.svm.lock().unwrap();
                match svm.send_transaction(tx) {
                    Ok(meta) => {
                        svm.expire_blockhash();
                        self.landed.lock().unwrap().insert(sig.clone(), meta.compute_units_consumed);
                        json!(sig)
                    }
                    Err(f) => {
                        return Err(
                            json!({"code": -32002, "message": "Transaction simulation failed", "data": {"err": err_json(&f.err), "logs": f.meta.logs}}),
                        );
                    }
                }
            }
            "getSignatureStatuses" => {
                let landed = self.landed.lock().unwrap();
                let v: Vec<Value> = p[0]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|s| {
                        if landed.contains_key(s.as_str().unwrap_or("")) {
                            json!({"slot": slot, "confirmations": null, "err": null, "confirmationStatus": "finalized"})
                        } else {
                            Value::Null
                        }
                    })
                    .collect();
                json!({"context": context, "value": v})
            }
            "getTransaction" => match self.landed.lock().unwrap().get(p[0].as_str().unwrap_or("")) {
                Some(cu) => json!({"slot": slot, "meta": {"err": null, "computeUnitsConsumed": cu}}),
                None => Value::Null,
            },
            other => return Err(json!({"code": -32601, "message": format!("{other}: not served here")})),
        })
    }
}

fn token_account(owner: &Address, amount: u64) -> solana_account::Account {
    account(&TOKEN_2022, 10_000_000, token::associated_account(&DREGG_MINT_MAINNET, owner, amount))
}

// ---------------------------------------------------------------------------------------------
// The world: the cluster, two stand-in servers, three seats, and a profile per party.

/// The seats: `a` and `b` serve; `r` refuses every request at its hello (its least fee is above
/// what the requests here pay).
struct World {
    v: Arc<Validator>,
    profiles: PathBuf,
    seats: HashMap<&'static str, Address>,
    /// The stand-in server that ends its answers with `close_notify`, and the one that does not.
    closing: u16,
    unclosed: u16,
}

/// A free local port (bound, read, released).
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

/// The parties, each a profile of the one file with its own keypair (and its own directory of
/// prover keys and receipts). A test's provers are its own, so a settlement of another test's
/// request (the seats settle what they released, in the background) never moves the DREGG a test
/// measures.
const PARTIES: [&str; 14] =
    ["seats", "req", "race1", "race2", "sitter", "honest", "withholder", "stock", "probe", "reopener", "big", "pool", "keeper", "named"];

fn global(w: &World, party: &str) -> Global {
    Global { profile: Some(party.into()), profiles: Some(w.profiles.clone()), yes: true, ..Global::default() }
}

fn ctx(w: &World, party: &str) -> Ctx {
    Ctx::load(&global(w, party)).unwrap()
}

fn key(w: &World, party: &str) -> Keypair {
    ctx(w, party).keypair().unwrap()
}

fn world() -> &'static World {
    static W: OnceLock<World> = OnceLock::new();
    W.get_or_init(|| {
        let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!("answering-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        // Every key, seed, journal and receipt of this binary under `dir`: never the user's.
        std::env::set_var("PQTLSN_SOL_HOME", dir.join("home"));
        let v = Validator::new();
        let rpc = v.serve();
        // The web servers, each under its own test PKI for `notary.test`.
        let mut roots = Vec::new();
        let mut serve = |close_notify: bool| {
            let (pki, _) = support::test_pki();
            let root = dir.join(format!("root-{close_notify}.der"));
            std::fs::write(&root, &pki.root_der).unwrap();
            roots.push(root);
            let l = TcpListener::bind("127.0.0.1:0").unwrap();
            let port = l.local_addr().unwrap().port();
            let response: Arc<dyn Fn() -> Vec<u8> + Send + Sync> = Arc::new(|| RESPONSE.to_vec());
            std::thread::spawn(move || {
                let (g, s) = (NamedGroup::X25519MlKem768, CipherSuite::ChaCha20Poly1305Sha256);
                if close_notify {
                    support::server::serve_forever_with(l, pki, g, s, response);
                } else {
                    support::server::serve_forever_unclosed(l, pki, g, s, response);
                }
            });
            port
        };
        let (closing, unclosed) = (serve(true), serve(false));
        // One profile a party, the same cluster and programs, each its own keypair.
        let mut text = String::from("default = \"req\"\n");
        let roots_list = roots.iter().map(|r| format!("{:?}", r.display().to_string())).collect::<Vec<_>>().join(", ");
        for party in PARTIES {
            let kp = dir.join(format!("{party}.json"));
            let k = pqtlsn_sol_client::keys::new_keypair(&kp).unwrap();
            v.fund(&k.address());
            text.push_str(&format!(
                "[{party}]\ncluster = \"local\"\nrpc = [\"{rpc}\"]\ngenesis = \"{}\"\ncommitment = \"confirmed\"\nkeypair = {:?}\nmint = \"{}\"\nbuilder = \"{}\"\nprograms = {{ base = \"{}\" }}\nserver_roots = [{roots_list}]\n",
                base58(&GENESIS),
                kp.display().to_string(),
                base58(&DREGG_MINT_MAINNET),
                rq::BUILDER_OWNER_MAINNET,
                base58(&PROGRAM),
            ));
        }
        let profiles = dir.join("profiles.toml");
        std::fs::write(&profiles, text).unwrap();
        let builder = pqtlsn_sol_wire::base58_32(rq::BUILDER_OWNER_MAINNET.as_bytes());
        v.svm.lock().unwrap().set_account(pqtlsn_sol_client::associated_token(&builder, &DREGG_MINT_MAINNET), token_account(&builder, 0)).unwrap();
        let mut w = World { v, profiles, seats: HashMap::new(), closing, unclosed };
        // The seats, made by `seat create`'s code in the "seats" profile; then every profile has
        // their entries (how a prover reaches them), the seats check servers under the test roots,
        // and `r` takes nothing it is offered here.
        let ports: Vec<(&'static str, u16)> = ["a", "b", "r"].into_iter().map(|n| (n, free_port())).collect();
        {
            let mut c = ctx(&w, "seats");
            let mut out = Out::new(true);
            for (n, port) in &ports {
                cli::seat::create(&mut c, n, &format!("127.0.0.1:{port}"), None, &mut out).unwrap();
            }
        }
        let mut file = profile::Profiles::load(&w.profiles).unwrap();
        let mut seats = file.profiles["seats"].seats.clone();
        for (n, s) in &mut seats {
            let serve = s.serve.as_mut().unwrap();
            serve.roots = Some(pqtlsn_cli::daemon::RootsConfig::Files(roots.clone()));
            if n == "r" {
                s.min_fee = 1_000 * Floors::SEAT.base;
            }
            w.seats.insert(["a", "b", "r"].into_iter().find(|x| x == n).unwrap(), pqtlsn_sol_client::net::addr("seat", s.account.as_ref().unwrap()).unwrap());
        }
        for p in file.profiles.values_mut() {
            p.seats.clone_from(&seats);
        }
        file.save(&w.profiles).unwrap();
        for (n, port) in ports {
            let g = global(&w, "seats");
            std::thread::spawn(move || {
                let c = <cli::Cli as clap::Parser>::try_parse_from(["pqtlsn-sol", "seat", "run", n]).unwrap();
                let cli::Cmd::Seat(cmd) = c.cmd else { unreachable!() };
                let mut out = Out::new(true);
                let r = cli::seat::run(&g, cmd, &mut out);
                panic!("seat {n} stopped: {r:?}");
            });
            wait_listening(port);
        }
        w
    })
}

/// The question every test asks: `/data/price` of the stand-in server on `port`, its request one a
/// stranger may send (nothing private), through `seats`.
fn question(port: u16, seats: Vec<Address>, pool: bool, check: Option<Check>) -> Question {
    let mut request = Request::get(&format!("https://{}:{port}/v1/price?symbol=DREGG", support::HOST)).unwrap();
    request.url.pin = vec![SocketAddr::from(([127, 0, 0, 1], port))];
    Question {
        request,
        query: pqtlsn_sol_client::question::pointer_query("/data/price", pqtlsn_sol_extract::TYPE_NUMBER, "application/json", 1 << 16, true)
            .unwrap()
            .encode()
            .to_vec(),
        seats,
        pool: pool.then(answer::Pool::default),
        seat_fee: None,
        deadline_slots: None,
        check,
        spki_sha256: None,
        template: None,
    }
}

fn create(w: &World, q: &Question) -> answer::Made {
    answer::create(&ctx(w, "req"), q, &Out::new(true)).unwrap()
}

fn attempt(w: &World, party: &str, req: &Address, q: &Question) -> Result<Outcome, String> {
    answer::attempt(&ctx(w, party), req, q, None, pqtlsn_mpc::session::Engine::Authenticated, &Out::new(true))
}

fn buffer(party_key: &Address, req: &Address) -> Address {
    pqtlsn_sol_seat::commit::buffer(&PROGRAM, party_key, req)
}

fn answered(o: Outcome) -> answer::Answer {
    match o {
        Outcome::Answered(a) => a,
        Outcome::Lost { by } => panic!("lost to {}", base58(&by)),
    }
}

fn at32(d: &[u8], at: usize) -> Address {
    d[at..at + 32].try_into().unwrap()
}

/// The template of the pool request `req`, as a prover reads it: from its template buffer, its
/// head and digest checked.
fn template_of(w: &World, req: &Address) -> Vec<u8> {
    let d = w.v.data(req).unwrap();
    let buffer = pqtlsn_sol_client::Ix::new(PROGRAM, DREGG_MINT_MAINNET, [0; 32]).pdas.template(&at32(&d, rq::REQUESTER), req);
    rq::request_template(&pqtlsn_crypto::keccak::Keccak256, req, &d, &w.v.data(&buffer).expect("a template buffer")).expect("its template").to_vec()
}

// ---------------------------------------------------------------------------------------------

/// The race: two provers answer one checked pool request, each through its own listed seat, at
/// the same time. One commitment is the request's; the other prover's attempt ends `Lost`, not in
/// an error: its bond never left its account and its upload is closed. The answer is the winner's.
/// Whichever way the race goes (the second commitment refused at `Commit`, or its session ended by
/// a seat that sees the request committed), the loser's outcome is the same.
#[test]
fn two_provers_answer_one_request_and_the_second_loses_cleanly() {
    let w = world();
    let _g = support::serial();
    let (a, b) = (w.seats["a"], w.seats["b"]);
    let made = create(w, &question(w.closing, vec![a, b], true, None));
    let req = made.request;
    assert_eq!(made.check, Check::TagsAndClose, "a pool request takes the check by default");
    let (k1, k2) = (key(w, "race1").address(), key(w, "race2").address());
    let before = (w.v.dregg(&k1), w.v.dregg(&k2));
    let runs: Vec<_> = [("race1", a), ("race2", b)]
        .into_iter()
        .map(|(p, seat)| std::thread::spawn(move || attempt(world(), p, &req, &question(world().closing, vec![seat], true, None))))
        .collect();
    let [r1, r2]: [Result<Outcome, String>; 2] = runs.into_iter().map(|h| h.join().unwrap()).collect::<Vec<_>>().try_into().unwrap();
    let (r1, r2) = (r1.unwrap(), r2.unwrap());
    let d = w.v.data(&req).unwrap();
    let winner = at32(&d, rq::SUBMITTER);
    let (won, lost, lost_key, lost_before) = match (&r1, &r2) {
        (Outcome::Answered(x), Outcome::Lost { by }) => (x, by, k2, before.1),
        (Outcome::Lost { by }, Outcome::Answered(x)) => (x, by, k1, before.0),
        other => panic!("not one answer and one loss: {other:?}"),
    };
    assert_eq!(*lost, winner, "the loss names the key whose commitment is the request's");
    assert_eq!(won.state, rq::FULFILLED);
    assert_eq!(won.values[0].as_deref(), Some(PRICE));
    assert!(w.v.data(&buffer(&lost_key, &req)).is_none(), "the loser's upload is closed");
    assert_eq!(w.v.dregg(&lost_key), lost_before, "nothing of the loser's DREGG moved (no bond, no fee)");
    assert!(rq::bond(&d).unwrap() > 0, "a checked pool request: the winner posted a bond, the loser none");
}

/// P8 has no form: a key that uploads a buffer for a request and another that holds a connection
/// to its seat without a hello reserve nothing; an honest prover's commitment is the request's.
#[test]
fn a_sitter_reserves_nothing() {
    let w = world();
    let _g = support::serial();
    let a = w.seats["a"];
    let req = create(w, &question(w.closing, vec![a], true, None)).request;
    // The sitter's upload: its buffer for the request, made and written, never committed.
    let sitter = key(w, "sitter");
    let c = ctx(w, "sitter");
    let endorsement = [0u8; pqtlsn_sol_wire::release::ENDORSEMENT_LEN];
    let statement = [0u8; pqtlsn_wire::statement::SHARED_LEN];
    let records = [0x17u8, 3, 3, 0, 1, 0];
    let up = pqtlsn_sol_seat::commit::Commitment {
        program: PROGRAM,
        submitter: sitter.address(),
        request: req,
        seat: a,
        statement: &statement,
        endorsement: &endorsement,
        records: &records,
        pad: [0; 32],
        salt: [0; 32],
        bond: None,
    };
    let rent = c.chain.rent_exempt(rq::BUFFER_HEAD + endorsement.len() + records.len()).unwrap();
    let mut ixs = up.create_buffer(rent).to_vec();
    ixs.push(up.write(0, &endorsement));
    ixs.push(up.write(pqtlsn_sol_wire::ix::WRITE_RECORDS, &records));
    c.chain.send("sitter upload", &ixs, &[&sitter]).unwrap();
    assert!(w.v.data(&buffer(&sitter.address(), &req)).is_some(), "the sitter's upload is on-chain");
    // A connection to the seat that never says hello.
    let port: u16 = ctx(w, "seats").profile.seats["a"].tcp.as_ref().unwrap().rsplit(':').next().unwrap().parse().unwrap();
    let _idle = TcpStream::connect(("127.0.0.1", port)).unwrap();
    let ans = answered(attempt(w, "honest", &req, &question(w.closing, vec![a], true, None)).unwrap());
    assert_eq!((ans.state, ans.values[0].as_deref()), (rq::FULFILLED, Some(PRICE)));
    let d = w.v.data(&req).unwrap();
    assert_eq!(at32(&d, rq::SUBMITTER), key(w, "honest").address(), "the honest prover's commitment is the request's");
    assert_eq!(w.v.dregg(&sitter.address()), FUNDED, "the sitter posted nothing and was paid nothing");
}

/// Any-of seats: a request listing a seat that refuses its hello (its least fee is above the
/// request's) and a second seat is answered through the second, and the answer is the second's.
#[test]
fn a_request_of_two_seats_is_answered_through_the_second_when_the_first_refuses() {
    let w = world();
    let _g = support::serial();
    let (r, b) = (w.seats["r"], w.seats["b"]);
    let mut q = question(w.closing, vec![r, b], false, None);
    // The fee `b` takes for it, which `r` refuses (the default would be `r`'s floor).
    q.seat_fee = Some(Floors::SEAT.base);
    let req = create(w, &q).request;
    let ans = answered(attempt(w, "req", &req, &q).unwrap());
    assert_eq!((ans.state, ans.values[0].as_deref()), (rq::FULFILLED, Some(PRICE)));
    assert_eq!(ans.seat, b, "the serving seat is the second listed");
    let d = w.v.data(&req).unwrap();
    assert_eq!((at32(&d, rq::SEAT), rq::seats(&d).unwrap().to_vec()), (b, vec![r, b]));
}

/// The committer of a prover that withholds: its session ran whole and the seat endorsed it, and it
/// sends nothing.
struct Withholding;

impl pqtlsn_sol_seat::chain::Committer for Withholding {
    fn commit(&self, _: &pqtlsn_sol_seat::chain::Submission<'_>) -> pqtlsn_mpc::error::Result<()> {
        Err(pqtlsn_mpc::error::MpcError::Refused("withheld"))
    }
}

/// P5: a prover that takes the seat's endorsement and never commits leaves the request open, holds
/// nothing, and the requester's own session (a pool request lets any key commit) lands.
#[test]
fn a_prover_that_takes_the_endorsement_and_never_commits_holds_nothing() {
    let w = world();
    let _g = support::serial();
    let a = w.seats["a"];
    let q = question(w.closing, vec![a], true, None);
    let req = create(w, &q).request;
    // The withholding prover's whole session, as `answer::attempt` runs one, with a committer that
    // sends nothing.
    let c = ctx(w, "withholder");
    let me = c.keypair().unwrap();
    let view: Arc<dyn pqtlsn_sol_seat::chain::ChainView> = c.chain.clone();
    let reg = pqtlsn_sol_seat::chain::check_registered(&*view, &req, &a, &me.address()).unwrap();
    let link = pqtlsn_sol_seat::chain::opened_link_key(&*view, &a).unwrap();
    let prover = pqtlsn_sol_seat::chain::ChainProver { view, committer: Arc::new(Withholding), submitter: me.seed(), request: req, seat: a };
    let deferred = pqtlsn_cli::notarize::Deferred {
        context: prover.context(),
        prover: Arc::new(prover),
        response_check: pqtlsn_mpc::session::ResponseCheck::from_byte(reg.check).unwrap(),
        policy: None,
        seat_key: Some(pqtlsn_mpc::remote::SeatKey::Keccak256(link)),
        seat_idle: Duration::from_secs(120),
        in_process_seat: None,
    };
    let options = pqtlsn_cli::notarize::Options {
        engine: pqtlsn_mpc::session::Engine::Authenticated,
        prover_seed: Some([0x5e; 32]),
        roots: answer::server_roots(&c).unwrap(),
        deferred: Some(deferred),
        ..pqtlsn_cli::notarize::Options::default()
    };
    let tcp = c.profile.seats["a"].tcp.clone().unwrap();
    let withheld = pqtlsn_cli::notarize::notarize(&q.request, pqtlsn_cli::notarize::Notary::Tcp(&tcp), &options);
    let why = withheld.err().expect("a session whose prover withholds its commitment ends in error");
    assert!(why.contains("withheld"), "the session reached the commitment and the prover withheld it: {why}");
    let d = w.v.data(&req).unwrap();
    assert_eq!(d[rq::STATE], rq::OPEN, "nothing on-chain reserves the request");
    assert!(w.v.data(&buffer(&me.address(), &req)).is_none());
    let ans = answered(attempt(w, "req", &req, &q).unwrap());
    assert_eq!((ans.state, ans.values[0].as_deref()), (rq::FULFILLED, Some(PRICE)));
    assert_eq!(at32(&w.v.data(&req).unwrap(), rq::SUBMITTER), key(w, "req").address(), "the requester's own commitment");
}

/// The check by default, priced: a pool request made with the defaults is checked (the server ends
/// with `close_notify`: `tags+close`) and offers the stock floors for its template under the check,
/// the stock prover profile's rule takes it (the default `max_bond` covers its bond) and its
/// session answers it; a prover whose `min_fee_checked` is above the request's fee passes it over,
/// and serves an unchecked one at its default fee.
#[test]
fn a_checked_pool_request_made_with_defaults_is_served_by_the_stock_daemon() {
    let w = world();
    let _g = support::serial();
    let a = w.seats["a"];
    let q = question(w.closing, vec![a], true, None);
    let made = create(w, &q);
    let req = made.request;
    let d = w.v.data(&req).unwrap();
    assert_eq!(rq::check(&d), Some(rq::CHECK_TAGS | rq::CHECK_CLOSE));
    let asked = Asked::of_request(&d).unwrap();
    assert_eq!(
        (made.seat_fee, made.prover_fee),
        (Floors::SEAT.floor(asked).total, Floors::PROVER.floor(asked).total),
        "the seat's entry names no floors: the stock ones, for its template under the check"
    );
    let me = key(w, "stock").address();
    let reach = HashMap::from([(a, ("a".to_string(), pqtlsn_sol_wire::policy::SeatKind::Daemon))]);
    let slot = ctx(w, "stock").chain.slot().unwrap();
    let stock = profile::Prover::default();
    let tpl = template_of(w, &req);
    let (_, seats) = cli::prover::servable(&stock, &reach, &me, &d, Some(&tpl), slot).unwrap();
    assert_eq!(seats, vec![a]);
    let pricey = profile::Prover { min_fee_checked: made.prover_fee + 1, ..profile::Prover::default() };
    assert!(cli::prover::servable(&pricey, &reach, &me, &d, Some(&tpl), slot).unwrap_err().contains("min_fee_checked"));
    let before = w.v.dregg(&me);
    let ans = answered(attempt(w, "stock", &req, &q).unwrap());
    assert_eq!((ans.state, ans.values[0].as_deref()), (rq::FULFILLED, Some(PRICE)));
    // Settled (by this prover, or already by the seat): the fee paid, the bond back.
    pqtlsn_sol_client::finish::settle_as(&ctx(w, "stock"), &key(w, "stock"), &req, false, &Out::new(true)).unwrap();
    assert_eq!(w.v.dregg(&me), before + made.prover_fee, "the prover fee, and the bond it posted back");
    // The same rule on an unchecked request at its default fee: served.
    let plain = create(w, &question(w.closing, vec![a], true, Some(Check::Off))).request;
    assert!(cli::prover::servable(&pricey, &reach, &me, &w.v.data(&plain).unwrap(), Some(&template_of(w, &plain)), slot).is_ok());
}

/// The probe: the server's answer to the request's own template, read as a session reads it, ends
/// with `close_notify` or not, and the default check follows: `tags+close` and `tags`. A `tags`
/// request of the server that never sends `close_notify` is answered (an honest prover is not
/// faulted for what the server does not send).
#[test]
fn the_probe_chooses_the_check_by_the_servers_close_notify() {
    let w = world();
    let _g = support::serial();
    let roots = answer::server_roots(&ctx(w, "req")).unwrap();
    let closing = answer::probe(&question(w.closing, vec![], true, None).request, &roots).unwrap();
    let unclosed = answer::probe(&question(w.unclosed, vec![], true, None).request, &roots).unwrap();
    assert_eq!((closing.close_notify, closing.check()), (true, Check::TagsAndClose));
    assert_eq!((unclosed.close_notify, unclosed.check()), (false, Check::Tags));
    let a = w.seats["a"];
    for (port, want) in [(w.closing, rq::CHECK_TAGS | rq::CHECK_CLOSE), (w.unclosed, rq::CHECK_TAGS)] {
        let made = create(w, &question(port, vec![a], true, None));
        assert_eq!(rq::check(&w.v.data(&made.request).unwrap()), Some(want), "port {port}");
    }
    let q = question(w.unclosed, vec![a], true, None);
    let req = create(w, &q).request;
    let ans = answered(attempt(w, "probe", &req, &q).unwrap());
    assert_eq!((ans.state, ans.values[0].as_deref()), (rq::FULFILLED, Some(PRICE)));
}

/// Reopen (round 3): a checked pool request listing seats `a` and `b`. Seat `a` endorses the
/// prover's session and its release never reaches the cluster; once the release end has passed,
/// the prover's own attempt reopens the request (its bond back, `a` struck from it, the attempt
/// counted) and answers it through `b`, the next listed seat, which releases. The answer is `b`'s,
/// and the prover is paid its fee with its one bond back.
#[test]
fn a_reopened_request_is_answered_through_its_second_seat() {
    let w = world();
    let _g = support::serial();
    let (a, b) = (w.seats["a"], w.seats["b"]);
    let q = question(w.closing, vec![a, b], true, None);
    let made = create(w, &q);
    let req = made.request;
    let me = key(w, "reopener").address();
    let before = w.v.dregg(&me);
    *w.v.silenced.lock().unwrap() = Some(a);
    let run = std::thread::spawn(move || attempt(world(), "reopener", &req, &question(world().closing, vec![a, b], true, None)));
    // The commitment through `a`, then its release window run out.
    let mut committed = None;
    for _ in 0..1_200 {
        let d = w.v.data(&req).unwrap();
        if d[rq::STATE] == rq::COMMITTED {
            committed = Some(d);
            break;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    let d = committed.expect("the prover committed through seat a");
    assert_eq!((at32(&d, rq::SEAT), d[rq::STRUCK], u32::from_le_bytes(d[rq::ATTEMPT..rq::ATTEMPT + 4].try_into().unwrap())), (a, 0, 0));
    assert!(w.v.dregg(&me) < before, "its bond is posted");
    let end = rq::release_end(u64::from_le_bytes(d[rq::COMMIT_BY..rq::COMMIT_BY + 8].try_into().unwrap()));
    assert!(
        end + 1 + answer::SESSION_SLOTS < u64::from_le_bytes(d[rq::DEADLINE_SLOT..rq::DEADLINE_SLOT + 8].try_into().unwrap()),
        "the default deadline holds another attempt"
    );
    w.v.warp(end + 1);
    let ans = answered(run.join().unwrap().unwrap());
    *w.v.silenced.lock().unwrap() = None;
    assert_eq!((ans.state, ans.values[0].as_deref(), ans.seat), (rq::FULFILLED, Some(PRICE), b), "answered through the second seat");
    let d = w.v.data(&req).unwrap();
    assert_eq!(d[rq::STRUCK], 1, "seat a, the first listed, is struck");
    assert_eq!(u32::from_le_bytes(d[rq::ATTEMPT..rq::ATTEMPT + 4].try_into().unwrap()), 1, "one reopen");
    assert_eq!(at32(&d, rq::SUBMITTER), me);
    pqtlsn_sol_client::finish::settle_as(&ctx(w, "reopener"), &key(w, "reopener"), &req, false, &Out::new(true)).unwrap();
    assert_eq!(
        w.v.dregg(&me),
        before + made.prover_fee,
        "the fee, and of its two bonds the first back at the reopen and the second at the settlement"
    );
}

/// The template buffer (round 3): a pool request whose template is one request record of 12 kB (a
/// POST with a body) is created through its template buffer, which a stranger reads, checks
/// against the request and sends in its own bytes. Its default fees are the stock floors for 12 kB
/// (each started KiB priced): the stock prover's rule takes it, the stock seat admits it, and the
/// session answers it.
#[test]
fn a_twelve_kilobyte_pool_template_is_served() {
    let w = world();
    let _g = support::serial();
    let a = w.seats["a"];
    let mut q = question(w.closing, vec![a], true, None);
    q.request.headers = vec!["Content-Type: application/json".into()];
    q.request.data = Some([b"{\"pad\":\"".as_slice(), &[b'x'; 12_000], b"\"}"].concat());
    let made = create(w, &q);
    let req = made.request;
    let d = w.v.data(&req).unwrap();
    let tpl = template_of(w, &req);
    assert!(tpl.len() > 12_000 && usize::from(u16::from_le_bytes([d[rq::TEMPLATE_LEN], d[rq::TEMPLATE_LEN + 1]])) == tpl.len());
    assert!(made.landed.len() > 1, "a 12 kB template takes more than one transaction to upload");
    let asked = Asked { template_len: tpl.len(), checked: true };
    assert_eq!((made.seat_fee, made.prover_fee), (Floors::SEAT.floor(asked).total, Floors::PROVER.floor(asked).total), "priced for its 12 kB");
    // The stranger's view: the account and the buffer only.
    let me = key(w, "big").address();
    let reach = HashMap::from([(a, ("a".to_string(), pqtlsn_sol_wire::policy::SeatKind::Daemon))]);
    let slot = ctx(w, "big").chain.slot().unwrap();
    let (url, seats) = cli::prover::servable(&profile::Prover::default(), &reach, &me, &d, Some(&tpl), slot).unwrap();
    assert_eq!(seats, vec![a]);
    let mut request = Request::of_template(&pqtlsn_cli::notarize::parse_https_url(&url).unwrap(), &tpl).unwrap();
    request.url.pin = vec![SocketAddr::from(([127, 0, 0, 1], w.closing))];
    let asked = Question {
        request,
        query: Vec::new(),
        seats,
        pool: None,
        seat_fee: None,
        deadline_slots: None,
        check: None,
        spki_sha256: None,
        template: None,
    };
    let ans = answered(attempt(w, "big", &req, &asked).unwrap());
    assert_eq!((ans.state, ans.values[0].as_deref()), (rq::FULFILLED, Some(PRICE)));
}

/// The engine axis at the client (round 3): a pool request the client makes allows only the
/// authenticated engine, so a prover that would run the asymmetric engine for it is refused by the
/// request's own policy before it dials the seat: no session, no Jorts leaf of the seat, nothing
/// on-chain. A self-proving request allows either engine, and the same session of its requester is
/// answered.
#[test]
fn an_asymmetric_session_for_a_pool_request_is_refused_before_it_is_dialed() {
    let w = world();
    let _g = support::serial();
    let a = w.seats["a"];
    let q = question(w.closing, vec![a], true, None);
    let req = create(w, &q).request;
    assert_eq!(w.v.data(&req).unwrap()[rq::ENGINES], rq::ENGINES_AUTHENTICATED_ONLY, "the pool default");
    let leaves = |w: &World| w.v.data(&a).unwrap()[pqtlsn_sol_wire::account::seat::LEAVES..pqtlsn_sol_wire::account::seat::LEAVES + 128].to_vec();
    let before = leaves(w);
    let asym = pqtlsn_mpc::session::Engine::Asymmetric;
    let e = answer::attempt(&ctx(w, "honest"), &req, &q, None, asym, &Out::new(true)).unwrap_err();
    assert!(e.contains(pqtlsn_sol_wire::policy::Rule::EngineNotAllowed.why()), "{e}");
    let d = w.v.data(&req).unwrap();
    assert_eq!((d[rq::STATE], at32(&d, rq::SUBMITTER)), (rq::OPEN, [0; 32]), "nothing committed");
    assert_eq!(leaves(w), before, "no leaf of the seat spent");
    assert!(w.v.data(&buffer(&key(w, "honest").address(), &req)).is_none(), "no upload");
    let own = question(w.closing, vec![a], false, None);
    let mine = create(w, &own).request;
    assert_eq!(w.v.data(&mine).unwrap()[rq::ENGINES], rq::ENGINES_ANY, "the self-proving default");
    let ans = answered(answer::attempt(&ctx(w, "req"), &mine, &own, None, asym, &Out::new(true)).unwrap());
    assert_eq!((ans.state, ans.values[0].as_deref()), (rq::FULFILLED, Some(PRICE)));
}

/// A link that counts the bytes its far end sent.
struct Counted {
    inner: Box<dyn pqtlsn_mpc::net::Link>,
    got: Arc<std::sync::atomic::AtomicUsize>,
}

impl pqtlsn_mpc::net::Link for Counted {
    fn send(&mut self, bytes: &[u8]) -> std::io::Result<()> {
        self.inner.send(bytes)
    }
    fn recv(&mut self, buf: &mut [u8], timeout: Duration) -> std::io::Result<usize> {
        let n = self.inner.recv(buf, timeout)?;
        self.got.fetch_add(n, std::sync::atomic::Ordering::Relaxed);
        Ok(n)
    }
    fn close(&mut self) {
        self.inner.close();
    }
}

/// A seat in a browser tab, as the seat page runs it: the browser seat's chain rule
/// (`ChainSeat` of kind `Browser`) for the seat account `seat`, serving one session on a link it
/// dialed, over WebTransport, with `identity` as its link key, `release_key` endorsing, its
/// release journal in `journal_dir`, its releases sent by the seats profile's key (the owner).
fn tab_seat_serves(
    link: Box<dyn pqtlsn_mpc::net::Link>,
    seat: Address,
    identity: Arc<dyn pqtlsn_mpc::identity::Identity>,
    release_key: Arc<dyn pqtlsn_sol_seat::release_key::ReleaseKey>,
    journal_dir: &std::path::Path,
) -> Result<bool, String> {
    let c = ctx(world(), "seats");
    let payer = Arc::new(c.keypair()?);
    let log: pqtlsn_sol_client::seat_host::Log = Arc::new(|l: &str| eprintln!("tab: {l}"));
    let releaser = Arc::new(pqtlsn_sol_client::seat_host::TxReleaser::new(c.chain.clone(), payer.clone(), c.mint()?, c.builder()?, seat, log));
    let journal = pqtlsn_sol_client::seat_host::release_journal(journal_dir, &c.chain.base_program(), &seat)?;
    let rule = pqtlsn_sol_seat::chain::ChainSeat {
        kind: pqtlsn_sol_wire::policy::SeatKind::Browser,
        view: c.chain.clone(),
        poll: Duration::from_millis(200),
        releaser,
        journal: Some(journal),
        owner: payer.address(),
        address: seat,
        fees: Floors::NONE,
        release_key,
        prover_accounts: None,
        sessions: pqtlsn_sol_seat::chain::Sessions::default(),
    };
    let roots = answer::server_roots(&c)?;
    let notary = pqtlsn_mpc::remote::NotaryConfig {
        policy: Box::new(move |name| {
            let mut p = pqtlsn_tls::flight::FlightPolicy::web(
                name.to_string(),
                std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs(),
            );
            p.roots = pqtlsn_tls::webpki::Roots::Custom(roots.clone());
            Some(p)
        }),
        engines: vec![pqtlsn_mpc::session::Engine::Authenticated],
        identity,
        limits: pqtlsn_mpc::remote::NotaryLimits {
            deferred: Some(Arc::new(rule)),
            transport: pqtlsn_wire::table::Transport::WebTransport,
            ..pqtlsn_mpc::remote::NotaryLimits::default()
        },
    };
    pqtlsn_mpc::remote::serve_notary_link_under(link, &notary, pqtlsn_mpc::daemon::Deadlines::default(), |_| {})
        .map(|r| r.signed.is_some())
        .map_err(|e| e.to_string())
}

/// Item 3a of the relay study: a seat in a browser tab served by a pool prover with a public
/// address, nothing in the middle. The pool prover binds `[prover.direct]` as `prover run` does
/// (`cli::prover::Direct`) and writes its registration; a pool request names that prover and lists
/// only the tab's seat, which the prover's profile has no entry for (so `tab_seat` takes it). A
/// dialer holding the registration and serving the same seat account under another link key is
/// refused at its hello after the prover spoke to it, and the prover waits on; then the tab, the
/// seat's own keys behind a WebTransport link it dialed, answers the request, and the commitment
/// is the pool prover's through the tab's seat.
#[test]
fn a_pool_prover_serves_a_tab_seat_that_dials_its_endpoint() {
    let w = world();
    let _g = support::serial();
    // The tab's seat: made by `seat create`'s code in the seats profile and never run as a daemon.
    {
        let mut c = ctx(w, "seats");
        cli::seat::create(&mut c, "tab", &format!("127.0.0.1:{}", free_port()), None, &mut Out::new(true)).unwrap();
    }
    let seats_ctx = ctx(w, "seats");
    let (tab, _) = seats_ctx.seat("tab").unwrap();
    let keys_dir = pqtlsn_sol_client::profile::expand(seats_ctx.profile.seats["tab"].keys.as_ref().unwrap());
    let pool = ctx(w, "pool");
    assert!(!answer::has_way(&pool, &tab), "the pool prover has no way to dial the tab");
    let me = key(w, "pool").address();
    let mut q = question(w.closing, vec![tab], true, None);
    q.pool.as_mut().unwrap().prover = Some(me);
    let req = create(w, &q).request;
    let d = w.v.data(&req).unwrap();
    assert_eq!(cli::prover::tab_seat(&HashMap::new(), true, &me, &d), Some(tab), "prover run takes the request through the tab");
    let direct = cli::prover::Direct::bind(
        &pool,
        &profile::ProverDirect { bind: "127.0.0.1:0".parse().unwrap(), public: None, wait_s: 120, secret: None, wss: None, map_ports: false },
        &Out::new(true),
    )
    .unwrap();
    let (text, file) = direct.registration();
    assert_eq!(std::fs::read_to_string(file).unwrap().trim(), text, "the registration its operator publishes");
    let reg = pqtlsn_transport::registration::Registration::decode(&pqtlsn_crypto::parse_hex(text).unwrap()).unwrap();
    // `prover registration` prints the same from the kept secret, ahead and without binding.
    let at = profile::ProverDirect {
        bind: "127.0.0.1:0".parse().unwrap(),
        public: Some(reg.addr),
        wait_s: 120,
        secret: None,
        wss: None,
        map_ports: false,
    };
    let ahead = cli::prover::registrations(&pool, &at, 2).unwrap();
    assert_eq!(ahead[0].1, text, "the current epoch's, as the bound endpoint serves it");
    assert_eq!(ahead[1].0, ahead[0].0 + 1);
    let unspecified = profile::ProverDirect { bind: "0.0.0.0:0".parse().unwrap(), public: None, ..at };
    assert!(cli::prover::registrations(&pool, &unspecified, 1).unwrap_err().contains("public"), "a registration naming 0.0.0.0 reaches no tab");
    let tab_side = std::thread::spawn(move || {
        let local: SocketAddr = "127.0.0.1:0".parse().unwrap();
        let dial = || pqtlsn_transport::wt::dial(&reg, local, Duration::from_secs(20)).map_err(|e| e.to_string());
        // While the prover waits: an impostor with the registration and another link key.
        std::thread::sleep(Duration::from_secs(2));
        let got = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let other = tempdir_in_target("impostor-journal");
        let impostor = dial().and_then(|l| {
            let jorts = pqtlsn_sol_seat::release_key::JortsSeat::new(pqtlsn_sol_seat::release_key::jorts_key_from_seed(&[0x77; 32]), None).unwrap();
            let id = pqtlsn_crypto::mldsa::SigningKey::generate(&mut pqtlsn_crypto::rng::Prg::from_os());
            tab_seat_serves(Box::new(Counted { inner: l, got: got.clone() }), tab, Arc::new(id), Arc::new(jorts), &other)
        });
        // Then the tab: the seat's own keys.
        let keys = pqtlsn_sol_client::seat_host::Keys::read(&keys_dir).unwrap();
        let served = dial().and_then(|l| tab_seat_serves(l, tab, Arc::new(keys.link_key()), Arc::new(keys.release_key().unwrap()), &keys_dir));
        (impostor, got.load(std::sync::atomic::Ordering::Relaxed), served)
    });
    let ans = answered(answer::attempt(&pool, &req, &q, Some(direct.reach()), pqtlsn_mpc::session::Engine::Authenticated, &Out::new(true)).unwrap());
    let (impostor, heard, served) = tab_side.join().unwrap();
    assert!(impostor.is_err(), "the impostor got no session: {impostor:?}");
    assert!(heard > 0, "the prover took the impostor's link and spoke to it before refusing it");
    assert_eq!(served, Ok(true), "the tab served and signed");
    assert_eq!((ans.state, ans.values[0].as_deref(), ans.seat), (rq::FULFILLED, Some(PRICE), tab));
    let d = w.v.data(&req).unwrap();
    assert_eq!(at32(&d, rq::SUBMITTER), me, "the pool prover's commitment, through the tab's seat");
}

/// A fresh directory under this test binary's target directory.
fn tempdir_in_target(name: &str) -> PathBuf {
    let d = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!("{name}-{}", std::process::id()));
    std::fs::create_dir_all(&d).unwrap();
    d
}

/// A router's PCP server on loopback that maps every port to `external` (the external port the
/// one asked for) and logs `map <internal> <lifetime>` (lifetime 0: a removal).
fn pcp_router(external: std::net::Ipv4Addr) -> (SocketAddr, Arc<Mutex<Vec<String>>>) {
    let s = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let at = s.local_addr().unwrap();
    let log = Arc::new(Mutex::new(Vec::new()));
    let l2 = log.clone();
    std::thread::spawn(move || {
        let mut b = [0u8; 1100];
        while let Ok((n, from)) = s.recv_from(&mut b) {
            if n != 60 || b[0] != 2 || b[1] != 1 {
                continue;
            }
            l2.lock().unwrap().push(format!("map {} {}", u16::from_be_bytes([b[40], b[41]]), u32::from_be_bytes(b[4..8].try_into().unwrap())));
            let mut o = vec![2, 0x81, 0, 0];
            o.extend_from_slice(&b[4..8]);
            o.extend_from_slice(&[0; 16]);
            o.extend_from_slice(&b[24..44]);
            o.extend_from_slice(&external.to_ipv6_mapped().octets());
            let _ = s.send_to(&o, from);
        }
    });
    (at, log)
}

/// Item 3c of the relay study: a seat in a browser tab that a prover with no public address
/// reaches through a relay (its seat entry's `relay`), the prover first asking its router to map
/// its own port (`answer::Reach::Fallback`). The fragment written for the tab names the prover's
/// endpoint at the router's public address and the relay's pairing; the prover waits on both at
/// once. A tab that dials the prover's endpoint (through the router's forwarding, here loopback) is
/// served there; a tab that goes only through the relay is served through it while the prover's
/// endpoint stays open; the router's mapping is removed after each session.
#[test]
fn a_relayed_tab_seat_reaches_a_mapped_prover_directly_or_through_the_relay() {
    use pqtlsn_cli::relay_host::{self, HostConfig};
    use pqtlsn_sol_client::relay::{Conflicts, RequestVouched};
    use pqtlsn_transport::registration::Registration;
    let w = world();
    let _g = support::serial();
    {
        let mut c = ctx(w, "seats");
        cli::seat::create(&mut c, "mapped-tab", &format!("127.0.0.1:{}", free_port()), None, &mut Out::new(true)).unwrap();
    }
    let seats_ctx = ctx(w, "seats");
    let (tab, _) = seats_ctx.seat("mapped-tab").unwrap();
    let keys_dir = pqtlsn_sol_client::profile::expand(seats_ctx.profile.seats["mapped-tab"].keys.as_ref().unwrap());
    let pool = ctx(w, "pool");
    let me = key(w, "pool").address();
    let dir = tempdir_in_target("mapped-tab");
    let (router, router_log) = pcp_router("203.0.113.40".parse().unwrap());
    let view: Arc<dyn pqtlsn_sol_seat::chain::ChainView> = pool.chain.clone();
    let check = Arc::new(RequestVouched { view, min_fees: 0, conflicts: Conflicts::default() });
    let host = relay_host::start(
        HostConfig {
            webtransport: "127.0.0.1:0".parse().unwrap(),
            public: None,
            secret: dir.join("relay.secret"),
            registration_out: Some(dir.join("relay.hex")),
            wss: None,
            provers_listen: "127.0.0.1:0".parse().unwrap(),
            // This authenticated session under the response check moves about 168 MB.
            limits: pqtlsn_transport::relay::Limits { session_cap: 512 << 20, ..pqtlsn_transport::relay::Limits::default() },
        },
        check,
        relay_host::stderr_log(),
    )
    .unwrap();
    let reach = || {
        answer::Reach::Fallback(
            pqtlsn_cli::links::DirectArgs {
                bind: "127.0.0.1:0".parse().unwrap(),
                public: None,
                registration_out: None,
                wait: Duration::from_secs(120),
                secret_file: Some(dir.join("direct.secret")),
                wss: None,
                portmap: Some(pqtlsn_transport::portmap::Gateway { pmp: Some(router), ssdp: None }),
            },
            pqtlsn_transport::relay::RelayDial {
                at: host.provers.to_string(),
                registration: dir.join("relay.hex"),
                pairing: Some(dir.join("pairing")),
                fragment_out: Some(dir.join("fragment")),
                wait: Duration::from_secs(120),
                vouch: None,
            },
        )
    };
    let keys = pqtlsn_sol_client::seat_host::Keys::read(&keys_dir).unwrap();
    for through_relay in [false, true] {
        let _ = std::fs::remove_file(dir.join("fragment"));
        let mut q = question(w.closing, vec![tab], true, None);
        q.pool.as_mut().unwrap().prover = Some(me);
        let req = create(w, &q).request;
        let (fragment_file, keys_dir, link_key, release_key) = (dir.join("fragment"), keys_dir.clone(), keys.link_key(), keys.release_key().unwrap());
        let tab_side = std::thread::spawn(move || {
            let fragment = loop {
                if let Ok(t) = std::fs::read_to_string(&fragment_file) {
                    break t.trim().to_string();
                }
                std::thread::sleep(Duration::from_millis(100));
            };
            let param = |k: &str| fragment.split('&').find_map(|kv| kv.strip_prefix(&format!("{k}="))).map(str::to_string);
            let own = Registration::decode(&pqtlsn_crypto::parse_hex(&param("prover_direct").expect("the prover's endpoint")).unwrap()).unwrap();
            let relay_reg = Registration::decode(&pqtlsn_crypto::parse_hex(&param("direct").expect("the relay's")).unwrap()).unwrap();
            let pairing = pqtlsn_crypto::parse_hex(&param("relay").expect("the pairing")).unwrap();
            assert_eq!(own.addr.ip().to_string(), "203.0.113.40", "the router's public address");
            let local: SocketAddr = "127.0.0.1:0".parse().unwrap();
            let link = if through_relay {
                let l = pqtlsn_transport::wt::dial(&relay_reg, local, Duration::from_secs(20)).map_err(|e| e.to_string())?;
                pqtlsn_transport::relay::join(
                    l,
                    &pairing[..32].try_into().unwrap(),
                    &pairing[32..].try_into().unwrap(),
                    None,
                    Duration::from_secs(60),
                )
                .map_err(|e| e.to_string())?
            } else {
                // The router forwards its public port to this host's: here, loopback.
                let forwarded = Registration { addr: SocketAddr::from(([127, 0, 0, 1], own.addr.port())), ..own };
                pqtlsn_transport::wt::dial(&forwarded, local, Duration::from_secs(20)).map_err(|e| e.to_string())?
            };
            tab_seat_serves(link, tab, Arc::new(link_key), Arc::new(release_key), &keys_dir).map(|signed| (signed, fragment))
        });
        let attempted = answer::attempt(&pool, &req, &q, Some(reach()), pqtlsn_mpc::session::Engine::Authenticated, &Out::new(true));
        let tab_result = tab_side.join().unwrap();
        let ans = answered(attempted.unwrap_or_else(|e| panic!("prover: {e}; tab: {tab_result:?}")));
        let (signed, fragment) = tab_result.unwrap();
        assert!(signed, "the tab served and signed (through the relay: {through_relay})");
        assert!(fragment.starts_with("prover_direct=") && fragment.contains("&direct=") && fragment.contains("&relay="), "{fragment}");
        assert_eq!((ans.state, ans.values[0].as_deref(), ans.seat), (rq::FULFILLED, Some(PRICE), tab));
        let t = std::time::Instant::now();
        while host.relay.total_finished() < u64::from(through_relay) && t.elapsed() < Duration::from_secs(20) {
            std::thread::sleep(Duration::from_millis(100));
        }
        assert_eq!(host.relay.total_finished(), u64::from(through_relay), "the relay carried only the session the tab sent through it");
        let log = router_log.lock().unwrap().clone();
        assert!(log.last().is_some_and(|l| l.ends_with(" 0")), "the mapping was removed after the session: {log:?}");
    }
}

/// A keeper with no prover of its own (`pqtlsn-sol lockfile keep` under lists naming provers):
/// its pool request names one prover, whose session answers it as `prover run` does, while the
/// keeper follows it ([`answer::awaited`]) to its conclusion and settles and closes it: the named
/// prover is paid its fee, the seat's owner its fee, out of the keeper's escrow. A named prover that
/// never commits is given up on once [`answer::PROVER_PATIENCE_SLOTS`] pass; the request waits for
/// its deadline, and the keeper's sweep settles and closes it, all its escrow back.
#[test]
fn a_keeper_follows_the_prover_it_named_and_an_absent_prover_costs_one_expiry() {
    let w = world();
    let _g = support::serial();
    let a = w.seats["a"];
    let (kc, keeper, named, owner) = (ctx(w, "keeper"), key(w, "keeper").address(), key(w, "named").address(), key(w, "seats").address());
    let out = Out::new(true);
    let mut q = question(w.closing, vec![a], true, None);
    q.pool = Some(answer::Pool { prover: Some(named), ..answer::Pool::default() });
    let (k0, n0, o0) = (w.v.dregg(&keeper), w.v.dregg(&named), w.v.dregg(&owner));
    let made_at = kc.chain.slot().unwrap();
    let made = answer::create(&kc, &q, &out).unwrap();
    let req = made.request;
    assert_eq!(at32(&w.v.data(&req).unwrap(), rq::PROVER), named, "the request names the prover");
    // The named prover's session, on its own thread; the keeper follows the request meanwhile.
    let prover = std::thread::spawn(move || attempt(world(), "named", &req, &question(world().closing, vec![a], true, None)));
    let ans = answer::awaited(&kc, &req, made_at, &out).unwrap().expect("its prover committed it");
    assert_eq!((ans.state, ans.submitter, ans.values[0].as_deref()), (rq::FULFILLED, named, Some(PRICE)));
    answered(prover.join().unwrap().unwrap());
    pqtlsn_sol_client::finish::finish(&kc, &req, &out).unwrap();
    assert!(w.v.data(&req).is_none(), "settled and closed by its keeper");
    assert_eq!(w.v.dregg(&named), n0 + made.prover_fee, "the prover its fee (its bond back)");
    let escrow = rq::escrow_total(made.prover_fee, made.seat_fee).unwrap();
    assert_eq!(w.v.dregg(&keeper), k0 - escrow, "the keeper paid both workers and their builders' shares");
    assert!(w.v.dregg(&owner) >= o0 + made.seat_fee, "the seat's owner its fee");

    // A named prover that never runs: given up on after the patience, the request left to its
    // deadline, then swept: settled (EXPIRED, nothing paid) and closed.
    let absent = Keypair::from_seed(&[0x4b; 32]).address();
    q.pool = Some(answer::Pool { prover: Some(absent), ..answer::Pool::default() });
    let k1 = w.v.dregg(&keeper);
    let made_at = kc.chain.slot().unwrap();
    let req = answer::create(&kc, &q, &out).unwrap().request;
    w.v.warp(made_at + answer::PROVER_PATIENCE_SLOTS + 1);
    assert!(answer::awaited(&kc, &req, made_at, &out).unwrap().is_none(), "no commitment in time");
    let deadline = u64::from_le_bytes(w.v.data(&req).unwrap()[rq::DEADLINE_SLOT..rq::DEADLINE_SLOT + 8].try_into().unwrap());
    w.v.warp(deadline + 1);
    assert_eq!(pqtlsn_sol_client::finish::sweep_expired(&kc, &out).unwrap(), 1);
    assert!(w.v.data(&req).is_none(), "expired, settled and closed by the sweep");
    assert_eq!(w.v.dregg(&keeper), k1, "an absent prover cost the keeper nothing but the wait");
}
