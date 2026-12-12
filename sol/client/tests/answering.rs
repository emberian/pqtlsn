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
use pqtlsn_sol_client::finish::Finish;
use pqtlsn_sol_client::out::Out;
use pqtlsn_sol_client::{cli, profile, token, warm, DREGG_MINT_MAINNET, TOKEN_2022};
use pqtlsn_sol_seat::chain::{base58, base58_decode};
use pqtlsn_sol_seat::soltx::Keypair;
use pqtlsn_sol_wire::account::request as rq;
use pqtlsn_sol_wire::fees::{Asked, Floors};
use pqtlsn_sol_wire::policy::Check;
use pqtlsn_test_support as support;
use serde_json::{json, Value};
use std::collections::{HashMap, HashSet, VecDeque};
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::PathBuf;
use std::sync::atomic::Ordering;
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
    /// The blockhashes a transaction may name, newest last: each landing makes a new one (a block),
    /// and a cluster takes a transaction whose blockhash is one of its last [`BLOCKHASH_AGE`]
    /// blocks', so the transactions of one wave, signed under one blockhash, all land. LiteSVM
    /// itself takes only its latest, so its own check is off and this one stands in for it.
    recent: Mutex<VecDeque<[u8; 32]>>,
    /// Signatures that landed, with their compute units.
    landed: Mutex<HashMap<String, u64>>,
    /// Every transaction that landed, in order: what it asked and used ([`Metered`]).
    asked: Mutex<Vec<Metered>>,
    /// The pubsub websocket, on the RPC port plus one.
    ws: Ws,
    /// A seat whose `Release` transactions are lost on the way (the cluster never sees them): a
    /// seat that endorses and then stays silent.
    silenced: Mutex<Option<Address>>,
    /// A key whose transactions carrying an `Open` are lost on the way: a prover that never opens.
    muted: Mutex<Option<Address>>,
}

/// The cluster's pubsub websocket (`programSubscribe`, what `prover run` wakes on). `down`: every
/// connection is closed and new ones are refused, as an RPC provider's websocket outage.
#[derive(Default)]
struct Ws {
    subs: Mutex<Vec<WsSub>>,
    down: std::sync::atomic::AtomicBool,
    /// Subscriptions confirmed so far.
    made: std::sync::atomic::AtomicUsize,
}

/// One subscription: what it takes, its id, the bytes of what it took as of the last notification,
/// and its connection's queue.
struct WsSub {
    program: Address,
    filters: Vec<Value>,
    id: u64,
    seen: HashMap<Address, Vec<u8>>,
    tx: std::sync::mpsc::Sender<String>,
}

/// Whether account bytes `d` pass `getProgramAccounts` filters (`dataSize`, `memcmp`).
fn filtered(filters: &[Value], d: &[u8]) -> bool {
    filters.iter().all(|f| {
        if let Some(n) = f.get("dataSize").and_then(Value::as_u64) {
            return d.len() as u64 == n;
        }
        let m = &f["memcmp"];
        let at = m["offset"].as_u64().unwrap_or(0) as usize;
        let want = m["bytes"].as_str().and_then(base58_decode).unwrap_or_default();
        d.get(at..at + want.len()) == Some(&want[..])
    })
}

/// Blocks a transaction's blockhash stays valid for (the cluster's `MAX_PROCESSING_AGE`).
const BLOCKHASH_AGE: usize = 150;

/// One landed transaction's compute units: the limit it asked (a legacy transaction's
/// `SetComputeUnitLimit`, a v1 header's), the units it used, and its instructions (their
/// accounts' addresses, not their flags).
#[derive(Clone, Debug)]
struct Metered {
    limit: u32,
    used: u64,
    ixs: Vec<pqtlsn_sol_seat::soltx::Instruction>,
}

impl Metered {
    fn of(tx: &solana_transaction::versioned::VersionedTransaction, used: u64) -> Self {
        use solana_message::VersionedMessage;
        let keys = tx.message.static_account_keys();
        let all: Vec<pqtlsn_sol_seat::soltx::Instruction> = tx
            .message
            .instructions()
            .iter()
            .map(|i| pqtlsn_sol_seat::soltx::Instruction {
                program: raw(&keys[usize::from(i.program_id_index)]),
                accounts: i.accounts.iter().map(|a| pqtlsn_sol_seat::soltx::AccountMeta::readonly(raw(&keys[usize::from(*a)]))).collect(),
                data: i.data.clone(),
            })
            .collect();
        let budget = pqtlsn_sol_seat::soltx::COMPUTE_BUDGET;
        let set =
            all.iter().find(|i| i.program == budget && i.data.first() == Some(&2)).map(|i| u32::from_le_bytes(i.data[1..5].try_into().unwrap()));
        let limit = match &tx.message {
            VersionedMessage::V1(m) => m.config.compute_unit_limit.unwrap_or(0),
            _ => set.expect("a legacy transaction of the client asks a compute-unit limit"),
        };
        Self { limit, used, ixs: all.into_iter().filter(|i| i.program != budget).collect() }
    }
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
        let mut svm = Svm(LiteSVM::new().with_blockhash_check(false));
        let so = so_path();
        svm.add_program_from_file(PROGRAM, &so).unwrap_or_else(|e| panic!("load the SBF program {}: {e:?}", so.display()));
        // A statement's time is the session's wall clock; the program takes it within 300 s of
        // the chain's.
        let mut clock: solana_clock::Clock = svm.get_sysvar();
        clock.slot = 1_000;
        clock.unix_timestamp = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs() as i64;
        svm.set_sysvar(&clock);
        svm.set_account(DREGG_MINT_MAINNET, account(&TOKEN_2022, 10_000_000, token::mint(&DREGG_MINT_MAINNET, u64::MAX / 2))).unwrap();
        let recent = Mutex::new(VecDeque::from([svm.latest_blockhash().to_bytes()]));
        Arc::new(Self {
            svm: Mutex::new(svm),
            recent,
            ws: Ws::default(),
            landed: Mutex::new(HashMap::new()),
            asked: Mutex::new(Vec::new()),
            silenced: Mutex::new(None),
            muted: Mutex::new(None),
        })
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

    /// Whether `tx` is paid by the muted key and carries an `Open`.
    fn muted(&self, tx: &solana_transaction::versioned::VersionedTransaction) -> bool {
        let Some(who) = *self.muted.lock().unwrap() else { return false };
        let keys = tx.message.static_account_keys();
        raw(&keys[0]) == who
            && tx
                .message
                .instructions()
                .iter()
                .any(|i| raw(&keys[usize::from(i.program_id_index)]) == PROGRAM && i.data.first() == Some(&pqtlsn_sol_wire::ix::OPEN))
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

    /// The RPC endpoint, `http://127.0.0.1:<port>`, with its websocket on the next port.
    fn serve(self: &Arc<Self>) -> String {
        let (l, ws) = loop {
            let l = TcpListener::bind("127.0.0.1:0").unwrap();
            let port = l.local_addr().unwrap().port();
            if let Ok(ws) = TcpListener::bind(("127.0.0.1", port + 1)) {
                break (l, ws);
            }
        };
        let port = l.local_addr().unwrap().port();
        let me = self.clone();
        std::thread::spawn(move || {
            for s in l.incoming().flatten() {
                let me = me.clone();
                std::thread::spawn(move || me.connection(s));
            }
        });
        let me = self.clone();
        std::thread::spawn(move || {
            for s in ws.incoming().flatten() {
                if me.ws.down.load(Ordering::SeqCst) {
                    continue;
                }
                let me = me.clone();
                std::thread::spawn(move || me.ws_connection(s));
            }
        });
        format!("http://127.0.0.1:{port}")
    }

    /// One websocket connection: its `programSubscribe` confirmed, then a notification for each
    /// account its filters take that a transaction created or changed, until the client goes or the
    /// websocket is taken down.
    fn ws_connection(&self, s: TcpStream) {
        use tungstenite::Message;
        let Ok(mut ws) = tungstenite::accept(s) else { return };
        let call = loop {
            match ws.read() {
                Ok(Message::Text(t)) => break serde_json::from_str::<Value>(t.as_str()).unwrap_or_default(),
                Ok(_) => {}
                Err(_) => return,
            }
        };
        if call["method"] != "programSubscribe" {
            return;
        }
        let (tx, rx) = std::sync::mpsc::channel();
        let program = addr_of(&call["params"][0]);
        let filters = call["params"][1]["filters"].as_array().cloned().unwrap_or_default();
        let id = self.ws.made.fetch_add(1, Ordering::SeqCst) as u64 + 1;
        let seen = self.taken(&program, &filters);
        self.ws.subs.lock().unwrap().push(WsSub { program, filters, id, seen, tx });
        if ws.send(Message::text(json!({"jsonrpc": "2.0", "result": id, "id": call["id"]}).to_string())).is_err() {
            return;
        }
        let _ = ws.get_mut().set_read_timeout(Some(Duration::from_millis(100)));
        while !self.ws.down.load(Ordering::SeqCst) {
            match ws.read() {
                Ok(_) => {}
                Err(tungstenite::Error::Io(e)) if matches!(e.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut) => {}
                Err(_) => return,
            }
            while let Ok(n) = rx.try_recv() {
                if ws.send(Message::text(n)).is_err() {
                    return;
                }
            }
        }
    }

    /// The accounts of `program` that `filters` take, with their bytes.
    fn taken(&self, program: &Address, filters: &[Value]) -> HashMap<Address, Vec<u8>> {
        self.svm
            .lock()
            .unwrap()
            .get_program_accounts(program)
            .into_iter()
            .filter(|(_, a)| filtered(filters, &a.data))
            .map(|(k, a)| (k, a.data))
            .collect()
    }

    /// After a transaction landed: each subscription told of every account its filters take that
    /// is new or changed.
    fn ws_notify(&self) {
        let mut subs = self.ws.subs.lock().unwrap();
        let slot = self.svm.lock().unwrap().get_sysvar::<solana_clock::Clock>().slot;
        let mut kept = Vec::new();
        for mut sub in subs.drain(..) {
            let now = self.taken(&sub.program, &sub.filters);
            let mut alive = true;
            for (k, d) in &now {
                if sub.seen.get(k) != Some(d) {
                    let n = json!({"jsonrpc": "2.0", "method": "programNotification", "params": {"result": {"context": {"slot": slot}, "value": {"pubkey": base58(k)}}, "subscription": sub.id}});
                    alive &= sub.tx.send(n.to_string()).is_ok();
                }
            }
            sub.seen = now;
            if alive {
                kept.push(sub);
            }
        }
        *subs = kept;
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
        let method = call["method"].as_str().unwrap_or("");
        let answer = match self.call(method, &params) {
            Ok(result) => {
                if method == "sendTransaction" {
                    self.ws_notify();
                }
                json!({"jsonrpc": "2.0", "id": call["id"], "result": result})
            }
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
                Value::Array(
                    all.into_iter()
                        .filter(|(_, a)| filtered(&filters, &a.data))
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
                if self.silenced(&tx) || self.muted(&tx) {
                    return Err(json!({"code": -32005, "message": "node is behind: the transaction was not forwarded"}));
                }
                let mut svm = self.svm.lock().unwrap();
                let mut recent = self.recent.lock().unwrap();
                if !recent.contains(&tx.message.recent_blockhash().to_bytes()) {
                    return Err(
                        json!({"code": -32002, "message": "Transaction simulation failed", "data": {"err": "BlockhashNotFound", "logs": []}}),
                    );
                }
                match svm.send_transaction(tx.clone()) {
                    Ok(meta) => {
                        svm.expire_blockhash();
                        recent.push_back(svm.latest_blockhash().to_bytes());
                        if recent.len() > BLOCKHASH_AGE {
                            recent.pop_front();
                        }
                        self.landed.lock().unwrap().insert(sig.clone(), meta.compute_units_consumed);
                        self.asked.lock().unwrap().push(Metered::of(&tx, meta.compute_units_consumed));
                        json!(sig)
                    }
                    Err(f) => {
                        return Err(
                            json!({"code": -32002, "message": "Transaction simulation failed", "data": {"err": err_json(&f.err), "logs": f.meta.logs}}),
                        );
                    }
                }
            }
            "simulateTransaction" => {
                let bytes =
                    pqtlsn_crypto::base64_decode(p[0].as_str().unwrap().as_bytes()).ok_or_else(|| json!({"code": -32602, "message": "base64"}))?;
                let tx: solana_transaction::versioned::VersionedTransaction =
                    wincode::deserialize(&bytes).map_err(|e| json!({"code": -32602, "message": format!("{e:?}")}))?;
                let svm = self.svm.lock().unwrap();
                let value = match svm.simulate_transaction(tx) {
                    Ok(s) => {
                        // The accounts asked for, as the transaction would leave them.
                        let accounts: Option<Vec<Value>> = p[1]["accounts"]["addresses"].as_array().map(|list| {
                            list.iter()
                                .map(|a| {
                                    let at = addr_of(a);
                                    let after: Option<solana_account::Account> = s
                                        .post_accounts
                                        .iter()
                                        .find(|(k, _)| raw(k) == at)
                                        .map(|(_, acc)| acc.clone().into())
                                        .or_else(|| svm.get_account(&at));
                                    after.map_or(Value::Null, |acc| account_json(&acc, None))
                                })
                                .collect()
                        });
                        json!({"err": null, "logs": s.meta.logs, "unitsConsumed": s.meta.compute_units_consumed, "accounts": accounts})
                    }
                    Err(f) => json!({"err": err_json(&f.err), "logs": f.meta.logs, "unitsConsumed": f.meta.compute_units_consumed}),
                };
                json!({"context": context, "value": value})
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
    /// One that answers [`big_response`] (with `close_notify`).
    big: u16,
    /// One that updates its keys halfway through [`RESPONSE`] (`support::server::Shape::Updated`:
    /// the `KeyUpdate` alone in its record, the rest and `close_notify` under the next generation).
    updated: u16,
    /// Stand-in servers that keep a connection alive for a list's requests, one key between them
    /// (`support::server::KeepAlive`, each answer three records naming its position): one answers
    /// every request; one closes (with `close_notify`) after two answers; one after one.
    kept: u16,
    kept_two: u16,
    kept_one: u16,
    /// Stand-in servers that refuse TLS_CHACHA20_POLY1305_SHA256 and answer under
    /// TLS_AES_128_GCM_SHA256 alone (as FIPS front ends do): one answers [`RESPONSE`] with
    /// `close_notify`; one updates its keys halfway through it (as `updated`); one seals the rest
    /// past that update under the old key, numbered on (`Shape::Updated { stale: true }`).
    aes: u16,
    aes_updated: u16,
    aes_stale: u16,
    /// Stand-ins for api.weather.gov and crates.io (one key between them), serving bodies captured
    /// from them with a `Date` of the moment they answer: KSEA's 23:53Z observation of 2026-12-10
    /// ([`KSEA_RAIN`]) and of 2026-12-11 ([`KSEA_DRY`]), and serde 1.0.219 ([`SERDE_1_0_219`]).
    rain: u16,
    dry: u16,
    crate_version: u16,
}

/// A 15 kB answer of the same price ([`PRICE`] at `/data/price`), in one record (the stand-in
/// server's largest): more than the 14,144 bytes the seat's release opens with it, so a requester
/// or prover opens the rest.
fn big_response() -> Vec<u8> {
    let body = format!("{{\"data\":{{\"price\":12345,\"pad\":\"{}\"}}}}", "x".repeat(14_800));
    let head = format!(
        "HTTP/1.1 200 OK\r\nDate: Wed, 09 Dec 2026 07:00:00 GMT\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    [head.as_bytes(), body.as_bytes()].concat()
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
const PARTIES: [&str; 42] = [
    "seats",
    "req",
    "race1",
    "race2",
    "sitter",
    "honest",
    "withholder",
    "stock",
    "probe",
    "reopener",
    "big",
    "pool",
    "keeper",
    "named",
    "meter",
    "meterp",
    "settler",
    "settlerp",
    "retiring",
    "tracker",
    "bigself",
    "bigreq",
    "bigprover",
    "batcher",
    "halfway",
    "warm",
    "warmself",
    "updater",
    "sizer",
    "keepera",
    "keeperb",
    "waker",
    "pooler",
    "lazy",
    "lazyreq",
    "aes",
    "aesupdater",
    "aesstale",
    "seller",
    "buyer",
    "maintainer",
    "sealer",
];

/// The parties seats `w` and `v` list (`prover_accounts`): they prepare sessions for their prover
/// keys, and serve chain sessions to them alone.
const WARM_PARTIES: [&str; 3] = ["warm", "warmself", "sealer"];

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
        let mut serve = |close_notify: bool, big: bool| {
            let (pki, _) = support::test_pki();
            let root = dir.join(format!("root-{close_notify}-{big}.der"));
            std::fs::write(&root, &pki.root_der).unwrap();
            roots.push(root);
            let l = TcpListener::bind("127.0.0.1:0").unwrap();
            let port = l.local_addr().unwrap().port();
            let response: Arc<dyn Fn() -> Vec<u8> + Send + Sync> = if big { Arc::new(big_response) } else { Arc::new(|| RESPONSE.to_vec()) };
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
        let (closing, unclosed, big) = (serve(true, false), serve(false, false), serve(true, true));
        let updated = {
            let (pki, _) = support::test_pki();
            let root = dir.join("root-updated.der");
            std::fs::write(&root, &pki.root_der).unwrap();
            roots.push(root);
            let l = TcpListener::bind("127.0.0.1:0").unwrap();
            let port = l.local_addr().unwrap().port();
            let response: Arc<dyn Fn() -> Vec<u8> + Send + Sync> = Arc::new(|| RESPONSE.to_vec());
            std::thread::spawn(move || {
                support::server::serve_forever_updated(l, pki, NamedGroup::X25519MlKem768, CipherSuite::ChaCha20Poly1305Sha256, response);
            });
            port
        };
        let (one_key, key_der) = support::server::pki_named(support::HOST);
        let kept_root = dir.join("root-kept.der");
        std::fs::write(&kept_root, &one_key.root_der).unwrap();
        roots.push(kept_root);
        let keep = |close_after: Option<usize>| {
            let pki = support::server::pki_from_der(one_key.root_der.clone(), one_key.leaf_der().to_vec(), &key_der);
            let l = TcpListener::bind("127.0.0.1:0").unwrap();
            let port = l.local_addr().unwrap().port();
            let shape = support::server::Shape::KeepAlive(support::server::KeepAlive { close_after, ..support::server::KeepAlive::three(BATCH_BODY) });
            std::thread::spawn(move || support::server::serve_forever_shaped(l, pki, NamedGroup::X25519MlKem768, CipherSuite::ChaCha20Poly1305Sha256, shape));
            port
        };
        let (kept, kept_two, kept_one) = (keep(None), keep(Some(2)), keep(Some(1)));
        // The servers that take AES-128-GCM alone: the stand-in answers in its one suite whatever
        // the client offers, and a client that offered only ChaCha20-Poly1305 refuses that hello.
        let mut aes_only = |name: &str, shape: support::server::Shape<'static>| {
            let (pki, _) = support::test_pki();
            let root = dir.join(format!("root-aes-{name}.der"));
            std::fs::write(&root, &pki.root_der).unwrap();
            roots.push(root);
            let l = TcpListener::bind("127.0.0.1:0").unwrap();
            let port = l.local_addr().unwrap().port();
            std::thread::spawn(move || support::server::serve_forever_shaped(l, pki, NamedGroup::X25519MlKem768, CipherSuite::Aes128GcmSha256, shape));
            port
        };
        let aes = aes_only("closing", support::server::Shape::Bytes(RESPONSE));
        let aes_updated = aes_only("updated", support::server::Shape::Updated { http: RESPONSE, updates: 1, stale: false });
        let aes_stale = aes_only("stale", support::server::Shape::Updated { http: RESPONSE, updates: 1, stale: true });
        // The conditional payments' hosts (`a_weather_refund_*`, `a_release_bounty_*`).
        let (pay_pki, pay_key) = support::server::pki_named(support::HOST);
        let pay_root = dir.join("root-payments.der");
        std::fs::write(&pay_root, &pay_pki.root_der).unwrap();
        roots.push(pay_root);
        let stand_in = |content_type: &'static str, body: &'static [u8]| {
            let pki = support::server::pki_from_der(pay_pki.root_der.clone(), pay_pki.leaf_der().to_vec(), &pay_key);
            let l = TcpListener::bind("127.0.0.1:0").unwrap();
            let port = l.local_addr().unwrap().port();
            let g = (NamedGroup::X25519MlKem768, CipherSuite::ChaCha20Poly1305Sha256);
            std::thread::spawn(move || support::server::serve_forever_with(l, pki, g.0, g.1, dated(content_type, body)));
            port
        };
        let (rain, dry) = (stand_in("application/geo+json", KSEA_RAIN), stand_in("application/geo+json", KSEA_DRY));
        let crate_version = stand_in("application/json", SERDE_1_0_219);
        // One profile a party, the same cluster and programs, each its own keypair.
        let mut text = String::from("default = \"req\"\n");
        let roots_list = roots.iter().map(|r| format!("{:?}", r.display().to_string())).collect::<Vec<_>>().join(", ");
        for party in PARTIES {
            let kp = dir.join(format!("{party}.json"));
            let k = pqtlsn_sol_client::keys::new_keypair(&kp).unwrap();
            v.fund(&k.address());
            text.push_str(&format!(
                "[{party}]\ncluster = \"local\"\nrpc = [\"{rpc}\"]\ngenesis = \"{}\"\ncommitment = \"confirmed\"\nkeypair = {:?}\nmint = \"{}\"\nbuilder = \"{}\"\nprograms = {{ base = \"{}\", escrow = \"{}\" }}\nserver_roots = [{roots_list}]\n",
                base58(&GENESIS),
                kp.display().to_string(),
                base58(&DREGG_MINT_MAINNET),
                rq::BUILDER_OWNER_MAINNET,
                base58(&PROGRAM),
                base58(&ESCROW),
            ));
        }
        let profiles = dir.join("profiles.toml");
        std::fs::write(&profiles, text).unwrap();
        let builder = pqtlsn_sol_wire::base58_32(rq::BUILDER_OWNER_MAINNET.as_bytes());
        v.svm.lock().unwrap().set_account(pqtlsn_sol_client::associated_token(&builder, &DREGG_MINT_MAINNET), token_account(&builder, 0)).unwrap();
        let mut w = World { v, profiles, seats: HashMap::new(), closing, unclosed, big, updated, kept, kept_two, kept_one, aes, aes_updated, aes_stale, rain, dry, crate_version };
        // The seats, made by `seat create`'s code in the "seats" profile; then every profile has
        // their entries (how a prover reaches them), the seats check servers under the test roots,
        // and `r` takes nothing it is offered here.
        let ports: Vec<(&'static str, u16)> = ["a", "b", "r", "w", "v", "m"].into_iter().map(|n| (n, free_port())).collect();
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
            // `m` has memory for a checked session of a small response limit and not of the
            // largest ([`SMALL_SEAT_MIB`]), and holds no prepared session beside it.
            if n == "m" {
                serve.memory_budget_mb = Some(SMALL_SEAT_MIB);
                serve.limits.get_or_insert_with(Default::default).prepared = None;
            }
            // `w` and `v` hold sessions prepared ahead for the provers they list.
            if n == "w" || n == "v" {
                serve.limits.get_or_insert_with(Default::default).prepared =
                    Some(pqtlsn_cli::daemon::PreparedLimits { per_key: Some(1), max: Some(1), ttl_s: Some(600), puzzle_bits: None });
                for party in WARM_PARTIES {
                    let c = ctx(&w, party);
                    let pin = answer::prover_pin(&answer::prover_seed(&c, &Out::new(true)).unwrap());
                    s.prover_accounts.insert(pqtlsn_crypto::hex(&pin), base58(&c.keypair().unwrap().address()));
                }
            }
            w.seats.insert(["a", "b", "r", "w", "v", "m"].into_iter().find(|x| x == n).unwrap(), pqtlsn_sol_client::net::addr("seat", s.account.as_ref().unwrap()).unwrap());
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
        requests: vec![request],
        query: pqtlsn_sol_client::question::pointer_query("/data/price", pqtlsn_sol_extract::TYPE_NUMBER, "application/json", 1 << 16, true)
            .unwrap()
            .encode()
            .to_vec(),
        seats,
        pool: pool.then(answer::Pool::default),
        seat_fee: None,
        deadline_slots: None,
        limits: None,
        check,
        spki_sha256: None,
        template: None,
        sealed_to: None,
    }
}

fn create(w: &World, q: &Question) -> answer::Made {
    answer::create(&ctx(w, "req"), q, &Out::new(true)).unwrap()
}

fn attempt(w: &World, party: &str, req: &Address, q: &Question) -> Result<Outcome, String> {
    answer::attempt(&ctx(w, party), req, q, None, pqtlsn_mpc::session::Engine::Authenticated, None, None, &Out::new(true))
}

fn buffer(party_key: &Address, req: &Address) -> Address {
    pqtlsn_sol_seat::commit::buffer(&PROGRAM, party_key, req)
}

fn answered(o: Outcome) -> answer::Answer {
    match o {
        Outcome::Answered(a) => *a,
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
        (Outcome::Answered(x), Outcome::Lost { by }) => (&**x, by, k2, before.1),
        (Outcome::Lost { by }, Outcome::Answered(x)) => (&**x, by, k1, before.0),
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
        opening: pqtlsn_sol_seat::commit::Opening::Posted { pad: [0; 32], salt: [0; 32] },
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
        configure: Some(Box::new(move |cfg| reg.configure(cfg))),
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
    let withheld = pqtlsn_cli::notarize::notarize(&q.requests, pqtlsn_cli::notarize::Notary::Tcp(&tcp), &options);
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

/// Seat `m`'s memory budget, MiB: a checked one-request session of a response limit of a few
/// records books about 1.36 GiB, one of the largest limit (one segment of the check's records made
/// on demand, and what it keeps of the rest) about 1.65 GiB (`pqtlsn_mpc::daemon::session_memory`).
const SMALL_SEAT_MIB: u64 = 1_500;

/// A checked pool request of the largest response limit, what a request that declares none is
/// stored with (256 records, `MAX_BUFFER` bytes), is priced by the formula for that limit and is
/// served by the stock seat: the seat books one segment of the check, not every record the limit
/// allows (it booked about 14 GiB for this request, which every stock seat refused at the hello
/// as "busy"; now about 1.65 GiB). The control: the same request through seat `m`, whose memory holds a small limit's
/// session and not this one, is refused at the hello for its response limit, not as busy, and
/// the prover says so.
#[test]
fn a_checked_request_of_the_largest_limit_is_priced_for_it_and_served_by_a_stock_seat() {
    let w = world();
    let _g = support::serial();
    let (a, m) = (w.seats["a"], w.seats["m"]);
    let largest = |seats| Question { limits: Some(answer::Limits::LARGEST), ..question(w.closing, seats, true, None) };
    let q = largest(vec![a]);
    let made = create(w, &q);
    let d = w.v.data(&made.request).unwrap();
    let asked = Asked::of_request(&d).unwrap();
    assert_eq!((asked.checked, asked.max_records, asked.max_bytes), (true, rq::LARGEST_RECORDS, rq::MAX_BUFFER));
    assert_eq!((made.seat_fee, made.prover_fee), (Floors::SEAT.floor(asked).total, Floors::PROVER.floor(asked).total));
    assert!(made.seat_fee > Floors::SEAT.floor(Asked { max_records: rq::default_limits(1).0, max_bytes: rq::default_limits(1).1, ..asked }).total, "priced above the default limits");
    let ans = answered(attempt(w, "stock", &made.request, &q).unwrap());
    assert_eq!((ans.state, ans.values[0].as_deref()), (rq::FULFILLED, Some(PRICE)));
    pqtlsn_sol_client::finish::settle_as(&ctx(w, "stock"), &key(w, "stock"), &made.request, false, &Out::new(true)).unwrap();
    let small = largest(vec![m]);
    let refused = create(w, &small).request;
    let why = attempt(w, "stock", &refused, &small).map(|_| ()).unwrap_err();
    assert!(why.contains("response limit"), "refused for its limit, not as busy: {why}");
    // Through `m` with the limit from the probe (the client's default): answered.
    let q = question(w.closing, vec![m], true, None);
    let req = create(w, &q).request;
    let ans = answered(attempt(w, "stock", &req, &q).unwrap());
    assert_eq!((ans.state, ans.values[0].as_deref()), (rq::FULFILLED, Some(PRICE)));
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
    let closing = answer::probe(&question(w.closing, vec![], true, None).requests, &roots).unwrap();
    let unclosed = answer::probe(&question(w.unclosed, vec![], true, None).requests, &roots).unwrap();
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

/// Server `KeyUpdate` (BATCH_BUILD section 5): a checked (`tags+close`) pool request of the
/// stand-in that updates its keys halfway through its answer is answered. The session's check
/// opens the update's bit, derives the next secret and its keys in the computation and reads the
/// rest from sequence number 0; the prover commits all five records (a ticket, the first half, the
/// `KeyUpdate`, the rest, `close_notify`); `Open` on the program moves by the same rule and reads
/// the price: FULFILLED.
#[test]
fn a_checked_request_of_a_server_that_updates_its_keys_mid_answer_is_answered() {
    let w = world();
    let _g = support::serial();
    let a = w.seats["a"];
    let q = question(w.updated, vec![a], true, Some(Check::TagsAndClose));
    let req = create(w, &q).request;
    assert_eq!(rq::check(&w.v.data(&req).unwrap()), Some(rq::CHECK_TAGS | rq::CHECK_CLOSE));
    let ans = answered(attempt(w, "updater", &req, &q).unwrap());
    assert_eq!((ans.state, ans.values[0].as_deref()), (rq::FULFILLED, Some(PRICE)));
}

/// A server that refuses TLS_CHACHA20_POLY1305_SHA256 (FIPS front ends: api.census.gov,
/// www.nist.gov, AWS `-fips` endpoints) gets the whole protocol under TLS_AES_128_GCM_SHA256: the
/// probe completes AES-128-GCM after ChaCha20-Poly1305 fails, a pool request is made with the check
/// on by default (`tags+close`, the stand-in sends `close_notify`) and its bond, a stranger prover's
/// session runs the response check over AES-128-GCM records (the GHASH tag of each, under the key
/// and IV of 16 and 12 bytes), commits, the seat releases and `Open` reads the price: FULFILLED,
/// `SUITE` the statement's, the prover paid its fee with its bond back. The same against the
/// AES-only stand-in that updates its keys halfway through its answer: the check follows the update
/// under AES-128-GCM and the request is answered.
#[test]
fn a_checked_pool_request_of_a_server_that_refuses_chacha20_is_answered_under_aes_128_gcm() {
    use pqtlsn_wire::table::Suite;
    let w = world();
    let _g = support::serial();
    let a = w.seats["a"];
    let roots = answer::server_roots(&ctx(w, "req")).unwrap();
    let probed = answer::probe(&question(w.aes, vec![], true, None).requests, &roots).unwrap();
    assert_eq!((probed.suite, probed.check()), (Suite::Aes128GcmSha256, Check::TagsAndClose));
    let closing = answer::probe(&question(w.closing, vec![], true, None).requests, &roots).unwrap();
    assert_eq!(closing.suite, Suite::ChaCha20Poly1305Sha256, "ChaCha20-Poly1305 first where the server takes it");
    let q = question(w.aes, vec![a], true, None);
    let made = create(w, &q);
    let req = made.request;
    let d = w.v.data(&req).unwrap();
    assert_eq!(rq::check(&d), Some(rq::CHECK_TAGS | rq::CHECK_CLOSE));
    assert!(rq::bond(&d).unwrap() > 0, "a checked pool request: its prover posts a bond");
    let me = key(w, "aes").address();
    let before = w.v.dregg(&me);
    let ans = answered(attempt(w, "aes", &req, &q).unwrap());
    assert_eq!((ans.state, ans.values[0].as_deref()), (rq::FULFILLED, Some(PRICE)));
    assert_eq!(w.v.data(&req).unwrap()[rq::SUITE], rq::SUITE_AES_128_GCM, "the session ran AES-128-GCM");
    pqtlsn_sol_client::finish::settle_as(&ctx(w, "aes"), &key(w, "aes"), &req, false, &Out::new(true)).unwrap();
    assert_eq!(w.v.dregg(&me), before + made.prover_fee, "the prover fee, and the bond it posted back");
    let q = question(w.aes_updated, vec![a], true, Some(Check::TagsAndClose));
    let req = create(w, &q).request;
    let ans = answered(attempt(w, "aesupdater", &req, &q).unwrap());
    assert_eq!((ans.state, ans.values[0].as_deref()), (rq::FULFILLED, Some(PRICE)));
    assert_eq!(w.v.data(&req).unwrap()[rq::SUITE], rq::SUITE_AES_128_GCM);
}

/// The attack of `sol/program/src/open.rs`'s module doc under AES-128-GCM, end to end: the AES-only
/// stand-in sends a `KeyUpdate` alone in its record and seals the rest under the old key, numbered
/// on. The check, moving at the update by the commit rule, fails the record after it, so the honest
/// prover commits nothing (the seat endorses only the prefix the rule admitted): its attempt ends in
/// error, the request stays OPEN, and nothing of the prover's DREGG moved (no bond posted, so none
/// at risk). A prover that commits such a record is FAULTED (`e2e.rs`,
/// `a_checked_request_faults_only_what_the_prover_committed_against_its_check`, under both suites);
/// here no honest party ever reaches that.
#[test]
fn an_aes_server_sealing_past_its_key_update_under_the_old_key_is_never_committed() {
    let w = world();
    let _g = support::serial();
    let a = w.seats["a"];
    let q = question(w.aes_stale, vec![a], true, Some(Check::TagsAndClose));
    let req = create(w, &q).request;
    let me = key(w, "aesstale").address();
    let before = w.v.dregg(&me);
    let why = attempt(w, "aesstale", &req, &q).map(|_| ()).unwrap_err();
    let d = w.v.data(&req).unwrap();
    assert_eq!(d[rq::STATE], rq::OPEN, "nothing committed: {why}");
    assert!(w.v.data(&buffer(&me, &req)).is_none(), "no upload left behind");
    assert_eq!(w.v.dregg(&me), before, "no bond posted");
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
    // Item 1(a): seat a, retired now, would not be closed while its release may still land; once
    // its window is over nothing of it is needed. (Its closer here has the owner's address only,
    // so it names the command instead of closing the seat the other tests use.)
    let sc = ctx(w, "seats");
    let closer = pqtlsn_sol_client::attested_seat::Closer::new(
        sc.chain.clone(),
        sc.ix().unwrap(),
        pqtlsn_sol_client::attested_seat::Owner::Address(key(w, "seats").address()),
        key(w, "seats"),
        vec![],
        Arc::new(|_: &str| {}),
    );
    assert!(matches!(closer.close(&a), Ok(pqtlsn_sol_client::attested_seat::Closing::Wait(_))), "a commitment's release window is open");
    w.v.warp(end + 1);
    assert!(
        matches!(closer.close(&a), Ok(pqtlsn_sol_client::attested_seat::Closing::Outside(_))),
        "the window over: it closes (here, by the operator)"
    );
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
    q.requests[0].headers = vec!["Content-Type: application/json".into()];
    q.requests[0].data = Some([b"{\"pad\":\"".as_slice(), &[b'x'; 12_000], b"\"}"].concat());
    let made = create(w, &q);
    let req = made.request;
    let d = w.v.data(&req).unwrap();
    let tpl = template_of(w, &req);
    assert!(tpl.len() > 12_000 && usize::from(u16::from_le_bytes([d[rq::TEMPLATE_LEN], d[rq::TEMPLATE_LEN + 1]])) == tpl.len());
    assert!(made.landed.len() > 1, "a 12 kB template takes more than one transaction to upload");
    let asked = Asked::of_request(&d).unwrap();
    assert_eq!(asked.template_len, tpl.len());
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
        limits: None,
        requests: vec![request],
        query: Vec::new(),
        seats,
        pool: None,
        seat_fee: None,
        deadline_slots: None,
        check: None,
        spki_sha256: None,
        template: None,
        sealed_to: None,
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
    let leaves = |w: &World| w.v.data(&a).unwrap()[pqtlsn_sol_wire::account::seat::LEAVES..].to_vec();
    let before = leaves(w);
    let asym = pqtlsn_mpc::session::Engine::Asymmetric;
    let e = answer::attempt(&ctx(w, "honest"), &req, &q, None, asym, None, None, &Out::new(true)).unwrap_err();
    assert!(e.contains(pqtlsn_sol_wire::policy::Rule::EngineNotAllowed.why()), "{e}");
    let d = w.v.data(&req).unwrap();
    assert_eq!((d[rq::STATE], at32(&d, rq::SUBMITTER)), (rq::OPEN, [0; 32]), "nothing committed");
    assert_eq!(leaves(w), before, "no leaf of the seat spent");
    assert!(w.v.data(&buffer(&key(w, "honest").address(), &req)).is_none(), "no upload");
    let own = question(w.closing, vec![a], false, None);
    let mine = create(w, &own).request;
    assert_eq!(w.v.data(&mine).unwrap()[rq::ENGINES], rq::ENGINES_ANY, "the self-proving default");
    let ans = answered(answer::attempt(&ctx(w, "req"), &mine, &own, None, asym, None, None, &Out::new(true)).unwrap());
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
    q.pool.as_mut().unwrap().provers = vec![me];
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
            let jorts =
                pqtlsn_sol_seat::release_key::JortsSeat::new(pqtlsn_sol_seat::release_key::jorts_key_from_seed(&[0x77; 32], 10), None).unwrap();
            let id = pqtlsn_crypto::mldsa::SigningKey::generate(&mut pqtlsn_crypto::rng::Prg::from_os());
            tab_seat_serves(Box::new(Counted { inner: l, got: got.clone() }), tab, Arc::new(id), Arc::new(jorts), &other)
        });
        // Then the tab: the seat's own keys.
        let keys = pqtlsn_sol_client::seat_host::Keys::read(&keys_dir).unwrap();
        let served = dial().and_then(|l| tab_seat_serves(l, tab, Arc::new(keys.link_key()), Arc::new(keys.release_key().unwrap()), &keys_dir));
        (impostor, got.load(std::sync::atomic::Ordering::Relaxed), served)
    });
    let ans = answered(
        answer::attempt(&pool, &req, &q, Some(direct.reach()), pqtlsn_mpc::session::Engine::Authenticated, None, None, &Out::new(true)).unwrap(),
    );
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
        q.pool.as_mut().unwrap().provers = vec![me];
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
        let attempted = answer::attempt(&pool, &req, &q, Some(reach()), pqtlsn_mpc::session::Engine::Authenticated, None, None, &Out::new(true));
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
/// its pool request lists one prover, whose session answers it as `prover run` does, while the
/// keeper follows it ([`answer::awaited`]) to its conclusion and settles and closes it: the listed
/// prover is paid its fee, the seat's owner its fee, out of the keeper's escrow. A sole listed
/// prover that never commits is given up on once its window ([`rq::PROVER_WINDOW_SLOTS`]) passes;
/// the request waits for its deadline, and the keeper's sweep settles and closes it, all its escrow
/// back. With a fallback listed after an absent first prover, the keeper waits on past the window,
/// and the fallback, which starts only once the window has passed, answers it.
#[test]
fn a_keeper_follows_the_provers_it_listed_and_an_absent_prover_costs_one_window() {
    let w = world();
    let _g = support::serial();
    let a = w.seats["a"];
    let (kc, keeper, named, owner) = (ctx(w, "keeper"), key(w, "keeper").address(), key(w, "named").address(), key(w, "seats").address());
    let out = Out::new(true);
    let mut q = question(w.closing, vec![a], true, None);
    q.pool = Some(answer::Pool { provers: vec![named], ..answer::Pool::default() });
    let (k0, n0, o0) = (w.v.dregg(&keeper), w.v.dregg(&named), w.v.dregg(&owner));
    let made = answer::create(&kc, &q, &out).unwrap();
    let req = made.request;
    assert_eq!(rq::provers(&w.v.data(&req).unwrap()), Some(&[named][..]), "the request lists the prover");
    // The listed prover's session, on its own thread; the keeper follows the request meanwhile.
    let prover = std::thread::spawn(move || attempt(world(), "named", &req, &question(world().closing, vec![a], true, None)));
    let ans = answer::awaited(&kc, &req, &out).unwrap().expect("its prover committed it");
    assert_eq!((ans.state, ans.submitter, ans.values[0].as_deref()), (rq::FULFILLED, named, Some(PRICE)));
    answered(prover.join().unwrap().unwrap());
    pqtlsn_sol_client::finish::finish(&kc, &req, &out).unwrap();
    assert!(w.v.data(&req).is_none(), "settled and closed by its keeper");
    assert_eq!(w.v.dregg(&named), n0 + made.prover_fee, "the prover its fee (its bond back)");
    let escrow = rq::escrow_total(made.prover_fee, made.seat_fee).unwrap();
    assert_eq!(w.v.dregg(&keeper), k0 - escrow, "the keeper paid both workers and their builders' shares");
    assert!(w.v.dregg(&owner) >= o0 + made.seat_fee, "the seat's owner its fee");

    // A sole listed prover that never runs: given up on once its window has passed, the request
    // left to its deadline, then swept: settled (EXPIRED, nothing paid) and closed.
    let absent = Keypair::from_seed(&[0x4b; 32]).address();
    q.pool = Some(answer::Pool { provers: vec![absent], ..answer::Pool::default() });
    let k1 = w.v.dregg(&keeper);
    let req = answer::create(&kc, &q, &out).unwrap().request;
    let opened = u64::from_le_bytes(w.v.data(&req).unwrap()[rq::OPENED_SLOT..rq::OPENED_SLOT + 8].try_into().unwrap());
    w.v.warp(opened + rq::PROVER_WINDOW_SLOTS);
    assert!(answer::awaited(&kc, &req, &out).unwrap().is_none(), "no commitment within the window");
    let deadline = u64::from_le_bytes(w.v.data(&req).unwrap()[rq::DEADLINE_SLOT..rq::DEADLINE_SLOT + 8].try_into().unwrap());
    w.v.warp(deadline + 1);
    assert_eq!(pqtlsn_sol_client::finish::sweep(&kc, &out).unwrap(), 1);
    assert!(w.v.data(&req).is_none(), "expired, settled and closed by the sweep");
    assert_eq!(w.v.dregg(&keeper), k1, "an absent prover cost the keeper nothing but the wait");

    // The absent prover first, the present one after it: inside the window the fallback is
    // refused before any session; past it, it answers while the keeper still follows.
    q.pool = Some(answer::Pool { provers: vec![absent, named], ..answer::Pool::default() });
    let req = answer::create(&kc, &q, &out).unwrap().request;
    let early = attempt(world(), "named", &req, &question(world().closing, vec![a], true, None)).unwrap_err();
    assert!(early.contains("may commit it from slot"), "the fallback inside the window: {early}");
    let opened = u64::from_le_bytes(w.v.data(&req).unwrap()[rq::OPENED_SLOT..rq::OPENED_SLOT + 8].try_into().unwrap());
    w.v.warp(opened + rq::PROVER_WINDOW_SLOTS);
    let prover = std::thread::spawn(move || attempt(world(), "named", &req, &question(world().closing, vec![a], true, None)));
    let ans = answer::awaited(&kc, &req, &out).unwrap().expect("the fallback committed it");
    assert_eq!((ans.state, ans.submitter), (rq::FULFILLED, named));
    answered(prover.join().unwrap().unwrap());
    pqtlsn_sol_client::finish::finish(&kc, &req, &out).unwrap();
}

/// Item 3 of the waste audit: every transaction the client sends asks the compute units it needs,
/// not the most a transaction may. A pool request made, answered by a prover and finished by its
/// requester: each transaction `net::Chain` sends (the request, the seat's release with the first
/// `Open`, the settlement and the closes) asks what its simulation used and the margin
/// (`soltx::cu_limit`); each transaction of the prover's upload asks its instructions' budgets
/// (`commit::upload_limit`), at least what it used. None asks 1,400,000 unless it needs that.
#[test]
fn every_transaction_asks_the_compute_units_it_needs() {
    use pqtlsn_sol_seat::{commit, soltx};
    let w = world();
    let _g = support::serial();
    let a = w.seats["a"];
    let (rc, out) = (ctx(w, "meter"), Out::new(true));
    let from = w.v.asked.lock().unwrap().len();
    let q = question(w.closing, vec![a], true, None);
    let req = answer::create(&rc, &q, &out).unwrap().request;
    answered(attempt(w, "meterp", &req, &q).unwrap());
    pqtlsn_sol_client::finish::finish(&rc, &req, &out).unwrap();
    assert!(w.v.data(&req).is_none(), "settled and closed");
    let asked: Vec<Metered> = w.v.asked.lock().unwrap()[from..].to_vec();
    let (mut simulated, mut budgeted) = (0, 0);
    for t in &asked {
        let tags: Vec<_> = t.ixs.iter().map(|i| (if i.program == PROGRAM { "base" } else { "other" }, i.data.first().copied())).collect();
        assert!(u64::from(t.limit) >= t.used, "{tags:?}: landed within its limit");
        if t.limit == soltx::cu_limit(t.used) {
            simulated += 1;
        } else {
            assert_eq!(t.limit, commit::upload_limit(&PROGRAM, &t.ixs), "{tags:?}: neither its simulated units nor an upload's budget");
            budgeted += 1;
        }
        assert!(t.limit < soltx::CU_MAX || soltx::cu_limit(t.used) == soltx::CU_MAX, "{tags:?}: asked the most for {} CU", t.used);
        println!("{tags:?}: {} CU of {} asked", t.used, t.limit);
    }
    assert!(simulated >= 3 && budgeted >= 1, "the request, the release and the finish simulated ({simulated}); the upload budgeted ({budgeted})");
}

/// Bug B of the waste audit: the prover settles a pool request as soon as it is answered, and the
/// requester's finish settles and closes it in one transaction. When the prover's settlement lands
/// between the requester's reading and its landing, the requester's transaction fails; the finish
/// then reads the request again, finds it settled, and closes it (the prover's buffer with it), so
/// nothing is left holding rent. Here the requester's reading is taken before the prover settles.
#[test]
fn a_requester_that_loses_the_settle_race_to_its_prover_still_closes() {
    let w = world();
    let _g = support::serial();
    let a = w.seats["a"];
    let (rc, out) = (ctx(w, "settler"), Out::new(true));
    let q = question(w.closing, vec![a], true, None);
    let req = answer::create(&rc, &q, &out).unwrap().request;
    answered(attempt(w, "settlerp", &req, &q).unwrap());
    let prover = key(w, "settlerp").address();
    let stale = pqtlsn_sol_client::finish::request(&rc, &req).unwrap();
    assert_eq!(stale[rq::SETTLED], 0, "read before anyone settled");
    pqtlsn_sol_client::finish::settle_as(&ctx(w, "settlerp"), &key(w, "settlerp"), &req, false, &out).unwrap();
    assert_ne!(w.v.data(&req).unwrap()[rq::SETTLED], 0, "the prover's settlement landed first");
    let buffer = buffer(&prover, &req);
    let before = w.v.svm.lock().unwrap().get_balance(&prover).unwrap_or(0);
    let rent = w.v.svm.lock().unwrap().get_balance(&buffer).unwrap_or(0);
    assert!(rent > 0, "the prover's buffer is open");
    let landed = pqtlsn_sol_client::finish::settle_as_read(&rc, &key(w, "settler"), &req, &stale, true, &out).unwrap();
    assert_eq!(landed.len(), 1, "the close alone, after the refused settlement");
    assert!(w.v.data(&req).is_none() && w.v.data(&buffer).is_none(), "the request and the prover's buffer are closed");
    assert_eq!(w.v.svm.lock().unwrap().get_balance(&prover).unwrap_or(0), before + rent, "the buffer's rent to the prover");
}

/// Item 1(a) of the waste audit: a retired seat's closer, holding its owner's keypair, closes it
/// once nothing it serves can be released (here nothing names it): the account is gone and its
/// rent is the owner's again; a second look finds it gone.
#[test]
fn a_retired_seat_is_closed_by_its_owners_closer_and_its_rent_comes_back() {
    use pqtlsn_sol_client::attested_seat::{Closer, Closing, Owner};
    let w = world();
    let _g = support::serial();
    let mut c = ctx(w, "retiring");
    cli::seat::create(&mut c, "old", &format!("127.0.0.1:{}", free_port()), None, &mut Out::new(true)).unwrap();
    let c = ctx(w, "retiring");
    let seat = pqtlsn_sol_client::net::addr("seat", c.profile.seats["old"].account.as_ref().unwrap()).unwrap();
    let owner = key(w, "retiring");
    let rent = w.v.svm.lock().unwrap().get_balance(&seat).unwrap_or(0);
    assert!(rent > 0);
    let before = w.v.svm.lock().unwrap().get_balance(&owner.address()).unwrap();
    let closer = Closer::new(c.chain.clone(), c.ix().unwrap(), Owner::Key(key(w, "retiring")), key(w, "retiring"), vec![], Arc::new(|_: &str| {}));
    assert!(matches!(closer.close(&seat), Ok(Closing::Closed(_))));
    assert!(w.v.data(&seat).is_none(), "the seat account is gone");
    let after = w.v.svm.lock().unwrap().get_balance(&owner.address()).unwrap();
    assert!(after + 10_000 >= before + rent && after < before + rent, "its rent back to the owner, less the fee: {before} + {rent} -> {after}");
    assert_eq!(closer.close(&seat), Ok(Closing::Gone));
}

/// Item 7 of the waste audit: what an application's keeper sends beside a reading rides in the
/// reading's own transactions. The registry sentry's `Track` of a new artifact goes in the
/// transaction that creates the request (`answer::create_with`); what reads the concluded request
/// (the sentry's `Record`, a lockfile `Fill`, a flag) goes first in its settlement
/// (`cli::sentry::settle`): one transaction each where there were two. A refused part refuses the
/// transaction it rides in, and nothing of that transaction lands: the part then goes alone and the
/// settlement after it, so the request is settled and closed all the same.
#[test]
fn a_keepers_track_and_record_ride_in_the_requests_own_transactions() {
    use pqtlsn_sol_client::sentry::{Lists, SentryIx};
    const SENTRY: Address = [0x5e; 32];
    let w = world();
    let _g = support::serial();
    let a = w.seats["a"];
    let (kc, out, me) = (ctx(w, "tracker"), Out::new(true), key(w, "tracker"));
    let sentry_so = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../target/deploy/litesvm/pqtlsn_registry_sentry.so");
    w.v.svm.lock().unwrap().add_program_from_file(SENTRY, sentry_so).expect("the sentry built for LiteSVM (ci.yml)");
    let six = SentryIx { program: SENTRY };
    let terms = pqtlsn_sol_client::sentry::terms(3600, &[[1; 32]], &Lists { seats: vec![a], ..Lists::default() }).unwrap();
    kc.chain.send("sentry_init", &[six.init(me.address(), pqtlsn_registry_sentry::SOURCE_CRATES_IO, b"crates.io", &terms)], &[&me]).unwrap();
    let sentry = six.sentry(&me.address());
    let landed = || w.v.asked.lock().unwrap().len();

    // Track rides with CreateRequest: the artifact and the request, one transaction.
    let art = six.artifact(&sentry, "serde", "1.0.215");
    let q = question(w.closing, vec![a], false, None);
    let n = landed();
    let made = answer::create_with(&kc, &q, &[six.track(me.address(), sentry, "serde", "1.0.215")], &out).unwrap();
    assert_eq!(landed() - n, 1, "the artifact and the request in one transaction");
    assert!(w.v.data(&art).is_some() && w.v.data(&made.request).is_some());
    answered(attempt(w, "tracker", &made.request, &q).unwrap());

    // A part the program takes rides first in the settlement: one transaction for both.
    let other = six.artifact(&sentry, "log", "0.4.10");
    let n = landed();
    let o = cli::sentry::settle(&kc, &made.request, &[("sentry_track", vec![six.track(me.address(), sentry, "log", "0.4.10")])], &out).unwrap();
    assert_eq!(landed() - n, 1, "the part, the settlement and the closes in one transaction: {o:?}");
    assert!(o[0].starts_with("with the settlement") && w.v.data(&other).is_some() && w.v.data(&made.request).is_none());

    // This reading is not one of crates.io (another template and queries): the sentry refuses to
    // record it, and that refusal costs the settlement nothing.
    let made = answer::create(&kc, &q, &out).unwrap();
    answered(attempt(w, "tracker", &made.request, &q).unwrap());
    let n = landed();
    let o = cli::sentry::settle(
        &kc,
        &made.request,
        &[(
            "sentry_record",
            vec![six.record(
                me.address(),
                sentry,
                art,
                made.request,
                &pqtlsn_sol_client::sentry::At::of_single(&PROGRAM, &made.request, &w.v.data(&made.request).unwrap()).unwrap(),
            )],
        )],
        &out,
    )
    .unwrap();
    assert!(o[0].starts_with("refused"), "{o:?}");
    assert_eq!(landed() - n, 1, "nothing of the refused transaction landed; the settlement went alone");
    assert!(w.v.data(&made.request).is_none(), "settled and closed all the same");
    assert_eq!(pqtlsn_registry_sentry::History::read(&w.v.data(&art).unwrap()).unwrap().count, 0, "nothing recorded");
}

/// Item 7 of the waste audit: the last `Open` of a large answer carries its finish. A 15 kB answer is
/// more than the seat's release opens with it. Asked by a requester that is its own prover
/// (`pqtlsn-sol ask`, `answer::answer_and_finish`), its rest is opened by one transaction that also
/// settles it and closes the buffer and the request; answered by a pool prover
/// (`answer::attempt` with `Finish::Prover`), by one that also settles it and closes the prover's
/// buffer, and the requester's finish is then the close alone. Each flow sends one transaction
/// fewer than the separate steps (an `Open`, then the settlement).
#[test]
fn the_last_open_of_a_large_answer_carries_its_finish() {
    use pqtlsn_sol_wire::ix;
    let w = world();
    let _g = support::serial();
    let a = w.seats["a"];
    let out = Out::new(true);
    // What landed for `req` from `from` on: per transaction, its base-program instruction tags.
    let tags_for = |from: usize, req: &Address| -> Vec<Vec<u8>> {
        w.v.asked.lock().unwrap()[from..]
            .iter()
            .filter(|t| t.ixs.iter().any(|i| i.program == PROGRAM && i.accounts.iter().any(|m| m.address == *req)))
            .map(|t| t.ixs.iter().filter(|i| i.program == PROGRAM).map(|i| i.data[0]).collect())
            .collect()
    };
    // A requester that is its own prover.
    let from = w.v.asked.lock().unwrap().len();
    let q = question(w.big, vec![a], false, Some(Check::Off));
    let sc = ctx(w, "bigself");
    let req = answer::create(&sc, &q, &out).unwrap().request;
    let ans = answer::answer_and_finish(&sc, &req, &q, pqtlsn_mpc::session::Engine::Authenticated, &out).unwrap();
    assert!(
        ans.finished,
        "settled and closed with the last Open: {:?}; for the request: {:?}",
        ans.landed.iter().map(|l| l.line()).collect::<Vec<_>>(),
        tags_for(from, &req)
    );
    assert_eq!((ans.state, ans.values[0].as_deref()), (rq::FULFILLED, Some(PRICE)), "the answer, read from the simulated conclusion");
    assert!(w.v.data(&req).is_none() && w.v.data(&buffer(&key(w, "bigself").address(), &req)).is_none(), "the request and its buffer are closed");
    let opens: Vec<Vec<u8>> = tags_for(from, &req).into_iter().filter(|t| t.contains(&ix::OPEN)).collect();
    assert_eq!(opens.len(), 2, "the seat's release with the first Open, then one more: {opens:?}");
    assert_eq!(opens[0], [ix::RELEASE, ix::OPEN]);
    assert_eq!(opens[1], [ix::OPEN, ix::SETTLE, ix::CLOSE_BUFFER, ix::CLOSE_REQUEST], "the last Open with the finish");
    // A pool request and its prover.
    let from = w.v.asked.lock().unwrap().len();
    let q = question(w.big, vec![a], true, Some(Check::Off));
    let rc = ctx(w, "bigreq");
    let req = answer::create(&rc, &q, &out).unwrap().request;
    let pc = ctx(w, "bigprover");
    let prover = key(w, "bigprover").address();
    let ans = answered(answer::attempt(&pc, &req, &q, None, pqtlsn_mpc::session::Engine::Authenticated, Some(Finish::Prover), None, &out).unwrap());
    assert!(ans.finished && ans.values[0].as_deref() == Some(PRICE));
    assert_ne!(w.v.data(&req).unwrap()[rq::SETTLED], 0, "settled by the prover's last Open");
    assert!(w.v.data(&buffer(&prover, &req)).is_none(), "the prover's buffer closed with it");
    let finished = pqtlsn_sol_client::finish::finish(&rc, &req, &out).unwrap();
    assert_eq!((finished.len(), finished[0].what.as_str()), (1, "close"), "the requester's finish is the close alone");
    assert!(w.v.data(&req).is_none());
    let txs = tags_for(from, &req);
    let opens: Vec<&Vec<u8>> = txs.iter().filter(|t| t.contains(&ix::OPEN)).collect();
    assert_eq!(opens.len(), 2, "{txs:?}");
    assert_eq!(*opens[1], [ix::OPEN, ix::SETTLE, ix::CLOSE_BUFFER], "the prover's last Open with its settlement and its buffer's close");
    assert_eq!(txs.iter().filter(|t| t.contains(&ix::SETTLE)).count(), 1, "one settlement in all");
}

/// docs/DESIGN.md §4 ("An unopened release pays nobody"), the stock seat's half: a prover that never
/// opens (its `Open`s never reach the cluster) leaves a 15 kB answer RELEASED once the seat's release
/// carried the first `Open`. The seat's settler round (`seat_host::settle_round`, what `seat run`
/// runs every minute) leaves it alone on the first round it sees it (the prover's turn) and, with a
/// budget below what the rest costs, on the second too, sending nothing; with the stock budget it
/// opens it to its conclusion in its own transactions, and settles it once concluded: the prover is
/// paid its fee, the seat its own.
#[test]
fn the_seat_opens_a_release_its_prover_left_unopened_and_is_paid() {
    use pqtlsn_sol_client::seat_host::settle_round;
    use pqtlsn_sol_wire::ix;
    let w = world();
    let _g = support::serial();
    let a = w.seats["a"];
    let q = question(w.big, vec![a], true, Some(Check::Off));
    let req = answer::create(&ctx(w, "lazyreq"), &q, &Out::new(true)).unwrap().request;
    let lazy = key(w, "lazy").address();
    let (prover_before, seat_before) = (w.v.dregg(&lazy), w.v.dregg(&key(w, "seats").address()));
    *w.v.muted.lock().unwrap() = Some(lazy);
    let r = attempt(w, "lazy", &req, &q);
    *w.v.muted.lock().unwrap() = None;
    assert_eq!(w.v.data(&req).unwrap()[rq::STATE], rq::RELEASED, "the prover's Opens were lost: {r:?}");
    let from = w.v.asked.lock().unwrap().len();
    let (sc, seat_key) = (ctx(w, "seats"), key(w, "seats"));
    let lines: Arc<Mutex<Vec<String>>> = Arc::default();
    let log: pqtlsn_cli::daemon::Log = {
        let lines = lines.clone();
        Arc::new(move |l: &str| lines.lock().unwrap().push(l.to_string()))
    };
    let seen = settle_round(&sc, &a, &seat_key, 1, &HashSet::new(), &log);
    assert!(seen.contains(&req), "the first round waits for the prover");
    let seen = settle_round(&sc, &a, &seat_key, 1, &seen, &log);
    assert!(seen.contains(&req) && lines.lock().unwrap().iter().any(|l| l.contains("open_over_budget")), "{:?}", lines.lock().unwrap());
    assert_eq!(w.v.data(&req).unwrap()[rq::STATE], rq::RELEASED, "over its budget the seat sends nothing");
    assert_eq!(w.v.asked.lock().unwrap().len(), from, "nothing landed");
    let seen = settle_round(&sc, &a, &seat_key, pqtlsn_sol_client::finish::SEAT_OPEN_LAMPORTS, &seen, &log);
    let d = w.v.data(&req).unwrap();
    assert_eq!(d[rq::STATE], rq::FULFILLED, "{:?}", lines.lock().unwrap());
    let seat_opens = w.v.asked.lock().unwrap()[from..]
        .iter()
        .filter(|t| {
            t.ixs.iter().any(|i| {
                i.program == PROGRAM && i.data.first() == Some(&ix::OPEN) && i.accounts.first().map(|m| m.address) == Some(seat_key.address())
            })
        })
        .count();
    assert!(seat_opens >= 1, "the seat's own Opens concluded it");
    // Concluded: the seat settles a round after it first sees it settleable (the others' turn).
    let seen = settle_round(&sc, &a, &seat_key, 0, &seen, &log);
    if w.v.data(&req).unwrap()[rq::SETTLED] == 0 {
        settle_round(&sc, &a, &seat_key, 0, &seen, &log);
    }
    let d = w.v.data(&req).unwrap();
    assert_ne!(d[rq::SETTLED], 0, "{:?}", lines.lock().unwrap());
    let fee = |at: usize| u64::from_le_bytes(d[at..at + 8].try_into().unwrap());
    assert_eq!(w.v.dregg(&lazy) - prover_before, fee(rq::PROVER_FEE), "the prover paid for the outcome the seat opened");
    assert!(w.v.dregg(&key(w, "seats").address()) - seat_before >= fee(rq::SEAT_FEE), "the seat paid its fee");
}

// ---------------------------------------------------------------------------------------------
// Batches: several requests in one session (`BATCH_BUILD_2026-12-12.md`, the lifecycle rows).

/// The body of each answer of the keep-alive stand-ins (`support::server::keep_alive_answer`).
const BATCH_BODY: usize = 200;

/// A pool request of `n` requests to the stand-in on `port` (`/v1/item/0` ..), each answer read for
/// its position (`/n`, a number), through `seats`, its check and limits from the probe.
fn batch_question(port: u16, seats: Vec<Address>, n: usize) -> Question {
    let requests = (0..n)
        .map(|i| {
            let mut r = Request::get(&format!("https://{}:{port}/v1/item/{i}", support::HOST)).unwrap();
            r.url.pin = vec![SocketAddr::from(([127, 0, 0, 1], port))];
            r
        })
        .collect();
    Question {
        requests,
        // The keep-alive stand-ins send no `Date`.
        query: pqtlsn_sol_client::question::pointer_query("/n", pqtlsn_sol_extract::TYPE_NUMBER, "application/json", 1 << 16, false)
            .unwrap()
            .encode()
            .to_vec(),
        seats,
        pool: Some(answer::Pool::default()),
        seat_fee: None,
        deadline_slots: None,
        limits: None,
        check: None,
        spki_sha256: None,
        template: None,
        sealed_to: None,
    }
}

/// The honest row: a pool request of four requests, made by the client from its probe of a server
/// that keeps the connection alive (four whole answers of three records each and `close_notify`:
/// `tags+close`, 14 records, the bytes and half again), answered by one real session that sends
/// them one a second, opened to FULFILLED with an entry per response that `account::response`
/// reads on its own. The control: the same requests in another order are another list, which
/// the prover refuses to answer for this request before anything is dialed.
#[test]
fn a_four_request_batch_is_answered_with_per_response_results() {
    let w = world();
    let _g = support::serial();
    let a = w.seats["a"];
    let q = batch_question(w.kept, vec![a], 4);
    let made = create(w, &q);
    let req = made.request;
    let d = w.v.data(&req).unwrap();
    assert_eq!((d[rq::N_REQUESTS], rq::check(&d)), (4, Some(rq::CHECK_TAGS | rq::CHECK_CLOSE)));
    let records = u16::from_le_bytes(d[rq::MAX_RESPONSE_RECORDS..rq::MAX_RESPONSE_RECORDS + 2].try_into().unwrap());
    let bytes = u32::from_le_bytes(d[rq::MAX_RESPONSE_BYTES..rq::MAX_RESPONSE_BYTES + 4].try_into().unwrap());
    assert_eq!(records, 4 * 3 + 1 + 2, "four answers of three records, the close_notify, and two more");
    assert!(bytes % 1024 == 0 && bytes < rq::MAX_BUFFER, "the probed bytes and half again, in KiB: {bytes}");
    let asked = Asked::of_request(&d).unwrap();
    assert_eq!(
        (made.seat_fee, made.prover_fee),
        (Floors::SEAT.floor(asked).total, Floors::PROVER.floor(asked).total),
        "priced for four and its limits"
    );
    // The control: another order is another list.
    let mut reordered = q.clone();
    reordered.requests.swap(1, 2);
    reordered.template = None;
    let refused = attempt(w, "batcher", &req, &reordered).unwrap_err();
    assert!(refused.contains("names the template"), "{refused}");
    let ans = answered(attempt(w, "batcher", &req, &q).unwrap());
    let concluded = |d: Option<Vec<u8>>| {
        d.map(|d| {
            let code = u32::from_le_bytes(d[rq::RESULT_CODE..rq::RESULT_CODE + 4].try_into().unwrap());
            format!("code {code:#x}, query {}, response {}, responses {}", d[rq::RESULT_QUERY], d[rq::RESULT_RESPONSE], d[rq::RESPONSES])
        })
    };
    assert_eq!(ans.state, rq::FULFILLED, "{}: {:?}", ans.state_name, concluded(w.v.data(&req)));
    let values: Vec<Option<String>> = ans.responses.iter().map(|r| r.as_ref().map(|r| String::from_utf8(r.values[0].clone()).unwrap())).collect();
    assert_eq!(values, [Some("0".into()), Some("1".into()), Some("2".into()), Some("3".into())], "each response its own value, in order");
    {
        let d = w.v.data(&req).expect("the request, open until its requester closes it");
        struct Sha;
        impl pqtlsn_sol_wire::account::Sha256 for Sha {
            fn hashv(&self, parts: &[&[u8]]) -> [u8; 32] {
                pqtlsn_crypto::sha2::sha256(&parts.concat())
            }
        }
        let at = pqtlsn_sol_client::Ix::new(PROGRAM, DREGG_MINT_MAINNET, [0; 32]).pdas.results(&at32(&d, rq::REQUESTER), &req);
        let data = w.v.data(&at).unwrap();
        let results = pqtlsn_sol_wire::account::Results { address: at, data: &data };
        for i in 0..4 {
            let r = pqtlsn_sol_wire::account::response(&Sha, &PROGRAM, &d, &req, results, i).expect("a whole response");
            assert_eq!(r.value(0).unwrap().value, i.to_string().as_bytes());
        }
        assert!(pqtlsn_sol_wire::account::response(&Sha, &PROGRAM, &d, &req, results, 4).is_none());
        assert_eq!(d[rq::RESPONSES], 4);
    }
}

/// A prover-side relay that forwards a connection to `upstream`, the client's records after its
/// first `keep` application-data records (its `Finished`, then its requests) dropped: a prover
/// that sends some of its request records and withholds the rest.
fn withholding_relay(upstream: u16, keep: usize) -> u16 {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for conn in l.incoming() {
            let Ok(mut client) = conn else { continue };
            let Ok(mut server) = TcpStream::connect(("127.0.0.1", upstream)) else { continue };
            let (mut c2, mut s2) = (client.try_clone().unwrap(), server.try_clone().unwrap());
            std::thread::spawn(move || {
                let _ = std::io::copy(&mut s2, &mut c2);
                let _ = c2.shutdown(std::net::Shutdown::Both);
            });
            std::thread::spawn(move || {
                let mut sent = 0;
                loop {
                    let mut h = [0u8; 5];
                    if client.read_exact(&mut h).is_err() {
                        break;
                    }
                    let mut body = vec![0u8; usize::from(u16::from_be_bytes([h[3], h[4]]))];
                    if client.read_exact(&mut body).is_err() {
                        break;
                    }
                    if h[0] == 23 {
                        sent += 1;
                        if sent > keep {
                            continue;
                        }
                    }
                    if server.write_all(&[&h[..], &body].concat()).is_err() {
                        break;
                    }
                }
            });
        }
    });
    port
}

/// P9: a prover that sends two of the four request records and waits; the server, asked nothing
/// more, closes after the two answers with `close_notify`. The stream passes `tags+close` (two
/// whole answers, valid tags, `close_notify`), the seat endorses the list of four, and the request
/// concludes NO_ANSWER INCOMPLETE: nobody is paid (the requester's escrow comes back whole, the
/// prover's bond back and no fee), and the two whole responses stand on their own. The request is
/// made against the server that answers every request (its probe sees four answers); the session
/// reaches, through the prover's own relay, the one that closes after two. The control is the
/// honest row's test: the same request answered whole is FULFILLED and paid.
#[test]
fn a_prover_that_sends_two_of_four_is_incomplete_and_unpaid() {
    let w = world();
    let _g = support::serial();
    let a = w.seats["a"];
    let q = batch_question(w.kept, vec![a], 4);
    let requester = key(w, "req").address();
    let paid_before = w.v.dregg(&requester);
    let made = create(w, &q);
    let req = made.request;
    // The prover's connection: its relay to the server that closes after two answers, which it
    // gives its first record (`Finished`) and two requests.
    let relay = withholding_relay(w.kept_two, 3);
    let mut withheld = q.clone();
    for r in &mut withheld.requests {
        r.url.pin = vec![SocketAddr::from(([127, 0, 0, 1], relay))];
    }
    let prover = key(w, "halfway").address();
    let before = w.v.dregg(&prover);
    let ans = answered(attempt(w, "halfway", &req, &withheld).unwrap());
    assert_eq!(ans.state, rq::NO_ANSWER, "{}", ans.state_name);
    let have: Vec<bool> = ans.responses.iter().map(Option::is_some).collect();
    assert_eq!(have, [true, true, false, false], "the two whole responses stand");
    pqtlsn_sol_client::finish::settle_as(&ctx(w, "halfway"), &key(w, "halfway"), &req, false, &Out::new(true)).ok();
    let d = w.v.data(&req).expect("settled, not closed");
    assert_eq!(u32::from_le_bytes(d[rq::RESULT_CODE..rq::RESULT_CODE + 4].try_into().unwrap()), rq::INCOMPLETE);
    assert_eq!(w.v.dregg(&prover), before, "the prover: its bond back, no fee");
    pqtlsn_sol_client::finish::finish(&ctx(w, "req"), &req, &Out::new(true)).ok();
    assert_eq!(w.v.dregg(&requester), paid_before, "the requester: its escrow back whole, the seat unpaid");
}

/// R8: the probe sends a list the way the session will and refuses to make a request of it when
/// the server does not answer every request whole on one connection (here one that closes after
/// one answer): no session could answer it. Nothing is signed. The control: the server that
/// keeps the connection alive passes the same probe, four answers of three records each.
#[test]
fn the_probe_refuses_a_batch_the_server_does_not_keep_alive() {
    let w = world();
    let _g = support::serial();
    let roots = answer::server_roots(&ctx(w, "probe")).unwrap();
    let kept = answer::probe_list(&batch_question(w.kept, vec![], 4).requests, &roots).unwrap();
    assert_eq!((kept.requests, kept.responses, kept.records, kept.close_notify), (4, 4, 13, true));
    let closed = answer::probe_list(&batch_question(w.kept_one, vec![], 4).requests, &roots).unwrap_err();
    assert!(closed.contains("answered 1 of the 4"), "{closed}");
    let a = w.seats["a"];
    let n = w.v.landed.lock().unwrap().len();
    assert!(answer::create(&ctx(w, "probe"), &batch_question(w.kept_one, vec![a], 4), &Out::new(true)).is_err());
    assert_eq!(w.v.landed.lock().unwrap().len(), n, "nothing sent");
}

// ---------------------------------------------------------------------------------------------
// The warm pool (`pqtlsn_sol_client::warm`): sessions prepared with seat `w`, which lists the
// `warm` and `warmself` provers, before their requests exist.

/// One authenticated session per seat, of one request of up to 1 KiB, held up to `ttl` (none: the
/// seat's limit less the margin).
fn warm_settings(ttl: Option<Duration>) -> warm::Settings {
    let class = warm::Class {
        engine: pqtlsn_mpc::session::Engine::Authenticated,
        group: NamedGroup::X25519MlKem768,
        suite: CipherSuite::ChaCha20Poly1305Sha256,
        requests: 1,
        max_request_len: 1024,
        release: pqtlsn_wire::table::Release::Deferred,
    };
    warm::Settings { sessions: 1, ttl, max_mb: 16_384, classes: vec![class] }
}

/// A resident pool of `party`'s prover key with the seats `seats` (name, and the address its pool
/// dials: the profile's own unless given).
fn warm_pool(w: &World, party: &str, seats: &[(&str, Option<String>)], settings: warm::Settings) -> warm::Pool {
    let c = ctx(w, party);
    let seed = answer::prover_seed(&c, &Out::new(true)).unwrap();
    let dialed = seats
        .iter()
        .map(|(n, tcp)| warm::Seat { address: w.seats[n], tcp: tcp.clone().unwrap_or_else(|| c.profile.seats[*n].tcp.clone().unwrap()) })
        .collect();
    let view: Arc<dyn pqtlsn_sol_seat::chain::ChainView> = c.chain.clone();
    warm::Pool::resident(view, seed, dialed, settings)
}

/// The pool's events until one `until` takes (all of them, in order), or a panic after `secs`.
fn events_until(pool: &warm::Pool, secs: u64, until: impl Fn(&warm::Event) -> bool) -> Vec<warm::Event> {
    let mut seen = Vec::new();
    let end = std::time::Instant::now() + Duration::from_secs(secs);
    while std::time::Instant::now() < end {
        for e in pool.events() {
            let done = until(&e);
            seen.push(e);
            if done {
                return seen;
            }
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    panic!("no such event in {secs} s; saw {seen:?}");
}

fn ready(seat: Address) -> impl Fn(&warm::Event) -> bool {
    move |e| matches!(e, warm::Event::Ready { seat: s, .. } if *s == seat)
}

fn held(pool: &warm::Pool, seat: Address) -> usize {
    pool.held().iter().find(|(a, ..)| *a == seat).map_or(0, |h| h.1)
}

/// A pool request made after its prover's pool prepared a session with its seat runs on that
/// session from its bind (the request was not known when it was prepared), is fulfilled with the
/// server's answer, and the pool prepares the next one with the seat.
#[test]
fn a_warm_pool_serves_a_pool_request_made_after_its_session() {
    let w = world();
    let _g = support::serial();
    let seat = w.seats["w"];
    let pool = warm_pool(w, "warm", &[("w", None)], warm_settings(None));
    events_until(&pool, 300, ready(seat));
    let q = question(w.closing, vec![seat], true, None);
    let req = create(w, &q).request;
    let out = Out::new(true);
    let ans =
        answered(answer::attempt(&ctx(w, "warm"), &req, &q, None, pqtlsn_mpc::session::Engine::Authenticated, None, Some(&pool), &out).unwrap());
    assert!(ans.prepared, "the answer ran on the prepared session");
    assert_eq!((ans.state, ans.values[0].as_deref(), ans.seat), (rq::FULFILLED, Some(PRICE), seat));
    assert_eq!(at32(&w.v.data(&req).unwrap(), rq::SUBMITTER), key(w, "warm").address());
    // The seat's place among its prepared sessions is free again: the pool prepares the next.
    events_until(&pool, 300, ready(seat));
    assert_eq!(held(&pool, seat), 1);
}

/// A held session is taken only for its own seat and the link key its far end proved: a request
/// through another seat runs cold and leaves it held; asked for its seat under another link key
/// (the seat's account changed), the pool hands out nothing and drops it. A pool entry for `w` that
/// dials another seat's daemon (`v`, which would prepare for this prover) gets no session at all:
/// the far end does not prove `w`'s key. A seat that prepares for no prover it lists refuses and
/// rests.
#[test]
fn a_held_session_is_bound_only_for_its_seat_and_the_link_key_it_proved() {
    let w = world();
    let _g = support::serial();
    let (seat, a) = (w.seats["w"], w.seats["a"]);
    let v_tcp = ctx(w, "warm").profile.seats["v"].tcp.clone().unwrap();
    let pool = warm_pool(w, "warm", &[("w", None), ("a", None)], warm_settings(None));
    let seen = events_until(&pool, 300, ready(seat));
    let rests = |e: &warm::Event| matches!(e, warm::Event::Rests { seat: s, .. } if *s == a);
    if !seen.iter().any(rests) {
        events_until(&pool, 120, rests);
    }
    assert_eq!(held(&pool, a), 0, "`a` prepares for no prover key");
    // Seat `a` only: cold, and the session with `w` stays held.
    let q = question(w.closing, vec![a], true, None);
    let req = create(w, &q).request;
    let ans = answered(
        answer::attempt(&ctx(w, "warm"), &req, &q, None, pqtlsn_mpc::session::Engine::Authenticated, None, Some(&pool), &Out::new(true)).unwrap(),
    );
    assert!(!ans.prepared, "a request through `a` never runs on a session prepared with `w`");
    assert_eq!((ans.state, ans.seat), (rq::FULFILLED, a));
    assert_eq!(held(&pool, seat), 1, "the session with `w` is still held");
    // `w` under another link key than the one its far end proved.
    let c = ctx(w, "warm");
    let mut link = pqtlsn_sol_seat::chain::opened_link_key(&*c.chain, &seat).unwrap();
    link[0] ^= 1;
    let url = &q.requests[0].url;
    assert!(pool.take(&seat, &link, url, &answer::server_roots(&c).unwrap(), Duration::ZERO, |_| true).is_none());
    assert_eq!(held(&pool, seat), 0, "dropped");
    assert!(pool.events().contains(&warm::Event::LinkChanged { seat }));
    drop(pool);
    // An entry for `w` that dials `v`'s daemon: the far end presents `v`'s key, refused at its hello.
    let wrong = warm_pool(w, "warm", &[("w", Some(v_tcp))], warm_settings(None));
    let seen = events_until(&wrong, 120, |e| matches!(e, warm::Event::Rests { seat: s, .. } if *s == seat));
    assert!(seen.iter().all(|e| !matches!(e, warm::Event::Ready { .. })), "{seen:?}");
    let warm::Event::Rests { why, .. } = seen.last().unwrap() else { unreachable!() };
    assert!(why.contains("another link key than the seat's"), "{why}");
}

/// A held session nobody takes is dropped when its time runs out, and the pool prepares another.
#[test]
fn a_held_session_is_dropped_when_its_time_runs_out_and_prepared_again() {
    let w = world();
    let _g = support::serial();
    let seat = w.seats["w"];
    let pool = warm_pool(w, "warm", &[("w", None)], warm_settings(Some(Duration::from_secs(2))));
    let first = events_until(&pool, 300, ready(seat));
    let warm::Event::Ready { held_for, .. } = first.last().unwrap() else { unreachable!() };
    assert_eq!(*held_for, Duration::from_secs(2));
    let then = events_until(&pool, 300, |e| matches!(e, warm::Event::Expired { seat: s } if *s == seat));
    assert!(then.iter().all(|e| !matches!(e, warm::Event::Ready { .. })), "nothing prepared while one is held: {then:?}");
    events_until(&pool, 300, ready(seat));
}

/// A held session made its key share in one group: a request whose server completes no handshake
/// in that group (the stand-in servers take X25519MLKEM768 only, the pool holds an MLKEM1024
/// session) runs on a cold session in the group its probe chose, and the held session stays held.
#[test]
fn a_request_whose_server_takes_another_group_than_the_held_session_runs_cold() {
    let w = world();
    let _g = support::serial();
    let seat = w.seats["w"];
    let mut settings = warm_settings(None);
    settings.classes[0].group = NamedGroup::MlKem1024;
    let pool = warm_pool(w, "warm", &[("w", None)], settings);
    events_until(&pool, 300, ready(seat));
    let q = question(w.closing, vec![seat], true, None);
    let req = create(w, &q).request;
    let ans = answered(
        answer::attempt(&ctx(w, "warm"), &req, &q, None, pqtlsn_mpc::session::Engine::Authenticated, None, Some(&pool), &Out::new(true)).unwrap(),
    );
    assert!(!ans.prepared, "the MLKEM1024 session was not bound to a request its server cannot take");
    assert_eq!((ans.state, ans.values[0].as_deref(), ans.seat), (rq::FULFILLED, Some(PRICE), seat));
    assert_eq!(held(&pool, seat), 1, "the held session is untouched");
}

/// A TCP relay to `port` whose connections `cut` closes, as a NAT dropping an idle mapping or a
/// restarted seat would.
fn cuttable(port: u16) -> (String, Arc<Mutex<Vec<TcpStream>>>) {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let at = l.local_addr().unwrap().to_string();
    let open: Arc<Mutex<Vec<TcpStream>>> = Arc::default();
    let kept = open.clone();
    std::thread::spawn(move || {
        for c in l.incoming().flatten() {
            let Ok(up) = TcpStream::connect(("127.0.0.1", port)) else { continue };
            kept.lock().unwrap().extend([c.try_clone().unwrap(), up.try_clone().unwrap()]);
            // Either side's end ends both: the seat sees the prover hang up, as without the relay.
            let pipe = |mut from: TcpStream, mut to: TcpStream| {
                std::thread::spawn(move || {
                    let _ = std::io::copy(&mut from, &mut to);
                    let _ = from.shutdown(std::net::Shutdown::Both);
                    let _ = to.shutdown(std::net::Shutdown::Both);
                })
            };
            pipe(c.try_clone().unwrap(), up.try_clone().unwrap());
            pipe(up, c);
        }
    });
    (at, open)
}

/// A held session whose link died before its request came is not bound: the bind fails, that
/// session is over, and the request runs on a cold session with the same seat.
#[test]
fn a_held_session_whose_link_died_is_not_bound_and_the_request_runs_cold() {
    let w = world();
    let _g = support::serial();
    let seat = w.seats["w"];
    let port: u16 = ctx(w, "warm").profile.seats["w"].tcp.as_ref().unwrap().rsplit(':').next().unwrap().parse().unwrap();
    let (relay, open) = cuttable(port);
    let pool = warm_pool(w, "warm", &[("w", Some(relay))], warm_settings(None));
    events_until(&pool, 300, ready(seat));
    for c in open.lock().unwrap().drain(..) {
        let _ = c.shutdown(std::net::Shutdown::Both);
    }
    let q = question(w.closing, vec![seat], true, None);
    let req = create(w, &q).request;
    let ans = answered(
        answer::attempt(&ctx(w, "warm"), &req, &q, None, pqtlsn_mpc::session::Engine::Authenticated, None, Some(&pool), &Out::new(true)).unwrap(),
    );
    assert!(!ans.prepared, "the dead session was not the answer's");
    assert_eq!((ans.state, ans.values[0].as_deref(), ans.seat), (rq::FULFILLED, Some(PRICE), seat));
}

/// `ask`'s session for a new self-proving request under the response check is prepared while the
/// request is created (`warm::prepare_ahead`) and runs from its bind once the request exists; an
/// unchecked one is not prepared ahead (a prepared session makes the check's material anyway).
#[test]
fn a_self_request_runs_on_the_session_prepared_while_it_was_created() {
    let w = world();
    let _g = support::serial();
    let seat = w.seats["w"];
    let c = ctx(w, "warmself");
    let out = Out::new(true);
    let unchecked = question(w.closing, vec![seat], false, None);
    assert!(warm::prepare_ahead(&c, &unchecked, pqtlsn_mpc::session::Engine::Authenticated, &out).is_none());
    let q = question(w.closing, vec![seat], false, Some(Check::TagsAndClose));
    let pool = warm::prepare_ahead(&c, &q, pqtlsn_mpc::session::Engine::Authenticated, &out).expect("a daemon seat it dials");
    let req = answer::create(&c, &q, &out).unwrap().request;
    let ans = answer::attempt(&c, &req, &q, None, pqtlsn_mpc::session::Engine::Authenticated, Some(Finish::Requester), Some(&pool), &out)
        .and_then(|o| o.answered(&req))
        .unwrap();
    assert!(ans.prepared, "the session prepared ahead was the answer's");
    assert_eq!((ans.state, ans.values[0].as_deref()), (rq::FULFILLED, Some(PRICE)));
}

// ---------------------------------------------------------------------------------------------
// Keepers: a batch a stock seat admits, a refresh another keeper has in flight, the prover's
// wake-up.

/// A keeper's batch sized for a stock seat (`cli::sentry::batch_size` under its probe of the server,
/// the seat's own booking rule, `--seat-memory-mib` at its default) is admitted by the stock seat
/// `a` and answered whole by a real session; one request more is refused at the hello for good,
/// naming the seat's whole budget (not "busy"), and the keeper's budgets learn it, so its next
/// batch for that seat is the admitted size again.
#[test]
fn a_keepers_batch_sized_for_a_stock_seat_is_admitted_and_one_more_is_refused_for_good() {
    use pqtlsn_mpc::daemon::{RESPONSE_LIMIT_BEYOND_MEMORY_WHY, SESSION_BEYOND_MEMORY_WHY};
    use pqtlsn_sol_client::cli::sentry::{batch_size, Budgets, SeatMemory};
    let w = world();
    let _g = support::serial();
    let a = w.seats["a"];
    let (c, out) = (ctx(w, "sizer"), Out::new(true));
    let all = batch_question(w.kept, vec![a], 32).requests;
    let p = answer::keeper_probe(&c, &all, &out).unwrap();
    let mut budgets = Budgets::new(SeatMemory { seat_memory_mib: pqtlsn_cli::daemon::DEFAULT_MEMORY_BUDGET_MB });
    let n = batch_size(&p, &all, budgets.of(&c, &a)).unwrap().unwrap();
    assert!(n > 1 && n < 32, "a stock seat admits some of the 32 and not all: {n}");
    // As the keeper asks: self-proving, the probe's check, the limits it declares for that many.
    let keeper_q = |n: usize| {
        let mut q = batch_question(w.kept, vec![a], n);
        (q.pool, q.limits, q.check) = (None, Some(p.limits_for(n)), Some(p.check()));
        q
    };
    let q = keeper_q(n);
    let req = answer::create(&c, &q, &out).unwrap().request;
    let ans = answer::answer(&c, &req, &q, &out).unwrap();
    assert_eq!(ans.state, rq::FULFILLED, "{}", ans.state_name);
    assert!(ans.responses.iter().all(Option::is_some) && ans.responses.len() == n, "every response read whole");
    pqtlsn_sol_client::finish::finish(&c, &req, &out).unwrap();
    // One more: refused at the hello as never fitting the stock seat's budget.
    let q = keeper_q(n + 1);
    let req = answer::create(&c, &q, &out).unwrap().request;
    let e = answer::answer(&c, &req, &q, &out).unwrap_err();
    assert!(e.contains(RESPONSE_LIMIT_BEYOND_MEMORY_WHY) || e.contains(SESSION_BEYOND_MEMORY_WHY), "{e}");
    let booked = answer::booking(&q.requests, p.limits_for(n + 1), p.check()).unwrap();
    assert_eq!(budgets.refused(&e, &[a], booked), vec![a]);
    assert_eq!(batch_size(&p, &all, budgets.of(&c, &a)).unwrap(), Some(n), "the next batch for it is the admitted size");
}

/// Two keepers on one topic (`docs/FEEDS.md` §3.1): while keeper A's refresh is in flight (made,
/// not yet answered), keeper B, which could be paid only from the slot A's `Record` takes first,
/// stands down; it asks again once A's request concludes, and once a request A never answers is
/// older than one session from its opening. A request whose seat fee is below every listed seat's
/// floor (a decoy no seat serves) never counts.
#[test]
fn a_second_keeper_stands_down_while_the_firsts_refresh_is_in_flight() {
    use pqtlsn_feeds_read::layout::sponsorship as sp;
    use pqtlsn_sol_client::cli::feeds::{in_flight, pays_uncovered};
    let w = world();
    let _g = support::serial();
    let (a, b) = (w.seats["a"], w.seats["b"]);
    let out = Out::new(true);
    let (ca, cb) = (ctx(w, "keepera"), ctx(w, "keeperb"));
    // The topic: the stand-in's owner field (no other test asks it: their requests of the same
    // template ask the price, another question), as `feeds topic create` makes it, and its refresh
    // as `feeds keep` asks it (self-proving, the template the topic names).
    let mut q = question(w.closing, vec![a], false, Some(Check::TagsAndClose));
    q.query = pqtlsn_sol_client::question::pointer_query("/data/owner", pqtlsn_sol_extract::TYPE_STRING, "application/json", 1 << 16, true)
        .unwrap()
        .encode()
        .to_vec();
    let (template, _, digest) = Request::templates(&q.requests).unwrap();
    q.template = Some(digest);
    let topic = pqtlsn_sol_client::feeds::Topic {
        name: support::HOST.as_bytes().to_vec(),
        template,
        query_index: 0,
        query: q.query[..pqtlsn_feeds_read::QUERY_SIZE].try_into().unwrap(),
        max_skew_s: 600,
    };
    // A sponsorship of one slot, seats a and b by address, its slot unpaid for ten minutes.
    let (_, now) = cb.chain.clock().unwrap();
    let seats = [a, b].concat();
    let lists = pqtlsn_sol_wire::accept::Accept { seats: &seats, ..Default::default() };
    let mut d = vec![0u8; sp::len(1, lists.encoded_len())];
    d[..8].copy_from_slice(&sp::MAGIC);
    d[sp::N_SLOTS] = 1;
    d[sp::RATE..sp::RATE + 8].copy_from_slice(&1u64.to_le_bytes());
    d[sp::CAP..sp::CAP + 8].copy_from_slice(&1_000u64.to_le_bytes());
    d[sp::slot_at(0) + sp::S_LAST_PAID..sp::slot_at(0) + sp::S_LAST_PAID + 8].copy_from_slice(&(now - 600).to_le_bytes());
    lists.write(&mut d[sp::slot_at(1)..]).unwrap();
    // What keeper B (asking seat b) sees: the requests in flight it counts, and whether it asks.
    let b_asks = || {
        let me = cb.keypair().unwrap().address();
        let flights = in_flight(&cb, &topic, &me).unwrap().flights;
        let theirs: Vec<Vec<(Address, Option<pqtlsn_sol_wire::accept::Appraisal>)>> =
            flights.iter().map(|f| f.seats.iter().map(|s| (*s, None)).collect()).collect();
        let (_, now) = cb.chain.clock().unwrap();
        (flights.iter().map(|f| f.request).collect::<Vec<_>>(), pays_uncovered(std::slice::from_ref(&d), &theirs, &[(b, None)], now))
    };
    assert_eq!(b_asks(), (vec![], true), "nothing in flight: B asks");
    let first = answer::create(&ca, &q, &out).unwrap().request;
    assert_eq!(b_asks(), (vec![first], false), "A's refresh in flight takes the one slot first: B stands down");
    // Concluded: no longer in flight.
    let ans = answer::answer(&ca, &first, &q, &out).unwrap();
    assert_eq!(ans.state, rq::FULFILLED, "{}", ans.state_name);
    assert_eq!(b_asks(), (vec![], true), "A's request concluded: B asks");
    pqtlsn_sol_client::finish::finish(&ca, &first, &out).unwrap();
    // Never answered: counted for one session from its opening, then not.
    let second = answer::create(&ca, &q, &out).unwrap().request;
    assert_eq!(b_asks(), (vec![second], false));
    let opened = u64::from_le_bytes(w.v.data(&second).unwrap()[rq::OPENED_SLOT..rq::OPENED_SLOT + 8].try_into().unwrap());
    w.v.warp(opened + answer::session_slots(1) - 1);
    assert_eq!(b_asks().0, vec![second], "within one session of its opening it still counts");
    w.v.warp(opened + answer::session_slots(1));
    assert_eq!(b_asks(), (vec![], true), "older than one session: B asks");
    let me = cb.keypair().unwrap().address();
    let overdue: Vec<(Address, Address)> = in_flight(&cb, &topic, &me).unwrap().overdue.iter().map(|f| (f.request, f.requester)).collect();
    assert_eq!(overdue, vec![(second, ca.keypair().unwrap().address())], "open past its session: overdue, its requester named");
    // A decoy no listed seat would serve for its fee.
    let mut cheap = q.clone();
    cheap.seat_fee = Some(1);
    answer::create(&ca, &cheap, &out).unwrap();
    assert_eq!(b_asks(), (vec![], true), "a request below every listed seat's floor never counts");
}

/// `prover run` wakes on a pool request opening (`programSubscribe` on the cluster's websocket),
/// not at its next poll: here the poll is 20 s, and the prover is woken within 3 s of the request's
/// creation, its round then looking at the request (and passing it over: the stand-in server is not
/// a public host, which is all a pool prover reaches; the look is what this shows). The websocket
/// taken down mid-run: the prover says so and keeps polling (the next request is seen at a poll);
/// once the websocket is back it subscribes again and is woken again.
#[test]
fn a_pool_prover_wakes_on_a_request_opening_and_polls_while_the_websocket_is_down() {
    let w = world();
    let _g = support::serial();
    let a = w.seats["a"];
    // The prover: no session prepared ahead, a 20 s poll.
    let mut file = profile::Profiles::load(&w.profiles).unwrap();
    file.profiles.get_mut("waker").unwrap().prover =
        Some(profile::Prover { poll_s: 20, warm: profile::ProverWarm { sessions: 0, ..Default::default() }, ..Default::default() });
    file.save(&w.profiles).unwrap();
    let base = w.ws_made();
    let lines: Arc<Mutex<Vec<(std::time::Instant, String)>>> = Arc::default();
    {
        let (lines, g) = (lines.clone(), global(w, "waker"));
        std::thread::spawn(move || {
            let c = <cli::Cli as clap::Parser>::try_parse_from(["pqtlsn-sol", "prover", "run"]).unwrap();
            let cli::Cmd::Prover(cmd) = c.cmd else { unreachable!() };
            let sink: pqtlsn_sol_client::out::Sink = Arc::new(move |l: &str| lines.lock().unwrap().push((std::time::Instant::now(), l.to_string())));
            let mut out = Out::captured(sink);
            let r = cli::prover::run(&g, cmd, &mut out);
            panic!("the prover stopped: {r:?}");
        });
    }
    let subscriptions = |n: usize| {
        for _ in 0..1_500 {
            if w.ws_made() >= n {
                return;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        panic!("no subscription {n}: {:?}", lines.lock().unwrap());
    };
    // The first line after `since` that `test` takes, within `within`.
    let line_after = |since: std::time::Instant, within: Duration, test: &dyn Fn(&str) -> bool| {
        let end = std::time::Instant::now() + within;
        while std::time::Instant::now() < end {
            if let Some((t, _)) = lines.lock().unwrap().iter().find(|(t, l)| *t >= since && test(l)) {
                return Some(*t);
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        None
    };
    let looked_at = |req: &Address, since| {
        let tag = format!("{}  passed over", base58(req));
        line_after(since, Duration::from_secs(60), &|l: &str| l.starts_with(&tag))
    };
    let open = || {
        let made = answer::create(&ctx(w, "pooler"), &question(w.closing, vec![a], true, None), &Out::new(true)).unwrap();
        (made.request, std::time::Instant::now())
    };
    subscriptions(base + 1);
    std::thread::sleep(Duration::from_secs(2));
    let (first, made) = open();
    let woken = line_after(made, Duration::from_secs(30), &|l: &str| l.starts_with("a pool request opened")).expect("woken");
    assert!(woken.duration_since(made) < Duration::from_secs(3), "woken {:?} after the request's creation", woken.duration_since(made));
    assert!(looked_at(&first, made).is_some(), "and its round looked at the request: {:?}", lines.lock().unwrap());
    // The websocket goes down: the prover is told, and a request is still seen, at a poll.
    w.v.ws.down.store(true, Ordering::SeqCst);
    std::thread::sleep(Duration::from_millis(500));
    let (second, made) = open();
    assert!(looked_at(&second, made).is_some(), "seen at a poll while the websocket is down: {:?}", lines.lock().unwrap());
    assert!(
        lines.lock().unwrap().iter().any(|(_, l)| l.starts_with("no subscription to the program's open pool requests")),
        "{:?}",
        lines.lock().unwrap()
    );
    // Back: subscribed again (after its backoff), and woken again.
    w.v.ws.down.store(false, Ordering::SeqCst);
    subscriptions(base + 2);
    std::thread::sleep(Duration::from_secs(2));
    let (third, made) = open();
    let woken = line_after(made, Duration::from_secs(30), &|l: &str| l.starts_with("a pool request opened")).expect("woken again");
    assert!(woken.duration_since(made) < Duration::from_secs(3), "woken again {:?} after the request's creation", woken.duration_since(made));
    assert!(looked_at(&third, made).is_some());
}

impl World {
    /// Subscriptions the cluster's websocket has confirmed.
    fn ws_made(&self) -> usize {
        self.v.ws.made.load(Ordering::SeqCst)
    }
}

// ---------------------------------------------------------------------------------------------
// Conditional payments (`sol/escrow`, docs/ESCROW.md, "Two examples"): each example against a
// stand-in for its real host serving a body captured from that host, through the `escrow`
// commands a user types (propose, accept, settle) and the library calls `escrow ask` makes for
// the reading (the stand-in is reached at its pin: `ask` dials a host by name).

/// Where these tests load the escrow program: built for LiteSVM, reading the base program at
/// [`PROGRAM`] (ci.yml's `litesvm` builds), or `SOL_ESCROW_SO`.
const ESCROW: Address = [0xe5; 32];

/// What api.weather.gov served on 2026-12-12 for KSEA's (Seattle-Tacoma) 23:53Z observation of
/// 2026-12-10: `precipitationLast6Hours` 3.3 mm.
const KSEA_RAIN: &[u8] = include_bytes!("payments/weather-KSEA-2026-12-10T2353Z.json");
/// The same of 2026-12-11: 0 mm.
const KSEA_DRY: &[u8] = include_bytes!("payments/weather-KSEA-2026-12-11T2353Z.json");
/// What crates.io served on 2026-12-12 for `/api/v1/crates/serde/1.0.219`: `"yanked":false`.
const SERDE_1_0_219: &[u8] = include_bytes!("payments/crates-serde-1.0.219.json");

fn wall() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs()
}

/// An RFC 9110 IMF-fixdate of Unix second `t`.
fn http_date(t: u64) -> String {
    let (days, s) = (t / 86_400, t % 86_400);
    // Howard Hinnant's civil_from_days.
    let z = days as i64 + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    let wd = ["Thu", "Fri", "Sat", "Sun", "Mon", "Tue", "Wed"][(days % 7) as usize];
    let mon = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"][(m - 1) as usize];
    format!("{wd}, {d:02} {mon} {y} {:02}:{:02}:{:02} GMT", s / 3_600, s / 60 % 60, s % 60)
}

/// An answer of `body` as `content_type`, dated when it is sent, as the real hosts date theirs.
fn dated(content_type: &'static str, body: &'static [u8]) -> Arc<dyn Fn() -> Vec<u8> + Send + Sync> {
    Arc::new(move || {
        let head = format!(
            "HTTP/1.1 200 OK\r\nDate: {}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            http_date(wall()),
            body.len()
        );
        [head.as_bytes(), body].concat()
    })
}

/// The escrow program, loaded into the cluster once.
fn escrow(w: &World) -> pqtlsn_sol_client::escrow::EscrowIx {
    static LOADED: OnceLock<()> = OnceLock::new();
    LOADED.get_or_init(|| {
        let so = std::env::var_os("SOL_ESCROW_SO")
            .map_or_else(|| PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../target/deploy/litesvm/pqtlsn_escrow.so"), PathBuf::from);
        w.v.svm
            .lock()
            .unwrap()
            .add_program_from_file(ESCROW, &so)
            .unwrap_or_else(|e| panic!("the escrow built for LiteSVM (ci.yml), {}: {e:?}", so.display()));
    });
    pqtlsn_sol_client::escrow::EscrowIx { program: ESCROW, mint: DREGG_MINT_MAINNET }
}

/// The chain's clock at Unix second `t`, its slot as it is.
fn clock_at(w: &World, t: u64) {
    let mut svm = w.v.svm.lock().unwrap();
    let mut c: solana_clock::Clock = svm.get_sysvar();
    c.unix_timestamp = t as i64;
    svm.set_sysvar(&c);
}

/// `pqtlsn-sol escrow <args>` as `party` types it: its output's fields, or its error.
fn escrow_cli(w: &World, party: &str, args: &[&str]) -> Result<Out, String> {
    let v: Vec<&str> = ["pqtlsn-sol", "escrow"].into_iter().chain(args.iter().copied()).collect();
    let c = <cli::Cli as clap::Parser>::try_parse_from(v).map_err(|e| e.to_string())?;
    let cli::Cmd::Escrow(cmd) = c.cmd else { unreachable!() };
    let mut out = Out::new(true);
    cli::escrow::run(&global(w, party), cmd, &mut out)?;
    Ok(out)
}

fn field(out: &Out, k: &str) -> String {
    out.field(k).and_then(Value::as_str).unwrap_or_else(|| panic!("no {k}")).to_string()
}

/// The stand-in on `port` for `path`, reached at its pin.
fn stand_in_url(port: u16, path: &str) -> Request {
    let mut r = Request::get(&format!("https://{}:{port}{path}", support::HOST)).unwrap();
    r.url.pin = vec![SocketAddr::from(([127, 0, 0, 1], port))];
    r
}

/// What `pqtlsn-sol escrow ask <payment> --seat <seat>` does for `party`, the stand-in reached at
/// its pin: a request of exactly the payment's question through `seat`, its response limits and
/// check from a probe of the server (as `ask` measures them: a weather observation is over the
/// default limit), the session, and `Submit` riding in the transaction that settles and closes the
/// request (simulated first: when the escrow refuses the reading, the request is finished alone).
/// The DREGG the request cost, and whether the reading was taken (its refusal if not).
fn payee_asks(w: &World, party: &str, payment: &Address, url: Request, seat: Address) -> (u64, Result<(), String>) {
    let (c, out) = (ctx(w, party), Out::new(true));
    let d = w.v.data(payment).expect("the payment");
    let k = pqtlsn_escrow::Payment::read(&d).expect("a payment");
    let probe = answer::keeper_probe(&c, std::slice::from_ref(&url), &out).unwrap();
    let q = Question {
        requests: vec![url],
        query: k.query().to_vec(),
        seats: vec![seat],
        pool: None,
        seat_fee: None,
        deadline_slots: None,
        limits: Some(probe.limits()),
        check: Some(probe.check()),
        spki_sha256: Some(k.keys()[..32].try_into().unwrap()),
        template: Some(k.key(pqtlsn_escrow::layout::payment::TEMPLATE)),
        sealed_to: None,
    };
    let made = answer::create(&c, &q, &out).unwrap();
    let ans = answer::answer_with(&c, &made.request, &q, None, pqtlsn_mpc::session::Engine::Authenticated, &out).unwrap();
    assert_eq!(ans.state, rq::FULFILLED, "{}", ans.state_name);
    let submit = [escrow(w).submit(c.keypair().unwrap().address(), *payment, made.request)];
    let taken = match pqtlsn_sol_client::finish::finish_with(&c, &made.request, ("escrow_submit", &submit), &out) {
        Ok(_) => Ok(()),
        Err(e) => {
            pqtlsn_sol_client::finish::finish(&c, &made.request, &out).unwrap();
            Err(e)
        }
    };
    assert!(w.v.data(&made.request).is_none(), "the request is settled and closed either way");
    (rq::escrow_total(made.prover_fee, made.seat_fee).unwrap(), taken)
}

/// The weather refund: a seller sets aside a buyer's refund of 25 DREGG, released to the buyer if
/// api.weather.gov reports more than 2.5 mm of precipitation in the six hours before KSEA's 23:53Z
/// observation (`/stations/KSEA/observations/<time>`, `/properties/precipitationLast6Hours/value`,
/// a number, served as `application/geo+json`), refunded to the seller otherwise. The seller runs
/// no seat: the buyer proves through the neutral seat both named (row 2). For 2026-12-10 (3.3 mm)
/// the buyer's reading releases the refund at once. For 2026-12-11 (0 mm) the buyer's reading is
/// refused (`NOT_MET`), nothing settles before the deadline and its skew have passed, and then the
/// set-aside goes back to the seller (row 3).
#[test]
fn a_weather_refund_releases_on_reported_rain_and_refunds_otherwise() {
    let w = world();
    let _g = support::serial();
    escrow(w);
    clock_at(w, wall());
    let neutral = w.seats["a"];
    let (seller, buyer) = (key(w, "seller").address(), key(w, "buyer").address());
    let spki = pqtlsn_crypto::hex(&answer::server_key_at(&stand_in_url(w.rain, "/").url, &answer::server_roots(&ctx(w, "seller")).unwrap()).unwrap());
    // What the seller types, then what the buyer types after reading every term.
    let agree = |port: u16, obs: &str, id: &str| -> (String, Request) {
        let path = format!("/stations/KSEA/observations/{obs}");
        let url = format!("https://{}:{port}{path}", support::HOST);
        let p = escrow_cli(
            w,
            "seller",
            &[
                "propose",
                &url,
                "--pointer",
                "/properties/precipitationLast6Hours/value",
                "--content-type",
                "application/geo+json",
                "--payee",
                &base58(&buyer),
                "--amount",
                "25",
                "--condition",
                "gt",
                "--target",
                "2.5",
                "--neutral",
                &base58(&neutral),
                "--spki",
                &spki,
                "--not-before",
                obs,
                "--deadline",
                "+3d",
                "--id",
                id,
            ],
        )
        .unwrap();
        let (payment, th) = (field(&p, "payment"), field(&p, "terms_hash"));
        assert_eq!(field(&p, "state"), "PROPOSED");
        let shown = escrow_cli(w, "buyer", &["show", &payment, "--url", &url]).unwrap();
        assert_eq!(shown.field("condition").unwrap()["target"], "2.5");
        assert_eq!(shown.field("payee").unwrap()["deposit"], 0, "a pure refund: the buyer deposits nothing");
        escrow_cli(w, "buyer", &["accept", &payment, "--terms-hash", &th, "--url", &url]).unwrap();
        (payment, stand_in_url(port, &path))
    };

    // 2026-12-10: rain reported.
    let (s0, b0) = (w.v.dregg(&seller), w.v.dregg(&buyer));
    let (rainy, url) = agree(w.rain, "2026-12-10T23:53:00Z", "1");
    let pay = pqtlsn_sol_client::net::addr("payment", &rainy).unwrap();
    let (fee, taken) = payee_asks(w, "buyer", &pay, url, neutral);
    taken.expect("3.3 mm meets > 2.5");
    let settled = escrow_cli(w, "buyer", &["settle", &rainy]).unwrap();
    assert_eq!(settled.field("settled").unwrap()["outcome"], "released");
    assert_eq!(settled.field("settled").unwrap()["row"], pqtlsn_escrow::row::NEUTRAL);
    assert!(w.v.data(&pay).is_none(), "settled and closed in one transaction");
    assert_eq!(w.v.dregg(&buyer), b0 + 25_000_000 - fee, "the buyer has its refund, less its request's fees");
    assert_eq!(w.v.dregg(&seller), s0 - 25_000_000);

    // 2026-12-11: dry. The buyer's reading is refused; the seller gets the set-aside back after
    // the deadline (and its skew).
    let (s0, b0) = (w.v.dregg(&seller), w.v.dregg(&buyer));
    let (dry, url) = agree(w.dry, "2026-12-11T23:53:00Z", "2");
    let pay = pqtlsn_sol_client::net::addr("payment", &dry).unwrap();
    let (fee, taken) = payee_asks(w, "buyer", &pay, url, neutral);
    let refused = taken.unwrap_err();
    assert!(refused.contains("NOT_MET"), "0 mm does not meet > 2.5: {refused}");
    let early = escrow_cli(w, "seller", &["settle", &dry]).expect_err("nothing to settle before the deadline");
    assert!(early.contains("nothing to settle yet"), "{early}");
    let refund_after = pqtlsn_escrow::Payment::read(&w.v.data(&pay).unwrap()).unwrap().refund_after();
    clock_at(w, refund_after + 1);
    let settled = escrow_cli(w, "seller", &["settle", &dry]);
    clock_at(w, wall());
    let settled = settled.unwrap();
    assert_eq!(settled.field("settled").unwrap()["outcome"], "refunded");
    assert_eq!(settled.field("settled").unwrap()["row"], pqtlsn_escrow::row::DEADLINE);
    assert_eq!((w.v.dregg(&seller), w.v.dregg(&buyer)), (s0, b0 - fee), "the set-aside back to the seller; the buyer paid only its request");
}

/// The release bounty: a funder pays a maintainer 100 DREGG once crates.io shows version 1.0.219 of
/// serde published and not yanked (`/api/v1/crates/serde/1.0.219`, `/version/yanked`, a bool,
/// equal to `false`: crates.io gives versions in no comparable form, so a bounty names the version
/// it pays for). The maintainer bonds 5 DREGG, back to it with the bounty. The funder runs a seat
/// (`b`, of the "seats" profile): one reading the maintainer proves through it releases (row 1);
/// the neutral side is an attested image the payment lists, which no machine here runs.
#[test]
fn a_release_bounty_pays_the_maintainer_once_the_version_is_published() {
    let w = world();
    let _g = support::serial();
    escrow(w);
    clock_at(w, wall());
    let own = w.seats["b"];
    let maintainer = key(w, "maintainer").address();
    let spki = pqtlsn_crypto::hex(
        &answer::server_key_at(&stand_in_url(w.crate_version, "/").url, &answer::server_roots(&ctx(w, "seats")).unwrap()).unwrap(),
    );
    let path = "/api/v1/crates/serde/1.0.219";
    let url = format!("https://{}:{}{path}", support::HOST, w.crate_version);
    let (image, platform) = (pqtlsn_crypto::hex(&[0x6d; 32]), pqtlsn_crypto::hex(&[0x70; 32]));
    let p = escrow_cli(
        w,
        "seats",
        &[
            "propose",
            &url,
            "--pointer",
            "/version/yanked",
            "--type",
            "bool",
            "--payee",
            &base58(&maintainer),
            "--amount",
            "100",
            "--payee-deposit",
            "5",
            "--condition",
            "eq",
            "--target",
            "false",
            "--my-seat",
            "b",
            "--image",
            &image,
            "--platform",
            &platform,
            "--spki",
            &spki,
            "--deadline",
            "+30d",
        ],
    )
    .unwrap();
    let (bounty, th) = (field(&p, "payment"), field(&p, "terms_hash"));
    assert_eq!(p.field("seats").unwrap()["payer"], base58(&own));
    let m0 = w.v.dregg(&maintainer);
    escrow_cli(w, "maintainer", &["accept", &bounty, "--terms-hash", &th, "--url", &url]).unwrap();
    assert_eq!(w.v.dregg(&maintainer), m0 - 5_000_000, "the bond is in the vault");
    let pay = pqtlsn_sol_client::net::addr("payment", &bounty).unwrap();
    let (fee, taken) = payee_asks(w, "maintainer", &pay, stand_in_url(w.crate_version, path), own);
    taken.expect("serde 1.0.219 is published and not yanked");
    let settled = escrow_cli(w, "maintainer", &["settle", &bounty]).unwrap();
    assert_eq!(settled.field("settled").unwrap()["outcome"], "released");
    assert_eq!(settled.field("settled").unwrap()["row"], pqtlsn_escrow::row::PAYER_SEAT, "the funder's own seat released it alone");
    assert_eq!(w.v.dregg(&maintainer), m0 + 100_000_000 - fee, "the bounty, the bond back, less the request's fees");
}

/// A sealed answer asked from the command line, the devnet red at 16cd32e: `pqtlsn-sol ask <url>
/// --pointer … --seat <seat> --sealed-to <this key>` makes the request ANSWER_SEALED, its session
/// runs the sealed release order (`Registration::configure` derives it from the request's answer
/// kind; before, every prover path ran deferred and the seat refused the session at its hello,
/// `AnswerRelease`), the seat's release concludes it SEALED, and `ask` unseals it at once to the
/// server's value. Twice: unchecked through seat `a` (a cold session), and under `tags-close`
/// through seat `v`, which holds a session prepared ahead for this prover while the request is
/// created (`warm::prepare_ahead`: the class carries the release order, or the bind is refused).
#[test]
fn a_sealed_answer_asked_from_the_cli_ends_sealed_and_is_unsealed() {
    let w = world();
    let me = base58(&key(w, "sealer").address());
    let url = format!("https://{}:{}/v1/price?symbol=DREGG", support::HOST, w.closing);
    let at = format!("127.0.0.1:{}", w.closing);
    for (seat, check) in [("a", "none"), ("v", "tags-close")] {
        let argv = ["pqtlsn-sol", "ask", &url, "--pointer", "/data/price", "--seat", seat, "--check", check, "--sealed-to", &me, "--connect-to", &at];
        let cli::Cmd::Ask(a) = <cli::Cli as clap::Parser>::try_parse_from(argv).unwrap().cmd else { unreachable!() };
        let notes = Arc::new(Mutex::new(Vec::<String>::new()));
        let sink = notes.clone();
        let mut out = Out::captured(Arc::new(move |l: &str| sink.lock().unwrap().push(l.to_string())));
        cli::ask::run(&global(w, "sealer"), a, &mut out).unwrap_or_else(|e| panic!("seat {seat}, check {check}: {e}"));
        let bound = notes.lock().unwrap().iter().any(|l| l.contains("a session prepared") && l.contains("bound to this request"));
        assert_eq!(bound, seat == "v", "seat {seat}: the session prepared ahead (sealed) was bound: {:?}", notes.lock().unwrap());
        let field = |k: &str| out.field(k).cloned().unwrap_or(Value::Null);
        assert_eq!(field("state"), json!("SEALED"), "seat {seat}: concluded by the release, never opened");
        assert_eq!(field("outcome"), json!("FULFILLED"), "seat {seat}: unsealed as the program would have opened it");
        assert_eq!(field("values")[0][0]["value"], json!(std::str::from_utf8(PRICE).unwrap()), "seat {seat}");
        assert!(field("response").as_str().is_some_and(|r| r.as_bytes() == RESPONSE), "seat {seat}: the whole response");
        assert_eq!((field("settled"), field("closed")), (json!(true), json!(true)), "seat {seat}");
    }
}
