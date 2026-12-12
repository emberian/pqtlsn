//! A cluster in the test process: the program built for SBF in LiteSVM behind the JSON-RPC methods
//! `pqtlsn-sol` and the seats call, on 127.0.0.1 ([`Validator`]), so the client's own chain code
//! (`net::Chain`, the `soltx` sender, `TxCommitter`, `status`) talks to it as to a validator. Moved
//! here from `tests/answering.rs` so `tests/status.rs` reads the same cluster.

use super::*;
use litesvm::LiteSVM;
use pqtlsn_sol_client::{token, DREGG_MINT_MAINNET, TOKEN_2022};
use pqtlsn_sol_seat::chain::{base58, base58_decode};
use serde_json::{json, Value};
use std::collections::{HashMap, VecDeque};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

/// The cluster's genesis hash.
pub const GENESIS: [u8; 32] = [7; 32];
/// The base program's address in it.
pub const PROGRAM: Address = [0x9d; 32];

/// LiteSVM answering JSON-RPC as a validator does, for the methods `pqtlsn-sol` and the seats call:
/// every commitment is the same (what LiteSVM holds), a transaction lands when it is sent or is
/// refused as a failed preflight is, with its logs.
pub struct Validator {
    pub svm: Mutex<Svm>,
    /// The blockhashes a transaction may name, newest last: each landing makes a new one (a block),
    /// and a cluster takes a transaction whose blockhash is one of its last [`BLOCKHASH_AGE`]
    /// blocks', so the transactions of one wave, signed under one blockhash, all land. LiteSVM
    /// itself takes only its latest, so its own check is off and this one stands in for it.
    pub recent: Mutex<VecDeque<[u8; 32]>>,
    /// Signatures that landed, with their compute units.
    pub landed: Mutex<HashMap<String, u64>>,
    /// Every transaction that landed, in order: what it asked and used ([`Metered`]).
    pub asked: Mutex<Vec<Metered>>,
    /// The pubsub websocket, on the RPC port plus one.
    pub ws: Ws,
    /// A seat whose `Release` transactions are lost on the way (the cluster never sees them): a
    /// seat that endorses and then does not release.
    pub release_lost: Mutex<Option<Address>>,
    /// A key whose transactions carrying an `Open` are lost on the way: a prover that never opens.
    pub muted: Mutex<Option<Address>>,
}

/// The cluster's pubsub websocket (`programSubscribe`, what `prover run` wakes on). `down`: every
/// connection is closed and new ones are refused, as an RPC provider's websocket outage.
#[derive(Default)]
pub struct Ws {
    pub subs: Mutex<Vec<WsSub>>,
    pub down: std::sync::atomic::AtomicBool,
    /// Subscriptions confirmed so far.
    pub made: std::sync::atomic::AtomicUsize,
}

/// One subscription: what it takes, its id, the bytes of what it took as of the last notification,
/// and its connection's queue.
pub struct WsSub {
    pub program: Address,
    pub filters: Vec<Value>,
    pub id: u64,
    pub seen: HashMap<Address, Vec<u8>>,
    pub tx: std::sync::mpsc::Sender<String>,
}

/// Whether account bytes `d` pass `getProgramAccounts` filters (`dataSize`, `memcmp`).
pub fn filtered(filters: &[Value], d: &[u8]) -> bool {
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

/// A lock of the cluster's state taken whatever panicked while it was held. The cluster serves
/// every test of a binary, and a test whose assertion fails with a guard of it alive (an
/// `assert_eq!(v.asked.lock().unwrap().len(), ..)`) poisons that lock: with `lock().unwrap()`
/// every call after it panicked in its connection thread unanswered, and the next test's first
/// transaction waited out its 120 s as "not landed". Each guarded value is whole between two
/// statements (a landing is LiteSVM's own, a list push), so the state a panic leaves is usable.
pub trait Held<T> {
    fn held(&self) -> MutexGuard<'_, T>;
}

impl<T> Held<T> for Mutex<T> {
    fn held(&self) -> MutexGuard<'_, T> {
        self.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// Blocks a transaction's blockhash stays valid for (the cluster's `MAX_PROCESSING_AGE`).
pub const BLOCKHASH_AGE: usize = 150;

/// One landed transaction's compute units: the limit it asked (a legacy transaction's
/// `SetComputeUnitLimit`, a v1 header's), the units it used, and its instructions (their
/// accounts' addresses, not their flags).
#[derive(Clone, Debug)]
pub struct Metered {
    pub limit: u32,
    pub used: u64,
    pub ixs: Vec<pqtlsn_sol_seat::soltx::Instruction>,
}

impl Metered {
    pub fn of(tx: &solana_transaction::versioned::VersionedTransaction, used: u64) -> Self {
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

pub fn so_path() -> PathBuf {
    std::env::var_os("SOL_PQTLSN_SO")
        .map_or_else(|| PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../target/deploy/pqtlsn_sol_program.so"), PathBuf::from)
}

pub fn account_json(a: &solana_account::Account, slice: Option<(usize, usize)>) -> Value {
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

pub fn addr_of(v: &Value) -> Address {
    v.as_str().and_then(base58_decode).and_then(|b| b.try_into().ok()).expect("an address")
}

/// The JSON a validator gives for a failed transaction's error.
pub fn err_json(e: &solana_transaction_error::TransactionError) -> Value {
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
    /// The cluster with the base program ([`so_path`]) at [`PROGRAM`].
    pub fn new() -> Arc<Self> {
        Self::with(Some((PROGRAM, so_path())), false)
    }

    /// The cluster without any program: its accounts are what a test sets ([`Svm::set_account`]),
    /// for readers (`status`) that send nothing.
    pub fn bare() -> Arc<Self> {
        Self::with(None, false)
    }

    /// The cluster with the build at `so` loaded at `program`, the precompiles (secp256r1, which
    /// an attested seat's registration and Intel's collateral are checked with) and v1
    /// transactions (`enable_tx_v1` active: a registration is one 3.6 kB transaction).
    pub fn at(program: Address, so: PathBuf) -> Arc<Self> {
        Self::with(Some((program, so)), true)
    }

    fn with(program: Option<(Address, PathBuf)>, attested: bool) -> Arc<Self> {
        let base = LiteSVM::new().with_blockhash_check(false);
        let mut svm = Svm(if attested { base.with_precompiles() } else { base });
        if let Some((at, so)) = program {
            svm.add_program_from_file(at, &so).unwrap_or_else(|e| panic!("load the SBF program {}: {e:?}", so.display()));
        }
        if attested {
            let feature = |s: &str| base58_decode(s).and_then(|b| <[u8; 32]>::try_from(b).ok()).expect("an address");
            let mut active = vec![1u8];
            active.extend(0u64.to_le_bytes());
            svm.set_account(
                feature("txv1aq4pp281K9um3tnPgkfX8UqtFT6wcVW3hNezGLL"),
                account(&feature("Feature111111111111111111111111111111111111"), 1_000_000, active),
            )
            .unwrap();
        }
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
            release_lost: Mutex::new(None),
            muted: Mutex::new(None),
        })
    }

    /// The cluster at `slot`, its clock's time left as it is (a statement's time is the wall
    /// clock's).
    pub fn warp(&self, slot: u64) {
        let mut svm = self.svm.held();
        let mut clock: solana_clock::Clock = svm.get_sysvar();
        clock.slot = slot;
        svm.set_sysvar(&clock);
    }

    /// Whether `tx` carries a `Release` by the seat whose releases are lost.
    pub fn release_lost(&self, tx: &solana_transaction::versioned::VersionedTransaction) -> bool {
        let Some(seat) = *self.release_lost.held() else { return false };
        let keys = tx.message.static_account_keys();
        tx.message.instructions().iter().any(|i| {
            raw(&keys[usize::from(i.program_id_index)]) == PROGRAM
                && i.data.first() == Some(&pqtlsn_sol_wire::ix::RELEASE)
                && i.accounts.get(2).is_some_and(|a| raw(&keys[usize::from(*a)]) == seat)
        })
    }

    /// Whether `tx` is paid by the muted key and carries an `Open`.
    pub fn muted(&self, tx: &solana_transaction::versioned::VersionedTransaction) -> bool {
        let Some(who) = *self.muted.held() else { return false };
        let keys = tx.message.static_account_keys();
        raw(&keys[0]) == who
            && tx
                .message
                .instructions()
                .iter()
                .any(|i| raw(&keys[usize::from(i.program_id_index)]) == PROGRAM && i.data.first() == Some(&pqtlsn_sol_wire::ix::OPEN))
    }

    pub fn data(&self, a: &Address) -> Option<Vec<u8>> {
        self.svm.held().get_account(a).map(|a| a.data)
    }

    /// The RPC endpoint, `http://127.0.0.1:<port>`, with its websocket on the next port.
    pub fn serve(self: &Arc<Self>) -> String {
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
    pub fn ws_connection(&self, s: TcpStream) {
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
        self.ws.subs.held().push(WsSub { program, filters, id, seen, tx });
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
    pub fn taken(&self, program: &Address, filters: &[Value]) -> HashMap<Address, Vec<u8>> {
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
    pub fn ws_notify(&self) {
        let mut subs = self.ws.subs.held();
        let slot = self.svm.held().get_sysvar::<solana_clock::Clock>().slot;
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
    pub fn connection(&self, mut s: TcpStream) {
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

    pub fn call(&self, method: &str, p: &Value) -> Result<Value, Value> {
        let slot = self.svm.held().get_sysvar::<solana_clock::Clock>().slot;
        let context = json!({"slot": slot});
        Ok(match method {
            "getGenesisHash" => json!(base58(&GENESIS)),
            "getSlot" => json!(slot),
            "getAccountInfo" => {
                let a = addr_of(&p[0]);
                let slice = p[1].get("dataSlice").map(|s| (s["offset"].as_u64().unwrap_or(0) as usize, s["length"].as_u64().unwrap_or(0) as usize));
                let acc = self.svm.held().get_account(&a);
                json!({"context": context, "value": acc.map(|a| account_json(&a, slice))})
            }
            "getMultipleAccounts" => {
                let svm = self.svm.held();
                let v: Vec<Value> =
                    p[0].as_array().unwrap().iter().map(|a| svm.get_account(&addr_of(a)).map_or(Value::Null, |a| account_json(&a, None))).collect();
                json!({"context": context, "value": v})
            }
            "getProgramAccounts" => {
                let program = addr_of(&p[0]);
                let filters = p[1]["filters"].as_array().cloned().unwrap_or_default();
                let slice = p[1].get("dataSlice").map(|s| (s["offset"].as_u64().unwrap_or(0) as usize, s["length"].as_u64().unwrap_or(0) as usize));
                let all = self.svm.held().get_program_accounts(&program);
                Value::Array(
                    all.into_iter()
                        .filter(|(_, a)| filtered(&filters, &a.data))
                        .map(|(k, a)| json!({"pubkey": base58(&k), "account": account_json(&a, slice)}))
                        .collect(),
                )
            }
            "getBalance" => json!({"context": context, "value": self.svm.held().get_balance(&addr_of(&p[0])).unwrap_or(0)}),
            "getLatestBlockhash" => {
                let h = self.svm.held().latest_blockhash();
                json!({"context": context, "value": {"blockhash": h.to_string(), "lastValidBlockHeight": slot + 150}})
            }
            "getMinimumBalanceForRentExemption" => {
                json!(self.svm.held().minimum_balance_for_rent_exemption(p[0].as_u64().unwrap() as usize))
            }
            "requestAirdrop" => {
                self.svm.held().airdrop(&addr_of(&p[0]), p[1].as_u64().unwrap()).map_err(|e| json!({"code": -32000, "message": e}))?;
                json!(base58(&[1; 64]))
            }
            "sendTransaction" => {
                let bytes =
                    pqtlsn_crypto::base64_decode(p[0].as_str().unwrap().as_bytes()).ok_or_else(|| json!({"code": -32602, "message": "base64"}))?;
                let tx: solana_transaction::versioned::VersionedTransaction =
                    wincode::deserialize(&bytes).map_err(|e| json!({"code": -32602, "message": format!("{e:?}")}))?;
                let sig = tx.signatures[0].to_string();
                if self.release_lost(&tx) || self.muted(&tx) {
                    return Err(json!({"code": -32005, "message": "node is behind: the transaction was not forwarded"}));
                }
                let mut svm = self.svm.held();
                let mut recent = self.recent.held();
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
                        self.landed.held().insert(sig.clone(), meta.compute_units_consumed);
                        self.asked.held().push(Metered::of(&tx, meta.compute_units_consumed));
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
                let svm = self.svm.held();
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
                let landed = self.landed.held();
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
            "getTransaction" => match self.landed.held().get(p[0].as_str().unwrap_or("")) {
                Some(cu) => json!({"slot": slot, "meta": {"err": null, "computeUnitsConsumed": cu}}),
                None => Value::Null,
            },
            other => return Err(json!({"code": -32601, "message": format!("{other}: not served here")})),
        })
    }
}
