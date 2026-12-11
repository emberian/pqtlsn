//! A small blocking JSON-RPC client of a Solana validator: what the CLI needs and nothing more.

use base64::Engine;
use serde_json::{json, Value};
use solana_address::Address;
use std::collections::HashMap;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

pub struct Rpc {
    pub url: String,
    shared: Arc<Endpoint>,
}

/// What this process keeps of one endpoint URL, shared by every [`Rpc`] made for it: the commands
/// `pqtlsn-sol serve` runs one after another, and the several clients one command makes, ask the
/// endpoint once for what does not change while it runs.
struct Endpoint {
    /// Set once [`crate::cluster::check_send`] passed for this endpoint's genesis hash.
    send_checked: OnceLock<()>,
    /// Every call goes through this agent, which keeps its connection to the endpoint open between
    /// calls: a command makes five to ten calls for each transaction it lands, and a new TCP and
    /// TLS handshake for each one cost more than the call (measured against
    /// api.devnet.solana.com on 2026-12-10: 45 ms a call on a new connection, 12 ms on a kept one).
    agent: ureq::Agent,
    /// [`Rpc::tx_v1`], once read.
    tx_v1: OnceLock<bool>,
}

pub type Res<T> = Result<T, String>;

/// How often a sent transaction the cluster has not seen yet is sent again ([`Rpc::send`]).
pub const RESEND: Duration = Duration::from_secs(2);

fn b58(a: &Address) -> String {
    a.to_string()
}

impl Rpc {
    pub fn new(url: &str) -> Self {
        static ENDPOINTS: OnceLock<Mutex<HashMap<String, Arc<Endpoint>>>> = OnceLock::new();
        let fresh = || Arc::new(Endpoint { send_checked: OnceLock::new(), agent: ureq::AgentBuilder::new().build(), tx_v1: OnceLock::new() });
        let shared = match ENDPOINTS.get_or_init(Default::default).lock() {
            Ok(mut m) => m.entry(url.to_string()).or_insert_with(fresh).clone(),
            Err(_) => fresh(),
        };
        Self { url: url.to_string(), shared }
    }

    /// One JSON-RPC call. A public endpoint that answers 429 (api.devnet.solana.com does, under
    /// a confirmation poll) is asked again after its `Retry-After`, else after 0.5 s doubling to
    /// 8 s, for up to about 40 s; every call here is safe to repeat (`sendTransaction` of the same
    /// signed transaction lands at most once).
    pub fn call(&self, method: &str, params: Value) -> Res<Value> {
        self.call_or(method, params).map_err(|(_, e)| e)
    }

    /// [`Rpc::call`], saying whether a failure is the endpoint's answer (`true`: a JSON-RPC error,
    /// such as a refused preflight) or no answer at all (`false`: the network, an HTTP status, a
    /// 429 past the budget), after which what the call did is unknown.
    fn call_or(&self, method: &str, params: Value) -> Result<Value, (bool, String)> {
        let body = json!({"jsonrpc": "2.0", "id": 1, "method": method, "params": params});
        let mut backoff = Duration::from_millis(500);
        let mut waited = Duration::ZERO;
        let resp = loop {
            // On the kept connection. A transport failure there may only mean the endpoint closed
            // the connection while it sat idle, so the call goes once more on a new one (every call
            // is safe to repeat); what that one gives is the answer.
            let answer = match self.shared.agent.post(&self.url).send_json(&body) {
                Err(ureq::Error::Transport(_)) => ureq::post(&self.url).send_json(&body),
                r => r,
            };
            match answer {
                Err(ureq::Error::Status(429, r)) if waited < Duration::from_secs(40) => {
                    let wait = r.header("retry-after").and_then(|s| s.trim().parse::<u64>().ok()).map_or(backoff, |s| Duration::from_secs(s.min(10)));
                    std::thread::sleep(wait);
                    waited += wait;
                    backoff = (backoff * 2).min(Duration::from_secs(8));
                }
                r => break r.map_err(|e| (false, format!("{method}: {}", self.redact(&e.to_string()))))?,
            }
        };
        let resp: Value = resp.into_json().map_err(|e| (false, format!("{method}: {e}")))?;
        if let Some(err) = resp.get("error") {
            return Err((true, format!("{method}: {err}")));
        }
        Ok(resp["result"].clone())
    }

    /// `text` with this endpoint's URL cut to its scheme and host: a provider's key travels in the
    /// path or the query (`?api-key=`), and errors end up in logs.
    fn redact(&self, text: &str) -> String {
        let host_end = self.url.find("://").map_or(0, |i| i + 3);
        let cut = self.url[host_end..].find(['/', '?']).map_or(self.url.len(), |i| host_end + i);
        if cut == self.url.len() {
            return text.to_string();
        }
        text.replace(&self.url, &format!("{}/…", &self.url[..cut]))
    }

    pub fn genesis_hash(&self) -> Res<[u8; 32]> {
        let s = self.call("getGenesisHash", json!([]))?;
        let a: Address = s.as_str().ok_or("genesis")?.parse().map_err(|_| "genesis base58")?;
        Ok(a.to_bytes())
    }

    pub fn latest_blockhash(&self) -> Res<solana_message::Hash> {
        let r = self.call("getLatestBlockhash", json!([{"commitment": "confirmed"}]))?;
        r["value"]["blockhash"].as_str().ok_or("blockhash")?.parse().map_err(|_| "blockhash base58".to_string())
    }

    /// `(slot, unix_timestamp)` from the clock sysvar at confirmed commitment.
    pub fn clock(&self) -> Res<(u64, i64)> {
        let d = self.account(&Address::from_str_const("SysvarC1ock11111111111111111111111111111111"))?.ok_or("clock")?.1;
        Ok((u64::from_le_bytes(d[0..8].try_into().unwrap()), i64::from_le_bytes(d[32..40].try_into().unwrap())))
    }

    /// The rent-exempt minimum of an account of `len` bytes.
    pub fn rent_exempt(&self, len: usize) -> Res<u64> {
        self.call("getMinimumBalanceForRentExemption", json!([len]))?.as_u64().ok_or_else(|| "rent".into())
    }

    /// `(owner, data)`.
    pub fn account(&self, a: &Address) -> Res<Option<(Address, Vec<u8>)>> {
        let r = self.call("getAccountInfo", json!([b58(a), {"encoding": "base64", "commitment": "confirmed"}]))?;
        if r["value"].is_null() {
            return Ok(None);
        }
        let owner: Address = r["value"]["owner"].as_str().ok_or("owner")?.parse().map_err(|_| "owner")?;
        let data = base64::engine::general_purpose::STANDARD.decode(r["value"]["data"][0].as_str().ok_or("data")?).map_err(|e| e.to_string())?;
        Ok(Some((owner, data)))
    }

    /// Whether the cluster accepts v1 transactions (SIMD-0385, up to 4,096 B): the feature
    /// account `enable_tx_v1` records an activation slot. Validators before Agave 4.5 do not know
    /// the feature and refuse anything over 1,232 B at `sendTransaction`.
    pub fn tx_v1(&self) -> Res<bool> {
        if let Some(v) = self.shared.tx_v1.get() {
            return Ok(*v);
        }
        let feature = Address::from_str_const("txv1aq4pp281K9um3tnPgkfX8UqtFT6wcVW3hNezGLL");
        let owner = Address::from_str_const("Feature111111111111111111111111111111111111");
        let v = self.account(&feature)?.is_some_and(|(o, d)| o == owner && d.first() == Some(&1));
        Ok(*self.shared.tx_v1.get_or_init(|| v))
    }

    pub fn airdrop(&self, to: &Address, lamports: u64) -> Res<()> {
        let sig = self.call("requestAirdrop", json!([b58(to), lamports]))?;
        self.confirm(sig.as_str().ok_or("airdrop sig")?, "confirmed", None).map(|_| ())
    }

    /// Send a serialized transaction and wait for `commitment`; returns compute units consumed.
    ///
    /// Before the first one, the endpoint's genesis hash passes [`crate::cluster::check_send`]: the
    /// named cluster's, and mainnet's only with the user's acknowledgement.
    ///
    /// What happened is decided from the chain, not from one answer: only the endpoint's refusal
    /// (a failed preflight) or the transaction's own failure is an error. A send or a status read
    /// that gets no answer (the network, a 429 past the budget) leaves the transaction's fate
    /// unknown, so this keeps resending and asking until it is seen or its blockhash has expired; a
    /// transaction that landed is never reported as failed because a read about it failed. The
    /// compute units are read once it landed, best effort (0 when that read fails).
    pub fn send(&self, tx: &[u8], commitment: &str) -> Res<u64> {
        if self.shared.send_checked.get().is_none() {
            let g = self.call("getGenesisHash", json!([]))?;
            crate::cluster::check_send(g.as_str().ok_or("genesis")?)?;
            let _ = self.shared.send_checked.set(());
        }
        let b64 = base64::engine::general_purpose::STANDARD.encode(tx);
        let ours = wincode::deserialize::<solana_transaction::versioned::VersionedTransaction>(tx)
            .ok()
            .and_then(|t| t.signatures.first().map(ToString::to_string));
        let sig = match self.call_or("sendTransaction", json!([b64, {"encoding": "base64", "preflightCommitment": "confirmed"}])) {
            Ok(s) => s.as_str().ok_or("signature")?.to_string(),
            Err((true, e)) => return Err(e),
            Err((false, e)) => ours.ok_or(e)?,
        };
        self.confirm(&sig, commitment, Some(&b64))?;
        let t = self.call("getTransaction", json!([sig, {"commitment": "confirmed", "maxSupportedTransactionVersion": 1, "encoding": "json"}]));
        Ok(t.ok().and_then(|t| t["meta"]["computeUnitsConsumed"].as_u64()).unwrap_or(0))
    }

    /// Wait for `sig` at `commitment`. Until the cluster has seen it, the signed transaction
    /// (`resend`, base64) goes out again every [`RESEND`]: a leader that dropped it under load, or an
    /// endpoint that never forwarded it, does not leave it unsent (the signature makes a second copy
    /// harmless). Its blockhash expires within the 90 s waited here.
    fn confirm(&self, sig: &str, commitment: &str, resend: Option<&str>) -> Res<()> {
        let start = Instant::now();
        let mut sent = Instant::now();
        loop {
            // A status read with no answer says nothing: ask again (and resend) until the deadline.
            let r = self.call("getSignatureStatuses", json!([[sig], {"searchTransactionHistory": true}])).unwrap_or(Value::Null);
            let st = &r["value"][0];
            if st.is_null() {
                if let Some(b64) = resend.filter(|_| sent.elapsed() >= RESEND) {
                    let _ = self.call("sendTransaction", json!([b64, {"encoding": "base64", "skipPreflight": true, "maxRetries": 0}]));
                    sent = Instant::now();
                }
            } else {
                if !st["err"].is_null() {
                    return Err(format!("transaction {sig} failed: {}", st["err"]));
                }
                let level = st["confirmationStatus"].as_str().unwrap_or("");
                if level == "finalized" || (commitment == "confirmed" && level == "confirmed") {
                    return Ok(());
                }
            }
            if start.elapsed() > Duration::from_secs(90) {
                return Err(format!("transaction {sig} not seen {commitment} after 90 s (its blockhash has expired: it will not land)"));
            }
            std::thread::sleep(Duration::from_millis(400));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};

    /// A transaction the endpoint does not report as seen is sent again (the same bytes) until it
    /// is, then confirmed: here the first two copies are "lost".
    #[test]
    fn an_unseen_transaction_is_sent_again() {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}/", l.local_addr().unwrap());
        let server = std::thread::spawn(move || {
            let mut sends = Vec::new();
            loop {
                let (mut s, _) = l.accept().unwrap();
                let mut req = Vec::new();
                let body: Value = loop {
                    let mut buf = [0u8; 4096];
                    let n = s.read(&mut buf).unwrap();
                    req.extend_from_slice(&buf[..n]);
                    let text = String::from_utf8_lossy(&req).into_owned();
                    let Some(h) = text.find("\r\n\r\n") else { continue };
                    let len: usize =
                        text.lines().find_map(|l| l.to_ascii_lowercase().strip_prefix("content-length:").map(|v| v.trim().parse().unwrap())).unwrap();
                    if req.len() >= h + 4 + len {
                        break serde_json::from_slice(&req[h + 4..h + 4 + len]).unwrap();
                    }
                };
                let result = match body["method"].as_str().unwrap() {
                    "getGenesisHash" => json!("4uhcVJyU9pJkvQyS88uRDiswHXSCkY3zQawwpjk2NsNY"),
                    "sendTransaction" => {
                        sends.push(body["params"][0].as_str().unwrap().to_string());
                        json!("SIG")
                    }
                    "getSignatureStatuses" if sends.len() < 3 => json!({"value": [null]}),
                    "getSignatureStatuses" => json!({"value": [{"err": null, "confirmationStatus": "confirmed"}]}),
                    "getTransaction" => json!({"meta": {"computeUnitsConsumed": 5}}),
                    m => panic!("{m}"),
                };
                let ok = json!({"jsonrpc": "2.0", "id": 1, "result": result}).to_string();
                let a = format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{ok}", ok.len());
                s.write_all(a.as_bytes()).unwrap();
                if body["method"] == "getTransaction" {
                    return sends;
                }
            }
        });
        assert_eq!(Rpc::new(&url).send(b"signed bytes", "confirmed").unwrap(), 5);
        let sends = server.join().unwrap();
        assert_eq!(sends.len(), 3);
        assert!(sends.iter().all(|b| *b == sends[0]));
    }

    /// The coordinator's devnet defect (request DYqLeySM…): a send whose `sendTransaction` and status
    /// reads lose their answers (here: the connection is dropped, and so is the one new connection
    /// each call then tries) is still decided from the chain: it is resent, seen,
    /// and reported as landed, with its compute units unknown (0) when that read fails too.
    #[test]
    fn a_send_is_decided_from_the_chain_not_from_a_lost_answer() {
        use solana_signer::Signer;
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}/", l.local_addr().unwrap());
        let kp = solana_keypair::Keypair::new_from_array([5; 32]);
        let tx = solana_transaction::Transaction::new_signed_with_payer(&[], Some(&kp.pubkey()), &[&kp], solana_message::Hash::default());
        let sig = tx.signatures[0].to_string();
        let bytes = wincode::serialize(&tx).unwrap();
        let server = std::thread::spawn(move || {
            let (mut sends, mut statuses, mut asked) = (0, 0, Vec::new());
            loop {
                let (mut s, _) = l.accept().unwrap();
                let mut req = Vec::new();
                let body: Value = loop {
                    let mut buf = [0u8; 4096];
                    let n = s.read(&mut buf).unwrap();
                    req.extend_from_slice(&buf[..n]);
                    let text = String::from_utf8_lossy(&req).into_owned();
                    let Some(h) = text.find("\r\n\r\n") else { continue };
                    let len: usize =
                        text.lines().find_map(|l| l.to_ascii_lowercase().strip_prefix("content-length:").map(|v| v.trim().parse().unwrap())).unwrap();
                    if req.len() >= h + 4 + len {
                        break serde_json::from_slice(&req[h + 4..h + 4 + len]).unwrap();
                    }
                };
                let method = body["method"].as_str().unwrap().to_string();
                // Lost answers: the first send and the first status read (each on the kept connection
                // and again on a new one), every getTransaction.
                let result = match method.as_str() {
                    "getGenesisHash" => Some(json!("4uhcVJyU9pJkvQyS88uRDiswHXSCkY3zQawwpjk2NsNY")),
                    "sendTransaction" => {
                        sends += 1;
                        (sends > 2).then(|| json!("ignored"))
                    }
                    "getSignatureStatuses" => {
                        statuses += 1;
                        asked.push(body["params"][0][0].as_str().unwrap().to_string());
                        match (statuses, sends) {
                            (1 | 2, _) => None,
                            (_, 2) => Some(json!({"value": [null]})),
                            _ => Some(json!({"value": [{"err": null, "confirmationStatus": "confirmed"}]})),
                        }
                    }
                    "getTransaction" => None,
                    m => panic!("{m}"),
                };
                match result {
                    Some(r) => {
                        let ok = json!({"jsonrpc": "2.0", "id": 1, "result": r}).to_string();
                        let a = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{ok}",
                            ok.len()
                        );
                        s.write_all(a.as_bytes()).unwrap();
                    }
                    None => drop(s),
                }
                if method == "getTransaction" {
                    return (sends, asked);
                }
            }
        });
        assert_eq!(Rpc::new(&url).send(&bytes, "confirmed").unwrap(), 0);
        let (sends, asked) = server.join().unwrap();
        assert!(sends >= 3);
        assert!(asked.iter().all(|s| *s == sig), "{asked:?} {sig}");
    }

    /// A refusal (a JSON-RPC error to `sendTransaction`: a failed preflight) is final.
    #[test]
    fn a_refused_send_is_an_error_at_once() {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}/", l.local_addr().unwrap());
        let server = std::thread::spawn(move || {
            for answer in [
                r#"{"jsonrpc":"2.0","id":1,"result":"4uhcVJyU9pJkvQyS88uRDiswHXSCkY3zQawwpjk2NsNY"}"#,
                r#"{"jsonrpc":"2.0","id":1,"error":{"code":-32002,"message":"custom program error: 0x1d"}}"#,
            ] {
                let (mut s, _) = l.accept().unwrap();
                let mut buf = [0u8; 8192];
                let _ = s.read(&mut buf).unwrap();
                let a = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{answer}",
                    answer.len()
                );
                s.write_all(a.as_bytes()).unwrap();
            }
        });
        let e = Rpc::new(&url).send(b"signed bytes", "confirmed").unwrap_err();
        assert!(e.contains("0x1d"), "{e}");
        server.join().unwrap();
    }

    /// A provider's key in the endpoint's query never reaches an error (which ends up in logs).
    #[test]
    fn an_error_does_not_carry_the_endpoints_key() {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}/v1/?api-key=SECRETKEY", l.local_addr().unwrap());
        drop(l);
        let e = Rpc::new(&url).call("getSlot", json!([])).unwrap_err();
        assert!(!e.contains("SECRETKEY") && e.starts_with("getSlot: "), "{e}");
        assert_eq!(Rpc::new("https://h.example/p/KEY").redact("https://h.example/p/KEY: 500"), "https://h.example/…: 500");
    }

    /// A loopback endpoint that answers 429 (once with `Retry-After: 0`, once without) and then the
    /// result: the call returns the result, having asked three times.
    #[test]
    fn a_429_is_asked_again() {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}/", l.local_addr().unwrap());
        let server = std::thread::spawn(move || {
            let ok = r#"{"jsonrpc":"2.0","id":1,"result":7}"#;
            let answers = [
                "HTTP/1.1 429 Too Many Requests\r\nRetry-After: 0\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_string(),
                "HTTP/1.1 429 Too Many Requests\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_string(),
                format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{ok}", ok.len()),
            ];
            for a in answers {
                let (mut s, _) = l.accept().unwrap();
                let mut buf = [0u8; 4096];
                let _ = s.read(&mut buf).unwrap();
                s.write_all(a.as_bytes()).unwrap();
            }
        });
        assert_eq!(Rpc::new(&url).call("getSlot", json!([])).unwrap(), json!(7));
        server.join().unwrap();
    }

    /// Read one HTTP request with a body from `s`; `false` when the peer closed or sent nothing
    /// within the socket's read timeout.
    fn read_request(s: &mut std::net::TcpStream) -> bool {
        let mut req = Vec::new();
        loop {
            let mut buf = [0u8; 4096];
            match s.read(&mut buf) {
                Ok(n) if n > 0 => req.extend_from_slice(&buf[..n]),
                _ => return false,
            }
            let text = String::from_utf8_lossy(&req).into_owned();
            let Some(h) = text.find("\r\n\r\n") else { continue };
            let len: usize =
                text.lines().find_map(|l| l.to_ascii_lowercase().strip_prefix("content-length:").map(|v| v.trim().parse().unwrap())).unwrap();
            if req.len() >= h + 4 + len {
                return true;
            }
        }
    }

    const KEPT: &str = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 35\r\n\r\n{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":7}";

    /// One client's calls share one connection: an endpoint that accepts a single connection and
    /// answers on it serves all three calls (a client that connected anew for each call would get
    /// no second answer here).
    #[test]
    fn calls_share_one_connection() {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}/", l.local_addr().unwrap());
        let server = std::thread::spawn(move || {
            let (mut s, _) = l.accept().unwrap();
            s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
            let mut served = 0;
            while served < 3 && read_request(&mut s) {
                s.write_all(KEPT.as_bytes()).unwrap();
                served += 1;
            }
            served
        });
        let rpc = Rpc::new(&url);
        let got: Vec<Res<Value>> = (0..3).map(|_| rpc.call("getSlot", json!([]))).collect();
        assert_eq!(server.join().unwrap(), 3, "three calls on the one connection: {got:?}");
        assert!(got.iter().all(|r| r.as_ref().ok() == Some(&json!(7))), "{got:?}");
    }

    /// An endpoint that closes the kept connection after each answer (without saying so) costs a
    /// call nothing: it goes again on a new connection.
    #[test]
    fn a_kept_connection_the_endpoint_closed_is_replaced() {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}/", l.local_addr().unwrap());
        let server = std::thread::spawn(move || {
            for _ in 0..3 {
                let (mut s, _) = l.accept().unwrap();
                s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
                assert!(read_request(&mut s));
                s.write_all(KEPT.as_bytes()).unwrap();
            }
        });
        let rpc = Rpc::new(&url);
        for _ in 0..3 {
            assert_eq!(rpc.call("getSlot", json!([])).unwrap(), json!(7));
        }
        server.join().unwrap();
    }

    /// Every client of one endpoint in a process (the commands `pqtlsn-sol serve` runs) shares its
    /// connection and asks once whether the cluster takes v1 transactions: two clients, one
    /// connection, one read of the feature account.
    #[test]
    fn clients_of_one_endpoint_share_what_they_learned() {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}/", l.local_addr().unwrap());
        let body = r#"{"jsonrpc":"2.0","id":1,"result":{"value":{"owner":"Feature111111111111111111111111111111111111","data":["AQ==","base64"]}}}"#;
        let answer = format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}", body.len());
        let server = std::thread::spawn(move || {
            let (mut s, _) = l.accept().unwrap();
            s.set_read_timeout(Some(Duration::from_millis(500))).unwrap();
            let mut served = 0;
            while read_request(&mut s) {
                s.write_all(answer.as_bytes()).unwrap();
                served += 1;
            }
            served
        });
        assert!(Rpc::new(&url).tx_v1().unwrap());
        assert!(Rpc::new(&url).tx_v1().unwrap());
        assert_eq!(Rpc::new(&url).account(&Address::new_from_array([1; 32])).unwrap().map(|(_, d)| d), Some(vec![1]));
        assert_eq!(server.join().unwrap(), 2, "one feature read, then the account, on one connection");
    }
}
