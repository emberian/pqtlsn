//! A small blocking JSON-RPC client of a Solana validator: what the CLI needs and nothing more.

use base64::Engine;
use serde_json::{json, Value};
use solana_address::Address;
use std::time::{Duration, Instant};

pub struct Rpc {
    pub url: String,
}

pub type Res<T> = Result<T, String>;

fn b58(a: &Address) -> String {
    a.to_string()
}

impl Rpc {
    pub fn new(url: &str) -> Self {
        Self { url: url.to_string() }
    }

    /// One JSON-RPC call. A public endpoint that answers 429 (api.devnet.solana.com does, under
    /// a confirmation poll) is asked again after its `Retry-After`, else after 0.5 s doubling to
    /// 8 s, for up to about 40 s; every call here is safe to repeat (`sendTransaction` of the same
    /// signed transaction lands at most once).
    pub fn call(&self, method: &str, params: Value) -> Res<Value> {
        let body = json!({"jsonrpc": "2.0", "id": 1, "method": method, "params": params});
        let mut backoff = Duration::from_millis(500);
        let mut waited = Duration::ZERO;
        let resp = loop {
            match ureq::post(&self.url).send_json(&body) {
                Err(ureq::Error::Status(429, r)) if waited < Duration::from_secs(40) => {
                    let wait = r.header("retry-after").and_then(|s| s.trim().parse::<u64>().ok()).map_or(backoff, |s| Duration::from_secs(s.min(10)));
                    std::thread::sleep(wait);
                    waited += wait;
                    backoff = (backoff * 2).min(Duration::from_secs(8));
                }
                r => break r.map_err(|e| format!("{method}: {e}"))?,
            }
        };
        let resp: Value = resp.into_json().map_err(|e| format!("{method}: {e}"))?;
        if let Some(err) = resp.get("error") {
            return Err(format!("{method}: {err}"));
        }
        Ok(resp["result"].clone())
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
        let feature = Address::from_str_const("txv1aq4pp281K9um3tnPgkfX8UqtFT6wcVW3hNezGLL");
        let owner = Address::from_str_const("Feature111111111111111111111111111111111111");
        Ok(self.account(&feature)?.is_some_and(|(o, d)| o == owner && d.first() == Some(&1)))
    }

    pub fn airdrop(&self, to: &Address, lamports: u64) -> Res<()> {
        let sig = self.call("requestAirdrop", json!([b58(to), lamports]))?;
        self.confirm(sig.as_str().ok_or("airdrop sig")?, "confirmed").map(|_| ())
    }

    /// Send a serialized transaction and wait for `commitment`; returns compute units consumed.
    pub fn send(&self, tx: &[u8], commitment: &str) -> Res<u64> {
        let b64 = base64::engine::general_purpose::STANDARD.encode(tx);
        let sig = self.call("sendTransaction", json!([b64, {"encoding": "base64", "preflightCommitment": "confirmed"}]))?;
        let sig = sig.as_str().ok_or("signature")?.to_string();
        self.confirm(&sig, commitment)?;
        let t = self.call("getTransaction", json!([sig, {"commitment": "confirmed", "maxSupportedTransactionVersion": 1, "encoding": "json"}]))?;
        Ok(t["meta"]["computeUnitsConsumed"].as_u64().unwrap_or(0))
    }

    fn confirm(&self, sig: &str, commitment: &str) -> Res<()> {
        let start = Instant::now();
        loop {
            let r = self.call("getSignatureStatuses", json!([[sig], {"searchTransactionHistory": true}]))?;
            let st = &r["value"][0];
            if !st.is_null() {
                if !st["err"].is_null() {
                    return Err(format!("transaction {sig} failed: {}", st["err"]));
                }
                let level = st["confirmationStatus"].as_str().unwrap_or("");
                if level == "finalized" || (commitment == "confirmed" && level == "confirmed") {
                    return Ok(());
                }
            }
            if start.elapsed() > Duration::from_secs(90) {
                return Err(format!("transaction {sig} not {commitment} after 90 s"));
            }
            std::thread::sleep(Duration::from_millis(400));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};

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
}
