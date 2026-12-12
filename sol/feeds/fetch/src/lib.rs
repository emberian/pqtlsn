//! `pqtlsn-feeds-fetch`: accounts as the chain holds them, for `pqtlsn-feeds-read`'s calls
//! off-chain (`docs/FEEDS.md` §4.1).
//!
//! A [`Fetcher`] is configured with one JSON-RPC endpoint or several on distinct hosts, and the
//! cluster's genesis hash. It reads every account with `getAccountInfo` at the commitment it was
//! made with (`finalized` or `confirmed`: a client's own, as `pqtlsn-sol feeds read` passes its
//! profile's) from the endpoints that answer, as `pqtlsn_sol_seat::chain::RpcChain` reads: an
//! endpoint that is down, slow or failing is skipped, any one that answers suffices, and those that
//! answer must agree on the owner and the bytes (or all say the account does not exist). Endpoints
//! a few slots apart can disagree on an account written in between: the read is retried a few
//! times, then refused. Before an endpoint's first answer is taken it must show (`getGenesisHash`)
//! that it serves the configured cluster; one that serves another fails the read. The RPC provider
//! is outside the threat model (`docs/DESIGN.md` §7): the reader trusts the endpoints it names for
//! its view of the chain, and several are for availability.

use base64::Engine;
use pqtlsn_feeds_read::Account;
use serde_json::{json, Value};
use std::sync::OnceLock;
use std::time::Duration;

pub type Res<T> = Result<T, String>;

/// An account as the endpoints that answered returned it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Fetched {
    pub owner: [u8; 32],
    pub address: [u8; 32],
    pub data: Vec<u8>,
}

impl Fetched {
    /// The account for `pqtlsn_feeds_read`'s calls.
    #[must_use]
    pub fn account(&self) -> Account<'_> {
        Account { owner: self.owner, address: self.address, data: &self.data }
    }
}

/// The host of an `http(s)://` URL, lower-cased, without user info or port.
#[must_use]
pub fn host(url: &str) -> Option<String> {
    let rest = url.strip_prefix("https://").or_else(|| url.strip_prefix("http://"))?;
    let authority = rest.split(['/', '?', '#']).next()?;
    let hostport = authority.rsplit('@').next()?;
    let host = if let Some(v6) = hostport.strip_prefix('[') { v6.split(']').next()? } else { hostport.split(':').next()? };
    (!host.is_empty()).then(|| host.to_ascii_lowercase())
}

pub struct Fetcher {
    endpoints: Vec<String>,
    genesis: [u8; 32],
    /// Per endpoint: set once it answered that its cluster's genesis hash is [`Fetcher::genesis`].
    on_cluster: Vec<OnceLock<()>>,
    commitment: &'static str,
    /// Rounds per account while the endpoints that answer disagree or none answers.
    pub attempts: u32,
    pub pause: Duration,
}

/// How one endpoint's read failed: skipped, unless it serves another cluster.
enum Failed {
    /// Down, slow, an HTTP or JSON-RPC error, an answer that does not parse.
    Skipped(String),
    /// Its genesis hash is not the configured one: the caller's to fix, never skipped.
    AnotherCluster(String),
}

fn call(url: &str, method: &str, params: Value) -> Res<Value> {
    let body = json!({"jsonrpc": "2.0", "id": 1, "method": method, "params": params});
    let resp: Value = ureq::post(url)
        .timeout(Duration::from_secs(20))
        .send_json(&body)
        .map_err(|e| format!("{url} {method}: {e}"))?
        .into_json()
        .map_err(|e| format!("{url} {method}: {e}"))?;
    if let Some(err) = resp.get("error") {
        return Err(format!("{url} {method}: {err}"));
    }
    Ok(resp["result"].clone())
}

fn b58_32(s: &str) -> Res<[u8; 32]> {
    let v = bs58::decode(s).into_vec().map_err(|e| format!("base58: {e}"))?;
    v.try_into().map_err(|_| "not 32 bytes".to_string())
}

impl Fetcher {
    /// One endpoint or several on distinct hosts, of the cluster `genesis` names, read at
    /// `commitment` (`finalized` or `confirmed`). No endpoint is asked anything yet: each shows its
    /// genesis at its first read.
    pub fn new(endpoints: &[String], genesis: &[u8; 32], commitment: &str) -> Res<Self> {
        let commitment = match commitment {
            "finalized" => "finalized",
            "confirmed" => "confirmed",
            other => return Err(format!("commitment {other}: finalized or confirmed")),
        };
        if endpoints.is_empty() {
            return Err("no RPC endpoint".into());
        }
        let mut hosts = Vec::new();
        for e in endpoints {
            let h = host(e).ok_or_else(|| format!("not an http(s) URL: {e}"))?;
            if hosts.contains(&h) {
                return Err(format!("two endpoints on one host: {h}"));
            }
            hosts.push(h);
        }
        let on_cluster = endpoints.iter().map(|_| OnceLock::new()).collect();
        Ok(Self { endpoints: endpoints.to_vec(), genesis: *genesis, on_cluster, commitment, attempts: 3, pause: Duration::from_millis(800) })
    }

    fn one(&self, url: &str, address: &[u8; 32]) -> Res<Option<([u8; 32], Vec<u8>)>> {
        let addr = bs58::encode(address).into_string();
        let v = call(url, "getAccountInfo", json!([addr, {"encoding": "base64", "commitment": self.commitment}]))?;
        let value = &v["value"];
        if value.is_null() {
            return Ok(None);
        }
        let owner = b58_32(value["owner"].as_str().ok_or("owner")?)?;
        let data = base64::engine::general_purpose::STANDARD.decode(value["data"][0].as_str().ok_or("data")?).map_err(|e| format!("base64: {e}"))?;
        Ok(Some((owner, data)))
    }

    /// `read` of every endpoint that answers it, each once it showed (at its first read) that it
    /// serves the configured cluster. An endpoint that fails is skipped; none answering is the last
    /// failure.
    fn answers<T>(&self, read: impl Fn(&str) -> Res<T>) -> Result<Vec<T>, Failed> {
        let mut got = Vec::new();
        let mut last = String::from("no RPC endpoint");
        for (e, checked) in self.endpoints.iter().zip(&self.on_cluster) {
            if checked.get().is_none() {
                match call(e, "getGenesisHash", json!([])).and_then(|g| b58_32(g.as_str().ok_or("genesis")?)) {
                    Ok(g) if g == self.genesis => {
                        let _ = checked.set(());
                    }
                    Ok(_) => return Err(Failed::AnotherCluster(format!("{e} serves another cluster (its genesis hash is not the one configured)"))),
                    Err(err) => {
                        last = err;
                        continue;
                    }
                }
            }
            match read(e) {
                Ok(v) => got.push(v),
                Err(err) => last = err,
            }
        }
        if got.is_empty() {
            return Err(Failed::Skipped(last));
        }
        Ok(got)
    }

    /// The account at `address` as the endpoints that answer agree it is; `Ok(None)` if they agree
    /// there is none. `Err` once every round had none answering or those answering disagreeing (the
    /// last round's reason), or at once for an endpoint of another cluster.
    pub fn account(&self, address: &[u8; 32]) -> Res<Option<Fetched>> {
        let mut last = String::new();
        for attempt in 0..self.attempts.max(1) {
            if attempt > 0 {
                std::thread::sleep(self.pause);
            }
            match self.answers(|e| self.one(e, address)) {
                Ok(mut got) if got.windows(2).all(|w| w[0] == w[1]) => {
                    return Ok(got.swap_remove(0).map(|(owner, data)| Fetched { owner, address: *address, data }));
                }
                Ok(_) => last = "the endpoints that answer disagree".into(),
                Err(Failed::Skipped(e)) => last = format!("no endpoint answers: {e}"),
                Err(Failed::AnotherCluster(e)) => return Err(e),
            }
        }
        Err(format!("{}: {last}", bs58::encode(address).into_string()))
    }

    /// [`Fetcher::account`] of each address; absent accounts are left out.
    pub fn accounts(&self, addresses: &[[u8; 32]]) -> Res<Vec<Fetched>> {
        let mut v = Vec::new();
        for a in addresses {
            if let Some(f) = self.account(a)? {
                v.push(f);
            }
        }
        Ok(v)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{BufRead, BufReader, Read, Write};
    use std::net::TcpListener;

    /// A JSON-RPC endpoint on 127.0.0.1 answering `getGenesisHash` with `genesis` and
    /// `getAccountInfo` with `data` owned by `[3; 32]`, until the test ends.
    fn endpoint(genesis: [u8; 32], data: Vec<u8>) -> u16 {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        std::thread::spawn(move || {
            for s in l.incoming() {
                let Ok(mut s) = s else { return };
                let mut r = BufReader::new(s.try_clone().unwrap());
                let mut len = 0usize;
                loop {
                    let mut line = String::new();
                    if r.read_line(&mut line).unwrap_or(0) == 0 || line == "\r\n" {
                        break;
                    }
                    if let Some(v) = line.to_ascii_lowercase().strip_prefix("content-length:") {
                        len = v.trim().parse().unwrap();
                    }
                }
                let mut body = vec![0u8; len];
                r.read_exact(&mut body).unwrap();
                let req: Value = serde_json::from_slice(&body).unwrap();
                let result = match req["method"].as_str().unwrap() {
                    "getGenesisHash" => json!(bs58::encode(genesis).into_string()),
                    _ => json!({"context": {"slot": 9}, "value": {"owner": bs58::encode([3u8; 32]).into_string(), "lamports": 1, "executable": false,
                        "data": [base64::engine::general_purpose::STANDARD.encode(&data), "base64"]}}),
                };
                let out = json!({"jsonrpc": "2.0", "id": 1, "result": result}).to_string();
                let _ =
                    write!(s, "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{out}", out.len());
            }
        });
        port
    }

    /// A port nothing listens on: an endpoint that is down.
    fn down() -> String {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        format!("http://127.0.0.1:{}", l.local_addr().unwrap().port())
    }

    #[test]
    fn two_endpoints_that_answer_and_disagree_on_one_byte_give_no_account() {
        let g = [7u8; 32];
        let a = endpoint(g, vec![1, 2, 3]);
        let b = endpoint(g, vec![1, 2, 3]);
        let c = endpoint(g, vec![1, 2, 4]);
        let mut f = Fetcher::new(&[format!("http://127.0.0.1:{a}"), format!("http://localhost:{b}")], &g, "finalized").unwrap();
        f.pause = Duration::from_millis(1);
        assert_eq!(f.account(&[9; 32]).unwrap().unwrap(), Fetched { owner: [3; 32], address: [9; 32], data: vec![1, 2, 3] });
        let mut f = Fetcher::new(&[format!("http://127.0.0.1:{a}"), format!("http://localhost:{c}")], &g, "finalized").unwrap();
        f.pause = Duration::from_millis(1);
        assert!(f.account(&[9; 32]).unwrap_err().contains("disagree"));
    }

    /// The read goes by the endpoints that answer: one down beside one that answers gives the
    /// account, whichever comes first; with none answering the read fails, naming why.
    #[test]
    fn an_endpoint_that_is_down_is_skipped_and_any_one_that_answers_suffices() {
        let g = [7u8; 32];
        let a = format!("http://localhost:{}", endpoint(g, vec![1, 2, 3]));
        for list in [vec![down(), a.clone()], vec![a.clone(), down()]] {
            let mut f = Fetcher::new(&list, &g, "finalized").expect("an endpoint that is down is not refused when configured");
            f.pause = Duration::from_millis(1);
            assert_eq!(f.account(&[9; 32]).unwrap().unwrap().data, vec![1, 2, 3], "{list:?}");
        }
        let mut f = Fetcher::new(&[down()], &g, "finalized").unwrap();
        f.pause = Duration::from_millis(1);
        assert!(f.account(&[9; 32]).unwrap_err().contains("no endpoint answers"));
    }

    #[test]
    fn endpoints_are_one_or_several_on_distinct_hosts_of_the_pinned_cluster() {
        let g = [7u8; 32];
        let a = endpoint(g, vec![1, 2, 3]);
        let b = endpoint(g, vec![]);
        let other = endpoint([8; 32], vec![1, 2, 3]);
        assert!(Fetcher::new(&[], &g, "finalized").is_err(), "no endpoint");
        assert!(Fetcher::new(&[format!("http://127.0.0.1:{a}")], &g, "processed").is_err(), "a commitment a profile has not");
        let mut one = Fetcher::new(&[format!("http://127.0.0.1:{a}")], &g, "finalized").expect("one endpoint is enough");
        one.pause = Duration::from_millis(1);
        assert_eq!(one.account(&[9; 32]).unwrap().unwrap().data, vec![1, 2, 3]);
        assert!(Fetcher::new(&[format!("http://127.0.0.1:{a}"), format!("http://127.0.0.1:{b}")], &g, "finalized").is_err(), "one host");
        // An endpoint of another cluster fails the read, even beside one of the pinned cluster that
        // answers the same bytes, and is not retried.
        for list in [vec![format!("http://127.0.0.1:{other}")], vec![format!("http://127.0.0.1:{a}"), format!("http://localhost:{other}")]] {
            let mut f = Fetcher::new(&list, &g, "finalized").unwrap();
            f.pause = Duration::from_secs(60);
            assert!(f.account(&[9; 32]).unwrap_err().contains("another cluster"), "{list:?}");
        }
        assert_eq!(host("https://user@RPC.Example.com:8899/x?y"), Some("rpc.example.com".into()));
        assert_eq!(host("http://[::1]:80/"), Some("::1".into()));
        assert_eq!(host("ftp://x"), None);
    }
}
