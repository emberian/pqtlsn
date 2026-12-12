//! The one RPC client and the one transaction sender of `pqtlsn-sol`: [`Chain`], over
//! `pqtlsn_sol_seat`'s [`RpcChain`] (pqtlsn's own TLS, no Solana SDK) and [`soltx`].
//!
//! Every read and every send is at the profile's one commitment, and every read comes from the
//! first endpoint that answers (the next is tried when one fails; the RPC provider is trusted for
//! the chain). Before the first read or send, that endpoint's genesis hash must be the profile's,
//! and mainnet's only with the profile's acknowledgement. A failed transaction is reported by its cause: the instruction that failed, the
//! program's own error name where it has one, the token program's ("insufficient DREGG"), never a
//! bare `{"Custom":1}`.

use crate::errors::Program;
use crate::profile::{ClusterName, Profile, Res};
use pqtlsn_mpc::error::RpcRefusal;
use pqtlsn_sol_seat::chain::{base58, base58_decode, ChainView, Cluster, RpcChain};
use pqtlsn_sol_seat::opening;
use pqtlsn_sol_seat::soltx::{self, Address, Instruction, Keypair, Signed, TxError, V1Config};
use serde_json::{json, Value};
use std::sync::OnceLock;
use std::time::{Duration, Instant};

/// An account as the cluster holds it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Account {
    pub owner: Address,
    pub lamports: u64,
    pub data: Vec<u8>,
}

/// One landed transaction.
#[derive(Clone, Debug)]
pub struct Landed {
    /// What it did (`create_request`, `settle+close`): printed with it.
    pub what: String,
    pub signature: [u8; 64],
    pub bytes: usize,
    /// `legacy` or `v1`.
    pub format: &'static str,
    /// Compute units it used, when the cluster reported them.
    pub cu: Option<u64>,
    /// Compute units it asked for (its priority fee is paid on these).
    pub limit: u32,
    /// The slot it landed in, when the cluster reported it.
    pub slot: Option<u64>,
    /// From the first send to the profile's commitment.
    pub secs: f64,
}

impl Landed {
    /// `create_request 25125 CU of 28637 asked 1,034 B legacy 0.41 s`
    #[must_use]
    pub fn line(&self) -> String {
        let cu = self.cu.map_or_else(|| format!(" {} CU asked", self.limit), |c| format!(" {c} CU of {} asked", self.limit));
        format!("{}{cu} {} B {} {:.2} s", self.what, self.bytes, self.format, self.secs)
    }

    #[must_use]
    pub fn json(&self) -> Value {
        json!({"what": self.what, "signature": base58(&self.signature), "bytes": self.bytes, "format": self.format, "cu": self.cu, "cu_limit": self.limit, "secs": self.secs})
    }
}

/// A send that did not land: its cause in words ("`what`: …", [`explain`]), and the chain's error
/// when the transaction was refused or failed, for a caller that passes the RPC's refusal on whole
/// (a seat's release: `TxError::into_mpc`). It is the words wherever a message is wanted.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SendError {
    pub words: String,
    pub cause: Option<TxError>,
}

impl SendError {
    fn of(what: &str, e: TxError, ixs: &[Instruction], payer: &Address, programs: &[(Address, Program)]) -> Self {
        Self { words: format!("{what}: {}", explain(&e, ixs, payer, programs)), cause: Some(e) }
    }
}

impl core::fmt::Display for SendError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(&self.words)
    }
}

impl From<String> for SendError {
    fn from(words: String) -> Self {
        Self { words, cause: None }
    }
}

impl From<SendError> for String {
    fn from(e: SendError) -> Self {
        e.words
    }
}

/// `Feature111111111111111111111111111111111111` and the `enable_tx_v1` feature account.
const FEATURE_OWNER: &str = "Feature111111111111111111111111111111111111";
const TX_V1_FEATURE: &str = "txv1aq4pp281K9um3tnPgkfX8UqtFT6wcVW3hNezGLL";

/// The profile's cluster: reads and sends.
pub struct Chain {
    rpc: std::sync::Arc<RpcChain>,
    name: ClusterName,
    priority_fee: u64,
    acknowledged: bool,
    checked: OnceLock<()>,
    v1: OnceLock<bool>,
    /// The profile's programs, by which a refusal's code is named ([`crate::errors`]).
    programs: Vec<(Address, Program)>,
}

/// A base58 address, or a message naming `what`.
pub fn addr(what: &str, s: &str) -> Res<Address> {
    base58_decode(s).and_then(|v| v.try_into().ok()).ok_or_else(|| format!("{what}: \"{s}\" is not a base58 address"))
}

impl Chain {
    /// The cluster `p` names, read at its commitment.
    pub fn new(p: &Profile) -> Res<Self> {
        let cluster = Cluster { program_id: addr("programs.base", &p.programs.base)?, genesis: addr("genesis", &p.genesis)? };
        let endpoints: Vec<&str> = p.rpc.iter().map(String::as_str).collect();
        let rpc = RpcChain::new(cluster, &endpoints, p.commitment.chain()).map_err(|e| format!("rpc: {e}"))?;
        let mut programs = vec![(cluster.program_id, Program::Base), (crate::TOKEN_2022, Program::Token), (crate::SYSTEM, Program::System)];
        let pr = &p.programs;
        for (key, v, program) in [
            ("escrow", &pr.escrow, Program::Escrow),
            ("lockfile", &pr.lockfile, Program::Lockfile),
            ("sentry", &pr.sentry, Program::Sentry),
            ("feeds", &pr.feeds, Program::Feeds),
            ("consumer", &pr.consumer, Program::Consumer),
        ] {
            if let Some(v) = v {
                programs.push((addr(&format!("programs.{key}"), v)?, program));
            }
        }
        Ok(Self {
            rpc: std::sync::Arc::new(rpc),
            name: p.cluster,
            priority_fee: p.priority_fee,
            acknowledged: p.acknowledge_mainnet,
            checked: OnceLock::new(),
            v1: OnceLock::new(),
            programs,
        })
    }

    /// Every HTTPS endpoint's certificate checked under `roots` instead of the Mozilla roots (an
    /// attested seat's pinned roots).
    #[must_use]
    pub fn with_roots(mut self, roots: &pqtlsn_tls::webpki::Roots) -> Self {
        let rpc = std::sync::Arc::try_unwrap(self.rpc).unwrap_or_else(|_| unreachable!("with_roots is called on a chain not yet shared"));
        self.rpc = std::sync::Arc::new(rpc.with_roots(roots));
        self
    }

    /// The seat-side view of the same endpoints, for the session code (`ChainView`) and the
    /// prover's commitment sender (`pqtlsn_sol_seat::commit::TxCommitter`).
    #[must_use]
    pub const fn rpc(&self) -> &std::sync::Arc<RpcChain> {
        &self.rpc
    }

    /// The profile's priority fee (micro-lamports a compute unit).
    #[must_use]
    pub const fn priority_fee(&self) -> u64 {
        self.priority_fee
    }

    #[must_use]
    pub fn base_program(&self) -> Address {
        self.rpc.cluster.program_id
    }

    #[must_use]
    pub fn commitment(&self) -> &'static str {
        self.rpc.commitment().rpc()
    }

    /// The endpoint that answers serves the profile's cluster, and mainnet only with its
    /// acknowledgement.
    fn check(&self) -> Res<()> {
        if self.checked.get().is_some() {
            return Ok(());
        }
        let g = self.call("getGenesisHash", json!([]))?;
        let g = g.as_str().ok_or("getGenesisHash: no hash")?;
        if addr("genesis", g)? != self.rpc.cluster.genesis {
            return Err(format!(
                "the RPC endpoint serves another cluster (genesis {g}, the profile records {}): run `pqtlsn-sol init` again if the validator was reset",
                base58(&self.rpc.cluster.genesis)
            ));
        }
        if g == pqtlsn_sol_wire::cluster::MAINNET.genesis && !(self.acknowledged && self.name == ClusterName::Mainnet) {
            return Err(pqtlsn_sol_wire::cluster::MAINNET_NOTICE.into());
        }
        // Mainnet's program id is fixed before the program is deployed: until its account exists,
        // nothing there is read or sent, and the reason is said instead of a bare RPC error.
        if g == pqtlsn_sol_wire::cluster::MAINNET.genesis {
            let p = self.rpc.cluster.program_id;
            let r = self.call(
                "getAccountInfo",
                json!([base58(&p), {"encoding": "base64", "dataSlice": {"offset": 0, "length": 0}, "commitment": self.commitment()}]),
            )?;
            if r["value"].is_null() {
                return Err(not_deployed_on_mainnet(&p));
            }
        }
        let _ = self.checked.set(());
        Ok(())
    }

    /// One JSON-RPC call; its `result`.
    pub fn call(&self, method: &str, params: Value) -> Res<Value> {
        self.rpc.call(method, params).map_err(|e| e.to_string())
    }

    /// The account at `a`, any owner, at the profile's commitment; `None` if it does not exist
    /// there (which may mean: not yet at this commitment).
    pub fn account(&self, a: &Address) -> Res<Option<Account>> {
        self.check()?;
        let r = self.call("getAccountInfo", json!([base58(a), {"encoding": "base64", "commitment": self.commitment()}]))?;
        let v = &r["value"];
        if v.is_null() {
            return Ok(None);
        }
        decode_account(v, "getAccountInfo").map(Some)
    }

    /// The accounts at `addrs`, in order, as [`Chain::account`] reads one (`getMultipleAccounts`,
    /// 100 a call).
    pub fn accounts(&self, addrs: &[Address]) -> Res<Vec<Option<Account>>> {
        self.check()?;
        let mut out = Vec::with_capacity(addrs.len());
        for chunk in addrs.chunks(100) {
            let keys: Vec<String> = chunk.iter().map(|a| base58(a)).collect();
            let r = self.call("getMultipleAccounts", json!([keys, {"encoding": "base64", "commitment": self.commitment()}]))?;
            let list = r["value"].as_array().filter(|l| l.len() == chunk.len()).ok_or("getMultipleAccounts: not one value an address")?;
            for v in list {
                out.push(if v.is_null() { None } else { Some(decode_account(v, "getMultipleAccounts")?) });
            }
        }
        Ok(out)
    }

    /// The data at `a` if `owner` owns it; an error naming what is there otherwise. `what` names
    /// the account in the message ("request", "seat").
    pub fn owned(&self, what: &str, a: &Address, owner: &Address) -> Res<Vec<u8>> {
        match self.account(a)? {
            None => Err(format!(
                "{what} {}: no account there at {} commitment (not created, closed, or not yet {})",
                base58(a),
                self.commitment(),
                self.commitment()
            )),
            Some(acc) if acc.owner != *owner => Err(format!("{what} {}: owned by {}, not by {}", base58(a), base58(&acc.owner), base58(owner))),
            Some(acc) => Ok(acc.data),
        }
    }

    /// Every account `program` owns that passes `filters` (`getProgramAccounts` filters, JSON).
    pub fn program_accounts(&self, program: &Address, filters: Value) -> Res<Vec<(Address, Vec<u8>)>> {
        self.check()?;
        let r =
            self.call("getProgramAccounts", json!([base58(program), {"encoding": "base64", "commitment": self.commitment(), "filters": filters}]))?;
        r.as_array()
            .ok_or("getProgramAccounts: not a list")?
            .iter()
            .map(|e| {
                let a = addr("pubkey", e["pubkey"].as_str().ok_or("getProgramAccounts: pubkey")?)?;
                let d =
                    e["account"]["data"][0].as_str().and_then(|s| pqtlsn_crypto::base64_decode(s.as_bytes())).ok_or("getProgramAccounts: data")?;
                Ok((a, d))
            })
            .collect()
    }

    /// The slot at the profile's commitment.
    pub fn slot(&self) -> Res<u64> {
        self.check()?;
        self.call("getSlot", json!([{"commitment": self.commitment()}]))?.as_u64().ok_or_else(|| "getSlot".into())
    }

    /// `(slot, unix_timestamp)` of the Clock sysvar.
    pub fn clock(&self) -> Res<(u64, i64)> {
        let clock = addr("clock", "SysvarC1ock11111111111111111111111111111111")?;
        let d = self.account(&clock)?.ok_or("no Clock sysvar")?.data;
        let at = |r: std::ops::Range<usize>| d.get(r).map(|b| <[u8; 8]>::try_from(b).expect("8 bytes")).ok_or("the Clock sysvar");
        Ok((u64::from_le_bytes(at(0..8)?), i64::from_le_bytes(at(32..40)?)))
    }

    pub fn rent_exempt(&self, len: usize) -> Res<u64> {
        self.rpc.rent_exempt(len).map_err(|e| e.to_string())
    }

    /// Lamports at `a` (0 for no account).
    pub fn balance(&self, a: &Address) -> Res<u64> {
        self.check()?;
        self.call("getBalance", json!([base58(a), {"commitment": self.commitment()}]))?["value"].as_u64().ok_or_else(|| "getBalance".into())
    }

    /// Ask the cluster (a local validator, devnet) for lamports, and wait for them.
    pub fn airdrop(&self, to: &Address, lamports: u64) -> Res<()> {
        self.check()?;
        let before = self.balance(to)?;
        self.call("requestAirdrop", json!([base58(to), lamports, {"commitment": self.commitment()}]))?;
        let start = Instant::now();
        while self.balance(to)? < before.saturating_add(lamports) {
            if start.elapsed() > Duration::from_secs(60) {
                return Err(format!("airdrop to {}: not seen after 60 s", base58(to)));
            }
            std::thread::sleep(Duration::from_millis(400));
        }
        Ok(())
    }

    /// Whether the cluster takes v1 transactions (SIMD-0385, up to 4,096 B): the `enable_tx_v1`
    /// feature account records an activation. Asked once.
    pub fn v1(&self) -> Res<bool> {
        if let Some(v) = self.v1.get() {
            return Ok(*v);
        }
        let v = self
            .account(&addr("feature", TX_V1_FEATURE)?)?
            .is_some_and(|a| a.owner == addr("owner", FEATURE_OWNER).expect("const") && a.data.first() == Some(&1));
        Ok(*self.v1.get_or_init(|| v))
    }

    /// Sign `ixs` (`signers[0]` pays) and send them as one transaction ([`transaction`]: legacy if
    /// it fits 1,232 bytes, else v1 if the cluster takes it, else an error saying so; the profile's
    /// priority fee and the compute limit ride along). Returns once the profile's commitment has it.
    ///
    /// The compute limit is what the transaction needs: it is simulated first (at the profile's
    /// commitment, under [`soltx::CU_MAX`]) and asks the units the simulation used and a margin
    /// ([`soltx::cu_limit`]). Simulating rather than keeping a budget per instruction: every
    /// program's every instruction, and every combination a caller merges into one transaction,
    /// is sized by the program as deployed, with no table to drift when a program changes. It costs
    /// one RPC call a transaction, and each send here waits for the one before it to land, so the
    /// simulation sees the state the transaction meets. A transaction the simulation refuses is
    /// reported as a preflight refusal is, and nothing is sent.
    pub fn send(&self, what: &str, ixs: &[Instruction], signers: &[&Keypair]) -> Result<Landed, SendError> {
        self.send_priced(what, ixs, signers, self.priority_fee)
    }

    /// [`Chain::send`] offering `priority_fee` micro-lamports a compute unit instead of the
    /// profile's: a transaction that must land inside a window (a seat's release).
    pub fn send_priced(&self, what: &str, ixs: &[Instruction], signers: &[&Keypair], priority_fee: u64) -> Result<Landed, SendError> {
        self.check()?;
        let start = Instant::now();
        let blockhash = self.rpc.latest_blockhash().map_err(|e| format!("{what}: {e}"))?;
        let refused = |e: TxError| SendError::of(what, e, ixs, &signers[0].address(), &self.programs);
        let (probe, _) = transaction(ixs, signers, &blockhash, priority_fee, soltx::CU_MAX, || self.v1()).map_err(|e| format!("{what}: {e}"))?;
        let limit = soltx::cu_limit(self.rpc.simulate(&probe).map_err(refused)?);
        let (tx, format) = transaction(ixs, signers, &blockhash, priority_fee, limit, || self.v1()).map_err(|e| format!("{what}: {e}"))?;
        self.rpc.submit(&tx, soltx::SUBMIT_TIMEOUT).map_err(refused)?;
        let got = self
            .call(
                "getTransaction",
                json!([base58(&tx.signature), {"commitment": self.commitment(), "maxSupportedTransactionVersion": 1, "encoding": "json"}]),
            )
            .ok();
        let cu = got.as_ref().and_then(|t| t["meta"]["computeUnitsConsumed"].as_u64());
        let slot = got.as_ref().and_then(|t| t["slot"].as_u64());
        Ok(Landed {
            what: what.to_string(),
            signature: tx.signature,
            bytes: tx.bytes.len(),
            format,
            cu,
            limit,
            slot,
            secs: start.elapsed().as_secs_f64(),
        })
    }

    /// What `ixs` (`signers[0]` paying) cost, simulated at the profile's commitment under
    /// [`soltx::CU_MAX`]: the units they used, [`opening::Sim::OutOfUnits`] when they would exceed
    /// the most a transaction may ask (the runtime's `exceeded CUs meter`,
    /// `ComputationalBudgetExceeded`), or the refusal in words. Nothing is sent. What an `Open`'s
    /// budget is picked by (`crate::finish`, [`opening::pick`]).
    pub fn simulate_units(&self, ixs: &[Instruction], signers: &[&Keypair]) -> Res<opening::Sim> {
        self.check()?;
        let blockhash = self.rpc.latest_blockhash().map_err(|e| e.to_string())?;
        let (tx, _) = transaction(ixs, signers, &blockhash, 0, soltx::CU_MAX, || self.v1())?;
        Ok(match self.rpc.simulate(&tx) {
            Ok(units) => opening::Sim::Units(units),
            Err(e) => {
                let why = format!("{} {e:?}", explain(&e, ixs, &signers[0].address(), &self.programs));
                if out_of_units(&why) {
                    opening::Sim::OutOfUnits
                } else {
                    opening::Sim::Refused(why)
                }
            }
        })
    }

    /// The accounts at `addrs` as `ixs` (`signers[0]` paying) would leave them, simulated at the
    /// profile's commitment (`None` for one that would not exist); an error naming the cause if the
    /// simulation refuses them. Nothing is sent.
    pub fn simulate_after(&self, ixs: &[Instruction], signers: &[&Keypair], addrs: &[Address]) -> Res<Vec<Option<Account>>> {
        self.check()?;
        let blockhash = self.rpc.latest_blockhash().map_err(|e| e.to_string())?;
        let (tx, _) = transaction(ixs, signers, &blockhash, 0, soltx::CU_MAX, || self.v1())?;
        let v = self.rpc.simulation(&tx, addrs).map_err(|e| explain(&e, ixs, &signers[0].address(), &self.programs))?;
        let list = v["accounts"].as_array().filter(|l| l.len() == addrs.len()).ok_or("simulateTransaction: not one account an address")?;
        list.iter()
            .map(|a| {
                // An account the transaction closes is reported with no lamports.
                if a.is_null() || a["lamports"].as_u64() == Some(0) {
                    Ok(None)
                } else {
                    decode_account(a, "simulateTransaction").map(Some)
                }
            })
            .collect()
    }
}

/// The session code's view of the profile's chain (a seat's admission, commitment and release
/// checks; a signer's own reading of each commitment): the same endpoints, read at `finalized`
/// whatever the profile's commitment (which is its own reads' and sends').
impl ChainView for Chain {
    fn cluster(&self) -> Cluster {
        self.rpc.cluster
    }
    fn account(&self, address: &[u8; 32]) -> pqtlsn_mpc::error::Result<Option<Vec<u8>>> {
        ChainView::account(&*self.rpc, address)
    }
    fn owner(&self, address: &[u8; 32]) -> pqtlsn_mpc::error::Result<Option<[u8; 32]>> {
        ChainView::owner(&*self.rpc, address)
    }
    fn slot(&self) -> pqtlsn_mpc::error::Result<u64> {
        ChainView::slot(&*self.rpc)
    }
}

/// An account as `getAccountInfo` and `getMultipleAccounts` give one (base64 data).
fn decode_account(v: &Value, method: &str) -> Res<Account> {
    let owner = addr("owner", v["owner"].as_str().ok_or_else(|| format!("{method}: no owner"))?)?;
    let data = v["data"][0].as_str().and_then(|s| pqtlsn_crypto::base64_decode(s.as_bytes())).ok_or_else(|| format!("{method}: data"))?;
    Ok(Account { owner, lamports: v["lamports"].as_u64().unwrap_or(0), data })
}

/// The one transaction [`Chain::send`] signs of `ixs` (`signers[0]` pays) at `blockhash`, asking
/// `limit` compute units at a priority fee of `priority_fee` micro-lamports per CU: legacy if it
/// fits 1,232 bytes, else v1 if `v1()` says the cluster takes it (asked only then), else an error
/// saying so. Returns it and its format (`legacy` or `v1`). The size does not depend on `limit`.
///
/// Instruction `i` of `ixs` is instruction `i` of the transaction in both formats: a legacy
/// transaction carries the compute limit (and the price, only when there is a fee: a seat's release
/// with the request's first `Open` fits a legacy transaction without it, 1,221 B, not with it)
/// after the caller's instructions, which the runtime reads wherever they sit; a v1 transaction
/// carries them in its header. A secp256r1 precompile instruction names the instruction holding
/// its messages by that index (`pqtlsn_attest::precompile::instruction_data`).
pub fn transaction(
    ixs: &[Instruction],
    signers: &[&Keypair],
    blockhash: &[u8; 32],
    priority_fee: u64,
    limit: u32,
    v1: impl FnOnce() -> Res<bool>,
) -> Res<(Signed, &'static str)> {
    let payer = signers.first().ok_or("a transaction needs a payer")?.address();
    let [units, price] = soltx::compute_budget(limit, priority_fee);
    let mut legacy_ixs = ixs.to_vec();
    legacy_ixs.push(units);
    if priority_fee > 0 {
        legacy_ixs.push(price);
    }
    // The legacy form's size, from its message (one byte of signature count, then each
    // signature): signed as legacy only if it fits.
    let message = soltx::legacy_message(&payer, &legacy_ixs, blockhash).map_err(|e| e.to_string())?;
    let legacy_len = 1 + 64 * usize::from(message[0]) + message.len();
    if legacy_len <= soltx::LEGACY_MAX {
        return Ok((soltx::legacy(&legacy_ixs, signers, blockhash).map_err(|e| e.to_string())?, "legacy"));
    }
    if !v1()? {
        return Err(format!(
            "the transaction is {legacy_len} B, over the legacy limit of {} B, and this cluster has no v1 transactions (enable_tx_v1; Agave 4.5 or later)",
            soltx::LEGACY_MAX
        ));
    }
    Ok((soltx::v1_with(ixs, signers, blockhash, &V1Config::priced_for(limit, priority_fee)).map_err(|e| e.to_string())?, "v1"))
}

/// Whether a simulation's or a send's error, in words and its debug form, is the transaction
/// running out of compute units.
#[must_use]
pub fn out_of_units(why: &str) -> bool {
    why.contains("exceeded CUs meter") || why.contains("ComputationalBudgetExceeded")
}

/// Why nothing is read or sent on mainnet while the profile's base program `p` has no account there.
fn not_deployed_on_mainnet(p: &Address) -> String {
    let p = base58(p);
    if Some(p.as_str()) == pqtlsn_sol_wire::cluster::MAINNET.program {
        format!("sol-pqtlsn is not deployed on Solana mainnet yet: its program {p} has no account there. Nothing was read or sent")
    } else {
        format!("the profile's sol-pqtlsn program {p} has no account on Solana mainnet (not deployed): nothing was read or sent")
    }
}

/// A send's failure by its cause. `ixs` are the caller's instructions, the transaction's first
/// ([`transaction`]: a legacy one's compute budget follows them); `payer` paid; `programs` name the
/// programs whose codes [`crate::errors`] knows.
#[must_use]
pub fn explain(e: &TxError, ixs: &[Instruction], payer: &Address, programs: &[(Address, Program)]) -> String {
    match e {
        TxError::Rpc(r) | TxError::Failed(r) => explain_refusal(r, ixs, payer, programs).unwrap_or_else(|| e.to_string()),
        _ => e.to_string(),
    }
}

fn explain_refusal(r: &RpcRefusal, ixs: &[Instruction], payer: &Address, programs: &[(Address, Program)]) -> Option<String> {
    let err: Value = serde_json::from_str(r.err.as_deref()?).ok()?;
    let logs = &r.logs;
    // The last line the failing program logged, which often names the account or the check
    // (`RpcRefusal::said`: a `msg!` line, or a text event as the attestation refusals are).
    let said = r.said().map(|l| format!(" (its log: {l})")).unwrap_or_default();
    if let Some(s) = err.as_str() {
        return match s {
            "AccountNotFound" => {
                Some(format!("the fee payer {} has no SOL on this cluster: fund it (`solana airdrop` on a local validator or devnet)", base58(payer)))
            }
            "InsufficientFundsForFee" => Some(format!("the fee payer {} has too little SOL for the fee", base58(payer))),
            "BlockhashNotFound" => Some("the blockhash expired before the transaction landed: send it again".into()),
            "ProgramAccountNotFound" => {
                let mut called: Vec<String> = Vec::new();
                for ix in ixs {
                    let name = programs
                        .iter()
                        .find(|(a, _)| *a == ix.program)
                        .map_or_else(|| base58(&ix.program), |(_, p)| format!("{} {}", p.name(), base58(&ix.program)));
                    if !called.contains(&name) {
                        called.push(name);
                    }
                }
                Some(format!("a program the transaction calls is not deployed on this cluster (it has no account): one of {}", called.join(", ")))
            }
            _ => None,
        };
    }
    if let Some(i) = err.get("InsufficientFundsForRent").and_then(|x| x["account_index"].as_u64()) {
        return Some(format!("account {i} of the transaction would hold too little SOL for its rent{said}"));
    }
    let ie = err.get("InstructionError")?.as_array()?;
    let i = usize::try_from(ie.first()?.as_u64()?).ok()?;
    let Some(ix) = ixs.get(i) else {
        return Some(format!("the compute budget instruction {i} failed: {}", ie.get(1)?));
    };
    let known = programs.iter().find(|(a, _)| *a == ix.program).map(|(_, p)| *p);
    let program = known.map_or_else(|| base58(&ix.program), |p| format!("{} {}", p.name(), base58(&ix.program)));
    // A custom code is the code of the program that failed first: the innermost, which the logs
    // name first ("Program <id> failed: …"). When the instruction's program called another (the
    // system program to create an account, Token-2022 to move DREGG) and that one failed, the code
    // is the callee's, never to be read in the caller's table.
    let raiser = logs.iter().find_map(|l| l.strip_prefix("Program ").and_then(|r| r.split_once(" failed: ")).map(|(p, _)| p.to_string()));
    let callee = raiser.filter(|r| *r != base58(&ix.program)).map(|r| (programs.iter().find(|(a, _)| base58(a) == r).map(|(_, p)| *p), r));
    let what = &ie[1];
    let why = match what.get("Custom").and_then(Value::as_u64) {
        Some(n) => {
            let n = u32::try_from(n).ok()?;
            match &callee {
                Some((inner, id)) => {
                    let name = inner.map_or_else(|| id.clone(), |p| p.name().to_string());
                    format!("in its call to {name}: {}", inner.and_then(|p| crate::errors::describe(p, n)).unwrap_or_else(|| format!("error {n}")))
                }
                None => known.and_then(|p| crate::errors::describe(p, n)).unwrap_or_else(|| format!("error {n}")),
            }
        }
        None => match what.as_str() {
            Some("MissingRequiredSignature") => "a signature it needs is missing".into(),
            Some("NotEnoughAccountKeys") => "too few accounts for the instruction (a client of another version?)".into(),
            Some("AccountNotEnoughKeys" | "UninitializedAccount") => "an account it reads does not exist yet".into(),
            Some(other) => other.to_string(),
            None => what.to_string(),
        },
    };
    Some(format!("instruction {i} ({program}) failed: {why}{said}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use pqtlsn_sol_seat::soltx::AccountMeta;

    /// A program's text event (`sol_log_data`) is read back as its words; a binary one is not.
    #[test]
    fn a_text_event_names_the_refusal() {
        let said = |line: &str| RpcRefusal { logs: vec![line.to_string()], ..RpcRefusal::default() }.said();
        assert_eq!(
            said("Program data: YXR0ZXN0YXRpb24gcmVmdXNlZA== dGhlIHF1b3RlOiBSRVBPUlREQVRB").as_deref(),
            Some("attestation refused: the quote: REPORTDATA")
        );
        assert_eq!(said("Program data: YXR0ZXN0YXRpb24gcmVmdXNlZA== AAEC/w=="), None);
    }

    fn preflight(err: &str, logs: &[&str]) -> TxError {
        let reply = json!({"code": -32002, "message": "Transaction simulation failed", "data": {"err": serde_json::from_str::<Value>(err).unwrap(), "logs": logs}});
        TxError::Rpc(Box::new(soltx::refusal("127.0.0.1:8899", "sendTransaction", &reply).unwrap()))
    }

    /// A refusal is named by the failing program's own error table, with the last line it logged;
    /// a fee payer with no SOL is named as such, not as a bare `AccountNotFound`.
    #[test]
    fn a_refusal_names_its_cause() {
        let base = [0x9d; 32];
        let ixs = [Instruction { program: base, accounts: vec![AccountMeta::writable([1; 32])], data: vec![8] }];
        let programs = [(base, Program::Base), (crate::TOKEN_2022, Program::Token)];
        let e =
            preflight("{\"InstructionError\":[0,{\"Custom\":3}]}", &["Program x invoke [1]", "Program log: context mismatch", "Program x failed"]);
        let m = explain(&e, &ixs, &[5; 32], &programs);
        assert!(m.starts_with(&format!("instruction 0 (sol-pqtlsn {}) failed: STATEMENT: ", base58(&base))), "{m}");
        assert!(m.ends_with("(its log: context mismatch)"), "{m}");
        let e = preflight("\"AccountNotFound\"", &[]);
        assert_eq!(
            explain(&e, &ixs, &[5; 32], &programs),
            format!("the fee payer {} has no SOL on this cluster: fund it (`solana airdrop` on a local validator or devnet)", base58(&[5; 32]))
        );
        let e = preflight("{\"InstructionError\":[0,{\"Custom\":1}]}", &[]);
        let token = [Instruction { program: crate::TOKEN_2022, accounts: vec![], data: vec![12] }];
        assert_eq!(
            explain(&e, &token, &[5; 32], &programs),
            format!(
                "instruction 0 (Token-2022 {}) failed: InsufficientFunds: insufficient DREGG in the paying token account",
                base58(&crate::TOKEN_2022)
            )
        );
        // Devnet, `seat create` with too little SOL: the system program's code 1 under CreateSeat,
        // not the base program's WRONG_STATE.
        let programs3 = [(base, Program::Base), (crate::TOKEN_2022, Program::Token), (crate::SYSTEM, Program::System)];
        let e = preflight(
            "{\"InstructionError\":[0,{\"Custom\":1}]}",
            &[
                format!("Program {} invoke [1]", base58(&base)).as_str(),
                "Program 11111111111111111111111111111111 invoke [2]",
                "Transfer: insufficient lamports 1000, need 2672640",
                "Program 11111111111111111111111111111111 failed: custom program error: 0x1",
                format!("Program {} failed: custom program error: 0x1", base58(&base)).as_str(),
            ],
        );
        let m = explain(&e, &ixs, &[5; 32], &programs3);
        assert!(m.contains("in its call to the system program: ResultWithNegativeLamports: too little SOL") && !m.contains("WRONG_STATE"), "{m}");
        // A program this profile does not name: its address and the bare code.
        let e = preflight("{\"InstructionError\":[0,{\"Custom\":7}]}", &[]);
        let other = [Instruction { program: [3; 32], accounts: vec![], data: vec![] }];
        assert_eq!(explain(&e, &other, &[5; 32], &programs), format!("instruction 0 ({}) failed: error 7", base58(&[3; 32])));
        // Past the caller's instructions: the compute budget the sender put after them.
        let e = preflight("{\"InstructionError\":[1,\"InvalidInstructionData\"]}", &[]);
        assert_eq!(explain(&e, &other, &[5; 32], &programs), "the compute budget instruction 1 failed: \"InvalidInstructionData\"");
        // Not a JSON error: as the transport said it.
        assert_eq!(explain(&TxError::Timeout("x".into()), &ixs, &[5; 32], &programs), "transaction not landed: x");
        // A program with no account on the cluster (a devnet redeploy that closed it): named as such.
        let e = preflight("\"ProgramAccountNotFound\"", &[]);
        assert_eq!(
            explain(&e, &ixs, &[5; 32], &programs),
            format!("a program the transaction calls is not deployed on this cluster (it has no account): one of sol-pqtlsn {}", base58(&base))
        );
    }

    /// An endpoint on 127.0.0.1 that serves mainnet's genesis hash and answers `getAccountInfo`
    /// with `account` (`null`: no account), for one test's reads.
    fn mainnet_endpoint(account: Value) -> String {
        use std::io::{Read, Write};
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let at = l.local_addr().unwrap();
        std::thread::spawn(move || {
            for mut c in l.incoming().map_while(Result::ok) {
                let mut buf = Vec::new();
                let mut b = [0u8; 4096];
                let body = loop {
                    let n = c.read(&mut b).unwrap_or(0);
                    if n == 0 {
                        break None;
                    }
                    buf.extend_from_slice(&b[..n]);
                    let t = String::from_utf8_lossy(&buf).into_owned();
                    if let Some((head, rest)) = t.split_once("\r\n\r\n") {
                        let len = head
                            .lines()
                            .find_map(|l| l.to_ascii_lowercase().strip_prefix("content-length:").map(|v| v.trim().parse::<usize>().unwrap()));
                        if rest.len() >= len.unwrap_or(0) {
                            break Some(rest.to_string());
                        }
                    }
                };
                let Some(body) = body else { continue };
                let req: Value = serde_json::from_str(&body).unwrap();
                let result = match req["method"].as_str() {
                    Some("getGenesisHash") => json!(pqtlsn_sol_wire::cluster::MAINNET.genesis),
                    Some("getAccountInfo") => json!({"context": {"slot": 1}, "value": account}),
                    m => panic!("unexpected {m:?}"),
                };
                let reply = json!({"jsonrpc": "2.0", "id": req["id"], "result": result}).to_string();
                let _ = write!(
                    c,
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{reply}",
                    reply.len()
                );
            }
        });
        format!("http://{at}")
    }

    fn mainnet_profile(rpc: &str, base: &str) -> Profile {
        let m = pqtlsn_sol_wire::cluster::MAINNET;
        toml::from_str(&format!(
            "cluster = \"mainnet\"\nrpc = [\"{rpc}\"]\ngenesis = \"{}\"\ncommitment = \"finalized\"\nmint = \"{}\"\nbuilder = \"{}\"\nprograms = {{ base = \"{base}\" }}\nacknowledge_mainnet = true\n",
            m.genesis, m.mint, m.builder
        ))
        .unwrap()
    }

    /// Mainnet's program id is in the cluster table before the program is deployed: a profile for it
    /// reads and sends nothing while its account does not exist, and says why; once it exists, the
    /// same profile reads.
    #[test]
    fn mainnet_before_its_deploy_says_the_program_is_not_deployed() {
        let id = pqtlsn_sol_wire::cluster::MAINNET.program.unwrap();
        let chain = Chain::new(&mainnet_profile(&mainnet_endpoint(Value::Null), id)).unwrap();
        let e = chain.account(&[1; 32]).unwrap_err();
        assert_eq!(e, format!("sol-pqtlsn is not deployed on Solana mainnet yet: its program {id} has no account there. Nothing was read or sent"));
        let other = base58(&[0x9d; 32]);
        let chain = Chain::new(&mainnet_profile(&mainnet_endpoint(Value::Null), &other)).unwrap();
        assert!(chain
            .account(&[1; 32])
            .unwrap_err()
            .starts_with(&format!("the profile's sol-pqtlsn program {other} has no account on Solana mainnet")));
        let deployed = json!({"lamports": 1, "owner": "BPFLoaderUpgradeab1e11111111111111111111111", "data": ["", "base64"], "executable": true, "rentEpoch": 0, "space": 36});
        let chain = Chain::new(&mainnet_profile(&mainnet_endpoint(deployed), id)).unwrap();
        assert!(chain.account(&[1; 32]).unwrap().is_some());
    }
}
