//! Solana transactions from the main workspace: compile, sign and send them through an
//! [`RpcChain`], so a process that ships only the static `pqtlsn` binary (a seat inside a TD, whose
//! image holds no `pqtlsn-sol`) posts its own transactions over pqtlsn's own TLS with the roots
//! compiled into it.
//!
//! * [`legacy`] (up to [`LEGACY_MAX`] bytes) and [`v1`] (SIMD-0296/0385, up to [`V1_MAX`]) build
//!   the same bytes `solana-message` 4.6 and `solana-transaction` 4.3 produce for the same
//!   instructions, payer, signers and blockhash (`Transaction::new_signed_with_payer`, and
//!   `sol/client`'s `v1_transaction`): keys ordered payer, writable signers, read-only signers,
//!   writable, read-only, each group by address; signatures in the header's signer order. The
//!   test `tests/soltx.rs` compares against bytes `sol/client` produced
//!   (`sol/client/examples/soltx_fixture.rs`).
//! * Signing is ed25519 ([`Keypair`], from a 32-byte seed or a Solana CLI keypair file).
//! * [`RpcChain::submit`] reads a blockhash, sends the transaction to **every** endpoint, and
//!   returns once every endpoint reports it landed without error at the view's [`Commitment`]
//!   (`getSignatureStatuses`); it sends again every [`RESEND_EVERY`] until then (one signature
//!   executes at most once, so a resend never doubles anything). A transaction that every
//!   endpoint reports failed is an error with the chain's reason. One endpoint that lies costs
//!   liveness only: it cannot make another endpoint report a landing.
//!
//! Nonce accounts, address lookup tables and v0 messages are not built here.

use crate::chain::{base58, base58_decode, Commitment, Endpoint, RpcChain};
use pqtlsn_crypto::base64;
use pqtlsn_crypto::platform::{sleep, Duration, Instant};
use pqtlsn_mpc::error::MpcError;
use std::collections::BTreeMap;

/// A Solana address (public key or program id).
pub type Address = [u8; 32];

/// The largest legacy transaction, serialized.
pub const LEGACY_MAX: usize = 1232;
/// The largest v1 transaction, serialized (SIMD-0385).
pub const V1_MAX: usize = 4096;
/// The version byte of a v1 message.
pub const V1_PREFIX: u8 = 0x81;
/// The most compute units a transaction may ask for. A sender asks what the transaction needs
/// ([`cu_limit`] of its simulated units, or a measured budget), never this, since a priority fee is
/// paid on the units asked; this is the limit a simulation runs under, and what [`V1Config::DEFAULT`]
/// carries (in a v1 header an absent limit means zero).
pub const CU_MAX: u32 = 1_400_000;

/// The compute units a transaction asks for when its simulation used `units`: a tenth more and
/// 1,000 besides, for what can differ between the simulation and the landing (another
/// transaction's effect on an account it reads, a slot boundary crossed), at most [`CU_MAX`].
#[must_use]
pub fn cu_limit(units: u64) -> u32 {
    u32::try_from(units.saturating_add(units / 10).saturating_add(1_000)).unwrap_or(u32::MAX).min(CU_MAX)
}
/// The loaded-accounts data limit of a [`v1`] transaction: 64 MiB, a legacy transaction's default.
pub const LOADED_ACCOUNTS_LIMIT: u32 = 64 * 1024 * 1024;
/// How often [`RpcChain::submit`] sends a transaction again while it has not landed.
pub const RESEND_EVERY: Duration = Duration::from_secs(8);
/// [`RpcChain::submit`]'s first pause between status reads; each later pause is a fifth longer,
/// up to [`STATUS_POLL_MAX`]. A transaction lands in about one slot (215-290 ms measured on
/// mainnet, devnet and a local validator), so a flat 500 ms poll held every confirmation to at
/// least 500 ms; this reads at 0, 0.15, 0.33, 0.55, 0.81, 1.12, 1.49, 1.94 s and then every
/// 0.5 s: a landing in the first slot is seen at 0.33 s on average instead of 0.50, for one
/// status read more (simulated over landings uniform in 0.20-0.32 s; 0.73 s instead of 0.93 for
/// landings in 0.45-0.80 s, for two more).
pub const STATUS_POLL_FIRST: Duration = Duration::from_millis(150);
/// The longest pause between [`RpcChain::submit`]'s status reads.
pub const STATUS_POLL_MAX: Duration = Duration::from_millis(500);
/// How long [`RpcChain::submit`] waits for a landing: past this the blockhash (about 150 slots,
/// some 60 s) has expired, so the transaction never lands.
pub const SUBMIT_TIMEOUT: Duration = Duration::from_secs(120);

/// The system program.
pub const SYSTEM: Address = [0; 32];

/// `TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb`: the Token-2022 program, which holds DREGG.
pub const TOKEN_2022: Address = [
    6, 221, 246, 225, 238, 117, 143, 222, 24, 66, 93, 188, 228, 108, 205, 218, 182, 26, 252, 77, 131, 185, 13, 39, 254, 189, 249, 40, 216, 161, 139,
    252,
];
/// `ATokenGPvbdGVxr1b2hvZbsiqW5xWH25efTNsLJA8knL`: the associated token account program.
pub const ATA_PROGRAM: Address =
    [140, 151, 37, 143, 78, 36, 137, 241, 187, 61, 16, 41, 20, 142, 13, 131, 11, 90, 19, 153, 218, 255, 16, 132, 4, 142, 123, 216, 219, 233, 248, 89];

/// The associated Token-2022 account of `owner` for `mint`.
#[must_use]
pub fn associated_token(owner: &Address, mint: &Address) -> Address {
    find_program_address(&[owner, &TOKEN_2022, mint], &ATA_PROGRAM).expect("some bump gives an address off the curve").0
}

/// `ComputeBudget111111111111111111111111111111`.
pub const COMPUTE_BUDGET: Address =
    [3, 6, 70, 111, 229, 33, 23, 50, 255, 236, 173, 186, 114, 195, 155, 231, 188, 140, 229, 187, 197, 247, 18, 107, 44, 67, 155, 58, 64, 0, 0, 0];

/// A legacy transaction's compute budget: `SetComputeUnitLimit(limit)` and
/// `SetComputeUnitPrice(micro_lamports)` (a priority fee of `micro_lamports` x `limit` / 10^6
/// lamports), to put after its instructions, so that instruction `i` of the caller's is
/// instruction `i` of the transaction (a secp256r1 precompile instruction names the instruction
/// holding its messages by index). The runtime reads them wherever they sit.
#[must_use]
pub fn compute_budget(limit: u32, micro_lamports: u64) -> [Instruction; 2] {
    let mut price = vec![3];
    price.extend_from_slice(&micro_lamports.to_le_bytes());
    let mut units = vec![2];
    units.extend_from_slice(&limit.to_le_bytes());
    [Instruction { program: COMPUTE_BUDGET, accounts: vec![], data: units }, Instruction { program: COMPUTE_BUDGET, accounts: vec![], data: price }]
}

/// Why building or sending a transaction failed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TxError {
    /// The instructions do not make a transaction (too many keys, too large, a signer missing).
    Build(&'static str),
    /// A file could not be read.
    Io(String),
    /// Reading the chain failed (transport, TLS, a malformed answer).
    Chain(MpcError),
    /// An RPC answered with a JSON-RPC error (preflight refusals carry the program's logs).
    Rpc(String),
    /// Every endpoint reports that the transaction landed and failed.
    Failed(String),
    /// The endpoints did not all report a landing in time.
    Timeout(String),
}

impl core::fmt::Display for TxError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Build(m) => write!(f, "transaction: {m}"),
            Self::Io(m) => f.write_str(m),
            Self::Chain(e) => write!(f, "chain: {e}"),
            Self::Rpc(m) => write!(f, "RPC error: {m}"),
            Self::Failed(m) => write!(f, "transaction failed: {m}"),
            Self::Timeout(m) => write!(f, "transaction not landed: {m}"),
        }
    }
}

impl std::error::Error for TxError {}

impl From<MpcError> for TxError {
    fn from(e: MpcError) -> Self {
        Self::Chain(e)
    }
}

pub type TxResult<T> = core::result::Result<T, TxError>;

/// One account an instruction names.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AccountMeta {
    pub address: Address,
    pub signer: bool,
    pub writable: bool,
}

impl AccountMeta {
    #[must_use]
    pub const fn writable(address: Address) -> Self {
        Self { address, signer: false, writable: true }
    }
    #[must_use]
    pub const fn readonly(address: Address) -> Self {
        Self { address, signer: false, writable: false }
    }
    #[must_use]
    pub const fn writable_signer(address: Address) -> Self {
        Self { address, signer: true, writable: true }
    }
    #[must_use]
    pub const fn readonly_signer(address: Address) -> Self {
        Self { address, signer: true, writable: false }
    }
}

/// One instruction: its program, accounts and data.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Instruction {
    pub program: Address,
    pub accounts: Vec<AccountMeta>,
    pub data: Vec<u8>,
}

/// An ed25519 signing key, as Solana uses them.
pub struct Keypair(ed25519_dalek::SigningKey);

impl core::fmt::Debug for Keypair {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "Keypair({})", base58(&self.address()))
    }
}

impl Keypair {
    /// The key of the 32-byte secret seed.
    #[must_use]
    pub fn from_seed(seed: &[u8; 32]) -> Self {
        Self(ed25519_dalek::SigningKey::from_bytes(seed))
    }

    /// A Solana CLI keypair file's contents: a JSON array of 64 bytes, the seed then the public
    /// key, which must be the seed's.
    pub fn from_solana_json(text: &str) -> TxResult<Self> {
        let bad = TxError::Build("a keypair file is a JSON array of 64 bytes (seed, then its public key)");
        let bytes: Vec<u8> = serde_json::from_str(text).map_err(|_| bad.clone())?;
        if bytes.len() != 64 {
            return Err(bad);
        }
        let k = Self::from_seed(bytes[..32].try_into().expect("32"));
        if k.address()[..] != bytes[32..] {
            return Err(TxError::Build("the keypair file's public key is not its seed's"));
        }
        Ok(k)
    }

    /// [`Keypair::from_solana_json`] of the file at `path`.
    pub fn read(path: &std::path::Path) -> TxResult<Self> {
        let text = std::fs::read_to_string(path).map_err(|e| TxError::Io(format!("{}: {e}", path.display())))?;
        Self::from_solana_json(&text)
    }

    #[must_use]
    pub fn address(&self) -> Address {
        self.0.verifying_key().to_bytes()
    }

    /// The 32-byte secret seed (a keypair file's first half): what signs for this address
    /// elsewhere, such as the submitter proof of a chain-ordered hello.
    #[must_use]
    pub fn seed(&self) -> [u8; 32] {
        self.0.to_bytes()
    }

    #[must_use]
    pub fn sign(&self, msg: &[u8]) -> [u8; 64] {
        use ed25519_dalek::Signer;
        self.0.sign(msg).to_bytes()
    }
}

/// A signed transaction: its wire bytes and its first signature (its id).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Signed {
    pub bytes: Vec<u8>,
    pub signature: [u8; 64],
}

/// A message's keys and instructions in compiled form.
struct Compiled {
    /// Required signatures, read-only signed, read-only unsigned.
    header: [u8; 3],
    keys: Vec<Address>,
    /// (program index, account indices, data).
    ixs: Vec<(u8, Vec<u8>, Vec<u8>)>,
}

/// Keys as `solana-message`'s `CompiledKeys` orders them: the payer, then writable signers,
/// read-only signers, writable and read-only non-signers, each group in address order; a key
/// named several times takes the union of its flags; a program id alone is read-only.
fn compile(payer: &Address, ixs: &[Instruction]) -> TxResult<Compiled> {
    let mut meta: BTreeMap<Address, (bool, bool)> = BTreeMap::new();
    for ix in ixs {
        meta.entry(ix.program).or_default();
        for a in &ix.accounts {
            let m = meta.entry(a.address).or_default();
            m.0 |= a.signer;
            m.1 |= a.writable;
        }
    }
    meta.remove(payer);
    let group = |s: bool, w: bool| meta.iter().filter(move |(_, m)| **m == (s, w)).map(|(k, _)| *k);
    let mut keys = vec![*payer];
    keys.extend(group(true, true));
    let ro_signed = group(true, false).count();
    keys.extend(group(true, false));
    let n_signers = keys.len();
    keys.extend(group(false, true));
    let ro_unsigned = group(false, false).count();
    keys.extend(group(false, false));
    let small = |n: usize| u8::try_from(n).map_err(|_| TxError::Build("more than 255 accounts"));
    let header = [small(n_signers)?, small(ro_signed)?, small(ro_unsigned)?];
    let index = |k: &Address| -> TxResult<u8> { small(keys.iter().position(|x| x == k).ok_or(TxError::Build("account index"))?) };
    let ixs = ixs
        .iter()
        .map(|ix| Ok((index(&ix.program)?, ix.accounts.iter().map(|a| index(&a.address)).collect::<TxResult<Vec<u8>>>()?, ix.data.clone())))
        .collect::<TxResult<Vec<_>>>()?;
    Ok(Compiled { header, keys, ixs })
}

/// Solana's compact-u16 length prefix.
fn short_vec(out: &mut Vec<u8>, n: usize) -> TxResult<()> {
    let mut n = u16::try_from(n).map_err(|_| TxError::Build("a length over 65,535"))?;
    loop {
        let b = (n & 0x7f) as u8;
        n >>= 7;
        if n == 0 {
            out.push(b);
            return Ok(());
        }
        out.push(b | 0x80);
    }
}

/// The legacy message of `ixs` paid by `payer`, as signed.
pub fn legacy_message(payer: &Address, ixs: &[Instruction], blockhash: &[u8; 32]) -> TxResult<Vec<u8>> {
    Ok(legacy_compiled(&compile(payer, ixs)?, blockhash)?.1)
}

fn legacy_compiled(c: &Compiled, blockhash: &[u8; 32]) -> TxResult<(usize, Vec<u8>)> {
    let mut m = c.header.to_vec();
    short_vec(&mut m, c.keys.len())?;
    for k in &c.keys {
        m.extend_from_slice(k);
    }
    m.extend_from_slice(blockhash);
    short_vec(&mut m, c.ixs.len())?;
    for (p, accts, data) in &c.ixs {
        m.push(*p);
        short_vec(&mut m, accts.len())?;
        m.extend_from_slice(accts);
        short_vec(&mut m, data.len())?;
        m.extend_from_slice(data);
    }
    Ok((usize::from(c.header[0]), m))
}

/// What a v1 message's configuration mask carries ([`v1`] uses [`V1Config::DEFAULT`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct V1Config {
    pub priority_fee: Option<u64>,
    pub compute_unit_limit: Option<u32>,
    pub loaded_accounts_data_size_limit: Option<u32>,
    pub heap_size: Option<u32>,
}

impl V1Config {
    /// [`Self::DEFAULT`] asking `limit` compute units, with the priority fee a legacy
    /// transaction's `SetComputeUnitPrice` of `micro_lamports_per_cu` would pay for them (a v1
    /// message carries the total, in lamports); none for 0. Every v1 sender (`pqtlsn-sol`'s, the
    /// prover's commitments) prices so.
    #[must_use]
    pub fn priced_for(limit: u32, micro_lamports_per_cu: u64) -> Self {
        let total = (u128::from(micro_lamports_per_cu) * u128::from(limit)).div_ceil(1_000_000);
        Self {
            priority_fee: (micro_lamports_per_cu > 0).then_some(u64::try_from(total).unwrap_or(u64::MAX)),
            compute_unit_limit: Some(limit),
            ..Self::DEFAULT
        }
    }

    /// [`CU_MAX`] and [`LOADED_ACCOUNTS_LIMIT`]: a simulation's, and a size estimate's (the
    /// limit's value does not change the size).
    pub const DEFAULT: Self =
        Self { priority_fee: None, compute_unit_limit: Some(CU_MAX), loaded_accounts_data_size_limit: Some(LOADED_ACCOUNTS_LIMIT), heap_size: None };
}

/// The v1 message of `ixs` paid by `payer`, version byte included, as signed.
pub fn v1_message(payer: &Address, ixs: &[Instruction], blockhash: &[u8; 32], config: &V1Config) -> TxResult<Vec<u8>> {
    let c = compile(payer, ixs)?;
    // SIMD-0385's limits, as `solana_message::v1::Message::validate` checks them.
    if c.header[0] > 12 {
        return Err(TxError::Build("a v1 transaction has at most 12 signatures"));
    }
    if c.keys.len() > 64 || c.ixs.len() > 64 {
        return Err(TxError::Build("a v1 transaction has at most 64 accounts and 64 instructions"));
    }
    if let Some(h) = config.heap_size {
        if !h.is_multiple_of(1024) || !(32 * 1024..=256 * 1024).contains(&h) {
            return Err(TxError::Build("a v1 heap size is a multiple of 1 KiB in 32..=256 KiB"));
        }
    }
    let mask = (u32::from(config.priority_fee.is_some()) * 0b11)
        | (u32::from(config.compute_unit_limit.is_some()) << 2)
        | (u32::from(config.loaded_accounts_data_size_limit.is_some()) << 3)
        | (u32::from(config.heap_size.is_some()) << 4);
    let mut m = vec![V1_PREFIX];
    m.extend_from_slice(&c.header);
    m.extend_from_slice(&mask.to_le_bytes());
    m.extend_from_slice(blockhash);
    m.push(c.ixs.len() as u8);
    m.push(c.keys.len() as u8);
    for k in &c.keys {
        m.extend_from_slice(k);
    }
    if let Some(v) = config.priority_fee {
        m.extend_from_slice(&v.to_le_bytes());
    }
    for v in [config.compute_unit_limit, config.loaded_accounts_data_size_limit, config.heap_size].into_iter().flatten() {
        m.extend_from_slice(&v.to_le_bytes());
    }
    for (p, accts, data) in &c.ixs {
        let n = u16::try_from(data.len()).map_err(|_| TxError::Build("instruction data over 65,535 bytes"))?;
        m.push(*p);
        m.push(accts.len() as u8);
        m.extend_from_slice(&n.to_le_bytes());
    }
    for (_, accts, data) in &c.ixs {
        m.extend_from_slice(accts);
        m.extend_from_slice(data);
    }
    Ok(m)
}

/// The signatures over `msg` of the first `n` keys of `keys` (the header's signers, in order),
/// each by the signer in `signers` that holds it.
fn signatures(keys: &[Address], n: usize, signers: &[&Keypair], msg: &[u8]) -> TxResult<Vec<[u8; 64]>> {
    if signers.len() != n {
        return Err(TxError::Build("the signers are not exactly the transaction's signing accounts"));
    }
    keys[..n]
        .iter()
        .map(|k| signers.iter().find(|s| s.address() == *k).map(|s| s.sign(msg)).ok_or(TxError::Build("a signing account has no signer")))
        .collect()
}

/// A signed legacy transaction of `ixs`, `signers[0]` paying; refused over [`LEGACY_MAX`].
pub fn legacy(ixs: &[Instruction], signers: &[&Keypair], blockhash: &[u8; 32]) -> TxResult<Signed> {
    let payer = signers.first().ok_or(TxError::Build("no signer"))?.address();
    let c = compile(&payer, ixs)?;
    let (n, msg) = legacy_compiled(&c, blockhash)?;
    let sigs = signatures(&c.keys, n, signers, &msg)?;
    let mut bytes = Vec::with_capacity(1 + 64 * n + msg.len());
    short_vec(&mut bytes, n)?;
    sigs.iter().for_each(|s| bytes.extend_from_slice(s));
    bytes.extend_from_slice(&msg);
    if bytes.len() > LEGACY_MAX {
        return Err(TxError::Build("a legacy transaction over 1,232 bytes"));
    }
    Ok(Signed { bytes, signature: sigs[0] })
}

/// A signed v1 transaction of `ixs` with [`V1Config::DEFAULT`], `signers[0]` paying: the message,
/// then the signatures without a count. Refused over [`V1_MAX`].
pub fn v1(ixs: &[Instruction], signers: &[&Keypair], blockhash: &[u8; 32]) -> TxResult<Signed> {
    v1_with(ixs, signers, blockhash, &V1Config::DEFAULT)
}

/// [`v1`] with another configuration.
pub fn v1_with(ixs: &[Instruction], signers: &[&Keypair], blockhash: &[u8; 32], config: &V1Config) -> TxResult<Signed> {
    let payer = signers.first().ok_or(TxError::Build("no signer"))?.address();
    let msg = v1_message(&payer, ixs, blockhash, config)?;
    let n = usize::from(msg[1]);
    let keys_at = 1 + 3 + 4 + 32 + 2;
    let keys: Vec<Address> = msg[keys_at..keys_at + 32 * n].chunks_exact(32).map(|k| k.try_into().expect("32")).collect();
    let sigs = signatures(&keys, n, signers, &msg)?;
    let mut bytes = msg;
    sigs.iter().for_each(|s| bytes.extend_from_slice(s));
    if bytes.len() > V1_MAX {
        return Err(TxError::Build("a v1 transaction over 4,096 bytes"));
    }
    Ok(Signed { bytes, signature: sigs[0] })
}

/// The program-derived address of `seeds` (the bump among them, last) under `program`, as
/// Solana's `create_program_address`: `SHA-256(seeds ‖ program ‖ "ProgramDerivedAddress")`, or
/// `None` if that is a point of ed25519 (a key could sign for it).
#[must_use]
pub fn create_program_address(seeds: &[&[u8]], program: &Address) -> Option<Address> {
    let mut h = pqtlsn_crypto::sha2::Sha256::new();
    for s in seeds {
        h.update(s);
    }
    h.update(program);
    h.update(b"ProgramDerivedAddress");
    let a: Address = h.finalize();
    // On the curve iff it decompresses to a point.
    ed25519_dalek::VerifyingKey::from_bytes(&a).is_err().then_some(a)
}

/// The program-derived address of `seeds` under `program` and its bump, as Solana's
/// `find_program_address`: [`create_program_address`] of the seeds and the first bump from 255
/// down that gives one.
#[must_use]
pub fn find_program_address(seeds: &[&[u8]], program: &Address) -> Option<(Address, u8)> {
    (0..=255u8).rev().find_map(|bump| {
        let b = [bump];
        let mut with: Vec<&[u8]> = seeds.to_vec();
        with.push(&b);
        create_program_address(&with, program).map(|a| (a, bump))
    })
}

/// What one endpoint says of a signature.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Status {
    /// Not seen, or not yet at the commitment asked.
    Pending,
    /// Landed at the commitment asked, without error.
    Landed,
    /// Landed with this error (the JSON of `err`).
    Failed(String),
}

fn rpc_call(e: &Endpoint, method: &str, params: serde_json::Value) -> TxResult<serde_json::Value> {
    let body = serde_json::json!({"jsonrpc": "2.0", "id": 1, "method": method, "params": params}).to_string();
    let v: serde_json::Value = serde_json::from_str(&e.call(&body)?).map_err(|_| MpcError::Malformed("RPC answer is not JSON"))?;
    if let Some(err) = v.get("error") {
        return Err(TxError::Rpc(format!("{} {method}: {err}", e.host())));
    }
    v.get("result").cloned().ok_or(TxError::Chain(MpcError::Malformed("RPC answer without a result")))
}

impl RpcChain {
    /// A recent blockhash at the view's commitment: the first endpoint that gives one. (A
    /// blockhash an endpoint invents makes the transaction fail to land: liveness, no more.)
    pub fn latest_blockhash(&self) -> TxResult<[u8; 32]> {
        let mut last = TxError::Build("no RPC endpoint");
        for e in self.endpoints() {
            match rpc_call(e, "getLatestBlockhash", serde_json::json!([{"commitment": self.commitment().rpc()}])) {
                Ok(r) => {
                    return r["value"]["blockhash"]
                        .as_str()
                        .and_then(base58_decode)
                        .and_then(|v| v.try_into().ok())
                        .ok_or(TxError::Chain(MpcError::Malformed("RPC blockhash")));
                }
                Err(err) => last = err,
            }
        }
        Err(last)
    }

    /// The lamports an account of `len` bytes holds to be rent-exempt
    /// (`getMinimumBalanceForRentExemption`): the first endpoint that answers. (An endpoint that
    /// understates it makes the transaction fail: liveness, no more.)
    pub fn rent_exempt(&self, len: usize) -> TxResult<u64> {
        let mut last = TxError::Build("no RPC endpoint");
        for e in self.endpoints() {
            match rpc_call(e, "getMinimumBalanceForRentExemption", serde_json::json!([len, {"commitment": self.commitment().rpc()}])) {
                Ok(r) => return r.as_u64().ok_or(TxError::Chain(MpcError::Malformed("RPC rent"))),
                Err(err) => last = err,
            }
        }
        Err(last)
    }

    /// One JSON-RPC call (`method`, `params`) to the first endpoint that answers: its `result`.
    /// For a client's reads that decide nothing a seat signs (`pqtlsn-sol show`, a balance, a
    /// program's accounts); a seat's reads go through [`crate::chain::ChainView`], which every
    /// endpoint must agree on.
    pub fn call(&self, method: &str, params: serde_json::Value) -> TxResult<serde_json::Value> {
        let mut last = TxError::Build("no RPC endpoint");
        for e in self.endpoints() {
            match rpc_call(e, method, params.clone()) {
                Ok(r) => return Ok(r),
                Err(err) => last = err,
            }
        }
        Err(last)
    }

    /// `sendTransaction` to every endpoint, preflight at the view's commitment. `Ok` if any
    /// accepted it; else the first refusal (a preflight refusal carries the program's logs).
    pub fn send_transaction(&self, tx: &Signed) -> TxResult<()> {
        let params = serde_json::json!([base64(&tx.bytes), {"encoding": "base64", "preflightCommitment": self.commitment().rpc()}]);
        let mut first_err = None;
        let mut accepted = false;
        for e in self.endpoints() {
            match rpc_call(e, "sendTransaction", params.clone()) {
                Ok(_) => accepted = true,
                Err(err) => {
                    first_err.get_or_insert(err);
                }
            }
        }
        if accepted {
            return Ok(());
        }
        Err(first_err.unwrap_or(TxError::Build("no RPC endpoint")))
    }

    /// The compute units `tx` uses, simulated by the first endpoint that answers, at the view's
    /// commitment, its signatures not checked (`simulateTransaction`). A transaction the
    /// simulation refuses is a [`TxError::Rpc`] carrying the error and the program logs as a
    /// preflight refusal does (`{"err": …, "logs": […]}`), so it is explained the same way.
    pub fn simulate(&self, tx: &Signed) -> TxResult<u64> {
        let params = serde_json::json!([base64(&tx.bytes), {
            "encoding": "base64", "sigVerify": false, "replaceRecentBlockhash": true, "commitment": self.commitment().rpc()
        }]);
        let mut last = TxError::Build("no RPC endpoint");
        for e in self.endpoints() {
            match rpc_call(e, "simulateTransaction", params.clone()) {
                Ok(r) => {
                    let v = &r["value"];
                    if !v["err"].is_null() {
                        let refused = serde_json::json!({"err": v["err"], "logs": v["logs"]});
                        return Err(TxError::Rpc(format!("{} simulateTransaction: {refused}", e.host())));
                    }
                    return v["unitsConsumed"].as_u64().ok_or(TxError::Chain(MpcError::Malformed("simulateTransaction: no unitsConsumed")));
                }
                Err(err) => last = err,
            }
        }
        Err(last)
    }

    /// What each endpoint says of `signature` at the view's commitment, in endpoint order.
    pub fn signature_statuses(&self, signature: &[u8; 64]) -> TxResult<Vec<Status>> {
        let want = self.commitment();
        let params = serde_json::json!([[base58(signature)], {"searchTransactionHistory": true}]);
        self.endpoints()
            .iter()
            .map(|e| {
                let r = rpc_call(e, "getSignatureStatuses", params.clone())?;
                let st = &r["value"][0];
                if st.is_null() {
                    return Ok(Status::Pending);
                }
                let level = st["confirmationStatus"].as_str().unwrap_or("");
                let reached = level == "finalized" || (want == Commitment::Confirmed && level == "confirmed");
                if !reached {
                    return Ok(Status::Pending);
                }
                Ok(if st["err"].is_null() { Status::Landed } else { Status::Failed(st["err"].to_string()) })
            })
            .collect()
    }

    /// Send `tx` ([`RpcChain::send_transaction`]) and wait until every endpoint reports it landed
    /// at the view's commitment, sending again every [`RESEND_EVERY`]; at most `timeout`.
    pub fn submit(&self, tx: &Signed, timeout: Duration) -> TxResult<()> {
        let start = Instant::now();
        // Decided from the chain: a refusal (a JSON-RPC error, such as a failed preflight) is
        // final, but a send or a status read that got no answer says nothing about the
        // transaction, which may have landed; the statuses decide, until the timeout.
        match self.send_transaction(tx) {
            Ok(()) | Err(TxError::Chain(_)) => {}
            Err(e) => return Err(e),
        }
        let mut sent = Instant::now();
        let mut pause = STATUS_POLL_FIRST;
        loop {
            // A read with no answer counts as pending.
            let st = self.signature_statuses(&tx.signature).unwrap_or_else(|_| vec![Status::Pending]);
            if st.iter().all(|s| *s == Status::Landed) {
                return Ok(());
            }
            if let Some(Status::Failed(why)) = st.first() {
                if st.iter().all(|s| *s == st[0]) {
                    return Err(TxError::Failed(why.clone()));
                }
            }
            if start.elapsed() > timeout {
                return Err(TxError::Timeout(format!("{} after {} s: {st:?}", base58(&tx.signature), timeout.as_secs())));
            }
            if sent.elapsed() >= RESEND_EVERY {
                // A resend can be refused once the first copy is processed ("already processed"):
                // only the statuses decide.
                let _ = self.send_transaction(tx);
                sent = Instant::now();
            }
            sleep(pause);
            pause = (pause * 6 / 5).min(STATUS_POLL_MAX);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn short_vec_and_base64() {
        let mut v = Vec::new();
        for n in [0usize, 127, 128, 300, 16_383, 16_384] {
            short_vec(&mut v, n).unwrap();
        }
        assert_eq!(v, [0x00, 0x7f, 0x80, 0x01, 0xac, 0x02, 0xff, 0x7f, 0x80, 0x80, 0x01]);
        assert_eq!(base64(b""), "");
        assert_eq!(base64(b"f"), "Zg==");
        assert_eq!(base64(b"fo"), "Zm8=");
        assert_eq!(base64(b"foobar"), "Zm9vYmFy");
        assert_eq!(pqtlsn_crypto::base64_decode(base64(&[0xfb, 0xff, 0x00, 0x01]).as_bytes()).unwrap(), [0xfb, 0xff, 0x00, 0x01]);
    }

    #[test]
    fn signers_must_match_the_header() {
        let (a, b) = (Keypair::from_seed(&[1; 32]), Keypair::from_seed(&[2; 32]));
        let ix = Instruction { program: [9; 32], accounts: vec![AccountMeta::readonly_signer(b.address())], data: vec![1] };
        assert!(v1(std::slice::from_ref(&ix), &[&a], &[0; 32]).is_err(), "b's signature is missing");
        assert!(v1(std::slice::from_ref(&ix), &[&a, &b], &[0; 32]).is_ok());
        assert!(legacy(&[ix], &[&b, &a, &a], &[0; 32]).is_err(), "an extra signer");
    }

    /// What `solana find-program-derived-address` (Agave CLI) prints for the same seeds: bumps 255,
    /// 254 and 253, so the off-curve rule decides two of them.
    #[test]
    fn program_derived_addresses() {
        let program: Address = base58_decode("TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA").unwrap().try_into().unwrap();
        let mint = base58_decode("So11111111111111111111111111111111111111112").unwrap();
        for (seeds, want, bump) in [
            (vec![&b"metadata"[..], &mint], "HKS79EsXciTcuyr4yoqYvY5AjcMQNAAbioWYBWPT3Wz8", 255),
            (vec![&b"c"[..]], "BcxGMdgpcjQ5CDCuZCSCfhFrtfvfvoBngypvJ1Atonmp", 254),
            (vec![&b"h"[..]], "MQ8aVNTvedWDfZMnQfn763nFro84mCtH2gkmvsR619U", 253),
        ] {
            let (a, b) = find_program_address(&seeds, &program).unwrap();
            assert_eq!((base58(&a).as_str(), b), (want, bump));
        }
    }

    #[test]
    fn submit_is_decided_from_the_chain_not_from_a_lost_answer() {
        // The coordinator's devnet defect (DYqLeySM) on the seat's side: the first send and the
        // first status read lose their answers (the connection drops); the second read says the
        // transaction landed. That is a landing, not an error.
        use std::io::{Read, Write};
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = l.local_addr().unwrap().to_string();
        std::thread::spawn(move || {
            let mut statuses = 0;
            for mut s in l.incoming().flatten() {
                let mut req = Vec::new();
                let mut b = [0u8; 4096];
                while !String::from_utf8_lossy(&req).contains("\"jsonrpc\"") || !req.ends_with(b"}") {
                    match s.read(&mut b) {
                        Ok(0) | Err(_) => break,
                        Ok(n) => req.extend_from_slice(&b[..n]),
                    }
                }
                let req = String::from_utf8_lossy(&req);
                let body = if req.contains("sendTransaction") {
                    None
                } else if req.contains("getSignatureStatuses") {
                    statuses += 1;
                    (statuses > 1)
                        .then(|| r#"{"jsonrpc":"2.0","result":{"value":[{"err":null,"confirmationStatus":"finalized"}]},"id":1}"#.to_string())
                } else {
                    Some(format!(r#"{{"jsonrpc":"2.0","result":"{}","id":1}}"#, crate::chain::base58(&[0; 32])))
                };
                if let Some(body) = body {
                    let _ = write!(s, "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len());
                }
            }
        });
        let chain = crate::chain::RpcChain::new(crate::chain::Cluster::default(), &[addr.as_str()], crate::chain::Commitment::Finalized).unwrap();
        let tx = Signed { bytes: vec![1; 100], signature: [7; 64] };
        assert_eq!(chain.submit(&tx, Duration::from_secs(20)), Ok(()));
    }

    /// The units asked are the simulated ones and a margin that grows with them, never past the
    /// most a transaction may ask.
    #[test]
    fn the_limit_asked_is_the_simulated_units_and_a_margin() {
        assert_eq!(cu_limit(0), 1_000);
        assert_eq!(cu_limit(28_439), 32_282);
        assert_eq!(cu_limit(1_200_000), 1_321_000);
        assert_eq!(cu_limit(1_269_722), 1_397_694, "the largest Open measured, under the most");
        assert_eq!(cu_limit(1_272_000), CU_MAX);
        assert_eq!(cu_limit(u64::MAX), CU_MAX);
    }

    #[test]
    fn the_compute_budget_program() {
        assert_eq!(crate::chain::base58(&COMPUTE_BUDGET), "ComputeBudget111111111111111111111111111111");
        let [units, price] = compute_budget(200_000, 7_772);
        assert_eq!(units.data, [2, 0x40, 0x0d, 0x03, 0x00]);
        assert_eq!(price.data, [3, 0x5c, 0x1e, 0, 0, 0, 0, 0, 0]);
    }

    #[test]
    fn keypair_json() {
        let k = Keypair::from_seed(&[3; 32]);
        let mut bytes = vec![3u8; 32];
        bytes.extend(k.address());
        let text = serde_json::to_string(&bytes).unwrap();
        assert_eq!(Keypair::from_solana_json(&text).unwrap().address(), k.address());
        bytes[40] ^= 1;
        assert!(Keypair::from_solana_json(&serde_json::to_string(&bytes).unwrap()).is_err());
    }
}
