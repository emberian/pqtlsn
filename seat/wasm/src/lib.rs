//! A pqtlsn notary seat in a browser tab: the two-party notary of `pqtlsn-mpc`
//! ([`pqtlsn_mpc::remote::serve_notary_link_under`]) compiled to `wasm32-unknown-unknown`, driven by a
//! Web Worker (`seat/web/worker.js`) that supplies the imports of `pqtlsn-host`: the clocks,
//! randomness, and one link to the prover carried by whatever transport the page has.
//!
//! The seat holds keys nobody else ever sees: a fresh ML-DSA-87 identity and a fresh Jorts
//! Everyday80 key, generated here from the host's `crypto.getRandomValues`, used for one session,
//! and dropped with the instance; no key is written to storage (the Jorts leaf state is in memory:
//! the key dies with the tab, so no leaf can sign twice). The Jorts key has [`TAB_HEIGHT`] (10),
//! not a seat process's `jorts::SEAT_HEIGHT` (16): the seat account records the height
//! (`account::seat::HEIGHT`) and the program verifies at it. What is written, before each
//! endorsement is signed, is the session's release token and masked secret
//! (`pqtlsn_sol_seat::release_key::Journaled`), through the host's `journal_append` into a
//! journal in the page's storage: the page opened again releases what a closed tab owed
//! ([`seat_recover`]). A chain-ordered seat serves no session without that journal. The ML-DSA-87 key seals the link and
//! signs the statement; the Jorts key endorses the statement of a chain-ordered session
//! (`pqtlsn_sol_seat::release_key`), one leaf per session, before the prover commits.
//!
//! **Chain-ordered** (the arguments name RPC endpoints): the page first creates this seat's
//! account on-chain with the data [`seat_create_seat`] gives, owned by the page's Solana key
//! (`owner=`); the seat serves for that account. It serves only a session whose request account
//! (named in the prover's admission block with the submitter, `pqtlsn_sol_wire::context::Admission`)
//! is open, of the watched program, lists this seat and has not struck it, lets the submitter
//! commit it, allows the session's engine (an asymmetric session for a request that allows only the
//! authenticated engine is refused), carries a template no longer than the session's request,
//! pays at least `min_seat_fee=` (`min_seat_fee_checked=` under the response check) and
//! `min_seat_fee_per_kb=` for each started KiB of a pool request's template, and whose context is that
//! request's, submitter's and this seat's (`pqtlsn_sol_seat::chain::ChainSeat`, a browser seat in
//! sol-pqtlsn's table): a request that does not list this tab's seat is refused before any work.
//! It reads the chain itself from the endpoints the user chose (never from the prover), endorses
//! the statement with a release lock (the prover puts the endorsement in its buffer), waits for the
//! commitment of exactly that endorsement, and hands the page the `Release` instruction with its
//! masked secret and the lock's token ([`HostReleaser`]), which the page signs with the user's
//! wallet and sends; the seat watches the account until the release shows.
//!
//! Exports (C ABI; the worker calls them):
//!
//! * `seat_alloc(len) -> ptr`, `seat_free(ptr, len)`: buffers the worker writes arguments into.
//! * `seat_keygen() -> len`: generate this instance's keys (once) and leave a JSON report of their
//!   public halves at `seat_report()`.
//! * `seat_serve(link, args_ptr, args_len) -> len`: serve one session on link `link` with the keys
//!   (made now if `seat_keygen` was not called), and leave a JSON report of `len` bytes at
//!   `seat_report()`. `args` is UTF-8 lines `key=value`: `server=<name>` (repeatable; the server
//!   names this seat attests; none: any name that passes WebPKI), `engine=asymmetric|authenticated`
//!   (repeatable; default both); chain-ordered: `rpc=<https://...|loopback host:port>`
//!   (repeatable, distinct hosts; every read at `finalized`), `program=<base58>`, `owner=<base58>`,
//!   optional `genesis=<base58>` (default: what the endpoints agree on), `min_seat_fee=<DREGG base
//!   units>` (default 0), `min_seat_fee_checked=<DREGG base units>` (the least for a request under
//!   the response check; default 0: `min_seat_fee` applies), `min_seat_fee_per_kb=<DREGG base
//!   units>` (added to either for each started KiB of a pool request's template; default 0), and
//!   optional suite/batch overrides (`min_seat_fee_checked_aes128=`, `min_seat_fee_per_request=`,
//!   `min_seat_fee_per_response_record=`, `min_seat_fee_per_response_record_aes128=`,
//!   `min_seat_fee_per_response_kb=`, `min_seat_fee_per_response_kb_aes128=`; when `min_seat_fee`
//!   or `min_seat_fee_checked` is non-zero, omitted batch/response terms scale proportionally from
//!   `Floors::SEAT` across both suites, whereas a `0`-DREGG tab seat keeps all floors `0`),
//!   `poll_ms=<n>` (default 500); the
//!   seat waits for the commitment until its finalized slot passes the commit-by slot it signed,
//!   and posts its release until the release window after that slot ends;
//!   `transport=webtransport|wss|relay` (default webtransport): the carried link the page reached
//!   the prover over, which the notary's table judges the session by (the three carry alike).
//! * `seat_create_seat(owner_ptr, genesis_ptr, expiry_slot) -> len`: the data of the program's
//!   `CreateSeat` up to its last byte, the bump of the seat's address, for this instance's Jorts key (owner and genesis: 32 bytes each at the pointers;
//!   `pqtlsn_sol_wire::ix::CREATE_SEAT`) and the digest that seeds the seat's address
//!   (`pqtlsn_sol_wire::account::seat::digest`), as JSON `{"data":hex,"digest":hex}` at
//!   `seat_report()`. The page derives the address (`["seat", digest]`), appends its bump to the
//!   data and sends the transaction;
//!   a chain-ordered `seat_serve` serves the account at that address under its `program=`.
//! * `seat_recover(args_ptr, args_len, journal_ptr, journal_len) -> len`: release what a seat of
//!   an earlier tab endorsed: `journal` is the text of its release journal (`key <seat hex>`, then
//!   one `endorsed ...` line a session), `args` the chain arguments of `seat_serve` (`rpc=`,
//!   `program=`, optional `genesis=` and `poll_ms=`). Each authenticated-engine session whose
//!   request holds its commitment, or may still before its commit-by slot
//!   (`pqtlsn_sol_seat::chain::pending_releases`), is waited for and released through the host's
//!   `chain_release`, as the session would have. JSON at `seat_report()`: `{"ok", "seat",
//!   "owed", "released": [request...], "failed": [{request, error}...], "done"}`, `done` once
//!   nothing in the journal can be owed any more (the page then deletes it).
//! * `seat_report() -> ptr`.
//!
//! While it runs, the seat logs one JSON line per event through the host's `log`: `keys` (the key
//! digests and key-generation times), then `phase` for each phase as it completes, then the report.

#![cfg(all(target_arch = "wasm32", target_os = "unknown"))]

use pqtlsn_crypto::hex;
use pqtlsn_crypto::keccak::sha3_256;
use pqtlsn_crypto::mldsa;
use pqtlsn_crypto::platform::{Duration, Instant};
use pqtlsn_crypto::rng::Prg;
use pqtlsn_mpc::daemon::Deadlines;
use pqtlsn_mpc::error::{MpcError, Result as MpcResult};
use pqtlsn_mpc::identity::Identity;
use pqtlsn_mpc::net::Link;
use pqtlsn_mpc::remote::{serve_notary_link_admitted, NotaryConfig};
use pqtlsn_mpc::session::Engine;
use pqtlsn_sol_seat::browser::{browser_admission, browser_floors, browser_limits, BrowserFeeArgs};
use pqtlsn_sol_seat::chain::{base58, base58_decode, ChainSeat, Cluster, Commitment, Releaser, RpcChain, Sessions};
use pqtlsn_sol_seat::release_key::{jorts_key_from_seed, JortsSeat, Journal, Journaled};
use pqtlsn_sol_wire::policy::SeatKind;
use pqtlsn_tls::flight::FlightPolicy;
use pqtlsn_wire::table::{Release, Transport};
use std::fmt::Write as _;
use std::sync::{Arc, Mutex};
use zeroize::Zeroize;

/// The height of this tab's Jorts key: 1,024 leaves, 1,023 endorsements. The key is made at every
/// start of the tab, in one thread, before the tab can serve or create its seat, and dies with the
/// tab, so a taller tree buys nothing a tab uses and costs its start: making the key took about
/// 0.3 s at height 10 and 20 s at height 16 in a Chromium worker (64 times the leaves; measured
/// 2026-12-12, three runs each, on a loaded Apple M-series laptop). A smaller seat account too:
/// its leaf bitmap is 128 bytes instead of 8,192.
pub const TAB_HEIGHT: usize = 10;

/// A link the host carries: bytes in and out through the `pqtlsn_host` imports.
struct HostLink(u32);

impl Link for HostLink {
    fn send(&mut self, bytes: &[u8]) -> std::io::Result<()> {
        if pqtlsn_host::send(self.0, bytes) {
            Ok(())
        } else {
            Err(std::io::ErrorKind::BrokenPipe.into())
        }
    }

    fn recv(&mut self, buf: &mut [u8], timeout: Duration) -> std::io::Result<usize> {
        match pqtlsn_host::recv(self.0, buf, timeout.as_secs_f64() * 1000.0) {
            pqtlsn_host::Recv::Bytes(n) => Ok(n),
            pqtlsn_host::Recv::Closed => Ok(0),
            pqtlsn_host::Recv::TimedOut => Err(std::io::ErrorKind::TimedOut.into()),
        }
    }

    fn close(&mut self) {
        pqtlsn_host::close(self.0);
    }
}

fn ms(d: Duration) -> f64 {
    d.as_secs_f64() * 1000.0
}

/// A JSON string literal of `s`.
fn json_str(s: &str) -> String {
    let mut o = String::with_capacity(s.len() + 2);
    o.push('"');
    for c in s.chars() {
        match c {
            '"' => o.push_str("\\\""),
            '\\' => o.push_str("\\\\"),
            c if (c as u32) < 0x20 => {
                let _ = write!(o, "\\u{:04x}", c as u32);
            }
            c => o.push(c),
        }
    }
    o.push('"');
    o
}

/// Where a chain-ordered seat reads the chain, and as whom it is paid.
struct ChainArgs {
    rpc: Vec<String>,
    program: [u8; 32],
    genesis: Option<[u8; 32]>,
    /// The seat account's owner: needed to serve, not to recover an earlier tab's releases.
    owner: Option<[u8; 32]>,
    fees: BrowserFeeArgs,
    poll: Duration,
    /// The host holds this seat's release journal in the page's storage (`journal=1`, which the
    /// worker adds once it opened it).
    journal: bool,
}

struct Args {
    servers: Vec<String>,
    engines: Vec<Engine>,
    transport: Transport,
    chain: Option<ChainArgs>,
}

fn b58_32(what: &str, v: &str) -> Result<[u8; 32], String> {
    base58_decode(v).and_then(|b| b.try_into().ok()).ok_or_else(|| format!("{what}= is not a base58 32-byte key"))
}

fn parse_args(text: &str) -> Result<Args, String> {
    let mut a = Args { servers: Vec::new(), engines: Vec::new(), transport: Transport::WebTransport, chain: None };
    let (mut rpc, mut program, mut genesis, mut owner) = (Vec::new(), None, None, None);
    let mut fees = BrowserFeeArgs::default();
    let (mut poll_ms, mut journal) = (500, false);
    let num = |k: &str, v: &str| v.parse::<u64>().map_err(|_| format!("{k}= is not a number"));
    for line in text.lines().map(str::trim).filter(|l| !l.is_empty()) {
        match line.split_once('=') {
            Some(("server", v)) => a.servers.push(v.to_string()),
            Some(("engine", "asymmetric")) => a.engines.push(Engine::Asymmetric),
            Some(("engine", "authenticated")) => a.engines.push(Engine::Authenticated),
            Some(("transport", "webtransport")) => a.transport = Transport::WebTransport,
            Some(("transport", "wss")) => a.transport = Transport::Wss,
            Some(("transport", "relay")) => a.transport = Transport::Relay,
            Some(("rpc", v)) => rpc.push(v.to_string()),
            Some(("program", v)) => program = Some(b58_32("program", v)?),
            Some(("genesis", v)) => genesis = Some(b58_32("genesis", v)?),
            Some(("owner", v)) => owner = Some(b58_32("owner", v)?),
            Some(("min_seat_fee", v)) => fees.min_seat_fee = num("min_seat_fee", v)?,
            Some(("min_seat_fee_checked", v)) => fees.min_seat_fee_checked = num("min_seat_fee_checked", v)?,
            Some(("min_seat_fee_checked_aes128", v)) => fees.min_seat_fee_checked_aes128 = Some(num("min_seat_fee_checked_aes128", v)?),
            Some(("min_seat_fee_per_kb", v)) => fees.min_seat_fee_per_kb = num("min_seat_fee_per_kb", v)?,
            Some(("min_seat_fee_per_request", v)) => fees.min_seat_fee_per_request = Some(num("min_seat_fee_per_request", v)?),
            Some(("min_seat_fee_per_response_record", v)) => {
                fees.min_seat_fee_per_response_record = Some(num("min_seat_fee_per_response_record", v)?)
            }
            Some(("min_seat_fee_per_response_record_aes128", v)) => {
                fees.min_seat_fee_per_response_record_aes128 = Some(num("min_seat_fee_per_response_record_aes128", v)?)
            }
            Some(("min_seat_fee_per_response_kb", v)) => fees.min_seat_fee_per_response_kb = Some(num("min_seat_fee_per_response_kb", v)?),
            Some(("min_seat_fee_per_response_kb_aes128", v)) => {
                fees.min_seat_fee_per_response_kb_aes128 = Some(num("min_seat_fee_per_response_kb_aes128", v)?)
            }
            Some(("poll_ms", v)) => poll_ms = num("poll_ms", v)?,
            Some(("journal", "1")) => journal = true,
            _ => return Err(format!("unknown argument {line:?}")),
        }
    }
    if a.engines.is_empty() {
        a.engines = vec![Engine::Asymmetric, Engine::Authenticated];
    }
    if !rpc.is_empty() {
        a.chain = Some(ChainArgs {
            rpc,
            program: program.ok_or("a chain-ordered seat needs program=")?,
            genesis,
            owner,
            fees,
            poll: Duration::from_millis(poll_ms),
            journal,
        });
    } else if program.is_some() || owner.is_some() || genesis.is_some() {
        return Err("program=, owner= and genesis= are for a chain-ordered seat: name its rpc= endpoints".into());
    }
    Ok(a)
}

/// Posts the seat's release through the page: the `Release` instruction's data
/// (`pqtlsn_sol_wire::ix::release`: tag, masked secret, token; 65 bytes) for the request account,
/// which the page puts in a transaction (`[payer s w, request w, seat]`, the seat being the account
/// the page created), signs with the user's wallet and sends. It returns once the page has it;
/// what decides whether the release landed is the request account, which
/// `pqtlsn_sol_seat::chain::post_until_seen` reads from the user's endpoints, handing the page the
/// same release again until it shows (the page sends a repeat only once the earlier transaction
/// has failed or expired). It keeps the request it released for, which the report names (the
/// session's context is a hash and names none).
#[derive(Default)]
struct HostReleaser {
    released: Mutex<Option<[u8; 32]>>,
}

impl Releaser for HostReleaser {
    fn release(&self, request: &[u8; 32], masked: &[u8; 32], token: &[u8; 32]) -> MpcResult<()> {
        let data = pqtlsn_sol_wire::ix::release(masked, token);
        *self.released.lock().unwrap_or_else(std::sync::PoisonError::into_inner) = Some(*request);
        pqtlsn_host::release(request, &data);
        Ok(())
    }
}

/// This instance's keys, made once.
struct Keys {
    identity: Arc<mldsa::SigningKey>,
    release_key: Arc<JortsSeat>,
    report: String,
}

static KEYS: Mutex<Option<Arc<Keys>>> = Mutex::new(None);

/// The digest that seeds this instance's seat account's address, from its [`seat_create_seat`].
static CREATED: Mutex<Option<[u8; 32]>> = Mutex::new(None);

fn keys() -> Arc<Keys> {
    let mut held = KEYS.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    if let Some(k) = held.as_ref() {
        return k.clone();
    }
    let t = Instant::now();
    let mldsa_key = mldsa::SigningKey::generate(&mut Prg::from_os());
    let mldsa_ms = ms(t.elapsed());
    let t = Instant::now();
    let mut seed = pqtlsn_crypto::rng::os_seed();
    let jorts_key = jorts_key_from_seed(&seed, TAB_HEIGHT);
    seed.zeroize();
    let jorts_ms = ms(t.elapsed());
    let release_key = Arc::new(JortsSeat::new(jorts_key, None).expect("no journal: nothing to open"));
    let identity = Arc::new(mldsa_key);
    let key_sha3 = hex(&sha3_256(&Identity::public_key(&*identity)));
    let jorts_pk = hex(&release_key.public_key());
    let report = format!(
        "{{\"event\":\"keys\",\"mldsa87_sha3\":\"{key_sha3}\",\"mldsa87_keygen_ms\":{mldsa_ms:.1},\"jorts_pk\":\"{jorts_pk}\",\"jorts_height\":{TAB_HEIGHT},\"jorts_keygen_ms\":{jorts_ms:.1}}}"
    );
    pqtlsn_host::log_line(&report);
    let k = Arc::new(Keys { identity, release_key, report });
    *held = Some(k.clone());
    k
}

/// The chain this seat reads, from the user's endpoints, for the seat account this instance
/// created; its endorsements signed by `release_key`.
fn chain_seat(c: &ChainArgs, release_key: Arc<JortsSeat>, releaser: Arc<HostReleaser>) -> MpcResult<ChainSeat> {
    let owner = c.owner.ok_or(MpcError::Refused("a chain-ordered seat needs owner= (the Solana key that owns its seat account)"))?;
    if !c.journal {
        return Err(MpcError::Refused(
            "a chain-ordered seat keeps each session's release token in the page's storage before it endorses, and this page holds no such journal: it serves no chain-ordered session",
        ));
    }
    let digest = CREATED
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .ok_or(MpcError::Refused("a chain-ordered seat serves the seat account this instance made: call seat_create_seat first"))?;
    let address = pqtlsn_sol_seat::soltx::find_program_address(&[pqtlsn_sol_wire::account::SEAT_SEED, &digest], &c.program)
        .ok_or(MpcError::Refused("no seat address for this digest"))?
        .0;
    let view = view_of(c)?;
    let (endpoints, genesis) = (c.rpc.len(), view.cluster.genesis);
    pqtlsn_host::log_line(&format!(
        "{{\"event\":\"chain\",\"program\":\"{}\",\"genesis\":\"{}\",\"owner\":\"{}\",\"seat\":\"{}\",\"endpoints\":{}}}",
        base58(&c.program),
        base58(&genesis),
        base58(&owner),
        base58(&address),
        endpoints
    ));
    Ok(ChainSeat {
        kind: SeatKind::Browser,
        view: Arc::new(view),
        poll: c.poll,
        releaser,
        journal: Some(Arc::new(HostJournal { program: c.program, seat: address, kept: Mutex::new(Vec::new()) })),
        address,
        owner,
        // Free (0-DREGG) tab seats keep all floors at 0; priced tab seats scale per-request,
        // per-response-record, and per-response-KiB terms proportionally from `Floors::SEAT`
        // across both cipher suites so large batch/response `Open` jobs are never underpriced.
        fees: browser_floors(&c.fees),
        release_key,
        prover_accounts: None,
        sessions: Sessions::default(),
    })
}

/// The chain the arguments `c` name: the user's endpoints, read at `finalized` (`ChainView`; the
/// commitment given here is a sender's, and this view sends nothing), at the genesis given or the
/// one they agree on.
fn view_of(c: &ChainArgs) -> MpcResult<RpcChain> {
    let endpoints: Vec<&str> = c.rpc.iter().map(String::as_str).collect();
    let genesis = match c.genesis {
        Some(g) => g,
        None => RpcChain::genesis_hash(&endpoints)?,
    };
    RpcChain::new(Cluster { program_id: c.program, genesis }, &endpoints, Commitment::Finalized)
}

/// This seat's release journal, kept by the host in the page's storage (`journal_append`, flushed
/// before it returns): a line per endorsed session, written before the endorsement is signed.
struct HostJournal {
    program: [u8; 32],
    seat: [u8; 32],
    kept: Mutex<Vec<Journaled>>,
}

impl Journal for HostJournal {
    fn record(&self, j: &Journaled) -> MpcResult<()> {
        if j.endorsement.seat != self.seat || j.endorsement.program_id != self.program {
            return Err(MpcError::Protocol("a release journal keeps its own seat's endorsements"));
        }
        if !pqtlsn_host::journal_line(&j.line()) {
            return Err(MpcError::Refused("the page could not write this seat's release journal to its storage: nothing is endorsed"));
        }
        self.kept.lock().unwrap_or_else(std::sync::PoisonError::into_inner).push(*j);
        Ok(())
    }

    fn entries(&self) -> Vec<Journaled> {
        self.kept.lock().unwrap_or_else(std::sync::PoisonError::into_inner).clone()
    }
}

/// An earlier tab's journal, read from the page's storage: what [`recover`] releases.
struct ReadJournal(Vec<Journaled>);

impl Journal for ReadJournal {
    fn record(&self, _: &Journaled) -> MpcResult<()> {
        Err(MpcError::Protocol("an earlier tab's journal is only read"))
    }

    fn entries(&self) -> Vec<Journaled> {
        self.0.clone()
    }
}

/// Release what the seat of an earlier tab endorsed, from its journal's text (see the crate docs:
/// `seat_recover`); the report (JSON).
fn recover(args: &str, journal: &str) -> String {
    let fail = |e: &str| format!("{{\"ok\":false,\"error\":{}}}", json_str(e));
    let c = match parse_args(args).map(|a| a.chain) {
        Ok(Some(c)) => c,
        Ok(None) => return fail("recovery reads the chain: name its rpc= endpoints"),
        Err(e) => return fail(&e),
    };
    let Some((seat, entries)) = pqtlsn_sol_seat::release_key::parse_journal(journal, &c.program) else {
        return fail("the release journal does not read");
    };
    let view = match view_of(&c) {
        Ok(v) => v,
        Err(e) => return fail(&format!("chain: {e}")),
    };
    let journal = ReadJournal(entries);
    let owed = match pqtlsn_sol_seat::chain::pending_releases(&journal, &view) {
        Ok(o) => o,
        Err(e) => return fail(&format!("chain: {e}")),
    };
    let releaser = HostReleaser::default();
    let (mut released, mut failed) = (Vec::new(), Vec::new());
    for p in &owed {
        let request = base58(&p.endorsement.request);
        match pqtlsn_sol_seat::chain::release_pending(p, &view, &releaser, c.poll) {
            Ok(()) => released.push(json_str(&request)),
            Err(e) => failed.push(format!("{{\"request\":{},\"error\":{}}}", json_str(&request), json_str(&e.to_string()))),
        }
    }
    // Nothing more can be owed once nothing is: a session still open before its commit-by slot is.
    let done = pqtlsn_sol_seat::chain::pending_releases(&journal, &view).is_ok_and(|o| o.is_empty());
    format!(
        "{{\"ok\":true,\"seat\":\"{}\",\"owed\":{},\"released\":[{}],\"failed\":[{}],\"done\":{done}}}",
        base58(&seat),
        owed.len(),
        released.join(","),
        failed.join(",")
    )
}

/// Serve one session on `link` with this instance's keys, and return the report (JSON).
fn serve(link: u32, args: &str) -> String {
    let args = match parse_args(args) {
        Ok(a) => a,
        Err(e) => return format!("{{\"ok\":false,\"error\":{}}}", json_str(&e)),
    };
    let k = keys();
    let identity = k.identity.clone();
    let key_sha3 = hex(&sha3_256(&Identity::public_key(&*identity)));
    let jorts_pk = hex(&k.release_key.public_key());
    let releaser = Arc::new(HostReleaser::default());
    let deferred = match args.chain.as_ref().map(|c| chain_seat(c, k.release_key.clone(), releaser.clone())).transpose() {
        Ok(c) => c.map(|c| Arc::new(c) as Arc<dyn pqtlsn_mpc::release::DeferredSeat>),
        Err(e) => return format!("{{\"ok\":false,\"error\":{}}}", json_str(&format!("chain: {e}"))),
    };
    let servers = args.servers.clone();
    let notary = NotaryConfig {
        policy: Box::new(move |name| {
            if !servers.is_empty() && !servers.iter().any(|s| s == name) {
                return None;
            }
            Some(FlightPolicy::web(name.to_string(), pqtlsn_crypto::platform::unix_time().as_secs()))
        }),
        engines: args.engines.clone(),
        identity: identity.clone(),
        // A tab: reached over a carried link, which the notary's table judges the session by
        // (`pqtlsn_wire::table::carried`), with `wasm32`-safe request/response caps so oversized
        // sessions are cleanly refused at hello instead of exhausting the worker's 32-bit linear
        // memory. Its chain rule is a browser seat's (`pqtlsn_sol_wire::policy::seat_serves`).
        limits: browser_limits(deferred, args.transport),
    };
    let started = Instant::now();
    // A prover that stops talking frees the tab at a deadline, as it frees a daemon's thread;
    // `browser_admission` bounds peak session memory to 2 GiB inside the 4 GiB wasm32 worker.
    let admission = browser_admission();
    let served = serve_notary_link_admitted(Box::new(HostLink(link)), &notary, Deadlines::default(), &admission, |p| {
        pqtlsn_host::log_line(&format!(
            "{{\"event\":\"phase\",\"name\":\"{}\",\"wall_ms\":{:.1},\"sent_bytes\":{},\"messages\":{},\"rounds\":{},\"wait_ms\":{:.1}}}",
            p.name,
            ms(p.wall),
            p.traffic.bytes,
            p.traffic.messages,
            p.traffic.rounds,
            p.traffic.wait_ns as f64 / 1e6,
        ));
    });
    let session_ms = ms(started.elapsed());
    let mut out = format!("{{\"mldsa87_sha3\":\"{key_sha3}\",\"jorts_pk\":\"{jorts_pk}\",\"session_ms\":{session_ms:.1}");
    match served {
        Err(e) => {
            let _ = write!(out, ",\"ok\":false,\"error\":{}}}", json_str(&e.to_string()));
        }
        Ok(report) => {
            let _ = write!(out, ",\"ok\":true,\"engine\":{}", json_str(&format!("{:?}", report.cfg.engine)));
            if let Some(request) = *releaser.released.lock().unwrap_or_else(std::sync::PoisonError::into_inner) {
                let _ = write!(out, ",\"request\":\"{}\"", base58(&request));
            }
            match report.signed {
                None => out.push_str(",\"signed\":false}"),
                Some(m) => {
                    // The Jorts key endorses only a chain-ordered session's statement
                    // (`pqtlsn_sol_seat::release_key`); a relayed session releases over the link.
                    let _ = write!(
                        out,
                        ",\"signed\":true,\"statement_digest\":\"{}\",\"jorts_used\":{}}}",
                        pqtlsn_mpc::quorum::statement_digest(&m).map(|d| hex(&d)).unwrap_or_default(),
                        report.cfg.release == Release::Deferred,
                    );
                }
            }
        }
    }
    out
}

static REPORT: Mutex<Vec<u8>> = Mutex::new(Vec::new());

fn set_report(report: String) -> usize {
    let mut r = REPORT.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    *r = report.into_bytes();
    r.len()
}

/// Make this instance's keys (once) and report their public halves (JSON, at [`seat_report`]).
#[no_mangle]
pub extern "C" fn seat_keygen() -> usize {
    set_report(keys().report.clone())
}

/// A buffer of `len` bytes for the worker to write into; give it back with [`seat_free`].
#[no_mangle]
pub extern "C" fn seat_alloc(len: usize) -> *mut u8 {
    let mut v = std::mem::ManuallyDrop::new(vec![0u8; len]);
    v.as_mut_ptr()
}

/// The `CreateSeat` data but its bump, and the address digest, for this instance's Jorts key and
/// ML-DSA-87 link key (see the crate docs).
///
/// # Safety
/// `owner` and `genesis` each point at 32 readable bytes.
#[no_mangle]
pub unsafe extern "C" fn seat_create_seat(owner: *const u8, genesis: *const u8, expiry_slot: u64) -> usize {
    use pqtlsn_sol_wire::account::seat;
    let owner: [u8; 32] = std::slice::from_raw_parts(owner, 32).try_into().expect("32 bytes");
    let genesis = std::slice::from_raw_parts(genesis, 32);
    let genesis: [u8; 32] = genesis.try_into().expect("32 bytes");
    let pk = keys().release_key.public_key();
    // The seat account names this instance's link key, the key its hello presents: the prover
    // of a request naming the seat runs with no other.
    let link_key = seat::link_key_hash(&pqtlsn_crypto::keccak::Keccak256, &Identity::public_key(&*keys().identity));
    let mut data = Vec::with_capacity(1 + seat::CREATE_LEN);
    data.push(pqtlsn_sol_wire::ix::CREATE_SEAT);
    data.extend_from_slice(&seat::created(&genesis, &pk, TAB_HEIGHT as u8, expiry_slot, &link_key));
    let digest = seat::digest(&pqtlsn_crypto::keccak::Keccak256, &owner, &data[1..]).expect("CREATE_LEN bytes");
    *CREATED.lock().unwrap_or_else(std::sync::PoisonError::into_inner) = Some(digest);
    set_report(format!("{{\"data\":\"{}\",\"digest\":\"{}\"}}", hex(&data), hex(&digest)))
}

/// Free a buffer from [`seat_alloc`].
///
/// # Safety
/// `ptr` and `len` are those of one earlier [`seat_alloc`], not freed before.
#[no_mangle]
pub unsafe extern "C" fn seat_free(ptr: *mut u8, len: usize) {
    drop(Vec::from_raw_parts(ptr, len, len));
}

/// Serve one session on link `link` with the arguments at `args_ptr` (see the crate docs); the
/// length of the report at [`seat_report`].
///
/// # Safety
/// `args_ptr` and `args_len` are a live [`seat_alloc`] buffer (or `args_len` is 0).
#[no_mangle]
pub unsafe extern "C" fn seat_serve(link: u32, args_ptr: *const u8, args_len: usize) -> usize {
    let args = if args_len == 0 { &[][..] } else { std::slice::from_raw_parts(args_ptr, args_len) };
    set_report(match std::str::from_utf8(args) {
        Ok(a) => serve(link, a),
        Err(_) => "{\"ok\":false,\"error\":\"arguments are not UTF-8\"}".to_string(),
    })
}

/// Release what an earlier tab's seat endorsed (see the crate docs); the length of the report at
/// [`seat_report`].
///
/// # Safety
/// `args_ptr`/`args_len` and `journal_ptr`/`journal_len` are live [`seat_alloc`] buffers (or the
/// length is 0).
#[no_mangle]
pub unsafe extern "C" fn seat_recover(args_ptr: *const u8, args_len: usize, journal_ptr: *const u8, journal_len: usize) -> usize {
    let read = |p: *const u8, n: usize| if n == 0 { &[][..] } else { std::slice::from_raw_parts(p, n) };
    set_report(match (std::str::from_utf8(read(args_ptr, args_len)), std::str::from_utf8(read(journal_ptr, journal_len))) {
        (Ok(a), Ok(j)) => recover(a, j),
        _ => "{\"ok\":false,\"error\":\"arguments or journal are not UTF-8\"}".to_string(),
    })
}

/// The report of the last [`seat_serve`] or [`seat_recover`].
#[no_mangle]
pub extern "C" fn seat_report() -> *const u8 {
    REPORT.lock().unwrap_or_else(std::sync::PoisonError::into_inner).as_ptr()
}
