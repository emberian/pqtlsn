//! A seat this machine runs (`pqtlsn-sol seat run`): its keys directory, its releases posted and
//! what it is owed settled, both in this process through the profile's chain ([`crate::net::Chain`]).
//!
//! The keys directory of seat `<name>` of profile `<profile>` is
//! `$PQTLSN_SOL_HOME/<profile>/seat-<name>/`:
//!
//! - `link.seed`: the ML-DSA-87 key provers run their sessions with (its Keccak-256 is the seat
//!   account's `LINK_KEY`, its SHA3-256 the pin a receipt is checked against);
//! - `release.seed`: the Jorts Everyday80 key the seat account pins, which signs releases, with its
//!   leaf journal beside it (`jorts-<key>.journal`, `pqtlsn_sol_seat::release_key::JortsSeat`);
//! - `signer.journal`: the statements a `seat signer` signed;
//! - during a rotation, `release.next.seed` and `release.next.expiry`; after it, the retired key
//!   as `release.<epoch>.seed`.

use crate::net::Chain;
use crate::profile::{self, Res};
use pqtlsn_mpc::error::{MpcError, Result as MpcResult};
use pqtlsn_sol_seat::chain::{base58, Releaser};
use pqtlsn_sol_seat::release_key::{jorts_key_from_seed, JortsSeat};
use pqtlsn_sol_seat::soltx::{Address, Keypair};
use pqtlsn_sol_wire::account::request as rq;
use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

pub const LINK_SEED: &str = "link.seed";
pub const RELEASE_SEED: &str = "release.seed";
pub const NEXT_RELEASE_SEED: &str = "release.next.seed";
pub const NEXT_RELEASE_EXPIRY: &str = "release.next.expiry";
pub const SIGNER_JOURNAL: &str = "signer.journal";

/// Where the log lines of a running seat go (`pqtlsn_cli::daemon::Log`).
pub type Log = pqtlsn_cli::daemon::Log;

/// The keys directory `seat create` makes for seat `name` of profile `profile`.
#[must_use]
pub fn keys_dir(profile: &str, name: &str) -> PathBuf {
    profile::home().join(profile).join(format!("seat-{name}"))
}

/// A seat's keys, read from its directory.
pub struct Keys {
    pub dir: PathBuf,
    /// The link key's seed (ML-DSA-87).
    pub link: [u8; 32],
    /// The release key's seed (Jorts Everyday80).
    pub release: [u8; 32],
}

impl Keys {
    /// The seeds in `dir` (`~/` expanded); each must be owner-only.
    pub fn read(dir: &Path) -> Res<Self> {
        let dir = profile::expand(dir);
        Ok(Self { link: crate::keys::seed(&dir.join(LINK_SEED))?, release: crate::keys::seed(&dir.join(RELEASE_SEED))?, dir })
    }

    /// The link key (in this process).
    #[must_use]
    pub fn link_key(&self) -> pqtlsn_crypto::mldsa::SigningKey {
        pqtlsn_crypto::mldsa::SigningKey::from_seed(&self.link)
    }

    /// The release key's public key (`pk_seed || pk_root`), without opening its journal.
    #[must_use]
    pub fn release_public(&self) -> [u8; 40] {
        jorts_key_from_seed(&self.release).public_key()
    }

    /// The release key with its journal, held by this process until it is dropped. A journal
    /// another process holds (a running `seat run` or `seat signer`) is an error naming it.
    pub fn release_key(&self) -> Res<JortsSeat> {
        let seed = self.dir.join(RELEASE_SEED);
        JortsSeat::beside(&self.release, &seed).map_err(|e| {
            if e.kind() == std::io::ErrorKind::WouldBlock {
                format!(
                    "{}: the release key's journal is held by another process (stop `seat run` or `seat signer` of this seat first)",
                    self.dir.display()
                )
            } else {
                format!("{}: the release key's journal: {e}", self.dir.display())
            }
        })
    }

    /// `(link key, Keccak-256 of it, SHA3-256 of it)`: what the seat account names, and the pin.
    #[must_use]
    pub fn link_forms(&self) -> (Vec<u8>, [u8; 32], [u8; 32]) {
        link_forms(&self.link_key().public_key())
    }
}

/// `(key, Keccak-256, SHA3-256)` of an ML-DSA-87 link key.
#[must_use]
pub fn link_forms(link: &[u8]) -> (Vec<u8>, [u8; 32], [u8; 32]) {
    (link.to_vec(), pqtlsn_sol_seat::chain::link_key_hash(link), pqtlsn_crypto::keccak::sha3_256(link))
}

/// Pairs of a prover key's SHA3-256 and the Solana address it claims with (`ChainSeat`'s
/// `prover_accounts`).
pub type ProverAccounts = Vec<([u8; 32], [u8; 32])>;

/// Work beside the daemon, handed its log (`pqtlsn_cli::daemon::Hooks::background`).
pub type Work = Box<dyn FnOnce(Log) + Send>;

/// A seat entry's `prover_accounts` as `ChainSeat` takes it; `None` when it lists none.
pub fn prover_accounts(name: &str, s: &profile::Seat) -> Res<Option<ProverAccounts>> {
    if s.prover_accounts.is_empty() {
        return Ok(None);
    }
    s.prover_accounts
        .iter()
        .map(|(k, a)| {
            let key = pqtlsn_crypto::parse_hex_array::<32>(k.trim()).ok_or_else(|| {
                format!("seats.{name}.prover_accounts: {k} is not a prover key's SHA3-256 (64 hex digits, the pin `prover run` prints)")
            })?;
            Ok((key, crate::net::addr(&format!("seats.{name}.prover_accounts.{k}"), a)?))
        })
        .collect::<Res<Vec<_>>>()
        .map(Some)
}

/// One structured log line (`pqtlsn_mpc::daemon::log_line`) with string fields.
pub fn say(log: &Log, ev: &str, fields: &[(&str, String)]) {
    let f: Vec<(&str, pqtlsn_mpc::daemon::LogValue)> = fields.iter().map(|(k, v)| (*k, v.clone().into())).collect();
    log(&pqtlsn_mpc::daemon::log_line(ev, &f));
}

/// The seat's releases, posted from this process through the profile's chain, paid by `payer`.
/// The first post of a request's release carries the request's first `Open` when the cluster takes
/// the pair in one transaction (`Ix::release_and_open`); a repost, or a pair the cluster refuses, is
/// the release alone. `pqtlsn_sol_seat::chain::post_until_seen` decides by the request account
/// whether it landed.
pub struct TxReleaser {
    pub chain: Arc<Chain>,
    pub payer: Arc<Keypair>,
    pub mint: Address,
    pub builder: Address,
    pub seat: Address,
    pub log: Log,
    sent_with_open: Mutex<HashSet<Address>>,
}

impl TxReleaser {
    #[must_use]
    pub fn new(chain: Arc<Chain>, payer: Arc<Keypair>, mint: Address, builder: Address, seat: Address, log: Log) -> Self {
        Self { chain, payer, mint, builder, seat, log, sent_with_open: Mutex::new(HashSet::new()) }
    }
}

impl Releaser for TxReleaser {
    fn release(&self, request: &[u8; 32], masked: &[u8; 32], sig: &[u8]) -> MpcResult<()> {
        let sig: &[u8; pqtlsn_sol_wire::jorts::SIG_LEN] = sig.try_into().map_err(|_| MpcError::Malformed("release signature"))?;
        let ix = crate::Ix::new(self.chain.base_program(), self.mint, self.builder);
        let payer = self.payer.address();
        let first = self.sent_with_open.lock().map(|mut s| s.insert(*request)).unwrap_or(false);
        if first {
            let pair = self.chain.account(request).ok().flatten().and_then(|a| ix.release_and_open(payer, *request, self.seat, masked, sig, &a.data));
            if let Some(both) = pair {
                match self.chain.send("release+open", &both, &[&self.payer]) {
                    Ok(l) => {
                        say(&self.log, "release_posted", &[("request", base58(request)), ("tx", l.line()), ("signature", base58(&l.signature))]);
                        return Ok(());
                    }
                    Err(e) => say(&self.log, "release_open_refused", &[("request", base58(request)), ("error", e)]),
                }
            }
        }
        match self.chain.send("release", &[ix.release(payer, *request, self.seat, masked, sig)], &[&self.payer]) {
            Ok(l) => {
                say(&self.log, "release_posted", &[("request", base58(request)), ("tx", l.line()), ("signature", base58(&l.signature))]);
                Ok(())
            }
            Err(e) => {
                say(&self.log, "release_failed", &[("request", base58(request)), ("error", e)]);
                Err(MpcError::Protocol("posting the release (the seat's log names the cause)"))
            }
        }
    }
}

/// How often the settler looks at the seat's requests.
pub const SETTLE_EVERY: Duration = Duration::from_secs(60);

/// The requests that name `seat` and are not settled, read through `chain`.
pub fn unsettled_requests(chain: &Chain, seat: &Address) -> Res<Vec<(Address, Vec<u8>)>> {
    let filters = serde_json::json!([
        {"memcmp": {"offset": 0, "bytes": base58(&rq::MAGIC)}},
        {"memcmp": {"offset": rq::SEAT, "bytes": base58(seat)}},
        {"memcmp": {"offset": rq::SETTLED, "bytes": base58(&[0])}},
    ]);
    chain.program_accounts(&chain.base_program(), filters)
}

/// The seat's settler, for the life of `seat run`: every [`SETTLE_EVERY`] it reads the requests
/// that name this seat and are not settled, and settles each one that owes the seat its fee once
/// the program takes the settlement (`crate::finish::chore` for the seat), paid by `payer`. One
/// line per settlement, or per failure with its cause.
pub fn settle_loop(ctx: &crate::ctx::Ctx, seat: &Address, payer: &Keypair, log: &Log) -> ! {
    use crate::finish::{chore, Chore, Role};
    // The seat's own role ignores whose key reads it; the payer stands in.
    let me = payer.address();
    // Its progress notes go to stderr with the log; the outcome is the log line.
    let quiet = crate::out::Out::new(true);
    loop {
        let round = ctx.chain.slot().and_then(|slot| unsettled_requests(&ctx.chain, seat).map(|r| (slot, r)));
        match round {
            Err(e) => say(log, "settle_unread", &[("error", e)]),
            Ok((slot, requests)) => {
                for (req, d) in requests {
                    if chore(Role::Seat, &me, Some(&d), slot, false) != Chore::Settle {
                        continue;
                    }
                    match crate::finish::settle_as(ctx, payer, &req, false, &quiet) {
                        Ok(l) => say(
                            log,
                            "settled",
                            &[("request", base58(&req)), ("tx", l.iter().map(crate::net::Landed::line).collect::<Vec<_>>().join("; "))],
                        ),
                        Err(e) => say(log, "settle_failed", &[("request", base58(&req)), ("error", e)]),
                    }
                }
            }
        }
        std::thread::sleep(SETTLE_EVERY);
    }
}
