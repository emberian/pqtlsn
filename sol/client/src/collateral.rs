//! Posting Intel's collateral to the program, and keeping it posted: what `seat attest collateral
//! post` and `keep` send, and what an attested seat's supervisor runs for its own platform with
//! nobody at the keyboard ([`Upkeep`]).
//!
//! Every byte posted is Intel-signed and checked by the program, and a held document is replaced
//! only by a newer one, so whoever posts needs nobody's permission and the transport it fetched
//! from is not trusted: a TD that fetches Intel's collateral over the host's network (with the web
//! roots `ureq` carries, never the roots its chain view pins) gains nothing a host could forge,
//! and a host that blocks the fetch only delays it, as it can delay the RPC.

use crate::attest;
use crate::net::Chain;
use crate::out::{b58, Out};
use crate::pcs::{self, CaType, TcbSet};
use crate::profile::Res;
use crate::seat_host::{say, Log};
use pqtlsn_attest::host::CollateralV3;
use pqtlsn_sol_seat::soltx::{Address, Keypair};
use pqtlsn_sol_wire::attest as wa;
use serde_json::json;
use std::time::Duration;

/// Send one collateral item: one transaction, or a buffer's writes and then its post, sent again
/// until the buffer is gone (each post runs part of the software P-256 verification). A buffer an
/// earlier run left is resumed: written whole again (a write only overwrites its own bytes) while
/// its verification has not begun, posted on from where it stands once it has.
pub fn send_item(chain: &Chain, payer: &Keypair, it: &attest::Item, out: &Out) -> Res<()> {
    match &it.tx {
        attest::Tx::One(ixs) => {
            out.note(chain.send(it.label, ixs, &[payer])?.line());
            Ok(())
        }
        attest::Tx::Buffered { buffer, writes, post } => {
            use wa::buffer as bf;
            let begun = chain.account(buffer)?.is_some_and(|a| a.data.get(bf::LADDER..bf::BODY).is_some_and(|l| l.iter().any(|&b| b != 0)));
            if !begun {
                for w in writes {
                    out.note(chain.send(&format!("{} (buffer write)", it.label), w, &[payer])?.line());
                }
            }
            let mut n = 0;
            while chain.account(buffer)?.is_some() {
                n += 1;
                if n > attest::MAX_BUFFERED_POSTS {
                    return Err(format!("{}: the buffer {} is still open after {} posts", it.label, b58(buffer), n - 1));
                }
                out.note(chain.send(&format!("{} (verify {n})", it.label), post, &[payer])?.line());
            }
            Ok(())
        }
    }
}

/// Post what the program lacks of `c` ([`attest::post_plan`] at `refresh_age_s`: 0 for every newer
/// document, a keeper's [`attest::REFRESH_AGE_S`]); every item is checked here first as the program
/// will check it. Returns how many items were sent.
#[allow(clippy::too_many_arguments)]
pub fn post_collateral(
    chain: &Chain,
    program: &Address,
    payer: &Keypair,
    c: &CollateralV3,
    root: &[u8; 64],
    now: i64,
    refresh_age_s: i64,
    out: &Out,
) -> Res<usize> {
    let ca = pcs::pck_ca(c)?;
    pqtlsn_attest::host::hold(c, &ca, now, root).map_err(|e| format!("collateral refused before posting: {e:?}"))?;
    // A held account that cannot be read is an error, never taken for one the program lacks.
    let unread = std::cell::RefCell::new(None);
    let held = |a: &Address| match chain.account(a) {
        Ok(acc) => acc.filter(|acc| acc.owner == *program).map(|acc| acc.data),
        Err(e) => {
            unread.borrow_mut().get_or_insert(format!("reading the held collateral {}: {e}", b58(a)));
            None
        }
    };
    let planned = attest::post_plan(program, &payer.address(), c, root, now, refresh_age_s, held).map_err(|e| format!("{e:?}"));
    if let Some(e) = unread.into_inner() {
        return Err(e);
    }
    let (items, skipped) = planned?;
    for (label, why) in &skipped {
        out.line(format!("{label:<34} skipped: {why}"));
    }
    // This payer's buffers of documents no longer to be posted (older collateral, a verification
    // the program refused): closed, their rent back. The plan's own are resumed by `send_item`.
    let current: Vec<Address> =
        items.iter().filter_map(|it| if let attest::Tx::Buffered { buffer, .. } = &it.tx { Some(*buffer) } else { None }).collect();
    let me = payer.address();
    let filters = json!([
        {"memcmp": {"offset": 0, "bytes": pqtlsn_sol_seat::chain::base58(&wa::buffer::MAGIC)}},
        {"memcmp": {"offset": wa::buffer::POSTER, "bytes": b58(&me)}},
    ]);
    for (stale, _) in chain.program_accounts(program, filters)?.into_iter().filter(|(b, _)| !current.contains(b)) {
        out.note(chain.send("collateral buffer close", &[attest::buffer_close(program, &me, &stale)], &[payer])?.line());
        out.line(format!("{:<34} closed (a buffer no longer posted)", b58(&stale)));
    }
    let mut failed = Vec::new();
    for it in &items {
        match send_item(chain, payer, it, out) {
            Ok(()) => out.line(format!("{:<34} posted", it.label)),
            Err(e) => {
                out.line(format!("{:<34} failed: {e}", it.label));
                failed.push(it.label);
            }
        }
    }
    if !failed.is_empty() {
        return Err(format!("not posted: {}", failed.join(", ")));
    }
    Ok(items.len())
}

/// The longest interval `keep` takes: a document is posted once the chain's copy is
/// [`attest::REFRESH_AGE_S`] old, at the first round after, and a registration is refused against
/// collateral issued more than `pqtlsn_attest::MAX_COLLATERAL_AGE_S` (7 days) before, so rounds
/// at most the four days between the two apart keep it posted.
pub const KEEP_MAX_EVERY_S: u64 = (pqtlsn_attest::MAX_COLLATERAL_AGE_S - attest::REFRESH_AGE_S) as u64;
/// `keep`'s default interval: twice a day. A round that posts nothing costs no transaction (one
/// fetch from Intel and the held accounts read), so a revocation reaches the chain within half a day.
pub const KEEP_EVERY_S: u64 = 43_200;
const _: () = assert!(KEEP_MAX_EVERY_S == 345_600 && KEEP_EVERY_S < KEEP_MAX_EVERY_S);

/// The first wait after a round that could not fetch or post, doubling to [`RETRY_MAX`].
pub const RETRY_FIRST: Duration = Duration::from_secs(60);
/// The longest wait between two tries while fetching or posting fails.
pub const RETRY_MAX: Duration = Duration::from_secs(3600);

/// The wait before the next try after `failures` rounds in a row that failed (at least 1).
#[must_use]
pub fn retry_after(failures: u32) -> Duration {
    RETRY_FIRST.saturating_mul(1 << failures.saturating_sub(1).min(16)).min(RETRY_MAX)
}

/// How a platform's collateral is fetched at a Unix time: Intel's PCS ([`Upkeep::intel`]), or a
/// test's stand-in.
pub type Fetch = Box<dyn FnMut(&[u8; 6], CaType, i64) -> Res<CollateralV3> + Send>;

/// What one round of [`Upkeep`] did.
#[derive(Debug, PartialEq, Eq)]
pub enum Round {
    /// No platform known yet (no identity has printed its quote).
    NoPlatform,
    /// Fetched; `0` documents were due.
    Posted(usize),
    /// Intel's collateral could not be fetched, or posting it failed: tried again after the wait.
    Failed(String),
}

/// A platform's collateral kept posted by an attested seat's supervisor, for one deployment (its
/// program, paid by the host's fee payer): every [`KEEP_EVERY_S`] Intel's collateral is fetched and
/// what is due posted ([`attest::post_plan`] at [`attest::REFRESH_AGE_S`]: a document once the
/// chain's copy is three days old, at once when Intel's says something new); a round that fails is
/// tried again after [`retry_after`] (one minute doubling to an hour), each failure logged as
/// `collateral_unfetched` with the day registrations would start to be refused.
pub struct Upkeep {
    platform: Option<([u8; 6], CaType)>,
    root: [u8; 64],
    fetch: Fetch,
    failures: u32,
    /// The Unix time of the next round.
    next: i64,
}

impl Upkeep {
    /// An upkeep of collateral under `root`, fetched by `fetch`; its first round is due at once.
    #[must_use]
    pub fn new(root: [u8; 64], fetch: Fetch) -> Self {
        Self { platform: None, root, fetch, failures: 0, next: i64::MIN }
    }

    /// Intel's collateral from Intel's PCS ([`pcs::fetch`], the `early` evaluation set), under
    /// Intel's root.
    #[must_use]
    pub fn intel() -> Self {
        Self::new(pqtlsn_attest::INTEL_SGX_ROOT_CA_KEY, Box::new(|fmspc, ca, now| pcs::fetch(fmspc, ca, TcbSet::default(), now)))
    }

    /// The platform of a full `quote` (its PCK certificate's FMSPC and CA), kept from now on;
    /// `Some` when it is new (the first quote, or a platform other than the one kept).
    pub fn learn(&mut self, quote: &[u8]) -> Option<([u8; 6], CaType)> {
        let p = pcs::platform(quote, &self.root).ok()?;
        if self.platform == Some(p) {
            return None;
        }
        self.platform = Some(p);
        self.next = i64::MIN;
        Some(p)
    }

    #[must_use]
    pub const fn platform(&self) -> Option<([u8; 6], CaType)> {
        self.platform
    }

    /// The Unix time of the next round.
    #[must_use]
    pub const fn next(&self) -> i64 {
        self.next
    }

    /// Whether a round is due at Unix time `now`.
    #[must_use]
    pub fn due(&self, now: i64) -> bool {
        self.platform.is_some() && now >= self.next
    }

    /// One round at the chain's Unix time `now`: fetch the platform's collateral, post what is due
    /// to `chain`'s program paid by `payer`, and schedule the next round.
    pub fn round(&mut self, chain: &Chain, payer: &Keypair, now: i64, log: &Log) -> Round {
        let Some((fmspc, ca)) = self.platform else { return Round::NoPlatform };
        let program = chain.base_program();
        let posted = (self.fetch)(&fmspc, ca, now).map_err(|e| ("collateral_unfetched", e)).and_then(|c| {
            let out = Out::captured(std::sync::Arc::new({
                let log = log.clone();
                move |l: &str| say(&log, "collateral_tx", &[("line", l.to_string())])
            }));
            post_collateral(chain, &program, payer, &c, &self.root, now, attest::REFRESH_AGE_S, &out).map_err(|e| ("collateral_refused", e))
        });
        match posted {
            Ok(n) => {
                self.failures = 0;
                self.next = now + KEEP_EVERY_S as i64;
                say(
                    log,
                    "collateral_kept",
                    &[
                        ("fmspc", pqtlsn_crypto::hex(&fmspc)),
                        ("ca", ca.name().into()),
                        ("posted", n.to_string()),
                        ("next_round_unix", self.next.to_string()),
                    ],
                );
                Round::Posted(n)
            }
            Err((ev, e)) => {
                self.failures += 1;
                let wait = retry_after(self.failures);
                self.next = now + wait.as_secs() as i64;
                let refused_from = held_refused_from(chain, &fmspc, ca);
                say(
                    log,
                    ev,
                    &[
                        ("fmspc", pqtlsn_crypto::hex(&fmspc)),
                        ("error", e.clone()),
                        ("failures", self.failures.to_string()),
                        ("retry_in_s", wait.as_secs().to_string()),
                        ("registrations_refused_from_unix", refused_from.map_or_else(|| "unknown".into(), |t| t.to_string())),
                    ],
                );
                Round::Failed(e)
            }
        }
    }
}

/// When the program will start refusing registrations on platform `(fmspc, ca)` by the age of the
/// collateral it holds: the oldest of its TCB info, QE identity and PCK CRL, plus
/// `pqtlsn_attest::MAX_COLLATERAL_AGE_S`. `None` if any is missing or unreadable.
#[must_use]
pub fn held_refused_from(chain: &Chain, fmspc: &[u8; 6], ca: CaType) -> Option<i64> {
    let kind = if ca == CaType::Processor { pqtlsn_attest::collateral::CA_PROCESSOR } else { pqtlsn_attest::collateral::CA_PLATFORM };
    let docs = crate::status::platform_docs(chain, &[(*fmspc, kind)]).ok()?;
    let oldest = docs.iter().filter(|d| d.aged).map(|d| d.issued).collect::<Option<Vec<i64>>>()?.into_iter().min()?;
    Some(oldest + pqtlsn_attest::MAX_COLLATERAL_AGE_S)
}
