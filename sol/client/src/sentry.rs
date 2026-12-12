//! The registry sentry's client (`sol/sentry`, `docs/REGISTRY_SENTRY.md`): its addresses and
//! instructions (`pqtlsn-sol sentry` is `cli::sentry`), the lists an application accepts answers
//! by, and the seats a keeper may ask and the prover it names under them.

use crate::attest::attestation_address;
use crate::ctx::Ctx;
use crate::lockfile::artifact;
use crate::profile::Res;
use crate::{r, w, ws, SYSTEM};
use pqtlsn_registry_sentry::layout::sentry as S;
use pqtlsn_sol_seat::chain::base58;
use pqtlsn_sol_seat::soltx::{Address, Instruction};
use pqtlsn_sol_wire::accept::{Accept, Appraisal, Floors, MAX_LISTED, MAX_SEATS};
use pqtlsn_sol_wire::attest::{self as wa, appraisal as ap, attestation as at};

/// The sentry program's instruction builders, for the sentry program `program`.
#[derive(Clone, Copy, Debug)]
pub struct SentryIx {
    pub program: Address,
}

/// The seats (by address, and by image on a platform, with floors) and the provers an application
/// accepts (`pqtlsn_sol_wire::accept`), owned.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Lists {
    pub seats: Vec<Address>,
    pub images: Vec<[u8; 32]>,
    pub platforms: Vec<[u8; 32]>,
    pub floors: Floors,
    pub provers: Vec<Address>,
}

/// The same lists, flattened as `Accept` borrows them.
pub struct Flat(Vec<u8>, Vec<u8>, Vec<u8>, Floors, Vec<u8>);

impl Flat {
    #[must_use]
    pub fn accept(&self) -> Accept<'_> {
        Accept { seats: &self.0, images: &self.1, platforms: &self.2, floors: self.3, provers: &self.4 }
    }
}

impl Lists {
    /// The lists of `a`.
    #[must_use]
    pub fn of(a: &Accept<'_>) -> Self {
        let v = |l: &[u8]| l.chunks_exact(32).map(|c| c.try_into().expect("32")).collect();
        Self { seats: v(a.seats), images: v(a.images), platforms: v(a.platforms), floors: a.floors, provers: v(a.provers) }
    }

    #[must_use]
    pub fn flat(&self) -> Flat {
        Flat(self.seats.concat(), self.images.concat(), self.platforms.concat(), self.floors, self.provers.concat())
    }

    /// The wire form the applications' instructions carry; refused (in words) as the programs
    /// would refuse it.
    pub fn wire(&self) -> Res<Vec<u8>> {
        let f = self.flat();
        let a = f.accept();
        let n = self.seats.len() + self.images.len() + self.platforms.len() + self.provers.len();
        if n > MAX_LISTED || self.seats.len() > MAX_SEATS {
            return Err(format!(
                "at most {MAX_SEATS} seats and {MAX_LISTED} entries over seats, images, platforms and provers ({} seats, {} images, {} platforms, {} provers given)",
                self.seats.len(),
                self.images.len(),
                self.platforms.len(),
                self.provers.len()
            ));
        }
        if self.images.is_empty() != self.platforms.is_empty() {
            return Err("images and platforms go together: an image is accepted on the platforms listed, and a platform for the images listed".into());
        }
        if !a.valid() {
            return Err("the lists accept no seat (name a seat, or an image and a platform), or name one entry twice".into());
        }
        let mut out = vec![0u8; a.encoded_len()];
        a.write(&mut out).ok_or("the lists do not encode")?;
        Ok(out)
    }
}

/// What a sentry trusts: the server keys and the seats and provers a reading may come from, and
/// how old a reading may be when recorded (`SetTerms`'s data after the tag, `Init`'s after the
/// name).
pub fn terms(max_age_s: u32, keys: &[[u8; 32]], lists: &Lists) -> Res<Vec<u8>> {
    if keys.is_empty() || keys.len() > S::MAX_KEYS {
        return Err(format!("a sentry pins 1 to {} server keys ({} given)", S::MAX_KEYS, keys.len()));
    }
    let mut d = max_age_s.to_le_bytes().to_vec();
    d.push(keys.len() as u8);
    keys.iter().for_each(|k| d.extend(k));
    d.extend(lists.wire()?);
    Ok(d)
}

impl SentryIx {
    fn ix(&self, accounts: Vec<pqtlsn_sol_seat::soltx::AccountMeta>, data: Vec<u8>) -> Instruction {
        Instruction { program: self.program, accounts, data }
    }

    /// The sentry `["sentry", admin]`.
    #[must_use]
    pub fn sentry(&self, admin: &Address) -> Address {
        crate::pda(&[S::SEED, admin], &self.program)
    }

    /// The artifact of (crate, version) under `sentry`.
    #[must_use]
    pub fn artifact(&self, sentry: &Address, krate: &str, version: &str) -> Address {
        artifact(&self.program, sentry, krate, version)
    }

    /// `Init`: the sentry `["sentry", creator]` of server `name` reading `source` (requests of the
    /// base program the sentry was built for); `terms` from [`terms`].
    #[must_use]
    pub fn init(&self, creator: Address, source: u8, name: &[u8], terms: &[u8]) -> Instruction {
        let mut d = vec![0u8];
        d.push(source);
        d.push(name.len() as u8);
        d.extend(name);
        d.extend(terms);
        self.ix(vec![ws(creator), w(self.sentry(&creator)), r(SYSTEM)], d)
    }

    /// `SetTerms`: the sentry is resized to `terms`, `admin` paying the rent of what it adds and
    /// taking back the rent of what it drops.
    #[must_use]
    pub fn set_terms(&self, admin: Address, terms: &[u8]) -> Instruction {
        self.ix(vec![ws(admin), w(self.sentry(&admin)), r(SYSTEM)], [&[1u8][..], terms].concat())
    }

    /// `Track` (crate, version) under `sentry`, `payer` paying the artifact's rent.
    #[must_use]
    pub fn track(&self, payer: Address, sentry: Address, krate: &str, version: &str) -> Instruction {
        let mut d = vec![2u8, krate.len() as u8];
        d.extend(krate.as_bytes());
        d.push(version.len() as u8);
        d.extend(version.as_bytes());
        self.ix(vec![ws(payer), r(sentry), w(self.artifact(&sentry, krate, version)), r(SYSTEM)], d)
    }

    /// `Record` the reading in response `at` of `request` into `artifact` (an attested seat's
    /// appraisal is the request's own copy); `caller` pays the artifact's growth by a slot (a
    /// latest reading other than the first, a yank that is neither, a first alarm).
    #[must_use]
    pub fn record(&self, caller: Address, sentry: Address, artifact: Address, request: Address, at: &At) -> Instruction {
        let accounts = vec![ws(caller), r(sentry), w(artifact), r(request), r(at.results), r(SYSTEM)];
        self.ix(accounts, [vec![3u8], at.bytes()].concat())
    }

    /// `Contradict` with two readings of `artifact`, each `(request, its response)`; `caller` pays
    /// the artifact's growth by a first alarm.
    #[must_use]
    pub fn contradict(&self, caller: Address, sentry: Address, artifact: Address, a: (Address, &At), b: (Address, &At)) -> Instruction {
        let accounts = vec![ws(caller), r(sentry), w(artifact), r(a.0), r(b.0), r(a.1.results), r(b.1.results), r(SYSTEM)];
        self.ix(accounts, [vec![4u8], a.1.bytes(), b.1.bytes()].concat())
    }
}

/// Which response of a request a reading is, as `Record`, `Fill` and `Flag` name it
/// ([`pqtlsn_registry_sentry::at_of`]): response `index` of the list whose per-request template
/// digests are `digests`, the request's results account `results` (read for a list of more than
/// one; a single request's address names none and is passed all the same).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct At {
    pub index: usize,
    pub digests: Vec<[u8; 32]>,
    pub results: Address,
}

impl At {
    /// The one response of a single request of template digest `template`.
    #[must_use]
    pub fn single(template: [u8; 32], results: Address) -> Self {
        Self { index: 0, digests: vec![template], results }
    }

    /// The one response of the single request `req` of the base program `base` whose account
    /// bytes are `d`; `None` for a request of a list, or bytes not a request's.
    #[must_use]
    pub fn of_single(base: &Address, req: &Address, d: &[u8]) -> Option<Self> {
        use pqtlsn_sol_wire::account::request as rq;
        if !rq::is_request(d) || d[rq::N_REQUESTS] != 1 {
            return None;
        }
        let requester: Address = d[rq::REQUESTER..rq::REQUESTER + 32].try_into().ok()?;
        let template: [u8; 32] = d[rq::TEMPLATE..rq::TEMPLATE + 32].try_into().ok()?;
        Some(Self::single(template, crate::Pdas { program: *base }.results(&requester, req)))
    }

    /// `index u8 ‖ n u8 ‖ digests`.
    #[must_use]
    pub fn bytes(&self) -> Vec<u8> {
        let mut d = vec![self.index as u8, self.digests.len() as u8];
        self.digests.iter().for_each(|x| d.extend(x));
        d
    }
}

/// The `host:port` an attestation record `rec` names (its owner's hint, not attested: whoever
/// answers there proves itself with the link key the seat account names), if it names one.
#[must_use]
pub fn record_endpoint(rec: &[u8]) -> Option<String> {
    let e = rec.get(at::ENDPOINT..at::ENDPOINT + 64)?;
    let n = e.iter().position(|&b| b == 0).unwrap_or(64);
    let s = std::str::from_utf8(&e[..n]).ok()?;
    (!s.is_empty() && s.contains(':')).then(|| s.to_string())
}

/// A live attested seat a keeper may ask: its address, its appraisal now, and where its owner
/// says it answers.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Live {
    pub seat: Address,
    pub appraisal: Appraisal,
    pub endpoint: String,
}

/// The live attested seats whose record names one of `accept`'s images on one of its platforms over
/// its floors, from the base program's attestation records (one listing per image), each checked
/// against its
/// seat account and the cluster's clock now ([`wa::attested_seat`]: its key, its expiry, its
/// registration counting), and naming an endpoint. Nobody lists them: a seat that registered is
/// found here.
pub fn live_attested(ctx: &Ctx, accept: &Accept<'_>) -> Res<Vec<Live>> {
    let base = ctx.base();
    let root = pqtlsn_sol_wire::deployment::attest_root(&base);
    let (slot, now) = ctx.chain.clock()?;
    let mut recs: Vec<(Address, Vec<u8>)> = Vec::new();
    for m in accept.images.chunks_exact(32) {
        let filters = serde_json::json!([
            {"dataSize": at::LEN},
            {"memcmp": {"offset": 0, "bytes": base58(&at::MAGIC)}},
            {"memcmp": {"offset": at::APPRAISAL + ap::IMAGE, "bytes": base58(m)}},
        ]);
        for (_, d) in ctx.chain.program_accounts(&base, filters)? {
            let seat: Address = d[at::SEAT..at::SEAT + 32].try_into().expect("32");
            if !recs.iter().any(|(s, _)| *s == seat) {
                recs.push((seat, d));
            }
        }
    }
    let seats = ctx.chain.accounts(&recs.iter().map(|(s, _)| *s).collect::<Vec<_>>())?;
    let mut out = Vec::new();
    for ((seat, rec), acc) in recs.into_iter().zip(seats) {
        let Some(acc) = acc.filter(|a| a.owner == base) else { continue };
        let Some(a) = wa::attested_seat(&seat, &acc.data, &rec, slot, now, &root).and_then(|f| Appraisal::of(&f)) else { continue };
        if accept.seat(&seat, Some(&a)).is_err() {
            continue;
        }
        if let Some(endpoint) = record_endpoint(&rec) {
            out.push(Live { seat, appraisal: a, endpoint });
        }
    }
    Ok(out)
}

/// `v` in a random order.
pub fn shuffled<T>(mut v: Vec<T>) -> Vec<T> {
    for i in (1..v.len()).rev() {
        let mut b = [0u8; 8];
        pqtlsn_crypto::rng::os_random(&mut b);
        v.swap(i, (u64::from_le_bytes(b) % (i as u64 + 1)) as usize);
    }
    v
}

/// The appraisal of `seat` now, if it is a live attested seat ([`wa::attested_seat`]).
pub fn appraisal_now(ctx: &Ctx, seat: &Address) -> Res<Option<Appraisal>> {
    let base = ctx.base();
    let (slot, now) = ctx.chain.clock()?;
    let got = ctx.chain.accounts(&[*seat, attestation_address(&base, seat)])?;
    let (Some(s), Some(rec)) = (got[0].as_ref().filter(|a| a.owner == base), got[1].as_ref().filter(|a| a.owner == base)) else { return Ok(None) };
    Ok(wa::attested_seat(seat, &s.data, &rec.data, slot, now, &pqtlsn_sol_wire::deployment::attest_root(&base)).and_then(|f| Appraisal::of(&f)))
}

/// What `seat` counts as under `accept` now ([`Accept::seat`]: its address if listed, its
/// machine's PPID hash if it is a live attested seat accepted by its image and platform); `None` if
/// `accept` does not take it.
pub fn counts_as(ctx: &Ctx, accept: &Accept<'_>, seat: &Address) -> Res<Option<[u8; 32]>> {
    if pqtlsn_sol_wire::accept::listed(accept.seats, seat) {
        return Ok(Some(*seat));
    }
    Ok(appraisal_now(ctx, seat)?.and_then(|a| accept.seat(seat, Some(&a)).ok()))
}

/// The seats a keeper asks for a reading accepted under every one of `accepts` (an application's
/// lists, and the sentry's that records the reading), in a random order, none counting (under the
/// first, [`Accept::seat`]) as one of `exclude`, and one seat per machine: the first's listed seats
/// this profile can reach, and every live attested seat of one of its images on one of its platforms
/// ([`live_attested`]), so that a seat nobody named gets work. A request lists up to four of them
/// (any of them may serve it); two seat identities of one TDX host would count as one.
pub fn candidates(ctx: &Ctx, accepts: &[Accept<'_>], exclude: &[[u8; 32]]) -> Res<Vec<Address>> {
    let Some(first) = accepts.first() else { return Ok(vec![]) };
    let mut all: Vec<(Address, Option<Appraisal>)> = first
        .seats
        .chunks_exact(32)
        .map(|s| <Address>::try_from(s).expect("32"))
        .filter(|s| crate::answer::reachable(ctx, s))
        .map(|s| (s, None))
        .collect();
    for l in live_attested(ctx, first)? {
        match all.iter_mut().find(|(s, _)| *s == l.seat) {
            Some(x) => x.1 = Some(l.appraisal),
            None => all.push((l.seat, Some(l.appraisal))),
        }
    }
    let all = shuffled(all);
    let mut machines: Vec<[u8; 32]> = exclude.to_vec();
    let mut out = Vec::new();
    for (s, a) in all {
        let Ok(id) = first.seat(&s, a.as_ref()) else { continue };
        if machines.contains(&id) || !accepts.iter().all(|acc| acc.seat(&s, a.as_ref()).is_ok()) {
            continue;
        }
        machines.push(id);
        out.push(s);
    }
    Ok(out)
}

/// Who proves a keeper's reading.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Proving {
    /// The keeper's own key, in a self-proving request: every list accepts it (none lists a
    /// prover, or each lists this key).
    Myself,
    /// The provers a pool request lists, 1 to [`pqtlsn_sol_wire::account::request::MAX_PROVERS`],
    /// each one every list accepts: the first may commit at once, the others once its window has
    /// passed (`account::request::may_commit`), so every commitment the request takes is one the
    /// lists accept. The keeper then needs no prover of its own; the prover is paid the prover fee,
    /// the seat its fee, the keeper its bounty.
    Listed(Vec<Address>),
}

impl Proving {
    /// The pool terms of a keeper's request proved this way (`None`: the keeper's own).
    #[must_use]
    pub fn pool(&self) -> Option<crate::answer::Pool> {
        match self {
            Self::Myself => None,
            Self::Listed(p) => Some(crate::answer::Pool { prover_fee: None, provers: p.clone(), pay_on_match: false }),
        }
    }

    /// The answer to the keeper's request `request`, made for `q` with [`Self::pool`]: proved by
    /// the keeper itself, or by the listed provers, awaited ([`crate::answer::awaited`]). A first
    /// listed prover that let its window pass is passed over for an hour ([`avoid`]), whoever
    /// committed after it.
    pub fn answer(&self, ctx: &Ctx, request: &Address, q: &crate::answer::Question, out: &crate::out::Out) -> Res<crate::answer::Answer> {
        let Self::Listed(listed) = self else { return crate::answer::answer(ctx, request, q, out) };
        let first = listed.first().ok_or("no prover listed")?;
        match crate::answer::awaited(ctx, request, out)? {
            Some(a) => {
                if a.submitter != *first {
                    avoid(first);
                }
                Ok(a)
            }
            None => {
                avoid(first);
                Err(format!(
                    "request {}: its prover {} did not commit it within its window ({} slots); it is passed over for an hour, and the request expires at its deadline (settled then by this keeper)",
                    base58(request),
                    base58(first),
                    pqtlsn_sol_wire::account::request::PROVER_WINDOW_SLOTS
                ))
            }
        }
    }
}

/// How long a prover that let a request it was listed first in go uncommitted through its window
/// is passed over.
const AVOID_FOR: std::time::Duration = std::time::Duration::from_secs(3_600);

/// Provers listed first recently that did not commit within their window, with when.
static AVOIDED: std::sync::Mutex<Vec<(Address, std::time::Instant)>> = std::sync::Mutex::new(Vec::new());

/// Pass over `prover` as a request's first prover for an hour in this process: it did not commit a
/// request that listed it first within its window (`account::request::PROVER_WINDOW_SLOTS`).
pub fn avoid(prover: &Address) {
    let mut a = AVOIDED.lock().expect("not poisoned");
    a.retain(|(p, t)| p != prover && t.elapsed() < AVOID_FOR);
    a.push((*prover, std::time::Instant::now()));
}

/// Most provers [`proving`] asks about their recent commitments ([`last_commit_slot`]) when the
/// lists accept more than a request lists.
const RANKED: usize = 16;

/// Who proves a reading that every one of `accepts` (an application's lists, and the sentry's that
/// records the reading) must accept, for the keeper whose key is `me`: [`Proving::Myself`] if all
/// of them accept `me`; else [`Proving::Listed`] with up to four provers all of them accept, first
/// the one whose last `Commit` (`recent`: its slot, [`last_commit_slot`]) is the latest, then the
/// others in that order, one passed over ([`avoid`]) after every other, ties in a random order. A
/// prover's recent `Commit`s are what shows it serving: each carries a seat's endorsement of a real
/// session. More than [`RANKED`] accepted provers: a random [`RANKED`] of them are asked. An error
/// if the lists accept no common prover.
pub fn proving(me: &Address, accepts: &[Accept<'_>], recent: &dyn Fn(&Address) -> Option<u64>) -> Res<Proving> {
    use pqtlsn_sol_wire::account::request::MAX_PROVERS;
    if accepts.iter().all(|a| a.prover(me).is_ok()) {
        return Ok(Proving::Myself);
    }
    let mut all: Vec<Address> = Vec::new();
    for p in accepts.iter().flat_map(|a| a.provers.chunks_exact(32)) {
        let p: Address = p.try_into().expect("32");
        if !all.contains(&p) && accepts.iter().all(|a| a.prover(&p).is_ok()) {
            all.push(p);
        }
    }
    if all.is_empty() {
        return Err(format!(
            "the lists accept no common prover (this key {} is not one, and no listed prover is accepted by every list)",
            pqtlsn_sol_seat::chain::base58(me)
        ));
    }
    let mut all = shuffled(all);
    all.truncate(RANKED);
    let avoided: Vec<Address> = {
        let a = AVOIDED.lock().expect("not poisoned");
        all.iter().copied().filter(|p| a.iter().any(|(q, t)| q == p && t.elapsed() < AVOID_FOR)).collect()
    };
    let mut ranked: Vec<(bool, std::cmp::Reverse<Option<u64>>, Address)> =
        all.into_iter().map(|p| (avoided.contains(&p), std::cmp::Reverse(recent(&p)), p)).collect();
    // Stable: equal keys keep the shuffled order.
    ranked.sort_by_key(|(passed_over, last, _)| (*passed_over, *last));
    Ok(Proving::Listed(ranked.into_iter().take(MAX_PROVERS).map(|(_, _, p)| p).collect()))
}

/// The slot of `prover`'s latest `Commit` to the base program that the cluster took, among its last
/// few transactions (`getSignaturesForAddress`, then `getTransaction` of each successful one, newest
/// first, until a `Commit`); `None` if none of them is one, or the reads fail. A liveness signal for
/// [`proving`], nothing more: a read the RPC endpoint answers wrongly only reorders the list.
#[must_use]
pub fn last_commit_slot(ctx: &Ctx, prover: &Address) -> Option<u64> {
    /// Signatures read, and transactions read among them.
    const SIGNATURES: usize = 10;
    const TRANSACTIONS: usize = 4;
    let sigs = ctx.chain.call("getSignaturesForAddress", serde_json::json!([base58(prover), {"limit": SIGNATURES}])).ok()?;
    let program = base58(&ctx.base());
    for s in sigs.as_array()?.iter().filter(|s| s.get("err").is_some_and(serde_json::Value::is_null)).take(TRANSACTIONS) {
        let (Some(sig), Some(slot)) = (s.get("signature").and_then(|v| v.as_str()), s.get("slot").and_then(serde_json::Value::as_u64)) else {
            continue;
        };
        let Ok(tx) = ctx.chain.call("getTransaction", serde_json::json!([sig, {"encoding": "json", "maxSupportedTransactionVersion": 1}])) else {
            continue;
        };
        if commits(&tx, &program) {
            return Some(slot);
        }
    }
    None
}

/// Whether the `getTransaction` result `tx` (`"json"` encoding) carries a top-level instruction to
/// `program` (base58) whose data opens with `Commit`'s tag.
fn commits(tx: &serde_json::Value, program: &str) -> bool {
    let msg = &tx["transaction"]["message"];
    let Some(keys) = msg["accountKeys"].as_array() else { return false };
    msg["instructions"].as_array().is_some_and(|ixs| {
        ixs.iter().any(|ix| {
            let to = ix["programIdIndex"].as_u64().and_then(|i| keys.get(usize::try_from(i).ok()?)).and_then(serde_json::Value::as_str);
            let tag = ix["data"].as_str().and_then(pqtlsn_sol_seat::chain::base58_decode).and_then(|d| d.first().copied());
            to == Some(program) && tag == Some(pqtlsn_sol_wire::ix::COMMIT)
        })
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn lists(provers: &[Address]) -> Lists {
        Lists { seats: vec![[1; 32]], provers: provers.to_vec(), ..Lists::default() }
    }

    /// The keeper proves itself when every list takes its key; otherwise it lists provers every
    /// list takes, the most recently committing first, at most four, one passed over last.
    #[test]
    fn a_keeper_proves_itself_or_lists_provers_every_list_accepts() {
        let (me, p, q) = ([7; 32], [8; 32], [9; 32]);
        let never = |_: &Address| None;
        let (open, both, only_q, mine) = (lists(&[]).flat(), lists(&[p, q]).flat(), lists(&[q]).flat(), lists(&[me, p]).flat());
        assert_eq!(proving(&me, &[open.accept()], &never).unwrap(), Proving::Myself, "no prover listed: anyone, the keeper too");
        assert_eq!(proving(&me, &[mine.accept(), open.accept()], &never).unwrap(), Proving::Myself, "the keeper is listed");
        assert_eq!(proving(&me, &[both.accept(), only_q.accept()], &never).unwrap(), Proving::Listed(vec![q]), "the one both lists take");
        assert_eq!(proving(&me, &[only_q.accept(), open.accept()], &never).unwrap(), Proving::Listed(vec![q]), "an empty list takes anyone");
        assert!(proving(&me, &[mine.accept(), only_q.accept()], &never).is_err(), "no prover common to both");
        // The latest committer first, whatever the shuffle; one that never committed after it.
        let q_recent = |a: &Address| (*a == q).then_some(500);
        for _ in 0..16 {
            assert_eq!(proving(&me, &[both.accept()], &q_recent).unwrap(), Proving::Listed(vec![q, p]));
        }
        let p_later = |a: &Address| Some(if *a == p { 900 } else { 500 });
        assert_eq!(proving(&me, &[both.accept()], &p_later).unwrap(), Proving::Listed(vec![p, q]));
        // One passed over goes last, however recently it committed.
        avoid(&p);
        for _ in 0..16 {
            assert_eq!(proving(&me, &[both.accept()], &p_later).unwrap(), Proving::Listed(vec![q, p]), "the one that did not commit is passed over");
        }
        let only_p = lists(&[p]).flat();
        assert_eq!(proving(&me, &[only_p.accept()], &never).unwrap(), Proving::Listed(vec![p]), "unless it is the only one");
        // Six accepted: four listed, the four latest committers.
        let six: Vec<Address> = (20..26).map(|i| [i; 32]).collect();
        let many = lists(&six).flat();
        let by_byte = |a: &Address| Some(u64::from(a[0]));
        assert_eq!(proving(&me, &[many.accept()], &by_byte).unwrap(), Proving::Listed(vec![[25; 32], [24; 32], [23; 32], [22; 32]]));
    }

    /// A `Commit` is a top-level instruction to the base program whose data opens with its tag;
    /// another instruction of the program, or the tag sent to another program, is not one.
    #[test]
    fn a_commit_is_read_from_a_transaction() {
        let tx = |program_index: u64, data: &[u8]| {
            serde_json::json!({"transaction": {"message": {
                "accountKeys": ["Payer11111111111111111111111111111111111111", "Prog111111111111111111111111111111111111111", "Other11111111111111111111111111111111111111"],
                "instructions": [{"programIdIndex": program_index, "accounts": [0], "data": base58(data)}],
            }}})
        };
        let program = "Prog111111111111111111111111111111111111111";
        assert!(commits(&tx(1, &[pqtlsn_sol_wire::ix::COMMIT, 1, 2]), program));
        assert!(!commits(&tx(1, &[pqtlsn_sol_wire::ix::RELEASE, 1, 2]), program), "another instruction");
        assert!(!commits(&tx(2, &[pqtlsn_sol_wire::ix::COMMIT]), program), "another program");
        assert!(!commits(&serde_json::json!(null), program), "no transaction");
    }
}
