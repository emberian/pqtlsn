//! The registry sentry's client (`sol/sentry`, `docs/REGISTRY_SENTRY.md`): its addresses and
//! instructions (`pqtlsn-sol sentry` is `cli::sentry`), the lists an application accepts answers
//! by, and the seats a keeper may ask under them.

use crate::attest::attestation_address;
use crate::ctx::Ctx;
use crate::lockfile::{artifact, seat_reading};
use crate::profile::Res;
use crate::{r, rs, w, ws, SYSTEM};
use pqtlsn_registry_sentry::layout::sentry as S;
use pqtlsn_sol_seat::chain::base58;
use pqtlsn_sol_seat::soltx::{Address, Instruction};
use pqtlsn_sol_wire::accept::{Accept, Appraisal, Floors, MAX_LISTED};
use pqtlsn_sol_wire::attest::{self as wa, attestation as at};

/// The sentry program's instruction builders, for the sentry program `program` built on the base
/// program `base`.
#[derive(Clone, Copy, Debug)]
pub struct SentryIx {
    pub program: Address,
    pub base: Address,
}

/// The seats (by address and by measurement, with floors) and the provers an application accepts
/// (`pqtlsn_sol_wire::accept`), owned.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Lists {
    pub seats: Vec<Address>,
    pub measurements: Vec<[u8; 32]>,
    pub floors: Floors,
    pub provers: Vec<Address>,
}

/// The same lists, flattened as `Accept` borrows them.
pub struct Flat(Vec<u8>, Vec<u8>, Floors, Vec<u8>);

impl Flat {
    #[must_use]
    pub fn accept(&self) -> Accept<'_> {
        Accept { seats: &self.0, measurements: &self.1, floors: self.2, provers: &self.3 }
    }
}

impl Lists {
    /// The lists of `a`.
    #[must_use]
    pub fn of(a: &Accept<'_>) -> Self {
        let v = |l: &[u8]| l.chunks_exact(32).map(|c| c.try_into().expect("32")).collect();
        Self { seats: v(a.seats), measurements: v(a.measurements), floors: a.floors, provers: v(a.provers) }
    }

    #[must_use]
    pub fn flat(&self) -> Flat {
        Flat(self.seats.concat(), self.measurements.concat(), self.floors, self.provers.concat())
    }

    /// The wire form the applications' instructions carry; refused (in words) as the programs
    /// would refuse it.
    pub fn wire(&self) -> Res<Vec<u8>> {
        let f = self.flat();
        let a = f.accept();
        if self.seats.len() + self.measurements.len() + self.provers.len() > MAX_LISTED {
            return Err(format!(
                "at most {MAX_LISTED} seats, measurements and provers together ({} seats, {} measurements, {} provers given)",
                self.seats.len(),
                self.measurements.len(),
                self.provers.len()
            ));
        }
        if !a.valid() {
            return Err("the lists accept no seat (name a seat or a measurement), or name one entry twice".into());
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

    #[must_use]
    pub fn set_terms(&self, admin: Address, terms: &[u8]) -> Instruction {
        self.ix(vec![rs(admin), w(self.sentry(&admin))], [&[1u8][..], terms].concat())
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

    /// `Record` the reading `request`, served by `seat`, into `artifact` (the seat's attestation
    /// record read beside it); with `keep`, the seat's reading is kept too (created the first time,
    /// `caller` paying), which is what a lockfile attestation counts.
    #[must_use]
    pub fn record(&self, caller: Address, sentry: Address, artifact: Address, request: Address, seat: Address, keep: bool) -> Instruction {
        let mut accounts = vec![rs(caller), r(sentry), w(artifact), r(request), r(attestation_address(&self.base, &seat))];
        if keep {
            accounts.extend([ws(caller), w(seat_reading(&self.program, &artifact, &seat)), r(SYSTEM)]);
        }
        self.ix(accounts, vec![3u8])
    }

    /// `Contradict` with two readings of `artifact`, each `(request, its seat)`.
    #[must_use]
    pub fn contradict(&self, caller: Address, sentry: Address, artifact: Address, a: (Address, Address), b: (Address, Address)) -> Instruction {
        let accounts = vec![
            rs(caller),
            r(sentry),
            w(artifact),
            r(a.0),
            r(b.0),
            r(attestation_address(&self.base, &a.1)),
            r(attestation_address(&self.base, &b.1)),
        ];
        self.ix(accounts, vec![4u8])
    }

    /// `CloseReading`: `payer` takes back the rent of the seat reading it paid for.
    #[must_use]
    pub fn close_reading(&self, payer: Address, seat_reading: Address) -> Instruction {
        self.ix(vec![ws(payer), w(seat_reading)], vec![5u8])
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

/// The live attested seats whose record names one of `accept`'s measurements over its floors, from
/// the base program's attestation records (one listing per measurement), each checked against its
/// seat account and the cluster's clock now ([`wa::attested_seat`]: its key, its expiry, its
/// registration counting), and naming an endpoint. Nobody lists them: a seat that registered is
/// found here.
pub fn live_attested(ctx: &Ctx, accept: &Accept<'_>) -> Res<Vec<Live>> {
    let base = ctx.base();
    let root = pqtlsn_sol_wire::deployment::attest_root(&base);
    let (slot, now) = ctx.chain.clock()?;
    let mut recs: Vec<(Address, Vec<u8>)> = Vec::new();
    for m in accept.measurements.chunks_exact(32) {
        let filters = serde_json::json!([
            {"dataSize": at::LEN},
            {"memcmp": {"offset": 0, "bytes": base58(&at::MAGIC)}},
            {"memcmp": {"offset": at::MEASUREMENT, "bytes": base58(m)}},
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

/// The seats a keeper asks for a reading accepted under every one of `accepts` (an application's
/// lists, and the sentry's that records the reading), in a random order, none of `exclude`: the
/// first's listed seats this profile can reach, and every live attested seat with one of its
/// measurements ([`live_attested`]), so that a seat nobody named gets work. A request lists up to
/// four of them (any of them may serve it).
pub fn candidates(ctx: &Ctx, accepts: &[Accept<'_>], exclude: &[Address]) -> Res<Vec<Address>> {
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
    all.retain(|(s, a)| !exclude.contains(s) && accepts.iter().all(|acc| acc.seat(s, a.as_ref()).is_ok()));
    Ok(shuffled(all.into_iter().map(|(s, _)| s).collect()))
}
