//! The registry sentry's client (`sol/sentry`, `docs/REGISTRY_SENTRY.md`): its addresses and
//! instructions (`pqtlsn-sol sentry` is `cli::sentry`).

use crate::lockfile::{artifact, seat_reading};
use crate::profile::Res;
use crate::{r, rs, w, ws, SYSTEM};
use pqtlsn_registry_sentry::layout::sentry as S;
use pqtlsn_sol_seat::soltx::{Address, Instruction};

/// The sentry program's instruction builders.
#[derive(Clone, Copy, Debug)]
pub struct SentryIx {
    pub program: Address,
}

/// What a sentry trusts: the server keys and seats a reading may come from, and how old a reading
/// may be when recorded (`SetTerms`'s data after the tag, `Init`'s after the name).
pub fn terms(max_age_s: u32, keys: &[[u8; 32]], seats: &[Address]) -> Res<Vec<u8>> {
    if keys.is_empty() || keys.len() > S::MAX_KEYS {
        return Err(format!("a sentry pins 1 to {} server keys ({} given)", S::MAX_KEYS, keys.len()));
    }
    if seats.is_empty() || seats.len() > S::MAX_SEATS {
        return Err(format!("a sentry trusts 1 to {} seats ({} given)", S::MAX_SEATS, seats.len()));
    }
    let mut d = max_age_s.to_le_bytes().to_vec();
    d.push(keys.len() as u8);
    keys.iter().for_each(|k| d.extend(k));
    d.push(seats.len() as u8);
    seats.iter().for_each(|s| d.extend(s));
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

    /// `Record` the reading `request` into `artifact`; with `seat` (the request's), the seat's
    /// reading is kept too (created the first time, `caller` paying), which is what a lockfile
    /// attestation counts.
    #[must_use]
    pub fn record(&self, caller: Address, sentry: Address, artifact: Address, request: Address, seat: Option<Address>) -> Instruction {
        let mut accounts = vec![rs(caller), r(sentry), w(artifact), r(request)];
        if let Some(s) = seat {
            accounts.extend([ws(caller), w(seat_reading(&self.program, &artifact, &s)), r(SYSTEM)]);
        }
        self.ix(accounts, vec![3u8])
    }

    /// `Contradict` with two readings of `artifact`.
    #[must_use]
    pub fn contradict(&self, caller: Address, sentry: Address, artifact: Address, a: Address, b: Address) -> Instruction {
        self.ix(vec![rs(caller), r(sentry), w(artifact), r(a), r(b)], vec![4u8])
    }
}
