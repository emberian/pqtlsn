//! pqtlsn's notary programs as a library: the prover's session client ([`notarize`]) and the links
//! it reaches its seats over ([`links`]), the notary daemon ([`daemon`]), the key signer
//! ([`signer`]), a receipt's verification ([`verify`]), seed files ([`keys`]), the public-address check for what a stranger may make
//! this machine dial ([`public`]) and a relay for provers without a public address ([`relay_host`]). `pqtlsn` is a thin command line over it; `pqtlsn-sol` runs the
//! same code with its own release rule. Nothing here names a chain (`ci/separation.sh`).

pub mod daemon;
pub mod keys;
pub mod links;
pub mod notarize;
pub mod public;
pub mod relay_host;
#[cfg(unix)]
pub mod signer;
pub mod verify;

/// Unix seconds as an RFC 3339 UTC time (`2026-12-11T07:23:34Z`): every date the programs print.
#[must_use]
pub fn iso_date(unix: u64) -> String {
    let (days, secs) = (unix / 86_400, unix % 86_400);
    // Howard Hinnant's civil_from_days.
    let z = days as i64 + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!("{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}Z", secs / 3600, secs % 3600 / 60, secs % 60)
}

#[cfg(test)]
mod tests {
    #[test]
    fn dates() {
        assert_eq!(super::iso_date(0), "1970-01-01T00:00:00Z");
        assert_eq!(super::iso_date(1_796_973_814), "2026-12-11T07:23:34Z");
        assert_eq!(super::iso_date(951_782_400), "2000-02-29T00:00:00Z");
    }
}
