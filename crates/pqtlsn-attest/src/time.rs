//! Calendar times in the formats Intel uses, as Unix seconds (UTC).

use crate::{Error, Result};

const BAD: Error = Error::Malformed("time");

/// Days since 1970-01-01 of a proleptic Gregorian date (Howard Hinnant's `days_from_civil`).
fn days(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

fn digits(b: &[u8]) -> Result<i64> {
    if b.is_empty() || !b.iter().all(u8::is_ascii_digit) {
        return Err(BAD);
    }
    Ok(b.iter().fold(0i64, |a, &x| a * 10 + i64::from(x - b'0')))
}

fn civil(y: i64, mo: i64, d: i64, h: i64, mi: i64, s: i64) -> Result<i64> {
    let leap = (y % 4 == 0 && y % 100 != 0) || y % 400 == 0;
    let mdays = [31, if leap { 29 } else { 28 }, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31];
    if !(1..=12).contains(&mo) || d < 1 || d > mdays[(mo - 1) as usize] || h > 23 || mi > 59 || s > 59 {
        return Err(BAD);
    }
    Ok(days(y, mo, d) * 86_400 + h * 3600 + mi * 60 + s)
}

/// `YYYY-MM-DDTHH:MM:SSZ`, the only form Intel's TCB info and QE identity use.
pub fn iso8601(b: &[u8]) -> Result<i64> {
    if b.len() != 20 || b[4] != b'-' || b[7] != b'-' || b[10] != b'T' || b[13] != b':' || b[16] != b':' || b[19] != b'Z' {
        return Err(BAD);
    }
    civil(digits(&b[0..4])?, digits(&b[5..7])?, digits(&b[8..10])?, digits(&b[11..13])?, digits(&b[14..16])?, digits(&b[17..19])?)
}

/// An X.509 `Time`: UTCTime `YYMMDDHHMMSSZ` (years 1950–2049) or GeneralizedTime `YYYYMMDDHHMMSSZ`.
pub fn x509(tag: u8, b: &[u8]) -> Result<i64> {
    let (y, rest) = match (tag, b.len()) {
        (crate::der::UTC_TIME, 13) => {
            let yy = digits(&b[..2])?;
            (if yy < 50 { 2000 + yy } else { 1900 + yy }, &b[2..])
        }
        (crate::der::GENERALIZED_TIME, 15) => (digits(&b[..4])?, &b[4..]),
        _ => return Err(BAD),
    };
    if rest[10] != b'Z' {
        return Err(BAD);
    }
    civil(y, digits(&rest[0..2])?, digits(&rest[2..4])?, digits(&rest[4..6])?, digits(&rest[6..8])?, digits(&rest[8..10])?)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn known_instants() {
        assert_eq!(iso8601(b"1970-01-01T00:00:00Z").unwrap(), 0);
        assert_eq!(iso8601(b"2025-06-19T10:16:03Z").unwrap(), 1_750_328_163);
        assert_eq!(x509(crate::der::UTC_TIME, b"491231235959Z").unwrap(), 2_524_607_999);
        assert_eq!(x509(crate::der::GENERALIZED_TIME, b"20240229000000Z").unwrap(), 1_709_164_800);
        assert!(iso8601(b"2025-02-29T00:00:00Z").is_err());
    }
}
