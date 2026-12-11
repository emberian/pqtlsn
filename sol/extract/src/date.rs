//! RFC 9110 IMF-fixdate (`Sun, 06 Nov 1994 08:49:37 GMT`) to Unix seconds. Integer arithmetic
//! only (u64 division, which SBF has).

pub const IMF_FIXDATE_LEN: usize = 29;

const DAYS: [&[u8; 3]; 7] = [b"Sun", b"Mon", b"Tue", b"Wed", b"Thu", b"Fri", b"Sat"];
const MONTHS: [&[u8; 3]; 12] = [b"Jan", b"Feb", b"Mar", b"Apr", b"May", b"Jun", b"Jul", b"Aug", b"Sep", b"Oct", b"Nov", b"Dec"];

fn at(s: &[u8], i: usize) -> u8 {
    s.get(i).copied().unwrap_or(0)
}

fn digits(s: &[u8], from: usize, n: usize) -> Option<u64> {
    let mut v = 0u64;
    for i in from..from.checked_add(n)? {
        let b = at(s, i);
        if !b.is_ascii_digit() {
            return None;
        }
        v = v.checked_mul(10)?.checked_add(u64::from(b.wrapping_sub(b'0')))?;
    }
    Some(v)
}

fn name3(s: &[u8], from: usize, table: &[&[u8; 3]]) -> Option<u64> {
    let w = s.get(from..from.checked_add(3)?)?;
    let pos = table.iter().position(|n| n.as_slice() == w)?;
    u64::try_from(pos).ok()
}

const fn is_leap(y: u64) -> bool {
    (y.is_multiple_of(4) && !y.is_multiple_of(100)) || y.is_multiple_of(400)
}

fn days_in_month(y: u64, m: u64) -> u64 {
    match m {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        _ if is_leap(y) => 29,
        _ => 28,
    }
}

/// Days from 1970-01-01 to `y-m-d` (proleptic Gregorian, `y >= 1970`), Hinnant's algorithm.
fn days_from_civil(y: u64, m: u64, d: u64) -> Option<u64> {
    let y = if m <= 2 { y.checked_sub(1)? } else { y };
    let era = y / 400;
    let yoe = y.checked_sub(era.checked_mul(400)?)?;
    let mp = (m.checked_add(9)?) % 12;
    let doy = (mp.checked_mul(153)?.checked_add(2)? / 5).checked_add(d.checked_sub(1)?)?;
    let doe = yoe.checked_mul(365)?.checked_add(yoe / 4)?.checked_sub(yoe / 100)?.checked_add(doy)?;
    era.checked_mul(146_097)?.checked_add(doe)?.checked_sub(719_468)
}

/// Unix seconds of an IMF-fixdate, or `None` if `s` is not exactly one (wrong length, names,
/// separators, ranges, a weekday that does not match the date, a year before 1970, second 60).
pub fn parse_imf_fixdate(s: &[u8]) -> Option<u64> {
    if s.len() != IMF_FIXDATE_LEN {
        return None;
    }
    let dow = name3(s, 0, &DAYS)?;
    let seps = [(3, b','), (4, b' '), (7, b' '), (11, b' '), (16, b' '), (19, b':'), (22, b':')];
    if seps.iter().any(|&(i, c)| at(s, i) != c) || s.get(25..29)? != b" GMT" {
        return None;
    }
    let day = digits(s, 5, 2)?;
    let month = name3(s, 8, &MONTHS)?.checked_add(1)?;
    let year = digits(s, 12, 4)?;
    let (hh, mm, ss) = (digits(s, 17, 2)?, digits(s, 20, 2)?, digits(s, 23, 2)?);
    if year < 1970 || day == 0 || day > days_in_month(year, month) || hh > 23 || mm > 59 || ss > 59 {
        return None;
    }
    let days = days_from_civil(year, month, day)?;
    if (days.checked_add(4)?) % 7 != dow {
        return None;
    }
    days.checked_mul(86_400)?.checked_add(hh.checked_mul(3600)?)?.checked_add(mm.checked_mul(60)?)?.checked_add(ss)
}
