//! Intel's signed collateral in fixed layouts. The TCB info of one FMSPC and the TD QE identity
//! are JSON documents Intel signs with its TCB Signing key. They are checked and parsed once, into
//! [`TcbInfo`] and [`QeIdentity`] bytes the program stores in an account. A reader holds the same
//! bytes in memory. A CA certificate is kept as [`CaRecord`] bytes. CRLs are kept as their DER
//! ([`crate::x509::Crl`]).
//!
//! Each layout starts with a layout version byte. Integers are little-endian. Dates are Unix
//! seconds as `i64`.
//!
//! The bytes Intel signed are the bytes parsed: a caller checks the signature over `doc` and
//! hands the same `doc` to the parser, which refuses a field given twice, so no second reading of
//! a document exists for a policy to be taken from (`dcap-qvl` GHSA-hm75-537v-xx2c). Every TCB
//! level has exactly 16 SGX and 16 TDX components here, checked when it is parsed, so no
//! comparison runs over fewer (GHSA-6q6c-vvf9-fj3w).

use crate::json::{self, Seg, Value};
use crate::x509::{self, Cert};
use crate::{Error, Result, P256};

/// Check Intel's `signature` (raw `r ‖ s`) over a collateral document under the TCB Signing key.
pub fn check_signed(doc: &[u8], signature: &[u8; 64], tcb_signing_key: &[u8; 64], ecdsa: &impl P256) -> Result<()> {
    if ecdsa.verify(tcb_signing_key, doc, signature) {
        Ok(())
    } else {
        Err(Error::Signature("collateral"))
    }
}

fn status(s: &[u8]) -> Result<u8> {
    crate::status_from_name(s).ok_or(Error::Malformed("TCB status"))
}

/// A TDX module level's status: Intel's QVL takes only these three there.
fn module_status(s: &[u8]) -> Result<u8> {
    match status(s)? {
        v @ (crate::STATUS_UP_TO_DATE | crate::STATUS_OUT_OF_DATE | crate::STATUS_REVOKED) => Ok(v),
        _ => Err(Error::Malformed("TDX module TCB status")),
    }
}

/// A QE identity level's status: Intel's QVL takes only these five there.
fn qe_status(s: &[u8]) -> Result<u8> {
    match status(s)? {
        v @ (crate::STATUS_UP_TO_DATE
        | crate::STATUS_OUT_OF_DATE
        | crate::STATUS_CONFIGURATION_NEEDED
        | crate::STATUS_REVOKED
        | crate::STATUS_OUT_OF_DATE_CONFIGURATION_NEEDED) => Ok(v),
        _ => Err(Error::Malformed("QE identity TCB status")),
    }
}

/// An advisory Intel lists on a TCB level, as a number: `n` for `INTEL-SA-n` (`n` below
/// 65,535), [`ADVISORY_OTHER`] for any other name.
pub const ADVISORY_OTHER: u16 = u16::MAX;

fn advisory(s: &[u8]) -> u16 {
    match s {
        [b'I', b'N', b'T', b'E', b'L', b'-', b'S', b'A', b'-', digits @ ..]
            if (1..=5).contains(&digits.len()) && digits.iter().all(u8::is_ascii_digit) =>
        {
            let n = digits.iter().fold(0u32, |a, d| a * 10 + u32::from(d - b'0'));
            u16::try_from(n).unwrap_or(ADVISORY_OTHER)
        }
        _ => ADVISORY_OTHER,
    }
}

/// Take advisory `k` of a level into its stored list `list` (a count byte, then `cap` numbers):
/// they must come in order (so a second `advisoryIDs` of one level is refused), and those past
/// `cap` set [`ADVISORIES_OVERFLOW`] in the count byte.
fn take_advisory(list: &mut [u8], seen: &mut u16, k: usize, v: Value<'_>) -> Result<()> {
    if k != usize::from(*seen) || *seen == u16::MAX {
        return Err(Error::Malformed("advisory IDs"));
    }
    *seen += 1;
    let cap = (list.len() - 1) / 2;
    if k < cap {
        put(list, 1 + 2 * k, &advisory(text(v)?).to_le_bytes());
        list[0] = k as u8 + 1;
    } else {
        text(v)?;
        list[0] |= ADVISORIES_OVERFLOW;
    }
    Ok(())
}

/// Set in a stored advisory list's count byte when Intel listed more than the list holds.
pub const ADVISORIES_OVERFLOW: u8 = 0x80;

/// The advisories of one stored level.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Advisories<'a>(&'a [u8]);

impl Advisories<'_> {
    pub fn ids(&self) -> impl Iterator<Item = u16> + '_ {
        self.0[1..1 + 2 * usize::from(self.0[0] & !ADVISORIES_OVERFLOW)].chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]]))
    }

    /// Intel listed more than are held here.
    #[must_use]
    pub fn overflowed(&self) -> bool {
        self.0[0] & ADVISORIES_OVERFLOW != 0
    }
}

/// The advisories of the levels one quote matched (platform, TDX module, QE; launch and current),
/// each once, in the order met.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub struct AdvisorySet {
    pub ids: [u16; AdvisorySet::CAP],
    pub n: u8,
    /// More advisories apply than `ids` holds, or one of them is not an `INTEL-SA` number: a
    /// consumer that refuses seats by advisory refuses this one.
    pub incomplete: bool,
}

impl AdvisorySet {
    pub const CAP: usize = 16;

    pub fn add(&mut self, a: &Advisories<'_>) {
        self.incomplete |= a.overflowed();
        for id in a.ids() {
            if id == ADVISORY_OTHER {
                self.incomplete = true;
            } else if !self.ids[..usize::from(self.n)].contains(&id) {
                match self.ids.get_mut(usize::from(self.n)) {
                    Some(slot) => {
                        *slot = id;
                        self.n += 1;
                    }
                    None => self.incomplete = true,
                }
            }
        }
    }

    #[must_use]
    pub fn ids(&self) -> &[u16] {
        &self.ids[..usize::from(self.n)]
    }
}

fn num<T: TryFrom<u64>>(v: Value<'_>) -> Result<T> {
    match v {
        Value::Num(n) => T::try_from(n).map_err(|_| Error::Malformed("number range")),
        _ => Err(Error::Malformed("expected a number")),
    }
}

fn text(v: Value<'_>) -> Result<&[u8]> {
    match v {
        Value::Str(s) => Ok(s),
        _ => Err(Error::Malformed("expected a string")),
    }
}

/// Mark field `bit` of `seen` set, refusing a field set twice.
fn once(seen: &mut u64, bit: u32) -> Result<()> {
    if *seen & (1 << bit) != 0 {
        return Err(Error::Malformed("duplicate field"));
    }
    *seen |= 1 << bit;
    Ok(())
}

/// The TCB info of one FMSPC, for TDX (`id` `"TDX"`, version 3).
pub mod tcb_info {
    pub const LAYOUT: u8 = 2;
    pub const FMSPC: usize = 1; // 6
    pub const EVAL: usize = 7; // u32
    pub const ISSUE: usize = 11; // i64
    pub const NEXT_UPDATE: usize = 19; // i64
    /// `tdxModule`: the module's expected MRSIGNERSEAM, SEAMATTRIBUTES and their mask.
    pub const MODULE_MRSIGNER: usize = 27; // 48
    pub const MODULE_ATTRIBUTES: usize = 75; // 8
    pub const MODULE_ATTRIBUTES_MASK: usize = 83; // 8
    pub const N_LEVELS: usize = 91; // u8
    pub const N_MODULES: usize = 92; // u8
    pub const LEVELS: usize = 93;
    /// A level: 16 SGX component SVNs, PCE SVN (u16), 16 TDX component SVNs, tcbDate, status,
    /// its advisories (a count byte, then [`MAX_ADVISORIES`] numbers, `super::advisory`).
    pub const LEVEL_LEN: usize = L_ADVISORIES + 1 + 2 * MAX_ADVISORIES;
    pub const L_SGX: usize = 0;
    pub const L_PCESVN: usize = 16;
    pub const L_TDX: usize = 18;
    pub const L_DATE: usize = 34;
    pub const L_STATUS: usize = 42;
    pub const L_ADVISORIES: usize = 43;
    /// Intel's UpToDate and SWHardeningNeeded levels list few advisories (none to five as of
    /// 2026-12; its oldest OutOfDate level lists 23). A level listing more keeps the first
    /// sixteen and a flag.
    pub const MAX_ADVISORIES: usize = 16;
    pub const MAX_LEVELS: usize = 24;
    pub const MODULES: usize = LEVELS + MAX_LEVELS * LEVEL_LEN;
    /// A TDX module identity (`TDX_<version>`): version, MRSIGNERSEAM, attributes, mask, levels.
    pub const MODULE_LEN: usize = 66 + MAX_MODULE_LEVELS * MODULE_LEVEL_LEN;
    pub const M_VERSION: usize = 0;
    pub const M_MRSIGNER: usize = 1;
    pub const M_ATTRIBUTES: usize = 49;
    pub const M_ATTRIBUTES_MASK: usize = 57;
    pub const M_N_LEVELS: usize = 65;
    pub const M_LEVELS: usize = 66;
    /// A module level: ISVSVN (u8), tcbDate, status, its advisories (count, then
    /// [`MAX_MODULE_ADVISORIES`] numbers).
    pub const MODULE_LEVEL_LEN: usize = ML_ADVISORIES + 1 + 2 * MAX_MODULE_ADVISORIES;
    pub const ML_ADVISORIES: usize = 10;
    pub const MAX_MODULE_ADVISORIES: usize = 8;
    pub const MAX_MODULE_LEVELS: usize = 6;
    pub const MAX_MODULES: usize = 6;
    pub const LEN: usize = MODULES + MAX_MODULES * MODULE_LEN;
}

/// The TD QE identity (`id` `"TD_QE"`, version 2 or 3).
pub mod qe_identity {
    pub const LAYOUT: u8 = 2;
    pub const EVAL: usize = 1; // u32
    pub const ISSUE: usize = 5; // i64
    pub const NEXT_UPDATE: usize = 13; // i64
    pub const MISCSELECT: usize = 21; // 4
    pub const MISCSELECT_MASK: usize = 25; // 4
    pub const ATTRIBUTES: usize = 29; // 16
    pub const ATTRIBUTES_MASK: usize = 45; // 16
    pub const MRSIGNER: usize = 61; // 32
    pub const ISVPRODID: usize = 93; // u16
    pub const N_LEVELS: usize = 95; // u8
    pub const LEVELS: usize = 96;
    /// A level: ISVSVN (u16), tcbDate, status, its advisories (count, then [`MAX_ADVISORIES`]
    /// numbers).
    pub const LEVEL_LEN: usize = L_ADVISORIES + 1 + 2 * MAX_ADVISORIES;
    pub const L_ADVISORIES: usize = 11;
    pub const MAX_ADVISORIES: usize = 8;
    pub const MAX_LEVELS: usize = 8;
    pub const LEN: usize = LEVELS + MAX_LEVELS * LEVEL_LEN;
}

fn put(out: &mut [u8], at: usize, b: &[u8]) {
    out[at..at + b.len()].copy_from_slice(b);
}

/// Parsed and stored TCB info.
#[derive(Clone, Copy)]
pub struct TcbInfo<'a>(pub &'a [u8]);

/// Parse Intel's TDX TCB info JSON (the signed `tcbInfo` body) into `out`
/// ([`tcb_info::LEN`] bytes): every level must name 16 SGX and 16 TDX SVNs, a PCE SVN, a date
/// and a status; levels are stored highest first (SGX SVNs, then PCE SVN, then TDX SVNs, as
/// `dcap-qvl` orders them). Signature and dates are the caller's ([`check_signed`],
/// [`TcbInfo::current`]).
pub fn parse_tcb_info(doc: &[u8], out: &mut [u8; tcb_info::LEN]) -> Result<()> {
    use tcb_info::*;
    out.fill(0);
    out[0] = LAYOUT;
    let mut seen = 0u64;
    let (mut n_levels, mut n_modules) = (0usize, 0usize);
    // Per level: bits 0..15 SGX SVNs, 16..31 TDX SVNs, 32 PCE SVN, 33 date, 34 status.
    let mut level_seen = [0u64; MAX_LEVELS];
    // Per module: bits 0 id, 1 mrsigner, 2 attributes, 3 mask; per module level 0 isvsvn, 1 date, 2 status.
    let mut module_seen = [0u8; MAX_MODULES];
    let mut module_levels = [0usize; MAX_MODULES];
    let mut mlevel_seen = [[0u8; MAX_MODULE_LEVELS]; MAX_MODULES];
    // Advisories taken so far, per level and per module level.
    let mut level_adv = [0u16; MAX_LEVELS];
    let mut mlevel_adv = [[0u16; MAX_MODULE_LEVELS]; MAX_MODULES];
    let bad = Error::Malformed("TCB info");
    json::walk(doc, |p, v| {
        match p.segs() {
            [Seg::Key(b"id")] => {
                once(&mut seen, 0)?;
                if text(v)? != b"TDX" {
                    return Err(Error::Mismatch("TCB info is not for TDX"));
                }
            }
            [Seg::Key(b"version")] => {
                once(&mut seen, 1)?;
                if num::<u32>(v)? != 3 {
                    return Err(Error::Malformed("TCB info version"));
                }
            }
            [Seg::Key(b"issueDate")] => {
                once(&mut seen, 2)?;
                put(out, ISSUE, &crate::time::iso8601(text(v)?)?.to_le_bytes());
            }
            [Seg::Key(b"nextUpdate")] => {
                once(&mut seen, 3)?;
                put(out, NEXT_UPDATE, &crate::time::iso8601(text(v)?)?.to_le_bytes());
            }
            [Seg::Key(b"fmspc")] => {
                once(&mut seen, 4)?;
                put(out, FMSPC, &json::hex::<6>(text(v)?)?);
            }
            [Seg::Key(b"tcbEvaluationDataNumber")] => {
                once(&mut seen, 5)?;
                put(out, EVAL, &num::<u32>(v)?.to_le_bytes());
            }
            [Seg::Key(b"tcbType")] => {
                once(&mut seen, 6)?;
                if num::<u32>(v)? != 0 {
                    return Err(Error::Malformed("TCB type"));
                }
            }
            [Seg::Key(b"tdxModule"), Seg::Key(k)] => {
                let (bit, at, n) = match *k {
                    b"mrsigner" => (7, MODULE_MRSIGNER, 48),
                    b"attributes" => (8, MODULE_ATTRIBUTES, 8),
                    b"attributesMask" => (9, MODULE_ATTRIBUTES_MASK, 8),
                    _ => return Ok(()),
                };
                once(&mut seen, bit)?;
                let s = text(v)?;
                match n {
                    48 => put(out, at, &json::hex::<48>(s)?),
                    _ => put(out, at, &json::hex::<8>(s)?),
                }
            }
            [Seg::Key(b"tdxModuleIdentities"), Seg::Idx(m), rest @ ..] => {
                let m = *m;
                if m >= MAX_MODULES {
                    return Err(Error::Malformed("too many TDX module identities"));
                }
                n_modules = n_modules.max(m + 1);
                let base = MODULES + m * MODULE_LEN;
                match rest {
                    [Seg::Key(b"id")] => {
                        once_u8(&mut module_seen[m], 0)?;
                        match text(v)? {
                            [b'T', b'D', b'X', b'_', h @ ..] => out[base + M_VERSION] = json::hex::<1>(h)?[0],
                            _ => return Err(bad),
                        }
                    }
                    [Seg::Key(b"mrsigner")] => {
                        once_u8(&mut module_seen[m], 1)?;
                        put(out, base + M_MRSIGNER, &json::hex::<48>(text(v)?)?);
                    }
                    [Seg::Key(b"attributes")] => {
                        once_u8(&mut module_seen[m], 2)?;
                        put(out, base + M_ATTRIBUTES, &json::hex::<8>(text(v)?)?);
                    }
                    [Seg::Key(b"attributesMask")] => {
                        once_u8(&mut module_seen[m], 3)?;
                        put(out, base + M_ATTRIBUTES_MASK, &json::hex::<8>(text(v)?)?);
                    }
                    [Seg::Key(b"tcbLevels"), Seg::Idx(j), field @ ..] => {
                        let j = *j;
                        if j >= MAX_MODULE_LEVELS {
                            return Err(Error::Malformed("too many TDX module levels"));
                        }
                        module_levels[m] = module_levels[m].max(j + 1);
                        let at = base + M_LEVELS + j * MODULE_LEVEL_LEN;
                        let s = &mut mlevel_seen[m][j];
                        match field {
                            [Seg::Key(b"tcb"), Seg::Key(b"isvsvn")] => {
                                once_u8(s, 0)?;
                                out[at] = num::<u8>(v)?;
                            }
                            [Seg::Key(b"tcbDate")] => {
                                once_u8(s, 1)?;
                                put(out, at + 1, &crate::time::iso8601(text(v)?)?.to_le_bytes());
                            }
                            [Seg::Key(b"tcbStatus")] => {
                                once_u8(s, 2)?;
                                out[at + 9] = module_status(text(v)?)?;
                            }
                            [Seg::Key(b"advisoryIDs"), Seg::Idx(k)] => {
                                take_advisory(&mut out[at + ML_ADVISORIES..at + MODULE_LEVEL_LEN], &mut mlevel_adv[m][j], *k, v)?;
                            }
                            _ => {}
                        }
                    }
                    _ => {}
                }
            }
            [Seg::Key(b"tcbLevels"), Seg::Idx(i), field @ ..] => {
                let i = *i;
                if i >= MAX_LEVELS {
                    return Err(Error::Malformed("too many TCB levels"));
                }
                n_levels = n_levels.max(i + 1);
                let at = LEVELS + i * LEVEL_LEN;
                let s = &mut level_seen[i];
                match field {
                    [Seg::Key(b"tcb"), Seg::Key(b"sgxtcbcomponents"), Seg::Idx(k), Seg::Key(b"svn")] if *k < 16 => {
                        once(s, *k as u32)?;
                        out[at + L_SGX + k] = num::<u8>(v)?;
                    }
                    [Seg::Key(b"tcb"), Seg::Key(b"tdxtcbcomponents"), Seg::Idx(k), Seg::Key(b"svn")] if *k < 16 => {
                        once(s, 16 + *k as u32)?;
                        out[at + L_TDX + k] = num::<u8>(v)?;
                    }
                    [Seg::Key(b"tcb"), Seg::Key(b"sgxtcbcomponents" | b"tdxtcbcomponents"), Seg::Idx(_), Seg::Key(b"svn")] => {
                        return Err(Error::Malformed("more than 16 TCB components"));
                    }
                    [Seg::Key(b"tcb"), Seg::Key(b"pcesvn")] => {
                        once(s, 32)?;
                        put(out, at + L_PCESVN, &num::<u16>(v)?.to_le_bytes());
                    }
                    [Seg::Key(b"tcbDate")] => {
                        once(s, 33)?;
                        put(out, at + L_DATE, &crate::time::iso8601(text(v)?)?.to_le_bytes());
                    }
                    [Seg::Key(b"tcbStatus")] => {
                        once(s, 34)?;
                        out[at + L_STATUS] = status(text(v)?)?;
                    }
                    [Seg::Key(b"advisoryIDs"), Seg::Idx(k)] => {
                        take_advisory(&mut out[at + L_ADVISORIES..at + LEVEL_LEN], &mut level_adv[i], *k, v)?;
                    }
                    _ => {}
                }
            }
            _ => {}
        }
        Ok(())
    })?;
    // id, version, both dates, fmspc, evaluation number and the module's three fields are required.
    if seen & 0b11_1011_1111 != 0b11_1011_1111 || n_levels == 0 {
        return Err(bad);
    }
    if level_seen[..n_levels].iter().any(|s| *s != (1 << 35) - 1) {
        return Err(Error::Malformed("TCB level incomplete"));
    }
    for m in 0..n_modules {
        if module_seen[m] != 0b1111 || module_levels[m] == 0 || mlevel_seen[m][..module_levels[m]].iter().any(|s| *s != 0b111) {
            return Err(Error::Malformed("TDX module identity incomplete"));
        }
        out[MODULES + m * MODULE_LEN + M_N_LEVELS] = module_levels[m] as u8;
    }
    out[N_LEVELS] = n_levels as u8;
    out[N_MODULES] = n_modules as u8;
    // Highest first: SGX SVNs, then PCE SVN, then TDX SVNs (insertion sort, stable).
    let key = |o: &[u8], i: usize| {
        let l = &o[LEVELS + i * LEVEL_LEN..LEVELS + (i + 1) * LEVEL_LEN];
        let mut k = [0u8; 34];
        k[..16].copy_from_slice(&l[L_SGX..L_SGX + 16]);
        k[16] = l[L_PCESVN + 1];
        k[17] = l[L_PCESVN];
        k[18..].copy_from_slice(&l[L_TDX..L_TDX + 16]);
        k
    };
    for i in 1..n_levels {
        let mut j = i;
        while j > 0 && key(out, j - 1) < key(out, j) {
            let (a, b) = out[LEVELS + (j - 1) * LEVEL_LEN..LEVELS + (j + 1) * LEVEL_LEN].split_at_mut(LEVEL_LEN);
            a.swap_with_slice(b);
            j -= 1;
        }
    }
    Ok(())
}

fn bounded(issue: i64, next_update: i64, eval: u32) -> Result<()> {
    if next_update < issue || next_update - issue > crate::MAX_COLLATERAL_VALIDITY_S {
        return Err(Error::Malformed("collateral validity longer than Intel issues"));
    }
    if eval > crate::MAX_TCB_EVAL {
        return Err(Error::Malformed("TCB evaluation number beyond what Intel issues"));
    }
    Ok(())
}

fn once_u8(seen: &mut u8, bit: u32) -> Result<()> {
    if *seen & (1 << bit) != 0 {
        return Err(Error::Malformed("duplicate field"));
    }
    *seen |= 1 << bit;
    Ok(())
}

fn i64_at(b: &[u8], at: usize) -> i64 {
    i64::from_le_bytes(b[at..at + 8].try_into().expect("8"))
}

fn u32_at(b: &[u8], at: usize) -> u32 {
    u32::from_le_bytes(b[at..at + 4].try_into().expect("4"))
}

/// One platform TCB level of a [`TcbInfo`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Level<'a> {
    pub sgx: &'a [u8],
    pub pce_svn: u16,
    pub tdx: &'a [u8],
    pub date: i64,
    pub status: u8,
    pub advisories: Advisories<'a>,
}

/// A TDX module identity of a [`TcbInfo`].
#[derive(Clone, Copy, Debug)]
pub struct Module<'a> {
    pub version: u8,
    pub mrsigner: &'a [u8],
    pub attributes: &'a [u8],
    pub attributes_mask: &'a [u8],
    levels: &'a [u8],
}

impl Module<'_> {
    /// The module's levels, highest first as Intel lists them: (ISVSVN, date, status, advisories).
    pub fn levels(&self) -> impl Iterator<Item = (u8, i64, u8, Advisories<'_>)> + '_ {
        self.levels.chunks_exact(tcb_info::MODULE_LEVEL_LEN).map(|l| (l[0], i64_at(l, 1), l[9], Advisories(&l[tcb_info::ML_ADVISORIES..])))
    }
}

impl<'a> TcbInfo<'a> {
    /// Stored bytes, checked for layout and counts.
    pub fn new(b: &'a [u8]) -> Result<Self> {
        use tcb_info::*;
        if b.len() != LEN || b[0] != LAYOUT || usize::from(b[N_LEVELS]) > MAX_LEVELS || usize::from(b[N_MODULES]) > MAX_MODULES || b[N_LEVELS] == 0 {
            return Err(Error::Malformed("stored TCB info"));
        }
        if (0..usize::from(b[N_MODULES])).any(|m| usize::from(b[MODULES + m * MODULE_LEN + M_N_LEVELS]) > MAX_MODULE_LEVELS) {
            return Err(Error::Malformed("stored TCB info"));
        }
        Ok(Self(b))
    }

    #[must_use]
    pub fn fmspc(&self) -> [u8; 6] {
        self.0[tcb_info::FMSPC..tcb_info::FMSPC + 6].try_into().expect("6")
    }

    #[must_use]
    pub fn eval(&self) -> u32 {
        u32_at(self.0, tcb_info::EVAL)
    }

    #[must_use]
    pub fn issue(&self) -> i64 {
        i64_at(self.0, tcb_info::ISSUE)
    }

    #[must_use]
    pub fn next_update(&self) -> i64 {
        i64_at(self.0, tcb_info::NEXT_UPDATE)
    }

    /// Issued at or before `now`, and not past its next update.
    pub fn current(&self, now: i64) -> Result<()> {
        if now < self.issue() || now > self.next_update() {
            return Err(Error::Expired("TCB info"));
        }
        Ok(())
    }

    /// Within what Intel issues: a validity of at most [`crate::MAX_COLLATERAL_VALIDITY_S`] and an
    /// evaluation number of at most [`crate::MAX_TCB_EVAL`]. Checked when a document is taken.
    pub fn bounded(&self) -> Result<()> {
        bounded(self.issue(), self.next_update(), self.eval())
    }

    #[must_use]
    pub fn base_module(&self) -> (&'a [u8], &'a [u8], &'a [u8]) {
        use tcb_info::*;
        (
            &self.0[MODULE_MRSIGNER..MODULE_MRSIGNER + 48],
            &self.0[MODULE_ATTRIBUTES..MODULE_ATTRIBUTES + 8],
            &self.0[MODULE_ATTRIBUTES_MASK..MODULE_ATTRIBUTES_MASK + 8],
        )
    }

    pub fn levels(&self) -> impl Iterator<Item = Level<'a>> {
        use tcb_info::*;
        let b = self.0;
        b[LEVELS..LEVELS + usize::from(b[N_LEVELS]) * LEVEL_LEN].chunks_exact(LEVEL_LEN).map(|l| Level {
            sgx: &l[L_SGX..L_SGX + 16],
            pce_svn: u16::from_le_bytes([l[L_PCESVN], l[L_PCESVN + 1]]),
            tdx: &l[L_TDX..L_TDX + 16],
            date: i64_at(l, L_DATE),
            status: l[L_STATUS],
            advisories: Advisories(&l[L_ADVISORIES..]),
        })
    }

    pub fn modules(&self) -> impl Iterator<Item = Module<'a>> {
        use tcb_info::*;
        let b = self.0;
        b[MODULES..MODULES + usize::from(b[N_MODULES]) * MODULE_LEN].chunks_exact(MODULE_LEN).map(|m| Module {
            version: m[M_VERSION],
            mrsigner: &m[M_MRSIGNER..M_MRSIGNER + 48],
            attributes: &m[M_ATTRIBUTES..M_ATTRIBUTES + 8],
            attributes_mask: &m[M_ATTRIBUTES_MASK..M_ATTRIBUTES_MASK + 8],
            levels: &m[M_LEVELS..M_LEVELS + usize::from(m[M_N_LEVELS]) * MODULE_LEVEL_LEN],
        })
    }

    /// Whether `self` may replace `old` (same FMSPC): strictly newer, and an evaluation number not
    /// lower. Older collateral is never accepted once newer is held, and of Intel's two sets
    /// (`standard`, which lags a year, and `early`) the one with the higher number stays: once
    /// anyone has posted the `early` set, the `standard` one is refused. The order does not bind
    /// when the held document's signer is no longer usable ([`replaces`]).
    #[must_use]
    pub fn supersedes(&self, old: &TcbInfo<'_>) -> bool {
        self.fmspc() == old.fmspc() && self.issue() > old.issue() && self.eval() >= old.eval()
    }
}

/// Parsed and stored QE identity.
#[derive(Clone, Copy)]
pub struct QeIdentity<'a>(pub &'a [u8]);

/// Parse Intel's TD QE identity JSON (the signed `enclaveIdentity` body) into `out`
/// ([`qe_identity::LEN`] bytes).
pub fn parse_qe_identity(doc: &[u8], out: &mut [u8; qe_identity::LEN]) -> Result<()> {
    use qe_identity::*;
    out.fill(0);
    out[0] = LAYOUT;
    let mut seen = 0u64;
    let mut n_levels = 0usize;
    let mut level_seen = [0u8; MAX_LEVELS];
    let mut level_adv = [0u16; MAX_LEVELS];
    json::walk(doc, |p, v| {
        match p.segs() {
            [Seg::Key(b"id")] => {
                once(&mut seen, 0)?;
                if text(v)? != b"TD_QE" {
                    return Err(Error::Mismatch("QE identity is not TD_QE"));
                }
            }
            [Seg::Key(b"version")] => {
                once(&mut seen, 1)?;
                if !matches!(num::<u32>(v)?, 2 | 3) {
                    return Err(Error::Malformed("QE identity version"));
                }
            }
            [Seg::Key(b"issueDate")] => {
                once(&mut seen, 2)?;
                put(out, ISSUE, &crate::time::iso8601(text(v)?)?.to_le_bytes());
            }
            [Seg::Key(b"nextUpdate")] => {
                once(&mut seen, 3)?;
                put(out, NEXT_UPDATE, &crate::time::iso8601(text(v)?)?.to_le_bytes());
            }
            [Seg::Key(b"tcbEvaluationDataNumber")] => {
                once(&mut seen, 4)?;
                put(out, EVAL, &num::<u32>(v)?.to_le_bytes());
            }
            [Seg::Key(b"miscselect")] => {
                once(&mut seen, 5)?;
                put(out, MISCSELECT, &json::hex::<4>(text(v)?)?);
            }
            [Seg::Key(b"miscselectMask")] => {
                once(&mut seen, 6)?;
                put(out, MISCSELECT_MASK, &json::hex::<4>(text(v)?)?);
            }
            [Seg::Key(b"attributes")] => {
                once(&mut seen, 7)?;
                put(out, ATTRIBUTES, &json::hex::<16>(text(v)?)?);
            }
            [Seg::Key(b"attributesMask")] => {
                once(&mut seen, 8)?;
                put(out, ATTRIBUTES_MASK, &json::hex::<16>(text(v)?)?);
            }
            [Seg::Key(b"mrsigner")] => {
                once(&mut seen, 9)?;
                put(out, MRSIGNER, &json::hex::<32>(text(v)?)?);
            }
            [Seg::Key(b"isvprodid")] => {
                once(&mut seen, 10)?;
                put(out, ISVPRODID, &num::<u16>(v)?.to_le_bytes());
            }
            [Seg::Key(b"tcbLevels"), Seg::Idx(i), field @ ..] => {
                let i = *i;
                if i >= MAX_LEVELS {
                    return Err(Error::Malformed("too many QE levels"));
                }
                n_levels = n_levels.max(i + 1);
                let at = LEVELS + i * LEVEL_LEN;
                match field {
                    [Seg::Key(b"tcb"), Seg::Key(b"isvsvn")] => {
                        once_u8(&mut level_seen[i], 0)?;
                        put(out, at, &num::<u16>(v)?.to_le_bytes());
                    }
                    [Seg::Key(b"tcbDate")] => {
                        once_u8(&mut level_seen[i], 1)?;
                        put(out, at + 2, &crate::time::iso8601(text(v)?)?.to_le_bytes());
                    }
                    [Seg::Key(b"tcbStatus")] => {
                        once_u8(&mut level_seen[i], 2)?;
                        out[at + 10] = qe_status(text(v)?)?;
                    }
                    [Seg::Key(b"advisoryIDs"), Seg::Idx(k)] => {
                        take_advisory(&mut out[at + L_ADVISORIES..at + LEVEL_LEN], &mut level_adv[i], *k, v)?;
                    }
                    _ => {}
                }
            }
            _ => {}
        }
        Ok(())
    })?;
    if seen != (1 << 11) - 1 || n_levels == 0 || level_seen[..n_levels].iter().any(|s| *s != 0b111) {
        return Err(Error::Malformed("QE identity incomplete"));
    }
    out[N_LEVELS] = n_levels as u8;
    Ok(())
}

impl<'a> QeIdentity<'a> {
    pub fn new(b: &'a [u8]) -> Result<Self> {
        use qe_identity::*;
        if b.len() != LEN || b[0] != LAYOUT || b[N_LEVELS] == 0 || usize::from(b[N_LEVELS]) > MAX_LEVELS {
            return Err(Error::Malformed("stored QE identity"));
        }
        Ok(Self(b))
    }

    fn field(&self, at: usize, n: usize) -> &'a [u8] {
        &self.0[at..at + n]
    }

    #[must_use]
    pub fn eval(&self) -> u32 {
        u32_at(self.0, qe_identity::EVAL)
    }

    #[must_use]
    pub fn issue(&self) -> i64 {
        i64_at(self.0, qe_identity::ISSUE)
    }

    #[must_use]
    pub fn next_update(&self) -> i64 {
        i64_at(self.0, qe_identity::NEXT_UPDATE)
    }

    pub fn current(&self, now: i64) -> Result<()> {
        if now < self.issue() || now > self.next_update() {
            return Err(Error::Expired("QE identity"));
        }
        Ok(())
    }

    /// As [`TcbInfo::bounded`].
    pub fn bounded(&self) -> Result<()> {
        bounded(self.issue(), self.next_update(), self.eval())
    }

    #[must_use]
    pub fn mrsigner(&self) -> &'a [u8] {
        self.field(qe_identity::MRSIGNER, 32)
    }

    #[must_use]
    pub fn isvprodid(&self) -> u16 {
        u16::from_le_bytes([self.0[qe_identity::ISVPRODID], self.0[qe_identity::ISVPRODID + 1]])
    }

    /// (value, mask) of MISCSELECT and of ATTRIBUTES.
    #[must_use]
    pub fn miscselect(&self) -> (&'a [u8], &'a [u8]) {
        (self.field(qe_identity::MISCSELECT, 4), self.field(qe_identity::MISCSELECT_MASK, 4))
    }

    #[must_use]
    pub fn attributes(&self) -> (&'a [u8], &'a [u8]) {
        (self.field(qe_identity::ATTRIBUTES, 16), self.field(qe_identity::ATTRIBUTES_MASK, 16))
    }

    /// (ISVSVN, date, status, advisories), highest first as Intel lists them.
    pub fn levels(&self) -> impl Iterator<Item = (u16, i64, u8, Advisories<'a>)> + 'a {
        use qe_identity::*;
        let b = self.0;
        b[LEVELS..LEVELS + usize::from(b[N_LEVELS]) * LEVEL_LEN]
            .chunks_exact(LEVEL_LEN)
            .map(|l| (u16::from_le_bytes([l[0], l[1]]), i64_at(l, 2), l[10], Advisories(&l[L_ADVISORIES..])))
    }

    #[must_use]
    pub fn supersedes(&self, old: &QeIdentity<'_>) -> bool {
        self.issue() > old.issue() && self.eval() >= old.eval()
    }
}

/// Whether a document that [`TcbInfo::supersedes`] (or [`QeIdentity::supersedes`], `newer`)
/// decides may replace a held one signed by `held_signer`, at `now` under the current root CRL:
/// yes if it is newer, and yes whatever its date and number if the held one's signer is revoked
/// or expired. A stolen TCB Signing key can post a document dated now with the highest number;
/// once Intel revokes that key the document stops counting ([`crate::verify::check`] rechecks the
/// signer) and, by this rule, stops blocking Intel's own (review A3).
#[must_use]
pub fn replaces(newer: bool, held_signer: &Ca<'_>, now: i64, root_crl: &x509::Crl<'_>) -> bool {
    newer || held_signer.usable(now, root_crl).is_err()
}

/// What kind of Intel CA a [`CaRecord`] holds, from its subject CN.
pub const CA_PLATFORM: u8 = 1;
pub const CA_PROCESSOR: u8 = 2;
pub const CA_TCB_SIGNING: u8 = 3;

/// An Intel CA certificate checked under the root: kind, key, validity, serial.
pub mod ca_record {
    pub const KIND: usize = 0; // u8
    pub const KEY: usize = 1; // 64
    pub const NOT_BEFORE: usize = 65; // i64
    pub const NOT_AFTER: usize = 73; // i64
    pub const SERIAL_LEN: usize = 81; // u8
    pub const SERIAL: usize = 82; // 20
    pub const LEN: usize = 102;
}

/// Check an intermediate certificate under the Intel root (`root_key`) at `now` and make its
/// [`ca_record`]. Only the PCK Platform CA, the PCK Processor CA and TCB Signing are taken.
pub fn ca_record(der: &[u8], root_key: &[u8; 64], now: i64, ecdsa: &impl P256) -> Result<[u8; ca_record::LEN]> {
    let c = Cert::parse(der)?;
    c.check(x509::CN_ROOT, root_key, now, ecdsa)?;
    let kind = match c.subject_cn {
        x509::CN_PLATFORM_CA => CA_PLATFORM,
        x509::CN_PROCESSOR_CA => CA_PROCESSOR,
        x509::CN_TCB_SIGNING => CA_TCB_SIGNING,
        _ => return Err(Error::Mismatch("not an Intel intermediate CA")),
    };
    let mut r = [0u8; ca_record::LEN];
    r[ca_record::KIND] = kind;
    put(&mut r, ca_record::KEY, &c.key);
    put(&mut r, ca_record::NOT_BEFORE, &c.not_before.to_le_bytes());
    put(&mut r, ca_record::NOT_AFTER, &c.not_after.to_le_bytes());
    r[ca_record::SERIAL_LEN] = c.serial.len() as u8;
    put(&mut r, ca_record::SERIAL, c.serial);
    Ok(r)
}

/// A stored [`ca_record`].
#[derive(Clone, Copy)]
pub struct Ca<'a>(pub &'a [u8]);

impl<'a> Ca<'a> {
    pub fn new(b: &'a [u8]) -> Result<Self> {
        if b.len() != ca_record::LEN || !matches!(b[0], CA_PLATFORM | CA_PROCESSOR | CA_TCB_SIGNING) || usize::from(b[ca_record::SERIAL_LEN]) > 20 {
            return Err(Error::Malformed("stored CA"));
        }
        Ok(Self(b))
    }

    #[must_use]
    pub fn kind(&self) -> u8 {
        self.0[0]
    }

    #[must_use]
    pub fn cn(&self) -> &'static [u8] {
        match self.kind() {
            CA_PLATFORM => x509::CN_PLATFORM_CA,
            CA_PROCESSOR => x509::CN_PROCESSOR_CA,
            _ => x509::CN_TCB_SIGNING,
        }
    }

    #[must_use]
    pub fn key(&self) -> [u8; 64] {
        self.0[ca_record::KEY..ca_record::KEY + 64].try_into().expect("64")
    }

    #[must_use]
    pub fn serial(&self) -> &'a [u8] {
        &self.0[ca_record::SERIAL..ca_record::SERIAL + usize::from(self.0[ca_record::SERIAL_LEN])]
    }

    /// Within its validity at `now`, and not on the root's CRL `root_crl` (already checked, current).
    pub fn usable(&self, now: i64, root_crl: &x509::Crl<'_>) -> Result<()> {
        if now < i64_at(self.0, ca_record::NOT_BEFORE) || now > i64_at(self.0, ca_record::NOT_AFTER) {
            return Err(Error::Expired("CA certificate"));
        }
        if root_crl.serials().any(|s| s == self.serial()) {
            return Err(Error::Revoked);
        }
        Ok(())
    }
}
