//! The published seat images and platforms (`seat/image/RELEASES.json`, format 3), each checked
//! here from its evidence, and the lists an application keeps to them (`pqtlsn-sol measurements`).
//!
//! An application accepts an attested seat iff its image is listed, its platform is listed, and
//! Intel appraised its machine at least as well as the floors ask (`pqtlsn_sol_wire::accept`).
//!
//! * An **image** entry is a seat image built by `seat/image/build.sh` from a commit of this
//!   repository: its RTMR1, RTMR2, RTMR3, MRCONFIGID and MROWNERCONFIG and their hash
//!   (`pqtlsn_attest::binding::image`). The hash is computed here from the registers. The registers
//!   are the build's: `seat/image/verify.sh <deployment> <commit>` rebuilds the commit and compares
//!   (a rebuild is minutes of a Linux machine, so this module does not run it). A quote of a boot
//!   of the image (`seen`) is checked here too: Intel's signature chain over it, and its registers.
//! * A **platform** entry is a firmware build on a machine type: MRTD, RTMR0, TDATTRIBUTES, XFAM
//!   and their hash (`binding::platform`), with the evidence of one boot: its quote, checked here
//!   against Intel's collateral at the time the entry names (`pqtlsn_attest::host::check_quote`:
//!   the PCK chain to Intel's root, the CRLs, the QE identity, the machine's TCB level); the TD's
//!   boot event log, replayed here to the quote's four RTMRs; and Google's launch endorsement of the
//!   firmware ([`crate::endorsement`]): signed under a certificate Google's pinned root signed,
//!   valid at the entry's `checked_at`, its signed TDX measurements including the MRTD.
//!
//! What a platform entry vouches for: that a genuine Intel TDX module ran a TD whose firmware is
//! that MRTD (Google's TDVF build, by its endorsement), configured and given ACPI tables as that
//! RTMR0 records (the cloud's ordinary ones for that machine type), with those TD attributes and
//! XFAM. The firmware is what extends RTMR1 and RTMR2 while it boots, so the image pin means the
//! image ran only on a listed platform: there is no "any platform".
//!
//! Nothing here trusts what the JSON merely states: an entry whose evidence does not give its
//! values refuses the whole file.

use crate::consumer::ConsumerIx;
use crate::profile::Res;
use crate::sentry::{Lists, SentryIx};
use pqtlsn_attest::host::{self, CollateralV3, HostP256, HostSha};
use pqtlsn_attest::quote::{td, Quote};
use pqtlsn_attest::{binding, P256};
use pqtlsn_crypto::hex;
use pqtlsn_sol_consumer::attested_policy as P;
use pqtlsn_sol_seat::chain::base58;
use pqtlsn_sol_seat::soltx::{Address, Instruction};
use pqtlsn_sol_wire::accept::{Accept, MAX_LISTED};
use serde_json::Value;
use std::path::{Path, PathBuf};

/// The format this module reads.
pub const FORMAT: u64 = 3;

/// A withdrawal: from when, and why.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Withdrawn {
    pub date: String,
    pub reason: String,
}

/// An image entry, its hash computed from its registers.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Image {
    pub deployment: String,
    pub commit: String,
    pub date: String,
    pub image: [u8; 32],
    pub withdrawn: Option<Withdrawn>,
}

/// A platform entry, checked from its evidence.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Platform {
    pub name: String,
    pub machine_type: String,
    pub first_seen: String,
    pub platform: [u8; 32],
    pub mrtd: [u8; 48],
    /// Intel's appraisal of the evidence's machine at the entry's `checked_at`.
    pub tcb_status: u8,
    pub tcb_date: i64,
    pub tcb_eval: u32,
    pub withdrawn: Option<Withdrawn>,
}

/// A release file, every entry checked.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Releases {
    pub images: Vec<Image>,
    pub platforms: Vec<Platform>,
}

fn field<'a>(v: &'a Value, k: &str, what: &str) -> Res<&'a Value> {
    v.get(k).ok_or(format!("{what}: no {k}"))
}

fn text(v: &Value, k: &str, what: &str) -> Res<String> {
    field(v, k, what)?.as_str().map(str::to_string).ok_or(format!("{what}: {k} is not a string"))
}

fn hexn<const N: usize>(v: &Value, k: &str, what: &str) -> Res<[u8; N]> {
    let s = text(v, k, what)?;
    if s.len() != 2 * N || s.bytes().any(|c| !matches!(c, b'0'..=b'9' | b'a'..=b'f')) {
        return Err(format!("{what}: {k} is {} lowercase hex digits", 2 * N));
    }
    pqtlsn_crypto::parse_hex_array::<N>(&s).ok_or(format!("{what}: {k} is not hex"))
}

fn date(s: &str) -> bool {
    crate::cli::parse_date(s).is_ok() && s.len() == 10
}

fn withdrawn(v: &Value, since: &str, what: &str) -> Res<Option<Withdrawn>> {
    let Some(w) = v.get("withdrawn") else { return Ok(None) };
    let o = w.as_object().ok_or(format!("{what}: withdrawn is an object"))?;
    if o.len() != 2 {
        return Err(format!("{what}: withdrawn holds date and reason, nothing else"));
    }
    let (d, reason) = (text(w, "date", what)?, text(w, "reason", what)?);
    if !date(&d) || d.as_str() < since || reason.trim().is_empty() {
        return Err(format!("{what}: withdrawn is a YYYY-MM-DD date not before {since} and a reason"));
    }
    Ok(Some(Withdrawn { date: d, reason }))
}

fn read(dir: &Path, f: &str, what: &str) -> Res<Vec<u8>> {
    if f.contains("..") || f.starts_with('/') {
        return Err(format!("{what}: {f} is not a file under the release file's directory"));
    }
    std::fs::read(dir.join(f)).map_err(|e| format!("{what}: {}: {e}", dir.join(f).display()))
}

/// `SHA-256(binding::IMAGE_DOMAIN ‖ registers)`: the image of the five registers.
#[must_use]
pub fn image_of(regs: [&[u8; 48]; 5]) -> [u8; 32] {
    let mut m = binding::IMAGE_DOMAIN.to_vec();
    regs.iter().for_each(|r| m.extend_from_slice(&r[..]));
    pqtlsn_crypto::sha2::sha256(&m)
}

/// The four RTMRs a TD's CCEL event log replays to: each the SHA-384 fold of the SHA-384 digests of
/// its events (`EV_NO_ACTION` left out), as the TDX module extends them. `None` if `log` is not a
/// CCEL log (a spec-id header, then events in the crypto-agile format).
#[must_use]
pub fn replay(log: &[u8]) -> Option<[[u8; 48]; 4]> {
    let u32_at = |o: usize| log.get(o..o + 4).map(|b| u32::from_le_bytes(b.try_into().expect("4")));
    let u16_at = |o: usize| log.get(o..o + 2).map(|b| u16::from_le_bytes(b.try_into().expect("2")));
    if log.get(..4)? != [1, 0, 0, 0] {
        return None;
    }
    let mut off = 32usize.checked_add(u32_at(28)? as usize)?;
    let mut regs = [[0u8; 48]; 4];
    while off + 12 <= log.len() {
        let (reg, typ, count) = (u32_at(off)?, u32_at(off + 4)?, u32_at(off + 8)?);
        if reg == u32::MAX || count == 0 || count > 4 {
            break;
        }
        let mut o = off + 12;
        let mut sha384: Option<&[u8]> = None;
        for _ in 0..count {
            let size = match u16_at(o)? {
                0x4 => 20,
                0xB => 32,
                0xC => 48,
                0xD => 64,
                _ => return None,
            };
            if u16_at(o)? == 0xC {
                sha384 = Some(log.get(o + 2..o + 2 + size)?);
            }
            o += 2 + size;
        }
        let size = u32_at(o)? as usize;
        log.get(o + 4..o + 4 + size)?;
        if (1..=4).contains(&reg) && typ != 0x3 {
            let r = &mut regs[reg as usize - 1];
            *r = pqtlsn_crypto::sha2::sha384(&[&r[..], sha384?].concat());
        }
        off = o + 4 + size;
    }
    Some(regs)
}

fn mr48(q: &Quote<'_>, at: usize) -> [u8; 48] {
    q.mr(at).try_into().expect("48")
}

/// Intel's signatures over `quote` alone, with no collateral: its PCK chain ends at Intel's root,
/// each certificate is signed by the next, the QE report by the PCK key and binding the
/// attestation key, the TD report by the attestation key. What an image's `seen` boot needs: its
/// registers are a genuine TD's.
fn signed_by_intel(quote: &[u8], what: &str) -> Res<()> {
    use pqtlsn_attest::x509::Cert;
    let q = Quote::parse(quote).map_err(|e| format!("{what}: quote: {e:?}"))?;
    let (leaf, ca) = host::pck_chain(&q, &pqtlsn_attest::INTEL_SGX_ROOT_CA_KEY).map_err(|e| format!("{what}: {e:?}"))?;
    let (leaf, ca) = (Cert::parse(&leaf).map_err(|e| format!("{what}: {e:?}"))?, Cert::parse(&ca).map_err(|e| format!("{what}: {e:?}"))?);
    let rd = &q.qe_report[320..384];
    let ok = HostP256.verify(&pqtlsn_attest::INTEL_SGX_ROOT_CA_KEY, ca.tbs, &ca.sig)
        && HostP256.verify(&ca.key, leaf.tbs, &leaf.sig)
        && HostP256.verify(&leaf.key, q.qe_report, &q.qe_sig)
        && rd[..32] == pqtlsn_crypto::sha2::sha256(&[&q.ak[..], q.qe_auth].concat())
        && rd[32..].iter().all(|&b| b == 0)
        && HostP256.verify(&q.ak, q.signed, &q.sig);
    if ok {
        Ok(())
    } else {
        Err(format!("{what}: a signature of the quote's chain does not verify under Intel's root"))
    }
}

fn image(dir: &Path, v: &Value) -> Res<Image> {
    let (deployment, commit) = (text(v, "deployment", "an image")?, text(v, "commit", "an image")?);
    let what = format!("image {deployment}@{}", commit.get(..12).unwrap_or(&commit));
    let regs: [[u8; 48]; 5] = [
        hexn(v, "rtmr1", &what)?,
        hexn(v, "rtmr2", &what)?,
        hexn(v, "rtmr3", &what)?,
        hexn(v, "mrconfigid", &what)?,
        hexn(v, "mrownerconfig", &what)?,
    ];
    let stated: [u8; 32] = hexn(v, "image", &what)?;
    let computed = image_of([&regs[0], &regs[1], &regs[2], &regs[3], &regs[4]]);
    if computed != stated {
        return Err(format!("{what}: its registers give image {}, the entry states {}", hex(&computed), hex(&stated)));
    }
    hexn::<20>(v, "commit", &what)?;
    hexn::<32>(v, "seat_efi_sha256", &what)?;
    let d = text(v, "date", &what)?;
    if !date(&d) {
        return Err(format!("{what}: date is YYYY-MM-DD"));
    }
    for s in v.get("seen").and_then(Value::as_array).into_iter().flatten() {
        let f = s.as_str().ok_or(format!("{what}: seen lists files"))?;
        let quote = read(dir, f, &what)?;
        signed_by_intel(&quote, &format!("{what}, seen {f}"))?;
        let q = Quote::parse(&quote).map_err(|e| format!("{what}: {f}: {e:?}"))?;
        if binding::image(&HostSha, &q) != stated {
            return Err(format!("{what}: the boot {f} ran image {}, not this one", hex(&binding::image(&HostSha, &q))));
        }
    }
    Ok(Image { withdrawn: withdrawn(v, &d, &what)?, deployment, commit, date: d, image: stated })
}

fn platform(dir: &Path, v: &Value) -> Res<Platform> {
    let name = text(v, "name", "a platform")?;
    let what = format!("platform {name}");
    let (machine_type, first_seen) = (text(v, "machine_type", &what)?, text(v, "first_seen", &what)?);
    let (mrtd, rtmr0): ([u8; 48], [u8; 48]) = (hexn(v, "mrtd", &what)?, hexn(v, "rtmr0", &what)?);
    let (attrs, xfam): ([u8; 8], [u8; 8]) = (hexn(v, "td_attributes", &what)?, hexn(v, "xfam", &what)?);
    let stated: [u8; 32] = hexn(v, "platform", &what)?;
    if name != format!("{machine_type}/{}", &hex(&mrtd)[..8]) || !date(&first_seen) {
        return Err(format!("{what}: a platform is named <machine type>/<first 8 hex of MRTD> and has a first_seen date"));
    }
    let ev = field(v, "evidence", &what)?;
    let quote = read(dir, &text(ev, "quote", &what)?, &what)?;
    let q = Quote::parse(&quote).map_err(|e| format!("{what}: quote: {e:?}"))?;
    if mr48(&q, td::MRTD) != mrtd || mr48(&q, td::RTMR0) != rtmr0 || q.td_attributes() != attrs || q.xfam() != xfam {
        return Err(format!("{what}: its quote's MRTD, RTMR0, TDATTRIBUTES or XFAM is not the entry's"));
    }
    let computed = binding::platform(&HostSha, &q);
    if computed != stated {
        return Err(format!("{what}: its registers give platform {}, the entry states {}", hex(&computed), hex(&stated)));
    }
    let text_of = |b: Vec<u8>| String::from_utf8(b).map_err(|_| format!("{what}: collateral is not UTF-8"));
    let c =
        CollateralV3::from_json(&text_of(read(dir, &text(ev, "collateral", &what)?, &what)?)?).map_err(|e| format!("{what}: collateral: {e:?}"))?;
    let at = field(ev, "checked_at", &what)?.as_i64().ok_or(format!("{what}: checked_at is Unix seconds"))?;
    let rd: [u8; 64] = q.report_data().try_into().expect("64");
    let a = host::check_quote(&quote, &c, at, &rd).map_err(|e| format!("{what}: its quote does not pass Intel's verification at {at}: {e:?}"))?;
    let log = read(dir, &text(ev, "event_log", &what)?, &what)?;
    let regs = replay(&log).ok_or(format!("{what}: the event log is not a CCEL log"))?;
    for (i, r) in regs.iter().enumerate() {
        if *r != mr48(&q, td::RTMR0 + 48 * i) {
            return Err(format!("{what}: the event log replays RTMR{i} to {}, the quote reports {}", hex(r), hex(q.mr(td::RTMR0 + 48 * i))));
        }
    }
    let endorsement = read(dir, &text(ev, "launch_endorsement", &what)?, &what)?;
    crate::endorsement::check(&endorsement, &mrtd, at).map_err(|e| format!("{what}: launch endorsement: {e}"))?;
    Ok(Platform {
        withdrawn: withdrawn(v, &first_seen, &what)?,
        name,
        machine_type,
        first_seen,
        platform: stated,
        mrtd,
        tcb_status: a.status,
        tcb_date: a.tcb_date,
        tcb_eval: a.tcb_eval,
    })
}

impl Releases {
    /// The release file at `path`, every entry checked from its evidence (files relative to the
    /// file's directory). One entry that does not check refuses the file.
    pub fn load(path: &Path) -> Res<Self> {
        let text = std::fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
        let v: Value = serde_json::from_str(&text).map_err(|e| format!("{}: {e}", path.display()))?;
        if v.get("format").and_then(Value::as_u64) != Some(FORMAT) {
            return Err(format!("{}: not a release file of format {FORMAT}", path.display()));
        }
        let dir: PathBuf = path.parent().map_or_else(|| PathBuf::from("."), Path::to_path_buf);
        let list = |k: &str| v.get(k).and_then(Value::as_array).cloned().ok_or(format!("{}: no {k} list", path.display()));
        let images = list("images")?.iter().map(|e| image(&dir, e)).collect::<Res<Vec<_>>>()?;
        let platforms = list("platforms")?.iter().map(|e| platform(&dir, e)).collect::<Res<Vec<_>>>()?;
        for (i, x) in images.iter().enumerate() {
            if images[..i].iter().any(|y| (&y.deployment, &y.commit) == (&x.deployment, &x.commit)) {
                return Err(format!("image {}@{} listed twice", x.deployment, x.commit));
            }
        }
        for (i, x) in platforms.iter().enumerate() {
            if platforms[..i].iter().any(|y| y.name == x.name || y.platform == x.platform) {
                return Err(format!("platform {} listed twice", x.name));
            }
        }
        Ok(Self { images, platforms })
    }

    /// The images of `deployment` and the platforms in force (not withdrawn), newest first.
    #[must_use]
    pub fn current(&self, deployment: &str) -> (Vec<[u8; 32]>, Vec<[u8; 32]>) {
        let mut images: Vec<&Image> = self.images.iter().filter(|i| i.deployment == deployment && i.withdrawn.is_none()).collect();
        images.sort_by(|a, b| b.date.cmp(&a.date));
        let mut platforms: Vec<&Platform> = self.platforms.iter().filter(|p| p.withdrawn.is_none()).collect();
        platforms.sort_by(|a, b| b.first_seen.cmp(&a.first_seen));
        (images.iter().map(|i| i.image).collect(), platforms.iter().map(|p| p.platform).collect())
    }
}

/// The images and platforms that fit `room` entries, newest first, taken in turn (an image, a
/// platform, ...) so that a long list of one never crowds the other out; both empty if `room` is
/// below 2 or either list is empty (an image needs a platform).
#[must_use]
pub fn fit(images: &[[u8; 32]], platforms: &[[u8; 32]], room: usize, max_each: (usize, usize)) -> (Vec<[u8; 32]>, Vec<[u8; 32]>) {
    let (mut i, mut p) = (Vec::new(), Vec::new());
    if room < 2 || images.is_empty() || platforms.is_empty() {
        return (i, p);
    }
    let (mut ii, mut pp) = (images.iter().take(max_each.0), platforms.iter().take(max_each.1));
    loop {
        let mut took = false;
        if i.len() + p.len() < room {
            if let Some(x) = ii.next() {
                i.push(*x);
                took = true;
            }
        }
        if i.len() + p.len() < room {
            if let Some(x) = pp.next() {
                p.push(*x);
                took = true;
            }
        }
        if !took {
            return (i, p);
        }
    }
}

/// What `follow` makes of one application: its state, why, the lists it ends with, and the
/// transaction that brings it there (none when it is up to date or cannot change).
#[derive(Clone, Debug)]
pub struct Plan {
    pub app: &'static str,
    pub account: Address,
    /// `change`, `up to date`, `fixed` (lists that can no longer change) or `skipped`.
    pub state: &'static str,
    pub why: String,
    pub images: Vec<[u8; 32]>,
    pub platforms: Vec<[u8; 32]>,
    pub ix: Option<Instruction>,
}

impl Plan {
    fn new(app: &'static str, account: Address, state: &'static str, why: String) -> Self {
        Self { app, account, state, why, images: vec![], platforms: vec![], ix: None }
    }
}

fn same(a: &[[u8; 32]], b: &[[u8; 32]]) -> bool {
    a.len() == b.len() && a.iter().all(|x| b.contains(x))
}

fn chunks(l: &[u8]) -> Vec<[u8; 32]> {
    l.chunks_exact(32).map(|c| c.try_into().expect("32")).collect()
}

/// The upgrade authority a ProgramData account's bytes name (`None`: immutable, or not one).
#[must_use]
pub fn upgrade_authority(program_data: &[u8]) -> Option<Address> {
    let d = program_data;
    (d.len() >= 45 && d[..4] == [3, 0, 0, 0] && d[12] == 1).then(|| d[13..45].try_into().expect("32"))
}

/// The example consumer's attested policy (its bytes `policy`, if the consumer program owns an
/// account at [`ConsumerIx::policy`]) kept to `images` and `platforms` by `me`, which must be the
/// upgrade authority its program's ProgramData (`program_data`) names: `SetAttested` with the new
/// images and platforms (newest first, as many as the policy holds), every other field kept.
#[must_use]
pub fn plan_consumer(
    c: &ConsumerIx,
    me: &Address,
    policy: Option<&[u8]>,
    program_data: Option<&[u8]>,
    images: &[[u8; 32]],
    platforms: &[[u8; 32]],
) -> Plan {
    let at = c.policy();
    let Some(p) = policy.and_then(P::Policy::read) else { return Plan::new("consumer", at, "skipped", "no attested policy".into()) };
    match program_data.and_then(upgrade_authority) {
        Some(a) if a == *me => {}
        Some(a) => return Plan::new("consumer", at, "skipped", format!("its program's upgrade authority is {}, not you", base58(&a))),
        None => return Plan::new("consumer", at, "fixed", "its program is immutable: the policy can no longer change".into()),
    }
    let w = p.want();
    let (i, pl) = fit(images, platforms, P::MAX_IMAGES + P::MAX_PLATFORMS, (P::MAX_IMAGES, P::MAX_PLATFORMS));
    let mut plan = Plan { images: i.clone(), platforms: pl.clone(), ..Plan::new("consumer", at, "up to date", "its lists are the releases'".into()) };
    if same(&i, w.images) && same(&pl, w.platforms) {
        return plan;
    }
    let new = pqtlsn_sol_consumer::attested::AttestWant { images: &i, platforms: &pl, ..w };
    plan.ix = c.attested_policy(*me, &new, true);
    plan.state = "change";
    plan.why = format!("SetAttested: {} image(s), {} platform(s), the rest of the policy kept", i.len(), pl.len());
    plan
}

/// `me`'s registry sentry (its bytes `sentry`, if the sentry program owns `["sentry", me]`) kept to
/// `images` and `platforms`, if it takes seats by image: `SetTerms` with the new images and
/// platforms (newest first, as many as the room its seats and provers leave), its keys, seats,
/// provers, floors and age limit kept. `None` without a sentry.
#[must_use]
pub fn plan_sentry(sx: &SentryIx, me: &Address, sentry: Option<&[u8]>, images: &[[u8; 32]], platforms: &[[u8; 32]]) -> Option<Plan> {
    let at = sx.sentry(me);
    let v = pqtlsn_registry_sentry::SentryView::new(sentry?)?;
    let lists = Lists::of(&v.accept());
    if lists.images.is_empty() {
        return Some(Plan::new("sentry", at, "skipped", "it takes no seat by image (its seats are listed by address)".into()));
    }
    let room = MAX_LISTED - lists.seats.len() - lists.provers.len();
    let (i, pl) = fit(images, platforms, room, (MAX_LISTED, MAX_LISTED));
    let mut plan = Plan { images: i.clone(), platforms: pl.clone(), ..Plan::new("sentry", at, "up to date", "its lists are the releases'".into()) };
    if same(&i, &lists.images) && same(&pl, &lists.platforms) {
        return Some(plan);
    }
    let new = Lists { images: i, platforms: pl, ..lists };
    match crate::sentry::terms(v.max_age(), &chunks(v.spkis()), &new) {
        Ok(terms) => {
            plan.why = format!(
                "SetTerms: {} image(s), {} platform(s), its keys, seats, provers, floors and age limit kept",
                new.images.len(),
                new.platforms.len()
            );
            plan.ix = Some(sx.set_terms(*me, &terms));
            plan.state = "change";
        }
        Err(e) => (plan.state, plan.why) = ("skipped", e),
    }
    Some(plan)
}

/// An account whose lists are fixed at creation (`lists` as its program reads them), named `app`:
/// reported, never changed. `None` if it takes no seat by image.
#[must_use]
pub fn plan_fixed(app: &'static str, at: Address, lists: &Accept<'_>, images: &[[u8; 32]], platforms: &[[u8; 32]]) -> Option<Plan> {
    if lists.images.is_empty() {
        return None;
    }
    let (li, lp) = (chunks(lists.images), chunks(lists.platforms));
    let (mi, mp) = (images.iter().filter(|x| !li.contains(x)).count(), platforms.iter().filter(|x| !lp.contains(x)).count());
    let (state, why) = if mi + mp == 0 {
        ("up to date", "its lists, fixed at creation, hold the releases'".to_string())
    } else {
        ("fixed", format!("its lists are fixed at creation: {mi} released image(s) and {mp} platform(s) it does not take; a new one takes them"))
    };
    Some(Plan { images: li, platforms: lp, ..Plan::new(app, at, state, why) })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fit_takes_images_and_platforms_in_turn_newest_first() {
        let l = |n: u8| (0..n).map(|k| [k; 32]).collect::<Vec<_>>();
        assert_eq!(fit(&l(2), &l(3), 16, (4, 4)), (l(2), l(3)), "all fit");
        assert_eq!(fit(&l(5), &l(5), 16, (4, 4)), (l(4), l(4)), "each at most its maximum");
        assert_eq!(fit(&l(5), &l(1), 3, (16, 16)), (l(2), l(1)), "room 3: two images, one platform");
        assert_eq!(fit(&l(1), &l(5), 4, (16, 16)), (l(1), l(3)));
        assert_eq!(fit(&l(1), &l(1), 1, (16, 16)), (vec![], vec![]), "an image without a platform is nothing");
        assert_eq!(fit(&[], &l(1), 8, (16, 16)), (vec![], vec![]));
    }

    #[test]
    fn a_log_that_is_not_ccel_does_not_replay() {
        assert_eq!(replay(b"not a log"), None);
        assert_eq!(replay(&[1, 0, 0, 0]), None, "cut short");
    }
}
