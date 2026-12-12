//! Prints the account layouts of the programs built on sol-pqtlsn, for the explorer page
//! (`explorer/layouts-sol.json`), from each program crate's own offset constants:
//!
//! ```text
//! cd sol && cargo run -q -p pqtlsn-sol-client --example explorer_layouts > ../explorer/layouts-sol.json
//! ```
//!
//! Offsets are the crates' constants; widths are stated here and checked: fields sorted by offset
//! may not overlap and must end within the account's length. A struct stored whole (the sentry's
//! `Reading`) is found field by field through its own encoder, as `docs/LAYOUTS.md` finds the
//! statement's. CI checks the file is this output.

use pqtlsn_escrow as esc;
use pqtlsn_lockfile_attestation as la;
use pqtlsn_registry_sentry as sentry;
use sentry::layout::{artifact as art, sentry as snt};
use std::fmt::Write;

fn js(s: &str) -> String {
    let mut o = String::from("\"");
    for c in s.chars() {
        match c {
            '"' => o.push_str("\\\""),
            '\\' => o.push_str("\\\\"),
            c if (c as u32) < 0x20 => {
                let _ = write!(o, "\\u{:04x}", c as u32);
            }
            c => o.push(c),
        }
    }
    o.push('"');
    o
}

/// One account's table: `(name, offset, bytes, type)`, checked for overlap and against `len`.
fn table(title: &str, magic: &[u8; 8], len: usize, mut fields: Vec<(&str, usize, usize, &str)>) -> String {
    fields.sort_by_key(|f| f.1);
    let mut end = 8;
    for (n, at, w, _) in &fields {
        assert!(*at >= end, "{title}: {n} at {at} overlaps the field before it (ends at {end})");
        end = at + w;
    }
    assert!(end <= len, "{title}: fields run to {end}, past the length {len}");
    let f: Vec<String> = std::iter::once(("MAGIC", 0, 8, "8"))
        .chain(fields)
        .map(|(n, at, w, t)| format!("{{\"name\":{},\"at\":{at},\"len\":{w},\"ty\":{}}}", js(n), js(t)))
        .collect();
    format!("{{\"title\":{},\"magic\":{},\"len\":{len},\"fields\":[{}]}}", js(title), js(&String::from_utf8_lossy(magic)), f.join(","))
}

/// A record with no magic (a lockfile entry, a flag's evidence): `(name, offset, bytes, type)`,
/// contiguous from 0 to `len`.
fn record(title: &str, len: usize, mut fields: Vec<(&str, usize, usize, &str)>) -> String {
    fields.sort_by_key(|f| f.1);
    let mut end = 0;
    for (n, at, w, _) in &fields {
        assert_eq!(*at, end, "{title}: {n} does not follow the field before it");
        end = at + w;
    }
    assert_eq!(end, len, "{title}: fields end at {end}, not at the length {len}");
    let f: Vec<String> = fields.iter().map(|(n, at, w, t)| format!("{{\"name\":{},\"at\":{at},\"len\":{w},\"ty\":{}}}", js(n), js(t))).collect();
    format!("{{\"title\":{},\"len\":{len},\"fields\":[{}]}}", js(title), f.join(","))
}

/// `{"NAME": value, ..}` of integer constants.
fn consts(v: &[(&str, u64)]) -> String {
    let m: Vec<String> = v.iter().map(|(k, x)| format!("{}:{x}", js(k))).collect();
    format!("{{{}}}", m.join(","))
}

/// A struct's fields found through its encoder: each `(name, type, encoding with that field set)`
/// against the all-zero encoding; every byte must belong to exactly one field.
fn derived(title: &str, base: &[u8], fields: Vec<(&str, &str, Vec<u8>)>) -> String {
    let mut rows: Vec<(usize, usize, &str, &str)> = fields
        .iter()
        .map(|(n, t, e)| {
            let first = base.iter().zip(e).position(|(a, b)| a != b).expect("the field changed no byte");
            let last = base.iter().zip(e).rposition(|(a, b)| a != b).expect("the field changed no byte");
            (first, last + 1 - first, *n, *t)
        })
        .collect();
    rows.sort_by_key(|r| r.0);
    let mut end = 0;
    for (at, w, n, _) in &rows {
        assert_eq!(*at, end, "{title}: {n} does not follow the field before it");
        end = at + w;
    }
    // The last field may be narrower than its slot (a bool in a padded tail): the rest is unused.
    assert!(end <= base.len(), "{title}: fields run past the encoding");
    let f: Vec<String> = rows.iter().map(|(at, w, n, t)| format!("{{\"name\":{},\"at\":{at},\"len\":{w},\"ty\":{}}}", js(n), js(t))).collect();
    format!("{{\"title\":{},\"len\":{},\"fields\":[{}]}}", js(title), base.len(), f.join(","))
}

fn sentry_tables() -> Vec<(String, String)> {
    // Against a reading with an (all-zero) appraisal, so that each of its fields is found alone;
    // `attested` is the byte that taking it away clears.
    let zero = pqtlsn_sol_wire::accept::Appraisal::default();
    let reading = |g: &dyn Fn(&mut sentry::Reading)| {
        let mut r = sentry::Reading { appraisal: Some(zero), ..sentry::Reading::default() };
        g(&mut r);
        r.to_bytes().to_vec()
    };
    let base = sentry::Reading { appraisal: Some(zero), ..sentry::Reading::default() }.to_bytes();
    let x = [0xff; 32];
    let ap = |g: &dyn Fn(&mut pqtlsn_sol_wire::accept::Appraisal)| {
        let mut a = zero;
        g(&mut a);
        reading(&move |r| r.appraisal = Some(a))
    };
    let rd = derived(
        "Reading",
        &base,
        vec![
            ("request", "32 (address)", reading(&|r| r.request = x)),
            ("seat", "32 (address: the seat that served it)", reading(&|r| r.seat = x)),
            ("server_id", "32", reading(&|r| r.server_id = x)),
            ("checksum", "32 (SHA-256 of the .crate file)", reading(&|r| r.checksum = x)),
            ("submitter", "32 (address: the prover, the key that committed it)", reading(&|r| r.submitter = x)),
            ("created", "u64 (ns since the epoch)", reading(&|r| r.created = u64::MAX)),
            ("date", "u64 (the server's Date, unix s)", reading(&|r| r.date = u64::MAX)),
            ("slot", "u64 (the request concluded)", reading(&|r| r.slot = u64::MAX)),
            ("yanked", "u8 (bool)", reading(&|r| r.yanked = true)),
            ("attested", "u8 (1: the seat's attestation record named the four fields below when it was recorded)", reading(&|r| r.appraisal = None)),
            ("status", "u8 (Intel TCB status: 0 UpToDate, 1 SWHardeningNeeded)", ap(&|a| a.status = 0xff)),
            ("tcb_eval", "u32 (Intel TCB evaluation number)", ap(&|a| a.tcb_eval = u32::MAX)),
            ("tcb_date", "i64 (TCB date, unix s)", ap(&|a| a.tcb_date = -1)),
            ("measurement", "32 (what the attested seat runs)", ap(&|a| a.measurement = x)),
        ],
    );
    let r = sentry::Reading::LEN;
    let reading_ty = "Reading";
    vec![
        (
            "sentry".into(),
            table(
                "registry sentry",
                &snt::MAGIC,
                snt::LEN,
                vec![
                    ("ADMIN", snt::ADMIN, 32, "32 (address)"),
                    ("MAX_AGE", snt::MAX_AGE, 4, "u32 (s)"),
                    ("SOURCE", snt::SOURCE, 1, "u8"),
                    ("BUMP", snt::BUMP, 1, "u8"),
                    ("N_KEYS", snt::N_KEYS, 1, "u8"),
                    ("N_SEATS", snt::N_SEATS, 1, "u8"),
                    ("N_MEASUREMENTS", snt::N_MEASUREMENTS, 1, "u8"),
                    ("N_PROVERS", snt::N_PROVERS, 1, "u8"),
                    ("MAX_STATUS", snt::MAX_STATUS, 1, "u8 (highest TCB status taken)"),
                    ("MIN_TCB_EVAL", snt::MIN_TCB_EVAL, 4, "u32"),
                    ("MIN_TCB_DATE", snt::MIN_TCB_DATE, 8, "i64 (unix s)"),
                    ("NAME_LEN", snt::NAME_LEN, 1, "u8"),
                    ("SERVER_IDS", snt::SERVER_IDS, 32 * snt::MAX_KEYS, "32 x N_KEYS"),
                    ("SPKIS", snt::SPKIS, 32 * snt::MAX_KEYS, "32 x N_KEYS"),
                    ("SEATS", snt::SEATS, 32 * snt::MAX_LISTED, "32 x N_SEATS (addresses)"),
                    ("MEASUREMENTS", snt::MEASUREMENTS, 32 * snt::MAX_LISTED, "32 x N_MEASUREMENTS"),
                    ("PROVERS", snt::PROVERS, 32 * snt::MAX_LISTED, "32 x N_PROVERS (addresses)"),
                    ("NAME", snt::NAME, snt::MAX_NAME, "NAME_LEN bytes"),
                ],
            ),
        ),
        (
            "artifact".into(),
            table(
                "artifact (crate, version): these fields, then CRATE_LEN + VERSION_LEN bytes of names at NAMES; a first yank adds a Reading (the first yanked) after the names, a first alarm the artifact_alarm record after that",
                &art::MAGIC,
                art::NAMES,
                vec![
                    ("SENTRY", art::SENTRY, 32, "32 (address)"),
                    ("BUMP", art::BUMP, 1, "u8"),
                    ("CRATE_LEN", art::CRATE_LEN, 1, "u8"),
                    ("VERSION_LEN", art::VERSION_LEN, 1, "u8"),
                    ("ALARM", art::ALARM, 1, "u8"),
                    ("YANKED", art::YANKED, 1, "u8"),
                    ("COUNT", art::COUNT, 4, "u32"),
                    ("ALARM_COUNT", art::ALARM_COUNT, 4, "u32"),
                    ("FIRST", art::FIRST, r, reading_ty),
                    ("LATEST", art::LATEST, r, reading_ty),
                ],
            ),
        ),
        (
            "artifact_alarm".into(),
            record(
                "an artifact's first alarm, at NAMES + CRATE_LEN + VERSION_LEN + YANK_LEN",
                art::ALARM_LEN,
                vec![
                    ("ALARM_A", 0, r, "Reading (the stored one)"),
                    ("ALARM_B", r, r, "Reading"),
                    ("ALARM_SLOT", 2 * r, 8, "u64"),
                    ("ALARM_BY", 2 * r + 8, 32, "32 (address)"),
                ],
            ),
        ),
        ("reading".into(), rd),
        (
            "consts".into(),
            format!(
                "{{\"ALARM_CHANGED\":{},\"ALARM_REPUBLISHED\":{},\"SOURCE_CRATES_IO\":{},\"SOURCE_OSV\":{},\"NAMES\":{},\"YANK_LEN\":{},\"ALARM_LEN\":{}}}",
                sentry::ALARM_CHANGED,
                sentry::ALARM_REPUBLISHED,
                sentry::SOURCE_CRATES_IO,
                sentry::SOURCE_OSV,
                art::NAMES,
                art::YANK_LEN,
                art::ALARM_LEN
            ),
        ),
    ]
}

fn lockfile_tables() -> Vec<(String, String)> {
    use la::layout as L;
    use L::{entry as E, flag as F};
    vec![
        (
            "attestation".into(),
            table(
                "lockfile attestation (head; then N_ENTRIES entries of the entry table, then the names)",
                &L::MAGIC,
                L::HEAD_LEN,
                vec![
                    ("SUBJECT", L::SUBJECT, 32, "32 (address)"),
                    ("PAYER", L::PAYER, 32, "32 (address)"),
                    ("SENTRY", L::SENTRY, 32, "32 (address)"),
                    ("SENTRY_PROGRAM", L::SENTRY_PROGRAM, 32, "32 (address)"),
                    ("AUTHORITY", L::AUTHORITY, 32, "32 (address)"),
                    ("DIGEST", L::DIGEST, 32, "32"),
                    ("LOCKFILE_SHA256", L::LOCKFILE_SHA256, 32, "32"),
                    ("FAIL_REQUESTER", L::FAIL_REQUESTER, 32, "32 (address: the failing reading's requester; zero for a reused one)"),
                    ("SEATS", L::SEATS, 32 * L::MAX_LISTED, "32 x N_SEATS (addresses)"),
                    ("MEASUREMENTS", L::MEASUREMENTS, 32 * L::MAX_LISTED, "32 x N_MEASUREMENTS"),
                    ("PROVERS", L::PROVERS, 32 * L::MAX_LISTED, "32 x N_PROVERS (addresses)"),
                    ("STATE", L::STATE, 1, "u8"),
                    ("QUORUM", L::QUORUM, 1, "u8"),
                    ("N_SEATS", L::N_SEATS, 1, "u8"),
                    ("AUTHORITY_SIGNED", L::AUTHORITY_SIGNED, 1, "u8"),
                    ("ESCROW_BUMP", L::ESCROW_BUMP, 1, "u8"),
                    ("N_MEASUREMENTS", L::N_MEASUREMENTS, 1, "u8"),
                    ("N_PROVERS", L::N_PROVERS, 1, "u8"),
                    ("MAX_STATUS", L::FLOORS, 1, "u8 (highest TCB status taken)"),
                    ("MIN_TCB_EVAL", L::FLOORS + 1, 4, "u32"),
                    ("MIN_TCB_DATE", L::FLOORS + 5, 8, "i64 (unix s)"),
                    ("N_ENTRIES", L::N_ENTRIES, 2, "u16"),
                    ("POSTED", L::POSTED, 2, "u16"),
                    ("PRESENT", L::PRESENT, 2, "u16"),
                    ("OTHERS", L::OTHERS, 2, "u16"),
                    ("FAIL_ENTRY", L::FAIL_ENTRY, 4, "u32"),
                    ("HEAP_LEN", L::HEAP_LEN, 4, "u32"),
                    ("HEAP_USED", L::HEAP_USED, 4, "u32"),
                    ("BOUNTY", L::BOUNTY, 8, "u64"),
                    ("OWED", L::OWED, 8, "u64"),
                    ("PAID", L::PAID, 8, "u64"),
                    ("DEADLINE_SLOTS", L::DEADLINE_SLOTS, 8, "u64"),
                    ("DEADLINE_SLOT", L::DEADLINE_SLOT, 8, "u64"),
                    ("CREATED_SLOT", L::CREATED_SLOT, 8, "u64"),
                    ("DEPLOY_SLOT", L::DEPLOY_SLOT, 8, "u64"),
                    ("DONE_SLOT", L::DONE_SLOT, 8, "u64"),
                    ("FAIL_READING", L::FAIL_READING, sentry::Reading::LEN, "Reading (the sentry's reading table)"),
                    ("OSV_SENTRY", L::OSV_SENTRY, 32, "32 (address)"),
                    ("FLAG_BOUNTY", L::FLAG_BOUNTY, 8, "u64"),
                    ("WATCH_POOL", L::WATCH_POOL, 8, "u64"),
                    ("WATCH_SLOTS", L::WATCH_SLOTS, 8, "u64"),
                    ("WATCH_UNTIL", L::WATCH_UNTIL, 8, "u64"),
                    ("FLAG_PAID", L::FLAG_PAID, 8, "u64"),
                    ("N_FLAGS", L::N_FLAGS, 4, "u32"),
                    ("N_CONFIRMED", L::N_CONFIRMED, 4, "u32"),
                    ("ROOT_LEN", L::ROOT_LEN, 1, "u8"),
                    ("ROOT", L::ROOT, L::MAX_ROOT, "ROOT_LEN bytes (the program's package, whose closure the entries are)"),
                ],
            ),
        ),
        (
            "entry".into(),
            record(
                "lockfile entry (at HEAD_LEN + index x (len + 32 x QUORUM)): these fields, then QUORUM x 32, the seats it counted, COUNT of them set",
                E::COUNTED,
                vec![
                    ("CHECKSUM", E::CHECKSUM, 32, "32 (SHA-256 of the .crate file)"),
                    ("STATE", E::STATE, 1, "u8"),
                    ("COUNT", E::COUNT, 1, "u8 (seats counted)"),
                    ("CRATE_LEN", E::CRATE_LEN, 1, "u8"),
                    ("VERSION_LEN", E::VERSION_LEN, 1, "u8"),
                    ("NAME", E::NAME, 4, "u32 (offset in the names, after the entries)"),
                    ("ADVISORY_DATE", E::ADVISORY_DATE, 8, "u64 (the Date of the latest OSV batch reading of it; 0: none)"),
                    ("ADVISORY", E::ADVISORY, 1, "u8 (0 unread, 1 none listed, 2 listed)"),
                ],
            ),
        ),
        (
            "flag".into(),
            table(
                "lockfile flag (a yank or an advisory), EVIDENCE + QUORUM x EV_LEN bytes",
                &F::MAGIC,
                F::len(1),
                vec![
                    ("ATTESTATION", F::ATTESTATION, 32, "32 (address)"),
                    ("INDEX", F::INDEX, 2, "u16"),
                    ("KIND", F::KIND, 1, "u8"),
                    ("BUMP", F::BUMP, 1, "u8"),
                    ("STATE", F::STATE, 1, "u8"),
                    ("N_COUNTED", F::N_COUNTED, 1, "u8 (seats that showed it)"),
                    ("ID_LEN", F::ID_LEN, 1, "u8"),
                    ("LATEST_LISTED", F::LATEST_LISTED, 1, "u8"),
                    ("CREATED_SLOT", F::CREATED_SLOT, 8, "u64"),
                    ("CONFIRMED_SLOT", F::CONFIRMED_SLOT, 8, "u64"),
                    ("LATEST_DATE", F::LATEST_DATE, 8, "u64 (unix s)"),
                    ("LATEST_SLOT", F::LATEST_SLOT, 8, "u64"),
                    ("PAID", F::PAID, 8, "u64"),
                    ("ID", F::ID, sentry::MAX_ADVISORY_ID, "ID_LEN bytes"),
                    ("LATEST_REQUEST", F::LATEST_REQUEST, 32, "32 (address)"),
                    ("LATEST_SEAT", F::LATEST_SEAT, 32, "32 (address)"),
                    (
                        "EVIDENCE",
                        F::EVIDENCE,
                        F::EV_LEN,
                        "QUORUM x evidence (the account's length says the quorum), N_COUNTED set, in the order counted",
                    ),
                ],
            ),
        ),
        (
            "evidence".into(),
            record(
                "a flag's evidence from one seat",
                F::EV_LEN,
                vec![
                    ("SEAT", 0, 32, "32 (address)"),
                    ("REQUEST", 32, 32, "32 (address)"),
                    ("REQUESTER", 64, 32, "32 (address)"),
                    ("DATE", 96, 8, "u64 (unix s)"),
                    ("SLOT", 104, 8, "u64"),
                ],
            ),
        ),
        (
            "consts".into(),
            consts(&[
                ("MAX_LISTED", L::MAX_LISTED as u64),
                ("MAX_QUORUM", L::MAX_QUORUM as u64),
                ("MAX_ENTRIES", L::MAX_ENTRIES as u64),
                ("POSTING", u64::from(la::POSTING)),
                ("OPEN", u64::from(la::OPEN)),
                ("COMPLETE", u64::from(la::COMPLETE)),
                ("FAILED", u64::from(la::FAILED)),
                ("LAPSED", u64::from(la::LAPSED)),
                ("WANTED", u64::from(la::WANTED)),
                ("PRESENT", u64::from(la::PRESENT)),
                ("MISMATCH", u64::from(la::MISMATCH)),
                ("NONE", u64::from(la::NONE)),
                ("YANKED", u64::from(la::YANKED)),
                ("ADVISORY", u64::from(la::ADVISORY)),
                ("PENDING", u64::from(la::PENDING)),
                ("CONFIRMED", u64::from(la::CONFIRMED)),
                ("ADV_UNREAD", u64::from(la::ADV_UNREAD)),
                ("ADV_NONE", u64::from(la::ADV_NONE)),
                ("ADV_LISTED", u64::from(la::ADV_LISTED)),
                ("EV_LEN", F::EV_LEN as u64),
            ]),
        ),
    ]
}

fn escrow_tables() -> Vec<(String, String)> {
    use esc::layout::bet as B;
    vec![
        (
            "bet".into(),
            table(
                "escrow bet (TERMS..TERMS_END never changes; TERMS_HASH is Keccak(TERMS_DOMAIN || those bytes))",
                &B::MAGIC,
                B::LEN,
                vec![
                    ("BUMP", B::BUMP, 1, "u8"),
                    ("VAULT_BUMP", B::VAULT_BUMP, 1, "u8"),
                    ("STATE", B::STATE, 1, "u8"),
                    ("ROW", B::ROW, 1, "u8"),
                    ("WINNER", B::WINNER, 1, "u8"),
                    ("FOR_A", B::FOR_A, 2, "u16 (bit per seat index)"),
                    ("FOR_B", B::FOR_B, 2, "u16 (bit per seat index)"),
                    ("N_EVIDENCE", B::N_EVIDENCE, 2, "u16"),
                    ("WINDOW_END_SLOT", B::WINDOW_END_SLOT, 8, "u64"),
                    ("SETTLE_SLOT", B::SETTLE_SLOT, 8, "u64"),
                    ("TERMS_HASH", B::TERMS_HASH, 32, "32"),
                    ("PARTY_A", B::PARTY_A, 32, "32 (address)"),
                    ("PARTY_B", B::PARTY_B, 32, "32 (address)"),
                    ("ID", B::ID, 8, "u64"),
                    ("STAKE_A", B::STAKE_A, 8, "u64"),
                    ("STAKE_B", B::STAKE_B, 8, "u64"),
                    ("NOT_BEFORE", B::NOT_BEFORE, 8, "u64 (unix s)"),
                    ("ACCEPT_DEADLINE_SLOT", B::ACCEPT_DEADLINE_SLOT, 8, "u64"),
                    ("WINDOW_SLOTS", B::WINDOW_SLOTS, 8, "u64"),
                    ("EXPIRY_SLOT", B::EXPIRY_SLOT, 8, "u64"),
                    ("MAX_SKEW_S", B::MAX_SKEW_S, 4, "u32"),
                    ("RULE", B::RULE, 1, "u8"),
                    ("Q", B::Q, 1, "u8"),
                    ("N_NEUTRAL", B::N_NEUTRAL, 1, "u8"),
                    ("N_KEYS", B::N_KEYS, 1, "u8"),
                    ("NAME_ONLY", B::NAME_ONLY, 1, "u8"),
                    ("STRIKE_KIND", B::STRIKE_KIND, 1, "u8"),
                    ("STRIKE_LEN", B::STRIKE_LEN, 1, "u8"),
                    ("QUERY_INDEX", B::QUERY_INDEX, 1, "u8"),
                    ("NAME_LEN", B::NAME_LEN, 1, "u8"),
                    ("N_MEASUREMENTS", B::N_MEASUREMENTS, 1, "u8"),
                    ("N_PROVERS", B::N_PROVERS, 1, "u8"),
                    ("TOPIC_ID", B::TOPIC_ID, 32, "32"),
                    ("TEMPLATE", B::TEMPLATE, 32, "32"),
                    ("SEAT_A", B::SEAT_A, 32, "32 (address)"),
                    ("SEAT_B", B::SEAT_B, 32, "32 (address)"),
                    ("NEUTRAL", B::NEUTRAL, 32 * esc::MAX_NEUTRAL, "32 x N_NEUTRAL (addresses)"),
                    ("KEYS", B::KEYS, 32 * esc::MAX_KEYS, "32 x N_KEYS (SPKI SHA-256)"),
                    ("STRIKE", B::STRIKE, esc::MAX_STRIKE, "STRIKE_LEN bytes"),
                    ("QUERY", B::QUERY, pqtlsn_sol_wire::account::request::QUERY_SIZE, "Query"),
                    ("NAME", B::NAME, esc::MAX_NAME, "NAME_LEN bytes"),
                    ("MAX_STATUS", B::FLOORS, 1, "u8 (floors: highest TCB status of an attested neutral seat)"),
                    ("MIN_TCB_EVAL", B::FLOORS + 1, 4, "u32"),
                    ("MIN_TCB_DATE", B::FLOORS + 5, 8, "i64 (unix s)"),
                    ("MEASUREMENTS", B::MEASUREMENTS, 32 * esc::MAX_NEUTRAL, "32 x N_MEASUREMENTS"),
                    ("PROVERS", B::PROVERS, 32 * esc::MAX_NEUTRAL, "32 x N_PROVERS (addresses)"),
                    ("N_ATT_A", B::N_ATT_A, 1, "u8"),
                    ("N_ATT_B", B::N_ATT_B, 1, "u8"),
                    ("ATT_A", B::ATT_A, 32 * esc::MAX_NEUTRAL, "32 x N_ATT_A (attested neutral seats for A)"),
                    ("ATT_B", B::ATT_B, 32 * esc::MAX_NEUTRAL, "32 x N_ATT_B (attested neutral seats for B)"),
                ],
            ),
        ),
        (
            "consts".into(),
            consts(&[
                ("TERMS", B::TERMS as u64),
                ("TERMS_END", B::TERMS_END as u64),
                ("MAX_NEUTRAL", esc::MAX_NEUTRAL as u64),
                ("MAX_KEYS", esc::MAX_KEYS as u64),
                ("MAX_STRIKE", esc::MAX_STRIKE as u64),
                ("MAX_NAME", esc::MAX_NAME as u64),
                ("FUTURE_S", esc::FUTURE_S),
                ("GE", u64::from(esc::rule::GE)),
                ("GT", u64::from(esc::rule::GT)),
                ("LE", u64::from(esc::rule::LE)),
                ("LT", u64::from(esc::rule::LT)),
                ("EQ", u64::from(esc::rule::EQ)),
                ("PROPOSED", u64::from(esc::state::PROPOSED)),
                ("ACTIVE", u64::from(esc::state::ACTIVE)),
                ("WINDOW", u64::from(esc::state::WINDOW)),
                ("SETTLED", u64::from(esc::state::SETTLED)),
                ("REFUNDED", u64::from(esc::state::REFUNDED)),
                ("WINNER_A", esc::Winner::A as u64),
                ("WINNER_B", esc::Winner::B as u64),
                ("WINNER_REFUND", esc::Winner::Refund as u64),
            ]),
        ),
        (
            "domains".into(),
            format!(
                "{{\"TERMS\":{},\"TOPIC\":{}}}",
                js(&String::from_utf8_lossy(esc::TERMS_DOMAIN)),
                js(&String::from_utf8_lossy(esc::TOPIC_DOMAIN))
            ),
        ),
    ]
}

fn main() {
    let program = |name: &str, members: Vec<(String, String)>| {
        let m: Vec<String> = members.iter().map(|(k, v)| format!("{}:{v}", js(k))).collect();
        format!("{}:{{{}}}", js(name), m.join(",\n"))
    };
    let programs = [program("sentry", sentry_tables()), program("lockfile", lockfile_tables()), program("escrow", escrow_tables())];
    println!("{{\"generator\":\"cd sol && cargo run -q -p pqtlsn-sol-client --example explorer_layouts\",\n{}}}", programs.join(",\n"));
}
