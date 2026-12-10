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

use pqtlsn_registry_sentry as sentry;
use sentry::layout::{artifact as art, seat_reading as srd, sentry as snt};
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
    let reading = |g: &dyn Fn(&mut sentry::Reading)| {
        let mut r = sentry::Reading::default();
        g(&mut r);
        r.to_bytes().to_vec()
    };
    let base = sentry::Reading::default().to_bytes();
    let x = [0xff; 32];
    let rd = derived(
        "Reading",
        &base,
        vec![
            ("request", "32 (address)", reading(&|r| r.request = x)),
            ("seat", "32 (address)", reading(&|r| r.seat = x)),
            ("server_id", "32", reading(&|r| r.server_id = x)),
            ("checksum", "32 (SHA-256 of the .crate file)", reading(&|r| r.checksum = x)),
            ("created", "u64 (ns since the epoch)", reading(&|r| r.created = u64::MAX)),
            ("date", "u64 (the server's Date, unix s)", reading(&|r| r.date = u64::MAX)),
            ("slot", "u64 (the request concluded)", reading(&|r| r.slot = u64::MAX)),
            ("yanked", "u8 (bool)", reading(&|r| r.yanked = true)),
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
                    ("SOL_PROGRAM", snt::SOL_PROGRAM, 32, "32 (address)"),
                    ("ADMIN", snt::ADMIN, 32, "32 (address)"),
                    ("MAX_AGE", snt::MAX_AGE, 4, "u32 (s)"),
                    ("SOURCE", snt::SOURCE, 1, "u8"),
                    ("BUMP", snt::BUMP, 1, "u8"),
                    ("N_KEYS", snt::N_KEYS, 1, "u8"),
                    ("N_SEATS", snt::N_SEATS, 1, "u8"),
                    ("NAME_LEN", snt::NAME_LEN, 1, "u8"),
                    ("SERVER_IDS", snt::SERVER_IDS, 32 * snt::MAX_KEYS, "32 x N_KEYS"),
                    ("SPKIS", snt::SPKIS, 32 * snt::MAX_KEYS, "32 x N_KEYS"),
                    ("SEATS", snt::SEATS, 32 * snt::MAX_SEATS, "32 x N_SEATS (addresses)"),
                    ("NAME", snt::NAME, snt::MAX_NAME, "NAME_LEN bytes"),
                ],
            ),
        ),
        (
            "artifact".into(),
            table(
                "artifact (crate, version)",
                &art::MAGIC,
                art::LEN,
                vec![
                    ("SENTRY", art::SENTRY, 32, "32 (address)"),
                    ("TEMPLATE", art::TEMPLATE, 32, "32"),
                    ("BUMP", art::BUMP, 1, "u8"),
                    ("CRATE_LEN", art::CRATE_LEN, 1, "u8"),
                    ("VERSION_LEN", art::VERSION_LEN, 1, "u8"),
                    ("ALARM", art::ALARM, 1, "u8"),
                    ("YANKED", art::YANKED, 1, "u8"),
                    ("COUNT", art::COUNT, 4, "u32"),
                    ("ALARM_COUNT", art::ALARM_COUNT, 4, "u32"),
                    ("FIRST", art::FIRST, r, reading_ty),
                    ("LATEST", art::LATEST, r, reading_ty),
                    ("FIRST_YANKED", art::FIRST_YANKED, r, reading_ty),
                    ("ALARM_A", art::ALARM_A, r, reading_ty),
                    ("ALARM_B", art::ALARM_B, r, reading_ty),
                    ("ALARM_SLOT", art::ALARM_SLOT, 8, "u64"),
                    ("ALARM_BY", art::ALARM_BY, 32, "32 (address)"),
                    ("CRATE", art::CRATE, art::MAX_CRATE, "CRATE_LEN bytes"),
                    ("VERSION", art::VERSION, art::MAX_VERSION, "VERSION_LEN bytes"),
                ],
            ),
        ),
        (
            "seat_reading".into(),
            table(
                "a seat's first reading of an artifact",
                &srd::MAGIC,
                srd::LEN,
                vec![
                    ("SENTRY", srd::SENTRY, 32, "32 (address)"),
                    ("ARTIFACT", srd::ARTIFACT, 32, "32 (address)"),
                    ("KEY", srd::KEY, 32, "32"),
                    ("BUMP", srd::BUMP, 1, "u8"),
                    ("SLOT", srd::SLOT, 8, "u64"),
                    ("REQUESTER", srd::REQUESTER, 32, "32 (address)"),
                    ("READING", srd::READING, r, reading_ty),
                ],
            ),
        ),
        ("reading".into(), rd),
        (
            "consts".into(),
            format!(
                "{{\"ALARM_CHANGED\":{},\"ALARM_REPUBLISHED\":{},\"SOURCE_CRATES_IO\":{},\"SOURCE_OSV\":{}}}",
                sentry::ALARM_CHANGED,
                sentry::ALARM_REPUBLISHED,
                sentry::SOURCE_CRATES_IO,
                sentry::SOURCE_OSV
            ),
        ),
    ]
}

fn main() {
    let program = |name: &str, members: Vec<(String, String)>| {
        let m: Vec<String> = members.iter().map(|(k, v)| format!("{}:{v}", js(k))).collect();
        format!("{}:{{{}}}", js(name), m.join(",\n"))
    };
    let programs = [program("sentry", sentry_tables())];
    println!("{{\"generator\":\"cd sol && cargo run -q -p pqtlsn-sol-client --example explorer_layouts\",\n{}}}", programs.join(",\n"));
}
