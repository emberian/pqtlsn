//! The operator guides' examples and figures are the client's: every TOML example in
//! `docs/RUNNING_A_SEAT.md` and `docs/RUNNING_A_PROVER.md` parses with the profile's own types
//! (which refuse an unknown key), the fee examples say what they claim, the stock floors
//! `docs/DESIGN.md` §10 tabulates are `Floors::SEAT` and `Floors::PROVER`, and the keeper guides quote
//! the bounty and the storage sizes the code computes.

use pqtlsn_sol_client::profile::{Prover, Seat};
use pqtlsn_sol_wire::fees::{Floors, SuiteFloors, ALLOWANCE_KIB, ALLOWANCE_RECORDS};

fn doc(path: &str) -> String {
    let p = format!("{}/../../{path}", env!("CARGO_MANIFEST_DIR"));
    std::fs::read_to_string(&p).unwrap_or_else(|e| panic!("{p}: {e}"))
}

/// Every fenced TOML block of `text`, its fence's indentation removed, with the block's line.
fn toml_blocks(text: &str) -> Vec<(usize, toml::Table)> {
    let mut out = Vec::new();
    let mut lines = text.lines().enumerate();
    while let Some((n, line)) = lines.next() {
        let Some(indent) = line.find("```toml") else { continue };
        let mut body = String::new();
        for (_, l) in lines.by_ref() {
            if l.trim_start().starts_with("```") {
                break;
            }
            body.push_str(l.get(indent..).unwrap_or(""));
            body.push('\n');
        }
        let table = body.parse::<toml::Table>().unwrap_or_else(|e| panic!("the TOML block at line {}: {e}", n + 1));
        out.push((n + 1, table));
    }
    out
}

fn at<'a>(t: &'a toml::Table, path: &[&str]) -> Option<&'a toml::Value> {
    let (first, rest) = path.split_first()?;
    rest.iter().try_fold(t.get(*first)?, |v, k| v.get(k))
}

/// Seat entries (line, name, table) and prover sections (line, table) of a guide.
type Entries = (Vec<(usize, String, toml::Table)>, Vec<(usize, toml::Table)>);

/// The seat entries and the prover section of every TOML block of a guide.
fn entries(text: &str) -> Entries {
    let (mut seats, mut provers) = (Vec::new(), Vec::new());
    for (line, t) in toml_blocks(text) {
        for (cluster, v) in &t {
            if let Some(s) = v.get("seats").and_then(toml::Value::as_table) {
                for (name, e) in s {
                    seats.push((line, format!("{cluster}.seats.{name}"), e.as_table().expect("a seat entry is a table").clone()));
                }
            }
            if let Some(p) = v.get("prover").and_then(toml::Value::as_table) {
                provers.push((line, p.clone()));
            }
        }
    }
    (seats, provers)
}

const FLOOR_KEYS: [&str; 9] = [
    "min_fee",
    "min_fee_per_kb",
    "min_fee_per_request",
    "min_fee_checked",
    "min_fee_per_response_record",
    "min_fee_per_response_kb",
    "min_fee_checked_aes128",
    "min_fee_per_response_record_aes128",
    "min_fee_per_response_kb_aes128",
];

/// Every seat entry the seat guide shows parses as a [`Seat`]; its first example writes all nine
/// floors and none for one suite alone, and the example it gives for serving any fee is
/// [`Floors::NONE`] (writing three floors as zero, as the guide once did, leaves six in force).
#[test]
fn the_seat_guide_s_examples_are_seat_entries_and_say_what_they_claim() {
    let text = doc("docs/RUNNING_A_SEAT.md");
    let (seats, provers) = entries(&text);
    assert!(provers.is_empty());
    let parsed: Vec<(usize, Seat, toml::Table)> = seats
        .into_iter()
        .map(|(line, name, t)| {
            let s: Seat = toml::Value::Table(t.clone()).try_into().unwrap_or_else(|e| panic!("{name} at line {line}: {e}"));
            (line, s, t)
        })
        .collect();
    let (first_line, first, first_t) = parsed.first().expect("the guide shows a seat entry");
    for k in FLOOR_KEYS {
        assert!(first_t.contains_key(k), "the example at line {first_line} writes every floor: {k} missing");
    }
    assert!(first.one_suite_floors().is_empty(), "the example at line {first_line} sets a check term for one suite only");
    let free = parsed.iter().find(|(_, s, _)| s.min_fee == 0).expect("the guide shows a seat entry that serves any fee");
    assert_eq!(free.1.floors(), Floors::NONE, "the example at line {} serves any fee", free.0);
    let partial = Seat { min_fee: 0, min_fee_checked: 0, min_fee_per_kb: 0, ..Seat::default() };
    assert_ne!(partial.floors(), Floors::NONE, "three zeros leave the other six stock floors in force");
    // The allowance the comments name: 7 records and 25 KiB.
    assert!(text.contains(&format!("beyond {ALLOWANCE_RECORDS}, and each started KiB beyond {ALLOWANCE_KIB} KiB")));
}

/// Every prover section the prover guide shows parses as a [`Prover`], and the one that says it
/// writes the stock floors writes [`Floors::PROVER`].
#[test]
fn the_prover_guide_s_examples_are_prover_sections_and_its_stock_floors_are_the_stock_ones() {
    let text = doc("docs/RUNNING_A_PROVER.md");
    let (seats, provers) = entries(&text);
    for (line, name, t) in seats {
        let _: Seat = toml::Value::Table(t).try_into().unwrap_or_else(|e| panic!("{name} at line {line}: {e}"));
    }
    let parsed: Vec<(usize, Prover, toml::Table)> = provers
        .into_iter()
        .map(|(line, t)| {
            let p: Prover = toml::Value::Table(t.clone()).try_into().unwrap_or_else(|e| panic!("the prover section at line {line}: {e}"));
            (line, p, t)
        })
        .collect();
    let (line, stock, t) = parsed.iter().find(|(_, _, t)| t.contains_key("min_fee")).expect("the guide shows the prover's floors");
    for k in FLOOR_KEYS {
        assert!(t.contains_key(k), "the example at line {line} writes every floor: {k} missing");
    }
    assert_eq!(stock.floors(), Floors::PROVER, "the example at line {line} says it writes the stock floors");
    assert!(at(t, &["max_bond"]).is_none(), "max_bond is left to its default, which the guide names rather than copies");
}

/// DREGG as the docs write it ("4.2", "0.089", "**67**") in base units, by the client's own parser.
fn units(s: &str) -> u64 {
    pqtlsn_sol_client::out::parse_dregg(s.trim().trim_matches('*')).unwrap_or_else(|e| panic!("{s:?}: {e}"))
}

/// DESIGN.md §10's table "Stock floors" is [`Floors::SEAT`] and [`Floors::PROVER`], every term; the
/// guides point there instead of copying it.
#[test]
fn the_design_s_stock_floor_table_is_the_stock_floors() {
    let text = doc("docs/DESIGN.md");
    let start = text.find("***Stock floors, DREGG***").expect("DESIGN.md §10 has the table");
    let rows: Vec<Vec<String>> = text[start..]
        .lines()
        .skip(1)
        .take_while(|l| l.starts_with('|'))
        .map(|l| l.trim_matches('|').split('|').map(|c| c.trim().to_string()).collect())
        .collect();
    let row = |label: &str| rows.iter().find(|r| r[0].starts_with(label)).unwrap_or_else(|| panic!("row {label:?}"));
    for (col, f) in [(1, Floors::SEAT), (2, Floors::PROVER)] {
        let [chacha, aes]: [SuiteFloors; 2] = f.by_suite;
        assert_eq!(units(&row("session")[col]), f.base);
        let checked: Vec<u64> = row("under the check")[col].split('/').map(units).collect();
        assert_eq!(checked, [chacha.checked, aes.checked]);
        assert_eq!(units(&row("a started KiB of template")[col]), f.per_kb);
        // "3.9, 3.3 / 0.089, 6.5": a request; a record, ChaCha20-Poly1305 / AES-128-GCM; a KiB.
        let terms: Vec<&str> = row("a further request")[col].split(',').map(str::trim).collect();
        let [request, record, kib] = terms[..] else { panic!("three terms: {terms:?}") };
        assert_eq!(units(request), f.per_request);
        let records: Vec<u64> = record.split('/').map(units).collect();
        assert_eq!(records, [chacha.per_response_record, aes.per_response_record]);
        assert_eq!((units(kib), units(kib)), (chacha.per_response_kb, aes.per_response_kb));
    }
    let max_bond = pqtlsn_sol_client::out::dregg(pqtlsn_sol_client::profile::default_max_bond());
    assert!(text.contains(&format!("costlier), {max_bond} DREGG")), "§10 quotes the default max_bond, {max_bond} DREGG");
}

/// `text`'s line that starts with `start`, its thousands separators removed.
fn line_of(text: &str, start: &str) -> String {
    text.lines().find(|l| l.starts_with(start)).unwrap_or_else(|| panic!("no line starting {start:?}")).replace(',', "")
}

/// The seat's key and account sizes the docs quote are the wire crate's: a seat process's key
/// height and its leaves (`jorts::SEAT_HEIGHT`), the seat account at that height and at a browser
/// tab's (`seat/wasm`'s `TAB_HEIGHT`, 10), and the opening rate DESIGN.md §10 prices a KiB at.
#[test]
fn the_docs_quote_the_seat_key_the_seat_account_and_the_opening_rate_the_code_has() {
    use pqtlsn_sol_wire::{account::seat, fees::cost::OPEN_LAMPORTS_PER_KIB, jorts};
    const TAB_HEIGHT: usize = 10;
    let h = jorts::SEAT_HEIGHT;
    let key = line_of(&doc("docs/RUNNING_A_SEAT.md"), "| Jorts Everyday80 release key");
    assert!(key.contains(&format!("a key of height {h} has {} one-time leaves", jorts::leaves(h))), "RUNNING_A_SEAT.md: {key}");
    let design = doc("docs/DESIGN.md").replace(',', "");
    let sizes = format!(
        "A seat account is `seat::len(HEIGHT)` bytes: {} at a seat process's height {h}, {} at a tab's {TAB_HEIGHT}",
        seat::len(h),
        seat::len(TAB_HEIGHT)
    )
    .replace(',', "");
    assert!(design.contains(&sizes), "DESIGN.md: {sizes:?}");
    let opening = line_of(&doc("docs/DESIGN.md"), "| opening |");
    assert!(opening.contains(&format!(": {OPEN_LAMPORTS_PER_KIB} lamports a KiB |")), "DESIGN.md §10's opening row: {opening}");
}

/// Every floor the docs name in prose (a backticked `min_fee…`) is a key of a seat entry and of a
/// prover section, which refuse a key they do not have: DESIGN.md once named a
/// `min_prover_fee_on_match` no profile reads.
#[test]
fn every_floor_the_docs_name_is_a_profile_key() {
    let mut named = 0;
    for path in ["docs/DESIGN.md", "docs/RUNNING_A_SEAT.md", "docs/RUNNING_A_PROVER.md", "README.md"] {
        let text = doc(path);
        for key in text.split('`').skip(1).step_by(2).filter(|s| s.starts_with("min_fee") || s.starts_with("min_prover")) {
            named += 1;
            assert!(FLOOR_KEYS.contains(&key), "{path} names `{key}`, which is not one of the nine floors");
            let line = format!("{key} = 1");
            toml::from_str::<Seat>(&line).unwrap_or_else(|e| panic!("{path}: `{key}` in a seat entry: {e}"));
            toml::from_str::<Prover>(&line).unwrap_or_else(|e| panic!("{path}: `{key}` in a prover section: {e}"));
        }
    }
    assert!(named > 0, "the docs name floors");
}

/// The keeper guides quote the default bounty and the account sizes the code computes, and none
/// of the sizes of the layouts before them.
#[test]
fn the_keeper_guides_quote_the_computed_bounty_and_sizes() {
    use pqtlsn_lockfile_attestation::layout as lf;
    use pqtlsn_registry_sentry::layout::artifact;
    use pqtlsn_sol_client::lockfile::default_bounty;
    use pqtlsn_sol_client::out::dregg;
    use pqtlsn_sol_client::sentry::Lists;
    let lockfile = doc("docs/LOCKFILE_ATTESTATION.md");
    let sentry = doc("docs/REGISTRY_SENTRY.md");
    let seat_only = Lists { seats: vec![[1; 32]], ..Default::default() };
    let named = Lists { provers: vec![[2; 32]], ..Lists { seats: vec![[1; 32]], ..Default::default() } };
    // The `--bounty` help of `lockfile attest`, as clap renders it.
    let cmd = <pqtlsn_sol_client::cli::Cli as clap::CommandFactory>::command();
    let attest = cmd.find_subcommand("lockfile").and_then(|c| c.find_subcommand("attest")).expect("lockfile attest");
    let help = attest.get_arguments().find(|a| a.get_id() == "bounty").and_then(|a| a.get_help()).expect("--bounty's help").to_string();
    for b in [default_bounty(&seat_only), default_bounty(&named)] {
        assert!(lockfile.contains(&format!("{} DREGG", dregg(b))), "LOCKFILE_ATTESTATION.md quotes the default bounty {}", dregg(b));
        assert!(help.contains(&dregg(b)), "lockfile attest --bounty's help quotes the default bounty {}: {help}", dregg(b));
    }
    let serde = artifact::len("serde".len() + "1.0.215".len());
    let facts = [
        (format!("{} B and the names: {serde} B for serde 1.0.215", artifact::NAMES), "a new artifact"),
        (format!("{} B", artifact::SLOT_LEN), "a reading's slot"),
        (format!("{} B", artifact::ALARM_LEN), "the first alarm"),
    ];
    for (s, what) in &facts {
        assert!(sentry.contains(s.as_str()), "REGISTRY_SENTRY.md: {what}, {s:?}");
    }
    assert!(lockfile.contains(&facts[0].0), "LOCKFILE_ATTESTATION.md: a new artifact");
    assert!(lockfile.contains(&format!("{} B, ", artifact::SLOT_LEN)), "LOCKFILE_ATTESTATION.md: a reading's slot");
    assert!(lockfile.contains(&format!("is {} B (`layout::HEAD_LEN`)", lf::HEAD_LEN)), "LOCKFILE_ATTESTATION.md: the head");
    assert!(lockfile.contains(&format!("a {}-B account at quorum 1", lf::flag::len(1))), "LOCKFILE_ATTESTATION.md: a flag");
    assert!(lockfile.contains(&format!("{} at quorum 1", lf::flag::len(1))), "LOCKFILE_ATTESTATION.md: a flag's size");
}
