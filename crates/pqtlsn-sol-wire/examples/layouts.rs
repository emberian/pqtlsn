//! Prints `docs/LAYOUTS.md`: every account, statement, signed message and instruction layout of
//! sol-pqtlsn with its offsets, read from this crate's constants and encoders.
//!
//! ```text
//! cargo run -q -p pqtlsn-sol-wire --example layouts > docs/LAYOUTS.md
//! ```
//!
//! CI regenerates it and fails on any difference, so a layout change shows up as a diff of that
//! file. Account offsets are the crate's constants; widths are given here and checked: fields
//! sorted by offset may not overlap, every gap is printed as unused, and the last field must end
//! where the crate says the layout ends. Statement, release and instruction offsets are not
//! listed by hand at all: each field is found by encoding once with that field set and every
//! other field zero, through the crate's own encoder.
//!
//! ```text
//! cargo run -q -p pqtlsn-sol-wire --example layouts -- --json > explorer/layouts.json
//! ```
//!
//! prints the same tables, and the magics, states, tags, limits and domains, as JSON: the decoders
//! of the explorer page (`explorer/`) read every offset from it, and CI checks it is this output.

use pqtlsn_sol_wire::account::{event, request as rq, seat as st};
use pqtlsn_sol_wire::release::{SeatRelease, MASKED_LEN, RELEASE_BYTES, RELEASE_DOMAIN};
use pqtlsn_sol_wire::statement::{Release, Statement, MAX_SEATS, STATEMENT_LEN, TAG};
use pqtlsn_sol_wire::{digest, ix, jorts, records};
use std::cell::RefCell;
use std::fmt::Write;

thread_local! {
    /// The tables as JSON members, in the order they are printed, for `--json`.
    static JSON: RefCell<Vec<String>> = const { RefCell::new(Vec::new()) };
}

/// A JSON string.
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

/// A table's JSON key: its title without backticks, lowercased, words joined by `_`.
fn key(title: &str) -> String {
    title.replace('`', "").to_lowercase().split(|c: char| !c.is_ascii_alphanumeric()).filter(|w| !w.is_empty()).collect::<Vec<_>>().join("_")
}

/// Records a table of fixed fields `(offset, bytes, name, type)` for `--json`.
fn json_table(title: &str, rows: &[(usize, usize, &str, &str)], end: usize) {
    let fields: Vec<String> = rows.iter().map(|(o, l, n, t)| format!("{{\"name\":{},\"at\":{o},\"len\":{l},\"ty\":{}}}", js(n), js(t))).collect();
    let m = format!("{}:{{\"title\":{},\"len\":{end},\"fields\":[{}]}}", js(&key(title)), js(title), fields.join(","));
    JSON.with(|j| j.borrow_mut().push(m));
}

/// Records a JSON member as given.
fn json_member(k: &str, value: String) {
    JSON.with(|j| j.borrow_mut().push(format!("{}:{value}", js(k))));
}

/// A JSON object of `(name, value)` integers.
fn json_ints<T: std::fmt::Display>(pairs: &[(&str, T)]) -> String {
    let v: Vec<String> = pairs.iter().map(|(n, x)| format!("{}:{x}", js(n))).collect();
    format!("{{{}}}", v.join(","))
}

struct Field {
    name: &'static str,
    at: usize,
    len: usize,
    ty: &'static str,
}

const fn f(name: &'static str, at: usize, len: usize, ty: &'static str) -> Field {
    Field { name, at, len, ty }
}

/// A fixed-offset table: checks overlap and the end, prints gaps as unused.
fn fixed(out: &mut String, title: &str, intro: &str, mut fields: Vec<Field>, end: usize) {
    fields.sort_by_key(|x| x.at);
    let _ = writeln!(out, "### {title}\n\n{intro}\n\n| offset | bytes | field | type |\n|---:|---:|---|---|");
    let mut at = 0;
    for x in &fields {
        assert!(x.at >= at, "{title}: {} at {} overlaps the field before it (ends at {at})", x.name, x.at);
        if x.at > at {
            let _ = writeln!(out, "| {at} | {} | *unused* | |", x.at - at);
        }
        let _ = writeln!(out, "| {} | {} | `{}` | {} |", x.at, x.len, x.name, x.ty);
        at = x.at + x.len;
    }
    assert!(at <= end, "{title}: fields run to {at}, past the end {end}");
    if at < end {
        let _ = writeln!(out, "| {at} | {} | *unused* | |", end - at);
    }
    let _ = writeln!(out, "\nLength: {end} bytes.\n");
    json_table(title, &fields.iter().map(|x| (x.at, x.len, x.name, x.ty)).collect::<Vec<_>>(), end);
}

/// The byte range where `with` differs from `base`.
fn span(base: &[u8], with: &[u8]) -> (usize, usize) {
    assert_eq!(base.len(), with.len());
    let first = base.iter().zip(with).position(|(a, b)| a != b).expect("the field changed no byte");
    let last = base.iter().zip(with).rposition(|(a, b)| a != b).expect("the field changed no byte");
    (first, last + 1 - first)
}

/// A table of fields found by encoding: `fields` are `(name, type, encoding with that field set)`.
/// `known` are fields at offsets given here (the tag, and bytes no single-field change isolates);
/// the coverage check still requires every byte to belong to exactly one field.
fn derived(out: &mut String, title: &str, intro: &str, base: &[u8], fields: &[(&str, &str, Vec<u8>)], known: &[(&str, usize, usize, &str)]) {
    let _ = writeln!(out, "### {title}\n\n{intro}\n\n| offset | bytes | field | type |\n|---:|---:|---|---|");
    let mut rows: Vec<(usize, usize, &str, &str)> = known.iter().map(|&(n, o, l, t)| (o, l, n, t)).collect();
    for (name, ty, enc) in fields {
        let (o, l) = span(base, enc);
        rows.push((o, l, name, ty));
    }
    rows.sort_by_key(|r| r.0);
    let mut end = 0;
    for (o, l, name, ty) in &rows {
        assert!(*o >= end, "{title}: {name} at {o} overlaps the field before it");
        assert!(*o == end, "{title}: bytes {end}..{o} are not any listed field");
        let _ = writeln!(out, "| {o} | {l} | `{name}` | {ty} |");
        end = o + l;
    }
    assert_eq!(end, base.len(), "{title}: the listed fields do not cover the encoding");
    let _ = writeln!(out, "\nLength: {} bytes.\n", base.len());
    json_table(title, &rows, base.len());
}

fn zero_statement() -> Statement {
    Statement {
        program_id: [0; 32],
        genesis: [0; 32],
        sid: [0; 32],
        request_account: [0; 32],
        group: 0,
        suite: 0,
        engine: 0,
        binding: 0,
        split: 0,
        seats: 0,
        threshold: 0,
        release: Release::Relayed,
        time_unix: 0,
        server_id: [0; 32],
        transcript_id: [0; 32],
        sats_commit: [0; 32],
        template: [0; 32],
        req_commit: [0; 32],
        resp_commit: [0; 32],
        share_root: [0; 32],
        submitter: [0; 32],
        pad_commit: [0; 32],
        seat_keys: [0; 32],
    }
}

fn statement(out: &mut String) {
    let base = zero_statement().to_bytes();
    let one = |g: &dyn Fn(&mut Statement)| {
        let mut s = zero_statement();
        g(&mut s);
        s.to_bytes().to_vec()
    };
    let x = [0xff; 32];
    let fields: Vec<(&str, &str, Vec<u8>)> = vec![
        ("program_id", "32", one(&|s| s.program_id = x)),
        ("genesis", "32", one(&|s| s.genesis = x)),
        ("sid", "32", one(&|s| s.sid = x)),
        ("request_account", "32", one(&|s| s.request_account = x)),
        ("group", "u16 (TLS NamedGroup)", one(&|s| s.group = u16::MAX)),
        ("suite", "u16 (TLS CipherSuite)", one(&|s| s.suite = u16::MAX)),
        ("engine", "u8", one(&|s| s.engine = u8::MAX)),
        ("binding", "u8 (0 prover held the connection, k seat k)", one(&|s| s.binding = u8::MAX)),
        ("split", "u8 (0 joint)", one(&|s| s.split = u8::MAX)),
        ("seats", "u8 (N)", one(&|s| s.seats = u8::MAX)),
        ("threshold", "u8 (t)", one(&|s| s.threshold = u8::MAX)),
        ("release", "u8 (0 relayed, 1 chain-ordered)", one(&|s| s.release = Release::ChainOrdered)),
        ("time_unix", "u64", one(&|s| s.time_unix = u64::MAX)),
        ("server_id", "32", one(&|s| s.server_id = x)),
        ("transcript_id", "32", one(&|s| s.transcript_id = x)),
        ("sats_commit", "32", one(&|s| s.sats_commit = x)),
        ("template", "32", one(&|s| s.template = x)),
        ("req_commit", "32", one(&|s| s.req_commit = x)),
        ("resp_commit", "32 (zero under chain order)", one(&|s| s.resp_commit = x)),
        ("share_root", "32", one(&|s| s.share_root = x)),
        ("submitter", "32", one(&|s| s.submitter = x)),
        ("pad_commit", "32", one(&|s| s.pad_commit = x)),
        ("seat_keys", "32", one(&|s| s.seat_keys = x)),
    ];
    let tag = String::from_utf8_lossy(&TAG[..15]).into_owned();
    let intro = format!(
        "`pqtlsn_sol_wire::statement::Statement`, tag `{tag}`. The seats sign these bytes with ML-DSA-87 (receipts) and \
         their Keccak-256 (`Statement::digest`) inside the Jorts release. At most {MAX_SEATS} seats off-chain; one \
         under chain-ordered release (`Statement::check_chain_profile`)."
    );
    derived(out, "Statement `H_C`", &intro, &base, &fields, &[("tag", 0, 16, "16")]);
    assert_eq!(base.len(), STATEMENT_LEN);
}

fn seat_release(out: &mut String) {
    let z =
        SeatRelease { program_id: [0; 32], request: [0; 32], statement_digest: [0; 32], resp_commit: [0; 32], n_records: 0, masked: [0; MASKED_LEN] };
    let one = |g: &dyn Fn(&mut SeatRelease)| {
        let mut s = z;
        g(&mut s);
        s.to_bytes().to_vec()
    };
    let x = [0xff; 32];
    let fields: Vec<(&str, &str, Vec<u8>)> = vec![
        ("program_id", "32", one(&|s| s.program_id = x)),
        ("request", "32", one(&|s| s.request = x)),
        ("statement_digest", "32", one(&|s| s.statement_digest = x)),
        ("resp_commit", "32", one(&|s| s.resp_commit = x)),
        ("n_records", "u32", one(&|s| s.n_records = u32::MAX)),
        ("masked", "32", one(&|s| s.masked = x)),
    ];
    let intro = format!(
        "`pqtlsn_sol_wire::release::SeatRelease`: the fields the seat signs to release its masked secret \
         (`SATS_0 xor pad`), as it read them from the request account. The Jorts Everyday80 signature is over `Keccak-256(\"{}\" || these bytes)`.",
        String::from_utf8_lossy(RELEASE_DOMAIN)
    );
    derived(out, "Seat release message", &intro, &z.to_bytes(), &fields, &[]);
    assert_eq!(z.to_bytes().len(), RELEASE_BYTES);
}

/// The request's states, by name.
const STATES: [(&str, u8); 9] = [
    ("OPEN", rq::OPEN),
    ("CLAIMED", rq::CLAIMED),
    ("COMMITTED", rq::COMMITTED),
    ("RELEASED", rq::RELEASED),
    ("FULFILLED", rq::FULFILLED),
    ("UNANSWERED", rq::UNANSWERED),
    ("NO_ANSWER", rq::NO_ANSWER),
    ("EXPIRED", rq::EXPIRED),
    ("FAULTED", rq::FAULTED),
];

/// Every instruction tag, by name.
const TAGS: [(&str, u8); 16] = [
    ("CREATE_SEAT", ix::CREATE_SEAT),
    ("ROTATE_SEAT_ROOT", ix::ROTATE_SEAT_ROOT),
    ("CREATE_REQUEST", ix::CREATE_REQUEST),
    ("CLAIM", ix::CLAIM),
    ("COMMIT", ix::COMMIT),
    ("RELEASE", ix::RELEASE),
    ("WRITE", ix::WRITE),
    ("SEAL", ix::SEAL),
    ("OPEN", ix::OPEN),
    ("CLOSE_BUFFER", ix::CLOSE_BUFFER),
    ("SETTLE", ix::SETTLE),
    ("CLOSE_REQUEST", ix::CLOSE_REQUEST),
    ("EXPIRE_SEAT", ix::EXPIRE_SEAT),
    ("CLOSE_SEAT", ix::CLOSE_SEAT),
    ("POST_FACT", pqtlsn_sol_wire::fact::POST_FACT),
    ("FACT_RELEASE", pqtlsn_sol_wire::fact::FACT_RELEASE),
];

/// The hash domains and what each is for.
const DOMAINS: [(&[u8], &str); 14] = [
    (digest::SERVER_DOMAIN, "`digest::server_id`: the server's name and key"),
    (digest::TEMPLATE_DOMAIN, "`digest::template_digest`: the request template"),
    (digest::TRANSCRIPT_DOMAIN, "`digest::transcript_id`"),
    (digest::SATS_DOMAIN, "`digest::sats_commitment`: the server traffic secret"),
    (digest::PAD_DOMAIN, "`digest::pad_commitment`: the prover's pad"),
    (digest::SEAT_KEYS_DOMAIN, "`digest::seat_keys`: the seats' ML-DSA-87 keys"),
    (digest::SHARES_DOMAIN, "`digest::share_root`"),
    (records::RESPONSE_DOMAIN, "response records commitment"),
    (records::REQUEST_DOMAIN, "request records commitment"),
    (records::HEADER_DOMAIN, "a record's header-and-tag leaf"),
    (records::CHUNK_DOMAIN, "a 64-byte ciphertext chunk leaf"),
    (pqtlsn_sol_wire::merkle::NODE_DOMAIN, "a Merkle node"),
    (RELEASE_DOMAIN, "a seat's release"),
    (ix::ROTATION_DOMAIN, "a seat's key rotation"),
];

fn accounts(out: &mut String) {
    let _ = writeln!(
        out,
        "## Accounts\n\nThe seat and the request are PDAs of the program and open with an 8-byte magic whose last character is the \
         layout's version: a reader compares all eight bytes and refuses anything else. Integers are little-endian.\n\n\
         | account | magic | seeds |\n|---|---|---|\n\
         | seat | `{}` (closed: `{}` and the owner, {} bytes, for good) | `[\"{}\", seat::digest(owner, genesis, pk_seed, pk_root, expiry, link_key)]` |\n\
         | request | `{}` | `[\"{}\", requester, nonce (u64)]` |\n\
         | request escrow (Token-2022 account) | — | `[\"{}\", request]` |\n\
         | Jorts key record: the magic alone, made when a seat is created with the key or rotates to it, never closed; a key with one is refused | `{}` | `[\"{}\", pk_seed, pk_root]` |\n\
         | response buffer: a {}-byte head (the request's address), then the response records as the wire carried them | — | an account the submitter creates at `Commit`, named in `request::BUFFER` |\n",
        String::from_utf8_lossy(&st::MAGIC),
        String::from_utf8_lossy(&st::CLOSED_MAGIC),
        st::CLOSED_LEN,
        String::from_utf8_lossy(pqtlsn_sol_wire::account::SEAT_SEED),
        String::from_utf8_lossy(&rq::MAGIC),
        String::from_utf8_lossy(pqtlsn_sol_wire::account::REQUEST_SEED),
        String::from_utf8_lossy(pqtlsn_sol_wire::account::ESCROW_SEED),
        String::from_utf8_lossy(&pqtlsn_sol_wire::account::key::MAGIC),
        String::from_utf8_lossy(pqtlsn_sol_wire::account::KEY_SEED),
        rq::BUFFER_HEAD,
    );

    fixed(
        out,
        "Seat",
        "`pqtlsn_sol_wire::account::seat`: who created it and is paid its fees, its Jorts Everyday80 key, which \
         leaves of that key signed on-chain, and the Keccak-256 of its ML-DSA-87 link key (the one key a prover of a \
         request naming the seat runs its session with; fixed at `CreateSeat`), and the Jorts key and expiry it was \
         created with (`FIRST_*`): with the owner, genesis and link key, everything its address was derived from, so \
         the account opens its own address after any rotation (`seat::opening`). `ATTESTED_UNTIL` is zero for a seat \
         that was never attested; otherwise the time until which its last registered attestation counts: such a \
         seat never rotates and releases only until then (`pqtlsn_sol_wire::attest::attested_answer`). A seat of \
         the layout before the link key (`PQSLSEA1`, 289 bytes) is retired: only its owner's `CloseSeat` and a \
         settlement's read of its owner take it.",
        vec![
            f("MAGIC", 0, 8, "8"),
            f("OWNER", st::OWNER, 32, "32"),
            f("DIGEST", st::DIGEST, 32, "32"),
            f("GENESIS", st::GENESIS, 32, "32"),
            f("PK_SEED", st::PK_SEED, jorts::N, "20"),
            f("PK_ROOT", st::PK_ROOT, jorts::N, "20"),
            f("EPOCH", st::EPOCH, 4, "u32"),
            f("ATTESTED_UNTIL", st::ATTESTED_UNTIL, 4, "u32 (Unix seconds; 0: never attested)"),
            f("EXPIRY", st::EXPIRY, 8, "u64 (slot)"),
            f("LEAVES", st::LEAVES, jorts::LEAVES / 8, "bitmap"),
            f("BUMP", st::BUMP, 1, "u8"),
            f("LINK_KEY", st::LINK_KEY, 32, "32 (Keccak-256)"),
            f("FIRST_PK_SEED", st::FIRST_PK_SEED, 20, "20"),
            f("FIRST_PK_ROOT", st::FIRST_PK_ROOT, 20, "20"),
            f("FIRST_EXPIRY", st::FIRST_EXPIRY, 8, "u64 (slot)"),
        ],
        st::LEN,
    );
    fixed(
        out,
        "Request head",
        &format!(
            "`pqtlsn_sol_wire::account::request`, up to `HEAD_LEN`. After it: the `N_QUERIES` queries \
             (`pqtlsn_sol_extract::Query`, {} bytes each, at most {}) at `QUERY` = {}, then the program's own state \
             (the open's progress and the queries' extractors, `pqtlsn_sol_program::tail`), the result \
             rows of queries 1.. at `RESULTS` ({} bytes each: code u32, kind u8, length u8, value at 8), then the \
             template's `TEMPLATE_LEN` bytes as the account's last bytes (`request::template_bytes`; at most {}).",
            rq::QUERY_SIZE,
            rq::MAX_QUERIES,
            rq::QUERY,
            rq::RESULT_ROW_LEN,
            rq::MAX_TEMPLATE
        ),
        vec![
            f("MAGIC", 0, 8, "8"),
            f("STATE", rq::STATE, 1, "u8"),
            f("BUMP", rq::BUMP, 1, "u8"),
            f("ESCROW_BUMP", rq::ESCROW_BUMP, 1, "u8"),
            f("MODE", rq::MODE, 1, "u8"),
            f("ENGINE", rq::ENGINE, 1, "u8"),
            f("SETTLED", rq::SETTLED, 1, "u8"),
            f("SEALED", rq::SEALED, 1, "u8"),
            f("N_QUERIES", rq::N_QUERIES, 1, "u8"),
            f("NONCE", rq::NONCE, 8, "u64"),
            f("REQUESTER", rq::REQUESTER, 32, "32"),
            f("SEAT", rq::SEAT, 32, "32"),
            f("SPKI_SHA256", rq::SPKI_SHA256, 32, "32"),
            f("SERVER_ID", rq::SERVER_ID, 32, "32"),
            f("TEMPLATE", rq::TEMPLATE, 32, "32"),
            f("SUBMITTER", rq::SUBMITTER, 32, "32"),
            f("STATEMENT_DIGEST", rq::STATEMENT_DIGEST, 32, "32"),
            f("RESP_COMMIT", rq::RESP_COMMIT, 32, "32"),
            f("SATS_COMMIT", rq::SATS_COMMIT, 32, "32"),
            f("SID", rq::SID, 32, "32"),
            f("N_RECORDS", rq::N_RECORDS, 4, "u32"),
            f("CREATED_SLOT", rq::CREATED_SLOT, 8, "u64"),
            f("DEADLINE_SLOT", rq::DEADLINE_SLOT, 8, "u64"),
            f("CLAIM_SLOT", rq::CLAIM_SLOT, 8, "u64"),
            f("COMMIT_SLOT", rq::COMMIT_SLOT, 8, "u64"),
            f("PROVER_FEE", rq::PROVER_FEE, 8, "u64"),
            f("SETTLE_SLOT", rq::SETTLE_SLOT, 8, "u64"),
            f("PROVER", rq::PROVER, 32, "32 (pool: the only claimant, or zero)"),
            f("PAD_COMMIT", rq::PAD_COMMIT, 32, "32"),
            f("URL_LEN", rq::URL_LEN, 2, "u16"),
            f("URL", rq::URL, rq::MAX_URL, "bytes"),
            f("RESULT_CODE", rq::RESULT_CODE, 4, "u32"),
            f("RESULT_KIND", rq::RESULT_KIND, 1, "u8"),
            f("RESULT_LEN", rq::RESULT_LEN, 1, "u8"),
            f("RESULT_QUERY", rq::RESULT_QUERY, 1, "u8"),
            f("RESULT_DATE", rq::RESULT_DATE, 8, "u64 (unix s)"),
            f("RESULT_VALUE", rq::RESULT_VALUE, 128, "bytes"),
            f("RESULT_SLOT", rq::RESULT_SLOT, 8, "u64"),
            f("CLAIM_WINDOW", rq::CLAIM_WINDOW, 8, "u64 (slots)"),
            f("SEAT_FEE", rq::SEAT_FEE, 8, "u64"),
            f("BUILDER_ON_PROVER", rq::BUILDER_ON_PROVER, 8, "u64 (paid with PROVER_FEE)"),
            f("BUILDER_ON_SEAT", rq::BUILDER_ON_SEAT, 8, "u64 (paid with SEAT_FEE)"),
            f("PROVER_PAY", rq::PROVER_PAY, 1, "u8 (0 on any answer, 1 only when matched)"),
            f("CHECK", rq::CHECK, 1, "u8 (bit 0 the response checked, bit 1 and a final close_notify)"),
            f("BUILDER_WALLET", rq::BUILDER_WALLET, 32, "32 (the builders' wallet whose account the shares are paid to)"),
            f("TEMPLATE_LEN", rq::TEMPLATE_LEN, 2, "u16"),
            f("REQUEST_SHAPE", rq::REQUEST_SHAPE, 1, "u8"),
            f("DISCLOSURE", rq::DISCLOSURE, 1, "u8"),
            f("FACT_POSTED", rq::FACT_POSTED, 1, "u8"),
            f("BUFFER_LEN", rq::BUFFER_LEN, 4, "u32"),
            f("RESULTS", rq::RESULTS, 4, "u32 (offset)"),
            f("PAYER", rq::PAYER, 32, "32"),
            f("PAD", rq::PAD, 32, "32"),
            f("BUFFER", rq::BUFFER, 32, "32 (address)"),
            f("FACT_POLICY", rq::FACT_POLICY, rq::FACT_POLICY_LEN, "fact::FactPolicy"),
            f("FACT_DIGEST", rq::FACT_DIGEST, 32, "32"),
        ],
        rq::HEAD_LEN,
    );

    let _ = writeln!(out, "### Request states and modes\n\n| `STATE` | value |\n|---|---:|");
    for (n, v) in STATES {
        let _ = writeln!(out, "| {n} | {v} |");
    }
    let _ = writeln!(
        out,
        "\n`RESULT_CODE` of an EXPIRED request: uncommitted {}, seat silent {}, fact never posted {}, a retired layout's request settled unconcluded after an upgrade {}. Of a FAULTED \
         request: `record << 8 | kind`, kind bad tag {}, padded {}, content type {}, alert {}, after close_notify {}, no \
         close_notify {}.\n\n\
         | `MODE` | value |\n|---|---:|\n| pool (a prover claims it) | {} |\n| self (the requester is its own prover) | {} |\n",
        rq::EXPIRED_UNCOMMITTED,
        rq::EXPIRED_SEAT_SILENT,
        rq::EXPIRED_FACT_UNPOSTED,
        rq::EXPIRED_RETIRED_LAYOUT,
        rq::faulted::BAD_TAG,
        rq::faulted::PADDED,
        rq::faulted::CONTENT_TYPE,
        rq::faulted::ALERT,
        rq::faulted::AFTER_CLOSE,
        rq::faulted::NO_CLOSE,
        rq::MODE_POOL,
        rq::MODE_SELF,
    );
    let _ = writeln!(
        out,
        "### Seat events\n\n`sol_log_data` with `[\"{}\", kind, seat (32), epoch (u32), pk_seed || pk_root (40), \
         expiry (u64)]`; kind register {}, rotate {}, expire {}.\n",
        String::from_utf8_lossy(event::TAG),
        event::REGISTER,
        event::ROTATE,
        event::EXPIRE
    );
}

fn instructions(out: &mut String) {
    let _ = writeln!(
        out,
        "## Instructions\n\nThe first data byte is the tag. Account lists are in the doc comment of each tag in \
         `crates/pqtlsn-sol-wire/src/ix.rs`; build instructions with the encoders there (and the client's `Ix`), never by hand. \
         A retired tag is never reused.\n\n| instruction | tag |\n|---|---:|"
    );
    let mut tags = TAGS.to_vec();
    tags.sort_by_key(|t| t.1);
    for w in tags.windows(2) {
        assert_ne!(w[0].1, w[1].1, "two instructions share a tag");
    }
    for (n, t) in &tags {
        let _ = writeln!(out, "| `{n}` | {t} |");
    }
    let _ = writeln!(out);

    // COMMIT
    let st = [0u8; STATEMENT_LEN];
    let z32 = [0u8; 32];
    let x32 = [0xffu8; 32];
    let enc = |g: &dyn Fn(&mut [u8]) -> Option<usize>| {
        let mut b = vec![0u8; 8192];
        let n = g(&mut b).expect("encodes");
        b.truncate(n);
        b
    };
    let base = enc(&|o| ix::commit(o, &st, 0));
    assert_eq!(base.len(), ix::COMMIT_LEN);
    derived(
        out,
        "`COMMIT` data",
        "`ix::commit`.",
        &base,
        &[
            ("statement", "STATEMENT_LEN", enc(&|o| ix::commit(o, &[0xff; STATEMENT_LEN], 0))),
            ("buffer_len", "u32", enc(&|o| ix::commit(o, &st, u32::MAX))),
        ],
        &[("tag", 0, 1, "u8")],
    );

    let base = enc(&|o| ix::seal(o, &z32, &z32, &z32));
    assert_eq!(base.len(), ix::SEAL_LEN);
    derived(
        out,
        "`SEAL` data",
        "`ix::seal`.",
        &base,
        &[
            ("pad", "32", enc(&|o| ix::seal(o, &x32, &z32, &z32))),
            ("salt", "32", enc(&|o| ix::seal(o, &z32, &x32, &z32))),
            ("resp_commit", "32 (R: the buffer's Keccak-256)", enc(&|o| ix::seal(o, &z32, &z32, &x32))),
        ],
        &[("tag", 0, 1, "u8")],
    );

    // WRITE, with eight bytes.
    let base = enc(&|o| ix::write(o, 0, &[0; 8]));
    derived(
        out,
        "`WRITE` data",
        "`ix::write`, shown with eight bytes; the bytes are the rest of the data.",
        &base,
        &[("offset", "u32", enc(&|o| ix::write(o, u32::MAX, &[0; 8]))), ("bytes", "rest", enc(&|o| ix::write(o, 0, &[0xff; 8])))],
        &[("tag", 0, 1, "u8")],
    );

    // RELEASE
    let zs = [0u8; jorts::SIG_LEN];
    let base = enc(&|o| ix::release(o, &z32, &zs));
    assert_eq!(base.len(), ix::RELEASE_LEN);
    derived(
        out,
        "`RELEASE` data",
        "`ix::release`. The signature is Jorts Everyday80 over the seat release message's digest.",
        &base,
        &[("masked", "32", enc(&|o| ix::release(o, &x32, &zs))), ("sig", "jorts::SIG_LEN", enc(&|o| ix::release(o, &z32, &[0xff; jorts::SIG_LEN])))],
        &[("tag", 0, 1, "u8")],
    );

    let _ = writeln!(
        out,
        "### Data with no encoder in the crate\n\n| instruction | data after the tag |\n|---|---|\n\
         | `OPEN` | `budget u32` |\n| `CLAIM`, `SETTLE`, `CLOSE_REQUEST`, `CLOSE_BUFFER`, `EXPIRE_SEAT`, `CLOSE_SEAT` | none |\n\
         | `POST_FACT` | `output u8, subject_kind u8, subject_len u8, date_unix u64, subject [subject_len]` |\n| `FACT_RELEASE` | `sig (jorts::SIG_LEN)` |\n\
         | `CREATE_SEAT`, `ROTATE_SEAT_ROOT` | in the doc comment of the tag (`ix.rs`) |\n"
    );

    create_request(out);
}

/// `CREATE_REQUEST` has four variable-length fields: offsets past the first are printed as a base
/// plus the lengths before them.
fn create_request(out: &mut String) {
    let (name, tb, url, q) = (b"abc".as_slice(), [0u8; 4], [0u8; 5], [0u8; 6]);
    let c = ix::CreateRequest {
        nonce: 0,
        prover_fee: 0,
        seat_fee: 0,
        deadline_slot: 0,
        claim_window: 0,
        mode: 0,
        shape: pqtlsn_sol_wire::account::request::SHAPE_JOINT,
        disclosure: pqtlsn_sol_wire::account::request::DISCLOSE_FULL,
        prover_pay: pqtlsn_sol_wire::account::request::PAY_ON_ANSWER,
        check: 0,
        fact_policy: [0; pqtlsn_sol_wire::account::request::FACT_POLICY_LEN],
        prover: [0; 32],
        spki_sha256: [0; 32],
        server_name: name,
        template: [0; 32],
        template_bytes: &tb,
        url: &url,
        query: &q,
    };
    let enc = |c: &ix::CreateRequest| {
        let mut b = vec![0u8; 1024];
        let n = c.encode(&mut b).expect("encodes");
        b.truncate(n);
        b
    };
    let base = enc(&c);
    assert_eq!(base.len(), c.len());
    let (n2, tb2, url2, q2) = ([0xffu8; 3], [0xffu8; 4], [0xffu8; 5], [0xffu8; 6]);
    // (name, type, encoding, which variable fields precede it)
    let rows: Vec<(&str, &str, Vec<u8>, &[&str])> = vec![
        ("nonce", "u64", enc(&ix::CreateRequest { nonce: u64::MAX, ..c }), &[]),
        ("prover_fee", "u64", enc(&ix::CreateRequest { prover_fee: u64::MAX, ..c }), &[]),
        ("seat_fee", "u64", enc(&ix::CreateRequest { seat_fee: u64::MAX, ..c }), &[]),
        ("deadline_slot", "u64", enc(&ix::CreateRequest { deadline_slot: u64::MAX, ..c }), &[]),
        ("claim_window", "u64", enc(&ix::CreateRequest { claim_window: u64::MAX, ..c }), &[]),
        ("mode", "u8", enc(&ix::CreateRequest { mode: u8::MAX, ..c }), &[]),
        ("shape", "u8", enc(&ix::CreateRequest { shape: u8::MAX, ..c }), &[]),
        ("disclosure", "u8", enc(&ix::CreateRequest { disclosure: u8::MAX, ..c }), &[]),
        ("prover_pay", "u8", enc(&ix::CreateRequest { prover_pay: u8::MAX, ..c }), &[]),
        ("check", "u8", enc(&ix::CreateRequest { check: u8::MAX, ..c }), &[]),
        ("fact_policy", "34", enc(&ix::CreateRequest { fact_policy: [0xff; 34], ..c }), &[]),
        ("prover", "32", enc(&ix::CreateRequest { prover: [0xff; 32], ..c }), &[]),
        ("spki_sha256", "32", enc(&ix::CreateRequest { spki_sha256: [0xff; 32], ..c }), &[]),
        ("name_len", "u8", enc(&ix::CreateRequest { server_name: b"abcd", ..c }), &[]),
        ("name", "name_len", enc(&ix::CreateRequest { server_name: &n2, ..c }), &[]),
        ("template", "32", enc(&ix::CreateRequest { template: [0xff; 32], ..c }), &["name_len"]),
        ("template_len", "u16", enc(&ix::CreateRequest { template_bytes: &[0u8; 5], ..c }), &["name_len"]),
        ("template bytes", "template_len", enc(&ix::CreateRequest { template_bytes: &tb2, ..c }), &["name_len"]),
        ("url_len", "u16", enc(&ix::CreateRequest { url: &[0u8; 6], ..c }), &["name_len", "template_len"]),
        ("url", "url_len", enc(&ix::CreateRequest { url: &url2, ..c }), &["name_len", "template_len"]),
        (
            "queries",
            "rest (1 to 8 `pqtlsn_sol_extract::Query`, 196 bytes each)",
            enc(&ix::CreateRequest { query: &q2, ..c }),
            &["name_len", "template_len", "url_len"],
        ),
    ];
    let sample = |v: &str| match v {
        "name_len" => name.len(),
        "template_len" => tb.len(),
        "url_len" => url.len(),
        _ => unreachable!(),
    };
    let _ = writeln!(
        out,
        "### `CREATE_REQUEST` data\n\n`ix::CreateRequest::encode` / `parse`. Offsets after `name` move with the lengths \
         before them.\n\n| offset | bytes | field | type |\n|---:|---|---|---|\n| 0 | 1 | `tag` | u8 |"
    );
    let mut json = vec!["{\"name\":\"tag\",\"at\":0,\"after\":[],\"len\":1,\"ty\":\"u8\"}".to_string()];
    for (n, ty, e, before) in rows {
        // A length change shifts what follows; the field's own bytes are where the encodings first differ.
        let o = base.iter().zip(&e).position(|(a, b)| a != b).expect("the field changed no byte");
        let fixed = o - before.iter().map(|v| sample(v)).sum::<usize>();
        let after: Vec<String> = before.iter().map(|v| js(v)).collect();
        let at = if before.is_empty() { fixed.to_string() } else { format!("{fixed} + {}", before.join(" + ")) };
        let w = match ty {
            "u64" => "8".to_string(),
            "u16" => "2".to_string(),
            "u8" => "1".to_string(),
            "32" => "32".to_string(),
            t => t.split(' ').next().unwrap_or(t).to_string(),
        };
        let _ = writeln!(out, "| {at} | {w} | `{n}` | {ty} |");
        let len = if w.parse::<usize>().is_ok() { w.clone() } else { js(&w) };
        json.push(format!("{{\"name\":{},\"at\":{fixed},\"after\":[{}],\"len\":{len},\"ty\":{}}}", js(n), after.join(","), js(ty)));
    }
    let _ = writeln!(out);
    json_member(
        "create_request_data",
        format!("{{\"title\":\"`CREATE_REQUEST` data\",\"tag\":{},\"fields\":[{}]}}", ix::CREATE_REQUEST, json.join(",")),
    );
    // The retired CreateRequest tags whose transactions are in the ledger (`ix::CREATE_REQUEST`'s
    // doc): the current fields less the ones each predates. A reader of a closed request finds its
    // queries in its CreateRequest, whichever tag made it.
    let retired: [(u8, &[&str]); 2] = [(42, &["check"]), (30, &["prover_pay", "check"])];
    let retired: Vec<String> = retired
        .iter()
        .map(|(tag, without)| format!("{{\"tag\":{tag},\"without\":[{}]}}", without.iter().map(|f| js(f)).collect::<Vec<_>>().join(",")))
        .collect();
    json_member("create_request_retired", format!("[{}]", retired.join(",")));
}

/// The sizes and limits, by name, with a note.
const LIMITS: [(&str, &str, u64); 17] = [
    ("statement::STATEMENT_LEN", "", STATEMENT_LEN as u64),
    ("statement::MAX_SEATS", "", MAX_SEATS as u64),
    ("jorts::PK_LEN", "", jorts::PK_LEN as u64),
    ("jorts::SIG_LEN", "", jorts::SIG_LEN as u64),
    ("jorts::LEAVES", " (per key)", jorts::LEAVES as u64),
    ("release::MASKED_LEN", "", MASKED_LEN as u64),
    ("ix::COMMIT_LEN", "", ix::COMMIT_LEN as u64),
    ("ix::RELEASE_LEN", "", ix::RELEASE_LEN as u64),
    ("request::MAX_TEMPLATE", "", rq::MAX_TEMPLATE as u64),
    ("request::MAX_URL", "", rq::MAX_URL as u64),
    ("request::MAX_SERVER_NAME", "", rq::MAX_SERVER_NAME as u64),
    ("request::RELEASE_WINDOW_SLOTS", "", rq::RELEASE_WINDOW_SLOTS),
    ("request::MAX_DEADLINE_SLOTS", "", rq::MAX_DEADLINE_SLOTS),
    ("request::MAX_BUFFER", "", rq::MAX_BUFFER as u64),
    ("request::BUILDER_BPS", " (the builders' share of each fee paid, basis points)", rq::BUILDER_BPS),
    ("records::CHUNK", "", records::CHUNK as u64),
    ("records::MAX_PAYLOAD", "", records::MAX_PAYLOAD as u64),
];

fn constants(out: &mut String) {
    let _ = writeln!(out, "## Sizes, limits and hash domains\n\n| constant | value |\n|---|---:|");
    for (n, note, v) in LIMITS {
        let _ = writeln!(out, "| `{n}`{note} | {v} |");
    }
    let _ = writeln!(out);
    let _ = writeln!(
        out,
        "Every hash is Keccak-256 with the legacy padding (`sol_keccak256`), the domain string first.\n\n| domain | used for |\n|---|---|"
    );
    for (d, what) in DOMAINS {
        let _ = writeln!(out, "| `{}` | {what} |", String::from_utf8_lossy(d));
    }
    let _ = writeln!(out);
}

/// The JSON members besides the tables: magics, states and codes, tags, limits, domains, and the
/// query layout (`pqtlsn_sol_extract::Query`, by `offset_of!` on the struct itself).
fn json_extra() {
    use pqtlsn_sol_extract::{Error, Query};
    use pqtlsn_sol_wire::fact;
    let s8 = |m: &[u8; 8]| js(&String::from_utf8_lossy(m));
    json_member(
        "magic",
        format!(
            "{{\"seat\":{},\"seat_retired\":{},\"seat_closed\":{},\"request\":{},\"key\":{}}}",
            s8(&st::MAGIC),
            s8(&st::RETIRED_MAGIC),
            s8(&st::CLOSED_MAGIC),
            s8(&rq::MAGIC),
            s8(&pqtlsn_sol_wire::account::key::MAGIC)
        ),
    );
    // Every request layout a build still reads (`request::CURRENT`, then `request::RETIRED`): each
    // is the current head cut at its length, its queries from there.
    let layouts: Vec<String> = core::iter::once(rq::CURRENT)
        .chain(rq::RETIRED)
        .map(|l| format!("{{\"magic\":{},\"head_len\":{},\"current\":{}}}", s8(&l.magic), l.head_len, l.is_current()))
        .collect();
    json_member("request_layouts", format!("[{}]", layouts.join(",")));
    json_member(
        "seat_consts",
        json_ints(&[
            ("LEN", st::LEN),
            ("RETIRED_LEN", st::RETIRED_LEN),
            ("CLOSED_LEN", st::CLOSED_LEN),
            ("CLOSED_OWNER", st::CLOSED_OWNER),
            ("KEY_LEN", pqtlsn_sol_wire::account::key::LEN),
        ]),
    );
    json_member(
        "request_consts",
        json_ints(&[
            ("HEAD_LEN", rq::HEAD_LEN as u64),
            ("QUERY", rq::QUERY as u64),
            ("QUERY_SIZE", rq::QUERY_SIZE as u64),
            ("MAX_QUERIES", rq::MAX_QUERIES as u64),
            ("RESULT_ROW_LEN", rq::RESULT_ROW_LEN as u64),
            ("BUFFER_HEAD", rq::BUFFER_HEAD as u64),
            ("FACT_POLICY_LEN", rq::FACT_POLICY_LEN as u64),
            ("RELEASE_WINDOW_SLOTS", rq::RELEASE_WINDOW_SLOTS),
            ("OPEN_GRACE", rq::OPEN_GRACE),
            ("CLOSE_GRACE", rq::CLOSE_GRACE),
            ("BUILDER_BPS", rq::BUILDER_BPS),
        ]),
    );
    json_member("states", json_ints(&STATES));
    json_member(
        "expired",
        json_ints(&[
            ("UNCOMMITTED", rq::EXPIRED_UNCOMMITTED),
            ("SEAT_SILENT", rq::EXPIRED_SEAT_SILENT),
            ("FACT_UNPOSTED", rq::EXPIRED_FACT_UNPOSTED),
        ]),
    );
    json_member("modes", json_ints(&[("POOL", rq::MODE_POOL), ("SELF", rq::MODE_SELF)]));
    json_member("shapes", json_ints(&[("JOINT", rq::SHAPE_JOINT), ("PROVED_TAIL", rq::SHAPE_PROVED_TAIL), ("PROVER_TAIL", rq::SHAPE_PROVER_TAIL)]));
    json_member("disclosure", json_ints(&[("FULL", rq::DISCLOSE_FULL), ("FACT", rq::DISCLOSE_FACT)]));
    json_member("prover_pay", json_ints(&[("ON_ANSWER", rq::PAY_ON_ANSWER), ("ON_MATCH", rq::PAY_ON_MATCH)]));
    json_member("check", json_ints(&[("TAGS", rq::CHECK_TAGS), ("CLOSE", rq::CHECK_CLOSE)]));
    json_member(
        "faulted",
        json_ints(&[
            ("BAD_TAG", rq::faulted::BAD_TAG),
            ("PADDED", rq::faulted::PADDED),
            ("CONTENT_TYPE", rq::faulted::CONTENT_TYPE),
            ("ALERT", rq::faulted::ALERT),
            ("AFTER_CLOSE", rq::faulted::AFTER_CLOSE),
            ("NO_CLOSE", rq::faulted::NO_CLOSE),
        ]),
    );
    json_member("builder_owner_mainnet", js(rq::BUILDER_OWNER_MAINNET));
    json_member(
        "seat_event",
        format!(
            "{{\"tag\":{},\"kinds\":{}}}",
            js(&String::from_utf8_lossy(event::TAG)),
            json_ints(&[("REGISTER", event::REGISTER), ("ROTATE", event::ROTATE), ("EXPIRE", event::EXPIRE)])
        ),
    );
    json_member("tags", json_ints(&TAGS));
    // Each instruction's accounts, as the doc comment of its tag in `ix.rs` (or `fact.rs`) lists them.
    let src = [include_str!("../src/ix.rs"), include_str!("../src/fact.rs")].concat();
    let lists: Vec<String> = TAGS
        .iter()
        .filter_map(|(n, _)| {
            let at = src.find(&format!("pub const {n}: u8 = "))?;
            let doc: Vec<&str> = src[..at].lines().rev().take_while(|l| l.trim_start().starts_with("///")).collect();
            let doc = doc.iter().rev().map(|l| l.trim_start().trim_start_matches("///").trim()).collect::<Vec<_>>().join(" ");
            let list = doc.strip_prefix("`[")?.split("]`").next()?;
            let names: Vec<String> = list.split(',').map(|a| js(a.trim())).collect();
            Some(format!("{}:[{}]", js(n), names.join(",")))
        })
        .collect();
    json_member("accounts", format!("{{{}}}", lists.join(",")));
    json_member(
        "fact",
        json_ints(&[
            ("AT_LEAST", fact::AT_LEAST),
            ("AT_MOST", fact::AT_MOST),
            ("EQUALS", fact::EQUALS),
            ("KECCAK256", fact::KECCAK256),
            ("SUBJECT_FLAG", fact::SUBJECT_FLAG),
            ("KIND_FACT", fact::KIND_FACT),
        ]),
    );
    json_member("limits", json_ints(&LIMITS.map(|(n, _, v)| (n, v))));
    let d: Vec<String> = DOMAINS.iter().map(|(d, w)| format!("{{\"domain\":{},\"use\":{}}}", js(&String::from_utf8_lossy(d)), js(w))).collect();
    json_member("domains", format!("[{}]", d.join(",")));
    json_member("records", json_ints(&[("CHUNK", records::CHUNK), ("TAG", records::TAG), ("MAX_PAYLOAD", records::MAX_PAYLOAD)]));

    // The query, field by field from the struct.
    macro_rules! q {
        ($($f:ident),*) => {{
            let z = Query::json(b"a/b", &[], pqtlsn_sol_extract::TYPE_NUMBER, 1, false).expect("a query");
            vec![$((core::mem::offset_of!(Query, $f), core::mem::size_of_val(&z.$f), stringify!($f), core::any::type_name_of_val(&z.$f))),*]
        }};
    }
    let rows: Vec<(usize, usize, &str, &str)> = q!(
        max_body,
        range_offset,
        seg_index,
        range_len,
        extract_kind,
        expected_type,
        require_date,
        ctype_len,
        nseg,
        reserved,
        seg_kind,
        seg_end,
        ctype,
        path
    );
    assert_eq!(rows.iter().map(|r| r.1).sum::<usize>(), Query::SIZE);
    json_table("Query", &rows, Query::SIZE);
    json_member(
        "query_consts",
        json_ints(&[
            ("EXTRACT_RANGE", pqtlsn_sol_extract::EXTRACT_RANGE),
            ("EXTRACT_JSON", pqtlsn_sol_extract::EXTRACT_JSON),
            ("TYPE_RAW", pqtlsn_sol_extract::TYPE_RAW),
            ("TYPE_STRING", pqtlsn_sol_extract::TYPE_STRING),
            ("TYPE_NUMBER", pqtlsn_sol_extract::TYPE_NUMBER),
            ("TYPE_BOOL", pqtlsn_sol_extract::TYPE_BOOL),
            ("TYPE_NULL", pqtlsn_sol_extract::TYPE_NULL),
            ("SEG_KEY", pqtlsn_sol_extract::SEG_KEY),
            ("SEG_INDEX", pqtlsn_sol_extract::SEG_INDEX),
            ("MAX_SEGS", pqtlsn_sol_extract::MAX_SEGS as u8),
        ]),
    );
    let errs: Vec<String> =
        (1..=u8::MAX).filter_map(|c| Error::from_code(c).map(|e| format!("{}:{}", js(&c.to_string()), js(&format!("{e:?}"))))).collect();
    json_member("extract_errors", format!("{{{}}}", errs.join(",")));
}

fn main() {
    let json = std::env::args().any(|a| a == "--json");
    let mut out = String::new();
    let _ = writeln!(
        out,
        "# sol-pqtlsn layouts\n\nsol-pqtlsn is a separate project built on pqtlsn, the notary, and shares its repository for convenience; the notary has nothing to do with Solana.\n\nGenerated from `crates/pqtlsn-sol-wire` by\n\n```sh\ncargo run -q -p pqtlsn-sol-wire --example layouts > docs/LAYOUTS.md\n```\n\n\
         Do not edit by hand: CI regenerates this file and fails if it differs. Every offset is in bytes; integers are little-endian.\n"
    );
    accounts(&mut out);
    let _ = writeln!(out, "## Signed bytes\n");
    statement(&mut out);
    seat_release(&mut out);
    instructions(&mut out);
    constants(&mut out);
    if json {
        json_extra();
        let members = JSON.with(|j| j.borrow().join(",\n"));
        println!("{{\"generator\":\"cargo run -q -p pqtlsn-sol-wire --example layouts -- --json\",\n{members}}}");
        return;
    }
    print!("{}", out.trim_end());
    println!();
}
