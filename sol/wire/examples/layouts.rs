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
use pqtlsn_sol_wire::context::{self, Admission, ADMISSION_LEN, SUBMITTER_DOMAIN};
use pqtlsn_sol_wire::fees::{self, Floors};
use pqtlsn_sol_wire::release::{Endorsement, ENDORSEMENT_BYTES, ENDORSEMENT_LEN, ENDORSE_DOMAIN, LOCK_DOMAIN, MASKED_LEN, TOKEN_LEN};
use pqtlsn_sol_wire::{ix, jorts};
use pqtlsn_wire::statement::{
    Core, Kind, NotaryPosition, Release, Resumed, Shared, Statement, ENGINE_ASYMMETRIC, ENGINE_AUTHENTICATED, HEAD_LEN, MAX_SEATS, MLDSA_CONTEXT,
    RESUMED_LEN, SHARED_LEN, TAG, VERSION,
};
use pqtlsn_wire::{check, digest, records};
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

const ZERO_CORE: Core = Core {
    sid: [0; 32],
    context: [0; 32],
    time_unix: 0,
    group: 0,
    suite: 0,
    server_id: [0; 32],
    template: [0; 32],
    req_commit: [0; 32],
    sats_commit: [0; 32],
    cats_commit: [0; 32],
    seat_keys: [0; 32],
    share_root: [0; 32],
};

const ZERO_SHARED: Shared = Shared {
    core: ZERO_CORE,
    engine: 0,
    binding: 0,
    split: 0,
    seats: 0,
    threshold: 0,
    transcript_id: [0; 32],
    release: Release::Deferred { pad_commit: [0; 32] },
};

/// The head's fields, found by encoding `wrap` of the zero core with one field set.
fn core_fields(wrap: &dyn Fn(Core) -> Statement) -> Vec<(&'static str, &'static str, Vec<u8>)> {
    let one = |g: &dyn Fn(&mut Core)| {
        let mut c = ZERO_CORE;
        g(&mut c);
        wrap(c).to_bytes().to_vec()
    };
    let x = [0xff; 32];
    vec![
        ("sid", "32", one(&|c| c.sid = x)),
        ("context", "32 (sol-pqtlsn: `context::context`, below)", one(&|c| c.context = x)),
        ("time_unix", "u64", one(&|c| c.time_unix = u64::MAX)),
        ("group", "u16 (TLS NamedGroup)", one(&|c| c.group = u16::MAX)),
        ("suite", "u16 (TLS CipherSuite)", one(&|c| c.suite = u16::MAX)),
        ("server_id", "32", one(&|c| c.server_id = x)),
        ("template", "32", one(&|c| c.template = x)),
        ("req_commit", "32", one(&|c| c.req_commit = x)),
        ("sats_commit", "32", one(&|c| c.sats_commit = x)),
        ("cats_commit", "32", one(&|c| c.cats_commit = x)),
        ("seat_keys", "32", one(&|c| c.seat_keys = x)),
        ("share_root", "32", one(&|c| c.share_root = x)),
    ]
}

fn statement(out: &mut String) {
    let tag = String::from_utf8_lossy(&TAG).into_owned();
    let known: &[(&str, usize, usize, &str)] = &[("tag", 0, 16, "16"), ("version", 16, 1, "u8 (2)")];

    // Kinds 1, 2 and 4: the kind byte is the release's, the last field its commitment.
    let base = Statement::Shared(ZERO_SHARED).to_bytes().to_vec();
    let one = |g: &dyn Fn(&mut Shared)| {
        let mut s = ZERO_SHARED;
        g(&mut s);
        Statement::Shared(s).to_bytes().to_vec()
    };
    let x = [0xff; 32];
    let mut fields = core_fields(&|core| Statement::Shared(Shared { core, ..ZERO_SHARED }));
    fields.extend([
        ("kind", "u8 (1 relayed, 2 deferred, 4 sealed)", one(&|s| s.release = Release::Relayed { resp_commit: [0; 32] })),
        ("engine", "u8 (1 authenticated, 2 asymmetric)", one(&|s| s.engine = u8::MAX)),
        ("binding", "u8 (0 prover held the connection, k seat k)", one(&|s| s.binding = u8::MAX)),
        ("split", "u8 (0 joint)", one(&|s| s.split = u8::MAX)),
        ("seats", "u8 (N)", one(&|s| s.seats = u8::MAX)),
        ("threshold", "u8 (t)", one(&|s| s.threshold = u8::MAX)),
        ("transcript_id", "32", one(&|s| s.transcript_id = x)),
        ("pad_commit", "32 (kind 2; kind 1: `resp_commit`; kind 4: `masked_commit`)", one(&|s| s.release = Release::Deferred { pad_commit: x })),
    ]);
    let intro = format!(
        "`pqtlsn_wire::statement::Statement`, the notary's statement, tag `{tag}`, version {VERSION}. The seats sign these bytes with \
         ML-DSA-87 under the context `{}`. Kind 1 (relayed release), kind 2 (deferred release) and kind 4 (sealed release: \
         the last field is `Keccak-256(\"pqtlsn/masked\" || masked)`, the seat's masked secret committed in the computation) \
         share this layout; at most {MAX_SEATS} seats, one under deferred and sealed release. The program takes kind 2 for a \
         public request and kind 4 for a sealed one (`Commit`), and names it by its Keccak-256 (`statement_digest`, inside \
         the seat's endorsement).",
        String::from_utf8_lossy(MLDSA_CONTEXT)
    );
    derived(out, "Statement `pqtlsn/statement` kinds 1, 2 and 4", &intro, &base, &fields, known);
    assert_eq!(base.len(), SHARED_LEN);

    // Kind 3.
    let z = Resumed { core: ZERO_CORE, position: NotaryPosition::OffPath, resp_commit: [0; 32] };
    let base = Statement::Resumed(z).to_bytes().to_vec();
    let mut fields = core_fields(&|core| Statement::Resumed(Resumed { core, ..z }));
    fields.push(("resp_commit", "32", Statement::Resumed(Resumed { resp_commit: x, ..z }).to_bytes().to_vec()));
    let known: Vec<(&str, usize, usize, &str)> =
        known.iter().copied().chain([("kind", 17, 1, "u8 (3)"), ("position", HEAD_LEN, 1, "u8 (1 off the connection's path)")]).collect();
    derived(
        out,
        "Statement `pqtlsn/statement` kind 3",
        "A partitioned resumption. Never the program's: `Commit` refuses it.",
        &base,
        &fields,
        &known,
    );
    assert_eq!(base.len(), RESUMED_LEN);
}

/// The context sol-pqtlsn gives a session, and the admission block a prover hands a seat.
fn session_context(out: &mut String) {
    let _ = writeln!(
        out,
        "### Session context\n\nThe 32 bytes at the statement's `context`: `Keccak-256(\"{}\" || program_id (32) || genesis (32) || \
         request (32) || submitter (32) || seat (32))` (`pqtlsn_sol_wire::context::context`): the program, the genesis the serving \
         seat's owner declared (`seat::GENESIS`), the request account, the key that will commit it and the seat that serves it. \
         `Commit` refuses a statement whose context is not this hash of its own id, the seat's genesis, the request's address, the \
         signing submitter and the seat account it is given.\n",
        String::from_utf8_lossy(context::DOMAIN)
    );
    let z = Admission { request: [0; 32], submitter: [0; 32], submitter_sig: [0; 64] };
    let fields: Vec<(&str, &str, Vec<u8>)> = vec![
        ("request", "32", Admission { request: [0xff; 32], ..z }.to_bytes().to_vec()),
        ("submitter", "32", Admission { submitter: [0xff; 32], ..z }.to_bytes().to_vec()),
        ("submitter_sig", "64 (Ed25519)", Admission { submitter_sig: [0xff; 64], ..z }.to_bytes().to_vec()),
    ];
    let intro = format!(
        "`pqtlsn_sol_wire::context::Admission`: the block a prover sends the seat at the hello, so the seat can read the request, \
         check that it lists the seat and allows the submitter, and recompute the context. The signature is the submitter's over \
         `\"{}\" || sid` (the first byte is 0xff).",
        String::from_utf8_lossy(&SUBMITTER_DOMAIN[1..])
    );
    derived(out, "Admission block", &intro, &z.to_bytes(), &fields, &[]);
    assert_eq!(z.to_bytes().len(), ADMISSION_LEN);
}

/// The fields `Endorsement::digest` hashes after its domain, in its order (not the order of
/// `Endorsement::to_bytes`); `endorsement` checks it against the crate's digest.
const ENDORSE_DIGEST_ORDER: [&str; 9] =
    ["program_id", "request", "instance", "attempt", "seat", "statement_digest", "resp_commit", "lock", "commit_by"];

struct Kk;
impl pqtlsn_wire::Keccak for Kk {
    fn hashv(&self, parts: &[&[u8]]) -> [u8; 32] {
        pqtlsn_crypto::keccak::keccak256_parts(parts)
    }
}

fn endorsement(out: &mut String) {
    let z = Endorsement {
        program_id: [0; 32],
        request: [0; 32],
        instance: 0,
        attempt: 0,
        seat: [0; 32],
        statement_digest: [0; 32],
        resp_commit: [0; 32],
        lock: [0; 32],
        commit_by: 0,
    };
    let one = |g: &dyn Fn(&mut Endorsement)| {
        let mut e = z;
        g(&mut e);
        e.to_bytes().to_vec()
    };
    let x = [0xff; 32];
    let fields: Vec<(&str, &str, Vec<u8>)> = vec![
        ("program_id", "32", one(&|e| e.program_id = x)),
        ("request", "32", one(&|e| e.request = x)),
        ("instance", "u64 (the request's `CREATED_SLOT`)", one(&|e| e.instance = u64::MAX)),
        ("attempt", "u32 (the request's `ATTEMPT`)", one(&|e| e.attempt = u32::MAX)),
        ("seat", "32 (the serving seat's account)", one(&|e| e.seat = x)),
        ("statement_digest", "32", one(&|e| e.statement_digest = x)),
        ("resp_commit", "32 (R: Keccak-256 of the records the seat saw)", one(&|e| e.resp_commit = x)),
        ("lock", "32 (`release::lock` of the seat's release token)", one(&|e| e.lock = x)),
        ("commit_by", "u64 (slot: `Commit` lands strictly before it)", one(&|e| e.commit_by = u64::MAX)),
    ];
    // The digest's preimage, built from the table in ENDORSE_DIGEST_ORDER, is the crate's.
    let e = Endorsement {
        program_id: [1; 32],
        request: [2; 32],
        instance: 0x0303_0303_0303_0303,
        attempt: 0x0909_0909,
        seat: [4; 32],
        statement_digest: [5; 32],
        resp_commit: [6; 32],
        lock: [7; 32],
        commit_by: 0x0808_0808_0808_0808,
    };
    let b = e.to_bytes();
    let base = z.to_bytes();
    let mut pre: Vec<&[u8]> = vec![ENDORSE_DOMAIN];
    for name in ENDORSE_DIGEST_ORDER {
        let (o, l) = span(&base, &fields.iter().find(|f| f.0 == name).expect("a field").2);
        pre.push(&b[o..o + l]);
    }
    assert_eq!(pqtlsn_wire::Keccak::hashv(&Kk, &pre), e.digest(&Kk), "ENDORSE_DIGEST_ORDER is not Endorsement::digest's order");
    let order = ENDORSE_DIGEST_ORDER.join(" || ");
    let intro = format!(
        "`pqtlsn_sol_wire::release::Endorsement`: what the serving seat signs once per session, before the prover's commitment. \
         These are `Endorsement::to_bytes` (how a serving process hands it to its signer). The Jorts Everyday80 signature (one \
         leaf) is over `Keccak-256(\"{}\" || {order})`, integers little-endian: the request's instance and attempt, the statement \
         (`statement_digest`, Keccak-256 of its 387 bytes), the records the seat saw (`resp_commit`, the `R` the `Commit` carries), \
         the release lock and the seat's commit-by slot. The lock is `Keccak-256(\"{}\" || token)` of a {TOKEN_LEN}-byte token the \
         seat journals with its masked secret before the signature leaves, and reveals in its `Release`.",
        String::from_utf8_lossy(ENDORSE_DOMAIN),
        String::from_utf8_lossy(LOCK_DOMAIN)
    );
    derived(out, "Seat endorsement message", &intro, &base, &fields, &[]);
    assert_eq!(base.len(), ENDORSEMENT_BYTES);
    json_member(
        "endorsement_digest",
        format!(
            "{{\"domain\":{},\"order\":[{}]}}",
            js(&String::from_utf8_lossy(ENDORSE_DOMAIN)),
            ENDORSE_DIGEST_ORDER.iter().map(|n| js(n)).collect::<Vec<_>>().join(",")
        ),
    );

    let zs = [0u8; jorts::MAX_SIG_LEN];
    let base = z.in_buffer(&zs).expect("a whole field");
    let fields: Vec<(&str, &str, Vec<u8>)> = vec![
        ("lock", "32", Endorsement { lock: x, ..z }.in_buffer(&zs).expect("a whole field").to_vec()),
        ("commit_by", "u64 (slot)", Endorsement { commit_by: u64::MAX, ..z }.in_buffer(&zs).expect("a whole field").to_vec()),
        (
            "sig",
            "988 (Jorts Everyday80, one leaf: the jorts::sig_len(HEIGHT) bytes of a signature under the seat's key, then zeros)",
            z.in_buffer(&[0xff; jorts::MAX_SIG_LEN]).expect("a whole field").to_vec(),
        ),
    ];
    derived(
        out,
        "Buffer endorsement",
        &format!(
            "`Endorsement::in_buffer`: the {ENDORSEMENT_LEN} bytes the prover writes at the start of its buffer, after the \
             {}-byte head (`WRITE` offset 0); its records follow at buffer offset {}. `Commit` rebuilds the digest from the \
             request, its `CREATED_SLOT` and `ATTEMPT`, the seat account it is given, the statement and `R` it carries and these lock and \
             commit-by bytes, and lands only strictly before that slot, which is at most the deadline (`LATE`). The signature field is \
             one width for every seat: a key of height `h` (the seat's `HEIGHT`) signs `jorts::sig_len(h)` = 668 + 20h bytes ({} at \
             height {}, {} at {}), and `Commit` reads those and refuses the field unless every byte after them is zero (`SIGNATURE`).",
            rq::BUFFER_HEAD,
            rq::BUFFER_RECORDS,
            jorts::sig_len(jorts::SEAT_HEIGHT),
            jorts::SEAT_HEIGHT,
            jorts::sig_len(10),
            10,
        ),
        &base,
        &fields,
        &[],
    );
    assert_eq!(base.len(), ENDORSEMENT_LEN);
}

/// The request's states, by name.
const STATES: [(&str, u8); 9] = [
    ("OPEN", rq::OPEN),
    ("COMMITTED", rq::COMMITTED),
    ("RELEASED", rq::RELEASED),
    ("FULFILLED", rq::FULFILLED),
    ("UNANSWERED", rq::UNANSWERED),
    ("NO_ANSWER", rq::NO_ANSWER),
    ("EXPIRED", rq::EXPIRED),
    ("FAULTED", rq::FAULTED),
    ("SEALED", rq::SEALED),
];

/// Every instruction tag, by name.
const TAGS: [(&str, u8); 13] = [
    ("CREATE_SEAT", ix::CREATE_SEAT),
    ("ROTATE_SEAT_ROOT", ix::ROTATE_SEAT_ROOT),
    ("CREATE_REQUEST", ix::CREATE_REQUEST),
    ("COMMIT", ix::COMMIT),
    ("RELEASE", ix::RELEASE),
    ("WRITE", ix::WRITE),
    ("OPEN", ix::OPEN),
    ("CLOSE_BUFFER", ix::CLOSE_BUFFER),
    ("SETTLE", ix::SETTLE),
    ("CLOSE_REQUEST", ix::CLOSE_REQUEST),
    ("EXPIRE_SEAT", ix::EXPIRE_SEAT),
    ("CLOSE_SEAT", ix::CLOSE_SEAT),
    ("REOPEN", ix::REOPEN),
];

/// The hash domains and what each is for.
const DOMAINS: [(&[u8], &str); 18] = [
    (digest::SERVER_DOMAIN, "`digest::server_id`: the server's name and key"),
    (digest::TEMPLATE_DOMAIN, "`digest::template_digest`: the request template"),
    (digest::TRANSCRIPT_DOMAIN, "`digest::transcript_id`"),
    (digest::SATS_DOMAIN, "`digest::sats_commitment`: the server traffic secret"),
    (digest::PAD_DOMAIN, "`digest::pad_commitment`: the prover's pad"),
    (digest::MASKED_DOMAIN, "`digest::masked_commitment`: the seat's masked secret of a sealed answer"),
    (
        pqtlsn_sol_wire::release::SEALED_PAD_DOMAIN,
        "`release::sealed_pad_info`: the HPKE info of a sealed answer's pad (with program, request, instance)",
    ),
    (digest::SEAT_KEYS_DOMAIN, "`digest::seat_keys`: the seats' ML-DSA-87 keys"),
    (digest::SHARES_DOMAIN, "`digest::share_root`"),
    (records::RESPONSE_DOMAIN, "response records commitment"),
    (records::REQUEST_DOMAIN, "request records commitment"),
    (records::HEADER_DOMAIN, "a record's header-and-tag leaf"),
    (records::CHUNK_DOMAIN, "a 64-byte ciphertext chunk leaf"),
    (pqtlsn_wire::merkle::NODE_DOMAIN, "a Merkle node"),
    (context::DOMAIN, "`context::context`: a session's context"),
    (ENDORSE_DOMAIN, "a seat's endorsement of a session: its statement, records, instance, attempt, lock and commit-by slot"),
    (LOCK_DOMAIN, "a seat's release lock"),
    (ix::ROTATION_DOMAIN, "a seat's key rotation"),
];

fn accounts(out: &mut String) {
    let _ = writeln!(
        out,
        "## Accounts\n\nThe seat and the request are PDAs of the program and open with an 8-byte magic whose last character is the \
         layout's version: a reader compares all eight bytes and refuses anything else. Integers are little-endian.\n\n\
         | account | magic | seeds |\n|---|---|---|\n\
         | seat | `{}` (closed by its owner: the account is gone, and its first key's record keeps the address from naming a seat again) | `[\"{}\", seat::digest(owner, genesis, pk_seed, pk_root, expiry, link_key, height)]` |\n\
         | request | `{}` | `[\"{}\", requester, nonce (u64)]` |\n\
         | request escrow (Token-2022 account) | — | `[\"{}\", request]` |\n\
         | Jorts key record: the magic alone, made when a seat is created with the key or rotates to it, never closed; a key with one is refused | `{}` | `[\"{}\", pk_seed, pk_root]` |\n\
         | response buffer: a {}-byte head (zero until `Commit` sets it to the request's address), the seat's endorsement ({} bytes, below), then the response records as the wire carried them, from offset {} | — | `create_with_seed(submitter, buffer_seed(request), program)`, made and written by the submitter before `Commit`, named in `request::BUFFER` |\n\
         | template buffer (pool requests): the same head (zero until `CreateRequest` sets it to the request's address), then the template (`TEMPLATE_LEN` bytes, its `template_digest` the request's `TEMPLATE`; `request::request_template`) | — | `create_with_seed(requester, template_seed(request), program)`, made and written by the requester before `CreateRequest`, closed with the request |\n",
        String::from_utf8_lossy(&st::MAGIC),
        String::from_utf8_lossy(pqtlsn_sol_wire::account::SEAT_SEED),
        String::from_utf8_lossy(&rq::MAGIC),
        String::from_utf8_lossy(pqtlsn_sol_wire::account::REQUEST_SEED),
        String::from_utf8_lossy(pqtlsn_sol_wire::account::ESCROW_SEED),
        String::from_utf8_lossy(&pqtlsn_sol_wire::account::key::MAGIC),
        String::from_utf8_lossy(pqtlsn_sol_wire::account::KEY_SEED),
        rq::BUFFER_HEAD,
        ENDORSEMENT_LEN,
        rq::BUFFER_RECORDS,
    );

    // The numbers the seat's prose and the limits' notes give.
    assert_eq!((st::LEAVES, st::len(10), st::MAX_LEN, jorts::sig_len(0)), (242, 370, 8_434, 668));
    fixed(
        out,
        "Seat",
        "`pqtlsn_sol_wire::account::seat`: who created it and is paid its fees, its Jorts Everyday80 key, which \
         leaves of that key a `Commit` took, and the Keccak-256 of its ML-DSA-87 link key (the one key a prover of a \
         request naming the seat runs its session with; fixed at `CreateSeat`), and the Jorts key and expiry it was \
         created with (`FIRST_*`): with the owner, genesis and link key, everything its address was derived from, so \
         the account opens its own address after any rotation (`seat::opening`). `ATTESTED_UNTIL` is zero for a seat \
         that was never attested; otherwise the time until which its last registered attestation counts: such a \
         seat never rotates and is committed with only until then; a release of an endorsement `Commit` took in time lands \
         after it (`pqtlsn_sol_wire::attest::attested_answer`). `HEIGHT` is its Jorts keys' (`2^HEIGHT` leaves, 1 to \
         `jorts::MAX_HEIGHT`; a seat process's `jorts::SEAT_HEIGHT`, a browser tab's 10), fixed at `CreateSeat`. The table is \
         the account's fixed part: from `LEAVES` (offset 242) to its end runs the leaf bitmap, one bit per leaf of the current \
         key (leaf `i` at bit `i % 8` of byte `i / 8`), set when a `Commit` took that leaf's endorsement: `ceil(2^HEIGHT / 8)` \
         bytes, so the account is `seat::len(HEIGHT)` bytes (370 at height 10, 8,434 at 16), and a reader checks that length \
         against `HEIGHT` (`seat::height_of`).",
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
            f("BUMP", st::BUMP, 1, "u8"),
            f("LINK_KEY", st::LINK_KEY, 32, "32 (Keccak-256)"),
            f("FIRST_PK_SEED", st::FIRST_PK_SEED, 20, "20"),
            f("FIRST_PK_ROOT", st::FIRST_PK_ROOT, 20, "20"),
            f("FIRST_EXPIRY", st::FIRST_EXPIRY, 8, "u64 (slot)"),
            f("HEIGHT", st::HEIGHT, 1, "u8 (the keys' height)"),
        ],
        st::LEAVES,
    );
    {
        use pqtlsn_sol_wire::attest::{appraisal as ap, attestation as at};
        fixed(
            out,
            "Attestation record",
            &format!(
                "`pqtlsn_sol_wire::attest::attestation`, magic `{}`, at `[\"{}\", seat]` (its canonical bump, `BUMP`): what the \
                 program found when it last checked a TDX quote of the seat, made at the seat's first registration (its rent \
                 paid by the owner, `PAYER`) and closed by `CloseAttestation` once the seat can never commit or release again \
                 (closed, or its expiry passed), its rent to `PAYER`. `APPRAISAL` is what a consumer decides on (table \
                 \"Appraisal\"): `Commit` copies it into the request (`APPRAISAL` of the request head), and consumers read that \
                 copy (`attest::attested_answer`).",
                String::from_utf8_lossy(&at::MAGIC),
                String::from_utf8_lossy(pqtlsn_sol_wire::attest::ATTEST_SEED),
            ),
            vec![
                f("MAGIC", 0, 8, "8"),
                f("SEAT", at::SEAT, 32, "32"),
                f("PK", at::PK, 40, "40 (the Jorts key the quote bound)"),
                f("PAYER", at::PAYER, 32, "32 (who paid the rent; gets it back at `CloseAttestation`)"),
                f("LINK_KEY_HASH", at::LINK_KEY_HASH, 32, "32 (Keccak-256)"),
                f("SLOT", at::SLOT, 8, "u64 (the last registration)"),
                f("VALID_UNTIL", at::VALID_UNTIL, 8, "i64 (Unix seconds)"),
                f("QUOTE_SLOT", at::QUOTE_SLOT, 8, "u64 (the slot whose hash the quote bound)"),
                f("COLLATERAL_ISSUED", at::COLLATERAL_ISSUED, 8, "i64 (Unix seconds)"),
                f("QUOTE_DIGEST", at::QUOTE_DIGEST, 32, "32 (SHA-256 of the quote's signed bytes)"),
                f("ENDPOINT", at::ENDPOINT, 64, "64 (`host:port`, zero-padded; a hint, not attested)"),
                f("BUMP", at::BUMP, 1, "u8"),
                f("APPRAISAL", at::APPRAISAL, ap::LEN, "the appraisal (table \"Appraisal\")"),
            ],
            at::LEN,
        );
        fixed(
            out,
            "Appraisal",
            "`pqtlsn_sol_wire::attest::appraisal`, at offsets from its start: in an attestation record at its `APPRAISAL`, \
             and in a request at its `APPRAISAL`, where `Commit` copies the serving seat's (all zero for a seat that is not \
             attested; `Reopen` zeroes it). A consumer takes it under the root it names, of the image and platform \
             definitions `MEASUREMENT_VERSION`.",
            vec![
                f("TEE", ap::TEE, 1, "u8 (1 Intel TDX; 0 none)"),
                f("EVIDENCE", ap::EVIDENCE, 1, "u8 (1 TDX DCAP quote, ECDSA P-256)"),
                f("ALGORITHM", ap::ALGORITHM, 1, "u8 (1 ECDSA P-256 with SHA-256)"),
                f("STATUS", ap::STATUS, 1, "u8 (0 UpToDate, 1 SWHardeningNeeded)"),
                f("MEASUREMENT_VERSION", ap::MEASUREMENT_VERSION, 1, "u8"),
                f("PCK_CA", ap::PCK_CA, 1, "u8 (1 Platform, 2 Processor)"),
                f("SGX_TYPE", ap::SGX_TYPE, 1, "u8"),
                f("PLATFORM_FLAGS", ap::PLATFORM_FLAGS, 1, "u8"),
                f("TCB_DATE", ap::TCB_DATE, 8, "i64 (Unix seconds)"),
                f("UNIX", ap::UNIX, 8, "i64 (Unix seconds: the registration)"),
                f("TCB_EVAL", ap::TCB_EVAL, 4, "u32"),
                f("FMSPC", ap::FMSPC, 6, "6"),
                f("N_ADVISORIES", ap::N_ADVISORIES, 1, "u8 (count; 0x80: incomplete)"),
                f("IMAGE", ap::IMAGE, 32, "32 (`binding::image`)"),
                f("PLATFORM", ap::PLATFORM, 32, "32 (`binding::platform`)"),
                f("ROOT", ap::ROOT, 32, "32 (SHA-256 of the root key)"),
                f("PPID_HASH", ap::PPID_HASH, 32, "32 (the machine)"),
                f("MROWNER", ap::MROWNER, 48, "48 (host-set)"),
                f("ADVISORIES", ap::ADVISORIES, 2 * ap::MAX_ADVISORIES, "16 x u16 (`n` of `INTEL-SA-n`)"),
            ],
            ap::LEN,
        );
    }
    fixed(
        out,
        "Request head",
        &format!(
            "`pqtlsn_sol_wire::account::request`, up to `HEAD_LEN`. After it: the `N_QUERIES` queries \
             (`pqtlsn_sol_extract::Query`, {} bytes each, at most {}) at `QUERY` = {}, then the program's own state \
             (the open's progress, the splitter and the queries' extractors, `pqtlsn_sol_program::tail`), the result \
             rows of response 0's queries 1.. at `RESULTS` ({} bytes each: code u32, kind u8, length u8, value at 8), then \
             `N_REQUESTS` entries of {} bytes (code u32 at {}, query u8 at {}, flags u8 at {} (bit 0: read whole; bit 1: a value taken at its first occurrence, the rest of the body not parsed), date u64 at {}). \
             The rows of responses 1.. of a request of several are in its results account (`results_seed`: {} bytes naming \
             the request, then `N_QUERIES` rows per response). A pool request's template list is in its template buffer \
             (`TEMPLATE_LEN` bytes, at most {}).",
            rq::QUERY_SIZE,
            rq::MAX_QUERIES,
            rq::QUERY,
            rq::RESULT_ROW_LEN,
            rq::ENTRY_LEN,
            rq::ENTRY_CODE,
            rq::ENTRY_QUERY,
            rq::ENTRY_FLAGS,
            rq::ENTRY_DATE,
            rq::RESULTS_HEAD,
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
            f("N_SEATS", rq::N_SEATS, 1, "u8 (1 to MAX_SEATS)"),
            f("N_QUERIES", rq::N_QUERIES, 1, "u8"),
            f("NONCE", rq::NONCE, 8, "u64"),
            f("REQUESTER", rq::REQUESTER, 32, "32"),
            f("SEAT", rq::SEAT, 32, "32 (the serving seat; zero until `Commit`)"),
            f("SPKI_SHA256", rq::SPKI_SHA256, 32, "32"),
            f("SERVER_ID", rq::SERVER_ID, 32, "32"),
            f("TEMPLATE", rq::TEMPLATE, 32, "32"),
            f("SUBMITTER", rq::SUBMITTER, 32, "32"),
            f("STATEMENT_DIGEST", rq::STATEMENT_DIGEST, 32, "32"),
            f("RESP_COMMIT", rq::RESP_COMMIT, 32, "32"),
            f("SATS_COMMIT", rq::SATS_COMMIT, 32, "32"),
            f("SEAT_OWNER", rq::SEAT_OWNER, 32, "32"),
            f("N_RECORDS", rq::N_RECORDS, 4, "u32"),
            f("CREATED_SLOT", rq::CREATED_SLOT, 8, "u64"),
            f("DEADLINE_SLOT", rq::DEADLINE_SLOT, 8, "u64"),
            f("COMMIT_SLOT", rq::COMMIT_SLOT, 8, "u64"),
            f("PROVER_FEE", rq::PROVER_FEE, 8, "u64"),
            f("SETTLE_SLOT", rq::SETTLE_SLOT, 8, "u64"),
            f("OPENED_SLOT", rq::OPENED_SLOT, 8, "u64 (slot: the creation's, then each Reopen's; the first listed prover's window runs PROVER_WINDOW_SLOTS from it)"),
            f("N_PROVERS", rq::N_PROVERS, 1, "u8 (0 to MAX_PROVERS; 0: any prover)"),
            f("ANSWER", rq::ANSWER, 1, "u8 (0 public, 1 sealed to RECIPIENT)"),
            f("FIRST_MATCH", rq::FIRST_MATCH, 1, "u8 (1: the conclusion took a value at its first occurrence, the rest of its body not parsed)"),
            f("PROVERS", rq::PROVERS, 32 * rq::MAX_PROVERS, "N_PROVERS x 32, then zeros (the first commits at any slot, the others from OPENED_SLOT + PROVER_WINDOW_SLOTS)"),
            f("RELEASE_LOCK", rq::RELEASE_LOCK, 32, "32 (the serving seat's release lock)"),
            f("ENGINES", rq::ENGINES, 1, "u8 (0 any engine, 1 authenticated only)"),
            f("STRUCK", rq::STRUCK, 1, "u8 (bit i: SEATS[i] struck)"),
            f("COMMIT_BY", rq::COMMIT_BY, 8, "u64 (slot: the serving seat's commit-by bound; the release end is this plus RELEASE_WINDOW_SLOTS)"),
            f("ATTEMPT", rq::ATTEMPT, 4, "u32 (one more at each `Reopen`)"),
            f("MAX_RESPONSE_RECORDS", rq::MAX_RESPONSE_RECORDS, 2, "u16 (the response limit in records)"),
            f("N_REQUESTS", rq::N_REQUESTS, 1, "u8 (1 to MAX_REQUESTS)"),
            f("OVER", rq::OVER, 1, "u8 (1: the committed records cross a limit)"),
            f("MAX_RESPONSE_BYTES", rq::MAX_RESPONSE_BYTES, 4, "u32 (the response limit in bytes of records)"),
            f("RESPONSES", rq::RESPONSES, 1, "u8 (responses read whole)"),
            f("RESULT_RESPONSE", rq::RESULT_RESPONSE, 1, "u8 (UNANSWERED: the response that did not match)"),
            f("SUITE", rq::SUITE, 1, "u8 (the suite the request declares, its session runs and Open opens: 1 TLS_AES_128_GCM_SHA256, 3 TLS_CHACHA20_POLY1305_SHA256)"),
            f("SEAT_LINK_KEY", rq::SEAT_LINK_KEY, 32, "32 (the serving seat's link-key hash, recorded at Commit)"),
            f("APPRAISAL", rq::APPRAISAL, pqtlsn_sol_wire::attest::appraisal::LEN, "the serving seat's appraisal as `Commit` copied it from its record (table \"Appraisal\"; zero: not attested)"),
            f("RECIPIENT", rq::RECIPIENT, 32, "32 (a sealed request's recipient, an Ed25519 key; zero: public)"),
            f("MASKED_COMMIT", rq::MASKED_COMMIT, 32, "32 (sealed: the statement's masked-secret commitment, set at Commit)"),
            f("MASKED", rq::MASKED, 32, "32 (sealed: the seat's released masked secret, set at Release)"),
            f("SEALED_PAD", rq::SEALED_PAD, rq::SEALED_PAD_LEN, "80 (sealed: the pad sealed to RECIPIENT, HPKE enc || ciphertext || tag; not read by the program)"),
            f("SEATS", rq::SEATS, 32 * rq::MAX_SEATS, "N_SEATS x 32, then zeros"),
            f("URL_LEN", rq::URL_LEN, 2, "u16"),
            f("URL", rq::URL, rq::MAX_URL, "bytes"),
            f("RESULT_CODE", rq::RESULT_CODE, 4, "u32"),
            f("RESULT_KIND", rq::RESULT_KIND, 1, "u8"),
            f("RESULT_LEN", rq::RESULT_LEN, 1, "u8"),
            f("RESULT_QUERY", rq::RESULT_QUERY, 1, "u8"),
            f("RESULT_DATE", rq::RESULT_DATE, 8, "u64 (unix s)"),
            f("RESULT_VALUE", rq::RESULT_VALUE, 128, "bytes"),
            f("RESULT_SLOT", rq::RESULT_SLOT, 8, "u64"),
            f("SEAT_FEE", rq::SEAT_FEE, 8, "u64"),
            f("BUILDER_ON_PROVER", rq::BUILDER_ON_PROVER, 8, "u64 (paid with PROVER_FEE)"),
            f("BUILDER_ON_SEAT", rq::BUILDER_ON_SEAT, 8, "u64 (paid with SEAT_FEE)"),
            f("PROVER_PAY", rq::PROVER_PAY, 1, "u8 (0 on any answer, 1 only when matched)"),
            f("CHECK", rq::CHECK, 1, "u8 (bit 0 the response checked, bit 1 and a final close_notify)"),
            f("BUILDER_WALLET", rq::BUILDER_WALLET, 32, "32 (the builders' wallet whose account the shares are paid to)"),
            f("TEMPLATE_LEN", rq::TEMPLATE_LEN, 2, "u16 (the template buffer's template; 0 in self mode)"),
            f("BUFFER_LEN", rq::BUFFER_LEN, 4, "u32"),
            f("RESULTS", rq::RESULTS, 4, "u32 (offset)"),
            f("PAYER", rq::PAYER, 32, "32"),
            f("PAD", rq::PAD, 32, "32 (public: the prover's pad, posted at Commit; zero for a sealed request)"),
            f("BUFFER", rq::BUFFER, 32, "32 (address)"),
        ],
        rq::HEAD_LEN,
    );

    let _ = writeln!(out, "### Request states and modes\n\n| `STATE` | value |\n|---|---:|");
    for (n, v) in STATES {
        let _ = writeln!(out, "| {n} | {v} |");
    }
    let _ = writeln!(
        out,
        "\n`RESULT_CODE` of an EXPIRED request: uncommitted (also at once when every listed seat is struck) {}, unreleased by the seat \
         (committed under the authenticated engine before the commit-by slot the seat signed, no release by the release end \
         that slot sets, and the deadline come; logged `{}`) {}, unreleased (the same under the asymmetric engine; \
         nobody logged) {}. Before the deadline such a commitment reopens instead (`REOPEN`). Of \
         a FAULTED request: `record << 8 | kind`, kind bad tag {}, padded {}, content type {}, alert {}, after close_notify {}, \
         no close_notify {}. Of an UNANSWERED request whose records crossed its response limit before its last response \
         ended: {} (`OVER_LIMIT`). Of a NO_ANSWER request of several requests whose stream ended cleanly after fewer whole \
         responses than requests: {} (`INCOMPLETE`, which pays nobody). SEALED is a sealed request (`ANSWER` 1) concluded \
         by its seat's release against `MASKED_COMMIT`: never opened, settled at once.\n\n\
         | `MODE` | value |\n|---|---:|\n| pool (any prover the request allows commits it) | {} |\n| self (the requester is its own prover) | {} |\n",
        rq::EXPIRED_UNCOMMITTED,
        String::from_utf8_lossy(event::UNRELEASED_TAG),
        rq::EXPIRED_UNRELEASED_BY_SEAT,
        rq::EXPIRED_UNRELEASED,
        check::BAD_TAG,
        check::PADDED,
        check::CONTENT_TYPE,
        check::ALERT,
        check::AFTER_CLOSE,
        check::NO_CLOSE,
        rq::OVER_LIMIT,
        rq::INCOMPLETE,
        rq::MODE_POOL,
        rq::MODE_SELF,
    );
    let _ = writeln!(
        out,
        "### Seat events\n\n`sol_log_data` with `[\"{}\", kind, seat (32), epoch (u32), pk_seed || pk_root (40), \
         expiry (u64)]`; kind register {}, rotate {}, expire {}. A request committed under the authenticated engine and not \
         released by its release end logs `[\"{}\", request (32), seat (32)]`, the serving seat: at `Reopen` (which strikes it) or at the `Settle` \
         that expires it.\n",
        String::from_utf8_lossy(event::TAG),
        event::REGISTER,
        event::ROTATE,
        event::EXPIRE,
        String::from_utf8_lossy(event::UNRELEASED_TAG)
    );
    use event::request as ev;
    fixed(
        out,
        "Request event body",
        &format!(
            "`sol_log_data` with `[\"{}\", body]` when an `Open` concludes a request (kind concluded {}) and when `Settle` pays it \
             out (kind settled {}): the request's state, result code and responses read whole as the instruction left them, its serving \
             seat and submitter, the slot, the statement digest, `R` and the seat's link-key hash its commitment recorded (all zero for a request nothing committed), the response check it demanded and whether the committed records cross its limit (its `OVER`, which waives `NO_CLOSE`), and response 0's query 0 (`RESULT_LEN` bytes of \
             `VALUE`, at most 128). The body is `VALUE` plus `RESULT_LEN` bytes long (`pqtlsn_sol_wire::account::event::request_event`).",
            String::from_utf8_lossy(event::REQUEST_TAG),
            event::CONCLUDED,
            event::SETTLED
        ),
        vec![
            f("KIND", ev::KIND, 1, "u8"),
            f("STATE", ev::STATE, 1, "u8"),
            f("CODE", ev::CODE, 4, "u32"),
            f("RESPONSES", ev::RESPONSES, 1, "u8"),
            f("REQUEST", ev::REQUEST, 32, "address"),
            f("SEAT", ev::SEAT, 32, "address"),
            f("SUBMITTER", ev::SUBMITTER, 32, "address"),
            f("SLOT", ev::SLOT, 8, "u64"),
            f("STATEMENT_DIGEST", ev::STATEMENT_DIGEST, 32, "32"),
            f("RESP_COMMIT", ev::RESP_COMMIT, 32, "32"),
            f("SEAT_LINK_KEY", ev::SEAT_LINK_KEY, 32, "32"),
            f("CHECK", ev::CHECK, 1, "u8"),
            f("OVER", ev::OVER, 1, "u8 (1: the committed records cross a limit)"),
            f("RESULT_KIND", ev::RESULT_KIND, 1, "u8"),
            f("RESULT_LEN", ev::RESULT_LEN, 1, "u8"),
            f("VALUE", ev::VALUE, 128, "bytes"),
        ],
        ev::MAX_LEN,
    );
}

fn instructions(out: &mut String) {
    let _ = writeln!(
        out,
        "## Instructions\n\nThe first data byte is the tag. Account lists are in the doc comment of each tag in \
         `sol/wire/src/ix.rs`; build instructions with the encoders there (and the client's `Ix`), never by hand. \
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
    let st = [0u8; SHARED_LEN];
    let z32 = [0u8; 32];
    let x32 = [0xffu8; 32];
    let enc = |g: &dyn Fn(&mut [u8]) -> Option<usize>| {
        let mut b = vec![0u8; 8192];
        let n = g(&mut b).expect("encodes");
        b.truncate(n);
        b
    };
    let base = enc(&|o| ix::commit(o, &st, &z32, &z32));
    assert_eq!(base.len(), ix::COMMIT_LEN);
    derived(
        out,
        "`COMMIT` data",
        "`ix::commit`: a kind-2 statement (`pqtlsn/statement`, 387 bytes), the prover's pad and the salt that open its pad \
         commitment. The seat's endorsement is in the buffer; `R`, the Keccak-256 of the buffer's records, is the program's \
         own hash of them.",
        &base,
        &[
            ("statement", "387 (`pqtlsn/statement` kind 2)", enc(&|o| ix::commit(o, &[0xff; SHARED_LEN], &z32, &z32))),
            ("pad", "32", enc(&|o| ix::commit(o, &st, &x32, &z32))),
            ("salt", "32", enc(&|o| ix::commit(o, &st, &z32, &x32))),
        ],
        &[("tag", 0, 1, "u8")],
    );
    let z80 = [0u8; rq::SEALED_PAD_LEN];
    let base = enc(&|o| ix::commit_sealed(o, &st, &z80));
    assert_eq!(base.len(), ix::COMMIT_SEALED_LEN);
    derived(
        out,
        "`COMMIT` data of a sealed request",
        "`ix::commit_sealed`: a kind-4 statement (387 bytes), the prover's pad sealed to the request's `RECIPIENT` (HPKE \
         base mode, X25519, HKDF-SHA256, ChaCha20-Poly1305: `enc || ciphertext || tag`, under `release::sealed_pad_info` and \
         the statement digest; the program stores it and never reads it). No pad is posted.",
        &base,
        &[
            ("statement", "387 (`pqtlsn/statement` kind 4)", enc(&|o| ix::commit_sealed(o, &[0xff; SHARED_LEN], &z80))),
            ("sealed_pad", "80", enc(&|o| ix::commit_sealed(o, &st, &[0xff; rq::SEALED_PAD_LEN]))),
        ],
        &[("tag", 0, 1, "u8")],
    );

    // WRITE, with eight bytes.
    let base = enc(&|o| ix::write(o, 0, &[0; 8]));
    derived(
        out,
        "`WRITE` data",
        "`ix::write`, shown with eight bytes; the bytes are the rest of the data. The offset counts from the end of the \
         buffer's head: in a response buffer the seat's endorsement at 0, the records from `ix::WRITE_RECORDS`; in a template \
         buffer the template at 0.",
        &base,
        &[("offset", "u32", enc(&|o| ix::write(o, u32::MAX, &[0; 8]))), ("bytes", "rest", enc(&|o| ix::write(o, 0, &[0xff; 8])))],
        &[("tag", 0, 1, "u8")],
    );

    // RELEASE
    let base = ix::release(&z32, &z32).to_vec();
    assert_eq!(base.len(), ix::RELEASE_LEN);
    derived(
        out,
        "`RELEASE` data",
        "`ix::release`: the seat's masked secret and the token that opens the release lock its endorsement signed. A public \
         request takes it when `masked xor PAD` opens `SATS_COMMIT`; a sealed one when it opens `MASKED_COMMIT`.",
        &base,
        &[("masked", "32", ix::release(&x32, &z32).to_vec()), ("token", "32", ix::release(&z32, &x32).to_vec())],
        &[("tag", 0, 1, "u8")],
    );

    let _ = writeln!(
        out,
        "### Data with no encoder in the crate\n\n| instruction | data after the tag |\n|---|---|\n\
         | `OPEN` | `budget u32` |\n| `SETTLE`, `CLOSE_REQUEST`, `CLOSE_BUFFER`, `REOPEN`, `EXPIRE_SEAT`, `CLOSE_SEAT` | none |\n\
         | `CREATE_SEAT`, `ROTATE_SEAT_ROOT` | in the doc comment of the tag (`ix.rs`) |\n"
    );

    create_request(out);
}

/// `CREATE_REQUEST` has five variable-length fields: offsets past the first are printed as a base
/// plus the lengths before them (the provers' as 32 bytes a prover).
fn create_request(out: &mut String) {
    let (name, url, q) = (b"abc".as_slice(), [0u8; 5], [0u8; 6]);
    let c = ix::CreateRequest {
        nonce: 0,
        prover_fee: 0,
        seat_fee: 0,
        deadline_slot: 0,
        mode: 0,
        prover_pay: pqtlsn_sol_wire::account::request::PAY_ON_ANSWER,
        check: 0,
        engines: 0,
        answer: 0,
        suite: 0,
        recipient: [0; 32],
        n_requests: 0,
        max_response_records: 0,
        max_response_bytes: 0,
        provers: &[[0; 32]],
        spki_sha256: [0; 32],
        server_name: name,
        template: [0; 32],
        url: &url,
        query: &q,
    };
    let bumps = ix::RequestBumps::default();
    let enc_at = |c: &ix::CreateRequest, bumps: ix::RequestBumps| {
        let mut b = vec![0u8; 1024];
        let n = c.encode(bumps, &mut b).expect("encodes");
        b.truncate(n);
        b
    };
    let enc = |c: &ix::CreateRequest| enc_at(c, bumps);
    let base = enc(&c);
    assert_eq!(base.len(), c.len());
    let (n2, url2, q2) = ([0xffu8; 3], [0xffu8; 5], [0xffu8; 6]);
    // (name, type, encoding, which variable fields precede it)
    let rows: Vec<(&str, &str, Vec<u8>, &[&str])> = vec![
        ("request_bump", "u8", enc_at(&c, ix::RequestBumps { request: u8::MAX, ..bumps }), &[]),
        ("escrow_bump", "u8", enc_at(&c, ix::RequestBumps { escrow: u8::MAX, ..bumps }), &[]),
        ("nonce", "u64", enc(&ix::CreateRequest { nonce: u64::MAX, ..c }), &[]),
        ("prover_fee", "u64", enc(&ix::CreateRequest { prover_fee: u64::MAX, ..c }), &[]),
        ("seat_fee", "u64", enc(&ix::CreateRequest { seat_fee: u64::MAX, ..c }), &[]),
        ("deadline_slot", "u64", enc(&ix::CreateRequest { deadline_slot: u64::MAX, ..c }), &[]),
        ("mode", "u8", enc(&ix::CreateRequest { mode: u8::MAX, ..c }), &[]),
        ("prover_pay", "u8", enc(&ix::CreateRequest { prover_pay: u8::MAX, ..c }), &[]),
        ("check", "u8", enc(&ix::CreateRequest { check: u8::MAX, ..c }), &[]),
        ("engines", "u8", enc(&ix::CreateRequest { engines: u8::MAX, ..c }), &[]),
        ("answer", "u8", enc(&ix::CreateRequest { answer: u8::MAX, ..c }), &[]),
        ("suite", "u8", enc(&ix::CreateRequest { suite: u8::MAX, ..c }), &[]),
        ("n_requests", "u8", enc(&ix::CreateRequest { n_requests: u8::MAX, ..c }), &[]),
        ("max_response_records", "u16", enc(&ix::CreateRequest { max_response_records: u16::MAX, ..c }), &[]),
        ("max_response_bytes", "u32", enc(&ix::CreateRequest { max_response_bytes: u32::MAX, ..c }), &[]),
        ("n_provers", "u8", enc(&ix::CreateRequest { provers: &[[0; 32]; 2], ..c }), &[]),
        ("provers", "n_provers x 32", enc(&ix::CreateRequest { provers: &[[0xff; 32]], ..c }), &[]),
        ("recipient", "32", enc(&ix::CreateRequest { recipient: [0xff; 32], ..c }), &["n_provers"]),
        ("spki_sha256", "32", enc(&ix::CreateRequest { spki_sha256: [0xff; 32], ..c }), &["n_provers"]),
        ("name_len", "u8", enc(&ix::CreateRequest { server_name: b"abcd", ..c }), &["n_provers"]),
        ("name", "name_len", enc(&ix::CreateRequest { server_name: &n2, ..c }), &["n_provers"]),
        ("template", "32", enc(&ix::CreateRequest { template: [0xff; 32], ..c }), &["n_provers", "name_len"]),
        ("url_len", "u16", enc(&ix::CreateRequest { url: &[0u8; 6], ..c }), &["n_provers", "name_len"]),
        ("url", "url_len", enc(&ix::CreateRequest { url: &url2, ..c }), &["n_provers", "name_len"]),
        (
            "queries",
            "rest (1 to 8 `pqtlsn_sol_extract::Query`, 196 bytes each)",
            enc(&ix::CreateRequest { query: &q2, ..c }),
            &["n_provers", "name_len", "url_len"],
        ),
    ];
    // The bytes each variable before a field adds in the sample, and how the offset names it.
    let sample = |v: &str| match v {
        "n_provers" => 32 * c.provers.len(),
        "name_len" => name.len(),
        "url_len" => url.len(),
        _ => unreachable!(),
    };
    let shown = |v: &&str| if *v == "n_provers" { "32 n_provers".to_string() } else { (*v).to_string() };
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
        let at =
            if before.is_empty() { fixed.to_string() } else { format!("{fixed} + {}", before.iter().map(shown).collect::<Vec<_>>().join(" + ")) };
        let w = match ty {
            "u64" => "8".to_string(),
            "u32" => "4".to_string(),
            "u16" => "2".to_string(),
            "u8" => "1".to_string(),
            "32" => "32".to_string(),
            t => t.split(' ').next().unwrap_or(t).to_string(),
        };
        let shown_w = if n == "provers" { "32 n_provers".to_string() } else { w.clone() };
        let _ = writeln!(out, "| {at} | {shown_w} | `{n}` | {ty} |");
        let len = if w.parse::<usize>().is_ok() { w.clone() } else { js(&w) };
        // A count whose field holds that many 32-byte keys: what it adds to the offsets after it is
        // `unit` bytes a count.
        let unit = if n == "n_provers" { ",\"unit\":32" } else { "" };
        json.push(format!("{{\"name\":{},\"at\":{fixed},\"after\":[{}],\"len\":{len},\"ty\":{}{unit}}}", js(n), after.join(","), js(ty)));
    }
    let _ = writeln!(out);
    json_member(
        "create_request_data",
        format!("{{\"title\":\"`CREATE_REQUEST` data\",\"tag\":{},\"fields\":[{}]}}", ix::CREATE_REQUEST, json.join(",")),
    );
}

/// The sizes and limits, by name, with a note.
const LIMITS: [(&str, &str, u64); 36] = [
    ("statement::SHARED_LEN", " (kinds 1 and 2)", SHARED_LEN as u64),
    ("statement::RESUMED_LEN", " (kind 3)", RESUMED_LEN as u64),
    ("statement::MAX_SEATS", "", MAX_SEATS as u64),
    ("context::ADMISSION_LEN", "", ADMISSION_LEN as u64),
    ("jorts::PK_LEN", "", jorts::PK_LEN as u64),
    ("jorts::MAX_HEIGHT", " (a key's tree: `2^h` leaves, `h` from 1)", jorts::MAX_HEIGHT as u64),
    ("jorts::SEAT_HEIGHT", " (a seat process's key)", jorts::SEAT_HEIGHT as u64),
    ("jorts::MAX_SIG_LEN", " (`jorts::sig_len(h)` = 668 + 20h)", jorts::MAX_SIG_LEN as u64),
    ("seat::MAX_LEN", " (`seat::len(h)` = 242 + ceil(2^h / 8))", st::MAX_LEN as u64),
    ("release::MASKED_LEN", "", MASKED_LEN as u64),
    ("release::TOKEN_LEN", "", TOKEN_LEN as u64),
    ("release::ENDORSEMENT_LEN", " (lock, commit-by slot and signature, in the buffer)", ENDORSEMENT_LEN as u64),
    ("ix::COMMIT_LEN", "", ix::COMMIT_LEN as u64),
    ("ix::COMMIT_SEALED_LEN", " (a sealed request's: the pad sealed in the pad and salt's place)", ix::COMMIT_SEALED_LEN as u64),
    ("request::SEALED_PAD_LEN", "", rq::SEALED_PAD_LEN as u64),
    ("ix::RELEASE_LEN", "", ix::RELEASE_LEN as u64),
    ("request::MAX_TEMPLATE", "", rq::MAX_TEMPLATE as u64),
    ("request::MAX_URL", "", rq::MAX_URL as u64),
    ("request::MAX_SERVER_NAME", "", rq::MAX_SERVER_NAME as u64),
    ("request::RELEASE_WINDOW_SLOTS", "", rq::RELEASE_WINDOW_SLOTS),
    ("request::PROVER_WINDOW_SLOTS", " (the first listed prover's window)", rq::PROVER_WINDOW_SLOTS),
    ("request::MAX_COMMIT_WINDOW_SLOTS", " (the largest buffer's commit window)", rq::MAX_COMMIT_WINDOW_SLOTS),
    ("request::STATEMENT_SKEW", " (seconds: a statement's time against the clock at `Commit`)", rq::STATEMENT_SKEW),
    ("request::MAX_DEADLINE_SLOTS", "", rq::MAX_DEADLINE_SLOTS),
    ("request::MAX_BUFFER", "", rq::MAX_BUFFER as u64),
    ("request::MAX_SEATS", "", rq::MAX_SEATS as u64),
    ("request::MAX_PROVERS", "", rq::MAX_PROVERS as u64),
    ("request::BUFFER_RECORDS", " (where a buffer's records begin)", rq::BUFFER_RECORDS as u64),
    ("request::BUILDER_BPS", " (the builders' share of each fee paid, basis points)", rq::BUILDER_BPS),
    ("timing::FASTEST_SLOT_MS", " (ms: every count of slots that must last a time is counted at it)", pqtlsn_sol_wire::timing::FASTEST_SLOT_MS),
    ("timing::SLOWEST_SLOT_MS", " (ms: every time computed from slots that must not be exceeded)", pqtlsn_sol_wire::timing::SLOWEST_SLOT_MS),
    ("timing::TYPICAL_SLOT_MS", " (ms: the slot time pages show before they read the cluster's)", pqtlsn_sol_wire::timing::TYPICAL_SLOT_MS),
    ("timing::FINALITY_SLOTS", " (how far finalized trails the newest slot, at most)", pqtlsn_sol_wire::timing::FINALITY_SLOTS),
    ("timing::DAY_SLOTS", " (slots that last at least a day)", pqtlsn_sol_wire::timing::DAY_SLOTS),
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
    let s8 = |m: &[u8; 8]| js(&String::from_utf8_lossy(m));
    json_member(
        "magic",
        format!("{{\"seat\":{},\"request\":{},\"key\":{}}}", s8(&st::MAGIC), s8(&rq::MAGIC), s8(&pqtlsn_sol_wire::account::key::MAGIC)),
    );
    // The program's TDX attestation accounts: named by the explorer, not decoded.
    {
        use pqtlsn_sol_wire::attest::{attestation, buffer, ca, crl, qe, tcb};
        json_member(
            "attest_magic",
            format!(
                "{{\"attestation\":{},\"ca\":{},\"crl\":{},\"buffer\":{},\"tcb\":{},\"qe\":{}}}",
                s8(&attestation::MAGIC),
                s8(&ca::MAGIC),
                s8(&crl::MAGIC),
                s8(&buffer::MAGIC),
                s8(&tcb::MAGIC),
                s8(&qe::MAGIC)
            ),
        );
    }
    json_member(
        "seat_consts",
        json_ints(&[
            ("LEAVES", st::LEAVES),
            ("MAX_LEN", st::MAX_LEN),
            ("MAX_HEIGHT", jorts::MAX_HEIGHT),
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
            ("ENTRY_LEN", rq::ENTRY_LEN as u64),
            ("RESULTS_HEAD", rq::RESULTS_HEAD as u64),
            ("MAX_REQUESTS", rq::MAX_REQUESTS as u64),
            ("LARGEST_RECORDS", u64::from(rq::LARGEST_RECORDS)),
            ("MAX_BUFFER", u64::from(rq::MAX_BUFFER)),
            // The limits a single request declares when nothing measured its server
            // (`request::default_limits(1)`), which the pages declare.
            ("DEFAULT_RESPONSE_RECORDS", u64::from(rq::default_limits(1).0)),
            ("DEFAULT_RESPONSE_BYTES", u64::from(rq::default_limits(1).1)),
            ("MAX_RECORD", u64::from(rq::MAX_RECORD)),
            // The suites a request may declare (`SUITE`, the low byte of the code point).
            ("SUITE_AES_128_GCM", u64::from(rq::SUITE_AES_128_GCM)),
            ("SUITE_CHACHA20_POLY1305", u64::from(rq::SUITE_CHACHA20_POLY1305)),
            // A record's share of an `Open`'s budget besides its bytes (`ix::RECORD_COST`), which
            // the tab seat's opening counts its work in (`seat/web/release.js`).
            ("RECORD_COST", u64::from(pqtlsn_sol_wire::ix::RECORD_COST)),
            ("OVER_LIMIT", u64::from(rq::OVER_LIMIT)),
            ("INCOMPLETE", u64::from(rq::INCOMPLETE)),
            ("BUFFER_HEAD", rq::BUFFER_HEAD as u64),
            ("BUFFER_RECORDS", rq::BUFFER_RECORDS as u64),
            ("MAX_SEATS", rq::MAX_SEATS as u64),
            ("MAX_PROVERS", rq::MAX_PROVERS as u64),
            ("RELEASE_WINDOW_SLOTS", rq::RELEASE_WINDOW_SLOTS),
            ("PROVER_WINDOW_SLOTS", rq::PROVER_WINDOW_SLOTS),
            ("OPEN_GRACE", rq::OPEN_GRACE),
            ("CLOSE_GRACE", rq::CLOSE_GRACE),
            ("BUILDER_BPS", rq::BUILDER_BPS),
        ]),
    );
    // The slot times and counts the pages count with (`pqtlsn_sol_wire::timing`).
    json_member(
        "timing",
        json_ints(&[
            ("FASTEST_SLOT_MS", pqtlsn_sol_wire::timing::FASTEST_SLOT_MS),
            ("SLOWEST_SLOT_MS", pqtlsn_sol_wire::timing::SLOWEST_SLOT_MS),
            ("TYPICAL_SLOT_MS", pqtlsn_sol_wire::timing::TYPICAL_SLOT_MS),
            ("FINALITY_SLOTS", pqtlsn_sol_wire::timing::FINALITY_SLOTS),
            ("DAY_SLOTS", pqtlsn_sol_wire::timing::DAY_SLOTS),
        ]),
    );
    // The stock fee floors (`fees::Floors`), which the escrow page offers by default as the client
    // does (`answer::default_fees`), and what the rule counts in: the bytes past a byte limit a
    // prover can commit (`pqtlsn_wire::records::committed_ceiling`: one record of
    // `request_consts.MAX_RECORD`). The check's terms by the suite the request declares, keyed by
    // its `request_head` SUITE byte (`fees::SUITES`).
    let floors = |f: &Floors| {
        let by_suite: Vec<String> = fees::SUITES
            .iter()
            .map(|&suite| {
                let t = f.of_suite(suite);
                format!(
                    "\"{suite}\":{}",
                    json_ints(&[("CHECKED", t.checked), ("PER_RESPONSE_RECORD", t.per_response_record), ("PER_RESPONSE_KB", t.per_response_kb)])
                )
            })
            .collect();
        format!("{{\"BASE\":{},\"PER_KB\":{},\"PER_REQUEST\":{},\"BY_SUITE\":{{{}}}}}", f.base, f.per_kb, f.per_request, by_suite.join(","))
    };
    json_member(
        "fees",
        format!(
            "{{\"KIB\":{},\"ALLOWANCE_RECORDS\":{},\"ALLOWANCE_KIB\":{},\"PAST_LIMIT\":{},\"SEAT\":{},\"PROVER\":{}}}",
            fees::KIB,
            fees::ALLOWANCE_RECORDS,
            fees::ALLOWANCE_KIB,
            pqtlsn_wire::records::committed_ceiling(0),
            floors(&Floors::SEAT),
            floors(&Floors::PROVER)
        ),
    );
    // The statement's tag, version and byte values, for a reader that picks the kind's table.
    json_member(
        "statement_consts",
        format!(
            "{{\"TAG\":{},\"VERSION\":{VERSION},\"MLDSA_CONTEXT\":{},\"KINDS\":{},\"POSITIONS\":{},\"ENGINES\":{}}}",
            js(&String::from_utf8_lossy(&TAG)),
            js(&String::from_utf8_lossy(MLDSA_CONTEXT)),
            json_ints(&[
                ("SHARED_RELAYED", Kind::SharedRelayed as u8),
                ("SHARED_DEFERRED", Kind::SharedDeferred as u8),
                ("SHARED_SEALED", Kind::SharedSealed as u8),
                ("RESUMED", Kind::Resumed as u8)
            ]),
            json_ints(&[("OFF_PATH", NotaryPosition::OffPath as u8)]),
            json_ints(&[("AUTHENTICATED", ENGINE_AUTHENTICATED), ("ASYMMETRIC", ENGINE_ASYMMETRIC)]),
        ),
    );
    json_member("states", json_ints(&STATES));
    json_member(
        "expired",
        json_ints(&[
            ("UNCOMMITTED", rq::EXPIRED_UNCOMMITTED),
            ("UNRELEASED_BY_SEAT", rq::EXPIRED_UNRELEASED_BY_SEAT),
            ("UNRELEASED", rq::EXPIRED_UNRELEASED),
        ]),
    );
    json_member("modes", json_ints(&[("POOL", rq::MODE_POOL), ("SELF", rq::MODE_SELF)]));
    json_member("prover_pay", json_ints(&[("ON_ANSWER", rq::PAY_ON_ANSWER), ("ON_MATCH", rq::PAY_ON_MATCH)]));
    // The response check's bits, and the server KeyUpdates its rule follows at most
    // (`pqtlsn_wire::check::MAX_FOLLOWED_KEY_UPDATES`).
    json_member(
        "check",
        json_ints(&[("TAGS", rq::CHECK_TAGS), ("CLOSE", rq::CHECK_CLOSE), ("MAX_FOLLOWED_KEY_UPDATES", check::MAX_FOLLOWED_KEY_UPDATES as u8)]),
    );
    json_member("engines", json_ints(&[("ANY", rq::ENGINES_ANY), ("AUTHENTICATED_ONLY", rq::ENGINES_AUTHENTICATED_ONLY)]));
    json_member("answer", json_ints(&[("PUBLIC", rq::ANSWER_PUBLIC), ("SEALED", rq::ANSWER_SEALED)]));
    json_member(
        "faulted",
        json_ints(&[
            ("BAD_TAG", check::BAD_TAG),
            ("PADDED", check::PADDED),
            ("CONTENT_TYPE", check::CONTENT_TYPE),
            ("ALERT", check::ALERT),
            ("AFTER_CLOSE", check::AFTER_CLOSE),
            ("NO_CLOSE", check::NO_CLOSE),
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
    json_member("unreleased_event", format!("{{\"tag\":{}}}", js(&String::from_utf8_lossy(event::UNRELEASED_TAG))));
    {
        use event::request as ev;
        json_member(
            "request_event",
            format!(
                "{{\"tag\":{},\"kinds\":{},\"body\":{}}}",
                js(&String::from_utf8_lossy(event::REQUEST_TAG)),
                json_ints(&[("CONCLUDED", event::CONCLUDED), ("SETTLED", event::SETTLED)]),
                json_ints(&[
                    ("KIND", ev::KIND),
                    ("STATE", ev::STATE),
                    ("CODE", ev::CODE),
                    ("RESPONSES", ev::RESPONSES),
                    ("REQUEST", ev::REQUEST),
                    ("SEAT", ev::SEAT),
                    ("SUBMITTER", ev::SUBMITTER),
                    ("SLOT", ev::SLOT),
                    ("STATEMENT_DIGEST", ev::STATEMENT_DIGEST),
                    ("RESP_COMMIT", ev::RESP_COMMIT),
                    ("SEAT_LINK_KEY", ev::SEAT_LINK_KEY),
                    ("CHECK", ev::CHECK),
                    ("OVER", ev::OVER),
                    ("RESULT_KIND", ev::RESULT_KIND),
                    ("RESULT_LEN", ev::RESULT_LEN),
                    ("VALUE", ev::VALUE),
                    ("MAX_LEN", ev::MAX_LEN),
                ])
            ),
        );
    }
    json_member("tags", json_ints(&TAGS));
    // Each instruction's accounts, as the doc comment of its tag in `ix.rs` lists them.
    let src = include_str!("../src/ix.rs");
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
        whole,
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
            ("EXTRACT_EACH", pqtlsn_sol_extract::EXTRACT_EACH),
            ("TYPE_RAW", pqtlsn_sol_extract::TYPE_RAW),
            ("TYPE_STRING", pqtlsn_sol_extract::TYPE_STRING),
            ("TYPE_NUMBER", pqtlsn_sol_extract::TYPE_NUMBER),
            ("TYPE_BOOL", pqtlsn_sol_extract::TYPE_BOOL),
            ("TYPE_NULL", pqtlsn_sol_extract::TYPE_NULL),
            ("TYPE_LIST", pqtlsn_sol_extract::TYPE_LIST),
            ("SEG_KEY", pqtlsn_sol_extract::SEG_KEY),
            ("SEG_INDEX", pqtlsn_sol_extract::SEG_INDEX),
            ("SEG_EACH", pqtlsn_sol_extract::SEG_EACH),
            ("MAX_SEGS", pqtlsn_sol_extract::MAX_SEGS as u8),
            ("WHOLE", pqtlsn_sol_extract::WHOLE),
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
        "# sol-pqtlsn layouts\n\nsol-pqtlsn is a separate project built on pqtlsn, the notary, and shares its repository for convenience; the notary has nothing to do with Solana.\n\nGenerated from `sol/wire` by\n\n```sh\ncargo run -q -p pqtlsn-sol-wire --example layouts > docs/LAYOUTS.md\n```\n\n\
         Do not edit by hand: CI regenerates this file and fails if it differs. Every offset is in bytes; integers are little-endian.\n"
    );
    accounts(&mut out);
    let _ = writeln!(out, "## Signed bytes\n");
    statement(&mut out);
    session_context(&mut out);
    endorsement(&mut out);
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
