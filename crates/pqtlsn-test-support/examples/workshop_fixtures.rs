//! The `pqtlsn-receipt/6` fixtures of the dregg winter workshop (its
//! `panzk/crates/panzk-zktls/tests/fixtures/pqtlsn/`), made by real sessions against the offline test
//! server:
//!
//! ```text
//! cargo run --release -p pqtlsn-test-support --example workshop_fixtures -- <fixture dir> [name]
//! ```
//!
//! writes `<name>.pqtlsn`, `<name>.pins.hex` (SHA3-256 of each seat key, one per line) and
//! `<name>.root.der` (the session's test root) for `witnessed-call`, `zktls-oracle-price`,
//! `zktls-oracle-quote`, `agent-quote`, `fiat-payment`, `otc-quote`, `web-owner`,
//! `gate-github-user` and `gate-dns-origin`, or only `name`.
//!
//! `agent-quote` is the quote call of `zktls-oracle-quote` made for an agent's suspended tool
//! form: its `context` is read from `agent-quote.context.hex` in the fixture directory, which the
//! workshop's `agent_continuation` test states (the context of the form's digest), and its one
//! seat key and its root are derived from fixed seeds, so the pin and the root the form names are
//! the same in every regeneration.
//!
//! ```text
//! cargo run --release -p pqtlsn-test-support --example workshop_fixtures -- <fixture dir> run <witnessed_run_example dir> [from]
//! ```
//!
//! writes the chained sessions `run-0`, `run-1`, .. of the workshop's example run of witnessed
//! calls ([`run_fixtures`]), or only those from position `from` on, chained after the `run-<from - 1>`
//! already in the fixture directory; `compare` leaves them out, as each later one's `context`
//! names the statement before it.
//!
//! Each invocation makes new keys, roots and randomness: the signatures, the seat keys and pins,
//! the root (but for `agent-quote`'s seeded seat and root), the session id, the hellos, the transcript, every traffic secret and so every
//! ciphertext byte and commitment differ from one invocation to the next. What one reproduces: each statement's kind, engine, binding, split, seats and
//! threshold, group and suite, server name, context, the request template and its digest, the
//! request and response plaintexts, and the records' lengths (the record shapes).
//!
//! ```text
//! cargo run --release -p pqtlsn-test-support --example workshop_fixtures -- compare <dir a> <dir b>
//! ```
//!
//! verifies every fixture of both directories under its own pins and root, and checks that the two
//! agree on all of that.
//!
//! The witnessed-call one: a two-party session of pqtlsn's
//! authenticated engine (peek resistant, relayed release: statement kind 1), group
//! `X25519MLKEM768`, suite `TLS_CHACHA20_POLY1305_SHA256`, against pqtlsn-test-support's offline
//! TLS 1.3 server holding a test-root certificate for `api.anthropic.com`. The request is a
//! messages-API `POST` whose body is `render σ chatTemplate.skel` of
//! `panzk/lean/PanZk/WitnessedCall/Example.lean` (hex in `body.hex`, printed by Lean); the server
//! answers a chunked `text/event-stream` cut into seven records by its own `Shape::Cut`.
//!
//! The receipt discloses both traffic secrets; `CATS_0` is attested by the statement's
//! `cats_commit` (pqtlsn-receipt/6).
//!
//! The two gate fixtures are what the workshop's dsig-dark-coord release gates read: each statement's
//! `context` is the claimant's one-time `eph_root` ([`context`] of the fixture's name).
//! `gate-github-user` is `GET /user` on `api.github.com` with a private bearer token, answered with
//! a JSON `login` of `emberian`; `gate-dns-origin` is `GET /.well-known/dregg-gate.json` on
//! `alice.test`, answered with a JSON `eph_root` stating that context in lowercase hex. Both are
//! three-seat quorum sessions with threshold 2.
//!
use pqtlsn_crypto::keccak::sha3_256;
use pqtlsn_crypto::tls13::{CipherSuite, NamedGroup};
use pqtlsn_mpc::notarize::{notarize, Request, Timing};
use pqtlsn_mpc::receipt::{Disclose, Receipt, ReceiptExt};
use pqtlsn_mpc::session::{Config, Engine, Mode, Session};
use pqtlsn_test_support::server;
use pqtlsn_tls::flight::FlightPolicy;
use pqtlsn_tls::webpki::{P256CaPolicy, Roots};

const HOST: &str = "api.anthropic.com";
/// A printable placeholder credential (not a key of any account).
const CREDENTIAL: &str = "sk-ant-api03-witnessed-call-placeholder00-0000000000000000000000000000-AAAA";

fn unhex(s: &str) -> Vec<u8> {
    let s = s.trim();
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
}

/// The 32-byte `context` a fixture's statement carries: SHA3-256 of
/// `dregg-winter-workshop/pqtlsn-fixture/<name>`.
fn context(name: &str) -> [u8; 32] {
    sha3_256(format!("dregg-winter-workshop/pqtlsn-fixture/{name}").as_bytes())
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn find(hay: &[u8], needle: &[u8]) -> usize {
    hay.windows(needle.len()).position(|w| w == needle).expect("present")
}

/// RFC 8785 string escaping (as `PanZk.WitnessedCall.esc`): quote, backslash and control bytes
/// escaped, every other byte as is.
fn esc(s: &str) -> String {
    let mut o = String::new();
    for c in s.chars() {
        match c {
            '"' => o.push_str("\\\""),
            '\\' => o.push_str("\\\\"),
            '\u{8}' => o.push_str("\\b"),
            '\u{c}' => o.push_str("\\f"),
            '\n' => o.push_str("\\n"),
            '\r' => o.push_str("\\r"),
            '\t' => o.push_str("\\t"),
            c if (c as u32) < 0x20 => o.push_str(&format!("\\u{:04x}", c as u32)),
            c => o.push(c),
        }
    }
    o
}

/// The streamed answer: server-sent events as the messages API sends them, one chunk each.
fn response_http() -> (Vec<u8>, Vec<std::ops::Range<usize>>) {
    let deltas = [
        "Summary of the attached report",
        ":\n\n**Findings**\n",
        "- Revenue grew 12 % — ahead of plan.\n",
        "- Café sales in Zürich doubled; Tōkyō held flat.\n",
        "- Costs fell from €4.2 M to €3.9 M (→ −7 %).\n\n",
        "**Risks**\n1. Supplier delays (≈ 3 weeks).\n",
        "2. Exposure to ¥ and ₹ moves.\n\n",
        "Quote from the report: \"margins held\" — see \\appendix.\n",
        "Overall: on track ✅",
    ];
    let mut events: Vec<(String, String)> = vec![(
        "message_start".into(),
        "{\"type\":\"message_start\",\"message\":{\"id\":\"msg_01WitnessedCall7Qx2Lm9Fx\",\"type\":\"message\",\"role\":\"assistant\",\"model\":\"claude-opus-4-5\",\"content\":[],\"stop_reason\":null,\"stop_sequence\":null,\"usage\":{\"input_tokens\":96,\"output_tokens\":1}}}".into(),
    )];
    events.push((
        "content_block_start".into(),
        "{\"type\":\"content_block_start\",\"index\":0,\"content_block\":{\"type\":\"text\",\"text\":\"\"}}".into(),
    ));
    for d in deltas {
        events.push((
            "content_block_delta".into(),
            format!("{{\"type\":\"content_block_delta\",\"index\":0,\"delta\":{{\"type\":\"text_delta\",\"text\":\"{}\"}}}}", esc(d)),
        ));
    }
    events.push(("content_block_stop".into(), "{\"type\":\"content_block_stop\",\"index\":0}".into()));
    events.push((
        "message_delta".into(),
        "{\"type\":\"message_delta\",\"delta\":{\"stop_reason\":\"end_turn\",\"stop_sequence\":null},\"usage\":{\"output_tokens\":118}}".into(),
    ));
    events.push(("message_stop".into(), "{\"type\":\"message_stop\"}".into()));

    let mut http = b"HTTP/1.1 200 OK\r\nDate: Thu, 17 Dec 2026 10:00:00 GMT\r\ncontent-type: text/event-stream\r\nTransfer-Encoding: chunked\r\nConnection: close\r\nCache-Control: no-cache\r\nrequest-id: req_011WitnessedCall4Wp8RkFx\r\n\r\n".to_vec();
    let mut spans = Vec::new();
    for (name, data) in &events {
        let ev = format!("event: {name}\ndata: {data}\n\n");
        http.extend_from_slice(format!("{:x}\r\n", ev.len()).as_bytes());
        spans.push(http.len()..http.len() + ev.len());
        http.extend_from_slice(ev.as_bytes());
        http.extend_from_slice(b"\r\n");
    }
    http.extend_from_slice(b"0\r\n\r\n");
    (http, spans)
}

/// One fixture: a session of `mode` for `host` sending `request` (private ranges `private`),
/// answered with `http` cut into `records` records, its receipt disclosing what `disclose` says.
struct Spec<'a> {
    name: &'a str,
    host: &'a str,
    mode: Mode,
    request: Vec<u8>,
    private: Vec<std::ops::Range<usize>>,
    http: Vec<u8>,
    records: usize,
    disclose: Disclose,
    /// The statement's `context`: [`context`] of the name, or a run's [`run_context`].
    context: [u8; 32],
    /// With a seed, the seat's ML-DSA-87 key (two parties only) and the test root are derived
    /// from it ([`seeded`]), so the pins and the root are the same in every regeneration;
    /// otherwise both are fresh.
    seed: Option<[u8; 32]>,
}

/// The seat key seed and the PKI seed (`pki_seeded`) a fixture's `seed` gives: SHA3-256 of the
/// seed and `seat`, and of the seed and `pki`.
fn seeded(seed: &[u8; 32]) -> ([u8; 32], [u8; 32]) {
    (sha3_256(&[&seed[..], b"seat"].concat()), sha3_256(&[&seed[..], b"pki"].concat()))
}

/// Run the session of `s`, write its files, and return the Keccak-256 of the statement the seats
/// signed (`pqtlsn_mpc::quorum::statement_digest`).
fn fixture(dir: &std::path::Path, s: Spec<'_>) -> [u8; 32] {
    pqtlsn_tls::request::check_requests(&[Request::new(&s.request, &s.private).redacted()], s.host).expect("the request is in pqtlsn's grammar");
    let http: &'static [u8] = Box::leak(s.http.into_boxed_slice());
    let pki = match &s.seed {
        Some(seed) => server::pki_seeded(s.host, &seeded(seed).1),
        None => server::pki_named(s.host).0,
    };
    let root_der = pki.root_der.clone();
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs();
    let policy = FlightPolicy {
        server_name: s.host.into(),
        alpn_protocols: vec![b"http/1.1".to_vec()],
        now_unix: now,
        p256_ca_policy: P256CaPolicy::ReportOnly,
        roots: Roots::Custom(vec![root_der.clone()]),
    };
    let mut cfg = Config::new(NamedGroup::X25519MlKem768, CipherSuite::ChaCha20Poly1305Sha256, s.mode);
    cfg.engine = Engine::Authenticated;
    cfg.max_request_len = s.request.len();
    cfg.context = s.context;
    let t0 = std::time::Instant::now();
    let mut session = Session::unprepared(cfg, policy).expect("session");
    if let Some(seed) = &s.seed {
        assert_eq!(s.mode, Mode::TwoParty, "a seeded fixture has one seat");
        session.set_identity(1, std::sync::Arc::new(pqtlsn_crypto::mldsa::SigningKey::from_seed(&seeded(seed).0)));
    }
    session.prepare().expect("session");
    let shape = if s.records == 1 { server::Shape::Bytes(http) } else { server::Shape::Cut { http, records: s.records } };
    let (port, server) = server::serve_shaped(pki, cfg.group, cfg.suite, server::ServerFault::None, shape);
    let mut tcp = std::net::TcpStream::connect(("127.0.0.1", port)).unwrap();
    tcp.set_read_timeout(Some(std::time::Duration::from_secs(120))).unwrap();
    let n = notarize(&mut session, &mut tcp, s.host, &[Request::new(&s.request, &s.private)], Timing::default()).expect("notarize");
    drop(tcp);
    let seen = server.join().unwrap();
    let secs = t0.elapsed().as_secs_f64();
    assert!(seen.client_finished_ok);
    assert_eq!(seen.request, s.request, "the server read the request");
    assert_eq!(n.release.server_application_traffic_secret, seen.sats);
    assert_eq!(n.response_plaintext, http);

    // The receipt through its bytes, verified as a third party does, with the seat keys pinned.
    let seat_keys = session.seat_keys();
    let pins: Vec<[u8; 32]> = seat_keys.iter().map(|k| sha3_256(k)).collect();
    let bytes = Receipt::new(&n, seat_keys, s.disclose).to_bytes();
    let r = Receipt::from_bytes(&bytes).unwrap();
    let v = r.verify_pinned(&pins).expect("the receipt verifies under the pinned keys");
    assert!(v.peek_resistant());
    if s.disclose.response {
        assert_eq!(v.close_notify, Some(true));
        assert_eq!(v.response_plaintext.as_deref(), Some(http));
    }
    if s.disclose.request {
        assert_eq!(v.request_plaintext, Some(vec![s.request.clone()]));
    }
    r.verify_chain(&Roots::Custom(vec![root_der.clone()]), P256CaPolicy::ReportOnly).expect("chain");

    std::fs::create_dir_all(dir).unwrap();
    std::fs::write(dir.join(format!("{}.pqtlsn", s.name)), &bytes).unwrap();
    std::fs::write(dir.join(format!("{}.pins.hex", s.name)), pins.iter().map(|p| format!("{}\n", hex(p))).collect::<String>()).unwrap();
    std::fs::write(dir.join(format!("{}.root.der", s.name)), &root_der).unwrap();
    println!(
        "{}: receipt {} B, {:.1} s, seats {} t {} signers {:?}, time {}, request records {:?}, response records {:?}, request {} B private {:?}, response {} B",
        s.name,
        bytes.len(),
        secs,
        v.seats,
        v.threshold,
        v.signers,
        v.statement.time_unix,
        r.request_records.iter().map(Vec::len).collect::<Vec<_>>(),
        r.response_records.iter().map(Vec::len).collect::<Vec<_>>(),
        s.request.len(),
        s.private,
        http.len()
    );
    pqtlsn_mpc::quorum::statement_digest(&r.signed_message).expect("a statement heads the signed message")
}

/// `request` with the ranges of each `secret` in it.
fn ranges(request: &[u8], secrets: &[&[u8]]) -> Vec<std::ops::Range<usize>> {
    secrets
        .iter()
        .map(|x| {
            let at = find(request, x);
            at..at + x.len()
        })
        .collect()
}

/// TurboSHAKE256 (RFC 9861): Keccak-p[1600, 12] at rate 136, the domain byte `d` after the
/// message, `0x80` into the last byte of the rate; `n` bytes out.
fn turboshake256(msg: &[u8], d: u8, n: usize) -> Vec<u8> {
    const RATE: usize = 136;
    let mut padded = msg.to_vec();
    padded.push(d);
    padded.resize(padded.len().div_ceil(RATE) * RATE, 0);
    let last = padded.len() - 1;
    padded[last] ^= 0x80;
    let mut state = [0u64; 25];
    let permute = |s: &mut [u64; 25]| keccak::Keccak::new().with_p1600::<12>(|p| p(s));
    for block in padded.chunks(RATE) {
        for (lane, w) in state.iter_mut().zip(block.chunks(8)) {
            *lane ^= u64::from_le_bytes(w.try_into().unwrap());
        }
        permute(&mut state);
    }
    let mut out = Vec::with_capacity(n);
    loop {
        out.extend(state[..RATE / 8].iter().flat_map(|l| l.to_le_bytes()));
        if out.len() >= n {
            out.truncate(n);
            return out;
        }
        permute(&mut state);
    }
}

/// The owner root a `/.well-known/dregg.json` states: `TurboSHAKE256("DRGOWN/v1" || pk_prf ||
/// guardian_policy_root, 0x1F)[0..32]`, the workshop's `panzk_passkey::prf_custody::compute_owner_root`.
fn owner_root(pk_prf: &[u8; 32], guardian_policy_root: &[u8; 32]) -> [u8; 32] {
    turboshake256(&[&b"DRGOWN/v1"[..], pk_prf, guardian_policy_root].concat(), 0x1F, 32).try_into().unwrap()
}

fn http_json(head: &str, body: &str) -> Vec<u8> {
    format!("HTTP/1.1 200 OK\r\n{head}Content-Length: {}\r\n\r\n{body}", body.len()).into_bytes()
}

/// What a run reproduces of a fixture, read from its receipt verified under its own pins and root.
fn reproducible(dir: &std::path::Path, name: &str) -> String {
    let bytes = std::fs::read(dir.join(format!("{name}.pqtlsn"))).expect("receipt");
    let pins: Vec<[u8; 32]> = std::fs::read_to_string(dir.join(format!("{name}.pins.hex")))
        .expect("pins")
        .lines()
        .map(|l| unhex(l).try_into().expect("32 bytes"))
        .collect();
    let root = std::fs::read(dir.join(format!("{name}.root.der"))).expect("root");
    let r = Receipt::from_bytes(&bytes).expect("a pqtlsn-receipt/6");
    let v = r.verify_pinned(&pins).expect("verifies under its pins");
    r.verify_chain(&Roots::Custom(vec![root]), P256CaPolicy::ReportOnly).expect("chain under its root");
    let signed = pqtlsn_mpc::quorum::SignedMessage::parse(&r.signed_message).expect("signed message");
    let st = &v.statement;
    format!(
        "kind {:?} engine {:?} binding {:?} split {:?} seats {} t {} group {:?} suite {:?} server {} context {} template {} \
         requests {:?} request plaintext {:?} response plaintext {:?} close_notify {:?} request records {:?} response records {:?}",
        st.kind(),
        signed.engine,
        signed.request_binding,
        signed.request_split,
        v.seats,
        v.threshold,
        st.group,
        st.suite,
        st.server_name,
        hex(&st.context),
        hex(&st.request_template),
        v.requests.iter().map(|q| q.render()).collect::<Vec<_>>(),
        v.request_plaintext.map(|p| p.iter().map(|x| hex(x)).collect::<Vec<_>>()),
        v.response_plaintext.map(|p| hex(&p)),
        v.close_notify,
        r.request_records.iter().map(Vec::len).collect::<Vec<_>>(),
        r.response_records.iter().map(Vec::len).collect::<Vec<_>>(),
    )
}

/// The `context` of the call at `index` of run `run`, after the call whose signed statement has
/// Keccak-256 `prev` (zero at index 0), authorized by what `auth` digests (zero for none): the
/// workshop's `PanZk.WitnessedCall.Run.context`, Keccak-256 of
/// `"witnessed-call/context/v1" ‖ run ‖ index (8 bytes, little-endian) ‖ prev ‖ auth`.
fn run_context(run: &[u8; 32], index: u64, prev: &[u8; 32], auth: &[u8; 32]) -> [u8; 32] {
    pqtlsn_crypto::keccak::keccak256_parts(&[b"witnessed-call/context/v1", run, &index.to_le_bytes(), prev, auth])
}

/// The chained sessions of the workshop's example run (`PanZk.WitnessedCall.Run.Example`), from the
/// files its emitter writes (`panzk-zkvm-emit witnessed-call-artifacts OUT_DIR` writes
/// `OUT_DIR/witnessed_run_example/`): `run-<k>` for every `call<k>.request.bin` there, from position
/// `from` on. Each request is Lean's `call<k>.request.bin` with its private ranges
/// `call<k>.private` (the credentials, the system prompt, the user turns and the earlier answers)
/// to the server `call<k>.host` names (the messages API, or the notes tool of the run's last call),
/// each response Lean's `call<k>.response.bin` cut into five records, and each statement's
/// `context` is [`run_context`] of its position, the statement before it (from `run-<from - 1>` in
/// `dir` when `from` is not zero) and no authorization.
fn run_fixtures(dir: &std::path::Path, input: &std::path::Path, from: u64) {
    let read = |name: &str| std::fs::read(input.join(name)).unwrap_or_else(|e| panic!("{name}: {e}"));
    let run: [u8; 32] = read("run.id").try_into().expect("a 32-byte run identifier");
    assert_eq!(read("context.kat"), run_context(&run, 1, &[0x11; 32], &[0; 32]), "Lean's known answer of Run.context");
    let calls = (0u64..).take_while(|k| input.join(format!("call{k}.request.bin")).exists()).count() as u64;
    let mut prev = match from {
        0 => [0u8; 32],
        k => {
            let bytes = std::fs::read(dir.join(format!("run-{}.pqtlsn", k - 1))).expect("the call before the first one made");
            let r = Receipt::from_bytes(&bytes).expect("a pqtlsn receipt");
            pqtlsn_mpc::quorum::statement_digest(&r.signed_message).expect("a statement heads the signed message")
        }
    };
    for k in from..calls {
        let host = String::from_utf8(read(&format!("call{k}.host"))).expect("a server name");
        let private = read(&format!("call{k}.private"))
            .chunks_exact(16)
            .map(|c| {
                let at = u64::from_le_bytes(c[..8].try_into().unwrap()) as usize;
                at..at + u64::from_le_bytes(c[8..].try_into().unwrap()) as usize
            })
            .collect();
        let name = format!("run-{k}");
        prev = fixture(
            dir,
            Spec {
                name: &name,
                host: &host,
                mode: Mode::TwoParty,
                request: read(&format!("call{k}.request.bin")),
                private,
                http: read(&format!("call{k}.response.bin")),
                records: 5,
                context: run_context(&run, k, &prev, &[0; 32]),
                seed: None,
                disclose: Disclose { response: true, request: true },
            },
        );
    }
}

const NAMES: [&str; 9] = [
    "witnessed-call",
    "zktls-oracle-price",
    "zktls-oracle-quote",
    "agent-quote",
    "fiat-payment",
    "otc-quote",
    "web-owner",
    "gate-github-user",
    "gate-dns-origin",
];

fn main() {
    if std::env::args().nth(1).as_deref() == Some("compare") {
        let (a, b) = (std::env::args().nth(2).expect("dir a"), std::env::args().nth(3).expect("dir b"));
        let mut same = true;
        for name in NAMES {
            let (x, y) = (reproducible(a.as_ref(), name), reproducible(b.as_ref(), name));
            if x == y {
                println!("{name}: verifies in both; statement shape, template, plaintexts and record lengths agree");
            } else {
                same = false;
                println!("{name}: differs\n  a: {x}\n  b: {y}");
            }
        }
        std::process::exit(i32::from(!same));
    }
    // RFC 9861 section 5: TurboSHAKE256 of the empty message, domain 0x1F, the first 16 bytes.
    assert_eq!(hex(&turboshake256(&[], 0x1F, 16)), "367a329dafea871c7802ec67f905ae13");
    let dir = std::path::PathBuf::from(std::env::args().nth(1).expect("fixture directory"));
    let only = std::env::args().nth(2);
    if only.as_deref() == Some("run") {
        let from = std::env::args().nth(4).map_or(0, |f| f.parse().expect("a position"));
        run_fixtures(&dir, std::env::args().nth(3).expect("the witnessed_run_example directory").as_ref(), from);
        return;
    }
    let want = |n: &str| only.as_deref().is_none_or(|o| o == n);

    if want("witnessed-call") {
        // The request: the template's head and the Lean body.
        let body = unhex(include_str!("workshop_fixtures/body.hex"));
        let sys_hole = unhex(include_str!("workshop_fixtures/hole0.hex"));
        let user_hole = unhex(include_str!("workshop_fixtures/hole1.hex"));
        let head = format!(
            "POST /v1/messages HTTP/1.1\r\nHost: {HOST}\r\nx-api-key: {CREDENTIAL}\r\ncontent-type: application/json\r\nanthropic-version: 2023-06-01\r\nConnection: close\r\nContent-Length: {}\r\n\r\n",
            body.len()
        );
        let mut request = head.clone().into_bytes();
        request.extend_from_slice(&body);
        let cred = find(&request, CREDENTIAL.as_bytes());
        let sys = head.len() + find(&body, &sys_hole);
        let user = head.len() + find(&body, &user_hole);
        let private = vec![cred..cred + CREDENTIAL.len(), sys..sys + sys_hole.len(), user..user + user_hole.len()];
        let records = 7usize;
        let (http, events) = response_http();
        let cuts: Vec<usize> = (1..records).map(|i| http.len() * i / records).collect();
        let inside = cuts.iter().filter(|c| events.iter().any(|e| e.start < **c && **c < e.end)).count();
        assert!(inside >= 1, "a record boundary falls inside an event");
        println!("witnessed-call: cuts {cuts:?}, {inside} inside an event");
        fixture(
            &dir,
            Spec {
                name: "witnessed-call",
                host: HOST,
                mode: Mode::TwoParty,
                request,
                private,
                http,
                records,
                context: context("witnessed-call"),
                seed: None,
                disclose: Disclose { response: true, request: true },
            },
        );
    }
    if want("zktls-oracle-price") {
        let request =
            b"GET /v1/price HTTP/1.1\r\nHost: api.oracle.example\r\nAuthorization: Bearer sk_live_9c1d\r\nConnection: close\r\n\r\n".to_vec();
        let private = ranges(&request, &[b"sk_live_9c1d"]);
        let http = http_json("Content-Type: application/json\r\n", r#"{"mint":"SOL","price":"187.42","ts":1765152000}"#);
        fixture(
            &dir,
            Spec {
                name: "zktls-oracle-price",
                host: "api.oracle.example",
                mode: Mode::Quorum { seats: 3, threshold: 2 },
                request,
                private,
                http,
                records: 1,
                context: context("zktls-oracle-price"),
                seed: None,
                disclose: Disclose { response: true, request: false },
            },
        );
    }
    // The quote call: the body's `side` value and the credential private.
    let quote = || {
        let request = b"POST /v1/quote HTTP/1.1\r\nHost: api.oracle.example\r\nAuthorization: Bearer sk_pqtlsn_live_42ab\r\nContent-Length: 27\r\nConnection: close\r\n\r\n{\"mint\":\"SOL\",\"side\":\"bid\"}".to_vec();
        let mut private = ranges(&request, &[b"sk_pqtlsn_live_42ab"]);
        let bid = request.len() - 5;
        assert_eq!(&request[bid..bid + 3], b"bid");
        private.push(bid..bid + 3);
        let http = http_json(
            "Set-Cookie: sid=pqtlsn_cookie_88ff\r\n",
            r#"{"account":"private-user@oracle.example","quote":{"mint":"SOL","price_e6":187420000}}"#,
        );
        (request, private, http)
    };
    if want("zktls-oracle-quote") {
        let (request, private, http) = quote();
        fixture(
            &dir,
            Spec {
                name: "zktls-oracle-quote",
                host: "api.oracle.example",
                mode: Mode::Quorum { seats: 3, threshold: 2 },
                request,
                private,
                http,
                records: 1,
                context: context("zktls-oracle-quote"),
                seed: None,
                disclose: Disclose { response: true, request: true },
            },
        );
    }
    if want("agent-quote") {
        let (request, private, http) = quote();
        let named = std::fs::read_to_string(dir.join("agent-quote.context.hex"))
            .expect("agent-quote.context.hex: the workshop's agent_continuation test states the quote form's context");
        fixture(
            &dir,
            Spec {
                name: "agent-quote",
                host: "api.oracle.example",
                mode: Mode::TwoParty,
                request,
                private,
                http,
                records: 1,
                context: unhex(&named).try_into().expect("a 32-byte context"),
                seed: Some(context("agent-quote")),
                disclose: Disclose { response: true, request: true },
            },
        );
    }
    let head = "Content-Type: application/json\r\n";
    let closing = |body: &str| format!("HTTP/1.1 200 OK\r\n{head}Content-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len()).into_bytes();
    if want("fiat-payment") {
        let request = b"GET /v1/transfers/tr_8KQ2M7 HTTP/1.1\r\nHost: bank.test\r\nAuthorization: Bearer bank_live_9f3c7a1d\r\nAccept: application/json\r\nConnection: close\r\n\r\n".to_vec();
        let private = ranges(&request, &[b"bank_live_9f3c7a1d"]);
        let http = closing(
            r#"{"id":"tr_8KQ2M7","status":"COMPLETED","reference":"DREGG-ESCROW-7F3A","recipient_iban_hash":"696ec5e5334f190475425522233aa18134c9192c7c55b940e2bad8063a94edda","amount_cents":150000,"currency":"USD","sender_account":"DE89370400440532013000","sender_balance_cents":98421050}"#,
        );
        fixture(
            &dir,
            Spec {
                name: "fiat-payment",
                host: "bank.test",
                mode: Mode::Quorum { seats: 3, threshold: 2 },
                request,
                private,
                http,
                records: 1,
                context: context("fiat-payment"),
                seed: None,
                disclose: Disclose { response: true, request: true },
            },
        );
    }
    if want("otc-quote") {
        let request =
            b"GET /v1/quote?pair=SOL-USDC&side=sell HTTP/1.1\r\nHost: otc.test\r\nX-Api-Key: otc_key_51c0ffee\r\nConnection: close\r\n\r\n".to_vec();
        let private = ranges(&request, &[b"otc_key_51c0ffee"]);
        let http = closing(r#"{"pair":"SOL-USDC","side":"sell","rate_num":150500000,"rate_den":1000000,"max_sell":50000000,"quote_id":"q_31337"}"#);
        fixture(
            &dir,
            Spec {
                name: "otc-quote",
                host: "otc.test",
                mode: Mode::Quorum { seats: 3, threshold: 2 },
                request,
                private,
                http,
                records: 1,
                context: context("otc-quote"),
                seed: None,
                disclose: Disclose { response: true, request: true },
            },
        );
    }
    if want("web-owner") {
        let request = b"GET /.well-known/dregg.json HTTP/1.1\r\nHost: alice.test\r\nConnection: close\r\n\r\n".to_vec();
        // The owner root of `pk_prf = [0x43; 32]`, `owner_cap_commit = [0x44; 32]` (the workshop's
        // `oblivious_naming` and `protocol_lab::naming` tests register that record).
        let root = owner_root(&[0x43; 32], &[0x44; 32]);
        let http = closing(&format!(r#"{{"owner_auth_root":"{}"}}"#, hex(&root)));
        fixture(
            &dir,
            Spec {
                name: "web-owner",
                host: "alice.test",
                mode: Mode::TwoParty,
                request,
                private: vec![],
                http,
                records: 1,
                context: context("web-owner"),
                seed: None,
                disclose: Disclose { response: true, request: true },
            },
        );
    }
    if want("gate-github-user") {
        let request = b"GET /user HTTP/1.1\r\nHost: api.github.com\r\nAuthorization: Bearer gho_gatePlaceholderToken0000000000000000\r\nUser-Agent: dregg-gate\r\nAccept: application/vnd.github+json\r\nX-GitHub-Api-Version: 2022-11-28\r\nConnection: close\r\n\r\n".to_vec();
        let private = ranges(&request, &[b"gho_gatePlaceholderToken0000000000000000"]);
        let http = format!(
            "HTTP/1.1 200 OK\r\nServer: github.com\r\nContent-Type: application/json; charset=utf-8\r\nCache-Control: private, max-age=60, s-maxage=60\r\nX-GitHub-Media-Type: github.v3; format=json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            GITHUB_USER.len(),
            GITHUB_USER
        )
        .into_bytes();
        fixture(
            &dir,
            Spec {
                name: "gate-github-user",
                host: "api.github.com",
                mode: Mode::Quorum { seats: 3, threshold: 2 },
                request,
                private,
                http,
                records: 1,
                context: context("gate-github-user"),
                seed: None,
                disclose: Disclose { response: true, request: true },
            },
        );
    }
    if want("gate-dns-origin") {
        let request = b"GET /.well-known/dregg-gate.json HTTP/1.1\r\nHost: alice.test\r\nConnection: close\r\n\r\n".to_vec();
        let http = closing(&format!(r#"{{"eph_root":"{}"}}"#, hex(&context("gate-dns-origin"))));
        fixture(
            &dir,
            Spec {
                name: "gate-dns-origin",
                host: "alice.test",
                mode: Mode::Quorum { seats: 3, threshold: 2 },
                request,
                private: vec![],
                http,
                records: 1,
                context: context("gate-dns-origin"),
                seed: None,
                disclose: Disclose { response: true, request: true },
            },
        );
    }
}

/// The `GET /user` answer of the GitHub fixture: the fields api.github.com returns for a user,
/// with placeholder numbers and dates.
const GITHUB_USER: &str = r#"{"login":"emberian","id":1000001,"node_id":"MDQ6VXNlcjEwMDAwMDE=","avatar_url":"https://avatars.githubusercontent.com/u/1000001?v=4","url":"https://api.github.com/users/emberian","html_url":"https://github.com/emberian","type":"User","user_view_type":"public","site_admin":false,"name":null,"company":null,"blog":"https://ember.software","location":null,"email":null,"hireable":null,"bio":null,"public_repos":200,"followers":1000,"following":10,"created_at":"2010-01-01T00:00:00Z","updated_at":"2026-12-01T00:00:00Z"}"#;
