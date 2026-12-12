//! Prints `sol/COMBINATIONS.md`: which combinations of a request's policy, a session the notary's
//! table accepts and its deployment exist, and who refuses every other, where, with which message,
//! read from `pqtlsn_sol_wire::policy` and `pqtlsn_wire::table` and nothing else.
//!
//! ```text
//! cargo run -q -p pqtlsn-sol-wire --example combos > COMBINATIONS.md
//! cargo run -q -p pqtlsn-sol-wire --example combos -- --json > ../explorer/combos.json
//! cargo run -q -p pqtlsn-sol-wire --example combos -- --design ../docs/DESIGN.md > /tmp/DESIGN.md && mv /tmp/DESIGN.md ../docs/DESIGN.md
//! ```
//!
//! (from `sol/`). The notary's own table is `docs/COMBINATIONS.md` (`pqtlsn-wire`'s example
//! `table`); the JSON carries the rules of both, each with its table.
//!
//! CI regenerates all three and fails on any difference, so a change to the table is a diff of
//! those files. The explorer reads the JSON and shows a request's row of the table (the prove
//! page asks for one policy, which a test of its bridge holds to the table). `--design` prints the design
//! document with its two generated parts (between `<!-- combos:policies -->` and
//! `<!-- combos:trust -->` markers) written again from the table: which policies exist, and what
//! each configuration means for whoever relies on an answer ([`TRUST`]).

use pqtlsn_sol_wire::policy::*;
use pqtlsn_wire::table::{self, BindAt, Binding, Group, Parties, Release, Split, Suite};
use std::fmt::Write;

fn js(s: &str) -> String {
    format!("\"{}\"", s.replace('\\', "\\\\").replace('"', "\\\""))
}

/// The distinct values of `f` over `items`, in the order of `all`, joined.
fn set<T: Copy + PartialEq, I>(all: &[T], items: &[I], f: impl Fn(&I) -> T, name: impl Fn(T) -> &'static str) -> Vec<&'static str> {
    all.iter().filter(|v| items.iter().any(|i| f(i) == **v)).map(|v| name(*v)).collect()
}

struct Row {
    r: Request,
    sessions: Vec<Session>,
}

fn rows() -> Vec<Row> {
    Request::all().filter(|r| request(r).is_ok()).map(|r| Row { r, sessions: Session::all().filter(|s| serve(&r, s).is_ok()).collect() }).collect()
}

fn seats(sessions: &[Session]) -> Vec<&'static str> {
    SeatKind::ALL
        .iter()
        .filter(|k| sessions.iter().any(|s| Deployment::all().any(|d| d.seat == **k && deploy(s, &d).is_ok())))
        .map(|k| k.name())
        .collect()
}

fn axes() -> Vec<(&'static str, &'static str, Vec<&'static str>)> {
    macro_rules! ax {
        ($group:literal, $t:ident) => {
            ($group, stringify!($t), $t::ALL.iter().map(|v| v.name()).collect())
        };
    }
    vec![
        ax!("policy", Mode),
        ax!("policy", Shape),
        ax!("policy", Check),
        ax!("policy", ProverPay),
        ax!("policy", Engines),
        ax!("policy", Answer),
        ax!("session", Engine),
        ax!("session", Suite),
        ax!("session", Group),
        ax!("session", Parties),
        ax!("session", Split),
        ax!("session", Binding),
        ax!("session", Release),
        ax!("session", BindAt),
        ax!("deployment", SeatKind),
        ax!("deployment", Transport),
        ax!("deployment", TxFormat),
    ]
}

fn markdown() -> String {
    let mut o = String::new();
    let rows = rows();
    o.push_str("# Which combinations exist on sol-pqtlsn\n\nsol-pqtlsn is a separate project built on pqtlsn, the notary, and shares its repository for convenience; the notary has nothing to do with Solana.\n\n");
    o.push_str(
        "Generated from `sol/wire/src/policy.rs` by `cargo run -q -p pqtlsn-sol-wire --example combos` (from `sol/`); CI fails if it is stale.\n\
         That module decides, over the sessions the notary's table admits (`docs/COMBINATIONS.md`, `pqtlsn_wire::table`), which of them\n\
         serve which request, and is the one place a combination is supported or refused on sol-pqtlsn. Its callers: the program at `CreateRequest` and at `Commit`;\n\
         a seat at the hello (the session's configuration, the request account it is asked to serve, and what a seat of its kind serves);\n\
         the prover before it dials; the requester's clients before they send a `CreateRequest`; the prover daemon before it runs a session\n\
         for an open request. The\n\
         explorer shows a request's row of this table; the prove page asks for one policy, which a test of its bridge holds to the table.\n\n",
    );
    // What runs the table: the matrix, with the seat in the prover's process, and by name the
    // harnesses for the deployments it cannot carry.
    let in_process = |c: &Combination| c.deployment.seat == SeatKind::Daemon && c.deployment.transport == Transport::InProcess;
    let _ = write!(
        o,
        "`sol/client/tests/matrix.rs` runs every policy below end to end against the program with the seat in the prover's process: each on\n\
         every push, and in its slow lane under every session the table has for it ({} of the {} supported combinations); for every\n\
         combination one axis away from those that the table refuses, it asserts the refusal where the table says. With the seat in a browser\n\
         tab, `seat/run-chain.mjs` drives the self-proving joint rows (one run per line of its `--list`) and names the rows it leaves; a seat\n\
         in its own process over TCP is the local run of `docs/BUILDING.md`.\n\n",
        Combination::supported().filter(in_process).count(),
        Combination::supported().count(),
    );
    o.push_str("## The axes\n\n| group | axis | values |\n|---|---|---|\n");
    for (g, a, v) in axes() {
        let _ = writeln!(o, "| {g} | `{a}` | {} |", v.join(", "));
    }
    let n_sessions = Session::all().filter(|s| table::session(s).is_ok()).count();
    let _ = write!(
        o,
        "\n{} policies, {} session configurations, {} deployments. `CreateRequest` takes {} policies; the notary's hello admits {} session\n\
         configurations ({} of them deferred, {} sealed); {} combinations of a policy, a session and a deployment are supported.\n\n",
        Request::COUNT,
        Session::COUNT,
        Deployment::COUNT,
        rows.len(),
        n_sessions,
        Session::all().filter(|s| table::session(s).is_ok() && s.release == Release::Deferred).count(),
        Session::all().filter(|s| table::session(s).is_ok() && s.release == Release::Sealed).count(),
        Combination::supported().count(),
    );
    o.push_str("## The policies `CreateRequest` takes, and what serves each\n\n");
    o.push_str(
        "| mode | shape | check | prover pay | allows | answer | engines | splits | groups | seats |\n|---|---|---|---|---|---|---|---|---|---|\n",
    );
    for Row { r, sessions } in &rows {
        let _ = writeln!(
            o,
            "| {} | {} | {} | {} | {} | {} | {} | {} | {} | {} |",
            r.mode.name(),
            r.shape.name(),
            r.check.name(),
            r.prover_pay.name(),
            r.engines.name(),
            r.answer.name(),
            set(Engine::ALL, sessions, |s| s.engine, Engine::name).join(", "),
            set(Split::ALL, sessions, |s| s.split, Split::name).join(", "),
            if set(Group::ALL, sessions, |s| s.group, Group::name).len() == Group::ALL.len() {
                "any".into()
            } else {
                set(Group::ALL, sessions, |s| s.group, Group::name).join(", ")
            },
            seats(sessions).join(", "),
        );
    }
    let _ = write!(
        o,
        "\n`allows` is the request's engines (`account::request::ENGINES`). The clients write {} for a pool request and {} for a\n\
         self-proving one (`Engines::default_for`), and offer no other; the program takes only the first for a pool request (`PoolAnyEngine`).\n",
        Engines::default_for(Mode::Pool).name(),
        Engines::default_for(Mode::SelfProving).name(),
    );
    o.push_str(
        "\nEvery session for a request is deferred (a sealed request's: sealed, `answer` above), one seat, `TLS_CHACHA20_POLY1305_SHA256`, the prover holding the connection;\n\
         it runs at least the request's check and is bound at the hello or by a message.\n\
         A daemon's operator may serve less (tails, prepared sessions, engines and servers are its switches); a browser seat serves what\n\
         its row says, bound at the hello.\n\n",
    );
    o.push_str(
        "## Every refusal\n\nA combination not above is refused by the first rule that applies, at the earliest point where every axis the rule reads is known:\n\
         the policy's rules below at `CreateRequest`, then the notary's (`docs/COMBINATIONS.md`) on the session, then the rest of these.\n\n",
    );
    o.push_str("| rule | refused by | at | message |\n|---|---|---|---|\n");
    for r in Rule::ALL {
        let _ = writeln!(o, "| `{}` | {} | {} | {} |", r.name(), r.by().name(), r.at().name(), r.why());
    }
    o.push_str(
        "\nRefused by the seat at the hello means: before any OT, preprocessing or Jorts leaf is spent on the session (a rule that reads the\n\
         request account runs once the prover has proved it is the request's submitter); the prover applies the same rule to its own configuration before it dials, and the program applies it to the statement at\n\
         `Commit` as the backstop. Refused by the program at `CreateRequest` means: before anything is funded; the requester's client and the\n\
         pages apply the same rule before they build the transaction.\n",
    );
    o
}

fn json() -> String {
    let mut o = String::from("{\n\"axes\":{");
    o.push_str(
        &axes()
            .iter()
            .map(|(g, a, v)| format!("{}:{{\"group\":{},\"values\":[{}]}}", js(a), js(g), v.iter().map(|x| js(x)).collect::<Vec<_>>().join(",")))
            .collect::<Vec<_>>()
            .join(","),
    );
    o.push_str("},\n\"rules\":[\n");
    // Both tables' rules, in the order a combination meets them: the notary's on the session, then
    // sol-pqtlsn's (each with the point it sits at).
    let rule = |t: &str, name: &str, by: &str, at: &str, why: &str| {
        format!("{{\"table\":{},\"name\":{},\"by\":{},\"at\":{},\"why\":{}}}", js(t), js(name), js(by), js(at), js(why))
    };
    let notary = table::Rule::ALL.iter().map(|r| rule("notary", r.name(), r.by().name(), At::Hello.name(), r.why()));
    let sol = Rule::ALL.iter().map(|r| rule("sol", r.name(), r.by().name(), r.at().name(), r.why()));
    o.push_str(&notary.chain(sol).collect::<Vec<_>>().join(",\n"));
    // Every policy, with its verdict; a supported one with what serves it.
    o.push_str("\n],\n\"policies\":[\n");
    let all: Vec<String> = Request::all()
        .map(|r| {
            // `key`: the policy as a request account holds it (mode, shape, check, prover pay,
            // engines, answer, as bytes), for a page that reads an account to find its row without
            // an encoding of its own.
            let key = format!("{}.{}.{}.{}.{}.{}", r.mode as u8, r.shape as u8, r.check as u8, r.prover_pay as u8, r.engines as u8, r.answer as u8);
            let head = format!(
                "{{\"key\":{},\"mode\":{},\"shape\":{},\"check\":{},\"prover_pay\":{},\"allows\":{},\"answer\":{},\"default\":{}",
                js(&key),
                js(r.mode.name()),
                js(r.shape.name()),
                js(r.check.name()),
                js(r.prover_pay.name()),
                js(r.engines.name()),
                js(r.answer.name()),
                r.engines == Engines::default_for(r.mode)
            );
            match request(&r) {
                Err(e) => format!("{head},\"refused\":{}}}", js(e.name())),
                Ok(()) => {
                    let sessions: Vec<Session> = Session::all().filter(|s| serve(&r, s).is_ok()).collect();
                    let list = |v: Vec<&'static str>| v.iter().map(|x| js(x)).collect::<Vec<_>>().join(",");
                    format!(
                        "{head},\"engines\":[{}],\"splits\":[{}],\"seats\":[{}]}}",
                        list(set(Engine::ALL, &sessions, |s| s.engine, Engine::name)),
                        list(set(Split::ALL, &sessions, |s| s.split, Split::name)),
                        list(seats(&sessions))
                    )
                }
            }
        })
        .collect();
    o.push_str(&all.join(",\n"));
    o.push_str("\n]\n}\n");
    o
}

/// The supported policies, grouped by who proves and the request's shape: one
/// line each with what the table has for it.
fn design_policies() -> String {
    let rows = rows();
    let mut o = String::new();
    let mut seen: Vec<(Mode, Shape)> = Vec::new();
    for Row { r, .. } in &rows {
        let key = (r.mode, r.shape);
        if seen.contains(&key) {
            continue;
        }
        seen.push(key);
        let group: Vec<&Row> = rows.iter().filter(|x| (x.r.mode, x.r.shape) == key).collect();
        let sessions: Vec<Session> = group.iter().flat_map(|x| x.sessions.iter().copied()).collect();
        let requests: Vec<Request> = group.iter().map(|x| x.r).collect();
        let _ = writeln!(
            o,
            "- {}, {}: engine {} (the request allows {}; the clients write {}); check {}; prover paid {}; answer {}; seat {}.",
            r.mode.name(),
            r.shape.name(),
            set(Engine::ALL, &sessions, |s| s.engine, Engine::name).join(" or "),
            set(Engines::ALL, &requests, |r| r.engines, Engines::name).join(" or "),
            Engines::default_for(r.mode).name(),
            set(Check::ALL, &requests, |r| r.check, Check::name).join(", "),
            set(ProverPay::ALL, &requests, |r| r.prover_pay, ProverPay::name).join(" or "),
            set(Answer::ALL, &requests, |r| r.answer, Answer::name).join(" or "),
            seats(&sessions).join(", "),
        );
    }
    o
}

/// On which axes the combinations `some` take fewer values than `all` do, with those values: the
/// combinations a trust statement is about, as the table has them.
fn scope(some: &[Combination], all: &[Combination]) -> String {
    let mut parts = Vec::new();
    macro_rules! axis {
        ($label:literal, $t:ident, $get:expr) => {
            let (here, there) = (set($t::ALL, some, $get, $t::name), set($t::ALL, all, $get, $t::name));
            if here.len() < there.len() {
                parts.push(format!("{} {}", $label, here.join(", ")));
            }
        };
    }
    axis!("mode", Mode, |c: &Combination| c.request.mode);
    axis!("shape", Shape, |c: &Combination| c.request.shape);
    axis!("check", Check, |c: &Combination| c.request.check);
    axis!("allows", Engines, |c: &Combination| c.request.engines);
    axis!("answer", Answer, |c: &Combination| c.request.answer);
    axis!("engine", Engine, |c: &Combination| c.session.engine);
    axis!("seat", SeatKind, |c: &Combination| c.deployment.seat);
    if parts.is_empty() {
        "any".into()
    } else {
        parts.join("; ")
    }
}

/// [`TRUST`] as the design's table: each statement with the combinations it is about.
fn design_trust() -> String {
    let all: Vec<Combination> = Combination::supported().collect();
    let mut o = String::from("| Configuration | Exists with | A forged answer needs | Also |\n|---|---|---|---|\n");
    for t in TRUST {
        let some: Vec<Combination> = all.iter().filter(|c| (t.applies)(&c.request, &c.session, &c.deployment)).copied().collect();
        if some.is_empty() {
            continue;
        }
        let _ = writeln!(o, "| {} | {} | {} | {} |", t.name, scope(&some, &all), t.forge, t.also);
    }
    o
}

/// `text` with what lies between `<!-- combos:NAME -->` and `<!-- /combos:NAME -->` replaced by
/// `body`.
fn fill(text: &str, name: &str, body: &str) -> String {
    let (open, close) = (format!("<!-- combos:{name} -->\n"), format!("<!-- /combos:{name} -->"));
    let start = text.find(&open).unwrap_or_else(|| panic!("no {open}")) + open.len();
    let end = start + text[start..].find(&close).unwrap_or_else(|| panic!("no {close}"));
    format!("{}{body}{}", &text[..start], &text[end..])
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if let Some(i) = args.iter().position(|a| a == "--design") {
        let path = args.get(i + 1).expect("--design <docs/DESIGN.md>");
        let text = std::fs::read_to_string(path).unwrap_or_else(|e| panic!("{path}: {e}"));
        print!("{}", fill(&fill(&text, "policies", &design_policies()), "trust", &design_trust()));
        return;
    }
    print!("{}", if args.iter().any(|a| a == "--json") { json() } else { markdown() });
}
