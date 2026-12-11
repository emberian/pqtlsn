//! Prints `docs/COMBINATIONS.md`: which combinations of a request's policy, its session and its
//! deployment exist, and who refuses every other, where, with which message, read from
//! `pqtlsn_sol_wire::combos` and nothing else.
//!
//! ```text
//! cargo run -q -p pqtlsn-sol-wire --example combos > docs/COMBINATIONS.md
//! cargo run -q -p pqtlsn-sol-wire --example combos -- --json > explorer/combos.json
//! ```
//!
//! CI regenerates both and fails on any difference, so a change to the table is a diff of those
//! files. The pages read the JSON (`seat/prove`, the explorer): their forms offer what the table
//! supports and say the table's message for what it refuses.

use pqtlsn_sol_wire::combos::*;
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
        ax!("policy", Disclosure),
        ax!("policy", Shape),
        ax!("policy", Check),
        ax!("policy", ProverPay),
        ax!("session", Engine),
        ax!("session", KeyExchange),
        ax!("session", Suite),
        ax!("session", Group),
        ax!("session", Parties),
        ax!("session", Split),
        ax!("session", Binding),
        ax!("session", Keygen),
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
    o.push_str("# Which combinations exist\n\n");
    o.push_str(
        "Generated from `crates/pqtlsn-sol-wire/src/combos.rs` by `cargo run -q -p pqtlsn-sol-wire --example combos`; CI fails if it is stale.\n\
         That module is the one place a combination is supported or refused: the program, the seat, the prover, the prover daemon,\n\
         the bridge and the pages call it. `sol/client/tests/matrix.rs` runs every supported row end to end and asserts every refusal.\n\n",
    );
    o.push_str("## The axes\n\n| group | axis | values |\n|---|---|---|\n");
    for (g, a, v) in axes() {
        let _ = writeln!(o, "| {g} | `{a}` | {} |", v.join(", "));
    }
    let n_sessions = Session::all().filter(|s| session(s).is_ok()).count();
    let _ = write!(
        o,
        "\n{} policies, {} session configurations, {} deployments. `CreateRequest` takes {} policies; the hello admits {} session\n\
         configurations ({} of them chain-ordered); {} combinations of a policy, a session and a deployment are supported.\n\n",
        Request::COUNT,
        Session::COUNT,
        Deployment::COUNT,
        rows.len(),
        n_sessions,
        Session::all().filter(|s| session(s).is_ok() && s.release == Release::ChainOrdered).count(),
        Combination::supported().count(),
    );
    o.push_str("## The policies `CreateRequest` takes, and what serves each\n\n");
    o.push_str("| mode | disclosure | shape | check | prover pay | engines | splits | groups | seats |\n|---|---|---|---|---|---|---|---|---|\n");
    for Row { r, sessions } in &rows {
        let _ = writeln!(
            o,
            "| {} | {} | {} | {} | {} | {} | {} | {} | {} |",
            r.mode.name(),
            r.disclosure.name(),
            r.shape.name(),
            r.check.name(),
            r.prover_pay.name(),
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
    o.push_str(
        "\nEvery session for a request is chain-ordered, one seat, `TLS_CHACHA20_POLY1305_SHA256`, the key exchange shared, the prover holding\n\
         the connection; it runs at least the request's check, is bound at the hello or by a message, and samples its key either way.\n\
         A daemon's operator may serve less (tails, engines and servers are its switches); a browser seat serves what its row says.\n\n",
    );
    o.push_str("## Every refusal\n\nA combination not above is refused by the first of these that applies, at the earliest point where every axis the rule reads is known.\n\n");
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
    o.push_str(
        &Rule::ALL
            .iter()
            .map(|r| format!("{{\"name\":{},\"by\":{},\"at\":{},\"why\":{}}}", js(r.name()), js(r.by().name()), js(r.at().name()), js(r.why())))
            .collect::<Vec<_>>()
            .join(",\n"),
    );
    // Every policy, with its verdict; a supported one with what serves it.
    o.push_str("\n],\n\"policies\":[\n");
    let all: Vec<String> = Request::all()
        .map(|r| {
            let head = format!(
                "{{\"mode\":{},\"disclosure\":{},\"shape\":{},\"check\":{},\"prover_pay\":{}",
                js(r.mode.name()),
                js(r.disclosure.name()),
                js(r.shape.name()),
                js(r.check.name()),
                js(r.prover_pay.name())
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

fn main() {
    print!("{}", if std::env::args().any(|a| a == "--json") { json() } else { markdown() });
}
