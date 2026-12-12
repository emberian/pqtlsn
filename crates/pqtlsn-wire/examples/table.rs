//! Prints `docs/COMBINATIONS.md`: which sessions the notary runs, and who refuses every other and
//! with which message, read from `pqtlsn_wire::table` and nothing else.
//!
//! ```text
//! cargo run -q -p pqtlsn-wire --example table > docs/COMBINATIONS.md
//! ```
//!
//! CI regenerates it and fails on any difference, so a change to the table is a diff of that file.

use pqtlsn_wire::table::*;
use std::fmt::Write;

/// The distinct values of `f` over `items`, in the order of `all`.
fn set<T: Copy + PartialEq, I>(all: &[T], items: &[I], f: impl Fn(&I) -> T, name: impl Fn(T) -> &'static str) -> Vec<&'static str> {
    all.iter().filter(|v| items.iter().any(|i| f(i) == **v)).map(|v| name(*v)).collect()
}

fn axes() -> Vec<(&'static str, Vec<&'static str>)> {
    macro_rules! ax {
        ($t:ident) => {
            (stringify!($t), $t::ALL.iter().map(|v| v.name()).collect())
        };
    }
    vec![ax!(Engine), ax!(Suite), ax!(Group), ax!(Parties), ax!(Split), ax!(Binding), ax!(Release), ax!(Check), ax!(BindAt), ax!(Transport)]
}

fn main() {
    let mut o = String::new();
    o.push_str("# Which sessions the notary runs\n\n");
    o.push_str(
        "Generated from `crates/pqtlsn-wire/src/table.rs` by `cargo run -q -p pqtlsn-wire --example table`; CI fails if it is stale.\n\
         That module is the one place a session configuration is supported or refused: the session's own configuration check (both\n\
         parties), the seat at the hello before any work, and the prover before it dials. What a daemon's operator switches off\n\
         (`NotaryLimits`: tails, holding the connection, prepared sessions, deferred release, engines, servers) is not a combination\n\
         and is not here. An application that orders the release itself adds a table of its own over the sessions accepted here\n\
         (sol-pqtlsn's is `sol/COMBINATIONS.md`).\n\n",
    );
    o.push_str("## The axes\n\n| axis | values |\n|---|---|\n");
    for (a, v) in axes() {
        let _ = writeln!(o, "| `{a}` | {} |", v.join(", "));
    }
    let ok: Vec<Session> = Session::all().filter(|s| session(s).is_ok()).collect();
    let carried = |t: Transport| ok.iter().filter(|s| carried(s, t).is_ok()).count();
    let _ = write!(
        o,
        "\n{} session configurations; the hello admits {} ({} of them deferred, {} sealed, {} resumption). Over TCP or in one process every\n\
         admitted session runs; over a relay, WebTransport or wss, {}.\n\n",
        Session::COUNT,
        ok.len(),
        ok.iter().filter(|s| s.release == Release::Deferred).count(),
        ok.iter().filter(|s| s.release == Release::Sealed).count(),
        ok.iter().filter(|s| s.engine == Engine::Resumption).count(),
        carried(Transport::Relay),
    );
    o.push_str("## What each engine runs\n\n| engine | seats | splits | binding | release | check | bound at |\n|---|---|---|---|---|---|---|\n");
    for e in Engine::ALL {
        let mine: Vec<Session> = ok.iter().filter(|s| s.engine == *e).copied().collect();
        let _ = writeln!(
            o,
            "| {} | {} | {} | {} | {} | {} | {} |",
            e.name(),
            set(Parties::ALL, &mine, |s| s.parties, Parties::name).join(", "),
            set(Split::ALL, &mine, |s| s.split, Split::name).join(", "),
            set(Binding::ALL, &mine, |s| s.binding, Binding::name).join(", "),
            set(Release::ALL, &mine, |s| s.release, Release::name).join(", "),
            set(Check::ALL, &mine, |s| s.check, Check::name).join(", "),
            set(BindAt::ALL, &mine, |s| s.bind, BindAt::name).join(", "),
        );
    }
    o.push_str("\n## Every refusal\n\nA session not admitted is refused by the first of these that applies.\n\n");
    o.push_str("| rule | refused by | message |\n|---|---|---|\n");
    for r in Rule::ALL {
        let _ = writeln!(o, "| `{}` | {} | {} |", r.name(), r.by().name(), r.why());
    }
    o.push_str(
        "\nRefused by the seat means: at the hello, before any OT or preprocessing is spent on the session; the prover applies the same\n\
         rule to its own configuration before it dials. Refused by the prover means: the prover knows how it reaches the seat, and does\n\
         not dial.\n",
    );
    print!("{o}");
}
