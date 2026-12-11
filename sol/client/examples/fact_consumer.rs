//! A consumer of a FACT answer, off-chain: read a request account over RPC and take the fact only
//! if every check of docs/DESIGN.md §6 ("Binding a fact to the requester") passes, as `pqtlsn_sol_consumer::fact::check_fact` makes
//! them inside a consumer program. Every term is pinned here by the consumer, never read from the
//! account it checks: the program, the server's name and key, the template, the two queries, the
//! predicate, the seat, the requester it serves, the subject that binds the fact to that party, and
//! how old the response's `Date` may be.
//!
//! ```text
//! cargo run --example fact_consumer -- --rpc URL --program ID --request ADDR
//!     --name HOST --spki HEX --template HEX --fact at-least:N|at-most:N|equals:N
//!     --pointer /a/value [--type number] --subject-pointer /a/owner [--subject-type string]
//!     --seat ADDR --requester ADDR --subject TEXT [--max-age-s 600]
//! ```
//!
//! The queries are rebuilt as `pqtlsn-sol create-request` encodes them (content type
//! `application/json`, at most 65,536 body bytes, no `Date` required): an answer to any other
//! question is refused. It prints the fact when every check passes, and the check that refused it
//! otherwise (exit 1).

use pqtlsn_crypto::keccak::Keccak256;
use pqtlsn_sol_client::rpc::Rpc;
use pqtlsn_sol_consumer::fact::{check_fact, FactWant, Refusal};
use pqtlsn_sol_extract::{Query, Seg, TYPE_BOOL, TYPE_NUMBER, TYPE_RAW, TYPE_STRING};
use pqtlsn_sol_wire::fact::{FactPolicy, AT_LEAST, AT_MOST, EQUALS};
use solana_address::Address;

/// The value of the last `k` given (a later flag overrides an earlier one).
fn arg(args: &[String], k: &str) -> Result<String, String> {
    args.iter().rposition(|a| a == k).and_then(|i| args.get(i + 1).cloned()).ok_or_else(|| k.to_string())
}

fn hex32(s: &str, what: &str) -> Result<[u8; 32], String> {
    let v: Option<Vec<u8>> = (0..s.len()).step_by(2).map(|i| s.get(i..i + 2).and_then(|h| u8::from_str_radix(h, 16).ok())).collect();
    v.and_then(|v| v.try_into().ok()).ok_or(format!("{what}: 32 bytes of hex"))
}

fn addr(s: &str, what: &str) -> Result<Address, String> {
    s.parse().map_err(|_| format!("{what}: not a base58 address"))
}

fn ty(s: &str) -> Result<u8, String> {
    Ok(match s {
        "number" => TYPE_NUMBER,
        "string" => TYPE_STRING,
        "bool" => TYPE_BOOL,
        "raw" => TYPE_RAW,
        t => return Err(format!("type {t}")),
    })
}

/// A JSON pointer's query as `pqtlsn-sol create-request` encodes it.
fn query(pointer: &str, t: u8) -> Result<[u8; Query::SIZE], String> {
    let path: Vec<&str> = pointer.split('/').skip(1).collect();
    let segs: Vec<Seg> = path.iter().map(|p| p.parse::<u32>().map_or(Seg::Key(p.as_bytes()), Seg::Index)).collect();
    Ok(Query::json(b"application/json", &segs, t, 1 << 16, false).map_err(|e| format!("{pointer}: {e:?}"))?.encode())
}

fn main() {
    if let Err(e) = run() {
        eprintln!("error: {e}");
        std::process::exit(1);
    }
}

fn run() -> Result<(), String> {
    let a: Vec<String> = std::env::args().collect();
    let rpc = Rpc::new(&arg(&a, "--rpc")?);
    let program = addr(&arg(&a, "--program")?, "--program")?;
    let request = addr(&arg(&a, "--request")?, "--request")?;
    let name = arg(&a, "--name")?;
    let server_id = pqtlsn_sol_wire::digest::server_id(&Keccak256, name.as_bytes(), &hex32(&arg(&a, "--spki")?, "--spki")?).ok_or("--name")?;
    let fact = arg(&a, "--fact")?;
    let (p, k) = fact.split_once(':').ok_or("--fact PREDICATE:CONSTANT")?;
    let pred = match p {
        "at-least" => AT_LEAST,
        "at-most" => AT_MOST,
        "equals" => EQUALS,
        _ => return Err("--fact: at-least, at-most or equals".into()),
    };
    let policy = FactPolicy::new(pred, k.as_bytes()).ok_or("--fact: a decimal constant")?.with_subject();
    let t0 = arg(&a, "--type").map_or(Ok(TYPE_NUMBER), |t| ty(&t))?;
    let t1 = arg(&a, "--subject-type").map_or(Ok(TYPE_STRING), |t| ty(&t))?;
    let (q0, q1) = (query(&arg(&a, "--pointer")?, t0)?, query(&arg(&a, "--subject-pointer")?, t1)?);
    let subject = arg(&a, "--subject")?;
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_err(|e| e.to_string())?.as_secs();
    let want = FactWant {
        policy,
        server_id,
        template: hex32(&arg(&a, "--template")?, "--template")?,
        queries: [&q0, &q1],
        seat: addr(&arg(&a, "--seat")?, "--seat")?.to_bytes(),
        requester: addr(&arg(&a, "--requester")?, "--requester")?.to_bytes(),
        subject: subject.as_bytes(),
        now_unix: now,
        max_age_s: arg(&a, "--max-age-s").map_or(Ok(600), |s| s.parse().map_err(|_| "--max-age-s"))?,
    };
    let (owner, data) = rpc.account(&request)?.ok_or("no such account")?;
    match check_fact(&data, &owner.to_bytes(), &program.to_bytes(), &want) {
        Ok(f) => {
            println!(
                "TAKEN: {} {fact} is {} (Date {}, {} s old; concluded at slot {})",
                subject,
                f.holds,
                f.date_unix,
                now.saturating_sub(f.date_unix),
                f.slot
            );
            Ok(())
        }
        Err(r) => Err(format!(
            "REFUSED ({r:?}): {}",
            match r {
                Refusal::NotAnAnswer => "not a concluded answer of the pinned program",
                Refusal::NotAFact => "not a fact (or not a joint, asymmetric one)",
                Refusal::Policy =>
                    "another predicate or constant, or no subject flag (a fact without a subject is about whoever held the template's credential)",
                Refusal::Server => "another server name, key or template",
                Refusal::Queries => "not the pinned queries, or they do not read one JSON object",
                Refusal::Subject => "result row 1 is not the subject this consumer serves",
                Refusal::Party => "another requester or seat",
                Refusal::Stale => "no Date, or older than --max-age-s",
            }
        )),
    }
}
