//! `pqtlsn-sol feeds ...`: pqtlsn-feeds from the command line (`docs/FEEDS.md`), and its keeper.
//!
//! ```text
//! pqtlsn-sol feeds create-topic --rpc URL --feeds ID --program SOL --keypair FILE --url https://HOST/PATH
//!                               (--pointer /a/b [--type number|string|bool|raw] | --key-topic)
//!                               [--max-body N] [--no-require-date] [--max-skew-s 600] [--pqtlsn PATH]
//! pqtlsn-sol feeds sponsor      --rpc URL --feeds ID --program SOL --keypair FILE --topic ADDR --seat A[,B..]
//!                               --rate N --cap N --amount N [--id N] [--token ADDR]
//! pqtlsn-sol feeds top-up|set-terms|request-withdraw|withdraw|close-sponsorship
//!                               --rpc URL --feeds ID --keypair FILE --sponsorship ADDR
//!                               [--amount N] [--rate N --cap N] [--token ADDR] [--funder ADDR --topic ADDR]
//! pqtlsn-sol feeds record       --rpc URL --feeds ID --program SOL --keypair FILE --topic ADDR --request ADDR
//!                               [--sponsorship A[,B..]] [--token ADDR]
//! pqtlsn-sol feeds create-tally --rpc URL --feeds ID --program SOL --keypair FILE --topic ADDR --seat A,B,C
//!                               --k N --q N [--window-slots 9000] [--expiry-slots N] [--retain-slots N]
//!                               [--not-before UNIX] (--spki HEX[,HEX..] | --name-only)
//! pqtlsn-sol feeds attest       --rpc URL --feeds ID --program SOL --keypair FILE --tally ADDR --request ADDR
//! pqtlsn-sol feeds finalize-tally|close-tally --rpc URL --feeds ID --keypair FILE --tally ADDR
//! pqtlsn-sol feeds close-latest|close-topic   --rpc URL --feeds ID --keypair FILE (--latest ADDR | --topic ADDR)
//! pqtlsn-sol feeds show         --rpc URL --feeds ID (--topic|--latest|--sponsorship|--tally ADDR)
//! pqtlsn-sol feeds read         --rpc URL[,URL..] --feeds ID --topic A[,B..] --seat A[,B..] --k N
//!                               [--max-age-s 600] (--spki HEX[,HEX..] | --name-only [--min-key-age-s N])
//!                               [--median SCALE [--max-spread N]] [--distinct-seats]
//! pqtlsn-sol feeds keep         --rpc URL --feeds ID --program SOL --keypair FILE --topic ADDR --seat ADDR
//!                               --seat-tcp HOST:PORT --spki HEX [--sponsorship A[,B..]] [--token ADDR]
//!                               [--tally ADDR] [--seat-fee N] [--rounds N] [--gap-s N] [--deadline-slots N]
//!                               [--pqtlsn PATH] [--sol-client PATH] [--roots DER] [--engine E] [--group G] [--work DIR]
//! pqtlsn-sol feeds source-key   --seed-file F          (a source's 64-key tree: its root, and what to serve)
//! pqtlsn-sol feeds post-signed  --rpc URL --feeds ID --keypair FILE --key-topic ADDR --seat A[,B..]
//!                               --seed-file F --journal FILE --label TEXT --value V [--timestamp UNIX]
//! pqtlsn-sol feeds read-signed  --rpc URL[,URL..] --feeds ID --key-topic ADDR --seat A[,B..] --label TEXT --k N
//!                               (--spki HEX[,HEX..] | --name-only) [--max-age-s 600] [--value-max-age-s 600]
//! ```
//!
//! `read` takes its accounts through `pqtlsn-feeds-fetch` from every `--rpc` endpoint (one, or
//! several on distinct hosts that must agree, all of one cluster) and prints the agreed value (or the median) with its date.
//!
//! `keep` refreshes one seat's Latest of one topic, `--rounds` times: per round it creates a
//! request in mode A from the Topic account itself (its name, template digest and query, so the
//! reading matches the topic byte for byte), runs `pqtlsn prove` on it with the seat, `Record`s
//! the reading with the sponsorships (the bounty goes to the request's requester, this keypair),
//! settles and closes; with `--tally`, it also `Attest`s the reading there before the close. One JSON
//! line per round on standard output.

use crate::feeds::{FeedsIx, HostPda, Topic};
use crate::rpc::{Res, Rpc};
use crate::{dregg_mint, v1_transaction, Ix, LEGACY_MAX};
use pqtlsn_feeds_read::layout::{latest as la, sponsorship as sp, tally as ta, topic as tp};
use pqtlsn_feeds_read::{agree, median, Account, Pins};
use pqtlsn_sol_extract::{Query, Seg, TYPE_BOOL, TYPE_NUMBER, TYPE_RAW, TYPE_STRING};
use pqtlsn_sol_wire::account::request as rq;
use solana_address::Address;
use solana_compute_budget_interface::ComputeBudgetInstruction;
use solana_instruction::Instruction;
use solana_keypair::Keypair;
use solana_signer::Signer;
use solana_transaction::Transaction;
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant};

struct Args(HashMap<String, String>);

impl Args {
    fn parse(v: &[String]) -> Res<Self> {
        let mut m = HashMap::new();
        let mut i = 0;
        while i < v.len() {
            let k = v[i].strip_prefix("--").ok_or_else(|| format!("{}: options are --name value", v[i]))?;
            // A value may start with '/' (a pointer) but not with "--".
            let val = v.get(i + 1).filter(|x| !x.starts_with("--")).cloned();
            i += if val.is_some() { 2 } else { 1 };
            m.insert(k.to_string(), val.unwrap_or_default());
        }
        Ok(Self(m))
    }
    fn get(&self, k: &str) -> Res<&str> {
        self.0.get(k).map(String::as_str).ok_or(format!("missing --{k}"))
    }
    fn opt(&self, k: &str) -> Option<&str> {
        self.0.get(k).map(String::as_str)
    }
    fn has(&self, k: &str) -> bool {
        self.0.contains_key(k)
    }
    fn addr(&self, k: &str) -> Res<Address> {
        self.get(k)?.parse().map_err(|_| format!("--{k}: not a base58 address"))
    }
    fn addrs(&self, k: &str) -> Res<Vec<Address>> {
        match self.opt(k) {
            None | Some("") => Ok(Vec::new()),
            Some(s) => s.split(',').map(|x| x.trim().parse().map_err(|_| format!("--{k}: not a base58 address"))).collect(),
        }
    }
    fn num(&self, k: &str, default: u64) -> Res<u64> {
        self.0.get(k).map_or(Ok(default), |v| v.parse().map_err(|_| format!("--{k}: not a number")))
    }
    fn hex32s(&self, k: &str) -> Res<Vec<[u8; 32]>> {
        self.get(k)?.split(',').map(|s| unhex32(s.trim()).ok_or(format!("--{k}: not 32 bytes of hex"))).collect()
    }
}

fn unhex32(s: &str) -> Option<[u8; 32]> {
    let v: Option<Vec<u8>> = (0..s.len()).step_by(2).map(|i| s.get(i..i + 2).and_then(|h| u8::from_str_radix(h, 16).ok())).collect();
    v?.try_into().ok()
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn keypair(path: &str) -> Res<Keypair> {
    let text = std::fs::read_to_string(path).map_err(|e| format!("{path}: {e}"))?;
    let bytes: Vec<u8> = serde_json::from_str(&text).map_err(|e| format!("{path}: {e}"))?;
    let secret: [u8; 32] = bytes.get(..32).and_then(|s| s.try_into().ok()).ok_or(format!("{path}: not a keypair"))?;
    Ok(Keypair::new_from_array(secret))
}

/// A binary beside this one, else on `PATH`.
fn beside(name: &str) -> PathBuf {
    std::env::current_exe().ok().and_then(|e| e.parent().map(|d| d.join(name))).filter(|p| p.is_file()).unwrap_or_else(|| PathBuf::from(name))
}

struct Ctx {
    rpc: Rpc,
    f: FeedsIx,
    me: Keypair,
}

impl Ctx {
    fn new(a: &Args) -> Res<Self> {
        let base = if a.has("program") { a.addr("program")? } else { Address::new_from_array([0; 32]) };
        Ok(Self {
            rpc: Rpc::new(a.get("rpc")?.split(',').next().unwrap_or_default()),
            f: FeedsIx { program: a.addr("feeds")?, base },
            me: keypair(a.get("keypair")?)?,
        })
    }

    /// Send `ixs` (legacy if it fits, else v1); `(label, CU, bytes)`.
    fn send(&self, label: &str, ixs: &[Instruction]) -> Res<(String, u64, usize)> {
        let bh = self.rpc.latest_blockhash()?;
        let mut all = vec![ComputeBudgetInstruction::set_compute_unit_limit(400_000)];
        all.extend_from_slice(ixs);
        let legacy =
            wincode::serialize(&Transaction::new_signed_with_payer(&all, Some(&self.me.pubkey()), &[&self.me], bh)).map_err(|e| e.to_string())?;
        let bytes = if legacy.len() <= LEGACY_MAX {
            legacy
        } else {
            // `Hash` is `Copy` only under some features of its crate: ask for the blockhash again.
            wincode::serialize(&v1_transaction(ixs, &[&self.me], self.rpc.latest_blockhash()?).map_err(|e| format!("{label}: {e}"))?)
                .map_err(|e| e.to_string())?
        };
        let t = Instant::now();
        let cu = self.rpc.send(&bytes, "confirmed").map_err(|e| format!("{label}: {e}"))?;
        eprintln!("{label:<18} {cu:>8} CU {:>5} B {:>7.2} s", bytes.len(), t.elapsed().as_secs_f64());
        Ok((label.to_string(), cu, bytes.len()))
    }

    fn data(&self, a: &Address) -> Res<Vec<u8>> {
        match self.rpc.account(a)? {
            Some((owner, d)) if owner == self.f.program => Ok(d),
            Some(_) => Err(format!("{a} is not an account of the feeds program")),
            None => Err(format!("{a} does not exist")),
        }
    }

    fn topic(&self, a: &Address) -> Res<Topic> {
        Topic::from_account(&self.data(a)?).ok_or(format!("{a} is not a Topic"))
    }

    /// The request's seat and requester.
    fn request_parts(&self, req: &Address) -> Res<(Address, Address)> {
        let (_, d) = self.rpc.account(req)?.ok_or(format!("{req} does not exist"))?;
        let at = |o: usize| -> Res<Address> {
            d.get(o..o + 32).and_then(|s| <[u8; 32]>::try_from(s).ok()).map(Address::new_from_array).ok_or("not a request".into())
        };
        Ok((at(rq::SEAT)?, at(rq::REQUESTER)?))
    }
}

fn value_type(t: &str) -> Res<u8> {
    Ok(match t {
        "number" => TYPE_NUMBER,
        "string" => TYPE_STRING,
        "bool" => TYPE_BOOL,
        "raw" => TYPE_RAW,
        t => return Err(format!("--type {t}")),
    })
}

/// The encoded template `pqtlsn prove --url URL` sends, as `pqtlsn template` writes it.
fn template_of(a: &Args, url: &str) -> Res<Vec<u8>> {
    let pqtlsn = a.opt("pqtlsn").map_or_else(|| beside("pqtlsn"), PathBuf::from);
    let out = std::env::temp_dir().join(format!("pqtlsn-feeds-template-{}", std::process::id()));
    let st = Command::new(&pqtlsn).args(["template", "--url", url, "--out"]).arg(&out).output().map_err(|e| format!("{}: {e}", pqtlsn.display()))?;
    if !st.status.success() {
        return Err(format!("pqtlsn template: {}", String::from_utf8_lossy(&st.stderr)));
    }
    let t = std::fs::read(&out).map_err(|e| format!("{}: {e}", out.display()))?;
    let _ = std::fs::remove_file(&out);
    Ok(t)
}

/// The URL a topic's template asks for: `https://NAME` and the request line's target.
fn url_of(t: &Topic) -> Res<String> {
    let n = u32::from_be_bytes(t.template.get(..4).ok_or("template")?.try_into().map_err(|_| "template")?) as usize;
    let text = t.template.get(4..4 + n).ok_or("template")?;
    let line = text.split(|&b| b == b'\r').next().ok_or("template")?;
    let mut w = line.split(|&b| b == b' ');
    let (method, target) = (w.next().ok_or("template")?, w.next().ok_or("template")?);
    if method != b"GET" {
        return Err("the keeper reads GET topics only".into());
    }
    Ok(format!("https://{}{}", String::from_utf8_lossy(&t.name), String::from_utf8_lossy(target)))
}

fn create_topic(a: &Args) -> Res<()> {
    let c = Ctx::new(a)?;
    let url = a.get("url")?;
    let host = url.strip_prefix("https://").and_then(|r| r.split(['/', ':', '?']).next()).ok_or("--url https://HOST/PATH")?;
    let query = if a.has("key-topic") {
        if !url.ends_with("/.well-known/pqtlsn-key") {
            return Err("a key topic reads https://HOST/.well-known/pqtlsn-key".into());
        }
        Query::json(b"application/json", &[], TYPE_STRING, a.num("max-body", 4_096)? as u32, true)
    } else {
        let path: Vec<String> = a.get("pointer")?.split('/').skip(1).map(str::to_string).collect();
        let segs: Vec<Seg> = path.iter().map(|p| p.parse::<u32>().map_or(Seg::Key(p.as_bytes()), Seg::Index)).collect();
        Query::json(
            b"application/json",
            &segs,
            value_type(a.opt("type").unwrap_or("number"))?,
            a.num("max-body", 1 << 16)? as u32,
            !a.has("no-require-date"),
        )
    }
    .map_err(|e| format!("query: {e:?}"))?;
    let t = Topic {
        name: host.as_bytes().to_vec(),
        template: template_of(a, url)?,
        query_index: 0,
        query: query.encode(),
        max_skew_s: u32::try_from(a.num("max-skew-s", 600)?).map_err(|_| "--max-skew-s")?,
    };
    let topic = c.f.topic(&t);
    if c.rpc.account(&topic)?.is_some() {
        eprintln!("the topic exists");
    } else {
        c.send("create_topic", &[c.f.create_topic(c.me.pubkey(), &t)])?;
    }
    println!(
        "{}",
        serde_json::json!({"topic": topic.to_string(), "topic_id": hex(&c.f.topic_id(&t)), "url": url, "template_digest": hex(&t.template_digest())})
    );
    Ok(())
}

fn sponsor(a: &Args) -> Res<()> {
    let c = Ctx::new(a)?;
    let topic = a.addr("topic")?;
    let me = c.me.pubkey();
    let token = if a.has("token") { a.addr("token")? } else { crate::associated_token(&me, &dregg_mint()) };
    let id = a.num("id", 0)?;
    let seats = a.addrs("seat")?;
    c.send("sponsor", &[c.f.sponsor(me, topic, token, id, a.num("rate", 0)?, a.num("cap", 0)?, &seats, a.num("amount", 0)?)])?;
    println!("{}", serde_json::json!({"sponsorship": c.f.sponsorship(&topic, &me, id).to_string()}));
    Ok(())
}

fn funder_op(a: &Args, op: &str) -> Res<()> {
    let c = Ctx::new(a)?;
    let s = a.addr("sponsorship")?;
    let me = c.me.pubkey();
    let token = || if a.has("token") { a.addr("token") } else { Ok(crate::associated_token(&me, &dregg_mint())) };
    let ix = match op {
        "top-up" => c.f.top_up(me, s, token()?, a.num("amount", 0)?),
        "set-terms" => c.f.set_terms(me, s, a.num("rate", 0)?, a.num("cap", 0)?),
        "request-withdraw" => c.f.request_withdraw(me, s, a.num("amount", u64::MAX)?),
        "withdraw" => c.f.withdraw(me, s, token()?),
        _ => {
            let d = c.data(&s)?;
            let funder = Address::new_from_array(d[sp::FUNDER..sp::FUNDER + 32].try_into().map_err(|_| "sponsorship")?);
            let topic = Address::new_from_array(d[sp::TOPIC..sp::TOPIC + 32].try_into().map_err(|_| "sponsorship")?);
            c.f.close_sponsorship(me, funder, s, topic)
        }
    };
    c.send(op, &[ix])?;
    Ok(())
}

fn record(a: &Args) -> Res<()> {
    let c = Ctx::new(a)?;
    let req = a.addr("request")?;
    let (seat, requester) = c.request_parts(&req)?;
    let token = if a.has("token") { a.addr("token")? } else { crate::associated_token(&requester, &dregg_mint()) };
    c.send("record", &[c.f.record(c.me.pubkey(), a.addr("topic")?, req, seat, token, &a.addrs("sponsorship")?)])?;
    Ok(())
}

fn create_tally(a: &Args) -> Res<()> {
    let c = Ctx::new(a)?;
    let topic = a.addr("topic")?;
    let seats = a.addrs("seat")?;
    let (slot, now) = c.rpc.clock()?;
    let window = a.num("window-slots", pqtlsn_feeds_read::MIN_WINDOW_SLOTS)?;
    let keys = if a.has("name-only") { None } else { Some(a.hex32s("spki")?) };
    let not_before = if a.has("not-before") { a.num("not-before", 0)? as i64 } else { now };
    let k = u8::try_from(a.num("k", 1)?).map_err(|_| "--k")?;
    let q = u8::try_from(a.num("q", 1)?).map_err(|_| "--q")?;
    let terms = FeedsIx::tally_terms(
        not_before,
        window,
        slot + a.num("expiry-slots", window + 216_000)?,
        a.num("retain-slots", 216_000)?,
        k,
        q,
        &seats,
        keys.as_deref(),
    );
    let me = c.me.pubkey();
    c.send("create_tally", &[c.f.create_tally(me, topic, &terms)])?;
    println!("{}", serde_json::json!({"tally": c.f.tally(&me, &topic, &terms).to_string()}));
    Ok(())
}

fn attest(a: &Args) -> Res<()> {
    let c = Ctx::new(a)?;
    let tally = a.addr("tally")?;
    let d = c.data(&tally)?;
    let topic = Address::new_from_array(d[ta::TOPIC..ta::TOPIC + 32].try_into().map_err(|_| "tally")?);
    let req = a.addr("request")?;
    let (seat, _) = c.request_parts(&req)?;
    c.send("attest", &[c.f.attest(c.me.pubkey(), tally, topic, req, seat)])?;
    show_tally(&c.data(&tally)?);
    Ok(())
}

fn show_tally(d: &[u8]) {
    let state = ["OPEN", "PROPOSED", "CONTESTED", "FINAL", "VOID"].get(usize::from(d[ta::STATE])).copied().unwrap_or("?");
    let values: Vec<_> = (0..usize::from(d[ta::N_VALUES]))
        .map(|v| {
            let at = ta::VALUES + v * ta::VALUE_LEN;
            serde_json::json!({"value": String::from_utf8_lossy(&d[at + ta::V_VALUE..at + ta::V_VALUE + usize::from(d[at + ta::V_LEN])]), "seats": d[at + ta::V_SEATS].count_ones()})
        })
        .collect();
    let fin = pqtlsn_feeds_read::layout::tally::final_value(d).map(|(_, v)| String::from_utf8_lossy(v).into_owned());
    println!("{}", serde_json::json!({"state": state, "values": values, "final": fin}));
}

fn tally_op(a: &Args, op: &str) -> Res<()> {
    let c = Ctx::new(a)?;
    let tally = a.addr("tally")?;
    let d = c.data(&tally)?;
    let me = c.me.pubkey();
    let ix = if op == "finalize-tally" {
        c.f.finalize_tally(me, tally)
    } else {
        let creator = Address::new_from_array(d[ta::CREATOR..ta::CREATOR + 32].try_into().map_err(|_| "tally")?);
        let topic = Address::new_from_array(d[ta::TOPIC..ta::TOPIC + 32].try_into().map_err(|_| "tally")?);
        c.f.close_tally(me, creator, tally, topic)
    };
    c.send(op, &[ix])?;
    if op == "finalize-tally" {
        show_tally(&c.data(&tally)?);
    }
    Ok(())
}

fn close_op(a: &Args, op: &str) -> Res<()> {
    let c = Ctx::new(a)?;
    let me = c.me.pubkey();
    let ix = if op == "close-latest" {
        let l = a.addr("latest")?;
        let d = c.data(&l)?;
        let at = |o: usize| Address::new_from_array(d[o..o + 32].try_into().expect("32"));
        c.f.close_latest(me, at(la::PAYER), l, at(la::TOPIC))
    } else {
        let t = a.addr("topic")?;
        let d = c.data(&t)?;
        c.f.close_topic(me, Address::new_from_array(d[tp::PAYER..tp::PAYER + 32].try_into().map_err(|_| "topic")?), t)
    };
    c.send(op, &[ix])?;
    Ok(())
}

fn latest_json(d: &[u8]) -> serde_json::Value {
    let u = |o: usize| u64::from_le_bytes(d[o..o + 8].try_into().expect("8"));
    serde_json::json!({
        "seat": Address::new_from_array(d[la::SEAT..la::SEAT + 32].try_into().expect("32")).to_string(),
        "value": String::from_utf8_lossy(&d[la::VALUE..la::VALUE + usize::from(d[la::VALUE_LEN]).min(128)]),
        "date_unix": u(la::DATE), "record_unix": u(la::RECORD_UNIX) as i64, "count": u32::from_le_bytes(d[la::COUNT..la::COUNT + 4].try_into().expect("4")),
        "spki": hex(&d[la::SPKI..la::SPKI + 32]),
        "keeper": Address::new_from_array(d[la::KEEPER..la::KEEPER + 32].try_into().expect("32")).to_string(),
    })
}

fn show(a: &Args) -> Res<()> {
    let c = Ctx {
        rpc: Rpc::new(a.get("rpc")?.split(',').next().unwrap_or_default()),
        f: FeedsIx { program: a.addr("feeds")?, base: Address::new_from_array([0; 32]) },
        me: Keypair::new(),
    };
    if a.has("topic") {
        let d = c.data(&a.addr("topic")?)?;
        let t = Topic::from_account(&d).ok_or("not a Topic")?;
        let u32_at = |o: usize| u32::from_le_bytes(d[o..o + 4].try_into().expect("4"));
        println!(
            "{}",
            serde_json::json!({"url": url_of(&t).unwrap_or_default(), "max_skew_s": t.max_skew_s, "latests": u32_at(tp::LATEST_COUNT), "refs": u32_at(tp::REF_COUNT)})
        );
    } else if a.has("latest") {
        println!("{}", latest_json(&c.data(&a.addr("latest")?)?));
    } else if a.has("sponsorship") {
        let d = c.data(&a.addr("sponsorship")?)?;
        let u = |o: usize| u64::from_le_bytes(d[o..o + 8].try_into().expect("8"));
        let n = usize::from(d[sp::N_SEATS]);
        println!(
            "{}",
            serde_json::json!({"rate": u(sp::RATE), "cap": u(sp::CAP), "pending_terms_at": u(sp::PENDING_TERMS_AT) as i64,
                "pending_withdraw_at": u(sp::PENDING_WITHDRAW_AT) as i64,
                "seats": (0..n).map(|i| serde_json::json!({"seat": Address::new_from_array(d[sp::SEATS + 32 * i..sp::SEATS + 32 * i + 32].try_into().expect("32")).to_string(),
                    "last_paid": u(sp::LAST_PAID + 8 * i) as i64, "banked": u(sp::BANKED + 8 * i)})).collect::<Vec<_>>()})
        );
    } else {
        show_tally(&c.data(&a.addr("tally")?)?);
    }
    Ok(())
}

/// A reader: the Latests of `--topic` × `--seat` through the fetcher, then `agree` or `median`.
fn read(a: &Args) -> Res<()> {
    let endpoints: Vec<String> = a.get("rpc")?.split(',').map(|s| s.trim().to_string()).collect();
    let genesis = Rpc::new(&endpoints[0]).genesis_hash()?;
    let fetcher = pqtlsn_feeds_fetch::Fetcher::new(&endpoints, &genesis)?;
    let feeds = a.addr("feeds")?;
    let f = FeedsIx { program: feeds, base: Address::new_from_array([0; 32]) };
    let topics = a.addrs("topic")?;
    let seats = a.addrs("seat")?;
    let mut addrs = Vec::new();
    for t in &topics {
        for s in &seats {
            addrs.push(f.latest(t, s).to_bytes());
        }
    }
    let fetched = fetcher.accounts(&addrs)?;
    let accounts: Vec<Account> = fetched.iter().map(pqtlsn_feeds_fetch::Fetched::account).collect();
    let topics_b: Vec<[u8; 32]> = topics.iter().map(|t| t.to_bytes()).collect();
    let seats_b: Vec<[u8; 32]> = seats.iter().map(|s| s.to_bytes()).collect();
    let spkis = if a.has("name-only") { Vec::new() } else { a.hex32s("spki")? };
    let keys: Vec<([u8; 32], [u8; 32])> = topics_b.iter().flat_map(|t| spkis.iter().map(move |k| (*t, *k))).collect();
    let pins = Pins {
        feeds_program: feeds.to_bytes(),
        topics: &topics_b,
        seats: &seats_b,
        keys: &keys,
        name_only: a.has("name-only"),
        min_key_age_s: a.num("min-key-age-s", 0)?,
        refuse_concurrent_keys: a.has("name-only"),
        k: u8::try_from(a.num("k", 1)?).map_err(|_| "--k")?,
        max_age_s: a.num("max-age-s", 600)?,
        distinct_seats: a.has("distinct-seats"),
    };
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_err(|e| e.to_string())?.as_secs() as i64;
    let out = if a.has("median") {
        let scale = u8::try_from(a.num("median", 6)?).map_err(|_| "--median")?;
        let spread = if a.has("max-spread") { Some(u128::from(a.num("max-spread", 0)?)) } else { None };
        let m = median(&HostPda, &pins, &accounts, now, scale, spread).map_err(|r| format!("refused: {r:?}"))?;
        serde_json::json!({"median": m.value.to_string(), "scale": m.scale, "date_unix": m.date_unix, "count": m.count})
    } else {
        let g = agree(&HostPda, &pins, &accounts, now).map_err(|r| format!("refused: {r:?}"))?;
        serde_json::json!({"value": String::from_utf8_lossy(g.value), "kind": g.kind, "date_unix": g.date_unix, "count": g.count})
    };
    println!("{}", serde_json::json!({"read": out, "latests_found": fetched.len(), "endpoints": endpoints.len()}));
    Ok(())
}

/// `pqtlsn-sol` transaction lines (`label CU CU bytes B version secs s ...`) in `text`.
fn landed(text: &str) -> Vec<(String, u64, usize)> {
    text.lines()
        .filter_map(|l| {
            let t: Vec<&str> = l.split_whitespace().collect();
            (t.len() >= 5 && t[2] == "CU" && t[4] == "B").then(|| Some((t[0].to_string(), t[1].parse().ok()?, t[3].parse().ok()?))).flatten()
        })
        .collect()
}

fn run_logged(cmd: &mut Command, log: &Path) -> Res<(String, String)> {
    let out = cmd.output().map_err(|e| format!("{cmd:?}: {e}"))?;
    let (so, se) = (String::from_utf8_lossy(&out.stdout).into_owned(), String::from_utf8_lossy(&out.stderr).into_owned());
    std::fs::write(log, format!("{so}\n--- stderr ---\n{se}")).map_err(|e| format!("{}: {e}", log.display()))?;
    if !out.status.success() {
        return Err(format!("{cmd:?} failed ({}); log {}", out.status, log.display()));
    }
    Ok((so, se))
}

/// One refresh: a request from the topic's own terms, `pqtlsn prove`, `Record` with the
/// sponsorships, settle and close.
fn keep_one(a: &Args, c: &Ctx, t: &Topic, topic: &Address, work: &Path) -> Res<serde_json::Value> {
    let start = Instant::now();
    if t.query_index != 0 {
        return Err("the keeper refreshes topics of query index 0".into());
    }
    let url = url_of(t)?;
    let program = a.addr("program")?;
    let ix = Ix::new(program);
    let seat = a.addr("seat")?;
    let me = c.me.pubkey();
    let token = if a.has("token") { a.addr("token")? } else { crate::associated_token(&me, &dregg_mint()) };
    let spki = unhex32(a.get("spki")?).ok_or("--spki: the server key's SHA-256, 32 bytes of hex")?;
    let (slot, _) = c.rpc.clock()?;
    let terms = pqtlsn_sol_wire::ix::CreateRequest {
        nonce: slot,
        prover_fee: 0,
        seat_fee: a.num("seat-fee", 300_000_000)?,
        deadline_slot: slot + a.num("deadline-slots", 3_000)?,
        claim_window: 0,
        mode: rq::MODE_SELF,
        shape: rq::SHAPE_JOINT,
        disclosure: rq::DISCLOSE_FULL,
        prover_pay: rq::PAY_ON_ANSWER,
        check: 0,
        fact_policy: [0; rq::FACT_POLICY_LEN],
        prover: [0; 32],
        spki_sha256: spki,
        server_name: &t.name,
        template: t.template_digest(),
        template_bytes: &[],
        url: url.as_bytes(),
        query: &t.query,
    };
    let ixs = crate::with_builder_token(&c.rpc, me, &[ix.create_request(me, me, token, seat, &terms)])?;
    let mut txs = vec![c.send("create_request", &ixs)?];
    let req = ix.pdas.request(&me, slot);
    let dir = work.join(req.to_string());
    std::fs::create_dir_all(&dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    let rpc = a.get("rpc")?.split(',').next().unwrap_or_default();
    let sol_client = a.opt("sol-client").map_or_else(|| beside("pqtlsn-sol"), PathBuf::from);
    let pqtlsn = a.opt("pqtlsn").map_or_else(|| beside("pqtlsn"), PathBuf::from);
    let mut prove = Command::new(&pqtlsn);
    prove
        .arg("prove")
        .args(["--rpc", rpc.strip_prefix("http://").unwrap_or(rpc), "--confirmed", "--program", &program.to_string(), "--keypair", a.get("keypair")?])
        .arg("--sol-client")
        .arg(&sol_client)
        .args(["--request", &req.to_string(), "--url", &url, "--seat-tcp", a.get("seat-tcp")?, "--no-settle"])
        .args(["--engine", a.opt("engine").unwrap_or("authenticated")])
        .args(["--group", a.opt("group").unwrap_or("auto")])
        .arg("--work")
        .arg(dir.join("prove"));
    if let Some(r) = a.opt("roots") {
        prove.args(["--roots", r]);
    }
    let ts = Instant::now();
    let (so, se) = run_logged(&mut prove, &dir.join("prove.log"))?;
    let session_s = ts.elapsed().as_secs_f64();
    txs.extend(landed(&se));
    let answer: serde_json::Value = serde_json::from_str(so.trim()).map_err(|e| format!("pqtlsn prove output: {e}"))?;
    let state = answer["state"].as_str().unwrap_or("?").to_string();
    let before = c.rpc.account(&token)?.map_or(0, |(_, d)| crate::token::amount(&d));
    let mut recorded = serde_json::Value::Bool(false);
    if state == "FULFILLED" {
        match c.send("feeds_record", &[c.f.record(me, *topic, req, seat, token, &a.addrs("sponsorship")?)]) {
            Ok(l) => {
                txs.push(l);
                recorded = true.into();
            }
            Err(e) => recorded = format!("refused: {e}").into(),
        }
    }
    // With --tally, the reading is attested there too, before the request is closed.
    let mut attested = serde_json::Value::Null;
    if let (true, Some(tally)) = (state == "FULFILLED", a.opt("tally")) {
        let tally: Address = tally.parse().map_err(|_| "--tally: not a base58 address")?;
        attested = match c.send("feeds_attest", &[c.f.attest(me, tally, *topic, req, seat)]) {
            Ok(l) => {
                txs.push(l);
                let d = c.data(&tally)?;
                let st = ["OPEN", "PROPOSED", "CONTESTED", "FINAL", "VOID"].get(usize::from(d[ta::STATE])).copied().unwrap_or("?");
                st.into()
            }
            Err(e) => format!("refused: {e}").into(),
        };
    }
    let bounty = c.rpc.account(&token)?.map_or(0, |(_, d)| crate::token::amount(&d)).saturating_sub(before);
    let tok = token.to_string();
    let base = |cmd: &str| {
        let mut x = Command::new(&sol_client);
        x.args([
            cmd,
            "--rpc",
            rpc,
            "--program",
            &program.to_string(),
            "--keypair",
            a.get("keypair").unwrap_or_default(),
            "--request",
            &req.to_string(),
        ]);
        x
    };
    let mut settle = vec!["--prover-token", tok.as_str(), "--requester-token", tok.as_str()];
    if let Some(s) = a.opt("seat-token") {
        settle.extend(["--seat-token", s]);
    }
    for (cmd, extra) in [("settle", settle), ("close-buffer", vec![]), ("close-request", vec!["--token", tok.as_str()])] {
        let (so, _) = run_logged(base(cmd).args(&extra), &dir.join(format!("{cmd}.log")))?;
        txs.extend(landed(&so));
    }
    let latest = c.rpc.account(&c.f.latest(topic, &seat))?.map(|(_, d)| latest_json(&d));
    Ok(serde_json::json!({
        "request": req.to_string(), "state": state, "values": answer["values"], "date_unix": answer["date_unix"],
        "recorded": recorded, "attested": attested, "bounty": bounty, "latest": latest,
        "session_s": session_s, "total_s": start.elapsed().as_secs_f64(),
        "transactions": txs.len(), "cu": txs.iter().map(|t| t.1).sum::<u64>(),
        "txs": txs.iter().map(|t| serde_json::json!([t.0, t.1, t.2])).collect::<Vec<_>>(),
    }))
}

fn keep(a: &Args) -> Res<()> {
    let c = Ctx::new(a)?;
    let topic = a.addr("topic")?;
    let t = c.topic(&topic)?;
    let work = PathBuf::from(a.opt("work").unwrap_or("feeds-work"));
    let gap = Duration::from_secs(a.num("gap-s", 5)?.max(1));
    for round in 0..a.num("rounds", 1)? {
        if round > 0 {
            std::thread::sleep(gap);
        }
        let mut row = keep_one(a, &c, &t, &topic, &work).unwrap_or_else(|e| serde_json::json!({"error": e}));
        row["round"] = round.into();
        println!("{row}");
    }
    Ok(())
}

// ---------------------------------------------------------------------------------------------
// Idea K, the source's side.

/// Key `i` of a source's tree from its 32-byte secret: the secret seed
/// `Keccak("pqtlsn-feeds/k/sk" ‖ secret ‖ i)` and the public seed, the first 20 bytes of
/// `Keccak("pqtlsn-feeds/k/pk-seed" ‖ secret ‖ i)`. About a million Keccak calls.
fn source_jorts_key(secret: &[u8; 32], i: u8) -> pqtlsn_crypto::jorts::JortsKey {
    use pqtlsn_sol_wire::Keccak;
    let h = pqtlsn_crypto::keccak::Keccak256;
    let sk = h.hashv(&[b"pqtlsn-feeds/k/sk", secret, &[i]]);
    let pk: [u8; 20] = h.hashv(&[b"pqtlsn-feeds/k/pk-seed", secret, &[i]])[..20].try_into().expect("20");
    pqtlsn_crypto::jorts::JortsKey::generate(sk, pk)
}

fn read_secret(path: &str) -> Res<[u8; 32]> {
    let t = std::fs::read_to_string(path).map_err(|e| format!("{path}: {e}"))?;
    unhex32(t.trim()).ok_or(format!("{path}: 32 bytes of hex (openssl rand -hex 32)"))
}

/// The tree's 64 public keys, kept beside the secret (`<seed-file>.keys`, one hex key a line) so a
/// signature regenerates only its own key.
fn source_keys(seed_file: &str) -> Res<Vec<[u8; 40]>> {
    let path = format!("{seed_file}.keys");
    if let Ok(t) = std::fs::read_to_string(&path) {
        let keys: Vec<[u8; 40]> = t
            .lines()
            .map(|l| {
                (0..80)
                    .step_by(2)
                    .map(|i| l.get(i..i + 2).and_then(|h| u8::from_str_radix(h, 16).ok()))
                    .collect::<Option<Vec<u8>>>()
                    .and_then(|v| v.try_into().ok())
            })
            .collect::<Option<_>>()
            .ok_or(format!("{path}: malformed"))?;
        if keys.len() == pqtlsn_feeds_read::k::KEYS {
            return Ok(keys);
        }
    }
    let secret = read_secret(seed_file)?;
    let keys: Vec<[u8; 40]> = (0..pqtlsn_feeds_read::k::KEYS as u8).map(|i| source_jorts_key(&secret, i).public_key()).collect();
    let text: String = keys.iter().map(|k| format!("{}\n", hex(k))).collect();
    let tmp = format!("{path}.tmp");
    std::fs::write(&tmp, text).and_then(|()| std::fs::rename(&tmp, &path)).map_err(|e| format!("{path}: {e}"))?;
    Ok(keys)
}

/// A source's key tree: the root, each leaf's authentication path, and the 64 leaves.
type SourceTree = ([u8; 32], [[[u8; 32]; pqtlsn_feeds_read::k::DEPTH]; 64], Vec<[u8; 40]>);

fn source_tree(seed_file: &str) -> Res<SourceTree> {
    let keys = source_keys(seed_file)?;
    let arr: [[u8; 40]; 64] = keys.clone().try_into().map_err(|_| "64 keys")?;
    let (root, paths) = pqtlsn_feeds_read::k::tree(&pqtlsn_crypto::keccak::Keccak256, &arr);
    Ok((root, paths, keys))
}

/// `source-key --seed-file F`: the tree's root, and the document to serve at
/// `/.well-known/pqtlsn-key`.
fn source_key(a: &Args) -> Res<()> {
    let (root, _, _) = source_tree(a.get("seed-file")?)?;
    println!("{}", serde_json::json!({"root": hex(&root), "serve": format!("\"{}\"", hex(&root)), "content_type": "application/json"}));
    Ok(())
}

/// A label of at most 32 bytes of text, zero-padded.
fn label_of(t: &str) -> Res<[u8; 32]> {
    let mut l = [0u8; 32];
    l.get_mut(..t.len()).ok_or("--label: at most 32 bytes")?.copy_from_slice(t.as_bytes());
    Ok(l)
}

/// `post-signed`: the next leaf from the journal (written before the signature, so a crash never
/// signs twice with one leaf), the source's signature over `--value`, and `PostSigned` with the
/// Latests of `--seat` on `--key-topic`.
fn post_signed(a: &Args) -> Res<()> {
    let c = Ctx::new(a)?;
    let seed_file = a.get("seed-file")?;
    let journal = a.get("journal")?;
    let next: u32 = std::fs::read_to_string(journal).ok().map_or(Ok(0), |t| t.trim().parse().map_err(|_| format!("{journal}: not a counter")))?;
    let total = (pqtlsn_feeds_read::k::KEYS * pqtlsn_sol_wire::jorts::LEAVES) as u32;
    if next >= total {
        return Err("every leaf of this tree is used: make a new seed, publish its root".into());
    }
    let tmp = format!("{journal}.tmp");
    std::fs::write(&tmp, (next + 1).to_string()).and_then(|()| std::fs::rename(&tmp, journal)).map_err(|e| format!("{journal}: {e}"))?;
    let (key_index, leaf) = ((next / pqtlsn_sol_wire::jorts::LEAVES as u32) as u8, next % pqtlsn_sol_wire::jorts::LEAVES as u32);
    let (root, paths, keys) = source_tree(seed_file)?;
    let key = source_jorts_key(&read_secret(seed_file)?, key_index);
    if key.public_key() != keys[usize::from(key_index)] {
        return Err(format!("{seed_file}.keys does not match the seed"));
    }
    let key_topic = a.addr("key-topic")?;
    let label = label_of(a.get("label")?)?;
    let value = a.get("value")?.as_bytes();
    let timestamp = match a.opt("timestamp") {
        Some(t) => t.parse().map_err(|_| "--timestamp: unix seconds")?,
        None => std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_err(|e| e.to_string())?.as_secs() as i64,
    };
    let genesis = c.rpc.genesis_hash()?;
    let msg = pqtlsn_feeds_read::k::message(
        &pqtlsn_crypto::keccak::Keccak256,
        &genesis,
        c.f.program.as_array(),
        key_topic.as_array(),
        &label,
        timestamp,
        value,
    );
    let salt: [u8; 20] = {
        use pqtlsn_sol_wire::Keccak;
        pqtlsn_crypto::keccak::Keccak256.hashv(&[b"pqtlsn-feeds/k/salt", &msg, &next.to_le_bytes()])[..20].try_into().expect("20")
    };
    let sig = key.sign(leaf, &msg, &salt).ok_or("no signature under this leaf (grinding bound)")?;
    let latests: Vec<Address> = a.addrs("seat")?.iter().map(|s| c.f.latest(&key_topic, s)).collect();
    let ix = c.f.post_signed(
        c.me.pubkey(),
        key_topic,
        &root,
        &label,
        timestamp,
        value,
        key_index,
        &keys[usize::from(key_index)],
        &paths[usize::from(key_index)],
        &sig,
        &latests,
    );
    c.send("post_signed", &[ix])?;
    println!(
        "{}",
        serde_json::json!({"signed": c.f.signed(&key_topic, &label).to_string(), "key_index": key_index, "leaf": leaf, "timestamp": timestamp})
    );
    Ok(())
}

/// `read-signed`: the reader's `signed` over the key topic's Latests of `--seat` and the
/// SignedValue of `--label`, through the fetcher.
fn read_signed(a: &Args) -> Res<()> {
    let endpoints: Vec<String> = a.get("rpc")?.split(',').map(|s| s.trim().to_string()).collect();
    let fetcher = pqtlsn_feeds_fetch::Fetcher::new(&endpoints, &Rpc::new(&endpoints[0]).genesis_hash()?)?;
    let feeds = a.addr("feeds")?;
    let f = FeedsIx { program: feeds, base: Address::new_from_array([0; 32]) };
    let kt = a.addr("key-topic")?;
    let seats = a.addrs("seat")?;
    let fetched = fetcher.accounts(&seats.iter().map(|s| f.latest(&kt, s).to_bytes()).collect::<Vec<_>>())?;
    let latests: Vec<Account> = fetched.iter().map(pqtlsn_feeds_fetch::Fetched::account).collect();
    let sv = fetcher.account(&f.signed(&kt, &label_of(a.get("label")?)?).to_bytes())?.ok_or("no such signed value")?;
    let seats_b: Vec<[u8; 32]> = seats.iter().map(|s| s.to_bytes()).collect();
    let spkis = if a.has("name-only") { Vec::new() } else { a.hex32s("spki")? };
    let keys: Vec<([u8; 32], [u8; 32])> = spkis.iter().map(|k| (kt.to_bytes(), *k)).collect();
    let topics = [kt.to_bytes()];
    let pins = Pins {
        feeds_program: feeds.to_bytes(),
        topics: &topics,
        seats: &seats_b,
        keys: &keys,
        name_only: a.has("name-only"),
        min_key_age_s: a.num("min-key-age-s", 0)?,
        refuse_concurrent_keys: a.has("name-only"),
        k: u8::try_from(a.num("k", 1)?).map_err(|_| "--k")?,
        max_age_s: a.num("max-age-s", 600)?,
        distinct_seats: false,
    };
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_err(|e| e.to_string())?.as_secs() as i64;
    let v = pqtlsn_feeds_read::signed(&HostPda, &pins, &kt.to_bytes(), &latests, &sv.account(), now, a.num("value-max-age-s", 600)?)
        .map_err(|r| format!("refused: {r:?}"))?;
    println!("{}", serde_json::json!({"value": String::from_utf8_lossy(v.value), "timestamp": v.timestamp, "root": hex(&v.root)}));
    Ok(())
}

/// `pqtlsn-sol feeds <command> ...`.
pub fn cli(v: &[String]) -> Res<()> {
    let a = Args::parse(v.get(1..).unwrap_or(&[]))?;
    match v.first().map(String::as_str) {
        Some("create-topic") => create_topic(&a),
        Some("sponsor") => sponsor(&a),
        Some(op @ ("top-up" | "set-terms" | "request-withdraw" | "withdraw" | "close-sponsorship")) => funder_op(&a, op),
        Some("record") => record(&a),
        Some("create-tally") => create_tally(&a),
        Some("attest") => attest(&a),
        Some(op @ ("finalize-tally" | "close-tally")) => tally_op(&a, op),
        Some(op @ ("close-latest" | "close-topic")) => close_op(&a, op),
        Some("show") => show(&a),
        Some("read") => read(&a),
        Some("keep") => keep(&a),
        Some("source-key") => source_key(&a),
        Some("post-signed") => post_signed(&a),
        Some("read-signed") => read_signed(&a),
        _ => Err("usage: pqtlsn-sol feeds create-topic|sponsor|top-up|set-terms|request-withdraw|withdraw|close-sponsorship|record|create-tally|attest|finalize-tally|close-tally|close-latest|close-topic|show|read|keep|source-key|post-signed|read-signed (sol/client/src/feeds_cli.rs)".into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_topics_url_is_its_name_and_request_target() {
        let text = b"GET /v1/price?symbol=DREGG HTTP/1.1\r\nHost: api.example.com\r\n\r\n";
        let t = Topic {
            name: b"api.example.com".to_vec(),
            template: [&(text.len() as u32).to_be_bytes()[..], text, &[0; 4]].concat(),
            query_index: 0,
            query: [0; rq::QUERY_SIZE],
            max_skew_s: 600,
        };
        assert_eq!(url_of(&t).unwrap(), "https://api.example.com/v1/price?symbol=DREGG");
        let pinned = b"POST /x HTTP/1.1\r\n\r\n";
        assert!(url_of(&Topic { template: [&(pinned.len() as u32).to_be_bytes()[..], pinned, &[0; 4]].concat(), ..t }).is_err());
    }
}
