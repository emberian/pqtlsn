//! `pqtlsn-sol`: submit sol-pqtlsn transactions to a validator.
//!
//! A prover's session directory holds `statement.bin` (522 B), `resp_records.bin` (the response
//! records as sent on the wire, `header || ciphertext || tag` each) and `pad.bin` (the pad on the
//! released secret and its salt, 32 + 32 B). A seat's release file is
//! `seat u8 || share (32) || Jorts Everyday80 signature (868)`, the signature over the request's
//! stored commitment (`pqtlsn_sol_wire::release::SeatRelease`); the seat posts it itself.
//!
//! ```text
//! pqtlsn-sol create-seat-set --rpc URL --program ID --keypair FILE --set-id N --threshold T --seats OWNER:PKHEX,..
//!                            [--expiry-slots N] [--genesis HEX]
//! pqtlsn-sol create-request  --rpc URL --program ID --keypair FILE --token ADDR --seat-set ADDR --name HOST --spki HEX
//!                            --url URL --pointer /a/b (--template-file FILE | --self --template HEX)
//!                            [--self] [--nonce N] [--prover-fee N] [--seat-fee N] [--bond N] [--deadline-slots N]
//!                            [--claim-window N] [--type number|string|bool|raw] [--content-type T] [--max-body N]
//!                            [--require-date]
//!                            (`--self`: the keypair is its own prover, so no claim, bond or claim window;
//!                            `--template-file`: the encoded template, `pqtlsn_tls::request::encode_template`)
//! pqtlsn-sol claim           --rpc URL --program ID --keypair FILE --request ADDR --token ADDR
//! pqtlsn-sol commit          --rpc URL --program ID --keypair FILE --request ADDR --session DIR [--finalized]
//! pqtlsn-sol release         --rpc URL --program ID --keypair FILE --request ADDR --file FILE [--legacy]
//! pqtlsn-sol open            --rpc URL --program ID --keypair FILE --request ADDR --session DIR [--wait-s N] [--legacy]
//! pqtlsn-sol settle          --rpc URL --program ID --keypair FILE --request ADDR --prover-token ADDR
//!                            --requester-token ADDR
//! pqtlsn-sol close-request   --rpc URL --program ID --keypair FILE --request ADDR --token ADDR
//!                            (the requester; the rent goes back to whoever paid it, as the request records)
//! pqtlsn-sol close-seat-set  --rpc URL --program ID --keypair FILE --seat-set ADDR --token ADDR   (its creator)
//! pqtlsn-sol close-key-log   --rpc URL --program ID --keypair FILE --seat-set ADDR --seat K --epoch E   (the seat's owner)
//! pqtlsn-sol cancel-slash    --rpc URL --program ID --keypair FILE --seat-set ADDR   (the challenger)
//! pqtlsn-sol rotate          --rpc URL --program ID --keypair FILE --seat-set ADDR --seat K --epoch E
//!                            --new-pk HEX --expiry SLOT --sig HEX          (from `pqtlsn jorts-rotate`)
//! pqtlsn-sol show            --rpc URL --request ADDR
//! pqtlsn-sol local-accounts  --out DIR --owner PUBKEY          (account files for solana-test-validator)
//! pqtlsn-sol consumer-init   --rpc URL --program ID --keypair FILE --consumer PROG --name HOST --spki HEX
//!                            --template-file FILE --seat-set ADDR --min-threshold T [--prover-fee N] [--seat-fee N]
//!                            [--bond N] [--deadline-slots N] [--claim-window N] --url URL --pointer /a/b [--type ..]
//!                            [--max-age-s N] [--require-date]
//! pqtlsn-sol consumer-ask    --rpc URL --program ID --keypair FILE --consumer PROG --nonce N --seat-set ADDR
//!                            --token ADDR
//! pqtlsn-sol consumer-use    --rpc URL --program ID --keypair FILE --consumer PROG --nonce N
//! pqtlsn-sol consumer-close  --rpc URL --program ID --keypair FILE --consumer PROG --nonce N --token ADDR
//!                            (its admin, once the request settled and the answer is used)
//! pqtlsn-sol demo            --rpc URL --program ID --keypair FILE --token ADDR [--size N]
//! ```
//!
//! `open` and `release` send v1 transactions (SIMD-0385, up to 4,096 B) when the cluster has the
//! `enable_tx_v1` feature active (Agave 4.5 and later), legacy ones otherwise or with `--legacy`.
//!
//! Fees are in DREGG base units (6 decimals), absolute amounts each request sets: a prover fee paid
//! to the prover when the server's answer was opened, and a seat fee paid to every seat whose
//! release is correct and lands in the release window. The defaults (prover fee 2,000 DREGG, seat
//! fee 300 DREGG, bond the seat fees of the whole set) make a 2-of-3 pool request about $2 at
//! DREGG $0.0007 (2026-12-09), and cover every role's SOL many times over. Nothing goes to a
//! treasury or to the program's builders. Every account's rent goes back to whoever paid it when
//! the account is closed.
//!
//! Every command prints the compute units and bytes of each transaction it lands, and the wall
//! time from send to the commitment level it waited for.

use pqtlsn_crypto::{jorts::JortsKey, keccak::Keccak256};
use pqtlsn_sol_client::rpc::{Res, Rpc};
use pqtlsn_sol_client::{
    canned, dregg_mint, stream_tx_groups, stream_txs_from, token, token_2022, v1_transaction, Ix, LEGACY_MAX, STREAM_DATA, STREAM_DATA_V1,
};
use pqtlsn_sol_extract::{Query, Seg, TYPE_BOOL, TYPE_NUMBER, TYPE_RAW, TYPE_STRING};
use pqtlsn_sol_program::open::OpenState;
use pqtlsn_sol_program::tail;
use pqtlsn_sol_wire::account::request as rq;
use pqtlsn_sol_wire::records::{commitment, split, RESPONSE_DOMAIN};
use pqtlsn_sol_wire::release::SeatRelease;
use pqtlsn_sol_wire::{digest, statement::Statement};
use solana_address::Address;
use solana_compute_budget_interface::ComputeBudgetInstruction;
use solana_instruction::Instruction;
use solana_keypair::Keypair;
use solana_signer::Signer;
use solana_transaction::Transaction;
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

struct Args(HashMap<String, String>);

impl Args {
    /// `--key value` and `--flag` pairs; anything else (a stray word, a short option) is refused
    /// rather than ignored, so a mistyped option never falls back to a default silently.
    fn parse(v: &[String]) -> Res<Self> {
        let mut m = HashMap::new();
        let mut i = 0;
        while i < v.len() {
            let k = v[i].strip_prefix("--").ok_or_else(|| format!("{}: options are --name value", v[i]))?;
            let val = v.get(i + 1).filter(|x| !x.starts_with("--")).cloned();
            i += if val.is_some() { 2 } else { 1 };
            m.insert(k.to_string(), val.unwrap_or_default());
        }
        Ok(Self(m))
    }
    fn get(&self, k: &str) -> Res<&str> {
        self.0.get(k).map(String::as_str).ok_or(format!("missing --{k}"))
    }
    fn addr(&self, k: &str) -> Res<Address> {
        self.get(k)?.parse().map_err(|_| format!("--{k}: not a base58 address"))
    }
    fn has(&self, k: &str) -> bool {
        self.0.contains_key(k)
    }
    fn num(&self, k: &str, default: u64) -> Res<u64> {
        self.0.get(k).map_or(Ok(default), |v| v.parse().map_err(|_| format!("--{k}: not a number")))
    }
    fn hex32(&self, k: &str) -> Res<[u8; 32]> {
        unhex(self.get(k)?).and_then(|v| v.try_into().ok()).ok_or(format!("--{k}: not 32 bytes of hex"))
    }
}

fn unhex(s: &str) -> Option<Vec<u8>> {
    (0..s.len()).step_by(2).map(|i| s.get(i..i + 2).and_then(|h| u8::from_str_radix(h, 16).ok())).collect()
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

struct Ctx {
    rpc: Rpc,
    ix: Ix,
    payer: Keypair,
    /// Stream and release in v1 transactions (4,096 B): when the cluster has `enable_tx_v1`
    /// active, unless `--legacy`.
    v1: bool,
}

impl Ctx {
    fn new(a: &Args) -> Res<Self> {
        let rpc = Rpc::new(a.get("rpc")?);
        let v1 = !a.has("legacy") && rpc.tx_v1()?;
        Ok(Self { rpc, ix: Ix::new(a.addr("program")?), payer: keypair(a.get("keypair")?)?, v1 })
    }

    /// Sign with the payer as a legacy transaction, send, wait; prints and returns
    /// `(compute units, bytes)`.
    fn send(&self, label: &str, ixs: &[Instruction], commitment: &str) -> Res<(u64, usize)> {
        let mut all = vec![ComputeBudgetInstruction::set_compute_unit_limit(1_400_000)];
        all.extend_from_slice(ixs);
        let tx = Transaction::new_signed_with_payer(&all, Some(&self.payer.pubkey()), &[&self.payer], self.rpc.latest_blockhash()?);
        let bytes = wincode::serialize(&tx).map_err(|e| e.to_string())?;
        if bytes.len() > LEGACY_MAX {
            return Err(format!("{label}: {} B exceeds {LEGACY_MAX} B", bytes.len()));
        }
        self.submit(label, &bytes, commitment)
    }

    /// [`Ctx::send`] as a v1 transaction when the cluster takes them ([`Ctx::v1`]).
    fn send_large(&self, label: &str, ixs: &[Instruction], commitment: &str) -> Res<(u64, usize)> {
        if !self.v1 {
            return self.send(label, ixs, commitment);
        }
        let tx = v1_transaction(ixs, &[&self.payer], self.rpc.latest_blockhash()?).map_err(|e| format!("{label}: {e}"))?;
        let bytes = wincode::serialize(&tx).map_err(|e| e.to_string())?;
        self.submit(label, &bytes, commitment)
    }

    fn submit(&self, label: &str, bytes: &[u8], commitment: &str) -> Res<(u64, usize)> {
        let t = Instant::now();
        let cu = self.rpc.send(bytes, commitment).map_err(|e| format!("{label}: {e}"))?;
        println!("{label:<16} {cu:>8} CU {:>5} B {:>7.2} s to {commitment}", bytes.len(), t.elapsed().as_secs_f64());
        Ok((cu, bytes.len()))
    }
}

fn read(dir: &Path, name: &str) -> Res<Vec<u8>> {
    std::fs::read(dir.join(name)).map_err(|e| format!("{}: {e}", dir.join(name).display()))
}

/// The concatenated wire records of `resp_records.bin`, one by one.
fn records(buf: &[u8]) -> Res<Vec<Vec<u8>>> {
    let mut out = Vec::new();
    let mut at = 0;
    while at < buf.len() {
        let len = 5 + usize::from(u16::from_be_bytes([*buf.get(at + 3).ok_or("record header")?, *buf.get(at + 4).ok_or("record header")?]));
        let r = buf.get(at..at + len).ok_or("record cut short")?;
        split(r).ok_or("malformed record")?;
        out.push(r.to_vec());
        at += len;
    }
    Ok(out)
}

fn commit(a: &Args) -> Res<()> {
    let c = Ctx::new(a)?;
    let dir = PathBuf::from(a.get("session")?);
    let st: [u8; pqtlsn_sol_wire::statement::STATEMENT_LEN] =
        read(&dir, "statement.bin")?.try_into().map_err(|_| format!("statement.bin is not {} bytes", pqtlsn_sol_wire::statement::STATEMENT_LEN))?;
    let s = Statement::from_bytes(&st).map_err(|e| format!("statement.bin: {e:?}"))?;
    let recs = records(&read(&dir, "resp_records.bin")?)?;
    let r = commitment(&Keccak256, RESPONSE_DOMAIN, &s.sid, recs.iter().map(Vec::as_slice)).map_err(|e| format!("{e:?}"))?;
    let req = a.addr("request")?;
    let set = seat_set_of(&c, &req)?;
    let pad_salt = read(&dir, "pad.bin")?;
    if pad_salt.len() != 64 {
        return Err("pad.bin is the pad (32) and its salt (32)".into());
    }
    let (pad, salt): ([u8; 32], [u8; 32]) = (pad_salt[..32].try_into().unwrap(), pad_salt[32..].try_into().unwrap());
    let level = if a.has("finalized") { "finalized" } else { "confirmed" };
    c.send("commit", &[c.ix.commit(c.payer.pubkey(), req, set, &st, &r, recs.len() as u32, &pad, &salt)], level)?;
    Ok(())
}

fn seat_set_of(c: &Ctx, req: &Address) -> Res<Address> {
    let (_, d) = c.rpc.account(req)?.ok_or("no such request")?;
    Ok(Address::new_from_array(d[rq::SEAT_SET..rq::SEAT_SET + 32].try_into().unwrap()))
}

/// A seat posts its release (written by the seat daemon's release command).
fn release(a: &Args) -> Res<()> {
    let c = Ctx::new(a)?;
    let f = std::fs::read(a.get("file")?).map_err(|e| format!("--file: {e}"))?;
    if f.len() != 1 + 32 + 868 {
        return Err("a release file is seat u8 || share (32) || signature (868)".into());
    }
    let share: [u8; 32] = f[1..33].try_into().unwrap();
    let sig: [u8; 868] = f[33..].try_into().unwrap();
    let req = a.addr("request")?;
    let set = seat_set_of(&c, &req)?;
    c.send_large("release", &[c.ix.release(c.payer.pubkey(), req, set, f[0], &share, &sig)], "confirmed")?;
    Ok(())
}

/// Stream `recs` from wherever the request's stream stands (anyone may have streamed some).
fn open_with(c: &Ctx, req: Address, recs: &[Vec<u8>]) -> Res<(usize, u64, usize)> {
    let (mut n, mut cu, mut max_b) = (0, 0, 0);
    let (_, d) = c.rpc.account(&req)?.ok_or("no such request")?;
    let pos = OpenState::read(d.get(tail::OPEN..).ok_or("not a request account")?).ok_or("not a request account")?.position();
    let groups = if c.v1 {
        stream_tx_groups(recs, STREAM_DATA_V1, pos)
    } else {
        stream_txs_from(recs, STREAM_DATA, pos).into_iter().map(|t| vec![t]).collect()
    };
    for group in groups {
        let ixs: Vec<Instruction> = group.iter().map(|tx| c.ix.stream(c.payer.pubkey(), req, tx)).collect();
        let (u, bytes) = c.send_large("stream", &ixs, "confirmed")?;
        n += 1;
        cu += u;
        max_b = max_b.max(bytes);
    }
    Ok((n, cu, max_b))
}

/// Wait (up to `--wait-s`, default 120) for the request to be released, then stream it.
fn open(a: &Args) -> Res<()> {
    let c = Ctx::new(a)?;
    let dir = PathBuf::from(a.get("session")?);
    let recs = records(&read(&dir, "resp_records.bin")?)?;
    let req = a.addr("request")?;
    let t = Instant::now();
    let wait = Duration::from_secs(a.num("wait-s", 120)?);
    loop {
        let (_, d) = c.rpc.account(&req)?.ok_or("no such request")?;
        match d[rq::STATE] {
            rq::RELEASED => break,
            rq::COMMITTED if t.elapsed() < wait => {
                // A wrong share among the lowest t: name t that open the committed secret.
                let released = u32::from_le_bytes(d[rq::RELEASED_SEATS..rq::RELEASED_SEATS + 4].try_into().unwrap());
                if released.count_ones() >= u32::from(d[rq::THRESHOLD]) {
                    if let Some(seats) = pqtlsn_sol_client::reconstructing_subset(&d) {
                        c.send("reconstruct", &[c.ix.reconstruct(c.payer.pubkey(), req, seats)], "confirmed")?;
                        continue;
                    }
                }
                std::thread::sleep(Duration::from_millis(400));
            }
            s => return Err(format!("request is {} , not released", state_name(s))),
        }
    }
    println!("released after {:.2} s of waiting", t.elapsed().as_secs_f64());
    let (n, cu, _) = open_with(&c, req, &recs)?;
    println!("opened in {n} stream transactions, {cu} CU, {:.2} s", t.elapsed().as_secs_f64());
    show_request(&c.rpc, &req)
}

fn state_name(s: u8) -> &'static str {
    ["OPEN", "CLAIMED", "COMMITTED", "RELEASED", "FULFILLED", "UNANSWERED", "NO_ANSWER", "EXPIRED"].get(usize::from(s)).copied().unwrap_or("?")
}

fn show_request(rpc: &Rpc, req: &Address) -> Res<()> {
    let (_, d) = rpc.account(req)?.ok_or("no such request")?;
    let st = d[rq::STATE];
    let released = u32::from_le_bytes(d[rq::RELEASED_SEATS..rq::RELEASED_SEATS + 4].try_into().unwrap());
    println!("request {req}: {} (seats released {released:#b})", state_name(st));
    let code = u32::from_le_bytes(d[rq::RESULT_CODE..rq::RESULT_CODE + 4].try_into().unwrap());
    if let Some(ans) = pqtlsn_sol_wire::account::answer(&d) {
        println!("  value {:?}  date {}  slot {}", String::from_utf8_lossy(ans.value), ans.date_unix, ans.slot);
    } else if st >= rq::UNANSWERED {
        println!("  result code {code:#x}");
    }
    Ok(())
}

fn create_seat_set(a: &Args) -> Res<()> {
    let c = Ctx::new(a)?;
    let genesis = if a.has("genesis") { a.hex32("genesis")? } else { c.rpc.genesis_hash()? };
    let (slot, _) = c.rpc.clock()?;
    let expiry = slot + a.num("expiry-slots", 10_000_000)?;
    let mut seats = Vec::new();
    for s in a.get("seats")?.split(',') {
        let (owner, pk) = s.split_once(':').ok_or("--seats OWNER:PKHEX,..")?;
        let pk: [u8; 40] = unhex(pk).and_then(|v| v.try_into().ok()).ok_or("a Jorts public key is 40 bytes of hex")?;
        seats.push((owner.parse().map_err(|_| "seat owner: not an address")?, pk, expiry));
    }
    let id = a.num("set-id", 1)?;
    let t = u8::try_from(a.num("threshold", 0)?).ok().filter(|t| *t > 0).ok_or("--threshold: the seats a release needs, 1 or more")?;
    c.send("create_seat_set", &[c.ix.create_seat_set(c.payer.pubkey(), id, &genesis, t, &seats)], "confirmed")?;
    println!("seat set {} ({} seats, threshold {t}, genesis {})", c.ix.pdas.seat_set(&c.payer.pubkey(), id), seats.len(), hex(&genesis));
    Ok(())
}

/// The query of `--pointer`, `--type`, `--content-type`, `--max-body`, `--require-date`.
fn query_of(a: &Args) -> Res<Query> {
    let path: Vec<String> = a.get("pointer")?.split('/').skip(1).map(str::to_string).collect();
    let segs: Vec<Seg> = path.iter().map(|p| p.parse::<u32>().map_or(Seg::Key(p.as_bytes()), Seg::Index)).collect();
    let ty = match a.0.get("type").map_or("number", String::as_str) {
        "number" => TYPE_NUMBER,
        "string" => TYPE_STRING,
        "bool" => TYPE_BOOL,
        "raw" => TYPE_RAW,
        t => return Err(format!("--type {t}")),
    };
    let ct = a.0.get("content-type").map_or("application/json", String::as_str);
    Query::json(ct.as_bytes(), &segs, ty, a.num("max-body", 1 << 16)? as u32, a.has("require-date")).map_err(|e| format!("query: {e:?}"))
}

/// The example consumer (`sol/consumer`) at program `--consumer`: its account, `["consumer"]`.
fn consumer_account(a: &Args) -> Res<(Address, Address)> {
    let prog = a.addr("consumer")?;
    Ok((prog, Address::find_program_address(&[pqtlsn_sol_consumer::layout::SEED], &prog).0))
}

/// `consumer-init`, by the consumer program's upgrade authority (the keypair): every term of the
/// requests it will ask, the seat set and least threshold it trusts, and the keypair as admin.
fn consumer_init(a: &Args) -> Res<()> {
    let c = Ctx::new(a)?;
    let (prog, consumer) = consumer_account(a)?;
    let url = a.get("url")?;
    let name = a.get("name")?.as_bytes();
    let tpl = std::fs::read(a.get("template-file")?).map_err(|e| format!("--template-file: {e}"))?;
    let n = seat_count(&c, &a.addr("seat-set")?)?;
    let mut d = vec![0u8];
    d.extend(c.ix.pdas.program.as_ref());
    d.extend((a.num("max-age-s", 600)? as u32).to_le_bytes());
    d.push(u8::try_from(a.num("min-threshold", 1)?).map_err(|_| "--min-threshold")?);
    d.extend(c.payer.pubkey().as_ref());
    let (prover_fee, seat_fee) = (a.num("prover-fee", PROVER_FEE)?, a.num("seat-fee", SEAT_FEE)?);
    for v in [prover_fee, seat_fee, a.num("bond", seat_fee * n)?, a.num("deadline-slots", DEADLINE_SLOTS)?, a.num("claim-window", CLAIM_WINDOW)?] {
        d.extend(v.to_le_bytes());
    }
    d.extend(a.addr("seat-set")?.as_ref());
    d.extend(a.hex32("spki")?);
    d.push(u8::try_from(name.len()).map_err(|_| "--name: at most 255 bytes")?);
    d.extend(name);
    d.extend(u16::try_from(tpl.len()).map_err(|_| "--template-file: too long")?.to_le_bytes());
    d.extend(&tpl);
    d.extend((url.len() as u16).to_le_bytes());
    d.extend(url.as_bytes());
    d.extend(query_of(a)?.encode());
    let accounts = vec![
        solana_instruction::AccountMeta::new(c.payer.pubkey(), true),
        solana_instruction::AccountMeta::new(consumer, false),
        solana_instruction::AccountMeta::new_readonly(pqtlsn_sol_client::SYSTEM, false),
        solana_instruction::AccountMeta::new_readonly(pqtlsn_sol_client::program_data(&prog), false),
    ];
    c.send("consumer_init", &[Instruction { program_id: prog, accounts, data: d }], "confirmed")?;
    println!("consumer {consumer}");
    Ok(())
}

/// `consumer-ask`, by its admin: the consumer creates request `(consumer, --nonce)` by CPI, paying
/// the fee from `--token` (a DREGG account the consumer account owns).
fn consumer_ask(a: &Args) -> Res<()> {
    use solana_instruction::AccountMeta as M;
    let c = Ctx::new(a)?;
    let (prog, consumer) = consumer_account(a)?;
    let nonce = a.num("nonce", 0)?;
    let req = c.ix.pdas.request(&consumer, nonce);
    let accounts = vec![
        M::new(c.payer.pubkey(), true),
        M::new_readonly(consumer, false),
        M::new(req, false),
        M::new(c.ix.pdas.escrow(&req), false),
        M::new(a.addr("seat-set")?, false),
        M::new(a.addr("token")?, false),
        M::new_readonly(dregg_mint(), false),
        M::new_readonly(token_2022(), false),
        M::new_readonly(pqtlsn_sol_client::SYSTEM, false),
        M::new_readonly(c.ix.pdas.program, false),
    ];
    c.send("consumer_ask", &[Instruction { program_id: prog, accounts, data: [vec![1u8], nonce.to_le_bytes().to_vec()].concat() }], "confirmed")?;
    println!("request {req}");
    Ok(())
}

/// `consumer-use`, by anyone: the consumer reads request `(consumer, --nonce)` and stores its value.
fn consumer_use(a: &Args) -> Res<()> {
    use pqtlsn_sol_consumer::layout as L;
    let c = Ctx::new(a)?;
    let (prog, consumer) = consumer_account(a)?;
    let nonce = a.num("nonce", 0)?;
    let accounts = vec![
        solana_instruction::AccountMeta::new(consumer, false),
        solana_instruction::AccountMeta::new_readonly(c.ix.pdas.request(&consumer, nonce), false),
    ];
    c.send("consumer_use", &[Instruction { program_id: prog, accounts, data: [vec![2u8], nonce.to_le_bytes().to_vec()].concat() }], "confirmed")?;
    let (_, d) = c.rpc.account(&consumer)?.ok_or("no consumer account")?;
    let u = |at: usize| u64::from_le_bytes(d[at..at + 8].try_into().unwrap());
    println!("consumer price {} micro, date {}, slot {}", u(L::PRICE_MICRO), u(L::PRICE_DATE), u(L::PRICE_SLOT));
    Ok(())
}

/// Default terms (§5.3 of the design): DREGG base units and slots.
const PROVER_FEE: u64 = 2_000_000_000;
const SEAT_FEE: u64 = 300_000_000;
const DEADLINE_SLOTS: u64 = 3_000;
const CLAIM_WINDOW: u64 = 300;

/// The number of seats of seat set `set`.
fn seat_count(c: &Ctx, set: &Address) -> Res<u64> {
    let (_, d) = c.rpc.account(set)?.ok_or("no such seat set")?;
    Ok(u64::from(*d.get(pqtlsn_sol_wire::account::seats::N).ok_or("not a seat set")?))
}

fn create_request(a: &Args) -> Res<()> {
    let c = Ctx::new(a)?;
    let q = query_of(a)?.encode();
    let (slot, _) = c.rpc.clock()?;
    let nonce = a.num("nonce", slot)?;
    let me = c.payer.pubkey();
    let set = a.addr("seat-set")?;
    let own = a.has("self");
    let tpl = if a.has("template-file") { std::fs::read(a.get("template-file")?).map_err(|e| format!("--template-file: {e}"))? } else { Vec::new() };
    let template = if tpl.is_empty() {
        if !own {
            return Err("a pool request carries its template: --template-file".into());
        }
        a.hex32("template")?
    } else {
        digest::template_digest(&Keccak256, &tpl)
    };
    let seat_fee = a.num("seat-fee", SEAT_FEE)?;
    let terms = pqtlsn_sol_wire::ix::CreateRequest {
        nonce,
        prover_fee: if own { 0 } else { a.num("prover-fee", PROVER_FEE)? },
        seat_fee,
        bond: if own { 0 } else { a.num("bond", seat_fee * seat_count(&c, &set)?)? },
        deadline_slot: slot + a.num("deadline-slots", DEADLINE_SLOTS)?,
        claim_window: if own { 0 } else { a.num("claim-window", CLAIM_WINDOW)? },
        mode: if own { rq::MODE_SELF } else { rq::MODE_POOL },
        spki_sha256: a.hex32("spki")?,
        server_name: a.get("name")?.as_bytes(),
        template,
        template_bytes: &tpl,
        url: a.get("url")?.as_bytes(),
        query: &q,
    };
    c.send("create_request", &[c.ix.create_request(me, me, a.addr("token")?, set, &terms)], "confirmed")?;
    println!("request {}", c.ix.pdas.request(&me, nonce));
    Ok(())
}

fn claim(a: &Args) -> Res<()> {
    let c = Ctx::new(a)?;
    // Seats read the claim at finalized commitment before they run a session.
    c.send("claim", &[c.ix.claim(c.payer.pubkey(), a.addr("request")?, a.addr("token")?)], "finalized")?;
    Ok(())
}

/// Post a seat's root rotation signed by its current key (`pqtlsn jorts-rotate`).
fn rotate(a: &Args) -> Res<()> {
    let c = Ctx::new(a)?;
    let pk: [u8; 40] = unhex(a.get("new-pk")?).and_then(|v| v.try_into().ok()).ok_or("--new-pk: 40 bytes of hex")?;
    let sig = unhex(a.get("sig")?).filter(|s| s.len() == 868).ok_or("--sig: 868 bytes of hex")?;
    let k: u8 = a.get("seat")?.parse().map_err(|_| "--seat")?;
    let epoch = u32::try_from(a.num("epoch", 0)?).map_err(|_| "--epoch")?;
    c.send("rotate", &[c.ix.rotate_seat_root(c.payer.pubkey(), a.addr("seat-set")?, k, epoch, &pk, a.num("expiry", 0)?, &sig)], "confirmed")?;
    Ok(())
}

fn settle(a: &Args) -> Res<()> {
    let c = Ctx::new(a)?;
    let req = a.addr("request")?;
    let (_, d) = c.rpc.account(&req)?.ok_or("no such request")?;
    let set = Address::new_from_array(d[rq::SEAT_SET..rq::SEAT_SET + 32].try_into().unwrap());
    let ix = c.ix.settle(req, set, a.addr("prover-token")?, a.addr("requester-token")?);
    c.send("settle", &[ix], "confirmed")?;
    show_request(&c.rpc, &req)
}

/// The account a request recorded as the payer of its rent.
fn rent_payer(c: &Ctx, req: &Address) -> Res<Address> {
    let (_, d) = c.rpc.account(req)?.ok_or("no such request")?;
    Ok(Address::new_from_array(d[rq::PAYER..rq::PAYER + 32].try_into().map_err(|_| "not a request")?))
}

/// The requester closes a settled request: escrow residue to `--token`, rent to its payer.
fn close_request(a: &Args) -> Res<()> {
    let c = Ctx::new(a)?;
    let req = a.addr("request")?;
    let payer = rent_payer(&c, &req)?;
    c.send("close_request", &[c.ix.close_request(c.payer.pubkey(), req, a.addr("token")?, payer)], "confirmed")?;
    Ok(())
}

fn close_seat_set(a: &Args) -> Res<()> {
    let c = Ctx::new(a)?;
    c.send("close_seat_set", &[c.ix.close_seat_set(c.payer.pubkey(), a.addr("seat-set")?, a.addr("token")?)], "confirmed")?;
    Ok(())
}

fn close_key_log(a: &Args) -> Res<()> {
    use pqtlsn_sol_wire::account::seat_key;
    let c = Ctx::new(a)?;
    let set = a.addr("seat-set")?;
    let k: u8 = a.get("seat")?.parse().map_err(|_| "--seat")?;
    let epoch = u32::try_from(a.num("epoch", 0)?).map_err(|_| "--epoch")?;
    let log = c.ix.pdas.seat_key(&set, k, epoch);
    let (_, d) = c.rpc.account(&log)?.ok_or("no key log for that seat and epoch")?;
    let payer = Address::new_from_array(d[seat_key::PAYER..seat_key::PAYER + 32].try_into().map_err(|_| "not a key log")?);
    c.send("close_key_log", &[c.ix.close_key_log(c.payer.pubkey(), set, k, epoch, payer)], "confirmed")?;
    Ok(())
}

fn cancel_slash(a: &Args) -> Res<()> {
    let c = Ctx::new(a)?;
    c.send("cancel_slash", &[c.ix.cancel_slash(c.payer.pubkey(), a.addr("seat-set")?)], "confirmed")?;
    Ok(())
}

/// `consumer-close`, by its admin: the consumer closes request `(consumer, --nonce)` by CPI once it
/// settled; escrow residue to `--token` (the consumer's), rent to the request's payer.
fn consumer_close(a: &Args) -> Res<()> {
    use solana_instruction::AccountMeta as M;
    let c = Ctx::new(a)?;
    let (prog, consumer) = consumer_account(a)?;
    let nonce = a.num("nonce", 0)?;
    let req = c.ix.pdas.request(&consumer, nonce);
    let payer = rent_payer(&c, &req)?;
    let accounts = vec![
        M::new_readonly(c.payer.pubkey(), true),
        M::new_readonly(consumer, false),
        M::new(req, false),
        M::new(c.ix.pdas.escrow(&req), false),
        M::new(a.addr("token")?, false),
        M::new_readonly(dregg_mint(), false),
        M::new_readonly(token_2022(), false),
        M::new(payer, false),
        M::new_readonly(c.ix.pdas.program, false),
    ];
    c.send("consumer_close", &[Instruction { program_id: prog, accounts, data: vec![3u8] }], "confirmed")?;
    Ok(())
}

/// Account files for `solana-test-validator --account ADDR FILE`: a DREGG-shaped mint at the mainnet
/// mint address (never on mainnet itself) and two token accounts of `--owner`.
fn local_accounts(a: &Args) -> Res<()> {
    use base64::Engine;
    let out = PathBuf::from(a.get("out")?);
    std::fs::create_dir_all(&out).map_err(|e| e.to_string())?;
    let owner = a.addr("owner")?;
    let write = |name: &str, addr: &Address, data: Vec<u8>| -> Res<()> {
        let j = serde_json::json!({
            "pubkey": addr.to_string(),
            "account": {
                "lamports": 10_000_000u64,
                "data": [base64::engine::general_purpose::STANDARD.encode(&data), "base64"],
                "owner": token_2022().to_string(),
                "executable": false,
                "rentEpoch": 0,
                "space": data.len(),
            }
        });
        std::fs::write(out.join(name), j.to_string()).map_err(|e| e.to_string())?;
        println!("--account {addr} {}", out.join(name).display());
        Ok(())
    };
    let mint = dregg_mint();
    write("mint.json", &mint, token::mint(&mint, 1_000_000_000_000))?;
    // Fixed addresses (the validator only loads them locally).
    let tok = Keypair::new_from_array([0x71; 32]).pubkey();
    write("token.json", &tok, token::account(&mint, &owner, 500_000_000_000))?;
    Ok(())
}

/// The whole flow against a validator with a canned session: three seats (threshold 2), a request
/// whose requester is its own prover, commit, two seat releases, stream, the third seat's release
/// after the answer (paid as the others), settle, close.
fn demo(a: &Args) -> Res<()> {
    let c = Ctx::new(a)?;
    let me = c.payer.pubkey();
    let tok = a.addr("token")?;
    let size: usize = a.0.get("size").map(|s| s.parse().unwrap_or(1024)).unwrap_or(1024);
    let genesis = c.rpc.genesis_hash()?;
    let (name, spki) = (b"api.example.com".as_slice(), [0x5a; 32]);
    let server_id = digest::server_id(&Keccak256, name, &spki).unwrap();
    eprintln!("generating three Jorts Everyday80 seat keys (about a million Keccak calls each)...");
    let keys: Vec<JortsKey> = (0..3u8).map(|i| JortsKey::generate([i + 1; 32], [0x40 + i; 20])).collect();
    let (slot, unix) = c.rpc.clock()?;
    let set_id = slot;
    let seats: Vec<(Address, [u8; 40], u64)> = keys.iter().map(|k| (me, k.public_key(), slot + 1_000_000)).collect();
    c.send("create_seat_set", &[c.ix.create_seat_set(me, set_id, &genesis, 2, &seats)], "confirmed")?;
    let set = c.ix.pdas.seat_set(&me, set_id);
    let q = Query::json(b"application/json", &[Seg::Key(b"data"), Seg::Key(b"price")], TYPE_NUMBER, 1 << 20, true).unwrap();
    let nonce = slot;
    let template = [0x7e; 32];
    let q = q.encode();
    let terms = pqtlsn_sol_wire::ix::CreateRequest {
        nonce,
        prover_fee: 0,
        seat_fee: 300_000,
        bond: 0,
        deadline_slot: slot + 3_000,
        claim_window: 0,
        mode: rq::MODE_SELF,
        spki_sha256: spki,
        server_name: name,
        template,
        template_bytes: &[],
        url: b"https://api.example.com/v1/price?symbol=DREGG",
        query: &q,
    };
    // The requester is its own prover: the request is claimed by it at creation.
    c.send("create_request", &[c.ix.create_request(me, me, tok, set, &terms)], "finalized")?;
    let claim_slot = c.rpc.clock()?.0;
    let req = c.ix.pdas.request(&me, nonce);
    // The session is dated by a slot at or after the claim, as `SlotHashes` holds it.
    let (dated, dated_hash) = loop {
        let sh = c.rpc.account(&Address::new_from_array(pqtlsn_sol_wire::slots::ID))?.ok_or("SlotHashes")?.1;
        match pqtlsn_sol_wire::slots::newest(&sh) {
            Some((s, h)) if s >= claim_slot => break (s, h),
            _ => std::thread::sleep(std::time::Duration::from_millis(400)),
        }
    };
    let mut body = String::from("{\"meta\":{\"note\":\"");
    while body.len() + 60 < size {
        body.push_str("filler ");
    }
    body.push_str("\"},\"data\":{\"symbol\":\"DREGG\",\"price\":0.0421}}");
    let resp = format!(
        "HTTP/1.1 200 OK\r\nDate: Wed, 09 Dec 2026 07:00:00 GMT\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    );
    let mut spec = canned::Spec::new(resp.as_bytes());
    spec.tickets = 2;
    spec.close_notify = true;
    let sats = [0x5c; 32];
    let ctx = canned::Context {
        program_id: c.ix.pdas.program.to_bytes(),
        genesis,
        request_account: req.to_bytes(),
        submitter: me.to_bytes(),
        server_id,
        template,
        seats: 3,
        threshold: 2,
        time_unix: unix as u64,
        slot: dated,
        slot_hash: dated_hash,
    };
    let s = canned::session(&ctx, sats, [nonce as u8; 32], canned::records(&spec, &sats));
    // The seats release only at finalized commitment: wait for it as they would.
    c.send("commit", &[c.ix.commit(me, req, set, &s.statement.to_bytes(), &s.resp_commit, s.records.len() as u32, &s.pad, &s.salt)], "finalized")?;
    let shares = s.shares(3, 2);
    let post = |k: usize| -> Res<()> {
        let rel = SeatRelease {
            program_id: c.ix.pdas.program.to_bytes(),
            request: req.to_bytes(),
            statement_digest: s.statement.digest(&Keccak256),
            resp_commit: s.resp_commit,
            n_records: s.records.len() as u32,
            seat: k as u8,
            share: shares[k],
        };
        let leaf = (slot % 1000) as u32;
        let sig = keys[k].sign(leaf, &rel.digest(&Keccak256), &[k as u8; 20]).ok_or("sign")?;
        c.send("release", &[c.ix.release(me, req, set, k as u8, &rel.share, &sig)], "confirmed")?;
        Ok(())
    };
    post(0)?;
    post(2)?;
    let (n, cu, max_b) = open_with(&c, req, &s.records)?;
    println!("response {} B in {} records: {n} stream transactions, {cu} CU, at most {max_b} B each", resp.len(), s.records.len());
    show_request(&c.rpc, &req)?;
    // The slowest seat releases after the answer and is paid as the others; with every seat in,
    // the request settles before its release window ends.
    post(1)?;
    c.send("settle", &[c.ix.settle(req, set, tok, tok)], "confirmed")?;
    c.send("close_request", &[c.ix.close_request(me, req, tok, me)], "confirmed")?;
    Ok(())
}

fn main() {
    let v: Vec<String> = std::env::args().collect();
    let a = match Args::parse(&v[2.min(v.len())..]) {
        Ok(a) => a,
        Err(e) => {
            eprintln!("error: {e}");
            std::process::exit(2);
        }
    };
    let r = match v.get(1).map(String::as_str) {
        Some("create-seat-set") => create_seat_set(&a),
        Some("create-request") => create_request(&a),
        Some("claim") => claim(&a),
        Some("commit") => commit(&a),
        Some("release") => release(&a),
        Some("open") => open(&a),
        Some("settle") => settle(&a),
        Some("close-request") => close_request(&a),
        Some("close-seat-set") => close_seat_set(&a),
        Some("close-key-log") => close_key_log(&a),
        Some("cancel-slash") => cancel_slash(&a),
        Some("consumer-close") => consumer_close(&a),
        Some("rotate") => rotate(&a),
        Some("show") => a.addr("request").and_then(|r| show_request(&Rpc::new(a.get("rpc")?), &r)),
        Some("local-accounts") => local_accounts(&a),
        Some("demo") => demo(&a),
        Some("consumer-init") => consumer_init(&a),
        Some("consumer-ask") => consumer_ask(&a),
        Some("consumer-use") => consumer_use(&a),
        _ => Err("usage: see the module documentation of src/bin/pqtlsn-sol.rs".into()),
    };
    if let Err(e) = r {
        eprintln!("error: {e}");
        std::process::exit(1);
    }
}
