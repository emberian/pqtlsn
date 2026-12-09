//! `pqtlsn-sol`: submit sol-pqtlsn transactions to a validator.
//!
//! A prover's session directory holds `statement.bin` (474 B), `resp_records.bin` (the response
//! records as sent on the wire, `header || ciphertext || tag` each), `seat-<k>.sig` (868 B, Jorts
//! Everyday80 over the statement digest) and, after release, `sats.bin` (32 B).
//!
//! ```text
//! pqtlsn-sol commit --rpc URL --program ID --keypair FILE --request ADDR --session DIR [--finalized]
//! pqtlsn-sol attest --rpc URL --program ID --keypair FILE --request ADDR --session DIR --seat K
//! pqtlsn-sol open   --rpc URL --program ID --keypair FILE --request ADDR --session DIR
//! pqtlsn-sol show   --rpc URL --request ADDR
//! pqtlsn-sol local-accounts --out DIR --owner PUBKEY          (account files for solana-test-validator)
//! pqtlsn-sol demo   --rpc URL --program ID --keypair FILE --token ADDR --treasury ADDR [--size N]
//! ```

use pqtlsn_crypto::{jorts::JortsKey, keccak::Keccak256};
use pqtlsn_sol_client::rpc::{Res, Rpc};
use pqtlsn_sol_client::{canned, dregg_mint, stream_pieces, token, token_2022, ConfigParams, Ix};
use pqtlsn_sol_extract::{Query, Seg, TYPE_NUMBER};
use pqtlsn_sol_wire::account::request as rq;
use pqtlsn_sol_wire::records::{commitment, split, RESPONSE_DOMAIN};
use pqtlsn_sol_wire::{digest, statement::Statement};
use solana_address::Address;
use solana_compute_budget_interface::ComputeBudgetInstruction;
use solana_instruction::Instruction;
use solana_keypair::Keypair;
use solana_signer::Signer;
use solana_transaction::Transaction;
use std::collections::HashMap;
use std::path::{Path, PathBuf};

/// Ciphertext bytes per stream transaction (whole 64-byte chunks; fits 1,232 B with the
/// compute-budget instruction, as measured in LiteSVM).
const MAX_CT: usize = 960;

struct Args(HashMap<String, String>);

impl Args {
    fn parse(v: &[String]) -> Self {
        let mut m = HashMap::new();
        let mut i = 0;
        while i < v.len() {
            if let Some(k) = v[i].strip_prefix("--") {
                let val = v.get(i + 1).filter(|x| !x.starts_with("--")).cloned();
                i += if val.is_some() { 2 } else { 1 };
                m.insert(k.to_string(), val.unwrap_or_default());
            } else {
                i += 1;
            }
        }
        Self(m)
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
}

impl Ctx {
    fn new(a: &Args) -> Res<Self> {
        Ok(Self { rpc: Rpc::new(a.get("rpc")?), ix: Ix::new(a.addr("program")?), payer: keypair(a.get("keypair")?)? })
    }

    /// Sign with the payer, send, wait; prints and returns `(compute units, bytes)`.
    fn send(&self, label: &str, ixs: &[Instruction], commitment: &str) -> Res<(u64, usize)> {
        let mut all = vec![ComputeBudgetInstruction::set_compute_unit_limit(1_400_000)];
        all.extend_from_slice(ixs);
        let tx = Transaction::new_signed_with_payer(&all, Some(&self.payer.pubkey()), &[&self.payer], self.rpc.latest_blockhash()?);
        let bytes = wincode::serialize(&tx).map_err(|e| e.to_string())?;
        if bytes.len() > 1232 {
            return Err(format!("{label}: {} B exceeds 1,232 B", bytes.len()));
        }
        let cu = self.rpc.send(&bytes, commitment).map_err(|e| format!("{label}: {e}"))?;
        println!("{label:<16} {cu:>8} CU {:>5} B", bytes.len());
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
        read(&dir, "statement.bin")?.try_into().map_err(|_| "statement.bin is not 474 bytes")?;
    let s = Statement::from_bytes(&st).map_err(|e| format!("statement.bin: {e:?}"))?;
    let recs = records(&read(&dir, "resp_records.bin")?)?;
    let r = commitment(&Keccak256, RESPONSE_DOMAIN, &s.sid, recs.iter().map(Vec::as_slice)).map_err(|e| format!("{e:?}"))?;
    let req = a.addr("request")?;
    let set = seat_set_of(&c, &req)?;
    let level = if a.has("finalized") { "finalized" } else { "confirmed" };
    c.send("commit", &[c.ix.commit(c.payer.pubkey(), req, set, &st, &r, recs.len() as u32)], level)?;
    Ok(())
}

fn seat_set_of(c: &Ctx, req: &Address) -> Res<Address> {
    let (_, d) = c.rpc.account(req)?.ok_or("no such request")?;
    Ok(Address::new_from_array(d[rq::SEAT_SET..rq::SEAT_SET + 32].try_into().unwrap()))
}

fn attest(a: &Args) -> Res<()> {
    let c = Ctx::new(a)?;
    let dir = PathBuf::from(a.get("session")?);
    let k: u8 = a.get("seat")?.parse().map_err(|_| "--seat")?;
    let sig: [u8; 868] = read(&dir, &format!("seat-{k}.sig"))?.try_into().map_err(|_| "signature is not 868 bytes")?;
    let req = a.addr("request")?;
    let set = seat_set_of(&c, &req)?;
    c.send("attest", &[c.ix.attest(c.payer.pubkey(), req, set, k, &sig)], "confirmed")?;
    Ok(())
}

fn open_with(c: &Ctx, req: Address, sats: &[u8; 32], recs: &[Vec<u8>]) -> Res<(usize, u64, usize)> {
    c.send("reveal", &[c.ix.reveal(c.payer.pubkey(), req, sats)], "confirmed")?;
    let (mut n, mut cu, mut max_b) = (0, 0, 0);
    for rec in recs {
        for (begin, ct) in stream_pieces(rec, MAX_CT) {
            let b = begin.as_ref().map(|(h, t)| (h, t));
            let (u, bytes) = c.send("stream", &[c.ix.stream(c.payer.pubkey(), req, b, &ct)], "confirmed")?;
            n += 1;
            cu += u;
            max_b = max_b.max(bytes);
        }
    }
    Ok((n, cu, max_b))
}

fn open(a: &Args) -> Res<()> {
    let c = Ctx::new(a)?;
    let dir = PathBuf::from(a.get("session")?);
    let sats: [u8; 32] = read(&dir, "sats.bin")?.try_into().map_err(|_| "sats.bin is not 32 bytes")?;
    let recs = records(&read(&dir, "resp_records.bin")?)?;
    let req = a.addr("request")?;
    let (n, cu, _) = open_with(&c, req, &sats, &recs)?;
    println!("opened in {n} stream transactions, {cu} CU");
    show_request(&c.rpc, &req)
}

fn show_request(rpc: &Rpc, req: &Address) -> Res<()> {
    let (_, d) = rpc.account(req)?.ok_or("no such request")?;
    let names = ["OPEN", "CLAIMED", "COMMITTED", "OPENING", "FULFILLED", "UNANSWERED", "FAULTED", "EXPIRED"];
    let st = d[rq::STATE];
    println!("request {req}: {}", names.get(usize::from(st)).copied().unwrap_or("?"));
    let code = u32::from_le_bytes(d[rq::RESULT_CODE..rq::RESULT_CODE + 4].try_into().unwrap());
    if let Some(ans) = pqtlsn_sol_wire::account::answer(&d) {
        println!("  value {:?}  date {}  slot {}", String::from_utf8_lossy(ans.value), ans.date_unix, ans.slot);
    } else if st >= rq::UNANSWERED {
        println!("  result code {code:#x}");
    }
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
    let tre = Keypair::new_from_array([0x72; 32]).pubkey();
    write("treasury.json", &tre, token::account(&mint, &Keypair::new_from_array([0x73; 32]).pubkey(), 0))?;
    Ok(())
}

/// The whole flow against a validator with a canned session: config, server, three seats
/// (threshold 2), a request, claim, commit, two attestations, reveal, stream, settle.
fn demo(a: &Args) -> Res<()> {
    let c = Ctx::new(a)?;
    let me = c.payer.pubkey();
    let tok = a.addr("token")?;
    let treasury = a.addr("treasury")?;
    let size: usize = a.0.get("size").map(|s| s.parse().unwrap_or(1024)).unwrap_or(1024);
    let genesis = c.rpc.genesis_hash()?;
    let cfg = ConfigParams { seats_bps: 1_000, burn_bps: 500, treasury_bps: 500, opener_reward: 10_000, server_fee: 50_000 };
    if c.rpc.account(&c.ix.pdas.config())?.is_none() {
        c.send("init_config", &[c.ix.init_config(me, treasury, &cfg)], "confirmed")?;
    }
    let (name, spki) = (b"api.example.com".as_slice(), [0x5a; 32]);
    let server_id = digest::server_id(&Keccak256, name, &spki).unwrap();
    if c.rpc.account(&c.ix.pdas.server(&server_id))?.is_none() {
        c.send("register_server", &[c.ix.register_server(me, tok, treasury, name, &spki, &server_id)], "confirmed")?;
    }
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
    let ci = c.ix.create_request(
        me,
        me,
        tok,
        c.ix.pdas.server(&server_id),
        set,
        nonce,
        1_000_000,
        500_000,
        slot + 3_000,
        true,
        &template,
        b"https://api.example.com/v1/price?symbol=DREGG",
        1_000,
        &q,
    );
    c.send("create_request", &[ci], "confirmed")?;
    let req = c.ix.pdas.request(&me, nonce);
    c.send("claim", &[c.ix.claim(me, req, tok)], "finalized")?;
    // The session is dated by a slot at or after the claim, as `SlotHashes` holds it.
    let claim_slot = c.rpc.clock()?.0;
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
    c.send("commit", &[c.ix.commit(me, req, set, &s.statement.to_bytes(), &s.resp_commit, s.records.len() as u32)], "finalized")?;
    let d = s.statement.digest(&Keccak256);
    for k in [0usize, 2] {
        let leaf = (slot % 1000) as u32;
        let sig = keys[k].sign(leaf, &d, &[k as u8; 20]).ok_or("sign")?;
        c.send("attest", &[c.ix.attest(me, req, set, k as u8, &sig)], "confirmed")?;
    }
    let (n, cu, max_b) = open_with(&c, req, &sats, &s.records)?;
    println!("response {} B in {} records: {n} stream transactions, {cu} CU, at most {max_b} B each", resp.len(), s.records.len());
    show_request(&c.rpc, &req)?;
    c.send("settle", &[c.ix.settle(req, set, tok, tok, tok, treasury)], "confirmed")?;
    Ok(())
}

fn main() {
    let v: Vec<String> = std::env::args().collect();
    let a = Args::parse(&v[2.min(v.len())..]);
    let r = match v.get(1).map(String::as_str) {
        Some("commit") => commit(&a),
        Some("attest") => attest(&a),
        Some("open") => open(&a),
        Some("show") => a.addr("request").and_then(|r| show_request(&Rpc::new(a.get("rpc")?), &r)),
        Some("local-accounts") => local_accounts(&a),
        Some("demo") => demo(&a),
        _ => Err("usage: see the module documentation of src/bin/pqtlsn-sol.rs".into()),
    };
    if let Err(e) = r {
        eprintln!("error: {e}");
        std::process::exit(1);
    }
}
