//! The two-sided escrow's client (`sol/escrow`, `docs/ESCROW.md`): its PDAs and instructions, and
//! `pqtlsn-sol escrow ...`:
//!
//! ```text
//! pqtlsn-sol escrow propose  --rpc URL --escrow ID --program BASE --keypair A --party-b ADDR --id N
//!                            --seat-a ADDR --seat-b ADDR --neutral ADDR[,ADDR..] [--q N]
//!                            --stake-a N --stake-b N --name HOST (--spki HEX[,HEX..] | --name-only)
//!                            (--template-file FILE | --template HEX) --pointer /a/b [--type number|string|bool]
//!                            [--max-body N] [--require-date] --rule ge|gt|le|lt|eq --strike TEXT
//!                            --not-before UNIX [--max-skew-s N] [--accept-slots N] [--window-slots N]
//!                            [--expiry-slots N] [--token ADDR]
//! pqtlsn-sol escrow show     --rpc URL --escrow ID --bet ADDR
//! pqtlsn-sol escrow accept   --rpc URL --escrow ID --keypair B --bet ADDR --terms-hash HEX [--token ADDR]
//!                            (the hash `show` printed for the terms B read and agrees to)
//! pqtlsn-sol escrow request  --rpc URL --escrow ID --program BASE --keypair FILE --bet ADDR --seat ADDR
//!                            --url URL [--token ADDR] [--seat-fee N] [--deadline-slots N] [--nonce N]
//!                            (a self-proving sol-pqtlsn request asking exactly the bet's question,
//!                            naming one of its seats; prove it with `pqtlsn prove`/`notarize-2pc`)
//! pqtlsn-sol escrow submit   --rpc URL --escrow ID --keypair FILE --bet ADDR --request ADDR
//! pqtlsn-sol escrow concede  --rpc URL --escrow ID --keypair FILE --bet ADDR [--token ADDR]
//! pqtlsn-sol escrow settle   --rpc URL --escrow ID --keypair FILE --bet ADDR [--a-token ADDR] [--b-token ADDR]
//! pqtlsn-sol escrow cancel   --rpc URL --escrow ID --keypair FILE --bet ADDR [--a-token ADDR]
//! pqtlsn-sol escrow close    --rpc URL --escrow ID --keypair FILE --bet ADDR [--a-token ADDR]
//! ```
//!
//! Every token account omitted is its party's DREGG associated token account. Stakes are DREGG
//! base units (6 decimals).

use crate::rpc::{Res, Rpc};
use crate::{dregg_mint, token_2022, Ix, SYSTEM};
use pqtlsn_crypto::keccak::Keccak256;
use pqtlsn_escrow::layout::{bet as B, vault as V};
use pqtlsn_escrow::{rule, state, Bet, Propose};
use pqtlsn_sol_extract::{Query, Seg, TYPE_BOOL, TYPE_NUMBER, TYPE_STRING};
use pqtlsn_sol_wire::account::{request as rq, seat as st};
use pqtlsn_sol_wire::digest;
use solana_address::Address;
use solana_compute_budget_interface::ComputeBudgetInstruction;
use solana_instruction::{AccountMeta, Instruction};
use solana_keypair::Keypair;
use solana_signer::Signer;
use solana_transaction::Transaction;
use std::collections::HashMap;

fn w(a: Address) -> AccountMeta {
    AccountMeta::new(a, false)
}
fn r(a: Address) -> AccountMeta {
    AccountMeta::new_readonly(a, false)
}
fn ws(a: Address) -> AccountMeta {
    AccountMeta::new(a, true)
}
fn rs(a: Address) -> AccountMeta {
    AccountMeta::new_readonly(a, true)
}

/// The escrow program's PDAs and instructions.
#[derive(Clone, Copy, Debug)]
pub struct EscrowIx {
    pub program: Address,
}

impl EscrowIx {
    #[must_use]
    pub fn bet(&self, party_a: &Address, party_b: &Address, id: u64) -> Address {
        Address::find_program_address(&[B::SEED, party_a.as_ref(), party_b.as_ref(), &id.to_le_bytes()], &self.program).0
    }
    #[must_use]
    pub fn vault(&self, bet: &Address) -> Address {
        Address::find_program_address(&[V::SEED, bet.as_ref()], &self.program).0
    }

    /// `Propose`: `seats` is A's own seat, B's own seat, then the neutral ones.
    #[must_use]
    pub fn propose(&self, party_a: Address, a_token: Address, seats: &[Address], p: &Propose<'_>) -> Instruction {
        let bet = self.bet(&party_a, &Address::new_from_array(p.party_b), p.id);
        let mut data = vec![0u8; 1 + Propose::MAX_LEN];
        let n = p.encode(&mut data[1..]).expect("terms within their limits");
        data.truncate(1 + n);
        let mut accounts = vec![ws(party_a), w(bet), w(self.vault(&bet)), w(a_token), r(dregg_mint()), r(token_2022()), r(SYSTEM)];
        accounts.extend(seats.iter().map(|s| r(*s)));
        Instruction { program_id: self.program, accounts, data }
    }

    #[must_use]
    pub fn accept(&self, party_b: Address, bet: Address, b_token: Address, terms_hash: &[u8; 32]) -> Instruction {
        let accounts = vec![rs(party_b), w(bet), w(self.vault(&bet)), w(b_token), r(dregg_mint()), r(token_2022())];
        Instruction { program_id: self.program, accounts, data: [&[1u8][..], terms_hash].concat() }
    }

    fn close_like(&self, tag: u8, payer: Address, bet: Address, a_token: Address, party_a: Address) -> Instruction {
        let accounts = vec![rs(payer), w(bet), w(self.vault(&bet)), w(a_token), r(dregg_mint()), r(token_2022()), w(party_a)];
        Instruction { program_id: self.program, accounts, data: vec![tag] }
    }

    /// `CancelUnaccepted`, anyone after the accept deadline.
    #[must_use]
    pub fn cancel(&self, payer: Address, bet: Address, a_token: Address, party_a: Address) -> Instruction {
        self.close_like(2, payer, bet, a_token, party_a)
    }

    #[must_use]
    pub fn submit(&self, payer: Address, bet: Address, request: Address) -> Instruction {
        Instruction { program_id: self.program, accounts: vec![rs(payer), w(bet), r(request)], data: vec![3] }
    }

    #[must_use]
    pub fn concede(&self, loser: Address, bet: Address, winner_token: Address) -> Instruction {
        let accounts = vec![rs(loser), w(bet), w(self.vault(&bet)), w(winner_token), r(dregg_mint()), r(token_2022())];
        Instruction { program_id: self.program, accounts, data: vec![4] }
    }

    #[must_use]
    pub fn settle(&self, payer: Address, bet: Address, a_token: Address, b_token: Address) -> Instruction {
        let accounts = vec![rs(payer), w(bet), w(self.vault(&bet)), w(a_token), w(b_token), r(dregg_mint()), r(token_2022())];
        Instruction { program_id: self.program, accounts, data: vec![5] }
    }

    /// `Close`, anyone once settled or refunded.
    #[must_use]
    pub fn close(&self, payer: Address, bet: Address, a_token: Address, party_a: Address) -> Instruction {
        self.close_like(6, payer, bet, a_token, party_a)
    }
}

/// The query `--pointer`, `--type`, `--content-type`, `--max-body`, `--require-date` describe,
/// built exactly as `pqtlsn-sol create-request` builds it (the same defaults), so a request made
/// either way asks the bet's question byte for byte.
pub fn query(pointer: &str, ty: u8, content_type: &str, max_body: u32, require_date: bool) -> Res<Query> {
    let path: Vec<&str> = pointer.split('/').skip(1).collect();
    let segs: Vec<Seg> = path.iter().map(|p| p.parse::<u32>().map_or(Seg::Key(p.as_bytes()), Seg::Index)).collect();
    Query::json(content_type.as_bytes(), &segs, ty, max_body, require_date).map_err(|e| format!("query: {e:?}"))
}

#[must_use]
pub fn rule_name(r: u8) -> &'static str {
    match r {
        rule::GE => "value >= strike",
        rule::GT => "value > strike",
        rule::LE => "value <= strike",
        rule::LT => "value < strike",
        rule::EQ => "value == strike (bytes)",
        _ => "?",
    }
}

#[must_use]
pub fn state_name(s: u8) -> &'static str {
    ["PROPOSED", "ACTIVE", "WINDOW", "SETTLED", "REFUNDED"].get(usize::from(s)).copied().unwrap_or("?")
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn unhex(s: &str) -> Option<Vec<u8>> {
    s.len().is_multiple_of(2).then_some(())?;
    (0..s.len()).step_by(2).map(|i| s.get(i..i + 2).and_then(|h| u8::from_str_radix(h, 16).ok())).collect()
}

/// A bet's terms and state, as a party reads them before signing and after.
pub fn describe(bet_addr: &Address, d: &[u8]) -> String {
    let k = Bet(d);
    let a = |at: usize| Address::new_from_array(k.key(at));
    let mut o = String::new();
    let mut line = |s: String| {
        o.push_str(&s);
        o.push('\n');
    };
    line(format!("bet {bet_addr}: {}", state_name(k.state())));
    line(format!("  terms-hash {}", hex(&k.key(B::TERMS_HASH))));
    line(format!("  party A {}  stake {}", a(B::PARTY_A), k.u64(B::STAKE_A)));
    line(format!("  party B {}  stake {}", a(B::PARTY_B), k.u64(B::STAKE_B)));
    line(format!(
        "  question: https://{}/ template {} query #{} {}",
        String::from_utf8_lossy(k.name()),
        hex(&k.key(B::TEMPLATE)),
        d[B::QUERY_INDEX],
        hex(k.query())
    ));
    if d[B::NAME_ONLY] != 0 {
        line("  server keys: any (name only)".into());
    } else {
        for j in 0..usize::from(d[B::N_KEYS]).min(pqtlsn_escrow::MAX_KEYS) {
            line(format!("  server key spki-sha256 {}", hex(&k.key(B::KEYS + 32 * j))));
        }
    }
    line(format!(
        "  A wins if {} where strike = {:?} (kind {}); else B",
        rule_name(d[B::RULE]),
        String::from_utf8_lossy(k.strike()),
        d[B::STRIKE_KIND]
    ));
    line(format!(
        "  a reading's server Date >= {} and at most {} s old when submitted",
        k.u64(B::NOT_BEFORE),
        u32::from_le_bytes(d[B::MAX_SKEW_S..B::MAX_SKEW_S + 4].try_into().unwrap())
    ));
    line(format!("  base program {}  topic-id {}", a(B::BASE_PROGRAM), hex(&k.key(B::TOPIC_ID))));
    line(format!("  seat 0 (A's own) {}", a(B::SEAT_A)));
    line(format!("  seat 1 (B's own) {}", a(B::SEAT_B)));
    for j in 0..k.n_neutral() {
        line(format!("  seat {} (neutral) {}", j + 2, a(B::NEUTRAL + 32 * j)));
    }
    line(format!("  q {} neutral seats needed", d[B::Q]));
    line(format!(
        "  accept by slot {}, window {} slots, expiry slot {}",
        k.u64(B::ACCEPT_DEADLINE_SLOT),
        k.u64(B::WINDOW_SLOTS),
        k.u64(B::EXPIRY_SLOT)
    ));
    let bits = |m: u16| (0..10).filter(|j| m & (1 << j) != 0).map(|j| j.to_string()).collect::<Vec<_>>().join(",");
    line(format!(
        "  evidence for A from seats [{}], for B from seats [{}]; window ends slot {}",
        bits(k.for_a()),
        bits(k.for_b()),
        k.u64(B::WINDOW_END_SLOT)
    ));
    if k.state() >= state::SETTLED {
        let who = ["", "A", "B", "refund"].get(usize::from(d[B::WINNER])).copied().unwrap_or("?");
        line(format!("  settled at slot {}: row {} -> {who}", k.u64(B::SETTLE_SLOT), d[B::ROW]));
    }
    o
}

/// `--key value` pairs.
struct Args(HashMap<String, String>);

impl Args {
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
    fn has(&self, k: &str) -> bool {
        self.0.contains_key(k)
    }
    fn addr(&self, k: &str) -> Res<Address> {
        self.get(k)?.parse().map_err(|_| format!("--{k}: not a base58 address"))
    }
    fn num(&self, k: &str, default: u64) -> Res<u64> {
        self.0.get(k).map_or(Ok(default), |v| v.parse().map_err(|_| format!("--{k}: not a number")))
    }
    fn hex32(&self, k: &str) -> Res<[u8; 32]> {
        unhex(self.get(k)?).and_then(|v| v.try_into().ok()).ok_or(format!("--{k}: not 32 bytes of hex"))
    }
    /// `--k`, or the DREGG associated token account of `owner`.
    fn token_or_ata(&self, k: &str, owner: &Address) -> Res<Address> {
        if self.has(k) {
            self.addr(k)
        } else {
            Ok(crate::associated_token(owner, &dregg_mint()))
        }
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
    ix: EscrowIx,
    me: Keypair,
}

impl Ctx {
    fn new(a: &Args) -> Res<Self> {
        Ok(Self { rpc: Rpc::new(a.get("rpc")?), ix: EscrowIx { program: a.addr("escrow")? }, me: keypair(a.get("keypair")?)? })
    }

    fn send(&self, label: &str, ixs: &[Instruction]) -> Res<()> {
        let mut all = vec![ComputeBudgetInstruction::set_compute_unit_limit(400_000)];
        all.extend_from_slice(ixs);
        let bh = self.rpc.latest_blockhash()?;
        let bytes = if wincode_len(&all, &self.me)? <= crate::LEGACY_MAX {
            wincode::serialize(&Transaction::new_signed_with_payer(&all, Some(&self.me.pubkey()), &[&self.me], bh)).map_err(|e| e.to_string())?
        } else {
            let tx = crate::v1_transaction(ixs, &[&self.me], bh).map_err(|e| format!("{label}: {e}"))?;
            wincode::serialize(&tx).map_err(|e| e.to_string())?
        };
        let cu = self.rpc.send(&bytes, "confirmed").map_err(|e| format!("{label}: {e}"))?;
        println!("{label:<16} {cu:>8} CU {:>5} B", bytes.len());
        Ok(())
    }

    fn bet(&self, bet: &Address) -> Res<Vec<u8>> {
        let (owner, d) = self.rpc.account(bet)?.ok_or("no such bet")?;
        if owner != self.ix.program || d.len() != B::LEN || d[..8] != B::MAGIC {
            return Err(format!("{bet} is not a bet of the escrow program {}", self.ix.program));
        }
        Ok(d)
    }
}

/// The serialized size of `ixs` as a legacy transaction. The blockhash does not change the size, so a
/// default one is signed over (`Hash` is `Copy` only when another crate's feature makes it so).
fn wincode_len(ixs: &[Instruction], me: &Keypair) -> Res<usize> {
    Ok(wincode::serialize(&Transaction::new_signed_with_payer(ixs, Some(&me.pubkey()), &[me], solana_message::Hash::default()))
        .map_err(|e| e.to_string())?
        .len())
}

fn ty(a: &Args) -> Res<u8> {
    match a.0.get("type").map_or("number", String::as_str) {
        "number" => Ok(TYPE_NUMBER),
        "string" => Ok(TYPE_STRING),
        "bool" => Ok(TYPE_BOOL),
        _ => Err("--type: number, string or bool".into()),
    }
}

fn addrs(s: &str) -> Res<Vec<Address>> {
    s.split(',').filter(|x| !x.is_empty()).map(|x| x.parse().map_err(|_| format!("{x}: not a base58 address"))).collect()
}

fn propose(a: &Args) -> Res<()> {
    let c = Ctx::new(a)?;
    let me = c.me.pubkey();
    let party_b = a.addr("party-b")?;
    let neutral = addrs(a.get("neutral")?)?;
    let mut seats = vec![a.addr("seat-a")?, a.addr("seat-b")?];
    seats.extend(&neutral);
    // Each seat as the base program holds it: a party's own seat must be that party's, and a
    // neutral one neither's (the program refuses otherwise; this says which).
    let base = a.addr("program")?;
    for (j, s) in seats.iter().enumerate() {
        let (owner, d) = c.rpc.account(s)?.ok_or(format!("seat {s}: no such account"))?;
        if owner != base || d.len() != st::LEN || d[..8] != st::MAGIC {
            return Err(format!("seat {s}: not a live seat of {base}"));
        }
        let o = Address::new_from_array(d[st::OWNER..st::OWNER + 32].try_into().unwrap());
        let want = match j {
            0 => o == me,
            1 => o == party_b,
            _ => o != me && o != party_b,
        };
        if !want {
            return Err(format!("seat {j} {s} is owned by {o}: seat 0 must be A's, seat 1 B's, the neutral ones neither's"));
        }
    }
    let keys: Vec<u8> = if a.has("name-only") {
        Vec::new()
    } else {
        a.get("spki")?
            .split(',')
            .map(|h| unhex(h).filter(|v| v.len() == 32).ok_or(format!("--spki {h}: 32 bytes of hex")))
            .collect::<Res<Vec<_>>>()?
            .concat()
    };
    let template = if a.has("template-file") {
        digest::template_digest(&Keccak256, &std::fs::read(a.get("template-file")?).map_err(|e| format!("--template-file: {e}"))?)
    } else {
        a.hex32("template")?
    };
    let q = query(
        a.get("pointer")?,
        ty(a)?,
        a.0.get("content-type").map_or("application/json", String::as_str),
        a.num("max-body", 1 << 16)? as u32,
        a.has("require-date"),
    )?
    .encode();
    let rule = match a.get("rule")? {
        "ge" => rule::GE,
        "gt" => rule::GT,
        "le" => rule::LE,
        "lt" => rule::LT,
        "eq" => rule::EQ,
        _ => return Err("--rule: ge, gt, le, lt or eq".into()),
    };
    let (slot, _) = c.rpc.clock()?;
    let accept = slot + a.num("accept-slots", 1_500)?;
    let window = a.num("window-slots", 150)?;
    let p = Propose {
        party_b: party_b.to_bytes(),
        id: a.num("id", slot)?,
        stake_a: a.num("stake-a", 0)?,
        stake_b: a.num("stake-b", 0)?,
        not_before: a.num("not-before", 0)?,
        accept_deadline_slot: accept,
        window_slots: window,
        expiry_slot: accept + window + a.num("expiry-slots", 9_000)?,
        max_skew_s: a.num("max-skew-s", 600)? as u32,
        rule,
        q: a.num("q", 1)? as u8,
        n_neutral: neutral.len() as u8,
        name_only: a.has("name-only"),
        keys: &keys,
        strike_kind: ty(a)?,
        strike: a.get("strike")?.as_bytes(),
        query_index: 0,
        base_program: base.to_bytes(),
        template,
        name: a.get("name")?.as_bytes(),
        query: &q,
    };
    if !p.valid(&me.to_bytes()) {
        return Err(
            "the terms are refused: two parties, 1 <= q <= neutral seats <= 8, a key or --name-only, a strike the rule reads, a window".into()
        );
    }
    let a_token = a.token_or_ata("token", &me)?;
    c.send("escrow_propose", &[c.ix.propose(me, a_token, &seats, &p)])?;
    let bet = c.ix.bet(&me, &party_b, p.id);
    print!("{}", describe(&bet, &c.bet(&bet)?));
    Ok(())
}

fn accept(a: &Args) -> Res<()> {
    let c = Ctx::new(a)?;
    let bet = a.addr("bet")?;
    let d = c.bet(&bet)?;
    print!("{}", describe(&bet, &d));
    let want = a.hex32("terms-hash")?;
    if Bet(&d).key(B::TERMS_HASH) != want {
        return Err("the bet's terms are not the ones --terms-hash names".into());
    }
    let me = c.me.pubkey();
    c.send("escrow_accept", &[c.ix.accept(me, bet, a.token_or_ata("token", &me)?, &want)])
}

/// A self-proving request (the keypair its own prover) asking the bet's question, naming `--seat`.
fn request(a: &Args) -> Res<()> {
    let c = Ctx::new(a)?;
    let bet = a.addr("bet")?;
    let d = c.bet(&bet)?;
    let k = Bet(&d);
    if d[B::QUERY_INDEX] != 0 {
        return Err("this client asks a bet's question as a request's only query (query index 0)".into());
    }
    if d[B::NAME_ONLY] != 0 || d[B::N_KEYS] == 0 {
        return Err("a request pins one server key: this bet pins none (name only); pass the key with pqtlsn-sol create-request".into());
    }
    let seat = a.addr("seat")?;
    if k.seat_index(&seat.to_bytes()).is_none() {
        return Err(format!("{seat} is none of the bet's seats"));
    }
    let base = Address::new_from_array(k.key(B::BASE_PROGRAM));
    let ix = Ix::new(base);
    let (slot, _) = c.rpc.clock()?;
    let me = c.me.pubkey();
    let nonce = a.num("nonce", slot)?;
    let terms = pqtlsn_sol_wire::ix::CreateRequest {
        nonce,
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
        spki_sha256: k.key(B::KEYS),
        server_name: k.name(),
        template: k.key(B::TEMPLATE),
        template_bytes: &[],
        url: a.get("url")?.as_bytes(),
        query: k.query(),
    };
    println!("{}", crate::request_cost(0, terms.seat_fee).ok_or("the fees overflow")?);
    let ixs = crate::with_builder_token(&c.rpc, me, &[ix.create_request(me, me, a.token_or_ata("token", &me)?, seat, &terms)])?;
    c.send("create_request", &ixs)?;
    println!("request {}", ix.pdas.request(&me, nonce));
    Ok(())
}

fn submit(a: &Args) -> Res<()> {
    let c = Ctx::new(a)?;
    let bet = a.addr("bet")?;
    c.send("escrow_submit", &[c.ix.submit(c.me.pubkey(), bet, a.addr("request")?)])?;
    print!("{}", describe(&bet, &c.bet(&bet)?));
    Ok(())
}

fn concede(a: &Args) -> Res<()> {
    let c = Ctx::new(a)?;
    let bet = a.addr("bet")?;
    let d = c.bet(&bet)?;
    let k = Bet(&d);
    let me = c.me.pubkey();
    let winner = if me.to_bytes() == k.key(B::PARTY_A) { k.key(B::PARTY_B) } else { k.key(B::PARTY_A) };
    let wt = a.token_or_ata("token", &Address::new_from_array(winner))?;
    c.send("escrow_concede", &[c.ix.concede(me, bet, wt)])?;
    print!("{}", describe(&bet, &c.bet(&bet)?));
    Ok(())
}

fn settle(a: &Args) -> Res<()> {
    let c = Ctx::new(a)?;
    let bet = a.addr("bet")?;
    let d = c.bet(&bet)?;
    let k = Bet(&d);
    let (pa, pb) = (Address::new_from_array(k.key(B::PARTY_A)), Address::new_from_array(k.key(B::PARTY_B)));
    c.send("escrow_settle", &[c.ix.settle(c.me.pubkey(), bet, a.token_or_ata("a-token", &pa)?, a.token_or_ata("b-token", &pb)?)])?;
    print!("{}", describe(&bet, &c.bet(&bet)?));
    Ok(())
}

fn close(a: &Args, cancel: bool) -> Res<()> {
    let c = Ctx::new(a)?;
    let bet = a.addr("bet")?;
    let d = c.bet(&bet)?;
    let pa = Address::new_from_array(Bet(&d).key(B::PARTY_A));
    let at = a.token_or_ata("a-token", &pa)?;
    let ix = if cancel { c.ix.cancel(c.me.pubkey(), bet, at, pa) } else { c.ix.close(c.me.pubkey(), bet, at, pa) };
    c.send(if cancel { "escrow_cancel" } else { "escrow_close" }, &[ix])
}

/// `pqtlsn-sol escrow <command> ...` (the module documentation).
pub fn cli(v: &[String]) -> Res<()> {
    let a = Args::parse(v.get(1..).unwrap_or(&[]))?;
    match v.first().map(String::as_str) {
        Some("propose") => propose(&a),
        Some("accept") => accept(&a),
        Some("request") => request(&a),
        Some("submit") => submit(&a),
        Some("concede") => concede(&a),
        Some("settle") => settle(&a),
        Some("cancel") => close(&a, true),
        Some("close") => close(&a, false),
        Some("show") => {
            let rpc = Rpc::new(a.get("rpc")?);
            let bet = a.addr("bet")?;
            let (owner, d) = rpc.account(&bet)?.ok_or("no such bet")?;
            if owner != a.addr("escrow")? || d.len() != B::LEN || d[..8] != B::MAGIC {
                return Err(format!("{bet} is not a bet of the escrow program"));
            }
            print!("{}", describe(&bet, &d));
            Ok(())
        }
        _ => Err("usage: see the module documentation of sol/client/src/escrow.rs".into()),
    }
}
