//! `pqtlsn-sol`: submit sol-pqtlsn transactions to a validator.
//!
//! A prover's session directory holds `statement.bin` (482 B, `STATEMENT_LEN`), `resp_records.bin` (the response
//! records as sent on the wire, `header || ciphertext || tag` each) and `pad.bin` (the pad on the
//! released secret and its salt, 32 + 32 B). The seat's release file is
//! `masked (32) || Jorts Everyday80 signature (868)`, `masked` being `SATS_0 xor pad` and the
//! signature over the request's stored commitment (`pqtlsn_sol_wire::release::SeatRelease`); the
//! seat posts it itself.
//!
//! ```text
//! pqtlsn-sol create-seat     --rpc URL --program ID --keypair FILE --pk PKHEX --link-key HEX [--expiry-slots N | --expiry SLOT] [--genesis HEX]
//!                            (the keypair is the seat's owner: it creates the seat and is paid its fees)
//! pqtlsn-sol create-request  --rpc URL --program ID --keypair FILE --token ADDR --seat ADDR --name HOST --spki HEX
//!                            --url URL (--pointer /a/b | --range OFFSET:LEN) (--template-file FILE | --self --template HEX)
//!                            [--self] [--nonce N] [--prover-fee N] [--seat-fee N] [--prover ADDR] [--deadline-slots N]
//!                            [--claim-window N] [--type number|string|bool|raw] [--content-type T] [--max-body N]
//!                            [--require-date] [--shape joint|proved-tail|prover-tail] [--range OFFSET:LEN]
//!                            [--pay-on-match] [--check none|tags|tags-close]
//!                            [--fact at-least:N|at-most:N|equals:N|keccak256:HEX
//!                             [--subject-pointer /a/b] [--subject-type string|number|bool|raw]]
//!                            (`--self`: the keypair is its own prover, so no claim or claim window;
//!                            `--prover`: a pool request only that key may claim;
//!                            `--pay-on-match`: a pool request whose prover is paid only when every
//!                            query matched (`rq::PAY_ON_MATCH`); by default an authentic unmatched
//!                            answer (a 404, a 5xx, a dated absence) pays it too;
//!                            `--check`: the response is checked in the computation before it is
//!                            committed (`rq::CHECK`; `tags-close`: and must end in close_notify);
//!                            a committed record the check refused is FAULTED, and a pool prover
//!                            posts a bond of the seat fee and its builders' share at its claim;
//!                            `--fact` (with `--self` only: a fact is about the requester's credential)
//!                            `--shape`: how the request may be sent, `rq::REQUEST_SHAPE`; default joint;
//!                            `--template-file`: the encoded template, `pqtlsn_tls::request::encode_template`;
//!                            `--fact`: the request discloses only that predicate of the value at
//!                            `--pointer` (a decimal integer, or a string's Keccak-256), never the
//!                            response; `--subject-pointer`: a member of the same JSON object, disclosed,
//!                            naming whom the fact is about; without it the fact is about the holder
//!                            of the credential in the template)
//! pqtlsn-sol claim           --rpc URL --program ID --keypair FILE --request ADDR
//! pqtlsn-sol commit          --rpc URL --program ID --keypair FILE --request ADDR --session DIR [--finalized]
//! pqtlsn-sol release         --rpc URL --program ID --keypair FILE --request ADDR --file FILE [--legacy] [--release-only]
//!                            (a fact's release file is the signature alone, 868 B: `FactRelease`; a secret's
//!                            release is sent with the first `Open` in the same transaction, so a small response
//!                            is concluded by it, unless `--release-only` or the two do not fit one transaction)
//! pqtlsn-sol post-fact       --rpc URL --program ID --keypair FILE --request ADDR
//!                            (--file FILE | --output 0|1 [--subject TEXT] [--subject-type T] [--date UNIX])
//!                            (the submitter's `PostFact`: `--file` as `pqtlsn prove` writes it, fact.bin)
//! pqtlsn-sol fact            --rpc URL --program ID --request ADDR     (a fact request: its policy, the posted fact, whom
//!                            it is about, and whether the seat's release concluded it)
//! pqtlsn-sol open            --rpc URL --program ID --keypair FILE --request ADDR --session DIR [--wait-s N] [--legacy]
//! pqtlsn-sol settle          --rpc URL --program ID --keypair FILE --request ADDR [--prover-token ADDR]
//!                            [--requester-token ADDR] [--seat-token ADDR] [--close] (a token account of the seat's owner;
//!                            each omitted one is its party's DREGG associated token account;
//!                            `--close`, by the requester: settle, close the buffer and close the
//!                            request in one transaction)
//! pqtlsn-sol close-request   --rpc URL --program ID --keypair FILE --request ADDR [--token ADDR]
//!                            (the requester at once, anyone after CLOSE_GRACE: --token is then the
//!                            requester's token account; the rent goes back to whoever paid it)
//! pqtlsn-sol close-buffer    --rpc URL --program ID --keypair FILE --request ADDR [--submitter ADDR]
//!                            (anyone, once the request settled: the buffer's rent to its submitter;
//!                            after a lapsed claim reopened the request, the orphaned upload of
//!                            `--submitter`, by default the keypair, at once)
//! pqtlsn-sol close-seat      --rpc URL --program ID --keypair FILE --seat ADDR   (its owner)
//! pqtlsn-sol expire-seat     --rpc URL --program ID --keypair FILE --seat ADDR   (its owner: the seat's key ends now)
//! pqtlsn-sol rotate          --rpc URL --program ID --keypair FILE --seat ADDR
//!                            --new-pk HEX --expiry SLOT --sig HEX          (from `pqtlsn jorts-rotate`)
//! pqtlsn-sol show            --rpc URL --program ID --request ADDR
//! pqtlsn-sol show            --rpc URL --program ID --seat ADDR   (the seat's attestation record, every field)
//!                            (`show` and `fact` print only an account the program owns at the
//!                            request address of the requester and nonce it records)
//! pqtlsn-sol local-accounts  --out DIR --owner PUBKEY          (account files for solana-test-validator)
//! pqtlsn-sol serve          [options given to every command]   (then one command a line on standard input,
//!                            a JSON array: `["commit","--request","ADDR","--session","DIR"]`; after each
//!                            `pqtlsn-sol serve: ok` or `pqtlsn-sol serve: error STATUS`; one process
//!                            and one connection to each endpoint for all of them: `pqtlsn prove`'s)
//! pqtlsn-sol consumer-init   --rpc URL --program ID --keypair FILE --consumer PROG --name HOST --spki HEX
//!                            --template-file FILE --seat ADDR [--prover-fee N] [--seat-fee N]
//!                            [--deadline-slots N] [--claim-window N] --url URL --pointer /a/b [--type ..]
//!                            [--max-age-s N] [--require-date]
//! pqtlsn-sol consumer-ask    --rpc URL --program ID --keypair FILE --consumer PROG --nonce N --seat ADDR
//!                            --token ADDR
//! pqtlsn-sol consumer-use    --rpc URL --program ID --keypair FILE --consumer PROG --nonce N
//! pqtlsn-sol consumer-init-attested --rpc URL --program ID --keypair FILE --consumer PROG --root intel|test
//!                            --measurements HEX[,HEX..] [--min-tcb-date UNIX] [--up-to-date-only]
//!                            [--min-tcb-eval N] [--refuse-advisories N[,N..]]
//!                            [--fmspcs HEX[,HEX]] [--ppid-hashes HEX[,HEX]] [--mrowners HEX[,HEX]]
//!                            [--classical-until UNIX]
//!                            (after consumer-init --seat 11111111111111111111111111111111: any attested seat)
//! pqtlsn-sol consumer-set-attested ...the same flags (the authority replaces the whole policy)
//! pqtlsn-sol consumer-use-attested --rpc URL --program ID --keypair FILE --consumer PROG --nonce N --seat ADDR
//! pqtlsn-sol consumer-close  --rpc URL --program ID --keypair FILE --consumer PROG --nonce N --token ADDR
//!                            (its admin, once the request settled and the answer is used)
//! pqtlsn-sol demo            --rpc URL --program ID --keypair FILE --token ADDR [--size N]
//! pqtlsn-sol escrow ...      the two-sided escrow (`sol/escrow`): `sol/client/src/escrow.rs`
//! pqtlsn-sol tdx-collateral fetch|post|keep, pqtlsn-sol register-attested-seat
//!                            attested seats (Intel TDX): `sol/client/src/attest_cli.rs`
//! ```
//!
//! Every command takes `--priority-fee N` (micro-lamports a compute unit; on mainnet under load a
//! transaction without one may not land) and `--cluster mainnet|devnet` (`pqtlsn_sol_wire::cluster`): the cluster's public
//! RPC endpoint, program id, mint and builders' wallet, each where not given. Before its first
//! transaction a command asks its endpoint for the genesis hash: another cluster than the one named
//! is refused, and mainnet is refused unless `--mainnet-public-and-upgradeable` acknowledges that
//! the program there is experimental and upgradeable by its author and that every opened response is
//! public (`pqtlsn_sol_wire::cluster::MAINNET_NOTICE`).
//!
//! `open` and `release` send v1 transactions (SIMD-0385, up to 4,096 B) when the cluster has the
//! `enable_tx_v1` feature active (Agave 4.5 and later), legacy ones otherwise or with `--legacy`.
//!
//! Fees are in DREGG base units (6 decimals), absolute amounts each request sets: a prover fee paid
//! to the prover when the server's answer was opened (only when it matched, under `--pay-on-match`),
//! and a seat fee paid to the seat's owner when
//! its release lands in the release window. The defaults (prover fee 2,000 DREGG, seat fee 300
//! DREGG) make a pool request about $1.62 at DREGG $0.0007 (2026-12-09), and
//! cover every role's SOL many times over. On top of them the requester escrows the builders' fee:
//! 5% of each fee (`rq::BUILDER_BPS`, floored), paid to the builders only with a fee that is paid
//! and otherwise returned; `create-request` prints the exact total before it sends. Nothing else
//! goes to a treasury. Every account's rent goes back to whoever paid it when the account is
//! closed.
//!
//! Every command prints the compute units and bytes of each transaction it lands, and the wall
//! time from send to the commitment level it waited for.

use pqtlsn_crypto::{jorts::JortsKey, keccak::Keccak256};
use pqtlsn_sol_client::rpc::{Res, Rpc};
use pqtlsn_sol_client::{
    canned, dregg_mint, legacy_size, plan_upload, token, token_2022, v1_size, v1_transaction, Ix, Pdas, UploadTx, LEGACY_MAX, V1_MAX, WRITE_BYTES,
    WRITE_BYTES_V1,
};
use pqtlsn_sol_extract::{Query, Seg, TYPE_BOOL, TYPE_NUMBER, TYPE_RAW, TYPE_STRING};
use pqtlsn_sol_wire::account::request as rq;
use pqtlsn_sol_wire::account::seat as st;
use pqtlsn_sol_wire::fact::{self, FactBody, FactPolicy, FactSubject};
use pqtlsn_sol_wire::records::split;
use pqtlsn_sol_wire::release::SeatRelease;
use pqtlsn_sol_wire::{digest, statement::Statement};
use solana_address::Address;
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
        let mut all = pqtlsn_sol_client::compute_budget(1_400_000);
        all.extend_from_slice(ixs);
        let tx = Transaction::new_signed_with_payer(&all, Some(&self.payer.pubkey()), &[&self.payer], self.rpc.latest_blockhash()?);
        let bytes = wincode::serialize(&tx).map_err(|e| e.to_string())?;
        if bytes.len() > LEGACY_MAX {
            return Err(format!("{label}: {} B exceeds {LEGACY_MAX} B", bytes.len()));
        }
        self.submit(label, &bytes, commitment, "legacy")
    }

    /// [`Ctx::send`] as a v1 transaction when the cluster takes them ([`Ctx::v1`]).
    fn send_large(&self, label: &str, ixs: &[Instruction], commitment: &str) -> Res<(u64, usize)> {
        if !self.v1 {
            return self.send(label, ixs, commitment);
        }
        let tx = v1_transaction(ixs, &[&self.payer], self.rpc.latest_blockhash()?).map_err(|e| format!("{label}: {e}"))?;
        let bytes = wincode::serialize(&tx).map_err(|e| e.to_string())?;
        self.submit(label, &bytes, commitment, "v1")
    }

    /// Whether one transaction of the kind this cluster takes ([`Ctx::send_large`]) carries `ixs`.
    fn fits(&self, ixs: &[Instruction]) -> bool {
        let me = self.payer.pubkey();
        if self.v1 {
            v1_size(ixs, &me) <= V1_MAX
        } else {
            legacy_size(ixs, &me) <= LEGACY_MAX
        }
    }

    /// Send the transactions of one stage of an upload ([`plan_upload`]: they are independent)
    /// together, at most [`TOGETHER`] at a time, and wait for every one at `commitment`.
    fn send_stage(&self, stage: &[UploadTx], commitment: &str) -> Res<()> {
        for wave in stage.chunks(TOGETHER) {
            if let [(label, ixs)] = wave {
                self.send_large(label, ixs, commitment)?;
                continue;
            }
            let sent: Vec<Res<(u64, usize)>> = std::thread::scope(|s| {
                let running: Vec<_> = wave.iter().map(|(label, ixs)| s.spawn(move || self.send_large(label, ixs, commitment))).collect();
                running.into_iter().map(|h| h.join().unwrap_or_else(|_| Err("a sending thread panicked".into()))).collect()
            });
            sent.into_iter().collect::<Res<Vec<_>>>()?;
        }
        Ok(())
    }

    fn submit(&self, label: &str, bytes: &[u8], commitment: &str, version: &str) -> Res<(u64, usize)> {
        let t = Instant::now();
        let cu = self.rpc.send(bytes, commitment).map_err(|e| format!("{label}: {e}"))?;
        println!("{label:<16} {cu:>8} CU {:>5} B {version:<6} {:>7.2} s to {commitment}", bytes.len(), t.elapsed().as_secs_f64());
        Ok((cu, bytes.len()))
    }
}

/// Transactions of one upload stage in flight at once ([`Ctx::send_stage`]): each polls for its
/// own confirmation, and a public endpoint limits a client's request rate.
const TOGETHER: usize = 8;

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
    let statement = Statement::from_bytes(&st).map_err(|e| format!("statement.bin: {e:?}"))?;
    let buf = read(&dir, "resp_records.bin")?;
    records(&buf)?;
    let req = a.addr("request")?;
    let seat = seat_of(&c, &req)?;
    let pad_salt = read(&dir, "pad.bin")?;
    if pad_salt.len() != 64 {
        return Err("pad.bin is the pad (32) and its salt (32)".into());
    }
    let (pad, salt): ([u8; 32], [u8; 32]) = (pad_salt[..32].try_into().unwrap(), pad_salt[32..].try_into().unwrap());
    let level = if a.has("finalized") { "finalized" } else { "confirmed" };
    let me = c.payer.pubkey();
    // Decided from the chain, so that a run whose answers were lost (the transaction landed, the
    // reply did not) is finished by the next: a request that already holds this statement from
    // this submitter is not committed again, and a sealed one is done. The writes repeat safely
    // until the seal.
    let (_, d) = c.rpc.account(&req)?.ok_or("no such request")?;
    let ours = d.get(rq::SUBMITTER..rq::SUBMITTER + 32) == Some(me.as_ref())
        && d.get(rq::STATEMENT_DIGEST..rq::STATEMENT_DIGEST + 32) == Some(&statement.digest(&Keccak256)[..]);
    if ours && d.get(rq::SEALED).is_some_and(|s| *s != 0) {
        println!("commit: this statement is already committed and sealed");
        return Ok(());
    }
    let head = if ours {
        println!("commit: this statement is already committed; writing and sealing");
        Vec::new()
    } else {
        let mut head = c.ix.create_buffer(me, req, buf.len() as u32, c.rpc.rent_exempt(rq::BUFFER_HEAD + buf.len())?);
        head.push(c.ix.commit(me, req, seat, &st, buf.len() as u32));
        head
    };
    upload_and_seal(&c, &head, req, &buf, &pad, &salt, level)
}

/// After `head` (the buffer's creation and `Commit`, or nothing when they have landed), write the
/// response into the request's buffer and seal it at `level` with the pad: the seat releases on
/// the sealed buffer. In as few waits for the cluster as the transaction size allows
/// ([`plan_upload`]): one transaction when everything fits, else the head with the first bytes,
/// the middle writes together, and the last bytes with the seal.
fn upload_and_seal(c: &Ctx, head: &[Instruction], req: Address, buf: &[u8], pad: &[u8; 32], salt: &[u8; 32], level: &str) -> Res<()> {
    let me = c.payer.pubkey();
    let seal = c.ix.seal(me, req, pad, salt, buf);
    let max_write = if c.v1 { WRITE_BYTES_V1 } else { WRITE_BYTES };
    let stages = plan_upload(head, &seal, buf, max_write, |offset, bytes| c.ix.write(me, req, offset, bytes), |ixs| c.fits(ixs));
    let last = stages.len() - 1;
    for (i, stage) in stages.iter().enumerate() {
        c.send_stage(stage, if i == last { level } else { "confirmed" })?;
    }
    Ok(())
}

/// The request's seat.
fn seat_of(c: &Ctx, req: &Address) -> Res<Address> {
    let (_, d) = c.rpc.account(req)?.ok_or("no such request")?;
    Ok(Address::new_from_array(d.get(rq::SEAT..rq::SEAT + 32).ok_or("not a request")?.try_into().unwrap()))
}

/// The seat posts its release (written by the seat daemon's release command).
fn release(a: &Args) -> Res<()> {
    let c = Ctx::new(a)?;
    let f = std::fs::read(a.get("file")?).map_err(|e| format!("--file: {e}"))?;
    let req = a.addr("request")?;
    let seat = seat_of(&c, &req)?;
    // A fact's release is the signature alone, over the fact the submitter posted.
    if let Ok(sig) = <[u8; 868]>::try_from(f.as_slice()) {
        c.send_large("fact_release", &[c.ix.fact_release(c.payer.pubkey(), req, seat, &sig)], "confirmed")?;
        return show_request(&c.rpc, &c.ix.pdas, &req);
    }
    if f.len() != 32 + 868 {
        return Err("a release file is masked (32) || signature (868), or a fact's signature (868)".into());
    }
    let masked: [u8; 32] = f[..32].try_into().unwrap();
    let sig: [u8; 868] = f[32..].try_into().unwrap();
    let me = c.payer.pubkey();
    // The release and the first `Open` together (`Ix::release_and_open`): one wait for the cluster
    // where the seat's release and then somebody's open took two. If that transaction is refused
    // nothing of it landed, and the release goes alone: the release is what this seat owes.
    if !a.has("release-only") {
        let (_, d) = c.rpc.account(&req)?.ok_or("no such request")?;
        if let Some(both) = c.ix.release_and_open(me, req, seat, &masked, &sig, &d).filter(|both| c.fits(both)) {
            match c.send_large("release+open", &both, "confirmed") {
                Ok(_) => return Ok(()),
                Err(e) => eprintln!("pqtlsn-sol release: {e}; sending the release alone"),
            }
        }
    }
    c.send_large("release", &[c.ix.release(me, req, seat, &masked, &sig)], "confirmed")?;
    Ok(())
}

/// Open the request's sealed buffer from wherever opening stands (anyone may have opened some) to
/// its conclusion.
fn open_with(c: &Ctx, req: Address) -> Res<(usize, u64, usize)> {
    let (mut n, mut cu, mut max_b) = (0, 0, 0);
    loop {
        let (_, d) = c.rpc.account(&req)?.ok_or("no such request")?;
        if d[rq::STATE] != rq::RELEASED {
            return Ok((n, cu, max_b));
        }
        let buffer = Address::new_from_array(d[rq::BUFFER..rq::BUFFER + 32].try_into().unwrap());
        let budget = pqtlsn_sol_client::open_budget(usize::from(d[rq::N_QUERIES]));
        let (u, bytes) = c.send("open", &[c.ix.open(c.payer.pubkey(), req, buffer, budget)], "confirmed")?;
        n += 1;
        cu += u;
        max_b = max_b.max(bytes);
    }
}

/// Wait (up to `--wait-s`, default 120) for the request to be released, then open it; a request
/// somebody opened to its conclusion meanwhile (the seat's release carries the first `Open`,
/// `pqtlsn-sol release`) is shown as it stands.
fn open(a: &Args) -> Res<()> {
    let c = Ctx::new(a)?;
    let req = a.addr("request")?;
    let t = Instant::now();
    let wait = Duration::from_secs(a.num("wait-s", 120)?);
    loop {
        let (_, d) = c.rpc.account(&req)?.ok_or("no such request")?;
        match d[rq::STATE] {
            rq::RELEASED => break,
            rq::FULFILLED | rq::UNANSWERED | rq::NO_ANSWER | rq::FAULTED => {
                println!("released and opened after {:.2} s of waiting", t.elapsed().as_secs_f64());
                return show_request(&c.rpc, &c.ix.pdas, &req);
            }
            rq::COMMITTED if t.elapsed() < wait => std::thread::sleep(Duration::from_millis(400)),
            s => return Err(format!("request is {} , not released", state_name(s))),
        }
    }
    println!("released after {:.2} s of waiting", t.elapsed().as_secs_f64());
    let (n, cu, _) = open_with(&c, req)?;
    println!("opened in {n} transactions, {cu} CU, {:.2} s", t.elapsed().as_secs_f64());
    show_request(&c.rpc, &c.ix.pdas, &req)
}

fn state_name(s: u8) -> &'static str {
    ["OPEN", "CLAIMED", "COMMITTED", "RELEASED", "FULFILLED", "UNANSWERED", "NO_ANSWER", "EXPIRED", "FAULTED"]
        .get(usize::from(s))
        .copied()
        .unwrap_or("?")
}

/// Print the request at `req`, once it is one `pdas.program` made ([`Pdas::check_request`]).
fn show_request(rpc: &Rpc, pdas: &Pdas, req: &Address) -> Res<()> {
    let (owner, d) = rpc.account(req)?.ok_or("no such request")?;
    pdas.check_request(req, &owner, &d)?;
    let st = d[rq::STATE];
    println!("request {req}: {}", state_name(st));
    if let Some(f) = pqtlsn_sol_wire::account::fees(&d) {
        println!(
            "  fees   prover {} + seat {} + builders {} (with the prover fee {}, with the seat fee {}) = {} escrowed",
            f.prover,
            f.seat,
            f.builder(),
            f.builder_on_prover,
            f.builder_on_seat,
            f.total()
        );
    }
    let code = u32::from_le_bytes(d[rq::RESULT_CODE..rq::RESULT_CODE + 4].try_into().unwrap());
    let check = rq::check(&d).unwrap_or(0);
    if check != 0 {
        let close = if check & rq::CHECK_CLOSE != 0 { ", ending in close_notify" } else { "" };
        println!("  check  the response checked in the computation{close}; a pool prover's bond {}", rq::bond(&d).unwrap_or(0));
    }
    if st == rq::FAULTED {
        let kind = ["?", "a bad tag", "a padded record", "a content type", "an alert", "a record after close_notify", "no close_notify"];
        println!(
            "  FAULTED at record {}: {} (the submitter committed what its check refused)",
            code >> 8,
            kind.get((code & 0xff) as usize).unwrap_or(&"?")
        );
        return Ok(());
    }
    if d.get(rq::DISCLOSURE) == Some(&rq::DISCLOSE_FACT) {
        return print_fact(&d);
    }
    if let Some(ans) = pqtlsn_sol_wire::account::answer(&d) {
        println!("  value {:?}  date {}  slot {}", String::from_utf8_lossy(ans.value), ans.date_unix, ans.slot);
    } else if st >= rq::UNANSWERED {
        println!("  result code {code:#x}");
    }
    Ok(())
}

/// Print a fact request's fact: what it asks, whom it is about, what was posted, and whether the
/// seat's release concluded it (only then is it an answer).
fn print_fact(d: &[u8]) -> Res<()> {
    let (policy, body) = fact::posted(&Keccak256, d).ok_or("not a fact request, or its posted fact is not its digest")?;
    let asked = FactBody::new(policy, 1, policy.subject.then(|| FactSubject::new(1, b"?").unwrap()), 0).ok_or("policy")?.to_string();
    println!("  asks   {}", asked.split(": ").next().unwrap_or(&asked));
    println!("  about  {}", fact::about(&policy));
    match body {
        None => println!("  posted nothing yet"),
        Some(b) if d[rq::STATE] == rq::FULFILLED && d[rq::RESULT_KIND] == fact::KIND_FACT => {
            let slot = u64::from_le_bytes(d[rq::RESULT_SLOT..rq::RESULT_SLOT + 8].try_into().unwrap());
            println!("  FACT   {b}");
            println!("  released by the request's seat at slot {slot}: an answer");
        }
        Some(b) => println!("  posted {b}\n  not released by the seat: not an answer"),
    }
    if d[rq::STATE] >= rq::UNANSWERED && d[rq::STATE] != rq::FULFILLED {
        let code = u32::from_le_bytes(d[rq::RESULT_CODE..rq::RESULT_CODE + 4].try_into().unwrap());
        let why = match code {
            rq::EXPIRED_SEAT_SILENT => " (posted, but the seat released nothing)",
            rq::EXPIRED_FACT_UNPOSTED => " (the submitter posted no fact)",
            _ => "",
        };
        println!("  result code {code:#x}{why}");
    }
    Ok(())
}

/// `fact`: read a fact request.
fn show_fact(a: &Args) -> Res<()> {
    let rpc = Rpc::new(a.get("rpc")?);
    let req = a.addr("request")?;
    let (owner, d) = rpc.account(&req)?.ok_or("no such request")?;
    Pdas { program: a.addr("program")? }.check_request(&req, &owner, &d)?;
    if d.get(rq::DISCLOSURE) != Some(&rq::DISCLOSE_FACT) {
        return Err("the request discloses its response, not a fact: `show`".into());
    }
    println!("request {req}: {}", state_name(d[rq::STATE]));
    print_fact(&d)
}

/// `post-fact`: the submitter posts the fact it claims, from `--file` (`FactBody::post_bytes`, as
/// the prover writes it) or from its fields.
fn post_fact(a: &Args) -> Res<()> {
    let c = Ctx::new(a)?;
    let req = a.addr("request")?;
    let (_, d) = c.rpc.account(&req)?.ok_or("no such request")?;
    let policy = d.get(rq::FACT_POLICY..rq::FACT_POLICY + rq::FACT_POLICY_LEN).and_then(FactPolicy::from_bytes).ok_or("not a fact request")?;
    let body = if a.has("file") {
        let f = std::fs::read(a.get("file")?).map_err(|e| format!("--file: {e}"))?;
        FactBody::from_post_bytes(policy, &f).ok_or("--file: not a fact under this request's policy")?
    } else {
        let output = match a.get("output")? {
            "0" => 0,
            "1" => 1,
            _ => return Err("--output: 0 or 1".into()),
        };
        let subject = if a.has("subject") {
            let kind = if a.has("subject-type") { value_type(a, "subject-type")? } else { TYPE_STRING };
            Some(FactSubject::new(kind, a.get("subject")?.as_bytes()).ok_or("--subject: 1 to 128 bytes")?)
        } else {
            None
        };
        FactBody::new(policy, output, subject, a.num("date", 0)?)
            .ok_or("not a fact under this request's policy (--subject exactly when it names one)")?
    };
    let (b, n) = body.post_bytes();
    c.send("post_fact", &[c.ix.post_fact(c.payer.pubkey(), req, &b[..n])], "confirmed")?;
    println!("posted {body}");
    Ok(())
}

/// `--fact PREDICATE:CONSTANT` as a policy (`at-least`, `at-most`, `equals` with a decimal
/// constant; `keccak256` with 32 bytes of hex), with the subject flag under `--subject-pointer`.
fn fact_policy_of(a: &Args) -> Res<FactPolicy> {
    let (p, k) = a.get("fact")?.split_once(':').ok_or("--fact PREDICATE:CONSTANT")?;
    let (pred, constant) = match p {
        "at-least" => (fact::AT_LEAST, k.as_bytes().to_vec()),
        "at-most" => (fact::AT_MOST, k.as_bytes().to_vec()),
        "equals" => (fact::EQUALS, k.as_bytes().to_vec()),
        "keccak256" => (fact::KECCAK256, unhex(k).ok_or("--fact keccak256:HEX")?),
        _ => return Err("--fact: at-least, at-most, equals or keccak256".into()),
    };
    let policy = FactPolicy::new(pred, &constant).ok_or("--fact: a decimal constant of 1 to 20 digits without a leading zero, or 32 bytes of hex")?;
    Ok(if a.has("subject-pointer") { policy.with_subject() } else { policy })
}

/// The extractor's value type named by `--NAME` (default number).
fn value_type(a: &Args, name: &str) -> Res<u8> {
    Ok(match a.0.get(name).map_or("number", String::as_str) {
        "number" => TYPE_NUMBER,
        "string" => TYPE_STRING,
        "bool" => TYPE_BOOL,
        "raw" => TYPE_RAW,
        t => return Err(format!("--{name} {t}")),
    })
}

/// `--link-key`: a seat's ML-DSA-87 link key as its account names it, the key's Keccak-256. Given
/// as that hash (32 bytes of hex, what `pqtlsn notary-key` prints as `link key`) or as the key
/// itself (what it prints on stdout), which is hashed here.
fn link_key_arg(a: &Args) -> Res<[u8; 32]> {
    let v = unhex(a.get("link-key")?).ok_or("--link-key: hex")?;
    match v.len() {
        32 => Ok(v.try_into().expect("32 bytes")),
        2592 => Ok(st::link_key_hash(&Keccak256, &v)),
        n => Err(format!("--link-key: the Keccak-256 of the seat's ML-DSA-87 key (32 bytes) or the key (2592 bytes), not {n} bytes")),
    }
}

/// The keypair, the seat's owner, creates its seat with the Jorts key `--pk` and the link key
/// `--link-key`: the ML-DSA-87 key the seat's process answers provers with. A prover runs a
/// session for a request naming this seat only with that key, so a wrong one makes a seat nobody
/// can use, and it cannot be changed afterwards.
fn create_seat(a: &Args) -> Res<()> {
    let c = Ctx::new(a)?;
    let genesis = if a.has("genesis") { a.hex32("genesis")? } else { c.rpc.genesis_hash()? };
    let (slot, _) = c.rpc.clock()?;
    // `--expiry SLOT`: an absolute slot (the seat's address is a function of it, so another cluster's
    // copy of a seat, as the attested-seat e2e's hostile host makes, needs the very slot).
    let expiry = if a.has("expiry") { a.num("expiry", 0)? } else { slot + a.num("expiry-slots", 10_000_000)? };
    let pk: [u8; 40] = unhex(a.get("pk")?).and_then(|v| v.try_into().ok()).ok_or("--pk: a Jorts public key is 40 bytes of hex")?;
    let link = link_key_arg(a)?;
    let me = c.payer.pubkey();
    c.send("create_seat", &[c.ix.create_seat(me, &genesis, &pk, expiry, &link)], "confirmed")?;
    println!(
        "seat {} (owner {me}, expiry slot {expiry}, genesis {}, link key {})",
        c.ix.pdas.seat(&me, &genesis, &pk, expiry, &link),
        hex(&genesis),
        hex(&link)
    );
    Ok(())
}

/// The query of `--pointer`, `--type`, `--content-type`, `--max-body`, `--require-date`; with
/// `--range OFFSET:LEN`, the body bytes `OFFSET..OFFSET+LEN` instead of a JSON value.
fn query_of(a: &Args) -> Res<Query> {
    let ct = a.0.get("content-type").map_or("application/json", String::as_str);
    if let Some(r) = a.0.get("range") {
        let (off, len) = r.split_once(':').ok_or("--range OFFSET:LEN")?;
        let off: u32 = off.parse().map_err(|_| "--range: OFFSET")?;
        let len: u16 = len.parse().map_err(|_| "--range: LEN")?;
        return Query::byte_range(ct.as_bytes(), off, len, a.num("max-body", 1 << 16)? as u32, a.has("require-date"))
            .map_err(|e| format!("query: {e:?}"));
    }
    let path: Vec<String> = a.get("pointer")?.split('/').skip(1).map(str::to_string).collect();
    let segs: Vec<Seg> = path.iter().map(|p| p.parse::<u32>().map_or(Seg::Key(p.as_bytes()), Seg::Index)).collect();
    Query::json(ct.as_bytes(), &segs, value_type(a, "type")?, a.num("max-body", 1 << 16)? as u32, a.has("require-date"))
        .map_err(|e| format!("query: {e:?}"))
}

/// The subject's query of a fact request (`--subject-pointer`, `--subject-type`, default string),
/// with the value query's content type, body limit and date requirement.
fn subject_query_of(a: &Args) -> Res<Query> {
    let ct = a.0.get("content-type").map_or("application/json", String::as_str);
    let path: Vec<String> = a.get("subject-pointer")?.split('/').skip(1).map(str::to_string).collect();
    let segs: Vec<Seg> = path.iter().map(|p| p.parse::<u32>().map_or(Seg::Key(p.as_bytes()), Seg::Index)).collect();
    let ty = if a.has("subject-type") { value_type(a, "subject-type")? } else { TYPE_STRING };
    Query::json(ct.as_bytes(), &segs, ty, a.num("max-body", 1 << 16)? as u32, a.has("require-date")).map_err(|e| format!("subject query: {e:?}"))
}

/// The example consumer (`sol/consumer`) at program `--consumer`: its account, `["consumer"]`.
fn consumer_account(a: &Args) -> Res<(Address, Address)> {
    let prog = a.addr("consumer")?;
    Ok((prog, Address::find_program_address(&[pqtlsn_sol_consumer::layout::SEED], &prog).0))
}

/// `consumer-init`, by the consumer program's upgrade authority (the keypair): every term of the
/// requests it will ask, the seat it trusts, and the keypair as admin.
fn consumer_init(a: &Args) -> Res<()> {
    let c = Ctx::new(a)?;
    let (prog, consumer) = consumer_account(a)?;
    let url = a.get("url")?;
    let name = a.get("name")?.as_bytes();
    let tpl = std::fs::read(a.get("template-file")?).map_err(|e| format!("--template-file: {e}"))?;
    let mut d = vec![0u8];
    d.extend(c.ix.pdas.program.as_ref());
    d.extend((a.num("max-age-s", 600)? as u32).to_le_bytes());
    d.extend(c.payer.pubkey().as_ref());
    let (prover_fee, seat_fee) = (a.num("prover-fee", PROVER_FEE)?, a.num("seat-fee", SEAT_FEE)?);
    for v in [prover_fee, seat_fee, a.num("deadline-slots", DEADLINE_SLOTS)?, a.num("claim-window", CLAIM_WINDOW)?] {
        d.extend(v.to_le_bytes());
    }
    d.extend(a.addr("seat")?.as_ref());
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
        M::new_readonly(a.addr("seat")?, false),
        M::new(a.addr("token")?, false),
        M::new_readonly(dregg_mint(), false),
        M::new_readonly(token_2022(), false),
        M::new_readonly(pqtlsn_sol_client::SYSTEM, false),
        M::new_readonly(c.ix.pdas.program, false),
        M::new_readonly(pqtlsn_sol_client::builder_token(), false),
    ];
    let ask = Instruction { program_id: prog, accounts, data: [vec![1u8], nonce.to_le_bytes().to_vec()].concat() };
    c.send("consumer_ask", &pqtlsn_sol_client::with_builder_token(&c.rpc, c.payer.pubkey(), &[ask])?, "confirmed")?;
    println!("request {req}");
    Ok(())
}

/// `consumer-init-attested`, by the consumer program's upgrade authority, after a `consumer-init`
/// with `--seat 11111111111111111111111111111111` (no seat: any may be asked): the attested policy
/// (`sol/consumer/src/attested.rs`, `AttestWant`) at `["attested-policy"]`:
/// * the root (`--root intel|test`) and the accepted measurements (`--measurements HEX[,HEX..]`,
///   at most 4, of measurement version 2);
/// * `--min-tcb-date UNIX` (0), `--up-to-date-only`, `--min-tcb-eval N` (0: any evaluation of
///   Intel's);
/// * `--refuse-advisories N[,N..]` (at most 8; `1312` for `INTEL-SA-01312`): a seat whose TCB
///   levels list one is refused, and so is one whose advisory list is incomplete;
/// * where a seat runs, at most 2 each: `--fmspcs HEX6[,..]`, `--ppid-hashes HEX32[,..]`,
///   `--mrowners HEX48[,..]`;
/// * `--classical-until UNIX`: seats attested by ECDSA P-256 and registered after it are refused
///   (never, if absent).
///
/// The policy has no age: an answer is taken by what its seat was when it released, whatever the
/// clock says since. An answer of a platform no longer trusted is refused by this policy (a
/// measurement dropped, `--min-tcb-date` or `--min-tcb-eval` raised), old answers included.
///
/// `consumer-set-attested`, by the same authority, with the same flags: the whole policy replaced
/// in one transaction (every flag given again; what is left out takes its default). A firmware roll:
/// the new measurement added beside the old before the seat reboots; disclosure day: a measurement
/// dropped, or `--min-tcb-date` raised.
fn consumer_init_attested(a: &Args, set: bool) -> Res<()> {
    use pqtlsn_sol_consumer::attested::AttestWant;
    use pqtlsn_sol_consumer::attested_policy as P;
    let c = Ctx::new(a)?;
    let prog = a.addr("consumer")?;
    let policy = Address::find_program_address(&[P::SEED], &prog).0;
    let root = match a.get("root")? {
        "intel" => pqtlsn_sol_wire::attest::INTEL_ROOT,
        "test" => pqtlsn_sol_wire::attest::TEST_ROOT,
        _ => return Err("--root intel|test".into()),
    };
    fn hexes<const N: usize>(a: &Args, k: &str) -> Res<Vec<[u8; N]>> {
        let Some(v) = a.0.get(k) else { return Ok(Vec::new()) };
        v.split(',').map(|m| unhex(m.trim()).and_then(|v| v.try_into().ok()).ok_or(format!("--{k}: {N}-byte hex values, comma-separated"))).collect()
    }
    let ms: Vec<[u8; 32]> = hexes(a, "measurements")?;
    let advisories: Vec<u16> = match a.0.get("refuse-advisories") {
        None => Vec::new(),
        Some(v) => v
            .split(',')
            .map(|n| n.trim().parse().map_err(|_| "--refuse-advisories: INTEL-SA numbers, comma-separated".to_string()))
            .collect::<Res<_>>()?,
    };
    let fmspcs: Vec<[u8; 6]> = hexes(a, "fmspcs")?;
    let ppids: Vec<[u8; 32]> = hexes(a, "ppid-hashes")?;
    let mrowners: Vec<[u8; 48]> = hexes(a, "mrowners")?;
    let u32_of = |k: &str, default: u64| u32::try_from(a.num(k, default)?).map_err(|_| format!("--{k}: at most {}", u32::MAX));
    // The two ages an earlier build took: refused by name, not ignored.
    if let Some(k) = ["max-age-s", "max-collateral-age-s"].into_iter().find(|k| a.has(k)) {
        return Err(format!("--{k}: the attested policy has no age (an answer is judged by what its seat was when it released)"));
    }
    let want = AttestWant {
        root,
        measurements: &ms,
        min_tcb_date: a.num("min-tcb-date", 0)? as i64,
        up_to_date_only: a.has("up-to-date-only"),
        min_tcb_eval: u32_of("min-tcb-eval", 0)?,
        refused_advisories: &advisories,
        fmspcs: &fmspcs,
        ppid_hashes: &ppids,
        mrowners: &mrowners,
        classical_until: if a.has("classical-until") { a.num("classical-until", 0)? as i64 } else { i64::MAX },
    };
    let mut body = [0u8; P::INIT_MAX];
    let n = P::init_data(&want, &mut body).ok_or(format!(
        "the policy holds 1 to {} measurements, at most {} advisories and at most {} each of FMSPCs, PPID hashes and MROWNERs",
        P::MAX_MEASUREMENTS,
        P::MAX_ADVISORIES,
        P::MAX_PINS
    ))?;
    let d = [&[if set { 6u8 } else { 4 }][..], &body[..n]].concat();
    let mut accounts = vec![
        solana_instruction::AccountMeta::new(c.payer.pubkey(), true),
        solana_instruction::AccountMeta::new(policy, false),
        solana_instruction::AccountMeta::new_readonly(pqtlsn_sol_client::SYSTEM, false),
        solana_instruction::AccountMeta::new_readonly(pqtlsn_sol_client::program_data(&prog), false),
    ];
    if set {
        accounts.remove(2);
    }
    let what = if set { "consumer_set_attested" } else { "consumer_init_attested" };
    c.send(what, &[Instruction { program_id: prog, accounts, data: d }], "confirmed")?;
    println!("policy {policy}");
    Ok(())
}

/// `consumer-use-attested`, by anyone: the consumer takes request `(consumer, --nonce)`'s answer if
/// the seat that released it (`--seat`, the request's) is attested under the consumer's policy.
/// The consumer reads that seat's attestation account, not the seat: the answer of a seat that
/// has expired or closed since is taken all the same.
fn consumer_use_attested(a: &Args) -> Res<()> {
    use pqtlsn_sol_consumer::layout as L;
    let c = Ctx::new(a)?;
    let (prog, consumer) = consumer_account(a)?;
    let nonce = a.num("nonce", 0)?;
    let seat = a.addr("seat")?;
    let policy = Address::find_program_address(&[pqtlsn_sol_consumer::attested_policy::SEED], &prog).0;
    let accounts = vec![
        solana_instruction::AccountMeta::new(consumer, false),
        solana_instruction::AccountMeta::new_readonly(c.ix.pdas.request(&consumer, nonce), false),
        solana_instruction::AccountMeta::new_readonly(policy, false),
        solana_instruction::AccountMeta::new_readonly(pqtlsn_sol_client::attest::attestation_address(&c.ix.pdas.program, &seat), false),
    ];
    c.send(
        "consumer_use_attested",
        &[Instruction { program_id: prog, accounts, data: [vec![5u8], nonce.to_le_bytes().to_vec()].concat() }],
        "confirmed",
    )?;
    let (_, d) = c.rpc.account(&consumer)?.ok_or("no consumer account")?;
    let u = |at: usize| u64::from_le_bytes(d[at..at + 8].try_into().unwrap());
    println!("consumer price {} micro, date {}, slot {}", u(L::PRICE_MICRO), u(L::PRICE_DATE), u(L::PRICE_SLOT));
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

fn create_request(a: &Args) -> Res<()> {
    let c = Ctx::new(a)?;
    let value = query_of(a)?;
    let fact_policy = if a.has("fact") { Some(fact_policy_of(a)?) } else { None };
    let mut q = value.encode().to_vec();
    if let Some(p) = fact_policy {
        // The program refuses what the fact protocol cannot serve (`Query::serves_fact`); say why.
        if !value.serves_fact(None, p.value_type()) {
            let want = if p.value_type() == TYPE_NUMBER { "number" } else { "string" };
            return Err(format!("--fact: this predicate reads a JSON {want}: --pointer with --type {want}"));
        }
    }
    if fact_policy.is_some_and(|p| p.subject) {
        let subject = subject_query_of(a)?;
        if !value.same_object(&subject) {
            return Err("--subject-pointer: a member of the same JSON object as --pointer (/a/value and /a/owner)".into());
        }
        q.extend(subject.encode());
    } else if a.has("subject-pointer") {
        return Err("--subject-pointer is for a --fact request".into());
    }
    let (slot, _) = c.rpc.clock()?;
    let nonce = a.num("nonce", slot)?;
    let me = c.payer.pubkey();
    let seat = a.addr("seat")?;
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
        deadline_slot: slot + a.num("deadline-slots", DEADLINE_SLOTS)?,
        claim_window: if own { 0 } else { a.num("claim-window", CLAIM_WINDOW)? },
        mode: if own { rq::MODE_SELF } else { rq::MODE_POOL },
        shape: match if a.has("shape") { a.get("shape")? } else { "joint" } {
            "joint" => rq::SHAPE_JOINT,
            "proved-tail" => rq::SHAPE_PROVED_TAIL,
            "prover-tail" => rq::SHAPE_PROVER_TAIL,
            _ => return Err("--shape: joint, proved-tail or prover-tail".into()),
        },
        disclosure: if fact_policy.is_some() { rq::DISCLOSE_FACT } else { rq::DISCLOSE_FULL },
        prover_pay: if a.has("pay-on-match") {
            if own {
                return Err("--pay-on-match is for a pool request; a --self request pays no prover".into());
            }
            rq::PAY_ON_MATCH
        } else {
            rq::PAY_ON_ANSWER
        },
        check: match if a.has("check") { a.get("check")? } else { "none" } {
            "none" => 0,
            "tags" => rq::CHECK_TAGS,
            "tags-close" => rq::CHECK_TAGS | rq::CHECK_CLOSE,
            _ => return Err("--check: none, tags or tags-close".into()),
        },
        fact_policy: fact_policy.map_or([0; rq::FACT_POLICY_LEN], |p| p.to_bytes()),
        prover: if a.has("prover") {
            if own {
                return Err("--prover names a pool request's prover; a --self request has none".into());
            }
            a.addr("prover")?.to_bytes()
        } else {
            [0; 32]
        },
        spki_sha256: a.hex32("spki")?,
        server_name: a.get("name")?.as_bytes(),
        template,
        template_bytes: &tpl,
        url: a.get("url")?.as_bytes(),
        query: &q,
    };
    // The policy asked, by the one table the program decides by (`pqtlsn_sol_wire::combos`):
    // refused here with the table's message, before anything is signed.
    if let Some(why) = terms.refusal() {
        return Err(why.into());
    }
    println!("{}", pqtlsn_sol_client::request_cost(terms.prover_fee, terms.seat_fee).ok_or("the fees overflow")?);
    if terms.check & rq::CHECK_TAGS != 0 && !own {
        let bond = terms.seat_fee + rq::builder_share(terms.seat_fee);
        println!("check: the claiming prover posts a bond of {bond} (the seat fee and its builders' share), yours if it commits a record its check refused");
    }
    let ixs = pqtlsn_sol_client::with_builder_token(&c.rpc, me, &[c.ix.create_request(me, me, a.addr("token")?, seat, &terms)])?;
    // One transaction carries the request (a long template, URL or several queries pass a legacy
    // transaction's 1,232 B): refused here, before signing, if it cannot.
    let room = pqtlsn_sol_client::template_room(&ixs, &me, tpl.len());
    if c.v1 && tpl.len() > room {
        return Err(format!(
            "a template of {} B does not fit the transaction that creates this request: with this server name, URL and queries it carries at most {room} B",
            tpl.len()
        ));
    }
    c.send_large("create_request", &ixs, "confirmed")?;
    println!("request {}", c.ix.pdas.request(&me, nonce));
    if let Some(p) = fact_policy {
        // Whom the fact is about, said where it is created.
        println!("fact request: {}", fact::about(&p));
    }
    Ok(())
}

fn claim(a: &Args) -> Res<()> {
    let c = Ctx::new(a)?;
    let req = a.addr("request")?;
    let (_, d) = c.rpc.account(&req)?.ok_or("no such request")?;
    // Under the response check the claim posts the bond from the payer's DREGG account.
    let ix = c.ix.claim_for(c.payer.pubkey(), req, &d).ok_or("not a request")?;
    // A seat may read the claim at finalized commitment before it runs a session.
    c.send("claim", &[ix], "finalized")?;
    Ok(())
}

/// Post a seat's root rotation signed by its current key (`pqtlsn jorts-rotate`).
fn rotate(a: &Args) -> Res<()> {
    let c = Ctx::new(a)?;
    let pk: [u8; 40] = unhex(a.get("new-pk")?).and_then(|v| v.try_into().ok()).ok_or("--new-pk: 40 bytes of hex")?;
    let sig = unhex(a.get("sig")?).filter(|s| s.len() == 868).ok_or("--sig: 868 bytes of hex")?;
    c.send("rotate", &[c.ix.rotate_seat_root(c.payer.pubkey(), a.addr("seat")?, &pk, a.num("expiry", 0)?, &sig)], "confirmed")?;
    Ok(())
}

/// The DREGG (Token-2022) associated token account of `owner`.
fn ata(owner: &Address) -> Address {
    let program: Address = "ATokenGPvbdGVxr1b2hvZbsiqW5xWH25efTNsLJA8knL".parse().expect("ATA program id");
    Address::find_program_address(&[owner.as_ref(), token_2022().as_ref(), dregg_mint().as_ref()], &program).0
}

/// `--NAME`, or the associated token account of `owner` when it is omitted.
fn token_or_ata(a: &Args, name: &str, owner: &Address) -> Res<Address> {
    if a.0.contains_key(name) {
        a.addr(name)
    } else {
        Ok(ata(owner))
    }
}

/// Settle; each token account omitted is the DREGG associated token account of its party (the
/// prover that submitted, the requester, the seat's owner), read from the request and the seat.
fn settle(a: &Args) -> Res<()> {
    let c = Ctx::new(a)?;
    let req = a.addr("request")?;
    let seat = seat_of(&c, &req)?;
    let (_, d) = c.rpc.account(&req)?.ok_or("no such request")?;
    let at = |o: usize| d.get(o..o + 32).map(|b| Address::new_from_array(b.try_into().unwrap())).ok_or("not a request");
    let (_, sd) = c.rpc.account(&seat)?.ok_or("no such seat")?;
    // A closed seat's tombstone keeps its owner, who is paid for a release made before the close.
    let owner = st::owner(&sd).map(Address::new_from_array).ok_or("not a seat, live or closed")?;
    // The builders' share goes where the request stored at creation (review F3).
    let ix = c.ix.settle_to(
        req,
        seat,
        token_or_ata(a, "prover-token", &at(rq::SUBMITTER)?)?,
        token_or_ata(a, "requester-token", &at(rq::REQUESTER)?)?,
        token_or_ata(a, "seat-token", &owner)?,
        pqtlsn_sol_client::builder_token_of(&d),
    );
    if !a.has("close") {
        c.send("settle", &[ix], "confirmed")?;
        return show_request(&c.rpc, &c.ix.pdas, &req);
    }
    // `--close`: the requester settles, closes the buffer and closes the request in one
    // transaction (one wait for the cluster where three commands take three). The program takes
    // `CloseBuffer` and the requester's `CloseRequest` as soon as the request is settled, so it
    // takes them after `Settle` in the same transaction; if any of the three fails, none lands.
    let me = c.payer.pubkey();
    if at(rq::REQUESTER)? != me {
        return Err("--close: only the requester closes a request at once; settle, and close it after CLOSE_GRACE".into());
    }
    let mut ixs = vec![ix];
    ixs.extend(c.ix.close_settled(me, req, &d, token_or_ata(a, "requester-token", &me)?).ok_or("not a request")?);
    c.send("settle+close", &ixs, "confirmed")?;
    println!("request {req}: settled and closed");
    Ok(())
}

/// The account a request recorded as the payer of its rent.
fn rent_payer(c: &Ctx, req: &Address) -> Res<Address> {
    let (_, d) = c.rpc.account(req)?.ok_or("no such request")?;
    Ok(Address::new_from_array(d[rq::PAYER..rq::PAYER + 32].try_into().map_err(|_| "not a request")?))
}

/// Close a settled request: the requester at once, anyone after `CLOSE_GRACE`; its buffer first,
/// if still open (rent to the submitter). Escrow residue to `--token` (a token account of the
/// requester), rent to its payer.
fn close_request(a: &Args) -> Res<()> {
    let c = Ctx::new(a)?;
    let req = a.addr("request")?;
    let (_, d) = c.rpc.account(&req)?.ok_or("no such request")?;
    let requester = d.get(rq::REQUESTER..rq::REQUESTER + 32).map(|b| Address::new_from_array(b.try_into().unwrap())).ok_or("not a request")?;
    let token = token_or_ata(a, "token", &requester)?;
    c.send("close_request", &c.ix.close_settled(c.payer.pubkey(), req, &d, token).ok_or("not a request")?, "confirmed")?;
    Ok(())
}

/// Anyone, once the request settled: its buffer's rent back to the submitter that made it
/// (`CloseRequest` waits for this). The orphan of a claim that lapsed unsealed (the reopened
/// request records no submitter) closes at once: `--submitter`, by default the keypair.
fn close_buffer(a: &Args) -> Res<()> {
    let c = Ctx::new(a)?;
    let req = a.addr("request")?;
    let (_, d) = c.rpc.account(&req)?.ok_or("no such request")?;
    let submitter = if a.has("submitter") { Some(a.addr("submitter")?) } else { None };
    c.send("close_buffer", &[c.ix.close_buffer_for(req, &d, submitter, c.payer.pubkey()).ok_or("not a request")?], "confirmed")?;
    Ok(())
}

/// The owner closes its seat, leaving the tombstone.
fn close_seat(a: &Args) -> Res<()> {
    let c = Ctx::new(a)?;
    c.send("close_seat", &[c.ix.close_seat(c.payer.pubkey(), a.addr("seat")?)], "confirmed")?;
    Ok(())
}

/// `expire-seat`, by its owner: the seat's key is dead from this slot (`ExpireSeat`), so no
/// consumer accepts it and no release of its lands; how an operator ends a seat at once.
fn expire_seat(a: &Args) -> Res<()> {
    let c = Ctx::new(a)?;
    c.send("expire_seat", &[c.ix.expire_seat(c.payer.pubkey(), a.addr("seat")?)], "confirmed")?;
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
/// mint address (never on mainnet itself), a token account of `--owner`, the builders' account, and
/// with `--prover ADDR` that key's associated DREGG account (a pool prover's, for its bonds).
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
    // The builders' account the program's build names (`SOL_PQTLSN_BUILDER`), which a request needs.
    let builders = pqtlsn_sol_client::builder_token();
    write("builders.json", &builders, token::associated_account(&mint, &pqtlsn_sol_client::builder_owner(), 0))?;
    // A pool prover's associated account, which a checked request's claim posts its bond from.
    if a.has("prover") {
        let prover = a.addr("prover")?;
        let ata = pqtlsn_sol_client::associated_token(&prover, &mint);
        write("prover_token.json", &ata, token::associated_account(&mint, &prover, 500_000_000_000))?;
    }
    Ok(())
}

/// The whole flow against a validator with a canned session: a seat owned by the keypair, a
/// request whose requester is its own prover, commit, the seat's release, open, settle (the seat
/// fee to the keypair as the seat's owner), close.
fn demo(a: &Args) -> Res<()> {
    let c = Ctx::new(a)?;
    let me = c.payer.pubkey();
    let tok = a.addr("token")?;
    let size: usize = a.0.get("size").map(|s| s.parse().unwrap_or(1024)).unwrap_or(1024);
    let genesis = c.rpc.genesis_hash()?;
    let (name, spki) = (b"api.example.com".as_slice(), [0x5a; 32]);
    let server_id = digest::server_id(&Keccak256, name, &spki).unwrap();
    eprintln!("generating the seat's Jorts Everyday80 key (about a million Keccak calls)...");
    let key = JortsKey::generate([1; 32], [0x40; 20]);
    let (slot, unix) = c.rpc.clock()?;
    let expiry = slot + 1_000_000;
    // No session runs here, so no process answers under the seat's link key: a name for it only.
    let link = st::link_key_hash(&Keccak256, b"pqtlsn-sol demo: no link");
    c.send("create_seat", &[c.ix.create_seat(me, &genesis, &key.public_key(), expiry, &link)], "confirmed")?;
    let seat = c.ix.pdas.seat(&me, &genesis, &key.public_key(), expiry, &link);
    let q = Query::json(b"application/json", &[Seg::Key(b"data"), Seg::Key(b"price")], TYPE_NUMBER, 1 << 20, true).unwrap();
    let nonce = slot;
    let template = [0x7e; 32];
    let q = q.encode();
    let terms = pqtlsn_sol_wire::ix::CreateRequest {
        nonce,
        prover_fee: 0,
        seat_fee: 300_000,
        deadline_slot: slot + 3_000,
        claim_window: 0,
        mode: rq::MODE_SELF,
        shape: pqtlsn_sol_wire::account::request::SHAPE_JOINT,
        disclosure: pqtlsn_sol_wire::account::request::DISCLOSE_FULL,
        prover_pay: rq::PAY_ON_ANSWER,
        check: 0,
        fact_policy: [0; pqtlsn_sol_wire::account::request::FACT_POLICY_LEN],
        prover: [0; 32],
        spki_sha256: spki,
        server_name: name,
        template,
        template_bytes: &[],
        url: b"https://api.example.com/v1/price?symbol=DREGG",
        query: &q,
    };
    // The requester is its own prover: the request is claimed by it at creation.
    println!("{}", pqtlsn_sol_client::request_cost(terms.prover_fee, terms.seat_fee).ok_or("the fees overflow")?);
    let ixs = pqtlsn_sol_client::with_builder_token(&c.rpc, me, &[c.ix.create_request(me, me, tok, seat, &terms)])?;
    c.send("create_request", &ixs, "finalized")?;
    let req = c.ix.pdas.request(&me, nonce);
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
        time_unix: unix as u64,
    };
    let s = canned::session(&ctx, sats, [nonce as u8; 32], canned::records(&spec, &sats));
    // A seat whose operator waits for finality releases only then: wait for it as it would.
    let mut ixs = c.ix.create_buffer(me, req, s.buffer().len() as u32, c.rpc.rent_exempt(rq::BUFFER_HEAD + s.buffer().len())?);
    ixs.push(c.ix.commit(me, req, seat, &s.statement.to_bytes(), s.buffer().len() as u32));
    c.send("commit", &ixs, "confirmed")?;
    upload_and_seal(&c, &[], req, &s.buffer(), &s.pad, &s.salt, "finalized")?;
    let rel = SeatRelease {
        program_id: c.ix.pdas.program.to_bytes(),
        request: req.to_bytes(),
        statement_digest: s.statement.digest(&Keccak256),
        resp_commit: s.resp_commit,
        n_records: s.records.len() as u32,
        masked: s.masked(),
    };
    let leaf = (slot % 1000) as u32;
    let sig = key.sign(leaf, &rel.digest(&Keccak256), &[0; 20]).ok_or("sign")?;
    c.send("release", &[c.ix.release(me, req, seat, &rel.masked, &sig)], "confirmed")?;
    let (n, cu, max_b) = open_with(&c, req)?;
    println!("response {} B in {} records: {n} open transactions, {cu} CU, at most {max_b} B each", resp.len(), s.records.len());
    show_request(&c.rpc, &c.ix.pdas, &req)?;
    // Concluded by the seat's release: it settles at once.
    c.send("settle", &[c.ix.settle(req, seat, tok, tok, tok)], "confirmed")?;
    // The buffer, then the request (review K5: `CloseRequest` refuses while the buffer is open).
    let (_, d) = c.rpc.account(&req)?.ok_or("no such request")?;
    c.send("close_request", &c.ix.close_settled(me, req, &d, tok).ok_or("not a request")?, "confirmed")?;
    Ok(())
}

/// A command's failure: its exit status (2: its options do not parse) and what went wrong.
type Fail = (i32, String);

/// Run `cmd` with its options `opts` (through [`pqtlsn_sol_client::cluster::prepare`] already).
fn run(cmd: &str, opts: &[String]) -> Result<(), Fail> {
    let status = |r: Res<()>| r.map_err(|e| (1, e));
    match cmd {
        "feeds" => return status(pqtlsn_sol_client::feeds::cli(opts)),
        "tdx-collateral" => return status(pqtlsn_sol_client::attest_cli::tdx_collateral(opts)),
        "register-attested-seat" => return status(pqtlsn_sol_client::attest_cli::register_attested_seat(opts)),
        "escrow" => return status(pqtlsn_sol_client::escrow::cli(opts)),
        _ => {}
    }
    let a = Args::parse(opts).map_err(|e| (2, e))?;
    status(match cmd {
        "create-seat" => create_seat(&a),
        "create-request" => create_request(&a),
        "claim" => claim(&a),
        "commit" => commit(&a),
        "release" => release(&a),
        "post-fact" => post_fact(&a),
        "fact" => show_fact(&a),
        "open" => open(&a),
        "settle" => settle(&a),
        "close-request" => close_request(&a),
        "close-buffer" => close_buffer(&a),
        "close-seat" => close_seat(&a),
        "expire-seat" => expire_seat(&a),
        "consumer-close" => consumer_close(&a),
        "rotate" => rotate(&a),
        "show" if a.has("seat") => {
            (|| pqtlsn_sol_client::attest_cli::show_attested_seat(&Rpc::new(a.get("rpc")?), &a.addr("program")?, &a.addr("seat")?))()
        }
        "show" => a.addr("request").and_then(|r| show_request(&Rpc::new(a.get("rpc")?), &Pdas { program: a.addr("program")? }, &r)),
        "local-accounts" => local_accounts(&a),
        "demo" => demo(&a),
        "consumer-init" => consumer_init(&a),
        "consumer-ask" => consumer_ask(&a),
        "consumer-use" => consumer_use(&a),
        "consumer-init-attested" => consumer_init_attested(&a, false),
        "consumer-set-attested" => consumer_init_attested(&a, true),
        "consumer-use-attested" => consumer_use_attested(&a),
        _ => Err("usage: see the module documentation of src/bin/pqtlsn-sol.rs".into()),
    })
}

/// What `serve` prints after a command that succeeded; after one that failed, this with ` error`
/// and the status the command alone would exit with.
const SERVE_DONE: &str = "pqtlsn-sol serve: ok";
const SERVE_FAILED: &str = "pqtlsn-sol serve: error";

/// `pqtlsn-sol serve [options]`: one command per line of standard input, a JSON array of strings
/// (the command, then its own options), run with `options` before its own (its own win); each
/// prints what it prints alone, then one line, [`SERVE_DONE`] or [`SERVE_FAILED`] and the status,
/// its error on standard error as alone; `[]` runs nothing and prints [`SERVE_DONE`]. Until
/// standard input ends. One process for many commands
/// keeps its connection to each endpoint and asks once what does not change while it runs (the
/// cluster check before the first transaction, whether the cluster takes v1 transactions):
/// `pqtlsn prove` sends every command of a request through one. `--cluster`, `--priority-fee` and
/// the mainnet acknowledgement are given to `serve`, never on a line.
fn serve(common: &[String]) -> Result<(), Fail> {
    use std::io::{BufRead, Write};
    let process_wide = ["--cluster".to_string(), "--priority-fee".to_string(), format!("--{}", pqtlsn_sol_wire::cluster::MAINNET_ACK_FLAG)];
    for line in std::io::stdin().lock().lines() {
        let line = line.map_err(|e| (1, format!("standard input: {e}")))?;
        if line.trim().is_empty() {
            continue;
        }
        let r =
            serde_json::from_str::<Vec<String>>(&line).map_err(|e| (2, format!("serve: a line is a JSON array of strings ({e})"))).and_then(|v| {
                // `[]` runs nothing: what a client sends to learn that serve is there.
                let Some((cmd, own)) = v.split_first() else { return Ok(()) };
                if cmd == "serve" || own.iter().any(|o| process_wide.contains(o)) {
                    return Err((2, format!("serve: {} are given to serve itself, and serve runs no serve", process_wide.join(", "))));
                }
                run(cmd, &common.iter().chain(own).cloned().collect::<Vec<_>>())
            });
        let mut out = std::io::stdout().lock();
        match r {
            Ok(()) => writeln!(out, "{SERVE_DONE}"),
            Err((status, e)) => {
                eprintln!("error: {e}");
                writeln!(out, "{SERVE_FAILED} {status}")
            }
        }
        .and_then(|()| out.flush())
        .map_err(|e| (1, format!("standard output: {e}")))?;
    }
    Ok(())
}

fn main() {
    let mut v: Vec<String> = std::env::args().collect();
    let mut opts = v.split_off(2.min(v.len()));
    if let Err(e) = pqtlsn_sol_client::cluster::prepare(&mut opts) {
        eprintln!("error: {e}");
        std::process::exit(2);
    }
    let cmd = v.get(1).map_or("", String::as_str);
    let r = if cmd == "serve" { serve(&opts) } else { run(cmd, &opts) };
    if let Err((status, e)) = r {
        eprintln!("error: {e}");
        std::process::exit(status);
    }
}
