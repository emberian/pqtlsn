//! `pqtlsn seat-attestation quote|register|verify|show`: an attested seat's TDX quote, made inside
//! the guest, checked off-chain, registered on chain from this binary alone (the seat image ships
//! no `pqtlsn-sol`), and read back as a consumer reads it (`docs/DESIGN.md`, "Attested seats").
//!
//! * `quote` (inside a TD): `REPORTDATA = binding::report_data(program, genesis, Jorts key,
//!   Keccak-256(ML-DSA-87 link key), slot hash)`, then a quote from configfs-tsm, written to
//!   `--out`. The slot hash is the cluster's newest (`--rpc`) or the one given (`--slot-hash`):
//!   the program registers a quote only while the hash it binds is among the last 512 slots'.
//! * `verify`: the full DCAP check (`pqtlsn_attest::host::check_quote[_under]`) against Intel's
//!   collateral (dcap-qvl JSON, as `pqtlsn-sol tdx-collateral fetch` writes it) and the binding of
//!   the seat's key; prints what passed, the measurement and the root, as JSON.
//! * `register`: one v1 transaction, `CreateSeat` (with `--create`) + the secp256r1 precompile
//!   instruction + `RegisterAttestedSeat`, built and sent with `pqtlsn_mpc::soltx` through agreeing
//!   RPC endpoints. The collateral it is checked against must be on chain already
//!   (`pqtlsn-sol tdx-collateral post`, permissionless).
//! * `show`: the seat and its attestation account read through an `RpcChain`, decoded, and
//!   `pqtlsn_sol_wire::attest::attested_seat` run under Intel's root and the test root.

use clap::Subcommand;
use pqtlsn_attest::host::{CollateralV3, HostSha};
use pqtlsn_mpc::chain::{base58, base58_decode, ChainView, Cluster, Commitment, RpcChain};
use pqtlsn_mpc::soltx::{self, Keypair};
use pqtlsn_sol_wire::account::seat as st;
use pqtlsn_sol_wire::attest::{self as wa, attestation as at};
use serde_json::json;

#[derive(Subcommand)]
pub enum Cmd {
    /// Inside a TD: a quote binding the seat's keys for this program and cluster.
    Quote {
        /// The program the seat serves (base58).
        #[arg(long)]
        program: String,
        /// The cluster's genesis hash (base58 or hex).
        #[arg(long)]
        genesis: String,
        /// The Jorts public key (40 bytes hex), or `--jorts-seed-file`.
        #[arg(long)]
        jorts_pk: Option<String>,
        /// The ML-DSA-87 link public key (hex), or `--seed-file`.
        #[arg(long)]
        link_key: Option<String>,
        /// The seat's ML-DSA seed file (hex), as the daemon's `identity.seed_file`.
        #[arg(long)]
        seed_file: Option<String>,
        /// The seat's Jorts seed file (hex), as the daemon's `identity.jorts_seed_file`.
        #[arg(long)]
        jorts_seed_file: Option<String>,
        /// RPC endpoints (comma-separated, distinct hosts) to read the newest slot hash from; the
        /// slot is printed, for `register --slot`. Or `--slot-hash`.
        #[arg(long)]
        rpc: Option<String>,
        /// The slot hash the quote binds (32 bytes, base58 or hex), read elsewhere.
        #[arg(long)]
        slot_hash: Option<String>,
        #[arg(long)]
        out: String,
    },
    /// Register a quote: one transaction, CreateSeat (with --create) + precompile + RegisterAttestedSeat.
    Register {
        /// RPC endpoints (comma-separated, distinct hosts): every read and the landing must agree.
        #[arg(long)]
        rpc: String,
        #[arg(long)]
        program: String,
        #[arg(long)]
        quote: String,
        /// The seat's owner (a Solana CLI keypair file): signs, pays unless --payer.
        #[arg(long)]
        owner: String,
        /// A fee payer (keypair file) other than the owner.
        #[arg(long)]
        payer: Option<String>,
        /// The `host:port` hint recorded with the attestation (at most 64 bytes; not attested).
        #[arg(long)]
        endpoint: String,
        /// The seat's Jorts public key (40 bytes hex): the one the quote binds.
        #[arg(long)]
        pk: String,
        /// Keccak-256 of the seat's ML-DSA-87 link key (32 bytes hex).
        #[arg(long)]
        link_key_hash: String,
        /// The slot whose hash the quote binds (what `quote --rpc` printed).
        #[arg(long)]
        slot: u64,
        /// The seat (base58), if it exists; else `--create`.
        #[arg(long)]
        seat: Option<String>,
        /// Create the seat in the same transaction.
        #[arg(long)]
        create: bool,
        /// With `--create`: the key's lifetime in slots from now.
        #[arg(long, default_value_t = 10_000_000)]
        expiry_slots: u64,
        /// The cluster's genesis hash (base58 or hex); default: what the endpoints agree on.
        #[arg(long)]
        genesis: Option<String>,
        /// `intel`, or `test` for a program built with `attest-test-root`.
        #[arg(long, default_value = "intel")]
        root: String,
        /// Wait for `finalized` (default `confirmed`).
        #[arg(long)]
        finalized: bool,
        /// Send even if the quote does not bind --pk and --link-key-hash here, so the program's
        /// own refusal shows (a test of a hostile host's replay).
        #[arg(long)]
        no_local_check: bool,
    },
    /// Check a quote off-chain and print what it attests.
    Verify {
        /// `tdx` (the on-chain check, here); `snp` and `nitro` are off-chain only.
        #[arg(long, default_value = "tdx")]
        platform: String,
        /// tdx: the quote.
        #[arg(long)]
        quote: Option<String>,
        /// tdx: Intel's collateral, dcap-qvl JSON (`pqtlsn-sol tdx-collateral fetch`).
        #[arg(long)]
        collateral: Option<String>,
        #[arg(long)]
        program: String,
        /// The cluster's genesis hash (base58 or hex); tdx: required; snp, nitro: default what the
        /// endpoints agree on.
        #[arg(long)]
        genesis: Option<String>,
        /// tdx: the seat's Jorts public key (40 bytes hex).
        #[arg(long)]
        pk: Option<String>,
        /// tdx: Keccak-256 of the seat's ML-DSA-87 link key (32 bytes hex).
        #[arg(long)]
        link_key_hash: Option<String>,
        /// The check's time (Unix seconds); default now.
        #[arg(long)]
        now: Option<i64>,
        /// tdx: `intel`, or `test` (the test PKI's throwaway root: proves plumbing, not a TEE).
        #[arg(long, default_value = "intel")]
        root: String,
        /// snp, nitro: RPC endpoints (comma-separated, distinct hosts) to read the seat and its
        /// document record from, at finalized.
        #[arg(long)]
        rpc: Option<String>,
        /// snp, nitro: the seat (base58).
        #[arg(long)]
        seat: Option<String>,
        #[command(flatten)]
        off: crate::seat_attestation_offchain::OffchainArgs,
    },
    /// Read a seat's attestation from the chain, decoded, and whether a consumer would accept it.
    Show {
        /// RPC endpoints (comma-separated, distinct hosts).
        #[arg(long)]
        rpc: String,
        #[arg(long)]
        program: String,
        #[arg(long)]
        seat: String,
        /// The cluster's genesis hash (base58 or hex); default: what the endpoints agree on.
        #[arg(long)]
        genesis: Option<String>,
    },
}

pub fn run(cmd: Cmd) -> Result<(), String> {
    match cmd {
        Cmd::Quote { program, genesis, jorts_pk, link_key, seed_file, jorts_seed_file, rpc, slot_hash, out } => {
            quote(&program, &genesis, jorts_pk, link_key, seed_file, jorts_seed_file, rpc.as_deref(), slot_hash.as_deref(), &out)
        }
        Cmd::Register {
            rpc,
            program,
            quote,
            owner,
            payer,
            endpoint,
            pk,
            link_key_hash,
            slot,
            seat,
            create,
            expiry_slots,
            genesis,
            root,
            finalized,
            no_local_check,
        } => {
            let r = Registration { endpoint, pk, link_key_hash, slot, seat, create, expiry_slots, genesis, root, finalized, no_local_check };
            register(&rpc, &program, &quote, &owner, payer.as_deref(), &r)
        }
        Cmd::Verify { platform, quote, collateral, program, genesis, pk, link_key_hash, now, root, rpc, seat, off } => match platform.as_str() {
            "tdx" => {
                let need = |v: Option<String>, f: &str| v.ok_or(format!("--platform tdx needs --{f}"));
                let (quote, collateral, genesis) = (need(quote, "quote")?, need(collateral, "collateral")?, need(genesis, "genesis")?);
                verify_tdx(&quote, &collateral, &program, &genesis, &need(pk, "pk")?, &need(link_key_hash, "link-key-hash")?, now, &root)
            }
            // P-384: off-chain only, through the seat's document record.
            "snp" | "nitro" => {
                crate::seat_attestation_offchain::run(&platform, rpc.as_deref(), &program, genesis.as_deref(), seat.as_deref(), now, &off)
            }
            p => Err(format!("--platform {p}: tdx, snp or nitro")),
        },
        Cmd::Show { rpc, program, seat, genesis } => show(&rpc, &program, &seat, genesis.as_deref()),
    }
}

fn hex_n<const N: usize>(what: &str, s: &str) -> Result<[u8; N], String> {
    hex::decode(s.trim()).ok().and_then(|v| v.try_into().ok()).ok_or(format!("{what}: not {N} bytes of hex"))
}

/// 32 bytes as base58 or hex.
fn b32(what: &str, s: &str) -> Result<[u8; 32], String> {
    if s.len() == 64 {
        if let Ok(v) = hex_n::<32>(what, s) {
            return Ok(v);
        }
    }
    base58_decode(s.trim()).and_then(|v| v.try_into().ok()).ok_or(format!("{what}: not 32 bytes (base58 or hex)"))
}

fn root_of(root: &str) -> Result<([u8; 64], [u8; 32]), String> {
    match root {
        "intel" => Ok((pqtlsn_attest::INTEL_SGX_ROOT_CA_KEY, wa::INTEL_ROOT)),
        "test" => Ok((pqtlsn_attest::TEST_ROOT_KEY, wa::TEST_ROOT)),
        r => Err(format!("--root {r}: intel or test")),
    }
}

fn root_name(id: &[u8]) -> &'static str {
    if id == wa::INTEL_ROOT {
        "intel"
    } else if id == wa::TEST_ROOT {
        "test (the test PKI: plumbing, not a TEE)"
    } else {
        "unknown"
    }
}

fn link_key_hash_of(link_key: &[u8]) -> [u8; 32] {
    pqtlsn_crypto::keccak::keccak256_parts(&[link_key])
}

/// The half of a quote's REPORTDATA that is the slot hash it binds.
fn bound_slot_hash(q: &pqtlsn_attest::quote::Quote) -> [u8; 32] {
    q.report_data()[32..].try_into().expect("32 of 64")
}

#[allow(clippy::too_many_arguments)]
fn quote(
    program: &str,
    genesis: &str,
    jorts_pk: Option<String>,
    link_key: Option<String>,
    seed_file: Option<String>,
    jorts_seed_file: Option<String>,
    rpc: Option<&str>,
    slot_hash: Option<&str>,
    out: &str,
) -> Result<(), String> {
    let program = b32("--program", program)?;
    let genesis = b32("--genesis", genesis)?;
    let (slot, slot_hash) = match (rpc, slot_hash) {
        (Some(rpc), None) => {
            let (slot, h) = chain(rpc, program, Some(&hex::encode(genesis)), Commitment::Finalized)?.slot_hash().map_err(|e| e.to_string())?;
            (Some(slot), h)
        }
        (None, Some(h)) => (None, b32("--slot-hash", h)?),
        _ => return Err("give --rpc (the newest slot hash is read) or --slot-hash".into()),
    };
    let pk: [u8; 40] = match (jorts_pk, jorts_seed_file) {
        (Some(h), None) => hex_n("--jorts-pk", &h)?,
        (None, Some(f)) => pqtlsn_mpc::identity::jorts_key_from_seed(&crate::read_seed(&f)?).public_key(),
        _ => return Err("give --jorts-pk or --jorts-seed-file".into()),
    };
    let link = match (link_key, seed_file) {
        (Some(h), None) => hex::decode(h.trim()).map_err(|e| format!("--link-key: {e}"))?,
        (None, Some(f)) => pqtlsn_crypto::mldsa::SigningKey::from_seed(&crate::read_seed(&f)?).public_key(),
        _ => return Err("give --link-key or --seed-file".into()),
    };
    let lkh = link_key_hash_of(&link);
    let rd = pqtlsn_attest::binding::report_data(&HostSha, &program, &genesis, &pk, &lkh, &slot_hash);
    let r = pqtlsn_attest::tsm::report(&rd).map_err(|e| format!("configfs-tsm: {e}"))?;
    let tmp = format!("{out}.tmp");
    std::fs::write(&tmp, &r.blob).and_then(|()| std::fs::rename(&tmp, out)).map_err(|e| format!("{out}: {e}"))?;
    println!(
        "{}",
        json!({"quote": out, "bytes": r.blob.len(), "provider": format!("{:?}", r.provider), "jorts_pk": hex::encode(pk),
               "link_key_hash": hex::encode(lkh), "slot": slot, "slot_hash": hex::encode(slot_hash), "report_data": hex::encode(rd)})
    );
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn verify_tdx(quote: &str, collateral: &str, program: &str, genesis: &str, pk: &str, lkh: &str, now: Option<i64>, root: &str) -> Result<(), String> {
    let q = std::fs::read(quote).map_err(|e| format!("{quote}: {e}"))?;
    let text = std::fs::read_to_string(collateral).map_err(|e| format!("{collateral}: {e}"))?;
    let c = CollateralV3::from_json(&text).map_err(|e| format!("{collateral}: {e:?}"))?;
    let (program, genesis) = (b32("--program", program)?, b32("--genesis", genesis)?);
    let (pk, lkh): ([u8; 40], [u8; 32]) = (hex_n("--pk", pk)?, hex_n("--link-key-hash", lkh)?);
    let (root_key, root_id) = root_of(root)?;
    let now = now.unwrap_or_else(|| pqtlsn_mpc::quorum::unix_now() as i64);
    // Off-chain the binding of the key is judged, not how recent the quote is: the slot hash is
    // the quote's own, printed, and only the program sees whether it is among the last 512.
    let slot_hash = bound_slot_hash(&pqtlsn_attest::quote::Quote::parse(&q).map_err(|e| format!("{quote}: {e:?}"))?);
    let rd = pqtlsn_attest::binding::report_data(&HostSha, &program, &genesis, &pk, &lkh, &slot_hash);
    let a = pqtlsn_attest::host::check_quote_under(&q, &c, now, &rd, &root_key).map_err(|e| format!("refused: {e:?}"))?;
    println!(
        "{}",
        json!({
            "platform": "tdx",
            "root": root_name(&root_id),
            "root_id": hex::encode(root_id),
            "measurement": hex::encode(a.measurement),
            "status": a.status,
            "tcb_date": a.tcb_date,
            "tcb_eval": a.tcb_eval,
            "fmspc": hex::encode(a.fmspc),
            "quote_digest": hex::encode(a.quote_digest),
            "checked_at": now,
            "program": base58(&program),
            "genesis": base58(&genesis),
            "jorts_pk": hex::encode(pk),
            "link_key_hash": hex::encode(lkh),
            "slot_hash": hex::encode(slot_hash),
            "freshness": "not judged here: the program takes a quote only while its slot hash is among the cluster's last 512",
        })
    );
    Ok(())
}

/// The chain view of `--rpc` for `program`, on the cluster `genesis` names (or the one the
/// endpoints agree on).
fn chain(rpc: &str, program: [u8; 32], genesis: Option<&str>, commitment: Commitment) -> Result<RpcChain, String> {
    let eps: Vec<&str> = rpc.split(',').map(str::trim).filter(|s| !s.is_empty()).collect();
    let genesis = match genesis {
        Some(g) => b32("--genesis", g)?,
        None => RpcChain::genesis_hash(&eps).map_err(|e| format!("genesis: {e}"))?,
    };
    RpcChain::new(Cluster { program_id: program, genesis }, &eps, commitment).map_err(|e| e.to_string())
}

struct Registration {
    endpoint: String,
    pk: String,
    link_key_hash: String,
    slot: u64,
    seat: Option<String>,
    create: bool,
    expiry_slots: u64,
    genesis: Option<String>,
    root: String,
    finalized: bool,
    no_local_check: bool,
}

fn register(rpc: &str, program: &str, quote: &str, owner: &str, payer: Option<&str>, r: &Registration) -> Result<(), String> {
    let program = b32("--program", program)?;
    let commitment = if r.finalized { Commitment::Finalized } else { Commitment::Confirmed };
    let view = chain(rpc, program, r.genesis.as_deref(), commitment)?;
    let genesis = view.cluster.genesis;
    let q = std::fs::read(quote).map_err(|e| format!("{quote}: {e}"))?;
    let (pk, lkh): ([u8; 40], [u8; 32]) = (hex_n("--pk", &r.pk)?, hex_n("--link-key-hash", &r.link_key_hash)?);
    let (root_key, _) = root_of(&r.root)?;
    // Refused here rather than on chain: the quote must bind this key on this cluster and program.
    let parsed = pqtlsn_attest::quote::Quote::parse(&q).map_err(|e| format!("{quote}: {e:?}"))?;
    if !r.no_local_check
        && parsed.report_data() != pqtlsn_attest::binding::report_data(&HostSha, &program, &genesis, &pk, &lkh, &bound_slot_hash(&parsed))
    {
        return Err("the quote's REPORTDATA is not the binding of --pk and --link-key-hash for this program and cluster".into());
    }
    let owner = Keypair::read(std::path::Path::new(owner)).map_err(|e| e.to_string())?;
    let payer = payer.map(|p| Keypair::read(std::path::Path::new(p)).map_err(|e| e.to_string())).transpose()?;
    let o = owner.address();
    let (seat, ixs) = match (&r.seat, r.create) {
        (Some(s), false) => {
            let seat = b32("--seat", s)?;
            (seat, crate::attested_seat::register_instructions(&program, &o, &seat, &q, &lkh, r.endpoint.as_bytes(), r.slot, &root_key, 1)?)
        }
        (None, true) => {
            let expiry = view.slot().map_err(|e| e.to_string())? + r.expiry_slots;
            crate::attested_seat::registration_instructions(&program, &genesis, &o, &pk, expiry, &q, &lkh, r.endpoint.as_bytes(), r.slot, &root_key)?
        }
        _ => return Err("name the seat (--seat) or create it (--create), not both".into()),
    };
    let signers: Vec<&Keypair> = payer.iter().chain(std::iter::once(&owner)).collect();
    let tx = view.send_v1(&ixs, &signers).map_err(|e| e.to_string())?;
    println!("{}", json!({"seat": base58(&seat), "signature": base58(&tx.signature), "bytes": tx.bytes.len(), "commitment": commitment.rpc()}));
    Ok(())
}

fn show(rpc: &str, program: &str, seat: &str, genesis: Option<&str>) -> Result<(), String> {
    let program = b32("--program", program)?;
    let seat = b32("--seat", seat)?;
    let view = chain(rpc, program, genesis, Commitment::Finalized)?;
    let s = view.account(&seat).map_err(|e| e.to_string())?.ok_or("no seat of this program at --seat")?;
    let att_addr = soltx::find_program_address(&[wa::ATTEST_SEED, &seat], &program).ok_or("no attestation address")?.0;
    let Some(a) = view.account(&att_addr).map_err(|e| e.to_string())? else {
        println!("{}", json!({"seat": base58(&seat), "attestation": base58(&att_addr), "attested": false, "why": "no attestation account"}));
        return Ok(());
    };
    if a.len() != at::LEN || a[..8] != at::MAGIC {
        return Err("the attestation account is not an attestation".into());
    }
    let slot = view.slot().map_err(|e| e.to_string())?;
    let now = pqtlsn_mpc::quorum::unix_now() as i64;
    let f = |o: usize, n: usize| &a[o..o + n];
    let i64_at = |o: usize| i64::from_le_bytes(f(o, 8).try_into().expect("8"));
    let root_id = f(at::ROOT, 32);
    let accepted = [("intel", wa::INTEL_ROOT), ("test", wa::TEST_ROOT)]
        .iter()
        .find(|(_, r)| wa::attested_seat(&seat, &s, &a, slot, now, r).is_some())
        .map(|(n, _)| *n);
    let endpoint = String::from_utf8_lossy(f(at::ENDPOINT, 64)).trim_end_matches('\0').to_string();
    println!(
        "{}",
        json!({
            "seat": base58(&seat),
            "attestation": base58(&att_addr),
            "slot": slot,
            "attested": accepted.is_some(),
            "accepted_under_root": accepted,
            "root": root_name(root_id),
            "root_id": hex::encode(root_id),
            "platform": a[at::PLATFORM],
            "status": a[at::STATUS],
            "measurement": hex::encode(f(at::MEASUREMENT, 32)),
            "link_key_hash": hex::encode(f(at::LINK_KEY_HASH, 32)),
            "attested_pk": hex::encode(f(at::PK, 40)),
            "seat_pk": hex::encode(s.get(st::PK_SEED..st::PK_SEED + 40).unwrap_or(&[])),
            "tcb_date": i64_at(at::TCB_DATE),
            "tcb_eval": u32::from_le_bytes(f(at::TCB_EVAL, 4).try_into().expect("4")),
            "attested_slot": u64::from_le_bytes(f(at::SLOT, 8).try_into().expect("8")),
            "attested_unix": i64_at(at::UNIX),
            "valid_until_unix": i64_at(at::VALID_UNTIL),
            "checked_at_unix": now,
            "quote_slot": u64::from_le_bytes(f(at::QUOTE_SLOT, 8).try_into().expect("8")),
            "quote_digest": hex::encode(f(at::QUOTE_DIGEST, 32)),
            "fmspc": hex::encode(f(at::FMSPC, 6)),
            "endpoint": endpoint,
        })
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use pqtlsn_attest::test_pki;

    const PROGRAM: [u8; 32] = [0x9d; 32];
    const GENESIS: [u8; 32] = [0x5e; 32];
    const PK: [u8; 40] = [7; 40];
    const LINK: [u8; 32] = [0x1c; 32];
    /// The slot whose hash the quote binds, and that hash.
    const SLOT: u64 = 77;
    const SLOT_HASH: [u8; 32] = [0x51; 32];

    fn quote_and_collateral() -> (Vec<u8>, CollateralV3, test_pki::Spec) {
        let rd = pqtlsn_attest::binding::report_data(&HostSha, &PROGRAM, &GENESIS, &PK, &LINK, &SLOT_HASH);
        let spec = test_pki::Spec { report_data: rd, ..test_pki::Spec::default() };
        let (q, c) = test_pki::make(&spec);
        (q, c, spec)
    }

    /// The instructions this binary sends to register are the ones `sol/client` builds
    /// (`attest::register_seat`, `attest::register`), byte for byte: the fixture of
    /// `crates/pqtlsn-mpc/tests/data/soltx_fixture.json` holds them (same program, owner, quote,
    /// link key hash, endpoint and slot).
    #[test]
    fn registration_matches_sol_client() {
        let doc: serde_json::Value = serde_json::from_str(include_str!("../../pqtlsn-mpc/tests/data/soltx_fixture.json")).unwrap();
        let ixs_of = |name: &str| -> Vec<soltx::Instruction> {
            let c = doc["cases"].as_array().unwrap().iter().find(|c| c["name"] == name).unwrap();
            c["instructions"]
                .as_array()
                .unwrap()
                .iter()
                .map(|ix| soltx::Instruction {
                    program: hex_n::<32>("program", ix["program"].as_str().unwrap()).unwrap(),
                    accounts: ix["accounts"]
                        .as_array()
                        .unwrap()
                        .iter()
                        .map(|a| soltx::AccountMeta {
                            address: hex_n::<32>("a", a[0].as_str().unwrap()).unwrap(),
                            signer: a[1].as_bool().unwrap(),
                            writable: a[2].as_bool().unwrap(),
                        })
                        .collect(),
                    data: hex::decode(ix["data"].as_str().unwrap()).unwrap(),
                })
                .collect()
        };
        let owner = Keypair::from_seed(&[0x11; 32]).address();
        let (q, _, _) = quote_and_collateral();
        let root = pqtlsn_attest::TEST_ROOT_KEY;
        let (seat, created) = crate::attested_seat::registration_instructions(
            &PROGRAM,
            &GENESIS,
            &owner,
            &PK,
            1_000_000,
            &q,
            &LINK,
            b"seat.example:47910",
            SLOT,
            &root,
        )
        .unwrap();
        assert_eq!(created, ixs_of("create seat and register attested seat"));
        let alone = crate::attested_seat::register_instructions(&PROGRAM, &owner, &seat, &q, &LINK, b"seat.example:47910", SLOT, &root, 1).unwrap();
        assert_eq!(alone, ixs_of("register, another payer"));
    }

    fn write(dir: &std::path::Path, name: &str, b: &[u8]) -> String {
        let p = dir.join(name);
        std::fs::write(&p, b).unwrap();
        p.display().to_string()
    }

    #[test]
    fn verify_accepts_the_binding_under_its_root_only() {
        let (q, c, spec) = quote_and_collateral();
        let dir = std::env::temp_dir().join(format!("pqtlsn-seat-attestation-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let (qf, cf) = (write(&dir, "quote", &q), write(&dir, "collateral.json", c.to_json().as_bytes()));
        let (p, g) = (base58(&PROGRAM), hex::encode(GENESIS));
        let (pk, lkh) = (hex::encode(PK), hex::encode(LINK));
        let now = Some(spec.issued + 86_400);
        verify_tdx(&qf, &cf, &p, &g, &pk, &lkh, now, "test").unwrap();
        assert!(verify_tdx(&qf, &cf, &p, &g, &pk, &lkh, now, "intel").is_err(), "the test PKI under Intel's root");
        assert!(verify_tdx(&qf, &cf, &p, &g, &hex::encode([8u8; 40]), &lkh, now, "test").is_err(), "another seat key");
        assert!(verify_tdx(&qf, &cf, &p, &hex::encode([0u8; 32]), &pk, &lkh, now, "test").is_err(), "another cluster");
        assert!(verify_tdx(&qf, &cf, &p, &g, &pk, &lkh, Some(spec.issued + 90 * 86_400), "test").is_err(), "stale collateral");
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
