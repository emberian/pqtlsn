//! `pqtlsn-sol seat attest …`: an attested seat's quote, its registration on chain against Intel's
//! collateral, its record, an off-chain check of a quote, and the collateral itself
//! (`docs/DESIGN.md`, "Attested seats").
//!
//! **Collateral is permissionless.** `collateral post` and `collateral keep` may be run by anyone;
//! the poster pays only transaction fees and the rent of the accounts it creates (every byte posted
//! is Intel-signed and checked on-chain, and a held item is only ever replaced by a newer one, so a
//! poster can neither forge nor roll back anything). Expected to run it: every attested seat's
//! operator (before registering, `register --post-collateral` does it), our sentry (`keep` for the
//! FMSPCs of the seats we know), and any consumer that relies on attested seats and wants fresh
//! revocation and TCB data.
//!
//! **Which TCB evaluation set.** Intel's PCS serves two sets of TCB info and QE identity, `early`
//! (its newest TCB recovery) and `standard` (the recovery of about twelve months earlier, what it
//! serves when not asked). `--tcb-set` chooses, `early` by default ([`pcs::TcbSet`] says why): the
//! program keeps whichever posted document has the higher `tcbEvaluationDataNumber`, so the chain
//! holds `early` as soon as anyone posts it. The cost is that a platform its cloud has not yet
//! patched to Intel's newest recovery is refused until it is. Every command prints the set it asked
//! for and the number it got, and `fetch` writes both into its file (`tcb_set`,
//! `tcb_evaluation_data_number`, beside `dcap-qvl`'s members).
//!
//! **How old collateral may be.** A registration is refused when the TCB info, the QE identity or
//! the PCK CRL it is checked against was issued more than 7 days before
//! (`pqtlsn_attest::MAX_COLLATERAL_AGE_S`), though Intel's own `nextUpdate` is 30 days out. Intel's
//! PCS issues all three anew for every request, so whoever posts keeps them fresh. `keep` fetches
//! every 12 hours by default and posts a document when the chain's copy is three days old
//! ([`attest::REFRESH_AGE_S`]), or at once when Intel's says something the chain's does not (a
//! revocation, a TCB verdict): what a registration meets is at most three and a half days old, and
//! a keeper may stop for three days and a half before registrations do. An interval longer than the
//! four days between the two is refused. A registration counts for two days
//! (`pqtlsn_attest::ATTESTATION_PERIOD_S`); then the seat registers a fresh quote, which is checked
//! against the collateral held then.
//!
//! A document whose precompile transaction would exceed 4,096 bytes (Intel's TDX TCB info, 5.5 KB
//! in 2026-12) is written into a buffer and posted by about a dozen transactions that verify its
//! signature in software (`TDX_BUFFER_POST`); the precompile path is used for everything that fits.
//!
//! `register` sends one transaction: `CreateSeat` (with `--create`), the secp256r1 precompile
//! instruction and `RegisterAttestedSeat` ([`crate::attest::register_seat`], the one builder the
//! seat image uses too). The quote binds the hash of a recent slot, and the program takes it only
//! while the `SlotHashes` sysvar still holds that slot (512 slots, about 3.4 minutes): the command
//! finds the slot by the hash in the quote (or takes `--slot`) and refuses a quote already too old.

use crate::attest::{self, attestation_address, SeatArg};
use crate::ctx::{Ctx, Global};
use crate::keeper::{self, KeepArgs, Keeper};
use crate::net::{addr, Chain};
use crate::out::{b58, iso_date, Out};
use crate::pcs::{self, CaType, TcbSet};
use crate::profile::Res;
use pqtlsn_attest::host::{CollateralV3, HostSha};
use pqtlsn_crypto::hex;
use pqtlsn_sol_seat::soltx::{Address, Keypair};
use pqtlsn_sol_wire::account::seat as st;
use pqtlsn_sol_wire::attest::{self as wa, attestation as at};
use serde_json::{json, Value};
use std::path::PathBuf;

/// The root a quote's PCK chain must end at.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, clap::ValueEnum)]
pub enum Root {
    /// Intel's SGX Root CA.
    #[default]
    Intel,
    /// The test PKI's throwaway root (a program built with `attest-test-root`; proves the plumbing,
    /// not a TEE).
    Test,
}

impl Root {
    const fn key(self) -> [u8; 64] {
        match self {
            Self::Intel => pqtlsn_attest::INTEL_SGX_ROOT_CA_KEY,
            Self::Test => pqtlsn_attest::TEST_ROOT_KEY,
        }
    }
}

fn tcb_set(s: &str) -> Res<TcbSet> {
    TcbSet::parse(s)
}

/// `HEX` or `HEX:platform|processor`.
fn platform(s: &str) -> Res<([u8; 6], CaType)> {
    let (f, c) = s.split_once(':').map_or((s, None), |(f, c)| (f, Some(c)));
    let fmspc = pqtlsn_crypto::parse_hex_array(f).ok_or(format!("{f}: an FMSPC is 6 bytes of hex"))?;
    Ok((fmspc, c.map_or(Ok(CaType::Platform), CaType::parse)?))
}

/// Which collateral: a file `fetch` wrote, or Intel's for a quote's platform or an FMSPC.
#[derive(clap::Args)]
#[group(required = true, multiple = false)]
pub struct Which {
    /// A collateral file (`collateral fetch` writes one).
    #[arg(long)]
    pub collateral: Option<PathBuf>,
    /// Fetch from Intel's PCS for the platform of this quote.
    #[arg(long)]
    pub quote: Option<PathBuf>,
    /// Fetch from Intel's PCS for this FMSPC (`HEX`, or `HEX:processor` for the PCK Processor CA).
    #[arg(long, value_parser = platform)]
    pub fmspc: Option<([u8; 6], CaType)>,
}

/// What to fetch.
#[derive(clap::Args)]
#[group(required = true, multiple = false)]
pub struct Platform {
    /// The platform of this quote.
    #[arg(long)]
    pub quote: Option<PathBuf>,
    /// This FMSPC (`HEX`, or `HEX:processor` for the PCK Processor CA).
    #[arg(long, value_parser = platform)]
    pub fmspc: Option<([u8; 6], CaType)>,
}

#[derive(clap::Subcommand)]
pub enum Collateral {
    /// Fetch Intel's collateral for a platform, check it as the program will, and write it.
    Fetch {
        #[command(flatten)]
        platform: Platform,
        /// The file to write (`dcap-qvl` JSON with the TCB set and evaluation number).
        #[arg(long)]
        out: PathBuf,
        /// Intel's TCB evaluation set: early (default) or standard.
        #[arg(long, value_parser = tcb_set, default_value = "early")]
        tcb_set: TcbSet,
        /// The check's time (Unix seconds; default now).
        #[arg(long)]
        now: Option<i64>,
    },
    /// Post what the program lacks of a platform's collateral (each item checked here first).
    Post {
        #[command(flatten)]
        which: Which,
        /// Intel's TCB evaluation set when fetching: early (default) or standard.
        #[arg(long, value_parser = tcb_set)]
        tcb_set: Option<TcbSet>,
        #[arg(long, value_enum, default_value_t)]
        root: Root,
        #[arg(long)]
        now: Option<i64>,
    },
    /// Fetch the collateral of these platforms every round (twice a day by default) and post a
    /// document when the chain's copy is three days old, or at once when Intel's says something new
    /// (a registration is refused against collateral older than 7 days).
    Keep {
        /// A platform: `HEX`, or `HEX:processor` for the PCK Processor CA (repeat for several).
        #[arg(long, value_parser = platform, required = true)]
        fmspc: Vec<([u8; 6], CaType)>,
        #[arg(long, value_parser = tcb_set, default_value = "early")]
        tcb_set: TcbSet,
        /// Rounds, and seconds between their starts (default 43,200; at most 345,600).
        #[command(flatten)]
        keep: KeepArgs,
    },
}

#[derive(clap::Subcommand)]
pub enum Cmd {
    /// Inside a TD: a quote binding a seat's keys (from its keys directory) for the profile's
    /// program and cluster and the newest slot hash; prints the slot for `register`.
    Quote {
        /// The seat's name in the profile.
        seat: String,
        /// Where to write the quote.
        #[arg(long)]
        out: PathBuf,
    },
    /// Register a quote: one transaction, with `CreateSeat` first for `--create`. The profile's
    /// keypair signs (the seat's owner for a first registration).
    Register {
        /// An existing seat (name or address): the keys the quote must bind are read from its
        /// account.
        #[arg(required_unless_present = "create", conflicts_with = "create")]
        seat: Option<String>,
        /// Create the seat in the same transaction, for the keys a TD printed.
        #[arg(long, requires_all = ["pk", "link_key_hash", "expiry"])]
        create: bool,
        /// With `--create`: the seat's release key (40 bytes hex), as the TD printed it.
        #[arg(long, requires = "create")]
        pk: Option<String>,
        /// With `--create`: Keccak-256 of the seat's link key (32 bytes hex), as the TD printed it.
        #[arg(long, requires = "create")]
        link_key_hash: Option<String>,
        /// With `--create`: the key's last slot, as the TD printed it (the seat's address follows
        /// from it).
        #[arg(long, requires = "create")]
        expiry: Option<u64>,
        /// The quote (a file of its bytes).
        #[arg(long)]
        quote: PathBuf,
        /// The `host:port` hint the attestation carries (not attested; at most 64 bytes).
        #[arg(long, default_value = "")]
        endpoint: String,
        /// The slot whose hash the quote binds (default: found by the hash).
        #[arg(long)]
        slot: Option<u64>,
        #[arg(long, value_enum, default_value_t)]
        root: Root,
        /// Fetch and post the quote's platform's collateral first.
        #[arg(long)]
        post_collateral: bool,
        /// With `--post-collateral`: Intel's TCB evaluation set.
        #[arg(long, value_parser = tcb_set, default_value = "early")]
        tcb_set: TcbSet,
        /// Send even if the quote does not bind the seat's keys here, so that the program's own
        /// refusal shows (what a hostile host replaying a quote does; a test of the program).
        #[arg(long)]
        no_local_check: bool,
    },
    /// A seat's attestation record, every field, and whether it counts now.
    Show {
        /// The seat: name or address.
        seat: String,
    },
    /// Close the attestation record of a seat that can never commit or release again (its
    /// account closed, or its key expired): anyone may, paying only the fee; the record's rent
    /// goes to the payer it names. Its answers keep their appraisal (`Commit` copied it into each
    /// request).
    Close {
        /// The seat: name or address.
        seat: String,
    },
    /// Check a quote off-chain against collateral, and print what it attests.
    Verify {
        /// The seat (name or address) whose keys the quote must bind; or `--pk` and
        /// `--link-key-hash`.
        #[arg(required_unless_present_all = ["pk", "link_key_hash"])]
        seat: Option<String>,
        #[arg(long, conflicts_with = "seat", requires = "link_key_hash")]
        pk: Option<String>,
        #[arg(long, conflicts_with = "seat", requires = "pk")]
        link_key_hash: Option<String>,
        #[arg(long)]
        quote: PathBuf,
        /// The collateral file (`collateral fetch`).
        #[arg(long)]
        collateral: PathBuf,
        #[arg(long, value_enum, default_value_t)]
        root: Root,
        /// The check's time (Unix seconds; default now).
        #[arg(long)]
        now: Option<i64>,
    },
    /// Intel's collateral: fetch it, post it, keep it posted.
    #[command(subcommand)]
    Collateral(Collateral),
}

pub fn run(g: &Global, c: Cmd, out: &mut Out) -> Res<()> {
    match c {
        Cmd::Quote { seat, out: file } => quote(&Ctx::load(g)?, &seat, &file, out),
        Cmd::Register { seat, create, pk, link_key_hash, expiry, quote, endpoint, slot, root, post_collateral, tcb_set, no_local_check } => {
            let ctx = Ctx::load(g)?;
            let target = match (seat, create) {
                (Some(s), false) => Target::Existing(ctx.seat(&s)?.0),
                (None, true) => Target::Create {
                    pk: hex_n("--pk", pk.as_deref().ok_or("--pk")?)?,
                    link_key_hash: hex_n("--link-key-hash", link_key_hash.as_deref().ok_or("--link-key-hash")?)?,
                    expiry: expiry.ok_or("--expiry")?,
                },
                _ => return Err("name the seat, or --create it".into()),
            };
            let r = Registration {
                quote: read(&quote)?,
                endpoint,
                slot,
                root,
                collateral: post_collateral.then_some(tcb_set),
                local_check: !no_local_check,
            };
            register(&ctx, &target, &r, out)
        }
        Cmd::Show { seat } => {
            let ctx = Ctx::load(g)?;
            let (seat, _) = ctx.seat(&seat)?;
            show(&ctx, &seat, out)
        }
        Cmd::Close { seat } => {
            let ctx = Ctx::load(g)?;
            let (seat, _) = ctx.seat(&seat)?;
            close_record(&ctx, &seat, out)
        }
        Cmd::Verify { seat, pk, link_key_hash, quote, collateral, root, now } => {
            let ctx = Ctx::load(g)?;
            let keys = match seat {
                Some(s) => seat_keys(&ctx, &ctx.seat(&s)?.0)?,
                None => (hex_n("--pk", pk.as_deref().ok_or("--pk")?)?, hex_n("--link-key-hash", link_key_hash.as_deref().ok_or("--link-key-hash")?)?),
            };
            verify(&ctx, keys, &read(&quote)?, &collateral, root, now, out)
        }
        Cmd::Collateral(Collateral::Fetch { platform, out: file, tcb_set, now }) => fetch(&platform, &file, tcb_set, now, out),
        Cmd::Collateral(Collateral::Post { which, tcb_set, root, now }) => {
            let ctx = Ctx::load(g)?;
            let now = now.unwrap_or_else(pcs::unix_now);
            let s = collateral_of(&which, tcb_set, now)?;
            out.line(s.describe()?);
            let n = post_collateral(&ctx.chain, &ctx.base(), &ctx.keypair()?, &s.c, &root.key(), now, 0, out)?;
            out.set("posted", n);
            Ok(())
        }
        Cmd::Collateral(Collateral::Keep { fmspc, tcb_set, keep }) => {
            let ctx = Ctx::load(g)?;
            let every = keep_interval(keep.every_s.unwrap_or(KEEP_EVERY_S))?;
            out.note(format!("posting the collateral of {} platforms ({} set) every {every} s", fmspc.len(), tcb_set.name()));
            let payer = ctx.keypair()?;
            let mut k = Keep { ctx: &ctx, payer, platforms: fmspc, set: tcb_set };
            keeper::run(&mut k, &KeepArgs { every_s: Some(every), ..keep }, out)
        }
    }
}

fn read(p: &std::path::Path) -> Res<Vec<u8>> {
    std::fs::read(p).map_err(|e| format!("{}: {e}", p.display()))
}

fn hex_n<const N: usize>(what: &str, s: &str) -> Res<[u8; N]> {
    pqtlsn_crypto::parse_hex_array(s.trim()).ok_or(format!("{what}: not {N} bytes of hex"))
}

/// The release key and link key hash the live seat account at `seat` names.
fn seat_keys(ctx: &Ctx, seat: &Address) -> Res<([u8; 40], [u8; 32])> {
    let d = ctx.chain.owned("seat", seat, &ctx.base())?;
    if st::height_of(&d).is_none() {
        return Err(format!("{} is not a live seat account", b58(seat)));
    }
    Ok((d[st::PK_SEED..st::PK_SEED + 40].try_into().expect("40"), d[st::LINK_KEY..st::LINK_KEY + 32].try_into().expect("32")))
}

/// The profile's program and genesis.
fn cluster(ctx: &Ctx) -> Res<([u8; 32], [u8; 32])> {
    Ok((ctx.base(), addr("genesis", &ctx.profile.genesis)?))
}

/// The half of a quote's REPORTDATA that is the slot hash it binds.
fn bound_slot_hash(quote: &[u8]) -> Res<[u8; 32]> {
    pqtlsn_attest::host::slot_hash_of(quote).map_err(|e| format!("the quote: {e:?}"))
}

/// `quote SEAT --out FILE`, inside a TD.
fn quote(ctx: &Ctx, name: &str, file: &std::path::Path, out: &mut Out) -> Res<()> {
    let s = ctx.profile.seats.get(name).ok_or_else(|| format!("profile \"{}\" has no seat \"{name}\"", ctx.name))?;
    let keys =
        crate::seat_host::Keys::read(s.keys.as_ref().ok_or_else(|| format!("seats.{name}: no keys directory: its keys are not on this machine"))?)?;
    let (program, genesis) = cluster(ctx)?;
    let (slot, slot_hash) = ctx.chain.rpc().slot_hash().map_err(|e| e.to_string())?;
    let pk = keys.release_public()?;
    let (_, lkh, _) = keys.link_forms();
    let rd = pqtlsn_attest::binding::report_data(&HostSha, &program, &genesis, &pk, &lkh, &slot_hash);
    let q = pqtlsn_attest::tsm::report(&rd).map_err(|e| format!("configfs-tsm (is this a TD?): {e}"))?;
    crate::keys::write_private(file, &q)?;
    out.line(format!("quote {} ({} bytes) binds seat \"{name}\"'s keys and slot {slot}: register it within 512 slots", file.display(), q.len()));
    out.set("quote", file.display().to_string());
    out.set("bytes", q.len());
    out.set("slot", slot);
    out.set("pk", hex(&pk));
    out.set("link_key_hash", hex(&lkh));
    out.set("report_data", hex(&rd));
    Ok(())
}

/// What a registration names: a seat that exists, or one it creates.
enum Target {
    Existing(Address),
    Create { pk: [u8; 40], link_key_hash: [u8; 32], expiry: u64 },
}

struct Registration {
    quote: Vec<u8>,
    endpoint: String,
    slot: Option<u64>,
    root: Root,
    /// Post the platform's collateral first, in this set.
    collateral: Option<TcbSet>,
    /// Refuse here a quote that does not bind the seat's keys.
    local_check: bool,
}

/// The slot whose hash the full quote `quote` binds, as the `SlotHashes` sysvar data
/// `slot_hashes` holds it: `given` if any (it must be listed with that hash), else the listed slot
/// with that hash.
fn bound_slot(quote: &[u8], slot_hashes: &[u8], given: Option<u64>) -> Res<u64> {
    let hash = bound_slot_hash(quote)?;
    const OLD: &str = "the quote is older than 512 slots: ask the seat for a fresh one";
    match given {
        Some(slot) => match wa::slot_hash(slot_hashes, slot) {
            Some(h) if *h == hash => Ok(slot),
            Some(_) => Err(format!("--slot {slot}: the quote binds another slot's hash")),
            None => Err(format!("--slot {slot} is not among the cluster's recent slots: {OLD}")),
        },
        None => attest::slot_of_hash(slot_hashes, &hash).ok_or_else(|| format!("no recent slot has the hash the quote binds: {OLD}")),
    }
}

fn register(ctx: &Ctx, target: &Target, r: &Registration, out: &mut Out) -> Res<()> {
    if r.endpoint.len() > 64 {
        return Err("--endpoint: at most 64 bytes".into());
    }
    let (program, genesis) = cluster(ctx)?;
    let signer = ctx.keypair()?;
    let (pk, lkh) = match target {
        Target::Existing(seat) => seat_keys(ctx, seat)?,
        Target::Create { pk, link_key_hash, .. } => (*pk, *link_key_hash),
    };
    // The quote must bind this seat's key on this cluster and program: refused here, not on chain.
    let q = pqtlsn_attest::quote::Quote::parse(&r.quote).map_err(|e| format!("--quote: {e:?}"))?;
    if r.local_check && q.report_data() != pqtlsn_attest::binding::report_data(&HostSha, &program, &genesis, &pk, &lkh, &bound_slot_hash(&r.quote)?) {
        return Err("the quote's REPORTDATA is not the binding of this seat's keys for the profile's program and cluster".into());
    }
    let root = r.root.key();
    if let Some(set) = r.collateral {
        let now = pcs::unix_now();
        let c = pcs::fetch_for_quote(&r.quote, set, now)?;
        out.line(format!("TCB evaluation set {}, tcbEvaluationDataNumber {}", set.name(), pcs::tcb_eval(&c)?));
        post_collateral(&ctx.chain, &program, &signer, &c, &root, now, attest::REFRESH_AGE_S, out)?;
    }
    let seat_arg = match target {
        Target::Existing(seat) => SeatArg::Existing(*seat),
        Target::Create { pk, expiry, .. } => SeatArg::Create { genesis, pk: *pk, height: pqtlsn_sol_wire::jorts::SEAT_HEIGHT as u8, expiry: *expiry },
    };
    // Last, so the slot found is as recent a reading as the transaction can carry.
    let slot_hashes = ctx.chain.account(&wa::SLOT_HASHES)?.ok_or("the cluster has no SlotHashes sysvar")?.data;
    let slot = bound_slot(&r.quote, &slot_hashes, r.slot)?;
    let newest = wa::newest_slot_hash(&slot_hashes).map_or(slot, |(s, _)| s);
    out.note(format!("the quote binds slot {slot}, {} slots ago (the program takes it for 512)", newest.saturating_sub(slot)));
    let ix = ctx.ix()?;
    let (seat, ixs) = attest::register_seat(&ix, &signer.address(), &seat_arg, &r.quote, &lkh, r.endpoint.as_bytes(), slot, &root)
        .map_err(|e| format!("the quote: {e:?}"))?;
    let landed = ctx.chain.send("register_attested_seat", &ixs, &[&signer])?;
    out.note(landed.line());
    let record = attestation_address(&program, &seat);
    out.line(format!("seat {} attested; its record is {}", b58(&seat), b58(&record)));
    out.set("seat", b58(&seat));
    out.set("attestation", b58(&record));
    out.set("slot", slot);
    out.set("tx", landed.json());
    Ok(())
}

/// The attestation record of `seat`: shown, every field.
fn show(ctx: &Ctx, seat: &Address, out: &mut Out) -> Res<()> {
    let record = attestation_address(&ctx.base(), seat);
    let d = ctx.chain.owned("attestation", &record, &ctx.base()).map_err(|e| format!("seat {} has no attestation record: {e}", b58(seat)))?;
    print_record(ctx, seat, &record, &d, out)
}

/// `show` of an attestation record found by its address (`pqtlsn-sol show`).
pub fn describe(ctx: &Ctx, address: &Address, data: &[u8], out: &mut Out) -> Res<bool> {
    if wa::record_appraisal(data).is_none() {
        return Ok(false);
    }
    let seat: Address = data[at::SEAT..at::SEAT + 32].try_into().expect("32");
    print_record(ctx, &seat, address, data, out)?;
    Ok(true)
}

fn print_record(ctx: &Ctx, seat: &Address, record: &Address, d: &[u8], out: &mut Out) -> Res<()> {
    let (slot, now) = ctx.chain.clock()?;
    let seat_data = ctx.chain.account(seat)?.filter(|a| a.owner == ctx.base()).map(|a| a.data).unwrap_or_default();
    let a = wa::record_appraisal(d).ok_or("not an attestation account")?;
    let root: [u8; 32] = a[wa::appraisal::ROOT..wa::appraisal::ROOT + 32].try_into().expect("32");
    let counts = wa::attested_seat(seat, &seat_data, d, slot, now, &root).is_some();
    let (lines, fields) = record_fields(seat, d, now, counts)?;
    for l in lines {
        out.line(l);
    }
    out.line(format!("  attestation account {}", b58(record)));
    out.set("kind", "attestation");
    out.set("attestation", b58(record));
    for (k, v) in fields {
        out.set(k, v);
    }
    Ok(())
}

fn date(t: i64) -> String {
    format!("{} ({t})", iso_date(u64::try_from(t).unwrap_or(0)))
}

/// An attestation record as `show` prints it: its prose lines and its JSON fields.
type Record = (Vec<String>, Vec<(&'static str, Value)>);

/// What `show` prints of an appraisal `a` ([`wa::appraisal`]: a record's, or the copy `Commit`
/// made in a request), and its JSON fields.
pub fn appraisal_fields(a: &[u8; wa::appraisal::LEN]) -> Record {
    use pqtlsn_attest::x509;
    use wa::appraisal as ap;
    let i64_at = |o: usize| i64::from_le_bytes(a[o..o + 8].try_into().expect("8"));
    let root = &a[ap::ROOT..ap::ROOT + 32];
    let root_name = if root == wa::INTEL_ROOT {
        "Intel SGX Root CA"
    } else if root == wa::TEST_ROOT {
        "the TEST root (proves the plumbing, not a TEE)"
    } else {
        "unknown"
    };
    let status = match a[ap::STATUS] {
        pqtlsn_attest::STATUS_UP_TO_DATE => "UpToDate",
        pqtlsn_attest::STATUS_SW_HARDENING_NEEDED => "SWHardeningNeeded",
        _ => "?",
    };
    let evidence = if a[ap::EVIDENCE] == pqtlsn_attest::EVIDENCE_TDX_ECDSA_P256 { "TDX DCAP quote, ECDSA P-256" } else { "?" };
    let algorithm = if a[ap::ALGORITHM] == pqtlsn_attest::ALG_ECDSA_P256_SHA256 { "ECDSA P-256 with SHA-256 (classical)" } else { "?" };
    let n = usize::from(a[ap::N_ADVISORIES] & !ap::ADVISORIES_INCOMPLETE).min(ap::MAX_ADVISORIES);
    let advisories: Vec<String> =
        a[ap::ADVISORIES..ap::ADVISORIES + 2 * n].chunks_exact(2).map(|c| format!("INTEL-SA-{:05}", u16::from_le_bytes([c[0], c[1]]))).collect();
    let incomplete = a[ap::N_ADVISORIES] & ap::ADVISORIES_INCOMPLETE != 0;
    let flags = a[ap::PLATFORM_FLAGS];
    let flag_names = if flags & x509::FLAGS_PRESENT == 0 {
        "not stated by the PCK certificate".to_string()
    } else {
        let on = |bit: u8, name: &str| format!("{name} {}", if flags & bit != 0 { "yes" } else { "no" });
        [on(x509::FLAG_DYNAMIC_PLATFORM, "dynamic platform"), on(x509::FLAG_CACHED_KEYS, "cached keys"), on(x509::FLAG_SMT, "SMT")].join(", ")
    };
    let pck_ca = match a[ap::PCK_CA] {
        pqtlsn_attest::collateral::CA_PLATFORM => "PCK Platform CA",
        pqtlsn_attest::collateral::CA_PROCESSOR => "PCK Processor CA",
        _ => "?",
    };
    let h = |o: usize, n: usize| hex(&a[o..o + n]);
    let tcb_eval = u32::from_le_bytes(a[ap::TCB_EVAL..ap::TCB_EVAL + 4].try_into().expect("4"));
    let lines = vec![
        format!("  TEE                 {}", if a[ap::TEE] == wa::TEE_TDX { "Intel TDX" } else { "?" }),
        format!("  evidence            {} ({evidence})", a[ap::EVIDENCE]),
        format!("  algorithm           {} ({algorithm})", a[ap::ALGORITHM]),
        format!("  root                {} ({root_name})", hex(root)),
        format!("  image               {} (version {})", h(ap::IMAGE, 32), a[ap::MEASUREMENT_VERSION]),
        format!("  platform            {}", h(ap::PLATFORM, 32)),
        format!("  MROWNER             {}", h(ap::MROWNER, 48)),
        format!("  TCB status          {} ({status})", a[ap::STATUS]),
        format!("  TCB date            {}", date(i64_at(ap::TCB_DATE))),
        format!("  TCB evaluation      {tcb_eval}"),
        format!(
            "  advisories          {}{}",
            if advisories.is_empty() { "none listed".to_string() } else { advisories.join(" ") },
            if incomplete { " (INCOMPLETE: more apply than are listed, or one is not an INTEL-SA number)" } else { "" }
        ),
        format!("  registered          {}", date(i64_at(ap::UNIX))),
        format!("  FMSPC               {}", h(ap::FMSPC, 6)),
        format!("  PPID hash           {}", h(ap::PPID_HASH, 32)),
        format!("  PCK CA              {} ({pck_ca})", a[ap::PCK_CA]),
        format!("  SGX type            {}", a[ap::SGX_TYPE]),
        format!("  platform flags      {flags:#04x} ({flag_names})"),
    ];
    let fields: Vec<(&'static str, Value)> = vec![
        ("tee", a[ap::TEE].into()),
        ("evidence", a[ap::EVIDENCE].into()),
        ("algorithm", a[ap::ALGORITHM].into()),
        ("root", hex(root).into()),
        ("root_name", root_name.into()),
        ("image", h(ap::IMAGE, 32).into()),
        ("platform", h(ap::PLATFORM, 32).into()),
        ("measurement_version", a[ap::MEASUREMENT_VERSION].into()),
        ("mrowner", h(ap::MROWNER, 48).into()),
        ("tcb_status", a[ap::STATUS].into()),
        ("tcb_date_unix", i64_at(ap::TCB_DATE).into()),
        ("tcb_eval", tcb_eval.into()),
        ("advisories", json!(advisories)),
        ("advisories_incomplete", incomplete.into()),
        ("registered_unix", i64_at(ap::UNIX).into()),
        ("fmspc", h(ap::FMSPC, 6).into()),
        ("ppid_hash", h(ap::PPID_HASH, 32).into()),
        ("pck_ca", a[ap::PCK_CA].into()),
        ("sgx_type", a[ap::SGX_TYPE].into()),
        ("platform_flags", flags.into()),
    ];
    (lines, fields)
}

/// What `show` prints of the attestation record `d` of `seat`, read at Unix `now`, and its JSON
/// fields; `counts` is [`pqtlsn_sol_wire::attest::attested_seat`]'s verdict under the record's own
/// root.
fn record_fields(seat: &Address, d: &[u8], now: i64, counts: bool) -> Res<Record> {
    let a = wa::record_appraisal(d).ok_or("not an attestation account of this layout")?;
    if d[at::SEAT..at::SEAT + 32] != seat[..] {
        return Err("the attestation account names another seat".into());
    }
    let i64_at = |o: usize| i64::from_le_bytes(d[o..o + 8].try_into().expect("8"));
    let u64_at = |o: usize| u64::from_le_bytes(d[o..o + 8].try_into().expect("8"));
    let endpoint = &d[at::ENDPOINT..at::ENDPOINT + 64];
    let endpoint = String::from_utf8_lossy(&endpoint[..endpoint.iter().position(|&b| b == 0).unwrap_or(64)]).into_owned();
    let valid_until = i64_at(at::VALID_UNTIL);
    let verdict = if counts {
        format!("counts now, for {} s more", valid_until.saturating_sub(now))
    } else if now > valid_until {
        "does NOT count: lapsed (the seat lands no release until it registers a fresh quote; the answers it gave stay attested)".to_string()
    } else {
        "does NOT count: the seat is expired or closed (the answers it gave stay attested; `seat attest close` returns the record's rent)".to_string()
    };
    let h = |o: usize, n: usize| hex(&d[o..o + n]);
    let payer: Address = d[at::PAYER..at::PAYER + 32].try_into().expect("32");
    let (appraisal, appraisal_json) = appraisal_fields(a);
    let mut lines = vec![format!("attested seat {}: {verdict}", b58(seat))];
    lines.extend(appraisal);
    lines.extend([
        format!("  release key         {}", h(at::PK, 40)),
        format!("  link key hash       {}", h(at::LINK_KEY_HASH, 32)),
        format!("  endpoint            {endpoint} (a hint, not attested)"),
        format!("  payer               {} (paid the record's rent; gets it back when it closes)", b58(&payer)),
        format!("  collateral issued   {} (the oldest of TCB info, QE identity, PCK CRL)", date(i64_at(at::COLLATERAL_ISSUED))),
        format!("  registered at slot  {}", u64_at(at::SLOT)),
        format!("  valid until         {}", date(valid_until)),
        format!("  quote slot          {} (the quote was made after it)", u64_at(at::QUOTE_SLOT)),
        format!("  quote digest        {}", h(at::QUOTE_DIGEST, 32)),
    ]);
    let mut fields: Vec<(&'static str, Value)> = vec![("seat", b58(seat).into()), ("counts", counts.into())];
    fields.extend(appraisal_json);
    fields.extend([
        ("release_key", h(at::PK, 40).into()),
        ("link_key_hash", h(at::LINK_KEY_HASH, 32).into()),
        ("endpoint", endpoint.into()),
        ("payer", b58(&payer).into()),
        ("collateral_issued_unix", i64_at(at::COLLATERAL_ISSUED).into()),
        ("registered_slot", u64_at(at::SLOT).into()),
        ("valid_until_unix", valid_until.into()),
        ("quote_slot", u64_at(at::QUOTE_SLOT).into()),
        ("quote_digest", h(at::QUOTE_DIGEST, 32).into()),
        ("checked_at_unix", now.into()),
    ]);
    Ok((lines, fields))
}

/// `close`: anyone closes the attestation record of a seat that can never commit or release again
/// (its account closed, or its key expired), the record's rent to the payer it names. Refused here
/// while the seat lives, as the program refuses it.
fn close_record(ctx: &Ctx, seat: &Address, out: &mut Out) -> Res<()> {
    let base = ctx.base();
    let record = attestation_address(&base, seat);
    let rec = ctx.chain.account(&record)?.filter(|a| a.owner == base).ok_or_else(|| format!("seat {} has no attestation record", b58(seat)))?;
    wa::record_appraisal(&rec.data).ok_or("not an attestation record of this layout")?;
    let payer: Address = rec.data[at::PAYER..at::PAYER + 32].try_into().expect("32");
    if let Some(s) = ctx.chain.account(seat)?.filter(|a| a.owner == base && !a.data.is_empty()) {
        let expiry = u64::from_le_bytes(s.data.get(st::EXPIRY..st::EXPIRY + 8).ok_or("not a seat account")?.try_into().expect("8"));
        let slot = ctx.chain.slot()?;
        if slot <= expiry {
            return Err(format!("seat {} is live until slot {expiry}: its record closes once the seat is closed or expired", b58(seat)));
        }
    }
    let landed = ctx.chain.send("close_attestation", &[attest::close_attestation(&base, seat, &payer)], &[&ctx.keypair()?])?;
    out.note(landed.line());
    out.line(format!("attestation record {} of seat {} closed: {} lamports back to {}", b58(&record), b58(seat), rec.lamports, b58(&payer)));
    out.set("attestation", b58(&record));
    out.set("payer", b58(&payer));
    out.set("lamports", rec.lamports);
    out.set("tx", landed.json());
    Ok(())
}

/// `verify`: the full DCAP check of `quote` against the collateral file, and the binding of the
/// seat's keys for the profile's program and cluster.
fn verify(
    ctx: &Ctx,
    (pk, lkh): ([u8; 40], [u8; 32]),
    quote: &[u8],
    collateral: &std::path::Path,
    root: Root,
    now: Option<i64>,
    out: &mut Out,
) -> Res<()> {
    let text = String::from_utf8(read(collateral)?).map_err(|_| format!("{}: not UTF-8", collateral.display()))?;
    let c = CollateralV3::from_json(&text).map_err(|e| format!("{}: {e:?}", collateral.display()))?;
    let (program, genesis) = cluster(ctx)?;
    let now = now.unwrap_or_else(pcs::unix_now);
    // Off-chain the binding of the key is judged, not how recent the quote is: the slot hash is
    // the quote's own, printed, and only the program sees whether it is among the last 512.
    let slot_hash = bound_slot_hash(quote)?;
    let rd = pqtlsn_attest::binding::report_data(&HostSha, &program, &genesis, &pk, &lkh, &slot_hash);
    let a = pqtlsn_attest::host::check_quote_under(quote, &c, now, &rd, &root.key()).map_err(|e| format!("refused: {e:?}"))?;
    out.line(format!(
        "valid under the {} root: image {} on platform {}, TCB status {}, FMSPC {}; binds release key {} for program {} on genesis {}",
        if root == Root::Intel { "Intel" } else { "TEST" },
        hex(&a.image),
        hex(&a.platform),
        a.status,
        hex(&a.fmspc),
        hex(&pk),
        b58(&program),
        b58(&genesis)
    ));
    out.line("freshness is not judged here: the program takes a quote only while its slot hash is among the cluster's last 512");
    for (k, v) in [
        ("root", json!(if root == Root::Intel { "intel" } else { "test" })),
        ("image", json!(hex(&a.image))),
        ("platform", json!(hex(&a.platform))),
        ("status", json!(a.status)),
        ("tcb_date", json!(a.tcb_date)),
        ("tcb_eval", json!(a.tcb_eval)),
        ("fmspc", json!(hex(&a.fmspc))),
        ("quote_digest", json!(hex(&a.quote_digest))),
        ("checked_at", json!(now)),
        ("program", json!(b58(&program))),
        ("genesis", json!(b58(&genesis))),
        ("release_key", json!(hex(&pk))),
        ("link_key_hash", json!(hex(&lkh))),
        ("slot_hash", json!(hex(&slot_hash))),
    ] {
        out.set(k, v);
    }
    Ok(())
}

// --- Collateral ----------------------------------------------------------------------------------

/// Collateral and where its TCB info and QE identity came from: the evaluation set asked of
/// Intel's PCS, or what the file it was read from records (`None` if the file does not say).
struct Sourced {
    c: CollateralV3,
    set: Option<TcbSet>,
}

impl Sourced {
    /// `TCB evaluation set early, tcbEvaluationDataNumber 21`.
    fn describe(&self) -> Res<String> {
        let set = self.set.map_or("not recorded in the file", TcbSet::name);
        Ok(format!("TCB evaluation set {set}, tcbEvaluationDataNumber {}", pcs::tcb_eval(&self.c)?))
    }
}

fn fetched(quote: Option<&PathBuf>, fmspc: Option<([u8; 6], CaType)>, set: TcbSet, now: i64) -> Res<CollateralV3> {
    match (quote, fmspc) {
        (Some(q), _) => pcs::fetch_for_quote(&read(q)?, set, now),
        (None, Some((f, ca))) => pcs::fetch(&f, ca, set, now),
        (None, None) => Err("name the platform: --quote or --fmspc".into()),
    }
}

/// `--collateral FILE` (with the `tcb_set` [`fetch`] records), else fetched for `--quote` or
/// `--fmspc` in `set`, at `now`.
fn collateral_of(w: &Which, set: Option<TcbSet>, now: i64) -> Res<Sourced> {
    if let Some(f) = &w.collateral {
        if set.is_some() {
            return Err("--tcb-set chooses what to fetch; --collateral FILE is already fetched".into());
        }
        let text = String::from_utf8(read(f)?).map_err(|_| format!("{}: not UTF-8", f.display()))?;
        let c = CollateralV3::from_json(&text).map_err(|e| format!("{}: {e:?}", f.display()))?;
        let v: Value = serde_json::from_str(&text).map_err(|e| format!("{}: {e}", f.display()))?;
        let set = v.get("tcb_set").and_then(Value::as_str).map(TcbSet::parse).transpose().map_err(|e| format!("{}: tcb_set: {e}", f.display()))?;
        return Ok(Sourced { c, set });
    }
    let set = set.unwrap_or_default();
    Ok(Sourced { c: fetched(w.quote.as_ref(), w.fmspc, set, now)?, set: Some(set) })
}

/// `dcap-qvl`'s JSON of `c` with the evaluation set it was fetched in and its
/// `tcbEvaluationDataNumber`.
fn collateral_file(c: &CollateralV3, set: TcbSet) -> Res<String> {
    let mut v: Value = serde_json::from_str(&c.to_json()).map_err(|e| e.to_string())?;
    let m = v.as_object_mut().ok_or("collateral JSON")?;
    m.insert("tcb_set".into(), set.name().into());
    m.insert("tcb_evaluation_data_number".into(), pcs::tcb_eval(c)?.into());
    Ok(v.to_string())
}

fn fetch(p: &Platform, file: &std::path::Path, set: TcbSet, now: Option<i64>, out: &mut Out) -> Res<()> {
    let now = now.unwrap_or_else(pcs::unix_now);
    let c = fetched(p.quote.as_ref(), p.fmspc, set, now)?;
    let s = Sourced { c, set: Some(set) };
    let tmp = file.with_extension("tmp");
    std::fs::write(&tmp, collateral_file(&s.c, set)?).and_then(|()| std::fs::rename(&tmp, file)).map_err(|e| format!("{}: {e}", file.display()))?;
    out.line(s.describe()?);
    out.line(format!(
        "wrote {}: TCB info {} B, QE identity {} B, PCK CRL {} B, root CRL {} B",
        file.display(),
        s.c.tcb_info.len(),
        s.c.qe_identity.len(),
        s.c.pck_crl.len(),
        s.c.root_ca_crl.len()
    ));
    out.set("file", file.display().to_string());
    out.set("tcb_set", set.name());
    out.set("tcb_evaluation_data_number", pcs::tcb_eval(&s.c)?);
    Ok(())
}

/// Send one collateral item: one transaction, or a buffer's writes and then its post, sent again
/// until the buffer is gone (each post runs part of the software P-256 verification). A buffer an
/// earlier run left is resumed: written whole again (a write only overwrites its own bytes) while
/// its verification has not begun, posted on from where it stands once it has.
fn send_item(chain: &Chain, payer: &Keypair, it: &attest::Item, out: &Out) -> Res<()> {
    match &it.tx {
        attest::Tx::One(ixs) => {
            out.note(chain.send(it.label, ixs, &[payer])?.line());
            Ok(())
        }
        attest::Tx::Buffered { buffer, writes, post } => {
            use wa::buffer as bf;
            let begun = chain.account(buffer)?.is_some_and(|a| a.data.get(bf::LADDER..bf::BODY).is_some_and(|l| l.iter().any(|&b| b != 0)));
            if !begun {
                for w in writes {
                    out.note(chain.send(&format!("{} (buffer write)", it.label), w, &[payer])?.line());
                }
            }
            let mut n = 0;
            while chain.account(buffer)?.is_some() {
                n += 1;
                if n > attest::MAX_BUFFERED_POSTS {
                    return Err(format!("{}: the buffer {} is still open after {} posts", it.label, b58(buffer), n - 1));
                }
                out.note(chain.send(&format!("{} (verify {n})", it.label), post, &[payer])?.line());
            }
            Ok(())
        }
    }
}

/// Post what the program lacks of `c` ([`attest::post_plan`] at `refresh_age_s`: 0 for every newer
/// document, a keeper's [`attest::REFRESH_AGE_S`]); every item is checked here first as the program
/// will check it. Returns how many items were sent.
#[allow(clippy::too_many_arguments)]
fn post_collateral(
    chain: &Chain,
    program: &Address,
    payer: &Keypair,
    c: &CollateralV3,
    root: &[u8; 64],
    now: i64,
    refresh_age_s: i64,
    out: &Out,
) -> Res<usize> {
    let ca = pcs::pck_ca(c)?;
    pqtlsn_attest::host::hold(c, &ca, now, root).map_err(|e| format!("collateral refused before posting: {e:?}"))?;
    // A held account that cannot be read is an error, never taken for one the program lacks.
    let unread = std::cell::RefCell::new(None);
    let held = |a: &Address| match chain.account(a) {
        Ok(acc) => acc.filter(|acc| acc.owner == *program).map(|acc| acc.data),
        Err(e) => {
            unread.borrow_mut().get_or_insert(format!("reading the held collateral {}: {e}", b58(a)));
            None
        }
    };
    let planned = attest::post_plan(program, &payer.address(), c, root, now, refresh_age_s, held).map_err(|e| format!("{e:?}"));
    if let Some(e) = unread.into_inner() {
        return Err(e);
    }
    let (items, skipped) = planned?;
    for (label, why) in &skipped {
        out.line(format!("{label:<34} skipped: {why}"));
    }
    // This payer's buffers of documents no longer to be posted (older collateral, a verification
    // the program refused): closed, their rent back. The plan's own are resumed by `send_item`.
    let current: Vec<Address> =
        items.iter().filter_map(|it| if let attest::Tx::Buffered { buffer, .. } = &it.tx { Some(*buffer) } else { None }).collect();
    let me = payer.address();
    let filters = json!([
        {"memcmp": {"offset": 0, "bytes": pqtlsn_sol_seat::chain::base58(&wa::buffer::MAGIC)}},
        {"memcmp": {"offset": wa::buffer::POSTER, "bytes": b58(&me)}},
    ]);
    for (stale, _) in chain.program_accounts(program, filters)?.into_iter().filter(|(b, _)| !current.contains(b)) {
        out.note(chain.send("collateral buffer close", &[attest::buffer_close(program, &me, &stale)], &[payer])?.line());
        out.line(format!("{:<34} closed (a buffer no longer posted)", b58(&stale)));
    }
    let mut failed = Vec::new();
    for it in &items {
        match send_item(chain, payer, it, out) {
            Ok(()) => out.line(format!("{:<34} posted", it.label)),
            Err(e) => {
                out.line(format!("{:<34} failed: {e}", it.label));
                failed.push(it.label);
            }
        }
    }
    if !failed.is_empty() {
        return Err(format!("not posted: {}", failed.join(", ")));
    }
    Ok(items.len())
}

/// The longest interval `keep` takes: a document is posted once the chain's copy is
/// [`attest::REFRESH_AGE_S`] old, at the first round after, and a registration is refused against
/// collateral issued more than `pqtlsn_attest::MAX_COLLATERAL_AGE_S` (7 days) before, so rounds
/// at most the four days between the two apart keep it posted.
pub const KEEP_MAX_EVERY_S: u64 = (pqtlsn_attest::MAX_COLLATERAL_AGE_S - attest::REFRESH_AGE_S) as u64;
/// `keep`'s default interval: twice a day. A round that posts nothing costs no transaction (one
/// fetch from Intel and the held accounts read), so a revocation reaches the chain within half a day.
pub const KEEP_EVERY_S: u64 = 43_200;
const _: () = assert!(KEEP_MAX_EVERY_S == 345_600 && KEEP_EVERY_S < KEEP_MAX_EVERY_S);

fn keep_interval(every_s: u64) -> Res<u64> {
    if every_s == 0 || every_s > KEEP_MAX_EVERY_S {
        return Err(format!(
            "--every-s {every_s}: between 1 and {KEEP_MAX_EVERY_S} (a document is posted when the chain's copy is {} days old, and a registration is refused against collateral issued more than {} days before)",
            attest::REFRESH_AGE_S / 86_400,
            pqtlsn_attest::MAX_COLLATERAL_AGE_S / 86_400
        ));
    }
    Ok(every_s)
}

/// `collateral keep`: each round, each platform's collateral fetched and posted where the chain's
/// copy is due ([`attest::post_plan`] at [`attest::REFRESH_AGE_S`]; `crate::keeper`).
struct Keep<'a> {
    ctx: &'a Ctx,
    payer: Keypair,
    platforms: Vec<([u8; 6], CaType)>,
    set: TcbSet,
}

impl Keeper for Keep<'_> {
    type Entry = ([u8; 6], CaType);
    const EVERY_S: u64 = KEEP_EVERY_S;

    fn wanted(&mut self, _: &Out) -> Res<Vec<Self::Entry>> {
        Ok(self.platforms.clone())
    }

    fn label(&self, (fmspc, ca): &Self::Entry) -> String {
        format!("{} {}", hex(fmspc), ca.name())
    }

    fn work(&mut self, (fmspc, ca): Self::Entry, out: &Out) -> Res<Value> {
        let now = pcs::unix_now();
        let c = pcs::fetch(&fmspc, ca, self.set, now)?;
        let eval = pcs::tcb_eval(&c)?;
        let n = post_collateral(
            &self.ctx.chain,
            &self.ctx.base(),
            &self.payer,
            &c,
            &pqtlsn_attest::INTEL_SGX_ROOT_CA_KEY,
            now,
            attest::REFRESH_AGE_S,
            out,
        )?;
        Ok(
            json!({"line": format!("{} set, evaluation {eval}: {n} items posted", self.set.name()), "tcb_set": self.set.name(), "tcb_evaluation_data_number": eval, "posted": n}),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Item 2 of the waste audit: `keep`'s rounds may be four days apart, not one, since it posts
    /// by the chain's copy's age; a longer interval would let a registration meet collateral over
    /// seven days old.
    #[test]
    fn keep_rounds_may_be_up_to_four_days_apart() {
        assert!(keep_interval(KEEP_EVERY_S).is_ok());
        assert!(keep_interval(86_401).is_ok(), "the old one-day cap is gone");
        assert!(keep_interval(KEEP_MAX_EVERY_S).is_ok());
        assert!(keep_interval(KEEP_MAX_EVERY_S + 1).is_err());
        assert!(keep_interval(0).is_err());
        // The oldest document a registration can meet: posted at the first round after it turned
        // three days old.
        assert!(attest::REFRESH_AGE_S + KEEP_MAX_EVERY_S as i64 <= pqtlsn_attest::MAX_COLLATERAL_AGE_S);
    }

    /// `show` names every field of the record.
    #[test]
    fn show_prints_every_field() {
        use wa::appraisal as ap;
        let seat: Address = [7; 32];
        let mut d = vec![0u8; at::LEN];
        d[..8].copy_from_slice(&at::MAGIC);
        d[at::SEAT..at::SEAT + 32].copy_from_slice(&[7; 32]);
        d[at::PAYER..at::PAYER + 32].copy_from_slice(&[0x99; 32]);
        d[at::VALID_UNTIL..at::VALID_UNTIL + 8].copy_from_slice(&(1_796_938_332i64 + 172_800).to_le_bytes());
        d[at::QUOTE_SLOT..at::QUOTE_SLOT + 8].copy_from_slice(&4_242u64.to_le_bytes());
        d[at::COLLATERAL_ISSUED..at::COLLATERAL_ISSUED + 8].copy_from_slice(&1_796_900_000i64.to_le_bytes());
        d[at::ENDPOINT..at::ENDPOINT + 18].copy_from_slice(b"seat.example:47910");
        let a = &mut d[at::APPRAISAL..];
        a[ap::TEE] = wa::TEE_TDX;
        (a[ap::EVIDENCE], a[ap::ALGORITHM], a[ap::STATUS], a[ap::MEASUREMENT_VERSION]) = (1, 1, 1, 3);
        (a[ap::PCK_CA], a[ap::SGX_TYPE], a[ap::PLATFORM_FLAGS]) = (1, 1, 0x84);
        a[ap::ROOT..ap::ROOT + 32].copy_from_slice(&wa::INTEL_ROOT);
        a[ap::TCB_EVAL..ap::TCB_EVAL + 4].copy_from_slice(&20u32.to_le_bytes());
        a[ap::N_ADVISORIES] = 2 | ap::ADVISORIES_INCOMPLETE;
        a[ap::ADVISORIES..ap::ADVISORIES + 4].copy_from_slice(&[0x20, 0x05, 0x2a, 0x00]);
        a[ap::UNIX..ap::UNIX + 8].copy_from_slice(&1_796_938_332i64.to_le_bytes());
        a[ap::FMSPC..ap::FMSPC + 6].copy_from_slice(&[0xb0, 0xc0, 0x6f, 0, 0, 0]);
        a[ap::IMAGE..ap::IMAGE + 32].copy_from_slice(&[0xcc; 32]);
        a[ap::PLATFORM..ap::PLATFORM + 32].copy_from_slice(&[0xdd; 32]);
        a[ap::PPID_HASH..ap::PPID_HASH + 32].copy_from_slice(&[0xaa; 32]);
        a[ap::MROWNER..ap::MROWNER + 48].copy_from_slice(&[0xbb; 48]);
        let (lines, fields) = record_fields(&seat, &d, 1_796_938_400, true).unwrap();
        let text = lines.join("\n");
        for want in [
            "counts now, for 172732 s more",
            "evidence            1 (TDX DCAP quote, ECDSA P-256)",
            "algorithm           1 (ECDSA P-256 with SHA-256 (classical))",
            &format!("image               {} (version 3)", "cc".repeat(32)),
            &format!("platform            {}", "dd".repeat(32)),
            &format!("payer               {} (paid", b58(&[0x99; 32])),
            "registered          2026-12-10T21:32:12Z",
            "(Intel SGX Root CA)",
            &format!("MROWNER             {}", "bb".repeat(48)),
            "TCB status          1 (SWHardeningNeeded)",
            "TCB evaluation      20",
            "INTEL-SA-01312 INTEL-SA-00042 (INCOMPLETE",
            "collateral issued   2026-12-10T10:53:20Z (1796900000)",
            "valid until         2026-12-12T21:32:12Z",
            "quote slot          4242",
            "FMSPC               b0c06f000000",
            &format!("PPID hash           {}", "aa".repeat(32)),
            "PCK CA              1 (PCK Platform CA)",
            "SGX type            1",
            "platform flags      0x84 (dynamic platform no, cached keys no, SMT yes)",
            "endpoint            seat.example:47910",
        ] {
            assert!(text.contains(want), "{want}\n{text}");
        }
        let f: serde_json::Map<String, Value> = fields.into_iter().map(|(k, v)| (k.to_string(), v)).collect();
        assert_eq!(
            (f["valid_until_unix"].as_i64(), f["tcb_eval"].as_u64(), f["counts"].as_bool()),
            (Some(1_796_938_332 + 172_800), Some(20), Some(true))
        );
        let lapsed = record_fields(&seat, &d, 1_796_938_332 + 172_801, false).unwrap().0;
        assert!(lapsed[0].contains("lapsed"), "{}", lapsed[0]);
        assert!(record_fields(&[8; 32], &d, 0, false).is_err());
    }

    #[test]
    fn the_bound_slot_is_found_or_the_quote_is_too_old() {
        use pqtlsn_attest::test_pki;
        let mut rd = [0u8; 64];
        rd[32..].copy_from_slice(&[8; 32]);
        let (quote, _) = test_pki::make(&test_pki::Spec { report_data: rd, ..test_pki::Spec::default() });
        let mut sh = 3u64.to_le_bytes().to_vec();
        for (slot, h) in [(90u64, 9u8), (88, 8), (85, 5)] {
            sh.extend(slot.to_le_bytes());
            sh.extend([h; 32]);
        }
        assert_eq!(bound_slot(&quote, &sh, None), Ok(88));
        assert_eq!(bound_slot(&quote, &sh, Some(88)), Ok(88));
        assert!(bound_slot(&quote, &sh, Some(90)).unwrap_err().contains("another slot's hash"));
        assert!(bound_slot(&quote, &sh, Some(70)).unwrap_err().contains("older than 512 slots"));
        let mut gone = sh[..8 + 40].to_vec();
        gone[..8].copy_from_slice(&1u64.to_le_bytes());
        assert!(bound_slot(&quote, &gone, None).unwrap_err().contains("the quote is older than 512 slots: ask the seat for a fresh one"));
    }

    /// `verify` checks the full quote under the root it is given, and the binding of the seat's
    /// keys for the profile's program and cluster: under the other root, for another key or
    /// another cluster, or past the collateral's age, it refuses.
    #[test]
    fn verify_accepts_the_binding_under_its_root_only() {
        let (program, genesis, pk, link, slot_hash) = ([0x9d; 32], [0x5e; 32], [7u8; 40], [0x1c; 32], [0x51; 32]);
        let rd = pqtlsn_attest::binding::report_data(&HostSha, &program, &genesis, &pk, &link, &slot_hash);
        let spec = pqtlsn_attest::test_pki::Spec { report_data: rd, ..pqtlsn_attest::test_pki::Spec::default() };
        let (q, c) = pqtlsn_attest::test_pki::make(&spec);
        let check = |program: [u8; 32], genesis: [u8; 32], pk: [u8; 40], now: i64, root: Root| {
            let rd = pqtlsn_attest::binding::report_data(&HostSha, &program, &genesis, &pk, &link, &bound_slot_hash(&q).unwrap());
            pqtlsn_attest::host::check_quote_under(&q, &c, now, &rd, &root.key()).is_ok()
        };
        let now = spec.issued + 86_400;
        assert!(check(program, genesis, pk, now, Root::Test));
        assert!(!check(program, genesis, pk, now, Root::Intel), "the test PKI under Intel's root");
        assert!(!check(program, genesis, [8; 40], now, Root::Test), "another seat key");
        assert!(!check(program, [0; 32], pk, now, Root::Test), "another cluster");
        assert!(!check(program, genesis, pk, spec.issued + 90 * 86_400, Root::Test), "stale collateral");
    }
}
