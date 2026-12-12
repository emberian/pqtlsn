//! `pqtlsn-sol init`: write a profile for a cluster, and make the keypair's DREGG account.

use crate::ctx::{Ctx, Global};
use crate::net::addr;
use crate::out::{b58, Out};
use crate::profile::{self, ClusterName, Commitment, Profile, Profiles, Programs, Res};
use pqtlsn_sol_seat::chain::{base58, RpcChain};
use pqtlsn_sol_wire::cluster::{Apps, DEVNET, MAINNET, MAINNET_NOTICE};
use std::path::PathBuf;

/// Write (or rewrite) a profile: the cluster's endpoints and genesis hash, the programs, the
/// keypair, the commitment; then create the keypair's DREGG account if it has none.
///
/// The profile is named by `--profile` (default: the cluster's name). The first profile written
/// becomes the file's default. `devnet` knows its endpoint and base program; `mainnet` asks for
/// your endpoint and for your acknowledgement of what the program there is; `local` is what
/// `pqtlsn-sol local up` writes for you.
#[derive(clap::Args)]
pub struct Args {
    /// Which cluster.
    #[arg(long, value_enum, default_value_t = ClusterName::Devnet)]
    pub cluster: ClusterName,
    /// A JSON-RPC endpoint (repeat for several, on distinct hosts: each read comes from the first
    /// that answers, the next tried when one fails). Default: devnet's public endpoint; local: http://127.0.0.1:18899. Mainnet has none.
    #[arg(long = "rpc")]
    pub rpc: Vec<String>,
    /// The commitment every command reads and sends at (default: finalized on mainnet, confirmed
    /// elsewhere). A seat reads at finalized whatever this says.
    #[arg(long, value_enum)]
    pub commitment: Option<Commitment>,
    /// The sol-pqtlsn program (default: the cluster's deployment).
    #[arg(long)]
    pub base: Option<String>,
    /// The escrow program (default, without --base: the cluster's deployment; so for the four below).
    #[arg(long)]
    pub escrow: Option<String>,
    /// The lockfile watchtower program.
    #[arg(long)]
    pub lockfile: Option<String>,
    /// The registry sentry program.
    #[arg(long)]
    pub sentry: Option<String>,
    /// The feeds program.
    #[arg(long)]
    pub feeds: Option<String>,
    /// The example consumer program.
    #[arg(long)]
    pub consumer: Option<String>,
    /// Micro-lamports per compute unit on every transaction (on mainnet under load a transaction
    /// without one may not land).
    #[arg(long, default_value_t = 0)]
    pub priority_fee: u64,
    /// Write the profile only: do not look for or create the DREGG account.
    #[arg(long)]
    pub no_token: bool,
}

/// The profile `a` describes, checked against the endpoints (`yes`: the mainnet question).
pub fn profile_of(g: &Global, a: &Args, name: &str, yes: bool) -> Res<Profile> {
    let table = match a.cluster {
        ClusterName::Devnet => Some(DEVNET),
        ClusterName::Mainnet => Some(MAINNET),
        ClusterName::Local => None,
    };
    let rpc = if !a.rpc.is_empty() {
        a.rpc.clone()
    } else {
        match a.cluster {
            ClusterName::Local => vec!["http://127.0.0.1:18899".into()],
            _ => vec![table
                .and_then(|t| t.rpc)
                .map(str::to_string)
                .ok_or("mainnet: name your RPC endpoint with --rpc (this client does not choose a provider for you)")?],
        }
    };
    let endpoints: Vec<&str> = rpc.iter().map(String::as_str).collect();
    let genesis = base58(&RpcChain::genesis_hash(&endpoints).map_err(|e| format!("{}: {e}", rpc.join(", ")))?);
    match table {
        Some(t) if t.genesis != genesis => {
            return Err(format!("{}: the endpoint serves another cluster (genesis {genesis}, {} is {})", a.cluster.as_str(), t.name, t.genesis))
        }
        None if [DEVNET.genesis, MAINNET.genesis].contains(&genesis.as_str()) => {
            return Err(format!("local: {} is not a local validator (genesis {genesis} is a public cluster's)", rpc.join(", ")))
        }
        _ => {}
    }
    let acknowledge_mainnet = if a.cluster == ClusterName::Mainnet {
        eprintln!("{MAINNET_NOTICE}");
        crate::ctx::confirm("Write a mainnet profile that sends transactions there?", yes)?;
        true
    } else {
        false
    };
    let base = a
        .base
        .clone()
        .or_else(|| table.and_then(|t| t.program).map(str::to_string))
        .ok_or_else(|| format!("{}: sol-pqtlsn is not deployed there by this build: name the program with --base", a.cluster.as_str()))?;
    addr("--base", &base)?;
    for (k, v) in [("--escrow", &a.escrow), ("--lockfile", &a.lockfile), ("--sentry", &a.sentry), ("--feeds", &a.feeds), ("--consumer", &a.consumer)]
    {
        if let Some(v) = v {
            addr(k, v)?;
        }
    }
    // The applications deployed beside the cluster's base program, unless named; none beside a base
    // program named with --base (they are built for one base program and read no other).
    let apps = if a.base.is_none() { table.map(|t| t.apps) } else { None };
    let app =
        |named: &Option<String>, of: fn(&Apps) -> Option<&'static str>| named.clone().or_else(|| apps.as_ref().and_then(of).map(str::to_string));
    let keypair = g.keypair.clone().unwrap_or_else(|| profile::home().join(format!("{name}.json")));
    // Local validators place a DREGG-shaped mint at mainnet's address (`local up`).
    let (mint, builder) = table.map_or((MAINNET.mint, MAINNET.builder), |t| (t.mint, t.builder));
    Ok(Profile {
        cluster: a.cluster,
        rpc,
        genesis,
        commitment: a.commitment.unwrap_or(if a.cluster == ClusterName::Mainnet { Commitment::Finalized } else { Commitment::Confirmed }),
        keypair: Some(keypair),
        token: "auto".into(),
        mint: mint.into(),
        builder: builder.into(),
        programs: Programs {
            base,
            escrow: app(&a.escrow, |t| t.escrow),
            lockfile: app(&a.lockfile, |t| t.lockfile),
            sentry: app(&a.sentry, |t| t.sentry),
            feeds: app(&a.feeds, |t| t.feeds),
            consumer: app(&a.consumer, |t| t.consumer),
        },
        priority_fee: a.priority_fee,
        server_roots: Vec::new(),
        acknowledge_mainnet,
        seats: Default::default(),
        provers: Default::default(),
        prover: None,
        local: None,
        status: None,
    })
}

/// Write `p` as profile `name` of the file `g` names (keeping its seats and provers if it existed),
/// making it the default if the file has none.
pub fn write(g: &Global, name: &str, mut p: Profile) -> Res<PathBuf> {
    let path = g.profiles_path();
    let mut file = Profiles::load(&path)?;
    if let Some(old) = file.profiles.get(name) {
        if old.genesis == p.genesis {
            p.seats = old.seats.clone();
            p.provers = old.provers.clone();
            p.prover = old.prover.clone();
        }
    }
    file.profiles.insert(name.to_string(), p);
    file.default.get_or_insert_with(|| name.to_string());
    file.save(&path)?;
    Ok(path)
}

/// The profile's keypair (made if missing) and its DREGG account (created if missing; a local
/// validator funds the keypair first). Returns the keypair's address and its token account.
pub fn ensure_keypair_and_token(ctx: &Ctx, out: &Out) -> Res<([u8; 32], [u8; 32])> {
    let path = profile::expand(&ctx.keypair_path()?);
    let k = if path.exists() {
        ctx.keypair()?
    } else {
        let k = crate::keys::new_keypair(&path)?;
        out.note(format!("keypair {} written to {}", b58(&k.address()), path.display()));
        k
    };
    let me = k.address();
    let token = ctx.token()?;
    if ctx.chain.account(&token)?.is_some() {
        return Ok((me, token));
    }
    if ctx.chain.balance(&me)? < 10_000_000 {
        if ctx.profile.cluster == ClusterName::Local {
            ctx.chain.airdrop(&me, 100_000_000_000)?;
            out.note(format!("airdropped 100 SOL to {}", b58(&me)));
        } else {
            return Err(format!(
                "{} has no SOL to create its DREGG account {}: fund it (devnet: https://faucet.solana.com), then run init again",
                b58(&me),
                b58(&token)
            ));
        }
    }
    let ix = crate::create_associated_token(&me, &me, &ctx.mint()?);
    let landed = ctx.chain.send("create DREGG account", &[ix], &[&k])?;
    out.note(landed.line());
    Ok((me, token))
}

pub fn run(g: &Global, a: Args, out: &mut Out) -> Res<()> {
    let name = g.profile.clone().unwrap_or_else(|| a.cluster.as_str().to_string());
    let p = profile_of(g, &a, &name, g.yes)?;
    let (genesis, commitment, cluster) = (p.genesis.clone(), p.commitment, p.cluster);
    let path = write(g, &name, p)?;
    out.line(format!("profile \"{name}\" written to {} ({}, genesis {genesis}, {})", path.display(), cluster.as_str(), commitment.as_str()));
    out.set("profile", name.clone());
    out.set("file", path.display().to_string());
    out.set("genesis", genesis);
    if a.no_token {
        return Ok(());
    }
    let ctx = Ctx::load(&Global { profile: Some(name), ..g.clone() })?;
    let (me, token) = ensure_keypair_and_token(&ctx, out)?;
    out.line(format!("keypair {}   DREGG account {}", b58(&me), b58(&token)));
    out.set("keypair", b58(&me));
    out.set("token", b58(&token));
    Ok(())
}
