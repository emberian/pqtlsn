//! What every command that touches the chain starts from: the chosen profile, its chain, its keys.

use crate::net::{addr, Chain};
use crate::profile::{self, Profile, Profiles, Res};
use pqtlsn_sol_seat::soltx::{Address, Keypair};
use std::path::PathBuf;
use std::sync::Arc;

/// Options every command takes (before or after its name).
#[derive(clap::Args, Clone, Debug, Default)]
pub struct Global {
    /// The profile to use (default: `PQTLSN_SOL_PROFILE`, else the file's `default`).
    #[arg(long, global = true)]
    pub profile: Option<String>,
    /// The profiles file (default: `$PQTLSN_SOL_HOME/profiles.toml`, `~/.config/pqtlsn-sol/profiles.toml`).
    #[arg(long, global = true, env = "PQTLSN_SOL_PROFILES")]
    pub profiles: Option<PathBuf>,
    /// Sign and pay with this Solana keypair file instead of the profile's (another party of an
    /// escrow, a keeper's own key).
    #[arg(long, global = true)]
    pub keypair: Option<PathBuf>,
    /// One JSON object on stdout and nothing else there (a command that runs until stopped, a keeper
    /// or the bridge: JSON lines, one object a row as it happens); a non-zero exit on any failure.
    #[arg(long, global = true)]
    pub json: bool,
    /// Answer yes to every question (a script's run; the questions are printed anyway).
    #[arg(short = 'y', long, global = true)]
    pub yes: bool,
}

impl Global {
    /// The profiles file this run reads and writes.
    #[must_use]
    pub fn profiles_path(&self) -> PathBuf {
        self.profiles.clone().unwrap_or_else(|| profile::home().join("profiles.toml"))
    }
}

/// A command's view of its profile.
pub struct Ctx {
    pub path: PathBuf,
    pub file: Profiles,
    /// The chosen profile's name and value.
    pub name: String,
    pub profile: Profile,
    /// Shared with what runs beside the command (a seat's sessions read the chain through it).
    pub chain: Arc<Chain>,
    keypair: Option<PathBuf>,
    pub yes: bool,
}

/// The applications whose program a profile may name.
#[derive(Clone, Copy, Debug)]
pub enum App {
    Escrow,
    Lockfile,
    Sentry,
    Feeds,
    Consumer,
}

impl Ctx {
    /// The profile `g` selects, and its chain.
    pub fn load(g: &Global) -> Res<Self> {
        let path = g.profiles_path();
        let file = Profiles::load(&path)?;
        let (name, profile) = file.select(g.profile.as_deref(), &path)?;
        let (name, profile) = (name, profile.clone());
        let chain = Chain::new(&profile).map_err(|e| format!("profile \"{name}\": {e}"))?;
        Ok(Self { path, file, name, profile, chain: Arc::new(chain), keypair: g.keypair.clone(), yes: g.yes })
    }

    /// The keypair that signs and pays: `--keypair`, else the profile's.
    pub fn keypair(&self) -> Res<Keypair> {
        crate::keys::keypair(&self.keypair_path()?)
    }

    /// The file of [`Ctx::keypair`].
    pub fn keypair_path(&self) -> Res<PathBuf> {
        self.keypair
            .clone()
            .or_else(|| self.profile.keypair.clone())
            .ok_or_else(|| format!("profile \"{}\" names no keypair (keypair in {}), and no --keypair was given", self.name, self.path.display()))
    }

    #[must_use]
    pub fn base(&self) -> Address {
        self.chain.base_program()
    }

    pub fn mint(&self) -> Res<Address> {
        addr("mint", &self.profile.mint)
    }

    pub fn builder(&self) -> Res<Address> {
        addr("builder", &self.profile.builder)
    }

    /// The base program's instruction builders for this profile's deployment (its program, mint
    /// and builders' wallet).
    pub fn ix(&self) -> Res<crate::Ix> {
        Ok(crate::Ix::new(self.base(), self.mint()?, self.builder()?))
    }

    /// The DREGG token account of `owner`: the profile's `token` for the profile's own keypair
    /// when it names one, else `owner`'s associated account.
    pub fn token_of(&self, owner: &Address) -> Res<Address> {
        let mine = self.keypair.is_none() && self.keypair().is_ok_and(|k| k.address() == *owner);
        if mine && self.profile.token != "auto" {
            return addr("token", &self.profile.token);
        }
        Ok(crate::associated_token(owner, &self.mint()?))
    }

    /// `owner`'s DREGG account ([`Ctx::token_of`]) to pay from: an error naming the owner and the
    /// account when it does not exist at the profile's commitment.
    pub fn token_from(&self, owner: &Address) -> Res<Address> {
        let t = self.token_of(owner)?;
        if self.chain.account(&t)?.is_none() {
            return Err(format!(
                "{}'s DREGG account {} does not exist (at {} commitment): `pqtlsn-sol init` creates a keypair's own",
                crate::out::b58(owner),
                crate::out::b58(&t),
                self.chain.commitment()
            ));
        }
        Ok(t)
    }

    /// `owner`'s DREGG account ([`Ctx::token_of`]) to pay into, with the instruction that creates
    /// it first when it is `owner`'s associated account and does not exist yet (`payer` pays its
    /// rent, said on `out`); an account the profile names that does not exist, or one the token
    /// program does not own, is an error naming it. `who` names the owner's part ("seat owner").
    pub fn token_to(
        &self,
        who: &str,
        owner: &Address,
        payer: &Address,
        out: &crate::out::Out,
    ) -> Res<(Address, Option<pqtlsn_sol_seat::soltx::Instruction>)> {
        use crate::out::b58;
        let mint = self.mint()?;
        let t = self.token_of(owner)?;
        let is_ata = t == crate::associated_token(owner, &mint);
        match self.chain.account(&t)? {
            Some(a) if a.owner == crate::TOKEN_2022 => Ok((t, None)),
            Some(a) if is_ata && a.owner == crate::SYSTEM && a.data.is_empty() => {
                out.note(format!(
                    "creating the {who}'s DREGG account {} (the associated account of {}), its rent paid by {}",
                    b58(&t),
                    b58(owner),
                    b58(payer)
                ));
                Ok((t, Some(crate::create_associated_token(payer, owner, &mint))))
            }
            Some(a) => Err(format!("the {who}'s DREGG account {} is owned by {} and not by the token program", b58(&t), b58(&a.owner))),
            None if is_ata => {
                out.note(format!(
                    "creating the {who}'s DREGG account {} (the associated account of {}), its rent paid by {}",
                    b58(&t),
                    b58(owner),
                    b58(payer)
                ));
                Ok((t, Some(crate::create_associated_token(payer, owner, &mint))))
            }
            None => Err(format!(
                "the {who}'s DREGG account {} (the profile's \"token\") does not exist at {} commitment",
                b58(&t),
                self.chain.commitment()
            )),
        }
    }

    /// `owner`'s DREGG account to receive a program payout or bond refund (`Reopen`, `Settle`,
    /// `CloseRequest`): uses [`Ctx::token_of`] when it already takes a plain Token-2022 transfer
    /// ([`crate::token::account_takes`]) or creates the associated account if missing/empty; when
    /// the account exists on-chain but refuses plain CPI transfers (for instance because `owner`
    /// enabled Token-2022 `MemoTransfer` / `CpiGuard` or the account is frozen), falls back to a
    /// clean 165-byte deterministic auxiliary Token-2022 account owned by `owner` (created via
    /// `Transfer` + `AllocateWithSeed` + `InitializeAccount3` with `payer` as base and rent payer,
    /// or reused if already present and clean).
    pub fn payout_token_to(
        &self,
        who: &str,
        owner: &Address,
        payer: &Address,
        out: &crate::out::Out,
    ) -> Res<(Address, Vec<pqtlsn_sol_seat::soltx::Instruction>)> {
        use crate::out::b58;
        let mint = self.mint()?;
        let t = self.token_of(owner)?;
        let is_ata = t == crate::associated_token(owner, &mint);
        match self.chain.account(&t)? {
            Some(a) if crate::token::account_takes(&a.owner, &a.data, &mint, owner) => Ok((t, Vec::new())),
            None if is_ata => {
                out.note(format!(
                    "creating the {who}'s DREGG account {} (the associated account of {}), its rent paid by {}",
                    b58(&t),
                    b58(owner),
                    b58(payer)
                ));
                Ok((t, vec![crate::create_associated_token(payer, owner, &mint)]))
            }
            Some(a) if is_ata && a.owner == crate::SYSTEM && a.data.is_empty() => {
                out.note(format!(
                    "creating the {who}'s DREGG account {} (the associated account of {}), its rent paid by {}",
                    b58(&t),
                    b58(owner),
                    b58(payer)
                ));
                Ok((t, vec![crate::create_associated_token(payer, owner, &mint)]))
            }
            None => Err(format!(
                "the {who}'s DREGG account {} (the profile's \"token\") does not exist at {} commitment",
                b58(&t),
                self.chain.commitment()
            )),
            Some(_) => {
                for attempt in 0..crate::token::AUX_TOKEN_ATTEMPTS {
                    let (aux, seed) = crate::token::aux_address(payer, owner, &mint, attempt);
                    match self.chain.account(&aux)? {
                        Some(a) if crate::token::account_takes(&a.owner, &a.data, &mint, owner) => {
                            out.note(format!(
                                "the {who}'s DREGG account {} does not take a plain transfer (e.g. MemoTransfer or frozen); reusing clean auxiliary DREGG account {} owned by {}",
                                b58(&t),
                                b58(&aux),
                                b58(owner)
                            ));
                            return Ok((aux, Vec::new()));
                        }
                        None => {
                            let rent = self.chain.rent_exempt(crate::token::ACCOUNT_LEN)?;
                            out.note(format!(
                                "the {who}'s DREGG account {} does not take a plain transfer (e.g. MemoTransfer or frozen); creating clean auxiliary DREGG account {} owned by {}, its rent paid by {}",
                                b58(&t),
                                b58(&aux),
                                b58(owner),
                                b58(payer)
                            ));
                            return Ok((aux, crate::token::create_aux_instructions(payer, &aux, &seed, owner, &mint, rent)));
                        }
                        Some(a) if a.owner == crate::SYSTEM && a.data.is_empty() => {
                            let rent = self.chain.rent_exempt(crate::token::ACCOUNT_LEN)?;
                            let need = rent.saturating_sub(a.lamports);
                            out.note(format!(
                                "the {who}'s DREGG account {} does not take a plain transfer (e.g. MemoTransfer or frozen); creating clean auxiliary DREGG account {} owned by {}, its rent paid by {}",
                                b58(&t),
                                b58(&aux),
                                b58(owner),
                                b58(payer)
                            ));
                            return Ok((aux, crate::token::create_aux_instructions(payer, &aux, &seed, owner, &mint, need)));
                        }
                        Some(_) => {}
                    }
                }
                Err(format!(
                    "the {who}'s DREGG account {} does not take a plain transfer and all {} auxiliary slots for {} are unavailable",
                    b58(&t),
                    crate::token::AUX_TOKEN_ATTEMPTS,
                    b58(owner)
                ))
            }
        }
    }

    /// The signing keypair's DREGG token account.
    pub fn token(&self) -> Res<Address> {
        self.token_of(&self.keypair()?.address())
    }

    /// An application's program, or an error naming the profile key to set.
    pub fn program(&self, app: App) -> Res<Address> {
        let p = &self.profile.programs;
        let (key, v) = match app {
            App::Escrow => ("escrow", &p.escrow),
            App::Lockfile => ("lockfile", &p.lockfile),
            App::Sentry => ("sentry", &p.sentry),
            App::Feeds => ("feeds", &p.feeds),
            App::Consumer => ("consumer", &p.consumer),
        };
        let v =
            v.as_deref().ok_or_else(|| format!("profile \"{}\" names no {key} program (programs.{key} in {})", self.name, self.path.display()))?;
        addr(&format!("programs.{key}"), v)
    }

    /// A seat by its name in the profile's address book, or by address.
    pub fn seat(&self, name_or_address: &str) -> Res<(Address, Option<&profile::Seat>)> {
        if let Some(s) = self.profile.seats.get(name_or_address) {
            let account = s.account.as_deref().ok_or_else(|| {
                format!(
                    "seat \"{name_or_address}\" of profile \"{}\" has no account yet (an attested seat's account is made when it boots)",
                    self.name
                )
            })?;
            return Ok((addr(&format!("seats.{name_or_address}.account"), account)?, Some(s)));
        }
        let a = addr("seat", name_or_address).map_err(|_| {
            let known: Vec<&str> = self.profile.seats.keys().map(String::as_str).collect();
            format!("seat \"{name_or_address}\": neither a seat of profile \"{}\" ({}) nor an address", self.name, known.join(", "))
        })?;
        let entry = self.profile.seats.values().find(|s| s.account.as_deref() == Some(name_or_address));
        Ok((a, entry))
    }

    /// The profile's only seat, when it has exactly one (the default of `ask`).
    pub fn only_seat(&self) -> Res<String> {
        let mut it = self.profile.seats.keys();
        match (it.next(), it.next()) {
            (Some(n), None) => Ok(n.clone()),
            (None, _) => Err(format!("profile \"{}\" has no seats: name one with --seat ADDRESS, or `pqtlsn-sol seat create`", self.name)),
            (Some(_), Some(_)) => Err(format!(
                "profile \"{}\" has several seats ({}): choose one with --seat",
                self.name,
                self.profile.seats.keys().cloned().collect::<Vec<_>>().join(", ")
            )),
        }
    }

    /// A prover key by its name in the profile, or by address.
    pub fn prover(&self, name_or_address: &str) -> Res<Address> {
        match self.profile.provers.get(name_or_address) {
            Some(a) => addr(&format!("provers.{name_or_address}"), a),
            None => addr("prover", name_or_address),
        }
    }

    /// Write the profile back (after `seat create` added a seat, say).
    pub fn save(&mut self) -> Res<()> {
        self.file.profiles.insert(self.name.clone(), self.profile.clone());
        self.file.save(&self.path)
    }

    /// Ask before a step that spends or publishes; `--yes` answers for the user, and a run with no
    /// terminal on stdin is refused rather than taken as yes.
    pub fn confirm(&self, question: &str) -> Res<()> {
        confirm(question, self.yes)
    }
}

/// `question` on stderr, `[y/N]`.
pub fn confirm(question: &str, yes: bool) -> Res<()> {
    use std::io::{BufRead, IsTerminal};
    eprint!("{question} [y/N] ");
    if yes {
        eprintln!("y (--yes)");
        return Ok(());
    }
    if !std::io::stdin().is_terminal() {
        eprintln!();
        return Err("no answer (stdin is not a terminal): pass --yes to agree".into());
    }
    let mut line = String::new();
    std::io::stdin().lock().read_line(&mut line).map_err(|e| e.to_string())?;
    if matches!(line.trim(), "y" | "Y" | "yes") {
        Ok(())
    } else {
        Err("not confirmed".into())
    }
}
