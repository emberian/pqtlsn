//! sol-pqtlsn client: the programs' instructions as [`soltx::Instruction`]s over 32-byte addresses
//! (no Solana SDK: [`net::Chain`] signs and sends them), the PDAs, DREGG Token-2022 account
//! images for local tests, and [`canned`], a complete TLS 1.3 session (records sealed with real
//! ChaCha20-Poly1305 under a known secret, a real statement, real Jorts Everyday80 seat
//! signatures) to drive the program without a live server.

/// This build's version, as `pqtlsn-sol --version` prints it.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

pub mod answer;
pub mod attest;
pub mod attested_seat;
pub mod canned;
pub mod cli;
pub mod closure;
pub mod collateral;
pub mod consumer;
pub mod ctx;
pub mod endorsement;
pub mod errors;
pub mod escrow;
pub mod feeds;
pub mod finish;
pub mod image;
pub mod keeper;
pub mod keys;
pub mod lockfile;
pub mod net;
pub mod out;
pub mod pcs;
pub mod profile;
pub mod question;
pub mod relay;
pub mod releases;
pub mod seat_host;
pub mod sentry;
pub mod status;
pub mod token;
pub mod unseal;
pub mod warm;

use pqtlsn_crypto::keccak::Keccak256;
use pqtlsn_sol_seat::soltx::{self, AccountMeta, Address, Instruction};
use pqtlsn_sol_wire::account::*;
use pqtlsn_sol_wire::{base58_32, ix};

/// The system program.
pub const SYSTEM: Address = soltx::SYSTEM;
/// Token-2022, the associated token account program, and an owner's associated Token-2022
/// account for a mint.
pub use soltx::{associated_token, ATA_PROGRAM, TOKEN_2022};
/// `BPFLoaderUpgradeab1e11111111111111111111111`.
pub const UPGRADEABLE_LOADER: Address = base58_32(b"BPFLoaderUpgradeab1e11111111111111111111111");
/// The DREGG mint on mainnet; a deployment's mint is its profile's (`profile.mint`).
pub const DREGG_MINT_MAINNET: Address = base58_32(b"XkeTXo1125vz5H9svJpGiw4JvLbN8VmMu9cmMvspump");

/// The program-derived address of `seeds` under `program`.
#[must_use]
pub fn pda(seeds: &[&[u8]], program: &Address) -> Address {
    pda_bump(seeds, program).0
}

/// [`pda`] and its bump: what an instruction that creates the account passes the program.
#[must_use]
pub fn pda_bump(seeds: &[&[u8]], program: &Address) -> (Address, u8) {
    soltx::find_program_address(seeds, program).expect("some bump gives an address off the curve")
}

/// The upgradeable loader's ProgramData account of `program`, which names its upgrade authority.
#[must_use]
pub fn program_data(program: &Address) -> Address {
    pda(&[program], &UPGRADEABLE_LOADER)
}

/// The associated token program's `CreateIdempotent` of `owner`'s account for `mint`, `payer`
/// paying its rent (170 bytes).
#[must_use]
pub fn create_associated_token(payer: &Address, owner: &Address, mint: &Address) -> Instruction {
    Instruction {
        program: ATA_PROGRAM,
        accounts: vec![ws(*payer), w(associated_token(owner, mint)), r(*owner), r(*mint), r(SYSTEM), r(TOKEN_2022)],
        data: vec![1],
    }
}

/// What a request with these fees escrows, as a requester reads it before signing: each fee, the
/// builders' share of each ([`request::builder_share`]) and the total; `None` if the total
/// overflows (the program refuses it).
#[must_use]
pub fn request_cost(prover_fee: u64, seat_fee: u64) -> Option<String> {
    let total = request::escrow_total(prover_fee, seat_fee)?;
    let (bp, bs) = (request::builder_share(prover_fee), request::builder_share(seat_fee));
    Some(format!(
        "escrow {total} DREGG base units: prover fee {prover_fee} + seat fee {seat_fee} + builders' fee {} ({} of the prover fee, {} of the seat fee; {}% of each fee only when that fee is paid); what is not paid returns to the requester at settlement",
        bp + bs,
        bp,
        bs,
        request::BUILDER_BPS as f64 / 100.0,
    ))
}

pub(crate) const fn w(a: Address) -> AccountMeta {
    AccountMeta::writable(a)
}
pub(crate) const fn r(a: Address) -> AccountMeta {
    AccountMeta::readonly(a)
}
pub(crate) const fn ws(a: Address) -> AccountMeta {
    AccountMeta::writable_signer(a)
}
pub(crate) const fn rs(a: Address) -> AccountMeta {
    AccountMeta::readonly_signer(a)
}

/// The program's PDAs.
#[derive(Clone, Copy, Debug)]
pub struct Pdas {
    pub program: Address,
}

impl Pdas {
    /// The seat `create_seat` with these arguments makes: its address is the digest of them
    /// ([`seat::created`]).
    pub fn seat(&self, owner: &Address, genesis: &[u8; 32], pk: &[u8; 40], height: u8, expiry: u64, link_key: &[u8; 32]) -> Address {
        self.seat_bump(owner, &seat::created(genesis, pk, height, expiry, link_key)).0
    }
    /// The seat created with `created` ([`seat::created`]) by `owner`, and its bump.
    pub fn seat_bump(&self, owner: &Address, created: &[u8; seat::CREATE_LEN]) -> (Address, u8) {
        let digest = seat::digest(&Keccak256, owner, created).expect("CREATE_LEN bytes");
        pda_bump(&[SEAT_SEED, &digest], &self.program)
    }
    /// The record of the Jorts key `pk` (`pk_seed || pk_root`), made by the seat creation or
    /// rotation that brings the key in (`pqtlsn_sol_wire::account::key`).
    pub fn key(&self, pk: &[u8; 40]) -> Address {
        pda(&[KEY_SEED, &pk[..20], &pk[20..]], &self.program)
    }
    pub fn request(&self, requester: &Address, nonce: u64) -> Address {
        pda(&[REQUEST_SEED, requester, &nonce.to_le_bytes()], &self.program)
    }
    /// The request of `requester` and `nonce`, and the bumps of its address and its escrow's, as
    /// `CreateRequest` takes them.
    pub fn request_bumps(&self, requester: &Address, nonce: u64) -> (Address, ix::RequestBumps) {
        let (req, request) = pda_bump(&[REQUEST_SEED, requester, &nonce.to_le_bytes()], &self.program);
        let (_, escrow) = pda_bump(&[ESCROW_SEED, &req], &self.program);
        (req, ix::RequestBumps { request, escrow })
    }
    /// Whether the account at `address`, owned by `owner` with bytes `d`, is a request this
    /// program made: owned by the program, a request's magic and head, at the request PDA of the
    /// requester and nonce it records (review K8: bytes alone can be laid out by anyone).
    pub fn check_request(&self, address: &Address, owner: &Address, d: &[u8]) -> Result<(), &'static str> {
        if owner != &self.program {
            return Err("not owned by the program");
        }
        if !request::is_request(d) {
            return Err("not a request");
        }
        let requester: Address = d[request::REQUESTER..request::REQUESTER + 32].try_into().unwrap();
        let nonce = u64::from_le_bytes(d[request::NONCE..request::NONCE + 8].try_into().unwrap());
        if self.request(&requester, nonce) != *address {
            return Err("not at the address of the requester and nonce it records");
        }
        Ok(())
    }
    pub fn escrow(&self, request: &Address) -> Address {
        pda(&[ESCROW_SEED, request], &self.program)
    }
    /// The response buffer `submitter` creates for `request` (design D11): an account of the
    /// program at `create_with_seed(submitter, buffer_seed(request), program)`, so anyone finds it
    /// and no key but the submitter's signs its creation.
    pub fn buffer(&self, submitter: &Address, request: &Address) -> Address {
        pqtlsn_sol_seat::commit::buffer(&self.program, submitter, request)
    }
    /// A pool request's template buffer: the account at `create_with_seed(requester,
    /// template_seed(request), program)` that holds the request's template ([`request::TEMPLATE_LEN`]
    /// bytes after a 32-byte head), written by its requester before `CreateRequest`, which freezes
    /// it; `CloseRequest` closes it, its rent to the request's payer.
    pub fn template(&self, requester: &Address, request: &Address) -> Address {
        pqtlsn_sol_seat::commit::create_with_seed(requester, &request::template_seed(request), &self.program)
    }
    /// The results account of a request of more than one request: the account at
    /// `create_with_seed(requester, results_seed(request), program)` that holds the result rows of
    /// its responses after the first ([`request::results_len`] bytes), made zeroed by its requester
    /// before `CreateRequest`, which takes it; `Open` writes it, `CloseRequest` closes it.
    pub fn results(&self, requester: &Address, request: &Address) -> Address {
        pqtlsn_sol_seat::commit::create_with_seed(requester, &request::results_seed(request), &self.program)
    }
}

/// Instruction builders, one per program instruction (account lists as in `pqtlsn_sol_wire::ix`),
/// for one deployment: the base program, the DREGG mint its build pins and the builders' wallet
/// its build pays (a profile's `programs.base`, `mint` and `builder`). The prover's buffer, its
/// writes and `Commit` are `pqtlsn_sol_seat::commit`'s.
#[derive(Clone, Copy, Debug)]
pub struct Ix {
    pub pdas: Pdas,
    pub mint: Address,
    pub builder: Address,
}

impl Ix {
    #[must_use]
    pub const fn new(program: Address, mint: Address, builder: Address) -> Self {
        Self { pdas: Pdas { program }, mint, builder }
    }

    fn ix(&self, accounts: Vec<AccountMeta>, data: Vec<u8>) -> Instruction {
        Instruction { program: self.pdas.program, accounts, data }
    }

    /// The builders' account: the associated token account of [`Ix::builder`] for [`Ix::mint`].
    #[must_use]
    pub fn builder_token(&self) -> Address {
        associated_token(&self.builder, &self.mint)
    }

    /// The builders' token account `Settle` pays for the request whose bytes are `d`: the
    /// associated account of the wallet it stored at creation (`request::BUILDER_WALLET`); for
    /// bytes that are not a request, [`Ix::builder_token`].
    #[must_use]
    pub fn builder_token_of(&self, d: &[u8]) -> Address {
        if !request::is_request(d) {
            return self.builder_token();
        }
        let wallet: Address = d[request::BUILDER_WALLET..request::BUILDER_WALLET + 32].try_into().expect("32 bytes inside the head");
        associated_token(&wallet, &self.mint)
    }

    /// The associated token program's `CreateIdempotent` of the builders' account, `payer` paying
    /// its rent (170 bytes: 767,350 lamports at mainnet's rent of 2026-12-09, once for the
    /// cluster): a client prepends it to its `CreateRequest` when the account does not exist yet,
    /// since the program refuses to fund a request against a missing one.
    #[must_use]
    pub fn create_builder_token(&self, payer: Address) -> Instruction {
        create_associated_token(&payer, &self.builder, &self.mint)
    }

    /// The owner closes its seat (no unsettled request names it): the account closes, its rent to
    /// the owner.
    pub fn close_seat(&self, owner: Address, seat: Address) -> Instruction {
        self.ix(vec![ws(owner), w(seat)], vec![ix::CLOSE_SEAT])
    }

    /// The owner creates its seat with its first Jorts key `pk` (`pk_seed || pk_root`) of
    /// `height` (every key of the seat has it, `seat::HEIGHT`; it sizes the account and its rent),
    /// which may attest until `expiry`, and names its ML-DSA-87 link key by `link_key`, the key's
    /// Keccak-256 ([`seat::link_key_hash`]): the one key a prover of a request naming this seat
    /// runs its session with, for the seat's life. The seat is at [`Pdas::seat`] of the same
    /// arguments.
    pub fn create_seat(&self, owner: Address, genesis: &[u8; 32], pk: &[u8; 40], height: u8, expiry: u64, link_key: &[u8; 32]) -> Instruction {
        let created = seat::created(genesis, pk, height, expiry, link_key);
        let (seat, bump) = self.pdas.seat_bump(&owner, &created);
        self.ix(vec![ws(owner), w(seat), w(self.pdas.key(pk)), r(SYSTEM)], ix::create_seat(&created, bump).to_vec())
    }

    /// Anyone posts it (`payer`, who pays the rent of the new key's record); the signature is by
    /// the seat's current key over the rotation at the seat's current epoch (as the seat holds
    /// it). A key the program accepted before, the seat's current one included, is refused.
    pub fn rotate_seat_root(&self, payer: Address, seat: Address, new_pk: &[u8; 40], new_expiry: u64, sig: &[u8]) -> Instruction {
        let mut d = vec![ix::ROTATE_SEAT_ROOT];
        d.extend(new_pk);
        d.extend(new_expiry.to_le_bytes());
        d.extend(sig);
        self.ix(vec![ws(payer), w(seat), w(self.pdas.key(new_pk)), r(SYSTEM)], d)
    }

    /// The seat's owner ends its key now.
    pub fn expire_seat(&self, owner: Address, seat: Address) -> Instruction {
        self.ix(vec![rs(owner), w(seat)], vec![ix::EXPIRE_SEAT])
    }

    /// `requester` signs and escrows the fees; `payer` pays the rent of the request and its escrow.
    /// The request's address follows from `requester` and `c.nonce`; `seats` are the 1 to
    /// [`request::MAX_SEATS`] seats it lists, any one of which may serve it. A pool request takes
    /// its template buffer ([`Pdas::template`]), whole by then ([`Ix::template_upload`]).
    pub fn create_request(
        &self,
        payer: Address,
        requester: Address,
        requester_token: Address,
        seats: &[Address],
        c: &ix::CreateRequest,
    ) -> Instruction {
        let (req, bumps) = self.pdas.request_bumps(&requester, c.nonce);
        let mut d = vec![0u8; c.len()];
        let n = c.encode(bumps, &mut d).expect("sized by len");
        d.truncate(n);
        let mut accounts = vec![
            ws(payer),
            rs(requester),
            w(req),
            w(self.pdas.escrow(&req)),
            w(requester_token),
            r(self.mint),
            r(TOKEN_2022),
            r(SYSTEM),
            r(self.builder_token()),
        ];
        if c.mode == request::MODE_POOL {
            accounts.push(w(self.pdas.template(&requester, &req)));
        }
        if c.n_requests > 1 {
            accounts.push(w(self.pdas.results(&requester, &req)));
        }
        accounts.extend(seats.iter().map(|s| r(*s)));
        self.ix(accounts, d)
    }

    /// The system program's creation of `requester`'s results account for `req`, zeroed, of
    /// [`request::results_len`] for its `n_requests` and `n_queries`, `rent` lamports from `funder`
    /// (the request's payer): a transfer and `AllocateWithSeed`, as [`Ix::create_template`].
    #[must_use]
    pub fn create_results(&self, funder: Address, requester: Address, req: Address, len: usize, rent: u64) -> [Instruction; 2] {
        self.seeded(funder, requester, self.pdas.results(&requester, &req), &request::results_seed(&req), len, rent)
    }

    /// A transfer of `rent` from `funder` to `at` and the `AllocateWithSeed` of `len` bytes there,
    /// owned by the program, `requester` signing as the seed's base.
    fn seeded(&self, funder: Address, requester: Address, at: Address, seed: &[u8], len: usize, rent: u64) -> [Instruction; 2] {
        let mut fund = 2u32.to_le_bytes().to_vec();
        fund.extend(rent.to_le_bytes());
        let mut alloc = 9u32.to_le_bytes().to_vec();
        alloc.extend(requester);
        alloc.extend((seed.len() as u64).to_le_bytes());
        alloc.extend(seed);
        alloc.extend((len as u64).to_le_bytes());
        alloc.extend(self.pdas.program);
        [
            Instruction { program: SYSTEM, accounts: vec![ws(funder), w(at)], data: fund },
            Instruction { program: SYSTEM, accounts: vec![w(at), rs(requester)], data: alloc },
        ]
    }

    /// The system program's creation of `requester`'s template buffer for `req`, `template_len`
    /// bytes of template after its head, owned by the program, `rent` lamports from `funder` (the
    /// request's payer, to whom `CloseRequest` returns every rent of the request): a transfer and
    /// `AllocateWithSeed` (which assigns it too, the requester signing as the seed's base), not
    /// `CreateAccountWithSeed`, which refuses an address anyone sent lamports to first.
    #[must_use]
    pub fn create_template(&self, funder: Address, requester: Address, req: Address, template_len: usize, rent: u64) -> [Instruction; 2] {
        self.seeded(funder, requester, self.pdas.template(&requester, &req), &request::template_seed(&req), request::BUFFER_HEAD + template_len, rent)
    }

    /// `Write` of `bytes` into `requester`'s template buffer for `req`, at `offset` from the
    /// template's first byte.
    #[must_use]
    pub fn write_template(&self, requester: Address, req: Address, offset: u32, bytes: &[u8]) -> Instruction {
        let mut d = vec![0u8; 5 + bytes.len()];
        let n = ix::write(&mut d, offset, bytes).expect("sized");
        d.truncate(n);
        self.ix(vec![rs(requester), r(req), w(self.pdas.template(&requester, &req))], d)
    }

    /// `CloseBuffer` of `requester`'s template buffer for `req` that no `CreateRequest` took (its
    /// head zero), by its maker alone, its rent back to it.
    #[must_use]
    pub fn close_template(&self, requester: Address, req: Address) -> Instruction {
        self.ix(vec![w(req), w(self.pdas.template(&requester, &req)), ws(requester)], vec![ix::CLOSE_BUFFER])
    }

    /// The transactions that make a pool request, in order: `before` (what its creation needs
    /// first, such as a token account), the template buffer's creation ([`Ix::create_template`],
    /// `rent` its rent from `funder`, the request's payer), the writes of `template` and the
    /// `CreateRequest` `create`, in as few transactions as `fits` allows (one, for a template of a
    /// few hundred bytes): each write as long as its transaction carries, `CreateRequest` with the
    /// last.
    #[allow(clippy::too_many_arguments)]
    pub fn template_upload(
        &self,
        funder: Address,
        requester: Address,
        req: Address,
        template: &[u8],
        rent: u64,
        before: Vec<Instruction>,
        create: Instruction,
        fits: impl Fn(&[Instruction]) -> bool,
    ) -> Result<Vec<Vec<Instruction>>, String> {
        let with = |cur: &[Instruction], at: usize, n: usize| {
            let mut v = cur.to_vec();
            v.push(self.write_template(requester, req, at as u32, &template[at..at + n]));
            v
        };
        let mut txs = Vec::new();
        let mut cur = before;
        cur.extend(self.create_template(funder, requester, req, template.len(), rent));
        let mut at = 0;
        while at < template.len() {
            // The most bytes from `at` the transaction being built carries.
            let (mut lo, mut hi) = (0, template.len() - at);
            if !fits(&with(&cur, at, hi)) {
                while hi - lo > 1 {
                    let mid = lo + (hi - lo) / 2;
                    if fits(&with(&cur, at, mid)) {
                        lo = mid;
                    } else {
                        hi = mid;
                    }
                }
                hi = lo;
            }
            if hi == 0 {
                if cur.is_empty() {
                    return Err("a transaction carries no byte of the template".into());
                }
                txs.push(std::mem::take(&mut cur));
                continue;
            }
            cur = with(&cur, at, hi);
            at += hi;
            if at < template.len() {
                txs.push(std::mem::take(&mut cur));
            }
        }
        let mut last = cur.clone();
        last.push(create.clone());
        if fits(&last) {
            txs.push(last);
        } else {
            if !cur.is_empty() {
                txs.push(cur);
            }
            txs.push(vec![create]);
        }
        Ok(txs)
    }

    /// `Reopen` of `req`, sent by anyone: a committed request its serving seat did not release by
    /// its release end, before its deadline, is open again for another attempt. The committing
    /// prover's bond, if it posted one, returns to `prover_token` (its DREGG account), read only
    /// then.
    #[must_use]
    pub fn reopen(&self, req: Address, prover_token: Address) -> Instruction {
        self.ix(vec![w(req), w(self.pdas.escrow(&req)), w(prover_token), r(self.mint), r(TOKEN_2022)], vec![ix::REOPEN])
    }

    /// Anyone opens the next `budget` ciphertext bytes of the sealed buffer (`buffer`, as the
    /// request records it at [`request::BUFFER`]) of the request `req` whose account bytes are
    /// `d`: a request of more than one request writes its results account too.
    pub fn open(&self, payer: Address, req: Address, d: &[u8], buffer: Address, budget: u32) -> Instruction {
        let mut data = vec![ix::OPEN];
        data.extend(budget.to_le_bytes());
        let mut accounts = vec![rs(payer), w(req), r(buffer)];
        if let Some(results) = self.results_of(&req, d) {
            accounts.push(w(results));
        }
        self.ix(accounts, data)
    }

    /// The results account of the request `req` whose account bytes are `d`, if it has one (more
    /// than one request).
    #[must_use]
    pub fn results_of(&self, req: &Address, d: &[u8]) -> Option<Address> {
        let requester: Address = d.get(request::REQUESTER..request::REQUESTER + 32)?.try_into().ok()?;
        (*d.get(request::N_REQUESTS)? > 1).then(|| self.pdas.results(&requester, req))
    }

    /// `submitter` closes its own buffer for `req`, its rent back to it: an upload no `Commit`
    /// took (another prover's landed first, or none came; while the request is open only its
    /// maker may close it, so the submitter signs), or the request's own once it settled.
    pub fn close_buffer(&self, req: Address, submitter: Address) -> Instruction {
        self.ix(vec![w(req), w(self.pdas.buffer(&submitter, &req)), ws(submitter)], vec![ix::CLOSE_BUFFER])
    }

    /// Anyone's close of the buffer at `buffer`, its rent to `to` (the program pays only the key
    /// the buffer's address derives from): a settled request's own, or an upload no `Commit` took
    /// once its request is no longer open.
    pub fn close_buffer_to(&self, req: Address, buffer: Address, to: Address) -> Instruction {
        self.ix(vec![w(req), w(buffer), w(to)], vec![ix::CLOSE_BUFFER])
    }

    /// The serving seat releases its masked secret (`SATS_0 xor pad`) with the token that opens the
    /// release lock its endorsement signed ([`pqtlsn_sol_wire::release::lock`]); `payer` is
    /// anyone.
    pub fn release(&self, payer: Address, req: Address, seat: Address, masked: &[u8; 32], token: &[u8; 32]) -> Instruction {
        self.ix(vec![rs(payer), w(req), r(seat)], ix::release(masked, token).to_vec())
    }

    /// [`Ix::release`] and the first `Open` of the request whose account bytes are `d`, for one
    /// transaction: the program opens the sealed buffer from the secret the release reveals, so
    /// nothing waits for the release to be seen before the answer is read, and a response of up to
    /// [`open_budget_after_release`] bytes (the model's budget beside the release) is concluded by
    /// the seat's one transaction. `Open` is
    /// anyone's and adds nothing the seat vouches for: it reads the buffer the submitter committed.
    /// `None` if `d` is not a request with a buffer, or is a sealed one
    /// ([`request::ANSWER_SEALED`]): its release concludes it, and nothing is ever opened.
    #[must_use]
    pub fn release_and_open(
        &self,
        payer: Address,
        req: Address,
        seat: Address,
        masked: &[u8; 32],
        token: &[u8; 32],
        d: &[u8],
    ) -> Option<[Instruction; 2]> {
        let budget = open_budget_after_release(*d.get(request::SUITE)?, usize::from(*d.get(request::N_QUERIES)?));
        self.release_and_open_budget(payer, req, seat, masked, token, d, budget)
    }

    /// [`Ix::release_and_open`] with the `Open` asking `budget` bytes: what the seat sends once it
    /// has picked the largest budget a simulation fits beside the release
    /// (`pqtlsn_sol_seat::opening::pick`, `seat_host::TxReleaser`).
    #[must_use]
    #[allow(clippy::too_many_arguments)]
    pub fn release_and_open_budget(
        &self,
        payer: Address,
        req: Address,
        seat: Address,
        masked: &[u8; 32],
        token: &[u8; 32],
        d: &[u8],
        budget: u32,
    ) -> Option<[Instruction; 2]> {
        let buffer: Address = d.get(request::BUFFER..request::BUFFER + 32)?.try_into().ok()?;
        if buffer == [0; 32] || *d.get(request::ANSWER)? == request::ANSWER_SEALED {
            return None;
        }
        Some([self.release(payer, req, seat, masked, token), self.open(payer, req, d, buffer, budget)])
    }

    /// `seat` is the request's serving seat ([`request::SEAT`]; any account for a request never
    /// committed). The seat fee, when paid, goes to `owner_token`, a token account of its owner; the
    /// builders' share of each fee paid to [`Ix::builder_token`]. For a request that stored another
    /// builders' account (funded under another build's wallet), [`Ix::settle_to`] with
    /// [`Ix::builder_token_of`].
    pub fn settle(&self, req: Address, seat: Address, prover_token: Address, requester_token: Address, owner_token: Address) -> Instruction {
        self.settle_to(req, seat, prover_token, requester_token, owner_token, self.builder_token())
    }

    /// [`Ix::settle`] paying the builders' share to `builder`: the account the request stored
    /// ([`Ix::builder_token_of`]); the program refuses any other.
    pub fn settle_to(
        &self,
        req: Address,
        seat: Address,
        prover_token: Address,
        requester_token: Address,
        owner_token: Address,
        builder: Address,
    ) -> Instruction {
        self.ix(
            vec![
                w(req),
                w(self.pdas.escrow(&req)),
                r(seat),
                w(prover_token),
                w(requester_token),
                w(owner_token),
                r(self.mint),
                r(TOKEN_2022),
                w(builder),
            ],
            vec![ix::SETTLE],
        )
    }

    /// `CloseRequest` of the settled request `req` whose account bytes are `d`, by `closer`: its
    /// requester at once (it signs), anyone else after [`request::CLOSE_GRACE`] past the
    /// settlement. `payer` is where the request's rent goes, the account that paid it at creation
    /// ([`request::PAYER`]: the program refuses another); whatever the escrow still holds goes to
    /// `requester_token`, and a pool request's template buffer closes with it, its rent to `payer`
    /// too. `None` if `d` is not a request.
    #[must_use]
    pub fn close_request(&self, closer: Address, req: Address, d: &[u8], requester_token: Address, payer: Address) -> Option<Instruction> {
        if !request::is_request(d) {
            return None;
        }
        let requester: Address = d[request::REQUESTER..request::REQUESTER + 32].try_into().ok()?;
        let mut accounts = vec![
            if closer == requester { rs(closer) } else { r(closer) },
            w(req),
            w(self.pdas.escrow(&req)),
            w(requester_token),
            r(self.mint),
            r(TOKEN_2022),
            w(payer),
        ];
        if d[request::MODE] == request::MODE_POOL {
            accounts.push(w(self.pdas.template(&requester, &req)));
        }
        if let Some(results) = self.results_of(&req, d) {
            accounts.push(w(results));
        }
        Some(self.ix(accounts, vec![ix::CLOSE_REQUEST]))
    }

    /// The settled request `req`'s response buffer closed, its rent to the submitter it records, if
    /// `Commit` made one that is still open (`CloseRequest`, its own or a consumer's by CPI,
    /// refuses until it is closed): `Some(None)` if none is; `None` if `d` is not a request.
    #[must_use]
    pub fn close_open_buffer(&self, req: Address, d: &[u8]) -> Option<Option<Instruction>> {
        let at = |o: usize| d.get(o..o + 32).map(|b| -> Address { b.try_into().unwrap() });
        let buffer_len = u32::from_le_bytes(d.get(request::BUFFER_LEN..request::BUFFER_LEN + 4)?.try_into().ok()?);
        Some(if buffer_len == 0 { None } else { Some(self.close_buffer_to(req, at(request::BUFFER)?, at(request::SUBMITTER)?)) })
    }

    /// Close the settled request `req` whose account bytes are `d`, as `closer`: its buffer first
    /// if `Commit` made one (`CloseRequest` refuses while it is open, `IN_USE`; its rent to the
    /// submitter), then the request ([`Ix::close_request`]), its rent to the payer it records.
    /// `None` if `d` is not a request.
    #[must_use]
    pub fn close_settled(&self, closer: Address, req: Address, d: &[u8], requester_token: Address) -> Option<Vec<Instruction>> {
        let payer: Address = d.get(request::PAYER..request::PAYER + 32)?.try_into().ok()?;
        let submitter: Address = d.get(request::SUBMITTER..request::SUBMITTER + 32)?.try_into().ok()?;
        // The buffer's maker closes it signing (a self requester): a sealed request's buffer closes
        // at once only so; anyone else waits out the close grace, as for the request.
        let mut ixs: Vec<Instruction> = match self.close_open_buffer(req, d)? {
            Some(_) if submitter == closer => vec![self.close_buffer(req, submitter)],
            other => other.into_iter().collect(),
        };
        ixs.push(self.close_request(closer, req, d, requester_token, payer)?);
        Some(ixs)
    }
}

/// The open budgets, shared with the seat that posts from the main workspace
/// (`pqtlsn-cli`'s attested seat) and defined beside the `Open` encoding.
pub use pqtlsn_sol_wire::ix::{open_budget, open_budget_after_release, open_budget_beside, OPEN_BUDGET, RELEASE_ROOM};

/// The bytes of a signed v1 transaction of `ixs`, `payer` paying (`usize::MAX` if it does not
/// compile): the message and a signature for each signing account.
#[must_use]
pub fn v1_size(ixs: &[Instruction], payer: &Address) -> usize {
    soltx::v1_message(payer, ixs, &[0; 32], &soltx::V1Config::DEFAULT).map_or(usize::MAX, |m| m.len() + 64 * usize::from(m[1]))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The seat's release of a public request carries the first `Open`; a sealed request's never:
    /// its release concludes it and nothing is opened.
    #[test]
    fn a_sealed_release_carries_no_open() {
        let ix = Ix::new([9; 32], DREGG_MINT_MAINNET, [8; 32]);
        let mut d = vec![0u8; pqtlsn_sol_program::tail::len(1, 1)];
        d[..8].copy_from_slice(&request::MAGIC);
        d[request::BUFFER..request::BUFFER + 32].copy_from_slice(&[4; 32]);
        (d[request::SUITE], d[request::N_QUERIES], d[request::N_REQUESTS]) = (request::SUITE_CHACHA20_POLY1305, 1, 1);
        assert!(ix.release_and_open([1; 32], [2; 32], [3; 32], &[5; 32], &[6; 32], &d).is_some());
        d[request::ANSWER] = request::ANSWER_SEALED;
        assert!(ix.release_and_open([1; 32], [2; 32], [3; 32], &[5; 32], &[6; 32], &d).is_none());
    }

    /// A pool request's upload: the template buffer made and written whole before `CreateRequest`
    /// takes it, in as few transactions as fit (one for a small template; a 12 kB one in legacy
    /// transactions, each under the size limit), the writes tiling the template exactly.
    #[test]
    fn a_pool_requests_template_is_uploaded_whole_before_its_creation() {
        let ix = Ix::new([9; 32], DREGG_MINT_MAINNET, [8; 32]);
        let kp = soltx::Keypair::from_seed(&[7; 32]);
        let me = kp.address();
        let req = ix.pdas.request(&me, 0);
        let query = [0u8; request::QUERY_SIZE];
        let c = ix::CreateRequest {
            nonce: 0,
            prover_fee: 1,
            seat_fee: 1,
            deadline_slot: 9,
            mode: request::MODE_POOL,
            prover_pay: 0,
            check: 0,
            engines: request::ENGINES_AUTHENTICATED_ONLY,
            answer: 0,
            suite: pqtlsn_sol_wire::account::request::SUITE_CHACHA20_POLY1305,
            recipient: [0; 32],
            n_requests: 1,
            max_response_records: 0,
            max_response_bytes: 0,
            provers: &[],
            spki_sha256: [0; 32],
            server_name: b"a",
            template: [0; 32],
            url: b"/",
            query: &query,
        };
        let create = ix.create_request(me, me, [2; 32], &[[3; 32]], &c);
        assert_eq!(create.accounts[9].address, ix.pdas.template(&me, &req), "a pool request names its template buffer");
        let fits = |ixs: &[Instruction]| soltx::legacy(ixs, &[&kp], &[0; 32]).is_ok();
        for (n, txs_want) in [(90usize, Some(1)), (12_000, None)] {
            let template: Vec<u8> = (0..n).map(|i| i as u8).collect();
            let plan = ix.template_upload(me, me, req, &template, 1, vec![], create.clone(), fits).unwrap();
            if let Some(t) = txs_want {
                assert_eq!(plan.len(), t, "{n} B: one transaction");
            } else {
                assert!(plan.len() > 10, "{n} B: {} legacy transactions", plan.len());
            }
            assert!(plan.iter().all(|tx| fits(tx)));
            let all: Vec<&Instruction> = plan.iter().flatten().collect();
            assert_eq!(all[0].program, SYSTEM, "the buffer is made first");
            assert_eq!(all.last().unwrap().data, create.data, "CreateRequest last");
            let mut got = vec![None; n];
            for i in all.iter().filter(|i| i.program == ix.pdas.program && i.data[0] == ix::WRITE) {
                let at = u32::from_le_bytes(i.data[1..5].try_into().unwrap()) as usize;
                for (k, b) in i.data[5..].iter().enumerate() {
                    assert!(got[at + k].replace(*b).is_none(), "byte {} written twice", at + k);
                }
            }
            assert_eq!(got.into_iter().map(Option::unwrap).collect::<Vec<_>>(), template);
        }
    }
}
