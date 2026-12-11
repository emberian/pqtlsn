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
pub mod ctx;
pub mod errors;
pub mod escrow;
pub mod feeds;
pub mod finish;
pub mod keeper;
pub mod keys;
pub mod lockfile;
pub mod net;
pub mod out;
pub mod pcs;
pub mod profile;
pub mod question;
pub mod seat_host;
pub mod sentry;
pub mod token;

use pqtlsn_crypto::keccak::Keccak256;
use pqtlsn_sol_seat::soltx::{self, AccountMeta, Address, Instruction};
use pqtlsn_sol_wire::account::*;
use pqtlsn_sol_wire::{base58_32, ix};

/// The system program.
pub const SYSTEM: Address = soltx::SYSTEM;
/// Token-2022.
pub const TOKEN_2022: Address = base58_32(b"TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb");
/// `BPFLoaderUpgradeab1e11111111111111111111111`.
pub const UPGRADEABLE_LOADER: Address = base58_32(b"BPFLoaderUpgradeab1e11111111111111111111111");
/// The associated token account program.
pub const ATA_PROGRAM: Address = base58_32(b"ATokenGPvbdGVxr1b2hvZbsiqW5xWH25efTNsLJA8knL");
/// The DREGG mint on mainnet; a deployment's mint is its profile's (`profile.mint`).
pub const DREGG_MINT_MAINNET: Address = base58_32(b"XkeTXo1125vz5H9svJpGiw4JvLbN8VmMu9cmMvspump");

/// The program-derived address of `seeds` under `program`.
#[must_use]
pub fn pda(seeds: &[&[u8]], program: &Address) -> Address {
    soltx::find_program_address(seeds, program).expect("some bump gives an address off the curve").0
}

/// The upgradeable loader's ProgramData account of `program`, which names its upgrade authority.
#[must_use]
pub fn program_data(program: &Address) -> Address {
    pda(&[program], &UPGRADEABLE_LOADER)
}

/// The associated Token-2022 account of `owner` for `mint`.
#[must_use]
pub fn associated_token(owner: &Address, mint: &Address) -> Address {
    pda(&[owner, &TOKEN_2022, mint], &ATA_PROGRAM)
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
    pub fn seat(&self, owner: &Address, genesis: &[u8; 32], pk: &[u8; 40], expiry: u64, link_key: &[u8; 32]) -> Address {
        let digest = seat::digest(&Keccak256, owner, &seat::created(genesis, pk, expiry, link_key)).expect("CREATE_LEN bytes");
        pda(&[SEAT_SEED, &digest], &self.program)
    }
    /// The record of the Jorts key `pk` (`pk_seed || pk_root`), made by the seat creation or
    /// rotation that brings the key in (`pqtlsn_sol_wire::account::key`).
    pub fn key(&self, pk: &[u8; 40]) -> Address {
        pda(&[KEY_SEED, &pk[..20], &pk[20..]], &self.program)
    }
    pub fn request(&self, requester: &Address, nonce: u64) -> Address {
        pda(&[REQUEST_SEED, requester, &nonce.to_le_bytes()], &self.program)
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
}

/// Instruction builders, one per program instruction (account lists as in `pqtlsn_sol_wire::ix`),
/// for one deployment: the base program, the DREGG mint its build pins and the builders' wallet
/// its build pays (a profile's `programs.base`, `mint` and `builder`). The prover's `Commit`,
/// writes and `Seal` are `pqtlsn_sol_seat::commit`'s.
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

    /// The owner closes its seat (no unsettled request names it); the rent, less the tombstone's,
    /// to the owner.
    pub fn close_seat(&self, owner: Address, seat: Address) -> Instruction {
        self.ix(vec![ws(owner), w(seat)], vec![ix::CLOSE_SEAT])
    }

    /// The owner creates its seat with its first Jorts key `pk` (`pk_seed || pk_root`), which
    /// may attest until `expiry`, and names its ML-DSA-87 link key by `link_key`, the key's
    /// Keccak-256 ([`seat::link_key_hash`]): the one key a prover of a request naming this seat
    /// runs its session with, for the seat's life. The seat is at [`Pdas::seat`] of the same
    /// arguments.
    pub fn create_seat(&self, owner: Address, genesis: &[u8; 32], pk: &[u8; 40], expiry: u64, link_key: &[u8; 32]) -> Instruction {
        let seat = self.pdas.seat(&owner, genesis, pk, expiry, link_key);
        let mut d = vec![ix::CREATE_SEAT];
        d.extend(seat::created(genesis, pk, expiry, link_key));
        self.ix(vec![ws(owner), w(seat), w(self.pdas.key(pk)), r(SYSTEM)], d)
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
    /// The request's address follows from `requester` and `c.nonce`.
    pub fn create_request(&self, payer: Address, requester: Address, requester_token: Address, seat: Address, c: &ix::CreateRequest) -> Instruction {
        let req = self.pdas.request(&requester, c.nonce);
        let mut d = vec![0u8; c.len()];
        let n = c.encode(&mut d).expect("sized by len");
        d.truncate(n);
        self.ix(
            vec![
                ws(payer),
                rs(requester),
                w(req),
                w(self.pdas.escrow(&req)),
                r(seat),
                w(requester_token),
                r(self.mint),
                r(TOKEN_2022),
                r(SYSTEM),
                r(self.builder_token()),
            ],
            d,
        )
    }

    /// A pool prover claims an open request (one that names no prover, or names it) without the
    /// response check: it posts nothing.
    pub fn claim(&self, prover: Address, req: Address) -> Instruction {
        self.ix(vec![rs(prover), w(req)], vec![ix::CLAIM])
    }

    /// A pool prover claims a request under the response check ([`request::CHECK_TAGS`]),
    /// posting its bond ([`request::bond`]) from `prover_token`; a lapsed claimant's bond goes back
    /// to `lapsed_token`, read only when the claim reopens a lapsed one.
    pub fn claim_bonded(&self, prover: Address, req: Address, prover_token: Address, lapsed_token: Address) -> Instruction {
        self.ix(vec![rs(prover), w(req), w(prover_token), w(self.pdas.escrow(&req)), r(self.mint), r(TOKEN_2022), w(lapsed_token)], vec![ix::CLAIM])
    }

    /// The claim of the request `req` whose account bytes are `d`, by `prover`: under the check,
    /// bonded from the prover's associated DREGG account, a lapsed claimant's bond back to its
    /// own. `None` if `d` is not a request.
    #[must_use]
    pub fn claim_for(&self, prover: Address, req: Address, d: &[u8]) -> Option<Instruction> {
        if request::check(d)? & request::CHECK_TAGS == 0 {
            return Some(self.claim(prover, req));
        }
        let mine = associated_token(&prover, &self.mint);
        let recorded: Address = d.get(request::SUBMITTER..request::SUBMITTER + 32)?.try_into().ok()?;
        let lapsed = if recorded == [0; 32] { mine } else { associated_token(&recorded, &self.mint) };
        Some(self.claim_bonded(prover, req, mine, lapsed))
    }

    /// Anyone opens the next `budget` ciphertext bytes of the sealed buffer (`buffer`, as the
    /// request records it at [`request::BUFFER`]).
    pub fn open(&self, payer: Address, req: Address, buffer: Address, budget: u32) -> Instruction {
        let mut d = vec![ix::OPEN];
        d.extend(budget.to_le_bytes());
        self.ix(vec![rs(payer), w(req), r(buffer)], d)
    }

    /// Anyone, once the request settled: the buffer's rent to `submitter`, who paid it.
    pub fn close_buffer(&self, req: Address, submitter: Address) -> Instruction {
        self.close_buffer_to(req, self.pdas.buffer(&submitter, &req), submitter)
    }

    /// [`Ix::close_buffer`] for the request `req` whose account bytes are `d`: the buffer of
    /// `submitter` if given, else of the submitter the request records, else of `me` (a request a
    /// lapsed claim reopened records none, and its orphan is its maker's: review K9). `None` if
    /// `d` is not a request.
    #[must_use]
    pub fn close_buffer_for(&self, req: Address, d: &[u8], submitter: Option<Address>, me: Address) -> Option<Instruction> {
        let recorded: Address = d.get(request::SUBMITTER..request::SUBMITTER + 32)?.try_into().ok()?;
        let submitter = submitter.unwrap_or(if recorded == [0; 32] { me } else { recorded });
        Some(self.close_buffer(req, submitter))
    }

    /// [`Ix::close_buffer`] of the buffer at `buffer`, its rent to `to` (the program pays only the
    /// key the buffer's address derives from).
    pub fn close_buffer_to(&self, req: Address, buffer: Address, to: Address) -> Instruction {
        self.ix(vec![w(req), w(buffer), w(to)], vec![ix::CLOSE_BUFFER])
    }

    /// The seat releases its masked secret (`SATS_0 xor pad`) with its Jorts signature over the
    /// request's stored commitment ([`pqtlsn_sol_wire::release::SeatRelease::digest`]); `payer` is
    /// anyone.
    pub fn release(&self, payer: Address, req: Address, seat: Address, masked: &[u8; 32], sig: &[u8; 868]) -> Instruction {
        let mut d = vec![0u8; ix::RELEASE_LEN];
        let n = ix::release(&mut d, masked, sig).expect("buffer is RELEASE_LEN");
        d.truncate(n);
        self.ix(vec![rs(payer), w(req), w(seat)], d)
    }

    /// [`Ix::release`] and the first `Open` of the request whose account bytes are `d`, for one
    /// transaction: the program opens the sealed buffer from the secret the release reveals, so
    /// nothing waits for the release to be seen before the answer is read, and a response of up to
    /// [`open_budget_after_release`] bytes is concluded by the seat's one transaction. `Open` is
    /// anyone's and adds nothing the seat vouches for: it reads the buffer the submitter sealed.
    /// `None` if `d` is not a request with a buffer.
    #[must_use]
    pub fn release_and_open(
        &self,
        payer: Address,
        req: Address,
        seat: Address,
        masked: &[u8; 32],
        sig: &[u8; 868],
        d: &[u8],
    ) -> Option<[Instruction; 2]> {
        let buffer: Address = d.get(request::BUFFER..request::BUFFER + 32)?.try_into().ok()?;
        if buffer == [0; 32] {
            return None;
        }
        let budget = open_budget_after_release(usize::from(*d.get(request::N_QUERIES)?));
        Some([self.release(payer, req, seat, masked, sig), self.open(payer, req, buffer, budget)])
    }

    /// The seat fee, when paid, goes to `owner_token`, a token account of the seat's owner; the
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

    /// The requester closes its settled request at once. `payer` is the account that paid the
    /// request's rent at creation (the request records it, [`request::PAYER`]); the rent goes
    /// back there, and whatever the escrow still holds to `requester_token`.
    pub fn close_request(&self, requester: Address, req: Address, requester_token: Address, payer: Address) -> Instruction {
        self.close_request_with(rs(requester), req, requester_token, payer)
    }

    /// [`Ix::close_request`] by anyone (`closer`, who need not sign), after
    /// [`request::CLOSE_GRACE`] past the settlement: the rent and residue go where they would.
    pub fn close_request_by(&self, closer: Address, req: Address, requester_token: Address, payer: Address) -> Instruction {
        self.close_request_with(r(closer), req, requester_token, payer)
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
    /// submitter), then the request ([`Ix::close_request`] if `closer` is its requester, else
    /// [`Ix::close_request_by`]), its rent to the payer it records. `None` if `d` is not a request.
    #[must_use]
    pub fn close_settled(&self, closer: Address, req: Address, d: &[u8], requester_token: Address) -> Option<Vec<Instruction>> {
        let at = |o: usize| d.get(o..o + 32).map(|b| -> Address { b.try_into().unwrap() });
        let (requester, payer) = (at(request::REQUESTER)?, at(request::PAYER)?);
        let mut ixs: Vec<Instruction> = self.close_open_buffer(req, d)?.into_iter().collect();
        ixs.push(if closer == requester {
            self.close_request(closer, req, requester_token, payer)
        } else {
            self.close_request_by(closer, req, requester_token, payer)
        });
        Some(ixs)
    }

    fn close_request_with(&self, closer: AccountMeta, req: Address, requester_token: Address, payer: Address) -> Instruction {
        self.ix(vec![closer, w(req), w(self.pdas.escrow(&req)), w(requester_token), r(self.mint), r(TOKEN_2022), w(payer)], vec![ix::CLOSE_REQUEST])
    }
}

/// The open budgets, shared with the seat that posts from the main workspace
/// (`pqtlsn-cli`'s attested seat) and defined beside the `Open` encoding.
pub use pqtlsn_sol_wire::ix::{open_budget, open_budget_after_release, OPEN_BUDGET, RELEASE_ROOM};

/// The bytes of a signed v1 transaction of `ixs`, `payer` paying (`usize::MAX` if it does not
/// compile): the message and a signature for each signing account.
#[must_use]
pub fn v1_size(ixs: &[Instruction], payer: &Address) -> usize {
    soltx::v1_message(payer, ixs, &[0; 32], &soltx::V1Config::DEFAULT).map_or(usize::MAX, |m| m.len() + 64 * usize::from(m[1]))
}

/// The most template bytes the v1 transaction that creates a request can carry, given `ixs` (the
/// `CreateRequest` with template bytes `template_len` long, and whatever goes with it): the
/// transaction grows by a byte with each template byte, and is at most [`soltx::V1_MAX`] (review
/// M2: with a one-byte name and URL and one query, 3,304 bytes). The program admits
/// [`request::MAX_TEMPLATE`], which a program creating the request by CPI (10 KiB of instruction
/// data) can pass; a client sending `CreateRequest` itself is bound by this.
#[must_use]
pub fn template_room(ixs: &[Instruction], payer: &Address, template_len: usize) -> usize {
    (soltx::V1_MAX + template_len).saturating_sub(v1_size(ixs, payer))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Review M2: the room [`template_room`] reports is exact (a template of that length makes a
    /// transaction of [`soltx::V1_MAX`] bytes, whatever template the instructions were built with): 3,304
    /// bytes with a one-byte name and URL and one query, under the program's 4,096.
    #[test]
    fn the_template_room_of_a_request_is_exact() {
        let ix = Ix::new([9; 32], DREGG_MINT_MAINNET, [8; 32]);
        let me = [1; 32];
        let query = [0u8; request::QUERY_SIZE];
        let ixs = |n: usize| {
            let tpl = vec![0u8; n];
            let c = ix::CreateRequest {
                nonce: 0,
                prover_fee: 0,
                seat_fee: 0,
                deadline_slot: 0,
                claim_window: 0,
                mode: 0,
                shape: 0,
                prover_pay: 0,
                check: 0,
                prover: [0; 32],
                spki_sha256: [0; 32],
                server_name: b"a",
                template: [0; 32],
                template_bytes: &tpl,
                url: b"/",
                query: &query,
            };
            vec![ix.create_request(me, me, [2; 32], [3; 32], &c)]
        };
        let room = template_room(&ixs(0), &me, 0);
        assert_eq!(room, 3_304);
        assert_eq!(template_room(&ixs(request::MAX_TEMPLATE), &me, request::MAX_TEMPLATE), room);
        assert_eq!(v1_size(&ixs(room), &me), soltx::V1_MAX);
        assert!(v1_size(&ixs(room + 1), &me) > soltx::V1_MAX);
    }
}
