//! sol-pqtlsn client: the program's instructions as `solana_instruction::Instruction`s, the PDAs,
//! DREGG Token-2022 account images for local tests, and [`canned`], a complete TLS 1.3 session
//! (records sealed with real ChaCha20-Poly1305 under a known secret, a real statement, real Jorts
//! Everyday80 seat signatures) to drive the program without a live server.

pub mod attest;
pub mod attest_cli;
pub mod attest_doc;
pub mod canned;
pub mod cluster;
pub mod escrow;
pub mod feeds;
pub mod lockfile;
pub mod pcs;
pub mod rpc;
pub mod token;

use pqtlsn_crypto::keccak::Keccak256;
use pqtlsn_sol_wire::account::*;
use pqtlsn_sol_wire::ix;
use solana_address::Address;
use solana_instruction::{AccountMeta, Instruction};

pub const SYSTEM: Address = Address::new_from_array([0; 32]);

pub fn token_2022() -> Address {
    Address::from_str_const("TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb")
}

/// `BPFLoaderUpgradeab1e11111111111111111111111`.
pub const UPGRADEABLE_LOADER: Address = Address::from_str_const("BPFLoaderUpgradeab1e11111111111111111111111");

/// The upgradeable loader's ProgramData account of `program`, which names its upgrade authority.
pub fn program_data(program: &Address) -> Address {
    Address::find_program_address(&[program.as_ref()], &UPGRADEABLE_LOADER).0
}

/// The DREGG mint: mainnet's address (LiteSVM and local validators place an account of the same
/// shape there), or `SOL_PQTLSN_DREGG_MINT` at run time, which must match the program's build.
pub fn dregg_mint() -> Address {
    std::env::var("SOL_PQTLSN_DREGG_MINT")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(Address::from_str_const("XkeTXo1125vz5H9svJpGiw4JvLbN8VmMu9cmMvspump"))
}

/// The associated token account program.
pub const ATA_PROGRAM: Address = Address::from_str_const("ATokenGPvbdGVxr1b2hvZbsiqW5xWH25efTNsLJA8knL");

/// The associated Token-2022 account of `owner` for `mint`.
#[must_use]
pub fn associated_token(owner: &Address, mint: &Address) -> Address {
    Address::find_program_address(&[owner.as_ref(), token_2022().as_ref(), mint.as_ref()], &ATA_PROGRAM).0
}

/// The wallet whose associated token account receives the builders' fee: the mainnet builders'
/// ([`request::BUILDER_OWNER_MAINNET`]), or `SOL_PQTLSN_BUILDER` at run time, which must match the
/// program's build (as `SOL_PQTLSN_DREGG_MINT` does).
pub fn builder_owner() -> Address {
    std::env::var("SOL_PQTLSN_BUILDER").ok().and_then(|s| s.parse().ok()).unwrap_or(Address::from_str_const(request::BUILDER_OWNER_MAINNET))
}

/// The builders' account: [`builder_owner`]'s associated token account for [`dregg_mint`].
pub fn builder_token() -> Address {
    associated_token(&builder_owner(), &dregg_mint())
}

/// The builders' token account `Settle` pays for the request whose bytes are `d`: the associated
/// account of the wallet it stored at creation (`request::BUILDER_WALLET`); for a request of a
/// layout without one, or bytes that are not a request, this client's [`builder_token`], which is
/// what such a layout pays.
#[must_use]
pub fn builder_token_of(d: &[u8]) -> Address {
    request::builder_wallet(d).flatten().map_or_else(builder_token, |w| associated_token(&Address::new_from_array(w), &dregg_mint()))
}

/// The associated token program's `CreateIdempotent` of the builders' account, `payer` paying its
/// rent (170 bytes: 767,350 lamports at mainnet's rent of 2026-12-09, once for the cluster): a client prepends it to its
/// `CreateRequest` when the account does not exist yet, since the program refuses to fund a
/// request against a missing one.
pub fn create_builder_token(payer: Address) -> Instruction {
    Instruction {
        program_id: ATA_PROGRAM,
        accounts: vec![ws(payer), w(builder_token()), r(builder_owner()), r(dregg_mint()), r(SYSTEM), r(token_2022())],
        data: vec![1],
    }
}

/// `ixs` (a `CreateRequest` and what goes with it) preceded by [`create_builder_token`] if the
/// builders' account does not exist on the cluster `rpc` reads: the requester's payer makes it once.
pub fn with_builder_token(rpc: &rpc::Rpc, payer: Address, ixs: &[Instruction]) -> rpc::Res<Vec<Instruction>> {
    let mut all = Vec::with_capacity(ixs.len() + 1);
    if rpc.account(&builder_token())?.is_none() {
        all.push(create_builder_token(payer));
    }
    all.extend_from_slice(ixs);
    Ok(all)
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

/// The program's PDAs.
#[derive(Clone, Copy, Debug)]
pub struct Pdas {
    pub program: Address,
}

impl Pdas {
    /// The seat `create_seat` with these arguments makes: its address is the digest of them
    /// ([`seat::created`]).
    pub fn seat(&self, owner: &Address, genesis: &[u8; 32], pk: &[u8; 40], expiry: u64, link_key: &[u8; 32]) -> Address {
        let digest = seat::digest(&Keccak256, owner.as_array(), &seat::created(genesis, pk, expiry, link_key)).expect("CREATE_LEN bytes");
        Address::find_program_address(&[SEAT_SEED, &digest], &self.program).0
    }
    /// The record of the Jorts key `pk` (`pk_seed || pk_root`), made by the seat creation or
    /// rotation that brings the key in (`pqtlsn_sol_wire::account::key`).
    pub fn key(&self, pk: &[u8; 40]) -> Address {
        Address::find_program_address(&[KEY_SEED, &pk[..20], &pk[20..]], &self.program).0
    }
    pub fn request(&self, requester: &Address, nonce: u64) -> Address {
        Address::find_program_address(&[REQUEST_SEED, requester.as_ref(), &nonce.to_le_bytes()], &self.program).0
    }
    /// Whether the account at `address`, owned by `owner` with bytes `d`, is a request this
    /// program made: owned by the program, a request's magic and head, at the request PDA of the
    /// requester and nonce it records (review K8: bytes alone can be laid out by anyone).
    pub fn check_request(&self, address: &Address, owner: &Address, d: &[u8]) -> Result<(), &'static str> {
        if owner != &self.program {
            return Err("not owned by the program");
        }
        // A request of a retired layout too: it still settles and closes (review F2).
        if request::layout(d).is_none() {
            return Err("not a request");
        }
        let requester = Address::new_from_array(d[request::REQUESTER..request::REQUESTER + 32].try_into().unwrap());
        let nonce = u64::from_le_bytes(d[request::NONCE..request::NONCE + 8].try_into().unwrap());
        if self.request(&requester, nonce) != *address {
            return Err("not at the address of the requester and nonce it records");
        }
        Ok(())
    }
    pub fn escrow(&self, request: &Address) -> Address {
        Address::find_program_address(&[ESCROW_SEED, request.as_ref()], &self.program).0
    }
    /// The response buffer `submitter` creates for `request` (design D11): an account of the
    /// program at `create_with_seed(submitter, buffer_seed(request), program)`, so anyone finds it
    /// and no key but the submitter's signs its creation.
    pub fn buffer(&self, submitter: &Address, request: &Address) -> Address {
        Address::create_with_seed(submitter, &buffer_seed(request), &self.program).expect("a 32-character seed")
    }
}

/// The seed of a request's buffer under its submitter ([`request::buffer_seed`]).
#[must_use]
pub fn buffer_seed(request: &Address) -> String {
    String::from_utf8(request::buffer_seed(request.as_array()).to_vec()).expect("hex")
}

/// Instruction builders, one per program instruction (account lists as in `pqtlsn_sol_wire::ix`).
pub struct Ix {
    pub pdas: Pdas,
}

impl Ix {
    pub fn new(program: Address) -> Self {
        Self { pdas: Pdas { program } }
    }

    fn ix(&self, accounts: Vec<AccountMeta>, data: Vec<u8>) -> Instruction {
        Instruction { program_id: self.pdas.program, accounts, data }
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
                r(dregg_mint()),
                r(token_2022()),
                r(SYSTEM),
                r(builder_token()),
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
        self.ix(
            vec![rs(prover), w(req), w(prover_token), w(self.pdas.escrow(&req)), r(dregg_mint()), r(token_2022()), w(lapsed_token)],
            vec![ix::CLAIM],
        )
    }

    /// The claim of the request `req` whose account bytes are `d`, by `prover`: under the check,
    /// bonded from the prover's associated DREGG account, a lapsed claimant's bond back to its
    /// own. `None` if `d` is not a request.
    #[must_use]
    pub fn claim_for(&self, prover: Address, req: Address, d: &[u8]) -> Option<Instruction> {
        if request::check(d)? & request::CHECK_TAGS == 0 {
            return Some(self.claim(prover, req));
        }
        let mine = associated_token(&prover, &dregg_mint());
        let recorded: [u8; 32] = d.get(request::SUBMITTER..request::SUBMITTER + 32)?.try_into().ok()?;
        let lapsed = if recorded == [0; 32] { mine } else { associated_token(&Address::new_from_array(recorded), &dregg_mint()) };
        Some(self.claim_bonded(prover, req, mine, lapsed))
    }

    /// The statement, and a response buffer of `buffer_len` bytes, its rent paid by the submitter
    /// (design D11: the upload that follows is the commitment, fixed by [`Ix::seal`]). Sent after
    /// [`Ix::create_buffer`], in one transaction.
    pub fn commit(
        &self,
        submitter: Address,
        req: Address,
        seat: Address,
        statement: &[u8; pqtlsn_sol_wire::statement::STATEMENT_LEN],
        buffer_len: u32,
    ) -> Instruction {
        let mut d = vec![0u8; ix::COMMIT_LEN];
        let n = ix::commit(&mut d, statement, buffer_len).expect("buffer is COMMIT_LEN");
        d.truncate(n);
        self.ix(vec![rs(submitter), w(req), r(seat), w(self.pdas.buffer(&submitter, &req))], d)
    }

    /// The system program's creation of `req`'s buffer by `submitter` (base and funder):
    /// `BUFFER_HEAD + buffer_len` bytes owned by the program, `lamports` (its rent-exempt minimum)
    /// from the submitter. A transfer and `AllocateWithSeed` (which assigns it too), not
    /// `CreateAccountWithSeed`: anyone may send lamports to the address as soon as the request is
    /// claimed, and that refuses an address holding any, which kept the request from ever
    /// committing. Whatever was sent stays in the buffer and goes to the submitter with its rent at
    /// [`Ix::close_buffer`]. Sent before [`Ix::commit`], in one transaction.
    pub fn create_buffer(&self, submitter: Address, req: Address, buffer_len: u32, lamports: u64) -> Vec<Instruction> {
        let buffer = self.pdas.buffer(&submitter, &req);
        let mut fund = 2u32.to_le_bytes().to_vec();
        fund.extend(lamports.to_le_bytes());
        let seed = buffer_seed(&req);
        let mut d = 9u32.to_le_bytes().to_vec();
        d.extend(submitter.as_ref());
        d.extend((seed.len() as u64).to_le_bytes());
        d.extend(seed.as_bytes());
        d.extend(((request::BUFFER_HEAD + buffer_len as usize) as u64).to_le_bytes());
        d.extend(self.pdas.program.as_ref());
        vec![
            Instruction { program_id: SYSTEM, accounts: vec![ws(submitter), w(buffer)], data: fund },
            Instruction { program_id: SYSTEM, accounts: vec![w(buffer), rs(submitter)], data: d },
        ]
    }

    /// The submitter writes `bytes` at `offset` of the request's buffer.
    pub fn write(&self, submitter: Address, req: Address, offset: u32, bytes: &[u8]) -> Instruction {
        let mut d = vec![0u8; 5 + bytes.len()];
        let n = ix::write(&mut d, offset, bytes).expect("sized");
        d.truncate(n);
        self.ix(vec![rs(submitter), r(req), w(self.pdas.buffer(&submitter, &req))], d)
    }

    /// The submitter seals the buffer as holding `records` (the session's, concatenated): the
    /// program refuses it unless `Keccak-256(buffer)` is theirs, `R`, whatever an RPC endpoint
    /// reported of the writes; and the pad with the salt that open the statement's pad commitment
    /// (both zero under a fact); the request committed.
    pub fn seal(&self, submitter: Address, req: Address, pad: &[u8; 32], salt: &[u8; 32], records: &[u8]) -> Instruction {
        let commitment = pqtlsn_sol_wire::records::buffer_commitment(&Keccak256, &[records]);
        let mut d = vec![0u8; ix::SEAL_LEN];
        let n = ix::seal(&mut d, pad, salt, &commitment).expect("buffer is SEAL_LEN");
        d.truncate(n);
        self.ix(vec![rs(submitter), w(req), r(self.pdas.buffer(&submitter, &req))], d)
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
        let recorded: [u8; 32] = d.get(request::SUBMITTER..request::SUBMITTER + 32)?.try_into().ok()?;
        let submitter = submitter.unwrap_or(if recorded == [0; 32] { me } else { Address::new_from_array(recorded) });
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
        let buffer: [u8; 32] = d.get(request::BUFFER..request::BUFFER + 32)?.try_into().ok()?;
        if buffer == [0; 32] {
            return None;
        }
        let budget = open_budget_after_release(usize::from(*d.get(request::N_QUERIES)?));
        Some([self.release(payer, req, seat, masked, sig), self.open(payer, req, Address::new_from_array(buffer), budget)])
    }

    /// The submitter's `PostFact` (`pqtlsn_sol_wire::fact::POST_FACT`): the fact it claims,
    /// `post` = `pqtlsn_sol_wire::fact::FactBody::post_bytes` (output, subject, the response's
    /// `Date`).
    pub fn post_fact(&self, submitter: Address, req: Address, post: &[u8]) -> Instruction {
        let mut d = vec![pqtlsn_sol_wire::fact::POST_FACT];
        d.extend_from_slice(post);
        self.ix(vec![rs(submitter), w(req)], d)
    }

    /// The seat's `FactRelease`: its Everyday80 signature over
    /// `pqtlsn_sol_wire::fact::FactRelease::digest` with the posted fact's digest.
    pub fn fact_release(&self, payer: Address, req: Address, seat: Address, sig: &[u8; 868]) -> Instruction {
        let mut d = vec![pqtlsn_sol_wire::fact::FACT_RELEASE];
        d.extend_from_slice(sig);
        self.ix(vec![rs(payer), w(req), w(seat)], d)
    }

    /// The seat fee, when paid, goes to `owner_token`, a token account of the seat's owner; the
    /// builders' share of each fee paid to [`builder_token`]. For a request that stored another
    /// builders' account (funded under another build's wallet), [`Ix::settle_to`] with
    /// [`builder_token_of`].
    pub fn settle(&self, req: Address, seat: Address, prover_token: Address, requester_token: Address, owner_token: Address) -> Instruction {
        self.settle_to(req, seat, prover_token, requester_token, owner_token, builder_token())
    }

    /// [`Ix::settle`] paying the builders' share to `builder`: the account the request stored
    /// ([`builder_token_of`]); the program refuses any other.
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
                r(dregg_mint()),
                r(token_2022()),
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

    /// Close the settled request `req` whose account bytes are `d`, as `closer`: its buffer first
    /// if `Commit` made one (`CloseRequest` refuses while it is open, `IN_USE`; its rent to the
    /// submitter), then the request ([`Ix::close_request`] if `closer` is its requester, else
    /// [`Ix::close_request_by`]), its rent to the payer it records. `None` if `d` is not a request.
    #[must_use]
    pub fn close_settled(&self, closer: Address, req: Address, d: &[u8], requester_token: Address) -> Option<Vec<Instruction>> {
        let at = |o: usize| d.get(o..o + 32).map(|b| Address::new_from_array(b.try_into().unwrap()));
        let buffer_len = u32::from_le_bytes(d.get(request::BUFFER_LEN..request::BUFFER_LEN + 4)?.try_into().ok()?);
        let (requester, payer) = (at(request::REQUESTER)?, at(request::PAYER)?);
        let mut ixs = Vec::with_capacity(2);
        if buffer_len != 0 {
            ixs.push(self.close_buffer_to(req, at(request::BUFFER)?, at(request::SUBMITTER)?));
        }
        ixs.push(if closer == requester {
            self.close_request(closer, req, requester_token, payer)
        } else {
            self.close_request_by(closer, req, requester_token, payer)
        });
        Some(ixs)
    }

    fn close_request_with(&self, closer: AccountMeta, req: Address, requester_token: Address, payer: Address) -> Instruction {
        self.ix(
            vec![closer, w(req), w(self.pdas.escrow(&req)), w(requester_token), r(dregg_mint()), r(token_2022()), w(payer)],
            vec![ix::CLOSE_REQUEST],
        )
    }
}

/// Buffer bytes per legacy write transaction: 1,232 B less the payer's signature, the five keys
/// (submitter, request, buffer, program, compute-budget program), the blockhash, the
/// compute-budget instruction and the write's own tag and offset.
pub const WRITE_BYTES: usize = 950;

/// Buffer bytes per v1 write transaction (SIMD-0385): 4,096 B less the payer's signature (64), the
/// version byte (1), the header (3), the configuration mask with its two limits (12), the blockhash
/// (32), the two counts (2), four keys (submitter, request, buffer, program: 128), the
/// instruction's header (4), its three account indices, and the write's tag and offset (5).
pub const WRITE_BYTES_V1: usize = V1_MAX - 254;

/// The open budgets, shared with the seat that posts from the main workspace
/// (`pqtlsn-cli`'s attested seat) and defined beside the `Open` encoding.
pub use pqtlsn_sol_wire::ix::{open_budget, open_budget_after_release, OPEN_BUDGET, RELEASE_ROOM};

/// The writes that upload `buf` (the records as the wire carried them), at most `max` bytes each:
/// `(offset, bytes)`, in any order.
#[must_use]
pub fn writes(buf: &[u8], max: usize) -> Vec<(u32, &[u8])> {
    buf.chunks(max).enumerate().map(|(i, c)| ((i * max) as u32, c)).collect()
}

/// One transaction of an upload plan: what it is called in the client's output, and its
/// instructions.
pub type UploadTx = (&'static str, Vec<Instruction>);

/// The transactions that put a submitter's commitment on-chain, in stages: the transactions of
/// one stage are independent and go out together, and a stage goes out once the one before it
/// has landed. Every stage is a wait for the cluster (a slot or more), so the plan has as few as
/// `fits` allows (whether one transaction carries these instructions: [`v1_size`] or
/// [`legacy_size`] against the cluster's limit):
///
/// * everything in one transaction when it fits (in a v1 transaction a response of about 3 kB):
///   `head`, one write of `buf`, `seal`;
/// * otherwise `head` with the first bytes of `buf`; then the writes of the middle, at most
///   `max_write` bytes each, together; then the last bytes with `seal`.
///
/// `head` is what must land before any write (the buffer's creation and `Commit`; empty when the
/// request already holds this commitment), `seal` is `Seal`, and `write(offset, bytes)` builds a
/// `Write`. The program takes `Commit`, `Write` and `Seal` in one transaction as it takes them in
/// three: each requires the request claimed and unsealed, and only `Seal` changes that. The pad
/// travels with `Seal` either way; a transaction that fails as a whole publishes it with nothing
/// sealed, which is the case the program's `Seal` already answers (only the submitter writes and
/// seals, and it seals the records it held before the pad left it).
#[must_use]
pub fn plan_upload(
    head: &[Instruction],
    seal: &Instruction,
    buf: &[u8],
    max_write: usize,
    write: impl Fn(u32, &[u8]) -> Instruction,
    fits: impl Fn(&[Instruction]) -> bool,
) -> Vec<Vec<UploadTx>> {
    // `before`, a write of the first `n` of `bytes` at `offset` (none for `n = 0`), `after`.
    let tx = |before: &[Instruction], offset: usize, bytes: &[u8], n: usize, after: &[Instruction]| {
        let mut v = before.to_vec();
        if n > 0 {
            v.push(write(offset as u32, &bytes[..n]));
        }
        v.extend_from_slice(after);
        v
    };
    // The most leading bytes of `bytes` one transaction carries between `before` and `after`
    // (a transaction's size depends on the write's length, not on its offset or content).
    let room = |before: &[Instruction], bytes: &[u8], after: &[Instruction]| {
        let (mut lo, mut hi) = (0, bytes.len().min(max_write));
        if fits(&tx(before, 0, bytes, hi, after)) {
            return hi;
        }
        while hi - lo > 1 {
            let mid = lo + (hi - lo) / 2;
            if fits(&tx(before, 0, bytes, mid, after)) {
                lo = mid;
            } else {
                hi = mid;
            }
        }
        lo
    };
    let seal = std::slice::from_ref(seal);
    if room(head, buf, seal) == buf.len() {
        let label = if head.is_empty() { "write+seal" } else { "commit+write+seal" };
        return vec![vec![(label, tx(head, 0, buf, buf.len(), seal))]];
    }
    let mut stages = Vec::new();
    let first = if head.is_empty() { 0 } else { room(head, buf, &[]) };
    if !head.is_empty() {
        stages.push(vec![(if first > 0 { "commit+write" } else { "commit" }, tx(head, 0, buf, first, &[]))]);
    }
    let rest = &buf[first..];
    let last = room(&[], rest, seal);
    let middle = rest.len() - last;
    if middle > 0 {
        stages.push(rest[..middle].chunks(max_write).enumerate().map(|(i, c)| ("write", vec![write((first + i * max_write) as u32, c)])).collect());
    }
    stages.push(vec![(if last > 0 { "write+seal" } else { "seal" }, tx(&[], first + middle, &rest[middle..], last, seal))]);
    stages
}

/// The size of a legacy transaction of `ixs` paid by `payer` alone, with the compute budget every
/// legacy transaction of these clients carries ([`compute_budget`] of [`CU_LIMIT`]).
#[must_use]
pub fn legacy_size(ixs: &[Instruction], payer: &Address) -> usize {
    let mut all = compute_budget(CU_LIMIT);
    all.extend_from_slice(ixs);
    let tx = solana_transaction::Transaction::new_unsigned(solana_message::Message::new(&all, Some(payer)));
    wincode::serialized_size(&tx).map_or(usize::MAX, |n| n as usize)
}

/// The largest v1 transaction, serialized.
pub const V1_MAX: usize = solana_message::v1::MAX_TRANSACTION_SIZE;

/// The largest legacy or v0 transaction, serialized.
pub const LEGACY_MAX: usize = 1232;

/// The compute-unit limit every transaction the client builds asks for.
pub const CU_LIMIT: u32 = 1_400_000;

/// A signed v1 transaction of `ixs`, `signers[0]` paying. The compute-unit limit is [`CU_LIMIT`]
/// and the loaded-data limit 64 MiB, the values a legacy transaction gets by default; in a v1
/// header an absent limit means zero. `Err` if the transaction would not compile (more than 64
/// keys) or would serialize to more than [`V1_MAX`] bytes.
/// What every v1 transaction of these clients states: [`CU_LIMIT`], 64 MiB of loaded account
/// data, and the priority fee of `--priority-fee` over that limit ([`cluster::priority_lamports`]).
#[must_use]
pub fn v1_config() -> solana_message::v1::TransactionConfig {
    let c = solana_message::v1::TransactionConfig::empty().with_compute_unit_limit(CU_LIMIT).with_loaded_accounts_data_size_limit(64 * 1024 * 1024);
    match cluster::priority_lamports(CU_LIMIT) {
        0 => c,
        p => c.with_priority_fee(p),
    }
}

/// A legacy transaction's compute budget: `limit` units, and `--priority-fee`'s price if any.
#[must_use]
pub fn compute_budget(limit: u32) -> Vec<Instruction> {
    use solana_compute_budget_interface::ComputeBudgetInstruction as C;
    let mut v = vec![C::set_compute_unit_limit(limit)];
    if cluster::priority_fee() > 0 {
        v.push(C::set_compute_unit_price(cluster::priority_fee()));
    }
    v
}

/// The size of a v1 transaction of `ixs` paid by `payer`, as [`v1_transaction`] would sign it
/// (`usize::MAX` if it does not compile).
#[must_use]
pub fn v1_size(ixs: &[Instruction], payer: &Address) -> usize {
    solana_message::v1::Message::try_compile_with_config(payer, ixs, solana_message::Hash::default(), v1_config()).map_or(usize::MAX, |m| {
        1 + wincode::serialized_size(&m).map_or(usize::MAX, |n| n as usize) + 64 * usize::from(m.header.num_required_signatures)
    })
}

/// The most template bytes the v1 transaction that creates a request can carry, given `ixs` (the
/// `CreateRequest` with template bytes `template_len` long, and whatever goes with it): the
/// transaction grows by a byte with each template byte, and is at most [`V1_MAX`] (review M2:
/// with a one-byte name and URL and one query, 3,269 bytes). The program admits
/// [`request::MAX_TEMPLATE`], which a program creating the request by CPI (10 KiB of instruction
/// data) can pass; a client sending `CreateRequest` itself is bound by this.
#[must_use]
pub fn template_room(ixs: &[Instruction], payer: &Address, template_len: usize) -> usize {
    (V1_MAX + template_len).saturating_sub(v1_size(ixs, payer))
}

pub fn v1_transaction(
    ixs: &[Instruction],
    signers: &[&solana_keypair::Keypair],
    blockhash: solana_message::Hash,
) -> Result<solana_transaction::versioned::VersionedTransaction, String> {
    use solana_message::v1::Message;
    use solana_signer::Signer;
    let payer = signers.first().ok_or("no signer")?.pubkey();
    let msg = Message::try_compile_with_config(&payer, ixs, blockhash, v1_config()).map_err(|e| format!("v1 compile: {e:?}"))?;
    msg.validate().map_err(|e| format!("v1 message: {e:?}"))?;
    let tx = solana_transaction::versioned::VersionedTransaction::try_new(solana_message::VersionedMessage::V1(msg), signers)
        .map_err(|e| format!("v1 sign: {e}"))?;
    let len = wincode::serialized_size(&tx).map_err(|e| e.to_string())? as usize;
    if len > V1_MAX {
        return Err(format!("v1 transaction of {len} B exceeds {V1_MAX} B"));
    }
    Ok(tx)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Review M2: the room [`template_room`] reports is exact (a template of that length makes a
    /// transaction of [`V1_MAX`] bytes, whatever template the instructions were built with): 3,269
    /// bytes with a one-byte name and URL and one query, under the program's 4,096.
    #[test]
    fn the_template_room_of_a_request_is_exact() {
        let ix = Ix::new(Address::new_from_array([9; 32]));
        let me = Address::new_from_array([1; 32]);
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
                disclosure: 0,
                prover_pay: 0,
                check: 0,
                fact_policy: [0; request::FACT_POLICY_LEN],
                prover: [0; 32],
                spki_sha256: [0; 32],
                server_name: b"a",
                template: [0; 32],
                template_bytes: &tpl,
                url: b"/",
                query: &query,
            };
            vec![ix.create_request(me, me, Address::new_from_array([2; 32]), Address::new_from_array([3; 32]), &c)]
        };
        let room = template_room(&ixs(0), &me, 0);
        assert_eq!(room, 3_269);
        assert_eq!(template_room(&ixs(request::MAX_TEMPLATE), &me, request::MAX_TEMPLATE), room);
        assert_eq!(v1_size(&ixs(room), &me), V1_MAX);
        assert!(v1_size(&ixs(room + 1), &me) > V1_MAX);
    }

    /// The upload plan ([`plan_upload`]), for v1 and legacy transactions, a first commitment and
    /// one resumed after `Commit` landed: every transaction fits its limit; the head is the first
    /// stage's one transaction and the seal ends the last stage's one transaction; the writes
    /// cover the buffer exactly, each byte once; there are at most three stages, and a response of
    /// 3,000 bytes (a small JSON answer with its headers) is one v1 transaction where it took
    /// three in a row.
    #[test]
    fn an_upload_plan_covers_the_buffer_once_in_at_most_three_stages() {
        let ix = Ix::new(Address::new_from_array([9; 32]));
        let (me, req, seat) = (Address::new_from_array([1; 32]), Address::new_from_array([2; 32]), Address::new_from_array([3; 32]));
        for v1 in [true, false] {
            let max_write = if v1 { WRITE_BYTES_V1 } else { WRITE_BYTES };
            let fits = |ixs: &[Instruction]| if v1 { v1_size(ixs, &me) <= V1_MAX } else { legacy_size(ixs, &me) <= LEGACY_MAX };
            for len in [22usize, 200, 949, 950, 951, 1_600, 3_000, 3_100, 3_841, 3_842, 3_843, 5_000, 20_000, 100_000] {
                let buf: Vec<u8> = (0..len).map(|i| (i % 251) as u8).collect();
                for committed in [false, true] {
                    let head = if committed {
                        Vec::new()
                    } else {
                        let mut head = ix.create_buffer(me, req, len as u32, 1);
                        head.push(ix.commit(me, req, seat, &[7; pqtlsn_sol_wire::statement::STATEMENT_LEN], len as u32));
                        head
                    };
                    let seal = ix.seal(me, req, &[1; 32], &[2; 32], &buf);
                    let plan = plan_upload(&head, &seal, &buf, max_write, |o, b| ix.write(me, req, o, b), fits);
                    let what = format!("v1 {v1} len {len} committed {committed}");
                    assert!((1..=3).contains(&plan.len()), "{what}: {} stages", plan.len());
                    assert!(plan.iter().flatten().all(|(_, ixs)| fits(ixs)), "{what}: a transaction over the limit");
                    assert_eq!(plan.last().unwrap().len(), 1, "{what}: the seal's stage is one transaction");
                    assert!(committed || plan[0].len() == 1, "{what}: the head's stage is one transaction");
                    let all: Vec<&Instruction> = plan.iter().flatten().flat_map(|(_, ixs)| ixs).collect();
                    assert!(all[..head.len()].iter().zip(&head).all(|(a, b)| *a == b), "{what}: the head comes first");
                    assert_eq!(*all.last().unwrap(), &seal, "{what}: the seal comes last");
                    let mut seen = vec![0u8; len];
                    let mut rebuilt = vec![0u8; len];
                    for w in &all[head.len()..all.len() - 1] {
                        assert_eq!(w.data[0], ix::WRITE, "{what}: only writes between the head and the seal");
                        let at = u32::from_le_bytes(w.data[1..5].try_into().unwrap()) as usize;
                        let bytes = &w.data[5..];
                        assert!(!bytes.is_empty() && bytes.len() <= max_write, "{what}");
                        rebuilt[at..at + bytes.len()].copy_from_slice(bytes);
                        seen[at..at + bytes.len()].iter_mut().for_each(|s| *s += 1);
                    }
                    assert!(seen.iter().all(|s| *s == 1), "{what}: every byte written once");
                    assert_eq!(rebuilt, buf, "{what}");
                    if v1 && !committed {
                        assert_eq!(plan.len() == 1, len <= 3_000, "{what}: one transaction when it fits");
                    }
                }
            }
        }
    }
}
