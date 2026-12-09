//! sol-pqtlsn client: the program's instructions as `solana_instruction::Instruction`s, the PDAs,
//! DREGG Token-2022 account images for local tests, and [`canned`], a complete TLS 1.3 session
//! (records sealed with real ChaCha20-Poly1305 under a known secret, a real statement, real Jorts
//! Everyday80 seat signatures) to drive the program without a live server.

pub mod canned;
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

/// The seats as `CreateSeatSet` carries them, [`seats::ROW_LEN`] bytes each.
pub fn seat_rows(set: &[(Address, [u8; 40], u64)]) -> Vec<u8> {
    set.iter().flat_map(|(owner, pk, expiry)| [owner.as_ref(), pk, &expiry.to_le_bytes()].concat()).collect()
}

/// The program's PDAs.
#[derive(Clone, Copy, Debug)]
pub struct Pdas {
    pub program: Address,
}

impl Pdas {
    /// The set `create_seat_set` with these arguments makes: its address is the digest of them.
    pub fn seat_set(&self, creator: &Address, genesis: &[u8; 32], t: u8, seats: &[(Address, [u8; 40], u64)]) -> Address {
        let digest = seats::digest(&Keccak256, creator.as_array(), genesis, t, &seat_rows(seats)).expect("at most four seats");
        Address::find_program_address(&[SEATS_SEED, &digest], &self.program).0
    }
    pub fn vault(&self, seat_set: &Address) -> Address {
        Address::find_program_address(&[VAULT_SEED, seat_set.as_ref()], &self.program).0
    }
    pub fn request(&self, requester: &Address, nonce: u64) -> Address {
        Address::find_program_address(&[REQUEST_SEED, requester.as_ref(), &nonce.to_le_bytes()], &self.program).0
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

    /// What the vault still holds goes to `creator_token`; the rent to the creator.
    pub fn close_seat_set(&self, creator: Address, set: Address, creator_token: Address) -> Instruction {
        self.ix(vec![ws(creator), w(set), w(self.pdas.vault(&set)), w(creator_token), r(dregg_mint()), r(token_2022())], vec![ix::CLOSE_SEAT_SET])
    }

    /// `seats`: `(owner, pk_seed || pk_root, expiry_slot)`. The set is at
    /// [`Pdas::seat_set`] of the same arguments.
    pub fn create_seat_set(&self, creator: Address, genesis: &[u8; 32], t: u8, seats: &[(Address, [u8; 40], u64)]) -> Instruction {
        let set = self.pdas.seat_set(&creator, genesis, t, seats);
        let mut d = vec![ix::CREATE_SEAT_SET];
        d.extend(genesis);
        d.push(t);
        d.push(seats.len() as u8);
        d.extend(seat_rows(seats));
        self.ix(vec![ws(creator), w(set), w(self.pdas.vault(&set)), r(dregg_mint()), r(token_2022()), r(SYSTEM)], d)
    }

    /// Anyone posts it; the signature is by the seat's current key over the rotation at the
    /// seat's current epoch (as the seat set holds it).
    pub fn rotate_seat_root(&self, set: Address, seat: u8, new_pk: &[u8; 40], new_expiry: u64, sig: &[u8]) -> Instruction {
        let mut d = vec![ix::ROTATE_SEAT_ROOT, seat];
        d.extend(new_pk);
        d.extend(new_expiry.to_le_bytes());
        d.extend(sig);
        self.ix(vec![w(set)], d)
    }

    pub fn expire_seat(&self, authority: Address, set: Address, seat: u8) -> Instruction {
        self.ix(vec![rs(authority), w(set)], vec![ix::EXPIRE_SEAT, seat])
    }

    pub fn withdraw_earned(&self, owner: Address, set: Address, owner_token: Address, seat: u8, amount: u64) -> Instruction {
        let mut d = vec![ix::WITHDRAW_EARNED, seat];
        d.extend(amount.to_le_bytes());
        self.ix(vec![rs(owner), w(set), w(owner_token), w(self.pdas.vault(&set)), r(dregg_mint()), r(token_2022())], d)
    }

    /// `requester` signs and escrows the fees; `payer` pays the rent of the request and its escrow.
    /// The request's address follows from `requester` and `c.nonce`.
    pub fn create_request(&self, payer: Address, requester: Address, requester_token: Address, set: Address, c: &ix::CreateRequest) -> Instruction {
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
                w(set),
                w(requester_token),
                r(dregg_mint()),
                r(token_2022()),
                r(SYSTEM),
            ],
            d,
        )
    }

    pub fn claim(&self, prover: Address, req: Address, prover_token: Address) -> Instruction {
        self.ix(vec![rs(prover), w(req), w(prover_token), w(self.pdas.escrow(&req)), r(dregg_mint()), r(token_2022())], vec![ix::CLAIM])
    }

    /// The statement and pad, and a response buffer of `buffer_len` bytes, its rent paid by the
    /// submitter (design D11: the upload that follows is the commitment, fixed by [`Ix::seal`]).
    #[allow(clippy::too_many_arguments)]
    pub fn commit(
        &self,
        submitter: Address,
        req: Address,
        set: Address,
        statement: &[u8; pqtlsn_sol_wire::statement::STATEMENT_LEN],
        buffer_len: u32,
        pad: &[u8; 32],
        salt: &[u8; 32],
    ) -> Instruction {
        let mut d = vec![0u8; ix::COMMIT_LEN];
        let n = ix::commit(&mut d, statement, buffer_len, pad, salt).expect("buffer is COMMIT_LEN");
        d.truncate(n);
        self.ix(vec![rs(submitter), w(req), r(set), w(self.pdas.buffer(&submitter, &req))], d)
    }

    /// The system program's `CreateAccountWithSeed` of `req`'s buffer by `submitter` (base and
    /// funder): `BUFFER_HEAD + buffer_len` bytes owned by the program, `lamports` its rent-exempt
    /// minimum. Sent with [`Ix::commit`], in one transaction.
    pub fn create_buffer(&self, submitter: Address, req: Address, buffer_len: u32, lamports: u64) -> Instruction {
        let seed = buffer_seed(&req);
        let mut d = 3u32.to_le_bytes().to_vec();
        d.extend(submitter.as_ref());
        d.extend((seed.len() as u64).to_le_bytes());
        d.extend(seed.as_bytes());
        d.extend(lamports.to_le_bytes());
        d.extend(((request::BUFFER_HEAD + buffer_len as usize) as u64).to_le_bytes());
        d.extend(self.pdas.program.as_ref());
        Instruction { program_id: SYSTEM, accounts: vec![ws(submitter), w(self.pdas.buffer(&submitter, &req))], data: d }
    }

    /// The submitter writes `bytes` at `offset` of the request's buffer.
    pub fn write(&self, submitter: Address, req: Address, offset: u32, bytes: &[u8]) -> Instruction {
        let mut d = vec![0u8; 5 + bytes.len()];
        let n = ix::write(&mut d, offset, bytes).expect("sized");
        d.truncate(n);
        self.ix(vec![rs(submitter), r(req), w(self.pdas.buffer(&submitter, &req))], d)
    }

    /// The submitter seals the buffer: `R = Keccak-256(buffer)`, the request committed.
    pub fn seal(&self, submitter: Address, req: Address) -> Instruction {
        self.ix(vec![rs(submitter), w(req), r(self.pdas.buffer(&submitter, &req))], vec![ix::SEAL])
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

    /// [`Ix::close_buffer`] of the buffer at `buffer`, its rent to `to` (the program pays only the
    /// key the buffer's address derives from).
    pub fn close_buffer_to(&self, req: Address, buffer: Address, to: Address) -> Instruction {
        self.ix(vec![w(req), w(buffer), w(to)], vec![ix::CLOSE_BUFFER])
    }

    /// Seat `seat` releases `share` with its Jorts signature over the request's stored commitment
    /// ([`pqtlsn_sol_wire::release::SeatRelease::digest`]); `payer` is anyone.
    pub fn release(&self, payer: Address, req: Address, set: Address, seat: u8, share: &[u8; 32], sig: &[u8; 868]) -> Instruction {
        let mut d = vec![0u8; ix::RELEASE_LEN];
        let n = ix::release(&mut d, seat, share, sig).expect("buffer is RELEASE_LEN");
        d.truncate(n);
        self.ix(vec![rs(payer), w(req), w(set)], d)
    }

    /// The submitter's `PostFact` (`pqtlsn_sol_wire::fact::POST_FACT`): the output it claims.
    pub fn post_fact(&self, submitter: Address, req: Address, output: u8) -> Instruction {
        self.ix(vec![rs(submitter), w(req)], vec![pqtlsn_sol_wire::fact::POST_FACT, output])
    }

    /// Seat `seat`'s `FactRelease`: its Everyday80 signature over
    /// `pqtlsn_sol_wire::fact::FactRelease::digest` with the posted fact's digest.
    pub fn fact_release(&self, payer: Address, req: Address, set: Address, seat: u8, sig: &[u8; 868]) -> Instruction {
        let mut d = vec![pqtlsn_sol_wire::fact::FACT_RELEASE, seat];
        d.extend_from_slice(sig);
        self.ix(vec![rs(payer), w(req), w(set)], d)
    }

    pub fn reconstruct(&self, payer: Address, req: Address, seats: u32) -> Instruction {
        let mut d = vec![0u8; 5];
        let n = ix::reconstruct(&mut d, seats).expect("5 bytes");
        d.truncate(n);
        self.ix(vec![rs(payer), w(req)], d)
    }

    pub fn settle(&self, req: Address, set: Address, prover_token: Address, requester_token: Address) -> Instruction {
        self.ix(
            vec![
                w(req),
                w(self.pdas.escrow(&req)),
                w(set),
                w(self.pdas.vault(&set)),
                w(prover_token),
                w(requester_token),
                r(dregg_mint()),
                r(token_2022()),
            ],
            vec![ix::SETTLE],
        )
    }

    /// `payer` is the account that paid the request's rent at creation (the request records it,
    /// [`request::PAYER`]); the rent goes back there.
    pub fn close_request(&self, requester: Address, req: Address, requester_token: Address, payer: Address) -> Instruction {
        self.ix(
            vec![rs(requester), w(req), w(self.pdas.escrow(&req)), w(requester_token), r(dregg_mint()), r(token_2022()), w(payer)],
            vec![ix::CLOSE_REQUEST],
        )
    }
}

/// For a request still committed with at least `t` shares released (a wrong one among the lowest
/// `t` the program tried): a set of exactly `t` released seats whose shares, xor the pad posted at
/// commit, give the committed secret, for `Reconstruct` (sol-review-3 M3). `None` if no set does or
/// the account is not a committed request.
#[must_use]
pub fn reconstructing_subset(data: &[u8]) -> Option<u32> {
    use pqtlsn_sol_wire::release::{reconstruct, SHARE_LEN};
    use request as rq;
    let shares = pqtlsn_sol_program::tail::shares(pqtlsn_sol_program::tail::n_queries(data)?);
    if data.len() < shares + seats::MAX * SHARE_LEN || data[rq::STATE] != rq::COMMITTED {
        return None;
    }
    let u32_at = |i: usize| u32::from_le_bytes(data[i..i + 4].try_into().unwrap());
    let released = u32_at(rq::RELEASED_SEATS) & ((1u32 << seats::MAX) - 1);
    let t = u32::from(data[rq::THRESHOLD]);
    let pad: [u8; 32] = data[rq::PAD..rq::PAD + 32].try_into().unwrap();
    let committed: [u8; 32] = data[rq::SATS_COMMIT..rq::SATS_COMMIT + 32].try_into().unwrap();
    let share = |k: usize| -> [u8; SHARE_LEN] { data[shares + k * SHARE_LEN..][..SHARE_LEN].try_into().unwrap() };
    let mut sub = released;
    while sub != 0 {
        if sub.count_ones() == t {
            let pts: Vec<(u8, [u8; SHARE_LEN])> = (0..seats::MAX).filter(|k| sub & (1 << k) != 0).map(|k| (k as u8, share(k))).collect();
            if let Some(mut s) = reconstruct(&pts) {
                s.iter_mut().zip(&pad).for_each(|(a, p)| *a ^= p);
                if pqtlsn_sol_wire::digest::sats_commitment(&pqtlsn_crypto::keccak::Keccak256, &s) == committed {
                    return Some(sub);
                }
            }
        }
        sub = (sub - 1) & released;
    }
    None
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

/// Ciphertext bytes one `Open` transaction asks for: about 91 CU a byte, within [`CU_LIMIT`].
pub const OPEN_BUDGET: u32 = 14_336;

/// [`OPEN_BUDGET`] for a request of `n_queries` queries, each fed every byte: opening costs about
/// 72 CU a byte plus 17 a byte for each query (measured, LiteSVM, 16.5 kB fixture), so the bytes
/// one transaction opens scale by `89 / (72 + 17 n)`, in whole 64-byte chunks.
#[must_use]
pub fn open_budget(n_queries: usize) -> u32 {
    let n = n_queries.clamp(1, request::MAX_QUERIES) as u32;
    (OPEN_BUDGET * 89 / (72 + 17 * n)) & !63
}

/// The writes that upload `buf` (the records as the wire carried them), at most `max` bytes each:
/// `(offset, bytes)`, in any order.
#[must_use]
pub fn writes(buf: &[u8], max: usize) -> Vec<(u32, &[u8])> {
    buf.chunks(max).enumerate().map(|(i, c)| ((i * max) as u32, c)).collect()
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
pub fn v1_transaction(
    ixs: &[Instruction],
    signers: &[&solana_keypair::Keypair],
    blockhash: solana_message::Hash,
) -> Result<solana_transaction::versioned::VersionedTransaction, String> {
    use solana_message::v1::{Message, TransactionConfig};
    use solana_signer::Signer;
    let payer = signers.first().ok_or("no signer")?.pubkey();
    let config = TransactionConfig::empty().with_compute_unit_limit(CU_LIMIT).with_loaded_accounts_data_size_limit(64 * 1024 * 1024);
    let msg = Message::try_compile_with_config(&payer, ixs, blockhash, config).map_err(|e| format!("v1 compile: {e:?}"))?;
    msg.validate().map_err(|e| format!("v1 message: {e:?}"))?;
    let tx = solana_transaction::versioned::VersionedTransaction::try_new(solana_message::VersionedMessage::V1(msg), signers)
        .map_err(|e| format!("v1 sign: {e}"))?;
    let len = wincode::serialized_size(&tx).map_err(|e| e.to_string())? as usize;
    if len > V1_MAX {
        return Err(format!("v1 transaction of {len} B exceeds {V1_MAX} B"));
    }
    Ok(tx)
}
