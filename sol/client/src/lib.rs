//! sol-pqtlsn client: the program's instructions as `solana_instruction::Instruction`s, the PDAs,
//! DREGG Token-2022 account images for local tests, and [`canned`], a complete TLS 1.3 session
//! (records sealed with real ChaCha20-Poly1305 under a known secret, a real statement, real Jorts
//! Everyday80 seat signatures) to drive the program without a live server.

pub mod canned;
pub mod rpc;
pub mod token;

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

/// The program's PDAs.
#[derive(Clone, Copy, Debug)]
pub struct Pdas {
    pub program: Address,
}

impl Pdas {
    pub fn seat_set(&self, creator: &Address, set_id: u64) -> Address {
        Address::find_program_address(&[SEATS_SEED, creator.as_ref(), &set_id.to_le_bytes()], &self.program).0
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
    pub fn slash(&self, challenger: &Address, seat_set: &Address) -> Address {
        Address::find_program_address(&[SLASH_SEED, challenger.as_ref(), seat_set.as_ref()], &self.program).0
    }
    /// Seat `seat`'s key as it was in `epoch` (kept when rotated away).
    pub fn seat_key(&self, seat_set: &Address, seat: u8, epoch: u32) -> Address {
        Address::find_program_address(&[SEAT_KEY_SEED, seat_set.as_ref(), &[seat], &epoch.to_le_bytes()], &self.program).0
    }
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

    /// The log of seat `seat`'s key in `epoch`; `payer` posted that rotation and gets the rent.
    pub fn close_key_log(&self, owner: Address, set: Address, seat: u8, epoch: u32, payer: Address) -> Instruction {
        self.ix(vec![rs(owner), w(set), w(self.pdas.seat_key(&set, seat, epoch)), w(payer)], vec![ix::CLOSE_KEY_LOG])
    }

    pub fn cancel_slash(&self, challenger: Address, set: Address) -> Instruction {
        self.ix(vec![ws(challenger), w(self.pdas.slash(&challenger, &set)), w(set)], vec![ix::CANCEL_SLASH])
    }

    /// `seats`: `(owner, pk_seed || pk_root, expiry_slot)`.
    pub fn create_seat_set(&self, creator: Address, set_id: u64, genesis: &[u8; 32], t: u8, seats: &[(Address, [u8; 40], u64)]) -> Instruction {
        let set = self.pdas.seat_set(&creator, set_id);
        let mut d = vec![ix::CREATE_SEAT_SET];
        d.extend(set_id.to_le_bytes());
        d.extend(genesis);
        d.push(t);
        d.push(seats.len() as u8);
        for (owner, pk, expiry) in seats {
            d.extend(owner.as_ref());
            d.extend(pk);
            d.extend(expiry.to_le_bytes());
        }
        self.ix(vec![ws(creator), w(set), w(self.pdas.vault(&set)), r(dregg_mint()), r(token_2022()), r(SYSTEM)], d)
    }

    /// `epoch` is the seat's current one (as the seat set holds it): the replaced key is kept at
    /// [`Pdas::seat_key`] for it.
    #[allow(clippy::too_many_arguments)]
    pub fn rotate_seat_root(
        &self,
        payer: Address,
        set: Address,
        seat: u8,
        epoch: u32,
        new_pk: &[u8; 40],
        new_expiry: u64,
        sig: &[u8],
    ) -> Instruction {
        let mut d = vec![ix::ROTATE_SEAT_ROOT, seat];
        d.extend(new_pk);
        d.extend(new_expiry.to_le_bytes());
        d.extend(sig);
        self.ix(vec![ws(payer), w(set), r(SYSTEM), w(self.pdas.seat_key(&set, seat, epoch))], d)
    }

    pub fn withdraw_stake(&self, owner: Address, set: Address, owner_token: Address, seat: u8) -> Instruction {
        self.ix(vec![rs(owner), w(set), w(owner_token), w(self.pdas.vault(&set)), r(dregg_mint()), r(token_2022())], vec![ix::WITHDRAW_STAKE, seat])
    }

    pub fn expire_seat(&self, authority: Address, set: Address, seat: u8) -> Instruction {
        self.ix(vec![rs(authority), w(set)], vec![ix::EXPIRE_SEAT, seat])
    }

    pub fn deposit_stake(&self, owner: Address, set: Address, owner_token: Address, seat: u8, amount: u64) -> Instruction {
        let mut d = vec![ix::DEPOSIT_STAKE, seat];
        d.extend(amount.to_le_bytes());
        self.ix(vec![rs(owner), w(set), w(owner_token), w(self.pdas.vault(&set)), r(dregg_mint()), r(token_2022())], d)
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

    #[allow(clippy::too_many_arguments)]
    pub fn commit(
        &self,
        submitter: Address,
        req: Address,
        set: Address,
        statement: &[u8; pqtlsn_sol_wire::statement::STATEMENT_LEN],
        resp_commit: &[u8; 32],
        n_records: u32,
        pad: &[u8; 32],
        salt: &[u8; 32],
    ) -> Instruction {
        let mut d = vec![0u8; ix::COMMIT_LEN];
        let n = ix::commit(&mut d, statement, resp_commit, n_records, pad, salt).expect("buffer is COMMIT_LEN");
        d.truncate(n);
        let slot_hashes = Address::new_from_array(pqtlsn_sol_wire::slots::ID);
        self.ix(vec![rs(submitter), w(req), r(set), r(slot_hashes)], d)
    }

    /// Seat `seat` releases `share` with its Jorts signature over the request's stored commitment
    /// ([`pqtlsn_sol_wire::release::SeatRelease::digest`]); `payer` is anyone.
    pub fn release(&self, payer: Address, req: Address, set: Address, seat: u8, share: &[u8; 32], sig: &[u8; 868]) -> Instruction {
        let mut d = vec![0u8; ix::RELEASE_LEN];
        let n = ix::release(&mut d, seat, share, sig).expect("buffer is RELEASE_LEN");
        d.truncate(n);
        self.ix(vec![rs(payer), w(req), w(set)], d)
    }

    pub fn reconstruct(&self, payer: Address, req: Address, seats: u32) -> Instruction {
        let mut d = vec![0u8; 5];
        let n = ix::reconstruct(&mut d, seats).expect("5 bytes");
        d.truncate(n);
        self.ix(vec![rs(payer), w(req)], d)
    }

    pub fn stream(&self, payer: Address, req: Address, tx: &StreamTx) -> Instruction {
        let mut d = vec![0u8; 3 + 21 + 32 * tx.proof.len() + tx.ct.len()];
        let begin = tx.begin.as_ref().map(|(h, t)| (h, t));
        let n = ix::stream(&mut d, begin, &tx.proof, &tx.ct).expect("sized");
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

    /// With `epoch`, the signature is by the key seat `seat` held in that earlier epoch.
    pub fn slash_stage(&self, challenger: Address, set: Address, seat: u8, epoch: Option<u32>, digest: &[u8; 32], sig: &[u8; 868]) -> Instruction {
        let mut d = vec![ix::SLASH_STAGE, seat];
        d.extend(digest);
        d.extend(sig);
        let mut accounts = vec![ws(challenger), w(self.pdas.slash(&challenger, &set)), w(set), r(SYSTEM)];
        accounts.extend(epoch.map(|e| r(self.pdas.seat_key(&set, seat, e))));
        self.ix(accounts, d)
    }

    pub fn slash_finish(&self, challenger: Address, set: Address, challenger_token: Address, digest: &[u8; 32], sig: &[u8; 868]) -> Instruction {
        let mut d = vec![ix::SLASH_FINISH];
        d.extend(digest);
        d.extend(sig);
        self.ix(
            vec![
                ws(challenger),
                w(self.pdas.slash(&challenger, &set)),
                w(set),
                w(self.pdas.vault(&set)),
                w(challenger_token),
                r(dregg_mint()),
                r(token_2022()),
            ],
            d,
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
    if data.len() < pqtlsn_sol_program::tail::SHARES + seats::MAX * SHARE_LEN || data[rq::STATE] != rq::COMMITTED {
        return None;
    }
    let u32_at = |i: usize| u32::from_le_bytes(data[i..i + 4].try_into().unwrap());
    let released = u32_at(rq::RELEASED_SEATS) & ((1u32 << seats::MAX) - 1);
    let t = u32::from(data[rq::THRESHOLD]);
    let pad: [u8; 32] = data[rq::PAD..rq::PAD + 32].try_into().unwrap();
    let committed: [u8; 32] = data[rq::SATS_COMMIT..rq::SATS_COMMIT + 32].try_into().unwrap();
    let share = |k: usize| -> [u8; SHARE_LEN] { data[pqtlsn_sol_program::tail::SHARES + k * SHARE_LEN..][..SHARE_LEN].try_into().unwrap() };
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

/// Instruction data per stream transaction: a legacy transaction of 1,232 B less the 239 B the
/// payer's signature, the four keys (payer, request, program, compute-budget program), the
/// blockhash and the compute-budget instruction take (measured in LiteSVM).
pub const STREAM_DATA: usize = 993;

/// Instruction data per v1 stream transaction (SIMD-0385): 4,096 B less 216 B, which are the
/// payer's signature (64), the version byte (1), the header (3), the configuration mask (4) with a
/// compute-unit limit and a loaded-data limit (8), the blockhash (32), the two counts (2), three
/// keys (payer, request, program: 96), the instruction's header (4) and its two account indices.
/// A v1 transaction sets its budget in the header, so it carries no compute-budget instruction.
pub const STREAM_DATA_V1: usize = V1_MAX - 216;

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

/// One [`Ix::stream`] transaction's payload: the record it begins (header and tag), the
/// ciphertext, and the proof that checks the stream after it against the commitment.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StreamTx {
    pub begin: Option<([u8; 5], [u8; 16])>,
    pub proof: Vec<[u8; 32]>,
    pub ct: Vec<u8>,
}

/// The stream transactions that open `records` (whole protected records, in order) from record 0,
/// each with at most `max_data` bytes of instruction data: as many 64-byte chunks per transaction
/// as fit next to the proof the position after them needs.
pub fn stream_txs(records: &[Vec<u8>], max_data: usize) -> Vec<StreamTx> {
    stream_txs_from(records, max_data, (0, None))
}

/// [`stream_txs`] from where a stream stands (`pqtlsn_sol_program::open::OpenState::position`:
/// records completed, and the next chunk of the open record if one is open), whoever streamed so
/// far.
pub fn stream_txs_from(records: &[Vec<u8>], max_data: usize, from: (u32, Option<u32>)) -> Vec<StreamTx> {
    stream_groups(records, max_data, from, false).into_iter().flatten().collect()
}

/// Stream instructions grouped by transaction, from where the stream stands: each group is one
/// transaction of [`Ix::stream`] instructions, in order, over the same accounts, whose
/// instruction data together with 6 bytes per instruction after the first (its header and two
/// account indices) fits `max_data`. A transaction then carries the end of one record and the
/// beginning of the next, and several small records (tickets, `close_notify`) together, which a
/// v1 transaction ([`STREAM_DATA_V1`]) has room for. The program runs the instructions in turn,
/// each against the stream the one before left. A group holds at most 64 instructions (the v1
/// limit), which also bounds its compute: measured in LiteSVM, a stream instruction costs about
/// 14k CU and its ciphertext about 91 CU a byte at most, so 64 x 14k + 3,880 x 91 is about 1.25M,
/// under the 1.4M a transaction may use.
pub fn stream_tx_groups(records: &[Vec<u8>], max_data: usize, from: (u32, Option<u32>)) -> Vec<Vec<StreamTx>> {
    stream_groups(records, max_data, from, true)
}

/// Bytes of instruction data each instruction after the first in a transaction also costs.
const NEXT_IX: usize = 6;

fn stream_groups(records: &[Vec<u8>], max_data: usize, from: (u32, Option<u32>), pack: bool) -> Vec<Vec<StreamTx>> {
    use pqtlsn_sol_wire::records::{split, RecordStream, CHUNK};
    let h = pqtlsn_crypto::keccak::Keccak256;
    let recs: Vec<&[u8]> = records.iter().map(Vec::as_slice).collect();
    let proof_at = |i: u32, leaf: u32| {
        let mut p = Vec::new();
        RecordStream::proof(&h, &recs, i, leaf, |x| p.push(x)).expect("well-formed records");
        p
    };
    let mut out = Vec::new();
    let mut group: Vec<StreamTx> = Vec::new();
    let mut room = max_data;
    for (i, rec) in records.iter().enumerate().skip(from.0 as usize) {
        let (header, ct, tag) = split(rec).expect("a protected record");
        let chunks = ct.len().div_ceil(CHUNK);
        let resume = if i == from.0 as usize { from.1 } else { None };
        let mut c = resume.unwrap_or(0) as usize;
        let mut first = resume.is_none();
        while first || c < chunks {
            let fixed = 2 + if first { 21 } else { 0 } + 1;
            let most = chunks - c;
            // Alone in a transaction a record may begin with no ciphertext; joining a group, a
            // piece carries at least one chunk, or the group is sent and the piece starts the next.
            let least = if first && group.is_empty() { 0 } else { 1 };
            let mut taken = None;
            for k in (least..=most).rev() {
                let end = c + k;
                let proof = if end == chunks { proof_at(i as u32 + 1, 0) } else { proof_at(i as u32, 1 + end as u32) };
                let bytes = ct.len().min(end * CHUNK) - c * CHUNK;
                let size = fixed + 32 * proof.len() + bytes;
                if size <= room {
                    taken = Some((k, proof, bytes, size));
                    break;
                }
            }
            let Some((k, proof, bytes, size)) = taken else {
                assert!(!group.is_empty(), "one chunk and its proof fit a stream transaction");
                out.push(std::mem::take(&mut group));
                room = max_data;
                continue;
            };
            group.push(StreamTx { begin: first.then_some((header, tag)), proof, ct: ct[c * CHUNK..c * CHUNK + bytes].to_vec() });
            room = room.saturating_sub(size + NEXT_IX);
            if !pack || group.len() == usize::from(solana_message::v1::MAX_INSTRUCTIONS) {
                out.push(std::mem::take(&mut group));
                room = max_data;
            }
            c += k;
            first = false;
        }
    }
    if !group.is_empty() {
        out.push(group);
    }
    out
}
