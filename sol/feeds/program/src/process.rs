//! The instructions (`docs/FEEDS.md` §2). Layouts and the shared rules are in
//! `pqtlsn_feeds_read`.

use crate::chain::{self, SolKeccak, SolPda};
use pinocchio::sysvars::{rent::Rent, Sysvar};
use pinocchio::{
    cpi::{Seed, Signer},
    error::ProgramError,
    AccountView, Address, ProgramResult,
};
use pinocchio_system::instructions::{Allocate, Assign, CreateAccount, Transfer};
use pqtlsn_feeds_read::ix::{self, err};
use pqtlsn_feeds_read::layout::{latest as la, signed as sg, source_key as sk, sponsorship as sp, tally as ta, topic as tp};
use pqtlsn_feeds_read::{bounty, k, Pda, Terms, View, MAX_KEYS, MAX_SEATS, MAX_VALUE, QUERY_SIZE};
use pqtlsn_sol_extract::Query;
use pqtlsn_sol_token as dregg;
use pqtlsn_sol_wire::accept::Appraisal;
use pqtlsn_sol_wire::account::{request as rq, seat as st};
use pqtlsn_sol_wire::jorts;
use pqtlsn_wire::digest;

/// The sol-pqtlsn deployment whose seats and requests this program reads.
const BASE: Address = Address::new_from_array(pqtlsn_sol_wire::deployment::BASE_PROGRAM);

fn e(code: u32) -> ProgramError {
    ProgramError::Custom(code)
}
const BAD: ProgramError = ProgramError::Custom(err::BAD_DATA);

// ---------------------------------------------------------------------------------------------
// Bytes.

fn arr<const N: usize>(d: &[u8], at: usize) -> Result<[u8; N], ProgramError> {
    d.get(at..at + N).and_then(|s| s.try_into().ok()).ok_or(e(err::BAD_MAGIC))
}
fn rd_u64(d: &[u8], at: usize) -> Result<u64, ProgramError> {
    arr::<8>(d, at).map(u64::from_le_bytes)
}
fn rd_i64(d: &[u8], at: usize) -> Result<i64, ProgramError> {
    arr::<8>(d, at).map(i64::from_le_bytes)
}
fn rd_u32(d: &[u8], at: usize) -> Result<u32, ProgramError> {
    arr::<4>(d, at).map(u32::from_le_bytes)
}
fn wr(d: &mut [u8], at: usize, b: &[u8]) -> ProgramResult {
    d.get_mut(at..at + b.len()).ok_or(e(err::BAD_MAGIC))?.copy_from_slice(b);
    Ok(())
}
fn ix_u64(d: &[u8], at: usize) -> Result<u64, ProgramError> {
    d.get(at..at + 8).and_then(|s| s.try_into().ok()).map(u64::from_le_bytes).ok_or(BAD)
}

/// Add 1 to, or take 1 from, the `u32` counter at `at`.
fn count(d: &mut [u8], at: usize, up: bool) -> ProgramResult {
    let v = rd_u32(d, at)?;
    let v = if up { v.checked_add(1) } else { v.checked_sub(1) }.ok_or(e(err::BAD_MAGIC))?;
    wr(d, at, &v.to_le_bytes())
}

// ---------------------------------------------------------------------------------------------
// Accounts.

/// The account is this program's, of exactly `len` bytes (at least `len` with `at_least`), under
/// `magic`.
fn owned(a: &AccountView, id: &Address, magic: &[u8; 8], len: usize, at_least: bool) -> ProgramResult {
    if !a.owned_by(id) {
        return Err(e(err::NOT_OWNER));
    }
    let n = a.data_len();
    if (if at_least { n < len } else { n != len }) || a.try_borrow()?[..8] != *magic {
        return Err(e(err::BAD_MAGIC));
    }
    Ok(())
}

/// `a`'s address is the PDA of `seeds` with the bump it stores at offset 8.
fn at_pda(a: &AccountView, id: &Address, seeds: &[&[u8]]) -> ProgramResult {
    let bump = [a.try_borrow()?[8]];
    let mut s: [&[u8]; 5] = [&[]; 5];
    s[..seeds.len()].copy_from_slice(seeds);
    s[seeds.len()] = &bump;
    if SolPda.create_program_address(&s[..=seeds.len()], id.as_array()) != Some(*a.address().as_array()) {
        return Err(e(err::BAD_ADDRESS));
    }
    Ok(())
}

fn signer(a: &AccountView) -> ProgramResult {
    if a.is_signer() {
        Ok(())
    } else {
        Err(e(err::NOT_SIGNER))
    }
}

/// A live seat of the base program: what `PostSigned` reads a vouching seat's genesis from (a
/// closed seat has no account, and declares none).
fn check_seat(s: &AccountView) -> ProgramResult {
    if !s.owned_by(&BASE) || st::height_of(&s.try_borrow()?).is_none() {
        return Err(e(err::GENESIS));
    }
    Ok(())
}

/// Create the PDA `target` of `seeds || [bump]` (at most four seeds), owned by `owner`, with `len`
/// bytes; returns the bump. Refused where any account exists (a tombstone included).
fn create_pda(id: &Address, payer: &AccountView, target: &AccountView, seeds: &[&[u8]], len: usize, owner: &Address) -> Result<u8, ProgramError> {
    signer(payer)?;
    if seeds.len() > 4 {
        return Err(BAD);
    }
    let (addr, bump) = Address::find_program_address(seeds, id);
    if target.address() != &addr {
        return Err(e(err::BAD_ADDRESS));
    }
    if !target.owned_by(&pinocchio_system::ID) || target.data_len() != 0 {
        return Err(e(err::IN_USE));
    }
    let b = [bump];
    let mut s: [Seed; 5] = [Seed::from(&b), Seed::from(&b), Seed::from(&b), Seed::from(&b), Seed::from(&b)];
    for (i, x) in seeds.iter().enumerate() {
        s[i] = Seed::from(*x);
    }
    s[seeds.len()] = Seed::from(&b);
    let pda = [Signer::from(&s[..seeds.len() + 1])];
    if target.lamports() > 0 {
        // Anyone may send lamports to an address before it exists, and `CreateAccount` refuses an
        // address holding any: top it up, then allocate and assign it.
        let need = Rent::get()?.try_minimum_balance(len)?;
        let have = target.lamports();
        if have < need {
            Transfer { from: payer, to: target, lamports: need - have }.invoke()?;
        }
        Allocate { account: target, space: len as u64 }.invoke_signed(&pda)?;
        Assign { account: target, owner }.invoke_signed(&pda)?;
    } else {
        CreateAccount::with_minimum_balance(payer, target, len as u64, owner, None)?.invoke_signed(&pda)?;
    }
    Ok(bump)
}

/// Move all of `from`'s lamports to `to` and close `from`.
fn close_into(from: &mut AccountView, to: &mut AccountView) -> ProgramResult {
    let lamports = from.lamports();
    to.set_lamports(to.lamports().checked_add(lamports).ok_or(ProgramError::ArithmeticOverflow)?);
    from.set_lamports(0);
    from.close()
}

/// `n` distinct, nonzero 32-byte entries.
fn distinct(xs: &[u8]) -> bool {
    let n = xs.len() / 32;
    (0..n).all(|i| xs[32 * i..32 * i + 32] != [0; 32] && (0..i).all(|j| xs[32 * i..32 * i + 32] != xs[32 * j..32 * j + 32]))
}

// ---------------------------------------------------------------------------------------------
// Topics.

/// A Topic's terms, copied out of the account.
struct TopicCopy {
    name: [u8; 255],
    name_len: usize,
    template_digest: [u8; 32],
    query_index: u8,
    query: [u8; QUERY_SIZE],
    max_skew_s: u32,
}

impl TopicCopy {
    fn terms(&self) -> Terms<'_> {
        Terms {
            name: &self.name[..self.name_len],
            template_digest: self.template_digest,
            query_index: self.query_index,
            query: &self.query,
            max_skew_s: self.max_skew_s,
        }
    }
}

fn load_topic(id: &Address, topic: &AccountView) -> Result<TopicCopy, ProgramError> {
    owned(topic, id, &tp::MAGIC, tp::HEAD, true)?;
    let d = topic.try_borrow()?;
    let t = tp::terms(&d).ok_or(e(err::BAD_MAGIC))?;
    if tp::template(&d).map(<[u8]>::len) != Some(d.len() - tp::HEAD) {
        return Err(e(err::BAD_MAGIC));
    }
    let mut c = TopicCopy {
        name: [0; 255],
        name_len: t.name.len(),
        template_digest: t.template_digest,
        query_index: t.query_index,
        query: [0; QUERY_SIZE],
        max_skew_s: t.max_skew_s,
    };
    c.name[..t.name.len()].copy_from_slice(t.name);
    c.query.copy_from_slice(t.query);
    Ok(c)
}

fn create_topic(id: &Address, a: &mut [AccountView], d: &[u8]) -> ProgramResult {
    let [payer, topic, _system] = a else { return Err(ProgramError::NotEnoughAccountKeys) };
    let c = ix::CreateTopic::parse(d).ok_or(BAD)?;
    let t = c.terms;
    // 1-3: the name, the skew, the query's index.
    if t.name.is_empty()
        || !(pqtlsn_feeds_read::MIN_SKEW_S..=pqtlsn_feeds_read::MAX_SKEW_S).contains(&t.max_skew_s)
        || usize::from(t.query_index) >= rq::MAX_QUERIES
    {
        return Err(BAD);
    }
    // 4: a valid query (copied to an aligned buffer).
    let mut qbuf = [0u64; QUERY_SIZE.div_ceil(8)];
    // SAFETY: `qbuf` is at least `QUERY_SIZE` bytes, aligned for `Query`, which is plain old data.
    let query: &Query = unsafe {
        let q = core::slice::from_raw_parts_mut(qbuf.as_mut_ptr().cast::<u8>(), QUERY_SIZE);
        q.copy_from_slice(t.query);
        &*q.as_ptr().cast::<Query>()
    };
    if query.validate().is_err() {
        return Err(BAD);
    }
    // 5: the template's bytes, under its digest.
    if c.template.is_empty()
        || c.template.len() > pqtlsn_feeds_read::MAX_TEMPLATE
        || digest::template_digest(&SolKeccak, c.template) != t.template_digest
    {
        return Err(BAD);
    }
    // 6-7: at the PDA of its terms, and new.
    let topic_id = tp::id(&SolKeccak, BASE.as_array(), &t).ok_or(BAD)?;
    let bump = create_pda(id, payer, topic, &[tp::SEED, &topic_id], tp::HEAD + c.template.len(), id)?;
    let mut x = topic.try_borrow_mut()?;
    x[..8].copy_from_slice(&tp::MAGIC);
    x[tp::BUMP] = bump;
    x[tp::NAME_LEN] = t.name.len() as u8;
    x[tp::QUERY_INDEX] = t.query_index;
    wr(&mut x, tp::MAX_SKEW, &t.max_skew_s.to_le_bytes())?;
    wr(&mut x, tp::QUERY_LEN, &(QUERY_SIZE as u16).to_le_bytes())?;
    wr(&mut x, tp::TEMPLATE_LEN, &(c.template.len() as u16).to_le_bytes())?;
    wr(&mut x, tp::BASE_PROGRAM, BASE.as_ref())?;
    wr(&mut x, tp::TEMPLATE_DIGEST, &t.template_digest)?;
    wr(&mut x, tp::TOPIC_ID, &topic_id)?;
    wr(&mut x, tp::PAYER, payer.address().as_ref())?;
    wr(&mut x, tp::NAME, t.name)?;
    wr(&mut x, tp::QUERY, t.query)?;
    wr(&mut x, tp::HEAD, c.template)
}

fn close_topic(id: &Address, a: &mut [AccountView], d: &[u8]) -> ProgramResult {
    let [closer, payer, topic] = a else { return Err(ProgramError::NotEnoughAccountKeys) };
    signer(closer)?;
    if !d.is_empty() {
        return Err(BAD);
    }
    owned(topic, id, &tp::MAGIC, tp::HEAD, true)?;
    {
        let t = topic.try_borrow()?;
        if rd_u32(&t, tp::LATEST_COUNT)? != 0 || rd_u32(&t, tp::REF_COUNT)? != 0 {
            return Err(e(err::IN_USE));
        }
        if t[tp::PAYER..tp::PAYER + 32] != *payer.address().as_array() {
            return Err(e(err::BAD_ADDRESS));
        }
    }
    close_into(topic, payer)
}

// ---------------------------------------------------------------------------------------------
// Record.

/// What a reading leaves for the Latest, copied out of the request.
struct Got {
    seat: [u8; 32],
    submitter: [u8; 32],
    appraisal: Option<Appraisal>,
    kind: u8,
    len: usize,
    value: [u8; MAX_VALUE],
    date: u64,
    spki: [u8; 32],
    commit_slot: u64,
    requester: [u8; 32],
}

/// The reading rule over the account `request` for the topic's terms, an attested seat by the
/// appraisal `Commit` copied into it.
fn read(t: &TopicCopy, request: &AccountView, now: i64) -> Result<Got, ProgramError> {
    let ro = request.owner();
    let rd = request.try_borrow()?;
    if !rq::is_request(&rd) {
        return Err(e(err::not_reading(1)));
    }
    let r = pqtlsn_feeds_read::reading(
        &SolKeccak,
        BASE.as_array(),
        &pqtlsn_sol_wire::deployment::ATTEST_ROOT,
        &t.terms(),
        View { address: request.address().as_array(), owner: ro.as_array(), data: &rd },
        now,
    )
    .map_err(|n| e(err::not_reading(n)))?;
    let len = r.value.len().min(MAX_VALUE);
    let mut value = [0u8; MAX_VALUE];
    value[..len].copy_from_slice(&r.value[..len]);
    Ok(Got {
        seat: r.seat,
        submitter: r.submitter,
        appraisal: r.appraisal,
        kind: r.kind,
        len,
        value,
        date: r.date,
        spki: r.spki,
        commit_slot: r.commit_slot,
        requester: r.requester,
    })
}

/// The key history: the entry of `spki` continues its run, or starts a new one after
/// `RUN_GAP_S`, or is inserted, replacing the least recently seen of four. Times are the chain's.
fn note_key(l: &mut [u8], spki: &[u8; 32], now: i64) -> ProgramResult {
    let n = usize::from(l[la::N_KEYS]).min(MAX_KEYS);
    let entry = |j: usize| la::KEYS + j * la::KEY_LEN;
    let found = (0..n).find(|&j| l[entry(j)..entry(j) + 32] == *spki);
    let j = match found {
        Some(j) => {
            let at = entry(j);
            let last = rd_i64(l, at + la::KEY_LAST)?;
            if i128::from(now) - i128::from(last) <= i128::from(pqtlsn_feeds_read::RUN_GAP_S) {
                wr(l, at + la::KEY_LAST, &now.to_le_bytes())?;
                let c = rd_u32(l, at + la::KEY_COUNT)?.saturating_add(1);
                return wr(l, at + la::KEY_COUNT, &c.to_le_bytes());
            }
            j
        }
        None if n < MAX_KEYS => {
            l[la::N_KEYS] = (n + 1) as u8;
            n
        }
        None => {
            let mut oldest = 0;
            for j in 1..n {
                if rd_i64(l, entry(j) + la::KEY_LAST)? < rd_i64(l, entry(oldest) + la::KEY_LAST)? {
                    oldest = j;
                }
            }
            oldest
        }
    };
    let at = entry(j);
    wr(l, at, spki)?;
    wr(l, at + la::KEY_FIRST, &now.to_le_bytes())?;
    wr(l, at + la::KEY_LAST, &now.to_le_bytes())?;
    wr(l, at + la::KEY_COUNT, &1u32.to_le_bytes())
}

fn record(id: &Address, a: &mut [AccountView], d: &[u8]) -> ProgramResult {
    if !d.is_empty() || a.len() < 8 || !(a.len() - 8).is_multiple_of(2) || (a.len() - 8) / 2 > MAX_SEATS {
        return Err(if d.is_empty() { ProgramError::NotEnoughAccountKeys } else { BAD });
    }
    let (fixed, pairs) = a.split_at_mut(8);
    let [payer, topic, latest, request, keeper_token, mint, token, _system] = fixed else { return Err(ProgramError::NotEnoughAccountKeys) };
    let t = load_topic(id, topic)?;
    let (_, now) = chain::clock()?;
    let got = read(&t, request, now)?;
    let topic_addr = *topic.address().as_array();
    let seat_addr = got.seat;
    let update;
    if latest.owned_by(&pinocchio_system::ID) && latest.data_len() == 0 {
        let bump = create_pda(id, payer, latest, &[la::SEED, &topic_addr, &seat_addr], la::LEN, id)?;
        let mut l = latest.try_borrow_mut()?;
        l[..8].copy_from_slice(&la::MAGIC);
        l[la::BUMP] = bump;
        wr(&mut l, la::TOPIC, &topic_addr)?;
        wr(&mut l, la::SEAT, &seat_addr)?;
        wr(&mut l, la::PAYER, payer.address().as_ref())?;
        count(&mut topic.try_borrow_mut()?, tp::LATEST_COUNT, true)?;
        update = true;
    } else {
        owned(latest, id, &la::MAGIC, la::LEN, false)?;
        at_pda(latest, id, &[la::SEED, &topic_addr, &seat_addr])?;
        let l = latest.try_borrow()?;
        let recorded = rd_u64(&l, la::DATE)?;
        // A newer reading replaces the Latest. The reading the Latest already holds (the same
        // request) may be recorded again to claim its bounty: whoever recorded it first, with or
        // without sponsorships, cannot take that from its requester (review F1).
        let same = got.date == recorded && l[la::REQUEST..la::REQUEST + 32] == *request.address().as_array();
        if got.date < recorded || (got.date == recorded && !same) || (same && pairs.is_empty()) {
            return Err(e(err::NOT_NEWER));
        }
        update = !same;
    }
    if update {
        let mut l = latest.try_borrow_mut()?;
        note_key(&mut l, &got.spki, now)?;
        l[la::KIND] = got.kind;
        l[la::VALUE_LEN] = got.len as u8;
        let c = rd_u32(&l, la::COUNT)?.saturating_add(1);
        wr(&mut l, la::COUNT, &c.to_le_bytes())?;
        wr(&mut l, la::SUBMITTER, &got.submitter)?;
        wr(&mut l, la::APPRAISAL, &Appraisal::keep(got.appraisal.as_ref()))?;
        wr(&mut l, la::DATE, &got.date.to_le_bytes())?;
        wr(&mut l, la::RECORD_UNIX, &now.to_le_bytes())?;
        wr(&mut l, la::COMMIT_SLOT, &got.commit_slot.to_le_bytes())?;
        wr(&mut l, la::SPKI, &got.spki)?;
        wr(&mut l, la::REQUEST, request.address().as_ref())?;
        wr(&mut l, la::KEEPER, &got.requester)?;
        wr(&mut l, la::VALUE, &got.value)?;
    }
    if pairs.is_empty() {
        return Ok(());
    }
    // The bounty goes to the request's requester, whoever sends the transaction.
    dregg::token_account(keeper_token, Some(&got.requester))?;
    let dec = dregg::dregg_decimals(mint)?;
    let mut seen = [[0u8; 32]; MAX_SEATS];
    for (j, pair) in pairs.chunks_exact_mut(2).enumerate() {
        let [sponsorship, vault] = pair else { return Err(ProgramError::NotEnoughAccountKeys) };
        let sp_addr = *sponsorship.address().as_array();
        if seen[..j].contains(&sp_addr) {
            return Err(BAD);
        }
        seen[j] = sp_addr;
        pay_bounty(id, sponsorship, vault, keeper_token, mint, token, dec, &topic_addr, &got, now, t.max_skew_s)?;
    }
    Ok(())
}

/// Apply pending terms whose notice has run, at the time they were due.
fn apply_matured(s: &mut [u8], now: i64) -> ProgramResult {
    let at = rd_i64(s, sp::PENDING_TERMS_AT)?;
    if at == 0 || now < at {
        return Ok(());
    }
    set_terms_at(s, rd_u64(s, sp::PENDING_RATE)?, rd_u64(s, sp::PENDING_CAP)?, at)
}

/// New terms at `t`: each slot's accrual up to `t` is kept as an amount, at the old terms; any
/// pending terms are cleared.
fn set_terms_at(s: &mut [u8], rate: u64, cap: u64, t: i64) -> ProgramResult {
    let (old_rate, old_cap) = (rd_u64(s, sp::RATE)?, rd_u64(s, sp::CAP)?);
    for i in 0..sp::n_slots(s) {
        let at = sp::slot_at(i);
        let slot = bounty::Slot { last_paid: rd_i64(s, at + sp::S_LAST_PAID)?, banked: rd_u64(s, at + sp::S_BANKED)? };
        let n = bounty::settle_terms(slot, old_rate, old_cap, t);
        wr(s, at + sp::S_LAST_PAID, &n.last_paid.to_le_bytes())?;
        wr(s, at + sp::S_BANKED, &n.banked.to_le_bytes())?;
    }
    wr(s, sp::RATE, &rate.to_le_bytes())?;
    wr(s, sp::CAP, &cap.to_le_bytes())?;
    wr(s, sp::PENDING_RATE, &[0; 8])?;
    wr(s, sp::PENDING_CAP, &[0; 8])?;
    wr(s, sp::PENDING_TERMS_AT, &[0; 8])
}

/// A sponsorship's signer seeds: `(topic, funder, id, bump)`.
type SponsorSeeds = ([u8; 32], [u8; 32], [u8; 8], u8);

/// A sponsorship account of this program and its vault; returns its seeds.
fn load_sponsorship(id: &Address, s: &AccountView, vault: &AccountView) -> Result<SponsorSeeds, ProgramError> {
    owned(s, id, &sp::MAGIC, sp::SLOTS, true)?;
    let d = s.try_borrow()?;
    let (topic, funder, sid): ([u8; 32], [u8; 32], [u8; 8]) = (arr(&d, sp::TOPIC)?, arr(&d, sp::FUNDER)?, arr(&d, sp::ID)?);
    if SolPda.create_program_address(&[sp::VAULT_SEED, s.address().as_ref(), &[d[sp::VAULT_BUMP]]], id.as_array())
        != Some(*vault.address().as_array())
    {
        return Err(e(err::BAD_ADDRESS));
    }
    Ok((topic, funder, sid, d[sp::BUMP]))
}

#[allow(clippy::too_many_arguments)]
fn pay_bounty(
    id: &Address,
    sponsorship: &mut AccountView,
    vault: &AccountView,
    keeper_token: &AccountView,
    mint: &AccountView,
    token: &AccountView,
    dec: u8,
    topic: &[u8; 32],
    got: &Got,
    now: i64,
    max_skew_s: u32,
) -> ProgramResult {
    let date = got.date;
    let (s_topic, funder, sid, bump) = load_sponsorship(id, sponsorship, vault)?;
    if s_topic != *topic {
        return Err(e(err::BAD_ADDRESS));
    }
    let balance = dregg::token_account(vault, Some(sponsorship.address().as_array()))?;
    let paid = {
        let mut s = sponsorship.try_borrow_mut()?;
        // A reading the lists refuse is a wrong account: the Record fails. What they accept it as
        // is the machine that may hold one slot: a listed seat's address, an attested seat's
        // machine (its PPID hash).
        let machine =
            sp::kept(&s).ok_or(e(err::BAD_MAGIC))?.answer(&got.seat, &got.submitter, got.appraisal.as_ref()).map_err(|r| e(err::refusal(r)))?;
        // The slot this machine holds, or the ripest it may take over; none (every slot held by
        // another machine with a reading at least as new) pays nothing here: a lost race, not a
        // refusal.
        let Some(i) = sp::choose(&s, &got.seat, &machine, date, now) else { return Ok(()) };
        let at = sp::slot_at(i);
        wr(&mut s, at + sp::S_MACHINE, &machine)?;
        wr(&mut s, at + sp::S_SEAT, &got.seat)?;
        wr(&mut s, at + sp::S_PAID_DATE, &date.to_le_bytes())?;
        apply_matured(&mut s, now)?;
        let slot = bounty::Slot { last_paid: rd_i64(&s, at + sp::S_LAST_PAID)?, banked: rd_u64(&s, at + sp::S_BANKED)? };
        let (n, paid) = bounty::refresh(slot, rd_u64(&s, sp::RATE)?, rd_u64(&s, sp::CAP)?, now, date, max_skew_s, balance);
        wr(&mut s, at + sp::S_LAST_PAID, &n.last_paid.to_le_bytes())?;
        wr(&mut s, at + sp::S_BANKED, &n.banked.to_le_bytes())?;
        paid
    };
    let b = [bump];
    let seeds = [Seed::from(sp::SEED), Seed::from(topic), Seed::from(&funder), Seed::from(&sid), Seed::from(&b)];
    dregg::transfer(token, vault, mint, keeper_token, sponsorship, paid, dec, &[Signer::from(&seeds)])
}

fn close_latest(id: &Address, a: &mut [AccountView], d: &[u8]) -> ProgramResult {
    let [closer, payer, latest, topic] = a else { return Err(ProgramError::NotEnoughAccountKeys) };
    signer(closer)?;
    if !d.is_empty() {
        return Err(BAD);
    }
    owned(latest, id, &la::MAGIC, la::LEN, false)?;
    owned(topic, id, &tp::MAGIC, tp::HEAD, true)?;
    let (_, now) = chain::clock()?;
    {
        let l = latest.try_borrow()?;
        // Its payer closes it at any time (a TD seat is a new address at every boot: a dead seat's
        // Latest is its payer's to reclaim); anyone else after the retention.
        let by_payer = payer.is_signer() && closer.address() == payer.address();
        if !by_payer && i128::from(now) - i128::from(rd_i64(&l, la::RECORD_UNIX)?) < i128::from(pqtlsn_feeds_read::RETENTION_S) {
            return Err(e(err::TOO_EARLY));
        }
        if l[la::PAYER..la::PAYER + 32] != *payer.address().as_array() || l[la::TOPIC..la::TOPIC + 32] != *topic.address().as_array() {
            return Err(e(err::BAD_ADDRESS));
        }
    }
    count(&mut topic.try_borrow_mut()?, tp::LATEST_COUNT, false)?;
    close_into(latest, payer)
}

// ---------------------------------------------------------------------------------------------
// Sponsorships.

fn sponsor(id: &Address, a: &mut [AccountView], d: &[u8]) -> ProgramResult {
    let [funder, sponsorship, vault, topic, funder_token, mint, token, _system] = a else { return Err(ProgramError::NotEnoughAccountKeys) };
    signer(funder)?;
    owned(topic, id, &tp::MAGIC, tp::HEAD, true)?;
    let c = ix::Sponsor::parse(d).ok_or(BAD)?;
    let l = c.accept;
    if !distinct(l.seats) || !c.slots_ok() {
        return Err(BAD);
    }
    let n = usize::from(c.n_slots);
    let (_, now) = chain::clock()?;
    let dec = dregg::dregg_decimals(mint)?;
    let topic_addr = *topic.address().as_array();
    let sid = c.id.to_le_bytes();
    let bump = create_pda(id, funder, sponsorship, &[sp::SEED, &topic_addr, funder.address().as_ref(), &sid], sp::len(n, l.encoded_len()), id)?;
    let vault_bump = create_pda(id, funder, vault, &[sp::VAULT_SEED, sponsorship.address().as_ref()], dregg::TOKEN_ACCOUNT_LEN, &dregg::TOKEN_2022)?;
    dregg::init_token_account(token, vault, mint, sponsorship.address())?;
    {
        let mut s = sponsorship.try_borrow_mut()?;
        s[..8].copy_from_slice(&sp::MAGIC);
        s[sp::BUMP] = bump;
        s[sp::VAULT_BUMP] = vault_bump;
        s[sp::N_SLOTS] = c.n_slots;
        s[sp::N_PINNED] = c.pins.count_ones() as u8;
        wr(&mut s, sp::TOPIC, &topic_addr)?;
        wr(&mut s, sp::FUNDER, funder.address().as_ref())?;
        wr(&mut s, sp::ID, &sid)?;
        wr(&mut s, sp::RATE, &c.rate.to_le_bytes())?;
        wr(&mut s, sp::CAP, &c.cap.to_le_bytes())?;
        wr(&mut s, sp::CREATED_UNIX, &now.to_le_bytes())?;
        l.write(&mut s[sp::slot_at(n)..]).ok_or(BAD)?;
        // The pinned slots first, each to its listed seat, in the lists' order.
        let pinned = l.seats.chunks_exact(32).enumerate().filter(|(i, _)| c.pins >> i & 1 == 1).map(|(_, x)| x);
        for (i, seat) in pinned.enumerate() {
            wr(&mut s, sp::slot_at(i) + sp::S_MACHINE, seat)?;
            wr(&mut s, sp::slot_at(i) + sp::S_SEAT, seat)?;
        }
        for i in 0..n {
            wr(&mut s, sp::slot_at(i) + sp::S_LAST_PAID, &now.to_le_bytes())?;
        }
    }
    count(&mut topic.try_borrow_mut()?, tp::REF_COUNT, true)?;
    dregg::transfer(token, funder_token, mint, vault, funder, c.amount, dec, &[])
}

fn top_up(id: &Address, a: &mut [AccountView], d: &[u8]) -> ProgramResult {
    let [from, sponsorship, vault, from_token, mint, token] = a else { return Err(ProgramError::NotEnoughAccountKeys) };
    signer(from)?;
    load_sponsorship(id, sponsorship, vault)?;
    let amount = ix_u64(d, 0)?;
    if d.len() != 8 {
        return Err(BAD);
    }
    let dec = dregg::dregg_decimals(mint)?;
    dregg::transfer(token, from_token, mint, vault, from, amount, dec, &[])
}

/// The funder signs; returns nothing else.
fn funder_signs(id: &Address, funder: &AccountView, s: &AccountView) -> ProgramResult {
    signer(funder)?;
    owned(s, id, &sp::MAGIC, sp::SLOTS, true)?;
    if s.try_borrow()?[sp::FUNDER..sp::FUNDER + 32] != *funder.address().as_array() {
        return Err(e(err::NOT_SIGNER));
    }
    Ok(())
}

fn set_terms(id: &Address, a: &mut [AccountView], d: &[u8]) -> ProgramResult {
    let [funder, sponsorship] = a else { return Err(ProgramError::NotEnoughAccountKeys) };
    funder_signs(id, funder, sponsorship)?;
    let (rate, cap) = (ix_u64(d, 0)?, ix_u64(d, 8)?);
    if d.len() != 16 || rate == 0 || cap == 0 {
        return Err(BAD);
    }
    let (_, now) = chain::clock()?;
    let mut s = sponsorship.try_borrow_mut()?;
    apply_matured(&mut s, now)?;
    if rate >= rd_u64(&s, sp::RATE)? && cap >= rd_u64(&s, sp::CAP)? {
        // A raise applies at once.
        set_terms_at(&mut s, rate, cap, now)
    } else {
        // A cut waits for its notice.
        wr(&mut s, sp::PENDING_RATE, &rate.to_le_bytes())?;
        wr(&mut s, sp::PENDING_CAP, &cap.to_le_bytes())?;
        wr(&mut s, sp::PENDING_TERMS_AT, &(now + pqtlsn_feeds_read::NOTICE_S).to_le_bytes())
    }
}

fn request_withdraw(id: &Address, a: &mut [AccountView], d: &[u8]) -> ProgramResult {
    let [funder, sponsorship] = a else { return Err(ProgramError::NotEnoughAccountKeys) };
    funder_signs(id, funder, sponsorship)?;
    let amount = ix_u64(d, 0)?;
    if d.len() != 8 {
        return Err(BAD);
    }
    let (_, now) = chain::clock()?;
    let mut s = sponsorship.try_borrow_mut()?;
    wr(&mut s, sp::PENDING_WITHDRAW, &amount.to_le_bytes())?;
    wr(&mut s, sp::PENDING_WITHDRAW_AT, &(now + pqtlsn_feeds_read::NOTICE_S).to_le_bytes())
}

fn withdraw(id: &Address, a: &mut [AccountView], d: &[u8]) -> ProgramResult {
    let [funder, sponsorship, vault, funder_token, mint, token] = a else { return Err(ProgramError::NotEnoughAccountKeys) };
    funder_signs(id, funder, sponsorship)?;
    if !d.is_empty() {
        return Err(BAD);
    }
    let (topic, f, sid, bump) = load_sponsorship(id, sponsorship, vault)?;
    let (_, now) = chain::clock()?;
    let amount = {
        let mut s = sponsorship.try_borrow_mut()?;
        let at = rd_i64(&s, sp::PENDING_WITHDRAW_AT)?;
        if at == 0 || now < at {
            return Err(e(err::TOO_EARLY));
        }
        let amount = rd_u64(&s, sp::PENDING_WITHDRAW)?;
        // A notice of everything is a notice of closing: it stands until `CloseSponsorship` (or a
        // new request replaces it), so what arrives after it is the funder's without another.
        if amount != u64::MAX {
            wr(&mut s, sp::PENDING_WITHDRAW, &[0; 8])?;
            wr(&mut s, sp::PENDING_WITHDRAW_AT, &[0; 8])?;
        }
        amount
    };
    let balance = dregg::token_account(vault, Some(sponsorship.address().as_array()))?;
    let dec = dregg::dregg_decimals(mint)?;
    let b = [bump];
    let seeds = [Seed::from(sp::SEED), Seed::from(&topic), Seed::from(&f), Seed::from(&sid), Seed::from(&b)];
    dregg::transfer(token, vault, mint, funder_token, sponsorship, amount.min(balance), dec, &[Signer::from(&seeds)])
}

/// Anyone closes a sponsorship whose vault is empty, or whose funder's notice of everything
/// (`RequestWithdraw` of `u64::MAX`) has run: whatever the vault holds then (a top-up sent after
/// the notice included) goes to the funder's DREGG account, as the base program's, the escrow's and
/// the lockfile's closes pay out what is there, so nobody's top-up keeps it open (review F3). With
/// a balance and no such notice it is `IN_USE` (`TOO_EARLY` while the notice runs): the funder's
/// units leave only after a notice keepers can see.
fn close_sponsorship(id: &Address, a: &mut [AccountView], d: &[u8]) -> ProgramResult {
    let [closer, funder, sponsorship, vault, funder_token, mint, token, topic] = a else { return Err(ProgramError::NotEnoughAccountKeys) };
    signer(closer)?;
    if !d.is_empty() {
        return Err(BAD);
    }
    let (s_topic, f, sid, bump) = load_sponsorship(id, sponsorship, vault)?;
    if f != *funder.address().as_array() || s_topic != *topic.address().as_array() {
        return Err(e(err::BAD_ADDRESS));
    }
    owned(topic, id, &tp::MAGIC, tp::HEAD, true)?;
    let b = [bump];
    let seeds = [Seed::from(sp::SEED), Seed::from(&s_topic), Seed::from(&f), Seed::from(&sid), Seed::from(&b)];
    let balance = dregg::token_account(vault, Some(sponsorship.address().as_array()))?;
    if balance != 0 {
        {
            let s = sponsorship.try_borrow()?;
            if rd_u64(&s, sp::PENDING_WITHDRAW)? != u64::MAX || rd_i64(&s, sp::PENDING_WITHDRAW_AT)? == 0 {
                return Err(e(err::IN_USE));
            }
            if chain::clock()?.1 < rd_i64(&s, sp::PENDING_WITHDRAW_AT)? {
                return Err(e(err::TOO_EARLY));
            }
        }
        dregg::token_account(funder_token, Some(&f))?;
        let dec = dregg::dregg_decimals(mint)?;
        dregg::transfer(token, vault, mint, funder_token, sponsorship, balance, dec, &[Signer::from(&seeds)])?;
    }
    dregg::close_token_account(token, vault, funder, sponsorship, &[Signer::from(&seeds)])?;
    count(&mut topic.try_borrow_mut()?, tp::REF_COUNT, false)?;
    close_into(sponsorship, funder)
}

// ---------------------------------------------------------------------------------------------
// Tallies.

fn create_tally(id: &Address, a: &mut [AccountView], d: &[u8]) -> ProgramResult {
    let [creator, tally, topic, _system] = a else { return Err(ProgramError::NotEnoughAccountKeys) };
    signer(creator)?;
    owned(topic, id, &tp::MAGIC, tp::HEAD, true)?;
    let c = ix::TallyTerms::parse(d).ok_or(BAD)?;
    let l = c.accept;
    let nk = c.keys.len() / 32;
    let (slot, _) = chain::clock()?;
    let keys_ok = match c.name_only {
        0 => (1..=MAX_KEYS).contains(&nk) && distinct(c.keys),
        1 => nk == 0,
        _ => false,
    };
    if !distinct(l.seats)
        || !c.counts()
        || c.window_slots < pqtlsn_feeds_read::MIN_WINDOW_SLOTS
        || c.expiry_slot <= slot.saturating_add(c.window_slots)
        || !keys_ok
    {
        return Err(BAD);
    }
    let topic_addr = *topic.address().as_array();
    let terms_digest = ta::terms_digest(&SolKeccak, creator.address().as_array(), &topic_addr, d);
    // A live Tally at the address refuses (`create_pda` takes only an empty system account). A
    // closed one is never made again there: its address is the digest of terms whose expiry had
    // passed when it was closed, which the expiry check above refuses.
    let bump = create_pda(id, creator, tally, &[ta::SEED, &terms_digest], ta::LISTS + l.encoded_len(), id)?;
    {
        let mut x = tally.try_borrow_mut()?;
        x[..8].copy_from_slice(&ta::MAGIC);
        x[ta::BUMP] = bump;
        x[ta::STATE] = ta::OPEN;
        x[ta::SLOTS] = c.slots;
        x[ta::K] = c.k;
        x[ta::Q] = c.q;
        wr(&mut x, ta::TOPIC, &topic_addr)?;
        wr(&mut x, ta::CREATOR, creator.address().as_ref())?;
        wr(&mut x, ta::TERMS_DIGEST, &terms_digest)?;
        wr(&mut x, ta::NOT_BEFORE, &c.not_before.to_le_bytes())?;
        wr(&mut x, ta::WINDOW_SLOTS, &c.window_slots.to_le_bytes())?;
        wr(&mut x, ta::EXPIRY_SLOT, &c.expiry_slot.to_le_bytes())?;
        wr(&mut x, ta::RETAIN_SLOTS, &c.retain_slots.to_le_bytes())?;
        x[ta::NAME_ONLY] = c.name_only;
        x[ta::N_KEYS] = nk as u8;
        wr(&mut x, ta::KEYS, c.keys)?;
        l.write(&mut x[ta::LISTS..]).ok_or(BAD)?;
    }
    count(&mut topic.try_borrow_mut()?, tp::REF_COUNT, true)
}

fn attest(id: &Address, a: &mut [AccountView], d: &[u8]) -> ProgramResult {
    let [payer, tally, topic, request] = a else { return Err(ProgramError::NotEnoughAccountKeys) };
    signer(payer)?;
    if !d.is_empty() {
        return Err(BAD);
    }
    owned(tally, id, &ta::MAGIC, ta::LISTS, true)?;
    // 1: its topic.
    if tally.try_borrow()?[ta::TOPIC..ta::TOPIC + 32] != *topic.address().as_array() {
        return Err(e(err::BAD_ADDRESS));
    }
    let t = load_topic(id, topic)?;
    let (slot, now) = chain::clock()?;
    // 2: a reading.
    let got = read(&t, request, now)?;
    let seat_addr = got.seat;
    let mut x = tally.try_borrow_mut()?;
    // 3: not before.
    if i128::from(got.date) < i128::from(rd_i64(&x, ta::NOT_BEFORE)?) {
        return Err(e(err::TOO_EARLY));
    }
    // 4: a pinned key.
    if x[ta::NAME_ONLY] == 0 {
        let nk = usize::from(x[ta::N_KEYS]).min(MAX_KEYS);
        if !(0..nk).any(|j| x[ta::KEYS + 32 * j..ta::KEYS + 32 * j + 32] == got.spki) {
            return Err(e(err::NOT_PINNED));
        }
    }
    // 5: a seat and a prover the tally accepts, the seat not counted yet (by its address), and room
    // for one more.
    // Each machine once: what the lists accept the seat as (a listed seat's address, an attested
    // seat's machine, which every seat identity of one TDX host shares).
    let machine =
        ta::kept(&x).ok_or(e(err::BAD_MAGIC))?.answer(&seat_addr, &got.submitter, got.appraisal.as_ref()).map_err(|r| e(err::refusal(r)))?;
    if pqtlsn_sol_wire::accept::listed(ta::counted(&x), &machine) {
        return Err(e(err::NOT_NEWER));
    }
    let i = usize::from(x[ta::N_COUNTED]);
    if i >= usize::from(x[ta::SLOTS]).min(MAX_SEATS) {
        return Err(e(err::FULL));
    }
    let bit = 1u8 << i;
    // 6-7: open, and in time.
    let state = x[ta::STATE];
    if !matches!(state, ta::OPEN | ta::PROPOSED | ta::CONTESTED) || slot > rd_u64(&x, ta::EXPIRY_SLOT)? {
        return Err(e(err::WRONG_STATE));
    }
    let nv = usize::from(x[ta::N_VALUES]);
    let value = &got.value[..got.len];
    let v_at = |v: usize| ta::VALUES + v * ta::VALUE_LEN;
    let v = match (0..nv).find(|&v| {
        let at = v_at(v);
        x[at + ta::V_KIND] == got.kind && usize::from(x[at + ta::V_LEN]) == got.len && x[at + ta::V_VALUE..at + ta::V_VALUE + got.len] == *value
    }) {
        Some(v) => v,
        None => {
            if nv >= MAX_SEATS {
                return Err(e(err::WRONG_STATE));
            }
            let at = v_at(nv);
            x[at + ta::V_KIND] = got.kind;
            x[at + ta::V_LEN] = got.len as u8;
            wr(&mut x, at + ta::V_EARLIEST, &got.date.to_le_bytes())?;
            wr(&mut x, at + ta::V_FIRST_REQUEST, request.address().as_ref())?;
            wr(&mut x, at + ta::V_VALUE, value)?;
            x[ta::N_VALUES] = (nv + 1) as u8;
            nv
        }
    };
    let at = v_at(v);
    x[at + ta::V_SEATS] |= bit;
    wr(&mut x, ta::COUNTED + 32 * i, &machine)?;
    x[ta::N_COUNTED] = (i + 1) as u8;
    let earliest = rd_u64(&x, at + ta::V_EARLIEST)?.min(got.date);
    wr(&mut x, at + ta::V_EARLIEST, &earliest.to_le_bytes())?;
    wr(&mut x, ta::LAST_ATTEST_SLOT, &slot.to_le_bytes())?;
    let c = x[at + ta::V_SEATS].count_ones() as u8;
    if c >= x[ta::Q] {
        x[ta::STATE] = ta::FINAL;
        x[ta::FINAL_INDEX] = v as u8;
    } else if x[ta::N_VALUES] >= 2 {
        x[ta::STATE] = ta::CONTESTED;
    } else if state == ta::OPEN && c >= x[ta::K] {
        x[ta::STATE] = ta::PROPOSED;
        wr(&mut x, ta::PROPOSED_SLOT, &slot.to_le_bytes())?;
    }
    Ok(())
}

fn finalize_tally(id: &Address, a: &mut [AccountView], d: &[u8]) -> ProgramResult {
    let [payer, tally] = a else { return Err(ProgramError::NotEnoughAccountKeys) };
    signer(payer)?;
    if !d.is_empty() {
        return Err(BAD);
    }
    owned(tally, id, &ta::MAGIC, ta::LISTS, true)?;
    let (slot, _) = chain::clock()?;
    let mut x = tally.try_borrow_mut()?;
    let state = x[ta::STATE];
    let quiet_since = rd_u64(&x, ta::PROPOSED_SLOT)?.max(rd_u64(&x, ta::LAST_ATTEST_SLOT)?);
    if state == ta::PROPOSED && x[ta::N_VALUES] == 1 && slot > quiet_since.saturating_add(rd_u64(&x, ta::WINDOW_SLOTS)?) {
        x[ta::STATE] = ta::FINAL;
        x[ta::FINAL_INDEX] = 0;
        Ok(())
    } else if !matches!(state, ta::FINAL | ta::VOID) && slot > rd_u64(&x, ta::EXPIRY_SLOT)? {
        x[ta::STATE] = ta::VOID;
        Ok(())
    } else {
        Err(e(err::TOO_EARLY))
    }
}

fn close_tally(id: &Address, a: &mut [AccountView], d: &[u8]) -> ProgramResult {
    let [closer, creator, tally, topic] = a else { return Err(ProgramError::NotEnoughAccountKeys) };
    signer(closer)?;
    if !d.is_empty() {
        return Err(BAD);
    }
    owned(tally, id, &ta::MAGIC, ta::LISTS, true)?;
    owned(topic, id, &tp::MAGIC, tp::HEAD, true)?;
    let (slot, _) = chain::clock()?;
    {
        let x = tally.try_borrow()?;
        if !matches!(x[ta::STATE], ta::FINAL | ta::VOID) || slot <= rd_u64(&x, ta::EXPIRY_SLOT)?.saturating_add(rd_u64(&x, ta::RETAIN_SLOTS)?) {
            return Err(e(err::TOO_EARLY));
        }
        if x[ta::CREATOR..ta::CREATOR + 32] != *creator.address().as_array() || x[ta::TOPIC..ta::TOPIC + 32] != *topic.address().as_array() {
            return Err(e(err::BAD_ADDRESS));
        }
    }
    count(&mut topic.try_borrow_mut()?, tp::REF_COUNT, false)?;
    // All of its rent to its creator: no Tally is made at this address again, since its terms
    // (which the address is the digest of) carry an expiry already past (`create_tally`).
    close_into(tally, creator)
}

// ---------------------------------------------------------------------------------------------
// Idea K.

fn post_signed(id: &Address, a: &mut [AccountView], d: &[u8]) -> ProgramResult {
    if a.len() < 7 || !(a.len() - 5).is_multiple_of(2) || (a.len() - 5) / 2 > MAX_SEATS {
        return Err(ProgramError::NotEnoughAccountKeys);
    }
    let (fixed, pairs) = a.split_at_mut(5);
    let [payer, key_topic, source_key, signed, _system] = fixed else { return Err(ProgramError::NotEnoughAccountKeys) };
    let p = ix::PostSigned::parse(d).ok_or(BAD)?;
    // 1: a key topic.
    let max_skew = {
        owned(key_topic, id, &tp::MAGIC, tp::HEAD, true)?;
        let t = key_topic.try_borrow()?;
        let template = tp::template(&t).ok_or(e(err::BAD_MAGIC))?;
        if !k::is_key_topic(template, &t[tp::QUERY..tp::QUERY + QUERY_SIZE]) {
            return Err(e(err::KEY));
        }
        rd_u32(&t, tp::MAX_SKEW)?
    };
    let kt = *key_topic.address().as_array();
    let (slot, now) = chain::clock()?;
    // 2: every Latest carries the root this key leads to, fresh, from distinct seats of distinct machines, under one
    // server key.
    let root = k::root_of(&SolKeccak, p.key_index, &p.pubkey, &p.path).ok_or(BAD)?;
    let mut seats = [[0u8; 32]; MAX_SEATS];
    let mut machines = [[0u8; 32]; MAX_SEATS];
    let mut spki = [0u8; 32];
    let mut genesis = [0u8; 32];
    for (i, pair) in pairs.chunks_exact(2).enumerate() {
        let [l, seat_account] = pair else { return Err(ProgramError::NotEnoughAccountKeys) };
        owned(l, id, &la::MAGIC, la::LEN, false)?;
        let x = l.try_borrow()?;
        let seat: [u8; 32] = arr(&x, la::SEAT)?;
        if x[la::TOPIC..la::TOPIC + 32] != kt {
            return Err(e(err::BAD_ADDRESS));
        }
        drop(x);
        at_pda(l, id, &[la::SEED, &kt, &seat])?;
        let x = l.try_borrow()?;
        let len = usize::from(x[la::VALUE_LEN]).min(MAX_VALUE);
        if x[la::KIND] != pqtlsn_sol_extract::TYPE_STRING || pqtlsn_feeds_read::hex32(&x[la::VALUE..la::VALUE + len]) != Some(root) {
            return Err(e(err::KEY));
        }
        if i128::from(now) - i128::from(rd_u64(&x, la::DATE)?) > i128::from(max_skew) {
            return Err(e(err::KEY));
        }
        let s: [u8; 32] = arr(&x, la::SPKI)?;
        // No lists here: an attested seat counts as its machine, any other as its address.
        let machine = Appraisal::kept(x.get(la::APPRAISAL..).ok_or(e(err::BAD_MAGIC))?).map_or(seat, |a| a.ppid_hash);
        // The cluster the message names is the one the Latest's seat declared: a seat already
        // vouches for the root, and its address commits to its genesis.
        if seat_account.address().as_array() != &seat {
            return Err(e(err::BAD_ADDRESS));
        }
        check_seat(seat_account)?;
        let g: [u8; 32] = arr(&seat_account.try_borrow()?, st::GENESIS)?;
        if i == 0 {
            (spki, genesis) = (s, g);
        } else if s != spki || seats[..i].contains(&seat) || machines[..i].contains(&machine) {
            return Err(e(err::KEY));
        } else if g != genesis {
            return Err(e(err::GENESIS));
        }
        seats[i] = seat;
        machines[i] = machine;
    }
    let n_seats = pairs.len() / 2;
    // 4: the source's time.
    if i128::from(p.timestamp) > i128::from(now) + i128::from(pqtlsn_feeds_read::FUTURE_S)
        || i128::from(now) - i128::from(p.timestamp) > i128::from(max_skew)
    {
        return Err(e(err::TOO_EARLY));
    }
    // 3: the signature, with a leaf never used on-chain under this root.
    let msg = k::message(&SolKeccak, &genesis, id.as_array(), &kt, &p.label, p.timestamp, p.value);
    let leaf = jorts::verify(&SolKeccak, &p.pubkey, k::KEY_HEIGHT, &msg, p.signature).ok_or(e(err::SIGNATURE))? as usize;
    let bit = usize::from(p.key_index) * k::KEY_LEAVES + leaf;
    if source_key.owned_by(&pinocchio_system::ID) && source_key.data_len() == 0 {
        let bump = create_pda(id, payer, source_key, &[sk::SEED, &kt, &root], sk::LEN, id)?;
        let mut x = source_key.try_borrow_mut()?;
        x[..8].copy_from_slice(&sk::MAGIC);
        x[sk::BUMP] = bump;
        wr(&mut x, sk::KEY_TOPIC, &kt)?;
        wr(&mut x, sk::ROOT, &root)?;
        wr(&mut x, sk::PAYER, payer.address().as_ref())?;
    } else {
        owned(source_key, id, &sk::MAGIC, sk::LEN, false)?;
        at_pda(source_key, id, &[sk::SEED, &kt, &root])?;
    }
    {
        let mut x = source_key.try_borrow_mut()?;
        let at = sk::LEAVES + bit / 8;
        if x[at] & (1 << (bit % 8)) != 0 {
            return Err(e(err::LEAF_USED));
        }
        x[at] |= 1 << (bit % 8);
        wr(&mut x, sk::LAST_UNIX, &now.to_le_bytes())?;
    }
    // 5: newer than the value it replaces.
    if signed.owned_by(&pinocchio_system::ID) && signed.data_len() == 0 {
        let bump = create_pda(id, payer, signed, &[sg::SEED, &kt, &p.label], sg::LEN, id)?;
        let mut x = signed.try_borrow_mut()?;
        x[..8].copy_from_slice(&sg::MAGIC);
        x[sg::BUMP] = bump;
        wr(&mut x, sg::KEY_TOPIC, &kt)?;
        wr(&mut x, sg::LABEL, &p.label)?;
        wr(&mut x, sg::PAYER, payer.address().as_ref())?;
        drop(x);
        count(&mut key_topic.try_borrow_mut()?, tp::REF_COUNT, true)?;
    } else {
        owned(signed, id, &sg::MAGIC, sg::LEN, false)?;
        at_pda(signed, id, &[sg::SEED, &kt, &p.label])?;
        if p.timestamp <= rd_i64(&signed.try_borrow()?, sg::TIMESTAMP)? {
            return Err(e(err::NOT_NEWER));
        }
    }
    let mut x = signed.try_borrow_mut()?;
    x[sg::VALUE_LEN] = p.value.len() as u8;
    x[sg::N_SEATS] = n_seats as u8;
    x[sg::KEY_INDEX] = p.key_index;
    wr(&mut x, sg::ROOT, &root)?;
    wr(&mut x, sg::PUBKEY, &p.pubkey)?;
    wr(&mut x, sg::TIMESTAMP, &p.timestamp.to_le_bytes())?;
    wr(&mut x, sg::POST_SLOT, &slot.to_le_bytes())?;
    wr(&mut x, sg::POST_UNIX, &now.to_le_bytes())?;
    wr(&mut x, sg::SPKI, &spki)?;
    let mut v = [0u8; MAX_VALUE];
    v[..p.value.len()].copy_from_slice(p.value);
    wr(&mut x, sg::VALUE, &v)?;
    let mut s = [0u8; 32 * MAX_SEATS];
    for (i, seat) in seats[..n_seats].iter().enumerate() {
        s[32 * i..32 * i + 32].copy_from_slice(seat);
    }
    wr(&mut x, sg::SEATS, &s)
}

fn close_signed_value(id: &Address, a: &mut [AccountView], d: &[u8]) -> ProgramResult {
    let [closer, payer, signed, key_topic] = a else { return Err(ProgramError::NotEnoughAccountKeys) };
    signer(closer)?;
    if !d.is_empty() {
        return Err(BAD);
    }
    owned(signed, id, &sg::MAGIC, sg::LEN, false)?;
    owned(key_topic, id, &tp::MAGIC, tp::HEAD, true)?;
    let (_, now) = chain::clock()?;
    {
        let x = signed.try_borrow()?;
        if i128::from(now) - i128::from(rd_i64(&x, sg::POST_UNIX)?) < i128::from(pqtlsn_feeds_read::RETENTION_S) {
            return Err(e(err::TOO_EARLY));
        }
        if x[sg::PAYER..sg::PAYER + 32] != *payer.address().as_array() || x[sg::KEY_TOPIC..sg::KEY_TOPIC + 32] != *key_topic.address().as_array() {
            return Err(e(err::BAD_ADDRESS));
        }
    }
    count(&mut key_topic.try_borrow_mut()?, tp::REF_COUNT, false)?;
    close_into(signed, payer)
}

fn close_source_key(id: &Address, a: &mut [AccountView], d: &[u8]) -> ProgramResult {
    let [closer, payer, source_key] = a else { return Err(ProgramError::NotEnoughAccountKeys) };
    signer(closer)?;
    if !d.is_empty() {
        return Err(BAD);
    }
    owned(source_key, id, &sk::MAGIC, sk::LEN, false)?;
    let (_, now) = chain::clock()?;
    {
        let x = source_key.try_borrow()?;
        if i128::from(now) - i128::from(rd_i64(&x, sk::LAST_UNIX)?) < i128::from(pqtlsn_feeds_read::RETENTION_S) {
            return Err(e(err::TOO_EARLY));
        }
        if x[sk::PAYER..sk::PAYER + 32] != *payer.address().as_array() {
            return Err(e(err::BAD_ADDRESS));
        }
    }
    close_into(source_key, payer)
}

// ---------------------------------------------------------------------------------------------
// Dispatch.

pub fn process(id: &Address, accounts: &mut [AccountView], data: &[u8]) -> ProgramResult {
    let (&op, d) = data.split_first().ok_or(BAD)?;
    match op {
        ix::CREATE_TOPIC => create_topic(id, accounts, d),
        ix::RECORD => record(id, accounts, d),
        ix::SPONSOR => sponsor(id, accounts, d),
        ix::TOP_UP => top_up(id, accounts, d),
        ix::SET_TERMS => set_terms(id, accounts, d),
        ix::REQUEST_WITHDRAW => request_withdraw(id, accounts, d),
        ix::WITHDRAW => withdraw(id, accounts, d),
        ix::CLOSE_SPONSORSHIP => close_sponsorship(id, accounts, d),
        ix::CLOSE_LATEST => close_latest(id, accounts, d),
        ix::CLOSE_TOPIC => close_topic(id, accounts, d),
        ix::CREATE_TALLY => create_tally(id, accounts, d),
        ix::ATTEST => attest(id, accounts, d),
        ix::FINALIZE_TALLY => finalize_tally(id, accounts, d),
        ix::CLOSE_TALLY => close_tally(id, accounts, d),
        ix::POST_SIGNED => post_signed(id, accounts, d),
        ix::CLOSE_SIGNED_VALUE => close_signed_value(id, accounts, d),
        ix::CLOSE_SOURCE_KEY => close_source_key(id, accounts, d),
        _ => Err(BAD),
    }
}
