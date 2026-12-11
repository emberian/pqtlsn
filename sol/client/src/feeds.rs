//! pqtlsn-feeds' instructions as `solana_instruction::Instruction`s and its addresses
//! (`docs/FEEDS.md` §2; layouts and data in `pqtlsn_feeds_read`).

use pqtlsn_crypto::keccak::Keccak256;
use pqtlsn_feeds_read::ix;
use pqtlsn_feeds_read::layout::{latest as la, signed as sg, source_key as sk, sponsorship as sp, tally as ta, topic as tp};
use pqtlsn_feeds_read::{k, Terms};
use pqtlsn_sol_wire::jorts;
use pqtlsn_wire::digest;
use solana_address::Address;
use solana_instruction::{AccountMeta, Instruction};

/// Program addresses in software, for `pqtlsn_feeds_read`'s calls off-chain.
pub struct HostPda;

impl pqtlsn_feeds_read::Pda for HostPda {
    fn create_program_address(&self, seeds: &[&[u8]], program: &[u8; 32]) -> Option<[u8; 32]> {
        Address::create_program_address(seeds, &Address::new_from_array(*program)).ok().map(|a| a.to_bytes())
    }
}

fn ws(a: Address) -> AccountMeta {
    AccountMeta::new(a, true)
}
fn w(a: Address) -> AccountMeta {
    AccountMeta::new(a, false)
}
fn r(a: Address) -> AccountMeta {
    AccountMeta::new_readonly(a, false)
}
fn rs(a: Address) -> AccountMeta {
    AccountMeta::new_readonly(a, true)
}

/// A topic's question, owned.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Topic {
    pub name: Vec<u8>,
    /// The encoded template (`pqtlsn_tls::request::encode_template`).
    pub template: Vec<u8>,
    pub query_index: u8,
    pub query: [u8; pqtlsn_feeds_read::QUERY_SIZE],
    pub max_skew_s: u32,
}

impl Topic {
    #[must_use]
    pub fn template_digest(&self) -> [u8; 32] {
        digest::template_digest(&Keccak256, &self.template)
    }
    #[must_use]
    pub fn terms(&self) -> Terms<'_> {
        Terms {
            name: &self.name,
            template_digest: self.template_digest(),
            query_index: self.query_index,
            query: &self.query,
            max_skew_s: self.max_skew_s,
        }
    }
    /// A Topic account's question.
    #[must_use]
    pub fn from_account(d: &[u8]) -> Option<Self> {
        let t = tp::terms(d)?;
        Some(Self {
            name: t.name.to_vec(),
            template: tp::template(d)?.to_vec(),
            query_index: t.query_index,
            query: t.query.try_into().ok()?,
            max_skew_s: t.max_skew_s,
        })
    }
}

/// Builders for one deployment of the feeds program reading one base program.
pub struct FeedsIx {
    pub program: Address,
    pub base: Address,
}

impl FeedsIx {
    fn ix(&self, accounts: Vec<AccountMeta>, data: Vec<u8>) -> Instruction {
        Instruction { program_id: self.program, accounts, data }
    }
    fn pda(&self, seeds: &[&[u8]]) -> Address {
        Address::find_program_address(seeds, &self.program).0
    }

    #[must_use]
    pub fn topic_id(&self, t: &Topic) -> [u8; 32] {
        tp::id(&Keccak256, self.base.as_array(), &t.terms()).expect("a name of 1 to 255 bytes")
    }
    #[must_use]
    pub fn topic(&self, t: &Topic) -> Address {
        self.pda(&[tp::SEED, &self.topic_id(t)])
    }
    #[must_use]
    pub fn latest(&self, topic: &Address, seat: &Address) -> Address {
        self.pda(&[la::SEED, topic.as_ref(), seat.as_ref()])
    }
    #[must_use]
    pub fn sponsorship(&self, topic: &Address, funder: &Address, id: u64) -> Address {
        self.pda(&[sp::SEED, topic.as_ref(), funder.as_ref(), &id.to_le_bytes()])
    }
    #[must_use]
    pub fn vault(&self, sponsorship: &Address) -> Address {
        self.pda(&[sp::VAULT_SEED, sponsorship.as_ref()])
    }
    #[must_use]
    pub fn tally(&self, creator: &Address, topic: &Address, terms: &[u8]) -> Address {
        self.pda(&[ta::SEED, &ta::terms_digest(&Keccak256, creator.as_array(), topic.as_array(), terms)])
    }
    #[must_use]
    pub fn source_key(&self, key_topic: &Address, root: &[u8; 32]) -> Address {
        self.pda(&[sk::SEED, key_topic.as_ref(), root])
    }
    #[must_use]
    pub fn signed(&self, key_topic: &Address, label: &[u8; 32]) -> Address {
        self.pda(&[sg::SEED, key_topic.as_ref(), label])
    }

    /// `CreateTopic` at [`FeedsIx::topic`].
    #[must_use]
    pub fn create_topic(&self, payer: Address, t: &Topic) -> Instruction {
        let mut d = vec![ix::CREATE_TOPIC, t.name.len() as u8];
        d.extend(&t.name);
        d.extend(t.template_digest());
        d.push(t.query_index);
        d.extend(t.query);
        d.extend(t.max_skew_s.to_le_bytes());
        d.extend((t.template.len() as u16).to_le_bytes());
        d.extend(&t.template);
        self.ix(vec![ws(payer), w(self.topic(t)), r(crate::SYSTEM)], d)
    }

    /// `Record` the reading `request` (of `seat`) into its Latest, paying the bounty of each
    /// `(sponsorship, vault)` to `keeper_token`, the requester's DREGG account.
    #[must_use]
    pub fn record(
        &self,
        payer: Address,
        topic: Address,
        request: Address,
        seat: Address,
        keeper_token: Address,
        sponsorships: &[Address],
    ) -> Instruction {
        let mut a = vec![
            ws(payer),
            w(topic),
            w(self.latest(&topic, &seat)),
            r(request),
            r(seat),
            w(keeper_token),
            r(crate::dregg_mint()),
            r(crate::token_2022()),
            r(crate::SYSTEM),
        ];
        for s in sponsorships {
            a.push(w(*s));
            a.push(w(self.vault(s)));
        }
        self.ix(a, vec![ix::RECORD])
    }

    /// `Sponsor` `seats` on `topic` with `amount` from `funder_token`.
    #[allow(clippy::too_many_arguments)]
    #[must_use]
    pub fn sponsor(
        &self,
        funder: Address,
        topic: Address,
        funder_token: Address,
        id: u64,
        rate: u64,
        cap: u64,
        seats: &[Address],
        amount: u64,
    ) -> Instruction {
        let s = self.sponsorship(&topic, &funder, id);
        let mut d = vec![ix::SPONSOR];
        d.extend(id.to_le_bytes());
        d.extend(rate.to_le_bytes());
        d.extend(cap.to_le_bytes());
        d.push(seats.len() as u8);
        for x in seats {
            d.extend(x.as_ref());
        }
        d.extend(amount.to_le_bytes());
        let mut a =
            vec![ws(funder), w(s), w(self.vault(&s)), w(topic), w(funder_token), r(crate::dregg_mint()), r(crate::token_2022()), r(crate::SYSTEM)];
        a.extend(seats.iter().map(|x| r(*x)));
        self.ix(a, d)
    }

    #[must_use]
    pub fn top_up(&self, from: Address, sponsorship: Address, from_token: Address, amount: u64) -> Instruction {
        let mut d = vec![ix::TOP_UP];
        d.extend(amount.to_le_bytes());
        self.ix(vec![rs(from), r(sponsorship), w(self.vault(&sponsorship)), w(from_token), r(crate::dregg_mint()), r(crate::token_2022())], d)
    }

    #[must_use]
    pub fn set_terms(&self, funder: Address, sponsorship: Address, rate: u64, cap: u64) -> Instruction {
        let mut d = vec![ix::SET_TERMS];
        d.extend(rate.to_le_bytes());
        d.extend(cap.to_le_bytes());
        self.ix(vec![rs(funder), w(sponsorship)], d)
    }

    #[must_use]
    pub fn request_withdraw(&self, funder: Address, sponsorship: Address, amount: u64) -> Instruction {
        let mut d = vec![ix::REQUEST_WITHDRAW];
        d.extend(amount.to_le_bytes());
        self.ix(vec![rs(funder), w(sponsorship)], d)
    }

    #[must_use]
    pub fn withdraw(&self, funder: Address, sponsorship: Address, funder_token: Address) -> Instruction {
        self.ix(
            vec![rs(funder), w(sponsorship), w(self.vault(&sponsorship)), w(funder_token), r(crate::dregg_mint()), r(crate::token_2022())],
            vec![ix::WITHDRAW],
        )
    }

    #[must_use]
    pub fn close_sponsorship(&self, payer: Address, funder: Address, sponsorship: Address, topic: Address) -> Instruction {
        self.ix(
            vec![rs(payer), w(funder), w(sponsorship), w(self.vault(&sponsorship)), r(crate::dregg_mint()), r(crate::token_2022()), w(topic)],
            vec![ix::CLOSE_SPONSORSHIP],
        )
    }

    #[must_use]
    pub fn close_latest(&self, closer: Address, payer: Address, latest: Address, topic: Address) -> Instruction {
        self.ix(vec![rs(closer), w(payer), w(latest), w(topic)], vec![ix::CLOSE_LATEST])
    }

    #[must_use]
    pub fn close_topic(&self, closer: Address, payer: Address, topic: Address) -> Instruction {
        self.ix(vec![rs(closer), w(payer), w(topic)], vec![ix::CLOSE_TOPIC])
    }

    /// `CreateTally`'s data: the terms its address commits to.
    #[allow(clippy::too_many_arguments)]
    #[must_use]
    pub fn tally_terms(
        not_before: i64,
        window_slots: u64,
        expiry_slot: u64,
        retain_slots: u64,
        k: u8,
        q: u8,
        seats: &[Address],
        keys: Option<&[[u8; 32]]>,
    ) -> Vec<u8> {
        let mut d = Vec::new();
        d.extend(not_before.to_le_bytes());
        d.extend(window_slots.to_le_bytes());
        d.extend(expiry_slot.to_le_bytes());
        d.extend(retain_slots.to_le_bytes());
        d.extend([seats.len() as u8, k, q]);
        for s in seats {
            d.extend(s.as_ref());
        }
        match keys {
            None => d.extend([1, 0]),
            Some(keys) => {
                d.extend([0, keys.len() as u8]);
                for x in keys {
                    d.extend(x);
                }
            }
        }
        d
    }

    #[must_use]
    pub fn create_tally(&self, creator: Address, topic: Address, terms: &[u8]) -> Instruction {
        let t = ix::TallyTerms::parse(terms).expect("well-formed terms");
        let mut a = vec![ws(creator), w(self.tally(&creator, &topic, terms)), w(topic), r(crate::SYSTEM)];
        a.extend(t.seats.chunks(32).map(|s| r(Address::new_from_array(s.try_into().expect("32")))));
        let mut d = vec![ix::CREATE_TALLY];
        d.extend(terms);
        self.ix(a, d)
    }

    #[must_use]
    pub fn attest(&self, payer: Address, tally: Address, topic: Address, request: Address, seat: Address) -> Instruction {
        self.ix(vec![rs(payer), w(tally), r(topic), r(request), r(seat)], vec![ix::ATTEST])
    }

    #[must_use]
    pub fn finalize_tally(&self, payer: Address, tally: Address) -> Instruction {
        self.ix(vec![rs(payer), w(tally)], vec![ix::FINALIZE_TALLY])
    }

    #[must_use]
    pub fn close_tally(&self, closer: Address, creator: Address, tally: Address, topic: Address) -> Instruction {
        self.ix(vec![rs(closer), w(creator), w(tally), w(topic)], vec![ix::CLOSE_TALLY])
    }

    /// `PostSigned`: `value` signed by key `key_index` of the tree whose root `latests` (Latests of
    /// `key_topic`) carry.
    #[allow(clippy::too_many_arguments)]
    #[must_use]
    pub fn post_signed(
        &self,
        payer: Address,
        key_topic: Address,
        root: &[u8; 32],
        label: &[u8; 32],
        timestamp: i64,
        value: &[u8],
        key_index: u8,
        pubkey: &[u8; jorts::PK_LEN],
        path: &[[u8; 32]; k::DEPTH],
        sig: &[u8; jorts::SIG_LEN],
        latests: &[Address],
    ) -> Instruction {
        let mut d = vec![ix::POST_SIGNED];
        d.extend(label);
        d.extend(timestamp.to_le_bytes());
        d.push(value.len() as u8);
        d.extend(value);
        d.push(key_index);
        d.extend(pubkey);
        for p in path {
            d.extend(p);
        }
        d.extend(sig);
        let mut a = vec![ws(payer), w(key_topic), w(self.source_key(&key_topic, root)), w(self.signed(&key_topic, label)), r(crate::SYSTEM)];
        a.extend(latests.iter().map(|l| r(*l)));
        self.ix(a, d)
    }

    #[must_use]
    pub fn close_signed_value(&self, closer: Address, payer: Address, signed: Address, key_topic: Address) -> Instruction {
        self.ix(vec![rs(closer), w(payer), w(signed), w(key_topic)], vec![ix::CLOSE_SIGNED_VALUE])
    }

    #[must_use]
    pub fn close_source_key(&self, closer: Address, payer: Address, source_key: Address) -> Instruction {
        self.ix(vec![rs(closer), w(payer), w(source_key)], vec![ix::CLOSE_SOURCE_KEY])
    }
}

/// `pqtlsn-sol feeds ...`.
#[path = "feeds_cli.rs"]
mod cli_impl;
pub use cli_impl::cli;
