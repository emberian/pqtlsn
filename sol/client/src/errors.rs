//! Every program's custom error codes by name and cause, for [`crate::net::explain`]: the base
//! program's `err` module (`sol/program/src/process.rs`), the escrow's, the sentry's and the
//! lockfile attestation's `refuse` modules, the feeds program's `err` (`pqtlsn_feeds_read::ix`),
//! the example consumer's codes, and Token-2022's. The tests hold each table to its program's
//! source: a code added there without a name here fails them.

use pqtlsn_sol_seat::soltx::Address;

/// `TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb` (Token-2022), whose errors share SPL Token's codes.
pub const TOKEN_2022: Address = crate::TOKEN_2022;

/// Which program refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Program {
    Base,
    Escrow,
    Lockfile,
    Sentry,
    Feeds,
    Consumer,
    Token,
    /// The system program, which a program calls to create an account or move SOL.
    System,
}

impl Program {
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Base => "sol-pqtlsn",
            Self::Escrow => "the escrow",
            Self::Lockfile => "the lockfile attestation",
            Self::Sentry => "the registry sentry",
            Self::Feeds => "pqtlsn-feeds",
            Self::Consumer => "the example consumer",
            Self::Token => "Token-2022",
            Self::System => "the system program",
        }
    }

    /// The table of codes this client names for the program.
    #[must_use]
    pub const fn table(self) -> &'static [(u32, &'static str, &'static str)] {
        match self {
            Self::Base => BASE,
            Self::Escrow => ESCROW,
            Self::Lockfile => LOCKFILE,
            Self::Sentry => SENTRY,
            Self::Feeds => FEEDS,
            Self::Consumer => CONSUMER,
            Self::Token => TOKEN,
            Self::System => SYSTEM,
        }
    }
}

/// `NAME: cause` of error `code` of `program`, where this client knows it.
#[must_use]
pub fn describe(program: Program, code: u32) -> Option<String> {
    if let Some((_, name, cause)) = program.table().iter().find(|(c, _, _)| *c == code) {
        return Some(format!("{name}: {cause}"));
    }
    match program {
        Program::Feeds if code > FEEDS_NOT_READING => {
            Some(format!("NOT_READING({}): check R{} of the reading rule failed (docs/FEEDS.md)", code - FEEDS_NOT_READING, code - FEEDS_NOT_READING))
        }
        Program::Consumer if (10..10 + CONSUMER_ATTESTED.len() as u32).contains(&code) => {
            CONSUMER_ATTESTED[(code - 10) as usize].map(|(name, cause)| format!("{name}: {cause}"))
        }
        _ => None,
    }
}

/// The base program's `err` codes (`sol/program/src/process.rs`).
pub const BASE: &[(u32, &str, &str)] = &[
    (1, "WRONG_STATE", "the request (or seat) is not in a state that takes this instruction (at Commit: another commitment came first)"),
    (2, "DEADLINE", "the request's deadline has passed (or, at Settle, has not)"),
    (3, "STATEMENT", "the statement is not this request's: another kind, context, server, template, engine or session shape"),
    (5, "SIGNATURE", "a Jorts signature does not verify under the seat's current key: at Commit the seat's endorsement in the buffer, at RotateSeatRoot the rotation"),
    (6, "LEAF_USED", "the signature's Jorts leaf was taken by a Commit before"),
    (9, "SATS", "the seat's masked secret, xor the posted pad, is not the secret the statement commits to (a sealed request: it does not open the statement's masked-secret commitment)"),
    (11, "OPEN", "Open past the conclusion, or over records Commit would not have taken"),
    (12, "QUERY", "the request's query is malformed"),
    (13, "TOO_EARLY", "too early: the release window, the deadline (a committed request reopens before it), the open grace or the close grace has not passed"),
    (14, "STALE", "the statement's time is more than 300 s from the chain's clock"),
    (19, "SEAT_EXPIRED", "the seat's key has expired"),
    (21, "PAD", "the pad and salt posted at Commit do not open the statement's pad commitment"),
    (22, "IN_USE", "the account to close is still referred to (a request whose buffer is open)"),
    (23, "TEMPLATE", "the template's bytes do not hash to the template digest the request names, or are a HEAD request (no query can be answered from its bodiless response)"),
    (24, "MODE", "the request's terms do not fit its mode (fees, provers, template buffer, shape; a pool request sealed or allowing the asymmetric engine)"),
    (25, "BUFFER", "a buffer: not the submitter's for this request, a write past its end or into a buffer a Commit or CreateRequest took, at Commit not whole application-data records, at CreateRequest a template buffer of another length or with its head set"),
    (26, "POLICY", "the request's policy: one this program does not know, or a statement the policy does not allow"),
    (27, "NOT_NAMED", "a Commit by a key the request does not allow at its slot (in self mode any key but the requester; in a pool request that lists provers a key it does not list, or a later listed one before the first prover's window has passed); at CreateRequest more than 4 provers, a zero key or one twice"),
    (28, "KEY_USED", "a seat created with, or rotating to, a Jorts key the program accepted before"),
    (29, "BUILDER", "the builders' account is not the build's associated DREGG account, or does not exist or take a transfer"),
    (30, "ATTESTATION", "an attested-seat instruction refused: the quote, the collateral or the binding did not check (the log names why)"),
    (31, "RESPONSE", "at Commit, the buffer does not hash to the response commitment signed: a write is missing or not the submitter's"),
    (32, "SEAT_ATTESTED", "RotateSeatRoot of an attested seat: its key is the one its attestation names"),
    (33, "ATTESTATION_LAPSED", "the attested seat's last registration no longer counts: it registers a fresh quote first"),
    (34, "LOCK", "the release token does not open the release lock the serving seat's endorsement signed"),
    (35, "SEATS", "a seat the request does not list: at CreateRequest none, more than 4 or one twice; at Commit a seat not among them"),
    (36, "LATE", "at Commit, the seat's commit-by slot has come (the seat no longer waits for this commitment), or it is past the request's deadline: the prover asks the seat again"),
    (37, "ENGINE", "at Commit, a statement of an engine the request refuses (an asymmetric session of an authenticated-only request)"),
    (38, "STRUCK", "at Commit, a seat struck from the request: its silence ended an earlier attempt"),
];

/// `pqtlsn_escrow::refuse`.
pub const ESCROW: &[(u32, &str, &str)] = &[
    (1, "TERMS", "malformed instruction data or terms"),
    (2, "ACCOUNT", "an account is not what the instruction names (owner, magic, address, bet)"),
    (3, "STATE", "the bet is not in a state that takes this instruction, or its time has not come or passed"),
    (4, "SEAT", "a seat is not a seat of the base program, or not owned by whom the bet says"),
    (5, "TERMS_HASH", "Accept named other terms than the bet's"),
    (6, "PARTY", "the signer is not the party the instruction needs"),
    (10, "NOT_REQUEST", "the request account is not a request of the base program at its own address"),
    (11, "NOT_FULFILLED", "the request is not FULFILLED"),
    (12, "POLICY", "not a joint request"),
    (13, "SERVER", "another server name, or a key the bet does not pin"),
    (14, "TEMPLATE", "another request template than the bet's"),
    (15, "QUERY", "another query, or another query index"),
    (16, "NOT_PINNED", "the request's seat is none of the bet's"),
    (17, "DATE", "no Date, one older than the bet's skew, or one too far ahead"),
    (18, "PREMATURE", "a Date before the bet's not-before"),
    (19, "VALUE", "a value of another kind than the strike's, or one the rule cannot read"),
    (20, "OWN_SEAT", "a party's own seat vouching for that party"),
    (21, "DUPLICATE", "this (seat, side) is already recorded"),
    (22, "LATE", "evidence too late for a full window before expiry"),
    (23, "IMAGE", "an attested seat whose image the bet does not list for its neutral seats"),
    (27, "PLATFORM", "an attested seat of a listed image on a platform the bet does not list"),
    (24, "FLOOR", "an attested seat of a listed image on a listed platform, appraised below the bet's floors"),
    (25, "PROVER", "neutral evidence whose prover (its request's submitter) the bet does not list"),
    (26, "FULL", "a side already counts as many attested neutral seats as it holds"),
];

/// `pqtlsn_registry_sentry::refuse`.
pub const SENTRY: &[(u32, &str, &str)] = &[
    (1, "ACCOUNT", "an account is not what the instruction names (owner, magic, address, sentry)"),
    (2, "NOT_REQUEST", "the request account is not a request of the sentry's base program at its own address"),
    (3, "NOT_FULFILLED", "the request is not FULFILLED"),
    (4, "POLICY", "not a joint request"),
    (5, "SERVER", "the server is not the sentry's name under a pinned key"),
    (6, "TEMPLATE", "another request template than the sentry's"),
    (7, "QUERIES", "the queries are not the ones the sentry builds"),
    (8, "SEAT", "the request's seat is neither listed nor attested"),
    (9, "DATE", "no Date, or one too far ahead of the chain clock"),
    (10, "STALE", "a Date older than the sentry's max age"),
    (11, "VALUE", "a value of the wrong form (checksum, timestamp, boolean)"),
    (12, "SUBJECT", "the body is about another crate or version"),
    (14, "NO_CONTRADICTION", "Contradict: the two readings agree (or are one request)"),
    (15, "TERMS", "a malformed instruction or term (a name, a list too long, an unknown source)"),
    (16, "IMAGE", "an attested seat whose image the terms do not list"),
    (20, "PLATFORM", "an attested seat of a listed image on a platform the terms do not list"),
    (17, "FLOOR", "an attested seat of a listed image on a listed platform, appraised below the terms' floors"),
    (18, "PROVER", "the request's submitter is not a prover the terms list"),
    (19, "NO_RESPONSE", "the request has no whole response at that index in which every query matched, or not its results account"),
];

/// `pqtlsn_lockfile_attestation::refuse`.
pub const LOCKFILE: &[(u32, &str, &str)] = &[
    (1, "ACCOUNT", "an account is not what the instruction names"),
    (2, "TERMS", "malformed instruction data or terms"),
    (3, "STATE", "the attestation is not in a state that takes the instruction"),
    (4, "NOT_PAYER", "the signer is not the attestation's payer"),
    (5, "FULL", "more entries or name bytes than declared"),
    (6, "ORDER", "an entry that is not a crates.io name and version, or not after the one before it"),
    (7, "INDEX", "no entry at that index"),
    (8, "SENTRY", "the sentry, or the artifact, is not the attestation's sentry's"),
    (9, "SUBJECT", "Reuse: the artifact is of another (crate, version), or holds no such reading"),
    (10, "SEAT", "the seat is neither listed nor attested"),
    (11, "COUNTED", "this seat already counted for this entry"),
    (12, "NOT_WANTED", "the entry is not wanted (present already)"),
    (13, "INCOMPLETE", "Seal before every entry is posted"),
    (14, "NOT_YET", "Reclaim of an OPEN attestation before its deadline"),
    (15, "TOKEN", "a token account is not the payer's, the requester's or the escrow"),
    (16, "PROGRAM", "the subject is not a program, or the ProgramData is not its"),
    (17, "LATE", "Fill of an OPEN attestation past its deadline"),
    (18, "NOTHING_NEW", "Flag or Sweep with a reading that adds nothing"),
    (19, "KIND", "Flag of an unknown kind, or of advisories by an attestation that names no OSV sentry"),
    (20, "EVIDENCE", "the request is not a reading of this entry (or batch) under the source's terms (the sentry's refusal is in the log)"),
    (21, "IMAGE", "an attested seat whose image the attestation does not list"),
    (24, "PLATFORM", "an attested seat of a listed image on a platform the attestation does not list"),
    (22, "FLOOR", "an attested seat of a listed image on a listed platform, appraised below the attestation's floors"),
    (23, "PROVER", "the reading's prover is not one the attestation lists"),
];

/// `pqtlsn_feeds_read::ix::err`; `NOT_READING + n` is check `n` of the reading rule.
pub const FEEDS: &[(u32, &str, &str)] = &[
    (1, "NOT_OWNER", "an account is not owned by the program it should be"),
    (2, "BAD_MAGIC", "an account is not of the kind the instruction names"),
    (3, "BAD_ADDRESS", "an account is not at the address its seeds give"),
    (4, "BAD_DATA", "malformed instruction data"),
    (5, "NOT_NEWER", "the reading is not newer than the one recorded"),
    (6, "NOT_LISTED", "the seat is not one the tally lists"),
    (7, "NOT_PINNED", "the request's seat or source is not the topic's"),
    (8, "TOO_EARLY", "too early for this instruction"),
    (9, "WRONG_STATE", "the account is not in a state that takes this instruction"),
    (10, "IN_USE", "the account to close is still in use"),
    (11, "NOT_SIGNER", "the account that must sign did not"),
    (12, "LEAF_USED", "the source key's leaf has signed before"),
    (13, "SIGNATURE", "the source's signature does not verify"),
    (14, "KEY", "a key topic's Latest does not carry the root, or the Latests disagree"),
    (15, "GENESIS", "the seats behind the signed value's Latests declared different clusters (genesis hashes), or one is no live seat"),
    (16, "IMAGE", "an attested seat whose image the lists do not name"),
    (20, "PLATFORM", "an attested seat of a listed image on a platform the lists do not name"),
    (17, "FLOOR", "an attested seat of a listed image on a listed platform, appraised below the floors"),
    (18, "PROVER", "the reading's prover (its request's submitter) is not one the lists name"),
    (19, "FULL", "the tally has counted as many seats as its terms allow"),
    (FEEDS_NOT_READING, "NOT_READING", "the request is not a reading of the topic (docs/FEEDS.md)"),
];
const FEEDS_NOT_READING: u32 = 100;

/// The example consumer's codes (`sol/consumer/src/lib.rs`); `10 + n` are `attested::Refusal`.
pub const CONSUMER: &[(u32, &str, &str)] = &[
    (1, "NOT_ANSWERED", "the request is not FULFILLED"),
    (2, "NOT_ASKED", "the answer is not to this consumer's question (server, template, query, kind, requester, shape) or seat"),
    (3, "AGE", "the answer's Date is in the future or older than the consumer's max age"),
    (4, "VALUE", "the value is not a number the consumer reads"),
    (5, "OLDER", "the answer is no newer than the price the consumer holds"),
];

/// `pqtlsn_sol_consumer::attested::Refusal`, by its number (the code less 10).
const CONSUMER_ATTESTED: [Option<(&str, &str)>; 12] = [
    Some(("NOT_ATTESTED", "the request was not released, or its seat had no appraisal under this root when it was committed")),
    Some(("TEE", "attested, but not on Intel TDX")),
    Some(("MEASUREMENT_VERSION", "an image and platform of another definition than the consumer's lists are of")),
    Some(("IMAGE", "an image the consumer does not list")),
    Some(("PLATFORM", "a listed image on a platform the consumer does not list")),
    Some(("TCB", "TCB status or date below the policy")),
    Some(("TCB_EVAL", "judged by an older evaluation of Intel's than the policy asks")),
    Some(("ADVISORY", "an advisory the policy refuses, or an incomplete advisory list")),
    Some(("FMSPC", "not on a processor family the policy lists")),
    Some(("PPID_HASH", "not on a machine the policy lists")),
    Some(("MROWNER", "not an instance the policy lists")),
    Some(("CLASSICAL", "classically attested, registered after the consumer stopped accepting that")),
];

/// The system program's codes a program's account creation or transfer meets (`SystemError`).
pub const SYSTEM: &[(u32, &str, &str)] = &[
    (0, "AccountAlreadyInUse", "an account it would create already exists"),
    (1, "ResultWithNegativeLamports", "too little SOL: the payer cannot cover the new account's rent or the transfer"),
];

/// SPL Token's codes as Token-2022 returns them.
pub const TOKEN: &[(u32, &str, &str)] = &[
    (0, "NotRentExempt", "the token account is not rent-exempt"),
    (1, "InsufficientFunds", "insufficient DREGG in the paying token account"),
    (2, "InvalidMint", "invalid mint"),
    (3, "MintMismatch", "the token account's mint is not DREGG"),
    (4, "OwnerMismatch", "the token account's owner did not sign"),
    (9, "UninitializedState", "the token account is not initialized (create it: `pqtlsn-sol init` makes the keypair's associated account)"),
    (17, "AccountFrozen", "the token account is frozen"),
];

#[cfg(test)]
mod tests {
    use super::*;

    /// `pub const NAME: u32 = N;` of module `module` in `src`, in order.
    fn consts(src: &str, module: &str) -> Vec<(u32, String)> {
        let at = src.find(&format!("pub mod {module} {{")).unwrap_or_else(|| panic!("no mod {module}"));
        let body = &src[at..];
        let body = &body[..body.find("\n}").expect("the module ends")];
        body.lines()
            .filter_map(|l| {
                let l = l.trim().strip_prefix("pub const ")?;
                let (name, rest) = l.split_once(": u32 = ")?;
                Some((rest.trim_end_matches(';').parse().ok()?, name.to_string()))
            })
            .collect()
    }

    fn same(table: &[(u32, &str, &str)], src: &str, module: &str) {
        let want = consts(src, module);
        assert!(!want.is_empty());
        let have: Vec<(u32, String)> = table.iter().map(|(c, n, _)| (*c, (*n).to_string())).collect();
        assert_eq!(have, want, "the {module} table against its source");
        assert!(table.iter().all(|(_, _, cause)| !cause.is_empty()));
    }

    /// Every code of every program's error module has its name here, and no other.
    #[test]
    fn every_programs_codes_are_named() {
        same(BASE, include_str!("../../program/src/process.rs"), "err");
        same(ESCROW, include_str!("../../escrow/src/lib.rs"), "refuse");
        same(SENTRY, include_str!("../../sentry/src/lib.rs"), "refuse");
        same(LOCKFILE, include_str!("../../lockfile/src/lib.rs"), "refuse");
        same(FEEDS, include_str!("../../feeds/read/src/ix.rs"), "err");
        assert_eq!(FEEDS_NOT_READING, pqtlsn_feeds_read::ix::err::NOT_READING);
        assert_eq!(
            (ESCROW[0].0, SENTRY[0].0, LOCKFILE[0].0),
            (pqtlsn_escrow::refuse::TERMS, pqtlsn_registry_sentry::refuse::ACCOUNT, pqtlsn_lockfile_attestation::refuse::ACCOUNT)
        );
    }

    /// The consumer's attested refusals by their numbers.
    #[test]
    fn the_consumers_attested_refusals_are_its_enum() {
        use pqtlsn_sol_consumer::attested::Refusal as R;
        for (r, name) in [
            (R::NotAttested, "NOT_ATTESTED"),
            (R::Image, "IMAGE"),
            (R::Platform, "PLATFORM"),
            (R::Tcb, "TCB"),
            (R::Advisory, "ADVISORY"),
            (R::Classical, "CLASSICAL"),
        ] {
            assert!(describe(Program::Consumer, 10 + r as u32).unwrap().starts_with(name), "{r:?}");
        }
        assert_eq!(describe(Program::Consumer, 10 + R::Classical as u32 + 1), None, "past the last");
        assert_eq!(describe(Program::Feeds, 103).unwrap(), "NOT_READING(3): check R3 of the reading rule failed (docs/FEEDS.md)");
    }

    #[test]
    fn token_2022_is_its_address() {
        assert_eq!(pqtlsn_sol_seat::chain::base58(&TOKEN_2022), "TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb");
        assert_eq!(describe(Program::Token, 1).unwrap(), "InsufficientFunds: insufficient DREGG in the paying token account");
    }
}
