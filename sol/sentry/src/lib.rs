//! A registry sentry, an example consumer of sol-pqtlsn (`docs/REGISTRY_SENTRY.md`).
//!
//! It keeps, per (crate, version), what the registry itself said in **readings**: FULFILLED
//! sol-pqtlsn joint requests whose response the chain decrypted and whose
//! values ([`queries`]) it extracted, made under a server key the sentry's admin pinned, by a seat
//! and a prover its terms accept (`pqtlsn_sol_wire::accept`): a seat listed by address, or any
//! attested seat whose record names a listed measurement meeting the terms' floors; a prover listed,
//! or anyone if none is. The source is a parameter of the sentry ([`SOURCE_CRATES_IO`] is the one built: the
//! per-version document `GET /api/v1/crates/<crate>/<version>`). Two readings that cannot both be
//! true raise an **alarm**, permissionlessly, with both readings copied into the account:
//! * [`ALARM_CHANGED`]: one version, one publication time, two checksums. The registry never
//!   replaces a published version's file, so one of the readings is false or the registry served
//!   two files under one version.
//! * [`ALARM_REPUBLISHED`]: one version, two publication times. crates.io lets a young or
//!   little-used crate be deleted and its name registered again 24 hours later, by anyone; the
//!   version was published twice, which is exactly what a pinned checksum must hear about.
//!
//! An alarm says one of the two readings is false or the registry's record of the version changed,
//! never which, so no money moves on it. A yank is recorded as an event (it can be undone).
//!
//! Readings are requests of one base program, fixed at build
//! ([`pqtlsn_sol_wire::deployment::BASE_PROGRAM`]).
//!
//! Instructions (`tag u8` first):
//! * 0 `Init {source u8, name_len u8, name, max_age_s u32, n_keys u8,
//!   n_keys x spki_sha256 (32), accept}` `[creator s w, sentry w, system]`: the sentry
//!   `["sentry", creator]`, the creator its admin, `name` the server; `accept` the seats,
//!   measurements, floors and provers in `pqtlsn_sol_wire::accept`'s wire form;
//! * 1 `SetTerms {max_age_s u32, n_keys u8, keys, accept}` `[admin s, sentry w]`: the source and
//!   the server name never change. Removing a measurement or raising a floor refuses new readings
//!   from those seats; what was recorded stays;
//! * 2 `Track {crate_len u8, crate, version_len u8, version}` `[payer s w, sentry, artifact w,
//!   system]`, anyone: the artifact `["artifact", sentry, Keccak(crate 0 version)]`;
//! * 3 `Record {}` `[caller s, sentry, artifact w, request, seat_record]` and optionally `[payer s
//!   w, seat_reading w, system]`, anyone: a fresh reading ([`layout::sentry::MAX_AGE`]), compared
//!   with the first one the artifact holds. `seat_record` is the base program's attestation account
//!   of the request's seat (`["attest", seat]`; it need not exist): an attested seat's appraisal is
//!   read from it and kept with the reading. With the optional accounts, the seat's reading
//!   `["reading", artifact, seat, prover]` ([`layout::seat_reading`], `prover` the request's
//!   submitter) is created, the payer paying its rent, if that seat has none through that prover (a
//!   later one leaves it as it is). Keyed by the prover too, so that a reading through a prover one
//!   application does not list never takes the place of the seat's reading through one it does;
//! * 4 `Contradict {}` `[caller s, sentry, artifact w, request_a, request_b, seat_record_a,
//!   seat_record_b]`, anyone: any two readings, of any age, that contradict each other;
//! * 5 `CloseReading {}` `[payer s w, seat_reading w]`: the payer of a seat's reading takes its
//!   rent back. A TD seat is a new address at every boot, so seat readings are per seat and never
//!   reused; whoever paid for one closes it once nothing it serves still wants it (a lockfile
//!   attestation keeps the seats it counted, not their readings). A (seat, prover) with no reading
//!   may be recorded again.
#![cfg_attr(target_os = "solana", no_std)]

use pqtlsn_sol_extract::{Query, Seg, TYPE_BOOL, TYPE_STRING};
use pqtlsn_sol_wire::accept::{Accept, Appraisal, Refusal};
use pqtlsn_sol_wire::account;
use pqtlsn_wire::Keccak;

/// Account layouts. Every account opens with an 8-byte magic whose last byte is its version.
pub mod layout {
    /// The sentry: what it reads and whom it trusts.
    pub mod sentry {
        pub const MAGIC: [u8; 8] = *b"PQRSNTR3";
        pub const ADMIN: usize = 8; // 32
        /// A reading's `Date` at most this many seconds before the chain clock at `Record`.
        pub const MAX_AGE: usize = 40; // u32
        /// [`crate::SOURCE_CRATES_IO`].
        pub const SOURCE: usize = 44; // u8
        pub const BUMP: usize = 45; // u8
        pub const N_KEYS: usize = 46; // u8
        pub const N_SEATS: usize = 47; // u8
        pub const NAME_LEN: usize = 48; // u8
        pub const N_MEASUREMENTS: usize = 49; // u8
        pub const N_PROVERS: usize = 50; // u8
        /// The floors (`pqtlsn_sol_wire::accept::Floors`) an attested seat's appraisal must meet:
        /// the highest TCB status, the lowest evaluation number, the earliest TCB date.
        pub const MAX_STATUS: usize = 51; // u8
        pub const MIN_TCB_EVAL: usize = 52; // u32
        pub const MIN_TCB_DATE: usize = 56; // i64
        /// `pqtlsn_wire::digest::server_id(name, key)` of each pinned key, computed at `Init`
        /// and `SetTerms`.
        pub const SERVER_IDS: usize = 64; // MAX_KEYS x 32
        /// The pinned keys themselves (SHA-256 of the SubjectPublicKeyInfo), for readers.
        pub const SPKIS: usize = SERVER_IDS + 32 * MAX_KEYS;
        /// Seats accepted by address.
        pub const SEATS: usize = SPKIS + 32 * MAX_KEYS; // MAX_LISTED x 32
        /// Measurements an attested seat is accepted by.
        pub const MEASUREMENTS: usize = SEATS + 32 * MAX_LISTED; // MAX_LISTED x 32
        /// Provers (submitters) accepted; none listed: anyone.
        pub const PROVERS: usize = MEASUREMENTS + 32 * MAX_LISTED; // MAX_LISTED x 32
        pub const NAME: usize = PROVERS + 32 * MAX_LISTED; // MAX_NAME
        pub const LEN: usize = NAME + MAX_NAME;
        pub const MAX_KEYS: usize = 8;
        /// `pqtlsn_sol_wire::accept::MAX_LISTED`: the most entries over the seats, measurements
        /// and provers together.
        pub const MAX_LISTED: usize = pqtlsn_sol_wire::accept::MAX_LISTED;
        pub const MAX_NAME: usize = 64;
        pub const SEED: &[u8] = b"sentry";
    }

    /// One (crate, version) and what was read of it.
    pub mod artifact {
        pub const MAGIC: [u8; 8] = *b"PQRSART2";
        pub const SENTRY: usize = 8; // 32
        /// `pqtlsn_wire::digest::template_digest` of [`crate::encoded_template`], computed at
        /// `Track`.
        pub const TEMPLATE: usize = 40; // 32
        pub const BUMP: usize = 72; // u8
        pub const CRATE_LEN: usize = 73; // u8
        pub const VERSION_LEN: usize = 74; // u8
        /// 0, or the kind of the first alarm raised ([`crate::ALARM_CHANGED`],
        /// [`crate::ALARM_REPUBLISHED`]); it is never cleared.
        pub const ALARM: usize = 75; // u8
        /// The `yanked` value of the latest reading.
        pub const YANKED: usize = 76; // u8
        pub const COUNT: usize = 80; // u32, readings recorded
        pub const ALARM_COUNT: usize = 84; // u32, contradictions found (the first is kept)
        /// The first reading recorded ([`crate::Reading`], [`crate::Reading::LEN`] bytes).
        pub const FIRST: usize = 88;
        /// The reading with the latest `Date`.
        pub const LATEST: usize = FIRST + crate::Reading::LEN;
        /// The first reading with `yanked` true (all zero until there is one).
        pub const FIRST_YANKED: usize = LATEST + crate::Reading::LEN;
        /// The first alarm's two readings, the stored one first.
        pub const ALARM_A: usize = FIRST_YANKED + crate::Reading::LEN;
        pub const ALARM_B: usize = ALARM_A + crate::Reading::LEN;
        pub const ALARM_SLOT: usize = ALARM_B + crate::Reading::LEN; // u64
        /// Who sent the instruction that raised it.
        pub const ALARM_BY: usize = ALARM_SLOT + 8; // 32
        pub const CRATE: usize = ALARM_BY + 32; // MAX_CRATE
        pub const VERSION: usize = CRATE + MAX_CRATE; // MAX_VERSION
        pub const LEN: usize = VERSION + MAX_VERSION;
        /// crates.io's limit on a crate name.
        pub const MAX_CRATE: usize = 64;
        pub const MAX_VERSION: usize = 64;
        pub const SEED: &[u8] = b"artifact";
    }

    /// The first reading one seat gave of one artifact through one prover, and who asked for it:
    /// what a dependency attestation (`sol/lockfile`) counts and whom it pays. At
    /// `["reading", artifact, seat, prover]`. Never changed while it exists; its payer may close it
    /// (`CloseReading`).
    pub mod seat_reading {
        pub const MAGIC: [u8; 8] = *b"PQRSSRD2";
        pub const SENTRY: usize = 8; // 32
        pub const ARTIFACT: usize = 40; // 32
        /// [`crate::artifact_key`] of its (crate, version).
        pub const KEY: usize = 72; // 32
        pub const BUMP: usize = 104; // u8
        /// The slot it was recorded.
        pub const SLOT: usize = 112; // u64
        /// The requester of the sol-pqtlsn request the reading came from.
        pub const REQUESTER: usize = 120; // 32
        /// Who paid its rent, and may close it.
        pub const PAYER: usize = 152; // 32
        /// The reading ([`crate::Reading`]; its `seat` and `submitter` are the seat and the
        /// prover of the address).
        pub const READING: usize = 184;
        pub const LEN: usize = READING + crate::Reading::LEN;
        pub const SEED: &[u8] = b"reading";
    }
}

/// crates.io's per-version API document.
pub const SOURCE_CRATES_IO: u8 = 1;
/// OSV's advisories for one crates.io version: `POST /v1/query` with a public body naming it
/// ([`request_text`]). A sentry of this source holds OSV's pinned keys and seats (for a lockfile
/// attestation's advisory flags); it tracks and records nothing itself.
pub const SOURCE_OSV: u8 = 2;

pub const ALARM_CHANGED: u8 = 1;
pub const ALARM_REPUBLISHED: u8 = 2;

/// Refusals, as `ProgramError::Custom` codes.
pub mod refuse {
    /// An account is not what the instruction names (owner, magic, address, sentry).
    pub const ACCOUNT: u32 = 1;
    /// The request account is not a sol-pqtlsn request of the sentry's program at its own address.
    pub const NOT_REQUEST: u32 = 2;
    pub const NOT_FULFILLED: u32 = 3;
    /// Not a joint request.
    pub const POLICY: u32 = 4;
    /// The server is not the sentry's name under a pinned key.
    pub const SERVER: u32 = 5;
    pub const TEMPLATE: u32 = 6;
    /// The queries are not the ones [`crate::queries`] builds.
    pub const QUERIES: u32 = 7;
    pub const SEAT: u32 = 8;
    /// No `Date`, or one more than [`crate::FUTURE_S`] ahead of the chain clock.
    pub const DATE: u32 = 9;
    /// A `Date` older than the sentry's `max_age_s` (at `Record`).
    pub const STALE: u32 = 10;
    /// A value of the wrong form (checksum, timestamp, boolean).
    pub const VALUE: u32 = 11;
    /// The body is about another crate or version.
    pub const SUBJECT: u32 = 12;
    /// `Contradict`: the two readings agree (or are one request).
    pub const NO_CONTRADICTION: u32 = 14;
    /// A malformed instruction or term (a name, a list too long, an unknown source).
    pub const TERMS: u32 = 15;
    /// An attested seat whose measurement the terms do not list.
    pub const MEASUREMENT: u32 = 16;
    /// An attested seat of a listed measurement, appraised below the terms' floors.
    pub const FLOOR: u32 = 17;
    /// The request's submitter is not a prover the terms list.
    pub const PROVER: u32 = 18;
    /// `CloseReading` by another than the reading's payer.
    pub const NOT_PAYER: u32 = 19;
}

/// The refusal code of an [`Accept`] refusal.
#[must_use]
pub const fn refusal(r: Refusal) -> u32 {
    match r {
        Refusal::Seat => refuse::SEAT,
        Refusal::Measurement => refuse::MEASUREMENT,
        Refusal::Floor => refuse::FLOOR,
        Refusal::Prover => refuse::PROVER,
    }
}

/// A `Date` at most this far ahead of the chain clock (FEEDS.md §0.1).
pub const FUTURE_S: u64 = 60;
pub const CONTENT_TYPE: &[u8] = b"application/json";
/// The body limit of every query (a version document is about 2 kB).
pub const MAX_BODY: u32 = 1 << 14;
pub const N_QUERIES: usize = 5;
/// The longest request text [`request_text`] builds.
pub const MAX_REQUEST: usize = 512;

/// A crate name as crates.io accepts one: ASCII letters, digits, `-` and `_`, starting with a
/// letter, at most 64 bytes.
#[must_use]
pub fn valid_crate(c: &[u8]) -> bool {
    !c.is_empty()
        && c.len() <= layout::artifact::MAX_CRATE
        && c[0].is_ascii_alphabetic()
        && c.iter().all(|&b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
}

/// A semantic version's characters: nothing that needs escaping in a path or in a JSON string.
#[must_use]
pub fn valid_version(v: &[u8]) -> bool {
    !v.is_empty() && v.len() <= layout::artifact::MAX_VERSION && v.iter().all(|&b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'+'))
}

/// A DNS name the template's `Host` carries.
#[must_use]
pub fn valid_host(h: &[u8]) -> bool {
    !h.is_empty()
        && h.len() <= layout::sentry::MAX_NAME
        && h.iter().all(|&b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'-' | b'.'))
}

/// The request a reading sends, written to `out`, its length returned; `None` for a name the
/// source does not read. Its `User-Agent: pqtlsn/0.1` names the application, as crates.io's data
/// access policy asks of API clients, and nothing else.
/// * [`SOURCE_CRATES_IO`]: the GET `pqtlsn_tls::http::build_get_request` builds for
///   `https://<host>/api/v1/crates/<crate>/<version>` with no extra header;
/// * [`SOURCE_OSV`]: the POST `pqtlsn_tls::http::build_post_request` builds for
///   `https://<host>/v1/query` with no extra header and the body [`osv_body`]. The body, and so the
///   crate and version, are part of the template: a reading is about the version its template
///   names, whatever the response says.
#[must_use]
pub fn request_text(source: u8, host: &[u8], krate: &[u8], version: &[u8], out: &mut [u8]) -> Option<usize> {
    if !valid_host(host) || !valid_crate(krate) || !valid_version(version) {
        return None;
    }
    let mut body = [0u8; MAX_OSV_BODY];
    let mut len = [0u8; 3];
    let parts: [&[u8]; 10] = match source {
        SOURCE_CRATES_IO => [
            b"GET /api/v1/crates/",
            krate,
            b"/",
            version,
            b" HTTP/1.1\r\nHost: ",
            host,
            b"\r\nUser-Agent: pqtlsn/0.1\r\nAccept: */*\r\n",
            b"Connection: close\r\n\r\n",
            b"",
            b"",
        ],
        SOURCE_OSV => {
            let n = osv_body(krate, version, &mut body)?;
            // At most MAX_OSV_BODY (< 1000) bytes: three digits, no leading zero.
            let d = if n >= 100 { 3 } else { 2 };
            for (i, c) in len[..d].iter_mut().enumerate() {
                *c = b'0' + ((n / 10usize.pow((d - 1 - i) as u32)) % 10) as u8;
            }
            [
                b"POST /v1/query HTTP/1.1\r\nHost: ",
                host,
                b"\r\nUser-Agent: pqtlsn/0.1\r\nAccept: */*\r\nContent-Length: ",
                &len[..d],
                b"\r\nConnection: close\r\n\r\n",
                &body[..n],
                b"",
                b"",
                b"",
                b"",
            ]
        }
        _ => return None,
    };
    let mut at = 0;
    for p in parts {
        out.get_mut(at..at + p.len())?.copy_from_slice(p);
        at += p.len();
    }
    Some(at)
}

/// The longest [`osv_body`].
pub const MAX_OSV_BODY: usize = 256;

/// OSV's query for one crates.io version, `{"package":{"name":"<crate>","ecosystem":"crates.io"},
/// "version":"<version>"}` (no whitespace), written to `out`; the names need no JSON escaping
/// ([`valid_crate`], [`valid_version`]).
#[must_use]
pub fn osv_body(krate: &[u8], version: &[u8], out: &mut [u8]) -> Option<usize> {
    if !valid_crate(krate) || !valid_version(version) {
        return None;
    }
    let parts: [&[u8]; 5] = [b"{\"package\":{\"name\":\"", krate, b"\",\"ecosystem\":\"crates.io\"},\"version\":\"", version, b"\"}"];
    let mut at = 0;
    for p in parts {
        out.get_mut(at..at + p.len())?.copy_from_slice(p);
        at += p.len();
    }
    Some(at)
}

/// [`request_text`] in the template encoding (`pqtlsn_tls::request::encode_template` with no
/// private range): `u32 len || text || u32 0`, big-endian.
#[must_use]
pub fn encoded_template(source: u8, host: &[u8], krate: &[u8], version: &[u8], out: &mut [u8; MAX_REQUEST + 8]) -> Option<usize> {
    let n = request_text(source, host, krate, version, &mut out[4..4 + MAX_REQUEST])?;
    out[..4].copy_from_slice(&(n as u32).to_be_bytes());
    out[4 + n..8 + n].copy_from_slice(&[0; 4]);
    Some(n + 8)
}

/// The template digest a reading of (crate, version) at `host` carries.
#[must_use]
pub fn template_digest<H: Keccak>(h: &H, source: u8, host: &[u8], krate: &[u8], version: &[u8]) -> Option<[u8; 32]> {
    let mut buf = [0u8; MAX_REQUEST + 8];
    let n = encoded_template(source, host, krate, version, &mut buf)?;
    Some(pqtlsn_wire::digest::template_digest(h, &buf[..n]))
}

/// The seed of an artifact under its sentry: `Keccak(crate 0 version)`.
#[must_use]
pub fn artifact_key<H: Keccak>(h: &H, krate: &[u8], version: &[u8]) -> [u8; 32] {
    h.hashv(&[krate, &[0], version])
}

/// Query `k` of a reading, over `application/json` with a `Date` required: `/version/crate`,
/// `/version/num`, `/version/checksum` (the SHA-256 of the `.crate` file), `/version/created_at`
/// (strings) and `/version/yanked` (bool), for `k` 0 to 4.
///
/// [`SOURCE_OSV`] has one query, `/vulns/0/id` (the first advisory's id, a string, over a body of
/// at most [`MAX_OSV_RESPONSE`] bytes): a version OSV knows no advisory for is answered `{}`, an
/// authenticated absence (`pqtlsn_sol_wire::account::negative`).
#[must_use]
#[inline(never)]
pub fn query(source: u8, k: usize) -> Option<[u8; Query::SIZE]> {
    if source == SOURCE_OSV {
        return (k == 0)
            .then(|| Query::json(CONTENT_TYPE, &[Seg::Key(b"vulns"), Seg::Index(0), Seg::Key(b"id")], TYPE_STRING, MAX_OSV_RESPONSE, true).ok())
            .flatten()
            .map(|q| q.encode());
    }
    if source != SOURCE_CRATES_IO {
        return None;
    }
    let (key, ty): (&[u8], u8) = match k {
        0 => (b"crate", TYPE_STRING),
        1 => (b"num", TYPE_STRING),
        2 => (b"checksum", TYPE_STRING),
        3 => (b"created_at", TYPE_STRING),
        4 => (b"yanked", TYPE_BOOL),
        _ => return None,
    };
    Query::json(CONTENT_TYPE, &[Seg::Key(b"version"), Seg::Key(key)], ty, MAX_BODY, true).ok().map(|q| q.encode())
}

/// How many queries a reading of `source` asks ([`query`]).
#[must_use]
pub const fn n_queries(source: u8) -> usize {
    match source {
        SOURCE_CRATES_IO => N_QUERIES,
        SOURCE_OSV => 1,
        _ => 0,
    }
}

/// OSV's response limit: an answer listing many advisories is several kB per advisory.
pub const MAX_OSV_RESPONSE: u32 = 60_000;

/// Every query of a reading, in order ([`query`]); a request carries them concatenated. The
/// first [`n_queries`] are the source's (the rest zero).
#[must_use]
pub fn queries(source: u8) -> Option<[[u8; Query::SIZE]; N_QUERIES]> {
    let mut out = [[0u8; Query::SIZE]; N_QUERIES];
    if n_queries(source) == 0 {
        return None;
    }
    for (k, q) in out.iter_mut().enumerate().take(n_queries(source)) {
        *q = query(source, k)?;
    }
    Some(out)
}

/// Whether the request's query bytes (`asked`, from its first query on) are exactly the
/// [`query`]s of `source`, built one at a time (an SBF frame is 4 KiB).
#[inline(never)]
fn same_queries(source: u8, asked: &[u8], n: u8) -> bool {
    let want = n_queries(source);
    want != 0
        && usize::from(n) == want
        && (0..want).all(|k| query(source, k).is_some_and(|q| asked.get(k * Query::SIZE..(k + 1) * Query::SIZE) == Some(&q[..])))
}

/// One reading as the artifact stores it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub struct Reading {
    pub request: [u8; 32],
    /// The seat that served it (`account::request::SEAT`).
    pub seat: [u8; 32],
    pub server_id: [u8; 32],
    /// The `.crate` file's SHA-256.
    pub checksum: [u8; 32],
    /// The prover: the request's submitter, the key that committed it.
    pub submitter: [u8; 32],
    /// The version's publication time, nanoseconds since the epoch ([`parse_rfc3339`]).
    pub created: u64,
    /// The server's `Date`, unix seconds.
    pub date: u64,
    /// The slot the request concluded.
    pub slot: u64,
    pub yanked: bool,
    /// The seat's attestation as its record said when the reading was recorded, if the seat is
    /// attested (by whatever list it was accepted).
    pub appraisal: Option<Appraisal>,
}

impl Reading {
    pub const LEN: usize = 5 * 32 + 3 * 8 + 3 + 4 + 8 + 32;

    #[must_use]
    pub fn to_bytes(&self) -> [u8; Self::LEN] {
        let mut o = [0u8; Self::LEN];
        o[..32].copy_from_slice(&self.request);
        o[32..64].copy_from_slice(&self.seat);
        o[64..96].copy_from_slice(&self.server_id);
        o[96..128].copy_from_slice(&self.checksum);
        o[128..160].copy_from_slice(&self.submitter);
        o[160..168].copy_from_slice(&self.created.to_le_bytes());
        o[168..176].copy_from_slice(&self.date.to_le_bytes());
        o[176..184].copy_from_slice(&self.slot.to_le_bytes());
        o[184] = u8::from(self.yanked);
        if let Some(a) = &self.appraisal {
            o[185] = 1;
            o[186] = a.status;
            o[187..191].copy_from_slice(&a.tcb_eval.to_le_bytes());
            o[191..199].copy_from_slice(&a.tcb_date.to_le_bytes());
            o[199..231].copy_from_slice(&a.measurement);
        }
        o
    }

    #[must_use]
    pub fn from_bytes(b: &[u8]) -> Option<Self> {
        let b: &[u8; Self::LEN] = b.get(..Self::LEN)?.try_into().ok()?;
        let a32 = |at: usize| -> [u8; 32] { b[at..at + 32].try_into().unwrap_or([0; 32]) };
        let u64_at = |at: usize| u64::from_le_bytes(b[at..at + 8].try_into().unwrap_or([0; 8]));
        Some(Self {
            request: a32(0),
            seat: a32(32),
            server_id: a32(64),
            checksum: a32(96),
            submitter: a32(128),
            created: u64_at(160),
            date: u64_at(168),
            slot: u64_at(176),
            yanked: b[184] != 0,
            appraisal: (b[185] != 0).then(|| Appraisal {
                measurement: a32(199),
                tcb_date: u64_at(191) as i64,
                tcb_eval: u32::from_le_bytes(b[187..191].try_into().unwrap_or([0; 4])),
                status: b[186],
            }),
        })
    }
}

/// What a request must match to be a reading of one artifact under one sentry.
pub struct Terms<'a> {
    pub source: u8,
    /// `server_id(name, key)` of every pinned key.
    pub server_ids: &'a [[u8; 32]],
    /// The seats, measurements and provers accepted.
    pub accept: Accept<'a>,
    /// The root the base program's attestation records are read under
    /// (`pqtlsn_sol_wire::deployment::ATTEST_ROOT` on-chain).
    pub root: [u8; 32],
    pub template: [u8; 32],
    pub krate: &'a [u8],
    pub version: &'a [u8],
}

/// The accepted seats, measurements, floors and provers of the sentry account bytes `d`.
#[must_use]
pub fn accept_of(d: &[u8]) -> Option<Accept<'_>> {
    use layout::sentry as S;
    let list = |at: usize, n: usize| d.get(at..at + 32 * n.min(S::MAX_LISTED));
    Some(Accept {
        seats: list(S::SEATS, usize::from(*d.get(S::N_SEATS)?))?,
        measurements: list(S::MEASUREMENTS, usize::from(*d.get(S::N_MEASUREMENTS)?))?,
        // MAX_STATUS, MIN_TCB_EVAL and MIN_TCB_DATE are the floors' wire form, in its order.
        floors: pqtlsn_sol_wire::accept::Floors::from_bytes(d.get(S::MAX_STATUS..S::MAX_STATUS + pqtlsn_sol_wire::accept::Floors::LEN)?)?,
        provers: list(S::PROVERS, usize::from(*d.get(S::N_PROVERS)?))?,
    })
}

/// The appraisal of the seat that released `data` (a request account), from its record
/// `record` if given, under `root`.
fn appraisal(data: &[u8], record: Option<&[u8]>, root: &[u8; 32]) -> Option<Appraisal> {
    Appraisal::of_answer(data, record?, root)
}

fn hex_nibble(c: u8) -> Option<u8> {
    match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        _ => None,
    }
}

/// 64 lowercase hex digits.
#[must_use]
pub fn parse_sha256(v: &[u8]) -> Option<[u8; 32]> {
    if v.len() != 64 {
        return None;
    }
    let mut o = [0u8; 32];
    for (i, b) in o.iter_mut().enumerate() {
        *b = hex_nibble(v[2 * i])? << 4 | hex_nibble(v[2 * i + 1])?;
    }
    Some(o)
}

fn digits(v: &[u8]) -> Option<u64> {
    if v.is_empty() {
        return None;
    }
    v.iter().try_fold(0u64, |x, &b| if b.is_ascii_digit() { Some(x * 10 + u64::from(b - b'0')) } else { None })
}

/// Days from 1970-01-01 to `y-m-d` of the proleptic Gregorian calendar (Hinnant's
/// `days_from_civil`), for `y >= 1970`.
fn days_from_civil(y: u64, m: u64, d: u64) -> u64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = y / 400;
    let yoe = y - era * 400;
    let mp = (m + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// `YYYY-MM-DDTHH:MM:SS[.fraction]Z` (UTC, 1 to 9 fraction digits, years 1970 to 2500) as
/// nanoseconds since the epoch: two spellings of one instant (`.37751Z`, `.377510Z`) are one
/// value, so a reformatted timestamp is never taken for another publication.
#[must_use]
pub fn parse_rfc3339(v: &[u8]) -> Option<u64> {
    let (main, rest) = v.split_at_checked(19)?;
    let sep = |i: usize, c: u8| main[i] == c;
    if !(sep(4, b'-') && sep(7, b'-') && sep(10, b'T') && sep(13, b':') && sep(16, b':')) {
        return None;
    }
    let (y, mo, d) = (digits(&main[..4])?, digits(&main[5..7])?, digits(&main[8..10])?);
    let (h, mi, s) = (digits(&main[11..13])?, digits(&main[14..16])?, digits(&main[17..19])?);
    if !(1970..=2500).contains(&y) || !(1..=12).contains(&mo) || !(1..=31).contains(&d) || h > 23 || mi > 59 || s > 59 {
        return None;
    }
    let nanos = match rest {
        [b'Z'] => 0,
        [b'.', frac @ .., b'Z'] if (1..=9).contains(&frac.len()) => digits(frac)? * 10u64.pow(9 - frac.len() as u32),
        _ => return None,
    };
    let secs = days_from_civil(y, mo, d) * 86_400 + h * 3600 + mi * 60 + s;
    secs.checked_mul(1_000_000_000)?.checked_add(nanos)
}

/// The reading in request account bytes `data` at address `request`, under `t`; the caller has
/// checked that the account is the sentry's sol-pqtlsn program's, at its own request address, and
/// passes the base program's attestation account of the request's seat as `record` if it exists.
/// The seat and the submitter must be accepted (`t.accept`). The `Date` is checked against the
/// chain clock `now` (not ahead of it by more than [`FUTURE_S`]; with `max_age`, not older than
/// that).
pub fn reading_of(data: &[u8], request: [u8; 32], t: &Terms<'_>, record: Option<&[u8]>, now: u64, max_age: Option<u64>) -> Result<Reading, u32> {
    if t.source != SOURCE_CRATES_IO {
        return Err(refuse::TERMS);
    }
    let ans = account::answer(data).ok_or(refuse::NOT_FULFILLED)?;
    if ans.shape != account::request::SHAPE_JOINT {
        return Err(refuse::POLICY);
    }
    if !t.server_ids.contains(&ans.server_id) {
        return Err(refuse::SERVER);
    }
    if ans.template != t.template {
        return Err(refuse::TEMPLATE);
    }
    if !same_queries(t.source, ans.query, ans.n_queries) {
        return Err(refuse::QUERIES);
    }
    let submitter = arr32(data, account::request::SUBMITTER).ok_or(refuse::NOT_REQUEST)?;
    let appraisal = appraisal(data, record, &t.root);
    t.accept.answer(&ans.seat, &submitter, appraisal.as_ref()).map_err(refusal)?;
    if ans.date_unix == 0 || ans.date_unix > now.saturating_add(FUTURE_S) {
        return Err(refuse::DATE);
    }
    if max_age.is_some_and(|m| now.saturating_sub(ans.date_unix) > m) {
        return Err(refuse::STALE);
    }
    let value = |k: usize, kind: u8| account::result(data, k).filter(|r| r.code == 0 && r.kind == kind).map(|r| r.value).ok_or(refuse::VALUE);
    if value(0, TYPE_STRING)? != t.krate || value(1, TYPE_STRING)? != t.version {
        return Err(refuse::SUBJECT);
    }
    let checksum = parse_sha256(value(2, TYPE_STRING)?).ok_or(refuse::VALUE)?;
    let created = parse_rfc3339(value(3, TYPE_STRING)?).ok_or(refuse::VALUE)?;
    let yanked = match value(4, TYPE_BOOL)? {
        b"true" => true,
        b"false" => false,
        _ => return Err(refuse::VALUE),
    };
    Ok(Reading {
        request,
        seat: ans.seat,
        server_id: ans.server_id,
        checksum,
        submitter,
        created,
        date: ans.date_unix,
        slot: ans.slot,
        yanked,
        appraisal,
    })
}

/// The longest advisory id kept (OSV's are about 20 bytes: `RUSTSEC-2026-0009`,
/// `GHSA-r6v5-fh4h-64xc`).
pub const MAX_ADVISORY_ID: usize = 64;

/// An OSV advisory id as kept: ASCII letters, digits, `-`, `_`, `.`, `:`, 1 to
/// [`MAX_ADVISORY_ID`] bytes (an extracted string is undecoded: no escapes, no quotes).
#[must_use]
pub fn valid_advisory_id(v: &[u8]) -> bool {
    !v.is_empty() && v.len() <= MAX_ADVISORY_ID && v.iter().all(|&b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b':'))
}

/// One OSV reading of a crates.io version.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Advisory {
    pub request: [u8; 32],
    pub seat: [u8; 32],
    /// The request's submitter.
    pub submitter: [u8; 32],
    pub server_id: [u8; 32],
    /// The request's requester.
    pub requester: [u8; 32],
    /// The server's `Date`, unix seconds.
    pub date: u64,
    /// The slot the request concluded.
    pub slot: u64,
    /// The first advisory's id ([`valid_advisory_id`]), its length in `id_len`; `id_len` 0: OSV
    /// listed none (an authenticated absence of `/vulns/0/id` in a 200 response).
    pub id: [u8; MAX_ADVISORY_ID],
    pub id_len: u8,
}

impl Advisory {
    #[must_use]
    pub fn listed(&self) -> bool {
        self.id_len != 0
    }
}

fn arr32(d: &[u8], at: usize) -> Option<[u8; 32]> {
    d.get(at..at + 32)?.try_into().ok()
}

/// The OSV reading in request account bytes `data` at address `request`, under `t` (source
/// [`SOURCE_OSV`], `t.template` the digest of the template for the version in question; the caller
/// has checked the account is the sentry's sol-pqtlsn program's at its own request address, and
/// passes the seat's attestation account as `record` if it exists): a FULFILLED request names the
/// first advisory, an UNANSWERED one whose query `/vulns/0/id` is absent from a dated 200 says OSV
/// listed none. `t.krate` and `t.version` are not read: the template binds them.
pub fn advisory_of(data: &[u8], request: [u8; 32], t: &Terms<'_>, record: Option<&[u8]>, now: u64) -> Result<Advisory, u32> {
    use account::request as rq;
    if t.source != SOURCE_OSV {
        return Err(refuse::TERMS);
    }
    let (date, slot, id, id_len) = if let Some(ans) = account::answer(data) {
        let v = account::result(data, 0).filter(|r| r.code == 0 && r.kind == TYPE_STRING).map(|r| r.value).ok_or(refuse::VALUE)?;
        if !valid_advisory_id(v) {
            return Err(refuse::VALUE);
        }
        let mut id = [0u8; MAX_ADVISORY_ID];
        id[..v.len()].copy_from_slice(v);
        (ans.date_unix, ans.slot, id, v.len() as u8)
    } else if let Some(neg) = account::negative(data) {
        if neg.query != 0 || neg.kind != account::NegativeKind::Absent {
            return Err(refuse::VALUE);
        }
        (neg.date_unix, neg.slot, [0u8; MAX_ADVISORY_ID], 0)
    } else {
        return Err(refuse::NOT_FULFILLED);
    };
    if !rq::is_request(data) {
        return Err(refuse::NOT_REQUEST);
    }
    if data[rq::REQUEST_SHAPE] != rq::SHAPE_JOINT {
        return Err(refuse::POLICY);
    }
    let server_id = arr32(data, rq::SERVER_ID).ok_or(refuse::NOT_REQUEST)?;
    if !t.server_ids.contains(&server_id) {
        return Err(refuse::SERVER);
    }
    if arr32(data, rq::TEMPLATE) != Some(t.template) {
        return Err(refuse::TEMPLATE);
    }
    if !same_queries(t.source, data.get(rq::QUERY..).ok_or(refuse::QUERIES)?, data[rq::N_QUERIES]) {
        return Err(refuse::QUERIES);
    }
    let seat = arr32(data, rq::SEAT).ok_or(refuse::NOT_REQUEST)?;
    let submitter = arr32(data, rq::SUBMITTER).ok_or(refuse::NOT_REQUEST)?;
    t.accept.answer(&seat, &submitter, appraisal(data, record, &t.root).as_ref()).map_err(refusal)?;
    if date == 0 || date > now.saturating_add(FUTURE_S) {
        return Err(refuse::DATE);
    }
    let requester = arr32(data, rq::REQUESTER).ok_or(refuse::NOT_REQUEST)?;
    Ok(Advisory { request, seat, submitter, server_id, requester, date, slot, id, id_len })
}

/// Whether two readings of one version contradict each other: another publication time
/// ([`ALARM_REPUBLISHED`]), or one publication with two checksums ([`ALARM_CHANGED`]); 0 if they
/// agree.
#[must_use]
pub fn conflict(a: &Reading, b: &Reading) -> u8 {
    if a.created != b.created {
        ALARM_REPUBLISHED
    } else if a.checksum != b.checksum {
        ALARM_CHANGED
    } else {
        0
    }
}

/// What an artifact remembers of its readings.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct History {
    pub count: u32,
    pub first: Reading,
    pub latest: Reading,
    pub first_yanked: Option<Reading>,
}

impl History {
    /// Take reading `r`: the alarm it raises against the first reading, if any (any reading that
    /// differs from another differs from the first or is contradicted by it), and the history
    /// updated with it.
    pub fn take(&mut self, r: &Reading) -> Option<u8> {
        if self.count == 0 {
            *self = History { count: 1, first: *r, latest: *r, first_yanked: r.yanked.then_some(*r) };
            return None;
        }
        let alarm = conflict(&self.first, r);
        if r.date >= self.latest.date {
            self.latest = *r;
        }
        if r.yanked && self.first_yanked.is_none() {
            self.first_yanked = Some(*r);
        }
        self.count = self.count.saturating_add(1);
        (alarm != 0).then_some(alarm)
    }

    /// From an artifact's bytes.
    #[must_use]
    pub fn read(d: &[u8]) -> Option<Self> {
        use layout::artifact as A;
        let count = u32::from_le_bytes(d.get(A::COUNT..A::COUNT + 4)?.try_into().ok()?);
        let fy = Reading::from_bytes(d.get(A::FIRST_YANKED..)?)?;
        Some(Self {
            count,
            first: Reading::from_bytes(d.get(A::FIRST..)?)?,
            latest: Reading::from_bytes(d.get(A::LATEST..)?)?,
            first_yanked: (fy.request != [0; 32]).then_some(fy),
        })
    }

    /// Into an artifact's bytes (with the latest `yanked` value).
    pub fn write(&self, d: &mut [u8]) -> Option<()> {
        use layout::artifact as A;
        d.get_mut(A::COUNT..A::COUNT + 4)?.copy_from_slice(&self.count.to_le_bytes());
        for (at, r) in [(A::FIRST, self.first), (A::LATEST, self.latest), (A::FIRST_YANKED, self.first_yanked.unwrap_or_default())] {
            d.get_mut(at..at + Reading::LEN)?.copy_from_slice(&r.to_bytes());
        }
        *d.get_mut(A::YANKED)? = u8::from(self.latest.yanked);
        Some(())
    }
}

/// Store alarm `kind` between `stored` and `new` in artifact bytes `d`, raised by `by` at `slot`:
/// the first alarm is kept, every one is counted.
pub fn raise(d: &mut [u8], kind: u8, stored: &Reading, new: &Reading, slot: u64, by: &[u8; 32]) -> Option<()> {
    use layout::artifact as A;
    let n = u32::from_le_bytes(d.get(A::ALARM_COUNT..A::ALARM_COUNT + 4)?.try_into().ok()?);
    d.get_mut(A::ALARM_COUNT..A::ALARM_COUNT + 4)?.copy_from_slice(&n.saturating_add(1).to_le_bytes());
    if *d.get(A::ALARM)? != 0 {
        return Some(());
    }
    d[A::ALARM] = kind;
    d.get_mut(A::ALARM_A..A::ALARM_A + Reading::LEN)?.copy_from_slice(&stored.to_bytes());
    d.get_mut(A::ALARM_B..A::ALARM_B + Reading::LEN)?.copy_from_slice(&new.to_bytes());
    d.get_mut(A::ALARM_SLOT..A::ALARM_SLOT + 8)?.copy_from_slice(&slot.to_le_bytes());
    d.get_mut(A::ALARM_BY..A::ALARM_BY + 32)?.copy_from_slice(by);
    Some(())
}

/// A seat's reading as [`layout::seat_reading`] stores it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub struct SeatReading {
    pub sentry: [u8; 32],
    pub artifact: [u8; 32],
    pub key: [u8; 32],
    pub bump: u8,
    pub slot: u64,
    pub requester: [u8; 32],
    pub payer: [u8; 32],
    pub reading: Reading,
}

impl SeatReading {
    #[must_use]
    pub fn to_bytes(&self) -> [u8; layout::seat_reading::LEN] {
        use layout::seat_reading as R;
        let mut o = [0u8; R::LEN];
        o[..8].copy_from_slice(&R::MAGIC);
        o[R::SENTRY..R::SENTRY + 32].copy_from_slice(&self.sentry);
        o[R::ARTIFACT..R::ARTIFACT + 32].copy_from_slice(&self.artifact);
        o[R::KEY..R::KEY + 32].copy_from_slice(&self.key);
        o[R::BUMP] = self.bump;
        o[R::SLOT..R::SLOT + 8].copy_from_slice(&self.slot.to_le_bytes());
        o[R::REQUESTER..R::REQUESTER + 32].copy_from_slice(&self.requester);
        o[R::PAYER..R::PAYER + 32].copy_from_slice(&self.payer);
        o[R::READING..].copy_from_slice(&self.reading.to_bytes());
        o
    }

    /// From an account's bytes: `None` unless it is [`layout::seat_reading::LEN`] bytes under its
    /// magic.
    #[must_use]
    pub fn from_bytes(d: &[u8]) -> Option<Self> {
        use layout::seat_reading as R;
        if d.len() != R::LEN || d[..8] != R::MAGIC {
            return None;
        }
        let a32 = |at: usize| -> [u8; 32] { d[at..at + 32].try_into().unwrap_or([0; 32]) };
        Some(Self {
            sentry: a32(R::SENTRY),
            artifact: a32(R::ARTIFACT),
            key: a32(R::KEY),
            bump: d[R::BUMP],
            slot: u64::from_le_bytes(d[R::SLOT..R::SLOT + 8].try_into().ok()?),
            requester: a32(R::REQUESTER),
            payer: a32(R::PAYER),
            reading: Reading::from_bytes(&d[R::READING..])?,
        })
    }
}

// The panic handler is pqtlsn-sol-program's, also when this crate is a library of another program.
#[cfg(target_os = "solana")]
extern crate pqtlsn_sol_program as _;

#[cfg(target_os = "solana")]
mod program;

#[cfg(test)]
mod tests;
