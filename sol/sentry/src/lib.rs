//! A registry sentry, an example consumer of sol-pqtlsn (`docs/REGISTRY_SENTRY.md`).
//!
//! It keeps, per (crate, version), what the registry itself said in **readings**: FULFILLED
//! sol-pqtlsn joint requests whose response the chain decrypted and whose
//! values ([`queries`]) it extracted, made under a server key the sentry's admin pinned, by a seat
//! and a prover its terms accept (`pqtlsn_sol_wire::accept`): a seat listed by address, or any
//! attested seat of a listed image on a listed platform meeting the terms' floors; a prover listed,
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
//!   images, platforms, floors and provers in `pqtlsn_sol_wire::accept`'s wire form. The account is
//!   exactly as long as its name, keys and lists ([`layout::sentry::len`]);
//! * 1 `SetTerms {max_age_s u32, n_keys u8, keys, accept}` `[admin s w, sentry w, system]`: the
//!   source and the server name never change; the sentry is resized to the new keys and lists, the
//!   admin paying the rent of what it adds and taking back the rent of what it drops. Removing an
//!   image or a platform or raising a floor refuses new readings from those seats; what was
//!   recorded stays. `pqtlsn-sol measurements follow` sends it at each release and firmware roll;
//! * 2 `Track {crate_len u8, crate, version_len u8, version}` `[payer s w, sentry, artifact w,
//!   system]`, anyone: the artifact `["artifact", sentry, Keccak(crate 0 version)]`, of
//!   [`layout::artifact::len`] bytes (a slot for its first reading, and its names);
//! * 3 `Record {at}` `[caller s w, sentry, artifact w, request, results, system]`,
//!   anyone: a fresh reading ([`layout::sentry::MAX_AGE`]), compared with the first one the
//!   artifact holds. `at` ([`at_of`]) names the response of the request read and the list's
//!   per-request template digests: the program recomputes the list digest the request names and
//!   checks the artifact's template at that position, so one session's batch of readings records
//!   each artifact from its own response. `results` is the request's results account (read for a
//!   list of more than one). An attested seat's appraisal is read from the request (the one
//!   `Commit` copied there, `account::request::APPRAISAL`) and kept with the reading. A reading that becomes the latest other than the first, and a first yank that is
//!   neither the first nor the latest reading, grow the artifact by a slot
//!   ([`layout::artifact::SLOT_LEN`]), the caller paying its rent;
//! * 4 `Contradict {at_a, at_b}` `[caller s w, sentry, artifact w, request_a, request_b,
//!   results_a, results_b, system]`, anyone: any two readings, of any age, that contradict each other. The
//!   first alarm grows the artifact by the alarm's slots ([`layout::artifact::ALARM_LEN`]), the
//!   caller paying; `Record` raising one does the same.
//!
//! Nothing the sentry keeps is per seat: an application that counts seats' readings reads each
//! request itself while it is open (`sol/lockfile` `Fill`), or the artifact's first and latest
//! readings.
#![cfg_attr(target_os = "solana", no_std)]

use pqtlsn_sol_extract::{Query, Seg, TYPE_BOOL, TYPE_STRING};
use pqtlsn_sol_wire::accept::{Accept, Appraisal, Refusal};
use pqtlsn_sol_wire::account;
use pqtlsn_wire::Keccak;

/// Account layouts. Every account opens with an 8-byte magic whose last byte is its version.
pub mod layout {
    /// The sentry: what it reads and whom it trusts. A head of fixed offsets, then, exactly
    /// their lengths: the server's name, the pinned keys' server ids, the pinned keys, and the
    /// accepted seats, images, platforms, floors and provers in `pqtlsn_sol_wire::accept`'s wire form
    /// (the account's last bytes). `SetTerms` resizes it to the terms it holds.
    pub mod sentry {
        pub const MAGIC: [u8; 8] = *b"PQRSNTR4";
        pub const ADMIN: usize = 8; // 32
        /// A reading's `Date` at most this many seconds before the chain clock at `Record`.
        pub const MAX_AGE: usize = 40; // u32
        /// [`crate::SOURCE_CRATES_IO`].
        pub const SOURCE: usize = 44; // u8
        pub const BUMP: usize = 45; // u8
        pub const N_KEYS: usize = 46; // u8
        pub const NAME_LEN: usize = 47; // u8
        /// The server's name, `NAME_LEN` bytes.
        pub const NAME: usize = 48;
        pub const MAX_KEYS: usize = 8;
        /// `pqtlsn_sol_wire::accept::MAX_LISTED`: the most entries over the seats, images,
        /// platforms and provers together.
        pub const MAX_LISTED: usize = pqtlsn_sol_wire::accept::MAX_LISTED;
        pub const MAX_NAME: usize = 64;
        pub const SEED: &[u8] = b"sentry";

        /// Where `pqtlsn_wire::digest::server_id(name, key)` of each pinned key is (computed at
        /// `Init` and `SetTerms`), `n_keys x 32`, for a name of `name` bytes.
        #[must_use]
        pub const fn server_ids_at(name: usize) -> usize {
            NAME + name
        }
        /// Where the pinned keys themselves are (SHA-256 of the SubjectPublicKeyInfo, for readers),
        /// `n_keys x 32`.
        #[must_use]
        pub const fn spkis_at(name: usize, n_keys: usize) -> usize {
            server_ids_at(name) + 32 * n_keys
        }
        /// Where the accepted lists are: the rest of the account.
        #[must_use]
        pub const fn accept_at(name: usize, n_keys: usize) -> usize {
            spkis_at(name, n_keys) + 32 * n_keys
        }
        /// A sentry's bytes for a name of `name` bytes, `n_keys` keys and lists of `accept` bytes.
        #[must_use]
        pub const fn len(name: usize, n_keys: usize, accept: usize) -> usize {
            accept_at(name, n_keys) + accept
        }
    }

    /// One (crate, version) and what was read of it: a head holding its first reading, its names,
    /// then the slots it needs, in this order, each only once needed: the latest reading
    /// ([`LATEST_KEPT`], once a reading other than the first is the latest), the first yanked
    /// reading ([`FIRST_YANKED`] is [`YANK_SLOT`]: a yanked reading that is neither the first nor
    /// the latest), and the first alarm ([`ALARM`] set). Its length is exactly what these say.
    pub mod artifact {
        pub const MAGIC: [u8; 8] = *b"PQRSART5";
        pub const SENTRY: usize = 8; // 32
        pub const BUMP: usize = 40; // u8
        pub const CRATE_LEN: usize = 41; // u8
        pub const VERSION_LEN: usize = 42; // u8
        /// 0, or the kind of the first alarm raised ([`crate::ALARM_CHANGED`],
        /// [`crate::ALARM_REPUBLISHED`]); it is never cleared. Its slot exists while it is set.
        pub const ALARM: usize = 43; // u8
        /// The `yanked` value of the latest reading.
        pub const YANKED: usize = 44; // u8
        /// 1 once the latest reading is not the first: its slot exists. 0: the latest is the first.
        pub const LATEST_KEPT: usize = 45; // u8
        /// Where the first reading with `yanked` true is: [`YANK_NONE`], [`YANK_FIRST`],
        /// [`YANK_LATEST`] (the latest slot holds it) or [`YANK_SLOT`] (its own slot).
        pub const FIRST_YANKED: usize = 46; // u8
        pub const COUNT: usize = 48; // u32, readings recorded
        pub const ALARM_COUNT: usize = 52; // u32, contradictions found (the first is kept)
        /// The first reading recorded ([`crate::Reading`], [`crate::Reading::LEN`] bytes).
        pub const FIRST: usize = 56;
        /// The crate's name, then the version's, exactly their lengths.
        pub const NAMES: usize = FIRST + crate::Reading::LEN;
        /// A reading's slot (the latest, the first yanked).
        pub const SLOT_LEN: usize = crate::Reading::LEN;
        /// The first alarm's two readings (the stored one first), its slot u64 and who raised it
        /// (32).
        pub const ALARM_LEN: usize = 2 * crate::Reading::LEN + 8 + 32;
        pub const YANK_NONE: u8 = 0;
        pub const YANK_FIRST: u8 = 1;
        pub const YANK_LATEST: u8 = 2;
        pub const YANK_SLOT: u8 = 3;
        /// crates.io's limit on a crate name.
        pub const MAX_CRATE: usize = 64;
        pub const MAX_VERSION: usize = 64;
        pub const SEED: &[u8] = b"artifact";

        /// The slots an artifact has, as its head says.
        #[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
        pub struct Slots {
            pub latest: bool,
            /// [`YANK_NONE`] to [`YANK_SLOT`].
            pub yank: u8,
            pub alarm: bool,
        }

        impl Slots {
            /// What artifact bytes `d`'s head says; `None` for short bytes or a marker no artifact has.
            #[must_use]
            pub fn of(d: &[u8]) -> Option<Self> {
                let (l, y) = (*d.get(LATEST_KEPT)?, *d.get(FIRST_YANKED)?);
                (l <= 1 && y <= YANK_SLOT && (y != YANK_LATEST || l == 1)).then_some(Self { latest: l == 1, yank: y, alarm: *d.get(ALARM)? != 0 })
            }
            /// Where the latest reading's slot is, for names of `names` bytes.
            #[must_use]
            pub const fn latest_at(names: usize) -> usize {
                NAMES + names
            }
            /// Where the first yanked reading's own slot is.
            #[must_use]
            pub const fn yank_at(&self, names: usize) -> usize {
                Self::latest_at(names) + if self.latest { SLOT_LEN } else { 0 }
            }
            /// Where the first alarm is.
            #[must_use]
            pub const fn alarm_at(&self, names: usize) -> usize {
                self.yank_at(names) + if self.yank == YANK_SLOT { SLOT_LEN } else { 0 }
            }
            /// The artifact's bytes with these slots.
            #[must_use]
            pub const fn len(&self, names: usize) -> usize {
                self.alarm_at(names) + if self.alarm { ALARM_LEN } else { 0 }
            }
        }

        /// A new artifact's bytes (no reading yet), for names of `names` bytes.
        #[must_use]
        pub const fn len(names: usize) -> usize {
            NAMES + names
        }
    }
}

/// crates.io's per-version API document.
pub const SOURCE_CRATES_IO: u8 = 1;
/// OSV's advisories for a list of crates.io versions in one session: `POST /v1/querybatch` with a
/// public body naming them ([`osv_batch_body`]), read by list queries ([`osv_batch_query`]). A
/// sentry of this source holds OSV's pinned keys and seats (for a lockfile attestation's advisory
/// readings); it tracks and records nothing itself.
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
    /// An attested seat whose image the terms do not list.
    pub const IMAGE: u32 = 16;
    /// An attested seat of a listed image on a platform the terms do not list.
    pub const PLATFORM: u32 = 20;
    /// An attested seat of a listed image on a listed platform, appraised below the terms' floors.
    pub const FLOOR: u32 = 17;
    /// The request's submitter is not a prover the terms list.
    pub const PROVER: u32 = 18;
    /// The request has no whole response at the index read in which every query matched
    /// (`account::response`), or the results account is not the request's.
    pub const NO_RESPONSE: u32 = 19;
}

/// The refusal code of an [`Accept`] refusal.
#[must_use]
pub const fn refusal(r: Refusal) -> u32 {
    match r {
        Refusal::Seat => refuse::SEAT,
        Refusal::Image => refuse::IMAGE,
        Refusal::Platform => refuse::PLATFORM,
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

/// The request a crates.io reading sends ([`SOURCE_CRATES_IO`]), written to `out`, its length
/// returned; `None` for another source or a name it does not read: the GET
/// `pqtlsn_tls::http::build_get_request` builds for `https://<host>/api/v1/crates/<crate>/<version>`
/// with no extra header. Its `User-Agent: pqtlsn/0.1` names the application, as crates.io's data
/// access policy asks of API clients, and nothing else.
#[must_use]
pub fn request_text(source: u8, host: &[u8], krate: &[u8], version: &[u8], out: &mut [u8]) -> Option<usize> {
    request_text_at(source, host, krate, version, true, out)
}

/// [`request_text`] as a request of a batch's list at its position: the list's last as it is, an
/// earlier one without its `Connection: close` line (`last` false). A seat takes a list only so
/// (`pqtlsn_tls::request::check_requests`: every request before the last carries no `Connection`
/// header), the client builds the earlier ones so (`pqtlsn_cli::notarize::mpc_requests`), and a
/// list's digest is of those templates: a response at an index before the last carries this form.
#[must_use]
pub fn request_text_at(source: u8, host: &[u8], krate: &[u8], version: &[u8], last: bool, out: &mut [u8]) -> Option<usize> {
    if source != SOURCE_CRATES_IO || !valid_host(host) || !valid_crate(krate) || !valid_version(version) {
        return None;
    }
    let close: &[u8] = if last { b"Connection: close\r\n\r\n" } else { b"\r\n" };
    let parts: [&[u8]; 8] =
        [b"GET /api/v1/crates/", krate, b"/", version, b" HTTP/1.1\r\nHost: ", host, b"\r\nUser-Agent: pqtlsn/0.1\r\nAccept: */*\r\n", close];
    let mut at = 0;
    for p in parts {
        out.get_mut(at..at + p.len())?.copy_from_slice(p);
        at += p.len();
    }
    Some(at)
}

/// The start of an OSV batch's body and of its first query.
const OSV_BATCH_START: &[u8] = b"{\"queries\":[{\"package\":{\"purl\":\"pkg:cargo/";
/// Between two queries.
const OSV_BATCH_NEXT: &[u8] = b"\"}},{\"package\":{\"purl\":\"pkg:cargo/";
/// After the last query.
const OSV_BATCH_END: &[u8] = b"\"}}]}";

/// The body of an OSV batch reading of `entries` (crate, version), in order, handed to `emit` piece
/// by piece (no piece allocated: the names are borrowed): `{"queries":[{"package":{"purl":
/// "pkg:cargo/<crate>@<version>"}},...]}`, no whitespace, a `+` of a version written `%2B` (purl's
/// encoding of it). Query *k* is entry *k*. `None` (after some pieces) for no entry, or a name the
/// sentry does not read ([`valid_crate`], [`valid_version`]: neither needs JSON escaping, and `+` is
/// the only version character a purl encodes).
pub fn osv_batch_body<'a, I, F>(entries: I, mut emit: F) -> Option<()>
where
    I: IntoIterator<Item = (&'a [u8], &'a [u8])>,
    F: FnMut(&'a [u8]),
{
    let mut first = true;
    for (krate, version) in entries {
        if !valid_crate(krate) || !valid_version(version) {
            return None;
        }
        emit(if first { OSV_BATCH_START } else { OSV_BATCH_NEXT });
        first = false;
        emit(krate);
        emit(b"@");
        let mut rest = version;
        while let Some(k) = rest.iter().position(|&b| b == b'+') {
            emit(&rest[..k]);
            emit(b"%2B");
            rest = &rest[k + 1..];
        }
        emit(rest);
    }
    if first {
        return None;
    }
    emit(OSV_BATCH_END);
    Some(())
}

/// Bytes of [`osv_batch_body`] for `entries`.
#[must_use]
pub fn osv_batch_body_len<'a>(entries: impl IntoIterator<Item = (&'a [u8], &'a [u8])>) -> Option<usize> {
    let mut n = 0usize;
    osv_batch_body(entries, |p| n += p.len())?;
    Some(n)
}

/// The longest [`osv_batch_head`].
pub const MAX_BATCH_HEAD: usize = 160;

/// The request line and headers of an OSV batch reading with a body of `body_len` bytes, into
/// `out`: the POST `pqtlsn_tls::http::build_post_request` builds for `https://<host>/v1/querybatch`
/// with no extra header.
#[must_use]
pub fn osv_batch_head(host: &[u8], body_len: usize, out: &mut [u8; MAX_BATCH_HEAD]) -> Option<usize> {
    if !valid_host(host) || body_len == 0 || body_len > MAX_BATCH_TEMPLATE {
        return None;
    }
    let mut digits = [0u8; 5];
    let mut d = 0;
    let mut v = body_len;
    while v > 0 || d == 0 {
        digits[4 - d] = b'0' + (v % 10) as u8;
        v /= 10;
        d += 1;
    }
    let parts: [&[u8]; 5] = [
        b"POST /v1/querybatch HTTP/1.1\r\nHost: ",
        host,
        b"\r\nUser-Agent: pqtlsn/0.1\r\nAccept: */*\r\nContent-Length: ",
        &digits[5 - d..],
        b"\r\nConnection: close\r\n\r\n",
    ];
    let mut at = 0;
    for p in parts {
        out.get_mut(at..at + p.len())?.copy_from_slice(p);
        at += p.len();
    }
    Some(at)
}

/// The longest batch request text: one request record (`pqtlsn_wire::records::MAX_REQUEST_RECORD`).
pub const MAX_BATCH_TEMPLATE: usize = pqtlsn_wire::records::MAX_REQUEST_RECORD;

/// Every piece hashed for the template digest of an OSV batch reading of `entries` at `host`, in
/// order, handed to `emit` (`pqtlsn_wire::digest::template_digest` of the encoded request `u32 len
/// || head || body || u32 0`: the domain, the length, the head ([`osv_batch_head`], written into
/// `head`), the body's pieces ([`osv_batch_body`]), four zeros), so that a program hashes them in
/// one call from wherever it keeps the piece list. `None` for what [`osv_batch_body`] refuses or a
/// request longer than [`MAX_BATCH_TEMPLATE`].
pub fn osv_batch_template<'a, I, F>(host: &[u8], entries: I, head: &'a mut [u8; MAX_BATCH_HEAD], len: &'a mut [u8; 4], mut emit: F) -> Option<()>
where
    I: IntoIterator<Item = (&'a [u8], &'a [u8])> + Clone,
    F: FnMut(&'a [u8]),
{
    let body = osv_batch_body_len(entries.clone())?;
    let h = osv_batch_head(host, body, head)?;
    let text = h.checked_add(body).filter(|&n| n <= MAX_BATCH_TEMPLATE)?;
    *len = u32::try_from(text).ok()?.to_be_bytes();
    emit(pqtlsn_wire::digest::TEMPLATE_DOMAIN);
    emit(&len[..]);
    emit(&head[..h]);
    osv_batch_body(entries, &mut emit)?;
    emit(&[0; 4]);
    Some(())
}

/// [`request_text`] in the template encoding (`pqtlsn_tls::request::encode_template` with no
/// private range): `u32 len || text || u32 0`, big-endian (crates.io readings).
#[must_use]
pub fn encoded_template(source: u8, host: &[u8], krate: &[u8], version: &[u8], out: &mut [u8; MAX_REQUEST + 8]) -> Option<usize> {
    encoded_template_at(source, host, krate, version, true, out)
}

/// [`encoded_template`] of [`request_text_at`].
#[must_use]
pub fn encoded_template_at(source: u8, host: &[u8], krate: &[u8], version: &[u8], last: bool, out: &mut [u8; MAX_REQUEST + 8]) -> Option<usize> {
    let n = request_text_at(source, host, krate, version, last, &mut out[4..4 + MAX_REQUEST])?;
    out[..4].copy_from_slice(&(n as u32).to_be_bytes());
    out[4 + n..8 + n].copy_from_slice(&[0; 4]);
    Some(n + 8)
}

/// The template digest a reading of (crate, version) at `host` carries.
#[must_use]
pub fn template_digest<H: Keccak>(h: &H, source: u8, host: &[u8], krate: &[u8], version: &[u8]) -> Option<[u8; 32]> {
    template_digest_at(h, source, host, krate, version, true)
}

/// The template digest a reading of (crate, version) at `host` carries at its position in a
/// batch's list ([`request_text_at`]): `last` true for the list's last (and a request of one).
#[must_use]
pub fn template_digest_at<H: Keccak>(h: &H, source: u8, host: &[u8], krate: &[u8], version: &[u8], last: bool) -> Option<[u8; 32]> {
    let mut buf = [0u8; MAX_REQUEST + 8];
    let n = encoded_template_at(source, host, krate, version, last, &mut buf)?;
    Some(pqtlsn_wire::digest::template_digest(h, &buf[..n]))
}

/// The seed of an artifact under its sentry: `Keccak(crate 0 version)`.
#[must_use]
pub fn artifact_key<H: Keccak>(h: &H, krate: &[u8], version: &[u8]) -> [u8; 32] {
    h.hashv(&[krate, &[0], version])
}

/// Query `k` of a crates.io reading, over `application/json` with a `Date` required:
/// `/version/crate`, `/version/num`, `/version/checksum` (the SHA-256 of the `.crate` file),
/// `/version/created_at` (strings) and `/version/yanked` (bool), for `k` 0 to 4.
#[must_use]
#[inline(never)]
pub fn query(source: u8, k: usize) -> Option<[u8; Query::SIZE]> {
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

/// How many queries a reading of `source` asks ([`query`]); an OSV batch asks a list of its own
/// ([`osv_batch_ranges`]).
#[must_use]
pub const fn n_queries(source: u8) -> usize {
    match source {
        SOURCE_CRATES_IO => N_QUERIES,
        _ => 0,
    }
}

/// OSV's response limit for a batch (its answer lists ids and dates only, about 70 bytes an
/// advisory).
pub const MAX_OSV_RESPONSE: u32 = 60_000;

/// List query `/results/*/vulns/0/id` over the results `first .. first + count` of an OSV batch:
/// each result's first advisory id (a string), the absent ones authenticated negatives
/// (`pqtlsn_sol_extract::EXTRACT_EACH`), over `application/json` with a `Date` required.
#[must_use]
#[inline(never)]
pub fn osv_batch_query(first: u32, count: u16) -> Option<[u8; Query::SIZE]> {
    let path = [Seg::Key(b"results"), Seg::Each, Seg::Key(b"vulns"), Seg::Index(0), Seg::Key(b"id")];
    Query::each(CONTENT_TYPE, &path, first, count, TYPE_STRING, MAX_OSV_RESPONSE, true).ok().map(|q| q.encode())
}

/// The output room of one list query: 128 bytes less its 2-byte count.
pub const LIST_ROOM: usize = pqtlsn_sol_extract::MAX_VALUE - 2;

/// Whether the request's query bytes (`asked`, from its first query on, `n` of them) are list
/// queries ([`osv_batch_query`]) whose ranges tile the batch's `entries` results, in order from 0.
#[inline(never)]
fn osv_batch_queries_ok(asked: &[u8], n: u8, entries: usize) -> bool {
    use pqtlsn_sol_wire::account::request::{MAX_QUERIES, QUERY_STRIDE};
    let n = usize::from(n);
    if n == 0 || n > MAX_QUERIES {
        return false;
    }
    let mut next = 0usize;
    for k in 0..n {
        let Some(bytes) = asked.get(k * QUERY_STRIDE..k * QUERY_STRIDE + Query::SIZE) else { return false };
        let Ok(q) = Query::decode(bytes) else { return false };
        if q.range_offset as usize != next || osv_batch_query(q.range_offset, q.range_len).as_ref().map(|w| &w[..]) != Some(bytes) {
            return false;
        }
        next += usize::from(q.range_len);
    }
    next == entries
}

/// The ranges a batch of `entries` results is read in, each `(first, count)`: at most
/// `MAX_QUERIES` (8) contiguous ranges from 0, each one's expected items (`expected[i]`: the length
/// of result *i*'s first advisory id as the reader's ordinary poll saw it, 0 for none) fitting
/// [`LIST_ROOM`] with `slack` bytes to spare. `None` if they cannot.
#[must_use]
pub fn osv_batch_ranges(expected: &[usize], slack: usize) -> Option<Ranges> {
    let mut out = Ranges::default();
    let room = LIST_ROOM.checked_sub(slack)?;
    let (mut start, mut used) = (0usize, 0usize);
    for (i, &len) in expected.iter().enumerate() {
        let item = if len == 0 { 0 } else { 3 + len };
        if item > room {
            return None;
        }
        // A range ends where the next item would not fit, or at 65,535 results.
        if used + item > room || i - start == usize::from(u16::MAX) {
            out.push(start as u32, (i - start) as u16)?;
            (start, used) = (i, 0);
        }
        used += item;
    }
    if expected.is_empty() {
        return None;
    }
    out.push(start as u32, (expected.len() - start) as u16)?;
    Some(out)
}

/// The ranges of a batch's list queries ([`osv_batch_ranges`]), at most `MAX_QUERIES`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Ranges {
    n: usize,
    r: [(u32, u16); pqtlsn_sol_wire::account::request::MAX_QUERIES],
}

impl Ranges {
    /// Add one; `None` past `MAX_QUERIES`.
    pub fn push(&mut self, first: u32, count: u16) -> Option<()> {
        *self.r.get_mut(self.n)? = (first, count);
        self.n += 1;
        Some(())
    }
    #[must_use]
    pub fn as_slice(&self) -> &[(u32, u16)] {
        &self.r[..self.n]
    }
}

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
    /// The appraisal the reading's answer was committed under (the request's copy), if the seat
    /// was attested (by whatever list it was accepted), its machine's PPID hash included: an
    /// application that counts readings counts what [`Accept::seat`] makes of the seat and this
    /// (its address if it lists the seat, else its machine), so two seat identities of one TDX
    /// host are one machine.
    pub appraisal: Option<Appraisal>,
}

impl Reading {
    pub const LEN: usize = 5 * 32 + 3 * 8 + 1 + Appraisal::KEPT_LEN;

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
        o[185..].copy_from_slice(&Appraisal::keep(self.appraisal.as_ref()));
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
            appraisal: Appraisal::kept(&b[185..]),
        })
    }
}

/// Which response of a request a reading is: response `index` of the list whose per-request
/// template digests are `digests` (one for a single request), read from the request account and
/// its results account `results`, the address the caller read it at and its data (taken only at
/// the address derived for the request, `account::response`; not read for a single request).
#[derive(Clone, Copy, Debug)]
pub struct At<'a> {
    pub index: usize,
    pub digests: &'a [[u8; 32]],
    pub results: account::Results<'a>,
}

/// What [`at_of`] reads: the index, the per-request template digests, and the bytes after them.
pub type AtData<'a> = (usize, &'a [[u8; 32]], &'a [u8]);

/// The response an instruction reads, as its data carries it: `index u8 ‖ n u8 ‖ n` per-request
/// template digests of 32 bytes (1 to `MAX_REQUESTS`, `index < n`); the index, the digests and the
/// bytes after them. `None` for anything else.
#[must_use]
pub fn at_of(d: &[u8]) -> Option<AtData<'_>> {
    let (&index, rest) = d.split_first()?;
    let (&n, rest) = rest.split_first()?;
    let (index, n) = (usize::from(index), usize::from(n));
    if n == 0 || n > pqtlsn_wire::records::MAX_REQUESTS || index >= n || rest.len() < 32 * n {
        return None;
    }
    let (list, rest) = rest.split_at(32 * n);
    Some((index, list.as_chunks::<32>().0, rest))
}

/// What a request must match to be a reading of one artifact under one sentry.
pub struct Terms<'a> {
    pub source: u8,
    /// `server_id(name, key)` of every pinned key, 32 bytes each.
    pub server_ids: &'a [u8],
    /// The seats, images, platforms and provers accepted.
    pub accept: Accept<'a>,
    /// The root the base program's attestation records are read under
    /// (`pqtlsn_sol_wire::deployment::ATTEST_ROOT` on-chain).
    pub root: [u8; 32],
    /// The template digest of the reading as a list's last request, or a request of one
    /// ([`template_digest`]; an OSV batch reading: the batch's).
    pub template: [u8; 32],
    /// The same reading as an earlier request of a batch's list ([`template_digest_at`], `last`
    /// false): what a response at an index before the list's last carries (crates.io readings).
    pub template_kept: [u8; 32],
    pub krate: &'a [u8],
    pub version: &'a [u8],
}

/// Read access to a sentry's bytes ([`layout::sentry`]), checked by [`SentryView::new`].
#[derive(Clone, Copy, Debug)]
pub struct SentryView<'a> {
    d: &'a [u8],
    accept: Accept<'a>,
}

impl<'a> SentryView<'a> {
    /// `None` unless `d` is a sentry: its magic, a name and 1 to `MAX_KEYS` keys, and accepted
    /// lists that are exactly the rest of it.
    #[must_use]
    pub fn new(d: &'a [u8]) -> Option<Self> {
        use layout::sentry as S;
        if d.get(..8)? != S::MAGIC {
            return None;
        }
        let (name, nk) = (usize::from(*d.get(S::NAME_LEN)?), usize::from(*d.get(S::N_KEYS)?));
        if name > S::MAX_NAME || nk == 0 || nk > S::MAX_KEYS {
            return None;
        }
        let accept = Accept::kept(d.get(S::accept_at(name, nk)..)?)?;
        Some(Self { d, accept })
    }
    #[must_use]
    pub fn admin(&self) -> [u8; 32] {
        arr32(self.d, layout::sentry::ADMIN).unwrap_or([0; 32])
    }
    #[must_use]
    pub fn source(&self) -> u8 {
        self.d[layout::sentry::SOURCE]
    }
    #[must_use]
    pub fn max_age(&self) -> u32 {
        u32::from_le_bytes(self.d[layout::sentry::MAX_AGE..layout::sentry::MAX_AGE + 4].try_into().unwrap_or([0; 4]))
    }
    /// The server's name.
    #[must_use]
    pub fn name(&self) -> &'a [u8] {
        &self.d[layout::sentry::NAME..layout::sentry::NAME + usize::from(self.d[layout::sentry::NAME_LEN])]
    }
    #[must_use]
    pub fn n_keys(&self) -> usize {
        usize::from(self.d[layout::sentry::N_KEYS])
    }
    /// `server_id(name, key)` of each pinned key, 32 bytes each.
    #[must_use]
    pub fn server_ids(&self) -> &'a [u8] {
        let at = layout::sentry::server_ids_at(self.name().len());
        &self.d[at..at + 32 * self.n_keys()]
    }
    /// The pinned keys (SHA-256 of each SubjectPublicKeyInfo), 32 bytes each.
    #[must_use]
    pub fn spkis(&self) -> &'a [u8] {
        let at = layout::sentry::spkis_at(self.name().len(), self.n_keys());
        &self.d[at..at + 32 * self.n_keys()]
    }
    /// The accepted seats, images, platforms, floors and provers.
    #[must_use]
    pub fn accept(&self) -> Accept<'a> {
        self.accept
    }
}

/// The appraisal the answer of `data` (a request account) was committed under, under `root`.
fn appraisal(data: &[u8], root: &[u8; 32]) -> Option<Appraisal> {
    Appraisal::of_answer(data, root)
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

/// The reading in response `at` of the request account bytes `data` at address `request`, under
/// `t`; the caller has checked that the account is the sentry's sol-pqtlsn program's
/// ([`pqtlsn_sol_wire::deployment::BASE_PROGRAM`]), at its own request address, and that
/// `at.results` is that program's account, whose address `account::response` derives with `sha`
/// (`SHA-256`) and compares. The request's
/// list digest must be [`pqtlsn_wire::digest::requests_digest`] of `at.digests` and the digest at
/// `at.index` the template of `t`'s (crate, version): the response is the server's answer to that
/// request, whatever the other requests of the list asked. The seat and the submitter must be
/// accepted (`t.accept`). The response's `Date` is checked against the chain clock `now` (not
/// ahead of it by more than [`FUTURE_S`]; with `max_age`, not older than that).
#[allow(clippy::too_many_arguments)]
pub fn reading_of<H: Keccak, S: account::Sha256>(
    h: &H,
    sha: &S,
    data: &[u8],
    request: [u8; 32],
    t: &Terms<'_>,
    at: &At<'_>,
    now: u64,
    max_age: Option<u64>,
) -> Result<Reading, u32> {
    use account::request as rq;
    if t.source != SOURCE_CRATES_IO {
        return Err(refuse::TERMS);
    }
    let resp = account::response(sha, &pqtlsn_sol_wire::deployment::BASE_PROGRAM, data, &request, at.results, at.index).ok_or(refuse::NO_RESPONSE)?;
    if data.get(rq::REQUEST_SHAPE) != Some(&rq::SHAPE_JOINT) {
        return Err(refuse::POLICY);
    }
    let server_id = arr32(data, rq::SERVER_ID).ok_or(refuse::NOT_REQUEST)?;
    if !pqtlsn_sol_wire::accept::listed(t.server_ids, &server_id) {
        return Err(refuse::SERVER);
    }
    // The response's template is the reading's in its place in the list: the last as it is, an
    // earlier one without `Connection: close` (`template_digest_at`).
    let template = if at.index + 1 == at.digests.len() { &t.template } else { &t.template_kept };
    if pqtlsn_wire::digest::requests_digest(h, at.digests) != arr32(data, rq::TEMPLATE) || at.digests.get(at.index) != Some(template) {
        return Err(refuse::TEMPLATE);
    }
    if !same_queries(t.source, data.get(rq::QUERY..).ok_or(refuse::NOT_REQUEST)?, *data.get(rq::N_QUERIES).ok_or(refuse::NOT_REQUEST)?) {
        return Err(refuse::QUERIES);
    }
    let seat = arr32(data, rq::SEAT).ok_or(refuse::NOT_REQUEST)?;
    let submitter = arr32(data, rq::SUBMITTER).ok_or(refuse::NOT_REQUEST)?;
    let appraisal = appraisal(data, &t.root);
    t.accept.answer(&seat, &submitter, appraisal.as_ref()).map_err(refusal)?;
    if resp.date_unix == 0 || resp.date_unix > now.saturating_add(FUTURE_S) {
        return Err(refuse::DATE);
    }
    if max_age.is_some_and(|m| now.saturating_sub(resp.date_unix) > m) {
        return Err(refuse::STALE);
    }
    let value = |k: usize, kind: u8| resp.value(k).filter(|r| r.code == 0 && r.kind == kind).map(|r| r.value).ok_or(refuse::VALUE);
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
    Ok(Reading { request, seat, server_id, checksum, submitter, created, date: resp.date_unix, slot: resp.slot, yanked, appraisal })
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

/// One OSV batch reading ([`batch_of`]): who served and proved it, and when.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Batch {
    pub request: [u8; 32],
    pub seat: [u8; 32],
    /// What the seat counts as under the terms that took it ([`Accept::seat`]): its address if
    /// listed, its machine's PPID hash if accepted by its image and platform.
    pub counts_as: [u8; 32],
    /// The request's submitter.
    pub submitter: [u8; 32],
    pub server_id: [u8; 32],
    /// The request's requester.
    pub requester: [u8; 32],
    /// The server's `Date`, unix seconds.
    pub date: u64,
    /// The slot the request concluded.
    pub slot: u64,
}

fn arr32(d: &[u8], at: usize) -> Option<[u8; 32]> {
    d.get(at..at + 32)?.try_into().ok()
}

/// The items of list result `v` (one query's output): its element count, then each `(index,
/// value)`; `None` unless well formed, the indices strictly increasing within `first .. first +
/// count`.
fn list_items(v: &[u8], first: u32, count: u16) -> Option<(u16, impl Iterator<Item = (u32, &[u8])>)> {
    let n = u16::from_le_bytes(v.get(..2)?.try_into().ok()?);
    // Walk once to check the form, so the iterator below cannot meet a malformed item.
    let (mut at, mut prev) = (2usize, None::<u32>);
    while at < v.len() {
        let ix = u32::from(u16::from_le_bytes(v.get(at..at + 2)?.try_into().ok()?));
        let len = usize::from(*v.get(at + 2)?);
        v.get(at + 3..at + 3 + len)?;
        if ix < first || ix >= first + u32::from(count) || prev.is_some_and(|p| ix <= p) {
            return None;
        }
        (prev, at) = (Some(ix), at + 3 + len);
    }
    let mut at = 2usize;
    Some((
        n,
        core::iter::from_fn(move || {
            let ix = u32::from(u16::from_le_bytes(v.get(at..at + 2)?.try_into().ok()?));
            let len = usize::from(*v.get(at + 2)?);
            let item = v.get(at + 3..at + 3 + len)?;
            at += 3 + len;
            Some((ix, item))
        }),
    ))
}

/// The OSV batch reading in request account bytes `data` at address `request`, under `t` (source
/// [`SOURCE_OSV`]; `t.template` the digest of the batch of `entries` versions the caller expects,
/// [`osv_batch_template`]; the caller has checked the account is the sentry's sol-pqtlsn program's
/// at its own request address):
/// FULFILLED, its queries list queries tiling the `entries` results ([`osv_batch_query`]), each
/// answer counting exactly `entries` results and naming advisory ids ([`valid_advisory_id`]). Read
/// each result with [`batch_hit`]. `t.krate` and `t.version` are not read: the template binds the
/// versions.
pub fn batch_of(data: &[u8], request: [u8; 32], t: &Terms<'_>, now: u64, entries: usize) -> Result<Batch, u32> {
    use account::request as rq;
    if t.source != SOURCE_OSV {
        return Err(refuse::TERMS);
    }
    let ans = account::answer(data).ok_or(refuse::NOT_FULFILLED)?;
    if ans.shape != rq::SHAPE_JOINT {
        return Err(refuse::POLICY);
    }
    if !pqtlsn_sol_wire::accept::listed(t.server_ids, &ans.server_id) {
        return Err(refuse::SERVER);
    }
    if ans.template != t.template {
        return Err(refuse::TEMPLATE);
    }
    if !osv_batch_queries_ok(ans.query, ans.n_queries, entries) {
        return Err(refuse::QUERIES);
    }
    let submitter = arr32(data, rq::SUBMITTER).ok_or(refuse::NOT_REQUEST)?;
    let counts_as = t.accept.answer(&ans.seat, &submitter, appraisal(data, &t.root).as_ref()).map_err(refusal)?;
    if ans.date_unix == 0 || ans.date_unix > now.saturating_add(FUTURE_S) {
        return Err(refuse::DATE);
    }
    for k in 0..usize::from(ans.n_queries) {
        let r = account::result(data, k).filter(|r| r.code == 0 && r.kind == pqtlsn_sol_extract::TYPE_LIST).ok_or(refuse::VALUE)?;
        let (first, count) = query_range(ans.query, k).ok_or(refuse::QUERIES)?;
        let (n, mut items) = list_items(r.value, first, count).ok_or(refuse::VALUE)?;
        if usize::from(n) != entries || !items.all(|(_, id)| valid_advisory_id(id)) {
            return Err(refuse::VALUE);
        }
    }
    Ok(Batch {
        request,
        seat: ans.seat,
        counts_as,
        submitter,
        server_id: ans.server_id,
        requester: ans.requester,
        date: ans.date_unix,
        slot: ans.slot,
    })
}

/// The range of list query `k` of a request's queries (`asked`, from its first on).
fn query_range(asked: &[u8], k: usize) -> Option<(u32, u16)> {
    use pqtlsn_sol_wire::account::request::QUERY_STRIDE;
    let q = Query::decode(asked.get(k * QUERY_STRIDE..k * QUERY_STRIDE + Query::SIZE)?).ok()?;
    Some((q.range_offset, q.range_len))
}

/// Every advisory a batch reading [`batch_of`] accepted names, in order, handed to `f` as (result
/// index, first advisory id), in one pass; the results it does not name are its negatives.
pub fn batch_hits(data: &[u8], mut f: impl FnMut(u32, &[u8])) -> Result<(), u32> {
    let ans = account::answer(data).ok_or(refuse::NOT_FULFILLED)?;
    for k in 0..usize::from(ans.n_queries) {
        let (first, count) = query_range(ans.query, k).ok_or(refuse::QUERIES)?;
        let r = account::result(data, k).ok_or(refuse::VALUE)?;
        let (_, items) = list_items(r.value, first, count).ok_or(refuse::VALUE)?;
        for (ix, id) in items {
            f(ix, id);
        }
    }
    Ok(())
}

/// Result `i` of a batch reading [`batch_of`] accepted: OSV's first advisory id for version `i` of
/// the batch, or `None` for none listed (an authenticated negative). `Err` for an index past the
/// batch or a malformed account.
pub fn batch_hit(data: &[u8], i: usize) -> Result<Option<&[u8]>, u32> {
    let ans = account::answer(data).ok_or(refuse::NOT_FULFILLED)?;
    let i = u32::try_from(i).map_err(|_| refuse::VALUE)?;
    for k in 0..usize::from(ans.n_queries) {
        let (first, count) = query_range(ans.query, k).ok_or(refuse::QUERIES)?;
        if i < first || i >= first + u32::from(count) {
            continue;
        }
        let r = account::result(data, k).ok_or(refuse::VALUE)?;
        let (_, mut items) = list_items(r.value, first, count).ok_or(refuse::VALUE)?;
        return Ok(items.find(|&(ix, _)| ix == i).map(|(_, id)| id));
    }
    Err(refuse::VALUE)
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

    /// From an artifact's bytes ([`layout::artifact`]): the latest is the first unless its slot is
    /// kept; the first yanked is wherever the head says.
    #[must_use]
    pub fn read(d: &[u8]) -> Option<Self> {
        use layout::artifact as A;
        let (slots, names) = (A::Slots::of(d)?, names_len(d)?);
        let count = u32::from_le_bytes(d.get(A::COUNT..A::COUNT + 4)?.try_into().ok()?);
        // Offsets, then one decode each: a reading is copied once (an SBF copy of one is long).
        let latest = if slots.latest { A::Slots::latest_at(names) } else { A::FIRST };
        let yank = match slots.yank {
            A::YANK_FIRST => Some(A::FIRST),
            A::YANK_LATEST => Some(latest),
            A::YANK_SLOT => Some(slots.yank_at(names)),
            _ => None,
        };
        Some(Self {
            count,
            first: reading_at(d, A::FIRST)?,
            latest: reading_at(d, latest)?,
            first_yanked: match yank {
                Some(at) => Some(reading_at(d, at)?),
                None => None,
            },
        })
    }

    /// The slots artifact `d` needs for this history (and, with `alarm`, a first alarm): a slot
    /// it has stays, so an artifact only grows. The latest is kept once it is not the first; the
    /// first yanked reading is marked where it already is (the first, or the latest while it is
    /// that), and copied into a slot of its own only when it is neither.
    fn slots(&self, d: &[u8], alarm: bool) -> Option<layout::artifact::Slots> {
        use layout::artifact as A;
        let have = A::Slots::of(d)?;
        // A reading is its request: no two readings are of one request.
        let latest = have.latest || self.latest.request != self.first.request;
        let yank = match &self.first_yanked {
            None => A::YANK_NONE,
            Some(_) if have.yank == A::YANK_SLOT => A::YANK_SLOT,
            Some(y) if y.request == self.first.request => A::YANK_FIRST,
            Some(y) if latest && y.request == self.latest.request => A::YANK_LATEST,
            Some(_) => A::YANK_SLOT,
        };
        Some(A::Slots { latest, yank, alarm: have.alarm || alarm })
    }

    /// The bytes artifact `d` needs to hold this history and, with `alarm`, a first alarm.
    #[must_use]
    pub fn need(&self, d: &[u8], alarm: bool) -> Option<usize> {
        Some(self.slots(d, alarm)?.len(names_len(d)?))
    }

    /// Into an artifact's bytes (with the latest `yanked` value), grown to [`Self::need`] first: a
    /// kept alarm moves after the slots added before it. `None` if `d` is too short.
    pub fn write(&self, d: &mut [u8]) -> Option<()> {
        use layout::artifact as A;
        let names = names_len(d)?;
        let (old, new) = (A::Slots::of(d)?, self.slots(d, false)?);
        if d.len() < new.len(names) {
            return None;
        }
        if old.alarm {
            let (from, to) = (old.alarm_at(names), new.alarm_at(names));
            d.get(from..to + A::ALARM_LEN)?;
            d.copy_within(from..from + A::ALARM_LEN, to);
        }
        d.get_mut(A::COUNT..A::COUNT + 4)?.copy_from_slice(&self.count.to_le_bytes());
        d.get_mut(A::FIRST..A::FIRST + Reading::LEN)?.copy_from_slice(&self.first.to_bytes());
        if new.latest {
            let at = A::Slots::latest_at(names);
            d.get_mut(at..at + Reading::LEN)?.copy_from_slice(&self.latest.to_bytes());
        }
        if let (A::YANK_SLOT, Some(y)) = (new.yank, &self.first_yanked) {
            let at = new.yank_at(names);
            d.get_mut(at..at + Reading::LEN)?.copy_from_slice(&y.to_bytes());
        }
        d[A::LATEST_KEPT] = u8::from(new.latest);
        d[A::FIRST_YANKED] = new.yank;
        d[A::YANKED] = u8::from(self.latest.yanked);
        Some(())
    }
}

/// The reading stored at `at` in artifact bytes `d`.
fn reading_at(d: &[u8], at: usize) -> Option<Reading> {
    Reading::from_bytes(d.get(at..)?)
}

/// The first (`latest` false) or the latest reading of artifact `d` ([`History::read`] without
/// the rest): `None` before any reading is recorded, or for bytes no artifact has.
#[must_use]
pub fn kept_reading(d: &[u8], latest: bool) -> Option<Reading> {
    use layout::artifact as A;
    if u32::from_le_bytes(d.get(A::COUNT..A::COUNT + 4)?.try_into().ok()?) == 0 {
        return None;
    }
    let at = if latest && A::Slots::of(d)?.latest { A::Slots::latest_at(names_len(d)?) } else { A::FIRST };
    reading_at(d, at)
}

/// The names' bytes of artifact `d` (crate and version).
#[must_use]
pub fn names_len(d: &[u8]) -> Option<usize> {
    use layout::artifact as A;
    Some(usize::from(*d.get(A::CRATE_LEN)?) + usize::from(*d.get(A::VERSION_LEN)?))
}

/// The crate and version artifact `d` is of.
#[must_use]
pub fn artifact_names(d: &[u8]) -> Option<(&[u8], &[u8])> {
    use layout::artifact as A;
    let (c, v) = (usize::from(*d.get(A::CRATE_LEN)?), usize::from(*d.get(A::VERSION_LEN)?));
    Some((d.get(A::NAMES..A::NAMES + c)?, d.get(A::NAMES + c..A::NAMES + c + v)?))
}

/// The first alarm of artifact `d`, if one was raised: its kind, the two readings (the stored one
/// first), the slot, who raised it.
#[must_use]
pub fn alarm(d: &[u8]) -> Option<(u8, Reading, Reading, u64, [u8; 32])> {
    use layout::artifact as A;
    let kind = *d.get(A::ALARM)?;
    if kind == 0 {
        return None;
    }
    let at = A::Slots::of(d)?.alarm_at(names_len(d)?);
    let r = Reading::LEN;
    Some((
        kind,
        Reading::from_bytes(d.get(at..)?)?,
        Reading::from_bytes(d.get(at + r..)?)?,
        u64::from_le_bytes(d.get(at + 2 * r..at + 2 * r + 8)?.try_into().ok()?),
        arr32(d, at + 2 * r + 8)?,
    ))
}

/// Store alarm `kind` between `stored` and `new` in artifact bytes `d`, raised by `by` at `slot`:
/// the first alarm is kept after the other slots (`d` must hold it then: [`History::need`], and
/// [`History::write`] first if the history changed), every one is counted.
pub fn raise(d: &mut [u8], kind: u8, stored: &Reading, new: &Reading, slot: u64, by: &[u8; 32]) -> Option<()> {
    use layout::artifact as A;
    let at = A::Slots::of(d)?.alarm_at(names_len(d)?);
    let n = u32::from_le_bytes(d.get(A::ALARM_COUNT..A::ALARM_COUNT + 4)?.try_into().ok()?);
    d.get_mut(A::ALARM_COUNT..A::ALARM_COUNT + 4)?.copy_from_slice(&n.saturating_add(1).to_le_bytes());
    if *d.get(A::ALARM)? != 0 {
        return Some(());
    }
    let r = Reading::LEN;
    d.get_mut(at..at + r)?.copy_from_slice(&stored.to_bytes());
    d.get_mut(at + r..at + 2 * r)?.copy_from_slice(&new.to_bytes());
    d.get_mut(at + 2 * r..at + 2 * r + 8)?.copy_from_slice(&slot.to_le_bytes());
    d.get_mut(at + 2 * r + 8..at + 2 * r + 40)?.copy_from_slice(by);
    d[A::ALARM] = kind;
    Some(())
}

// The panic handler is pqtlsn-sol-program's, also when this crate is a library of another program.
#[cfg(target_os = "solana")]
extern crate pqtlsn_sol_program as _;

#[cfg(target_os = "solana")]
mod program;

#[cfg(test)]
mod tests;
