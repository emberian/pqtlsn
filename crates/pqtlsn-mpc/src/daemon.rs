//! A notary that can be left running: many sessions at once under a cap and a memory budget,
//! a deadline on every phase, a peer that proves its identity and pays before the notary
//! allocates, and one structured log line per event.
//!
//! Order of work on a connection ([`crate::remote::serve_notary_admitted`]):
//! 1. the hello is read under [`DaemonConfig::hello_deadline`]; the configuration is checked
//!    against [`crate::remote::NotaryLimits`] (engine, request length, sealed links);
//! 2. the prover signs the session id with the ML-DSA-87 key it presented and solves a puzzle
//!    bound to that session id ([`crate::remote::NotaryLimits::puzzle_bits`]);
//! 3. only then is the session admitted ([`Admission`]): its memory, estimated from its
//!    configuration ([`session_memory`]), must fit the budget left, and the number of sessions the
//!    cap;
//! 4. every phase, and the wait for the next phase, runs under a deadline
//!    ([`crate::net::Net::set_deadline`]); a stalled prover (or a prover waiting on a stalled
//!    server) ends the session, which frees its memory and its admission;
//! 5. a deferred session whose seat endorsed and now waits for the application's commitment gives
//!    back its place under the cap, and its memory where its engine needs none of it again
//!    ([`Admitted::wait`]): a prover that stalls before committing does not fill the cap.
//!
//! A prepared session ([`crate::remote::Prepared`]) is admitted at its hello like any other, for
//! the whole memory its session needs: it holds its preprocessing while it waits for a request.
//! It is admitted only while a running session of its size would still fit beside it
//! ([`Admission::admit_prepared`]), so prepared sessions never take a notary's last place; once
//! bound to a request its booking is that session's ([`Admitted::bind`]).
//!
//! **Why a puzzle, and not only an identity.** The identity check (a signature over the session id)
//! makes every session attributable to a key, and an allowlist of keys
//! ([`crate::remote::NotaryLimits::provers`]) restricts a private notary to its customers. An open
//! notary cannot restrict keys, and a key is free to make; there the expensive part for the notary
//! is what follows the hello: the base OTs (an ML-KEM-1024 exchange per base OT), Ferret's setup
//! and the preprocessing, 0.4 to 2.7 s of CPU and 0.45 to 0.8 GB per session as measured
//! (`PQTLSN_OPUS_ASYMMETRIC_ENGINE_FLOOR.md`). A hash puzzle with `b` bits costs the prover `2^b`
//! SHA3-256 evaluations on average and the notary one; it is stateless (the notary keeps nothing
//! between issuing and checking it beyond the open connection), cannot be precomputed (it is
//! bound to the notary's fresh nonce inside the session id) and cannot be reused (it is bound to
//! the session id, which names the prover's key). A ticket from a payment system would bind cost
//! to money instead of CPU; it needs that system, which this crate does not have.

use crate::session::{Config, Engine};
use pqtlsn_crypto::platform::Instant;
use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Arc, Mutex, Weak};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// Connections a notary holds at once by default, admitted or not: each is a thread.
pub const DEFAULT_MAX_CONNECTIONS: usize = 512;
/// Connections one source may hold within their hello deadline by default.
pub const DEFAULT_PER_SOURCE: usize = 8;

/// What one seat's session holds at its peak, by engine: measured on bb2 (x86-64, glibc,
/// 2026-12-12) one session per seat process (`examples/party_heap.rs`, ML-KEM-1024, ChaCha20,
/// deferred release, requests of 70 bytes, answers of a head and two body records), as the larger
/// of the resident high-water mark's growth over the process before the session and the heap's
/// peak. Authenticated: 832 MiB (835.9 and 832.7 resident, two runs, less 4.0 before), 1,084 MiB
/// checked (1,087.6 and 1,087.8), 1,678 MiB checked with four requests, 1,097 MiB unchecked with
/// four. Checked with request records of 4,096 and 16,383 bytes: authenticated 1,369 and 2,399
/// MiB. The response check read in segments of at most [`crate::respcheck::SEGMENT_RECORDS`]
/// records (bb2, the same day, later tree): four requests checked, authenticated 1,677 MiB; one
/// request checked with 4, 17, 33, 64, 129 and 256 response records: authenticated 1,071, 1,233,
/// 1,217, 1,224, 1,268 and 1,290 MiB (resident; the last of 60 kB answers). Read in one run the
/// authenticated engine had held every record's material at once: 1,649, 3,158 and 6,148 MiB for
/// 32, 64 and 128 records. Two server `KeyUpdate`s the check follows (bb2, the same day,
/// `PQTLSN_SHAPE=updated2` against `cut5`, the same seven records with none, two runs each):
/// authenticated 1,088.7 and 1,089.2 MiB against 1,087.4 and 1,088.5.
///
/// Asymmetric, measured again on bb2 (2026-12-12, later the same day) once its response-check
/// stages were rebuilt for the proof from their public inputs instead of kept (`crate::gtp::Recipe`;
/// the same `party_heap` shapes, answers of 1,900-byte bodies, the 256-record one of 60 kB),
/// resident growth unless the heap is larger: unchecked 409.0 and 413.0 MiB; checked with 4, 17,
/// 33, 64, 129 and 256 response records 542.7 and 483.8, 698.2 and 688.1, 704.8, 815.7, 987.2,
/// 1,369.6 and 1,375.6 MiB; four requests checked (13 records) 654.4; request records of 16,383
/// bytes 1,631.5 (heap; 1,220.0 resident); two server `KeyUpdate`s 679.5 against 552.4 with none
/// (`updated2` against `cut5`). A record past the expected response costs 12 MiB while within the
/// check's first segment and about 3 past it (the check's material per record now made and spent
/// a segment at a time; what the proof keeps of it is the rest).
struct Peak {
    /// One request, no response check.
    base: usize,
    /// Each request after the first: its record's preprocessing.
    per_request: usize,
    /// What the response check adds for the expected response of one request
    /// ([`pqtlsn_wire::records::EXPECTED_RESPONSE`], made in the preprocessing).
    check: usize,
    /// The same for each request after the first.
    check_per_request: usize,
    /// Each checked response record past the expected response that the engine holds at once: its
    /// material made on demand, and its share of the check's stages.
    per_record: usize,
    /// How many of those records the engine holds at once: one segment of the check
    /// ([`crate::respcheck::SEGMENT_RECORDS`]: a segment's material is spent before the next is
    /// made).
    held: usize,
    /// Each record read past those: what the check keeps of it to the end. Authenticated (its key
    /// block's kept wires and its verdict): measured 0.24 MiB a record from 17 to 256 records
    /// (1,233 to 1,290 MiB), booked at twice that. Asymmetric (what the proof at the end of the
    /// session needs of its stages, which it rebuilds): 2.6 to 3.6 MiB a record from 33 to 256
    /// records, booked at 3.
    per_kept: usize,
    /// Each byte of request record (`max_request_len`, per request): from 96 to 16,383 bytes,
    /// 1,315 MiB authenticated and 1,089 MiB asymmetric.
    per_byte: usize,
    /// Each server `KeyUpdate` the check follows, of the
    /// [`pqtlsn_wire::check::MAX_FOLLOWED_KEY_UPDATES`] it follows at most: the next secret's and its
    /// keys' stages and the segment they start. The asymmetric engine keeps their material to the
    /// end (127.1 MiB for two); the authenticated one spends it before the next is made (about 1
    /// MiB for two, within a run's spread).
    per_key_update: usize,
    /// Under `TLS_AES_128_GCM_SHA256`, each byte of response the check holds at once: a GCM
    /// record stage holds the XOR forms of its GHASH's public products (`gf128_mul_pub`: 10.8
    /// million wires for a 16 KiB record, `crate::respcheck`'s AES-128-GCM section). Measured on
    /// bb2 (2026-12-12, `examples/party_heap.rs` with `PQTLSN_SUITE=aes128`, heap peak at the seat,
    /// one request). Authenticated, record stages of at most `crate::respcheck::GCM_STAGE_BYTES`
    /// (a longer record alone): a head and two body records of 16,000 B 911 MiB, eight body records
    /// of 8,000 B 881, small records 881 (ChaCha20: 1,012, 1,012, 974); the session's peak comes
    /// before the response phase (168 MiB of its own, [`Peak::gcm_response_base`]), so a 16,000 B
    /// record's stage is at most about 743 MiB, 47.6 KiB a byte. Asymmetric, every stage rebuilt from its public inputs for
    /// the proof (`crate::gtp::Recipe`): body 1,900 against 32,000 B, 357 and 788 MiB (14.7 KiB a
    /// byte).
    gcm_per_byte: usize,
    /// Under AES-128-GCM, what the session holds besides the response bytes of
    /// [`Peak::gcm_per_byte`] at the check's peak, one request (the same runs): authenticated, the
    /// heap when the response phase begins, 168 MiB (a record stage runs past the session's
    /// earlier peak); asymmetric, the session's whole peak with a short response, 357 MiB (every
    /// stage's material is held to the proof). The booking is this and the bytes, or the rest of
    /// the booking, whichever is larger.
    gcm_response_base: usize,
}

const MIB: usize = 1 << 20;

const fn peak(engine: Engine) -> Peak {
    match engine {
        // Unchecked 413; checked at four records 543, at 17 698: the check 127 and 12 a record
        // within the first segment (11.9 from 4 to 17), 3 a record past it. Four requests checked:
        // 654 = 543 + 3 x 30 (and their 96-byte records; no unchecked run of four: all of it is
        // booked per request, check or not). A byte of request record (16,383 bytes against 96)
        // 68 KiB, booked at 72. Two followed `KeyUpdate`s 127 (63.6 each), booked at 64.
        Engine::Asymmetric => Peak {
            base: 410 * MIB,
            per_request: 30 * MIB,
            check: 127 * MIB,
            check_per_request: 0,
            per_record: 12 * MIB,
            held: crate::respcheck::SEGMENT_RECORDS,
            per_kept: 3 * MIB,
            per_byte: 72 << 10,
            per_key_update: 64 * MIB,
            gcm_per_byte: 16 << 10,
            gcm_response_base: 360 * MIB,
        },
        // 1,097 = 832 + 3 x 89 unchecked; 1,678 = 1,084 + 3 x (89 + 109) checked. Each record made
        // on demand within a segment: from 4 to 17 records, 12.4 MiB a record.
        _ => Peak {
            base: 832 * MIB,
            per_request: 89 * MIB,
            check: 252 * MIB,
            check_per_request: 109 * MIB,
            per_record: 13 * MIB,
            held: crate::respcheck::SEGMENT_RECORDS,
            per_kept: 512 << 10,
            per_byte: 83 << 10,
            per_key_update: MIB,
            gcm_per_byte: 48 << 10,
            gcm_response_base: 168 * MIB,
        },
    }
}

/// The margin over a measured peak, percent: the spread between runs of one shape (at most 2.3%
/// above), the allocator's placement in a seat process that has run sessions before, records a
/// server adds (a ticket), and what differs between hosts.
const MARGIN_PCT: usize = 10;

/// The least bytes a relayed response record takes: its four-byte length, the five-byte header
/// and a sixteen-byte tag over at least its content type.
const MIN_RELAYED_RECORD: usize = 4 + 5 + 17;

/// Peak memory a session is admitted for: what its engine holds at its peak for its count of
/// requests and their length, with the response check's material when its preprocessing makes it
/// ([`crate::session::may_check_response`]: a checked session, and every prepared one) and, when
/// the check runs ([`Config::response_check`]), the material made on demand for the records its
/// response limit lets it read past the expected response ([`Config::max_response_records`] and
/// one more, at most what [`Config::max_response_len`] carries), as many as its engine holds at
/// once (one segment's, [`crate::respcheck::SEGMENT_RECORDS`], and what the check keeps of each
/// record past them), and the server `KeyUpdate`s the check follows at most
/// ([`pqtlsn_wire::check::MAX_FOLLOWED_KEY_UPDATES`]), and under AES-128-GCM the response bytes
/// the check holds at once (`Peak::gcm_per_byte`); with
/// [`MARGIN_PCT`]; times the peers its authenticated bits are MAC'd to; plus what a peer can make
/// each link hold ([`crate::net::LINK_HOLD`]) and the relayed response held twice (the frame as
/// received and its records unframed). A prepared session's hello names no check, so it is booked
/// at its expected response until its bind moves the booking to the bound configuration's
/// ([`Admitted::bind`]).
#[must_use]
pub fn session_memory(cfg: &Config) -> usize {
    // Compute in u64 so 32-bit targets (wasm32-unknown-unknown) do not saturate `session * 110`
    // past ~37 MiB before dividing by 100; clamp to `usize::MAX` at the end.
    let p = peak(cfg.engine);
    let requests = u64::from(cfg.requests.max(1));
    let max_request_len = cfg.max_request_len as u64;
    let max_response_len = cfg.max_response_len as u64;
    let mut session = (p.base as u64)
        .saturating_add((p.per_byte as u64).saturating_mul(max_request_len).saturating_mul(requests))
        .saturating_add((p.per_request as u64).saturating_mul(requests - 1));
    if crate::session::may_check_response(cfg) {
        session = session.saturating_add(p.check as u64).saturating_add((p.check_per_request as u64).saturating_mul(requests - 1));
    }
    if cfg.response_check != crate::session::ResponseCheck::Off {
        let expected = requests.saturating_mul(pqtlsn_wire::records::EXPECTED_RESPONSE.len() as u64);
        let limit = u64::from(cfg.max_response_records).saturating_add(1);
        let records = limit.min(max_response_len / MIN_RELAYED_RECORD as u64);
        let past = records.saturating_sub(expected);
        let held = past.min(p.held as u64);
        session = session.saturating_add((p.per_record as u64).saturating_mul(held)).saturating_add((p.per_kept as u64).saturating_mul(past - held));
        session = session.saturating_add((p.per_key_update as u64).saturating_mul(u64::from(pqtlsn_wire::check::MAX_FOLLOWED_KEY_UPDATES)));
        if cfg.suite == pqtlsn_crypto::tls13::CipherSuite::Aes128GcmSha256 {
            // The bytes of response the check holds at once, on top of what else the session holds
            // then ([`Peak::gcm_response_base`]): the authenticated engine one record stage's (at
            // most [`crate::respcheck::GCM_STAGE_BYTES`], or one record of the largest size alone),
            // the asymmetric one every stage's, to the proof.
            let stage = crate::respcheck::GCM_STAGE_BYTES.max(pqtlsn_tls::record::MAX_CIPHERTEXT) as u64;
            let bytes = if cfg.engine == Engine::Asymmetric { max_response_len } else { max_response_len.min(stage) };
            let rest = (p.gcm_response_base as u64)
                .saturating_add((p.per_request as u64).saturating_mul(requests - 1))
                .saturating_add((p.per_byte as u64).saturating_mul(max_request_len).saturating_mul(requests));
            session = session.max(rest.saturating_add((p.gcm_per_byte as u64).saturating_mul(bytes)));
        }
    }
    let session = session.saturating_mul((100 + MARGIN_PCT) as u64) / 100;
    // A seat's state grows with the number of peers its authenticated bits are MAC'd to: every
    // other party; and every link it holds (to the prover and to each other seat) may be made to
    // hold its bound beyond the protocol.
    let peers = (cfg.computing() - 1).max(1) as u64;
    let links = cfg.mode.seats().max(1) as u64;
    let total = session
        .saturating_mul(peers)
        .saturating_add((crate::net::LINK_HOLD as u64).saturating_mul(links))
        .saturating_add(max_response_len.saturating_mul(2));
    usize::try_from(total).unwrap_or(usize::MAX)
}

/// The verdict for a session whose booking ([`session_memory`]) is larger than a notary's whole
/// memory budget, and that a response limit of the expected response would fit.
pub const RESPONSE_LIMIT_BEYOND_MEMORY: &[u8] = b"response limit beyond the memory budget";
/// The verdict for a session larger than a notary's whole memory budget whatever its response
/// limit: its requests and their length.
pub const SESSION_BEYOND_MEMORY: &[u8] = b"session beyond the memory budget";
/// The reason a prover gives for [`RESPONSE_LIMIT_BEYOND_MEMORY`] (its error's text): what a client
/// that sized a session by a budget it assumed recognizes, to ask a smaller one.
pub const RESPONSE_LIMIT_BEYOND_MEMORY_WHY: &str =
    "the notary's whole memory budget holds no session of the response limit the prover declared; a smaller limit fits";
/// The reason a prover gives for [`SESSION_BEYOND_MEMORY`].
pub const SESSION_BEYOND_MEMORY_WHY: &str = "the notary's whole memory budget holds no session of this many requests and this request length";
/// The verdict for a session the notary would admit when idle, refused now: it runs as many
/// sessions as it allows, or what it runs and holds leaves too little of its budget.
pub const BUSY: &[u8] = b"busy";
/// The reason a prover gives for [`BUSY`]: what a client recognizes to try again later, with a
/// smaller session, rather than as a refusal for good.
pub const BUSY_WHY: &str = "the notary is at its session cap or memory budget";

/// Why a session `cfg` is never admitted within `budget` bytes, however little else runs:
/// [`RESPONSE_LIMIT_BEYOND_MEMORY`] when its declared response limit is what puts its booking
/// past the budget, [`SESSION_BEYOND_MEMORY`] when it is past it with the expected response's
/// limit too; `None` when it fits an idle notary. A hello refused so is refused for good, never
/// "busy".
#[must_use]
pub fn beyond_budget(cfg: &Config, budget: usize) -> Option<&'static [u8]> {
    if session_memory(cfg) <= budget {
        return None;
    }
    let expected = u32::from(cfg.requests.max(1)) * pqtlsn_wire::records::EXPECTED_RESPONSE.len() as u32;
    let within = Config { max_response_records: cfg.max_response_records.min(expected), ..*cfg };
    Some(if session_memory(&within) <= budget { RESPONSE_LIMIT_BEYOND_MEMORY } else { SESSION_BEYOND_MEMORY })
}

/// What a seat books at the hello of a session `cfg` prepared ahead
/// ([`crate::remote::prepare_prover`] sends `cfg` with its context and response check cleared):
/// [`session_memory`] of that configuration.
#[must_use]
pub fn prepared_memory(cfg: &Config) -> usize {
    session_memory(&crate::remote::prepared_config(*cfg))
}

/// What a notary admits: connections before their peer has proved anything, and sessions
/// after, with the memory they are admitted for.
///
/// A connection is a thread and a descriptor from the moment it is accepted, before the hello
/// has said anything, so connections are counted apart from sessions: at most
/// [`Admission::with_connections`]'s `max_connections` at once, and at most `per_source` from one
/// source (an IPv4 address, or an IPv6 `/64`) that are still within their hello deadline. Every
/// connection must be admitted within that deadline or is closed, so a source's young
/// connections are exactly those it has not yet paid for.
pub struct Admission {
    max_sessions: usize,
    budget: usize,
    used: Mutex<Used>,
    max_connections: usize,
    per_source: usize,
    conns: Mutex<Conns>,
    /// [`Admission::bound_by_releases`]: how many more releases the seat's key can sign.
    releases_left: std::sync::OnceLock<Box<dyn Fn() -> usize + Send + Sync>>,
    /// [`Admission::bound_by_attestation`]: whether the seat's attestation will still count when a
    /// session admitted now posts its release.
    attested: std::sync::OnceLock<Box<dyn Fn() -> bool + Send + Sync>>,
    /// [`Admission::bound_by_pool`]: a place in a pool this notary shares with others.
    pool: std::sync::OnceLock<Box<PoolTake>>,
}

/// What an [`Admission`] has admitted.
#[derive(Default)]
struct Used {
    /// Sessions that count against `max_sessions`, prepared ones included.
    sessions: usize,
    /// Of those, prepared sessions not yet bound to a request ([`Admission::admit_prepared`]).
    prepared: usize,
    /// Bytes of the budget booked.
    bytes: usize,
    /// Deferred sessions that endorsed and wait for their commitment ([`Admitted::wait`]): outside
    /// `max_sessions`, still in the seat's life ([`Admission::finished`]).
    waiting: usize,
}

/// What [`Admission::bound_by_pool`] is given: take a place for a session of `bytes` in the shared
/// pool (`true`: a prepared session, which the pool admits only while a running session of its
/// size still fits beside it), held until the session's [`Admitted`] is dropped, or say why there
/// is none.
pub type PoolTake = dyn Fn(usize, bool) -> Result<Box<dyn PoolPlace>, &'static str> + Send + Sync;

/// A session's place in a pool several notaries share ([`Admission::bound_by_pool`]): given back
/// when dropped.
pub trait PoolPlace: Send + Sync {
    /// The session endorsed and waits for its commitment keeping `bytes` ([`Admitted::wait`]): its
    /// session place and the memory beyond `bytes` go back to the pool. Never grows.
    fn keep(&mut self, bytes: usize);
    /// The prepared session holding this place was bound to a request ([`Admitted::bind`]): it is
    /// a running session now, admitted for `bytes` (what its bound configuration needs, more or
    /// less than it was prepared with), or the pool says why it has no room for that.
    fn bound(&mut self, bytes: usize) -> Result<(), &'static str>;
}

#[derive(Default)]
struct Conns {
    open: usize,
    /// Per source: when each live connection was accepted, and a handle that dies with it.
    young: HashMap<[u8; 16], Vec<(Instant, Weak<()>)>>,
}

/// One accepted connection; dropping it (when its thread ends) frees its place.
pub struct Connection {
    admission: Arc<Admission>,
    _live: Arc<()>,
}

impl Drop for Connection {
    fn drop(&mut self) {
        if let Ok(mut c) = self.admission.conns.lock() {
            c.open -= 1;
        }
    }
}

/// The source a connection is counted under: an IPv4 address, or the `/64` of an IPv6 one
/// (one subscriber commonly holds a whole `/64`).
fn source(ip: IpAddr) -> [u8; 16] {
    match ip {
        IpAddr::V4(a) => a.to_ipv6_mapped().octets(),
        IpAddr::V6(a) => match a.to_ipv4_mapped() {
            Some(v4) => v4.to_ipv6_mapped().octets(),
            None => {
                let mut o = a.octets();
                o[8..].fill(0);
                o
            }
        },
    }
}

/// One admitted session; dropping it returns its share of the budget.
pub struct Admitted {
    admission: Arc<Admission>,
    bytes: usize,
    /// It endorsed and waits ([`Admitted::wait`]).
    waiting: bool,
    /// A prepared session not yet bound ([`Admission::admit_prepared`], [`Admitted::bind`]).
    prepared: bool,
    /// Its place in the shared pool, if the notary is bound by one: given back when dropped, or
    /// once it waits holding nothing.
    pool: Option<Box<dyn PoolPlace>>,
}

impl Admitted {
    /// [`beyond_budget`] of the bound configuration `cfg` against its notary's budget.
    #[must_use]
    pub fn never_admits(&self, cfg: &Config) -> Option<&'static [u8]> {
        beyond_budget(cfg, self.admission.budget)
    }

    /// The prepared session was bound to a request whose configuration needs `bytes`: from here it
    /// is a running session admitted for `bytes`. Its booking moves in place to the bound
    /// session's (its preparation was booked at its hello for the request-independent part and the
    /// expected response; the bound limits may ask more or less), so no other session can take what
    /// it holds between the two, and nothing is booked twice. Refused, with the booking unchanged,
    /// when the growth does not fit the budget or the shared pool: the seat then refuses the bind
    /// and the session's end gives everything back. Once; on a running session it does nothing.
    pub fn bind(&mut self, bytes: usize) -> Result<(), &'static str> {
        if !self.prepared {
            return Ok(());
        }
        let mut u = self.admission.used.lock().map_err(|_| "admission state")?;
        if bytes > self.bytes && u.bytes.saturating_add(bytes - self.bytes) > self.admission.budget {
            return Err("the notary's memory budget is spent");
        }
        if let Some(p) = self.pool.as_mut() {
            p.bound(bytes)?;
        }
        u.bytes = u.bytes - self.bytes + bytes;
        self.bytes = bytes;
        u.prepared -= 1;
        self.prepared = false;
        Ok(())
    }

    /// The session endorsed its statement and now waits for the application's commitment, holding
    /// `keep` bytes of what it was admitted for (none once its computation's state is freed): its
    /// place among the notary's `max_sessions` is free from here, and so is the rest of its budget
    /// (and its place in a shared pool when it keeps nothing). Provers who stall after an
    /// endorsement do not fill the notary's cap. Once per session; `keep` never grows it.
    pub fn wait(&mut self, keep: usize) {
        let Ok(mut u) = self.admission.used.lock() else { return };
        if !std::mem::replace(&mut self.waiting, true) {
            u.sessions -= 1;
            u.waiting += 1;
        }
        let keep = keep.min(self.bytes);
        u.bytes -= self.bytes - keep;
        self.bytes = keep;
        if keep == 0 {
            self.pool = None;
        } else if let Some(p) = self.pool.as_mut() {
            p.keep(keep);
        }
    }
}

impl Drop for Admitted {
    fn drop(&mut self) {
        if let Ok(mut u) = self.admission.used.lock() {
            if self.waiting {
                u.waiting -= 1;
            } else {
                u.sessions -= 1;
            }
            if self.prepared {
                u.prepared -= 1;
            }
            u.bytes -= self.bytes;
        }
    }
}

impl Admission {
    /// At most `max_sessions` sessions within `budget` bytes, and the default connection bounds
    /// ([`DEFAULT_MAX_CONNECTIONS`], [`DEFAULT_PER_SOURCE`]).
    #[must_use]
    pub fn new(max_sessions: usize, budget: usize) -> Arc<Self> {
        Self::with_connections(max_sessions, budget, DEFAULT_MAX_CONNECTIONS, DEFAULT_PER_SOURCE)
    }

    /// [`Admission::new`] with explicit connection bounds.
    #[must_use]
    pub fn with_connections(max_sessions: usize, budget: usize, max_connections: usize, per_source: usize) -> Arc<Self> {
        Arc::new(Self {
            max_sessions,
            budget,
            used: Mutex::default(),
            max_connections,
            per_source,
            conns: Mutex::default(),
            releases_left: std::sync::OnceLock::new(),
            attested: std::sync::OnceLock::new(),
            pool: std::sync::OnceLock::new(),
        })
    }

    /// For a seat whose key is never replaced (a seat in a trust domain: its key signs a fixed
    /// number of releases and the seat ends with it): admit a session only while the key has a
    /// release left for it and for every session already admitted, each of which may still sign
    /// one. `left` is the number of releases the key can still sign. So an admitted session never
    /// finds the key spent, and once `left` is 0 nothing more is admitted: the seat is finished
    /// when the sessions in flight have ended ([`Admission::finished`]). Set once.
    pub fn bound_by_releases(&self, left: impl Fn() -> usize + Send + Sync + 'static) {
        let _ = self.releases_left.set(Box::new(left));
    }

    /// For an attested seat: admit a session only while `counts` says the seat's attestation will
    /// still count when that session's release lands. A release no attested consumer accepts
    /// would spend one of the key's releases for nothing; once a renewal lands, `counts` is true
    /// again and sessions are admitted. Set once.
    pub fn bound_by_attestation(&self, counts: impl Fn() -> bool + Send + Sync + 'static) {
        let _ = self.attested.set(Box::new(counts));
    }

    /// For a notary that shares its machine with others (the seat identities of one trust
    /// domain): admit a session only when `take` also finds it a place in the pool they share, and
    /// hold that place for as long as the session is admitted. Checked after this notary's own
    /// caps, so a session this notary would refuse takes nothing from the others. Set once.
    pub fn bound_by_pool(&self, take: impl Fn(usize, bool) -> Result<Box<dyn PoolPlace>, &'static str> + Send + Sync + 'static) {
        let _ = self.pool.set(Box::new(take));
    }

    /// Whether a seat bound by its key's releases ([`Admission::bound_by_releases`]) has signed
    /// its last and no admitted session is left, running or waiting for its commitment: nothing
    /// is in flight and nothing more is admitted. Never true for a seat that is not so bound.
    #[must_use]
    pub fn finished(&self) -> bool {
        // Under the lock `admit` takes: no session is admitted between the two readings.
        let Ok(u) = self.used.lock() else { return false };
        self.releases_left.get().is_some_and(|left| left() == 0) && u.sessions == 0 && u.waiting == 0
    }

    /// Take a place for a connection just accepted from `peer`, whose hello must complete within
    /// `hello`, or say why not.
    pub fn connect(self: &Arc<Self>, peer: IpAddr, hello: Duration) -> Result<Connection, &'static str> {
        let mut c = self.conns.lock().map_err(|_| "admission state")?;
        if c.open >= self.max_connections {
            return Err("the notary is at its connection cap");
        }
        c.young.retain(|_, v| {
            v.retain(|(at, live)| live.strong_count() > 0 && at.elapsed() < hello);
            !v.is_empty()
        });
        let mine = c.young.entry(source(peer)).or_default();
        if mine.len() >= self.per_source {
            return Err("this source has too many connections in their hello");
        }
        let live = Arc::new(());
        mine.push((Instant::now(), Arc::downgrade(&live)));
        c.open += 1;
        Ok(Connection { admission: self.clone(), _live: live })
    }

    /// [`beyond_budget`] of a session `cfg` against this notary's budget: the verdict of a hello
    /// no amount of waiting would admit.
    #[must_use]
    pub fn never_admits(&self, cfg: &Config) -> Option<&'static [u8]> {
        beyond_budget(cfg, self.budget)
    }

    /// Admit a session needing `bytes`, or say why not. A session waiting for its commitment
    /// ([`Admitted::wait`]) counts only for the bytes it keeps: its key's signature is spent.
    pub fn admit(self: &Arc<Self>, bytes: usize) -> Result<Admitted, &'static str> {
        self.admit_as(bytes, false)
    }

    /// Admit a prepared session needing `bytes` (its whole session: it holds its preprocessing
    /// while it waits for a request), or say why not: as [`Admission::admit`], and only while a
    /// running session of the same size would still be admitted beside it, a place and `bytes`
    /// of budget, so that prepared sessions never take the notary's last place. It counts as a
    /// session until it ends; [`Admitted::bind`] makes it a running one.
    pub fn admit_prepared(self: &Arc<Self>, bytes: usize) -> Result<Admitted, &'static str> {
        self.admit_as(bytes, true)
    }

    fn admit_as(self: &Arc<Self>, bytes: usize, prepared: bool) -> Result<Admitted, &'static str> {
        let mut u = self.used.lock().map_err(|_| "admission state")?;
        if u.sessions >= self.max_sessions {
            return Err("the notary is at its session cap");
        }
        if u.bytes.saturating_add(bytes) > self.budget {
            return Err("the notary's memory budget is spent");
        }
        if prepared && (u.sessions + 1 >= self.max_sessions || u.bytes.saturating_add(bytes.saturating_mul(2)) > self.budget) {
            return Err("a prepared session would leave no place for a running one");
        }
        if self.releases_left.get().is_some_and(|left| u.sessions >= left()) {
            return Err("the seat's key has no release left for another session");
        }
        if self.attested.get().is_some_and(|counts| !counts()) {
            return Err("the seat's attestation lapses before a release of this session could land; it admits again once a renewal lands");
        }
        let pool = self.pool.get().map(|take| take(bytes, prepared)).transpose()?;
        u.sessions += 1;
        u.prepared += usize::from(prepared);
        u.bytes += bytes;
        Ok(Admitted { admission: self.clone(), bytes, waiting: false, prepared, pool })
    }

    /// `(sessions, bytes)` admitted now: the sessions counting against the cap (prepared ones
    /// included), and every byte booked, a waiting session's included.
    #[must_use]
    pub fn in_use(&self) -> (usize, usize) {
        self.used.lock().map_or((0, 0), |u| (u.sessions, u.bytes))
    }

    /// Prepared sessions admitted and not yet bound ([`Admission::admit_prepared`]).
    #[must_use]
    pub fn prepared(&self) -> usize {
        self.used.lock().map_or(0, |u| u.prepared)
    }

    /// Deferred sessions that endorsed and wait for their commitment ([`Admitted::wait`]).
    #[must_use]
    pub fn waiting(&self) -> usize {
        self.used.lock().map_or(0, |u| u.waiting)
    }
}

/// Deadlines a notary applies to a session.
#[derive(Clone, Copy, Debug)]
pub struct Deadlines {
    /// From the connection to an admitted session (hello, signature and puzzle).
    pub hello: Duration,
    /// Each phase, from its opcode to its end: this floor, plus a second for every
    /// [`Deadlines::phase_rate`] bytes the phase moves (`pqtlsn_mpc::net::Net::set_phase_deadline`).
    pub phase: Duration,
    /// The slowest an honest peer may move a phase's bytes, in bytes per second (250 kB/s, 2 Mbit/s:
    /// a browser seat's 37 MB authenticated preprocessing gets 60 s + 150 s). 0: the floor alone.
    pub phase_rate: u64,
    /// Between phases: the prover is talking to the server (connecting, waiting for the
    /// ServerHello or the response).
    pub idle: Duration,
}

impl Default for Deadlines {
    fn default() -> Self {
        Self { hello: Duration::from_secs(20), phase: Duration::from_secs(60), phase_rate: 250_000, idle: Duration::from_secs(60) }
    }
}

/// A notary daemon's settings beyond [`crate::remote::NotaryConfig`].
#[derive(Clone)]
pub struct DaemonConfig {
    pub admission: Arc<Admission>,
    pub deadlines: Deadlines,
    /// This notary's seat in a quorum ([`crate::mesh`]), if it serves one.
    pub quorum: Option<Arc<crate::mesh::QuorumSeat>>,
}

/// Serve notarization sessions on `listener`: one thread per connection, each under
/// [`crate::remote::serve_notary_admitted`] with `daemon`'s admission and deadlines. A connection
/// takes a place ([`Admission::connect`]) before its thread is made, and is closed at once when
/// there is none; a failed accept (a descriptor limit, say) waits before the next, and a thread
/// the system refuses closes its connection. Every event is one [`log_line`] passed to `log`:
/// `accept`, `refused` (with why), `accept_error`, `phase` (per phase: wall ms, bytes and rounds
/// this notary sent, bytes it received, the ms it waited in receives and spent inside sends,
/// admitted sessions and bytes), `end` (with `signed` or the error).
pub fn run(
    listener: std::net::TcpListener,
    notary: Arc<crate::remote::NotaryConfig>,
    daemon: DaemonConfig,
    log: Arc<dyn Fn(&str) + Send + Sync>,
) -> std::io::Result<()> {
    const BACKOFF: (Duration, Duration) = (Duration::from_millis(10), Duration::from_secs(1));
    let mut backoff = BACKOFF.0;
    for conn in 1u64..=u64::MAX {
        let (stream, peer) = match listener.accept() {
            Ok(a) => {
                backoff = BACKOFF.0;
                a
            }
            Err(e) => {
                log(&log_line("accept_error", &[("error", e.to_string().into()), ("wait_ms", (backoff.as_millis() as u64).into())]));
                std::thread::sleep(backoff);
                backoff = (backoff * 2).min(BACKOFF.1);
                continue;
            }
        };
        let place = match daemon.admission.connect(peer.ip(), daemon.deadlines.hello) {
            Ok(p) => p,
            Err(why) => {
                log(&log_line("refused", &[("conn", conn.into()), ("peer", peer.to_string().into()), ("why", why.into())]));
                continue;
            }
        };
        let peer = peer.to_string();
        log(&log_line("accept", &[("conn", conn.into()), ("peer", peer.clone().into())]));
        let spawned = {
            let (notary, daemon, log) = (notary.clone(), daemon.clone(), log.clone());
            std::thread::Builder::new().spawn(move || {
                let _place = place;
                let started = Instant::now();
                let admission = daemon.admission.clone();
                let hook = |p: &crate::session::Phase| {
                    let (sessions, bytes) = admission.in_use();
                    let prepared = admission.prepared();
                    log(&log_line(
                        "phase",
                        &[
                            ("conn", conn.into()),
                            ("phase", p.name.into()),
                            ("ms", (p.wall.as_millis() as u64).into()),
                            ("sent", p.traffic.bytes.into()),
                            ("rounds", p.traffic.rounds.into()),
                            ("received", p.traffic.received.into()),
                            ("wait_ms", (p.traffic.wait_ns / 1_000_000).into()),
                            ("send_ms", (p.traffic.send_ns / 1_000_000).into()),
                            ("sessions", sessions.into()),
                            ("prepared", prepared.into()),
                            ("admitted_mb", (bytes >> 20).into()),
                        ],
                    ));
                };
                // The hello deadline runs from the accept: what the peek took, the hello has not.
                let peeked = crate::mesh::peek_hello_within(&stream, daemon.deadlines.hello);
                let mut daemon = daemon;
                daemon.deadlines.hello = daemon.deadlines.hello.saturating_sub(started.elapsed());
                let r = match peeked {
                    Ok(crate::mesh::Hello::Join) => {
                        let r = daemon
                            .quorum
                            .as_ref()
                            .ok_or(crate::error::MpcError::Refused("not a quorum seat"))
                            .and_then(|q| crate::mesh::serve_join(stream, q));
                        if let Err(e) = r {
                            log(&log_line("join", &[("conn", conn.into()), ("error", format!("{e:?}").into())]));
                        }
                        return;
                    }
                    Ok(crate::mesh::Hello::Quorum) => crate::mesh::serve_seat(stream, &notary, &daemon, hook),
                    Ok(crate::mesh::Hello::Pair) => crate::remote::serve_notary_admitted(stream, &notary, Some(&daemon), hook),
                    Err(e) => Err(e),
                };
                let ms = (started.elapsed().as_millis() as u64).into();
                let line = match r {
                    Ok(report) => log_line(
                        "end",
                        &[("conn", conn.into()), ("peer", peer.into()), ("ms", ms), ("signed", u64::from(report.signed.is_some()).into())],
                    ),
                    Err(e) => log_line("end", &[("conn", conn.into()), ("peer", peer.into()), ("ms", ms), ("error", format!("{e:?}").into())]),
                };
                log(&line);
            })
        };
        if let Err(e) = spawned {
            log(&log_line("refused", &[("conn", conn.into()), ("why", format!("no thread: {e}").into())]));
        }
    }
    Ok(())
}

/// One structured log line: `{"t":<unix ms>,"ev":"<event>",<fields>}` with string or number
/// fields, JSON-escaped.
#[must_use]
pub fn log_line(event: &str, fields: &[(&str, LogValue)]) -> String {
    let t = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_millis());
    let mut s = format!("{{\"t\":{t},\"ev\":{}", json_str(event));
    for (k, v) in fields {
        s.push(',');
        s.push_str(&json_str(k));
        s.push(':');
        match v {
            LogValue::Str(x) => s.push_str(&json_str(x)),
            LogValue::Num(x) => s.push_str(&x.to_string()),
        }
    }
    s.push('}');
    s
}

/// A log field's value.
pub enum LogValue {
    Str(String),
    Num(u64),
}

impl From<&str> for LogValue {
    fn from(s: &str) -> Self {
        Self::Str(s.to_string())
    }
}

impl From<String> for LogValue {
    fn from(s: String) -> Self {
        Self::Str(s)
    }
}

impl From<u64> for LogValue {
    fn from(n: u64) -> Self {
        Self::Num(n)
    }
}

impl From<usize> for LogValue {
    fn from(n: usize) -> Self {
        Self::Num(n as u64)
    }
}

fn json_str(s: &str) -> String {
    let mut o = String::with_capacity(s.len() + 2);
    o.push('"');
    for c in s.chars() {
        match c {
            '"' => o.push_str("\\\""),
            '\\' => o.push_str("\\\\"),
            c if (c as u32) < 0x20 => o.push_str(&format!("\\u{:04x}", c as u32)),
            c => o.push(c),
        }
    }
    o.push('"');
    o
}

/// Solve the hello puzzle: the least `x` such that `SHA3-256("pqtlsn/puzzle/v1" || sid || x)`
/// starts with `bits` zero bits.
#[must_use]
pub fn solve_puzzle(sid: &[u8; 32], bits: u8) -> u64 {
    (0u64..).find(|x| puzzle_ok(sid, bits, *x)).expect("a solution exists")
}

/// Whether `x` solves the hello puzzle for `sid` at `bits`.
#[must_use]
pub fn puzzle_ok(sid: &[u8; 32], bits: u8, x: u64) -> bool {
    let h = pqtlsn_crypto::keccak::sha3_256_parts(&[b"pqtlsn/puzzle/v1", sid, &x.to_le_bytes()]);
    let bits = usize::from(bits);
    let full = bits / 8;
    h[..full.min(32)].iter().all(|b| *b == 0) && (bits % 8 == 0 || full >= 32 || h[full] >> (8 - bits % 8) == 0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::session::Mode;
    use pqtlsn_crypto::tls13::{CipherSuite, NamedGroup};

    /// A seat whose key signs a fixed number of releases (review A7): the session holding the
    /// last release is never cut off, no session is admitted that the key could not sign for, and
    /// the seat is finished only when that session has ended.
    #[test]
    fn a_seat_bound_by_its_releases_admits_what_it_can_sign_and_finishes_after_the_last() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let left = Arc::new(AtomicUsize::new(2));
        let a = Admission::new(8, usize::MAX);
        assert!(!a.finished(), "a seat not bound by releases never finishes");
        let l = left.clone();
        a.bound_by_releases(move || l.load(Ordering::SeqCst));
        let s1 = a.admit(1).unwrap();
        let s2 = a.admit(1).unwrap();
        assert_eq!(a.admit(1).err(), Some("the seat's key has no release left for another session"), "two releases left, two sessions hold them");
        // The first session ends without a release (its prover left): its place is free again.
        drop(s1);
        let s3 = a.admit(1).unwrap();
        // Both sessions sign: the key is spent while both are still posting their releases.
        left.store(0, Ordering::SeqCst);
        assert!(a.admit(1).is_err(), "nothing is admitted once the key is spent");
        assert!(!a.finished(), "two releases are in flight");
        drop(s2);
        assert!(!a.finished(), "one release is in flight");
        drop(s3);
        assert!(a.finished());
        assert!(a.admit(1).is_err());
    }

    /// Review S8: an attested seat whose attestation would lapse before a release lands admits
    /// nothing (its key's releases are not spent on answers no attested consumer takes), and admits
    /// again once a renewal lands. A session admitted before is not cut off.
    #[test]
    fn an_attested_seat_admits_only_while_its_attestation_will_count() {
        use std::sync::atomic::{AtomicBool, Ordering};
        let counts = Arc::new(AtomicBool::new(true));
        let a = Admission::new(8, usize::MAX);
        let c = counts.clone();
        a.bound_by_attestation(move || c.load(Ordering::SeqCst));
        let s1 = a.admit(1).unwrap();
        counts.store(false, Ordering::SeqCst);
        assert_eq!(
            a.admit(1).err(),
            Some("the seat's attestation lapses before a release of this session could land; it admits again once a renewal lands")
        );
        assert_eq!(a.in_use().0, 1, "the session admitted before keeps its place");
        drop(s1);
        counts.store(true, Ordering::SeqCst);
        assert!(a.admit(1).is_ok(), "a renewal landed");
    }

    /// Two notaries sharing one pool (the identities of one trust domain): a session either refuses
    /// takes nothing from the pool, the pool's refusal is the session's, and a place comes back when
    /// the session holding it ends.
    #[test]
    fn a_shared_pool_bounds_every_notary_that_shares_it() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let free = Arc::new(AtomicUsize::new(2));
        struct Place(Arc<AtomicUsize>);
        impl Drop for Place {
            fn drop(&mut self) {
                self.0.fetch_add(1, Ordering::SeqCst);
            }
        }
        impl PoolPlace for Place {
            fn keep(&mut self, _: usize) {}
            fn bound(&mut self, _: usize) -> Result<(), &'static str> {
                Ok(())
            }
        }
        let bind = |a: &Arc<Admission>| {
            let free = free.clone();
            a.bound_by_pool(move |_, _| {
                free.fetch_update(Ordering::SeqCst, Ordering::SeqCst, |n| n.checked_sub(1)).map_err(|_| "the pool is full")?;
                Ok(Box::new(Place(free.clone())) as Box<dyn PoolPlace>)
            });
        };
        let (a, b) = (Admission::new(2, 1000), Admission::new(2, 1000));
        bind(&a);
        bind(&b);
        let x = a.admit(100).unwrap();
        assert_eq!(a.admit(2000).err(), Some("the notary's memory budget is spent"));
        assert_eq!(free.load(Ordering::SeqCst), 1, "a session its own notary refused took nothing from the pool");
        let y = b.admit(100).unwrap();
        assert_eq!(b.admit(100).err(), Some("the pool is full"));
        assert_eq!(b.in_use(), (1, 100), "the pool's refusal admits nothing");
        drop(x);
        let z = b.admit(100).unwrap();
        assert_eq!((a.in_use(), b.in_use()), ((0, 0), (2, 200)));
        drop((y, z));
        assert_eq!(free.load(Ordering::SeqCst), 2);
    }

    /// Round 3: a deferred session waiting for its commitment ([`Admitted::wait`]) gives back its
    /// place under the session cap at once, and its bytes except those it keeps (the asymmetric
    /// engine's proof state); a seat bound by its key's releases is not finished while one waits
    /// (its release is still to post), and a waiting session's spent signature does not count
    /// against the releases left.
    #[test]
    fn a_waiting_session_frees_its_place_and_keeps_the_seat_alive() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let left = Arc::new(AtomicUsize::new(1));
        let a = Admission::new(1, 1000);
        let l = left.clone();
        a.bound_by_releases(move || l.load(Ordering::SeqCst));
        let mut first = a.admit(600).unwrap();
        assert_eq!(a.admit(100).err(), Some("the notary is at its session cap"));
        // It endorses (the key's last signature) and waits, keeping 200 bytes.
        left.store(0, Ordering::SeqCst);
        first.wait(200);
        assert_eq!((a.in_use(), a.waiting()), ((0, 200), 1));
        assert!(!a.finished(), "a release is still owed");
        left.store(1, Ordering::SeqCst);
        assert_eq!(a.admit(900).err(), Some("the notary's memory budget is spent"), "the kept bytes stay booked");
        let mut second = a.admit(800).unwrap();
        second.wait(0);
        second.wait(0);
        assert_eq!((a.in_use(), a.waiting()), ((0, 200), 2), "waiting twice is waiting once");
        drop((first, second));
        assert_eq!((a.in_use(), a.waiting()), ((0, 0), 0));
        left.store(0, Ordering::SeqCst);
        assert!(a.finished());
    }

    /// Item 1 (warm pool), the seat's half: a prepared session books its whole session and is
    /// admitted only while a running session of its size still fits beside it, a place and its
    /// bytes; bound, its booking moves in place to what the bound session needs (a growth that
    /// does not fit is refused and leaves the booking as it was; a running session is then
    /// refused exactly as if it had been admitted running); ended unbound (its ttl, a refusal), it
    /// gives everything back. The shared pool is told whether a place is for a prepared session,
    /// and what its holder binds to and keeps while it waits.
    #[test]
    fn a_prepared_session_books_its_session_and_never_takes_the_last_place() {
        use std::sync::Mutex as M;
        let a = Admission::new(3, 1000);
        // A place and 400 bytes are left beside a 400-byte prepared session: admitted.
        let mut p = a.admit_prepared(400).unwrap();
        assert_eq!((a.in_use(), a.prepared()), ((1, 400), 1));
        // A second one would leave 200 bytes: not a running session of its size.
        assert_eq!(a.admit_prepared(400).err(), Some("a prepared session would leave no place for a running one"));
        // The control: a running session of that size is admitted where the prepared one was not.
        let r = a.admit(400).unwrap();
        assert_eq!(a.admit_prepared(100).err(), Some("a prepared session would leave no place for a running one"), "one place left");
        // Bound to a request needing 650 bytes: 250 more than prepared, which 1000 cannot take
        // beside the running 400; the booking stays. Bound to one of 500: it grows in place.
        assert_eq!(p.bind(650).err(), Some("the notary's memory budget is spent"));
        assert_eq!((a.in_use(), a.prepared()), ((2, 800), 1), "a refused bind leaves the booking as it was");
        p.bind(500).unwrap();
        p.bind(10).unwrap();
        assert_eq!((a.in_use(), a.prepared()), ((2, 900), 0), "binding twice is binding once");
        assert_eq!(a.admit(101).err(), Some("the notary's memory budget is spent"));
        let last = a.admit(100).unwrap();
        drop((p, r, last));
        assert_eq!((a.in_use(), a.prepared()), ((0, 0), 0));
        // A prepared session that ends unbound (its ttl ran out, its bind was refused) returns its
        // booking and its place among the prepared.
        let p = a.admit_prepared(450).unwrap();
        drop(p);
        assert_eq!((a.in_use(), a.prepared()), ((0, 0), 0));
        // A notary of one place never holds a prepared session; of two, one.
        assert!(Admission::new(1, usize::MAX).admit_prepared(1).is_err());
        let two = Admission::new(2, usize::MAX);
        let _held = two.admit_prepared(1).unwrap();
        assert!(two.admit_prepared(1).is_err() && two.admit(1).is_ok());
        // The pool hears what kind of place it gives, and the bind and the wait of its holder.
        #[derive(Default)]
        struct Seen(M<Vec<String>>);
        struct Place(Arc<Seen>);
        impl PoolPlace for Place {
            fn keep(&mut self, b: usize) {
                self.0 .0.lock().unwrap().push(format!("keep {b}"));
            }
            fn bound(&mut self, b: usize) -> Result<(), &'static str> {
                self.0 .0.lock().unwrap().push(format!("bound {b}"));
                Ok(())
            }
        }
        let seen = Arc::new(Seen::default());
        let pooled = Admission::new(4, 1000);
        let s = seen.clone();
        pooled.bound_by_pool(move |bytes, prepared| {
            s.0.lock().unwrap().push(format!("take {bytes} {prepared}"));
            Ok(Box::new(Place(s.clone())) as Box<dyn PoolPlace>)
        });
        let mut p = pooled.admit_prepared(300).unwrap();
        let _r = pooled.admit(100).unwrap();
        p.bind(250).unwrap();
        p.wait(50);
        assert_eq!(*seen.0.lock().unwrap(), ["take 300 true", "take 100 false", "bound 250", "keep 50"]);
        assert_eq!(pooled.in_use(), (1, 150), "250 bound, 50 kept while it waits, beside the running 100");
    }

    /// Item 3: every booking is the measured seat peak of its shape with the margin, plus what a
    /// peer can make the link hold ([`crate::net::LINK_HOLD`]) and the relayed response twice. Each
    /// shape measured on bb2 (2026-12-12, `examples/party_heap.rs`: engine, check, requests,
    /// response records read, the seat's peak in MiB) is booked at its peak and 10% at least, and
    /// at most a tolerance above that (10% for the shapes the constants are read from, up to 20% for
    /// the record counts the steepest step stands for): a constant moved away from its measurement
    /// fails here. A prepared session is booked at its expected response. A checked session is
    /// booked one segment of the check ([`crate::respcheck::SEGMENT_RECORDS`]) and what it keeps of
    /// each record past it: the largest record limit the chain allows books under 1.7 GiB (128 MiB
    /// of it the link's hold) authenticated and under 2 GiB asymmetric, and no record limit at all
    /// more than any seat holds.
    #[test]
    fn bookings_are_the_measured_peaks_with_their_margin() {
        use crate::session::ResponseCheck;
        // (engine, checked, requests, records, request length, peak MiB, tolerance %, KeyUpdates
        // followed): a session measured with fewer updates than the cap is booked the rest on top.
        const MEASURED: [(Engine, bool, u8, u32, usize, usize, usize, usize); 22] = [
            (Engine::Authenticated, false, 1, 4, 96, 832, 10, 0),
            (Engine::Authenticated, true, 1, 4, 96, 1084, 10, 0),
            (Engine::Authenticated, false, 4, 13, 96, 1097, 10, 0),
            (Engine::Authenticated, true, 4, 13, 96, 1677, 10, 0),
            (Engine::Authenticated, true, 1, 17, 96, 1233, 10, 0),
            (Engine::Authenticated, true, 1, 33, 96, 1217, 10, 0),
            (Engine::Authenticated, true, 1, 64, 96, 1224, 10, 0),
            (Engine::Authenticated, true, 1, 129, 96, 1268, 10, 0),
            (Engine::Authenticated, true, 1, 256, 96, 1290, 10, 0),
            (Engine::Asymmetric, false, 1, 4, 96, 413, 10, 0),
            (Engine::Asymmetric, true, 1, 4, 96, 543, 10, 0),
            (Engine::Asymmetric, true, 4, 13, 96, 654, 10, 0),
            (Engine::Asymmetric, true, 1, 17, 96, 698, 10, 0),
            (Engine::Asymmetric, true, 1, 33, 96, 705, 20, 0),
            (Engine::Asymmetric, true, 1, 64, 96, 816, 20, 0),
            (Engine::Asymmetric, true, 1, 129, 96, 987, 20, 0),
            (Engine::Asymmetric, true, 1, 256, 96, 1376, 20, 0),
            (Engine::Authenticated, true, 1, 4, 4096, 1369, 10, 0),
            (Engine::Authenticated, true, 1, 4, 16383, 2399, 10, 0),
            (Engine::Asymmetric, true, 1, 4, 16383, 1632, 10, 0),
            (Engine::Authenticated, true, 1, 7, 96, 1089, 10, 2),
            (Engine::Asymmetric, true, 1, 7, 96, 680, 10, 2),
        ];
        let shape = |engine, check: bool, requests: u8, records: u32, len: usize| {
            let mut cfg = Config::new(NamedGroup::MlKem1024, CipherSuite::ChaCha20Poly1305Sha256, Mode::TwoParty);
            (cfg.engine, cfg.release, cfg.requests, cfg.max_request_len) = (engine, pqtlsn_wire::table::Release::Deferred, requests, len);
            cfg.response_check = if check { ResponseCheck::TagsAndClose } else { ResponseCheck::Off };
            (cfg.max_response_records, cfg.max_response_len) = (records - 1, 64 << 10);
            cfg
        };
        for (engine, check, requests, records, len, peak_mib, above_pct, updates) in MEASURED {
            let cfg = shape(engine, check, requests, records, len);
            let unmeasured =
                if check { (pqtlsn_wire::check::MAX_FOLLOWED_KEY_UPDATES as usize - updates) * peak(engine).per_key_update * 110 / 100 } else { 0 };
            let session = session_memory(&cfg) - crate::net::LINK_HOLD - 2 * cfg.max_response_len - unmeasured;
            let least = peak_mib * MIB * 110 / 100;
            let most = least + least * above_pct / 100;
            assert!(
                (least..=most).contains(&session),
                "{engine:?} check {check} {requests} x {records} of {len} B: booked {} MiB, measured {peak_mib}",
                session / MIB
            );
        }
        // A prepared session: the check's material for the expected response, no record past it,
        // whatever limit the configuration it was made from carries.
        let mut open = shape(Engine::Authenticated, true, 1, 4, 96);
        (open.max_response_records, open.max_response_len) = (u32::MAX, 16 << 20);
        let unchecked = Config { response_check: ResponseCheck::Off, release: pqtlsn_wire::table::Release::Relayed, ..open };
        let check = 252 * MIB * 110 / 100;
        assert!(prepared_memory(&open).abs_diff(session_memory(&unchecked) + check) <= 1, "the expected response's material and nothing per record");
        // Records made on demand cost their material up to a segment, then what is kept of each.
        let segment = (pqtlsn_wire::records::EXPECTED_RESPONSE.len() + crate::respcheck::SEGMENT_RECORDS) as u32;
        let at = |records: u32| {
            let cfg = Config { max_response_records: records, max_response_len: crate::session::response_ceiling(records, 66_580), ..open };
            session_memory(&cfg) - 2 * cfg.max_response_len
        };
        assert!((at(segment - 1) - at(segment - 2)).abs_diff(13 * MIB * 110 / 100) <= 1, "within a segment, a record's material");
        assert!((at(segment + 1) - at(segment)).abs_diff((512 << 10) * 110 / 100) <= 1, "past it, what is kept of a record");
        assert!(at(256) < 1_700 * MIB, "the largest record limit: {} MiB", at(256) / MIB);
        // The asymmetric engine, too, holds one segment's records: the largest limit books under
        // 2 GiB, so a stock 4,096 MiB seat admits every limit the chain allows under either engine.
        let asym =
            Config { engine: Engine::Asymmetric, max_response_records: 256, max_response_len: crate::session::response_ceiling(256, 66_580), ..open };
        assert!(session_memory(&asym) < 2_048 * MIB, "the largest record limit, asymmetric: {} MiB", session_memory(&asym) / MIB);
        assert!(session_memory(&open) > 64 << 30, "no record limit at all: more than any seat holds");
    }

    /// Under AES-128-GCM the booking covers the measured seat peaks (`Peak::gcm_per_byte`'s runs:
    /// heap MiB at the seat for one request answered in three records with a body of 1,900 and
    /// 32,000 bytes, the session's response limit the relayed response's size), and at most 1.6
    /// times them unless the ChaCha20 session's own booking is what books it; an asymmetric GCM
    /// session books more than the same ChaCha20 one once its records are large,
    /// and a response limit of the default 16 MiB books one record stage's bytes (authenticated) or
    /// more than 64 GiB (asymmetric: all of it).
    #[test]
    fn gcm_bookings_cover_the_measured_peaks() {
        use crate::session::ResponseCheck;
        for (engine, body, peak_mib) in [
            (Engine::Authenticated, 1_900usize, 881usize),
            (Engine::Authenticated, 32_000, 911),
            (Engine::Asymmetric, 1_900, 357),
            (Engine::Asymmetric, 32_000, 788),
        ] {
            let mut cfg = Config::new(NamedGroup::MlKem1024, CipherSuite::Aes128GcmSha256, Mode::TwoParty);
            (cfg.engine, cfg.release, cfg.response_check) = (engine, pqtlsn_wire::table::Release::Deferred, ResponseCheck::TagsAndClose);
            // A head, two body records and close_notify, each with header, type, tag and framing.
            (cfg.max_response_records, cfg.max_response_len) = (3, body + 4 * (4 + 5 + 17) + 200);
            let session = session_memory(&cfg) - crate::net::LINK_HOLD - 2 * cfg.max_response_len;
            let chacha = Config { suite: CipherSuite::ChaCha20Poly1305Sha256, ..cfg };
            let chacha_booked = session_memory(&chacha) - crate::net::LINK_HOLD - 2 * cfg.max_response_len;
            eprintln!("GCM booking {engine:?} body {body}: {} MiB booked ({} for ChaCha20), {peak_mib} measured", session / MIB, chacha_booked / MIB);
            assert!(session >= peak_mib * MIB, "{engine:?} body {body}: booked {} MiB, measured {peak_mib}", session / MIB);
            // Over-booking shows: at most 1.6 times the peak, unless the ChaCha20 session's own
            // booking is what books it (asymmetric, small records).
            assert!(
                session * 10 <= peak_mib * MIB * 16 || session * 100 <= chacha_booked * 106,
                "{engine:?} body {body}: booked {} MiB, measured {peak_mib}",
                session / MIB
            );
            if body > 16_000 && engine == Engine::Asymmetric {
                assert!(session_memory(&cfg) > session_memory(&chacha), "{engine:?}");
            }
            // The authenticated engine holds one record stage, the asymmetric one all 16 MiB.
            let open = Config { max_response_len: crate::session::MAX_RESPONSE_LEN, ..cfg };
            if engine == Engine::Asymmetric {
                assert!(session_memory(&open) > 64 << 30, "{engine:?}: 16 MiB of GCM response");
            } else {
                assert_eq!(
                    session_memory(&open) - 2 * open.max_response_len,
                    session_memory(&Config { max_response_len: 16_640, ..cfg }) - 2 * 16_640,
                    "one record stage"
                );
            }
        }
    }

    /// Review W4 F2: the relay ceiling a seat books ([`crate::session::response_ceiling`]) is the
    /// bytes the fee is priced on ([`pqtlsn_wire::records::committed_ceiling`]: the byte limit and
    /// the record that crosses it) and each record's four-byte relay framing, saturating: one
    /// function under both, so the fee and the booking cannot price different responses.
    #[test]
    fn the_booked_ceiling_is_the_fee_s_byte_basis_and_its_framing() {
        use pqtlsn_wire::records::{committed_ceiling, MAX_PAYLOAD};
        for (records, bytes) in [(3u32, 1u32), (3, 5 * 1024), (256, 66_580), (70, 66_000)] {
            let basis = usize::try_from(committed_ceiling(bytes)).unwrap();
            assert_eq!(basis, bytes as usize + 5 + MAX_PAYLOAD);
            assert_eq!(crate::session::response_ceiling(records, bytes), basis + 4 * (records as usize + 1));
        }
        assert_eq!(committed_ceiling(1), 16_646, "the review's case: one byte declared, one whole record committed");
        assert_eq!(crate::session::response_ceiling(u32::MAX, u32::MAX), u32::MAX as usize + 5 + MAX_PAYLOAD + 4 * (u32::MAX as usize + 1));
    }

    /// A session no idle notary of this budget admits is refused for good and told why: for its
    /// response limit when the expected response's limit would fit, else for itself; the control,
    /// the same session of a small limit, fits.
    #[test]
    fn a_session_beyond_the_whole_budget_is_refused_for_its_limit_or_itself() {
        let mut cfg = Config::new(NamedGroup::MlKem1024, CipherSuite::ChaCha20Poly1305Sha256, Mode::TwoParty);
        (cfg.engine, cfg.release, cfg.response_check) =
            (Engine::Authenticated, pqtlsn_wire::table::Release::Deferred, crate::session::ResponseCheck::TagsAndClose);
        (cfg.max_response_records, cfg.max_response_len) = (3, 64 << 10);
        let large = Config { max_response_records: 255, ..cfg };
        let (small_b, large_b) = (session_memory(&cfg), session_memory(&large));
        assert!(large_b > small_b);
        let budget = small_b + (large_b - small_b) / 2;
        assert_eq!(beyond_budget(&cfg, budget), None);
        assert_eq!(beyond_budget(&large, budget), Some(RESPONSE_LIMIT_BEYOND_MEMORY));
        assert_eq!(beyond_budget(&large, small_b - 1), Some(SESSION_BEYOND_MEMORY));
        assert_eq!(Admission::new(4, budget).never_admits(&large), Some(RESPONSE_LIMIT_BEYOND_MEMORY));
    }

    #[test]
    fn admission_caps_sessions_and_memory_and_returns_both() {
        let a = Admission::new(2, 1000);
        let x = a.admit(600).unwrap();
        assert_eq!(a.admit(500).err(), Some("the notary's memory budget is spent"));
        let y = a.admit(400).unwrap();
        assert_eq!(a.admit(0).err(), Some("the notary is at its session cap"));
        assert_eq!(a.in_use(), (2, 1000));
        drop(x);
        assert_eq!(a.in_use(), (1, 400));
        drop(y);
        assert_eq!(a.in_use(), (0, 0));
        let mut cfg = Config::new(NamedGroup::MlKem1024, CipherSuite::ChaCha20Poly1305Sha256, Mode::TwoParty);
        cfg.engine = Engine::Asymmetric;
        let asym = session_memory(&cfg);
        cfg.engine = Engine::Authenticated;
        assert!(session_memory(&cfg) > asym && asym > 442 << 20);
    }

    /// Connections are capped in all and per source; a source's bound counts only connections
    /// still within their hello deadline, and an IPv6 `/64` is one source.
    #[test]
    fn connections_are_capped_in_all_and_per_source() {
        let a = Admission::with_connections(1, 0, 3, 2);
        let ip = |s: &str| s.parse::<IpAddr>().unwrap();
        let long = Duration::from_secs(60);
        let x = a.connect(ip("10.0.0.1"), long).unwrap();
        let _y = a.connect(ip("10.0.0.1"), long).unwrap();
        assert_eq!(a.connect(ip("10.0.0.1"), long).err(), Some("this source has too many connections in their hello"));
        let _z = a.connect(ip("2001:db8::1"), long).unwrap();
        assert_eq!(a.connect(ip("10.0.0.2"), long).err(), Some("the notary is at its connection cap"));
        drop(x);
        let _w = a.connect(ip("2001:db8::2"), long).unwrap();
        assert_eq!(a.connect(ip("10.0.0.2"), long).err(), Some("the notary is at its connection cap"));
        let b = Admission::with_connections(1, 0, 8, 1);
        let _p = b.connect(ip("2001:db8:0:1::1"), long).unwrap();
        assert!(b.connect(ip("2001:db8:0:1::ffff"), long).is_err(), "one /64 is one source");
        assert!(b.connect(ip("2001:db8:0:2::1"), long).is_ok(), "another /64 is another");
        // Past its hello deadline a connection no longer counts against its source (it has been
        // admitted, or it has been closed).
        let _q = b.connect(ip("10.0.0.3"), Duration::ZERO).unwrap();
        assert!(b.connect(ip("10.0.0.3"), Duration::ZERO).is_ok());
    }

    /// Before the peer has proved anything, a silent connection and one that sends a byte at a
    /// time are both closed at the hello deadline, counted from the accept; a source past its
    /// bound is closed at once; the daemon serves on after all of them.
    #[test]
    fn silent_and_trickling_connections_are_cut_at_the_hello_deadline() {
        use std::io::{Read, Write};
        use std::net::{TcpListener, TcpStream};
        let notary = Arc::new(crate::remote::NotaryConfig {
            policy: Box::new(|name| Some(pqtlsn_tls::flight::FlightPolicy::web(name.to_string(), 0))),
            engines: vec![Engine::Asymmetric],
            identity: Arc::new(pqtlsn_crypto::mldsa::SigningKey::from_seed(&[1; 32])),
            limits: crate::remote::NotaryLimits::default(),
        });
        let hello = Duration::from_millis(500);
        let daemon = DaemonConfig {
            admission: Admission::with_connections(4, usize::MAX, 16, 2),
            deadlines: Deadlines { hello, ..Deadlines::default() },
            quorum: None,
        };
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = l.local_addr().unwrap();
        std::thread::spawn(move || run(l, notary, daemon, Arc::new(|_| {})));
        // Whether the daemon closes `s` within `within`; what it writes first is read and dropped.
        let closed_within = |s: &mut TcpStream, within: Duration| {
            let until = std::time::Instant::now() + within;
            let mut b = [0u8; 256];
            loop {
                let Some(left) = until.checked_duration_since(std::time::Instant::now()).filter(|d| !d.is_zero()) else { return false };
                s.set_read_timeout(Some(left)).unwrap();
                match s.read(&mut b) {
                    Ok(0) => return true,
                    Ok(_) => {}
                    Err(e) if matches!(e.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut) => return false,
                    Err(_) => return true,
                }
            }
        };
        let t = std::time::Instant::now();
        let mut a = TcpStream::connect(addr).unwrap();
        let mut b = TcpStream::connect(addr).unwrap();
        let mut c = TcpStream::connect(addr).unwrap();
        assert!(closed_within(&mut c, Duration::from_millis(300)), "a third silent connection from one source is closed at once");
        assert!(closed_within(&mut a, Duration::from_secs(3)) && closed_within(&mut b, Duration::from_secs(3)), "silent connections are closed");
        assert!(t.elapsed() < hello + Duration::from_millis(1500), "at the hello deadline: {:?}", t.elapsed());
        // A trickle: the frame header and 16 bytes at once (past the peek), then one byte every
        // 50 ms of a 64-byte block, each byte well inside any per-read timeout.
        let mut d = TcpStream::connect(addr).unwrap();
        let t = std::time::Instant::now();
        d.write_all(&[0, 0, 0, 64]).unwrap();
        d.write_all(&[0u8; 16]).unwrap();
        let mut cut = false;
        while t.elapsed() < Duration::from_secs(3) {
            if d.write_all(&[0]).is_err() || closed_within(&mut d, Duration::from_millis(50)) {
                cut = true;
                break;
            }
        }
        assert!(cut && t.elapsed() < hello + Duration::from_millis(1000), "a trickle is cut at the hello deadline: {:?}", t.elapsed());
        // The loop still serves: a fresh connection gets the daemon's refusal of a bad hello.
        let mut e = TcpStream::connect(addr).unwrap();
        crate::remote::write_block(&mut e, b"not a hello at all, twenty bytes or so").unwrap();
        assert_eq!(crate::remote::read_block(&mut e, 64).unwrap(), b"unknown hello");
    }

    #[test]
    fn puzzles_are_bound_to_the_session_and_cost_what_they_say() {
        let sid = [7u8; 32];
        let x = solve_puzzle(&sid, 12);
        assert!(puzzle_ok(&sid, 12, x));
        assert!((0..x).all(|y| !puzzle_ok(&sid, 12, y)), "the least solution");
        // Bound to the session: another session id has another solution.
        assert_ne!(solve_puzzle(&[8u8; 32], 12), x);
        assert!(puzzle_ok(&sid, 0, 0));
        // About 2^12 tries on average: well under 2^16 for one sample.
        assert!(x < 1 << 16);
    }

    #[test]
    fn log_lines_are_json() {
        let l = log_line("refused", &[("peer", "1.2.3.4:5".into()), ("why", "a \"quoted\"\nline".into()), ("mb", 12u64.into())]);
        assert!(l.starts_with("{\"t\":") && l.ends_with("\"mb\":12}"));
        assert!(l.contains("\\\"quoted\\\"\\u000aline"));
    }
}
