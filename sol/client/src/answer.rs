//! A request, made and answered: [`create`] makes the request account (self-proving, or for the
//! pool), and [`attempt`] is what a key the request allows runs to answer it: a session with one of
//! the request's seats through `pqtlsn_cli`'s notary client under the chain's release rule
//! (`pqtlsn_sol_seat::chain::ChainProver`), the commitment sent from this process
//! (`pqtlsn_sol_seat::commit::TxCommitter`), the seat's release waited for, and the response
//! opened; or, when another prover's commitment landed first, the loss. Settling and closing are
//! [`crate::finish`]'s. `ask`, `request create`, `prover run`, `prover bridge` and the
//! applications' keepers all run these, in this process.
//!
//! The server's name and key, and the request's template, are computed here from the URL (and a
//! probe of the server), never copied by hand. Everything is read and sent at the profile's one
//! commitment.

use crate::ctx::Ctx;
use crate::finish;
use crate::net::Landed;
use crate::out::{b58, dregg, Out};
use crate::profile::{self, Res};
use pqtlsn_cli::notarize::{self, Deferred, Notary, Options, Request};
use pqtlsn_sol_seat::chain::{self, ChainView};
use pqtlsn_sol_seat::soltx::{Address, Instruction, Keypair};
use pqtlsn_sol_wire::account::request as rq;
use pqtlsn_sol_wire::fees::{Asked, Floor, Floors};
use pqtlsn_sol_wire::policy::{self, Check, Engines, Mode, ProverPay};
use pqtlsn_sol_wire::timing;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

/// The least slots a prover wants before a request's deadline to start a session for it: a whole
/// cold session ([`pqtlsn_sol_wire::timing::SESSION_MS`], 60 s over a home uplink; 3 to 8 s
/// beside a seat daemon) at the fastest slot, `lasting(SESSION_MS)`, 400 slots (86 s at the
/// 215 ms measured on mainnet-beta); one it cannot finish in time is not started.
pub const SESSION_SLOTS: u64 = 400;
/// Slots each request after a session's first adds to it: the driver sends one a second
/// (`Timing::request_gap`, [`pqtlsn_sol_wire::timing::REQUEST_GAP_MS`]) at the fastest slot,
/// `lasting(REQUEST_GAP_MS)`, 7.
pub const REQUEST_SLOTS: u64 = 7;
/// How many attempts the default deadline holds: an attempt whose seat endorses and then does not
/// release costs a session, the seat's commit window and the release window before the request
/// reopens ([`finish::unreleased`]), and the next listed seat serves.
pub const ATTEMPTS: u64 = 3;

/// The slots a prover wants before a request's deadline to start a session of `requests`
/// requests: [`SESSION_SLOTS`], and [`REQUEST_SLOTS`] for each request after the first.
#[must_use]
pub fn session_slots(requests: u8) -> u64 {
    SESSION_SLOTS + REQUEST_SLOTS * u64::from(requests.saturating_sub(1))
}

/// The default slots from creation to the deadline of a request of `requests` requests whose
/// response limit is `max_bytes` (0: the largest, [`rq::MAX_BUFFER`]): [`ATTEMPTS`] attempts, each
/// a session ([`session_slots`]), the commit window a seat signs for the most a commitment under
/// that limit holds (the limit and the record that crosses it, [`chain::commit_window`]), the
/// release window and the finalized lag after it.
#[must_use]
pub fn deadline_slots(requests: u8, max_bytes: u32) -> u64 {
    let limit = if max_bytes == 0 { rq::MAX_BUFFER } else { max_bytes };
    let committed = limit as usize + rq::MAX_RECORD as usize;
    ATTEMPTS * (session_slots(requests) + chain::commit_window(committed) + rq::RELEASE_WINDOW_SLOTS + timing::FINALITY_SLOTS)
}

/// The response limits a request declares ([`rq::MAX_RESPONSE_RECORDS`],
/// [`rq::MAX_RESPONSE_BYTES`]): the prover stops reading at the first record that crosses either,
/// and the request concludes OVER_LIMIT if fewer than its requests' whole responses came before.
/// A client declares them from its probe of the server ([`Probe::limits`]), else
/// [`Limits::default_for`]; larger ones, up to [`Limits::LARGEST`], are asked for by name and priced
/// by the floor.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Limits {
    pub records: u16,
    pub bytes: u32,
}

impl Limits {
    /// The largest limits the program takes.
    pub const LARGEST: Self = Self { records: rq::LARGEST_RECORDS, bytes: rq::MAX_BUFFER };

    /// The limits of `n` requests whose server nothing measured: the default ones for each
    /// ([`rq::default_limits`]), which a single request's session fee covers.
    #[must_use]
    pub const fn default_for(n: u8) -> Self {
        let (records, bytes) = rq::default_limits(n);
        Self { records, bytes }
    }
}

/// A pool request's terms for its prover.
#[derive(Clone, Debug, Default)]
pub struct Pool {
    /// `None`: the stock prover floor for the request ([`default_fees`]).
    pub prover_fee: Option<u64>,
    /// The provers that may commit it, 0 to [`rq::MAX_PROVERS`], distinct: the first at once, the
    /// others once [`rq::PROVER_WINDOW_SLOTS`] have passed since the request was opened
    /// ([`rq::may_commit`]); none: any key.
    pub provers: Vec<Address>,
    /// The prover is paid only if every query matched (`rq::PAY_ON_MATCH`).
    pub pay_on_match: bool,
}

/// A question for the chain: what the server is asked, what is read from its answer, which seats
/// may run the session, and the terms.
#[derive(Clone, Debug)]
pub struct Question {
    /// The requests, 1 to `MAX_REQUESTS`, to one server, sent in order on one connection, one a
    /// second (each its URL, headers and body): the session sends these bytes, and the request
    /// account names the digest of their list of templates.
    pub requests: Vec<Request>,
    /// The encoded queries, concatenated (`pqtlsn_sol_extract::Query::encode`).
    pub query: Vec<u8>,
    /// The seat accounts the request lists, 1 to [`rq::MAX_SEATS`]: any one of them may serve it,
    /// and an answer is as good as the weakest of them. A prover tries them in this order, each
    /// reached as the profile's entry for its account says.
    pub seats: Vec<Address>,
    /// `None`: the profile's key proves it itself.
    pub pool: Option<Pool>,
    /// `None`: the highest floor among the listed seats for the request ([`default_fees`]).
    pub seat_fee: Option<u64>,
    /// Default [`deadline_slots`] for the requests and the declared limit.
    pub deadline_slots: Option<u64>,
    /// The response limits the request declares; `None`: from the probe of the server, its
    /// answer's records and two more, its bytes and half again, rounded up to a KiB
    /// ([`Probe::limits`]). A larger limit is asked for here, and priced.
    pub limits: Option<Limits>,
    /// The response check. `None`: a pool request's is `tags+close` where the server ended its
    /// answer to the request's own template with `close_notify` and `tags` otherwise ([`probe`]);
    /// a self-proving request has none. The applications' keepers ask theirs by the same rule
    /// ([`keeper_check`]).
    pub check: Option<Check>,
    /// SHA-256 of the server's key (its SPKI) to pin; `None`: what the server presents now.
    pub spki_sha256: Option<[u8; 32]>,
    /// The template digest the caller expects (a keeper rebuilding a request it read from an
    /// account): refused, naming both, if this request's differs.
    pub template: Option<[u8; 32]>,
    /// A sealed answer's recipient (an Ed25519 public key: a Solana address): the prover seals its
    /// pad to it, the program never reads the response, and only the recipient unseals it
    /// (`pqtlsn-sol unseal`). `None`: the answer is public. Self-proving only
    /// ([`policy::Rule::PoolSealed`]).
    pub sealed_to: Option<Address>,
}

impl Question {
    /// The question's policy on the axes of sol-pqtlsn's table, under `check`; its engines are
    /// the table's default for its mode ([`Engines::default_for`]: a pool request takes only the
    /// authenticated engine, a self-proving one either), which no client changes.
    #[must_use]
    pub fn policy(&self, check: Check, suite: pqtlsn_wire::table::Suite) -> policy::Request {
        let mode = if self.pool.is_some() { Mode::Pool } else { Mode::SelfProving };
        policy::Request {
            mode,
            check,
            prover_pay: if self.pool.as_ref().is_some_and(|p| p.pay_on_match) { ProverPay::OnMatch } else { ProverPay::OnAnswer },
            engines: Engines::default_for(mode),
            answer: self.answer(),
            suite,
        }
    }

    /// Who can read the answer: its recipient alone when it is sealed to one.
    #[must_use]
    pub const fn answer(&self) -> policy::Answer {
        if self.sealed_to.is_some() {
            policy::Answer::Sealed
        } else {
            policy::Answer::Public
        }
    }

    /// The URL as the request account stores it: the first request's.
    #[must_use]
    pub fn url(&self) -> String {
        let u = &self.requests[0].url;
        format!("https://{}{}", u.host_header(), u.path)
    }

    /// The server every request goes to.
    #[must_use]
    pub fn server(&self) -> &notarize::HttpsUrl {
        &self.requests[0].url
    }

    /// How many requests the session sends.
    #[must_use]
    pub fn n_requests(&self) -> u8 {
        u8::try_from(self.requests.len()).unwrap_or(u8::MAX)
    }

    /// The encoded list of templates and the list's digest (what the account and the statement
    /// name), checked against [`Self::template`].
    pub fn template(&self) -> Res<(Vec<u8>, [u8; 32])> {
        let (encoded, _, digest) = Request::templates(&self.requests)?;
        match self.template {
            Some(want) if want != digest => Err(format!(
                "the request to {} has the template {}, not the {} expected: its headers or body differ from the ones the account was made with",
                self.url(),
                pqtlsn_crypto::hex(&digest),
                pqtlsn_crypto::hex(&want)
            )),
            _ => Ok((encoded, digest)),
        }
    }
}

/// What a user agrees to before a command creates a request of a URL they chose (`ask`, `request
/// create`).
pub const PUBLIC_RESPONSE: &str = "The whole response becomes public on-chain when the seat releases. Continue?";

/// What a user agrees to before a command creates a sealed request (`--sealed-to`).
pub const SEALED_RESPONSE: &str = "The response is sealed: only the recipient's key opens it (`pqtlsn-sol unseal`), not the seat and not the public, and the program never reads it, so no consumer reads an answer on-chain. The pad is sealed to the recipient with X25519, the one classical step: whoever later breaks Curve25519 opens a recorded sealed answer. Continue?";

impl Question {
    /// What a user agrees to before this question's request is created: [`PUBLIC_RESPONSE`], or
    /// [`SEALED_RESPONSE`] for a sealed one.
    #[must_use]
    pub const fn confirmation(&self) -> &'static str {
        if self.sealed_to.is_some() {
            SEALED_RESPONSE
        } else {
            PUBLIC_RESPONSE
        }
    }
}

/// `--sealed-to`'s check, before anything is signed: a sealed answer is self-proving
/// ([`policy::Rule::PoolSealed`]), and its recipient must be an Ed25519 key a secret opens (on the
/// curve, in the prime-order subgroup), or the pad sealed to it is lost.
pub fn check_sealed_to(recipient: &Address, pool: bool) -> Res<()> {
    if pool {
        return Err(format!("--sealed-to: {}", policy::Rule::PoolSealed.why()));
    }
    if pqtlsn_crypto::sealed::ed25519_public_to_x25519(recipient).is_none() {
        return Err(format!(
            "--sealed-to {}: not an Ed25519 public key any secret key has (off the curve, of small order, or outside the prime-order subgroup): a pad sealed to it would be lost",
            b58(recipient)
        ));
    }
    Ok(())
}

/// The SHA-256 of the key (SPKI) the server of the `https://` URL `url` presents now, its chain
/// checked under the profile's server roots ([`server_roots`]) as the session's will be.
pub fn server_key(ctx: &Ctx, url: &str) -> Res<[u8; 32]> {
    server_key_at(&notarize::parse_https_url(url)?, &server_roots(ctx)?)
}

/// Of the keys `accepted` (a sentry's, a payment's), the one a request of `url` pins: the only one,
/// else the one its server presents now ([`server_key_at`] under the profile's roots); an error if it presents none of them,
/// since a request pinning another accepted key could not be answered.
pub fn presented_key(ctx: &Ctx, url: &notarize::HttpsUrl, accepted: &[[u8; 32]]) -> Res<[u8; 32]> {
    match accepted {
        [] => Err(format!("{}: no server key is accepted", url.host)),
        [only] => Ok(*only),
        _ => {
            let now = server_key_at(url, &server_roots(ctx)?)?;
            if accepted.contains(&now) {
                Ok(now)
            } else {
                Err(format!(
                    "{}: the server presents the key {} (SPKI SHA-256), none of the {} accepted",
                    url.host,
                    pqtlsn_crypto::hex(&now),
                    accepted.len()
                ))
            }
        }
    }
}

/// The SHA-256 of the key `url`'s server presents now (at its pinned addresses if it has them),
/// through one plain TLS 1.3 GET, its chain checked under `roots` (none: the Mozilla roots) as the
/// session's will be.
pub fn server_key_at(url: &notarize::HttpsUrl, roots: &[Vec<u8>]) -> Res<[u8; 32]> {
    let get = pqtlsn_tls::http::build_get_request(&url.host_header(), "/", &[]).map_err(|e| e.to_string())?;
    let (n, _) = clear_send_chain(url, &[pqtlsn_mpc::notarize::Request::new(&get, &[])], roots, &chain_suites(false))?;
    n.flight
        .certificate_chain
        .first()
        .and_then(|c| pqtlsn_tls::webpki::leaf_spki_sha256(c))
        .ok_or_else(|| format!("{}: no server key in the certificate chain", url.host))
}

/// The suites a request may declare (`policy::Rule::ChainSuite`), in the order its client tries
/// them on the server, the first it completes being the one the request declares and its fees are
/// priced by: for a request under the response check AES-128-GCM first, whose check costs a
/// fraction of ChaCha20-Poly1305's in traffic (`pqtlsn_sol_wire::fees::PER_RESPONSE_RECORD_KB`);
/// for an unchecked one ChaCha20-Poly1305 first, the cheaper to make the request in and to open
/// on-chain. The one place the suite is chosen.
#[must_use]
pub const fn chain_suites(checked: bool) -> [pqtlsn_crypto::tls13::CipherSuite; 2] {
    use pqtlsn_crypto::tls13::CipherSuite::{Aes128GcmSha256, ChaCha20Poly1305Sha256};
    if checked {
        [Aes128GcmSha256, ChaCha20Poly1305Sha256]
    } else {
        [ChaCha20Poly1305Sha256, Aes128GcmSha256]
    }
}

/// [`notarize::clear_send`] under the first of `order` (of [`chain_suites`]) the server completes,
/// and that suite.
fn clear_send_chain(
    url: &notarize::HttpsUrl,
    list: &[pqtlsn_mpc::notarize::Request],
    roots: &[Vec<u8>],
    order: &[pqtlsn_crypto::tls13::CipherSuite],
) -> Res<(pqtlsn_mpc::notarize::Notarized, pqtlsn_wire::table::Suite)> {
    use pqtlsn_crypto::tls13::NamedGroup;
    let mut errors = Vec::new();
    for &suite in order {
        match notarize::clear_send(url, list, NamedGroup::X25519MlKem768, suite, roots) {
            Ok(n) => return Ok((n, pqtlsn_wire::table::Suite::from_id(suite.id()).ok_or("a suite with no table value")?)),
            Err(e) => errors.push(format!("{}: {e}", suite.name())),
        }
    }
    Err(format!("{}: no suite the program opens completed a handshake ({})", url.host, errors.join("; ")))
}

/// What the requester's client learns of a server before it creates a request for it, from the
/// requests sent in the clear as the session will send them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Probe {
    /// The suite it completed, the first of [`chain_suites`] it takes: what the request declares,
    /// and a session for it runs.
    pub suite: pqtlsn_wire::table::Suite,
    /// SHA-256 of the key (SPKI) it presents, its chain checked under the profile's roots.
    pub spki: [u8; 32],
    /// Whether its answer ended with `close_notify`.
    pub close_notify: bool,
    /// How many requests were sent, and how many whole, delimited responses came back, in order.
    pub requests: usize,
    pub responses: usize,
    /// The records of the answer and their bytes as a buffer holds them (5-byte headers and tags
    /// included).
    pub records: usize,
    pub bytes: usize,
}

impl Probe {
    /// The check a pool request of this server takes by default: `tags+close` where the server
    /// ends its answer with `close_notify` (a truncated response is then the prover's fault), `tags`
    /// otherwise (a server that never sends one would make every honest answer FAULTED).
    #[must_use]
    pub const fn check(&self) -> Check {
        if self.close_notify {
            Check::TagsAndClose
        } else {
            Check::Tags
        }
    }

    /// Whether the server answered every request of a list on one connection, each response
    /// whole: what a list needs before a request is made of it. A single request needs nothing.
    #[must_use]
    pub const fn kept_alive(&self) -> bool {
        self.requests <= 1 || self.responses == self.requests
    }

    /// The limits a request declares by default: the probed records and two more, the probed
    /// bytes and half again, rounded up to a KiB; at most the largest the program takes.
    #[must_use]
    pub fn limits(&self) -> Limits {
        self.limits_for(self.requests)
    }

    /// [`Self::limits`] for a list of `n` requests to the same server, scaled from the probed
    /// ones: what a keeper's batch declares after probing a few of its requests.
    #[must_use]
    pub fn limits_for(&self, n: usize) -> Limits {
        let per = self.requests.max(1);
        let records = (self.records * n).div_ceil(per) + 2;
        let bytes = (self.bytes * n * 3).div_ceil(2 * per).div_ceil(1024).max(1) * 1024;
        Limits { records: records.min(usize::from(rq::LARGEST_RECORDS)) as u16, bytes: bytes.min(rq::MAX_BUFFER as usize) as u32 }
    }
}

/// The server of `requests` (all to one) sent them over one plain TLS 1.3 connection (at its
/// pinned addresses if it has them), one a second as the session's driver sends them, its chain
/// checked under `roots` (none: the Mozilla roots) as the session's will be: the key it presents,
/// whether its answer ended with `close_notify`, how many whole responses came back, and the
/// answer's records and bytes, read as a session reads it; under the suite a request `checked` or
/// not declares ([`chain_suites`]).
pub fn probe(requests: &[Request], roots: &[Vec<u8>], checked: bool) -> Res<Probe> {
    probe_reading(requests, roots, &chain_suites(checked)).map(|(p, _)| p)
}

/// [`probe`], with the answer's bytes as they came (the HTTP responses, in order).
fn probe_reading(requests: &[Request], roots: &[Vec<u8>], order: &[pqtlsn_crypto::tls13::CipherSuite]) -> Res<(Probe, Vec<u8>)> {
    let list = notarize::mpc_requests(requests)?;
    let url = &requests[0].url;
    let (n, suite) = clear_send_chain(url, &list, roots, order)?;
    let spki = n
        .flight
        .certificate_chain
        .first()
        .and_then(|c| pqtlsn_tls::webpki::leaf_spki_sha256(c))
        .ok_or_else(|| format!("{}: no server key in the certificate chain", url.host))?;
    let methods: Vec<&str> = requests.iter().map(|r| if r.data.is_some() { "POST" } else { "GET" }).collect();
    let responses = pqtlsn_tls::http::completeness_each(&n.response_plaintext, &methods)
        .map_or(0, |c| c.iter().take_while(|c| **c == pqtlsn_tls::http::Completeness::Complete).count());
    let p = Probe {
        suite,
        spki,
        close_notify: n.response_close_notify,
        requests: requests.len(),
        responses,
        records: n.response_records.len(),
        bytes: n.response_records.iter().map(Vec::len).sum(),
    };
    Ok((p, n.response_plaintext))
}

/// [`probe`], refused for a list the server does not answer whole on one connection: a request
/// made of it would never be answered.
pub fn probe_list(requests: &[Request], roots: &[Vec<u8>], checked: bool) -> Res<Probe> {
    probe_list_reading(requests, roots, &chain_suites(checked)).map(|(p, _)| p)
}

/// [`probe_list`], with the answer's bytes ([`probe_reading`]).
fn probe_list_reading(requests: &[Request], roots: &[Vec<u8>], order: &[pqtlsn_crypto::tls13::CipherSuite]) -> Res<(Probe, Vec<u8>)> {
    let (p, answer) = probe_reading(requests, roots, order)?;
    if !p.kept_alive() {
        return Err(format!(
            "{} answered {} of the {} requests whole on one connection{}: it does not keep a connection alive for this list, so no session could answer it",
            requests[0].url.host,
            p.responses,
            p.requests,
            if p.close_notify { " and closed" } else { "" }
        ));
    }
    Ok((p, answer))
}

/// The JSON kind of the value the JSON pointer query `query` selects in the first HTTP response of
/// `answer` (a probe's bytes, [`probe_reading`]), as the program's extractor reads it: string,
/// number or bool (`pqtlsn_sol_extract::TYPE_*`), or the extractor's refusal under every one of
/// them (`TargetTypeMismatch` for a null).
pub fn value_kind(answer: &[u8], query: &pqtlsn_sol_extract::Query) -> Result<u8, pqtlsn_sol_extract::Error> {
    use pqtlsn_sol_extract::{Error, Extractor, TYPE_BOOL, TYPE_NUMBER, TYPE_STRING};
    let read = |q: &pqtlsn_sol_extract::Query| -> Result<(), Error> {
        let mut x = Extractor::init(q)?;
        // The first response alone: a byte at a time up to its end, as the program would stop.
        for b in answer.chunks(1) {
            if x.done() {
                break;
            }
            x.feed(q, b)?;
        }
        x.finish(q).map(|_| ())
    };
    let mut why = Error::TargetTypeMismatch;
    for kind in [TYPE_STRING, TYPE_NUMBER, TYPE_BOOL] {
        match read(&pqtlsn_sol_extract::Query { expected_type: kind, ..*query }) {
            Ok(()) => return Ok(kind),
            Err(Error::TargetTypeMismatch) => {}
            Err(e) => why = e,
        }
    }
    Err(why)
}

/// How a request's queries take the JSON kind of their value.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Kinds {
    /// As encoded (named, or a caller's own): a probe that shows another kind is said.
    Given,
    /// Each JSON pointer query's from the probe's answer, as the value it selects stands there
    /// ([`value_kind`]); the encoded kind where the probe shows none.
    FromProbe,
}

/// `query` (encoded queries, concatenated) with each JSON pointer query's kind as `kinds` says,
/// read against the probe's `answer`; what it found said.
fn kinds_by_probe(query: &[u8], answer: &[u8], kinds: Kinds, out: &Out) -> Res<Vec<u8>> {
    use pqtlsn_sol_extract::{Query, EXTRACT_JSON};
    let mut taken = Vec::with_capacity(query.len());
    for chunk in query.chunks(Query::SIZE) {
        let Ok(q) = Query::decode(chunk) else {
            taken.extend_from_slice(chunk);
            continue;
        };
        if q.extract_kind != EXTRACT_JSON {
            taken.extend_from_slice(chunk);
            continue;
        }
        let what = crate::cli::show::describe_query(&q);
        let named = kind_name(q.expected_type);
        let q = match (value_kind(answer, &q), kinds) {
            (Ok(k), Kinds::FromProbe) => {
                if k != q.expected_type {
                    out.note(format!("{what}: the probe's answer holds a {} there: the query takes --type {} from it", kind_name(k), kind_name(k)));
                }
                Query { expected_type: k, ..q }
            }
            (Ok(k), Kinds::Given) if k != q.expected_type => {
                out.note(format!(
                    "{what}: the probe's answer holds a {} there, not the {named} asked: such an answer settles UNANSWERED (--type {} reads it)",
                    kind_name(k),
                    kind_name(k)
                ));
                q
            }
            (Err(e), Kinds::FromProbe) => {
                out.note(format!(
                    "{what}: the probe's answer shows no string, number or bool there ({e:?}): the query asks a {named}; name its kind with --type"
                ));
                q
            }
            _ => q,
        };
        taken.extend_from_slice(&q.encode());
    }
    Ok(taken)
}

/// A JSON kind as `--type` names it.
fn kind_name(kind: u8) -> &'static str {
    match kind {
        pqtlsn_sol_extract::TYPE_STRING => "string",
        pqtlsn_sol_extract::TYPE_NUMBER => "number",
        pqtlsn_sol_extract::TYPE_BOOL => "bool",
        pqtlsn_sol_extract::TYPE_NULL => "null",
        _ => "raw",
    }
}

/// The probe a keeper's requests to the server of `requests` go by ([`probe_list`] of the first
/// two of them: enough to see the server keep the connection alive, and what a response takes):
/// made the first time this process asks that server and kept for every later request to it (a
/// keeper asks the same targets round after round), made again when a list follows a probe of one.
/// Its check is the one the keeper's requests take; its bytes for each response size the keeper's
/// batches and their limits ([`Probe::limits_for`]).
pub fn keeper_probe(ctx: &Ctx, requests: &[Request], out: &Out) -> Res<Probe> {
    static PROBED: std::sync::Mutex<Vec<(String, u16, Probe)>> = std::sync::Mutex::new(Vec::new());
    let (host, port) = (requests[0].url.host.clone(), requests[0].url.port);
    let want = requests.len().min(2);
    if let Some((_, _, p)) = PROBED.lock().expect("not poisoned").iter().find(|(h, pt, p)| *h == host && *pt == port && p.requests >= want) {
        return Ok(*p);
    }
    // A keeper's requests are pool requests, checked (`keeper_check`).
    let p = probe_list(&requests[..want], &server_roots(ctx)?, true)?;
    out.note(format!(
        "{host} answered {} request{} in {} records, {} B, and ended {}: this keeper's requests to it are checked {}",
        p.requests,
        if p.requests == 1 { "" } else { "s" },
        p.records,
        p.bytes,
        if p.close_notify { "with close_notify" } else { "without close_notify" },
        p.check().name()
    ));
    let mut probed = PROBED.lock().expect("not poisoned");
    probed.retain(|(h, pt, _)| !(*h == host && *pt == port));
    probed.push((host, port, p));
    Ok(p)
}

/// The configuration of [`attempt`]'s session for a request of `requests` (to one server)
/// declaring `limits` and `suite` under `check`: two parties, the authenticated engine, a public
/// answer's release order, the requests' count and longest record ([`notarize::session_config`]),
/// and the request's limits with the relay ceiling they need ([`chain::configure`]). What its seat
/// admits it by.
pub fn session_for(requests: &[Request], limits: Limits, check: Check, suite: pqtlsn_wire::table::Suite) -> Res<pqtlsn_mpc::session::Config> {
    use pqtlsn_crypto::tls13::{CipherSuite, NamedGroup};
    let o = Options { engine: pqtlsn_mpc::session::Engine::Authenticated, ..Options::default() };
    let suite = CipherSuite::from_id(suite.id()).ok_or("a suite this build does not know")?;
    let mut cfg = notarize::session_config(requests, NamedGroup::X25519MlKem768, suite, o.mode, &o)?;
    // A keeper's requests are pool requests, whose answer is public (`policy::Rule::PoolSealed`).
    cfg.release = policy::Answer::Public.release();
    cfg.response_check = pqtlsn_mpc::session::ResponseCheck::from_byte(check as u8).ok_or("a response check this build does not know")?;
    let n = cfg.requests;
    chain::configure(&mut cfg, n, limits.records, limits.bytes);
    Ok(cfg)
}

/// The memory a seat books for that session ([`session_for`]): `pqtlsn_mpc::daemon::session_memory`,
/// the one function its admission and its "never fits" refusal go by, under the suite the
/// request declares. What a keeper sizes a batch by against a seat's budget
/// (`cli::sentry::batch_size`).
pub fn booking(requests: &[Request], limits: Limits, check: Check, suite: pqtlsn_wire::table::Suite) -> Res<usize> {
    Ok(pqtlsn_mpc::daemon::session_memory(&session_for(requests, limits, check, suite)?))
}

/// A request made.
#[derive(Clone, Debug)]
pub struct Made {
    pub request: Address,
    pub seat_fee: u64,
    /// 0 for a self-proving request.
    pub prover_fee: u64,
    /// The check it demands (the default resolved).
    pub check: Check,
    /// Its queries as it names them (each kind taken from the probe where asked,
    /// [`create_kinds_by_probe`]).
    pub query: Vec<u8>,
    pub landed: Vec<Landed>,
}

/// The fees a request offers when its caller names none, each the least its worker takes for the
/// request `asked` by the rule every party prices with ([`pqtlsn_sol_wire::fees`]): the seat's,
/// the highest floor among `seats` (the floors of the listed seats: a seat's profile entry, else
/// the stock [`Floors::SEAT`]); the prover's, for a pool request, the stock [`Floors::PROVER`]
/// (whoever takes it is a stranger).
#[must_use]
pub fn default_fees(seats: &[Floors], pool: bool, asked: Asked) -> (Floor, Option<Floor>) {
    let seat = seats.iter().map(|f| f.floor(asked)).max_by_key(|f| f.total).unwrap_or_else(|| Floors::SEAT.floor(asked));
    (seat, pool.then(|| Floors::PROVER.floor(asked)))
}

/// `rq::bond` of the checked pool request a `CreateRequest` offering `seat_fee` makes: the seat
/// fee and its builders' share (`rq::BUILDER_ON_SEAT`, which `CreateRequest` writes as
/// `rq::builder_share` of it). What a client compares with a prover's `max_bond` before the request
/// exists, by the prover's own measure (`cli::prover::servable`).
#[must_use]
pub const fn pool_bond(seat_fee: u64) -> u64 {
    seat_fee.saturating_add(rq::builder_share(seat_fee))
}

/// What a request's fees price ([`Asked`]) when it carries a template list of `template_len` bytes
/// (0 for a self-proving request), demands `check`, sends `n_requests` and declares `limits` and
/// `suite`: a zero limit as the largest the program stores. How [`create`] prices a request, and a
/// keeper the batch it plans (`cli::sentry::batch_size`).
#[must_use]
pub fn asked(template_len: usize, check: Check, n_requests: u8, limits: Limits, suite: pqtlsn_wire::table::Suite) -> Asked {
    let stored = |declared: u32, largest: u32| if declared == 0 { largest } else { declared };
    Asked {
        template_len,
        checked: (check as u8) & rq::CHECK_TAGS != 0,
        requests: n_requests,
        max_records: stored(u32::from(limits.records), u32::from(rq::LARGEST_RECORDS)) as u16,
        max_bytes: stored(limits.bytes, rq::MAX_BUFFER),
        suite: suite as u8,
    }
}

/// The floors of `seats` as this profile knows them: a seat's own entry's, else the stock
/// [`Floors::SEAT`] (a stranger's). What [`default_fees`] offers the highest of.
#[must_use]
pub fn seat_floors(ctx: &Ctx, seats: &[Address]) -> Vec<Floors> {
    seats.iter().map(|s| seat_entry(ctx, s).map_or(Floors::SEAT, |(_, e)| e.floors())).collect()
}

/// A floor as its profile keys make it, each term that adds something, the check's terms under
/// the keys of the suite the request declares (`_aes128` for AES-128-GCM): `112.2 DREGG
/// (min_fee_checked 108 + 1 started KiB of template × min_fee_per_kb 4.2)`.
#[must_use]
pub fn floor_line(f: &Floor) -> String {
    let aes = f.suite == rq::SUITE_AES_128_GCM;
    let by_suite = |key: &str| if aes { format!("{key}_aes128") } else { key.to_string() };
    let session = if f.by_checked { by_suite("min_fee_checked") } else { "min_fee".to_string() };
    let terms = [
        (f.kib, "started KiB of template", "min_fee_per_kb".to_string(), f.per_kb),
        (f.extra_requests, "more requests", "min_fee_per_request".to_string(), f.per_request),
        (f.extra_records, "more response records", by_suite("min_fee_per_response_record"), f.per_response_record),
        (f.extra_kib, "more KiB of response", by_suite("min_fee_per_response_kb"), f.per_response_kb),
    ];
    let sized: String = terms
        .iter()
        .filter(|(n, .., rate)| *n != 0 && *rate != 0)
        .map(|(n, what, key, rate)| format!(" + {n} {what} × {key} {}", dregg(*rate)))
        .collect();
    format!("{} DREGG ({session} {}{sized})", dregg(f.total), dregg(f.session))
}

/// What a request offers one worker, `fee`, beside the floor it is priced against: the floor's
/// line when `fee` is the default, else the fee `given` and the floor.
#[must_use]
pub fn offer_line(what: &str, fee: u64, given: bool, f: &Floor) -> String {
    if given {
        format!("{what} {} DREGG as given (the floor: {})", dregg(fee), floor_line(f))
    } else {
        format!("{what} {}", floor_line(f))
    }
}

/// Make the request `q` asks, the profile's key its requester (and, self-proving, its prover):
/// refused before anything is signed if the program would refuse its policy, if a listed seat is
/// not a live seat or is listed twice, or if the template is not the one expected. The builders'
/// and the requester's DREGG accounts are created in the same transaction if they do not exist yet.
pub fn create(ctx: &Ctx, q: &Question, out: &Out) -> Res<Made> {
    create_with(ctx, q, &[], out)
}

/// [`create`] with `lead` first in the transaction that creates the request (or, for a pool
/// request, in the first of its template upload): an application's own instructions that do not
/// depend on the request (the registry sentry's `Track` of the artifact the reading is for). A
/// refused `lead` refuses that transaction, and nothing of it lands.
pub fn create_with(ctx: &Ctx, q: &Question, lead: &[Instruction], out: &Out) -> Res<Made> {
    make(ctx, q, lead, Suites::Chain, Kinds::Given, out)
}

/// [`create`], each JSON pointer query of `q` taking its value's kind from the probe's answer, as
/// the value it selects stands there ([`value_kind`]), in place of the kind it encodes (a default
/// the caller's user did not name: `ask` and `request create` without `--type`); the kind encoded
/// where the probe shows none, and said. As the response limit and the server's key come from the
/// probe unless named.
pub fn create_kinds_by_probe(ctx: &Ctx, q: &Question, out: &Out) -> Res<Made> {
    make(ctx, q, &[], Suites::Chain, Kinds::FromProbe, out)
}

/// What `ask` and `request create` make: [`create_kinds_by_probe`] (`kinds_by_probe`, no `--type`)
/// or [`create`], under `suite` where the user names one (`--suite`): the probe then tries that
/// suite alone, and a server that does not complete it refuses the request before anything is
/// signed; `None`, the first of [`chain_suites`] the server completes.
pub fn create_asked(ctx: &Ctx, q: &Question, suite: Option<pqtlsn_crypto::tls13::CipherSuite>, kinds_by_probe: bool, out: &Out) -> Res<Made> {
    let kinds = if kinds_by_probe { Kinds::FromProbe } else { Kinds::Given };
    make(ctx, q, &[], suite.map_or(Suites::Chain, Suites::Only), kinds, out)
}

/// How a request's suite is chosen ([`make`]).
#[derive(Clone, Copy)]
enum Suites {
    /// The first of [`chain_suites`] the probe completes.
    Chain,
    /// This one, the probe completing it, or the request is refused.
    Only(pqtlsn_crypto::tls13::CipherSuite),
    /// This one, without the probe ([`create_declared`]).
    Declared(pqtlsn_wire::table::Suite),
}

/// [`create`] without the probe: the request declares `suite`, the server key `q` names (it must
/// name one) and its check and limits as named (unchecked and the default limits if not), and
/// nothing goes to the server first. What a requester whose client skips or races the probe makes,
/// which the program cannot tell from any other request: a server may answer the probe well and
/// the session badly, and then only the session's own rules stand between it and a commitment.
pub fn create_declared(ctx: &Ctx, q: &Question, suite: pqtlsn_wire::table::Suite, out: &Out) -> Res<Made> {
    make(ctx, q, &[], Suites::Declared(suite), Kinds::Given, out)
}

/// [`create_with`], under the suite `suites` chooses ([`Suites`]), its queries' kinds as `kinds`
/// says (against the probe's answer).
fn make(ctx: &Ctx, q: &Question, lead: &[Instruction], suites: Suites, kinds: Kinds, out: &Out) -> Res<Made> {
    if q.seats.is_empty() || q.seats.len() > rq::MAX_SEATS {
        return Err(format!("a request lists 1 to {} seats, not {}", rq::MAX_SEATS, q.seats.len()));
    }
    let (encoded, template) = q.template()?;
    if let Some(r) = &q.sealed_to {
        check_sealed_to(r, q.pool.is_some())?;
    }
    // A pool prover reads the requests' bytes from the template buffer; a self-proving one has
    // them.
    let template_len = if q.pool.is_some() { encoded.len() } else { 0 };
    if template_len > rq::MAX_TEMPLATE {
        return Err(format!("the requests' template list is {template_len} B, over the {} B a pool request carries", rq::MAX_TEMPLATE));
    }
    // Each of them one joint request record at most, as `CreateRequest` reads the list
    // (`rq::list_digest`): a longer one is refused here, before its template buffer is paid for.
    if q.pool.is_some() {
        use pqtlsn_wire::records::MAX_REQUEST_RECORD;
        let list = pqtlsn_tls::request::decode_templates(&encoded).map_err(|e| e.to_string())?;
        if let Some((i, r)) = list.iter().enumerate().find(|(_, r)| r.text.len() > MAX_REQUEST_RECORD) {
            return Err(format!(
                "request {} is {} B, over the {MAX_REQUEST_RECORD} B of one request record a pool request carries for each",
                i + 1,
                r.text.len()
            ));
        }
    }
    for (i, s) in q.seats.iter().enumerate() {
        if q.seats[..i].contains(s) {
            return Err(format!("seat {} is listed twice", b58(s)));
        }
    }
    let payer = ctx.keypair()?;
    let me = payer.address();
    let ix = ctx.ix()?;
    for s in &q.seats {
        let seat = ctx.chain.owned("seat", s, &ctx.base())?;
        if seat.get(..8) != Some(&pqtlsn_sol_wire::account::seat::MAGIC[..]) {
            return Err(format!("seat {}: not a live seat account (closed, or another layout)", b58(s)));
        }
    }
    let url = q.url();
    let host = &q.server().host;
    let n_requests = q.n_requests();
    // Unless the suite is declared ([`create_declared`]), the requests go to the server in the
    // clear first, as the session will send them: the suite the request declares is the first the server completes ([`chain_suites`]: AES-128-GCM first
    // for a checked request), its check and limits (unless named) come from what it answers, and
    // a list must be answered whole on one connection.
    let checked = q.check.map_or(q.pool.is_some(), |c| c != Check::Off);
    let order = match suites {
        Suites::Declared(_) => Vec::new(),
        Suites::Chain => chain_suites(checked).to_vec(),
        Suites::Only(s) => vec![s],
    };
    let (suite, probed, query) = if let Suites::Declared(s) = suites {
        (s, None, q.query.clone())
    } else {
        let (p, answer) = probe_list_reading(&q.requests, &server_roots(ctx)?, &order).map_err(|e| match suites {
            Suites::Only(s) => format!("--suite {}: {e}", s.name()),
            _ => e,
        })?;
        out.note(format!(
            "{host} answered {} request{} under {} in {} records, {} B, ending {}",
            p.requests,
            if p.requests == 1 { "" } else { "s" },
            p.suite.name(),
            p.records,
            p.bytes,
            if p.close_notify { "with close_notify" } else { "without close_notify" },
        ));
        (p.suite, Some(p), kinds_by_probe(&q.query, &answer, kinds, out)?)
    };
    let spki = match (q.spki_sha256, probed) {
        (Some(s), _) => s,
        (None, Some(p)) => p.spki,
        (None, None) => return Err(format!("a request made without the probe names {host}'s key (its SPKI SHA-256)")),
    };
    let check = match (q.check, &q.pool, probed) {
        (Some(c), _, _) => c,
        (None, Some(_), Some(p)) => p.check(),
        _ => Check::Off,
    };
    // Whenever the caller names no limits the server was probed above.
    let limits = q.limits.or_else(|| probed.map(|p| p.limits())).unwrap_or(Limits::default_for(n_requests));
    out.note(format!(
        "response limit: {} records, {} B{}",
        limits.records,
        limits.bytes,
        match (q.limits, probed) {
            (Some(_), _) => " as given",
            (None, Some(_)) => " from the probe",
            (None, None) => " (the default limits)",
        }
    ));
    if q.spki_sha256.is_none() {
        out.note(format!("pinning {host}'s key as it presents it now: SPKI SHA-256 {}", pqtlsn_crypto::hex(&spki)));
    }
    let policy = q.policy(check, suite);
    policy::request(&policy).map_err(|rule| rule.why().to_string())?;
    let pool = q.pool.as_ref();
    let (slot, _) = ctx.chain.clock()?;
    let asked = asked(template_len, check, n_requests, limits, suite);
    let (seat_floor, prover_floor) = default_fees(&seat_floors(ctx, &q.seats), pool.is_some(), asked);
    let seat_fee = q.seat_fee.unwrap_or(seat_floor.total);
    let prover_fee = pool.map_or(0, |p| p.prover_fee.unwrap_or_else(|| prover_floor.map_or(0, |f| f.total)));
    out.note(format!(
        "fees for {n_requests} request{}, a {template_len} B template{}: {}{}",
        if n_requests == 1 { "" } else { "s" },
        if asked.checked { ", checked" } else { "" },
        offer_line("seat", seat_fee, q.seat_fee.is_some(), &seat_floor),
        prover_floor
            .map_or_else(String::new, |f| format!("; {}", offer_line("prover", prover_fee, pool.is_some_and(|p| p.prover_fee.is_some()), &f)))
    ));
    let mut nonce = [0u8; 8];
    pqtlsn_crypto::rng::os_random(&mut nonce);
    let nonce = u64::from_le_bytes(nonce);
    let terms = pqtlsn_sol_wire::ix::CreateRequest {
        nonce,
        prover_fee,
        seat_fee,
        deadline_slot: slot
            .checked_add(q.deadline_slots.unwrap_or_else(|| deadline_slots(n_requests, limits.bytes)))
            .ok_or("--deadline-slots: past the last slot")?,
        mode: policy.mode as u8,
        prover_pay: policy.prover_pay as u8,
        check: check as u8,
        engines: policy.engines as u8,
        answer: policy.answer as u8,
        suite: suite as u8,
        recipient: q.sealed_to.unwrap_or([0; 32]),
        n_requests,
        max_response_records: limits.records,
        max_response_bytes: limits.bytes,
        provers: pool.map_or(&[][..], |p| &p.provers),
        spki_sha256: spki,
        server_name: q.server().host.as_bytes(),
        template,
        url: url.as_bytes(),
        query: &query,
    };
    if let Some(why) = terms.refusal() {
        return Err(why.into());
    }
    out.note(crate::request_cost(terms.prover_fee, seat_fee).ok_or("the fees overflow")?);
    if pool.is_some() && check != Check::Off {
        out.note(format!(
            "check: the committing prover posts a bond of {} DREGG (the seat fee and its builders' share), yours if it commits a record its check refused",
            dregg(pool_bond(seat_fee))
        ));
    }
    let mut ixs = lead.to_vec();
    if ctx.chain.account(&ix.builder_token())?.is_none() {
        out.note(format!("creating the builders' DREGG account {}, its rent paid by {}", b58(&ix.builder_token()), b58(&me)));
        ixs.push(ix.create_builder_token(me));
    }
    let (token, create) = ctx.token_to("requester", &me, &me, out)?;
    ixs.extend(create);
    let request = ix.pdas.request(&me, nonce);
    // A list's results account first: the result rows of its responses after the first.
    if n_requests > 1 {
        let len = rq::results_len(usize::from(n_requests), q.query.len() / pqtlsn_sol_extract::Query::SIZE);
        let rent = ctx.chain.rent_exempt(len)?;
        out.note(format!(
            "the results of responses 2 to {n_requests} go in its results account {} ({len} B): {rent} lamports of rent, returned when the request closes",
            b58(&ix.pdas.results(&me, &request))
        ));
        ixs.extend(ix.create_results(me, me, request, len, rent));
    }
    let create = ix.create_request(me, me, token, &q.seats, &terms);
    if pool.is_none() {
        ixs.push(create);
        let l = ctx.chain.send("create_request", &ixs, &[&payer])?;
        out.note(l.line());
        return Ok(Made { request, seat_fee, prover_fee, check, query, landed: vec![l] });
    }
    // The template buffer first, written whole, then `CreateRequest`, which freezes it.
    let rent = ctx.chain.rent_exempt(rq::BUFFER_HEAD + encoded.len())?;
    out.note(format!(
        "the request's template ({} B) goes in its template buffer {} first: {rent} lamports of rent, returned when the request closes",
        encoded.len(),
        b58(&ix.pdas.template(&me, &request))
    ));
    let fits = |t: &[pqtlsn_sol_seat::soltx::Instruction]| {
        crate::net::transaction(t, &[&payer], &[0; 32], ctx.chain.priority_fee(), pqtlsn_sol_seat::soltx::CU_MAX, || ctx.chain.v1()).is_ok()
    };
    let plan = ix.template_upload(me, me, request, &encoded, rent, ixs, create, fits)?;
    let n = plan.len();
    let mut landed = Vec::new();
    for (i, tx) in plan.iter().enumerate() {
        let what = if i + 1 == n { "create_request" } else { "write_template" };
        match ctx.chain.send(what, tx, &[&payer]) {
            Ok(l) => {
                out.note(l.line());
                landed.push(l);
            }
            Err(e) => {
                // The upload so far is the requester's alone (no request holds it): closed, its
                // rent back.
                let gone = ctx.chain.account(&ix.pdas.template(&me, &request)).ok().flatten().is_none()
                    || ctx.chain.send("close_template", &[ix.close_template(me, request)], &[&payer]).is_ok();
                return Err(if gone { e.into() } else { format!("{e}; its template buffer {} is left open", b58(&ix.pdas.template(&me, &request))) });
            }
        }
    }
    Ok(Made { request, seat_fee, prover_fee, check, query, landed })
}

/// The roots the profile checks web servers under (its `server_roots`; none: the Mozilla roots).
pub fn server_roots(ctx: &Ctx) -> Res<Vec<Vec<u8>>> {
    let mut all = Vec::new();
    for p in &ctx.profile.server_roots {
        all.extend(pqtlsn_cli::verify::read_certificates(&profile::expand(p))?);
    }
    Ok(all)
}

/// The profile's entry for the seat account `seat`, by name.
pub fn seat_entry<'a>(ctx: &'a Ctx, seat: &Address) -> Option<(&'a str, &'a profile::Seat)> {
    let s = b58(seat);
    ctx.profile.seats.iter().find(|(_, e)| e.account.as_deref() == Some(s.as_str())).map(|(n, e)| (n.as_str(), e))
}

/// How a prover reaches a seat.
pub enum Reach {
    /// Its daemon, `host:port`.
    Tcp(String),
    /// A browser tab, through a relay this prover dials.
    Relay(pqtlsn_transport::relay::RelayDial),
    /// A browser tab that dials this prover's own endpoint, opened on its router by the port
    /// mapping of the first, or reaches it through the relay of the second, dialed at once
    /// (`pqtlsn_cli::notarize::Notary::Fallback`); the relay alone when the router maps nothing.
    Fallback(pqtlsn_cli::links::DirectArgs, pqtlsn_transport::relay::RelayDial),
    /// A browser tab that dials this prover (WebTransport, or wss beside it).
    Direct(pqtlsn_cli::links::DirectArgs),
    /// A browser tab that dials the endpoint this prover keeps open (`prover run`'s
    /// `[prover.direct]`), waited for this long.
    Listening(Arc<std::sync::Mutex<pqtlsn_cli::links::DirectEndpoints>>, Duration),
}

impl Reach {
    /// What runs a seat reached this way, on the table's axis.
    #[must_use]
    pub const fn seat_kind(&self) -> policy::SeatKind {
        match self {
            Self::Tcp(_) => policy::SeatKind::Daemon,
            Self::Relay(_) | Self::Fallback(..) | Self::Direct(_) | Self::Listening(..) => policy::SeatKind::Browser,
        }
    }
}

/// Where an attested seat's record says it answers ([`crate::sentry::record_endpoint`]): its
/// owner's hint, read from the base program's attestation account of `seat`. The far end proves
/// itself with the link key the seat account names, so the hint needs no trust.
pub fn record_endpoint(ctx: &Ctx, seat: &Address) -> Res<Option<String>> {
    let base = ctx.base();
    Ok(ctx
        .chain
        .account(&crate::attest::attestation_address(&base, seat))?
        .filter(|a| a.owner == base)
        .and_then(|a| crate::sentry::record_endpoint(&a.data)))
}

/// Whether this profile can reach `seat`: an entry for it, or an attested seat's record naming
/// where it answers.
pub fn reachable(ctx: &Ctx, seat: &Address) -> bool {
    seat_entry(ctx, seat).is_some() || record_endpoint(ctx, seat).ok().flatten().is_some()
}

/// Whether this prover has a way to `seat` that it dials or waits on: an entry naming its `tcp` or
/// its `relay`, or an attested seat's record naming where it answers. A seat with none (an address,
/// or an entry with only an account) is, for a request that lists it, a seat in a browser tab that
/// dials its prover.
pub fn has_way(ctx: &Ctx, seat: &Address) -> bool {
    seat_entry(ctx, seat).is_some_and(|(_, e)| e.tcp.is_some() || e.relay.is_some()) || record_endpoint(ctx, seat).ok().flatten().is_some()
}

/// How a request through `seat`, which this profile has no way to reach, is answered: public data
/// by a pool request that a pool prover with a public address serves (the tab dials it; nobody
/// in the middle), and a private credential (`private`: a header whose value the seat never sees)
/// by proving it yourself through a relay both dial.
#[must_use]
pub fn tab_route(seat: &str, private: bool) -> String {
    let pool = format!(
        "a pool request that a pool prover with a public address serves: `pqtlsn-sol request create <URL> --pool --seat {seat} --prover <its address> --prover-fee <DREGG>`, and give the tab's holder that prover's registration (`pqtlsn-sol prover registration` on its machine) to paste into the seat page before pressing Serve"
    );
    let relay = "a relay both dial: name it in the seat's entry (`relay` and `relay_registration`, docs/RUNNING_A_PROVER.md, \"The relay\") and hand the tab the page fragment written beside the profile";
    if private {
        format!(
            "seat {seat} is a seat in a browser tab (this profile has no address to dial it at). A private credential is proved by you, its holder: through {relay}. (Public data needs no relay: {pool}.)"
        )
    } else {
        format!(
            "seat {seat} is a seat in a browser tab (this profile has no address to dial it at). Public data is answered by {pool}. A relay is for proving a private credential yourself: {relay}."
        )
    }
}

/// How the profile says `seat` is reached (its entry's `tcp`, else its `relay`, waited on for its
/// `relay_wait_s`); a relayed seat's pairing is kept, and its page fragment written, in
/// `<PQTLSN_SOL_HOME>/<profile>/relay-<name>/`. A seat the profile has no entry for is reached
/// where its attestation record says it answers, if it has one: a keeper asks attested seats
/// nobody named.
pub fn reach(ctx: &Ctx, seat: &Address) -> Res<Reach> {
    let Some((name, e)) = seat_entry(ctx, seat) else {
        if let Some(at) = record_endpoint(ctx, seat)? {
            return Ok(Reach::Tcp(at));
        }
        return Err(format!(
            "seat {}: profile \"{}\" has no entry with this account and it is no attested seat naming an endpoint, so nothing says how to reach it: a seat daemon's address goes in [{}.seats.<name>] with account = \"{}\" and tcp = \"host:port\" in {}. {}",
            b58(seat),
            ctx.name,
            ctx.name,
            b58(seat),
            ctx.path.display(),
            tab_route(&b58(seat), false)
        ));
    };
    match (&e.tcp, &e.relay) {
        (Some(t), _) => Ok(Reach::Tcp(t.clone())),
        (None, Some(at)) => {
            let registration = e.relay_registration.as_deref().ok_or_else(|| {
                format!("seats.{name}.relay needs seats.{name}.relay_registration: the file `pqtlsn relay --registration-out` wrote")
            })?;
            let dir = profile::home().join(&ctx.name).join(format!("relay-{name}"));
            std::fs::create_dir_all(&dir).map_err(|e| format!("{}: {e}", dir.display()))?;
            let dial = pqtlsn_transport::relay::RelayDial {
                at: at.clone(),
                registration: profile::expand(registration),
                pairing: Some(dir.join("pairing")),
                fragment_out: Some(dir.join("fragment")),
                wait: Duration::from_secs(e.relay_wait_s),
                // The session's own: it proves this key may commit its request (`session`).
                vouch: None,
            };
            if !e.relay_map_ports {
                return Ok(Reach::Relay(dial));
            }
            // The prover's own endpoint beside the relay, on the router's mapping: its secret
            // and port kept beside the pairing, so the tab's fragment stays the same across
            // sessions as long as the router's address does.
            let secret_file = dir.join("direct.secret");
            let port = mapped_port(&pqtlsn_cli::links::direct_secret(&secret_file)?);
            let direct = pqtlsn_cli::links::DirectArgs {
                bind: std::net::SocketAddr::new(std::net::Ipv4Addr::UNSPECIFIED.into(), port),
                public: None,
                registration_out: None,
                wait: dial.wait,
                secret_file: Some(secret_file),
                wss: None,
                portmap: Some(pqtlsn_transport::portmap::Gateway::discover()),
            };
            Ok(Reach::Fallback(direct, dial))
        }
        (None, None) => Err(format!("seats.{name} says neither tcp nor relay: how this seat is reached. {}", tab_route(name, false))),
    }
}

/// The seed of this profile's prover key (ML-DSA-87), which every session's hello proves: a seat
/// that serves listed provers only, and a relay, know a prover by its pin. Made on first use, in
/// `<PQTLSN_SOL_HOME>/<profile>/prover.seed`.
pub fn prover_seed(ctx: &Ctx, out: &Out) -> Res<[u8; 32]> {
    let path = profile::home().join(&ctx.name).join("prover.seed");
    if path.exists() {
        return crate::keys::seed(&path);
    }
    let s = crate::keys::new_seed(&path)?;
    out.note(format!("prover key made: {} (pin {})", path.display(), pqtlsn_crypto::hex(&prover_pin(&s))));
    Ok(s)
}

/// The pin (SHA3-256 of the ML-DSA-87 key) of a prover seed.
#[must_use]
pub fn prover_pin(seed: &[u8; 32]) -> [u8; 32] {
    pqtlsn_cli::keys::notary_key(seed).1
}

/// A request's outcome as its account holds it.
#[derive(Clone, Debug)]
pub struct Answer {
    pub request: Address,
    /// The serving seat ([`rq::SEAT`]): of the seats the request lists, the one whose endorsement
    /// its commitment carries (zero for a request never committed).
    pub seat: Address,
    /// The key that committed it ([`rq::SUBMITTER`]): its prover (zero for a request never
    /// committed).
    pub submitter: Address,
    pub state: u8,
    pub state_name: &'static str,
    /// Each query's value, if the request is FULFILLED.
    pub values: Vec<Option<Vec<u8>>>,
    /// Each response of its list, in order: its `Date` and every query's value where the response
    /// was read whole and every query matched it ([`pqtlsn_sol_wire::account::response`]), which
    /// stands on its own however the request as a whole concluded.
    pub responses: Vec<Option<Reply>>,
    /// The server's `Date` and the slot it was opened in (FULFILLED only, else 0).
    pub date_unix: u64,
    pub slot: u64,
    pub session_s: f64,
    /// The session ran on one prepared before the request ([`crate::warm`]): `session_s` counts
    /// from its bind.
    pub prepared: bool,
    /// The session's receipt.
    pub receipt: PathBuf,
    pub landed: Vec<Landed>,
    /// Whether the finish asked of [`attempt`] landed with the last `Open` (settled, and for the
    /// requester closed): nothing is left to send for it.
    pub finished: bool,
}

/// One response of a request's list ([`Answer::responses`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Reply {
    pub date_unix: u64,
    pub values: Vec<Vec<u8>>,
}

impl Answer {
    /// The outcome of the request of the program `program` whose account is `d`, its results
    /// account `results` (the address it was read at and its bytes; [`account::Results::NONE`] for a
    /// request of one request), taken only at the address derived for the request
    /// ([`pqtlsn_sol_wire::account::response`]).
    ///
    /// [`account::Results::NONE`]: pqtlsn_sol_wire::account::Results::NONE
    #[must_use]
    pub fn read(program: &Address, request: Address, d: &[u8], results: pqtlsn_sol_wire::account::Results<'_>) -> Self {
        let state = d.get(rq::STATE).copied().unwrap_or(u8::MAX);
        let n = usize::from(d.get(rq::N_QUERIES).copied().unwrap_or(0));
        let a = pqtlsn_sol_wire::account::answer(d);
        let responses = (0..usize::from(d.get(rq::N_REQUESTS).copied().unwrap_or(0)))
            .map(|i| {
                pqtlsn_sol_wire::account::response(&crate::unseal::SolSha, program, d, &request, results, i)
                    .map(|r| Reply { date_unix: r.date_unix, values: (0..n).filter_map(|k| r.value(k)).map(|v| v.value.to_vec()).collect() })
            })
            .collect();
        Self {
            responses,
            request,
            seat: key_at(d, rq::SEAT),
            submitter: key_at(d, rq::SUBMITTER),
            state,
            state_name: rq::state_name(state),
            values: (0..n).map(|k| pqtlsn_sol_wire::account::result(d, k).map(|r| r.value.to_vec())).collect(),
            date_unix: a.as_ref().map_or(0, |a| a.date_unix),
            slot: a.as_ref().map_or(0, |a| a.slot),
            session_s: 0.0,
            prepared: false,
            receipt: PathBuf::new(),
            landed: Vec::new(),
            finished: false,
        }
    }

    /// The first query's value as text (UTF-8 as it stands, else hex), if there is one.
    #[must_use]
    pub fn value(&self) -> Option<String> {
        self.values.first().and_then(Option::as_deref).map(text)
    }

    /// One line: `answer 1796973814 (slot 155)`, or the state it ended in.
    #[must_use]
    pub fn line(&self) -> String {
        match self.value() {
            Some(v) => format!("answer {v} (slot {})", self.slot),
            None if self.state == rq::SEALED => {
                format!("sealed: its recipient reads it with `pqtlsn-sol unseal {} --keypair <its keypair>`", b58(&self.request))
            }
            None => format!("no answer: {}", self.state_name),
        }
    }

    /// The JSON fields of the outcome.
    #[must_use]
    pub fn json(&self) -> serde_json::Value {
        serde_json::json!({
            "request": b58(&self.request),
            "seat": b58(&self.seat),
            "prover": (self.submitter != [0; 32]).then(|| b58(&self.submitter)),
            "state": self.state_name,
            "value": self.value(),
            "values": self.values.iter().map(|v| v.as_deref().map(text)).collect::<Vec<_>>(),
            "responses": self.responses.iter().map(|r| r.as_ref().map(|r| serde_json::json!({
                "date_unix": r.date_unix, "values": r.values.iter().map(|v| text(v)).collect::<Vec<_>>(),
            }))).collect::<Vec<_>>(),
            "date": (self.date_unix != 0).then(|| crate::out::iso_date(self.date_unix)),
            "date_unix": (self.date_unix != 0).then_some(self.date_unix),
            "slot": (self.slot != 0).then_some(self.slot),
            "session_s": self.session_s,
            "prepared": self.prepared,
            "receipt": self.receipt.display().to_string(),
        })
    }
}

/// A value as text: UTF-8 as it stands, else `0x` and hex.
#[must_use]
pub fn text(v: &[u8]) -> String {
    std::str::from_utf8(v).map_or_else(|_| format!("0x{}", pqtlsn_crypto::hex(v)), str::to_string)
}

/// Where the receipt of `request`'s session is kept: `<PQTLSN_SOL_HOME>/<profile>/receipts/`.
pub fn receipt_path(ctx: &Ctx, request: &Address) -> Res<PathBuf> {
    let dir = profile::home().join(&ctx.name).join("receipts");
    std::fs::create_dir_all(&dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    Ok(dir.join(format!("{}.pqtlsn", b58(request))))
}

/// Answer `request`, which the profile's key may commit (it created it self-proving, or it is a
/// pool request open to this key), through the request's seats as the profile reaches them: the
/// session, the commitment, the seat's release, the response opened. Nothing is settled. Another
/// prover's commitment landing first is an error here ([`attempt`] reports it as an outcome).
pub fn answer(ctx: &Ctx, request: &Address, q: &Question, out: &Out) -> Res<Answer> {
    answer_with(ctx, request, q, None, pqtlsn_mpc::session::Engine::Authenticated, out)
}

/// [`answer`] through `reach_by` when given, under `engine`.
pub fn answer_with(
    ctx: &Ctx,
    request: &Address,
    q: &Question,
    reach_by: Option<Reach>,
    engine: pqtlsn_mpc::session::Engine,
    out: &Out,
) -> Res<Answer> {
    attempt(ctx, request, q, reach_by, engine, None, None, out)?.answered(request)
}

/// [`answer_with`] for a requester that is its own prover and finishes the request at once: its
/// settlement and closes ride with the last `Open` when they fit ([`finish::open_finishing`]),
/// and [`Answer::finished`] says whether they did.
pub fn answer_and_finish(ctx: &Ctx, request: &Address, q: &Question, engine: pqtlsn_mpc::session::Engine, out: &Out) -> Res<Answer> {
    attempt(ctx, request, q, None, engine, Some(finish::Finish::Requester), None, out)?.answered(request)
}

/// Follow the pool request `request` as its requester while the provers it lists answer it: its
/// first listed prover's commitment within its window ([`rq::PROVER_WINDOW_SLOTS`] from
/// [`rq::OPENED_SLOT`]), and then, if it lists others, theirs until its deadline (a request
/// reopened after a commitment is waited for until its deadline too: a prover of it is there), then
/// the seat's release and the opening, to its conclusion. On the way this key sends what anyone may
/// and its interest needs: `Open` of a released response, `Reopen` of a commitment its seat did not
/// release by the release end (before the deadline). `Ok(None)`: a request listing one prover (or
/// none) got no commitment within the window, and is left to expire at its deadline
/// ([`crate::finish::sweep`] settles and closes it then). An error once the deadline came with no
/// answer.
pub fn awaited(ctx: &Ctx, request: &Address, out: &Out) -> Res<Option<Answer>> {
    let payer = ctx.keypair()?;
    let mut said = false;
    // Its prover's commitment, its seat's release and every other write wake the next look; the
    // poll stays for the slots passing (a deadline, the first prover's window) and for whenever the
    // RPC's websocket is not there.
    let watch = pqtlsn_sol_seat::subscribe::Subscription::account(ctx.chain.rpc(), request, &format!("request {}", b58(request)));
    loop {
        for e in watch.events() {
            out.note(e);
        }
        let d = finish::request(ctx, request)?;
        let slot = ctx.chain.slot()?;
        let deadline = u64_at(&d, rq::DEADLINE_SLOT);
        match d[rq::STATE] {
            s if finish::concluded(s) => return Ok(Some(Answer::read(&ctx.base(), *request, &d, finish::results(ctx, request, &d)?.as_results()))),
            rq::OPEN if slot >= deadline || rq::all_struck(&d) => {
                return Err(format!("request {}: not answered by its deadline {deadline}; it expires at its settlement", b58(request)))
            }
            rq::OPEN
                if u32_at(&d, rq::ATTEMPT) == 0
                    && rq::provers(&d).is_some_and(|p| p.len() <= 1)
                    && slot >= u64_at(&d, rq::OPENED_SLOT).saturating_add(rq::PROVER_WINDOW_SLOTS) =>
            {
                return Ok(None)
            }
            rq::OPEN => {}
            rq::COMMITTED => match finish::unreleased(&d, slot) {
                finish::Chore::Reopen => {
                    out.note(format!(
                        "request {}: seat {} did not release by slot {}: reopening it for another attempt",
                        b58(request),
                        b58(&key_at(&d, rq::SEAT)),
                        rq::release_end(u64_at(&d, rq::COMMIT_BY))
                    ));
                    if let Err(e) = finish::reopen_as(ctx, &payer, request, out) {
                        // Its prover's `Reopen` may have landed first.
                        if finish::request(ctx, request)?[rq::STATE] == rq::COMMITTED {
                            return Err(e);
                        }
                    }
                    continue;
                }
                finish::Chore::Settle => {
                    return Err(format!(
                        "request {}: seat {} did not release, and the deadline {deadline} has come: it expires at its settlement",
                        b58(request),
                        b58(&key_at(&d, rq::SEAT))
                    ))
                }
                _ => {}
            },
            rq::RELEASED => {
                if let Err(e) = finish::open(ctx, &payer, request, Duration::ZERO, out) {
                    // Its prover may be opening it too.
                    if !finish::concluded(finish::request(ctx, request)?[rq::STATE]) {
                        return Err(e);
                    }
                }
                continue;
            }
            s => return Err(format!("request {} is {}", b58(request), rq::state_name(s))),
        }
        if !said {
            out.note(format!("request {}: waiting for {} to answer it", b58(request), provers_line(&d)));
            said = true;
        }
        watch.wait(if watch.live() { AWAIT_POLL_LIVE } else { AWAIT_POLL });
    }
}

/// How often [`awaited`] looks at a request it waits on with no subscription to wake it, and with
/// one (then only for the slots passing).
const AWAIT_POLL: Duration = Duration::from_secs(1);
const AWAIT_POLL_LIVE: Duration = Duration::from_secs(5);

/// Who may commit a pool request, in words: "any prover", "its prover X", or "its prover X, then
/// Y and Z from slot N".
#[must_use]
pub fn provers_line(d: &[u8]) -> String {
    match rq::provers(d).unwrap_or(&[]) {
        [] => "any prover".into(),
        [first] => format!("its prover {}", b58(first)),
        [first, rest @ ..] => format!(
            "its prover {}, then {} from slot {}",
            b58(first),
            rest.iter().map(b58).collect::<Vec<_>>().join(", "),
            u64_at(d, rq::OPENED_SLOT).saturating_add(rq::PROVER_WINDOW_SLOTS)
        ),
    }
}

fn u32_at(d: &[u8], at: usize) -> u32 {
    d.get(at..at + 4).map_or(0, |b| u32::from_le_bytes(b.try_into().expect("4 bytes")))
}

/// How [`attempt`] ended.
#[derive(Clone, Debug)]
pub enum Outcome {
    /// This key's commitment is the request's, and its answer is read.
    Answered(Box<Answer>),
    /// Another key's commitment is the request's (`by`): nothing of this key's moved, and its
    /// upload, if it made one, is closed.
    Lost { by: Address },
    /// No seat served it now, and one said when it will: its endorsement of another session of
    /// the request is outstanding until the finalized slot `until`
    /// ([`chain::REQUEST_ENDORSED`]), after which a session may be admitted again. Nothing of this
    /// key's moved; `why` is every seat's refusal.
    Later { until: u64, why: String },
}

impl Outcome {
    /// The answer, for a caller to whom another key's commitment of `request` is an error (a
    /// requester answering its own request).
    pub fn answered(self, request: &Address) -> Res<Answer> {
        match self {
            Self::Answered(a) => Ok(*a),
            Self::Lost { by } => Err(format!("request {}: {} committed it first", b58(request), b58(&by))),
            Self::Later { why, .. } => Err(why),
        }
    }
}

/// How long [`finalized_open`] waits for the cluster to finalize a request's creation: finalized
/// trails the newest slot by 0 to 2 slots on the clusters measured, and by at most
/// `timing::FINALITY_SLOTS` (32 slots, 19.2 s at the slowest slot) as the windows budget it.
const FINALIZE_WAIT: Duration = Duration::from_secs(90);

/// The request `request` as a seat will read it: at `finalized`, the only commitment a seat reads,
/// open to `me` through `seat`. A request created a moment ago at the profile's commitment is not
/// there yet: waited for, up to [`FINALIZE_WAIT`]; any other refusal at once.
fn finalized_open(ctx: &Ctx, request: &Address, seat: &Address, me: &Address, out: &Out) -> Res<chain::Registration> {
    let start = Instant::now();
    let mut said = false;
    loop {
        let r = chain::check_registered(&*ctx.chain, request, seat, me);
        if !matches!(r, Err(chain::NotServable::Absent { .. })) || start.elapsed() >= FINALIZE_WAIT {
            return r.map_err(|e| e.to_string());
        }
        if !said {
            out.note(format!("request {}: waiting for the cluster to finalize it (the seat reads only finalized)", b58(request)));
            said = true;
        }
        std::thread::sleep(Duration::from_millis(500));
    }
}

fn key_at(d: &[u8], at: usize) -> Address {
    d.get(at..at + 32).and_then(|b| b.try_into().ok()).unwrap_or([0; 32])
}

/// Answer `request` as [`answer_with`] does, or lose it: the seats the request lists that `q`
/// names and that are not struck from it are tried in the request's order (only the first,
/// through `reach_by`, when that is given), each after the request is read again at the profile's
/// commitment, and a session is started only while the request is open and at least
/// [`session_slots`] remain before its deadline. A seat that refuses the session or stalls costs
/// one attempt, and the next is tried. Once a commitment is the request's, the outcome is read:
/// this key's is answered (the release waited for and the response opened); another key's is
/// [`Outcome::Lost`], this key's buffer for the request closed (its rent back).
///
/// A seat whose endorsement of another session of the request is outstanding refuses with the
/// slot it serves the request again from ([`chain::REQUEST_ENDORSED`]); when no seat committed and
/// one said so, the outcome is [`Outcome::Later`] at the earliest such slot, for the caller's
/// back-off.
///
/// A commitment whose seat does not release by its release end is not an end: before the
/// deadline the request is reopened (this key sends `Reopen` for its own commitment; anyone may),
/// that seat is struck from it under the authenticated engine, and the next attempt runs
/// through the seats still listed. A requester waiting on its own request (`ask`) and a prover
/// (`prover run`) both go on until an answer, a loss, or the deadline.
#[allow(clippy::too_many_arguments)]
pub fn attempt(
    ctx: &Ctx,
    request: &Address,
    q: &Question,
    reach_by: Option<Reach>,
    engine: pqtlsn_mpc::session::Engine,
    finish: Option<finish::Finish>,
    warm: Option<&crate::warm::Pool>,
    out: &Out,
) -> Res<Outcome> {
    let payer = ctx.keypair()?;
    let me = payer.address();
    let d = finish::request(ctx, request)?;
    match rq::commit_from(&d, &me) {
        None => return Err(format!("request {}: this profile's key {} may not commit it", b58(request), b58(&me))),
        Some(from) if ctx.chain.slot()? < from => {
            return Err(format!(
                "request {}: this profile's key {} is listed after its first prover, and may commit it from slot {from} (the first prover's window)",
                b58(request),
                b58(&me)
            ))
        }
        Some(_) => {}
    }
    let (_, template) = q.template()?;
    if key_at(&d, rq::TEMPLATE) != template {
        return Err(format!(
            "request {} names the template {}, not the {} of the request to {} asked here",
            b58(request),
            pqtlsn_crypto::hex(&key_at(&d, rq::TEMPLATE)),
            pqtlsn_crypto::hex(&template),
            q.url()
        ));
    }
    if rq::seats(&d).ok_or("not a request listing 1 to 4 seats")?.iter().all(|s| !q.seats.contains(s)) {
        return Err(format!("request {}: it lists none of the seats asked through", b58(request)));
    }
    let mut reach_by = reach_by;
    let mut failed = Vec::new();
    // The earliest slot a seat that refused said it serves the request again from.
    let mut later: Option<u64> = None;
    loop {
        let d = finish::request(ctx, request)?;
        if d[rq::STATE] != rq::OPEN {
            match committed(ctx, &payer, request, None, finish, out)? {
                After::Done(o) => return Ok(*o),
                After::Reopened => continue,
            }
        }
        // The seats this attempt may run with: listed, named by the question, not struck.
        let open: Vec<Address> = rq::seats(&d).unwrap_or_default().iter().copied().filter(|s| q.seats.contains(s) && !rq::struck(&d, s)).collect();
        if open.is_empty() {
            failed.push("every seat it lists that was asked through is struck from it".to_string());
            break;
        }
        let tries: &[Address] = if reach_by.is_some() { &open[..1] } else { &open };
        let mut reopened = false;
        for seat in tries {
            let d = finish::request(ctx, request)?;
            if d[rq::STATE] != rq::OPEN {
                match committed(ctx, &payer, request, None, finish, out)? {
                    After::Done(o) => return Ok(*o),
                    After::Reopened => {
                        reopened = true;
                        break;
                    }
                }
            }
            let (deadline, slot) = (u64_at(&d, rq::DEADLINE_SLOT), ctx.chain.slot()?);
            let need = session_slots(d[rq::N_REQUESTS]);
            if slot.saturating_add(need) >= deadline {
                failed.push(format!("seat {}: not started, slot {slot} is within {need} slots of the deadline {deadline}", b58(seat)));
                break;
            }
            let reach = match reach_by.take() {
                Some(r) => r,
                None => match reach(ctx, seat) {
                    Ok(r) => r,
                    Err(e) => {
                        failed.push(e);
                        continue;
                    }
                },
            };
            let mut back = None;
            let after = match session(ctx, &payer, request, seat, q, reach, engine, warm, &mut back, out) {
                Ok(done) => committed(ctx, &payer, request, Some(done), finish, out)?,
                Err(e) => {
                    later = back.map(|b| later.map_or(b, |l| l.min(b))).or(later);
                    let d = finish::request(ctx, request)?;
                    if d[rq::STATE] == rq::OPEN {
                        out.note(format!("seat {}: {e}", b58(seat)));
                        failed.push(format!("seat {}: {e}", b58(seat)));
                        continue;
                    }
                    committed(ctx, &payer, request, None, finish, out).map_err(|after| format!("seat {}: {e}; {after}", b58(seat)))?
                }
            };
            match after {
                After::Done(o) => return Ok(*o),
                After::Reopened => {
                    reopened = true;
                    break;
                }
            }
        }
        if !reopened {
            break;
        }
    }
    close_my_buffer(ctx, &payer, request, out)?;
    let why = format!("request {}: no session committed it: {}", b58(request), failed.join("; "));
    match later {
        Some(until) => Ok(Outcome::Later { until, why }),
        None => Err(why),
    }
}

fn u64_at(d: &[u8], at: usize) -> u64 {
    d.get(at..at + 8).map_or(0, |b| u64::from_le_bytes(b.try_into().expect("8 bytes")))
}

/// A session that committed: its receipt, with how long it took.
struct Done {
    session: notarize::Outcome,
    session_s: f64,
    /// It ran on a session prepared before the request ([`crate::warm`]).
    prepared: bool,
}

/// What became of a commitment: an outcome, or the request open again for another attempt.
enum After {
    Done(Box<Outcome>),
    Reopened,
}

/// The request is no longer open: committed by this key, its answer read (`done` the session
/// that committed it, if this call ran it); by another, this key's buffer closed; or committed,
/// unreleased by its release end and reopened (by this key or anyone), this key's buffer of that
/// attempt closed.
fn committed(ctx: &Ctx, payer: &Keypair, request: &Address, done: Option<Done>, finishing: Option<finish::Finish>, out: &Out) -> Res<After> {
    let me = payer.address();
    let d = finish::request(ctx, request)?;
    if d[rq::STATE] == rq::OPEN {
        close_my_buffer(ctx, payer, request, out)?;
        return Ok(After::Reopened);
    }
    let by = key_at(&d, rq::SUBMITTER);
    if by != me {
        if by == [0; 32] {
            return Err(format!("request {} is {} with no commitment", b58(request), rq::state_name(d[rq::STATE])));
        }
        out.note(format!("request {}: {} committed it first", b58(request), b58(&by)));
        close_my_buffer(ctx, payer, request, out)?;
        return Ok(After::Done(Box::new(Outcome::Lost { by })));
    }
    let receipt = receipt_path(ctx, request)?;
    if let Some(Done { session, session_s, prepared }) = &done {
        notarize::write_receipt(&receipt, &session.receipt)?;
        out.note(format!("session {session_s:.1} s{}, committed; receipt {}", if *prepared { " from its bind" } else { "" }, receipt.display()));
    }
    // This key's commitment: its release, or past the release end the request reopened. A session
    // that ended well is followed until one of the two (the seat posts its release before it
    // signs); one that ended in error is looked at once (a seat that cannot land its release ends
    // the session at its release end, when the reopen is due), and otherwise left to the chores.
    // The finish rides with the last `Open` only for a session this call ran to its receipt.
    let Some(opened) = released(ctx, payer, request, done.is_some(), finishing.filter(|_| done.is_some()), out)? else {
        close_my_buffer(ctx, payer, request, out)?;
        return Ok(After::Reopened);
    };
    let Some(Done { mut session, session_s, prepared }) = done else {
        return Err(format!(
            "request {} is committed by this key and was released, but its session ended in error before its receipt: `pqtlsn-sol show {}` reads the answer",
            b58(request),
            b58(request)
        ));
    };
    let (d, results) = (opened.concluded, opened.results);
    // Released, the secret is public on-chain: the receipt carries it too, so it opens its
    // response by itself (`pqtlsn-sol verify --body`), after the request account is closed.
    if let Some(sats) = released_secret(&d) {
        session.receipt.disclosed_sats = Some(sats.to_vec());
        notarize::write_receipt(&receipt, &session.receipt)?;
    }
    let mut a = Answer::read(&ctx.base(), *request, &d, results.as_results());
    (a.session_s, a.prepared, a.receipt, a.landed, a.finished) = (session_s, prepared, receipt, opened.landed, opened.finished);
    Ok(After::Done(Box::new(Outcome::Answered(Box::new(a)))))
}

/// This key's commitment of `request` released and opened to its conclusion, `finishing` riding
/// with the last `Open` when it fits ([`finish::open_finishing`]), or `None`: the seat did not
/// release by the release end and the request was reopened before its deadline
/// ([`finish::unreleased`]), by this key if nobody had yet. With `patient`, waits by the
/// chain's slots: the seat posts its release before its session ends, so it is in by now unless
/// something kept it out, and it may land until the release end; without, an error while the
/// release may still land. An error once the deadline came first (the request then expires at its
/// settlement), or if the cluster's slots stop for longer than the seat's whole hold.
fn released(
    ctx: &Ctx,
    payer: &Keypair,
    request: &Address,
    patient: bool,
    finishing: Option<finish::Finish>,
    out: &Out,
) -> Res<Option<finish::Opened>> {
    let start = Instant::now();
    let mut said = false;
    loop {
        let d = finish::request(ctx, request)?;
        match d[rq::STATE] {
            rq::OPEN => return Ok(None),
            rq::COMMITTED if key_at(&d, rq::SUBMITTER) == payer.address() => {}
            rq::COMMITTED => return Err(format!("request {}: committed by another key after this key's attempt", b58(request))),
            _ => {
                return match finishing {
                    Some(f) => finish::open_finishing(ctx, payer, request, f, Duration::ZERO, out).map(Some),
                    None => {
                        let landed = finish::open(ctx, payer, request, Duration::ZERO, out)?;
                        finish::Opened::read(ctx, request, landed).map(Some)
                    }
                };
            }
        }
        let slot = ctx.chain.slot()?;
        let end = rq::release_end(u64_at(&d, rq::COMMIT_BY));
        match finish::unreleased(&d, slot) {
            finish::Chore::Reopen => {
                out.note(format!(
                    "request {}: seat {} did not release by slot {end}: reopening it for another attempt{}",
                    b58(request),
                    b58(&key_at(&d, rq::SEAT)),
                    if d[rq::ENGINE] == pqtlsn_wire::statement::ENGINE_AUTHENTICATED { " (the seat is struck from it)" } else { "" }
                ));
                if let Err(e) = finish::reopen_as(ctx, payer, request, out) {
                    // Someone else's `Reopen` may have landed first.
                    if finish::request(ctx, request)?[rq::STATE] != rq::OPEN {
                        return Err(e);
                    }
                }
                return Ok(None);
            }
            finish::Chore::Settle => {
                return Err(format!(
                    "request {}: seat {} did not release by slot {end}, and the deadline {} has come: it expires at its settlement",
                    b58(request),
                    b58(&key_at(&d, rq::SEAT)),
                    u64_at(&d, rq::DEADLINE_SLOT)
                ));
            }
            _ if !patient => {
                return Err(format!(
                    "request {} is committed by this key, but its session ended in error: its seat may release until slot {end} (`pqtlsn-sol request open {}` reads the answer then), and it reopens after that",
                    b58(request),
                    b58(request)
                ));
            }
            _ if start.elapsed() > chain::hold_wait() => {
                return Err(format!(
                    "request {}: not released, and the cluster is at slot {slot}, still within the release window to {end}, after {} s",
                    b58(request),
                    start.elapsed().as_secs()
                ));
            }
            _ => {
                if !said && start.elapsed() > Duration::from_secs(30) {
                    out.note(format!(
                        "request {}: waiting for seat {}'s release (it may land until slot {end})",
                        b58(request),
                        b58(&key_at(&d, rq::SEAT))
                    ));
                    said = true;
                }
                std::thread::sleep(Duration::from_millis(400));
            }
        }
    }
}

/// This key's buffer for `request` closed, if it holds one: an upload no commitment took (its head
/// is zero, so the program closes it at once), its rent back.
fn close_my_buffer(ctx: &Ctx, payer: &Keypair, request: &Address, out: &Out) -> Res<()> {
    let ix = ctx.ix()?;
    let buffer = ix.pdas.buffer(&payer.address(), request);
    if ctx.chain.account(&buffer)?.is_none() {
        return Ok(());
    }
    let l = ctx.chain.send("close_buffer", &[ix.close_buffer(*request, payer.address())], &[payer])?;
    out.note(l.line());
    Ok(())
}

/// One session for `request` with `seat` (one the request lists), reached by `reach`, under
/// `engine`: the hello, the computation, the seat's endorsement and this key's commitment. A seat
/// daemon with a session `warm` holds for it, prepared with the link key the seat's account names
/// now and fitting the request, runs that one from its bind; if the seat refuses the bind, the
/// session is over at both ends and a cold one runs in its place. A seat that refuses the session
/// because its endorsement of another session of the request is outstanding leaves in `back` the
/// slot it serves the request again from ([`chain::ChainProver::come_back`]).
#[allow(clippy::too_many_arguments)]
fn session(
    ctx: &Ctx,
    payer: &Keypair,
    request: &Address,
    seat: &Address,
    q: &Question,
    mut reach: Reach,
    engine: pqtlsn_mpc::session::Engine,
    warm: Option<&crate::warm::Pool>,
    back: &mut Option<u64>,
    out: &Out,
) -> Res<Done> {
    let me = payer.address();
    // A relay whose check reads the chain admits this key for this request (`crate::relay`); an
    // operator's relay takes the prover key the options carry.
    if let Reach::Relay(d) | Reach::Fallback(_, d) = &mut reach {
        d.vouch = Some(crate::relay::vouch(payer, *request));
    }
    let reg = finalized_open(ctx, request, seat, &me, out)?;
    // The seat's key is the one its account's address opens to: the address the request lists,
    // not anything the far end says.
    let link = chain::opened_link_key(&*ctx.chain, seat).map_err(|e| format!("seat {}: {e}", b58(seat)))?;
    let committer = pqtlsn_sol_seat::commit::TxCommitter {
        chain: ctx.chain.rpc().clone(),
        submitter: Keypair::from_seed(&payer.seed()),
        mint: ctx.mint()?,
        v1: ctx.chain.v1()?,
        priority: ctx.chain.priority_fee(),
        // The commitment lands before the seat's commit-by slot or not at all.
        timeout: chain::commit_wait(),
    };
    let view: Arc<dyn ChainView> = ctx.chain.clone();
    let prover = chain::ChainProver::new(view, Arc::new(committer), payer.seed(), *request, *seat);
    // Its clone shares what the seat says of when to come back.
    let told = prover.clone();
    let d = pqtlsn_mpc::daemon::Deadlines::default();
    let deferred = Deferred {
        context: prover.context(),
        prover: Arc::new(prover),
        response_check: pqtlsn_mpc::session::ResponseCheck::from_byte(reg.check)
            .ok_or("the request demands a response check this build does not know")?,
        // The request's count of requests and response limits: what the seat holds the session
        // to, and where the read stops (the program computes the crossing from the same limits).
        configure: Some(Box::new(move |cfg| reg.configure(cfg))),
        // The request's policy, by the table the seat's hello and the program's `Commit` decide by:
        // refused here first, before anything is dialed.
        policy: Some(Box::new(move |cfg| {
            reg.refusal(cfg).map_or(Ok(()), |why| Err(format!("the request's policy does not allow this session: {why}")))
        })),
        seat_key: Some(pqtlsn_mpc::remote::SeatKey::Keccak256(link)),
        // The seat's release phase: its wait for the commitment, then its release, before it
        // signs (`chain::hold_wait`, which extends the seat's own link deadline by as much).
        seat_idle: chain::hold_wait() + d.phase + d.idle,
        in_process_seat: None,
    };
    // The session runs the suite the request declares (`policy::Rule::DeclaredSuite`): the only
    // one offered to the server, and the only one a prepared session is taken for.
    let declared = reg.cipher_suite().ok_or("the request declares a suite this build does not know")?;
    let suite =
        if declared == pqtlsn_crypto::tls13::CipherSuite::Aes128GcmSha256 { notarize::SuiteChoice::Aes128 } else { notarize::SuiteChoice::Chacha20 };
    let options = Options {
        engine,
        suite,
        prover_seed: Some(prover_seed(ctx, out)?),
        roots: server_roots(ctx)?,
        deferred: Some(deferred),
        ..Options::default()
    };
    if let (Reach::Tcp(at), Some(pool)) = (&reach, warm) {
        let fits = |had: &pqtlsn_mpc::session::Config| {
            had.suite == declared
                && notarize::session_config(&q.requests, had.group, had.suite, had.mode, &options)
                    .is_ok_and(|want| notarize::prepared_fits(had, &want))
        };
        let taken = pool.take(seat, &link, q.server(), &options.roots, WARM_WAIT, fits);
        for e in pool.events() {
            out.note(e.line());
        }
        if let Some(taken) = taken {
            out.note(format!("session with seat {} at {at}: a session prepared {} s ago, bound to this request", b58(seat), taken.age.as_secs()));
            let started = Instant::now();
            match notarize::bind_prepared(&taken.prepared, &q.requests, &options) {
                Ok(()) => {
                    let session =
                        notarize::notarize(&q.requests, Notary::Prepared(&taken.prepared), &options).inspect_err(|_| *back = told.come_back())?;
                    return Ok(Done { session, session_s: started.elapsed().as_secs_f64(), prepared: true });
                }
                // Refused until a slot: a cold session now would be refused the same way.
                Err(e) if told.come_back().is_some() => {
                    *back = told.come_back();
                    return Err(e);
                }
                Err(e) => out.note(format!("seat {}: the prepared session was not bound ({e}); a cold session instead", b58(seat))),
            }
        }
    }
    let listening;
    let notary = match &reach {
        Reach::Tcp(at) => {
            out.note(format!("session with seat {} at {at}", b58(seat)));
            Notary::Tcp(at)
        }
        Reach::Relay(dial) => {
            if let Some(f) = &dial.fragment_out {
                out.note(format!(
                    "session with seat {} through the relay {}: its page fragment is in {} (a secret for that tab)",
                    b58(seat),
                    dial.at,
                    f.display()
                ));
            }
            Notary::Relay(dial)
        }
        Reach::Fallback(direct, dial) => {
            if let Some(f) = &dial.fragment_out {
                out.note(format!(
                    "session with seat {}, which dials this prover where the router maps a port for it, else through the relay {}: its page fragment is in {} (a secret for that tab)",
                    b58(seat),
                    dial.at,
                    f.display()
                ));
            }
            Notary::Fallback { direct, relay: dial }
        }
        Reach::Direct(d) => {
            if let Some(f) = &d.registration_out {
                out.note(format!(
                    "session with seat {}, which dials {}: its registration is in {}",
                    b58(seat),
                    d.public.unwrap_or(d.bind),
                    f.display()
                ));
            }
            Notary::Direct(d)
        }
        Reach::Listening(eps, wait) => {
            out.note(format!("session with seat {}, which dials this prover's endpoint (waiting up to {} s)", b58(seat), wait.as_secs()));
            // One session at a time takes links from the endpoint.
            listening = eps.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
            Notary::Listening(&listening, *wait)
        }
    };
    let started = Instant::now();
    let session = notarize::notarize(&q.requests, notary, &options).inspect_err(|_| *back = told.come_back())?;
    Ok(Done { session, session_s: started.elapsed().as_secs_f64(), prepared: false })
}

/// How long [`session`] waits for a session its pool is still preparing with the seat (`ask`
/// prepares one while its request is created): the rest of a preparation is shorter than a cold
/// session's whole one.
const WARM_WAIT: Duration = Duration::from_secs(300);

/// The UDP port of a relayed seat's own endpoint (`Reach::Fallback`): one of the dynamic range
/// (49152 to 65535), fixed by the endpoint's kept secret.
#[must_use]
pub fn mapped_port(secret: &[u8]) -> u16 {
    let h = pqtlsn_crypto::sha2::sha256(&[b"pqtlsn-sol/relayed-seat/port".as_slice(), secret].concat());
    49152 + u16::from_be_bytes([h[0], h[1]]) % 16384
}

/// The secret the seat released for the request whose account is `d` (`SATS_0`, kept in the
/// account's open state from the release until the account closes); `None` before the release.
#[must_use]
pub fn released_secret(d: &[u8]) -> Option<[u8; 32]> {
    use pqtlsn_sol_program::{open::OpenState, tail};
    if !matches!(d.get(rq::STATE), Some(&(rq::RELEASED | rq::FULFILLED | rq::UNANSWERED | rq::NO_ANSWER | rq::FAULTED))) {
        return None;
    }
    let s = OpenState::read(d.get(tail::open(tail::n_queries(d)?)..)?)?.secret0;
    (s != [0; 32]).then_some(s)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The fee breakdown names the profile keys the floor was read from: a request declaring
    /// AES-128-GCM is priced by the `_aes128` check terms and says so; one declaring
    /// ChaCha20-Poly1305, or unchecked, by the plain keys.
    #[test]
    fn a_floor_line_names_the_keys_of_the_declared_suite() {
        let big = Asked { template_len: 120, max_records: 9, max_bytes: 10 * 1024, ..Asked::plain(true) };
        let aes = floor_line(&Floors::SEAT.floor(Asked { suite: rq::SUITE_AES_128_GCM, ..big }));
        assert_eq!(
            aes,
            "103.378 DREGG (min_fee_checked_aes128 86 + 1 started KiB of template × min_fee_per_kb 4.2 + 2 more response records × \
             min_fee_per_response_record_aes128 0.089 + 2 more KiB of response × min_fee_per_response_kb_aes128 6.5)"
        );
        let chacha = floor_line(&Floors::SEAT.floor(big));
        assert!(chacha.starts_with("131.8 DREGG (min_fee_checked 108 + ") && !chacha.contains("aes128"), "{chacha}");
        let unchecked = floor_line(&Floors::SEAT.floor(Asked { checked: false, suite: rq::SUITE_AES_128_GCM, ..big }));
        assert!(unchecked.starts_with("84.2 DREGG (min_fee 67 + ") && unchecked.ends_with("min_fee_per_response_kb_aes128 6.5)"), "{unchecked}");
    }

    /// A request declares by default what its probe saw, the records and two more and the bytes
    /// and half again in KiB; a keeper's batch scales a probe of two of its requests to the batch,
    /// at most the largest limits. A list is kept alive only when every request was answered whole.
    #[test]
    fn the_probe_sets_the_declared_limits() {
        let p = Probe {
            suite: pqtlsn_wire::table::Suite::ChaCha20Poly1305Sha256,
            spki: [0; 32],
            close_notify: true,
            requests: 1,
            responses: 1,
            records: 3,
            bytes: 3_028,
        };
        assert_eq!(p.limits(), Limits { records: 5, bytes: 5 * 1024 }, "4,542 B is five started KiB");
        let two = Probe { requests: 2, responses: 2, records: 6, bytes: 6_056, ..p };
        assert_eq!(two.limits_for(4), Limits { records: 14, bytes: 18 * 1024 });
        assert_eq!(two.limits_for(21), Limits { records: 65, bytes: rq::MAX_BUFFER }, "a full batch declares the largest buffer");
        assert_eq!(two.limits_for(200).records, rq::LARGEST_RECORDS);
        assert!(two.kept_alive() && p.kept_alive());
        assert!(!Probe { responses: 1, ..two }.kept_alive(), "one of two answered: not kept alive");
    }

    /// The default deadline holds [`ATTEMPTS`] attempts: after two that each ran a session, took
    /// the whole commit window a seat signs for the most a commitment under the declared limit
    /// holds, and the whole release window (the seat not releasing) and its finalized lag, a third
    /// session still starts and its commitment still lands before the deadline. A request of one
    /// small response (a 5 KiB limit) gets the short window; a batch of 21 declaring the largest
    /// limit gets the largest commitment's window and its requests' session slots.
    #[test]
    fn the_default_deadline_holds_three_attempts() {
        for (requests, bytes) in [(1u8, 5 * 1024u32), (4, 16 * 1024), (21, 0)] {
            let limit = if bytes == 0 { rq::MAX_BUFFER } else { bytes };
            let window = chain::commit_window(limit as usize + rq::MAX_RECORD as usize);
            let failed = session_slots(requests) + window + rq::RELEASE_WINDOW_SLOTS + timing::FINALITY_SLOTS;
            let third = 2 * failed;
            assert!(third + session_slots(requests) + window <= deadline_slots(requests, bytes), "{requests} requests, {bytes} B");
        }
        assert_eq!(chain::commit_window(rq::MAX_COMMITTED as usize), rq::MAX_COMMIT_WINDOW_SLOTS, "the largest limit's window");
        assert!(deadline_slots(1, 5 * 1024) < deadline_slots(21, 0));
        assert_eq!(deadline_slots(21, 0), deadline_slots(21, rq::MAX_BUFFER), "no limit declared is the largest");
    }

    /// The prover's slot counts are their wall-clock needs at the fastest slot
    /// (`pqtlsn_sol_wire::timing`): edited without their derivation, they fail here. With them,
    /// a small request's default deadline, in slots and at the measured mainnet-beta slot.
    #[test]
    fn the_session_slot_counts_are_their_times_at_the_fastest_slot() {
        assert_eq!(SESSION_SLOTS, timing::lasting(timing::SESSION_MS));
        assert_eq!(REQUEST_SLOTS, timing::lasting(timing::REQUEST_GAP_MS));
        assert_eq!(pqtlsn_mpc::Timing::default().request_gap.as_millis(), u128::from(timing::REQUEST_GAP_MS), "the driver's own gap");
        let d = deadline_slots(1, 5 * 1024);
        assert_eq!((d, d * 215 / 1000 / 60), (8_037, 28), "slots, and whole minutes at 215 ms");
    }
}
