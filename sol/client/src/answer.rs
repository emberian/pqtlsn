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
use pqtlsn_sol_seat::soltx::{Address, Keypair};
use pqtlsn_sol_wire::account::request as rq;
use pqtlsn_sol_wire::policy::{self, Check, Mode, ProverPay, Shape};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

/// The default pool prover fee: 2,000 DREGG.
pub const PROVER_FEE: u64 = 2_000_000_000;
/// The default seat fee when the seat's entry names no least fee: 300 DREGG.
pub const SEAT_FEE: u64 = 300_000_000;
/// The default slots from creation to the deadline (about 20 minutes).
pub const DEADLINE_SLOTS: u64 = 3_000;
/// The least slots a prover wants before a request's deadline to start a session for it (about a
/// minute): a session over a seat daemon takes 3 to 8 s and its commitment a few transactions,
/// which must land strictly before the deadline; one it cannot finish in time is not started.
pub const SESSION_SLOTS: u64 = 150;

/// A pool request's terms for its prover.
#[derive(Clone, Debug, Default)]
pub struct Pool {
    pub prover_fee: u64,
    /// The only prover that may commit it; `None`: any.
    pub prover: Option<Address>,
    /// The prover is paid only if every query matched (`rq::PAY_ON_MATCH`).
    pub pay_on_match: bool,
}

/// A question for the chain: what the server is asked, what is read from its answer, which seats
/// may run the session, and the terms.
#[derive(Clone, Debug)]
pub struct Question {
    /// The URL, the headers and the body: the session sends these bytes, and the request account
    /// names their template.
    pub request: Request,
    /// The encoded queries, concatenated (`pqtlsn_sol_extract::Query::encode`).
    pub query: Vec<u8>,
    /// The seat accounts the request lists, 1 to [`rq::MAX_SEATS`]: any one of them may serve it,
    /// and an answer is as good as the weakest of them. A prover tries them in this order, each
    /// reached as the profile's entry for its account says.
    pub seats: Vec<Address>,
    /// `None`: the profile's key proves it itself.
    pub pool: Option<Pool>,
    /// Default: the highest least fee among the listed seats' entries (their `min_fee_checked`
    /// under the check), else [`SEAT_FEE`].
    pub seat_fee: Option<u64>,
    /// Default [`DEADLINE_SLOTS`].
    pub deadline_slots: Option<u64>,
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
}

impl Question {
    /// The question's policy on the axes of sol-pqtlsn's table, under `check`.
    #[must_use]
    pub fn policy(&self, check: Check) -> policy::Request {
        policy::Request {
            mode: if self.pool.is_some() { Mode::Pool } else { Mode::SelfProving },
            shape: Shape::Joint,
            check,
            prover_pay: if self.pool.as_ref().is_some_and(|p| p.pay_on_match) { ProverPay::OnMatch } else { ProverPay::OnAnswer },
        }
    }

    /// The URL as the request account stores it.
    #[must_use]
    pub fn url(&self) -> String {
        format!("https://{}{}", self.request.url.host_header(), self.request.url.path)
    }

    /// The encoded template, and its digest (what the account and the statement name), checked
    /// against [`Self::template`].
    pub fn template(&self) -> Res<(Vec<u8>, [u8; 32])> {
        let (encoded, _) = self.request.template()?;
        let digest = pqtlsn_tls::request::template_digest(&encoded);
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

/// The SHA-256 of the key (SPKI) the server of the `https://` URL `url` presents now, its chain
/// checked under the profile's server roots ([`server_roots`]) as the session's will be.
pub fn server_key(ctx: &Ctx, url: &str) -> Res<[u8; 32]> {
    server_key_at(&notarize::parse_https_url(url)?, &server_roots(ctx)?)
}

/// Of the keys `accepted` (a sentry's, a bet's), the one a request of `url` pins: the only one,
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
    use pqtlsn_crypto::tls13::{CipherSuite, NamedGroup};
    let n = notarize::clear_get(url, NamedGroup::X25519MlKem768, CipherSuite::ChaCha20Poly1305Sha256, roots)?;
    n.flight
        .certificate_chain
        .first()
        .and_then(|c| pqtlsn_tls::webpki::leaf_spki_sha256(c))
        .ok_or_else(|| format!("{}: no server key in the certificate chain", url.host))
}

/// What the requester's client learns of a server before it creates a request for it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Probe {
    /// SHA-256 of the key (SPKI) it presents, its chain checked under the profile's roots.
    pub spki: [u8; 32],
    /// Whether its answer to the request ended with `close_notify`.
    pub close_notify: bool,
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
}

/// The server of `request` sent that request once, over one plain TLS 1.3 connection (at its
/// pinned addresses if it has them), its chain checked under `roots` (none: the Mozilla roots) as
/// the session's will be: the key it presents and whether its answer ended with `close_notify`,
/// read as a session reads it.
pub fn probe(request: &Request, roots: &[Vec<u8>]) -> Res<Probe> {
    use pqtlsn_crypto::tls13::{CipherSuite, NamedGroup};
    let (bytes, _) = request.bytes()?;
    let n = notarize::clear_send(&request.url, &bytes, NamedGroup::X25519MlKem768, CipherSuite::ChaCha20Poly1305Sha256, roots)?;
    let spki = n
        .flight
        .certificate_chain
        .first()
        .and_then(|c| pqtlsn_tls::webpki::leaf_spki_sha256(c))
        .ok_or_else(|| format!("{}: no server key in the certificate chain", request.url.host))?;
    Ok(Probe { spki, close_notify: n.response_close_notify })
}

/// The check a keeper's requests to the server of `request` take: [`Probe::check`] of one probe
/// of that server with `request`, made the first time this process asks for the server and kept
/// for every later request to it (a keeper asks the same targets round after round).
pub fn keeper_check(ctx: &Ctx, request: &Request, out: &Out) -> Res<Check> {
    static PROBED: std::sync::Mutex<Vec<(String, u16, Check)>> = std::sync::Mutex::new(Vec::new());
    let (host, port) = (request.url.host.clone(), request.url.port);
    if let Some((_, _, c)) = PROBED.lock().expect("not poisoned").iter().find(|(h, p, _)| *h == host && *p == port) {
        return Ok(*c);
    }
    let p = probe(request, &server_roots(ctx)?)?;
    out.note(format!(
        "{host} ended its answer {}: this keeper's requests to it are checked {}",
        if p.close_notify { "with close_notify" } else { "without close_notify" },
        p.check().name()
    ));
    PROBED.lock().expect("not poisoned").push((host, port, p.check()));
    Ok(p.check())
}

/// A request made.
#[derive(Clone, Debug)]
pub struct Made {
    pub request: Address,
    pub seat_fee: u64,
    /// The check it demands (the default resolved).
    pub check: Check,
    pub landed: Vec<Landed>,
}

/// The least seat fee the profile's entry for `seat` works for under `check`: its `min_fee`, and
/// under the check the greater of that and its `min_fee_checked`.
#[must_use]
pub fn seat_floor(e: &profile::Seat, check: Check) -> u64 {
    if check == Check::Off {
        e.min_fee
    } else {
        e.min_fee.max(e.min_fee_checked)
    }
}

/// Make the request `q` asks, the profile's key its requester (and, self-proving, its prover):
/// refused before anything is signed if the program would refuse its policy, if a listed seat is
/// not a live seat or is listed twice, or if the template is not the one expected. The builders'
/// and the requester's DREGG accounts are created in the same transaction if they do not exist yet.
pub fn create(ctx: &Ctx, q: &Question, out: &Out) -> Res<Made> {
    if q.seats.is_empty() || q.seats.len() > rq::MAX_SEATS {
        return Err(format!("a request lists 1 to {} seats, not {}", rq::MAX_SEATS, q.seats.len()));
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
    let (encoded, template) = q.template()?;
    let url = q.url();
    let host = &q.request.url.host;
    let (spki, check) = match (q.check, &q.pool) {
        (None, Some(_)) => {
            let p = probe(&q.request, &server_roots(ctx)?)?;
            out.note(format!(
                "{host} ended its answer to this request {}: the response check is {}",
                if p.close_notify { "with close_notify" } else { "without close_notify" },
                p.check().name()
            ));
            (q.spki_sha256.unwrap_or(p.spki), p.check())
        }
        (check, _) => {
            let spki = match q.spki_sha256 {
                Some(s) => s,
                None => server_key_at(&q.request.url, &server_roots(ctx)?)?,
            };
            (spki, check.unwrap_or(Check::Off))
        }
    };
    if q.spki_sha256.is_none() {
        out.note(format!("pinning {host}'s key as it presents it now: SPKI SHA-256 {}", pqtlsn_crypto::hex(&spki)));
    }
    policy::request(&q.policy(check)).map_err(|rule| rule.why().to_string())?;
    let (slot, _) = ctx.chain.clock()?;
    let entry_fee = q.seats.iter().filter_map(|s| seat_entry(ctx, s)).map(|(_, e)| seat_floor(e, check)).max().filter(|f| *f > 0);
    let seat_fee = q.seat_fee.or(entry_fee).unwrap_or(SEAT_FEE);
    let mut nonce = [0u8; 8];
    pqtlsn_crypto::rng::os_random(&mut nonce);
    let nonce = u64::from_le_bytes(nonce);
    let pool = q.pool.as_ref();
    let terms = pqtlsn_sol_wire::ix::CreateRequest {
        nonce,
        prover_fee: pool.map_or(0, |p| p.prover_fee),
        seat_fee,
        deadline_slot: slot.checked_add(q.deadline_slots.unwrap_or(DEADLINE_SLOTS)).ok_or("--deadline-slots: past the last slot")?,
        mode: if pool.is_some() { rq::MODE_POOL } else { rq::MODE_SELF },
        shape: rq::SHAPE_JOINT,
        prover_pay: if pool.is_some_and(|p| p.pay_on_match) { rq::PAY_ON_MATCH } else { rq::PAY_ON_ANSWER },
        check: check as u8,
        prover: pool.and_then(|p| p.prover).unwrap_or([0; 32]),
        spki_sha256: spki,
        server_name: q.request.url.host.as_bytes(),
        template,
        // A pool prover reads the request's bytes from the account; a self-proving one has them.
        template_bytes: if pool.is_some() { &encoded } else { &[] },
        url: url.as_bytes(),
        query: &q.query,
    };
    if let Some(why) = terms.refusal() {
        return Err(why.into());
    }
    out.note(crate::request_cost(terms.prover_fee, seat_fee).ok_or("the fees overflow")?);
    if pool.is_some() && check != Check::Off {
        out.note(format!(
            "check: the committing prover posts a bond of {} DREGG (the seat fee and its builders' share), yours if it commits a record its check refused",
            dregg(seat_fee + rq::builder_share(seat_fee))
        ));
    }
    let mut ixs = Vec::new();
    if ctx.chain.account(&ix.builder_token())?.is_none() {
        out.note(format!("creating the builders' DREGG account {}, its rent paid by {}", b58(&ix.builder_token()), b58(&me)));
        ixs.push(ix.create_builder_token(me));
    }
    let (token, create) = ctx.token_to("requester", &me, &me, out)?;
    ixs.extend(create);
    ixs.push(ix.create_request(me, me, token, &q.seats, &terms));
    let room = crate::template_room(&ixs, &me, terms.template_bytes.len());
    if terms.template_bytes.len() > room {
        return Err(format!(
            "a template of {} B does not fit the transaction that creates this request: with this server name, URL and queries it carries at most {room} B",
            terms.template_bytes.len()
        ));
    }
    let l = ctx.chain.send("create_request", &ixs, &[&payer])?;
    out.note(l.line());
    Ok(Made { request: ix.pdas.request(&me, nonce), seat_fee, check, landed: vec![l] })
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
    /// A browser tab that dials this prover (WebTransport, or wss beside it).
    Direct(pqtlsn_cli::links::DirectArgs),
}

impl Reach {
    /// What runs a seat reached this way, on the table's axis.
    #[must_use]
    pub const fn seat_kind(&self) -> policy::SeatKind {
        match self {
            Self::Tcp(_) => policy::SeatKind::Daemon,
            Self::Relay(_) | Self::Direct(_) => policy::SeatKind::Browser,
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
            "seat {}: profile \"{}\" has no entry with this account and it is no attested seat naming an endpoint, so nothing says how to reach it: add [{}.seats.<name>] with account = \"{}\" and tcp = \"host:port\" (or relay) to {}",
            b58(seat),
            ctx.name,
            ctx.name,
            b58(seat),
            ctx.path.display()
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
            Ok(Reach::Relay(pqtlsn_transport::relay::RelayDial {
                at: at.clone(),
                registration: profile::expand(registration),
                pairing: Some(dir.join("pairing")),
                fragment_out: Some(dir.join("fragment")),
                wait: Duration::from_secs(e.relay_wait_s),
            }))
        }
        (None, None) => Err(format!("seats.{name} says neither tcp nor relay: how this seat is reached")),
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
    pub state: u8,
    pub state_name: &'static str,
    /// Each query's value, if the request is FULFILLED.
    pub values: Vec<Option<Vec<u8>>>,
    /// The server's `Date` and the slot it was opened in (FULFILLED only, else 0).
    pub date_unix: u64,
    pub slot: u64,
    pub session_s: f64,
    /// The session's receipt.
    pub receipt: PathBuf,
    pub landed: Vec<Landed>,
}

impl Answer {
    /// The outcome of the request whose account is `d`.
    #[must_use]
    pub fn read(request: Address, d: &[u8]) -> Self {
        let state = d.get(rq::STATE).copied().unwrap_or(u8::MAX);
        let n = usize::from(d.get(rq::N_QUERIES).copied().unwrap_or(0));
        let a = pqtlsn_sol_wire::account::answer(d);
        Self {
            request,
            seat: key_at(d, rq::SEAT),
            state,
            state_name: rq::state_name(state),
            values: (0..n).map(|k| pqtlsn_sol_wire::account::result(d, k).map(|r| r.value.to_vec())).collect(),
            date_unix: a.as_ref().map_or(0, |a| a.date_unix),
            slot: a.as_ref().map_or(0, |a| a.slot),
            session_s: 0.0,
            receipt: PathBuf::new(),
            landed: Vec::new(),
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
            None => format!("no answer: {}", self.state_name),
        }
    }

    /// The JSON fields of the outcome.
    #[must_use]
    pub fn json(&self) -> serde_json::Value {
        serde_json::json!({
            "request": b58(&self.request),
            "seat": b58(&self.seat),
            "state": self.state_name,
            "value": self.value(),
            "values": self.values.iter().map(|v| v.as_deref().map(text)).collect::<Vec<_>>(),
            "date": (self.date_unix != 0).then(|| crate::out::iso_date(self.date_unix)),
            "date_unix": (self.date_unix != 0).then_some(self.date_unix),
            "slot": (self.slot != 0).then_some(self.slot),
            "session_s": self.session_s,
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
    match attempt(ctx, request, q, reach_by, engine, out)? {
        Outcome::Answered(a) => Ok(a),
        Outcome::Lost { by } => Err(format!("request {}: {} committed it first", b58(request), b58(&by))),
    }
}

/// How [`attempt`] ended.
#[derive(Clone, Debug)]
pub enum Outcome {
    /// This key's commitment is the request's, and its answer is read.
    Answered(Answer),
    /// Another key's commitment is the request's (`by`): nothing of this key's moved, and its
    /// upload, if it made one, is closed.
    Lost { by: Address },
}

/// How long [`finalized_open`] waits for the cluster to finalize a request's creation (finality is
/// about 32 slots, some 13 s).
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
/// names are tried in the request's order (only the first, through `reach_by`, when that is given), each after the request is read
/// again at the profile's commitment, and a session is started only while the request is open and
/// at least [`SESSION_SLOTS`] remain before its deadline. A seat that refuses the session or stalls
/// costs one attempt, and the next is tried. Once a commitment is the request's, the outcome is
/// read: this key's is answered (the release waited for and the response opened); another key's
/// is [`Outcome::Lost`], this key's buffer for the request closed (its rent back).
pub fn attempt(ctx: &Ctx, request: &Address, q: &Question, reach_by: Option<Reach>, engine: pqtlsn_mpc::session::Engine, out: &Out) -> Res<Outcome> {
    let payer = ctx.keypair()?;
    let me = payer.address();
    let d = finish::request(ctx, request)?;
    if !rq::may_commit(&d, &me) {
        return Err(format!("request {}: this profile's key {} may not commit it", b58(request), b58(&me)));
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
    // The seats the request lists that the question names, in the request's order.
    let listed: Vec<Address> = rq::seats(&d).ok_or("not a request listing 1 to 4 seats")?.iter().copied().filter(|s| q.seats.contains(s)).collect();
    if listed.is_empty() {
        return Err(format!("request {}: it lists none of the seats asked through", b58(request)));
    }
    let mut reach_by = reach_by;
    let tries: &[Address] = if reach_by.is_some() { &listed[..1] } else { &listed };
    let mut failed = Vec::new();
    for seat in tries {
        let d = finish::request(ctx, request)?;
        if d[rq::STATE] != rq::OPEN {
            return committed(ctx, &payer, request, None, out);
        }
        let (deadline, slot) = (u64_at(&d, rq::DEADLINE_SLOT), ctx.chain.slot()?);
        if slot.saturating_add(SESSION_SLOTS) >= deadline {
            failed.push(format!("seat {}: not started, slot {slot} is within {SESSION_SLOTS} slots of the deadline {deadline}", b58(seat)));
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
        match session(ctx, &payer, request, seat, q, reach, engine, out) {
            Ok(done) => return committed(ctx, &payer, request, Some(done), out),
            Err(e) => {
                let d = finish::request(ctx, request)?;
                if d[rq::STATE] != rq::OPEN {
                    return committed(ctx, &payer, request, None, out).map_err(|after| format!("seat {}: {e}; {after}", b58(seat)));
                }
                out.note(format!("seat {}: {e}", b58(seat)));
                failed.push(format!("seat {}: {e}", b58(seat)));
            }
        }
    }
    close_my_buffer(ctx, &payer, request, out)?;
    Err(format!("request {}: no session committed it: {}", b58(request), failed.join("; ")))
}

fn u64_at(d: &[u8], at: usize) -> u64 {
    d.get(at..at + 8).map_or(0, |b| u64::from_le_bytes(b.try_into().expect("8 bytes")))
}

/// A session that committed: its receipt, with how long it took.
struct Done {
    session: notarize::Outcome,
    session_s: f64,
}

/// The request is committed (it is no longer open): by this key, its answer read (`done` the
/// session that committed it, if this call ran it); by another, this key's buffer closed.
fn committed(ctx: &Ctx, payer: &Keypair, request: &Address, done: Option<Done>, out: &Out) -> Res<Outcome> {
    let me = payer.address();
    let d = finish::request(ctx, request)?;
    let by = key_at(&d, rq::SUBMITTER);
    if by != me {
        if by == [0; 32] {
            return Err(format!("request {} is {} with no commitment", b58(request), rq::state_name(d[rq::STATE])));
        }
        out.note(format!("request {}: {} committed it first", b58(request), b58(&by)));
        close_my_buffer(ctx, payer, request, out)?;
        return Ok(Outcome::Lost { by });
    }
    let Some(Done { mut session, session_s }) = done else {
        return Err(format!(
            "request {} is committed by this key, but its session ended in error: `pqtlsn-sol request open {}` reads the answer once the seat releases",
            b58(request),
            b58(request)
        ));
    };
    // The seat posts its release before it signs, so it is in by now unless the session ended in
    // between: it may still land until its window ends.
    let timeout = chain::release_wait();
    let receipt = receipt_path(ctx, request)?;
    notarize::write_receipt(&receipt, &session.receipt)?;
    out.note(format!("session {session_s:.1} s, committed; receipt {}", receipt.display()));
    let landed = finish::open(ctx, payer, request, timeout, out)?;
    let d = finish::request(ctx, request)?;
    // Released, the secret is public on-chain: the receipt carries it too, so it opens its
    // response by itself (`pqtlsn-sol verify --body`), after the request account is closed.
    if let Some(sats) = released_secret(&d) {
        session.receipt.disclosed_sats = Some(sats.to_vec());
        notarize::write_receipt(&receipt, &session.receipt)?;
    }
    let mut a = Answer::read(*request, &d);
    (a.session_s, a.receipt, a.landed) = (session_s, receipt, landed);
    Ok(Outcome::Answered(a))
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
/// `engine`: the hello, the computation, the seat's endorsement and this key's commitment.
#[allow(clippy::too_many_arguments)]
fn session(
    ctx: &Ctx,
    payer: &Keypair,
    request: &Address,
    seat: &Address,
    q: &Question,
    reach: Reach,
    engine: pqtlsn_mpc::session::Engine,
    out: &Out,
) -> Res<Done> {
    let me = payer.address();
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
    let prover = chain::ChainProver { view, committer: Arc::new(committer), submitter: payer.seed(), request: *request, seat: *seat };
    let d = pqtlsn_mpc::daemon::Deadlines::default();
    let deferred = Deferred {
        context: prover.context(),
        prover: Arc::new(prover),
        response_check: pqtlsn_mpc::session::ResponseCheck::from_byte(reg.check)
            .ok_or("the request demands a response check this build does not know")?,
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
    let options =
        Options { engine, prover_seed: Some(prover_seed(ctx, out)?), roots: server_roots(ctx)?, deferred: Some(deferred), ..Options::default() };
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
    };
    let started = Instant::now();
    let session = notarize::notarize(&q.request, notary, &options)?;
    Ok(Done { session, session_s: started.elapsed().as_secs_f64() })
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
