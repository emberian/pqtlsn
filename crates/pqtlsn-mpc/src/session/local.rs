//! A whole session in one process ([`Session`]): every party on its own thread, driven as one
//! TLS client through [`HandshakeEngine`], with each phase timed and its traffic counted.

use super::*;

/// Wall-clock time and traffic of one phase.
#[derive(Clone, Debug)]
pub struct Phase {
    pub name: &'static str,
    pub wall: Duration,
    pub traffic: Traffic,
}

/// A complete session with every party in this process, one thread per party.
pub struct Session {
    pub parties: Vec<SessionParty>,
    pub(super) cfg: Config,
    pub(super) stats: Arc<Stats>,
    /// Phases in the order they ran.
    pub phases: Vec<Phase>,
    /// Each party's error in the last phase, if it failed there.
    pub last_errors: Vec<Option<MpcError>>,
    /// Only the prover is in this process; the notary runs [`crate::remote::serve_notary`] and is
    /// told each phase before it starts.
    pub(crate) remote: bool,
    /// With a remote seat holding the server connection ([`Config::wire_seat`]): the address of
    /// that seat's relay for this session, where the prover opens its connection to the server.
    pub(crate) relay: Option<std::net::SocketAddr>,
    /// Called after every phase (measurement: e.g. heap readings per phase).
    pub phase_hook: Option<Box<dyn FnMut(&Phase) + Send>>,
    /// A prepared session with a remote seat: when the seat drops it if it is still unbound.
    pub(crate) unbound_until: Option<pqtlsn_crypto::platform::Instant>,
}

impl Session {
    /// Whether no party holds a key share that could still decapsulate (the resumption engine's
    /// notary holds its whole key in its engine state).
    #[must_use]
    pub fn key_consumed_everywhere(&self) -> bool {
        self.parties.iter().all(|p| p.key.is_none() && p.resumption.as_ref().is_none_or(|r| !r.holds_key()))
    }

    /// Create the parties, key the links, run the base OTs and all preprocessing. Every party
    /// verifies the server against `policy` (in a deployment, each seat brings its own).
    pub fn new(cfg: Config, policy: FlightPolicy) -> Result<Self> {
        let mut s = Self::unprepared(cfg, policy)?;
        s.prepare()?;
        Ok(s)
    }

    /// The parties without any protocol run yet (tests that inject faults before setup).
    pub fn unprepared(cfg: Config, policy: FlightPolicy) -> Result<Self> {
        cfg.check().map_err(MpcError::Protocol)?;
        let n = cfg.mode.parties();
        let (parties, stats) = local_parties(n);
        let identities: Vec<mldsa::SigningKey> = (0..n).map(|_| mldsa::SigningKey::generate(&mut Prg::from_os())).collect();
        let roster: Vec<Vec<u8>> = identities.iter().map(mldsa::SigningKey::public_key).collect();
        let parties = parties
            .into_iter()
            .zip(identities)
            .map(|(party, identity)| SessionParty::new(party, cfg, Arc::new(identity), roster.clone(), policy.clone()))
            .collect();
        Ok(Self {
            parties,
            cfg,
            stats,
            phases: Vec::new(),
            last_errors: Vec::new(),
            remote: false,
            relay: None,
            phase_hook: None,
            unbound_until: None,
        })
    }

    /// Everything a session does before it needs to know its request: links, base OTs,
    /// preprocessing, key generation and the stages garbled ahead. A session bound at its hello
    /// runs the same phases, the last two on its way to the `ClientHello`
    /// ([`HandshakeEngine::client_key_share`]); a prepared one ([`BindAt::Message`]) runs them here
    /// and waits for [`Session::bind`].
    pub fn prepare_ahead(&mut self) -> Result<()> {
        self.prepare()?;
        self.client_key_share().map(drop)
    }

    /// Bind a prepared session, every party of which is in this process, to `binding`
    /// ([`SessionParty::bind`]); every party verifies the server against `policy`.
    pub fn bind(&mut self, binding: &Binding, policy: FlightPolicy) -> Result<()> {
        if self.remote {
            return Err(MpcError::Protocol("a session with a remote seat is bound over its link (crate::remote::bind_prover)"));
        }
        self.bind_phase(&[], binding, policy)
    }

    /// The bind phase; with a remote seat `args` is what it checks before it binds
    /// ([`crate::remote`]).
    pub(crate) fn bind_phase(&mut self, args: &[u8], binding: &Binding, policy: FlightPolicy) -> Result<()> {
        // What a party here refuses by its own state is refused before any message, so that it
        // does not tear down a healthy session.
        for p in &self.parties {
            p.bound_config(binding, &policy)?;
        }
        if !self.remote {
            let cfg = self.parties[0].bound_config(binding, &policy)?;
            let sid = binding.session_id(&self.parties[0].party.sid);
            self.hand_admission(&cfg, &sid)?;
        }
        self.phase_with("bind", args, |p| p.bind(binding, policy.clone()))?;
        self.cfg = self.parties[0].cfg;
        self.unbound_until = None;
        Ok(())
    }

    /// In process, deferred release: the prover's admission block for session `sid`
    /// ([`crate::release::DeferredProver::admission`]), handed to every seat before it admits.
    fn hand_admission(&mut self, cfg: &crate::session::Config, sid: &[u8; 32]) -> Result<()> {
        if self.remote || !cfg.release.deferred() {
            return Ok(());
        }
        let Some(prover) = self.parties[0].prover.clone() else { return Ok(()) };
        let block = prover.admission(cfg, sid)?;
        for p in &mut self.parties[1..] {
            p.admission_proof = block.clone();
        }
        Ok(())
    }

    /// Whether the session is bound to what it is for ([`BindAt`]).
    #[must_use]
    pub fn bound(&self) -> bool {
        self.parties[0].bound
    }

    /// A prepared session with a remote seat: how much longer the seat holds it unbound.
    #[must_use]
    pub fn unbound_for(&self) -> Option<Duration> {
        self.unbound_until.map(|u| u.saturating_duration_since(pqtlsn_crypto::platform::Instant::now()))
    }

    /// Prepare for the session's requests before the handshake
    /// ([`SessionParty::garble_request`]); a second call for the same list does nothing.
    pub fn garble_request(&mut self, server_name: &str, requests: &[Request]) -> Result<()> {
        let redacted = redacted_list(requests)?;
        if let Some((digest, name)) = &self.parties[0].ahead.request {
            return if *digest == pqtlsn_tls::request::list_digest(&redacted) && name == server_name {
                Ok(())
            } else {
                Err(MpcError::Refused("the session prepared another request"))
            };
        }
        let name = u8::try_from(server_name.len()).map_err(|_| MpcError::Protocol("server name too long"))?;
        let mut args = vec![name];
        args.extend_from_slice(server_name.as_bytes());
        args.extend_from_slice(&pqtlsn_tls::request::encode_templates(&redacted));
        self.phase_with("garble-request", &args, |p| p.garble_request(server_name, if p.party.me() == 0 { requests } else { &redacted }))?;
        Ok(())
    }

    /// Give party `i` the long-term identity `id` (a key in this process, or a signer's), and every
    /// party's roster its key. Before
    /// [`Session::prepare`], whose links it authenticates.
    pub fn set_identity(&mut self, i: usize, id: Arc<dyn crate::identity::Identity>) {
        let pk = id.public_key();
        for p in &mut self.parties {
            p.roster[i] = pk.clone();
        }
        self.parties[i].identity = id;
    }

    /// Links, base OTs and preprocessing.
    pub fn prepare(&mut self) -> Result<()> {
        self.setup()?;
        self.preprocess()
    }

    /// The session's preprocessing (authenticated bits and triples sized by
    /// [`preprocessing_budget`]). [`Session::prepare`] runs it after setup; a renewed session
    /// ([`Session::renew`]) runs it before its `ClientHello`, or its first stage makes them on demand.
    pub fn preprocess(&mut self) -> Result<()> {
        self.phase("preprocessing", SessionParty::preprocess)?;
        Ok(())
    }

    /// Links and base OTs only; triples are then made when a stage first needs them.
    pub fn setup(&mut self) -> Result<()> {
        let (cfg, sid) = (self.parties[0].cfg, self.parties[0].party.sid);
        // A prepared session has no context yet: its admission is handed at the bind.
        if self.parties[0].bound {
            self.hand_admission(&cfg, &sid)?;
        }
        self.phase("links", SessionParty::link)?;
        self.phase("base-ot", SessionParty::setup_ot)?;
        Ok(())
    }

    pub(super) fn phase<T: Send>(&mut self, name: &'static str, f: impl Fn(&mut SessionParty) -> Result<T> + Sync) -> Result<Vec<T>> {
        self.phase_with(name, &[], f)
    }

    /// A phase; with a remote notary, first tell it which phase (and `args`, the public data the
    /// notary needs that is not relayed inside the phase).
    pub(super) fn phase_with<T: Send>(
        &mut self,
        name: &'static str,
        args: &[u8],
        f: impl Fn(&mut SessionParty) -> Result<T> + Sync,
    ) -> Result<Vec<T>> {
        let before = self.stats.snapshot();
        let start = Instant::now();
        self.stats.mark(name);
        if self.remote {
            // Every seat runs the phase the prover names (one remote seat, or a quorum's mesh).
            for seat in 1..self.cfg.mode.parties() {
                self.parties[0].party.net.send(seat, crate::remote::opcode(name, args))?;
            }
        }
        let results = run_all(&mut self.parties, |p| {
            if name == "handshake" && p.party.fault == Fault::Stop {
                p.party.net.disconnect();
                return Err(MpcError::PeerAborted);
            }
            f(p)
        });
        self.last_errors = results.iter().map(|r| r.as_ref().err().cloned()).collect();
        let r = all_ok(results);
        let phase = Phase { name, wall: start.elapsed(), traffic: self.stats.snapshot().since(&before) };
        if let Some(h) = self.phase_hook.as_mut() {
            h(&phase);
        }
        self.phases.push(phase);
        r
    }

    /// A session whose only local party is the prover `party`, the notary being reached over
    /// `party.net` (see [`crate::remote`]).
    pub(crate) fn remote_prover(
        cfg: Config,
        policy: FlightPolicy,
        party: Party,
        stats: Arc<Stats>,
        identity: Arc<dyn crate::identity::Identity>,
        roster: Vec<Vec<u8>>,
    ) -> Self {
        let parties = vec![SessionParty::new(party, cfg, identity, roster, policy)];
        Self { parties, cfg, stats, phases: Vec::new(), last_errors: Vec::new(), remote: true, relay: None, phase_hook: None, unbound_until: None }
    }

    /// Where the prover connects to reach the server: the relay of the remote seat that holds the
    /// connection ([`Config::wire_seat`], [`crate::relay`]), or `None` to connect to the server
    /// itself. A relay accepts one connection, from the prover's address, per session.
    #[must_use]
    pub fn server_address(&self) -> Option<std::net::SocketAddr> {
        self.relay
    }

    #[must_use]
    pub fn config(&self) -> &Config {
        &self.cfg
    }

    /// ML-DSA-87 verification keys of the seats, by seat index.
    #[must_use]
    pub fn seat_keys(&self) -> Vec<Vec<u8>> {
        self.parties[0].roster[1..].to_vec()
    }

    /// Unused preprocessing left in the pools: `(authenticated bits, triples)`.
    #[must_use]
    pub fn pool(&self) -> (usize, usize) {
        (self.parties[0].party.pre.pool.len(), self.parties[0].party.pre.triples[0].len())
    }

    /// A table of the phases run so far: wall-clock milliseconds, bytes sent, rounds, and of the
    /// wall time how much was spent waiting in receives and inside sends (the rest is this
    /// process's own work, and under a remote notary whatever it waited for outside the link).
    #[must_use]
    pub fn report(&self) -> String {
        let mut s = format!(
            "group 0x{:04x} suite 0x{:04x} parties {} (seats {}, threshold {}) engine {:?} sealed links: {}\n",
            self.cfg.group.id(),
            self.cfg.suite.id(),
            self.cfg.computing(),
            self.cfg.mode.seats(),
            self.cfg.mode.threshold(),
            self.cfg.engine,
            self.cfg.seal_links
        );
        s.push_str("  phase               wall ms        bytes   rounds   waiting ms   sending ms\n");
        let ms = |ns: u64| ns as f64 / 1e6;
        for p in &self.phases {
            s.push_str(&format!(
                "  {:<16} {:>10.1} {:>12} {:>8} {:>12.1} {:>12.1}\n",
                p.name,
                p.wall.as_secs_f64() * 1e3,
                p.traffic.bytes,
                p.traffic.rounds,
                ms(p.traffic.wait_ns),
                ms(p.traffic.send_ns)
            ));
        }
        let online: Vec<&Phase> = self.phases.iter().filter(|p| !matches!(p.name, "links" | "base-ot" | "preprocessing")).collect();
        s.push_str(&format!(
            "  {:<16} {:>10.1} {:>12} {:>8} {:>12.1} {:>12.1}\n",
            "online total",
            online.iter().map(|p| p.wall.as_secs_f64() * 1e3).sum::<f64>(),
            online.iter().map(|p| p.traffic.bytes).sum::<u64>(),
            online.iter().map(|p| p.traffic.rounds).sum::<u64>(),
            online.iter().map(|p| ms(p.traffic.wait_ns)).sum::<f64>(),
            online.iter().map(|p| ms(p.traffic.send_ns)).sum::<f64>()
        ));
        let pre = &self.parties[0].party.pre;
        let prep: u64 = self.phases.iter().filter(|p| p.name == "preprocessing").map(|p| p.traffic.bytes).sum();
        let on: u64 = online.iter().map(|p| p.traffic.bytes).sum();
        s.push_str(&format!(
            "  preprocessing made {} AND triples and {} authenticated bits ({} Ferret iterations): {:.1} bytes per triple
",
            pre.made_triples,
            pre.made_abits,
            pre.ferret_iterations,
            prep as f64 / pre.made_triples.max(1) as f64
        ));
        s.push_str(&format!(
            "  online evaluated {} AND gates: {:.1} bytes per AND gate (all online traffic)
",
            pre.evaluated_ands,
            on as f64 / pre.evaluated_ands.max(1) as f64
        ));
        s
    }

    /// What the TLS client sees of a phase: under [`Engine::Resumption`] only the prover holds the
    /// handshake secrets and the transcript, so its view is the result; otherwise every party's.
    pub(super) fn prover_view<T: PartialEq + Clone>(&self, values: Vec<T>) -> Result<T> {
        if self.cfg.engine == Engine::Resumption {
            values.into_iter().next().ok_or(MpcError::Protocol("no prover"))
        } else {
            Self::agree(values)
        }
    }

    pub(super) fn agree<T: PartialEq + Clone>(values: Vec<T>) -> Result<T> {
        if values.windows(2).all(|w| w[0] == w[1]) {
            Ok(values[0].clone())
        } else {
            Err(MpcError::Cheat { check: crate::error::Check::PublicInput, peer: None })
        }
    }
}

impl HandshakeEngine for Session {
    fn max_response_len(&self) -> usize {
        self.config().max_response_len
    }

    fn group(&self) -> NamedGroup {
        self.cfg.group
    }

    fn suite(&self) -> CipherSuite {
        self.cfg.suite
    }

    // Misuse of the interface is refused here, before any party sends a message, so that it
    // does not tear down a healthy session; every party repeats the checks for itself.

    fn client_key_share(&mut self) -> Result<Vec<u8>> {
        // A prepared session made its key share ahead ([`Session::prepare_ahead`]): it is the
        // share of this session's one handshake, which has not run. Any other second call is misuse.
        let p = &self.parties[0];
        if p.key_generated && p.cfg.bind == BindAt::Message && p.key.is_some() && p.hellos.is_none() {
            return Ok(p.client_share.clone());
        }
        if self.parties[0].key_generated {
            return Err(MpcError::Protocol("the client key share was already generated"));
        }
        let share = Self::agree(self.phase("keygen", SessionParty::keygen)?)?;
        self.phase("garble-ahead", SessionParty::garble_ahead)?;
        Ok(share)
    }

    // `handshake` has no early return: every party consumes its key share before it checks
    // anything, so a refused or failed attempt cannot be followed by another decapsulation.
    fn handshake(&mut self, client_hello: &[u8], server_hello: &[u8]) -> Result<HandshakeSecrets> {
        let all = self.phase("handshake", |p| p.handshake((p.party.me() == 0).then_some((client_hello, server_hello))))?;
        self.prover_view(all)
    }

    fn server_flight(&mut self, records: &[Vec<u8>]) -> Result<FlightOutcome> {
        if self.parties[0].handshake_secrets.is_none() || self.parties[0].handshake_hash.is_some() {
            return Err(MpcError::Protocol("handshake first, flight once"));
        }
        let all = self.phase("server-flight", |p| p.server_flight((p.party.me() == 0).then_some(records)))?;
        self.prover_view(all)
    }

    fn ticket(&mut self, conn: &mut std::net::TcpStream) -> Result<Option<crate::resumption::Resumption>> {
        if self.cfg.engine != Engine::Resumption {
            return Ok(None);
        }
        let conn = std::sync::Mutex::new(conn);
        let all = self.phase("ticket", |p| {
            if p.party.me() == 0 {
                let mut c = conn.lock().map_err(|_| MpcError::Protocol("ticket connection"))?;
                crate::resumption::ticket(p, Some(&mut **c))
            } else {
                crate::resumption::ticket(p, None)
            }
        })?;
        Ok(all.into_iter().next().flatten())
    }

    fn application_keys(&mut self) -> Result<[u8; 32]> {
        let resumed = self.cfg.engine == Engine::Resumption;
        if self.parties[0].handshake_hash.is_none() || (!resumed && self.parties[0].master.is_none()) {
            return Err(MpcError::Protocol("verify the server flight first"));
        }
        Self::agree(self.phase("application-keys", SessionParty::application_keys)?)
    }

    fn response(&mut self, records: &[Vec<u8>]) -> Result<[u8; 32]> {
        if self.parties[0].client_keys.is_none() {
            return Err(MpcError::Protocol("application keys first"));
        }
        Self::agree(self.phase("response", |p| p.response((p.party.me() == 0).then_some(records)))?)
    }

    fn client_update_secret(&self) -> Option<Vec<u8>> {
        self.parties[0].client_update.clone()
    }

    fn encrypt_request(&mut self, requests: &[Request]) -> Result<Vec<Vec<u8>>> {
        if self.parties[0].client_keys.is_none() {
            return Err(MpcError::Protocol("application keys first"));
        }
        // The seats' copies of the plaintexts carry zeros in the private ranges.
        let redacted = redacted_list(requests)?;
        let args = pqtlsn_tls::request::encode_templates(&redacted);
        Self::agree(self.phase_with("request", &args, |p| p.encrypt_request(if p.party.me() == 0 { requests } else { &redacted }))?)
    }

    fn next_request(&mut self) -> Result<Vec<u8>> {
        if self.parties[0].pending.is_empty() {
            return Err(MpcError::Protocol("every request of the list has its record"));
        }
        if self.parties[0].party.fault == Fault::ShortList && self.parties[0].pending.len() == 1 {
            self.parties[0].pending.clear();
            return Ok(Vec::new());
        }
        Self::agree(self.phase("request-next", SessionParty::next_request)?)
    }

    fn response_limit(&self) -> (u32, u32) {
        (self.cfg.max_response_records, self.cfg.max_response_bytes)
    }

    fn prepare_request(&mut self, server_name: &str, requests: &[Request]) -> Result<()> {
        // Before a bind the server is not this session's to name: the caller prepares then
        // ([`Session::garble_request`]) or not at all.
        if !self.parties[0].bound || self.cfg.engine == Engine::Resumption {
            return Ok(());
        }
        self.garble_request(server_name, requests)
    }

    fn release_order(&self) -> table::Release {
        self.parties[0].cfg.release
    }

    fn response_check(&self) -> table::Check {
        self.parties[0].cfg.axes().check
    }

    fn request_commitment(&self) -> [u8; 32] {
        self.parties[0].request_commit().unwrap_or_default()
    }

    fn pad_commitment(&self) -> Option<[u8; 32]> {
        self.parties[0].pad_commitment
    }

    fn masked_commitment(&self) -> Option<[u8; 32]> {
        self.parties[0].masked_commitment
    }

    fn seat_keys(&self) -> [u8; 32] {
        crate::quorum::seat_keys_digest(&self.parties[0].roster[1..])
    }

    fn request_template(&self) -> [u8; 32] {
        self.parties[0].request_template.unwrap_or_default()
    }

    fn context(&self) -> [u8; 32] {
        self.cfg.context
    }

    fn commit_and_release(&mut self, statement: &Statement) -> Result<Release> {
        if self.parties[0].share_commitments.is_none() {
            return Err(MpcError::Protocol("application keys first"));
        }
        let outcomes = self.phase("release", |p| p.commit_release((p.party.me() == 0).then_some(statement)))?;
        match outcomes.into_iter().next() {
            Some(ReleaseOutcome::Prover(r)) => Ok(r),
            Some(ReleaseOutcome::NotReleased(why)) => Err(MpcError::Refused(why)),
            _ => Err(MpcError::Protocol("prover outcome missing")),
        }
    }
}

/// The seats' copy of a list: each request's text with its private ranges zeroed. Misuse (a range
/// outside its request) is refused before any party sends a message.
fn redacted_list(requests: &[Request]) -> Result<Vec<Request>> {
    if requests.iter().any(|q| q.private.iter().any(|r| r.end > q.text.len() || r.start > r.end)) {
        return Err(MpcError::Protocol("private range outside the plaintext"));
    }
    Ok(requests.iter().map(Request::redacted).collect())
}
