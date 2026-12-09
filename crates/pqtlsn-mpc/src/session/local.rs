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
}

impl Session {
    /// Whether no party holds a key share that could still decapsulate.
    #[must_use]
    pub fn key_consumed_everywhere(&self) -> bool {
        self.parties.iter().all(|p| p.key.is_none())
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
        let (parties, stats) = local_parties_viewed(n, &cfg.computing_parties());
        let identities: Vec<mldsa::SigningKey> = (0..n).map(|_| mldsa::SigningKey::generate(&mut Prg::from_os())).collect();
        let roster: Vec<Vec<u8>> = identities.iter().map(mldsa::SigningKey::public_key).collect();
        let parties = parties
            .into_iter()
            .zip(identities)
            .map(|(party, identity)| SessionParty::new(party, cfg, Arc::new(identity), roster.clone(), policy.clone()))
            .collect();
        Ok(Self { parties, cfg, stats, phases: Vec::new(), last_errors: Vec::new(), remote: false, relay: None, phase_hook: None })
    }

    /// Give party `i` the long-term identity `id` (a seat with a Jorts key,
    /// [`crate::identity::SeatIdentity`]), and every party's roster its key. Before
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
        if self.remote {
            // Every seat runs the phase the prover names (one remote seat, or a quorum's mesh).
            for seat in 1..self.cfg.mode.parties() {
                let op = crate::remote::opcode(name, args);
                if self.cfg.outer(seat) {
                    self.parties[0].party.net.offer_physical(seat, op);
                } else {
                    self.parties[0].party.net.send_physical(seat, op)?;
                }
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
        // A seat outside the committee that fails (gone away, or refusing what it was shown)
        // does not fail the phase: nobody waits on it, and it will not sign.
        let outer: Vec<bool> = self.parties.iter().map(SessionParty::is_outer).collect();
        let r = all_ok(results.into_iter().zip(outer).filter(|(r, o)| !(*o && r.is_err())).map(|(r, _)| r).collect());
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
        Self { parties, cfg, stats, phases: Vec::new(), last_errors: Vec::new(), remote: true, relay: None, phase_hook: None }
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

    /// A table of the phases run so far: wall-clock milliseconds, bytes, rounds.
    #[must_use]
    pub fn report(&self) -> String {
        let mut s = format!(
            "group 0x{:04x} suite 0x{:04x} parties {} computing (seats {}, threshold {}, committee {:?}) engine {:?} key exchange {:?} sealed links: {}\n",
            self.cfg.group.id(),
            self.cfg.suite.id(),
            self.cfg.computing(),
            self.cfg.mode.seats(),
            self.cfg.mode.threshold(),
            self.cfg.committee.map(Committee::seats),
            self.cfg.engine,
            self.cfg.key_exchange,
            self.cfg.seal_links
        );
        s.push_str("  phase               wall ms        bytes   rounds\n");
        for p in &self.phases {
            s.push_str(&format!("  {:<16} {:>10.1} {:>12} {:>8}\n", p.name, p.wall.as_secs_f64() * 1e3, p.traffic.bytes, p.traffic.rounds));
        }
        let online: Vec<&Phase> = self.phases.iter().filter(|p| !matches!(p.name, "links" | "base-ot" | "preprocessing")).collect();
        s.push_str(&format!(
            "  {:<16} {:>10.1} {:>12} {:>8}\n",
            "online total",
            online.iter().map(|p| p.wall.as_secs_f64() * 1e3).sum::<f64>(),
            online.iter().map(|p| p.traffic.bytes).sum::<u64>(),
            online.iter().map(|p| p.traffic.rounds).sum::<u64>()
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
    fn group(&self) -> NamedGroup {
        self.cfg.group
    }

    fn suite(&self) -> CipherSuite {
        self.cfg.suite
    }

    // Misuse of the interface is refused here, before any party sends a message, so that it
    // does not tear down a healthy session; every party repeats the checks for itself.

    fn client_key_share(&mut self) -> Result<Vec<u8>> {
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
        if self.parties[0].handshake_hash.is_none() || (!resumed && self.parties[0].master.is_none() && self.parties[0].ks_ms.is_none()) {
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

    fn encrypt_request(&mut self, plaintext: &[u8], private: &[Range<usize>]) -> Result<Vec<Vec<u8>>> {
        if self.parties[0].client_keys.is_none() {
            return Err(MpcError::Protocol("application keys first"));
        }
        if private.iter().any(|r| r.end > plaintext.len() || r.start > r.end) {
            return Err(MpcError::Protocol("private range outside the plaintext"));
        }
        // The seats' copies of the plaintext carry zeros in the private ranges.
        let redacted = pqtlsn_tls::request::redact(plaintext, private);
        let args = pqtlsn_tls::request::encode_template(&redacted, private);
        Self::agree(self.phase_with("request", &args, |p| p.encrypt_request(if p.party.me() == 0 { plaintext } else { &redacted }, private))?)
    }

    fn chain_binding(&self) -> Result<(ReleaseOrder, crate::quorum::ChainBinding)> {
        Ok((self.parties[0].cfg.release, self.parties[0].chain_binding()?))
    }

    fn request_commitment(&self) -> [u8; 32] {
        self.parties[0].request_commit().unwrap_or_default()
    }

    fn pad_commitment(&self) -> [u8; 32] {
        self.parties[0].pad_commitment.unwrap_or_default()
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
