//! One party of a session ([`SessionParty`]): its key share, the stages it runs and checks,
//! the statement it signs and the release, on an in-process or a TCP mesh.

use super::*;

/// A session party: the prover (index 0) or a notary seat.
pub struct SessionParty {
    pub party: Party,
    pub(crate) cfg: Config,
    pub(crate) identity: Arc<dyn crate::identity::Identity>,
    /// ML-DSA-87 verification keys of all parties, by party index.
    pub(crate) roster: Vec<Vec<u8>>,
    /// What this party requires of the server's certificate and flight.
    pub(crate) policy: FlightPolicy,
    pub(crate) key: Option<EphemeralKeyShare>,
    pub(crate) key_generated: bool,
    pub(crate) ek_hash: [u8; 32],
    /// The joint client `key_share`, as this party computed it at key generation.
    pub(crate) client_share: Vec<u8>,
    /// `ClientHello || ServerHello`, checked by this party.
    pub(super) hellos: Option<Vec<u8>>,
    /// `Hash(ClientHello || ServerHello)` of the hellos this party checked.
    pub(crate) hello_hash: Option<Vec<u8>>,
    /// CHTS and SHTS, opened at the end of the handshake stage.
    pub(crate) handshake_secrets: Option<HandshakeSecrets>,
    pub(crate) master: Option<Vec<Handle>>,
    /// The transcript hash through the server `Finished`, from this party's own verification.
    pub(crate) handshake_hash: Option<Vec<u8>>,
    /// [`crate::quorum::server_key_digest`] of the chain this party verified.
    pub(crate) server_key: Option<[u8; 32]>,
    /// That chain. A seat validates it again at the time it signs
    /// ([`SessionParty::own_statement`]), so the signed time is a time it was valid.
    pub(crate) server_chain: Option<Vec<Vec<u8>>>,
    /// This party's commitment to the response records it holds.
    pub(crate) resp_commit: Option<[u8; 32]>,
    /// [`crate::quorum::sats_commitment`], output by the application stage.
    pub(crate) sats_commitment: Option<[u8; 32]>,
    /// Under chain-ordered release: [`crate::quorum::pad_commitment`] of the prover's pad and
    /// salt, output by the application stage with the SATS commitment.
    pub(crate) pad_commitment: Option<[u8; 32]>,
    /// Prover, under chain-ordered release: the salt of [`Self::pad_commitment`].
    pub(crate) pad_salt: Option<[u8; 32]>,
    /// `CATS_0 || key || iv` (application stage), kept shared.
    pub(crate) client_keys: Option<Vec<Handle>>,
    /// The wires of `SATS_0`, which [`super::application_stage`] (no gate) and the key schedule's
    /// A1 ([`crate::kschedule::a1_stage`], gated) keep for a fact proved after the reveal
    /// ([`crate::fact`]). `None` under resumption.
    pub(crate) sats_wires: Option<Vec<Handle>>,
    /// The response check has run ([`SessionParty::check_response`]): it runs once per `SATS_0`.
    pub(super) response_checked: bool,
    /// `CATS_1` after a client key update: at a seat from the key-update stage, at the prover
    /// once the seats hand it over after the response commitment.
    pub(super) client_update: Option<Vec<u8>>,
    /// Prover: the generation-one request records and their plaintext, to check `CATS_1`
    /// against when the seats hand it over.
    pub(super) tail: Option<(Vec<Vec<u8>>, Vec<u8>)>,
    /// The request records this party made or agreed to, in wire order.
    pub(crate) request_records: Vec<Vec<u8>>,
    /// This seat's log of the relayed connection ([`crate::relay`]), when it is on the path.
    pub wire_log: Option<Arc<crate::relay::WireLog>>,
    pub(super) seq: u64,
    /// [`pqtlsn_tls::request::template_digest`] of the request this party checked.
    pub(crate) request_template: Option<[u8; 32]>,
    /// Prover: the pad on `SATS_0`.
    pub(crate) sats_pad: Option<Vec<u8>>,
    /// Seat: its Shamir share and the salt of its commitment.
    pub(crate) sats_share: Option<(Vec<u8>, [u8; 32])>,
    /// Every seat's commitment to its share.
    pub(crate) share_commitments: Option<Vec<[u8; 32]>>,
    pub(crate) signed_statement: Option<Vec<u8>>,
    pub(crate) released: bool,
    /// The asymmetric engine's state; `None` under [`Engine::Authenticated`].
    pub gtp: Option<crate::gtp::Gtp>,
    /// The resumption engine's state; `None` under the other engines.
    pub(crate) resumption: Option<crate::resumption::PartyState>,
    /// Work done before the `ClientHello` ([`SessionParty::garble_ahead`]).
    pub(super) ahead: Ahead,
    /// [`crate::kschedule`]: the opened `IV1(MS)` and the handles of the kept `IV2(MS)`.
    pub(super) ks_ms: Option<([u32; 8], Vec<Handle>)>,
    /// [`crate::kschedule`]: how many of its stages this party has run (accepted or not).
    pub(super) ks_stages_run: usize,
    /// Prover under [`Fault::ForgeResponse`]: the commitment to the forged copy it relayed.
    pub(crate) forged_response: Option<[u8; 32]>,
    /// The chain this party reads under chain-ordered release ([`crate::chain`]).
    pub(crate) chain: Option<Arc<dyn crate::chain::ChainView>>,
    /// Prover, chain-ordered release: how it posts the response commitment.
    pub(crate) committer: Option<Arc<dyn crate::chain::Committer>>,
    /// Prover, chain-ordered release: the response records' commitment and the records.
    pub(crate) chain_response: Option<([u8; 32], Vec<Vec<u8>>)>,
    /// Seat, chain-ordered release: how often to read the chain, and how long to wait for the
    /// commitment.
    pub(crate) chain_poll: (Duration, Duration),
    /// Seat, chain-ordered release: how it posts its release, and the Solana key that owns its
    /// seat in the request's seat set.
    pub(crate) releaser: Option<(Arc<dyn crate::chain::Releaser>, [u8; 32])>,
    /// Seat, chain-ordered release: the least seat fee it works for ([`crate::chain::check_seat_fee`]).
    pub(crate) min_seat_fee: u64,
    /// The session is bound to what it is for: from the start ([`BindAt::Hello`]), or since its
    /// one [`SessionParty::bind`]. The handshake is refused before.
    pub(crate) bound: bool,
    /// The request template a [`Binding`] named: the one request this session encrypts.
    pub(crate) bound_template: Option<[u8; 32]>,
}

/// Stages prepared before the `ClientHello`: the handshake stage built (authenticated engine), or
/// the ids of the handshake and application stages garbled (asymmetric engine).
#[derive(Default)]
pub(super) struct Ahead {
    pub(super) handshake: Option<Stage>,
    /// Three or more computing parties: the handshake stage's garbling ([`crate::ywz`]), done
    /// before the `ClientHello`, so that only inputs, labels and the check cross the network
    /// between the `ServerHello` and the opened handshake secrets.
    pub(super) garbled: Option<crate::ywz::Garbled>,
    pub(super) handshake_id: Option<[u8; 32]>,
    pub(super) application_id: Option<[u8; 32]>,
    /// The five stages of the opened-inner-state key schedule ([`crate::kschedule`]), garbled.
    pub(super) ks_ids: Option<[[u8; 32]; 5]>,
    /// Asymmetric engine: the handles of the client write key and IV, which the application
    /// stage garbled ahead will keep. A request stage can be garbled on them before it has run.
    pub(super) key_iv: Option<Vec<Handle>>,
    /// The request this party prepared for before the handshake ([`SessionParty::garble_request`]):
    /// its template's digest and the server it was checked for. The session encrypts no other.
    pub(super) request: Option<([u8; 32], String)>,
}

impl AsParty for SessionParty {
    fn party(&mut self) -> &mut Party {
        &mut self.party
    }
}

impl crate::respcheck::Engine for SessionParty {
    fn party(&mut self) -> &mut Party {
        &mut self.party
    }
    fn run(&mut self, stage: &Stage, inputs: &[u8]) -> Result<crate::garble::StageResult> {
        self.run_stage(stage, inputs)
    }
}

impl Drop for SessionParty {
    fn drop(&mut self) {
        if let Some(p) = self.sats_pad.as_mut() {
            p.zeroize();
        }
        if let Some((s, _)) = self.sats_share.as_mut() {
            s.zeroize();
        }
    }
}

impl SessionParty {
    /// A session party around `party`, which may be on an in-process or a TCP mesh.
    #[must_use]
    pub fn new(mut party: Party, cfg: Config, identity: Arc<dyn crate::identity::Identity>, roster: Vec<Vec<u8>>, policy: FlightPolicy) -> Self {
        if matches!(cfg.engine, Engine::Asymmetric | Engine::Resumption) && party.me() == 0 {
            // The prover garbles with three-halves: point and permute needs lsb(Delta) = 1.
            party.pre.delta |= 1;
        }
        // Triples per preprocessing batch: one batch is one set of flights, and a larger batch
        // also needs smaller buckets (B = 3 from 276,325 triples). The bound is memory, which grows
        // with the number of peers per authenticated bit.
        party.rho = cfg.rho;
        party.triple_batch = match party.n() {
            2 => 1 << 20,
            3 => 1 << 19,
            _ => 1 << 18,
        };
        SessionParty {
            party,
            cfg,
            identity,
            roster,
            policy,
            key: None,
            key_generated: false,
            ek_hash: [0; 32],
            client_share: Vec::new(),
            hellos: None,
            hello_hash: None,
            handshake_secrets: None,
            master: None,
            handshake_hash: None,
            server_key: None,
            server_chain: None,
            resp_commit: None,
            sats_commitment: None,
            pad_commitment: None,
            pad_salt: None,
            client_keys: None,
            sats_wires: None,
            response_checked: false,
            client_update: None,
            tail: None,
            request_records: Vec::new(),
            wire_log: None,
            seq: 0,
            request_template: None,
            sats_pad: None,
            sats_share: None,
            share_commitments: None,
            signed_statement: None,
            released: false,
            gtp: matches!(cfg.engine, Engine::Asymmetric | Engine::Resumption).then(crate::gtp::Gtp::new),
            resumption: (cfg.engine == Engine::Resumption).then(Default::default),
            ahead: Ahead::default(),
            ks_ms: None,
            ks_stages_run: 0,
            forged_response: None,
            chain: None,
            committer: None,
            chain_response: None,
            chain_poll: (Duration::from_millis(500), Duration::from_secs(300)),
            releaser: None,
            min_seat_fee: 0,
            bound: cfg.bind == BindAt::Hello,
            bound_template: None,
        }
    }

    /// Whether the session is bound to what it is for ([`BindAt`]).
    #[must_use]
    pub fn bound(&self) -> bool {
        self.bound
    }

    /// The configuration [`SessionParty::bind`] would give this session for `b` and `policy`, or
    /// why this party refuses the binding, by its own state alone (a prover asks before it sends
    /// the bind).
    pub(crate) fn bound_config(&self, b: &Binding, policy: &FlightPolicy) -> Result<Config> {
        if self.bound {
            return Err(MpcError::Refused("a session is bound once"));
        }
        if b.release != self.cfg.release {
            return Err(MpcError::Refused("the release order is fixed when a session is prepared"));
        }
        if policy.server_name != b.server_name {
            return Err(MpcError::Protocol("the policy is for another server than the binding names"));
        }
        if self.ahead.request.as_ref().is_some_and(|(t, name)| *t != b.template || *name != b.server_name) {
            return Err(MpcError::Refused("the session prepared another request than the binding names"));
        }
        let mut cfg = self.cfg;
        cfg.context = b.context;
        cfg.response_check = b.response_check;
        cfg.check().map_err(MpcError::Refused)?;
        Ok(cfg)
    }

    /// Bind a prepared session ([`BindAt::Message`]) to `b`, once, before its handshake; `policy`
    /// is this party's own policy for the server `b` names, at its clock now. From here the
    /// session id is [`Binding::session_id`]: everything committed, relayed, signed or released
    /// afterwards names the binding. What ran before (links, base OTs, preprocessing, key
    /// generation, stages garbled ahead) took none of the bound values as input.
    ///
    /// A seat under chain-ordered release admits the request here ([`crate::chain::admit`]), as
    /// [`SessionParty::link`] does for a session bound at its hello. A refused bind leaves the
    /// session unbound; its caller ends it.
    pub fn bind(&mut self, b: &Binding, policy: FlightPolicy) -> Result<()> {
        let cfg = self.bound_config(b, &policy)?;
        if self.party.me() != 0 && cfg.release == crate::quorum::ReleaseOrder::ChainOrdered {
            let view = self.chain.as_deref().ok_or(MpcError::Refused("chain-ordered release without a chain to watch"))?;
            let (_, owner) = self.releaser.as_ref().ok_or(MpcError::Refused("chain-ordered release without a way to post it"))?;
            let pk = self.identity.jorts_public_key().ok_or(MpcError::Refused("this seat holds no Jorts key"))?;
            crate::chain::admit(view, &cfg, &pk, owner, &self.identity.public_key(), self.min_seat_fee)?;
        }
        self.cfg = cfg;
        self.policy = policy;
        self.bound_template = Some(b.template);
        self.party.sid = b.session_id(&self.party.sid);
        self.bound = true;
        Ok(())
    }

    /// Channels, base OTs, and all preprocessing. Nothing here depends on the TLS session.
    ///
    /// A seat under chain-ordered release first admits the request ([`crate::chain::admit`]), before
    /// any work: a seat in this process has no hello where it would.
    pub fn link(&mut self) -> Result<()> {
        // A prepared session has no request yet: its seat admits one at the bind.
        if self.bound && self.party.me() != 0 && self.cfg.release == crate::quorum::ReleaseOrder::ChainOrdered {
            let view = self.chain.as_deref().ok_or(MpcError::Refused("chain-ordered release without a chain to watch"))?;
            let (_, owner) = self.releaser.as_ref().ok_or(MpcError::Refused("chain-ordered release without a way to post it"))?;
            let pk = self.identity.jorts_public_key().ok_or(MpcError::Refused("this seat holds no Jorts key"))?;
            crate::chain::admit(view, &self.cfg, &pk, owner, &self.identity.public_key(), self.min_seat_fee)?;
        }
        if self.cfg.seal_links {
            let sid = self.party.sid;
            self.party.net.secure_links(&*self.identity, &self.roster, &sid, &mut self.party.prg)?;
        }
        Ok(())
    }

    /// Base OTs and the silent-OT setup with every other party.
    pub fn setup_ot(&mut self) -> Result<()> {
        self.party.setup_ot()
    }

    pub fn preprocess(&mut self) -> Result<()> {
        let (abits, triples) = preprocessing_budget(&self.cfg);
        let batch = self.party.triple_batch;
        self.party.preprocess(triples, abits, batch)
    }

    /// The statement this seat signed, if any.
    #[must_use]
    pub fn signed_statement(&self) -> Option<&[u8]> {
        self.signed_statement.as_deref()
    }

    /// How many stages of [`crate::kschedule`] this party has run, accepted or refused. For tests:
    /// a stage whose flag is set is the last one run.
    #[cfg(any(test, feature = "fault-injection"))]
    #[must_use]
    pub fn key_schedule_stages_run(&self) -> usize {
        self.ks_stages_run
    }

    /// The request records this party made or agreed to, in wire order. For tests.
    #[cfg(any(test, feature = "fault-injection"))]
    #[must_use]
    pub fn request_records(&self) -> &[Vec<u8>] {
        &self.request_records
    }

    /// Chain-ordered release ([`crate::chain`]): the chain this party reads and, for the prover,
    /// how it posts the response commitment.
    pub fn set_chain(&mut self, view: Arc<dyn crate::chain::ChainView>, committer: Option<Arc<dyn crate::chain::Committer>>) {
        self.chain = Some(view);
        self.committer = committer;
    }

    /// Seat, chain-ordered release: how it posts its own release, and `owner`, the Solana key that
    /// owns its seat in the request's seat set ([`crate::chain::check_seat`]).
    pub fn set_releaser(&mut self, releaser: Arc<dyn crate::chain::Releaser>, owner: [u8; 32]) {
        self.releaser = Some((releaser, owner));
    }

    /// Seat, chain-ordered release: the least seat fee ([`pqtlsn_sol_wire::account::request::SEAT_FEE`])
    /// it works for; it refuses a request that pays less before any work. Default 0.
    pub fn set_min_seat_fee(&mut self, min_seat_fee: u64) {
        self.min_seat_fee = min_seat_fee;
    }

    /// Every secret byte string this party holds in the clear: its share of `SATS_0`, the prover's
    /// pad, the handshake traffic secrets it opened. What a test of "what can this seat decrypt"
    /// tries; the computation's own state (wire labels, MACs, keys kept as shares) opens nothing on
    /// its own and is not listed.
    #[doc(hidden)]
    #[must_use]
    pub fn clear_secrets(&self) -> Vec<Vec<u8>> {
        let mut out = Vec::new();
        out.extend(self.sats_share.as_ref().map(|(s, _)| s.clone()));
        out.extend(self.sats_pad.clone());
        if let Some(h) = &self.handshake_secrets {
            out.push(h.client.clone());
            out.push(h.server.clone());
        }
        out
    }

    /// Seat: how often it reads the chain and how long it waits for the commitment.
    pub fn set_chain_poll(&mut self, every: Duration, timeout: Duration) {
        self.chain_poll = (every, timeout);
    }

    /// One garbled stage under the configured [`Engine`].
    pub(super) fn run_stage(&mut self, stage: &Stage, inputs: &[u8]) -> Result<crate::garble::StageResult> {
        match self.gtp.as_mut() {
            Some(g) => g.run_stage(&mut self.party, stage, inputs),
            None => self.party.run_stage(stage, inputs),
        }
    }

    /// This party's additive shares of `s` and `e`, sampled from `CBD_2` inside the sharing by
    /// one garbled stage ([`keygen_stage`]).
    pub(super) fn exact_noise_shares(&mut self, rho: &[u8; 32]) -> Result<(Vec<Poly>, Vec<Poly>)> {
        let cfg = self.cfg;
        let k = cfg.params().k;
        let coeffs = 2 * k * 256;
        let me = self.party.me();
        let q = u32::from(mlkem::Q);
        let mut inputs = Vec::with_capacity(coeffs * 16);
        let mut masks = Vec::with_capacity(if me == 0 { 0 } else { coeffs });
        let mut bits = self.party.prg.bytes(coeffs.div_ceil(2));
        for c in 0..coeffs {
            inputs.extend((0..4).map(|j| (bits[c / 2] >> (4 * (c % 2) + j)) & 1));
            if me > 0 {
                let r = self.party.prg.below(u64::from(q)) as u16;
                inputs.extend((0..12).map(|j| ((r >> j) & 1) as u8));
                masks.push(r);
            }
        }
        bits.zeroize();
        let out = self.run_stage(&keygen_stage(&cfg, rho), &inputs)?;
        inputs.zeroize();
        let values: Vec<u16> = if me == 0 {
            let o = out.outputs[0].as_ref().ok_or(MpcError::Protocol("keygen output"))?;
            o.chunks(12).map(|c| c.iter().enumerate().fold(0u16, |a, (j, b)| a | (u16::from(*b & 1) << j))).collect()
        } else {
            masks.iter().map(|r| ((2 * q - u32::from(*r) - if me == 1 { 2 } else { 0 }) % q) as u16).collect()
        };
        masks.zeroize();
        let mut polys: Vec<Poly> = values.chunks(256).map(|c| c.try_into().expect("256 coefficients")).collect();
        let e = polys.split_off(k);
        Ok((polys, e))
    }

    /// Distributed key generation; returns the client `key_share`: a joint coin for `rho`, the
    /// noise stage, then commit-and-reveal of the public shares.
    pub fn keygen(&mut self) -> Result<Vec<u8>> {
        if self.resumption.is_some() {
            return crate::resumption::keygen(self);
        }
        if self.key_generated {
            return Err(MpcError::Protocol("the client key share was already generated"));
        }
        if self.cfg.key_exchange == KeyExchange::SplitHybrid {
            return self.split_keygen();
        }
        let params = self.cfg.params();
        let hybrid = self.cfg.group.has_x25519();
        let rho = self.party.coin()?;
        let (secret, t_share) = match self.cfg.keygen {
            Keygen::SplitCbd1 => mlkem::keygen_share_eta(&params, &rho, 1, &mut self.party.prg),
            Keygen::Exact => {
                let (s, e) = self.exact_noise_shares(&rho)?;
                mlkem::keygen_from_shares(&params, &rho, s, e)
            }
        };
        let mut public = mlkem::encode_public_share(&t_share);
        let scalar = if hybrid {
            let x = wei25519::random_cofactor_scalar(&mut self.party.prg);
            let point = WeiPoint::basepoint().mul(&x).ok_or(MpcError::Protocol("zero X25519 share"))?;
            public.extend_from_slice(&point.x.to_bytes_le());
            public.extend_from_slice(&point.y.to_bytes_le());
            Some(x)
        } else {
            None
        };
        // Commit before revealing: nobody can choose a share as a function of the others'.
        let com = self.party.commit(b"keygen", public)?;
        let all = self.party.reveal(com)?;
        let t_len = 384 * params.k;
        let mut t_shares = Vec::with_capacity(all.len());
        let mut sum: Option<WeiPoint> = None;
        for o in &all {
            if o.len() != t_len + if hybrid { 64 } else { 0 } {
                return Err(MpcError::Malformed("key share"));
            }
            t_shares.push(mlkem::decode_public_share(&params, &o[..t_len]).map_err(|_| MpcError::Malformed("key share"))?);
            if hybrid {
                let pt = WeiPoint { x: Fe25519::from_bytes_le(&o[t_len..t_len + 32]), y: Fe25519::from_bytes_le(&o[t_len + 32..]) };
                if !pt.is_on_curve() {
                    return Err(MpcError::Malformed("X25519 share is not on the curve"));
                }
                sum = Some(match sum {
                    None => pt,
                    Some(acc) => acc.add(&pt).ok_or(MpcError::Protocol("X25519 shares cancel"))?,
                });
            }
        }
        let ek = mlkem::combine_public_shares(&params, &rho, &t_shares);
        self.ek_hash = sha3_256(&ek);
        let mut share = ek;
        if let Some(x) = sum {
            share.extend_from_slice(&x.to_montgomery_u().to_bytes_le());
        }
        self.key = Some(EphemeralKeyShare { mlkem: Some(secret), x25519: scalar, kem: None });
        self.key_generated = true;
        self.client_share = share.clone();
        Ok(share)
    }

    /// Everything about the handshake that does not depend on the server, done before the
    /// `ClientHello` is sent: the handshake stage depends only on `H(ek)` once the transcript
    /// hashes are inputs. The asymmetric engine garbles it, and the application-key stage that
    /// carries its master secret, now ([`crate::gtp::Gtp::pregarble`]), so that between the
    /// `ServerHello` and the opened handshake secrets only input labels cross the network. The
    /// authenticated engine builds the handshake stage now.
    pub fn garble_ahead(&mut self) -> Result<()> {
        if self.resumption.is_some() {
            return crate::resumption::garble_ahead(self);
        }
        if !self.key_generated || self.key.is_none() {
            return Err(MpcError::Protocol("garble ahead after key generation and before the handshake"));
        }
        if self.ahead.handshake.is_some() || self.ahead.handshake_id.is_some() {
            return Err(MpcError::Protocol("the handshake stage was already prepared"));
        }
        let cfg = self.cfg;
        if crate::kschedule::applies(&cfg) {
            // The authenticated engine builds the key-schedule stages as it runs them.
            if let Some(g) = self.gtp.as_mut() {
                use crate::kschedule as ks;
                let h1 = ks::h1_stage(&cfg, &self.ek_hash);
                let k1 = g.pregarble(&mut self.party, &h1)?;
                let h2 = ks::h2_stage(&cfg, &k1);
                let k2 = g.pregarble(&mut self.party, &h2)?;
                let ms = ks::ms_stage(&cfg, &k2);
                let k3 = g.pregarble(&mut self.party, &ms)?;
                let a1 = ks::a1_stage(&cfg, &k3);
                let k4 = g.pregarble(&mut self.party, &a1)?;
                let a2 = ks::a2_stage(&cfg, &k4[256..512]);
                // A2 keeps the client write key and IV (`ks_application_keys`).
                self.ahead.key_iv = Some(g.pregarble(&mut self.party, &a2)?);
                self.ahead.ks_ids = Some([h1.id, h2.id, ms.id, a1.id, a2.id]);
                return self.garbling_acknowledged();
            }
            return Ok(());
        }
        let stage = handshake_stage(&cfg, &self.ek_hash);
        match self.gtp.as_mut() {
            Some(g) => {
                let kept = g.pregarble(&mut self.party, &stage)?;
                self.ahead.handshake_id = Some(stage.id);
                drop(stage);
                let master = kept[16 * cfg.suite.hash().out_len()..].to_vec();
                let app = application_stage(&cfg, &master);
                // Kept: CATS_0, then the client write key and IV, then SATS_0 (`application_keys`).
                let kept = g.pregarble(&mut self.party, &app)?;
                let hl = 8 * cfg.suite.hash().out_len();
                self.ahead.key_iv = Some(kept[hl..kept.len() - hl].to_vec());
                self.ahead.application_id = Some(app.id);
                self.garbling_acknowledged()?;
            }
            None => {
                if self.party.n() >= 3 {
                    self.ahead.garbled = Some(self.party.ywz_garble(&stage)?);
                }
                self.ahead.handshake = Some(stage);
            }
        }
        Ok(())
    }

    /// The notary acknowledges the tables it stored, and the prover waits for that before it sends
    /// the ClientHello: otherwise, on a slow uplink, the tables are still queued in the network
    /// when the ServerHello arrives and the handshake's input labels wait behind them (measured:
    /// 19.9 MB at 20 Mbit/s put 7.9 s between the ServerHello and the client Finished, and the
    /// server dropped the connection).
    pub(super) fn garbling_acknowledged(&mut self) -> Result<()> {
        if self.party.me() == 0 {
            if !self.party.net.recv(1)?.is_empty() {
                return Err(MpcError::Malformed("garbling acknowledgement"));
            }
        } else {
            self.party.net.send(0, Vec::new())?;
        }
        Ok(())
    }

    /// The first request record's inner plaintext and byte classes, as [`Self::encrypt_request`]
    /// encrypts it: `plaintext` through the request split, then the content type.
    fn first_record(
        &self,
        plaintext: &[u8],
        template: &[u8],
        private: &[Range<usize>],
        server_name: &str,
    ) -> Result<Option<(Vec<u8>, Vec<ByteClass>)>> {
        let checked = pqtlsn_tls::request::check_request(template, private, server_name)
            .map_err(|_| MpcError::Refused("the request template is outside the request grammar"))?;
        let split = self.cfg.request_split.split(template, private, &checked.classes)?;
        if split == 0 {
            return Ok(None);
        }
        let mut inner = plaintext[..split].to_vec();
        inner.push(pqtlsn_tls::wire::CONTENT_APPLICATION_DATA);
        let mut classes = checked.classes[..split].to_vec();
        classes.push(ByteClass::Public);
        Ok(Some((inner, classes)))
    }

    /// Prepare for the one request of this session before its handshake, once: `plaintext` (zeros
    /// in the `private` ranges at a seat) for the server `server_name`. Every party checks the
    /// template against the request grammar and remembers its digest and the server: a bind
    /// ([`SessionParty::bind`]) and the request ([`SessionParty::encrypt_request`]) that name
    /// another are refused. The asymmetric engine garbles the first record's encryption stage now,
    /// on the key and IV the application stage garbled ahead will keep: its circuit is fixed by the
    /// template, so its tables leave the time between the client `Finished` and the request. (The
    /// tag stage is not garbled: its circuit holds challenges drawn after the record exists,
    /// [`crate::reqtag`].) The authenticated engine garbles nothing ahead.
    pub fn garble_request(&mut self, server_name: &str, plaintext: &[u8], private: &[Range<usize>]) -> Result<()> {
        if self.ahead.request.is_some() {
            return Err(MpcError::Refused("the request was already prepared"));
        }
        if !self.key_generated || self.key.is_none() {
            return Err(MpcError::Protocol("prepare the request after key generation and before the handshake"));
        }
        if self.bound && self.policy.server_name != server_name {
            return Err(MpcError::Refused("the request is prepared for another server than the session's"));
        }
        let template = pqtlsn_tls::request::redact(plaintext, private);
        let digest = pqtlsn_tls::request::template_digest(&pqtlsn_tls::request::encode_template(&template, private));
        if self.bound_template.is_some_and(|t| t != digest) {
            return Err(MpcError::Refused("the request is not the template the session was bound to"));
        }
        let first = self.first_record(plaintext, &template, private, server_name)?;
        self.ahead.request = Some((digest, server_name.to_string()));
        let (Some(key_iv), Some((inner, classes))) = (self.ahead.key_iv.clone(), first) else { return Ok(()) };
        // A seat stores these tables before the request has run: only within what it admitted.
        if inner.len() > self.cfg.max_request_len + 1 {
            return Err(MpcError::Refused("the request is longer than the session was preprocessed for"));
        }
        let cfg = self.cfg;
        let stage = match crate::aesgcm::key_bits(cfg.suite) {
            None => request_stage(&cfg, &key_iv, 0, &inner, &classes),
            Some(_) => crate::aesgcm::request_stage(&cfg, &key_iv, 0, &inner, &classes),
        };
        let Some(g) = self.gtp.as_mut() else { return Ok(()) };
        // `Gtp::run_stage` finds the garbled copy by the stage's id when the request runs.
        g.pregarble(&mut self.party, &stage)?;
        self.garbling_acknowledged()
    }

    /// Stage `idx` of [`crate::kschedule`]: its garbled copy if the asymmetric engine garbled it
    /// ahead, else built now by `build` and run; then [`crate::kschedule::accept`]ed, so a stage
    /// whose agreement flag is set returns nothing the next stage could use.
    pub(super) fn ks_run(&mut self, idx: usize, build: impl FnOnce(&Config) -> Stage, inputs: &[u8]) -> Result<crate::kschedule::Accepted> {
        self.ks_stages_run += 1;
        let out = match (self.ahead.ks_ids.map(|ids| ids[idx]), self.gtp.as_mut()) {
            (Some(id), Some(g)) => g.run_pregarbled(&mut self.party, &id, inputs),
            _ => {
                let stage = build(&self.cfg);
                self.run_stage(&stage, inputs)
            }
        }?;
        crate::kschedule::accept(idx, out)
    }

    /// [`Self::handshake`] under [`crate::kschedule`]: H1 opens `IV1(HS)`, every party computes the
    /// inner digests, H2 opens `IV1(D)`, and Ms opens `CHTS ‖ SHTS` and `IV1(MS)`. `inputs` are this
    /// party's handshake-stage inputs; a seat's transcript hash at their end is dropped (H1 takes
    /// none: the hash enters H2 through the digests).
    pub(super) fn ks_handshake(&mut self, mut inputs: Vec<u8>, hello_hash: Vec<u8>, transcript: Vec<u8>) -> Result<HandshakeSecrets> {
        use crate::kschedule as ks;
        let me = self.party.me();
        if me != 0 {
            inputs.truncate(inputs.len() - 8 * hello_hash.len());
        }
        let ek_hash = self.ek_hash;
        let o1 = self.ks_run(0, |c| ks::h1_stage(c, &ek_hash), &inputs);
        inputs.zeroize();
        let o1 = o1?;
        let iv1_hs = ks::state_from_bits(o1.public(0));
        let digests = if self.party.fault == Fault::KsHandshakeLabel {
            ks::mislabeled_h2_digests(&iv1_hs, &hello_hash)
        } else {
            ks::h2_digests(&iv1_hs, &hello_hash)
        };
        let o2 = self.ks_run(1, |c| ks::h2_stage(c, o1.kept()), &ks::digest_bits(&digests))?;
        let iv1_d = ks::state_from_bits(o2.public(0));
        // CHTS and SHTS open before the server flight is held: every party verifies the flight's
        // CertificateVerify itself (`crate::notarize` states the argument).
        let o3 = self.ks_run(2, |c| ks::ms_stage(c, o2.kept()), &ks::digest_bits(&ks::ms_digest(&iv1_d)))?;
        self.ks_ms = Some((ks::state_from_bits(o3.public(1)), o3.kept().to_vec()));
        let bytes = from_bits(o3.public(0));
        let (chts, shts) = bytes.split_at(32);
        let secrets = HandshakeSecrets { client: chts.to_vec(), server: shts.to_vec() };
        self.handshake_secrets = Some(secrets.clone());
        self.hello_hash = Some(hello_hash);
        self.hellos = Some(transcript);
        Ok(secrets)
    }

    /// [`Self::application_keys`] under [`crate::kschedule`]: A1 releases `SATS_0` as the
    /// application stage does and opens `IV1(CATS_0)`; A2 gives the client write key and IV.
    pub(super) fn ks_application_keys(&mut self, handshake_hash: &[u8]) -> Result<[u8; 32]> {
        use crate::kschedule as ks;
        let cfg = self.cfg;
        let (me, seats, t) = (self.party.me(), cfg.mode.seats(), cfg.mode.threshold());
        let (iv1_ms, iv2_ms) = self.ks_ms.take().ok_or(MpcError::Protocol("handshake secrets first"))?;
        let mine = self.party.prg.bytes(if me == 0 { super::prover_release_len(&cfg) } else { (t - 1) * 32 });
        let digests = if self.party.fault == Fault::KsApplicationLabel {
            ks::mislabeled_a1_digests(&iv1_ms, handshake_hash)
        } else {
            ks::a1_digests(&iv1_ms, handshake_hash)
        };
        let mut inputs = ks::digest_bits(&digests);
        inputs.extend(to_bits(&mine));
        let o4 = self.ks_run(3, |c| ks::a1_stage(c, &iv2_ms), &inputs);
        inputs.zeroize();
        let o4 = o4?;
        let iv1_c = ks::state_from_bits(o4.public(seats + 1));
        let o5 = self.ks_run(4, |c| ks::a2_stage(c, &o4.kept()[256..512]), &ks::digest_bits(&ks::a2_digests(&iv1_c)))?;
        // A1 keeps CATS_0 ‖ IV2(CATS_0) ‖ SATS_0; SATS_0 is for a fact proved after the reveal.
        self.sats_wires = Some(o4.kept()[512..768].to_vec());
        let mut keys = o4.kept()[..256].to_vec();
        keys.extend_from_slice(o5.kept());
        self.finish_application(o4.result(), mine, keys)
    }

    /// The log a seat checks what the prover relays against: its own, if it forwards the
    /// connection. The seat named [`Config::wire_seat`] must have one.
    pub(super) fn wire_log(&self) -> Result<Option<Arc<crate::relay::WireLog>>> {
        let me = self.party.me();
        if me != 0 && self.cfg.wire_seat == Some(me) && self.wire_log.is_none() {
            return Err(MpcError::Protocol("the seat holding the server connection has no wire log"));
        }
        Ok(self.wire_log.clone().filter(|_| me != 0))
    }

    /// The prover hands `data` to every seat; returns this party's copy. Then every party
    /// sends every seat a digest of its copy, and each seat compares them all: a prover that
    /// showed two parties different bytes is caught here, before anything depends on them. One
    /// flight for the prover, two rounds for the seats.
    pub(crate) fn relay(&mut self, tag: &'static [u8], data: Option<&[u8]>) -> Result<Vec<u8>> {
        let (me, n) = (self.party.net.id(), self.party.net.parties());
        let mine = if me == 0 {
            let data = data.ok_or(MpcError::Protocol("the prover relays data it holds"))?.to_vec();
            let last = n - 1;
            for p in 1..n {
                let mut copy = data.clone();
                if self.party.fault == Fault::RelayTamper && p == last && !copy.is_empty() {
                    let i = copy.len() / 2;
                    copy[i] ^= 1;
                }
                if self.party.fault == Fault::ForgeResponse && tag == b"response" && p == last {
                    copy = forged(&copy);
                    self.forged_response = unframe_records(&copy).and_then(|r| response_commitment(&self.party.sid, &r));
                }
                self.party.net.send(p, copy)?;
            }
            data
        } else {
            self.party.net.recv(0)?
        };
        if let Some(log) = self.wire_log()? {
            log.check_relayed(tag, &mine)?;
        }
        let digest = sha3_256_parts(&[b"pqtlsn/relay/", tag, &self.party.sid, &(mine.len() as u64).to_le_bytes(), &mine]);
        // Only the seats act on what they were shown, so only the seats compare: every computing
        // party sends its digest to every seat, and the prover waits for none. A prover that
        // equivocates is still caught by every seat before anything depends on the bytes, and the
        // prover saves a round trip per relay (between the server Finished and the client Finished
        // in particular).
        for p in (1..n).filter(|p| *p != me) {
            let lie = tag == b"response" && p == n - 1 && matches!(self.party.fault, Fault::ForgeResponse | Fault::Collude);
            let d = if lie {
                let f = forged(&mine);
                sha3_256_parts(&[b"pqtlsn/relay/", tag, &self.party.sid, &(f.len() as u64).to_le_bytes(), &f]).to_vec()
            } else {
                digest.to_vec()
            };
            self.party.net.send(p, d)?;
        }
        if me != 0 {
            for p in (0..n).filter(|p| *p != me) {
                if self.party.net.recv(p)? != digest {
                    return Err(MpcError::Cheat { check: Check::Broadcast, peer: Some(p) });
                }
            }
        }
        Ok(mine)
    }

    /// The handshake stage inputs under the shared key exchange: this party's share of the
    /// decapsulation (`DecLin`, rounded locally), its share of the X25519 u-coordinate for the
    /// hybrid group (ECtF), and the transcript hash (seats). Consumes the key share.
    pub(super) fn shared_inputs(&mut self, key: EphemeralKeyShare, server_share: &[u8], hello_hash: &[u8]) -> Result<Vec<u8>> {
        let cfg = self.cfg;
        let ct_len = cfg.params().ct_len();
        let me = self.party.me();
        let mut dec = key.decapsulate(&server_share[..ct_len], me == 0)?;
        let mut inputs: Vec<u8> = Vec::with_capacity(256 * 12 + 255);
        // Each party rounds its own share locally (see `gadgets::mlkem_decode_rounded`).
        let width = gadgets::decode_rounding_bits(cfg.computing());
        for c in dec.w.iter() {
            let (v, bits) = match width {
                Some(k) => (gadgets::round_share(k, *c), k),
                None => (*c, 12),
            };
            inputs.extend((0..bits).map(|k| ((v >> k) & 1) as u8));
        }
        if cfg.group.has_x25519() {
            let mut u_bytes: [u8; 32] = server_share[ct_len..].try_into().unwrap();
            u_bytes[31] &= 0x7f; // RFC 7748: the top bit of a u-coordinate is ignored
            let peer = WeiPoint::from_montgomery_u(&Fe25519::from_bytes_le(&u_bytes))
                .ok_or(MpcError::Malformed("server X25519 share is not on the curve"))?;
            if peer.is_low_order() {
                return Err(MpcError::Malformed("server X25519 share has small order"));
            }
            let mut scalar = dec.x25519.take().ok_or(MpcError::Protocol("missing X25519 share"))?;
            let point = peer.mul(&scalar).ok_or(MpcError::Protocol("zero X25519 product"))?;
            scalar.zeroize();
            let mut share = self.party.ectf(&point)?;
            if me == 0 {
                share = share.sub(&wei25519::delta()); // Weierstrass x to Montgomery u
            }
            inputs.extend((0..255).map(|i| u8::from(share.bit(i))));
        }
        inputs.extend(transcript_bits(me, hello_hash));
        Ok(inputs)
    }

    /// Hello binding, decapsulation and the handshake key schedule; opens CHTS and SHTS. The key
    /// share is consumed first, so any failure below leaves nothing that could decapsulate again.
    pub fn handshake(&mut self, hellos: Option<(&[u8], &[u8])>) -> Result<HandshakeSecrets> {
        if self.resumption.is_some() {
            return crate::resumption::handshake(self, hellos);
        }
        // A prepared session is for nothing until it is bound; the key share is left whole.
        if !self.bound {
            return Err(MpcError::Refused("bind the session to its request before the handshake"));
        }
        if !self.key_generated {
            return Err(MpcError::Protocol("generate the client key share first"));
        }
        // The one decapsulation this key share will ever perform.
        let key = self.key.take().ok_or(MpcError::KeyShareConsumed)?;
        let cfg = self.cfg;
        let joined = hellos.map(|(ch, sh)| {
            let mut v = (ch.len() as u32).to_be_bytes().to_vec();
            v.extend_from_slice(ch);
            v.extend_from_slice(sh);
            v
        });
        let got = self.relay(b"hellos", joined.as_deref())?;
        if got.len() < 4 || got.len() - 4 < u32::from_be_bytes(got[..4].try_into().unwrap()) as usize {
            return Err(MpcError::Malformed("relayed hellos"));
        }
        let ch_len = u32::from_be_bytes(got[..4].try_into().unwrap()) as usize;
        let (ch, sh) = got[4..].split_at(ch_len);
        let binding = if self.party.fault == Fault::SkipChecks {
            None
        } else {
            Some(
                check_hellos(ch, sh, cfg.group, &self.client_share, &self.policy.server_name, &[cfg.suite])
                    .map_err(|_| MpcError::Cheat { check: Check::Transcript, peer: Some(0) })?,
            )
        };
        let (server_share, transcript) = match binding {
            Some(b) => (b.server_share, b.transcript),
            None => {
                // A prover that skips its own checks still has to use the bytes' share.
                let parsed = pqtlsn_tls::wire::parse_handshake_message(sh, pqtlsn_tls::wire::HS_SERVER_HELLO)
                    .and_then(pqtlsn_tls::wire::parse_server_hello_body)
                    .map_err(|_| MpcError::Malformed("ServerHello"))?;
                let mut t = ch.to_vec();
                t.extend_from_slice(sh);
                (parsed.key_exchange, t)
            }
        };
        if server_share.len() != cfg.group.server_share_len() {
            return Err(MpcError::Malformed("server key share length"));
        }
        let hello_hash = cfg.suite.hash().hash(&transcript);
        let hl = cfg.suite.hash().out_len();
        let mut inputs = if cfg.key_exchange == KeyExchange::SplitHybrid {
            self.split_inputs(key, &server_share, &hello_hash)?
        } else {
            self.shared_inputs(key, &server_share, &hello_hash)?
        };
        if crate::kschedule::applies(&cfg) {
            return self.ks_handshake(inputs, hello_hash, transcript);
        }
        let out = match (self.ahead.handshake_id.take(), self.gtp.as_mut()) {
            (Some(id), Some(g)) => g.run_pregarbled(&mut self.party, &id, &inputs),
            _ => {
                let stage = self.ahead.handshake.take().unwrap_or_else(|| handshake_stage(&cfg, &self.ek_hash));
                match self.ahead.garbled.take() {
                    Some(g) => self.party.ywz_evaluate(&stage, g, &inputs),
                    None => self.run_stage(&stage, &inputs),
                }
            }
        };
        inputs.zeroize();
        let out = out?;
        check_agree(&out, 0, cfg.computing())?;
        let (secrets, master) = out.kept.split_at(16 * hl);
        self.master = Some(master.to_vec());
        // CHTS and SHTS open before the server flight is held: every party verifies the
        // flight's CertificateVerify itself (`crate::notarize` states the argument).
        let opened = self.run_stage(&open_stage(&cfg, "handshake-secrets", secrets, &hello_hash), &[])?;
        let bytes = from_bits(opened.outputs[0].as_ref().expect("public output"));
        let (chts, shts) = bytes.split_at(hl);
        let secrets = HandshakeSecrets { client: chts.to_vec(), server: shts.to_vec() };
        self.handshake_secrets = Some(secrets.clone());
        self.hello_hash = Some(hello_hash);
        self.hellos = Some(transcript);
        Ok(secrets)
    }

    /// The encrypted server flight through the server `Finished`, relayed to every party, and
    /// verified by every party with the opened SHTS.
    pub fn server_flight(&mut self, records: Option<&[Vec<u8>]>) -> Result<FlightOutcome> {
        if self.resumption.is_some() {
            return crate::resumption::server_flight(self, records);
        }
        let cfg = self.cfg;
        let shts = self.handshake_secrets.as_ref().map(|s| s.server.clone()).ok_or(MpcError::Protocol("handshake first"))?;
        if self.handshake_hash.is_some() {
            return Err(MpcError::Protocol("the server flight was already verified"));
        }
        let transcript = self.hellos.clone().ok_or(MpcError::Protocol("handshake first"))?;
        let flight = self.relay(b"server-flight", records.map(frame_records).as_deref())?;
        let recs = unframe_records(&flight).ok_or(MpcError::Malformed("relayed flight"))?;
        let verified =
            verify_flight(&self.policy, cfg.suite, &shts, transcript, &recs).map_err(|_| MpcError::Refused("the server flight does not verify"))?;
        let digest = server_key_digest(&verified.certificate_chain).ok_or(MpcError::Refused("the leaf certificate does not parse"))?;
        let handshake_hash = cfg.suite.hash().hash(&verified.transcript);
        self.handshake_hash = Some(handshake_hash.clone());
        self.server_key = Some(digest);
        self.server_chain = Some(verified.certificate_chain.clone());
        Ok(FlightOutcome {
            hello_hash: self.hello_hash.clone().expect("set with the secrets"),
            handshake_hash,
            transcript: verified.transcript,
            server_key: digest,
            certificate_chain: verified.certificate_chain,
        })
    }

    /// Hold the server's encrypted application records and commit to them.
    pub fn response(&mut self, records: Option<&[Vec<u8>]>) -> Result<[u8; 32]> {
        if self.client_keys.is_none() {
            return Err(MpcError::Protocol("application keys first"));
        }
        if self.resp_commit.is_some() {
            return Err(MpcError::Protocol("the response is already committed"));
        }
        // Chain-ordered release: the response goes to the chain, not to the seats. The prover
        // commits to it there; every party's statement names none. Under the response check the
        // prover first shows the seat the records, both check them in the computation, and the
        // prover commits the records its rule admits ([`crate::respcheck::commit_rule`]) or none.
        if self.cfg.release == ReleaseOrder::ChainOrdered {
            let mut admitted: Option<Vec<Vec<u8>>> = None;
            if self.cfg.response_check != crate::session::ResponseCheck::Off {
                let (recs, verdicts) = self.check_response(records)?;
                let close = self.cfg.response_check == crate::session::ResponseCheck::TagsAndClose;
                if self.party.me() == 0 {
                    let n = crate::respcheck::commit_rule(&recs, &verdicts, close)
                        .map_err(|_| MpcError::Refused("the checked response breaks the commit rule"))?;
                    admitted = Some(recs[..n].to_vec());
                }
            }
            if self.party.me() == 0 {
                let recs = match &admitted {
                    Some(a) => a.as_slice(),
                    None => records.ok_or(MpcError::Protocol("the prover holds the response"))?,
                };
                let c = crate::quorum::chain_response_commitment(recs).ok_or(MpcError::Malformed("a response the program would not seal"))?;
                self.chain_response = Some((c, recs.to_vec()));
            }
            self.resp_commit = Some([0; 32]);
            return Ok([0; 32]);
        }
        let got = self.relay(b"response", records.map(frame_records).as_deref())?;
        // Each record is a protected record, so its position is its sequence number under SATS_0.
        let recs = unframe_records(&got).ok_or(MpcError::Malformed("relayed response"))?;
        if recs.iter().any(|r| r.len() < 5 || r[0] != pqtlsn_tls::wire::CONTENT_APPLICATION_DATA) {
            return Err(MpcError::Malformed("a response record is not a protected record"));
        }
        // A relaying seat: what went up after the client Finished is exactly the agreed request.
        if let Some(log) = self.wire_log()? {
            log.check_request(&self.request_records)?;
        }
        let c = response_commitment(&self.party.sid, &recs).ok_or(MpcError::Malformed("a response record is not a protected record"))?;
        self.resp_commit = Some(c);
        // The response is fixed: CATS_1 can no longer change what the server answered.
        self.hand_over_client_update()?;
        Ok(c)
    }

    /// The in-MPC response check ([`crate::respcheck`]) of a two-party, chain-ordered
    /// ChaCha20-Poly1305 session, before the prover commits: the prover shows the seat the server's
    /// records (`records`, from sequence number 0 under `SATS_0`; the seat passes `None`), the
    /// server key and IV are derived from the kept `SATS_0`, and both learn per record whether its
    /// tag is correct and, if so, its last plaintext byte and, for a 3-byte inner plaintext, its
    /// alert bytes. The prover then commits under [`crate::respcheck::commit_rule`]. It runs once:
    /// a second call is refused, whatever the first one gave.
    pub fn check_response(&mut self, records: Option<&[Vec<u8>]>) -> Result<(Vec<Vec<u8>>, Vec<crate::respcheck::Verdict>)> {
        if self.cfg.release != ReleaseOrder::ChainOrdered || self.party.n() != 2 {
            return Err(MpcError::Protocol("the response check runs in a two-party chain-ordered session"));
        }
        if self.cfg.suite != CipherSuite::ChaCha20Poly1305Sha256 {
            return Err(MpcError::Protocol("the response check is built for ChaCha20-Poly1305"));
        }
        let sats = self.sats_wires.clone().ok_or(MpcError::Protocol("application keys first"))?;
        // Once: a second run would draw fresh challenges against the same record keys, which the
        // check's bound does not allow (a failed or aborted check ends the session).
        if std::mem::replace(&mut self.response_checked, true) {
            return Err(MpcError::Refused("the response check runs once per session"));
        }
        // Records `Seal` would refuse (more than the largest buffer, or not tiling it) could never
        // be committed: neither party works on them (system read F10).
        let sealable = |r: &[Vec<u8>]| {
            let buf = r.concat();
            buf.len() <= pqtlsn_sol_wire::account::request::MAX_BUFFER as usize && pqtlsn_sol_wire::records::tile(&buf).is_some()
        };
        let recs = if self.party.me() == 0 {
            let r = records.ok_or(MpcError::Protocol("the prover holds the response"))?;
            if !sealable(r) {
                return Err(MpcError::Refused("a response the program would not seal"));
            }
            self.party.net.send(1, frame_records(r))?;
            r.to_vec()
        } else {
            unframe_records(&self.party.net.recv(0)?).ok_or(MpcError::Malformed("relayed response"))?
        };
        if !sealable(&recs) {
            return Err(MpcError::Refused("a response the program would not seal"));
        }
        let kiv = self.run_stage(&crate::respcheck::server_keys_stage(&sats)?, &[])?.kept;
        let verdicts = crate::respcheck::check(self, &kiv, &recs, 0)?;
        Ok((recs, verdicts))
    }

    /// Application traffic keys, and the seats' commitments to their shares of `SATS_0 xor pad`.
    pub fn application_keys(&mut self) -> Result<[u8; 32]> {
        if self.resumption.is_some() {
            return crate::resumption::application_keys(self);
        }
        let cfg = self.cfg;
        let hl = cfg.suite.hash().out_len();
        let handshake_hash = self.handshake_hash.clone().ok_or(MpcError::Protocol("verify the server flight first"))?;
        if crate::kschedule::applies(&cfg) {
            return self.ks_application_keys(&handshake_hash);
        }
        let master = self.master.take().ok_or(MpcError::Protocol("handshake secrets first"))?;
        let (me, seats, t) = (self.party.me(), cfg.mode.seats(), cfg.mode.threshold());
        // A seat: its Shamir coefficients.
        let mine = self.party.prg.bytes(if me == 0 { super::prover_release_len(&cfg) } else { (t - 1) * hl });
        let mut inputs = transcript_bits(me, &handshake_hash);
        inputs.extend(to_bits(&mine));
        let out = match (self.ahead.application_id.take(), self.gtp.as_mut()) {
            (Some(id), Some(g)) => g.run_pregarbled(&mut self.party, &id, &inputs),
            _ => self.run_stage(&application_stage(&cfg, &master), &inputs),
        };
        inputs.zeroize();
        let out = out?;
        check_agree(&out, seats + 1, cfg.computing())?;
        let mut kept = out.kept.clone();
        self.sats_wires = Some(kept.split_off(kept.len() - 8 * hl));
        self.finish_application(&out, mine, kept)
    }

    /// After an application stage (whatever engine built it): the commitment to `SATS_0` from
    /// output `seats`, the client keys kept, and the seats' commitments to their shares of
    /// `SATS_0 xor pad` (output `seat - 1`), broadcast and collected. `mine` is the prover's pad, or
    /// a seat's own coefficients (wiped).
    pub(crate) fn finish_application(&mut self, out: &crate::garble::StageResult, mut mine: Vec<u8>, client_keys: Vec<Handle>) -> Result<[u8; 32]> {
        let cfg = self.cfg;
        let (me, seats, hl) = (self.party.me(), cfg.mode.seats(), cfg.suite.hash().out_len());
        // Seats are named by their seat index (`1..=N`) in commitments.
        let my_seat = self.party.net.id();
        // Output `seats`: the SATS commitment, then under chain-ordered release the pad commitment.
        let public_out = from_bits(out.outputs[seats].as_ref().expect("public output"));
        let chain = cfg.release == crate::quorum::ReleaseOrder::ChainOrdered;
        if public_out.len() != if chain { 64 } else { 32 } {
            return Err(MpcError::Malformed("application stage commitments"));
        }
        let sats_commitment: [u8; 32] = public_out[..32].try_into().expect("32 bytes");
        self.sats_commitment = Some(sats_commitment);
        self.pad_commitment = chain.then(|| public_out[32..].try_into().expect("32 bytes"));
        self.client_keys = Some(client_keys);
        let sid = self.party.sid;
        if me == 0 {
            // The pad, then under chain-ordered release the salt of its commitment (`sats_release`).
            if mine.len() != super::prover_release_len(&cfg) {
                return Err(MpcError::Protocol("the prover's release inputs"));
            }
            let salt = mine.split_off(hl);
            self.pad_salt = chain.then(|| salt.as_slice().try_into().expect("32 bytes"));
            self.sats_pad = Some(core::mem::take(&mut mine));
            self.party.net.broadcast(&[])?;
        } else {
            mine.zeroize();
            let mut share = from_bits(out.outputs[my_seat - 1].as_ref().expect("own share"));
            if self.party.fault == Fault::WrongShareCommitted {
                share[0] ^= 1;
            }
            let salt = self.party.prg.seed();
            self.party.net.broadcast(&commitment(b"sats-share", &sid, my_seat, &share, &salt))?;
            self.sats_share = Some((share, salt));
        }
        let got = self.party.net.recv_broadcasts()?;
        let mut coms = Vec::with_capacity(seats);
        for seat in 1..=seats {
            if seat == my_seat {
                let (share, salt) = self.sats_share.as_ref().expect("just set");
                coms.push(commitment(b"sats-share", &sid, my_seat, share, salt));
            } else {
                coms.push(<[u8; 32]>::try_from(got[seat].as_slice()).map_err(|_| MpcError::Malformed("share commitment"))?);
            }
        }
        self.party.net.check_broadcasts()?;
        self.share_commitments = Some(coms);
        Ok(sats_commitment)
    }

    /// The records of the one request of this session, in order.
    ///
    /// Every party checks the template it holds (zeros in the private bytes) against the request
    /// grammar, which fixes each private byte's class; the circuit enforces the class. Under
    /// [`RequestSplit::Joint`] the whole request is one record made by the computation. Under a key
    /// update ([`crate::keyupdate`]): the computation's record of the bytes through
    /// [`keyupdate::split_point`] (computed by every party from the checked template), the
    /// computation's `KeyUpdate` record, then the rest sealed by the seats under `CATS_1`, which
    /// only they hold; seat 1 hands those records to the prover and every party compares digests.
    /// Nothing follows: a second call is refused.
    pub fn encrypt_request(&mut self, plaintext: &[u8], private: &[Range<usize>]) -> Result<Vec<Vec<u8>>> {
        let cfg = self.cfg;
        let keys = self.client_keys.clone().ok_or(MpcError::Protocol("application keys first"))?;
        // One request per session: a second record would be a second, pipelined request.
        if self.seq != 0 || self.request_template.is_some() {
            return Err(MpcError::Refused("one request per session"));
        }
        let template = pqtlsn_tls::request::redact(plaintext, private);
        let checked = pqtlsn_tls::request::check_request(&template, private, &self.policy.server_name)
            .map_err(|_| MpcError::Refused("the request template is outside the request grammar"))?;
        let template_digest = pqtlsn_tls::request::template_digest(&pqtlsn_tls::request::encode_template(&template, private));
        // The request a bind named, and the one prepared for before the handshake: no other.
        if self.bound_template.is_some_and(|t| t != template_digest) {
            return Err(MpcError::Refused("the request is not the template the session was bound to"));
        }
        if self.ahead.request.as_ref().is_some_and(|(t, _)| *t != template_digest) {
            return Err(MpcError::Refused("the request is not the one the session prepared for"));
        }
        // Chain-ordered: the request account names the template it was made for (and a pool
        // request carries its bytes); a session over any other request stops here, before a record
        // is made.
        if self.cfg.release == crate::quorum::ReleaseOrder::ChainOrdered {
            if let Some(view) = self.chain.as_deref() {
                let reg = view
                    .account(&self.cfg.context)?
                    .as_deref()
                    .and_then(crate::chain::Registration::read)
                    .ok_or(MpcError::Refused("the context is not a request account of the program"))?;
                if reg.template != template_digest {
                    return Err(MpcError::Refused("the request is not the template the request account names"));
                }
                // The requester chose how its request may be sent; nothing else is run for it.
                if let Some(why) = reg.refusal(&cfg) {
                    return Err(MpcError::Refused(why));
                }
            }
        }
        let hl = cfg.suite.hash().out_len();
        let (cats, key_iv) = keys.split_at(8 * hl);
        let split = cfg.request_split.split(&template, private, &checked.classes)?;
        // A split with nothing after it is the joint encryption.
        let ask = cfg.request_split.ask_server().filter(|_| split < plaintext.len());
        let mut records = Vec::new();
        if split > 0 {
            // Seats never see the private bytes: their copy of the plaintext has them zeroed, and
            // the circuit takes them from the prover's inputs.
            let mut inner = plaintext[..split].to_vec();
            inner.push(pqtlsn_tls::wire::CONTENT_APPLICATION_DATA);
            let mut classes = checked.classes[..split].to_vec();
            classes.push(ByteClass::Public);
            records.push(self.mpc_record(key_iv, &inner, &classes)?);
        }
        if let Some(ask_server) = ask {
            let inner = keyupdate::key_update_inner(ask_server);
            records.push(self.mpc_record(key_iv, &inner, &vec![ByteClass::Public; inner.len()])?);
            let out = self.run_stage(&keyupdate::key_update_stage(&cfg, cats), &[])?;
            let me = self.party.me();
            // The proved tail's commitment to CATS_1: the notary re-inputs it, the stage shows both
            // parties that it equals the kept CATS_1, and the labels of those input wires (abit MACs
            // under Delta_0) are what the reverse proof starts from (`keyupdate::cats1_equality_stage`).
            let committed: Option<(Vec<u8>, Vec<u128>)> = if matches!(cfg.request_split, RequestSplit::ProvedTail { .. }) {
                let mut bits: Vec<u8> = if me == 0 { Vec::new() } else { out.outputs[0].clone().ok_or(MpcError::Protocol("CATS_1 output"))? };
                if self.party.fault == Fault::WrongTailKey {
                    bits[0] ^= 1;
                }
                let eq = self.run_stage(&keyupdate::cats1_equality_stage(&cfg, &out.kept), &bits)?;
                if eq.outputs[0].as_ref().is_none_or(|z| z.iter().any(|b| *b != 0)) {
                    return Err(MpcError::Cheat { check: Check::Proof, peer: Some(1 - me) });
                }
                let g = self.gtp.as_ref().ok_or(MpcError::Protocol("a proved tail runs under the asymmetric engine"))?;
                Some((bits, g.last_notary_input_labels().to_vec()))
            } else {
                None
            };
            // After the split every byte is public (the template is the plaintext there), except
            // under a prover-held tail, where it is one private body the seats hold as zeros.
            let tail = &template[split..];
            let tail_records = if cfg.request_split.prover_holds_tail_key() {
                self.prover_tail(&out, &plaintext[split..])?
            } else if me == 0 {
                let recs = unframe_records(&self.party.net.recv(1)?).ok_or(MpcError::Malformed("tail records"))?;
                if matches!(cfg.request_split, RequestSplit::ProvedTail { .. }) {
                    // Before one byte of it is sent: the notary proves that every record carries the
                    // keystream `CATS_1` gives over the template's tail (`crate::tailproof`).
                    let (_, keys) = committed.clone().ok_or(MpcError::Protocol("CATS_1 commitment"))?;
                    let mut checker = crate::tailproof::Checker::new(self.party.pre.delta, keys);
                    match crate::tailproof::check(&mut self.party, &mut checker, &recs, tail) {
                        Err(MpcError::Cheat { check: Check::Proof, .. }) if self.party.fault == Fault::SkipTailProof => {}
                        r => r?,
                    }
                }
                recs
            } else {
                let cats1 = from_bits(out.outputs[me - 1].as_ref().ok_or(MpcError::Protocol("CATS_1 output"))?);
                let mut recs = keyupdate::seal_tail(cfg.suite, &cats1, tail)?;
                if me == 1 && self.party.fault == Fault::SubstituteTail {
                    let mut other = tail.to_vec();
                    let i = other.len().saturating_sub(3);
                    other[i] ^= 1;
                    recs = keyupdate::seal_tail(cfg.suite, &cats1, &other)?;
                }
                if me == 1 {
                    let mut sent = recs.clone();
                    if self.party.fault == Fault::TailTamper {
                        sent[0][7] ^= 1;
                    }
                    self.party.net.send(0, frame_records(&sent))?;
                }
                if matches!(cfg.request_split, RequestSplit::ProvedTail { .. }) {
                    // The commitment to CATS_1: this notary's active labels of its re-input of it.
                    let (bits, macs) = committed.clone().ok_or(MpcError::Protocol("CATS_1 commitment"))?;
                    let committed = bits.iter().zip(&macs).map(|(b, m)| crate::quicksilver::PBit { bit: *b, mac: *m }).collect();
                    let contents: Vec<usize> = tail.chunks(keyupdate::MAX_RECORD_CONTENT).map(<[u8]>::len).collect();
                    crate::tailproof::prove(&mut self.party, &mut crate::tailproof::Seat::new(committed), &contents)?;
                }
                if self.party.fault == Fault::ForgeTail {
                    // Another tail of the same length: the last byte before the body's end changed.
                    let mut other = tail.to_vec();
                    let i = other.len().saturating_sub(3);
                    other[i] ^= 1;
                    let forged = keyupdate::seal_tail(cfg.suite, &cats1, &other)?;
                    if let Some(log) = &self.wire_log {
                        log.substitute(&recs, &forged);
                    }
                }
                self.client_update = Some(cats1);
                recs
            };
            let digest = keyupdate::tail_digest(&self.party.sid, &tail_records);
            self.party.net.send_all(&digest)?;
            let got = self.party.net.recv_all()?;
            for p in self.party.net.peers() {
                if got[p] != digest {
                    return Err(MpcError::Cheat { check: Check::Broadcast, peer: Some(p) });
                }
            }
            if me == 0 && !cfg.request_split.prover_holds_tail_key() {
                self.tail = Some((tail_records.clone(), tail.to_vec()));
            }
            records.extend(tail_records);
        }
        self.request_template = Some(template_digest);
        self.request_records = records.clone();
        Ok(records)
    }

    /// One record made by the computation under the client write key: ChaCha20 in a garbled
    /// stage, Poly1305 on additive shares of the powers of `r`, the tag released only when those
    /// shares are bound and correct ([`crate::reqtag`]).
    /// `inner` is the TLS inner plaintext as this party holds it (zeros in private bytes at a
    /// seat).
    pub(super) fn mpc_record(&mut self, key_iv: &[Handle], inner: &[u8], classes: &[ByteClass]) -> Result<Vec<u8>> {
        if crate::aesgcm::key_bits(self.cfg.suite).is_some() {
            return self.mpc_record_aes_gcm(key_iv, inner, classes);
        }
        let cfg = self.cfg;
        let me = self.party.me();
        let stage = request_stage(&cfg, key_iv, self.seq, inner, classes);
        let my_r = if me == 0 { None } else { Some(Fe1305::random(&mut self.party.prg)) };
        let inputs: Vec<u8> = match &my_r {
            None => inner.iter().zip(classes).filter(|(_, c)| c.is_private()).flat_map(|(b, _)| to_bits(&[*b])).collect(),
            Some(a) => fe1305_bits(a),
        };
        let out = self.run_stage(&stage, &inputs)?;
        if classes.contains(&ByteClass::Printable) && out.outputs[2].as_deref() != Some(&[1]) {
            return Err(MpcError::Refused("a private request byte is outside its byte class"));
        }
        let ct = from_bits(out.outputs[0].as_ref().expect("public ciphertext"));
        let r_share = match my_r {
            Some(a) => a,
            None => {
                let mut bits = out.outputs[1].clone().expect("prover's share of r");
                bits.resize(136, 0);
                Fe1305::from_bytes_le(&from_bits(&bits))
            }
        };
        // Poly1305 over aad || pad || ct || pad || lengths, on additive shares of r's powers,
        // committed and checked before the tag exists.
        let aad = tls13::record_aad(ct.len() + 16);
        let tag = crate::reqtag::checked_tag(self, &out.kept, self.seq, &ct, r_share)?;
        let mut record = aad.to_vec();
        record.extend_from_slice(&ct);
        record.extend_from_slice(&tag);
        self.seq += 1;
        Ok(record)
    }

    /// One AES-GCM record ([`crate::aesgcm`]): the CTR stage opens the ciphertext and keeps
    /// `H || E_K(J0)`; the tag stage computes GHASH over the now public blocks. No input but the
    /// prover's private bytes, and no multiplication outside a garbled stage.
    pub(super) fn mpc_record_aes_gcm(&mut self, key_iv: &[Handle], inner: &[u8], classes: &[ByteClass]) -> Result<Vec<u8>> {
        let cfg = self.cfg;
        let stage = crate::aesgcm::request_stage(&cfg, key_iv, self.seq, inner, classes);
        let inputs: Vec<u8> = if self.party.me() == 0 {
            inner.iter().zip(classes).filter(|(_, c)| c.is_private()).flat_map(|(b, _)| to_bits(&[*b])).collect()
        } else {
            Vec::new()
        };
        let out = self.run_stage(&stage, &inputs)?;
        if classes.contains(&ByteClass::Printable) && out.outputs[1].as_deref() != Some(&[1]) {
            return Err(MpcError::Refused("a private request byte is outside its byte class"));
        }
        let ct = from_bits(out.outputs[0].as_ref().expect("public ciphertext"));
        let aad = tls13::record_aad(ct.len() + 16);
        let tag_out = self.run_stage(&crate::aesgcm::tag_stage(&cfg, &out.kept, self.seq, &aad, &ct), &[])?;
        let tag = from_bits(tag_out.outputs[0].as_ref().expect("public tag"));
        let mut record = aad.to_vec();
        record.extend_from_slice(&ct);
        record.extend_from_slice(&tag);
        self.seq += 1;
        Ok(record)
    }

    /// A prover-held tail ([`RequestSplit::ProverTail`]): the prover, the only party the key-update
    /// stage gave `CATS_1`, seals `body` and tells the seats the records it sends. They cannot open
    /// them and attest nothing of them but their sizes, which the head's `Content-Length` fixes;
    /// the request commitment covers them as the prover's report.
    fn prover_tail(&mut self, out: &crate::garble::StageResult, body: &[u8]) -> Result<Vec<Vec<u8>>> {
        let sizes: Vec<usize> = body.chunks(keyupdate::MAX_RECORD_CONTENT).map(|c| 5 + c.len() + 1 + 16).collect();
        if self.party.me() == 0 {
            let cats1 = from_bits(out.outputs[0].as_ref().ok_or(MpcError::Protocol("CATS_1 output"))?);
            let recs = keyupdate::seal_tail(self.cfg.suite, &cats1, body)?;
            self.client_update = Some(cats1);
            let framed = frame_records(&recs);
            for p in self.party.net.peers().collect::<Vec<_>>() {
                self.party.net.send(p, framed.clone())?;
            }
            return Ok(recs);
        }
        let recs = unframe_records(&self.party.net.recv(0)?).ok_or(MpcError::Malformed("tail records"))?;
        if recs.iter().map(Vec::len).ne(sizes.iter().copied()) || recs.iter().any(|r| r[0] != pqtlsn_tls::wire::CONTENT_APPLICATION_DATA) {
            return Err(MpcError::Cheat { check: Check::PublicInput, peer: Some(0) });
        }
        Ok(recs)
    }

    /// The seats hand `CATS_1` to the prover once the response is committed; the prover checks
    /// that its tail records open under it to the bytes it asked for.
    pub(super) fn hand_over_client_update(&mut self) -> Result<()> {
        if self.party.me() != 0 {
            if let Some(mut c) = self.client_update.clone() {
                if self.party.fault == Fault::WrongClientUpdate {
                    c[0] ^= 1;
                }
                self.party.net.send(0, c)?;
            }
            return Ok(());
        }
        let Some((records, plain)) = self.tail.take() else { return Ok(()) };
        let mut agreed: Option<Vec<u8>> = None;
        for seat in 1..self.party.n() {
            let c = self.party.net.recv(seat)?;
            if keyupdate::open_tail(self.cfg.suite, &c, &records).as_deref() != Some(plain.as_slice()) {
                return Err(MpcError::Cheat { check: Check::PublicInput, peer: Some(seat) });
            }
            if agreed.as_ref().is_some_and(|a| *a != c) {
                return Err(MpcError::Cheat { check: Check::PublicInput, peer: Some(seat) });
            }
            agreed = Some(c);
        }
        self.client_update = agreed;
        Ok(())
    }

    /// [`keyupdate::client_update_commitment`] of `CATS_1`, all zero without a key update (or, at
    /// the prover, before the response is committed).
    #[must_use]
    pub fn client_update_commitment(&self) -> [u8; 32] {
        self.client_update.as_deref().map(keyupdate::client_update_commitment).unwrap_or_default()
    }
}

/// The relayed bytes with the last one flipped ([`Fault::ForgeResponse`], [`Fault::Collude`]).
pub(super) fn forged(data: &[u8]) -> Vec<u8> {
    let mut c = data.to_vec();
    if let Some(b) = c.last_mut() {
        *b ^= 1;
    }
    c
}
