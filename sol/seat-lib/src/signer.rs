//! The seat's release key in its signer process ([`pqtlsn_mpc::signer`]), beside its ML-DSA-87
//! key: [`JortsExtension`] answers two of the signer's extension opcodes, and
//! [`RemoteReleaseKey`] is the serving process's [`ReleaseKey`] over the socket.
//!
//! A release is signed only for a statement the signer's own policy admits (the server list and
//! one statement per session, shared with its statement signatures), and only once the signer's
//! own view of the chain shows the request account holding exactly that statement and response
//! commitment inside the release window (sol-review F8f: the order of release rests on this
//! process, not only on the serving one). Each signature takes a one-time leaf journaled, and
//! synced, before it leaves ([`JortsSeat`]), so a crash never reuses a leaf.

use crate::chain::ChainView;
use crate::release_key::{JortsSeat, ReleaseKey};
use pqtlsn_mpc::error::{MpcError, Result};
use pqtlsn_mpc::signer::{RemoteSigner, Signer, SignerExtension, FIRST_EXTENSION_OP};
use pqtlsn_sol_wire::jorts;
use pqtlsn_sol_wire::release::{SeatRelease, RELEASE_BYTES};
use std::sync::Arc;
use std::time::Duration;

/// The release key's public key: an empty body, the [`jorts::PK_LEN`] bytes back.
pub const OP_PUBLIC_KEY: u8 = FIRST_EXTENSION_OP;
/// A release: a [`SeatRelease`]'s bytes, then the statement message it releases for; the
/// signature back.
pub const OP_RELEASE: u8 = FIRST_EXTENSION_OP + 1;

/// How long the signer waits for its own chain view to show what a release names: a serving seat
/// that reads at `confirmed` asks before a `finalized` view shows it (finality is about 32 slots,
/// some 13 s) (review K11). Below [`pqtlsn_mpc::signer::SIGNER_REPLY`], the serving process's
/// wait for the answer.
pub const COMMIT_WAIT: Duration = Duration::from_secs(40);

/// The seat's release key in the signer, with the chain it reads the commitments from itself.
pub struct JortsExtension {
    key: JortsSeat,
    chain: Arc<dyn ChainView>,
    commit_wait: Duration,
}

impl JortsExtension {
    #[must_use]
    pub fn new(key: JortsSeat, chain: Arc<dyn ChainView>) -> Self {
        Self { key, chain, commit_wait: COMMIT_WAIT }
    }

    /// Waiting at most `wait` for the view to show a release's commitment.
    #[must_use]
    pub fn with_commit_wait(mut self, wait: Duration) -> Self {
        self.commit_wait = wait;
        self
    }

    /// The release key.
    #[must_use]
    pub fn key(&self) -> &JortsSeat {
        &self.key
    }

    /// A signature on `req` = a [`SeatRelease`]'s bytes followed by the statement message it
    /// releases for, if `signer`'s policy admits the statement ([`Signer::admit_statement`]), the
    /// release names that statement's digest, request account and this view's program, and the
    /// view shows, itself, that the request account holds exactly that statement and response
    /// commitment before its deadline, inside its release window.
    pub fn decide(&self, signer: &Signer, req: &[u8]) -> Result<Vec<u8>> {
        let rel = req.get(..RELEASE_BYTES).and_then(SeatRelease::from_bytes).ok_or(MpcError::Malformed("release"))?;
        let message = &req[RELEASE_BYTES..];
        // The statement's time was checked against the chain's clock when the commitment landed
        // (the program's `STATEMENT_SKEW`); a release comes after finality and, under the
        // two-party engine, a proof, so the signer's clock now is not the test (sol-review-3 M2).
        signer.admit_statement(message)?;
        let st = crate::release_key::released_statement(message, &rel)?;
        if self.chain.cluster().program_id != rel.program_id {
            return Err(MpcError::Refused("the release names another program"));
        }
        // What this signer's own view shows, once it shows the commitment (review K11).
        let reg = crate::chain::wait_committed(&*self.chain, &rel.request, &rel.statement_digest, Duration::from_millis(500), self.commit_wait)?;
        // The statement signs the context of this view's program and cluster, the request the
        // release names and that request's submitter.
        if st.core().context != crate::chain::session_context(&self.chain.cluster(), &rel.request, &reg.submitter) {
            return Err(MpcError::Refused("the statement's context is not the request's the release names"));
        }
        if !crate::chain::takes_releases(&reg)
            || reg.statement_digest != rel.statement_digest
            || reg.resp_commit != rel.resp_commit
            || reg.n_records != rel.n_records
            || reg.commit_slot >= reg.deadline_slot
            || self.chain.slot()? >= pqtlsn_sol_wire::account::request::release_end(reg.deadline_slot, reg.commit_slot)
        {
            return Err(MpcError::Refused("the request account does not hold this commitment inside its release window"));
        }
        self.key.release(&rel)
    }
}

impl SignerExtension for JortsExtension {
    fn handle(&self, signer: &Signer, op: u8, body: &[u8]) -> Result<Vec<u8>> {
        match op {
            OP_PUBLIC_KEY if body.is_empty() => Ok(self.key.public_key().to_vec()),
            OP_RELEASE => self.decide(signer, body),
            _ => Err(MpcError::Malformed("release key request")),
        }
    }
}

/// The release key in the seat's signer process, as the serving process holds it.
pub struct RemoteReleaseKey {
    signer: Arc<RemoteSigner>,
    public_key: [u8; jorts::PK_LEN],
}

impl RemoteReleaseKey {
    /// The release key of the signer `signer` is connected to; `None` if it holds none.
    pub fn of(signer: Arc<RemoteSigner>) -> Result<Option<Self>> {
        match signer.extension(OP_PUBLIC_KEY, &[]) {
            Ok(pk) => {
                let public_key = pk.try_into().map_err(|_| MpcError::Malformed("signer release key"))?;
                Ok(Some(Self { signer, public_key }))
            }
            // The signer refused: it holds no release key (any other refusal is its reason too).
            Err(MpcError::Signer(_)) => Ok(None),
            Err(e) => Err(e),
        }
    }
}

impl ReleaseKey for RemoteReleaseKey {
    fn public_key(&self) -> [u8; jorts::PK_LEN] {
        self.public_key
    }

    fn release(&self, statement: &[u8], rel: &SeatRelease) -> Result<Vec<u8>> {
        let sig = self.signer.extension(OP_RELEASE, &[&rel.to_bytes()[..], statement].concat())?;
        // A signer that returns anything but a valid signature is not trusted further.
        let digest = rel.digest(&pqtlsn_crypto::keccak::Keccak256);
        let ok = <&[u8; jorts::SIG_LEN]>::try_from(sig.as_slice())
            .is_ok_and(|s| jorts::verify(&pqtlsn_crypto::keccak::Keccak256, &self.public_key, &digest, s).is_some());
        if !ok {
            return Err(MpcError::Malformed("release signature from the signer"));
        }
        Ok(sig)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::chain::FakeChain;
    use crate::jorts::JortsKey;
    use pqtlsn_crypto::mldsa;
    use pqtlsn_crypto::tls13::{CipherSuite, NamedGroup};
    use pqtlsn_mpc::quorum::{signed_message, Part, Statement};
    use pqtlsn_mpc::session::Engine;
    use pqtlsn_mpc::signer::{bind_socket, my_uid, serve_signer, SignerPolicy};
    use pqtlsn_wire::statement::{Release, MLDSA_CONTEXT as STATEMENT_CONTEXT};
    use std::os::unix::fs::PermissionsExt;
    use std::path::PathBuf;

    /// A signer's wait for its view in tests that expect a refusal.
    const SHORT: Duration = Duration::from_millis(200);

    fn unix_now() -> u64 {
        std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_secs())
    }

    /// The context of request account [0; 32] of the test chain, submitted by [2; 32].
    fn context() -> [u8; 32] {
        crate::chain::session_context(&chain().cluster, &[0; 32], &[2; 32])
    }

    /// A deferred statement for request account [0; 32] (pad commitment `pad`).
    fn statement(server: &str, time_unix: u64, pad: u8) -> Statement {
        Statement {
            group: NamedGroup::MlKem1024,
            suite: CipherSuite::ChaCha20Poly1305Sha256,
            time_unix,
            server_name: server.to_string(),
            server_key: [4; 32],
            req_commit: [5; 32],
            sats_commitment: [7; 32],
            seat_keys: [0; 32],
            request_template: [8; 32],
            context: context(),
            part: Part::Shared {
                hello_hash: vec![1; 32],
                handshake_hash: vec![2; 32],
                server_handshake_traffic_secret: vec![3; 32],
                release: Release::Deferred { pad_commit: [pad; 32] },
            },
        }
    }

    fn message(sid: u8, st: &Statement) -> Vec<u8> {
        signed_message(
            &[sid; 32],
            1,
            1,
            Engine::Asymmetric,
            pqtlsn_mpc::relay::RequestBinding::Prover,
            pqtlsn_mpc::keyupdate::RequestSplit::Joint,
            &[[9; 32]],
            st,
        )
    }

    fn dir(tag: &str) -> PathBuf {
        // Short: a Unix socket path is limited to about 100 bytes, and macOS's temp_dir is long.
        let d = PathBuf::from("/tmp").join(format!("pqs-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir(&d).unwrap();
        std::fs::set_permissions(&d, std::fs::Permissions::from_mode(0o700)).unwrap();
        d
    }

    /// The chain the signer reads itself: request account [0; 32] (whose context every test
    /// statement signs) of program [0x50; 32], claimed by [2; 32], deadline slot 1,000, now slot 10.
    fn chain() -> Arc<FakeChain> {
        let mut c = FakeChain::default();
        c.cluster.program_id = [0x50; 32];
        let chain = Arc::new(c);
        *chain.slot.lock().unwrap() = 10;
        chain.register([0; 32], [2; 32], 1_000, [0; 32]);
        chain
    }

    fn rel(statement_digest: [u8; 32]) -> SeatRelease {
        SeatRelease { program_id: [0x50; 32], request: [0; 32], statement_digest, resp_commit: [0x77; 32], n_records: 3, masked: [0x33; 32] }
    }

    /// The seat's release key in the signer: its public key and signatures reach the serving
    /// process over the socket and verify; a statement the policy refuses spends no leaf; a second
    /// statement for the same request account is refused (A5); a signer without the key shows
    /// none to the serving process.
    #[test]
    fn the_signer_holds_the_release_key_under_the_same_policy() {
        let d = dir("jorts");
        let sock = d.join("signer.sock");
        let jj = d.join("jorts-journal");
        let policy = SignerPolicy { servers: Some(vec!["a.test".into()]), ..SignerPolicy::default() };
        let chain = chain();
        let seat = JortsSeat::new(JortsKey::generate([8; 32], [9; jorts::N]), Some(&jj)).unwrap();
        let ext = Arc::new(JortsExtension::new(seat, chain.clone()).with_commit_wait(SHORT));
        let signer = Arc::new(Signer::new(mldsa::SigningKey::from_seed(&[3; 32]), policy, None).unwrap().with_extension(ext.clone()));
        let listener = bind_socket(&sock).unwrap();
        let me = my_uid();
        let s2 = signer.clone();
        std::thread::spawn(move || serve_signer(&listener, &s2, &[me], 8));
        let remote = Arc::new(RemoteSigner::connect(&sock, me).unwrap());
        let key = RemoteReleaseKey::of(remote).unwrap().expect("the signer holds a release key");
        let pk = key.public_key();
        assert_eq!(pk, ext.key().public_key());
        let now = unix_now();
        let m1 = message(1, &statement("a.test", now, 6));
        let d1 = pqtlsn_mpc::quorum::statement_digest(&m1).unwrap();
        let rel = rel(d1);
        let left = ext.key().remaining();
        assert!(key.release(&m1, &rel).is_err(), "nothing committed on-chain yet (sol-review F8f)");
        assert!(chain.post_commitment(&[0; 32], &[2; 32], &d1, &[0x77; 32], 3, &[0; 32]));
        assert!(key.release(&m1, &SeatRelease { resp_commit: [0x78; 32], ..rel }).is_err(), "another response commitment than the chain's");
        assert!(key.release(&m1, &SeatRelease { n_records: 4, ..rel }).is_err(), "another record count");
        assert!(key.release(&m1, &SeatRelease { program_id: [0x51; 32], ..rel }).is_err(), "another program");
        assert!(key.release(&message(2, &statement("b.test", now, 6)), &rel).is_err(), "server outside the policy");
        assert!(key.release(b"not a statement", &rel).is_err());
        // Spec stage 3: a release is signed only for the deferred statement committed for the
        // request, under the request's context.
        let relayed = Statement {
            part: Part::Shared {
                hello_hash: vec![1; 32],
                handshake_hash: vec![2; 32],
                server_handshake_traffic_secret: vec![3; 32],
                release: Release::Relayed { resp_commit: [6; 32] },
            },
            ..statement("a.test", now, 6)
        };
        let m = message(3, &relayed);
        assert!(
            key.release(&m, &SeatRelease { statement_digest: pqtlsn_mpc::quorum::statement_digest(&m).unwrap(), ..rel }).is_err(),
            "a relayed statement"
        );
        let m5 = message(5, &statement("a.test", now, 9));
        let d5 = pqtlsn_mpc::quorum::statement_digest(&m5).unwrap();
        assert!(key.release(&m5, &SeatRelease { statement_digest: d5, ..rel }).is_err(), "a statement other than the committed one");
        assert!(key.release(&m1, &SeatRelease { statement_digest: d5, ..rel }).is_err(), "a release naming another statement than its message");
        assert_eq!(ext.key().remaining(), left, "a refused release spends no leaf");
        let sig = key.release(&m1, &rel).unwrap();
        let digest = rel.digest(&pqtlsn_crypto::keccak::Keccak256);
        assert_eq!(jorts::verify(&pqtlsn_crypto::keccak::Keccak256, &pk, &digest, sig.as_slice().try_into().unwrap()), Some(0));
        // The same release again (a retry): the journaled signature; another share: refused.
        assert_eq!(key.release(&m1, &rel).unwrap(), sig);
        assert!(key.release(&m1, &SeatRelease { masked: [0x34; 32], ..rel }).is_err(), "a second release for one request account");
        // The release key's statement is the signer's statement for the session: another one for
        // session 1 is signed by neither key.
        let m1b = message(1, &statement("a.test", now, 9));
        assert!(signer.decide(&m1b, STATEMENT_CONTEXT).is_err());
        // A signer without the key: the serving process sees none.
        let sock2 = d.join("plain.sock");
        let plain = Arc::new(Signer::new(mldsa::SigningKey::from_seed(&[3; 32]), SignerPolicy::default(), None).unwrap());
        let listener = bind_socket(&sock2).unwrap();
        std::thread::spawn(move || serve_signer(&listener, &plain, &[me], 8));
        assert!(RemoteReleaseKey::of(Arc::new(RemoteSigner::connect(&sock2, me).unwrap())).unwrap().is_none());
        let _ = std::fs::remove_dir_all(&d);
    }

    /// Review K11 (Kimi, product path): a serving seat that reads at `confirmed` asks for a release
    /// its signer's own (finalized) view does not show yet; the signer waits for its view to catch
    /// up, within its wait, and signs then, still only what its own view shows.
    #[test]
    fn the_signer_waits_for_its_own_view_to_show_the_commitment() {
        let chain = chain();
        let policy = SignerPolicy { servers: Some(vec!["a.test".into()]), ..SignerPolicy::default() };
        let seat = JortsSeat::new(JortsKey::generate([8; 32], [9; jorts::N]), None).unwrap();
        let ext = JortsExtension::new(seat, chain.clone());
        let signer = Signer::new(mldsa::SigningKey::from_seed(&[3; 32]), policy, None).unwrap();
        let m1 = message(1, &statement("a.test", unix_now(), 6));
        let d1 = pqtlsn_mpc::quorum::statement_digest(&m1).unwrap();
        let c2 = chain.clone();
        let late = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(300));
            assert!(c2.post_commitment(&[0; 32], &[2; 32], &d1, &[0x77; 32], 3, &[0; 32]));
        });
        let sig = ext.decide(&signer, &[&rel(d1).to_bytes()[..], &m1].concat());
        late.join().unwrap();
        assert!(sig.is_ok(), "{sig:?}");
    }

    /// Spec stage 3: a committed statement whose context is not the request's (another
    /// submitter, program or request hashed in) gets no release, though the account holds its
    /// digest.
    #[test]
    fn a_release_is_refused_for_a_committed_statement_under_another_context() {
        let signer = Signer::new(mldsa::SigningKey::from_seed(&[3; 32]), SignerPolicy::default(), None).unwrap();
        let cluster = chain().cluster;
        for (context, what) in [
            (crate::chain::session_context(&cluster, &[0; 32], &[3; 32]), "another submitter"),
            (crate::chain::session_context(&cluster, &[1; 32], &[2; 32]), "another request"),
            (crate::chain::session_context(&crate::chain::Cluster { program_id: [0x51; 32], ..cluster }, &[0; 32], &[2; 32]), "another program"),
            (crate::chain::session_context(&crate::chain::Cluster { genesis: [0x47; 32], ..cluster }, &[0; 32], &[2; 32]), "another genesis"),
        ] {
            let chain = chain();
            let seat = JortsSeat::new(JortsKey::generate([8; 32], [9; jorts::N]), None).unwrap();
            let ext = JortsExtension::new(seat, chain.clone()).with_commit_wait(SHORT);
            let m = message(1, &Statement { context, ..statement("a.test", unix_now(), 6) });
            let d = pqtlsn_mpc::quorum::statement_digest(&m).unwrap();
            assert!(chain.post_commitment(&[0; 32], &[2; 32], &d, &[0x77; 32], 3, &[0; 32]));
            assert!(ext.decide(&signer, &[&rel(d).to_bytes()[..], &m].concat()).is_err(), "{what}");
            assert_eq!(ext.key().remaining(), 1024, "{what}: no leaf spent");
        }
    }

    /// sol-review-3 M2: a commitment that landed inside the program's skew and finalized after
    /// the signer's own skew has passed still gets the release (the chain checked the time when it
    /// landed); the same statement is still refused for an ML-DSA signature, which the clock
    /// governs. Past the release window after the commitment it is refused.
    #[test]
    fn a_release_is_checked_against_the_commitment_not_the_signers_clock() {
        let d = dir("jorts-late");
        let chain = chain();
        let seat = JortsSeat::new(JortsKey::generate([8; 32], [9; jorts::N]), Some(&d.join("j"))).unwrap();
        let ext = JortsExtension::new(seat, chain.clone()).with_commit_wait(SHORT);
        let signer = Signer::new(mldsa::SigningKey::from_seed(&[3; 32]), SignerPolicy::default(), None).unwrap();
        let late = message(1, &statement("a.test", unix_now() - 310, 6));
        let dl = pqtlsn_mpc::quorum::statement_digest(&late).unwrap();
        assert!(chain.post_commitment(&[0; 32], &[2; 32], &dl, &[0x77; 32], 3, &[0; 32]));
        assert!(signer.decide(&late, STATEMENT_CONTEXT).is_err(), "the clock still governs a statement signature");
        let req = [&rel(dl).to_bytes()[..], &late].concat();
        // Past the release window after the commitment (committed at slot 10, deadline 1,000).
        *chain.slot.lock().unwrap() = pqtlsn_sol_wire::account::request::release_end(1_000, 10);
        assert!(ext.decide(&signer, &req).is_err(), "past the release window");
        *chain.slot.lock().unwrap() = 999;
        assert!(ext.decide(&signer, &req).is_ok(), "310 s after the statement, inside the release window");
        let _ = std::fs::remove_dir_all(&d);
    }
}
