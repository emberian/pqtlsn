//! The seat's Jorts key in its signer process ([`pqtlsn_mpc::signer`]), beside its ML-DSA-87
//! key: [`JortsExtension`] answers two of the signer's extension opcodes, and
//! [`RemoteReleaseKey`] is the serving process's [`ReleaseKey`] over the socket.
//!
//! An endorsement is signed only for a statement the signer's own policy admits (the server list
//! and one statement per session, shared with its statement signatures), and only once the
//! signer's own view of the chain shows the request open to that session: this instance and
//! attempt of it, before its deadline, listing the seat the endorsement names unstruck, which
//! holds this key, letting the
//! submitter commit, under the statement's context, with a commit-by slot ahead of its finalized
//! slot, at most the deadline and inside this key's life by a whole release window (sol-review
//! F8f: what the seat signs rests on this process, not only on the serving one). Each signature
//! takes a one-time leaf journaled, and synced, before it leaves ([`JortsSeat`]), so a crash never
//! reuses a leaf. The release token and the masked secret never reach this process: the serving
//! one draws the token and journals both ([`crate::release_key::ReleaseJournal`]), and the signer
//! sees only the lock.

use crate::chain::ChainView;
use crate::release_key::{JortsSeat, ReleaseKey};
use pqtlsn_mpc::error::{MpcError, Result};
use pqtlsn_mpc::signer::{RemoteSigner, Signer, SignerExtension, FIRST_EXTENSION_OP};
use pqtlsn_sol_wire::jorts;
use pqtlsn_sol_wire::release::{Endorsement, ENDORSEMENT_BYTES};
use std::sync::Arc;

/// The key's public key and height: an empty body, the [`jorts::PK_LEN`] bytes and the height
/// (one byte) back.
pub const OP_PUBLIC_KEY: u8 = FIRST_EXTENSION_OP;
/// An endorsement: an [`Endorsement`]'s bytes, the submitter's Solana key (32), then the statement
/// message it endorses; the signature back.
pub const OP_ENDORSE: u8 = FIRST_EXTENSION_OP + 1;

/// The seat's Jorts key in the signer, with the chain it reads the requests from itself.
pub struct JortsExtension {
    key: JortsSeat,
    chain: Arc<dyn ChainView>,
}

impl JortsExtension {
    #[must_use]
    pub fn new(key: JortsSeat, chain: Arc<dyn ChainView>) -> Self {
        Self { key, chain }
    }

    /// The key.
    #[must_use]
    pub fn key(&self) -> &JortsSeat {
        &self.key
    }

    /// A signature on `req` = an [`Endorsement`]'s bytes, the submitter's key and the statement
    /// message it endorses, if `signer`'s policy admits the statement ([`Signer::admit_statement`]),
    /// the endorsement names that statement's digest and this view's program, and this view shows
    /// the request open to the session ([`crate::chain::check_registered`]), the seat holding this
    /// key, and the statement's context the session's.
    pub fn decide(&self, signer: &Signer, req: &[u8]) -> Result<Vec<u8>> {
        let e = req.get(..ENDORSEMENT_BYTES).and_then(Endorsement::from_bytes).ok_or(MpcError::Malformed("endorsement"))?;
        let submitter: [u8; 32] =
            req.get(ENDORSEMENT_BYTES..ENDORSEMENT_BYTES + 32).and_then(|s| s.try_into().ok()).ok_or(MpcError::Malformed("endorsement"))?;
        let message = &req[ENDORSEMENT_BYTES + 32..];
        // The statement's time is checked by the program at `Commit` against the chain's clock
        // (`STATEMENT_SKEW`).
        signer.admit_statement(message)?;
        let st = crate::release_key::endorsed_statement(message, &e)?;
        let cluster = self.chain.cluster();
        if cluster.program_id != e.program_id {
            return Err(MpcError::Refused("the endorsement names another program"));
        }
        let reg = crate::chain::check_registered(&*self.chain, &e.request, &e.seat, &submitter).map_err(|n| MpcError::Refused(n.refusal()))?;
        if (reg.instance, reg.attempt) != (e.instance, e.attempt) {
            return Err(MpcError::Refused("the endorsement names another instance or attempt of the request"));
        }
        if !crate::chain::lands_before(self.chain.slot()?, 0, e.commit_by) || e.commit_by > reg.deadline_slot {
            return Err(MpcError::Refused("the endorsement's commit-by slot leaves no slot for a commitment, or is past the deadline"));
        }
        let seat = crate::chain::seat_account_at(&*self.chain, &e.seat)?;
        let pk = pqtlsn_sol_wire::account::seat::PK_SEED;
        if seat[pk..pk + jorts::PK_LEN] != self.key.public_key() || pqtlsn_sol_wire::account::seat::height_of(&seat) != Some(self.key.height()) {
            return Err(MpcError::Refused("the endorsement names a seat that does not hold this key"));
        }
        if crate::chain::seat_expiry(&*self.chain, &e.seat)? < pqtlsn_sol_wire::account::request::release_end(e.commit_by) {
            return Err(MpcError::Refused("this key expires before the release window of the endorsement's commit-by slot ends"));
        }
        if st.core().context != crate::chain::session_context(&cluster, &e.request, &submitter, &e.seat) {
            return Err(MpcError::Refused("the statement's context is not the session's the endorsement names"));
        }
        self.key.endorse(&e)
    }
}

impl SignerExtension for JortsExtension {
    fn handle(&self, signer: &Signer, op: u8, body: &[u8]) -> Result<Vec<u8>> {
        match op {
            OP_PUBLIC_KEY if body.is_empty() => Ok([&self.key.public_key()[..], &[self.key.height() as u8]].concat()),
            OP_ENDORSE => self.decide(signer, body),
            _ => Err(MpcError::Malformed("Jorts key request")),
        }
    }
}

/// The Jorts key in the seat's signer process, as the serving process holds it.
pub struct RemoteReleaseKey {
    signer: Arc<RemoteSigner>,
    public_key: [u8; jorts::PK_LEN],
    height: usize,
}

impl RemoteReleaseKey {
    /// The Jorts key of the signer `signer` is connected to; `None` if it holds none.
    pub fn of(signer: Arc<RemoteSigner>) -> Result<Option<Self>> {
        match signer.extension(OP_PUBLIC_KEY, &[]) {
            Ok(pk) => {
                let bad = || MpcError::Malformed("signer Jorts key");
                let (public_key, height) = pk.split_at_checked(jorts::PK_LEN).ok_or_else(bad)?;
                let height = match height {
                    [h] if jorts::valid_height(usize::from(*h)) => usize::from(*h),
                    _ => return Err(bad()),
                };
                Ok(Some(Self { signer, public_key: public_key.try_into().map_err(|_| bad())?, height }))
            }
            // The signer refused: it holds no Jorts key (any other refusal is its reason too).
            Err(MpcError::Signer(_)) => Ok(None),
            Err(e) => Err(e),
        }
    }
}

impl ReleaseKey for RemoteReleaseKey {
    fn public_key(&self) -> [u8; jorts::PK_LEN] {
        self.public_key
    }

    fn height(&self) -> usize {
        self.height
    }

    fn endorse(&self, statement: &[u8], submitter: &[u8; 32], e: &Endorsement) -> Result<Vec<u8>> {
        let sig = self.signer.extension(OP_ENDORSE, &[&e.to_bytes()[..], submitter, statement].concat())?;
        // A signer that returns anything but a valid signature is not trusted further.
        let digest = e.digest(&pqtlsn_crypto::keccak::Keccak256);
        let ok = jorts::verify(&pqtlsn_crypto::keccak::Keccak256, &self.public_key, self.height, &digest, &sig).is_some();
        if !ok {
            return Err(MpcError::Malformed("endorsement signature from the signer"));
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
    use pqtlsn_sol_wire::account::request;
    use pqtlsn_wire::statement::{Release, MLDSA_CONTEXT as STATEMENT_CONTEXT};
    use std::os::unix::fs::PermissionsExt;
    use std::path::PathBuf;

    const SEAT: [u8; 32] = [0x5e; 32];
    const SUBMITTER: [u8; 32] = [2; 32];

    fn unix_now() -> u64 {
        std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_secs())
    }

    /// The test chain's cluster: program [0x50; 32].
    fn cluster() -> crate::chain::Cluster {
        crate::chain::Cluster { program_id: [0x50; 32], ..crate::chain::Cluster::default() }
    }

    /// The context of request account [0; 32] of the test chain, submitted by [`SUBMITTER`] to
    /// [`SEAT`].
    fn context() -> [u8; 32] {
        crate::chain::session_context(&cluster(), &[0; 32], &SUBMITTER, &SEAT)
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
            cats_commitment: [9; 32],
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

    /// The chain the signer reads itself: the seat [`SEAT`] holding `pk`, and the open request
    /// account [0; 32] of program [0x50; 32] listing it, deadline slot 1,000, now slot 10.
    fn chain(pk: [u8; jorts::PK_LEN]) -> Arc<FakeChain> {
        let chain = Arc::new(FakeChain { cluster: cluster(), ..FakeChain::default() });
        *chain.slot.lock().unwrap() = 10;
        chain.add_seat(SEAT, [0xa0; 32], pk, 10, b"link");
        chain.register([0; 32], [0x0e; 32], 1_000, [0; 32]);
        chain
    }

    fn end(statement_digest: [u8; 32]) -> Endorsement {
        Endorsement {
            program_id: [0x50; 32],
            request: [0; 32],
            instance: 10,
            attempt: 0,
            seat: SEAT,
            statement_digest,
            resp_commit: [0x44; 32],
            lock: [0x33; 32],
            commit_by: 10 + crate::chain::commit_window(22),
        }
    }

    fn key() -> JortsKey {
        JortsKey::generate([8; 32], [9; jorts::N], 10)
    }

    /// The seat's Jorts key in the signer: its public key and signatures reach the serving process
    /// over the socket and verify; the signer endorses only a statement its policy admits for a
    /// request its own view shows open to the session (A5, sol-review F8f), and a refusal spends no
    /// leaf; one lock per request and statement; a signer without the key shows none.
    #[test]
    fn the_signer_endorses_under_its_policy_what_its_own_view_shows_open() {
        let d = dir("jorts");
        let sock = d.join("signer.sock");
        let jj = d.join("jorts-journal");
        let policy = SignerPolicy { servers: Some(vec!["a.test".into()]), ..SignerPolicy::default() };
        let seat = JortsSeat::new(key(), Some(&jj)).unwrap();
        let chain = chain(seat.public_key());
        let ext = Arc::new(JortsExtension::new(seat, chain.clone()));
        let signer = Arc::new(Signer::new(mldsa::SigningKey::from_seed(&[3; 32]), policy, None).unwrap().with_extension(ext.clone()));
        let me = my_uid();
        let listener = bind_socket(&sock, &[me]).unwrap();
        let s2 = signer.clone();
        std::thread::spawn(move || serve_signer(&listener, &s2, &[me], 8));
        let remote = Arc::new(RemoteSigner::connect(&sock, me).unwrap());
        let key = RemoteReleaseKey::of(remote).unwrap().expect("the signer holds a Jorts key");
        let pk = key.public_key();
        assert_eq!(pk, ext.key().public_key());
        assert_eq!(ReleaseKey::height(&key), 10, "the height crosses the socket");
        let now = unix_now();
        let m1 = message(1, &statement("a.test", now, 6));
        let e = end(pqtlsn_mpc::quorum::statement_digest(&m1).unwrap());
        let left = ext.key().remaining();
        assert!(key.endorse(&m1, &SUBMITTER, &Endorsement { program_id: [0x51; 32], ..e }).is_err(), "another program");
        assert!(key.endorse(&m1, &[3; 32], &e).is_err(), "another submitter than the context's");
        assert!(key.endorse(&message(2, &statement("b.test", now, 6)), &SUBMITTER, &e).is_err(), "server outside the policy");
        assert!(key.endorse(b"not a statement", &SUBMITTER, &e).is_err());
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
        assert!(key.endorse(&m, &SUBMITTER, &end(pqtlsn_mpc::quorum::statement_digest(&m).unwrap())).is_err(), "a relayed statement");
        let m5 = message(5, &statement("a.test", now, 9));
        assert!(
            key.endorse(&m1, &SUBMITTER, &end(pqtlsn_mpc::quorum::statement_digest(&m5).unwrap())).is_err(),
            "an endorsement naming another statement than its message"
        );
        // What the signer's own view shows of the request: a seat it does not list, a listed
        // prover other than the submitter, the submitter listed after a first prover whose window
        // runs, a self-mode request of another requester, another
        // seat's key, a request past its deadline or already committed.
        let set = |f: &dyn Fn(&FakeChain)| {
            let honest = chain.accounts.lock().unwrap().clone();
            f(&chain);
            let r = key.endorse(&m1, &SUBMITTER, &e);
            *chain.accounts.lock().unwrap() = honest;
            r
        };
        assert!(set(&|c| c.set_seats([0; 32], &[[0x77; 32]])).is_err(), "seat not listed");
        assert!(set(&|c| c.set_provers([0; 32], &[[3; 32]])).is_err(), "another listed prover");
        assert!(set(&|c| c.set_provers([0; 32], &[[3; 32], SUBMITTER])).is_err(), "listed after the first, inside its window");
        assert!(set(&|c| c.set_self_mode([0; 32])).is_err(), "self mode, the submitter is not the requester");
        assert!(set(&|c| c.add_seat(SEAT, [0xa0; 32], [7; 40], 10, b"link")).is_err(), "the seat holds another key");
        assert!(set(&|c| c.add_seat(SEAT, [0xa0; 32], pk, 11, b"link")).is_err(), "the seat records another height");
        assert!(set(&|c| c.set_state([0; 32], request::COMMITTED)).is_err(), "committed already");
        assert!(set(&|c| c.accounts.lock().unwrap().get_mut(&[0; 32]).unwrap()[request::STRUCK] = 1).is_err(), "the seat is struck");
        *chain.slot.lock().unwrap() = 1_000;
        assert!(key.endorse(&m1, &SUBMITTER, &e).is_err(), "past the deadline");
        *chain.slot.lock().unwrap() = 10;
        // What the endorsement names against the signer's view: another instance of the request, a
        // commit-by slot past the deadline or already behind the cluster, a key that expires
        // inside the release window.
        assert!(key.endorse(&m1, &SUBMITTER, &Endorsement { instance: 9, ..e }).is_err(), "another instance");
        assert!(key.endorse(&m1, &SUBMITTER, &Endorsement { attempt: 1, ..e }).is_err(), "another attempt");
        assert!(key.endorse(&m1, &SUBMITTER, &Endorsement { commit_by: 1_001, ..e }).is_err(), "commit-by past the deadline");
        assert!(key.endorse(&m1, &SUBMITTER, &Endorsement { commit_by: 10 + pqtlsn_sol_wire::timing::FINALITY_SLOTS, ..e }).is_err(), "no slot left");
        let expiry = pqtlsn_sol_wire::account::seat::EXPIRY;
        let short = request::release_end(e.commit_by) - 1;
        assert!(
            set(&|c| c.accounts.lock().unwrap().get_mut(&SEAT).unwrap()[expiry..expiry + 8].copy_from_slice(&short.to_le_bytes())).is_err(),
            "the key expires inside the release window"
        );
        assert_eq!(ext.key().remaining(), left, "a refused endorsement spends no leaf");
        let sig = key.endorse(&m1, &SUBMITTER, &e).unwrap();
        let digest = e.digest(&pqtlsn_crypto::keccak::Keccak256);
        assert_eq!(jorts::verify(&pqtlsn_crypto::keccak::Keccak256, &pk, 10, &digest, &sig), Some(0));
        // The same endorsement again (a retry): the journaled signature; another lock: refused.
        assert_eq!(key.endorse(&m1, &SUBMITTER, &e).unwrap(), sig);
        assert!(key.endorse(&m1, &SUBMITTER, &Endorsement { lock: [0x34; 32], ..e }).is_err(), "a second lock for one request and statement");
        // The key's statement is the signer's statement for the session: another one for
        // session 1 is signed by neither key.
        let m1b = message(1, &statement("a.test", now, 9));
        assert!(signer.decide(&m1b, STATEMENT_CONTEXT).is_err());
        // A signer without the key: the serving process sees none.
        let sock2 = d.join("plain.sock");
        let plain = Arc::new(Signer::new(mldsa::SigningKey::from_seed(&[3; 32]), SignerPolicy::default(), None).unwrap());
        let listener = bind_socket(&sock2, &[me]).unwrap();
        std::thread::spawn(move || serve_signer(&listener, &plain, &[me], 8));
        assert!(RemoteReleaseKey::of(Arc::new(RemoteSigner::connect(&sock2, me).unwrap())).unwrap().is_none());
        let _ = std::fs::remove_dir_all(&d);
    }

    /// Spec stage 3: a statement whose context is not the session's the endorsement names
    /// (another submitter, request, seat, program or genesis hashed in) is not endorsed, and no
    /// leaf is spent.
    #[test]
    fn an_endorsement_is_refused_for_a_statement_under_another_context() {
        let signer = Signer::new(mldsa::SigningKey::from_seed(&[3; 32]), SignerPolicy::default(), None).unwrap();
        let cluster = cluster();
        let ctx = crate::chain::session_context;
        for (context, what) in [
            (ctx(&cluster, &[0; 32], &[3; 32], &SEAT), "another submitter"),
            (ctx(&cluster, &[1; 32], &SUBMITTER, &SEAT), "another request"),
            (ctx(&cluster, &[0; 32], &SUBMITTER, &[0x77; 32]), "another seat"),
            (ctx(&crate::chain::Cluster { program_id: [0x51; 32], ..cluster }, &[0; 32], &SUBMITTER, &SEAT), "another program"),
            (ctx(&crate::chain::Cluster { genesis: [0x47; 32], ..cluster }, &[0; 32], &SUBMITTER, &SEAT), "another genesis"),
        ] {
            let seat = JortsSeat::new(key(), None).unwrap();
            let chain = chain(seat.public_key());
            let ext = JortsExtension::new(seat, chain);
            let m = message(1, &Statement { context, ..statement("a.test", unix_now(), 6) });
            let e = end(pqtlsn_mpc::quorum::statement_digest(&m).unwrap());
            assert!(ext.decide(&signer, &[&e.to_bytes()[..], &SUBMITTER, &m].concat()).is_err(), "{what}");
            assert_eq!(ext.key().remaining(), 1024, "{what}: no leaf spent");
        }
    }
}
