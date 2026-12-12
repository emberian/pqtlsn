//! A relay anyone runs for anyone (`pqtlsn-sol relay`, and `--relay` beside `prover run` and
//! `seat run`): the notary's relay (`pqtlsn_transport::relay`, `pqtlsn_cli::relay_host`) with a
//! check that reads the chain in place of an operator's list. A prover is admitted by proving,
//! over the relay's fresh challenge, the Solana key that may commit an OPEN request of the program
//! ([`RequestVouched`]); the relay reads the request account from its own RPC endpoints (the RPC
//! provider is outside the threat model). Nobody is enrolled, and the relay's bounds
//! (`pqtlsn_transport::relay::Limits`) count per key and per request: one session per request at a
//! time, by default.
//!
//! The prover's proof ([`KIND_REQUEST`], 128 bytes): `request (32) || key (32) || ed25519
//! signature (64)` by `key` over `DOMAIN || challenge || session id || request`.

use pqtlsn_sol_seat::chain::ChainView;
use pqtlsn_sol_seat::soltx::Keypair;
use pqtlsn_sol_wire::account::request as rq;
use pqtlsn_transport::relay::{Admitted, ClaimCheck, Refusal, SessionId, Vouch};
use std::sync::Arc;

/// The proof kind of [`RequestVouched`].
pub const KIND_REQUEST: u8 = 0x10;
/// What the prover's key signs, before the challenge, the session id and the request.
const DOMAIN: &[u8] = b"pqtlsn-sol/relay/request/v1";
const PROOF_LEN: usize = 32 + 32 + 64;

fn message(challenge: &[u8; 32], session: &SessionId, request: &[u8; 32]) -> Vec<u8> {
    [DOMAIN, challenge, session, request].concat()
}

/// The proof that `key` may commit `request`, for a relay's `challenge` and `session`.
#[must_use]
pub fn proof(key: &Keypair, request: &[u8; 32], session: &SessionId, challenge: &[u8; 32]) -> Vec<u8> {
    [request.as_slice(), &key.address(), &key.sign(&message(challenge, session, request))].concat()
}

/// A prover's proof to a chain-vouched relay for `request`, as `pqtlsn_transport::relay::RelayDial`
/// carries it; other kinds it does not make.
#[must_use]
pub fn vouch(key: &Keypair, request: [u8; 32]) -> Vouch {
    let key = Keypair::from_seed(&key.seed());
    Vouch(Arc::new(move |kind, session, challenge| (kind == KIND_REQUEST).then(|| proof(&key, &request, session, challenge))))
}

/// Admits a prover whose key may commit an OPEN request of the program now, before its deadline
/// (`rq::may_commit`: the requester of a self request; for a pool request a prover it lists, a
/// later one once the first's window has passed, or anyone if it lists none), with at least `min_fees` of prover and seat fee escrowed, unless the relay's host
/// also serves the request ([`Conflicts`]); and holds it while the request is still so, or once
/// that key has committed it.
pub struct RequestVouched {
    pub view: Arc<dyn ChainView>,
    /// The least prover fee plus seat fee (DREGG base units) a request must escrow for this relay
    /// to carry its sessions.
    pub min_fees: u64,
    pub conflicts: Conflicts,
}

/// What the relay's host serves itself, whose requests it does not carry
/// (`docs/RUNNING_A_PROVER.md`, "The relay"): a relay beside a seat daemon that carried a tab
/// seat's session for a request also listing the daemon's seat could cut it and have the prover
/// come to its own seat next; one beside a pool prover could stall a rival for a request its own
/// prover could commit.
#[derive(Clone, Debug, Default)]
pub struct Conflicts {
    /// Seat accounts the host runs: a request listing any of them is refused.
    pub seats: Vec<[u8; 32]>,
    /// The host's prover key: a request it may commit, now or once a window passes, is refused to
    /// any other key.
    pub prover: Option<[u8; 32]>,
}

fn u64_at(d: &[u8], at: usize) -> u64 {
    u64::from_le_bytes(d[at..at + 8].try_into().expect("8 bytes"))
}

impl ClaimCheck for RequestVouched {
    fn kind(&self) -> u8 {
        KIND_REQUEST
    }

    fn admit(&self, session: &SessionId, challenge: &[u8; 32], proof: &[u8]) -> Result<Admitted, Refusal> {
        if proof.len() != PROOF_LEN {
            return Err(Refusal::NotTheProver);
        }
        let request: [u8; 32] = proof[..32].try_into().expect("32 bytes");
        let key: [u8; 32] = proof[32..64].try_into().expect("32 bytes");
        let sig: [u8; 64] = proof[64..].try_into().expect("64 bytes");
        let ok = ed25519_dalek::VerifyingKey::from_bytes(&key)
            .is_ok_and(|k| k.verify_strict(&message(challenge, session, &request), &ed25519_dalek::Signature::from_bytes(&sig)).is_ok());
        if !ok {
            return Err(Refusal::NotTheProver);
        }
        // The program's account, or nothing (`ChainView::account` checks the owner).
        let d = self.view.account(&request).map_err(|_| Refusal::Unavailable)?.ok_or(Refusal::Closed)?;
        let slot = self.view.slot().map_err(|_| Refusal::Unavailable)?;
        if !rq::is_request(&d) || d[rq::STATE] != rq::OPEN || slot >= u64_at(&d, rq::DEADLINE_SLOT) {
            return Err(Refusal::Closed);
        }
        if !rq::may_commit(&d, &key, slot) {
            return Err(Refusal::NotTheProver);
        }
        let lists_ours = self.conflicts.seats.iter().any(|s| rq::lists(&d, s));
        let competes = self.conflicts.prover.is_some_and(|p| p != key && rq::commit_from(&d, &p).is_some());
        if lists_ours || competes {
            return Err(Refusal::Conflict);
        }
        if u64_at(&d, rq::PROVER_FEE).saturating_add(u64_at(&d, rq::SEAT_FEE)) < self.min_fees {
            return Err(Refusal::Closed);
        }
        Ok(Admitted { key, voucher: Some(request) })
    }

    fn holds(&self, who: &Admitted) -> bool {
        let Some(request) = who.voucher else { return false };
        let (d, slot) = match (self.view.account(&request), self.view.slot()) {
            (Ok(Some(d)), Ok(slot)) => (d, slot),
            (Ok(None), _) => return false,
            // No answer now: asked again at the next recheck.
            _ => return true,
        };
        if !rq::is_request(&d) {
            return false;
        }
        if d[rq::SUBMITTER..rq::SUBMITTER + 32] != [0; 32] {
            // Committed: by this key, the session runs on to its release and signature.
            return d[rq::SUBMITTER..rq::SUBMITTER + 32] == who.key;
        }
        d[rq::STATE] == rq::OPEN && slot < u64_at(&d, rq::DEADLINE_SLOT)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use pqtlsn_sol_seat::chain::Cluster;
    use std::sync::Mutex;

    /// One request account at one address, and the finalized slot.
    struct View {
        at: [u8; 32],
        data: Mutex<Option<Vec<u8>>>,
        slot: u64,
    }

    impl ChainView for View {
        fn cluster(&self) -> Cluster {
            Cluster { program_id: [0; 32], genesis: [0; 32] }
        }
        fn account(&self, a: &[u8; 32]) -> pqtlsn_mpc::error::Result<Option<Vec<u8>>> {
            Ok(if *a == self.at { self.data.lock().unwrap().clone() } else { None })
        }
        fn owner(&self, _: &[u8; 32]) -> pqtlsn_mpc::error::Result<Option<[u8; 32]>> {
            Ok(None)
        }
        fn slot(&self) -> pqtlsn_mpc::error::Result<u64> {
            Ok(self.slot)
        }
    }

    /// A request account head: `mode`, `requester`, the listed `provers`, fees, opened at slot 0,
    /// deadline slot 1000.
    fn request(mode: u8, requester: [u8; 32], provers: &[[u8; 32]], fees: u64) -> Vec<u8> {
        let mut d = vec![0u8; rq::HEAD_LEN];
        d[..8].copy_from_slice(&rq::MAGIC);
        d[rq::STATE] = rq::OPEN;
        d[rq::MODE] = mode;
        d[rq::REQUESTER..rq::REQUESTER + 32].copy_from_slice(&requester);
        d[rq::N_PROVERS] = provers.len() as u8;
        for (i, p) in provers.iter().enumerate() {
            d[rq::PROVERS + 32 * i..rq::PROVERS + 32 * (i + 1)].copy_from_slice(p);
        }
        d[rq::PROVER_FEE..rq::PROVER_FEE + 8].copy_from_slice(&fees.to_le_bytes());
        d[rq::DEADLINE_SLOT..rq::DEADLINE_SLOT + 8].copy_from_slice(&1000u64.to_le_bytes());
        d
    }

    fn check(data: Vec<u8>, slot: u64, min_fees: u64) -> (RequestVouched, Arc<View>) {
        let v = Arc::new(View { at: [7; 32], data: Mutex::new(Some(data)), slot });
        (RequestVouched { view: v.clone(), min_fees, conflicts: Conflicts::default() }, v)
    }

    /// A relay beside a seat daemon refuses a request that lists the daemon's seat (GAPS 1.4: it
    /// could cut the tab's link and win the session for its own seat); one beside a pool prover
    /// refuses a request its own prover could commit, to any other key, and carries the rest.
    #[test]
    fn a_relay_does_not_carry_what_its_host_serves() {
        let me = Keypair::from_seed(&[1; 32]);
        let (s, ch) = ([3u8; 32], [4u8; 32]);
        let mut d = request(rq::MODE_POOL, [9; 32], &[], 0);
        d[rq::N_SEATS] = 2;
        d[rq::SEATS..rq::SEATS + 32].copy_from_slice(&[0x7a; 32]);
        d[rq::SEATS + 32..rq::SEATS + 64].copy_from_slice(&[0x5d; 32]);
        let (mut c, _) = check(d.clone(), 10, 0);
        c.conflicts.seats = vec![[0x5d; 32]];
        assert_eq!(c.admit(&s, &ch, &proof(&me, &[7; 32], &s, &ch)), Err(Refusal::Conflict), "lists the daemon's seat");
        c.conflicts.seats = vec![[0x11; 32]];
        assert!(c.admit(&s, &ch, &proof(&me, &[7; 32], &s, &ch)).is_ok(), "lists only other seats");
        let (mut c, _) = check(d.clone(), 10, 0);
        c.conflicts.prover = Some([2; 32]);
        assert_eq!(c.admit(&s, &ch, &proof(&me, &[7; 32], &s, &ch)), Err(Refusal::Conflict), "an open pool request the host could commit");
        let host = Keypair::from_seed(&[2; 32]);
        c.conflicts.prover = Some(host.address());
        assert!(c.admit(&s, &ch, &proof(&host, &[7; 32], &s, &ch)).is_ok(), "the host's own prover");
        let (mut c, _) = check(request(rq::MODE_SELF, me.address(), &[], 0), 10, 0);
        c.conflicts.prover = Some(host.address());
        assert!(c.admit(&s, &ch, &proof(&me, &[7; 32], &s, &ch)).is_ok(), "a stranger's self request: no conflict");
    }

    /// The key that may commit an open, funded request is admitted for it, by a proof over this
    /// challenge and session; a key that may not, a forged or replayed proof, a request past its
    /// deadline, too poorly funded, or absent, is refused.
    #[test]
    fn the_key_that_may_commit_an_open_funded_request_is_admitted() {
        let (me, other) = (Keypair::from_seed(&[1; 32]), Keypair::from_seed(&[2; 32]));
        let (s, ch) = ([3u8; 32], [4u8; 32]);
        let (c, _) = check(request(rq::MODE_SELF, me.address(), &[], 50), 10, 0);
        assert_eq!(c.admit(&s, &ch, &proof(&me, &[7; 32], &s, &ch)), Ok(Admitted { key: me.address(), voucher: Some([7; 32]) }));
        assert_eq!(c.admit(&s, &ch, &proof(&other, &[7; 32], &s, &ch)), Err(Refusal::NotTheProver), "not the requester of a self request");
        assert_eq!(c.admit(&s, &[5; 32], &proof(&me, &[7; 32], &s, &ch)), Err(Refusal::NotTheProver), "another challenge");
        assert_eq!(c.admit(&[6; 32], &ch, &proof(&me, &[7; 32], &s, &ch)), Err(Refusal::NotTheProver), "another session");
        assert_eq!(c.admit(&s, &ch, &proof(&me, &[8; 32], &s, &ch)), Err(Refusal::Closed), "no such request");
        // A pool request listing nobody: any key; listing one: that key only; listing a second:
        // that one from the first's window's end on.
        let (c, _) = check(request(rq::MODE_POOL, me.address(), &[], 50), 10, 0);
        assert!(c.admit(&s, &ch, &proof(&other, &[7; 32], &s, &ch)).is_ok());
        let (c, _) = check(request(rq::MODE_POOL, me.address(), &[me.address()], 50), 10, 0);
        assert_eq!(c.admit(&s, &ch, &proof(&other, &[7; 32], &s, &ch)), Err(Refusal::NotTheProver));
        let (c, _) = check(request(rq::MODE_POOL, me.address(), &[me.address(), other.address()], 50), rq::PROVER_WINDOW_SLOTS - 1, 0);
        assert_eq!(c.admit(&s, &ch, &proof(&other, &[7; 32], &s, &ch)), Err(Refusal::NotTheProver), "inside the first's window");
        let (c, _) = check(request(rq::MODE_POOL, me.address(), &[me.address(), other.address()], 50), rq::PROVER_WINDOW_SLOTS, 0);
        assert!(c.admit(&s, &ch, &proof(&other, &[7; 32], &s, &ch)).is_ok(), "from its end");
        // Past its deadline; under the relay's least fees.
        let (c, _) = check(request(rq::MODE_SELF, me.address(), &[], 50), 1000, 0);
        assert_eq!(c.admit(&s, &ch, &proof(&me, &[7; 32], &s, &ch)), Err(Refusal::Closed));
        let (c, _) = check(request(rq::MODE_SELF, me.address(), &[], 50), 10, 51);
        assert_eq!(c.admit(&s, &ch, &proof(&me, &[7; 32], &s, &ch)), Err(Refusal::Closed));
    }

    /// A session holds while its request is open, and once committed only if this key committed
    /// it; it ends when another key commits it or the account closes.
    #[test]
    fn a_session_holds_while_its_request_is_open_or_committed_by_its_key() {
        let me = Keypair::from_seed(&[1; 32]);
        let (c, v) = check(request(rq::MODE_POOL, [9; 32], &[], 0), 10, 0);
        let who = Admitted { key: me.address(), voucher: Some([7; 32]) };
        assert!(c.holds(&who));
        let set = |f: &dyn Fn(&mut Vec<u8>)| f(v.data.lock().unwrap().as_mut().unwrap());
        set(&|d| {
            d[rq::STATE] = rq::COMMITTED;
            d[rq::SUBMITTER..rq::SUBMITTER + 32].copy_from_slice(&me.address());
        });
        assert!(c.holds(&who), "committed by this key");
        set(&|d| d[rq::SUBMITTER..rq::SUBMITTER + 32].copy_from_slice(&[2; 32]));
        assert!(!c.holds(&who), "committed by another prover");
        *v.data.lock().unwrap() = None;
        assert!(!c.holds(&who), "closed");
    }
}
