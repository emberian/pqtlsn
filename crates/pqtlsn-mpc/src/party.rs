//! One party of the MPC: its transport endpoint, randomness, preprocessing state, and the small
//! sub-protocols every layer uses (commit-and-reveal, joint coins).

use crate::abit::Pre;
use crate::error::{cheat, Check, MpcError, Result};
use crate::garble::Wires;
use crate::net::{local_mesh, Net, Stats};
use pqtlsn_crypto::ct::ct_eq;
use pqtlsn_crypto::keccak::sha3_256_parts;
use pqtlsn_crypto::rng::Prg;
use std::sync::Arc;

/// A deliberate deviation, for tests that show honest parties abort before any output opens.
/// Injected only with `Party::inject_fault`, which exists under `cfg(test)` or the
/// `fault-injection` feature; otherwise every party's fault is `None`.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub enum Fault {
    #[default]
    None,
    /// Send an IKNP (bootstrap) OT-extension matrix with one row inconsistent across all columns.
    CotMatrix,
    /// (Ferret sender) corrupt both level messages of one GGM tree level.
    SilentOtTree,
    /// (More than two parties) fix a different bit towards one peer than towards the others.
    AbitFix,
    /// Announce a wrong share of a triple's product.
    TripleShare,
    /// (Two parties) corrupt the leaky-AND block `G` of the first triple: a selective-failure
    /// guess of the peer's `x`.
    LeakyAndG,
    /// Flip a share bit when opening an authenticated value.
    OpenShare,
    /// Corrupt every row of one garbled AND gate.
    GarbledRow,
    /// Flip a mask-share bit when revealing an output mask.
    OutputMask,
    /// Send a wrong wire label for an input wire.
    InputLabel,
    /// Flip a bit of the opened triple-check value.
    TripleCheckValue,
    /// (Evaluator) announce a wrong masked output value to a garbler.
    MaskedOutput,
    /// (Seat) refuse to sign the notarization statement.
    RefuseToSign,
    /// (Seat) release a share that differs from the committed one.
    WrongShareRelease,
    /// (Seat) commit to, and later release, a wrong share.
    WrongShareCommitted,
    /// (Prover) present a quorum certificate with fewer than `t` signatures.
    ShortCertificate,
    /// (Prover) relay different bytes to the last seat than to the others.
    RelayTamper,
    /// (Seat) go away at the start of the handshake: drop every link, as a crashed host does.
    Stop,
    /// (Prover) show the last seat the response with its last byte flipped, with the digest of
    /// that copy, and propose the statement over it.
    ForgeResponse,
    /// (Seat, colluding with a [`Fault::ForgeResponse`] prover) send the last seat the digest of
    /// the forged response, and sign whatever statement the prover proposes.
    Collude,
    /// (Prover) skip its own checks of the hellos, so only the seats' checks stand.
    SkipChecks,
    /// (Split-hybrid key exchange) publish an invalid public half: the prover an encapsulation key
    /// that fails the FIPS 203 check, the notary a small-order X25519 point.
    BadPublicHalf,
    /// (Split-hybrid key exchange) input a half of the shared secret other than the one computed:
    /// the prover a wrong `K`, the notary a wrong `ss`.
    WrongKeyHalf,
    /// (Seat 1, key-update split) hand the prover a tail record with one bit flipped.
    TailTamper,
    /// (Seat 1, key-update split) seal another tail of the same length under `CATS_1`, hand the
    /// prover that, and report the digest of what it handed over.
    SubstituteTail,
    /// (Seat, key-update split) hand the prover a wrong `CATS_1` after the response commitment.
    WrongClientUpdate,
    /// (The seat holding the server connection, key-update split in a quorum) send the server a
    /// tail of its own under `CATS_1` in place of the agreed one, through its relay
    /// ([`crate::relay`]), and sign the agreed one.
    ForgeTail,
}

pub struct Party {
    pub net: Net,
    pub prg: Prg,
    /// Session identifier all parties agree on; bound into every commitment and OT.
    pub sid: [u8; 32],
    pub pre: Pre,
    /// The session's persistent secret wires.
    pub wires: Wires,
    /// Largest number of AND triples produced per preprocessing batch.
    pub triple_batch: usize,
    /// Statistical security parameter of triple bucketing ([`crate::triple::bucket_size`]); every
    /// party must use the same value (a mismatch desynchronises the bucketing and aborts).
    pub rho: u32,
    pub(crate) fault: Fault,
}

/// `SHA3-256(tag || sid || party || len || data || salt)`.
#[must_use]
pub fn commitment(tag: &[u8], sid: &[u8; 32], party: usize, data: &[u8], salt: &[u8; 32]) -> [u8; 32] {
    sha3_256_parts(&[b"pqtlsn/commit/", tag, sid, &[party as u8], &(data.len() as u64).to_le_bytes(), data, salt])
}

/// A commitment this party has broadcast and not yet opened.
pub struct Committed {
    tag: &'static [u8],
    data: Vec<u8>,
    salt: [u8; 32],
}

impl Party {
    #[must_use]
    pub fn me(&self) -> usize {
        self.net.id()
    }

    #[must_use]
    pub fn n(&self) -> usize {
        self.net.parties()
    }

    /// Broadcast a commitment to `data`.
    pub fn commit(&mut self, tag: &'static [u8], data: Vec<u8>) -> Result<Committed> {
        let salt = self.prg.seed();
        let c = commitment(tag, &self.sid, self.me(), &data, &salt);
        self.net.broadcast(&c)?;
        Ok(Committed { tag, data, salt })
    }

    /// Receive everyone's commitment, open ours, verify theirs. Returns every party's data
    /// (ours included), indexed by party.
    pub fn reveal(&mut self, c: Committed) -> Result<Vec<Vec<u8>>> {
        let coms = self.net.recv_broadcasts()?;
        self.reveal_after(c, coms)
    }

    /// [`Self::reveal`] for a caller that already received the commitments (because other
    /// messages of the same flight had to be read in between).
    pub fn reveal_after(&mut self, c: Committed, coms: Vec<Vec<u8>>) -> Result<Vec<Vec<u8>>> {
        let mut opening = c.data.clone();
        opening.extend_from_slice(&c.salt);
        self.net.broadcast(&opening)?;
        let mut openings = self.net.recv_broadcasts()?;
        for p in self.net.peers().collect::<Vec<_>>() {
            let o = &mut openings[p];
            if o.len() < 32 || coms[p].len() != 32 {
                return Err(MpcError::Malformed("opening"));
            }
            let salt: [u8; 32] = o[o.len() - 32..].try_into().unwrap();
            o.truncate(o.len() - 32);
            if !ct_eq(&commitment(c.tag, &self.sid, p, o, &salt), &coms[p]) {
                return cheat(Check::Commitment, p);
            }
        }
        openings[self.me()] = c.data;
        Ok(openings)
    }

    /// First half of a joint coin: commit to a contribution.
    pub fn coin_commit(&mut self) -> Result<Committed> {
        let seed = self.prg.seed();
        self.commit(b"coin", seed.to_vec())
    }

    /// Second half: open, and hash all contributions. Unpredictable to anyone until every party
    /// has committed, uniform if one party is honest.
    pub fn coin_open(&mut self, c: Committed) -> Result<[u8; 32]> {
        let seeds = self.reveal(c)?;
        if seeds.iter().any(|s| s.len() != 32) {
            return Err(MpcError::Malformed("coin"));
        }
        let parts: Vec<&[u8]> = core::iter::once(&b"pqtlsn/coin"[..]).chain(seeds.iter().map(Vec::as_slice)).collect();
        Ok(sha3_256_parts(&parts))
    }

    /// A joint coin in two rounds.
    pub fn coin(&mut self) -> Result<[u8; 32]> {
        let c = self.coin_commit()?;
        self.coin_open(c)
    }
}

/// `n` parties on an in-process mesh of which only `computing` (party indices, ascending) run the
/// computation: their nets are restricted to that view ([`Net::restrict`]), the others keep the
/// whole mesh and never compute. All `n` compute when `computing` names them all.
#[must_use]
pub fn local_parties_viewed(n: usize, computing: &[usize]) -> (Vec<Party>, Arc<Stats>) {
    let (nets, stats) = local_mesh(n);
    let sid = Prg::from_os().seed();
    let parties = nets
        .into_iter()
        .enumerate()
        .map(|(p, mut net)| {
            if computing.len() < n && computing.contains(&p) {
                net.restrict(computing);
            }
            Party::new(net, sid)
        })
        .collect();
    (parties, stats)
}

/// `n` parties on an in-process mesh with fresh randomness and a common session identifier.
#[must_use]
pub fn local_parties(n: usize) -> (Vec<Party>, Arc<Stats>) {
    let (nets, stats) = local_mesh(n);
    let sid = Prg::from_os().seed();
    let parties = nets.into_iter().map(|net| Party::new(net, sid)).collect();
    (parties, stats)
}

impl Party {
    /// Make this party deviate as `fault` says. For tests.
    #[cfg(any(test, feature = "fault-injection"))]
    pub fn inject_fault(&mut self, fault: Fault) {
        self.fault = fault;
    }

    /// A party on `net` (in process or TCP) with fresh randomness and the agreed session id.
    #[must_use]
    pub fn new(net: Net, sid: [u8; 32]) -> Self {
        let (me, n) = (net.id(), net.parties());
        let mut prg = Prg::from_os();
        let mut pre = Pre::new(n, me, &mut prg);
        if n == 2 && me == 0 {
            // Two-party authenticated garbling (KRRW18): the evaluator's key has lsb 0, the
            // garbler's lsb 1. An engine that swaps roles resets it before `setup_ot`.
            pre.set_delta_lsb(false);
        }
        Party { net, prg, sid, pre, wires: Wires::new(n, me), triple_batch: 1 << 16, rho: crate::triple::RHO, fault: Fault::None }
    }
}

/// Anything that contains a [`Party`] and can be driven on its own thread.
pub trait AsParty: Send {
    fn party(&mut self) -> &mut Party;

    /// Whether this party's failure leaves the others running ([`run_all`] does not abort the
    /// session for it): a party nobody waits on.
    fn quiet_on_error(&self) -> bool {
        false
    }
}

impl AsParty for Party {
    fn party(&mut self) -> &mut Party {
        self
    }
}

/// Run `f` for every party on its own thread and collect the results in party order. A party
/// that fails (or panics) marks the session aborted so that the others return instead of waiting.
pub fn run_all<P: AsParty, T: Send>(parties: &mut [P], f: impl Fn(&mut P) -> Result<T> + Sync) -> Vec<Result<T>> {
    struct AbortOnPanic<'a, P: AsParty>(&'a mut P);
    impl<P: AsParty> Drop for AbortOnPanic<'_, P> {
        fn drop(&mut self) {
            if std::thread::panicking() {
                self.0.party().net.abort();
            }
        }
    }
    for p in parties.iter_mut() {
        p.party().net.sync_clock();
    }
    let f = &f;
    std::thread::scope(|s| {
        let handles: Vec<_> = parties
            .iter_mut()
            .map(|p| {
                s.spawn(move || {
                    let guard = AbortOnPanic(p);
                    let r = f(&mut *guard.0);
                    if r.is_err() && !guard.0.quiet_on_error() {
                        guard.0.party().net.abort();
                    }
                    r
                })
            })
            .collect();
        handles.into_iter().map(|h| h.join().unwrap_or(Err(MpcError::PeerAborted))).collect()
    })
}

/// All results, or the most informative error: a detected deviation wins over a refusal, which
/// wins over anything else; a mere abort comes last.
pub fn all_ok<T>(results: Vec<Result<T>>) -> Result<Vec<T>> {
    let rank = |e: &MpcError| match e {
        MpcError::Cheat { .. } => 0,
        MpcError::Refused(_) | MpcError::KeyShareConsumed => 1,
        MpcError::PeerAborted => 3,
        _ => 2,
    };
    let worst = results.iter().filter_map(|r| r.as_ref().err()).min_by_key(|e| rank(e)).cloned();
    match worst {
        Some(e) => Err(e),
        None => Ok(results.into_iter().map(|r| r.expect("checked")).collect()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn coins_agree_and_bad_openings_are_caught() {
        let (mut parties, _) = local_parties(3);
        let coins = all_ok(run_all(&mut parties, |p| p.coin())).unwrap();
        assert!(coins.iter().all(|c| *c == coins[0]));
        // Party 1 opens to something other than what it committed to.
        let results = run_all(&mut parties, |p| {
            let mut c = p.commit(b"x", vec![p.me() as u8])?;
            if p.me() == 1 {
                c.data = vec![9];
            }
            p.reveal(c)
        });
        assert_eq!(results[0], Err(MpcError::Cheat { check: Check::Commitment, peer: Some(1) }));
        assert_eq!(results[2], Err(MpcError::Cheat { check: Check::Commitment, peer: Some(1) }));
    }
}
