//! The notarization statement, ML-DSA-87 receipts, and the release rule for the server's
//! application traffic secret.
//!
//! After the handshake nobody can read the server's application data: `SATS_0` exists only as the
//! prover's one-time pad and a Shamir `(t, N)` sharing of the padded secret among the notary
//! seats, each of which has published a commitment to its share. The prover must first fix what
//! it is asking the notaries to attest, namely the group, the server certificate, the request
//! it sent and the response *ciphertext* it received, and collect at least `t` signatures on
//! that statement. Only a certificate of `t` signatures makes a seat release its share, once.
//! A prover that dislikes the response it has not yet read cannot ask again: the same session
//! will not sign a second statement, and a new session is a new handshake with new keys.
//!
//! Released shares are checked against their commitments. A seat that committed to a wrong share
//! in the first place is corrected by Gao's Reed-Solomon decoder as long as
//! `2 * wrong <= released - t`.

use crate::error::{Check, MpcError, Result};
use crate::party::{commitment, Fault};
use crate::session::{Engine, SessionParty};
use crate::shamir;
use pqtlsn_crypto::ct::ct_eq;
use pqtlsn_crypto::keccak::sha3_256_parts;
use pqtlsn_crypto::mldsa;
use pqtlsn_crypto::tls13::{CipherSuite, NamedGroup};
use zeroize::Zeroize;

/// ML-DSA context string of statement signatures.
pub const STATEMENT_CONTEXT: &[u8] = b"pqtlsn/statement/v2";

/// What the notary seats attest.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Statement {
    pub group: NamedGroup,
    pub suite: CipherSuite,
    /// [`cert_chain_digest`] of the chain each seat verified itself.
    pub server_cert_digest: [u8; 32],
    /// [`request_commitment`] of the request records the session produced.
    pub req_commit: [u8; 32],
    /// [`response_commitment`] of the response records each seat holds, fixed before anyone can
    /// decrypt them.
    pub resp_ciphertext_commit: [u8; 32],
}

impl Statement {
    /// Canonical encoding.
    #[must_use]
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut v = Vec::with_capacity(4 + 96);
        v.extend_from_slice(&self.group.id().to_be_bytes());
        v.extend_from_slice(&self.suite.id().to_be_bytes());
        v.extend_from_slice(&self.server_cert_digest);
        v.extend_from_slice(&self.req_commit);
        v.extend_from_slice(&self.resp_ciphertext_commit);
        v
    }

    pub fn from_bytes(b: &[u8]) -> Result<Self> {
        if b.len() != 100 {
            return Err(MpcError::Malformed("statement"));
        }
        let group = NamedGroup::from_id(u16::from_be_bytes([b[0], b[1]])).ok_or(MpcError::Malformed("statement group"))?;
        let suite = CipherSuite::from_id(u16::from_be_bytes([b[2], b[3]])).ok_or(MpcError::Malformed("statement suite"))?;
        Ok(Self {
            group,
            suite,
            server_cert_digest: b[4..36].try_into().unwrap(),
            req_commit: b[36..68].try_into().unwrap(),
            resp_ciphertext_commit: b[68..100].try_into().unwrap(),
        })
    }
}

/// The running commitment to the request records of a session: `c_0 = 0`,
/// `c_(i+1) = SHA3-256(c_i || len || record)`.
#[must_use]
pub fn extend_request_commitment(prev: &[u8; 32], record: &[u8]) -> [u8; 32] {
    sha3_256_parts(&[b"pqtlsn/request", prev, &(record.len() as u64).to_le_bytes(), record])
}

/// The digest a seat attests for a certificate chain: SHA3-256 over the length-prefixed DER
/// certificates in transmitted order.
#[must_use]
pub fn cert_chain_digest(chain: &[Vec<u8>]) -> [u8; 32] {
    let mut parts: Vec<Vec<u8>> = vec![b"pqtlsn/cert-chain".to_vec()];
    for c in chain {
        parts.push((c.len() as u64).to_le_bytes().to_vec());
        parts.push(c.clone());
    }
    let refs: Vec<&[u8]> = parts.iter().map(Vec::as_slice).collect();
    sha3_256_parts(&refs)
}

/// The commitment to the server's encrypted application records, each framed by a four-byte
/// big-endian length.
#[must_use]
pub fn response_commitment_framed(framed: &[u8]) -> [u8; 32] {
    sha3_256_parts(&[b"pqtlsn/response", &(framed.len() as u64).to_le_bytes(), framed])
}

/// [`response_commitment_framed`] of a list of records.
#[must_use]
pub fn response_commitment(records: &[Vec<u8>]) -> [u8; 32] {
    let mut framed = Vec::new();
    for r in records {
        framed.extend_from_slice(&(r.len() as u32).to_be_bytes());
        framed.extend_from_slice(r);
    }
    response_commitment_framed(&framed)
}

/// The commitment to a whole list of request records.
#[must_use]
pub fn request_commitment(records: &[Vec<u8>]) -> [u8; 32] {
    records.iter().fold([0u8; 32], |c, r| extend_request_commitment(&c, r))
}

/// Length of the signed message before the share commitments: session, quorum shape, engine.
pub const SIGNED_HEADER_LEN: usize = 37;

/// The byte string a seat signs: the session, the quorum shape, the engine, every seat's share
/// commitment, and the statement. The seat writes the engine from its own configuration: the two
/// engines do not give the same guarantee (see [`crate::session::Engine`]), and a verifier that
/// needs peek resistance reads it with [`signed_engine`] and refuses [`Engine::Asymmetric`].
#[must_use]
pub fn signed_message(sid: &[u8; 32], seats: usize, threshold: usize, engine: Engine, share_commitments: &[[u8; 32]], statement: &Statement) -> Vec<u8> {
    let mut v = Vec::with_capacity(SIGNED_HEADER_LEN + 32 * share_commitments.len() + 100);
    v.extend_from_slice(sid);
    v.extend_from_slice(&(seats as u16).to_be_bytes());
    v.extend_from_slice(&(threshold as u16).to_be_bytes());
    v.push(engine.id());
    for c in share_commitments {
        v.extend_from_slice(c);
    }
    v.extend_from_slice(&statement.to_bytes());
    v
}

/// The engine a signed message names.
pub fn signed_engine(message: &[u8]) -> Result<Engine> {
    let id = *message.get(SIGNED_HEADER_LEN - 1).ok_or(MpcError::Malformed("signed message"))?;
    Engine::from_id(id).ok_or(MpcError::Malformed("signed engine"))
}

/// One seat's signature on the statement.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Receipt {
    /// Seat index, `0..N`.
    pub seat: usize,
    /// ML-DSA-87 signature under [`STATEMENT_CONTEXT`].
    pub signature: Vec<u8>,
}

/// Number of distinct seats with a valid signature on `message`.
#[must_use]
pub fn count_valid_receipts(seat_keys: &[Vec<u8>], message: &[u8], receipts: &[Receipt]) -> usize {
    let mut seen = vec![false; seat_keys.len()];
    for r in receipts {
        if r.seat < seat_keys.len() && !seen[r.seat] && mldsa::verify(&seat_keys[r.seat], message, STATEMENT_CONTEXT, &r.signature) {
            seen[r.seat] = true;
        }
    }
    seen.iter().filter(|s| **s).count()
}

fn encode_receipts(receipts: &[Receipt]) -> Vec<u8> {
    let mut v = Vec::with_capacity(receipts.len() * (2 + mldsa::SIG_LEN));
    for r in receipts {
        v.extend_from_slice(&(r.seat as u16).to_be_bytes());
        v.extend_from_slice(&r.signature);
    }
    v
}

fn decode_receipts(b: &[u8]) -> Result<Vec<Receipt>> {
    let item = 2 + mldsa::SIG_LEN;
    if b.len() % item != 0 {
        return Err(MpcError::Malformed("quorum certificate"));
    }
    Ok(b.chunks_exact(item)
        .map(|c| Receipt { seat: usize::from(u16::from_be_bytes([c[0], c[1]])), signature: c[2..].to_vec() })
        .collect())
}

/// The prover's result of a successful release.
#[derive(Clone, Debug)]
pub struct Release {
    /// `server_application_traffic_secret_0`.
    pub server_application_traffic_secret: Vec<u8>,
    /// The quorum certificate: at least `t` receipts.
    pub receipts: Vec<Receipt>,
    /// The exact bytes the receipts sign (see [`signed_message`]).
    pub signed_message: Vec<u8>,
    /// Seats whose released share failed its commitment and was discarded.
    pub rejected_seats: Vec<usize>,
    /// Seats whose share matched its commitment but was wrong; corrected by Reed-Solomon decoding.
    pub corrected_seats: Vec<usize>,
}

/// What one party did in the release protocol.
#[derive(Debug)]
pub enum ReleaseOutcome {
    Prover(Release),
    /// The prover did not obtain the secret; the session is intact and may try again.
    NotReleased(&'static str),
    Seat { signed: bool, released: bool },
}

impl SessionParty {
    /// The commit-then-release protocol. Four rounds between the prover and each seat.
    pub(crate) fn commit_release(&mut self, statement: &Statement) -> Result<ReleaseOutcome> {
        let cfg = self.cfg;
        let (seats, t) = (cfg.mode.seats(), cfg.mode.threshold());
        let commitments = self.share_commitments.clone().ok_or(MpcError::Protocol("application keys first"))?;
        let sid = self.party.sid;
        let seat_keys: Vec<Vec<u8>> = self.roster[1..].to_vec();
        if self.party.me() == 0 {
            let message = signed_message(&sid, seats, t, cfg.engine, &commitments, statement);
            self.party.net.send_all(&statement.to_bytes())?;
            // Asymmetric engine: the seat opens its inputs only for a statement it accepts, and
            // signs only after the proof of every garbled stage verifies.
            if let Some(g) = self.gtp.as_mut() {
                g.prover_prove(&mut self.party)?;
            }
            let replies = self.party.net.recv_all()?;
            let mut receipts = Vec::new();
            for seat in 0..seats {
                let sig = &replies[seat + 1];
                if mldsa::verify(&seat_keys[seat], &message, STATEMENT_CONTEXT, sig) {
                    receipts.push(Receipt { seat, signature: sig.clone() });
                }
            }
            let quorum = receipts.len() >= t;
            let mut certificate = if quorum { receipts.clone() } else { Vec::new() };
            if self.party.fault == Fault::ShortCertificate {
                certificate.truncate(t - 1);
            }
            self.party.net.send_all(&encode_receipts(&certificate))?;
            let released = self.party.net.recv_all()?;
            if !quorum {
                return Ok(ReleaseOutcome::NotReleased("fewer than t seats signed the statement"));
            }
            let hl = cfg.suite.hash().out_len();
            let (mut good, mut rejected) = (Vec::new(), Vec::new());
            for seat in 0..seats {
                let msg = &released[seat + 1];
                if msg.is_empty() {
                    continue; // withheld
                }
                if msg.len() != hl + 32 {
                    rejected.push(seat);
                    continue;
                }
                let (share, salt) = msg.split_at(hl);
                let c = commitment(b"sats-share", &sid, seat + 1, share, salt.try_into().unwrap());
                if ct_eq(&c, &commitments[seat]) {
                    good.push((shamir::eval_point(seat), share.to_vec()));
                } else {
                    rejected.push(seat);
                }
            }
            if good.len() < t {
                return Ok(ReleaseOutcome::NotReleased("fewer than t seats released a share"));
            }
            let decoded = shamir::gao_decode(&good, t).map_err(|_| MpcError::Reconstruction("too many wrong shares"))?;
            let pad = self.sats_pad.take().ok_or(MpcError::Protocol("the server traffic secret was already released"))?;
            let mut sats = decoded.secret;
            for (s, p) in sats.iter_mut().zip(pad.iter()) {
                *s ^= p;
            }
            let corrected = decoded.corrupt.iter().map(|x| usize::from(*x) - 1).collect();
            for (_, share) in good.iter_mut() {
                share.zeroize();
            }
            Ok(ReleaseOutcome::Prover(Release {
                server_application_traffic_secret: sats,
                receipts,
                signed_message: message,
                rejected_seats: rejected,
                corrected_seats: corrected,
            }))
        } else {
            let stmt_bytes = self.party.net.recv(0)?;
            // A seat signs one statement per session, and only one that matches what it saw.
            let acceptable = match Statement::from_bytes(&stmt_bytes) {
                Ok(s) => {
                    s.group == cfg.group
                        && s.suite == cfg.suite
                        && s.req_commit == self.request_commit
                        && Some(s.server_cert_digest) == self.server_cert_digest
                        && Some(s.resp_ciphertext_commit) == self.resp_commit
                        && self.signed_statement.as_ref().map_or(true, |prev| *prev == stmt_bytes)
                        && !self.released
                        && self.sats_share.is_some()
                        && self.party.fault != Fault::RefuseToSign
                }
                Err(_) => false,
            };
            // The statement fixes the response commitment, so the inputs can be opened now.
            let acceptable = match self.gtp.as_mut() {
                Some(g) => g.notary_reveal_and_verify(&mut self.party, acceptable)?,
                None => acceptable,
            };
            let message = acceptable
                .then(|| Statement::from_bytes(&stmt_bytes).map(|s| signed_message(&sid, seats, t, cfg.engine, &commitments, &s)))
                .transpose()?;
            let sig = match &message {
                Some(m) => {
                    self.signed_statement = Some(stmt_bytes.clone());
                    self.identity.sign(m, STATEMENT_CONTEXT, &mut self.party.prg)
                }
                None => Vec::new(),
            };
            self.party.net.send(0, sig)?;
            let cert = self.party.net.recv(0)?;
            let quorum = match (&message, decode_receipts(&cert)) {
                (Some(m), Ok(receipts)) => count_valid_receipts(&seat_keys, m, &receipts) >= t,
                _ => false,
            };
            let reply = if quorum {
                let (share, salt) = self.sats_share.as_ref().expect("checked above");
                let mut msg = share.clone();
                if self.party.fault == Fault::WrongShareRelease {
                    msg[0] ^= 1;
                }
                msg.extend_from_slice(salt);
                self.released = true;
                msg
            } else {
                Vec::new()
            };
            self.party.net.send(0, reply)?;
            Ok(ReleaseOutcome::Seat { signed: message.is_some(), released: quorum })
        }
    }
}

/// Convenience for verifiers: does `release` carry a quorum of valid receipts under `seat_keys`?
pub fn verify_release(seat_keys: &[Vec<u8>], threshold: usize, release: &Release) -> Result<()> {
    if count_valid_receipts(seat_keys, &release.signed_message, &release.receipts) >= threshold {
        Ok(())
    } else {
        Err(MpcError::Cheat { check: Check::Signature, peer: None })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::session::{Config, HandshakeEngine, Mode, Session};
    use pqtlsn_tls::flight::FlightPolicy;
    use pqtlsn_crypto::rng::Prg;

    #[test]
    fn statement_round_trip_and_receipt_counting() {
        let s = Statement {
            group: NamedGroup::MlKem1024,
            suite: CipherSuite::ChaCha20Poly1305Sha256,
            server_cert_digest: [1; 32],
            req_commit: request_commitment(&[b"a".to_vec(), b"bc".to_vec()]),
            resp_ciphertext_commit: [3; 32],
        };
        assert_eq!(Statement::from_bytes(&s.to_bytes()).unwrap(), s);
        assert!(Statement::from_bytes(&s.to_bytes()[1..]).is_err());
        assert_ne!(request_commitment(&[b"ab".to_vec(), b"c".to_vec()]), s.req_commit);

        let mut prg = Prg::new(&[1u8; 32], 0);
        let keys: Vec<mldsa::SigningKey> = (0..3).map(|_| mldsa::SigningKey::generate(&mut prg)).collect();
        let pks: Vec<Vec<u8>> = keys.iter().map(mldsa::SigningKey::public_key).collect();
        let msg = signed_message(&[7; 32], 3, 2, Engine::Authenticated, &[[9; 32]; 3], &s);
        let r0 = Receipt { seat: 0, signature: keys[0].sign(&msg, STATEMENT_CONTEXT, &mut prg) };
        let r2 = Receipt { seat: 2, signature: keys[2].sign(&msg, STATEMENT_CONTEXT, &mut prg) };
        // Duplicates, wrong seats and out-of-range seats do not count.
        let forged = Receipt { seat: 1, signature: r0.signature.clone() };
        let far = Receipt { seat: 9, signature: r0.signature.clone() };
        assert_eq!(count_valid_receipts(&pks, &msg, &[r0.clone(), r0.clone(), forged, far]), 1);
        assert_eq!(count_valid_receipts(&pks, &msg, &[r0.clone(), r2.clone()]), 2);
        // A signature on another quorum shape or another statement does not count.
        let other = signed_message(&[7; 32], 3, 1, Engine::Authenticated, &[[9; 32]; 3], &s);
        assert_eq!(count_valid_receipts(&pks, &other, &[r0.clone(), r2.clone()]), 0);
        // Nor does one relabelled to the other engine: a receipt from the asymmetric engine
        // cannot pass for one from the authenticated engine, or the reverse.
        let relabelled = signed_message(&[7; 32], 3, 2, Engine::Asymmetric, &[[9; 32]; 3], &s);
        assert_eq!(signed_engine(&msg), Ok(Engine::Authenticated));
        assert_eq!(signed_engine(&relabelled), Ok(Engine::Asymmetric));
        assert_eq!(relabelled.len(), msg.len());
        assert_eq!(count_valid_receipts(&pks, &relabelled, &[r0.clone(), r2.clone()]), 0);
        let mut flipped = msg.clone();
        flipped[SIGNED_HEADER_LEN - 1] = Engine::Asymmetric.id();
        assert_eq!(flipped, relabelled);
        assert_eq!(decode_receipts(&encode_receipts(&[r0.clone(), r2.clone()])).unwrap(), vec![r0, r2]);
    }

    const REQ: [u8; 32] = [5; 32];
    const RESP: u8 = 1;

    /// A session whose parties hold a Shamir sharing of a known padded secret, as the application
    /// stage would leave them, without running the MPC. Seats in `bad` commit to a wrong share.
    fn synthetic(seats: usize, t: usize, bad: &[usize]) -> (Session, Vec<u8>) {
        let mut cfg = Config::new(NamedGroup::MlKem1024, CipherSuite::ChaCha20Poly1305Sha256, Mode::Quorum { seats, threshold: t });
        cfg.seal_links = false;
        let mut s = Session::unprepared(cfg, FlightPolicy::web("notary.test", 0)).unwrap();
        let mut prg = Prg::from_os();
        let (sats, pad) = (prg.bytes(32), prg.bytes(32));
        let q: Vec<u8> = sats.iter().zip(&pad).map(|(a, b)| a ^ b).collect();
        let mut shares = shamir::share(&q, t, seats, &mut prg);
        for b in bad {
            shares[*b][7] ^= 0x40;
        }
        let sid = s.parties[0].party.sid;
        let mut coms = Vec::new();
        for (j, share) in shares.into_iter().enumerate() {
            let salt = prg.seed();
            coms.push(commitment(b"sats-share", &sid, j + 1, &share, &salt));
            s.parties[j + 1].sats_share = Some((share, salt));
        }
        for p in &mut s.parties {
            p.share_commitments = Some(coms.clone());
            p.request_commit = REQ;
            p.server_cert_digest = Some([1; 32]);
            p.resp_commit = Some([RESP; 32]);
        }
        s.parties[0].sats_pad = Some(pad);
        (s, sats)
    }

    fn statement(resp: u8) -> Statement {
        Statement {
            group: NamedGroup::MlKem1024,
            suite: CipherSuite::ChaCha20Poly1305Sha256,
            server_cert_digest: [1; 32],
            req_commit: REQ,
            resp_ciphertext_commit: [resp; 32],
        }
    }

    #[test]
    fn a_quorum_releases_and_the_receipts_verify() {
        let (mut s, sats) = synthetic(5, 3, &[]);
        let r = s.commit_and_release(&statement(RESP)).unwrap();
        assert_eq!(r.server_application_traffic_secret, sats);
        assert_eq!(r.receipts.len(), 5);
        assert!(r.rejected_seats.is_empty() && r.corrected_seats.is_empty());
        verify_release(&s.seat_keys(), 3, &r).unwrap();
        assert!(verify_release(&s.seat_keys(), 6, &r).is_err());
        assert_eq!(s.phases.last().unwrap().traffic.rounds, 4);
    }

    #[test]
    fn anti_reroll_one_statement_per_session() {
        let (mut s, _) = synthetic(3, 2, &[]);
        s.commit_and_release(&statement(1)).unwrap();
        // The prover has read the response and would like a different one attested.
        assert_eq!(
            s.commit_and_release(&statement(2)).unwrap_err(),
            MpcError::Refused("fewer than t seats signed the statement")
        );
        // Even the same statement is not signed twice once shares are out.
        assert!(s.commit_and_release(&statement(1)).is_err());
        assert!(s.parties[1..].iter().all(|p| p.released));
    }

    #[test]
    fn nothing_is_released_below_the_threshold() {
        // Three of five seats refuse: two signatures, threshold three.
        let (mut s, sats) = synthetic(5, 3, &[]);
        for seat in [1, 3, 4] {
            s.parties[seat + 1].party.fault = Fault::RefuseToSign;
        }
        assert_eq!(
            s.commit_and_release(&statement(1)).unwrap_err(),
            MpcError::Refused("fewer than t seats signed the statement")
        );
        assert!(s.parties[1..].iter().all(|p| !p.released));
        // The two seats that signed statement 1 will not sign statement 2 ...
        s.parties[2].party.fault = Fault::None;
        s.parties[4].party.fault = Fault::None;
        s.parties[5].party.fault = Fault::None;
        // ... but the session can still complete statement 1 once enough seats agree.
        let r = s.commit_and_release(&statement(1)).unwrap();
        assert_eq!(r.server_application_traffic_secret, sats);
    }

    #[test]
    fn seats_that_signed_one_statement_refuse_another() {
        let (mut s, _) = synthetic(5, 3, &[]);
        for seat in [2, 3, 4] {
            s.parties[seat + 1].party.fault = Fault::RefuseToSign;
        }
        assert!(s.commit_and_release(&statement(1)).is_err()); // seats 0 and 1 are now bound to statement 1
        for p in &mut s.parties {
            p.party.fault = Fault::None;
        }
        // Seats 2, 3 and 4 hold a different response (and so would sign statement 2); seats 0
        // and 1 are bound to statement 1.
        for seat in [2, 3, 4] {
            s.parties[seat + 1].resp_commit = Some([2; 32]);
        }
        let r = s.commit_and_release(&statement(2)).unwrap();
        let signers: Vec<usize> = r.receipts.iter().map(|x| x.seat).collect();
        assert_eq!(signers, vec![2, 3, 4]);
        assert!(!s.parties[1].released && !s.parties[2].released);
    }

    /// A seat signs only values it computed: the certificate digest from the flight it verified
    /// and the commitment to the response records it holds.
    #[test]
    fn a_statement_with_values_the_seat_did_not_compute_is_refused() {
        let (mut s, sats) = synthetic(3, 2, &[]);
        let mut st = statement(RESP);
        st.server_cert_digest = [9; 32];
        assert_eq!(s.commit_and_release(&st).unwrap_err(), MpcError::Refused("fewer than t seats signed the statement"));
        let mut st = statement(RESP);
        st.resp_ciphertext_commit = [9; 32];
        assert_eq!(s.commit_and_release(&st).unwrap_err(), MpcError::Refused("fewer than t seats signed the statement"));
        assert!(s.parties[1..].iter().all(|p| p.signed_statement.is_none()));
        // A seat that never verified a flight signs nothing at all.
        s.parties[1].server_cert_digest = None;
        s.parties[2].server_cert_digest = None;
        assert!(s.commit_and_release(&statement(RESP)).is_err());
        s.parties[1].server_cert_digest = Some([1; 32]);
        s.parties[2].server_cert_digest = Some([1; 32]);
        assert_eq!(s.commit_and_release(&statement(RESP)).unwrap().server_application_traffic_secret, sats);
    }

    #[test]
    fn a_short_certificate_releases_nothing() {
        let (mut s, _) = synthetic(3, 2, &[]);
        s.parties[0].party.fault = Fault::ShortCertificate;
        assert_eq!(
            s.commit_and_release(&statement(1)).unwrap_err(),
            MpcError::Refused("fewer than t seats released a share")
        );
        assert!(s.parties[1..].iter().all(|p| !p.released));
    }

    #[test]
    fn a_statement_about_another_request_is_refused() {
        let (mut s, _) = synthetic(3, 2, &[]);
        let mut st = statement(1);
        st.req_commit = [6; 32];
        assert!(s.commit_and_release(&st).is_err());
        st = statement(1);
        st.group = NamedGroup::MlKem768;
        assert!(s.commit_and_release(&st).is_err());
        assert!(s.parties[1..].iter().all(|p| p.signed_statement.is_none()));
    }

    #[test]
    fn a_share_that_breaks_its_commitment_is_discarded() {
        let (mut s, sats) = synthetic(3, 2, &[]);
        s.parties[2].party.fault = Fault::WrongShareRelease;
        let r = s.commit_and_release(&statement(1)).unwrap();
        assert_eq!(r.server_application_traffic_secret, sats);
        assert_eq!(r.rejected_seats, vec![1]);
        assert!(r.corrected_seats.is_empty());
    }

    #[test]
    fn a_wrongly_committed_share_is_corrected_by_reed_solomon_decoding() {
        // N = 7, t = 5: one wrong share among seven is within the decoding radius.
        let (mut s, sats) = synthetic(7, 5, &[4]);
        let r = s.commit_and_release(&statement(1)).unwrap();
        assert_eq!(r.server_application_traffic_secret, sats);
        assert_eq!(r.corrected_seats, vec![4]);
        assert!(r.rejected_seats.is_empty());
        // Two wrong shares exceed it: either an error or a different secret, never a silent success.
        let (mut s, sats) = synthetic(7, 5, &[1, 4]);
        match s.commit_and_release(&statement(1)) {
            Err(e) => assert_eq!(e, MpcError::Reconstruction("too many wrong shares")),
            Ok(r) => assert_ne!(r.server_application_traffic_secret, sats),
        }
    }

    #[test]
    fn disjoint_quorums_are_not_configurable() {
        let p = FlightPolicy::web("notary.test", 0);
        let cfg = Config::new(NamedGroup::MlKem1024, CipherSuite::ChaCha20Poly1305Sha256, Mode::Quorum { seats: 4, threshold: 2 });
        assert!(Session::unprepared(cfg, p.clone()).is_err());
        let cfg = Config::new(NamedGroup::MlKem1024, CipherSuite::ChaCha20Poly1305Sha256, Mode::Quorum { seats: 4, threshold: 3 });
        assert!(Session::unprepared(cfg, p).is_ok());
    }
}
