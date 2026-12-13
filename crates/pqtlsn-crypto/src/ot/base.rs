//! Endemic 1-out-of-2 OT from Module-LWE: Masny and Rindal, "Endemic Oblivious Transfer"
//! (CCS 2019, ePrint 2019/706), Appendix D.3, instantiated with ML-KEM-1024's K-PKE.
//!
//! As D.3 specifies: the key agreement is Kyber's CPA public-key encryption (here FIPS 203 K-PKE,
//! [`mlkem::cpa_encrypt`] / [`DecapsKey::cpa_decrypt`], with no Fujisaki-Okamoto transform); the
//! public key is uncompressed (ML-KEM's 12-bit `t_hat` with `q = 3329 < 2^12`); both public keys
//! of one OT share the receiver's `rho`; the hash to the key space expands a XOF stream and
//! applies `Parse` (rejection sampling, [`mlkem::hash_to_module`]) to get a uniform element of
//! `R_q^k`; the group operation is coefficient-wise addition of the `t` parts.
//!
//! For OT `i` the receiver with choice `b` generates a key pair `(t_hat, rho)`, picks `r_(1-b)`
//! uniformly in `R_q^k` and sends `r_b = t_hat - H_b(r_(1-b))` and `r_(1-b)`. The sender
//! reconstructs `t_j = r_j + H_j(r_(1-j))`, encrypts a fresh uniform 32-byte message `m_j` under
//! `(t_j, rho)` and keeps `seed_j = H(sid, i, j, m_j)`; the receiver decrypts the ciphertext for
//! its `b`. The strings are random ("endemic"): neither party chooses them.
//!
//! What is proven, and what is not (state it wherever this OT is relied on):
//! * Corollary D.7 gives stand-alone security in the classical programmable random-oracle model:
//!   against a malicious sender up to `(n - 1) eps_MLWE`, against a malicious receiver up to
//!   `Q eps_MLWE` with a running-time loss `Q` (the proof rewinds) and an additional `Q^2` loss.
//!   There is no QROM proof, and the paper withdrew its original UC claim.
//! * Batching: McQuoid, Rosulek and Roy (Asiacrypt 2021, ePrint 2021/682, Lemma 1) show that
//!   naive batching of Masny-Rindal OTs is insecure (a receiver can reuse one message in every
//!   instance). Every hash here is bound to the session identifier and the instance index `i`,
//!   which is their fix: the masks of different instances are independent random oracles.
//! * K-PKE is not a FIPS 203 interface, so this OT is outside the validated ML-KEM boundary.
//! * A decryption failure (probability below `2^-174` for ML-KEM-1024) gives the receiver a
//!   string the sender does not hold; in the OT extension built on these seeds that is caught by
//!   the consistency check, as is a sender that encrypts garbage.

use super::OtError;
use crate::keccak::shake256_parts;
use crate::mlkem::{self, DecapsKey, Poly, ML_KEM_1024};
use crate::rng::Prg;
use zeroize::Zeroize;

const P: mlkem::Params = ML_KEM_1024;
const VEC_LEN: usize = 384 * 4;
/// Receiver message bytes per OT: `r_0 || r_1 || rho`.
pub const RECEIVER_MSG_LEN: usize = 2 * VEC_LEN + 32;
/// Sender message bytes per OT: two ML-KEM-1024 ciphertexts.
pub const SENDER_MSG_LEN: usize = 2 * 1568;

fn mask(j: u8, other: &[u8], rho: &[u8], sid: &[u8], index: usize) -> Vec<Poly> {
    let mut seed = Vec::with_capacity(other.len() + rho.len() + sid.len() + 16);
    seed.extend_from_slice(&(index as u64).to_le_bytes());
    seed.extend_from_slice(&(sid.len() as u64).to_le_bytes());
    seed.extend_from_slice(sid);
    seed.extend_from_slice(rho);
    seed.extend_from_slice(other);
    mlkem::hash_to_module(&P, &seed, j)
}

fn seed_from_message(k: &[u8; 32], j: u8, sid: &[u8], index: usize) -> u128 {
    let mut out = [0u8; 16];
    shake256_parts(&[b"pqtlsn/endemic-ot/seed", &(index as u64).to_le_bytes(), &[j], sid, k], &mut out);
    u128::from_le_bytes(out)
}

/// Receiver state between its message and the sender's reply.
pub struct BaseOtReceiver {
    sid: Vec<u8>,
    choices: Vec<bool>,
    keys: Vec<DecapsKey>,
}

impl BaseOtReceiver {
    /// Start `choices.len()` OTs bound to the session identifier `sid`. Returns the state and
    /// the message for the sender.
    #[must_use]
    pub fn start(choices: &[bool], sid: &[u8], prg: &mut Prg) -> (Self, Vec<u8>) {
        let mut msg = Vec::with_capacity(choices.len() * RECEIVER_MSG_LEN);
        let mut keys = Vec::with_capacity(choices.len());
        for (i, &b) in choices.iter().enumerate() {
            let dk = DecapsKey::generate(&P, prg);
            let ek = dk.encapsulation_key();
            let (t_bytes, rho) = ek.split_at(VEC_LEN);
            let t = mlkem::decode_public_share(&P, t_bytes).expect("own key is reduced");
            // r_(1-b): uniform, expanded from a fresh seed.
            let r_other = mlkem::hash_to_module(&P, &prg.seed(), 0xff);
            let r_other_bytes = mlkem::encode_public_share(&r_other);
            let h = mask(u8::from(b), &r_other_bytes, rho, sid, i);
            let r_mine_bytes = mlkem::encode_public_share(&mlkem::module_add(&t, &h, true));
            // Emit r_0 || r_1 without branching on b: select bytewise.
            let m = crate::ct::mask64(b) as u8;
            for (mine, other) in r_mine_bytes.iter().zip(&r_other_bytes) {
                msg.push((other & m) | (mine & !m)); // r_0 = other if b = 1
            }
            for (mine, other) in r_mine_bytes.iter().zip(&r_other_bytes) {
                msg.push((mine & m) | (other & !m)); // r_1 = mine if b = 1
            }
            msg.extend_from_slice(rho);
            keys.push(dk);
        }
        (Self { sid: sid.to_vec(), choices: choices.to_vec(), keys }, msg)
    }

    /// Finish: the chosen string of each OT.
    pub fn finish(self, sender_msg: &[u8]) -> Result<Vec<u128>, OtError> {
        if sender_msg.len() != self.choices.len() * SENDER_MSG_LEN {
            return Err(OtError::Malformed);
        }
        let mut out = Vec::with_capacity(self.choices.len());
        for (i, (dk, &b)) in self.keys.iter().zip(&self.choices).enumerate() {
            let cts = &sender_msg[i * SENDER_MSG_LEN..(i + 1) * SENDER_MSG_LEN];
            // Select the ciphertext without branching on b.
            let m = crate::ct::mask64(b) as u8;
            let ct: Vec<u8> = cts[..1568].iter().zip(&cts[1568..]).map(|(c0, c1)| (c1 & m) | (c0 & !m)).collect();
            let mut msg = dk.cpa_decrypt(&ct).map_err(|_| OtError::Malformed)?;
            let s0 = seed_from_message(&msg, 0, &self.sid, i);
            let s1 = seed_from_message(&msg, 1, &self.sid, i);
            msg.zeroize();
            out.push(s0 ^ ((s0 ^ s1) & crate::ct::mask128(b)));
        }
        Ok(out)
    }
}

/// The sender's whole part: both strings of each OT and the reply for the receiver.
pub fn sender_respond(receiver_msg: &[u8], count: usize, sid: &[u8], prg: &mut Prg) -> Result<(Vec<(u128, u128)>, Vec<u8>), OtError> {
    if receiver_msg.len() != count * RECEIVER_MSG_LEN {
        return Err(OtError::Malformed);
    }
    let mut out = Vec::with_capacity(count);
    let mut reply = Vec::with_capacity(count * SENDER_MSG_LEN);
    for i in 0..count {
        let m = &receiver_msg[i * RECEIVER_MSG_LEN..(i + 1) * RECEIVER_MSG_LEN];
        let (r0b, rest) = m.split_at(VEC_LEN);
        let (r1b, rho) = rest.split_at(VEC_LEN);
        let r0 = mlkem::decode_public_share(&P, r0b).map_err(|_| OtError::Malformed)?;
        let r1 = mlkem::decode_public_share(&P, r1b).map_err(|_| OtError::Malformed)?;
        let mut seeds = [0u128; 2];
        for j in 0..2u8 {
            let (mine, other_bytes) = if j == 0 { (&r0, r1b) } else { (&r1, r0b) };
            let t = mlkem::module_add(mine, &mask(j, other_bytes, rho, sid, i), false);
            let mut ek = mlkem::encode_public_share(&t);
            ek.extend_from_slice(rho);
            let (mut msg, mut coins) = (prg.seed(), prg.seed());
            let ct = mlkem::cpa_encrypt(&P, &ek, &msg, &coins).map_err(|_| OtError::Malformed)?;
            seeds[j as usize] = seed_from_message(&msg, j, sid, i);
            msg.zeroize();
            coins.zeroize();
            reply.extend_from_slice(&ct);
        }
        out.push((seeds[0], seeds[1]));
    }
    Ok((out, reply))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn receiver_learns_exactly_the_chosen_string() {
        let mut prg = Prg::new(&[11u8; 32], 0);
        let choices: Vec<bool> = (0..16).map(|i| i % 3 == 0).collect();
        let (state, m1) = BaseOtReceiver::start(&choices, b"sid", &mut prg);
        assert_eq!(m1.len(), 16 * RECEIVER_MSG_LEN);
        let (pairs, m2) = sender_respond(&m1, 16, b"sid", &mut prg).unwrap();
        let got = state.finish(&m2).unwrap();
        for ((b, (s0, s1)), g) in choices.iter().zip(&pairs).zip(&got) {
            assert_ne!(s0, s1);
            assert_eq!(*g, if *b { *s1 } else { *s0 });
        }
    }

    #[test]
    fn session_binding_and_malformed_messages() {
        let mut prg = Prg::new(&[12u8; 32], 0);
        let choices = [true, false];
        let (state, m1) = BaseOtReceiver::start(&choices, b"sid-a", &mut prg);
        // A sender bound to another session derives keys the receiver cannot open.
        let (pairs, m2) = sender_respond(&m1, 2, b"sid-b", &mut prg).unwrap();
        let got = state.finish(&m2).unwrap();
        assert_ne!(got[0], pairs[0].1);
        assert_ne!(got[1], pairs[1].0);
        assert_eq!(sender_respond(&m1[1..], 2, b"sid-a", &mut prg).unwrap_err(), OtError::Malformed);
        let mut bad = m1.clone();
        bad[0] = 0xff;
        bad[1] = 0xff; // first coefficient 0xfff >= q
        assert_eq!(sender_respond(&bad, 2, b"sid-a", &mut prg).unwrap_err(), OtError::Malformed);
        let (state, _) = BaseOtReceiver::start(&choices, b"sid-a", &mut prg);
        assert_eq!(state.finish(&m2[1..]).unwrap_err(), OtError::Malformed);
    }

    /// McQuoid-Rosulek-Roy's attack on naive batching sends the same receiver message in every
    /// instance. With the instance index in every hash, the instances still get independent
    /// strings: no string of one instance equals a string of another.
    #[test]
    fn a_repeated_receiver_message_does_not_repeat_strings() {
        let mut prg = Prg::new(&[13u8; 32], 0);
        let (_, one) = BaseOtReceiver::start(&[true], b"sid", &mut prg);
        let repeated: Vec<u8> = (0..8).flat_map(|_| one.clone()).collect();
        let (pairs, _) = sender_respond(&repeated, 8, b"sid", &mut prg).unwrap();
        let mut all: Vec<u128> = pairs.iter().flat_map(|(a, b)| [*a, *b]).collect();
        all.sort_unstable();
        all.dedup();
        assert_eq!(all.len(), 16);
    }
}
