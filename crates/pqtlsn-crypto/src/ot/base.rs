//! Endemic 1-out-of-2 OT from ML-KEM-1024 (Masny and Rindal, "Endemic Oblivious Transfer",
//! ePrint 2019/706, the KEM-based construction).
//!
//! For each OT the receiver with choice bit `b` generates an ML-KEM key pair with public vector
//! `t_hat`, picks `r_(1-b)` uniformly in `R_q^k` and sets `r_b = t_hat - H_b(r_(1-b))`. The
//! sender reconstructs two encapsulation keys `t_j = r_j + H_j(r_(1-j))` and encapsulates to
//! both; the receiver can decapsulate only the one it generated. The two KEM secrets are the OT
//! strings (the sender does not choose them: "endemic"). The receiver's bit is hidden because an
//! ML-KEM public vector is indistinguishable from uniform (Module-LWE); the other string is hidden
//! because the receiver cannot know a secret key for a key that a random oracle fixed after it
//! committed to `r_b`.
//!
//! A sender that sends a malformed ciphertext makes the receiver derive a string the sender does
//! not know (ML-KEM implicit rejection). In the OT extension built on these seeds that is caught
//! by the KOS check, and the abort reveals at most the guessed choice bits, the same bound KOS
//! itself gives a cheating receiver; seeds are per session.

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

fn seed_from_secret(k: &[u8; 32], j: u8, sid: &[u8], index: usize) -> u128 {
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
            let mut k = dk.decapsulate(&ct).map_err(|_| OtError::Malformed)?;
            let s0 = seed_from_secret(&k, 0, &self.sid, i);
            let s1 = seed_from_secret(&k, 1, &self.sid, i);
            k.zeroize();
            out.push(if b { s1 } else { s0 });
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
            let (ct, mut k) = mlkem::encapsulate(&P, &ek, prg).map_err(|_| OtError::Malformed)?;
            seeds[j as usize] = seed_from_secret(&k, j, sid, i);
            k.zeroize();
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
}
