//! The split-hybrid key exchange: `X25519MLKEM768` with each component held whole by one party.
//!
//! For `X25519MLKEM768` (0x11EC) the client's `key_share` is `ek || X` (ML-KEM-768 encapsulation
//! key, then an X25519 public key), the server answers `ct || Y`, and the TLS shared secret is the
//! 64 bytes `K || ss`: the ML-KEM shared secret, then the X25519 shared secret (RFC 10024
//! section 4.3). The handshake secret is `HKDF-Extract(Derive-Secret(Early Secret, "derived", ""),
//! K || ss)` (RFC 8446 section 7.1).
//!
//! Under [`KeyExchange::SplitHybrid`] nothing of the key exchange is secret-shared:
//!
//! * the **prover** alone generates the ML-KEM-768 key and decapsulates with unmodified FIPS 203
//!   (`pqtlsn_crypto::mlkem::DecapsKey`: `ML-KEM.KeyGen` and `ML-KEM.Decaps` with the full
//!   Fujisaki-Okamoto re-encryption check and implicit rejection);
//! * the **notary** alone holds the X25519 scalar and computes `ss = X25519(x, Y)`, with the
//!   all-zero check (RFC 7748 section 6.1; required by RFC 10024 section 4.3);
//! * the only joint computation is the key schedule, from an `HKDF-Extract` whose 64-byte input
//!   each party knows half of: the prover's 256 bits of `K` and the notary's 256 bits of `ss` are
//!   its two parties' inputs ([`handshake_stage`]). From there the session is the shared code:
//!   CHTS and SHTS are opened, every party verifies the server flight, the master secret stays in
//!   the computation, the request is encrypted inside it, and `SATS_0` is released only after the
//!   response ciphertext is committed.
//!
//! The orientation (prover holds ML-KEM, notary holds X25519) and the attacks below follow
//! `pqtlsn-research/PRIOR_ART_2026-12-08.md`, section Q6-A, which analyses the mirror split and
//! recommends this one.
//!
//! # Security statement
//!
//! Two parties, one of them possibly malicious. Assumptions are named where they are used:
//!
//! * **(ML-KEM)** ML-KEM-768 is IND-CCA2 (FIPS 203; its FO transform is applied in full here, so no
//!   single-use or IND-1CCA argument is needed: the prover's key could even be reused).
//! * **(CDH)** Computational Diffie-Hellman on Curve25519 holds *during the session*, against the
//!   prover.
//! * **(SIG)** The server's certificate signature scheme (today RSA or ECDSA) is unforgeable during
//!   the session, and the WebPKI certifies the right key.
//! * **(KDF)** HMAC-SHA-256 as used by `HKDF-Extract`, keyed with the public salt and taking
//!   `K || ss` as its message, is a split-key pseudorandom function: its output is pseudorandom if
//!   either 32-byte half is unpredictable to the adversary, the other half being known or chosen by
//!   it (Giacon, Heuer, Poettering, *KEM Combiners*, PKC 2018, ePrint 2018/024, section 3.3 and
//!   Theorem 1; concatenate-then-hash is split-key pseudorandom in the random-oracle model). RFC 9954
//!   section 6 states the TLS concatenation as the dual-PRF combiner of Bindel, Brendel, Fischlin,
//!   Goncalves, Stebila (PQCrypto 2019, ePrint 2018/903). No standard-model theorem covers HMAC
//!   with half of its message adversarial (Backendal, Bellare, Günther, Scarlata, ePrint 2023/861:
//!   "HMAC is not swap-PRF secure, but may be for restricted inputs"; Millerjord, Stebila, Steckel,
//!   CiC 2(4) 2025, give a standard-model split-key PRF because one is missing): this engine's
//!   claims are in the random-oracle model.
//! * **(MPC)** The evaluation core: authenticated garbling ([`crate::garble`]) or garble-then-prove
//!   ([`crate::gtp`]), each with the assumptions its module states (the authenticated-bit layer's
//!   ML-KEM-1024 base OT, OT extension or silent OT under LPN, and the correlation-robust hash in
//!   the ideal-permutation model).
//! * The links are sealed (ML-KEM-1024 and ML-DSA-87, [`crate::net`]) and each party hashes the
//!   hellos itself (the shared hello check).
//!
//! **Privacy against the notary is post-quantum.** The notary knows `x`, hence `ss`, from the
//! start; everything it would need beyond that is `K`. `K` is the output of a decapsulation the
//! notary never sees, of a ciphertext under a key whose secret never leaves the prover: recovering
//! it is breaking (ML-KEM) (with (KDF), the session keys are pseudorandom to anyone holding `ss`).
//! The notary's other inputs are the opened CHTS and SHTS (as in every engine here: it decrypts
//! the server flight to verify it) and the views (MPC) makes simulatable. This is the property a
//! harvest-now-decrypt-later adversary attacks: one that records the notary's whole state and the
//! network, and later runs a quantum computer, still faces ML-KEM-768 for the traffic keys. It
//! also faces the MPC layer's own assumptions, all of which are believed post-quantum except that
//! the endemic base OT's proof is in the classical random-oracle model (see [`crate::abit`]).
//!
//! **Integrity against the prover rests on X25519 now, the same kind of assumption as (SIG).** The
//! prover knows `K` (it can even choose the ciphertext). It cannot make the notary sign a
//! statement about a server that did not answer, because:
//!
//! 1. The prover relays the `ServerHello`. It could replace `Y` by `y G` and know
//!    `ss = y X` (Q6-A attack 1, the shape of the DiStefano attack on DECO), and then every secret.
//!    What stops it is not ML-KEM but the notary's own check of the server's `CertificateVerify`
//!    over the transcript the notary hashed itself, before anything is signed
//!    ([`pqtlsn_tls::flight::verify_flight`] in [`crate::session::SessionParty::server_flight`]):
//!    by (SIG) only the server signs a transcript, and the server signs only its own `Y`.
//! 2. With the server's `Y` in place, `ss = x Y` with `x` the notary's and `Y` the server's: by
//!    (CDH) the prover cannot compute it from `X` and `Y`, so by (KDF) the handshake secret, the
//!    master secret and `SATS_0` are pseudorandom to it, and it cannot produce request records
//!    or response records under keys it does not have.
//! 3. The notary's all-zero check refuses the small-order `Y` that would let the prover fix `ss`
//!    (a prover-substituted `Y` already fails 1). Twist points: RFC 7748's `X25519` takes any
//!    `u`; with a clamped scalar a point on the twist of order dividing 4 gives the all-zero output,
//!    and any other twist point needs a discrete logarithm on the twist (order `4 * p'` with
//!    `p'` prime, about 2^126 work). The scalar is single-use, so no query-many-points attack
//!    applies.
//! 4. Both public halves are committed before either is revealed ([`crate::party::Party::commit`]),
//!    so neither party chooses its half as a function of the other's: the components are
//!    independent, which GHP18's theorem assumes (Millerjord et al. point out the assumption).
//!    The prover checks that `X` is on the curve and not of small order, the notary that `ek`
//!    passes the FIPS 203 section 7.2 encapsulation-key check.
//!
//! The quantum caveat, stated plainly: a prover with a quantum computer *during the session*
//! breaks (CDH), computes `ss`, and obtains every key: it can then make the notary attest a
//! response it forged. It could equally forge the server's classical `CertificateVerify`, which
//! every engine here relies on, so the split adds no assumption that is not already needed; it
//! replaces ML-KEM by X25519 on the integrity side only. Nothing recorded today lets a future
//! quantum adversary forge a receipt: receipts are ML-DSA-87 signatures by seats that checked the
//! server in real time.
//!
//! **What each party can do.**
//!
//! | | can | cannot |
//! |---|---|---|
//! | prover | choose its ML-KEM key; input a wrong `K` (the secrets then disagree with the server's: the server flight fails at every party and nothing is signed); abort | learn `ss` or any secret derived after it (CDH, KDF); substitute the server's share without failing `CertificateVerify` (SIG); under garble-then-prove, peek (below) |
//! | notary | choose `x`; input a wrong `ss` (the flight fails at the prover too); abort; learn CHTS and SHTS (as in every engine) | learn `K`, the master secret, the client keys, `SATS_0` before release, or the prover's private request bytes (ML-KEM, KDF, MPC) |
//!
//! **Peek resistance, by evaluation core.** Under [`crate::session::Engine::Authenticated`] neither party can read
//! anything kept in the computation before the release, so the prover cannot read the response
//! before it is committed. Under [`crate::session::Engine::Asymmetric`] the prover garbles: a cheating garbler can
//! route the notary's `ss` into an output it receives, derive every key from `K || ss`, and read the
//! response before committing; it is caught by the proof afterwards and gets no receipt (the same
//! limit as the shared key exchange under that core, [`crate::gtp`]).
//!
//! **What a relying party should conclude from a receipt naming this key exchange** (the engine
//! byte of the signed message, [`KeyExchange::engine_byte`], 3 or 4): the server named in the
//! statement answered this transcript, provided that during the session the server's certificate
//! signature was unforgeable *and* X25519 was not broken by the prover; and the prover's private
//! request bytes and the response stay private from the notary as long as ML-KEM-768 holds, now
//! and later. A receipt from the shared key exchange (engine bytes 1, 2) has the hybrid property
//! on the integrity side too (either ML-KEM or X25519 suffices against the prover); a relying party
//! that refuses to rely on an elliptic-curve assumption at notarization time should refuse 3 and 4.
//!
//! # What it does not do
//!
//! * **Pure ML-KEM groups** (`MLKEM768`, `MLKEM1024`): there is only one component. If the prover
//!   held it, the notary would hold nothing and the prover could compute every key; if the notary
//!   held it, privacy against the notary would be gone. Those groups need the shared engine.
//! * **Quorums.** Two parties only. The extension keeps the prover's half as it is and shares the
//!   X25519 scalar among the seats only: `X = sum_j x_j B`, each seat computes `x_j Y`, and the
//!   seats turn those points into additive shares of `ss` (the ECtF of [`crate::arith`], among the
//!   seats, which is passively secure today), which the stage adds modulo `2^255 - 19` before the
//!   Extract, exactly as the shared hybrid stage does. Integrity then needs (CDH) against the
//!   prover and every seat coalition short of all; release keeps the `(t, N)` rule. Not built.
//! * Suites other than SHA-256 ones: the proved key-schedule program is SHA-256.

use crate::circuit::{const_bytes, Builder};
use crate::error::{Check, MpcError, Result};
use crate::gadgets;
use crate::garble::Stage;
use crate::party::Fault;
use crate::session::{Config, Engine, EphemeralKeyShare, SessionParty};
use pqtlsn_crypto::field::Fe25519;
use pqtlsn_crypto::keccak::sha3_256;
use pqtlsn_crypto::mlkem::{self, DecapsKey, ML_KEM_768};
use pqtlsn_crypto::tls13::{self, NamedGroup};
use pqtlsn_crypto::wei25519::WeiPoint;
use pqtlsn_crypto::x25519;
use zeroize::Zeroize;

/// Who holds the client's key-exchange secret ([`Config::key_exchange`]).
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub enum KeyExchange {
    /// Every component of the client's key share is secret-shared among all parties: ML-KEM by
    /// key generation and decapsulation on shares, X25519 by a shared scalar (any group, any
    /// number of seats).
    #[default]
    Shared,
    /// `X25519MLKEM768`, two parties: the prover alone holds the ML-KEM-768 key, the notary alone
    /// the X25519 scalar (this module).
    SplitHybrid,
}

impl KeyExchange {
    /// The engine byte of a signed message ([`crate::quorum::signed_message`]): the evaluation
    /// core's [`Engine::id`] (1, 2) under the shared key exchange, 3 and 4 under the split one.
    /// A relying party reads the two different guarantees from it (see the module documentation).
    #[must_use]
    pub const fn engine_byte(self, engine: Engine) -> u8 {
        match self {
            Self::Shared => engine.id(),
            Self::SplitHybrid => engine.id() + 2,
        }
    }

    /// The inverse of [`Self::engine_byte`].
    #[must_use]
    pub const fn from_engine_byte(b: u8) -> Option<(Engine, Self)> {
        match b {
            1 => Some((Engine::Authenticated, Self::Shared)),
            2 => Some((Engine::Asymmetric, Self::Shared)),
            3 => Some((Engine::Authenticated, Self::SplitHybrid)),
            4 => Some((Engine::Asymmetric, Self::SplitHybrid)),
            _ => None,
        }
    }
}

/// Length of an X25519 public key or shared secret.
const X25519_LEN: usize = 32;

/// Whether `u` is a valid X25519 public key for the notary to have published: canonical, on the
/// curve (not the twist), and not of small order.
fn valid_x25519_public(u: &[u8]) -> bool {
    let Ok(u) = <[u8; 32]>::try_from(u) else { return false };
    let fe = Fe25519::from_bytes_le(&u);
    if fe.to_bytes_le() != u {
        return false;
    }
    WeiPoint::from_montgomery_u(&fe).is_some_and(|p| !p.is_low_order())
}

/// The handshake stage of the split key exchange: party 0 inputs the 256 bits of `K`, party 1
/// the 256 bits of `ss` and then the transcript hash through the `ServerHello` (the seat's input,
/// as [`crate::session::handshake_stage`] takes it, so the stage is built and garbled before the
/// `ClientHello`); bit `b` of byte `i` at `8 i + b`. The circuit computes
/// `HS = HKDF-Extract(early_derived, K || ss)`, then CHTS, SHTS (kept, opened by the caller once
/// every party holds the server flight) and the master secret (kept), in the layout of the shared
/// handshake stage.
///
/// The input layout is that of the Lean program `PqTlsn.Circuit.HandshakeSplit.splitProg`, whose
/// theorem `handshake_split_eval` states that it outputs exactly this. Until its artifact is
/// emitted and pinned, the stage composes the same SHA-256 gadgets as the shared hybrid stage;
/// `tests::split_stage_matches_the_native_key_schedule` checks it against `pqtlsn_crypto`.
#[must_use]
pub fn handshake_stage(cfg: &Config) -> Stage {
    let alg = cfg.suite.hash();
    let hl = alg.out_len();
    let mut b = Builder::new();
    let mut ikm = b.inputs(0, 256);
    ikm.extend(b.inputs(1, 256));
    let hello_hash = b.inputs(1, 8 * hl);
    let id = crate::session::stage_id("handshake-split-hybrid", &[&cfg.group.id().to_be_bytes(), &cfg.suite.id().to_be_bytes()]);
    let salt = gadgets::hmac_key(&mut b, alg, &const_bytes(&tls13::early_derived(alg)));
    let hs = gadgets::hmac(&mut b, &salt, &ikm);
    let hs_key = gadgets::hmac_key(&mut b, alg, &hs);
    let mut keep = gadgets::hkdf_expand_label_bits(&mut b, &hs_key, "c hs traffic", &hello_hash, hl);
    keep.extend(gadgets::hkdf_expand_label_bits(&mut b, &hs_key, "s hs traffic", &hello_hash, hl));
    let derived = gadgets::hkdf_expand_label(&mut b, &hs_key, "derived", &alg.hash(b""), hl);
    let d_key = gadgets::hmac_key(&mut b, alg, &derived);
    keep.extend(gadgets::hmac(&mut b, &d_key, &const_bytes(&vec![0u8; hl])));
    Stage { id, circuit: b.finish(), carried: vec![], outputs: vec![], keep }
}

/// Refuse configurations the split key exchange does not cover.
pub(crate) fn check_config(cfg: &Config) -> Result<()> {
    if cfg.key_exchange != KeyExchange::SplitHybrid {
        return Ok(());
    }
    if cfg.mode.parties() != 2 {
        return Err(MpcError::Protocol("the split-hybrid key exchange is for two parties"));
    }
    if cfg.group != NamedGroup::X25519MlKem768 {
        return Err(MpcError::Protocol("the split-hybrid key exchange needs X25519MLKEM768"));
    }
    if cfg.suite.hash() != pqtlsn_crypto::kdf::HashAlg::Sha256 {
        return Err(MpcError::Protocol("the split-hybrid key exchange is implemented for SHA-256 suites"));
    }
    Ok(())
}

impl EphemeralKeyShare {
    /// This party's half of the split shared secret: the prover's `ML-KEM.Decaps(dk, ct)` (full
    /// FIPS 203, implicit rejection), or the notary's `X25519(x, Y)` with the all-zero check.
    /// Consumes the key.
    pub fn split_half(mut self, server_share: &[u8]) -> Result<[u8; 32]> {
        let ct_len = ML_KEM_768.ct_len();
        if server_share.len() != ct_len + X25519_LEN {
            return Err(MpcError::Malformed("server key share length"));
        }
        if let Some(dk) = self.kem.take() {
            return dk.decapsulate(&server_share[..ct_len]).map_err(|_| MpcError::Malformed("ML-KEM ciphertext"));
        }
        let mut x = self.x25519.take().ok_or(MpcError::Protocol("no key to decapsulate with"))?;
        let ss = x25519::x25519(&x, server_share[ct_len..].try_into().expect("32 bytes"));
        x.zeroize();
        // RFC 7748 section 6.1, RFC 10024 section 4.3: a small-order Y gives the all-zero output.
        if ss == [0; 32] {
            return Err(MpcError::Malformed("server X25519 share has small order"));
        }
        Ok(ss)
    }
}

impl SessionParty {
    /// Split key generation: the prover generates an ML-KEM-768 key, the notary an X25519 key;
    /// both commit to their public halves, then reveal; each checks the other's half. Returns
    /// `ek || X`.
    pub(crate) fn split_keygen(&mut self) -> Result<Vec<u8>> {
        let me = self.party.me();
        let (mine, key) = if me == 0 {
            let dk = DecapsKey::generate(&ML_KEM_768, &mut self.party.prg);
            let mut ek = dk.encapsulation_key().to_vec();
            if self.party.fault == Fault::BadPublicHalf {
                // A coefficient of 4095 >= q: fails the FIPS 203 encapsulation-key check.
                ek[0] = 0xff;
                ek[1] |= 0x0f;
            }
            (ek, EphemeralKeyShare { mlkem: None, x25519: None, kem: Some(dk) })
        } else {
            let x = self.party.prg.seed();
            let public = if self.party.fault == Fault::BadPublicHalf {
                // A point of order 8 (RFC 7748 section 6.1, any X25519 output with it is zero).
                let mut u = [0u8; 32];
                u[..8].copy_from_slice(&[0x5f, 0x9c, 0x95, 0xbc, 0xa3, 0x50, 0x8c, 0x24]);
                u[8..].copy_from_slice(&[
                    0xb1, 0xd0, 0xb1, 0x55, 0x9c, 0x83, 0xef, 0x5b, 0x04, 0x44, 0x5c, 0xc4, 0x58, 0x1c, 0x8e, 0x86, 0xd8, 0x22, 0x4e, 0xdd, 0xd0,
                    0x9f, 0x11, 0x57,
                ]);
                u.to_vec()
            } else {
                x25519::x25519_base(&x).to_vec()
            };
            (public, EphemeralKeyShare { mlkem: None, x25519: Some(x), kem: None })
        };
        // Commit before revealing: neither half is chosen as a function of the other.
        let com = self.party.commit(b"split-keygen", mine)?;
        let all = self.party.reveal(com)?;
        let ek = &all[0];
        if mlkem::validate_ek(&ML_KEM_768, ek).is_err() || ek.len() != ML_KEM_768.ek_len() {
            return Err(MpcError::Cheat { check: Check::PublicInput, peer: Some(0) });
        }
        if !valid_x25519_public(&all[1]) {
            return Err(MpcError::Cheat { check: Check::PublicInput, peer: Some(1) });
        }
        let mut share = ek.clone();
        share.extend_from_slice(&all[1]);
        self.ek_hash = sha3_256(ek);
        self.key = Some(key);
        self.key_generated = true;
        self.client_share = share.clone();
        Ok(share)
    }

    /// The stage inputs of the split handshake: this party's 256 bits of `K` (prover) or `ss`
    /// and the transcript hash (notary). Consumes the key.
    pub(crate) fn split_inputs(&mut self, key: EphemeralKeyShare, server_share: &[u8], hello_hash: &[u8]) -> Result<Vec<u8>> {
        let mut half = key.split_half(server_share)?;
        if self.party.fault == Fault::WrongKeyHalf {
            half[0] ^= 1;
        }
        let mut bits = crate::session::to_bits(&half);
        half.zeroize();
        bits.extend(crate::session::transcript_bits(self.party.me(), hello_hash));
        Ok(bits)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::circuit::{bits_to_bytes, Circuit};
    use crate::session::Mode;
    use pqtlsn_crypto::kdf::{self, hkdf_extract};
    use pqtlsn_crypto::rng::Prg;
    use pqtlsn_crypto::tls13::CipherSuite;

    /// The split stage against the native RFC 8446 schedule on `K || ss`, for random halves:
    /// what the server computes from the same 64 bytes.
    #[test]
    fn split_stage_matches_the_native_key_schedule() {
        let cfg = Config::new(NamedGroup::X25519MlKem768, CipherSuite::ChaCha20Poly1305Sha256, Mode::TwoParty);
        let alg = cfg.suite.hash();
        let mut prg = Prg::new(&[0x51; 32], 0);
        for _ in 0..3 {
            let (k, ss, hh) = (prg.seed(), prg.seed(), prg.seed());
            let st = handshake_stage(&cfg);
            let hs = hkdf_extract(alg, &tls13::early_derived(alg), &[&k[..], &ss[..]].concat());
            let mut want = kdf::derive_secret(alg, &hs, "c hs traffic", &hh);
            want.extend(kdf::derive_secret(alg, &hs, "s hs traffic", &hh));
            want.extend(hkdf_extract(alg, &kdf::derive_secret(alg, &hs, "derived", &alg.hash(b"")), &[0u8; 32]));
            let x: Vec<bool> = [k, ss, hh].iter().flat_map(|h| h.iter().flat_map(|v| (0..8).map(move |j| (v >> j) & 1 == 1))).collect();
            let w = st.circuit.eval(&x);
            let got: Vec<bool> = st.keep.iter().map(|o| Circuit::read(&w, *o)).collect();
            assert_eq!(bits_to_bytes(&got), want);
            // And the schedule the test server uses (`tls13::handshake_secret` on `K || ss`).
            let (chts, shts) = tls13::handshake_traffic_secrets(alg, &tls13::handshake_secret(alg, &[&k[..], &ss[..]].concat()), &hh);
            assert_eq!([chts, shts].concat(), want[..64]);
        }
        println!("split handshake stage: {} AND", handshake_stage(&cfg).circuit.ands);
    }

    #[test]
    fn notary_public_half_checks() {
        let x = [7u8; 32];
        assert!(valid_x25519_public(&x25519::x25519_base(&x)));
        // Order 1, 2 and 8 points, a twist point and a non-canonical encoding are refused.
        let mut zero = [0u8; 32];
        assert!(!valid_x25519_public(&zero));
        zero[0] = 1;
        assert!(!valid_x25519_public(&zero));
        let mut twist = [0u8; 32];
        twist[0] = 2; // u = 2 is not on Curve25519 (2^3 + A 2^2 + 2 is a non-square mod p)
        assert!(!valid_x25519_public(&twist));
        let mut p_plus = [0xff; 32];
        p_plus[0] = 0xee; // p + 1 = 2^255 - 18
        p_plus[31] = 0x7f;
        assert!(!valid_x25519_public(&p_plus));
        assert!(!valid_x25519_public(&[1u8; 31]));
    }

    /// The prover's half is unmodified FIPS 203: a ciphertext with one flipped bit decapsulates
    /// to the implicit-rejection secret, not the encapsulated one.
    #[test]
    fn prover_half_is_full_fips203_decapsulation() {
        let mut prg = Prg::new(&[0x52; 32], 0);
        let dk = DecapsKey::generate(&ML_KEM_768, &mut prg);
        let (ct, k) = mlkem::encapsulate(&ML_KEM_768, dk.encapsulation_key(), &mut prg).unwrap();
        let y = x25519::x25519_base(&prg.seed());
        let share = |dk| EphemeralKeyShare { mlkem: None, x25519: None, kem: Some(dk) };
        let ok = share(DecapsKey::from_bytes(&ML_KEM_768, dk.as_bytes()).unwrap()).split_half(&[&ct[..], &y[..]].concat()).unwrap();
        assert_eq!(ok, k);
        let mut bad = ct.clone();
        bad[100] ^= 1;
        let rej = share(dk).split_half(&[&bad[..], &y[..]].concat()).unwrap();
        assert_ne!(rej, k);
    }

    /// The notary's half is RFC 7748 X25519 and refuses the all-zero output.
    #[test]
    fn notary_half_is_x25519_with_the_all_zero_check() {
        let (x, y) = ([3u8; 32], [4u8; 32]);
        let ct = vec![0u8; ML_KEM_768.ct_len()];
        let share = || EphemeralKeyShare { mlkem: None, x25519: Some(x), kem: None };
        let got = share().split_half(&[&ct[..], &x25519::x25519_base(&y)[..]].concat()).unwrap();
        assert_eq!(got, x25519::x25519(&y, &x25519::x25519_base(&x)));
        let mut low = ct.clone();
        low.extend_from_slice(&[0u8; 32]); // u = 0, order 1 on the curve
        assert!(matches!(share().split_half(&low), Err(MpcError::Malformed(_))));
    }
}
