//! The distributed TLS 1.3 client: one protocol for both modes of the notary.
//!
//! Party 0 is the prover; parties `1..=N` are the notary seats. `Mode::TwoParty` is `N = 1`.
//!
//! ```text
//! key generation   rho by joint coin; s, e from CBD_2 inside the sharing (one garbled stage,
//!                  `keygen_stage`); t_hat_i = A_hat s_hat_i + e_hat_i committed, then revealed
//!                  (and X = sum_i x_i B on Wei25519 for the hybrid group)
//! hellos           the prover relays ClientHello and ServerHello; every party checks that they
//!                  carry the joint share, takes the ciphertext from the ServerHello bytes and
//!                  hashes the same bytes; the key share is consumed before any check
//! decapsulation    DecLin: each party's share of w = v - s^T u, locally, then rounded locally
//!                  to k bits (`gadgets::round_share`)
//!   one garbled    Decode: the k-bit sum's top two bits -> message bits m
//!   stage          G: K = SHA3-512(m || H(ek))[0..32], one Keccak-f[1600]
//!                  HKDF-Extract, Derive-Secret: handshake secret, CHTS and SHTS and the master
//!                  secret; the master secret stays shared, CHTS and SHTS open to every party
//! server flight    read by the prover up to the server Finished, relayed to every party, and
//!                  verified by every party itself: the chain, CertificateVerify over the
//!                  transcript it hashed, the server Finished (see `crate::notarize` for why the
//!                  flight need not be committed before CHTS and SHTS open)
//! application keys CATS_0 -> client write key and IV (kept); SATS_0 xor pad, Shamir (t, N)
//!                  shares to the seats, who commit to them; `quorum::sats_commitment` of
//!                  SATS_0 (one Keccak-f) to every party, for the statement
//! request          ChaCha20 keystream xor plaintext, private bytes as the prover's inputs;
//!                  Poly1305 on additive shares of the powers of r
//! response         relayed ciphertext; every party commits to the records it holds
//! release          a seat signs only a statement whose certificate digest and response
//!                  commitment it computed; quorum of ML-DSA-87 receipts, then the shares
//! ```
//!
//! The decapsulation skips the Fujisaki-Okamoto re-encryption. The bare KEM
//! `K = G(m || H(ek))` is not IND-1CCA (Huguenin-Dumittan and Vaudenay, Eurocrypt 2022: one
//! query on a mauled ciphertext returns the challenge key). What makes the skip sound is that
//! TLS 1.3 derives every secret from `K` and the transcript hash, which contains the ciphertext:
//! the `T_H` transform, IND-1CCA from IND-CPA of K-PKE in the ROM and QROM (HDV22; Jiang, Ma,
//! Zhang, Asiacrypt 2023; Zhou, Jiang, Zhao, Asiacrypt 2024; Chen et al., Eurocrypt 2026), with a
//! loss that is provably unavoidable without a confirmation tag. In the MPC this needs two things
//! of every party: it hashes the ciphertext it decapsulates itself (the hello checks above), and
//! it decapsulates at most once per key ([`EphemeralKeyShare`] is consumed by the attempt,
//! whatever its outcome), because a prover that chose the ciphertext and later sees the opened
//! secrets has a multi-bit plaintext-checking oracle. The bound is `PqTlsnGames.ind1cca_le`
//! (`lean-games/`); the one-attempt state is `lean/PqTlsn/OneShotKeyShare.lean`.

use crate::circuit::{const_bytes, Bit, Builder};
use crate::error::Check;
use crate::error::{MpcError, Result};
use crate::gadgets::{self, Bits};
use crate::garble::{Handle, Output, Stage};
use crate::keyupdate::{self, RequestSplit};
use crate::net::{Stats, Traffic};
use crate::party::{all_ok, commitment, local_parties, run_all, AsParty, Fault, Party};
use crate::quorum::{frame_records, response_commitment, server_key_digest, unframe_records, Release, ReleaseOutcome, Statement};
use pqtlsn_crypto::field::{Fe1305, Fe25519};
use pqtlsn_crypto::keccak::{sha3_256, sha3_256_parts};
use pqtlsn_crypto::mldsa;
use pqtlsn_crypto::mlkem::{self, Params, Poly, SecretShare, ML_KEM_1024, ML_KEM_768};
use pqtlsn_crypto::poly1305;
use pqtlsn_crypto::rng::Prg;
use pqtlsn_crypto::tls13::{self, CipherSuite, NamedGroup};
use pqtlsn_crypto::wei25519::{self, WeiPoint};
use pqtlsn_tls::flight::{check_hellos, verify_flight, FlightPolicy};
use pqtlsn_tls::request::{ByteClass, Request};
use pqtlsn_wire::table;
use std::sync::Arc;
use std::time::{Duration, Instant};
use zeroize::Zeroize;

mod config;
mod local;
mod party;
mod stages;

pub use config::*;
pub use local::*;
pub use party::*;
pub use stages::*;

/// One party's share of the client's ephemeral key: an additive share of the ML-KEM secret
/// vector and, for the hybrid group, an additive share of the X25519 scalar.
///
/// The value is consumed by its single decapsulation and wiped when dropped. It is neither
/// `Clone` nor `Copy`, so a second decapsulation does not compile:
///
/// ```
/// # use pqtlsn_mpc::session::EphemeralKeyShare;
/// fn once(share: EphemeralKeyShare, ct: &[u8]) {
///     let _ = share.decapsulate(ct, true);
/// }
/// ```
///
/// ```compile_fail
/// # use pqtlsn_mpc::session::EphemeralKeyShare;
/// fn twice(share: EphemeralKeyShare, ct_a: &[u8], ct_b: &[u8]) {
///     let _ = share.decapsulate(ct_a, true);
///     let _ = share.decapsulate(ct_b, true); // error[E0382]: use of moved value: `share`
/// }
/// ```
///
/// ```compile_fail
/// # use pqtlsn_mpc::session::EphemeralKeyShare;
/// fn duplicate(share: &EphemeralKeyShare) -> EphemeralKeyShare {
///     share.clone() // error[E0599]: no method named `clone`
/// }
/// ```
pub struct EphemeralKeyShare {
    pub(crate) mlkem: Option<SecretShare>,
    pub(crate) x25519: Option<[u8; 32]>,
}

impl Drop for EphemeralKeyShare {
    fn drop(&mut self) {
        // The ML-KEM share wipes itself when dropped.
        if let Some(x) = self.x25519.as_mut() {
            x.zeroize();
        }
    }
}

/// What a consumed key share leaves behind: this party's share of the noisy message polynomial
/// and its X25519 scalar share for the one point multiplication of the hybrid leg.
pub struct DecapsulationShare {
    pub w: Poly,
    pub x25519: Option<[u8; 32]>,
}

impl Drop for DecapsulationShare {
    fn drop(&mut self) {
        self.w.zeroize();
        if let Some(x) = self.x25519.as_mut() {
            x.zeroize();
        }
    }
}

impl EphemeralKeyShare {
    /// The linear, interaction-free half of decapsulation (`DecLin`). Consumes the key share.
    pub fn decapsulate(mut self, ciphertext: &[u8], holds_v: bool) -> Result<DecapsulationShare> {
        let mlkem = self.mlkem.take().expect("present until this, the only consuming method");
        let x25519 = self.x25519.take();
        let w = mlkem::decaps_share(mlkem, ciphertext, holds_v).map_err(|_| MpcError::Malformed("ML-KEM ciphertext"))?;
        Ok(DecapsulationShare { w, x25519 })
    }
}

/// The two handshake traffic secrets, opened to every party at the end of the handshake stage.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HandshakeSecrets {
    /// `client_handshake_traffic_secret` (CHTS).
    pub client: Vec<u8>,
    /// `server_handshake_traffic_secret` (SHTS).
    pub server: Vec<u8>,
}

/// The server flight as every party verified it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FlightOutcome {
    /// `Hash(ClientHello || ServerHello)`.
    pub hello_hash: Vec<u8>,
    /// `Hash(ClientHello .. server Finished)`, the hash the application secrets are derived from.
    pub handshake_hash: Vec<u8>,
    /// `ClientHello .. server Finished`, the transcript the client `Finished` is computed over.
    pub transcript: Vec<u8>,
    /// [`crate::quorum::server_key_digest`] of the verified chain: SHA-256 of the leaf's
    /// SubjectPublicKeyInfo.
    pub server_key: [u8; 32],
    pub certificate_chain: Vec<Vec<u8>>,
}

/// The seam the TLS layer drives: everything a TLS 1.3 client does with key material.
///
/// Every argument is raw wire data. An implementation with several parties hands each byte string
/// from the prover to every other party, and each party derives what it needs from the bytes
/// itself: nothing a party relies on is a value the prover computed.
pub trait HandshakeEngine {
    fn group(&self) -> NamedGroup;
    fn suite(&self) -> CipherSuite;
    /// The `key_share` entry for the ClientHello.
    fn client_key_share(&mut self) -> Result<Vec<u8>>;
    /// The `ClientHello` and `ServerHello` handshake messages as sent and received. Every party
    /// checks that the `ClientHello` carries the jointly generated share and that the
    /// `ServerHello` answers it, takes the ciphertext from the `ServerHello`, hashes the same
    /// bytes into the transcript, and runs the one decapsulation the key share allows. The key
    /// share is consumed whether or not this succeeds. Opens the handshake traffic secrets to
    /// every party; the master secret stays shared.
    fn handshake(&mut self, client_hello: &[u8], server_hello: &[u8]) -> Result<HandshakeSecrets>;
    /// The encrypted records that followed the `ServerHello` up to and including the one that
    /// completes the server `Finished`, as received. Every party verifies the certificate chain,
    /// `CertificateVerify` over the transcript it hashed itself, and the server `Finished`.
    fn server_flight(&mut self, records: &[Vec<u8>]) -> Result<FlightOutcome>;
    /// Derive the application traffic keys from each party's own transcript hash. Returns
    /// [`crate::quorum::sats_commitment`] of `server_application_traffic_secret_0`, which every
    /// party obtains from the computation; nothing else is revealed.
    fn application_keys(&mut self) -> Result<[u8; 32]>;
    /// Check the session's list of requests and encrypt the first: its records (header,
    /// ciphertext, tag each), in the order they go on the wire. Bytes in each request's private
    /// ranges are known to the prover only. Under a key-update split ([`crate::keyupdate`], a list
    /// of one) the records change generation after the `KeyUpdate` record.
    fn encrypt_request(&mut self, requests: &[Request]) -> Result<Vec<Vec<u8>>>;
    /// The record of the list's next request, one per call, `requests.len() - 1` calls after
    /// [`HandshakeEngine::encrypt_request`]: the prover sends each on its clock while the
    /// responses arrive.
    fn next_request(&mut self) -> Result<Vec<u8>>;
    /// `CATS_1` after a key-update split, once the response is committed (for disclosure to a
    /// relying party, who checks it against [`crate::keyupdate::client_update_commitment`]).
    fn client_update_secret(&self) -> Option<Vec<u8>> {
        None
    }
    /// Before the handshake, once the requests are known: let the engine do what of their
    /// encryption needs no key yet ([`SessionParty::garble_request`]: under the asymmetric engine
    /// the first record's stage is garbled, so its tables cross the link while the `ServerHello`
    /// is on its way and not between the client `Finished` and the request). The session then
    /// encrypts this list and no other. Engines with nothing to prepare do nothing.
    fn prepare_request(&mut self, _server_name: &str, _requests: &[Request]) -> Result<()> {
        Ok(())
    }
    /// The commitment to all request records so far, as the seats compute it.
    fn request_commitment(&self) -> [u8; 32];
    /// [`pqtlsn_tls::request::requests_digest`] of the list every party checked; all zero
    /// before a request.
    fn request_template(&self) -> [u8; 32];
    /// The application context fixed before key generation ([`Config::context`]).
    fn context(&self) -> [u8; 32];
    /// When the seats release ([`Config::release`]).
    fn release_order(&self) -> table::Release {
        table::Release::Relayed
    }
    /// The response check the session ran ([`Config::response_check`]): which rule the driver
    /// reads the released records by ([`crate::notarize::open_response`]).
    fn response_check(&self) -> table::Check {
        table::Check::Off
    }
    /// Under deferred release, [`crate::quorum::pad_commitment`] as the application stage output
    /// it.
    fn pad_commitment(&self) -> Option<[u8; 32]> {
        None
    }
    /// Under sealed release, [`pqtlsn_wire::digest::masked_commitment`] of the seat's release as
    /// the application stage output it.
    fn masked_commitment(&self) -> Option<[u8; 32]> {
        None
    }
    /// [`crate::quorum::seat_keys_digest`] of the seats' keys as this party's roster holds them
    /// (none for an engine without seats).
    fn seat_keys(&self) -> [u8; 32] {
        crate::quorum::seat_keys_digest(&[])
    }
    /// The server's encrypted application records, as received and before anyone can read them;
    /// returns their commitment as every party computed it.
    fn response(&mut self, records: &[Vec<u8>]) -> Result<[u8; 32]>;
    /// The most response bytes the session carries ([`Config::max_response_len`], counted as
    /// [`crate::quorum::frame_records`] frames them): the driver reads no more from the server.
    fn max_response_len(&self) -> usize;
    /// The response limit ([`Config::max_response_records`], [`Config::max_response_bytes`]): the
    /// driver stops reading at the first record that crosses it, and keeps that record.
    fn response_limit(&self) -> (u32, u32) {
        (u32::MAX, u32::MAX)
    }
    /// Have the statement signed and obtain `server_application_traffic_secret_0`.
    fn commit_and_release(&mut self, statement: &Statement) -> Result<Release>;
    /// Engines that resume a ticket ([`Engine::Resumption`], [`crate::ClearEngine::resuming`]):
    /// obtain one over `conn`, a fresh connection to the server, and return what the resumption
    /// `ClientHello` offers ([`crate::notarize::notarize_resumed`]). Others: `None`.
    fn ticket(&mut self, _conn: &mut std::net::TcpStream) -> Result<Option<crate::resumption::Resumption>> {
        Ok(None)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::circuit::Circuit;

    fn g_circuit() -> Circuit {
        let mut b = Builder::new();
        let mut m = b.inputs(0, 256);
        m.extend(const_bytes(&[0x5a; 32]));
        let _ = gadgets::sha3_512_short(&mut b, &m);
        b.finish()
    }

    /// Every seat of a quorum computes (design D12: no seats that only check and sign), so a
    /// quorum is at most four seats, and the application stage gives each seat its share
    /// privately: no share leaves the computation masked or public, and a seat that did not
    /// compute holds none.
    #[test]
    fn every_seat_computes_and_a_quorum_is_at_most_four_seats() {
        let base = |seats, threshold| Config::new(NamedGroup::MlKem1024, CipherSuite::ChaCha20Poly1305Sha256, Mode::Quorum { seats, threshold });
        for (seats, t) in [(2, 2), (3, 2), (3, 3), (4, 3), (4, 4)] {
            let cfg = base(seats, t);
            assert!(cfg.check().is_ok(), "{t}-of-{seats}");
            assert_eq!(cfg.computing(), seats + 1);
            let st = application_stage(&cfg, &vec![0; 8 * cfg.suite.hash().out_len()]);
            let to: Vec<Vec<usize>> = st.outputs.iter().take(seats).map(|o| o.to.clone()).collect();
            assert_eq!(to, (1..=seats).map(|j| vec![j]).collect::<Vec<_>>(), "{t}-of-{seats}: each share to its seat alone");
        }
        assert!(base(5, 3).check().is_err(), "six parties would compute");
        assert!(base(16, 9).check().is_err());
    }

    /// The handshake stage (a Lean-emitted program for every group and suite) against the native
    /// RFC 8446 schedule on the message the rounded shares decode to, for every group and hash of
    /// the table and two to five computing parties.
    #[test]
    fn handshake_stage_matches_the_native_key_schedule() {
        use pqtlsn_crypto::kdf::{self, hkdf_extract};
        let mut prg = Prg::new(&[0x7c; 32], 0);
        let modes = [
            Mode::TwoParty,
            Mode::Quorum { seats: 2, threshold: 2 },
            Mode::Quorum { seats: 3, threshold: 2 },
            Mode::Quorum { seats: 4, threshold: 3 },
        ];
        for (group, suite) in [
            (NamedGroup::MlKem1024, CipherSuite::ChaCha20Poly1305Sha256),
            (NamedGroup::MlKem768, CipherSuite::ChaCha20Poly1305Sha256),
            (NamedGroup::X25519MlKem768, CipherSuite::ChaCha20Poly1305Sha256),
            (NamedGroup::MlKem1024, CipherSuite::Aes256GcmSha384),
            (NamedGroup::X25519MlKem768, CipherSuite::Aes256GcmSha384),
        ] {
            for mode in modes {
                let cfg = Config::new(group, suite, mode);
                let (n, alg) = (mode.parties(), suite.hash());
                let k = gadgets::decode_rounding_bits(n).expect("rounded decode");
                let (ekh, hh) = (prg.seed(), alg.hash(&prg.seed()));
                let st = handshake_stage(&cfg, &ekh);
                let rs: Vec<Vec<u64>> = (0..n).map(|_| (0..256).map(|_| prg.below(1 << k)).collect()).collect();
                let mut m = [0u8; 32];
                for i in 0..256 {
                    let s = rs.iter().map(|r| r[i]).sum::<u64>() % (1 << k);
                    if ((s >> (k - 1)) ^ (s >> (k - 2))) & 1 == 1 {
                        m[i / 8] |= 1 << (i % 8);
                    }
                }
                let us: Vec<Fe25519> = if group.has_x25519() { (0..n).map(|_| Fe25519::random(&mut prg)).collect() } else { Vec::new() };
                let mut ss = pqtlsn_crypto::keccak::sha3_512(&[&m[..], &ekh[..]].concat())[..32].to_vec();
                if let Some((u0, rest)) = us.split_first() {
                    ss.extend_from_slice(&rest.iter().fold(*u0, |a, u| a.add(u)).to_bytes_le());
                }
                let hs = hkdf_extract(alg, &tls13::early_derived(alg), &ss);
                let mut want = kdf::derive_secret(alg, &hs, "c hs traffic", &hh);
                want.extend(kdf::derive_secret(alg, &hs, "s hs traffic", &hh));
                let derived = kdf::derive_secret(alg, &hs, "derived", &alg.hash(b""));
                want.extend(hkdf_extract(alg, &derived, &vec![0u8; alg.out_len()]));
                let mut x: Vec<bool> = rs.iter().flat_map(|r| r.iter().flat_map(move |v| (0..k).map(move |j| (v >> j) & 1 == 1))).collect();
                for u in &us {
                    x.extend(u.to_bytes_le().iter().flat_map(|b| (0..8).map(move |j| (b >> j) & 1 == 1)).take(255));
                }
                // Every party inputs the transcript hash, after all the shares: party `p`'s bits at
                // `start + 8 hl p`.
                let start = x.len();
                for _ in 0..n {
                    x.extend(transcript_bits(&hh).into_iter().map(|b| b == 1));
                }
                let w = st.circuit.eval(&x);
                let flags = |w: &[bool]| st.outputs[0].bits.iter().map(|o| Circuit::read(w, *o)).collect::<Vec<bool>>();
                assert_eq!(flags(&w), vec![false; n - 1], "parties that agree raise no flag");
                // A party with another hash: the prover's (compared with seat 1's), seat 1's (with
                // the prover's and every other seat's), the last seat's (with seat 1's).
                for (p, want) in [(0, 0..1), (1, 0..n - 1), (n - 1, n - 2..n - 1)] {
                    let at = start + 8 * alg.out_len() * p + 5;
                    x[at] = !x[at];
                    let got = flags(&st.circuit.eval(&x));
                    assert!(got.iter().enumerate().all(|(i, f)| *f == want.contains(&i)), "party {p} with another hash: {got:?}");
                    x[at] = !x[at];
                }
                let got: Vec<bool> = st.keep.iter().map(|o| Circuit::read(&w, *o)).collect();
                assert_eq!(crate::circuit::bits_to_bytes(&got), want, "{group:?} {suite:?} n {n}");
                println!("handshake {group:?} {suite:?} n {n}: {} AND", st.circuit.ands);
            }
        }
    }

    /// The joint noise of exact key generation is `CBD_2`: every recombined coefficient lies in
    /// `-2..=2`, with frequencies within a few standard deviations of `(1, 4, 6, 4, 1) / 16`.
    #[test]
    fn exact_keygen_noise_is_cbd2_for_two_and_three_parties() {
        for mode in [Mode::TwoParty, Mode::Quorum { seats: 2, threshold: 2 }] {
            let mut cfg = Config::new(NamedGroup::MlKem768, CipherSuite::ChaCha20Poly1305Sha256, mode);
            cfg.seal_links = false;
            let mut s = Session::unprepared(cfg, FlightPolicy::web("notary.test", 0)).unwrap();
            s.setup().unwrap();
            let rho = [3u8; 32];
            let shares = s.phase("noise", |p| p.exact_noise_shares(&rho)).unwrap();
            let q = u32::from(mlkem::Q);
            let mut hist = [0u32; 5];
            for poly in 0..6 {
                for i in 0..256 {
                    let v: u32 = shares.iter().map(|(sv, ev)| u32::from(if poly < 3 { sv[poly][i] } else { ev[poly - 3][i] })).sum::<u32>() % q;
                    let centered = if v > q / 2 { v as i64 - i64::from(q) } else { i64::from(v) };
                    assert!((-2..=2).contains(&centered), "{mode:?}: coefficient {centered}");
                    hist[(centered + 2) as usize] += 1;
                }
            }
            let total = 6.0 * 256.0;
            for (j, w) in [1.0f64, 4.0, 6.0, 4.0, 1.0].iter().enumerate() {
                let expect = total * w / 16.0;
                let sd = (expect * (1.0 - w / 16.0)).sqrt();
                assert!((f64::from(hist[j]) - expect).abs() < 5.0 * sd, "{mode:?}: {hist:?}");
            }
        }
    }

    /// Every refused combination is refused by [`Config::check`] before any party exists, and the
    /// valid neighbour of each passes.
    #[test]
    fn invalid_configurations_are_refused_at_construction() {
        use crate::keyupdate::RequestSplit;
        let p = FlightPolicy::web("notary.test", 0);
        let base = |group, suite, mode| {
            let mut c = Config::new(group, suite, mode);
            c.seal_links = false;
            c
        };
        let chacha = CipherSuite::ChaCha20Poly1305Sha256;
        let two = base(NamedGroup::MlKem768, chacha, Mode::TwoParty);
        let q = |seats, threshold| base(NamedGroup::MlKem768, chacha, Mode::Quorum { seats, threshold });
        let mut deferred_aes = base(NamedGroup::MlKem768, CipherSuite::Aes128GcmSha256, Mode::TwoParty);
        deferred_aes.release = table::Release::Deferred;
        let deferred_aes256 = Config { suite: CipherSuite::Aes256GcmSha384, ..deferred_aes };
        let with = |mut c: Config, f: &dyn Fn(&mut Config)| {
            f(&mut c);
            c
        };
        let refused = [
            q(1, 1),
            q(0, 0),
            q(200, 101),
            q(5, 3),
            q(3, 0),
            q(3, 4),
            q(4, 2),
            with(q(3, 2), &|c| c.wire_seat = Some(0)),
            with(q(3, 2), &|c| c.wire_seat = Some(4)),
            with(two, &|c| c.wire_seat = Some(2)),
            with(q(3, 2), &|c| c.request_split = RequestSplit::KeyUpdate { ask_server: false }),
            with(two, &|c| c.request_split = RequestSplit::KeyUpdate { ask_server: true }),
            with(two, &|c| (c.wire_seat, c.request_split) = (Some(1), RequestSplit::KeyUpdate { ask_server: false })),
            with(two, &|c| (c.engine, c.request_split) = (Engine::Asymmetric, RequestSplit::KeyUpdate { ask_server: false })),
            with(q(3, 2), &|c| c.engine = Engine::Asymmetric),
            with(q(3, 2), &|c| c.engine = Engine::Resumption),
            with(two, &|c| (c.engine, c.suite) = (Engine::Resumption, CipherSuite::Aes128GcmSha256)),
            with(two, &|c| (c.engine, c.request_split) = (Engine::Resumption, RequestSplit::KeyUpdate { ask_server: false })),
            with(two, &|c| c.rho = 129),
            with(two, &|c| (c.engine, c.rho) = (Engine::Asymmetric, 64)),
            with(two, &|c| (c.engine, c.rho) = (Engine::Resumption, 64)),
            // The response check runs in a deferred ChaCha20-Poly1305 or AES-128-GCM session only
            // (its accepted neighbours below).
            with(two, &|c| c.response_check = ResponseCheck::Tags),
            with(two, &|c| c.response_check = ResponseCheck::TagsAndClose),
            with(deferred_aes256, &|c| c.response_check = ResponseCheck::Tags),
            // Deferred release has one seat and a resumed statement has no deferred form.
            with(q(3, 2), &|c| c.release = table::Release::Deferred),
            with(two, &|c| (c.engine, c.release) = (Engine::Resumption, table::Release::Deferred)),
            // A resumed session's notary stands off the connection's path (`ResumptionOffPath`).
            with(two, &|c| (c.engine, c.wire_seat) = (Engine::Resumption, Some(1))),
            // The response check with a split that asks the server to update its keys (F5).
            with(two, &|c| {
                (c.release, c.response_check, c.request_split) =
                    (table::Release::Deferred, ResponseCheck::Tags, RequestSplit::ProverTail { ask_server: true });
            }),
        ];
        for c in refused {
            assert!(c.check().is_err(), "{c:?}");
            assert!(matches!(Session::unprepared(c, p.clone()), Err(MpcError::Protocol(_))), "{c:?}");
        }
        let accepted = [
            two,
            q(2, 2),
            q(3, 2),
            q(4, 3),
            with(two, &|c| c.wire_seat = Some(1)),
            with(q(3, 2), &|c| (c.wire_seat, c.request_split) = (Some(3), RequestSplit::KeyUpdate { ask_server: false })),
            with(two, &|c| c.engine = Engine::Resumption),
            with(two, &|c| c.rho = 128),
            with(two, &|c| c.engine = Engine::Asymmetric),
            with(two, &|c| c.release = table::Release::Deferred),
            // Which suites an application can open is the application's table, not the notary's.
            deferred_aes,
            deferred_aes256,
            with(deferred_aes, &|c| c.response_check = ResponseCheck::Tags),
            with(two, &|c| (c.release, c.response_check) = (table::Release::Deferred, ResponseCheck::Tags)),
            with(two, &|c| (c.release, c.engine, c.response_check) = (table::Release::Deferred, Engine::Asymmetric, ResponseCheck::TagsAndClose)),
        ];
        for c in accepted {
            assert_eq!(c.check(), Ok(()), "{c:?}");
        }
    }

    /// A second response check in a session is refused, whatever the first gave: a re-run would
    /// draw fresh challenges against the same record keys, which the check's bound does not allow.
    #[test]
    fn the_response_check_runs_once_per_session() {
        let mut cfg = Config::new(NamedGroup::X25519MlKem768, CipherSuite::ChaCha20Poly1305Sha256, Mode::TwoParty);
        cfg.seal_links = false;
        cfg.release = table::Release::Deferred;
        cfg.response_check = ResponseCheck::Tags;
        let mut s = Session::unprepared(cfg, FlightPolicy::web("notary.test", 0)).unwrap();
        let p = &mut s.parties[0];
        p.sats_wires = Some(Vec::new());
        // The prover without the records: the first call fails as soon as it has begun.
        assert_eq!(p.check_response(None).unwrap_err(), MpcError::Protocol("the prover holds the response"));
        assert_eq!(p.check_response(Some(&[])).unwrap_err(), MpcError::Refused("the response check runs once per session"));
    }

    /// System read F10: records the application could not commit are refused before the first
    /// check stage, so the seat never works on a response that could not be committed; so is a
    /// deferred response with no application to ask. (What `Seal` takes is the chain
    /// application's: `pqtlsn_sol_seat::chain::sealable`.)
    #[test]
    fn the_response_check_refuses_a_response_the_application_would_not_commit() {
        struct Refusing;
        impl crate::release::DeferredProver for Refusing {
            fn admission(&self, _: &Config, _: &[u8; 32]) -> crate::error::Result<Vec<u8>> {
                Ok(Vec::new())
            }
            fn request(&self, _: &Config, _: &[u8; 32], _: usize) -> crate::error::Result<()> {
                Ok(())
            }
            fn response_admissible(&self, _: &[Vec<u8>]) -> bool {
                false
            }
            fn commit(&self, _: &[u8], _: &[u8], _: &[Vec<u8>], _: &[u8], _: Option<&[u8; 32]>) -> crate::error::Result<()> {
                Ok(())
            }
            fn verdicts(&self) -> &'static [crate::release::Verdict] {
                &[]
            }
        }
        let mut cfg = Config::new(NamedGroup::X25519MlKem768, CipherSuite::ChaCha20Poly1305Sha256, Mode::TwoParty);
        cfg.seal_links = false;
        cfg.release = table::Release::Deferred;
        cfg.response_check = ResponseCheck::Tags;
        let records =
            vec![vec![23, 3, 3, 0, 17, 0x5a, 0x5a, 0x5a, 0x5a, 0x5a, 0x5a, 0x5a, 0x5a, 0x5a, 0x5a, 0x5a, 0x5a, 0x5a, 0x5a, 0x5a, 0x5a, 0x5a]];
        for prover in [None, Some(std::sync::Arc::new(Refusing) as std::sync::Arc<dyn crate::release::DeferredProver>)] {
            let mut s = Session::unprepared(cfg, FlightPolicy::web("notary.test", 0)).unwrap();
            let p = &mut s.parties[0];
            p.sats_wires = Some(Vec::new());
            if let Some(prover) = prover {
                p.set_deferred_prover(prover);
            }
            assert_eq!(p.check_response(Some(&records)).unwrap_err(), MpcError::Refused("a response the application would not commit"));
        }
    }

    /// The gate counts behind the report; `--nocapture` prints the table.
    #[test]
    fn circuit_sizes() {
        let g = g_circuit();
        println!("G {} AND (depth {})", g.ands, g.and_depth());
        assert_eq!(g.and_depth(), 24);
        assert!(g.ands <= 38_400);
        for (group, suite) in [
            (NamedGroup::MlKem1024, CipherSuite::ChaCha20Poly1305Sha256),
            (NamedGroup::X25519MlKem768, CipherSuite::ChaCha20Poly1305Sha256),
            (NamedGroup::MlKem1024, CipherSuite::Aes256GcmSha384),
        ] {
            let cfg = Config::new(group, suite, Mode::TwoParty);
            let hl = suite.hash().out_len();
            let hs = handshake_stage(&cfg, &[1; 32]);
            let ap = application_stage(&cfg, &vec![0; 8 * hl]);
            let rq = request_stage(&cfg, &[0; 352], 0, &[0x41; 135], &[ByteClass::Printable; 135]);
            let tg = &crate::reqtag::sizing_stages(2)[1];
            println!(
                "0x{:04x} / 0x{:04x}: handshake {} AND, application keys {} AND, request(134 B) {} AND, tag {} AND; budget {:?}",
                group.id(),
                suite.id(),
                hs.circuit.ands,
                ap.circuit.ands,
                rq.circuit.ands,
                tg.circuit.ands,
                preprocessing_budget(&cfg)
            );
            // Shamir sharing and the pad are XOR-only: the application stage is all key schedule.
            assert!(ap.circuit.ands > 0 && rq.circuit.ands < 45_000);
        }
    }
}
