//! The one seat's deferred release, from the circuit that computes it to the commitments a
//! statement of kind 2 names.
//!
//! The seat's release is the output of the Lean-emitted `release_masked_h32` (theorem
//! `PqTlsn.Circuit.Release.mask_eval`), instantiated in the application stage on `SATS_0` and the
//! prover's pad (`session::sats_release`). The prover hands the application the pad at the pad
//! commitment the seat signed (`pad_commit_h32`, `PqTlsn.Circuit.Release.padCommit_eval`,
//! checked with `pqtlsn_wire::digest::pad_commitment`), and whoever holds the release and the pad
//! opens the secret against the statement's SATS commitment (`pqtlsn_wire::digest::sats_commitment`).
//! Here the circuit's outputs go through exactly those functions: the circuit's release opens to
//! `SATS_0`; one flipped bit in the release, or in the pad, opens to nothing; and the release
//! alone is not the secret. The digests are the notary's (`pqtlsn-wire`), so the test is too: an
//! application that opens a release (sol-pqtlsn's program) uses the same two functions.

use pqtlsn_crypto::keccak::Keccak256;
use pqtlsn_crypto::rng::Prg;
use pqtlsn_mpc::circuit::bytes_to_bits;
use pqtlsn_mpc::xorand::Program;
use pqtlsn_wire::digest::{pad_commitment, sats_commitment};

/// The length of the secret a deferred session releases (a ChaCha20-Poly1305 session's `SATS_0`).
const MASKED_LEN: usize = 32;

/// `masked xor pad`, if it is the secret `committed` names.
fn open(masked: &[u8; MASKED_LEN], pad: &[u8; MASKED_LEN], committed: &[u8; 32]) -> Option<[u8; MASKED_LEN]> {
    let mut secret = *masked;
    secret.iter_mut().zip(pad).for_each(|(s, p)| *s ^= p);
    (sats_commitment(&Keccak256, &secret) == *committed).then_some(secret)
}

fn bits_to_bytes(b: &[bool]) -> Vec<u8> {
    b.chunks(8).map(|c| c.iter().enumerate().fold(0u8, |a, (i, x)| a | (u8::from(*x) << i))).collect()
}

#[test]
fn the_circuits_release_opens_against_the_statements_commitments() {
    let mut prg = Prg::new(&[0x6d; 32], 0);
    for _ in 0..16 {
        let sats: [u8; MASKED_LEN] = prg.bytes(MASKED_LEN).try_into().unwrap();
        let pad: [u8; MASKED_LEN] = prg.bytes(MASKED_LEN).try_into().unwrap();
        let salt: [u8; 32] = prg.bytes(32).try_into().unwrap();
        // The circuits' inputs as `sats_release` lays them out: SATS_0 then the pad; the pad then
        // the salt.
        let mut x = bytes_to_bits(&sats);
        x.extend(bytes_to_bits(&pad));
        let masked: [u8; MASKED_LEN] = bits_to_bytes(&Program::ReleaseMaskedH32.prog().eval(&x)).try_into().unwrap();
        let mut y = bytes_to_bits(&pad);
        y.extend(bytes_to_bits(&salt));
        let pad_commit: [u8; 32] = bits_to_bytes(&Program::PadCommitH32.prog().eval(&y)).try_into().unwrap();
        // The pad the prover hands over opens the commitment the seat signed.
        assert_eq!(pad_commitment(&Keccak256, &pad, &salt), pad_commit);
        // The circuit's release opens to SATS_0 against the statement's SATS commitment.
        let committed = sats_commitment(&Keccak256, &sats);
        assert_eq!(open(&masked, &pad, &committed), Some(sats));
        // The seat never holds SATS_0, and the release alone opens nothing.
        assert_ne!(masked, sats);
        assert_eq!(open(&masked, &[0; MASKED_LEN], &committed), None);
        // One bit off, in the release or in the pad: nothing opens.
        for at in [0, 7, 31] {
            let mut m = masked;
            m[at] ^= 0x01 << (at % 8);
            assert_eq!(open(&m, &pad, &committed), None, "release bit at byte {at}");
            let mut p = pad;
            p[at] ^= 0x80 >> (at % 8);
            assert_eq!(open(&masked, &p, &committed), None, "pad bit at byte {at}");
        }
    }
}
