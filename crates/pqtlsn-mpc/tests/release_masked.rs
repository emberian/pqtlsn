//! The one seat's release, from the circuit that computes it to the check the Solana program runs.
//!
//! The seat's release is the output of the Lean-emitted `release_masked_h32` (theorem
//! `PqTlsn.Circuit.Release.mask_eval`), instantiated in the application stage on `SATS_0` and the
//! prover's pad (`session::sats_release`). The pad goes on-chain at the pad commitment the seat
//! signed (`pad_commit_h32`, `PqTlsn.Circuit.Release.padCommit_eval`; the program checks it with
//! `pqtlsn_sol_wire::digest::pad_commitment`), and the program's `Release` opens the masked secret
//! with `pqtlsn_sol_wire::release::open` against the statement's SATS commitment
//! (`sol/program/src/process.rs`). Here the circuit's outputs go through exactly those functions:
//! the circuit's release opens to `SATS_0`; one flipped bit in the release, or in the pad, opens
//! to nothing; and the release alone is not the secret.

use pqtlsn_crypto::keccak::Keccak256;
use pqtlsn_crypto::rng::Prg;
use pqtlsn_mpc::circuit::bytes_to_bits;
use pqtlsn_mpc::xorand::Program;
use pqtlsn_sol_wire::digest::{pad_commitment, sats_commitment};
use pqtlsn_sol_wire::release::{open, MASKED_LEN};

fn bits_to_bytes(b: &[bool]) -> Vec<u8> {
    b.chunks(8).map(|c| c.iter().enumerate().fold(0u8, |a, (i, x)| a | (u8::from(*x) << i))).collect()
}

#[test]
fn the_circuits_release_opens_under_the_programs_check() {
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
        // The pad the prover posts opens the commitment the seat signed (the program's check).
        assert_eq!(pad_commitment(&Keccak256, &pad, &salt), pad_commit);
        // The circuit's release opens to SATS_0 under the program's check.
        let committed = sats_commitment(&Keccak256, &sats);
        assert_eq!(open(&Keccak256, &masked, &pad, &committed), Some(sats));
        // The seat never holds SATS_0, and the release alone opens nothing.
        assert_ne!(masked, sats);
        assert_eq!(open(&Keccak256, &masked, &[0; MASKED_LEN], &committed), None);
        // One bit off, in the release or in the pad: nothing opens.
        for at in [0, 7, 31] {
            let mut m = masked;
            m[at] ^= 0x01 << (at % 8);
            assert_eq!(open(&Keccak256, &m, &pad, &committed), None, "release bit at byte {at}");
            let mut p = pad;
            p[at] ^= 0x80 >> (at % 8);
            assert_eq!(open(&Keccak256, &masked, &p, &committed), None, "pad bit at byte {at}");
        }
    }
}
