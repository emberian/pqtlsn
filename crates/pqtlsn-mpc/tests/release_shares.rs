//! A quorum's shares from the circuit that computes them to the decoder the Solana program runs.
//!
//! The seats' shares are outputs of the Lean-emitted release program (`release_shares_h32`,
//! theorem `PqTlsn.Circuit.Release.release_eval`), instantiated in the application stage: the
//! polynomial with constant term `SATS_0 xor pad` and the seats' summed coefficients, at the points
//! `1 ..= 16`. The program reconstructs with `pqtlsn_sol_wire::release::reconstruct`, xors the pad
//! posted at `Commit`, checks the result against the statement's SATS commitment, and marks a
//! released share off the polynomial with `interpolate_at` (`sol/program/src/process.rs`,
//! `try_release`). Here the circuit's shares, for `t` in 2 ..= 3 and `n` in `t ..= 5`, go through
//! exactly those functions: every `t`-subset gives the committed secret and finds no honest seat
//! wrong, a share with one bit flipped is found wrong by every subset without it, and a subset
//! holding it does not give the committed secret.

use pqtlsn_crypto::keccak::Keccak256;
use pqtlsn_crypto::rng::Prg;
use pqtlsn_mpc::circuit::bytes_to_bits;
use pqtlsn_mpc::xorand::Program;
use pqtlsn_sol_wire::digest::sats_commitment;
use pqtlsn_sol_wire::release::{interpolate_at, reconstruct, share, SHARE_LEN};

fn bits_to_bytes(b: &[bool]) -> Vec<u8> {
    b.chunks(8).map(|c| c.iter().enumerate().fold(0u8, |a, (i, x)| a | (u8::from(*x) << i))).collect()
}

/// The `t`-subsets of `0..n`, as seat lists.
fn subsets(n: usize, t: usize) -> Vec<Vec<usize>> {
    (0u32..1 << n).filter(|m| m.count_ones() as usize == t).map(|m| (0..n).filter(|k| m & (1 << k) != 0).collect()).collect()
}

#[test]
fn the_circuits_shares_open_under_the_programs_decoder() {
    let mut prg = Prg::new(&[0x6c; 32], 0);
    for t in 2..=3usize {
        for n in t..=5usize {
            let sats: [u8; SHARE_LEN] = prg.bytes(SHARE_LEN).try_into().unwrap();
            let pad: [u8; SHARE_LEN] = prg.bytes(SHARE_LEN).try_into().unwrap();
            let coeffs: Vec<[u8; SHARE_LEN]> = (1..t).map(|_| prg.bytes(SHARE_LEN).try_into().unwrap()).collect();
            // The circuit's input as `sats_release` lays it out: SATS_0, the pad, then
            // coefficients 1 ..= 15, zero from degree t on.
            let mut x = bytes_to_bits(&sats);
            x.extend(bytes_to_bits(&pad));
            for k in 1..16 {
                x.extend(bytes_to_bits(coeffs.get(k - 1).map_or(&[0u8; SHARE_LEN][..], |c| &c[..])));
            }
            let out = bits_to_bytes(&Program::ReleaseSharesH32.prog().eval(&x));
            let shares: Vec<[u8; SHARE_LEN]> = (0..n).map(|k| out[k * SHARE_LEN..(k + 1) * SHARE_LEN].try_into().unwrap()).collect();
            // The clients' sharing (`canned`, the LiteSVM tests) agrees with the circuit's.
            let mut q = sats;
            q.iter_mut().zip(&pad).for_each(|(a, p)| *a ^= p);
            let mut client = vec![[0u8; SHARE_LEN]; n];
            share(&q, &coeffs, &mut client);
            assert_eq!(client, shares, "t {t}, n {n}: the client's sharing is the circuit's");
            let committed = sats_commitment(&Keccak256, &sats);
            let pts = |seats: &[usize], shares: &[[u8; SHARE_LEN]]| -> Vec<(u8, [u8; SHARE_LEN])> {
                seats.iter().map(|k| (*k as u8, shares[*k])).collect()
            };
            // What `try_release` computes from a subset: the secret (shares combined, xor the
            // pad, against the commitment) and the seats it would mark wrong.
            let program = |seats: &[usize], shares: &[[u8; SHARE_LEN]]| -> (bool, Vec<usize>) {
                let p = pts(seats, shares);
                let mut secret = reconstruct(&p).unwrap();
                secret.iter_mut().zip(&pad).for_each(|(s, x)| *s ^= x);
                let wrong = (0..n).filter(|k| !seats.contains(k) && interpolate_at(&p, *k as u8 + 1) != Some(shares[*k])).collect();
                (sats_commitment(&Keccak256, &secret) == committed, wrong)
            };
            for s in subsets(n, t) {
                assert_eq!(program(&s, &shares), (true, vec![]), "t {t}, n {n}, seats {s:?}");
            }
            // One seat's share off by a bit: every subset without it opens and names it; every
            // subset with it fails the commitment.
            for bad in 0..n {
                let mut off = shares.clone();
                off[bad][7] ^= 0x10;
                for s in subsets(n, t) {
                    let (opens, wrong) = program(&s, &off);
                    if s.contains(&bad) {
                        assert!(!opens, "t {t}, n {n}, seats {s:?} hold the wrong share {bad}");
                    } else {
                        assert!(opens && wrong == vec![bad], "t {t}, n {n}, seats {s:?}: wrong {wrong:?}, not [{bad}]");
                    }
                }
            }
            // And the MPC's own decoder (`pqtlsn_mpc::shamir`, which the prover uses) agrees.
            let all: Vec<(u8, Vec<u8>)> = (0..n).map(|k| (pqtlsn_mpc::shamir::eval_point(k), shares[k].to_vec())).collect();
            assert_eq!(pqtlsn_mpc::shamir::reconstruct(&all, t).unwrap(), q.to_vec());
        }
    }
}
