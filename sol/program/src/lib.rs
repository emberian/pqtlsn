//! sol-pqtlsn: a Solana program that registers a web request, takes the commitment to the server's
//! encrypted response before anyone on the prover's side can read it, counts the notary seats'
//! Jorts Everyday80 signatures on the session's key schedule, and then opens the response itself:
//! ChaCha20-Poly1305 from record 0, HTTP/1.1 framing, and a JSON pointer or byte range, leaving the
//! value in the request account for any program to read.
//!
//! Zero heap; every frame under 4 KB. Instruction and account layouts are in
//! `pqtlsn_sol_wire::{ix, account}`.
#![cfg_attr(target_os = "solana", no_std)]

pub mod open;

#[cfg(target_os = "solana")]
pub mod chain;
#[cfg(target_os = "solana")]
mod process;

// The panic handler stays with the library: a crate linking it (the probes) uses this one.
#[cfg(target_os = "solana")]
pinocchio::nostd_panic_handler!();
#[cfg(all(target_os = "solana", not(feature = "no-entrypoint")))]
pinocchio::no_allocator!();
#[cfg(all(target_os = "solana", not(feature = "no-entrypoint")))]
pinocchio::program_entrypoint!(process::process, 16);
