//! pqtlsn-feeds (`docs/FEEDS.md`): a Topic is a question asked of a server; a Latest is the
//! newest reading of a topic from one seat, recorded from a FULFILLED sol-pqtlsn request; a
//! Sponsorship pays whoever's request refreshes a listed seat's Latest, a bounty that rises with
//! staleness to a cap; a Tally settles a value fixed once by counting seats; and a SignedValue is
//! a value a source signed itself under keys the seats notarized (idea K).
//!
//! The program reads the base program's accounts and holds no authority over it. It has no
//! admin, no configuration account and is written to be deployed immutable. Layouts, the reading
//! rule and the bounty are in `pqtlsn-feeds-read`, which readers run too.
#![cfg_attr(target_os = "solana", no_std)]

pub mod chain;
pub mod process;

#[cfg(target_os = "solana")]
pinocchio::nostd_panic_handler!();
#[cfg(all(target_os = "solana", not(feature = "no-entrypoint")))]
pinocchio::no_allocator!();
#[cfg(all(target_os = "solana", not(feature = "no-entrypoint")))]
pinocchio::program_entrypoint!(process::process, 25);
