//! sol-pqtlsn's side of a notary session (`pqtlsn-mpc`): what a seat and a prover run beside a
//! session whose release a Solana program orders.
//!
//! * [`chain`]: the chain a seat reads ([`chain::ChainView`], [`chain::RpcChain`]), the request
//!   account it works for, and the rule a seat admits and releases by and the prover commits by
//!   ([`chain::ChainSeat`], [`chain::ChainProver`]: the notary's
//!   [`pqtlsn_mpc::release::DeferredSeat`] and [`pqtlsn_mpc::release::DeferredProver`]).
//! * [`release_key`], [`jorts`], [`signer`]: the seat's release key (Jorts Everyday80), its
//!   journal, and its place in the seat's signer process.
//! * [`soltx`]: the transactions a seat or prover signs and sends, without the Solana SDK;
//!   [`commit`]: the prover's commitment through it.
//! * [`receipt`]: a chain-ordered receipt (statement kind 2) checked against its request account.
//! * [`sol`]: the session directory and release files of the client in another process.
#![forbid(unsafe_code)]

pub mod chain;
pub mod commit;
pub mod jorts;
pub mod receipt;
pub mod release_key;
#[cfg(unix)]
pub mod signer;
pub mod sol;
pub mod soltx;
