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
//! * [`subscribe`]: wake-ups from the RPC websocket (`programSubscribe`, `accountSubscribe`) for a
//!   client that waits on accounts, with its poll kept as the fallback.
#![forbid(unsafe_code)]

pub mod browser;
pub mod chain;
pub mod commit;
pub mod jorts;
pub mod opening;
pub mod receipt;
pub mod release_key;
#[cfg(unix)]
pub mod signer;
pub mod soltx;
#[cfg(not(all(target_arch = "wasm32", target_os = "unknown")))]
pub mod subscribe;
