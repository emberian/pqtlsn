//! A party's long-term ML-DSA-87 identity, wherever its key is held.
//!
//! Every use of a seat's identity key goes through [`Identity`]: authenticating its sealed links
//! ([`crate::net::Net::secure_links`], context [`LINK_CONTEXT`]) and signing the statement
//! ([`crate::quorum::STATEMENT_CONTEXT`]). The key can be in the process
//! ([`pqtlsn_crypto::mldsa::SigningKey`]) or in a separate signer process
//! ([`crate::signer::RemoteSigner`], Unix only), which signs only those two contexts.

use crate::error::Result;
use pqtlsn_crypto::mldsa;
use pqtlsn_crypto::rng::Prg;

/// The link-authentication context ([`crate::net::Net::secure_links`]).
pub const LINK_CONTEXT: &[u8] = b"pqtlsn/link/v1";

/// A party's long-term ML-DSA-87 identity: its verification key and signatures under it.
pub trait Identity: Send + Sync {
    fn public_key(&self) -> Vec<u8>;
    /// Sign `message` under the ML-DSA-87 context `ctx` (hedged).
    fn sign(&self, message: &[u8], ctx: &[u8]) -> Result<Vec<u8>>;
}

/// The key in this process (the prover, tests, a notary run without a signer).
impl Identity for mldsa::SigningKey {
    fn public_key(&self) -> Vec<u8> {
        mldsa::SigningKey::public_key(self)
    }

    fn sign(&self, message: &[u8], ctx: &[u8]) -> Result<Vec<u8>> {
        Ok(mldsa::SigningKey::sign(self, message, ctx, &mut Prg::from_os()))
    }
}
