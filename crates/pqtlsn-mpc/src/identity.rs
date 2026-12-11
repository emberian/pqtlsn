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
    /// Sign `message` under the ML-DSA-87 context `ctx` (hedged). Under
    /// [`crate::quorum::STATEMENT_CONTEXT`], `message` is a whole statement message and the
    /// signature covers its signed part ([`crate::quorum::signed_part`]).
    fn sign(&self, message: &[u8], ctx: &[u8]) -> Result<Vec<u8>>;
}

/// The key in this process (the prover, tests, a notary run without a signer).
impl Identity for mldsa::SigningKey {
    fn public_key(&self) -> Vec<u8> {
        mldsa::SigningKey::public_key(self)
    }

    fn sign(&self, message: &[u8], ctx: &[u8]) -> Result<Vec<u8>> {
        Ok(mldsa::SigningKey::sign(self, to_sign(message, ctx)?, ctx, &mut Prg::from_os()))
    }
}

/// What a signature under `ctx` covers: under [`crate::quorum::STATEMENT_CONTEXT`] the signed part
/// of a statement message ([`crate::quorum::signed_part`], the fixed statement `H_C`; the rest of
/// the message is its preimage, checked against it when parsed); under any other context the bytes.
pub(crate) fn to_sign<'a>(message: &'a [u8], ctx: &[u8]) -> Result<&'a [u8]> {
    if ctx == crate::quorum::STATEMENT_CONTEXT {
        crate::quorum::SignedMessage::parse(message)?;
        Ok(crate::quorum::signed_part(message).expect("parsed").as_slice())
    } else {
        Ok(message)
    }
}
