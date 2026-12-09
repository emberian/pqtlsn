//! A party's long-term ML-DSA-87 identity, wherever its key is held.
//!
//! Every use of a seat's identity key goes through [`Identity`]: authenticating its sealed links
//! ([`crate::net::Net::secure_links`], context [`LINK_CONTEXT`]) and signing the statement
//! ([`crate::quorum::STATEMENT_CONTEXT`]). The key can be in the process
//! ([`pqtlsn_crypto::mldsa::SigningKey`]) or in a separate signer process
//! ([`crate::signer::RemoteSigner`], Unix only), which signs only those two contexts.

use crate::error::{MpcError, Result};
use pqtlsn_crypto::jorts::JortsKey;
use pqtlsn_crypto::mldsa;
use pqtlsn_crypto::rng::Prg;
use pqtlsn_sol_wire::jorts;
use std::collections::HashMap;
use std::io::Write;
use std::path::Path;
use std::sync::Mutex;

/// The link-authentication context ([`crate::net::Net::secure_links`]).
pub const LINK_CONTEXT: &[u8] = b"pqtlsn/link/v1";

/// A party's long-term ML-DSA-87 identity: its verification key and signatures under it.
pub trait Identity: Send + Sync {
    fn public_key(&self) -> Vec<u8>;
    /// Sign `message` under the ML-DSA-87 context `ctx` (hedged). Under
    /// [`crate::quorum::STATEMENT_CONTEXT`], `message` is a whole statement message and the
    /// signature covers its signed part ([`crate::quorum::signed_part`]).
    fn sign(&self, message: &[u8], ctx: &[u8]) -> Result<Vec<u8>>;

    /// The Jorts Everyday80 public key a Solana program pins for this seat, if it holds one.
    fn jorts_public_key(&self) -> Option<[u8; jorts::PK_LEN]> {
        None
    }

    /// A Jorts Everyday80 signature on the statement digest of `message`
    /// ([`crate::quorum::statement_digest`]), or nothing from a seat without such a key.
    fn sign_jorts(&self, _message: &[u8]) -> Result<Vec<u8>> {
        Ok(Vec::new())
    }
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

/// A seat's identity in this process: its ML-DSA-87 key and, for statements a Solana program
/// consumes, its Jorts Everyday80 key.
pub struct SeatIdentity {
    pub mldsa: mldsa::SigningKey,
    pub jorts: Option<JortsSeat>,
}

impl Identity for SeatIdentity {
    fn public_key(&self) -> Vec<u8> {
        self.mldsa.public_key()
    }

    fn sign(&self, message: &[u8], ctx: &[u8]) -> Result<Vec<u8>> {
        Identity::sign(&self.mldsa, message, ctx)
    }

    fn jorts_public_key(&self) -> Option<[u8; jorts::PK_LEN]> {
        self.jorts.as_ref().map(JortsSeat::public_key)
    }

    fn sign_jorts(&self, message: &[u8]) -> Result<Vec<u8>> {
        self.jorts.as_ref().map_or(Ok(Vec::new()), |j| j.sign(message))
    }
}

/// A Jorts Everyday80 key ([`pqtlsn_crypto::jorts`]) with the journal that keeps it sound: each
/// of its `2^10` leaves signs once, in order, and the leaf is written to the journal (and synced)
/// before the signature leaves this process (plan attack A14). The journal also holds one statement
/// digest per request account: the key signs at most one statement for a request account, so a
/// prover that runs several sessions under one registration gets at most one of them attested
/// (A5). Read back at start, so a restart neither reuses a leaf nor signs a second statement.
pub struct JortsSeat {
    key: JortsKey,
    state: Mutex<JortsState>,
}

struct JortsState {
    next_leaf: u32,
    by_account: HashMap<[u8; 32], [u8; 32]>,
    journal: Option<std::fs::File>,
}

/// The Jorts Everyday80 key of a 32-byte seed: secret seed `Keccak-256("pqtlsn/jorts/sk" ||
/// seed)`, public seed the first 20 bytes of `Keccak-256("pqtlsn/jorts/pk" || seed)`.
#[must_use]
pub fn jorts_key_from_seed(seed: &[u8; 32]) -> JortsKey {
    use pqtlsn_sol_wire::Keccak;
    let h = pqtlsn_crypto::keccak::Keccak256;
    let pk = h.hashv(&[b"pqtlsn/jorts/pk", seed]);
    JortsKey::generate(h.hashv(&[b"pqtlsn/jorts/sk", seed]), pk[..jorts::N].try_into().expect("20 of 32"))
}

fn unhex32(s: &str) -> Option<[u8; 32]> {
    let v: Vec<u8> = (0..s.len()).step_by(2).map(|i| s.get(i..i + 2).and_then(|h| u8::from_str_radix(h, 16).ok())).collect::<Option<_>>()?;
    v.try_into().ok()
}

impl JortsSeat {
    /// `key` with the journal at `journal` (lines `leaf <n> <request account hex> <digest hex>`).
    pub fn new(key: JortsKey, journal: Option<&Path>) -> std::io::Result<Self> {
        let mut st = JortsState { next_leaf: 0, by_account: HashMap::new(), journal: None };
        if let Some(p) = journal {
            if let Ok(text) = std::fs::read_to_string(p) {
                for line in text.lines() {
                    let f: Vec<&str> = line.split(' ').collect();
                    if let ["leaf", n, acct, digest] = f[..] {
                        let bad = || std::io::Error::new(std::io::ErrorKind::InvalidData, "Jorts journal");
                        let n: u32 = n.parse().map_err(|_| bad())?;
                        st.next_leaf = st.next_leaf.max(n + 1);
                        st.by_account.insert(unhex32(acct).ok_or_else(bad)?, unhex32(digest).ok_or_else(bad)?);
                    }
                }
            }
            st.journal = Some(std::fs::OpenOptions::new().create(true).append(true).open(p)?);
        }
        Ok(Self { key, state: Mutex::new(st) })
    }

    /// The key of a 32-byte seed ([`jorts_key_from_seed`]) with its journal: how a seat's
    /// operator keeps it (`pqtlsn notary-key --jorts` prints the public key to pin on-chain).
    pub fn from_seed(seed: &[u8; 32], journal: Option<&Path>) -> std::io::Result<Self> {
        Self::new(jorts_key_from_seed(seed), journal)
    }

    #[must_use]
    pub fn public_key(&self) -> [u8; jorts::PK_LEN] {
        self.key.public_key()
    }

    /// Leaves left.
    #[must_use]
    pub fn remaining(&self) -> u32 {
        self.state.lock().map_or(0, |s| jorts::LEAVES as u32 - s.next_leaf.min(jorts::LEAVES as u32))
    }

    /// Sign the statement digest of `message` (a [`crate::quorum::signed_message`]) with the next
    /// leaf: refused for a second, different statement for the same request account, and when the
    /// leaves are spent. Signing the same statement again uses a new leaf for the same digest, which
    /// reveals nothing new about the key.
    pub fn sign(&self, message: &[u8]) -> Result<Vec<u8>> {
        let m = crate::quorum::SignedMessage::parse(message)?;
        let digest = crate::quorum::statement_digest(message).expect("parsed");
        let account = m.statement.context;
        let mut st = self.state.lock().map_err(|_| MpcError::Protocol("Jorts state"))?;
        if st.by_account.get(&account).is_some_and(|d| *d != digest) {
            return Err(MpcError::Refused("a different statement was already signed for this request account"));
        }
        let leaf = st.next_leaf;
        if leaf as usize >= jorts::LEAVES {
            return Err(MpcError::Refused("the Jorts key's leaves are spent: rotate its root"));
        }
        let hex = |b: &[u8]| b.iter().map(|x| format!("{x:02x}")).collect::<String>();
        if let Some(f) = st.journal.as_mut() {
            writeln!(f, "leaf {leaf} {} {}", hex(&account), hex(&digest))
                .and_then(|()| f.sync_data())
                .map_err(|_| MpcError::Protocol("Jorts journal"))?;
        }
        st.next_leaf = leaf + 1;
        st.by_account.insert(account, digest);
        let mut salt = [0u8; jorts::N];
        Prg::from_os().fill(&mut salt);
        self.key.sign(leaf, &digest, &salt).map(|s| s.to_vec()).ok_or(MpcError::Protocol("Jorts signing"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::quorum::{signed_message, statement_digest, ChainBinding, ReleaseOrder, Statement};
    use pqtlsn_crypto::keccak::Keccak256;
    use pqtlsn_crypto::tls13::{CipherSuite, NamedGroup};

    fn message(account: u8, req: u8) -> Vec<u8> {
        let st = Statement {
            group: NamedGroup::MlKem1024,
            suite: CipherSuite::ChaCha20Poly1305Sha256,
            time_unix: 1,
            server_name: "notary.test".into(),
            hello_hash: vec![1; 32],
            handshake_hash: vec![2; 32],
            server_handshake_traffic_secret: vec![3; 32],
            server_key: [4; 32],
            req_commit: [req; 32],
            resp_ciphertext_commit: [0; 32],
            sats_commitment: [6; 32],
            request_template: [7; 32],
            context: [account; 32],
            release: ReleaseOrder::ChainOrdered,
            chain: ChainBinding::default(),
        };
        signed_message(
            &[9; 32],
            1,
            1,
            crate::session::Engine::Authenticated,
            crate::split_hybrid::KeyExchange::Shared,
            crate::relay::RequestBinding::Prover,
            crate::keyupdate::RequestSplit::Joint,
            &[1],
            &[[8; 32]],
            &st,
        )
    }

    fn verify(pk: &[u8; jorts::PK_LEN], m: &[u8], sig: &[u8]) -> Option<u32> {
        jorts::verify(&Keccak256, pk, &statement_digest(m).unwrap(), sig.try_into().ok()?)
    }

    /// A5 and A14: one statement per request account, and a leaf is never used twice, also across
    /// a restart that reads the journal back.
    #[test]
    fn jorts_seat_signs_one_statement_per_account_and_never_reuses_a_leaf() {
        let path = std::env::temp_dir().join(format!("pqtlsn-jorts-journal-{}", std::process::id()));
        let _ = std::fs::remove_file(&path);
        let key = || JortsKey::generate([5; 32], [6; jorts::N]);
        let seat = JortsSeat::new(key(), Some(&path)).unwrap();
        let pk = seat.public_key();
        let (a, b, c) = (message(1, 1), message(1, 2), message(2, 1));
        let sa = seat.sign(&a).unwrap();
        assert_eq!(verify(&pk, &a, &sa), Some(0));
        // A second statement for the same request account: refused (A5).
        assert!(seat.sign(&b).is_err());
        // The same statement again, or another account: the next leaf.
        assert_eq!(verify(&pk, &a, &seat.sign(&a).unwrap()), Some(1));
        assert_eq!(verify(&pk, &c, &seat.sign(&c).unwrap()), Some(2));
        drop(seat);
        // Restarted from the journal: leaves 0..=2 are spent, account 1 is still bound (A14, A5).
        let seat = JortsSeat::new(key(), Some(&path)).unwrap();
        assert_eq!(seat.remaining(), 1024 - 3);
        assert!(seat.sign(&b).is_err());
        assert_eq!(verify(&pk, &c, &seat.sign(&c).unwrap()), Some(3));
        // Not a statement: refused before any leaf is spent.
        assert!(seat.sign(b"not a statement").is_err());
        assert_eq!(seat.remaining(), 1024 - 4);
        let _ = std::fs::remove_file(&path);
    }
}
