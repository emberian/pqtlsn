//! The signed message: the bytes a receipt carries as signed, a [`crate::statement`] followed by the
//! preimages of the digests it holds of variable-length values (`pqtlsn_mpc::quorum::signed_message`
//! writes them). The seats sign only the statement at its head ([`crate::statement::head_of`]);
//! the tail is checked here against the statement's digests, so one format serves a reader of the
//! statement alone and one that wants the server name, the transcript and the share commitments.
//!
//! | kinds | tail after the statement |
//! |---|---|
//! | 1, 2, 4 | `len (1) ‖ server_name ‖ hello_hash ‖ handshake_hash ‖ SHTS ‖ server_key (32) ‖ N × share commitment (32)` |
//! | 3 | `len (1) ‖ server_name ‖ server_key (32) ‖ share commitment (32)` |
//!
//! The three transcript values have the suite's hash length ([`hash_len`]); `N` is the statement's
//! seat count (one for kind 3). `server_key` is SHA-256 of the leaf certificate's
//! SubjectPublicKeyInfo. Parsing allocates nothing.

use crate::digest;
use crate::statement::{self, Statement, StatementError};
use crate::Keccak;

/// The hash length of a TLS 1.3 cipher suite by its id: 48 for `TLS_AES_256_GCM_SHA384`, 32 for
/// `TLS_AES_128_GCM_SHA256` and `TLS_CHACHA20_POLY1305_SHA256`, `None` for any other.
#[must_use]
pub const fn hash_len(suite: u16) -> Option<usize> {
    match suite {
        0x1301 | 0x1303 => Some(32),
        0x1302 => Some(48),
        _ => None,
    }
}

/// The handshake values of a shared statement (kinds 1, 2 and 4), each the suite's hash length.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Transcript<'a> {
    /// `Hash(ClientHello ‖ ServerHello)`.
    pub hello_hash: &'a [u8],
    /// `Hash(ClientHello .. server Finished)`.
    pub handshake_hash: &'a [u8],
    /// `server_handshake_traffic_secret`.
    pub shts: &'a [u8],
}

/// A signed message, parsed: the statement and the values its digests are of.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Signed<'a> {
    pub statement: Statement,
    /// The bytes of the statement at the head, what the seats signed.
    pub signed: &'a [u8],
    /// The DNS name the seats checked the SNI and the certificate against (at most 255 bytes).
    pub server_name: &'a [u8],
    /// SHA-256 of the leaf certificate's SubjectPublicKeyInfo.
    pub server_key: [u8; 32],
    /// The transcript values: `None` exactly for a resumed statement.
    pub transcript: Option<Transcript<'a>>,
    /// Every seat's commitment to its share, 32 bytes each, in seat order.
    pub share_commitments: &'a [u8],
}

/// Why a signed message is refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SignedError {
    /// The statement at the head ([`Statement::from_bytes`]).
    Statement(StatementError),
    /// A suite with no TLS 1.3 hash length.
    Suite,
    /// The tail is not the length the statement's kind, suite and seats give.
    Length,
    /// A digest in the statement is not that of the value the tail carries.
    Digest,
}

impl<'a> Signed<'a> {
    /// Parse exactly the bytes `pqtlsn_mpc::quorum::signed_message` produces: a statement
    /// [`Statement::from_bytes`] accepts, then a tail whose `server_id`, `share_root` and (shared
    /// kinds) `transcript_id` are the statement's.
    pub fn parse<H: Keccak>(h: &H, m: &'a [u8]) -> Result<Self, SignedError> {
        let signed = statement::head_of(m).ok_or(SignedError::Statement(StatementError::Length))?;
        let st = Statement::from_bytes(signed).map_err(SignedError::Statement)?;
        let c = st.core();
        let (hl, seats) = match &st {
            Statement::Shared(s) => (hash_len(c.suite).ok_or(SignedError::Suite)?, usize::from(s.seats)),
            Statement::Resumed(_) => (0, 1),
        };
        let tail = &m[signed.len()..];
        let n = usize::from(*tail.first().ok_or(SignedError::Length)?);
        if tail.len() != 1 + n + 3 * hl + 32 + 32 * seats {
            return Err(SignedError::Length);
        }
        let server_name = &tail[1..1 + n];
        let at = 1 + n;
        let k = at + 3 * hl;
        let mut server_key = [0u8; 32];
        server_key.copy_from_slice(&tail[k..k + 32]);
        let share_commitments = &tail[k + 32..];
        if digest::server_id(h, server_name, &server_key) != Some(c.server_id) || share_root(h, share_commitments) != c.share_root {
            return Err(SignedError::Digest);
        }
        let transcript = match &st {
            Statement::Shared(s) => {
                let t = Transcript { hello_hash: &tail[at..at + hl], handshake_hash: &tail[at + hl..at + 2 * hl], shts: &tail[at + 2 * hl..k] };
                if digest::transcript_id(h, t.hello_hash, t.handshake_hash, t.shts) != Some(s.transcript_id) {
                    return Err(SignedError::Digest);
                }
                Some(t)
            }
            Statement::Resumed(_) => None,
        };
        Ok(Self { statement: st, signed, server_name, server_key, transcript, share_commitments })
    }

    /// The share commitments, one per seat.
    pub fn shares(&self) -> impl Iterator<Item = [u8; 32]> + 'a {
        self.share_commitments.chunks_exact(32).map(|c| {
            let mut o = [0u8; 32];
            o.copy_from_slice(c);
            o
        })
    }
}

/// [`digest::share_root`] over a concatenation of 32-byte commitments.
fn share_root<H: Keccak>(h: &H, concatenated: &[u8]) -> [u8; 32] {
    let mut parts: [&[u8]; 200] = [&[]; 200];
    parts[0] = digest::SHARES_DOMAIN;
    let mut n = 0;
    for (p, c) in parts[1..].iter_mut().zip(concatenated.chunks_exact(32)) {
        *p = c;
        n += 1;
    }
    h.hashv(&parts[..=n])
}

/// The signed message of a statement and its tail values (the inverse of [`Signed::parse`]).
/// `transcript` must be given exactly for a shared statement and `share_commitments` must hold one
/// commitment per seat, or the result does not parse.
#[cfg(feature = "alloc")]
#[must_use]
pub fn encode(
    statement: &Statement,
    server_name: &[u8],
    server_key: &[u8; 32],
    transcript: Option<Transcript<'_>>,
    share_commitments: &[[u8; 32]],
) -> alloc::vec::Vec<u8> {
    let mut v = statement.to_bytes().to_vec();
    v.push(u8::try_from(server_name.len()).expect("a DNS name is at most 253 bytes"));
    v.extend_from_slice(server_name);
    if let Some(t) = transcript {
        v.extend_from_slice(t.hello_hash);
        v.extend_from_slice(t.handshake_hash);
        v.extend_from_slice(t.shts);
    }
    v.extend_from_slice(server_key);
    for c in share_commitments {
        v.extend_from_slice(c);
    }
    v
}

#[cfg(all(test, feature = "alloc"))]
mod tests {
    use super::*;
    use crate::statement::{Core, Release, Shared, ENGINE_AUTHENTICATED};
    use crate::test_hash::H;

    fn sample(shares: &[[u8; 32]]) -> (Statement, Transcript<'static>) {
        let t = Transcript { hello_hash: &[1; 32], handshake_hash: &[2; 32], shts: &[3; 32] };
        let core = Core {
            sid: [3; 32],
            context: [4; 32],
            time_unix: 1_765_000_000,
            group: 0x0202,
            suite: 0x1303,
            server_id: digest::server_id(&H, b"example.com", &[5; 32]).unwrap(),
            template: [8; 32],
            req_commit: [9; 32],
            sats_commit: [7; 32],
            cats_commit: [16; 32],
            seat_keys: [14; 32],
            share_root: digest::share_root(&H, shares),
        };
        let st = Statement::Shared(Shared {
            core,
            engine: ENGINE_AUTHENTICATED,
            binding: 0,
            split: 0,
            seats: shares.len() as u8,
            threshold: shares.len() as u8,
            transcript_id: digest::transcript_id(&H, t.hello_hash, t.handshake_hash, t.shts).unwrap(),
            release: Release::Relayed { resp_commit: [11; 32] },
        });
        (st, t)
    }

    #[test]
    fn a_signed_message_round_trips_and_its_digests_are_checked() {
        let shares = [[21u8; 32], [22; 32]];
        let (st, t) = sample(&shares);
        let m = encode(&st, b"example.com", &[5; 32], Some(t), &shares);
        let p = Signed::parse(&H, &m).unwrap();
        assert_eq!((p.statement, p.server_name, p.server_key, p.transcript), (st, &b"example.com"[..], [5; 32], Some(t)));
        assert_eq!(p.shares().collect::<alloc::vec::Vec<_>>(), shares);
        assert_eq!(p.signed, &st.to_bytes()[..]);
        // Every tail byte is covered by a digest or by the length.
        for i in st.to_bytes().len()..m.len() {
            let mut o = m.clone();
            o[i] ^= 1;
            assert!(Signed::parse(&H, &o).is_err(), "byte {i}");
        }
        assert_eq!(Signed::parse(&H, &m[..m.len() - 1]), Err(SignedError::Length));
        assert_eq!(Signed::parse(&H, &encode(&st, b"example.com", &[5; 32], None, &shares)), Err(SignedError::Length));
    }
}
