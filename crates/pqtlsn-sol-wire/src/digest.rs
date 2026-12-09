//! The digests a seat computes from its own view of a session and the chain recomputes from what
//! is revealed to it.

use crate::Keccak;

/// Domain of [`sats_commitment`].
pub const SATS_DOMAIN: &[u8] = b"pqtlsn/sats";
/// Domain of [`pad_commitment`].
pub const PAD_DOMAIN: &[u8] = b"pqtlsn/pad";
/// Domain of [`seat_keys`].
pub const SEAT_KEYS_DOMAIN: &[u8] = b"pqtlsn/seat-keys";
/// Domain of [`server_id`].
pub const SERVER_DOMAIN: &[u8] = b"pqtlsn/server";
/// Domain of [`transcript_id`].
pub const TRANSCRIPT_DOMAIN: &[u8] = b"pqtlsn/transcript";
/// Domain of [`template_digest`].
pub const TEMPLATE_DOMAIN: &[u8] = b"pqtlsn/request-template";
/// Domain of [`share_root`].
pub const SHARES_DOMAIN: &[u8] = b"pqtlsn/shares";

/// `Keccak-256("pqtlsn/sats" || SATS_0)`: the commitment to `server_application_traffic_secret_0`
/// (32 or 48 bytes). The application stage computes it inside the computation (one Keccak-f: the
/// 43- or 59-byte input is shorter than the 136-byte rate) and outputs it to every party; the
/// statement carries it, so a revealed secret is bound by the seats' signatures and nobody has to
/// search for a key under which the records happen to open (neither TLS 1.3 AEAD commits to its
/// key). On-chain the check is one `sol_keccak256` call.
#[must_use]
pub fn sats_commitment<H: Keccak>(h: &H, sats: &[u8]) -> [u8; 32] {
    h.hashv(&[SATS_DOMAIN, sats])
}

/// `Keccak-256("pqtlsn/pad" || pad || salt)`: under chain-ordered release, the commitment to the
/// prover's pad on `SATS_0` (the hash length) and a 32-byte salt it chose, computed in the MPC
/// (`PqTlsn.Circuit.Release.padCommit_eval`) and carried in the statement. The prover posts both
/// with its response commitment; the program refuses them unless they open it, and recovers
/// `SATS_0` as the seats' shares combined, xor the pad.
#[must_use]
pub fn pad_commitment<H: Keccak>(h: &H, pad: &[u8], salt: &[u8; 32]) -> [u8; 32] {
    h.hashv(&[PAD_DOMAIN, pad, salt])
}

/// `Keccak-256("pqtlsn/seat-keys" || d_1 || .. || d_N)` over each seat's key digest
/// (`SHA3-256` of its ML-DSA-87 verification key, what a verifier pins), by seat index: the keys
/// the signing seats held for every seat, so a receipt that carries another key for any index
/// (one seat's key repeated under every index, say) does not verify (sol-review-2 G2).
#[must_use]
pub fn seat_keys<H: Keccak>(h: &H, key_digests: &[[u8; 32]]) -> [u8; 32] {
    assert!(key_digests.len() <= 199, "at most 199 seats");
    let mut parts: [&[u8]; 200] = [&[]; 200];
    parts[0] = SEAT_KEYS_DOMAIN;
    for (p, d) in parts[1..].iter_mut().zip(key_digests) {
        *p = d;
    }
    h.hashv(&parts[..=key_digests.len()])
}

/// `Keccak-256("pqtlsn/server" || len (1) || server_name || SHA-256(SubjectPublicKeyInfo))`: the
/// server as a consumer pins it on-chain, the DNS name together with the key the leaf certificate
/// certifies. A seat writes it from the chain it verified under its own roots; the chain compares
/// it with the pin. Names longer than 255 bytes are not DNS names and give `None`.
#[must_use]
pub fn server_id<H: Keccak>(h: &H, server_name: &[u8], spki_sha256: &[u8; 32]) -> Option<[u8; 32]> {
    let len = u8::try_from(server_name.len()).ok()?;
    Some(h.hashv(&[SERVER_DOMAIN, &[len], server_name, spki_sha256]))
}

/// `Keccak-256("pqtlsn/request-template" || encoded)`: the request every seat checked, over its
/// encoding (`pqtlsn_tls::request::encode_template`: the plaintext with every private byte zeroed,
/// and the private ranges). The statement carries it; a request account stores it, and the program
/// recomputes it from the template's bytes when the request carries them, so a pool prover reads
/// exactly the request the seats will accept.
#[must_use]
pub fn template_digest<H: Keccak>(h: &H, encoded: &[u8]) -> [u8; 32] {
    h.hashv(&[TEMPLATE_DOMAIN, encoded])
}

/// `Keccak-256("pqtlsn/transcript" || hello_hash || handshake_hash || SHTS)`, the three values each
/// the suite's hash length (all three equal length; `None` otherwise). The receipt carries the
/// values themselves for verifiers that want them; the statement carries this digest.
#[must_use]
pub fn transcript_id<H: Keccak>(h: &H, hello_hash: &[u8], handshake_hash: &[u8], shts: &[u8]) -> Option<[u8; 32]> {
    (hello_hash.len() == handshake_hash.len() && handshake_hash.len() == shts.len())
        .then(|| h.hashv(&[TRANSCRIPT_DOMAIN, hello_hash, handshake_hash, shts]))
}

/// `Keccak-256("pqtlsn/shares" || c_1 || .. || c_N)` over every seat's commitment to its share of
/// the padded secret, in seat order.
#[must_use]
pub fn share_root<H: Keccak>(h: &H, commitments: &[[u8; 32]]) -> [u8; 32] {
    // At most 199 seats (`Config::check`); hashed as one slice list without allocating.
    assert!(commitments.len() <= 199, "at most 199 seats");
    let mut parts: [&[u8]; 200] = [&[]; 200];
    parts[0] = SHARES_DOMAIN;
    let n = commitments.len();
    for (p, c) in parts[1..=n].iter_mut().zip(commitments) {
        *p = c;
    }
    h.hashv(&parts[..=n])
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_hash::H;

    #[test]
    fn keccak_is_legacy_padded() {
        // Keccak-256("") as Ethereum and `sol_keccak256` compute it; SHA3-256("") differs.
        let e = H.hash(b"");
        assert_eq!(e[..4], [0xc5, 0xd2, 0x46, 0x01]);
        assert_ne!(e, pqtlsn_crypto::keccak::sha3_256(b""));
    }

    #[test]
    fn server_id_binds_name_and_key() {
        let k = [7u8; 32];
        let a = server_id(&H, b"example.com", &k).unwrap();
        assert_ne!(a, server_id(&H, b"example.co", &k).unwrap());
        assert_ne!(a, server_id(&H, b"example.com", &[8u8; 32]).unwrap());
        assert!(server_id(&H, &[b'a'; 256], &k).is_none());
    }

    #[test]
    fn transcript_and_shares() {
        assert!(transcript_id(&H, &[1; 32], &[2; 32], &[3; 48]).is_none());
        let t = transcript_id(&H, &[1; 32], &[2; 32], &[3; 32]).unwrap();
        assert_ne!(t, transcript_id(&H, &[2; 32], &[1; 32], &[3; 32]).unwrap());
        assert_ne!(share_root(&H, &[[1; 32], [2; 32]]), share_root(&H, &[[2; 32], [1; 32]]));
        assert_eq!(share_root(&H, &[[1; 32]]), H.hashv(&[SHARES_DOMAIN, &[1; 32]]));
    }
}
