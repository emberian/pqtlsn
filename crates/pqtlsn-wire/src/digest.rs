//! The digests a seat computes from its own view of a session and the chain recomputes from what
//! is revealed to it.

use crate::Keccak;

/// Domain of [`sats_commitment`].
pub const SATS_DOMAIN: &[u8] = b"pqtlsn/sats";
/// Domain of [`cats_commitment`].
pub const CATS_DOMAIN: &[u8] = b"pqtlsn/cats";
/// Domain of [`pad_commitment`].
pub const PAD_DOMAIN: &[u8] = b"pqtlsn/pad";
/// Domain of [`masked_commitment`].
pub const MASKED_DOMAIN: &[u8] = b"pqtlsn/masked";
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

/// `Keccak-256("pqtlsn/cats" || CATS_0)`: the commitment to `client_application_traffic_secret_0`
/// (32 or 48 bytes), computed inside the computation by the application stage beside
/// [`sats_commitment`] and carried in the statement. Every request record opens under `CATS_0` or,
/// after a client `KeyUpdate`, under `CATS_1 = HKDF-Expand-Label(CATS_0, "traffic upd", "", Hl)`,
/// which `CATS_0` determines; so a disclosed `CATS_0` that opens this commitment opens the request
/// records on both sides of a key-update split, and nobody has to search for a key under which
/// they happen to open. The prover receives `CATS_0` after the response is committed.
#[must_use]
pub fn cats_commitment<H: Keccak>(h: &H, cats: &[u8]) -> [u8; 32] {
    h.hashv(&[CATS_DOMAIN, cats])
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

/// `Keccak-256("pqtlsn/masked" || masked)`: under sealed release, the commitment to the one seat's
/// release `masked = SATS_0 xor pad` (the hash length), computed in the MPC on the release's own
/// output wires (`PqTlsn.Circuit.Release.maskedCommit_eval`) and carried in the statement in the
/// pad commitment's place. The prover never posts its pad; the program takes the seat's `masked`
/// only if it opens this commitment, and a recipient holding the pad recovers `SATS_0` as
/// `masked xor pad`, which then opens [`sats_commitment`] exactly when the pad is the
/// computation's.
#[must_use]
pub fn masked_commitment<H: Keccak>(h: &H, masked: &[u8]) -> [u8; 32] {
    h.hashv(&[MASKED_DOMAIN, masked])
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

/// Domain of [`requests_digest`] for a list of more than one request.
pub const REQUEST_LIST_DOMAIN: &[u8] = b"pqtlsn/request-list";

/// The digest of a session's list of requests from their [`template_digest`]s, in order: for one
/// request its own digest; for `N` from 2 to [`crate::records::MAX_REQUESTS`],
/// `Keccak-256("pqtlsn/request-list" || u32 N (BE) || d_1 || .. || d_N)`. What the statement's
/// `template` field, a request account's template and every consumer's template check hold.
/// `None` for no digest or more than `MAX_REQUESTS`.
#[must_use]
pub fn requests_digest<H: Keccak>(h: &H, digests: &[[u8; 32]]) -> Option<[u8; 32]> {
    match digests {
        [] => None,
        [one] => Some(*one),
        _ if digests.len() > crate::records::MAX_REQUESTS => None,
        _ => {
            let n = (digests.len() as u32).to_be_bytes();
            let mut parts: [&[u8]; 2 + crate::records::MAX_REQUESTS] = [&[]; 2 + crate::records::MAX_REQUESTS];
            parts[0] = REQUEST_LIST_DOMAIN;
            parts[1] = &n;
            for (p, d) in parts[2..].iter_mut().zip(digests) {
                *p = d;
            }
            Some(h.hashv(&parts[..2 + digests.len()]))
        }
    }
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
    fn the_two_secret_commitments_are_domain_separated() {
        let s = [9u8; 32];
        assert_ne!(sats_commitment(&H, &s), cats_commitment(&H, &s));
        assert_eq!(cats_commitment(&H, &s), H.hashv(&[b"pqtlsn/cats", &s]));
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

    #[test]
    fn a_list_digest_binds_count_and_order_and_a_list_of_one_is_its_request() {
        let (a, b) = ([1u8; 32], [2u8; 32]);
        assert_eq!(requests_digest(&H, &[a]), Some(a));
        let ab = requests_digest(&H, &[a, b]).unwrap();
        assert_eq!(ab, H.hashv(&[REQUEST_LIST_DOMAIN, &2u32.to_be_bytes(), &a, &b]));
        assert_ne!(Some(ab), requests_digest(&H, &[b, a]));
        assert_ne!(Some(ab), requests_digest(&H, &[a, b, b]));
        assert_eq!(requests_digest(&H, &[]), None);
        assert!(requests_digest(&H, &[a; crate::records::MAX_REQUESTS]).is_some());
        assert_eq!(requests_digest(&H, &[a; crate::records::MAX_REQUESTS + 1]), None);
    }
}
