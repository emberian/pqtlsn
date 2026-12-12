//! HMAC-SHA-256 and the TLS 1.3 HKDF-Expand-Label (RFC 8446 section 7.1) for outputs of at most
//! one hash block, which is every TLS 1.3 traffic key, IV and secret under SHA-256.

/// A SHA-256 of the concatenation of `parts`. On SBF this is the multi-slice `sol_sha256`
/// syscall, so no part is copied.
pub trait Sha256 {
    fn hashv(&self, parts: &[&[u8]]) -> [u8; 32];
}

/// HMAC-SHA-256 with a key of at most 64 bytes over the concatenation of `msg` (at most 6 parts).
#[must_use]
pub fn hmac<H: Sha256>(h: &H, key: &[u8; 32], msg: &[&[u8]]) -> [u8; 32] {
    let mut ipad = [0x36u8; 64];
    let mut opad = [0x5cu8; 64];
    let mut i = 0;
    while i < 32 {
        ipad[i] ^= key[i];
        opad[i] ^= key[i];
        i += 1;
    }
    // More parts would MAC only a prefix of the message the caller named.
    assert!(msg.len() <= 6, "hmac takes at most 6 message parts");
    let mut parts: [&[u8]; 7] = [&ipad, &[], &[], &[], &[], &[], &[]];
    let n = msg.len();
    parts[1..1 + n].copy_from_slice(msg);
    let inner = h.hashv(&parts[..1 + n]);
    h.hashv(&[&opad, &inner])
}

/// `HKDF-Expand-Label(secret, label, context, out.len())` for `out.len() <= 32` and a label of at
/// most 249 bytes (`"tls13 " || label` fits the one-byte length). Longer requests return `false`
/// and leave `out` untouched.
#[must_use]
pub fn expand_label<H: Sha256>(h: &H, secret: &[u8; 32], label: &[u8], context: &[u8], out: &mut [u8]) -> bool {
    if out.len() > 32 || label.len() > 249 || context.len() > 255 {
        return false;
    }
    let len = (out.len() as u16).to_be_bytes();
    let head = [len[0], len[1], (6 + label.len()) as u8];
    let ctx_len = [context.len() as u8];
    // HKDF-Expand with one output block: T(1) = HMAC(PRK, info || 0x01).
    let t = hmac(h, secret, &[&head, b"tls13 ", label, &ctx_len, context, &[1u8]]);
    out.copy_from_slice(&t[..out.len()]);
    true
}

/// The TLS 1.3 record key and IV of a traffic secret under a SHA-256 suite (RFC 8446 section 7.3):
/// a `K`-byte key, 32 for `TLS_CHACHA20_POLY1305_SHA256` and 16 for `TLS_AES_128_GCM_SHA256`.
#[must_use]
pub fn traffic_key_iv<H: Sha256, const K: usize>(h: &H, secret: &[u8; 32]) -> ([u8; K], [u8; 12]) {
    const { assert!(K <= 32) };
    let mut key = [0u8; K];
    let mut iv = [0u8; 12];
    let ok = expand_label(h, secret, b"key", &[], &mut key) & expand_label(h, secret, b"iv", &[], &mut iv);
    debug_assert!(ok);
    (key, iv)
}

/// The next application traffic secret after a `KeyUpdate` (RFC 8446 section 7.2).
#[must_use]
pub fn next_traffic_secret<H: Sha256>(h: &H, secret: &[u8; 32]) -> [u8; 32] {
    let mut out = [0u8; 32];
    let ok = expand_label(h, secret, b"traffic upd", &[], &mut out);
    debug_assert!(ok);
    out
}
