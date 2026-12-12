//! The explorer's hashes and record openers, from the RustCrypto crates `pqtlsn-crypto` uses
//! (`sha3`, `sha2`, `hmac`, `hkdf`, `chacha20poly1305`, `aes-gcm`): `explorer/crypto.js` calls
//! these instead of carrying its own. `seat/build.sh` builds this crate for wasm32-unknown-unknown
//! and embeds the module's bytes in `explorer/crypto-wasm.js` (so every page that imports the
//! explorer's modules pins them with the module that carries them, and nothing is fetched). No
//! allocator.
//!
//! One I/O buffer ([`crypto_io_ptr`], [`CRYPTO_IO_CAP`] bytes) carries every input and output:
//!
//! * Keccak-256 (`0x01` padding, `sol_keccak256`'s), SHA-256 and HMAC-SHA-256 are incremental, so
//!   a message of any length goes through in buffer-sized pieces: `*_reset` (HMAC: the key in the
//!   buffer), `*_absorb(len)` of the buffer's first `len` bytes, `*_finish` puts the 32-byte digest
//!   at the buffer's start.
//! * [`hkdf_expand_sha256`]`(prk_len, info_len, out_len)`: `prk ‖ info` in, `out_len` bytes out.
//! * [`chacha20poly1305_open`] / [`aes128gcm_open`]`(aad_len, ct_len)`: `key ‖ nonce (12) ‖ tag
//!   (16) ‖ aad ‖ ciphertext` in (a 32- or 16-byte key), the plaintext decrypted in place over the
//!   ciphertext; 1 if the tag holds, 0 (and the ciphertext left as it was) if not.
//!
//! And the response check's commit rule an opened record is judged by (`pqtlsn_wire::check`, the
//! prover's, the notary reader's and the program's own code, not a port): [`check_step`],
//! [`check_updates`], [`check_verdict`] on the rule's state; [`check_key_update`] and
//! [`check_close_notify`] on a record's inner plaintext or an alert's content in the buffer; and
//! [`over_limit`] (`pqtlsn_wire::records::over_limit`) on records' framed lengths in it.

#![cfg_attr(target_arch = "wasm32", no_std)]

use aes_gcm::aead::{AeadInOut, KeyInit};
use core::cell::UnsafeCell;
use hmac::Mac;
use sha2::Digest;

/// The I/O buffer: a TLS record (`2^14 + 256` bytes) with its key, nonce, tag and header fits.
pub const CRYPTO_IO_CAP: usize = 1 << 15;

struct Buf<const N: usize>(UnsafeCell<[u8; N]>);
// SAFETY: the module is single-threaded (wasm32-unknown-unknown without threads); the page calls
// one export at a time.
unsafe impl<const N: usize> Sync for Buf<N> {}

static IO: Buf<CRYPTO_IO_CAP> = Buf(UnsafeCell::new([0; CRYPTO_IO_CAP]));

struct Cell<T>(UnsafeCell<Option<T>>);
// SAFETY: as `Buf`.
unsafe impl<T> Sync for Cell<T> {}

static KECCAK: Cell<sha3::Keccak256> = Cell(UnsafeCell::new(None));
static SHA256: Cell<sha2::Sha256> = Cell(UnsafeCell::new(None));
static HMAC: Cell<hmac::Hmac<sha2::Sha256>> = Cell(UnsafeCell::new(None));

/// The buffer and a hash state, for the length of one export call.
fn with<T, R>(cell: &Cell<T>, f: impl FnOnce(&mut [u8; CRYPTO_IO_CAP], &mut Option<T>) -> R) -> R {
    // SAFETY: single-threaded (see `Buf`); neither reference outlives this call.
    let (io, state) = unsafe { (&mut *IO.0.get(), &mut *cell.0.get()) };
    f(io, state)
}

fn io() -> &'static mut [u8; CRYPTO_IO_CAP] {
    // SAFETY: single-threaded (see `Buf`); the caller holds it for one export call only.
    unsafe { &mut *IO.0.get() }
}

#[no_mangle]
pub extern "C" fn crypto_io_ptr() -> *mut u8 {
    IO.0.get().cast()
}

#[no_mangle]
pub extern "C" fn crypto_io_cap() -> u32 {
    CRYPTO_IO_CAP as u32
}

macro_rules! hash_exports {
    ($cell:ident, $absorb:ident, $finish:ident) => {
        /// Absorbs the buffer's first `len` bytes (0 if `len` is past the buffer or no reset came first).
        #[no_mangle]
        pub extern "C" fn $absorb(len: u32) -> u32 {
            with(&$cell, |io, s| match (s.as_mut(), io.get(..len as usize)) {
                (Some(h), Some(m)) => {
                    Absorb::update(h, m);
                    1
                }
                _ => 0,
            })
        }

        /// The digest at the buffer's start (0 if no reset came first).
        #[no_mangle]
        pub extern "C" fn $finish() -> u32 {
            with(&$cell, |io, s| match s.take() {
                Some(h) => {
                    io[..32].copy_from_slice(&h.finalize_fixed_digest());
                    1
                }
                None => 0,
            })
        }
    };
}

/// `finalize` under one name for the three hash states.
trait Fixed {
    fn finalize_fixed_digest(self) -> [u8; 32];
}
impl Fixed for sha3::Keccak256 {
    fn finalize_fixed_digest(self) -> [u8; 32] {
        Digest::finalize(self).into()
    }
}
impl Fixed for sha2::Sha256 {
    fn finalize_fixed_digest(self) -> [u8; 32] {
        Digest::finalize(self).into()
    }
}
impl Fixed for hmac::Hmac<sha2::Sha256> {
    fn finalize_fixed_digest(self) -> [u8; 32] {
        self.finalize().into_bytes().into()
    }
}

/// `update` under one name for the three hash states.
trait Absorb {
    fn update(&mut self, m: &[u8]);
}
impl Absorb for sha3::Keccak256 {
    fn update(&mut self, m: &[u8]) {
        Digest::update(self, m);
    }
}
impl Absorb for sha2::Sha256 {
    fn update(&mut self, m: &[u8]) {
        Digest::update(self, m);
    }
}
impl Absorb for hmac::Hmac<sha2::Sha256> {
    fn update(&mut self, m: &[u8]) {
        Mac::update(self, m);
    }
}

#[no_mangle]
pub extern "C" fn keccak256_reset() {
    with(&KECCAK, |_, s| *s = Some(<sha3::Keccak256 as Digest>::new()));
}

#[no_mangle]
pub extern "C" fn sha256_reset() {
    with(&SHA256, |_, s| *s = Some(<sha2::Sha256 as Digest>::new()));
}

hash_exports!(KECCAK, keccak256_absorb, keccak256_finish);
hash_exports!(SHA256, sha256_absorb, sha256_finish);
hash_exports!(HMAC, hmac_sha256_absorb, hmac_sha256_finish);

/// HMAC-SHA-256 keyed by the buffer's first `key_len` bytes (0 if past the buffer).
#[no_mangle]
pub extern "C" fn hmac_sha256_reset(key_len: u32) -> u32 {
    with(&HMAC, |io, s| match io.get(..key_len as usize) {
        Some(k) => {
            *s = Some(<hmac::Hmac<sha2::Sha256> as KeyInit>::new_from_slice(k).expect("HMAC takes any key length"));
            1
        }
        None => 0,
    })
}

/// HKDF-Expand (RFC 5869) over SHA-256 of `prk ‖ info` in the buffer, `out_len` bytes to the
/// buffer's start: 1, or 0 for a PRK shorter than 32 bytes, an output over `255 * 32` bytes or
/// lengths past the buffer.
#[no_mangle]
pub extern "C" fn hkdf_expand_sha256(prk_len: u32, info_len: u32, out_len: u32) -> u32 {
    let (p, i, o) = (prk_len as usize, info_len as usize, out_len as usize);
    let io = io();
    if p + i > CRYPTO_IO_CAP || o > CRYPTO_IO_CAP {
        return 0;
    }
    let Ok(h) = hkdf::Hkdf::<sha2::Sha256>::from_prk(&io[..p]) else { return 0 };
    let mut out = [0u8; 255 * 32];
    let Some(out) = out.get_mut(..o) else { return 0 };
    if h.expand(&io[p..p + i], out).is_err() {
        return 0;
    }
    io[..o].copy_from_slice(out);
    1
}

/// Opens `key (K) ‖ nonce ‖ tag ‖ aad ‖ ct` in the buffer with `A`, in place.
fn open<A: KeyInit + AeadInOut, const K: usize>(aad_len: u32, ct_len: u32) -> u32 {
    let (a, c) = (aad_len as usize, ct_len as usize);
    let io = io();
    let at = K + 12 + 16;
    if at + a + c > CRYPTO_IO_CAP {
        return 0;
    }
    let (head, rest) = io.split_at_mut(at);
    let (aad, ct) = rest[..a + c].split_at_mut(a);
    let cipher = A::new_from_slice(&head[..K]).expect("key length");
    let nonce = aead_nonce::<A>(&head[K..K + 12]);
    let tag = aead_tag::<A>(&head[K + 12..at]);
    u32::from(cipher.decrypt_inout_detached(&nonce, aad, ct.into(), &tag).is_ok())
}

fn aead_nonce<A: AeadInOut>(b: &[u8]) -> aes_gcm::aead::Nonce<A> {
    aes_gcm::aead::Nonce::<A>::try_from(b).expect("12-byte nonce")
}

fn aead_tag<A: AeadInOut>(b: &[u8]) -> aes_gcm::aead::Tag<A> {
    aes_gcm::aead::Tag::<A>::try_from(b).expect("16-byte tag")
}

/// ChaCha20-Poly1305 (RFC 8439) open in place; see the module.
#[no_mangle]
pub extern "C" fn chacha20poly1305_open(aad_len: u32, ct_len: u32) -> u32 {
    open::<chacha20poly1305::ChaCha20Poly1305, 32>(aad_len, ct_len)
}

/// AES-128-GCM open in place; see the module.
#[no_mangle]
pub extern "C" fn aes128gcm_open(aad_len: u32, ct_len: u32) -> u32 {
    open::<aes_gcm::Aes128Gcm, 16>(aad_len, ct_len)
}

/// `pqtlsn_wire::check::step` (booleans as 0 or 1): the rule's next state.
#[no_mangle]
pub extern "C" fn check_step(rule: u32, index: u32, tag_ok: u32, last: u32, close_notify: u32, key_update: u32) -> u32 {
    pqtlsn_wire::check::step(rule, index, tag_ok != 0, last as u8, close_notify != 0, key_update != 0)
}

/// `pqtlsn_wire::check::updates`: 1 if the record just judged moves the server to its next secret.
#[no_mangle]
pub extern "C" fn check_updates(rule: u32) -> u32 {
    u32::from(pqtlsn_wire::check::updates(rule))
}

/// `pqtlsn_wire::check::verdict` (`over` as 0 or 1): the refusal code, or 0 for none (no verdict
/// code is 0: each carries its kind, 1 to 6, in its low byte).
#[no_mangle]
pub extern "C" fn check_verdict(rule: u32, records: u32, check: u32, over: u32) -> u32 {
    pqtlsn_wire::check::verdict(rule, records, check as u8, over != 0).unwrap_or(0)
}

/// `pqtlsn_wire::check::key_update` of the buffer's first `len` bytes (a record's inner
/// plaintext): 1 or 0.
#[no_mangle]
pub extern "C" fn check_key_update(len: u32) -> u32 {
    io().get(..len as usize).map_or(0, |b| u32::from(pqtlsn_wire::check::key_update(b)))
}

/// `pqtlsn_wire::check::close_notify` of the buffer's first `len` bytes (an alert's content): 1
/// or 0.
#[no_mangle]
pub extern "C" fn check_close_notify(len: u32) -> u32 {
    io().get(..len as usize).map_or(0, |b| u32::from(pqtlsn_wire::check::close_notify(b)))
}

/// `pqtlsn_wire::records::over_limit` of `n` framed record lengths, little-endian `u32`s at the
/// buffer's start: 0 within, 1 past, `2 + at` crossed at record `at`; `u32::MAX` if `n` lengths
/// do not fit the buffer.
#[no_mangle]
pub extern "C" fn over_limit(n: u32, max_records: u32, max_bytes: u32) -> u32 {
    use pqtlsn_wire::records::Over;
    let Some(lens) = io().get(..(n as usize).saturating_mul(4)) else { return u32::MAX };
    let lens = lens.chunks_exact(4).map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]) as usize);
    match pqtlsn_wire::records::over_limit(lens, max_records, max_bytes) {
        Over::Within => 0,
        Over::Past => 1,
        Over::Crossed { at } => at.saturating_add(2),
    }
}

#[cfg(target_arch = "wasm32")]
#[panic_handler]
fn panic(_: &core::panic::PanicInfo<'_>) -> ! {
    core::arch::wasm32::unreachable()
}
