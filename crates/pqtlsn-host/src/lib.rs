//! The functions a host supplies to a pqtlsn seat compiled to `wasm32-unknown-unknown` (a notary
//! seat in a browser tab), behind safe wrappers. This target's `std` has no clock, no randomness,
//! no threads and no sockets; the host (a Web Worker, `seat/web/worker.js`) implements the
//! imports of module `pqtlsn_host`:
//!
//! | import | host side |
//! |---|---|
//! | `now_ms() -> f64` | `performance.now()`: monotonic milliseconds |
//! | `unix_ms() -> f64` | `Date.now()`: milliseconds since the Unix epoch |
//! | `random(ptr, len)` | `crypto.getRandomValues` into `len` bytes at `ptr` |
//! | `link_send(link, ptr, len) -> i32` | queue `len` bytes for peer link `link`; 0 on success |
//! | `link_recv(link, ptr, cap, timeout_ms) -> i32` | block (`Atomics.wait`) up to `timeout_ms` for bytes from `link`; copy at most `cap`; the count, 0 at end of stream, -1 on timeout |
//! | `link_close(link)` | close the link both ways |
//! | `log(ptr, len)` | a UTF-8 line for the page |
//! | `sleep_ms(ms)` | return after `ms` milliseconds (the engine has nothing to do meanwhile) |
//! | `http_post(url_ptr, url_len, body_ptr, body_len) -> i32` | POST the UTF-8 `body` (JSON) to the UTF-8 `url`, wait for the answer; the length of a status-200 body, kept for `http_take`, or -1 |
//! | `http_take(ptr, len)` | copy the body the last `http_post` kept (`len` bytes) to `ptr` |
//! | `chain_release(request_ptr, data_ptr, data_len)` | sign and send a transaction with the program's `Release` instruction (`data`, `ix::release`) for request account `request` (32 bytes); returns at once, the page sends it |
//! | `journal_append(ptr, len) -> i32` | append the UTF-8 line (a newline added) to this seat's release journal in the page's storage and flush it to disk; 0 once it is, -1 if the page holds no journal or the write failed |
//!
//! This is the only crate of a seat with `unsafe` code: the import calls, each passing a pointer
//! and length of a live Rust slice, and getrandom's registration hook. On every other target it is
//! empty.
#![no_std]

#[cfg(all(target_arch = "wasm32", target_os = "unknown"))]
mod imp {
    #[link(wasm_import_module = "pqtlsn_host")]
    extern "C" {
        fn now_ms() -> f64;
        fn unix_ms() -> f64;
        fn random(ptr: *mut u8, len: usize);
        fn link_send(link: u32, ptr: *const u8, len: usize) -> i32;
        fn link_recv(link: u32, ptr: *mut u8, cap: usize, timeout_ms: f64) -> i32;
        fn link_close(link: u32);
        fn log(ptr: *const u8, len: usize);
        fn sleep_ms(ms: f64);
        fn http_post(url_ptr: *const u8, url_len: usize, body_ptr: *const u8, body_len: usize) -> i32;
        fn http_take(ptr: *mut u8, len: usize);
        fn chain_release(request_ptr: *const u8, data_ptr: *const u8, data_len: usize);
        fn journal_append(ptr: *const u8, len: usize) -> i32;
    }

    /// Milliseconds on the host's monotonic clock.
    #[must_use]
    pub fn monotonic_ms() -> f64 {
        // SAFETY: no arguments; the host returns a number.
        unsafe { now_ms() }
    }

    /// Milliseconds since the Unix epoch on the host's wall clock.
    #[must_use]
    pub fn wall_ms() -> f64 {
        // SAFETY: as above.
        unsafe { unix_ms() }
    }

    /// Fill `buf` from the host's cryptographic generator.
    pub fn fill_random(buf: &mut [u8]) {
        // SAFETY: the host writes exactly `buf.len()` bytes at `buf`'s address, inside this
        // module's memory, while `buf` is borrowed mutably.
        unsafe { random(buf.as_mut_ptr(), buf.len()) }
    }

    fn getrandom_hook(buf: &mut [u8]) -> Result<(), getrandom::Error> {
        fill_random(buf);
        Ok(())
    }
    getrandom::register_custom_getrandom!(getrandom_hook);

    /// Hand `bytes` to link `link`. `false`: the link is closed.
    #[must_use]
    pub fn send(link: u32, bytes: &[u8]) -> bool {
        // SAFETY: the host reads `bytes.len()` bytes at `bytes`' address during the call.
        unsafe { link_send(link, bytes.as_ptr(), bytes.len()) == 0 }
    }

    /// What a [`recv`] got.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum Recv {
        /// This many bytes, at the start of the buffer.
        Bytes(usize),
        /// The peer closed the link.
        Closed,
        /// Nothing arrived within the timeout.
        TimedOut,
    }

    /// Wait up to `timeout_ms` for bytes from link `link`, into `buf`.
    pub fn recv(link: u32, buf: &mut [u8], timeout_ms: f64) -> Recv {
        // SAFETY: the host writes at most `buf.len()` bytes at `buf`'s address during the call.
        let n = unsafe { link_recv(link, buf.as_mut_ptr(), buf.len(), timeout_ms) };
        match usize::try_from(n) {
            Ok(0) => Recv::Closed,
            Ok(n) => Recv::Bytes(n.min(buf.len())),
            Err(_) => Recv::TimedOut,
        }
    }

    /// Close link `link` both ways.
    pub fn close(link: u32) {
        // SAFETY: no pointers.
        unsafe { link_close(link) }
    }

    /// One line for the page's log.
    pub fn log_line(line: &str) {
        // SAFETY: the host reads `line.len()` bytes at `line`'s address during the call.
        unsafe { log(line.as_ptr(), line.len()) }
    }

    /// Return after `ms` milliseconds.
    pub fn sleep(ms: f64) {
        // SAFETY: no pointers.
        unsafe { sleep_ms(ms) }
    }

    /// POST `body` to `url` and return the length of the status-200 response body, which
    /// [`take_response`] then copies out; `None` on any failure or another status.
    #[must_use]
    pub fn post(url: &str, body: &str) -> Option<usize> {
        // SAFETY: the host reads `url.len()` and `body.len()` bytes at their addresses during the
        // call.
        let n = unsafe { http_post(url.as_ptr(), url.len(), body.as_ptr(), body.len()) };
        usize::try_from(n).ok()
    }

    /// Copy the body the last [`post`] returned the length of into `buf` (of exactly that length).
    pub fn take_response(buf: &mut [u8]) {
        // SAFETY: the host writes `buf.len()` bytes at `buf`'s address during the call, at most
        // the length it reported.
        unsafe { http_take(buf.as_mut_ptr(), buf.len()) }
    }

    /// Hand the page a `Release` instruction's data for request account `request`, to sign and
    /// send.
    pub fn release(request: &[u8; 32], data: &[u8]) {
        // SAFETY: the host reads 32 bytes at `request` and `data.len()` at `data` during the call.
        unsafe { chain_release(request.as_ptr(), data.as_ptr(), data.len()) }
    }

    /// Append `line` to this seat's release journal in the page's storage, flushed to disk before
    /// this returns. `false`: the page holds no journal, or the write failed.
    #[must_use]
    pub fn journal_line(line: &str) -> bool {
        // SAFETY: the host reads `line.len()` bytes at `line`'s address during the call.
        unsafe { journal_append(line.as_ptr(), line.len()) == 0 }
    }
}

#[cfg(all(target_arch = "wasm32", target_os = "unknown"))]
pub use imp::*;
