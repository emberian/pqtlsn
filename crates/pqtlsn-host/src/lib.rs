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
}

#[cfg(all(target_arch = "wasm32", target_os = "unknown"))]
pub use imp::*;
