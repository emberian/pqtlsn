//! `pqtlsn_sol_extract`, the extractor the sol-pqtlsn program runs over a response's application
//! data, exported to the explorer page as a wasm module. The page decrypts a released response
//! from the ledger and asks this module what the program's extractor makes of it, query by query:
//! the same code, so the same answer, for a request whose account (and stored result) is closed.
//!
//! No allocator: the page writes the query and the response into fixed buffers and reads the
//! result from a third.
//!
//! * [`query_ptr`]: [`Query::SIZE`] bytes, the query as the request stores it;
//! * [`input_ptr`], [`input_cap`]: the response's application data, as the records carried it;
//! * [`extract`]`(len)`: 0 if the query matched, else the extractor's refusal code; the output is
//!   then at [`output_ptr`]: `date_unix u64, body_len u64, kind u8, len u8, value [128]` (LE),
//!   and, whatever the code, `status u16, date u64` (LE): the HTTP status and the `Date` the
//!   extractor read, which the program records beside an unanswered outcome (and a 408 under a
//!   tail shape makes it no answer: `sol/program/src/process.rs`, `conclude`).
#![cfg_attr(target_arch = "wasm32", no_std)]

use core::cell::UnsafeCell;
use pqtlsn_sol_extract::{Extractor, Query, MAX_VALUE};

/// The largest response a request's buffer holds, with room to spare.
pub const INPUT_CAP: usize = 1 << 17;
/// `date_unix (8) || body_len (8) || kind (1) || len (1) || value || status (2) || date (8)`.
pub const OUTPUT_LEN: usize = 8 + 8 + 1 + 1 + MAX_VALUE + 2 + 8;
/// Where `status` and the extractor's `Date` sit in the output.
pub const STATUS_AT: usize = 18 + MAX_VALUE;

struct Buf<const N: usize>(UnsafeCell<[u8; N]>);
// SAFETY: the module is single-threaded (wasm32-unknown-unknown without threads); the page calls
// one export at a time.
unsafe impl<const N: usize> Sync for Buf<N> {}

static QUERY: Buf<{ Query::SIZE }> = Buf(UnsafeCell::new([0; Query::SIZE]));
static INPUT: Buf<INPUT_CAP> = Buf(UnsafeCell::new([0; INPUT_CAP]));
static OUTPUT: Buf<OUTPUT_LEN> = Buf(UnsafeCell::new([0; OUTPUT_LEN]));

#[no_mangle]
pub extern "C" fn query_ptr() -> *mut u8 {
    QUERY.0.get().cast()
}

#[no_mangle]
pub extern "C" fn input_ptr() -> *mut u8 {
    INPUT.0.get().cast()
}

#[no_mangle]
pub extern "C" fn input_cap() -> u32 {
    INPUT_CAP as u32
}

#[no_mangle]
pub extern "C" fn output_ptr() -> *const u8 {
    OUTPUT.0.get().cast()
}

/// Runs the extractor over the first `len` input bytes under the query: 0 and the output on a
/// match, else the refusal code (`pqtlsn_sol_extract::Error`), and the output zeroed.
#[no_mangle]
pub extern "C" fn extract(len: u32) -> u32 {
    // SAFETY: single-threaded (see `Buf`), and no reference to these buffers outlives this call.
    let (q, input, out) = unsafe { (&*QUERY.0.get(), &*INPUT.0.get(), &mut *OUTPUT.0.get()) };
    run(q, input.get(..len as usize).unwrap_or(&[]), out)
}

/// The extraction itself, on plain slices (what the host tests call).
pub fn run(query: &[u8; Query::SIZE], response: &[u8], out: &mut [u8; OUTPUT_LEN]) -> u32 {
    *out = [0; OUTPUT_LEN];
    let q = match Query::decode(query) {
        Ok(q) => q,
        Err(e) => return u32::from(e.code()),
    };
    let mut x = match Extractor::init(&q) {
        Ok(x) => x,
        Err(e) => return u32::from(e.code()),
    };
    // As the program does (`open.rs`): a feed error is sticky, and `finish` returns it.
    let _ = x.feed(&q, response);
    let code = match x.finish(&q) {
        Ok(o) => {
            out[..8].copy_from_slice(&o.date_unix.to_le_bytes());
            out[8..16].copy_from_slice(&o.body_len.to_le_bytes());
            out[16] = o.kind;
            out[17] = o.len;
            out[18..STATUS_AT].copy_from_slice(&o.value);
            0
        }
        Err(e) => u32::from(e.code()),
    };
    out[STATUS_AT..STATUS_AT + 2].copy_from_slice(&x.status.to_le_bytes());
    out[STATUS_AT + 2..].copy_from_slice(&x.date_unix.to_le_bytes());
    code
}

#[cfg(target_arch = "wasm32")]
#[panic_handler]
fn panic(_: &core::panic::PanicInfo<'_>) -> ! {
    core::arch::wasm32::unreachable()
}

#[cfg(test)]
mod tests {
    use super::*;
    use pqtlsn_sol_extract::{Seg, TYPE_NUMBER};

    #[test]
    fn a_json_number_and_a_refusal() {
        let q = Query::json(b"application/json", &[Seg::Key(b"result"), Seg::Key(b"unixtime")], TYPE_NUMBER, 4096, true).unwrap().encode();
        let resp = b"HTTP/1.1 200 OK\r\nDate: Thu, 10 Dec 2026 20:20:29 GMT\r\nContent-Type: application/json\r\nContent-Length: 34\r\n\r\n{\"result\":{\"unixtime\":1796934029}}";
        let mut out = [0u8; OUTPUT_LEN];
        assert_eq!(run(&q, resp, &mut out), 0);
        assert_eq!(&out[18..18 + usize::from(out[17])], b"1796934029");
        assert_eq!(out[16], TYPE_NUMBER);
        assert_eq!(u64::from_le_bytes(out[..8].try_into().unwrap()), 1_796_934_029);
        let mut cut = resp.to_vec();
        cut.truncate(resp.len() - 3);
        assert_eq!(u16::from_le_bytes(out[STATUS_AT..STATUS_AT + 2].try_into().unwrap()), 200);
        assert_ne!(run(&q, &cut, &mut out), 0, "a response cut short is refused");
        assert_eq!(out[..STATUS_AT], [0; STATUS_AT], "no value on a refusal");
        // The status and the Date the program records beside an unanswered outcome, either way.
        assert_eq!(u16::from_le_bytes(out[STATUS_AT..STATUS_AT + 2].try_into().unwrap()), 200);
        assert_eq!(u64::from_le_bytes(out[STATUS_AT + 2..].try_into().unwrap()), 1_796_934_029);
        let timeout =
            b"HTTP/1.1 408 Request Timeout\r\nDate: Thu, 10 Dec 2026 20:20:29 GMT\r\nContent-Type: application/json\r\nContent-Length: 2\r\n\r\n{}";
        assert_ne!(run(&q, timeout, &mut out), 0);
        assert_eq!(u16::from_le_bytes(out[STATUS_AT..STATUS_AT + 2].try_into().unwrap()), 408);
    }
}
