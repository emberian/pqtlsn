//! `pqtlsn_sol_extract`, the code the sol-pqtlsn program reads a response's application data with,
//! exported to the explorer page as a wasm module. The page decrypts a released response from the
//! ledger and asks this module what the program's splitter and extractors make of it: where each
//! HTTP response of the stream ends, and each query's result in each response, as the program's
//! `Open` walks them (`sol/program/src/open.rs`, `OpenState::http` and `end_response`). The same
//! code, so the same answer, for a request whose account (and stored results) is closed.
//!
//! No allocator: the page writes the queries and the application data into fixed buffers and
//! reads the walk from a third.
//!
//! * [`queries_ptr`]: up to [`MAX_QUERIES`] queries of [`Query::SIZE`] bytes, as the request
//!   stores them;
//! * [`input_ptr`], [`input_cap`]: the application data, as the records that count carried it;
//! * [`responses`]`(n_queries, requests, len)`: 0, or the refusal code of the first query that
//!   does not decode; the walk is then at [`output_ptr`] ([`OUTPUT_LEN`] bytes, little-endian):
//!   - `whole u32` (responses read to their end), `messages u32` (entries below: `whole`, and one
//!     more for a response the stream began and did not end), `split_err u8` (the splitter's first
//!     error code, 0 none), `at_boundary u8` (the stream ends between two responses), 6 zero bytes;
//!   - per message, [`MESSAGE_LEN`] bytes: the program's entry (`code u32` of its first query
//!     that did not match, `query u8`, `flags u8` bit 0 the response was read to its end, bit 1 a
//!     query took its value at its first occurrence), but with
//!     the status its query 0's extractor read in the entry's zero `u16`, then `date_unix u64`;
//!     then for each query a result row as the program stores one (`code u32, kind u8, len u8,
//!     zero u16, value [128]`). A message not read to its end has each query's `finish` there, as
//!     the program's conclusion reads it.
#![cfg_attr(target_arch = "wasm32", no_std)]

use core::cell::UnsafeCell;
use pqtlsn_sol_extract::{Error, Extractor, Query, Splitter};
use pqtlsn_sol_wire::account::request::{ENTRY_FIRST_MATCH, ENTRY_LEN, ENTRY_WHOLE, MAX_REQUESTS, RESULT_ROW_LEN};

pub use pqtlsn_sol_wire::account::request::MAX_QUERIES;

/// The largest response a request's buffer holds, with room to spare.
pub const INPUT_CAP: usize = 1 << 17;
/// The walk's head.
pub const HEAD_LEN: usize = 16;
/// One message: its entry, then a row per query.
pub const MESSAGE_LEN: usize = ENTRY_LEN + MAX_QUERIES * RESULT_ROW_LEN;
/// Every response of the longest list, and one the stream began.
pub const MAX_MESSAGES: usize = MAX_REQUESTS + 1;
pub const OUTPUT_LEN: usize = HEAD_LEN + MAX_MESSAGES * MESSAGE_LEN;

struct Buf<const N: usize>(UnsafeCell<[u8; N]>);
// SAFETY: the module is single-threaded (wasm32-unknown-unknown without threads); the page calls
// one export at a time.
unsafe impl<const N: usize> Sync for Buf<N> {}

static QUERIES: Buf<{ MAX_QUERIES * Query::SIZE }> = Buf(UnsafeCell::new([0; MAX_QUERIES * Query::SIZE]));
static INPUT: Buf<INPUT_CAP> = Buf(UnsafeCell::new([0; INPUT_CAP]));
static OUTPUT: Buf<OUTPUT_LEN> = Buf(UnsafeCell::new([0; OUTPUT_LEN]));

#[no_mangle]
pub extern "C" fn queries_ptr() -> *mut u8 {
    QUERIES.0.get().cast()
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

/// Walks the first `len` input bytes, a stream answering `requests` requests (1 to
/// [`MAX_REQUESTS`]), under the first `n_queries` queries (1 to [`MAX_QUERIES`]); the walk is at
/// [`output_ptr`]. 0, or the code of the first query that does not decode (the output zeroed).
#[no_mangle]
pub extern "C" fn responses(n_queries: u32, requests: u32, len: u32) -> u32 {
    // SAFETY: single-threaded (see `Buf`), and no reference to these buffers outlives this call.
    let (q, input, out) = unsafe { (&*QUERIES.0.get(), &*INPUT.0.get(), &mut *OUTPUT.0.get()) };
    let n = (n_queries as usize).clamp(1, MAX_QUERIES);
    *out = [0; OUTPUT_LEN];
    // `Query::decode` validates, as `CreateRequest` did.
    let decode = |k: usize| Query::decode(&q[k * Query::SIZE..(k + 1) * Query::SIZE]);
    let mut queries = match decode(0) {
        Ok(q0) => [q0; MAX_QUERIES],
        Err(e) => return u32::from(e.code()),
    };
    for (k, slot) in queries.iter_mut().enumerate().take(n).skip(1) {
        match decode(k) {
            Ok(x) => *slot = x,
            Err(e) => return u32::from(e.code()),
        }
    }
    walk(&queries[..n], requests.clamp(1, MAX_REQUESTS as u32), input.get(..len as usize).unwrap_or(&[]), out);
    0
}

/// The walk itself, on plain slices (what the host tests call): the stream fed to the splitter,
/// each response's bytes to every query's extractor, finished where the response ends, as the
/// program's `Open` does over the records that count.
pub fn walk(queries: &[Query], requests: u32, mut b: &[u8], out: &mut [u8; OUTPUT_LEN]) {
    *out = [0; OUTPUT_LEN];
    let mut split = Splitter::new();
    let mut ext = [Extractor::new(); MAX_QUERIES];
    let ext = &mut ext[..queries.len()];
    let mut fed = false;
    while !b.is_empty() && split.err == 0 {
        let (msg, end) = match split.feed(b) {
            Ok(Some(n)) => (b.get(..n).unwrap_or(b), true),
            Ok(None) => (b, false),
            Err(Error::TrailingBytes) => break,
            Err(_) => (b, false),
        };
        for (e, q) in ext.iter_mut().zip(queries) {
            let _ = e.feed(q, msg);
        }
        fed = true;
        b = &b[msg.len()..];
        if end {
            put_message(out, split.messages.saturating_sub(1) as usize, queries, ext, true);
            ext.iter_mut().for_each(|e| *e = Extractor::new());
            fed = false;
            if split.messages >= requests {
                split.stop();
            }
        }
    }
    let whole = split.messages;
    let mut messages = whole as usize;
    if fed && messages < MAX_MESSAGES {
        put_message(out, messages, queries, ext, false);
        messages += 1;
    }
    out[..4].copy_from_slice(&whole.to_le_bytes());
    out[4..8].copy_from_slice(&(messages as u32).to_le_bytes());
    out[8] = split.err;
    out[9] = u8::from(split.at_boundary());
}

/// Message `i`'s entry and rows: each extractor finished, the first failing query's code.
fn put_message(out: &mut [u8; OUTPUT_LEN], i: usize, queries: &[Query], ext: &mut [Extractor], whole: bool) {
    let Some(m) = out.get_mut(HEAD_LEN + i * MESSAGE_LEN..HEAD_LEN + (i + 1) * MESSAGE_LEN) else { return };
    let mut first: Option<(u32, u8)> = None;
    for (k, (e, q)) in ext.iter_mut().zip(queries).enumerate() {
        let row = &mut m[ENTRY_LEN + k * RESULT_ROW_LEN..ENTRY_LEN + (k + 1) * RESULT_ROW_LEN];
        match e.finish(q) {
            Ok(o) => {
                row[4] = o.kind;
                row[5] = o.len;
                row[8..8 + o.value().len()].copy_from_slice(o.value());
            }
            Err(err) => {
                let code = u32::from(err.code());
                row[..4].copy_from_slice(&code.to_le_bytes());
                first.get_or_insert((code, k as u8));
            }
        }
    }
    let (code, query) = first.unwrap_or((0, 0));
    let (status, date) = ext.first().map_or((0, 0), |e| (e.status, e.date_unix));
    m[..4].copy_from_slice(&code.to_le_bytes());
    m[4] = query;
    // As the program's entry: a response read whole in which a query took its value at its first
    // occurrence (the extractor skimmed the rest of its body).
    m[5] = if whole { ENTRY_WHOLE | if ext.iter().any(|e| e.skim != 0) { ENTRY_FIRST_MATCH } else { 0 } } else { 0 };
    m[6..8].copy_from_slice(&status.to_le_bytes());
    m[8..16].copy_from_slice(&date.to_le_bytes());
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

    fn entry(out: &[u8; OUTPUT_LEN], i: usize) -> (u32, u8, u8, u16, u64) {
        let m = &out[HEAD_LEN + i * MESSAGE_LEN..];
        (
            u32::from_le_bytes(m[..4].try_into().unwrap()),
            m[4],
            m[5],
            u16::from_le_bytes(m[6..8].try_into().unwrap()),
            u64::from_le_bytes(m[8..16].try_into().unwrap()),
        )
    }

    fn value(out: &[u8; OUTPUT_LEN], i: usize, k: usize) -> &[u8] {
        let r = &out[HEAD_LEN + i * MESSAGE_LEN + ENTRY_LEN + k * RESULT_ROW_LEN..];
        &r[8..8 + usize::from(r[5])]
    }

    #[test]
    fn two_responses_one_cut_and_a_refusal() {
        let q = Query::json(b"application/json", &[Seg::Key(b"result"), Seg::Key(b"unixtime")], TYPE_NUMBER, 4096, true).unwrap();
        let ok = b"HTTP/1.1 200 OK\r\nDate: Thu, 10 Dec 2026 20:20:29 GMT\r\nContent-Type: application/json\r\nContent-Length: 34\r\n\r\n{\"result\":{\"unixtime\":1796934029}}";
        let busy = b"HTTP/1.1 429 Too Many Requests\r\nContent-Length: 2\r\n\r\n{}";
        let mut out = [0u8; OUTPUT_LEN];
        let stream = [&ok[..], busy, &ok[..40]].concat();
        walk(&[q], 3, &stream, &mut out);
        assert_eq!(out[..10], [2, 0, 0, 0, 3, 0, 0, 0, 0, 0], "two whole responses, a third begun, no splitter error, not at a boundary");
        // The query reads to the value's first occurrence (`whole` 0, as every builder makes it):
        // the 200 is read whole and its body after the value counted, not parsed.
        assert_eq!(entry(&out, 0), (0, 0, ENTRY_WHOLE | ENTRY_FIRST_MATCH, 200, 1_796_934_029));
        assert_eq!(value(&out, 0, 0), b"1796934029");
        let (code, query, flags, status, _) = entry(&out, 1);
        assert!(code != 0 && query == 0 && flags == ENTRY_WHOLE && status == 429, "a 429 is a whole response that answers nothing");
        assert_eq!(entry(&out, 2).0, u32::from(Error::Truncated.code()), "the third, cut short, finishes as Truncated");
        assert_eq!(entry(&out, 2).2, 0, "and was not read to its end");
        // The control: the same stream for a list of one ends the splitting after the first
        // response, and the rest is trailing bytes, which feed no extractor.
        walk(&[q], 1, &stream, &mut out);
        assert_eq!(out[..10], [1, 0, 0, 0, 1, 0, 0, 0, Error::TrailingBytes.code(), 0]);
        // Two whole responses for a list of two end at a boundary.
        walk(&[q], 2, &[&ok[..], &ok[..]].concat(), &mut out);
        assert_eq!(out[..10], [2, 0, 0, 0, 2, 0, 0, 0, 0, 0]);
        walk(&[q], 3, &[&ok[..], &ok[..]].concat(), &mut out);
        assert_eq!(out[..10], [2, 0, 0, 0, 2, 0, 0, 0, 0, 1], "two of three, then the stream ends between responses");
    }
}
