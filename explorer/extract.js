// The program's own splitter and extractor (`pqtlsn-sol-extract`, built to wasm from
// `explorer/wasm` by seat/build.sh) run over a decrypted response stream: where each HTTP response
// ends and what each query makes of each one, computed by the same code the program's Open runs,
// for requests whose stored results are gone with their account.

const ENTRY_LEN = 16, ROW_LEN = 136, HEAD_LEN = 16;

/** Loads the module from its bytes. `responses(queries, requests, stream)` walks the application
 *  data `stream` of a request of `requests` requests under its `queries` (196 bytes each), as the
 *  program's Open does: `{ code, whole, splitError, atBoundary, messages }`, `code` 0 unless a
 *  query does not decode (its refusal code, and nothing walked); `whole` the responses read to
 *  their end; `splitError` the splitter's first error code (0 none); `atBoundary` whether the
 *  stream ends between two responses; `messages` each response read to its end, then one the
 *  stream began and did not end, as `{ i, whole, code, query, status, date, values }`: the code of
 *  its first query that did not match (0 when every one did) and that query, the HTTP status and
 *  `Date` (BigInt unix seconds) its query 0's extractor read, and each query's `{ code, kind,
 *  value }`. */
export async function extractor(bytes) {
  const { instance } = await WebAssembly.instantiate(bytes, {});
  const x = instance.exports;
  const mem = () => new Uint8Array(x.memory.buffer);
  return {
    responses(queries, requests, stream) {
      if (!queries.length || queries.some((q) => q.length !== 196)) throw new Error("one to eight queries of 196 bytes");
      if (stream.length > x.input_cap()) throw new Error(`a response of ${stream.length} bytes is more than the extractor holds`);
      queries.forEach((q, k) => mem().set(q, x.queries_ptr() + 196 * k));
      mem().set(stream, x.input_ptr());
      const code = x.responses(queries.length, requests, stream.length);
      if (code) return { code, whole: 0, splitError: 0, atBoundary: false, messages: [] };
      const out = mem();
      const at = x.output_ptr();
      const dv = new DataView(out.buffer, at);
      const n = dv.getUint32(4, true);
      const messages = [];
      for (let i = 0; i < n; i++) {
        const m = HEAD_LEN + i * (ENTRY_LEN + 8 * ROW_LEN);
        const values = queries.map((_, k) => {
          const r = m + ENTRY_LEN + k * ROW_LEN;
          return { code: dv.getUint32(r, true), kind: out[at + r + 4], value: out.slice(at + r + 8, at + r + 8 + out[at + r + 5]) };
        });
        messages.push({ i, whole: (out[at + m + 5] & 1) === 1, firstMatch: (out[at + m + 5] & 2) === 2, code: dv.getUint32(m, true), query: out[at + m + 4], status: dv.getUint16(m + 6, true), date: dv.getBigUint64(m + 8, true), values });
      }
      return { code: 0, whole: dv.getUint32(0, true), splitError: out[at + 8], atBoundary: out[at + 9] === 1, messages };
    },
  };
}
