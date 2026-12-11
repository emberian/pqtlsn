// The program's own extractor (`pqtlsn-sol-extract`, built to wasm from `explorer/wasm` by
// seat/build.sh) run over a decrypted response: what the program concludes for a query, computed
// by the same code, for requests whose stored result is gone with their account.

/** Loads the module from its bytes; `run(query, response)` gives `{ code, dateUnix, bodyLen, kind,
 *  value, status, date }`, code 0 when the query matched (else the extractor's refusal code);
 *  `status` and `date` are the HTTP status and `Date` the extractor read, either way (what the
 *  program records beside an unanswered outcome). */
export async function extractor(bytes) {
  const { instance } = await WebAssembly.instantiate(bytes, {});
  const x = instance.exports;
  const mem = () => new Uint8Array(x.memory.buffer);
  return {
    run(query, response) {
      if (query.length !== 196) throw new Error("a query is 196 bytes");
      if (response.length > x.input_cap()) throw new Error(`a response of ${response.length} bytes is more than the extractor holds`);
      mem().set(query, x.query_ptr());
      mem().set(response, x.input_ptr());
      const code = x.extract(response.length);
      const o = mem().slice(x.output_ptr(), x.output_ptr() + 18 + 128 + 2 + 8);
      const dv = new DataView(o.buffer);
      return { code, dateUnix: dv.getBigUint64(0, true), bodyLen: dv.getBigUint64(8, true), kind: o[16], value: o.slice(18, 18 + o[17]),
        status: dv.getUint16(146, true), date: dv.getBigUint64(148, true) };
    },
  };
}
