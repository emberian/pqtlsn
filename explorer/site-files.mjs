// What the site serves of explorer/ (seat/site.mjs reads exactly these; the tests serve the same):
// the page, the modules it imports, and the layouts and the table of combinations generated from
// the wire crate (combos.json: which requests exist, for every page that offers or explains one).
// Nothing else in the directory is published. test/sources.test.mjs checks this is every module
// the page imports.
export const FILES = ["index.html", "explorer.js", "codec.js", "rpc.js", "crypto.js", "crypto-wasm.js", "tls.js", "history.js", "clusters.js", "words.js", "jorts.js", "sentry.js", "extract.js", "layouts.json", "layouts-sol.json", "combos.json", "pqtlsn_extract.wasm"];
