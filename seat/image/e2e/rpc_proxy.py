#!/usr/bin/env python3
"""A TLS-terminating JSON-RPC proxy in front of a local validator: one of the "RPC providers on
distinct hosts" an attested seat reads the chain through, and the host's hand on that path.

    rpc_proxy.py --listen 0.0.0.0:18443 --cert leaf.pem --key leaf.key --rogue-cert r.pem --rogue-key r.key \
                 --upstream http://127.0.0.1:28899 --control ctl.json --log proxy.jsonl --pid-file proxy.pid

The control file (JSON, read again on every request, so a harness flips a proxy's behaviour while it
runs) says what this provider does:

  {"mode": "honest"}   forward every call to --upstream;
  {"mode": "lie"}      forward, but a request account (its layout's magic) that is committed
                       comes back with a statement digest nobody committed (0x66 * 32): a forged
                       commitment;
  {"mode": "mitm"}     present --rogue-cert, a certificate under a CA the seat does not pin (the
                       host intercepting TLS); a connection made before, under the honest
                       certificate, is reset at its next call (the host cannot enter a TLS session,
                       but it can end one), so every call meets the interception; calls over the
                       rogue certificate are forwarded, but a pinned client never gets that far;
  {"mode": "collude", "fork": "http://127.0.0.1:PORT"}
                       the host owns this provider and shows a whole consistent false chain: every
                       call is answered by the host's own validator ("fork", with the same program,
                       seat and request), except getGenesisHash, answered with the real cluster's;
  {"mode": "hold", "hold_s": N}
                       forward every call, a sendTransaction only after holding it N seconds (a
                       slow path for a client's transactions: the prover's, so that its commitment
                       lands well after a moment the harness chooses);
  {"mode": "down"}     close every connection.

TLS is OpenSSL's (3.5+), whose default groups include X25519MLKEM768, the one group pqtlsn's client
offers. With --plain the proxy serves plain HTTP on a loopback address instead (for a client on this
host, such as the colluding prover). Every call is logged as a JSON line (mode, method, and a sent
transaction's bytes).
"""
import argparse
import base64
import http.server
import json
import os
import socketserver
import ssl
import sys
import threading
import time
import urllib.request

# The request account's magic, offsets and state from the wire crate's generated layouts
# (explorer/layouts.json, `cargo run -q -p pqtlsn-sol-wire --example layouts -- --json`).
with open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "..", "explorer", "layouts.json")) as _f:
    _L = json.load(_f)
_AT = {f["name"]: f["at"] for f in _L["request_head"]["fields"]}
REQ_MAGIC = _L["magic"]["request"].encode()
STATE, STATEMENT_DIGEST, COMMITTED = _AT["STATE"], _AT["STATEMENT_DIGEST"], _L["states"]["COMMITTED"]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--listen", required=True)
    ap.add_argument("--cert", required=True)
    ap.add_argument("--key", required=True)
    ap.add_argument("--rogue-cert")
    ap.add_argument("--rogue-key")
    ap.add_argument("--plain", action="store_true")
    ap.add_argument("--upstream", required=True)
    ap.add_argument("--control", required=True)
    ap.add_argument("--log", required=True)
    ap.add_argument("--pid-file", required=True)
    ap.add_argument("--api-key", help="answer 401 unless the request's path is /?api-key=<this>")
    a = ap.parse_args()

    def context(cert, key):
        c = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        c.minimum_version = ssl.TLSVersion.TLSv1_3
        c.load_cert_chain(cert, key)
        return c

    honest_ctx = None if a.plain else context(a.cert, a.key)
    rogue_ctx = None if a.plain else context(a.rogue_cert, a.rogue_key)
    log_lock = threading.Lock()

    def control():
        try:
            with open(a.control) as f:
                return json.load(f)
        except (OSError, ValueError):
            return {"mode": "honest"}

    def log(**kw):
        kw["t"] = time.time()
        with log_lock, open(a.log, "a") as f:
            f.write(json.dumps(kw) + "\n")

    def pick(sslobj, server_name, ctx):
        # Per handshake: the host chooses which certificate this provider shows.
        if control().get("mode") == "mitm":
            sslobj.context = rogue_ctx

    if honest_ctx:
        honest_ctx.sni_callback = pick

    def post(url, body):
        req = urllib.request.Request(url, data=body, headers={"Content-Type": "application/json"})
        with urllib.request.urlopen(req, timeout=30) as r:
            return r.read()

    def forge_request(answer):
        v = json.loads(answer)
        val = (v.get("result") or {}).get("value")
        if not val:
            return answer, False
        data = base64.b64decode(val["data"][0])
        if not data.startswith(REQ_MAGIC) or data[STATE] < COMMITTED:
            return answer, False
        d = bytearray(data)
        d[STATEMENT_DIGEST:STATEMENT_DIGEST + 32] = b"\x66" * 32
        val["data"][0] = base64.b64encode(bytes(d)).decode()
        # Compact, as a validator writes it: the forgery is well-formed, only its contents lie.
        return json.dumps(v, separators=(",", ":")).encode(), True

    class H(http.server.BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, *args):
            pass

        def do_POST(self):
            c = control()
            mode = c.get("mode", "honest")
            if mode == "down":
                self.close_connection = True
                return
            if mode == "mitm" and not a.plain and self.connection.context is not rogue_ctx:
                # A keep-alive connection from before the interception: reset it.
                log(mode=mode, method="-", reset="a connection made under the honest certificate")
                self.close_connection = True
                return
            body = self.rfile.read(int(self.headers.get("Content-Length", "0")))
            if a.api_key and self.path != f"/?api-key={a.api_key}":
                self.send_response(401)
                self.send_header("Content-Length", "0")
                self.end_headers()
                return
            try:
                call = json.loads(body)
            except ValueError:
                call = {}
            method = call.get("method", "?")
            params = call.get("params") or []
            entry = {"mode": mode, "method": method}
            upstream = a.upstream
            if mode == "collude" and method != "getGenesisHash":
                upstream = c["fork"]
                entry["from"] = "fork"
            if method == "sendTransaction" and params:
                entry["tx_base64"] = params[0]
                if mode == "hold":
                    entry["held_s"] = float(c.get("hold_s", 0))
                    log(mode=mode, method=method, holding=entry["held_s"])
                    time.sleep(entry["held_s"])
            try:
                answer = post(upstream, body)
            except Exception as e:  # the upstream is down or refused: a 502, logged
                log(error=str(e), **entry)
                self.send_response(502)
                self.send_header("Content-Length", "0")
                self.end_headers()
                return
            if mode == "lie" and method == "getAccountInfo":
                answer, forged = forge_request(answer)
                entry["forged"] = forged
            log(**entry)
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(answer)))
            self.end_headers()
            self.wfile.write(answer)

    class Server(socketserver.ThreadingMixIn, http.server.HTTPServer):
        daemon_threads = True
        allow_reuse_address = True

        def get_request(self):
            sock, addr = self.socket.accept()
            sock.settimeout(30)
            if a.plain:
                return sock, addr
            return honest_ctx.wrap_socket(sock, server_side=True, do_handshake_on_connect=False), addr

        def finish_request(self, request, client_address):
            try:
                if not a.plain:
                    request.do_handshake()
            except (ssl.SSLError, OSError) as e:
                log(mode=control().get("mode", "honest"), method="-", tls_error=str(e))
                return
            super().finish_request(request, client_address)

    host, port = a.listen.rsplit(":", 1)
    srv = Server((host, int(port)), H)
    with open(a.pid_file, "w") as f:
        f.write(str(os.getpid()))
    print(f"rpc_proxy {a.listen} -> {a.upstream}", file=sys.stderr, flush=True)
    srv.serve_forever()


if __name__ == "__main__":
    main()
