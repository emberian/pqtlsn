#!/usr/bin/env python3
"""A local HTTPS API that requires a bearer token, for the credentialed-request demonstration (run.sh).

    DEMO_TOKEN=<token> bearer_server.py CERT_PEM KEY_PEM PORT OWNER

TLS 1.3 only (OpenSSL's stack, not pqtlsn's), groups MLKEM1024 and X25519MLKEM768. One route,
GET /v1/account (any query): with `Authorization: Bearer <DEMO_TOKEN>` it answers 200 and
{"owner": OWNER, "balance": 42}; without that exact header, 401. The token comes from the
environment only and is never written or logged: the log line is method, path and status.
"""
import hmac
import http.server
import json
import os
import ssl
import sys


def main() -> None:
    cert, key, port, owner = sys.argv[1], sys.argv[2], int(sys.argv[3]), sys.argv[4]
    expected = ("Bearer " + os.environ.pop("DEMO_TOKEN")).encode()

    class Handler(http.server.BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def do_GET(self) -> None:
            given = (self.headers.get("Authorization") or "").encode()
            if self.path.split("?")[0] != "/v1/account":
                status, body = 404, {"error": "not found"}
            elif hmac.compare_digest(given, expected):
                status, body = 200, {"owner": owner, "balance": 42}
            else:
                status, body = 401, {"error": "unauthorized"}
            data = json.dumps(body, separators=(",", ":")).encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(data)
            self.close_connection = True

        def log_request(self, code="-", size="-") -> None:
            sys.stderr.write(f"{self.command} {self.path} {code}\n")
            sys.stderr.flush()

    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.set_groups("MLKEM1024:X25519MLKEM768")
    ctx.load_cert_chain(cert, key)
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", port), Handler)
    srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
    print(f"bearer_server 127.0.0.1:{port}", flush=True)
    srv.serve_forever()


if __name__ == "__main__":
    main()
