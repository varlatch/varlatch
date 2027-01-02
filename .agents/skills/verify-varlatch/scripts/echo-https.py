#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# A throwaway HTTPS destination for agent-safe verification (verify-varlatch).
#   echo-https.py PORT CERT KEY RECEIVED_LOG
# Logs what it RECEIVED per request to RECEIVED_LOG (method, path, sha256 of
# the Authorization header and body, whether a Placeholder arrived; never the
# values), and echoes the Authorization header back in the response body so
# the Broker's response scrubbing is visible to the caller.
import hashlib, http.server, json, ssl, sys

port, cert, key, log = int(sys.argv[1]), sys.argv[2], sys.argv[3], sys.argv[4]

class H(http.server.BaseHTTPRequestHandler):
    def _go(self):
        n = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(n) if n else b""
        auth = self.headers.get("Authorization", "")
        rec = {"method": self.command, "path": self.path,
               "authorizationSha256": hashlib.sha256(auth.encode()).hexdigest(),
               "placeholderArrived": "vlch_ph_" in auth or b"vlch_ph_" in body,
               "bodySha256": hashlib.sha256(body).hexdigest()}
        with open(log, "a") as f:
            f.write(json.dumps(rec) + "\n")
        out = json.dumps({"youSent": {"authorization": auth}}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(out)))
        self.end_headers()
        self.wfile.write(out)
    do_GET = do_POST = _go
    def log_message(self, *a): pass

srv = http.server.ThreadingHTTPServer(("127.0.0.1", port), H)
ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
ctx.load_cert_chain(cert, key)
srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
print(f"echo-https listening on 127.0.0.1:{port}", flush=True)
srv.serve_forever()
