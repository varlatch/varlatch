#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Remote renewal machine calls (ADR-0074) for verify-varlatch.

  renewal-proof.py key KEYFILE
      Makes an Ed25519 key (openssl, mode 0600) and prints its public key,
      base64url without padding.
  renewal-proof.py pub KEYFILE
      Prints the public key of KEYFILE.
  renewal-proof.py op
      Prints a fresh operation id.
  renewal-proof.py sign KEYFILE TOKENFILE INSTALLATION OPERATION METHOD PATH OPID [BODYFILE]
      Prints the Varlatch-Renewal-Proof header value.
  renewal-proof.py call KEYFILE|- TOKENFILE OPERATION|- METHOD PATH [BODYFILE]
      Sends one machine request to $VV_URL with the bearer in TOKENFILE and,
      unless KEYFILE is "-", a proof for OPERATION signed with KEYFILE (the
      installation id comes from GET /v1/meta). "{op}" in PATH and in the body
      becomes the operation id, which is $VV_OPID or a fresh one. Prints the operation
      id, the HTTP status, Retry-After if any, and the JSON answer; exits 0
      on 2xx, else 22.

The bearer is read from TOKENFILE and never printed or put on a command
line; the proof covers only its SHA-256. VV_PROOF_SKEW (seconds) shifts the
proof's timestamp.
"""
import base64
import hashlib
import json
import os
import secrets
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request


def b64(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


def pub(keyfile: str) -> str:
    der = subprocess.run(["openssl", "pkey", "-in", keyfile, "-pubout", "-outform", "DER"],
                         check=True, capture_output=True).stdout
    return b64(der[-32:])


def token_of(tokenfile: str) -> str:
    with open(tokenfile) as f:
        return f.read().strip()


def sign(keyfile, token, installation, operation, method, path, opid, body: bytes) -> str:
    t = int(time.time()) + int(os.environ.get("VV_PROOF_SKEW", "0"))
    message = "\n".join([
        "varlatch-renewal-proof-v1", operation, method, path, installation,
        hashlib.sha256(token.encode()).hexdigest(), opid, hashlib.sha256(body).hexdigest(), str(t),
    ]).encode()
    with tempfile.NamedTemporaryFile() as m:
        m.write(message)
        m.flush()
        sig = subprocess.run(["openssl", "pkeyutl", "-sign", "-inkey", keyfile, "-rawin", "-in", m.name],
                             check=True, capture_output=True).stdout
    return f"v1; t={t}; op={opid}; sig={b64(sig)}"


def call(keyfile, tokenfile, operation, method, path, bodyfile=None) -> int:
    base = os.environ["VV_URL"].rstrip("/")
    opid = os.environ.get("VV_OPID") or b64(secrets.token_bytes(18))
    path = path.replace("{op}", opid)
    body = open(bodyfile, "rb").read().replace(b"{op}", opid.encode()) if bodyfile else b""
    token = token_of(tokenfile)
    headers = {"Authorization": "Bearer " + token, "Accept": "application/json"}
    if body:
        headers["Content-Type"] = "application/json"
    if keyfile != "-" and operation != "-":
        with urllib.request.urlopen(base + "/v1/meta") as r:
            installation = json.load(r)["installationId"]
        headers["Varlatch-Renewal-Proof"] = sign(keyfile, token, installation, operation, method,
                                                 urllib.parse.urlsplit(path).path, opid, body)
    req = urllib.request.Request(base + path, data=body or None, method=method, headers=headers)
    try:
        with urllib.request.urlopen(req) as r:
            status, retry, answer = r.status, r.headers.get("Retry-After"), r.read()
    except urllib.error.HTTPError as e:
        status, retry, answer = e.code, e.headers.get("Retry-After"), e.read()
    print(f"operation_id={opid}")
    print(f"HTTP {status}" + (f" Retry-After: {retry}" if retry else ""))
    try:
        print(json.dumps(json.loads(answer), indent=2, sort_keys=True))
    except ValueError:
        print(answer.decode(errors="replace"))
    return 0 if 200 <= status < 300 else 22


def main() -> int:
    args = sys.argv[1:]
    if args[:1] == ["key"] and len(args) == 2:
        old = os.umask(0o077)
        try:
            subprocess.run(["openssl", "genpkey", "-algorithm", "ed25519", "-out", args[1]], check=True)
        finally:
            os.umask(old)
        print(pub(args[1]))
        return 0
    if args[:1] == ["pub"] and len(args) == 2:
        print(pub(args[1]))
        return 0
    if args[:1] == ["op"] and len(args) == 1:
        print(b64(secrets.token_bytes(18)))
        return 0
    if args[:1] == ["sign"] and len(args) in (8, 9):
        keyfile, tokenfile, installation, operation, method, path, opid = args[1:8]
        body = open(args[8], "rb").read() if len(args) == 9 else b""
        print(sign(keyfile, token_of(tokenfile), installation, operation, method, path, opid, body))
        return 0
    if args[:1] == ["call"] and len(args) in (6, 7):
        return call(*args[1:])
    print(__doc__, file=sys.stderr)
    return 64


if __name__ == "__main__":
    sys.exit(main())
