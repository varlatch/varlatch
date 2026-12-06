#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""The CLI's remote renewal state (ADR-0074) for verify-varlatch, for what
vv cannot make: a browser sign-in and a confirmed enrollment (both need a
passkey). It works on $VARLATCH_CONFIG_DIR, the run's isolated CLI config,
for the entry of $VV_URL. Tokens are never printed.

  rr-cli-state.py method browser|device|token|none
      Sets the stored entry's signInMethod ("none" removes it, as an older
      CLI wrote the entry).
  rr-cli-state.py fake-key
      Writes a confirmed machine key for the stored entry (a fresh Ed25519
      seed, chain "chain_vv"), as a confirmed enrollment leaves it. The
      server does not know it: a renewal asks and gets not-enrolled.
  rr-cli-state.py disabled
      Marks the machine key as turned off (disabledAt), as a successful
      disable or the server's rule disabled leaves it (vv's sessions cannot
      be enrolled, so the server cannot disable them).
  rr-cli-state.py save-token FILE
      Writes the stored entry's token to FILE (0600), for checking later
      whether the server still accepts it.
  rr-cli-state.py show
      Prints the remote renewal files' names and kinds, and the journal
      without tokens.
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
from urllib.parse import urlsplit


def config_dir() -> str:
    return os.environ["VARLATCH_CONFIG_DIR"]


def server_key() -> str:
    u = urlsplit(os.environ["VV_URL"])
    return f"{u.scheme}:" + "//" + u.netloc + u.path.rstrip("/")


def file_key() -> str:
    return hashlib.sha256(server_key().encode()).hexdigest()[:32]


def rr_dir() -> str:
    return os.path.join(config_dir(), "remote-renewal")


def store_path() -> str:
    return os.path.join(config_dir(), "credentials.json")


def entry():
    with open(store_path()) as f:
        store = json.load(f)
    return store, store["servers"][server_key()]


def write_private(path: str, data: str) -> None:
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as f:
        f.write(data)


def b64(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


def public_key(seed: bytes) -> bytes:
    # PKCS#8 for an Ed25519 seed, read back by openssl for the public key.
    der = bytes.fromhex("302e020100300506032b657004220420") + seed
    with tempfile.NamedTemporaryFile(dir=os.environ.get("VV_STATE")) as f:
        f.write(der)
        f.flush()
        out = subprocess.run(["openssl", "pkey", "-inform", "DER", "-in", f.name, "-pubout", "-outform", "DER"],
                             check=True, capture_output=True).stdout
    return out[-32:]


def main() -> int:
    cmd = sys.argv[1] if len(sys.argv) > 1 else ""
    if cmd == "method":
        store, e = entry()
        if sys.argv[2] == "none":
            e.pop("signInMethod", None)
        else:
            e["signInMethod"] = sys.argv[2]
        write_private(store_path(), json.dumps(store, indent=2) + "\n")
        print("signInMethod: " + e.get("signInMethod", "(none)"))
        return 0
    if cmd == "fake-key":
        _, e = entry()
        seed = secrets.token_bytes(32)
        pub = b64(public_key(seed))
        os.makedirs(rr_dir(), mode=0o700, exist_ok=True)
        key = {
            "server": server_key(), "credentialId": e.get("credentialId", ""),
            "enrollmentOperationId": b64(secrets.token_bytes(18)), "enrollmentBody": "",
            "publicKey": pub, "privateKey": b64(seed), "chainId": "chain_vv",
            "keyFingerprint": hashlib.sha256(base64.urlsafe_b64decode(pub + "==")).hexdigest(),
            "createdAt": time.strftime("%Y-%m-%dT%H:%M:%S.000Z", time.gmtime()),
        }
        write_private(os.path.join(rr_dir(), file_key() + ".key"), json.dumps(key, indent=2) + "\n")
        print("key written for credential " + key["credentialId"])
        return 0
    if cmd == "disabled":
        p = os.path.join(rr_dir(), file_key() + ".key")
        with open(p) as f:
            key = json.load(f)
        key["disabledAt"] = time.strftime("%Y-%m-%dT%H:%M:%S.000Z", time.gmtime())
        write_private(p, json.dumps(key, indent=2) + "\n")
        print("key marked disabled")
        return 0
    if cmd == "save-token":
        _, e = entry()
        write_private(sys.argv[2], e["token"])
        print("token saved")
        return 0
    if cmd == "show":
        if not os.path.isdir(rr_dir()):
            print("no remote-renewal directory")
            return 0
        print("remote-renewal/ mode %o" % (os.stat(rr_dir()).st_mode & 0o777))
        for name in sorted(os.listdir(rr_dir())):
            p = os.path.join(rr_dir(), name)
            print("  %s mode %o" % (name[32:] if name.startswith(file_key()) else name, os.stat(p).st_mode & 0o777))
            if name.endswith(".json"):
                with open(p) as f:
                    j = json.load(f)
                for c in j.get("chainEnds", []):
                    c["bearers"] = ["[%d bearers]" % len(c.get("bearers", []))]
                    if c.get("renewal"):
                        c["renewal"] = "[kept renewal]"
                if j.get("renewal"):
                    j["renewal"] = {k: v for k, v in j["renewal"].items() if k in ("chainId", "requestId", "requestedAt", "expiresAt")}
                print("  journal: " + json.dumps(j, sort_keys=True))
        return 0
    print(__doc__)
    return 64


if __name__ == "__main__":
    sys.exit(main())
