#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Reads a createServiceIdentity answer (JSON) on stdin, writes the issued
# credential, if any, to $VV_STATE/<NAME>.cred (0600), and prints the answer
# without it. Used by `vv identity`; keeps tokens out of transcripts.
import json, os, sys

name = sys.argv[1]
d = json.load(sys.stdin)
if "error" in d:
    print(json.dumps(d))
    sys.exit(1)
cred = d.pop("credential", None)
if isinstance(cred, dict):
    cred = cred.get("token")
print(json.dumps(d))
if cred:
    path = os.path.join(os.environ["VV_STATE"], name.replace("/", "_").replace(" ", "-") + ".cred")
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as f:
        f.write(cred)
    print("credential written to " + path.replace(os.environ["VV_STATE"], "$VV_STATE"))
else:
    print("no credential issued (agent and ci identities get none)")
