# Sign-in and sessions

A user gets a CLI credential, sees who it belongs to, checks it against
the server, and signs out. Without a browser and passkey, an Installation
Admin gets a credential on the host with `varlatchd admin bootstrap
--cli-credential` (the first admin, once) or `varlatchd admin recover
--identity <id> --cli-credential` (later), piped into `varlatch login
--token-stdin`. `logout` removes the credential locally and revokes it on
the server when the CLI knows the credential's id.

## Sub-features

- `signin-no-server` before any sign-in, `whoami` outside a repository has no server (exit 64).
- `signin-bootstrap` a fresh installation's first admin gets a one-time CLI credential on the host.
- `signin-bootstrap-once` a second bootstrap is refused: `already bootstrapped; use recovery instead`.
- `signin-token-stdin` `login --server <url> --token-stdin` stores the credential without showing it.
- `signin-whoami` `whoami --json` names identity, credential (never the token) and listener.
- `signin-status-probe` `status --json --probe` reports the credential `valid`, and records its id.
- `signin-logout-revokes` after the id is recorded, `logout` revokes server-side: the old token gets 77.
- `signin-logout-local-only` right after `login --token-stdin`, `logout` only removes locally and says the credential may remain live.
- `signin-recover` `admin recover --identity <id> --cli-credential` issues a new credential for an existing admin.

## How to get to it (user POV)

- On the installation's host: `varlatchd admin bootstrap --cli-credential [--name <name>] --config <conf>`
  and `varlatchd admin recover --identity <id> --cli-credential --config <conf>`
  (a host install also has `sudo varlatch admin ...`).
- Anywhere: `varlatch login --server <url> --token-stdin`, `varlatch whoami`,
  `varlatch status --probe`, `varlatch logout [--server <url> | --all]`.
- Browser passkey sign-in (`varlatch login --server <url>`) and device
  sign-in (`--start` / `--wait`): not mapped; they need the dashboard and a
  passkey.

## Driving it with vv

Preconditions:

- A bare instance: `$V up --bare`, then `$V doctor` healthy (it prints
  `not seeded`). No CLI credential is stored and there is no
  `varlatch.toml`, so pass `--server "$VV_URL"` where a command needs one.

- **No server yet.** Run `$V exec whoami-before 'varlatch whoami'`. Exit 64;
  stderr `no server; pass --server <url>`.
- **Bootstrap and sign in.** Run
  `$V exec bootstrap 'varlatchd admin bootstrap --cli-credential --name "Verify Admin" --config "$VV_CONF" | tee >(sed -n "s/^Installation Admin identity: //p" > "$VV_STATE/admin-identity") | grep -o "vlt_[A-Za-z0-9_-]*" | varlatch login --server "$VV_URL" --token-stdin'`.
  Exit 0; stdout `Logged in to http://localhost:<port> (server 0.50.0-dev,
  API v1).`; no `vlt_` token anywhere in the transcript.
- **Bootstrap only once.** Run
  `$V exec bootstrap-again 'varlatchd admin bootstrap --cli-credential --config "$VV_CONF"'`.
  Exit 1; stderr `Installation is already bootstrapped; use recovery instead`.
- **Who am I.** Run `$V exec whoami 'varlatch whoami --json'`. Exit 0;
  `identity.name` `Verify Admin`, `kind` `human`, `credential.name`
  `bootstrap credential`, `credential.kind` `cli`, `expiresAt` null,
  `listener` `ordinary`; no token.
- **Status probe.** Run `$V exec status 'varlatch status --json --probe'`.
  Exit 0; one server entry with `"credentialId": "crd_…"` and
  `probe.state` `valid`.
- **Logout revokes.** Keep a copy of a token only inside the run, sign in
  with it, probe, log out, and try the old token. Run
  `$V exec logout-revokes 'varlatchd admin recover --identity "$(cat "$VV_STATE/admin-identity")" --cli-credential --config "$VV_CONF" | grep -o "vlt_[A-Za-z0-9_-]*" > "$VV_STATE/t1"; varlatch login --server "$VV_URL" --token-stdin < "$VV_STATE/t1"; varlatch status --probe > /dev/null; varlatch logout; VARLATCH_TOKEN=$(cat "$VV_STATE/t1") varlatch whoami --server "$VV_URL"; echo "old-token-exit=$?"'`.
  stdout `Logged in …`, `Previous credential revoked.` (the bootstrap
  credential, whose id the probe recorded earlier), `credential revoked and
  removed.` and `old-token-exit=77`; stderr `Error INVALID_CREDENTIAL`.
- **Logout right after login.** Same without the probe. Run
  `$V exec logout-local-only 'varlatchd admin recover --identity "$(cat "$VV_STATE/admin-identity")" --cli-credential --config "$VV_CONF" | grep -o "vlt_[A-Za-z0-9_-]*" > "$VV_STATE/t2"; varlatch login --server "$VV_URL" --token-stdin < "$VV_STATE/t2"; varlatch logout; VARLATCH_TOKEN=$(cat "$VV_STATE/t2") varlatch whoami --server "$VV_URL" --json; echo "old-token-exit=$?"'`.
  stdout `removed locally; server revocation failed (no credential id
  recorded by this login) — the credential may remain live.`, then the
  `whoami` JSON with `credential.name` `recovery credential` and
  `old-token-exit=0`: the credential is still live.
- **Recover.** Run
  `$V exec recover 'varlatchd admin recover --identity "$(cat "$VV_STATE/admin-identity")" --cli-credential --config "$VV_CONF" | grep -o "vlt_[A-Za-z0-9_-]*" | varlatch login --server "$VV_URL" --token-stdin && varlatch whoami --server "$VV_URL" --json'`.
  Exit 0; the same `identity.id`, `credential.name` `recovery credential`.

## Gotchas

- `vv up` (not `--bare`) has already bootstrapped; start bootstrap journeys
  from `up --bare`.
- `login --token-stdin` stores only the token, not the credential's id;
  `status --probe` records it (`credentialId`, `name`). Until then `logout`
  cannot revoke server-side. `docs/operations/backup.md` documents this for
  host recovery ("`varlatch logout` alone does not"). Plain `whoami` does
  not record the id.
- Credentials from `bootstrap`/`recover --cli-credential` carry no passkey
  evidence: an organization that requires a verified passkey sign-in
  refuses them with `PASSKEY_VERIFICATION_REQUIRED` (exit 77). Expected.
- Without a repository or a stored default server, `whoami` exits 64, not
  77: pass `--server "$VV_URL"` when the check is about authentication.
- `varlatch audit list` needs a repository context (organization); the
  bare run has none.
- Never put a `vlt_` token on a command line; files under `$VV_STATE` are
  deleted by `vv down`.
