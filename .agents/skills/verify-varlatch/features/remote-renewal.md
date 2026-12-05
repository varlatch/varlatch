# Remote renewal (server routes)

A person whose CLI session on a machine is about to expire approves a
fresh session for that machine from their phone (ADR-0074). The machine
enrolls a key while it is signed in, asks for a renewal with a proof signed
by that key, and polls; the person approves with a passkey on the
dashboard; the new session takes over on its first use, and logging out
ends the whole chain. The CLI and dashboard parts are not built yet, so
this file drives the server's routes directly: the machine's routes with
`scripts/renewal-proof.py call`, the admin's with `vv api`.

## Sub-features

- `rr-proof-valid` a correctly signed enrollment reaches the session rules: `enrollment-refused` / `not-renewable` for a session without an expiry.
- `rr-proof-wrong-key` a proof signed with another key: 403 `bad-proof`, `proof` `signature`.
- `rr-proof-clock-skew` a proof more than 5 minutes off: 403 `bad-proof`, `proof` `timestamp`.
- `rr-proof-other-operation` a proof for another operation: 403 `bad-proof`, `proof` `signature`.
- `rr-proof-missing` no proof header: 403 `bad-proof`, `proof` `signature`, on every route that takes a proof (status reads included).
- `rr-unknown-bearer` an unknown bearer: 401 `INVALID_CREDENTIAL`, the generic refusal.
- `rr-renew-not-enrolled` a renewal request from a session with no enrolled key: 403 `renewal-refused` / `not-enrolled`.
- `rr-status-unknown` status of an operation the server never saw: 200 `unknown` (`canAsk` false for renewals).
- `rr-person-only` the person's renewal list refuses a CLI bearer: 403, dashboard session required.
- `rr-settings` the Installation Admin reads and changes the settings; a stale `expectedVersion` gets 409 `VERSION_CONFLICT`; a length under 1800 s gets 422.
- `rr-schema` the database is at the schema remote renewal needs (18, compatible from 18).
- `rr-end-chain` the end route revokes a session that has no chain (`ended`), again (`ended`), and answers `unknown` for an unknown bearer.

## How to get to it (user POV)

- Machine (the CLI, later): `POST/GET /v1/auth/renewal-enrollments`,
  `POST /v1/auth/renewal-enrollments/cancel`, `POST/GET /v1/auth/renewals`,
  `DELETE /v1/auth/renewals/{renewal}`, `POST /v1/auth/renewal-chains/end`.
  Each, except the end route, carries the bearer and a
  `Varlatch-Renewal-Proof` header.
- Person (the dashboard, later): `/v1/me/renewals...` and
  `/v1/me/renewal-enrollments/...`, which need a passkey dashboard session.
- Installation Admin: `GET/PUT /v1/installation/remote-renewal`.

## Driving it with vv

Preconditions:

- The seeded baseline (`$V up`, `$V doctor` healthy). `P` below is
  `"$VV_SCRIPTS/renewal-proof.py"`; write it out in each command, since
  every `vv exec` is its own shell.
- `renewal-proof.py call KEY TOKENFILE OPERATION METHOD PATH [BODY]` reads
  the bearer from a file, signs the proof (installation id from
  `GET /v1/meta`), replaces `{op}` in the path and body with a fresh
  operation id, and prints `operation_id=`, `HTTP <status>` and the JSON
  answer; exit 0 on 2xx, else 22. `-` for KEY and OPERATION sends no proof.

- **Setup.** A separate session for the "machine", its key, a stranger
  key, the request bodies and an unknown bearer. Run
  `$V exec rr-setup 'P="$VV_SCRIPTS/renewal-proof.py"; id=$(varlatch whoami --json | python3 -c "import json,sys;print(json.load(sys.stdin)[\"identity\"][\"id\"])"); varlatchd admin recover --identity "$id" --cli-credential --config "$VV_CONF" | grep -o "vlt_[A-Za-z0-9_-]*" > "$VV_STATE/m.tok"; test -s "$VV_STATE/m.tok" && echo "machine bearer saved"; python3 "$P" key "$VV_STATE/m.key" > "$VV_STATE/m.pub"; python3 "$P" key "$VV_STATE/x.key" > /dev/null; printf "{\"operation_id\":\"{op}\",\"public_key\":\"%s\"}" "$(cat "$VV_STATE/m.pub")" > "$VV_STATE/enroll.json"; python3 -c "import hashlib,secrets;print(\"{\\\"operation_id\\\":\\\"{op}\\\",\\\"candidate_hash\\\":\\\"%s\\\"}\" % hashlib.sha256(secrets.token_bytes(32)).hexdigest(), end=\"\")" > "$VV_STATE/renew.json"; python3 -c "import secrets;print(\"vlt_\"+secrets.token_urlsafe(32))" > "$VV_STATE/unknown.tok"'`.
  Exit 0; stdout `machine bearer saved`; no `vlt_` token in the transcript.
- **Valid proof.** Run
  `$V exec rr-proof-valid 'python3 "$VV_SCRIPTS/renewal-proof.py" call "$VV_STATE/m.key" "$VV_STATE/m.tok" enrollment.create POST /v1/auth/renewal-enrollments "$VV_STATE/enroll.json"'`.
  `HTTP 403`, `reason` `enrollment-refused`, `rule` `not-renewable`: the
  proof verified, and a recovery credential (no expiry) is not renewable.
- **Wrong key.** The same with `"$VV_STATE/x.key"` (label
  `rr-proof-wrong-key`). `HTTP 403`, `reason` `bad-proof`, `proof`
  `signature`.
- **Clock skew.** The valid command prefixed with `VV_PROOF_SKEW=600`
  (label `rr-proof-clock-skew`). `HTTP 403`, `proof` `timestamp`, message
  says the machine's clock may be wrong.
- **Other operation.** The valid command with `renewal.create` in place of
  `enrollment.create` (label `rr-proof-other-operation`). `HTTP 403`,
  `proof` `signature`.
- **No proof.** `call - "$VV_STATE/m.tok" - POST /v1/auth/renewal-enrollments "$VV_STATE/enroll.json"`
  (label `rr-proof-missing`). `HTTP 403`, `proof` `signature`.
- **Unknown bearer.** The valid command with `"$VV_STATE/unknown.tok"`
  (label `rr-unknown-bearer`). `HTTP 401`, `INVALID_CREDENTIAL`, no
  `details`.
- **Renewal without enrollment.**
  `call "$VV_STATE/m.key" "$VV_STATE/m.tok" renewal.create POST /v1/auth/renewals "$VV_STATE/renew.json"`
  (label `rr-renew-not-enrolled`). `HTTP 403`, `reason` `renewal-refused`,
  `rule` `not-enrolled`.
- **Status of an unknown operation.**
  `call "$VV_STATE/m.key" "$VV_STATE/m.tok" renewal.status GET "/v1/auth/renewals?operation_id={op}"`
  (label `rr-renewal-status-unknown`): `HTTP 200`, `status` `unknown`,
  `canAsk` false. The same for `enrollment.status` and
  `/v1/auth/renewal-enrollments?operation_id={op}`
  (label `rr-enrollment-status-unknown`): `status` `unknown`.
- **Status without a proof.**
  `call - "$VV_STATE/m.tok" - GET "/v1/auth/renewal-enrollments?operation_id={op}"`
  (label `rr-enrollment-status-no-proof`). `HTTP 403`, `reason`
  `bad-proof`, `proof` `signature`: not `unknown`, which needs a proof.
- **Person routes refuse a CLI bearer.**
  `call - "$VV_STATE/m.tok" - GET /v1/me/renewals` (label
  `rr-person-only`). `HTTP 403`, message names the person signed in to the
  dashboard.
- **Settings.** `$V api rr-settings-get GET /installation/remote-renewal`:
  `{"mode":"allowed","lengthSeconds":7200,"chainMaxAgeSeconds":604800,"version":1}`.
  `$V api rr-settings-put PUT /installation/remote-renewal '{"mode":"blocked","lengthSeconds":3600,"chainMaxAgeSeconds":604800,"expectedVersion":1}'`:
  200, `version` 2. The same body again (label `rr-settings-stale`): 409
  `VERSION_CONFLICT`, `details.currentVersion` 2. `lengthSeconds` 1799
  without `expectedVersion` (label `rr-settings-too-short`): 422. A final
  GET (label `rr-settings-after`) shows `blocked`, 3600, version 2.
- **Schema.**
  `$V exec rr-schema-status 'varlatchd admin schema status --json --config "$VV_CONF"'`.
  `binary` and `database` both at `schemaVersion` 18, `compatibleFrom`
  18, `opens` true.
- **End route.** Run
  `$V exec rr-end-chain 'python3 "$VV_SCRIPTS/renewal-proof.py" call - "$VV_STATE/m.tok" - POST /v1/auth/renewal-chains/end; VARLATCH_TOKEN=$(cat "$VV_STATE/m.tok") varlatch whoami --server "$VV_URL" > /dev/null; echo "ended-bearer-whoami-exit=$?"; varlatch whoami --json > /dev/null; echo "admin-whoami-exit=$?"'`.
  `HTTP 200`, `status` `ended`; `ended-bearer-whoami-exit=77` (stderr
  `INVALID_CREDENTIAL`); `admin-whoami-exit=0`, the admin's own session is
  untouched. The same call again (label `rr-end-again`): `ended`. With
  `"$VV_STATE/unknown.tok"` (label `rr-end-unknown`): `unknown`.

## Gotchas

- Only a person's CLI session **with an expiry** can enroll, and the only
  sessions `vv` can make (bootstrap, recovery) have none. Enrollment,
  approval (a passkey ceremony on the dashboard), activation and chain
  ends with real chains cannot be driven here yet; they are covered by the
  Go tests (`go/server/auth/renewal_test.go`,
  `go/server/httpserver/renewal_test.go`). Do not report them as verified
  through this recipe.
- A renewal request from a session with no enrolled key answers
  `not-enrolled` before any other rule: without a key the proof cannot be
  checked, so the caller learns nothing else.
- The body's `operation_id` must equal the proof's `op`; `call` fills both
  from `{op}`. Signing a body and then changing it gives `bad-proof`.
- The renewal audit events are installation events, not an organization's:
  `varlatch audit list` does not show them.
- `vv api` paths start after `/v1` (`/installation/remote-renewal`).
- Run the end route last, and never with the admin's stored session: it
  revokes the bearer it presents.
