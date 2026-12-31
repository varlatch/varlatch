# Remote renewal (server routes and CLI)

A person whose CLI session on a machine is about to expire approves a
fresh session for that machine from their phone (ADR-0074). The machine
enrolls a key while it is signed in, asks for a renewal with a proof signed
by that key, and polls; the person approves with a passkey on the
dashboard; the new session takes over on its first use, and logging out
ends the whole chain. The first part drives the server's routes directly:
the machine's routes with `scripts/renewal-proof.py call`, the admin's with
`vv api`. The second part ("The CLI") drives the Go CLI's `session` group,
`logout` and `status --json`.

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
  `{"mode":"allowed","lengthSeconds":7200,"chainMaxAgeSeconds":604800,"remembered":"blocked","rememberedPeriodSeconds":7776000,"rememberedSessionSeconds":43200,"version":1}`.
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

## The CLI

Sub-features:

- `rr-cli-status-default` `status --json` has no `remoteRenewal` (nothing to report), the token sign-in stored no `signInMethod` (as the TypeScript CLI writes it), and `credentials.json.lock` is next to the store.
- `rr-cli-enable-no-method` / `rr-cli-enable-token-entry` `enable` refuses an entry without `signInMethod` (a token sign-in, or an older or the TypeScript CLI's) and one marked `token` with exit 79, before anything is sent or written.
- `rr-cli-enable-signed` `enable` sends a signed enrollment: the server checks the proof and answers with its session rule (`not-renewable`), exit 79, and the staged key is deleted.
- `rr-cli-renew-not-enrolled` `session renew --remote` with no key: `not-enrolled` locally, nothing sent; with a key the server does not know: the server's `renewal-refused` / `not-enrolled`, exit 79, recorded as the entry's `lastOutcome`.
- `rr-cli-disabled` remote renewal recorded as turned off: `status --json` has `"disabled": true` (`enrolled` stays true), and `enable` and `session renew --remote` refuse with the rule `disabled`, exit 79, nothing sent. `rr-cli-disable-not-enrolled`: `disable` of a session the server never enrolled fails and records nothing.
- `rr-cli-cancel-none` / `rr-cli-cancel-wait` `session renew --remote --cancel` with no request outstanding: outcome `none`, exit 0, nothing sent; with `--wait`: exit 64.
- `rr-cli-logout-unreachable` / `rr-cli-cleanup-ended` logout of an enrolled entry with the server down keeps a pending chain end; `session cleanup` ends it when the server is back, and the ended bearer gets 77.
- `rr-cli-logout-ended` logout with the server up ends the chain through the end route; the bearer gets 77.
- `rr-cli-logout-forget-chain` `logout --forget-chain` removes everything locally without contacting the server; the bearer still works (exit 0).
- `rr-cli-signin-replaces-chain` a sign-in replacing an enrolled entry ends its chain ("Previous session and its remote renewals ended."); the old bearer gets 77, the new one works.

Preconditions: the seeded baseline. `S` below is
`"$VV_SCRIPTS/rr-cli-state.py"`, which changes the CLI's own state for
what `vv` cannot make (a browser sign-in, a confirmed enrollment; both
need a passkey): `method browser|device|token|none`, `fake-key` (a
confirmed key for the stored entry, unknown to the server), `save-token
FILE`, `show` (the files and the journal, never a token). Write it out in
each command.

- **Status.** `$V exec rr-cli-status-default 'varlatch status --json'`:
  the server has no `remoteRenewal` and its entry no `signInMethod`.
- **Refusals.** `$V exec rr-cli-enable-no-method 'varlatch session remote-renewal enable --json; echo "exit=$?"'`:
  `status` `no-sign-in-method`, `exit=79`; then with `python3 "$VV_SCRIPTS/rr-cli-state.py" method token;`
  in front (label `rr-cli-enable-token-entry`): `token-entry`, 79.
  `S show` says `no remote-renewal directory`.
- **Signed enrollment.** `varlatch status --probe` first (it backfills the
  entry's `credentialId`, which a token sign-in does not store), then
  `S method browser; varlatch session remote-renewal enable --no-wait`
  (label `rr-cli-enable-signed`): stderr `The server refused to enroll this
  machine on ... (not-renewable)`, exit 79; `S show` lists no `.staged`.
  A `bad-proof` here would mean the CLI signs wrongly.
- **Renewal.** `varlatch session renew --remote --json` with no key
  (label `rr-cli-renew-not-enrolled-local`): `outcome` `not-enrolled`, 79,
  nothing sent. Then `S fake-key; varlatch session renew --remote`
  (label `rr-cli-renew-not-enrolled`): stderr `The server refused the
  renewal request for ... (not-enrolled)`, 79; `S show` has the journal's
  `history` with `refused` / `not-enrolled`, and `status --json` says
  `enrolled` true, `lastOutcome` `refused`.
- **Cancel with nothing outstanding** (the key is still there, the refused
  request left no journal entry): `varlatch session renew --remote --cancel --json; echo "exit=$?"`
  (label `rr-cli-cancel-none`): `outcome` `none`, `message` `No remote
  renewal request is outstanding for ...: nothing to cancel.`, `exit=0`;
  the server log has no renewal call. `varlatch session renew --remote
  --cancel --wait; echo "exit=$?"` (label `rr-cli-cancel-wait`): stderr
  `--cancel does not wait; pass --cancel or --wait, not both`, `exit=64`.
- **Turned off.** `varlatch session remote-renewal disable; echo "exit=$?"; S show`
  (label `rr-cli-disable-not-enrolled`): the server answers that the
  session is not enrolled, exit 1, and the key has no `disabledAt`. Then
  `S disabled; varlatch status --json; varlatch session remote-renewal enable --json; echo "enable-exit=$?"; varlatch session renew --remote --json; echo "renew-exit=$?"`
  (label `rr-cli-disabled`): the server's `remoteRenewal` has `enrolled`
  true and `disabled` true; `enable` gives `status` `refused`, `rule`
  `disabled`, `message` `Remote renewal was turned off for this session;
  sign in again, then turn it on.`, `enable-exit=79`; `renew` gives
  `outcome` `refused`, `rule` `disabled`, `renew-exit=79`; the access log
  has no enrollment or renewal call.
- **Logout, server down.** `S save-token "$VV_STATE/admin1.tok"`, then
  `$V stop`, then `varlatch logout` (label `rr-cli-logout-unreachable`):
  stdout `removed locally; this machine's session and renewals stay live
  until ... from the dashboard; the CLI will retry.`; `S show` has one
  `chainEnds` record. `$V start`, then `varlatch session cleanup; VARLATCH_TOKEN=$(cat "$VV_STATE/admin1.tok") varlatch whoami --server "$VV_URL" > /dev/null; echo "ended-bearer-whoami-exit=$?"`
  (label `rr-cli-cleanup-ended`): `earlier session and its remote
  renewals ended.`, no record left, `ended-bearer-whoami-exit=77`.
- **A new session for the next steps** (the logout above ended the
  admin's): `varlatchd admin recover --identity <admin identity id> --cli-credential --config "$VV_CONF" 2>/dev/null | grep -o "vlt_[A-Za-z0-9_-]*" | varlatch login --token-stdin --server "$VV_URL" > /dev/null; varlatch status --probe > /dev/null; S method browser; S fake-key; S save-token "$VV_STATE/adminN.tok"`
  (the admin's id is in `vv doctor`'s output).
- **Logout, server up** (label `rr-cli-logout-ended`): `credential and
  its remote renewals revoked and removed.`; the saved bearer gets 77.
- **Forget** (label `rr-cli-logout-forget-chain`): `varlatch logout
  --forget-chain`: `removed locally without contacting the server; ...
  stay live until ended from the dashboard.`; the saved bearer still gets
  0 (a recovery credential has no expiry).
- **Replacing sign-in** (label `rr-cli-signin-replaces-chain`): the
  sign-in pipe again while the entry is enrolled: `Previous session and
  its remote renewals ended.`; the saved bearer gets 77, `varlatch whoami`
  0.

Not drivable here (no passkey, and `vv`'s sessions have no expiry, so the
server refuses to enroll them): a confirmed enrollment, an approval,
installing and activating the renewed session, `--wait`, cancelling a
waiting request (and a `--wait` in another process ending with
`cancelled`), and `varlatch run`'s minute check. They are covered by `go test
./cmd/varlatch/internal/remoterenewal/...` (a fake server that follows the
ADR's model, including the model's trace replays) and
`./cmd/varlatch/internal/cli` (`sessioncmd_test.go`).

## Gotchas

- Only a person's CLI session **with an expiry** can enroll, and the only
  sessions `vv` can make (bootstrap, recovery) have none. Confirming an enrollment,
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
