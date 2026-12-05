# Run a command with its configuration

`varlatch run -- <command>` starts a command with the environment's stored
values in its environment, so no `.env` file sits on disk. For a coding
agent (assisted mode) it masks Secrets in the command's output and refuses
a Secret too short to mask; with an active Contract it marks public items
and `--strict` refuses to start on a violation. Every disclosure is audited.

## Sub-features

- `run-deliver` the command receives each stored value exactly.
- `run-mask` assisted mode replaces a Secret in the command's output with `[REDACTED:<NAME>]`.
- `run-short-refused` assisted mode refuses a Secret shorter than 8 bytes (exit 78, nothing started).
- `run-omit` `--omit <NAME>` leaves an item out of the command's environment.
- `run-human` human mode delivers without masking and passes the command's exit status through.
- `run-public` an item the active Contract marks `@public` is delivered unmasked in assisted mode.
- `run-validate` `varlatch validate` reports missing required items.
- `run-strict` `run --strict` refuses to start on a Contract violation (exit 78).
- `run-audit` each run records a `secret.disclosed` audit event naming items and versions.

## How to get to it (user POV)

- In a repository with `varlatch.toml`: `varlatch run -- <command>`
  (`-e <env>` for another environment).
- A coding agent runs the same command and gets assisted mode
  automatically, or explicitly with `varlatch --assisted run` /
  `VARLATCH_ASSISTED=1`.
- `varlatch run --strict -- <command>` in CI or production start scripts.
- `varlatch validate [--json]` to check an environment against its Contract.

## Driving it with vv

Preconditions:

- Baseline (`$V up`, `$V doctor` healthy). No values, no Contract.
- sha256 of the synthetic values, computed outside the run:
  `printf %s 'postgres://verify:synthetic-pw@db.invalid:5432/app' | sha256sum`
  is `492a1277509b2e34f89617015332f82bfa59eb42dfe3d174cfb7b4d9ee09046e`.

- **Store values.** Store a URL and a short value from stdin. Run
  `$V exec store "printf %s 'postgres://verify:synthetic-pw@db.invalid:5432/app' | varlatch values set DATABASE_URL --stdin && printf %s debug | varlatch values set LOG_LEVEL --stdin && varlatch values list --json"`.
  Exit 0; both items listed with `"sensitive": true`.
- **Short Secret refused (assisted).** Run
  `$V exec run-short-refused 'varlatch run -- sh -c '\''echo "LOG_LEVEL=$LOG_LEVEL"'\'''`.
  Exit 78; stderr says `this Secret is shorter than 8 bytes` and
  `Nothing was started.`; stdout empty.
- **Deliver, mask, omit (assisted).** Run
  `$V exec run-assisted 'varlatch run --omit LOG_LEVEL -- sh -c '\''echo "LOG_LEVEL=${LOG_LEVEL-<unset>}"; echo "DATABASE_URL=$DATABASE_URL"; printf %s "$DATABASE_URL" | sha256sum'\'''`.
  Exit 0; stdout `LOG_LEVEL=<unset>`, `DATABASE_URL=[REDACTED:DATABASE_URL]`,
  and the hash `492a1277…046e`; stderr names `LOG_LEVEL` as left out.
- **Human run and exit status.** Run
  `$V exec --human run-human 'varlatch run -- sh -c '\''echo "LOG_LEVEL=$LOG_LEVEL"; printf %s "$DATABASE_URL" | sha256sum; exit 7'\'''`.
  `vv` exits 7; stdout `LOG_LEVEL=debug` and the same hash.
- **Audit side effect.** Run
  `$V exec audit 'varlatch audit list --json | python3 -c "import json,sys; [print(e[\"eventType\"], e[\"client\"], e[\"metadata\"].get(\"items\")) for e in json.load(sys.stdin)[\"events\"] if e[\"eventType\"]==\"secret.disclosed\"]"'`.
  One `secret.disclosed` line per run above (newest first), each naming
  `DATABASE_URL@ver_…` (and `LOG_LEVEL@ver_…` unless omitted), with
  client `varlatch CLI … on Linux` (plus `, assisted` for assisted runs).
- **Contract.** Push and activate one with a public item and a missing
  required one. Run
  `$V exec contract 'printf "%s\n" "# @defaultSensitive=true" "# @defaultRequired=false" "" "# @required" "# @type=url" "DATABASE_URL=" "" "# @public" "# @type=enum(debug, info, warn)" "LOG_LEVEL=" "" "# @required" "API_KEY=" > .env.schema && rev=$(varlatch contract push --schema .env.schema --json | python3 -c "import json,sys; print(json.load(sys.stdin)[\"revision\"][\"id\"])") && varlatch contract activate "$rev"'`.
  Exit 0; stdout `Activated rev_…`.
- **Validate.** Run `$V exec validate 'varlatch validate --json'`. Exit 1;
  `"result": "invalid"`, `"missing": ["API_KEY"]`.
- **Strict refuses.** Run `$V exec run-strict 'varlatch run --strict -- echo started'`.
  Exit 78; stderr `API_KEY: missing: required in this environment and not
  stored`; stdout has no `started`.
- **Public item unmasked (assisted).** Run
  `$V exec run-public 'varlatch run -- sh -c '\''echo "LOG_LEVEL=$LOG_LEVEL"; echo "DATABASE_URL=$DATABASE_URL"'\'''`.
  Exit 0; `LOG_LEVEL=debug`, `DATABASE_URL=[REDACTED:DATABASE_URL]`.
- **Strict passes.** Run
  `$V exec run-strict-ok 'varlatch values set API_KEY --generate hex:32 && varlatch run --strict -- echo started'`.
  Exit 0; stdout ends with `started`.

## Gotchas

- Without an active Contract every item is a Secret, so a short value such
  as `debug` blocks every assisted `run` (exit 78) until it is omitted,
  marked `@public`, or the run is human.
- `contract push` creates an inactive revision; nothing changes until
  `contract activate <rev>`.
- `run --strict` with no active Contract is itself a violation
  (`no active Contract: strict startup needs one`).
- A run refused for a short Secret still fetched the values to measure
  them: it records a `secret.disclosed` event although nothing started.
  Count audit events with that in mind.
- `vv exec` of a failing command exits with that status; chain with `&&`
  only where a failure should stop the step.
- `audit list --json` is newest first.
