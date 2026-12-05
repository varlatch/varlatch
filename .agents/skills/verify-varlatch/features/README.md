# Varlatch verification map

This directory is the maintained source for verifying what Varlatch users
see and do. Read this index before driving anything, then use the matching
feature file as the recipe. The harness is `vv`
([../SKILL.md](../SKILL.md)); `V=.agents/skills/verify-varlatch/scripts/vv`
throughout.

## Baseline preconditions

- `$V build` ran after the last change to `go/`.
- `$V up` started a fresh instance and seeded it: Installation Admin
  "Verify Admin" signed in to the CLI (a bootstrap credential, not a
  passkey sign-in), organization `verify`, project `app` (git contract
  authority, no Contract yet), environment `development` (tier
  development), and `$VV_REPO/varlatch.toml` naming them.
- `$V doctor` reports `doctor: healthy`.
- No values are stored and no Contract is active at baseline.
- Never drive an instance this verification run did not start.

## Driving conventions

- Run every user action through `$V exec <label> '<command>'` so it is
  recorded; labels are short and say what the step proves.
- `vv exec` is assisted mode (a coding agent) by default; `--human` is a
  person at a terminal. Each feature says which mode a step needs.
- Treat commands as literal. Keep quotes: single quotes outside so `$VV_*`
  and item variables expand inside the run.
- Use synthetic values, and prove a value arrived by comparing sha256
  hashes, never by printing it.
- Prefer `--json` output and exit statuses for assertions over prose.
- `$V api` and `$V identity` only for setup the CLI cannot do (the
  dashboard does it through the same API).
- Start each feature from the baseline unless its preconditions say
  otherwise; `$V down` and `$V up` give a clean one in seconds.

## Proof and skip reporting

- CLI proof is the transcript: command, stdout, stderr, exit status.
- A mutation is proven by a second, read-only view (`values list --json`,
  a `run` that receives the value, `audit list --json`, the destination's
  `echo-received.jsonl`).
- Name the feature ID, the mode (assisted/human) and the transcript path
  for every claim.
- Report a path you could not drive with the command tried and the unmet
  precondition. Never report it as verified through another path.

## Feature entry contract

Each feature file starts with an H1 title and one paragraph describing the
user-visible behavior, then exactly four H2 sections in this order:

1. `Sub-features`: short IDs, one line each.
2. `How to get to it (user POV)`: every user entry point.
3. `Driving it with vv`: starts with `Preconditions:`, then labeled bullets
   pairing each user action with an exact command and its observable result.
4. `Gotchas`: traps that waste or invalidate a verification run.

Keep implementation details out of the map: user paths, commands, required
state, observable proof.

## Features (Go server + CLI, the primary surface)

- [Sign-in and sessions](./sign-in.md): headless bootstrap and recovery
  credentials, `login --token-stdin`, `whoami`, `status --probe`, `logout`.
- [Store and manage values](./values.md): `values set` (stdin, generate),
  replace and delete guards, rotation with grace, `values list`.
- [Run a command with its configuration](./run.md): `varlatch run`
  delivery, masking, `--omit`, exit status, Contract and `--strict`,
  `validate`, audit of disclosures.
- [Agent-safe runs](./agent-safe-run.md): `run --agent-safe` placeholders,
  the Broker's substitution and response scrubbing, `varlatch request`.
- [Backup and restore](./backup-restore.md): `admin backup run`, `restore
  --check`, restore onto the same host, the restore hold.
- [Remote renewal](./remote-renewal.md): the machine proof, refusals,
  settings and the end route of ADR-0074, over the API (approval needs a
  passkey and is covered by Go tests).

## Other surfaces (not mapped yet)

- **Dashboard** (`apps/web`, embedded by varlatchd after `go generate
  ./server/web`; needs Node 26 and pnpm). Passkey sign-in, enrollment links
  (`varlatchd admin bootstrap` without `--cli-credential`), approvals and
  step-up need a browser with a WebAuthn virtual authenticator; `vv` does
  not build the dashboard yet.
- **Browser and device sign-in** (`varlatch login`, `login --start/--wait`):
  needs the dashboard and a passkey.
- **0.23.0 Compose stack** (`scripts/dev.sh`, `pnpm dev:up`: PostgreSQL,
  Convex, the TypeScript `services/varlatchd` and `apps/cli`). Docker, fixed
  ports 8686/8787/3210 shared by every checkout: do not start it on a busy
  machine without changing them (`VARLATCH_DEV_DIR`, `VARLATCHD_PORT`,
  `VARLATCH_WEB_PORT`, `CONVEX_PORT`).
- **MCP server** (`varlatch mcp`), **type generation** (`varlatch types`),
  **import** (`varlatch import`), **sync** (`varlatch sync`; never against a
  real platform), **security controls and approvals**, **members and
  invitations**, **Root KEK rotation** (`varlatchd admin kek rotate
  begin|run|status|finish|abort`, see `docs/operations/key-rotation.md`),
  **tailnet** (never: it joins a real tailnet), **upgrade/self-update**
  (never: reaches GitHub).
