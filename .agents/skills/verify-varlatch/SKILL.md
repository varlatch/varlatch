---
name: verify-varlatch
description: Prove a Varlatch change by driving the real Go varlatchd server and varlatch CLI built from this checkout, against a throwaway local instance (own port, data dir, keys and CLI config; never ~/.config/varlatch, never a real server). Use after changing go/ (sessions and sign-in, values, varlatch run, agent-safe runs and the Broker, backup/restore, admin commands) or whenever a review or claim needs evidence from the running app rather than reading code. Costs no model or API tokens.
---

# Verify Varlatch by driving it

Prove behavior by running the product the way a user does, not by another
review round. The primary surface is the **Go `varlatchd` server plus the
`varlatch` CLI** (`go/cmd/varlatchd`, `go/cmd/varlatch`): most changes land
there. Other surfaces (dashboard, 0.23 Compose stack) are listed in
[features/README.md](features/README.md).

Everything goes through one helper, `scripts/vv` (run it from anywhere in
the repo; `.claude/skills` links to `.agents/skills`):

```sh
V=.agents/skills/verify-varlatch/scripts/vv
$V            # usage
```

Linux only (the server is Linux-only; the helper reads `/proc`). It needs
`git`, `curl`, `python3`, `openssl`, `ss`, and a Go toolchain matching
`go/go.mod`.

## Launch

```sh
$V build      # builds .verify-varlatch/bin/{varlatchd,varlatch} from this checkout
$V up         # prints the run id, e.g. 20261205-120310-2940256; it becomes "current"
```

- `build` finds Go on `PATH`, else `$VV_GO`, else `~/.cache/go-*/go/bin/go`
  or `~/sdk/go*/bin/go`. If the default module cache has entries you cannot
  write (a root `go` run left some), it switches to
  `~/.cache/verify-varlatch/gomod` by itself. First build about 2-3 minutes
  (downloads modules), then seconds. Rebuild after every change to `go/`;
  `doctor` fails when the binaries are older than the code.
- The dashboard is not built (`go generate ./server/web` needs pnpm and
  Node 26); varlatchd serves a placeholder page and logs a warning about it.
  That is expected here.
- `up` creates a fresh instance from nothing: a free port on 127.0.0.1,
  `public_url = http://localhost:<port>`, a random Root KEK and backup key,
  scheduled backups off, and state in `$XDG_RUNTIME_DIR/vv-<run>` (a short,
  private path: the control socket must fit in 107 bytes and varlatchd
  refuses a data dir under a group- or world-writable one).
- **Ready** means the log line `msg="varlatchd is serving"` appeared *and*
  `GET /readyz` answers `{"ready":true,...}` (schema, KEK, installation),
  not just an open port. `up` waits for both (60 s max).
- Then it seeds the **baseline**: `varlatchd admin bootstrap --cli-credential`
  creates the Installation Admin "Verify Admin" and its credential is piped
  straight into `varlatch login --token-stdin` (never printed or saved
  elsewhere); `varlatch org create verify`, `project create app`, `init`
  (writes `varlatch.toml` in the run's repo dir), `env-create development
  --tier development`. `up --bare` skips seeding (a fresh, un-bootstrapped
  installation).
- Run as many instances side by side as you like: each has its own port,
  state and evidence. Never drive an instance this run did not start, and
  never point anything at the operator's real installation.

## Doctor

```sh
$V doctor     # or: $V doctor <run>
```

Read-only. Checks: the recorded PID is this run's varlatchd (its command
line names this run's config); `/readyz` is ready; the process answering
the port is ours (a `/readyz` request id shows up in this run's own access
log); the binaries were built from the current `go/` tree; the CLI config
dir is the isolated one; `whoami` answers as this run's admin against this
run's URL. Run it first, and again whenever something looks off. On
`NOT healthy`: `$V down`, fix, `$V up`.

## Drive

```sh
$V exec <label> '<shell command>'            # assisted mode (as a coding agent): the default
$V exec --human <label> '<shell command>'    # as a person at a terminal (VARLATCH_ASSISTED=0)
$V api <label> <METHOD> <path> ['<json>']    # /v1 as the admin, for setup only the dashboard offers
$V identity <kind> '<name>'                  # agent|broker|service|workload|ci identity in org verify
$V echo-https                                # a local HTTPS destination; prints its port
$V stop ; $V start                           # stop / restart this run's varlatchd, keeping its data
```

`vv exec` runs the command with `bash -c` in the run's repository dir
(`$VV_REPO`, which has `varlatch.toml`), with `varlatch` and `varlatchd`
from this checkout first on `PATH`, and an isolated environment: `HOME`,
`XDG_*`, `TMPDIR` and `VARLATCH_CONFIG_DIR` point into the run's state, and
every inherited `VARLATCH_*` variable is removed. It also sets `VV_URL`,
`VV_CONF` (for `varlatchd admin ... --config "$VV_CONF"`), `VV_DATA`,
`VV_STATE`, `VV_REPO`, `VV_EVIDENCE`. Quote the command in single quotes so
those expand inside the run, not in your shell. It exits with the
command's status.

**Assisted mode is the default on purpose.** The CLI switches to assisted
mode on its own when it sees a coding agent's marker (`CLAUDECODE`,
`CODEX_THREAD_ID`, `CURSOR_AGENT`, `AGENT`, ...), so what it does for you
depends on which agent you are. `vv exec` pins it: `VARLATCH_ASSISTED=1`
(what an agent user gets: Secrets masked in output, short Secrets refused,
no Secret values on the command line, `--replace`/`--confirm` required),
or `--human` for `VARLATCH_ASSISTED=0` (a person at a terminal). Verify
the mode the change is about; when it affects both, drive both.

Each feature's exact commands are in its file under
[features/](features/README.md). Start there.

## Evidence

Every `vv exec` / `vv api` / `vv identity` call writes one transcript to
`.verify-varlatch/evidence/<run>/NN-<label>.txt` in the repo root: label,
run, mode, timestamp, the exact command, stdout, stderr, exit status.
`vv up` writes `00-run.txt` (run, URL, the commit and go/ tree the binaries
were built from); `vv echo-https` writes `echo-received.jsonl` (what the
destination received, as hashes); `vv down` adds `server.log` and
`access.log`. `.verify-varlatch/` is git-ignored.

Proof standards:

- **Exercise the user path**: CLI commands as a user types them. `vv api`
  is only for setup the CLI has no command for (agent and broker
  identities, grants), which a user does in the dashboard through the same
  `/v1` API. Never write to the SQLite file or call test-only endpoints.
- **Capture the action and the resulting state**, each in its own
  transcript: e.g. `values set`, then `values list --json` and a `run`
  that shows the value arrived.
- **Prove values without printing them**: compare `sha256sum` of what the
  child process received with the sha256 of what you stored
  (`printf %s "$X" | sha256sum`). Use synthetic values only.
- **Verify side effects**: the audit log (`varlatch audit list --json`:
  `secret.disclosed` events name items and versions, `client` says whether
  the CLI was assisted), what a destination received
  (`echo-received.jsonl`), files written, exit statuses.
- **A refusal is evidence too**: assert its exit status (64 usage, 77
  auth/denied, 78 assisted-mode or strict refusal; see
  `docs/reference/scripting.md`) and that nothing changed afterwards.
- No mocks: the server, CLI, Broker and TLS are real. The only stand-in is
  `vv echo-https`, a local HTTPS destination in place of a third-party API.
- Report each claim with the transcript path that shows it. Do not report a
  path you did not drive as verified through a different one.

## Cleanup

```sh
$V down       # or: $V down <run>
$V ls         # every run: up/down, URL, evidence dir
```

`down` stops only the processes this run started (varlatchd and, if
started, echo-https), each by its recorded PID after checking the PID's
command line still belongs to this run, never by name or pattern. It copies
`server.log` and `access.log` into the evidence dir, then deletes the
state dir (database, keys, credentials, the repo dir). The evidence in
`.verify-varlatch/evidence/<run>/` stays. Run `down` after every run,
including failed ones. Leave `.verify-varlatch/bin` for the next build.

## Helpers

- `scripts/vv`: everything above; `vv` with no arguments prints usage.
- `scripts/echo-https.py PORT CERT KEY RECEIVED_LOG`: the HTTPS destination
  `vv echo-https` starts. It answers every request with the
  `Authorization` header it received echoed in a JSON body, and logs
  sha256 hashes (never values) of what arrived.
- `scripts/save-credential.py NAME`: used by `vv identity`; writes an
  issued machine credential to `$VV_STATE/<NAME>.cred` (spaces become
  `-`, mode 0600) and prints the answer without it.

## Never

- Read or write `~/.config/varlatch`, or run `varlatch` outside `vv exec`
  (or `eval "$($V shell)"`, which exports the same isolated environment;
  in that shell, tools that read `$HOME`, such as mise shims, may complain).
- Run `varlatch self-update`, `varlatch upgrade`, `setup`, `move` or
  `admin backup verify-remote`/`test-bucket`: they reach GitHub, systemd or
  remote buckets. Never configure `tailnet`, `serve_cli`, real sync targets,
  webhooks or audit export to a real bucket.
- Kill a process by name, or a PID this run did not record.
