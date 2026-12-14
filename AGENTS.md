# Working on Varlatch

Start with [STATE.md](STATE.md) for the release and current pointers. Read the
code and tests for the area you are changing.

## Find the right directory

- `go/` is the Go module. The CLI starts in `cmd/varlatch/`, the daemon in
  `cmd/varlatchd/`. Server behavior lives in `server/`, shared code in
  `lib/`, SQLite storage in `lib/storage/` and schema changes in `server/db/`.
- `apps/web/` is the dashboard. The root pnpm workspace includes `packages/`
  (SDK, protocol and libraries). `apps/docs/` has its own workspace.
- Edit `packages/protocol/openapi.yaml` for the HTTP contract. Check generated
  clients and `go/server/api/` when it changes.
- `docs/` holds user guides, operations and reference material. `infra/`
  holds deployment files. See `scripts/` and `.github/workflows/` for checks.

## Verify the change

From the repository root, use the toolchain in `go/go.mod` and the pnpm version
in `package.json`. Run `pnpm install --frozen-lockfile` for the JS tests.
Start with the fast check. It vets changed Go packages and skips unfiltered
multi-minute suites. Select the affected tests explicitly, for example

```sh
scripts/fast-check.sh --base origin/main
scripts/fast-check.sh --base origin/main --run '^TestStartStopRestart$'
(cd go && go test -count=1 -run '^TestStartStopRestart$' ./server/daemon)
(cd go && go test -race -count=1 -run '^TestBrowserRoundTrip$' ./server/httpserver)
scripts/pre-pr-check.sh --base origin/main
```

For changes to user-visible behavior, use the isolated
[verification helper](.agents/skills/verify-varlatch/SKILL.md) and record
what you observed in the PR. Never use an operator's installation or data.

## Keep startup short

- Update a focused topic page in `docs/` or beside the affected package.
  Stop appending PR summaries to `go/README.md`. Search that history as needed.
- Add user-visible notes under `Unreleased` in `CHANGELOG.md` on the PR. Any
  intentional breaking `/v1` change must touch `CHANGELOG.md` or the `openapi`
  CI job fails. Keep internal-only refactors and implementation details in the
  PR description rather than `CHANGELOG.md`.
- Keep one orchestrator thread per milestone. At a milestone boundary or
  roughly 400 to 600 items, update `STATE.md` with open work and links,
  launch the next thread with `t3_thread_launch`, then settle the old one
  with `t3_thread_organize(action="settle")`. Keep the handoff brief.
