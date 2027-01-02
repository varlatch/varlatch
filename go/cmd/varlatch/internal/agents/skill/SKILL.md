---
name: varlatch
description: >-
  Use in a repository that has varlatch.toml, or when the user mentions
  Varlatch, secrets, environment variables, or .env files for running,
  testing, deploying, or setting up a project, or asks whether an
  environment is ready to deploy. Covers moving .env files into Varlatch
  without reading them, running commands with configuration injected,
  checking an environment's readiness, adding or generating secrets without
  seeing them, Contracts and generated types, and working inside an
  agent-safe run.
license: Apache-2.0
metadata:
  generator: varlatch {{VERSION}}
---

# Varlatch

This project keeps its configuration and secrets in Varlatch. You drive the
`varlatch` CLI with the human's own credential. Secret values must never pass
through your context: the CLI keeps them out as long as you follow these rules.

## Rules

1. **Start every command with `varlatch --assisted`.** It masks secrets and
   refuses unsafe forms. A command printed without `--assisted` is for the
   human's own terminal: never run it yourself.
2. **Never read, print, or create `.env` files**, and never read Varlatch's
   credential store. `varlatch --assisted import <file> --dry-run` shows a
   file's names without values. In a repository with `varlatch.toml`, never
   run `varlatch init`.
3. **Never put a secret value in a command, print one, or write one to a
   file.** Generate a random one with `--generate hex:32`. A credential that
   someone else issued (an API key, a password) is the human's to enter:
   never invent one.
4. **Work in the environment the human named, else in the project's default**
   (`varlatch --assisted context --json`). Never switch environment or server
   to get around something missing, and never change the default server.
   Outside a repository, pass `--server` with the server the human named.
5. **Changing something that exists needs the human's approval for that named
   item, in that environment**: replacing, overriding an inherited value, or
   deleting a value, and making an item not secret (which applies to every
   environment). `--replace <NAME>` and `--confirm <NAME>` record that
   approval: add them only after you have it. Approval for one item never
   covers another.
6. **Create a value only when the task asks for it**, or the human approved it.
   Starting or checking an app never authorizes creating a value. Report a
   missing one.
7. **Never show a secret unmasked, and never work around a refusal** or a
   sandbox. Report it. `--allow-unmasked` and `--no-redact` are the human's.

## Is an environment ready?

```sh
varlatch --assisted validate -e <environment> --json
```

`result` is `valid`, or says what is `missing` or `invalid`. `incomplete` and
`no-contract` mean that it was not checked: never call that ready. Listing
values does not check anything.

For a missing value, name the item and the environment, and give the human this
command for their own terminal, where it asks without showing the value (keep
`--server <url>` if you used one), or point them to the dashboard:

```text
varlatch values set <NAME> -e <environment>
```

## Running something

```sh
varlatch --assisted run -e <environment> -- <command>
```

Only what the command prints through `run` is masked. To keep the output,
redirect the run itself (`varlatch --assisted run -- <command> > out.txt`),
never inside it. Never print, encode, or compare the environment.

When `run` says that no values are stored in Varlatch, the command got only
what it already had. Check what it needs before you call the run a success or a
failure.

Exit 78 means that the configuration cannot run as it is, and the error lists
the remedies. You may leave an item out (`--omit <NAME>`) without asking only
when the command's code or documentation shows that it does not use the item;
then name every item you left out, and say whether the task itself was done.
Every other remedy is the human's decision: read `references/run.md` first.

## When a step needs the human

Signing in, renewing a session, approving a change, entering a secret: **start
it yourself, give the human the link or the command, and stop.** Never open or
approve a link for them, and never wait in a loop. Continue after they say they
did it.

- **Session ran out** (exit 77, and the error offers `session renew --remote`):
  run the command in the error, `--server` included, with `--json`. Give them
  the `url`, and afterwards run your own command again. Do not sign in: that ends the
  approval from their phone.
- **Not signed in:** `varlatch --assisted login --server <url> --start` prints an
  address and a code. After they approved, run it with `--wait` in place
  of `--start`.
- **A change needs approval** (exit 75, with an address): afterwards run the
  command it printed, with `--approval <id>`.

## Reading output

Pass `--json` and parse it. A failure has `error.code` and often `error.next`:
`who` acts (`agent` is you), what to `do`, the `url` and `code` to show, and the
command to `run`. Exit statuses: 64 wrong command line, 69 server unreachable
(tell the human which server, and that a sandbox may block it), 75 waiting for
the human, 77 not signed in or denied, 78 configuration that cannot run.

## Moving a `.env` file in

```sh
varlatch --assisted import .env --dry-run --json
varlatch --assisted import .env --contract --delete-source --json
varlatch --assisted contract activate <revision>
```

The dry run marks the names that the environment already has: the file may be
an older copy, so ask about each. New items are secrets unless named with
`--plain <NAME>`, for items the human confirmed are not. Activate
`contract.revision.id` if the import made one.

## Inside an agent-safe run

When `VARLATCH_AGENT_RUN` is set, your variables hold Placeholders, not secrets,
and curl and fetch are refused (`CONNECT tunnel failed, response 502`). Use
`varlatch --assisted request`, with double quotes so that the shell fills in the
Placeholder:

```sh
varlatch --assisted request -H "Authorization: Bearer $STRIPE_KEY" https://api.example.com/v1/charges
```

## More

Read the one for the task. `varlatch --assisted agents guide <topic>` prints it
too.

- `references/run.md` (`run`): exit 78 and its remedies, storing and rotating
  values, comparing with a platform (`sync check`), integrations.
- `references/setup.md` (`setup`): signing in, `init`, importing, Contracts,
  types, CI checks.
- `references/agent-run.md` (`agent-run`): agent-safe runs and `request`.
- `references/contract.md` (`contract`): changing whether an item is secret.
- `references/self-hosting.md` (`self-hosting`): running a Varlatch server.
