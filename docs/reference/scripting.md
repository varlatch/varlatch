# Scripting the CLI: JSON output, exit statuses, and help

The `varlatch` CLI is meant to be driven by scripts, CI, and coding agents
as well as people. For them it offers JSON output on every read command,
distinct exit statuses, and help that never fails.

## JSON output

Add `--json` to print one JSON document on stdout instead of the human
format. Diagnostics stay on stderr, including the
[credential expiry warning](#credential-expiry-warnings), so a
script should not expect stderr to be empty. Every document has
`"version": 1`; a change that removes or renames a field raises it. The
human formats do not change either: scripts that parse them keep working.

| Command | Document |
| --- | --- |
| `varlatch status --json` | stored credentials and the repository context; with `--probe`, each valid credential's `identity` (id, name, kind) and `organization` (id, slug, name, or null for a person), where the server can say; `credentialProtection` while the stored sign-ins are [protected](passkeys-and-sessions.md#protecting-the-stored-sign-in-on-a-mac): `kind` (the key store, null when unknown) and `state` (`on`, `incomplete`, `unavailable`) |
| `varlatch session protection enable --json`, `disable --json`, `reset --json` | `credentialProtection` as above, or null when it is off; `changed`; for `enable` also `replace` (servers whose credential may never expire), for `reset` also `removed` (servers signed out on this machine) |
| `varlatch whoami --json` | `server`, and the caller as the server answers: `identity` (id, name, kind, email: null for a machine; for an account with no email address, such as a passkey-only one, a placeholder ending in `.invalid`, which the human output leaves out), `organization` (null for a person), `credential` (id, name, kind, expiresAt; never the token), `listener`, and on the tailnet listener `tailnet` (the device) |
| `varlatch context --json` | the resolved context; `serverSource` says where the server came from: `flag`, `env-var`, `local-override` or `repository` |
| `varlatch server --json` | `server` and `serverSource` for a command here (outside a repository also `default` or `only-credential`; both null when none resolves), `defaultServer`, `signedIn` |
| `varlatch env list --json` | `environments`: name, tier, kind, selected |
| `varlatch values list --json` | `environment`, `items`: name, sensitive, source, rotating (never a value) |
| `varlatch validate --json` | `environment`, `result` (`valid`, `invalid`, `incomplete`, `no-contract`), `complete`, `missing`, `invalid`, `unresolved`, `notEvaluated`, `exitCode` |
| `varlatch import <file> --json` | `file`, `dryRun`, `target`, `offline`, `items` (name, type, sensitive, inContract, line), `references`, `contract` (newItems, revision), `stored`, `deleted` (never a value) |
| `varlatch contract push --json` | `revision`: id, contentHash, active, semanticsVersion |
| `varlatch contract show` | the active revision (always JSON) |
| `varlatch org list --json` | `organizations`: id, slug, name |
| `varlatch project list --json` | `organization`, `projects`: slug, name, contractAuthority |
| `varlatch identity list --json` | `organization`, `identities`: id, name, kind, retired, lastSeenAt |
| `varlatch identity reach <identity> --json` | `organization`, `identity` (id, name, kind, state, disabledReason, liveCredentials), `organizationActions`, `projects` (each with `actions` and `environments`, each with `actions`: action, grants, conditions), `requirements` (id, version, target, selector, condition), `notes` |
| `varlatch credential list <identity> --json` | `identity`, `credentials`: id, kind, name, createdAt, expiresAt, revokedAt, lastUsedAt |
| `varlatch credential issue <identity> --name <name> --out <file> --json` | `identity`, `credential`: id, kind, name, expiresAt, maxUses; `out`, the file that holds the token (never the token) |
| `varlatch security report --json` | `organization`, `credentialReview`: `generatedAt`, `idleDays`, `summary` (reviewed, listed, neverUsed, idle, noExpiry), `items` (id, name, kind, createdAt, expiresAt, lastUsedAt, issuedBy, `identity` with id, name, kind, state, disabledReason, and `reasons`: never-used, idle, no-expiry; never a token), `expiry` (warningDays, `summary` with soon and expired, `items` as above with `state` soon or expired instead of reasons), and, where the server has `security.refused-destinations`, `refusedDestinations`: `generatedAt`, `sinceDays`, `checked`, `unresolved`, `items` (kind, id, name, scheme, host, port, reason, since), or null without `organization.manage` |
| `varlatch security status --json` | `organization`, `enforceAvailable` (whether any control can be enforced), `enforceable` (the controls this server can enforce), `controls` (`availableModes`, the modes every control accepts, `window` with days, since, generatedAt or null, `items`: each control as in `security controls` (with its own `availableModes` on servers from this release) plus `explanation` with report and enforce, and `counts` with total, currentHour, pending, entries, or null), `approvalKeys` (`summary` with admins, withTrustedKey, withoutTrustedKey; `items`: identity, trusted, unconfirmed, lastConfirmedAt, passkeys with name, trust, trustedVia, createdAt, trustedAt; never key material), `credentialReview` (as in `security report`), `requirements` (count, protectedBy, items), `checklist` (id, title, why, url), `unavailable` (section, reason `not-permitted` or `not-supported`), `incidentFreeze` (the open incident freeze as the API returns it, or null), `auditExport` (last; `enabled` and `export` as `varlatch audit-export show --json` prints them, or null where the server has no audit export or the caller may not manage the organization, which `unavailable` does not list); a part that is unavailable is null |
| `varlatch security controls --json` | `organization`, `items` (control, mode, config with defaultTtlSeconds and maxTtlSeconds or null, version, changedAt, changedBy, and `availableModes`, the modes the server accepts for that control), `availableModes` (the modes every control accepts) |
| `varlatch security set <control> <mode> --json` | `organization`, `control` (as in `security controls`), `changed`, `loosened` |
| `varlatch audit-export show --json` | `organization`, `enabled` (false when the host operator turned audit export off), `export`: the live export, else the most recent, else null, as the API returns it (never the key); `create`, `remove` and a new key print `organization` and `export`, `change` adds `changed` and `loosened`, `check` prints `ok`, `message`, `conditionalCreation`, `objectLock`, `keyCanRead`, `retentionReadable`; see [audit export](audit-export.md) |
| `varlatch audit list --json` | `organization`, `events`: the audit events as the API returns them |
| `varlatch tailnet requirements --json` | `organization`, `requirements`: as the API returns them |
| `varlatch scan --json` | findings and files not scanned; see [secret scanning](secret-scanning.md) |
| `varlatch integrations list --json` | `project`, `integrations` (`id`, `environment`, `platform`, `destination`, `status`, `lastPushAt`, `exclusions`, `names`, and more; never a value), `notReadable`; see [integrations](integrations.md#list) |
| `varlatch sync check --json` | `result` (`match`, `drift`, `incomplete`, `unchecked`), `platform`, `base`, `destination`, `environment`, `keySet`, `counts`, `keys` (name, destination, status, reason), `exitCode` (never a value); see [sync check](sync-check.md) |
| `varlatch doctor --json` | the installation health report |
| `varlatch self-update --check --json` | the available release |
| `varlatch login --start --json` | `verificationUri`, `userCode`, `expiresAt`, [`next`](#when-a-command-fails) (never the sign-in's private device code) |
| `varlatch login --wait --json` | `state`: `signed-in` (with `credentialId`, `expiresAt`), `pending`, `denied`, `expired`, or `consumed` (with `credentialId`) |

`varlatch audit export` always prints NDJSON.

### When a command fails

A command with `--json` that fails before it printed anything prints one
document about the failure, and the same text on stderr as without
`--json`:

```json
{
  "version": 1,
  "error": {
    "code": "INVALID_CREDENTIAL",
    "message": "Error INVALID_CREDENTIAL: Invalid credential",
    "exitCode": 77,
    "requestId": "req_0b41bbd1-3bac-47e8-8781-3e96e6c0635d",
    "next": {
      "who": "agent",
      "do": "Ask for a renewed session. Do not sign in again. ...",
      "url": null,
      "code": null,
      "expiresAt": null,
      "run": "varlatch session renew --remote --json --server https://vault.example.com"
    }
  }
}
```

- `code` is the server's, or `USAGE` (64), `SERVER_UNREACHABLE` (69),
  `WAITING` (75), `NOT_AUTHENTICATED` (77), or `FAILED`. New codes may come:
  treat one you do not know by its exit status.
- `next` is what gets the command going again, or null when there is nothing
  to suggest. `who` is who acts: `agent` is whoever ran the command, `human`
  is the person, who opens `url` (and enters `code`) before `expiresAt`. `run`
  is the command to run: at once when `who` is `agent`, after the person says
  they are done when it is `human`.

The same `next` is in the documents of `login --start --json`,
`session renew --remote --json`, and `session remote-renewal enable --json`
while they wait for a person. `varlatch run`, `varlatch request` and
`varlatch mcp` never print the error document: their stdout is not theirs.

## Exit statuses

| Status | Meaning |
| --- | --- |
| 0 | Success. |
| 1 | Any other failure: a server error, a file that cannot be read, a failed write. |
| 64 | The command line is wrong: an unknown command or subcommand, a missing argument, flags that conflict, or a value given the way assisted mode refuses. Checked before any credential is needed, so it is 64 whether or not you are signed in. Nothing was changed. |
| 69 | The server cannot be reached, or is in maintenance or overloaded (502, 503, 504), including an error page from a proxy in front of it. Try again later. |
| 75 | `varlatch login --wait` reached its deadline while the sign-in still waits for approval. The sign-in is kept: run `--wait` again. Also: a change waits for your [approval](security-controls.md#approvals) and the CLI does not wait for it (assisted mode), or the approval expired before anyone approved it. Nothing was changed. |
| 77 | Not authenticated, or the server denied the request (401, 403). Also: an approval was denied or cancelled, was already used, or does not fit the request; an organization that needs a verified passkey sign-in refused this one (`PASSKEY_VERIFICATION_REQUIRED`: run `varlatch login` again). |
| 130 | Ctrl-C stopped the wait for an approval; the CLI cancelled it. Nothing was changed. |
| 78 | Strict startup found a violation, or assisted mode cannot mask a Secret shorter than 8 bytes. The command was not started. |

These keep the meanings they always had:

- `varlatch validate`: 1 when the environment is invalid, 2 when not every
  item could be evaluated with this identity's access. With `--json` too.
  Also 2 when the project has no active Contract (`result` is
  `no-contract`): nothing says what the environment needs, so nothing was
  checked. Up to 0.76.4 this was 0 and `valid`.
- `varlatch scan`: 1 for findings or when the scan could not run, for any
  reason; 2 when some files were not scanned.
- `varlatch types --check`: 1 when the file is stale or missing.
- `varlatch sync check`: 1 for drift (a key differs, or is missing on or
  extra on the platform); 2 when not everything could be checked and no
  drift was found. With `--json` too. See [sync check](sync-check.md).
- A command whose change needs your [approval](security-controls.md#approvals):
  0 once you approved and the change was made; 75 when the approval
  expired, or in assisted mode as soon as the address is printed; 77 when
  it was denied, cancelled, closed by the host operator's reset or does
  not fit; 130 for Ctrl-C. Only the server's summary, the address and the
  expiry are printed, on stderr.
- `varlatch login --wait`: 0 once the credential is stored; 75 when the
  sign-in is still waiting for approval at the deadline (60 seconds, or
  `--timeout` up to 600); 77 when it was denied, expired, or already
  collected; 69 when the server cannot be reached (the sign-in is kept). It
  never exits 0 before a credential is stored.
- `varlatch session renew --remote`: 0 when renewed (or, without `--wait`,
  when the request was sent); 75 when `--wait`, or its `--timeout`, ends with the request still
  waiting, in assisted mode as soon as a new request is sent (or another process is handling it); 77 when it was denied; 78 when
  run inside an agent-safe run; 79 when the server refused it, it was refused
  locally (from 0.59.0 including outcome `refused` with rule `disabled`), the machine must sign in again,
  or `replaced` (signed in again or out while approval was in flight); 80 when
  it expired; 81 when it was cancelled; 69 when the server cannot be reached
  (the request is kept). With `--cancel` (from 0.59.0, `--cancel` with
  `--wait` exits 64): 81 once cancelled, 0 with the outcome `none` when no
  request was waiting (from 0.59.0), 0 with `approved` when a still-usable
  approval came first, or the server's final outcome if it already
  closed the request (such as 77 `denied` or 80 `expired`). Early
  failures (exit 78 in an agent-safe run, 64 usage error, or 1 when
  `VARLATCH_TOKEN` is set) have no `outcome`: with `--json` they print the
  [error document](#when-a-command-fails). See
  [Renew from your phone](../renew-from-your-phone.md#scripting) and
  [Passkeys and sessions](passkeys-and-sessions.md#renewing-from-your-phone).
- `varlatch session remote-renewal enable`: 0 when confirmed, already
  enrolled, or still pending confirmation (such as with `--no-wait`); 69 when
  the server cannot be reached (the enrollment is kept); 78 inside an
  agent-safe run; 75 when `--timeout` passed without a confirmation; 79 when
  refused (including `disabled` from 0.59.0); 80 when
  the enrollment expired; 81 when it was cancelled. It has no 77 denial status, and early failures (64, 78, or 1 when `VARLATCH_TOKEN`
  is set) print the [error document](#when-a-command-fails) instead of their own.
- `varlatch upgrade` and `varlatch self-update`: 69 when GitHub cannot be
  reached in 30 seconds or answers with a server error (5xx); 1 for any
  other failed release lookup, such as a release that does not exist.
- `varlatch request`: 0 when the destination answered, whatever the HTTP
  status (as curl), and the response was written whole; 1 when the Broker
  refused the request, or the response was cut off or could not be written;
  77 when the Broker did not accept the per-run proxy credential; 69 when the
  Broker cannot be reached.
- `varlatch run`: once the command has started, the command's own status
  (128 plus the signal's number when a signal ended it). Before that, the
  statuses above: a run refused for its flags exits 64, one that cannot
  authenticate 77. Its own options, before `--`, are checked strictly in
  every mode before anything is fetched or started: an unknown option
  (a misspelling such as `--allow-unmask`, or `--environment=<name>`, which
  is not supported), an option without its value, an option given twice
  (`--allow-unmasked`, `--allow-inherited`, `--allow-host`, `--target`, and
  `--omit` repeat), or an argument before `--` exits 64. So does an
  `--omit` name that is neither stored in the environment nor in its
  Contract, checked before the command starts (in a default run, before any
  Secret is disclosed). Everything after `--` goes to the command unchanged.

## Credential expiry warnings

A machine credential (the kind `varlatch credential issue` and the
dashboard issue for a machine) says so in its last 7 days before its
expiry, however long it was issued for, on every API response to a request
it authenticates, errors included: the response carries a
`Varlatch-Credential-Expires` header with the expiry as an ISO 8601 UTC
timestamp, such as `2026-11-17T12:00:00.000Z`. Nothing renews such a
credential but a person. Credentials without an expiry or expiring later
get no header, and neither do unauthenticated requests. Nor do credentials
that are renewed by design: a person's dashboard sessions and `varlatch
login` sign-ins, OIDC exchanges, and agent-safe runs. A program that calls
the API directly can read the header to warn ahead.

When the CLI authenticates with `VARLATCH_TOKEN` and the server sends the
header, it prints one warning on stderr per command, never on stdout:

```text
varlatch: credential for https://vault.example.com (VARLATCH_TOKEN) expires 2026-11-17T12:00:00.000Z; issue a new one (`varlatch credential issue`) and replace VARLATCH_TOKEN before then
```

`varlatch run` prints it before the command starts, so the command's own
output is unchanged, and stdout of every command, `varlatch env list`
included, stays exactly as without the warning. Inside an agent-safe run
the CLI does not warn: the run's own credential ends with the run. A
credential stored by `varlatch login` keeps its own warning, from the
expiry recorded at sign-in, and a command warns at most once either way.

## Browser sign-in from an app

`varlatch login --server <url>`, the browser sign-in, prints two lines on
stdout, then waits for the sign-in page to call back:

```text
Complete passkey sign-in in your browser:
  https://vault.example.com/enroll?callback=http%3A%2F%2F127.0.0.1%3A50123%2F
```

The second line is the address, indented by two spaces. These lines do not
change, so an app that drives the sign-in can read the address from them.

The CLI also opens the address in the default browser: with `open` on
macOS, `xdg-open` on Linux and other systems, and the URL handler,
`rundll32 url.dll,FileProtocolHandler`, on Windows. An app that opens the
address itself sets `VARLATCH_NO_BROWSER=1`. With `VARLATCH_NO_BROWSER` set
to anything but an empty value or `0`, the CLI opens nothing and prints the
same lines. An older CLI ignores the variable and opens the browser as
well, so an app can set it whatever the CLI's version.

## Help

- `varlatch --help`, `varlatch -h`, `varlatch help`, and `varlatch` alone
  print an overview of every command on stdout with status 0.
- `varlatch help --all` prints the usage of every command.
- `varlatch <command> --help` and `varlatch help <command>` print that
  command's entries, also with status 0, and contact no server.
- A `--help` after `--` in `varlatch run -- <command>` belongs to the
  command.
- An unknown command exits 64. Stderr names the command you probably meant,
  when there is one, and where to find the rest.

## Options

Every command refuses an option it does not know, an option without its
value, an option given two values, and an argument it has no use for. It exits
64 before it contacts a server (`varlatch scan` exits 1, as for all its
failures), and names the option you probably meant. Write a value after a
space: `--environment production`, not `--environment=production`.

`--env` is another way to write `--environment` (or `-e`). After `--`, it
belongs to the command that `varlatch run` starts.

When the server finds no environment of that name, the error lists the ones
the project has.
