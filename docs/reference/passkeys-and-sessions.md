# Passkeys and sessions

Varlatch has no passwords. You sign in with a passkey kept on your
device, in a password manager, or on a security key.

## Your passkeys

Your passkeys are listed in the dashboard under your account, then
Security. Keep at least two, for example a laptop and a security key, so
losing one device never locks you out.

Each passkey is either **trusted** or **unconfirmed**:

- **Trusted:** a passkey you created from a link: setting up the
  installation, an invitation, or a link from whoever runs the server
  (`varlatch admin reenroll`, or `admin recover` for an Installation
  Admin). Passkeys that existed before Varlatch began recording this are
  trusted too.
- **Unconfirmed:** a passkey you added in the dashboard while signed in.
  To make it trusted, choose **Confirm with another passkey** and use one of
  your trusted passkeys with its PIN, fingerprint or face.

Why the difference: someone who stole your signed-in browser session could
add a passkey of their own. They cannot confirm it without one of your
trusted passkeys.

From **0.63.0**, a passkey you create is a post-quantum one (ML-DSA) when
your device or password manager supports it. Others make the usual kind,
and passkeys you already have keep working. One device or password manager keeps one passkey per account, so to
replace an older one, first check that another trusted passkey signs you in;
then remove the old one, add the new one, and confirm it with that other
passkey.

Signing in and approving a CLI sign-in work with any of your passkeys, and
you can remove any of them, as before. Only a **trusted** passkey can approve
sensitive changes, such as turning a security control down or off
([Security controls and approvals](security-controls.md)), or satisfy an
organization's `passkey-verification` control.

If none of your passkeys is trusted, you cannot confirm one yourself: ask
whoever runs the server for a link (`varlatch admin reenroll --identity
<your identity id>`). The passkey you create with it is trusted.

Organization admins can see on the organization's **Security** page
whether every admin has a trusted passkey, along with the security
controls and what each would do ([The Security
page](security-controls.md#the-security-page)).

## Signing in from the CLI

`varlatch login --server <url>` opens your browser, or prints the address
to open, and you sign in with your passkey.

On a machine without a browser, such as a server over SSH or a container,
sign in with a code instead, approving it with your passkey on any other
device:

```sh
varlatch login --server https://vault.example.com --start   # prints an address and a code
varlatch login --server https://vault.example.com --wait    # after you approved it
```

The sign-in is named after the computer: the CLI sends its host name, without the
domain, from **0.76.1**. You see the name under **Account → My computers** and
**Account → Sessions**, and before you approve a code.

`varlatch status` shows where you are signed in and when the credential
expires. Without `--server`, `varlatch login` signs in again to the server
a command here would use: the repository's, or your default server.

## Renewing from your phone

A machine you signed in at with the browser or with a code can ask you to
renew its CLI session from another device, such as your phone, without
signing in at the machine again (Go CLI and a varlatchd server only). For the
full step-by-step guide, including passkeys on your phone, ntfy alerts, desktop
apps, and troubleshooting, see
[Renew from your phone](../renew-from-your-phone.md).

Enroll the machine once, and confirm it with a passkey on the page it
prints:

```sh
varlatch session remote-renewal enable --server https://vault.example.com
```

If you pass `--no-wait`, the CLI prints the confirmation link and exits `0`
with the key still staged; after confirming on your phone, run
`varlatch session remote-renewal enable` again (without `--no-wait`) to collect
the confirmation and finalize the key (otherwise `session renew --remote`
refuses with `enrollment-unconfirmed`). For `remote-renewal enable`, exit `0`
means confirmed, already enrolled, or pending confirmation (with `--no-wait`);
`69` unreachable; `78` refused inside an agent-safe run; `79` refused; `80`
expired; `81` cancelled; `75` not confirmed within `--timeout <s>`; `64` usage
error; `1` other failure (there is no `77` denial).

The machine keeps its own key for this in `remote-renewal/` next to
`credentials.json`, readable by you only
([sealed](#protecting-the-stored-sign-in-on-a-mac) when you turned that
on). A session stored with
`varlatch login --token` or by an older CLI cannot be enrolled: sign in
at the machine first.

Later, before the session expires (or within the 24-hour grace window after it
expires, longer for a [remembered](../renew-from-your-phone.md#remember-a-computer)
machine):

```sh
varlatch session renew --remote --server https://vault.example.com          # prints the request page
varlatch session renew --remote --server https://vault.example.com --wait   # waits up to 10 minutes
varlatch session renew --remote --server https://vault.example.com --cancel # cancels the waiting request
```

Approve the request with your passkey, on its page or (from **0.72.0**) under
Account, My computers, which lists each machine by name. The machine installs
the renewed session the next time any command contacts the server, so you
do not have to wait for the command: `varlatch run` also checks every
minute while its command runs. `--json` prints one document with the
`outcome` (early failures before a command runs, such as exit `78` inside an
agent-safe run, exit `64` usage errors, or `VARLATCH_TOKEN` being set, print
the [error document](scripting.md#when-a-command-fails) instead).
`--wait --timeout <s>` waits for 1 to 600 seconds. In
[assisted mode](assisted-mode.md#when-a-session-runs-out), a new request returns
at once with its link, `--wait` or not, and a later `--wait` takes at most 60
seconds, unless you pass `--timeout`. For `session renew --remote`,
the exit status tells the outcomes apart: `0` renewed (or, without `--wait`,
the request was sent), `75` still waiting at the end of `--wait` (or another
process is handling it), `77` denied, `78` refused inside an agent-safe run,
`79` refused (the `rule` says why; with `retryAfter` when you can ask again),
this machine must sign in again (`lapsed`, `chain-ended`, `sign-in-again`), or
`replaced` (the machine signed in again or out while approval was in flight),
`80` expired, `81` cancelled, `69` the server cannot be reached (the request is
kept: run the command again).

`--cancel` cancels the waiting request (from **0.59.0**, combining `--cancel`
with `--wait` is a usage error, exit `64`): exit `81` and the outcome
`cancelled`. With no request waiting there is nothing to do (from **0.59.0**):
exit `0` and the outcome `none`. If a still-usable approval came first, the
renewed session is installed as usual: exit `0` and the outcome `approved` (an
earlier approval that already lapsed returns `lapsed`, exit `79`). If
the server already closed the request another way, `--cancel` returns that outcome and exit status instead, for example `denied` (`77`) or
`expired` (`80`). From **0.59.0**, a command already waiting for the same server
with `--wait`, such as a desktop app's, ends with `cancelled` (`81`) on its next
check (on 0.58.0 it can exit `75` instead), unless
another process started a fresh request in between (in which case it follows
that fresh request for the rest of its original deadline).

`varlatch status --json` shows a server's `remoteRenewal` once there is
something to report: whether the machine is enrolled, `"disabled": true`
when remote renewal was turned off for its session (from **0.59.0**, left out
otherwise), a waiting request and its page, the last outcome and whether an
earlier chain is still being ended. Without it, nothing is enrolled or pending.
It never contacts a server.

From **0.75.0**, when the server refuses an enrolled machine's stored session,
the command asks the server whether the machine can still ask for a new one, and
says after the error which command helps: `varlatch session renew --remote
--wait`, or `varlatch login`. `status --json` keeps that answer as `canAsk`, with
`canAskCheckedAt`. From **0.76.0**, a refused `varlatch session renew --remote`
keeps it too.

`varlatch session remote-renewal disable` stops new requests for this
machine's session (while the stored session is still valid; for an expired
session that can still ask, use **Stop it asking** in
the dashboard's Sessions list) and closes a waiting one on the server. From
**0.59.0**, the machine remembers it: `status --json` says `disabled`, and
`remote-renewal enable` and a new `session renew --remote` request refuse with
the rule `disabled` (exit `79`), sending no enrollment and no renewal request.
Like other commands that contact the server, both still retry any pending chain
end first, and a pending chain end takes precedence over `disabled`. A request
that was already waiting is settled on the next contact instead: `session renew
--remote` reads its answer, normally `cancelled` with the rule `disabled` (exit
`81`), and a still-usable renewal approved before it was turned off is still
installed. When it was turned off in the dashboard, the machine learns it from
the server's answer to its next request or check. It cannot be turned on again
for the same session: sign in again (`varlatch login`), then run
`remote-renewal enable`.

Signing out with `varlatch logout`, or signing in again, ends the
session and every renewal of it. From **0.76.2**, when you sign in again,
`varlatch login` asks whether the new session may ask for renewals too, under the same computer name,
confirmed with a passkey. Check `logout`'s output to confirm the server
ended them: when the server cannot be reached (or another session is newer),
the CLI says the sessions stay live until expiry or until ended from the
dashboard and retries on its next contact; `varlatch session cleanup` retries
at once, for every server. For an immediate server-side cutoff, use **Revoke**
in the dashboard's Sessions list. `varlatch logout --forget-chain` removes
everything locally without contacting the server: the sessions then stay usable
until they expire, or until you revoke them in the dashboard.

Renewals form a chain, which ends at its maximum age: the first
enrollment plus the installation's chain maximum age (7 days by default;
an Installation Admin can change it, and the end moves with it). No
renewal lasts past it; after that, sign in at the machine again. The
dashboard's Sessions list shows, for each CLI login, whether remote
renewal is on and (from **0.59.0**), while its chain can still be renewed,
when the chain ends (`GET /v1/me/credentials` gives it as
`remoteRenewal.chainEndsAt`).

From **0.75.0**, a person can have a machine
[remembered](../renew-from-your-phone.md#remember-a-computer), if an
Installation Admin allows it (blocked by default). Its chain has no maximum age
(`chainEndsAt` is `null`), it can ask for up to 90 days after its session ended
instead of 24 hours, and each approved session lasts 12 hours. `openUntil` says
until when a machine can ask. Remembering takes a trusted passkey, and so does
every approval.

## Protecting the stored sign-in on a Mac

The CLI keeps your sign-ins in files only your user can read, in plain
text. Whoever gets a copy of those files, for example from a backup, a
synced folder or a script that collects files, can use them from any
machine until they expire. On a Mac with a Secure Enclave you can have the
CLI seal them with a key that cannot leave that Mac:

```sh
varlatch session protection enable
```

It is off until you turn it on, and nothing changes in how you use the
CLI: there is no prompt, and every command, `varlatch run` and the desktop
app work as before. From then on, every sign-in, waiting sign-in and
[remote renewal](#renewing-from-your-phone) key is stored sealed. The
server addresses, names and expiry times stay readable.

**What it does not do.** It does not protect you from a program that runs
as you on this Mac: that program can run `varlatch`, or have the Mac open
the files, as you can. Keep using the
[agent-safe mode](coding-agents.md) for that.

When you turn it on:

- Stop any long `varlatch run` first, and upgrade every copy of the CLI on
  the Mac. An older CLI cannot read a sealed sign-in: it acts as if you
  were signed out. Signing in with it stores that sign-in in plain text
  again, which `varlatch status` then tells you.
- Copies made before, such as a Time Machine backup, still hold the
  earlier sign-ins in plain text. Run `varlatch logout` and sign in again
  to end those. A credential stored with `varlatch login --token-stdin`
  may never expire: replace it, and revoke the old one in the dashboard.

`varlatch status` says when a sign-in is still in plain text, or cannot be
opened. The sealed files need the Mac's user to have logged in once since
it started; until then commands say so and change nothing.

```sh
varlatch session protection disable    # store the sign-ins in plain text again
varlatch session protection reset      # remove the sign-ins this Mac cannot open
```

Run `disable` before you go back to an older CLI. **On a new Mac,** or
after erasing this one, sign-ins copied or restored from the old Mac
cannot be opened: run `reset`, then sign in again. `reset` refuses while
everything opens, and while the key may only be unusable for now;
`--force` removes the sign-ins in that last case too. The removed sign-ins
stay live on their servers until they expire, or until you end them in the
dashboard (Account, Sessions).

With `--json`, each command prints one document
([Scripting](scripting.md)). The exit status is `78` on a machine that
is not a Mac, or when this Mac cannot make a key, for example because it
has no Secure Enclave; `77` when the sealed sign-ins cannot be
opened, for now or for good; `75` when `enable` worked but a copy in plain
text was too new to remove; `1` when `reset` has nothing to do.

## The default server

The first server you sign in to becomes your **default server**. Commands
outside a repository use it when you give no `--server` and set no
`VARLATCH_SERVER`, such as `varlatch org create` or `varlatch project
create`, and `varlatch init` writes it into `varlatch.toml`. With no
default, they use the only server you are signed in to.

A repository never uses it: its `varlatch.toml` names its own server, so
signing in somewhere else never moves where a repository's values go. A
`varlatch.toml` without a server is an error that names the line to add.

Signing in to another server never replaces the default. To see it, and
to change it:

```sh
varlatch server                            # the server a command here uses, and the default
varlatch server use https://vault.example.com   # a server you are signed in to
```

Signing out of the default server forgets it. The setting lives in
`settings.json`, next to your credentials
([What Varlatch puts on your machine](uninstall.md#what-varlatch-puts-on-your-machine)).

## Signing out

Signing out of the dashboard ends the browser's access at once: the
short-lived tokens the dashboard took from that browser session stop
working immediately, and so do those of a session you end from another
browser. The CLI sign-in is a credential of its own (12 hours by default,
`--ttl` to shorten it): signing out of the browser you signed in with does
not end it. Run `varlatch logout`, or revoke it under your account's
**Active sessions** in the dashboard.
