# Join a team

Someone on your team runs a Varlatch installation and sent you an
invitation link. Three steps take you from that link to running your
application with its configuration.

You need a browser that supports passkeys.

## 1. Create your passkey

Open the link you were sent and create your passkey. Varlatch has no
passwords: the passkey stays on your device, in your password manager, or
on a security key. The link works once. The page then shows the next two
steps, with your installation's address filled in.

Add a second passkey later, under your account, then Security, so losing
one device never locks you out:
[Passkeys and sessions](reference/passkeys-and-sessions.md).

## 2. Install the CLI

On Linux and macOS:

```sh
curl -fsSLo install.sh https://varlatch.com/install.sh && sh install.sh
```

On Windows, in PowerShell:

```powershell
irm https://varlatch.com/install.ps1 -OutFile install.ps1; if ($?) { powershell -NoProfile -ExecutionPolicy Bypass -File .\install.ps1 }
```

The installer then asks for your server's address, the one in your invitation
link, and signs you in: your browser opens, and you approve with your passkey.
Press Enter to skip that and sign in later.

*(If your admin enabled CLI hosting on the server, you can also run
`curl -fsSLo install.sh https://vault.example.com/install.sh && sh install.sh`.)*

The script verifies the release's signature before it installs anything. To
install the exact release your server runs, or to verify with `cosign` yourself,
see [Install the CLI](reference/install-the-cli.md).

## 3. Run your application

In your copy of the repository, which already has `varlatch.toml`:

```sh
varlatch run -- npm run dev
```

If you are not signed in yet (you skipped it, or the installer is of release
0.65.0 or earlier, which does not ask), sign in first with the address in your
invitation link: `varlatch login --server https://vault.example.com`. On a
machine without a browser, sign in with a code instead:
[Signing in from the CLI](reference/passkeys-and-sessions.md#signing-in-from-the-cli).
When the credential expires (12 hours by default), `varlatch login` signs you
in again.

`varlatch run` gives the values to your command as environment
variables. No file of secrets is written to disk. To run against another
environment, add `-e`, for example `varlatch run -e staging -- npm test`.

## What you can reach

A member can read and change development environments, read staging
environments, and see only the names of production items. An admin can
grant more: [Members and access](reference/members.md).

## Where to go next

- [Set up a project](set-up-a-project.md), for a repository that has no
  `varlatch.toml` yet.
- [Set up with a coding agent](set-up-with-an-agent.md): let an agent use
  the configuration without reading Secrets.
- [CI and other machines](reference/ci-and-machines.md).
