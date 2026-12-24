# Set up with a coding agent

Your coding agent can take you from nothing to a repository that runs on
Varlatch. It helps you put the server on a Linux machine of yours, installs
the CLI, connects a repository, and moves its `.env` files in. You do the
steps that need you: running the server install, signing in with your passkey,
choosing names, and typing any secret it does not have. Give your agent this,
in your repository or in any other folder:

```text
Set up Varlatch for me, following
https://docs.varlatch.com/set-up-with-an-agent.md
Do not open any .env file.
```

The address is this page as plain text, which agents read more reliably.
Agents: read all of it, for example with `curl`. A summary of this page leaves
out steps you need.

Your agent asks for your Varlatch server's address. If you have no server
yet, it helps you choose where to run one and gives you the commands: you run
them yourself, because setup shows you recovery keys that no agent should see.

The steps below are plain shell commands. Nothing is piped into a shell, and
you can read every step before your agent runs it.

## Before you start

- **A Varlatch server, or a Linux server to install it on.** One person on
  your team installs it, once ([Install Varlatch](self-hosting.md)). A small
  one is enough: 1 GiB of memory and 5 GB of disk. Only want to look around
  first? Your own machine will do, Windows and Mac included.
- **An account on the server.** Setup makes you one when you install the
  server. Otherwise you open an invitation and create your passkey
  ([Join a team](join-a-team.md)).
- **A repository to connect**, now or later. The server and your sign-in do
  not need one.

## What you do, and what your agent does

| Step | Your agent | You |
|---|---|---|
| Set up a server, if you have none | asks where it will run and how people reach it, checks what it can, and gives you the commands | run them on that server, create the first passkey, and store the two recovery keys |
| Install the CLI | runs the installer for the release your server runs; it checks the release's signature | |
| Sign in | starts the sign-in and gives you an address and a code | approve it with your passkey |
| Connect a repository | runs `varlatch init` in it | say which repository, and choose the organization and project |
| Move `.env` files in | shows the names it found, without values, then imports | say which items are not secret, and approve each value Varlatch already has |
| Missing values | names them, and gives you a command for each | type each value into the hidden prompt |

Your agent never sees a secret value on this path. Assisted mode
([Assisted mode](reference/assisted-mode.md)) protects against accidents:
your agent runs as you, so your approvals are what stop deliberate misuse.

---

> **Humans can stop reading here.** Everything below is the step-by-step
> runbook your coding agent follows when you give it the prompt above.

## For the coding agent

Follow these steps in order. They hold until `varlatch init` has installed
the Varlatch skill; from then on, follow the skill and the `AGENTS.md`
block too.

**Rules.** Start every Varlatch command with `varlatch --assisted`. Never
read, print, or create `.env` files, not even with the values masked (the
import in step 5 lists the names), and never put a secret value in a
command. Signing in, choosing names, and typing a secret belong to the
human: when a step needs them, give them what the step says and wait for
their answer. Setting up a server is the human's too: never run
`install.sh --server`, `varlatch setup`, or `sudo` yourself, and never ask
for a recovery key or a sign-in link. When a command is refused for missing
permission, stop and tell the human: never work around it.

### 1. Find the installation

You may have been started in a repository, on the server, or in an empty
folder. Steps 1 to 3 need no repository: do not ask for one yet, and do not
make one.

If you are in a repository that already has `varlatch.toml`, it is already set up, and the
file names its server: use that address, and never run `varlatch init` there.
Check the version below, install the CLI (step 2), sign in (step 3), and go
to step 6.

Otherwise use the address the human gave you. If they gave none, ask: "Do you
already have a Varlatch server? If so, what is its address?" If they have
none, follow [No server yet](#no-server-yet), then come back here with its
address.

The installation reports its version without signing in:

```sh
curl -fsS https://vault.example.com/v1/meta
```

`serverVersion` in the reply is the release to install.

#### No server yet

The human runs every command in this part in their own terminal, on the
machine that will be the server. You explain, check, and wait.

1. Ask where the server will run, and how people will reach it. The goal is a
   Linux server that stays on, which the team, CI, and other machines can
   reach: recommend **public**, or **proxy** when that server already has a
   web server on ports 80 and 443. When they have no such server, any
   provider's smallest Debian or Ubuntu machine with 1 GiB of memory is
   enough: renting it is theirs to do. Offer **localhost** only to someone
   who wants to look around first, and tell them that nobody else can use it.

   | Choice | Address | What it needs |
   |---|---|---|
   | **public** | `https://vault.example.com` | a Linux server, a DNS name that points to it, and TCP ports 80 and 443 open and free |
   | **proxy** | what their reverse proxy serves | a Linux server, and an HTTPS proxy that forwards to `127.0.0.1:8686` |
   | **localhost**, only to try it | `http://localhost:8686` | you, the server, and the human's browser are all on this one machine: Linux, or [Windows or a Mac](#localhost-on-windows-or-a-mac) |

   Do not offer **localhost** when you run somewhere else than the human's
   browser, such as in a remote workspace or a container: you could not reach
   the same server.

   Passkeys belong to the address, so it should be the one they will keep. If
   they want a container or Tailscale, stop and point them to
   [Docker and Coolify](self-hosting/docker-and-coolify.md) or
   [Install Varlatch](self-hosting.md), and continue when they give you an
   address.

2. Check the machine that will be the server: amd64 or arm64, systemd, 1 GiB
   of memory, 5 GB of free disk, `curl` and `sudo`, and port 8686 free (80 and
   443 too, for **public**). When it is this machine, run this yourself. Otherwise ask the
   human to sign in to the server (`ssh <user>@<server>`), run it there, and
   give you the output:

   ```sh
   uname -sm; ps -p 1 -o comm=; free -m; df -h /var; ss -ltn; command -v curl sudo
   ```

   For **public**, also check that the name resolves to the server's address.
   Tell the human what is missing before they go on.

3. Give the human these commands to run on that machine, over the same SSH
   connection when it is a server:

   ```sh
   V=0.67.0  # latest release
   T=$(mktemp -d) &&
     curl -fsSL -o "$T/install.sh" "https://github.com/varlatch/varlatch/releases/download/v$V/install.sh" &&
     sudo sh "$T/install.sh" --server
   ```

   Tell them what comes next, before they start:

   - The installer checks the release's signature with the `varlatch` it just
     downloaded. To check with cosign before anything downloaded runs, they
     follow [Verifying a release](operations/verify-release.md) first.
   - Then `varlatch setup` asks how people reach the server: the choice from
     point 1. For **public**, it first asks for an email address for notices
     about the certificate: Enter skips it. It asks for the address, which
     they type in full, starting with `https://`. It also asks where backups
     go: Enter keeps them on that machine, which can be changed later.
   - It may say that the disk is slow and ask whether to continue. To try
     Varlatch, `y` is fine. For a server people rely on, use a faster local
     disk.
   - It prints a link. They open it and create the first passkey.
   - It shows two recovery keys, once. They store both off that machine,
     apart from each other, and paste each back into setup when it asks.
     Without both, no backup can be restored. The keys and the link are for
     them alone: they should not paste either to you.
   - If setup stops, `sudo varlatch setup` continues where it left off.

4. Wait until they say setup is done and give you the address. Then go on
   with the version check in step 1. For a server people will rely on, remind
   them at the end to send backups to
   [another place](operations/backup.md): until then, losing the
   server loses everything.

#### localhost on Windows or a Mac

The server runs in a small Linux system on the same machine, and
`http://localhost:8686` reaches it from Windows or macOS. Give the human these
commands first. They run the commands of point 3 **inside that Linux system**,
and everything after it, the CLI included, outside it. Their repository stays
where it is.

- **Windows**, with WSL. In PowerShell (when WSL is new, Windows may ask for a
  restart):

  ```powershell
  wsl --install -d Ubuntu
  ```

  Then they open **Ubuntu** from the Start menu. The server stops when the last
  Ubuntu window closes: they keep one open while they use Varlatch, and open
  it again to start the server.
- **Mac**, with [Lima](https://lima-vm.io), in a terminal:

  ```sh
  brew install lima
  limactl start --name=varlatch --mount-none --tty=false
  limactl shell --workdir /tmp varlatch
  ```

  After a restart of the Mac, `limactl start varlatch` starts the server again.

This is for trying Varlatch: nobody else can reach that server.

### 2. Install the CLI

If `varlatch --assisted --version` already prints the installation's version,
skip this step.

The installer below checks the release's checksums and signature before it
installs anything, using the `varlatch` it just downloaded. If the human wants
the signature checked with cosign before any downloaded file runs, follow
[Verify manually](reference/install-the-cli.md#verify-manually-without-running-an-install-script)
instead.

On Linux and macOS, run the installer of that release. It puts the CLI in
`~/.local/bin`, without `sudo`:

```sh
V=0.67.0  # serverVersion from step 1
T=$(mktemp -d) &&
  curl -fsSL -o "$T/install.sh" "https://github.com/varlatch/varlatch/releases/download/v$V/install.sh" &&
  sh "$T/install.sh" &&
  ~/.local/bin/varlatch --assisted --version
```

If it stops, tell the human what failed: do not install the CLI another way.
If it asks for your server's address, press Enter: step 3 signs in.
If it says that `~/.local/bin` is not on the `PATH`, or that another
`varlatch` comes first, tell the human, and run `~/.local/bin/varlatch`
wherever the steps below say `varlatch`. If it says that Homebrew installed
`varlatch`, ask the human to update it with Homebrew, then check that
`varlatch --assisted --version` prints the server's version.

On Windows, run this in PowerShell instead:

```powershell
$V = "0.67.0"  # serverVersion from step 1
$T = Join-Path $env:TEMP "varlatch-install.ps1"
irm "https://github.com/varlatch/varlatch/releases/download/v$V/install.ps1" -OutFile $T
if ($?) { powershell -NoProfile -ExecutionPolicy Bypass -File $T }
& "$env:LOCALAPPDATA\Programs\Varlatch\varlatch.exe" --assisted --version
```

It adds the CLI to the `PATH` of new terminals. Until yours is new, run that
full path wherever the steps below say `varlatch`.

An installation on 0.23.x or earlier has no
`install.sh`: follow
[its version of this page](https://github.com/varlatch/varlatch/tree/v0.23.0/docs/set-up-with-an-agent.md).

### 3. Sign in

```sh
varlatch --assisted login --server https://vault.example.com --start
```

It prints an address and a code. Give the human both: they open the
address on any device, enter the code, and approve with their passkey.
Wait until they say they approved it. Then:

```sh
varlatch --assisted login --server https://vault.example.com --wait
```

Exit 75 means the approval is still pending: ask the human, and run
`--wait` again when they say so. Exit 77 means the sign-in was denied or
expired (a code lasts 10 minutes): start again. Never approve the sign-in
yourself.

### 4. Connect the repository

If you are not in a repository, ask which one to connect, and work in that
folder from here on. If they have none yet, stop here: tell them that the
server and the sign-in are done, and that `varlatch init` connects a repository
later. Never connect a folder they did not name.

List the organizations the human can use:

```sh
varlatch --assisted org list --server https://vault.example.com --json
```

Ask the human which organization and which project to use. A project
usually matches one repository. Create only what they asked for:

```sh
varlatch --assisted org create acme "Acme" --server https://vault.example.com
varlatch --assisted project create api --org acme --server https://vault.example.com
```

Then connect the repository:

```sh
varlatch --assisted init --org acme --project api --server https://vault.example.com
varlatch --assisted env list --json
```

`init` writes `varlatch.toml`, which holds no credential, and the agent
files: the Varlatch skill and a block in `AGENTS.md`. The default
environment is `development`. If `env list` does not show it, create it:

```sh
varlatch --assisted env-create development --tier development
```

Create other environments, such as `production`, only when the human asks
(`--tier staging` or `--tier production`).

### 5. Move `.env` files in

List the repository's `.env` files by name only (`ls -a`, never their
contents). Leave out templates and examples, such as `.env.example`,
`.env.sample`, and `.env.template`, and the `.env.schema` file: they are
not configuration, and an import would store their placeholders and delete
them. Ask the human about any file whose role is unclear. Then agree with
the human which environment each file belongs to (`.env` is usually
`development`, `.env.production` is `production`); create a missing
environment only when they ask (step 4).

For each file, look first:

```sh
varlatch --assisted import .env -e development --dry-run --json
```

The dry run lists names, inferred types, and which items would be Secrets,
never values, and marks the names the environment already has. Show the
human the names. Every new item is a Secret unless the human confirms it is
not secret (a port, a log level). Replace a value Varlatch already has only
when the human approves that item.

Ask whether to keep or delete the file after the import. Suggest keeping it
when the server is new or on **localhost**: until Varlatch has a backup
somewhere else ([Backup](operations/backup.md)), the server may hold the only
copy. Then:

```sh
varlatch --assisted import .env -e development --contract --plain PORT --json
```

Add `--delete-source` only when the human said to delete that file: the import
then deletes it once every value is stored.

`--plain` names only items the human confirmed; `--replace <NAME>` only
items they approved. If the import's JSON output has a Contract revision
(`contract.revision.id` is not null), activate it:

```sh
varlatch --assisted contract activate <revision>
```

A file whose items the Contract already has creates no revision: there is
nothing to activate. A failed import names the items it stored and those it
did not, never values: fix the cause and run it again.

### 6. Check each environment

See which environment and server the repository uses:

```sh
varlatch --assisted context --json
```

Check every environment you imported into, and the one `context` shows,
each by name, and keep any `--server` the human gave you:

```sh
varlatch --assisted validate -e development --json
```

Exit 0 means the environment satisfies the Contract. Exit 1 means it does
not, and exit 2 means not every item could be checked. Either way, read all
four lists in the JSON, `missing`, `invalid`, `unresolved`, and
`notEvaluated`, and report every entry to the human by name.

For each missing value, give the human this command for their own terminal,
with the same environment, where a hidden prompt asks for the value:

```text
varlatch values set <NAME> -e development
```

Never run that command yourself. When the human asks for a new random value
(a session key, say), generate it instead, in that same environment:
`varlatch --assisted values set <NAME> -e development --generate hex:32`.
When the human says they entered the values, validate again. To start the
application, give the human this command for their own terminal, since an
application can print its configuration in a form that is not masked:
`varlatch run -e development -- <command>`. On Windows, `npm`, `npx`, `pnpm`,
and `yarn` are batch files, which the CLI starts only after release 0.65.0: with
0.65.0 or earlier, put `cmd /c` in front, as in
`varlatch run -e development -- cmd /c npm run dev`.

### 7. Finish

Tell the human:

- the installation, organization, project, and environments you used;
- the items you imported, by name, and which ones are not secret;
- each environment's validation result, and the items still missing or
  invalid, with the command for each;
- the files you wrote: `varlatch.toml`, `.agents/skills/varlatch/`,
  `.claude/skills/varlatch/`, and the block in `AGENTS.md`. They should be
  committed, so everyone on the repository uses the same project. Commit
  only if the human asks.

## Next

- [Invite your team](reference/members.md#invite-your-team).
- [Connect CI and other machines](reference/ci-and-machines.md).
- [Coding agents](reference/coding-agents.md): the skill, and optional
  guardrails for Claude Code and Codex.
