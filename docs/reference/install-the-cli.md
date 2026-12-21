# Install the CLI

The `varlatch` CLI is a single standalone binary for Linux, macOS, and Windows
(amd64 and arm64) with no external dependencies. Match the release version your
Varlatch server runs (shown in the dashboard under **Settings → Server**).

## On Linux and macOS

```sh
V=0.65.0  # match the release your server runs
curl -fsSL -o install.sh https://github.com/varlatch/varlatch/releases/download/v$V/install.sh
sh install.sh
```

The script downloads `varlatch` from GitHub, verifies it against `SHA256SUMS`
and the release workflow's Sigstore signature, and installs it to
`~/.local/bin` (no `sudo` needed). Pass `--dir <path>` to choose another
directory.

## On Windows

In PowerShell (no administrator rights needed):

```powershell
$V = "0.65.0"  # match the release your server runs
irm "https://github.com/varlatch/varlatch/releases/download/v$V/install.ps1" -OutFile install.ps1
if ($?) { powershell -NoProfile -ExecutionPolicy Bypass -File .\install.ps1 }
```

This verifies the signature, installs `varlatch.exe` in
`%LOCALAPPDATA%\Programs\Varlatch`, and adds it to your user `PATH` (open a new
terminal to use it). [Varlatch for Windows](https://github.com/varlatch/windows-tray)
can also install the CLI for you.

On Windows, `npm`, `npx`, `pnpm`, and `yarn` are batch files (`.cmd`).
`varlatch run -- npm run dev` starts them. Good to know:

- **Release 0.65.0 and earlier** do not start batch files. Put `cmd /c` in
  front: `varlatch run -- cmd /c npm run dev`.
- **A double quote, a `%`, a `!`, or a line break in an argument** is refused
  for a batch file, because Windows can give those a meaning of their own. Start
  the program itself instead, such as `node`.
- **A batch file in the current folder** needs its path:
  `varlatch run -- .\build.bat`.
- **Folders:** a batch file does not start from a network folder
  (`\\server\share`), or when its own path has a `%`, `!`, `&`, or `^`.

## From your installation

*(Optional: only if your server administrator enabled
[`serve_cli = on`](../self-hosting/configuration.md#serving-the-cli), which is
off by default.)* Your server can host the exact CLI version it runs:

**Linux and macOS:**

```sh
curl -fsSLo install.sh https://vault.example.com/install.sh && sh install.sh
```

**Windows (PowerShell):**

```powershell
irm https://vault.example.com/install.ps1 -OutFile install.ps1
if ($?) { powershell -NoProfile -ExecutionPolicy Bypass -File .\install.ps1 }
```

If that returns `404`, `serve_cli` is off: use the GitHub release commands above
instead. Note that installing from your server trusts that server (and its host
operator) to serve the install script; the downloaded CLI still checks the
official release signature.

## Update the CLI

```sh
varlatch self-update
```

Shows old and new versions, verifies the signature, and asks before replacing
the binary (pass `--yes` in scripts). If you installed via Homebrew or winget,
update through them instead.

`self-update` replaces the file it runs from, following any symbolic link to
it. If you keep versioned file names (for example `~/.local/bin/varlatch`
pointing to `varlatch-0.54.1`), it replaces that file in place and prints a
hint that its name still says the old version: rename it and update the
link yourself.

## Verify manually without running an install script

To check the Sigstore signature with `cosign` before executing any downloaded
file, download the binary, `SHA256SUMS`, and `SHA256SUMS.sigstore.json`
directly. Example for Linux amd64:

```sh
V=0.65.0
B=https://github.com/varlatch/varlatch/releases/download/v$V
curl -fLO "$B/varlatch-$V-linux-amd64"
curl -fLO "$B/SHA256SUMS"
curl -fLO "$B/SHA256SUMS.sigstore.json"
sha256sum --ignore-missing -c SHA256SUMS
```

Verify `SHA256SUMS` with `cosign` ([Verifying a release](../operations/verify-release.md#release-assets)),
then install:

```sh
mkdir -p ~/.local/bin
install -m 755 "varlatch-$V-linux-amd64" ~/.local/bin/varlatch
varlatch --version
```

Other builds: `linux-arm64`, `darwin-amd64`, `darwin-arm64`,
`windows-amd64.exe`, and `windows-arm64.exe`. On macOS, verify the hash with
`grep " varlatch-$V-darwin-arm64\$" SHA256SUMS | shasum -a 256 -c -`.

<details>
<summary>Browser download warnings on macOS (Gatekeeper) and Windows (SmartScreen)</summary>

Files fetched with `curl`, `install.sh`, Homebrew or `install.ps1` run without
a warning. For a file downloaded with a web browser:

- **macOS:** releases after 0.64.1 are signed with Apple Developer ID and
  notarized by Apple, so they run without a warning. Make the file executable
  first: `chmod +x ./varlatch-$V-darwin-arm64`. The first run needs an internet
  connection, because macOS asks Apple about the file once (a single program
  file, unlike an app, cannot carry Apple's approval inside it). For 0.64.1
  and older, follow
  [that release's page](https://github.com/varlatch/varlatch/tree/v0.64.1/docs/reference/install-the-cli.md#verify-manually-without-running-an-install-script).
- **Windows:** the binaries have no Microsoft code-signing certificate. After
  verifying the checksum and signature, run
  `Unblock-File .\varlatch-$V-windows-amd64.exe` (or click **More info → Run anyway**).

</details>

## On a Varlatch server host

`install.sh --server` installs both `varlatch` and `varlatchd` into
`/usr/local/bin` ([Install Varlatch](../self-hosting.md#install)), and
`varlatch upgrade` updates both together.

## Removing the CLI

See [Removing Varlatch](uninstall.md#what-varlatch-puts-on-your-machine).

<details>
<summary>Upgrading from the 0.23.0 Node.js CLI</summary>

<a id="nodejs-version"></a>

From 0.50, the CLI is a native binary and no longer needs Node.js. `self-update`
from 0.23.x or earlier cannot jump to 0.50 directly: run `install.sh`,
`install.ps1`, or `brew upgrade varlatch` above to replace it. Your sign-ins
and settings carry over automatically. (On a legacy Compose host, the old CLI
is kept alongside as `varlatch-ts` for migration.) For 0.23.0 Node.js
requirements, see the
[0.23.0 docs](https://github.com/varlatch/varlatch/tree/v0.23.0/docs/reference/install-the-cli.md#nodejs-version).

</details>

<a id="from-the-release"></a>
