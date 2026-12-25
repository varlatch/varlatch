# winget

The `varlatch` CLI in the Windows Package Manager:
`winget install Varlatch.Varlatch`, `winget upgrade varlatch`.

- **Package:** `Varlatch.Varlatch`, publisher Varlatch, moniker `varlatch`,
  license Apache-2.0.
- **Installer:** `portable`. winget downloads the release's
  `varlatch-<version>-windows-<amd64|arm64>.exe`, keeps it as `varlatch.exe`
  under `%LOCALAPPDATA%\Microsoft\WinGet\Packages\`, and puts `varlatch` on
  `PATH` (a link in `WinGet\Links`, or the package's folder). No installer
  runs and nothing is elevated. The binaries carry a Sigstore signature, not
  an Authenticode one; winget checks each against the manifest's sha256.
- **Updates:** winget's. `varlatch self-update` recognizes a copy under
  `WinGet\Packages` or `WinGet\Links`, refuses to replace it and names
  `winget upgrade varlatch`; so does Varlatch for Windows.
- **Final releases only.** Prereleases never go to winget.

The manifests are not kept here: `microsoft/winget-pkgs` holds them.
`manifest.mjs` writes them for a release, and the
[winget workflow](../../.github/workflows/winget.yml) submits them.

## On each release

After the Release workflow publishes a final release, the winget workflow:

1. checks `SHA256SUMS` against the release workflow's Sigstore signature,
   and both Windows binaries against `SHA256SUMS`;
2. writes `manifests/v/Varlatch/Varlatch/<version>/` (the version,
   installer and `en-US` locale manifests, schema 1.28.0) with
   `manifest.mjs`, from those checksums;
3. opens the pull request that adds them to `microsoft/winget-pkgs`, with
   [komac](https://github.com/russellbanks/Komac), unless winget-pkgs
   already has that version or an open pull request for it;
4. until a moderator has accepted the package, closes the submitting
   account's open "New package" pull requests for older versions, so only
   the newest one waits for review.

winget-pkgs' own checks then install the package in a sandbox and scan it
(Microsoft Defender among others); a moderator merges it. The run keeps the
manifests as its artifact for 30 days.

### The token

`WINGET_TOKEN`, a secret of this repository's `winget` environment, which
only the default branch can use: a **classic** personal access token with
only the **`public_repo`** scope, from the GitHub account that submits.
komac opens the pull request from that account's fork of
`microsoft/winget-pkgs`; fine-grained tokens cannot open it. Without the
secret, the workflow writes and keeps the manifests and submits nothing.

komac does not create the fork: the account must own one before its first
submission. Once, with that account's token:

```sh
GH_TOKEN="$THAT_ACCOUNTS_TOKEN" gh api -X POST repos/microsoft/winget-pkgs/forks -F default_branch_only=true
```

The account that submits must have accepted Microsoft's Contributor License
Agreement for winget-pkgs once: its bot asks on the first pull request.

### By hand

Actions, **winget**, **Run workflow**: a final release's tag, and `submit`
to open the pull request (for a release from before the workflow, or after
a failed run). Without `submit`, it only writes the manifests.

## Trying a manifest on Windows

```sh
node packaging/winget/manifest.mjs --version X.Y.Z --sums SHA256SUMS \
  --date YYYY-MM-DD --out out
```

with the release's `SHA256SUMS` checked first (`varlatch verify-release`,
or cosign as [Verifying a release](../../docs/operations/verify-release.md)
shows). Then on Windows, in an administrator terminal:

```powershell
winget validate --manifest out\manifests\v\Varlatch\Varlatch\X.Y.Z
winget settings --enable LocalManifestFiles
winget install --manifest out\manifests\v\Varlatch\Varlatch\X.Y.Z
varlatch --version        # in a new terminal
varlatch self-update      # refused: update it with winget upgrade varlatch
winget uninstall --name Varlatch --exact
winget settings --disable LocalManifestFiles
```

A copy installed from a local manifest is listed as
`ARP\User\X64\Varlatch.Varlatch__DefaultSource` and has no source to upgrade
from; one from winget's repository is `Varlatch.Varlatch`. On uninstall,
winget leaves a trailing `;` on the user `PATH`.

## Tests

`node --test packaging/winget/` (run by CI).
