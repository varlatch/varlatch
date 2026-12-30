# Signing the macOS CLI

A release's `varlatch-<version>-darwin-{arm64,amd64}` are signed with our Apple
Developer ID and notarized by Apple, on top of the release's Sigstore
signature. Windows binaries carry no Microsoft signature.

| | |
| --- | --- |
| Certificate | Developer ID Application, issued by Apple's G2 Sub-CA |
| Team ID | `2S65PHTWUR` |
| Signing identifier | `com.varlatch.cli` |

`macos-identity.sh` holds both values for the scripts. Never change them: macOS
ties a user's Keychain decisions to them, so a change looks like a different
program.

## In a release

1. `go-build` builds every asset, as before.
2. `go-sign-macos` ([`sign-macos.yml`](../../.github/workflows/sign-macos.yml))
   signs and notarizes the two macOS binaries on a GitHub-hosted Mac
   (`sign-macos.sh`). A second, fresh Mac then checks them without secrets
   (`check-macos.sh`).
3. `go-assets` puts them back and writes `SHA256SUMS` again
   (`add-signed-macos.sh`), because the signature is part of the file. The
   image, the Sigstore signature and the release use those assets.
4. After publishing, `published-release.yml` checks the downloads.

**Nothing is published unsigned.** If signing, notarization or a check fails,
the run stops before the image is pushed, and there is no switch to skip a
step. Apple's notary service being down is such a failure: the job tries three
times, then stops. Once [Apple's status
page](https://developer.apple.com/system-status/) shows the service is back,
use **Re-run failed jobs** (possible for 30 days; it signs the same build).

The binaries have the hardened runtime, which notarization requires, with one
entitlement (`macos-cli.entitlements`): without it macOS removes `DYLD_*`
variables, and `varlatch run` could no longer pass them to the program it
starts.

A bare program file cannot carry its notarization ticket (Apple staples only
apps, disk images and packages), so a browser download needs the network at
its first run.

Signing uses a hosted Mac and Apple's own tools rather than `rcodesign` on
Linux. The key is then handled by Apple's tools only, and Gatekeeper's verdict
is known before anything is published. The price is waiting for a macOS runner
twice in a release. `RELEASE_RUNNER` does not apply to these jobs.

## The keys

The Developer ID key and the notary key are secrets of this repository's
`apple-signing` environment. GitHub hands them out only to a job that names
the environment, on a `v*` tag. Pull requests and branches are refused, forks
included. Only the `sign` job of `sign-macos.yml` names it.

| Secret | What it is |
| --- | --- |
| `APPLE_DEVELOPER_ID_P12_BASE64` | The certificate, its private key and Apple's intermediate, as a PKCS #12 file |
| `APPLE_DEVELOPER_ID_P12_PASSWORD` | That file's password |
| `APPLE_NOTARY_KEY_P8` | An App Store Connect team API key, used for notarization only |
| `APPLE_NOTARY_KEY_ID`, `APPLE_NOTARY_ISSUER_ID` | Which key it is |

The menu bar app ([varlatch/macos-menubar](https://github.com/varlatch/macos-menubar))
is signed with the same certificate, as `com.varlatch.menubar`. It expires on
16 January 2028: replace it in both repositories before then, or releases stop
at the signing step. Releases signed before that keep working, and a renewed
certificate from the same team keeps the Team ID, so nothing changes for users.

## Dry run

[`macos-signing-dry-run.yml`](../../.github/workflows/macos-signing-dry-run.yml)
goes through steps 1 to 3 and publishes nothing. From a release tag that has
the workflow:

```sh
gh workflow run macos-signing-dry-run.yml --repo varlatch/varlatch --ref vX.Y.Z
```

To try a change on `main` before any tag has it, a repository admin opens the
environment to `main` for that run and closes it again afterwards:

```sh
policies=repos/varlatch/varlatch/environments/apple-signing/deployment-branch-policies
id=$(gh api -X POST "$policies" -f name=main -f type=branch --jq .id)
gh workflow run macos-signing-dry-run.yml --repo varlatch/varlatch --ref main
# wait for the run's "sign / sign" job to finish, then:
gh api -X DELETE "$policies/$id"
gh api "$policies" --jq '.branch_policies[] | [.type, .name] | @tsv'   # only: tag v*
```

# A broken release

Installations go from one release to the next. `release.json` names the release
before it in `previous`, and an upgrade follows those names. When a published
release fails on installations, an ordinary fix doesn't help the ones before
it: the way to the fix goes through the broken release.

**Withdraw it when it fails for many installations and few have it yet.** The
fix then names the last good release as its `previous`, so installations skip
the broken one. Nothing has to change on them. When it fails for only a few,
make an ordinary fix instead.

To withdraw 0.71.0 in favor of 0.71.1, with 0.70.0 as the last good release:

1. Name it in `withdrawn.json`, with the reason:

   ```json
   [{ "version": "0.71.0", "reason": "does not start with a proxy configured" }]
   ```

   Entries stay there after the fix is out.
2. In `release.json`, set `previous` to 0.70.0 and its schema version.
3. Keep what 0.71.0 brought. Its schema steps stay as they were, also when one
   is the cause: put the correction in a new step. `securityFloor` and
   `minimumLauncher` are no lower than its own.
4. In the release notes of 0.71.1, say that 0.71.0 is withdrawn, who is affected,
   and what an installation that runs it has to do (below). Put a line at the top
   of 0.71.0's own notes too. Leave the release up. Until 0.71.1 is out, 0.71.0
   is still the newest release and still offered.

CI holds the fix to this. `releasecheck previous` refuses a `previous` that passes
over a release `withdrawn.json` doesn't name, or that is itself named there.
`check-withdrawn.sh` compares the steps and the two limits. `g6.sh` lets the
withdrawn release write to an installation, upgrades that with the fix, and
starts the fix on it. When the test suites fail on the withdrawn release itself,
what they wrote until then is used.

**An installation that runs 0.71.0** has no tested step to 0.71.1. What it does
depends on how it got there:

- **0.71.0 is rollback-safe for the release it came from:** go back first, which
  keeps the data, then take 0.71.1 like any other release.

  ```sh
  varlatch upgrade --remote --rollback   # a managed container
  sudo varlatch upgrade --rollback       # a systemd host
  ```

- **It is not:** don't go back. A managed container refuses it, but a systemd host
  offers to restore the snapshot from before the upgrade. That loses every
  change made since, and credentials revoked since work again.

An installation that shouldn't go back, one where going back is refused, and one
first installed as 0.71.0 take 0.71.1 as an irreversible upgrade, with the
confirmation that asks for. Write only what applies in the release notes.
