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
