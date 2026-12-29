// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/sigstore/sigstore-go/pkg/root"

	"github.com/varlatch/varlatch/go/cmd/varlatch/internal/apiclient"
	"github.com/varlatch/varlatch/go/cmd/varlatch/internal/jsval"
	"github.com/varlatch/varlatch/go/cmd/varlatch/internal/selfupdate"
	"github.com/varlatch/varlatch/go/lib/release"
)

// upgradePathTimeout bounds reading the releases between two.
const upgradePathTimeout = time.Minute

// remoteStepOpenTimeout bounds waiting, between two steps of --all, for the
// new release to answer as the one running.
var remoteStepOpenTimeout = 2 * time.Minute

// releaseManifest is a release's release.json, verified as an upgrade
// verifies it.
func releaseManifest(ctx context.Context, src selfupdate.Source, version string) (release.Manifest, error) {
	files, err := selfupdate.FetchAssets(ctx, src, version, []string{release.ManifestAsset}, "nothing was changed")
	if err != nil {
		return release.Manifest{}, err
	}
	return release.ParseManifest(files[release.ManifestAsset])
}

// upgradePath is the releases from installed (left out) to newest, oldest
// first.
func (r *Run) upgradePath(ctx context.Context, installed, newest string) ([]release.Manifest, error) {
	ctx, cancel := context.WithTimeout(ctx, upgradePathTimeout)
	defer cancel()
	src := selfUpdateSource(r)
	// Sigstore's trusted root is fetched once for the whole path.
	var trusted root.TrustedMaterial
	if fetch := src.Trusted; fetch != nil {
		src.Trusted = func(ctx context.Context) (root.TrustedMaterial, error) {
			if trusted == nil {
				t, err := fetch(ctx)
				if err != nil {
					return nil, err
				}
				trusted = t
			}
			return trusted, nil
		}
	}
	return release.Path(ctx, installed, newest, func(ctx context.Context, version string) (release.Manifest, error) {
		return releaseManifest(ctx, src, version)
	})
}

// remoteCommand is `varlatch upgrade --remote` with args, for the same
// server and with the same choices as opts, to show.
func remoteCommand(opts remoteUpgradeOptions, args ...string) string {
	words := append([]string{"varlatch", "upgrade", "--remote"}, args...)
	if opts.WithoutOffsiteBackup {
		words = append(words, "--without-offsite-backup")
	}
	if opts.Server != "" {
		words = append(words, "--server", opts.Server)
	}
	for i, w := range words {
		words[i] = shellWord(w)
	}
	return Printable(strings.Join(words, " "))
}

// orAll is ", or <--all> to go through them one at a time" where --all
// would go through path: not in an assisted run, and not when its first
// release has no way back.
func (r *Run) orAll(opts remoteUpgradeOptions, path []release.Manifest) string {
	if r.Assisted.On || !path[0].KeepsWayBack() {
		return ""
	}
	return ", or " + remoteCommand(opts, "--all") + " to go through them one at a time"
}

// nextRemoteRelease is the release `upgrade --remote` without a version goes
// to: the next one after the running release, as a jump that skips releases
// is refused, with the path to the newest when that is further. It is the
// newest when the server verified that one as the next, when the operator
// accepted that jump (VARLATCH_RELEASES_ACCEPT), or, with a warning, when
// the path cannot be read from here: the server then judges it.
func (r *Run) nextRemoteRelease(ctx context.Context, rel any, running, newest string) (next string, path []release.Manifest) {
	if nestedStrField(rel, "target", "version") == newest && nestedStrField(rel, "target", "verified", "previous", "version") == running {
		return newest, nil
	}
	if remoteAccepts(rel, newest) {
		return newest, nil
	}
	path, err := r.upgradePath(ctx, running, newest)
	if err != nil {
		_ = r.warn("Could not read which releases lie between " + Printable(running) + " and " + Printable(newest) + " (" + err.Error() + "): asking for " + Printable(newest) + ".")
		return newest, nil
	}
	if len(path) == 0 {
		return newest, nil
	}
	return path[0].Version, path
}

// remoteAccepts is whether the operator accepted an irreversible upgrade to
// version on the container, and it is unused.
func remoteAccepts(rel any, version string) bool {
	launcher, _ := jsval.Get(rel, "launcher")
	accept, _ := jsval.Get(launcher, "accept")
	return strField(accept, "version") == version && boolField(accept, "valid") && !boolField(accept, "used")
}

// jumpRefusal is err, the server's refusal of an upgrade from running to
// target, naming the next release when target skips some. The server's own
// reason stays, except where skipping releases is all that is wrong: what it
// then suggests (VARLATCH_RELEASES_ACCEPT) is not for an installation that
// is only behind.
func (r *Run) jumpRefusal(ctx context.Context, err error, rel any, running, target string, opts remoteUpgradeOptions) error {
	var e *apiclient.APIError
	if !errors.As(err, &e) || !e.CodeIs("STATE_CHANGED") {
		return err
	}
	reason := strField(e.Details, "reason")
	if reason != "not-offered" && reason != "irreversible" {
		return err
	}
	path, perr := r.upgradePath(ctx, running, target)
	if perr != nil || len(path) < 2 {
		return err
	}
	next := path[0].Version
	skips := fmt.Sprintf("%s is %d releases after %s, and each release is checked only against the one before it. Next is %s: run %s%s.",
		target, len(path), running, next, remoteCommand(opts, next), r.orAll(opts, path))
	if reason == "irreversible" || onlyRollbackLineFails(rel) {
		return Fail("varlatch upgrade --remote: "+skips+" Nothing was changed.", ExitFailure)
	}
	return Fail("varlatch upgrade --remote: "+e.Message+"\nAlso, "+skips+" Nothing was changed.", ExitFailure)
}

// onlyRollbackLineFails is whether the rollback-safe line is all that the
// server's pre-flight has against the upgrade, the release check aside.
func onlyRollbackLineFails(rel any) bool {
	lines, _ := jsval.Get(rel, "preflight")
	list, _ := lines.([]any)
	fails := false
	for _, l := range list {
		if strField(l, "status") == "pass" {
			continue
		}
		switch strField(l, "id") {
		case "rollback-safe":
			fails = true
		case "release-check":
		default:
			return false
		}
	}
	return fails
}

// upgradeRemoteAll is `upgrade --remote --all`: every release from the
// running one to the newest, one at a time, each its own request with its
// own passkey approval. It stops before a release that does not keep the way
// back, and at the first step that does not succeed.
func (r *Run) upgradeRemoteAll(opts remoteUpgradeOptions) error {
	const cmd = "varlatch upgrade --remote --all"
	if r.Assisted.On {
		return Fail(cmd+": each release needs its own approval, so an assisted run upgrades one at a time: run varlatch upgrade --remote, and again after each release. Nothing was changed.", ExitUsage)
	}
	server, err := r.remoteUpgradeServer(opts.Server)
	if err != nil {
		return err
	}
	api, err := r.connectClient(server)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), upgradePathTimeout+30*time.Second)
	defer cancel()
	rel, err := api.InstallationRelease(ctx)
	if err != nil {
		return err
	}
	running, newest := strField(rel, "running"), nestedStrField(rel, "latest", "version")
	order, comparable := release.CompareVersions(newest, running)
	if strField(rel, "deployment") != "image" || strField(rel, "launcherMode") != "managed" || !comparable || order <= 0 {
		// Nothing to go through, or not here: it says which.
		return r.upgradeRemote(opts)
	}
	path, err := r.upgradePath(ctx, running, newest)
	if err != nil {
		return Fail(cmd+": the releases between "+running+" and "+newest+" could not be read: "+err.Error()+". Name the next one instead, as varlatch upgrade --remote <version>. Nothing was changed.", ExitFailure)
	}
	steps, stop := path, ""
	launcher := nestedStrField(rel, "launcher", "version")
	for i, m := range path {
		if !m.KeepsWayBack() {
			stop = m.Version + " needs its own decision: after it, going back means restoring a backup. Read its release notes, set VARLATCH_RELEASES_ACCEPT=" + m.Version + " on the container, then run " + remoteCommand(opts, m.Version) + "."
		} else if launcherTooOld(launcher, m) {
			stop = m.Version + " needs launcher " + *m.MinimumLauncher + " or newer, and this container has " + Printable(launcher) + ": update the container image for it."
		} else {
			continue
		}
		steps = path[:i]
		break
	}
	if len(steps) == 0 {
		return Fail(cmd+": "+stop+" Nothing was changed.", ExitFailure)
	}
	names := []string{running}
	for _, m := range steps {
		names = append(names, m.Version)
	}
	last := names[len(names)-1]
	lines := []string{fmt.Sprintf("Upgrading in %d steps: %s", len(steps), strings.Join(names, " -> "))}
	if len(steps) == 1 {
		lines[0] = "Upgrading in 1 step: " + strings.Join(names, " -> ")
	}
	lines = append(lines, "Each step has its own approval, backup and short stop. Afterwards you can go back to "+names[len(names)-2]+" without losing changes.")
	if stop != "" {
		lines = append(lines, "It ends at "+last+". "+stop)
	}
	for _, line := range lines {
		if err := r.println(line); err != nil {
			return err
		}
	}
	for i, m := range steps {
		if err := r.println(fmt.Sprintf("Step %d of %d: %s", i+1, len(steps), m.Version)); err != nil {
			return err
		}
		step := opts
		step.Version = m.Version
		if err := r.upgradeRemote(step); err != nil {
			if i > 0 {
				_ = r.warn(fmt.Sprintf("Stopped after %s: %d of %d steps are done.", steps[i-1].Version, i, len(steps)))
			}
			return err
		}
		if i+1 < len(steps) {
			if err := r.waitRemoteRunning(api, m.Version); err != nil {
				return err
			}
		}
	}
	return nil
}

// launcherTooOld is whether m needs a newer launcher than the container's.
func launcherTooOld(launcher string, m release.Manifest) bool {
	if m.MinimumLauncher == nil || launcher == "" {
		return false
	}
	order, ok := release.CompareVersions(launcher, *m.MinimumLauncher)
	return !ok || order < 0
}

// waitRemoteRunning waits until the server answers as version.
func (r *Run) waitRemoteRunning(api *apiclient.Client, version string) error {
	ctx, cancel := context.WithTimeout(context.Background(), remoteStepOpenTimeout)
	defer cancel()
	for {
		rel, err := api.InstallationRelease(ctx)
		if err == nil && strField(rel, "running") == version {
			return nil
		}
		if err != nil && ctx.Err() == nil && !isTransientUpgradePollError(err) {
			return err
		}
		select {
		case <-ctx.Done():
			return Fail("varlatch upgrade --remote --all: "+version+" does not answer yet. Check the Release tab, then run the command again to go on.", ExitTempfail)
		case <-time.After(remoteUpgradePollInterval):
		}
	}
}
