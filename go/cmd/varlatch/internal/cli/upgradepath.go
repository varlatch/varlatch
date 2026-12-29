// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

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
func releaseManifest(ctx context.Context, r *Run, version string) (release.Manifest, error) {
	files, err := selfupdate.FetchAssets(ctx, selfUpdateSource(r), version, []string{release.ManifestAsset}, "nothing was changed")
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
	return release.Path(ctx, installed, newest, func(ctx context.Context, version string) (release.Manifest, error) {
		return releaseManifest(ctx, r, version)
	})
}

// nextRemoteRelease is the release `upgrade --remote` without a version goes
// to: the next one after the running release, as a jump that skips releases
// is refused. It is the newest when the server verified that one as the
// next, when the operator accepted that jump (VARLATCH_RELEASES_ACCEPT), or
// when the path cannot be read from here: the server then judges it.
func (r *Run) nextRemoteRelease(ctx context.Context, rel any, running, newest string) (next string, behind int) {
	if nestedStrField(rel, "target", "version") == newest && nestedStrField(rel, "target", "verified", "previous", "version") == running {
		return newest, 1
	}
	if remoteAccepts(rel, newest) {
		return newest, 1
	}
	path, err := r.upgradePath(ctx, running, newest)
	if err != nil || len(path) == 0 {
		return newest, 1
	}
	return path[0].Version, len(path)
}

// remoteAccepts is whether the operator accepted an irreversible upgrade to
// version on the container, and it is unused.
func remoteAccepts(rel any, version string) bool {
	launcher, _ := jsval.Get(rel, "launcher")
	accept, _ := jsval.Get(launcher, "accept")
	return strField(accept, "version") == version && boolField(accept, "valid") && !boolField(accept, "used")
}

// jumpRefusal is err, the server's refusal of an upgrade from running to
// target, naming the next release when target skips some.
func (r *Run) jumpRefusal(ctx context.Context, err error, running, target string) error {
	var e *apiclient.APIError
	if !errors.As(err, &e) || !e.CodeIs("STATE_CHANGED") {
		return err
	}
	if reason := strField(e.Details, "reason"); reason != "not-offered" && reason != "irreversible" {
		return err
	}
	path, perr := r.upgradePath(ctx, running, target)
	if perr != nil || len(path) < 2 {
		return err
	}
	return Fail(fmt.Sprintf("varlatch upgrade --remote: %s is %d releases after %s, and each release is checked only against the one before it. Next is %s: run varlatch upgrade --remote %s, or varlatch upgrade --remote --all to go through them one at a time. Nothing was changed.",
		target, len(path), running, path[0].Version, path[0].Version), ExitFailure)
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
	opts.Server = server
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
		return Fail(cmd+": the releases between "+running+" and "+newest+" could not be read: "+err.Error()+". Name one instead: varlatch upgrade --remote <version>. Nothing was changed.", ExitFailure)
	}
	steps := path
	if i := slices.IndexFunc(path, func(m release.Manifest) bool { return !m.KeepsWayBack() }); i >= 0 {
		steps = path[:i]
	}
	stop := ""
	if len(steps) < len(path) {
		v := path[len(steps)].Version
		stop = v + " needs its own decision: after it, going back means restoring a backup. Read its release notes, then run varlatch upgrade --remote " + v + "."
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
