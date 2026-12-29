// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/varlatch/varlatch/go/cmd/varlatch/internal/selfupdate"
	"github.com/varlatch/varlatch/go/cmd/varlatch/internal/selfupdate/fakerelease"
	"github.com/varlatch/varlatch/go/cmd/varlatch/internal/upgrade"
	"github.com/varlatch/varlatch/go/lib/release"
	"github.com/varlatch/varlatch/go/lib/upgraderequest"
)

// `varlatch upgrade --check` records the verified target (ADR-0065
// Decision 3): after discovery, the newer release's signed SHA256SUMS, its
// release.json and varlatchd-image.txt verified as an upgrade would, and
// what they declare recorded through `varlatchd admin release-check
// record-target`; a release that does not verify is recorded as such and
// said, without failing the check. Run with a stand-in varlatchd that only
// says its version and keeps the admin commands it is given.
func TestUpgradeCheckRecordsTheVerifiedTarget(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("varlatch upgrade runs on a Go installation's Linux host")
	}
	srv := fakerelease.New()
	defer srv.Close()
	defer func(f func(*Run) selfupdate.Source) { selfUpdateSource = f }(selfUpdateSource)
	selfUpdateSource = func(*Run) selfupdate.Source { return srv.Source() }

	dir := t.TempDir()
	bin, log := filepath.Join(dir, "bin"), filepath.Join(dir, "admin.log")
	if err := os.Mkdir(bin, 0o755); err != nil {
		t.Fatal(err)
	}
	standIn := func(targetStatus int) {
		script := "#!/bin/sh\nif [ \"$1\" = --version ]; then echo varlatchd 0.51.0; exit 0; fi\nprintf '%s\\n' \"$*\" >> " + log + "\n"
		if targetStatus != 0 {
			script += "case \"$3\" in record-target) echo 'Usage: varlatchd admin release-check record ...' >&2; exit 64;; esac\n"
		}
		if err := os.WriteFile(filepath.Join(bin, "varlatchd"), []byte(script), 0o755); err != nil {
			t.Fatal(err)
		}
		_ = os.Remove(log)
	}
	image := "ghcr.io/varlatch/varlatchd:0.52.0@sha256:" + strings.Repeat("0123456789abcdef", 4)
	publish := func(files map[string][]byte, r *fakerelease.Release) {
		m, err := release.NewManifest("0.52.0", release.Declaration{SchemaVersion: 8, CompatibleFrom: 7, RollbackSafe: true, Previous: &release.Previous{Version: "0.51.1", SchemaVersion: 7}, ReversibleTo: &reversible})
		if err != nil {
			t.Fatal(err)
		}
		manifest, _ := m.Bytes()
		r.Files = map[string][]byte{release.ManifestAsset: manifest, targetImageAsset: []byte(image + "\n")}
		for k, v := range files {
			r.Files[k] = v
		}
		srv.Publish("0.52.0", r)
	}
	admin := func() []string {
		b, _ := os.ReadFile(log)
		return strings.Split(strings.TrimSpace(string(b)), "\n")
	}
	conf := filepath.Join(dir, "varlatchd.conf")

	// Verified: discovery, then the target, exactly as declared. 0.51.1, in
	// between, is not published here: said, and no way is recorded.
	standIn(0)
	publish(nil, &fakerelease.Release{})
	code, out, errs := runUpgrade(t, MapEnv{"PATH": bin}, "--check", "--config", conf)
	if code != ExitOK || !strings.Contains(out, "varlatchd 0.52.0 is available (this host runs 0.51.0)") || !strings.Contains(errs, "the releases between 0.51.0 and 0.52.0 could not be read") || strings.Count(errs, "\n") != 1 {
		t.Fatalf("--check: %d %q %q", code, out, errs)
	}
	got := admin()
	want := "admin release-check record-target --version 0.52.0 --schema-version 8 --compatible-from 7 --rollback-safe true --previous 0.51.1 --previous-schema 7 --ends-rollback-window false --image " + image + " --config " + conf
	if len(got) != 2 || !strings.HasPrefix(got[0], "admin release-check record --repo varlatch/varlatch --version 0.52.0") || got[1] != want {
		t.Fatalf("the admin commands:\n%s", strings.Join(got, "\n"))
	}

	// A signature that does not verify: recorded as not-verified, said on
	// stderr, and the check still answers.
	standIn(0)
	publish(nil, &fakerelease.Release{SumsAfterSigning: func(b []byte) []byte { return append(b, '\n') }})
	code, out, errs = runUpgrade(t, MapEnv{"PATH": bin}, "--check", "--config", conf)
	if code != ExitOK || !strings.Contains(out, "0.52.0 is available") || !strings.Contains(errs, "0.52.0 could not be verified as an upgrade would verify it") {
		t.Fatalf("not verified: %d %q %q", code, out, errs)
	}
	if got := admin(); len(got) != 2 || got[1] != "admin release-check record-target --version 0.52.0 --failed not-verified --config "+conf {
		t.Fatalf("the admin commands, not verified:\n%s", strings.Join(got, "\n"))
	}

	// A release without varlatchd-image.txt in its SHA256SUMS: not-found.
	standIn(0)
	r := &fakerelease.Release{}
	publish(nil, r)
	delete(r.Files, targetImageAsset)
	code, _, errs = runUpgrade(t, MapEnv{"PATH": bin}, "--check", "--config", conf)
	if got := admin(); code != ExitOK || len(got) != 2 || got[1] != "admin release-check record-target --version 0.52.0 --failed not-found --config "+conf || !strings.Contains(errs, "does not list "+targetImageAsset) {
		t.Fatalf("no image record: %d %q\n%s", code, errs, strings.Join(got, "\n"))
	}

	// A varlatchd that does not know record-target: discovery is
	// recorded, the target is not, and the check says so.
	standIn(64)
	publish(nil, &fakerelease.Release{})
	code, out, errs = runUpgrade(t, MapEnv{"PATH": bin}, "--check", "--config", conf)
	if code != ExitOK || !strings.Contains(out, "0.52.0 is available") || !strings.Contains(errs, "the verified release is not recorded for the dashboard") {
		t.Fatalf("an older varlatchd: %d %q %q", code, out, errs)
	}

	// Run as root on a host that accepts web requests: the helper's
	// heartbeat follows the record (ADR-0065 Decision 1). Without
	// web-upgrade.conf, or not as root, none.
	defer func(f func() bool) { asRoot = f }(asRoot)
	var stderr bytes.Buffer
	run := &Run{IO: IO{Stderr: &stderr}}
	u := &upgrade.Upgrader{BinDir: bin, ConfigPath: conf}
	beat := func() bool {
		standIn(0)
		if err := run.heartbeatAfterCheck(context.Background(), u); err != nil || stderr.Len() != 0 {
			t.Fatalf("%v %q", err, stderr.String())
		}
		return slices.ContainsFunc(admin(), func(l string) bool {
			return strings.HasPrefix(l, "admin upgrade-request heartbeat --helper-version ") && strings.HasSuffix(l, " --enabled true --config "+conf)
		})
	}
	asRoot = func() bool { return true }
	if beat() {
		t.Fatal("a heartbeat without web-upgrade.conf")
	}
	if err := os.WriteFile(filepath.Join(dir, upgraderequest.ConfFile), upgraderequest.EncodeConf(true), 0o644); err != nil {
		t.Fatal(err)
	}
	if !beat() {
		t.Fatalf("no heartbeat:\n%s", strings.Join(admin(), "\n"))
	}
	asRoot = func() bool { return false }
	if beat() {
		t.Fatal("a heartbeat not as root")
	}

	// Nothing newer: no target is looked at.
	standIn(0)
	srv = fakerelease.New()
	defer srv.Close()
	m, _ := release.NewManifest("0.51.0", release.Declaration{SchemaVersion: 7, CompatibleFrom: 7, Previous: &release.Previous{Version: "0.50.2", SchemaVersion: 6}, ReversibleTo: &reversible})
	manifest, _ := m.Bytes()
	srv.Publish("0.51.0", &fakerelease.Release{Files: map[string][]byte{release.ManifestAsset: manifest}})
	code, out, errs = runUpgrade(t, MapEnv{"PATH": bin}, "--check", "--config", conf)
	if got := admin(); code != ExitOK || !strings.Contains(out, "is up to date") || len(got) != 1 || strings.Contains(got[0], "record-target") {
		t.Fatalf("up to date: %d %q %q\n%s", code, out, errs, strings.Join(got, "\n"))
	}
}

// A newest release that skips some has the ones in between recorded too.
func TestUpgradeCheckRecordsTheReleasesInBetween(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("varlatch upgrade runs on a Go installation's Linux host")
	}
	srv := fakerelease.New()
	defer srv.Close()
	useReleases(t, srv.Source())
	previous := "0.51.0"
	for _, v := range []string{"0.51.1", "0.52.0"} {
		m, err := release.NewManifest(v, release.Declaration{SchemaVersion: 7, CompatibleFrom: 7, RollbackSafe: true, Previous: &release.Previous{Version: previous, SchemaVersion: 7}, ReversibleTo: &reversible})
		if err != nil {
			t.Fatal(err)
		}
		manifest, _ := m.Bytes()
		srv.Publish(v, &fakerelease.Release{Files: map[string][]byte{release.ManifestAsset: manifest,
			targetImageAsset: []byte("ghcr.io/varlatch/varlatchd:" + v + "@sha256:" + strings.Repeat("0123456789abcdef", 4) + "\n")}})
		previous = v
	}
	dir := t.TempDir()
	log := filepath.Join(dir, "admin.log")
	script := "#!/bin/sh\nif [ \"$1\" = --version ]; then echo varlatchd 0.51.0; exit 0; fi\nprintf '%s\\n' \"$*\" >> " + log + "\n"
	if err := os.WriteFile(filepath.Join(dir, "varlatchd"), []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	code, _, errs := runUpgrade(t, MapEnv{"PATH": dir + ":/usr/bin:/bin"}, "--check", "--config", filepath.Join(dir, "varlatchd.conf"))
	b, _ := os.ReadFile(log)
	if code != ExitOK || !strings.Contains(string(b), `admin release-check record-path --from 0.51.0 --steps [{"version":"0.51.1",`) || !strings.Contains(string(b), `{"version":"0.52.0",`) ||
		len(regexp.MustCompile(`"sumsSha256":"[0-9a-f]{64}"`).FindAll(b, -1)) != 2 {
		t.Fatalf("%d %q\n%s", code, errs, b)
	}
}
