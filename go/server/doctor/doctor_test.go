// SPDX-License-Identifier: AGPL-3.0-or-later

package doctor

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/varlatch/varlatch/go/lib/backup"
	"github.com/varlatch/varlatch/go/lib/buildinfo"
	"github.com/varlatch/varlatch/go/lib/diskprobe"
	"github.com/varlatch/varlatch/go/lib/keyprotect"
	"github.com/varlatch/varlatch/go/lib/launcherchan"
	"github.com/varlatch/varlatch/go/lib/release"
	"github.com/varlatch/varlatch/go/lib/storage"
	"github.com/varlatch/varlatch/go/server/config"
	"github.com/varlatch/varlatch/go/server/custody"
)

// fixture is a healthy installation's files, configuration and live
// state, with the host's functions faked: every check passes.
type fixture struct {
	dir, conf string
	cfg       *config.Config
	in        Inputs
	now       time.Time
}

func newFixture(t *testing.T, extra string) *fixture {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("the installation's modes are Unix modes")
	}
	f := &fixture{dir: t.TempDir(), now: time.Date(2026, 11, 20, 12, 0, 0, 0, time.UTC)}
	data := filepath.Join(f.dir, "data")
	if err := os.Mkdir(data, 0o700); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"root-kek", "backup-key"} {
		// Files standing for the keys: doctor only looks at their modes.
		if err := os.WriteFile(filepath.Join(f.dir, name), []byte("not a key\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	// A bucket destination, its key the service's group may read.
	destinations := `{"offsite": {"region": "us-east-1", "bucket": "b", "writeCredentialsFile": "bucket-write.json"}}`
	if err := os.WriteFile(filepath.Join(f.dir, "destinations.json"), []byte(destinations), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(f.dir, "bucket-write.json"), []byte("not a key\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(filepath.Join(f.dir, "bucket-write.json"), 0o640); err != nil {
		t.Fatal(err)
	}
	f.conf = filepath.Join(f.dir, "varlatchd.conf")
	conf := fmt.Sprintf("public_url = https://vault.example.com\ndata_dir = %s\nroot_kek_file = %s\nbackup_key_file = %s\nbackup_destinations_file = %s\nbackup_destination = offsite\n%s",
		data, filepath.Join(f.dir, "root-kek"), filepath.Join(f.dir, "backup-key"), filepath.Join(f.dir, "destinations.json"), extra)
	if err := os.WriteFile(f.conf, []byte(conf), 0o644); err != nil {
		t.Fatal(err)
	}
	cfg, err := config.Load(f.conf)
	if err != nil {
		t.Fatal(err)
	}
	f.cfg = cfg
	// One archive from an hour ago: verified, delivered, its remote copy
	// checked.
	iso := func(t time.Time) string { return t.UTC().Format("2006-01-02T15:04:05.000Z") }
	hour := iso(f.now.Add(-time.Hour))
	verified := &backup.Verification{Integrity: true, Compatibility: true, KeyMatch: true, TargetRelease: "0.50.0", CheckedAt: hour}
	if err := backup.SaveStatus(data, backup.StatusRecord{ArchiveID: "0f0e0d0c-0b0a-4908-8706-050403020100", InstallationID: "inst_test", CreatedAt: hour,
		Release: "0.50.0", RequiredKeyVersions: []int{1}, Verification: verified,
		Delivery: &backup.Delivery{Destination: "offsite", UploadedAt: hour, RemoteVerification: verified}}); err != nil {
		t.Fatal(err)
	}
	at := f.now.Add(-24 * time.Hour).Format(time.RFC3339Nano)
	v := int64(1)
	f.in = Inputs{
		Config: cfg, ConfigPath: f.conf, Now: func() time.Time { return f.now },
		Live: &Live{Schema: true, KEK: true, Installation: true, InstallationID: "inst_test",
			Rotation: &RotationLive{ActiveVersion: 1, State: "idle"},
			Storage:  storage.Metrics{WALBytes: 4 << 20, Truncates: 3, LastTruncate: storage.CheckpointResult{Duration: 30 * time.Millisecond, Trigger: "size"}, MaxTruncate: 40 * time.Millisecond},
			WALBound: 64 << 20,
			Custody: &custody.Status{RootKEKVersion: 1, Attestations: map[string]*custody.Attestation{
				"root-kek": {Key: "root-kek", Method: "printed", At: at, KeyVersion: &v}, "backup-key": {Key: "backup-key", Method: "printed", At: at}}},
			BucketKeyReads: &writeOnly, BucketKeyDetail: "the key may not read varlatch/0f0e0d0c-0b0a-4908-8706-050403020100.vltbak"},
		Probe: func(context.Context, string) (diskprobe.Result, error) {
			s := diskprobe.Stats{Samples: 200, P50: time.Millisecond, P95: 2 * time.Millisecond, P99: 3 * time.Millisecond, Max: 4 * time.Millisecond}
			return diskprobe.Result{Append: s, Rewrite: s, Limit: diskprobe.DefaultLimit, Pass: true}, nil
		},
		Free:  func(string) (uint64, error) { return 50 << 30, nil },
		Clock: func() (bool, bool) { return true, true },
	}
	return f
}

var writeOnly = false

func (f *fixture) run(t *testing.T) Report {
	t.Helper()
	return Run(context.Background(), f.in)
}

func checkOf(t *testing.T, r Report, id string) Check {
	t.Helper()
	for _, c := range r.Checks {
		if c.ID == id {
			return c
		}
	}
	t.Fatalf("no check %s in %+v", id, r.Checks)
	return Check{}
}

// TestHealthyInstallation: every check of a healthy installation passes,
// except the release check, unknown while none is recorded; doctor does not
// fail.
func TestHealthyInstallation(t *testing.T) {
	f := newFixture(t, "")
	r := f.run(t)
	for _, c := range r.Checks {
		want := Pass
		if c.ID == "release.latest" || c.ID == "realtime.browser" {
			want = Unknown
		}
		if c.Status != want {
			t.Errorf("%s: %s %q", c.ID, c.Status, c.Detail)
		}
	}
	if r.Failed() || r.Via != "daemon" || r.Facts.PublicURL == nil || *r.Facts.PublicURL != "https://vault.example.com" || r.Facts.InstallationID == nil {
		t.Errorf("report %+v", r)
	}
}

// The remote copy's check: a delivered archive whose remote copy has never
// been checked fails backups.status as an advisory (not mandatory) naming
// verify-remote; an old or failed check is also an advisory failure; a
// passing check within 30 days passes.
func TestRemoteCopyUnchecked(t *testing.T) {
	f := newFixture(t, "")
	hour := f.now.Add(-time.Hour).UTC().Format("2006-01-02T15:04:05.000Z")
	record := func(remote *backup.Verification) {
		t.Helper()
		if err := backup.SaveStatus(f.cfg.DataDir, backup.StatusRecord{ArchiveID: "0f0e0d0c-0b0a-4908-8706-050403020100", InstallationID: "inst_test", CreatedAt: hour, Release: "0.50.0", RequiredKeyVersions: []int{1},
			Verification: &backup.Verification{Integrity: true, Compatibility: true, KeyMatch: true, TargetRelease: "0.50.0", CheckedAt: hour},
			Delivery:     &backup.Delivery{Destination: "offsite", UploadedAt: hour, RemoteVerification: remote}}); err != nil {
			t.Fatal(err)
		}
	}
	record(nil)
	rep := f.run(t)
	if rep.Failed() {
		t.Errorf("unchecked remote copy caused mandatory failure: %+v", rep)
	}
	if c := checkOf(t, rep, "backups.status"); c.Status != Fail || c.Class != Advisory || !strings.Contains(c.Detail, backup.RemoteCheckPending) || strings.Contains(c.Detail, "bucket") || !strings.Contains(c.Remedy, "varlatch admin backup verify-remote") {
		t.Errorf("never checked: %+v", c)
	}
	old := f.now.Add(-31 * 24 * time.Hour).UTC().Format("2006-01-02T15:04:05.000Z")
	record(&backup.Verification{Integrity: true, Compatibility: true, KeyMatch: true, TargetRelease: "0.50.0", CheckedAt: old})
	rep = f.run(t)
	if rep.Failed() {
		t.Errorf("stale remote copy caused mandatory failure: %+v", rep)
	}
	if c := checkOf(t, rep, "backups.status"); c.Status != Fail || c.Class != Advisory || !strings.Contains(c.Detail, "No remote copy has passed") {
		t.Errorf("checked long ago: %+v", c)
	}
	record(&backup.Verification{TargetRelease: "0.50.0", CheckedAt: hour})
	rep = f.run(t)
	if rep.Failed() {
		t.Errorf("failed remote copy caused mandatory failure: %+v", rep)
	}
	if c := checkOf(t, rep, "backups.status"); c.Status != Fail || c.Class != Advisory || !strings.Contains(c.Detail, "failed its remote check") {
		t.Errorf("failed: %+v", c)
	}
	record(&backup.Verification{Integrity: true, Compatibility: true, KeyMatch: true, TargetRelease: "0.50.0", CheckedAt: hour})
	if c := checkOf(t, f.run(t), "backups.status"); c.Status != Pass {
		t.Errorf("passing remote check: %+v", c)
	}
}

// TestRestoreHold: a restore's hold is an advisory failure that names the
// archive and the way to end it, with varlatchd stopped too; one that
// cannot be read holds; without one there is no such check.
func TestRestoreHold(t *testing.T) {
	f := newFixture(t, "")
	find := func(r Report) (Check, bool) {
		for _, c := range r.Checks {
			if c.ID == "restore.hold" {
				return c, true
			}
		}
		return Check{}, false
	}
	if c, ok := find(f.run(t)); ok {
		t.Errorf("a check without a hold: %+v", c)
	}
	dir := f.in.Config.DataDir
	if err := backup.WriteHold(dir, backup.Hold{ArchiveID: "archive-1", RestoredAt: "2026-11-24T08:00:00.000Z"}); err != nil {
		t.Fatal(err)
	}
	r := f.run(t)
	c, ok := find(r)
	if !ok || r.Failed() || c.Class != Advisory || c.Status != Fail || !strings.Contains(c.Detail, "archive-1 at 2026-11-24T08:00:00.000Z") || !strings.Contains(c.Remedy, "varlatchd admin restore resume") {
		t.Errorf("held: %+v", c)
	}
	f.in.Live = nil
	if _, ok := find(f.run(t)); !ok {
		t.Error("not shown with varlatchd stopped")
	}
	if err := os.WriteFile(filepath.Join(dir, backup.HoldFile), []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	if c, ok := find(f.run(t)); !ok || !strings.Contains(c.Detail, "cannot be read") {
		t.Errorf("unreadable: %+v", c)
	}
}

// The release check, from what `varlatch upgrade --check` recorded: a newer
// release fails it (advisory) however old the check, "none newer" passes
// while the check is recent, and anything else is unknown, with how to check.
func TestLatestRelease(t *testing.T) {
	record := func(f *fixture, o release.CheckOutcome, at time.Time) {
		t.Helper()
		if _, err := release.RecordReleaseCheck(f.cfg.DataDir, o, at); err != nil {
			t.Fatal(err)
		}
	}
	found := func(v string) release.CheckOutcome {
		return release.CheckOutcome{Repo: release.Repository, Latest: &release.Latest{Version: v}, ReleaseSet: true}
	}
	day := 24 * time.Hour
	for _, c := range []struct {
		name           string
		record         func(f *fixture)
		status         string
		detail, remedy string
	}{
		{"none", func(*fixture) {}, Unknown, "no release check is recorded", "upgrade --check"},
		{"newer, long ago", func(f *fixture) { record(f, found("99.0.0"), f.now.Add(-100*day)) }, Fail, "99.0.0 is available, " + buildinfo.Version + " is running", "sudo varlatch upgrade"},
		{"the same, recent", func(f *fixture) { record(f, found(buildinfo.Version), f.now.Add(-day)) }, Pass, "no release newer than " + buildinfo.Version, ""},
		{"the same, long ago", func(f *fixture) { record(f, found(buildinfo.Version), f.now.Add(-15*day)) }, Unknown, "older than 14 days", "upgrade --check"},
		{"a failure only", func(f *fixture) {
			record(f, release.CheckOutcome{Repo: release.Repository, Failed: "unreachable"}, f.now.Add(-day))
		}, Unknown, "no successful release check is recorded; the last check failed (unreachable)", "upgrade --check"},
		{"unreadable", func(f *fixture) {
			if err := os.WriteFile(filepath.Join(f.cfg.DataDir, release.ReleaseCheckFile), []byte("{"), 0o600); err != nil {
				t.Fatal(err)
			}
		}, Unknown, "unreadable", "upgrade --check"},
	} {
		f := newFixture(t, "")
		c.record(f)
		r := f.run(t)
		got := checkOf(t, r, "release.latest")
		if got.Status != c.status || got.Class != Advisory || !strings.Contains(got.Detail, c.detail) || !strings.Contains(got.Remedy, c.remedy) || (c.remedy == "") != (got.Remedy == "") {
			t.Errorf("%s: %+v", c.name, got)
		}
		if r.Failed() {
			t.Errorf("%s: doctor failed", c.name)
		}
	}
	// A prerelease, seen from a release, needs --prerelease; from a
	// prerelease it does not.
	running := buildinfo.Version
	defer func() { buildinfo.Version = running }()
	for version, want := range map[string]bool{"0.50.0": true, "0.50.0-rc.3": false} {
		buildinfo.Version = version
		f := newFixture(t, "")
		record(f, found("99.0.0-rc.1"), f.now)
		if got := checkOf(t, f.run(t), "release.latest"); got.Status != Fail || strings.HasSuffix(got.Remedy, "sudo varlatch upgrade --prerelease") != want {
			t.Errorf("a prerelease from %s: %+v", version, got)
		}
	}
	buildinfo.Version = running
	// In the image, an upgrade is a deployment.
	t.Setenv("VARLATCH_IMAGE", "varlatchd")
	f := newFixture(t, "")
	record(f, found("99.0.0"), f.now)
	if got := checkOf(t, f.run(t), "release.latest"); strings.Contains(got.Remedy, "sudo") || !strings.Contains(got.Remedy, "image") {
		t.Errorf("in the image: %+v", got)
	}
}

// A node that has not joined, or that does not know its tailnet now, shows
// nothing to compare a pin with: doctor never sends its operator to re-pin,
// which is for a tailnet that changed.
func TestNothingToRepinWithoutAnObservedTailnet(t *testing.T) {
	for _, why := range []string{"not-enrolled", "tailnet-unknown", "waiting-for-control", "login-needed", "join-refused"} {
		if c := tailnetPin(&Live{Tailnet: true, TailnetClosed: why}); c.Status != Fail || c.Remedy == "" || strings.Contains(c.Remedy, "repin") {
			t.Errorf("%s: %+v", why, c)
		}
	}
	if c := tailnetPin(&Live{Tailnet: true, TailnetClosed: "suffix-changed"}); !strings.Contains(c.Remedy, "varlatch tailnet repin") {
		t.Errorf("a changed tailnet: %+v", c)
	}
}

// TestFailingChecks: each failing check, with its status, class, what it
// says and its remedy (step 6.5's acceptance list).
func TestFailingChecks(t *testing.T) {
	for _, c := range []struct {
		name, id, class string
		extra           string
		change          func(f *fixture)
		detail, remedy  string
	}{
		{"a slow disk (the probe's seam)", "disk.fsync", Advisory, "", func(f *fixture) {
			f.in.Probe = func(context.Context, string) (diskprobe.Result, error) {
				slow := diskprobe.Stats{Samples: 200, P50: 20 * time.Millisecond, P95: 40 * time.Millisecond, P99: 80 * time.Millisecond, Max: 300 * time.Millisecond, Over100ms: 3}
				return diskprobe.Result{Append: slow, Rewrite: slow, Limit: diskprobe.DefaultLimit}, nil
			}
		}, "p99 80.0 ms", "local disk"},
		{"a disk too slow for the probe's samples", "disk.fsync", Advisory, "", func(f *fixture) {
			f.in.Probe = func(context.Context, string) (diskprobe.Result, error) {
				return diskprobe.Result{}, fmt.Errorf("%w: only 40 append samples in 5s", diskprobe.ErrTooFewSamples)
			}
		}, "only 40 append samples", "local disk"},
		{"a full disk", "disk.free", Mandatory, "", func(f *fixture) {
			f.in.Free = func(string) (uint64, error) { return 10 << 20, nil }
		}, "10.0 MiB free", "Free space"},
		{"a missing Root KEK file", "files.keys", Mandatory, "", func(f *fixture) {
			_ = os.Remove(filepath.Join(f.dir, "root-kek"))
		}, "the Root KEK file " + "@@DIR@@/root-kek is missing", "kek restore"},
		{"a missing backup key file", "files.keys", Mandatory, "", func(f *fixture) {
			_ = os.Remove(filepath.Join(f.dir, "backup-key"))
		}, "the backup key file @@DIR@@/backup-key is missing", "backup key back"},
		{"a key file others can read", "files.keys", Mandatory, "", func(f *fixture) {
			_ = os.Chmod(filepath.Join(f.dir, "root-kek"), 0o644)
		}, "readable by its group or others (mode 0644)", "chmod 0600"},
		{"a data directory others can enter", "files.data-dir", Mandatory, "", func(f *fixture) {
			_ = os.Chmod(f.cfg.DataDir, 0o755)
		}, "open to its group or others (mode 0755)", "chmod 0700"},
		{"a configuration others can write", "files.config", Advisory, "", func(f *fixture) {
			_ = os.Chmod(f.conf, 0o666)
		}, "writable by its group or others", "chmod 0644"},
		{"an expired certificate", "public.certificate", Mandatory, "listen_https = :443\n", func(f *fixture) {
			f.in.Live.Public = json.RawMessage(`{"status":"expired","certificate":{"notBefore":"2026-08-01T00:00:00.000Z","notAfter":"2026-10-30T00:00:00.000Z","renewAfter":"2026-10-01T00:00:00.000Z","issuer":"Test CA"},` +
				`"lastError":"connection refused","failures":4,"nextAttempt":"2026-11-20T12:20:00.000Z"}`)
		}, "expired: nothing is served over HTTPS; valid until 2026-10-30T00:00:00.000Z (Test CA), renewal from 2026-10-01T00:00:00.000Z; 4 failed attempts in a row, the last: connection refused; next attempt 2026-11-20T12:20:00.000Z", "ports 80 and 443"},
		{"no certificate after failures", "public.certificate", Mandatory, "listen_https = :443\n", func(f *fixture) {
			f.in.Live.Public = json.RawMessage(`{"status":"pending","certificate":null,"lastError":"no such host","failures":1,"nextAttempt":"2026-11-20T12:01:00.000Z"}`)
		}, "no certificate for vault.example.com yet", "resolves to this host"},
		{"no backup key: unprotected", "backups.status", Advisory, "", func(f *fixture) {
			f.in.Config.BackupKeyFile = ""
		}, "no backup_key_file: varlatchd makes no scheduled backup", "backup_key_file"},
		{"no destination: archives on this host only", "backups.status", Advisory, "", func(f *fixture) {
			f.in.Config.BackupDestinationsFile = ""
		}, "no destination: archives stay on this host", "backup_destinations_file"},
		{"no recent archive", "backups.status", Advisory, "", func(f *fixture) {
			f.now = f.now.Add(72 * time.Hour)
		}, "No archive created within the last 48 hours", "backup status"},
		{"only an earlier database's archive (a migration made again)", "backups.status", Advisory, "", func(f *fixture) {
			// The live database was made after the archive: an import's.
			f.in.Live.DatabaseCreatedAt = f.now.Add(-30 * time.Minute).Format(time.RFC3339Nano)
		}, "No archive created within the last 48 hours", "backup status"},
		{"only another installation's archive", "backups.status", Advisory, "", func(f *fixture) {
			f.in.Live.InstallationID = "inst_other"
		}, "No archive created within the last 48 hours", "backup status"},
		{"a closed tailnet pin", "tailnet.pin", Mandatory, "tailnet = on\ntailnet_hostname = varlatch\ntailnet_tags = tag:varlatch\ntailnet_port = 8687\n", func(f *fixture) {
			f.in.Live.Tailnet, f.in.Live.TailnetClosed = true, "suffix-changed"
		}, "tailnet access is closed: suffix-changed", "varlatch tailnet repin"},
		{"a node that has not joined yet", "tailnet.pin", Mandatory, "tailnet = on\ntailnet_hostname = varlatch\ntailnet_tags = tag:varlatch\ntailnet_port = 8687\n", func(f *fixture) {
			f.in.Live.Tailnet, f.in.Live.TailnetClosed = true, "not-enrolled"
		}, "the node has not joined its tailnet yet", "run doctor again"},
		{"a node that does not know its tailnet", "tailnet.pin", Mandatory, "tailnet = on\ntailnet_hostname = varlatch\ntailnet_tags = tag:varlatch\ntailnet_port = 8687\n", func(f *fixture) {
			f.in.Live.Tailnet, f.in.Live.TailnetClosed = true, "tailnet-unknown"
		}, "does not know its tailnet now", "reaches the tailnet's control server"},
		{"the node's tags not tailnet_tags", "tailnet.pin", Mandatory, "tailnet = on\ntailnet_hostname = varlatch\ntailnet_tags = tag:varlatch\ntailnet_port = 8687\ntailnet_control_url = https://192.0.2.10\n", func(f *fixture) {
			f.in.Live.Tailnet, f.in.Live.TailnetClosed = true, "tags-differ"
			f.in.Live.TailnetDetail = "The node's tags (none) are not tailnet_tags (tag:varlatch): on a self-hosted control server they are its pre-auth key's."
		}, "tailnet access is closed: The node's tags (none) are not tailnet_tags (tag:varlatch)", "headscale nodes tag"},
		{"a node waiting for its control server", "tailnet.pin", Mandatory, "tailnet = on\ntailnet_hostname = varlatch\ntailnet_tags = tag:varlatch\ntailnet_port = 8687\n", func(f *fixture) {
			f.in.Live.Tailnet, f.in.Live.TailnetClosed = true, "waiting-for-control"
			f.in.Live.TailnetDetail = "The node is waiting for control: its control server has not answered since varlatchd started."
		}, "tailnet access is closed: The node is waiting for control: its control server has not answered since varlatchd started.", "After 5 minutes of this, the control server may also be refusing the node: check the auth key"},
		{"a node that must be logged in", "tailnet.pin", Mandatory, "tailnet = on\ntailnet_hostname = varlatch\ntailnet_tags = tag:varlatch\ntailnet_port = 8687\n", func(f *fixture) {
			f.in.Live.Tailnet, f.in.Live.TailnetClosed = true, "login-needed"
			f.in.Live.TailnetDetail = "The node must be logged in or approved at its control server."
		}, "tailnet access is closed: The node must be logged in or approved at its control server.", "admin console"},
		{"a node its control server refused", "tailnet.pin", Mandatory, "tailnet = on\ntailnet_hostname = varlatch\ntailnet_tags = tag:varlatch\ntailnet_port = 8687\n", func(f *fixture) {
			f.in.Live.Tailnet, f.in.Live.TailnetClosed = true, "join-refused"
			f.in.Live.TailnetDetail = "The node's control server refused it."
		}, "tailnet access is closed: The node's control server refused it.", "put it right, then restart varlatchd. Keep <data_dir>/tailnet"},
		{"a node its control server refused, enrolling", "tailnet.pin", Mandatory, "tailnet = on\ntailnet_hostname = varlatch\ntailnet_tags = tag:varlatch\ntailnet_port = 8687\n", func(f *fixture) {
			f.in.Live.Tailnet, f.in.Live.TailnetClosed, f.in.Live.TailnetNeverJoined = true, "join-refused", true
			f.in.Live.TailnetDetail = "The node's control server refused it."
		}, "tailnet access is closed: The node's control server refused it.", "The node never joined: a new auth key (tailnet_auth_key_file) is read only while it has no state, so stop varlatchd, move <data_dir>/tailnet away"},
		{"Tailscale's DERP servers in a self-hosted DERP map", "tailnet.control", Advisory, "tailnet = on\ntailnet_hostname = varlatch\ntailnet_tags = tag:varlatch\ntailnet_port = 8687\ntailnet_control_url = https://192.0.2.10\n", func(f *fixture) {
			f.in.Live.Tailnet = true
			f.in.Live.TailnetWarnings = []string{"The control server's DERP map lists Tailscale's DERP servers (derp1f.tailscale.com)."}
		}, "lists Tailscale's DERP servers (derp1f.tailscale.com)", "derp.urls"},
		{"a WAL past its bound", "storage.wal", Mandatory, "", func(f *fixture) {
			f.in.Live.Storage.WALBytes, f.in.Live.Storage.TruncatesDelayed = 200<<20, 2
		}, "the WAL is 200.0 MiB; its bound is 64.0 MiB (more than 2 times", "long reader"},
		{"a slow TRUNCATE checkpoint", "storage.checkpoints", Advisory, "", func(f *fixture) {
			f.in.Live.Storage.LastTruncate.Duration, f.in.Live.Storage.MaxTruncate = 3*time.Second, 3*time.Second
		}, "the last took 3s (size), the slowest 3s: slower than 1s", "fsync check"},
		{"a busy TRUNCATE", "storage.checkpoints", Advisory, "", func(f *fixture) {
			f.in.Live.Storage.TruncatesBusy = 2
		}, "2 returned busy", "fsync check"},
		{"a maintenance gate", "secret-plane.ready", Mandatory, "", func(f *fixture) {
			f.in.Live.Maintenance = true
		}, "a maintenance gate holds the installation", "maintenance status"},
		{"the wrong Root KEK", "secret-plane.ready", Mandatory, "", func(f *fixture) {
			f.in.Live.KEK = false
		}, "does not open this installation's canary", "off-host copy"},
		{"an unsynchronized clock", "clock.sync", Advisory, "", func(f *fixture) {
			f.in.Clock = func() (bool, bool) { return false, true }
		}, "not synchronized", "timedatectl set-ntp true"},
		{"no public URL", "config.public-url", Mandatory, "", func(f *fixture) {
			f.in.Config.PublicURL = nil
		}, "public_url is not set", "public_url"},
		{"an attestation too old", "custody.attestations", Advisory, "", func(f *fixture) {
			f.in.Live.Custody.Attestations["root-kek"].At = f.now.Add(-200 * 24 * time.Hour).Format(time.RFC3339Nano)
		}, "root-kek attested 200 days ago", "custody attest"},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := newFixture(t, c.extra)
			c.change(f)
			r := f.run(t)
			got := checkOf(t, r, c.id)
			detail := strings.ReplaceAll(c.detail, "@@DIR@@", f.dir)
			if got.Status != Fail || got.Class != c.class || !strings.Contains(got.Detail, detail) || !strings.Contains(got.Remedy, c.remedy) {
				t.Errorf("%s: %+v\nwant detail containing %q, remedy containing %q", c.id, got, detail, c.remedy)
			}
			if r.Failed() != (c.class == Mandatory) {
				t.Errorf("doctor failed %v with a %s failure", r.Failed(), c.class)
			}
			// Every other check still passes (the release check aside).
			for _, other := range r.Checks {
				if other.ID != c.id && other.ID != "release.latest" && other.ID != "realtime.browser" && other.Status != Pass {
					t.Errorf("%s also %s: %q", other.ID, other.Status, other.Detail)
				}
			}
		})
	}
}

// TestWithoutARunningVarlatchd: the server's checks are unknown (never a
// pass, never a guess), with how to start it; the host's are still made.
func TestWithoutARunningVarlatchd(t *testing.T) {
	f := newFixture(t, "listen_https = :443\ntailnet = on\ntailnet_hostname = varlatch\ntailnet_tags = tag:varlatch\ntailnet_port = 8687\n")
	f.in.Live = nil
	r := f.run(t)
	if r.Via != "offline" || r.Facts.InstallationID != nil {
		t.Errorf("report %+v", r)
	}
	for _, id := range []string{"secret-plane.ready", "storage.wal", "storage.checkpoints", "public.certificate", "tailnet.pin", "custody.attestations"} {
		if c := checkOf(t, r, id); c.Status != Unknown {
			t.Errorf("%s: %s", id, c.Status)
		}
	}
	for _, id := range []string{"config.public-url", "files.data-dir", "files.keys", "disk.free", "disk.fsync", "backups.status"} {
		if c := checkOf(t, r, id); c.Status != Pass {
			t.Errorf("%s: %s %q", id, c.Status, c.Detail)
		}
	}
	if r.Failed() {
		t.Error("unknown failed doctor")
	}
}

// TestUnknownWhenItCannotLook: a systemd credential seen from outside the
// unit, a file this user may not look at, a probe it may not run, an
// unreadable clock: unknown, with what to do, never a failure.
func TestUnknownWhenItCannotLook(t *testing.T) {
	f := newFixture(t, "")
	f.in.Config.RootKEKFile = "/run/credentials/varlatchd.service/root-kek"
	stat := os.Stat
	f.in.Stat = func(p string) (fs.FileInfo, error) {
		if p == f.in.Config.RootKEKFile {
			return nil, fs.ErrPermission // the unit's credential directory, root's
		}
		return stat(p)
	}
	f.in.Probe = func(context.Context, string) (diskprobe.Result, error) { return diskprobe.Result{}, os.ErrPermission }
	f.in.Clock = func() (bool, bool) { return false, false }
	r := f.run(t)
	for id, want := range map[string]string{"files.keys": "systemd credential", "disk.fsync": "sudo varlatch doctor", "clock.sync": "cannot be read"} {
		c := checkOf(t, r, id)
		if c.Status != Unknown || !strings.Contains(c.Detail+" "+c.Remedy, want) {
			t.Errorf("%s: %+v", id, c)
		}
	}
	f.in.Probe = func(context.Context, string) (diskprobe.Result, error) {
		return diskprobe.Result{}, diskprobe.ErrUnnamed
	}
	if c := checkOf(t, f.run(t), "disk.fsync"); c.Status != Unknown || !errors.Is(diskprobe.ErrUnnamed, diskprobe.ErrUnnamed) {
		t.Errorf("no unnamed file: %+v", c)
	}
}

// TestNoURLCredentialInTheReport: a URL's user name and password in what
// a CA or a network error said are masked in every check.
func TestNoURLCredentialInTheReport(t *testing.T) {
	f := newFixture(t, "listen_https = :443\n")
	f.in.Live.Public = json.RawMessage(`{"status":"expired","certificate":null,"lastError":"fetching https://ops:hunter2@ca.example/directory: refused","failures":1,"nextAttempt":null}`)
	c := checkOf(t, f.run(t), "public.certificate")
	if strings.Contains(c.Detail, "hunter2") || strings.Contains(c.Detail, "ops:") || !strings.Contains(c.Detail, "https://[redacted]@ca.example/directory") {
		t.Errorf("detail %q", c.Detail)
	}
}

// TestUnaskedIsNotStopped (#328 review): a varlatchd this user could not
// ask (its data directory or socket refused) is never reported stopped:
// the server's checks are unknown, saying why, with a run-as remedy.
func TestUnaskedIsNotStopped(t *testing.T) {
	f := newFixture(t, "")
	f.in.Live, f.in.Unasked = nil, "the data directory /var/lib/varlatch is owned by uid 990, not by you (uid 1000)"
	r := f.run(t)
	if r.Via != "unasked" || r.Failed() {
		t.Fatalf("report %+v", r)
	}
	for _, id := range []string{"secret-plane.ready", "storage.wal", "storage.checkpoints"} {
		c := checkOf(t, r, id)
		if c.Status != Unknown || !strings.Contains(c.Detail, "could not be asked (the data directory /var/lib/varlatch is owned by uid 990") || !strings.Contains(c.Remedy, "sudo varlatch doctor") {
			t.Errorf("%s: %+v", id, c)
		}
	}
}

// TestOneLineCutsOnACharacter: a long line is cut before a character,
// never inside one.
func TestOneLineCutsOnACharacter(t *testing.T) {
	s := oneLine("a" + strings.Repeat("€", 120))
	if !utf8.ValidString(s) || !strings.HasSuffix(s, "€…") || len(s) > 304 {
		t.Errorf("%q (%d bytes)", s, len(s))
	}
}

// TestCredentialMissingOrHidden (#328 review): a systemd credential that
// does not exist is missing (the unit is not running, or does not load
// it); one this user may not look at is unknown, with a run-as remedy.
func TestCredentialMissingOrHidden(t *testing.T) {
	const cred = "/run/credentials/varlatchd.service/root-kek"
	f := newFixture(t, "")
	f.in.Config.RootKEKFile = cred
	stat := os.Stat
	for _, c := range []struct {
		err            error
		status, detail string
		remedy         string
	}{
		{fs.ErrNotExist, Fail, cred + " is missing: the unit is not running, or does not load that credential", "LoadCredential="},
		{fs.ErrPermission, Unknown, "is a systemd credential, visible to the unit (and root) only", "sudo varlatch doctor"},
	} {
		f.in.Stat = func(p string) (fs.FileInfo, error) {
			if p == cred {
				return nil, c.err
			}
			return stat(p)
		}
		got := checkOf(t, f.run(t), "files.keys")
		if got.Status != c.status || !strings.Contains(got.Detail, c.detail) || !strings.Contains(got.Remedy, c.remedy) {
			t.Errorf("%v: %+v", c.err, got)
		}
	}
}

func TestLauncherVersion(t *testing.T) {
	// Outside the container image, launcher.version is not emitted.
	f := newFixture(t, "")
	r := f.run(t)
	for _, c := range r.Checks {
		if c.ID == "launcher.version" {
			t.Fatalf("launcher.version emitted outside image: %+v", c)
		}
	}

	// Inside the container image, report signed, unsigned, and unknown cleanly.
	t.Setenv("VARLATCH_IMAGE", "varlatchd")
	for _, tc := range []struct {
		name   string
		fn     func(context.Context) (LauncherInfo, error)
		status string
		detail string
		remedy string
	}{
		{
			name:   "signed",
			fn:     func(context.Context) (LauncherInfo, error) { return LauncherInfo{Version: "0.1.0", Signed: true}, nil },
			status: Pass,
			detail: "launcher 0.1.0 (seed signed)",
		},
		{
			name:   "unsigned",
			fn:     func(context.Context) (LauncherInfo, error) { return LauncherInfo{Version: "0.1.0", Signed: false}, nil },
			status: Fail,
			detail: "launcher 0.1.0 (seed unsigned; development image)",
			remedy: "signed release image",
		},
		{
			name:   "unavailable",
			fn:     func(context.Context) (LauncherInfo, error) { return LauncherInfo{}, fs.ErrNotExist },
			status: Unknown,
			detail: "could not be queried",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFixture(t, "")
			f.in.Launcher = tc.fn
			r := f.run(t)
			got := checkOf(t, r, "launcher.version")
			if got.Class != Advisory || got.Status != tc.status || !strings.Contains(got.Detail, tc.detail) {
				t.Errorf("%s: got %+v", tc.name, got)
			}
			if tc.remedy != "" && !strings.Contains(got.Remedy, tc.remedy) {
				t.Errorf("%s: remedy %q missing %q", tc.name, got.Remedy, tc.remedy)
			}
			if r.Failed() {
				t.Errorf("%s: advisory launcher check failed doctor", tc.name)
			}
		})
	}
}

func TestLauncherSandbox(t *testing.T) {
	// Outside the container image, launcher.sandbox is not emitted.
	f := newFixture(t, "")
	r := f.run(t)
	for _, c := range r.Checks {
		if c.ID == "launcher.sandbox" {
			t.Fatalf("launcher.sandbox emitted outside image: %+v", c)
		}
	}

	t.Setenv("VARLATCH_IMAGE", "varlatchd")

	t.Run("missing status file reports unknown", func(t *testing.T) {
		f := newFixture(t, "")
		f.in.Launcher = func(context.Context) (LauncherInfo, error) { return LauncherInfo{Version: "0.1.0", Signed: true}, nil }
		r := f.run(t)
		got := checkOf(t, r, "launcher.sandbox")
		if got.Class != Advisory || got.Status != Unknown {
			t.Fatalf("got %+v, want advisory unknown", got)
		}
	})

	for _, tc := range []struct {
		name   string
		status launcherchan.Status
		want   string
		detail string
	}{
		{
			name:   "active ABI 3 passes",
			status: launcherchan.Status{Mode: "managed", Sandbox: launcherchan.SandboxStatus{Available: true, Active: true, Required: true, ABI: 3}},
			want:   Pass,
			detail: "Landlock ABI 3 active",
		},
		{
			name:   "active ABI 2 fails advisory",
			status: launcherchan.Status{Mode: "pinned", Sandbox: launcherchan.SandboxStatus{Available: true, Active: true, ABI: 2}},
			want:   Fail,
			detail: "ABI 3 or later is required",
		},
		{
			name:   "inactive fails advisory",
			status: launcherchan.Status{Mode: "pinned", Sandbox: launcherchan.SandboxStatus{Available: false, Active: false, Reason: "ENOSYS"}},
			want:   Fail,
			detail: "sandbox inactive (ENOSYS)",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFixture(t, "")
			f.in.Launcher = func(context.Context) (LauncherInfo, error) { return LauncherInfo{Version: "0.1.0", Signed: true}, nil }
			raw, err := json.Marshal(tc.status)
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(f.in.Config.DataDir, launcherchan.StatusFile), raw, 0o644); err != nil {
				t.Fatal(err)
			}
			r := f.run(t)
			got := checkOf(t, r, "launcher.sandbox")
			if got.Class != Advisory || got.Status != tc.want || !strings.Contains(got.Detail, tc.detail) {
				t.Errorf("got %+v, want status %s containing %q", got, tc.want, tc.detail)
			}
			if r.Failed() {
				t.Errorf("advisory launcher.sandbox check failed doctor")
			}
		})
	}
}

func TestLauncherChecks(t *testing.T) {
	allIDs := []string{
		"launcher.mode",
		"launcher.version",
		"launcher.sandbox",
		"launcher.runtime",
		"launcher.releases",
		"launcher.operation",
		"launcher.trust",
	}

	// Outside the container image, none of the launcher.* checks are emitted.
	f := newFixture(t, "")
	r := f.run(t)
	for _, c := range r.Checks {
		if strings.HasPrefix(c.ID, "launcher.") {
			t.Fatalf("%s emitted outside image: %+v", c.ID, c)
		}
	}

	t.Setenv("VARLATCH_IMAGE", "varlatchd")

	writeStatus := func(t *testing.T, dir string, st launcherchan.Status) {
		t.Helper()
		raw, err := json.Marshal(st)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, launcherchan.StatusFile), raw, 0o644); err != nil {
			t.Fatal(err)
		}
	}

	t.Run("healthy managed installation passes all 7 checks", func(t *testing.T) {
		f := newFixture(t, "")
		f.in.Launcher = func(context.Context) (LauncherInfo, error) { return LauncherInfo{Version: "0.99.0", Signed: true}, nil }
		free := uint64(512 << 20)
		writeStatus(t, f.in.Config.DataDir, launcherchan.Status{
			Healthy:         true,
			State:           "serving",
			LauncherVersion: "0.99.0",
			Mode:            "managed",
			Signed:          true,
			SeedVersion:     "0.99.0",
			Sandbox:         launcherchan.SandboxStatus{Available: true, Active: true, Required: true, ABI: 4},
			Runtime:         launcherchan.RuntimeStatus{Mounted: true, Separate: true, Writable: true, Executable: true, FreeBytes: &free},
			Record: &launcherchan.RecordSummary{
				Present:  true,
				Usable:   true,
				Current:  "0.99.1",
				Previous: "0.99.0",
				Floor:    "0.98.0",
			},
			LastOperation: &launcherchan.LastOperationSummary{
				ID:      "op_1",
				Kind:    "upgrade",
				From:    "0.99.0",
				To:      "0.99.1",
				Outcome: "committed",
			},
			Trust: &launcherchan.TrustStatus{Source: "built-in-root", Detail: "built-in root"},
		})
		if _, err := release.RecordReleaseCheck(f.cfg.DataDir, release.CheckOutcome{
			Repo:       release.Repository,
			Latest:     &release.Latest{Version: "99.0.0"},
			ReleaseSet: true,
		}, f.now); err != nil {
			t.Fatal(err)
		}

		r := f.run(t)
		for _, id := range allIDs {
			got := checkOf(t, r, id)
			if got.Class != Advisory || got.Status != Pass {
				t.Errorf("%s: got %+v, want advisory pass", id, got)
			}
		}
		if got := checkOf(t, r, "launcher.releases"); !strings.Contains(got.Detail, "current 0.99.1") || !strings.Contains(got.Detail, "previous 0.99.0") || !strings.Contains(got.Detail, "seed 0.99.0") || !strings.Contains(got.Detail, "floor 0.98.0") || !strings.Contains(got.Detail, "undone none") {
			t.Errorf("launcher.releases detail: %q", got.Detail)
		}
		if got := checkOf(t, r, "launcher.runtime"); !strings.Contains(got.Detail, "512.0 MiB free") {
			t.Errorf("launcher.runtime detail: %q", got.Detail)
		}
		if got := checkOf(t, r, "launcher.trust"); !strings.Contains(got.Detail, "built-in root") {
			t.Errorf("launcher.trust detail: %q", got.Detail)
		}
		if got := checkOf(t, r, "release.latest"); got.Status != Fail || !strings.Contains(got.Remedy, "varlatch upgrade --remote") {
			t.Errorf("release.latest in managed mode: %+v", got)
		}
		if r.Failed() {
			t.Errorf("healthy managed installation failed doctor")
		}
	})

	t.Run("pinned mode passes runtime and releases without managed record", func(t *testing.T) {
		f := newFixture(t, "")
		f.in.Launcher = func(context.Context) (LauncherInfo, error) { return LauncherInfo{Version: "0.99.0", Signed: true}, nil }
		writeStatus(t, f.in.Config.DataDir, launcherchan.Status{
			Healthy:         true,
			State:           "serving",
			LauncherVersion: "0.99.0",
			Mode:            "pinned",
			Signed:          true,
			SeedVersion:     "0.99.0",
			Sandbox:         launcherchan.SandboxStatus{Available: true, Active: true, ABI: 4},
			Runtime:         launcherchan.RuntimeStatus{Mounted: false},
		})
		r := f.run(t)
		if got := checkOf(t, r, "launcher.mode"); got.Status != Pass || !strings.Contains(got.Detail, "pinned") {
			t.Errorf("launcher.mode: %+v", got)
		}
		if got := checkOf(t, r, "launcher.runtime"); got.Status != Pass || !strings.Contains(got.Detail, "not required in pinned mode") {
			t.Errorf("launcher.runtime: %+v", got)
		}
		if got := checkOf(t, r, "launcher.releases"); got.Status != Pass || !strings.Contains(got.Detail, "seed 0.99.0") {
			t.Errorf("launcher.releases: %+v", got)
		}
		if got := checkOf(t, r, "launcher.operation"); got.Status != Pass || !strings.Contains(got.Detail, "idle") {
			t.Errorf("launcher.operation: %+v", got)
		}
		if got := checkOf(t, r, "launcher.trust"); got.Status != Pass || got.Detail != "built-in root" {
			t.Errorf("launcher.trust: %+v", got)
		}
	})

	t.Run("degraded managed state reports advisory failures cleanly", func(t *testing.T) {
		f := newFixture(t, "")
		f.in.Launcher = func(context.Context) (LauncherInfo, error) {
			return LauncherInfo{Version: "0.99.0", Signed: false}, nil
		}
		lowFree := uint64(10 << 20)
		writeStatus(t, f.in.Config.DataDir, launcherchan.Status{
			Healthy:         false,
			State:           "refused",
			LauncherVersion: "0.99.0",
			Mode:            "managed",
			Unsigned:        true,
			SeedVersion:     "0.99.0",
			Refusal:         &launcherchan.RefusalStatus{Code: "noexec", Reason: "runtime volume is noexec", Remedy: "Remove noexec"},
			Sandbox:         launcherchan.SandboxStatus{Available: false, Active: false, Reason: "ENOSYS"},
			Runtime:         launcherchan.RuntimeStatus{Mounted: true, Separate: true, Writable: true, Executable: false, FreeBytes: &lowFree},
			Record: &launcherchan.RecordSummary{
				Present: true,
				Usable:  true,
				Current: "0.99.0",
				Undone:  []string{"0.99.1"},
			},
			Operation: &launcherchan.OperationStatus{
				ID:            "op_2",
				Kind:          "upgrade",
				From:          "0.99.0",
				To:            "0.99.1",
				Phase:         "verifying-new",
				Blocked:       true,
				BlockedReason: "child exited",
			},
		})
		r := f.run(t)
		for _, id := range allIDs {
			got := checkOf(t, r, id)
			if got.Class != Advisory || got.Status != Fail {
				t.Errorf("%s: got %+v, want advisory fail", id, got)
			}
		}
		if got := checkOf(t, r, "launcher.releases"); !strings.Contains(got.Detail, "undone 0.99.1") {
			t.Errorf("launcher.releases detail: %q", got.Detail)
		}
		if got := checkOf(t, r, "launcher.operation"); !strings.Contains(got.Detail, "blocked: child exited") {
			t.Errorf("launcher.operation detail: %q", got.Detail)
		}
		if r.Failed() {
			t.Errorf("advisory launcher failures should not fail doctor exit code")
		}
	})

	t.Run("accept env state surfaced in launcher.releases", func(t *testing.T) {
		free := uint64(512 << 20)
		f := newFixture(t, "")
		f.in.Launcher = func(context.Context) (LauncherInfo, error) { return LauncherInfo{Version: "0.99.0", Signed: true}, nil }
		writeStatus(t, f.in.Config.DataDir, launcherchan.Status{
			LauncherVersion: "0.99.0",
			Mode:            "managed",
			Signed:          true,
			SeedVersion:     "0.99.0",
			Sandbox:         launcherchan.SandboxStatus{Available: true, Active: true, ABI: 5},
			Runtime:         launcherchan.RuntimeStatus{Mounted: true, Separate: true, Writable: true, Executable: true, FreeBytes: &free},
			Record:          &launcherchan.RecordSummary{Present: true, Usable: true, Current: "0.99.0"},
			Accept:          &launcherchan.AcceptStatus{Version: "0.99.1", Valid: true, Used: false},
		})
		r := f.run(t)
		got := checkOf(t, r, "launcher.releases")
		if got.Status != Pass || !strings.Contains(got.Detail, "accept 0.99.1 (armed, unused)") {
			t.Errorf("armed accept: %+v", got)
		}

		writeStatus(t, f.in.Config.DataDir, launcherchan.Status{
			LauncherVersion: "0.99.0",
			Mode:            "managed",
			Signed:          true,
			SeedVersion:     "0.99.0",
			Sandbox:         launcherchan.SandboxStatus{Available: true, Active: true, ABI: 5},
			Runtime:         launcherchan.RuntimeStatus{Mounted: true, Separate: true, Writable: true, Executable: true, FreeBytes: &free},
			Record:          &launcherchan.RecordSummary{Present: true, Usable: true, Current: "0.99.1"},
			Accept:          &launcherchan.AcceptStatus{Version: "0.99.1", Valid: true, Used: true, OperationID: "op_9"},
		})
		r2 := f.run(t)
		got2 := checkOf(t, r2, "launcher.releases")
		if got2.Status != Fail || !strings.Contains(got2.Detail, "accept 0.99.1 (used by op_9)") {
			t.Errorf("used accept: %+v", got2)
		}
	})
}

func TestKeySources(t *testing.T) {
	f := newFixture(t, "")
	got := checkOf(t, f.run(t), "files.keys")
	source := "at-rest protection: file mode only"
	if onTmpfs(f.cfg.RootKEKFile) {
		source = "file on tmpfs"
	}
	if got.Status != Pass || strings.Count(got.Detail, source) != 2 || strings.Count(got.Detail, "uid ") != 2 {
		t.Fatalf("plain files: %+v", got)
	}
	f.cfg.KeyProtection = &keyprotect.Policy{WithKey: "tpm2"}
	f.cfg.RootKEKFile += ".cred"
	f.cfg.BackupKeyFile += ".cred"
	if err := os.Symlink(strings.TrimSuffix(f.cfg.RootKEKFile, ".cred"), f.cfg.RootKEKFile); err != nil {
		t.Fatal(err)
	}
	got = checkOf(t, f.run(t), "files.keys")
	if got.Status != Fail || !strings.Contains(got.Detail, "not a regular file") || !strings.Contains(got.Detail, "backup-key.cred") || !strings.Contains(got.Remedy, "escrow") {
		t.Fatalf("symlink and missing credential: %+v", got)
	}
}
