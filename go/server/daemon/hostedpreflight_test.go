// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build linux

package daemon

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/netip"
	"path/filepath"
	"testing"
	"time"

	"github.com/varlatch/varlatch/go/lib/backup"
	"github.com/varlatch/varlatch/go/lib/backup/hosted"
	"github.com/varlatch/varlatch/go/lib/release"
	"github.com/varlatch/varlatch/go/server/backups"
	"github.com/varlatch/varlatch/go/server/config"
	"github.com/varlatch/varlatch/go/server/upgradecheck"
)

// The web upgrade's pre-flight reads the destination selected now (a pair's
// live reload), not the start-up configuration's, and counts a delivery only
// to that destination.
func TestUpgradePreflightFollowsALiveSelection(t *testing.T) {
	m := newMiniService(t)
	dir := t.TempDir()
	in := newInstall(t, bekConf(t, dir))
	cfg, err := config.Load(in.conf)
	if err != nil {
		t.Fatal(err)
	}
	env, status := openOffline(cfg, "test", io.Discard)
	if env == nil {
		t.Fatalf("open: %d", status)
	}
	defer env.store.Close()
	pool := m.ctl.Client().Transport.(*http.Transport).TLSClientConfig.RootCAs
	pool.AddCert(m.st.Certificate())
	destDir := filepath.Join(in.dir, "dest")
	tune := env.tune
	env.tune = func(o *backups.Options) {
		if tune != nil {
			tune(o)
		}
		o.ConfigDir = destDir
		o.Hosted = backups.HostedOptions{Control: hosted.Options{RootCAs: pool}, Storage: hosted.StorageOptions{RootCAs: pool},
			CheckAddress: func(string, int, netip.Addr) error { return nil }}
	}
	env.backups = newBackups(env)
	ctx := context.Background()
	run := func() backups.Result {
		t.Helper()
		var out, errb bytes.Buffer
		var res backups.Result
		if code := runHost(ctx, env, []string{"backup", "run", "--json"}, &out, &errb); code != ExitOK || json.Unmarshal(out.Bytes(), &res) != nil {
			t.Fatalf("backup run: %d %s %q", code, out.String(), errb.String())
		}
		return res
	}
	judge := func() (upgradecheck.Host, upgradecheck.Line) {
		t.Helper()
		h := upgradeHost(env, filepath.Dir(in.conf))(ctx)
		rc := &release.ReleaseCheck{}
		rc.LastSuccess = &struct {
			CheckedAt  string         `json:"checkedAt"`
			Repo       string         `json:"repo"`
			Latest     release.Latest `json:"latest"`
			ReleaseSet bool           `json:"releaseSet"`
		}{Latest: release.Latest{Version: "99.0.0"}}
		for _, l := range upgradecheck.Judge(upgradecheck.Input{Now: time.Now(), Running: "0.1.0", Check: rc, Host: h}).Lines {
			if l.ID == upgradecheck.LineBackup {
				return h, l
			}
		}
		t.Fatal("no backup line")
		return h, upgradecheck.Line{}
	}

	// Started with no destination: an archive is made and kept here, and
	// the pre-flight says no destination is configured.
	first := run()
	if first.Delivery != nil {
		t.Fatalf("delivered with no destination: %+v", first.Delivery)
	}
	if h, l := judge(); h.Backups.Destination != "" || l.Status != upgradecheck.Fail {
		t.Fatalf("no destination: %+v %+v", h.Backups, l)
	}

	// A hosted destination paired and selected by a live reload.
	firstRec, err := backup.ReadStatusRecord(in.data, first.ArchiveID)
	if err != nil || firstRec.InstallationID == "" {
		t.Fatalf("%+v %v", firstRec, err)
	}
	file := m.hostedOnly(t, in, firstRec.InstallationID)
	if _, err := env.backups.Activate(ctx, &backups.ReloadInput{File: file, Name: "hosted", Keys: []string{"backup_destinations_file", "backup_destination"}}); err != nil {
		t.Fatal(err)
	}
	delivered := run()
	if delivered.Delivery == nil || delivered.Delivery.Destination != "hosted" {
		t.Fatalf("not delivered to the paired destination: %+v (%s)", delivered.Delivery, delivered.UploadError)
	}
	// The start-up configuration still names its default ("offsite"),
	// which has no entry: the pre-flight must not show that one.
	if env.cfg.BackupDestination == "hosted" {
		t.Fatalf("the start-up configuration changed: %q", env.cfg.BackupDestination)
	}
	h, l := judge()
	if h.Backups.Destination != "hosted" || !h.Backups.HostedOnly || h.Backups.Delivered.IsZero() || l.Status != upgradecheck.Pass {
		t.Fatalf("after a live pairing: %+v %+v", h.Backups, l)
	}

	// A delivery recorded to another destination name is not one to the
	// selected destination.
	rec, err := backup.ReadStatusRecord(in.data, delivered.ArchiveID)
	if err != nil {
		t.Fatal(err)
	}
	rec.Delivery.Destination = "elsewhere"
	if err := backup.SaveStatus(in.data, rec); err != nil {
		t.Fatal(err)
	}
	if h, l := judge(); h.Backups.Destination != "hosted" || !h.Backups.Delivered.IsZero() || l.Status != upgradecheck.Fail {
		t.Fatalf("a delivery elsewhere: %+v %+v", h.Backups, l)
	}
}
