// SPDX-License-Identifier: AGPL-3.0-or-later

package doctor

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/varlatch/varlatch/go/lib/backup"
	"github.com/varlatch/varlatch/go/lib/diskprobe"
	"github.com/varlatch/varlatch/go/lib/keyenv"
	"github.com/varlatch/varlatch/go/server/config"
)

func findCheck(t *testing.T, r Report, id string) Check {
	t.Helper()
	for _, c := range r.Checks {
		if c.ID == id {
			return c
		}
	}
	t.Fatalf("check %q not found in report", id)
	return Check{}
}

func TestDoctorKEKRotationChecksAndArchivesByVersion(t *testing.T) {
	dir := t.TempDir()
	dataDir := filepath.Join(dir, "data")
	_ = os.MkdirAll(dataDir, 0o700)
	kekFile := filepath.Join(dir, "root-kek")
	bekFile := filepath.Join(dir, "backup-key")
	_ = os.WriteFile(kekFile, []byte("x"), 0o600)
	_ = os.WriteFile(bekFile, []byte("y"), 0o600)

	now := time.Date(2026, 12, 5, 12, 0, 0, 0, time.UTC)
	cfg := &config.Config{
		Listen:                 "127.0.0.1:8686",
		DataDir:                dataDir,
		RootKEKFile:            kekFile,
		BackupKeyFile:          bekFile,
		BackupInterval:         24 * time.Hour,
		BackupDestinationsFile: filepath.Join(dir, "dests.json"),
		BackupDestination:      "offsite",
	}

	// Seed retained archives for v1 and v2.
	for _, tc := range []struct {
		id  string
		ver int
		at  time.Time
	}{
		{"00000000-0000-4000-8000-000000000001", 1, now.Add(-72 * time.Hour)},
		{"00000000-0000-4000-8000-000000000002", 1, now.Add(-48 * time.Hour)},
		{"00000000-0000-4000-8000-000000000003", 2, now.Add(-2 * time.Hour)},
	} {
		rec := backup.StatusRecord{
			ArchiveID:           tc.id,
			InstallationID:      "inst_1",
			CreatedAt:           tc.at.Format(time.RFC3339Nano),
			Release:             "0.53.0",
			RequiredKeyVersions: []int{tc.ver},
			Verification: &backup.Verification{
				Integrity: true, Compatibility: true, KeyMatch: true,
				TargetRelease: "0.53.0", CheckedAt: tc.at.Format(time.RFC3339Nano),
			},
			Delivery: &backup.Delivery{Destination: "offsite", UploadedAt: tc.at.Format(time.RFC3339Nano)},
		}
		if err := backup.SaveStatus(dataDir, rec); err != nil {
			t.Fatal(err)
		}
	}

	runWith := func(live *Live) Report {
		return Run(context.Background(), Inputs{
			Config:     cfg,
			ConfigPath: filepath.Join(dir, "varlatchd.conf"),
			Live:       live,
			Now:        func() time.Time { return now },
			Probe:      func(context.Context, string) (diskprobe.Result, error) { return diskprobe.Result{}, nil },
			Free:       func(string) (uint64, error) { return 10 << 30, nil },
			Clock:      func() (bool, bool) { return true, true },
		})
	}

	// 1. Clean idle v2 + newest retained archive per version listed (never claims v1 can be discarded).
	rep := runWith(&Live{
		Schema: true, KEK: true, Installation: true, InstallationID: "inst_1",
		Rotation: &RotationLive{ActiveVersion: 2, State: "idle"},
	})
	rot := findCheck(t, rep, "kek.rotation")
	if rot.Status != Pass {
		t.Fatalf("clean kek.rotation = %+v, want Pass", rot)
	}
	bkp := findCheck(t, rep, "backups.status")
	if !strings.Contains(bkp.Detail, "v1 00000000-0000-4000-8000-000000000002") || !strings.Contains(bkp.Detail, "v2 00000000-0000-4000-8000-000000000003") {
		t.Fatalf("backups.status should name newest archive per version: %q", bkp.Detail)
	}

	// 2. Pending without matching root-kek-next warns.
	rep = runWith(&Live{Rotation: &RotationLive{ActiveVersion: 1, State: "idle", InFlightVersion: 2, InFlightState: "pending", NextPresent: false}})
	rot = findCheck(t, rep, "kek.rotation")
	if rot.Status != Fail || !strings.Contains(rot.Detail, "missing") {
		t.Fatalf("pending missing next = %+v", rot)
	}

	// 3. Unfinished rotation after switch names rotate finish.
	rep = runWith(&Live{Rotation: &RotationLive{ActiveVersion: 2, State: "idle", ActiveFromNext: true}})
	rot = findCheck(t, rep, "kek.rotation")
	if rot.Status != Fail || !strings.Contains(rot.Remedy, "rotate finish") {
		t.Fatalf("unfinished rotation = %+v", rot)
	}

	// 4. Stray root-kek-next names rotate abort.
	rep = runWith(&Live{Rotation: &RotationLive{ActiveVersion: 2, State: "idle", StrayNext: true}})
	rot = findCheck(t, rep, "kek.rotation")
	if rot.Status != Fail || !strings.Contains(rot.Remedy, "rotate abort") {
		t.Fatalf("stray next = %+v", rot)
	}

	// 5. Relabelled orgs at start are reported as informational Pass without hard-coding a version.
	rep = runWith(&Live{Rotation: &RotationLive{
		ActiveVersion: 2, State: "idle",
		Relabelled: []RelabelledOrg{{OrganizationID: "org_r", FromVersion: 1, ToVersion: 2}},
	}})
	rot = findCheck(t, rep, "kek.rotation")
	if rot.Status != Pass || !strings.Contains(rot.Detail, "org_r") || strings.Contains(rot.Detail, "0.53.0") {
		t.Fatalf("relabelled orgs = %+v", rot)
	}

	// 6. Live == nil without root-kek-next -> Unknown; with root-kek-next -> Fail.
	rep = runWith(nil)
	rot = findCheck(t, rep, "kek.rotation")
	if rot.Status != Unknown {
		t.Fatalf("offline without root-kek-next = %+v, want Unknown", rot)
	}
	nextPath := filepath.Join(dir, "root-kek-next")
	_ = os.WriteFile(nextPath, []byte("stray"), 0o600)
	rep = runWith(nil)
	rot = findCheck(t, rep, "kek.rotation")
	if rot.Status != Fail || !strings.Contains(rot.Detail, "root-kek-next") {
		t.Fatalf("offline with root-kek-next = %+v, want Fail", rot)
	}
	_ = os.Remove(nextPath)

	// 6b. A leftover root-kek.new from an interrupted finish names rotate
	// finish, live and offline.
	newPath := kekFile + ".new"
	rep = runWith(&Live{Rotation: &RotationLive{ActiveVersion: 2, State: "idle", LeftoverNew: true, NewFile: newPath}})
	rot = findCheck(t, rep, "kek.rotation")
	if rot.Status != Fail || !strings.Contains(rot.Detail, newPath) || !strings.Contains(rot.Remedy, "rotate finish") {
		t.Fatalf("leftover root-kek.new = %+v, want Fail naming it and rotate finish", rot)
	}
	_ = os.WriteFile(newPath, []byte("partial"), 0o600)
	rep = runWith(nil)
	rot = findCheck(t, rep, "kek.rotation")
	if rot.Status != Fail || !strings.Contains(rot.Detail, newPath) || !strings.Contains(rot.Remedy, "rotate finish") {
		t.Fatalf("offline with root-kek.new = %+v, want Fail naming it and rotate finish", rot)
	}
	// In the image /keys is read-only and finish never removes it: the
	// remedy is `admin kek promote` in a one-off container, live and
	// offline.
	t.Setenv(keyenv.ImageMarker, "1")
	for _, live := range []*Live{nil, {Rotation: &RotationLive{ActiveVersion: 2, State: "idle", LeftoverNew: true, NewFile: newPath}}} {
		rot = findCheck(t, runWith(live), "kek.rotation")
		if rot.Status != Fail || !strings.Contains(rot.Remedy, "`varlatchd admin kek promote` in a one-off container") || strings.Contains(rot.Remedy, "Run `varlatchd admin kek rotate finish` to remove it") {
			t.Fatalf("image, live=%v, root-kek.new = %+v, want admin kek promote and no rotate finish", live != nil, rot)
		}
	}
	_ = os.Unsetenv(keyenv.ImageMarker)
	_ = os.Remove(newPath)

	// 7. Live != nil but Live.Rotation == nil -> Unknown (never false Pass), surfacing RotationError if set.
	rep = runWith(&Live{Schema: true, KEK: true, Installation: true, RotationError: "database locked"})
	rot = findCheck(t, rep, "kek.rotation")
	if rot.Status != Unknown || !strings.Contains(rot.Detail, "database locked") {
		t.Fatalf("live with RotationError = %+v, want Unknown with error", rot)
	}
	rep = runWith(&Live{Schema: true, KEK: true, Installation: true})
	rot = findCheck(t, rep, "kek.rotation")
	if rot.Status != Unknown {
		t.Fatalf("live with nil Rotation = %+v, want Unknown", rot)
	}
}
