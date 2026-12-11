// SPDX-License-Identifier: AGPL-3.0-or-later

package doctor

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/varlatch/varlatch/go/lib/backup"
	"github.com/varlatch/varlatch/go/lib/backup/hosted"
)

// Doctor tells of every
// hosted delivery lost at the service, an older archive's while the newest is
// healthy, as `backup status` does; at a destination not selected now it is a
// warning, which fails nothing.
func TestDoctorWarnsOfAnOlderArchiveLostAtTheService(t *testing.T) {
	f := newFixture(t, "")
	if c := checkOf(t, f.run(t), "backups.status"); c.Status != Pass {
		t.Fatalf("setup: %+v", c)
	}
	lost := "0a0b0c0d-0e0f-4011-8213-141516171819"
	if err := hosted.SaveProgress(filepath.Join(f.cfg.DataDir, "backups"), &hosted.Progress{ArchiveID: lost, Endpoint: "https://backup.example.net",
		InstallationRef: "hbi_slot", CreatedAt: "2026-11-01T00:00:00.000Z", State: hosted.StateLostAtService, Priority: hosted.Routine}); err != nil {
		t.Fatal(err)
	}
	c := checkOf(t, f.run(t), "backups.status")
	if c.Status != Pass || !strings.Contains(c.Detail, "warning: 1 archive has no hosted copy at a hosted destination not selected now") {
		t.Fatalf("an archive lost at an unselected destination: %+v", c)
	}
}

// At the selected additional hosted destination, a loss of its newest copy
// fails; a newer confirmed delivery makes it a warning. Decision (b): an
// unfinished unpair fails, with its command.
func TestDoctorFailsOnASelectedDestinationsNewestLoss(t *testing.T) {
	f := newFixture(t, "")
	file := filepath.Join(f.dir, "destinations.json")
	d, err := backup.ReadDestinations(file)
	if err != nil {
		t.Fatal(err)
	}
	h := backup.HostedDestination{Name: "hosted", Additional: true, Endpoint: "https://backup.example.net", InstallationID: "inst_test", InstallationRef: "hbi_slot",
		DeliveryCredentialFile: "hosted.json"}
	d.Set(h)
	if err := os.WriteFile(file, d.Marshal(), 0o600); err != nil {
		t.Fatal(err)
	}
	backups := filepath.Join(f.cfg.DataDir, "backups")
	lost := "0a0b0c0d-0e0f-4011-8213-141516171819"
	save := func(p *hosted.Progress) {
		t.Helper()
		p.Endpoint, p.InstallationRef, p.Priority = h.Origin(), h.InstallationRef, hosted.Routine
		if err := hosted.SaveProgress(backups, p); err != nil {
			t.Fatal(err)
		}
	}
	save(&hosted.Progress{ArchiveID: lost, CreatedAt: "2026-11-01T00:00:00.000Z", State: hosted.StateLostAtService})
	c := checkOf(t, f.run(t), "backups.status")
	if c.Status != Fail || !strings.Contains(c.Detail, "Archive "+lost+" has no hosted copy at hosted") {
		t.Fatalf("the selected destination's newest copy lost: %+v", c)
	}
	save(&hosted.Progress{ArchiveID: "0a0b0c0d-0e0f-4011-8213-14151617181a", CreatedAt: "2026-11-02T00:00:00.000Z", State: hosted.StateDelivered,
		Confirmed: &hosted.Confirmed{VersionID: "v1", RetainUntil: "2027-02-01T00:00:00.000Z", DeliveredAt: "2026-11-02T00:00:00.000Z", ConfirmedAt: "2026-11-02T00:00:00.000Z"}})
	c = checkOf(t, f.run(t), "backups.status")
	if c.Status != Pass || !strings.Contains(c.Detail, "warning: Archive "+lost+" has no hosted copy at hosted") {
		t.Fatalf("with a newer confirmed delivery: %+v", c)
	}
	raw, _ := json.Marshal(backup.DetachRecord{Name: "hosted", Endpoint: h.Origin(), InstallationRef: h.InstallationRef,
		DeliveryCredentialFile: filepath.Join(f.dir, "hosted.json"), DestinationsFile: file, Config: f.conf})
	if err := os.WriteFile(filepath.Join(f.dir, backup.DetachFile), raw, 0o600); err != nil {
		t.Fatal(err)
	}
	c = checkOf(t, f.run(t), "backups.status")
	if c.Status != Fail || !strings.Contains(c.Detail, "unpair of the hosted destination hosted is unfinished") || !strings.Contains(c.Detail, "unpair --name hosted") {
		t.Fatalf("an unfinished unpair: %+v", c)
	}
}
