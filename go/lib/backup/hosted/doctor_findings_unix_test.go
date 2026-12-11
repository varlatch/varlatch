// SPDX-License-Identifier: Apache-2.0

//go:build unix

package hosted

import (
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/varlatch/varlatch/go/lib/backup"
)

// findingsFixture is a data directory beside a destinations file whose
// named entry is the bucket bucket1 and whose additional entry is the
// hosted destination sel; other is a hosted destination with no entry.
type findingsFixture struct {
	data, backups, file, state string
	sel                        backup.HostedDestination
	other                      backup.HostedDestination
}

func newFindingsFixture(t *testing.T) *findingsFixture {
	t.Helper()
	x := &findingsFixture{data: t.TempDir(), state: t.TempDir()}
	x.backups = filepath.Join(x.data, "backups")
	os.Mkdir(x.backups, 0o700)
	x.sel = backup.HostedDestination{Name: "sel", Additional: true, Endpoint: "https://h.example", InstallationID: "inst_x", InstallationRef: "hbi_x", DeliveryCredentialFile: "c.json"}
	x.other = backup.HostedDestination{Name: "gone", Endpoint: "https://o.example", InstallationID: "inst_x", InstallationRef: "hbi_o", DeliveryCredentialFile: "o.json"}
	f, err := backup.ParseDestinations([]byte(`{"bucket1":{"endpoint":"http://127.0.0.1:1","region":"r","bucket":"b","writeCredentialsFile":"k.json"}}`))
	if err != nil {
		t.Fatal(err)
	}
	f.Set(x.sel)
	x.file = filepath.Join(x.data, "destinations.json")
	os.WriteFile(x.file, f.Marshal(), 0o600)
	return x
}

func (x *findingsFixture) save(t *testing.T, h backup.HostedDestination, id, created, state string, here bool) {
	t.Helper()
	p := &Progress{ArchiveID: id, Endpoint: h.Origin(), InstallationRef: h.InstallationRef, CreatedAt: created, State: state, Priority: Routine}
	if state == StateDelivered {
		p.Confirmed = &Confirmed{VersionID: "v1", RetainUntil: "2027-03-01T00:00:00.000Z", DeliveredAt: created, ConfirmedAt: created}
	}
	if err := SaveProgress(x.backups, p); err != nil {
		t.Fatal(err)
	}
	if here {
		os.WriteFile(filepath.Join(x.backups, id+".vltbak"), []byte("archive"), 0o600)
	}
}

func (x *findingsFixture) findings() Findings {
	return DoctorFindings(x.data, x.file, "bucket1", x.state)
}

func has(lines []string, parts ...string) bool {
	return slices.ContainsFunc(lines, func(l string) bool {
		for _, p := range parts {
			if !strings.Contains(l, p) {
				return false
			}
		}
		return true
	})
}

const (
	lostOld   = "11111111-0000-4000-8000-000000000001"
	lostOlder = "11111111-0000-4000-8000-000000000002"
	lostOldst = "11111111-0000-4000-8000-000000000003"
	newer     = "11111111-0000-4000-8000-000000000009"
)

// The newest copy of a selected destination gone fails;
// older losses are one warning.
func TestDoctorFailsOnlyWhenASelectedDestinationsNewestCopyIsGone(t *testing.T) {
	x := newFindingsFixture(t)
	x.save(t, x.sel, lostOld, "2026-11-03T00:00:00.000Z", StateLostAtService, false)
	x.save(t, x.sel, lostOlder, "2026-11-02T00:00:00.000Z", StateLostAtService, false)
	x.save(t, x.sel, lostOldst, "2026-11-01T00:00:00.000Z", StateLostAtService, false)
	got := x.findings()
	if len(got.Problems) != 1 || !has(got.Problems, lostOld, "no hosted copy at sel") {
		t.Fatalf("the newest copy lost: problems %q", got.Problems)
	}
	if len(got.Warnings) != 1 || !has(got.Warnings, "2 older archives have no hosted copy at sel", lostOlder) {
		t.Fatalf("the older losses are not one warning: %q", got.Warnings)
	}
	// A newer archive of the destination, delivered: every loss is one
	// warning, none a problem.
	x.save(t, x.sel, newer, "2026-11-04T00:00:00.000Z", StateDelivered, false)
	got = x.findings()
	if len(got.Problems) != 0 || len(got.Warnings) != 1 || !has(got.Warnings, "3 archives have no hosted copy at sel", lostOld) {
		t.Fatalf("with a newer confirmed delivery: %+v", got)
	}
	// One still queued, on this host: a warning too.
	x.save(t, x.sel, newer, "2026-11-04T00:00:00.000Z", StateQueued, true)
	if got = x.findings(); len(got.Problems) != 0 || len(got.Warnings) != 1 {
		t.Fatalf("with a newer archive on this host: %+v", got)
	}
	// Evicted, and so neither delivered nor here: the loss fails again.
	os.Remove(filepath.Join(x.backups, newer+".vltbak"))
	x.save(t, x.sel, newer, "2026-11-04T00:00:00.000Z", StateEvicted, false)
	if got = x.findings(); len(got.Problems) != 1 || !has(got.Problems, lostOld) {
		t.Fatalf("with a newer archive that has no copy: %+v", got)
	}
}

// Losses at destinations not selected now (no entry, or an
// entry that is not selected) are one warning, never a problem; status
// still lists each.
func TestLossesAtUnselectedDestinationsOnlyWarn(t *testing.T) {
	x := newFindingsFixture(t)
	x.save(t, x.other, lostOld, "2026-11-03T00:00:00.000Z", StateLostAtService, false)
	x.save(t, x.other, lostOlder, "2026-11-02T00:00:00.000Z", StateLostAtService, false)
	got := x.findings()
	if len(got.Problems) != 0 || len(got.Warnings) != 1 || !has(got.Warnings, "2 archives have no hosted copy at hosted destinations not selected now") {
		t.Fatalf("%+v", got)
	}
	if w := LostWarnings(x.data, x.file); !has(w, lostOld) || !has(w, lostOlder) {
		t.Fatalf("status does not list each: %q", w)
	}
	// The selected one, unpaired (its detach record): not selected either.
	x.save(t, x.sel, lostOldst, "2026-11-01T00:00:00.000Z", StateLostAtService, false)
	if got = x.findings(); len(got.Problems) != 1 {
		t.Fatalf("setup: the selected destination's loss: %+v", got)
	}
	raw, _ := json.Marshal(backup.DetachRecord{Name: "sel", Endpoint: x.sel.Origin(), InstallationRef: x.sel.InstallationRef,
		DeliveryCredentialFile: "/x/c.json", DestinationsFile: x.file, Config: "/x/varlatchd.conf"})
	os.WriteFile(filepath.Join(x.state, backup.DetachFile), raw, 0o600)
	got = x.findings()
	if !has(got.Warnings, "3 archives have no hosted copy at hosted destinations not selected now") || len(got.Problems) != 1 ||
		!has(got.Problems, "unpair of the hosted destination sel is unfinished", "unpair --name sel") {
		t.Fatalf("detached: %+v", got)
	}
	// A selection that cannot be read: every destination counts.
	os.WriteFile(x.file, []byte("{"), 0o600)
	if got = x.findings(); !has(got.Problems, lostOld) {
		t.Fatalf("an unreadable selection played the loss down: %+v", got)
	}
}

// Records that cannot be read are warned of, in status and doctor.
func TestUnreadableRecordsAreWarnedOf(t *testing.T) {
	x := newFindingsFixture(t)
	bad := lostOld + ".hosted-" + x.sel.IdentityKey() + ".json"
	os.WriteFile(filepath.Join(x.backups, bad), []byte("{"), 0o600)
	if w := LostWarnings(x.data, x.file); !has(w, "1 hosted progress record cannot be read", bad) {
		t.Fatalf("status: %q", w)
	}
	if got := x.findings(); len(got.Problems) != 0 || !has(got.Warnings, "1 hosted progress record cannot be read") {
		t.Fatalf("doctor: %+v", got)
	}
	os.WriteFile(filepath.Join(x.backups, lostOlder+".hosted-"+x.sel.IdentityKey()+".json"), []byte("{"), 0o600)
	if w := LostWarnings(x.data, x.file); !has(w, "2 hosted progress records cannot be read") {
		t.Fatalf("status: %q", w)
	}
}

// An unfinished unpair is said, with the command that ends
// it; none, nothing.
func TestUnfinishedUnpairIsSaid(t *testing.T) {
	dir := t.TempDir()
	if w := UnfinishedUnpair(dir); w != "" {
		t.Fatalf("no record: %q", w)
	}
	raw, _ := json.Marshal(backup.DetachRecord{Name: "offsite", Endpoint: "https://h.example", InstallationRef: "hbi_x",
		DeliveryCredentialFile: "/x/c.json", DestinationsFile: "/x/d.json", Config: "/x/varlatchd.conf"})
	os.WriteFile(filepath.Join(dir, backup.DetachFile), raw, 0o600)
	if w := UnfinishedUnpair(dir); !strings.Contains(w, "unpair of the hosted destination offsite is unfinished") || !strings.Contains(w, "sudo varlatch admin backup unpair --name offsite") {
		t.Fatalf("%q", w)
	}
	os.WriteFile(filepath.Join(dir, backup.DetachFile), []byte("{"), 0o600)
	if w := UnfinishedUnpair(dir); !strings.Contains(w, "unknown") {
		t.Fatalf("an unreadable record: %q", w)
	}
}
