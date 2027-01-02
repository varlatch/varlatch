// SPDX-License-Identifier: Apache-2.0

//go:build unix

package hosted

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/varlatch/varlatch/go/lib/backup"
	"github.com/varlatch/varlatch/go/lib/backup/internal/owner"
)

// asRoot makes the trusted reads take this process for root's, as doctor
// run with sudo reads the service account's records.
func asRoot(t *testing.T) {
	t.Helper()
	if os.Geteuid() == 0 {
		t.Skip("runs as a user other than root")
	}
	prev := owner.EffectiveUID
	owner.EffectiveUID = func() int { return 0 }
	t.Cleanup(func() { owner.EffectiveUID = prev })
}

// Status and doctor, as root, read the progress records the varlatchd service account owns (the backups directory's owner);
// a record of another user (a backups directory writable by others names no
// owner) is still not trusted.
func TestStatusReadsTheServiceAccountsRecordsAsRoot(t *testing.T) {
	data := t.TempDir()
	backups := filepath.Join(data, "backups")
	if err := os.Mkdir(backups, 0o700); err != nil {
		t.Fatal(err)
	}
	h := backup.HostedDestination{Name: "hosted", Endpoint: "https://h.example", InstallationID: "inst_x", InstallationRef: "hbi_x", DeliveryCredentialFile: "c.json"}
	f, _ := backup.ParseDestinations([]byte("{}"))
	f.Set(h)
	file := filepath.Join(data, "destinations.json")
	os.WriteFile(file, f.Marshal(), 0o600)
	delivered := "11111111-1111-4111-8111-111111111111"
	lost := "22222222-1111-4111-8111-111111111111"
	for _, p := range []*Progress{
		{ArchiveID: delivered, Endpoint: h.Origin(), InstallationRef: h.InstallationRef, CreatedAt: "2026-12-01T02:00:00.000Z", State: StateDelivered, Priority: Routine,
			Confirmed: &Confirmed{VersionID: "v1", ConfirmedAt: "2026-12-01T02:01:00.000Z"}},
		{ArchiveID: lost, Endpoint: h.Origin(), InstallationRef: h.InstallationRef, CreatedAt: "2026-12-01T01:00:00.000Z", State: StateLostAtService, Priority: Routine},
	} {
		if err := SaveProgress(backups, p); err != nil {
			t.Fatal(err)
		}
	}
	asRoot(t)
	read := func() (shown bool, warned bool) {
		r := backup.StatusRecord{ArchiveID: delivered}
		NamedStatusAdjust(data, file, "hosted")(&r)
		w := LostWarnings(data, file)
		return r.Delivery != nil, slices.ContainsFunc(w, func(s string) bool {
			return strings.Contains(s, lost) && strings.Contains(s, "no hosted copy at hosted")
		})
	}
	if shown, warned := read(); !shown || !warned {
		t.Fatalf("as root, the service account's records: delivery shown %v, lost warned %v", shown, warned)
	}
	// Not the service account's once others may write the directory: no
	// owner is taken from it.
	os.Chmod(backups, 0o770)
	if shown, warned := read(); shown || warned {
		t.Fatalf("records trusted through a group-writable directory: delivery shown %v, lost warned %v", shown, warned)
	}
	// They are said to be unreadable instead.
	if w := LostWarnings(data, file); !slices.ContainsFunc(w, func(s string) bool { return strings.Contains(s, "2 hosted progress records cannot be read") }) {
		t.Fatalf("records not trusted are not warned of: %q", w)
	}
	os.Chmod(backups, 0o700)
	// A record writable by others is never trusted.
	os.Chmod(ProgressPath(backups, delivered, h.IdentityKey()), 0o622)
	if shown, _ := read(); shown {
		t.Fatal("a record writable by others was trusted")
	}
}

// Each hosted destination's delivery is derived from its own records. An
// additional entry that cannot be read never keeps the named one's cached
// delivery showing when its record is lost at the service, and a lost record
// with no destinations file to read clears the cached delivery whatever it
// names.
func TestEachDestinationsDeliveryIsDerivedAlone(t *testing.T) {
	data := t.TempDir()
	backups := filepath.Join(data, "backups")
	os.Mkdir(backups, 0o700)
	h := backup.HostedDestination{Name: "hosted", Endpoint: "https://h.example", InstallationID: "inst_x", InstallationRef: "hbi_x", DeliveryCredentialFile: "c.json"}
	f, _ := backup.ParseDestinations([]byte(`{"broken":{"kind":"hosted","additional":true},"bucket1":{"endpoint":"http://127.0.0.1:1","region":"r","bucket":"b","writeCredentialsFile":"k.json"}}`))
	f.Set(h)
	file := filepath.Join(data, "destinations.json")
	os.WriteFile(file, f.Marshal(), 0o600)
	if g, err := backup.ReadDestinations(file); err != nil || !g.IsHosted("broken") {
		t.Fatalf("setup: %v", err)
	} else if _, err := g.Hosted("broken"); err == nil {
		t.Fatal("setup: the additional entry reads")
	}
	id := "33333333-1111-4111-8111-111111111111"
	SaveProgress(backups, &Progress{ArchiveID: id, Endpoint: h.Origin(), InstallationRef: h.InstallationRef, CreatedAt: "2026-12-01T01:00:00.000Z", State: StateLostAtService, Priority: Routine})
	cached := func() *backup.StatusRecord {
		return &backup.StatusRecord{ArchiveID: id, Delivery: &backup.Delivery{Destination: "hosted", UploadedAt: "2026-12-01T01:00:00.000Z"}}
	}
	r := cached()
	NamedStatusAdjust(data, file, "hosted")(r)
	if r.Delivery != nil {
		t.Fatalf("a delivery lost at the service shows: %+v", r.Delivery)
	}
	// A delivery to the broken entry shows none; a bucket's stays.
	r = cached()
	r.Delivery.Destination = "broken"
	NamedStatusAdjust(data, file, "hosted")(r)
	if r.Delivery != nil {
		t.Fatalf("a delivery to an entry that cannot be read shows: %+v", r.Delivery)
	}
	// A bucket's delivery stays as the status record has it, the archive lost
	// at the hosted destination notwithstanding.
	r = cached()
	r.Delivery.Destination = "bucket1"
	NamedStatusAdjust(data, file, "hosted")(r)
	if r.Delivery == nil || r.Delivery.Destination != "bucket1" {
		t.Fatalf("a bucket's delivery went: %+v", r.Delivery)
	}
	// No destinations file to read.
	os.WriteFile(file, []byte("{"), 0o600)
	r = cached()
	NamedStatusAdjust(data, file, "hosted")(r)
	if r.Delivery != nil {
		t.Fatalf("without a destinations file, a lost delivery shows: %+v", r.Delivery)
	}
	if w := LostWarnings(data, file); len(w) != 1 || !strings.Contains(w[0], id) {
		t.Fatalf("without a destinations file, the lost delivery is not warned of: %v", w)
	}
}
