// SPDX-License-Identifier: AGPL-3.0-or-later

package doctor

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/varlatch/varlatch/go/lib/backup"
	"github.com/varlatch/varlatch/go/lib/backup/hosted"
	"github.com/varlatch/varlatch/go/server/config"
)

// A hosted destination's checks ("doctor").

// credentialMarker is the Delivery Credential the fixture writes, made at
// run time: no output of doctor may hold it, nor its hex, base64 or
// SHA-256 forms.
func credentialMarker() string { return "vlbd_" + strings.Repeat("M", 20) + strings.Repeat("n", 23) }

type hostedDoctor struct {
	*fixture
	entry backup.HostedDestination
	conf  string
}

// newHostedDoctor makes the fixture's destination hosted: named (hosted
// only), or additional beside the bucket.
func newHostedDoctor(t *testing.T, additional bool) *hostedDoctor {
	t.Helper()
	f := newFixture(t, "")
	h := &hostedDoctor{fixture: f}
	h.entry = backup.HostedDestination{Name: "hosted", Additional: additional, Endpoint: "https://backup.example.net", InstallationID: "inst_test",
		InstallationRef: "hbi_doctor", DeliveryCredentialFile: "hosted-hosted.g1.0a0b0c0d.json",
		ArchiveStore: &backup.ArchiveStore{Endpoint: "https://s3.example.net", Region: "r1", Bucket: "archives"}}
	file := filepath.Join(f.dir, "destinations.json")
	raw, _ := os.ReadFile(file)
	d, _ := backup.ParseDestinations(raw)
	if !additional {
		d, _ = backup.ParseDestinations([]byte("{}"))
	}
	d.Set(h.entry)
	os.WriteFile(file, d.Marshal(), 0o600)
	h.writeCredential(t, h.entry.InstallationRef, 0o640)
	if !additional {
		conf, _ := os.ReadFile(f.conf)
		os.WriteFile(f.conf, []byte(strings.Replace(string(conf), "backup_destination = offsite", "backup_destination = hosted", 1)), 0o644)
		cfg, err := config.Load(f.conf)
		if err != nil {
			t.Fatal(err)
		}
		f.cfg, f.in.Config = cfg, cfg
	}
	h.conf = f.conf
	now := f.now
	f.in.Live.Hosted = []hosted.Summary{{Name: "hosted", Named: !additional, Endpoint: h.entry.Origin(), InstallationRef: "hbi_doctor", ArchiveStore: true,
		CredentialAcceptedAt: hosted.FormatTimestamp(now.Add(-2 * time.Hour)), LastConfirmedArchive: "0f0e0d0c-0b0a-4908-8706-050403020100",
		LastConfirmedAt: hosted.FormatTimestamp(now.Add(-2 * time.Hour)), States: map[string]int{hosted.StateDelivered: 1}}}
	f.in.Live.BackupDestinationsFile, f.in.Live.BackupDestination, f.in.Live.BackupSelectionKnown = f.in.Config.BackupDestinationsFile, f.in.Config.BackupDestination, true
	f.in.HostedMeta = func(context.Context, string) error { return nil }
	return h
}

func (h *hostedDoctor) writeCredential(t *testing.T, ref string, mode os.FileMode) {
	t.Helper()
	b, _ := json.Marshal(hosted.CredentialFile{DeliveryCredential: credentialMarker(), Endpoint: "https://backup.example.net", InstallationRef: ref, Generation: 3, Pairing: "p"})
	path := filepath.Join(h.dir, h.entry.DeliveryCredentialFile)
	os.Remove(path)
	if err := os.WriteFile(path, b, 0o600); err != nil {
		t.Fatal(err)
	}
	os.Chmod(path, mode)
}

// assertNoCredential fails when the report, as JSON and as text, holds the
// credential in any form.
func assertNoCredential(t *testing.T, r Report) {
	t.Helper()
	b, _ := json.Marshal(r)
	text := string(b)
	for _, c := range r.Checks {
		text += c.Detail + c.Remedy
	}
	m := credentialMarker()
	sum := sha256.Sum256([]byte(m))
	for _, form := range []string{m, m[5:], hex.EncodeToString([]byte(m)), base64.StdEncoding.EncodeToString([]byte(m)), hex.EncodeToString(sum[:]), "MMMMMMMMMM", "vlbd_"} {
		if strings.Contains(text, form) {
			t.Fatalf("the report holds the credential (%q)", form)
		}
	}
}

func TestHostedNamedChecks(t *testing.T) {
	h := newHostedDoctor(t, false)
	r := h.run(t)
	for _, c := range r.Checks {
		if c.ID == "files.bucket-key" || c.ID == "backups.bucket-key-read" {
			t.Fatalf("a bucket check for a hosted destination: %+v", c)
		}
	}
	for _, id := range []string{"hosted.credential", "hosted.selection", "hosted.service", "hosted.deliveries", "hosted.pending", "hosted.read"} {
		if c := checkOf(t, r, id); c.Status != Pass {
			t.Errorf("%s: %+v", id, c)
		}
	}
	if c := checkOf(t, r, "hosted.credential"); c.Class != Mandatory || !strings.Contains(c.Detail, "generation 3") || !strings.Contains(c.Detail, "mode 0640") {
		t.Fatalf("%+v", c)
	}
	if c := checkOf(t, r, "hosted.deliveries"); !strings.Contains(c.Detail, "credential last accepted") || !strings.Contains(c.Detail, "no remote check yet") {
		t.Fatalf("%+v", c)
	}
	if c := checkOf(t, r, "hosted.read"); !strings.Contains(c.Detail, "cannot read archives, by design") {
		t.Fatalf("%+v", c)
	}
	if r.Failed() {
		t.Fatalf("doctor failed: %+v", r.Checks)
	}
	assertNoCredential(t, r)
}

func TestHostedDeliveriesFail(t *testing.T) {
	for name, c := range map[string]struct {
		mod  func(*hosted.Summary, time.Time)
		want string
	}{
		"pair again": {func(s *hosted.Summary, _ time.Time) { s.PairAgain = "CREDENTIAL_REVOKED" }, "sudo varlatch admin backup pair --name hosted"},
		"no plan":    {func(s *hosted.Summary, _ time.Time) { s.NotEntitled = "2026-12-31T00:00:00Z" }, "portal"},
		"stale": {func(s *hosted.Summary, now time.Time) {
			s.LastConfirmedAt = hosted.FormatTimestamp(now.Add(-27 * time.Hour))
		}, "backup status"},
		"never, long": {func(s *hosted.Summary, now time.Time) {
			s.LastConfirmedAt = ""
			s.OldestCreatedAt = hosted.FormatTimestamp(now.Add(-30 * time.Hour))
		}, "backup status"},
	} {
		h := newHostedDoctor(t, false)
		c.mod(&h.in.Live.Hosted[0], h.now)
		r := h.run(t)
		got := checkOf(t, r, "hosted.deliveries")
		if got.Status != Fail || !strings.Contains(got.Remedy, c.want) || !r.Failed() {
			t.Errorf("%s: %+v", name, got)
		}
		assertNoCredential(t, r)
	}
	// Without a running varlatchd: unknown.
	h := newHostedDoctor(t, false)
	h.in.Live = nil
	if c := checkOf(t, h.run(t), "hosted.deliveries"); c.Status != Unknown {
		t.Fatalf("%+v", c)
	}
}

func TestHostedCredentialFile(t *testing.T) {
	h := newHostedDoctor(t, false)
	h.writeCredential(t, "hbi_another", 0o640)
	r := h.run(t)
	if c := checkOf(t, r, "hosted.credential"); c.Status != Fail || !strings.Contains(c.Detail, "another destination") || !strings.Contains(c.Remedy, "pair") {
		t.Fatalf("%+v", c)
	}
	assertNoCredential(t, r)
	h.writeCredential(t, "hbi_doctor", 0o644)
	r = h.run(t)
	if c := checkOf(t, r, "hosted.credential"); c.Status != Fail || !strings.Contains(c.Remedy, "chmod 0640") {
		t.Fatalf("%+v", c)
	}
	assertNoCredential(t, r)
	os.Remove(filepath.Join(h.dir, h.entry.DeliveryCredentialFile))
	if c := checkOf(t, h.run(t), "hosted.credential"); c.Status != Fail || !strings.Contains(c.Remedy, "pair") {
		t.Fatalf("%+v", c)
	}
	os.WriteFile(filepath.Join(h.dir, h.entry.DeliveryCredentialFile), []byte(`{"deliveryCredential":"`+credentialMarker()+`x"}`), 0o640)
	r = h.run(t)
	if c := checkOf(t, r, "hosted.credential"); c.Status != Fail {
		t.Fatalf("%+v", c)
	}
	assertNoCredential(t, r)
}

func TestHostedSelectionLeftovers(t *testing.T) {
	h := newHostedDoctor(t, false)
	os.WriteFile(filepath.Join(h.dir, backup.PairingFile), []byte("{}"), 0o600)
	os.WriteFile(filepath.Join(h.dir, "hosted-hosted.g2.0e0e0e0e.json"), []byte("{}"), 0o600)
	h.in.Live.BackupDestination = "offsite"
	// No archive store pinned.
	raw, _ := os.ReadFile(h.in.Config.BackupDestinationsFile)
	d, _ := backup.ParseDestinations(raw)
	e := h.entry
	e.ArchiveStore = nil
	d.Set(e)
	os.WriteFile(h.in.Config.BackupDestinationsFile, d.Marshal(), 0o600)
	c := checkOf(t, h.run(t), "hosted.selection")
	for _, want := range []string{"a pairing was interrupted", "hosted-hosted.g2.0e0e0e0e.json", "no archive store is pinned", "restart varlatchd"} {
		if c.Status != Fail || !strings.Contains(c.Detail, want) {
			t.Errorf("%q not in %+v", want, c)
		}
	}
}

func TestHostedService(t *testing.T) {
	h := newHostedDoctor(t, false)
	h.in.HostedMeta = func(context.Context, string) error { return &hosted.Failure{Kind: hosted.KindUnsupported} }
	if c := checkOf(t, h.run(t), "hosted.service"); c.Status != Fail || c.Class != Advisory || !strings.Contains(c.Remedy, "Upgrade") {
		t.Fatalf("%+v", c)
	}
	h.in.HostedMeta = func(context.Context, string) error { return errors.New("connection refused") }
	r := h.run(t)
	if c := checkOf(t, r, "hosted.service"); c.Status != Fail || c.Class != Advisory || !strings.Contains(c.Detail, "deliveries wait") || r.Failed() {
		t.Fatalf("%+v", c)
	}
}

func TestHostedPendingAndRollback(t *testing.T) {
	h := newHostedDoctor(t, false)
	s := &h.in.Live.Hosted[0]
	s.States[hosted.StateQueued], s.States[hosted.StateLostAtService] = 2, 1
	s.Held, s.HeldBytes = 2, 50000
	c := checkOf(t, h.run(t), "hosted.pending")
	for _, want := range []string{"2 archives await hosted delivery", "older release", "no hosted copy", "2 archives held"} {
		if c.Status != Fail || !strings.Contains(c.Detail, want) {
			t.Errorf("%q not in %+v", want, c)
		}
	}
}

func TestHostedAdditionalBesideTheBucket(t *testing.T) {
	h := newHostedDoctor(t, true)
	r := h.run(t)
	if c := checkOf(t, r, "files.bucket-key"); c.Status != Pass {
		t.Fatalf("%+v", c)
	}
	if c := checkOf(t, r, "hosted.credential"); c.Status != Pass || c.Class != Advisory {
		t.Fatalf("%+v", c)
	}
	if c := checkOf(t, r, "hosted.selection"); !strings.Contains(c.Detail, "a bucket and the hosted destination hosted") {
		t.Fatalf("%+v", c)
	}
	h.in.Live.Hosted[0].PairAgain = "INVALID_CREDENTIAL"
	r = h.run(t)
	if c := checkOf(t, r, "hosted.deliveries"); c.Status != Fail || c.Class != Advisory || r.Failed() {
		t.Fatalf("an additional destination's failure is advisory: %+v", c)
	}
}
