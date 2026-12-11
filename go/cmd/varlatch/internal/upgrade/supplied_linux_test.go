// SPDX-License-Identifier: Apache-2.0

//go:build linux

package upgrade

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/varlatch/varlatch/go/lib/backup"
	"github.com/varlatch/varlatch/go/lib/backup/hosted"
)

const suppliedArchive = "0c0c0c0c-1111-4222-8333-444444444444"

// suppliedHost is a data directory with a backup directory and a passing
// verification record of the request "upr_aaa…" under the identity key.
func suppliedHost(t *testing.T, at time.Time) (dataDir, record string, s *Supplied, sum string) {
	t.Helper()
	dataDir = t.TempDir()
	if err := os.Mkdir(filepath.Join(dataDir, "backups"), 0o700); err != nil {
		t.Fatal(err)
	}
	return suppliedHostAt(t, dataDir, at)
}

// suppliedKey is the identity key of the test's hosted destination.
func suppliedKey() string { return backup.IdentityKey("https://backup.example", "hbi_x") }

// suppliedHostAt writes the record into dataDir's backup directory.
func suppliedHostAt(t *testing.T, dataDir string, at time.Time) (string, string, *Supplied, string) {
	t.Helper()
	var record string
	var s *Supplied
	sum := strings.Repeat("c", 64)
	p := hosted.Progress{ArchiveID: suppliedArchive, Endpoint: "https://backup.example", InstallationRef: "hbi_x", CreatedAt: "2026-12-01T00:00:00.000Z",
		Size: 10, SHA256: sum, State: hosted.StateDelivered, Priority: hosted.Operator,
		Confirmed: &hosted.Confirmed{VersionID: "v1", RetainUntil: "2027-01-01T00:00:00.000Z", DeliveredAt: "2026-12-01T00:00:01.000Z", ConfirmedAt: "2026-12-01T00:00:02.000Z"},
		Remote: &hosted.RemoteCheck{VersionID: "v1", SHA256: sum, Integrity: true, Compatibility: true, KeyMatch: true, TargetRelease: "0.53.0",
			CheckedAt: at.UTC().Format("2006-01-02T15:04:05.000Z"), Source: hosted.SourceSupplied, RequestID: "upr_" + strings.Repeat("a", 26)}}
	raw, _ := json.Marshal(p)
	s = &Supplied{RequestID: "upr_" + strings.Repeat("a", 26), IdentityKey: p.Identity()}
	record = filepath.Join(dataDir, "backups", suppliedArchive+".hosted-"+s.IdentityKey+".json")
	if err := os.WriteFile(record, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	return dataDir, record, s, sum
}

// Root's re-check reads the record from a name it derives, safely:
// a symbolic link, a hard link (two links), a FIFO with no writer
// (refused within a second), a directory, a file over 16 KiB, and the
// backup directory replaced with a link are each refused; the record as
// varlatchd writes it passes.
func TestRootReadsTheVerificationRecordSafely(t *testing.T) {
	start := time.Now().Add(-time.Minute)
	at := time.Now()
	check := func(dataDir string, s *Supplied, sum string) error {
		return s.Check(dataDir, suppliedArchive, sum, start, time.Now().Add(time.Second))
	}
	dataDir, _, s, sum := suppliedHost(t, at)
	if err := check(dataDir, s, sum); err != nil {
		t.Fatalf("the record as written: %v", err)
	}
	for _, c := range []struct {
		name string
		make func(t *testing.T, dataDir, record string)
	}{
		{"a symbolic link", func(t *testing.T, _, record string) {
			moved := record + ".real"
			must(t, os.Rename(record, moved))
			must(t, os.Symlink(moved, record))
		}},
		{"a hard link", func(t *testing.T, _, record string) { must(t, os.Link(record, record+".second")) }},
		{"a FIFO with no writer", func(t *testing.T, _, record string) {
			must(t, os.Remove(record))
			must(t, syscall.Mkfifo(record, 0o600))
		}},
		{"a directory", func(t *testing.T, _, record string) {
			must(t, os.Remove(record))
			must(t, os.Mkdir(record, 0o700))
		}},
		{"over 16 KiB", func(t *testing.T, _, record string) {
			raw, _ := os.ReadFile(record)
			big := append(raw[:len(raw)-1:len(raw)-1], []byte(`,"warning":"`+strings.Repeat("x", hosted.MaxProgressBytes)+`"}`)...)
			must(t, os.WriteFile(record, big, 0o600))
		}},
		{"the backup directory a link", func(t *testing.T, dataDir, _ string) {
			moved := filepath.Join(t.TempDir(), "elsewhere")
			must(t, os.Rename(filepath.Join(dataDir, "backups"), moved))
			must(t, os.Symlink(moved, filepath.Join(dataDir, "backups")))
		}},
		{"the data directory under a link", func(t *testing.T, dataDir, _ string) {}},
		{"missing", func(t *testing.T, _, record string) { must(t, os.Remove(record)) }},
	} {
		t.Run(c.name, func(t *testing.T) {
			dataDir, record, s, sum := suppliedHost(t, at)
			c.make(t, dataDir, record)
			if c.name == "the data directory under a link" {
				link := filepath.Join(t.TempDir(), "data")
				must(t, os.Symlink(dataDir, link))
				dataDir = link
			}
			began := time.Now()
			err := check(dataDir, s, sum)
			if !errors.Is(err, hosted.ErrNotVerified) {
				t.Fatalf("accepted: %v", err)
			}
			if time.Since(began) > time.Second {
				t.Fatalf("took %s", time.Since(began))
			}
		})
	}
}

// The helper's view of the layout: hosted-only when backup_destination
// names a hosted entry, with that entry's identity key; not with an S3
// destination named, nor without a destinations file.
func TestHostedOnlyIsReadFromRootsConfiguration(t *testing.T) {
	dir := t.TempDir()
	dests := filepath.Join(dir, "destinations.json")
	must(t, os.WriteFile(dests, []byte(`{
  "offsite": {"endpoint": "https://s3.example", "region": "us-east-1", "bucket": "b", "writeCredentialsFile": "write.json"},
  "hosted": {"kind": "hosted", "endpoint": "https://backup.example", "installationId": "inst_test", "installationRef": "hbi_test", "deliveryCredentialFile": "hosted-hosted.delivery.json"}
}`), 0o600))
	conf := filepath.Join(dir, "varlatchd.conf")
	for _, c := range []struct {
		conf   string
		hosted bool
	}{
		{"backup_destinations_file = " + dests + "\nbackup_destination = hosted\n", true},
		{"# comment\nbackup_destinations_file = " + dests + "\n", false}, // offsite, the default
		{"listen = 127.0.0.1:8686\n", false},
	} {
		must(t, os.WriteFile(conf, []byte(c.conf), 0o644))
		key, ok, err := HostedOnly(conf)
		if err != nil || ok != c.hosted {
			t.Fatalf("%q: %v %v", c.conf, ok, err)
		}
		if ok && key != backup.IdentityKey("https://backup.example", "hbi_test") {
			t.Fatalf("the identity key: %s", key)
		}
	}
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

// The record's read itself is bounded, whatever reads its bytes after:
// 16 KiB passes, one byte more is refused.
func TestReadRecordIsBounded(t *testing.T) {
	dataDir, record, _, _ := suppliedHost(t, time.Now())
	for size, ok := range map[int]bool{16 << 10: true, 16<<10 + 1: false} {
		must(t, os.WriteFile(record, []byte(strings.Repeat(" ", size)), 0o600))
		raw, err := readRecord(dataDir, filepath.Base(record))
		if (err == nil) != ok || ok && len(raw) != size {
			t.Fatalf("%d bytes: %d %v", size, len(raw), err)
		}
	}
}
