// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build unix

package backups

import (
	"context"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

// A pipe under an archive's status record name blocks neither status nor
// retention under the run lock: status fails (the record cannot be read), and
// retention holds that archive (never removed on a guess) while it still
// applies backup_keep to the others.
func TestPipedStatusRecordFailsClosed(t *testing.T) {
	h := newHostedFixture(t, false)
	h.cfg.BackupKeep = 2
	s := h.service(nil)
	older, err := s.RunWith(context.Background(), RunOptions{Operator: true})
	if err != nil {
		t.Fatal(err)
	}
	h.advance(time.Minute)
	middle, err := s.RunWith(context.Background(), RunOptions{Operator: true})
	if err != nil {
		t.Fatal(err)
	}
	record := filepath.Join(h.dir, Dir, older.ArchiveID+".json")
	os.Remove(record)
	if err := syscall.Mkfifo(record, 0o600); err != nil {
		t.Fatal(err)
	}
	var statusErr error
	finishes(t, "status", func() { _, statusErr = s.Status() })
	if statusErr == nil {
		t.Fatal("status read past a pipe under a record's name")
	}
	h.advance(time.Minute)
	h.cfg.BackupKeep = 1
	finishes(t, "a run's retention", func() { s.Run(context.Background()) })
	if !present(s.archivePath(older.ArchiveID)) {
		t.Fatal("retention removed an archive whose status record cannot be read")
	}
	if present(s.archivePath(middle.ArchiveID)) {
		t.Fatal("retention did not apply backup_keep to the others")
	}
}
