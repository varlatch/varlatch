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

	"github.com/varlatch/varlatch/go/lib/backup/hosted"
)

func finishes(t *testing.T, what string, f func()) {
	t.Helper()
	done := make(chan struct{})
	go func() { f(); close(done) }()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatalf("%s blocked", what)
	}
}

// A progress record replaced by a link holds its archive beyond backup_keep
// (never skipped as if there were none), and a pipe under a record's or a
// destination state's name blocks nothing under the run lock.
func TestLinkedOrPipedHostedStateFailsClosed(t *testing.T) {
	h := newHostedFixture(t, false)
	h.cfg.BackupKeep = 1
	h.cloud.refuseAll = hosted.Internal
	s := h.service(nil)
	older, _ := s.Run(context.Background())
	h.advance(time.Minute)
	newer, _ := s.Run(context.Background())
	backups := filepath.Join(h.dir, Dir)
	key := h.entry.IdentityKey()
	// The older archive's record becomes a link to the newer's.
	path := hosted.ProgressPath(backups, older.ArchiveID, key)
	os.Remove(path)
	if err := os.Symlink(hosted.ProgressPath(backups, newer.ArchiveID, key), path); err != nil {
		t.Fatal(err)
	}
	h.advance(time.Minute)
	finishes(t, "a run", func() { s.Run(context.Background()) })
	if !present(s.archivePath(older.ArchiveID)) {
		t.Fatal("an archive whose record is a link was removed")
	}
	// A pipe as the destination's state and as a record.
	os.Remove(s.statePath(key))
	if err := syscall.Mkfifo(s.statePath(key), 0o600); err != nil {
		t.Fatal(err)
	}
	newerPath := hosted.ProgressPath(backups, newer.ArchiveID, key)
	os.Remove(newerPath)
	if err := syscall.Mkfifo(newerPath, 0o600); err != nil {
		t.Fatal(err)
	}
	h.advance(2 * time.Hour)
	finishes(t, "the follow-up", func() { s.followUp(context.Background()) })
	finishes(t, "status", func() { s.Status() })
	finishes(t, "a run", func() { s.Run(context.Background()) })
	for _, id := range []string{older.ArchiveID, newer.ArchiveID} {
		if !present(s.archivePath(id)) {
			t.Errorf("%s was removed", id)
		}
	}
}
