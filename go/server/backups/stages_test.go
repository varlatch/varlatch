// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build verifystages

package backups

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/varlatch/varlatch/go/lib/storage"
)

// A restore's writes in the unpacked copy stay within the check's budget,
// however they grow: here a real insert loop inside the write job. The
// file's growth is capped (SQLITE_FULL), and once the data directory's free
// space falls (as unlinked temporary files would make it) SQLite is
// interrupted in the middle. A check stopped once the copy is downloaded
// (while what a restore reads is checked, or while its writes are made)
// publishes nothing. Each time nothing is recorded (the previous record
// stays byte for byte), the scratch is gone, and the backup lock is free:
// the next backup runs.
func TestVerifyRemoteLateFailuresAreNotRecorded(t *testing.T) {
	var free atomic.Int64
	free.Store(spaceMargin + 8<<20) // a budget of 8 MiB
	f, s, _, up, readKey := remoteFixture(t, func(o *Options) {
		o.FreeSpace = func(string) (int64, error) { return free.Load(), nil }
	})
	free.Store(1 << 40)
	if res, err := s.VerifyRemoteWith(context.Background(), up.ArchiveID, readKey); err != nil || !res.Recorded || !res.Passed() {
		t.Fatalf("the first check: %+v %v", res, err)
	}
	path := filepath.Join(f.dir, Dir, up.ArchiveID+".json")
	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { SetVerifyStageHook(nil); SetReconcileHook(nil) })
	unchanged := func(what string) {
		t.Helper()
		if after, _ := os.ReadFile(path); string(after) != string(before) {
			t.Errorf("%s changed the record:\n%s\n%s", what, before, after)
		}
		if _, err := os.Stat(filepath.Join(f.dir, Dir, ".remote-"+up.ArchiveID)); !errors.Is(err, fs.ErrNotExist) {
			t.Errorf("%s left its scratch: %v", what, err)
		}
		f.add(time.Minute)
		if _, err := s.Run(context.Background()); err != nil {
			t.Errorf("the backup after %s: %v", what, err)
		}
		f.add(time.Minute)
	}
	// grow inserts into the copy, in the write job, until SQLite refuses.
	grow := func(blob int, pause time.Duration, started func()) func(context.Context, *storage.Tx) error {
		return func(ctx context.Context, tx *storage.Tx) error {
			if _, err := tx.ExecContext(ctx, "CREATE TABLE pad (b BLOB)"); err != nil {
				return err
			}
			deadline := time.Now().Add(20 * time.Second)
			for i := 0; time.Now().Before(deadline); i++ {
				if _, err := tx.ExecContext(ctx, "INSERT INTO pad VALUES (zeroblob(?))", blob); err != nil {
					return err
				}
				if i == 0 && started != nil {
					started()
				}
				time.Sleep(pause)
			}
			return errors.New("the writes were never stopped")
		}
	}

	// The file's growth is capped: 1 MiB rows into an 8 MiB budget.
	free.Store(spaceMargin + 8<<20)
	SetReconcileHook(grow(1<<20, 0, nil))
	res, err := s.VerifyRemoteWith(context.Background(), up.ArchiveID, readKey)
	if !localFailure(err) || res.Recorded {
		t.Fatalf("writes past the cap: %+v %v", res, err)
	}
	unchanged("writes past the cap")

	// The free space falls while small rows go in: interrupted.
	free.Store(1 << 40)
	SetReconcileHook(grow(1024, 5*time.Millisecond, func() { free.Store(spaceMargin / 4) }))
	start := time.Now()
	res, err = s.VerifyRemoteWith(context.Background(), up.ArchiveID, readKey)
	var local *LocalError
	if !errors.As(err, &local) || !strings.Contains(err.Error(), "kept free") || res.Recorded || time.Since(start) > 15*time.Second {
		t.Fatalf("writes as the free space falls: %+v %v after %s", res, err, time.Since(start))
	}
	free.Store(1 << 40)
	unchanged("writes as the free space falls")
	SetReconcileHook(nil)

	// Stopped while what a restore reads is checked, and while its writes
	// are made.
	for _, stage := range []string{"check", "reconcile"} {
		ctx, cancel := context.WithCancel(context.Background())
		SetVerifyStageHook(func(_ context.Context, at string) {
			if at == stage {
				cancel()
			}
		})
		res, err := s.VerifyRemoteWith(ctx, up.ArchiveID, readKey)
		cancel()
		if !errors.Is(err, context.Canceled) || res.Recorded {
			t.Fatalf("stopped at %s: %+v %v", stage, res, err)
		}
		SetVerifyStageHook(nil)
		unchanged("a check stopped at " + stage)
	}
}
