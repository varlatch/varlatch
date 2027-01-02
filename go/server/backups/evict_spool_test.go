// SPDX-License-Identifier: AGPL-3.0-or-later

package backups

import (
	"context"
	"errors"
	"path/filepath"
	"testing"
	"time"
)

func TestReclaimEvictsSpoolBeforeHeldArchives(t *testing.T) {
	ctx := context.Background()

	makeTwoHeldArchives := func(t *testing.T, h *hostedFixture, s *Service) (oldPath, newPath string) {
		t.Helper()
		// Keep deliveries queued by returning 503 from the fake cloud control endpoint.
		h.cloud.mu.Lock()
		h.cloud.proxyNext = 10
		h.cloud.mu.Unlock()
		h.cfg.BackupKeep = 2
		res1, _ := s.RunWith(ctx, RunOptions{})
		h.advance(time.Minute)
		res2, _ := s.RunWith(ctx, RunOptions{})
		if res1.Path == "" || res2.Path == "" || !present(res1.Path) || !present(res2.Path) {
			t.Fatalf("setup: expected both queued archives on disk (%q, %q)", res1.Path, res2.Path)
		}
		return res1.Path, res2.Path
	}

	t.Run("spool_frees_enough_stops_before_archives", func(t *testing.T) {
		h := newHostedFixture(t, false)
		h.free = 100 << 20
		var evictCalls int
		s := h.service(func(o *Options) {
			o.TotalSpace = func(string) (int64, error) { return 100 << 20, nil }
			o.EvictSpool = func() (int64, error) {
				evictCalls++
				h.free = 80 << 20 // now well above need and 10% of 100 MiB
				return 75 << 20, nil
			}
		})
		oldPath, newPath := makeTwoHeldArchives(t, h, s)

		// Trigger disk pressure: free (5 MiB) < need (20 MiB).
		h.free = 5 << 20
		s.reclaim(filepath.Join(h.dir, Dir), 20<<20)
		if evictCalls != 1 {
			t.Fatalf("EvictSpool calls = %d, want 1", evictCalls)
		}
		if !present(oldPath) || !present(newPath) {
			t.Fatalf("held archive evicted even though EvictSpool freed enough space (old=%v new=%v)", present(oldPath), present(newPath))
		}
	})

	t.Run("spool_evicted_strictly_before_held_archive", func(t *testing.T) {
		h := newHostedFixture(t, false)
		h.free = 100 << 20
		var oldPath, newPath string
		var evictCalls int
		var oldPresentDuringSpoolEvict bool
		s := h.service(func(o *Options) {
			o.TotalSpace = func(string) (int64, error) { return 100 << 20, nil }
			o.EvictSpool = func() (int64, error) {
				evictCalls++
				oldPresentDuringSpoolEvict = present(oldPath)
				h.free = 6 << 20 // still short of 20 MiB need
				return 1 << 20, nil
			}
		})
		oldPath, newPath = makeTwoHeldArchives(t, h, s)

		h.free = 5 << 20
		s.reclaim(filepath.Join(h.dir, Dir), 20<<20)
		if evictCalls != 1 {
			t.Fatalf("EvictSpool calls = %d, want 1", evictCalls)
		}
		if !oldPresentDuringSpoolEvict {
			t.Fatalf("held archive was already evicted BEFORE EvictSpool ran")
		}
		if present(oldPath) {
			t.Fatalf("older held archive should have been evicted after EvictSpool left disk still short")
		}
		if !present(newPath) {
			t.Fatalf("newest held archive must never be evicted")
		}
	})

	t.Run("nil_evict_spool_preserves_existing_behavior", func(t *testing.T) {
		h := newHostedFixture(t, false)
		h.free = 100 << 20
		s := h.service(func(o *Options) {
			o.TotalSpace = func(string) (int64, error) { return 100 << 20, nil }
			o.EvictSpool = nil
		})
		oldPath, newPath := makeTwoHeldArchives(t, h, s)

		h.free = 5 << 20
		s.reclaim(filepath.Join(h.dir, Dir), 20<<20)
		if present(oldPath) {
			t.Fatalf("nil EvictSpool: older held archive should still be evicted when short")
		}
		if !present(newPath) {
			t.Fatalf("nil EvictSpool: newest held archive must remain")
		}
	})

	t.Run("spool_reread_error_skips_archive_eviction", func(t *testing.T) {
		h := newHostedFixture(t, false)
		h.free = 100 << 20
		var evictCalls int
		failNextFreeSpace := false
		s := h.service(func(o *Options) {
			o.TotalSpace = func(string) (int64, error) { return 100 << 20, nil }
			o.FreeSpace = func(string) (int64, error) {
				if failNextFreeSpace {
					return 0, errors.New("statfs failed after spool evict")
				}
				return h.free, nil
			}
			o.EvictSpool = func() (int64, error) {
				evictCalls++
				failNextFreeSpace = true
				return 50 << 20, nil
			}
		})
		oldPath, newPath := makeTwoHeldArchives(t, h, s)

		h.free = 5 << 20
		s.reclaim(filepath.Join(h.dir, Dir), 20<<20)
		if evictCalls != 1 {
			t.Fatalf("EvictSpool calls = %d, want 1", evictCalls)
		}
		if !present(oldPath) || !present(newPath) {
			t.Fatalf("held archive evicted despite FreeSpace re-read failure (old=%v new=%v)", present(oldPath), present(newPath))
		}
	})
}
