// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build linux

package main

import (
	"context"
	"errors"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/varlatch/varlatch/go/lib/launcherchan"
)

const testDestination = "destination-a"

// delivering makes snap answer as the real snapshotter does after a byte-equal
// read-back from destination at the time now reports.
func delivering(snap *fakeSnapshotter, now func() time.Time, destination string) {
	snap.fn = nil
	snap.err = nil
	snap.res = SnapshotResult{
		ArchiveID: "arc-delivered", SHA256: sha256Hex([]byte("delivered")),
		DeliveredAt: now().UTC().Format(time.RFC3339), Destination: destination,
	}
}

// The early backup is left out only when every condition holds; each case
// breaks one of them.
func TestRecentDeliveryConditions(t *testing.T) {
	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	good := func() *Record {
		return &Record{
			Current: &RecordedRelease{Version: "0.61.0"},
			LastOperation: &CompletedOperation{
				Kind: OpKindUpgrade, Outcome: "committed", To: "0.61.0",
				SnapshotArchiveID: "arc-1", SnapshotSHA256: sha256Hex([]byte("arc-1")),
				SnapshotDeliveredAt: now.Add(-5 * time.Minute).Format(time.RFC3339),
				SnapshotDestination: testDestination,
			},
		}
	}
	at := func(d time.Duration) func(*Record, *fakeEngine) {
		return func(r *Record, _ *fakeEngine) {
			r.LastOperation.SnapshotDeliveredAt = now.Add(d).Format(time.RFC3339)
		}
	}
	for _, tc := range []struct {
		name   string
		change func(*Record, *fakeEngine)
		want   bool
	}{
		{"all hold", func(*Record, *fakeEngine) {}, true},
		{"exactly 30 minutes old", at(-30 * time.Minute), true},
		{"older than 30 minutes", at(-30*time.Minute - time.Second), false},
		{"in the future", at(time.Second), false},
		{"no last operation", func(r *Record, _ *fakeEngine) { r.LastOperation = nil }, false},
		{"last was a rollback", func(r *Record, _ *fakeEngine) { r.LastOperation.Kind = OpKindRollback }, false},
		{"last was undone", func(r *Record, _ *fakeEngine) { r.LastOperation.Outcome = "undone" }, false},
		{"last was refused", func(r *Record, _ *fakeEngine) { r.LastOperation.Outcome = "refused" }, false},
		{"last was waived", func(r *Record, _ *fakeEngine) { r.LastOperation.Offsite = launcherchan.OffsiteWaived }, false},
		{"another release runs", func(r *Record, _ *fakeEngine) { r.Current.Version = "0.60.0" }, false},
		{"no release runs", func(r *Record, _ *fakeEngine) { r.Current = nil }, false},
		{"no archive", func(r *Record, _ *fakeEngine) { r.LastOperation.SnapshotArchiveID = "" }, false},
		{"no digest", func(r *Record, _ *fakeEngine) { r.LastOperation.SnapshotSHA256 = "" }, false},
		{"not delivered", func(r *Record, _ *fakeEngine) { r.LastOperation.SnapshotDeliveredAt = "" }, false},
		{"unreadable time", func(r *Record, _ *fakeEngine) { r.LastOperation.SnapshotDeliveredAt = "just now" }, false},
		{"no destination recorded", func(r *Record, _ *fakeEngine) { r.LastOperation.SnapshotDestination = "" }, false},
		{"another destination now", func(_ *Record, e *fakeEngine) { e.fingerprint = "destination-b" }, false},
		{"destination unreadable now", func(_ *Record, e *fakeEngine) { e.fingerprint = "" }, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rec, eng := good(), newFakeEngine()
			eng.fingerprint = testDestination
			tc.change(rec, eng)
			m := &opMachine{paths: Paths{Now: func() time.Time { return now }}, engine: eng}
			if got := m.recentDelivery(rec); got != tc.want {
				t.Fatalf("recentDelivery = %v, want %v", got, tc.want)
			}
		})
	}
}

// Two upgrades in a row: the second leaves the early backup out and still takes
// its own snapshot during the stop. When that snapshot fails, the target is not
// marked undone, and the next attempt makes the early backup again.
func TestSecondUpgradeInARowSkipsOnlyTheEarlyBackup(t *testing.T) {
	fx, _, dh, eng, snap, starter, curChild, hs := setupL3aFixture(t, false)
	now := fx.paths.now()
	fx.paths.Now = func() time.Time { return now }
	eng.fingerprint = testDestination
	m := newOpMachine(fx.paths, fx.paths.ConfPath, "0.60.0", dh, eng, snap, starter, hs, nil)

	var child childHandle = curChild
	run := func(from, to string) (*Record, error) {
		t.Helper()
		stageContainerUpgrade(t, fx.paths.DataDir, stageReleaseOpts{
			version: to, prevVersion: from, rollbackSafe: true, unsigned: true, now: now,
		})
		next, rec, err := m.RunClaimedRequest(context.Background(), child)
		if next != nil {
			child = next
		}
		return rec, err
	}
	wantChecksOnly := func(want ...bool) {
		t.Helper()
		if !slices.Equal(eng.preflightChecksOnly, want) {
			t.Fatalf("checksOnly per pre-flight = %v, want %v", eng.preflightChecksOnly, want)
		}
	}

	delivering(snap, fx.paths.now, testDestination)
	rec, err := run("0.60.0", "0.61.0")
	if err != nil {
		t.Fatal(err)
	}
	wantChecksOnly(false)
	if last := rec.LastOperation; last.SnapshotDeliveredAt != now.Format(time.RFC3339) || last.SnapshotDestination != testDestination {
		t.Fatalf("the delivery was not recorded: %+v", last)
	}

	now = now.Add(2 * time.Minute)
	snap.err, snap.res = errors.New("bucket unreachable"), SnapshotResult{}
	rec, err = run("0.61.0", "0.62.0")
	if err == nil || !strings.Contains(err.Error(), "bucket unreachable") {
		t.Fatalf("err = %v, want the snapshot failure", err)
	}
	wantChecksOnly(false, true)
	if snap.called != 2 {
		t.Fatalf("snapshots taken = %d, want 2", snap.called)
	}
	if rec.Current.Version != "0.61.0" || hasUndone(rec, "0.62.0") {
		t.Fatalf("current = %s, undone = %v; want 0.61.0 and nothing marked", rec.Current.Version, rec.Undone)
	}

	// The failed attempt is now the last operation, so nothing stands in. A
	// snapshot that fails after the early backup passed marks the target.
	now = now.Add(time.Minute)
	rec, err = run("0.61.0", "0.62.0")
	if err == nil {
		t.Fatal("the snapshot failure was not reported")
	}
	wantChecksOnly(false, true, false)
	if !hasUndone(rec, "0.62.0") {
		t.Fatalf("undone = %v, want 0.62.0", rec.Undone)
	}
}

// The delivery survives a commit whose last record write only succeeds later.
func TestRetriedFinalizationKeepsTheDelivery(t *testing.T) {
	fx, _, dh, eng, snap, starter, curChild, hs := setupL3aFixture(t, false)
	eng.fingerprint = testDestination
	delivering(snap, fx.paths.now, testDestination)
	stageContainerUpgrade(t, fx.paths.DataDir, stageReleaseOpts{
		version: "0.61.0", rollbackSafe: true, unsigned: true, now: fx.paths.now(),
	})
	m := newOpMachine(fx.paths, fx.paths.ConfPath, "0.60.0", dh, eng, snap, starter, hs, nil)
	m.durabilityRetryBackoff = time.Millisecond
	full := true
	m.beforeRecordWrite = func(rec *Record) error {
		if full && rec.Operation == nil {
			return syscall.ENOSPC
		}
		return nil
	}
	child, _, err := m.RunClaimedRequest(context.Background(), curChild)
	if !errors.Is(err, errFinalizationPending) {
		t.Fatalf("err = %v, want errFinalizationPending", err)
	}
	full = false
	if _, done, err := m.RetryFinalization(context.Background(), child, nil); err != nil || !done {
		t.Fatalf("done = %v, err = %v", done, err)
	}
	rec, recErr := readRecord(fx.paths.RuntimeDir, "0.60.0")
	if recErr != nil {
		t.Fatal(recErr)
	}
	if !m.recentDelivery(rec) {
		t.Fatalf("the delivery did not survive: %+v", rec.LastOperation)
	}
}
