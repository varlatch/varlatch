// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build linux

package main

import (
	"context"
	"errors"
	"os"
	"path/filepath"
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
	good := func() (*Record, *delivery) {
		return &Record{
			Current: &RecordedRelease{Version: "0.61.0"},
			LastOperation: &CompletedOperation{
				ID: "op-1", Kind: OpKindUpgrade, Outcome: "committed", To: "0.61.0",
				SnapshotArchiveID: "arc-1", SnapshotSHA256: sha256Hex([]byte("arc-1")),
			},
		}, &delivery{
			OperationID: "op-1", SHA256: sha256Hex([]byte("arc-1")),
			DeliveredAt: now.Add(-5 * time.Minute).Format(time.RFC3339), Destination: testDestination,
		}
	}
	at := func(age time.Duration) func(*Record, *delivery, *fakeEngine) {
		return func(_ *Record, d *delivery, _ *fakeEngine) {
			d.DeliveredAt = now.Add(age).Format(time.RFC3339)
		}
	}
	for _, tc := range []struct {
		name   string
		change func(*Record, *delivery, *fakeEngine)
		want   bool
	}{
		{"all hold", func(*Record, *delivery, *fakeEngine) {}, true},
		{"exactly 30 minutes old", at(-30 * time.Minute), true},
		{"older than 30 minutes", at(-30*time.Minute - time.Second), false},
		{"in the future", at(time.Second), false},
		{"no last operation", func(r *Record, _ *delivery, _ *fakeEngine) { r.LastOperation = nil }, false},
		{"last was a rollback", func(r *Record, _ *delivery, _ *fakeEngine) { r.LastOperation.Kind = OpKindRollback }, false},
		{"last was undone", func(r *Record, _ *delivery, _ *fakeEngine) { r.LastOperation.Outcome = "undone" }, false},
		{"last was refused", func(r *Record, _ *delivery, _ *fakeEngine) { r.LastOperation.Outcome = "refused" }, false},
		{"last was waived", func(r *Record, _ *delivery, _ *fakeEngine) { r.LastOperation.Offsite = launcherchan.OffsiteWaived }, false},
		{"another release runs", func(r *Record, _ *delivery, _ *fakeEngine) { r.Current.Version = "0.60.0" }, false},
		{"no release runs", func(r *Record, _ *delivery, _ *fakeEngine) { r.Current = nil }, false},
		{"no archive", func(r *Record, _ *delivery, _ *fakeEngine) { r.LastOperation.SnapshotArchiveID = "" }, false},
		{"no digest", func(r *Record, _ *delivery, _ *fakeEngine) { r.LastOperation.SnapshotSHA256 = "" }, false},
		{"no delivery noted", func(_ *Record, d *delivery, _ *fakeEngine) { *d = delivery{} }, false},
		{"unreadable time", func(_ *Record, d *delivery, _ *fakeEngine) { d.DeliveredAt = "just now" }, false},
		{"no destination noted", func(_ *Record, d *delivery, _ *fakeEngine) { d.Destination = "" }, false},
		{"another operation's delivery", func(_ *Record, d *delivery, _ *fakeEngine) { d.OperationID = "op-0" }, false},
		{"another archive's delivery", func(_ *Record, d *delivery, _ *fakeEngine) { d.SHA256 = sha256Hex([]byte("arc-0")) }, false},
		{"another destination now", func(_ *Record, _ *delivery, e *fakeEngine) { e.fingerprint = "destination-b" }, false},
		{"destination unreadable now", func(_ *Record, _ *delivery, e *fakeEngine) { e.fingerprint = "" }, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rec, d := good()
			eng := newFakeEngine()
			eng.fingerprint = testDestination
			tc.change(rec, d, eng)
			m := &opMachine{paths: Paths{RuntimeDir: t.TempDir(), Now: func() time.Time { return now }}, engine: eng}
			if m.recentDelivery(rec) {
				t.Fatal("recentDelivery without a delivery note")
			}
			if err := writeDelivery(m.paths.RuntimeDir, *d); err != nil {
				t.Fatal(err)
			}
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
	// An older launcher refuses a record with a field it does not know.
	raw, err := os.ReadFile(filepath.Join(fx.paths.RuntimeDir, RecordFile))
	if err != nil || strings.Contains(string(raw), testDestination) {
		t.Fatalf("record.json holds the delivery (%v): %s", err, raw)
	}
	if !m.recentDelivery(rec) {
		t.Fatal("the delivery was not noted")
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

// An irreversible upgrade's acceptance is used up once it reaches stopping, so
// it always makes the early backup.
func TestIrreversibleUpgradeKeepsTheEarlyBackup(t *testing.T) {
	fx, rec, dh, eng, snap, starter, curChild, hs := setupL3aFixture(t, false)
	rec.LastOperation = &CompletedOperation{
		ID: "op-1", Kind: OpKindUpgrade, Outcome: "committed", From: "0.59.0", To: "0.60.0",
		SnapshotArchiveID: "arc-1", SnapshotSHA256: sha256Hex([]byte("arc-1")), FinishedAt: fx.paths.now().Format(time.RFC3339),
	}
	if err := writeRecordDurably(fx.paths.RuntimeDir, rec, "0.60.0", nil); err != nil {
		t.Fatal(err)
	}
	if err := writeDelivery(fx.paths.RuntimeDir, delivery{
		OperationID: "op-1", SHA256: sha256Hex([]byte("arc-1")),
		DeliveredAt: fx.paths.now().Format(time.RFC3339), Destination: testDestination,
	}); err != nil {
		t.Fatal(err)
	}
	eng.fingerprint = testDestination
	eng.schemaStFn = func(rel *RecordedRelease) (schemaStatusReport, error) {
		st, err := (&fakeEngine{}).SchemaStatus(context.Background(), rel, "")
		if rel.Version == "0.61.0" {
			st.Binary.SchemaVersion = 19
			st.Binary.CompatibleFrom = 19
		}
		return st, err
	}
	setAcceptEnv(&fx.paths, "0.61.0")
	stageContainerUpgrade(t, fx.paths.DataDir, stageReleaseOpts{
		version: "0.61.0", unsigned: true, now: fx.paths.now(),
	})
	failed := errors.New("bucket unreachable")
	eng.preflightFn = func(*RecordedRelease) error { return failed }
	m := newOpMachine(fx.paths, fx.paths.ConfPath, "0.60.0", dh, eng, snap, starter, hs, nil)
	if !m.recentDelivery(rec) {
		t.Fatal("the fixture has no recent delivery")
	}
	_, after, err := m.RunClaimedRequest(context.Background(), curChild)
	if !errors.Is(err, failed) {
		t.Fatalf("err = %v, want the early backup's failure", err)
	}
	if !slices.Equal(eng.preflightChecksOnly, []bool{false}) || snap.called != 0 || curChild.stopped {
		t.Fatalf("checksOnly = %v, snapshots = %d, stopped = %v", eng.preflightChecksOnly, snap.called, curChild.stopped)
	}
	if len(after.Accepted) != 1 || after.Accepted[0].Outcome == AcceptedOutcomeReachedStopping {
		t.Fatalf("accepted = %+v, want one that can be cleared", after.Accepted)
	}
}
