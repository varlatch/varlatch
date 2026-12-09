// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build linux

package main

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/varlatch/varlatch/go/lib/launcherchan"
	"github.com/varlatch/varlatch/go/lib/managedbackup"
	"github.com/varlatch/varlatch/go/lib/upgraderequest"
)

func TestWaivedIrreversibleUpgradeRechecksAfterApproval(t *testing.T) {
	fx, _, dh, eng, snap, starter, current, hs := setupL3aFixture(t, false)
	eng.offsite = managedbackup.None
	eng.schemaStFn = func(rel *RecordedRelease) (schemaStatusReport, error) {
		st, err := (&fakeEngine{}).SchemaStatus(context.Background(), rel, "")
		if rel.Version == "0.61.0" {
			st.Binary.SchemaVersion = 19
			st.Binary.CompatibleFrom = 19
		}
		return st, err
	}
	setAcceptEnv(&fx.paths, "0.61.0")
	hs.acceptEnv = "0.61.0"
	stageContainerUpgrade(t, fx.paths.DataDir, stageReleaseOpts{
		version: "0.61.0", schema: 18, compatFrom: 18, unsigned: true, withoutOffsite: true, now: fx.paths.now(),
	})
	approved := false
	fx.paths.CrashHook = func(point string) bool {
		if point != "awaiting-approval" {
			return false
		}
		eng.offsite = managedbackup.Usable
		op := hs.current().Operation
		if op == nil || op.Phase != string(PhaseAwaitingApproval) {
			t.Fatalf("expected operation awaiting approval, got %+v", op)
		}
		marker := upgraderequest.NewConfirmMarker(op.RequestID, op.ID, op.From, op.To, op.FromDigest, op.ToDigest, l3aTestIdentity, fx.paths.now())
		if err := upgraderequest.WriteConfirmMarker(fx.paths.DataDir, marker); err != nil {
			t.Fatal(err)
		}
		approved = true
		return false
	}
	m := newOpMachine(fx.paths, fx.paths.ConfPath, "0.60.0", dh, eng, snap, starter, hs, nil)
	_, rec, err := m.RunClaimedRequest(context.Background(), current)
	if !approved || current.stopped || snap.called != 0 {
		t.Fatalf("approved=%v stopped=%v snapshot calls=%d, error=%v", approved, current.stopped, snap.called, err)
	}
	if err == nil || !strings.Contains(err.Error(), "destination can be used") || rec.LastOperation == nil || rec.LastOperation.Outcome != "refused" {
		t.Fatalf("expected pre-stop refusal, got %v and %+v", err, rec.LastOperation)
	}
}

// waivedSnapshotter keeps a real snapshot file in the runtime volume, as the
// trusted snapshotter does, and records the operation it was asked for.
func waivedSnapshotter(t *testing.T, runtimeDir string, seen *[]*Operation) *fakeSnapshotter {
	return &fakeSnapshotter{fn: func(_ context.Context, _ *RecordedRelease, _ string, op *Operation, onCopied func() error) (SnapshotResult, error) {
		cp := *op
		*seen = append(*seen, &cp)
		dir := filepath.Join(runtimeDir, "snapshots", op.ID)
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return SnapshotResult{}, err
		}
		body := []byte("local-snapshot-" + op.ID)
		if err := os.WriteFile(filepath.Join(dir, "snapshot.vltbak"), body, 0o400); err != nil {
			return SnapshotResult{}, err
		}
		if onCopied != nil {
			if err := onCopied(); err != nil {
				return SnapshotResult{}, err
			}
		}
		note := "trusted offline snapshot verified with byte-equal remote read-back"
		if op.Offsite == launcherchan.OffsiteWaived {
			note = waivedSnapshotNote
		}
		return SnapshotResult{ArchiveID: "arc-" + op.ID, SHA256: sha256Hex(body), Note: note}, nil
	}}
}

// No off-site destination, and the admin's waiver: the upgrade commits, with
// the local snapshot taken and kept, the remote pre-flight check skipped, and
// the waiver recorded in the operation, the commit history, the audit facts
// and launcher status.
func TestL3aWaivedUpgradeWithoutDestinationCommits(t *testing.T) {
	fx, _, dh, eng, _, starter, curChild, hs := setupL3aFixture(t, false)
	eng.offsite = managedbackup.None
	var seen []*Operation
	snap := waivedSnapshotter(t, fx.paths.RuntimeDir, &seen)
	stageContainerUpgrade(t, fx.paths.DataDir, stageReleaseOpts{
		version: "0.61.0", rollbackSafe: true, unsigned: true, now: fx.paths.now(), withoutOffsite: true,
	})
	m := newOpMachine(fx.paths, fx.paths.ConfPath, "0.60.0", dh, eng, snap, starter, hs, nil)
	_, rec, err := m.RunClaimedRequest(context.Background(), curChild)
	if err != nil {
		t.Fatalf("waived upgrade: %v", err)
	}
	if rec.Current.Version != "0.61.0" {
		t.Fatalf("current = %s, want 0.61.0", rec.Current.Version)
	}
	if len(seen) != 1 || seen[0].Offsite != launcherchan.OffsiteWaived {
		t.Fatalf("snapshotter calls: %+v", seen)
	}
	if len(eng.preflightWaived) != 1 || !eng.preflightWaived[0] {
		t.Fatalf("pre-flight waived args = %v, want [true]", eng.preflightWaived)
	}
	lo := rec.LastOperation
	if lo == nil || lo.Outcome != "committed" || lo.Offsite != launcherchan.OffsiteWaived || lo.SnapshotArchiveID == "" {
		t.Fatalf("last operation: %+v", lo)
	}
	if rec.PreviousSnapshot == nil || rec.PreviousSnapshot.Offsite != launcherchan.OffsiteWaived {
		t.Fatalf("committed release pair lost the waiver: %+v", rec.PreviousSnapshot)
	}
	kept := filepath.Join(fx.paths.RuntimeDir, "snapshots", seen[0].ID, "snapshot.vltbak")
	if b, err := os.ReadFile(kept); err != nil || sha256Hex(b) != lo.SnapshotSHA256 {
		t.Fatalf("kept snapshot %s: %v (sha %s)", kept, err, lo.SnapshotSHA256)
	}
	if a := upgradeAuditFromRecord(rec); a == nil || a.Offsite != launcherchan.OffsiteWaived {
		t.Fatalf("upgrade audit facts: %+v", a)
	}
	rep := hs.current()
	if rep.LastOperation == nil || rep.LastOperation.Offsite != launcherchan.OffsiteWaived {
		t.Fatalf("status last operation: %+v", rep.LastOperation)
	}
	var text bytes.Buffer
	writeStatusText(&text, rep, "live")
	if !strings.Contains(text.String(), "off-site:  waived") {
		t.Fatalf("launcher status does not show the waiver:\n%s", text.String())
	}
}

// No off-site destination and no waiver: refused before Varlatch stops.
func TestL3aNoDestinationWithoutWaiverIsRefusedBeforeStopping(t *testing.T) {
	for _, off := range []managedbackup.Offsite{managedbackup.None, managedbackup.HostedOnly, managedbackup.UploadOnly} {
		t.Run(string(off), func(t *testing.T) {
			fx, _, dh, eng, snap, starter, curChild, hs := setupL3aFixture(t, false)
			eng.offsite = off
			stageContainerUpgrade(t, fx.paths.DataDir, stageReleaseOpts{
				version: "0.61.0", rollbackSafe: true, unsigned: true, now: fx.paths.now(),
			})
			m := newOpMachine(fx.paths, fx.paths.ConfPath, "0.60.0", dh, eng, snap, starter, hs, nil)
			_, rec, err := m.RunClaimedRequest(context.Background(), curChild)
			if err == nil || !strings.Contains(err.Error(), "--without-offsite-backup") {
				t.Fatalf("expected a refusal naming the waiver, got %v", err)
			}
			if curChild.stopped {
				t.Fatal("Varlatch was stopped before the refusal")
			}
			if snap.called != 0 || eng.preflightCalls != 0 {
				t.Fatalf("snapshot calls %d, pre-flight calls %d; want 0 and 0", snap.called, eng.preflightCalls)
			}
			if rec.Current.Version != "0.60.0" || rec.LastOperation == nil || rec.LastOperation.Outcome != "refused" {
				t.Fatalf("record after refusal: current=%s last=%+v", rec.Current.Version, rec.LastOperation)
			}
		})
	}
}

// A waiver when the off-site destination can be used is refused before
// Varlatch stops: the launcher does not honour a waiver it did not expect.
// A misplaced configuration is never waived either.
func TestL3aUnexpectedWaiverIsRefusedBeforeStopping(t *testing.T) {
	for name, set := range map[string]func(*fakeEngine){
		"usable destination":    func(e *fakeEngine) { e.offsite = managedbackup.Usable },
		"misplaced destination": func(e *fakeEngine) { e.offsiteErr = errors.New("backup_destinations_file is inside the data volume") },
	} {
		t.Run(name, func(t *testing.T) {
			fx, _, dh, eng, snap, starter, curChild, hs := setupL3aFixture(t, false)
			set(eng)
			stageContainerUpgrade(t, fx.paths.DataDir, stageReleaseOpts{
				version: "0.61.0", rollbackSafe: true, unsigned: true, now: fx.paths.now(), withoutOffsite: true,
			})
			m := newOpMachine(fx.paths, fx.paths.ConfPath, "0.60.0", dh, eng, snap, starter, hs, nil)
			_, rec, err := m.RunClaimedRequest(context.Background(), curChild)
			if err == nil {
				t.Fatal("waived upgrade went ahead")
			}
			if curChild.stopped || snap.called != 0 || eng.preflightCalls != 0 {
				t.Fatalf("stopped=%v snapshot=%d preflight=%d", curChild.stopped, snap.called, eng.preflightCalls)
			}
			if rec.Current.Version != "0.60.0" || rec.LastOperation == nil || rec.LastOperation.Offsite != launcherchan.OffsiteWaived {
				t.Fatalf("record after refusal: current=%s last=%+v", rec.Current.Version, rec.LastOperation)
			}
		})
	}
}

// A crash during a waived upgrade recovers as any other: before stopping,
// the operation is dropped; after, it is undone to 0.60.0 from the local
// snapshot.
func TestL3aCrashDuringWaivedUpgradeRecovers(t *testing.T) {
	for _, tc := range []struct {
		point   string
		preStop bool
	}{
		{"verified", true},
		{"snapshot-copied", false},
		{"backed-up", false},
	} {
		t.Run(tc.point, func(t *testing.T) {
			fx, _, dh, eng, _, starter, curChild, hs := setupL3aFixture(t, false)
			eng.offsite = managedbackup.None
			var seen []*Operation
			snap := waivedSnapshotter(t, fx.paths.RuntimeDir, &seen)
			stageContainerUpgrade(t, fx.paths.DataDir, stageReleaseOpts{
				version: "0.61.0", rollbackSafe: true, unsigned: true, now: fx.paths.now(), withoutOffsite: true,
			})
			fx.paths.CrashHook = func(p string) bool { return p == tc.point }
			m1 := newOpMachine(fx.paths, fx.paths.ConfPath, "0.60.0", dh, eng, snap, starter, hs, nil)
			if _, _, err := m1.RunClaimedRequest(context.Background(), curChild); !errors.Is(err, errSimulatedCrash) {
				t.Fatalf("crash at %s: err = %v", tc.point, err)
			}
			p2 := fx.paths
			p2.CrashHook = nil
			eng2 := newFakeEngine()
			eng2.offsite = managedbackup.None
			m2 := newOpMachine(p2, p2.ConfPath, "0.60.0", dh, eng2, &fakeSnapshotter{}, &fakeStarter{}, hs, nil)
			child, rec, err := m2.RecoverAtStart(context.Background())
			if err != nil {
				t.Fatalf("RecoverAtStart after crash at %s: %v", tc.point, err)
			}
			if !tc.preStop && child == nil {
				t.Fatalf("expected a running child after post-stop recovery from %s", tc.point)
			}
			if rec.Operation != nil || rec.Current.Version != "0.60.0" {
				t.Fatalf("after recovery from %s: current=%s op=%+v", tc.point, rec.Current.Version, rec.Operation)
			}
			if rec.LastOperation == nil || rec.LastOperation.Offsite != launcherchan.OffsiteWaived {
				t.Fatalf("last operation lost the waiver: %+v", rec.LastOperation)
			}
		})
	}
}

func TestCheckOffsiteWaiver(t *testing.T) {
	for _, tc := range []struct {
		off    managedbackup.Offsite
		waived bool
		ok     bool
	}{
		{managedbackup.Usable, false, true},
		{managedbackup.Usable, true, false},
		{managedbackup.None, true, true},
		{managedbackup.HostedOnly, true, true},
		{managedbackup.UploadOnly, true, true},
		{managedbackup.None, false, false},
		{managedbackup.HostedOnly, false, false},
		{managedbackup.UploadOnly, false, false},
		{"", true, false},
	} {
		if err := checkOffsiteWaiver(tc.off, "offsite", tc.waived); (err == nil) != tc.ok {
			t.Errorf("checkOffsiteWaiver(%q, waived=%v) = %v, want ok=%v", tc.off, tc.waived, err, tc.ok)
		}
	}
}
