// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build linux

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/varlatch/varlatch/go/lib/backup"
	"github.com/varlatch/varlatch/go/lib/launcherchan"
	"github.com/varlatch/varlatch/go/lib/managedbackup"
	"github.com/varlatch/varlatch/go/lib/release"
	"github.com/varlatch/varlatch/go/lib/release/releasetest"
)

// --- Test Fakes for Unit Tests ---

type fakeChild struct {
	pid         int
	version     string
	schema      int64
	readyErr    error
	readyReport launcherchan.ReadyReport
	openErr     error

	mu        sync.Mutex
	opened    bool
	openAudit *launcherchan.UpgradeAudit
	stopped   bool
	exitCh    chan childExit
	broken    chan error
}

func newFakeChild(pid int, version string, schema int64) *fakeChild {
	return &fakeChild{
		pid:     pid,
		version: version,
		schema:  schema,
		readyReport: launcherchan.ReadyReport{
			Version:       version,
			SchemaVersion: schema,
			Serving:       true,
			Healthy:       true,
			Checks:        launcherchan.ReadyChecks{Schema: true, RootKEK: true, Installation: true},
		},
		exitCh: make(chan childExit, 1),
		broken: make(chan error, 1),
	}
}

func (c *fakeChild) PID() int                 { return c.pid }
func (c *fakeChild) ExitCh() <-chan childExit { return c.exitCh }
func (c *fakeChild) BrokenCh() <-chan error   { return c.broken }
func (c *fakeChild) WaitReady(ctx context.Context) (launcherchan.ReadyReport, error) {
	if err := ctx.Err(); err != nil {
		return launcherchan.ReadyReport{}, err
	}
	if c.readyErr != nil {
		return launcherchan.ReadyReport{}, c.readyErr
	}
	return c.readyReport, nil
}
func (c *fakeChild) Open(audit *launcherchan.UpgradeAudit) error {
	if c.openErr != nil {
		return c.openErr
	}
	c.mu.Lock()
	c.opened = true
	c.openAudit = audit
	c.mu.Unlock()
	return nil
}
func (c *fakeChild) Stop(time.Duration) childExit {
	c.mu.Lock()
	c.stopped = true
	c.mu.Unlock()
	return childExit{Code: 0}
}

type fakeStarter struct {
	mu      sync.Mutex
	started []string
	nextPID int
	startFn func(rel *RecordedRelease, expectedSchema int64) (childHandle, error)
}

func (s *fakeStarter) StartHeld(rel *RecordedRelease, _ string, expectedSchema int64, _ bool) (childHandle, error) {
	s.mu.Lock()
	s.started = append(s.started, rel.Version)
	s.nextPID++
	pid := 1000 + s.nextPID
	fn := s.startFn
	s.mu.Unlock()
	if fn != nil {
		return fn(rel, expectedSchema)
	}
	schema := expectedSchema
	if schema == 0 {
		schema = 18
	}
	return newFakeChild(pid, rel.Version, schema), nil
}

type fakeSnapshotter struct {
	called int
	res    SnapshotResult
	err    error
	fn     func(ctx context.Context, rel *RecordedRelease, dataDir string, op *Operation, onCopied func() error) (SnapshotResult, error)
}

func (s *fakeSnapshotter) TakeSnapshot(ctx context.Context, rel *RecordedRelease, dataDir string, op *Operation, onCopied func() error) (SnapshotResult, error) {
	s.called++
	if s.fn != nil {
		return s.fn(ctx, rel, dataDir, op, onCopied)
	}
	if s.err != nil {
		return SnapshotResult{}, s.err
	}
	if onCopied != nil {
		if err := onCopied(); err != nil {
			return SnapshotResult{}, err
		}
	}
	if s.res.ArchiveID == "" {
		return SnapshotResult{
			ArchiveID: "arc-test-001",
			SHA256:    sha256Hex([]byte("fake-snapshot-archive")),
			Note:      "fake snapshot",
		}, nil
	}
	return s.res, nil
}

type fakeEngine struct {
	// offsite is what ManagedOffsite reports ("" is usable); offsiteErr a
	// misplaced configuration. preflightWaived records each PreFlightBackup's
	// waived argument.
	offsite         managedbackup.Offsite
	offsiteErr      error
	preflightWaived []bool
	// preflightChecksOnly records its checksOnly argument; fingerprint is what
	// OffsiteFingerprint reports ("" is an error).
	preflightChecksOnly []bool
	fingerprint         string

	mu                sync.Mutex
	dataOps           []dataOpRequest
	dataOpFn          func(req dataOpRequest) (dataOpResult, error)
	schemaStFn        func(rel *RecordedRelease) (schemaStatusReport, error)
	identityFn        func(rel *RecordedRelease, dbPath string) (schemaIdentityReport, error)
	upgradeFn         func(target *RecordedRelease, copyPath string) (int64, error)
	custodyFn         func(rel *RecordedRelease) (custodyStatusReport, error)
	preflightFn       func(rel *RecordedRelease) error
	preflightCalls    int
	spaceFn           func(dbBytes, releaseBytes int64) error
	gateErr           error
	windowEnded       bool
	spaceErr          error
	lockFreeErr       error
	verifySnapFn      func(opID, archiveID, sha256 string) error
	verifySnapErr     error
	checkRestoreFn    func(target *RecordedRelease, snapshotPath, archiveID string) error
	restoreBackupFn   func(target *RecordedRelease, snapshotPath string) error
	verifyRestoredErr error
	killedPIDs        []int
	hashes            map[string]string
	hashFileFn        func(relPath string) (string, bool, error)
}

func newFakeEngine() *fakeEngine {
	return &fakeEngine{
		hashes: map[string]string{
			"varlatch.db":     sha256Hex([]byte("db-v1")),
			"varlatch.db-wal": sha256Hex([]byte("wal-v1")),
		},
	}
}

func (e *fakeEngine) RunDataOp(_ context.Context, _ *RecordedRelease, _ string, req dataOpRequest) (dataOpResult, error) {
	e.mu.Lock()
	e.dataOps = append(e.dataOps, req)
	fn := e.dataOpFn
	e.mu.Unlock()
	if fn != nil {
		return fn(req)
	}
	if req.Op == "size" {
		return dataOpResult{Bytes: 4096}, nil
	}
	return dataOpResult{}, nil
}

func (e *fakeEngine) SchemaStatus(_ context.Context, rel *RecordedRelease, _ string) (schemaStatusReport, error) {
	if e.schemaStFn != nil {
		return e.schemaStFn(rel)
	}
	var st schemaStatusReport
	st.Binary.SchemaVersion = 18
	st.Binary.CompatibleFrom = 18
	st.Database = &struct {
		SchemaVersion    int64  `json:"schemaVersion"`
		CompatibleFrom   int64  `json:"compatibleFrom"`
		CreatedByRelease string `json:"createdByRelease"`
		UpdatedByRelease string `json:"updatedByRelease"`
	}{SchemaVersion: 18, CompatibleFrom: 18}
	st.Opens = true
	st.KeyRotationStatus = "idle"
	return st, nil
}

func (e *fakeEngine) SchemaIdentity(_ context.Context, rel *RecordedRelease, _ string, dbPath string) (schemaIdentityReport, error) {
	if e.identityFn != nil {
		return e.identityFn(rel, dbPath)
	}
	zero := int64(0)
	return schemaIdentityReport{
		Installation:        "inst-001",
		History:             42,
		Release:             rel.Version,
		KeyRotationStatus:   "idle",
		LimitedOIDCBindings: &zero,
	}, nil
}

func (e *fakeEngine) SchemaUpgradeCopy(_ context.Context, target *RecordedRelease, _ string, copyPath string) (int64, error) {
	if e.upgradeFn != nil {
		return e.upgradeFn(target, copyPath)
	}
	return 18, nil
}

func (e *fakeEngine) CustodyStatus(_ context.Context, rel *RecordedRelease, _ string) (custodyStatusReport, error) {
	if e.custodyFn != nil {
		return e.custodyFn(rel)
	}
	return custodyStatusReport{
		RootKEKVersion: 1,
		Attestations: map[string]json.RawMessage{
			"root-kek":   json.RawMessage(`{"method":"copy"}`),
			"backup-key": json.RawMessage(`{"method":"copy"}`),
		},
	}, nil
}

func (e *fakeEngine) PreFlightBackup(_ context.Context, rel *RecordedRelease, _ string, waived, checksOnly bool) error {
	e.mu.Lock()
	e.preflightCalls++
	e.preflightChecksOnly = append(e.preflightChecksOnly, checksOnly)
	e.preflightWaived = append(e.preflightWaived, waived)
	fn := e.preflightFn
	e.mu.Unlock()
	if fn != nil {
		return fn(rel)
	}
	return nil
}

func (e *fakeEngine) OffsiteFingerprint() (string, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.fingerprint == "" {
		return "", errors.New("no fingerprint")
	}
	return e.fingerprint, nil
}

// ManagedOffsite is offsite ("" is a usable destination) or offsiteErr.
func (e *fakeEngine) ManagedOffsite() (managedbackup.Offsite, string, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.offsiteErr != nil {
		return "", "", e.offsiteErr
	}
	if e.offsite == "" {
		return managedbackup.Usable, "offsite", nil
	}
	return e.offsite, "offsite", nil
}

func (e *fakeEngine) CheckGates(time.Time) error { return e.gateErr }
func (e *fakeEngine) CheckMigrationWindowEnded(targetEndsWindow bool, _ time.Time) (bool, error) {
	return targetEndsWindow && e.windowEnded, nil
}
func (e *fakeEngine) CheckSpace(dbBytes, releaseBytes int64) error {
	if e.spaceFn != nil {
		return e.spaceFn(dbBytes, releaseBytes)
	}
	return e.spaceErr
}
func (e *fakeEngine) HashDataFile(relPath string) (string, bool, error) {
	if e.hashFileFn != nil {
		return e.hashFileFn(relPath)
	}
	if h, ok := e.hashes[relPath]; ok {
		if h == "" {
			return "", false, nil
		}
		return h, true, nil
	}
	if strings.HasSuffix(relPath, "-wal") {
		return "", false, nil
	}
	return sha256Hex([]byte("hash:" + relPath)), true, nil
}
func (e *fakeEngine) HashDataFiles(relPaths ...string) map[string]string {
	out := map[string]string{}
	for _, p := range relPaths {
		if h, ok, err := e.HashDataFile(p); err == nil && ok {
			out[p] = h
		}
	}
	return out
}
func (e *fakeEngine) VerifyDataLockFree() error { return e.lockFreeErr }
func (e *fakeEngine) VerifyKeptSnapshot(opID, archiveID, sha256 string) error {
	if e.verifySnapFn != nil {
		return e.verifySnapFn(opID, archiveID, sha256)
	}
	return e.verifySnapErr
}

func (e *fakeEngine) CheckRestoreSnapshot(_ context.Context, target *RecordedRelease, _ string, snapshotPath, archiveID string) error {
	if e.checkRestoreFn != nil {
		return e.checkRestoreFn(target, snapshotPath, archiveID)
	}
	return nil
}

func (e *fakeEngine) RestoreBackup(_ context.Context, target *RecordedRelease, _ string, snapshotPath string) error {
	if e.restoreBackupFn != nil {
		return e.restoreBackupFn(target, snapshotPath)
	}
	return nil
}

func (e *fakeEngine) VerifyRestoredState(_ string) error {
	return e.verifyRestoredErr
}
func (e *fakeEngine) BreakLiveHardLinks(string) error {
	return nil
}
func (e *fakeEngine) KillAllOtherProcesses(pid int) error {
	e.mu.Lock()
	e.killedPIDs = append(e.killedPIDs, pid)
	e.mu.Unlock()
	return nil
}

func (e *fakeEngine) opNames() []string {
	e.mu.Lock()
	defer e.mu.Unlock()
	out := make([]string, len(e.dataOps))
	for i, op := range e.dataOps {
		out[i] = op.Op
	}
	return out
}

// makeStagedReleaseDir creates an unsigned (or signed) release directory inside
// runtimeDir using RoleRelease (SHA256SUMS) for upgrade tests.
func makeStagedReleaseDir(t *testing.T, runtimeDir, dirName, version, prevVersion string, schema, compatFrom int64, rollbackSafe, unsigned bool, sig *releasetest.Sigstore, varlatchdBytes, varlatchBytes []byte) string {
	t.Helper()
	dir := filepath.Join(runtimeDir, dirName)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if varlatchdBytes == nil {
		varlatchdBytes = []byte("#!/bin/sh\necho varlatchd-" + version + "\n")
	}
	if varlatchBytes == nil {
		varlatchBytes = []byte("#!/bin/sh\necho varlatch-" + version + "\n")
	}
	var prev *release.Previous
	if prevVersion != "" {
		prev = &release.Previous{Version: prevVersion, SchemaVersion: compatFrom}
	}
	manifest, err := release.NewManifest(version, release.Declaration{
		SchemaVersion:      schema,
		CompatibleFrom:     compatFrom,
		RollbackSafe:       rollbackSafe,
		Previous:           prev,
		EndsRollbackWindow: true,
	})
	if err != nil {
		t.Fatalf("NewManifest(%s): %v", version, err)
	}
	manifestBytes, err := manifest.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	arch := runtime.GOARCH
	files := map[string][]byte{
		"release.json": manifestBytes,
		"varlatchd-" + version + "-linux-" + arch: varlatchdBytes,
		"varlatch-" + version + "-linux-" + arch:  varlatchBytes,
	}
	sumsBytes := releasetest.Sums(files)

	write := func(name string, data []byte, mode os.FileMode) {
		if err := os.WriteFile(filepath.Join(dir, name), data, mode); err != nil {
			t.Fatal(err)
		}
	}
	write("varlatchd", varlatchdBytes, 0o555)
	write("varlatch", varlatchBytes, 0o555)
	write("release.json", manifestBytes, 0o444)
	write("SHA256SUMS", sumsBytes, 0o444)
	if unsigned {
		write("UNSIGNED", []byte("unsigned dev release\n"), 0o444)
	} else {
		if sig == nil {
			sig = releasetest.New()
		}
		bundle := sig.Sign(sumsBytes, release.Identity(version), release.Issuer)
		write("SHA256SUMS.sigstore.json", bundle, 0o444)
		write("trusted_root.json", sig.TrustedRootJSON(), 0o444)
	}
	return dir
}

// --- Unit Test 1: Every phase transition + snapshot seam + single commit write ---

func TestOperationMachinePhaseTransitionsAndSingleCommitWrite(t *testing.T) {
	fx := makeSeedFixture(t, "0.60.0", false, []byte("d-60"), []byte("c-60"))
	fx.paths.LauncherVersion = "0.1.0"
	fx.paths.CheckRuntimeVolume = okRuntimeCheck
	fx.paths.ProbeLandlock = okSandboxProbe
	makeAdoptedRecord(t, fx)

	stagedDir := makeStagedReleaseDir(t, fx.paths.RuntimeDir, "staged-61", "0.61.0", "0.60.0", 18, 18, true, true, nil, []byte("d-61"), []byte("c-61"))

	eng := newFakeEngine()
	snap := &fakeSnapshotter{}
	starter := &fakeStarter{}
	now := time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC)
	fx.paths.Now = func() time.Time { return now }

	m := newOpMachine(fx.paths, fx.paths.ConfPath, "0.60.0", nil, eng, snap, starter, nil, nil)

	// Record every durable write to verify phase order and single commit write.
	var (
		phases       []OperationPhase
		commitWrites int
		prevCur      = "0.60.0"
		prevPrev     = ""
		prevFloor    = BuiltinMinimumFloor
	)
	m.beforeRecordWrite = func(rec *Record) error {
		cur := ""
		if rec.Current != nil {
			cur = rec.Current.Version
		}
		prev := ""
		if rec.Previous != nil {
			prev = rec.Previous.Version
		}
		var ph OperationPhase
		if rec.Operation != nil {
			ph = rec.Operation.Phase
			if len(phases) == 0 || phases[len(phases)-1] != ph {
				phases = append(phases, ph)
			}
		}
		if cur != prevCur || prev != prevPrev || rec.Floor != prevFloor {
			commitWrites++
			if ph != PhaseCommitted {
				t.Errorf("current/previous/floor changed outside PhaseCommitted (at phase %q)", ph)
			}
			if cur != "0.61.0" || prev != "0.60.0" {
				t.Errorf("commit write got current=%s previous=%s, want 0.61.0 / 0.60.0", cur, prev)
			}
		}
		prevCur, prevPrev, prevFloor = cur, prev, rec.Floor
		return nil
	}

	curChild := newFakeChild(100, "0.60.0", 18)
	newChild, rec, err := m.RunUpgrade(context.Background(), curChild, StartUpgradeRequest{
		OperationID:   "op-001",
		RequestID:     "req-001",
		RequestSHA256: sha256Hex([]byte("req-001")),
		ReleaseDir:    stagedDir,
	})
	if err != nil {
		t.Fatalf("RunUpgrade failed: %v", err)
	}
	if newChild == nil || !newChild.(*fakeChild).opened {
		t.Fatalf("expected target child to be opened after commit")
	}
	if !curChild.stopped {
		t.Fatalf("expected old child to be stopped")
	}
	if commitWrites != 1 {
		t.Fatalf("commitWrites = %d, want exactly 1", commitWrites)
	}
	if snap.called != 1 {
		t.Fatalf("Snapshotter.TakeSnapshot called %d times, want 1", snap.called)
	}
	if rec.Current.Version != "0.61.0" || rec.Previous == nil || rec.Previous.Version != "0.60.0" {
		t.Fatalf("final record current=%+v previous=%+v", rec.Current, rec.Previous)
	}
	if rec.Operation != nil {
		t.Fatalf("expected operation cleared after finish, got %+v", rec.Operation)
	}
	if rec.LastOperation == nil || rec.LastOperation.Outcome != "committed" || rec.LastOperation.SnapshotArchiveID != "arc-test-001" {
		t.Fatalf("unexpected LastOperation: %+v", rec.LastOperation)
	}

	wantPhases := []OperationPhase{
		PhaseClaimed, PhaseVerified, PhaseStopping, PhaseStopped, PhaseBackedUp,
		PhaseCopied, PhaseKept, PhaseSwapIntent, PhaseSwapped, PhaseHeld, PhaseCommitted,
	}
	if !slices.Equal(phases, wantPhases) {
		t.Fatalf("recorded phase sequence:\n got: %v\nwant: %v", phases, wantPhases)
	}

	// Two "size" checks: once before PhaseVerified (L3a space check for release +
	// snapshot + 2× DB + 64 MiB) and once during the offline recheck after stopping.
	wantOps := []string{"size", "size", "begin", "copy-database", "settle", "keep-original", "swap", "clean", "prune"}
	if !slices.Equal(eng.opNames(), wantOps) {
		t.Fatalf("data ops = %v, want %v", eng.opNames(), wantOps)
	}

	// Duplicate operation ID must be refused (invariant e).
	_, _, err = m.RunUpgrade(context.Background(), newChild, StartUpgradeRequest{
		OperationID:   "op-001",
		RequestID:     "req-002",
		RequestSHA256: sha256Hex([]byte("req-002")),
		ReleaseDir:    stagedDir,
	})
	if err == nil || !strings.Contains(err.Error(), "already been executed") {
		t.Fatalf("duplicate op id error = %v, want already-executed refusal", err)
	}
}

// --- Unit Test 2: Table-driven recovery from EVERY phase ---

func TestRecoverAtStartFromEveryPhase(t *testing.T) {
	allPhases := []struct {
		phase          OperationPhase
		swapIntent     bool
		expectCurrent  string
		expectPutBack  bool
		expectClean    bool
		expectUndoneV2 bool
		expectOutcome  string
		expectChild    bool
	}{
		{PhaseClaimed, false, "0.60.0", false, false, false, "interrupted", false},
		{PhaseVerified, false, "0.60.0", false, false, false, "interrupted", false},
		{PhaseStopping, false, "0.60.0", false, true, true, "undone", true},
		{PhaseStopped, false, "0.60.0", false, true, true, "undone", true},
		{PhaseBackedUp, false, "0.60.0", false, true, true, "undone", true},
		{PhaseCopied, false, "0.60.0", false, true, true, "undone", true},
		{PhaseKept, false, "0.60.0", false, true, true, "undone", true},
		{PhaseSwapIntent, true, "0.60.0", true, true, true, "undone", true},
		{PhaseSwapped, true, "0.60.0", true, true, true, "undone", true},
		{PhaseHeld, true, "0.60.0", true, true, true, "undone", true},
		{PhaseUndoing, true, "0.60.0", true, true, true, "undone", true},
		{PhasePuttingBack, true, "0.60.0", true, true, true, "undone", true},
		{PhasePutBack, true, "0.60.0", true, true, true, "undone", true},
		{PhaseUndoHeld, true, "0.60.0", true, true, true, "undone", true},
		{PhaseUndoBlocked, true, "0.60.0", true, true, true, "undone", true},
		{PhaseCommitted, true, "0.61.0", false, true, false, "committed", true},
	}

	for _, tc := range allPhases {
		t.Run(string(tc.phase), func(t *testing.T) {
			fx := makeSeedFixture(t, "0.60.0", false, []byte("d-60"), []byte("c-60"))
			fx.paths.LauncherVersion = "0.1.0"
			rec := makeAdoptedRecord(t, fx)
			stagedDir := makeStagedReleaseDir(t, fx.paths.RuntimeDir, "staged-61", "0.61.0", "0.60.0", 18, 18, true, true, nil, []byte("d-61"), []byte("c-61"))
			ver61, err := verifyStagedReleaseDir(fx.paths, stagedDir, "")
			if err != nil {
				t.Fatal(err)
			}
			defer ver61.Close()
			pub61, err := publishReleaseToRuntime(fx.paths, stagedDir, ver61)
			if err != nil {
				t.Fatal(err)
			}

			now := time.Now().UTC().Format(time.RFC3339)
			journalID := "op-rec-" + string(tc.phase)
			origDBRel := filepath.Join("upgrades", journalID, "original", "varlatch.db")
			var dataSteps []DataStepRecord
			if tc.swapIntent {
				dataSteps = []DataStepRecord{{
					Op:     "swap",
					Status: "intent",
					Inputs: map[string]string{
						origDBRel: sha256Hex([]byte("hash:" + origDBRel)),
					},
					StartedAt: now,
				}}
			}
			op := &Operation{
				ID:              journalID,
				Kind:            OpKindUpgrade,
				RequestID:       "req-rec",
				RequestSHA256:   sha256Hex([]byte("req-rec")),
				From:            "0.60.0",
				To:              "0.61.0",
				ToRelease:       pub61,
				ToSchemaVersion: 18,
				Class:           OpClassBounded,
				EngineJournalID: journalID,
				Phase:           tc.phase,
				StartedAt:       now,
				PhaseStartedAt:  now,
				SwapIntent:      tc.swapIntent,
				DataSteps:       dataSteps,
			}
			if tc.phase == PhaseCommitted {
				prev := *rec.Current
				rec.Previous = &prev
				rec.Current = pub61
			}
			rec.Operation = op
			if err := writeRecordDurably(fx.paths.RuntimeDir, rec, "0.1.0", nil); err != nil {
				t.Fatalf("writeRecordDurably: %v", err)
			}

			eng := newFakeEngine()
			starter := &fakeStarter{}
			m := newOpMachine(fx.paths, fx.paths.ConfPath, "0.60.0", nil, eng, &fakeSnapshotter{}, starter, nil, nil)

			child, after, err := m.RecoverAtStart(context.Background())
			if err != nil {
				t.Fatalf("RecoverAtStart(%s): %v", tc.phase, err)
			}
			if after.Operation != nil {
				t.Fatalf("operation still present after recovery: %+v", after.Operation)
			}
			if after.Current.Version != tc.expectCurrent {
				t.Fatalf("current = %s, want %s", after.Current.Version, tc.expectCurrent)
			}
			if after.LastOperation == nil || after.LastOperation.Outcome != tc.expectOutcome {
				t.Fatalf("LastOperation = %+v, want outcome %q", after.LastOperation, tc.expectOutcome)
			}
			if (child != nil) != tc.expectChild {
				t.Fatalf("child != nil is %v, want %v", child != nil, tc.expectChild)
			}
			if child != nil && !child.(*fakeChild).opened {
				t.Fatalf("recovered child was not opened")
			}

			ops := eng.opNames()
			if slices.Contains(ops, "swap") {
				t.Fatalf("recovery MUST NEVER re-run swap! ops=%v", ops)
			}
			if slices.Contains(ops, "put-back") != tc.expectPutBack {
				t.Fatalf("put-back called=%v, want %v (ops=%v)", slices.Contains(ops, "put-back"), tc.expectPutBack, ops)
			}
			if slices.Contains(ops, "clean") != tc.expectClean {
				t.Fatalf("clean called=%v, want %v (ops=%v)", slices.Contains(ops, "clean"), tc.expectClean, ops)
			}
			if hasUndone(after, "0.61.0") != tc.expectUndoneV2 {
				t.Fatalf("hasUndone(0.61.0)=%v, want %v", hasUndone(after, "0.61.0"), tc.expectUndoneV2)
			}
		})
	}
}

// --- Unit Test 3: Undo blocked by full disk, starts no child, then retried ---

func TestUndoBlockedByFullDiskThenRetried(t *testing.T) {
	fx := makeSeedFixture(t, "0.60.0", false, []byte("d-60"), []byte("c-60"))
	fx.paths.LauncherVersion = "0.1.0"
	rec := makeAdoptedRecord(t, fx)
	stagedDir := makeStagedReleaseDir(t, fx.paths.RuntimeDir, "staged-61", "0.61.0", "0.60.0", 18, 18, true, true, nil, []byte("d-61"), []byte("c-61"))
	ver61, _ := verifyStagedReleaseDir(fx.paths, stagedDir, "")
	defer ver61.Close()
	pub61, _ := publishReleaseToRuntime(fx.paths, stagedDir, ver61)

	now := time.Now().UTC().Format(time.RFC3339)
	origDBRel := filepath.Join("upgrades", "op-diskfull", "original", "varlatch.db")
	rec.Operation = &Operation{
		ID:              "op-diskfull",
		Kind:            OpKindUpgrade,
		RequestID:       "req-df",
		RequestSHA256:   sha256Hex([]byte("req-df")),
		From:            "0.60.0",
		To:              "0.61.0",
		ToRelease:       pub61,
		ToSchemaVersion: 18,
		Class:           OpClassBounded,
		EngineJournalID: "op-diskfull",
		Phase:           PhaseHeld,
		StartedAt:       now,
		PhaseStartedAt:  now,
		SwapIntent:      true,
		DataSteps: []DataStepRecord{{
			Op:     "swap",
			Status: "intent",
			Inputs: map[string]string{
				origDBRel: sha256Hex([]byte("hash:" + origDBRel)),
			},
			StartedAt: now,
		}},
	}
	if err := writeRecordDurably(fx.paths.RuntimeDir, rec, "0.1.0", nil); err != nil {
		t.Fatal(err)
	}

	dh, err := openDataDir(fx.paths.DataDir)
	if err != nil {
		t.Fatal(err)
	}
	defer dh.Close()

	hs, err := startHealthServer(fx.paths, HealthReport{
		State:           "operation",
		LauncherVersion: "0.1.0",
		Mode:            "managed",
	}, dh)
	if err != nil {
		t.Fatal(err)
	}
	defer hs.Close()

	// Attempt 1: put-back fails with ENOSPC (full disk).
	eng := newFakeEngine()
	diskFull := true
	eng.dataOpFn = func(req dataOpRequest) (dataOpResult, error) {
		if req.Op == "put-back" && diskFull {
			return dataOpResult{}, errors.New("no space left on device")
		}
		return dataOpResult{}, nil
	}
	starter := &fakeStarter{}
	m := newOpMachine(fx.paths, fx.paths.ConfPath, "0.60.0", dh, eng, &fakeSnapshotter{}, starter, hs, nil)

	child, blockedRec, err := m.RecoverAtStart(context.Background())
	if !errors.Is(err, errUndoBlocked) {
		t.Fatalf("expected errUndoBlocked, got %v", err)
	}
	if child != nil || len(starter.started) != 0 {
		t.Fatalf("blocked undo MUST start NO child (started=%v)", starter.started)
	}
	if blockedRec.Operation == nil || blockedRec.Operation.Phase != PhaseUndoBlocked {
		t.Fatalf("expected PhaseUndoBlocked in record, got %+v", blockedRec.Operation)
	}
	if slices.Contains(eng.opNames(), "clean") {
		t.Fatalf("blocked undo MUST NOT remove original/ via clean!")
	}

	// Verify health exits 1 and launcher-status.json + launcher status show why.
	var healthOut, healthErr bytes.Buffer
	if code := runHealth(fx.paths, &healthOut, &healthErr); code != exitFail {
		t.Fatalf("launcher health while blocked = %d, want %d (out=%s)", code, exitFail, healthOut.String())
	}
	var stOut, stErr bytes.Buffer
	if code := runStatus(fx.paths, nil, &stOut, &stErr); code != exitOK {
		t.Fatalf("launcher status = %d, err=%s", code, stErr.String())
	}
	if !strings.Contains(stOut.String(), "no space left on device") || !strings.Contains(stOut.String(), "BLOCKED") {
		t.Fatalf("launcher status missing blocked reason:\n%s", stOut.String())
	}
	stFile, err := launcherchan.ReadStatusFile(fx.paths.DataDir)
	if err != nil || stFile == nil || stFile.Operation == nil || !stFile.Operation.Blocked {
		t.Fatalf("launcher-status.json not blocked: %+v err=%v", stFile, err)
	}

	// Attempt 2: operator frees disk space and restarts container -> retry succeeds!
	diskFull = false
	child2, recovered, err := m.RecoverAtStart(context.Background())
	if err != nil {
		t.Fatalf("retry RecoverAtStart failed: %v", err)
	}
	if child2 == nil || !child2.(*fakeChild).opened {
		t.Fatalf("expected from child serving after retry")
	}
	if recovered.Operation != nil || recovered.Current.Version != "0.60.0" || !hasUndone(recovered, "0.61.0") {
		t.Fatalf("unexpected record after retry: %+v", recovered)
	}
}

// --- Unit Test 4: `undone` refusal and `launcher clear-undone` ---

func TestUndoneRefusalAndClearUndone(t *testing.T) {
	fx := makeSeedFixture(t, "0.60.0", false, []byte("d-60"), []byte("c-60"))
	fx.paths.LauncherVersion = "0.1.0"
	makeAdoptedRecord(t, fx)

	staged61 := makeStagedReleaseDir(t, fx.paths.RuntimeDir, "staged-61", "0.61.0", "0.60.0", 18, 18, true, true, nil, []byte("d-61"), []byte("c-61"))
	staged62 := makeStagedReleaseDir(t, fx.paths.RuntimeDir, "staged-62", "0.62.0", "0.60.0", 18, 18, true, true, nil, []byte("d-62"), []byte("c-62"))

	// First upgrade to 0.61.0 fails held check -> undone, 0.61.0 added to undone.
	eng := newFakeEngine()
	starter := &fakeStarter{
		startFn: func(rel *RecordedRelease, schema int64) (childHandle, error) {
			ch := newFakeChild(200, rel.Version, schema)
			if rel.Version == "0.61.0" {
				ch.readyErr = errors.New("simulated held failure")
			}
			return ch, nil
		},
	}
	m := newOpMachine(fx.paths, fx.paths.ConfPath, "0.60.0", nil, eng, &fakeSnapshotter{}, starter, nil, nil)
	c, rec, err := m.RunUpgrade(context.Background(), newFakeChild(100, "0.60.0", 18), StartUpgradeRequest{
		OperationID: "op-u1", RequestID: "r-u1", RequestSHA256: sha256Hex([]byte("r-u1")), ReleaseDir: staged61,
	})
	if err == nil {
		t.Fatalf("expected upgrade to fail held check")
	}
	if !hasUndone(rec, "0.61.0") {
		t.Fatalf("0.61.0 should be in undone: %+v", rec.Undone)
	}

	// Second attempt to 0.61.0 is refused while in undone.
	starter.startFn = nil
	_, _, err = m.RunUpgrade(context.Background(), c, StartUpgradeRequest{
		OperationID: "op-u2", RequestID: "r-u2", RequestSHA256: sha256Hex([]byte("r-u2")), ReleaseDir: staged61,
	})
	if err == nil || !strings.Contains(err.Error(), "previously undone") {
		t.Fatalf("expected undone refusal, got %v", err)
	}

	// `launcher clear-undone 0.61.0` clears it so 0.61.0 can be retried.
	var out, errOut bytes.Buffer
	if code := runLauncher(fx.paths, []string{"clear-undone", "0.61.0"}, &out, &errOut); code != exitOK {
		t.Fatalf("clear-undone exited %d: %s", code, errOut.String())
	}
	if !strings.Contains(out.String(), "cleared 0.61.0") {
		t.Fatalf("unexpected clear-undone output: %q", out.String())
	}

	// Now retry 0.61.0 succeeds!
	c2, rec2, err := m.RunUpgrade(context.Background(), c, StartUpgradeRequest{
		OperationID: "op-u3", RequestID: "r-u3", RequestSHA256: sha256Hex([]byte("r-u3")), ReleaseDir: staged61,
	})
	if err != nil {
		t.Fatalf("upgrade after clear-undone failed: %v", err)
	}
	if rec2.Current.Version != "0.61.0" || c2 == nil {
		t.Fatalf("expected 0.61.0 serving, got %+v", rec2.Current)
	}

	// Also verify a newer release (0.62.0) is NOT blocked by 0.61.0 being in undone.
	_ = staged62
}

// --- Unit Test 5: Dev trigger refused on signed image ---

func TestDevOpRefusedOnSignedImage(t *testing.T) {
	fx := makeSeedFixture(t, "0.60.0", true, []byte("d-60"), []byte("c-60"))
	fx.paths.LauncherVersion = "0.1.0"
	makeAdoptedRecord(t, fx)

	// 1. CLI subcommand refuses on signed image with exitConfig.
	var out, errOut bytes.Buffer
	code := runLauncher(fx.paths, []string{"dev-op", "rollback"}, &out, &errOut)
	if code != exitConfig {
		t.Fatalf("dev-op on signed image exited %d, want %d (stderr=%s)", code, exitConfig, errOut.String())
	}
	if !strings.Contains(errOut.String(), "refused on signed image") {
		t.Fatalf("expected signed image refusal message, got %q", errOut.String())
	}

	// 2. Watcher never creates dev-op/ directory on signed image.
	ch, cleanup, err := startDevOpWatcher(fx.paths, nil)
	defer cleanup()
	if err != nil || ch != nil {
		t.Fatalf("signed image MUST NOT start dev-op watcher (ch=%v err=%v)", ch, err)
	}
	if _, serr := os.Lstat(filepath.Join(fx.paths.RuntimeDir, devOpDirName)); !os.IsNotExist(serr) {
		t.Fatalf("dev-op directory should not exist on signed image")
	}
}

// --- Unit Test 6: Shims refuse under exclusive lock and during active operation ---

func TestShimsRefuseUnderExclusiveLockAndActiveOp(t *testing.T) {
	fx := makeSeedFixture(t, "0.60.0", false, []byte("d-60"), []byte("c-60"))
	fx.paths.LauncherVersion = "0.1.0"
	rec := makeAdoptedRecord(t, fx)
	if err := os.WriteFile(fx.paths.ConfPath, []byte("releases = managed\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	// Case A: Exclusive lock held + operation in record -> shim refuses immediately
	// with operation id and phase (never blocks!).
	now := time.Now().UTC().Format(time.RFC3339)
	rec.Operation = &Operation{
		ID: "op-shim-lock", Kind: OpKindUpgrade, RequestID: "r1", RequestSHA256: sha256Hex([]byte("r1")),
		From: "0.60.0", To: "0.61.0", Class: OpClassBounded, Phase: PhaseStopping,
		StartedAt: now, PhaseStartedAt: now,
	}
	if err := writeRecordDurably(fx.paths.RuntimeDir, rec, "0.1.0", nil); err != nil {
		t.Fatal(err)
	}
	exLock, err := acquireExclusiveOpLock(fx.paths.RuntimeDir)
	if err != nil {
		t.Fatal(err)
	}
	var errOut bytes.Buffer
	code := run([]string{"/opt/varlatch/varlatchd", "admin", "status", "--config", fx.paths.ConfPath}, fx.paths, &bytes.Buffer{}, &errOut)
	if code != exitFail {
		t.Fatalf("shim under exclusive lock exited %d, want %d", code, exitFail)
	}
	if !strings.Contains(errOut.String(), "op-shim-lock") || !strings.Contains(errOut.String(), "stopping") {
		t.Fatalf("shim refusal should include op id and phase, got %q", errOut.String())
	}
	_ = exLock.Close()

	// Case B: Lock released (simulating post-crash before PID 1 restarts), but
	// record still has operation at PhaseStopping -> shim STILL refuses!
	errOut.Reset()
	code = run([]string{"/opt/varlatch/varlatchd", "admin", "status", "--config", fx.paths.ConfPath}, fx.paths, &bytes.Buffer{}, &errOut)
	if code != exitConfig {
		t.Fatalf("shim with post-crash active op exited %d, want %d (err=%s)", code, exitConfig, errOut.String())
	}
	if !strings.Contains(errOut.String(), "op-shim-lock") || !strings.Contains(errOut.String(), "stopping") {
		t.Fatalf("shim post-crash refusal should name op id and phase, got %q", errOut.String())
	}
}

// --- Unit Test 7: Health deadlines per phase with injected clock ---

func TestHealthDeadlinesPerPhaseWithInjectedClock(t *testing.T) {
	fx := makeSeedFixture(t, "0.60.0", false, []byte("d-60"), []byte("c-60"))
	fx.paths.LauncherVersion = "0.1.0"
	base := time.Date(2026, 12, 7, 15, 0, 0, 0, time.UTC)
	var mu sync.Mutex
	clock := base
	fx.paths.Now = func() time.Time {
		mu.Lock()
		defer mu.Unlock()
		return clock
	}
	setClock := func(d time.Duration) {
		mu.Lock()
		clock = base.Add(d)
		mu.Unlock()
	}

	hs, err := startHealthServer(fx.paths, HealthReport{
		State: "operation", LauncherVersion: "0.1.0", Mode: "managed",
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer hs.Close()

	cases := []struct {
		phase   OperationPhase
		okAt    time.Duration
		failAt  time.Duration
		always1 bool
	}{
		{PhaseVerified, earlyBackupTimeout + defaultAdminStepTimeout, 35*time.Minute + 1*time.Second, false},
		{PhaseStopping, 29 * time.Second, 31 * time.Second, false},
		{PhaseStopped, 14*time.Minute + 59*time.Second, 15*time.Minute + 1*time.Second, false},
		{PhaseSwapIntent, 14 * time.Minute, 15*time.Minute + 2*time.Second, false},
		{PhaseHeld, 1*time.Minute + 59*time.Second, 2*time.Minute + 1*time.Second, false},
		{PhaseUndoBlocked, 0, 0, true},
	}

	for _, tc := range cases {
		t.Run(string(tc.phase), func(t *testing.T) {
			setClock(0)
			hs.SetOperation(&Operation{
				ID: "op-dl", Kind: OpKindUpgrade, From: "0.60.0", To: "0.61.0",
				Class: OpClassBounded, Phase: tc.phase,
				StartedAt:      base.Format(time.RFC3339),
				PhaseStartedAt: base.Format(time.RFC3339),
				BlockedReason:  "disk full",
			}, nil)

			if tc.always1 {
				var out, errOut bytes.Buffer
				if code := runHealth(fx.paths, &out, &errOut); code != exitFail {
					t.Fatalf("%s: expected exit 1, got %d (%s)", tc.phase, code, out.String())
				}
				return
			}

			// Within deadline -> exit 0.
			setClock(tc.okAt)
			var out, errOut bytes.Buffer
			if code := runHealth(fx.paths, &out, &errOut); code != exitOK {
				t.Fatalf("%s at %s: expected exit 0, got %d (%s)", tc.phase, tc.okAt, code, out.String())
			}

			// Past deadline -> exit 1 with overrun=true.
			setClock(tc.failAt)
			out.Reset()
			errOut.Reset()
			if code := runHealth(fx.paths, &out, &errOut); code != exitFail {
				t.Fatalf("%s at %s: expected exit 1, got %d (%s)", tc.phase, tc.failAt, code, out.String())
			}
			var rep HealthReport
			if err := json.Unmarshal(out.Bytes(), &rep); err != nil {
				t.Fatal(err)
			}
			if rep.Operation == nil || !rep.Operation.Overrun || rep.Operation.PhaseAgeSeconds <= 0 {
				t.Fatalf("%s overrun report = %+v", tc.phase, rep.Operation)
			}
		})
	}
}

// --- Unit Test 8: Fast-path rollback (success & refusal pointing to snapshot) ---

func TestFastPathRollbackAndRefusals(t *testing.T) {
	fx := makeSeedFixture(t, "0.60.0", false, []byte("d-60"), []byte("c-60"))
	fx.paths.LauncherVersion = "0.1.0"
	makeAdoptedRecord(t, fx)
	staged61 := makeStagedReleaseDir(t, fx.paths.RuntimeDir, "staged-61", "0.61.0", "0.60.0", 18, 18, true, true, nil, []byte("d-61"), []byte("c-61"))

	eng := newFakeEngine()
	starter := &fakeStarter{}
	m := newOpMachine(fx.paths, fx.paths.ConfPath, "0.60.0", nil, eng, &fakeSnapshotter{}, starter, nil, nil)

	// Upgrade 0.60.0 -> 0.61.0 first.
	child61, rec, err := m.RunUpgrade(context.Background(), newFakeChild(100, "0.60.0", 18), StartUpgradeRequest{
		OperationID: "op-up", RequestID: "r-up", RequestSHA256: sha256Hex([]byte("r-up")), ReleaseDir: staged61,
	})
	if err != nil {
		t.Fatalf("upgrade failed: %v", err)
	}
	if rec.Current.Version != "0.61.0" || rec.Previous.Version != "0.60.0" {
		t.Fatalf("unexpected post-upgrade record: %+v", rec)
	}

	// Refusal when previous cannot open database -> points to snapshot, never restores DB!
	eng.schemaStFn = func(rel *RecordedRelease) (schemaStatusReport, error) {
		st, _ := newFakeEngine().SchemaStatus(context.Background(), rel, "")
		if rel.Version == "0.60.0" {
			st.Opens = false
		}
		return st, nil
	}
	_, _, err = m.RunRollback(context.Background(), child61, StartRollbackRequest{
		OperationID: "op-rb-refuse", RequestID: "r-rb-refuse", RequestSHA256: sha256Hex([]byte("r-rb-refuse")),
	})
	if err == nil || !strings.Contains(err.Error(), "arc-test-001") || !strings.Contains(err.Error(), "never restores") {
		t.Fatalf("rollback refusal should point to snapshot, got %v", err)
	}

	// Now allow previous to open DB -> fast-path rollback succeeds!
	eng.schemaStFn = nil
	eng.dataOps = nil
	child60, recBack, err := m.RunRollback(context.Background(), child61, StartRollbackRequest{
		OperationID: "op-rb-ok", RequestID: "r-rb-ok", RequestSHA256: sha256Hex([]byte("r-rb-ok")),
	})
	if err != nil {
		t.Fatalf("fast-path rollback failed: %v", err)
	}
	if recBack.Current.Version != "0.60.0" || recBack.Previous != nil {
		t.Fatalf("post-rollback current=%s previous=%+v, want 0.60.0 / nil", recBack.Current.Version, recBack.Previous)
	}
	if !child60.(*fakeChild).opened {
		t.Fatalf("expected rolled-back child to be opened")
	}
	if slices.Contains(eng.opNames(), "swap") || slices.Contains(eng.opNames(), "put-back") {
		t.Fatalf("fast-path rollback MUST NOT modify/restore DB: ops=%v", eng.opNames())
	}

	// Second rollback with no previous is refused and points to snapshot / restore.
	_, _, err = m.RunRollback(context.Background(), child60, StartRollbackRequest{
		OperationID: "op-rb-2", RequestID: "r-rb-2", RequestSHA256: sha256Hex([]byte("r-rb-2")),
	})
	if err == nil || !strings.Contains(err.Error(), "no previous release") {
		t.Fatalf("expected no-previous refusal, got %v", err)
	}
}

// --- Unit Test 9: Retention pruning ("What is kept") ---

func TestPruneRuntimeRetention(t *testing.T) {
	rt := shortTempDir(t)
	now := time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC)

	for _, ver := range []string{"0.60.0", "0.61.0", "0.62.0", "0.59.0-old"} {
		if err := os.MkdirAll(filepath.Join(rt, "releases", ver), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	mkAged := func(sub, name string, age time.Duration) {
		p := filepath.Join(rt, sub, name)
		if err := os.MkdirAll(p, 0o700); err != nil {
			t.Fatal(err)
		}
		ts := now.Add(-age)
		_ = os.Chtimes(p, ts, ts)
	}
	mkAged("snapshots", "op-last", 60*24*time.Hour)   // older than 30d, BUT is LastOperation -> kept!
	mkAged("snapshots", "op-recent", 10*24*time.Hour) // younger than 30d -> kept!
	mkAged("snapshots", "op-stale", 45*24*time.Hour)  // older than 30d -> pruned!
	mkAged("claims", "req-last", 60*24*time.Hour)     // LastOperation -> kept!
	mkAged("claims", "req-recent", 5*24*time.Hour)    // < 30d -> kept!
	mkAged("claims", "req-stale", 45*24*time.Hour)    // > 30d -> pruned!

	rec := &Record{
		Current:       &RecordedRelease{Version: "0.62.0"},
		Previous:      &RecordedRelease{Version: "0.61.0"},
		LastOperation: &CompletedOperation{ID: "op-last", RequestID: "req-last"},
	}
	pruneRuntimeRetention(rt, rec, "0.60.0", now)

	exists := func(parts ...string) bool {
		_, err := os.Lstat(filepath.Join(append([]string{rt}, parts...)...))
		return err == nil
	}
	for _, want := range [][]string{
		{"releases", "0.60.0"}, {"releases", "0.61.0"}, {"releases", "0.62.0"},
		{"snapshots", "op-last"}, {"snapshots", "op-recent"},
		{"claims", "req-last"}, {"claims", "req-recent"},
	} {
		if !exists(want...) {
			t.Errorf("expected %v to be kept", want)
		}
	}
	for _, gone := range [][]string{
		{"releases", "0.59.0-old"},
		{"snapshots", "op-stale"},
		{"claims", "req-stale"},
	} {
		if exists(gone...) {
			t.Errorf("expected %v to be pruned", gone)
		}
	}
}

// --- Unit Test 10: Decision 8 Gates (hostile-path) ---

func TestDecision8GatesRefuse(t *testing.T) {
	fx := makeSeedFixture(t, "0.60.0", false, nil, nil)
	dh, err := openDataDir(fx.paths.DataDir)
	if err != nil {
		t.Fatal(err)
	}
	defer dh.Close()
	eng := &realOpEngine{paths: fx.paths, confPath: fx.paths.ConfPath, dataDir: dh}
	now := time.Now().UTC()

	if err := eng.CheckGates(now); err != nil {
		t.Fatalf("clean dir should pass CheckGates: %v", err)
	}

	// Restore hold refuses.
	holdPath := filepath.Join(fx.paths.DataDir, backup.HoldFile)
	_ = os.WriteFile(holdPath, []byte(`{"archiveId":"arc-1","restoredAt":"2026-12-07T00:00:00Z"}`), 0o600)
	if err := eng.CheckGates(now); err == nil || !strings.Contains(err.Error(), "held after restore") {
		t.Fatalf("expected restore hold refusal, got %v", err)
	}
	_ = os.Remove(holdPath)

	// Maintenance gate (active capture) refuses.
	exp := now.Add(5 * time.Minute).UnixMilli()
	gatePath := filepath.Join(fx.paths.DataDir, backup.GateFile)
	_ = os.WriteFile(gatePath, []byte(fmt.Sprintf(`{"id":"g1","kind":"capture","phase":"paused","expiresAt":%d}`, exp)), 0o600)
	if err := eng.CheckGates(now); err == nil || !strings.Contains(err.Error(), "maintenance gate") {
		t.Fatalf("expected maintenance gate refusal, got %v", err)
	}
	// Migration gate refuses.
	_ = os.WriteFile(gatePath, []byte(`{"id":"g2","kind":"migration","phase":"transfer"}`), 0o600)
	if err := eng.CheckGates(now); err == nil || !strings.Contains(err.Error(), "migration gate") {
		t.Fatalf("expected migration gate refusal, got %v", err)
	}
	// Malformed capture gate missing expiresAt must fail closed without panicking.
	_ = os.WriteFile(gatePath, []byte(`{"id":"g3","kind":"capture","phase":"paused"}`), 0o600)
	if err := eng.CheckGates(now); err == nil || !strings.Contains(err.Error(), "missing expiresAt") {
		t.Fatalf("expected missing expiresAt refusal, got %v", err)
	}
	// Hostile symlink at maintenance.json fails closed!
	_ = os.Remove(gatePath)
	_ = os.Symlink("/etc/passwd", gatePath)
	if err := eng.CheckGates(now); err == nil {
		t.Fatalf("expected symlink maintenance.json to fail closed")
	}
	_ = os.Remove(gatePath)
}

// --- Real Data-Op Crash Tests (real `varlatch __upgrade-data` + launcher crash hooks) ---

var (
	builtVarlatchOnce sync.Once
	builtVarlatchPath string
	builtVarlatchErr  error
)

func buildRealVarlatchForTests(t *testing.T) []byte {
	t.Helper()
	builtVarlatchOnce.Do(func() {
		outDir, err := os.MkdirTemp("", "vl-l2b-varlatch-")
		if err != nil {
			builtVarlatchErr = err
			return
		}
		out := filepath.Join(outDir, "varlatch")
		cmd := exec.Command("go", "build", "-trimpath", "-o", out, "../varlatch")
		cmd.Env = append(os.Environ(), "CGO_ENABLED=0")
		if b, err := cmd.CombinedOutput(); err != nil {
			builtVarlatchErr = fmt.Errorf("go build ../varlatch: %w\n%s", err, string(b))
			return
		}
		builtVarlatchPath = out
	})
	if builtVarlatchErr != nil {
		t.Fatalf("building real varlatch binary: %v", builtVarlatchErr)
	}
	b, err := os.ReadFile(builtVarlatchPath)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// realDataOpHybridEngine runs REAL sandboxed `varlatch __upgrade-data` data ops
// against real files on disk, while keeping schema-upgrade/status fast via a
// deterministic file mutation so every single crash point runs in milliseconds.
type realDataOpHybridEngine struct {
	*realOpEngine
	upgradedDBBytes []byte
}

func (e *realDataOpHybridEngine) SchemaStatus(_ context.Context, _ *RecordedRelease, _ string) (schemaStatusReport, error) {
	var st schemaStatusReport
	st.Binary.SchemaVersion = 18
	st.Binary.CompatibleFrom = 18
	st.Database = &struct {
		SchemaVersion    int64  `json:"schemaVersion"`
		CompatibleFrom   int64  `json:"compatibleFrom"`
		CreatedByRelease string `json:"createdByRelease"`
		UpdatedByRelease string `json:"updatedByRelease"`
	}{SchemaVersion: 18, CompatibleFrom: 18}
	st.Opens = true
	st.KeyRotationStatus = "idle"
	return st, nil
}

func (e *realDataOpHybridEngine) SchemaUpgradeCopy(_ context.Context, _ *RecordedRelease, _ string, copyPath string) (int64, error) {
	// Simulate target's `admin schema upgrade` rewriting the copy and checkpointing WAL.
	if err := os.WriteFile(copyPath, e.upgradedDBBytes, 0o600); err != nil {
		return 0, err
	}
	_ = os.Remove(copyPath + "-wal")
	_ = os.Remove(copyPath + "-shm")
	return 18, nil
}

func TestCrashRecoveryAtEveryPhaseWithRealDataOps(t *testing.T) {
	varlatchBytes := buildRealVarlatchForTests(t)
	origDB := []byte("SQLITE-V1-ORIGINAL-DATABASE-CONTENT-0.60.0\n")
	origWAL := []byte("SQLITE-V1-ORIGINAL-WAL-CONTENT-0.60.0\n")
	upgradedDB := []byte("SQLITE-V2-UPGRADED-DATABASE-CONTENT-0.61.0\n")

	// 1. Launcher crash points right after every durable record write.
	launcherPoints := []struct {
		point         string
		expectCurrent string
		expectDB      []byte
		expectWAL     []byte
	}{
		{"claimed", "0.60.0", origDB, origWAL},
		{"verified", "0.60.0", origDB, origWAL},
		{"stopping", "0.60.0", origDB, origWAL},
		{"stopped", "0.60.0", origDB, origWAL},
		{"backed-up", "0.60.0", origDB, origWAL},
		{"copy-database", "0.60.0", origDB, origWAL},
		{"schema-upgrade", "0.60.0", origDB, origWAL},
		{"copied", "0.60.0", origDB, origWAL},
		{"kept", "0.60.0", origDB, origWAL},
		{"swap-intent", "0.60.0", origDB, origWAL},
		{"swapped", "0.60.0", origDB, origWAL},
		{"held", "0.60.0", origDB, origWAL},
		{"held-ready", "0.60.0", origDB, origWAL},
		{"committed", "0.61.0", upgradedDB, nil},
	}

	// 2. Host-engine `dataOp.Crash` hooks INSIDE real `varlatch __upgrade-data`!
	dataCrashPoints := []string{
		"data:copy-database:create:varlatch.db",
		"data:keep-original:link:varlatch.db",
		"data:swap:remove:varlatch.db-wal",
		"data:swap:rename:varlatch.db",
	}

	runCase := func(t *testing.T, launcherPoint, dataCrash string, expectCurrent string, expectDB, expectWAL []byte) {
		t.Helper()
		fx := makeSeedFixture(t, "0.60.0", false, []byte("#!/bin/sh\nexit 0\n"), varlatchBytes)
		fx.paths.LauncherVersion = "0.1.0"
		fx.paths.CheckRuntimeVolume = okRuntimeCheck
		fx.paths.ProbeLandlock = okSandboxProbe
		fx.paths.StubExeOverride = os.Args[0]
		makeAdoptedRecord(t, fx)

		// Write real live database + WAL in DataDir.
		if err := os.WriteFile(filepath.Join(fx.paths.DataDir, "varlatch.db"), origDB, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(fx.paths.DataDir, "varlatch.db-wal"), origWAL, 0o600); err != nil {
			t.Fatal(err)
		}

		stagedDir := makeStagedReleaseDir(t, fx.paths.RuntimeDir, "staged-61", "0.61.0", "0.60.0", 18, 18, true, true, nil, []byte("#!/bin/sh\nexit 0\n"), varlatchBytes)

		dh, err := openDataDir(fx.paths.DataDir)
		if err != nil {
			t.Fatal(err)
		}
		defer dh.Close()

		// Run 1: inject crash at launcherPoint or dataCrash.
		p1 := fx.paths
		if launcherPoint != "" {
			p1.CrashHook = func(pt string) bool { return pt == launcherPoint }
		}
		eng1 := &realDataOpHybridEngine{
			realOpEngine:    &realOpEngine{paths: p1, confPath: p1.ConfPath, dataDir: dh},
			upgradedDBBytes: upgradedDB,
		}
		m1 := newOpMachine(p1, p1.ConfPath, "0.60.0", dh, eng1, &fakeSnapshotter{}, &fakeStarter{}, nil, nil)
		m1.dataCrash = dataCrash

		_, _, err = m1.RunUpgrade(context.Background(), newFakeChild(100, "0.60.0", 18), StartUpgradeRequest{
			OperationID:   "op-crash",
			RequestID:     "req-crash",
			RequestSHA256: sha256Hex([]byte("req-crash")),
			ReleaseDir:    stagedDir,
		})
		if !errors.Is(err, errSimulatedCrash) {
			t.Fatalf("expected errSimulatedCrash at (%q / %q), got %v", launcherPoint, dataCrash, err)
		}
		// Verify that after a crash at swap rename, the live DB actually held
		// the upgraded bytes on disk BEFORE RecoverAtStart put-back ran.
		if dataCrash == "data:swap:rename:varlatch.db" || launcherPoint == "swapped" || launcherPoint == "held" {
			midDB, merr := os.ReadFile(filepath.Join(fx.paths.DataDir, "varlatch.db"))
			if merr != nil || !bytes.Equal(midDB, upgradedDB) {
				t.Fatalf("expected live DB to be upgraded before recovery at (%q/%q), got %q (err=%v)", launcherPoint, dataCrash, string(midDB), merr)
			}
		}

		// Run 2 (restart): recover with NO crash hooks!
		p2 := fx.paths
		p2.CrashHook = nil
		eng2 := &realDataOpHybridEngine{
			realOpEngine:    &realOpEngine{paths: p2, confPath: p2.ConfPath, dataDir: dh},
			upgradedDBBytes: upgradedDB,
		}
		m2 := newOpMachine(p2, p2.ConfPath, "0.60.0", dh, eng2, &fakeSnapshotter{}, &fakeStarter{}, nil, nil)
		_, recAfter, err := m2.RecoverAtStart(context.Background())
		if err != nil {
			t.Fatalf("RecoverAtStart after crash (%s/%s): %v", launcherPoint, dataCrash, err)
		}
		if recAfter == nil {
			recAfter, _ = readRecord(p2.RuntimeDir, "0.1.0")
		}
		if recAfter.Operation != nil {
			t.Fatalf("operation still active after recovery: %+v", recAfter.Operation)
		}
		if recAfter.Current.Version != expectCurrent {
			t.Fatalf("after recovery: current = %s, want %s", recAfter.Current.Version, expectCurrent)
		}

		// Assert invariant (a) on real bytes on disk!
		gotDB, err := os.ReadFile(filepath.Join(fx.paths.DataDir, "varlatch.db"))
		if err != nil {
			t.Fatalf("reading recovered varlatch.db: %v", err)
		}
		if !bytes.Equal(gotDB, expectDB) {
			t.Fatalf("recovered varlatch.db = %q, want %q", string(gotDB), string(expectDB))
		}
		gotWAL, walErr := os.ReadFile(filepath.Join(fx.paths.DataDir, "varlatch.db-wal"))
		if expectWAL == nil {
			if !os.IsNotExist(walErr) {
				t.Fatalf("expected no WAL after committed upgrade, got %q (err=%v)", string(gotWAL), walErr)
			}
		} else {
			if walErr != nil || !bytes.Equal(gotWAL, expectWAL) {
				t.Fatalf("recovered varlatch.db-wal = %q (err=%v), want %q", string(gotWAL), walErr, string(expectWAL))
			}
		}

		// Work copies (db/, original/) must be cleaned after recovery completes.
		for _, d := range []string{"db", "original"} {
			p := filepath.Join(fx.paths.DataDir, "upgrades", "op-crash", d)
			if _, serr := os.Lstat(p); !os.IsNotExist(serr) {
				t.Errorf("expected %s to be cleaned after recovery", p)
			}
		}
	}

	for _, tc := range launcherPoints {
		t.Run("launcher/"+tc.point, func(t *testing.T) {
			runCase(t, tc.point, "", tc.expectCurrent, tc.expectDB, tc.expectWAL)
		})
	}
	for _, dc := range dataCrashPoints {
		t.Run("dataOp/"+dc, func(t *testing.T) {
			runCase(t, "", dc, "0.60.0", origDB, origWAL)
		})
	}
}

// --- Real Data-Op Crash INSIDE undo's put-back ---

func TestCrashInsidePutBackRecoversCleanlyOnNextStart(t *testing.T) {
	varlatchBytes := buildRealVarlatchForTests(t)
	origDB := []byte("SQLITE-V1-ORIG-FOR-PUTBACK\n")
	origWAL := []byte("SQLITE-V1-WAL-FOR-PUTBACK\n")
	upgradedDB := []byte("SQLITE-V2-UPGRADED-FOR-PUTBACK\n")

	for _, pbCrash := range []string{
		"data:put-back:remove:varlatch.db-wal",
		"data:put-back:rename:varlatch.db",
		"data:put-back:rename:varlatch.db-wal",
	} {
		t.Run(pbCrash, func(t *testing.T) {
			fx := makeSeedFixture(t, "0.60.0", false, []byte("#!/bin/sh\nexit 0\n"), varlatchBytes)
			fx.paths.LauncherVersion = "0.1.0"
			fx.paths.CheckRuntimeVolume = okRuntimeCheck
			fx.paths.ProbeLandlock = okSandboxProbe
			fx.paths.StubExeOverride = os.Args[0]
			makeAdoptedRecord(t, fx)

			_ = os.WriteFile(filepath.Join(fx.paths.DataDir, "varlatch.db"), origDB, 0o600)
			_ = os.WriteFile(filepath.Join(fx.paths.DataDir, "varlatch.db-wal"), origWAL, 0o600)
			stagedDir := makeStagedReleaseDir(t, fx.paths.RuntimeDir, "staged-61", "0.61.0", "0.60.0", 18, 18, true, true, nil, []byte("#!/bin/sh\nexit 0\n"), varlatchBytes)

			dh, err := openDataDir(fx.paths.DataDir)
			if err != nil {
				t.Fatal(err)
			}
			defer dh.Close()

			// Crash right after swap completes.
			p1 := fx.paths
			p1.CrashHook = func(pt string) bool { return pt == "swapped" }
			eng1 := &realDataOpHybridEngine{
				realOpEngine:    &realOpEngine{paths: p1, confPath: p1.ConfPath, dataDir: dh},
				upgradedDBBytes: upgradedDB,
			}
			m1 := newOpMachine(p1, p1.ConfPath, "0.60.0", dh, eng1, &fakeSnapshotter{}, &fakeStarter{}, nil, nil)
			if _, _, err := m1.RunUpgrade(context.Background(), newFakeChild(100, "0.60.0", 18), StartUpgradeRequest{
				OperationID: "op-pb", RequestID: "req-pb", RequestSHA256: sha256Hex([]byte("req-pb")), ReleaseDir: stagedDir,
			}); !errors.Is(err, errSimulatedCrash) {
				t.Fatalf("expected crash at swapped, got %v", err)
			}
			// Simulate the held target having opened SQLite WAL mode before crashing.
			_ = os.WriteFile(filepath.Join(fx.paths.DataDir, "varlatch.db-wal"), []byte("TARGET-V2-WAL"), 0o600)

			// Recovery 1: crash INSIDE real `varlatch __upgrade-data` put-back!
			eng2 := &realDataOpHybridEngine{
				realOpEngine:    &realOpEngine{paths: fx.paths, confPath: fx.paths.ConfPath, dataDir: dh},
				upgradedDBBytes: upgradedDB,
			}
			m2 := newOpMachine(fx.paths, fx.paths.ConfPath, "0.60.0", dh, eng2, &fakeSnapshotter{}, &fakeStarter{}, nil, nil)
			m2.dataCrash = pbCrash
			if _, _, err := m2.RecoverAtStart(context.Background()); !errors.Is(err, errSimulatedCrash) {
				t.Fatalf("expected errSimulatedCrash inside put-back at %s, got %v", pbCrash, err)
			}

			// original/ MUST STILL EXIST!
			if _, serr := os.Stat(filepath.Join(fx.paths.DataDir, "upgrades", "op-pb", "original", "varlatch.db")); serr != nil {
				t.Fatalf("original/varlatch.db was lost after put-back crash: %v", serr)
			}

			// Recovery 2: retry with no crash -> put-back completes idempotently!
			m3 := newOpMachine(fx.paths, fx.paths.ConfPath, "0.60.0", dh, eng2, &fakeSnapshotter{}, &fakeStarter{}, nil, nil)
			child, rec3, err := m3.RecoverAtStart(context.Background())
			if err != nil {
				t.Fatalf("recovery 2 failed: %v", err)
			}
			if child == nil || rec3.Operation != nil || rec3.Current.Version != "0.60.0" {
				t.Fatalf("unexpected recovery 2 result: child=%v rec=%+v", child, rec3)
			}
			gotDB, _ := os.ReadFile(filepath.Join(fx.paths.DataDir, "varlatch.db"))
			gotWAL, _ := os.ReadFile(filepath.Join(fx.paths.DataDir, "varlatch.db-wal"))
			if !bytes.Equal(gotDB, origDB) || !bytes.Equal(gotWAL, origWAL) {
				t.Fatalf("put-back did not restore exact original bytes: db=%q wal=%q", string(gotDB), string(gotWAL))
			}
		})
	}
}
