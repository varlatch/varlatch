// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/varlatch/varlatch/go/lib/launcherchan"
	"github.com/varlatch/varlatch/go/lib/release"
)

const (
	devOpSocketName      = "dev-op.sock"
	devOpMaxRequestBytes = 16 << 10
	devOpIOBound         = 5 * time.Second
	envCrashAfter        = "VARLATCH_LAUNCHER_CRASH_AFTER"

	// LimitsSince matches go/cmd/varlatch/internal/upgrade/rollback.go.
	rollbackLimitsSince = "0.51.0"
)

var (
	errSimulatedCrash = errors.New("launcher: simulated crash hook triggered")
	errOpInterrupted  = errors.New("launcher: operation interrupted by signal")
	errUndoBlocked    = errors.New("launcher: undo blocked; no child started")
)

// dataOpRequest matches go/cmd/varlatch/internal/upgrade/datadir.go's dataOp JSON.
type dataOpRequest struct {
	Op       string    `json:"op"`
	DataDir  string    `json:"dataDir"`
	ID       string    `json:"id,omitempty"`
	Rollback bool      `json:"rollback,omitempty"`
	Archive  string    `json:"archive,omitempty"`
	Keep     []string  `json:"keep,omitempty"`
	Before   time.Time `json:"before,omitzero"`
	Crash    string    `json:"crash,omitempty"`
}

// dataOpResult matches go/cmd/varlatch/internal/upgrade/datadir.go's dataResult JSON.
type dataOpResult struct {
	Bytes int64 `json:"bytes,omitempty"`
}

type schemaStatusReport struct {
	Binary struct {
		SchemaVersion  int64 `json:"schemaVersion"`
		CompatibleFrom int64 `json:"compatibleFrom"`
	} `json:"binary"`
	Database *struct {
		SchemaVersion    int64  `json:"schemaVersion"`
		CompatibleFrom   int64  `json:"compatibleFrom"`
		CreatedByRelease string `json:"createdByRelease"`
		UpdatedByRelease string `json:"updatedByRelease"`
	} `json:"database"`
	Opens              bool   `json:"opens"`
	NeedsUpgrade       bool   `json:"needsUpgrade"`
	DataDir            string `json:"dataDir"`
	RootKEKVersion     int64  `json:"rootKekVersion,omitempty"`
	KeyRotationOpen    bool   `json:"keyRotationOpen,omitempty"`
	KeyRotationStatus  string `json:"keyRotationStatus,omitempty"`
	KeyRotationError   string `json:"keyRotationError,omitempty"`
	KeyRotationSummary string `json:"keyRotationSummary,omitempty"`
}

type schemaIdentityReport struct {
	Installation        string `json:"installation"`
	History             int64  `json:"history"`
	Release             string `json:"release"`
	RootKEKVersion      int64  `json:"rootKekVersion,omitempty"`
	KeyRotationOpen     bool   `json:"keyRotationOpen,omitempty"`
	KeyRotationStatus   string `json:"keyRotationStatus,omitempty"`
	KeyRotationError    string `json:"keyRotationError,omitempty"`
	KeyRotationSummary  string `json:"keyRotationSummary,omitempty"`
	LimitedOIDCBindings *int64 `json:"limitedOidcBindings"`
}

// SnapshotResult is produced by Snapshotter.TakeSnapshot and recorded in the
// operation at phase `backed-up`.
type SnapshotResult struct {
	ArchiveID string
	SHA256    string
	Note      string
}

// Snapshotter is the L2b->L3 seam for the trusted offline pre-upgrade snapshot
// (ADR-0076 Decision 6 step 8). L2b provides offlineBackupSnapshotter (offline
// `admin backup run --json` without `--verify-remote`, copied into
// snapshots/<op.ID>/ and verified with `admin backup restore --check`); L3
// replaces this with the destinations-file rule, `--verify-remote`, and
// byte-equal read-back.
type Snapshotter interface {
	TakeSnapshot(ctx context.Context, installed *RecordedRelease, floor string, op *Operation) (SnapshotResult, error)
}

// opEngine abstracts the sandboxed installed/target release binaries and
// data-volume operations so unit tests can drive every phase and recovery path
// against a fake engine while crash tests and production use realOpEngine.
type opEngine interface {
	RunDataOp(ctx context.Context, installed *RecordedRelease, floor string, req dataOpRequest) (dataOpResult, error)
	SchemaStatus(ctx context.Context, rel *RecordedRelease, floor string) (schemaStatusReport, error)
	SchemaIdentity(ctx context.Context, rel *RecordedRelease, floor string, dbPath string) (schemaIdentityReport, error)
	SchemaUpgradeCopy(ctx context.Context, target *RecordedRelease, floor string, copyPath string) (int64, error)
	CheckGates(now time.Time) error
	CheckMigrationWindowEnded(targetEndsWindow bool, now time.Time) (bool, error)
	CheckSpace(dbBytes int64) error
	HashDataFiles(relPaths ...string) map[string]string
	VerifyDataLockFree() error
	KillAllOtherProcesses(childPID int) error
}

// childHandle abstracts a supervised varlatchd child for both production
// (*managedChild) and unit tests.
type childHandle interface {
	PID() int
	WaitReady(ctx context.Context) (launcherchan.ReadyReport, error)
	Open() error
	Stop(grace time.Duration) childExit
	ExitCh() <-chan childExit
	BrokenCh() <-chan error
}

// childStarter starts a verified, sandboxed varlatchd child held on the
// private channel.
type childStarter interface {
	StartHeld(rel *RecordedRelease, floor string, expectedSchema int64, requireChecks bool) (childHandle, error)
}

// opMachine executes ADR-0076 L2b operations (upgrade, fast-path rollback),
// commit, undo, and recovery at start.
type opMachine struct {
	paths       Paths
	confPath    string
	seedVersion string
	dataDir     *dataDirHandle
	engine      opEngine
	snapshotter Snapshotter
	starter     childStarter
	health      *healthServer
	log         *slog.Logger

	// Optional per-run test/dev hooks (UNSIGNED dev images or unit tests only).
	crashAfter  string
	dataCrash   string
	phaseDelays map[OperationPhase]time.Duration

	// Optional writeRecord hook for unit tests (e.g. simulating disk full on
	// record write or verifying commit write count).
	beforeRecordWrite func(rec *Record) error

	// releaseOpLock releases the exclusive operation.lock early (right after
	// record.Operation is cleared and before publishing State="serving") so
	// shims never observe a lock-held race after status reports serving.
	unlockOp func()
}

func (m *opMachine) releaseOpLock() {
	if m.unlockOp != nil {
		m.unlockOp()
		m.unlockOp = nil
	}
}

func newOpMachine(paths Paths, confPath, seedVersion string, dataDir *dataDirHandle, engine opEngine, snap Snapshotter, starter childStarter, hs *healthServer, log *slog.Logger) *opMachine {
	if log == nil {
		log = newLogger(io.Discard)
	}
	return &opMachine{
		paths:       paths,
		confPath:    confPath,
		seedVersion: seedVersion,
		dataDir:     dataDir,
		engine:      engine,
		snapshotter: snap,
		starter:     starter,
		health:      hs,
		log:         log,
	}
}

func (m *opMachine) now() time.Time {
	return m.paths.now().UTC()
}

func (m *opMachine) nowRFC3339() string {
	return m.now().Format(time.RFC3339)
}

func (m *opMachine) deadlines() PhaseDeadlines {
	return m.paths.Deadlines.withDefaults()
}

// writeRecord persists rec atomically and updates the health server.
func (m *opMachine) writeRecord(rec *Record) error {
	if m.beforeRecordWrite != nil {
		if err := m.beforeRecordWrite(rec); err != nil {
			return err
		}
	}
	if err := writeRecordDurably(m.paths.RuntimeDir, rec, m.paths.LauncherVersion, nil); err != nil {
		return err
	}
	if m.health != nil {
		m.health.SetOperation(rec.Operation, rec)
	}
	return nil
}

// maybeCrash enforces the launcher crash hook after a named durable step.
// In production builds it is honoured ONLY on UNSIGNED development images;
// in unit tests Paths.CrashHook may also trigger errSimulatedCrash in-process.
func (m *opMachine) maybeCrash(point string) error {
	if m.paths.CrashHook != nil {
		if m.paths.CrashHook(point) {
			return errSimulatedCrash
		}
	}
	target := m.crashAfter
	if target == "" {
		target = strings.TrimSpace(m.paths.getenv(envCrashAfter))
	}
	if target == "" || target != point {
		return nil
	}
	// Never honour crash env/dev hooks on signed images.
	unsigned, err := hasUnsignedMarker(m.paths.SeedDir)
	if err != nil || !unsigned {
		return nil
	}
	m.log.Warn("dev crash hook firing (UNSIGNED image)", "point", point)
	abruptCrash()
	return errSimulatedCrash
}

func (m *opMachine) maybeDelay(ctx context.Context, phase OperationPhase) error {
	if len(m.phaseDelays) == 0 {
		return nil
	}
	d, ok := m.phaseDelays[phase]
	if !ok || d <= 0 {
		return nil
	}
	unsigned, err := hasUnsignedMarker(m.paths.SeedDir)
	if err != nil || !unsigned {
		return nil
	}
	m.log.Info("dev phase delay active", "phase", phase, "duration", d.String())
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-t.C:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (m *opMachine) setPhase(rec *Record, phase OperationPhase) error {
	if rec.Operation == nil {
		return errors.New("no active operation in record")
	}
	next := cloneRecord(rec)
	next.Operation.Phase = phase
	next.Operation.PhaseStartedAt = m.nowRFC3339()
	if err := m.writeRecord(next); err != nil {
		return err
	}
	*rec = *next
	return nil
}

func (m *opMachine) recordDataStepIntent(rec *Record, opName string, inputs map[string]string, swapIntent bool, phase OperationPhase) error {
	next := cloneRecord(rec)
	now := m.nowRFC3339()
	next.Operation.DataSteps = append(next.Operation.DataSteps, DataStepRecord{
		Op:        opName,
		Status:    "intent",
		Inputs:    inputs,
		StartedAt: now,
	})
	if swapIntent {
		next.Operation.SwapIntent = true
	}
	if phase != "" {
		next.Operation.Phase = phase
		next.Operation.PhaseStartedAt = now
	}
	if err := m.writeRecord(next); err != nil {
		return err
	}
	*rec = *next
	return nil
}

func (m *opMachine) recordDataStepResult(rec *Record, outputs map[string]string, stepErr error, phase OperationPhase) error {
	next := cloneRecord(rec)
	now := m.nowRFC3339()
	if n := len(next.Operation.DataSteps); n > 0 {
		ds := &next.Operation.DataSteps[n-1]
		ds.FinishedAt = now
		ds.Outputs = outputs
		if stepErr != nil {
			ds.Status = "error"
			ds.Error = stepErr.Error()
		} else {
			ds.Status = "ok"
		}
	}
	if phase != "" {
		next.Operation.Phase = phase
		next.Operation.PhaseStartedAt = now
	}
	if err := m.writeRecord(next); err != nil {
		return err
	}
	*rec = *next
	return nil
}

func (m *opMachine) checkOpenKEKRotation(st schemaStatusReport) error {
	if st.KeyRotationStatus == "unknown" || st.KeyRotationError != "" {
		detail := st.KeyRotationError
		if detail == "" {
			detail = "rotation state could not be read"
		}
		return fmt.Errorf("cannot verify Root KEK rotation state (%s)", detail)
	}
	if st.KeyRotationOpen || st.KeyRotationStatus == "open" {
		summary := st.KeyRotationSummary
		if summary == "" {
			summary = "finish or abort the Root KEK rotation first"
		}
		return fmt.Errorf("a Root KEK rotation is open (%s)", summary)
	}
	return nil
}

func (m *opMachine) checkIdentityGates(id schemaIdentityReport, targetVersion, fromVersion string) error {
	if id.KeyRotationStatus == "unknown" || id.KeyRotationError != "" {
		detail := id.KeyRotationError
		if detail == "" {
			detail = "rotation state could not be read"
		}
		return fmt.Errorf("cannot verify Root KEK rotation state (%s)", detail)
	}
	if id.KeyRotationOpen || id.KeyRotationStatus == "open" {
		summary := id.KeyRotationSummary
		if summary == "" {
			summary = "finish or abort the Root KEK rotation first"
		}
		return fmt.Errorf("a Root KEK rotation is open (%s)", summary)
	}
	if order, ok := release.CompareVersions(targetVersion, rollbackLimitsSince); ok && order < 0 {
		if id.LimitedOIDCBindings == nil {
			if fromOrd, ok := release.CompareVersions(fromVersion, rollbackLimitsSince); !ok || fromOrd >= 0 {
				return fmt.Errorf("%s cannot report live limited OIDC bindings; refusing rollback to %s", fromVersion, targetVersion)
			}
		} else if *id.LimitedOIDCBindings > 0 {
			return fmt.Errorf("%d limited OIDC binding(s) are live; revoke them before rolling back to %s", *id.LimitedOIDCBindings, targetVersion)
		}
	}
	return nil
}

// stopActiveChild executes ADR-0076 Decision 6 step 7:
// channel stop + wait up to StopGrace (20s) + kill(-1, SIGKILL) from PID 1 +
// reap + non-blocking varlatchd.lock probe.
func (m *opMachine) stopActiveChild(child childHandle) error {
	var pid int
	if child != nil {
		pid = child.PID()
		if m.health != nil {
			m.health.Update(func(r *HealthReport) {
				r.Child.State = "stopping"
				r.Child.Healthy = false
			})
		}
		child.Stop(m.paths.StopGrace)
	}
	if err := m.engine.KillAllOtherProcesses(pid); err != nil {
		return fmt.Errorf("killing remaining processes: %w", err)
	}
	// Retry varlatchd.lock probe briefly in case the kernel is still tearing
	// down file descriptors from SIGKILL.
	var lockErr error
	for attempt := 0; attempt < 20; attempt++ {
		lockErr = m.engine.VerifyDataLockFree()
		if lockErr == nil {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if lockErr != nil {
		return fmt.Errorf("verifying varlatchd.lock released after stop: %w", lockErr)
	}
	if m.health != nil {
		m.health.Update(func(r *HealthReport) {
			r.PID = 0
			r.Child.PID = 0
			r.Child.State = "none"
			r.Child.Healthy = false
			r.Child.ChannelActive = false
		})
	}
	return nil
}

func (m *opMachine) updateServingHealth(rec *Record, child childHandle, rep launcherchan.ReadyReport) {
	if m.health == nil {
		return
	}
	now := m.nowRFC3339()
	m.health.SetOperation(nil, rec)
	m.health.Update(func(r *HealthReport) {
		r.Healthy = rep.Healthy
		r.State = "serving"
		r.Refusal = nil
		if child != nil {
			r.PID = child.PID()
			r.Child.PID = child.PID()
		}
		r.Child.State = "serving"
		r.Child.Version = rep.Version
		r.Child.SchemaVersion = rep.SchemaVersion
		r.Child.ChannelActive = true
		r.Child.Healthy = rep.Healthy
		r.Child.HealthDetail = "ok"
		r.Child.LastCheckAt = now
		if rec != nil && rec.Current != nil {
			r.Signed = rec.Current.Verification.Signed
			r.Unsigned = !rec.Current.Verification.Signed
		}
	})
}

func (m *opMachine) markInterrupted(rec *Record, child childHandle) {
	if child != nil {
		child.Stop(m.paths.StopGrace)
	}
	if rec != nil && rec.Operation != nil {
		next := cloneRecord(rec)
		next.Operation.Interrupted = true
		_ = m.writeRecord(next)
		*rec = *next
	}
}

func generateOpID() (string, error) {
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(b[:]), nil
}

// StartUpgradeRequest describes a validated upgrade trigger (from dev-op in L2b,
// or from a claimed request in L3).
type StartUpgradeRequest struct {
	OperationID   string // optional; generated if empty
	RequestID     string
	RequestSHA256 string
	ReleaseDir    string // directory containing release files (inside RuntimeDir in L2b)
}

// StartRollbackRequest describes a fast-path rollback trigger.
type StartRollbackRequest struct {
	OperationID   string // optional; generated if empty
	RequestID     string
	RequestSHA256 string
}

// RunUpgrade executes ADR-0076 Decision 6 steps 4-11 for a bounded forward
// upgrade, returning the serving child handle (either the committed target or
// the restored `from` child after undo) and the updated record.
//
// Caller holds NO operation.lock; RunUpgrade acquires it exclusively for the
// whole operation and releases it before returning.
func (m *opMachine) RunUpgrade(ctx context.Context, currentChild childHandle, req StartUpgradeRequest) (childHandle, *Record, error) {
	opLock, err := acquireExclusiveOpLock(m.paths.RuntimeDir)
	if err != nil {
		return currentChild, nil, fmt.Errorf("taking exclusive operation lock: %w", err)
	}
	var unlockOnce sync.Once
	unlockOp := func() {
		unlockOnce.Do(func() { _ = opLock.Close() })
	}
	m.unlockOp = unlockOp
	defer func() {
		m.unlockOp = nil
		unlockOp()
	}()

	rec, recErr := readRecord(m.paths.RuntimeDir, m.paths.LauncherVersion)
	if recErr != nil {
		return currentChild, nil, fmt.Errorf("reading record: %w", recErr)
	}
	if rec == nil || rec.Current == nil {
		return currentChild, nil, errors.New("no adopted record in runtime volume")
	}
	if rec.Operation != nil {
		return currentChild, rec, fmt.Errorf("operation %s is already active (phase %s)", rec.Operation.ID, rec.Operation.Phase)
	}

	opID := req.OperationID
	if opID == "" {
		opID, err = generateOpID()
		if err != nil {
			return currentChild, rec, fmt.Errorf("generating operation id: %w", err)
		}
	}
	if hasSeenOperation(rec, opID) {
		return currentChild, rec, fmt.Errorf("operation id %s has already been executed", opID)
	}
	if hasSeenRequest(rec, req.RequestID, req.RequestSHA256) {
		return currentChild, rec, fmt.Errorf("request %s has already been processed", req.RequestID)
	}

	// Verify the target release directory before recording claim (role must be
	// RoleRelease / SHA256SUMS, never SEED-SHA256SUMS).
	targetVer, err := verifyStagedReleaseDir(m.paths, req.ReleaseDir, "")
	if err != nil {
		return currentChild, rec, fmt.Errorf("verifying target release: %w", err)
	}

	// Record PhaseClaimed.
	now := m.nowRFC3339()
	op := &Operation{
		ID:              opID,
		Kind:            OpKindUpgrade,
		RequestID:       req.RequestID,
		RequestSHA256:   req.RequestSHA256,
		From:            rec.Current.Version,
		To:              targetVer.version,
		Class:           OpClassBounded,
		EngineJournalID: opID,
		Phase:           PhaseClaimed,
		StartedAt:       now,
		PhaseStartedAt:  now,
	}
	next := cloneRecord(rec)
	next.Operation = op
	if err := m.writeRecord(next); err != nil {
		return currentChild, rec, fmt.Errorf("recording claimed operation: %w", err)
	}
	rec = next
	if err := m.maybeCrash("claimed"); err != nil {
		return currentChild, rec, err
	}
	if err := m.maybeDelay(ctx, PhaseClaimed); err != nil {
		m.markInterrupted(rec, currentChild)
		return nil, rec, errOpInterrupted
	}

	// Helper for clean refusal BEFORE PhaseStopping: nothing was stopped,
	// currentChild keeps serving, clear rec.Operation.
	refuseBeforeStop := func(cause error) (childHandle, *Record, error) {
		cleared := cloneRecord(rec)
		recordCompletedOperation(cleared, CompletedOperation{
			ID:            op.ID,
			Kind:          op.Kind,
			RequestID:     op.RequestID,
			RequestSHA256: op.RequestSHA256,
			From:          op.From,
			To:            op.To,
			Outcome:       "refused",
			Reason:        cause.Error(),
			FinishedAt:    m.nowRFC3339(),
		})
		cleared.Operation = nil
		_ = m.writeRecord(cleared)
		if m.health != nil {
			m.health.SetOperation(nil, cleared)
			m.health.Update(func(r *HealthReport) {
				r.State = "serving"
				r.Healthy = true
			})
		}
		return currentChild, cleared, cause
	}

	// --- Step 5: Verify and classify (while `from` still serves) ---
	if err := m.validateUpgradePreStop(ctx, rec, targetVer); err != nil {
		return refuseBeforeStop(err)
	}

	// Publish verified release into releases/<version>/.
	published, err := publishReleaseToRuntime(m.paths, req.ReleaseDir, targetVer)
	if err != nil {
		return refuseBeforeStop(fmt.Errorf("publishing target release: %w", err))
	}

	// Ask target binary for its schema version and verify it matches its signed
	// release.json (ADR-0076 Decision 6 step 5).
	targetSchemaSt, err := m.engine.SchemaStatus(ctx, published, rec.Floor)
	if err != nil {
		return refuseBeforeStop(fmt.Errorf("querying target binary schema status: %w", err))
	}
	if targetSchemaSt.Binary.SchemaVersion != targetVer.manifest.SchemaVersion {
		return refuseBeforeStop(fmt.Errorf("target binary reports schema %d, but signed release.json declares %d",
			targetSchemaSt.Binary.SchemaVersion, targetVer.manifest.SchemaVersion))
	}

	// Re-check gates under exclusive lock before stopping.
	if err := m.engine.CheckGates(m.now()); err != nil {
		return refuseBeforeStop(fmt.Errorf("pre-stop gate check failed: %w", err))
	}
	installedSt, err := m.engine.SchemaStatus(ctx, rec.Current, rec.Floor)
	if err != nil {
		return refuseBeforeStop(fmt.Errorf("checking installed schema status: %w", err))
	}
	if err := m.checkOpenKEKRotation(installedSt); err != nil {
		return refuseBeforeStop(err)
	}
	if installedSt.Database == nil {
		return refuseBeforeStop(errors.New("no database found in data directory"))
	}
	if targetVer.manifest.SchemaVersion < installedSt.Database.SchemaVersion {
		return refuseBeforeStop(fmt.Errorf("target schema %d is below database schema %d",
			targetVer.manifest.SchemaVersion, installedSt.Database.SchemaVersion))
	}
	if !targetVer.manifest.Declaration.SafeFor(rec.Current.Version, installedSt.Binary.SchemaVersion) {
		return refuseBeforeStop(fmt.Errorf("upgrade %s -> %s is not rollback-safe (irreversible steps require ADR-0076 L4 approval)",
			rec.Current.Version, targetVer.version))
	}
	if ends, err := m.engine.CheckMigrationWindowEnded(targetVer.manifest.EndsRollbackWindow(), m.now()); err != nil {
		return refuseBeforeStop(fmt.Errorf("checking migration rollback window: %w", err))
	} else if ends {
		return refuseBeforeStop(fmt.Errorf("upgrade %s -> %s ends an open migration rollback window (irreversible)", rec.Current.Version, targetVer.version))
	}

	// Record PhaseVerified with published target metadata.
	next = cloneRecord(rec)
	next.Operation.ToRelease = published
	next.Operation.ToSchemaVersion = targetVer.manifest.SchemaVersion
	next.Operation.Phase = PhaseVerified
	next.Operation.PhaseStartedAt = m.nowRFC3339()
	if err := m.writeRecord(next); err != nil {
		return refuseBeforeStop(fmt.Errorf("recording verified phase: %w", err))
	}
	rec = next
	if err := m.maybeCrash("verified"); err != nil {
		return currentChild, rec, err
	}
	if err := m.maybeDelay(ctx, PhaseVerified); err != nil {
		m.markInterrupted(rec, currentChild)
		return nil, rec, errOpInterrupted
	}

	// --- Step 7: Stop ---
	if err := m.setPhase(rec, PhaseStopping); err != nil {
		return currentChild, rec, fmt.Errorf("recording stopping phase: %w", err)
	}
	if err := m.maybeCrash("stopping"); err != nil {
		return currentChild, rec, err
	}
	if err := m.maybeDelay(ctx, PhaseStopping); err != nil {
		m.markInterrupted(rec, currentChild)
		return nil, rec, errOpInterrupted
	}
	if err := m.stopActiveChild(currentChild); err != nil {
		child, urec, uerr := m.undoOperation(ctx, rec, nil, "stop failed: "+err.Error(), false)
		if uerr != nil {
			return child, urec, uerr
		}
		return child, urec, fmt.Errorf("upgrade aborted during stop: %w", err)
	}
	currentChild = nil

	if err := m.setPhase(rec, PhaseStopped); err != nil {
		child, urec, uerr := m.undoOperation(ctx, rec, nil, "recording stopped phase failed: "+err.Error(), false)
		if uerr != nil {
			return child, urec, uerr
		}
		return child, urec, err
	}
	if err := m.maybeCrash("stopped"); err != nil {
		return nil, rec, err
	}
	if err := m.maybeDelay(ctx, PhaseStopped); err != nil {
		m.markInterrupted(rec, nil)
		return nil, rec, errOpInterrupted
	}

	// --- Step 8a: Offline recheck (Decision 6 step 8 & Decision 8) ---
	if err := m.offlineUpgradeRecheck(ctx, rec, targetVer.manifest); err != nil {
		child, urec, uerr := m.undoOperation(ctx, rec, nil, "offline recheck failed: "+err.Error(), false)
		if uerr != nil {
			return child, urec, uerr
		}
		return child, urec, fmt.Errorf("offline recheck failed (nothing changed): %w", err)
	}

	// --- Step 8b: Trusted offline snapshot (L2b->L3 seam) ---
	if _, err := m.engine.RunDataOp(ctx, rec.Current, rec.Floor, dataOpRequest{
		Op: "begin", DataDir: m.paths.DataDir, ID: rec.Operation.EngineJournalID, Crash: m.dataCrash,
	}); err != nil {
		if ctx.Err() != nil {
			m.markInterrupted(rec, nil)
			return nil, rec, errOpInterrupted
		}
		child, urec, uerr := m.undoOperation(ctx, rec, nil, "begin work dir failed: "+err.Error(), true)
		if uerr != nil {
			return child, urec, uerr
		}
		return child, urec, fmt.Errorf("preparing upgrade work directory: %w", err)
	}
	if m.snapshotter == nil {
		child, urec, uerr := m.undoOperation(ctx, rec, nil, "snapshotter not configured", true)
		if uerr != nil {
			return child, urec, uerr
		}
		return child, urec, errors.New("snapshotter not configured")
	}
	snap, err := m.snapshotter.TakeSnapshot(ctx, rec.Current, rec.Floor, rec.Operation)
	if err != nil {
		if ctx.Err() != nil {
			m.markInterrupted(rec, nil)
			return nil, rec, errOpInterrupted
		}
		child, urec, uerr := m.undoOperation(ctx, rec, nil, "snapshot failed: "+err.Error(), true)
		if uerr != nil {
			return child, urec, uerr
		}
		return child, urec, fmt.Errorf("offline snapshot failed: %w", err)
	}
	next = cloneRecord(rec)
	next.Operation.SnapshotArchiveID = snap.ArchiveID
	next.Operation.SnapshotSHA256 = snap.SHA256
	next.Operation.SnapshotNote = snap.Note
	next.Operation.Phase = PhaseBackedUp
	next.Operation.PhaseStartedAt = m.nowRFC3339()
	if err := m.writeRecord(next); err != nil {
		child, urec, uerr := m.undoOperation(ctx, rec, nil, "recording backed-up phase failed: "+err.Error(), true)
		if uerr != nil {
			return child, urec, uerr
		}
		return child, urec, err
	}
	rec = next
	if err := m.maybeCrash("backed-up"); err != nil {
		return nil, rec, err
	}
	if err := m.maybeDelay(ctx, PhaseBackedUp); err != nil {
		m.markInterrupted(rec, nil)
		return nil, rec, errOpInterrupted
	}

	// --- Step 8c: Data steps (copy-database, schema-upgrade, settle, keep-original, swap) ---
	workRel := filepath.Join("upgrades", rec.Operation.EngineJournalID)
	copyDBRel := filepath.Join(workRel, "db", "varlatch.db")
	copyWALRel := filepath.Join(workRel, "db", "varlatch.db-wal")
	origDBRel := filepath.Join(workRel, "original", "varlatch.db")
	origWALRel := filepath.Join(workRel, "original", "varlatch.db-wal")

	// 1. copy-database
	inputs := m.engine.HashDataFiles("varlatch.db", "varlatch.db-wal")
	if err := m.recordDataStepIntent(rec, "copy-database", inputs, false, ""); err != nil {
		child, urec, uerr := m.undoOperation(ctx, rec, nil, "recording copy-database intent: "+err.Error(), true)
		if uerr != nil {
			return child, urec, uerr
		}
		return child, urec, err
	}
	if _, err := m.engine.RunDataOp(ctx, rec.Current, rec.Floor, dataOpRequest{
		Op: "copy-database", DataDir: m.paths.DataDir, ID: rec.Operation.EngineJournalID, Crash: m.dataCrash,
	}); err != nil {
		if errors.Is(err, errSimulatedCrash) {
			return nil, rec, err
		}
		if ctx.Err() != nil {
			m.markInterrupted(rec, nil)
			return nil, rec, errOpInterrupted
		}
		_ = m.recordDataStepResult(rec, nil, err, "")
		child, urec, uerr := m.undoOperation(ctx, rec, nil, "copy-database failed: "+err.Error(), true)
		if uerr != nil {
			return child, urec, uerr
		}
		return child, urec, fmt.Errorf("copy-database failed: %w", err)
	}
	outputs := m.engine.HashDataFiles(copyDBRel, copyWALRel)
	if err := m.recordDataStepResult(rec, outputs, nil, ""); err != nil {
		child, urec, uerr := m.undoOperation(ctx, rec, nil, "recording copy-database result: "+err.Error(), true)
		if uerr != nil {
			return child, urec, uerr
		}
		return child, urec, err
	}
	if err := m.maybeCrash("copy-database"); err != nil {
		return nil, rec, err
	}

	// 2. schema-upgrade on the copy using the target's verified varlatchd
	inputs = m.engine.HashDataFiles(copyDBRel, copyWALRel)
	if err := m.recordDataStepIntent(rec, "schema-upgrade", inputs, false, ""); err != nil {
		child, urec, uerr := m.undoOperation(ctx, rec, nil, "recording schema-upgrade intent: "+err.Error(), true)
		if uerr != nil {
			return child, urec, uerr
		}
		return child, urec, err
	}
	copyDBAbs := filepath.Join(m.paths.DataDir, copyDBRel)
	gotSchema, err := m.engine.SchemaUpgradeCopy(ctx, rec.Operation.ToRelease, rec.Floor, copyDBAbs)
	if err != nil {
		if ctx.Err() != nil {
			m.markInterrupted(rec, nil)
			return nil, rec, errOpInterrupted
		}
		_ = m.recordDataStepResult(rec, nil, err, "")
		child, urec, uerr := m.undoOperation(ctx, rec, nil, "schema-upgrade failed: "+err.Error(), true)
		if uerr != nil {
			return child, urec, uerr
		}
		return child, urec, fmt.Errorf("schema upgrade of copy failed: %w", err)
	}
	if gotSchema != rec.Operation.ToSchemaVersion {
		mismatchErr := fmt.Errorf("upgraded copy schema %d does not match target manifest schema %d", gotSchema, rec.Operation.ToSchemaVersion)
		_ = m.recordDataStepResult(rec, nil, mismatchErr, "")
		child, urec, uerr := m.undoOperation(ctx, rec, nil, mismatchErr.Error(), true)
		if uerr != nil {
			return child, urec, uerr
		}
		return child, urec, mismatchErr
	}
	outputs = m.engine.HashDataFiles(copyDBRel, copyWALRel)
	if err := m.recordDataStepResult(rec, outputs, nil, ""); err != nil {
		child, urec, uerr := m.undoOperation(ctx, rec, nil, "recording schema-upgrade result: "+err.Error(), true)
		if uerr != nil {
			return child, urec, uerr
		}
		return child, urec, err
	}
	if err := m.maybeCrash("schema-upgrade"); err != nil {
		return nil, rec, err
	}

	// 3. settle
	inputs = m.engine.HashDataFiles(copyDBRel, copyWALRel)
	if err := m.recordDataStepIntent(rec, "settle", inputs, false, ""); err != nil {
		child, urec, uerr := m.undoOperation(ctx, rec, nil, "recording settle intent: "+err.Error(), true)
		if uerr != nil {
			return child, urec, uerr
		}
		return child, urec, err
	}
	if _, err := m.engine.RunDataOp(ctx, rec.Current, rec.Floor, dataOpRequest{
		Op: "settle", DataDir: m.paths.DataDir, ID: rec.Operation.EngineJournalID, Crash: m.dataCrash,
	}); err != nil {
		if errors.Is(err, errSimulatedCrash) {
			return nil, rec, err
		}
		if ctx.Err() != nil {
			m.markInterrupted(rec, nil)
			return nil, rec, errOpInterrupted
		}
		_ = m.recordDataStepResult(rec, nil, err, "")
		child, urec, uerr := m.undoOperation(ctx, rec, nil, "settle failed: "+err.Error(), true)
		if uerr != nil {
			return child, urec, uerr
		}
		return child, urec, fmt.Errorf("settle failed: %w", err)
	}
	outputs = m.engine.HashDataFiles(copyDBRel)
	if err := m.recordDataStepResult(rec, outputs, nil, PhaseCopied); err != nil {
		child, urec, uerr := m.undoOperation(ctx, rec, nil, "recording settle result: "+err.Error(), true)
		if uerr != nil {
			return child, urec, uerr
		}
		return child, urec, err
	}
	if err := m.maybeCrash("copied"); err != nil {
		return nil, rec, err
	}

	// 4. keep-original
	inputs = m.engine.HashDataFiles("varlatch.db", "varlatch.db-wal")
	if err := m.recordDataStepIntent(rec, "keep-original", inputs, false, ""); err != nil {
		child, urec, uerr := m.undoOperation(ctx, rec, nil, "recording keep-original intent: "+err.Error(), true)
		if uerr != nil {
			return child, urec, uerr
		}
		return child, urec, err
	}
	if _, err := m.engine.RunDataOp(ctx, rec.Current, rec.Floor, dataOpRequest{
		Op: "keep-original", DataDir: m.paths.DataDir, ID: rec.Operation.EngineJournalID, Crash: m.dataCrash,
	}); err != nil {
		if errors.Is(err, errSimulatedCrash) {
			return nil, rec, err
		}
		if ctx.Err() != nil {
			m.markInterrupted(rec, nil)
			return nil, rec, errOpInterrupted
		}
		_ = m.recordDataStepResult(rec, nil, err, "")
		child, urec, uerr := m.undoOperation(ctx, rec, nil, "keep-original failed: "+err.Error(), true)
		if uerr != nil {
			return child, urec, uerr
		}
		return child, urec, fmt.Errorf("keep-original failed: %w", err)
	}
	outputs = m.engine.HashDataFiles(origDBRel, origWALRel)
	if err := m.recordDataStepResult(rec, outputs, nil, PhaseKept); err != nil {
		child, urec, uerr := m.undoOperation(ctx, rec, nil, "recording keep-original result: "+err.Error(), true)
		if uerr != nil {
			return child, urec, uerr
		}
		return child, urec, err
	}
	if err := m.maybeCrash("kept"); err != nil {
		return nil, rec, err
	}

	// 5. swap — DURABLE SWAP INTENT recorded BEFORE swap runs!
	// Once swapIntent=true is durable, recovery NEVER re-runs swap; it runs put-back.
	inputs = m.engine.HashDataFiles(copyDBRel, origDBRel, origWALRel)
	if err := m.recordDataStepIntent(rec, "swap", inputs, true, PhaseSwapIntent); err != nil {
		child, urec, uerr := m.undoOperation(ctx, rec, nil, "recording swap intent: "+err.Error(), true)
		if uerr != nil {
			return child, urec, uerr
		}
		return child, urec, err
	}
	if err := m.maybeCrash("swap-intent"); err != nil {
		return nil, rec, err
	}
	if err := m.maybeDelay(ctx, PhaseSwapIntent); err != nil {
		m.markInterrupted(rec, nil)
		return nil, rec, errOpInterrupted
	}
	if _, err := m.engine.RunDataOp(ctx, rec.Current, rec.Floor, dataOpRequest{
		Op: "swap", DataDir: m.paths.DataDir, ID: rec.Operation.EngineJournalID, Crash: m.dataCrash,
	}); err != nil {
		if errors.Is(err, errSimulatedCrash) {
			return nil, rec, err
		}
		if ctx.Err() != nil {
			m.markInterrupted(rec, nil)
			return nil, rec, errOpInterrupted
		}
		_ = m.recordDataStepResult(rec, nil, err, "")
		child, urec, uerr := m.undoOperation(ctx, rec, nil, "swap failed: "+err.Error(), true)
		if uerr != nil {
			return child, urec, uerr
		}
		return child, urec, fmt.Errorf("swap failed: %w", err)
	}
	outputs = m.engine.HashDataFiles("varlatch.db")
	if err := m.recordDataStepResult(rec, outputs, nil, PhaseSwapped); err != nil {
		child, urec, uerr := m.undoOperation(ctx, rec, nil, "recording swap result: "+err.Error(), true)
		if uerr != nil {
			return child, urec, uerr
		}
		return child, urec, err
	}
	if err := m.maybeCrash("swapped"); err != nil {
		return nil, rec, err
	}

	// --- Steps 9-10: Held start, single commit write, open & cleanup ---
	return m.heldStartAndCommit(ctx, rec)
}

// RunRollback executes ADR-0076 Decision 6 "Rollback" fast-path mechanics:
// when previous exists, rollback checks pass, and previous opens the database
// as it is: stop, start previous held, check, commit (current=previous,
// previous empty). Never restores a database.
func (m *opMachine) RunRollback(ctx context.Context, currentChild childHandle, req StartRollbackRequest) (childHandle, *Record, error) {
	opLock, err := acquireExclusiveOpLock(m.paths.RuntimeDir)
	if err != nil {
		return currentChild, nil, fmt.Errorf("taking exclusive operation lock: %w", err)
	}
	var unlockOnce sync.Once
	unlockOp := func() {
		unlockOnce.Do(func() { _ = opLock.Close() })
	}
	m.unlockOp = unlockOp
	defer func() {
		m.unlockOp = nil
		unlockOp()
	}()

	rec, recErr := readRecord(m.paths.RuntimeDir, m.paths.LauncherVersion)
	if recErr != nil {
		return currentChild, nil, fmt.Errorf("reading record: %w", recErr)
	}
	if rec == nil || rec.Current == nil {
		return currentChild, nil, errors.New("no adopted record in runtime volume")
	}
	if rec.Operation != nil {
		return currentChild, rec, fmt.Errorf("operation %s is already active (phase %s)", rec.Operation.ID, rec.Operation.Phase)
	}
	if rec.Previous == nil {
		return currentChild, rec, m.rollbackRefusalWithSnapshot(rec, "no previous release is recorded")
	}
	prev := rec.Previous

	// Enforce floor on previous (Decision 3: never run below floor, not as previous).
	if cmp, ok := release.CompareVersions(prev.Version, rec.Floor); !ok || cmp < 0 {
		return currentChild, rec, m.rollbackRefusalWithSnapshot(rec, fmt.Sprintf("previous release %s is below floor %s", prev.Version, rec.Floor))
	}
	if hasUndone(rec, prev.Version) {
		return currentChild, rec, fmt.Errorf("previous release %s is in undone; run `launcher clear-undone %s` first", prev.Version, prev.Version)
	}

	opID := req.OperationID
	if opID == "" {
		opID, err = generateOpID()
		if err != nil {
			return currentChild, rec, fmt.Errorf("generating operation id: %w", err)
		}
	}
	if hasSeenOperation(rec, opID) {
		return currentChild, rec, fmt.Errorf("operation id %s has already been executed", opID)
	}
	if hasSeenRequest(rec, req.RequestID, req.RequestSHA256) {
		return currentChild, rec, fmt.Errorf("request %s has already been processed", req.RequestID)
	}

	// Verify both current and previous releases and check rollback-safety declaration.
	curVer, err := verifyRecordedReleaseByMeta(m.paths, rec.Current, rec.Floor, "")
	if err != nil {
		return currentChild, rec, fmt.Errorf("verifying current release: %w", err)
	}
	prevVer, err := verifyRecordedReleaseByMeta(m.paths, prev, rec.Floor, "")
	if err != nil {
		return currentChild, rec, m.rollbackRefusalWithSnapshot(rec, fmt.Sprintf("previous release %s failed verification: %v", prev.Version, err))
	}
	if !curVer.manifest.Declaration.DeclaredFor(prev.Version) {
		return currentChild, rec, m.rollbackRefusalWithSnapshot(rec, fmt.Sprintf("%s's release.json does not declare itself rollback-safe for %s", rec.Current.Version, prev.Version))
	}

	// Pre-stop gates and schema/identity checks (Decision 8 / rollback.go).
	if err := m.engine.CheckGates(m.now()); err != nil {
		return currentChild, rec, fmt.Errorf("pre-stop gate check failed: %w", err)
	}
	prevSt, err := m.engine.SchemaStatus(ctx, prev, rec.Floor)
	if err != nil {
		return currentChild, rec, fmt.Errorf("checking previous release schema status: %w", err)
	}
	if prevSt.Database == nil || !prevSt.Opens {
		return currentChild, rec, m.rollbackRefusalWithSnapshot(rec, fmt.Sprintf("previous release %s cannot open the database as it is", prev.Version))
	}
	if err := m.checkOpenKEKRotation(prevSt); err != nil {
		return currentChild, rec, err
	}
	preID, err := m.engine.SchemaIdentity(ctx, rec.Current, rec.Floor, filepath.Join(m.paths.DataDir, "varlatch.db"))
	if err != nil {
		return currentChild, rec, fmt.Errorf("checking database identity: %w", err)
	}
	if err := m.checkIdentityGates(preID, prev.Version, rec.Current.Version); err != nil {
		return currentChild, rec, err
	}

	// Record claimed -> verified.
	now := m.nowRFC3339()
	prevCopy := *prev
	op := &Operation{
		ID:              opID,
		Kind:            OpKindRollback,
		RequestID:       req.RequestID,
		RequestSHA256:   req.RequestSHA256,
		From:            rec.Current.Version,
		To:              prev.Version,
		ToRelease:       &prevCopy,
		ToSchemaVersion: prevVer.manifest.SchemaVersion,
		Class:           OpClassBounded,
		EngineJournalID: opID,
		Phase:           PhaseVerified,
		StartedAt:       now,
		PhaseStartedAt:  now,
	}
	next := cloneRecord(rec)
	next.Operation = op
	if err := m.writeRecord(next); err != nil {
		return currentChild, rec, fmt.Errorf("recording rollback operation: %w", err)
	}
	rec = next
	if err := m.maybeCrash("verified"); err != nil {
		return currentChild, rec, err
	}

	// --- Step 7: Stop ---
	if err := m.setPhase(rec, PhaseStopping); err != nil {
		return currentChild, rec, err
	}
	if err := m.maybeCrash("stopping"); err != nil {
		return currentChild, rec, err
	}
	if err := m.stopActiveChild(currentChild); err != nil {
		child, urec, uerr := m.undoOperation(ctx, rec, nil, "stop failed: "+err.Error(), false)
		if uerr != nil {
			return child, urec, uerr
		}
		return child, urec, fmt.Errorf("rollback aborted during stop: %w", err)
	}
	currentChild = nil

	if err := m.setPhase(rec, PhaseStopped); err != nil {
		child, urec, uerr := m.undoOperation(ctx, rec, nil, "recording stopped phase: "+err.Error(), false)
		if uerr != nil {
			return child, urec, uerr
		}
		return child, urec, err
	}
	if err := m.maybeCrash("stopped"); err != nil {
		return nil, rec, err
	}

	// --- Step 8: Offline recheck (sameDatabase, opens, gates, limitedBindings) ---
	if err := m.offlineRollbackRecheck(ctx, rec, prev, preID); err != nil {
		child, urec, uerr := m.undoOperation(ctx, rec, nil, "offline rollback recheck failed: "+err.Error(), false)
		if uerr != nil {
			return child, urec, uerr
		}
		return child, urec, fmt.Errorf("rollback refused after stop (nothing changed): %w", err)
	}

	// Fast-path rollback never modifies or restores the database; go directly
	// to held start of `previous` and single commit write.
	return m.heldStartAndCommit(ctx, rec)
}

func (m *opMachine) rollbackRefusalWithSnapshot(rec *Record, reason string) error {
	msg := fmt.Sprintf("fast-path rollback refused (%s); the launcher never restores a database automatically", reason)
	if rec != nil && rec.LastOperation != nil && rec.LastOperation.SnapshotArchiveID != "" {
		msg += fmt.Sprintf(". Restore the pre-upgrade snapshot archive %s (SHA-256 %s, kept at %s) with `varlatchd admin backup restore`",
			rec.LastOperation.SnapshotArchiveID,
			rec.LastOperation.SnapshotSHA256,
			filepath.Join(m.paths.RuntimeDir, "snapshots", rec.LastOperation.ID, "snapshot.vltbak"),
		)
	} else {
		msg += ". To go back, restore a backup archive with `varlatchd admin backup restore`"
	}
	return errors.New(msg)
}

func (m *opMachine) validateUpgradePreStop(ctx context.Context, rec *Record, target *verifiedSeed) error {
	_ = ctx
	if cmp, ok := release.CompareVersions(target.version, rec.Current.Version); !ok || cmp <= 0 {
		return fmt.Errorf("target version %s is not newer than current %s", target.version, rec.Current.Version)
	}
	if release.Prerelease(target.version) && strings.TrimSpace(m.paths.getenv(envReleasesPrerelease)) != "1" {
		return fmt.Errorf("target %s is a prerelease; set %s=1 to allow prereleases", target.version, envReleasesPrerelease)
	}
	if cmp, ok := release.CompareVersions(target.version, rec.Floor); !ok || cmp < 0 {
		return fmt.Errorf("target %s is below floor %s", target.version, rec.Floor)
	}
	if hasUndone(rec, target.version) {
		return fmt.Errorf("target %s was previously undone; clear it with `launcher clear-undone %s` or upgrade to a newer release", target.version, target.version)
	}
	if !target.manifest.Declaration.DeclaredFor(rec.Current.Version) {
		return fmt.Errorf("target %s does not declare itself rollback-safe for %s (irreversible steps require ADR-0076 L4 approval)", target.version, rec.Current.Version)
	}
	return nil
}

func (m *opMachine) offlineUpgradeRecheck(ctx context.Context, rec *Record, targetManifest release.Manifest) error {
	if err := m.engine.CheckGates(m.now()); err != nil {
		return err
	}
	instSt, err := m.engine.SchemaStatus(ctx, rec.Current, rec.Floor)
	if err != nil {
		return fmt.Errorf("installed schema status: %w", err)
	}
	if err := m.checkOpenKEKRotation(instSt); err != nil {
		return err
	}
	if instSt.Database == nil {
		return errors.New("database missing in data directory")
	}
	if !instSt.Opens || instSt.Database.SchemaVersion < instSt.Binary.SchemaVersion {
		return fmt.Errorf("installed %s (schema %d) cannot open database schema %d",
			rec.Current.Version, instSt.Binary.SchemaVersion, instSt.Database.SchemaVersion)
	}
	if targetManifest.SchemaVersion < instSt.Database.SchemaVersion {
		return fmt.Errorf("target schema %d is below database schema %d", targetManifest.SchemaVersion, instSt.Database.SchemaVersion)
	}
	targetSt, err := m.engine.SchemaStatus(ctx, rec.Operation.ToRelease, rec.Floor)
	if err != nil {
		return fmt.Errorf("target schema status: %w", err)
	}
	if targetSt.Binary.SchemaVersion != targetManifest.SchemaVersion {
		return fmt.Errorf("target binary schema %d does not match manifest %d", targetSt.Binary.SchemaVersion, targetManifest.SchemaVersion)
	}
	if ends, err := m.engine.CheckMigrationWindowEnded(targetManifest.EndsRollbackWindow(), m.now()); err != nil {
		return err
	} else if ends {
		return errors.New("upgrade ends an open migration rollback window")
	}
	sizeRes, err := m.engine.RunDataOp(ctx, rec.Current, rec.Floor, dataOpRequest{Op: "size", DataDir: m.paths.DataDir})
	if err != nil {
		return fmt.Errorf("measuring database size: %w", err)
	}
	if err := m.engine.CheckSpace(sizeRes.Bytes); err != nil {
		return err
	}
	return nil
}

func (m *opMachine) offlineRollbackRecheck(ctx context.Context, rec *Record, prev *RecordedRelease, preID schemaIdentityReport) error {
	if err := m.engine.CheckGates(m.now()); err != nil {
		return err
	}
	prevSt, err := m.engine.SchemaStatus(ctx, prev, rec.Floor)
	if err != nil {
		return fmt.Errorf("previous release schema status: %w", err)
	}
	if prevSt.Database == nil || !prevSt.Opens {
		return fmt.Errorf("previous release %s no longer opens the database as it is", prev.Version)
	}
	if err := m.checkOpenKEKRotation(prevSt); err != nil {
		return err
	}
	nowID, err := m.engine.SchemaIdentity(ctx, rec.Current, rec.Floor, filepath.Join(m.paths.DataDir, "varlatch.db"))
	if err != nil {
		return fmt.Errorf("database identity: %w", err)
	}
	if preID.Installation != "" && (nowID.Installation != preID.Installation || nowID.History < preID.History) {
		return fmt.Errorf("database changed unexpectedly during stop (installation %q history %d vs %q %d)",
			nowID.Installation, nowID.History, preID.Installation, preID.History)
	}
	return m.checkIdentityGates(nowID, prev.Version, rec.Current.Version)
}

// heldStartAndCommit implements ADR-0076 Decision 6 steps 9-10:
// start target held, check report within held deadline, perform the SINGLE
// atomic commit write, open target, and run cleanup.
func (m *opMachine) heldStartAndCommit(ctx context.Context, rec *Record) (childHandle, *Record, error) {
	if err := m.setPhase(rec, PhaseHeld); err != nil {
		child, urec, uerr := m.undoOperation(ctx, rec, nil, "recording held phase: "+err.Error(), true)
		if uerr != nil {
			return child, urec, uerr
		}
		return child, urec, err
	}
	if err := m.maybeCrash("held"); err != nil {
		return nil, rec, err
	}

	targetChild, err := m.starter.StartHeld(rec.Operation.ToRelease, rec.Floor, rec.Operation.ToSchemaVersion, true)
	if err != nil {
		child, urec, uerr := m.undoOperation(ctx, rec, nil, "starting target held failed: "+err.Error(), true)
		if uerr != nil {
			return child, urec, uerr
		}
		return child, urec, fmt.Errorf("starting target %s held: %w", rec.Operation.To, err)
	}

	if m.health != nil {
		m.health.Update(func(r *HealthReport) {
			r.PID = targetChild.PID()
			r.Child.PID = targetChild.PID()
			r.Child.State = "held"
			r.Child.Version = rec.Operation.To
			r.Child.Healthy = false
		})
	}

	heldCtx, cancel := context.WithTimeout(ctx, m.deadlines().Held)
	rep, err := targetChild.WaitReady(heldCtx)
	cancel()
	if err != nil {
		if ctx.Err() != nil {
			m.markInterrupted(rec, targetChild)
			return nil, rec, errOpInterrupted
		}
		child, urec, uerr := m.undoOperation(ctx, rec, targetChild, "target held check failed: "+err.Error(), true)
		if uerr != nil {
			return child, urec, uerr
		}
		return child, urec, fmt.Errorf("target %s held check failed: %w", rec.Operation.To, err)
	}

	// Optional UNSIGNED-only delay while held so real-image tests can send
	// `docker stop` deterministically during the held phase.
	if err := m.maybeDelay(ctx, PhaseHeld); err != nil {
		m.markInterrupted(rec, targetChild)
		return nil, rec, errOpInterrupted
	}
	if err := m.maybeCrash("held-ready"); err != nil {
		return targetChild, rec, err
	}

	// --- Step 10: SINGLE COMMIT POINT (ADR-0076 Decision 5) ---
	// current, previous, their hashes, the raised floor, and phase=committed
	// change together in this one atomic write.
	newFloor, err := computeFloor(rec.Floor, m.paths.MinFloor)
	if err != nil {
		child, urec, uerr := m.undoOperation(ctx, rec, targetChild, "computing floor: "+err.Error(), true)
		if uerr != nil {
			return child, urec, uerr
		}
		return child, urec, err
	}
	if rec.Operation.ToSecurityFloor != "" {
		newFloor, err = computeFloor(newFloor, rec.Operation.ToSecurityFloor)
		if err != nil {
			child, urec, uerr := m.undoOperation(ctx, rec, targetChild, "computing security floor: "+err.Error(), true)
			if uerr != nil {
				return child, urec, uerr
			}
			return child, urec, err
		}
	}

	committed := cloneRecord(rec)
	if rec.Operation.Kind == OpKindRollback {
		committed.Previous = nil
	} else {
		prevCopy := *rec.Current
		committed.Previous = &prevCopy
	}
	toCopy := *rec.Operation.ToRelease
	committed.Current = &toCopy
	committed.Floor = newFloor
	committed.Operation.Phase = PhaseCommitted
	committed.Operation.PhaseStartedAt = m.nowRFC3339()

	if err := m.writeRecord(committed); err != nil {
		// Commit write did not land: rec is still uncommitted, so undo cleanly.
		child, urec, uerr := m.undoOperation(ctx, rec, targetChild, "commit record write failed: "+err.Error(), true)
		if uerr != nil {
			return child, urec, uerr
		}
		return child, urec, fmt.Errorf("commit record write failed: %w", err)
	}
	rec = committed
	m.log.Info("committed operation",
		"id", rec.Operation.ID,
		"kind", rec.Operation.Kind,
		"from", rec.Operation.From,
		"to", rec.Operation.To,
		"floor", rec.Floor,
	)
	if err := m.maybeCrash("committed"); err != nil {
		return targetChild, rec, err
	}

	return m.finishCommitted(ctx, rec, targetChild, &rep)
}

// finishCommitted completes a committed operation: opens the target child (or
// starts and opens it on recovery at start), cleans up database copies, prunes
// retained releases/snapshots/claims/upgrades, and clears rec.Operation.
func (m *opMachine) finishCommitted(ctx context.Context, rec *Record, child childHandle, readyRep *launcherchan.ReadyReport) (childHandle, *Record, error) {
	if child == nil {
		// Recovery at start from PhaseCommitted: start rec.Current held and check it.
		var err error
		child, err = m.starter.StartHeld(rec.Current, rec.Floor, rec.Operation.ToSchemaVersion, true)
		if err != nil {
			return nil, rec, fmt.Errorf("starting committed release %s: %w", rec.Current.Version, err)
		}
		heldCtx, cancel := context.WithTimeout(ctx, m.deadlines().Held)
		rep, rerr := child.WaitReady(heldCtx)
		cancel()
		if rerr != nil {
			child.Stop(m.paths.StopGrace)
			return nil, rec, fmt.Errorf("committed release %s failed ready check: %w", rec.Current.Version, rerr)
		}
		readyRep = &rep
	}

	if err := child.Open(); err != nil {
		return child, rec, fmt.Errorf("sending open to committed release %s: %w", rec.Current.Version, err)
	}

	// Best-effort cleanup of database copies and retention pruning (as on host).
	op := rec.Operation
	if op.Kind != OpKindRollback && op.EngineJournalID != "" {
		if _, cerr := m.engine.RunDataOp(ctx, rec.Current, rec.Floor, dataOpRequest{
			Op: "clean", DataDir: m.paths.DataDir, ID: op.EngineJournalID,
		}); cerr != nil {
			m.log.Warn("could not clean database copies after commit", "id", op.ID, "error", cerr)
		}
	}

	// Clear operation and record CompletedOperation.
	finished := cloneRecord(rec)
	recordCompletedOperation(finished, CompletedOperation{
		ID:                op.ID,
		Kind:              op.Kind,
		RequestID:         op.RequestID,
		RequestSHA256:     op.RequestSHA256,
		From:              op.From,
		To:                op.To,
		Outcome:           "committed",
		SnapshotArchiveID: op.SnapshotArchiveID,
		SnapshotSHA256:    op.SnapshotSHA256,
		FinishedAt:        m.nowRFC3339(),
	})
	finished.Operation = nil
	if err := m.writeRecord(finished); err != nil {
		m.log.Warn("committed release is serving, but clearing operation in record failed", "id", op.ID, "error", err)
	} else {
		rec = finished
	}

	// Prune releases/, snapshots/, claims/, and upgrades/ per Decision 6 "What is kept".
	pruneRuntimeRetention(m.paths.RuntimeDir, rec, m.seedVersion, m.now())
	keepIDs := []string{}
	if rec.LastOperation != nil && rec.LastOperation.ID != "" {
		keepIDs = append(keepIDs, rec.LastOperation.ID)
	}
	if _, perr := m.engine.RunDataOp(ctx, rec.Current, rec.Floor, dataOpRequest{
		Op: "prune", DataDir: m.paths.DataDir, Keep: keepIDs, Before: m.now().Add(-retentionAge),
	}); perr != nil {
		m.log.Warn("could not prune old upgrade directories", "error", perr)
	}

	if readyRep != nil {
		m.releaseOpLock()
		m.updateServingHealth(rec, child, *readyRep)
	}
	return child, rec, nil
}

// undoOperation implements ADR-0076 Decision 6 step 11:
//   - stop any running target child the same way as step 7;
//   - run put-back whenever a swap intent was recorded (never re-run swap);
//   - start `from` held, check it, record undo completion (adding `to` to
//     `undone`), open `from`, and then clean `upgrades/<id>/`;
//   - if undo cannot finish (full disk, missing original/, failed `from`
//     start), start NO child, keep `original/`, record `undo-blocked`, and
//     report what is in the way so the next start retries.
func (m *opMachine) undoOperation(ctx context.Context, rec *Record, runningChild childHandle, reason string, addToUndone bool) (childHandle, *Record, error) {
	// Undo must not inherit an expired/cancelled operation context (matches host upgrade.go).
	ctx = context.WithoutCancel(ctx)
	op := rec.Operation
	if op == nil {
		return nil, rec, errors.New("undo called with no operation in record")
	}

	block := func(blockErr error) (childHandle, *Record, error) {
		m.log.Error("operation undo is blocked; starting no child",
			"id", op.ID,
			"from", op.From,
			"to", op.To,
			"reason", reason,
			"blocked", blockErr.Error(),
		)
		next := cloneRecord(rec)
		next.Operation.Phase = PhaseUndoBlocked
		next.Operation.PhaseStartedAt = m.nowRFC3339()
		if next.Operation.UndoReason == "" {
			next.Operation.UndoReason = reason
		}
		next.Operation.BlockedReason = blockErr.Error()
		if werr := m.writeRecord(next); werr != nil {
			// Even if the runtime volume is full and the record write fails,
			// publish the blocked state to health/status and start NO child.
			m.log.Error("could not persist undo-blocked phase to record", "error", werr)
			if m.health != nil {
				m.health.SetOperation(next.Operation, rec)
			}
			return nil, rec, fmt.Errorf("%w: %s", errUndoBlocked, blockErr.Error())
		}
		rec = next
		return nil, rec, fmt.Errorf("%w: %s", errUndoBlocked, blockErr.Error())
	}

	// Step 1: PhaseUndoing + stop target the same way as step 7.
	next := cloneRecord(rec)
	next.Operation.Phase = PhaseUndoing
	next.Operation.PhaseStartedAt = m.nowRFC3339()
	if next.Operation.UndoReason == "" {
		next.Operation.UndoReason = reason
	}
	next.Operation.BlockedReason = ""
	if err := m.writeRecord(next); err != nil {
		return block(fmt.Errorf("recording undoing phase: %w", err))
	}
	rec = next
	op = rec.Operation
	if err := m.maybeCrash("undoing"); err != nil {
		return runningChild, rec, err
	}

	if err := m.stopActiveChild(runningChild); err != nil {
		return block(fmt.Errorf("stopping target during undo: %w", err))
	}
	runningChild = nil

	// Step 2: If a swap intent was ever recorded, run put-back (idempotent,
	// never consumes original/). Never re-run swap!
	if op.SwapIntent {
		if err := m.setPhase(rec, PhasePuttingBack); err != nil {
			return block(fmt.Errorf("recording putting-back phase: %w", err))
		}
		if _, err := m.engine.RunDataOp(ctx, rec.Current, rec.Floor, dataOpRequest{
			Op: "put-back", DataDir: m.paths.DataDir, ID: op.EngineJournalID, Crash: m.dataCrash,
		}); err != nil {
			if errors.Is(err, errSimulatedCrash) {
				return nil, rec, err
			}
			return block(fmt.Errorf("put-back failed: %w", err))
		}
		if err := m.setPhase(rec, PhasePutBack); err != nil {
			return block(fmt.Errorf("recording put-back phase: %w", err))
		}
		if err := m.maybeCrash("put-back"); err != nil {
			return nil, rec, err
		}
	}

	// Step 3: Start `from` (rec.Current) held and check it.
	if err := m.setPhase(rec, PhaseUndoHeld); err != nil {
		return block(fmt.Errorf("recording undo-held phase: %w", err))
	}
	if err := m.maybeCrash("undo-held"); err != nil {
		return nil, rec, err
	}

	fromChild, err := m.starter.StartHeld(rec.Current, rec.Floor, 0, true)
	if err != nil {
		return block(fmt.Errorf("starting previous release %s held during undo: %w", rec.Current.Version, err))
	}
	heldCtx, cancel := context.WithTimeout(ctx, m.deadlines().Held)
	rep, err := fromChild.WaitReady(heldCtx)
	cancel()
	if err != nil {
		fromChild.Stop(m.paths.StopGrace)
		return block(fmt.Errorf("previous release %s failed ready check during undo: %w", rec.Current.Version, err))
	}

	// Step 4: Record undo completion BEFORE removing original/ (invariant b).
	doneRec := cloneRecord(rec)
	if addToUndone {
		addUndone(doneRec, op.To)
	}
	recordCompletedOperation(doneRec, CompletedOperation{
		ID:                op.ID,
		Kind:              op.Kind,
		RequestID:         op.RequestID,
		RequestSHA256:     op.RequestSHA256,
		From:              op.From,
		To:                op.To,
		Outcome:           "undone",
		Reason:            op.UndoReason,
		SnapshotArchiveID: op.SnapshotArchiveID,
		SnapshotSHA256:    op.SnapshotSHA256,
		FinishedAt:        m.nowRFC3339(),
	})
	doneRec.Operation = nil
	if err := m.writeRecord(doneRec); err != nil {
		fromChild.Stop(m.paths.StopGrace)
		return block(fmt.Errorf("recording undo completion: %w", err))
	}
	rec = doneRec

	// Step 5: Open `from` and now clean `upgrades/<id>/` (safe since record says undo is complete).
	if err := fromChild.Open(); err != nil {
		fromChild.Stop(m.paths.StopGrace)
		return nil, rec, fmt.Errorf("opening %s after undo: %w", rec.Current.Version, err)
	}
	if op.EngineJournalID != "" && op.Kind != OpKindRollback {
		if _, cerr := m.engine.RunDataOp(ctx, rec.Current, rec.Floor, dataOpRequest{
			Op: "clean", DataDir: m.paths.DataDir, ID: op.EngineJournalID,
		}); cerr != nil {
			m.log.Warn("could not clean work directory after undo", "id", op.ID, "error", cerr)
		}
	}
	pruneRuntimeRetention(m.paths.RuntimeDir, rec, m.seedVersion, m.now())
	m.releaseOpLock()
	m.updateServingHealth(rec, fromChild, rep)

	m.log.Info("undid operation; previous release serving again",
		"id", op.ID,
		"from", op.From,
		"to", op.To,
		"reason", op.UndoReason,
		"addedToUndone", addToUndone,
	)
	return fromChild, rec, nil
}

// RecoverAtStart reads record.json (and only record.json) before any child
// starts, and recovers any active operation per ADR-0076 Decision 6:
//   - before `stopping` (`claimed`, `verified`): clear operation as interrupted;
//     caller starts `current` normally;
//   - between `stopping` and `committed` (including undo phases): run undo
//     (with `put-back` whenever `swapIntent` is true);
//   - at `committed`: finish forward (start/open `current`, remove copies,
//     clear operation).
//
// Returns (alreadyStartedChildOrNil, updatedRecord, error). If recovery is
// blocked (errUndoBlocked), no child is started and caller stays in refused/
// blocked state.
func (m *opMachine) RecoverAtStart(ctx context.Context) (childHandle, *Record, error) {
	opLock, err := acquireExclusiveOpLock(m.paths.RuntimeDir)
	if err != nil {
		return nil, nil, fmt.Errorf("taking exclusive operation lock for recovery: %w", err)
	}
	var unlockOnce sync.Once
	unlockOp := func() {
		unlockOnce.Do(func() { _ = opLock.Close() })
	}
	m.unlockOp = unlockOp
	defer func() {
		m.unlockOp = nil
		unlockOp()
	}()

	rec, recErr := readRecord(m.paths.RuntimeDir, m.paths.LauncherVersion)
	if recErr != nil {
		return nil, nil, recErr
	}
	if rec == nil || rec.Operation == nil {
		return nil, rec, nil
	}
	op := rec.Operation
	m.log.Info("recovering operation from record at start",
		"id", op.ID,
		"kind", op.Kind,
		"from", op.From,
		"to", op.To,
		"phase", op.Phase,
		"swapIntent", op.SwapIntent,
	)
	if m.health != nil {
		m.health.SetOperation(op, rec)
	}

	// Case 1: before `stopping` -> nothing serving was stopped or modified.
	if phaseBeforeStopping(op.Phase) {
		reason := "interrupted before stopping"
		if op.Interrupted {
			reason = "interrupted by stop signal before stopping"
		}
		cleared := cloneRecord(rec)
		recordCompletedOperation(cleared, CompletedOperation{
			ID:                op.ID,
			Kind:              op.Kind,
			RequestID:         op.RequestID,
			RequestSHA256:     op.RequestSHA256,
			From:              op.From,
			To:                op.To,
			Outcome:           "interrupted",
			Reason:            reason,
			SnapshotArchiveID: op.SnapshotArchiveID,
			SnapshotSHA256:    op.SnapshotSHA256,
			FinishedAt:        m.nowRFC3339(),
		})
		cleared.Operation = nil
		if err := m.writeRecord(cleared); err != nil {
			return nil, rec, fmt.Errorf("clearing interrupted pre-stopping operation: %w", err)
		}
		pruneRuntimeRetention(m.paths.RuntimeDir, cleared, m.seedVersion, m.now())
		if m.health != nil {
			m.health.SetOperation(nil, cleared)
		}
		m.log.Info("cleared pre-stopping operation; starting current release", "id", op.ID, "current", cleared.Current.Version)
		return nil, cleared, nil
	}

	// Case 2: at `committed` -> finish forward (start/open `current`, clean, clear).
	if op.Phase == PhaseCommitted {
		child, updated, err := m.finishCommitted(ctx, rec, nil, nil)
		return child, updated, err
	}

	// Case 3: between `stopping` and `committed` (or any undo/blocked phase) -> undo.
	reason := op.UndoReason
	if reason == "" {
		if op.Interrupted {
			reason = fmt.Sprintf("interrupted by stop signal at phase %s", op.Phase)
		} else {
			reason = fmt.Sprintf("recovered after crash at phase %s", op.Phase)
		}
	}
	return m.undoOperation(ctx, rec, nil, reason, true)
}

// --- `launcher clear-undone <version>` (ADR-0076 Decision 5) ---

func runClearUndone(paths Paths, args []string, stdout, stderr io.Writer) int {
	if len(args) != 1 || !release.ValidVersion(args[0]) {
		fmt.Fprintln(stderr, "Usage: launcher clear-undone <version>")
		return exitUsage
	}
	version := args[0]

	opLock, err := acquireExclusiveOpLock(paths.RuntimeDir)
	if err != nil {
		fmt.Fprintf(stderr, "launcher clear-undone: %v\n", err)
		return exitFail
	}
	var unlockOnce sync.Once
	unlockOp := func() {
		unlockOnce.Do(func() { _ = opLock.Close() })
	}
	defer unlockOp()

	rec, recErr := readRecord(paths.RuntimeDir, paths.LauncherVersion)
	if recErr != nil {
		fmt.Fprintf(stderr, "launcher clear-undone: %v\n", recErr)
		return exitConfig
	}
	if rec == nil {
		fmt.Fprintln(stderr, "launcher clear-undone: no record.json in runtime volume")
		return exitConfig
	}
	if rec.Operation != nil {
		fmt.Fprintf(stderr, "launcher clear-undone: operation %s is in progress (phase %s); retry after it finishes\n", rec.Operation.ID, rec.Operation.Phase)
		return exitFail
	}
	if !removeUndone(rec, version) {
		fmt.Fprintf(stdout, "version %s is not in undone\n", version)
		return exitOK
	}
	if err := writeRecordDurably(paths.RuntimeDir, rec, paths.LauncherVersion, nil); err != nil {
		fmt.Fprintf(stderr, "launcher clear-undone: writing record: %v\n", err)
		return exitFail
	}
	fmt.Fprintf(stdout, "cleared %s from undone\n", version)
	return exitOK
}

// --- Dev-only operation trigger (UNSIGNED dev images ONLY) ---

type devOpRequest struct {
	Kind       OperationKind  `json:"kind"`
	ReleaseDir string         `json:"releaseDir,omitempty"`
	CrashAfter string         `json:"crashAfter,omitempty"`
	DataCrash  string         `json:"dataCrash,omitempty"`
	Delays     map[string]int `json:"delaysMs,omitempty"` // phase -> ms
	Wait       bool           `json:"wait"`
}

type devOpResponse struct {
	OK          bool   `json:"ok"`
	OperationID string `json:"operationId,omitempty"`
	Outcome     string `json:"outcome,omitempty"`
	Current     string `json:"current,omitempty"`
	Error       string `json:"error,omitempty"`
}

type devOpCall struct {
	req   devOpRequest
	reply chan devOpResponse
}

func startDevOpServer(paths Paths, log *slog.Logger) (net.Listener, <-chan devOpCall, func(), error) {
	unsigned, err := hasUnsignedMarker(paths.SeedDir)
	if err != nil || !unsigned {
		// Signed images NEVER expose the dev-op trigger socket.
		return nil, nil, func() {}, nil
	}
	sockPath := filepath.Join(paths.RuntimeDir, devOpSocketName)
	if fi, err := os.Lstat(sockPath); err == nil && fi.Mode()&os.ModeSocket != 0 {
		_ = os.Remove(sockPath)
	}
	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		return nil, nil, func() {}, fmt.Errorf("binding dev-op socket %s: %w", sockPath, err)
	}
	_ = os.Chmod(sockPath, 0o600)

	calls := make(chan devOpCall, 1)
	done := make(chan struct{})
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				select {
				case <-done:
					return
				default:
					if errors.Is(err, net.ErrClosed) {
						return
					}
					continue
				}
			}
			go handleDevOpConn(conn, calls, done, log)
		}
	}()
	cleanup := func() {
		close(done)
		_ = ln.Close()
		_ = os.Remove(sockPath)
	}
	return ln, calls, cleanup, nil
}

func handleDevOpConn(conn net.Conn, calls chan<- devOpCall, done <-chan struct{}, log *slog.Logger) {
	defer conn.Close()
	_ = conn.SetReadDeadline(time.Now().Add(devOpIOBound))
	raw, err := io.ReadAll(io.LimitReader(conn, devOpMaxRequestBytes+1))
	_ = conn.SetReadDeadline(time.Time{})
	if err != nil || len(raw) == 0 || len(raw) > devOpMaxRequestBytes {
		_ = json.NewEncoder(conn).Encode(devOpResponse{OK: false, Error: "invalid dev-op request"})
		return
	}
	var req devOpRequest
	if err := json.Unmarshal(raw, &req); err != nil {
		_ = json.NewEncoder(conn).Encode(devOpResponse{OK: false, Error: "malformed dev-op request: " + err.Error()})
		return
	}
	reply := make(chan devOpResponse, 1)
	select {
	case calls <- devOpCall{req: req, reply: reply}:
	case <-done:
		_ = json.NewEncoder(conn).Encode(devOpResponse{OK: false, Error: "launcher shutting down"})
		return
	default:
		_ = json.NewEncoder(conn).Encode(devOpResponse{OK: false, Error: "another dev-op request is already queued"})
		return
	}
	select {
	case resp := <-reply:
		_ = conn.SetWriteDeadline(time.Now().Add(devOpIOBound))
		_ = json.NewEncoder(conn).Encode(resp)
	case <-done:
		log.Info("dev-op connection closed on launcher shutdown")
	}
}

// runDevOp implements `launcher dev-op upgrade|rollback ...` (UNSIGNED dev
// images ONLY; signed images refuse with exitConfig).
func runDevOp(paths Paths, args []string, stdout, stderr io.Writer) int {
	unsigned, err := hasUnsignedMarker(paths.SeedDir)
	if err != nil {
		fmt.Fprintf(stderr, "launcher dev-op: checking image marker: %v\n", err)
		return exitConfig
	}
	if !unsigned {
		fmt.Fprintln(stderr, "launcher dev-op: refused on signed image (dev-op is accepted only on UNSIGNED development images)")
		return exitConfig
	}
	if len(args) == 0 {
		fmt.Fprintln(stderr, "Usage: launcher dev-op upgrade --release-dir <dir in runtime volume> [--crash-after <point>] [--data-crash <point>] [--delay <phase>:<dur>] [--no-wait] | launcher dev-op rollback [--crash-after <point>] [--delay <phase>:<dur>] [--no-wait]")
		return exitUsage
	}

	req := devOpRequest{Wait: true}
	switch args[0] {
	case "upgrade":
		req.Kind = OpKindUpgrade
	case "rollback":
		req.Kind = OpKindRollback
	default:
		fmt.Fprintf(stderr, "launcher dev-op: unknown kind %q (expected upgrade or rollback)\n", args[0])
		return exitUsage
	}

	for i := 1; i < len(args); i++ {
		switch args[i] {
		case "--release-dir":
			if i+1 >= len(args) {
				fmt.Fprintln(stderr, "launcher dev-op: missing --release-dir value")
				return exitUsage
			}
			req.ReleaseDir = args[i+1]
			i++
		case "--crash-after":
			if i+1 >= len(args) {
				fmt.Fprintln(stderr, "launcher dev-op: missing --crash-after value")
				return exitUsage
			}
			req.CrashAfter = args[i+1]
			i++
		case "--data-crash":
			if i+1 >= len(args) {
				fmt.Fprintln(stderr, "launcher dev-op: missing --data-crash value")
				return exitUsage
			}
			req.DataCrash = args[i+1]
			i++
		case "--delay":
			if i+1 >= len(args) {
				fmt.Fprintln(stderr, "launcher dev-op: missing --delay value (expected <phase>:<duration>)")
				return exitUsage
			}
			ph, durStr, ok := strings.Cut(args[i+1], ":")
			if !ok {
				fmt.Fprintf(stderr, "launcher dev-op: invalid --delay %q (expected <phase>:<duration>)\n", args[i+1])
				return exitUsage
			}
			dur, err := time.ParseDuration(durStr)
			if err != nil || dur <= 0 {
				fmt.Fprintf(stderr, "launcher dev-op: invalid --delay duration %q\n", durStr)
				return exitUsage
			}
			if req.Delays == nil {
				req.Delays = map[string]int{}
			}
			req.Delays[ph] = int(dur / time.Millisecond)
			i++
		case "--no-wait":
			req.Wait = false
		case "--wait":
			req.Wait = true
		default:
			fmt.Fprintf(stderr, "launcher dev-op: unknown flag %q\n", args[i])
			return exitUsage
		}
	}
	if req.Kind == OpKindUpgrade {
		if req.ReleaseDir == "" {
			fmt.Fprintln(stderr, "launcher dev-op upgrade: --release-dir is required")
			return exitUsage
		}
		if err := validatePathInsideRuntime(paths.RuntimeDir, req.ReleaseDir); err != nil {
			fmt.Fprintf(stderr, "launcher dev-op upgrade: %v\n", err)
			return exitUsage
		}
	}

	sockPath := filepath.Join(paths.RuntimeDir, devOpSocketName)
	conn, err := net.DialTimeout("unix", sockPath, devOpIOBound)
	if err != nil {
		fmt.Fprintf(stderr, "launcher dev-op: cannot connect to running launcher (%s): %v\n", sockPath, err)
		return exitFail
	}
	defer conn.Close()

	payload, err := json.Marshal(req)
	if err != nil {
		fmt.Fprintf(stderr, "launcher dev-op: %v\n", err)
		return exitFail
	}
	if _, err := conn.Write(payload); err != nil {
		fmt.Fprintf(stderr, "launcher dev-op: sending request: %v\n", err)
		return exitFail
	}
	if uc, ok := conn.(*net.UnixConn); ok {
		_ = uc.CloseWrite()
	}

	raw, err := io.ReadAll(io.LimitReader(conn, 64<<10))
	if err != nil {
		fmt.Fprintf(stderr, "launcher dev-op: reading response: %v\n", err)
		return exitFail
	}
	if len(raw) == 0 {
		fmt.Fprintln(stderr, "launcher dev-op: launcher closed connection without response (crashed or stopped)")
		return exitFail
	}
	var resp devOpResponse
	if err := json.Unmarshal(raw, &resp); err != nil {
		fmt.Fprintf(stderr, "launcher dev-op: invalid response: %v\n", err)
		return exitFail
	}
	out, _ := json.MarshalIndent(resp, "", "  ")
	fmt.Fprintln(stdout, string(out))
	if !resp.OK {
		return exitFail
	}
	return exitOK
}

// validatePathInsideRuntime ensures targetPath resolves cleanly inside runtimeDir
// (rejecting escapes via .. or symlinks pointing outside runtimeDir).
func validatePathInsideRuntime(runtimeDir, targetPath string) error {
	cleanRT, err := filepath.EvalSymlinks(runtimeDir)
	if err != nil {
		return fmt.Errorf("resolving runtime dir %s: %w", runtimeDir, err)
	}
	cleanTarget, err := filepath.EvalSymlinks(targetPath)
	if err != nil {
		return fmt.Errorf("resolving release dir %s: %w", targetPath, err)
	}
	rel, err := filepath.Rel(cleanRT, cleanTarget)
	if err != nil || rel == "." || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return fmt.Errorf("release dir %s must be a subdirectory inside runtime volume %s", targetPath, runtimeDir)
	}
	return nil
}

func devOpRequestIDAndHash(req devOpRequest, now time.Time) (string, string) {
	// Include nanosecond timestamp in request ID so distinct dev-op runs
	// (e.g. retrying after clear-undone) get distinct request IDs and hashes.
	var rnd [6]byte
	_, _ = rand.Read(rnd[:])
	reqID := "dev-" + strconv.FormatInt(now.UnixNano(), 36) + "-" + hex.EncodeToString(rnd[:])
	canonical := fmt.Sprintf("id=%s|kind=%s|releaseDir=%s|crash=%s|dataCrash=%s",
		reqID, req.Kind, req.ReleaseDir, req.CrashAfter, req.DataCrash)
	return reqID, sha256Hex([]byte(canonical))
}
