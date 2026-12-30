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
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/varlatch/varlatch/go/lib/launcherchan"
	"github.com/varlatch/varlatch/go/lib/managedbackup"
	"github.com/varlatch/varlatch/go/lib/release"
	"github.com/varlatch/varlatch/go/lib/upgraderequest"
)

const (
	devOpDirName          = "dev-op"
	devOpMaxRequestBytes  = 16 << 10
	devOpPollInterval     = 25 * time.Millisecond
	devOpAckTimeout       = 10 * time.Second
	devOpWaitTimeout      = 15 * time.Minute
	envCrashAfter         = "VARLATCH_LAUNCHER_CRASH_AFTER"
	durabilitySyncRetries = 3

	// LimitsSince matches go/cmd/varlatch/internal/upgrade/rollback.go.
	rollbackLimitsSince = "0.51.0"

	// containerRestoreDocsURL points operators at the container backup restore
	// procedure when fast-path rollback is refused (ADR-0076 Decision 6, L4).
	containerRestoreDocsURL = "https://docs.varlatch.com/self-hosting/docker-and-coolify/#restoring-from-a-backup"

	defaultConfirmPollInterval = 250 * time.Millisecond
)

var (
	errSimulatedCrash      = errors.New("launcher: simulated crash hook triggered")
	errOpInterrupted       = errors.New("launcher: operation interrupted by signal")
	errUndoBlocked         = errors.New("launcher: undo blocked; no child started")
	errDurabilityUncertain = errors.New("launcher: record durability uncertain after rename; no child started")
	errNoChild             = errors.New("launcher: operation ended without a running child")
	errFinalizationPending = errors.New("launcher: committed release is serving, but clearing operation in record is pending")
	errRestoreIncomplete   = errors.New("launcher: interrupted restore did not finish; no child started")
)

type pinnedSeedMismatchError struct {
	seedVersion    string
	currentVersion string
	restoreOpID    string // non-empty when matching an interrupted restore's op.To
}

func (e *pinnedSeedMismatchError) Error() string {
	if e.restoreOpID != "" {
		return fmt.Sprintf("pinned mode with an interrupted restore to %s requires the image seed (%s) to match restore target (%s) in version and binary hashes",
			e.currentVersion, e.seedVersion, e.currentVersion)
	}
	return fmt.Sprintf("pinned mode with a managed record requires the image seed (%s) to match recorded current (%s) in version and binary hashes", e.seedVersion, e.currentVersion)
}

// dataOpRequest matches go/cmd/varlatch/internal/upgrade/datadir.go's dataOp JSON.
type dataOpRequest struct {
	Op          string    `json:"op"`
	DataDir     string    `json:"dataDir"`
	ID          string    `json:"id,omitempty"`
	Rollback    bool      `json:"rollback,omitempty"`
	Archive     string    `json:"archive,omitempty"`
	CopyPutBack bool      `json:"copyPutBack,omitempty"`
	Keep        []string  `json:"keep,omitempty"`
	Before      time.Time `json:"before,omitzero"`
	Crash       string    `json:"crash,omitempty"`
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
	// DeliveredAt and Destination are set when the off-site copy was read back
	// byte-equal (delivery).
	DeliveredAt string
	Destination string
}

// Snapshotter is the seam for the trusted offline pre-upgrade snapshot
// (ADR-0076 Decision 6 step 8). L3a provides trustedBackupSnapshotter (offline
// `admin backup run --json --verify-remote`, destinations-file rule, custody
// attestations, hosted-only refusal, copy into snapshots/<op.ID>/, byte-equal
// remote read-back, and `admin backup restore --check` confirming archiveId
// and installation). onCopied, when non-nil, is called right after the archive
// copy is fsynced into snapshots/<op.ID>/ so crash tests can inject a crash
// between copy and PhaseBackedUp.
type Snapshotter interface {
	TakeSnapshot(ctx context.Context, installed *RecordedRelease, floor string, op *Operation, onCopied func() error) (SnapshotResult, error)
}

// opEngine abstracts the sandboxed installed/target release binaries and
// data-volume operations so unit tests can drive every phase and recovery path
// against a fake engine while crash tests and production use realOpEngine.
type opEngine interface {
	RunDataOp(ctx context.Context, installed *RecordedRelease, floor string, req dataOpRequest) (dataOpResult, error)
	SchemaStatus(ctx context.Context, rel *RecordedRelease, floor string) (schemaStatusReport, error)
	SchemaIdentity(ctx context.Context, rel *RecordedRelease, floor string, dbPath string) (schemaIdentityReport, error)
	SchemaUpgradeCopy(ctx context.Context, target *RecordedRelease, floor string, copyPath string) (int64, error)
	CustodyStatus(ctx context.Context, rel *RecordedRelease, floor string) (custodyStatusReport, error)
	// PreFlightBackup runs before stopping Varlatch. waived skips the remote
	// backup check (the admin confirmed upgrading without an off-site copy)
	// but not the destination and custody checks; checksOnly runs those alone
	// for an upgrade that needs an off-site copy (recentDelivery).
	PreFlightBackup(ctx context.Context, rel *RecordedRelease, floor string, waived, checksOnly bool) error
	// OffsiteFingerprint identifies the off-site destination as configured now.
	OffsiteFingerprint() (string, error)
	// ManagedOffsite classifies the off-site destination (go/lib/managedbackup);
	// an error is a misplaced or unreadable configuration, never waived.
	ManagedOffsite() (off managedbackup.Offsite, destination string, err error)
	CheckGates(now time.Time) error
	CheckMigrationWindowEnded(targetEndsWindow bool, now time.Time) (bool, error)
	CheckSpace(dbBytes, releaseBytes int64) error
	HashDataFile(relPath string) (string, bool, error)
	HashDataFiles(relPaths ...string) map[string]string
	BreakLiveHardLinks(journalID string) error
	VerifyDataLockFree() error
	VerifyKeptSnapshot(opID, wantArchiveID, wantSHA256 string) error
	CheckRestoreSnapshot(ctx context.Context, target *RecordedRelease, floor, snapshotPath, wantArchiveID string) error
	RestoreBackup(ctx context.Context, target *RecordedRelease, floor, snapshotPath string) error
	VerifyRestoredState(wantArchiveID string) error
	KillAllOtherProcesses(childPID int) error
}

// childHandle abstracts a supervised varlatchd child for both production
// (*managedChild) and unit tests.
type childHandle interface {
	PID() int
	WaitReady(ctx context.Context) (launcherchan.ReadyReport, error)
	Open(audit *launcherchan.UpgradeAudit) error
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

	// acceptEnv is VARLATCH_RELEASES_ACCEPT captured once from the launcher's
	// own environment at start (never read from the data volume or varlatchd).
	acceptEnv string

	// confirmPollInterval controls how often PhaseAwaitingApproval polls
	// confirm.json / cancel.json (defaults to defaultConfirmPollInterval).
	confirmPollInterval time.Duration

	// Optional per-run test/dev hooks (UNSIGNED dev images or unit tests only).
	crashAfter  string
	dataCrash   string
	phaseDelays map[OperationPhase]time.Duration

	// Optional writeRecord hooks for unit tests (e.g. simulating disk full on
	// record write, verifying commit write count, or failing post-rename dir
	// fsync to exercise S1/N1/N3 durability checks).
	beforeRecordWrite      func(rec *Record) error
	renameRecord           func(oldpath, newpath string) error
	syncRecordFile         func(path string) error
	syncRecordDir          func(dir string) error
	durabilityRetryBackoff time.Duration

	// recordConfirmedDurable tracks whether record.json + runtime dir durability
	// has been confirmed via fsync in this process (N1).
	recordConfirmedDurable bool

	// finalizationPending tracks whether a committed operation's clear write
	// still awaits durable persistence (N3/N4).
	finalizationPending bool

	// Pinned mode recovery check (S4 / Decision 2): when pinnedMode is true,
	// RecoverAtStart checks that pinnedSeed matches rec.Current BEFORE starting
	// any server on either the finish-forward or undo path.
	pinnedMode bool
	pinnedSeed *verifiedSeed

	// Guard against recursive post-rename durability resolution loops.
	resolvingDurability bool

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
		paths:          paths,
		confPath:       confPath,
		seedVersion:    seedVersion,
		dataDir:        dataDir,
		engine:         engine,
		snapshotter:    snap,
		starter:        starter,
		health:         hs,
		log:            log,
		acceptEnv:      strings.TrimSpace(paths.getenv(envReleasesAccept)),
		syncRecordFile: paths.SyncRecordFile,
		syncRecordDir:  paths.SyncRecordDir,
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
	if err := writeRecordDurablyWithOps(m.paths.RuntimeDir, rec, m.paths.LauncherVersion, nil, m.renameRecord, m.syncRecordDir); err != nil {
		if isDurabilityError(err) {
			m.recordConfirmedDurable = false
		}
		return err
	}
	m.recordConfirmedDurable = true
	if m.health != nil {
		m.health.SetOperation(rec.Operation, rec)
	}
	return nil
}

func isDurabilityError(err error) bool {
	var durErr *recordDurabilityError
	return errors.As(err, &durErr)
}

// ensureRecordDurable confirms durability of record.json and the runtime
// directory by fsyncing both (retrying up to durabilitySyncRetries times).
// No data-changing step, no child start, and no finalization completion may
// proceed on a record whose durability has not been confirmed in this process
// (N1 / N3).
func (m *opMachine) ensureRecordDurable() error {
	backoff := m.durabilityRetryBackoff
	if backoff <= 0 {
		backoff = 50 * time.Millisecond
	}
	var lastErr error
	for attempt := 0; attempt < durabilitySyncRetries; attempt++ {
		lastErr = syncRecordAndDir(m.paths.RuntimeDir, m.syncRecordFile, m.syncRecordDir)
		if lastErr == nil {
			m.recordConfirmedDurable = true
			return nil
		}
		if attempt+1 < durabilitySyncRetries {
			time.Sleep(backoff)
		}
	}
	m.recordConfirmedDurable = false
	return fmt.Errorf("%w: confirming record durability: %v", errDurabilityUncertain, lastErr)
}

// ConfirmStartupRecordDurability acquires the exclusive operation lock,
// confirms durability of record.json and the runtime directory (N1), and
// returns the durably confirmed record.
func (m *opMachine) ConfirmStartupRecordDurability() (*Record, error) {
	opLock, err := acquireExclusiveOpLock(m.paths.RuntimeDir)
	if err != nil {
		return nil, fmt.Errorf("taking exclusive operation lock to confirm record durability: %w", err)
	}
	defer opLock.Close()

	if err := m.ensureRecordDurable(); err != nil {
		return nil, err
	}
	rec, recErr := readRecord(m.paths.RuntimeDir, m.paths.LauncherVersion)
	if recErr != nil {
		return nil, recErr
	}
	return rec, nil
}

func (m *opMachine) retrySyncAndReadRecord() (*Record, error) {
	if err := m.ensureRecordDurable(); err != nil {
		return nil, err
	}
	diskRec, rerr := readRecord(m.paths.RuntimeDir, m.paths.LauncherVersion)
	if rerr != nil || diskRec == nil {
		return nil, fmt.Errorf("%w: re-reading record after dir fsync retry: %v", errDurabilityUncertain, rerr)
	}
	return diskRec, nil
}

// handleUncertainRecordWrite resolves S1/G3 uncertain durability whenever a
// recovery-relevant record write fails at os.Rename (which may still have taken
// effect on disk) or during parent dir fsync. It ALWAYS stops runningChild
// immediately, retries syncing record.json and the runtime directory under
// operation.lock, re-reads record.json from disk, and follows whatever is
// durably recorded. If durability cannot be established, it starts/opens
// neither release, never undoes, and returns errDurabilityUncertain.
func (m *opMachine) handleUncertainRecordWrite(ctx context.Context, fallbackRec *Record, runningChild childHandle, writeErr error) (childHandle, *Record, error) {
	if runningChild != nil {
		runningChild.Stop(m.paths.StopGrace)
		runningChild = nil
	}
	if m.resolvingDurability {
		if m.health != nil {
			var op *Operation
			if fallbackRec != nil {
				op = fallbackRec.Operation
			}
			m.health.SetDurabilityUncertain(op, fallbackRec, writeErr)
		}
		return nil, fallbackRec, fmt.Errorf("%w: %v", errDurabilityUncertain, writeErr)
	}
	m.resolvingDurability = true
	defer func() { m.resolvingDurability = false }()

	diskRec, err := m.retrySyncAndReadRecord()
	if err != nil {
		m.log.Error("record durability remains uncertain after rename; starting no child", "error", err)
		if m.health != nil {
			var op *Operation
			if fallbackRec != nil {
				op = fallbackRec.Operation
			}
			m.health.SetDurabilityUncertain(op, fallbackRec, err)
		}
		return nil, fallbackRec, err
	}

	m.log.Warn("resolved uncertain post-rename record write from disk",
		"hasOp", diskRec.Operation != nil,
		"current", diskRec.Current.Version,
	)
	if m.health != nil {
		m.health.SetOperation(diskRec.Operation, diskRec)
	}

	// Follow what is durably recorded on disk.
	if diskRec.Operation == nil {
		// Completion/clear write landed durably on disk. Start and open
		// diskRec.Current fresh (we stopped runningChild while uncertain).
		return m.startCurrentAfterDurableCompletion(ctx, diskRec, fallbackRec)
	}
	if diskRec.Operation.Phase == PhaseCommitted {
		return m.finishCommitted(ctx, diskRec, nil, nil)
	}
	if diskRec.Operation.Kind == OpKindRestore {
		return m.recoverRestoreAtStart(ctx, diskRec)
	}
	if phaseBeforeStopping(diskRec.Operation.Phase) {
		cleared := cloneRecord(diskRec)
		op := diskRec.Operation
		if op.Class == OpClassIrreversible && op.AcceptVersion != "" {
			setAcceptedOutcome(cleared, op.AcceptVersion, op.ID, AcceptedOutcomeAbortedPreStop)
		}
		recordCompletedOperation(cleared, CompletedOperation{
			ID:            op.ID,
			Kind:          op.Kind,
			Class:         op.Class,
			AcceptVersion: op.AcceptVersion,
			AcceptUsedAt:  op.AcceptUsedAt,
			Offsite:       op.Offsite,
			RequestID:     op.RequestID,
			RequestSHA256: op.RequestSHA256,
			From:          op.From,
			To:            op.To,
			Outcome:       "interrupted",
			Reason:        "aborted after uncertain record durability at phase " + string(op.Phase),
			FinishedAt:    m.nowRFC3339(),
		})
		cleared.Operation = nil
		if cerr := m.writeRecord(cleared); cerr != nil {
			if m.health != nil {
				m.health.SetDurabilityUncertain(diskRec.Operation, diskRec, cerr)
			}
			return nil, diskRec, fmt.Errorf("%w: clearing pre-stopping operation: %v", errDurabilityUncertain, cerr)
		}
		return m.startCurrentAfterDurableCompletion(ctx, cleared, diskRec)
	}
	// Between stopping and held (or any undo phase): follow diskRec's durable
	// SwapIntent and UndoSkipUndone into undo.
	reason := diskRec.Operation.UndoReason
	if reason == "" {
		reason = "resolved post-rename durability uncertainty at phase " + string(diskRec.Operation.Phase) + ": " + writeErr.Error()
	}
	child, urec, uerr := m.undoOperation(ctx, diskRec, nil, reason, !diskRec.Operation.UndoSkipUndone)
	if uerr != nil {
		return child, urec, uerr
	}
	return child, urec, writeErr
}

// startCurrentAfterDurableCompletion starts and opens diskRec.Current after a
// completion write (undo or pre-stop clear) was confirmed durable on disk
// following a post-rename fsync retry.
func (m *opMachine) startCurrentAfterDurableCompletion(ctx context.Context, diskRec, prevRec *Record) (childHandle, *Record, error) {
	ctx = context.WithoutCancel(ctx)
	child, err := m.starter.StartHeld(diskRec.Current, diskRec.Floor, 0, true)
	if err != nil {
		return nil, diskRec, fmt.Errorf("%w: starting %s after durable completion: %v", errNoChild, diskRec.Current.Version, err)
	}
	heldCtx, cancel := context.WithTimeout(ctx, m.deadlines().Held)
	rep, rerr := child.WaitReady(heldCtx)
	cancel()
	if rerr != nil {
		child.Stop(m.paths.StopGrace)
		return nil, diskRec, fmt.Errorf("%w: %s failed ready check after durable completion: %v", errNoChild, diskRec.Current.Version, rerr)
	}
	if oerr := child.Open(upgradeAuditFromRecord(diskRec)); oerr != nil {
		child.Stop(m.paths.StopGrace)
		return nil, diskRec, fmt.Errorf("%w: opening %s after durable completion: %v", errNoChild, diskRec.Current.Version, oerr)
	}
	if prevRec != nil && prevRec.Operation != nil && prevRec.Operation.EngineJournalID != "" && prevRec.Operation.Kind != OpKindRollback {
		if _, cerr := m.engine.RunDataOp(ctx, diskRec.Current, diskRec.Floor, dataOpRequest{
			Op: "clean", DataDir: m.paths.DataDir, ID: prevRec.Operation.EngineJournalID,
		}); cerr != nil {
			m.log.Warn("could not clean work directory after durable completion", "id", prevRec.Operation.ID, "error", cerr)
		}
	}
	pruneRuntimeRetention(m.paths.RuntimeDir, diskRec, m.seedVersion, m.now())
	m.releaseOpLock()
	m.updateServingHealth(diskRec, child, rep)
	return child, diskRec, nil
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
	if phase == PhaseStopping && next.Operation.Class == OpClassIrreversible && next.Operation.AcceptVersion != "" {
		setAcceptedOutcome(next, next.Operation.AcceptVersion, next.Operation.ID, AcceptedOutcomeReachedStopping)
	}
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

// upgradeAuditFromRecord builds the launcher-authoritative UpgradeAudit payload
// strictly from runtime/record.json so varlatchd can record `installation.upgraded`
// with source "launcher" without trusting anything in the data volume (ADR-0076
// Decision 6 step 10). Returns nil when no committed upgrade matches rec.Current.
func upgradeAuditFromRecord(rec *Record) *launcherchan.UpgradeAudit {
	if rec == nil || rec.Current == nil {
		return nil
	}
	if op := rec.Operation; op != nil && op.Phase == PhaseCommitted && op.Kind == OpKindUpgrade && op.To == rec.Current.Version {
		return &launcherchan.UpgradeAudit{
			OperationID:       op.ID,
			RequestID:         op.RequestID,
			Class:             string(op.Class),
			AcceptVersion:     op.AcceptVersion,
			AcceptUsedAt:      op.AcceptUsedAt,
			Offsite:           op.Offsite,
			From:              op.From,
			To:                op.To,
			FloorBefore:       op.FloorBefore,
			FloorAfter:        rec.Floor,
			VarlatchSHA256:    rec.Current.Binaries.Varlatch,
			VarlatchdSHA256:   rec.Current.Binaries.Varlatchd,
			ReleaseJSONSHA256: rec.Current.Binaries.ReleaseJSON,
			SumsSHA256:        rec.Current.SumsSHA256,
			SnapshotArchiveID: op.SnapshotArchiveID,
			SnapshotSHA256:    op.SnapshotSHA256,
			StartedAt:         op.StartedAt,
			FinishedAt:        op.PhaseStartedAt,
		}
	}
	if rec.Operation == nil && rec.LastOperation != nil && rec.LastOperation.Outcome == "committed" &&
		rec.LastOperation.Kind == OpKindUpgrade && rec.LastOperation.To == rec.Current.Version {
		lo := rec.LastOperation
		return &launcherchan.UpgradeAudit{
			OperationID:       lo.ID,
			RequestID:         lo.RequestID,
			Class:             string(lo.Class),
			AcceptVersion:     lo.AcceptVersion,
			AcceptUsedAt:      lo.AcceptUsedAt,
			Offsite:           lo.Offsite,
			From:              lo.From,
			To:                lo.To,
			FloorBefore:       lo.FloorBefore,
			FloorAfter:        lo.FloorAfter,
			VarlatchSHA256:    rec.Current.Binaries.Varlatch,
			VarlatchdSHA256:   rec.Current.Binaries.Varlatchd,
			ReleaseJSONSHA256: rec.Current.Binaries.ReleaseJSON,
			SumsSHA256:        rec.Current.SumsSHA256,
			SnapshotArchiveID: lo.SnapshotArchiveID,
			SnapshotSHA256:    lo.SnapshotSHA256,
			StartedAt:         lo.StartedAt,
			FinishedAt:        lo.FinishedAt,
		}
	}
	return nil
}

// StartUpgradeRequest describes a validated upgrade trigger (from dev-op in L2b,
// or from a claimed request in L3a).
type StartUpgradeRequest struct {
	OperationID     string // optional; generated if empty
	RequestID       string
	RequestSHA256   string
	ReleaseDir      string // directory containing release files (inside RuntimeDir)
	ExpectedVersion string // when non-empty, verified manifest.Version must match
	Claimed         bool   // true for staged requests from upgrade-request/request.json
	ReleaseBytes    int64  // pre-measured release bytes for pre-verified space check
	// WithoutOffsiteBackup is the claimed request's passkey-approved
	// confirmation to upgrade without an off-site copy.
	WithoutOffsiteBackup bool
}

// StartRollbackRequest describes a fast-path rollback trigger.
type StartRollbackRequest struct {
	OperationID     string // optional; generated if empty
	RequestID       string
	RequestSHA256   string
	ExpectedVersion string // optional; when non-empty must match rec.Previous.Version
	Claimed         bool   // true for staged requests from upgrade-request/request.json
}

// errOpLockBusy is wrapped by acquireExclusiveOpLock when another process
// (for example a read-only `varlatchd admin doctor` shim) holds operation.lock.
var errOpLockBusy = errors.New("operation lock busy")

type opLockBusyError struct {
	lockPath string
}

func (e *opLockBusyError) Error() string {
	return fmt.Sprintf("another process holds %s; retry after it finishes", e.lockPath)
}

func (e *opLockBusyError) Unwrap() error { return errOpLockBusy }

// checkPendingRequest performs a lock-free hostile-path peek at
// <dataDir>/upgrade-request/request.json and record.json so read-only shims
// holding shared operation.lock do not collide with empty or already-seen
// rescans. Returns errNoPendingRequest or errRequestAlreadySeen when nothing
// new is staged, and nil when a candidate (or unreadable/hostile) request must
// be re-checked and claimed under the exclusive operation lock.
func (m *opMachine) checkPendingRequest() error {
	raw, reqSHA, present, err := readPendingRequestHostile(m.dataDir)
	if err != nil {
		// Hostile, unreadable, or nil dataDir: fall through to the locked path
		// so refusals are validated and recorded under operation.lock.
		return nil
	}
	if !present {
		return errNoPendingRequest
	}
	rec, recErr := readRecord(m.paths.RuntimeDir, m.paths.LauncherVersion)
	if recErr != nil || rec == nil {
		return nil
	}
	if hasSeenRequest(rec, "", reqSHA) {
		return errRequestAlreadySeen
	}
	if req, perr := upgraderequest.ParseContainerRequest(raw); perr == nil && hasSeenRequest(rec, req.ID, reqSHA) {
		return errRequestAlreadySeen
	}
	return nil
}

// RunClaimedRequest inspects <dataDir>/upgrade-request/request.json under the
// exclusive operation lock, claims a fresh request into claims/<id>/, and runs
// either a bounded forward upgrade or a fast-path rollback (ADR-0076 Decision 6
// steps 4-11). Returns errNoPendingRequest or errRequestAlreadySeen when there
// is nothing new to process.
func (m *opMachine) RunClaimedRequest(ctx context.Context, currentChild childHandle) (childHandle, *Record, error) {
	if err := m.checkPendingRequest(); err != nil {
		return currentChild, nil, err
	}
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

	if m.finalizationPending {
		rec, _ := readRecord(m.paths.RuntimeDir, m.paths.LauncherVersion)
		return currentChild, rec, errors.New("operation is already active (finalization pending)")
	}
	if !m.recordConfirmedDurable {
		if err := m.ensureRecordDurable(); err != nil {
			return currentChild, nil, err
		}
	}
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

	claimed, refusal, err := claimStagedRequest(m.paths, m.dataDir, rec, m.now())
	if err != nil {
		return currentChild, rec, err
	}
	if refusal != nil {
		return m.recordPreClaimRefusal(ctx, currentChild, rec, refusal)
	}

	opID, err := generateOpID()
	if err != nil {
		return currentChild, rec, fmt.Errorf("generating operation id: %w", err)
	}
	if claimed.Req.Kind == "rollback" {
		return m.runRollbackLocked(ctx, currentChild, rec, StartRollbackRequest{
			OperationID:     opID,
			RequestID:       claimed.Req.ID,
			RequestSHA256:   claimed.RequestSHA256,
			ExpectedVersion: claimed.Req.Version,
			Claimed:         true,
		})
	}
	return m.runUpgradeLocked(ctx, currentChild, rec, StartUpgradeRequest{
		OperationID:     opID,
		RequestID:       claimed.Req.ID,
		RequestSHA256:   claimed.RequestSHA256,
		ReleaseDir:      claimed.ClaimRelDir,
		ExpectedVersion: claimed.Req.Version,
		Claimed:         true,
		ReleaseBytes:    claimed.ReleaseBytes,

		WithoutOffsiteBackup: claimed.Req.WithoutOffsiteBackup,
	})
}

func (m *opMachine) recordPreClaimRefusal(ctx context.Context, currentChild childHandle, rec *Record, refusal *claimRefusal) (childHandle, *Record, error) {
	now := m.nowRFC3339()
	opID, _ := generateOpID()
	kind := refusal.Kind
	if kind == "" {
		kind = OpKindUpgrade
	}
	co := CompletedOperation{
		ID:            opID,
		Kind:          kind,
		RequestID:     refusal.RequestID,
		RequestSHA256: refusal.RequestSHA256,
		From:          rec.Current.Version,
		To:            refusal.To,
		Outcome:       refusal.Outcome,
		Reason:        refusal.Reason,
		StartedAt:     now,
		FinishedAt:    now,
	}
	if refusal.RequestID != "" || refusal.RequestSHA256 != "" {
		updated := cloneRecord(rec)
		recordCompletedOperation(updated, co)
		if werr := m.writeRecord(updated); werr != nil {
			if isDurabilityError(werr) {
				return m.handleUncertainRecordWrite(ctx, rec, currentChild, werr)
			}
			m.log.Warn("could not record pre-claim refusal", "requestId", refusal.RequestID, "error", werr)
		} else {
			rec = updated
		}
		pruneRuntimeRetention(m.paths.RuntimeDir, rec, m.seedVersion, m.now())
	}
	if m.health != nil {
		m.health.SetOperation(nil, rec)
		m.health.Update(func(r *HealthReport) {
			r.LastOperation = summarizeLastOperation(&co)
		})
	}
	return currentChild, rec, refusal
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

	if m.finalizationPending {
		rec, _ := readRecord(m.paths.RuntimeDir, m.paths.LauncherVersion)
		return currentChild, rec, errors.New("operation is already active (finalization pending)")
	}
	if !m.recordConfirmedDurable {
		if err := m.ensureRecordDurable(); err != nil {
			return currentChild, nil, err
		}
	}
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
	return m.runUpgradeLocked(ctx, currentChild, rec, req)
}

func (m *opMachine) runUpgradeLocked(ctx context.Context, currentChild childHandle, rec *Record, req StartUpgradeRequest) (childHandle, *Record, error) {
	var err error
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

	var targetVer *verifiedSeed
	var devTrustRec *TrustUpdateRecord
	toVersion := req.ExpectedVersion
	if !req.Claimed {
		// Dev-op / direct trigger path: verify target dir before PhaseClaimed
		// to discover its version (role must be RoleRelease / SHA256SUMS)
		// using the launcher's runtime trust state.
		targetVer, devTrustRec, err = verifyStagedReleaseDirWithTrust(m.paths, req.ReleaseDir, "", opID, req.RequestID, m.now(), m.maybeCrash)
		if devTrustRec != nil {
			rec.LastTrustUpdate = devTrustRec
		}
		if err != nil {
			if errors.Is(err, errSimulatedCrash) {
				return currentChild, rec, err
			}
			if devTrustRec != nil {
				updated := cloneRecord(rec)
				updated.LastTrustUpdate = devTrustRec
				if werr := m.writeRecord(updated); werr == nil {
					rec = updated
				}
			}
			return currentChild, rec, fmt.Errorf("verifying target release: %w", err)
		}
		defer targetVer.Close()
		toVersion = targetVer.version
	}

	// Record PhaseClaimed (ADR-0076 Decision 6 step 4).
	now := m.nowRFC3339()
	op := &Operation{
		ID:              opID,
		Kind:            OpKindUpgrade,
		RequestID:       req.RequestID,
		RequestSHA256:   req.RequestSHA256,
		From:            rec.Current.Version,
		To:              toVersion,
		Class:           OpClassBounded,
		EngineJournalID: opID,
		DevTrigger:      !req.Claimed,
		Phase:           PhaseClaimed,
		StartedAt:       now,
		PhaseStartedAt:  now,
	}
	if req.Claimed && req.WithoutOffsiteBackup {
		op.Offsite = launcherchan.OffsiteWaived
	}
	next := cloneRecord(rec)
	next.Operation = op
	if err := m.writeRecord(next); err != nil {
		if isDurabilityError(err) {
			return m.handleUncertainRecordWrite(ctx, rec, currentChild, err)
		}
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

	// Helper for clean refusal or cancellation BEFORE PhaseStopping: nothing
	// was stopped, currentChild keeps serving, clear rec.Operation. If ctx was
	// cancelled (SIGTERM during preflight), stop the child and exit instead of
	// continuing to serve (S9).
	endBeforeStop := func(outcome string, cause error) (childHandle, *Record, error) {
		if ctx.Err() != nil {
			m.markInterrupted(rec, currentChild)
			return nil, rec, errOpInterrupted
		}
		cleared := cloneRecord(rec)
		curOp := rec.Operation
		if curOp == nil {
			curOp = op
		}
		if curOp.Class == OpClassIrreversible && curOp.AcceptVersion != "" {
			setAcceptedOutcome(cleared, curOp.AcceptVersion, curOp.ID, AcceptedOutcomeAbortedPreStop)
		}
		recordCompletedOperation(cleared, CompletedOperation{
			ID:            curOp.ID,
			Kind:          curOp.Kind,
			Class:         curOp.Class,
			AcceptVersion: curOp.AcceptVersion,
			AcceptUsedAt:  curOp.AcceptUsedAt,
			Offsite:       curOp.Offsite,
			RequestID:     curOp.RequestID,
			RequestSHA256: curOp.RequestSHA256,
			From:          curOp.From,
			To:            curOp.To,
			Outcome:       outcome,
			Reason:        cause.Error(),
			StartedAt:     curOp.StartedAt,
			FinishedAt:    m.nowRFC3339(),
		})
		cleared.Operation = nil
		if werr := m.writeRecord(cleared); werr != nil {
			if isDurabilityError(werr) {
				return m.handleUncertainRecordWrite(ctx, rec, currentChild, werr)
			}
			m.log.Warn("could not clear pre-stopping operation in record", "id", op.ID, "outcome", outcome, "error", werr)
		} else if curOp.Class == OpClassIrreversible && curOp.AcceptVersion != "" {
			if cerr := m.maybeCrash("accept-outcome-recorded"); cerr != nil {
				return currentChild, cleared, cerr
			}
		}
		pruneRuntimeRetention(m.paths.RuntimeDir, cleared, m.seedVersion, m.now())
		if m.health != nil {
			m.health.SetOperation(nil, cleared)
			m.health.Update(func(r *HealthReport) {
				r.State = "serving"
				r.Healthy = true
			})
		}
		return currentChild, cleared, cause
	}
	refuseBeforeStop := func(cause error) (childHandle, *Record, error) {
		return endBeforeStop("refused", cause)
	}
	checkCancelled := func() (bool, childHandle, *Record, error) {
		if req.Claimed && checkCancelMarkerHostile(m.dataDir, op.RequestID) {
			c, r, e := endBeforeStop("cancelled", fmt.Errorf("%w (request %s)", errRequestCancelled, op.RequestID))
			return true, c, r, e
		}
		return false, nil, nil, nil
	}

	if cancelled, c, r, e := checkCancelled(); cancelled {
		return c, r, e
	}

	// --- Step 5: Verify and classify (while `from` still serves) ---
	if ctx.Err() != nil {
		m.markInterrupted(rec, currentChild)
		return nil, rec, errOpInterrupted
	}
	var trustRec *TrustUpdateRecord
	if req.Claimed {
		// Verify claimed copy strictly against the launcher's own trust root
		// (runtime/trust/ updated offline via TUF if staged, else runtime/trust/
		// if populated, else built-in root; never a trusted_root.json planted
		// directly in claims/).
		targetVer, trustRec, err = verifyClaimedReleaseDirWithTrust(m.paths, req.ReleaseDir, req.ExpectedVersion, op.ID, req.RequestID, m.now(), m.maybeCrash)
		if trustRec != nil {
			rec.LastTrustUpdate = trustRec
		}
		if err != nil {
			if errors.Is(err, errSimulatedCrash) {
				return currentChild, rec, err
			}
			return refuseBeforeStop(fmt.Errorf("verifying claimed release: %w", err))
		}
		defer targetVer.Close()
	}
	if err := m.validateUpgradePreStop(ctx, rec, targetVer); err != nil {
		return refuseBeforeStop(err)
	}

	// Re-check gates and installed schema/KEK/forward classification under
	// exclusive lock BEFORE publishing or stopping.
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
	windowEnded, err := m.engine.CheckMigrationWindowEnded(targetVer.manifest.EndsRollbackWindow(), m.now())
	if err != nil {
		return refuseBeforeStop(fmt.Errorf("checking migration rollback window: %w", err))
	}
	toSecurityFloor := derefString(targetVer.manifest.SecurityFloor)
	if toSecurityFloor == "" && rec.Operation != nil {
		toSecurityFloor = rec.Operation.ToSecurityFloor
	}
	opClass, irrReasons, err := classifyUpgradeStep(rec.Current.Version, installedSt.Binary.SchemaVersion, targetVer.manifest, windowEnded, toSecurityFloor, rec.Floor, m.paths.MinFloor)
	if err != nil {
		return refuseBeforeStop(err)
	}
	if opClass == OpClassIrreversible {
		if err := m.checkAcceptPreStop(rec, targetVer.version, irrReasons); err != nil {
			return refuseBeforeStop(err)
		}
	}

	// Space check BEFORE publishing and BEFORE PhaseVerified (ADR-0076 "Space"):
	// runtime volume needs release + snapshot copy; data volume needs 2× DB + 64 MiB.
	sizeRes, err := m.engine.RunDataOp(ctx, rec.Current, rec.Floor, dataOpRequest{Op: "size", DataDir: m.paths.DataDir})
	if err != nil {
		return refuseBeforeStop(fmt.Errorf("measuring database size before verify: %w", err))
	}
	releaseBytes := req.ReleaseBytes
	if releaseBytes <= 0 {
		releaseBytes = targetVer.totalBytes
	}
	if err := m.engine.CheckSpace(sizeRes.Bytes, releaseBytes); err != nil {
		return refuseBeforeStop(err)
	}
	if cancelled, c, r, e := checkCancelled(); cancelled {
		return c, r, e
	}

	// Publish verified release into releases/<version>/ directly from the
	// already-verified open binary fds (never re-opening a staged pathname).
	published, err := publishReleaseToRuntime(m.paths, req.ReleaseDir, targetVer)
	if err != nil {
		return refuseBeforeStop(fmt.Errorf("publishing target release: %w", err))
	}
	if err := m.maybeCrash("published"); err != nil {
		return currentChild, rec, err
	}

	// Ask target binary for its schema version and verify it matches its signed
	// release.json (ADR-0076 Decision 6 step 5). On mismatch/error, remove the
	// unpublished release directory before refusing.
	targetSchemaSt, err := m.engine.SchemaStatus(ctx, published, rec.Floor)
	if err != nil {
		_ = os.RemoveAll(filepath.Join(m.paths.RuntimeDir, "releases", published.Version))
		return refuseBeforeStop(fmt.Errorf("querying target binary schema status: %w", err))
	}
	if targetSchemaSt.Binary.SchemaVersion != targetVer.manifest.SchemaVersion {
		_ = os.RemoveAll(filepath.Join(m.paths.RuntimeDir, "releases", published.Version))
		return refuseBeforeStop(fmt.Errorf("target binary reports schema %d, but signed release.json declares %d",
			targetSchemaSt.Binary.SchemaVersion, targetVer.manifest.SchemaVersion))
	}
	if ctx.Err() != nil {
		m.markInterrupted(rec, currentChild)
		return nil, rec, errOpInterrupted
	}
	if cancelled, c, r, e := checkCancelled(); cancelled {
		return c, r, e
	}

	// Record PhaseVerified with published target metadata. For irreversible
	// steps, durably record VARLATCH_RELEASES_ACCEPT as used for this exact
	// operation in the same record write so a restart, a second request, or a
	// crash can never reuse it (ADR-0076 Decision 4 Option A).
	next = cloneRecord(rec)
	verifiedAt := m.nowRFC3339()
	next.Operation.Class = opClass
	next.Operation.IrreversibleReasons = irrReasons
	next.Operation.FromDigest = rec.Current.Binaries.Varlatchd
	next.Operation.ToDigest = published.Binaries.Varlatchd
	next.Operation.ToRelease = published
	next.Operation.ToSchemaVersion = targetVer.manifest.SchemaVersion
	next.Operation.ToSecurityFloor = toSecurityFloor
	next.Operation.FloorBefore = rec.Floor
	next.Operation.Phase = PhaseVerified
	next.Operation.PhaseStartedAt = verifiedAt
	if opClass == OpClassIrreversible {
		next.Operation.Approval = "env:" + envReleasesAccept + "=" + targetVer.version
		next.Operation.AcceptVersion = targetVer.version
		next.Operation.AcceptUsedAt = verifiedAt
		recordAcceptedUse(next, AcceptedUse{
			Version:     targetVer.version,
			OperationID: next.Operation.ID,
			UsedAt:      verifiedAt,
		})
	}
	if err := m.writeRecord(next); err != nil {
		if isDurabilityError(err) {
			return m.handleUncertainRecordWrite(ctx, rec, currentChild, err)
		}
		return refuseBeforeStop(fmt.Errorf("recording verified phase: %w", err))
	}
	rec = next
	if opClass == OpClassIrreversible {
		m.log.Info("recorded VARLATCH_RELEASES_ACCEPT as used for irreversible operation",
			"id", rec.Operation.ID,
			"version", targetVer.version,
			"reasons", irrReasons,
		)
		if err := m.maybeCrash("accept-recorded"); err != nil {
			return currentChild, rec, err
		}
	}
	if err := m.maybeCrash("verified"); err != nil {
		return currentChild, rec, err
	}
	if err := m.maybeDelay(ctx, PhaseVerified); err != nil {
		m.markInterrupted(rec, currentChild)
		return nil, rec, errOpInterrupted
	}
	if cancelled, c, r, e := checkCancelled(); cancelled {
		return c, r, e
	}

	// --- Step 6: Pre-flight backup (while varlatchd still serves) ---
	// earlySkipped is whether a recent delivery stood in for it: the destination
	// was then not tried before the stop.
	earlySkipped := false
	// Runs only for real claimed requests (!DevTrigger). Result is treated as
	// the server's word only; failures end the upgrade before any downtime.
	if req.Claimed {
		// The launcher checks the off-site question again itself before
		// stopping Varlatch: a waiver is honoured only when no off-site
		// destination can be used, and an upgrade without one goes ahead
		// only with the waiver (both bound to the admin's passkey approval).
		waived := rec.Operation.Offsite == launcherchan.OffsiteWaived
		off, destination, err := m.engine.ManagedOffsite()
		if err != nil {
			return refuseBeforeStop(err)
		}
		if err := checkOffsiteWaiver(off, destination, waived); err != nil {
			return refuseBeforeStop(err)
		}
		if waived {
			m.log.Warn("upgrading WITHOUT an off-site copy, as the admin confirmed: the local offline snapshot is still taken and checked, and the upgrade is still undone on its own if the new release does not come up",
				"id", rec.Operation.ID, "from", rec.Operation.From, "to", rec.Operation.To, "offsite", string(off))
		}
		// Never for an irreversible upgrade: its acceptance is used up once it
		// reaches stopping, so a failing destination must be found before.
		if !waived && rec.Operation.Class != OpClassIrreversible {
			earlySkipped = m.recentDelivery(rec)
		}
		if earlySkipped {
			m.log.Info("not repeating the backup before the stop: this launcher's last upgrade delivered one off-site and read it back",
				"id", rec.Operation.ID, "archiveId", rec.LastOperation.SnapshotArchiveID)
		}
		if err := m.engine.PreFlightBackup(ctx, rec.Current, rec.Floor, waived, earlySkipped); err != nil {
			return refuseBeforeStop(err)
		}
		if ctx.Err() != nil {
			m.markInterrupted(rec, currentChild)
			return nil, rec, errOpInterrupted
		}
		if cancelled, c, r, e := checkCancelled(); cancelled {
			return c, r, e
		}
	}

	// --- Second approval wait (irreversible claimed upgrades, before stopping) ---
	// After the pre-flight checks pass, enter durable
	// phase `awaiting-approval` while varlatchd still serves and wait up to
	// Deadlines.AwaitingApproval for a matching confirm.json (bound to
	// operationId and from/to digests). Timeout or cancel aborts cleanly with
	// zero downtime; ACCEPT remains recorded as used in record.json.
	if opClass == OpClassIrreversible && req.Claimed {
		approvalDeadline := m.now().Add(m.deadlines().AwaitingApproval)
		next = cloneRecord(rec)
		next.Operation.Phase = PhaseAwaitingApproval
		next.Operation.PhaseStartedAt = m.nowRFC3339()
		next.Operation.ApprovalDeadline = approvalDeadline.UTC().Format(time.RFC3339)
		if err := m.writeRecord(next); err != nil {
			if isDurabilityError(err) {
				return m.handleUncertainRecordWrite(ctx, rec, currentChild, err)
			}
			return refuseBeforeStop(fmt.Errorf("recording awaiting-approval phase: %w", err))
		}
		rec = next
		if err := m.maybeCrash("awaiting-approval"); err != nil {
			return currentChild, rec, err
		}
		if err := m.maybeDelay(ctx, PhaseAwaitingApproval); err != nil {
			m.markInterrupted(rec, currentChild)
			return nil, rec, errOpInterrupted
		}
		outcome, waitErr := m.waitForSecondApproval(ctx, rec, approvalDeadline)
		switch outcome {
		case "confirmed":
			m.log.Info("received second approval for irreversible operation; proceeding to stop",
				"id", rec.Operation.ID,
				"from", rec.Operation.From,
				"to", rec.Operation.To,
			)
		case "cancelled":
			return endBeforeStop("cancelled", waitErr)
		case "interrupted":
			m.markInterrupted(rec, currentChild)
			return nil, rec, errOpInterrupted
		default:
			return refuseBeforeStop(waitErr)
		}
	}

	// --- Step 7: Stop ---
	if rec.Operation.Offsite == launcherchan.OffsiteWaived {
		// The destination may have changed while awaiting the second approval.
		off, destination, err := m.engine.ManagedOffsite()
		if err != nil {
			return refuseBeforeStop(err)
		}
		if err := checkOffsiteWaiver(off, destination, true); err != nil {
			return refuseBeforeStop(err)
		}
	}
	if err := m.setPhase(rec, PhaseStopping); err != nil {
		if isDurabilityError(err) {
			return m.handleUncertainRecordWrite(ctx, rec, currentChild, err)
		}
		return refuseBeforeStop(fmt.Errorf("recording stopping phase: %w", err))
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
		if isDurabilityError(err) {
			return m.handleUncertainRecordWrite(ctx, rec, nil, err)
		}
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
		if ctx.Err() != nil {
			m.markInterrupted(rec, nil)
			return nil, rec, errOpInterrupted
		}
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
	snap, err := m.snapshotter.TakeSnapshot(ctx, rec.Current, rec.Floor, rec.Operation, func() error {
		return m.maybeCrash("snapshot-copied")
	})
	if err != nil {
		if errors.Is(err, errSimulatedCrash) {
			return nil, rec, err
		}
		if ctx.Err() != nil {
			m.markInterrupted(rec, nil)
			return nil, rec, errOpInterrupted
		}
		// Without the early backup, a destination that fails is only noticed
		// here. That says nothing about the target, so it is not marked undone.
		child, urec, uerr := m.undoOperation(ctx, rec, nil, "snapshot failed: "+err.Error(), !earlySkipped)
		if uerr != nil {
			return child, urec, uerr
		}
		return child, urec, fmt.Errorf("offline snapshot failed: %w", err)
	}
	if snap.Destination != "" {
		// Best effort: without it the next upgrade makes its early backup.
		if err := writeDelivery(m.paths.RuntimeDir, delivery{
			OperationID: rec.Operation.ID, SHA256: snap.SHA256, DeliveredAt: snap.DeliveredAt, Destination: snap.Destination,
		}); err != nil {
			m.log.Warn("could not note the snapshot's delivery; the next upgrade does not rely on it", "id", rec.Operation.ID, "error", err)
		}
	}
	next = cloneRecord(rec)
	next.Operation.SnapshotArchiveID = snap.ArchiveID
	next.Operation.SnapshotSHA256 = snap.SHA256
	next.Operation.SnapshotNote = snap.Note
	next.Operation.Phase = PhaseBackedUp
	next.Operation.PhaseStartedAt = m.nowRFC3339()
	if err := m.writeRecord(next); err != nil {
		if isDurabilityError(err) {
			return m.handleUncertainRecordWrite(ctx, rec, nil, err)
		}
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
		if isDurabilityError(err) {
			return m.handleUncertainRecordWrite(ctx, rec, nil, err)
		}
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
		if isDurabilityError(err) {
			return m.handleUncertainRecordWrite(ctx, rec, nil, err)
		}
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
		if isDurabilityError(err) {
			return m.handleUncertainRecordWrite(ctx, rec, nil, err)
		}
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
		if isDurabilityError(err) {
			return m.handleUncertainRecordWrite(ctx, rec, nil, err)
		}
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
		if isDurabilityError(err) {
			return m.handleUncertainRecordWrite(ctx, rec, nil, err)
		}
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
		if isDurabilityError(err) {
			return m.handleUncertainRecordWrite(ctx, rec, nil, err)
		}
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
		if isDurabilityError(err) {
			return m.handleUncertainRecordWrite(ctx, rec, nil, err)
		}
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
		if isDurabilityError(err) {
			return m.handleUncertainRecordWrite(ctx, rec, nil, err)
		}
		child, urec, uerr := m.undoOperation(ctx, rec, nil, "recording keep-original result: "+err.Error(), true)
		if uerr != nil {
			return child, urec, uerr
		}
		return child, urec, err
	}
	if err := m.maybeCrash("kept"); err != nil {
		return nil, rec, err
	}

	// 4b. Step-8 irreversible re-check BEFORE swap (ADR-0076 Decision 4 & 6 step 8):
	// Re-verify VARLATCH_RELEASES_ACCEPT against THIS operation id, version, and
	// its verified offline archive id and SHA-256 (re-hashing the kept snapshot
	// copy on disk), and durably bind the archive into rec.Accepted. Any mismatch
	// aborts before PhaseSwapIntent so the live database is untouched.
	if rec.Operation.Class == OpClassIrreversible {
		if err := m.recheckIrreversibleBeforeSwap(rec); err != nil {
			if isDurabilityError(err) {
				return m.handleUncertainRecordWrite(ctx, rec, nil, err)
			}
			child, urec, uerr := m.undoOperation(ctx, rec, nil, "step-8 irreversible re-check failed: "+err.Error(), true)
			if uerr != nil {
				return child, urec, uerr
			}
			return child, urec, fmt.Errorf("step-8 irreversible re-check failed: %w", err)
		}
		if err := m.maybeCrash("step8-recheck"); err != nil {
			return nil, rec, err
		}
	}

	// 5. swap — DURABLE SWAP INTENT recorded BEFORE swap runs!
	// Hash original DB and optional WAL strictly via hostile-path reader so
	// put-back can verify them before touching the live pair (S6).
	swapInputs, hashErr := m.hashSwapInputsStrict(copyDBRel, origDBRel, origWALRel)
	if hashErr != nil {
		child, urec, uerr := m.undoOperation(ctx, rec, nil, "hashing original before swap: "+hashErr.Error(), true)
		if uerr != nil {
			return child, urec, uerr
		}
		return child, urec, hashErr
	}
	// Once swapIntent=true is durable, recovery NEVER re-runs swap; it runs put-back.
	if err := m.recordDataStepIntent(rec, "swap", swapInputs, true, PhaseSwapIntent); err != nil {
		if isDurabilityError(err) {
			return m.handleUncertainRecordWrite(ctx, rec, nil, err)
		}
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
		if isDurabilityError(err) {
			return m.handleUncertainRecordWrite(ctx, rec, nil, err)
		}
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

	if m.finalizationPending {
		rec, _ := readRecord(m.paths.RuntimeDir, m.paths.LauncherVersion)
		return currentChild, rec, errors.New("operation is already active (finalization pending)")
	}
	if !m.recordConfirmedDurable {
		if err := m.ensureRecordDurable(); err != nil {
			return currentChild, nil, err
		}
	}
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
	return m.runRollbackLocked(ctx, currentChild, rec, req)
}

func (m *opMachine) runRollbackLocked(ctx context.Context, currentChild childHandle, rec *Record, req StartRollbackRequest) (childHandle, *Record, error) {
	var err error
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

	refuseRollbackPreClaim := func(cause error) (childHandle, *Record, error) {
		if !req.Claimed {
			return currentChild, rec, cause
		}
		now := m.nowRFC3339()
		co := CompletedOperation{
			ID:            opID,
			Kind:          OpKindRollback,
			RequestID:     req.RequestID,
			RequestSHA256: req.RequestSHA256,
			From:          rec.Current.Version,
			To:            req.ExpectedVersion,
			Outcome:       "refused",
			Reason:        cause.Error(),
			StartedAt:     now,
			FinishedAt:    now,
		}
		if rec.PreviousSnapshot != nil {
			co.SnapshotArchiveID = rec.PreviousSnapshot.ArchiveID
			co.SnapshotSHA256 = rec.PreviousSnapshot.SHA256
			co.SnapshotPath = snapshotRelPath(rec.PreviousSnapshot.OperationID)
		}
		updated := cloneRecord(rec)
		recordCompletedOperation(updated, co)
		if werr := m.writeRecord(updated); werr != nil {
			if isDurabilityError(werr) {
				return m.handleUncertainRecordWrite(ctx, rec, currentChild, werr)
			}
			m.log.Warn("could not record refused rollback request", "id", opID, "error", werr)
		} else {
			rec = updated
		}
		pruneRuntimeRetention(m.paths.RuntimeDir, rec, m.seedVersion, m.now())
		if m.health != nil {
			m.health.SetOperation(nil, rec)
		}
		return currentChild, rec, cause
	}

	if rec.Previous == nil {
		return refuseRollbackPreClaim(m.rollbackRefusalWithSnapshot(rec, "no previous release is recorded"))
	}
	prev := rec.Previous
	if req.ExpectedVersion != "" && req.ExpectedVersion != prev.Version {
		return refuseRollbackPreClaim(m.rollbackRefusalWithSnapshot(rec, fmt.Sprintf("requested rollback version %s does not match recorded previous %s", req.ExpectedVersion, prev.Version)))
	}

	now := m.nowRFC3339()
	if req.Claimed {
		op := &Operation{
			ID:              opID,
			Kind:            OpKindRollback,
			RequestID:       req.RequestID,
			RequestSHA256:   req.RequestSHA256,
			From:            rec.Current.Version,
			To:              prev.Version,
			Class:           OpClassBounded,
			EngineJournalID: opID,
			Phase:           PhaseClaimed,
			StartedAt:       now,
			PhaseStartedAt:  now,
		}
		next := cloneRecord(rec)
		next.Operation = op
		if err := m.writeRecord(next); err != nil {
			if isDurabilityError(err) {
				return m.handleUncertainRecordWrite(ctx, rec, currentChild, err)
			}
			return currentChild, rec, fmt.Errorf("recording claimed rollback: %w", err)
		}
		rec = next
		if err := m.maybeCrash("claimed"); err != nil {
			return currentChild, rec, err
		}
	}

	endRollbackBeforeStop := func(outcome string, cause error) (childHandle, *Record, error) {
		if ctx.Err() != nil {
			m.markInterrupted(rec, currentChild)
			return nil, rec, errOpInterrupted
		}
		if !req.Claimed {
			return currentChild, rec, cause
		}
		cleared := cloneRecord(rec)
		startedAt := now
		if rec.Operation != nil && rec.Operation.StartedAt != "" {
			startedAt = rec.Operation.StartedAt
		}
		co := CompletedOperation{
			ID:            opID,
			Kind:          OpKindRollback,
			RequestID:     req.RequestID,
			RequestSHA256: req.RequestSHA256,
			From:          rec.Current.Version,
			To:            prev.Version,
			Outcome:       outcome,
			Reason:        cause.Error(),
			StartedAt:     startedAt,
			FinishedAt:    m.nowRFC3339(),
		}
		if rec.PreviousSnapshot != nil {
			co.SnapshotArchiveID = rec.PreviousSnapshot.ArchiveID
			co.SnapshotSHA256 = rec.PreviousSnapshot.SHA256
			co.SnapshotPath = snapshotRelPath(rec.PreviousSnapshot.OperationID)
		}
		recordCompletedOperation(cleared, co)
		cleared.Operation = nil
		if werr := m.writeRecord(cleared); werr != nil {
			if isDurabilityError(werr) {
				return m.handleUncertainRecordWrite(ctx, rec, currentChild, werr)
			}
			m.log.Warn("could not clear pre-stopping rollback in record", "id", opID, "outcome", outcome, "error", werr)
		}
		pruneRuntimeRetention(m.paths.RuntimeDir, cleared, m.seedVersion, m.now())
		if m.health != nil {
			m.health.SetOperation(nil, cleared)
			m.health.Update(func(r *HealthReport) {
				r.State = "serving"
				r.Healthy = true
			})
		}
		return currentChild, cleared, cause
	}
	checkRollbackCancelled := func() (bool, childHandle, *Record, error) {
		if req.Claimed && checkCancelMarkerHostile(m.dataDir, req.RequestID) {
			c, r, e := endRollbackBeforeStop("cancelled", fmt.Errorf("%w (request %s)", errRequestCancelled, req.RequestID))
			return true, c, r, e
		}
		return false, nil, nil, nil
	}

	if cancelled, c, r, e := checkRollbackCancelled(); cancelled {
		return c, r, e
	}

	// Enforce floor on previous (Decision 3: never run below floor, not as previous).
	if cmp, ok := release.CompareVersions(prev.Version, rec.Floor); !ok || cmp < 0 {
		return endRollbackBeforeStop("refused", m.rollbackRefusalWithSnapshot(rec, fmt.Sprintf("previous release %s is below floor %s", prev.Version, rec.Floor)))
	}
	if hasUndone(rec, prev.Version) {
		return endRollbackBeforeStop("refused", fmt.Errorf("previous release %s is in undone; run `launcher clear-undone %s` first", prev.Version, prev.Version))
	}

	// Verify both current and previous releases and check rollback-safety declaration.
	curVer, err := verifyRecordedReleaseByMeta(m.paths, rec.Current, rec.Floor, "")
	if err != nil {
		return endRollbackBeforeStop("refused", fmt.Errorf("verifying current release: %w", err))
	}
	prevVer, err := verifyRecordedReleaseByMeta(m.paths, prev, rec.Floor, "")
	if err != nil {
		return endRollbackBeforeStop("refused", m.rollbackRefusalWithSnapshot(rec, fmt.Sprintf("previous release %s failed verification: %v", prev.Version, err)))
	}
	if rec.PreviousSnapshot != nil && rec.PreviousSnapshot.Class == OpClassIrreversible {
		return endRollbackBeforeStop("refused", m.rollbackRefusalWithSnapshot(rec, fmt.Sprintf("the upgrade from %s to %s was irreversible", prev.Version, rec.Current.Version)))
	}
	if !curVer.manifest.Declaration.DeclaredFor(prev.Version) {
		return endRollbackBeforeStop("refused", m.rollbackRefusalWithSnapshot(rec, fmt.Sprintf("%s's release.json does not declare itself rollback-safe for %s", rec.Current.Version, prev.Version)))
	}

	// Pre-stop gates and schema/identity checks (Decision 8 / rollback.go).
	if ctx.Err() != nil {
		m.markInterrupted(rec, currentChild)
		return nil, rec, errOpInterrupted
	}
	if err := m.engine.CheckGates(m.now()); err != nil {
		return endRollbackBeforeStop("refused", fmt.Errorf("pre-stop gate check failed: %w", err))
	}
	prevSt, err := m.engine.SchemaStatus(ctx, prev, rec.Floor)
	if err != nil {
		if ctx.Err() != nil {
			m.markInterrupted(rec, currentChild)
			return nil, rec, errOpInterrupted
		}
		return endRollbackBeforeStop("refused", fmt.Errorf("checking previous release schema status: %w", err))
	}
	if prevSt.Database == nil || !prevSt.Opens {
		return endRollbackBeforeStop("refused", m.rollbackRefusalWithSnapshot(rec, fmt.Sprintf("previous release %s cannot open the database as it is", prev.Version)))
	}
	if err := m.checkOpenKEKRotation(prevSt); err != nil {
		return endRollbackBeforeStop("refused", err)
	}
	preID, err := m.engine.SchemaIdentity(ctx, rec.Current, rec.Floor, filepath.Join(m.paths.DataDir, "varlatch.db"))
	if err != nil {
		if ctx.Err() != nil {
			m.markInterrupted(rec, currentChild)
			return nil, rec, errOpInterrupted
		}
		return endRollbackBeforeStop("refused", fmt.Errorf("checking database identity: %w", err))
	}
	if err := m.checkIdentityGates(preID, prev.Version, rec.Current.Version); err != nil {
		return endRollbackBeforeStop("refused", err)
	}
	var rotatedWarning string
	if preID.RootKEKVersion > 1 && prevSt.Binary.SchemaVersion > 0 && prevSt.Binary.SchemaVersion < release.RootKEKRotationSchemaVersion {
		rotatedWarning = fmt.Sprintf(
			"this installation has rotated its Root KEK (version %d); %s (schema %d) opens existing data under version %d, "+
				"but any new Organization it creates will be labelled version 1, which blocks %s's backups (and pre-upgrade snapshot) "+
				"until a rotation-aware release starts once or `varlatchd admin kek relabel` is run offline",
			preID.RootKEKVersion, prev.Version, prevSt.Binary.SchemaVersion, preID.RootKEKVersion, prev.Version,
		)
		m.log.Warn("rolling back past Root KEK rotation schema on a rotated installation",
			"rootKekVersion", preID.RootKEKVersion,
			"to", prev.Version,
			"toSchema", prevSt.Binary.SchemaVersion,
		)
	}
	if ctx.Err() != nil {
		m.markInterrupted(rec, currentChild)
		return nil, rec, errOpInterrupted
	}
	if cancelled, c, r, e := checkRollbackCancelled(); cancelled {
		return c, r, e
	}

	// Record verified phase.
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
		DevTrigger:      !req.Claimed,
		Phase:           PhaseVerified,
		Warning:         rotatedWarning,
		StartedAt:       now,
		PhaseStartedAt:  m.nowRFC3339(),
	}
	next := cloneRecord(rec)
	next.Operation = op
	if err := m.writeRecord(next); err != nil {
		if isDurabilityError(err) {
			return m.handleUncertainRecordWrite(ctx, rec, currentChild, err)
		}
		return endRollbackBeforeStop("refused", fmt.Errorf("recording rollback operation: %w", err))
	}
	rec = next
	if err := m.maybeCrash("verified"); err != nil {
		return currentChild, rec, err
	}
	if cancelled, c, r, e := checkRollbackCancelled(); cancelled {
		return c, r, e
	}

	// --- Step 7: Stop ---
	if err := m.setPhase(rec, PhaseStopping); err != nil {
		if isDurabilityError(err) {
			return m.handleUncertainRecordWrite(ctx, rec, currentChild, err)
		}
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
		if isDurabilityError(err) {
			return m.handleUncertainRecordWrite(ctx, rec, nil, err)
		}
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
		if ctx.Err() != nil {
			m.markInterrupted(rec, nil)
			return nil, rec, errOpInterrupted
		}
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
	if rec != nil && rec.PreviousSnapshot != nil && rec.PreviousSnapshot.ArchiveID != "" {
		opID := rec.PreviousSnapshot.OperationID
		relPath := snapshotRelPath(opID)
		absPath := filepath.Join(m.paths.RuntimeDir, relPath)
		msg += fmt.Sprintf(". To go back, restore the pre-upgrade snapshot archive %s (SHA-256 %s, kept at %s / %s): stop the container, run `docker run --rm --read-only --cap-drop ALL --security-opt no-new-privileges -v /srv/varlatch/data:/var/lib/varlatch -v /srv/varlatch/keys:/keys:ro -v /srv/varlatch/varlatchd.conf:/etc/varlatch/varlatchd.conf:ro -v varlatch-runtime:/var/lib/varlatch-runtime <image> launcher restore %s` (or follow the manual fallback with the copy delivered to your backup destination), start the container, inspect and revoke post-backup credentials, then run `varlatchd admin restore resume` (see %s)",
			rec.PreviousSnapshot.ArchiveID,
			rec.PreviousSnapshot.SHA256,
			relPath,
			absPath,
			opID,
			containerRestoreDocsURL,
		)
	} else {
		msg += fmt.Sprintf(". To go back, stop the container and restore a backup archive using the previous release's image in pinned mode (without /var/lib/varlatch-runtime) with `admin backup restore --in <archive.vltbak>`, then run `varlatchd admin restore resume` (see %s)", containerRestoreDocsURL)
	}
	return errors.New(msg)
}

// hashSwapInputsStrict hashes copyDBRel, origDBRel, and optional origWALRel
// through the hostile-path reader before recording PhaseSwapIntent (S6).
// Missing copy/original DB or any symlink/non-regular/IO error aborts before
// swap-intent is recorded.
func (m *opMachine) hashSwapInputsStrict(copyDBRel, origDBRel, origWALRel string) (map[string]string, error) {
	copySum, copyOK, err := m.engine.HashDataFile(copyDBRel)
	if err != nil {
		return nil, fmt.Errorf("hashing upgraded copy %s: %w", copyDBRel, err)
	}
	if !copyOK {
		return nil, fmt.Errorf("upgraded copy %s is missing before swap", copyDBRel)
	}
	origSum, origOK, err := m.engine.HashDataFile(origDBRel)
	if err != nil {
		return nil, fmt.Errorf("hashing original database %s: %w", origDBRel, err)
	}
	if !origOK {
		return nil, fmt.Errorf("original database %s is missing before swap", origDBRel)
	}
	walSum, walOK, err := m.engine.HashDataFile(origWALRel)
	if err != nil {
		return nil, fmt.Errorf("hashing original WAL %s: %w", origWALRel, err)
	}
	out := map[string]string{
		copyDBRel: copySum,
		origDBRel: origSum,
	}
	if walOK {
		out[origWALRel] = walSum
	}
	return out, nil
}

// verifyOriginalBeforePutBack verifies that upgrades/<id>/original/varlatch.db
// and upgrades/<id>/original/varlatch.db-wal (including whether a WAL is
// expected) match the hashes recorded in the swap intent, using the engine's
// hostile-path reader (S6). If they do not match, undo is blocked and the live
// pair is never touched.
func (m *opMachine) verifyOriginalBeforePutBack(op *Operation) error {
	workRel := filepath.Join("upgrades", op.EngineJournalID)
	origDBRel := filepath.Join(workRel, "original", "varlatch.db")
	origWALRel := filepath.Join(workRel, "original", "varlatch.db-wal")

	var swapStep *DataStepRecord
	for i := len(op.DataSteps) - 1; i >= 0; i-- {
		if op.DataSteps[i].Op == "swap" {
			swapStep = &op.DataSteps[i]
			break
		}
	}
	if swapStep == nil || swapStep.Inputs == nil {
		return errors.New("swap intent is missing recorded original database hashes; refusing put-back")
	}
	wantDB, hasWantDB := swapStep.Inputs[origDBRel]
	if !hasWantDB || !isHexSHA256(wantDB) {
		return fmt.Errorf("swap intent is missing valid SHA-256 for %s; refusing put-back", origDBRel)
	}
	gotDB, dbPresent, err := m.engine.HashDataFile(origDBRel)
	if err != nil {
		return fmt.Errorf("verifying %s before put-back: %w", origDBRel, err)
	}
	if !dbPresent {
		return fmt.Errorf("original database %s is missing before put-back", origDBRel)
	}
	if gotDB != wantDB {
		return fmt.Errorf("original database %s SHA-256 mismatch before put-back (got %s, want %s)", origDBRel, gotDB, wantDB)
	}

	wantWAL, expectWAL := swapStep.Inputs[origWALRel]
	if expectWAL && !isHexSHA256(wantWAL) {
		return fmt.Errorf("swap intent has invalid SHA-256 for %s; refusing put-back", origWALRel)
	}
	gotWAL, walPresent, err := m.engine.HashDataFile(origWALRel)
	if err != nil {
		return fmt.Errorf("verifying %s before put-back: %w", origWALRel, err)
	}
	if expectWAL && !walPresent {
		return fmt.Errorf("expected original WAL %s is missing before put-back", origWALRel)
	}
	if !expectWAL && walPresent {
		return fmt.Errorf("unexpected original WAL %s is present before put-back (none was recorded in swap intent)", origWALRel)
	}
	if expectWAL && gotWAL != wantWAL {
		return fmt.Errorf("original WAL %s SHA-256 mismatch before put-back (got %s, want %s)", origWALRel, gotWAL, wantWAL)
	}
	return nil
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
	if err := checkMinimumLauncher(target.minimumLauncher, m.paths.LauncherVersion); err != nil {
		return err
	}
	if hasUndone(rec, target.version) {
		return fmt.Errorf("target %s was previously undone; clear it with `launcher clear-undone %s` once what went wrong is put right", target.version, target.version)
	}
	return nil
}

// classifyUpgradeStep implements ADR-0076 Decision 4 & 8 classification using
// the existing release.Declaration checks (DeclaredFor / SafeFor), the engine's
// migration window check, and the floor calculation:
//   - skips releases (target's previous != installed release);
//   - not DeclaredFor / SafeFor the installed release;
//   - endsRollbackWindow while a migration rollback window is open;
//   - raises the security floor above from.
func classifyUpgradeStep(fromVersion string, fromSchema int64, target release.Manifest, migrationWindowEnded bool, toSecurityFloor, curFloor, minFloor string) (OperationClass, []string, error) {
	var reasons []string
	d := target.Declaration
	switch {
	case d.Previous == nil || d.Previous.Version != fromVersion:
		prev := "no earlier release"
		if d.Previous != nil {
			prev = d.Previous.Version
		}
		reasons = append(reasons, fmt.Sprintf("skips releases (target %s was checked against %s, not %s; not rollback-safe)", target.Version, prev, fromVersion))
	case !d.DeclaredFor(fromVersion):
		reasons = append(reasons, fmt.Sprintf("target %s does not declare itself rollback-safe for %s", target.Version, fromVersion))
	case !d.SafeFor(fromVersion, fromSchema):
		reasons = append(reasons, fmt.Sprintf("target %s is not rollback-safe for %s (compatibleFrom %d > installed schema %d)", target.Version, fromVersion, d.CompatibleFrom, fromSchema))
	}
	if migrationWindowEnded {
		reasons = append(reasons, fmt.Sprintf("target %s ends an open migration rollback window", target.Version))
	}
	newFloor, err := computeFloor(curFloor, minFloor)
	if err != nil {
		return "", nil, fmt.Errorf("computing floor during classification: %w", err)
	}
	if toSecurityFloor != "" {
		newFloor, err = computeFloor(newFloor, toSecurityFloor)
		if err != nil {
			return "", nil, fmt.Errorf("computing security floor during classification: %w", err)
		}
	}
	if cmp, ok := release.CompareVersions(newFloor, fromVersion); ok && cmp > 0 {
		reasons = append(reasons, fmt.Sprintf("target %s raises security floor to %s above current %s", target.Version, newFloor, fromVersion))
	}
	if len(reasons) > 0 {
		return OpClassIrreversible, reasons, nil
	}
	return OpClassBounded, nil, nil
}

// checkAcceptPreStop verifies VARLATCH_RELEASES_ACCEPT (read from the
// launcher's own environment at start, never from the data volume or varlatchd)
// matches targetVersion exactly and has not already been consumed in record.json.
func (m *opMachine) checkAcceptPreStop(rec *Record, targetVersion string, reasons []string) error {
	why := strings.Join(reasons, "; ")
	if why == "" {
		why = "irreversible step"
	}
	if m.acceptEnv == "" {
		return fmt.Errorf("upgrade %s -> %s is irreversible (%s); set %s=%s (a Coolify field or Compose variable, then restart)",
			rec.Current.Version, targetVersion, why, envReleasesAccept, targetVersion)
	}
	if !release.ValidVersion(m.acceptEnv) || m.acceptEnv != targetVersion {
		return fmt.Errorf("upgrade %s -> %s is irreversible (%s); %s is set to %q, not %s — set %s=%s (a Coolify field or Compose variable, then restart)",
			rec.Current.Version, targetVersion, why, envReleasesAccept, m.acceptEnv, targetVersion, envReleasesAccept, targetVersion)
	}
	if prev := findAcceptedUse(rec, targetVersion); prev != nil {
		if prev.Outcome == AcceptedOutcomeAbortedPreStop {
			return fmt.Errorf("%s=%s was already used by operation %s at %s and stays spent (removing the variable does not retry it); because that attempt ended before stopping, run `docker exec <container> launcher clear-accept %s` to re-arm it, or wait for a newer release",
				envReleasesAccept, targetVersion, orNone(prev.OperationID), orNone(prev.UsedAt), targetVersion)
		}
		return fmt.Errorf("%s=%s was already used by operation %s at %s and stays spent (removing the variable does not retry it, and `launcher clear-accept` cannot clear an attempt that reached stopping); wait for a newer release",
			envReleasesAccept, targetVersion, orNone(prev.OperationID), orNone(prev.UsedAt))
	}
	return nil
}

// waitForSecondApproval waits while varlatchd still serves (phase
// `awaiting-approval`, strictly before `stopping`) for either a matching
// confirm.json (bound to operationId and from/to digests), cancel.json,
// timeout, or shutdown signal. Timeout and cancel abort cleanly with zero downtime.
func (m *opMachine) waitForSecondApproval(ctx context.Context, rec *Record, deadline time.Time) (string, error) {
	poll := m.confirmPollInterval
	if poll <= 0 {
		poll = defaultConfirmPollInterval
	}
	op := rec.Operation
	for {
		if ctx.Err() != nil {
			return "interrupted", errOpInterrupted
		}
		if checkCancelMarkerHostile(m.dataDir, op.RequestID) {
			return "cancelled", fmt.Errorf("%w (request %s)", errRequestCancelled, op.RequestID)
		}
		now := m.now()
		if _, ok := checkConfirmMarkerHostile(m.dataDir, op, now); ok {
			return "confirmed", nil
		}
		if !now.Before(deadline) {
			return "refused", fmt.Errorf("timed out waiting for second approval before stopping for irreversible upgrade %s -> %s (operation %s); aborted cleanly with no downtime",
				op.From, op.To, op.ID)
		}
		rem := deadline.Sub(now)
		wait := poll
		if rem < wait {
			wait = rem
		}
		t := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			t.Stop()
			return "interrupted", errOpInterrupted
		case <-t.C:
		}
	}
}

// recheckIrreversibleBeforeSwap runs at step 8 right before PhaseSwapIntent /
// swap (ADR-0076 Decision 4 & 6 step 8): re-verifies VARLATCH_RELEASES_ACCEPT
// against this exact operation and its verified offline snapshot archive id
// and SHA-256 (re-hashing the kept copy on disk), and durably records the
// archive on the consumed rec.Accepted entry.
func (m *opMachine) recheckIrreversibleBeforeSwap(rec *Record) error {
	op := rec.Operation
	if op == nil {
		return errors.New("no active operation for step-8 re-check")
	}
	if m.acceptEnv == "" || m.acceptEnv != op.To {
		return fmt.Errorf("%s=%q does not match irreversible target %s at step 8", envReleasesAccept, m.acceptEnv, op.To)
	}
	used := findAcceptedUseForOp(rec, op.To, op.ID)
	if used == nil {
		return fmt.Errorf("%s=%s is not recorded as consumed by operation %s in record.json", envReleasesAccept, op.To, op.ID)
	}
	if op.SnapshotArchiveID == "" || !isHexSHA256(op.SnapshotSHA256) {
		return errors.New("irreversible upgrade is missing a verified offline snapshot archive id or SHA-256 before swap")
	}
	if err := m.engine.VerifyKeptSnapshot(op.ID, op.SnapshotArchiveID, op.SnapshotSHA256); err != nil {
		return err
	}
	next := cloneRecord(rec)
	if !bindAcceptedSnapshot(next, op.To, op.ID, op.SnapshotArchiveID, op.SnapshotSHA256) {
		return fmt.Errorf("could not bind archive %s to accepted entry for %s (operation %s)", op.SnapshotArchiveID, op.To, op.ID)
	}
	if err := m.writeRecord(next); err != nil {
		return err
	}
	*rec = *next
	m.log.Info("step-8 irreversible ACCEPT and archive re-check passed",
		"id", op.ID,
		"to", op.To,
		"archiveId", op.SnapshotArchiveID,
		"snapshotSha256", op.SnapshotSHA256,
	)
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
	ends, err := m.engine.CheckMigrationWindowEnded(targetManifest.EndsRollbackWindow(), m.now())
	if err != nil {
		return err
	}
	toSecurityFloor := derefString(targetManifest.SecurityFloor)
	if toSecurityFloor == "" && rec.Operation != nil {
		toSecurityFloor = rec.Operation.ToSecurityFloor
	}
	offClass, offReasons, err := classifyUpgradeStep(rec.Current.Version, instSt.Binary.SchemaVersion, targetManifest, ends, toSecurityFloor, rec.Floor, m.paths.MinFloor)
	if err != nil {
		return err
	}
	if rec.Operation != nil && rec.Operation.Class == OpClassBounded && offClass == OpClassIrreversible {
		return fmt.Errorf("offline classification became irreversible (%s) after stop; bounded operation cannot proceed", strings.Join(offReasons, "; "))
	}
	// Capture the installation id offline so Step 8b's `admin backup restore
	// --check` proves the snapshot belongs to this exact installation.
	if rec.Operation != nil && !rec.Operation.DevTrigger {
		idRep, idErr := m.engine.SchemaIdentity(ctx, rec.Current, rec.Floor, filepath.Join(m.paths.DataDir, "varlatch.db"))
		if idErr != nil {
			return fmt.Errorf("reading offline database identity: %w", idErr)
		}
		if idRep.Installation == "" {
			return errors.New("offline database identity returned empty installation id")
		}
		rec.Operation.InstallationID = idRep.Installation
	}
	sizeRes, err := m.engine.RunDataOp(ctx, rec.Current, rec.Floor, dataOpRequest{Op: "size", DataDir: m.paths.DataDir})
	if err != nil {
		return fmt.Errorf("measuring database size: %w", err)
	}
	// Release is already published; runtime volume still needs room for the snapshot copy.
	if err := m.engine.CheckSpace(sizeRes.Bytes, 0); err != nil {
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
		if isDurabilityError(err) {
			return m.handleUncertainRecordWrite(ctx, rec, nil, err)
		}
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
	// current, previous, previousSnapshot, their hashes, the raised floor, and
	// phase=committed change together in this one atomic write.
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
	if committed.Operation.FloorBefore == "" {
		committed.Operation.FloorBefore = rec.Floor
	}
	if rec.Operation.Kind == OpKindRollback {
		committed.Previous = nil
		committed.PreviousSnapshot = nil
	} else {
		prevCopy := *rec.Current
		committed.Previous = &prevCopy
		if rec.Operation.SnapshotArchiveID != "" && isHexSHA256(rec.Operation.SnapshotSHA256) {
			committed.PreviousSnapshot = &PairSnapshot{
				OperationID: rec.Operation.ID,
				ArchiveID:   rec.Operation.SnapshotArchiveID,
				SHA256:      rec.Operation.SnapshotSHA256,
				Class:       rec.Operation.Class,
				Offsite:     rec.Operation.Offsite,
			}
		} else {
			committed.PreviousSnapshot = nil
		}
	}
	toCopy := *rec.Operation.ToRelease
	committed.Current = &toCopy
	committed.Floor = newFloor
	committed.Operation.Phase = PhaseCommitted
	committed.Operation.PhaseStartedAt = m.nowRFC3339()

	if err := m.writeRecord(committed); err != nil {
		// S1/G3: if os.Rename itself returns an error (it may still have taken
		// effect) or parent dir fsync fails after rename, durability is
		// uncertain. Stop targetChild, retry sync + re-read disk under
		// operation.lock, and follow what is durably there. NEVER undo or open
		// either release while the commit outcome is uncertain.
		if isDurabilityError(err) {
			return m.handleUncertainRecordWrite(ctx, rec, targetChild, err)
		}
		// Pre-rename failure (e.g. ENOSPC on temp write): record.json on disk
		// is untouched and still uncommitted, so undo cleanly.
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
	ctx = context.WithoutCancel(ctx)
	if child == nil {
		// Recovery at start from PhaseCommitted: start rec.Current held and check it.
		var err error
		child, err = m.starter.StartHeld(rec.Current, rec.Floor, rec.Operation.ToSchemaVersion, true)
		if err != nil {
			return nil, rec, fmt.Errorf("%w: starting committed release %s: %v", errNoChild, rec.Current.Version, err)
		}
		heldCtx, cancel := context.WithTimeout(ctx, m.deadlines().Held)
		rep, rerr := child.WaitReady(heldCtx)
		cancel()
		if rerr != nil {
			child.Stop(m.paths.StopGrace)
			return nil, rec, fmt.Errorf("%w: committed release %s failed ready check: %v", errNoChild, rec.Current.Version, rerr)
		}
		readyRep = &rep
	}

	if err := child.Open(upgradeAuditFromRecord(rec)); err != nil {
		child.Stop(m.paths.StopGrace)
		return nil, rec, fmt.Errorf("%w: sending open to committed release %s: %v", errNoChild, rec.Current.Version, err)
	}

	// Best-effort cleanup of database copies (as on host).
	op := rec.Operation
	if op.Kind != OpKindRollback && op.Kind != OpKindRestore && op.EngineJournalID != "" {
		if _, cerr := m.engine.RunDataOp(ctx, rec.Current, rec.Floor, dataOpRequest{
			Op: "clean", DataDir: m.paths.DataDir, ID: op.EngineJournalID,
		}); cerr != nil {
			m.log.Warn("could not clean database copies after commit", "id", op.ID, "error", cerr)
		}
	}

	// Clear operation and record CompletedOperation.
	snapOpID := op.ID
	if op.SnapshotOperationID != "" {
		snapOpID = op.SnapshotOperationID
	}
	finished := cloneRecord(rec)
	recordCompletedOperation(finished, CompletedOperation{
		ID:                op.ID,
		Kind:              op.Kind,
		Class:             op.Class,
		AcceptVersion:     op.AcceptVersion,
		AcceptUsedAt:      op.AcceptUsedAt,
		Offsite:           op.Offsite,
		RequestID:         op.RequestID,
		RequestSHA256:     op.RequestSHA256,
		From:              op.From,
		To:                op.To,
		FloorBefore:       op.FloorBefore,
		FloorAfter:        rec.Floor,
		Outcome:           "committed",
		Warning:           op.Warning,
		SnapshotArchiveID: op.SnapshotArchiveID,
		SnapshotSHA256:    op.SnapshotSHA256,
		SnapshotPath:      snapshotRelPath(snapOpID),
		StartedAt:         op.StartedAt,
		FinishedAt:        m.nowRFC3339(),
	})
	finished.Operation = nil
	if err := m.writeRecord(finished); err != nil {
		if isDurabilityError(err) {
			if diskRec, rerr := m.retrySyncAndReadRecord(); rerr == nil && diskRec.Operation == nil {
				rec = diskRec
				goto finalized
			}
		}
		// S11: the committed release is open and serving, but clearing
		// record.Operation did not become durable (e.g. ENOSPC or failed dir
		// fsync). Report "finalization pending" in health/status and return
		// errFinalizationPending so the serving loop retries until durable.
		m.finalizationPending = true
		m.log.Warn("committed release is serving, but clearing operation in record is pending", "id", op.ID, "error", err)
		if m.health != nil {
			m.health.SetFinalizationPending(op, rec, child, readyRep, err)
		}
		return child, rec, fmt.Errorf("%w: %v", errFinalizationPending, err)
	}
	rec = finished

finalized:
	m.finalizationPending = false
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

// RetryFinalization retries clearing a pending committed operation in
// record.json after the committed child is already open and serving (S11).
// Returns (updatedRec, done, err). When done is true, record.Operation is
// durably nil and health/status transition back to normal "serving".
func (m *opMachine) RetryFinalization(ctx context.Context, child childHandle, readyRep *launcherchan.ReadyReport) (*Record, bool, error) {
	opLock, err := acquireExclusiveOpLock(m.paths.RuntimeDir)
	if err != nil {
		return nil, false, err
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

	// N3: NEVER report finalization done until record.json AND the runtime
	// directory have been durably fsynced in this process (even if a prior
	// clear rename made Operation == nil visible on disk).
	if err := m.ensureRecordDurable(); err != nil {
		m.finalizationPending = true
		if m.health != nil {
			m.health.SetFinalizationPending(nil, nil, child, readyRep, err)
		}
		return nil, false, err
	}

	rec, recErr := readRecord(m.paths.RuntimeDir, m.paths.LauncherVersion)
	if recErr != nil {
		return nil, false, recErr
	}
	if rec == nil || rec.Operation == nil {
		m.finalizationPending = false
		if rec != nil {
			pruneRuntimeRetention(m.paths.RuntimeDir, rec, m.seedVersion, m.now())
			m.releaseOpLock()
			if readyRep != nil {
				m.updateServingHealth(rec, child, *readyRep)
			} else if m.health != nil {
				m.health.SetOperation(nil, rec)
				m.health.Update(func(r *HealthReport) {
					r.State = "serving"
					r.Healthy = true
					if r.Child.State == "serving" {
						r.Child.HealthDetail = "ok"
					}
				})
			}
		}
		return rec, true, nil
	}
	if rec.Operation.Phase != PhaseCommitted {
		return rec, false, fmt.Errorf("cannot finalize non-committed operation %s (phase %s)", rec.Operation.ID, rec.Operation.Phase)
	}

	op := rec.Operation
	snapOpID := op.ID
	if op.SnapshotOperationID != "" {
		snapOpID = op.SnapshotOperationID
	}
	finished := cloneRecord(rec)
	recordCompletedOperation(finished, CompletedOperation{
		ID:                op.ID,
		Kind:              op.Kind,
		Class:             op.Class,
		AcceptVersion:     op.AcceptVersion,
		AcceptUsedAt:      op.AcceptUsedAt,
		Offsite:           op.Offsite,
		RequestID:         op.RequestID,
		RequestSHA256:     op.RequestSHA256,
		From:              op.From,
		To:                op.To,
		FloorBefore:       op.FloorBefore,
		FloorAfter:        rec.Floor,
		Outcome:           "committed",
		Warning:           op.Warning,
		SnapshotArchiveID: op.SnapshotArchiveID,
		SnapshotSHA256:    op.SnapshotSHA256,
		SnapshotPath:      snapshotRelPath(snapOpID),
		StartedAt:         op.StartedAt,
		FinishedAt:        m.nowRFC3339(),
	})
	finished.Operation = nil
	if err := m.writeRecord(finished); err != nil {
		if isDurabilityError(err) {
			if diskRec, rerr := m.retrySyncAndReadRecord(); rerr == nil && diskRec.Operation == nil {
				finished = diskRec
				goto done
			}
		}
		m.finalizationPending = true
		if m.health != nil {
			m.health.SetFinalizationPending(op, rec, child, readyRep, err)
		}
		return rec, false, err
	}

done:
	m.finalizationPending = false
	pruneRuntimeRetention(m.paths.RuntimeDir, finished, m.seedVersion, m.now())
	keepIDs := []string{}
	if finished.LastOperation != nil && finished.LastOperation.ID != "" {
		keepIDs = append(keepIDs, finished.LastOperation.ID)
	}
	if _, perr := m.engine.RunDataOp(ctx, finished.Current, finished.Floor, dataOpRequest{
		Op: "prune", DataDir: m.paths.DataDir, Keep: keepIDs, Before: m.now().Add(-retentionAge),
	}); perr != nil {
		m.log.Warn("could not prune old upgrade directories during finalization retry", "error", perr)
	}
	m.releaseOpLock()
	if readyRep != nil {
		m.updateServingHealth(finished, child, *readyRep)
	} else if m.health != nil {
		m.health.SetOperation(nil, finished)
		m.health.Update(func(r *HealthReport) {
			r.State = "serving"
			r.Healthy = true
			if r.Child.State == "serving" {
				r.Child.HealthDetail = "ok"
			}
		})
	}
	m.log.Info("finalized committed operation after retry", "id", op.ID, "current", finished.Current.Version)
	return finished, true, nil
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
		if runningChild != nil {
			runningChild.Stop(m.paths.StopGrace)
		}
		return nil, rec, errors.New("undo called with no operation in record")
	}
	// S10: reuse persisted undo disposition if already recorded on an earlier
	// attempt before a crash.
	if op.UndoSkipUndone {
		addToUndone = false
	}

	block := func(blockErr error) (childHandle, *Record, error) {
		// S2 belt-and-suspenders: never leave a failed target running when
		// entering undo-blocked.
		if runningChild != nil {
			runningChild.Stop(m.paths.StopGrace)
			runningChild = nil
		}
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
		next.Operation.UndoSkipUndone = !addToUndone
		next.Operation.BlockedReason = blockErr.Error()
		if werr := m.writeRecord(next); werr != nil {
			// Even if the runtime volume is full and the record write fails,
			// publish the blocked state in memory to health/status and start NO child.
			m.log.Error("could not persist undo-blocked phase to record", "error", werr)
			if m.health != nil {
				m.health.SetOperation(next.Operation, rec)
			}
			return nil, rec, fmt.Errorf("%w: %s", errUndoBlocked, blockErr.Error())
		}
		rec = next
		return nil, rec, fmt.Errorf("%w: %s", errUndoBlocked, blockErr.Error())
	}

	// Step 1 (S2): ALWAYS stop and reap any failed target child FIRST, even if
	// the runtime volume is full and record writes subsequently fail with ENOSPC.
	// Data-changing recovery (put-back) remains strictly gated on durable record
	// writes below.
	if err := m.stopActiveChild(runningChild); err != nil {
		runningChild = nil
		return block(fmt.Errorf("stopping target during undo: %w", err))
	}
	runningChild = nil

	// Persist PhaseUndoing (including durable S10 undo disposition) before any
	// data-changing recovery step runs.
	next := cloneRecord(rec)
	next.Operation.Phase = PhaseUndoing
	next.Operation.PhaseStartedAt = m.nowRFC3339()
	if next.Operation.UndoReason == "" {
		next.Operation.UndoReason = reason
	}
	next.Operation.UndoSkipUndone = !addToUndone
	next.Operation.BlockedReason = ""
	if err := m.writeRecord(next); err != nil {
		if isDurabilityError(err) {
			return m.handleUncertainRecordWrite(ctx, rec, nil, err)
		}
		return block(fmt.Errorf("recording undoing phase: %w", err))
	}
	rec = next
	op = rec.Operation
	if err := m.maybeCrash("undoing"); err != nil {
		return nil, rec, err
	}

	// Step 2: If a swap intent was ever recorded, verify recorded original DB
	// and WAL hashes through the hostile-path reader (S6), then run put-back
	// (idempotent, never consumes original/). Never re-run swap!
	if op.SwapIntent {
		if err := m.verifyOriginalBeforePutBack(op); err != nil {
			return block(err)
		}
		if err := m.setPhase(rec, PhasePuttingBack); err != nil {
			if isDurabilityError(err) {
				return m.handleUncertainRecordWrite(ctx, rec, nil, err)
			}
			return block(fmt.Errorf("recording putting-back phase: %w", err))
		}
		if _, err := m.engine.RunDataOp(ctx, rec.Current, rec.Floor, dataOpRequest{
			Op: "put-back", DataDir: m.paths.DataDir, ID: op.EngineJournalID, CopyPutBack: true, Crash: m.dataCrash,
		}); err != nil {
			if errors.Is(err, errSimulatedCrash) {
				return nil, rec, err
			}
			return block(fmt.Errorf("put-back failed: %w", err))
		}
		// G2: Break any hard links left by an older installed `varlatch` helper
		// that ignored copyPutBack, before starting `from` on the live DB.
		if err := m.engine.BreakLiveHardLinks(op.EngineJournalID); err != nil {
			return block(fmt.Errorf("isolating restored database from original/: %w", err))
		}
		if err := m.setPhase(rec, PhasePutBack); err != nil {
			if isDurabilityError(err) {
				return m.handleUncertainRecordWrite(ctx, rec, nil, err)
			}
			return block(fmt.Errorf("recording put-back phase: %w", err))
		}
		if err := m.maybeCrash("put-back"); err != nil {
			return nil, rec, err
		}
	}

	// Step 3: Start `from` (rec.Current) held and check it.
	if err := m.setPhase(rec, PhaseUndoHeld); err != nil {
		if isDurabilityError(err) {
			return m.handleUncertainRecordWrite(ctx, rec, nil, err)
		}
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
		Class:             op.Class,
		AcceptVersion:     op.AcceptVersion,
		AcceptUsedAt:      op.AcceptUsedAt,
		Offsite:           op.Offsite,
		RequestID:         op.RequestID,
		RequestSHA256:     op.RequestSHA256,
		From:              op.From,
		To:                op.To,
		Outcome:           "undone",
		Reason:            op.UndoReason,
		Warning:           op.Warning,
		SnapshotArchiveID: op.SnapshotArchiveID,
		SnapshotSHA256:    op.SnapshotSHA256,
		SnapshotPath:      snapshotRelPath(op.ID),
		StartedAt:         op.StartedAt,
		FinishedAt:        m.nowRFC3339(),
	})
	doneRec.Operation = nil
	if err := m.writeRecord(doneRec); err != nil {
		if isDurabilityError(err) {
			return m.handleUncertainRecordWrite(ctx, rec, fromChild, err)
		}
		fromChild.Stop(m.paths.StopGrace)
		return block(fmt.Errorf("recording undo completion: %w", err))
	}
	rec = doneRec

	// Step 5: Open `from` and now clean `upgrades/<id>/` (safe since record says undo is complete).
	if err := fromChild.Open(nil); err != nil {
		fromChild.Stop(m.paths.StopGrace)
		// S3: undo record is durably complete; keep it, update health to
		// not-serving, and return errNoChild so the supervisor exits cleanly
		// rather than dereferencing a nil child.
		if m.health != nil {
			m.health.SetOperation(nil, rec)
			m.health.Update(func(r *HealthReport) {
				r.Healthy = false
				r.State = "exited"
				r.PID = 0
				r.Child.PID = 0
				r.Child.State = "exited"
				r.Child.Healthy = false
				r.Child.ChannelActive = false
			})
		}
		return nil, rec, fmt.Errorf("%w: opening %s after undo: %v", errNoChild, rec.Current.Version, err)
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
// In pinned mode (S4 / Decision 2), RecoverAtStart verifies that the image
// seed matches rec.Current (the release recovery will start on both the
// finish-forward and undo paths) BEFORE starting any server.
//
// Returns (alreadyStartedChildOrNil, updatedRecord, error). If recovery is
// blocked (errUndoBlocked) or durability is uncertain (errDurabilityUncertain),
// no child is started and caller stays in refused/blocked state.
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

	// N1: Confirm record.json and runtime directory durability BEFORE acting
	// on any managed record at startup (including one with Operation cleared).
	if err := m.ensureRecordDurable(); err != nil {
		if m.health != nil {
			m.health.SetDurabilityUncertain(nil, nil, err)
		}
		return nil, nil, err
	}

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

	// Case 0: interrupted restore operation -> handle BEFORE the generic
	// pinned seed-vs-rec.Current check, because at PhaseRestored the release
	// recovery will commit and start is op.To (not rec.Current), and at
	// PhaseRestoring recovery starts no child at all.
	if op.Kind == OpKindRestore {
		return m.recoverRestoreAtStart(ctx, rec)
	}

	// S4: in pinned mode, check that the image seed matches rec.Current
	// (the exact release recovery will start on both finish-forward and undo
	// paths) BEFORE recovery starts any server.
	if m.pinnedMode {
		if m.pinnedSeed == nil || !releaseFilesMatch(m.pinnedSeed, rec.Current) {
			seedV := "unknown"
			if m.pinnedSeed != nil {
				seedV = m.pinnedSeed.version
			}
			return nil, rec, &pinnedSeedMismatchError{
				seedVersion:    seedV,
				currentVersion: rec.Current.Version,
			}
		}
	}

	// Case 1: before `stopping` -> nothing serving was stopped or modified.
	if phaseBeforeStopping(op.Phase) {
		reason := "interrupted before stopping"
		if op.Interrupted {
			reason = "interrupted by stop signal before stopping"
		}
		cleared := cloneRecord(rec)
		if op.Class == OpClassIrreversible && op.AcceptVersion != "" {
			setAcceptedOutcome(cleared, op.AcceptVersion, op.ID, AcceptedOutcomeAbortedPreStop)
		}
		recordCompletedOperation(cleared, CompletedOperation{
			ID:                op.ID,
			Kind:              op.Kind,
			Class:             op.Class,
			AcceptVersion:     op.AcceptVersion,
			AcceptUsedAt:      op.AcceptUsedAt,
			Offsite:           op.Offsite,
			RequestID:         op.RequestID,
			RequestSHA256:     op.RequestSHA256,
			From:              op.From,
			To:                op.To,
			Outcome:           "interrupted",
			Reason:            reason,
			SnapshotArchiveID: op.SnapshotArchiveID,
			SnapshotSHA256:    op.SnapshotSHA256,
			StartedAt:         op.StartedAt,
			FinishedAt:        m.nowRFC3339(),
		})
		cleared.Operation = nil
		if err := m.writeRecord(cleared); err != nil {
			if isDurabilityError(err) {
				return m.handleUncertainRecordWrite(ctx, rec, nil, err)
			}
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
	return m.undoOperation(ctx, rec, nil, reason, !op.UndoSkipUndone)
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

// --- `launcher clear-accept <version>` (ADR-0076 Decision 4 Option A, L4) ---

func runClearAccept(paths Paths, args []string, stdout, stderr io.Writer) int {
	if len(args) != 1 || !release.ValidVersion(args[0]) {
		fmt.Fprintln(stderr, "Usage: launcher clear-accept <version>")
		return exitUsage
	}
	version := args[0]

	opLock, err := acquireExclusiveOpLock(paths.RuntimeDir)
	if err != nil {
		fmt.Fprintf(stderr, "launcher clear-accept: %v\n", err)
		return exitFail
	}
	var unlockOnce sync.Once
	unlockOp := func() {
		unlockOnce.Do(func() { _ = opLock.Close() })
	}
	defer unlockOp()

	rec, recErr := readRecord(paths.RuntimeDir, paths.LauncherVersion)
	if recErr != nil {
		fmt.Fprintf(stderr, "launcher clear-accept: %v\n", recErr)
		return exitConfig
	}
	if rec == nil {
		fmt.Fprintln(stderr, "launcher clear-accept: no record.json in runtime volume")
		return exitConfig
	}
	if rec.Operation != nil {
		fmt.Fprintf(stderr, "launcher clear-accept: operation %s is in progress (phase %s); retry after it finishes\n", rec.Operation.ID, rec.Operation.Phase)
		return exitFail
	}
	prev := findAcceptedUse(rec, version)
	if prev == nil {
		fmt.Fprintf(stdout, "version %s is not in accepted\n", version)
		return exitOK
	}
	if prev.Outcome != AcceptedOutcomeAbortedPreStop {
		why := "reached stopping or committed"
		if prev.Outcome != "" {
			why = string(prev.Outcome)
		}
		fmt.Fprintf(stderr, "launcher clear-accept: cannot clear %s (operation %s %s); only an attempt that ended before stopping can be cleared — upgrade to a newer release instead\n",
			version, orNone(prev.OperationID), why)
		return exitFail
	}
	removeAcceptedUse(rec, version)
	if err := writeRecordDurably(paths.RuntimeDir, rec, paths.LauncherVersion, nil); err != nil {
		fmt.Fprintf(stderr, "launcher clear-accept: writing record: %v\n", err)
		return exitFail
	}
	newLogger(stderr).Info("cleared accepted entry from record",
		"event", "launcher.clear_accept",
		"version", version,
		"operationId", prev.OperationID,
		"previousOutcome", string(prev.Outcome),
	)
	fmt.Fprintf(stdout, "cleared %s from accepted (previous operation %s ended before stopping)\n", version, orNone(prev.OperationID))
	return exitOK
}

// --- Dev-only operation trigger via runtime-volume request files (UNSIGNED dev images ONLY) ---
//
// S5: Landlock grants the sandboxed daemon read+execute ONLY on the runtime
// volume (never write/create/rename), so varlatchd cannot write request files
// in <runtimeDir>/dev-op/, while an unsandboxed `docker exec launcher dev-op`
// can. Signed images never create or watch <runtimeDir>/dev-op/.

type devOpRequest struct {
	RequestID  string         `json:"requestId,omitempty"`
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

func writeDevOpFileAtomic(dir, name string, payload []byte) error {
	var rnd [6]byte
	if _, err := rand.Read(rnd[:]); err != nil {
		return err
	}
	tmp := filepath.Join(dir, "."+name+"."+hex.EncodeToString(rnd[:])+".tmp")
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(payload); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return err
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	if err := os.Rename(tmp, filepath.Join(dir, name)); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return fsyncDir(dir)
}

func startDevOpWatcher(paths Paths, log *slog.Logger) (<-chan devOpCall, func(), error) {
	unsigned, err := hasUnsignedMarker(paths.SeedDir)
	if err != nil || !unsigned {
		// Signed images NEVER create or watch the dev-op request directory.
		return nil, func() {}, nil
	}
	devDir := filepath.Join(paths.RuntimeDir, devOpDirName)
	if err := os.MkdirAll(devDir, 0o700); err != nil {
		return nil, func() {}, fmt.Errorf("creating dev-op directory %s: %w", devDir, err)
	}
	if err := ensureNotSymlinkMode(devDir, true, 0o700); err != nil {
		return nil, func() {}, fmt.Errorf("validating dev-op directory %s: %w", devDir, err)
	}
	// Clean stale request/response files left by an earlier run.
	if entries, rerr := os.ReadDir(devDir); rerr == nil {
		for _, e := range entries {
			if strings.HasSuffix(e.Name(), ".req.json") || strings.HasSuffix(e.Name(), ".resp.json") || strings.HasSuffix(e.Name(), ".tmp") {
				_ = os.Remove(filepath.Join(devDir, e.Name()))
			}
		}
	}

	calls := make(chan devOpCall, 1)
	done := make(chan struct{})
	var stopOnce sync.Once
	go func() {
		ticker := time.NewTicker(devOpPollInterval)
		defer ticker.Stop()
		for {
			select {
			case <-done:
				return
			case <-ticker.C:
				pollDevOpDir(paths, devDir, calls, done, log)
			}
		}
	}()
	cleanup := func() {
		stopOnce.Do(func() {
			close(done)
		})
	}
	return calls, cleanup, nil
}

func pollDevOpDir(paths Paths, devDir string, calls chan<- devOpCall, done <-chan struct{}, log *slog.Logger) {
	entries, err := os.ReadDir(devDir)
	if err != nil {
		return
	}
	var reqFiles []string
	for _, e := range entries {
		if strings.HasSuffix(e.Name(), ".req.json") {
			reqFiles = append(reqFiles, e.Name())
		}
	}
	if len(reqFiles) == 0 {
		return
	}
	sort.Strings(reqFiles)

	dirHandle, err := openSubDirBeneath(paths.RuntimeDir, devOpDirName)
	if err != nil {
		return
	}
	defer dirHandle.Close()

	for _, name := range reqFiles {
		reqID := strings.TrimSuffix(name, ".req.json")
		if !validSafeToken(reqID) {
			_ = os.Remove(filepath.Join(devDir, name))
			continue
		}
		raw, rerr := dirHandle.readRegular(name, devOpMaxRequestBytes)
		_ = os.Remove(filepath.Join(devDir, name))
		writeResp := func(resp devOpResponse) {
			if b, merr := json.Marshal(resp); merr == nil {
				_ = writeDevOpFileAtomic(devDir, reqID+".resp.json", append(b, '\n'))
			}
		}
		if rerr != nil || len(raw) == 0 {
			writeResp(devOpResponse{OK: false, Error: "invalid dev-op request file"})
			continue
		}
		var req devOpRequest
		if err := json.Unmarshal(raw, &req); err != nil {
			writeResp(devOpResponse{OK: false, Error: "malformed dev-op request: " + err.Error()})
			continue
		}
		reply := make(chan devOpResponse, 1)
		select {
		case calls <- devOpCall{req: req, reply: reply}:
		case <-done:
			writeResp(devOpResponse{OK: false, Error: "launcher shutting down"})
			return
		default:
			writeResp(devOpResponse{OK: false, Error: "another dev-op request is already queued"})
			continue
		}
		go func(id string, ch <-chan devOpResponse) {
			select {
			case resp := <-ch:
				if b, merr := json.Marshal(resp); merr == nil {
					_ = writeDevOpFileAtomic(devDir, id+".resp.json", append(b, '\n'))
				}
			case <-done:
				log.Info("dev-op watcher stopped while waiting for reply", "requestId", id)
			}
		}(reqID, reply)
	}
}

// runDevOp implements `launcher dev-op upgrade|rollback ...` (UNSIGNED dev
// images ONLY; signed images refuse with exitConfig). It writes a request file
// inside <runtimeDir>/dev-op/, which the Landlocked daemon cannot write to.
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
		rel, err := normalizeRuntimeRelPath(paths.RuntimeDir, req.ReleaseDir)
		if err != nil {
			fmt.Fprintf(stderr, "launcher dev-op upgrade: %v\n", err)
			return exitUsage
		}
		// Verify via openat2 that it exists cleanly beneath RuntimeDir (no symlinks).
		dh, err := openSubDirBeneath(paths.RuntimeDir, rel)
		if err != nil {
			fmt.Fprintf(stderr, "launcher dev-op upgrade: %v\n", err)
			return exitUsage
		}
		_ = dh.Close()
		req.ReleaseDir = rel
	}

	reqID, err := generateOpID()
	if err != nil {
		fmt.Fprintf(stderr, "launcher dev-op: generating request id: %v\n", err)
		return exitFail
	}
	req.RequestID = reqID

	devDir := filepath.Join(paths.RuntimeDir, devOpDirName)
	if err := ensureNotSymlinkMode(devDir, true, 0o700); err != nil {
		fmt.Fprintf(stderr, "launcher dev-op: launcher dev-op directory %s is not ready: %v\n", devDir, err)
		return exitFail
	}

	payload, err := json.Marshal(req)
	if err != nil {
		fmt.Fprintf(stderr, "launcher dev-op: %v\n", err)
		return exitFail
	}
	reqName := reqID + ".req.json"
	respPath := filepath.Join(devDir, reqID+".resp.json")
	if err := writeDevOpFileAtomic(devDir, reqName, append(payload, '\n')); err != nil {
		fmt.Fprintf(stderr, "launcher dev-op: writing request file: %v\n", err)
		return exitFail
	}

	timeout := devOpWaitTimeout
	if !req.Wait {
		timeout = devOpAckTimeout
	}
	deadline := time.Now().Add(timeout)
	var healthFailSince time.Time
	for time.Now().Before(deadline) {
		raw, rerr := readRegularFileBounded(respPath, 64<<10)
		if rerr == nil {
			_ = os.Remove(respPath)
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
		if !errors.Is(rerr, fs.ErrNotExist) {
			fmt.Fprintf(stderr, "launcher dev-op: reading response: %v\n", rerr)
			return exitFail
		}
		// If the request was already picked up and the launcher disappeared
		// (e.g. crash hook or docker stop), exit promptly rather than waiting
		// for the full timeout.
		if _, stErr := os.Lstat(filepath.Join(devDir, reqName)); errors.Is(stErr, fs.ErrNotExist) {
			if _, herr := queryHealth(paths); herr != nil {
				if healthFailSince.IsZero() {
					healthFailSince = time.Now()
				} else if time.Since(healthFailSince) > time.Second {
					fmt.Fprintln(stderr, "launcher dev-op: launcher stopped or crashed without writing a response")
					return exitFail
				}
			} else {
				healthFailSince = time.Time{}
			}
		}
		time.Sleep(devOpPollInterval)
	}
	_ = os.Remove(filepath.Join(devDir, reqName))
	fmt.Fprintln(stderr, "launcher dev-op: timed out waiting for launcher response")
	return exitFail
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

// checkOffsiteWaiver is the launcher's own check of a claimed upgrade's
// off-site question, before stopping Varlatch: it refuses a waiver when the
// off-site destination can be used (varlatchd should never have filed it),
// and an upgrade without the waiver when no off-site destination can be used.
func checkOffsiteWaiver(off managedbackup.Offsite, destination string, waived bool) error {
	switch {
	case waived && off == managedbackup.Usable:
		return errors.New("the request confirms upgrading without an off-site copy, but the off-site backup destination can be used: refusing a waiver this launcher did not expect (file the upgrade again without it)")
	case waived && !off.Waivable():
		return fmt.Errorf("the request confirms upgrading without an off-site copy, but the off-site destination state %q is not one that can be waived", off)
	case !waived && off != managedbackup.Usable:
		return offsiteUnusableError(off, destination)
	}
	return nil
}
