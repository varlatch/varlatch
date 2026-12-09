// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/varlatch/varlatch/go/lib/release"
	"github.com/varlatch/varlatch/go/server/config"
)

const (
	restoreControlSocketName = "varlatchd.sock"
	restoreSocketDialTimeout = 2 * time.Second
)

func parseRestoreArgs(args []string, defaultConf string) (opID, confPath string, err error) {
	confPath = defaultConf
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--config" {
			if i+1 >= len(args) || args[i+1] == "" {
				return "", "", errors.New("missing value for --config")
			}
			confPath = args[i+1]
			i++
			continue
		}
		if v, ok := strings.CutPrefix(a, "--config="); ok {
			if v == "" {
				return "", "", errors.New("empty value for --config")
			}
			confPath = v
			continue
		}
		if strings.HasPrefix(a, "-") {
			return "", "", fmt.Errorf("unknown flag %q", a)
		}
		if opID != "" {
			return "", "", fmt.Errorf("unexpected extra argument %q", a)
		}
		opID = a
	}
	if opID == "" {
		return "", "", errors.New("missing operation id")
	}
	if !validSafeToken(opID) {
		return "", "", fmt.Errorf("invalid operation id %q", opID)
	}
	return opID, confPath, nil
}

// runRestore implements `launcher restore [--config <file>] <opID>`, a
// crash-safe one-off command run with the container stopped and the same
// volumes mounted (varlatch/varlatch#591).
func runRestore(paths Paths, args []string, stdout, stderr io.Writer) int {
	sourceOpID, confPath, err := parseRestoreArgs(args, paths.ConfPath)
	if err != nil {
		fmt.Fprintf(stderr, "launcher restore: %v\n", err)
		fmt.Fprintln(stderr, "Usage: launcher restore [--config <file>] <opID>")
		return exitUsage
	}
	paths = paths.withDefaults(confPath)

	if err := disableDumps(); err != nil {
		fmt.Fprintf(stderr, "launcher restore: could not set PR_SET_DUMPABLE to 0: %v\n", err)
		return exitFail
	}

	mode, err := loadReleasesMode(confPath)
	if err != nil {
		fmt.Fprintf(stderr, "launcher restore: %v\n", err)
		return exitConfig
	}
	if mode != config.ReleasesManaged {
		fmt.Fprintf(stderr, "launcher restore: managed mode is required (set `releases = managed` in %s; current mode is %q)\n", confPath, mode)
		return exitConfig
	}

	// Verify Landlock ABI >= 3 before starting any sandboxed restore binary.
	pol := paths.sandboxPolicy(true)
	sb := paths.probeSandbox(pol)
	if !sb.Available || sb.ABI < requiredLandlockABI {
		reason := sb.Reason
		if reason == "" {
			reason = fmt.Sprintf("Landlock ABI %d is below required ABI %d", sb.ABI, requiredLandlockABI)
		}
		fmt.Fprintf(stderr, "launcher restore: cannot establish Landlock ABI %d sandbox: %s\n", requiredLandlockABI, reason)
		return exitConfig
	}

	// Verify runtime volume separation, writability, executability, and dir fsync.
	rt := paths.checkRuntime()
	if rt.Mounted && rt.Separate && rt.Writable && rt.Executable && rt.Reason == "" {
		syncDir := paths.SyncRecordDir
		if syncDir == nil {
			syncDir = fsyncDir
		}
		if err := syncDir(paths.RuntimeDir); err != nil {
			rt.Reason = fmt.Sprintf("%s does not support directory fsync (required for durable release records): %v", paths.RuntimeDir, err)
		}
	}
	if !rt.Mounted || !rt.Separate || !rt.Writable || !rt.Executable || rt.Reason != "" {
		reason := rt.Reason
		if reason == "" {
			reason = "runtime volume /var/lib/varlatch-runtime is not ready"
		}
		fmt.Fprintf(stderr, "launcher restore: runtime volume invalid: %s\n", reason)
		return exitConfig
	}

	dataDir, err := openDataDir(paths.DataDir)
	if err != nil {
		fmt.Fprintf(stderr, "launcher restore: opening data directory %s: %v\n", paths.DataDir, err)
		return exitConfig
	}
	defer dataDir.Close()

	seedVer := ""
	if seedMeta, serr := verifySeed(paths, ""); serr == nil && seedMeta != nil {
		seedVer = seedMeta.version
	}

	log := newLogger(stderr)
	var eng opEngine
	if paths.Engine != nil {
		eng = paths.Engine
	} else {
		eng = &realOpEngine{
			paths:    paths,
			confPath: confPath,
			dataDir:  dataDir,
			log:      log,
		}
	}

	machine := newOpMachine(paths, confPath, seedVer, dataDir, eng, nil, nil, nil, log)
	res, code, err := machine.RunRestore(context.Background(), sourceOpID)
	if err != nil {
		fmt.Fprintf(stderr, "launcher restore: %v\n", err)
		return code
	}

	fmt.Fprintf(stdout, "Restored %s (was %s) from pre-upgrade snapshot %s (%s).\n",
		res.To, res.From, res.SnapshotArchiveID, snapshotRelPath(res.SourceOpID))
	fmt.Fprintf(stdout, "Marked %s as undone (run `docker exec <container> launcher clear-undone %s` later to re-arm it); security floor remains %s.\n",
		res.From, res.From, res.Floor)
	fmt.Fprintln(stdout, "Next steps:")
	fmt.Fprintln(stdout, "  1. Start the container (Coolify: Deploy or Redeploy; Compose: `docker compose up -d`). The launcher will start "+res.To+" from the record.")
	fmt.Fprintln(stdout, "  2. The installation is held (`restore-hold.json`): review and revoke any credentials or changes made after the snapshot was taken.")
	fmt.Fprintln(stdout, "  3. End the restore hold (`docker exec <container> varlatchd admin restore resume`), then take a fresh backup (`docker exec <container> varlatchd admin backup run`).")
	return exitOK
}

// restoreSummary carries the completed restore facts for operator output.
type restoreSummary struct {
	RestoreOpID       string
	SourceOpID        string
	From              string
	To                string
	Floor             string
	SnapshotArchiveID string
	SnapshotSHA256    string
}

func (m *opMachine) checkControlSocketStopped() error {
	sockPath := filepath.Join(m.paths.DataDir, restoreControlSocketName)
	fi, err := os.Lstat(sockPath)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("cannot confirm varlatchd is stopped (inspecting %s: %w)", sockPath, err)
	}
	if fi.Mode()&fs.ModeSocket == 0 {
		return fmt.Errorf("cannot confirm varlatchd is stopped (%s is not a socket)", sockPath)
	}
	conn, err := net.DialTimeout("unix", sockPath, restoreSocketDialTimeout)
	if err != nil {
		if isDefiniteNoServerDialErr(err) {
			return nil
		}
		return fmt.Errorf("cannot confirm varlatchd is stopped (dialing %s: %w)", sockPath, err)
	}
	_ = conn.Close()
	return fmt.Errorf("varlatchd is running (control socket %s answered); stop the container before running launcher restore", sockPath)
}

func (m *opMachine) verifyRestoreTarget(fromRel *RecordedRelease, floor, sourceOpID string) (*verifiedSeed, int, error) {
	if fromRel == nil {
		return nil, exitConfig, fmt.Errorf("no previous release is recorded for operation %s", sourceOpID)
	}
	if cmp, ok := release.CompareVersions(fromRel.Version, floor); !ok || cmp < 0 {
		return nil, exitConfig, fmt.Errorf("cannot restore %s (operation %s): release %s is below the recorded security floor %s; the floor cannot be lowered",
			fromRel.Version, sourceOpID, fromRel.Version, floor)
	}
	ver, err := verifyRecordedReleaseByMeta(m.paths, fromRel, floor, "")
	if err != nil {
		if errors.Is(err, errMinimumLauncher) {
			return nil, exitConfig, fmt.Errorf("cannot restore %s (operation %s): %w", fromRel.Version, sourceOpID, err)
		}
		imageHint := fmt.Sprintf("ghcr.io/varlatch/varlatchd for release %s (pinned by its verified digest in varlatchd-image.txt)", fromRel.Version)
		if errors.Is(err, fs.ErrNotExist) {
			return nil, exitConfig, fmt.Errorf("cannot restore %s (operation %s): verified release files in releases/%s are missing (%v). Use the %s image with the manual restore fallback (see %s)",
				fromRel.Version, sourceOpID, fromRel.Version, err, imageHint, containerRestoreDocsURL)
		}
		return nil, exitConfig, fmt.Errorf("cannot restore %s (operation %s): recorded release %s failed verification (%v). Use the %s image with the manual restore fallback (see %s)",
			fromRel.Version, sourceOpID, fromRel.Version, err, imageHint, containerRestoreDocsURL)
	}
	return ver, exitOK, nil
}

// RunRestore executes `launcher restore <sourceOpID>` under the exclusive
// operation lock:
//  1. confirms record durability before acting (N1);
//  2. refuses if a server or unrelated operation is active;
//  3. locates and verifies the snapshot and its `from` release, enforcing the floor;
//  4. writes durable PhaseRestoring BEFORE touching the data directory;
//  5. runs the `from` release's sandboxed `admin backup restore --in <snapshot>`;
//  6. verifies the restored DB & hold and writes durable PhaseRestored;
//  7. performs the single atomic commit write (Current = from, Previous = nil,
//     Undone += restored-from, Floor unchanged, Phase = committed);
//  8. records CompletedOperation, clears Operation, and logs an INFO event.
func (m *opMachine) RunRestore(ctx context.Context, sourceOpID string) (*restoreSummary, int, error) {
	if !validSafeToken(sourceOpID) {
		return nil, exitUsage, fmt.Errorf("invalid operation id %q", sourceOpID)
	}

	opLock, err := acquireExclusiveOpLock(m.paths.RuntimeDir)
	if err != nil {
		return nil, exitFail, fmt.Errorf("taking exclusive operation lock: %w", err)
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

	// N1: Confirm record.json and runtime directory durability before reading
	// or acting on any managed record.
	if err := m.ensureRecordDurable(); err != nil {
		return nil, exitFail, err
	}

	rec, recErr := readRecord(m.paths.RuntimeDir, m.paths.LauncherVersion)
	if recErr != nil {
		return nil, exitConfig, recErr
	}
	if rec == nil || rec.Current == nil {
		return nil, exitConfig, errors.New("no record.json in runtime volume")
	}

	// Refuse cleanly (fail-closed) if a container launcher or varlatchd server
	// is running or its stopped state cannot be confirmed.
	if err := checkLauncherHealthStopped(m.paths); err != nil {
		return nil, exitFail, err
	}
	if err := m.engine.VerifyDataLockFree(); err != nil {
		return nil, exitFail, fmt.Errorf("server is running on %s (%v); stop the container before running launcher restore", m.paths.DataDir, err)
	}
	if err := m.checkControlSocketStopped(); err != nil {
		return nil, exitFail, err
	}

	resuming := false
	if rec.Operation != nil {
		if rec.Operation.Kind != OpKindRestore || rec.Operation.SnapshotOperationID != sourceOpID {
			return nil, exitFail, fmt.Errorf("operation %s (%s) is in progress (phase %s); finish or recover it before running launcher restore",
				rec.Operation.ID, rec.Operation.Kind, rec.Operation.Phase)
		}
		resuming = true
		m.log.Info("resuming interrupted restore operation",
			"restoreOpId", rec.Operation.ID,
			"opId", sourceOpID,
			"from", rec.Operation.From,
			"to", rec.Operation.To,
			"phase", rec.Operation.Phase,
		)
	}

	if !resuming {
		if rec.PreviousSnapshot == nil || rec.PreviousSnapshot.OperationID != sourceOpID {
			if rec.PreviousSnapshot != nil && rec.PreviousSnapshot.OperationID != "" {
				return nil, exitConfig, fmt.Errorf("unknown operation id %q: no matching pre-upgrade snapshot in record.json (recorded pre-upgrade snapshot operation id is %s)",
					sourceOpID, rec.PreviousSnapshot.OperationID)
			}
			return nil, exitConfig, fmt.Errorf("unknown operation id %q: no pre-upgrade snapshot is recorded in record.json", sourceOpID)
		}
		snap := rec.PreviousSnapshot
		fromRel := rec.Previous
		fromVer, code, err := m.verifyRestoreTarget(fromRel, rec.Floor, sourceOpID)
		if err != nil {
			return nil, code, err
		}
		if err := m.engine.VerifyKeptSnapshot(sourceOpID, snap.ArchiveID, snap.SHA256); err != nil {
			return nil, exitFail, fmt.Errorf("verifying pre-upgrade snapshot for operation %s: %w (if the runtime snapshot is missing or damaged, use the copy delivered to your backup destination with the manual restore fallback; see %s)",
				sourceOpID, err, containerRestoreDocsURL)
		}
		snapPath := filepath.Join(m.paths.RuntimeDir, snapshotRelPath(sourceOpID))
		if err := m.engine.CheckRestoreSnapshot(ctx, fromRel, rec.Floor, snapPath, snap.ArchiveID); err != nil {
			return nil, exitFail, fmt.Errorf("pre-restore snapshot check failed (nothing changed): %w", err)
		}

		restoreOpID, err := generateOpID()
		if err != nil {
			return nil, exitFail, fmt.Errorf("generating restore operation id: %w", err)
		}
		now := m.nowRFC3339()
		toCopy := *fromRel
		next := cloneRecord(rec)
		next.Operation = &Operation{
			ID:                  restoreOpID,
			Kind:                OpKindRestore,
			From:                rec.Current.Version,
			To:                  fromRel.Version,
			ToRelease:           &toCopy,
			ToSchemaVersion:     fromVer.manifest.SchemaVersion,
			FloorBefore:         rec.Floor,
			Class:               OpClassIrreversible,
			SnapshotOperationID: sourceOpID,
			SnapshotArchiveID:   snap.ArchiveID,
			SnapshotSHA256:      snap.SHA256,
			Phase:               PhaseRestoring,
			StartedAt:           now,
			PhaseStartedAt:      now,
		}
		if err := m.writeRecord(next); err != nil {
			if isDurabilityError(err) {
				// Never touch the data directory when PhaseRestoring durability
				// is uncertain.
				return nil, exitFail, fmt.Errorf("%w: recording restoring phase before data changes: %v", errDurabilityUncertain, err)
			}
			return nil, exitFail, fmt.Errorf("recording restoring phase: %w", err)
		}
		rec = next
		if err := m.maybeCrash("restore-restoring"); err != nil {
			return nil, exitFail, err
		}
	}

	// PhaseRestoring: apply `admin backup restore --in <snapshot>` with `from`
	// release's verified sandboxed binary, then verify the restored DB and hold
	// and advance durably to PhaseRestored.
	if rec.Operation.Phase == PhaseRestoring {
		op := rec.Operation
		if _, code, err := m.verifyRestoreTarget(op.ToRelease, rec.Floor, op.SnapshotOperationID); err != nil {
			return nil, code, err
		}
		if err := m.engine.VerifyKeptSnapshot(op.SnapshotOperationID, op.SnapshotArchiveID, op.SnapshotSHA256); err != nil {
			return nil, exitFail, fmt.Errorf("verifying pre-upgrade snapshot for operation %s: %w", op.SnapshotOperationID, err)
		}
		snapPath := filepath.Join(m.paths.RuntimeDir, snapshotRelPath(op.SnapshotOperationID))
		if err := m.engine.RestoreBackup(ctx, op.ToRelease, rec.Floor, snapPath); err != nil {
			return nil, exitFail, fmt.Errorf("restoring snapshot %s with %s failed: %w (record kept at phase restoring; fix the cause and re-run `launcher restore %s`)",
				op.SnapshotArchiveID, op.To, err, op.SnapshotOperationID)
		}
		if err := m.maybeCrash("restore-applied"); err != nil {
			return nil, exitFail, err
		}
		if err := m.verifyRestoredDatabase(ctx, op.ToRelease, rec.Floor, op.SnapshotArchiveID); err != nil {
			return nil, exitFail, fmt.Errorf("verifying restored database for %s: %w (record kept at phase restoring; re-run `launcher restore %s`)",
				op.To, err, op.SnapshotOperationID)
		}
		if err := m.setPhase(rec, PhaseRestored); err != nil {
			if isDurabilityError(err) {
				diskRec, rerr := m.retrySyncAndReadRecord()
				if rerr != nil {
					return nil, exitFail, fmt.Errorf("%w: recording restored phase: %v", errDurabilityUncertain, rerr)
				}
				if diskRec.Operation == nil || diskRec.Operation.Phase != PhaseRestored {
					return nil, exitFail, fmt.Errorf("restored phase write did not land (phase %s); re-run `launcher restore %s`",
						phaseOrNone(diskRec.Operation), sourceOpID)
				}
				rec = diskRec
			} else {
				return nil, exitFail, fmt.Errorf("recording restored phase: %w", err)
			}
		}
		if err := m.maybeCrash("restore-restored"); err != nil {
			return nil, exitFail, err
		}
	}

	// PhaseRestored: single atomic commit point (Current = from, Previous = nil,
	// PreviousSnapshot = nil, Undone += restored-from, Floor unchanged,
	// Phase = committed).
	if rec.Operation.Phase == PhaseRestored {
		op := rec.Operation
		if _, code, err := m.verifyRestoreTarget(op.ToRelease, rec.Floor, op.SnapshotOperationID); err != nil {
			return nil, code, err
		}
		if err := m.verifyRestoredDatabase(ctx, op.ToRelease, rec.Floor, op.SnapshotArchiveID); err != nil {
			return nil, exitFail, fmt.Errorf("verifying restored database before commit: %w", err)
		}
		committed := m.buildCommittedRestoreRecord(rec)
		if err := m.writeRecord(committed); err != nil {
			if isDurabilityError(err) {
				diskRec, rerr := m.retrySyncAndReadRecord()
				if rerr != nil {
					return nil, exitFail, rerr
				}
				if diskRec.Operation == nil || diskRec.Operation.Phase != PhaseCommitted {
					return nil, exitFail, fmt.Errorf("commit record write did not land (phase %s); re-run `launcher restore %s`",
						phaseOrNone(diskRec.Operation), sourceOpID)
				}
				rec = diskRec
			} else {
				return nil, exitFail, fmt.Errorf("committing restored release in record: %w", err)
			}
		} else {
			rec = committed
		}
		if err := m.maybeCrash("restore-committed"); err != nil {
			return nil, exitFail, err
		}
	}

	// PhaseCommitted: finalize record by appending CompletedOperation and
	// clearing rec.Operation.
	op := rec.Operation
	summary := &restoreSummary{
		RestoreOpID:       op.ID,
		SourceOpID:        op.SnapshotOperationID,
		From:              op.From,
		To:                op.To,
		Floor:             rec.Floor,
		SnapshotArchiveID: op.SnapshotArchiveID,
		SnapshotSHA256:    op.SnapshotSHA256,
	}

	finished := cloneRecord(rec)
	recordCompletedOperation(finished, CompletedOperation{
		ID:                op.ID,
		Kind:              OpKindRestore,
		Class:             OpClassIrreversible,
		From:              op.From,
		To:                op.To,
		FloorBefore:       op.FloorBefore,
		FloorAfter:        rec.Floor,
		Outcome:           "committed",
		SnapshotArchiveID: op.SnapshotArchiveID,
		SnapshotSHA256:    op.SnapshotSHA256,
		SnapshotPath:      snapshotRelPath(op.SnapshotOperationID),
		StartedAt:         op.StartedAt,
		FinishedAt:        m.nowRFC3339(),
	})
	finished.Operation = nil
	if err := m.writeRecord(finished); err != nil {
		if isDurabilityError(err) {
			diskRec, rerr := m.retrySyncAndReadRecord()
			if rerr != nil {
				return nil, exitFail, rerr
			}
			if diskRec.Operation != nil {
				return nil, exitFail, fmt.Errorf("clearing committed restore operation did not land: %w", err)
			}
			finished = diskRec
		} else {
			return nil, exitFail, fmt.Errorf("finalizing restore record: %w", err)
		}
	}
	rec = finished

	pruneRuntimeRetention(m.paths.RuntimeDir, rec, m.seedVersion, m.now())

	m.log.Info("restored installation from pre-upgrade snapshot",
		"event", "launcher.restore",
		"opId", summary.SourceOpID,
		"restoreOpId", summary.RestoreOpID,
		"from", summary.From,
		"to", summary.To,
		"floor", summary.Floor,
		"snapshotArchiveId", summary.SnapshotArchiveID,
		"snapshotSha256", summary.SnapshotSHA256,
		"snapshotPath", snapshotRelPath(summary.SourceOpID),
	)
	return summary, exitOK, nil
}

func (m *opMachine) verifyRestoredDatabase(ctx context.Context, target *RecordedRelease, floor, wantArchiveID string) error {
	if err := m.engine.VerifyRestoredState(wantArchiveID); err != nil {
		return err
	}
	st, err := m.engine.SchemaStatus(ctx, target, floor)
	if err != nil {
		return fmt.Errorf("checking restored schema status with %s: %w", target.Version, err)
	}
	if st.Database == nil {
		return fmt.Errorf("restored database is missing in %s", m.paths.DataDir)
	}
	if !st.Opens || st.NeedsUpgrade {
		return fmt.Errorf("release %s (schema %d) cannot open restored database (schema %d, opens=%v, needsUpgrade=%v)",
			target.Version, st.Binary.SchemaVersion, st.Database.SchemaVersion, st.Opens, st.NeedsUpgrade)
	}
	return nil
}

func (m *opMachine) buildCommittedRestoreRecord(rec *Record) *Record {
	committed := cloneRecord(rec)
	toCopy := *rec.Operation.ToRelease
	committed.Current = &toCopy
	committed.Previous = nil
	committed.PreviousSnapshot = nil
	// Floor is never lowered.
	if committed.Operation.FloorBefore == "" {
		committed.Operation.FloorBefore = rec.Floor
	}
	addUndone(committed, rec.Operation.From)
	committed.Operation.Phase = PhaseCommitted
	committed.Operation.PhaseStartedAt = m.nowRFC3339()
	return committed
}

func phaseOrNone(op *Operation) string {
	if op == nil {
		return "none"
	}
	return string(op.Phase)
}

// recoverRestoreAtStart handles startup recovery when record.json carries an
// active OpKindRestore operation (varlatch/varlatch#591):
//   - PhaseRestoring: refuse clearly with NO child started, never serving a
//     half-restored database under either release;
//   - PhaseRestored: verify floor, release files, and restored database, commit
//     atomically (Current = to, Undone += from, Floor unchanged), then finish
//     forward via finishCommitted;
//   - PhaseCommitted: finish forward via finishCommitted.
func (m *opMachine) recoverRestoreAtStart(ctx context.Context, rec *Record) (childHandle, *Record, error) {
	op := rec.Operation
	if op == nil {
		return nil, rec, nil
	}
	switch op.Phase {
	case PhaseRestoring:
		rerr := fmt.Errorf("%w: restore operation %s (snapshot %s, %s -> %s) was interrupted before completion; stop the container and re-run `launcher restore %s` to finish it",
			errRestoreIncomplete, op.ID, op.SnapshotOperationID, op.From, op.To, op.SnapshotOperationID)
		if m.health != nil {
			m.health.SetRestoreBlocked(op, rec, rerr)
		}
		return nil, rec, rerr

	case PhaseRestored:
		if m.pinnedMode {
			if m.pinnedSeed == nil || !releaseFilesMatch(m.pinnedSeed, op.ToRelease) {
				seedV := "unknown"
				if m.pinnedSeed != nil {
					seedV = m.pinnedSeed.version
				}
				return nil, rec, &pinnedSeedMismatchError{
					seedVersion:    seedV,
					currentVersion: op.To,
					restoreOpID:    op.SnapshotOperationID,
				}
			}
		}
		if _, _, err := m.verifyRestoreTarget(op.ToRelease, rec.Floor, op.SnapshotOperationID); err != nil {
			rerr := fmt.Errorf("%w: %v", errRestoreIncomplete, err)
			if m.health != nil {
				m.health.SetRestoreBlocked(op, rec, rerr)
			}
			return nil, rec, rerr
		}
		if err := m.verifyRestoredDatabase(ctx, op.ToRelease, rec.Floor, op.SnapshotArchiveID); err != nil {
			rerr := fmt.Errorf("%w: %v", errRestoreIncomplete, err)
			if m.health != nil {
				m.health.SetRestoreBlocked(op, rec, rerr)
			}
			return nil, rec, rerr
		}
		committed := m.buildCommittedRestoreRecord(rec)
		if err := m.writeRecord(committed); err != nil {
			if isDurabilityError(err) {
				return m.handleUncertainRecordWrite(ctx, rec, nil, err)
			}
			rerr := fmt.Errorf("%w: committing restored release at startup: %v", errRestoreIncomplete, err)
			if m.health != nil {
				m.health.SetRestoreBlocked(op, rec, rerr)
			}
			return nil, rec, rerr
		}
		rec = committed
		m.log.Info("committed restored release during startup recovery",
			"event", "launcher.restore",
			"opId", op.SnapshotOperationID,
			"restoreOpId", op.ID,
			"from", op.From,
			"to", op.To,
			"floor", rec.Floor,
			"snapshotArchiveId", op.SnapshotArchiveID,
			"snapshotSha256", op.SnapshotSHA256,
		)
		return m.finishCommitted(ctx, rec, nil, nil)

	case PhaseCommitted:
		if m.pinnedMode {
			if m.pinnedSeed == nil || !releaseFilesMatch(m.pinnedSeed, rec.Current) {
				seedV := "unknown"
				if m.pinnedSeed != nil {
					seedV = m.pinnedSeed.version
				}
				return nil, rec, &pinnedSeedMismatchError{
					seedVersion:    seedV,
					currentVersion: rec.Current.Version,
					restoreOpID:    op.SnapshotOperationID,
				}
			}
		}
		return m.finishCommitted(ctx, rec, nil, nil)

	default:
		return nil, rec, fmt.Errorf("%w: restore operation %s has unexpected phase %s", errRestoreIncomplete, op.ID, op.Phase)
	}
}
