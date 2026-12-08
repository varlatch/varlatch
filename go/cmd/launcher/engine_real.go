// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/varlatch/varlatch/go/lib/backup"
	"github.com/varlatch/varlatch/go/lib/launcherchan"
)

const (
	defaultDataOpTimeout    = 15 * time.Minute
	defaultBackupTimeout    = 10 * time.Minute
	maxDataOpOutput         = 256 << 10
	dataSpaceMarginBytes    = 64 << 20 // 64 MiB (matches host upgrade engine)
	runtimeMinFreeBytes     = 4 << 20  // 4 MiB headroom for record & metadata
	migrationRollbackWindow = 30 * 24 * time.Hour
)

// realOpEngine runs verified, sandboxed binaries from the runtime volume
// (installed `varlatch __upgrade-data`, installed/target `varlatchd admin ...`)
// and performs hostile-path data-volume checks.
type realOpEngine struct {
	paths    Paths
	confPath string
	dataDir  *dataDirHandle
	log      *slog.Logger
}

func (e *realOpEngine) RunDataOp(ctx context.Context, installed *RecordedRelease, floor string, req dataOpRequest) (dataOpResult, error) {
	ver, err := verifyRecordedReleaseByMeta(e.paths, installed, floor, "varlatch")
	if err != nil {
		return dataOpResult{}, fmt.Errorf("verifying installed varlatch %s: %w", installed.Version, err)
	}
	defer ver.file.Close()

	stdinBytes, err := json.Marshal(req)
	if err != nil {
		return dataOpResult{}, fmt.Errorf("encoding dataOp %s: %w", req.Op, err)
	}
	opCtx, cancel := context.WithTimeout(ctx, defaultDataOpTimeout)
	defer cancel()

	argv := []string{"/opt/varlatch/varlatch", "__upgrade-data"}
	policy := e.paths.sandboxPolicy(true)
	stdout, stderr, exitCode, err := runSandboxedCommandWithStdin(opCtx, e.paths, ver.file, argv, os.Environ(), policy, stdinBytes, maxDataOpOutput)
	if err != nil {
		return dataOpResult{}, fmt.Errorf("running varlatch __upgrade-data (%s): %w", req.Op, err)
	}
	if exitCode != 0 {
		detail := strings.TrimSpace(string(stderr))
		if detail == "" {
			detail = strings.TrimSpace(string(stdout))
		}
		if detail == "" {
			detail = fmt.Sprintf("exit status %d", exitCode)
		}
		if req.Crash != "" && exitCode >= 128 {
			return dataOpResult{}, fmt.Errorf("dataOp %s crashed at hook %s (exit %d): %w", req.Op, req.Crash, exitCode, errSimulatedCrash)
		}
		switch exitCode {
		case 3:
			return dataOpResult{}, fmt.Errorf("dataOp %s: original database missing: %s", req.Op, detail)
		case 4:
			return dataOpResult{}, fmt.Errorf("dataOp %s: installation held by restore: %s", req.Op, detail)
		default:
			return dataOpResult{}, fmt.Errorf("dataOp %s failed (exit %d): %s", req.Op, exitCode, detail)
		}
	}
	var res dataOpResult
	if len(strings.TrimSpace(string(stdout))) > 0 {
		if err := json.Unmarshal(stdout, &res); err != nil {
			return dataOpResult{}, fmt.Errorf("parsing dataOp %s response: %w", req.Op, err)
		}
	}
	return res, nil
}

func (e *realOpEngine) runVarlatchdAdmin(ctx context.Context, rel *RecordedRelease, floor string, timeout time.Duration, adminArgs ...string) ([]byte, error) {
	ver, err := verifyRecordedReleaseByMeta(e.paths, rel, floor, "varlatchd")
	if err != nil {
		return nil, fmt.Errorf("verifying varlatchd %s: %w", rel.Version, err)
	}
	defer ver.file.Close()

	stepCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	argv := append([]string{"/opt/varlatch/varlatchd"}, adminArgs...)
	argv = append(argv, "--config", e.confPath)
	policy := e.paths.sandboxPolicy(true)
	stdout, stderr, exitCode, err := runSandboxedCommand(stepCtx, e.paths, ver.file, argv, os.Environ(), policy, maxAdminStepOutput)
	if err != nil {
		return nil, fmt.Errorf("running varlatchd %v: %w", adminArgs, err)
	}
	if exitCode != 0 {
		detail := strings.TrimSpace(string(stderr))
		if detail == "" {
			detail = strings.TrimSpace(string(stdout))
		}
		return nil, fmt.Errorf("varlatchd %s exited %d: %s", strings.Join(adminArgs, " "), exitCode, detail)
	}
	return stdout, nil
}

func (e *realOpEngine) SchemaStatus(ctx context.Context, rel *RecordedRelease, floor string) (schemaStatusReport, error) {
	out, err := e.runVarlatchdAdmin(ctx, rel, floor, defaultAdminStepTimeout, "admin", "schema", "status", "--json")
	if err != nil {
		return schemaStatusReport{}, err
	}
	var st schemaStatusReport
	if err := json.Unmarshal(out, &st); err != nil {
		return schemaStatusReport{}, fmt.Errorf("parsing admin schema status: %w", err)
	}
	return st, nil
}

func (e *realOpEngine) SchemaIdentity(ctx context.Context, rel *RecordedRelease, floor string, dbPath string) (schemaIdentityReport, error) {
	out, err := e.runVarlatchdAdmin(ctx, rel, floor, defaultAdminStepTimeout, "admin", "schema", "identity", "--json", "--database", dbPath)
	if err != nil {
		return schemaIdentityReport{}, err
	}
	var id schemaIdentityReport
	if err := json.Unmarshal(out, &id); err != nil {
		return schemaIdentityReport{}, fmt.Errorf("parsing admin schema identity: %w", err)
	}
	return id, nil
}

func (e *realOpEngine) SchemaUpgradeCopy(ctx context.Context, target *RecordedRelease, floor string, copyPath string) (int64, error) {
	out, err := e.runVarlatchdAdmin(ctx, target, floor, defaultDataOpTimeout, "admin", "schema", "upgrade", "--json", "--database", copyPath)
	if err != nil {
		return 0, err
	}
	var up struct {
		To int64 `json:"to"`
	}
	if err := json.Unmarshal(out, &up); err != nil || up.To < 1 {
		return 0, fmt.Errorf("parsing admin schema upgrade output: %w", err)
	}
	return up.To, nil
}

type migrationJournalView struct {
	Format      int    `json:"format"`
	ID          string `json:"id"`
	Phase       string `json:"phase"`
	WindowEnded *struct {
		Release string `json:"release"`
		At      string `json:"at"`
	} `json:"windowEnded,omitempty"`
	History []struct {
		Phase string `json:"phase"`
		At    string `json:"at"`
	} `json:"history,omitempty"`
}

func (j *migrationJournalView) switchedTime() (time.Time, bool) {
	for _, s := range j.History {
		if s.Phase == "switched" {
			t, err := time.Parse(time.RFC3339Nano, s.At)
			return t, err == nil
		}
	}
	return time.Time{}, false
}

// CheckGates checks restore hold, maintenance/restore/migration gate, and
// migration journal using hostile-path dataDirHandle I/O (failing closed on
// symlinks, non-regular files, or malformed JSON).
func (e *realOpEngine) CheckGates(now time.Time) error {
	if e.dataDir == nil {
		return errors.New("data directory handle is not open")
	}
	// 1. Restore hold (restore-hold.json).
	holdRaw, present, err := e.dataDir.readOptionalRegular(backup.HoldFile, 64<<10)
	if err != nil {
		return fmt.Errorf("restore hold %s is unreadable: %w", backup.HoldFile, err)
	}
	if present {
		var h backup.Hold
		if json.Unmarshal(holdRaw, &h) == nil && h.ArchiveID != "" {
			return fmt.Errorf("installation is held after restore of archive %s (%s); run `varlatchd admin restore resume` first", h.ArchiveID, backup.HoldFile)
		}
		return fmt.Errorf("installation has an unreadable restore hold (%s)", backup.HoldFile)
	}

	// 2. Maintenance / restore / migration gate (maintenance.json).
	gateRaw, present, err := e.dataDir.readOptionalRegular(backup.GateFile, 64<<10)
	if err != nil {
		return fmt.Errorf("maintenance gate %s is unreadable: %w", backup.GateFile, err)
	}
	if present {
		var g backup.Gate
		if err := json.Unmarshal(gateRaw, &g); err != nil || g.ID == "" {
			return fmt.Errorf("maintenance gate %s is malformed; refusing operation", backup.GateFile)
		}
		if g.Kind != "capture" && g.Kind != "restore" && g.Kind != "migration" {
			return fmt.Errorf("maintenance gate %s has unknown kind %q; refusing operation", backup.GateFile, g.Kind)
		}
		if g.Kind == "capture" && (g.ExpiresAt == nil || *g.ExpiresAt <= 0) {
			return fmt.Errorf("maintenance gate %s capture gate missing expiresAt; refusing operation", backup.GateFile)
		}
		switch {
		case g.Kind == "migration":
			return fmt.Errorf("a migration gate stands (%s, phase %s); finish or abort the migration first", backup.GateFile, g.Phase)
		case g.Kind == "restore":
			return fmt.Errorf("a restore gate stands (%s); finish the restore first", backup.GateFile)
		case g.Active(now):
			return fmt.Errorf("a maintenance gate is active (%s, kind %s, phase %s); end maintenance first", backup.GateFile, g.Kind, g.Phase)
		}
	}

	// 3. Migration journal (migration.json).
	migRaw, present, err := e.dataDir.readOptionalRegular("migration.json", 256<<10)
	if err != nil {
		return fmt.Errorf("migration journal migration.json is unreadable: %w", err)
	}
	if present {
		var mj migrationJournalView
		if err := json.Unmarshal(migRaw, &mj); err != nil || mj.Format != 1 || mj.Phase == "" {
			return errors.New("migration journal migration.json is malformed; refusing operation")
		}
		if mj.Phase != "open" && mj.Phase != "finished" {
			return fmt.Errorf("migration %s is in phase %s; finish or abort it first", mj.ID, mj.Phase)
		}
	}
	return nil
}

func (e *realOpEngine) CheckMigrationWindowEnded(targetEndsWindow bool, now time.Time) (bool, error) {
	if !targetEndsWindow {
		return false, nil
	}
	if e.dataDir == nil {
		return false, errors.New("data directory handle is not open")
	}
	migRaw, present, err := e.dataDir.readOptionalRegular("migration.json", 256<<10)
	if err != nil {
		return false, fmt.Errorf("reading migration.json: %w", err)
	}
	if !present {
		return false, nil
	}
	var mj migrationJournalView
	if err := json.Unmarshal(migRaw, &mj); err != nil || mj.Format != 1 || mj.Phase == "" {
		return false, errors.New("parsing migration.json: malformed migration journal")
	}
	if mj.Phase != "open" && mj.Phase != "finished" {
		return false, fmt.Errorf("migration %s is in phase %s", mj.ID, mj.Phase)
	}
	if mj.Phase == "finished" || mj.WindowEnded != nil {
		return false, nil
	}
	switched, ok := mj.switchedTime()
	if !ok {
		return false, fmt.Errorf("migration journal %s does not say when the migration switched", mj.ID)
	}
	return now.Sub(switched) <= migrationRollbackWindow, nil
}

func (e *realOpEngine) CheckSpace(dbBytes int64) error {
	if dbBytes < 0 {
		dbBytes = 0
	}
	needData := uint64(2*dbBytes) + dataSpaceMarginBytes
	availData, err := freeSpaceBytes(e.paths.DataDir)
	if err != nil {
		return fmt.Errorf("checking free space on data volume %s: %w", e.paths.DataDir, err)
	}
	if availData < needData {
		return fmt.Errorf("insufficient free space on data volume %s: have %d bytes, need %d bytes (2× database + 64 MiB)", e.paths.DataDir, availData, needData)
	}
	availRT, err := freeSpaceBytes(e.paths.RuntimeDir)
	if err != nil {
		return fmt.Errorf("checking free space on runtime volume %s: %w", e.paths.RuntimeDir, err)
	}
	if availRT < runtimeMinFreeBytes {
		return fmt.Errorf("insufficient free space on runtime volume %s: have %d bytes, need at least %d bytes", e.paths.RuntimeDir, availRT, runtimeMinFreeBytes)
	}
	return nil
}

func (e *realOpEngine) HashDataFile(relPath string) (string, bool, error) {
	if e.dataDir == nil {
		return "", false, errors.New("data directory handle is not open")
	}
	return e.dataDir.hashOptionalRegular(relPath)
}

func (e *realOpEngine) HashDataFiles(relPaths ...string) map[string]string {
	if e.dataDir == nil {
		return nil
	}
	out := map[string]string{}
	for _, rel := range relPaths {
		sum, ok, err := e.dataDir.hashOptionalRegular(rel)
		if err == nil && ok {
			out[rel] = sum
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func (e *realOpEngine) VerifyDataLockFree() error {
	if e.dataDir == nil {
		return errors.New("data directory handle is not open")
	}
	return e.dataDir.checkDataLockFree()
}

func (e *realOpEngine) BreakLiveHardLinks(journalID string) error {
	if e.dataDir == nil {
		return errors.New("data directory handle is not open")
	}
	if journalID == "" {
		return nil
	}
	origDir := filepath.Join("upgrades", journalID, "original")
	for _, name := range []string{"varlatch.db", "varlatch.db-wal"} {
		if err := e.dataDir.breakHardLinkIfShared(name, filepath.Join(origDir, name)); err != nil {
			return fmt.Errorf("breaking hard link for %s: %w", name, err)
		}
	}
	return nil
}

func (e *realOpEngine) KillAllOtherProcesses(childPID int) error {
	return killAllOtherProcesses(e.paths, childPID)
}

// offlineBackupSnapshotter is L2b's Snapshotter implementation: it runs the
// installed release's offline `varlatchd admin backup run --json` (without
// `--verify-remote`), copies the resulting archive through hostile-path I/O
// into <runtimeDir>/snapshots/<op.ID>/snapshot.vltbak (fsynced), and checks
// that copy with `varlatchd admin backup restore --check --json`.
type offlineBackupSnapshotter struct {
	engine *realOpEngine
}

func (s *offlineBackupSnapshotter) TakeSnapshot(ctx context.Context, installed *RecordedRelease, floor string, op *Operation) (SnapshotResult, error) {
	out, err := s.engine.runVarlatchdAdmin(ctx, installed, floor, defaultBackupTimeout, "admin", "backup", "run", "--json")
	if err != nil {
		return SnapshotResult{}, fmt.Errorf("offline admin backup run: %w", err)
	}
	var res struct {
		Path      string `json:"path"`
		ArchiveID string `json:"archiveId"`
		CreatedAt string `json:"createdAt"`
	}
	if err := json.Unmarshal(out, &res); err != nil || res.Path == "" || res.ArchiveID == "" {
		return SnapshotResult{}, errors.New("offline admin backup run did not return archive path and archiveId")
	}

	// Read archive relative to DataDir via hostile-path openat2 so symlinks
	// inside the data volume can never lead the launcher elsewhere.
	relArchive, err := filepath.Rel(s.engine.paths.DataDir, res.Path)
	if err != nil || strings.HasPrefix(relArchive, "..") || filepath.IsAbs(relArchive) {
		return SnapshotResult{}, fmt.Errorf("backup archive path %q is outside data directory %s", res.Path, s.engine.paths.DataDir)
	}
	in, err := s.engine.dataDir.openRegular(relArchive)
	if err != nil {
		return SnapshotResult{}, fmt.Errorf("opening backup archive %s: %w", relArchive, err)
	}
	defer in.Close()

	snapsRoot := filepath.Join(s.engine.paths.RuntimeDir, "snapshots")
	opSnapDir := filepath.Join(snapsRoot, op.ID)
	if err := os.MkdirAll(opSnapDir, 0o700); err != nil {
		return SnapshotResult{}, fmt.Errorf("creating snapshot directory %s: %w", opSnapDir, err)
	}
	keptPath := filepath.Join(opSnapDir, "snapshot.vltbak")
	_ = os.Remove(keptPath)
	outFile, err := os.OpenFile(keptPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o400)
	if err != nil {
		return SnapshotResult{}, fmt.Errorf("creating %s: %w", keptPath, err)
	}
	h := sha256.New()
	if _, err := io.Copy(io.MultiWriter(outFile, h), in); err != nil {
		_ = outFile.Close()
		_ = os.Remove(keptPath)
		return SnapshotResult{}, fmt.Errorf("copying snapshot into runtime volume: %w", err)
	}
	if err := outFile.Sync(); err != nil {
		_ = outFile.Close()
		_ = os.Remove(keptPath)
		return SnapshotResult{}, fmt.Errorf("syncing %s: %w", keptPath, err)
	}
	if err := outFile.Close(); err != nil {
		_ = os.Remove(keptPath)
		return SnapshotResult{}, fmt.Errorf("closing %s: %w", keptPath, err)
	}
	if err := fsyncDir(opSnapDir); err != nil {
		return SnapshotResult{}, fmt.Errorf("syncing %s: %w", opSnapDir, err)
	}
	if err := fsyncDir(snapsRoot); err != nil {
		return SnapshotResult{}, fmt.Errorf("syncing %s: %w", snapsRoot, err)
	}
	sum := hex.EncodeToString(h.Sum(nil))

	// Check the runtime-volume copy with the installed verified varlatchd.
	chkOut, err := s.engine.runVarlatchdAdmin(ctx, installed, floor, defaultBackupTimeout, "admin", "backup", "restore", "--check", "--json", "--in", keptPath)
	if err != nil {
		return SnapshotResult{}, fmt.Errorf("verifying snapshot copy with admin backup restore --check: %w", err)
	}
	var chk struct {
		ArchiveID string `json:"archiveId"`
	}
	if err := json.Unmarshal(chkOut, &chk); err != nil || chk.ArchiveID != res.ArchiveID {
		return SnapshotResult{}, fmt.Errorf("snapshot copy check archiveId=%q does not match backup archiveId=%q", chk.ArchiveID, res.ArchiveID)
	}

	return SnapshotResult{
		ArchiveID: res.ArchiveID,
		SHA256:    sum,
		Note:      "offline local snapshot verified (L2b; remote verification is L3)",
	}, nil
}

// realChildStarter starts verified, Landlocked varlatchd children using managedChild.
type realChildStarter struct {
	paths     Paths
	serveArgs []string
	health    *healthServer
	log       *slog.Logger
}

func (s *realChildStarter) StartHeld(rel *RecordedRelease, floor string, expectedSchema int64, requireChecks bool) (childHandle, error) {
	ver, err := verifyRecordedReleaseByMeta(s.paths, rel, floor, "varlatchd")
	if err != nil {
		return nil, fmt.Errorf("verifying release %s varlatchd: %w", rel.Version, err)
	}
	childArgv := append([]string{"/opt/varlatch/varlatchd"}, s.serveArgs...)
	policy := s.paths.sandboxPolicy(true)
	mc, err := startManagedChild(managedChildOpts{
		Paths:              s.paths,
		BinaryFile:         ver.file,
		Argv:               childArgv,
		Env:                os.Environ(),
		Sandbox:            policy,
		ExpectedVersion:    rel.Version,
		ExpectedSchema:     expectedSchema,
		RequireReadyChecks: requireChecks,
		HealthPollInterval: s.paths.HealthPollInterval,
		Log:                s.log,
		OnSandboxConfirmed: func(c sandboxConfirm) {
			if s.health == nil {
				return
			}
			s.health.Update(func(r *HealthReport) {
				r.Sandbox.Active = c.Active
				if c.ABI > 0 {
					r.Sandbox.ABI = c.ABI
				}
				if c.Active {
					r.Sandbox.Available = true
					r.Sandbox.Reason = ""
				} else {
					r.Sandbox.Available = false
					if c.Error != "" {
						r.Sandbox.Reason = c.Error
					}
				}
			})
		},
		OnHealth: func(hc launcherchan.HealthCheck, herr error) {
			if s.health == nil {
				return
			}
			now := s.paths.now().UTC().Format(time.RFC3339)
			s.health.UpdateUnlessStopping(func(r *HealthReport) {
				r.Healthy = herr == nil && hc.Healthy
				r.Child.Healthy = r.Healthy
				r.Child.ChannelActive = true
				if hc.Version != "" {
					r.Child.Version = hc.Version
				}
				if hc.SchemaVersion > 0 {
					r.Child.SchemaVersion = hc.SchemaVersion
				}
				if herr != nil {
					r.Child.HealthDetail = herr.Error()
				} else {
					r.Child.HealthDetail = hc.Detail
				}
				r.Child.LastCheckAt = now
			})
		},
	})
	if err != nil {
		return nil, err
	}
	return mc, nil
}
