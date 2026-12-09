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
	"github.com/varlatch/varlatch/go/lib/managedbackup"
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
	out, err := e.runVarlatchdAdminKeepOutput(ctx, rel, floor, timeout, adminArgs...)
	if err != nil {
		return nil, err
	}
	return out, nil
}

// runVarlatchdAdminKeepOutput is runVarlatchdAdmin that also returns stdout
// when the command exits non-zero (with the error): `admin backup run --json`
// prints the local archive it made even when its upload fails.
func (e *realOpEngine) runVarlatchdAdminKeepOutput(ctx context.Context, rel *RecordedRelease, floor string, timeout time.Duration, adminArgs ...string) ([]byte, error) {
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
		return stdout, fmt.Errorf("varlatchd %s exited %d: %s", strings.Join(adminArgs, " "), exitCode, detail)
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

func (e *realOpEngine) CustodyStatus(ctx context.Context, rel *RecordedRelease, floor string) (custodyStatusReport, error) {
	out, err := e.runVarlatchdAdmin(ctx, rel, floor, defaultAdminStepTimeout, "admin", "custody", "status")
	if err != nil {
		return custodyStatusReport{}, err
	}
	var st custodyStatusReport
	if err := json.Unmarshal(out, &st); err != nil {
		return custodyStatusReport{}, fmt.Errorf("parsing admin custody status: %w", err)
	}
	return st, nil
}

// PreFlightBackup executes ADR-0076 Decision 6 step 6 while varlatchd still
// serves: checks the managed backup destination rules and custody attestations,
// then runs `admin backup run --json --verify-remote` through the running
// server's path so a broken destination ends the upgrade before any downtime.
// The result is treated as the server's word only; the trusted offline snapshot
// still runs in step 8 after the server stops.
//
// waived (the admin confirmed upgrading without an off-site copy) still
// checks the destination's configuration and the custody attestations, and
// skips only the remote backup check.
func (e *realOpEngine) PreFlightBackup(ctx context.Context, rel *RecordedRelease, floor string, waived bool) error {
	bcfg, off, err := classifyManagedOffsite(e.paths, e.confPath)
	if err != nil {
		return err
	}
	if err := checkOffsiteWaiver(off, bcfg.Destination, waived); err != nil {
		return err
	}
	cust, err := e.CustodyStatus(ctx, rel, floor)
	if err != nil {
		return fmt.Errorf("checking custody attestations before backup: %w", err)
	}
	if err := checkCustodyAttestations(cust); err != nil {
		return err
	}
	if waived {
		return nil
	}
	if _, err := e.runVarlatchdAdmin(ctx, rel, floor, defaultBackupTimeout, "admin", "backup", "run", "--json", "--verify-remote"); err != nil {
		if isUploadOnlyRemoteError(err) {
			return fmt.Errorf("pre-flight remote backup check refused (upload-only or hosted-only destination requires guided upgrade path): %w", err)
		}
		return fmt.Errorf("pre-flight backup check failed (before stopping server): %w", err)
	}
	return nil
}

// ManagedOffsite classifies the managed off-site destination
// (go/lib/managedbackup): an error is a misplaced or unreadable
// configuration, which is never waived.
func (e *realOpEngine) ManagedOffsite() (managedbackup.Offsite, string, error) {
	bcfg, off, err := classifyManagedOffsite(e.paths, e.confPath)
	return off, bcfg.Destination, err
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

func (e *realOpEngine) CheckSpace(dbBytes, releaseBytes int64) error {
	if dbBytes < 0 {
		dbBytes = 0
	}
	if releaseBytes < 0 {
		releaseBytes = 0
	}
	needData := uint64(2*dbBytes) + dataSpaceMarginBytes
	availData, err := e.paths.freeSpace(e.paths.DataDir)
	if err != nil {
		return fmt.Errorf("checking free space on data volume %s: %w", e.paths.DataDir, err)
	}
	if availData < needData {
		return fmt.Errorf("insufficient free space on data volume %s: have %d bytes, need %d bytes (2× database + 64 MiB)", e.paths.DataDir, availData, needData)
	}
	needRT := uint64(releaseBytes) + uint64(dbBytes) + runtimeMinFreeBytes
	availRT, err := e.paths.freeSpace(e.paths.RuntimeDir)
	if err != nil {
		return fmt.Errorf("checking free space on runtime volume %s: %w", e.paths.RuntimeDir, err)
	}
	if availRT < needRT {
		return fmt.Errorf("insufficient free space on runtime volume %s: have %d bytes, need %d bytes (release %d + snapshot %d + metadata headroom)", e.paths.RuntimeDir, availRT, needRT, releaseBytes, dbBytes)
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

// VerifyKeptSnapshot re-hashes <runtimeDir>/snapshots/<opID>/snapshot.vltbak
// via openRegularNoFollow and proves it still matches wantSHA256 before step 8
// runs swap on an irreversible upgrade (ADR-0076 Decision 6 step 8, L4).
func (e *realOpEngine) VerifyKeptSnapshot(opID, wantArchiveID, wantSHA256 string) error {
	if !validSafeToken(opID) {
		return fmt.Errorf("invalid snapshot operation id %q", opID)
	}
	if wantArchiveID == "" || !isHexSHA256(wantSHA256) {
		return errors.New("operation is missing verified snapshot archiveId or sha256")
	}
	snapPath := filepath.Join(e.paths.RuntimeDir, "snapshots", opID, "snapshot.vltbak")
	f, err := openRegularNoFollow(snapPath)
	if err != nil {
		return fmt.Errorf("opening kept snapshot %s: %w", snapPath, err)
	}
	defer f.Close()
	got, err := hashFileSHA256(f)
	if err != nil {
		return fmt.Errorf("hashing kept snapshot %s: %w", snapPath, err)
	}
	if got != wantSHA256 {
		return fmt.Errorf("kept snapshot %s (archive %s) SHA-256 changed before swap (got %s, want %s)", snapPath, wantArchiveID, got, wantSHA256)
	}
	return nil
}

// CheckRestoreSnapshot runs the target release's sandboxed `admin backup restore
// --check --json --in <snapshotPath>` to prove the keys, archive, and release
// compatibility before touching the record or database.
func (e *realOpEngine) CheckRestoreSnapshot(ctx context.Context, target *RecordedRelease, floor, snapshotPath, wantArchiveID string) error {
	out, err := e.runVarlatchdAdmin(ctx, target, floor, defaultBackupTimeout,
		"admin", "backup", "restore", "--check", "--json", "--in", snapshotPath)
	if err != nil {
		return fmt.Errorf("admin backup restore --check failed: %w", err)
	}
	var chk struct {
		ArchiveID    string `json:"archiveId"`
		Installation string `json:"installation"`
		Restores     bool   `json:"restores"`
	}
	if err := json.Unmarshal(out, &chk); err != nil {
		return fmt.Errorf("parsing admin backup restore --check output: %w", err)
	}
	if chk.ArchiveID == "" || (wantArchiveID != "" && chk.ArchiveID != wantArchiveID) {
		return fmt.Errorf("snapshot archiveId=%q does not match recorded archiveId=%q", chk.ArchiveID, wantArchiveID)
	}
	if !chk.Restores {
		return fmt.Errorf("release %s reports it cannot restore archive %s", target.Version, chk.ArchiveID)
	}
	return nil
}

// RestoreBackup runs the target release's verified, sandboxed `varlatchd admin
// backup restore --in <snapshotPath>` against the stopped data directory.
func (e *realOpEngine) RestoreBackup(ctx context.Context, target *RecordedRelease, floor, snapshotPath string) error {
	_, err := e.runVarlatchdAdmin(ctx, target, floor, defaultBackupTimeout,
		"admin", "backup", "restore", "--in", snapshotPath)
	return err
}

// VerifyRestoredState verifies via hostile-path I/O that no restore gate
// (`maintenance.json`) remains and that `restore-hold.json` records the
// expected restored archive id.
func (e *realOpEngine) VerifyRestoredState(wantArchiveID string) error {
	if e.dataDir == nil {
		return errors.New("data directory handle is not open")
	}
	gateRaw, gatePresent, err := e.dataDir.readOptionalRegular(backup.GateFile, 64<<10)
	if err != nil {
		return fmt.Errorf("checking %s after restore: %w", backup.GateFile, err)
	}
	if gatePresent {
		var g backup.Gate
		if json.Unmarshal(gateRaw, &g) == nil && g.Kind != "" {
			return fmt.Errorf("restore gate %s (kind %s) is still present after restore", backup.GateFile, g.Kind)
		}
		return fmt.Errorf("maintenance gate %s is still present after restore", backup.GateFile)
	}
	holdRaw, holdPresent, err := e.dataDir.readOptionalRegular(backup.HoldFile, 64<<10)
	if err != nil {
		return fmt.Errorf("reading %s after restore: %w", backup.HoldFile, err)
	}
	if !holdPresent {
		return fmt.Errorf("expected restore hold %s is missing after restore", backup.HoldFile)
	}
	var h backup.Hold
	if err := json.Unmarshal(holdRaw, &h); err != nil || h.ArchiveID == "" {
		return fmt.Errorf("restore hold %s is malformed after restore", backup.HoldFile)
	}
	if wantArchiveID != "" && h.ArchiveID != wantArchiveID {
		return fmt.Errorf("restore hold %s names archive %q, want %q", backup.HoldFile, h.ArchiveID, wantArchiveID)
	}
	return nil
}

func hashFileSHA256(f *os.File) (string, error) {
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return "", err
	}
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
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
		Health:             s.health,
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
