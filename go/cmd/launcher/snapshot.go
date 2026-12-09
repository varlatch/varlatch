// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/varlatch/varlatch/go/lib/backup"
	"github.com/varlatch/varlatch/go/lib/launcherchan"
	"github.com/varlatch/varlatch/go/lib/managedbackup"
	"github.com/varlatch/varlatch/go/server/config"
)

// custodyStatusReport matches `varlatchd admin custody status` JSON output.
type custodyStatusReport struct {
	RootKEKVersion int64                      `json:"rootKekVersion"`
	Attestations   map[string]json.RawMessage `json:"attestations"`
}

// checkCustodyAttestations enforces ADR-0065 Decision 5: both root-kek and
// backup-key must have a recorded Custody Attestation before a one-click
// managed upgrade can proceed.
func checkCustodyAttestations(st custodyStatusReport) error {
	has := func(key string) bool {
		raw, ok := st.Attestations[key]
		if !ok {
			return false
		}
		trimmed := strings.TrimSpace(string(raw))
		return trimmed != "" && trimmed != "null"
	}
	var missing []string
	if !has("root-kek") {
		missing = append(missing, "root-kek")
	}
	if !has("backup-key") {
		missing = append(missing, "backup-key")
	}
	if len(missing) > 0 {
		return fmt.Errorf("missing Custody Attestation for %s; one-click upgrades require attestations for both keys (`varlatchd admin custody attest --key <root-kek|backup-key> --method <copy|passphrase-escrow|shamir-split>`)", strings.Join(missing, " and "))
	}
	return nil
}

// classifyManagedOffsite applies the shared managed-mode backup destination
// rule (go/lib/managedbackup, the same rule varlatchd's Release tab pre-flight
// shows) to this launcher's mounts: where backup_destinations_file and its
// write credentials may live (the read-only configuration mount or the keys
// mount, outside the data and runtime volumes), and whether the destination
// can be written to and read back offline. A refused location or an
// unreadable file is an error: a configuration to correct, never waivable.
//
// The launcher never reads the credentials file bytes; it only checks its
// resolved location and file type.
func classifyManagedOffsite(paths Paths, confPath string) (config.BackupDestinationConfig, managedbackup.Offsite, error) {
	paths = paths.withDefaults(confPath)
	bcfg, err := config.LoadBackupDestinations(confPath)
	if err != nil {
		return config.BackupDestinationConfig{}, "", fmt.Errorf("reading backup destination configuration from %s: %w", confPath, err)
	}
	off, err := managedbackup.Classify(managedMounts(paths), bcfg.DestinationsFile, bcfg.Destination, managedbackup.ContainerFiles)
	if err != nil {
		if managedbackup.IsLocationError(err) {
			return bcfg, "", fmt.Errorf("%w (guided upgrade path only)", err)
		}
		return bcfg, "", err
	}
	return bcfg, off, nil
}

// managedMounts is the launcher's view of the container mounts for the shared
// managed-mode backup destination rule.
func managedMounts(paths Paths) managedbackup.Mounts {
	return managedbackup.Mounts{DataDir: paths.DataDir, RuntimeDir: paths.RuntimeDir, ConfDir: paths.ConfDir, KeysDir: paths.KeysDir}
}

// validateManagedBackupDestinations enforces ADR-0076 Decision 6 step 8's
// backup destination rules for a managed upgrade WITH an off-site copy: the
// destination must be usable (classifyManagedOffsite). With no destination,
// or a hosted-only or upload-only one, the upgrade goes ahead only with the
// admin's confirmation to upgrade without an off-site copy (checkOffsiteWaiver).
func validateManagedBackupDestinations(paths Paths, confPath string) (config.BackupDestinationConfig, error) {
	bcfg, off, err := classifyManagedOffsite(paths, confPath)
	if err != nil {
		return bcfg, err
	}
	if off != managedbackup.Usable {
		return bcfg, offsiteUnusableError(off, bcfg.Destination)
	}
	return bcfg, nil
}

// offsiteConfirmHint names the two ways to confirm an upgrade without an
// off-site copy.
const offsiteConfirmHint = "the Release tab's confirmation, or varlatch upgrade --remote --without-offsite-backup"

// offsiteUnusableError is the refusal of an upgrade filed without the waiver
// when the off-site destination cannot be used.
func offsiteUnusableError(off managedbackup.Offsite, destination string) error {
	switch off {
	case managedbackup.None:
		return errors.New("no backup destination is configured (backup_destinations_file is unset): a managed upgrade then goes ahead only after the admin confirms upgrading without an off-site copy (" + offsiteConfirmHint + ")")
	case managedbackup.HostedOnly:
		return fmt.Errorf("backup destination %q is a hosted-only destination: hosted-only destinations cannot be verified offline, so a managed upgrade goes ahead only after the admin confirms upgrading without an off-site copy (%s)", destination, offsiteConfirmHint)
	case managedbackup.UploadOnly:
		return fmt.Errorf("backup destination %q is an upload-only destination: its copy cannot be read back offline, so a managed upgrade goes ahead only after the admin confirms upgrading without an off-site copy (%s)", destination, offsiteConfirmHint)
	}
	return fmt.Errorf("backup destination %q cannot be used (%s)", destination, off)
}

// isUploadOnlyRemoteError detects an S3/hosted upload-only write key refusal
// (403 / AccessDenied on read-back) so we surface the guided-path message.
func isUploadOnlyRemoteError(err error) bool {
	if err == nil {
		return false
	}
	low := strings.ToLower(err.Error())
	return strings.Contains(low, "upload-only") ||
		strings.Contains(low, "accessdenied") ||
		strings.Contains(low, "refused to read") ||
		strings.Contains(low, "may not read")
}

// trustedBackupSnapshotter implements Snapshotter for ADR-0076 Decision 6 step 8.
//
// For real staged requests (op.DevTrigger == false):
//   - enforces the destinations-file rule and hosted-only refusal;
//   - enforces Custody Attestations for both root-kek and backup-key;
//   - runs offline `varlatchd admin backup run --json --verify-remote` from the
//     installed release's verified binary;
//   - copies the archive through hostile-path I/O into snapshots/<op.ID>/snapshot.vltbak
//     and fsyncs it (firing the optional onCopied crash hook right after);
//   - verifies byte-equal remote read-back (downloaded remote SHA-256 == kept copy SHA-256);
//   - runs `varlatchd admin backup restore --check --json --in <kept>` and checks
//     that the archive id and installation id match this installation.
//
// For L2b dev-trigger runs (op.DevTrigger == true):
//   - runs the local offline snapshot without --verify-remote so dev-op tests
//     keep working without external S3 storage.
type trustedBackupSnapshotter struct {
	engine *realOpEngine
}

func (s *trustedBackupSnapshotter) TakeSnapshot(ctx context.Context, installed *RecordedRelease, floor string, op *Operation, onCopied func() error) (SnapshotResult, error) {
	if op != nil && op.DevTrigger {
		return s.takeDevLocalSnapshot(ctx, installed, floor, op, onCopied)
	}
	if op != nil && op.Offsite == launcherchan.OffsiteWaived {
		return s.takeWaivedLocalSnapshot(ctx, installed, floor, op, onCopied)
	}

	if _, err := validateManagedBackupDestinations(s.engine.paths, s.engine.confPath); err != nil {
		return SnapshotResult{}, err
	}
	cust, err := s.engine.CustodyStatus(ctx, installed, floor)
	if err != nil {
		return SnapshotResult{}, fmt.Errorf("checking custody attestations offline: %w", err)
	}
	if err := checkCustodyAttestations(cust); err != nil {
		return SnapshotResult{}, err
	}

	out, err := s.engine.runVarlatchdAdmin(ctx, installed, floor, defaultBackupTimeout, "admin", "backup", "run", "--json", "--verify-remote")
	if err != nil {
		if isUploadOnlyRemoteError(err) {
			return SnapshotResult{}, fmt.Errorf("offline remote backup read-back refused (upload-only or hosted-only destination requires guided upgrade path): %w", err)
		}
		return SnapshotResult{}, fmt.Errorf("offline admin backup run --verify-remote: %w", err)
	}
	var res struct {
		Path         string `json:"path"`
		ArchiveID    string `json:"archiveId"`
		SHA256       string `json:"sha256"`
		RemoteSHA256 string `json:"remoteSha256"`
		CreatedAt    string `json:"createdAt"`
	}
	if err := json.Unmarshal(out, &res); err != nil || res.Path == "" || res.ArchiveID == "" {
		return SnapshotResult{}, errors.New("offline admin backup run did not return archive path and archiveId")
	}

	keptPath, keptSHA, err := s.copyArchiveToRuntime(res.Path, op.ID)
	if err != nil {
		return SnapshotResult{}, err
	}
	if onCopied != nil {
		if err := onCopied(); err != nil {
			return SnapshotResult{}, err
		}
	}

	// Byte-equal read-back check: the downloaded remote copy's SHA-256 MUST
	// equal the protected local copy in the runtime volume.
	if !isHexSHA256(res.RemoteSHA256) {
		return SnapshotResult{}, errors.New("offline backup --verify-remote did not report a valid downloaded archive SHA-256; refusing unverified byte-equal read-back")
	}
	if res.RemoteSHA256 != keptSHA {
		return SnapshotResult{}, fmt.Errorf("remote backup byte-equal read-back mismatch: downloaded SHA-256 %s does not equal protected local copy %s", res.RemoteSHA256, keptSHA)
	}
	if res.SHA256 != "" && res.SHA256 != keptSHA {
		return SnapshotResult{}, fmt.Errorf("local backup archive SHA-256 %s changed before copy into runtime volume (%s)", res.SHA256, keptSHA)
	}

	if err := s.verifyKeptSnapshot(ctx, installed, floor, keptPath, res.ArchiveID, op.InstallationID); err != nil {
		return SnapshotResult{}, err
	}

	return SnapshotResult{
		ArchiveID: res.ArchiveID,
		SHA256:    keptSHA,
		Note:      "trusted offline snapshot verified with byte-equal remote read-back",
	}, nil
}

func (s *trustedBackupSnapshotter) takeDevLocalSnapshot(ctx context.Context, installed *RecordedRelease, floor string, op *Operation, onCopied func() error) (SnapshotResult, error) {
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
	keptPath, keptSHA, err := s.copyArchiveToRuntime(res.Path, op.ID)
	if err != nil {
		return SnapshotResult{}, err
	}
	if onCopied != nil {
		if err := onCopied(); err != nil {
			return SnapshotResult{}, err
		}
	}
	if err := s.verifyKeptSnapshot(ctx, installed, floor, keptPath, res.ArchiveID, op.InstallationID); err != nil {
		return SnapshotResult{}, err
	}
	return SnapshotResult{
		ArchiveID: res.ArchiveID,
		SHA256:    keptSHA,
		Note:      "offline local snapshot verified (dev trigger)",
	}, nil
}

// takeWaivedLocalSnapshot is step 8 for an upgrade the admin confirmed
// without an off-site copy: the same offline snapshot, copied into the
// runtime volume and checked with restore --check, with no remote read-back.
// The destination is classified again (it must still be one that can be
// waived) and the custody attestations are still required. With a
// hosted-only or upload-only destination configured, `admin backup run`
// still tries its upload; a failed upload is reported but does not stop the
// upgrade, as the admin waived the off-site copy, and the kept archive is
// what restore --check verifies.
func (s *trustedBackupSnapshotter) takeWaivedLocalSnapshot(ctx context.Context, installed *RecordedRelease, floor string, op *Operation, onCopied func() error) (SnapshotResult, error) {
	bcfg, off, err := classifyManagedOffsite(s.engine.paths, s.engine.confPath)
	if err != nil {
		return SnapshotResult{}, err
	}
	if err := checkOffsiteWaiver(off, bcfg.Destination, true); err != nil {
		return SnapshotResult{}, err
	}
	cust, err := s.engine.CustodyStatus(ctx, installed, floor)
	if err != nil {
		return SnapshotResult{}, fmt.Errorf("checking custody attestations offline: %w", err)
	}
	if err := checkCustodyAttestations(cust); err != nil {
		return SnapshotResult{}, err
	}
	out, runErr := s.engine.runVarlatchdAdminKeepOutput(ctx, installed, floor, defaultBackupTimeout, "admin", "backup", "run", "--json")
	var res struct {
		Path      string `json:"path"`
		ArchiveID string `json:"archiveId"`
		SHA256    string `json:"sha256"`
	}
	if err := json.Unmarshal(out, &res); err != nil || res.Path == "" || res.ArchiveID == "" {
		if runErr != nil {
			return SnapshotResult{}, fmt.Errorf("offline admin backup run: %w", runErr)
		}
		return SnapshotResult{}, errors.New("offline admin backup run did not return archive path and archiveId")
	}
	if runErr != nil && off == managedbackup.None {
		// With no destination there is no upload to fail: any failure is the
		// local archive's own.
		return SnapshotResult{}, fmt.Errorf("offline admin backup run: %w", runErr)
	}
	keptPath, keptSHA, err := s.copyArchiveToRuntime(res.Path, op.ID)
	if err != nil {
		return SnapshotResult{}, err
	}
	if onCopied != nil {
		if err := onCopied(); err != nil {
			return SnapshotResult{}, err
		}
	}
	if res.SHA256 != "" && res.SHA256 != keptSHA {
		return SnapshotResult{}, fmt.Errorf("local backup archive SHA-256 %s changed before copy into runtime volume (%s)", res.SHA256, keptSHA)
	}
	if err := s.verifyKeptSnapshot(ctx, installed, floor, keptPath, res.ArchiveID, op.InstallationID); err != nil {
		return SnapshotResult{}, err
	}
	note := waivedSnapshotNote
	if runErr != nil {
		note += "; its upload to " + bcfg.Destination + " failed and was not needed"
	}
	return SnapshotResult{ArchiveID: res.ArchiveID, SHA256: keptSHA, Note: note}, nil
}

// waivedSnapshotNote is the snapshot note of an upgrade without an off-site
// copy.
const waivedSnapshotNote = "offline local snapshot verified (no off-site copy: the admin confirmed upgrading without one)"

func (s *trustedBackupSnapshotter) copyArchiveToRuntime(archivePath, opID string) (string, string, error) {
	relArchive, err := filepath.Rel(s.engine.paths.DataDir, archivePath)
	if err != nil || strings.HasPrefix(relArchive, "..") || filepath.IsAbs(relArchive) {
		return "", "", fmt.Errorf("backup archive path %q is outside data directory %s", archivePath, s.engine.paths.DataDir)
	}

	snapsRoot := filepath.Join(s.engine.paths.RuntimeDir, "snapshots")
	opSnapDir := filepath.Join(snapsRoot, opID)
	if err := os.MkdirAll(opSnapDir, 0o700); err != nil {
		return "", "", fmt.Errorf("creating snapshot directory %s: %w", opSnapDir, err)
	}
	keptPath := filepath.Join(opSnapDir, "snapshot.vltbak")
	_ = os.Remove(keptPath)

	_, sum, err := s.engine.dataDir.copyRegularBounded(relArchive, keptPath, int64(backup.MaxArchiveBytes), 0o400)
	if err != nil {
		_ = os.Remove(keptPath)
		return "", "", fmt.Errorf("copying snapshot %s into runtime volume: %w", relArchive, err)
	}
	if err := fsyncDir(opSnapDir); err != nil {
		return "", "", fmt.Errorf("syncing %s: %w", opSnapDir, err)
	}
	if err := fsyncDir(snapsRoot); err != nil {
		return "", "", fmt.Errorf("syncing %s: %w", snapsRoot, err)
	}
	return keptPath, sum, nil
}

func (s *trustedBackupSnapshotter) verifyKeptSnapshot(ctx context.Context, installed *RecordedRelease, floor, keptPath, wantArchiveID, wantInstallation string) error {
	chkOut, err := s.engine.runVarlatchdAdmin(ctx, installed, floor, defaultBackupTimeout, "admin", "backup", "restore", "--check", "--json", "--in", keptPath)
	if err != nil {
		return fmt.Errorf("verifying snapshot copy with admin backup restore --check: %w", err)
	}
	var chk struct {
		ArchiveID    string `json:"archiveId"`
		Installation string `json:"installation"`
	}
	if err := json.Unmarshal(chkOut, &chk); err != nil || chk.ArchiveID != wantArchiveID {
		return fmt.Errorf("snapshot copy check archiveId=%q does not match backup archiveId=%q", chk.ArchiveID, wantArchiveID)
	}
	if chk.Installation == "" {
		return errors.New("snapshot copy check returned empty installation id")
	}
	if wantInstallation != "" && chk.Installation != wantInstallation {
		return fmt.Errorf("snapshot copy belongs to installation %q, not this installation %q", chk.Installation, wantInstallation)
	}
	return nil
}
