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
	"github.com/varlatch/varlatch/go/lib/pathguard"
	"github.com/varlatch/varlatch/go/server/config"
)

const maxDestinationsFileBytes = 256 << 10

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

// validateManagedBackupDestinations enforces ADR-0076 Decision 6 step 8's
// backup destination rules for managed one-click upgrades:
//   - a backup destination must be configured (otherwise guided path only);
//   - the destinations file and the write credentials file it names must both
//     resolve outside the data volume and runtime volume, on the read-only
//     configuration mount (credentials may also live on the read-only keys mount);
//   - hosted-only destinations are refused for one-click (guided path only).
//
// The launcher never reads the credentials file bytes; it only checks its
// resolved location and file type.
func validateManagedBackupDestinations(paths Paths, confPath string) (config.BackupDestinationConfig, error) {
	paths = paths.withDefaults(confPath)
	bcfg, err := config.LoadBackupDestinations(confPath)
	if err != nil {
		return config.BackupDestinationConfig{}, fmt.Errorf("reading backup destination configuration from %s: %w", confPath, err)
	}
	if bcfg.DestinationsFile == "" {
		return config.BackupDestinationConfig{}, errors.New("no backup destination is configured (backup_destinations_file is unset); one-click upgrades require a backup destination on the read-only configuration mount (guided upgrade path only)")
	}

	// ConfDir must itself be disjoint from DataDir so a misconfigured mount
	// cannot place the configuration mount inside the writable data volume.
	disjointConf, err := pathguard.DisjointDirs(paths.DataDir, paths.ConfDir)
	if err != nil {
		return config.BackupDestinationConfig{}, fmt.Errorf("checking config and data directories: %w", err)
	}
	if !disjointConf {
		return config.BackupDestinationConfig{}, fmt.Errorf("configuration directory %s overlaps data directory %s; refusing managed upgrade", paths.ConfDir, paths.DataDir)
	}

	// Destinations file must resolve outside DataDir and RuntimeDir, and inside ConfDir.
	outsideData, err := pathguard.DisjointFromDir(paths.DataDir, bcfg.DestinationsFile)
	if err != nil {
		return config.BackupDestinationConfig{}, fmt.Errorf("resolving backup_destinations_file %s: %w", bcfg.DestinationsFile, err)
	}
	if !outsideData {
		return config.BackupDestinationConfig{}, fmt.Errorf("backup_destinations_file (%s) is inside the data volume %s; in managed mode it must live on the read-only configuration mount %s (guided upgrade path only)", bcfg.DestinationsFile, paths.DataDir, paths.ConfDir)
	}
	if paths.RuntimeDir != "" {
		outsideRT, err := pathguard.DisjointFromDir(paths.RuntimeDir, bcfg.DestinationsFile)
		if err != nil {
			return config.BackupDestinationConfig{}, fmt.Errorf("resolving backup_destinations_file against runtime dir: %w", err)
		}
		if !outsideRT {
			return config.BackupDestinationConfig{}, fmt.Errorf("backup_destinations_file (%s) must not be inside the runtime volume %s", bcfg.DestinationsFile, paths.RuntimeDir)
		}
	}
	inConf, err := pathguard.WithinDir(paths.ConfDir, bcfg.DestinationsFile)
	if err != nil {
		return config.BackupDestinationConfig{}, fmt.Errorf("checking backup_destinations_file %s against %s: %w", bcfg.DestinationsFile, paths.ConfDir, err)
	}
	if !inConf {
		return config.BackupDestinationConfig{}, fmt.Errorf("backup_destinations_file (%s) must be on the read-only configuration mount %s (guided upgrade path only)", bcfg.DestinationsFile, paths.ConfDir)
	}

	resolvedDestFile, err := pathguard.Resolve(bcfg.DestinationsFile)
	if err != nil {
		return config.BackupDestinationConfig{}, fmt.Errorf("resolving backup_destinations_file %s: %w", bcfg.DestinationsFile, err)
	}
	destBytes, err := readRegularFileBounded(resolvedDestFile, maxDestinationsFileBytes)
	if err != nil {
		return config.BackupDestinationConfig{}, fmt.Errorf("reading backup_destinations_file %s: %w", bcfg.DestinationsFile, err)
	}

	// Detect hosted-only destinations explicitly before S3 parsing so the
	// refusal message names the guided-path rule clearly (owner decision 11).
	if isHostedDestinationJSON(destBytes, bcfg.Destination) {
		return config.BackupDestinationConfig{}, fmt.Errorf("backup destination %q is a hosted-only destination; hosted-only destinations cannot be verified offline and require the guided upgrade path", bcfg.Destination)
	}

	dest, err := backup.ReadDestination(resolvedDestFile, bcfg.Destination)
	if err != nil {
		return config.BackupDestinationConfig{}, fmt.Errorf("reading backup destination %q from %s: %w", bcfg.Destination, bcfg.DestinationsFile, err)
	}

	credPath := dest.WriteCredentialsFile
	if !filepath.IsAbs(credPath) {
		credPath = filepath.Join(filepath.Dir(bcfg.DestinationsFile), credPath)
	}
	credOutsideData, err := pathguard.DisjointFromDir(paths.DataDir, credPath)
	if err != nil {
		return config.BackupDestinationConfig{}, fmt.Errorf("resolving destination credentials path %s: %w", credPath, err)
	}
	if !credOutsideData {
		return config.BackupDestinationConfig{}, fmt.Errorf("backup destination %q credentials file (%s) is inside the data volume %s; in managed mode credentials must live on the read-only configuration mount %s (guided upgrade path only)", bcfg.Destination, credPath, paths.DataDir, paths.ConfDir)
	}
	if paths.RuntimeDir != "" {
		credOutsideRT, err := pathguard.DisjointFromDir(paths.RuntimeDir, credPath)
		if err != nil {
			return config.BackupDestinationConfig{}, fmt.Errorf("resolving destination credentials path against runtime dir: %w", err)
		}
		if !credOutsideRT {
			return config.BackupDestinationConfig{}, fmt.Errorf("backup destination %q credentials file (%s) must not be inside the runtime volume %s", bcfg.Destination, credPath, paths.RuntimeDir)
		}
	}
	credInConf, err := pathguard.WithinDir(paths.ConfDir, credPath)
	if err != nil {
		return config.BackupDestinationConfig{}, fmt.Errorf("checking credentials file %s against %s: %w", credPath, paths.ConfDir, err)
	}
	credInKeys := false
	if paths.KeysDir != "" {
		if ok, kerr := pathguard.WithinDir(paths.KeysDir, credPath); kerr == nil && ok {
			// Ensure KeysDir itself is disjoint from DataDir.
			if disj, derr := pathguard.DisjointDirs(paths.DataDir, paths.KeysDir); derr == nil && disj {
				credInKeys = true
			}
		}
	}
	if !credInConf && !credInKeys {
		return config.BackupDestinationConfig{}, fmt.Errorf("backup destination %q credentials file (%s) must be on the read-only configuration mount %s (guided upgrade path only)", bcfg.Destination, credPath, paths.ConfDir)
	}
	resolvedCred, err := pathguard.Resolve(credPath)
	if err != nil {
		return config.BackupDestinationConfig{}, fmt.Errorf("resolving credentials file %s: %w", credPath, err)
	}
	cfi, err := os.Stat(resolvedCred)
	if err != nil {
		return config.BackupDestinationConfig{}, fmt.Errorf("backup destination %q credentials file %s is inaccessible: %w", bcfg.Destination, credPath, err)
	}
	if !cfi.Mode().IsRegular() {
		return config.BackupDestinationConfig{}, fmt.Errorf("backup destination %q credentials file %s is not a regular file", bcfg.Destination, credPath)
	}

	return bcfg, nil
}

// isHostedDestinationJSON reports whether destinations.json declares the named
// destination as hosted-only (e.g. `"type": "hosted"` or `"hosted": true`).
func isHostedDestinationJSON(raw []byte, name string) bool {
	var all map[string]map[string]any
	if err := json.Unmarshal(raw, &all); err != nil {
		return false
	}
	entry, ok := all[name]
	if !ok {
		return false
	}
	if t, ok := entry["type"].(string); ok && strings.EqualFold(strings.TrimSpace(t), "hosted") {
		return true
	}
	if h, ok := entry["hosted"].(bool); ok && h {
		return true
	}
	if u, ok := entry["uploadOnly"].(bool); ok && u {
		return true
	}
	if _, hasDelivery := entry["deliveryCredentialFile"]; hasDelivery {
		return true
	}
	return false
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
