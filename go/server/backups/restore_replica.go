// SPDX-License-Identifier: AGPL-3.0-or-later

package backups

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/varlatch/varlatch/go/lib/backup"
	"github.com/varlatch/varlatch/go/lib/replica"
	"github.com/varlatch/varlatch/go/lib/storage"
	"github.com/varlatch/varlatch/go/server/config"
	"github.com/varlatch/varlatch/go/server/replication"
)

// RestoreReplica rebuilds an explicitly chosen point and restores it offline.
// The caller must hold the data directory lock with varlatchd stopped.
func RestoreReplica(ctx context.Context, cfg *config.Config, source replica.ObjectSource, target replica.ExplicitTarget, bek backup.BEK, rootKEK []byte, now func() time.Time) (RestoreResult, error) {
	return RestoreReplicaForInstallation(ctx, cfg, source, target, "", bek, rootKEK, now)
}

// RestoreReplicaForInstallation also binds the rebuilt point to the named installation.
func RestoreReplicaForInstallation(ctx context.Context, cfg *config.Config, source replica.ObjectSource, target replica.ExplicitTarget, installationID string, bek backup.BEK, rootKEK []byte, now func() time.Time) (RestoreResult, error) {
	if err := backup.DistinctKeys(bek, rootKEK); err != nil {
		return RestoreResult{}, err
	}
	if now == nil {
		now = time.Now
	}
	if _, err := storage.PrepareTemp(cfg.DataDir); err != nil {
		return RestoreResult{}, err
	}
	work := filepath.Join(cfg.DataDir, backup.RestoreReplicaWork)
	if err := os.RemoveAll(work); err != nil {
		return RestoreResult{}, err
	}
	if err := os.Mkdir(work, 0o700); err != nil {
		return RestoreResult{}, err
	}
	defer os.RemoveAll(work)
	snapshot := filepath.Join(work, "replica.db")
	result, err := replica.RebuildExplicit(source, bek, snapshot, work, target, replica.ExplicitOptions{
		Rebuild: replica.RebuildOptions{
			Inspector:     replication.SQLiteTipInspector{Context: ctx, InstallationID: installationID},
			BeforeExtract: restoreExtractBudget(work),
		},
	})
	if err != nil {
		return RestoreResult{}, err
	}
	tip := result.Tip
	input, settings, err := verifyReplicaSnapshot(ctx, snapshot, tip, rootKEK)
	if err != nil {
		return RestoreResult{}, err
	}
	return restoreDatabase(ctx, cfg, input, snapshot, tip.WireSHA256[:], settings, rootKEK, now)
}

func verifyReplicaSnapshot(ctx context.Context, snapshot string, tip replica.TipSummary, rootKEK []byte) (backup.Manifest, Configuration, error) {
	var settings Configuration
	if bytes.Equal(bytes.TrimSpace(tip.ConfigJSON), []byte("{}")) {
		// Earlier replica producers did not include host configuration.
		settings = Configuration{FormatVersion: 1, Settings: map[string]string{}}
	} else if err := json.Unmarshal(tip.ConfigJSON, &settings); err != nil || settings.FormatVersion < 1 || settings.Settings == nil {
		return backup.Manifest{}, Configuration{}, errors.New("the replica's configuration.json cannot be read")
	}
	release, err := json.Marshal(backup.GoRelease(tip.Release))
	if err != nil {
		return backup.Manifest{}, Configuration{}, err
	}
	input := backup.Manifest{
		FormatVersion: backup.FormatGo, ArchiveID: tip.RestoreID, InstallationID: tip.InstallationID,
		CreatedAt: tip.HostTime, Release: release,
	}
	if !Compatible(ctx, input, snapshot) {
		return backup.Manifest{}, Configuration{}, fmt.Errorf("this release cannot restore a replica with database schema %d", tip.Release.DatabaseSchema)
	}
	if err := verifyRestoreCanary(ctx, snapshot, tip.InstallationID, rootKEK); err != nil {
		return backup.Manifest{}, Configuration{}, err
	}
	return input, settings, nil
}
