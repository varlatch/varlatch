// SPDX-License-Identifier: AGPL-3.0-or-later

package backups

import (
	"context"
	"crypto/sha256"
	"database/sql"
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

// RestoreReplicaSource identifies the listed chain behind a downloaded prefix.
type RestoreReplicaSource struct {
	ChainID replica.ChainID
	Objects replica.ObjectSource
	Current bool
	// InspectOnly carries a base for its authenticated replacement marker.
	InspectOnly bool
}

// RestoreCopies carries locally staged encrypted copies. Discovery and download
// belong to the caller, which must hold the stopped daemon's data directory lock.
type RestoreCopies struct {
	Archives []string
	// NextArchive, when set, stages one more archive and returns its path,
	// or "" when no further archive is needed. Its argument is the newest
	// archive that has verified so far, nil when none has. Each file it
	// returns is removed once it was opened or refused.
	NextArchive    func(ctx context.Context, verified *backup.Manifest) (string, error)
	Replicas       []RestoreReplicaSource
	ForkState      bool
	InstallationID string
}

type RestoreChoice struct {
	Selection replica.SelectionResult
	Restored  RestoreResult
	Skipped   int
	Issues    []RestoreChainIssue
}

// FailedRestoreChains authenticates replacement bases even if their tips
// cannot be restored. An unusable successor can still disqualify an older tip.
func FailedRestoreChains(ctx context.Context, sources []RestoreReplicaSource, bek backup.BEK, scratch string) (map[replica.ChainID]struct{}, error) {
	failed := make(map[replica.ChainID]struct{})
	if len(sources) < 2 {
		return failed, nil
	}
	installations := make(map[replica.ChainID]string)
	type replacement struct {
		chain        replica.ChainID
		installation string
	}
	replaced := make(map[replacement]struct{})
	for _, source := range sources {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		base, size, err := source.Objects.Base()
		if err != nil {
			if localFailure(err) || errors.Is(err, os.ErrPermission) {
				return nil, err
			}
			continue
		}
		manifest, err := replica.ReadBaseManifest(base, size, bek, scratch)
		_ = base.Close()
		if localFailure(err) || errors.Is(err, os.ErrPermission) {
			return nil, err
		}
		if err != nil || manifest.ChainID != source.ChainID {
			continue
		}
		installations[manifest.ChainID] = manifest.InstallationID
		if manifest.FailedChainID != nil {
			replaced[replacement{*manifest.FailedChainID, manifest.InstallationID}] = struct{}{}
		}
	}
	for marker := range replaced {
		if installations[marker.chain] == marker.installation {
			failed[marker.chain] = struct{}{}
		}
	}
	return failed, nil
}

// RestoreChainIssue describes a skipped chain or a break after a usable prefix.
type RestoreChainIssue struct {
	ChainID replica.ChainID
	Stopped *replica.PrefixStop
	NoSpace bool
}

// IsRestoreSpaceError identifies a storage shortfall while staging or rebuilding.
func IsRestoreSpaceError(err error) bool {
	var space *RemoteSpaceError
	return errors.As(err, &space) || diskFull(err) || errors.Is(err, replica.ErrRestoreDownloadSpace)
}

type preparedCopy struct {
	candidate replica.CopyCandidate
	manifest  backup.Manifest
	database  string
	identity  []byte
	settings  Configuration
	stopped   *replica.PrefixStop
}

type restoreCopyKey struct {
	kind replica.CopyKind
	id   string
	wire replica.Digest
}

func restoreKey(candidate replica.CopyCandidate) restoreCopyKey {
	id := candidate.ArchiveID
	if candidate.Kind == replica.CopyReplica {
		id = candidate.RestoreID
	}
	return restoreCopyKey{candidate.Kind, id, candidate.WireSHA256}
}

// RestoreBestCopy verifies staged copies without opening a restore gate, selects
// by verified audit history, and installs the chosen copy if it can choose.
func RestoreBestCopy(ctx context.Context, cfg *config.Config, copies RestoreCopies, bek backup.BEK, rootKEK []byte, now func() time.Time) (RestoreChoice, error) {
	var out RestoreChoice
	if err := backup.DistinctKeys(bek, rootKEK); err != nil {
		return out, err
	}
	if now == nil {
		now = time.Now
	}
	if _, err := storage.PrepareTemp(cfg.DataDir); err != nil {
		return out, err
	}
	work := filepath.Join(cfg.DataDir, backup.RestoreChoiceWork)
	if err := os.RemoveAll(work); err != nil {
		return out, err
	}
	if err := os.Mkdir(work, 0o700); err != nil {
		return out, err
	}
	defer os.RemoveAll(work)
	failed, err := FailedRestoreChains(ctx, copies.Replicas, bek, work)
	if err != nil {
		return out, err
	}
	var candidates []replica.CopyCandidate
	prepared := map[restoreCopyKey]preparedCopy{}
	accept := func(copy preparedCopy, err error) error {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if err != nil {
			if (localFailure(err) && !IsRestoreSpaceError(err)) || errors.Is(err, os.ErrPermission) {
				return err
			}
			out.Skipped++
			return nil
		}
		if copies.InstallationID != "" && copy.candidate.InstallationID != copies.InstallationID {
			return replica.ErrInstallationMismatch
		}
		candidates = append(candidates, copy.candidate)
		prepared[restoreKey(copy.candidate)] = copy
		return nil
	}
	for i, archive := range copies.Archives {
		scratch := filepath.Join(work, fmt.Sprintf("archive-%d", i))
		if err := accept(prepareRestoreArchive(ctx, archive, scratch, bek, rootKEK)); err != nil {
			return out, err
		}
	}
	var verified *backup.Manifest
	for i := len(copies.Archives); copies.NextArchive != nil; i++ {
		archive, err := copies.NextArchive(ctx, verified)
		if err != nil {
			return out, err
		}
		if archive == "" {
			break
		}
		scratch := filepath.Join(work, fmt.Sprintf("archive-%d", i))
		copy, openErr := prepareRestoreArchive(ctx, archive, scratch, bek, rootKEK)
		if err := os.Remove(archive); err != nil {
			return out, err
		}
		if err := accept(copy, openErr); err != nil {
			return out, err
		}
		if openErr != nil {
			// An older archive may need the space a refused one unpacked into.
			if err := os.RemoveAll(scratch); err != nil {
				return out, err
			}
		} else if verified == nil || copy.manifest.CreatedAt > verified.CreatedAt {
			verified = &copy.manifest
		}
	}
	for i, source := range copies.Replicas {
		if source.InspectOnly {
			continue
		}
		snapshot := filepath.Join(work, fmt.Sprintf("replica-%d.db", i))
		copy, err := prepareRestoreReplica(ctx, source, snapshot, work, bek, rootKEK, replica.FallbackMaxSeq(source.ChainID, failed))
		if err != nil || copy.stopped != nil {
			out.Issues = append(out.Issues, RestoreChainIssue{ChainID: source.ChainID, Stopped: copy.stopped, NoSpace: IsRestoreSpaceError(err)})
		}
		if err := accept(copy, err); err != nil {
			return out, err
		}
	}
	selection, err := replica.SelectRestoreCopy(candidates, replica.SelectOptions{ForkState: copies.ForkState, FailedChains: failed},
		func(candidate replica.CopyCandidate, order int64) (string, bool, error) {
			return restoreEventID(ctx, prepared[restoreKey(candidate)].database, order)
		})
	out.Selection = selection
	if err != nil || out.Selection.Chosen == nil {
		return out, err
	}
	winner := prepared[restoreKey(*out.Selection.Chosen)]
	for _, copy := range prepared {
		if copy.database != winner.database {
			if err := os.Remove(copy.database); err != nil {
				return out, err
			}
		}
	}
	out.Restored, err = restoreDatabase(ctx, cfg, winner.manifest, winner.database, winner.identity, winner.settings, rootKEK, now)
	return out, err
}

func prepareRestoreArchive(ctx context.Context, archive, scratch string, bek backup.BEK, rootKEK []byte) (_ preparedCopy, err error) {
	opened, err := openArchiveWith(ctx, archive, bek, rootKEK, scratch, backup.OpenOptions{
		BeforeExtract: restoreExtractBudget(scratch),
	})
	if err != nil {
		return preparedCopy{}, err
	}
	defer func() {
		if err != nil {
			_ = opened.Close()
		}
	}()
	settings, err := restores(ctx, opened, rootKEK)
	if err != nil {
		return preparedCopy{}, err
	}
	database := opened.Path(backup.ComponentDatabase)
	m := opened.Manifest
	conn, err := sql.Open("sqlite", fileURI(database)+"?mode=ro&immutable=1")
	if err != nil {
		return preparedCopy{}, err
	}
	defer conn.Close()
	var position replica.AuditPosition
	err = conn.QueryRowContext(ctx, "SELECT event_order, id FROM audit_events ORDER BY event_order DESC LIMIT 1").
		Scan(&position.EventOrder, &position.EventID)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return preparedCopy{}, err
	}
	err = nil
	return preparedCopy{
		candidate: replica.CopyCandidate{
			Kind: replica.CopyArchive, InstallationID: m.InstallationID, ArchiveID: m.ArchiveID, HostTime: m.CreatedAt,
			AuditPosition: position, WireSHA256: replica.Digest(sha256.Sum256(opened.ManifestJSON)),
		},
		manifest: m, database: database, identity: opened.ManifestJSON, settings: settings,
	}, nil
}

func prepareRestoreReplica(ctx context.Context, source RestoreReplicaSource, snapshot, scratch string, bek backup.BEK, rootKEK []byte, maxSeq *uint64) (_ preparedCopy, err error) {
	out, err := replica.RebuildChain(source.Objects, bek, snapshot, scratch, replica.RebuildOptions{
		Inspector:     replication.SQLiteTipInspector{Context: ctx},
		BeforeExtract: restoreExtractBudget(scratch),
		MaxSeq:        maxSeq,
	})
	if err != nil {
		return preparedCopy{}, err
	}
	defer func() {
		if err != nil {
			_ = os.Remove(snapshot)
		}
	}()
	if out.Stopped != nil && (localFailure(out.Stopped.Err) || errors.Is(out.Stopped.Err, os.ErrPermission)) {
		return preparedCopy{}, out.Stopped.Err
	}
	if source.ChainID.IsZero() || source.ChainID != out.Tip.ChainID {
		return preparedCopy{}, replica.ErrChainMismatch
	}
	m, settings, err := verifyReplicaSnapshot(ctx, snapshot, out.Tip, rootKEK)
	if err != nil {
		return preparedCopy{}, err
	}
	return preparedCopy{
		candidate: replica.CandidateFromTip(out.Tip, source.Current), manifest: m,
		database: snapshot, identity: out.Tip.WireSHA256[:], settings: settings, stopped: out.Stopped,
	}, nil
}

var restoreAvailableSpace = AvailableSpace

// The authenticated pack is already on disk when extraction starts.
func restoreExtractBudget(scratch string) func(total int64) error {
	return func(total int64) error {
		return checkRestoreSpace(scratch, total, "extract")
	}
}

func checkRestoreSpace(dir string, bytes int64, stage string) error {
	space, err := restoreAvailableSpace(dir)
	if err != nil {
		return &LocalError{Err: err}
	}
	if need := bytes + spaceMargin; space < need {
		return &RemoteSpaceError{Need: need, Available: space, Stage: stage}
	}
	return nil
}

func restoreEventID(ctx context.Context, database string, order int64) (string, bool, error) {
	conn, err := sql.Open("sqlite", fileURI(database)+"?mode=ro&immutable=1")
	if err != nil {
		return "", false, err
	}
	defer conn.Close()
	var id string
	err = conn.QueryRowContext(ctx, "SELECT id FROM audit_events WHERE event_order = ?", order).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		return "", false, nil
	}
	return id, err == nil, err
}
