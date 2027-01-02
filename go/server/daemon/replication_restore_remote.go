// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build linux

package daemon

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"

	"github.com/varlatch/varlatch/go/lib/backup"
	"github.com/varlatch/varlatch/go/lib/backup/hosted"
	"github.com/varlatch/varlatch/go/lib/replica"
	"github.com/varlatch/varlatch/go/server/backups"
	"github.com/varlatch/varlatch/go/server/config"
)

var hostedRestoreProvider = hosted.NewProvider

// Keep space for the largest staged copy's unpacking and installation.
// The authenticated expansion size is checked again by the rebuild.
type restoreStageBudget struct {
	reserve   int64
	freeSpace func(string) (int64, error)
}

func (b *restoreStageBudget) available(dir string, reserve int64) (int64, error) {
	read := b.freeSpace
	if read == nil {
		read = backups.AvailableSpace
	}
	free, err := read(dir)
	return free - max(b.reserve, reserve), err
}

func restoreStageReserve(baseBytes int64, inspectOnly bool) int64 {
	var pages int64
	if !inspectOnly {
		pages = baseBytes
	}
	return backups.RequiredRemoteSpace(baseBytes, pages) - baseBytes
}

func restoreHostedCopy(ctx context.Context, cfg *config.Config, args map[string]string, bek backup.BEK, rootKEK []byte, stdout io.Writer) (backups.RestoreResult, string, error) {
	credentialType, credentialFile := "token", args["--download-token-file"]
	if args["--read-key-file"] != "" {
		credentialType, credentialFile = "key", args["--read-key-file"]
	}
	raw, err := hosted.ReadSecretFile(credentialFile)
	if err != nil {
		return backups.RestoreResult{}, "", fmt.Errorf("cannot read the hosted restore credential: %w", err)
	}
	credential, err := hosted.ParseReadCredential(credentialType, raw)
	clear(raw)
	if err != nil {
		return backups.RestoreResult{}, "", err
	}
	defer credential.Clear()
	allow, err := hosted.ParseAllowPrefixes(args["--storage-allow"])
	if err != nil {
		return backups.RestoreResult{}, "", err
	}
	storage := hosted.StorageOptions{Check: hosted.PublicCheck(allow)}
	var provider *hosted.Provider
	var copies backups.RestoreCopies
	if credential.Key != nil {
		store, err := parseArchiveStore(args["--archive-store"])
		if err != nil {
			return backups.RestoreResult{}, "", err
		}
		copies.InstallationID = credential.Key.InstallationID
		provider, err = hostedRestoreProvider(*store, credential.Key, credential.Key.Slot, "", hosted.ProviderOptions{Storage: storage})
		if err != nil {
			return backups.RestoreResult{}, "", err
		}
	}
	endpoint := args["--endpoint"]
	if endpoint == "" {
		endpoint = backup.DefaultHostedEndpoint
	}
	work := filepath.Join(cfg.DataDir, backup.RestoreDownloadWork)
	if err := os.RemoveAll(work); err != nil {
		return backups.RestoreResult{}, "", err
	}
	if err := os.Mkdir(work, 0o700); err != nil {
		return backups.RestoreResult{}, "", err
	}
	defer os.RemoveAll(work)
	gate, err := backup.ReadGate(cfg.DataDir)
	if err != nil {
		return backups.RestoreResult{}, "", err
	}
	var pending string
	if gate != nil && gate.Kind == "restore" && gate.ArchiveID != nil {
		pending = *gate.ArchiveID
	}
	var budget restoreStageBudget
	if args["--from"] != "archive" {
		var srcs []backups.RestoreReplicaSource
		var choice replica.ExplicitTarget
		if provider == nil {
			srcs, choice, err = hostedReplicaSources(ctx, args, endpoint, credential.Token, work, pending, stdout, &budget)
		} else {
			srcs, choice, err = directReplicaSources(ctx, args, provider, work, pending, stdout, &budget)
		}
		if err != nil {
			return backups.RestoreResult{}, "", err
		}
		if !choice.ChainID.IsZero() {
			result, err := restoreHostedReplicaPoint(ctx, cfg, srcs, choice, work, copies.InstallationID, bek, rootKEK)
			return result, "replica", err
		}
		copies.Replicas = srcs
	}
	var supply *archiveSupply
	if args["--from"] != "replica" {
		var archives []remoteArchive
		if provider == nil {
			control, cerr := hostedControl(endpoint)
			if cerr != nil {
				return backups.RestoreResult{}, "", cerr
			}
			defer control.CloseIdle()
			archives, err = tokenArchives(ctx, hosted.Retrieval{Control: control, Credential: credential, Storage: storage})
		} else {
			archives, err = providerArchives(ctx, provider)
		}
		if err != nil {
			return backups.RestoreResult{}, "", err
		}
		supply = newArchiveSupply(archives, work, pending, stdout, &budget)
		copies.NextArchive = supply.next
	}
	out, err := backups.RestoreBestCopy(ctx, cfg, copies, bek, rootKEK, nil)
	for _, candidate := range out.Selection.Candidates {
		if candidate.Kind == replica.CopyReplica {
			fmt.Fprintf(stdout, "Verified replica chain %s through sequence %d at audit position %d (host time %s).\n",
				candidate.ChainID, candidate.LastSeq, candidate.AuditPosition.EventOrder, candidate.HostTime)
		} else {
			fmt.Fprintf(stdout, "Verified archive %s at audit position %d (host time %s).\n", candidate.ArchiveID, candidate.AuditPosition.EventOrder, candidate.HostTime)
		}
	}
	for _, issue := range out.Issues {
		if issue.NoSpace {
			fmt.Fprintf(stdout, "Skipped replica chain %s because the rebuild needs more disk space.\n", issue.ChainID)
		} else if issue.Stopped != nil {
			fmt.Fprintf(stdout, "Replica chain %s stopped at sequence %d because that segment could not be verified.\n", issue.ChainID, issue.Stopped.Seq)
		} else {
			fmt.Fprintf(stdout, "Skipped replica chain %s because its database or keys could not be verified.\n", issue.ChainID)
		}
	}
	supply.report()
	if out.Skipped > 0 {
		fmt.Fprintf(stdout, "Skipped %d copies that could not be verified.\n", out.Skipped)
	}
	if err != nil {
		return out.Restored, "", err
	}
	if out.Selection.Chosen == nil {
		if out.Selection.Outcome == replica.OutcomeDiverged {
			return out.Restored, "", errors.New("the verified copies have diverged: choose --chain or --from archive")
		}
		if pending != "" {
			if supply != nil && supply.failed != nil {
				return out.Restored, "", fmt.Errorf("the restore of %s is still pending and its copy is unavailable: %w", pending, supply.failed)
			}
			return out.Restored, "", fmt.Errorf("the restore of %s is still pending and its copy is unavailable", pending)
		}
		if supply != nil && supply.failed != nil {
			return out.Restored, "", fmt.Errorf("no usable hosted copy was found: %w", supply.failed)
		}
		return out.Restored, "", errors.New("no usable hosted copy was found")
	}
	chosen := out.Selection.Chosen
	fmt.Fprintf(stdout, "Chose the %s at audit position %d based on the verified audit history.\n", chosen.Kind, chosen.AuditPosition.EventOrder)
	return out.Restored, out.Selection.Chosen.Kind.String(), nil
}

func stageRestoreArchive(work string, index int, id string, size int64, stdout io.Writer, budget *restoreStageBudget, fetch func(string) error) (string, error) {
	reserve := restoreStageReserve(size, false)
	space, err := budget.available(work, reserve)
	if err != nil {
		return "", err
	}
	if size > space {
		fmt.Fprintf(stdout, "Skipped archive %s because staging it would use the restore workspace.\n", id)
		return "", nil
	}
	path := filepath.Join(work, fmt.Sprintf("archive-%d.vltbak", index))
	if err := fetch(path); err != nil {
		if backups.IsRestoreSpaceError(err) || errors.Is(err, hosted.ErrDownloadSpace) {
			fmt.Fprintf(stdout, "Skipped archive %s because storage space ran out.\n", id)
			return "", nil
		}
		return "", err
	}
	budget.reserve = max(budget.reserve, reserve)
	return path, nil
}

func restoreHostedReplicaPoint(ctx context.Context, cfg *config.Config, sources []backups.RestoreReplicaSource, target replica.ExplicitTarget, work, installationID string, bek backup.BEK, rootKEK []byte) (backups.RestoreResult, error) {
	failed, err := backups.FailedRestoreChains(ctx, sources, bek, work)
	if err != nil {
		return backups.RestoreResult{}, err
	}
	if replica.FallbackMaxSeq(target.ChainID, failed) != nil && (target.Seq == nil || *target.Seq != 0) {
		return backups.RestoreResult{}, fmt.Errorf("%w: choose --at %s:0 to restore the base", replica.ErrFailedChain, target.ChainID)
	}
	for _, source := range sources {
		if source.ChainID == target.ChainID {
			return backups.RestoreReplicaForInstallation(ctx, cfg, source.Objects, target, installationID, bek, rootKEK, nil)
		}
	}
	return backups.RestoreResult{}, errors.New("the requested replica chain is unavailable")
}

func hostedReplicaSources(ctx context.Context, args map[string]string, endpoint string, token []byte, work, pending string, stdout io.Writer, budget *restoreStageBudget) ([]backups.RestoreReplicaSource, replica.ExplicitTarget, error) {
	control, err := replicaControlClient(endpoint)
	if err != nil {
		return nil, replica.ExplicitTarget{}, err
	}
	if idle, ok := control.(interface{ CloseIdleConnections() }); ok {
		defer idle.CloseIdleConnections()
	}
	client, err := replica.NewClient(replica.Client{Endpoint: endpoint, Control: control})
	if err != nil {
		return nil, replica.ExplicitTarget{}, err
	}
	inventory, err := client.ListRestoreInventory(ctx, string(token))
	if err != nil {
		return nil, replica.ExplicitTarget{}, err
	}
	storage := func(host string) (replica.HTTPDoer, error) {
		return replicaStorageClient(host, args["--storage-allow"])
	}
	return stageHostedReplicaSources(ctx, args, inventory, work, pending, stdout, budget,
		func(chain replica.ListedChain, through uint64, dir string, space int64) (*replica.DirObjectSource, *replica.PrefixStop, error) {
			return client.DownloadRestorePrefix(ctx, string(token), chain, through, dir, space, storage)
		})
}

type stageReplica func(replica.ListedChain, uint64, string, int64) (*replica.DirObjectSource, *replica.PrefixStop, error)

func stageHostedReplicaSources(ctx context.Context, args map[string]string, inventory replica.RestoreInventory, work, pending string, stdout io.Writer, budget *restoreStageBudget, stage stageReplica) ([]backups.RestoreReplicaSource, replica.ExplicitTarget, error) {
	var target replica.ExplicitTarget
	if args["--chain"] != "" {
		target.ChainID, _ = replica.ParseChainID(args["--chain"])
	}
	if args["--seq"] != "" {
		n, _ := strconv.ParseUint(args["--seq"], 10, 64)
		target.Seq = &n
	}
	if pending != "" && target.Seq == nil {
		point := findPendingReplica(inventory, pending)
		switch {
		case target.ChainID.IsZero() && point.ChainID.IsZero():
			// A pending archive is matched by ID in the archive listing.
			return nil, target, nil
		case target.ChainID.IsZero() || target.ChainID == point.ChainID:
			target = point
		}
	}
	if inventory.ForkState && target.ChainID.IsZero() {
		for _, chain := range inventory.Chains {
			fmt.Fprintf(stdout, "Listed replica chain %s (%s), sequence %d. This listing is unverified.\n",
				chain.ChainID, chain.Status, chain.HighestSeq)
			if len(chain.Objects) > 0 {
				fmt.Fprintf(stdout, "Cloud recorded the last listed object at %s.\n", chain.Objects[len(chain.Objects)-1].RecordedAt)
			}
		}
		return nil, target, errors.New("the hosted slot is forked: choose --chain or --from archive")
	}
	var sources []backups.RestoreReplicaSource
	for i, chain := range inventory.Chains {
		explicit := !target.ChainID.IsZero()
		selected := explicit && chain.ChainID == target.ChainID
		if explicit && !selected && target.Seq != nil && *target.Seq == 0 {
			continue
		}
		dir := filepath.Join(work, fmt.Sprintf("chain-%d", i))
		if err := os.Mkdir(dir, 0o700); err != nil {
			return nil, target, err
		}
		var baseBytes int64
		if len(chain.Objects) > 0 && chain.Objects[0].Seq == 0 {
			baseBytes = chain.Objects[0].PaddedBytes
		}
		inspectOnly := explicit && !selected
		reserve := restoreStageReserve(baseBytes, inspectOnly)
		space, err := budget.available(dir, reserve)
		if err != nil {
			return nil, target, err
		}
		through := chain.HighestSeq
		if inspectOnly {
			through = 0
		} else if target.Seq != nil {
			through = *target.Seq
		}
		objects, stopped, err := stage(chain, through, dir, space)
		if !selected && !inspectOnly && errors.Is(err, replica.ErrRestoreDownloadSpace) && (through > 0 || baseBytes > space) {
			// A base can still establish a replacement marker when
			// there isn't room to expand it or stage its segments.
			inspectOnly = baseBytes > space
			if inspectOnly {
				reserve = restoreStageReserve(baseBytes, true)
				space, err = budget.available(dir, reserve)
				if err != nil {
					return nil, target, err
				}
			}
			objects, stopped, err = stage(chain, 0, dir, space)
			if err == nil && inspectOnly {
				fmt.Fprintf(stdout, "Staged the base of replica chain %s to check its replacement history.\n", chain.ChainID)
			} else if err == nil {
				fmt.Fprintf(stdout, "Only the base of replica chain %s fit in the restore workspace.\n", chain.ChainID)
			}
		}
		if !selected && backups.IsRestoreSpaceError(err) {
			fmt.Fprintf(stdout, "Skipped replica chain %s because staging it would use the restore workspace.\n", chain.ChainID)
			continue
		}
		if err != nil && (stopped == nil || objects != nil || ctx.Err() != nil) {
			return nil, target, err
		}
		if stopped != nil {
			if selected {
				return nil, target, fmt.Errorf("replica chain %s cannot use sequence %d: %w", chain.ChainID, stopped.Seq, stopped.Err)
			}
			fmt.Fprintf(stdout, "Replica chain %s could not download sequence %d.\n", chain.ChainID, stopped.Seq)
		}
		if objects != nil {
			sources = append(sources, backups.RestoreReplicaSource{
				ChainID: chain.ChainID, Objects: objects, Current: chain.Status == "open", InspectOnly: inspectOnly,
			})
			budget.reserve = max(budget.reserve, reserve)
		}
	}
	return sources, target, nil
}

func findPendingReplica(inventory replica.RestoreInventory, restoreID string) replica.ExplicitTarget {
	for _, chain := range inventory.Chains {
		for _, object := range chain.Objects {
			if replica.RestoreID(chain.ChainID, object.Seq) == restoreID {
				return replica.ExplicitTarget{ChainID: chain.ChainID, Seq: new(object.Seq)}
			}
		}
	}
	return replica.ExplicitTarget{}
}
