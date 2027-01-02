// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build linux

package daemon

import (
	"cmp"
	"context"
	"io"
	"slices"

	"github.com/varlatch/varlatch/go/lib/backup/hosted"
	"github.com/varlatch/varlatch/go/lib/replica"
	"github.com/varlatch/varlatch/go/server/backups"
)

func directReplicaSources(ctx context.Context, args map[string]string, provider *hosted.Provider, work, pending string, stdout io.Writer, budget *restoreStageBudget) ([]backups.RestoreReplicaSource, replica.ExplicitTarget, error) {
	versions, err := provider.ListReplicaVersions(ctx)
	if err != nil {
		return nil, replica.ExplicitTarget{}, err
	}
	return stageHostedReplicaSources(ctx, args, providerReplicaInventory(versions), work, pending, stdout, budget, func(chain replica.ListedChain, through uint64, dir string, space int64) (*replica.DirObjectSource, *replica.PrefixStop, error) {
		return replica.StageRestorePrefix(ctx, chain, through, dir, space, func(ctx context.Context, object replica.ListedObject, path string) error {
			return provider.FetchReplica(ctx, hosted.ReplicaVersion{ChainID: chain.ChainID, Seq: object.Seq, VersionID: object.VersionID, Size: object.PaddedBytes}, path)
		})
	})
}

// Storage cannot tell us which version Cloud recorded. Different versions at
// one sequence make that sequence unusable. Earlier contiguous objects still
// form a candidate and the operator can explicitly request an earlier point.
func providerReplicaInventory(versions []hosted.ReplicaVersion) replica.RestoreInventory {
	byChain := make(map[replica.ChainID]map[uint64]replica.ListedObject)
	for _, v := range versions {
		objects := byChain[v.ChainID]
		if objects == nil {
			objects = make(map[uint64]replica.ListedObject)
			byChain[v.ChainID] = objects
		}
		if old, exists := objects[v.Seq]; exists {
			if old.VersionID != v.VersionID || old.PaddedBytes != v.Size {
				old.VersionID = ""
				objects[v.Seq] = old
			}
			continue
		}
		objects[v.Seq] = replica.ListedObject{Seq: v.Seq, VersionID: v.VersionID, PaddedBytes: v.Size}
	}
	var out replica.RestoreInventory
	for id, objects := range byChain {
		chain := replica.ListedChain{ChainID: id}
		for seq, object := range objects {
			chain.HighestSeq = max(chain.HighestSeq, seq)
			if object.VersionID != "" && object.VersionID != "null" {
				chain.Objects = append(chain.Objects, object)
			}
		}
		slices.SortFunc(chain.Objects, func(a, b replica.ListedObject) int { return cmp.Compare(a.Seq, b.Seq) })
		out.Chains = append(out.Chains, chain)
	}
	slices.SortFunc(out.Chains, func(a, b replica.ListedChain) int { return cmp.Compare(a.ChainID.String(), b.ChainID.String()) })
	return out
}
