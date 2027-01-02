// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build linux

package daemon

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/varlatch/varlatch/go/lib/replica"
)

func TestHostedRestoreStagingKeepsCopiesThatFit(t *testing.T) {
	first, _ := replica.ParseChainID(strings.Repeat("a", 32))
	later, _ := replica.ParseChainID(strings.Repeat("b", 32))
	inventory := replica.RestoreInventory{Chains: []replica.ListedChain{
		{ChainID: first, Status: "open", Objects: []replica.ListedObject{{PaddedBytes: 512}}},
		{ChainID: later, Status: "superseded", HighestSeq: 1, Objects: []replica.ListedObject{{PaddedBytes: 512}}},
	}}
	var output bytes.Buffer
	budget := &restoreStageBudget{}
	var laterAttempts int
	stage := func(chain replica.ListedChain, through uint64, dir string, ciphertextBudget int64) (*replica.DirObjectSource, *replica.PrefixStop, error) {
		if chain.ChainID == later {
			laterAttempts++
			return nil, nil, replica.ErrRestoreDownloadSpace
		}
		if ciphertextBudget <= 0 {
			t.Fatal("first copy has no workspace")
		}
		if err := os.WriteFile(filepath.Join(dir, "b.vltrep"), []byte("staged fixture"), 0o600); err != nil {
			return nil, nil, err
		}
		src, err := replica.NewDirObjectSource(dir)
		return src, nil, err
	}
	sources, target, err := stageHostedReplicaSources(t.Context(), nil, inventory, t.TempDir(), "", &output, budget, stage)
	if err != nil || len(sources) != 1 || sources[0].ChainID != first || !target.ChainID.IsZero() || laterAttempts != 2 || budget.reserve <= 0 ||
		!strings.Contains(output.String(), "Skipped replica chain "+later.String()) {
		t.Fatalf("sources = %+v, target = %+v, later attempts = %d, output = %q, err = %v", sources, target, laterAttempts, &output, err)
	}
}

func TestHostedRestoreReportsForkChoices(t *testing.T) {
	id, _ := replica.ParseChainID(strings.Repeat("a", 32))
	const recorded = "2026-12-09T14:30:07.000Z"
	inventory := replica.RestoreInventory{ForkState: true, Chains: []replica.ListedChain{
		{ChainID: id, Status: "superseded", HighestSeq: 7, Objects: []replica.ListedObject{{Seq: 7, RecordedAt: recorded}}},
	}}
	var output bytes.Buffer
	sources, _, err := stageHostedReplicaSources(t.Context(), nil, inventory, t.TempDir(), "", &output, nil, nil)
	if err == nil || len(sources) != 0 || !strings.Contains(output.String(), id.String()+" (superseded), sequence 7") ||
		!strings.Contains(output.String(), recorded) || !strings.Contains(output.String(), "unverified") {
		t.Fatalf("fork sources = %+v, output = %q, err = %v", sources, &output, err)
	}
}

func TestHostedRestoreStagesReplacementBaseWithinAuthenticationBudget(t *testing.T) {
	first, _ := replica.ParseChainID(strings.Repeat("a", 32))
	replacement, _ := replica.ParseChainID(strings.Repeat("b", 32))
	inventory := replica.RestoreInventory{Chains: []replica.ListedChain{
		{ChainID: first, HighestSeq: 4, Objects: []replica.ListedObject{{PaddedBytes: 2 << 30}}},
		{ChainID: replacement, Objects: []replica.ListedObject{{PaddedBytes: 13 << 30}}},
	}}
	for _, args := range []map[string]string{nil, {"--chain": first.String(), "--seq": "4"}} {
		var output bytes.Buffer
		budget := &restoreStageBudget{freeSpace: func(string) (int64, error) { return 36 << 30, nil }}
		stage := func(chain replica.ListedChain, through uint64, dir string, ciphertextBudget int64) (*replica.DirObjectSource, *replica.PrefixStop, error) {
			if chain.Objects[0].PaddedBytes > ciphertextBudget {
				return nil, nil, replica.ErrRestoreDownloadSpace
			}
			if chain.ChainID == replacement && through != 0 {
				t.Fatal("expected to stage only the replacement base")
			}
			if err := os.WriteFile(filepath.Join(dir, "b.vltrep"), []byte("staged fixture"), 0o600); err != nil {
				return nil, nil, err
			}
			src, err := replica.NewDirObjectSource(dir)
			return src, nil, err
		}
		sources, _, err := stageHostedReplicaSources(t.Context(), args, inventory, t.TempDir(), "", &output, budget, stage)
		if err != nil || len(sources) != 2 || sources[0].InspectOnly || sources[1].ChainID != replacement || !sources[1].InspectOnly {
			t.Fatalf("arguments = %v, sources = %+v, output = %q, err = %v", args, sources, &output, err)
		}
	}
}
