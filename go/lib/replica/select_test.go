// SPDX-License-Identifier: Apache-2.0

package replica

import (
	"bytes"
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"testing"

	"github.com/varlatch/varlatch/go/lib/backup"
)

type mapHistory struct {
	replicaLogs map[ChainID]map[int64]string
	archiveLogs map[string]map[int64]string
}

func (h mapHistory) lookup(c CopyCandidate, order int64) (string, bool, error) {
	if order <= 0 {
		return "", false, errors.New("unexpected non-positive eventOrder lookup")
	}
	var m map[int64]string
	if c.Kind == CopyReplica {
		m = h.replicaLogs[c.ChainID]
	} else {
		m = h.archiveLogs[c.ArchiveID]
	}
	id, ok := m[order]
	return id, ok, nil
}

func linearLog(prefix string, maxOrder int64) map[int64]string {
	m := make(map[int64]string, maxOrder)
	for i := int64(1); i <= maxOrder; i++ {
		m[i] = prefix + padSeq(uint64(i))
	}
	return m
}

func replicaCand(idByte byte, seq uint64, order int64, eventID, digestSeed, hostTime string, isCurrent bool) CopyCandidate {
	var cid ChainID
	cid[0], cid[15] = idByte, 1
	return CopyCandidate{
		Kind:           CopyReplica,
		InstallationID: "inst_select_01",
		ChainID:        cid,
		LastSeq:        seq,
		RestoreID:      RestoreID(cid, seq),
		WireSHA256:     Digest(seedBytes32("wire-" + digestSeed)),
		StateDigest:    Digest(seedBytes32("state-" + digestSeed)),
		AuditPosition:  AuditPosition{EventOrder: order, EventID: eventID},
		HostTime:       hostTime,
		IsCurrent:      isCurrent,
	}
}

func archiveCand(id string, order int64, eventID, hostTime string) CopyCandidate {
	return CopyCandidate{
		Kind:           CopyArchive,
		InstallationID: "inst_select_01",
		ArchiveID:      id,
		RestoreID:      id,
		AuditPosition:  AuditPosition{EventOrder: order, EventID: eventID},
		HostTime:       hostTime,
	}
}

func reverseSlice[T any](in []T) []T {
	out := slices.Clone(in)
	slices.Reverse(out)
	return out
}

func assertSameSelection(t *testing.T, label string, a, b SelectionResult, errA, errB error) {
	t.Helper()
	if (errA == nil) != (errB == nil) {
		t.Fatalf("%s order sensitivity: errA=%v vs errB=%v", label, errA, errB)
	}
	if errA != nil {
		if errA.Error() != errB.Error() {
			t.Fatalf("%s error differs on reverse: %v vs %v", label, errA, errB)
		}
		return
	}
	if a.Outcome != b.Outcome || len(a.Candidates) != len(b.Candidates) {
		t.Fatalf("%s outcome/count differs on reverse: %+v vs %+v", label, a, b)
	}
	if (a.Chosen == nil) != (b.Chosen == nil) {
		t.Fatalf("%s chosen presence differs on reverse", label)
	}
	if a.Chosen != nil && (a.Chosen.ChainID != b.Chosen.ChainID || a.Chosen.LastSeq != b.Chosen.LastSeq || a.Chosen.WireSHA256 != b.Chosen.WireSHA256 || a.Chosen.ArchiveID != b.Chosen.ArchiveID) {
		t.Fatalf("%s chosen differs on reverse: %+v vs %+v", label, a.Chosen, b.Chosen)
	}
	for i := range a.Candidates {
		if a.Candidates[i].ChainID != b.Candidates[i].ChainID || a.Candidates[i].LastSeq != b.Candidates[i].LastSeq || a.Candidates[i].WireSHA256 != b.Candidates[i].WireSHA256 {
			t.Fatalf("%s candidate[%d] differs on reverse: %+v vs %+v", label, i, a.Candidates[i], b.Candidates[i])
		}
	}
}

func TestSelectRestoreCopyLatestPointClockSkewAndTies(t *testing.T) {
	t.Run("empty-candidates-returns-OutcomeNone", func(t *testing.T) {
		for _, forked := range []bool{false, true} {
			res, err := SelectRestoreCopy(nil, SelectOptions{ForkState: forked}, nil)
			if err != nil || res.Outcome != OutcomeNone || res.Chosen != nil {
				t.Fatalf("empty (forked=%v): (%+v, %v)", forked, res, err)
			}
		}
	})

	t.Run("furthest-audit-position-wins-immune-to-6h-clock-skew", func(t *testing.T) {
		cOld := replicaCand(0x01, 2, 10, "evt_"+padSeq(10), "d10", "2026-12-07T18:00:00Z", true)
		cNew := replicaCand(0x02, 1, 20, "evt_"+padSeq(20), "d20", "2026-12-07T06:00:00Z", false)
		arch := archiveCand("arc_01", 15, "evt_"+padSeq(15), "2026-12-07T23:59:59Z")
		hist := mapHistory{
			replicaLogs: map[ChainID]map[int64]string{
				cOld.ChainID: linearLog("evt_", 10),
				cNew.ChainID: linearLog("evt_", 20),
			},
			archiveLogs: map[string]map[int64]string{
				arch.ArchiveID: linearLog("evt_", 15),
			},
		}
		for _, skew := range []string{"2026-12-07T00:00:00Z", "2026-12-07T12:00:00Z", "2026-12-08T00:00:00Z"} {
			cNewSkewed := cNew
			cNewSkewed.HostTime = skew
			in := []CopyCandidate{cOld, arch, cNewSkewed}
			res, err := SelectRestoreCopy(in, SelectOptions{}, hist.lookup)
			if err != nil || res.Outcome != OutcomeChosen || res.Chosen.ChainID != cNew.ChainID {
				t.Fatalf("skew=%s: got (%+v, %v), want chain %s", skew, res, err, cNew.ChainID)
			}
			rev, rerr := SelectRestoreCopy(reverseSlice(in), SelectOptions{}, hist.lookup)
			assertSameSelection(t, "skew-"+skew, res, rev, err, rerr)
		}
	})

	t.Run("archive-ahead-of-replica-wins-on-one-history", func(t *testing.T) {
		rep := replicaCand(0x01, 3, 10, "evt_"+padSeq(10), "d10", "2026-12-07T20:00:00Z", true)
		arch := archiveCand("arc_20", 20, "evt_"+padSeq(20), "2026-12-07T08:00:00Z")
		hist := mapHistory{
			replicaLogs: map[ChainID]map[int64]string{rep.ChainID: linearLog("evt_", 10)},
			archiveLogs: map[string]map[int64]string{arch.ArchiveID: linearLog("evt_", 20)},
		}
		res, err := SelectRestoreCopy([]CopyCandidate{rep, arch}, SelectOptions{}, hist.lookup)
		if err != nil || res.Outcome != OutcomeChosen || res.Chosen.Kind != CopyArchive || res.Chosen.ArchiveID != "arc_20" {
			t.Fatalf("archive ahead: (%+v, %v)", res, err)
		}
	})

	t.Run("same-position-same-digest-picks-current-then-lowest-ChainID", func(t *testing.T) {
		low := replicaCand(0x01, 2, 10, "evt_"+padSeq(10), "same", "2026-12-07T08:00:00Z", false)
		high := replicaCand(0x09, 0, 10, "evt_"+padSeq(10), "same", "2026-12-07T18:00:00Z", true)

		res, err := SelectRestoreCopy([]CopyCandidate{low, high}, SelectOptions{}, nil)
		if err != nil || res.Outcome != OutcomeChosen || res.Chosen.ChainID != high.ChainID {
			t.Fatalf("current tie-break: got (%+v, %v), want %s", res, err, high.ChainID)
		}
		rev, rerr := SelectRestoreCopy([]CopyCandidate{high, low}, SelectOptions{}, nil)
		assertSameSelection(t, "current-tie", res, rev, err, rerr)

		highNotCurr := high
		highNotCurr.IsCurrent = false
		res2, err2 := SelectRestoreCopy([]CopyCandidate{highNotCurr, low}, SelectOptions{}, nil)
		if err2 != nil || res2.Outcome != OutcomeChosen || res2.Chosen.ChainID != low.ChainID {
			t.Fatalf("neither current tie-break: got (%+v, %v), want %s", res2, err2, low.ChainID)
		}
		rev2, rerr2 := SelectRestoreCopy([]CopyCandidate{low, highNotCurr}, SelectOptions{}, nil)
		assertSameSelection(t, "lowest-cid-tie", res2, rev2, err2, rerr2)

		// Both empty tables with same digest follow item 9 deterministic tie-break.
		eLow := replicaCand(0x01, 0, 0, "", "empty-same", "", false)
		eHigh := replicaCand(0x09, 0, 0, "", "empty-same", "", true)
		resE, errE := SelectRestoreCopy([]CopyCandidate{eLow, eHigh}, SelectOptions{}, nil)
		if errE != nil || resE.Outcome != OutcomeChosen || resE.Chosen.ChainID != eHigh.ChainID {
			t.Fatalf("two empty same digest: (%+v, %v)", resE, errE)
		}
	})

	t.Run("same-position-different-digest-refuses-OutcomeDiverged", func(t *testing.T) {
		a := replicaCand(0x01, 2, 10, "evt_"+padSeq(10), "digest-A", "2026-12-07T10:00:00Z", false)
		b := replicaCand(0x02, 0, 10, "evt_"+padSeq(10), "digest-B", "2026-12-07T11:00:00Z", true)
		res, err := SelectRestoreCopy([]CopyCandidate{a, b}, SelectOptions{}, nil)
		if err != nil || res.Outcome != OutcomeDiverged || res.Chosen != nil || len(res.Candidates) != 2 {
			t.Fatalf("same-pos diff-digest: got (%+v, %v), want OutcomeDiverged", res, err)
		}
		rev, rerr := SelectRestoreCopy([]CopyCandidate{b, a}, SelectOptions{}, nil)
		assertSameSelection(t, "diff-digest", res, rev, err, rerr)

		a0 := replicaCand(0x01, 0, 0, "", "empty-A", "", false)
		b0 := replicaCand(0x02, 0, 0, "", "empty-B", "", true)
		res0, err0 := SelectRestoreCopy([]CopyCandidate{a0, b0}, SelectOptions{}, nil)
		if err0 != nil || res0.Outcome != OutcomeDiverged || res0.Chosen != nil {
			t.Fatalf("empty-pos diff-digest: got (%+v, %v), want OutcomeDiverged", res0, err0)
		}
	})

	t.Run("same-position-replica-beats-archive", func(t *testing.T) {
		rep := replicaCand(0x05, 1, 10, "evt_"+padSeq(10), "d10", "2026-12-07T08:00:00Z", false)
		arch := archiveCand("arc_10", 10, "evt_"+padSeq(10), "2026-12-07T20:00:00Z")
		arch.IsCurrent = true
		res, err := SelectRestoreCopy([]CopyCandidate{arch, rep}, SelectOptions{}, nil)
		if err != nil || res.Outcome != OutcomeChosen || res.Chosen.Kind != CopyReplica {
			t.Fatalf("equal-pos replica vs archive: got (%+v, %v), want CopyReplica", res, err)
		}
		rev, rerr := SelectRestoreCopy([]CopyCandidate{rep, arch}, SelectOptions{}, nil)
		assertSameSelection(t, "replica-vs-archive", res, rev, err, rerr)
	})
}

// Duplicate identical (ChainID, Seq, WireSHA256) coalesce; conflicting
// WireSHA256 at the same (ChainID, Seq) refuses as OutcomeDiverged even with
// identical pages/digest; within one chain higher seq beats IsCurrent on an
// older prefix; all results are invariant to listing reversal.
func TestDuplicatesConflictsAndWithinChainOrdering(t *testing.T) {
	t.Run("identical-duplicate-coalesced-invariant-to-order", func(t *testing.T) {
		c1 := replicaCand(0x03, 7, 10, "evt_"+padSeq(10), "same-wire", "", false)
		c2 := c1
		c2.IsCurrent = true
		in := []CopyCandidate{c1, c2}
		res, err := SelectRestoreCopy(in, SelectOptions{}, nil)
		if err != nil || res.Outcome != OutcomeChosen || len(res.Candidates) != 1 || !res.Chosen.IsCurrent {
			t.Fatalf("coalesce: (%+v, %v)", res, err)
		}
		rev, rerr := SelectRestoreCopy(reverseSlice(in), SelectOptions{}, nil)
		assertSameSelection(t, "coalesce", res, rev, err, rerr)
	})

	t.Run("conflicting-wireSHA256-at-same-chain-and-seq-refuses-OutcomeDiverged", func(t *testing.T) {
		// Same ChainID, same Seq=7, same AuditPosition, SAME StateDigest (same DB pages),
		// but different WireSHA256 (e.g. different sealed configuration.json).
		v1 := replicaCand(0x03, 7, 10, "evt_"+padSeq(10), "shared-pages", "", false)
		v2 := v1
		v2.WireSHA256 = Digest(seedBytes32("wire-different-config-json"))

		in := []CopyCandidate{v1, v2}
		res, err := SelectRestoreCopy(in, SelectOptions{}, nil)
		if err != nil || res.Outcome != OutcomeDiverged || res.Chosen != nil || len(res.Candidates) != 2 {
			t.Fatalf("conflicting versions at same (chain,seq): got (%+v, %v), want OutcomeDiverged", res, err)
		}
		rev, rerr := SelectRestoreCopy(reverseSlice(in), SelectOptions{}, nil)
		assertSameSelection(t, "conflicting-same-point", res, rev, err, rerr)
	})

	t.Run("within-one-chain-higher-seq-beats-current-older-prefix-even-with-other-chains", func(t *testing.T) {
		// Older prefix seq 1 of Chain A (0x05) is marked IsCurrent=true by an unchecked listing;
		// newer prefix seq 2 of Chain A has IsCurrent=false at the same audit position.
		// Chain B (0x01 < 0x05) is also tied at the same audit position and digest.
		aOld := replicaCand(0x05, 1, 10, "evt_"+padSeq(10), "tied-digest", "", true)
		aNew := replicaCand(0x05, 2, 10, "evt_"+padSeq(10), "tied-digest", "", false)
		aNew.WireSHA256 = Digest(seedBytes32("wire-a-seq2"))
		bChain := replicaCand(0x01, 1, 10, "evt_"+padSeq(10), "tied-digest", "", false)
		bChain.WireSHA256 = Digest(seedBytes32("wire-b-seq1"))

		in := []CopyCandidate{bChain, aOld, aNew}
		res, err := SelectRestoreCopy(in, SelectOptions{}, nil)
		if err != nil || res.Outcome != OutcomeChosen || res.Chosen.ChainID != aNew.ChainID || res.Chosen.LastSeq != 2 {
			t.Fatalf("within-chain seq precedence: got (%+v, %v), want chain 0x05 seq 2", res, err)
		}
		rev, rerr := SelectRestoreCopy(reverseSlice(in), SelectOptions{}, nil)
		assertSameSelection(t, "within-chain-seq", res, rev, err, rerr)
	})

	// Canonical failed-chain error order (lowest ChainID, then lowest seq) and
	// same-point wire conflict taking precedence over failed-chain errors.
	t.Run("multiple-failed-chains-report-canonical-first-and-wire-conflict-takes-precedence", func(t *testing.T) {
		aSeq1 := replicaCand(0x01, 1, 10, "evt_"+padSeq(10), "tied-failed", "", false)
		aSeq2 := replicaCand(0x01, 2, 10, "evt_"+padSeq(10), "tied-failed", "", false)
		aSeq2.WireSHA256 = Digest(seedBytes32("wire-a-seq2-failed"))
		bSeq1 := replicaCand(0x02, 1, 10, "evt_"+padSeq(10), "tied-failed", "", true)
		bSeq1.WireSHA256 = Digest(seedBytes32("wire-b-seq1-failed"))
		failed := map[ChainID]struct{}{aSeq1.ChainID: {}, bSeq1.ChainID: {}}

		in := []CopyCandidate{bSeq1, aSeq2, aSeq1}
		res, err := SelectRestoreCopy(in, SelectOptions{FailedChains: failed}, nil)
		rev, rerr := SelectRestoreCopy(reverseSlice(in), SelectOptions{FailedChains: failed}, nil)
		if !errors.Is(err, ErrFailedChain) {
			t.Fatalf("multiple failed chains: got %v, want ErrFailedChain", err)
		}
		wantMsg := ErrFailedChain.Error() + ": chain " + aSeq1.ChainID.String() + " seq 1"
		if err.Error() != wantMsg {
			t.Fatalf("failed-chain error = %q, want canonical %q", err.Error(), wantMsg)
		}
		assertSameSelection(t, "canonical-failed-chain", res, rev, err, rerr)

		// Adding a second authenticated version of A at seq 1 with a different WireSHA256
		// must report OutcomeDiverged (wire conflict beats failed-chain eligibility error).
		aSeq1Alt := aSeq1
		aSeq1Alt.WireSHA256 = Digest(seedBytes32("wire-a-seq1-alt"))
		inConflict := []CopyCandidate{bSeq1, aSeq1, aSeq1Alt}
		resC, errC := SelectRestoreCopy(inConflict, SelectOptions{FailedChains: failed}, nil)
		revC, rerrC := SelectRestoreCopy(reverseSlice(inConflict), SelectOptions{FailedChains: failed}, nil)
		if errC != nil || resC.Outcome != OutcomeDiverged || resC.Chosen != nil {
			t.Fatalf("wire conflict + failed chain: got (%+v, %v), want OutcomeDiverged", resC, errC)
		}
		assertSameSelection(t, "wire-conflict-beats-failed", resC, revC, errC, rerrC)
	})
}

// Across different chains an empty audit table ({0, ""}) is NOT common
// history with a non-empty audit table (returns ErrNoCommonHistory), except
// when the non-empty chain's authenticated base names the empty chain in
// failedChainId; within one chain seq ordering still decides.
func TestEmptyAuditTableNoCommonHistoryAndFailedChainLineage(t *testing.T) {
	t.Run("clone-after-original-died-before-first-audit-event-returns-ErrNoCommonHistory", func(t *testing.T) {
		orig := replicaCand(0x01, 0, 0, "", "orig-unaudited", "", false)
		clone := replicaCand(0x02, 0, 1, "evt_clone_001", "clone-audited", "", true)
		in := []CopyCandidate{orig, clone}
		res, err := SelectRestoreCopy(in, SelectOptions{}, nil)
		if !errors.Is(err, ErrNoCommonHistory) || res.Chosen != nil || len(res.Candidates) != 2 {
			t.Fatalf("empty vs non-empty across chains: got (%+v, %v), want ErrNoCommonHistory", res, err)
		}
		rev, rerr := SelectRestoreCopy(reverseSlice(in), SelectOptions{}, nil)
		assertSameSelection(t, "no-common-history", res, rev, err, rerr)
	})

	t.Run("empty-replica-vs-non-empty-archive-returns-ErrNoCommonHistory", func(t *testing.T) {
		orig := replicaCand(0x01, 0, 0, "", "orig-empty", "", true)
		arch := archiveCand("arc_01", 1, "evt_001", "")
		if res, err := SelectRestoreCopy([]CopyCandidate{orig, arch}, SelectOptions{}, nil); !errors.Is(err, ErrNoCommonHistory) || res.Chosen != nil {
			t.Fatalf("empty replica vs non-empty archive: (%+v, %v), want ErrNoCommonHistory", res, err)
		}
	})

	t.Run("failedChainId-lineage-exception-allows-non-empty-successor", func(t *testing.T) {
		emptyOld := replicaCand(0x01, 0, 0, "", "empty-old", "", false)
		nonEmptyNew := replicaCand(0x02, 0, 1, "evt_001", "new-audited", "", true)
		fid := emptyOld.ChainID
		nonEmptyNew.FailedChainID = &fid

		in := []CopyCandidate{emptyOld, nonEmptyNew}
		res, err := SelectRestoreCopy(in, SelectOptions{}, nil)
		if err != nil || res.Outcome != OutcomeChosen || res.Chosen.ChainID != nonEmptyNew.ChainID {
			t.Fatalf("failedChainId lineage exception: got (%+v, %v), want %s", res, err, nonEmptyNew.ChainID)
		}
		rev, rerr := SelectRestoreCopy(reverseSlice(in), SelectOptions{}, nil)
		assertSameSelection(t, "failedChainId-lineage", res, rev, err, rerr)
	})

	t.Run("within-one-chain-empty-base-to-non-empty-segment-succeeds", func(t *testing.T) {
		base := replicaCand(0x01, 0, 0, "", "c1-base", "", false)
		seg1 := replicaCand(0x01, 1, 1, "evt_001", "c1-seg1", "", true)
		in := []CopyCandidate{base, seg1}
		res, err := SelectRestoreCopy(in, SelectOptions{}, nil)
		if err != nil || res.Outcome != OutcomeChosen || res.Chosen.LastSeq != 1 {
			t.Fatalf("within one chain empty->non-empty: (%+v, %v)", res, err)
		}
		rev, rerr := SelectRestoreCopy(reverseSlice(in), SelectOptions{}, nil)
		assertSameSelection(t, "within-chain-empty", res, rev, err, rerr)
	})

	// Lineage exception is direct only (no transitive A->B->C and no borrowing a
	// marker from another candidate sharing the same ChainID).
	t.Run("transitive-A-B-C-lineage-refused-with-ErrNoCommonHistory", func(t *testing.T) {
		cA := replicaCand(0x01, 0, 0, "", "shared-empty", "", false)
		cB := replicaCand(0x02, 0, 0, "", "shared-empty", "", false)
		fidA := cA.ChainID
		cB.FailedChainID = &fidA
		cC := replicaCand(0x03, 0, 1, "evt_001", "c-audited", "", true)
		fidB := cB.ChainID
		cC.FailedChainID = &fidB

		in := []CopyCandidate{cA, cB, cC}
		res, err := SelectRestoreCopy(in, SelectOptions{}, nil)
		rev, rerr := SelectRestoreCopy(reverseSlice(in), SelectOptions{}, nil)
		if !errors.Is(err, ErrNoCommonHistory) || res.Chosen != nil {
			t.Fatalf("transitive A->B->C: got (%+v, %v), want ErrNoCommonHistory", res, err)
		}
		assertSameSelection(t, "transitive-lineage", res, rev, err, rerr)
	})

	t.Run("borrowed-marker-from-same-ChainID-empty-base-refused-with-ErrNoCommonHistory", func(t *testing.T) {
		cA := replicaCand(0x01, 0, 0, "", "shared-empty", "", false)
		cB0 := replicaCand(0x02, 0, 0, "", "shared-empty", "", false)
		fidA := cA.ChainID
		cB0.FailedChainID = &fidA
		// Non-empty B seq 1 verified from a DIFFERENT sealed base that did not name A.
		cB1 := replicaCand(0x02, 1, 1, "evt_001", "b1-other-base", "", true)
		cB1.FailedChainID = nil

		in := []CopyCandidate{cA, cB0, cB1}
		res, err := SelectRestoreCopy(in, SelectOptions{}, nil)
		rev, rerr := SelectRestoreCopy(reverseSlice(in), SelectOptions{}, nil)
		if !errors.Is(err, ErrNoCommonHistory) || res.Chosen != nil {
			t.Fatalf("borrowed marker B seq 1: got (%+v, %v), want ErrNoCommonHistory", res, err)
		}
		assertSameSelection(t, "borrowed-lineage", res, rev, err, rerr)
	})
}

func TestSelectRestoreCopyDivergenceForksAndValidation(t *testing.T) {
	t.Run("mixed-chains-with-diverged-fork-refuses-and-lists-all", func(t *testing.T) {
		anc := replicaCand(0x01, 0, 10, "evt_"+padSeq(10), "d10", "2026-12-07T08:00:00Z", false)
		realChain := replicaCand(0x02, 4, 20, "evt_"+padSeq(20), "d20", "2026-12-07T10:00:00Z", true)
		cloneChain := replicaCand(0x03, 2, 15, "clone_"+padSeq(15), "c15", "2026-12-07T11:00:00Z", false)
		arch := archiveCand("arc_12", 12, "evt_"+padSeq(12), "2026-12-07T09:00:00Z")

		cloneLog := linearLog("evt_", 10)
		for i := int64(11); i <= 15; i++ {
			cloneLog[i] = "clone_" + padSeq(uint64(i))
		}
		hist := mapHistory{
			replicaLogs: map[ChainID]map[int64]string{
				anc.ChainID:        linearLog("evt_", 10),
				realChain.ChainID:  linearLog("evt_", 20),
				cloneChain.ChainID: cloneLog,
			},
			archiveLogs: map[string]map[int64]string{
				arch.ArchiveID: linearLog("evt_", 12),
			},
		}
		in := []CopyCandidate{anc, realChain, cloneChain, arch}
		res, err := SelectRestoreCopy(in, SelectOptions{}, hist.lookup)
		if err != nil || res.Outcome != OutcomeDiverged || res.Chosen != nil || len(res.Candidates) != 4 {
			t.Fatalf("mixed fork: got (%+v, %v), want OutcomeDiverged with 4 candidates", res, err)
		}
		rev, rerr := SelectRestoreCopy(reverseSlice(in), SelectOptions{}, hist.lookup)
		assertSameSelection(t, "mixed-fork", res, rev, err, rerr)
	})

	t.Run("lookup-error-on-one-pair-does-not-mask-divergence-on-another", func(t *testing.T) {
		a := replicaCand(0x01, 1, 30, "evt_"+padSeq(30), "a30", "2026-12-07T12:00:00Z", false)
		b := replicaCand(0x02, 3, 20, "b_"+padSeq(20), "b20", "2026-12-07T10:00:00Z", true)
		c := replicaCand(0x03, 3, 20, "c_"+padSeq(20), "c20", "2026-12-07T10:00:00Z", false)
		errIO := errors.New("audit log read failed")
		lookup := func(cand CopyCandidate, order int64) (string, bool, error) {
			if cand.ChainID == a.ChainID {
				return "", false, errIO
			}
			return "", false, nil
		}
		in := []CopyCandidate{a, b, c}
		res, err := SelectRestoreCopy(in, SelectOptions{}, lookup)
		if err != nil || res.Outcome != OutcomeDiverged || res.Chosen != nil {
			t.Fatalf("got (%+v, %v), want OutcomeDiverged despite the lookup error on A", res, err)
		}
		rev, rerr := SelectRestoreCopy(reverseSlice(in), SelectOptions{}, lookup)
		assertSameSelection(t, "lookup-error-vs-divergence", res, rev, err, rerr)

		// Without the B/C divergence the lookup error is returned, never a choice.
		only := []CopyCandidate{a, b}
		if _, err := SelectRestoreCopy(only, SelectOptions{}, lookup); !errors.Is(err, errIO) {
			t.Fatalf("got %v, want the lookup error", err)
		}
		if _, err := SelectRestoreCopy(reverseSlice(only), SelectOptions{}, lookup); !errors.Is(err, errIO) {
			t.Fatalf("reversed: got %v, want the lookup error", err)
		}
	})

	t.Run("forkState-true-refuses-even-on-single-history", func(t *testing.T) {
		realChain := replicaCand(0x02, 4, 20, "evt_"+padSeq(20), "d20", "2026-12-07T10:00:00Z", true)
		arch := archiveCand("arc_10", 10, "evt_"+padSeq(10), "2026-12-07T09:00:00Z")
		hist := mapHistory{
			replicaLogs: map[ChainID]map[int64]string{realChain.ChainID: linearLog("evt_", 20)},
			archiveLogs: map[string]map[int64]string{arch.ArchiveID: linearLog("evt_", 10)},
		}
		res, err := SelectRestoreCopy([]CopyCandidate{realChain, arch}, SelectOptions{ForkState: true}, hist.lookup)
		if err != nil || res.Outcome != OutcomeForked || res.Chosen != nil || len(res.Candidates) != 2 {
			t.Fatalf("forkState=true: got (%+v, %v), want OutcomeForked", res, err)
		}
	})

	t.Run("d1m-invariant4-witness-real-clone-and-random-bytes-base", func(t *testing.T) {
		realBC := buildTestChain(t, "inv4-real", 2)
		realBC.appendSegment(t, 1, 2, []PageImage{
			{Pgno: 1, Data: makeChainPage("inv4-real-s1", 1, realBC.pageSize)},
		}, nil, []int{1}, AuditPosition{EventOrder: 20, EventID: "evt_0000000020"})

		cloneBC := buildTestChain(t, "inv4-clone", 2)
		cloneBC.appendSegment(t, 1, 2, []PageImage{
			{Pgno: 2, Data: makeChainPage("inv4-clone-s1", 2, cloneBC.pageSize)},
		}, nil, []int{1}, AuditPosition{EventOrder: 15, EventID: "clone_0000000015"})

		randSrc := &MemoryObjectSource{BaseBytes: bytes.Repeat([]byte{0xab}, 256)}
		if _, err := RebuildChain(randSrc, backup.BEK{}, filepath.Join(t.TempDir(), "rand.db"), t.TempDir(), RebuildOptions{
			ChainKey:  realBC.ck,
			Inspector: matchSnapInspector(realBC.snaps[0]),
		}); !errors.Is(err, ErrFormat) {
			t.Fatalf("random base: got %v, want ErrFormat", err)
		}

		resReal, err := RebuildChain(realBC.memSource(), backup.BEK{}, filepath.Join(t.TempDir(), "real.db"), t.TempDir(), RebuildOptions{
			ChainKey:  realBC.ck,
			Inspector: matchSnapInspector(realBC.snaps[1]),
		})
		if err != nil {
			t.Fatal(err)
		}
		resClone, err := RebuildChain(cloneBC.memSource(), backup.BEK{}, filepath.Join(t.TempDir(), "clone.db"), t.TempDir(), RebuildOptions{
			ChainKey:  cloneBC.ck,
			Inspector: matchSnapInspector(cloneBC.snaps[1]),
		})
		if err != nil {
			t.Fatal(err)
		}

		cloneLog := linearLog("evt_", 10)
		cloneLog[15] = "clone_0000000015"
		hist := mapHistory{
			replicaLogs: map[ChainID]map[int64]string{
				realBC.cid:  linearLog("evt_", 20),
				cloneBC.cid: cloneLog,
			},
		}
		sel, err := SelectRestoreCopy([]CopyCandidate{
			CandidateFromTip(resReal.Tip, false),
			CandidateFromTip(resClone.Tip, true),
		}, SelectOptions{}, hist.lookup)
		if err != nil || sel.Outcome != OutcomeDiverged || sel.Chosen != nil {
			t.Fatalf("Invariant 4 witness: got (%+v, %v), want OutcomeDiverged", sel, err)
		}
	})

	// InstallationID is mandatory for both candidate kinds.
	t.Run("validation-errors-including-mandatory-installationId", func(t *testing.T) {
		a := replicaCand(0x01, 0, 10, "evt_10", "a", "", false)
		b := replicaCand(0x02, 0, 20, "evt_20", "b", "", false)
		if _, err := SelectRestoreCopy([]CopyCandidate{a, b}, SelectOptions{}, nil); !errors.Is(err, ErrFormat) {
			t.Fatalf("nil lookup: got %v, want ErrFormat", err)
		}
		noInstRep := a
		noInstRep.InstallationID = ""
		if _, err := SelectRestoreCopy([]CopyCandidate{noInstRep}, SelectOptions{}, nil); !errors.Is(err, ErrManifest) {
			t.Fatalf("empty installationId (replica): got %v, want ErrManifest", err)
		}
		noInstArch := archiveCand("arc_1", 10, "evt_10", "")
		noInstArch.InstallationID = ""
		if _, err := SelectRestoreCopy([]CopyCandidate{noInstArch}, SelectOptions{}, nil); !errors.Is(err, ErrManifest) {
			t.Fatalf("empty installationId (archive): got %v, want ErrManifest", err)
		}
		bOtherInst := b
		bOtherInst.InstallationID = "inst_other_99"
		if _, err := SelectRestoreCopy([]CopyCandidate{a, bOtherInst}, SelectOptions{}, nil); !errors.Is(err, ErrInstallationMismatch) {
			t.Fatalf("mismatched installationId: got %v, want ErrInstallationMismatch", err)
		}
		zeroDigest := a
		zeroDigest.StateDigest = Digest{}
		if _, err := SelectRestoreCopy([]CopyCandidate{zeroDigest}, SelectOptions{}, nil); !errors.Is(err, ErrFormat) {
			t.Fatalf("zero digest: got %v, want ErrFormat", err)
		}
		zeroWire := a
		zeroWire.WireSHA256 = Digest{}
		if _, err := SelectRestoreCopy([]CopyCandidate{zeroWire}, SelectOptions{}, nil); !errors.Is(err, ErrFormat) {
			t.Fatalf("zero wireSha256: got %v, want ErrFormat", err)
		}
		badPos := a
		badPos.AuditPosition = AuditPosition{EventOrder: 5, EventID: ""}
		if _, err := SelectRestoreCopy([]CopyCandidate{badPos}, SelectOptions{}, nil); !errors.Is(err, ErrManifest) {
			t.Fatalf("invalid audit pos: got %v, want ErrManifest", err)
		}
	})
}

type countingSource struct {
	inner     ObjectSource
	baseCalls int
	segCalls  int
}

func (c *countingSource) Base() (io.ReadCloser, int64, error) {
	c.baseCalls++
	return c.inner.Base()
}
func (c *countingSource) Segment(seq uint64) ([]byte, error) {
	c.segCalls++
	return c.inner.Segment(seq)
}
func (c *countingSource) MaxAvailableSeq() uint64 { return c.inner.MaxAvailableSeq() }

// FailedChainId fallback (both options path with failed-B and candidate path
// with Check-7-passing B), plus RebuildExplicit enforcing
// RebuildOptions.MaxSeq before fetching any segment on both entry paths.
func TestFailedChainIDFallbackRuleAndExplicitMaxSeqCap(t *testing.T) {
	chainA := buildTestChain(t, "failed-A", 2)
	chainA.appendSegment(t, 1, 2, []PageImage{
		{Pgno: 1, Data: makeChainPage("fa-s1", 1, chainA.pageSize)},
	}, nil, []int{1}, AuditPosition{EventOrder: 15, EventID: "evt_0000000015"})
	chainA.appendSegment(t, 1, 2, []PageImage{
		{Pgno: 2, Data: makeChainPage("fa-s2", 2, chainA.pageSize)},
	}, nil, []int{1}, AuditPosition{EventOrder: 20, EventID: "evt_0000000020"})

	// Failed-B fixture for the SelectOptions.FailedChains path: base authenticates
	// FailedChainID = chainA, then Check 7 fails with ErrNotIdle.
	chainBFailed := buildTestChainWithOpts(t, "failed-B-notidle", 4096, 2, &chainA.cid)
	resBFailed, errBFailed := RebuildChain(chainBFailed.memSource(), backup.BEK{}, filepath.Join(t.TempDir(), "bf.db"), t.TempDir(), RebuildOptions{
		ChainKey: chainBFailed.ck,
		Inspector: stubInspector{fn: func(string) (TipState, error) {
			return TipState{AuditPosition: chainBFailed.snaps[0].audit, Idle: false, RequiredKeyVersions: []int{1}}, nil
		}},
	})
	if !errors.Is(errBFailed, ErrNotIdle) || resBFailed.Published || resBFailed.Tip.FailedChainID == nil || *resBFailed.Tip.FailedChainID != chainA.cid {
		t.Fatalf("failed-B should fail Check 7 unpublished while retaining FailedChainID: (%+v, %v)", resBFailed, errBFailed)
	}

	// Separate verified B that PASSES Check 7 for the candidate-slice path.
	chainBOK := buildTestChainWithOpts(t, "failed-B-ok", 4096, 2, &chainA.cid)
	resBOK, errBOK := RebuildChain(chainBOK.memSource(), backup.BEK{}, filepath.Join(t.TempDir(), "bok.db"), t.TempDir(), RebuildOptions{
		ChainKey:  chainBOK.ck,
		Inspector: matchSnapInspector(chainBOK.snaps[0]),
	})
	if errBOK != nil || !resBOK.Published {
		t.Fatalf("verified-B should pass Check 7: (%+v, %v)", resBOK, errBOK)
	}

	failed := map[ChainID]struct{}{*resBFailed.Tip.FailedChainID: {}}
	maxSeqA := FallbackMaxSeq(chainA.cid, failed)
	if maxSeqA == nil || *maxSeqA != 0 {
		t.Fatalf("FallbackMaxSeq(chainA) = %v, want *0", maxSeqA)
	}
	if FallbackMaxSeq(ChainID(seedBytes16("unrelated")), failed) != nil {
		t.Fatalf("FallbackMaxSeq(unrelated) must be nil")
	}

	resAFull, err := RebuildChain(chainA.memSource(), backup.BEK{}, filepath.Join(t.TempDir(), "a-full.db"), t.TempDir(), RebuildOptions{
		ChainKey:  chainA.ck,
		Inspector: matchSnapInspector(chainA.snaps[2]),
	})
	if err != nil {
		t.Fatal(err)
	}
	// Options path (learned from Check-7-failed B): refuses A seq 2.
	if _, err := SelectRestoreCopy([]CopyCandidate{CandidateFromTip(resAFull.Tip, false)}, SelectOptions{FailedChains: failed}, nil); !errors.Is(err, ErrFailedChain) {
		t.Fatalf("options path failed chain seq 2: got %v, want ErrFailedChain", err)
	}
	// Candidate path (learned from Check-7-verified B): refuses A seq 2.
	histAB := mapHistory{
		replicaLogs: map[ChainID]map[int64]string{
			chainA.cid:   {10: "evt_00010", 15: "evt_0000000015", 20: "evt_0000000020"},
			chainBOK.cid: {10: "evt_00010"},
		},
	}
	if _, err := SelectRestoreCopy([]CopyCandidate{CandidateFromTip(resBOK.Tip, true), CandidateFromTip(resAFull.Tip, false)}, SelectOptions{}, histAB.lookup); !errors.Is(err, ErrFailedChain) {
		t.Fatalf("candidate path failed chain seq 2: got %v, want ErrFailedChain", err)
	}

	// Base-only fallback via RebuildChain succeeds and is selectable.
	outBase := filepath.Join(t.TempDir(), "a-base.db")
	resABase, err := RebuildChain(chainA.memSource(), backup.BEK{}, outBase, t.TempDir(), RebuildOptions{
		ChainKey:  chainA.ck,
		MaxSeq:    maxSeqA,
		Inspector: matchSnapInspector(chainA.snaps[0]),
	})
	if err != nil || !resABase.Published || resABase.Tip.LastSeq != 0 {
		t.Fatalf("base-only fallback rebuild: (%+v, %v)", resABase, err)
	}
	sel, err := SelectRestoreCopy([]CopyCandidate{CandidateFromTip(resABase.Tip, false)}, SelectOptions{FailedChains: failed}, nil)
	if err != nil || sel.Outcome != OutcomeChosen || sel.Chosen.ChainID != chainA.cid || sel.Chosen.LastSeq != 0 {
		t.Fatalf("base-only fallback selection: (%+v, %v)", sel, err)
	}

	// RebuildExplicit enforces MaxSeq=0 (from FallbackMaxSeq) on BOTH entry paths
	// without fetching any segment.
	t.Run("RebuildExplicit-chain-path-clamped-by-MaxSeq-0-fetches-no-segments", func(t *testing.T) {
		src := &countingSource{inner: chainA.memSource()}
		outDB := filepath.Join(t.TempDir(), "exp-base.db")
		res, err := RebuildExplicit(src, backup.BEK{}, outDB, t.TempDir(), ExplicitTarget{ChainID: chainA.cid}, ExplicitOptions{
			Rebuild: RebuildOptions{ChainKey: chainA.ck, MaxSeq: maxSeqA, Inspector: matchSnapInspector(chainA.snaps[0])},
		})
		if err != nil || !res.Published || res.Tip.LastSeq != 0 {
			t.Fatalf("RebuildExplicit(--chain with MaxSeq=0): (%+v, %v)", res, err)
		}
		if src.segCalls != 0 {
			t.Fatalf("RebuildExplicit fetched %d segments despite MaxSeq=0", src.segCalls)
		}
		if b, _ := os.ReadFile(outDB); !bytes.Equal(b, chainA.snaps[0].dbBytes) {
			t.Fatalf("published DB differs from chainA base")
		}
	})

	t.Run("RebuildExplicit-at-seq1-above-MaxSeq-0-refused-before-any-fetch", func(t *testing.T) {
		src := &countingSource{inner: chainA.memSource()}
		seq1 := uint64(1)
		outDB := filepath.Join(t.TempDir(), "exp-refused.db")
		res, err := RebuildExplicit(src, backup.BEK{}, outDB, t.TempDir(), ExplicitTarget{ChainID: chainA.cid, Seq: &seq1}, ExplicitOptions{
			Rebuild: RebuildOptions{ChainKey: chainA.ck, MaxSeq: maxSeqA, Inspector: matchSnapInspector(chainA.snaps[1])},
		})
		if !errors.Is(err, ErrSequenceOrder) || res.Published {
			t.Fatalf("RebuildExplicit(--at 1 with MaxSeq=0): got (%+v, %v), want ErrSequenceOrder", res, err)
		}
		if src.baseCalls != 0 || src.segCalls != 0 {
			t.Fatalf("expected 0 fetches before rejecting target above MaxSeq, got base=%d seg=%d", src.baseCalls, src.segCalls)
		}
		if _, serr := os.Stat(outDB); !os.IsNotExist(serr) {
			t.Fatalf("refused explicit restore published outDB")
		}
	})
}

func TestExplicitRestoreResumeTokenAndPostPublishCleanupError(t *testing.T) {
	bc := buildTestChain(t, "explicit", 2)
	bc.appendSegment(t, 1, 2, []PageImage{
		{Pgno: 1, Data: makeChainPage("exp-s1", 1, bc.pageSize)},
	}, nil, []int{1}, AuditPosition{EventOrder: 11, EventID: "evt_00011"})
	bc.appendSegment(t, 1, 2, []PageImage{
		{Pgno: 2, Data: makeChainPage("exp-s2", 2, bc.pageSize)},
	}, nil, []int{1}, AuditPosition{EventOrder: 12, EventID: "evt_00012"})
	bc.appendSegment(t, 1, 2, []PageImage{
		{Pgno: 1, Data: makeChainPage("exp-s3", 1, bc.pageSize)},
	}, nil, []int{1}, AuditPosition{EventOrder: 13, EventID: "evt_00013"})

	t.Run("at-exact-seq-and-full-chain-succeed", func(t *testing.T) {
		seq2 := uint64(2)
		out2 := filepath.Join(t.TempDir(), "at2.db")
		res2, err := RebuildExplicit(bc.memSource(), backup.BEK{}, out2, t.TempDir(), ExplicitTarget{ChainID: bc.cid, Seq: &seq2}, ExplicitOptions{
			Rebuild: RebuildOptions{ChainKey: bc.ck, Inspector: matchSnapInspector(bc.snaps[2])},
		})
		if err != nil || !res2.Published || res2.Tip.LastSeq != 2 || res2.Tip.WireSHA256 != bc.snaps[2].sha {
			t.Fatalf("explicit --at 2: (%+v, %v)", res2, err)
		}
		if b, _ := os.ReadFile(out2); !bytes.Equal(b, bc.snaps[2].dbBytes) {
			t.Fatalf("explicit --at 2 DB bytes mismatch")
		}
	})

	t.Run("wrong-chain-short-chain-and-failed-segment-refused", func(t *testing.T) {
		otherCID := ChainID(seedBytes16("other-explicit-cid"))
		outWrong := filepath.Join(t.TempDir(), "wrong.db")
		if _, err := RebuildExplicit(bc.memSource(), backup.BEK{}, outWrong, t.TempDir(), ExplicitTarget{ChainID: otherCID}, ExplicitOptions{
			Rebuild: RebuildOptions{ChainKey: bc.ck, Inspector: matchSnapInspector(bc.snaps[3])},
		}); !errors.Is(err, ErrChainMismatch) {
			t.Fatalf("wrong chainId: got %v, want ErrChainMismatch", err)
		}
		if _, err := os.Stat(outWrong); !os.IsNotExist(err) {
			t.Fatalf("wrong chainId published outDB")
		}

		seq5 := uint64(5)
		outShort := filepath.Join(t.TempDir(), "short.db")
		if _, err := RebuildExplicit(bc.memSource(), backup.BEK{}, outShort, t.TempDir(), ExplicitTarget{ChainID: bc.cid, Seq: &seq5}, ExplicitOptions{
			Rebuild: RebuildOptions{ChainKey: bc.ck, Inspector: matchSnapInspector(bc.snaps[3])},
		}); !errors.Is(err, ErrSequenceOrder) {
			t.Fatalf("short chain: got %v, want ErrSequenceOrder", err)
		}
		if _, err := os.Stat(outShort); !os.IsNotExist(err) {
			t.Fatalf("short chain published earlier point")
		}

		badSrc := bc.memSource()
		badSeg2 := bytes.Clone(badSrc.Segments[2])
		badSeg2[SegmentHeaderSize+16] ^= 0x01
		badSrc.Segments[2] = badSeg2
		outBad := filepath.Join(t.TempDir(), "bad.db")
		if _, err := RebuildExplicit(badSrc, backup.BEK{}, outBad, t.TempDir(), ExplicitTarget{ChainID: bc.cid}, ExplicitOptions{
			Rebuild: RebuildOptions{ChainKey: bc.ck, Inspector: matchSnapInspector(bc.snaps[1])},
		}); !errors.Is(err, ErrIntegrity) {
			t.Fatalf("corrupt segment in explicit restore: got %v, want ErrIntegrity", err)
		}
		if _, err := os.Stat(outBad); !os.IsNotExist(err) {
			t.Fatalf("corrupt explicit restore published prefix")
		}
	})

	// Cleanup failure after successful publication returns *PublishedError with Published=true.
	t.Run("cleanup-failure-after-publish-returns-PublishedError", func(t *testing.T) {
		origRemoveAll := removeAll
		t.Cleanup(func() { removeAll = origRemoveAll })
		errClean := errors.New("injected explicit cleanup EACCES")
		removeAll = func(string) error { return errClean }

		seq1 := uint64(1)
		scratch := t.TempDir()
		outDB := filepath.Join(t.TempDir(), "pub.db")
		res, err := RebuildExplicit(bc.memSource(), backup.BEK{}, outDB, scratch, ExplicitTarget{ChainID: bc.cid, Seq: &seq1}, ExplicitOptions{
			Rebuild: RebuildOptions{ChainKey: bc.ck, Inspector: matchSnapInspector(bc.snaps[1])},
		})
		var pe *PublishedError
		if !errors.As(err, &pe) || !errors.Is(err, errClean) || !res.Published || !pe.Result.Published || pe.Path != outDB {
			t.Fatalf("RebuildExplicit post-publish cleanup: got (res=%+v, err=%v), want *PublishedError wrapping errClean", res, err)
		}
		if AllowsSamePathFallback(err) {
			t.Fatalf("PublishedError must forbid same-path fallback")
		}
		if b, rerr := os.ReadFile(outDB); rerr != nil || !bytes.Equal(b, bc.snaps[1].dbBytes) {
			t.Fatalf("published outDB bytes mismatch (err=%v)", rerr)
		}
		removeAll = origRemoveAll
		if err := RemoveStaleTemps(scratch); err != nil {
			t.Fatal(err)
		}
	})

	t.Run("OutputConflictError-forbids-same-path-fallback-like-PublishedError", func(t *testing.T) {
		if !AllowsSamePathFallback(ErrNotIdle) {
			t.Fatalf("Check 7 ErrNotIdle should allow fallback")
		}
		if AllowsSamePathFallback(nil) {
			t.Fatalf("nil error should not trigger fallback")
		}
		if AllowsSamePathFallback(&LinkedError{Path: "/x", Err: errors.New("sync")}) {
			t.Fatalf("LinkedError must forbid same-path fallback")
		}
		if AllowsSamePathFallback(errors.Join(&OutputConflictError{Path: "/x", Err: ErrIntegrity}, errors.New("close"))) {
			t.Fatalf("OutputConflictError must forbid same-path fallback even when joined")
		}

		if runtime.GOOS == "windows" {
			t.Skip("replaces an open file, as Unix allows")
		}
		// End-to-end via RebuildExplicit with a cross-FS inode swap in testAfterFileRead.
		origLink, origAfter := linkFile, testAfterFileRead
		t.Cleanup(func() { linkFile, testAfterFileRead = origLink, origAfter })
		linkFile = func(string, string) error { return errors.New("simulated EXDEV") }
		outDir := t.TempDir()
		outDB := filepath.Join(outDir, "conflict.db")
		foreign := bytes.Repeat([]byte{0x3c}, len(bc.snaps[1].dbBytes))
		testAfterFileRead = func() {
			entries, _ := os.ReadDir(outDir)
			for _, e := range entries {
				if len(e.Name()) >= len(partialPrefix) && e.Name()[:len(partialPrefix)] == partialPrefix {
					p := filepath.Join(outDir, e.Name())
					_ = os.Remove(p)
					_ = os.WriteFile(p, foreign, 0o600)
				}
			}
		}
		seq1 := uint64(1)
		res, err := RebuildExplicit(bc.memSource(), backup.BEK{}, outDB, t.TempDir(), ExplicitTarget{ChainID: bc.cid, Seq: &seq1}, ExplicitOptions{
			Rebuild: RebuildOptions{ChainKey: bc.ck, Inspector: matchSnapInspector(bc.snaps[1])},
		})
		var oce *OutputConflictError
		if !errors.As(err, &oce) || res.Published || AllowsSamePathFallback(err) {
			t.Fatalf("RebuildExplicit conflict: got (published=%v, err=%v), want *OutputConflictError forbidding fallback", res.Published, err)
		}
	})

	t.Run("resume-token-binds-RestoreID-and-WireSHA256", func(t *testing.T) {
		altA := bc.snaps[1]
		altPageB := PageImage{Pgno: 1, Data: makeChainPage("alt-B-different-content", 1, bc.pageSize)}
		altDBB := applyPagesToSlice(bc.snaps[0].dbBytes, bc.pageSize, 2, []PageImage{altPageB})
		leavesB := []Digest{LeafHash(altDBB[:bc.pageSize]), LeafHash(altDBB[bc.pageSize:])}
		treeB, err := NewTree(bc.pageSize, 2, leavesB)
		if err != nil {
			t.Fatal(err)
		}
		manB := SegmentManifest{
			InstallationID:      bc.instID,
			ChainID:             bc.cid,
			Seq:                 1,
			PrevSHA256:          bc.snaps[0].sha,
			HostTime:            "2026-12-07T00:01:00Z",
			Commits:             1,
			PageCount:           2,
			ChangedPages:        1,
			RequiredKeyVersions: []int{1},
			AuditPosition:       altA.audit,
			StateDigest:         treeB.Root(),
		}
		wireB, stB, err := SealSegmentBytes([]PageImage{altPageB}, bc.pageSize, nil, manB, bc.ck)
		if err != nil {
			t.Fatal(err)
		}
		if stB.SHA256 == altA.sha {
			t.Fatalf("alternatives unexpectedly share WireSHA256")
		}

		seq1 := uint64(1)
		srcA := &MemoryObjectSource{BaseBytes: bc.snaps[0].wire, Segments: map[uint64][]byte{1: altA.wire}}
		srcB := &MemoryObjectSource{BaseBytes: bc.snaps[0].wire, Segments: map[uint64][]byte{1: wireB}}

		resA, err := RebuildExplicit(srcA, backup.BEK{}, filepath.Join(t.TempDir(), "a1.db"), t.TempDir(), ExplicitTarget{ChainID: bc.cid, Seq: &seq1}, ExplicitOptions{
			Rebuild: RebuildOptions{ChainKey: bc.ck, Inspector: matchSnapInspector(altA)},
		})
		if err != nil {
			t.Fatal(err)
		}
		tokA, err := NewResumeToken(resA.Tip)
		if err != nil {
			t.Fatal(err)
		}

		if _, err := RebuildExplicit(srcA, backup.BEK{}, filepath.Join(t.TempDir(), "retry-ok.db"), t.TempDir(), ExplicitTarget{ChainID: bc.cid, Seq: &seq1}, ExplicitOptions{
			Rebuild:     RebuildOptions{ChainKey: bc.ck, Inspector: matchSnapInspector(altA)},
			ResumeToken: &tokA,
		}); err != nil {
			t.Fatalf("resume retry on identical altA failed: %v", err)
		}

		outSwapped := filepath.Join(t.TempDir(), "swapped.db")
		if _, err := RebuildExplicit(srcB, backup.BEK{}, outSwapped, t.TempDir(), ExplicitTarget{ChainID: bc.cid, Seq: &seq1}, ExplicitOptions{
			Rebuild:     RebuildOptions{ChainKey: bc.ck, Inspector: matchSnapInspector(altA)},
			ResumeToken: &tokA,
		}); !errors.Is(err, ErrResumeMismatch) {
			t.Fatalf("resume retry on swapped altB: got %v, want ErrResumeMismatch", err)
		}
		if _, err := os.Stat(outSwapped); !os.IsNotExist(err) {
			t.Fatalf("swapped alternative was published despite resume token mismatch")
		}
	})
}

func TestCloudListingHidesNewestChain(t *testing.T) {
	chain1 := replicaCand(0x01, 2, 20, "evt_"+padSeq(20), "c1-20", "2026-12-07T10:00:00Z", false)
	chain2 := replicaCand(0x02, 3, 30, "evt_"+padSeq(30), "c2-30", "2026-12-07T11:00:00Z", true)
	archOld := archiveCand("arc_10", 10, "evt_"+padSeq(10), "2026-12-07T09:00:00Z")
	archMid := archiveCand("arc_25", 25, "evt_"+padSeq(25), "2026-12-07T10:30:00Z")

	hist := mapHistory{
		replicaLogs: map[ChainID]map[int64]string{
			chain1.ChainID: linearLog("evt_", 20),
			chain2.ChainID: linearLog("evt_", 30),
		},
		archiveLogs: map[string]map[int64]string{
			archOld.ArchiveID: linearLog("evt_", 10),
			archMid.ArchiveID: linearLog("evt_", 25),
		},
	}

	honest, err := SelectRestoreCopy([]CopyCandidate{chain1, chain2, archOld}, SelectOptions{}, hist.lookup)
	if err != nil || honest.Outcome != OutcomeChosen || honest.Chosen.ChainID != chain2.ChainID {
		t.Fatalf("honest listing: (%+v, %v)", honest, err)
	}
	// ADR-0075 Decision 5 disclosed withholding limit: hiding chain2 steers selection to chain1.
	hidden, err := SelectRestoreCopy([]CopyCandidate{chain1, archOld}, SelectOptions{}, hist.lookup)
	if err != nil || hidden.Outcome != OutcomeChosen || hidden.Chosen.ChainID != chain1.ChainID {
		t.Fatalf("hidden newest chain: (%+v, %v)", hidden, err)
	}
	// Locked archive ahead of the older visible chain wins.
	withArch, err := SelectRestoreCopy([]CopyCandidate{chain1, archMid}, SelectOptions{}, hist.lookup)
	if err != nil || withArch.Outcome != OutcomeChosen || withArch.Chosen.Kind != CopyArchive || withArch.Chosen.ArchiveID != archMid.ArchiveID {
		t.Fatalf("hidden newest chain with newer archive: (%+v, %v)", withArch, err)
	}
}

// The rebuilder refuses a base or segment over its tree budget, a broken
// link, a wrong sequence and a tip that is not idle, each with its own error.
func TestRebuilderRejections(t *testing.T) {
	bc := buildTestChain(t, "rejections", 4)
	bc.appendSegment(t, 1, 5, []PageImage{
		{Pgno: 5, Data: makeChainPage("p5", 5, bc.pageSize)},
	}, nil, []int{1}, AuditPosition{EventOrder: 11, EventID: "evt_00011"})
	baseMan := BaseManifest{
		InstallationID:      bc.instID,
		ChainID:             bc.cid,
		HostTime:            "2026-12-07T00:00:00Z",
		Release:             Release{Version: "0.51.0", APIMajor: 1, DatabaseSchema: 12},
		PageSize:            bc.pageSize,
		PageCount:           4,
		RequiredKeyVersions: []int{1},
		AuditPosition:       bc.snaps[0].audit,
		StateDigest:         bc.snaps[0].root,
	}
	seg1Man := SegmentManifest{
		InstallationID:      bc.instID,
		ChainID:             bc.cid,
		Seq:                 1,
		PrevSHA256:          bc.snaps[0].sha,
		HostTime:            "2026-12-07T00:01:00Z",
		Commits:             1,
		PageCount:           5,
		ChangedPages:        1,
		RequiredKeyVersions: []int{1},
		AuditPosition:       bc.snaps[1].audit,
		StateDigest:         bc.snaps[1].root,
	}

	p1 := PageImage{Pgno: 1, Data: makeChainPage("parity-p1", 1, bc.pageSize)}
	makeSegWire := func(m SegmentManifest, pages []PageImage) []byte {
		w, _, err := SealSegmentBytes(pages, bc.pageSize, nil, m, bc.ck)
		if err != nil {
			t.Fatal(err)
		}
		return w
	}

	cases := []struct {
		name    string
		wantErr error
		run     func(t *testing.T) error
	}{
		{
			name:    "base-over-MaxTreeBytes",
			wantErr: ErrSize,
			run: func(t *testing.T) error {
				rb, err := NewRebuilder(backup.BEK{}, filepath.Join(t.TempDir(), "o.db"), t.TempDir(), RebuildOptions{
					ChainKey: bc.ck, Inspector: matchSnapInspector(bc.snaps[0]), MaxTreeBytes: 128,
				})
				if err != nil {
					return err
				}
				defer rb.Close()
				_, err = rb.ApplyBase(bytes.NewReader(bc.snaps[0].wire), int64(len(bc.snaps[0].wire)))
				return err
			},
		},
		{
			name:    "segment-over-MaxTreeBytes",
			wantErr: ErrSize,
			run: func(t *testing.T) error {
				m := seg1Man
				m.PageCount = 64
				w := makeSegWire(m, []PageImage{p1})
				rb, err := NewRebuilder(backup.BEK{}, filepath.Join(t.TempDir(), "o.db"), t.TempDir(), RebuildOptions{
					ChainKey: bc.ck, Inspector: matchSnapInspector(bc.snaps[0]), MaxTreeBytes: 512,
				})
				if err != nil {
					return err
				}
				defer rb.Close()
				if _, err := rb.ApplyBase(bytes.NewReader(bc.snaps[0].wire), int64(len(bc.snaps[0].wire))); err != nil {
					return err
				}
				_, err = rb.ApplySegment(w)
				return err
			},
		},
		{
			name:    "bad-prevSha256-link",
			wantErr: ErrPrevHashMismatch,
			run: func(t *testing.T) error {
				m := seg1Man
				m.PrevSHA256 = Digest(seedBytes32("wrong-link"))
				w := makeSegWire(m, []PageImage{p1})
				rb, err := NewRebuilder(backup.BEK{}, filepath.Join(t.TempDir(), "o.db"), t.TempDir(), RebuildOptions{
					ChainKey: bc.ck, Inspector: matchSnapInspector(bc.snaps[0]),
				})
				if err != nil {
					return err
				}
				defer rb.Close()
				if _, err := rb.ApplyBase(bytes.NewReader(bc.snaps[0].wire), int64(len(bc.snaps[0].wire))); err != nil {
					return err
				}
				_, err = rb.ApplySegment(w)
				return err
			},
		},
		{
			name:    "wrong-seq",
			wantErr: ErrSequenceOrder,
			run: func(t *testing.T) error {
				m := seg1Man
				m.Seq = 2
				w := makeSegWire(m, []PageImage{p1})
				rb, err := NewRebuilder(backup.BEK{}, filepath.Join(t.TempDir(), "o.db"), t.TempDir(), RebuildOptions{
					ChainKey: bc.ck, Inspector: matchSnapInspector(bc.snaps[0]),
				})
				if err != nil {
					return err
				}
				defer rb.Close()
				if _, err := rb.ApplyBase(bytes.NewReader(bc.snaps[0].wire), int64(len(bc.snaps[0].wire))); err != nil {
					return err
				}
				_, err = rb.ApplySegment(w)
				return err
			},
		},
		{
			name:    "check7-ErrNotIdle",
			wantErr: ErrNotIdle,
			run: func(t *testing.T) error {
				var zero uint64
				_, err := RebuildChain(bc.memSource(), backup.BEK{}, filepath.Join(t.TempDir(), "o.db"), t.TempDir(), RebuildOptions{
					ChainKey: bc.ck, MaxSeq: &zero,
					Inspector: stubInspector{fn: func(string) (TipState, error) {
						return TipState{AuditPosition: baseMan.AuditPosition, Idle: false, RequiredKeyVersions: []int{1}}, nil
					}},
				})
				return err
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if err := tc.run(t); !errors.Is(err, tc.wantErr) {
				t.Fatalf("got %v, want %v", err, tc.wantErr)
			}
		})
	}

	// Shrinking 8 pages to 5 fits a budget of 900 bytes (708); growing back
	// to 8 does not, as the first interior level grows from 3 to 21 hashes
	// (1,184 bytes and a 36-byte leaf).
	t.Run("8-to-5-to-8-shrink-regrow-budget-900", func(t *testing.T) {
		bc8 := buildTestChain(t, "shrink-regrow", 8)
		s1 := bc8.appendSegment(t, 1, 5, []PageImage{
			{Pgno: 1, Data: makeChainPage("shrink-p1", 1, bc8.pageSize)},
		}, nil, []int{1}, AuditPosition{EventOrder: 11, EventID: "evt_00011"})
		s2 := bc8.appendSegment(t, 1, 8, []PageImage{
			{Pgno: 8, Data: makeChainPage("regrow-p8", 8, bc8.pageSize)},
		}, nil, []int{1}, AuditPosition{EventOrder: 12, EventID: "evt_00012"})

		const budget = int64(900)
		rb, err := NewRebuilder(backup.BEK{}, filepath.Join(t.TempDir(), "p.db"), t.TempDir(), RebuildOptions{
			ChainKey: bc8.ck, Inspector: matchSnapInspector(s1), MaxTreeBytes: budget,
		})
		if err != nil {
			t.Fatal(err)
		}
		defer rb.Close()
		_, baseErr := rb.ApplyBase(bytes.NewReader(bc8.snaps[0].wire), int64(len(bc8.snaps[0].wire)))
		if baseErr != nil {
			t.Fatalf("base(8): %v", baseErr)
		}
		_, s1Err := rb.ApplySegment(s1.wire)
		if s1Err != nil {
			t.Fatalf("shrink(8->5): %v", s1Err)
		}
		_, s2Err := rb.ApplySegment(s2.wire)
		if !errors.Is(s2Err, ErrSize) {
			t.Fatalf("regrow(5->8): got %v, want ErrSize", s2Err)
		}
	})
}
