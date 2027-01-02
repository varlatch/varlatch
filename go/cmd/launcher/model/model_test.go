// SPDX-License-Identifier: AGPL-3.0-or-later

package model

import (
	"strings"
	"testing"
)

// TestADRHolds verifies that the ADR-0076 L2b operation machine holds all five
// invariants (a)-(e), lock/no-nil-child/blocked/durability invariants, and
// progress across every reachable crash, process-only soft restart, host power
// loss, SQLite checkpoint, storage/channel fault (S1/S2/S3/S11/N1-N5), fast
// rollback, and hostile data-volume writer interleaving.
func TestADRHolds(t *testing.T) {
	r := Check(Options{})
	if r.Violation != "" {
		t.Fatalf("%s after %d states:\n%s", r.Violation, r.States, strings.Join(r.Trace, "\n"))
	}
	if r.States < 1000 {
		t.Fatalf("unexpectedly tiny state space (%d states); model may be disconnected", r.States)
	}
	t.Logf("%d reachable states explored, all invariants (a)-(e) and progress hold", r.States)
}

// TestCatchesRemovedFixes proves that removing any of the nine core L2b
// safety mechanisms breaks an invariant with a concrete counterexample trace.
func TestCatchesRemovedFixes(t *testing.T) {
	cases := []struct {
		name string
		opts Options
		want string
	}{
		{
			name: "remove durable swap intent",
			opts: Options{NoSwapIntent: true},
			want: "invariant (a) schema-match",
		},
		{
			name: "re-swap instead of put-back",
			opts: Options{ReSwapInsteadOfPutBack: true},
			want: "invariant (c) no-double-swap",
		},
		{
			name: "split single commit write",
			opts: Options{SplitCommitWrite: true},
			want: "invariant (d) single-commit-write",
		},
		{
			name: "undo without S1 durability check",
			opts: Options{UndoWithoutS1Check: true},
			want: "invariant (a) schema-match",
		},
		{
			name: "N1 no startup sync on process-only restart",
			opts: Options{NoStartupSync: true},
			want: "invariant (b) original-preserved",
		},
		{
			name: "N2 keep put-back hard links across SQLite checkpoint",
			opts: Options{KeepPutBackHardLinks: true},
			want: "invariant (N2) put-back-hardlink",
		},
		{
			name: "N3 finalization done without directory fsync",
			opts: Options{FinalizationDoneWithoutFsync: true},
			want: "invariant (N3) finalization-durability",
		},
		{
			name: "G1 swallow EINVAL/ENOTSUP from fsync",
			opts: Options{SwallowSyncErrors: true},
			want: "invariant (b) original-preserved",
		},
		{
			name: "G3 trust ambiguous rename error and undo",
			opts: Options{TrustRenameError: true},
			want: "invariant (a) schema-match",
		},
		{
			name: "L3a verify staging directly instead of runtime claim copy",
			opts: Options{VerifyStagingDirectly: true},
			want: "invariant (L3a-claim) no-tampered-publish",
		},
		{
			name: "L3a skip byte-equal remote snapshot read-back",
			opts: Options{SkipByteEqualReadBack: true},
			want: "invariant (L3a-snapshot) byte-equal-readback",
		},
		{
			name: "L3a allow cancel after stopping",
			opts: Options{AllowCancelAfterStop: true},
			want: "invariant (S3) no-nil-child",
		},
		{
			name: "L4 reuse ACCEPT across restart or undo",
			opts: Options{ReuseAcceptAcrossRestart: true},
			want: "invariant (L4-accept-once)",
		},
		{
			name: "L4 skip second approval before stopping",
			opts: Options{SkipSecondApproval: true},
			want: "invariant (L4-second-approval)",
		},
		{
			name: "L4 skip step-8 ACCEPT and archive re-check before swap",
			opts: Options{SkipStep8Recheck: true},
			want: "invariant (L4-step8-recheck)",
		},
		{
			name: "L4 clear ACCEPT after stopping",
			opts: Options{ClearAcceptAfterStopping: true},
			want: "invariant (L4-clear-accept)",
		},
		{
			name: "L5 fall back to built-in trust root after trust/ populated",
			opts: Options{FallbackToBuiltinTrust: true},
			want: "invariant (L5-trust-no-fallback)",
		},
		{
			name: "L5 allow rollback below security floor",
			opts: Options{RollbackBelowFloor: true},
			want: "invariant (L5-floor-monotonic)",
		},
		{
			name: "#591 restore without durable operation entry",
			opts: Options{RestoreWithoutOpEntry: true},
			want: "invariant (#591-restore-durable-op)",
		},
		{
			name: "#591 restore rewrites record before data restore completes",
			opts: Options{RestoreRewriteRecordBeforeData: true},
			want: "invariant (d) single-commit-write",
		},
		{
			name: "#591 restore ignores security floor",
			opts: Options{RestoreIgnoreFloor: true},
			want: "invariant (L5-floor-monotonic) no-restore-below-floor",
		},
		{
			name: "#591 restore races running server without lock",
			opts: Options{RestoreSkipLock: true},
			want: "invariant (lock)",
		},
		{
			name: "#591 restore drops undone mark on restored-from release",
			opts: Options{RestoreDropUndone: true},
			want: "invariant (#591-restore-undone)",
		},
		{
			name: "#591 S1 pinned boot checks rec.Current before restore recovery at PhaseRestored",
			opts: Options{RestorePinnedCheckCurrentBeforeRestore: true},
			want: "unexpected blocked state",
		},
		{
			name: "0.62.0 waiver honoured without approval binding",
			opts: Options{WaiverUnbound: true},
			want: "invariant (W-waiver-bound)",
		},
		{
			name: "0.62.0 local snapshot skipped under the waiver",
			opts: Options{SkipLocalSnapshotUnderWaiver: true},
			want: "invariant (W-local-snapshot)",
		},
		{
			name: "0.62.0 launcher accepts a waiver when off-site is usable",
			opts: Options{AcceptWaiverWhenOffsiteUsable: true},
			want: "invariant (W-offsite-usable)",
		},
		{
			name: "0.62.0 launcher skips the off-site copy without a waiver",
			opts: Options{SkipOffsiteWithoutWaiver: true},
			want: "invariant (L3a-snapshot) byte-equal-readback",
		},
		{
			name: "#591 S2 startup drops shared operation lock before child data lock",
			opts: Options{StartDropLockBeforeChildDataLock: true},
			want: "invariant (a) schema-match: serving V2 on live DB=DBV1",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			r := Check(tc.opts)
			if r.Violation == "" {
				t.Fatalf("removed fix %q was NOT caught (%d states)", tc.name, r.States)
			}
			if !strings.Contains(r.Violation, tc.want) {
				t.Fatalf("violation = %q, want substring %q\n%s", r.Violation, tc.want, strings.Join(r.Trace, "\n"))
			}
			t.Logf("caught after %d states: %s\n%s", r.States, r.Violation, strings.Join(r.Trace, "\n"))
		})
	}
}

// TestWaivedUpgradeCommits proves the waived path is live: from the initial
// state, an upgrade filed with an approved waiver and no usable off-site
// destination reaches committed (with its local snapshot checked and no
// off-site copy), so the waiver invariants are not vacuous.
func TestWaivedUpgradeCommits(t *testing.T) {
	type key = State
	start := Initial()
	seen := map[key]bool{start: true}
	queue := []State{start}
	for len(queue) > 0 {
		s := queue[0]
		queue = queue[1:]
		if s.OpActive && s.OpWaiver && s.Phase == PhaseCommitted && s.SnapshotVerified && !s.RemoteVerified && !s.OffsiteUsable {
			t.Logf("waived upgrade committed after exploring %d states", len(seen))
			return
		}
		for _, tr := range Succ(s, Options{}) {
			if !seen[tr.To] {
				seen[tr.To] = true
				queue = append(queue, tr.To)
			}
		}
	}
	t.Fatalf("no waived upgrade reached committed in %d states", len(seen))
}
