// SPDX-License-Identifier: AGPL-3.0-or-later

package model

import (
	"fmt"
	"strings"
)

// Invariant checks all state invariants in every reachable state s:
//
//   - (a) schema-match: whenever a release is serving (not held), it opens a
//     database whose schema it accepts, and it matches record.Current. Also,
//     PCServing must ALWAYS have a live serving child (S3: never nil child).
//   - (c) no-double-swap: a swap is never run twice for one operation.
//   - (lock) offline data steps never run without operation.lock held.
//   - (blocked) PCBlocked never leaves a child running (S1/S2/N1).
//   - (N3 durability) PCServing / released lock must never report finalization
//     complete while UnsyncedClear is still pending on disk.
//   - (W, 0.62.0 upgrade without an off-site copy) no upgrade reaches
//     backed-up or later without a local snapshot that passed restore --check
//     (W-local-snapshot); none skips the off-site copy without a waiver
//     (L3a-snapshot) or while the destination is usable (W-offsite-usable);
//     and a waiver is honoured past stopping only when the passkey approval
//     was bound to it (W-waiver-bound).
func Invariant(s State) string {
	if s.TrustFellBackToBuiltin {
		return "invariant (L5-trust-no-fallback) trust-no-builtin-fallback: fell back to built-in root after trust/ accepted TUF state"
	}
	if s.Current < s.Floor || (s.Serving != RelNone && s.Serving < s.Floor) {
		return fmt.Sprintf("invariant (L5-floor-monotonic) no-below-floor: current=%s serving=%s below floor=%s", relName(s.Current), relName(s.Serving), relName(s.Floor))
	}
	if s.OpActive && s.OpKind == OpRollback && s.OpTo < s.Floor {
		return fmt.Sprintf("invariant (L5-floor-monotonic) no-rollback-below-floor: rollback target %s is below floor %s", relName(s.OpTo), relName(s.Floor))
	}
	if s.OpActive && s.OpKind == OpRestore && s.OpTo < s.Floor {
		return fmt.Sprintf("invariant (L5-floor-monotonic) no-restore-below-floor: restore target %s is below floor %s", relName(s.OpTo), relName(s.Floor))
	}
	if s.RestoreGate && !(s.OpActive && s.OpKind == OpRestore) {
		return "invariant (#591-restore-durable-op): data restore ran without a durable restore operation in record.json"
	}
	if s.RestoredFromV2 && !s.UndoneV2 {
		return "invariant (#591-restore-undone): restored-from release V2 lost its undone mark"
	}
	if s.OpActive && s.OpKind != OpRollback && s.OpKind != OpRestore && s.OpTo == RelV2 && s.UndoneV2 {
		return "invariant (#591-restore-undone): upgrade to undone release V2 started without clear-undone"
	}
	if s.PublishedTampered {
		return "invariant (L3a-claim) no-tampered-publish: published release was tampered by a data-volume swap after claim"
	}
	upgrading := s.OpActive && s.OpKind != OpRollback && s.OpKind != OpRestore
	pastBackup := upgrading && s.Phase >= PhaseBackedUp && s.Phase <= PhaseCommitted
	if pastBackup && !s.SnapshotVerified {
		return fmt.Sprintf("invariant (W-local-snapshot) local-snapshot-before-swap: entered phase %s without a local snapshot that passed restore --check (waiver=%v)", phaseName(s.Phase), s.OpWaiver)
	}
	if pastBackup && !s.RemoteVerified && !s.OpWaiver {
		return fmt.Sprintf("invariant (L3a-snapshot) byte-equal-readback: entered phase %s without a byte-equal verified off-site copy and without a waiver", phaseName(s.Phase))
	}
	if pastBackup && !s.RemoteVerified && s.OffsiteUsable {
		return fmt.Sprintf("invariant (W-offsite-usable) offsite-when-usable: entered phase %s without an off-site copy although the destination is usable", phaseName(s.Phase))
	}
	if upgrading && s.OpWaiver && !s.WaiverApproved && s.Phase >= PhaseStopping && s.Phase <= PhaseCommitted {
		return fmt.Sprintf("invariant (W-waiver-bound) waiver-bound-to-approval: honoured a waiver in phase %s that no passkey approval was bound to", phaseName(s.Phase))
	}
	if s.AcceptConsumeCount > 1 || s.AcceptReused {
		return fmt.Sprintf("invariant (L4-accept-once) accept-use-once: VARLATCH_RELEASES_ACCEPT consumed %d times (reused=%v)", s.AcceptConsumeCount, s.AcceptReused)
	}
	if s.AcceptClearedAfterStop {
		return "invariant (L4-clear-accept) clear-accept-pre-stop-only: launcher clear-accept cleared a VARLATCH_RELEASES_ACCEPT row after the operation reached stopping"
	}
	if s.OpActive && s.OpKind.isIrreversible() && s.Phase >= PhaseStopping && s.Phase <= PhaseCommitted && !s.SecondApproved {
		return fmt.Sprintf("invariant (L4-second-approval) second-approval-before-stop: irreversible op entered phase %s without second approval", phaseName(s.Phase))
	}
	if s.OpActive && s.OpKind.isIrreversible() && s.Phase >= PhaseSwapIntent && s.Phase <= PhaseCommitted && (!s.Step8RecheckPassed || s.ArchiveCorruptedAfterBackup) {
		return fmt.Sprintf("invariant (L4-step8-recheck) step8-recheck-before-swap: irreversible op entered phase %s without passing step-8 ACCEPT+archive recheck (corrupted=%v)", phaseName(s.Phase), s.ArchiveCorruptedAfterBackup)
	}
	if s.PC == PCServing && s.Serving == RelNone {
		return "invariant (S3) no-nil-child: entered PCServing with Serving == RelNone"
	}
	if s.PC == PCServing && s.Unsynced == UnsyncedClear {
		return "invariant (N3) finalization-durability: reported serving/done while clear rename is still unsynced on disk"
	}
	if s.PC == PCBlocked && s.Serving != RelNone {
		return fmt.Sprintf("invariant (S1/S2) blocked-no-child: PCBlocked still has Serving=%s", relName(s.Serving))
	}
	if s.Serving != RelNone && !s.Held {
		if s.LiveDB == DBPartial || s.RestoreGate {
			return fmt.Sprintf("invariant (#591-no-half-restored-serve): serving %s on half-restored DB=%s gate=%v", relName(s.Serving), dbName(s.LiveDB), s.RestoreGate)
		}
		if !relAcceptsDB(s.Serving, s.LiveDB, s.LiveWAL) {
			return fmt.Sprintf("invariant (a) schema-match: serving %s on live DB=%s WAL=%s", relName(s.Serving), dbName(s.LiveDB), walName(s.LiveWAL))
		}
		if s.Serving != s.Current {
			return fmt.Sprintf("invariant (a) serving-current-mismatch: serving %s while record current=%s", relName(s.Serving), relName(s.Current))
		}
	}
	if s.OpLock && s.StartSharedLock {
		return fmt.Sprintf("invariant (lock): exclusive OpLock and StartSharedLock both held at pc=%d", s.PC)
	}
	if s.SwapCount > 1 {
		return fmt.Sprintf("invariant (c) no-double-swap: swap ran %d times for op %d", s.SwapCount, s.OpID)
	}
	switch s.PC {
	case PCCopying, PCUpgradingCopy, PCKeepingOrig, PCSwappingDropWAL, PCSwappingRename,
		PCUndoPutBackDropWAL, PCUndoPutBackDBPartial, PCUndoPutBackDB, PCUndoPutBackWAL:
		if !s.OpLock {
			return fmt.Sprintf("invariant (lock): offline data step pc=%d ran without operation.lock", s.PC)
		}
	case PCRestoreWriteIntent, PCRestoreIntentRenamed, PCRestoreApplyPartial, PCRestoreApplyDone,
		PCRestorePhaseRenamed, PCRestoreCommit, PCRestoreCommitRenamed, PCRestoreClear:
		if !s.OpLock || s.Serving != RelNone {
			return fmt.Sprintf("invariant (lock): restore step pc=%d ran with lock=%v serving=%s", s.PC, s.OpLock, relName(s.Serving))
		}
	}
	return ""
}

// TransitionInvariant checks invariants over each step (s -> next):
//
//   - (b) original-preserved: the launcher never removes original/ before the
//     record says undo is complete (!OpActive) or commit is DURABLY recorded
//     (PhaseCommitted && Unsynced != UnsyncedCommit).
//   - (d) single-commit-write: current, previous, and floor change ONLY in the
//     single transition that moves phase from PhaseHeld to PhaseCommitted.
//   - (e) no-duplicate-op-id (scoped to the supported bounded SeenOperations
//     history, 64 entries in production / MaxSeenHistoryModels in the model):
//     an operation ID present in SeenOps never runs twice.
func TransitionInvariant(s State, t Labeled) string {
	next := t.To

	// (b) original-preserved (for launcher steps; also catches N1 removing original/
	// while commit rename is still unsynced!)
	if !t.Hostile && s.OpActive && s.SwapIntent && (s.Phase != PhaseCommitted || s.Unsynced == UnsyncedCommit) && s.OriginalDB != DBNone && next.OriginalDB == DBNone {
		return fmt.Sprintf("invariant (b) original-preserved: %q removed original/ at phase %s (unsynced=%d) before durable commit or undo end", t.Label, phaseName(s.Phase), s.Unsynced)
	}

	if !t.Hostile && next.Floor < s.Floor {
		return fmt.Sprintf("invariant (L5-floor-monotonic) floor-never-decreases: floor lowered from %s to %s on %q", relName(s.Floor), relName(next.Floor), t.Label)
	}
	if !t.Hostile && next.TrustRootVer < s.TrustRootVer {
		return fmt.Sprintf("invariant (L5-trust-no-fallback) trust-never-decreases: trust version lowered from %d to %d on %q", s.TrustRootVer, next.TrustRootVer, t.Label)
	}

	// (d) single-commit-write (skip power-cut revert / broken S1 revert checked by inv a)
	metaChanged := next.Current != s.Current || next.Previous != s.Previous || next.Floor != s.Floor
	if metaChanged && !t.Hostile {
		validUpgradeCommit := s.OpActive && s.OpKind != OpRollback && s.OpKind != OpRestore && s.Phase == PhaseHeld && next.Phase == PhaseCommitted && next.Current == s.OpTo && next.Previous == s.Current
		validRollbackCommit := s.OpActive && s.OpKind == OpRollback && s.Phase == PhaseHeld && next.Phase == PhaseCommitted && next.Current == s.OpTo && next.Previous == RelNone
		validRestoreCommit := s.OpActive && s.OpKind == OpRestore && s.Phase == PhaseRestored && next.Phase == PhaseCommitted && next.Current == s.OpTo && next.Previous == RelNone && next.Floor == s.Floor && next.UndoneV2 && !s.RestoreGate && s.LiveDB == DBV1
		if !(validUpgradeCommit || validRollbackCommit || validRestoreCommit) {
			return fmt.Sprintf("invariant (d) single-commit-write: current/previous/floor changed on %q (%s -> %s)", t.Label, phaseName(s.Phase), phaseName(next.Phase))
		}
	}

	// (e) no-duplicate-op-id (scoped to supported bounded SeenOperations history)
	if !t.Hostile && !s.OpActive && next.OpActive && s.opSeen(next.OpID) {
		return fmt.Sprintf("invariant (e) no-duplicate-op-id: operation id %d started again while in supported history", next.OpID)
	}

	return ""
}

// launcherStep picks one deterministic non-hostile launcher step to test
// progress once crashes, hostile writes, and storage/channel faults stop.
func launcherStep(s State, o Options) (State, bool) {
	if s.PC == PCServing {
		return s, false
	}
	for _, t := range Succ(s, o) {
		if t.Hostile {
			continue
		}
		// Avoid spinning on repeated N4 dev-op refusal probes during progress check.
		if s.PC == PCCommitRetry && t.To.PC == PCCommitRetry && t.To.RefusedWhilePending && !s.RefusedWhilePending {
			continue
		}
		return t.To, true
	}
	return s, false
}

// Progress checks that from any reachable state, with crashes and faults
// stopped, every in-flight operation terminates in bounded steps in either:
//   - committed-and-serving or undone-and-serving (PCServing, !OpActive, !OpLock), or
//   - safely blocked with no child serving (PCBlocked) ONLY when a hostile
//     writer destroyed/tampered original/ or an S1/N1/S2 storage fault blocked it.
func Progress(s State, o Options) string {
	cur := s
	for steps := 0; steps < 60; steps++ {
		if cur.PC == PCServing && !cur.OpActive && !cur.OpLock && !cur.FinalizationPending {
			if inv := Invariant(cur); inv != "" {
				return "progress end state: " + inv
			}
			if cur.Serving == cur.Current {
				return ""
			}
		}
		if cur.PC == PCBlocked {
			if cur.Serving != RelNone {
				return "progress: blocked state still has serving child"
			}
			if !cur.HostileDestroyedOrig && !cur.ExpectedBlockOccurred {
				if cur.Phase == PhaseUndoBlocked && cur.OriginalDB == DBV1Checkpointed {
					return fmt.Sprintf("invariant (N2) put-back-hardlink: checkpoint mutated original/ (%s != %s) causing permanent undo-blocked", dbName(cur.OriginalDB), dbName(cur.ExpOrigDB))
				}
				return fmt.Sprintf("invariant (a) schema-match / progress: unexpected blocked state (cur=%s live=%s/%s)", relName(cur.Current), dbName(cur.LiveDB), walName(cur.LiveWAL))
			}
			return ""
		}
		next, ok := launcherStep(cur, o)
		if !ok {
			return fmt.Sprintf("progress: stuck at %s", Describe(cur))
		}
		cur = next
	}
	return fmt.Sprintf("progress: did not terminate in 60 steps (at %s)", Describe(cur))
}

// Result is the output of Check.
type Result struct {
	States    int
	Violation string
	Trace     []string
}

// Check explores every reachable state from Initial() breadth first.
func Check(o Options) Result {
	type parent struct {
		from  State
		label string
	}
	start := Initial()
	seen := map[State]parent{start: {}}
	queue := []State{start}

	trace := func(s State, extraLabel string, extraState *State) []string {
		var t []string
		if extraState != nil {
			t = append(t, fmt.Sprintf("%-56s -> %s", extraLabel, Describe(*extraState)))
		}
		for s != start {
			p := seen[s]
			t = append(t, fmt.Sprintf("%-56s -> %s", p.label, Describe(s)))
			s = p.from
		}
		for i, j := 0, len(t)-1; i < j; i, j = i+1, j-1 {
			t[i], t[j] = t[j], t[i]
		}
		return append([]string{"start -> " + Describe(start)}, t...)
	}

	for len(queue) > 0 {
		s := queue[0]
		queue = queue[1:]

		if v := Invariant(s); v != "" {
			return Result{len(seen), v, trace(s, "", nil)}
		}
		if v := Progress(s, o); v != "" {
			return Result{len(seen), v, trace(s, "", nil)}
		}
		for _, t := range Succ(s, o) {
			if v := TransitionInvariant(s, t); v != "" {
				to := t.To
				return Result{len(seen), v, trace(s, t.Label, &to)}
			}
			if _, ok := seen[t.To]; !ok {
				seen[t.To] = parent{s, t.Label}
				queue = append(queue, t.To)
			}
		}
	}
	return Result{States: len(seen)}
}

func relName(r Rel) string {
	return [...]string{"-", "V1", "V2"}[r]
}

func dbName(d DBState) string {
	return [...]string{"-", "DBV1", "DBV1Ckpt", "DBV2", "DBV2Compat", "Partial"}[d]
}

func walName(w WALState) string {
	return [...]string{"-", "WALV1", "BadWAL"}[w]
}

func phaseName(p Phase) string {
	names := [...]string{
		"none", "claimed", "verified", "awaiting-approval", "stopping", "stopped",
		"backed-up", "copied", "kept", "swap-intent", "swapped",
		"held", "committed", "undoing", "putting-back", "put-back",
		"undo-held", "undo-blocked", "restoring", "restored",
	}
	if int(p) < len(names) {
		return names[p]
	}
	return fmt.Sprintf("phase(%d)", p)
}

// Describe renders s compactly for counterexample traces.
func Describe(s State) string {
	var b strings.Builder
	fmt.Fprintf(&b, "rec[cur=%s prev=%s floor=%s", relName(s.Current), relName(s.Previous), relName(s.Floor))
	if s.OpActive {
		fmt.Fprintf(&b, " op#%d(%s->%s ph=%s swapIntent=%v swaps=%d)",
			s.OpID, relName(s.OpFrom), relName(s.OpTo), phaseName(s.Phase), s.SwapIntent, s.SwapCount)
	}
	switch s.Unsynced {
	case UnsyncedCommit:
		b.WriteString(" commitUnsynced")
	case UnsyncedClear:
		b.WriteString(" clearUnsynced")
	case UnsyncedRestoreIntent:
		b.WriteString(" restoreIntentUnsynced")
	case UnsyncedRestorePhase:
		b.WriteString(" restorePhaseUnsynced")
	}
	if s.FinalizationPending {
		b.WriteString(" finPending")
	}
	if s.UndoneV2 {
		b.WriteString(" undone={V2}")
	}
	fmt.Fprintf(&b, "] data[live=%s/%s copy=%s orig=%s/%s linked=%v",
		dbName(s.LiveDB), walName(s.LiveWAL), dbName(s.CopyDB), dbName(s.OriginalDB), walName(s.OriginalWAL),
		s.LiveOrigLinked)
	if s.RestoreGate {
		b.WriteString(" restoreGate")
	}
	if s.RestoreHold {
		b.WriteString(" restoreHold")
	}
	fmt.Fprintf(&b, "] proc[pc=%d lock=%v dur=%v srv=%s held=%v]",
		s.PC, s.OpLock, s.RecordConfirmedDurable, relName(s.Serving), s.Held)
	return b.String()
}
