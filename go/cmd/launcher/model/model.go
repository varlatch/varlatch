// SPDX-License-Identifier: AGPL-3.0-or-later

// Package model is an explicit-state model checker for the ADR-0076 L2b
// launcher operation machine: record.json phases, exclusive operation.lock,
// durable swap intent, S6 original hash verification, idempotent put-back with
// partial data-op effects, split rename vs directory fsync (S1), ENOSPC undo
// blocking (S2), no-child open failure exit (S3), post-open finalization
// pending & retry (S11), fast-path rollback, recovery at start, and a hostile
// data-volume writer.
//
// Hostile data-volume writer scope (ADR-0076 Decisions 3 & 6):
// Hostile writes to /var/lib/varlatch are modeled ONLY while a child process
// is running (before `stopping` or while `held`) or between launcher restarts
// before `operation.lock` is re-acquired. Hostile writes during offline data
// steps are intentionally declined: in `stopping` the launcher kills every
// other process in the container (`kill(-1, SIGKILL)` from PID 1), proves
// `varlatchd.lock` free, and shims refuse under `operation.lock`, so no other
// writer exists during offline data steps.
//
// In the style of ADR-0074's explicit-state model, Check explores every
// reachable state breadth first and verifies invariants (a)-(e) and progress.
package model

// Rel identifies a verified release version in the runtime volume.
type Rel uint8

const (
	RelNone Rel = iota
	RelV1       // initial release (from)
	RelV2       // target release (to)
)

// OpKind distinguishes forward upgrades from fast-path rollback.
type OpKind uint8

const (
	OpNone          OpKind = iota
	OpUpgradeStrict        // V1 -> V2 producing DBV2 (V1 rejects DBV2; V2 rejects DBV1)
	OpUpgradeCompat        // V1 -> V2 producing DBV2Compat (V1 and V2 both open it; V2 rejects DBV1)
	OpRollback             // V2 -> V1 fast-path without DB restore (requires DBV2Compat)
)

// DBState models the schema/integrity of a SQLite database file on disk.
type DBState uint8

const (
	DBNone     DBState = iota
	DBV1               // schema 1 (V1 only; V2 rejects)
	DBV2               // schema 2 strict (V2 only; V1 rejects)
	DBV2Compat         // schema 2 rollback-safe (both V1 and V2 accept; V2 still rejects DBV1)
	DBPartial          // half-written or tampered file
)

// WALState models the write-ahead log beside the live database or in original/.
type WALState uint8

const (
	WALNone       WALState = iota
	WALV1                  // V1's WAL belonging to DBV1
	WALMismatched          // stale, tampered, or unexpectedly planted WAL
)

// Phase is the durable operation phase recorded in record.json (runtime volume).
type Phase uint8

const (
	PhaseNone Phase = iota
	PhaseClaimed
	PhaseVerified
	PhaseStopping
	PhaseStopped
	PhaseBackedUp
	PhaseCopied
	PhaseKept
	PhaseSwapIntent
	PhaseSwapped
	PhaseHeld
	PhaseCommitted
	PhaseUndoing
	PhasePuttingBack
	PhasePutBack
	PhaseUndoHeld
	PhaseUndoBlocked
)

// PC is the volatile program counter of the launcher process (lost on crash).
type PC uint8

const (
	PCBoot PC = iota
	PCServing
	PCBlocked       // blocked with NO child running (undo-blocked or S1 durability uncertain)
	PCExitedNoChild // controlled exit without a child (S3); next boot restarts cleanly
	PCClaimed
	PCVerified
	PCStopping
	PCStopped
	PCBackedUp
	PCCopying
	PCUpgradingCopy
	PCKeepingOrig
	PCSwapIntent
	PCSwappingDropWAL
	PCSwappingRename
	PCRecordSwapped
	PCHeldStart
	PCCommitSplit   // only reachable under Options.SplitCommitWrite
	PCCommitRenamed // S1: os.Rename landed on disk, runtime dir fsync not yet done
	PCCommitResolve // S1: held child stopped after dir fsync error; retrying dir fsync
	PCCommitOpen    // split commit step 1: start (if boot) and send `open`
	PCCommitClean   // split commit step 2: remove upgrades/<id> copies
	PCCommitClear   // split commit step 3: clear rec.Operation (may hit S11 ENOSPC)
	PCCommitRetry   // S11: serving committed child while retrying record clear
	PCUndoStop
	PCUndoCheckOrig // S6: verify recorded original DB/WAL hashes before put-back
	PCUndoPutBackDropWAL
	PCUndoPutBackDBPartial // partial DB copy during put-back (crashable!)
	PCUndoPutBackDB
	PCUndoPutBackWAL
	PCUndoHeld
	PCUndoRecordDone // split undo step 1: write undo completion BEFORE open/clean (inv b)
	PCUndoOpen       // split undo step 2: send `open` to `from` (may hit S3 open fail)
	PCUndoClean      // split undo step 3: remove upgrades/<id> after undo completion
	PCReleaseLock    // explicit operation.lock release before returning to PCServing
)

// Options toggles individual ADR-0076 L2b safety mechanisms off to prove the
// model checker catches removing each fix.
type Options struct {
	// NoSwapIntent skips recording SwapIntent durably before running swap.
	NoSwapIntent bool
	// ReSwapInsteadOfPutBack re-runs swap instead of put-back when recovering
	// after a swap intent before committed.
	ReSwapInsteadOfPutBack bool
	// SplitCommitWrite updates current/previous/floor in one durable write and
	// sets phase=committed in a second write.
	SplitCommitWrite bool
	// UndoWithoutS1Check ignores uncertain post-rename commit durability on
	// dir fsync failure and undoes from the in-memory `held` record instead of
	// stopping the child, retrying dir fsync, and following disk state.
	UndoWithoutS1Check bool
}

// MaxSeenHistoryModels mirrors record.go's bounded SeenOperations window
// (64 entries in production; bounded to 3 op IDs in the finite model).
// Invariant (e) is scoped to operation IDs within this supported history.
const MaxSeenHistoryModels = 3

// State is one complete comparable global state for BFS exploration.
type State struct {
	// Durable runtime-volume record (protected from hostile data-volume writer by Landlock).
	Current    Rel
	Previous   Rel
	Floor      Rel
	OpActive   bool
	OpKind     OpKind
	OpID       uint8 // 1..3
	OpFrom     Rel
	OpTo       Rel
	Phase      Phase
	SwapIntent bool
	// Expected original DB/WAL hashes recorded at swap-intent (S6).
	ExpOrigDB  DBState
	ExpOrigWAL WALState
	UndoneV2   bool
	SeenOps    uint8 // bitmask of op IDs in the supported bounded history

	// S1 split rename vs dir fsync durability state for commit write.
	// When DiskCommitPending is true, os.Rename placed the committed record
	// on disk, but runtime dir fsync has not yet completed; power loss may
	// keep either the pre-rename record or the renamed committed record.
	DiskCommitPending bool
	// Pre-rename snapshot saved while DiskCommitPending is true so a power
	// cut can revert to pre-rename or keep post-rename commit state.
	PreCommitCur   Rel
	PreCommitPrev  Rel
	PreCommitFloor Rel

	// Data volume (writable by running varlatchd / hostile writer only before
	// stopping, while held, or between restarts).
	LiveDB      DBState
	LiveWAL     WALState
	CopyDB      DBState
	OriginalDB  DBState
	OriginalWAL WALState

	// Volatile launcher / child / lock state (reset on crash).
	PC                  PC
	OpLock              bool
	Serving             Rel
	Held                bool
	HeldCheckWillFail   bool
	FinalizationPending bool // S11: committed child serving while record clear retries
	UndoBlockedInMem    bool // S2: ENOSPC prevented writing undo-blocked to disk

	// Ghost / verification counters (for invariants & bounded fault budgets).
	SwapCount             uint8 // swap executions for the active op
	HostileActions        uint8 // cap hostile fault count (<= 1)
	FaultActions          uint8 // cap storage/channel faults S1/S2/S3/S11 (<= 1)
	HostileDestroyedOrig  bool  // hostile writer destroyed/tampered original/
	ExpectedBlockOccurred bool  // S1 uncertain / S2 ENOSPC / S6 orig tamper
}

// Initial returns the initial adopted state: V1 serving on DBV1 with WALV1.
func Initial() State {
	return State{
		Current:  RelV1,
		Previous: RelNone,
		Floor:    RelV1,
		LiveDB:   DBV1,
		LiveWAL:  WALV1,
		PC:       PCServing,
		Serving:  RelV1,
	}
}

// Labeled is one named transition out of a state.
type Labeled struct {
	Label   string
	Hostile bool // true for environment/crash/hostile-writer/storage-fault transitions
	To      State
}

// relAcceptsDB reports whether release r opens (db, wal) cleanly.
func relAcceptsDB(r Rel, db DBState, wal WALState) bool {
	if wal == WALMismatched {
		return false
	}
	switch r {
	case RelV1:
		return db == DBV1 || (db == DBV2Compat && wal == WALNone)
	case RelV2:
		return (db == DBV2 || db == DBV2Compat) && wal == WALNone
	default:
		return false
	}
}

func (s State) opSeen(id uint8) bool {
	if id == 0 || id > MaxSeenHistoryModels {
		return false
	}
	return s.SeenOps&(1<<id) != 0
}

func (s *State) markOpSeen(id uint8) {
	if id > 0 && id <= MaxSeenHistoryModels {
		s.SeenOps |= 1 << id
	}
}

func (s *State) clearOpFields() {
	s.OpActive = false
	s.OpKind = OpNone
	s.OpID = 0
	s.OpFrom = RelNone
	s.OpTo = RelNone
	s.Phase = PhaseNone
	s.SwapIntent = false
	s.ExpOrigDB = DBNone
	s.ExpOrigWAL = WALNone
	s.SwapCount = 0
	s.DiskCommitPending = false
	s.PreCommitCur = RelNone
	s.PreCommitPrev = RelNone
	s.PreCommitFloor = RelNone
	s.FinalizationPending = false
}

func (s *State) clearVolatile() {
	s.PC = PCBoot
	s.OpLock = false
	s.Serving = RelNone
	s.Held = false
	s.HeldCheckWillFail = false
	s.FinalizationPending = false
	s.UndoBlockedInMem = false
}

// Succ returns every reachable successor of s under options o.
func Succ(s State, o Options) []Labeled {
	var out []Labeled
	add := func(label string, hostile bool, n State) {
		out = append(out, Labeled{Label: label, Hostile: hostile, To: n})
	}

	// --- Environment: crash between any two steps ---
	if s.PC != PCBoot {
		if s.DiskCommitPending {
			// S1 power-loss nondeterminism while rename landed but dir fsync
			// has not completed: disk may preserve the renamed committed record
			// OR revert to the pre-rename PhaseHeld record.
			nKept := s
			nKept.DiskCommitPending = false
			nKept.PreCommitCur = RelNone
			nKept.PreCommitPrev = RelNone
			nKept.PreCommitFloor = RelNone
			// Under broken UndoWithoutS1Check, the launcher may have already
			// moved Phase to Undoing/PutBack in memory while DiskCommitPending
			// kept the renamed commit record on disk!
			if o.UndoWithoutS1Check {
				nKept.Current = s.OpTo
				nKept.Previous = s.PreCommitCur
				nKept.Floor = s.OpTo
				nKept.Phase = PhaseCommitted
				nKept.OpActive = true
			}
			nKept.clearVolatile()
			add("crash (commit rename persisted)", true, nKept)

			nLost := s
			nLost.Current = s.PreCommitCur
			nLost.Previous = s.PreCommitPrev
			nLost.Floor = s.PreCommitFloor
			if nLost.Phase == PhaseCommitted {
				nLost.Phase = PhaseHeld
			}
			nLost.DiskCommitPending = false
			nLost.PreCommitCur = RelNone
			nLost.PreCommitPrev = RelNone
			nLost.PreCommitFloor = RelNone
			nLost.clearVolatile()
			add("crash (commit rename lost on power cut)", true, nLost)
		} else {
			n := s
			n.clearVolatile()
			add("crash", true, n)
		}
	}

	// --- Environment: hostile writer of the data volume ---
	// Active ONLY when a child runs (before stopping or while held) or between
	// restarts before operation.lock is acquired (PCBoot && !OpLock).
	// Declined during offline data steps (every other process is killed in
	// stopping, varlatchd.lock is proved free, and shims refuse under OpLock).
	hostileAllowed := s.HostileActions < 1 && (s.Serving != RelNone || (s.PC == PCBoot && !s.OpLock && s.OpActive))
	if hostileAllowed {
		// 1. Tamper CopyDB while running or between restarts.
		if s.CopyDB != DBPartial && s.CopyDB != DBNone {
			n := s
			n.CopyDB = DBPartial
			n.HostileActions++
			add("hostile: tamper copy db", true, n)
		}
		// 2. Tamper or delete original/ while target is held or between restarts (S6).
		if s.OriginalDB != DBNone && (s.Held || s.PC == PCBoot) {
			nDel := s
			nDel.OriginalDB = DBNone
			nDel.OriginalWAL = WALNone
			nDel.HostileActions++
			nDel.HostileDestroyedOrig = true
			add("hostile: delete original/", true, nDel)

			if s.OriginalDB != DBPartial {
				nTamper := s
				nTamper.OriginalDB = DBPartial
				nTamper.HostileActions++
				nTamper.HostileDestroyedOrig = true
				add("hostile: tamper original db (S6)", true, nTamper)
			}
			if s.OriginalWAL != WALMismatched {
				nWal := s
				nWal.OriginalWAL = WALMismatched
				nWal.HostileActions++
				nWal.HostileDestroyedOrig = true
				add("hostile: tamper original wal (S6)", true, nWal)
			}
		}
	}

	// --- Launcher transitions ---
	switch s.PC {
	case PCBoot:
		// Recovery at start reads ONLY record.json under operation.lock before
		// starting any child.
		if !s.OpActive {
			n := s
			if relAcceptsDB(s.Current, s.LiveDB, s.LiveWAL) {
				n.Serving = s.Current
				n.Held = false
				n.PC = PCServing
				add("boot: start current", false, n)
			} else {
				n.Serving = RelNone
				n.PC = PCBlocked
				add("boot: current cannot open db -> blocked", false, n)
			}
			return out
		}
		switch s.Phase {
		case PhaseClaimed, PhaseVerified:
			n := s
			n.OpLock = true
			n.markOpSeen(s.OpID)
			n.clearOpFields()
			n.OpLock = false
			n.PC = PCBoot
			add("recover: clear pre-stopping op", false, n)

		case PhaseCommitted:
			n := s
			n.OpLock = true
			n.PC = PCCommitOpen
			add("recover: finish committed", false, n)

		default:
			if o.ReSwapInsteadOfPutBack && s.SwapIntent {
				n := s
				n.OpLock = true
				n.PC = PCSwappingDropWAL
				add("recover(broken): re-swap instead of put-back", false, n)
				return out
			}
			n := s
			n.OpLock = true
			n.PC = PCUndoStop
			add("recover: begin undo", false, n)
		}

	case PCServing:
		if s.OpActive {
			return out
		}
		// Path 1: Upgrade V1 -> V2 (either strict schema or rollback-safe compat).
		if s.Current == RelV1 {
			if s.UndoneV2 {
				n := s
				n.UndoneV2 = false
				add("operator: clear-undone V2", false, n)
				return out
			}
			var nextID uint8
			if !s.opSeen(1) {
				nextID = 1
			} else if !s.opSeen(2) {
				nextID = 2
			}
			if nextID != 0 {
				for _, kind := range []OpKind{OpUpgradeStrict, OpUpgradeCompat} {
					// Keep state space focused: run compat upgrade on op 1 (for fast rollback)
					// and strict upgrade on op 1 & retry op 2 (for schema-match checks).
					if kind == OpUpgradeCompat && nextID != 1 {
						continue
					}
					n := s
					n.OpLock = true
					n.OpActive = true
					n.OpKind = kind
					n.OpID = nextID
					n.OpFrom = RelV1
					n.OpTo = RelV2
					n.Phase = PhaseClaimed
					n.SwapIntent = false
					n.SwapCount = 0
					n.PC = PCClaimed
					label := "op: claim V1->V2 (strict)"
					if kind == OpUpgradeCompat {
						label = "op: claim V1->V2 (compat)"
					}
					add(label, false, n)
				}
			}
		}
		// Path 2: Fast-path rollback V2 -> V1 (requires Previous == RelV1 and V1 opens LiveDB).
		if s.Current == RelV2 && s.Previous == RelV1 && relAcceptsDB(RelV1, s.LiveDB, s.LiveWAL) && !s.opSeen(3) {
			n := s
			n.OpLock = true
			n.OpActive = true
			n.OpKind = OpRollback
			n.OpID = 3
			n.OpFrom = RelV2
			n.OpTo = RelV1
			n.Phase = PhaseVerified
			n.SwapIntent = false
			n.SwapCount = 0
			n.PC = PCVerified
			add("op: claim+verify fast rollback V2->V1", false, n)
		}

	case PCBlocked:
		// Blocked with no child running; waits for operator intervention / restart.

	case PCExitedNoChild:
		// Controlled exit without a child (S3); container restart re-enters PCBoot.
		n := s
		n.clearVolatile()
		add("restart after controlled no-child exit", false, n)

	case PCClaimed:
		n := s
		n.Phase = PhaseVerified
		n.PC = PCVerified
		add("op: verify", false, n)

	case PCVerified:
		n := s
		n.Phase = PhaseStopping
		n.PC = PCStopping
		add("op: phase stopping", false, n)

	case PCStopping:
		n := s
		n.Serving = RelNone
		n.Held = false
		n.Phase = PhaseStopped
		if s.OpKind == OpRollback {
			// Fast rollback skips snapshot & data steps, goes straight to held start.
			n.PC = PCHeldStart
			add("op: stop child -> stopped (fast rollback)", false, n)
		} else {
			n.PC = PCStopped
			add("op: stop child -> stopped", false, n)
		}

	case PCStopped:
		n := s
		n.Phase = PhaseBackedUp
		n.PC = PCBackedUp
		add("op: snapshot -> backed-up", false, n)

	case PCBackedUp:
		n := s
		n.CopyDB = DBPartial
		n.PC = PCCopying
		add("data: copy-database (making)", false, n)

	case PCCopying:
		n := s
		n.CopyDB = s.LiveDB
		n.PC = PCUpgradingCopy
		add("data: copy-database (done)", false, n)

	case PCUpgradingCopy:
		if s.CopyDB == DBV1 {
			n := s
			if s.OpKind == OpUpgradeCompat {
				n.CopyDB = DBV2Compat
			} else {
				n.CopyDB = DBV2
			}
			n.Phase = PhaseCopied
			n.PC = PCKeepingOrig
			add("data: schema-upgrade + settle -> copied", false, n)
		} else {
			n := s
			n.PC = PCUndoStop
			add("data: schema-upgrade failed -> undo", false, n)
		}

	case PCKeepingOrig:
		n := s
		n.OriginalDB = s.LiveDB
		n.OriginalWAL = s.LiveWAL
		n.Phase = PhaseKept
		n.PC = PCSwapIntent
		add("data: keep-original -> kept", false, n)

	case PCSwapIntent:
		n := s
		if !o.NoSwapIntent {
			n.SwapIntent = true
			n.ExpOrigDB = s.OriginalDB
			n.ExpOrigWAL = s.OriginalWAL
			n.Phase = PhaseSwapIntent
			n.PC = PCSwappingDropWAL
			add("record: write swap-intent (with orig hashes)", false, n)
		} else {
			n.PC = PCSwappingDropWAL
			add("record(broken): skip swap-intent", false, n)
		}

	case PCSwappingDropWAL:
		if s.OriginalDB == DBNone {
			n := s
			n.PC = PCUndoStop
			add("data: swap refused (no original) -> undo", false, n)
			return out
		}
		n := s
		n.SwapCount++
		n.LiveWAL = WALNone
		n.PC = PCSwappingRename
		add("data: swap dropLog", false, n)

	case PCSwappingRename:
		if s.CopyDB == DBNone {
			n := s
			n.PC = PCUndoStop
			add("data: swap failed (copy consumed) -> undo", false, n)
			return out
		}
		n := s
		n.LiveDB = s.CopyDB
		n.CopyDB = DBNone
		n.PC = PCRecordSwapped
		add("data: swap rename (before record)", false, n)

	case PCRecordSwapped:
		n := s
		n.Phase = PhaseSwapped
		n.PC = PCHeldStart
		add("record: write swapped", false, n)

	case PCHeldStart:
		if !s.Held {
			n := s
			n.Phase = PhaseHeld
			n.Serving = s.OpTo
			n.Held = true
			nPass := n
			nPass.HeldCheckWillFail = false
			add("held: start target (will pass)", false, nPass)

			nFail := n
			nFail.HeldCheckWillFail = true
			add("held: start target (will fail)", false, nFail)
			return out
		}

		if s.HeldCheckWillFail || !relAcceptsDB(s.OpTo, s.LiveDB, s.LiveWAL) {
			n := s
			n.HeldCheckWillFail = false
			n.PC = PCUndoStop
			add("held: target check failed -> undo", false, n)
			return out
		}

		if o.SplitCommitWrite {
			n := s
			if s.OpKind == OpRollback {
				n.Previous = RelNone
			} else {
				n.Previous = s.Current
			}
			n.Current = s.OpTo
			if s.OpKind != OpRollback {
				n.Floor = s.OpTo
			}
			n.PC = PCCommitSplit
			add("commit(broken): write current/floor before phase", false, n)
			return out
		}

		// S1 split: Step 1 of atomic commit write is os.Rename (record on disk
		// has Current/Previous/Floor/PhaseCommitted, dir fsync still pending).
		n := s
		n.PreCommitCur = s.Current
		n.PreCommitPrev = s.Previous
		n.PreCommitFloor = s.Floor
		if s.OpKind == OpRollback {
			n.Previous = RelNone
		} else {
			n.Previous = s.Current
		}
		n.Current = s.OpTo
		if s.OpKind != OpRollback {
			n.Floor = s.OpTo
		}
		n.Phase = PhaseCommitted
		n.DiskCommitPending = true
		n.PC = PCCommitRenamed
		add("commit: rename record into place", false, n)

	case PCCommitSplit:
		n := s
		n.Phase = PhaseCommitted
		n.PC = PCCommitOpen
		add("commit(broken): write phase=committed", false, n)

	case PCCommitRenamed:
		// Normal path: runtime dir fsync succeeds -> commit is durable!
		nOK := s
		nOK.DiskCommitPending = false
		nOK.PreCommitCur = RelNone
		nOK.PreCommitPrev = RelNone
		nOK.PreCommitFloor = RelNone
		nOK.PC = PCCommitOpen
		add("commit: fsync runtime dir (durable)", false, nOK)

		// S1 fault path: dir fsync fails after rename!
		if s.FaultActions < 1 {
			if o.UndoWithoutS1Check {
				// Broken variant: revert in-memory view to PhaseHeld and undo
				// while DiskCommitPending STILL holds the renamed commit record!
				nBroken := s
				nBroken.FaultActions++
				nBroken.Current = s.PreCommitCur
				nBroken.Previous = s.PreCommitPrev
				nBroken.Floor = s.PreCommitFloor
				nBroken.Phase = PhaseHeld
				nBroken.PC = PCUndoStop
				add("commit(broken): dir fsync failed -> undo without S1 check", true, nBroken)
			} else {
				// S1 fix: stop held child immediately and enter durability resolution.
				nResolve := s
				nResolve.FaultActions++
				nResolve.Serving = RelNone
				nResolve.Held = false
				nResolve.PC = PCCommitResolve
				add("commit(S1): dir fsync failed -> stop held child, retry", true, nResolve)
			}
		}

	case PCCommitResolve:
		// S1 retry dir fsync succeeds -> disk durably has PhaseCommitted -> finish forward!
		nRetryOK := s
		nRetryOK.DiskCommitPending = false
		nRetryOK.PreCommitCur = RelNone
		nRetryOK.PreCommitPrev = RelNone
		nRetryOK.PreCommitFloor = RelNone
		nRetryOK.PC = PCCommitOpen
		add("commit(S1): fsync retry succeeded -> follow committed", false, nRetryOK)

		// S1 retry dir fsync fails -> durability stays uncertain -> block with NO child, NO undo!
		nUncertain := s
		nUncertain.Serving = RelNone
		nUncertain.Held = false
		nUncertain.OpLock = false
		nUncertain.ExpectedBlockOccurred = true
		nUncertain.PC = PCBlocked
		add("commit(S1): fsync retry failed -> durability uncertain (blocked)", true, nUncertain)

	case PCCommitOpen:
		// Split commit step 1: start (if recovered after crash/S1) and open target.
		if !relAcceptsDB(s.Current, s.LiveDB, s.LiveWAL) {
			n := s
			n.Serving = RelNone
			n.Held = false
			n.OpLock = false
			n.PC = PCBlocked
			add("commit-open: committed release cannot open db -> blocked", false, n)
			return out
		}
		n := s
		n.Serving = s.Current
		n.Held = false
		n.PC = PCCommitClean
		add("commit-open: open committed release", false, n)

		// S3-style open failure on committed release: stop child, controlled exit
		// (record stays PhaseCommitted so next boot finishes forward).
		if s.FaultActions < 1 {
			nFail := s
			nFail.FaultActions++
			nFail.Serving = RelNone
			nFail.Held = false
			nFail.OpLock = false
			nFail.PC = PCExitedNoChild
			add("commit-open: open failed -> controlled exit", true, nFail)
		}

	case PCCommitClean:
		// Split commit step 2: remove upgrades/<id> copies (safe: PhaseCommitted is durable).
		n := s
		n.CopyDB = DBNone
		n.OriginalDB = DBNone
		n.OriginalWAL = WALNone
		n.PC = PCCommitClear
		add("commit-clean: remove work copies", false, n)

	case PCCommitClear:
		// Split commit step 3: clear rec.Operation durably.
		nOK := s
		nOK.markOpSeen(s.OpID)
		nOK.clearOpFields()
		nOK.PC = PCReleaseLock
		add("commit-clear: clear operation in record", false, nOK)

		// S11 fault: ENOSPC on post-open record clear -> child keeps serving,
		// status reports finalization-pending, retry loop clears when space returns.
		if s.FaultActions < 1 {
			nPend := s
			nPend.FaultActions++
			nPend.FinalizationPending = true
			nPend.PC = PCCommitRetry
			add("commit-clear(S11): ENOSPC -> finalization pending", true, nPend)
		}

	case PCCommitRetry:
		// S11 retry succeeds once space returns -> clear op -> release lock.
		n := s
		n.markOpSeen(s.OpID)
		n.clearOpFields()
		n.PC = PCReleaseLock
		add("commit-retry(S11): clear operation succeeded", false, n)

	case PCUndoStop:
		// S2: ALWAYS stop & reap any failed target FIRST, even if writing
		// PhaseUndoing subsequently fails with ENOSPC.
		nStopped := s
		nStopped.Serving = RelNone
		nStopped.Held = false

		// S2 fault: ENOSPC writing undoing & undo-blocked -> target is ALREADY
		// stopped, data-changing put-back does NOT run, blocked in memory.
		if s.FaultActions < 1 && s.Serving != RelNone {
			nENOSPC := nStopped
			nENOSPC.FaultActions++
			nENOSPC.OpLock = false
			nENOSPC.UndoBlockedInMem = true
			nENOSPC.ExpectedBlockOccurred = true
			nENOSPC.PC = PCBlocked
			add("undo(S2): target stopped, ENOSPC on undoing -> blocked in memory", true, nENOSPC)
		}

		n := nStopped
		n.Phase = PhaseUndoing
		needPutBack := s.SwapIntent
		if o.NoSwapIntent {
			needPutBack = s.Phase == PhaseSwapped || s.Phase == PhaseHeld || s.Phase == PhasePuttingBack || s.Phase == PhasePutBack
		}
		if needPutBack {
			n.PC = PCUndoCheckOrig
			add("undo: stop target + write undoing -> verify original", false, n)
		} else {
			n.Phase = PhaseUndoHeld
			n.PC = PCUndoHeld
			add("undo: stop target + write undoing (no swap intent) -> undo-held", false, n)
		}

	case PCUndoCheckOrig:
		// S6: verify recorded original DB & WAL hashes (and expected WAL presence)
		// BEFORE invoking put-back. On mismatch, block without touching LiveDB/LiveWAL!
		if s.OriginalDB == DBNone || s.OriginalDB != s.ExpOrigDB || s.OriginalWAL != s.ExpOrigWAL {
			n := s
			n.Phase = PhaseUndoBlocked
			n.OpLock = false
			n.ExpectedBlockOccurred = true
			n.PC = PCBlocked
			add("undo(S6): original hash mismatch -> blocked (live untouched)", false, n)
			return out
		}
		n := s
		n.Phase = PhasePuttingBack
		n.PC = PCUndoPutBackDropWAL
		add("undo(S6): original hashes verified -> putting-back", false, n)

	case PCUndoPutBackDropWAL:
		if s.OriginalDB == DBNone {
			n := s
			n.Phase = PhaseUndoBlocked
			n.OpLock = false
			n.ExpectedBlockOccurred = true
			n.PC = PCBlocked
			add("undo: put-back missing original/ -> blocked", false, n)
			return out
		}
		n := s
		n.LiveWAL = WALNone
		n.PC = PCUndoPutBackDBPartial
		add("undo: put-back dropLog", false, n)

	case PCUndoPutBackDBPartial:
		// Partial DB write during put-back (crashable mid-copy!).
		n := s
		n.LiveDB = DBPartial
		n.PC = PCUndoPutBackDB
		add("undo: put-back partial DB", false, n)

	case PCUndoPutBackDB:
		if s.OriginalDB == DBNone {
			n := s
			n.Phase = PhaseUndoBlocked
			n.OpLock = false
			n.ExpectedBlockOccurred = true
			n.PC = PCBlocked
			add("undo: put-back missing original/ -> blocked", false, n)
			return out
		}
		n := s
		n.LiveDB = s.OriginalDB
		n.PC = PCUndoPutBackWAL
		add("undo: put-back restore DB", false, n)

	case PCUndoPutBackWAL:
		n := s
		n.LiveWAL = s.OriginalWAL
		n.Phase = PhasePutBack
		n.PC = PCUndoHeld
		add("undo: put-back restore WAL -> put-back", false, n)

	case PCUndoHeld:
		if o.NoSwapIntent || o.SplitCommitWrite {
			n := s
			n.Serving = s.Current
			n.Held = true
			n.PC = PCUndoRecordDone
			add("undo: start current held (broken option)", false, n)
			return out
		}
		if !relAcceptsDB(s.Current, s.LiveDB, s.LiveWAL) {
			n := s
			n.Serving = RelNone
			n.Held = false
			n.Phase = PhaseUndoBlocked
			n.OpLock = false
			n.ExpectedBlockOccurred = true
			n.PC = PCBlocked
			add("undo: from failed check -> blocked", false, n)
			return out
		}
		n := s
		n.Serving = s.Current
		n.Held = true
		n.PC = PCUndoRecordDone
		add("undo: start from held + ready", false, n)

	case PCUndoRecordDone:
		// Split undo step 1: durably record undo completion BEFORE opening or
		// removing original/ (invariant b).
		n := s
		if s.OpTo == RelV2 {
			n.UndoneV2 = true
		}
		n.markOpSeen(s.OpID)
		n.clearOpFields()
		n.PC = PCUndoOpen
		add("undo: record undo completion", false, n)

	case PCUndoOpen:
		// Split undo step 2: send `open` to `from`.
		nOK := s
		nOK.Held = false
		nOK.PC = PCUndoClean
		add("undo: open from", false, nOK)

		// S3 fault: channel closed before open -> stop `from`, KEEP completed
		// undo record (!OpActive), release lock, controlled exit (never nil-child serving).
		if s.FaultActions < 1 {
			nFail := s
			nFail.FaultActions++
			nFail.Serving = RelNone
			nFail.Held = false
			nFail.OpLock = false
			nFail.PC = PCExitedNoChild
			add("undo(S3): open failed -> stop from, keep undo record, controlled exit", true, nFail)
		}

	case PCUndoClean:
		// Split undo step 3: record says undo is complete (!OpActive); safe to remove work dirs.
		n := s
		n.CopyDB = DBNone
		n.OriginalDB = DBNone
		n.OriginalWAL = WALNone
		n.PC = PCReleaseLock
		add("undo: clean work dirs", false, n)

	case PCReleaseLock:
		// Explicit operation.lock release right after record.Operation == nil.
		n := s
		n.OpLock = false
		n.PC = PCServing
		add("lock: release operation.lock -> serving", false, n)
	}

	return out
}
