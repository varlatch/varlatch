// SPDX-License-Identifier: AGPL-3.0-or-later

// Package model is an explicit-state model checker for the ADR-0076 L2b
// launcher operation machine: record.json phases, exclusive operation.lock,
// durable swap intent, S6 original hash verification, independent-inode
// copy-mode put-back (N2) vs hard-link aliasing with SQLite checkpoints,
// idempotent put-back with partial data-op effects, split rename vs directory
// fsync (S1), process-only soft restarts with startup record+dir fsync (N1),
// ENOSPC undo blocking (S2), no-child open failure exit on both live and
// startup recovery (S3/N5), post-open finalization pending & retry surviving
// refused dev requests and requiring dir fsync (S11/N3/N4), fast-path rollback,
// recovery at start, and a hostile data-volume writer.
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
	OpUpgradeStrict        // V1 -> V2 producing DBV2 (V1 rejects DBV2; V2 rejects DBV1; irreversible)
	OpUpgradeCompat        // V1 -> V2 producing DBV2Compat (V1 and V2 both open it; bounded, floor stays V1)
	OpUpgradeFloor         // L5: V1 -> V2 producing DBV2Compat with securityFloor=V2 (irreversible, raises floor to V2)
	OpRollback             // V2 -> V1 fast-path without DB restore (requires DBV2Compat and floor <= V1)
	OpRestore              // #591: V2 -> V1 offline snapshot restore (requires stopped container, lock, floor <= V1)
)

func (k OpKind) isIrreversible() bool {
	return k == OpUpgradeStrict || k == OpUpgradeFloor
}

// DBState models the schema/integrity of a SQLite database file on disk.
type DBState uint8

const (
	DBNone           DBState = iota
	DBV1                     // schema 1 (V1 only; V2 rejects)
	DBV1Checkpointed         // schema 1 after SQLite WAL checkpoint (valid V1, different SHA-256 than DBV1!)
	DBV2                     // schema 2 strict (V2 only; V1 rejects)
	DBV2Compat               // schema 2 rollback-safe (both V1 and V2 accept; V2 still rejects DBV1)
	DBPartial                // half-written or tampered file
)

// WALState models the write-ahead log beside the live database or in original/.
type WALState uint8

const (
	WALNone       WALState = iota
	WALV1                  // V1's WAL belonging to DBV1
	WALMismatched          // stale, tampered, or unexpectedly planted WAL
)

// UnsyncedKind tracks a record.json rename that is visible on disk (including
// across a process-only soft restart) but whose runtime dir fsync has not yet
// succeeded, so a host power loss at any later step may revert it.
type UnsyncedKind uint8

const (
	UnsyncedNone          UnsyncedKind = iota
	UnsyncedCommit                     // commit rename visible, dir fsync not yet confirmed (S1/N1)
	UnsyncedClear                      // finalization clear rename visible, dir fsync not yet confirmed (N3)
	UnsyncedRestoreIntent              // #591: PhaseRestoring rename visible, dir fsync not yet confirmed
	UnsyncedRestorePhase               // #591: PhaseRestored rename visible, dir fsync not yet confirmed
)

// Phase is the durable operation phase recorded in record.json (runtime volume).
type Phase uint8

const (
	PhaseNone Phase = iota
	PhaseClaimed
	PhaseVerified
	PhaseAwaitingApproval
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
	PhaseRestoring
	PhaseRestored
)

// PC is the volatile program counter of the launcher process (lost on crash).
type PC uint8

const (
	PCBoot PC = iota
	PCServing
	PCBlocked       // blocked with NO child running (undo-blocked or S1/N1 durability uncertain)
	PCExitedNoChild // controlled exit without a child (S3/N5); next boot restarts cleanly
	PCClaimed
	PCTrustWritten   // L5: TUF trust/state.json written atomically during verify (crashable!)
	PCPublished      // L3a: release published to releases/<ver>/ before PhaseVerified (crashable!)
	PCAcceptRecorded // L4: VARLATCH_RELEASES_ACCEPT durably recorded as used in record.Accepted (crashable!)
	PCVerified
	PCAwaitingApproval // L4: pre-flight backup succeeded; waiting boundedly for second approval before stopping (crashable!)
	PCStopping
	PCStopped
	PCSnapshotCopied // L3a: offline archive copied to snapshots/<op>/ before byte-equal check + PhaseBackedUp (crashable!)
	PCBackedUp
	PCCopying
	PCUpgradingCopy
	PCKeepingOrig
	PCStep8Recheck   // L4: step-8 ACCEPT + archive re-check before PhaseSwapIntent (crashable!)
	PCStep8Rechecked // L4: step-8 archive bound into record.Accepted before PhaseSwapIntent (crashable!)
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
	PCCommitClear   // split commit step 3: clear rec.Operation (may hit S11 ENOSPC or N3 unsynced clear)
	PCCommitRetry   // S11/N3/N4: serving committed child while retrying record clear/dir fsync
	PCUndoStop
	PCUndoCheckOrig // S6: verify recorded original DB/WAL hashes before put-back
	PCUndoPutBackDropWAL
	PCUndoPutBackDBPartial // partial DB copy during put-back (crashable!)
	PCUndoPutBackDB
	PCUndoPutBackWAL
	PCUndoHeld
	PCUndoRecordDone // split undo step 1: write undo completion BEFORE open/clean (inv b)
	PCUndoOpen       // split undo step 2: send `open` to `from` (may hit S3/N5 open fail)
	PCUndoClean      // split undo step 3: remove upgrades/<id> after undo completion
	PCReleaseLock    // explicit operation.lock release before returning to PCServing

	// #591 one-off `launcher restore <opID>` states (run with container stopped).
	PCBootStarting         // post-confirm startup window: read BootTarget under StartSharedLock before child holds varlatchd.lock
	PCContainerStopped     // container cleanly stopped by operator; neither serving nor locked
	PCRestoreWriteIntent   // acquired OpLock, verified floor/release/snapshot; writing PhaseRestoring
	PCRestoreIntentRenamed // PhaseRestoring rename visible on disk, dir fsync pending (crashable!)
	PCRestoreApplyPartial  // running `from` binary `admin backup restore`: half-restored DB + restore gate (crashable!)
	PCRestoreApplyDone     // `admin backup restore` finished (DBV1 + hold, gate removed), before PhaseRestored (crashable!)
	PCRestorePhaseRenamed  // PhaseRestored rename visible on disk, dir fsync pending (crashable!)
	PCRestoreCommit        // writing single atomic commit (Current=V1, UndoneV2=true, PhaseCommitted)
	PCRestoreCommitRenamed // restore commit rename visible on disk, dir fsync pending (crashable!)
	PCRestoreClear         // clearing rec.Operation + recording history, then releasing OpLock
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
	// NoStartupSync (N1 removed fix) skips fsyncing record.json and the runtime
	// directory at startup before acting on a visible-but-unsynced record.
	NoStartupSync bool
	// KeepPutBackHardLinks (N2 removed fix) hard-links original/ into the live
	// pair during put-back instead of copying into independent inodes, allowing
	// a SQLite checkpoint on the live DB to mutate original/ and break S6 hashes.
	KeepPutBackHardLinks bool
	// FinalizationDoneWithoutFsync (N3 removed fix) lets RetryFinalization see
	// a visible-but-unsynced Operation == nil and report done without confirming
	// a runtime directory fsync.
	FinalizationDoneWithoutFsync bool
	// SwallowSyncErrors (G1 removed fix) treats EINVAL/ENOTSUP from file or
	// directory fsync as success while the rename remains unsynced on disk.
	SwallowSyncErrors bool
	// TrustRenameError (G3 removed fix) assumes any os.Rename error left the
	// old record untouched on disk and undoes from in-memory state even when
	// the rename actually took effect.
	TrustRenameError bool
	// VerifyStagingDirectly (L3a removed fix) verifies/publishes directly from
	// the data volume's upgrade-staging/ instead of the runtime-volume copy in
	// claims/, letting a hostile writer swap files after claim.
	VerifyStagingDirectly bool
	// SkipByteEqualReadBack (L3a removed fix) records PhaseBackedUp without
	// comparing the downloaded remote archive's SHA-256 against the protected
	// local snapshot copy in snapshots/.
	SkipByteEqualReadBack bool
	// AllowCancelAfterStop (L3a removed fix) honours a cancel marker after
	// PhaseStopping by clearing the operation instead of running undo.
	AllowCancelAfterStop bool
	// ReuseAcceptAcrossRestart (L4 removed fix) clears the consumed
	// VARLATCH_RELEASES_ACCEPT record on undo/interrupt/timeout so a second
	// irreversible request or restart can reuse ACCEPT.
	ReuseAcceptAcrossRestart bool
	// SkipSecondApproval (L4 removed fix) skips PhaseAwaitingApproval for
	// irreversible upgrades and enters PhaseStopping without the second approval.
	SkipSecondApproval bool
	// SkipStep8Recheck (L4 removed fix) skips re-verifying ACCEPT and the
	// kept snapshot archive at step 8 before PhaseSwapIntent.
	SkipStep8Recheck bool
	// ClearAcceptAfterStopping (L4 removed fix) lets `launcher clear-accept`
	// clear a consumed VARLATCH_RELEASES_ACCEPT row even after the operation
	// reached PhaseStopping (instead of only after a pre-stop abort).
	ClearAcceptAfterStopping bool
	// FallbackToBuiltinTrust (L5 removed fix) falls back to the built-in trust
	// root when runtime/trust/ has already accepted a TUF state but fails or expires.
	FallbackToBuiltinTrust bool
	// RollbackBelowFloor (L5 removed fix) allows fast-path rollback to a
	// release below record.Floor.
	RollbackBelowFloor bool
	// RestoreWithoutOpEntry (#591 removed fix) runs `admin backup restore`
	// without first writing a durable `restore` operation entry to record.json.
	RestoreWithoutOpEntry bool
	// RestoreRewriteRecordBeforeData (#591 removed fix) rewrites record.Current
	// to `from` before `admin backup restore` completes.
	RestoreRewriteRecordBeforeData bool
	// RestoreIgnoreFloor (#591 removed fix) allows `launcher restore` to target
	// a release below record.Floor.
	RestoreIgnoreFloor bool
	// RestoreSkipLock (#591 removed fix) allows `launcher restore` to run
	// without taking operation.lock or checking for a running server, racing
	// an active server or upgrade.
	RestoreSkipLock bool
	// RestoreDropUndone (#591 removed fix) commits restore without adding the
	// restored-from release (V2) to record.Undone.
	RestoreDropUndone bool
	// RestorePinnedCheckCurrentBeforeRestore (#591 S1 removed fix) checks a
	// pinned container's seed (op.To) against rec.Current (still the new
	// release) before running restore recovery at PhaseRestored.
	RestorePinnedCheckCurrentBeforeRestore bool
	// StartDropLockBeforeChildDataLock (#591 S2 removed fix) releases
	// operation.lock after startup durability confirmation before the child
	// acquires varlatchd.lock, letting a concurrent `launcher restore` race
	// and rewrite record.current + the database underneath the starting child.
	StartDropLockBeforeChildDataLock bool
	// WaiverUnbound (0.62.0 removed fix) leaves withoutOffsiteBackup out of
	// the passkey approval's binding, so an approval given for an upgrade
	// WITH an off-site copy can be replayed on a request that waives it.
	WaiverUnbound bool
	// SkipLocalSnapshotUnderWaiver (0.62.0 removed fix) skips the offline
	// local snapshot and its restore --check when the request waives the
	// off-site copy.
	SkipLocalSnapshotUnderWaiver bool
	// AcceptWaiverWhenOffsiteUsable (0.62.0 removed fix) lets the launcher
	// honour a waiver although the off-site destination is usable, skipping
	// an off-site copy it could have made.
	AcceptWaiverWhenOffsiteUsable bool
	// SkipOffsiteWithoutWaiver (0.62.0 removed fix) lets the launcher skip
	// the off-site copy when the destination is unusable even though the
	// request carries no waiver.
	SkipOffsiteWithoutWaiver bool
}

// AcceptOutcome records whether the irreversible operation that consumed
// VARLATCH_RELEASES_ACCEPT ended before PhaseStopping (clearable via
// `launcher clear-accept`) or reached PhaseStopping (never clearable).
type AcceptOutcome uint8

const (
	AcceptOutcomeNone AcceptOutcome = iota
	AcceptOutcomeAbortedPreStop
	AcceptOutcomeReachedStopping
)

// MaxSeenHistoryModels mirrors record.go's bounded SeenOperations window
// (64 entries in production; bounded to 4 op IDs in the finite model).
// Invariant (e) is scoped to operation IDs within this supported history.
const MaxSeenHistoryModels = 4

// State is one complete comparable global state for BFS exploration.
type State struct {
	// Durable (or visible-pending-sync) runtime-volume record.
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

	// S1/N1/N3 split rename vs dir fsync durability state.
	Unsynced          UnsyncedKind
	PreCommitCur      Rel
	PreCommitPrev     Rel
	PreCommitFloor    Rel
	PreCommitUndoneV2 bool
	// Saved op metadata while UnsyncedClear is pending so power loss can revert to PhaseCommitted.
	PreClearOpKind OpKind
	PreClearOpID   uint8
	PreClearOpFrom Rel
	PreClearOpTo   Rel

	// Data volume (writable by running varlatchd / hostile writer only before
	// stopping, while held, or between restarts).
	LiveDB      DBState
	LiveWAL     WALState
	CopyDB      DBState
	OriginalDB  DBState
	OriginalWAL WALState
	// N2: true while live DB/WAL share hard-link inodes with original/.
	LiveOrigLinked bool
	// #591 restore gate (`maintenance.json` kind restore) and hold (`restore-hold.json`).
	RestoreGate bool
	RestoreHold bool

	// Volatile launcher / child / lock state (reset on crash or soft restart).
	PC                     PC
	OpLock                 bool
	StartSharedLock        bool // S2: shared operation.lock held from final record read until child holds varlatchd.lock
	BootTarget             Rel  // S2: release read at startup before child acquires varlatchd.lock
	RecordConfirmedDurable bool // N1: true once this process confirmed fsync(record)+fsync(dir)
	Serving                Rel
	Held                   bool
	HeldCheckWillFail      bool
	FinalizationPending    bool // S11/N3/N4: committed child serving while clear/sync retries
	RefusedWhilePending    bool // N4: tracks exercising a refused dev request while pending
	UndoBlockedInMem       bool // S2: ENOSPC prevented writing undo-blocked to disk

	// L3a claim, publish, and trusted offline snapshot state.
	StagedTampered         bool // hostile writer swapped data-volume staging files after claim
	PublishedTampered      bool // only reachable under Options.VerifyStagingDirectly
	SnapshotCopied         bool // archive copied to runtime snapshots/<op>/
	SnapshotVerified       bool // the kept local copy passed restore --check
	RemoteSnapshotTampered bool // remote copy bytes differed from protected local copy
	RemoteVerified         bool // the off-site copy's byte-equal read-back passed

	// 0.62.0 upgrade without an off-site copy (durable in the op entry).
	OffsiteUsable  bool // the off-site destination is usable for this op (environment)
	OpWaiver       bool // the request carries withoutOffsiteBackup
	WaiverApproved bool // ghost: the consumed passkey approval was bound to the waiver

	// L4 irreversible ACCEPT use-once, second approval, and step-8 re-check state.
	AcceptEnvV2                 bool          // VARLATCH_RELEASES_ACCEPT=V2 set in launcher env (persists across restarts)
	AcceptUsedOpID              uint8         // op ID recorded in record.Accepted (durable, persists across restarts/undos)
	AcceptOutcome               AcceptOutcome // durable outcome on record.Accepted (none, aborted-pre-stop, reached-stopping)
	AcceptConsumeCount          uint8         // ghost: how many distinct ops consumed ACCEPT (invariant <= 1)
	AcceptReused                bool          // ghost: true if ACCEPT was reused by a second op
	AcceptClearedAfterStop      bool          // ghost: true if clear-accept cleared an entry that reached stopping
	SecondApproved              bool          // second dashboard approval received before stopping
	ArchiveCorruptedAfterBackup bool          // kept snapshot archive changed between backed-up and step-8 recheck
	Step8RecheckPassed          bool          // step-8 ACCEPT + archive re-check passed before swap-intent

	// L5 durable TUF trust state & floor invariants.
	TrustRootVer           uint8 // 0 = empty (built-in root), 1 = TUF trust state accepted
	TrustFellBackToBuiltin bool  // ghost: true if built-in root was used after TrustRootVer > 0

	// Ghost / verification counters (for invariants & bounded fault budgets).
	SwapCount             uint8 // swap executions for the active op
	HostileActions        uint8 // cap hostile fault count (<= 1)
	FaultActions          uint8 // cap storage/channel/checkpoint faults (<= 1)
	HostileDestroyedOrig  bool  // hostile writer destroyed/tampered original/
	ExpectedBlockOccurred bool  // S1/N1 uncertain / S2 ENOSPC / S6 hostile tamper / #591 interrupted restore
	RestoredFromV2        bool  // #591 ghost: true once restore committed V2->V1 until operator runs clear-undone
}

// Initial returns the initial adopted state: V1 serving on DBV1 with WALV1,
// with VARLATCH_RELEASES_ACCEPT=V2 set in the launcher's environment (unused).
func Initial() State {
	return State{
		Current:                RelV1,
		Previous:               RelNone,
		Floor:                  RelV1,
		LiveDB:                 DBV1,
		LiveWAL:                WALV1,
		PC:                     PCServing,
		RecordConfirmedDurable: true,
		Serving:                RelV1,
		AcceptEnvV2:            true,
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
		return db == DBV1 || (db == DBV1Checkpointed && wal == WALNone) || (db == DBV2Compat && wal == WALNone)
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

func (s *State) clearUnsynced() {
	s.Unsynced = UnsyncedNone
	s.PreCommitCur = RelNone
	s.PreCommitPrev = RelNone
	s.PreCommitFloor = RelNone
	s.PreCommitUndoneV2 = false
	s.PreClearOpKind = OpNone
	s.PreClearOpID = 0
	s.PreClearOpFrom = RelNone
	s.PreClearOpTo = RelNone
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
	s.StagedTampered = false
	s.PublishedTampered = false
	s.SnapshotCopied = false
	s.SnapshotVerified = false
	s.RemoteSnapshotTampered = false
	s.RemoteVerified = false
	s.OffsiteUsable = false
	s.OpWaiver = false
	s.WaiverApproved = false
	s.SecondApproved = false
	s.ArchiveCorruptedAfterBackup = false
	s.Step8RecheckPassed = false
	s.FinalizationPending = false
	s.RefusedWhilePending = false
}

func (s *State) clearVolatile() {
	s.PC = PCBoot
	s.OpLock = false
	s.StartSharedLock = false
	s.BootTarget = RelNone
	s.RecordConfirmedDurable = false
	s.Serving = RelNone
	s.Held = false
	s.HeldCheckWillFail = false
	s.FinalizationPending = false
	s.RefusedWhilePending = false
	s.UndoBlockedInMem = false
}

// applyPowerLoss models a host power cut while s.Unsynced != UnsyncedNone:
// returns the two nondeterministic post-power-loss disk states (rename kept vs
// rename lost/reverted).
func applyPowerLoss(s State, o Options) (kept State, lost State) {
	kept = s
	if s.Unsynced == UnsyncedCommit && (o.UndoWithoutS1Check || o.TrustRenameError) {
		kept.Current = s.OpTo
		kept.Previous = s.PreCommitCur
		if s.OpKind == OpUpgradeFloor {
			kept.Floor = s.OpTo
		} else {
			kept.Floor = s.PreCommitFloor
		}
		kept.Phase = PhaseCommitted
		kept.OpActive = true
	}
	kept.clearUnsynced()
	kept.clearVolatile()

	lost = s
	switch s.Unsynced {
	case UnsyncedCommit:
		lost.Current = s.PreCommitCur
		lost.Previous = s.PreCommitPrev
		lost.Floor = s.PreCommitFloor
		lost.UndoneV2 = s.PreCommitUndoneV2
		if s.OpKind == OpRestore {
			lost.RestoredFromV2 = false
		}
		lost.OpActive = true
		if lost.Phase == PhaseCommitted || lost.Phase == PhaseNone {
			if s.OpKind == OpRestore {
				lost.Phase = PhaseRestored
			} else {
				lost.Phase = PhaseHeld
			}
		}
	case UnsyncedClear:
		lost.OpActive = true
		lost.OpKind = s.PreClearOpKind
		lost.OpID = s.PreClearOpID
		lost.OpFrom = s.PreClearOpFrom
		lost.OpTo = s.PreClearOpTo
		lost.Phase = PhaseCommitted
		if s.PreClearOpKind != OpRollback && s.PreClearOpKind != OpRestore {
			lost.SnapshotCopied = true
			lost.SnapshotVerified = true
			lost.RemoteVerified = true
		}
		if s.PreClearOpKind.isIrreversible() {
			lost.SecondApproved = true
			lost.Step8RecheckPassed = true
		}
		if s.PreClearOpID > 0 && s.PreClearOpID <= MaxSeenHistoryModels {
			lost.SeenOps &^= 1 << s.PreClearOpID
		}
	case UnsyncedRestoreIntent:
		// PhaseRestoring rename reverted before data dir was touched.
		lost.clearOpFields()
	case UnsyncedRestorePhase:
		// PhaseRestored rename reverted to durable PhaseRestoring.
		lost.Phase = PhaseRestoring
	}
	lost.clearUnsynced()
	lost.clearVolatile()
	return kept, lost
}

// Succ returns every reachable successor of s under options o.
func Succ(s State, o Options) []Labeled {
	var out []Labeled
	add := func(label string, hostile bool, n State) {
		out = append(out, Labeled{Label: label, Hostile: hostile, To: n})
	}

	// --- Environment: crash / power-loss / process-only soft restart ---
	if s.PC != PCBoot {
		if s.Unsynced != UnsyncedNone {
			// 1. Process-only soft restart (no host reboot): the latest rename
			// remains visible on disk, STILL unsynced (N1/N3)!
			nSoft := s
			nSoft.clearVolatile()
			add("soft-restart (unsynced rename still visible)", true, nSoft)

			// 2. Host power loss at ANY later step while Unsynced != UnsyncedNone:
			// nondeterministically preserves or reverts the unsynced rename.
			nKept, nLost := applyPowerLoss(s, o)
			add("power-loss (unsynced rename persisted)", true, nKept)
			add("power-loss (unsynced rename reverted)", true, nLost)
		} else {
			n := s
			n.clearVolatile()
			add("crash", true, n)
		}
	}

	// --- Environment: SQLite checkpoint by any running/stopping release on live pair (N2) ---
	// Whenever a V1 child is running (serving or held) on a WAL-bearing V1 DB,
	// SQLite may checkpoint the WAL into the live DB (e.g. on open or graceful
	// shutdown). If LiveOrigLinked is true (hard-link aliasing), the checkpoint
	// writes THROUGH the link and mutates OriginalDB/OriginalWAL!
	if s.Serving == RelV1 && s.LiveDB == DBV1 && s.LiveWAL == WALV1 && s.FaultActions < 1 {
		n := s
		n.LiveDB = DBV1Checkpointed
		n.LiveWAL = WALNone
		if s.LiveOrigLinked {
			n.OriginalDB = DBV1Checkpointed
			n.OriginalWAL = WALNone
		}
		n.FaultActions++
		add("sqlite: checkpoint live V1 DB/WAL (N2)", true, n)
	}

	// --- Environment: hostile writer of the data volume ---
	// Active ONLY when a child runs (before stopping or while held) or between
	// restarts before operation.lock is acquired (PCBoot && !OpLock).
	// Declined during offline data steps (every other process is killed in
	// stopping, varlatchd.lock is proved free, and shims refuse under OpLock).
	hostileAllowed := s.HostileActions < 1 && (s.Serving != RelNone || (s.PC == PCBoot && !s.OpLock && s.OpActive))
	if hostileAllowed {
		if s.OpActive && s.OpKind != OpRollback && s.OpKind != OpRestore && (s.PC == PCClaimed || s.PC == PCPublished || s.PC == PCVerified) && !s.StagedTampered {
			nSwap := s
			nSwap.StagedTampered = true
			nSwap.HostileActions++
			add("hostile: swap data-volume staging files after claim (L3a)", true, nSwap)
		}
		if s.CopyDB != DBPartial && s.CopyDB != DBNone {
			n := s
			n.CopyDB = DBPartial
			n.HostileActions++
			add("hostile: tamper copy db", true, n)
		}
		if s.OriginalDB != DBNone && (s.Held || s.PC == PCBoot) {
			nDel := s
			nDel.OriginalDB = DBNone
			nDel.OriginalWAL = WALNone
			nDel.LiveOrigLinked = false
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
		// N1: At startup, BEFORE acting on ANY managed record (including one
		// with Operation cleared), fsync record.json and the runtime directory!
		if !s.RecordConfirmedDurable && !o.NoStartupSync {
			// Success: record.json + runtime dir fsynced -> any visible rename is now durable!
			nSync := s
			nSync.RecordConfirmedDurable = true
			nSync.clearUnsynced()
			add("boot(N1): fsync record.json + runtime dir (confirmed durable)", false, nSync)

			// Fault: startup fsync fails while an unsynced rename is visible ->
			// refuse with no child and no data changes, and retry (stays blocked
			// until retry succeeds or power loss occurs).
			if s.Unsynced != UnsyncedNone {
				if o.SwallowSyncErrors && s.FaultActions < 1 {
					nSwallow := s
					nSwallow.FaultActions++
					nSwallow.RecordConfirmedDurable = true
					add("boot(broken G1): startup fsync EINVAL/ENOTSUP swallowed", true, nSwallow)
				}
				nFail := s
				nFail.Serving = RelNone
				nFail.Held = false
				nFail.OpLock = false
				nFail.ExpectedBlockOccurred = true
				nFail.PC = PCBlocked
				add("boot(N1): startup fsync failed -> refuse (no child, no data change)", true, nFail)
			}
			return out
		}

		// Recovery at start reads ONLY record.json under operation.lock before
		// starting any child.
		if !s.OpActive {
			n := s
			n.BootTarget = s.Current
			if !o.StartDropLockBeforeChildDataLock {
				n.StartSharedLock = true
				n.PC = PCBootStarting
				add("boot(S2): take shared operation.lock + read current -> starting", false, n)
			} else {
				n.StartSharedLock = false
				n.PC = PCBootStarting
				add("boot(broken S2): drop operation.lock before child data lock -> starting", false, n)
			}
			return out
		}
		switch s.Phase {
		case PhaseClaimed, PhaseVerified, PhaseAwaitingApproval:
			n := s
			n.OpLock = true
			n.markOpSeen(s.OpID)
			if s.OpKind.isIrreversible() {
				if o.ReuseAcceptAcrossRestart {
					n.AcceptUsedOpID = 0
					n.AcceptOutcome = AcceptOutcomeNone
				} else if s.AcceptUsedOpID == s.OpID && s.AcceptOutcome != AcceptOutcomeReachedStopping {
					n.AcceptOutcome = AcceptOutcomeAbortedPreStop
				}
			}
			n.clearOpFields()
			n.OpLock = false
			n.PC = PCBoot
			add("recover: clear pre-stopping op", false, n)

		case PhaseCommitted:
			n := s
			n.OpLock = true
			n.PC = PCCommitOpen
			add("recover: finish committed", false, n)

		case PhaseRestoring:
			// #591: Startup recovery MUST refuse clearly on an interrupted
			// restore (PhaseRestoring) and never serve a half-restored DB under
			// either release. Operator can re-run `launcher restore <opID>` to
			// resume idempotently.
			nBlock := s
			nBlock.Serving = RelNone
			nBlock.Held = false
			nBlock.OpLock = false
			nBlock.ExpectedBlockOccurred = true
			nBlock.PC = PCBlocked
			add("recover(#591): interrupted restore (restoring) -> refused/blocked (no child)", false, nBlock)

		case PhaseRestored:
			// #591: Data restore already completed and was durably recorded as
			// PhaseRestored. Startup recovery finishes forward in BOTH managed
			// and pinned modes: pinned boot checks the image seed against op.To
			// BEFORE any generic rec.Current check.
			if o.RestorePinnedCheckCurrentBeforeRestore {
				// Broken S1 variant: pinned boot with the op.To (V1) seed checks
				// seed against rec.Current (still V2) before restore recovery,
				// refusing a valid recovery permanently.
				nBroken := s
				nBroken.Serving = RelNone
				nBroken.Held = false
				nBroken.OpLock = false
				nBroken.ExpectedBlockOccurred = false
				nBroken.PC = PCBlocked
				add("recover(broken #591 S1): pinned seed(op.To) checked vs rec.Current before restore", false, nBroken)
			}
			if s.OpTo < s.Floor || s.RestoreGate || !relAcceptsDB(s.OpTo, s.LiveDB, s.LiveWAL) {
				nBlock := s
				nBlock.Serving = RelNone
				nBlock.Held = false
				nBlock.OpLock = false
				nBlock.ExpectedBlockOccurred = true
				nBlock.PC = PCBlocked
				add("recover(#591): restored check failed -> blocked (no child)", false, nBlock)
				return out
			}
			n := s
			n.OpLock = true
			n.PreCommitCur = s.Current
			n.PreCommitPrev = s.Previous
			n.PreCommitFloor = s.Floor
			n.PreCommitUndoneV2 = s.UndoneV2
			n.Current = s.OpTo
			n.Previous = RelNone
			if s.OpFrom == RelV2 {
				n.UndoneV2 = true
				n.RestoredFromV2 = true
			}
			n.Phase = PhaseCommitted
			n.Unsynced = UnsyncedCommit
			n.RecordConfirmedDurable = false
			n.PC = PCCommitRenamed
			add("recover(#591): finish restored (managed or pinned op.To seed) -> commit rename", false, n)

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
		if s.AcceptUsedOpID != 0 {
			if s.AcceptOutcome == AcceptOutcomeAbortedPreStop {
				n := s
				n.AcceptUsedOpID = 0
				n.AcceptOutcome = AcceptOutcomeNone
				n.AcceptConsumeCount = 0
				add("operator(L4): clear-accept V2 (after pre-stop abort)", false, n)
			} else if o.ClearAcceptAfterStopping && s.AcceptOutcome == AcceptOutcomeReachedStopping {
				n := s
				n.AcceptUsedOpID = 0
				n.AcceptOutcome = AcceptOutcomeNone
				n.AcceptClearedAfterStop = true
				add("operator(broken L4): clear-accept V2 after stopping", false, n)
			}
		}
		if s.Current == RelV1 {
			if s.UndoneV2 {
				n := s
				n.UndoneV2 = false
				n.RestoredFromV2 = false
				add("operator: clear-undone V2", false, n)
				return out
			}
			// After restore, RestoreHold blocks upgrades until operator runs
			// `admin restore resume`.
			if s.RestoreHold {
				n := s
				n.RestoreHold = false
				add("operator(#591): admin restore resume", false, n)
				return out
			}
			var nextID uint8
			if !s.opSeen(1) {
				nextID = 1
			} else if !s.opSeen(2) {
				nextID = 2
			}
			if nextID != 0 {
				for _, kind := range []OpKind{OpUpgradeStrict, OpUpgradeCompat, OpUpgradeFloor} {
					if (kind == OpUpgradeCompat || kind == OpUpgradeFloor) && nextID != 1 {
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
					} else if kind == OpUpgradeFloor {
						label = "op(L5): claim V1->V2 (securityFloor=V2)"
					}
					// 0.62.0: what the server filed. The server accepts the
					// waiver only when its pre-flight finds no usable
					// off-site destination, and only with a passkey approval
					// whose binding carries the flag (WaiverApproved).
					for _, f := range claimFilings(o) {
						nf := n
						nf.OffsiteUsable, nf.OpWaiver, nf.WaiverApproved = f.usable, f.waiver, f.approved
						add(label+f.label, f.hostile, nf)
					}
				}
			}
		}
		if s.Current == RelV2 && s.Previous == RelV1 && relAcceptsDB(RelV1, s.LiveDB, s.LiveWAL) && !s.opSeen(3) && (s.Floor <= RelV1 || o.RollbackBelowFloor) {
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
			label := "op: claim+verify fast rollback V2->V1"
			if s.Floor > RelV1 {
				label = "op(broken L5): claim+verify fast rollback below floor V2->V1"
			}
			add(label, false, n)
		}
		// #591: Operator stops the container to run one-off `launcher restore <opID>`
		// after an upgrade committed (Current=V2, Previous=V1).
		// (A restore attempted while Serving!=RelNone or OpLock is held is refused
		// cleanly without changing state.)
		if s.Current == RelV2 && s.Previous == RelV1 && !s.opSeen(4) {
			nStop := s
			nStop.Serving = RelNone
			nStop.Held = false
			nStop.PC = PCContainerStopped
			add("operator(#591): stop container for launcher restore", false, nStop)

			if o.RestoreSkipLock && (s.Previous >= s.Floor || o.RestoreIgnoreFloor) {
				// Broken #591 variant: restore runs while V2 is still serving,
				// without taking the lock or stopping the server!
				nRace := s
				nRace.OpActive = true
				nRace.OpKind = OpRestore
				nRace.OpID = 4
				nRace.OpFrom = RelV2
				nRace.OpTo = RelV1
				nRace.Phase = PhaseRestoring
				nRace.PC = PCRestoreApplyPartial
				add("restore(broken #591): race running server without lock", false, nRace)
			}
		}

	case PCBootStarting:
		// S2: The starting launcher holds StartSharedLock (blocking exclusive
		// `launcher restore`) from its final record read until the child
		// acquires varlatchd.lock and becomes ready.
		if !s.StartSharedLock && !s.OpLock && !s.OpActive && s.Current == RelV2 && s.Previous == RelV1 && !s.opSeen(4) && (s.Previous >= s.Floor || o.RestoreIgnoreFloor) {
			// Only reachable under StartDropLockBeforeChildDataLock: concurrent
			// `launcher restore` slips into the unlocked post-confirm window
			// before the child locks varlatchd.lock, restores DBV1, and rewrites
			// record.current = V1 underneath the starting V2 child.
			nRace := s
			nRace.LiveDB = DBV1
			nRace.LiveWAL = WALNone
			nRace.RestoreGate = false
			nRace.RestoreHold = true
			nRace.Current = RelV1
			nRace.Previous = RelNone
			nRace.UndoneV2 = true
			nRace.RestoredFromV2 = true
			nRace.markOpSeen(4)
			add("restore(broken #591 S2): concurrent restore ran in unlocked startup window", true, nRace)
		}
		if s.BootTarget != s.Current {
			// Stale BootTarget spawned onto the restored database!
			nBad := s
			nBad.Serving = s.BootTarget
			nBad.Held = false
			nBad.StartSharedLock = false
			nBad.BootTarget = RelNone
			nBad.PC = PCServing
			add("boot(broken #591 S2): stale child started on restored DB", false, nBad)
			return out
		}
		if relAcceptsDB(s.BootTarget, s.LiveDB, s.LiveWAL) {
			n := s
			n.Serving = s.BootTarget
			n.Held = false
			n.StartSharedLock = false
			n.BootTarget = RelNone
			n.PC = PCServing
			add("boot(S2): child holds data lock -> release shared op lock, serving", false, n)
		} else {
			n := s
			n.Serving = RelNone
			n.StartSharedLock = false
			n.BootTarget = RelNone
			n.PC = PCBlocked
			add("boot: current cannot open db -> blocked", false, n)
		}

	case PCContainerStopped:
		// Operator can start the container normally (PCBoot) OR run one-off
		// `launcher restore <opID>` while the container is stopped and OpLock is free.
		nStart := s
		nStart.PC = PCBoot
		add("operator: start container", false, nStart)

		if !s.OpLock && !s.OpActive && s.Current == RelV2 && s.Previous == RelV1 && !s.opSeen(4) {
			if s.Previous < s.Floor && !o.RestoreIgnoreFloor {
				// Floor check refuses restore cleanly; state unchanged.
				return out
			}
			if o.RestoreWithoutOpEntry {
				// Broken #591 variant: skip durable PhaseRestoring record write
				// and mutate the data directory directly!
				nBroken := s
				nBroken.OpLock = true
				nBroken.PC = PCRestoreApplyPartial
				add("restore(broken #591): start restore without durable op entry", false, nBroken)
				return out
			}
			n := s
			n.OpLock = true
			n.OpActive = true
			n.OpKind = OpRestore
			n.OpID = 4
			n.OpFrom = RelV2
			n.OpTo = RelV1
			n.PC = PCRestoreWriteIntent
			label := "restore(#591): lock + verify snapshot/release -> write intent"
			if s.Previous < s.Floor {
				label = "restore(broken #591): floor ignored -> write intent"
			}
			add(label, false, n)
		}

	case PCRestoreWriteIntent:
		// Step 1 of durable PhaseRestoring: rename record.json (dir fsync pending).
		n := s
		n.Phase = PhaseRestoring
		n.Unsynced = UnsyncedRestoreIntent
		n.RecordConfirmedDurable = false
		n.PC = PCRestoreIntentRenamed
		add("restore(#591): rename PhaseRestoring into record", false, n)

	case PCRestoreIntentRenamed:
		// Normal path: runtime dir fsync confirms PhaseRestoring durable BEFORE
		// touching the data directory!
		nOK := s
		nOK.clearUnsynced()
		nOK.RecordConfirmedDurable = true
		if o.RestoreRewriteRecordBeforeData {
			// Broken #591 variant: rewrite Current=V1 before running data restore!
			nBroken := nOK
			nBroken.Current = s.OpTo
			nBroken.Previous = RelNone
			nBroken.UndoneV2 = true
			nBroken.RestoredFromV2 = true
			nBroken.Phase = PhaseCommitted
			nBroken.PC = PCRestoreApplyPartial
			add("restore(broken #591): rewrite record before data restore completes", false, nBroken)
			return out
		}
		nOK.PC = PCRestoreApplyPartial
		add("restore(#591): fsync PhaseRestoring durable -> apply backup restore", false, nOK)

		// Durability fault: dir fsync fails after rename -> DO NOT touch data dir!
		// Release lock and fail closed; next boot or re-run syncs and recovers.
		if s.FaultActions < 1 {
			nFail := s
			nFail.FaultActions++
			nFail.OpLock = false
			nFail.ExpectedBlockOccurred = true
			nFail.PC = PCBlocked
			add("restore(#591): PhaseRestoring dir fsync failed -> abort before data change", true, nFail)
		}

	case PCRestoreApplyPartial:
		// `from` binary running `admin backup restore --in <snapshot>` under sandbox:
		// opens restore gate and begins replacing varlatch.db (half-restored, crashable!).
		n := s
		n.RestoreGate = true
		n.LiveDB = DBPartial
		n.LiveWAL = WALNone
		n.PC = PCRestoreApplyDone
		add("restore(#591): admin backup restore writing DB (partial, gate open)", false, n)

	case PCRestoreApplyDone:
		// `admin backup restore` finishes atomically: DBV1 in place, restore-hold
		// written, restore gate removed, schema status verified.
		n := s
		n.LiveDB = DBV1
		n.LiveWAL = WALNone
		n.RestoreGate = false
		n.RestoreHold = true
		if o.RestoreWithoutOpEntry {
			// Broken variant finishes record rewrite without ever writing an op entry.
			n.Current = RelV1
			n.Previous = RelNone
			n.UndoneV2 = true
			n.RestoredFromV2 = true
			n.markOpSeen(4)
			n.OpLock = false
			n.PC = PCContainerStopped
			add("restore(broken #591): restore finished without op entry -> rewrite record", false, n)
			return out
		}
		if o.RestoreRewriteRecordBeforeData {
			// Already rewrote record early; finish clearing op.
			n.PC = PCRestoreClear
			add("restore(broken #591): data restore finished after early record rewrite", false, n)
			return out
		}
		n.Phase = PhaseRestored
		n.Unsynced = UnsyncedRestorePhase
		n.RecordConfirmedDurable = false
		n.PC = PCRestorePhaseRenamed
		add("restore(#591): backup restore done -> rename PhaseRestored", false, n)

	case PCRestorePhaseRenamed:
		// Confirm PhaseRestored durable before atomic commit write.
		nOK := s
		nOK.clearUnsynced()
		nOK.RecordConfirmedDurable = true
		nOK.PC = PCRestoreCommit
		add("restore(#591): fsync PhaseRestored durable -> commit", false, nOK)

		if s.FaultActions < 1 {
			nFail := s
			nFail.FaultActions++
			nFail.OpLock = false
			nFail.ExpectedBlockOccurred = true
			nFail.PC = PCBlocked
			add("restore(#591): PhaseRestored dir fsync failed -> blocked", true, nFail)
		}

	case PCRestoreCommit:
		// Single atomic commit write: Current=V1, Previous=nil, Undone+=V2,
		// Floor unchanged, Phase=committed.
		n := s
		n.PreCommitCur = s.Current
		n.PreCommitPrev = s.Previous
		n.PreCommitFloor = s.Floor
		n.PreCommitUndoneV2 = s.UndoneV2
		n.Current = s.OpTo
		n.Previous = RelNone
		if s.OpFrom == RelV2 {
			n.RestoredFromV2 = true
			if !o.RestoreDropUndone {
				n.UndoneV2 = true
			}
		}
		n.Phase = PhaseCommitted
		n.Unsynced = UnsyncedCommit
		n.RecordConfirmedDurable = false
		n.PC = PCRestoreCommitRenamed
		add("restore(#591): commit rename (current=V1, undone+=V2, floor unchanged)", false, n)

	case PCRestoreCommitRenamed:
		nOK := s
		nOK.clearUnsynced()
		nOK.RecordConfirmedDurable = true
		nOK.PC = PCRestoreClear
		add("restore(#591): fsync commit durable -> clear operation", false, nOK)

		if s.FaultActions < 1 {
			nFail := s
			nFail.FaultActions++
			nFail.OpLock = false
			nFail.ExpectedBlockOccurred = true
			nFail.PC = PCBlocked
			add("restore(#591): commit dir fsync failed -> blocked", true, nFail)
		}

	case PCRestoreClear:
		// Clear rec.Operation, record restore in SeenOps, release lock; container
		// remains stopped until operator starts it (`PCBoot`).
		nOK := s
		nOK.markOpSeen(s.OpID)
		nOK.clearOpFields()
		nOK.clearUnsynced()
		nOK.RecordConfirmedDurable = true
		nOK.OpLock = false
		nOK.PC = PCContainerStopped
		add("restore(#591): clear operation + release lock (ready to start)", false, nOK)

		// Unsynced clear rename before exit -> soft restart / power loss tested!
		if s.FaultActions < 1 {
			nUnsynced := s
			nUnsynced.FaultActions++
			nUnsynced.PreClearOpKind = s.OpKind
			nUnsynced.PreClearOpID = s.OpID
			nUnsynced.PreClearOpFrom = s.OpFrom
			nUnsynced.PreClearOpTo = s.OpTo
			nUnsynced.markOpSeen(s.OpID)
			nUnsynced.clearOpFields()
			nUnsynced.Unsynced = UnsyncedClear
			nUnsynced.RecordConfirmedDurable = false
			nUnsynced.OpLock = false
			nUnsynced.PC = PCBoot
			add("restore(#591): clear rename unsynced -> next boot syncs", true, nUnsynced)
		}

	case PCBlocked:
		// Blocked with no child running; waits for operator intervention / retry.
		// #591: When blocked on an interrupted restore (PhaseRestoring), re-running
		// `launcher restore <opID>` acquires OpLock and resumes idempotently once
		// record durability is confirmed!
		if s.OpActive && s.OpKind == OpRestore && s.Phase == PhaseRestoring && !s.OpLock && s.RecordConfirmedDurable && s.Unsynced == UnsyncedNone {
			nResume := s
			nResume.OpLock = true
			nResume.ExpectedBlockOccurred = false
			nResume.PC = PCRestoreApplyPartial
			add("operator(#591): re-run launcher restore to resume interrupted restore", false, nResume)
		}

	case PCExitedNoChild:
		// Controlled exit without a child (S3/N5); Docker restart re-enters PCBoot.
		n := s
		n.clearVolatile()
		add("restart after controlled no-child exit (S3/N5)", false, n)

	case PCClaimed:
		// Cancel before stopping: cleanly aborts, marks request/op seen, releases lock.
		if s.FaultActions < 1 {
			nCancel := s
			nCancel.FaultActions++
			nCancel.markOpSeen(s.OpID)
			nCancel.clearOpFields()
			nCancel.PC = PCReleaseLock
			add("op(L3a): cancel after claim (before stopping)", true, nCancel)
		}
		// L4 ACCEPT check at classify time (step 5): irreversible op requires
		// VARLATCH_RELEASES_ACCEPT=V2 unused in record.Accepted.
		if s.OpKind.isIrreversible() && (!s.AcceptEnvV2 || s.AcceptUsedOpID != 0) {
			nRefuse := s
			nRefuse.markOpSeen(s.OpID)
			nRefuse.clearOpFields()
			nRefuse.PC = PCReleaseLock
			add("op(L4): irreversible refused (ACCEPT missing or already used)", false, nRefuse)
			return out
		}
		// L5 TUF trust update / admission check before publish:
		// If trust/ is empty (TrustRootVer == 0), a staged TUF update writes
		// trust/state.json atomically (crashable at PCTrustWritten). If trust/
		// already holds TUF state (TrustRootVer > 0) and is expired/corrupt,
		// admission refuses without falling back to built-in root.
		if s.TrustRootVer == 0 {
			nTrust := s
			nTrust.TrustRootVer = 1
			nTrust.PC = PCTrustWritten
			add("op(L5): atomic TUF trust update -> trust/state.json", false, nTrust)
			// Failed staged TUF update leaves trust/ untouched and refuses before stop.
			if s.FaultActions < 1 {
				nTrustFail := s
				nTrustFail.FaultActions++
				nTrustFail.markOpSeen(s.OpID)
				nTrustFail.clearOpFields()
				nTrustFail.PC = PCReleaseLock
				add("op(L5): failed/expired TUF update refused (trust/ unchanged)", true, nTrustFail)
			}
			return out
		}
		if s.TrustRootVer > 0 && s.FaultActions < 1 {
			if o.FallbackToBuiltinTrust {
				nBroken := s
				nBroken.FaultActions++
				nBroken.TrustFellBackToBuiltin = true
				nBroken.PC = PCTrustWritten
				add("op(broken L5): trust/ expired/corrupt -> fell back to built-in root", true, nBroken)
			} else {
				nRefuseTrust := s
				nRefuseTrust.FaultActions++
				nRefuseTrust.markOpSeen(s.OpID)
				nRefuseTrust.clearOpFields()
				nRefuseTrust.PC = PCReleaseLock
				add("op(L5): trust/ expired/corrupt -> refused (no built-in fallback)", true, nRefuseTrust)
			}
		}
		// Verify claimed copy and publish into releases/<version>/ (crashable before PhaseVerified).
		n := s
		if o.VerifyStagingDirectly && s.StagedTampered {
			n.PublishedTampered = true
		}
		n.PC = PCPublished
		add("op(L3a): verify + publish release", false, n)

	case PCTrustWritten:
		// Crashable right after trust/state.json was atomically written!
		n := s
		if o.VerifyStagingDirectly && s.StagedTampered {
			n.PublishedTampered = true
		}
		n.PC = PCPublished
		add("op(L5): trust written -> verify + publish release", false, n)

	case PCPublished:
		// Cancel before stopping after publish.
		if s.FaultActions < 1 {
			nCancel := s
			nCancel.FaultActions++
			nCancel.markOpSeen(s.OpID)
			nCancel.clearOpFields()
			nCancel.PC = PCReleaseLock
			add("op(L3a): cancel after publish (before stopping)", true, nCancel)
		}
		if s.OpKind.isIrreversible() {
			// Durably record ACCEPT as used in record.Accepted alongside PhaseVerified (crashable!).
			n := s
			if s.AcceptUsedOpID != 0 && s.AcceptUsedOpID != s.OpID {
				n.AcceptReused = true
			}
			n.AcceptUsedOpID = s.OpID
			n.AcceptOutcome = AcceptOutcomeNone
			n.AcceptConsumeCount++
			n.Phase = PhaseVerified
			n.PC = PCAcceptRecorded
			add("op(L4): record ACCEPT used + phase verified", false, n)
			return out
		}
		n := s
		n.Phase = PhaseVerified
		n.PC = PCVerified
		add("op: record phase verified", false, n)

	case PCAcceptRecorded:
		// Crashable right after ACCEPT was durably recorded in record.Accepted!
		n := s
		n.PC = PCVerified
		add("op(L4): ACCEPT recorded -> pre-flight backup", false, n)

	case PCVerified:
		// 0.62.0: the launcher re-checks the off-site destination itself
		// before stopping: a waiver it did not expect (the destination is
		// usable) and a request without the waiver when the destination is
		// unusable are both refused with no downtime.
		if s.OpKind != OpRollback && s.OpKind != OpRestore {
			refuse := (s.OpWaiver && s.OffsiteUsable && !o.AcceptWaiverWhenOffsiteUsable) ||
				(!s.OpWaiver && !s.OffsiteUsable && !o.SkipOffsiteWithoutWaiver)
			if refuse {
				nRefuse := s
				nRefuse.markOpSeen(s.OpID)
				if s.OpKind.isIrreversible() && s.AcceptUsedOpID == s.OpID && s.AcceptOutcome != AcceptOutcomeReachedStopping {
					nRefuse.AcceptOutcome = AcceptOutcomeAbortedPreStop
				}
				nRefuse.clearOpFields()
				nRefuse.PC = PCReleaseLock
				add("op(W): off-site re-check refused before stop", false, nRefuse)
				return out
			}
		}
		// Pre-flight backup refusal or cancel before stopping leaves serving child untouched.
		if s.FaultActions < 1 && s.OpKind != OpRollback {
			nRefuse := s
			nRefuse.FaultActions++
			nRefuse.markOpSeen(s.OpID)
			if s.OpKind.isIrreversible() {
				if o.ReuseAcceptAcrossRestart {
					nRefuse.AcceptUsedOpID = 0
					nRefuse.AcceptOutcome = AcceptOutcomeNone
				} else if s.AcceptUsedOpID == s.OpID && s.AcceptOutcome != AcceptOutcomeReachedStopping {
					nRefuse.AcceptOutcome = AcceptOutcomeAbortedPreStop
				}
			}
			nRefuse.clearOpFields()
			nRefuse.PC = PCReleaseLock
			add("op(L3a): pre-flight backup refused or cancelled before stop", true, nRefuse)
		}
		if s.OpKind.isIrreversible() {
			if o.SkipSecondApproval {
				nBroken := s
				nBroken.AcceptOutcome = AcceptOutcomeReachedStopping
				nBroken.Phase = PhaseStopping
				nBroken.PC = PCStopping
				add("op(broken L4): skip second approval -> stopping", false, nBroken)
				return out
			}
			nWait := s
			nWait.Phase = PhaseAwaitingApproval
			nWait.PC = PCAwaitingApproval
			add("op(L4): pre-flight backup ok -> awaiting-approval", false, nWait)
			return out
		}
		n := s
		n.Phase = PhaseStopping
		n.PC = PCStopping
		add("op: phase stopping", false, n)

	case PCAwaitingApproval:
		// Second approval received -> proceed to stopping (sticky outcome).
		nApprove := s
		nApprove.SecondApproved = true
		nApprove.AcceptOutcome = AcceptOutcomeReachedStopping
		nApprove.Phase = PhaseStopping
		nApprove.PC = PCStopping
		add("op(L4): second approval confirmed -> stopping", false, nApprove)

		// Timeout or cancel before stopping -> abort cleanly with zero downtime;
		// ACCEPT stays recorded as used in record.Accepted with aborted-pre-stop!
		if s.FaultActions < 1 {
			nTimeout := s
			nTimeout.FaultActions++
			nTimeout.markOpSeen(s.OpID)
			if o.ReuseAcceptAcrossRestart {
				nTimeout.AcceptUsedOpID = 0
				nTimeout.AcceptOutcome = AcceptOutcomeNone
			} else if s.AcceptUsedOpID == s.OpID && s.AcceptOutcome != AcceptOutcomeReachedStopping {
				nTimeout.AcceptOutcome = AcceptOutcomeAbortedPreStop
			}
			nTimeout.clearOpFields()
			nTimeout.PC = PCReleaseLock
			add("op(L4): second approval timed out (no downtime)", true, nTimeout)
		}

	case PCStopping:
		if o.AllowCancelAfterStop && s.FaultActions < 1 {
			nBroken := s
			nBroken.FaultActions++
			nBroken.Serving = RelNone
			nBroken.Held = false
			nBroken.OpLock = false
			nBroken.markOpSeen(s.OpID)
			nBroken.clearOpFields()
			nBroken.PC = PCServing
			add("op(broken L3a): cancel honoured after stopping", true, nBroken)
		}
		n := s
		n.Serving = RelNone
		n.Held = false
		n.Phase = PhaseStopped
		if s.OpKind == OpRollback {
			n.PC = PCHeldStart
			add("op: stop child -> stopped (fast rollback)", false, n)
		} else {
			n.PC = PCStopped
			add("op: stop child -> stopped", false, n)
		}

	case PCStopped:
		if s.skipsOffsite(o) {
			// 0.62.0: no off-site copy. The offline local snapshot is still
			// taken and copied into runtime snapshots/<op>/ (crashable!).
			if o.SkipLocalSnapshotUnderWaiver {
				nBroken := s
				nBroken.Phase = PhaseBackedUp
				nBroken.PC = PCBackedUp
				add("op(broken W): skip local snapshot under waiver -> backed-up", false, nBroken)
				return out
			}
			n := s
			n.SnapshotCopied = true
			n.RemoteSnapshotTampered = false
			n.PC = PCSnapshotCopied
			add("op(W): offline local snapshot copied (no off-site copy)", false, n)
			return out
		}
		// Step 8b part 1: offline backup run + copy into runtime snapshots/<op>/ (crashable!).
		n := s
		n.SnapshotCopied = true
		n.RemoteSnapshotTampered = false
		n.PC = PCSnapshotCopied
		add("op(L3a): offline snapshot copied to runtime", false, n)

		// Fault: remote S3 copy bytes differ from protected local snapshot copy.
		if s.FaultActions < 1 {
			nTampered := s
			nTampered.FaultActions++
			nTampered.SnapshotCopied = true
			nTampered.RemoteSnapshotTampered = true
			nTampered.PC = PCSnapshotCopied
			add("op(L3a): offline snapshot copied (remote bytes differ)", true, nTampered)
		}

	case PCSnapshotCopied:
		// Step 8b part 2: byte-equal read-back + restore --check -> PhaseBackedUp (or undo on mismatch).
		if s.RemoteSnapshotTampered {
			if o.SkipByteEqualReadBack {
				nBroken := s
				nBroken.SnapshotVerified = true
				nBroken.RemoteVerified = false
				nBroken.Phase = PhaseBackedUp
				nBroken.PC = PCBackedUp
				add("op(broken L3a): skip byte-equal read-back -> backed-up", false, nBroken)
				return out
			}
			nUndo := s
			nUndo.PC = PCUndoStop
			add("op(L3a): byte-equal read-back mismatch -> undo", false, nUndo)
			return out
		}
		// The kept local copy's restore --check fails: undo, nothing swapped.
		if s.FaultActions < 1 {
			nCheckFail := s
			nCheckFail.FaultActions++
			nCheckFail.PC = PCUndoStop
			add("op: local snapshot restore --check failed -> undo", true, nCheckFail)
		}
		n := s
		n.SnapshotVerified = true
		n.Phase = PhaseBackedUp
		n.PC = PCBackedUp
		if s.skipsOffsite(o) {
			add("op(W): local restore check -> backed-up (no off-site copy)", false, n)
			return out
		}
		n.RemoteVerified = true
		add("op(L3a): byte-equal read-back + restore check -> backed-up", false, n)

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
		if s.CopyDB == DBV1 || s.CopyDB == DBV1Checkpointed {
			n := s
			if s.OpKind == OpUpgradeCompat || s.OpKind == OpUpgradeFloor {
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
		// keep-original hard-links live -> original/ (LiveOrigLinked = true).
		n := s
		n.OriginalDB = s.LiveDB
		n.OriginalWAL = s.LiveWAL
		n.LiveOrigLinked = true
		n.Phase = PhaseKept
		if s.OpKind.isIrreversible() {
			n.PC = PCStep8Recheck
			add("data: keep-original -> kept (to step-8 recheck)", false, n)
			// Fault: kept snapshot archive changed/corrupted between backed-up and step-8 recheck.
			if s.FaultActions < 1 {
				nCorrupt := n
				nCorrupt.FaultActions++
				nCorrupt.ArchiveCorruptedAfterBackup = true
				add("fault(L4): kept snapshot archive changed before step-8 recheck", true, nCorrupt)
			}
			return out
		}
		n.PC = PCSwapIntent
		add("data: keep-original -> kept", false, n)

	case PCStep8Recheck:
		if o.SkipStep8Recheck {
			nBroken := s
			nBroken.PC = PCSwapIntent
			add("op(broken L4): skip step-8 ACCEPT/archive re-check -> swap-intent", false, nBroken)
			return out
		}
		if !s.AcceptEnvV2 || s.AcceptUsedOpID != s.OpID || !s.SnapshotVerified || s.ArchiveCorruptedAfterBackup {
			nUndo := s
			nUndo.PC = PCUndoStop
			add("op(L4): step-8 ACCEPT/archive re-check failed -> undo (before swap)", false, nUndo)
			return out
		}
		n := s
		n.Step8RecheckPassed = true
		n.PC = PCStep8Rechecked
		add("op(L4): step-8 ACCEPT + archive re-check passed & bound", false, n)

	case PCStep8Rechecked:
		// Crashable right after step-8 recheck bound archive into record.Accepted, before swap-intent!
		n := s
		n.PC = PCSwapIntent
		add("op(L4): step-8 recheck -> swap-intent", false, n)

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
		// Rename replaces live DB with copy's independent inode (breaks link!).
		n := s
		n.LiveDB = s.CopyDB
		n.CopyDB = DBNone
		n.LiveOrigLinked = false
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
			if s.OpKind == OpUpgradeFloor {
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
		n.PreCommitUndoneV2 = s.UndoneV2
		if s.OpKind == OpRollback {
			n.Previous = RelNone
		} else {
			n.Previous = s.Current
		}
		n.Current = s.OpTo
		if s.OpKind == OpUpgradeFloor {
			n.Floor = s.OpTo
		}
		n.Phase = PhaseCommitted
		n.Unsynced = UnsyncedCommit
		n.RecordConfirmedDurable = false
		n.PC = PCCommitRenamed
		add("commit: rename record into place", false, n)

		// G3 fault: os.Rename returns an error (e.g. NFS EIO) even though the
		// rename actually took effect on disk. Normal path treats any rename
		// error as uncertain durability (stop held child, resolve under lock).
		if s.FaultActions < 1 {
			if o.TrustRenameError {
				nBroken := s
				nBroken.FaultActions++
				nBroken.PreCommitCur = s.Current
				nBroken.PreCommitPrev = s.Previous
				nBroken.PreCommitFloor = s.Floor
				nBroken.Unsynced = UnsyncedCommit
				nBroken.RecordConfirmedDurable = false
				nBroken.PC = PCUndoStop
				add("commit(broken G3): rename returned err (applied) -> undo from held", true, nBroken)
			} else {
				nAmbig := n
				nAmbig.FaultActions++
				nAmbig.Serving = RelNone
				nAmbig.Held = false
				nAmbig.PC = PCCommitResolve
				add("commit(G3): ambiguous rename err (applied) -> stop child, resolve", true, nAmbig)
			}
		}

	case PCCommitSplit:
		n := s
		n.Phase = PhaseCommitted
		n.PC = PCCommitOpen
		add("commit(broken): write phase=committed", false, n)

	case PCCommitRenamed:
		// Normal path: runtime dir fsync succeeds -> commit is durable!
		nOK := s
		nOK.clearUnsynced()
		nOK.RecordConfirmedDurable = true
		nOK.PC = PCCommitOpen
		add("commit: fsync runtime dir (durable)", false, nOK)

		// S1/G1 fault path: dir fsync fails after rename!
		if s.FaultActions < 1 {
			if o.SwallowSyncErrors {
				nSwallow := s
				nSwallow.FaultActions++
				nSwallow.RecordConfirmedDurable = true
				nSwallow.PC = PCCommitOpen
				add("commit(broken G1): dir fsync EINVAL/ENOTSUP swallowed as durable", true, nSwallow)
			}
			if o.UndoWithoutS1Check {
				nBroken := s
				nBroken.FaultActions++
				nBroken.Current = s.PreCommitCur
				nBroken.Previous = s.PreCommitPrev
				nBroken.Floor = s.PreCommitFloor
				nBroken.Phase = PhaseHeld
				nBroken.PC = PCUndoStop
				add("commit(broken): dir fsync failed -> undo without S1 check", true, nBroken)
			} else {
				nResolve := s
				nResolve.FaultActions++
				nResolve.Serving = RelNone
				nResolve.Held = false
				nResolve.PC = PCCommitResolve
				add("commit(S1): dir fsync failed -> stop held child, retry", true, nResolve)
			}
		}

	case PCCommitResolve:
		nRetryOK := s
		nRetryOK.clearUnsynced()
		nRetryOK.RecordConfirmedDurable = true
		nRetryOK.PC = PCCommitOpen
		add("commit(S1): fsync retry succeeded -> follow committed", false, nRetryOK)

		nUncertain := s
		nUncertain.Serving = RelNone
		nUncertain.Held = false
		nUncertain.OpLock = false
		nUncertain.ExpectedBlockOccurred = true
		nUncertain.PC = PCBlocked
		add("commit(S1): fsync retry failed -> durability uncertain (blocked)", true, nUncertain)

	case PCCommitOpen:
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

		// S3/N5 open failure on committed release (live or startup recovery):
		// stop child, controlled exit (record stays PhaseCommitted so next boot finishes forward).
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
		// Split commit step 2: remove upgrades/<id> copies (safe ONLY if commit is durable!).
		n := s
		if s.OpKind != OpRollback && s.OpKind != OpRestore {
			n.CopyDB = DBNone
			n.OriginalDB = DBNone
			n.OriginalWAL = WALNone
			n.LiveOrigLinked = false
		}
		n.PC = PCCommitClear
		add("commit-clean: remove work copies", false, n)

	case PCCommitClear:
		// Normal path: rename + dir fsync succeed durably!
		nOK := s
		nOK.markOpSeen(s.OpID)
		nOK.clearOpFields()
		nOK.clearUnsynced()
		nOK.RecordConfirmedDurable = true
		nOK.PC = PCReleaseLock
		add("commit-clear: clear operation in record", false, nOK)

		if s.FaultActions < 1 {
			// S11 fault: ENOSPC before rename -> Operation stays PhaseCommitted,
			// child keeps serving, status reports finalization-pending.
			nENOSPC := s
			nENOSPC.FaultActions++
			nENOSPC.FinalizationPending = true
			nENOSPC.PC = PCCommitRetry
			add("commit-clear(S11): ENOSPC -> finalization pending", true, nENOSPC)

			// N3 fault: clear rename succeeds (Operation == nil visible on disk),
			// but runtime dir fsync fails -> must keep finalization pending until
			// dir fsync succeeds!
			nUnsynced := s
			nUnsynced.FaultActions++
			nUnsynced.PreClearOpKind = s.OpKind
			nUnsynced.PreClearOpID = s.OpID
			nUnsynced.PreClearOpFrom = s.OpFrom
			nUnsynced.PreClearOpTo = s.OpTo
			nUnsynced.markOpSeen(s.OpID)
			nUnsynced.clearOpFields()
			nUnsynced.Unsynced = UnsyncedClear
			nUnsynced.RecordConfirmedDurable = false
			nUnsynced.FinalizationPending = true
			nUnsynced.PC = PCCommitRetry
			add("commit-clear(N3): rename ok, dir fsync failed -> finalization pending", true, nUnsynced)
		}

	case PCCommitRetry:
		// N4: dev request arrives while finalization is pending -> MUST be
		// refused while preserving FinalizationPending and the retry loop!
		if !s.RefusedWhilePending {
			nRefuse := s
			nRefuse.RefusedWhilePending = true
			add("dev-op(N4): request refused while finalization pending (retry survives)", false, nRefuse)
		}

		if s.Unsynced == UnsyncedClear {
			if o.FinalizationDoneWithoutFsync {
				// Broken N3 variant: sees visible Operation == nil, marks done
				// WITHOUT confirming directory fsync (UnsyncedClear still true!).
				nBroken := s
				nBroken.FinalizationPending = false
				nBroken.RefusedWhilePending = false
				nBroken.PC = PCReleaseLock
				add("commit-retry(broken N3): done without dir fsync", false, nBroken)
				return out
			}
			if o.SwallowSyncErrors && s.FaultActions < 1 {
				nSwallow := s
				nSwallow.FaultActions++
				nSwallow.RecordConfirmedDurable = true
				nSwallow.FinalizationPending = false
				nSwallow.RefusedWhilePending = false
				nSwallow.PC = PCReleaseLock
				add("commit-retry(broken G1): dir fsync EINVAL/ENOTSUP swallowed", true, nSwallow)
			}
			// N3 fix: confirm fsync(record.json) + fsync(runtimeDir) before done!
			nSyncOK := s
			nSyncOK.clearUnsynced()
			nSyncOK.RecordConfirmedDurable = true
			nSyncOK.FinalizationPending = false
			nSyncOK.RefusedWhilePending = false
			nSyncOK.PC = PCReleaseLock
			add("commit-retry(N3): dir fsync succeeded -> finalization done", false, nSyncOK)
			return out
		}

		// S11 ENOSPC retry: write clear durably -> clear op -> release lock.
		n := s
		n.markOpSeen(s.OpID)
		n.clearOpFields()
		n.clearUnsynced()
		n.RecordConfirmedDurable = true
		n.PC = PCReleaseLock
		add("commit-retry(S11): clear operation succeeded", false, n)

	case PCUndoStop:
		// S2: ALWAYS stop & reap any failed target FIRST, even if writing
		// PhaseUndoing subsequently fails with ENOSPC.
		nStopped := s
		nStopped.Serving = RelNone
		nStopped.Held = false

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
		// BEFORE invoking put-back. On mismatch, block without touching live pair!
		if s.OriginalDB == DBNone || s.OriginalDB != s.ExpOrigDB || s.OriginalWAL != s.ExpOrigWAL {
			n := s
			n.Phase = PhaseUndoBlocked
			n.OpLock = false
			// Only an external hostile tamper is an expected block; if the
			// launcher's own hard-link checkpoint mutated original/ (N2 broken),
			// HostileDestroyedOrig is false and Progress flags it!
			if s.HostileDestroyedOrig {
				n.ExpectedBlockOccurred = true
			}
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
			if s.HostileDestroyedOrig {
				n.ExpectedBlockOccurred = true
			}
			n.PC = PCBlocked
			add("undo: put-back missing original/ -> blocked", false, n)
			return out
		}
		n := s
		n.LiveWAL = WALNone
		n.PC = PCUndoPutBackDBPartial
		add("undo: put-back dropLog", false, n)

	case PCUndoPutBackDBPartial:
		n := s
		n.LiveDB = DBPartial
		n.LiveOrigLinked = false
		n.PC = PCUndoPutBackDB
		add("undo: put-back partial DB", false, n)

	case PCUndoPutBackDB:
		if s.OriginalDB == DBNone {
			n := s
			n.Phase = PhaseUndoBlocked
			n.OpLock = false
			if s.HostileDestroyedOrig {
				n.ExpectedBlockOccurred = true
			}
			n.PC = PCBlocked
			add("undo: put-back missing original/ -> blocked", false, n)
			return out
		}
		n := s
		n.LiveDB = s.OriginalDB
		// N2: container mode copies into independent inodes (LiveOrigLinked = false);
		// broken KeepPutBackHardLinks keeps hard-link aliasing (LiveOrigLinked = true).
		n.LiveOrigLinked = o.KeepPutBackHardLinks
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
			if s.HostileDestroyedOrig {
				n.ExpectedBlockOccurred = true
			}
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
		if o.ReuseAcceptAcrossRestart && s.OpKind.isIrreversible() {
			n.AcceptUsedOpID = 0
			n.AcceptOutcome = AcceptOutcomeNone
		}
		n.markOpSeen(s.OpID)
		n.clearOpFields()
		n.PC = PCUndoOpen
		add("undo: record undo completion", false, n)

	case PCUndoOpen:
		nOK := s
		nOK.Held = false
		nOK.PC = PCUndoClean
		add("undo: open from", false, nOK)

		// S3/N5 fault (both live and startup recovery!): channel closed before
		// open -> stop `from`, KEEP completed undo record (!OpActive), release
		// lock, controlled exit (never nil-child serving, never stuck in refusal).
		if s.FaultActions < 1 {
			nFail := s
			nFail.FaultActions++
			nFail.Serving = RelNone
			nFail.Held = false
			nFail.OpLock = false
			nFail.PC = PCExitedNoChild
			add("undo(S3/N5): open failed -> stop from, keep undo record, controlled exit", true, nFail)
		}

	case PCUndoClean:
		n := s
		n.CopyDB = DBNone
		n.OriginalDB = DBNone
		n.OriginalWAL = WALNone
		n.LiveOrigLinked = false
		n.PC = PCReleaseLock
		add("undo: clean work dirs", false, n)

	case PCReleaseLock:
		n := s
		n.OpLock = false
		n.PC = PCServing
		add("lock: release operation.lock -> serving", false, n)
	}

	return out
}

// skipsOffsite reports whether the launcher makes no off-site copy for the
// active upgrade: the request waives it, or (removed fix) the destination is
// unusable and the launcher skips it without a waiver.
func (s State) skipsOffsite(o Options) bool {
	return s.OpWaiver || (o.SkipOffsiteWithoutWaiver && !s.OffsiteUsable)
}

// filing is what the server filed for one claimed upgrade (0.62.0).
type filing struct {
	label                    string
	usable, waiver, approved bool
	hostile                  bool
}

// claimFilings are the requests the server files, and what reaches the
// launcher when the destination changes between the server's pre-flight and
// the claim (environment, hence hostile): the launcher must re-check.
func claimFilings(o Options) []filing {
	out := []filing{
		{label: "", usable: true},
		{label: " [no off-site destination, waiver approved]", waiver: true, approved: true},
		{label: " [destination became unusable after filing]", hostile: true},
		{label: " [destination became usable after a waiver was filed]", usable: true, waiver: true, approved: true, hostile: true},
	}
	if o.WaiverUnbound {
		// The approval was given without the waiver (when the destination
		// was usable) and replayed on a request that carries it.
		out = append(out, filing{label: " [broken W: approval without the waiver replayed with it]", waiver: true})
	}
	return out
}
