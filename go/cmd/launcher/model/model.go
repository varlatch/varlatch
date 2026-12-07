// SPDX-License-Identifier: AGPL-3.0-or-later

// Package model is an explicit-state model checker for the ADR-0076 L2b
// launcher operation machine: record.json phases, durable swap intent,
// idempotent put-back, the single commit point, multi-step data-op crash
// points, recovery at start, and a hostile writer of the data volume.
//
// In the style of ADR-0074's explicit-state model, Check explores every
// reachable state breadth first and verifies invariants (a)-(e) and progress.
package model

// Rel identifies a verified release version in the runtime volume.
type Rel uint8

const (
	RelNone Rel = iota
	RelV1       // installed release (from), accepts DBV1 only
	RelV2       // target release (to), accepts DBV2 only
)

// DBState models the schema/integrity of a SQLite database file on disk.
type DBState uint8

const (
	DBNone    DBState = iota
	DBV1              // schema 1 (V1)
	DBV2              // schema 2 (V2, incompatible with V1)
	DBPartial         // half-written or tampered file
)

// WALState models the write-ahead log beside the live database.
type WALState uint8

const (
	WALNone       WALState = iota
	WALV1                  // V1's WAL belonging to DBV1
	WALMismatched          // stale or tampered WAL incompatible with live DB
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
	PCBlocked
	PCClaimed
	PCVerified
	PCStopping
	PCStopped
	PCBackedUp
	PCCopying
	PCUpgradingCopy
	PCKeepingOrig
	PCSwapIntent // PhaseKept recorded; about to record SwapIntent before swap
	PCSwappingDropWAL
	PCSwappingRename
	PCRecordSwapped // rename done on disk, PhaseSwapped not yet recorded in record.json!
	PCHeldStart
	PCCommitSplit // only reachable under Options.SplitCommitWrite
	PCFinishing
	PCUndoStop
	PCUndoPutBackDropWAL
	PCUndoPutBackDB
	PCUndoPutBackWAL
	PCUndoHeld
	PCUndoClean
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
}

// State is one complete comparable global state for BFS exploration.
type State struct {
	// Durable runtime-volume record (protected from hostile data-volume writer by Landlock).
	Current    Rel
	Previous   Rel
	Floor      Rel
	OpActive   bool
	OpID       uint8 // 1 or 2
	OpFrom     Rel
	OpTo       Rel
	Phase      Phase
	SwapIntent bool
	UndoneV2   bool
	SeenOps    uint8 // bitmask: bit 1 = op 1 seen, bit 2 = op 2 seen

	// Data volume (writable by running varlatchd / hostile data-volume writer).
	LiveDB      DBState
	LiveWAL     WALState
	CopyDB      DBState
	OriginalDB  DBState
	OriginalWAL WALState

	// Volatile launcher / child state (reset on crash).
	PC      PC
	Serving Rel
	Held    bool

	// Ghost / verification counters (for invariants & bounded hostile faults).
	SwapCount            uint8 // number of swap executions for the active op
	HostileActions       uint8 // cap hostile fault count to keep state space finite
	HostileDestroyedOrig bool  // true if hostile writer destroyed original/ while needed
	HostileCorruptedLive bool  // true if hostile writer corrupted live DB beyond recovery
	HeldCheckWillFail    bool  // nondeterministic held check outcome for target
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
	Hostile bool // true for environment/crash/hostile-writer transitions
	To      State
}

// relAcceptsDB reports whether release r opens (db, wal) cleanly.
// For the model we treat V1->V2 as a strict schema upgrade so any mismatch
// between V1/DBV2 or V2/DBV1 is immediately exposed.
func relAcceptsDB(r Rel, db DBState, wal WALState) bool {
	if wal == WALMismatched {
		return false
	}
	switch r {
	case RelV1:
		return db == DBV1
	case RelV2:
		return db == DBV2 && wal == WALNone
	default:
		return false
	}
}

func (s State) opSeen(id uint8) bool {
	return s.SeenOps&(1<<id) != 0
}

func (s *State) markOpSeen(id uint8) {
	if id > 0 {
		s.SeenOps |= 1 << id
	}
}

func (s *State) clearVolatile() {
	s.PC = PCBoot
	s.Serving = RelNone
	s.Held = false
	s.HeldCheckWillFail = false
}

// Succ returns every reachable successor of s under options o.
func Succ(s State, o Options) []Labeled {
	var out []Labeled
	add := func(label string, hostile bool, n State) {
		out = append(out, Labeled{Label: label, Hostile: hostile, To: n})
	}

	// --- Environment: crash between any two steps ---
	if s.PC != PCBoot {
		n := s
		n.clearVolatile()
		add("crash", true, n)
	}

	// --- Environment: hostile writer of the data volume ---
	// A compromised varlatchd can write anywhere in /var/lib/varlatch while it
	// is running (Serving != RelNone), but NEVER in /var/lib/varlatch-runtime
	// (enforced by Landlock ABI 3). Cap hostile actions at 1 per trace to keep
	// BFS tractable while covering every attack timing.
	if s.Serving != RelNone && s.HostileActions < 1 {
		// 1. Pre-plant garbage in upgrades/<id>/db/ or original/ before stop.
		if s.CopyDB != DBPartial {
			n := s
			n.CopyDB = DBPartial
			n.HostileActions++
			add("hostile: tamper copy db", true, n)
		}
		if s.OriginalDB != DBNone && s.Serving == RelV2 {
			// A compromised/buggy held target deletes original/ in data volume.
			n := s
			n.OriginalDB = DBNone
			n.OriginalWAL = WALNone
			n.HostileActions++
			n.HostileDestroyedOrig = true
			add("hostile: delete original/ while held", true, n)
		}
		// 2. Plant a stale/mismatched WAL when V1 is serving before stop.
		if s.Serving == RelV1 && s.LiveWAL == WALV1 && s.CopyDB == DBNone {
			n := s
			n.CopyDB = DBPartial
			n.OriginalDB = DBPartial
			n.HostileActions++
			add("hostile: pre-plant work dirs", true, n)
		}
	}

	// --- Launcher transitions ---
	switch s.PC {
	case PCBoot:
		// Recovery at start reads ONLY record.json before starting any child.
		if !s.OpActive {
			n := s
			if relAcceptsDB(s.Current, s.LiveDB, s.LiveWAL) {
				n.Serving = s.Current
				n.Held = false
				n.PC = PCServing
				add("boot: start current", false, n)
			} else {
				// Current cannot open database: refuse to serve.
				n.Serving = RelNone
				n.PC = PCBlocked
				add("boot: current cannot open db -> blocked", false, n)
			}
			return out
		}
		switch s.Phase {
		case PhaseClaimed, PhaseVerified:
			// Before stopping: clear op as interrupted, start current normally.
			n := s
			n.markOpSeen(s.OpID)
			n.OpActive = false
			n.OpID = 0
			n.OpFrom = RelNone
			n.OpTo = RelNone
			n.Phase = PhaseNone
			n.SwapIntent = false
			n.SwapCount = 0
			n.PC = PCBoot
			add("recover: clear pre-stopping op", false, n)

		case PhaseCommitted:
			// At committed: finish forward (start/open current, clean, clear op).
			n := s
			n.PC = PCFinishing
			add("recover: finish committed", false, n)

		default:
			// Between stopping and committed (or any undo/blocked phase):
			// undo! If Options.ReSwapInsteadOfPutBack is set and SwapIntent is
			// true, re-run swap instead of put-back (to prove the checker catches it).
			if o.ReSwapInsteadOfPutBack && s.SwapIntent {
				n := s
				n.PC = PCSwappingDropWAL
				add("recover(broken): re-swap instead of put-back", false, n)
				return out
			}
			n := s
			n.Phase = PhaseUndoing
			n.PC = PCUndoStop
			add("recover: begin undo", false, n)
		}

	case PCServing:
		// Steady state: may start an upgrade V1 -> V2 (op 1), or clear-undone +
		// retry as op 2 (distinct op ID; invariant e forbids reusing op 1).
		if s.Current == RelV1 && !s.OpActive {
			if s.UndoneV2 {
				// Operator runs `launcher clear-undone V2`.
				n := s
				n.UndoneV2 = false
				add("operator: clear-undone V2", false, n)
			} else {
				var nextID uint8
				if !s.opSeen(1) {
					nextID = 1
				} else if !s.opSeen(2) {
					nextID = 2
				}
				if nextID != 0 {
					n := s
					n.OpActive = true
					n.OpID = nextID
					n.OpFrom = RelV1
					n.OpTo = RelV2
					n.Phase = PhaseClaimed
					n.SwapIntent = false
					n.SwapCount = 0
					n.PC = PCClaimed
					add("op: claim V1->V2", false, n)
				}
			}
		}

	case PCBlocked:
		// Recovery blocked: no child starts; next boot retries recovery.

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
		// Stop serving child and record PhaseStopped.
		n := s
		n.Serving = RelNone
		n.Held = false
		n.Phase = PhaseStopped
		n.PC = PCStopped
		add("op: stop child -> stopped", false, n)

	case PCStopped:
		// Offline recheck + snapshot -> PhaseBackedUp.
		n := s
		n.Phase = PhaseBackedUp
		n.PC = PCBackedUp
		add("op: snapshot -> backed-up", false, n)

	case PCBackedUp:
		// Begin copy-database: set() wipes any hostile pre-planted CopyDB and
		// starts creating the fresh copy (crash point inside copy-database).
		n := s
		n.CopyDB = DBPartial
		n.PC = PCCopying
		add("data: copy-database (making)", false, n)

	case PCCopying:
		// Finish copy-database: CopyDB becomes an exact copy of LiveDB.
		n := s
		n.CopyDB = s.LiveDB
		n.PC = PCUpgradingCopy
		add("data: copy-database (done)", false, n)

	case PCUpgradingCopy:
		// Target's `admin schema upgrade` + `settle` on CopyDB.
		if s.CopyDB == DBV1 {
			n := s
			n.CopyDB = DBV2
			n.Phase = PhaseCopied
			n.PC = PCKeepingOrig
			add("data: schema-upgrade + settle -> copied", false, n)
		} else {
			// CopyDB was corrupted (e.g. by hostile writer): abort to undo.
			n := s
			n.Phase = PhaseUndoing
			n.PC = PCUndoStop
			add("data: schema-upgrade failed -> undo", false, n)
		}

	case PCKeepingOrig:
		// keep-original: set() wipes any pre-planted OriginalDB and creates a
		// complete set of LiveDB + LiveWAL, then records PhaseKept.
		n := s
		n.OriginalDB = s.LiveDB
		n.OriginalWAL = s.LiveWAL
		n.Phase = PhaseKept
		n.PC = PCSwapIntent
		add("data: keep-original -> kept", false, n)

	case PCSwapIntent:
		n := s
		if !o.NoSwapIntent {
			// Durable swap intent recorded BEFORE swap runs.
			n.SwapIntent = true
			n.Phase = PhaseSwapIntent
			n.PC = PCSwappingDropWAL
			add("record: write swap-intent", false, n)
		} else {
			// Broken variant: skip durable swap-intent write before running swap.
			n.PC = PCSwappingDropWAL
			add("record(broken): skip swap-intent", false, n)
		}

	case PCSwappingDropWAL:
		// Multi-step swap step 1: dropLog removes LiveWAL (crash point!).
		if s.OriginalDB == DBNone {
			n := s
			n.Phase = PhaseUndoing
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
		// Multi-step swap step 2: rename CopyDB -> LiveDB (consumes CopyDB!).
		// Crash point right before PhaseSwapped is written to record.json!
		if s.CopyDB == DBNone {
			// Re-swap after crash finds CopyDB already consumed!
			n := s
			n.Phase = PhaseUndoing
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
		// Start target (RelV2) held and check it.
		if !s.Held {
			n := s
			n.Phase = PhaseHeld
			n.Serving = RelV2
			n.Held = true
			// Model both passing and failing held checks (e.g. timeout or unhealthy).
			nPass := n
			nPass.HeldCheckWillFail = false
			add("held: start V2 (will pass)", false, nPass)

			nFail := n
			nFail.HeldCheckWillFail = true
			add("held: start V2 (will fail)", false, nFail)
			return out
		}

		// Target is held; evaluate ready report.
		if s.HeldCheckWillFail || !relAcceptsDB(RelV2, s.LiveDB, s.LiveWAL) {
			n := s
			n.Phase = PhaseUndoing
			n.PC = PCUndoStop
			n.HeldCheckWillFail = false
			add("held: V2 check failed -> undo", false, n)
			return out
		}

		// Target passed held check -> COMMIT!
		if o.SplitCommitWrite {
			// Broken variant: update Current/Previous/Floor first, Phase later.
			n := s
			n.Previous = s.Current
			n.Current = s.OpTo
			n.Floor = s.OpTo
			n.PC = PCCommitSplit
			add("commit(broken): write current/floor before phase", false, n)
			return out
		}
		// Single atomic commit write!
		n := s
		n.Previous = s.Current
		n.Current = s.OpTo
		n.Floor = s.OpTo
		n.Phase = PhaseCommitted
		n.PC = PCFinishing
		add("commit: atomic record write", false, n)

	case PCCommitSplit:
		n := s
		n.Phase = PhaseCommitted
		n.PC = PCFinishing
		add("commit(broken): write phase=committed", false, n)

	case PCFinishing:
		// Finish committed operation: open target (starting it if recovered from
		// crash), clean work dirs (now safe: Phase == PhaseCommitted), clear op.
		n := s
		if !relAcceptsDB(s.Current, s.LiveDB, s.LiveWAL) {
			n.Serving = RelNone
			n.Held = false
			n.PC = PCBlocked
			add("finish: committed release cannot open db -> blocked", false, n)
			return out
		}
		n.Serving = s.Current
		n.Held = false
		n.CopyDB = DBNone
		n.OriginalDB = DBNone
		n.OriginalWAL = WALNone
		n.markOpSeen(s.OpID)
		n.OpActive = false
		n.OpID = 0
		n.OpFrom = RelNone
		n.OpTo = RelNone
		n.Phase = PhaseNone
		n.SwapIntent = false
		n.SwapCount = 0
		n.PC = PCServing
		add("finish: open + clean + clear op", false, n)

	case PCUndoStop:
		// Stop any running child during undo.
		n := s
		n.Serving = RelNone
		n.Held = false
		needPutBack := s.SwapIntent
		if o.NoSwapIntent {
			// Without durable swap-intent, recovery can only check whether
			// PhaseSwapped was already recorded in record.json.
			needPutBack = s.Phase == PhaseSwapped || s.Phase == PhaseHeld || s.Phase == PhasePuttingBack || s.Phase == PhasePutBack
		}
		if needPutBack {
			n.Phase = PhasePuttingBack
			n.PC = PCUndoPutBackDropWAL
			add("undo: stop child -> putting-back", false, n)
		} else {
			n.Phase = PhaseUndoHeld
			n.PC = PCUndoHeld
			add("undo: stop child (no swap intent) -> undo-held", false, n)
		}

	case PCUndoPutBackDropWAL:
		// Multi-step put-back step 1: verify original/ exists, drop live WAL.
		if s.OriginalDB == DBNone {
			n := s
			n.Phase = PhaseUndoBlocked
			n.PC = PCBlocked
			add("undo: put-back missing original/ -> blocked", false, n)
			return out
		}
		n := s
		n.LiveWAL = WALNone
		n.PC = PCUndoPutBackDB
		add("undo: put-back dropLog", false, n)

	case PCUndoPutBackDB:
		// Multi-step put-back step 2: restore live DB from original/ (original/ stays!).
		if s.OriginalDB == DBNone {
			n := s
			n.Phase = PhaseUndoBlocked
			n.PC = PCBlocked
			add("undo: put-back missing original/ -> blocked", false, n)
			return out
		}
		n := s
		n.LiveDB = s.OriginalDB
		n.PC = PCUndoPutBackWAL
		add("undo: put-back restore DB", false, n)

	case PCUndoPutBackWAL:
		// Multi-step put-back step 3: restore WAL from original/ (original/ stays!).
		n := s
		n.LiveWAL = s.OriginalWAL
		n.Phase = PhasePutBack
		n.PC = PCUndoHeld
		add("undo: put-back restore WAL -> put-back", false, n)

	case PCUndoHeld:
		// Start `from` (s.Current) held, verify it accepts LiveDB/LiveWAL, and
		// record undo completion BEFORE removing original/ (invariant b).
		// Note: when Options.NoSwapIntent or SplitCommitWrite is enabled, a
		// broken model may reach here with mismatched Current vs LiveDB — we
		// explicitly let `from` attempt to start so invariant (a) catches any
		// state where recovery mistakenly serves a mismatched pair!
		if o.NoSwapIntent || o.SplitCommitWrite {
			// Under broken options, simulate the faulty launcher starting
			// s.Current on the live database without noticing the un-restored
			// schema (or failing before open); if we model it as serving s.Current,
			// invariant (a) directly flags the schema mismatch!
			n := s
			n.Serving = s.Current
			n.Held = false
			n.UndoneV2 = true
			n.markOpSeen(s.OpID)
			n.OpActive = false
			n.OpID = 0
			n.OpFrom = RelNone
			n.OpTo = RelNone
			n.Phase = PhaseNone
			n.SwapIntent = false
			n.SwapCount = 0
			n.PC = PCUndoClean
			add("undo: start current + record undone", false, n)
			return out
		}
		if !relAcceptsDB(s.Current, s.LiveDB, s.LiveWAL) {
			n := s
			n.Serving = RelNone
			n.Held = false
			n.Phase = PhaseUndoBlocked
			n.PC = PCBlocked
			add("undo: from failed check -> blocked", false, n)
			return out
		}
		n := s
		n.Serving = s.Current
		n.Held = false
		n.UndoneV2 = true
		n.markOpSeen(s.OpID)
		n.OpActive = false
		n.OpID = 0
		n.OpFrom = RelNone
		n.OpTo = RelNone
		n.Phase = PhaseNone
		n.SwapIntent = false
		n.SwapCount = 0
		n.PC = PCUndoClean
		add("undo: check from + record undone + open", false, n)

	case PCUndoClean:
		// Record now says undo is complete (!OpActive); safe to remove work dirs.
		n := s
		n.CopyDB = DBNone
		n.OriginalDB = DBNone
		n.OriginalWAL = WALNone
		n.PC = PCServing
		add("undo: clean work dirs", false, n)
	}

	return out
}
