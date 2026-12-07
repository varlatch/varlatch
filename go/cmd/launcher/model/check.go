// SPDX-License-Identifier: AGPL-3.0-or-later

package model

import (
	"fmt"
	"strings"
)

// Invariant checks all state invariants in every reachable state s:
//
//   - (a) schema-match: whenever a release is serving (not held), it opens a
//     database whose schema it accepts: never `from` (V1) on an upgraded DB
//     (DBV2) or `to` (V2) on an old DB (DBV1).
//   - (c) no-double-swap: a swap is never run twice for one operation.
func Invariant(s State) string {
	if s.Serving != RelNone && !s.Held {
		if !relAcceptsDB(s.Serving, s.LiveDB, s.LiveWAL) {
			return fmt.Sprintf("invariant (a) schema-match: serving %s on live DB=%s WAL=%s", relName(s.Serving), dbName(s.LiveDB), walName(s.LiveWAL))
		}
		if s.Serving != s.Current {
			return fmt.Sprintf("invariant (a) serving-current-mismatch: serving %s while record current=%s", relName(s.Serving), relName(s.Current))
		}
	}
	if s.SwapCount > 1 {
		return fmt.Sprintf("invariant (c) no-double-swap: swap ran %d times for op %d", s.SwapCount, s.OpID)
	}
	return ""
}

// TransitionInvariant checks invariants over each step (s -> next):
//
//   - (b) original-preserved: the launcher never removes original/ before the
//     record says undo is complete (!OpActive) or commit cleanup is reached
//     (PhaseCommitted).
//   - (d) single-commit-write: current, previous, and floor change ONLY in the
//     single transition that moves phase to PhaseCommitted.
//   - (e) no-duplicate-op-id: one operation id never runs twice.
func TransitionInvariant(s State, t Labeled) string {
	next := t.To

	// (b) original-preserved (for launcher steps; hostile deletion is checked via safe blocking)
	if !t.Hostile && s.OpActive && s.SwapIntent && s.Phase != PhaseCommitted && s.OriginalDB != DBNone && next.OriginalDB == DBNone {
		return fmt.Sprintf("invariant (b) original-preserved: %q removed original/ at phase %s before commit or undo end", t.Label, phaseName(s.Phase))
	}

	// (d) single-commit-write
	metaChanged := next.Current != s.Current || next.Previous != s.Previous || next.Floor != s.Floor
	if metaChanged {
		if !(s.OpActive && s.Phase == PhaseHeld && next.Phase == PhaseCommitted && next.Current == s.OpTo && next.Previous == s.Current) {
			return fmt.Sprintf("invariant (d) single-commit-write: current/previous/floor changed on %q (%s -> %s)", t.Label, phaseName(s.Phase), phaseName(next.Phase))
		}
	}

	// (e) no-duplicate-op-id
	if !s.OpActive && next.OpActive && s.opSeen(next.OpID) {
		return fmt.Sprintf("invariant (e) no-duplicate-op-id: operation id %d started again", next.OpID)
	}

	return ""
}

// launcherStep picks one deterministic non-hostile launcher step to test
// progress once crashes and hostile faults stop.
func launcherStep(s State, o Options) (State, bool) {
	for _, t := range Succ(s, o) {
		if t.Hostile {
			continue
		}
		// Skip starting a brand-new operation from steady-state serving when
		// checking that an in-flight operation finishes.
		if s.PC == PCServing {
			return s, false
		}
		return t.To, true
	}
	return s, false
}

// Progress checks that from any reachable state, with crashes and hostile
// faults stopped, every in-flight operation terminates in bounded steps in
// either committed-and-serving, undone-and-serving, or (only when a hostile
// writer destroyed original/) safely blocked with no child serving.
func Progress(s State, o Options) string {
	cur := s
	for steps := 0; steps < 40; steps++ {
		if cur.PC == PCServing && !cur.OpActive && cur.Serving == cur.Current {
			if inv := Invariant(cur); inv != "" {
				return "progress end state: " + inv
			}
			return ""
		}
		if cur.PC == PCBlocked {
			if cur.Serving != RelNone {
				return "progress: blocked state still has serving child"
			}
			if !cur.HostileDestroyedOrig {
				return fmt.Sprintf("progress: unexpected blocked state without hostile original/ deletion (%s)", Describe(cur))
			}
			return ""
		}
		next, ok := launcherStep(cur, o)
		if !ok {
			return fmt.Sprintf("progress: stuck at %s", Describe(cur))
		}
		cur = next
	}
	return fmt.Sprintf("progress: did not terminate in 40 steps (at %s)", Describe(cur))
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
			t = append(t, fmt.Sprintf("%-44s -> %s", extraLabel, Describe(*extraState)))
		}
		for s != start {
			p := seen[s]
			t = append(t, fmt.Sprintf("%-44s -> %s", p.label, Describe(s)))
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
	return [...]string{"-", "DBV1", "DBV2", "Partial"}[d]
}

func walName(w WALState) string {
	return [...]string{"-", "WALV1", "BadWAL"}[w]
}

func phaseName(p Phase) string {
	names := [...]string{
		"none", "claimed", "verified", "stopping", "stopped",
		"backed-up", "copied", "kept", "swap-intent", "swapped",
		"held", "committed", "undoing", "putting-back", "put-back",
		"undo-held", "undo-blocked",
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
	if s.UndoneV2 {
		b.WriteString(" undone={V2}")
	}
	fmt.Fprintf(&b, "] data[live=%s/%s copy=%s orig=%s/%s] proc[pc=%d srv=%s held=%v]",
		dbName(s.LiveDB), walName(s.LiveWAL), dbName(s.CopyDB), dbName(s.OriginalDB), walName(s.OriginalWAL),
		s.PC, relName(s.Serving), s.Held)
	return b.String()
}
