// SPDX-License-Identifier: Apache-2.0

package model

import (
	"fmt"
	"strings"
)

var envLabels = map[string]bool{
	"approve": true, "deny/expire request": true, "successor expires": true,
	"source expires": true, "source grace ends": true, "dashboard revoke": true,
	"leaked source calls end": true, "older writer restores source": true,
	"crash": true, "second process: cleanup": true,
}

// valueS: the source still authenticates, or can still be renewed.
func (s State) valueS() bool {
	return !s.SRev && !s.SSup &&
		(!s.SExp || (!s.SGrace && (s.Req == ReqNone || s.Req == ReqPending)))
}

// valueC: the successor authenticates, or was used and can renew within
// its grace window.
func (s State) valueC() bool {
	return s.Req == ReqApproved && !s.CRev && (!s.CExp || s.CAct)
}

func (s State) heldS() bool {
	return s.Store == TokS || s.JR || (s.Rec && s.RecBearer&BS != 0)
}

func (s State) heldC() bool {
	return s.Store == TokC || s.JR || (s.Rec && s.RecBearer&BC != 0)
}

// Invariant returns "" or the name of the broken invariant.
//
//   - held: a credential the server still accepts (or that can still
//     renew) is held durably by the machine: in the store, in the
//     outstanding renewal, or in a pending chain end that will end it.
//     Otherwise the machine has lost a live session it can neither use
//     nor end.
//   - key: an outstanding renewal always has the machine key it needs
//     for status reads.
func Invariant(s State) string {
	if s.valueS() && !s.heldS() {
		return "held(S)"
	}
	if s.valueC() && !s.heldC() {
		return "held(C)"
	}
	if s.JR && !s.Key {
		return "key"
	}
	return ""
}

// cliStep runs the CLI process one step with the environment frozen.
func cliStep(s State, o Options) (State, bool) {
	for _, t := range Succ(s, o) {
		if !envLabels[t.Label] {
			return t.To, true
		}
	}
	return s, false
}

// Progress: from an idle state, with the environment frozen and no
// crash, a few ordinary contacts finish the outstanding renewal (unless
// the request is still pending) and the pending chain end (unless the
// server answers not-tip, which tells the person to use the dashboard).
func Progress(s State, o Options) string {
	if s.PC != PCIdle {
		return ""
	}
	cur := s
	for i := 0; i < 6; i++ {
		cur.PC = PCEndCheck
		for steps := 0; cur.PC != PCIdle; steps++ {
			next, ok := cliStep(cur, o)
			if !ok || steps > 50 {
				return "stuck CLI step"
			}
			cur = next
		}
	}
	if cur.JR && cur.Req != ReqPending {
		return "renewal never finishes"
	}
	if cur.Rec {
		probe := cur
		if probe.endRoute(cur.RecBearer) != "not-tip" {
			return "chain end never finishes"
		}
	}
	if inv := Invariant(cur); inv != "" {
		return "after contacts: " + inv
	}
	return ""
}

// Result of a check.
type Result struct {
	States    int
	Violation string
	Trace     []string
}

// Check explores every reachable state from Initial.
func Check(o Options) Result {
	type parent struct {
		from  State
		label string
	}
	start := Initial()
	seen := map[State]parent{start: {}}
	queue := []State{start}
	trace := func(s State) []string {
		var t []string
		for s != start {
			p := seen[s]
			t = append(t, fmt.Sprintf("%-32s -> %s", p.label, Describe(s)))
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
			return Result{len(seen), v, trace(s)}
		}
		if v := Progress(s, o); v != "" {
			return Result{len(seen), v, trace(s)}
		}
		for _, t := range Succ(s, o) {
			if _, ok := seen[t.To]; !ok {
				seen[t.To] = parent{s, t.Label}
				queue = append(queue, t.To)
			}
		}
	}
	return Result{States: len(seen)}
}

// Describe prints a state compactly.
func Describe(s State) string {
	var b strings.Builder
	req := [...]string{"none", "pending", "approved", "closed"}[s.Req]
	fmt.Fprintf(&b, "server[req=%s", req)
	for _, f := range []struct {
		on   bool
		name string
	}{{s.CAct, "C.act"}, {s.CExp, "C.exp"}, {s.CRev, "C.rev"}, {s.SExp, "S.exp"},
		{s.SGrace, "S.graceOver"}, {s.SSup, "S.sup"}, {s.SRev, "S.rev"}} {
		if f.on {
			b.WriteString(" " + f.name)
		}
	}
	tok := [...]string{"-", "S", "C", "O"}
	fmt.Fprintf(&b, "] machine[store=%s", tok[s.Store])
	if s.JR {
		b.WriteString(" renewal")
	}
	if s.Rec {
		fmt.Fprintf(&b, " endRecord{S:%v C:%v keepsRenewal:%v}", s.RecBearer&BS != 0, s.RecBearer&BC != 0, s.RecRenew)
	}
	if s.Key {
		b.WriteString(" key")
	}
	fmt.Fprintf(&b, " pc=%d]", s.PC)
	return b.String()
}
