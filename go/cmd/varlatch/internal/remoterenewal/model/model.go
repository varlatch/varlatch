// SPDX-License-Identifier: Apache-2.0

// Package model is an explicit-state model of ADR-0074's machine-side
// recovery: the CLI's store entry, its journal (outstanding renewal and
// pending chain end) and the machine key, against the server's view of
// one chain with a source credential S and one renewal candidate C.
//
// Every CLI step that the ADR performs under the lock, or as one server
// call, is one atomic transition. A crash may happen between any two of
// them; environment events (approval, expiry, revokes, leaked bearers,
// an older CLI overwriting the store) may happen at any point too.
// Check explores every reachable state breadth first and tests the
// invariants in check.go.
//
// This is ADR-0074's model (its docs/adr/0074-model), kept next to the
// CLI's state machine (the parent package) as the ADR's Slices item 3
// asks: model.go, check.go and model_test.go are the ADR's files with
// only this paragraph and the license line added; replay.go is the
// helper the parent package's trace tests use. When the state machine
// changes, change the model with it, and both tests with them.
package model

// Tok is a token the store or a record can hold.
type Tok uint8

const (
	TokNone Tok = iota
	TokS        // the source credential
	TokC        // the candidate / successor
	TokO        // an unrelated newer sign-in
)

// Req is the renewal request's server state.
type Req uint8

const (
	ReqNone Req = iota
	ReqPending
	ReqApproved
	ReqClosed // denied, expired, cancelled, capped or refused
)

// St is a status answer (Decision 2) as the CLI saw it.
type St uint8

const (
	StUnknown St = iota
	StPending
	StClosed
	StInstallable
	StApprovedActivated
	StChainEnded
	StLapsed
)

// PC is where the one CLI process is.
type PC uint8

const (
	PCIdle PC = iota
	PCEndCheck
	PCEndCall
	PCResume
	PCApply
	PCActivate
	PCClearAfterActivate
	PCStatus2
	PCApply2
	PCLogoutStore // record written, store not yet changed
)

// Bits for bearer sets.
const (
	BS uint8 = 1 << iota
	BC
)

// State is one global state. It is comparable, so it keys the visited set.
type State struct {
	// Server.
	Req                      Req
	CAct, CExp, CRev         bool
	SExp, SGrace, SSup, SRev bool

	// Machine, durable.
	Store     Tok
	JR        bool // outstanding renewal (holds S's entry and C)
	Rec       bool // pending chain end
	RecBearer uint8
	RecRenew  bool // the record kept the renewal it cleared
	Key       bool

	// Machine, in memory (lost on a crash).
	PC          PC
	St          St
	LogoutStore Tok // what the logout or sign-in writes at PCLogoutStore
}

// Options switch individual ADR rules off, to show the checker catches
// the failures earlier review rounds found.
type Options struct {
	NoRestoreOnDrop bool // round 11 P1-1: dropping an end record loses the renewal
	NoStep6Install  bool // round 10 P1-2: step 6 drops an activated successor
	NoExpiryCap     bool // round 9/10: approval does not cap the source
	SplitLogoutLock bool // Amendment 1 (TLA+ C4): logout releases the lock between record and store writes
}

// Initial is an enrolled machine on S, nothing outstanding.
func Initial() State {
	return State{Store: TokS, Key: true}
}

func (s State) sCanAsk() bool { return !s.SRev && !s.SSup && !s.SGrace }

func (s State) status() St {
	switch s.Req {
	case ReqNone:
		return StUnknown
	case ReqPending:
		return StPending
	case ReqClosed:
		if s.SRev {
			return StChainEnded
		}
		return StClosed
	}
	switch {
	case s.CRev:
		return StChainEnded
	case !s.CAct && s.CExp:
		return StLapsed
	case s.CAct:
		return StApprovedActivated
	}
	return StInstallable
}

func (s State) cUsable() bool { return s.Req == ReqApproved && !s.CRev && !s.CExp }

func (s State) chainToken(t Tok) bool { return t == TokS || t == TokC }

// endRoute applies Decision 10's end route to the presented bearers and
// returns the answer: "unknown", "not-tip" or "ended".
func (s *State) endRoute(bearers uint8) string {
	matched := bearers & BS
	if s.Req == ReqApproved {
		matched |= bearers & BC
	}
	if matched == 0 {
		return "unknown"
	}
	tip := BS
	if s.Req == ReqApproved {
		tip = BC
	}
	if matched&tip != 0 {
		s.SRev = true
		if s.Req == ReqApproved {
			s.CRev = true
		}
		if s.Req == ReqPending {
			s.Req = ReqClosed
		}
	} else {
		if matched&BS != 0 {
			s.SRev = true
		}
		if matched&BC != 0 {
			s.CRev = true
		}
	}
	if !s.SRev || (s.Req == ReqApproved && !s.CRev) {
		return "not-tip"
	}
	return "ended"
}

func (s *State) recordEnd(bearers uint8, keepRenewal bool) {
	if s.Rec {
		s.RecBearer |= bearers
		s.RecRenew = s.RecRenew || keepRenewal
	} else {
		s.Rec, s.RecBearer, s.RecRenew = true, bearers, keepRenewal
	}
}

// Succ returns every successor of s with a label.
func Succ(s State, o Options) []Labeled {
	var out []Labeled
	add := func(label string, n State) { out = append(out, Labeled{label, n}) }

	// Environment.
	if s.Req == ReqPending && s.sCanAsk() {
		n := s
		n.Req = ReqApproved
		add("approve", n)
	}
	if s.Req == ReqPending {
		n := s
		n.Req = ReqClosed
		add("deny/expire request", n)
	}
	if s.Req == ReqApproved && !s.CExp {
		n := s
		n.CExp = true
		if !o.NoExpiryCap {
			n.SExp = true
		}
		add("successor expires", n)
	}
	if !s.SExp {
		n := s
		n.SExp = true
		add("source expires", n)
	}
	if s.SExp && !s.SGrace {
		n := s
		n.SGrace = true
		add("source grace ends", n)
	}
	if !s.SRev || (s.Req == ReqApproved && !s.CRev) {
		n := s
		n.SRev = true
		if n.Req == ReqApproved {
			n.CRev = true
		}
		if n.Req == ReqPending {
			n.Req = ReqClosed
		}
		add("dashboard revoke", n)
	}
	if !s.SRev {
		n := s
		n.endRoute(BS)
		add("leaked source calls end", n)
	}
	// An older CLI (Decision 5, "Older writers") overwriting the
	// successor with the source. The ADR promises recovery only while the
	// renewal is outstanding; afterwards it accepts the overwrite as an
	// availability failure, so the event is limited to that window.
	if s.Store == TokC && s.JR {
		n := s
		n.Store = TokS
		add("older writer restores source", n)
	}
	if s.PC != PCIdle {
		n := s
		n.PC, n.St, n.LogoutStore = PCIdle, 0, TokNone
		add("crash", n)
	}
	// A second CLI process (the desktop app's `session cleanup`) runs the
	// commit condition and, if it passes, the end call. It needs the lock,
	// which logout holds from its record write through its store write
	// (Amendment 1).
	lockHeld := s.PC == PCLogoutStore && !o.SplitLogoutLock
	if s.Rec && !lockHeld {
		n := s
		if s.chainToken(s.Store) {
			n.Rec, n.RecBearer = false, 0
			if s.RecRenew && !o.NoRestoreOnDrop {
				n.JR = true
			}
			n.RecRenew = false
		} else if n.endRoute(s.RecBearer) != "not-tip" {
			n.Rec, n.RecBearer, n.RecRenew = false, 0, false
			n.Key = false
		}
		add("second process: cleanup", n)
	}

	// CLI commands start only when idle.
	if s.PC == PCIdle {
		if !s.JR && !s.Rec && s.Store == TokS && s.Key && s.Req == ReqNone && s.sCanAsk() {
			n := s
			n.JR = true
			n.PC = PCEndCheck
			add("renew: write journal", n)
		}
		n := s
		n.PC = PCEndCheck
		add("contact", n)
		if s.chainToken(s.Store) {
			for _, to := range []Tok{TokNone, TokO} {
				n := s
				b := uint8(0)
				if s.Store == TokS {
					b |= BS
				} else {
					b |= BC
				}
				keep := false
				if s.JR {
					b |= BS | BC
					keep = true
					n.JR = false
				}
				n.recordEnd(b, keep)
				n.PC = PCLogoutStore
				n.LogoutStore = to
				label := "logout: write record"
				if to == TokO {
					label = "sign-in: write record"
				}
				add(label, n)
			}
		}
		return out
	}

	n := s
	switch s.PC {
	case PCLogoutStore:
		n.Store = s.LogoutStore
		n.LogoutStore = TokNone
		n.PC = PCEndCheck
		add("logout/sign-in: write store", n)
	case PCEndCheck:
		switch {
		case !s.Rec:
			n.PC = PCResume
		case s.chainToken(s.Store):
			n.Rec, n.RecBearer = false, 0
			if s.RecRenew && !o.NoRestoreOnDrop {
				n.JR = true
			}
			n.RecRenew = false
			n.PC = PCResume
		default:
			n.PC = PCEndCall
		}
		add("end: commit check", n)
	case PCEndCall:
		ans := n.endRoute(s.RecBearer)
		if ans != "not-tip" {
			n.Rec, n.RecBearer, n.RecRenew = false, 0, false
			n.Key = false
		}
		n.PC = PCResume
		add("end: call ("+ans+")", n)
	case PCResume:
		switch {
		case !s.JR:
			n.PC = PCIdle
		case s.Store == TokC:
			n.PC = PCActivate
		default:
			n.St = s.status()
			n.PC = PCApply
		}
		add("resume: read status", n)
	case PCApply:
		n.PC = PCIdle
		switch s.St {
		case StUnknown:
			if s.sCanAsk() {
				if n.Req == ReqNone {
					n.Req = ReqPending
				}
			} else {
				n.JR = false
			}
		case StPending:
		case StClosed:
			n.JR = false
		case StInstallable:
			if s.Store == TokS {
				n.Store = TokC
				n.PC = PCActivate
			} else {
				n.recordEnd(BS|BC, false)
				n.JR = false
			}
		case StChainEnded, StLapsed:
			if s.chainToken(s.Store) {
				n.Store = TokNone
			}
			n.Key = false
			n.JR = false
		case StApprovedActivated:
			switch {
			case o.NoStep6Install:
				n.JR = false
			case s.Store == TokS:
				n.Store = TokC
				n.JR = false
			case s.Store == TokC:
				n.JR = false
			default:
				n.recordEnd(BS|BC, false)
				n.JR = false
			}
		}
		n.St = 0
		add("resume: apply", n)
	case PCActivate:
		if s.cUsable() {
			n.CAct = true
			n.SSup = true
			n.PC = PCClearAfterActivate
			add("activate: ok", n)
		} else {
			n.PC = PCStatus2
			add("activate: 401", n)
		}
	case PCClearAfterActivate:
		// Under the lock: an older writer may have put the source back.
		if s.Store == TokS {
			n.Store = TokC
		}
		n.JR = false
		n.PC = PCIdle
		add("activate: clear renewal", n)
	case PCStatus2:
		n.St = s.status()
		n.PC = PCApply2
		add("activate: read status", n)
	case PCApply2:
		n.PC = PCIdle
		if s.Store == TokS {
			// An older writer put the source back: reinstall the successor.
			n.Store = TokC
			s.Store = TokC
		}
		if s.Store != TokC {
			n.recordEnd(BS|BC, false)
			n.JR = false
		} else {
			switch s.St {
			case StChainEnded, StLapsed:
				n.Store = TokNone
				n.Key = false
				n.JR = false
			case StApprovedActivated:
				n.JR = false
			}
		}
		n.St = 0
		add("activate: apply", n)
	}
	return out
}

// Labeled is a transition.
type Labeled struct {
	Label string
	To    State
}
