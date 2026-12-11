// SPDX-License-Identifier: AGPL-3.0-or-later

package watcher

import (
	"context"
	"encoding/json"
	"path/filepath"
	"regexp"

	"github.com/varlatch/varlatch/go/lib/backup"
	"github.com/varlatch/varlatch/go/lib/watch"
	"github.com/varlatch/varlatch/go/server/outbound"
)

// The watcher's installation-level audit events (ADR-0072 Decision 7), one
// per real transition: no Organization, no actor, never a credential, a code
// or the endpoint.
const (
	// EventPaired: a Watcher Credential is in use that was not before
	// (pair, or a re-pair); metadata generation.
	EventPaired = "installation.watcher_paired"
	// EventUnpaired: the watcher was turned off (unpair).
	EventUnpaired = "installation.watcher_unpaired"
	// EventPairAgain: the watcher service ended the credential; metadata
	// code (REPAIR_NEEDED, INVALID_CREDENTIAL or CREDENTIAL_REVOKED).
	EventPairAgain = "installation.watcher_pair_again"
	// EventWatched, EventSuspended and EventUnwatched: the coverage
	// became watched, suspended or not watched; metadata from (the last
	// recorded coverage, "" for none) and reason.
	EventWatched   = "installation.watcher_watched"
	EventSuspended = "installation.watcher_suspended"
	EventUnwatched = "installation.watcher_unwatched"
)

// EventTypes are the watcher's audit event types, sorted.
var EventTypes = []string{EventPairAgain, EventPaired, EventSuspended, EventUnpaired, EventUnwatched, EventWatched}

// Event is one audit event the watcher asks for.
type Event struct {
	Type string
	// Meta are its metadata, in order.
	Meta []Meta
}

// Meta is one metadata member.
type Meta struct {
	Key   string
	Value any
}

// AuditFileName is the checkpoint of what the audit log was told, in
// the data directory: a restart, or a state that comes back to what was
// recorded, records nothing again.
const AuditFileName = "watcher-audit.json"

// auditRecord is what the audit log was told.
type auditRecord struct {
	// Paired is the fingerprint of the credential last recorded as
	// paired, "" for none (unpaired, or never).
	Paired string `json:"paired"`
	// PairAgain is the code last recorded, "" for none.
	PairAgain string `json:"pairAgain"`
	// Coverage is the coverage last recorded, "" for none since the
	// last pairing.
	Coverage Coverage `json:"coverage"`
}

// fingerprintPattern is a credential's fingerprint (Credential.fingerprint).
var fingerprintPattern = regexp.MustCompile(`^[0-9a-f]{16}$`)

// pairAgainCode is whether c is one of the codes that end a credential.
func pairAgainCode(c string) bool {
	switch watch.Code(c) {
	case watch.RepairNeeded, watch.InvalidCredential, watch.CredentialRevoked:
		return true
	}
	return false
}

// valid is whether every field holds one of its own values: a damaged or
// miswritten record never reaches an audit event, doctor or the health
// response.
func (r auditRecord) valid() bool {
	switch r.Coverage {
	case "", CoverageUnknown, CoverageWatched, CoverageSuspended, CoverageNotWatched:
	default:
		return false
	}
	return (r.Paired == "" || fingerprintPattern.MatchString(r.Paired)) && (r.PairAgain == "" || pairAgainCode(r.PairAgain))
}

// readAudit reads the checkpoint; a missing, unreadable or invalid one is
// an empty record, its content never echoed.
func readAudit(dir string) auditRecord {
	var r auditRecord
	raw, err := backup.ReadTrustedFile(filepath.Join(dir, AuditFileName), maxFileBytes)
	if err != nil || raw == nil || decodeExact(raw, &r) != nil || !r.valid() {
		return auditRecord{}
	}
	return r
}

func writeAudit(dir string, r auditRecord) error {
	b, _ := json.Marshal(r)
	return backup.WriteFileIn(filepath.Join(dir, AuditFileName), b, 0o600, -1, -1)
}

// observed is what observe compares with the record: taken under mu.
type observed struct {
	on          bool
	fingerprint string
	generation  int64
	pairAgain   string
	coverage    Coverage
	why         string
}

// step is one transition: its event (nil when only the record changes)
// and the record after it.
type step struct {
	event *Event
	after auditRecord
}

// transitions are the steps that take the record from r to o, in order.
// A coverage of unknown records nothing (it is the state after a pairing
// or a start, which the paired event or nothing at all stands for), so a
// restart that comes back to what was recorded records nothing.
func transitions(r auditRecord, o observed) []step {
	var steps []step
	add := func(e *Event, next auditRecord) {
		steps = append(steps, step{event: e, after: next})
		r = next
	}
	switch {
	case !o.on:
		if r.Paired != "" {
			add(&Event{Type: EventUnpaired}, auditRecord{})
		} else if r != (auditRecord{}) {
			add(nil, auditRecord{})
		}
		return steps
	case o.fingerprint != "" && o.fingerprint != r.Paired:
		add(&Event{Type: EventPaired, Meta: []Meta{{"generation", o.generation}}}, auditRecord{Paired: o.fingerprint})
	}
	if o.fingerprint == "" || o.fingerprint != r.Paired {
		// No usable credential: no pairing to speak of yet.
		return steps
	}
	if o.pairAgain != r.PairAgain {
		next := r
		next.PairAgain = o.pairAgain
		if o.pairAgain != "" {
			// The pair-again event says "not watched" with its reason.
			next.Coverage = CoverageNotWatched
			add(&Event{Type: EventPairAgain, Meta: []Meta{{"code", o.pairAgain}}}, next)
		} else {
			add(nil, next)
		}
	}
	if o.coverage == CoverageUnknown || o.coverage == r.Coverage {
		return steps
	}
	typ := map[Coverage]string{CoverageWatched: EventWatched, CoverageSuspended: EventSuspended, CoverageNotWatched: EventUnwatched}[o.coverage]
	next := r
	next.Coverage = o.coverage
	add(&Event{Type: typ, Meta: []Meta{{"from", string(r.Coverage)}, {"reason", o.why}}}, next)
	return steps
}

// observe records the transitions since the last turn, when the daemon gave
// Options.Record:
//   - new transitions are queued after the pending ones, computed from the
//     record the queue leads to, never over it: a transition whose event
//     could not be recorded is kept until it is, whatever came after;
//   - each step leaves the queue once its event committed, and the
//     checkpoint is written after it: a crash between the two records
//     that one event again at the next start (at least once, never lost
//     in a running varlatchd);
//   - a checkpoint that could not be written is written first at the next
//     turn, whether or not anything changed, and nothing more is
//     recorded until it is: the file only advances on a successful
//     write.
func (s *Service) observe(ctx context.Context) {
	if s.o.Record == nil || s.o.StateDir == "" {
		return
	}
	s.auditMu.Lock()
	defer s.auditMu.Unlock()
	s.mu.Lock()
	o := observed{on: s.cfg != nil, fingerprint: s.st.fingerprint, generation: s.st.generation, pairAgain: string(s.st.pairAgain)}
	o.coverage, o.why = s.coverage()
	s.mu.Unlock()
	if !s.auditLoaded {
		r := readAudit(s.o.StateDir)
		s.committed, s.checkpoint, s.auditLoaded = r, r, true
	}
	lead := s.committed
	if n := len(s.pending); n > 0 {
		lead = s.pending[n-1].after
	}
	s.pending = append(s.pending, transitions(lead, o)...)
	if !s.flushAudit() {
		return
	}
	for len(s.pending) > 0 {
		st := s.pending[0]
		if st.event != nil {
			if err := s.o.Record(ctx, *st.event); err != nil {
				s.o.Log.Warn("watcher: the audit event could not be recorded; it is tried again", "purpose", outbound.Watcher, "type", st.event.Type, "error", err)
				return
			}
		}
		s.pending = s.pending[1:]
		s.committed = st.after
		if !s.flushAudit() {
			return
		}
	}
}

// flushAudit writes the checkpoint when it is behind what was recorded;
// false when it could not be written (tried again at the next turn).
// Called with auditMu held.
func (s *Service) flushAudit() bool {
	if s.checkpoint == s.committed {
		return true
	}
	if err := writeAudit(s.o.StateDir, s.committed); err != nil {
		s.o.Log.Warn("watcher: the audit checkpoint could not be written; it is tried again", "purpose", outbound.Watcher, "error", err)
		return false
	}
	s.checkpoint = s.committed
	return true
}
