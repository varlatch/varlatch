// SPDX-License-Identifier: Apache-2.0

// Package remoterenewal is the machine side of ADR-0074 (renewing a
// machine's session from the phone): the machine key and its enrollment,
// the journal with the outstanding renewal and the pending chain ends,
// and the resume protocol of Decision 5 with Decision 10's commit
// condition. Every change to credentials.json and to these files happens
// with the CLI lock held (clientctx.WithCredentialsLock).
//
// The state machine follows the explicit-state model in model/ (a copy of
// the ADR's docs/adr/0074-model/): each locked step here is one of its
// transitions, and model_trace_test.go replays the model's interesting
// traces against this code with a fake server.
package remoterenewal

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"slices"
	"time"

	"github.com/varlatch/varlatch/go/cmd/varlatch/internal/clientctx"
	"github.com/varlatch/varlatch/go/lib/jsjson"
)

// Machine is one server's machine side.
type Machine struct {
	Env    clientctx.Env
	Server string
	API    Server
	// Now is the clock (time.Now when nil).
	Now func() time.Time
	// Hostname is the machine's host name (os.Hostname when nil).
	Hostname func() (string, error)
	// Random is the random source (crypto/rand when nil).
	Random io.Reader
	// Crash, when set, is called at each named crash point between two
	// durable steps; an error stops the step there, as a crash would.
	Crash func(point string) error
}

// Crash points, named for the tests.
const (
	CrashAfterRecord        = "after-record"         // logout or sign-in: the record written, the store not yet
	CrashAfterStart         = "after-start"          // renew: the journal written, nothing sent
	CrashAfterInstall       = "after-install"        // step 4: the store holds the candidate, not activated
	CrashAfterActivate      = "after-activate"       // step 5: activated on the server, the journal not cleared
	CrashAfterEndCheck      = "after-end-check"      // the commit condition passed, the end not called
	CrashAfterEndCall       = "after-end-call"       // the end route answered, the record not cleared
	CrashAfterStatus        = "after-status"         // a status read, nothing applied
	CrashAfterStagedWritten = "after-staged-written" // enable: the staged key written, nothing sent
	CrashBeforeChainOver    = "before-chain-over"    // chain-ended or lapsed: nothing of it written yet
	CrashAfterChainOver     = "after-chain-over"     // chain-ended or lapsed: the journal cleared, the key not yet deleted
)

func (m *Machine) now() time.Time {
	if m.Now != nil {
		return m.Now()
	}
	return time.Now()
}

func (m *Machine) nowISO() string { return m.now().UTC().Format("2006-01-02T15:04:05.000Z") }

func (m *Machine) random(n int) (string, error) {
	r := m.Random
	if r == nil {
		r = rand.Reader
	}
	b := make([]byte, n)
	if _, err := io.ReadFull(r, b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

func (m *Machine) crash(point string) error {
	if m.Crash != nil {
		return m.Crash(point)
	}
	return nil
}

func (m *Machine) files() Files { return FilesOf(m.Env, m.Server) }

// step is one locked step: the store, the journal as read under the lock,
// and the key files. fn says whether to write the journal back.
type step struct {
	l     *clientctx.Locked
	j     *Journal
	files Files
	m     *Machine
	// then runs, still under the lock, once the journal is written
	// durably: what may only happen after it, such as deleting a key the
	// journal no longer needs (a crash in between leaves a key nothing
	// uses, never a renewal or record without its key).
	then []func() error
}

// afterJournal adds an action to run once the journal is written.
func (s *step) afterJournal(fn func() error) { s.then = append(s.then, fn) }

func (m *Machine) locked(fn func(s *step) (bool, error)) error {
	return clientctx.WithCredentialsLock(m.Env, func(l *clientctx.Locked) error {
		files := m.files()
		j, err := files.Journal()
		if err != nil {
			return err
		}
		s := &step{l: l, j: j, files: files, m: m}
		write, err := fn(s)
		if err != nil {
			return err
		}
		if write {
			if err := files.WriteJournal(j); err != nil {
				return err
			}
		}
		for _, then := range s.then {
			if err := then(); err != nil {
				return err
			}
		}
		return nil
	})
}

// deleteChainKeyAfter deletes the chain's key once the journal no longer
// holds anything of the chain (CrashAfterChainOver between the two).
func (s *step) deleteChainKeyAfter(chainID string) {
	s.afterJournal(func() error {
		if err := s.m.crash(CrashAfterChainOver); err != nil {
			return err
		}
		return s.files.DeleteKeyOf(chainID, "")
	})
}

// token is the store's token for the server.
func (s *step) token() (string, error) { return s.l.Token(s.m.Server) }

// entry is the store's entry for the server as an object, nil when none.
func (s *step) entry() (jsjson.Object, error) {
	e, err := s.l.Load(s.m.Server)
	if err != nil {
		return nil, err
	}
	o, _ := e.(jsjson.Object)
	return o, nil
}

// successorEntry is the store entry that holds the successor: the source's
// entry with the candidate's token and the new credential's id, issuedAt
// and expiresAt (Decision 5, step 4); signInMethod and the name are kept.
func successorEntry(r *Renewal, c *Successor) (jsjson.Object, error) {
	parsed, err := jsjson.Parse(r.Source)
	if err != nil {
		return nil, err
	}
	src, _ := parsed.(jsjson.Object)
	e := jsjson.Object{}
	for _, m := range src {
		e = e.Set(m.Key, m.Value)
	}
	e = e.Set("token", r.Candidate)
	if c != nil {
		e = e.Set("issuedAt", c.IssuedAt).Set("expiresAt", c.ExpiresAt).Set("credentialId", c.ID)
	}
	return e, nil
}

// install writes the successor into the store.
func (s *step) install(r *Renewal) error {
	e, err := successorEntry(r, r.Successor)
	if err != nil {
		return err
	}
	return s.l.Save(s.m.Server, e)
}

// clearRenewal clears the outstanding renewal, recording its outcome for
// its source (Decision 5: every branch that clears a renewal records it).
func (s *step) clearRenewal(outcome, rule string) {
	r := s.j.Renewal
	s.j.Renewal = nil
	if r == nil {
		return
	}
	if id := r.sourceField("credentialId"); id != "" {
		if s.j.History == nil {
			s.j.History = map[string]Outcome{}
		}
		s.j.History[id] = Outcome{Outcome: outcome, At: s.m.nowISO(), Rule: rule}
	}
}

// complete clears a finished renewal and names the successor in the key
// file, so `enrolled` follows the chain's current credential.
func (s *step) complete() error {
	r := s.j.Renewal
	s.clearRenewal(OutcomeApproved, "")
	s.j.RetryAfter = ""
	if r == nil || r.Successor == nil {
		return nil
	}
	k, err := s.files.Key()
	if err != nil || k == nil || k.ChainID != r.ChainID {
		return err
	}
	k.CredentialID = r.Successor.ID
	return s.files.WriteKey(k)
}

// recordEnd adds a pending chain end, merged with one for the same chain:
// the model's recordEnd.
func (j *Journal) recordEnd(e ChainEnd) {
	e.Bearers = compact(e.Bearers)
	for i := range j.ChainEnds {
		c := &j.ChainEnds[i]
		if e.ChainID != "" && c.ChainID == e.ChainID || e.EnrollmentOperationID != "" && c.EnrollmentOperationID == e.EnrollmentOperationID {
			c.Bearers = compact(append(c.Bearers, e.Bearers...))
			if c.Renewal == nil {
				c.Renewal = e.Renewal
			}
			if c.EnrollmentOperationID == "" {
				c.EnrollmentOperationID = e.EnrollmentOperationID
			}
			if e.LastExpiry > c.LastExpiry {
				c.LastExpiry = e.LastExpiry
			}
			return
		}
	}
	j.ChainEnds = append(j.ChainEnds, e)
}

func compact(list []string) []string {
	var out []string
	for _, t := range list {
		if t != "" && !slices.Contains(out, t) {
			out = append(out, t)
		}
	}
	return out
}

// recordRenewalEnd records a chain end for the outstanding renewal's chain
// with its saved source and its candidate as bearers, and clears it
// (steps 4, 5 and 6 when the store holds something else).
func (s *step) recordRenewalEnd() {
	r := s.j.Renewal
	if r == nil {
		return
	}
	s.j.recordEnd(ChainEnd{
		ChainID: r.ChainID, Bearers: []string{r.Candidate, r.SourceToken()}, LastExpiry: lastExpiry(r),
	})
	s.clearRenewal(OutcomeReplaced, "")
}

func lastExpiry(r *Renewal) string {
	e := r.sourceField("expiresAt")
	if r.Successor != nil && r.Successor.ExpiresAt > e {
		e = r.Successor.ExpiresAt
	}
	return e
}

// Outcomes a cleared renewal records (lastOutcome) and Resume reports.
const (
	OutcomeNone        = ""
	OutcomePending     = "pending"
	OutcomeApproved    = "approved"
	OutcomeDenied      = "denied"
	OutcomeExpired     = "expired"
	OutcomeCancelled   = "cancelled"
	OutcomeCapped      = "capped"
	OutcomeRefused     = "refused"
	OutcomeChainEnded  = "chain-ended"
	OutcomeLapsed      = "lapsed"
	OutcomeSignInAgain = "sign-in-again"
	// OutcomeReplaced: the store held something else (a newer sign-in or a
	// logout); the renewal's chain went into a pending chain end.
	OutcomeReplaced = "replaced"
	// Kept: the journal stays and a later run resumes.
	OutcomeUnreachable = "unreachable"
	OutcomeBadProof    = "bad-proof"
	OutcomeError       = "error"
)

// Result is what a resume pass did.
type Result struct {
	Outcome string
	// Rule and RetryAfter come with a refusal.
	Rule, RetryAfter string
	// RequestID, RequestedAt and ExpiresAt are the request's, while
	// pending.
	RequestID, RequestedAt, ExpiresAt string
	// CredentialExpiresAt is the installed successor's expiry.
	CredentialExpiresAt string
	// Err is the failed call, for a kept journal.
	Err error
	// Stale: another process finished or changed the renewal meanwhile.
	Stale bool
}

// Kept is whether the journal still holds the renewal.
func (r Result) Kept() bool {
	switch r.Outcome {
	case OutcomePending, OutcomeUnreachable, OutcomeBadProof, OutcomeError:
		return true
	}
	return false
}

func failed(err error) Result {
	switch kindOf(err) {
	case KindUnreachable:
		return Result{Outcome: OutcomeUnreachable, Err: err}
	case KindBadProof:
		return Result{Outcome: OutcomeBadProof, Err: err}
	}
	return Result{Outcome: OutcomeError, Err: err}
}

// errStale ends a step whose renewal another process changed meanwhile.
var errStale = errors.New("the renewal changed meanwhile")

// sameRenewal is whether the journal still holds the renewal r.
func (s *step) sameRenewal(r *Renewal) bool {
	return s.j.Renewal != nil && s.j.Renewal.OperationID == r.OperationID
}

// Contact is what every command that contacts the server does first
// (Decision 5): retry the pending chain ends (Decision 10), then one
// resume pass without waiting. Neither stops the command.
func (m *Machine) Contact(ctx context.Context) ([]EndResult, Result, error) {
	ends, err := m.RetryChainEnds(ctx)
	if err != nil {
		return ends, Result{}, err
	}
	res, err := m.Resume(ctx)
	return ends, res, err
}

// Resume is one resume pass (Decision 5, steps 1 to 7), without waiting.
func (m *Machine) Resume(ctx context.Context) (Result, error) {
	var r *Renewal
	var key *Key
	var token string
	err := m.locked(func(s *step) (bool, error) {
		r = s.j.Renewal
		if r == nil {
			return false, nil
		}
		k, err := s.files.Key()
		if err != nil {
			return false, err
		}
		key = k
		token, err = s.token()
		return false, err
	})
	if err != nil || r == nil {
		return Result{}, err
	}
	if key == nil || key.ChainID != r.ChainID {
		// The model's invariant "an outstanding renewal has its key" does
		// not hold: the key file was removed by hand. Nothing can be
		// signed for the renewal again, so it ends here as sign-in-again
		// instead of failing on every run; an approved successor nobody
		// installs stays unused until it expires.
		return m.clear(r, OutcomeSignInAgain, "")
	}
	signer, err := key.Signer()
	if err != nil {
		return Result{}, err
	}
	// Step 1: the swap already happened.
	if token == r.Candidate {
		return m.activate(ctx, r, signer)
	}
	// Step 2.
	st, err := m.status(ctx, r, signer)
	if cerr := m.crash(CrashAfterStatus); cerr != nil {
		return Result{}, cerr
	}
	if err != nil {
		if IsKind(err, KindGeneric) {
			// Both presentations got the generic refusal: terminal.
			return m.clear(r, OutcomeSignInAgain, "")
		}
		return failed(err), nil
	}
	return m.apply(ctx, r, signer, st)
}

// status reads the request's status presenting the source, or the
// candidate when the source gets the generic refusal (Decision 2).
func (m *Machine) status(ctx context.Context, r *Renewal, signer Signer) (*State, error) {
	st, err := m.API.RenewalStatus(ctx, r.SourceToken(), signer, r.OperationID)
	if err == nil || !IsKind(err, KindGeneric) {
		return st, err
	}
	return m.API.RenewalStatus(ctx, r.Candidate, signer, r.OperationID)
}

// clear clears the renewal (if it is still the journal's) with its outcome.
// The rule disabled (a create refused, or the request closed, because
// remote renewal was turned off for the chain) is recorded on the key.
func (m *Machine) clear(r *Renewal, outcome, rule string) (Result, error) {
	res := Result{Outcome: outcome, Rule: rule}
	err := m.locked(func(s *step) (bool, error) {
		if !s.sameRenewal(r) {
			res.Stale = true
			return false, nil
		}
		if rule == RuleDisabled {
			if err := s.markDisabled(r.ChainID); err != nil {
				return false, err
			}
		}
		s.clearRenewal(outcome, rule)
		return true, nil
	})
	return res, err
}

// RuleDisabled is the server's rule for a chain whose remote renewal was
// turned off (disable, or the dashboard's switch).
const RuleDisabled = "disabled"

// markDisabled records on the confirmed key that remote renewal is off for
// chainID; a key of another chain is left alone.
func (s *step) markDisabled(chainID string) error {
	k, err := s.files.Key()
	if err != nil || k == nil || chainID == "" || k.ChainID != chainID || k.DisabledAt != "" {
		return err
	}
	k.DisabledAt = s.m.nowISO()
	return s.files.WriteKey(k)
}

// MarkDisabled records that remote renewal was turned off for the chain of
// the stored credential credentialID (after a successful disable). false
// when this machine holds no key of that credential's chain.
func (m *Machine) MarkDisabled(credentialID string) (bool, error) {
	marked := false
	err := m.locked(func(s *step) (bool, error) {
		k, err := s.files.Key()
		if err != nil || k == nil || k.ChainID == "" {
			return false, err
		}
		if k.CredentialID != credentialID && (s.j.Renewal == nil || s.j.Renewal.ChainID != k.ChainID) {
			return false, nil
		}
		marked = true
		return false, s.markDisabled(k.ChainID)
	})
	return marked, err
}

// apply is steps 3, 4, 6 and 7 for a status read before any swap.
func (m *Machine) apply(ctx context.Context, r *Renewal, signer Signer, st *State) (Result, error) {
	switch st.Status {
	case StatusUnknown:
		// Step 3: resend the identical create if the source can still ask.
		if st.CanAsk == nil || !*st.CanAsk {
			return m.clear(r, OutcomeSignInAgain, "")
		}
		return m.send(ctx, r, signer)
	case StatusPending:
		return m.pending(r, st)
	case StatusApproved:
		if st.Credential == nil {
			return Result{Outcome: OutcomeError, Err: errors.New("the server's approved answer names no credential")}, nil
		}
		c := &Successor{ID: st.Credential.ID, IssuedAt: st.Credential.IssuedAt, ExpiresAt: st.Credential.ExpiresAt}
		if !st.Credential.Activated {
			return m.install(ctx, r, signer, c)
		}
		// Step 6, approved and activated: complete, reinstalling over an
		// older writer's source (even an expired successor can renew within
		// the grace window).
		res := Result{Outcome: OutcomeApproved, CredentialExpiresAt: c.ExpiresAt}
		err := m.locked(func(s *step) (bool, error) {
			if !s.sameRenewal(r) {
				res.Stale = true
				return false, nil
			}
			s.j.Renewal.Successor = c
			tok, err := s.token()
			if err != nil {
				return false, err
			}
			switch tok {
			case r.SourceToken():
				if err := s.install(s.j.Renewal); err != nil {
					return false, err
				}
				fallthrough
			case r.Candidate:
				return true, s.complete()
			}
			s.recordRenewalEnd()
			res.Outcome = OutcomeReplaced
			return true, nil
		})
		return res, err
	case StatusChainEnded, StatusLapsed:
		return m.chainOver(r, st.Status)
	case StatusDenied, StatusExpired, StatusCancelled, StatusCapped, StatusRefused:
		return m.clear(r, st.Status, st.Rule)
	}
	return Result{Outcome: OutcomeError, Err: errors.New("the server's renewal status is not one this CLI knows")}, nil
}

// pending keeps waiting, saving what the status names.
func (m *Machine) pending(r *Renewal, st *State) (Result, error) {
	res := Result{Outcome: OutcomePending, RequestID: st.ID, RequestedAt: st.RequestedAt, ExpiresAt: st.ExpiresAt}
	err := m.locked(func(s *step) (bool, error) {
		if !s.sameRenewal(r) {
			res.Stale = true
			return false, nil
		}
		cur := s.j.Renewal
		if cur.RequestID == st.ID && cur.RequestedAt == st.RequestedAt && cur.ExpiresAt == st.ExpiresAt {
			return false, nil
		}
		cur.RequestID, cur.RequestedAt, cur.ExpiresAt = st.ID, st.RequestedAt, st.ExpiresAt
		return true, nil
	})
	return res, err
}

// send sends the create (the first time, or step 3's identical resend).
func (m *Machine) send(ctx context.Context, r *Renewal, signer Signer) (Result, error) {
	st, err := m.API.CreateRenewal(ctx, r.SourceToken(), signer, r.OperationID, []byte(r.Body))
	if err != nil {
		var ce *CallError
		if errors.As(err, &ce) && (ce.Kind == KindRefused || ce.Kind == KindConflict) {
			res, cerr := m.clear(r, OutcomeRefused, ce.Rule)
			res.RetryAfter = ce.RetryAfter
			if cerr == nil && ce.RetryAfter != "" {
				cerr = m.locked(func(s *step) (bool, error) {
					s.j.RetryAfter = ce.RetryAfter
					return true, nil
				})
			}
			res.Err = err
			return res, cerr
		}
		if IsKind(err, KindGeneric) {
			// The source is unknown to the server, and nothing was ever
			// approved for this operation: no candidate to present.
			return m.clear(r, OutcomeSignInAgain, "")
		}
		return failed(err), nil
	}
	if st.Status == StatusPending || st.Status == StatusUnknown {
		return m.pending(r, st)
	}
	return m.apply(ctx, r, signer, st)
}

// install is step 4: approved and installable.
func (m *Machine) install(ctx context.Context, r *Renewal, signer Signer, c *Successor) (Result, error) {
	activate := false
	res := Result{}
	err := m.locked(func(s *step) (bool, error) {
		if !s.sameRenewal(r) {
			res.Stale = true
			return false, nil
		}
		tok, err := s.token()
		if err != nil {
			return false, err
		}
		s.j.Renewal.Successor = c
		switch tok {
		case r.SourceToken():
			// The journal names the successor first, then the store holds it.
			if err := s.files.WriteJournal(s.j); err != nil {
				return false, err
			}
			if err := s.install(s.j.Renewal); err != nil {
				return false, err
			}
			activate = true
			return false, nil
		case r.Candidate:
			// Another process installed it.
			activate = true
			return true, nil
		}
		s.recordRenewalEnd()
		res.Outcome = OutcomeReplaced
		return true, nil
	})
	if err != nil || !activate {
		return res, err
	}
	if err := m.crash(CrashAfterInstall); err != nil {
		return Result{}, err
	}
	r.Successor = c
	return m.activate(ctx, r, signer)
}

// activate is step 5.
func (m *Machine) activate(ctx context.Context, r *Renewal, signer Signer) (Result, error) {
	err := m.API.Activate(ctx, r.Candidate)
	if err == nil {
		if err := m.crash(CrashAfterActivate); err != nil {
			return Result{}, err
		}
		res := Result{Outcome: OutcomeApproved}
		err := m.locked(func(s *step) (bool, error) {
			if !s.sameRenewal(r) {
				res.Stale = true
				return false, nil
			}
			cur := s.j.Renewal
			if cur.Successor != nil {
				res.CredentialExpiresAt = cur.Successor.ExpiresAt
			}
			tok, err := s.token()
			if err != nil {
				return false, err
			}
			if tok == r.SourceToken() {
				// An older writer put the source back.
				if err := s.install(cur); err != nil {
					return false, err
				}
			}
			return true, s.complete()
		})
		return res, err
	}
	if !IsKind(err, KindGeneric) {
		return failed(err), nil
	}
	// A 401 does not say why: read the status.
	st, serr := m.status(ctx, r, signer)
	res := Result{}
	lerr := m.locked(func(s *step) (bool, error) {
		if !s.sameRenewal(r) {
			res.Stale = true
			return false, nil
		}
		cur := s.j.Renewal
		if serr == nil && st.Status == StatusApproved && st.Credential != nil {
			cur.Successor = &Successor{ID: st.Credential.ID, IssuedAt: st.Credential.IssuedAt, ExpiresAt: st.Credential.ExpiresAt}
		}
		// The store's entry, looked at once, before anything is written.
		tok, err := s.token()
		if err != nil {
			return false, err
		}
		write := false
		if tok == r.SourceToken() {
			if err := s.install(cur); err != nil {
				return false, err
			}
			tok, write = r.Candidate, true
		}
		if tok != r.Candidate {
			s.recordRenewalEnd()
			res.Outcome = OutcomeReplaced
			return true, nil
		}
		switch {
		case serr != nil:
			r := failed(serr)
			res = r
			return write, nil
		case st.Status == StatusChainEnded || st.Status == StatusLapsed:
			if _, err := s.l.Delete(s.m.Server); err != nil {
				return false, err
			}
			s.clearRenewal(st.Status, "")
			s.deleteChainKeyAfter(r.ChainID)
			res.Outcome = st.Status
			return true, m.crash(CrashBeforeChainOver)
		case st.Status == StatusApproved && st.Credential != nil && st.Credential.Activated:
			res.Outcome = OutcomeApproved
			res.CredentialExpiresAt = st.Credential.ExpiresAt
			return true, s.complete()
		}
		// Still approved and not activated, or anything not listed: keep
		// the journal and the store, and retry on the next run.
		res.Outcome = OutcomeError
		res.Err = errors.New("the renewed session was refused (" + st.Status + "); this CLI tries again on its next run")
		return write, nil
	})
	return res, lerr
}

// chainOver is step 6's chain-ended or lapsed: nothing of the chain is
// usable. The store's entry goes if it is the source or the successor.
func (m *Machine) chainOver(r *Renewal, status string) (Result, error) {
	res := Result{Outcome: status}
	err := m.locked(func(s *step) (bool, error) {
		if !s.sameRenewal(r) {
			res.Stale = true
			return false, nil
		}
		tok, err := s.token()
		if err != nil {
			return false, err
		}
		if tok == r.SourceToken() || tok == r.Candidate {
			if _, err := s.l.Delete(s.m.Server); err != nil {
				return false, err
			}
		}
		s.clearRenewal(status, "")
		s.deleteChainKeyAfter(r.ChainID)
		return true, m.crash(CrashBeforeChainOver)
	})
	return res, err
}

// Start starts a renewal (`session renew --remote`), or resumes the
// outstanding one: under the lock the journal is written durably, then
// one resume pass sends it.
func (m *Machine) Start(ctx context.Context) (Result, error) {
	var refusal error
	err := m.locked(func(s *step) (bool, error) {
		if s.j.Renewal != nil {
			return false, nil
		}
		if len(s.j.ChainEnds) > 0 {
			refusal = ErrChainEndPending
			return false, nil
		}
		key, err := s.files.Key()
		if err != nil {
			return false, err
		}
		if key == nil {
			if staged, err := s.files.Staged(); err != nil {
				return false, err
			} else if staged != nil {
				refusal = ErrEnrollmentUnconfirmed
			} else {
				refusal = ErrNotEnrolled
			}
			return false, nil
		}
		entry, err := s.entry()
		if err != nil {
			return false, err
		}
		if clientctx.EntryToken(entry) == "" {
			refusal = ErrNotSignedIn
			return false, nil
		}
		if id, _ := entry.Value("credentialId").(string); id != key.CredentialID {
			// A key left from an earlier session's chain (a crash after
			// that chain was over): this session is not enrolled.
			refusal = ErrNotEnrolled
			return false, nil
		}
		if key.DisabledAt != "" {
			// Turned off for this chain: the server would refuse it.
			refusal = ErrDisabled
			return false, nil
		}
		secret, err := m.random(32)
		if err != nil {
			return false, err
		}
		candidate := "vlt_cli_" + secret
		op, err := m.random(18)
		if err != nil {
			return false, err
		}
		body, err := json.Marshal(struct {
			OperationID   string `json:"operation_id"`
			CandidateHash string `json:"candidate_hash"`
		}{op, TokenHash(candidate)})
		if err != nil {
			return false, err
		}
		s.j.Renewal = &Renewal{
			Source: json.RawMessage(jsjson.Stringify(entry)), ChainID: key.ChainID, OperationID: op, Body: string(body),
			FirstSentAt: m.nowISO(), Candidate: candidate,
		}
		return true, nil
	})
	if err != nil {
		return Result{}, err
	}
	if refusal != nil {
		return Result{}, refusal
	}
	if err := m.crash(CrashAfterStart); err != nil {
		return Result{}, err
	}
	return m.sendOutstanding(ctx)
}

// sendOutstanding sends the outstanding renewal's create once it is
// journalled (Decision 5, "Starting"); an already outstanding one resumes.
func (m *Machine) sendOutstanding(ctx context.Context) (Result, error) {
	var r *Renewal
	var key *Key
	var token string
	err := m.locked(func(s *step) (bool, error) {
		r = s.j.Renewal
		if r == nil {
			return false, nil
		}
		k, err := s.files.Key()
		key = k
		if err != nil {
			return false, err
		}
		token, err = s.token()
		return false, err
	})
	if err != nil || r == nil {
		return Result{}, err
	}
	if r.RequestID != "" || token != r.SourceToken() || key == nil || key.ChainID != r.ChainID {
		return m.Resume(ctx)
	}
	signer, err := key.Signer()
	if err != nil {
		return Result{}, err
	}
	return m.send(ctx, r, signer)
}

// Refusals of Start and Enable.
var (
	ErrChainEndPending       = errors.New("a chain end for this server is still pending")
	ErrNotEnrolled           = errors.New("this machine is not enrolled for remote renewal on this server")
	ErrEnrollmentUnconfirmed = errors.New("this machine's enrollment is not confirmed yet")
	ErrNotSignedIn           = errors.New("no stored credential for this server")
	ErrDisabled              = errors.New("remote renewal was turned off for this session")
)

// Outstanding is the outstanding renewal, nil when none (an offline read).
func (m *Machine) Outstanding() (*Renewal, error) {
	j, err := m.files().Journal()
	if err != nil {
		return nil, err
	}
	return j.Renewal, nil
}

// Cancel cancels the outstanding request (DELETE /v1/auth/renewals/<id>):
// a closed one answers its state, approved when approval won, which is
// then installed as any approval. Result{} when nothing is outstanding.
func (m *Machine) Cancel(ctx context.Context) (Result, error) {
	r, err := m.Outstanding()
	if err != nil || r == nil {
		return Result{}, err
	}
	if r.RequestID == "" {
		// The create's answer never arrived: one resume pass learns the
		// request's id (or how it ended) before it can be cancelled.
		res, err := m.Resume(ctx)
		if err != nil || res.Stale || res.Outcome != OutcomePending || res.RequestID == "" {
			return res, err
		}
		if r, err = m.Outstanding(); err != nil || r == nil || r.RequestID == "" {
			return res, err
		}
	}
	key, err := m.files().Key()
	if err != nil {
		return Result{}, err
	}
	if key == nil || key.ChainID != r.ChainID {
		return m.Resume(ctx)
	}
	signer, err := key.Signer()
	if err != nil {
		return Result{}, err
	}
	st, err := m.API.CancelRenewal(ctx, r.SourceToken(), signer, r.OperationID, r.RequestID)
	if IsKind(err, KindGeneric) {
		st, err = m.API.CancelRenewal(ctx, r.Candidate, signer, r.OperationID, r.RequestID)
	}
	if err != nil {
		return failed(err), nil
	}
	return m.apply(ctx, r, signer, st)
}
