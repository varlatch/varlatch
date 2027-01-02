// SPDX-License-Identifier: Apache-2.0

package remoterenewal

import (
	"context"
	"slices"

	"github.com/varlatch/varlatch/go/lib/jsjson"
)

// Pending chain ends (ADR-0074 Decision 10 and Amendment 1).

// EndResult is what retrying one pending chain end did.
type EndResult struct {
	ChainID string
	// Answer is the end route's answer (ended, not-tip, unknown), or
	// "dropped" when the commit condition dropped the record (the logout or
	// sign-in did not take effect for the chain), or "" when the call
	// failed (Err) and the record stays.
	Answer     string
	LastExpiry string
	// MachineName is what the machine was called, when the ended chain was
	// still allowed to ask.
	MachineName string
	Err         error
}

// Dropped is the commit condition's answer: the record was dropped.
const Dropped = "dropped"

// RetryChainEnds retries every pending chain end of the server. For each:
// under the lock, the commit condition (does the store hold a token of the
// chain?); then the end route with the record's bearers; then, under the
// lock, the record cleared and the key deleted on ended or unknown.
func (m *Machine) RetryChainEnds(ctx context.Context) ([]EndResult, error) {
	var results []EndResult
	done := map[string]bool{}
	for {
		var rec *ChainEnd
		result := EndResult{}
		err := m.locked(func(s *step) (bool, error) {
			for i := range s.j.ChainEnds {
				c := s.j.ChainEnds[i]
				if done[recordID(c)] {
					continue
				}
				tok, err := s.token()
				if err != nil {
					return false, err
				}
				result.ChainID, result.LastExpiry = c.ChainID, c.LastExpiry
				if tok != "" && slices.Contains(c.tokens(), tok) {
					// The logout or sign-in did not take effect for this
					// chain: the record goes, and the renewal it kept comes
					// back as outstanding, in the same journal write.
					s.j.ChainEnds = slices.Delete(s.j.ChainEnds, i, i+1)
					if c.Renewal != nil && s.j.Renewal == nil {
						s.j.Renewal = c.Renewal
					}
					result.Answer = Dropped
					return true, nil
				}
				copied := c
				rec = &copied
				return false, nil
			}
			return false, nil
		})
		if err != nil {
			return results, err
		}
		if result.Answer == Dropped {
			done[recordID(ChainEnd{ChainID: result.ChainID})] = true
			results = append(results, result)
			continue
		}
		if rec == nil {
			return results, nil
		}
		done[recordID(*rec)] = true
		if err := m.crash(CrashAfterEndCheck); err != nil {
			return results, err
		}
		answer, name, err := m.API.EndChains(ctx, rec.Bearers)
		if err != nil {
			result.Err = err
			results = append(results, result)
			continue
		}
		if err := m.crash(CrashAfterEndCall); err != nil {
			return results, err
		}
		result.Answer, result.MachineName = answer, name
		if answer == EndEnded || answer == EndUnknown {
			err := m.locked(func(s *step) (bool, error) {
				for i, c := range s.j.ChainEnds {
					if recordID(c) == recordID(*rec) {
						s.j.ChainEnds = slices.Delete(s.j.ChainEnds, i, i+1)
						// The next enrollment proposes the name again, as long
						// as the machine is signed in.
						if tok, err := s.token(); err != nil {
							return false, err
						} else if name != "" && tok != "" {
							s.j.MachineName = name
						}
						// The key goes once the record is durably gone.
						s.afterJournal(func() error { return s.files.DeleteKeyOf(c.ChainID, c.EnrollmentOperationID) })
						return true, nil
					}
				}
				return false, nil
			})
			if err != nil {
				return results, err
			}
		}
		results = append(results, result)
	}
}

func recordID(c ChainEnd) string { return c.ChainID + "|" + c.EnrollmentOperationID }

// HasChain is whether the server has a chain this machine must end before
// dropping its credentials: a confirmed key, a staged enrollment or an
// outstanding renewal (Decision 10: a staged enrollment counts as a
// chain).
func (s *step) chainEnd(entryToken string, newToken string) (*ChainEnd, error) {
	key, err := s.files.Key()
	if err != nil {
		return nil, err
	}
	staged, err := s.files.Staged()
	if err != nil {
		return nil, err
	}
	if key == nil && staged == nil && s.j.Renewal == nil {
		return nil, nil
	}
	rec := &ChainEnd{Bearers: []string{entryToken}}
	if entryToken != "" {
		rec.OldTokenHash = TokenHash(entryToken)
	}
	if newToken != "" {
		rec.NewTokenHash = TokenHash(newToken)
	}
	if key != nil {
		rec.ChainID = key.ChainID
	}
	if staged != nil {
		rec.EnrollmentOperationID = staged.EnrollmentOperationID
	}
	if entry, err := s.entry(); err == nil && entry != nil {
		if v, ok := entry.Get("expiresAt"); ok {
			rec.LastExpiry, _ = v.(string)
		}
	}
	if r := s.j.Renewal; r != nil {
		// The renewal of this chain goes into the record, kept whole, and
		// its source and candidate are bearers to present.
		if rec.ChainID == "" {
			rec.ChainID = r.ChainID
		}
		if r.ChainID == rec.ChainID {
			rec.Bearers = append(rec.Bearers, r.SourceToken(), r.Candidate)
			rec.Renewal = r
			if e := lastExpiry(r); e > rec.LastExpiry {
				rec.LastExpiry = e
			}
			s.j.Renewal = nil
		}
	}
	return rec, nil
}

// Signed is what Logout or Replace did locally.
type Signed struct {
	// Previous is the entry that was replaced or removed, nil when none.
	Previous any
	// Recorded: a pending chain end was written for the previous entry's
	// chain; the caller retries it (RetryChainEnds) instead of revoking.
	Recorded   bool
	LastExpiry string
	// Changed: the store was changed (a compare-and-swap that lost a race
	// writes nothing).
	Changed bool
}

// Logout removes the server's entry. With a chain (enrolled or staged),
// the pending chain end and the store change are written under one hold of
// the lock (Amendment 1); the caller then retries the chain end. expected
// is the token the caller read: an entry that changed meanwhile is left
// alone (compare-and-swap).
func (m *Machine) Logout(expected string) (Signed, error) {
	out := Signed{}
	err := m.locked(func(s *step) (bool, error) {
		prev, err := s.l.Load(m.Server)
		if err != nil {
			return false, err
		}
		tok, err := s.token()
		if err != nil || tok != expected {
			return false, err
		}
		out.Previous = prev
		rec, err := s.chainEnd(tok, "")
		if err != nil {
			return false, err
		}
		if rec != nil {
			s.j.recordEnd(*rec)
			out.Recorded, out.LastExpiry = true, rec.LastExpiry
			if err := s.files.WriteJournal(s.j); err != nil {
				return false, err
			}
			if err := m.crash(CrashAfterRecord); err != nil {
				return false, err
			}
		}
		if _, err := s.l.Delete(m.Server); err != nil {
			return false, err
		}
		out.Changed = true
		return false, nil
	})
	return out, err
}

// Replace is the one replacement routine of every sign-in (browser, device
// collection, guided sign-in, token): under one hold of the lock, a
// pending chain end for the entry it replaces when that entry has a chain,
// then the new entry. A sign-in always stores its credential; the entry it
// replaced is read under the lock.
func (m *Machine) Replace(entry jsjson.Object) (Signed, error) {
	out := Signed{}
	newToken := ""
	if v, ok := entry.Get("token"); ok {
		newToken, _ = v.(string)
	}
	err := m.locked(func(s *step) (bool, error) {
		prev, err := s.l.Load(m.Server)
		if err != nil {
			return false, err
		}
		out.Previous = prev
		tok, err := s.token()
		if err != nil {
			return false, err
		}
		if tok != "" && tok != newToken {
			rec, err := s.chainEnd(tok, newToken)
			if err != nil {
				return false, err
			}
			if rec != nil {
				s.j.recordEnd(*rec)
				out.Recorded, out.LastExpiry = true, rec.LastExpiry
				if err := s.files.WriteJournal(s.j); err != nil {
					return false, err
				}
				if err := m.crash(CrashAfterRecord); err != nil {
					return false, err
				}
			}
		}
		if err := s.l.Save(m.Server, entry); err != nil {
			return false, err
		}
		out.Changed = true
		return false, nil
	})
	return out, err
}

// ForgetName drops the name kept for the next enrollment: a sign-out keeps
// nothing of it.
func (m *Machine) ForgetName() error {
	if j, err := m.files().Journal(); err != nil || j.MachineName == "" {
		return err
	}
	return m.locked(func(s *step) (bool, error) {
		s.j.MachineName = ""
		return true, nil
	})
}

// ForgetChain is `logout --forget-chain`: the entry, the pending chain
// ends, the outstanding renewal and the key files go, without contacting
// the server. It returns the latest expiry it knew of, for the message.
func (m *Machine) ForgetChain() (string, error) {
	last := ""
	err := m.locked(func(s *step) (bool, error) {
		if entry, err := s.entry(); err == nil && entry != nil {
			if v, ok := entry.Get("expiresAt"); ok {
				last, _ = v.(string)
			}
		}
		for _, c := range s.j.ChainEnds {
			if c.LastExpiry > last {
				last = c.LastExpiry
			}
		}
		if r := s.j.Renewal; r != nil {
			if e := lastExpiry(r); e > last {
				last = e
			}
			s.clearRenewal(OutcomeSignInAgain, "")
		}
		s.j.ChainEnds, s.j.MachineName = nil, ""
		if _, err := s.l.Delete(m.Server); err != nil {
			return false, err
		}
		s.afterJournal(s.files.DeleteAllKeys)
		return true, nil
	})
	return last, err
}
