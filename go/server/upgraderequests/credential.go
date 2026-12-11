// SPDX-License-Identifier: AGPL-3.0-or-later

package upgraderequests

import (
	"bytes"
	"context"
	"errors"
	"sync"
	"time"

	"github.com/varlatch/varlatch/go/lib/backup/hosted"
	"github.com/varlatch/varlatch/go/server/backups"
)

// The read credential of a web upgrade on a hosted-only installation
// (ADR-0040). The Installation Admin pastes a Download Token or the Archive
// Read Key after the step-up; it travels once, in the request that files the
// upgrade; varlatchd checks it, holds it in memory under the request's ID
// (Staging), and the snapshot run, started by root's helper with the
// request's ID only, claims it once.
//
// It is never written: not to the request file, the status or progress
// records, the logs, the audit or the database, and never passed to root.
// Its bytes are a []byte this package owns, zeroed when it is dropped; the
// parsed form a call needs is cleared after it (hosted.ReadCredential.Clear)
// and its string copies (a token in an HTTP header, the SDK's key) live
// for that call. The zeroing is best effort: copies Go makes (strings, a
// buffer that grew) may remain in memory until they are collected.

// Ceiling is a held credential's hard lifetime from its receipt (the
// server's clock when the request's body began to be read).
const Ceiling = 30 * time.Minute

// MinLeftAtClaim is what must be left of a credential's Ceiling when the
// snapshot run claims it: the run's 10-minute reserve, the download and the
// restore check need it, so with less the claim is refused before an
// archive is made (ask again) rather than failing midway.
const MinLeftAtClaim = 15 * time.Minute

// Rate limit ("Failures and limits"): attempts per installation in a rolling
// hour, charged before any outbound work, whether they pass or fail. In
// memory: a restart clears it.
const (
	AttemptsPerHour = 5
	attemptWindow   = time.Hour
)

// MaxCredentialBytes bounds a pasted credential: a read credential's file.
const MaxCredentialBytes = hosted.MaxReadCredentialBytes

// Credential kinds as the request names them.
const (
	KindToken = "token"
	KindKey   = "key"
)

// Supplied is a pasted read credential as the request carries it: its
// kind and its bytes, which the caller hands over (Request clears them).
// Received is when its request's body began to be read.
type Supplied struct {
	Kind     string
	Secret   []byte
	Received time.Time
}

// Clear zeroes the credential's bytes (best effort: see above).
func (c *Supplied) Clear() {
	if c != nil {
		clear(c.Secret)
		c.Secret = nil
	}
}

// Hosted is the backup side of the gate (the daemon's backup service).
type Hosted interface {
	// HostedOnly is whether the named destination is the hosted service;
	// err when that cannot be decided.
	HostedOnly() (bool, error)
	// PasteCheck checks a pasted credential: the identity it was checked
	// against, or a refusal (*backups.PasteRefusal).
	PasteCheck(ctx context.Context, cred hosted.ReadCredential) (backups.HostedIdentity, error)
}

// Staged is a credential held for one request.
type Staged struct {
	RequestID string
	Kind      string
	// Identity is the destination it was checked against: the claim
	// refuses it when the destination differs now.
	Identity backups.HostedIdentity
	// RequestedBy is the identity that pasted it (the audit's actor).
	RequestedBy string
	// Received and Ceiling: its receipt, and Ceiling after it.
	Received, Ceiling time.Time

	mu     sync.Mutex
	secret []byte
	timer  *time.Timer
}

// Secret is a copy of the credential's bytes, made under the lock; nil
// once dropped. A Drop (the ceiling's timer, at any moment) never clears
// the copy under its reader; the caller clears it once used.
func (s *Staged) Secret() []byte {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.secret == nil {
		return nil
	}
	return bytes.Clone(s.secret)
}

// Drop zeroes the credential's bytes (best effort: see above) and forgets
// it; again, nothing.
func (s *Staged) Drop() {
	if s == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	clear(s.secret)
	s.secret = nil
	if s.timer != nil {
		s.timer.Stop()
		s.timer = nil
	}
}

// Staging holds the credentials of requests, in memory, by request ID.
type Staging struct {
	mu sync.Mutex
	m  map[string]*Staged
	// Now is the clock (tests).
	Now func() time.Time
}

func (st *Staging) now() time.Time {
	if st.Now != nil {
		return st.Now()
	}
	return time.Now()
}

// Stage holds c for requestID until it is claimed or dropped, or until its
// ceiling: the bytes are moved in (c no longer has them).
func (st *Staging) Stage(requestID string, c *Supplied, ident backups.HostedIdentity, by string) {
	s := &Staged{RequestID: requestID, Kind: c.Kind, Identity: ident, RequestedBy: by, Received: c.Received, Ceiling: c.Received.Add(Ceiling), secret: c.Secret}
	c.Secret = nil
	st.mu.Lock()
	defer st.mu.Unlock()
	if st.m == nil {
		st.m = map[string]*Staged{}
	}
	if old := st.m[requestID]; old != nil {
		old.Drop()
	}
	st.m[requestID] = s
	left := s.Ceiling.Sub(st.now())
	s.timer = time.AfterFunc(max(left, 0), func() { st.Drop(requestID) })
}

// Claim removes the credential of requestID and returns it to exactly one
// caller: nil when none is held (never staged, dropped, expired, or
// claimed already). The claimer drops it when done.
func (st *Staging) Claim(requestID string) *Staged {
	st.mu.Lock()
	s := st.m[requestID]
	delete(st.m, requestID)
	st.mu.Unlock()
	if s == nil {
		return nil
	}
	if !st.now().Before(s.Ceiling) {
		s.Drop()
		return nil
	}
	return s
}

// Left is how long s has left of its Ceiling, by the staging's clock.
func (st *Staging) Left(s *Staged) time.Duration { return s.Ceiling.Sub(st.now()) }

// Drop forgets the credential of requestID, its bytes zeroed (best effort).
func (st *Staging) Drop(requestID string) {
	st.mu.Lock()
	s := st.m[requestID]
	delete(st.m, requestID)
	st.mu.Unlock()
	s.Drop()
}

// DropAll forgets every credential: varlatchd stops.
func (st *Staging) DropAll() {
	st.mu.Lock()
	all := st.m
	st.m = nil
	st.mu.Unlock()
	for _, s := range all {
		s.Drop()
	}
}

// Held is whether a credential is held for requestID (tests, display).
func (st *Staging) Held(requestID string) bool {
	st.mu.Lock()
	defer st.mu.Unlock()
	return st.m[requestID] != nil
}

// attempts is the rolling hour's attempts.
type attempts struct {
	mu sync.Mutex
	at []time.Time
}

// charge counts an attempt at now, or says when the next is allowed.
func (a *attempts) charge(now time.Time) (time.Time, bool) {
	a.mu.Lock()
	defer a.mu.Unlock()
	kept := a.at[:0]
	for _, t := range a.at {
		if now.Sub(t) < attemptWindow {
			kept = append(kept, t)
		}
	}
	a.at = kept
	if len(a.at) >= AttemptsPerHour {
		return a.at[0].Add(attemptWindow), false
	}
	a.at = append(a.at, now)
	return time.Time{}, true
}

// errInFlight refuses a second request while one is checked or filed.
var errInFlight = errors.New("in flight")
