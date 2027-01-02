// SPDX-License-Identifier: AGPL-3.0-or-later

package auth_test

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/varlatch/varlatch/go/server/auth"
)

// A request's notification (ADR-0074 Decision 8): queued once after the
// request commits, dropped once whenever it closes, never for a write
// job that failed.

// notices is a RenewalNotifier that records what it is told.
type notices struct {
	mu        sync.Mutex
	requested []auth.RenewalNotice
	closed    []string
}

func (n *notices) RenewalRequested(_ context.Context, r auth.RenewalNotice) {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.requested = append(n.requested, r)
}

func (n *notices) RenewalClosed(id string) {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.closed = append(n.closed, id)
}

func (n *notices) state() ([]auth.RenewalNotice, []string) {
	n.mu.Lock()
	defer n.mu.Unlock()
	return slices.Clone(n.requested), slices.Clone(n.closed)
}

func notified(t *testing.T) (*env, *notices) {
	t.Helper()
	e := newEnv(t)
	n := &notices{}
	e.svc.SetRenewalNotifier(n)
	return e, n
}

// A committed request queues its notification once, with the machine,
// the estimate, the person's email and the request's page on the
// dashboard, and nothing secret; a retry with the same operation id
// queues nothing more.
func TestRenewalNotificationQueuedOnce(t *testing.T) {
	e, n := notified(t)
	k := newSoftKey(t)
	me := e.dashboard(k)
	m := e.enrollMachine(t, me, k)
	op := newOperationID(t)
	candidate := auth.GenerateToken(auth.KindCLI)
	st, created, err := e.askWith(m, op, auth.HashToken(candidate))
	if err != nil || !created {
		t.Fatal(err)
	}
	if again, created, err := e.askWith(m, op, auth.HashToken(candidate)); err != nil || created || again.RequestID != st.RequestID {
		t.Fatalf("retry %+v %v %v", again, created, err)
	}
	requested, closed := n.state()
	if len(requested) != 1 || len(closed) != 0 {
		t.Fatalf("requested %+v closed %v", requested, closed)
	}
	got := requested[0]
	page, err := e.svc.GetRenewalPage(e.ctx, st.RequestID, me.identityID)
	if err != nil || page.Email == nil {
		t.Fatalf("page %+v %v", page, err)
	}
	want := auth.RenewalNotice{
		RequestID: st.RequestID, IdentityID: me.identityID, Machine: "build-box", EstimateExpiresAt: st.EstimateExpiresAt,
		Email: *page.Email, Dashboard: origin, Page: origin + "/me/renewals/" + st.RequestID,
	}
	if got != want {
		t.Fatalf("notice %+v, want %+v", got, want)
	}
	text := fmt.Sprintf("%+v", got)
	for _, secret := range []string{candidate, auth.HashToken(candidate), m.token, auth.HashToken(m.token), m.pub, op} {
		if strings.Contains(text, secret) {
			t.Fatalf("the notice carries a secret or proof value: %s", text)
		}
	}
}

// Without a public URL there is no page to open, so no notification.
func TestRenewalNotificationNeedsPublicURL(t *testing.T) {
	e, n := notified(t)
	k := newSoftKey(t)
	me := e.dashboard(k)
	m := e.enrollMachine(t, me, k)
	plain := auth.New(e.store, auth.Options{Now: e.clock.now})
	plain.SetRenewalNotifier(n)
	candidate := auth.HashToken(auth.GenerateToken(auth.KindCLI))
	op := newOperationID(t)
	call := e.signed(m.key, m.token, auth.ProofRenewalCreate, "POST", "/v1/auth/renewals", op, renewBody(op, candidate), 0)
	if _, created, err := plain.CreateRenewal(e.ctx, call, candidate); err != nil || !created {
		t.Fatal(err)
	}
	if requested, _ := n.state(); len(requested) != 0 {
		t.Fatalf("queued without a page: %+v", requested)
	}
}

// Every way a pending request closes drops its notification, once, after
// the closing job committed.
func TestRenewalNotificationDroppedOnClose(t *testing.T) {
	type closer func(t *testing.T, e *env, me signedIn, k *softKey, m *machine, id string)
	cases := []struct {
		name   string
		close  closer
		status string
	}{
		{"approved", func(t *testing.T, e *env, me signedIn, k *softKey, m *machine, id string) {
			if _, err := e.approve(t, me, k, id); err != nil {
				t.Fatal(err)
			}
		}, auth.RenewalApproved},
		{"denied", func(t *testing.T, e *env, me signedIn, k *softKey, m *machine, id string) {
			if _, err := e.svc.DenyRenewal(e.ctx, id, me.identityID, "req"); err != nil {
				t.Fatal(err)
			}
		}, auth.RenewalDenied},
		{"cancelled by the machine", func(t *testing.T, e *env, me signedIn, k *softKey, m *machine, id string) {
			if _, err := e.cancel(m, m.token, id); err != nil {
				t.Fatal(err)
			}
		}, auth.RenewalCancelled},
		{"expired", func(t *testing.T, e *env, me signedIn, k *softKey, m *machine, id string) {
			e.clock.add(11 * time.Minute)
			// Any job that expires requests: the machine's cancel finds
			// it expired.
			if st, err := e.cancel(m, m.token, id); err != nil || st.Status != auth.RenewalExpired {
				t.Fatalf("%+v %v", st, err)
			}
		}, auth.RenewalExpired},
		{"refused on approval", func(t *testing.T, e *env, me signedIn, k *softKey, m *machine, id string) {
			o := e.challenge(t, me, id)
			e.exec(`UPDATE installation SET remote_renewal = 'blocked'`)
			if _, err := e.svc.ApproveRenewal(e.ctx, id, me.identityID, me.session.ID, k.Assert(t, o, origin), "req"); err != nil {
				t.Fatal(err)
			}
		}, auth.RenewalRefused},
		{"capped on approval", func(t *testing.T, e *env, me signedIn, k *softKey, m *machine, id string) {
			o := e.challenge(t, me, id)
			e.exec(`UPDATE credentials SET chain_started_at = ? WHERE id = ?`, e.clock.now().Add(-7*24*time.Hour+9*time.Minute).UnixMicro(), m.id)
			if _, err := e.svc.ApproveRenewal(e.ctx, id, me.identityID, me.session.ID, k.Assert(t, o, origin), "req"); err != nil {
				t.Fatal(err)
			}
		}, auth.RenewalCapped},
		{"chain ended by the machine", func(t *testing.T, e *env, me signedIn, k *softKey, m *machine, id string) {
			if got, _, err := e.svc.EndRenewalChains(e.ctx, []string{m.token}, "req_end"); err != nil || got != auth.ChainEndEnded {
				t.Fatalf("%s %v", got, err)
			}
		}, auth.RenewalChainEnded},
		{"chain ended from the dashboard", func(t *testing.T, e *env, me signedIn, k *softKey, m *machine, id string) {
			if err := e.svc.RevokeOwnCredential(e.ctx, me.principal, m.id); err != nil {
				t.Fatal(err)
			}
		}, auth.RenewalChainEnded},
		{"remote renewal turned off", func(t *testing.T, e *env, me signedIn, k *softKey, m *machine, id string) {
			if err := e.svc.DisableRemoteRenewal(e.ctx, me.principal, m.id, "req"); err != nil {
				t.Fatal(err)
			}
		}, auth.RenewalCancelled},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			e, n := notified(t)
			k := newSoftKey(t)
			me := e.dashboard(k)
			m := e.enrollMachine(t, me, k)
			st, _, _, err := e.ask(t, m)
			if err != nil {
				t.Fatal(err)
			}
			c.close(t, e, me, k, m, st.RequestID)
			if n := e.count(`SELECT count(*) FROM renewal_requests WHERE id = ? AND status = ?`, st.RequestID, c.status); n != 1 {
				t.Fatalf("not closed as %s", c.status)
			}
			if requested, closed := n.state(); len(requested) != 1 || !slices.Equal(closed, []string{st.RequestID}) {
				t.Fatalf("requested %d, closed %v", len(requested), closed)
			}
		})
	}
}

// A job that expired a request and then failed committed nothing: the
// request is still pending in the database, so its notification stays;
// the next job that expires it drops it.
func TestRenewalNotificationKeptWhenTheJobFails(t *testing.T) {
	e, n := notified(t)
	k := newSoftKey(t)
	me := e.dashboard(k)
	m := e.enrollMachine(t, me, k)
	st, _, _, err := e.ask(t, m)
	if err != nil {
		t.Fatal(err)
	}
	e.clock.add(11 * time.Minute)
	// Denying expires it first, then refuses the expired request: the job
	// fails as a whole.
	if _, err := e.svc.DenyRenewal(e.ctx, st.RequestID, me.identityID, "req"); codeOf(err) != "STATE_CHANGED" {
		t.Fatalf("deny of an expired request: %v", err)
	}
	if _, closed := n.state(); len(closed) != 0 {
		t.Fatalf("dropped for a job that failed: %v", closed)
	}
	if got, err := e.cancel(m, m.token, st.RequestID); err != nil || got.Status != auth.RenewalExpired {
		t.Fatalf("%+v %v", got, err)
	}
	if _, closed := n.state(); !slices.Equal(closed, []string{st.RequestID}) {
		t.Fatalf("closed %v", closed)
	}
}
