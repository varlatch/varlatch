// SPDX-License-Identifier: AGPL-3.0-or-later

package auth_test

import (
	"fmt"
	"slices"
	"testing"
	"time"

	"github.com/varlatch/varlatch/go/server/auth"
)

// Approving several requests with one passkey check (ADR-0082 Decision 4).

func severalEnv(t *testing.T) (*env, signedIn, *softKey) {
	t.Helper()
	e := newEnv(t)
	k := newSoftKey(t)
	return e, e.dashboard(k), k
}

func reasonDetail(err error) string {
	if de := domainErr(err); de != nil {
		r, _ := de.Details.Get("reason")
		s, _ := r.(string)
		return s
	}
	return ""
}

func code(err error) string {
	if de := domainErr(err); de != nil {
		return de.Code
	}
	return ""
}

type asking struct {
	*machine
	request   string
	candidate string
}

// askingMachines are n enrolled machines that each wait for me.
func (e *env) askingMachines(t *testing.T, me signedIn, k *softKey, n int) []asking {
	t.Helper()
	out := make([]asking, n)
	for i := range out {
		m := e.enrollMachine(t, me, k)
		_, candidate, _, err := e.ask(t, m)
		if err != nil {
			t.Fatal(err)
		}
		var id string
		if err := e.store.Reader().QueryRowContext(e.ctx, `SELECT id FROM renewal_requests WHERE source_credential_id = ?`, m.id).Scan(&id); err != nil {
			t.Fatal(err)
		}
		out[i] = asking{m, id, candidate}
	}
	return out
}

func (e *env) choose(t *testing.T, me signedIn, asked ...asking) []auth.ChosenRenewal {
	t.Helper()
	var out []auth.ChosenRenewal
	for _, a := range asked {
		p, err := e.svc.GetRenewalPage(e.ctx, a.request, me.identityID)
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, auth.ChosenRenewal{ID: a.request, QuotedExpiresAt: p.QuotedExpiresAt, SettingsVersion: p.SettingsVersion})
	}
	return out
}

func (e *env) pending(t *testing.T, me signedIn) int {
	t.Helper()
	l, err := e.svc.ListPendingRenewals(e.ctx, me.identityID)
	if err != nil {
		t.Fatal(err)
	}
	return len(l)
}

func byID(t *testing.T, results []auth.RenewalResult, id string) auth.RenewalResult {
	t.Helper()
	i := slices.IndexFunc(results, func(r auth.RenewalResult) bool { return r.ID == id })
	if i < 0 {
		t.Fatalf("no result for %s in %+v", id, results)
	}
	return results[i]
}

func TestApproveSeveral(t *testing.T) {
	e, me, k := severalEnv(t)
	asked := e.askingMachines(t, me, k, 3)
	chosen := e.choose(t, me, asked[:2]...)
	o, bound, err := e.svc.SeveralRenewalsChallenge(e.ctx, chosen, me.identityID, me.session.ID)
	if err != nil || len(bound) != 2 {
		t.Fatalf("bound %v, %v", bound, err)
	}
	slices.Reverse(chosen) // the order does not matter, the set does
	assertion := k.Assert(t, o, origin)
	results, err := e.svc.ApproveSeveralRenewals(e.ctx, chosen, me.identityID, me.session.ID, assertion, "req_several")
	if err != nil || len(results) != 2 {
		t.Fatalf("results %+v, %v", results, err)
	}
	for _, a := range asked[:2] {
		if r := byID(t, results, a.request); r.QuoteStale || r.Page.State.Status != auth.RenewalApproved {
			t.Fatalf("%s: %+v", a.request, r)
		}
	}
	if n := e.pending(t, me); n != 1 {
		t.Fatalf("%d still pending, want the one not chosen", n)
	}
	var events, approvals int
	if err := e.store.Reader().QueryRowContext(e.ctx, `SELECT count(*), count(DISTINCT json_extract(metadata, '$.approvalId')) FROM audit_events WHERE event_type = 'authentication.renewal_approved'`).Scan(&events, &approvals); err != nil {
		t.Fatal(err)
	}
	if events != 2 || approvals != 1 {
		t.Fatalf("%d approval events with %d ids, want 2 that share 1", events, approvals)
	}
	if _, err := e.svc.ApproveSeveralRenewals(e.ctx, chosen, me.identityID, me.session.ID, assertion, "req_again"); reasonDetail(err) != "challenge" {
		t.Fatalf("the same passkey answer worked twice: %v", err)
	}
}

// A set that differs in any way from the one the passkey was asked for
// changes nothing, whatever the passkey says.
func TestApproveSeveralIsBoundToItsSet(t *testing.T) {
	for name, change := range map[string]func(c []auth.ChosenRenewal, extra auth.ChosenRenewal) []auth.ChosenRenewal{
		"one more":    func(c []auth.ChosenRenewal, x auth.ChosenRenewal) []auth.ChosenRenewal { return append(c, x) },
		"one fewer":   func(c []auth.ChosenRenewal, _ auth.ChosenRenewal) []auth.ChosenRenewal { return c[:1] },
		"another one": func(c []auth.ChosenRenewal, x auth.ChosenRenewal) []auth.ChosenRenewal { c[1] = x; return c },
		"another time": func(c []auth.ChosenRenewal, _ auth.ChosenRenewal) []auth.ChosenRenewal {
			c[1].QuotedExpiresAt -= 60e6
			return c
		},
		"other version": func(c []auth.ChosenRenewal, _ auth.ChosenRenewal) []auth.ChosenRenewal {
			c[1].SettingsVersion++
			return c
		},
	} {
		t.Run(name, func(t *testing.T) {
			e, me, k := severalEnv(t)
			asked := e.askingMachines(t, me, k, 3)
			chosen := e.choose(t, me, asked...)
			o, _, err := e.svc.SeveralRenewalsChallenge(e.ctx, slices.Clone(chosen[:2]), me.identityID, me.session.ID)
			if err != nil {
				t.Fatal(err)
			}
			_, err = e.svc.ApproveSeveralRenewals(e.ctx, change(slices.Clone(chosen[:2]), chosen[2]), me.identityID, me.session.ID, k.Assert(t, o, origin), "req")
			if reasonDetail(err) != "challenge" {
				t.Fatalf("got %v", err)
			}
			if n := e.pending(t, me); n != 3 {
				t.Fatalf("%d pending, want all 3", n)
			}
		})
	}
	t.Run("one request's own challenge", func(t *testing.T) {
		e, me, k := severalEnv(t)
		asked := e.askingMachines(t, me, k, 1)
		if _, err := e.svc.ApproveSeveralRenewals(e.ctx, e.choose(t, me, asked...), me.identityID, me.session.ID, k.Assert(t, e.challenge(t, me, asked[0].request), origin), "req"); reasonDetail(err) != "challenge" {
			t.Fatalf("got %v", err)
		}
	})
	t.Run("the set's challenge for one request", func(t *testing.T) {
		e, me, k := severalEnv(t)
		asked := e.askingMachines(t, me, k, 1)
		o, _, err := e.svc.SeveralRenewalsChallenge(e.ctx, e.choose(t, me, asked...), me.identityID, me.session.ID)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := e.svc.ApproveRenewal(e.ctx, asked[0].request, me.identityID, me.session.ID, k.Assert(t, o, origin), "req"); reasonDetail(err) != "challenge" {
			t.Fatalf("got %v", err)
		}
	})
	t.Run("another session", func(t *testing.T) {
		e, me, k := severalEnv(t)
		chosen := e.choose(t, me, e.askingMachines(t, me, k, 2)...)
		o, _, err := e.svc.SeveralRenewalsChallenge(e.ctx, chosen, me.identityID, me.session.ID)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := e.svc.ApproveSeveralRenewals(e.ctx, chosen, me.identityID, "ses_another", k.Assert(t, o, origin), "req"); reasonDetail(err) != "challenge" {
			t.Fatalf("got %v", err)
		}
	})
}

// What happens to one between the passkey prompt and the approval never
// takes the others down with it.
func TestApproveSeveralOneByOne(t *testing.T) {
	e, me, k := severalEnv(t)
	asked := e.askingMachines(t, me, k, 4)
	denied, revoked, disabled, fine := asked[0], asked[1], asked[2], asked[3]
	chosen := e.choose(t, me, asked...)
	o, bound, err := e.svc.SeveralRenewalsChallenge(e.ctx, chosen, me.identityID, me.session.ID)
	if err != nil || len(bound) != 4 {
		t.Fatalf("bound %v, %v", bound, err)
	}
	if _, err := e.svc.DenyRenewal(e.ctx, denied.request, me.identityID, "req_deny"); err != nil {
		t.Fatal(err)
	}
	e.exec(`UPDATE credentials SET revoked_at = ? WHERE id = ?`, e.micros(), revoked.id)
	e.exec(`UPDATE credentials SET renewal_disabled_at = ? WHERE id = ?`, e.micros(), disabled.id)
	results, err := e.svc.ApproveSeveralRenewals(e.ctx, chosen, me.identityID, me.session.ID, k.Assert(t, o, origin), "req_several")
	if err != nil {
		t.Fatal(err)
	}
	for id, want := range map[string]string{
		denied.request: auth.RenewalDenied, revoked.request: auth.RenewalChainEnded, disabled.request: auth.RenewalCancelled, fine.request: auth.RenewalApproved,
	} {
		if got := byID(t, results, id).Page.State.Status; got != want {
			t.Errorf("%s is %s, want %s", id, got, want)
		}
	}
}

// Requests the person can no longer approve still look approvable on their
// cards, so the check closes them and says why instead of leaving them out.
func TestApproveSeveralClosesWhatWasBlockedBefore(t *testing.T) {
	e, me, k := severalEnv(t)
	chosen := e.choose(t, me, e.askingMachines(t, me, k, 2)...)
	if _, err := e.svc.ChangeRemoteRenewalSettings(e.ctx, me.principal, auth.RemoteRenewalBlocked, 7200, 7*86400, auth.RememberedChange{}, nil, "req_set"); err != nil {
		t.Fatal(err)
	}
	o, bound, err := e.svc.SeveralRenewalsChallenge(e.ctx, chosen, me.identityID, me.session.ID)
	if err != nil || len(bound) != 2 {
		t.Fatalf("bound %v, %v", bound, err)
	}
	results, err := e.svc.ApproveSeveralRenewals(e.ctx, chosen, me.identityID, me.session.ID, k.Assert(t, o, origin), "req")
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range results {
		if r.QuoteStale || r.Page.State.Status != auth.RenewalRefused || r.Page.State.Rule != auth.RuleBlocked {
			t.Errorf("%+v, want refused as blocked", r)
		}
	}
}

func TestApproveSeveralExpiredAndStale(t *testing.T) {
	t.Run("expired between", func(t *testing.T) {
		e, me, k := severalEnv(t)
		first := e.askingMachines(t, me, k, 1)[0]
		e.clock.add(7 * time.Minute)
		second := e.askingMachines(t, me, k, 1)[0]
		chosen := e.choose(t, me, first, second)
		o, _, err := e.svc.SeveralRenewalsChallenge(e.ctx, chosen, me.identityID, me.session.ID)
		if err != nil {
			t.Fatal(err)
		}
		e.clock.add(4 * time.Minute)
		results, err := e.svc.ApproveSeveralRenewals(e.ctx, chosen, me.identityID, me.session.ID, k.Assert(t, o, origin), "req")
		if err != nil {
			t.Fatal(err)
		}
		if a, b := byID(t, results, first.request).Page.State.Status, byID(t, results, second.request).Page.State.Status; a != auth.RenewalExpired || b != auth.RenewalApproved {
			t.Fatalf("%s and %s, want expired and approved", a, b)
		}
	})
	t.Run("settings changed between", func(t *testing.T) {
		e, me, k := severalEnv(t)
		chosen := e.choose(t, me, e.askingMachines(t, me, k, 2)...)
		o, _, err := e.svc.SeveralRenewalsChallenge(e.ctx, chosen, me.identityID, me.session.ID)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := e.svc.ChangeRemoteRenewalSettings(e.ctx, me.principal, auth.RemoteRenewalAllowed, 3600, 7*86400, auth.RememberedChange{}, nil, "req_set"); err != nil {
			t.Fatal(err)
		}
		results, err := e.svc.ApproveSeveralRenewals(e.ctx, chosen, me.identityID, me.session.ID, k.Assert(t, o, origin), "req")
		if err != nil {
			t.Fatal(err)
		}
		for i, r := range results {
			if !r.QuoteStale || r.Page.State.Status != auth.RenewalPending || r.Page.QuotedExpiresAt >= chosen[i].QuotedExpiresAt {
				t.Errorf("%+v, want pending with the new, shorter time", r)
			}
		}
	})
	t.Run("left out before the prompt", func(t *testing.T) {
		e, me, k := severalEnv(t)
		asked := e.askingMachines(t, me, k, 2)
		chosen := e.choose(t, me, asked...)
		if _, err := e.svc.DenyRenewal(e.ctx, asked[0].request, me.identityID, "req_deny"); err != nil {
			t.Fatal(err)
		}
		_, bound, err := e.svc.SeveralRenewalsChallenge(e.ctx, chosen, me.identityID, me.session.ID)
		if err != nil || !slices.Equal(bound, []string{asked[1].request}) {
			t.Fatalf("bound %v, %v", bound, err)
		}
		if _, _, err := e.svc.SeveralRenewalsChallenge(e.ctx, chosen[:1], me.identityID, me.session.ID); reasonDetail(err) != "none-approvable" {
			t.Fatalf("got %v", err)
		}
	})
}

func TestApproveSeveralRefusesTheSet(t *testing.T) {
	e, me, k := severalEnv(t)
	chosen := e.choose(t, me, e.askingMachines(t, me, k, 2)...)
	other := e.otherPerson(t, me.identityID)
	if _, _, err := e.svc.SeveralRenewalsChallenge(e.ctx, chosen, other.identityID, other.session.ID); code(err) != "RESOURCE_NOT_FOUND" {
		t.Errorf("another person's: %v", err)
	}
	if _, err := e.svc.ApproveSeveralRenewals(e.ctx, chosen, other.identityID, other.session.ID, nil, "req"); code(err) != "RESOURCE_NOT_FOUND" {
		t.Errorf("another person's approval: %v", err)
	}
	many := make([]auth.ChosenRenewal, auth.MaxRenewalsAtOnce+1)
	for i := range many {
		many[i] = auth.ChosenRenewal{ID: fmt.Sprint("rnw_", i), QuotedExpiresAt: 1, SettingsVersion: 1}
	}
	for name, set := range map[string][]auth.ChosenRenewal{"none": nil, "twice": {chosen[0], chosen[0]}, "too many": many} {
		if _, _, err := e.svc.SeveralRenewalsChallenge(e.ctx, set, me.identityID, me.session.ID); code(err) != "VALIDATION_FAILED" {
			t.Errorf("%s: %v", name, err)
		}
	}
	if n := e.pending(t, me); n != 2 {
		t.Errorf("%d pending, want 2", n)
	}
}

// The note that a request came from elsewhere: only against an address the
// person approved before.
func TestRenewalAddressChanged(t *testing.T) {
	e, me, k := severalEnv(t)
	a := e.askingMachines(t, me, k, 1)[0]
	page := func(id string) bool {
		p, err := e.svc.GetRenewalPage(e.ctx, id, me.identityID)
		if err != nil {
			t.Fatal(err)
		}
		return p.AddressChanged
	}
	e.exec(`UPDATE renewal_requests SET requester_ip = '203.0.113.7' WHERE id = ?`, a.request)
	if page(a.request) {
		t.Error("a first request has nothing to differ from")
	}
	if _, err := e.approve(t, me, k, a.request); err != nil {
		t.Fatal(err)
	}
	// A second request of the same chain, from the renewed session.
	e.exec(`INSERT INTO renewal_requests (id, source_credential_id, identity_id, chain_id, operation_id, body_hash, candidate_hash, requester_ip, estimate_expires_at, created_at, expires_at)
		SELECT 'rnw_next', new_credential_id, identity_id, chain_id, operation_id, body_hash, ?, requester_ip, estimate_expires_at, ?, ? FROM renewal_requests WHERE id = ?`,
		auth.HashToken("next"), e.micros(), e.micros()+60e6, a.request)
	if page("rnw_next") {
		t.Error("the same address was called another one")
	}
	e.exec(`UPDATE renewal_requests SET requester_ip = '198.51.100.9' WHERE id = 'rnw_next'`)
	if !page("rnw_next") {
		t.Error("another address was not noted")
	}
}
