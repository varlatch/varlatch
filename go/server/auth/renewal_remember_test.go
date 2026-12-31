// SPDX-License-Identifier: AGPL-3.0-or-later

package auth_test

import (
	"crypto/mldsa"
	"encoding/base64"
	"testing"
	"time"

	"github.com/varlatch/varlatch/go/server/auth"
)

// Remembered machines (ADR-0082 Decision 2), through the service.

const day = 24 * time.Hour

// twoKeyed is an enrolled machine that signs with both keys.
type twoKeyed struct {
	*machine
	pq    *mldsa.PrivateKey
	chain string
}

func (e *env) bothSigned(t *testing.T, m twoKeyed, operation, method, path, op string, body []byte) auth.MachineCall {
	t.Helper()
	call := e.signed(m.key, m.token, operation, method, path, op, body, 0)
	sig, err := m.pq.Sign(nil, auth.ProofMessage(testInstallation, auth.HashToken(m.token), call.Proof), &mldsa.Options{Context: auth.ProofMLDSAContext})
	if err != nil {
		t.Fatal(err)
	}
	call.Proof.SignatureMLDSA65 = sig
	return call
}

// stageTwoKeyed proposes both keys for a fresh CLI session of 2 hours.
func (e *env) stageTwoKeyed(t *testing.T, me signedIn) (twoKeyed, string) {
	t.Helper()
	m := twoKeyed{machine: &machine{}}
	m.token, m.id = e.cliToken(me.identityID, 2*time.Hour)
	m.key, m.pub = machineKey(t)
	var err error
	if m.pq, err = mldsa.GenerateKey(mldsa.MLDSA65()); err != nil {
		t.Fatal(err)
	}
	op := newOperationID(t)
	en, _, err := e.svc.CreateEnrollment(e.ctx, e.bothSigned(t, m, auth.ProofEnrollmentCreate, "POST", "/v1/auth/renewal-enrollments", op, enrollBody(op, m.pub)),
		auth.MachineKey{Ed25519: m.pub, MLDSA65: base64.RawURLEncoding.EncodeToString(m.pq.PublicKey().Bytes())}, "")
	if err != nil {
		t.Fatal(err)
	}
	return m, en.ID
}

func (e *env) enrollTwoKeyed(t *testing.T, me signedIn, k *softKey, remember bool) twoKeyed {
	t.Helper()
	m, id := e.stageTwoKeyed(t, me)
	o, err := e.svc.EnrollmentChallenge(e.ctx, id, me.identityID, me.session.ID, remember)
	if err != nil {
		t.Fatal(err)
	}
	en, err := e.svc.ConfirmEnrollment(e.ctx, id, me.identityID, me.session.ID, k.Assert(t, o, origin), nil, remember, "req_confirm")
	if err != nil {
		t.Fatal(err)
	}
	m.chain = *en.ChainID
	return m
}

func (e *env) askBoth(t *testing.T, m twoKeyed) (auth.RenewalState, string, error) {
	t.Helper()
	candidate := auth.GenerateToken(auth.KindCLI)
	op := newOperationID(t)
	st, _, err := e.svc.CreateRenewal(e.ctx, e.bothSigned(t, m, auth.ProofRenewalCreate, "POST", "/v1/auth/renewals", op, renewBody(op, auth.HashToken(candidate))), auth.HashToken(candidate))
	return st, candidate, err
}

// remembering sets the installation's remembered machine settings.
func (e *env) remembering(t *testing.T, me signedIn, mode string, period, session int64) {
	t.Helper()
	if _, err := e.svc.ChangeRemoteRenewalSettings(e.ctx, me.principal, auth.RemoteRenewalAllowed, 7200, 7*86400,
		auth.RememberedChange{Mode: &mode, PeriodSeconds: &period, SessionSeconds: &session}, nil, "req_set"); err != nil {
		t.Fatal(err)
	}
}

func (e *env) remember(t *testing.T, me signedIn, k *softKey, chain string) error {
	t.Helper()
	o, err := e.svc.RememberChallenge(e.ctx, chain, me.identityID, me.session.ID)
	if err != nil {
		return err
	}
	return e.svc.RememberMachine(e.ctx, chain, me.identityID, me.session.ID, k.Assert(t, o, origin), "req_remember")
}

func (e *env) onlyMachine(t *testing.T, me signedIn) auth.Machine {
	t.Helper()
	machines, _ := e.machines(t, me)
	if len(machines) != 1 {
		t.Fatalf("machines %+v", machines)
	}
	return machines[0]
}

func ruleDetail(err error) string {
	if de := domainErr(err); de != nil {
		r, _ := de.Details.Get("rule")
		s, _ := r.(string)
		return s
	}
	return ""
}

// The one rule, just before and after each limit: when a machine whose
// session (2 hours) started now may still ask.
func TestRememberedLimits(t *testing.T) {
	const session = 2 * time.Hour
	type env2 struct {
		e  *env
		me signedIn
		k  *softKey
		m  twoKeyed
	}
	cases := []struct {
		name     string
		remember bool
		change   func(t *testing.T, x env2)
		after    time.Duration
		rule     string
	}{
		{"not remembered, inside 24 hours", false, nil, session + day - time.Minute, ""},
		{"not remembered, at 24 hours", false, nil, session + day, auth.RuleSignInAgain},
		{"remembered, past 24 hours", true, nil, session + day, ""},
		{"remembered, past the maximum age", true, nil, 8 * day, ""},
		{"remembered, inside the period", true, nil, session + 30*day - time.Minute, ""},
		{"remembered, at the period", true, nil, session + 30*day, auth.RuleSignInAgain},
		{"stopped halfway", true, func(t *testing.T, x env2) {
			if err := x.e.svc.ForgetMachine(x.e.ctx, x.m.chain, x.me.identityID, "req"); err != nil {
				t.Fatal(err)
			}
		}, session + day, auth.RuleSignInAgain},
		{"blocked halfway", true, func(t *testing.T, x env2) {
			x.e.remembering(t, x.me, auth.RemoteRenewalBlocked, 30*86400, 43200)
		}, session + day, auth.RuleSignInAgain},
		{"remote renewal blocked", true, func(t *testing.T, x env2) {
			if _, err := x.e.svc.ChangeRemoteRenewalSettings(x.e.ctx, x.me.principal, auth.RemoteRenewalBlocked, 7200, 7*86400, auth.RememberedChange{}, nil, "req"); err != nil {
				t.Fatal(err)
			}
		}, session, auth.RuleBlocked},
		{"turned off", true, func(t *testing.T, x env2) {
			if err := x.e.svc.DisableRemoteRenewal(x.e.ctx, x.me.principal, x.m.id, "req"); err != nil {
				t.Fatal(err)
			}
		}, session, auth.RuleDisabled},
		{"revoked", true, func(t *testing.T, x env2) {
			if err := x.e.svc.RevokeOwnCredential(x.e.ctx, x.me.principal, x.m.id); err != nil {
				t.Fatal(err)
			}
		}, session, auth.RuleSignInAgain},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			e := newEnv(t)
			k := newSoftKey(t)
			me := e.dashboard(k)
			e.remembering(t, me, auth.RemoteRenewalAllowed, 30*86400, 43200)
			m := e.enrollTwoKeyed(t, me, k, c.remember)
			if c.change != nil {
				c.change(t, env2{e, me, k, m})
			}
			e.clock.add(c.after)
			// The list and admission say the same.
			machines, _ := e.machines(t, me)
			for _, listed := range machines {
				if listed.Rule != c.rule || (listed.AskUntil > e.micros()) != (c.rule == "") {
					t.Errorf("listed %+v, want rule %q", listed, c.rule)
				}
			}
			_, _, err := e.askBoth(t, m)
			if rule, _ := ruleOf(err); rule != c.rule || (err == nil) != (c.rule == "") {
				t.Fatalf("got %q (%v), want %q", rule, err, c.rule)
			}
		})
	}
}

// A remembered machine renews for the remembered length, past the chain's
// maximum age, again and again; an old copy of its files stops working.
func TestRememberedMachineRenews(t *testing.T) {
	e := newEnv(t)
	k := newSoftKey(t)
	me := e.dashboard(k)
	e.remembering(t, me, auth.RemoteRenewalAllowed, 30*86400, 43200)
	m := e.enrollTwoKeyed(t, me, k, true)
	if n := e.events("authentication.renewal_machine_remembered"); n != 1 {
		t.Fatalf("%d remembered events", n)
	}
	for i := range 2 {
		old := m
		e.clock.add(20 * day)
		st, candidate, err := e.askBoth(t, m)
		if err != nil {
			t.Fatalf("renewal %d: %v", i, err)
		}
		page, err := e.svc.GetRenewalPage(e.ctx, st.RequestID, me.identityID)
		if err != nil || page.Capped || page.ChainEndsAt != 0 || page.QuotedExpiresAt != st.EstimateExpiresAt {
			t.Fatalf("page %+v %v", page, err)
		}
		if left := page.QuotedExpiresAt - e.micros(); left > (12*time.Hour).Microseconds() || left < (12*time.Hour-2*time.Minute).Microseconds() {
			t.Fatalf("a session of %v", time.Duration(left)*time.Microsecond)
		}
		if after, err := e.approve(t, me, k, st.RequestID); err != nil || after.State.Status != auth.RenewalApproved {
			t.Fatalf("approval %+v %v", after, err)
		}
		if p, reason, err := e.svc.Authenticate(e.ctx, candidate); err != nil || p == nil {
			t.Fatalf("first use %q %v", reason, err)
		} else {
			next := *m.machine
			next.token, next.id = candidate, p.Credential.ID
			m.machine = &next
		}
		if _, _, err := e.askBoth(t, old); err == nil {
			t.Fatal("an old copy of the files asked after the machine renewed")
		}
	}
	creds, err := e.svc.ListOwnCredentials(e.ctx, me.identityID)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range creds {
		if c.RemoteRenewal != nil && (c.RemoteRenewal.ChainEndsAt != nil || c.RemoteRenewal.OpenUntil == nil || *c.RemoteRenewal.OpenUntil != *c.ExpiresAt+(30*day).Microseconds()) {
			t.Fatalf("credential %+v", c.RemoteRenewal)
		}
	}
}

// A request waiting when remembering stops is decided by the ordinary limits.
func TestForgottenWhileWaiting(t *testing.T) {
	e := newEnv(t)
	k := newSoftKey(t)
	me := e.dashboard(k)
	e.remembering(t, me, auth.RemoteRenewalAllowed, 30*86400, 43200)
	m := e.enrollTwoKeyed(t, me, k, true)
	e.clock.add(3 * day)
	st, _, err := e.askBoth(t, m)
	if err != nil {
		t.Fatal(err)
	}
	o := e.challenge(t, me, st.RequestID)
	if err := e.svc.ForgetMachine(e.ctx, m.chain, me.identityID, "req"); err != nil {
		t.Fatal(err)
	}
	page, err := e.svc.ApproveRenewal(e.ctx, st.RequestID, me.identityID, me.session.ID, k.Assert(t, o, origin), "req")
	if err != nil || page.State.Status != auth.RenewalRefused || page.State.Rule != auth.RuleSignInAgain {
		t.Fatalf("%+v %v", page.State, err)
	}
	// Stopping again changes nothing.
	if err := e.svc.ForgetMachine(e.ctx, m.chain, me.identityID, "req"); err != nil || e.events("authentication.renewal_machine_forgotten") != 1 {
		t.Fatalf("%v, %d events", err, e.events("authentication.renewal_machine_forgotten"))
	}
}

// What can be remembered, by whom, and with which passkey confirmation.
func TestRememberMachine(t *testing.T) {
	e := newEnv(t)
	k := newSoftKey(t)
	me := e.dashboard(k)
	m := e.enrollTwoKeyed(t, me, k, false)
	// Blocked until an admin allows it, also while enrolling.
	if err := e.remember(t, me, k, m.chain); ruleDetail(err) != auth.RuleRememberBlocked {
		t.Fatalf("by default: %v", err)
	}
	_, staged := e.stageTwoKeyed(t, me)
	if _, err := e.svc.EnrollmentChallenge(e.ctx, staged, me.identityID, me.session.ID, true); ruleDetail(err) != auth.RuleRememberBlocked {
		t.Fatalf("enrolling by default: %v", err)
	}
	e.remembering(t, me, auth.RemoteRenewalAllowed, 30*86400, 43200)
	other := e.otherPerson(t, me.identityID)
	if _, err := e.svc.RememberChallenge(e.ctx, m.chain, other.identityID, other.session.ID); codeOf(err) != "RESOURCE_NOT_FOUND" {
		t.Fatalf("another person: %v", err)
	}
	if err := e.svc.ForgetMachine(e.ctx, m.chain, other.identityID, "req"); codeOf(err) != "RESOURCE_NOT_FOUND" {
		t.Fatalf("another person forgets: %v", err)
	}

	// A confirmation of the enrollment alone does not remember, nor one to
	// remember another machine; a used one does not count twice.
	o, err := e.svc.EnrollmentChallenge(e.ctx, staged, me.identityID, me.session.ID, false)
	if err != nil {
		t.Fatal(err)
	}
	plain := k.Assert(t, o, origin)
	if _, err := e.svc.ConfirmEnrollment(e.ctx, staged, me.identityID, me.session.ID, plain, nil, true, "req"); codeOf(err) != "PERMISSION_DENIED" {
		t.Fatalf("remembered with a plain confirmation: %v", err)
	}
	if err := e.svc.RememberMachine(e.ctx, m.chain, me.identityID, me.session.ID, plain, "req"); codeOf(err) != "PERMISSION_DENIED" {
		t.Fatalf("remembered with another confirmation: %v", err)
	}
	if got := e.onlyMachine(t, me); got.Remembered || got.RememberRule != "" {
		t.Fatalf("%+v", got)
	}
	if o, err = e.svc.RememberChallenge(e.ctx, m.chain, me.identityID, me.session.ID); err != nil {
		t.Fatal(err)
	}
	own := k.Assert(t, o, origin)
	if err := e.svc.RememberMachine(e.ctx, m.chain, me.identityID, me.session.ID, own, "req"); err != nil {
		t.Fatal(err)
	}
	if got := e.onlyMachine(t, me); !got.Remembered {
		t.Fatalf("%+v", got)
	}
	if err := e.svc.ForgetMachine(e.ctx, m.chain, me.identityID, "req"); err != nil {
		t.Fatal(err)
	}
	if err := e.svc.RememberMachine(e.ctx, m.chain, me.identityID, me.session.ID, own, "req"); codeOf(err) != "PERMISSION_DENIED" {
		t.Fatalf("a used confirmation: %v", err)
	}

	// A chain that is over by the ordinary limits is not brought back.
	e.clock.add(2*time.Hour + day)
	if err := e.remember(t, me, k, m.chain); ruleDetail(err) != auth.RuleSignInAgain {
		t.Fatalf("a chain that is over: %v", err)
	}
}

func TestOneKeyIsNotRemembered(t *testing.T) {
	e := newEnv(t)
	k := newSoftKey(t)
	me := e.dashboard(k)
	e.remembering(t, me, auth.RemoteRenewalAllowed, 30*86400, 43200)
	e.enrollMachine(t, me, k)
	got := e.onlyMachine(t, me)
	if got.RememberRule != auth.RuleOneKey {
		t.Fatalf("%+v", got)
	}
	if err := e.remember(t, me, k, got.ChainID); ruleDetail(err) != auth.RuleOneKey {
		t.Fatalf("%v", err)
	}
	_, en := e.stage(t, me.identityID)
	if _, err := e.svc.EnrollmentChallenge(e.ctx, en.ID, me.identityID, me.session.ID, true); ruleDetail(err) != auth.RuleOneKey {
		t.Fatalf("%v", err)
	}
}

func TestRememberedSettings(t *testing.T) {
	e := newEnv(t)
	me := e.dashboard(newSoftKey(t))
	st, err := e.svc.RemoteRenewalSettings(e.ctx)
	if err != nil || st.Remembered != auth.RemoteRenewalBlocked || st.RememberedPeriodSeconds != 90*86400 || st.RememberedSessionSeconds != 12*3600 {
		t.Fatalf("defaults %+v %v", st, err)
	}
	set := func(c auth.RememberedChange) (auth.RenewalSettings, error) {
		return e.svc.ChangeRemoteRenewalSettings(e.ctx, me.principal, auth.RemoteRenewalAllowed, 7200, 7*86400, c, nil, "req")
	}
	mode, bad := "allowed", "sometimes"
	for _, n := range []int64{7*86400 - 1, 365*86400 + 1} {
		if _, err := set(auth.RememberedChange{PeriodSeconds: &n}); codeOf(err) != "VALIDATION_FAILED" {
			t.Fatalf("a period of %d: %v", n, err)
		}
	}
	for _, n := range []int64{1799, 86401} {
		if _, err := set(auth.RememberedChange{SessionSeconds: &n}); codeOf(err) != "VALIDATION_FAILED" {
			t.Fatalf("a session of %d: %v", n, err)
		}
	}
	if _, err := set(auth.RememberedChange{Mode: &bad}); codeOf(err) != "VALIDATION_FAILED" {
		t.Fatalf("%v", err)
	}
	if st, err = set(auth.RememberedChange{Mode: &mode}); err != nil || st.Remembered != mode || st.RememberedPeriodSeconds != 90*86400 {
		t.Fatalf("%+v %v", st, err)
	}
	// An older client, which sends none of them, changes none.
	if st, err = set(auth.RememberedChange{}); err != nil || st.Remembered != mode {
		t.Fatalf("%+v %v", st, err)
	}
}

// Blocking remembering does not hide a remembered machine that could ask again
// once it is allowed: its person can still see and end it.
func TestBlockedRememberedMachineStaysListed(t *testing.T) {
	e := newEnv(t)
	k := newSoftKey(t)
	me := e.dashboard(k)
	e.remembering(t, me, auth.RemoteRenewalAllowed, 90*86400, 43200)
	e.enrollTwoKeyed(t, me, k, true)
	e.remembering(t, me, auth.RemoteRenewalBlocked, 90*86400, 43200)
	e.clock.add(40 * day)
	if got := e.onlyMachine(t, me); !got.Remembered || got.State != auth.MachineSignIn {
		t.Fatalf("%+v", got)
	}
	e.clock.add(60 * day)
	if machines, _ := e.machines(t, me); len(machines) != 0 {
		t.Fatalf("past its period: %+v", machines)
	}
}
