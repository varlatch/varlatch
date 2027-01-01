// SPDX-License-Identifier: AGPL-3.0-or-later

package auth_test

import (
	"strings"
	"testing"
	"time"

	"github.com/varlatch/varlatch/go/server/auth"
)

// enrollNamed enrolls a machine that proposes a name, confirmed with chosen
// (nil: as suggested).
func (e *env) enrollNamed(t *testing.T, me signedIn, k *softKey, proposed string, chosen *string) (*machine, auth.EnrollmentPage, error) {
	t.Helper()
	m := &machine{}
	m.token, m.id = e.cliToken(me.identityID, 2*time.Hour)
	m.key, m.pub = machineKey(t)
	op := newOperationID(t)
	en, _, err := e.svc.CreateEnrollment(e.ctx, e.signed(m.key, m.token, auth.ProofEnrollmentCreate, "POST", "/v1/auth/renewal-enrollments", op, enrollBody(op, m.pub), 0), auth.MachineKey{Ed25519: m.pub}, proposed)
	if err != nil {
		t.Fatal(err)
	}
	page, err := e.svc.GetEnrollmentPage(e.ctx, en.ID, me.identityID)
	if err != nil {
		t.Fatal(err)
	}
	o, err := e.svc.EnrollmentChallenge(e.ctx, en.ID, me.identityID, me.session.ID, false)
	if err != nil {
		t.Fatal(err)
	}
	_, err = e.svc.ConfirmEnrollment(e.ctx, en.ID, me.identityID, me.session.ID, k.Assert(t, o, origin), chosen, false, "req_confirm")
	return m, page, err
}

func (e *env) machines(t *testing.T, me signedIn) ([]auth.Machine, []auth.MachineSession) {
	t.Helper()
	machines, sessions, err := e.svc.ListMachines(e.ctx, me.identityID)
	if err != nil {
		t.Fatal(err)
	}
	return machines, sessions
}

func machineNamed(t *testing.T, machines []auth.Machine, name string) auth.Machine {
	t.Helper()
	for _, m := range machines {
		if m.Name == name {
			return m
		}
	}
	t.Fatalf("no machine %q in %+v", name, machines)
	return auth.Machine{}
}

func TestMachineNames(t *testing.T) {
	e := newEnv(t)
	k := newSoftKey(t)
	me := e.dashboard(k)
	if _, page, err := e.enrollNamed(t, me, k, "  thinkpad\u200b ", nil); err != nil || page.Machine != "thinkpad" || page.NameTaken {
		t.Fatalf("%+v %v", page, err)
	}
	// The same name again gets a number; its look-alikes are the same name.
	if _, page, err := e.enrollNamed(t, me, k, "THINKPAD", nil); err != nil || !page.NameTaken || page.SuggestedName != "THINKPAD 2" {
		t.Fatalf("%+v %v", page, err)
	}
	for _, taken := range []string{"thinkpad", "Think\u200bPad", "\uff54hinkpad", " thinkpad 2 "} {
		if _, _, err := e.enrollNamed(t, me, k, "x", &taken); codeOf(err) != "VALIDATION_FAILED" || reasonOf(err) != "name-taken" {
			t.Fatalf("%q: %v", taken, err)
		}
	}
	long := strings.Repeat("a", 65)
	for _, bad := range []string{"", " \u200b\n", long} {
		if _, _, err := e.enrollNamed(t, me, k, "x", &bad); codeOf(err) != "VALIDATION_FAILED" || reasonOf(err) == "name-taken" {
			t.Fatalf("%q: %v", bad, err)
		}
	}
	// A proposal is cut, not refused.
	if _, page, err := e.enrollNamed(t, me, k, long, nil); err != nil || page.SuggestedName != long[:64] {
		t.Fatalf("%+v %v", page, err)
	}
	machines, _ := e.machines(t, me)
	if len(machines) != 3 {
		t.Fatalf("%+v", machines)
	}
	second := machineNamed(t, machines, "THINKPAD 2")
	rename := func(who signedIn, chain, name string) error {
		return e.svc.RenameMachine(e.ctx, who.identityID, chain, name, "req_rename")
	}
	if err := rename(me, second.ChainID, "ThinkPad"); reasonOf(err) != "name-taken" {
		t.Fatalf("rename to a taken name: %v", err)
	}
	// Its own name in another case is no conflict.
	if err := rename(me, second.ChainID, "thinkpad 2"); err != nil {
		t.Fatal(err)
	}
	if err := rename(me, second.ChainID, "attic"); err != nil {
		t.Fatal(err)
	}
	machines, _ = e.machines(t, me)
	if got := machineNamed(t, machines, "attic"); got.ChainID != second.ChainID || !got.Named {
		t.Fatalf("%+v", got)
	}
	if n := e.events("authentication.renewal_machine_renamed"); n != 2 {
		t.Fatalf("%d rename events", n)
	}
	other := e.otherPerson(t, me.identityID)
	if err := rename(other, second.ChainID, "mine"); codeOf(err) != "RESOURCE_NOT_FOUND" {
		t.Fatalf("another person's machine: %v", err)
	}
	if err := rename(me, "chn_none", "mine"); codeOf(err) != "RESOURCE_NOT_FOUND" {
		t.Fatalf("no machine: %v", err)
	}
	if got, _ := e.machines(t, other); len(got) != 0 {
		t.Fatalf("another person sees %+v", got)
	}
}

// A session's name that says only how it was signed in names no machine.
func TestGenericSessionNames(t *testing.T) {
	e := newEnv(t)
	k := newSoftKey(t)
	me := e.dashboard(k)
	_, id := e.cliToken(me.identityID, time.Hour)
	e.exec(`UPDATE credentials SET name = 'browser-handoff login', client = 'varlatch CLI 0.71.0 on Linux' WHERE id = ?`, id)
	if _, sessions := e.machines(t, me); len(sessions) != 1 || sessions[0].Name != "varlatch CLI 0.71.0 on Linux" {
		t.Fatalf("%+v", sessions)
	}
	m, _, err := e.enrollNamed(t, me, k, "", nil)
	if err != nil {
		t.Fatal(err)
	}
	machines, _ := e.machines(t, me)
	if machines[0].CredentialID != m.id || machines[0].Name != "build-box" {
		t.Fatalf("a session's own name: %+v", machines)
	}
}

// Two machines enrolled before names can share their sessions' name: both
// are listed.
func TestUnnamedMachinesDoNotHideEachOther(t *testing.T) {
	e := newEnv(t)
	k := newSoftKey(t)
	me := e.dashboard(k)
	e.enrollMachine(t, me, k)
	off := e.enrollMachine(t, me, k)
	e.exec(`UPDATE renewal_enrollments SET machine_name = NULL`)
	e.exec(`UPDATE credentials SET expires_at = ? WHERE id = ?`, e.clock.now().Add(-48*time.Hour).UnixMicro(), off.id)
	if machines, _ := e.machines(t, me); len(machines) != 2 || machines[1].State != auth.MachineSignIn {
		t.Fatalf("%+v", machines)
	}
}

// A renewed machine is one machine and keeps its name; a request shows the
// name; a revoked one is gone and frees it.
func TestMachineIsItsChain(t *testing.T) {
	e := newEnv(t)
	k := newSoftKey(t)
	me := e.dashboard(k)
	m, _, err := e.enrollNamed(t, me, k, "thinkpad", nil)
	if err != nil {
		t.Fatal(err)
	}
	e.clock.add(time.Hour)
	st, candidate, _, err := e.ask(t, m)
	if err != nil {
		t.Fatal(err)
	}
	machines, _ := e.machines(t, me)
	if len(machines) != 1 || machines[0].State != auth.MachineWaiting || machines[0].Request == nil || machines[0].Request.ID != st.RequestID || machines[0].Request.Machine != "thinkpad" {
		t.Fatalf("waiting %+v", machines)
	}
	chain := machines[0].ChainID
	if _, err := e.approve(t, me, k, st.RequestID); err != nil {
		t.Fatal(err)
	}
	machines, _ = e.machines(t, me)
	if len(machines) != 1 || machines[0].State != auth.MachineSignedIn || machines[0].PickedUp || machines[0].CredentialID == m.id {
		t.Fatalf("approved %+v", machines)
	}
	if _, _, err := e.svc.Authenticate(e.ctx, candidate); err != nil {
		t.Fatal(err)
	}
	machines, _ = e.machines(t, me)
	if len(machines) != 1 || !machines[0].PickedUp || machines[0].ChainID != chain || machines[0].Name != "thinkpad" || machines[0].AskUntil == 0 {
		t.Fatalf("used %+v", machines)
	}
	e.exec(`UPDATE credentials SET revoked_at = ? WHERE chain_id = ?`, e.micros(), chain)
	if machines, _ = e.machines(t, me); len(machines) != 0 {
		t.Fatalf("revoked %+v", machines)
	}
	if err := e.svc.RenameMachine(e.ctx, me.identityID, chain, "ghost", "req"); codeOf(err) != "RESOURCE_NOT_FOUND" {
		t.Fatalf("renamed a revoked machine: %v", err)
	}
	if _, page, err := e.enrollNamed(t, me, k, "thinkpad", nil); err != nil || page.NameTaken {
		t.Fatalf("name not freed: %+v %v", page, err)
	}
}

func TestMachineStates(t *testing.T) {
	e := newEnv(t)
	k := newSoftKey(t)
	me := e.dashboard(k)
	names := []string{"signs-in", "can-ask", "waits"}
	byName := map[string]*machine{}
	for _, name := range names {
		m, _, err := e.enrollNamed(t, me, k, name, nil)
		if err != nil {
			t.Fatal(err)
		}
		byName[name] = m
	}
	e.exec(`UPDATE credentials SET renewal_disabled_at = ? WHERE id = ?`, e.micros(), byName["signs-in"].id)
	e.clock.add(3 * time.Hour)
	if _, _, _, err := e.ask(t, byName["waits"]); err != nil {
		t.Fatal(err)
	}
	if _, _, err := e.enrollNamed(t, me, k, "fresh", nil); err != nil {
		t.Fatal(err)
	}
	e.cliToken(me.identityID, time.Hour)
	machines, sessions := e.machines(t, me)
	var got []string
	for _, m := range machines {
		got = append(got, m.Name+":"+m.State)
	}
	if want := "waits:waiting fresh:signed-in can-ask:can-ask signs-in:sign-in"; strings.Join(got, " ") != want {
		t.Fatalf("got %v, want %s", got, want)
	}
	if len(sessions) != 1 || sessions[0].Name != "build-box" {
		t.Fatalf("sessions %+v", sessions)
	}
	if m := machineNamed(t, machines, "signs-in"); m.Rule != auth.RuleDisabled || m.AskUntil != 0 {
		t.Fatalf("%+v", m)
	}
	// Turned off and over, it holds no name: the next machine takes it, and
	// the old one is no longer listed.
	if _, page, err := e.enrollNamed(t, me, k, "signs-in", nil); err != nil || page.NameTaken {
		t.Fatalf("%+v %v", page, err)
	}
	machines, _ = e.machines(t, me)
	if m := machineNamed(t, machines, "signs-in"); m.State != auth.MachineSignedIn || len(machines) != 4 {
		t.Fatalf("%+v", machines)
	}
	// 30 days after their sessions, none is listed.
	e.clock.add(31 * 24 * time.Hour)
	if machines, sessions = e.machines(t, me); len(machines) != 0 || len(sessions) != 0 {
		t.Fatalf("after 31 days %+v %+v", machines, sessions)
	}
}

// TestEndedChainNamesItsMachine: the end route gives the name of a machine
// that was still allowed to ask, once, so a new sign-in there can offer to
// keep that on. What its person turned off or signed out is not offered.
func TestEndedChainNamesItsMachine(t *testing.T) {
	for name, c := range map[string]struct {
		before func(e *env, me signedIn, m *machine) error
		want   string
	}{
		"allowed to ask": {func(*env, signedIn, *machine) error { return nil }, "Desk PC"},
		"session over":   {func(e *env, _ signedIn, _ *machine) error { e.clock.add(13 * time.Hour); return nil }, "Desk PC"},
		"turned off": {func(e *env, me signedIn, m *machine) error {
			return e.svc.DisableRemoteRenewal(e.ctx, me.principal, m.id, "req")
		}, ""},
		"ended already": {func(e *env, _ signedIn, m *machine) error {
			_, _, err := e.svc.EndRenewalChains(e.ctx, []string{m.token}, "req")
			return err
		}, ""},
	} {
		t.Run(name, func(t *testing.T) {
			e := newEnv(t)
			k := newSoftKey(t)
			me := e.dashboard(k)
			chosen := "Desk PC"
			m, _, err := e.enrollNamed(t, me, k, "beelink", &chosen)
			if err != nil {
				t.Fatal(err)
			}
			if err := c.before(e, me, m); err != nil {
				t.Fatal(err)
			}
			answer, got, err := e.svc.EndRenewalChains(e.ctx, []string{m.token}, "req_end")
			if err != nil || answer != auth.ChainEndEnded || got != c.want {
				t.Fatalf("%q %q %v", answer, got, err)
			}
		})
	}
}
