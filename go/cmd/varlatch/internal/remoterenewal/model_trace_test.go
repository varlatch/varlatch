// SPDX-License-Identifier: Apache-2.0

package remoterenewal

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/varlatch/varlatch/go/cmd/varlatch/internal/credseal"
	"github.com/varlatch/varlatch/go/cmd/varlatch/internal/credseal/credsealtest"
	"github.com/varlatch/varlatch/go/cmd/varlatch/internal/remoterenewal/model"
	"github.com/varlatch/varlatch/go/lib/jsjson"
)

// The model's interesting traces, replayed against the real state machine
// with the fake server: after each command the real state, abstracted,
// must equal the model's state after the same transitions, and the model's
// invariants must hold on it.

var errCrash = errors.New("crash (test)")

// mt is the model side of a trace.
type mt struct {
	t *testing.T
	s model.State
}

func newModel(t *testing.T) *mt { return &mt{t: t, s: model.Initial()} }

// do applies labels; "run" runs the CLI until it is idle.
func (m *mt) do(labels ...string) *mt {
	m.t.Helper()
	for _, l := range labels {
		var err error
		if l == "run" {
			m.s, err = model.RunCLI(m.s, model.Options{})
		} else {
			m.s, err = model.Apply(m.s, model.Options{}, l)
		}
		if err != nil {
			m.t.Fatal(err)
		}
	}
	return m
}

func (m *mt) cannot(label string) {
	m.t.Helper()
	if _, err := model.Apply(m.s, model.Options{}, label); err == nil {
		m.t.Fatalf("the model allows %q here", label)
	}
}

func ctx() context.Context { return context.Background() }

func must[T any](t *testing.T) func(T, error) T {
	return func(v T, err error) T {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
}

// start is `session renew --remote`: the request pending on the server.
func start(t *testing.T, h *harness, m *mt) {
	t.Helper()
	res := must[Result](t)(h.m.Start(ctx()))
	if res.Outcome != OutcomePending {
		t.Fatalf("start: %+v", res)
	}
	m.do("renew: write journal", "run")
	h.check(m.s)
}

func contact(t *testing.T, h *harness) Result {
	t.Helper()
	_, res, err := h.m.Contact(ctx())
	if err != nil {
		t.Fatal(err)
	}
	return res
}

func TestTraceHappyPath(t *testing.T) {
	h, m := newHarness(t), newModel(t)
	start(t, h, m)
	h.f.env("approve")
	m.do("approve")
	if res := contact(t, h); res.Outcome != OutcomeApproved {
		t.Fatalf("contact: %+v", res)
	}
	m.do("contact", "run")
	h.check(m.s)
	if got := h.storeToken(); TokenHash(got) != h.f.candidateHash {
		t.Fatal("the store does not hold the successor")
	}
	st := must[Status](t)(ReadStatus(h.env, h.server, mustEntry(t, h)))
	if !st.Enrolled || st.Pending != nil || st.ChainEndPending {
		t.Fatalf("status after a renewal: %+v", st)
	}
}

func mustEntry(t *testing.T, h *harness) any {
	t.Helper()
	e, err := loadEntry(h)
	if err != nil {
		t.Fatal(err)
	}
	return e
}

// TLA+ C4 (Amendment 1): a second process running the commit condition
// while logout is between its record write and its store write. With one
// lock hold it waits, sees the store changed, and ends the chain.
func TestTraceAmendment1SecondProcessWaitsForLogout(t *testing.T) {
	h, m := newHarness(t), newModel(t)
	done := make(chan []EndResult, 1)
	h.m.Crash = func(point string) error {
		if point != CrashAfterRecord {
			return nil
		}
		go func() {
			ends, err := h.second().RetryChainEnds(ctx())
			if err != nil {
				t.Error(err)
			}
			done <- ends
		}()
		select {
		case <-done:
			t.Fatal("the second process ran its commit condition while logout held the lock")
		case <-time.After(200 * time.Millisecond):
		}
		return nil
	}
	m.do("logout: write record")
	m.cannot("second process: cleanup")
	if _, err := h.m.Logout(h.f.sToken); err != nil {
		t.Fatal(err)
	}
	m.do("logout/sign-in: write store")
	ends := <-done
	if len(ends) != 1 || ends[0].Answer != EndEnded {
		t.Fatalf("second process: %+v", ends)
	}
	m.do("second process: cleanup")
	if _, err := h.m.RetryChainEnds(ctx()); err != nil {
		t.Fatal(err)
	}
	m.do("run")
	h.check(m.s)
}

// Round 11 P1-1: a crash during logout with a renewal outstanding. The
// record kept the renewal; the commit condition drops the record (the
// store still holds the source) and puts the renewal back, and the next
// contacts finish it.
func TestTraceCrashDuringLogoutWithPendingRenewal(t *testing.T) {
	h, m := newHarness(t), newModel(t)
	start(t, h, m)
	h.m.Crash = func(point string) error {
		if point == CrashAfterRecord {
			return errCrash
		}
		return nil
	}
	if _, err := h.m.Logout(h.f.sToken); !errors.Is(err, errCrash) {
		t.Fatalf("logout: %v", err)
	}
	h.m.Crash = nil
	m.do("logout: write record", "crash")
	h.check(m.s)
	ends, res, err := h.m.Contact(ctx())
	if err != nil {
		t.Fatal(err)
	}
	if len(ends) != 1 || ends[0].Answer != Dropped || res.Outcome != OutcomePending {
		t.Fatalf("contact: %+v %+v", ends, res)
	}
	m.do("contact", "run")
	h.check(m.s)
	h.f.env("approve")
	m.do("approve")
	if res := contact(t, h); res.Outcome != OutcomeApproved {
		t.Fatalf("contact: %+v", res)
	}
	m.do("contact", "run")
	h.check(m.s)
}

// Step 5's success path: an older writer puts the source back between
// the activation and the clear; the clear writes the successor back.
func TestTraceOlderWriterReinstallStep5Success(t *testing.T) {
	h, m := newHarness(t), newModel(t)
	start(t, h, m)
	h.f.env("approve")
	m.do("approve")
	h.m.Crash = func(point string) error {
		if point == CrashAfterActivate {
			h.olderWriter()
		}
		return nil
	}
	if res := contact(t, h); res.Outcome != OutcomeApproved {
		t.Fatalf("contact: %+v", res)
	}
	m.do("contact", "end: commit check", "resume: read status", "resume: apply", "activate: ok", "older writer restores source", "run")
	h.check(m.s)
}

// Step 5's 401 path: the chain is ended from the dashboard during the
// activation and an older writer puts the source back before the status
// read; the CLI writes the successor back, then sees chain-ended and
// deletes the entry and the key.
func TestTraceOlderWriterReinstallStep5Refused(t *testing.T) {
	h, m := newHarness(t), newModel(t)
	start(t, h, m)
	h.f.env("approve")
	m.do("approve")
	activated := false
	h.f.before = func(call string) {
		switch {
		case call == "activate":
			h.f.env("dashboard revoke")
			activated = true
		case call == "status" && activated:
			h.olderWriter()
			h.f.before = nil
		}
	}
	if res := contact(t, h); res.Outcome != OutcomeChainEnded {
		t.Fatalf("contact: %+v", res)
	}
	m.do("contact", "end: commit check", "resume: read status", "resume: apply", "dashboard revoke", "activate: 401",
		"older writer restores source", "activate: read status", "activate: apply")
	h.check(m.s)
}

// Step 6: the activation happened but its answer was lost (a crash), and
// an older writer put the source back; the next contact reads approved and
// activated and reinstalls the successor.
func TestTraceOlderWriterReinstallStep6(t *testing.T) {
	h, m := newHarness(t), newModel(t)
	start(t, h, m)
	h.f.env("approve")
	m.do("approve")
	h.m.Crash = func(point string) error {
		if point == CrashAfterActivate {
			return errCrash
		}
		return nil
	}
	if _, _, err := h.m.Contact(ctx()); !errors.Is(err, errCrash) {
		t.Fatalf("contact: %v", err)
	}
	h.m.Crash = nil
	m.do("contact", "end: commit check", "resume: read status", "resume: apply", "activate: ok", "crash")
	h.check(m.s)
	h.olderWriter()
	m.do("older writer restores source")
	h.check(m.s)
	if res := contact(t, h); res.Outcome != OutcomeApproved {
		t.Fatalf("contact: %+v", res)
	}
	m.do("contact", "run")
	h.check(m.s)
}

// A lapse: the approved successor expired before the machine used it
// (approval capped the source's expiry); the chain is over.
func TestTraceLapse(t *testing.T) {
	h, m := newHarness(t), newModel(t)
	start(t, h, m)
	h.f.env("approve")
	h.f.env("successor expires")
	m.do("approve", "successor expires")
	if res := contact(t, h); res.Outcome != OutcomeLapsed {
		t.Fatalf("contact: %+v", res)
	}
	m.do("contact", "run")
	h.check(m.s)
	if h.storeToken() != "" {
		t.Fatal("the entry stayed")
	}
}

// A lapse after the swap: the store already holds the successor (a crash
// after the install), and it expired unused; the 401 path ends it.
func TestTraceLapseAfterInstall(t *testing.T) {
	h, m := newHarness(t), newModel(t)
	start(t, h, m)
	h.f.env("approve")
	m.do("approve")
	h.m.Crash = func(point string) error {
		if point == CrashAfterInstall {
			return errCrash
		}
		return nil
	}
	if _, _, err := h.m.Contact(ctx()); !errors.Is(err, errCrash) {
		t.Fatalf("contact: %v", err)
	}
	h.m.Crash = nil
	m.do("contact", "end: commit check", "resume: read status", "resume: apply", "crash")
	h.check(m.s)
	h.f.env("successor expires")
	m.do("successor expires")
	if res := contact(t, h); res.Outcome != OutcomeLapsed {
		t.Fatalf("contact: %+v", res)
	}
	m.do("contact", "run")
	h.check(m.s)
}

// A sign-in that replaces an entry with an approved renewal outstanding:
// the record holds the source and the candidate (the tip) and the end
// route ends the whole chain.
func TestTraceReplacingSignInWithApprovedRenewal(t *testing.T) {
	h, m := newHarness(t), newModel(t)
	start(t, h, m)
	h.f.env("approve")
	m.do("approve")
	other := newToken(t)
	signed, err := h.m.Replace(jsjson.Object{{Key: "token", Value: other}, {Key: "signInMethod", Value: SignInDevice}})
	if err != nil || !signed.Recorded {
		t.Fatalf("replace: %+v %v", signed, err)
	}
	m.do("sign-in: write record", "logout/sign-in: write store")
	ends := must[[]EndResult](t)(h.m.RetryChainEnds(ctx()))
	if len(ends) != 1 || ends[0].Answer != EndEnded {
		t.Fatalf("ends: %+v", ends)
	}
	m.do("run")
	h.check(m.s)
}

// A denial clears the renewal and records it as the source's last outcome.
func TestTraceDenied(t *testing.T) {
	h, m := newHarness(t), newModel(t)
	start(t, h, m)
	h.f.env("deny/expire request")
	m.do("deny/expire request")
	if res := contact(t, h); res.Outcome != OutcomeDenied {
		t.Fatalf("contact: %+v", res)
	}
	m.do("contact", "run")
	h.check(m.s)
	st := must[Status](t)(ReadStatus(h.env, h.server, mustEntry(t, h)))
	if st.LastOutcome != OutcomeDenied || st.Pending != nil || !st.Enrolled {
		t.Fatalf("status: %+v", st)
	}
}

// Logout from an enrolled machine with the renewal installed: the end
// route ends the chain from its tip.
func TestTraceLogoutAfterRenewal(t *testing.T) {
	h, m := newHarness(t), newModel(t)
	start(t, h, m)
	h.f.env("approve")
	m.do("approve")
	contact(t, h)
	m.do("contact", "run")
	if _, err := h.m.Logout(h.storeToken()); err != nil {
		t.Fatal(err)
	}
	m.do("logout: write record", "logout/sign-in: write store")
	ends := must[[]EndResult](t)(h.m.RetryChainEnds(ctx()))
	if len(ends) != 1 || ends[0].Answer != EndEnded {
		t.Fatalf("ends: %+v", ends)
	}
	m.do("run")
	h.check(m.s)
}

// TestTracesProtected replays every trace with the files sealed.
func TestTracesProtected(t *testing.T) {
	credsealtest.Use(t)
	protectedHarness = true
	defer func() { protectedHarness = false }()
	for name, trace := range map[string]func(*testing.T){
		"HappyPath":                             TestTraceHappyPath,
		"Amendment1SecondProcessWaitsForLogout": TestTraceAmendment1SecondProcessWaitsForLogout,
		"CrashDuringLogoutWithPendingRenewal":   TestTraceCrashDuringLogoutWithPendingRenewal,
		"OlderWriterReinstallStep5Success":      TestTraceOlderWriterReinstallStep5Success,
		"OlderWriterReinstallStep5Refused":      TestTraceOlderWriterReinstallStep5Refused,
		"OlderWriterReinstallStep6":             TestTraceOlderWriterReinstallStep6,
		"Lapse":                                 TestTraceLapse,
		"LapseAfterInstall":                     TestTraceLapseAfterInstall,
		"ReplacingSignInWithApprovedRenewal":    TestTraceReplacingSignInWithApprovedRenewal,
		"Denied":                                TestTraceDenied,
		"LogoutAfterRenewal":                    TestTraceLogoutAfterRenewal,
	} {
		t.Run(name, trace)
	}
}

// TestProtectedKeyUnusable: while the key cannot be used, no step takes the
// stored session for replaced or missing: nothing is sent or written.
func TestProtectedKeyUnusable(t *testing.T) {
	credsealtest.Use(t)
	protectedHarness = true
	defer func() { protectedHarness = false }()
	h, m := newHarness(t), newModel(t)
	start(t, h, m)
	machine := credseal.Machine
	credsealtest.Use(t).Err = errors.New("locked")
	for name, step := range map[string]func() error{
		"contact": func() error { _, _, err := h.m.Contact(ctx()); return err },
		"start":   func() error { _, err := h.m.Start(ctx()); return err },
		"replace": func() error {
			_, err := h.m.Replace(jsjson.Object{{Key: "token", Value: "another"}})
			return err
		},
		"logout":  func() error { _, err := h.m.Logout(""); return err },
		"servers": func() error { _, err := Servers(h.env); return err },
	} {
		if err := step(); !isSealed(err) {
			t.Errorf("%s: %v", name, err)
		}
	}
	credseal.Machine = machine
	h.check(m.s)
}
