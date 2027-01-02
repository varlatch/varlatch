// SPDX-License-Identifier: Apache-2.0

package remoterenewal

import (
	"slices"
	"testing"
)

// Cancel (Decision 2's signed cancel route, Decision 9's Cancel action)
// against the fake server.

func readStatus(t *testing.T, h *harness) Status {
	t.Helper()
	entry, err := loadEntry(h)
	if err != nil {
		t.Fatal(err)
	}
	return must[Status](t)(ReadStatus(h.env, h.server, entry))
}

// A pending request closes as cancelled: the journal clears, the history
// records it, the store keeps S, and another process's next pass finds
// nothing outstanding and reads the outcome from the status.
func TestCancelPending(t *testing.T) {
	h := newHarness(t)
	startPending(t, h)
	res := must[Result](t)(h.m.Cancel(ctx()))
	if res.Outcome != OutcomeCancelled || res.Stale {
		t.Fatalf("cancel: %+v", res)
	}
	if !slices.Contains(h.f.calls, "cancel") {
		t.Fatalf("no cancel call: %v", h.f.calls)
	}
	j := journal(t, h)
	if j.Renewal != nil || j.History["cred_S"].Outcome != OutcomeCancelled {
		t.Fatalf("journal: %+v", j)
	}
	if h.storeToken() != h.f.sToken {
		t.Fatal("the store does not hold S")
	}
	if st := readStatus(t, h); st.LastOutcome != OutcomeCancelled || st.Pending != nil || !st.Enrolled {
		t.Fatalf("status: %+v", st)
	}
	if res := must[Result](t)(h.second().Resume(ctx())); res.Outcome != OutcomeNone || res.Stale {
		t.Fatalf("second process: %+v", res)
	}
	// Cancelling again finds nothing to cancel.
	if res := must[Result](t)(h.second().Cancel(ctx())); res.Outcome != OutcomeNone {
		t.Fatalf("cancel again: %+v", res)
	}
}

// With nothing outstanding nothing is sent.
func TestCancelNothingOutstanding(t *testing.T) {
	h := newHarness(t)
	if res := must[Result](t)(h.m.Cancel(ctx())); res.Outcome != OutcomeNone || len(h.f.calls) != 0 {
		t.Fatalf("%+v %v", res, h.f.calls)
	}
}

// A request whose create's answer never arrived has no id yet: one resume
// pass learns it, then the request is cancelled.
func TestCancelLearnsRequestID(t *testing.T) {
	h := newHarness(t)
	h.f.unreachable = true
	if res := must[Result](t)(h.m.Start(ctx())); res.Outcome != OutcomeUnreachable || journal(t, h).Renewal.RequestID != "" {
		t.Fatalf("start: %+v", res)
	}
	h.f.unreachable = false
	if res := must[Result](t)(h.m.Cancel(ctx())); res.Outcome != OutcomeCancelled {
		t.Fatalf("cancel: %+v calls %v", res, h.f.calls)
	}
	if !slices.Equal(h.f.calls[len(h.f.calls)-3:], []string{"status", "create", "cancel"}) || journal(t, h).Renewal != nil {
		t.Fatalf("calls %v", h.f.calls)
	}
}

// An approval that came first wins: the cancel answers approved, and the
// successor is installed as any approval.
func TestCancelAfterApproval(t *testing.T) {
	h := newHarness(t)
	r := startPending(t, h)
	h.f.env("approve")
	res := must[Result](t)(h.m.Cancel(ctx()))
	if res.Outcome != OutcomeApproved || h.storeToken() != r.Candidate || journal(t, h).Renewal != nil {
		t.Fatalf("cancel: %+v", res)
	}
}

// An unreachable server keeps the request for the next run.
func TestCancelUnreachableKeepsJournal(t *testing.T) {
	h := newHarness(t)
	r := startPending(t, h)
	h.f.unreachable = true
	if res := must[Result](t)(h.m.Cancel(ctx())); res.Outcome != OutcomeUnreachable {
		t.Fatalf("%+v", res)
	}
	if got := journal(t, h).Renewal; got == nil || got.OperationID != r.OperationID {
		t.Fatal("the journal was not kept")
	}
	h.f.unreachable = false
	if res := must[Result](t)(h.m.Cancel(ctx())); res.Outcome != OutcomeCancelled {
		t.Fatalf("%+v", res)
	}
}
