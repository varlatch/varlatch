// SPDX-License-Identifier: AGPL-3.0-or-later

package backups

import (
	"context"
	"errors"
	"net/http"
	"testing"
	"time"

	"github.com/varlatch/varlatch/go/lib/backup/hosted"
)

// A verify-remote run's budget bounds its own hosted delivery from the
// archive's publication: an upload still under way when the budget ends stops
// there, however long the run's reserve, and the wait that follows has
// nothing left.
func TestBudgetBoundsTheRunsOwnDelivery(t *testing.T) {
	h := newHostedFixture(t, false)
	release := make(chan struct{})
	t.Cleanup(func() { close(release) })
	entered := make(chan struct{}, 1)
	h.cloud.putGate = func(r *http.Request) {
		select {
		case entered <- struct{}{}:
		default:
		}
		// Blocks until the host gives up the transfer (or the test ends).
		select {
		case <-release:
		case <-r.Context().Done():
		case <-time.After(30 * time.Second):
		}
	}
	s := h.service(func(o *Options) { o.Hosted.Reserve = time.Hour })
	op := s.NewVerifyOperation()
	const budget = 700 * time.Millisecond
	res, _ := s.RunWith(context.Background(), RunOptions{Operator: true, Operation: op, Budget: budget})
	returned := time.Now()
	if res.ArchiveID == "" {
		t.Fatal("no archive")
	}
	select {
	case <-entered:
	default:
		t.Fatal("the upload never started")
	}
	if !res.Deadline.Equal(res.Archived.Add(budget)) {
		t.Fatalf("deadline %s, archived %s", res.Deadline, res.Archived)
	}
	if took := returned.Sub(res.Archived); took > 10*time.Second {
		t.Fatalf("the run's delivery went on %s past the archive's publication (budget %s)", took, budget)
	}
	if p := h.record(t, res.ArchiveID); p.State == hosted.StateDelivered {
		t.Fatal("delivered past the budget")
	}
	if err := s.WaitConfirmed(context.Background(), "", res.ArchiveID, res.Deadline); !errors.Is(err, ErrNotConfirmed) {
		t.Fatalf("the wait after the budget: %v", err)
	}
	_ = s.EndOperation(context.Background(), res.ArchiveID, op)
}

// A run without a budget keeps no deadline (a routine run's reserve is its
// own).
func TestNoBudgetNoDeadline(t *testing.T) {
	h := newHostedFixture(t, false)
	s := h.service(nil)
	res, _ := s.RunWith(context.Background(), RunOptions{Operator: true})
	if res.ArchiveID == "" || !res.Deadline.IsZero() {
		t.Fatalf("%q %s", res.ArchiveID, res.Deadline)
	}
}

// A confirmation recorded only once the budget ended is not a verification:
// the wait refuses it. Its lateness is judged by when it was recorded
// (TestWaitConfirmedJudgesByWhenTheConfirmationWasRecorded).
func TestConfirmationAfterTheBudgetIsRefused(t *testing.T) {
	h := newHostedFixture(t, false)
	s := h.service(nil)
	ended := time.Now()
	res, _ := s.RunWith(context.Background(), RunOptions{Operator: true})
	if p := h.record(t, res.ArchiveID); p.State != hosted.StateDelivered {
		t.Fatalf("not delivered: %s", p.State)
	}
	err := s.WaitConfirmed(context.Background(), "", res.ArchiveID, ended)
	if !errors.Is(err, ErrNotConfirmed) {
		t.Fatalf("a confirmation after the budget: %v", err)
	}
	if err := s.WaitConfirmed(context.Background(), "", res.ArchiveID, time.Now().Add(time.Minute)); err != nil {
		t.Fatalf("within the budget: %v", err)
	}
}
