// SPDX-License-Identifier: AGPL-3.0-or-later

package backups

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/varlatch/varlatch/go/lib/backup/hosted"
)

// A run whose hosted destination refused its Delivery Credential says so in
// its result: the record is written and queued, but the follow-up does not
// carry it on until the destination is paired again, so setup must not count
// it as under way. A later run on a destination that still needs pairing
// again says so too; one paired again does not.
func TestRunResultSaysPairAgain(t *testing.T) {
	h := newHostedFixture(t, false)
	h.cloud.revoked = true
	s := h.service(nil)
	res, _ := s.RunWith(context.Background(), RunOptions{Operator: true})
	if len(res.Hosted) != 1 {
		t.Fatalf("%+v", res.Hosted)
	}
	if r := res.Hosted[0]; !r.PairAgain || !r.Recorded || r.State != hosted.StateQueued {
		t.Fatalf("a refused credential's run result: %+v", r)
	}
	again, _ := s.RunWith(context.Background(), RunOptions{Operator: true})
	if len(again.Hosted) != 1 || !again.Hosted[0].PairAgain {
		t.Fatalf("a run on a destination that needs pairing again: %+v", again.Hosted)
	}
	h.cloud.mu.Lock()
	h.cloud.revoked = false
	h.cloud.mu.Unlock()
	s.Activate(context.Background(), nil)
	paired, _ := s.RunWith(context.Background(), RunOptions{Operator: true})
	if len(paired.Hosted) != 1 || paired.Hosted[0].PairAgain || paired.Hosted[0].State != hosted.StateDelivered {
		t.Fatalf("a run after the pairing: %+v", paired.Hosted)
	}
}

// EndOperation's wait for the run lock is bounded: with a run that holds it,
// it returns, and the operation is no longer live, so the hold left on the
// record is the stale-operation sweep's to end.
func TestEndOperationWaitsBoundedForTheRunLock(t *testing.T) {
	h := newHostedFixture(t, false)
	s := h.service(nil)
	op := s.NewVerifyOperation()
	res, _ := s.RunWith(context.Background(), RunOptions{Operator: true, Operation: op})
	if res.ArchiveID == "" {
		t.Fatal("no archive")
	}
	was := endOperationWait
	endOperationWait = 200 * time.Millisecond
	t.Cleanup(func() { endOperationWait = was })
	s.running.Lock()
	start := time.Now()
	err := s.EndOperation(context.Background(), res.ArchiveID, op)
	if err == nil || time.Since(start) > 10*time.Second {
		t.Fatalf("EndOperation beside a run that holds the lock: %v after %s", err, time.Since(start))
	}
	if s.ops.live(op.ID) {
		t.Fatal("the operation is still live")
	}
	if p := h.record(t, res.ArchiveID); p.Operation == nil {
		t.Fatal("the record changed without the run lock")
	}
	s.running.Unlock()
	if err := s.SweepOperations(context.Background()); err != nil {
		t.Fatal(err)
	}
	if p := h.record(t, res.ArchiveID); p.Operation != nil {
		t.Fatalf("the sweep left the hold: %+v", p.Operation)
	}
}

// A confirmation's lateness is judged by when it was recorded, never by when
// the wait reads it: one recorded before the deadline counts though read
// after it; one recorded after it does not. A confirmation this process did
// not record counts as recorded when read.
func TestWaitConfirmedJudgesByWhenTheConfirmationWasRecorded(t *testing.T) {
	h := newHostedFixture(t, false)
	s := h.service(nil)
	before := time.Now()
	res, err := s.RunWith(context.Background(), RunOptions{Operator: true})
	if err != nil {
		t.Fatal(err)
	}
	if p := h.record(t, res.ArchiveID); p.State != hosted.StateDelivered {
		t.Fatalf("%+v", p)
	}
	after := time.Now()
	time.Sleep(20 * time.Millisecond)
	if err := s.WaitConfirmed(context.Background(), "", res.ArchiveID, after); err != nil {
		t.Fatalf("a confirmation recorded before the deadline, read after it: %v", err)
	}
	if err := s.WaitConfirmed(context.Background(), "", res.ArchiveID, before); !errors.Is(err, ErrNotConfirmed) {
		t.Fatalf("a confirmation recorded after the deadline: %v", err)
	}
	other := h.service(nil)
	if err := other.WaitConfirmed(context.Background(), "", res.ArchiveID, after); !errors.Is(err, ErrNotConfirmed) {
		t.Fatalf("a confirmation another process recorded, read after the deadline: %v", err)
	}
	if err := other.WaitConfirmed(context.Background(), "", res.ArchiveID, time.Now().Add(time.Minute)); err != nil {
		t.Fatalf("a confirmation another process recorded, read before the deadline: %v", err)
	}
}

// An upload run without the run lock that panics (and a caller recovers)
// still ends its registration: no upload is left under way that no one runs,
// its done is closed, and the step's release lets everything go.
func TestUnlockedUploadPanicClearsItsRegistration(t *testing.T) {
	h := newHostedFixture(t, false)
	s := h.service(nil)
	f, ok := s.lockFollow(context.Background())
	if !ok {
		t.Fatal("no lock")
	}
	func() {
		defer func() {
			if recover() == nil {
				t.Error("no panic")
			}
		}()
		f.unlocked("key", "path", func(context.Context) { panic("upload") })
	}()
	if s.uploading() {
		t.Fatal("the panicked upload is still registered as under way")
	}
	if f.flight == nil {
		t.Fatal("no flight")
	}
	select {
	case <-f.flight.done:
	default:
		t.Fatal("the panicked upload's done is not closed")
	}
	settled := f.flight.settled
	f.release()
	<-settled
	if !s.running.TryLock() {
		t.Fatal("the run lock is held after the step's release")
	}
	s.running.Unlock()
}
