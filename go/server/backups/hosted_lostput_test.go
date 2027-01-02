// SPDX-License-Identifier: AGPL-3.0-or-later

package backups

import (
	"context"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/varlatch/varlatch/go/lib/backup/hosted"
)

// An upload whose whole body went and whose answer was lost (the storage
// stored it) is asked about with complete, without a version, never uploaded
// again: v1's crash-recovery order, step 3. Found by the conformance suite,
// "survives a lost upload response without uploading again".
func TestLostUploadAnswerCompletesWithoutVersion(t *testing.T) {
	h := newHostedFixture(t, false)
	h.cloud.mu.Lock()
	h.cloud.dropPut, h.cloud.pending = 1, true
	h.cloud.mu.Unlock()
	s := h.service(nil)
	res, _ := s.RunWith(context.Background(), RunOptions{Operator: true})
	p := h.record(t, res.ArchiveID)
	// Pending keeps the failed PUT noted until an answer settles it.
	if p.State != hosted.StatePending || p.Uploaded != nil || p.PutStarted == "" || p.LastError == "" {
		t.Fatalf("after the lost answer: %s %+v %q (%s)", p.State, p.Uploaded, p.PutStarted, p.LastError)
	}
	h.cloud.mu.Lock()
	puts, completes := h.cloud.calls["put"], h.cloud.completeIDs
	h.cloud.mu.Unlock()
	if puts != 1 || len(completes) == 0 || completes[0] != "" {
		t.Fatalf("puts %d, completes %q", puts, completes)
	}
	// Delivered on the service's word, still with the one upload.
	h.cloud.mu.Lock()
	h.cloud.pending = false
	row := h.cloud.rows[res.ArchiveID]
	row.state, row.deliveredAt, row.retainTo = "delivered", h.clock(), h.clock().Add(90*24*time.Hour)
	h.cloud.mu.Unlock()
	h.followUpUntil(s, 10, func() bool { return h.record(t, res.ArchiveID).State == hosted.StateDelivered })
	if p := h.record(t, res.ArchiveID); p.State != hosted.StateDelivered || h.cloud.count("put") != 1 || p.PutStarted != "" || p.LastError != "" {
		t.Fatalf("delivered: %s, %d puts, putStarted %q (%s)", p.State, h.cloud.count("put"), p.PutStarted, p.LastError)
	}
}

// callsAfter is the fake service's log of announce, complete and put
// from the n-th entry on.
func (c *fakeCloud) callsAfter(n int) []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return slices.Clone(c.log[min(n, len(c.log)):])
}

func (c *fakeCloud) logLen() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.log)
}

// A crash after the storage stored the PUT, before varlatchd wrote anything
// of its answer. The record noted the PUT as started before it went out, so
// the restarted engine's first call is a complete without a version (the
// service finds the upload), and the archive is delivered with exactly one
// PUT.
func TestCrashAfterTheStorageStoredCompletesFirst(t *testing.T) {
	h := newHostedFixture(t, false)
	s := h.service(func(o *Options) {
		o.Hosted.crash = func(point string) {
			if point == "upload-returned" {
				panic(errCrash)
			}
		}
	})
	if !crashed(func() { _, _ = s.RunWith(context.Background(), RunOptions{Operator: true}) }) {
		t.Fatal("the crash point was not reached")
	}
	if h.cloud.count("put") != 1 {
		t.Fatalf("setup: %d puts", h.cloud.count("put"))
	}
	ids := h.recordIDs(t)
	if len(ids) != 1 {
		t.Fatalf("setup: records %v", ids)
	}
	id := ids[0]
	if p := h.record(t, id); p.State != hosted.StateAccepted || p.PutStarted == "" || p.PutStarted != p.Announce.ID {
		t.Fatalf("the crash left: %s putStarted %q (%+v)", p.State, p.PutStarted, p.Announce)
	}
	mark := h.cloud.logLen()
	h.cloud.mu.Lock()
	completes := len(h.cloud.completeIDs)
	h.cloud.mu.Unlock()
	s2 := h.service(nil)
	h.advance(time.Minute)
	h.followUpUntil(s2, 10, func() bool { return h.record(t, id).State == hosted.StateDelivered })
	calls := h.cloud.callsAfter(mark)
	if len(calls) == 0 || calls[0] != "complete" {
		t.Fatalf("after the restart: %v, want a complete first", calls)
	}
	h.cloud.mu.Lock()
	first := h.cloud.completeIDs[completes]
	h.cloud.mu.Unlock()
	if first != "" {
		t.Fatalf("the first complete named version %q", first)
	}
	if p := h.record(t, id); p.State != hosted.StateDelivered || h.cloud.count("put") != 1 {
		t.Fatalf("after the restart: %s, %d puts, calls %v", p.State, h.cloud.count("put"), calls)
	}
}

// A crash after the PUT was noted, before it went out: the restarted
// engine asks first; the service holds nothing (upload-again), and only
// then is it uploaded, once.
func TestCrashBeforeThePutAsksThenUploads(t *testing.T) {
	h := newHostedFixture(t, false)
	s := h.service(func(o *Options) {
		o.Hosted.crash = func(point string) {
			if point == "put-noted" {
				panic(errCrash)
			}
		}
	})
	if !crashed(func() { _, _ = s.RunWith(context.Background(), RunOptions{Operator: true}) }) {
		t.Fatal("the crash point was not reached")
	}
	ids := h.recordIDs(t)
	if len(ids) != 1 || h.cloud.count("put") != 0 {
		t.Fatalf("setup: records %v, %d puts", ids, h.cloud.count("put"))
	}
	mark := h.cloud.logLen()
	s2 := h.service(nil)
	h.advance(time.Minute)
	h.followUpUntil(s2, 10, func() bool { return h.record(t, ids[0]).State == hosted.StateDelivered })
	calls := h.cloud.callsAfter(mark)
	if want := []string{"complete", "announce", "put"}; len(calls) < 3 || !slices.Equal(calls[:3], want) {
		t.Fatalf("after the restart: %v, want %v first", calls, want)
	}
	if p := h.record(t, ids[0]); p.State != hosted.StateDelivered || h.cloud.count("put") != 1 {
		t.Fatalf("%s, %d puts", p.State, h.cloud.count("put"))
	}
}

// A proxy's 502 after the storage stored the PUT. The next call is a complete
// without a version, never another PUT; the archive is delivered with exactly
// one.
func TestProxy502AfterTheStorageStoredCompletesFirst(t *testing.T) {
	h := newHostedFixture(t, false)
	h.cloud.mu.Lock()
	h.cloud.failPut, h.cloud.failPutStores = 1, true
	h.cloud.mu.Unlock()
	s := h.service(nil)
	res, _ := s.RunWith(context.Background(), RunOptions{Operator: true})
	h.followUpUntil(s, 10, func() bool { return h.record(t, res.ArchiveID).State == hosted.StateDelivered })
	calls := h.cloud.callsAfter(0)
	i := slices.Index(calls, "put")
	if i < 0 || i+1 >= len(calls) || calls[i+1] != "complete" {
		t.Fatalf("calls %v: the 502'd PUT was not followed by a complete", calls)
	}
	h.cloud.mu.Lock()
	first := h.cloud.completeIDs[0]
	h.cloud.mu.Unlock()
	if first != "" {
		t.Fatalf("the complete named version %q", first)
	}
	if p := h.record(t, res.ArchiveID); p.State != hosted.StateDelivered || h.cloud.count("put") != 1 || p.PutStarted != "" {
		t.Fatalf("%s, %d puts, putStarted %q, calls %v", p.State, h.cloud.count("put"), p.PutStarted, calls)
	}
}

// A 502 with nothing stored: the service answers upload-again, and the
// archive is uploaded again only then, after a failed upload's backoff
// (a storage that keeps failing is never hit in a loop).
func TestProxy502WithNothingStoredUploadsAgainAfterTheBackoff(t *testing.T) {
	h := newHostedFixture(t, false)
	h.cloud.mu.Lock()
	h.cloud.failPut = 1
	h.cloud.mu.Unlock()
	s := h.service(nil)
	res, _ := s.RunWith(context.Background(), RunOptions{Operator: true})
	if want := []string{"announce", "put", "complete"}; !slices.Equal(h.cloud.callsAfter(0), want) {
		t.Fatalf("the run: %v, want %v", h.cloud.callsAfter(0), want)
	}
	p := h.record(t, res.ArchiveID)
	if p.State != hosted.StateAccepted || p.PutStarted != "" || p.LastError == "" {
		t.Fatalf("after upload-again: %s %q (%s)", p.State, p.PutStarted, p.LastError)
	}
	if wait := h.retryIn(t, res.ArchiveID); wait < 30*time.Second {
		t.Fatalf("uploaded again after %v, without a backoff", wait)
	}
	h.followUpUntil(s, 20, func() bool { return h.record(t, res.ArchiveID).State == hosted.StateDelivered })
	if p := h.record(t, res.ArchiveID); p.State != hosted.StateDelivered || h.cloud.count("put") != 2 {
		t.Fatalf("%s, %d puts", p.State, h.cloud.count("put"))
	}
}

// A failed PUT with nothing stored, asked about while the service's job has
// not looked yet (pending), then upload-again. The pending answer keeps the
// failed PUT noted, so upload-again still takes a failed upload's backoff: no
// new announcement and no PUT before it (a storage that keeps failing never
// spends the upload URLs in a loop).
func TestPendingThenUploadAgainKeepsTheFailedPutsBackoff(t *testing.T) {
	h := newHostedFixture(t, false)
	h.cloud.mu.Lock()
	h.cloud.failPut, h.cloud.pendNext = 1, 1
	h.cloud.mu.Unlock()
	s := h.service(nil)
	res, _ := s.RunWith(context.Background(), RunOptions{Operator: true})
	// The run waits once on pending, then hears upload-again.
	if want := []string{"announce", "put", "complete", "complete"}; !slices.Equal(h.cloud.callsAfter(0), want) {
		t.Fatalf("the run: %v, want %v", h.cloud.callsAfter(0), want)
	}
	p := h.record(t, res.ArchiveID)
	if p.State != hosted.StateAccepted || p.PutStarted != "" || p.LastError == "" {
		t.Fatalf("after upload-again: %s %q (%s)", p.State, p.PutStarted, p.LastError)
	}
	if wait := h.retryIn(t, res.ArchiveID); wait < 30*time.Second {
		t.Fatalf("announced again after %v, without the failed upload's backoff", wait)
	}
	// Nothing goes out before the backoff ends.
	mark := h.cloud.logLen()
	if wait := s.followUp(context.Background()); wait < 30*time.Second {
		t.Fatalf("the follow-up is due again after %v", wait)
	}
	if calls := h.cloud.callsAfter(mark); len(calls) != 0 {
		t.Fatalf("before the backoff ended: %v", calls)
	}
	h.followUpUntil(s, 20, func() bool { return h.record(t, res.ArchiveID).State == hosted.StateDelivered })
	if p := h.record(t, res.ArchiveID); p.State != hosted.StateDelivered || h.cloud.count("put") != 2 || h.cloud.count("announce") != 2 {
		t.Fatalf("%s, %d puts, %d announcements", p.State, h.cloud.count("put"), h.cloud.count("announce"))
	}
}

// recordIDs are the archive IDs of the hosted destination's records.
func (h *hostedFixture) recordIDs(t *testing.T) []string {
	t.Helper()
	records, _, err := hosted.ListProgress(filepath.Join(h.dir, Dir), h.entry.IdentityKey())
	if err != nil {
		t.Fatal(err)
	}
	var ids []string
	for _, p := range records {
		ids = append(ids, p.ArchiveID)
	}
	return ids
}
