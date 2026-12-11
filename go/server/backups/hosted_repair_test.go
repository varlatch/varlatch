// SPDX-License-Identifier: AGPL-3.0-or-later

package backups

import (
	"context"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/varlatch/varlatch/go/lib/backup"
	"github.com/varlatch/varlatch/go/lib/backup/hosted"
)

var errCrash = errors.New("crash")

// crashed runs f and reports whether it stopped at a crash point.
func crashed(f func()) (stopped bool) {
	defer func() {
		r := recover()
		if r != nil && r != errCrash {
			panic(r)
		}
		stopped = r == errCrash
	}()
	f()
	return false
}

func (h *hostedFixture) retryIn(t *testing.T, id string) time.Duration {
	t.Helper()
	at, ok := hosted.ParseTimestamp(h.record(t, id).RetryAt)
	if !ok {
		t.Fatalf("no RetryAt: %+v", h.record(t, id))
	}
	return at.Sub(h.clock())
}

// LostAtService writes the progress record (the hold) before it clears the
// status record's delivery. A crash between the two leaves the archive held,
// so retention keeps the only copy, and shown undelivered; after a restart it
// is delivered again.
func TestLostAtServiceHoldsBeforeClearing(t *testing.T) {
	h := newHostedFixture(t, false)
	h.cfg.BackupKeep = 1
	var crash atomic.Bool
	s := h.service(func(o *Options) {
		o.Hosted.crash = func(point string) {
			if crash.Load() && point == "lost-saved" {
				panic(errCrash)
			}
		}
	})
	res, err := s.RunWith(context.Background(), RunOptions{Operator: true})
	if err != nil {
		t.Fatal(err)
	}
	h.cloud.forget(res.ArchiveID)
	p := h.record(t, res.ArchiveID)
	p.Reported = false
	h.saveRecord(t, p)
	crash.Store(true)
	if !crashed(func() { s.followUp(context.Background()) }) {
		t.Fatal("the crash point was not reached")
	}
	// A restart; the next run (its delivery failing) applies retention
	// with backup_keep 1: the lost archive is the only copy, and stays.
	h.cloud.mu.Lock()
	h.cloud.refuseAll = hosted.Internal
	h.cloud.mu.Unlock()
	s2 := h.service(nil)
	h.advance(time.Minute)
	newer, _ := s2.Run(context.Background())
	if newer.ArchiveID == "" {
		t.Fatal("no archive")
	}
	if !present(s2.archivePath(res.ArchiveID)) {
		t.Fatal("retention removed the archive the service lost: the crash left no hold")
	}
	if q := h.record(t, res.ArchiveID); q.State != hosted.StateQueued || q.Confirmed != nil {
		t.Fatalf("not queued (held) at the crash: %+v", q)
	}
	if rec, err := backup.ReadStatusRecord(h.dir, res.ArchiveID); err != nil || rec.Delivery == nil {
		t.Fatalf("setup: the crash came after the status record's delivery went: %+v %v", rec.Delivery, err)
	}
	if a, _ := publicStatus(t, s2); a[res.ArchiveID] == nil || a[res.ArchiveID]["delivery"] != nil {
		t.Fatalf("the cached delivery shows: %v", a[res.ArchiveID])
	}
	// Delivered again once the service answers.
	h.cloud.mu.Lock()
	h.cloud.refuseAll = ""
	h.cloud.mu.Unlock()
	h.advance(2 * time.Hour)
	h.followUpUntil(s2, 100, func() bool { q := h.record(t, res.ArchiveID); return q.State == hosted.StateDelivered && q.Reported })
	if q := h.record(t, res.ArchiveID); q.State != hosted.StateDelivered {
		t.Fatalf("not delivered again: %+v", q)
	}
	if a, _ := publicStatus(t, s2); a[res.ArchiveID]["delivery"] == nil {
		t.Fatalf("delivered again, not in the status: %v", a[res.ArchiveID])
	}
}

// A re-pair rechecks every delivered record, whether or not its archive is
// still on this host. One the service no longer has and this host pruned is
// lost at the service: not delivered in the status, and warned of.
func TestRePairRechecksDeliveredArchivesWithoutTheLocalFile(t *testing.T) {
	h := newHostedFixture(t, false)
	s := h.service(nil)
	res, err := s.RunWith(context.Background(), RunOptions{Operator: true})
	if err != nil {
		t.Fatal(err)
	}
	// Pruned here; the service restored its records without it.
	if err := os.Remove(res.Path); err != nil {
		t.Fatal(err)
	}
	h.cloud.forget(res.ArchiveID)
	if _, err := s.Activate(context.Background(), nil); err != nil {
		t.Fatal(err)
	}
	if !h.record(t, res.ArchiveID).Recheck {
		t.Fatal("a delivered record without its local archive is not rechecked")
	}
	h.followUpUntil(s, 20, func() bool { return h.record(t, res.ArchiveID).State == hosted.StateLostAtService })
	if p := h.record(t, res.ArchiveID); p.State != hosted.StateLostAtService || p.Warning == "" {
		t.Fatalf("still delivered: %+v", p)
	}
	a, w := publicStatus(t, s)
	if a[res.ArchiveID]["delivery"] != nil {
		t.Fatalf("the lost delivery shows: %v", a[res.ArchiveID])
	}
	if !slices.ContainsFunc(w, func(s string) bool {
		return strings.Contains(s, res.ArchiveID) && strings.Contains(s, "no hosted copy")
	}) {
		t.Fatalf("no warning of the lost copy: %v", w)
	}
}

// Scheduled runs never cancel the follow-up's upload: a 65-minute upload
// (fake clock) under hourly runs completes, sent once, and each run queues
// its own delivery behind it.
func TestScheduledRunsNeverRestartAnUpload(t *testing.T) {
	h := newHostedFixture(t, false)
	h.cloud.refuseAll = hosted.Internal
	s := h.service(nil)
	first, _ := s.Run(context.Background())
	if first.ArchiveID == "" {
		t.Fatal("no archive")
	}
	var puts, cancelled atomic.Int32
	started, startedOnce := make(chan struct{}), new(sync.Once)
	release := make(chan struct{})
	var releaseOnce sync.Once
	t.Cleanup(func() { releaseOnce.Do(func() { close(release) }) })
	h.cloud.mu.Lock()
	h.cloud.refuseAll = ""
	h.cloud.putGate = func(r *http.Request) {
		if !strings.Contains(r.URL.Path, first.ArchiveID) {
			return
		}
		puts.Add(1)
		startedOnce.Do(func() { close(started) })
		select {
		case <-release:
		case <-r.Context().Done():
			cancelled.Add(1)
		case <-time.After(30 * time.Second):
		}
	}
	h.cloud.mu.Unlock()
	h.advance(2 * time.Hour)
	followed := make(chan struct{})
	go func() { s.followUp(context.Background()); close(followed) }()
	waitUploadStarted(t, started, followed)
	var queued []string
	for i := 0; i < 3; i++ {
		h.advance(20 * time.Minute)
		res, err := s.Run(context.Background())
		if errors.Is(err, ErrRunning) || res.ArchiveID == "" {
			t.Fatalf("hourly run %d: %+v %v", i, res, err)
		}
		if p := h.record(t, res.ArchiveID); p.State != hosted.StateQueued || len(res.Hosted) != 1 || !strings.Contains(res.Hosted[0].Error, "queued behind") {
			t.Fatalf("hourly run %d did not queue its delivery: %+v %+v", i, p, res.Hosted)
		}
		queued = append(queued, res.ArchiveID)
		h.advance(40 * time.Minute)
	}
	time.Sleep(100 * time.Millisecond)
	if cancelled.Load() != 0 {
		t.Fatal("a scheduled run cancelled the upload")
	}
	h.advance(5 * time.Minute) // 65 minutes in all
	releaseOnce.Do(func() { close(release) })
	select {
	case <-followed:
	case <-time.After(20 * time.Second):
		t.Fatal("the follow-up did not end after its upload")
	}
	h.followUpUntil(s, 50, func() bool { return h.record(t, first.ArchiveID).State == hosted.StateDelivered })
	if p := h.record(t, first.ArchiveID); p.State != hosted.StateDelivered || puts.Load() != 1 || cancelled.Load() != 0 {
		t.Fatalf("the upload was restarted: %+v, %d uploads, %d cancelled", p, puts.Load(), cancelled.Load())
	}
	for _, id := range queued {
		if p := h.record(t, id); !p.Underway() && p.State != hosted.StateDelivered && p.State != hosted.StateSkipped {
			t.Fatalf("a queued run's record: %+v", p)
		}
	}
}

// An unpair ends the follow-up's upload before it marks the records (the one
// in flight has ended), and the upload's outcome is never written over the
// unpaired record.
func TestDetachEndsAnUploadUnderWay(t *testing.T) {
	h := newHostedFixture(t, false)
	h.cloud.refuseAll = hosted.Internal
	s := h.service(nil)
	first, _ := s.Run(context.Background())
	started, startedOnce := make(chan struct{}), new(sync.Once)
	gate := make(chan struct{})
	t.Cleanup(func() { close(gate) })
	h.cloud.mu.Lock()
	h.cloud.refuseAll = ""
	h.cloud.putGate = func(r *http.Request) {
		startedOnce.Do(func() { close(started) })
		select {
		case <-gate:
		case <-r.Context().Done():
		case <-time.After(30 * time.Second):
		}
	}
	h.cloud.mu.Unlock()
	h.advance(2 * time.Hour)
	followed := make(chan struct{})
	go func() { s.followUp(context.Background()); close(followed) }()
	waitUploadStarted(t, started, followed)
	c, err := s.Detach(context.Background(), h.entry.IdentityKey())
	if err != nil || c.Accepted != 1 {
		t.Fatalf("%+v %v", c, err)
	}
	// The storage never answers this upload: only the unpair ends it.
	select {
	case <-followed:
	case <-time.After(10 * time.Second):
		t.Fatal("the unpair did not end the upload under way")
	}
	if p := h.record(t, first.ArchiveID); p.State != hosted.StateUnpaired || p.Prior != hosted.StateAccepted {
		t.Fatalf("the upload's outcome was written over the unpaired record: %+v", p)
	}
}

// For the named hosted destination, status shows a delivery from the progress
// record only: a confirmed record shows one when the status record caches
// none, and a status record's cached delivery with no progress record shows
// none.
func TestHostedStatusComesFromProgressOnly(t *testing.T) {
	h := newHostedFixture(t, false)
	s := h.service(nil)
	res, err := s.RunWith(context.Background(), RunOptions{Operator: true})
	if err != nil {
		t.Fatal(err)
	}
	// The cache lost (its write failed, or a stop before it).
	if err := backup.ClearDelivery(h.dir, res.ArchiveID, h.entry.Name); err != nil {
		t.Fatal(err)
	}
	if a, w := publicStatus(t, s); a[res.ArchiveID]["delivery"] == nil || undelivered(w, res.ArchiveID) {
		t.Fatalf("a confirmed delivery does not show: %v %v", a[res.ArchiveID], w)
	}
	// The cache, and no progress record.
	h.advance(time.Minute)
	res2, err := s.RunWith(context.Background(), RunOptions{Operator: true})
	if err != nil {
		t.Fatal(err)
	}
	if rec, _ := backup.ReadStatusRecord(h.dir, res2.ArchiveID); rec.Delivery == nil {
		t.Fatal("setup: no cached delivery")
	}
	if err := os.Remove(hosted.ProgressPath(filepath.Join(h.dir, Dir), res2.ArchiveID, h.entry.IdentityKey())); err != nil {
		t.Fatal(err)
	}
	if a, w := publicStatus(t, s); a[res2.ArchiveID]["delivery"] != nil || !undelivered(w, res2.ArchiveID) {
		t.Fatalf("a cached delivery without a progress record shows: %v %v", a[res2.ArchiveID], w)
	}
	// doctor reads it the same way.
	adjust := hosted.NamedStatusAdjust(h.dir, h.cfg.BackupDestinationsFile, h.cfg.BackupDestination)
	st, err := backup.ReadStatusAdjusted(h.dir, h.clock(), backup.Lifecycle{}, "", adjust)
	if err != nil {
		t.Fatal(err)
	}
	for _, a := range st.Archives {
		if want := a.ArchiveID == res.ArchiveID; (a.Delivery != nil) != want {
			t.Fatalf("doctor's reading of %s: %+v", a.ArchiveID, a.Delivery)
		}
	}
}

// The daily cap's reservation counts in the service's time. The host's clock
// stepped back 48 hours defers a routine archive only until the operator's
// acceptance is a day old at the service, not for days.
func TestCapReservationAfterTheHostClockStepsBack(t *testing.T) {
	h := newHostedFixture(t, false)
	s := h.service(nil)
	if _, err := s.RunWith(context.Background(), RunOptions{Operator: true}); err != nil {
		t.Fatal(err)
	}
	h.add(-48 * time.Hour)
	h.cloud.mu.Lock()
	h.cloud.skew = 48 * time.Hour
	h.cloud.mu.Unlock()
	h.advance(time.Hour)
	res, _ := s.Run(context.Background())
	if p := h.record(t, res.ArchiveID); p.State != hosted.StateQueued || !strings.Contains(p.LastError, "deferred") {
		t.Fatalf("not deferred: %+v", p)
	}
	// 23 hours, and the reservation's 15-minute margin.
	if want := 23*time.Hour + 15*time.Minute; h.retryIn(t, res.ArchiveID) < want-5*time.Second || h.retryIn(t, res.ArchiveID) > want+5*time.Second {
		t.Fatalf("deferred for %v, want %v", h.retryIn(t, res.ArchiveID), want)
	}
	h.advance(23*time.Hour + 16*time.Minute)
	for i := 0; i < 5 && h.record(t, res.ArchiveID).State != hosted.StateDelivered; i++ {
		s.followUp(context.Background())
		h.advance(time.Second)
	}
	if p := h.record(t, res.ArchiveID); p.State != hosted.StateDelivered {
		t.Fatalf("deferred past the service's window: %+v", p)
	}
}

// A forward jump of the host's clock never ages out an acceptance the service
// still counts: a routine run keeps the operator's place, in the same process
// and after a restart.
func TestCapReservationAfterTheHostClockJumpsForward(t *testing.T) {
	h := newHostedFixture(t, false)
	s := h.service(nil)
	if _, err := s.RunWith(context.Background(), RunOptions{Operator: true}); err != nil {
		t.Fatal(err)
	}
	h.add(48 * time.Hour)
	h.cloud.mu.Lock()
	h.cloud.skew = -48 * time.Hour
	h.cloud.mu.Unlock()
	h.advance(time.Hour)
	before := h.cloud.count("announce")
	res, _ := s.Run(context.Background())
	if h.cloud.count("announce") != before || h.record(t, res.ArchiveID).State != hosted.StateQueued {
		t.Fatalf("a routine run took the operator's place after a forward jump: %d announcements", h.cloud.count("announce")-before)
	}
	s2 := h.service(nil)
	h.advance(time.Hour)
	res2, _ := s2.Run(context.Background())
	if h.cloud.count("announce") != before || h.record(t, res2.ArchiveID).State != hosted.StateQueued {
		t.Fatalf("after a restart, a routine run took the operator's place: %d announcements", h.cloud.count("announce")-before)
	}
}

// Pending waits double from the previous wait, never from a smaller
// latest hint (100 s, then a 1 s hint: 200 s then 400 s, not 2 s).
func TestPendingDoublesFromThePreviousWait(t *testing.T) {
	h := newHostedFixture(t, false)
	h.cloud.pending, h.cloud.hint = true, 100
	s := h.service(nil)
	res, _ := s.RunWith(context.Background(), RunOptions{Operator: true})
	// The run waited 100 s once; the second answer: 200 s.
	if d := h.retryIn(t, res.ArchiveID); d != 200*time.Second {
		t.Fatalf("after the run: retry in %v", d)
	}
	h.cloud.mu.Lock()
	h.cloud.hint = 1
	h.cloud.mu.Unlock()
	h.advance(200 * time.Second)
	s.followUp(context.Background())
	if d := h.retryIn(t, res.ArchiveID); d != 400*time.Second {
		t.Fatalf("after a 1 s hint: retry in %v, want 400 s", d)
	}
}

// A server-directed wait of 4 hours is kept whole after a restart
// (only a sanity cap of 24 hours applies).
func TestRestartKeepsALongServerWait(t *testing.T) {
	h := newHostedFixture(t, false)
	h.cloud.pending, h.cloud.hint = true, 4*3600
	s := h.service(nil)
	res, _ := s.RunWith(context.Background(), RunOptions{Operator: true})
	if d := h.retryIn(t, res.ArchiveID); d != 4*time.Hour {
		t.Fatalf("retry in %v", d)
	}
	completes := h.cloud.count("complete")
	// A restart: the new process reads the recorded wait at once.
	s2 := h.service(nil)
	s2.followUp(context.Background())
	h.advance(time.Hour + time.Minute)
	s2.followUp(context.Background())
	if h.cloud.count("complete") != completes {
		t.Fatal("a restart cut the service's 4-hour wait to an hour")
	}
	h.advance(3 * time.Hour)
	s2.followUp(context.Background())
	if h.cloud.count("complete") != completes+1 {
		t.Fatal("not asked when the service's wait was over")
	}
}

// A newer confirmed delivery marks an older routine
// archive that was never accepted skipped, even one whose run stopped
// before it was hashed; it is never hashed or announced.
func TestNewerDeliverySkipsAnUnhashedOlderArchive(t *testing.T) {
	h := newHostedFixture(t, false)
	h.cloud.refuseAll = hosted.Internal
	s := h.service(nil)
	older, _ := s.Run(context.Background())
	if older.ArchiveID == "" {
		t.Fatal("no archive")
	}
	created := h.record(t, older.ArchiveID).CreatedAt
	h.saveRecord(t, &hosted.Progress{ArchiveID: older.ArchiveID, Endpoint: h.entry.Origin(), InstallationRef: h.entry.InstallationRef, CreatedAt: created,
		State: hosted.StateQueued, Priority: hosted.Routine})
	h.cloud.mu.Lock()
	h.cloud.refuseAll = ""
	h.cloud.mu.Unlock()
	h.advance(time.Minute)
	before := h.cloud.count("announce")
	newer, err := s.RunWith(context.Background(), RunOptions{Operator: true})
	if err != nil || h.record(t, newer.ArchiveID).State != hosted.StateDelivered {
		t.Fatalf("%+v %v", newer, err)
	}
	p := h.record(t, older.ArchiveID)
	if p.State != hosted.StateSkipped || p.Warning == "" || p.Hashed() || p.Held() || p.Protected() {
		t.Fatalf("the older unhashed archive: %+v", p)
	}
	h.followUpUntil(s, 5, func() bool { return false })
	if n := h.cloud.count("announce") - before; n != 1 {
		t.Fatalf("%d announcements, want the newer one only", n)
	}
}
