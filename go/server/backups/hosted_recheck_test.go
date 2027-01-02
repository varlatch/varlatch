// SPDX-License-Identifier: AGPL-3.0-or-later

package backups

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/varlatch/varlatch/go/lib/backup"
	"github.com/varlatch/varlatch/go/lib/backup/hosted"
)

// A delivered record a re-pair marked for a recheck holds its archive until
// the recheck is done: a scheduled run before the follow-up keeps it beyond
// backup_keep. Confirmed delivered, the hold ends and retention removes it;
// lost at the service, it is delivered again from that copy.
func TestRecheckHoldsTheArchive(t *testing.T) {
	for _, lost := range []bool{false, true} {
		h := newHostedFixture(t, false)
		h.cfg.BackupKeep = 1
		s := h.service(nil)
		res, err := s.RunWith(context.Background(), RunOptions{Operator: true})
		if err != nil || h.record(t, res.ArchiveID).State != hosted.StateDelivered {
			t.Fatalf("%+v %v", res, err)
		}
		if lost {
			h.cloud.forget(res.ArchiveID)
		}
		if _, err := s.Activate(context.Background(), nil); err != nil {
			t.Fatal(err)
		}
		if p := h.record(t, res.ArchiveID); !p.Recheck || !p.Held() || !p.Protected() {
			t.Fatalf("lost %v: a record awaiting its recheck holds nothing: %+v", lost, p)
		}
		// A scheduled run before the follow-up: retention with
		// backup_keep 1 (its own delivery is deferred by the daily cap's
		// reservation, so it is held too).
		h.advance(time.Minute)
		newer, _ := s.Run(context.Background())
		if newer.ArchiveID == "" {
			t.Fatal("no archive")
		}
		if !present(res.Path) {
			t.Fatalf("lost %v: retention removed an archive awaiting its recheck", lost)
		}
		if lost {
			h.followUpUntil(s, 100, func() bool {
				p := h.record(t, res.ArchiveID)
				return p.State == hosted.StateDelivered && !p.Recheck && p.Reported
			})
			h.cloud.mu.Lock()
			row := h.cloud.rows[res.ArchiveID]
			h.cloud.mu.Unlock()
			if p := h.record(t, res.ArchiveID); row == nil || row.data == nil || p.State != hosted.StateDelivered {
				t.Fatalf("not delivered again from the copy kept: %+v", p)
			}
			continue
		}
		h.followUpUntil(s, 20, func() bool { return !h.record(t, res.ArchiveID).Recheck })
		if p := h.record(t, res.ArchiveID); p.Recheck || p.State != hosted.StateDelivered || p.Held() {
			t.Fatalf("the recheck did not confirm and release: %+v", p)
		}
		h.advance(time.Minute)
		s.Run(context.Background())
		if present(res.Path) {
			t.Fatal("a confirmed delivery is still held after its recheck")
		}
	}
}

// An unpair ends a recheck's hold as it ends the others.
func TestUnpairEndsARechecksHold(t *testing.T) {
	h := newHostedFixture(t, false)
	s := h.service(nil)
	res, err := s.RunWith(context.Background(), RunOptions{Operator: true})
	if err != nil {
		t.Fatal(err)
	}
	s.Activate(context.Background(), nil)
	if _, err := s.Detach(context.Background(), h.entry.IdentityKey()); err != nil {
		t.Fatal(err)
	}
	if p := h.record(t, res.ArchiveID); p.Recheck || p.Held() || p.State != hosted.StateDelivered {
		t.Fatalf("%+v", p)
	}
}

// addInvalidAdditional adds an additional hosted entry that cannot be read
// to the destinations file: targets (and so a run's selection) fails.
func (h *hostedFixture) addInvalidAdditional(t *testing.T) {
	t.Helper()
	raw, err := os.ReadFile(h.cfg.BackupDestinationsFile)
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]json.RawMessage
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatal(err)
	}
	m["broken"] = json.RawMessage(`{"kind":"hosted","additional":true}`)
	raw, _ = json.Marshal(m)
	if err := os.WriteFile(h.cfg.BackupDestinationsFile, raw, 0o600); err != nil {
		t.Fatal(err)
	}
}

// Status derives the named hosted destination's delivery from its own
// records, whatever another entry is: with an additional entry that cannot be
// read, and a stop between the lost record's save and the cache's clearing,
// the archive lost at the service shows no delivery, and is warned of.
func TestLostDeliveryHiddenDespiteAnInvalidAdditionalEntry(t *testing.T) {
	h := newHostedFixture(t, false)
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
	if err := os.Remove(res.Path); err != nil {
		t.Fatal(err)
	}
	p := h.record(t, res.ArchiveID)
	p.Reported = false
	h.saveRecord(t, p)
	crash.Store(true)
	if !crashed(func() { s.followUp(context.Background()) }) {
		t.Fatal("the crash point was not reached")
	}
	if p := h.record(t, res.ArchiveID); p.State != hosted.StateLostAtService {
		t.Fatalf("setup: %+v", p)
	}
	if rec, err := backup.ReadStatusRecord(h.dir, res.ArchiveID); err != nil || rec.Delivery == nil {
		t.Fatalf("setup: the cached delivery went: %+v %v", rec.Delivery, err)
	}
	h.addInvalidAdditional(t)
	s2 := h.service(nil)
	if _, err := s2.targets(); err == nil {
		t.Fatal("setup: the selection reads")
	}
	a, w := publicStatus(t, s2)
	if a[res.ArchiveID] == nil || a[res.ArchiveID]["delivery"] != nil {
		t.Fatalf("a delivery lost at the service shows: %v", a[res.ArchiveID])
	}
	if !slices.ContainsFunc(w, func(s string) bool {
		return strings.Contains(s, res.ArchiveID) && strings.Contains(s, "no hosted copy")
	}) {
		t.Fatalf("not warned of: %v", w)
	}
}

// A proxy's error page, whatever Date it carries, never moves the estimate of
// the service's clock: two hours ahead, it would age the operator's
// acceptance out and let a routine run spend the place.
func TestProxyDateNeverMovesTheServiceClock(t *testing.T) {
	h := newHostedFixture(t, false)
	s := h.service(nil)
	if _, err := s.RunWith(context.Background(), RunOptions{Operator: true}); err != nil {
		t.Fatal(err)
	}
	h.advance(23*time.Hour + 50*time.Minute)
	h.cloud.mu.Lock()
	h.cloud.proxyNext, h.cloud.proxyAhead = 1, 2*time.Hour
	h.cloud.mu.Unlock()
	targets, err := s.targets()
	if err != nil {
		t.Fatal(err)
	}
	ctl, err := s.control(targets[0])
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ctl.Meta(context.Background()); err == nil {
		t.Fatal("setup: the proxy's page was taken")
	}
	if d := s.serviceNow(h.entry.IdentityKey()).Sub(h.clock()); d.Abs() > time.Second {
		t.Fatalf("the proxy's Date moved the service's clock by %v", d)
	}
	before := h.cloud.count("announce")
	res, _ := s.Run(context.Background())
	if h.cloud.count("announce") != before || h.record(t, res.ArchiveID).State != hosted.StateQueued {
		t.Fatalf("a routine run took the operator's place: %d announcements", h.cloud.count("announce")-before)
	}
}

// The reservation keeps a 15-minute margin of service time: 24 hours and 5
// minutes after the operator's acceptance, a routine run still waits, and
// goes once the margin is over.
func TestCapReservationKeepsAMargin(t *testing.T) {
	h := newHostedFixture(t, false)
	s := h.service(nil)
	if _, err := s.RunWith(context.Background(), RunOptions{Operator: true}); err != nil {
		t.Fatal(err)
	}
	h.advance(24*time.Hour + 5*time.Minute)
	before := h.cloud.count("announce")
	res, _ := s.Run(context.Background())
	if h.cloud.count("announce") != before || h.record(t, res.ArchiveID).State != hosted.StateQueued {
		t.Fatalf("a routine run announced within the margin: %d announcements", h.cloud.count("announce")-before)
	}
	if d := h.retryIn(t, res.ArchiveID); d < 10*time.Minute-5*time.Second || d > 10*time.Minute+5*time.Second {
		t.Fatalf("deferred for %v, want 10 minutes", d)
	}
	h.advance(11 * time.Minute)
	h.followUpUntil(s, 10, func() bool { return h.record(t, res.ArchiveID).State == hosted.StateDelivered })
	if p := h.record(t, res.ArchiveID); p.State != hosted.StateDelivered {
		t.Fatalf("not delivered after the margin: %+v", p)
	}
}

// After a restart, before any answer of the service's, its
// clock is the host's plus the offset last recorded: an acceptance two
// hours behind the host's clock is 23 hours old 23 hours later, not 25.
func TestServiceClockFromTheRecordedOffset(t *testing.T) {
	h := newHostedFixture(t, false)
	h.cloud.skew = -2 * time.Hour
	s := h.service(nil)
	res, err := s.RunWith(context.Background(), RunOptions{Operator: true})
	if err != nil {
		t.Fatal(err)
	}
	accepted, ok := hosted.ParseTimestamp(h.record(t, res.ArchiveID).AcceptedAt)
	if !ok || (h.clock().Sub(accepted)-2*time.Hour).Abs() > time.Minute {
		t.Fatalf("setup: accepted at %v, host %v", accepted, h.clock())
	}
	s2 := h.service(nil)
	h.advance(23 * time.Hour)
	key := h.entry.IdentityKey()
	if d := s2.serviceNow(key).Sub(h.clock()); (d + 2*time.Hour).Abs() > time.Second {
		t.Fatalf("the service's clock after a restart is the host's %+v", d)
	}
	targets, err := s2.targets()
	if err != nil {
		t.Fatal(err)
	}
	probe := &hosted.Progress{ArchiveID: "00000000-0000-4000-8000-000000000000"}
	if d := s2.capReserved(targets[0], probe); (d - 75*time.Minute).Abs() > time.Second {
		t.Fatalf("reserved for %v, want 1 hour 15 minutes", d)
	}
	// A proxy's Date after the restart is not an answer either.
	h.cloud.mu.Lock()
	h.cloud.proxyNext, h.cloud.proxyAhead = 1, 4*time.Hour
	h.cloud.mu.Unlock()
	ctl, _ := s2.control(targets[0])
	ctl.Meta(context.Background())
	if d := s2.serviceNow(key).Sub(h.clock()); (d + 2*time.Hour).Abs() > time.Second {
		t.Fatalf("a proxy's Date replaced the recorded offset: %v", d)
	}
}

// An unpair waits for the cancelled upload to have ended; when it has
// not by the time the wait ends, the unpair fails and the records are
// left as they are. Once it ended, the unpair goes through.
func TestDetachFailsWhileTheUploadHasNotEnded(t *testing.T) {
	h := newHostedFixture(t, false)
	h.cloud.refuseAll = hosted.Internal
	hold := make(chan struct{})
	var holdOnce sync.Once
	t.Cleanup(func() { holdOnce.Do(func() { close(hold) }) })
	var returned atomic.Bool
	s := h.service(func(o *Options) {
		o.Hosted.crash = func(point string) {
			if point == "upload-returned" {
				returned.Store(true)
				<-hold // the PUT's goroutine is slow to exit
			}
		}
	})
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
	ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
	defer cancel()
	c, err := s.Detach(ctx, h.entry.IdentityKey())
	if !errors.Is(err, errUploadNotEnded) || c != (DetachCounts{}) {
		t.Fatalf("an unpair succeeded before the upload ended: %+v %v", c, err)
	}
	if !returned.Load() {
		t.Fatal("setup: the cancelled upload did not return to its end")
	}
	if p := h.record(t, first.ArchiveID); p.State != hosted.StateAccepted {
		t.Fatalf("a failed unpair changed the record: %+v", p)
	}
	holdOnce.Do(func() { close(hold) })
	select {
	case <-followed:
	case <-time.After(10 * time.Second):
		t.Fatal("the follow-up did not end")
	}
	c, err = s.Detach(context.Background(), h.entry.IdentityKey())
	if err != nil || c.Accepted != 1 {
		t.Fatalf("%+v %v", c, err)
	}
	if p := h.record(t, first.ArchiveID); p.State != hosted.StateUnpaired {
		t.Fatalf("%+v", p)
	}
}
