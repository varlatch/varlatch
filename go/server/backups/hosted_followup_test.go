// SPDX-License-Identifier: AGPL-3.0-or-later

package backups

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/varlatch/varlatch/go/lib/backup/hosted"
)

// While the follow-up's upload of the record runs without the run lock, the
// wait starts no attempt of its own: a second announcement would start a
// second upload of the same archive and discard the first's outcome. It waits
// for that upload, which then confirms the delivery.
func TestWaitConfirmedWaitsForTheFollowUpsUpload(t *testing.T) {
	h := newHostedFixture(t, false)
	h.cloud.refuseAll = hosted.Internal
	s := h.service(nil)
	first, _ := s.Run(context.Background())
	if first.ArchiveID == "" {
		t.Fatal("no archive")
	}
	var puts, cancelled atomic.Int32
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
	for deadline := time.Now().Add(10 * time.Second); puts.Load() == 0; time.Sleep(10 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("the follow-up's upload never started")
		}
	}
	waited := make(chan error, 1)
	go func() {
		waited <- s.WaitConfirmed(context.Background(), "", first.ArchiveID, time.Now().Add(20*time.Second))
	}()
	// The wait has had every chance to step the record meanwhile.
	time.Sleep(500 * time.Millisecond)
	if n := puts.Load(); n != 1 {
		t.Fatalf("the wait started another upload of the archive: %d uploads", n)
	}
	releaseOnce.Do(func() { close(release) })
	select {
	case err := <-waited:
		if err != nil {
			t.Fatalf("the wait: %v", err)
		}
	case <-time.After(20 * time.Second):
		t.Fatal("the wait did not end after the follow-up's upload")
	}
	<-followed
	if p := h.record(t, first.ArchiveID); p.State != hosted.StateDelivered || puts.Load() != 1 || cancelled.Load() != 0 {
		t.Fatalf("%s, %d uploads, %d cancelled", p.State, puts.Load(), cancelled.Load())
	}
}

// When its own attempt confirms the delivery, the wait reads the record again
// at once and accepts it: it does not sleep first and then refuse the
// confirmation as late.
func TestWaitConfirmedAcceptsItsOwnConfirmationAtOnce(t *testing.T) {
	h := newHostedFixture(t, false)
	h.cloud.pending = true
	var block atomic.Bool
	var slept atomic.Int32
	s := h.service(func(o *Options) {
		o.Hosted.Reserve = time.Minute
		o.Hosted.Sleep = func(ctx context.Context, d time.Duration) error {
			if block.Load() {
				// The budget ends during this sleep.
				slept.Add(1)
				<-ctx.Done()
				return ctx.Err()
			}
			h.advance(d)
			return nil
		}
	})
	res, _ := s.RunWith(context.Background(), RunOptions{Operator: true})
	if p := h.record(t, res.ArchiveID); p.State != hosted.StatePending {
		t.Fatalf("not pending: %s", p.State)
	}
	h.cloud.mu.Lock()
	h.cloud.pending = false
	h.cloud.mu.Unlock()
	h.advance(time.Minute) // due again
	block.Store(true)
	if err := s.WaitConfirmed(context.Background(), "", res.ArchiveID, time.Now().Add(3*time.Second)); err != nil {
		t.Fatalf("its own confirmation: %v (slept %d times)", err, slept.Load())
	}
	if p := h.record(t, res.ArchiveID); p.State != hosted.StateDelivered {
		t.Fatalf("not delivered: %s", p.State)
	}
}

// The S3 copy's check of a run --verify-remote comes after its hosted wait,
// when the follow-up or a run may hold the run lock: it waits for it until it
// is due rather than refusing at once, so the check is still made and
// recorded.
func TestVerifyRemoteByWaitsForTheRunLock(t *testing.T) {
	f := newFixture(t)
	fake := &fakeS3{objects: map[string][]byte{}}
	srv := httptest.NewServer(fake)
	defer srv.Close()
	conf := filepath.Join(f.dir, "conf")
	os.Mkdir(conf, 0o700)
	os.WriteFile(filepath.Join(conf, "destinations.json"), []byte(`{"offsite":{"endpoint":"`+srv.URL+`","region":"us-east-1","bucket":"b","writeCredentialsFile":"write.json"}}`), 0o600)
	os.WriteFile(filepath.Join(conf, "write.json"), []byte(`{"accessKeyId":"AKIDTEST","secretAccessKey":"not-a-secret"}`), 0o600)
	f.cfg.BackupDestinationsFile = filepath.Join(conf, "destinations.json")
	s := f.service(nil)
	up, err := s.Run(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	hold := func(d time.Duration) {
		s.running.Lock()
		go func() { time.Sleep(d); s.running.Unlock() }()
	}
	hold(300 * time.Millisecond)
	if _, err := s.VerifyRemote(context.Background(), up.ArchiveID); !errors.Is(err, ErrRunning) {
		t.Fatalf("at once: %v", err)
	}
	if _, err := s.VerifyRemoteBy(context.Background(), up.ArchiveID, time.Now().Add(50*time.Millisecond)); !errors.Is(err, ErrRunning) {
		t.Fatalf("not due before the lock is let go: %v", err)
	}
	res, err := s.VerifyRemoteBy(context.Background(), up.ArchiveID, time.Now().Add(10*time.Second))
	v := res.Verification
	if err != nil || !res.Recorded || !v.Integrity || !v.Compatibility || !v.KeyMatch {
		t.Fatalf("the S3 check after the lock was let go: %+v %v", v, err)
	}
	st, _ := s.Status()
	for _, a := range st.Archives {
		if a.ArchiveID == up.ArchiveID && (a.Delivery == nil || a.Delivery.RemoteVerification == nil || !a.Delivery.RemoteVerification.Integrity) {
			t.Fatalf("not recorded: %+v", a.Delivery)
		}
	}
}

// An archive pending past its retry window is judged by the service's clock,
// whose timestamp the window's end is, never by a host clock that runs ahead
// of it.
func TestRetryWindowWarningUsesTheServiceClock(t *testing.T) {
	h := newHostedFixture(t, false)
	h.cloud.pending = true
	h.cloud.skew = -48 * time.Hour // the host's clock is two days ahead
	s := h.service(nil)
	res, _ := s.RunWith(context.Background(), RunOptions{Operator: true})
	p := h.record(t, res.ArchiveID)
	if p.State != hosted.StatePending {
		t.Fatalf("not pending: %s", p.State)
	}
	over := func(end time.Time) int {
		t.Helper()
		p := h.record(t, res.ArchiveID)
		p.RetryWindowEndsAt = hosted.FormatTimestamp(end)
		h.saveRecord(t, p)
		sums, err := s.HostedSummaries()
		if err != nil || len(sums) != 1 {
			t.Fatalf("%v %v", sums, err)
		}
		return sums[0].PendingOverWindow
	}
	if n := over(h.cloud.svcNow().Add(time.Hour)); n != 0 {
		t.Fatalf("within the window by the service's clock, past it by the host's: %d over", n)
	}
	if n := over(h.cloud.svcNow().Add(-time.Hour)); n != 1 {
		t.Fatalf("past the window by the service's clock: %d over", n)
	}
}

// A run's hosted result says its progress record was written: setup counts a
// run whose named delivery is under way as made only then.
func TestRunReportsItsHostedRecordWritten(t *testing.T) {
	h := newHostedFixture(t, false)
	h.cloud.pending = true
	s := h.service(nil)
	res, err := s.RunWith(context.Background(), RunOptions{Operator: true})
	if err == nil || len(res.Hosted) != 1 || !res.Hosted[0].Named || res.Hosted[0].State != hosted.StatePending || !res.Hosted[0].Recorded {
		t.Fatalf("%+v %v", res.Hosted, err)
	}
}
