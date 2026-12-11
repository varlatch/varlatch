// SPDX-License-Identifier: AGPL-3.0-or-later

package backups

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/varlatch/varlatch/go/lib/backup"
	"github.com/varlatch/varlatch/go/lib/backup/hosted"
)

// publicStatus is the backup status as `varlatchd admin backup status`
// prints it and getInstallationBackups serves it.
func publicStatus(t *testing.T, s *Service) (archives map[string]map[string]any, warnings []string) {
	t.Helper()
	raw, err := s.StatusJSON()
	if err != nil {
		t.Fatal(err)
	}
	var st struct {
		Archives []map[string]any `json:"archives"`
		Warnings []string         `json:"warnings"`
	}
	if err := json.Unmarshal(raw, &st); err != nil {
		t.Fatal(err)
	}
	archives = map[string]map[string]any{}
	for _, a := range st.Archives {
		archives[a["archiveId"].(string)] = a
	}
	return archives, st.Warnings
}

func undelivered(warnings []string, id string) bool {
	for _, w := range warnings {
		if strings.Contains(w, id) && strings.Contains(w, "has not been delivered") {
			return true
		}
	}
	return false
}

func (h *hostedFixture) saveRecord(t *testing.T, p *hosted.Progress) {
	t.Helper()
	if err := hosted.SaveProgress(filepath.Join(h.dir, Dir), p); err != nil {
		t.Fatal(err)
	}
}

// A delivery the service no longer has leaves the public status
// at once, with the archive on the host (delivered again later) and
// without it (lost at the service); the status record agrees.
func TestLostDeliveryLeavesThePublicStatus(t *testing.T) {
	h := newHostedFixture(t, false)
	s := h.service(nil)
	res, err := s.RunWith(context.Background(), RunOptions{Operator: true})
	if err != nil {
		t.Fatal(err)
	}
	if a, w := publicStatus(t, s); a[res.ArchiveID]["delivery"] == nil || undelivered(w, res.ArchiveID) {
		t.Fatalf("not delivered at first: %v %v", a[res.ArchiveID], w)
	}
	// The service restored its records without the archive; the report
	// finds it unknown.
	h.cloud.forget(res.ArchiveID)
	p := h.record(t, res.ArchiveID)
	p.Reported = false
	h.saveRecord(t, p)
	s.followUp(context.Background())
	if q := h.record(t, res.ArchiveID); q.State != hosted.StateQueued || q.Confirmed != nil {
		t.Fatalf("not queued again: %+v", q)
	}
	a, w := publicStatus(t, s)
	if a[res.ArchiveID]["delivery"] != nil || !undelivered(w, res.ArchiveID) {
		t.Fatalf("the public status still shows the lost delivery: %v %v", a[res.ArchiveID], w)
	}
	if rec, err := backup.ReadStatusRecord(h.dir, res.ArchiveID); err != nil || rec.Delivery != nil {
		t.Fatalf("the status record keeps it: %+v %v", rec.Delivery, err)
	}
	// Delivered again: the status shows it again.
	h.followUpUntil(s, 100, func() bool { q := h.record(t, res.ArchiveID); return q.State == hosted.StateDelivered && q.Reported })
	if a, _ := publicStatus(t, s); a[res.ArchiveID]["delivery"] == nil {
		t.Fatalf("delivered again, not in the status: %v", a[res.ArchiveID])
	}
	// Lost again, and no longer on the host.
	h.cloud.forget(res.ArchiveID)
	q := h.record(t, res.ArchiveID)
	q.Reported = false
	h.saveRecord(t, q)
	os.Remove(res.Path)
	h.followUpUntil(s, 10, func() bool { return h.record(t, res.ArchiveID).State == hosted.StateLostAtService })
	if a, w := publicStatus(t, s); h.record(t, res.ArchiveID).State != hosted.StateLostAtService || a[res.ArchiveID]["delivery"] != nil || !undelivered(w, res.ArchiveID) {
		t.Fatalf("lost at the service, still in the status: %v %v", a[res.ArchiveID], w)
	}
}

// The progress record is the delivery's source of truth. A status
// record whose hosted delivery the progress record does not confirm (a
// stop between confirm's two writes) shows none.
func TestStatusDerivesTheHostedDeliveryFromProgress(t *testing.T) {
	h := newHostedFixture(t, false)
	s := h.service(nil)
	res, err := s.RunWith(context.Background(), RunOptions{Operator: true})
	if err != nil {
		t.Fatal(err)
	}
	p := h.record(t, res.ArchiveID)
	p.State, p.Confirmed, p.Reported = hosted.StateUploaded, nil, false
	h.saveRecord(t, p)
	if rec, _ := backup.ReadStatusRecord(h.dir, res.ArchiveID); rec.Delivery == nil {
		t.Fatal("setup: the status record has no delivery")
	}
	if a, w := publicStatus(t, s); a[res.ArchiveID]["delivery"] != nil || !undelivered(w, res.ArchiveID) {
		t.Fatalf("an unconfirmed hosted delivery shows: %v %v", a[res.ArchiveID], w)
	}
}

// The run's reserve bounds a transfer still under way: the upload stops
// there, the run ends, and the record stays to be retried.
func TestRunReserveStopsATransfer(t *testing.T) {
	h := newHostedFixture(t, false)
	release := make(chan struct{})
	h.cloud.putGate = func(r *http.Request) {
		select {
		case <-release:
		case <-r.Context().Done():
		case <-time.After(8 * time.Second):
		}
	}
	s := h.service(func(o *Options) { o.Hosted.Reserve = 500 * time.Millisecond })
	start := time.Now()
	res, err := s.RunWith(context.Background(), RunOptions{Operator: true})
	close(release)
	if took := time.Since(start); took > 5*time.Second {
		t.Fatalf("the run took %v past its reserve", took)
	}
	if err == nil || res.ArchiveID == "" {
		t.Fatalf("%+v %v", res, err)
	}
	if p := h.record(t, res.ArchiveID); !retryableUpload(p) || p.LastError == "" {
		t.Fatalf("not left retryable: %+v", p)
	}
	h.cloud.mu.Lock()
	h.cloud.putGate = nil
	h.cloud.mu.Unlock()
	h.followUpUntil(s, 50, func() bool { return h.record(t, res.ArchiveID).State == hosted.StateDelivered })
	if p := h.record(t, res.ArchiveID); p.State != hosted.StateDelivered {
		t.Fatalf("%+v", p)
	}
}

// An operator's run never fails as "running" because the follow-up holds the
// lock, and keeps its priority: the follow-up's upload is stopped (its record
// stays retryable) and the run delivers its own archive. (A scheduled run
// never stops it: hosted_repair_test.go.)
func TestRunPreemptsTheFollowUp(t *testing.T) {
	h := newHostedFixture(t, false)
	h.cloud.refuseAll = hosted.Internal
	s := h.service(nil)
	first, _ := s.Run(context.Background())
	if first.ArchiveID == "" {
		t.Fatal("no archive")
	}
	// The follow-up's upload is held until the run has returned (release)
	// or its request ends (the run stopped it). Only a run that waits for
	// the upload instead of stopping it keeps it held until the test's own
	// time is nearly up (heldOut): events, never a fixed wait, so a loaded
	// machine makes this slower, never fail.
	started, release := make(chan struct{}), make(chan struct{})
	var startedOnce, releaseOnce sync.Once
	var heldOut atomic.Bool
	t.Cleanup(func() { releaseOnce.Do(func() { close(release) }) })
	hold := testLeft(t)
	h.cloud.mu.Lock()
	h.cloud.refuseAll = ""
	h.cloud.putGate = func(r *http.Request) {
		if !strings.Contains(r.URL.Path, first.ArchiveID) {
			return
		}
		startedOnce.Do(func() { close(started) })
		limit := time.NewTimer(hold)
		defer limit.Stop()
		select {
		case <-release:
		case <-r.Context().Done():
		case <-limit.C:
			heldOut.Store(true)
		}
	}
	h.cloud.mu.Unlock()
	h.advance(2 * time.Hour)
	followed := make(chan struct{})
	go func() { s.followUp(context.Background()); close(followed) }()
	waitUploadStarted(t, started, followed)
	start := time.Now()
	res, err := s.RunWith(context.Background(), RunOptions{Operator: true})
	took := time.Since(start)
	releaseOnce.Do(func() { close(release) })
	if errors.Is(err, ErrRunning) || heldOut.Load() {
		t.Fatalf("the run did not get the lock: it waited for the follow-up's upload (%v after %v)", err, took)
	}
	if err != nil || h.record(t, res.ArchiveID).State != hosted.StateDelivered {
		t.Fatalf("the run: %+v %v", res, err)
	}
	<-followed
	if p := h.record(t, first.ArchiveID); !retryableUpload(p) || p.LastError == "" {
		t.Fatalf("the cancelled step's record: %+v", p)
	}
}

// retryableUpload is a record whose upload stopped with no answer:
// accepted, its PUT noted as started, so the service is asked (complete
// without a version) before it is uploaded again (v1's crash-recovery
// order).
func retryableUpload(p *hosted.Progress) bool {
	return p.State == hosted.StateAccepted && p.PutStarted != "" && p.Uploaded == nil
}

// A record saved before its archive was hashed (the run stopped in between)
// is never evicted, and the follow-up hashes it from the local file and
// delivers it: never refused as under the minimum.
func TestUnhashedRecordIsHashedNotRefused(t *testing.T) {
	h := newHostedFixture(t, false)
	h.cloud.refuseAll = hosted.Internal
	s := h.service(nil)
	older, _ := s.RunWith(context.Background(), RunOptions{Operator: true})
	h.advance(time.Minute)
	newer, _ := s.Run(context.Background())
	if older.ArchiveID == "" || newer.ArchiveID == "" {
		t.Fatal("no archive")
	}
	// The older record as the run's first save left it.
	created := h.record(t, older.ArchiveID).CreatedAt
	h.saveRecord(t, &hosted.Progress{ArchiveID: older.ArchiveID, Endpoint: h.entry.Origin(), InstallationRef: h.entry.InstallationRef, CreatedAt: created,
		State: hosted.StateQueued, Priority: hosted.Operator})
	// A restart, then disk pressure: the unhashed archive is not evicted.
	s2 := h.service(nil)
	h.free = 1 << 20
	h.advance(time.Minute)
	if _, err := s2.RunWith(context.Background(), RunOptions{}); err == nil {
		t.Fatal("a run with no space")
	}
	if p := h.record(t, older.ArchiveID); p.State != hosted.StateQueued || !present(s2.archivePath(older.ArchiveID)) {
		t.Fatalf("the unhashed archive was evicted: %+v", p)
	}
	h.free = 1 << 40
	h.cloud.mu.Lock()
	h.cloud.refuseAll = ""
	h.cloud.mu.Unlock()
	h.followUpUntil(s2, 50, func() bool { return h.record(t, older.ArchiveID).State == hosted.StateDelivered })
	info, _ := os.Stat(older.Path)
	if p := h.record(t, older.ArchiveID); p.State != hosted.StateDelivered || p.SHA256 != shaOf(t, older.Path) || info == nil || p.Size != info.Size() {
		t.Fatalf("not hashed and delivered: %+v", p)
	}
}

// A remote check is recorded under the run lock, on the record as the step
// before it left it: never a stale delivered record written back over a loss
// the step found.
func TestRecordHostedCheckWaitsForTheRunLock(t *testing.T) {
	h := newHostedFixture(t, false)
	s := h.service(nil)
	res, err := s.RunWith(context.Background(), RunOptions{Operator: true})
	if err != nil {
		t.Fatal(err)
	}
	p := h.record(t, res.ArchiveID)
	check := hosted.RemoteCheck{VersionID: p.Confirmed.VersionID, SHA256: p.SHA256, Integrity: true, Compatibility: true, KeyMatch: true,
		TargetRelease: "0.54.0", CheckedAt: iso(h.clock()), Source: "credential-file"}
	s.running.Lock() // a step under way
	errc := make(chan error, 1)
	go func() { errc <- s.RecordHostedCheck(context.Background(), h.entry.IdentityKey(), res.ArchiveID, check) }()
	time.Sleep(200 * time.Millisecond)
	// The step finds the delivery lost at the service.
	q := h.record(t, res.ArchiveID)
	q.State, q.Confirmed, q.Warning = hosted.StateLostAtService, nil, "lost"
	h.saveRecord(t, q)
	s.running.Unlock()
	if err := <-errc; err == nil {
		t.Fatal("a check was recorded on a stale delivered record")
	}
	if q := h.record(t, res.ArchiveID); q.State != hosted.StateLostAtService || q.Remote != nil {
		t.Fatalf("the step's outcome was overwritten: %+v", q)
	}
}

// An acceptance dated ahead of the host's clock (it stepped back) still
// counts against the daily cap, as the service counts it: a routine run keeps
// the operator's place.
func TestCapCountsAnAcceptanceDatedAhead(t *testing.T) {
	h := newHostedFixture(t, false)
	s := h.service(nil)
	if _, err := s.RunWith(context.Background(), RunOptions{Operator: true}); err != nil {
		t.Fatal(err)
	}
	// The host's clock steps back; the service's does not.
	h.add(-3 * time.Hour)
	h.cloud.mu.Lock()
	h.cloud.skew = 3 * time.Hour
	h.cloud.mu.Unlock()
	before := h.cloud.count("announce")
	res, _ := s.Run(context.Background())
	if h.cloud.count("announce") != before || h.record(t, res.ArchiveID).State != hosted.StateQueued {
		t.Fatalf("a routine run announced past a future-dated acceptance: %d", h.cloud.count("announce")-before)
	}
}

// A re-pair that lands mid-run publishes the credential under a new file name
// (hosted.CredentialFileName) and leaves the old file: the run reads the
// entry again and delivers with the new credential, with no tight loop on the
// old one and no "pair again".
func TestRePairWithANewCredentialFileMidRun(t *testing.T) {
	h := newHostedFixture(t, false)
	h.cloud.revoked = true
	conf := filepath.Dir(h.cfg.BackupDestinationsFile)
	h.cloud.onRevoke = func() {
		name, err := hosted.CredentialFileName(h.entry.Name, 2)
		if err != nil {
			t.Error(err)
			return
		}
		h.cloud.cred, h.cloud.revoked, h.cloud.onRevoke = "vlbd_"+strings.Repeat("n", 43), false, nil
		cred, _ := json.Marshal(hosted.CredentialFile{DeliveryCredential: h.cloud.cred, Endpoint: h.entry.Origin(), InstallationRef: h.entry.InstallationRef, Generation: 2, Pairing: "p2"})
		os.WriteFile(filepath.Join(conf, name), cred, 0o600)
		raw, _ := os.ReadFile(h.cfg.BackupDestinationsFile)
		f, err := backup.ParseDestinations(raw)
		if err != nil {
			t.Error(err)
			return
		}
		entry := h.entry
		entry.DeliveryCredentialFile = name
		f.Set(entry)
		os.WriteFile(h.cfg.BackupDestinationsFile, f.Marshal(), 0o600)
	}
	s := h.service(nil)
	res, err := s.RunWith(context.Background(), RunOptions{Operator: true})
	if err != nil || h.record(t, res.ArchiveID).State != hosted.StateDelivered {
		t.Fatalf("%+v %v", res, err)
	}
	if pa, _, _ := s.ReadHostedState(h.entry.IdentityKey()); pa != "" {
		t.Fatalf("pair again after a re-pair: %q", pa)
	}
	if n := h.cloud.count("authenticated"); n > 6 {
		t.Fatalf("%d authenticated calls for one delivery", n)
	}
}

// The follow-up acts on each record as it is on disk when its turn comes: an
// older routine record that a newer delivery skipped earlier in the same pass
// is not announced.
func TestFollowUpReadsEachRecordAgain(t *testing.T) {
	h := newHostedFixture(t, false)
	h.cloud.refuseAll = hosted.Internal
	s := h.service(nil)
	older, _ := s.Run(context.Background())
	h.advance(time.Minute)
	h.cloud.mu.Lock()
	h.cloud.refuseAll, h.cloud.pending = "", true
	h.cloud.mu.Unlock()
	newer, _ := s.RunWith(context.Background(), RunOptions{Operator: true})
	if p := h.record(t, newer.ArchiveID); p.State != hosted.StatePending || h.record(t, older.ArchiveID).State != hosted.StateQueued {
		t.Fatalf("setup: %+v", p)
	}
	// The newer acceptance is more than a day old, so the cap's
	// reservation does not hold the older one back.
	h.advance(2 * time.Hour)
	p := h.record(t, newer.ArchiveID)
	p.AcceptedAt = iso(h.clock().Add(-25 * time.Hour))
	h.saveRecord(t, p)
	h.cloud.mu.Lock()
	h.cloud.pending = false
	h.cloud.mu.Unlock()
	before := h.cloud.count("announce")
	s.followUp(context.Background())
	if q := h.record(t, newer.ArchiveID); q.State != hosted.StateDelivered {
		t.Fatalf("the newer one: %+v", q)
	}
	if q := h.record(t, older.ArchiveID); q.State != hosted.StateSkipped || h.cloud.count("announce") != before {
		t.Fatalf("a skipped record was announced: %+v, %d announcements", q, h.cloud.count("announce")-before)
	}
}

// The hint of a pending answer is kept after the run's single wait
// (in memory and on the record, so a restart keeps it), and pending
// answers in a row back off, doubling up to 15 minutes.
func TestPendingBacksOffAndKeepsItsHint(t *testing.T) {
	h := newHostedFixture(t, false)
	h.cloud.pending = true
	s := h.service(nil)
	res, _ := s.RunWith(context.Background(), RunOptions{Operator: true})
	retryIn := func() time.Duration {
		at, ok := hosted.ParseTimestamp(h.record(t, res.ArchiveID).RetryAt)
		if !ok {
			t.Fatalf("no RetryAt: %+v", h.record(t, res.ArchiveID))
		}
		return at.Sub(h.clock())
	}
	// The run waited 5 s once; its second pending answer asks 10 s.
	if d := retryIn(); d != 10*time.Second {
		t.Fatalf("after the run: retry in %v", d)
	}
	completes := h.cloud.count("complete")
	if w := s.followUp(context.Background()); w != 10*time.Second || h.cloud.count("complete") != completes {
		t.Fatalf("asked before the hint: wait %v, %d completes", w, h.cloud.count("complete")-completes)
	}
	for _, want := range []time.Duration{20 * time.Second, 40 * time.Second, 80 * time.Second} {
		h.advance(retryIn())
		s.followUp(context.Background())
		if h.cloud.count("complete") != completes+1 {
			t.Fatalf("not asked when due (want next %v)", want)
		}
		completes++
		if d := retryIn(); d != want {
			t.Fatalf("retry in %v, want %v", d, want)
		}
	}
	// A restart keeps the recorded wait.
	s2 := h.service(nil)
	s2.followUp(context.Background())
	if h.cloud.count("complete") != completes {
		t.Fatal("a restart asked before the recorded wait")
	}
	h.advance(80 * time.Second)
	s2.followUp(context.Background())
	if h.cloud.count("complete") != completes+1 {
		t.Fatal("a restart did not ask when due")
	}
	// The doubling stops at 15 minutes.
	for i := 0; i < 12; i++ {
		h.advance(retryIn())
		s2.followUp(context.Background())
	}
	if d := retryIn(); d != pendingBackoffMax {
		t.Fatalf("retry in %v, want the 15-minute cap", d)
	}
}
