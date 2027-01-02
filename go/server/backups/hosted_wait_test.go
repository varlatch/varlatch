// SPDX-License-Identifier: AGPL-3.0-or-later

package backups

import (
	"context"
	"crypto/rand"
	"errors"
	"net/http"
	"net/netip"
	"testing"
	"time"

	"github.com/varlatch/varlatch/go/lib/backup/hosted"
	"github.com/varlatch/varlatch/go/server/outbound"
)

// The bare machine's address classes are outbound's: the same rows in the
// same order, and the same class for every address, the embedded IPv4 forms
// included.
func TestBareMachineClassTableIsOutbounds(t *testing.T) {
	if len(hosted.AddressClassTable) != len(outbound.ClassTable) {
		t.Fatalf("%d rows, outbound has %d", len(hosted.AddressClassTable), len(outbound.ClassTable))
	}
	for i, row := range outbound.ClassTable {
		h := hosted.AddressClassTable[i]
		if h.CIDR != row.CIDR || h.Class != string(row.Class) || h.Label != row.Label {
			t.Errorf("row %d: %+v, outbound's %+v", i, h, row)
		}
	}
	addrs := []string{"8.8.8.8", "127.0.0.1", "168.63.129.16", "100.100.100.200", "169.254.169.254", "10.0.0.1", "100.64.1.1", "224.0.0.1", "0.0.0.0",
		"::", "::1", "fe80::1", "fd00:ec2::254", "fc00::1", "2001:db8::1", "3fff::1", "5f00::1", "2606:4700::1111", "::ffff:127.0.0.1", "::ffff:8.8.8.8",
		"64:ff9b::7f00:1", "64:ff9b::808:808", "64:ff9b:1::1", "::127.0.0.1", "::8.8.8.8", "2002::1", "ff02::1", "100::1"}
	for i := 0; i < 4000; i++ {
		b := make([]byte, 16)
		rand.Read(b)
		if i%2 == 0 {
			addrs = append(addrs, netip.AddrFrom4([4]byte(b[:4])).String())
		} else {
			addrs = append(addrs, netip.AddrFrom16([16]byte(b)).String())
		}
	}
	for _, a := range addrs {
		want, _ := outbound.ClassOf(a)
		got, _ := hosted.ClassOfAddr(netip.MustParseAddr(a))
		if got != string(want) {
			t.Errorf("%s: %s, outbound %s", a, got, want)
		}
	}
}

// A verify-remote hold whose command is gone (varlatchd restarted, an offline
// command killed) ends at start and in every retention pass; a live one is
// kept; another operation's never ends here.
func TestStaleVerifyRemoteHoldEnds(t *testing.T) {
	h := newHostedFixture(t, false)
	h.cloud.pending = true
	s := h.service(func(o *Options) { o.Hosted.Reserve = time.Minute })
	op := s.NewVerifyOperation()
	res, _ := s.RunWith(context.Background(), RunOptions{Operator: true, Operation: op})
	// The run's own retention pass, and another run's, keep a live hold.
	if p := h.record(t, res.ArchiveID); p.Operation == nil || *p.Operation != *op {
		t.Fatalf("%+v", p.Operation)
	}
	s.RunWith(context.Background(), RunOptions{Operator: true})
	if p := h.record(t, res.ArchiveID); p.Operation == nil {
		t.Fatal("a live hold was swept")
	}
	// varlatchd restarts: the command is gone, and its hold ends at start.
	s2 := h.service(func(o *Options) { o.Hosted.Reserve = time.Minute })
	if err := s2.SweepOperations(context.Background()); err != nil {
		t.Fatal(err)
	}
	if p := h.record(t, res.ArchiveID); p.Operation != nil {
		t.Fatalf("after the restart: %+v", p)
	}
	// Left again (a killed command), and another operation's beside it:
	// the next retention pass ends the first only.
	p := h.record(t, res.ArchiveID)
	p.Operation = &hosted.Operation{Kind: OperationVerifyRemote, ID: "gone"}
	if err := s2.save(p); err != nil {
		t.Fatal(err)
	}
	res2, _ := s2.RunWith(context.Background(), RunOptions{Operator: true, Operation: &hosted.Operation{Kind: "migrate-finish", ID: "journal"}})
	if p := h.record(t, res.ArchiveID); p.Operation != nil {
		t.Fatalf("the retention pass kept %+v", p.Operation)
	}
	s3 := h.service(nil)
	if err := s3.SweepOperations(context.Background()); err != nil {
		t.Fatal(err)
	}
	if p := h.record(t, res2.ArchiveID); p.Operation == nil || p.Operation.Kind != "migrate-finish" {
		t.Fatalf("another operation's hold ended: %+v", p.Operation)
	}
}

// A successful verify-remote ends a stale hold of its archive at once.
func TestVerifyHostedEndsAStaleHold(t *testing.T) {
	h := newHostedFixture(t, false)
	ra := h.readAccess(t)
	s := h.service(nil)
	op := s.NewVerifyOperation()
	res, err := s.RunWith(context.Background(), RunOptions{Operator: true, Operation: op})
	if err != nil {
		t.Fatal(err)
	}
	// Checked while the run's command is live: its hold stays.
	if _, err := s.VerifyHosted(context.Background(), "", res.ArchiveID, hosted.ReadCredential{Token: []byte(ra.token)}); err != nil {
		t.Fatal(err)
	}
	if h.record(t, res.ArchiveID).Operation == nil {
		t.Fatal("a live hold ended")
	}
	// After a restart, the standalone check ends it.
	s2 := h.service(nil)
	if _, err := s2.VerifyHosted(context.Background(), "", res.ArchiveID, hosted.ReadCredential{Token: []byte(ra.token)}); err != nil {
		t.Fatal(err)
	}
	if p := h.record(t, res.ArchiveID); p.Operation != nil {
		t.Fatalf("%+v", p.Operation)
	}
}

// The wait works its target only, never another archive's record, and its
// budget starts once the archive is in place.
func TestWaitConfirmedWorksItsTargetOnly(t *testing.T) {
	h := newHostedFixture(t, false)
	h.cloud.pending = true
	s := h.service(func(o *Options) { o.Hosted.Reserve = time.Minute })
	other, _ := s.RunWith(context.Background(), RunOptions{Operator: true})
	before := time.Now()
	res, _ := s.RunWith(context.Background(), RunOptions{Operator: true})
	if res.Archived.Before(before) || res.Archived.After(time.Now()) {
		t.Fatalf("archived at %s", res.Archived)
	}
	if h.record(t, other.ArchiveID).State != hosted.StatePending || h.record(t, res.ArchiveID).State != hosted.StatePending {
		t.Fatal("not both pending")
	}
	h.cloud.mu.Lock()
	h.cloud.pending = false
	h.cloud.mu.Unlock()
	if err := s.WaitConfirmed(context.Background(), "", res.ArchiveID, time.Now().Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	if p := h.record(t, other.ArchiveID); p.State != hosted.StatePending {
		t.Fatalf("another archive was worked: %s", p.State)
	}
}

// Each attempt runs under the budget's time left: an upload that hangs ends
// with the budget, not with its own transfer deadline.
func TestWaitConfirmedBoundsEachAttempt(t *testing.T) {
	h := newHostedFixture(t, false)
	release := make(chan struct{})
	t.Cleanup(func() { close(release) })
	h.cloud.putGate = func(*http.Request) {
		select {
		case <-release:
		case <-time.After(20 * time.Second):
		}
	}
	s := h.service(func(o *Options) { o.Hosted.Reserve = 200 * time.Millisecond })
	res, _ := s.RunWith(context.Background(), RunOptions{Operator: true})
	if res.ArchiveID == "" {
		t.Fatal("no archive")
	}
	start := time.Now()
	err := s.WaitConfirmed(context.Background(), "", res.ArchiveID, time.Now().Add(500*time.Millisecond))
	if !errors.Is(err, ErrNotConfirmed) || time.Since(start) > 5*time.Second {
		t.Fatalf("%v after %s", err, time.Since(start))
	}
}
