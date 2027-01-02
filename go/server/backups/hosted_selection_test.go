// SPDX-License-Identifier: AGPL-3.0-or-later

package backups

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/varlatch/varlatch/go/lib/backup"
	"github.com/varlatch/varlatch/go/lib/backup/hosted"
)

// selectBucket makes the bucket bucket1 the named destination, the hosted
// entry kept (keep) or removed, without an unpair.
func (h *hostedFixture) selectBucket(t *testing.T, keep bool) {
	t.Helper()
	f, err := backup.ParseDestinations([]byte(`{"bucket1":{"endpoint":"http://127.0.0.1:1","region":"r","bucket":"b","writeCredentialsFile":"k.json"}}`))
	if err != nil {
		t.Fatal(err)
	}
	if keep {
		f.Set(h.entry)
	}
	if err := os.WriteFile(h.cfg.BackupDestinationsFile, f.Marshal(), 0o600); err != nil {
		t.Fatal(err)
	}
	h.cfg.BackupDestination = "bucket1"
}

// A recheck holds its archive only while its destination is selected.
// Re-paired, then the entry removed (or another one named) without an unpair:
// retention removes the archive beyond backup_keep, and the follow-up's step
// leaves the recheck recorded (it asks again once the destination is selected
// again).
func TestRecheckHoldsOnlyWhileTheDestinationIsSelected(t *testing.T) {
	for _, keep := range []bool{false, true} {
		h := newHostedFixture(t, false)
		s := h.service(nil)
		res, err := s.RunWith(context.Background(), RunOptions{Operator: true})
		if err != nil || h.record(t, res.ArchiveID).State != hosted.StateDelivered {
			t.Fatalf("%+v %v", res, err)
		}
		if _, err := s.Activate(context.Background(), nil); err != nil {
			t.Fatal(err)
		}
		backups := filepath.Join(h.dir, Dir)
		h.cfg.BackupKeep = 0
		if s.retain(backups); !present(res.Path) || !h.record(t, res.ArchiveID).Recheck {
			t.Fatalf("setup (entry kept %v): a selected destination's recheck does not hold", keep)
		}
		h.selectBucket(t, keep)
		if _, err := s.targets(); err != nil {
			t.Fatalf("setup: %v", err)
		}
		if held := s.reclaim(backups, 0); slices.ContainsFunc(held, func(l string) bool { return strings.Contains(l, res.ArchiveID) }) {
			t.Fatalf("entry kept %v: reported held: %v", keep, held)
		}
		if removed := s.retain(backups); !slices.Contains(removed, res.ArchiveID) || present(res.Path) {
			t.Fatalf("entry kept %v: an unselected destination's recheck still holds: removed %v", keep, removed)
		}
		p := h.record(t, res.ArchiveID)
		if !p.Recheck {
			t.Fatal("setup: the record on disk was changed by retention")
		}
		if wait := s.step(context.Background(), p.Identity(), p); wait != done || !h.record(t, res.ArchiveID).Recheck {
			t.Fatalf("entry kept %v: the step dropped the recheck: %v %+v", keep, wait, h.record(t, res.ArchiveID))
		}
	}
}

// A delivery whose retention ended in the service's time is not rechecked by
// a re-pair, and one the service forgot then is not lost.
func TestNoRecheckOnceTheRetentionEnded(t *testing.T) {
	h := newHostedFixture(t, false)
	s := h.service(nil)
	res, err := s.RunWith(context.Background(), RunOptions{Operator: true})
	if err != nil {
		t.Fatal(err)
	}
	p := h.record(t, res.ArchiveID)
	until, ok := hosted.ParseTimestamp(p.Confirmed.RetainUntil)
	if !ok {
		t.Fatalf("setup: %+v", p.Confirmed)
	}
	h.advance(until.Sub(h.clock()) + time.Hour)
	h.cloud.forget(res.ArchiveID)
	if err := os.Remove(res.Path); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Activate(context.Background(), nil); err != nil {
		t.Fatal(err)
	}
	if p := h.record(t, res.ArchiveID); p.Recheck {
		t.Fatalf("an expired delivery is rechecked: %+v", p)
	}
	// One marked before its retention ended is not asked about after.
	p = h.record(t, res.ArchiveID)
	p.Recheck = true
	h.saveRecord(t, p)
	before := h.cloud.count("complete")
	h.followUpUntil(s, 5, func() bool { return !h.record(t, res.ArchiveID).Recheck })
	if p := h.record(t, res.ArchiveID); p.Recheck || p.State != hosted.StateDelivered || h.cloud.count("complete") != before {
		t.Fatalf("an expired delivery was asked about: %d calls, %+v", h.cloud.count("complete")-before, p)
	}
	// Its report answered ARCHIVE_UNKNOWN: not lost at the service.
	p = h.record(t, res.ArchiveID)
	p.Reported = false
	h.saveRecord(t, p)
	reports := h.cloud.count("report")
	h.followUpUntil(s, 5, func() bool { return h.record(t, res.ArchiveID).Reported })
	if p := h.record(t, res.ArchiveID); p.State != hosted.StateDelivered || !p.Reported || h.cloud.count("report") == reports {
		t.Fatalf("an expired delivery the service forgot: %+v", p)
	}
	if _, w := publicStatus(t, s); slices.ContainsFunc(w, func(l string) bool { return strings.Contains(l, "no hosted copy") }) {
		t.Fatalf("warned of as lost: %v", w)
	}
}

// An unpair stops only its own destination's upload under way.
func TestDetachStopsOnlyItsOwnDestinationsUpload(t *testing.T) {
	h := newHostedFixture(t, false)
	s := h.service(nil)
	uctx, stop := context.WithCancel(context.Background())
	defer stop()
	up := &uploadHold{key: backup.IdentityKey("https://other.example", "hbi_other"), stop: stop, done: make(chan struct{})}
	s.follow.mu.Lock()
	s.follow.upload = up
	s.follow.mu.Unlock()
	if _, err := s.Detach(context.Background(), h.entry.IdentityKey()); err != nil {
		t.Fatalf("another destination's upload failed the unpair: %v", err)
	}
	if uctx.Err() != nil {
		t.Fatal("an unpair cancelled another destination's upload")
	}
	up.key = h.entry.IdentityKey()
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	if _, err := s.Detach(ctx, h.entry.IdentityKey()); !errors.Is(err, errUploadNotEnded) || uctx.Err() == nil {
		t.Fatalf("its own destination's upload was not stopped: %v", err)
	}
	if strings.Contains(errUploadNotEnded.Error(), "nothing was changed") {
		t.Fatal("the unpair's text says nothing was changed")
	}
}

// Decision (b): status says an unpair is unfinished.
func TestStatusSaysAnUnpairIsUnfinished(t *testing.T) {
	h := newHostedFixture(t, false)
	s := h.service(nil)
	raw, _ := json.Marshal(backup.DetachRecord{Name: "hosted", Endpoint: h.entry.Origin(), InstallationRef: h.entry.InstallationRef,
		DeliveryCredentialFile: "/x/c.json", DestinationsFile: h.cfg.BackupDestinationsFile, HostedOnly: true, Config: "/x/varlatchd.conf"})
	if err := os.WriteFile(filepath.Join(filepath.Dir(h.cfg.BackupDestinationsFile), backup.DetachFile), raw, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, w := publicStatus(t, s); !slices.ContainsFunc(w, func(l string) bool {
		return strings.Contains(l, "unpair of the hosted destination hosted is unfinished") && strings.Contains(l, "unpair --name hosted")
	}) {
		t.Fatalf("not said: %v", w)
	}
}
