// SPDX-License-Identifier: AGPL-3.0-or-later

package backups

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/varlatch/varlatch/go/lib/backup"
	"github.com/varlatch/varlatch/go/lib/backup/hosted"
	"github.com/varlatch/varlatch/go/server/maintenance"
)

// A hosted copy's check runs under maintenance admission, as the bucket check
// does. An open gate refuses it, a barrier opened during it waits for it, and
// a cancelled check (the client gone) records nothing.
func TestVerifyHostedUnderMaintenanceAdmission(t *testing.T) {
	h := newHostedFixture(t, false)
	ra := h.readAccess(t)
	admission := maintenance.Open(h.dir, nil)
	s := h.service(func(o *Options) { o.Admission = admission })
	res, err := s.RunWith(context.Background(), RunOptions{Operator: true})
	if err != nil {
		t.Fatal(err)
	}
	cred := hosted.ReadCredential{Token: []byte(ra.token)}
	if hc, err := s.VerifyHosted(context.Background(), "", res.ArchiveID, cred); err != nil || !hc.Passed() {
		t.Fatalf("first check: %+v %v", hc, err)
	}
	before := h.record(t, res.ArchiveID).Remote
	statusBefore, _ := backup.ReadStatusRecord(h.dir, res.ArchiveID)

	// Refused while a gate is open, before any download.
	gate, err := admission.Begin(time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	gets := ra.gets.Load()
	if _, err := s.VerifyHosted(context.Background(), "", res.ArchiveID, cred); !errors.Is(err, ErrMaintenanceRemote) {
		t.Fatalf("during a maintenance gate: %v", err)
	}
	if ra.gets.Load() != gets {
		t.Fatal("downloaded during a maintenance gate")
	}
	if err := admission.End(gate.ID); err != nil {
		t.Fatal(err)
	}

	// Counted while it downloads: a barrier opened now waits for it.
	inGet, release := make(chan struct{}), make(chan struct{})
	ra.body = func(_ string, b []byte) []byte {
		close(inGet)
		<-release
		return b
	}
	done := make(chan error, 1)
	go func() {
		_, err := s.VerifyHosted(context.Background(), "", res.ArchiveID, cred)
		done <- err
	}()
	<-inGet
	if busy := admission.Busy(); busy != 1 {
		t.Errorf("admission.Busy() during a hosted check = %d, want 1", busy)
	}
	close(release)
	if err := <-done; err != nil {
		t.Fatalf("admitted hosted check: %v", err)
	}
	if busy := admission.Busy(); busy != 0 {
		t.Errorf("admission.Busy() after a hosted check = %d, want 0", busy)
	}
	before = h.record(t, res.ArchiveID).Remote
	statusBefore, _ = backup.ReadStatusRecord(h.dir, res.ArchiveID)

	// The client gone mid-download: the check stops, nothing is recorded,
	// the earlier result stands and admission is left.
	h.advance(time.Minute)
	ctx, cancel := context.WithCancel(context.Background())
	ra.body = func(_ string, b []byte) []byte {
		cancel()
		return b
	}
	if _, err := s.VerifyHosted(ctx, "", res.ArchiveID, cred); err == nil || !strings.Contains(err.Error(), "cancelled") {
		t.Fatalf("cancelled hosted check: %v", err)
	}
	if busy := admission.Busy(); busy != 0 {
		t.Errorf("admission.Busy() after a cancelled check = %d, want 0", busy)
	}
	if got := h.record(t, res.ArchiveID).Remote; !reflect.DeepEqual(got, before) {
		t.Fatalf("a cancelled check changed the recorded one: %+v, was %+v", got, before)
	}
	if st, _ := backup.ReadStatusRecord(h.dir, res.ArchiveID); !reflect.DeepEqual(st.Delivery, statusBefore.Delivery) {
		t.Fatalf("a cancelled check changed the status record: %+v, was %+v", st.Delivery, statusBefore.Delivery)
	}
	if _, err := os.Stat(filepath.Join(h.dir, Dir, ".remote-"+res.ArchiveID)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("the download was left: %v", err)
	}
}

// A hosted copy's check is held to the data volume's budget. No room for the
// download refuses it before any request; room for the archive but not the
// unpacked database stops it before unpacking. Either is this host's failure:
// the volume keeps its margin and the earlier result stands.
func TestVerifyHostedWithinTheSpaceBudget(t *testing.T) {
	h := newHostedFixture(t, false)
	ra := h.readAccess(t)
	s := h.service(nil)
	res, err := s.RunWith(context.Background(), RunOptions{Operator: true})
	if err != nil {
		t.Fatal(err)
	}
	cred := hosted.ReadCredential{Token: []byte(ra.token)}
	if hc, err := s.VerifyHosted(context.Background(), "", res.ArchiveID, cred); err != nil || !hc.Passed() {
		t.Fatalf("first check: %+v %v", hc, err)
	}
	before := h.record(t, res.ArchiveID).Remote
	statusBefore, _ := backup.ReadStatusRecord(h.dir, res.ArchiveID)
	size := h.record(t, res.ArchiveID).Size
	h.advance(time.Minute)

	unchanged := func(t *testing.T) {
		t.Helper()
		if got := h.record(t, res.ArchiveID).Remote; !reflect.DeepEqual(got, before) {
			t.Fatalf("a local failure changed the recorded check: %+v, was %+v", got, before)
		}
		if st, _ := backup.ReadStatusRecord(h.dir, res.ArchiveID); !reflect.DeepEqual(st.Delivery, statusBefore.Delivery) {
			t.Fatalf("a local failure changed the status record: %+v, was %+v", st.Delivery, statusBefore.Delivery)
		}
		if _, err := os.Stat(filepath.Join(h.dir, Dir, ".remote-"+res.ArchiveID)); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("the download was left: %v", err)
		}
	}

	t.Run("no room for the download", func(t *testing.T) {
		low := h.service(func(o *Options) { o.FreeSpace = func(string) (int64, error) { return size, nil } })
		gets := ra.gets.Load()
		var rse *RemoteSpaceError
		if _, err := low.VerifyHosted(context.Background(), "", res.ArchiveID, cred); !errors.As(err, &rse) || rse.Stage != "download" {
			t.Fatalf("no room: %v", err)
		}
		if ra.gets.Load() != gets {
			t.Fatal("downloaded without room for the check")
		}
		unchanged(t)
	})

	t.Run("room for the archive, not the unpacked database", func(t *testing.T) {
		// The first reading (before the download) has room; once the
		// archive is here only its own size is left.
		var calls atomic.Int32
		low := h.service(func(o *Options) {
			o.FreeSpace = func(string) (int64, error) {
				if calls.Add(1) == 1 {
					return 1 << 40, nil
				}
				return size, nil
			}
		})
		gets := ra.gets.Load()
		_, err := low.VerifyHosted(context.Background(), "", res.ArchiveID, cred)
		if !localFailure(err) {
			t.Fatalf("no room to unpack: %v", err)
		}
		if ra.gets.Load() != gets+1 {
			t.Fatalf("downloads %d, want 1", ra.gets.Load()-gets)
		}
		unchanged(t)
	})
}
