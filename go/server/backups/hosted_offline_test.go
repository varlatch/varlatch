// SPDX-License-Identifier: AGPL-3.0-or-later

package backups

import (
	"context"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/varlatch/varlatch/go/lib/backup"
	"github.com/varlatch/varlatch/go/lib/backup/hosted"
)

// A local-only run (a managed container upgrade confirmed without an
// off-site copy) reaches no hosted destination, named or additional, then
// or later.
func TestRunLocalReachesNoHostedDestination(t *testing.T) {
	for _, additional := range []bool{false, true} {
		h := newHostedFixture(t, additional)
		s := h.service(nil)
		res, err := s.RunLocal(context.Background())
		if err != nil || res.Delivery != nil || len(res.Hosted) != 0 || res.UploadError != "" {
			t.Fatalf("additional %t: %+v %v", additional, res, err)
		}
		s.followUp(context.Background())
		h.cloud.mu.Lock()
		calls := len(h.cloud.calls)
		h.cloud.mu.Unlock()
		if calls != 0 {
			t.Fatalf("additional %t: the hosted service was asked: %v", additional, h.cloud.calls)
		}
	}
}

// QueueAdditional (a managed container upgrade's snapshot, taken while
// Varlatch is stopped): the bucket gets its copy, the additional hosted
// destination is asked nothing, and the follow-up delivers it later.
func TestQueueAdditionalLeavesTheHostedDeliveryToTheFollowUp(t *testing.T) {
	h := newHostedFixture(t, true)
	fake := &fakeS3{objects: map[string][]byte{}}
	srv := httptest.NewServer(fake)
	defer srv.Close()
	f, _ := backup.ParseDestinations([]byte(`{"bucket1":{"endpoint":"` + srv.URL + `","region":"r","bucket":"b","writeCredentialsFile":"k.json"}}`))
	f.Set(h.entry)
	os.WriteFile(h.cfg.BackupDestinationsFile, f.Marshal(), 0o600)
	os.WriteFile(filepath.Join(filepath.Dir(h.cfg.BackupDestinationsFile), "k.json"), []byte(`{"accessKeyId":"AKIDTEST","secretAccessKey":"not-a-secret"}`), 0o600)
	s := h.service(nil)
	res, err := s.RunWith(context.Background(), RunOptions{Operator: true, QueueAdditional: true})
	if err != nil || res.Delivery == nil || res.Delivery.Destination != "bucket1" {
		t.Fatalf("%+v %v", res, err)
	}
	if len(res.Hosted) != 1 || res.Hosted[0].State != hosted.StateQueued || !res.Hosted[0].Recorded {
		t.Fatalf("hosted %+v", res.Hosted)
	}
	h.cloud.mu.Lock()
	calls := len(h.cloud.calls)
	h.cloud.mu.Unlock()
	if calls != 0 {
		t.Fatalf("the hosted service was asked during the run: %v", h.cloud.calls)
	}
	h.followUpUntil(s, 100, func() bool { return h.record(t, res.ArchiveID).State == hosted.StateDelivered })
	if p := h.record(t, res.ArchiveID); p.State != hosted.StateDelivered {
		t.Fatalf("after the follow-up: %+v", p)
	}
}
