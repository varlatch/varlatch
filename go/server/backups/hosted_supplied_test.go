// SPDX-License-Identifier: AGPL-3.0-or-later

package backups

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/varlatch/varlatch/go/lib/backup"
	"github.com/varlatch/varlatch/go/lib/backup/hosted"
)

// A web upgrade's read credential on a hosted-only installation: the paste
// check and the snapshot's check.

// listingAccess adds the recovery listing to the fake cloud: page answers
// the page after cursor ("" first), with the next cursor ("" for none).
type listingAccess struct {
	token string
	calls atomic.Int32
	wait  time.Duration
	page  func(cursor string) ([]map[string]any, string)
}

func (h *hostedFixture) listing(t *testing.T, token string, page func(cursor string) ([]map[string]any, string)) *listingAccess {
	t.Helper()
	la := &listingAccess{token: token, page: page}
	c := h.cloud
	control := c.ctl.Config.Handler
	c.ctl.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.URL.Path != "/v1/archives" {
			control.ServeHTTP(w, r)
			return
		}
		la.calls.Add(1)
		if la.wait > 0 {
			select {
			case <-time.After(la.wait):
			case <-r.Context().Done():
				return
			}
		}
		if r.Header.Get("Authorization") != "Bearer "+la.token {
			c.refuse(w, hosted.InvalidCredential, 401, 0)
			return
		}
		entries, next := la.page(r.URL.Query().Get("cursor"))
		body := map[string]any{"archives": entries, "nextCursor": nil}
		if next != "" {
			body["nextCursor"] = next
		}
		w.WriteHeader(200)
		json.NewEncoder(w).Encode(body)
	})
	return la
}

// entryOf is a listing entry for a confirmed record.
func entryOf(p *hosted.Progress) map[string]any {
	return map[string]any{"archiveId": p.ArchiveID, "confirmed": map[string]any{"versionId": p.Confirmed.VersionID, "size": p.Size, "sha256": p.SHA256,
		"deliveredAt": "2026-12-01T00:00:00.000Z", "retainUntil": "2027-01-01T00:00:00.000Z"}}
}

func otherEntry(i int) map[string]any {
	return map[string]any{"archiveId": fmt.Sprintf("0e0e0e0e-%04d-4222-8333-444444444444", i), "confirmed": map[string]any{"versionId": "vx", "size": 20000,
		"sha256": strings.Repeat("e", 64), "deliveredAt": "2026-12-01T00:00:00.000Z", "retainUntil": "2027-01-01T00:00:00.000Z"}}
}

func pasteClass(err error) string {
	var r *PasteRefusal
	if errors.As(err, &r) {
		return r.Class
	}
	return ""
}

func TestThePasteCheck(t *testing.T) {
	token := "vlbt_" + strings.Repeat("p", 43)
	run := func(t *testing.T, h *hostedFixture, s *Service) *hosted.Progress {
		t.Helper()
		res, err := s.RunWith(context.Background(), RunOptions{Operator: true})
		if err != nil {
			t.Fatal(err)
		}
		return h.record(t, res.ArchiveID)
	}
	t.Run("it finds this host's newest confirmed delivery", func(t *testing.T) {
		h := newHostedFixture(t, false)
		s := h.service(nil)
		p := run(t, h, s)
		h.listing(t, token, func(string) ([]map[string]any, string) { return []map[string]any{otherEntry(1), entryOf(p)}, "" })
		id, err := s.PasteCheck(context.Background(), hosted.ReadCredential{Token: []byte(token)})
		if err != nil || id.Name != "hosted" || id.InstallationRef != "hbi_slot" || id.Origin != h.entry.Origin() {
			t.Fatalf("%+v %v", id, err)
		}
	})
	t.Run("with no delivery yet it says so, and calls nothing", func(t *testing.T) {
		h := newHostedFixture(t, false)
		la := h.listing(t, token, func(string) ([]map[string]any, string) { return nil, "" })
		if _, err := h.service(nil).PasteCheck(context.Background(), hosted.ReadCredential{Token: []byte(token)}); pasteClass(err) != PasteNoDelivery || la.calls.Load() != 0 {
			t.Fatalf("%v", err)
		}
	})
	t.Run("an expired or revoked token", func(t *testing.T) {
		h := newHostedFixture(t, false)
		s := h.service(nil)
		run(t, h, s)
		h.listing(t, token, func(string) ([]map[string]any, string) { return nil, "" })
		_, err := s.PasteCheck(context.Background(), hosted.ReadCredential{Token: []byte("vlbt_" + strings.Repeat("z", 43))})
		if pasteClass(err) != PasteRefused || !strings.Contains(err.Error(), "get a new one in the portal") {
			t.Fatalf("%v", err)
		}
	})
	t.Run("a listing that ends with no match is ambiguous, never a definite other installation", func(t *testing.T) {
		h := newHostedFixture(t, false)
		s := h.service(nil)
		run(t, h, s)
		h.listing(t, token, func(string) ([]map[string]any, string) { return []map[string]any{otherEntry(1)}, "" })
		_, err := s.PasteCheck(context.Background(), hosted.ReadCredential{Token: []byte(token)})
		if pasteClass(err) != PasteAmbiguous || !strings.Contains(err.Error(), "it may be for another installation") {
			t.Fatalf("%v", err)
		}
	})
	t.Run("the expected archive expired or held, another one matching", func(t *testing.T) {
		h := newHostedFixture(t, false)
		s := h.service(nil)
		older := run(t, h, s)
		h.advance(25 * time.Hour)
		newer := run(t, h, s)
		if newer.ArchiveID == older.ArchiveID {
			t.Fatal("one archive")
		}
		h.listing(t, token, func(string) ([]map[string]any, string) { return []map[string]any{entryOf(older)}, "" })
		_, err := s.PasteCheck(context.Background(), hosted.ReadCredential{Token: []byte(token)})
		if pasteClass(err) != PasteNotAvailable || !strings.Contains(err.Error(), "not available there (expired or held)") {
			t.Fatalf("%v", err)
		}
	})
	t.Run("no match in 3 pages with a cursor left exhausts the budget", func(t *testing.T) {
		h := newHostedFixture(t, false)
		s := h.service(nil)
		run(t, h, s)
		la := h.listing(t, token, func(cursor string) ([]map[string]any, string) {
			n := len(cursor)
			return []map[string]any{otherEntry(n)}, cursor + "c"
		})
		_, err := s.PasteCheck(context.Background(), hosted.ReadCredential{Token: []byte(token)})
		if pasteClass(err) != PasteExhausted || la.calls.Load() != PastePages {
			t.Fatalf("%v (%d pages)", err, la.calls.Load())
		}
	})
	t.Run("the budget's time runs out", func(t *testing.T) {
		h := newHostedFixture(t, false)
		s := h.service(nil)
		run(t, h, s)
		la := h.listing(t, token, func(string) ([]map[string]any, string) { return nil, "" })
		la.wait = 5 * time.Second
		was := PasteBudget
		PasteBudget = 100 * time.Millisecond
		defer func() { PasteBudget = was }()
		began := time.Now()
		_, err := s.PasteCheck(context.Background(), hosted.ReadCredential{Token: []byte(token)})
		if pasteClass(err) != PasteTimeout || time.Since(began) > 3*time.Second {
			t.Fatalf("%v after %s", err, time.Since(began))
		}
	})
	t.Run("a key for no pinned store, or another store, is refused with no call", func(t *testing.T) {
		h := newHostedFixture(t, false)
		s := h.service(nil)
		run(t, h, s)
		key := func(bucket string) *hosted.ReadKey {
			return &hosted.ReadKey{InstallationID: h.inst, Slot: "hbi_slot", Endpoint: "https://store.example", Region: "r", Bucket: bucket, Prefix: "hbi_slot/",
				AccessKeyID: "AKIA" + strings.Repeat("Q", 8), SecretAccessKey: []byte(strings.Repeat("s", 20))}
		}
		if _, err := s.PasteCheck(context.Background(), hosted.ReadCredential{Key: key("b1")}); pasteClass(err) != PasteOtherStore {
			t.Fatalf("no store pinned: %v", err)
		}
		h.entry.ArchiveStore = &backup.ArchiveStore{Endpoint: "https://store.example", Region: "r", Bucket: "b1"}
		f, _ := backup.ReadDestinations(h.cfg.BackupDestinationsFile)
		f.Set(h.entry)
		if err := os.WriteFile(h.cfg.BackupDestinationsFile, f.Marshal(), 0o600); err != nil {
			t.Fatal(err)
		}
		for _, k := range []*hosted.ReadKey{key("b2"), func() *hosted.ReadKey { k := key("b1"); k.Slot, k.Prefix = "hbi_other", "hbi_other/"; return k }()} {
			if _, err := s.PasteCheck(context.Background(), hosted.ReadCredential{Key: k}); pasteClass(err) != PasteOtherStore ||
				!strings.Contains(err.Error(), "another installation or another archive store") {
				t.Fatalf("another store: %v", err)
			}
		}
	})
	t.Run("with an S3 destination named there is nothing to check", func(t *testing.T) {
		h := newHostedFixture(t, true)
		la := h.listing(t, token, func(string) ([]map[string]any, string) { return nil, "" })
		s := h.service(nil)
		if only, err := s.HostedOnly(); only || err != nil {
			t.Fatal("hosted-only beside a bucket")
		}
		if _, err := s.PasteCheck(context.Background(), hosted.ReadCredential{Token: []byte(token)}); !errors.Is(err, ErrNotHostedOnly) || la.calls.Load() != 0 {
			t.Fatalf("%v", err)
		}
	})
}

// The snapshot's check with the pasted credential: recorded with source
// supplied-credential and the request ID, the credential's last use before
// the restore check; refused, with no download, once the destination's
// identity changed; and its errors never carry the credential or a
// presigned URL.
func TestVerifySupplied(t *testing.T) {
	h := newHostedFixture(t, false)
	ra := h.readAccess(t)
	s := h.service(nil)
	res, err := s.RunWith(context.Background(), RunOptions{Operator: true})
	if err != nil {
		t.Fatal(err)
	}
	ident, err := s.HostedOnlyIdentity()
	if err != nil {
		t.Fatal(err)
	}
	req := "upr_" + strings.Repeat("q", 26)
	dropped := 0
	hc, err := s.VerifySupplied(context.Background(), ident, res.ArchiveID, hosted.ReadCredential{Token: []byte(ra.token)}, req, func() { dropped++ })
	if err != nil || !hc.Passed() || dropped != 1 {
		t.Fatalf("%+v %v (dropped %d)", hc, err, dropped)
	}
	p := h.record(t, res.ArchiveID)
	if p.Remote == nil || p.Remote.Source != hosted.SourceSupplied || p.Remote.RequestID != req || p.Remote.VersionID != p.Confirmed.VersionID || p.Remote.SHA256 != p.SHA256 {
		t.Fatalf("%+v", p.Remote)
	}
	assertNoSecret(t, h.dir, ra.token)

	// A presigned GET refused: the error is the client's closed reason.
	ra.body = nil
	gets := ra.gets.Load()
	c := h.cloud
	storage := c.st.Config.Handler
	c.st.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/get/") {
			ra.gets.Add(1)
			w.WriteHeader(403)
			fmt.Fprint(w, "<Error><Code>AccessDenied</Code><Message>"+r.URL.String()+"</Message></Error>")
			return
		}
		storage.ServeHTTP(w, r)
	})
	_, err = s.VerifySupplied(context.Background(), ident, res.ArchiveID, hosted.ReadCredential{Token: []byte(ra.token)}, req, nil)
	if err == nil || strings.Contains(err.Error(), "sig=") || strings.Contains(err.Error(), ra.token) || ra.gets.Load() == gets {
		t.Fatalf("a refused download: %v", err)
	}

	// The identity changed since the paste: refused before any call.
	gets = ra.gets.Load()
	moved := ident
	moved.InstallationRef = "hbi_other"
	if _, err := s.VerifySupplied(context.Background(), moved, res.ArchiveID, hosted.ReadCredential{Token: []byte(ra.token)}, req, nil); !errors.Is(err, ErrIdentityChanged) || ra.gets.Load() != gets {
		t.Fatalf("another identity: %v", err)
	}
	if _, err := os.Stat(filepath.Join(h.dir, Dir, ".remote-"+res.ArchiveID)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("a download was left: %v", err)
	}
}
