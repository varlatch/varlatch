// SPDX-License-Identifier: AGPL-3.0-or-later

package backups

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/varlatch/varlatch/go/lib/backup"
	"github.com/varlatch/varlatch/go/lib/backup/hosted"
)

// Remote checks of a hosted copy: the fake service gains the download route
// (a Download Token's) and the storage its presigned GET.

// readAccess adds the download route and the presigned GET to the fake
// cloud. over, when set, changes a download answer's members; body, when
// set, replaces the bytes served.
type readAccess struct {
	token string
	gets  atomic.Int32
	over  func(id string, m map[string]any)
	body  func(id string, b []byte) []byte
}

func (h *hostedFixture) readAccess(t *testing.T) *readAccess {
	t.Helper()
	ra := &readAccess{token: "vlbt_" + strings.Repeat("d", 43)}
	c := h.cloud
	control := c.ctl.Config.Handler
	c.ctl.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || !strings.HasSuffix(r.URL.Path, "/download") {
			control.ServeHTTP(w, r)
			return
		}
		if r.Header.Get("Authorization") != "Bearer "+ra.token {
			c.refuse(w, hosted.InvalidCredential, 401, 0)
			return
		}
		id := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/v1/archives/"), "/download")
		c.mu.Lock()
		row := c.rows[id]
		c.mu.Unlock()
		if row == nil || row.state != "delivered" {
			c.refuse(w, hosted.ArchiveUnknown, 404, 0)
			return
		}
		m := map[string]any{"url": c.st.URL + "/get/" + id + "?versionId=" + url.QueryEscape(row.version) + "&sig=s", "expiresAt": hosted.FormatTimestamp(c.now().Add(time.Minute)), "versionId": row.version, "size": row.size, "sha256": row.sha}
		if ra.over != nil {
			ra.over(id, m)
		}
		w.WriteHeader(200)
		json.NewEncoder(w).Encode(m)
	})
	storage := c.st.Config.Handler
	c.st.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || !strings.HasPrefix(r.URL.Path, "/get/") {
			storage.ServeHTTP(w, r)
			return
		}
		ra.gets.Add(1)
		id := strings.TrimPrefix(r.URL.Path, "/get/")
		c.mu.Lock()
		row := c.rows[id]
		c.mu.Unlock()
		if row == nil || r.Header.Get("Authorization") != "" {
			w.WriteHeader(403)
			return
		}
		if r.URL.Query().Get("versionId") != row.version {
			w.WriteHeader(404)
			return
		}
		b := row.data
		if ra.body != nil {
			b = ra.body(id, b)
		}
		w.Header().Set("x-amz-version-id", row.version)
		w.Write(b)
	})
	return ra
}

func TestVerifyHostedWithADownloadToken(t *testing.T) {
	h := newHostedFixture(t, false)
	ra := h.readAccess(t)
	s := h.service(nil)
	res, err := s.RunWith(context.Background(), RunOptions{Operator: true})
	if err != nil {
		t.Fatal(err)
	}
	p := h.record(t, res.ArchiveID)
	hc, err := s.VerifyHosted(context.Background(), "", res.ArchiveID, hosted.ReadCredential{Token: []byte(ra.token)})
	if err != nil || !hc.Passed() || hc.VersionID != p.Confirmed.VersionID || hc.SHA256 != p.SHA256 || hc.Destination != "hosted" {
		t.Fatalf("%+v %v", hc, err)
	}
	// Its retention and the service's clock, for a caller that deletes
	// another copy on its strength.
	if _, ok := hosted.ParseTimestamp(hc.ServiceAt); !ok || hc.RetainUntil == "" || hc.RetainUntil != p.Confirmed.RetainUntil {
		t.Fatalf("retainUntil %q serviceAt %q (confirmed %q)", hc.RetainUntil, hc.ServiceAt, p.Confirmed.RetainUntil)
	}
	// Recorded against that version and bytes, and, the destination
	// being the named one, in the status record too.
	p = h.record(t, res.ArchiveID)
	if p.Remote == nil || p.Remote.VersionID != p.Confirmed.VersionID || p.Remote.SHA256 != p.SHA256 || !p.Remote.Passed() || p.Remote.Source != "credential-file" {
		t.Fatalf("progress %+v", p.Remote)
	}
	rec, _ := backup.ReadStatusRecord(h.dir, res.ArchiveID)
	if rec.Delivery == nil || rec.Delivery.Destination != "hosted" || rec.Delivery.RemoteVerification == nil || !rec.Delivery.RemoteVerification.Integrity {
		t.Fatalf("status %+v", rec.Delivery)
	}
	// The work directory is gone, and nothing on disk holds the token.
	assertNoSecret(t, h.dir, ra.token)
	if _, err := os.Stat(filepath.Join(h.dir, Dir, ".remote-"+res.ArchiveID)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("the download was left: %v", err)
	}
}

// assertNoSecret fails when any file under dir holds secret.
func assertNoSecret(t *testing.T, dir, secret string) {
	t.Helper()
	filepath.Walk(dir, func(path string, info os.FileInfo, err error) error {
		if err == nil && info.Mode().IsRegular() {
			if b, _ := os.ReadFile(path); strings.Contains(string(b), secret) {
				t.Errorf("%s holds the credential", path)
			}
		}
		return nil
	})
}

func TestVerifyHostedChecksExactlyTheConfirmedCopy(t *testing.T) {
	h := newHostedFixture(t, false)
	ra := h.readAccess(t)
	s := h.service(nil)
	res, err := s.RunWith(context.Background(), RunOptions{Operator: true})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	cred := hosted.ReadCredential{Token: []byte(ra.token)}
	for name, over := range map[string]func(string, map[string]any){
		"another version": func(_ string, m map[string]any) { m["versionId"] = "v-other" },
		"another size":    func(_ string, m map[string]any) { m["size"] = m["size"].(int64) + 1 },
		"another SHA-256": func(_ string, m map[string]any) { m["sha256"] = strings.Repeat("0", 64) },
	} {
		ra.over = over
		ra.gets.Store(0)
		if _, err := s.VerifyHosted(ctx, "", res.ArchiveID, cred); !errors.Is(err, hosted.ErrDisagrees) || ra.gets.Load() != 0 {
			t.Errorf("%s: %v (%d fetches)", name, err, ra.gets.Load())
		}
	}
	ra.over = nil
	// The storage serving other bytes of the same size.
	ra.body = func(_ string, b []byte) []byte { return []byte(strings.Repeat("x", len(b))) }
	if _, err := s.VerifyHosted(ctx, "", res.ArchiveID, cred); err == nil {
		t.Fatal("other bytes were checked")
	}
	// One byte more.
	ra.body = func(_ string, b []byte) []byte { return append(append([]byte{}, b...), 'x') }
	if _, err := s.VerifyHosted(ctx, "", res.ArchiveID, cred); err == nil {
		t.Fatal("a longer download was checked")
	}
	if p := h.record(t, res.ArchiveID); p.Remote != nil {
		t.Fatalf("a failed retrieval was recorded: %+v", p.Remote)
	}
	// A refused token says get a new one, never pair again.
	_, err = s.VerifyHosted(ctx, "", res.ArchiveID, hosted.ReadCredential{Token: []byte("vlbt_" + strings.Repeat("z", 43))})
	if err == nil || !strings.Contains(err.Error(), "get a new Download Token in the portal") || strings.Contains(err.Error(), "pair again") {
		t.Fatalf("%v", err)
	}
}

func TestVerifyHostedNeedsAConfirmedDelivery(t *testing.T) {
	h := newHostedFixture(t, false)
	ra := h.readAccess(t)
	h.cloud.pending = true
	s := h.service(func(o *Options) { o.Hosted.Reserve = time.Minute })
	res, _ := s.RunWith(context.Background(), RunOptions{Operator: true})
	if _, err := s.VerifyHosted(context.Background(), "", res.ArchiveID, hosted.ReadCredential{Token: []byte(ra.token)}); err == nil || !strings.Contains(err.Error(), "no confirmed delivery") || ra.gets.Load() != 0 {
		t.Fatalf("%v", err)
	}
}

func TestReadKeyRefusedBeforeAnyCall(t *testing.T) {
	h := newHostedFixture(t, false)
	s := h.service(nil)
	raw := func(store backup.ArchiveStore, slot string) []byte {
		b, _ := json.Marshal(map[string]any{"kind": hosted.ReadKeyKind, "version": 1, "installationId": h.inst, "slot": slot, "endpoint": store.Endpoint,
			"region": store.Region, "bucket": store.Bucket, "prefix": slot + "/", "accessKeyId": "testkeyid" + strings.Repeat("a", 8), "secretAccessKey": strings.Repeat("s", 40)})
		return b
	}
	store := backup.ArchiveStore{Endpoint: "https://s3.example.net", Region: "r1", Bucket: "archives"}
	k, err := hosted.ParseReadKey(raw(store, "hbi_slot"))
	if err != nil {
		t.Fatal(err)
	}
	// No archive store pinned for the destination.
	if err := s.CheckCredentialFor("", hosted.ReadCredential{Key: k}); !errors.Is(err, hosted.ErrNoStore) {
		t.Fatalf("%v", err)
	}
	// Pinned, and the key for another slot, bucket or installation.
	h.entry.ArchiveStore = &store
	f, _ := backup.ParseDestinations([]byte("{}"))
	f.Set(h.entry)
	os.WriteFile(h.cfg.BackupDestinationsFile, f.Marshal(), 0o600)
	if err := s.CheckCredentialFor("", hosted.ReadCredential{Key: k}); err != nil {
		t.Fatalf("the key for this store and slot: %v", err)
	}
	other, _ := hosted.ParseReadKey(raw(store, "hbi_other"))
	if err := s.CheckCredentialFor("", hosted.ReadCredential{Key: other}); !errors.Is(err, hosted.ErrKeyForAnother) {
		t.Fatalf("%v", err)
	}
	ob := store
	ob.Bucket = "elsewhere"
	elsewhere, _ := hosted.ParseReadKey(raw(ob, "hbi_slot"))
	if _, err := s.VerifyHosted(context.Background(), "", "0b3a4c5d-6e7f-4a8b-9c0d-1e2f3a4b5c6d", hosted.ReadCredential{Key: elsewhere}); !errors.Is(err, hosted.ErrKeyForAnother) {
		t.Fatalf("%v", err)
	}
}

func TestVerifyRemoteOperationHoldsThenEnds(t *testing.T) {
	h := newHostedFixture(t, false)
	h.cloud.pending = true
	s := h.service(func(o *Options) { o.Hosted.Reserve = time.Minute })
	op := s.NewVerifyOperation()
	res, _ := s.RunWith(context.Background(), RunOptions{Operator: true, Operation: op})
	p := h.record(t, res.ArchiveID)
	if p.Operation == nil || *p.Operation != *op || p.Priority != hosted.Operator || !p.Held() {
		t.Fatalf("%+v", p)
	}
	// Not confirmed within the budget: an explicit failure naming the
	// archive and its state.
	err := s.WaitConfirmed(context.Background(), "", res.ArchiveID, time.Now())
	if !errors.Is(err, ErrNotConfirmed) || !strings.Contains(err.Error(), res.ArchiveID) || !strings.Contains(err.Error(), "pending") {
		t.Fatalf("%v", err)
	}
	// Confirmed meanwhile: the wait ends.
	h.cloud.mu.Lock()
	h.cloud.pending = false
	h.cloud.mu.Unlock()
	if err := s.WaitConfirmed(context.Background(), "", res.ArchiveID, time.Now().Add(time.Minute)); err != nil {
		t.Fatalf("%v (%+v)", err, h.record(t, res.ArchiveID))
	}
	// The hold ends with the operation, for this operation only.
	if err := s.EndOperation(context.Background(), res.ArchiveID, &hosted.Operation{Kind: OperationVerifyRemote, ID: "another"}); err != nil || h.record(t, res.ArchiveID).Operation == nil {
		t.Fatalf("another operation's end cleared it: %v", err)
	}
	if err := s.EndOperation(context.Background(), res.ArchiveID, op); err != nil || h.record(t, res.ArchiveID).Operation != nil {
		t.Fatalf("%v %+v", err, h.record(t, res.ArchiveID).Operation)
	}
}

func TestStatusAnswerHostedDetail(t *testing.T) {
	h := newHostedFixture(t, true)
	h.cloud.pending = true
	s := h.service(func(o *Options) { o.Hosted.Reserve = time.Minute })
	res, _ := s.RunWith(context.Background(), RunOptions{Operator: true})
	a, err := s.StatusAnswer()
	if err != nil {
		t.Fatal(err)
	}
	if len(a.Destinations) != 2 || a.Destinations[0].Kind != "s3" || a.Destinations[0].Role != "named" || a.Destinations[1].Kind != "hosted" ||
		a.Destinations[1].Role != "additional" || a.Destinations[1].Hosted == nil || a.Destinations[1].Hosted.States[hosted.StatePending] != 1 {
		t.Fatalf("destinations %+v", a.Destinations)
	}
	if len(a.Archives) == 0 || a.Archives[0].ArchiveID != res.ArchiveID || len(a.Archives[0].Hosted) != 1 || a.Archives[0].Hosted[0].State != hosted.StatePending {
		t.Fatalf("archives %+v", a.Archives)
	}
	if !strings.Contains(strings.Join(a.Warnings, "\n"), "has not confirmed the newest archive") {
		t.Fatalf("warnings %q", a.Warnings)
	}
	raw, _ := s.StatusJSON()
	if !strings.Contains(string(raw), `"destinations"`) || !strings.Contains(string(raw), `"hosted":[{"destination":"hosted","state":"pending"`) {
		t.Fatalf("%s", raw)
	}
	// "pair again" is a warning of status.
	s.writeState(h.entry.IdentityKey(), destState{PairAgain: string(hosted.CredentialRevoked)})
	a, _ = s.StatusAnswer()
	if !strings.Contains(strings.Join(a.Warnings, "\n"), "pair again: sudo varlatch admin backup pair --name hosted") {
		t.Fatalf("warnings %q", a.Warnings)
	}
}

func TestStatusAnswerWithoutHostedIsTheStatus(t *testing.T) {
	f := newFixture(t)
	s := f.service(nil)
	if _, err := s.Run(context.Background()); err != nil {
		t.Fatal(err)
	}
	st, _ := s.Status()
	want, _ := json.Marshal(st)
	got, _ := s.StatusJSON()
	if string(got) != string(want) {
		t.Fatalf("\n%s\n%s", got, want)
	}
	_ = fmt.Sprint
}

// The check is recorded against the exact confirmed version and bytes only
// ("Provenance"), by the recorder VerifyHosted uses under its run lock.
func TestRecordedCheckIsBoundToTheVersion(t *testing.T) {
	h := newHostedFixture(t, false)
	s := h.service(nil)
	res, err := s.RunWith(context.Background(), RunOptions{Operator: true})
	if err != nil {
		t.Fatal(err)
	}
	p := h.record(t, res.ArchiveID)
	tg, err := s.checkTarget("")
	if err != nil {
		t.Fatal(err)
	}
	rc := hosted.RemoteCheck{VersionID: "another", SHA256: p.SHA256, Integrity: true, Compatibility: true, KeyMatch: true, CheckedAt: iso(h.clock()), Source: "credential-file"}
	if err := s.recordHostedCheckLocked(tg, res.ArchiveID, rc); err == nil {
		t.Fatal("a check of another version was recorded")
	}
	rc.VersionID, rc.SHA256 = p.Confirmed.VersionID, strings.Repeat("0", 64)
	if err := s.recordHostedCheckLocked(tg, res.ArchiveID, rc); err == nil {
		t.Fatal("a check of other bytes was recorded")
	}
	if p := h.record(t, res.ArchiveID); p.Remote != nil {
		t.Fatalf("recorded %+v", p.Remote)
	}
	if rec, _ := backup.ReadStatusRecord(h.dir, res.ArchiveID); rec.Delivery != nil && rec.Delivery.RemoteVerification != nil {
		t.Fatal("the status record got it")
	}
	rc.SHA256 = p.SHA256
	if err := s.recordHostedCheckLocked(tg, res.ArchiveID, rc); err != nil || h.record(t, res.ArchiveID).Remote == nil {
		t.Fatalf("%v", err)
	}
}
