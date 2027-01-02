// SPDX-License-Identifier: AGPL-3.0-or-later

package backups

import (
	"context"
	"crypto/md5"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/varlatch/varlatch/go/lib/backup"
	"github.com/varlatch/varlatch/go/lib/backup/hosted"
)

// fakeCloud is protocol v1's archive routes with the fence: rows by
// archive ID, the fence by (archive ID, announceId), the daily cap, and a
// storage that keeps uploads. Hooks drop answers, seed a conflict, forget
// a row (the service restoring its records), and keep completions pending.
type fakeCloud struct {
	mu        sync.Mutex
	t         *testing.T
	ctl, st   *httptest.Server
	cred      string
	minBytes  int64
	perDay    int
	rows      map[string]*fakeRow
	fences    map[string]bool
	accepted  []time.Time
	now       func() time.Time
	versions  int
	reports   map[string][]byte
	calls     map[string]int
	announces []string // the announceIds received
	// hooks
	dropAnnounce   int  // answer nothing to the next N announcements (after deciding)
	dropBeforeSave int  // close the next N announcements before deciding
	conflictNext   bool // the next announcement finds another archive under its ID
	sameSize       bool // ... of the same size, other bytes
	onRevoke       func()
	pending        bool // completions stay pending
	pendNext       int  // answer the next N completes of an undelivered row pending
	revoked        bool
	refuseAll      hosted.Code
	putGate        func(*http.Request) // called before an upload is taken
	dropPut        int                 // store the next N uploads, then close with no answer
	failPut        int                 // answer the next N uploads 502, as a proxy would
	failPutStores  bool                // ... after the storage stored them
	completeIDs    []string            // the versionId of every complete received
	log            []string            // announce, complete and put, in the order received
	// skew is the service's clock less the host's (its Date header and
	// the daily cap count in it); hint is a pending answer's wait in
	// seconds (0: 5).
	skew time.Duration
	hint int
	// proxyNext answers the next N control requests as a proxy in front
	// of the service would: a 502 page with its own Date, proxyAhead
	// ahead of the service's.
	proxyNext  int
	proxyAhead time.Duration
}

// svcNow is the service's clock.
func (c *fakeCloud) svcNow() time.Time { return c.now().Add(c.skew) }

type fakeRow struct {
	size                  int64
	sha, md5, announceID  string
	state, version        string
	data                  []byte
	deliveredAt, retainTo time.Time
}

func newFakeCloud(t *testing.T, now func() time.Time) *fakeCloud {
	c := &fakeCloud{t: t, cred: "vlbd_" + strings.Repeat("k", 43), minBytes: 16384, perDay: 2, rows: map[string]*fakeRow{},
		fences: map[string]bool{}, now: now, reports: map[string][]byte{}, calls: map[string]int{}}
	c.ctl = httptest.NewTLSServer(http.HandlerFunc(c.control))
	c.st = httptest.NewTLSServer(http.HandlerFunc(c.storage))
	t.Cleanup(c.ctl.Close)
	t.Cleanup(c.st.Close)
	return c
}

func (c *fakeCloud) refuse(w http.ResponseWriter, code hosted.Code, status int, wait int) {
	if wait > 0 {
		w.Header().Set("Retry-After", fmt.Sprint(wait))
	}
	w.WriteHeader(status)
	fmt.Fprintf(w, `{"error":{"code":%q,"message":"x","requestId":"r"}}`, code)
}

func (c *fakeCloud) facts(r *fakeRow, extra map[string]any) map[string]any {
	extra["size"], extra["sha256"] = r.size, r.sha
	if r.announceID != "" {
		extra["announceId"] = r.announceID
	}
	return extra
}

func (c *fakeCloud) answer(w http.ResponseWriter, status int, body map[string]any) {
	if status == 202 {
		hint := c.hint
		if hint == 0 {
			hint = 5
		}
		w.Header().Set("Retry-After", fmt.Sprint(hint))
		body["retryAfterSeconds"] = hint
	}
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(body)
}

func (c *fakeCloud) delivered(r *fakeRow) map[string]any {
	return map[string]any{"status": "delivered", "versionId": r.version, "retainUntil": hosted.FormatTimestamp(r.retainTo), "deliveredAt": hosted.FormatTimestamp(r.deliveredAt)}
}

// hijackClose answers nothing: the client sees a closed connection.
func hijackClose(w http.ResponseWriter) {
	conn, _, err := http.NewResponseController(w).Hijack()
	if err == nil {
		conn.Close()
	}
}

func (c *fakeCloud) control(w http.ResponseWriter, r *http.Request) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.proxyNext > 0 {
		c.proxyNext--
		w.Header().Set("Date", c.svcNow().Add(c.proxyAhead).UTC().Format(http.TimeFormat))
		w.WriteHeader(http.StatusBadGateway)
		fmt.Fprint(w, "<html>502 Bad Gateway</html>")
		return
	}
	w.Header().Set("Date", c.svcNow().UTC().Format(http.TimeFormat))
	if r.URL.Path == "/v1/meta" {
		fmt.Fprintf(w, `{"protocol":1,"minArchiveBytes":%d,"urlExpirySeconds":60,"retryWindowSeconds":604800,"uploadHeaders":["content-length","content-md5"]}`, c.minBytes)
		return
	}
	c.calls["authenticated"]++
	if r.Header.Get("Authorization") != "Bearer "+c.cred {
		c.refuse(w, hosted.InvalidCredential, 401, 0)
		return
	}
	if c.revoked {
		c.refuse(w, hosted.CredentialRevoked, 401, 0)
		if c.onRevoke != nil {
			c.onRevoke()
		}
		return
	}
	if c.refuseAll != "" {
		c.refuse(w, c.refuseAll, map[hosted.Code]int{hosted.Internal: 500, hosted.NotEntitled: 403, hosted.Maintenance: 503}[c.refuseAll], 60)
		return
	}
	body, _ := io.ReadAll(r.Body)
	var req map[string]any
	json.Unmarshal(body, &req)
	str := func(k string) string { s, _ := req[k].(string); return s }
	switch {
	case r.Method == http.MethodPost && r.URL.Path == "/v1/archives":
		c.calls["announce"]++
		c.log = append(c.log, "announce")
		id, aid := str("archiveId"), str("announceId")
		c.announces = append(c.announces, aid)
		if c.dropBeforeSave > 0 {
			c.dropBeforeSave--
			hijackClose(w)
			return
		}
		c.announce(w, id, aid, int64(req["size"].(float64)), str("sha256"), str("contentMd5"))
	case strings.HasSuffix(r.URL.Path, "/complete"):
		c.calls["complete"]++
		c.log = append(c.log, "complete")
		id, aid, version := str("archiveId"), str("announceId"), str("versionId")
		c.completeIDs = append(c.completeIDs, version)
		if aid != "" {
			c.fences[id+"|"+aid] = true
		}
		row := c.rows[id]
		switch {
		case row == nil:
			c.refuse(w, hosted.ArchiveUnknown, 404, 0)
		case row.state == "delivered":
			c.answer(w, 200, c.facts(row, c.delivered(row)))
		case c.pendNext > 0:
			// The service's job has not looked yet.
			c.pendNext--
			c.answer(w, 202, c.facts(row, map[string]any{"status": "pending", "retryAfterSeconds": 5}))
		case version != "" && row.version == version && row.data != nil && !c.pending:
			row.state, row.deliveredAt, row.retainTo = "delivered", c.now(), c.now().Add(90*24*time.Hour)
			c.answer(w, 200, c.facts(row, c.delivered(row)))
		case version == "" && row.data == nil:
			// No upload landed: as the worker would find it.
			c.answer(w, 200, c.facts(row, map[string]any{"status": "upload-again", "reason": "no upload"}))
		case version == "" && aid == "" && row.data != nil && !c.pending:
			// An upload whose answer was lost: the service's job finds it
			// by listing the name.
			row.state, row.deliveredAt, row.retainTo = "delivered", c.now(), c.now().Add(90*24*time.Hour)
			c.answer(w, 200, c.facts(row, c.delivered(row)))
		default:
			c.answer(w, 202, c.facts(row, map[string]any{"status": "pending", "retryAfterSeconds": 5}))
		}
	case strings.HasSuffix(r.URL.Path, "/report"):
		c.calls["report"]++
		id := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/v1/archives/"), "/report")
		if c.rows[id] == nil {
			c.refuse(w, hosted.ArchiveUnknown, 404, 0)
			return
		}
		c.reports[id] = body
		w.WriteHeader(204)
	default:
		c.refuse(w, hosted.ValidationFailed, 400, 0)
	}
}

func (c *fakeCloud) announce(w http.ResponseWriter, id, aid string, size int64, sha, md string) {
	if c.fences[id+"|"+aid] {
		c.refuse(w, hosted.AnnounceFenced, 409, 0)
		return
	}
	if c.conflictNext {
		c.conflictNext = false
		other := size + 1
		if c.sameSize {
			other = size
		}
		c.rows[id] = &fakeRow{size: other, sha: strings.Repeat("e", 64), md5: md, state: "delivered", version: "other", deliveredAt: c.now(), retainTo: c.now().Add(time.Hour)}
	}
	row := c.rows[id]
	drop := func() bool {
		if c.dropAnnounce > 0 {
			c.dropAnnounce--
			hijackClose(w)
			return true
		}
		return false
	}
	if row != nil && (row.size != size || row.sha != sha) {
		if !drop() {
			c.refuse(w, hosted.ArchiveConflict, 409, 0)
		}
		return
	}
	if row != nil && row.state == "delivered" {
		if !drop() {
			c.answer(w, 200, c.delivered(row))
		}
		return
	}
	if row == nil {
		n := 0
		for _, at := range c.accepted {
			if c.svcNow().Sub(at) < 24*time.Hour {
				n++
			}
		}
		if n >= c.perDay {
			if !drop() {
				c.refuse(w, hosted.RateLimited, 429, 3600)
			}
			return
		}
		c.accepted = append(c.accepted, c.svcNow())
		row = &fakeRow{size: size, sha: sha, md5: md, announceID: aid, state: "accepted"}
		c.rows[id] = row
	}
	if drop() {
		return
	}
	c.answer(w, 200, map[string]any{"status": "upload", "url": c.st.URL + "/put/" + id + "?sig=s", "expiresAt": hosted.FormatTimestamp(c.now().Add(time.Minute)),
		"headers": map[string]string{"content-length": fmt.Sprint(size), "content-md5": md}, "retryWindowEndsAt": hosted.FormatTimestamp(c.now().Add(7 * 24 * time.Hour))})
}

// lateAnnounce is an announcement a proxy held back, arriving now.
func (c *fakeCloud) lateAnnounce(id, aid string) int {
	rec := httptest.NewRecorder()
	c.mu.Lock()
	row := c.rows[id]
	c.mu.Unlock()
	if row == nil {
		row = &fakeRow{}
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.announce(rec, id, aid, row.size, row.sha, row.md5)
	return rec.Code
}

func (c *fakeCloud) storage(w http.ResponseWriter, r *http.Request) {
	c.mu.Lock()
	gate := c.putGate
	c.mu.Unlock()
	if gate != nil {
		gate(r)
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.calls["put"]++
	c.log = append(c.log, "put")
	id := strings.TrimPrefix(r.URL.Path, "/put/")
	row := c.rows[id]
	if row == nil || r.Header.Get("Authorization") != "" || r.Header.Get("Content-MD5") != row.md5 || r.ContentLength != row.size {
		w.WriteHeader(403)
		return
	}
	data, _ := io.ReadAll(r.Body)
	sum := sha256.Sum256(data)
	if hex.EncodeToString(sum[:]) != row.sha {
		w.WriteHeader(400)
		return
	}
	if c.failPut > 0 && !c.failPutStores {
		c.failPut--
		w.WriteHeader(http.StatusBadGateway)
		return
	}
	c.versions++
	row.data, row.version = data, fmt.Sprintf("v%d", c.versions)
	if c.failPut > 0 {
		c.failPut--
		w.WriteHeader(http.StatusBadGateway)
		return
	}
	if c.dropPut > 0 {
		c.dropPut--
		hijackClose(w)
		return
	}
	w.Header().Set("x-amz-version-id", row.version)
	w.WriteHeader(200)
}

func (c *fakeCloud) forget(id string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	delete(c.rows, id)
}

func (c *fakeCloud) count(k string) int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.calls[k]
}

// hostedFixture is a fixture with a hosted destination and a fake
// monotonic clock that the engine's waits advance.
type hostedFixture struct {
	*fixture
	cloud *fakeCloud
	mono  time.Duration
	mmu   sync.Mutex
	entry backup.HostedDestination
	free  int64
}

func (h *hostedFixture) clockMono() time.Duration { h.mmu.Lock(); defer h.mmu.Unlock(); return h.mono }
func (h *hostedFixture) advance(d time.Duration) {
	h.mmu.Lock()
	h.mono += d
	h.mmu.Unlock()
	h.add(d)
}

// newHostedFixture makes the fixture: hosted-only (the entry is named),
// or beside a bucket (additional).
func newHostedFixture(t *testing.T, additional bool) *hostedFixture {
	h := &hostedFixture{fixture: newFixture(t), free: 1 << 40}
	h.cloud = newFakeCloud(t, h.clock)
	conf := filepath.Join(h.dir, "conf")
	os.Mkdir(conf, 0o700)
	h.entry = backup.HostedDestination{Name: "hosted", Additional: additional, Endpoint: h.cloud.ctl.URL, InstallationID: h.inst, InstallationRef: "hbi_slot",
		DeliveryCredentialFile: "hosted-hosted.g1.00000000.json"}
	f, _ := backup.ParseDestinations([]byte("{}"))
	if additional {
		f, _ = backup.ParseDestinations([]byte(`{"bucket1":{"endpoint":"http://127.0.0.1:1","region":"r","bucket":"b","writeCredentialsFile":"k.json"}}`))
		h.cfg.BackupDestination = "bucket1"
	} else {
		h.cfg.BackupDestination = "hosted"
	}
	f.Set(h.entry)
	os.WriteFile(filepath.Join(conf, "destinations.json"), f.Marshal(), 0o600)
	cred, _ := json.Marshal(hosted.CredentialFile{DeliveryCredential: h.cloud.cred, Endpoint: h.entry.Origin(), InstallationRef: "hbi_slot", Generation: 1, Pairing: "p"})
	os.WriteFile(filepath.Join(conf, h.entry.DeliveryCredentialFile), cred, 0o600)
	h.cfg.BackupDestinationsFile = filepath.Join(conf, "destinations.json")
	return h
}

func (h *hostedFixture) service(mod func(*Options)) *Service {
	pool := h.cloud.ctl.Client().Transport.(*http.Transport).TLSClientConfig.RootCAs
	return h.fixture.service(func(o *Options) {
		o.ConfigDir = filepath.Dir(h.cfg.BackupDestinationsFile)
		o.Hosted = HostedOptions{
			Control: hosted.Options{RootCAs: pool, Now: h.clock}, Storage: hosted.StorageOptions{RootCAs: pool},
			CheckAddress: func(string, int, netip.Addr) error { return nil },
			Monotonic:    h.clockMono,
			Sleep:        func(_ context.Context, d time.Duration) error { h.advance(d); return nil },
		}
		o.FreeSpace = func(string) (int64, error) { return h.free, nil }
		o.TotalSpace = func(string) (int64, error) { return 1 << 41, nil }
		if mod != nil {
			mod(o)
		}
	})
}

func (h *hostedFixture) record(t *testing.T, id string) *hosted.Progress {
	t.Helper()
	p, err := hosted.ReadProgress(hosted.ProgressPath(filepath.Join(h.dir, Dir), id, h.entry.IdentityKey()))
	if err != nil || p == nil {
		t.Fatalf("progress of %s: %v %v", id, p, err)
	}
	return p
}

// testLeft is how long a wait in this test may last: the time left
// before the test's deadline (go test -timeout), less a margin to fail
// with a message of its own and clean up. A loaded machine makes a test
// slower, never fail on a fixed wait; a test that truly hangs still fails.
func testLeft(t *testing.T) time.Duration {
	t.Helper()
	dl, ok := t.Deadline()
	if !ok {
		return time.Hour
	}
	left := time.Until(dl)
	return max(left-min(left/10, 30*time.Second), 0)
}

// waitUploadStarted waits for the event that a gated upload started
// (started closed by the putGate). The follow-up returning first
// (followed) fails at once: its upload never started.
func waitUploadStarted(t *testing.T, started, followed <-chan struct{}) {
	t.Helper()
	limit := time.NewTimer(testLeft(t))
	defer limit.Stop()
	select {
	case <-started:
	case <-followed:
		select {
		case <-started:
		default:
			t.Fatal("the follow-up returned without starting its upload")
		}
	case <-limit.C:
		t.Fatal("the follow-up's upload never started")
	}
}

// followUpUntil runs the follow-up, advancing the clocks, until done
// says so or n rounds passed.
func (h *hostedFixture) followUpUntil(s *Service, n int, done func() bool) {
	for i := 0; i < n && !done(); i++ {
		wait := s.followUp(context.Background())
		h.advance(max(wait, time.Second))
	}
}

func shaOf(t *testing.T, path string) string {
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

var _ = md5.New
var _ = base64.StdEncoding

func errorsAs(err error, target any) bool { return errors.As(err, target) }

func TestHostedOnlyDelivery(t *testing.T) {
	h := newHostedFixture(t, false)
	s := h.service(nil)
	res, err := s.RunWith(context.Background(), RunOptions{Operator: true})
	if err != nil {
		t.Fatalf("%+v %v", res, err)
	}
	if len(res.Hosted) != 1 || res.Hosted[0].State != hosted.StateDelivered || !res.Hosted[0].Named || res.Delivery == nil || res.Delivery.Destination != "hosted" {
		t.Fatalf("%+v", res)
	}
	p := h.record(t, res.ArchiveID)
	if !p.Reported || p.Confirmed == nil || p.Uploaded == nil || p.Confirmed.VersionID != p.Uploaded.VersionID || p.SHA256 != shaOf(t, res.Path) || p.Priority != hosted.Operator {
		t.Fatalf("record %+v", p)
	}
	var report hosted.Report
	if err := json.Unmarshal(h.cloud.reports[res.ArchiveID], &report); err != nil || report.InstallationDelivery == nil || report.InstallationDelivery.VersionID != p.Uploaded.VersionID || report.RemoteVerification != nil {
		t.Fatalf("report %s", h.cloud.reports[res.ArchiveID])
	}
	if strings.Contains(string(h.cloud.reports[res.ArchiveID]), "put/") {
		t.Fatal("a URL in the report")
	}
	raw, _ := os.ReadFile(hosted.ProgressPath(filepath.Join(h.dir, Dir), res.ArchiveID, h.entry.IdentityKey()))
	if strings.Contains(string(raw), "sig=") || strings.Contains(string(raw), h.cloud.cred) {
		t.Fatal("a URL or the credential in the progress record")
	}
	st, _ := s.Status()
	if st.Archives[0].Delivery == nil || st.Archives[0].Delivery.Destination != "hosted" {
		t.Fatalf("status %+v", st.Archives[0])
	}
}

// Beside a bucket: a failed hosted delivery never fails the run, whose
// outcome is the named bucket's.
func TestAdditionalHostedNeverFailsTheRun(t *testing.T) {
	h := newHostedFixture(t, true)
	fake := &fakeS3{objects: map[string][]byte{}}
	srv := httptest.NewServer(fake)
	defer srv.Close()
	conf := filepath.Dir(h.cfg.BackupDestinationsFile)
	f, _ := backup.ParseDestinations([]byte(`{"bucket1":{"endpoint":"` + srv.URL + `","region":"r","bucket":"b","writeCredentialsFile":"k.json"}}`))
	f.Set(h.entry)
	os.WriteFile(h.cfg.BackupDestinationsFile, f.Marshal(), 0o600)
	os.WriteFile(filepath.Join(conf, "k.json"), []byte(`{"accessKeyId":"AKIDTEST","secretAccessKey":"not-a-secret"}`), 0o600)
	h.cloud.refuseAll = hosted.Internal
	s := h.service(nil)
	res, err := s.Run(context.Background())
	if err != nil || res.Delivery == nil || res.Delivery.Destination != "bucket1" {
		t.Fatalf("%+v %v", res, err)
	}
	if len(res.Hosted) != 1 || res.Hosted[0].Named || res.Hosted[0].State != hosted.StateQueued || res.Hosted[0].Error == "" {
		t.Fatalf("hosted %+v", res.Hosted)
	}
	// The follow-up delivers it once the service answers.
	h.cloud.mu.Lock()
	h.cloud.refuseAll = ""
	h.cloud.mu.Unlock()
	h.followUpUntil(s, 100, func() bool { return h.record(t, res.ArchiveID).State == hosted.StateDelivered })
	if p := h.record(t, res.ArchiveID); p.State != hosted.StateDelivered {
		t.Fatalf("after the follow-up: %+v", p)
	}
}

// An announcement with no answer: unreconciled until 2 minutes of running
// time, then reconciled through the fence, bound to the bytes. A late
// copy of the unanswered announcement is refused (the fence holds).
func TestUnansweredAnnouncementIsReconciledAndFenced(t *testing.T) {
	h := newHostedFixture(t, false)
	h.cloud.dropAnnounce = 1
	s := h.service(nil)
	res, err := s.RunWith(context.Background(), RunOptions{Operator: true})
	if err != nil {
		t.Fatalf("%+v %v", res, err)
	}
	first := h.cloud.announces[0]
	if !h.cloud.fences[res.ArchiveID+"|"+first] {
		t.Fatalf("the unanswered attempt was not fenced: %v", h.cloud.fences)
	}
	if code := h.cloud.lateAnnounce(res.ArchiveID, first); code != 409 {
		t.Fatalf("a late copy of the fenced announcement: %d", code)
	}
	if len(h.cloud.accepted) != 1 {
		t.Fatalf("acceptances %d", len(h.cloud.accepted))
	}
	if p := h.record(t, res.ArchiveID); p.State != hosted.StateDelivered || p.RowAnnounceID != first {
		t.Fatalf("record %+v", p)
	}
}

// An announcement that never reached the service: reconciled as unknown,
// queued again, and announced with a new announceId.
func TestLostAnnouncementGetsANewAnnounceID(t *testing.T) {
	h := newHostedFixture(t, false)
	h.cloud.dropBeforeSave = 1
	s := h.service(nil)
	res, err := s.RunWith(context.Background(), RunOptions{Operator: true})
	if err != nil {
		t.Fatalf("%+v %v", res, err)
	}
	if len(h.cloud.announces) != 2 || h.cloud.announces[0] == h.cloud.announces[1] {
		t.Fatalf("announceIds %v", h.cloud.announces)
	}
	if p := h.record(t, res.ArchiveID); p.State != hosted.StateDelivered {
		t.Fatalf("%+v", p)
	}
}

// The slot holds other bytes under the archive ID and the conflict's
// answer is lost; the reconciliation answers delivered with the other
// row's facts. The record is refused, never delivered, never announced
// again.
func TestLostConflictIsRefusedNotDelivered(t *testing.T) {
	h := newHostedFixture(t, false)
	h.cloud.conflictNext, h.cloud.dropAnnounce = true, 1
	s := h.service(nil)
	res, _ := s.RunWith(context.Background(), RunOptions{Operator: true})
	p := h.record(t, res.ArchiveID)
	if p.State != hosted.StateRefused || !strings.Contains(p.Warning, "ARCHIVE_CONFLICT") || p.Confirmed != nil {
		t.Fatalf("record %+v", p)
	}
	if res.Delivery != nil || !strings.Contains(res.Hosted[0].Error, "other bytes") {
		t.Fatalf("%+v", res)
	}
	before := h.cloud.count("announce")
	h.followUpUntil(s, 20, func() bool { return false })
	if h.cloud.count("announce") != before {
		t.Fatal("a refused archive was announced again")
	}
}

// A delivered archive the service no longer knows (its records
// restored) is never kept as delivered: with the archive here it is
// delivered again with a new announceId; without, it is lost at the
// service.
func TestDeliveredArchiveTheServiceLost(t *testing.T) {
	h := newHostedFixture(t, false)
	s := h.service(nil)
	res, err := s.RunWith(context.Background(), RunOptions{Operator: true})
	if err != nil {
		t.Fatal(err)
	}
	p := h.record(t, res.ArchiveID)
	h.cloud.forget(res.ArchiveID)
	p.Reported = false
	hosted.SaveProgress(filepath.Join(h.dir, Dir), p)
	announced := h.cloud.count("announce")
	h.followUpUntil(s, 100, func() bool {
		q := h.record(t, res.ArchiveID)
		return q.State == hosted.StateDelivered && q.Reported
	})
	if q := h.record(t, res.ArchiveID); q.State != hosted.StateDelivered || h.cloud.count("announce") <= announced {
		t.Fatalf("not delivered again: %+v", q)
	}
	// Without the archive on the host.
	h.cloud.forget(res.ArchiveID)
	q := h.record(t, res.ArchiveID)
	q.Reported = false
	hosted.SaveProgress(filepath.Join(h.dir, Dir), q)
	os.Remove(res.Path)
	h.followUpUntil(s, 10, func() bool { return h.record(t, res.ArchiveID).State == hosted.StateLostAtService })
	if q := h.record(t, res.ArchiveID); q.State != hosted.StateLostAtService || q.Warning == "" {
		t.Fatalf("%+v", q)
	}
}

// The service restored its records without an
// archive already delivered and reported; a re-pair of the same slot
// rechecks the delivered archives, and the stale confirmation clears.
func TestRePairRechecksDeliveredArchives(t *testing.T) {
	h := newHostedFixture(t, false)
	s := h.service(nil)
	res, err := s.RunWith(context.Background(), RunOptions{Operator: true})
	if err != nil {
		t.Fatal(err)
	}
	h.cloud.forget(res.ArchiveID)
	// Before the re-pair, nothing asks about a reported delivery.
	h.followUpUntil(s, 5, func() bool { return false })
	if p := h.record(t, res.ArchiveID); p.State != hosted.StateDelivered {
		t.Fatalf("%+v", p)
	}
	if _, err := s.Activate(context.Background(), nil); err != nil {
		t.Fatal(err)
	}
	if !h.record(t, res.ArchiveID).Recheck {
		t.Fatal("not marked for a recheck")
	}
	h.followUpUntil(s, 100, func() bool {
		p := h.record(t, res.ArchiveID)
		return p.State == hosted.StateDelivered && !p.Recheck && p.Reported
	})
	h.cloud.mu.Lock()
	row := h.cloud.rows[res.ArchiveID]
	h.cloud.mu.Unlock()
	if p := h.record(t, res.ArchiveID); row == nil || p.Confirmed == nil || p.Confirmed.VersionID != row.version {
		t.Fatalf("the stale confirmation stayed: %+v", p)
	}
}

// The reconciliation waits 2 minutes of varlatchd's running time: a
// wall-clock jump of an hour does not shorten it, and a restart starts
// counting again without the time it was down.
func TestReconciliationWaitIsMonotonic(t *testing.T) {
	h := newHostedFixture(t, false)
	h.cloud.dropAnnounce = 1
	s := h.service(func(o *Options) { o.Hosted.Reserve = time.Second })
	res, _ := s.RunWith(context.Background(), RunOptions{Operator: true})
	if p := h.record(t, res.ArchiveID); !p.Unreconciled() {
		t.Fatalf("%+v", p)
	}
	completes := h.cloud.count("complete")
	h.add(time.Hour) // the wall clock jumps; the running clock does not
	s.followUp(context.Background())
	if h.cloud.count("complete") != completes {
		t.Fatal("reconciled after a wall-clock jump")
	}
	// A restart a minute after the send: the new process has not seen it.
	h.mmu.Lock()
	h.mono += time.Minute
	h.mmu.Unlock()
	s2 := h.service(nil)
	s2.followUp(context.Background())
	h.mmu.Lock()
	h.mono += 90 * time.Second
	h.mmu.Unlock()
	s2.followUp(context.Background())
	if h.cloud.count("complete") != completes {
		t.Fatal("reconciled before 2 minutes of running time")
	}
	h.mmu.Lock()
	h.mono += 31 * time.Second
	h.mmu.Unlock()
	s2.followUp(context.Background())
	if h.cloud.count("complete") == completes {
		t.Fatal("not reconciled after 2 minutes of running time")
	}
}

// The daily cap's reservation: a routine run does not announce while an
// acceptance of the last 24 hours shows; an operator's run does.
func TestDailyCapReservation(t *testing.T) {
	h := newHostedFixture(t, false)
	s := h.service(nil)
	if _, err := s.RunWith(context.Background(), RunOptions{Operator: true}); err != nil {
		t.Fatal(err)
	}
	h.advance(time.Hour)
	before := h.cloud.count("announce")
	res, err := s.Run(context.Background())
	if err == nil || h.cloud.count("announce") != before || h.record(t, res.ArchiveID).State != hosted.StateQueued {
		t.Fatalf("a routine run announced: %v, %d", err, h.cloud.count("announce")-before)
	}
	h.advance(time.Hour)
	res, err = s.RunWith(context.Background(), RunOptions{Operator: true})
	if err != nil || h.record(t, res.ArchiveID).State != hosted.StateDelivered {
		t.Fatalf("an operator's run: %v", err)
	}
}

// pending: the run waits once and leaves it pending; the follow-up asks
// again after the hint and delivers it.
func TestPendingFollowUp(t *testing.T) {
	h := newHostedFixture(t, false)
	h.cloud.pending = true
	s := h.service(nil)
	res, err := s.RunWith(context.Background(), RunOptions{Operator: true})
	if err == nil || !strings.Contains(err.Error(), "has not confirmed") || h.record(t, res.ArchiveID).State != hosted.StatePending {
		t.Fatalf("%+v %v", res, err)
	}
	h.cloud.mu.Lock()
	h.cloud.pending = false
	h.cloud.mu.Unlock()
	h.followUpUntil(s, 50, func() bool { return h.record(t, res.ArchiveID).State == hosted.StateDelivered })
	if p := h.record(t, res.ArchiveID); p.State != hosted.StateDelivered {
		t.Fatalf("%+v", p)
	}
	st, _ := s.Status()
	if st.Archives[0].Delivery == nil {
		t.Fatal("the named delivery is not in the status record")
	}
}

// A revoked credential stops the destination ("pair again") and the
// follow-up asks nothing more; activation clears it.
func TestRevokedCredentialStopsUntilPairedAgain(t *testing.T) {
	h := newHostedFixture(t, false)
	h.cloud.revoked = true
	s := h.service(nil)
	res, _ := s.RunWith(context.Background(), RunOptions{Operator: true})
	if pa, _, _ := s.ReadHostedState(h.entry.IdentityKey()); pa != string(hosted.CredentialRevoked) {
		t.Fatalf("pair again: %q", pa)
	}
	calls := h.cloud.count("authenticated")
	h.followUpUntil(s, 10, func() bool { return false })
	if h.cloud.count("authenticated") != calls {
		t.Fatal("a revoked credential was used again")
	}
	h.cloud.mu.Lock()
	h.cloud.revoked = false
	h.cloud.mu.Unlock()
	s.Activate(context.Background(), nil)
	h.followUpUntil(s, 100, func() bool { return h.record(t, res.ArchiveID).State == hosted.StateDelivered })
	if p := h.record(t, res.ArchiveID); p.State != hosted.StateDelivered {
		t.Fatalf("%+v", p)
	}
}

// Unpair marks the destination's records unpaired (with their prior
// state); a re-pair of the same slot restores them.
func TestDetachAndReattach(t *testing.T) {
	h := newHostedFixture(t, false)
	h.cloud.pending = true
	s := h.service(nil)
	res, _ := s.RunWith(context.Background(), RunOptions{Operator: true})
	c, err := s.Detach(context.Background(), h.entry.IdentityKey())
	if err != nil || c.Pending != 1 {
		t.Fatalf("%+v %v", c, err)
	}
	if p := h.record(t, res.ArchiveID); p.State != hosted.StateUnpaired || p.Prior != hosted.StatePending || p.Held() {
		t.Fatalf("%+v", p)
	}
	s.Activate(context.Background(), nil)
	if p := h.record(t, res.ArchiveID); p.State != hosted.StatePending {
		t.Fatalf("%+v", p)
	}
}

// A remote check is recorded against the exact version confirmed and the
// archive's bytes only; then it is in the report.
func TestRemoteCheckIsBoundToTheVersion(t *testing.T) {
	h := newHostedFixture(t, false)
	s := h.service(nil)
	res, err := s.RunWith(context.Background(), RunOptions{Operator: true})
	if err != nil {
		t.Fatal(err)
	}
	p := h.record(t, res.ArchiveID)
	check := hosted.RemoteCheck{VersionID: "another", SHA256: p.SHA256, Integrity: true, Compatibility: true, KeyMatch: true, TargetRelease: "0.54.0", CheckedAt: iso(h.clock()), Source: "credential-file"}
	if err := s.RecordHostedCheck(context.Background(), h.entry.IdentityKey(), res.ArchiveID, check); err == nil {
		t.Fatal("a check of another version was recorded")
	}
	check.VersionID, check.SHA256 = p.Confirmed.VersionID, strings.Repeat("0", 64)
	if err := s.RecordHostedCheck(context.Background(), h.entry.IdentityKey(), res.ArchiveID, check); err == nil {
		t.Fatal("a check of other bytes was recorded")
	}
	check.SHA256 = p.SHA256
	if err := s.RecordHostedCheck(context.Background(), h.entry.IdentityKey(), res.ArchiveID, check); err != nil {
		t.Fatal(err)
	}
	h.followUpUntil(s, 20, func() bool { return h.record(t, res.ArchiveID).Reported })
	var report hosted.Report
	json.Unmarshal(h.cloud.reports[res.ArchiveID], &report)
	if report.RemoteVerification == nil || !report.RemoteVerification.Integrity {
		t.Fatalf("report %s", h.cloud.reports[res.ArchiveID])
	}
}

// Disk pressure: routine queued archives are evicted oldest first, never a
// destination's newest, never one accepted or pending, nor one an operation
// depends on; when space still lacks, the refusal names what is held and why.
func TestEvictionOrder(t *testing.T) {
	h := newHostedFixture(t, false)
	h.cfg.BackupKeep = 3
	s := h.service(nil)
	run := func(o RunOptions) string {
		h.advance(time.Minute)
		res, _ := s.RunWith(context.Background(), o)
		if res.ArchiveID == "" {
			t.Fatal("no archive")
		}
		return res.ArchiveID
	}
	h.cloud.refuseAll = hosted.Internal
	owned := run(RunOptions{Operator: true, Operation: &hosted.Operation{Kind: "migrate-finish", ID: "m1"}})
	old1 := run(RunOptions{})
	old2 := run(RunOptions{})
	h.cloud.mu.Lock()
	h.cloud.refuseAll, h.cloud.pending = "", true
	h.cloud.mu.Unlock()
	pending := run(RunOptions{Operator: true})
	h.cloud.mu.Lock()
	h.cloud.refuseAll = hosted.Internal
	h.cloud.mu.Unlock()
	newest := run(RunOptions{})
	for id, want := range map[string]string{owned: hosted.StateQueued, old1: hosted.StateQueued, old2: hosted.StateQueued, pending: hosted.StatePending, newest: hosted.StateQueued} {
		if p := h.record(t, id); p.State != want {
			t.Fatalf("%s: %s, want %s", id, p.State, want)
		}
	}
	h.free = 1 << 20 // under what a run needs
	h.advance(time.Minute)
	_, err := s.RunWith(context.Background(), RunOptions{})
	var space *SpaceError
	if !errorsAs(err, &space) {
		t.Fatalf("got %v", err)
	}
	for _, id := range []string{old1, old2} {
		if p := h.record(t, id); p.State != hosted.StateEvicted || present(s.archivePath(id)) {
			t.Errorf("%s not evicted: %+v", id, p)
		}
	}
	for _, id := range []string{owned, pending, newest} {
		if !present(s.archivePath(id)) || h.record(t, id).State == hosted.StateEvicted {
			t.Errorf("%s was evicted", id)
		}
		if !strings.Contains(err.Error(), id) {
			t.Errorf("the refusal does not name %s: %v", id, err)
		}
	}
}

// The bytes decide, not the size alone.
func TestConflictOfTheSameSize(t *testing.T) {
	h := newHostedFixture(t, false)
	h.cloud.conflictNext, h.cloud.sameSize, h.cloud.dropAnnounce = true, true, 1
	s := h.service(nil)
	res, _ := s.RunWith(context.Background(), RunOptions{Operator: true})
	if p := h.record(t, res.ArchiveID); p.State != hosted.StateRefused || p.Confirmed != nil {
		t.Fatalf("record %+v", p)
	}
}

// A credential refused while the entry was paired again meanwhile is
// not "pair again": the attempt is made again at once with the new pair.
func TestRePairDuringADeliveryRetriesAtOnce(t *testing.T) {
	h := newHostedFixture(t, false)
	h.cloud.revoked = true
	conf := filepath.Dir(h.cfg.BackupDestinationsFile)
	h.cloud.onRevoke = func() {
		// The re-pair lands before the answer is read: a new credential in
		// the entry's file, the old one revoked at the service.
		h.cloud.cred, h.cloud.revoked = "vlbd_"+strings.Repeat("n", 43), false
		cred, _ := json.Marshal(hosted.CredentialFile{DeliveryCredential: h.cloud.cred, Endpoint: h.entry.Origin(), InstallationRef: "hbi_slot", Generation: 2, Pairing: "p2"})
		os.WriteFile(filepath.Join(conf, h.entry.DeliveryCredentialFile), cred, 0o600)
	}
	s := h.service(nil)
	res, err := s.RunWith(context.Background(), RunOptions{Operator: true})
	if err != nil {
		t.Fatalf("%+v %v", res, err)
	}
	if pa, _, _ := s.ReadHostedState(h.entry.IdentityKey()); pa != "" {
		t.Fatalf("pair again after a re-pair: %q", pa)
	}
}
