// SPDX-License-Identifier: AGPL-3.0-or-later

package replication

import (
	"bytes"
	"context"
	"crypto/x509"
	"database/sql"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/varlatch/varlatch/go/lib/backup"
	"github.com/varlatch/varlatch/go/lib/envelope"
	"github.com/varlatch/varlatch/go/lib/replica"
	"github.com/varlatch/varlatch/go/lib/replica/test/fakecloud"
	"github.com/varlatch/varlatch/go/lib/storage"
	"github.com/varlatch/varlatch/go/server/db"
	"github.com/varlatch/varlatch/go/server/db/query"
	"github.com/varlatch/varlatch/go/server/outbound"
)

type shipTestClock struct {
	mu     sync.Mutex
	t      time.Time
	sleeps []time.Duration
}

func newShipTestClock() *shipTestClock {
	return &shipTestClock{t: time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC)}
}
func (c *shipTestClock) Now() time.Time { c.mu.Lock(); defer c.mu.Unlock(); return c.t }
func (c *shipTestClock) Advance(d time.Duration) {
	c.mu.Lock()
	c.t = c.t.Add(d)
	c.mu.Unlock()
}
func (c *shipTestClock) Sleep(_ context.Context, d time.Duration) error {
	c.mu.Lock()
	c.sleeps = append(c.sleeps, d)
	c.t = c.t.Add(d)
	c.mu.Unlock()
	return nil
}

type shipHarness struct {
	t       *testing.T
	clk     *shipTestClock
	fc      *fakecloud.Server
	srv     *httptest.Server
	pool    *x509.CertPool
	cfgDir  string
	dataDir string
	db      *storage.DB
	col     *PageCollector
	bek     backup.BEK
	kek     []byte
	svc     *Service
	shipper *HTTPShipper
	logBuf  bytes.Buffer
	mu      sync.Mutex
	sup409  int
	recReqs int
	issReqs int
	embReqs int
	hook    func(w http.ResponseWriter, r *http.Request) bool
}

func newShipHarness(t *testing.T, withDest bool) *shipHarness {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("unix root-owned credential checks")
	}
	withTrustedTestUID(t)
	h := &shipHarness{t: t, clk: newShipTestClock()}
	h.fc = fakecloud.New(h.clk.Now())
	h.fc.BeforeHandle = func(w http.ResponseWriter, r *http.Request) bool {
		h.mu.Lock()
		hk := h.hook
		h.mu.Unlock()
		if hk != nil && hk(w, r) {
			return true
		}
		if r.URL.Path == "/v1/replica/objects" && r.Method == http.MethodPost {
			raw, _ := io.ReadAll(r.Body)
			r.Body = io.NopCloser(bytes.NewReader(raw))
			h.mu.Lock()
			h.issReqs++
			if bytes.Contains(raw, []byte(`"embeddedRecord"`)) {
				h.embReqs++
			}
			h.mu.Unlock()
		}
		if r.URL.Path == "/v1/replica/objects/record" && r.Method == http.MethodPost {
			h.mu.Lock()
			h.recReqs++
			h.mu.Unlock()
		}
		return false
	}
	rec := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rw := &statusCaptureWriter{ResponseWriter: w, code: 200}
		h.fc.ServeHTTP(rw, r)
		if rw.code == 409 && bytes.Contains(rw.body.Bytes(), []byte("CHAIN_SUPERSEDED")) {
			h.mu.Lock()
			h.sup409++
			h.mu.Unlock()
		}
	})
	h.srv = httptest.NewTLSServer(rec)
	h.fc.SetBaseURL(h.srv.URL)
	t.Cleanup(h.srv.Close)
	h.pool = h.srv.Client().Transport.(*http.Transport).TLSClientConfig.RootCAs

	base := t.TempDir()
	h.cfgDir, h.dataDir = filepath.Join(base, "etc"), filepath.Join(base, "data")
	_ = os.MkdirAll(h.cfgDir, 0o755)
	_ = os.MkdirAll(h.dataDir, 0o700)

	var destFile string
	if withDest {
		destFile = writeHostedDestAndDelivery(t, h.cfgDir, map[string]backup.HostedDestination{
			"hosted": {Endpoint: h.srv.URL, InstallationID: h.fc.InstallationID(), InstallationRef: h.fc.InstallationRef()},
		}, map[string]int64{"hosted": 1}, map[string]string{"hosted": h.fc.DeliveryCred()})
	}
	cf := ReplicaCredentialFile{
		ReplicationCredential: h.fc.CurrentCred(),
		Endpoint:              h.srv.URL,
		InstallationRef:       h.fc.InstallationRef(),
		BackupGeneration:      1,
		EnrolledAt:            "2026-12-08T12:00:00Z",
	}
	if _, err := InstallCredentialFile(h.cfgDir, h.dataDir, cf, 0o640, -1, -1); err != nil {
		t.Fatal(err)
	}
	if err := SaveConfig(h.cfgDir, Config{Enabled: true, Capture: true, Destination: "hosted"}); err != nil {
		t.Fatal(err)
	}

	h.col = NewPageCollector(CollectorOptions{})
	h.db, h.kek = openMigratedShipDB(t, filepath.Join(h.dataDir, "varlatch.db"), h.col, h.fc.InstallationID())
	rawBEK := bytes.Repeat([]byte{0x42}, 32)
	var err error
	h.bek, err = backup.KeyBEK(rawBEK)
	if err != nil {
		t.Fatal(err)
	}
	h.buildService(destFile)
	return h
}

func (h *shipHarness) buildService(destFile string) {
	h.t.Helper()
	ctrlFn := func(string) (replica.HTTPDoer, error) {
		return outbound.ReplicaControlClient(outbound.ReplicaOptions{RootCAs: h.pool, Timeout: 5 * time.Second}), nil
	}
	storFn := func(host string) (replica.HTTPDoer, error) {
		return outbound.ReplicaStorageClient(outbound.ReplicaOptions{
			RootCAs: h.pool, AllowedHost: host, Timeout: 5 * time.Second,
			Check: func(string, int, netip.Addr) error { return nil },
		})
	}
	var svcRef *Service
	h.shipper = NewHTTPShipper(HTTPShipperOptions{
		InstallationID: h.fc.InstallationID(),
		UserAgent:      "varlatchd/test",
		CredProvider:   func() (ReplicaCredentialFile, bool) { return svcRef.ActiveCredential() },
		ControlClient:  ctrlFn,
		StorageClient:  storFn,
		Now:            h.clk.Now,
		PaceInterval:   time.Second,
	})
	logger := slog.New(slog.NewJSONHandler(&h.logBuf, &slog.HandlerOptions{Level: slog.LevelDebug}))
	svc, err := NewService(ServiceOptions{
		ConfigDir: h.cfgDir, DataDir: h.dataDir, DestinationsFile: destFile,
		InstallationID: h.fc.InstallationID(), ServiceGID: os.Getgid(),
		ControlClient: ctrlFn, Logger: logger, DB: h.db, Collector: h.col,
		BEK:        func() (backup.BEK, error) { return h.bek, nil },
		ConfigJSON: func() ([]byte, error) { return []byte(`{"v":1}`), nil },
		Release:    replica.Release{Version: "0.53.0-test", APIMajor: 1, DatabaseSchema: 1},
		Shipper:    h.shipper, Now: h.clk.Now, Sleep: h.clk.Sleep,
	})
	if err != nil {
		h.t.Fatal(err)
	}
	svcRef = svc
	h.svc = svc
	if _, err := h.svc.StartupRecover(context.Background()); err != nil {
		h.t.Fatal(err)
	}
}

func (h *shipHarness) writeRow(id string) {
	h.t.Helper()
	ctx := context.Background()
	_, wrapped, err := envelope.WrapOrgKEK(h.kek, id)
	if err != nil {
		h.t.Fatal(err)
	}
	wb, _ := json.Marshal(wrapped)
	err = h.db.Write(ctx, func(tx *storage.Tx) error {
		return query.New(tx).InsertOrganization(ctx, query.InsertOrganizationParams{
			ID: id, Slug: id, Name: id, WrappedOrgKek: sql.NullString{String: string(wb), Valid: true}, RootKekVersion: 1,
		})
	})
	if err != nil {
		h.t.Fatalf("writeRow(%s): %v", id, err)
	}
}

type statusCaptureWriter struct {
	http.ResponseWriter
	code int
	body bytes.Buffer
}

func (w *statusCaptureWriter) WriteHeader(c int) { w.code = c; w.ResponseWriter.WriteHeader(c) }
func (w *statusCaptureWriter) Write(p []byte) (int, error) {
	w.body.Write(p)
	return w.ResponseWriter.Write(p)
}

func openMigratedShipDB(t *testing.T, dbPath string, col *PageCollector, instID string) (*storage.DB, []byte) {
	t.Helper()
	ctx := context.Background()
	store, err := storage.Open(ctx, storage.Options{
		Path: dbPath, WALBound: 8 << 20, PassiveEvery: time.Hour,
		Capture: &storage.CaptureOptions{Enabled: true, Consumer: col, OnResultGen: col.HandleResult},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	if _, err := db.Init(ctx, store, "0.53.0-test"); err != nil {
		t.Fatal(err)
	}
	k1 := envelope.GenerateKey()
	c1, err := envelope.NewCanary(k1, instID)
	if err != nil {
		t.Fatal(err)
	}
	b1, _ := json.Marshal(c1)
	now := time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC).UnixMicro()
	if err := store.Write(ctx, func(tx *storage.Tx) error {
		q := query.New(tx)
		if err := q.CreateInstallation(ctx, query.CreateInstallationParams{ID: instID, KekCanary: string(b1)}); err != nil {
			return err
		}
		return q.InsertRootKEKVersion(ctx, query.InsertRootKEKVersionParams{
			Version: 1, Canary: string(b1), State: "active", CreatedAt: now,
			ActivatedAt: sql.NullInt64{Int64: now, Valid: true},
		})
	}); err != nil {
		t.Fatal(err)
	}
	return store, k1
}

func TestHTTPShipperEndToEndPiggybackAndCatchUpPacing(t *testing.T) {
	ctx := context.Background()
	h := newShipHarness(t, true)

	// Pause cloud briefly so base + 2 segments accumulate in spool for catch-up drain.
	h.fc.SetConditions(fakecloud.Conditions{Brake: true})
	if err := h.svc.Step(ctx); err != nil {
		t.Fatalf("step base under brake: %v", err)
	}
	h.writeRow("org_p1")
	h.clk.Advance(time.Minute)
	if err := h.svc.Step(ctx); err != nil {
		t.Fatalf("step seg1 under brake: %v", err)
	}
	h.writeRow("org_p2")
	h.clk.Advance(time.Minute)
	if err := h.svc.Step(ctx); err != nil {
		t.Fatalf("step seg2 under brake: %v", err)
	}
	if len(h.svc.spool.Pending()) != 3 {
		t.Fatalf("pending = %d, want 3 (base + 2 segments)", len(h.svc.spool.Pending()))
	}

	// Clear brake and set past_due warning; advance past backoff so all 3 drain in catch-up mode.
	h.fc.SetConditions(fakecloud.Conditions{WarningPastDue: true})
	h.clk.Advance(20 * time.Minute)
	h.mu.Lock()
	h.issReqs, h.recReqs, h.embReqs = 0, 0, 0
	h.mu.Unlock()
	if err := h.svc.Step(ctx); err != nil {
		t.Fatalf("catch-up drain: %v", err)
	}
	if len(h.svc.spool.Pending()) != 0 {
		t.Fatalf("pending after drain = %d, want 0", len(h.svc.spool.Pending()))
	}
	// Verify piggyback was used on same-chain segments (at least 2 embedded records) and 1s pacing slept.
	h.mu.Lock()
	emb, recs := h.embReqs, h.recReqs
	h.mu.Unlock()
	if emb < 2 {
		t.Fatalf("expected >= 2 piggybacked embeddedRecord issues, got %d (standalone records=%d)", emb, recs)
	}
	h.clk.mu.Lock()
	sleeps := slices.Clone(h.clk.sleeps)
	h.clk.mu.Unlock()
	if len(sleeps) < 2 || !slices.Contains(sleeps, time.Second) {
		t.Fatalf("expected 1s catch-up pacing sleeps, got %v", sleeps)
	}
	st := h.svc.Status()
	if st.Shipping != "active" || st.BillingWarning != "past_due" || st.LastRecordedSeq < 2 {
		t.Fatalf("status under past_due = %+v", st)
	}

	// Clear past_due on cloud; next recorded segment clears BillingWarning.
	h.fc.SetConditions(fakecloud.Conditions{})
	h.writeRow("org_p3")
	h.clk.Advance(time.Minute)
	if err := h.svc.Step(ctx); err != nil {
		t.Fatalf("step clear past_due: %v", err)
	}
	if st2 := h.svc.Status(); st2.BillingWarning != "" || st2.Shipping != "active" {
		t.Fatalf("status after clearing past_due = %+v", st2)
	}

	// A guard: HTTPShipper.Issue refuses embeddedRecord on a base (seq==0) or cross-chain.
	cidA := h.svc.st.ChainID
	cidB := replica.ChainID{0xaa, 0xbb}
	if _, err := h.shipper.Issue(ctx, IssueRequest{
		ObjectMeta:     ObjectMeta{ChainID: cidB, Seq: 0, Kind: "base", PaddedBytes: 16, SHA256: replica.Digest{1}},
		EmbeddedRecord: &EmbeddedRecordRef{ChainID: cidA, Seq: 1, SHA256: replica.Digest{2}, VersionID: "v1"},
	}); err == nil {
		t.Fatal("HTTPShipper.Issue allowed cross-chain embeddedRecord on new base")
	}
}

func TestRefusalTableAllRows(t *testing.T) {
	ctx := context.Background()

	t.Run("200_past_due", func(t *testing.T) {
		h := newShipHarness(t, true)
		h.fc.SetConditions(fakecloud.Conditions{WarningPastDue: true})
		if err := h.svc.Step(ctx); err != nil {
			t.Fatal(err)
		}
		st := h.svc.Status()
		if st.Shipping != "active" || st.BillingWarning != "past_due" {
			t.Fatalf("got %+v", st)
		}
	})

	t.Run("409_chain_superseded", func(t *testing.T) {
		h := newShipHarness(t, true)
		if err := h.svc.Step(ctx); err != nil {
			t.Fatal(err)
		}
		origPred := *h.svc.st.ConfirmedPred
		h.writeRow("org_cs1")
		h.clk.Advance(time.Minute)
		h.mu.Lock()
		h.hook = func(w http.ResponseWriter, r *http.Request) bool {
			if r.URL.Path == "/v1/replica/objects" {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(409)
				_, _ = w.Write([]byte(`{"error":{"code":"CHAIN_SUPERSEDED","message":"superseded","requestId":"r1"}}`))
				return true
			}
			return false
		}
		h.mu.Unlock()
		if err := h.svc.Step(ctx); err != nil {
			t.Fatal(err)
		}
		st := h.svc.Status()
		if !st.ForkWarning || !slices.Contains(st.Degraded, "fork") || !st.Broken || len(h.svc.spool.Pending()) != 0 {
			t.Fatalf("after CHAIN_SUPERSEDED: status=%+v pending=%d", st, len(h.svc.spool.Pending()))
		}
		if h.svc.st.ConfirmedPred == nil || *h.svc.st.ConfirmedPred != origPred {
			t.Fatalf("ConfirmedPred changed: %v != %s", h.svc.st.ConfirmedPred, origPred)
		}
	})

	t.Run("403_replica_quota_base_and_segment_and_bounds", func(t *testing.T) {
		h := newShipHarness(t, true)
		h.fc.SetConditions(fakecloud.Conditions{QuotaFull: true})
		if err := h.svc.Step(ctx); err != nil {
			t.Fatal(err)
		}
		st := h.svc.Status()
		if st.Reason != ReasonReplicaQuotaBase || !slices.Contains(st.Degraded, "quota") || len(h.svc.spool.Pending()) != 1 {
			t.Fatalf("quota base = %+v pending=%d", st, len(h.svc.spool.Pending()))
		}
		// Allow base to record, then hit quota on segment -> ReasonReplicaQuota, keeps spool until 24h age bound.
		h.fc.SetConditions(fakecloud.Conditions{})
		h.clk.Advance(time.Minute)
		if err := h.svc.Step(ctx); err != nil {
			t.Fatal(err)
		}
		h.fc.SetConditions(fakecloud.Conditions{QuotaFull: true})
		h.writeRow("org_q1")
		h.clk.Advance(time.Minute)
		if err := h.svc.Step(ctx); err != nil {
			t.Fatal(err)
		}
		st2 := h.svc.Status()
		if st2.Reason != ReasonReplicaQuota || !slices.Contains(st2.Degraded, "quota") || len(h.svc.spool.Pending()) != 1 {
			t.Fatalf("quota seg = %+v pending=%d", st2, len(h.svc.spool.Pending()))
		}
		// Exceed 24h spool bound -> drops spool and breaks chain.
		h.clk.Advance(25 * time.Hour)
		if err := h.svc.Step(ctx); err != nil {
			t.Fatal(err)
		}
		if !h.svc.st.Broken || len(h.svc.spool.Pending()) != 0 {
			t.Fatalf("expected spool drop after 24h quota pause: broken=%v pending=%d", h.svc.st.Broken, len(h.svc.spool.Pending()))
		}
	})

	t.Run("403_not_entitled_variants", func(t *testing.T) {
		for _, tc := range []struct {
			name, cloudReason, wantPause, wantNotEnt string
			retryAfter24h                            bool
		}{
			{"lapsed", "", ReasonNotEntitled, "lapsed", true},
			{"replication_disabled", replica.ReasonReplicationDisabled, ReasonReplicationDisabledCloud, "replication_disabled", true},
			{"decommissioned", replica.ReasonDecommissioned, ReasonDecommissioned, "decommissioned", false},
		} {
			t.Run(tc.name, func(t *testing.T) {
				h := newShipHarness(t, true)
				h.fc.SetConditions(fakecloud.Conditions{NotEntitled: true, NotEntitledReason: tc.cloudReason})
				if err := h.svc.Step(ctx); err != nil {
					t.Fatal(err)
				}
				st := h.svc.Status()
				if st.Reason != tc.wantPause || !slices.Contains(st.Degraded, "not_entitled") || st.CutoffAt == "" {
					t.Fatalf("status(%s) = %+v", tc.name, st)
				}
				sh, err := h.svc.store.LoadShipperState()
				if err != nil || sh.NotEntitledReason != tc.wantNotEnt || sh.NotEntitledCutoff == "" {
					t.Fatalf("persisted shipper-state(%s) = (%+v, %v)", tc.name, sh, err)
				}
				// Clear cloud condition and test 23h (no retry) vs 24h+ (daily retry for lapsed/disabled, still stopped for decommissioned).
				h.fc.SetConditions(fakecloud.Conditions{})
				h.mu.Lock()
				h.issReqs = 0
				h.mu.Unlock()
				h.clk.Advance(23 * time.Hour)
				_ = h.svc.Step(ctx)
				h.mu.Lock()
				before24 := h.issReqs
				h.mu.Unlock()
				if before24 != 0 {
					t.Fatalf("%s retried before 24h (%d calls)", tc.name, before24)
				}
				h.clk.Advance(2 * time.Hour)
				_ = h.svc.Step(ctx)
				_ = h.svc.Step(ctx) // if 24h spool age dropped stale object on first step, second step rebuilds base & probes cloud
				h.mu.Lock()
				after24 := h.issReqs
				h.mu.Unlock()
				if tc.retryAfter24h && after24 == 0 {
					t.Fatalf("%s did not retry after 24h", tc.name)
				}
				if !tc.retryAfter24h && after24 != 0 {
					t.Fatalf("%s retried despite decommissioned (%d calls)", tc.name, after24)
				}
			})
		}
	})

	t.Run("413_size_out_of_range_base_and_segment", func(t *testing.T) {
		h := newShipHarness(t, true)
		h.fc.SetConditions(fakecloud.Conditions{BaseTooLarge: true})
		if err := h.svc.Step(ctx); err != nil {
			t.Fatal(err)
		}
		st := h.svc.Status()
		if st.Reason != ReasonBaseTooLarge || !slices.Contains(st.Degraded, "base_too_large") {
			t.Fatalf("base too large status = %+v", st)
		}
		// Does not tight-loop on subsequent Step calls while DB size unchanged.
		h.mu.Lock()
		h.issReqs = 0
		h.mu.Unlock()
		h.clk.Advance(time.Hour)
		_ = h.svc.Step(ctx)
		h.mu.Lock()
		calls := h.issReqs
		h.mu.Unlock()
		if calls != 0 {
			t.Fatalf("base_too_large tight-looped (%d calls)", calls)
		}
		// A reload can try a new base, but the cloud still refuses the original object.
		rejected := h.svc.st.ChainID
		h.mu.Lock()
		h.hook = func(w http.ResponseWriter, r *http.Request) bool {
			if r.URL.Path != "/v1/replica/objects" {
				return false
			}
			raw, _ := io.ReadAll(r.Body)
			r.Body = io.NopCloser(bytes.NewReader(raw))
			var req replica.IssueObjectRequest
			if json.Unmarshal(raw, &req) != nil || req.ChainID != rejected {
				return false
			}
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusRequestEntityTooLarge)
			_, _ = io.WriteString(w, `{"error":{"code":"SIZE_OUT_OF_RANGE","message":"too big","requestId":"r"}}`)
			return true
		}
		h.mu.Unlock()
		h.fc.SetConditions(fakecloud.Conditions{})
		if err := h.svc.ReloadConfig(ctx); err != nil {
			t.Fatal(err)
		}
		if err := h.svc.Step(ctx); err != nil {
			t.Fatal(err)
		}
		snap := h.fc.Snapshot()
		if snap.CurrentChain.IsZero() || snap.CurrentChain == rejected {
			t.Fatal("reload did not record a replacement for the rejected base")
		}
		h.writeRow("org_413seg")
		h.clk.Advance(time.Minute)
		h.mu.Lock()
		h.hook = func(w http.ResponseWriter, r *http.Request) bool {
			if r.URL.Path == "/v1/replica/objects" {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(413)
				_, _ = w.Write([]byte(`{"error":{"code":"SIZE_OUT_OF_RANGE","message":"too big","requestId":"r"}}`))
				return true
			}
			return false
		}
		h.mu.Unlock()
		_ = h.svc.Step(ctx)
		if !h.svc.st.Broken || !h.svc.needBase {
			t.Fatalf("segment 413 did not break chain: broken=%v needBase=%v", h.svc.st.Broken, h.svc.needBase)
		}
	})

	t.Run("429_rate_limited_and_503_maintenance_variants", func(t *testing.T) {
		// 429 with Retry-After: 45s.
		h := newShipHarness(t, true)
		h.fc.SetConditions(fakecloud.Conditions{RateSpent: true, RetryAfterSeconds: 45})
		_ = h.svc.Step(ctx)
		if st := h.svc.Status(); st.Reason != ReasonRateLimited {
			t.Fatalf("429 status = %+v", st)
		}
		h.fc.SetConditions(fakecloud.Conditions{})
		h.mu.Lock()
		h.issReqs = 0
		h.mu.Unlock()
		h.clk.Advance(30 * time.Second)
		_ = h.svc.Step(ctx)
		if h.issReqs != 0 {
			t.Fatalf("429 retried before Retry-After (30s < 45s)")
		}
		h.clk.Advance(20 * time.Second)
		_ = h.svc.Step(ctx)
		if len(h.svc.spool.Pending()) != 0 {
			t.Fatalf("429 did not resume after Retry-After")
		}

		// 503 brake (ignores Retry-After, exponential backoff).
		h2 := newShipHarness(t, true)
		h2.fc.SetConditions(fakecloud.Conditions{Brake: true, RetryAfterSeconds: 120})
		_ = h2.svc.Step(ctx)
		if st := h2.svc.Status(); st.Reason != ReasonCloudBrake {
			t.Fatalf("503 brake status = %+v", st)
		}
		if wait := h2.svc.backoffUntil.Sub(h2.clk.Now()); wait < 4250*time.Millisecond || wait > 5750*time.Millisecond {
			t.Fatalf("503 brake waited %v, want 5s backoff with up to 15%% jitter", wait)
		}

		// 503 pressure (ignores Retry-After, exponential backoff).
		h3 := newShipHarness(t, true)
		h3.fc.SetConditions(fakecloud.Conditions{Pressure: true, RetryAfterSeconds: 120})
		_ = h3.svc.Step(ctx)
		if st := h3.svc.Status(); st.Reason != ReasonCloudPressure {
			t.Fatalf("503 pressure status = %+v", st)
		}
		if wait := h3.svc.backoffUntil.Sub(h3.clk.Now()); wait < 4250*time.Millisecond || wait > 5750*time.Millisecond {
			t.Fatalf("503 pressure waited %v, want 5s backoff with up to 15%% jitter", wait)
		}

		// 503 recovery hold (no reason): Retry-After clamped to [1s, 300s] (Decision 5).
		h4 := newShipHarness(t, true)
		h4.fc.SetConditions(fakecloud.Conditions{RecoveryHold: true, RetryAfterSeconds: 900})
		_ = h4.svc.Step(ctx)
		if st := h4.svc.Status(); st.Reason != ReasonCloudMaintenance {
			t.Fatalf("503 hold status = %+v", st)
		}
		if wait := h4.svc.backoffUntil.Sub(h4.clk.Now()); wait != 300*time.Second {
			t.Fatalf("503 hold wait = %v, want 300s clamp (Decision 5)", wait)
		}
	})

	t.Run("401_credential_revoked_invalid_and_auth_required", func(t *testing.T) {
		// Revoked with NO newer delivery gen -> latches PairOrEnrolNeeded and does not loop.
		h := newShipHarness(t, true)
		h.fc.RotateGeneration()
		_ = h.svc.Step(ctx)
		st := h.svc.Status()
		if st.Reason != ReasonCredentialRevoked || !slices.Contains(st.Degraded, "credential") {
			t.Fatalf("revoked no-newer-gen status = %+v", st)
		}
		h.mu.Lock()
		h.issReqs = 0
		h.mu.Unlock()
		h.clk.Advance(time.Hour)
		_ = h.svc.Step(ctx)
		if h.issReqs != 0 {
			t.Fatalf("revoked credential looped (%d calls)", h.issReqs)
		}

		// Revoked WITH newer delivery gen on disk -> 4.2 bounded in-memory fallback enrols once & resumes!
		h2 := newShipHarness(t, true)
		h2.fc.RotateGeneration()
		writeHostedDestAndDelivery(t, h2.cfgDir, map[string]backup.HostedDestination{
			"hosted": {Endpoint: h2.srv.URL, InstallationID: h2.fc.InstallationID(), InstallationRef: h2.fc.InstallationRef()},
		}, map[string]int64{"hosted": 2}, map[string]string{"hosted": h2.fc.DeliveryCred()})
		_ = h2.svc.Step(ctx)
		if st2 := h2.svc.Status(); st2.CredentialAdvisory == "" || !slices.Contains(st2.Degraded, "credential") {
			t.Fatalf("expected in-memory fallback advisory, got %+v", st2)
		}
		// Next Step succeeds with the in-memory gen-2 credential!
		h2.clk.Advance(time.Minute)
		if err := h2.svc.Step(ctx); err != nil {
			t.Fatal(err)
		}
		if len(h2.svc.spool.Pending()) != 0 {
			t.Fatalf("expected spool drained with fallback credential, pending=%d", len(h2.svc.spool.Pending()))
		}

		// INVALID_CREDENTIAL and AUTHENTICATION_REQUIRED latch stopped.
		for _, code := range []string{"INVALID_CREDENTIAL", "AUTHENTICATION_REQUIRED"} {
			h3 := newShipHarness(t, true)
			h3.mu.Lock()
			h3.hook = func(w http.ResponseWriter, r *http.Request) bool {
				if r.URL.Path == "/v1/replica/objects" {
					w.Header().Set("Content-Type", "application/json")
					w.WriteHeader(401)
					_, _ = fmt.Fprintf(w, `{"error":{"code":%q,"message":"bad","requestId":"r"}}`, code)
					return true
				}
				return false
			}
			h3.mu.Unlock()
			_ = h3.svc.Step(ctx)
			if st3 := h3.svc.Status(); st3.Reason != ReasonCredentialInvalid || !slices.Contains(st3.Degraded, "credential") {
				t.Fatalf("%s status = %+v", code, st3)
			}
		}
	})

	t.Run("404_archive_unknown_400_validation_and_500_internal", func(t *testing.T) {
		// 404 ARCHIVE_UNKNOWN on Record clears Uploaded/VersionID and caps at 3 attempts before rebasing.
		h := newShipHarness(t, true)
		var rec404 atomic.Int32
		h.mu.Lock()
		h.hook = func(w http.ResponseWriter, r *http.Request) bool {
			if r.URL.Path == "/v1/replica/objects/record" {
				rec404.Add(1)
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(404)
				_, _ = w.Write([]byte(`{"error":{"code":"ARCHIVE_UNKNOWN","message":"missing","requestId":"r"}}`))
				return true
			}
			return false
		}
		h.mu.Unlock()
		for attempt := 1; attempt <= 3; attempt++ {
			h.clk.Advance(time.Minute)
			_ = h.svc.Step(ctx)
			if attempt < 3 && h.svc.st.Broken {
				t.Fatalf("404 broke chain early on attempt %d", attempt)
			}
		}
		if !h.svc.st.Broken || rec404.Load() != 3 {
			t.Fatalf("after 3x 404: broken=%v attempts=%d", h.svc.st.Broken, rec404.Load())
		}

		// 400 VALIDATION_FAILED on versionId clears Uploaded/VersionID and recovers on retry.
		h2 := newShipHarness(t, true)
		var once atomic.Bool
		h2.mu.Lock()
		h2.hook = func(w http.ResponseWriter, r *http.Request) bool {
			if r.URL.Path == "/v1/replica/objects/record" && once.CompareAndSwap(false, true) {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(400)
				_, _ = w.Write([]byte(`{"error":{"code":"VALIDATION_FAILED","message":"size","details":{"field":"versionId"},"requestId":"r"}}`))
				return true
			}
			return false
		}
		h2.mu.Unlock()
		_ = h2.svc.Step(ctx)
		if pend := h2.svc.spool.Pending(); len(pend) != 1 || pend[0].Uploaded || pend[0].VersionID != "" {
			t.Fatalf("400 versionId did not clear Uploaded/VersionID: %+v", pend)
		}
		h2.clk.Advance(time.Minute)
		if err := h2.svc.Step(ctx); err != nil || len(h2.svc.spool.Pending()) != 0 {
			t.Fatalf("400 versionId retry did not succeed: err=%v pending=%d", err, len(h2.svc.spool.Pending()))
		}

		// 400 VALIDATION_FAILED on other field -> ReasonValidationFailed + backoff.
		h3 := newShipHarness(t, true)
		h3.mu.Lock()
		h3.hook = func(w http.ResponseWriter, r *http.Request) bool {
			if r.URL.Path == "/v1/replica/objects" {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(400)
				_, _ = w.Write([]byte(`{"error":{"code":"VALIDATION_FAILED","message":"bad","details":{"field":"installationId"},"requestId":"r"}}`))
				return true
			}
			return false
		}
		h3.mu.Unlock()
		_ = h3.svc.Step(ctx)
		if st := h3.svc.Status(); st.Reason != ReasonValidationFailed {
			t.Fatalf("400 other field status = %+v", st)
		}

		// 500 INTERNAL on Record preserves Uploaded/VersionID and retries with backoff.
		h4 := newShipHarness(t, true)
		var fail500 atomic.Bool
		fail500.Store(true)
		h4.mu.Lock()
		h4.hook = func(w http.ResponseWriter, r *http.Request) bool {
			if r.URL.Path == "/v1/replica/objects/record" && fail500.Load() {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(500)
				_, _ = w.Write([]byte(`{"error":{"code":"INTERNAL","message":"boom","requestId":"r"}}`))
				return true
			}
			return false
		}
		h4.mu.Unlock()
		_ = h4.svc.Step(ctx)
		pend := h4.svc.spool.Pending()
		if len(pend) != 1 || !pend[0].Uploaded || pend[0].VersionID == "" {
			t.Fatalf("500 INTERNAL lost Uploaded/VersionID: %+v", pend)
		}
		if st := h4.svc.Status(); st.Reason != ReasonCloudTransient {
			t.Fatalf("500 status = %+v", st)
		}
		fail500.Store(false)
		h4.clk.Advance(time.Minute)
		_ = h4.svc.Step(ctx)
		if len(h4.svc.spool.Pending()) != 0 {
			t.Fatalf("500 retry did not record cleanly")
		}
		// Advance > 10m with no new record -> Status.LagSec > 600 adds "lag" to Degraded.
		h4.clk.Advance(11 * time.Minute)
		if st := h4.svc.Status(); st.LagSec <= 600 || !slices.Contains(st.Degraded, "lag") {
			t.Fatalf("expected lag degraded after 11m: %+v", st)
		} else if st.ChainAgeSec < st.LagSec {
			t.Fatalf("active chain is younger than the last upload: %+v", st)
		}
		if err := h4.svc.SetCapture(ctx, false); err != nil {
			t.Fatal(err)
		}
		st := h4.svc.Status()
		if !slices.Contains(st.Degraded, "lag") || !slices.Contains(st.Degraded, "capture_off") {
			t.Fatalf("capture off hid replica health warnings: %+v", st)
		}
	})
}

func TestOversizedBaseRetriesAfterDatabaseShrinks(t *testing.T) {
	h := newShipHarness(t, true)
	ctx := t.Context()
	if err := h.db.Write(ctx, func(tx *storage.Tx) error {
		if _, err := tx.ExecContext(ctx, "CREATE TABLE grow_base (value BLOB)"); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx, "INSERT INTO grow_base VALUES (randomblob(3145728))")
		return err
	}); err != nil {
		t.Fatal(err)
	}
	h.fc.SetConditions(fakecloud.Conditions{BaseTooLarge: true})
	if err := h.svc.Step(ctx); err != nil {
		t.Fatal(err)
	}
	rejected, threshold := h.svc.st.ChainID, h.svc.shipState.BaseTooLargePadded
	if threshold == 0 || !h.svc.st.Broken || len(h.svc.spool.Pending()) != 0 {
		t.Fatal("refused base was not retired")
	}
	h.buildService(filepath.Join(h.cfgDir, "backup-destinations.json"))
	if err := h.svc.Step(ctx); err != nil {
		t.Fatal(err)
	}
	if h.svc.st.ChainID != rejected || h.svc.shipState.BaseTooLargePadded != threshold {
		t.Fatal("restart retried replication without a database shrink")
	}

	if err := h.db.OnWriterRead(func(conn *sql.Conn) error {
		if _, err := conn.ExecContext(ctx, "DROP TABLE grow_base"); err != nil {
			return err
		}
		_, err := conn.ExecContext(ctx, "VACUUM")
		return err
	}); err != nil {
		t.Fatal(err)
	}
	h.fc.SetConditions(fakecloud.Conditions{})
	if err := h.svc.Step(ctx); err != nil {
		t.Fatal(err)
	}
	snap := h.fc.Snapshot()
	if snap.CurrentChain.IsZero() || snap.CurrentChain == rejected || snap.ForkState || h.svc.st.BasePaddedBytes >= threshold {
		t.Fatal("database shrink did not ship a smaller replacement base")
	}
}

func TestRule6SettlementAndOldChainFlush(t *testing.T) {
	ctx := context.Background()
	assertCleanCloud := func(t *testing.T, h *shipHarness) {
		t.Helper()
		h.mu.Lock()
		sup := h.sup409
		h.mu.Unlock()
		if sup != 0 {
			t.Fatalf("drew %d CHAIN_SUPERSEDED responses, want 0", sup)
		}
		if snap := h.fc.Snapshot(); snap.ForkState {
			t.Fatalf("cloud entered forkState=true: %+v", snap)
		}
	}

	// (a) Old-chain uploaded segment A:1 with lost record answer flushed before new base B record.
	t.Run("a_old_chain_uploaded_flushed_before_new_base", func(t *testing.T) {
		h := newShipHarness(t, true)
		if err := h.svc.Step(ctx); err != nil {
			t.Fatal(err)
		}
		cidA := h.svc.st.ChainID

		// Drop Record(A:1) once after upload lands.
		h.writeRow("org_r6a")
		h.clk.Advance(time.Minute)
		var dropRec atomic.Bool
		dropRec.Store(true)
		h.mu.Lock()
		h.hook = func(w http.ResponseWriter, r *http.Request) bool {
			if r.URL.Path == "/v1/replica/objects/record" && dropRec.Load() {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(500)
				_, _ = w.Write([]byte(`{"error":{"code":"INTERNAL","message":"lost","requestId":"r"}}`))
				return true
			}
			return false
		}
		h.mu.Unlock()
		_ = h.svc.Step(ctx)
		pend := h.svc.spool.Pending()
		if len(pend) != 1 || pend[0].ChainID != cidA || pend[0].Seq != 1 || !pend[0].Uploaded {
			t.Fatalf("expected uploaded A:1 pending, got %+v", pend)
		}

		// Force a scheduled daily base B while A:1 is still uploaded-unrecorded.
		// Track the exact order of Record/Issue calls and confirm A:1 records before B:0, with no cross-chain piggyback.
		var order []string
		dropRec.Store(false)
		h.mu.Lock()
		h.hook = func(w http.ResponseWriter, r *http.Request) bool {
			if r.URL.Path == "/v1/replica/objects" || r.URL.Path == "/v1/replica/objects/record" {
				raw, _ := io.ReadAll(r.Body)
				r.Body = io.NopCloser(bytes.NewReader(raw))
				var hdr struct {
					ChainID        string          `json:"chainId"`
					Seq            uint64          `json:"seq"`
					EmbeddedRecord json.RawMessage `json:"embeddedRecord"`
				}
				_ = json.Unmarshal(raw, &hdr)
				if r.URL.Path == "/v1/replica/objects" && hdr.Seq == 0 && len(hdr.EmbeddedRecord) > 0 {
					t.Errorf("new base Issue carried forbidden embeddedRecord: %s", string(raw))
				}
				if r.URL.Path == "/v1/replica/objects/record" {
					order = append(order, fmt.Sprintf("%s:%d", hdr.ChainID, hdr.Seq))
				}
			}
			return false
		}
		h.mu.Unlock()
		h.clk.Advance(25 * time.Hour)
		h.svc.schedule.NextDailyAt = h.clk.Now().Add(-time.Second)
		// Clear 24h spool age by using a fresh base trigger at +2m instead of +25h.
		h.clk.Advance(-25*time.Hour + 2*time.Minute)
		h.svc.schedule.NextDailyAt = h.clk.Now().Add(-time.Second)
		if err := h.svc.Step(ctx); err != nil {
			t.Fatal(err)
		}
		cidB := h.svc.st.ChainID
		if cidB == cidA || len(h.svc.spool.Pending()) != 0 {
			t.Fatalf("expected new base B drained: cidA=%s cidB=%s pending=%d", cidA, cidB, len(h.svc.spool.Pending()))
		}
		wantOrder := []string{fmt.Sprintf("%s:1", cidA), fmt.Sprintf("%s:0", cidB)}
		if !slices.Equal(order, wantOrder) {
			t.Fatalf("record order = %v, want %v", order, wantOrder)
		}
		assertCleanCloud(t, h)
	})

	// (b) Base record answer dropped AFTER cloud commits B -> retry settles via already_recorded.
	t.Run("b_base_record_dropped_after_commit", func(t *testing.T) {
		h := newShipHarness(t, true)
		if err := h.svc.Step(ctx); err != nil {
			t.Fatal(err)
		}
		cidA := h.svc.st.ChainID

		// Force base B and drop response AFTER fakecloud commits B:0.
		var dropOnce atomic.Bool
		dropOnce.Store(true)
		h.mu.Lock()
		h.hook = func(w http.ResponseWriter, r *http.Request) bool {
			if r.URL.Path == "/v1/replica/objects/record" && dropOnce.CompareAndSwap(true, false) {
				// Let fakecloud commit into a discard writer, then return 500 to the client!
				discard := httptest.NewRecorder()
				h.fc.ServeHTTP(discard, r)
				if discard.Code != 200 {
					t.Errorf("underlying cloud commit = %d (%s)", discard.Code, discard.Body.String())
				}
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(500)
				_, _ = w.Write([]byte(`{"error":{"code":"INTERNAL","message":"dropped after commit","requestId":"r"}}`))
				return true
			}
			return false
		}
		h.mu.Unlock()
		h.clk.Advance(2 * time.Minute)
		h.svc.schedule.NextDailyAt = h.clk.Now().Add(-time.Second)
		_ = h.svc.Step(ctx)
		cidB := h.svc.st.ChainID
		if h.svc.st.ConfirmedPred == nil || *h.svc.st.ConfirmedPred != cidA {
			t.Fatalf("ConfirmedPred advanced before answer: %v, want %s", h.svc.st.ConfirmedPred, cidA)
		}
		sh, err := h.svc.store.LoadShipperState()
		if err != nil || sh.AmbiguousBase == nil || sh.AmbiguousBase.ChainID != cidB {
			t.Fatalf("AmbiguousBase not persisted: %+v (err=%v)", sh, err)
		}

		// Retry settles B via already_recorded and advances ConfirmedPred to B.
		h.clk.Advance(time.Minute)
		if err := h.svc.Step(ctx); err != nil {
			t.Fatal(err)
		}
		if h.svc.st.ConfirmedPred == nil || *h.svc.st.ConfirmedPred != cidB || h.svc.shipState.AmbiguousBase != nil {
			t.Fatalf("after settle: pred=%v amb=%+v", h.svc.st.ConfirmedPred, h.svc.shipState.AmbiguousBase)
		}
		// Next base C names B as predecessor -> zero fork.
		h.clk.Advance(2 * time.Minute)
		h.svc.schedule.NextDailyAt = h.clk.Now().Add(-time.Second)
		if err := h.svc.Step(ctx); err != nil {
			t.Fatal(err)
		}
		assertCleanCloud(t, h)
	})

	// (c) Base record answer dropped BEFORE cloud commits B -> retry commits cleanly.
	t.Run("c_base_record_dropped_before_commit", func(t *testing.T) {
		h := newShipHarness(t, true)
		var dropOnce atomic.Bool
		dropOnce.Store(true)
		h.mu.Lock()
		h.hook = func(w http.ResponseWriter, r *http.Request) bool {
			if r.URL.Path == "/v1/replica/objects/record" && dropOnce.CompareAndSwap(true, false) {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(500)
				_, _ = w.Write([]byte(`{"error":{"code":"INTERNAL","message":"dropped before commit","requestId":"r"}}`))
				return true
			}
			return false
		}
		h.mu.Unlock()
		_ = h.svc.Step(ctx)
		if h.svc.st.ConfirmedPred != nil || h.svc.shipState.AmbiguousBase == nil {
			t.Fatalf("expected unsettled base: pred=%v amb=%+v", h.svc.st.ConfirmedPred, h.svc.shipState.AmbiguousBase)
		}
		h.clk.Advance(time.Minute)
		if err := h.svc.Step(ctx); err != nil {
			t.Fatal(err)
		}
		if h.svc.st.ConfirmedPred == nil || *h.svc.st.ConfirmedPred != h.svc.st.ChainID || h.svc.shipState.AmbiguousBase != nil {
			t.Fatalf("retry did not settle: pred=%v amb=%+v", h.svc.st.ConfirmedPred, h.svc.shipState.AmbiguousBase)
		}
		assertCleanCloud(t, h)
	})

	// (d) Delayed duplicate response for old base A never rolls back ConfirmedPred from B.
	t.Run("d_delayed_duplicate_old_base_never_rolls_back", func(t *testing.T) {
		h := newShipHarness(t, true)
		if err := h.svc.Step(ctx); err != nil {
			t.Fatal(err)
		}
		cidA := h.svc.st.ChainID
		h.clk.Advance(2 * time.Minute)
		h.svc.schedule.NextDailyAt = h.clk.Now().Add(-time.Second)
		if err := h.svc.Step(ctx); err != nil {
			t.Fatal(err)
		}
		cidB := h.svc.st.ChainID
		if *h.svc.st.ConfirmedPred != cidB || h.svc.st.ConfirmedPredGen != 2 {
			t.Fatalf("want ConfirmedPred=%s gen=2, got %v gen=%d", cidB, h.svc.st.ConfirmedPred, h.svc.st.ConfirmedPredGen)
		}
		advanceConfirmedPred(&h.svc.st, SpoolEntry{ObjectMeta: ObjectMeta{ChainID: cidA, Seq: 0, BaseGeneration: 1}})
		if *h.svc.st.ConfirmedPred != cidB || h.svc.st.ConfirmedPredGen != 2 {
			t.Fatalf("ConfirmedPred regressed to %v gen=%d", h.svc.st.ConfirmedPred, h.svc.st.ConfirmedPredGen)
		}
		assertCleanCloud(t, h)
	})

	// (e) EvictSpool + restart while base B record is ambiguous -> probe settles before building C.
	t.Run("e_evict_spool_and_restart_during_ambiguous_base", func(t *testing.T) {
		for _, committedOnCloud := range []bool{true, false} {
			name := "committed"
			if !committedOnCloud {
				name = "uncommitted_version_missing"
			}
			t.Run(name, func(t *testing.T) {
				h := newShipHarness(t, true)
				if err := h.svc.Step(ctx); err != nil {
					t.Fatal(err)
				}
				cidA := h.svc.st.ChainID
				var dropOnce atomic.Bool
				dropOnce.Store(true)
				h.mu.Lock()
				h.hook = func(w http.ResponseWriter, r *http.Request) bool {
					if r.URL.Path == "/v1/replica/objects/record" && dropOnce.CompareAndSwap(true, false) {
						if committedOnCloud {
							discard := httptest.NewRecorder()
							h.fc.ServeHTTP(discard, r)
						}
						w.Header().Set("Content-Type", "application/json")
						w.WriteHeader(500)
						_, _ = w.Write([]byte(`{"error":{"code":"INTERNAL","message":"lost","requestId":"r"}}`))
						return true
					}
					return false
				}
				h.mu.Unlock()
				h.clk.Advance(2 * time.Minute)
				h.svc.schedule.NextDailyAt = h.clk.Now().Add(-time.Second)
				_ = h.svc.Step(ctx)
				cidB := h.svc.st.ChainID

				// Evict spool while B is ambiguous, then simulate full daemon restart!
				if _, err := h.svc.EvictSpool(); err != nil {
					t.Fatal(err)
				}
				if err := h.svc.Step(ctx); err != nil {
					t.Fatal(err)
				}
				if pending := h.svc.shipState.AmbiguousBase; pending == nil || pending.ChainID != cidB || h.svc.st.ChainID != cidB {
					t.Fatal("eviction retried the ambiguous record before cloud backoff expired")
				}
				h.buildService(filepath.Join(h.cfgDir, "backup-destinations.json"))
				if h.svc.shipState.AmbiguousBase == nil || h.svc.shipState.AmbiguousBase.ChainID != cidB {
					t.Fatalf("AmbiguousBase lost across EvictSpool+restart: %+v", h.svc.shipState.AmbiguousBase)
				}
				if !committedOnCloud {
					// The first record never committed, and the unreferenced upload was
					// removed before the probe. An upload that still exists can commit on retry.
					var missing atomic.Bool
					missing.Store(true)
					h.mu.Lock()
					h.hook = func(w http.ResponseWriter, r *http.Request) bool {
						if r.URL.Path != "/v1/replica/objects/record" || !missing.CompareAndSwap(true, false) {
							return false
						}
						w.Header().Set("Content-Type", "application/json")
						w.WriteHeader(http.StatusNotFound)
						_, _ = io.WriteString(w, `{"error":{"code":"ARCHIVE_UNKNOWN","message":"Version not found","requestId":"r"}}`)
						return true
					}
					h.mu.Unlock()
				}
				h.clk.Advance(time.Minute)
				if err := h.svc.Step(ctx); err != nil {
					t.Fatal(err)
				}
				cidC := h.svc.st.ChainID
				wantPred := cidA
				if committedOnCloud {
					wantPred = cidB
				}
				if cidC == cidB || h.svc.st.ReplacesChainID == nil || *h.svc.st.ReplacesChainID != wantPred {
					t.Fatalf("after probe (%s): cidC=%s replaces=%v want=%s", name, cidC, h.svc.st.ReplacesChainID, wantPred)
				}
				if h.svc.shipState.AmbiguousBase != nil {
					t.Fatalf("AmbiguousBase not cleared after settlement: %+v", h.svc.shipState.AmbiguousBase)
				}
				assertCleanCloud(t, h)
			})
		}
	})

	t.Run("unreadable_settlement_state_blocks_restart", func(t *testing.T) {
		h := newShipHarness(t, true)
		path := filepath.Join(h.dataDir, "replica", shipperStateName)
		if err := os.WriteFile(path, []byte(`{"formatVersion":1,"ambiguousBase":`), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := NewService(h.svc.opts); err == nil || !strings.Contains(err.Error(), "corrupt "+shipperStateName) {
			t.Fatalf("restart with unreadable settlement state = %v, want an explicit error", err)
		}
	})
}

func TestSequenceConflictImmediateRebaseNoStall(t *testing.T) {
	ctx := context.Background()
	h := newShipHarness(t, true)
	if err := h.svc.Step(ctx); err != nil {
		t.Fatal(err)
	}
	cidA := h.svc.st.ChainID
	h.writeRow("org_sc1")
	h.clk.Advance(time.Minute)

	var conflictOnce atomic.Bool
	conflictOnce.Store(true)
	h.mu.Lock()
	h.hook = func(w http.ResponseWriter, r *http.Request) bool {
		if r.URL.Path == "/v1/replica/objects" && conflictOnce.CompareAndSwap(true, false) {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(409)
			_, _ = w.Write([]byte(`{"error":{"code":"SEQUENCE_CONFLICT","message":"second writer","requestId":"r"}}`))
			return true
		}
		return false
	}
	h.mu.Unlock()

	if err := h.svc.Step(ctx); err != nil {
		t.Fatal(err)
	}
	st1 := h.svc.Status()
	if !st1.ForkWarning || !slices.Contains(st1.Degraded, "fork") || !st1.Broken || len(h.svc.spool.Pending()) != 0 {
		t.Fatalf("after SEQUENCE_CONFLICT: status=%+v pending=%d", st1, len(h.svc.spool.Pending()))
	}
	if h.svc.st.ConfirmedPred == nil || *h.svc.st.ConfirmedPred != cidA {
		t.Fatalf("ConfirmedPred lost: %v", h.svc.st.ConfirmedPred)
	}
	// Immediate next Step with ZERO clock advance builds and ships fresh base B (no stall!).
	if err := h.svc.Step(ctx); err != nil {
		t.Fatal(err)
	}
	cidB := h.svc.st.ChainID
	if cidB == cidA || h.svc.st.Broken || len(h.svc.spool.Pending()) != 0 {
		t.Fatalf("did not immediately rebase: cidA=%s cidB=%s broken=%v pending=%d", cidA, cidB, h.svc.st.Broken, len(h.svc.spool.Pending()))
	}
	if st2 := h.svc.Status(); st2.Shipping != "active" || !st2.ForkWarning {
		t.Fatalf("after immediate rebase status = %+v", st2)
	}
}

func TestRePairAfterAmbiguousBaseStartsNewChain(t *testing.T) {
	h := newShipHarness(t, true)
	ctx := t.Context()
	if err := h.svc.Step(ctx); err != nil {
		t.Fatal(err)
	}
	var refuse atomic.Bool
	refuse.Store(true)
	h.mu.Lock()
	h.hook = func(w http.ResponseWriter, r *http.Request) bool {
		if r.URL.Path != "/v1/replica/objects/record" || !refuse.Swap(false) {
			return false
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = io.WriteString(w, `{"error":{"code":"INTERNAL","message":"lost","requestId":"r"}}`)
		return true
	}
	h.mu.Unlock()
	h.clk.Advance(2 * time.Minute)
	h.svc.schedule.NextDailyAt = h.clk.Now()
	if err := h.svc.Step(ctx); err != nil {
		t.Fatal(err)
	}
	amb := h.svc.shipState.AmbiguousBase
	if amb == nil {
		t.Fatal("first generation has no ambiguous record")
	}

	h.fc.RotateGeneration()
	destFile := writeHostedDestAndDelivery(t, h.cfgDir, map[string]backup.HostedDestination{
		"hosted": {Endpoint: h.srv.URL, InstallationID: h.fc.InstallationID(), InstallationRef: h.fc.InstallationRef()},
	}, map[string]int64{"hosted": 2}, map[string]string{"hosted": h.fc.DeliveryCred()})
	control, err := h.svc.opts.ControlClient(h.srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Enrol(ctx, EnrolOptions{
		ConfigDir: h.cfgDir, DataDir: h.dataDir, DestinationsFile: destFile,
		Control: control, Persist: true, Mode: 0o640, UID: -1, GID: -1,
	}); err != nil {
		t.Fatal(err)
	}
	h.buildService(destFile)
	if err := h.svc.Step(ctx); err != nil {
		t.Fatal(err)
	}
	snap := h.fc.Snapshot()
	if !snap.GenHasBaseline || snap.CurrentChain == amb.ChainID || snap.ForkState || h.svc.shipState.AmbiguousBase != nil {
		t.Fatalf("re-pair did not record a fresh baseline: generation=%d baseline=%v fork=%v status=%+v", snap.Generation, snap.GenHasBaseline, snap.ForkState, h.svc.Status())
	}
}

func TestHTTPShipperSecretNonLeakageAllStages(t *testing.T) {
	ctx := context.Background()
	const presignedSecret = "PRESIGNED_SECRET_SENTINEL_9999"
	h := newShipHarness(t, true)
	vlrc := h.fc.CurrentCred()
	vlbd := h.fc.DeliveryCred()

	var allErrs []string
	recordErr := func(stage string, err error) {
		if err != nil {
			allErrs = append(allErrs, stage+": "+err.Error())
		}
	}

	// 1-3: HTTP 401, 403, 500 echoing secrets in server message.
	for _, tc := range []struct {
		name   string
		status int
		code   string
	}{
		{"401", 401, "CREDENTIAL_REVOKED"},
		{"403", 403, "NOT_ENTITLED"},
		{"500", 500, "INTERNAL"},
	} {
		h.mu.Lock()
		h.hook = func(w http.ResponseWriter, r *http.Request) bool {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(tc.status)
			_, _ = fmt.Fprintf(w, `{"error":{"code":%q,"message":"echo %s %s %s","requestId":"r"}}`, tc.code, vlrc, vlbd, presignedSecret)
			return true
		}
		h.mu.Unlock()
		h.clk.Advance(time.Minute)
		recordErr(tc.name, h.svc.Step(ctx))
		_ = h.svc.ReloadConfig(ctx)
	}

	// 4: Presigned URL upload failure (storage rejects PUT with 403 echoing presignedSecret).
	h.mu.Lock()
	h.hook = func(w http.ResponseWriter, r *http.Request) bool {
		if r.URL.Path == "/v1/replica/objects" {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(200)
			_, _ = fmt.Fprintf(w, `{"outcome":"put","uploadUrl":"%s/storage/x?sig=%s","uploadHeaders":{"content-type":"application/octet-stream","content-length":"%d","content-md5":"AAAAAAAAAAAAAAAAAAAAAA=="},"expiresAt":"2026-12-09T12:00:00.000Z"}`,
				h.srv.URL, presignedSecret, h.svc.st.BasePaddedBytes)
			return true
		}
		if strings.HasPrefix(r.URL.Path, "/storage/") {
			w.WriteHeader(403)
			_, _ = io.WriteString(w, "denied "+presignedSecret+" "+vlrc)
			return true
		}
		return false
	}
	h.mu.Unlock()
	h.clk.Advance(time.Minute)
	recordErr("presigned_put", h.svc.Step(ctx))

	// 5: TLS error (untrusted CA) and 6: timeout (expired context).
	untrusted := NewHTTPShipper(HTTPShipperOptions{
		InstallationID: h.fc.InstallationID(),
		CredProvider:   func() (ReplicaCredentialFile, bool) { return h.svc.ActiveCredential() },
		ControlClient: func(string) (replica.HTTPDoer, error) {
			return outbound.ReplicaControlClient(outbound.ReplicaOptions{Timeout: 5 * time.Second}), nil
		},
		Now: h.clk.Now,
	})
	_, err := untrusted.Issue(ctx, IssueRequest{ObjectMeta: ObjectMeta{ChainID: replica.ChainID{1}, Seq: 0, Kind: "base", PaddedBytes: 16, SHA256: replica.Digest{1}}})
	recordErr("tls", err)

	tctx, cancel := context.WithDeadline(ctx, time.Now().Add(-time.Second))
	defer cancel()
	_, err = h.shipper.Issue(tctx, IssueRequest{ObjectMeta: ObjectMeta{ChainID: replica.ChainID{1}, Seq: 0, Kind: "base", PaddedBytes: 16, SHA256: replica.Digest{1}}})
	recordErr("timeout", err)

	stJSON, _ := json.Marshal(h.svc.Status())
	combined := strings.Join(allErrs, "\n") + "\n" + h.logBuf.String() + "\n" + string(stJSON)
	for _, secret := range []string{vlrc, vlbd, presignedSecret} {
		if strings.Contains(combined, secret) {
			t.Fatalf("secret %q leaked into error/log/status:\n%s", secret[:10], combined)
		}
	}
	assertNoSecretsUnderDir(t, h.dataDir, vlrc, vlbd, presignedSecret)
}
