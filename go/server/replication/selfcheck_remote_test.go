// SPDX-License-Identifier: AGPL-3.0-or-later

package replication

import (
	"errors"
	"io"
	"math"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/varlatch/varlatch/go/lib/replica"
)

func TestVerifyRemoteReplica(t *testing.T) {
	h := newShipHarness(t, true)
	ctx := t.Context()
	if err := h.svc.Step(ctx); err != nil {
		t.Fatal(err)
	}
	h.writeRow("org_self_check")
	h.clk.Advance(time.Minute)
	if err := h.svc.Step(ctx); err != nil {
		t.Fatal(err)
	}
	tip := h.svc.st
	if tip.LastSeq == 0 || len(h.svc.spool.Pending()) != 0 {
		t.Fatal("expected a base and segment recorded in the cloud")
	}
	if err := h.shipper.VerifyRemoteReplica(ctx, tip, h.bek, t.TempDir()); err != nil {
		t.Fatalf("healthy replica: %v", err)
	}
	wrongTip := tip
	wrongTip.LastStateDigest[0] ^= 1
	if err := h.shipper.VerifyRemoteReplica(ctx, wrongTip, h.bek, t.TempDir()); !errors.Is(err, replica.ErrIntegrity) {
		t.Fatalf("local digest mismatch = %v, want integrity failure", err)
	}
	if !h.fc.CorruptObject(tip.ChainID, tip.LastSeq) {
		t.Fatal("missing recorded segment in fake cloud")
	}
	if err := h.shipper.VerifyRemoteReplica(ctx, tip, h.bek, t.TempDir()); err == nil {
		t.Fatal("corrupt segment passed the self-check")
	}
}

func TestSelfCheckSpaceScheduleAndCorruptChain(t *testing.T) {
	h := newShipHarness(t, true)
	ctx := t.Context()
	free := int64(0)
	h.svc.opts.SelfCheckFreeSpace = func(string) (int64, error) { return free, nil }
	if err := h.svc.Step(ctx); err != nil {
		t.Fatal(err)
	}
	old := h.svc.st.ChainID
	if h.svc.selfCheckDue.Before(h.clk.Now().Add(selfCheckInterval)) {
		t.Fatal("first confirmed base did not schedule the weekly check")
	}

	got, err := h.svc.SelfCheck(ctx)
	if err != nil || got.Status != "skipped_low_space" || h.svc.st.Broken {
		t.Fatalf("low-space check = %+v, %v, broken=%v", got, err, h.svc.st.Broken)
	}
	free = math.MaxInt64
	got, err = h.svc.SelfCheck(ctx)
	if err != nil || got.Status != "ok" {
		t.Fatalf("healthy check = %+v, %v", got, err)
	}
	if !h.fc.CorruptObject(old, 0) {
		t.Fatal("missing recorded base in fake cloud")
	}
	got, err = h.svc.SelfCheck(ctx)
	if err != nil || got.Status != "failed" || !h.svc.st.Broken {
		t.Fatalf("corrupt chain check = %+v, %v, broken=%v", got, err, h.svc.st.Broken)
	}
	if err := h.svc.Step(ctx); err != nil {
		t.Fatal(err)
	}
	if h.fc.Snapshot().CurrentChain == old || h.svc.Status().SelfCheck.Status != "failed" {
		t.Fatal("failed self-check did not rebase and retain the warning")
	}
	h.clk.Advance(selfCheckInterval)
	if err := h.svc.Step(ctx); err != nil {
		t.Fatal(err)
	}
	h.svc.opMu.Lock()
	done := h.svc.selfCheckDone
	h.svc.opMu.Unlock()
	if done != nil {
		select {
		case <-done:
		case <-time.After(15 * time.Second):
			t.Fatal("weekly check did not finish")
		}
	}
	if result := h.svc.Status().SelfCheck; result == nil || result.Status != "ok" || result.ChainID == old.String() {
		t.Fatalf("weekly check did not verify the healthy replacement: %+v", result)
	}
}

func TestSelfCheckDownloadDoesNotBlockShipping(t *testing.T) {
	h := newShipHarness(t, true)
	ctx := t.Context()
	h.svc.opts.SelfCheckFreeSpace = func(string) (int64, error) { return math.MaxInt64, nil }
	if err := h.svc.Step(ctx); err != nil {
		t.Fatal(err)
	}
	started, release := make(chan struct{}), make(chan struct{})
	h.mu.Lock()
	h.hook = func(w http.ResponseWriter, r *http.Request) bool {
		if r.URL.Path == "/v1/replica/objects/download" {
			close(started)
			select {
			case <-release:
			case <-ctx.Done():
			}
		}
		return false
	}
	h.mu.Unlock()
	verification := make(chan error, 1)
	go func() {
		_, err := h.svc.SelfCheck(ctx)
		verification <- err
	}()
	select {
	case <-started:
	case <-time.After(10 * time.Second):
		t.Fatal("self-check never requested the base")
	}
	h.writeRow("org_ship_while_checking")
	h.clk.Advance(time.Minute)
	shipped := make(chan error, 1)
	go func() { shipped <- h.svc.Step(ctx) }()
	select {
	case err := <-shipped:
		close(release)
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(10 * time.Second):
		close(release)
		t.Fatal("self-check download blocked shipping")
	}
	if err := <-verification; err != nil {
		t.Fatal(err)
	}
	if result := h.svc.Status().SelfCheck; result == nil || result.Status != "ok" || result.CheckedSeq != 0 {
		t.Fatalf("self-check result = %+v, want the verified base", result)
	}
	if snap := h.fc.Snapshot(); len(snap.Chains) != 1 || snap.Chains[0].HighestSeq == nil || *snap.Chains[0].HighestSeq != 1 {
		t.Fatal("segment was not recorded while the base was being checked")
	}
}

func TestSelfCheckTransientHTTPFailureLeavesChainIntact(t *testing.T) {
	for _, tc := range []struct {
		name, path, body string
		status           int
		kind             replica.WireErrorKind
		route            replica.WireRoute
	}{
		{"short_storage_body", "/storage/", "truncated", 200, replica.ErrKindMalformed, replica.RouteFetch},
		{"list_proxy_404", "/v1/replica", "<html>not found</html>", 404, replica.ErrKindTransport, replica.RouteList},
		{"list_mismatched_error", "/v1/replica", `{"error":{"code":"RATE_LIMITED","message":"try again","requestId":"r"}}`, 500, replica.ErrKindMalformed, replica.RouteList},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newShipHarness(t, true)
			ctx := t.Context()
			h.svc.opts.SelfCheckFreeSpace = func(string) (int64, error) { return math.MaxInt64, nil }
			if err := h.svc.Step(ctx); err != nil {
				t.Fatal(err)
			}
			chain := h.svc.st.ChainID
			h.mu.Lock()
			h.hook = func(w http.ResponseWriter, r *http.Request) bool {
				if r.Method != http.MethodGet || !strings.HasPrefix(r.URL.Path, tc.path) {
					return false
				}
				w.WriteHeader(tc.status)
				_, _ = io.WriteString(w, tc.body)
				return true
			}
			h.mu.Unlock()
			result, err := h.svc.SelfCheck(ctx)
			if h.svc.st.Broken || h.svc.Status().SelfCheck != nil || h.fc.Snapshot().CurrentChain != chain {
				t.Fatalf("transient response retired the verified chain: result=%+v err=%v", result, err)
			}
			var wire *replica.WireError
			if !errors.As(err, &wire) || wire.Kind != tc.kind || wire.Route != tc.route || wire.Status != tc.status {
				t.Fatalf("self-check got %v, want the injected HTTP failure", err)
			}
		})
	}
}
