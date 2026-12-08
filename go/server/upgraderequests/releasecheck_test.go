// SPDX-License-Identifier: AGPL-3.0-or-later

package upgraderequests

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/varlatch/varlatch/go/lib/release"
	"github.com/varlatch/varlatch/go/server/outbound"
)

func TestReleaseCheckerManagedPinnedAndOutboundRefusal(t *testing.T) {
	now := time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC)

	listSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode([]map[string]any{
			{
				"tag_name":     "v0.60.0",
				"draft":        false,
				"prerelease":   false,
				"published_at": "2026-12-07T12:00:00Z",
				"assets": []map[string]any{
					{"name": release.ManifestAsset},
				},
			},
		})
	}))
	defer listSrv.Close()

	t.Run("managed mode writes release-check.json and release-target.json", func(t *testing.T) {
		dataDir := t.TempDir()
		files := makeFakeReleaseFiles(t, "0.60.0", "0.59.0", 10, 10, 10, true, "amd64", true)
		checker := &ReleaseChecker{
			DataDir:       dataDir,
			Running:       "0.59.0",
			Source:        mapReleaseSource{files: files},
			ListClient:    listSrv.Client(),
			ListURL:       listSrv.URL,
			AllowUnsigned: func() bool { return true },
			Enabled:       func() bool { return true },
			Now:           func() time.Time { return now },
		}
		if err := checker.CheckOnce(context.Background()); err != nil {
			t.Fatalf("CheckOnce: %v", err)
		}
		rc, err := release.ReadReleaseCheck(dataDir)
		if err != nil || rc == nil || rc.LastSuccess == nil || rc.LastSuccess.Latest.Version != "0.60.0" {
			t.Fatalf("release-check.json = %+v, err=%v", rc, err)
		}
		rt, err := release.ReadReleaseTarget(dataDir)
		if err != nil || rt == nil || rt.Version != "0.60.0" || rt.Verified == nil || !rt.Verified.RollbackSafe {
			t.Fatalf("release-target.json = %+v, err=%v", rt, err)
		}
	})

	t.Run("pinned mode (Enabled=false) does nothing", func(t *testing.T) {
		dataDir := t.TempDir()
		files := makeFakeReleaseFiles(t, "0.60.0", "0.59.0", 10, 10, 10, true, "amd64", true)
		checker := &ReleaseChecker{
			DataDir:       dataDir,
			Running:       "0.59.0",
			Source:        mapReleaseSource{files: files},
			ListClient:    listSrv.Client(),
			ListURL:       listSrv.URL,
			AllowUnsigned: func() bool { return true },
			Enabled:       func() bool { return false },
			Now:           func() time.Time { return now },
		}
		if err := checker.CheckOnce(context.Background()); err != nil {
			t.Fatalf("CheckOnce in pinned mode: %v", err)
		}
		if rc, err := release.ReadReleaseCheck(dataDir); err != nil || rc != nil {
			t.Fatalf("pinned mode wrote release-check.json: %+v %v", rc, err)
		}
	})

	t.Run("outbound policy refusal records unreachable failure cleanly", func(t *testing.T) {
		dataDir := t.TempDir()
		pol := outbound.New(nil, outbound.Options{})
		checker := &ReleaseChecker{
			DataDir:       dataDir,
			Running:       "0.59.0",
			Source:        DevBaseURLSource{BaseURL: listSrv.URL, Transport: pol.Transport(outbound.GitHub)},
			ListClient:    pol.Client(outbound.GitHub),
			ListURL:       listSrv.URL,
			AllowUnsigned: func() bool { return true },
			Enabled:       func() bool { return true },
			Now:           func() time.Time { return now },
		}
		if err := checker.CheckOnce(context.Background()); err == nil {
			t.Fatalf("expected outbound refusal error")
		}
		rc, err := release.ReadReleaseCheck(dataDir)
		if err != nil || rc == nil || rc.LastAttempt.Failed == nil || *rc.LastAttempt.Failed != "unreachable" {
			t.Fatalf("expected unreachable failure recorded, got %+v err=%v", rc, err)
		}
	})
}
