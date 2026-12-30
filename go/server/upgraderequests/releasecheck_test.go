// SPDX-License-Identifier: AGPL-3.0-or-later

package upgraderequests

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/varlatch/varlatch/go/lib/launcherchan"
	"github.com/varlatch/varlatch/go/lib/release"
	"github.com/varlatch/varlatch/go/server/domainerr"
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

	t.Run("a release that skips some records the ones in between", func(t *testing.T) {
		files := makeFakeReleaseFiles(t, "0.60.0", "0.59.1", 10, 10, 10, true, "amd64", true)
		between := makeFakeReleaseFiles(t, "0.59.1", "0.59.0", 10, 10, 10, true, "amd64", true)
		check := func(dataDir string) error {
			return (&ReleaseChecker{
				DataDir: dataDir, Running: "0.59.0", Source: mapReleaseSource{files: files}, ListClient: listSrv.Client(), ListURL: listSrv.URL,
				AllowUnsigned: func() bool { return true }, Now: func() time.Time { return now },
			}).CheckOnce(context.Background())
		}
		// One in between that cannot be read leaves the target recorded.
		dataDir := t.TempDir()
		if err := check(dataDir); err != nil {
			t.Fatal(err)
		}
		if p, err := release.ReadReleasePath(dataDir); p != nil || err != nil {
			t.Fatalf("a way with a gap: %+v %v", p, err)
		}
		if rt, err := release.ReadReleaseTarget(dataDir); err != nil || rt == nil || rt.Verified == nil {
			t.Fatalf("the target: %+v %v", rt, err)
		}
		for name, b := range between {
			files[name] = b
		}
		if err := check(dataDir); err != nil {
			t.Fatal(err)
		}
		p, err := release.ReadReleasePath(dataDir)
		if err != nil || len(p.Between("0.59.0", "0.60.0")) != 2 || p.Steps[0].Version != "0.59.1" {
			t.Fatalf("the way: %+v %v", p, err)
		}
		for _, s := range p.Steps {
			if sum := sha256.Sum256(files[s.Version+"/SHA256SUMS"]); s.SumsSHA256 != hex.EncodeToString(sum[:]) {
				t.Fatalf("the SHA256SUMS digest of %s: %q", s.Version, s.SumsSHA256)
			}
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

// CheckNow is the daily check on request: only in managed mode and once
// varlatchd is open, one at a time, and ended with varlatchd's stop
// without recording a failure.
func TestCheckNow(t *testing.T) {
	reached, proceed := make(chan struct{}, 1), make(chan struct{})
	listSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		reached <- struct{}{}
		<-proceed
		_ = json.NewEncoder(w).Encode([]map[string]any{{"tag_name": "v0.60.0", "published_at": "2026-12-07T12:00:00Z"}})
	}))
	defer listSrv.Close()
	letGo := sync.OnceFunc(func() { close(proceed) })
	defer letGo() // before the server's Close, which waits for the handler
	dataDir, managed := t.TempDir(), true
	checker := &ReleaseChecker{
		DataDir:       dataDir,
		Running:       "0.59.0",
		Source:        mapReleaseSource{files: makeFakeReleaseFiles(t, "0.60.0", "0.59.0", 10, 10, 10, true, "amd64", true)},
		ListClient:    listSrv.Client(),
		ListURL:       listSrv.URL,
		AllowUnsigned: func() bool { return true },
		Enabled:       func() bool { return managed },
	}
	var de *domainerr.Error
	if err := checker.CheckNow(); !errors.As(err, &de) || de.Code != "RESOURCE_NOT_FOUND" {
		t.Fatalf("before varlatchd is open: %v", err)
	}
	checker.Open(t.Context())
	managed = false
	if err := checker.CheckNow(); !errors.As(err, &de) || de.Code != "RESOURCE_NOT_FOUND" {
		t.Fatalf("in pinned mode: %v", err)
	}
	managed = true

	done := make(chan error, 1)
	go func() { done <- checker.CheckNow() }()
	<-reached
	if err := checker.CheckNow(); !errors.As(err, &de) || de.Code != "STATE_CHANGED" {
		t.Fatalf("while one runs: %v", err)
	}
	letGo()
	if err := <-done; err != nil {
		t.Fatalf("the check: %v", err)
	}
	rc, err := release.ReadReleaseCheck(dataDir)
	if err != nil || rc == nil || rc.LastAttempt.Failed != nil || rc.LastSuccess.Latest.Version != "0.60.0" {
		t.Fatalf("release-check.json = %+v, err=%v", rc, err)
	}
	rt, err := release.ReadReleaseTarget(dataDir)
	if err != nil || rt == nil || rt.Verified == nil {
		t.Fatalf("release-target.json = %+v, err=%v", rt, err)
	}

	// varlatchd stops: the check ends, and the record stays as it is.
	life, stop := context.WithCancel(context.Background())
	stop()
	checker.Open(life)
	if err := checker.CheckNow(); err != nil {
		t.Fatalf("while varlatchd stops: %v", err)
	}
	if rc, err = release.ReadReleaseCheck(dataDir); err != nil || rc.LastAttempt.Failed != nil {
		t.Fatalf("release-check.json = %+v, err=%v", rc, err)
	}
	checker.Open(t.Context())

	// A look that finds no answer is in the record, not an error.
	listSrv.Close()
	if err := checker.CheckNow(); err != nil {
		t.Fatalf("GitHub unreachable: %v", err)
	}
	if rc, err = release.ReadReleaseCheck(dataDir); err != nil || rc.LastAttempt.Failed == nil || *rc.LastAttempt.Failed != "unreachable" {
		t.Fatalf("release-check.json = %+v, err=%v", rc, err)
	}
}

// Beside a launcher that gave phase verified 2 minutes (before 0.63.1), a
// pre-flight backup of a few minutes is not "the launcher did not answer".
func TestPreFlightBackupIsNotNoAnswer(t *testing.T) {
	now := time.Date(2026, 12, 11, 6, 45, 0, 0, time.UTC)
	op := &launcherchan.OperationStatus{RequestID: "upr_" + strings.Repeat("a", 26), Phase: "verified", Overrun: true}
	s := &Service{DataDir: t.TempDir(), ContainerMode: true, Now: func() time.Time { return now },
		LauncherStatus: func() *launcherchan.Status { return &launcherchan.Status{Mode: "managed", Operation: op} }}
	for _, c := range []struct {
		phase string
		age   time.Duration
		want  bool
	}{{"verified", 5 * time.Minute, false}, {"verified", launcherchan.PreFlightDeadline - time.Minute, false}, {"verified", launcherchan.PreFlightDeadline + time.Minute, true}, {"held", 3 * time.Minute, true}} {
		op.Phase, op.PhaseStartedAt = c.phase, now.Add(-c.age).Format(time.RFC3339)
		if st, _ := s.readContainer(); st.NoAnswer != c.want {
			t.Errorf("%s for %s: noAnswer %v, want %v", c.phase, c.age, st.NoAnswer, c.want)
		}
	}
}

// A refused jump names the release to go to first only where the record
// leads there and the launcher did not undo it; else how to accept it.
func TestARefusedJumpNamesTheNextRelease(t *testing.T) {
	dir := t.TempDir()
	step := func(version, previous string) release.PathStep {
		return release.PathStep{Version: version, Verified: release.VerifiedTarget{SchemaVersion: 7, CompatibleFrom: 7, RollbackSafe: true,
			Previous: &release.Previous{Version: previous, SchemaVersion: 7}, Image: "ghcr.io/varlatch/varlatchd:" + version + "@sha256:" + strings.Repeat("0123456789abcdef", 4)}}
	}
	s := &Service{DataDir: dir, Version: "0.59.0"}
	status := &launcherchan.Status{Record: &launcherchan.RecordSummary{}}
	message := func() string { return irreversibleMessage("why", "0.61.0", s.nextRelease(status, "0.61.0")) }
	if got := message(); got != "why; set VARLATCH_RELEASES_ACCEPT=0.61.0 as a Coolify field or Compose variable, then restart the container" {
		t.Errorf("no record: %q", got)
	}
	if _, err := release.RecordReleasePath(dir, release.ReleasePath{From: "0.59.0", Steps: []release.PathStep{step("0.60.0", "0.59.0"), step("0.61.0", "0.60.0")}}, time.Now()); err != nil {
		t.Fatal(err)
	}
	if got := message(); !strings.Contains(got, "upgrade to 0.60.0 first (varlatch upgrade --remote 0.60.0)") || strings.Contains(got, "ACCEPT") {
		t.Errorf("behind: %q", got)
	}
	status.Record.Undone = []string{"0.60.0"}
	if got := message(); !strings.Contains(got, "VARLATCH_RELEASES_ACCEPT=0.61.0") {
		t.Errorf("the next one undone: %q", got)
	}
	status.Record.Undone, s.Version = nil, "0.59.1" // a patch release off that line
	if got := message(); !strings.Contains(got, "VARLATCH_RELEASES_ACCEPT=0.61.0") {
		t.Errorf("not on the way: %q", got)
	}
}
