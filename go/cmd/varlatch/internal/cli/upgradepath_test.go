// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/varlatch/varlatch/go/cmd/varlatch/internal/selfupdate"
	"github.com/varlatch/varlatch/go/cmd/varlatch/internal/selfupdate/fakerelease"
	"github.com/varlatch/varlatch/go/lib/release"
	"github.com/varlatch/varlatch/go/lib/upgraderequest"
)

// publishLine publishes 0.60.0 to 0.63.0, each checked against the one
// before it; a version in unsafe changes the schema and is not
// rollback-safe.
func publishLine(t *testing.T, unsafe ...string) *fakerelease.Server {
	t.Helper()
	return publishLineFor(t, nil, unsafe...)
}

// publishLineFor is publishLine with the versions that need a newer launcher.
func publishLineFor(t *testing.T, launcher map[string]string, unsafe ...string) *fakerelease.Server {
	t.Helper()
	srv := fakerelease.New()
	t.Cleanup(srv.Close)
	previous, schema := release.Previous{Version: "0.59.0", SchemaVersion: 18}, int64(18)
	for _, v := range []string{"0.60.0", "0.61.0", "0.62.0", "0.63.0"} {
		safe := !slices.Contains(unsafe, v)
		if !safe {
			schema++
		}
		before := previous
		var needs *string
		if l := launcher[v]; l != "" {
			needs = &l
		}
		m, err := release.NewManifestV3(v, release.Declaration{
			MinimumLauncher: needs,
			SchemaVersion:   schema, CompatibleFrom: schema, RollbackSafe: safe, EndsRollbackWindow: true, Previous: &before,
		})
		if err != nil {
			t.Fatal(err)
		}
		b, err := m.Bytes()
		if err != nil {
			t.Fatal(err)
		}
		srv.Publish(v, &fakerelease.Release{Files: map[string][]byte{release.ManifestAsset: b}})
		previous = release.Previous{Version: v, SchemaVersion: schema}
	}
	useReleases(t, srv.Source())
	return srv
}

func useReleases(t *testing.T, src selfupdate.Source) {
	t.Helper()
	orig := selfUpdateSource
	t.Cleanup(func() { selfUpdateSource = orig })
	selfUpdateSource = func(*Run) selfupdate.Source { return src }
}

// lineServer is a managed container: it upgrades to the version asked for
// at once, or answers with refuse or outcome for a version.
type lineServer struct {
	*httptest.Server
	mu       sync.Mutex
	running  string
	latest   string
	accept   string            // VARLATCH_RELEASES_ACCEPT
	refuse   map[string]string // version -> details.reason
	outcome  map[string]string // version -> the request's final state
	lag      int               // release reads answered as before after an upgrade
	stepUp   bool              // ask for an approval
	failing  []string          // the pre-flight lines that fail
	pending  string
	asked    []string
	requests []string
}

func newLineServer(t *testing.T, running string) *lineServer {
	t.Helper()
	poll := remoteUpgradePollInterval
	remoteUpgradePollInterval = 5 * time.Millisecond
	t.Cleanup(func() { remoteUpgradePollInterval = poll })
	s := &lineServer{running: running, latest: "0.63.0", refuse: map[string]string{}, outcome: map[string]string{}}
	s.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.mu.Lock()
		defer s.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == "GET" && r.URL.Path == "/v1/installation/release":
			if s.pending != "" {
				if s.lag--; s.lag < 0 {
					s.running, s.pending = s.pending, ""
				}
			}
			launcher := map[string]any{"mode": "managed", "version": "0.59.0"}
			if s.accept != "" {
				launcher["accept"] = map[string]any{"version": s.accept, "valid": true, "used": false}
			}
			preflight := []any{map[string]any{"id": "disk", "status": "pass"}, map[string]any{"id": "release-check", "status": "warn"}}
			for _, id := range s.failing {
				preflight = append(preflight, map[string]any{"id": id, "status": "fail"})
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"deployment": "image", "launcherMode": "managed", "running": s.running,
				"latest": map[string]any{"version": s.latest}, "launcher": launcher, "preflight": preflight,
			})
		case r.Method == "POST" && r.URL.Path == "/v1/installation/upgrade-request":
			var body struct{ Version, RequestID string }
			_ = json.NewDecoder(r.Body).Decode(&body)
			s.asked, s.requests = append(s.asked, body.Version), append(s.requests, body.RequestID)
			if s.stepUp {
				w.WriteHeader(http.StatusForbidden)
				_ = json.NewEncoder(w).Encode(map[string]any{"error": map[string]any{
					"code": "STEP_UP_REQUIRED", "message": "Passkey approval required", "details": map[string]any{"approval": map[string]any{
						"id": "apr_step1", "state": "pending", "url": s.URL + "/approve/apr_step1", "interval": 5,
						"expiresAt": time.Now().Add(5 * time.Minute).UTC().Format(time.RFC3339),
						"summary":   map[string]any{"title": "Upgrade Varlatch to " + body.Version, "changes": []any{}},
					}},
				}})
				return
			}
			if s.pending != "" {
				t.Errorf("asked for %s before %s was open", body.Version, s.pending)
			}
			if reason := s.refuse[body.Version]; reason != "" {
				w.WriteHeader(http.StatusConflict)
				_ = json.NewEncoder(w).Encode(map[string]any{"error": map[string]any{
					"code": "STATE_CHANGED", "message": "the server's own refusal", "details": map[string]any{"reason": reason},
				}})
				return
			}
			state := "done"
			if o := s.outcome[body.Version]; o != "" {
				state = o
			} else {
				s.pending = body.Version
			}
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"state": state, "request": map[string]any{"id": body.RequestID, "kind": "upgrade", "version": body.Version},
			})
		default:
			t.Errorf("unexpected %s %s", r.Method, r.URL.Path)
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(s.Close)
	return s
}

func (s *lineServer) upgrade(t *testing.T, args ...string) (int, string, string) {
	t.Helper()
	return runUpgrade(t, MapEnv{"VARLATCH_TOKEN": "test-bearer-token"}, append([]string{"--remote", "--server", s.URL}, args...)...)
}

func (s *lineServer) wantAsked(t *testing.T, want ...string) {
	t.Helper()
	s.mu.Lock()
	defer s.mu.Unlock()
	if !slices.Equal(s.asked, want) {
		t.Errorf("asked for %v, want %v", s.asked, want)
	}
}

// Without a version, --remote goes to the next release, and to the newest
// where that is right or the path cannot be read.
func TestUpgradeRemoteGoesToTheNextRelease(t *testing.T) {
	t.Run("several behind", func(t *testing.T) {
		publishLine(t)
		s := newLineServer(t, "0.60.0")
		code, out, errs := s.upgrade(t)
		if code != ExitOK || !strings.Contains(out, "0.63.0 is 3 releases after 0.60.0") || !strings.Contains(out, "upgrading to 0.61.0 next") {
			t.Fatalf("%d %q %q", code, out, errs)
		}
		s.wantAsked(t, "0.61.0")
	})
	t.Run("json stays json", func(t *testing.T) {
		publishLine(t)
		s := newLineServer(t, "0.60.0")
		code, out, errs := s.upgrade(t, "--json")
		if code != ExitOK || !json.Valid([]byte(out)) {
			t.Fatalf("%d %q %q", code, out, errs)
		}
		s.wantAsked(t, "0.61.0")
	})
	t.Run("one behind", func(t *testing.T) {
		publishLine(t)
		s := newLineServer(t, "0.62.0")
		if code, out, errs := s.upgrade(t); code != ExitOK || strings.Contains(out, "releases after") {
			t.Fatalf("%d %q %q", code, out, errs)
		}
		s.wantAsked(t, "0.63.0")
	})
	t.Run("an accepted jump", func(t *testing.T) {
		publishLine(t)
		s := newLineServer(t, "0.60.0")
		s.accept = "0.63.0"
		if code, out, errs := s.upgrade(t); code != ExitOK {
			t.Fatalf("%d %q %q", code, out, errs)
		}
		s.wantAsked(t, "0.63.0")
	})
	t.Run("releases not readable from here", func(t *testing.T) {
		s := newLineServer(t, "0.60.0")
		if code, out, errs := s.upgrade(t); code != ExitOK || !strings.Contains(errs, "asking for 0.63.0") {
			t.Fatalf("%d %q %q", code, out, errs)
		}
		s.wantAsked(t, "0.63.0")
	})
	t.Run("a release not signed as one", func(t *testing.T) {
		srv := publishLine(t)
		srv.Publish("0.62.0", &fakerelease.Release{NoSignature: true, Files: map[string][]byte{release.ManifestAsset: []byte("{}")}})
		s := newLineServer(t, "0.60.0")
		if code, out, errs := s.upgrade(t, "--all"); code != ExitFailure || !strings.Contains(errs, "could not be read") {
			t.Fatalf("%d %q %q", code, out, errs)
		}
		s.wantAsked(t)
	})
}

// A refused jump names the next release; every other refusal stays the
// server's own.
func TestUpgradeRemoteRefusedJumpNamesTheNext(t *testing.T) {
	publishLine(t)
	// An older server fails the rollback-safe line; on a newer one that line
	// is about the next release and passes.
	for _, failing := range [][]string{{"rollback-safe"}, nil} {
		for _, reason := range []string{"not-offered", "irreversible"} {
			s := newLineServer(t, "0.60.0")
			s.refuse["0.63.0"], s.failing = reason, failing
			code, _, errs := s.upgrade(t, "0.63.0")
			if code != ExitFailure || !strings.Contains(errs, "0.63.0 is 3 releases after 0.60.0") || !strings.Contains(errs, "varlatch upgrade --remote 0.61.0 --server "+s.URL) || !strings.Contains(errs, "--all") || strings.Contains(errs, "the server's own refusal") {
				t.Errorf("%s: %d %q", reason, code, errs)
			}
		}
	}
	// Something else is wrong too: the server's reason comes first.
	s := newLineServer(t, "0.60.0")
	s.refuse["0.63.0"], s.failing = "not-offered", []string{"disk", "rollback-safe"}
	if code, _, errs := s.upgrade(t, "0.63.0"); code != ExitFailure || !strings.Contains(errs, "the server's own refusal") || !strings.Contains(errs, "Next is 0.61.0") {
		t.Errorf("another line fails: %d %q", code, errs)
	}
	for name, c := range map[string]struct{ target, reason, accept string }{
		"another reason":   {"0.63.0", "pending", ""},
		"the next release": {"0.61.0", "irreversible", ""},
		"an accepted jump": {"0.63.0", "irreversible", "0.63.0"},
	} {
		s := newLineServer(t, "0.60.0")
		s.refuse[c.target], s.accept = c.reason, c.accept
		if code, _, errs := s.upgrade(t, c.target); code == ExitOK || !strings.Contains(errs, "the server's own refusal") {
			t.Errorf("%s: %d %q", name, code, errs)
		}
	}
}

func TestUpgradeRemoteAll(t *testing.T) {
	t.Run("one release at a time", func(t *testing.T) {
		publishLine(t)
		s := newLineServer(t, "0.60.0")
		s.lag = 3 // still answering as the old release for a while
		code, out, errs := s.upgrade(t, "--all")
		if code != ExitOK || !strings.Contains(out, "Upgrading in 3 steps: 0.60.0 -> 0.61.0 -> 0.62.0 -> 0.63.0") || !strings.Contains(out, "you can go back to 0.62.0") || !strings.Contains(out, "Upgrade to 0.63.0 complete.") {
			t.Fatalf("%d %q %q", code, out, errs)
		}
		s.wantAsked(t, "0.61.0", "0.62.0", "0.63.0")
		seen := map[string]bool{}
		for _, id := range s.requests {
			if !upgraderequest.ValidRequestID(id) || seen[id] {
				t.Errorf("request ids %v: want a new one for each step", s.requests)
			}
			seen[id] = true
		}
	})
	t.Run("ends before a release without a way back", func(t *testing.T) {
		publishLine(t, "0.62.0")
		s := newLineServer(t, "0.60.0")
		code, out, errs := s.upgrade(t, "--all")
		if code != ExitOK || !strings.Contains(out, "It ends at 0.61.0. 0.62.0 needs its own decision") {
			t.Fatalf("%d %q %q", code, out, errs)
		}
		s.wantAsked(t, "0.61.0")
	})
	t.Run("the next one has no way back", func(t *testing.T) {
		publishLine(t, "0.61.0")
		s := newLineServer(t, "0.60.0")
		if code, out, errs := s.upgrade(t, "--all"); code != ExitFailure || !strings.Contains(errs, "0.61.0 needs its own decision") {
			t.Fatalf("%d %q %q", code, out, errs)
		}
		s.wantAsked(t)
	})
	t.Run("ends before a release the launcher is too old for", func(t *testing.T) {
		publishLineFor(t, map[string]string{"0.62.0": "0.61.0"})
		s := newLineServer(t, "0.60.0")
		code, out, errs := s.upgrade(t, "--all")
		if code != ExitOK || !strings.Contains(out, "It ends at 0.61.0. 0.62.0 needs launcher 0.61.0 or newer") {
			t.Fatalf("%d %q %q", code, out, errs)
		}
		s.wantAsked(t, "0.61.0")
	})
	t.Run("stops when a release does not open", func(t *testing.T) {
		publishLine(t)
		orig := remoteStepOpenTimeout
		remoteStepOpenTimeout = 100 * time.Millisecond
		defer func() { remoteStepOpenTimeout = orig }()
		s := newLineServer(t, "0.60.0")
		s.lag = 1 << 30
		if code, out, errs := s.upgrade(t, "--all"); code != ExitTempfail || !strings.Contains(errs, "0.61.0 does not answer yet") {
			t.Fatalf("%d %q %q", code, out, errs)
		}
		s.wantAsked(t, "0.61.0")
	})
	t.Run("stops at a step undone", func(t *testing.T) {
		publishLine(t)
		s := newLineServer(t, "0.60.0")
		s.outcome["0.62.0"] = "undone"
		code, out, errs := s.upgrade(t, "--all")
		if code != ExitFailure || !strings.Contains(errs, "Stopped after 0.61.0: 1 of 3 steps are done.") {
			t.Fatalf("%d %q %q", code, out, errs)
		}
		s.wantAsked(t, "0.61.0", "0.62.0")
	})
	t.Run("up to date", func(t *testing.T) {
		s := newLineServer(t, "0.63.0")
		if code, out, errs := s.upgrade(t, "--all"); code != ExitOK || !strings.Contains(out, "0.63.0 is up to date") {
			t.Fatalf("%d %q %q", code, out, errs)
		}
		s.wantAsked(t)
	})
	t.Run("not assisted", func(t *testing.T) {
		s := newLineServer(t, "0.60.0")
		code, out, errs := runUpgrade(t, MapEnv{"VARLATCH_TOKEN": "test-bearer-token", "VARLATCH_ASSISTED": "1"}, "--remote", "--all", "--server", s.URL)
		if code != ExitUsage || !strings.Contains(errs, "an assisted run upgrades one release at a time") {
			t.Fatalf("%d %q %q", code, out, errs)
		}
		s.wantAsked(t)
	})
	t.Run("flags", func(t *testing.T) {
		for _, args := range [][]string{
			{"--all"}, {"--remote", "--all", "0.61.0"}, {"--remote", "--all", "--rollback"}, {"--remote", "--all", "--json"},
			{"--remote", "--all", "--from-dir", "/tmp/rel"}, {"--remote", "--all", "--request-id", "upr_aaaaaaaaaaaaaaaaaaaaaaaaaa"},
			{"--remote", "--all", "--approval", "apr_test123"},
		} {
			if code, _, errs := runUpgrade(t, nil, args...); code != ExitUsage || !strings.Contains(errs, "--all goes with --remote") {
				t.Errorf("%v: %d %q", args, code, errs)
			}
		}
	})
}

// An assisted run stops for the approval with a command that names the
// release it chose, and is not told to use --all, which it cannot.
func TestUpgradeRemoteAssistedRerunNamesTheRelease(t *testing.T) {
	publishLine(t)
	s := newLineServer(t, "0.60.0")
	s.stepUp = true
	code, out, errs := runUpgrade(t, MapEnv{"VARLATCH_TOKEN": "test-bearer-token", "VARLATCH_ASSISTED": "1"}, "--remote", "--server", s.URL)
	if code != ExitTempfail || !regexp.MustCompile(`--approval apr_step1 .*--request-id upr_[a-z2-7]{26} 0\.61\.0`).MatchString(errs) || strings.Contains(out+errs, "--all") {
		t.Fatalf("%d %q %q", code, out, errs)
	}
}
