// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/varlatch/varlatch/go/lib/upgraderequest"
)

// planServer is a managed container that takes several releases with one
// approval. Each read of the upgrade's state plays the next of polls, and
// stays at the last one.
type planServer struct {
	*httptest.Server
	mu     sync.Mutex
	path   []any
	undone []string
	polls  []func(plan map[string]any) (state map[string]any, status int)
	asked  []map[string]any
	reads  int
}

func newPlanServer(t *testing.T, together []string, polls ...func(map[string]any) (map[string]any, int)) *planServer {
	t.Helper()
	poll := remoteUpgradePollInterval
	remoteUpgradePollInterval = 5 * time.Millisecond
	t.Cleanup(func() { remoteUpgradePollInterval = poll })
	s := &planServer{polls: polls}
	s.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.mu.Lock()
		defer s.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		plan := func() map[string]any {
			id := ""
			if len(s.asked) > 0 {
				id, _ = s.asked[len(s.asked)-1]["planId"].(string)
			}
			return map[string]any{"id": id, "reached": 0, "ended": nil, "reason": nil, "detail": nil,
				"steps": []any{map[string]any{"version": "0.61.0", "requestId": "upr_x"}}}
		}
		switch {
		case r.Method == "GET" && r.URL.Path == "/v1/installation/release":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"deployment": "image", "launcherMode": "managed", "running": "0.60.0", "latest": map[string]any{"version": "0.63.0"},
				"launcher": map[string]any{"mode": "managed", "version": "0.59.0", "undone": s.undone}, "path": s.path, "together": together,
				"preflight": []any{map[string]any{"id": "backup", "status": "warn", "detail": "No destination is configured. More."}},
			})
		case r.Method == "POST" && r.URL.Path == "/v1/installation/upgrade-plan":
			var body map[string]any
			_ = json.NewDecoder(r.Body).Decode(&body)
			s.asked = append(s.asked, body)
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(map[string]any{"state": "none", "request": nil, "plan": plan()})
		case r.Method == "GET" && r.URL.Path == "/v1/installation/upgrade-request":
			p := plan()
			st, status := s.polls[min(s.reads, len(s.polls)-1)](p)
			s.reads++
			if status != 0 {
				w.WriteHeader(status)
				return
			}
			if _, ok := st["plan"]; !ok {
				st["plan"] = p
			}
			_ = json.NewEncoder(w).Encode(st)
		default:
			t.Errorf("unexpected %s %s", r.Method, r.URL.Path)
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(s.Close)
	return s
}

func (s *planServer) all(t *testing.T, args ...string) (int, string, string) {
	t.Helper()
	return runUpgrade(t, MapEnv{"VARLATCH_TOKEN": "test-bearer-token"}, append([]string{"--remote", "--all", "--server", s.URL}, args...)...)
}

// stepAt is the state while the step reached is in phase, "" for not filed yet.
func stepAt(reached int, version, phase string) func(map[string]any) (map[string]any, int) {
	return func(plan map[string]any) (map[string]any, int) {
		plan["reached"] = reached
		if phase == "" {
			return map[string]any{"state": "none", "request": nil}, 0
		}
		return map[string]any{"state": "taken", "launcherPhase": phase, "request": map[string]any{"id": "upr_x", "version": version}}, 0
	}
}

func endedAt(reached int, how, reason, detail string) func(map[string]any) (map[string]any, int) {
	return func(plan map[string]any) (map[string]any, int) {
		plan["reached"], plan["ended"], plan["reason"], plan["detail"] = reached, how, reason, detail
		return map[string]any{"state": "done", "request": nil}, 0
	}
}

func down(map[string]any) (map[string]any, int) { return nil, http.StatusBadGateway }

var threeReleases = []string{"0.61.0", "0.62.0", "0.63.0"}

// --all asks once for what the server says one approval can cover, without
// reading the releases itself, and follows it through every restart.
func TestUpgradeRemoteAllWithOneApproval(t *testing.T) {
	s := newPlanServer(t, threeReleases, stepAt(0, "", ""), stepAt(0, "0.61.0", "claimed"), down, stepAt(1, "0.61.0", "committed"),
		stepAt(1, "0.62.0", "claimed"), down, stepAt(2, "0.63.0", "claimed"), endedAt(3, "done", "", ""))
	code, out, errs := s.all(t)
	if code != ExitOK {
		t.Fatalf("%d %q %q", code, out, errs)
	}
	from := 0
	for _, want := range []string{"Upgrading in 3 steps: 0.60.0 -> 0.61.0 -> 0.62.0 -> 0.63.0", "One approval covers them all.", "you can go back to 0.62.0",
		"Step 1 of 3: 0.61.0", "Server is restarting", "Step 2 of 3: 0.62.0", "Server is restarting", "Step 3 of 3: 0.63.0", "Upgrade to 0.63.0 complete, in 3 steps."} {
		i := strings.Index(out[from:], want)
		if i < 0 {
			t.Fatalf("%q is missing, or out of order: %s", want, out)
		}
		from += i
	}
	if len(s.asked) != 1 {
		t.Fatalf("asked %d times", len(s.asked))
	}
	body := s.asked[0]
	id, _ := body["planId"].(string)
	versions, _ := body["versions"].([]any)
	if !upgraderequest.ValidPlanID(id) || !slices.Equal(versions, []any{"0.61.0", "0.62.0", "0.63.0"}) || body["withoutOffsiteBackup"] != nil {
		t.Errorf("asked with %v", body)
	}
}

func TestUpgradeRemotePlanEndsEarly(t *testing.T) {
	gone := func(map[string]any) (map[string]any, int) {
		return map[string]any{"state": "none", "request": nil, "plan": nil}, 0
	}
	for name, c := range map[string]struct {
		poll func(map[string]any) (map[string]any, int)
		want string
	}{
		"undone":    {endedAt(1, "stopped", "undone", "health check failed"), "health check failed. Varlatch got to 0.61.0: 1 of 3 steps are done."},
		"approver":  {endedAt(0, "stopped", "approver", ""), "approver. Nothing was upgraded."},
		"cancelled": {endedAt(0, "cancelled", "", ""), "it was cancelled. Nothing was upgraded."},
		"expired":   {endedAt(2, "expired", "", ""), "the approval expired before the last step. Varlatch got to 0.62.0"},
		"replaced":  {gone, "no longer has this upgrade"},
	} {
		t.Run(name, func(t *testing.T) {
			s := newPlanServer(t, threeReleases, c.poll)
			if code, out, errs := s.all(t); code != ExitFailure || !strings.Contains(errs, c.want) {
				t.Fatalf("%d %q %q", code, out, errs)
			}
		})
	}
}

// What one approval does not cover is said before it is asked for.
func TestUpgradeRemotePlanSaysWhatComesAfter(t *testing.T) {
	path := func(last map[string]any) []any {
		last["version"] = "0.63.0"
		return []any{map[string]any{"version": "0.61.0", "rollbackSafe": true}, map[string]any{"version": "0.62.0", "rollbackSafe": true}, last}
	}
	for want, last := range map[string]map[string]any{
		"0.63.0 needs its own decision":                                        {"rollbackSafe": false},
		"0.63.0 needs launcher 0.60.0 or newer, and this container has 0.59.0": {"rollbackSafe": true, "minimumLauncher": "0.60.0"},
		"To go on to 0.63.0, run this again after it.":                         {"rollbackSafe": true},
	} {
		s := newPlanServer(t, threeReleases[:2], endedAt(2, "done", "", ""))
		s.path = path(last)
		if code, out, errs := s.all(t); code != ExitOK || !strings.Contains(out, "It ends at 0.62.0. "+want) {
			t.Errorf("%s: %d %q %q", want, code, out, errs)
		}
	}
}

func TestUpgradeRemotePlanSaysTheNextWasUndone(t *testing.T) {
	s := newPlanServer(t, threeReleases[:2], endedAt(2, "done", "", ""))
	s.undone = []string{"0.63.0"}
	s.path = []any{map[string]any{}, map[string]any{}, map[string]any{"version": "0.63.0", "rollbackSafe": true}}
	if code, out, errs := s.all(t); code != ExitOK || !strings.Contains(out, "An upgrade to 0.63.0 was undone here before") {
		t.Errorf("%d %q %q", code, out, errs)
	}
}

// Going without an off-site copy is confirmed once, for every step.
func TestUpgradeRemotePlanWithoutOffsite(t *testing.T) {
	s := newPlanServer(t, threeReleases, endedAt(3, "done", "", ""))
	if code, _, errs := s.all(t, "--without-offsite-backup", "--yes"); code != ExitOK || !strings.Contains(errs, "Why: No destination is configured.") {
		t.Fatalf("%d %q", code, errs)
	}
	if len(s.asked) != 1 || s.asked[0]["withoutOffsiteBackup"] != true {
		t.Errorf("asked with %v", s.asked)
	}
}

// Ctrl-C stops the waiting, not the upgrade.
func TestUpgradeRemotePlanInterrupted(t *testing.T) {
	signals := make(chan os.Signal, 1)
	orig := interrupts
	interrupts = func() (<-chan os.Signal, func()) { return signals, func() {} }
	t.Cleanup(func() { interrupts = orig })
	var once sync.Once
	s := newPlanServer(t, threeReleases, func(plan map[string]any) (map[string]any, int) {
		once.Do(func() { signals <- os.Interrupt })
		return stepAt(0, "0.61.0", "claimed")(plan)
	})
	if code, _, errs := s.all(t); code != ExitInterrupted || !strings.Contains(errs, "The upgrade goes on without you") {
		t.Fatalf("%d %q", code, errs)
	}
}

// A plan cancelled too late for its step is over once the step is, and says
// how far that got.
func TestUpgradeRemotePlanFollowsTheStepAfterACancel(t *testing.T) {
	stopping := func(plan map[string]any) (map[string]any, int) {
		plan["ended"] = "cancelled"
		st, _ := stepAt(0, "0.61.0", "stopping")(plan)
		return st, 0
	}
	s := newPlanServer(t, threeReleases, stopping, down, stopping, endedAt(1, "cancelled", "", ""))
	if code, out, errs := s.all(t); code != ExitFailure || !strings.Contains(errs, "it was cancelled. Varlatch got to 0.61.0: 1 of 3 steps are done.") {
		t.Fatalf("%d %q %q", code, out, errs)
	}
	unreadable := func(plan map[string]any) (map[string]any, int) {
		plan["ended"] = "cancelled"
		return map[string]any{"state": "restarting", "request": nil, "unreadable": []any{"last.json"}}, 0
	}
	undone := func(plan map[string]any) (map[string]any, int) {
		plan["ended"] = "cancelled"
		return map[string]any{"state": "undone", "reasonDetail": "readyz did not answer", "request": map[string]any{"id": "upr_x", "version": "0.61.0"}}, 0
	}
	s = newPlanServer(t, threeReleases, unreadable, undone)
	if code, out, errs := s.all(t); code != ExitFailure || !strings.Contains(errs, "too late for the step to 0.61.0, which ended undone (readyz did not answer). Nothing was upgraded.") {
		t.Fatalf("%d %q %q", code, out, errs)
	}
	s = newPlanServer(t, threeReleases, stopping, endedAt(3, "cancelled", "", ""))
	if code, out, errs := s.all(t); code != ExitOK || !strings.Contains(out, "Upgrade to 0.63.0 complete") {
		t.Fatalf("%d %q %q", code, out, errs)
	}
}
