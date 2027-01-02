// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/varlatch/varlatch/go/lib/jsjson"
)

func TestRemoteUpgradeWaivedProgress(t *testing.T) {
	for _, tc := range []struct {
		phase, state, waived, ordinary string
	}{
		{"verified", "backing-up", "release checks passed", "taking pre-flight backup"},
		{"", "backing-up", "release checks passed", "taking pre-upgrade backup"},
		{"awaiting-approval", "awaiting-approval", "awaiting second passkey approval", "pre-flight backup succeeded"},
		{"", "awaiting-approval", "awaiting second passkey approval", "pre-flight backup succeeded"},
	} {
		st := jsjson.Object{{Key: "launcherPhase", Value: tc.phase}, {Key: "state", Value: tc.state}}
		if got := describeRemoteProgress(st); !strings.Contains(got, tc.ordinary) {
			t.Errorf("%s/%s ordinary progress: %q, want %q", tc.phase, tc.state, got, tc.ordinary)
		}
		st = append(st, jsjson.Member{Key: "request", Value: jsjson.Object{{Key: "withoutOffsiteBackup", Value: true}}})
		got := describeRemoteProgress(st)
		for _, want := range []string{tc.waived, "no off-site copy", "local snapshot after stop"} {
			if !strings.Contains(got, want) {
				t.Errorf("%s/%s waived progress: %q, want %q", tc.phase, tc.state, got, want)
			}
		}
	}
}

func TestUpgradeRemoteWithoutOffsiteFlags(t *testing.T) {
	for _, tc := range []struct {
		args []string
		want string
	}{
		{[]string{"--without-offsite-backup"}, "--without-offsite-backup goes with --remote"},
		{[]string{"--remote", "--yes"}, "--yes goes with --without-offsite-backup"},
		{[]string{"--remote", "--without-offsite-backup", "--rollback"}, "not --rollback"},
		{[]string{"--remote", "--without-offsite-backup", "--from-dir", "/tmp/rel"}, "cannot be used with --from-dir"},
		{[]string{"--remote", "--without-offsite-backup", "--json"}, "pass --yes"},
	} {
		code, _, errs := runUpgrade(t, nil, tc.args...)
		if code != ExitUsage || !strings.Contains(errs, tc.want) {
			t.Errorf("%v: exit %d, stderr %q; want exit %d containing %q", tc.args, code, errs, ExitUsage, tc.want)
		}
	}
}

// offsiteServer is a managed installation whose pre-flight warns that no
// off-site destination is configured; it records each filed body.
type offsiteServer struct {
	*httptest.Server
	mu     sync.Mutex
	bodies []map[string]any
}

func newOffsiteServer(t *testing.T) *offsiteServer {
	t.Helper()
	s := &offsiteServer{}
	s.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		req := map[string]any{"id": "upr_aaaaaaaaaaaaaaaaaaaaaaaaaa", "kind": "upgrade", "version": "0.60.0", "withoutOffsiteBackup": true}
		switch {
		case r.Method == "GET" && r.URL.Path == "/v1/installation/release":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"deployment": "image", "launcherMode": "managed", "running": "0.59.0",
				"latest":   map[string]any{"version": "0.60.0", "checkedAt": "2026-12-08T10:00:00Z"},
				"launcher": map[string]any{"mode": "managed", "version": "0.59.0", "current": "0.59.0"},
				"preflight": []any{
					map[string]any{"id": "backup", "status": "warn", "title": "Off-site backup", "detail": "No off-site backup destination is configured (backup_destination). The upgrade can go ahead without an off-site copy once you confirm it."},
				},
			})
		case r.Method == "POST" && r.URL.Path == "/v1/installation/upgrade-request":
			var body map[string]any
			_ = json.NewDecoder(r.Body).Decode(&body)
			if r.Header.Get("Varlatch-Approval") == "" {
				s.mu.Lock()
				s.bodies = append(s.bodies, body)
				s.mu.Unlock()
				w.WriteHeader(http.StatusForbidden)
				_ = json.NewEncoder(w).Encode(map[string]any{"error": map[string]any{
					"code": "STEP_UP_REQUIRED", "message": "Passkey approval required",
					"details": map[string]any{"approval": map[string]any{
						"id": "apr_test123", "state": "pending", "url": s.URL + "/approve/apr_test123", "interval": 0.01,
						"expiresAt": time.Now().Add(5 * time.Minute).UTC().Format(time.RFC3339),
						"summary":   map[string]any{"title": "Upgrade Varlatch to 0.60.0 without an off-site copy", "changes": []any{}},
					}},
				}})
				return
			}
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(map[string]any{"state": "waiting", "request": req})
		case r.Method == "GET" && r.URL.Path == "/v1/me/approvals/apr_test123":
			_ = json.NewEncoder(w).Encode(map[string]any{"id": "apr_test123", "state": "approved", "expiresAt": time.Now().Add(5 * time.Minute).UTC().Format(time.RFC3339)})
		case r.Method == "GET" && r.URL.Path == "/v1/installation/upgrade-request":
			_ = json.NewEncoder(w).Encode(map[string]any{"state": "done", "request": req})
		default:
			t.Errorf("unexpected %s %s", r.Method, r.URL.Path)
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(s.Close)
	return s
}

func (s *offsiteServer) filed() []map[string]any {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]map[string]any(nil), s.bodies...)
}

func runRemoteOffsite(t *testing.T, stdin string, tty bool, args ...string) (int, string, string) {
	t.Helper()
	origPoll, origID, origTTY := remoteUpgradePollInterval, remoteUpgradeNewRequestID, remoteUpgradeIsTerminal
	remoteUpgradePollInterval = 5 * time.Millisecond
	remoteUpgradeNewRequestID = func() (string, error) { return "upr_aaaaaaaaaaaaaaaaaaaaaaaaaa", nil }
	remoteUpgradeIsTerminal = func(any) bool { return tty }
	defer func() {
		remoteUpgradePollInterval, remoteUpgradeNewRequestID, remoteUpgradeIsTerminal = origPoll, origID, origTTY
	}()
	var stdout, stderr bytes.Buffer
	env := MapEnv{"VARLATCH_TOKEN": "test-bearer-token", "HOME": t.TempDir(), "VARLATCH_CONFIG_DIR": t.TempDir()}
	code := Main(append([]string{"upgrade"}, args...), env, IO{Stdin: strings.NewReader(stdin), Stdout: &stdout, Stderr: &stderr})
	return code, stdout.String(), stderr.String()
}

const offsiteWarningText = "No off-site copy. Varlatch keeps a backup on this server and goes back on its own if the new release does not come up. If this server's disk fails during the upgrade, there is no copy elsewhere."

func TestUpgradeRemoteWithoutOffsiteRefusesWithoutATerminal(t *testing.T) {
	srv := newOffsiteServer(t)
	code, out, errs := runRemoteOffsite(t, "", false, "--remote", "--without-offsite-backup", "--server", srv.URL)
	if code != ExitFailure || !strings.Contains(errs, "not a terminal: pass --yes") || !strings.Contains(errs, "Nothing was changed") {
		t.Fatalf("exit %d\nstdout:\n%s\nstderr:\n%s", code, out, errs)
	}
	if got := srv.filed(); len(got) != 0 {
		t.Fatalf("filed %v without a confirmation", got)
	}
}

func TestUpgradeRemoteWithoutOffsiteTypedConfirmation(t *testing.T) {
	t.Run("wrong phrase files nothing", func(t *testing.T) {
		srv := newOffsiteServer(t)
		code, out, errs := runRemoteOffsite(t, "yes\n", true, "--remote", "--without-offsite-backup", "--server", srv.URL)
		if code != ExitFailure || !strings.Contains(errs, "the confirmation did not match") {
			t.Fatalf("exit %d\nstdout:\n%s\nstderr:\n%s", code, out, errs)
		}
		if !strings.Contains(errs, offsiteWarningText) || !strings.Contains(out, `Type "no off-site copy"`) {
			t.Fatalf("warning or prompt missing\nstdout:\n%s\nstderr:\n%s", out, errs)
		}
		if got := srv.filed(); len(got) != 0 {
			t.Fatalf("filed %v after a wrong phrase", got)
		}
	})
	t.Run("typed phrase files the flag", func(t *testing.T) {
		srv := newOffsiteServer(t)
		code, out, errs := runRemoteOffsite(t, "No off-site copy\n", true, "--remote", "--without-offsite-backup", "--server", srv.URL)
		if code != ExitOK {
			t.Fatalf("exit %d\nstdout:\n%s\nstderr:\n%s", code, out, errs)
		}
		if !strings.Contains(errs, "Why: No off-site backup destination is configured (backup_destination).") {
			t.Fatalf("reason missing:\n%s", errs)
		}
		got := srv.filed()
		if len(got) != 1 || got[0]["withoutOffsiteBackup"] != true || got[0]["version"] != "0.60.0" {
			t.Fatalf("filed %v", got)
		}
	})
}

func TestUpgradeRemoteWithoutOffsiteYes(t *testing.T) {
	srv := newOffsiteServer(t)
	code, out, errs := runRemoteOffsite(t, "", false, "--remote", "--without-offsite-backup", "--yes", "--server", srv.URL, "0.60.0")
	if code != ExitOK {
		t.Fatalf("exit %d\nstdout:\n%s\nstderr:\n%s", code, out, errs)
	}
	if !strings.Contains(errs, offsiteWarningText) {
		t.Fatalf("warning missing:\n%s", errs)
	}
	got := srv.filed()
	if len(got) != 1 || got[0]["withoutOffsiteBackup"] != true {
		t.Fatalf("filed %v", got)
	}
}

// Without the flag the body carries no withoutOffsiteBackup member at all.
func TestUpgradeRemoteWithoutTheFlagSendsNoWaiver(t *testing.T) {
	srv := newOffsiteServer(t)
	code, out, errs := runRemoteOffsite(t, "", false, "--remote", "--server", srv.URL)
	if code != ExitOK {
		t.Fatalf("exit %d\nstdout:\n%s\nstderr:\n%s", code, out, errs)
	}
	got := srv.filed()
	if len(got) != 1 {
		t.Fatalf("filed %v", got)
	}
	if _, has := got[0]["withoutOffsiteBackup"]; has {
		t.Fatalf("body carries a waiver it was not asked for: %v", got[0])
	}
	if strings.Contains(errs, "No off-site copy.") {
		t.Fatalf("warned without the flag:\n%s", errs)
	}
}
