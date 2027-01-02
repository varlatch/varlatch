// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/varlatch/varlatch/go/lib/release"
	"github.com/varlatch/varlatch/go/lib/upgraderequest"
)

func TestUpgradeRemoteNewRequestIDIsValid(t *testing.T) {
	for range 10 {
		id, err := remoteUpgradeNewRequestID()
		if err != nil {
			t.Fatal(err)
		}
		if !upgraderequest.ValidRequestID(id) {
			t.Fatalf("generated request id %q failed ValidRequestID", id)
		}
	}
}

func TestUpgradeRemoteFlags(t *testing.T) {
	for _, tc := range []struct {
		args []string
		want string
	}{
		{[]string{"--server", "https://v.example"}, "--server, --request-id, and --from-dir go with --remote"},
		{[]string{"--request-id", "upr_aaaaaaaaaaaaaaaaaaaaaaaaaa"}, "--server, --request-id, and --from-dir go with --remote"},
		{[]string{"--from-dir", "/tmp/rel"}, "--server, --request-id, and --from-dir go with --remote"},
		{[]string{"--remote", "--rollback", "--from-dir", "/tmp/rel"}, "--from-dir cannot be used with --rollback"},
		{[]string{"--remote", "--check"}, "--check is a host upgrade option"},
		{[]string{"--remote", "--config", "/etc/varlatch/varlatchd.conf"}, "--config is a host upgrade option"},
		{[]string{"--remote", "--rollback", "0.60.0"}, "takes no version"},
		{[]string{"--remote", "not-a-version"}, "is not a release version"},
		{[]string{"--remote", "--request-id", "bad"}, "--request-id must be a valid upr_ id"},
	} {
		code, _, errs := runUpgrade(t, nil, tc.args...)
		if code != ExitUsage || !strings.Contains(errs, tc.want) {
			t.Errorf("%v: exit %d, stderr %q; want exit %d containing %q", tc.args, code, errs, ExitUsage, tc.want)
		}
	}
}

func TestUpgradeRemoteStepUpAndRestartFlow(t *testing.T) {
	origPoll := remoteUpgradePollInterval
	origID := remoteUpgradeNewRequestID
	remoteUpgradePollInterval = 5 * time.Millisecond
	remoteUpgradeNewRequestID = func() (string, error) { return "upr_aaaaaaaaaaaaaaaaaaaaaaaaaa", nil }
	defer func() {
		remoteUpgradePollInterval = origPoll
		remoteUpgradeNewRequestID = origID
	}()

	var postCalls atomic.Int32
	var getCalls atomic.Int32
	var approvalPolls atomic.Int32
	var gotBody map[string]any

	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == "GET" && r.URL.Path == "/v1/installation/release":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"deployment":   "image",
				"launcherMode": "managed",
				"running":      "0.59.0",
				"latest":       map[string]any{"version": "0.60.0", "checkedAt": "2026-12-08T10:00:00Z"},
				"launcher": map[string]any{
					"mode":     "managed",
					"version":  "0.59.0",
					"signed":   true,
					"current":  "0.59.0",
					"previous": "0.58.0",
					"undone":   []string{},
					"warnings": []string{},
				},
			})
		case r.Method == "POST" && r.URL.Path == "/v1/installation/upgrade-request":
			n := postCalls.Add(1)
			if r.Header.Get("Varlatch-Approval") == "" {
				w.WriteHeader(http.StatusForbidden)
				_ = json.NewEncoder(w).Encode(map[string]any{
					"error": map[string]any{
						"code":    "STEP_UP_REQUIRED",
						"message": "Passkey approval required",
						"details": map[string]any{
							"approval": map[string]any{
								"id":        "apr_test123",
								"state":     "pending",
								"url":       srv.URL + "/approve/apr_test123",
								"interval":  0.01,
								"expiresAt": time.Now().Add(5 * time.Minute).UTC().Format(time.RFC3339),
								"summary": map[string]any{
									"title": "Upgrade Varlatch to 0.60.0",
									"changes": []any{
										map[string]any{"field": "release", "from": "0.59.0", "to": "0.60.0", "loosens": false},
									},
								},
							},
						},
					},
				})
				return
			}
			if n < 2 || r.Header.Get("Varlatch-Approval") != "apr_test123" {
				t.Errorf("unexpected approval header %q on call %d", r.Header.Get("Varlatch-Approval"), n)
			}
			_ = json.NewDecoder(r.Body).Decode(&gotBody)
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"state": "waiting",
				"request": map[string]any{
					"id":      "upr_aaaaaaaaaaaaaaaaaaaaaaaaaa",
					"kind":    "upgrade",
					"version": "0.60.0",
				},
			})
		case r.Method == "GET" && r.URL.Path == "/v1/me/approvals/apr_test123":
			approvalPolls.Add(1)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id":        "apr_test123",
				"state":     "approved",
				"expiresAt": time.Now().Add(5 * time.Minute).UTC().Format(time.RFC3339),
			})
		case r.Method == "GET" && r.URL.Path == "/v1/installation/upgrade-request":
			switch getCalls.Add(1) {
			case 1:
				_ = json.NewEncoder(w).Encode(map[string]any{
					"state":         "backing-up",
					"launcherPhase": "verified",
					"request":       map[string]any{"id": "upr_aaaaaaaaaaaaaaaaaaaaaaaaaa", "kind": "upgrade", "version": "0.60.0"},
				})
			case 2:
				// Simulate restart window.
				w.WriteHeader(http.StatusServiceUnavailable)
				_ = json.NewEncoder(w).Encode(map[string]any{"error": map[string]any{"code": "MAINTENANCE", "message": "restarting"}})
			case 3:
				_ = json.NewEncoder(w).Encode(map[string]any{
					"state":         "checking",
					"launcherPhase": "held",
					"request":       map[string]any{"id": "upr_aaaaaaaaaaaaaaaaaaaaaaaaaa", "kind": "upgrade", "version": "0.60.0"},
				})
			default:
				_ = json.NewEncoder(w).Encode(map[string]any{
					"state":   "done",
					"request": map[string]any{"id": "upr_aaaaaaaaaaaaaaaaaaaaaaaaaa", "kind": "upgrade", "version": "0.60.0"},
				})
			}
		default:
			t.Errorf("unexpected %s %s", r.Method, r.URL.Path)
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	code, out, errs := runUpgrade(t, MapEnv{"VARLATCH_TOKEN": "test-bearer-token"}, "--remote", "--server", srv.URL)
	if code != ExitOK {
		t.Fatalf("exit %d\nstdout:\n%s\nstderr:\n%s", code, out, errs)
	}
	if !strings.Contains(errs, "/approve/apr_test123") {
		t.Errorf("stderr did not print approval URL:\n%s", errs)
	}
	for _, want := range []string{
		"Upgrade request upr_aaaaaaaaaaaaaaaaaaaaaaaaaa filed: 0.59.0 -> 0.60.0",
		"Phase: release verified; taking pre-flight backup",
		"Server is restarting; waiting for it to come back...",
		"Phase: verifying new release health",
		"Upgrade to 0.60.0 complete.",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("stdout missing %q:\n%s", want, out)
		}
	}
	if gotBody["kind"] != "upgrade" || gotBody["version"] != "0.60.0" {
		t.Errorf("unexpected POST body: %#v", gotBody)
	}
}

func TestUpgradeRemoteRollbackAndUndoneAndAssisted(t *testing.T) {
	origPoll := remoteUpgradePollInterval
	origID := remoteUpgradeNewRequestID
	remoteUpgradePollInterval = 5 * time.Millisecond
	remoteUpgradeNewRequestID = func() (string, error) { return "upr_bbbbbbbbbbbbbbbbbbbbbbbbbb", nil }
	defer func() {
		remoteUpgradePollInterval = origPoll
		remoteUpgradeNewRequestID = origID
	}()

	t.Run("rollback succeeds and sends kind=rollback without version", func(t *testing.T) {
		var gotBody map[string]any
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			switch {
			case r.Method == "GET" && r.URL.Path == "/v1/installation/release":
				_ = json.NewEncoder(w).Encode(map[string]any{
					"deployment":   "image",
					"launcherMode": "managed",
					"running":      "0.60.0",
					"launcher": map[string]any{
						"mode":     "managed",
						"version":  "0.59.0",
						"signed":   true,
						"current":  "0.60.0",
						"previous": "0.59.0",
						"undone":   []string{},
						"warnings": []string{},
					},
				})
			case r.Method == "POST" && r.URL.Path == "/v1/installation/upgrade-request":
				_ = json.NewDecoder(r.Body).Decode(&gotBody)
				w.WriteHeader(http.StatusCreated)
				_ = json.NewEncoder(w).Encode(map[string]any{
					"state":   "done",
					"request": map[string]any{"id": "upr_bbbbbbbbbbbbbbbbbbbbbbbbbb", "kind": "rollback", "version": "0.59.0"},
				})
			default:
				w.WriteHeader(http.StatusNotFound)
			}
		}))
		defer srv.Close()

		code, out, errs := runUpgrade(t, MapEnv{"VARLATCH_TOKEN": "test-bearer-token"}, "--remote", "--rollback", "--server", srv.URL)
		if code != ExitOK {
			t.Fatalf("exit %d\nstdout:\n%s\nstderr:\n%s", code, out, errs)
		}
		if gotBody["kind"] != "rollback" {
			t.Errorf("kind = %v, want rollback", gotBody["kind"])
		}
		if _, hasVersion := gotBody["version"]; hasVersion {
			t.Errorf("rollback POST unexpectedly included version: %#v", gotBody)
		}
		if !strings.Contains(out, "Rollback to 0.59.0 complete.") {
			t.Errorf("stdout: %s", out)
		}
	})

	t.Run("undone exits 1 with reasonDetail and snapshot", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			switch {
			case r.Method == "GET" && r.URL.Path == "/v1/installation/release":
				_ = json.NewEncoder(w).Encode(map[string]any{
					"deployment":   "image",
					"launcherMode": "managed",
					"running":      "0.59.0",
				})
			case r.Method == "POST" && r.URL.Path == "/v1/installation/upgrade-request":
				w.WriteHeader(http.StatusCreated)
				_ = json.NewEncoder(w).Encode(map[string]any{
					"state":             "undone",
					"reason":            "health",
					"reasonDetail":      "child failed /healthz",
					"snapshotArchiveId": "arc_snap1",
					"request":           map[string]any{"id": "upr_bbbbbbbbbbbbbbbbbbbbbbbbbb", "kind": "upgrade", "version": "0.60.0"},
				})
			}
		}))
		defer srv.Close()

		code, _, errs := runUpgrade(t, MapEnv{"VARLATCH_TOKEN": "test-bearer-token"}, "--remote", "0.60.0", "--server", srv.URL)
		if code != ExitFailure || !strings.Contains(errs, "was undone by the launcher") || !strings.Contains(errs, "child failed /healthz") || !strings.Contains(errs, "arc_snap1") {
			t.Fatalf("undone: exit %d, stderr %q", code, errs)
		}
	})

	t.Run("pinned container is refused clearly", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"deployment":   "image",
				"launcherMode": "pinned",
				"running":      "0.59.0",
			})
		}))
		defer srv.Close()

		code, _, errs := runUpgrade(t, MapEnv{"VARLATCH_TOKEN": "test-bearer-token"}, "--remote", "0.60.0", "--server", srv.URL)
		if code != ExitFailure || !strings.Contains(errs, "pinned mode") {
			t.Fatalf("pinned: exit %d, stderr %q", code, errs)
		}
	})

	t.Run("assisted mode prints rerun command with approval and request-id", func(t *testing.T) {
		var srv *httptest.Server
		srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			switch {
			case r.Method == "GET" && r.URL.Path == "/v1/installation/release":
				_ = json.NewEncoder(w).Encode(map[string]any{
					"deployment":   "image",
					"launcherMode": "managed",
					"running":      "0.59.0",
				})
			case r.Method == "POST" && r.URL.Path == "/v1/installation/upgrade-request":
				w.WriteHeader(http.StatusForbidden)
				_ = json.NewEncoder(w).Encode(map[string]any{
					"error": map[string]any{
						"code":    "STEP_UP_REQUIRED",
						"message": "Passkey approval required",
						"details": map[string]any{
							"approval": map[string]any{
								"id":        "apr_assist1",
								"state":     "pending",
								"url":       srv.URL + "/approve/apr_assist1",
								"interval":  5,
								"expiresAt": time.Now().Add(5 * time.Minute).UTC().Format(time.RFC3339),
								"summary":   map[string]any{"title": "Upgrade Varlatch to 0.60.0", "changes": []any{}},
							},
						},
					},
				})
			}
		}))
		defer srv.Close()

		var stdout, stderr bytes.Buffer
		env := MapEnv{
			"HOME":                t.TempDir(),
			"VARLATCH_CONFIG_DIR": t.TempDir(),
			"VARLATCH_TOKEN":      "test-bearer-token",
		}
		code := Main([]string{"--assisted", "upgrade", "--remote", "0.60.0", "--server", srv.URL}, env, IO{Stdin: strings.NewReader(""), Stdout: &stdout, Stderr: &stderr})
		errs := stderr.String()
		if code != ExitTempfail {
			t.Fatalf("assisted exit %d, want %d; stderr:\n%s", code, ExitTempfail, errs)
		}
		if !strings.Contains(errs, "--approval apr_assist1") || !strings.Contains(errs, "--request-id upr_bbbbbbbbbbbbbbbbbbbbbbbbbb") {
			t.Errorf("assisted rerun missing --approval or --request-id:\n%s", errs)
		}
	})

	t.Run("irreversible upgrade triggers second passkey approval after backup and surfaces warning", func(t *testing.T) {
		var confirmCalls atomic.Int32
		var getCalls atomic.Int32
		var srv *httptest.Server
		srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			switch {
			case r.Method == "GET" && r.URL.Path == "/v1/installation/release":
				_ = json.NewEncoder(w).Encode(map[string]any{
					"deployment":   "image",
					"launcherMode": "managed",
					"running":      "0.59.0",
					"latest":       map[string]any{"version": "0.60.0", "checkedAt": "2026-12-08T10:00:00Z"},
					"rollbackSafe": false,
					"launcher": map[string]any{
						"mode":    "managed",
						"version": "0.59.0",
						"signed":  true,
						"current": "0.59.0",
						"accept":  map[string]any{"version": "0.60.0", "valid": true, "used": false},
					},
				})
			case r.Method == "POST" && r.URL.Path == "/v1/installation/upgrade-request":
				w.WriteHeader(http.StatusCreated)
				_ = json.NewEncoder(w).Encode(map[string]any{
					"state":   "waiting",
					"class":   "irreversible",
					"request": map[string]any{"id": "upr_bbbbbbbbbbbbbbbbbbbbbbbbbb", "kind": "upgrade", "version": "0.60.0"},
				})
			case r.Method == "GET" && r.URL.Path == "/v1/installation/upgrade-request":
				switch getCalls.Add(1) {
				case 1:
					_ = json.NewEncoder(w).Encode(map[string]any{
						"state":         "awaiting-approval",
						"launcherPhase": "awaiting-approval",
						"operationId":   "op_irr_cli",
						"class":         "irreversible",
						"fromDigest":    strings.Repeat("a", 64),
						"toDigest":      strings.Repeat("b", 64),
						"request":       map[string]any{"id": "upr_bbbbbbbbbbbbbbbbbbbbbbbbbb", "kind": "upgrade", "version": "0.60.0"},
					})
				default:
					_ = json.NewEncoder(w).Encode(map[string]any{
						"state":   "done",
						"class":   "irreversible",
						"warning": "Root KEK warning: rotated past schema 10",
						"request": map[string]any{"id": "upr_bbbbbbbbbbbbbbbbbbbbbbbbbb", "kind": "upgrade", "version": "0.60.0"},
					})
				}
			case r.Method == "POST" && r.URL.Path == "/v1/installation/upgrade-request/upr_bbbbbbbbbbbbbbbbbbbbbbbbbb/confirm":
				n := confirmCalls.Add(1)
				if r.Header.Get("Varlatch-Approval") == "" {
					w.WriteHeader(http.StatusForbidden)
					_ = json.NewEncoder(w).Encode(map[string]any{
						"error": map[string]any{
							"code":    "STEP_UP_REQUIRED",
							"message": "Second passkey approval required",
							"details": map[string]any{
								"approval": map[string]any{
									"id":        "apr_second_1",
									"state":     "pending",
									"url":       srv.URL + "/approve/apr_second_1",
									"interval":  0.01,
									"expiresAt": time.Now().Add(5 * time.Minute).UTC().Format(time.RFC3339),
									"summary":   map[string]any{"title": "Confirm irreversible upgrade", "changes": []any{}},
								},
							},
						},
					})
					return
				}
				if n < 2 || r.Header.Get("Varlatch-Approval") != "apr_second_1" {
					t.Errorf("unexpected second approval header %q on call %d", r.Header.Get("Varlatch-Approval"), n)
				}
				_ = json.NewEncoder(w).Encode(map[string]any{
					"state":         "awaiting-approval",
					"launcherPhase": "awaiting-approval",
					"operationId":   "op_irr_cli",
					"request":       map[string]any{"id": "upr_bbbbbbbbbbbbbbbbbbbbbbbbbb", "kind": "upgrade", "version": "0.60.0"},
				})
			case r.Method == "GET" && r.URL.Path == "/v1/me/approvals/apr_second_1":
				_ = json.NewEncoder(w).Encode(map[string]any{
					"id":        "apr_second_1",
					"state":     "approved",
					"expiresAt": time.Now().Add(5 * time.Minute).UTC().Format(time.RFC3339),
				})
			default:
				t.Errorf("unexpected %s %s", r.Method, r.URL.Path)
				w.WriteHeader(http.StatusNotFound)
			}
		}))
		defer srv.Close()

		code, out, errs := runUpgrade(t, MapEnv{"VARLATCH_TOKEN": "test-bearer-token"}, "--remote", "0.60.0", "--server", srv.URL)
		if code != ExitOK {
			t.Fatalf("exit %d\nstdout:\n%s\nstderr:\n%s", code, out, errs)
		}
		for _, want := range []string{
			"Going back means restoring the backup taken during this upgrade; every change after it would be lost.",
			"op_irr_cli",
			"Second approval confirmed",
			"Upgrade to 0.60.0 complete.",
		} {
			if !strings.Contains(out, want) {
				t.Errorf("stdout missing %q:\n%s", want, out)
			}
		}
		if !strings.Contains(errs, "/approve/apr_second_1") {
			t.Errorf("stderr missing second approval URL:\n%s", errs)
		}
		if !strings.Contains(errs, "Root KEK warning") {
			t.Errorf("stderr missing Root KEK warning:\n%s", errs)
		}
	})

	t.Run("rollback refusal displays snapshot archive id, SHA-256, and path", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			switch {
			case r.Method == "GET" && r.URL.Path == "/v1/installation/release":
				_ = json.NewEncoder(w).Encode(map[string]any{
					"deployment":   "image",
					"launcherMode": "managed",
					"running":      "0.60.0",
					"launcher":     map[string]any{"mode": "managed", "current": "0.60.0", "previous": "0.59.0"},
				})
			case r.Method == "POST" && r.URL.Path == "/v1/installation/upgrade-request":
				w.WriteHeader(http.StatusCreated)
				_ = json.NewEncoder(w).Encode(map[string]any{
					"state":             "refused",
					"reason":            "rollback-refused",
					"reasonDetail":      "fast-path rollback refused; stop the container, run docker run ... admin backup restore --in /var/lib/varlatch-runtime/snapshots/op_1/snapshot.vltbak, then varlatchd admin restore resume",
					"snapshotArchiveId": "arc_snap_rb",
					"snapshotSha256":    strings.Repeat("d", 64),
					"snapshotPath":      "snapshots/op_1/snapshot.vltbak",
					"request":           map[string]any{"id": "upr_bbbbbbbbbbbbbbbbbbbbbbbbbb", "kind": "rollback", "version": "0.59.0"},
				})
			}
		}))
		defer srv.Close()

		code, _, errs := runUpgrade(t, MapEnv{"VARLATCH_TOKEN": "test-bearer-token"}, "--remote", "--rollback", "--server", srv.URL)
		if code != ExitFailure {
			t.Fatalf("expected failure, got %d", code)
		}
		for _, want := range []string{"arc_snap_rb", strings.Repeat("d", 64), "snapshots/op_1/snapshot.vltbak", "admin backup restore --in", "admin restore resume"} {
			if !strings.Contains(errs, want) {
				t.Errorf("stderr missing %q:\n%s", want, errs)
			}
		}
	})
}

func TestUpgradeRemoteFromDirAndL5Guidance(t *testing.T) {
	origPoll := remoteUpgradePollInterval
	origID := remoteUpgradeNewRequestID
	remoteUpgradePollInterval = 5 * time.Millisecond
	remoteUpgradeNewRequestID = func() (string, error) { return "upr_cccccccccccccccccccccccccc", nil }
	defer func() {
		remoteUpgradePollInterval = origPoll
		remoteUpgradeNewRequestID = origID
	}()

	makeDir := func(t *testing.T, ver, minLauncher string, withTUF bool) (string, string) {
		t.Helper()
		dir := t.TempDir()
		decl := release.Declaration{
			SchemaVersion:      18,
			CompatibleFrom:     18,
			RollbackSafe:       true,
			Previous:           &release.Previous{Version: "0.60.0", SchemaVersion: 18},
			EndsRollbackWindow: true,
		}
		if minLauncher != "" {
			ml := minLauncher
			decl.MinimumLauncher = &ml
		}
		m, err := release.NewManifestV3(ver, decl)
		if err != nil {
			t.Fatal(err)
		}
		mb, err := m.Bytes()
		if err != nil {
			t.Fatal(err)
		}
		vd := []byte("#!/bin/sh\necho varlatchd\n")
		vl := []byte("#!/bin/sh\necho varlatch\n")
		h := func(b []byte) string { s := sha256.Sum256(b); return hex.EncodeToString(s[:]) }
		sums := h(mb) + "  release.json\n" +
			h(vd) + "  varlatchd-" + ver + "-linux-amd64\n" +
			h(vl) + "  varlatch-" + ver + "-linux-amd64\n"
		write := func(rel string, data []byte) {
			p := filepath.Join(dir, rel)
			if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(p, data, 0o600); err != nil {
				t.Fatal(err)
			}
		}
		write("release.json", mb)
		write("varlatchd-"+ver+"-linux-amd64", vd)
		write("varlatch-"+ver+"-linux-amd64", vl)
		write("SHA256SUMS", []byte(sums))
		write("UNSIGNED", []byte("dev\n"))
		write("varlatchd-image.txt", []byte("ghcr.io/varlatch/varlatchd:"+ver+"@sha256:"+strings.Repeat("1", 64)+"\n"))
		if withTUF {
			write("tuf/2.root.json", []byte(`{"signed":{}}`))
			write("tuf/timestamp.json", []byte(`{"signed":{}}`))
		}
		return dir, h([]byte(sums))
	}

	t.Run("from_dir_step_up_streams_release_and_tuf", func(t *testing.T) {
		dir, wantSumsHex := makeDir(t, "0.61.0", "0.60.0", true)
		var uploadCalls atomic.Int32
		var gotParts []string
		var srv *httptest.Server
		srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			switch {
			case r.Method == "GET" && r.URL.Path == "/v1/installation/release":
				_ = json.NewEncoder(w).Encode(map[string]any{
					"deployment":           "image",
					"launcherMode":         "managed",
					"running":              "0.60.0",
					"outboundGitHubDenied": true,
					"launcher":             map[string]any{"mode": "managed", "version": "0.60.0", "arch": "amd64", "current": "0.60.0"},
				})
			case r.Method == "POST" && r.URL.Path == "/v1/installation/upgrade-request/upload":
				n := uploadCalls.Add(1)
				if got := r.URL.Query().Get("sumsSha256"); got != wantSumsHex {
					t.Errorf("sumsSha256 = %q, want %q", got, wantSumsHex)
				}
				if got := r.URL.Query().Get("version"); got != "0.61.0" {
					t.Errorf("version = %q, want 0.61.0", got)
				}
				mr, err := r.MultipartReader()
				if err != nil {
					t.Fatalf("MultipartReader: %v", err)
				}
				var names []string
				for {
					p, perr := mr.NextPart()
					if perr == io.EOF {
						break
					}
					if perr != nil {
						t.Fatalf("NextPart: %v", perr)
					}
					names = append(names, p.FormName())
					_, _ = io.Copy(io.Discard, p)
					_ = p.Close()
				}
				if r.Header.Get("Varlatch-Approval") == "" {
					if len(names) != 0 {
						t.Errorf("step-up preflight call must not upload files, got %v", names)
					}
					w.WriteHeader(http.StatusForbidden)
					_ = json.NewEncoder(w).Encode(map[string]any{
						"error": map[string]any{
							"code":    "STEP_UP_REQUIRED",
							"message": "Passkey approval required",
							"details": map[string]any{
								"approval": map[string]any{
									"id":        "apr_up1",
									"state":     "pending",
									"url":       srv.URL + "/approve/apr_up1",
									"interval":  0.01,
									"expiresAt": time.Now().Add(5 * time.Minute).UTC().Format(time.RFC3339),
									"summary":   map[string]any{"title": "Upload and upgrade Varlatch from 0.60.0 to 0.61.0", "changes": []any{}},
								},
							},
						},
					})
					return
				}
				if n < 2 || r.Header.Get("Varlatch-Approval") != "apr_up1" {
					t.Errorf("unexpected approval %q on call %d", r.Header.Get("Varlatch-Approval"), n)
				}
				gotParts = names
				w.WriteHeader(http.StatusCreated)
				_ = json.NewEncoder(w).Encode(map[string]any{
					"state":   "done",
					"request": map[string]any{"id": "upr_cccccccccccccccccccccccccc", "kind": "upgrade", "version": "0.61.0"},
				})
			case r.Method == "GET" && r.URL.Path == "/v1/me/approvals/apr_up1":
				_ = json.NewEncoder(w).Encode(map[string]any{"id": "apr_up1", "state": "approved"})
			case r.Method == "GET" && r.URL.Path == "/v1/installation/upgrade-request":
				_ = json.NewEncoder(w).Encode(map[string]any{
					"state":   "done",
					"request": map[string]any{"id": "upr_cccccccccccccccccccccccccc", "kind": "upgrade", "version": "0.61.0"},
				})
			}
		}))
		defer srv.Close()

		code, out, errs := runUpgrade(t, MapEnv{"VARLATCH_TOKEN": "test-bearer-token"}, "--remote", "--from-dir", dir, "--server", srv.URL)
		if code != ExitOK {
			t.Fatalf("from-dir upload exited %d\nstdout:\n%s\nstderr:\n%s", code, out, errs)
		}
		if uploadCalls.Load() != 2 {
			t.Fatalf("expected 2 upload calls (step-up + upload), got %d", uploadCalls.Load())
		}
		joined := strings.Join(gotParts, ",")
		for _, want := range []string{"SHA256SUMS", "UNSIGNED", "release.json", "varlatchd-0.61.0-linux-amd64", "varlatch-0.61.0-linux-amd64", "tuf/2.root.json", "tuf/timestamp.json"} {
			if !strings.Contains(joined, want) {
				t.Errorf("missing uploaded part %q in %v", want, gotParts)
			}
		}
	})

	t.Run("from_dir_refuses_minimum_launcher_with_digest_hint", func(t *testing.T) {
		dir, _ := makeDir(t, "0.61.0", "0.61.0", false)
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"deployment":   "image",
				"launcherMode": "managed",
				"running":      "0.60.0",
				"launcher":     map[string]any{"mode": "managed", "version": "0.60.0", "arch": "amd64", "current": "0.60.0"},
			})
		}))
		defer srv.Close()

		code, _, errs := runUpgrade(t, MapEnv{"VARLATCH_TOKEN": "test-bearer-token"}, "--remote", "--from-dir", dir, "--server", srv.URL)
		if code != ExitFailure || !strings.Contains(errs, "update the image") || !strings.Contains(errs, "sha256:"+strings.Repeat("1", 64)) {
			t.Fatalf("expected update the image + digest hint, got code=%d stderr=%q", code, errs)
		}
	})

	t.Run("outbound_github_denied_points_to_from_dir", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"deployment":           "image",
				"launcherMode":         "managed",
				"running":              "0.60.0",
				"outboundGitHubDenied": true,
				"launcher":             map[string]any{"mode": "managed", "version": "0.60.0", "arch": "amd64", "current": "0.60.0"},
			})
		}))
		defer srv.Close()

		code, _, errs := runUpgrade(t, MapEnv{"VARLATCH_TOKEN": "test-bearer-token"}, "--remote", "--server", srv.URL)
		if code != ExitFailure || !strings.Contains(errs, "--from-dir") {
			t.Fatalf("expected --from-dir guidance when outbound GitHub is denied, got code=%d stderr=%q", code, errs)
		}
	})
}
