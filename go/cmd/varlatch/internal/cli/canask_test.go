// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/varlatch/varlatch/go/cmd/varlatch/internal/remoterenewal"
)

// A refused session of an enrolled machine: the error stays what it was, and
// the one command that helps follows it. status --json then says it offline.
func TestRefusedSessionSaysWhatHelps(t *testing.T) {
	for _, tc := range []struct{ name, canAsk, command string }{
		{"can still ask", "true", "varlatch session renew --remote --wait --server "},
		{"over", "false", "varlatch login --server "},
	} {
		t.Run(tc.name, func(t *testing.T) {
			created := false
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				switch {
				case req.URL.Path == "/v1/meta":
					_, _ = w.Write([]byte(`{"installationId":"inst_test","capabilities":["identity.whoami"]}`))
				case req.URL.Path == "/v1/auth/renewals":
					created = created || req.Method != "GET"
					_, _ = w.Write([]byte(`{"status":"unknown","canAsk":` + tc.canAsk + `}`))
				default:
					w.WriteHeader(http.StatusUnauthorized)
					_, _ = w.Write([]byte(`{"error":{"code":"INVALID_CREDENTIAL","message":"Invalid credential","requestId":"req_1"}}`))
				}
			}))
			t.Cleanup(srv.Close)
			f := newRRFixture(t, srv.URL, remoterenewal.SignInBrowser)

			// Not enrolled: only the error, as before.
			code, _, before := f.run(t, "whoami", "--server", srv.URL)
			if code != ExitDenied || strings.Contains(before, "This computer") || strings.Contains(before, "on your phone") {
				t.Fatalf("not enrolled: %d %q", code, before)
			}
			f.enroll(t)
			code, out, errs := f.run(t, "whoami", "--server", srv.URL)
			if code != ExitDenied || out != "" || !strings.HasPrefix(errs, before) || !strings.Contains(errs, tc.command+srv.URL) || created {
				t.Fatalf("enrolled: %d %q %q created=%v", code, out, errs, created)
			}
			if rr := remoteRenewalOf(t, f); rr["canAsk"] != (tc.canAsk == "true") || rr["canAskCheckedAt"] == nil {
				t.Fatalf("status: %v", rr)
			}
			// The caller's own token says nothing about this machine's session.
			f.env["VARLATCH_TOKEN"] = rrToken(t)
			if _, _, errs := f.run(t, "whoami", "--server", srv.URL); strings.Contains(errs, "This computer") || strings.Contains(errs, "on your phone") {
				t.Fatalf("with VARLATCH_TOKEN: %q", errs)
			}
		})
	}
}

// A refused request keeps whether asking again can help: a passing rule
// leaves the desktop apps' Ask on phone, a final one takes it away.
func TestRefusedRenewalKeepsCanAsk(t *testing.T) {
	for _, tc := range []struct{ rule, canAsk string }{{"cooldown", "true"}, {"sign-in-again", "false"}} {
		t.Run(tc.rule, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				switch {
				case req.URL.Path == "/v1/meta":
					_, _ = w.Write([]byte(`{"installationId":"inst_test"}`))
				case req.URL.Path == "/v1/auth/renewals" && req.Method == "POST":
					w.WriteHeader(http.StatusForbidden)
					_, _ = w.Write([]byte(`{"error":{"code":"PERMISSION_DENIED","message":"No","requestId":"req_1","details":{"reason":"renewal-refused","rule":"` + tc.rule + `"}}}`))
				case req.URL.Path == "/v1/auth/renewals":
					_, _ = w.Write([]byte(`{"status":"unknown","canAsk":` + tc.canAsk + `}`))
				default:
					http.NotFound(w, req)
				}
			}))
			t.Cleanup(srv.Close)
			f := newRRFixture(t, srv.URL, remoterenewal.SignInBrowser)
			f.enroll(t)
			code, out, errs := f.run(t, "session", "renew", "--remote", "--json", "--server", srv.URL)
			if code != ExitRenewalRefused || !strings.Contains(out, tc.rule) {
				t.Fatalf("renew: %d %q %q", code, out, errs)
			}
			if rr := remoteRenewalOf(t, f); rr["canAsk"] != (tc.canAsk == "true") {
				t.Fatalf("status: %v", rr)
			}
		})
	}
}
