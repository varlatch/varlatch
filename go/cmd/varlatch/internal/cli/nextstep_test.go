// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/varlatch/varlatch/go/cmd/varlatch/internal/remoterenewal"
)

// errorDocument is the one JSON document of a failure.
type errorDocument struct {
	Version int
	Error   struct {
		Code, Message string
		ExitCode      int
		RequestID     *string
		Next          *stepDocument
	}
}

type stepDocument struct {
	Who, Do              string
	URL, Code, ExpiresAt *string
	Run                  *string
}

func errorOf(t *testing.T, out string) errorDocument {
	t.Helper()
	var doc errorDocument
	if err := json.Unmarshal([]byte(out), &doc); err != nil || doc.Version != 1 || doc.Error.Code == "" {
		t.Fatalf("not an error document (%v): %q", err, out)
	}
	return doc
}

const refusedRequest = "req_0b41bbd1-3bac-47e8-8781-3e96e6c0635d"

// refusingServer refuses every session, and says whether one may still ask
// for a renewal.
func refusingServer(t *testing.T, canAsk string) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch req.URL.Path {
		case "/v1/meta":
			_, _ = w.Write([]byte(`{"installationId":"inst_test","capabilities":["identity.whoami"]}`))
		case "/v1/auth/renewals":
			if canAsk == "" {
				w.WriteHeader(http.StatusInternalServerError)
				return
			}
			_, _ = w.Write([]byte(`{"status":"unknown","canAsk":` + canAsk + `}`))
		default:
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"error":{"code":"INVALID_CREDENTIAL","message":"Invalid credential","requestId":"` + refusedRequest + `"}}`))
		}
	}))
	t.Cleanup(srv.Close)
	return srv
}

// expire makes the fixture's stored session an expired one.
func (f *rrFixture) expire(t *testing.T) {
	t.Helper()
	path := filepath.Join(f.config, "credentials.json")
	stored := strings.Replace(f.stored(t), `"expiresAt":"2100-01-01T00:00:00.000Z"`, `"issuedAt":"2026-01-01T00:00:00.000Z","expiresAt":"2026-01-02T00:00:00.000Z"`, 1)
	if err := os.WriteFile(path, []byte(stored), 0o600); err != nil {
		t.Fatal(err)
	}
}

// An expired session gets one piece of advice, never "sign in" and "you
// don't have to sign in" together: every command gives it, org list too.
func TestExpiredSessionGivesOneAdvice(t *testing.T) {
	for _, command := range [][]string{{"whoami"}, {"org", "list"}} {
		for _, tc := range []struct{ name, canAsk, has, hasNot string }{
			{"can ask", "true", "session renew --remote", "varlatch login"},
			{"over", "false", "varlatch login", "session renew"},
			{"no answer", "", "varlatch login", "session renew"},
		} {
			t.Run(command[0]+" "+tc.name, func(t *testing.T) {
				srv := refusingServer(t, tc.canAsk)
				f := newRRFixture(t, srv.URL, remoterenewal.SignInBrowser)
				f.enroll(t)
				f.expire(t)
				code, _, errs := f.run(t, append(command, "--server", srv.URL)...)
				if code != ExitDenied || strings.Count(errs, tc.has) != 1 || strings.Contains(errs, tc.hasNot) {
					t.Fatalf("exit %d, %q", code, errs)
				}
			})
		}
	}
}

// In assisted mode the advice is for the agent: a command that returns at
// once, and never --wait.
func TestAssistedRenewalAdvice(t *testing.T) {
	srv := refusingServer(t, "true")
	f := newRRFixture(t, srv.URL, remoterenewal.SignInBrowser)
	f.enroll(t)
	code, out, errs := f.run(t, "--assisted", "whoami", "--json", "--server", srv.URL)
	run := "varlatch --assisted session renew --remote --json --server " + srv.URL
	if code != ExitDenied || !strings.Contains(errs, run) || strings.Contains(errs, "--wait") || !strings.Contains(errs, "Do not sign in again") {
		t.Fatalf("exit %d, %q", code, errs)
	}
	doc := errorOf(t, out)
	if doc.Error.Code != "INVALID_CREDENTIAL" || doc.Error.ExitCode != ExitDenied || doc.Error.RequestID == nil || *doc.Error.RequestID != refusedRequest {
		t.Fatalf("%+v", doc.Error)
	}
	if n := doc.Error.Next; n == nil || n.Who != "agent" || n.Run == nil || *n.Run != run {
		t.Fatalf("%q", out)
	}
}

// A session that can no longer ask: the sign-in that returns at once, not the
// one that waits for a browser here.
func TestAssistedSignInAdvice(t *testing.T) {
	for _, canAsk := range []string{"false", ""} {
		srv := refusingServer(t, canAsk)
		f := newRRFixture(t, srv.URL, remoterenewal.SignInBrowser)
		f.enroll(t)
		f.expire(t)
		if _, _, errs := f.run(t, "--assisted", "whoami", "--server", srv.URL); strings.Count(errs, " login") != 1 || !strings.Contains(errs, "varlatch --assisted login --start --json --server "+srv.URL) {
			t.Fatalf("canAsk %q: %q", canAsk, errs)
		}
	}
}

func TestErrorDocuments(t *testing.T) {
	f := newRRFixture(t, "https://varlatch.example", remoterenewal.SignInBrowser)
	// A usage error: the problem without the usage text.
	code, out, errs := f.run(t, "whoami", "--json", "--nosuch")
	if doc := errorOf(t, out); code != ExitUsage || doc.Error.Code != "USAGE" || strings.Contains(doc.Error.Message, "Usage:") || doc.Error.Next != nil || !strings.Contains(errs, "Usage:") {
		t.Fatalf("exit %d, %q, %q", code, out, errs)
	}
	// Not signed in there: how to start, without a browser here.
	code, out, _ = f.run(t, "org", "list", "--json", "--server", "https://other.example")
	doc := errorOf(t, out)
	if code != ExitDenied || doc.Error.Code != "NOT_AUTHENTICATED" || doc.Error.Next == nil || *doc.Error.Next.Run != "varlatch login --start --json --server https://other.example" {
		t.Fatalf("exit %d, %q", code, out)
	}
	// A failure that is said on stderr before the command ends.
	for _, c := range []struct {
		args []string
		code int
	}{
		{[]string{"login", "--server", "http://127.0.0.1:1", "--start", "--json"}, ExitUnavailable},
		{[]string{"login", "--server", "http://example.com", "--start", "--json"}, ExitUsage},
		{[]string{"login", "--server", "http://127.0.0.1:1", "--wait", "--json"}, ExitUsage},
	} {
		code, out, errs := f.run(t, c.args...)
		if doc := errorOf(t, out); code != c.code || doc.Error.ExitCode != code || !strings.Contains(errs, strings.SplitN(doc.Error.Message, "\n", 2)[0]) {
			t.Fatalf("%q: exit %d, %q, %q", c.args, code, out, errs)
		}
	}
	// A server whose address holds a password: a place to fill in, never
	// the command for another server.
	_, out, _ = f.run(t, "org", "list", "--json", "--server", "http://u:hunter2pass@other.example")
	if doc := errorOf(t, out); !strings.HasSuffix(*doc.Error.Next.Run, " --server <url>") || strings.Contains(out, "hunter2pass") {
		t.Fatalf("%q", out)
	}
	// Inside an agent-safe run there is no sign-in to start.
	f.env["VARLATCH_AGENT_RUN"] = "run_1"
	_, out, _ = f.run(t, "org", "list", "--json", "--server", "https://other.example")
	if doc := errorOf(t, out); doc.Error.Next != nil {
		t.Fatalf("%q", out)
	}
	delete(f.env, "VARLATCH_AGENT_RUN")
	// Without --json, and where --json means something else: nothing.
	for _, args := range [][]string{{"whoami", "--nosuch"}, {"run", "--nosuch", "--", "x", "--json"}, {"request", "--json"}} {
		if _, out, _ := f.run(t, args...); out != "" {
			t.Fatalf("%q: %q", args, out)
		}
	}
}

// pendingServer takes a renewal request that nobody answers.
func pendingServer(t *testing.T) *rrServer {
	t.Helper()
	srv := newRRServer(t, "ended")
	srv.renewals = true
	return srv
}

// A coding agent's --wait never blocks on a new request: the link comes
// back at once, with what to do with it.
func TestAssistedWaitReturnsTheLink(t *testing.T) {
	srv := pendingServer(t)
	f := newRRFixture(t, srv.URL, remoterenewal.SignInBrowser)
	f.enroll(t)
	began := time.Now()
	code, out, errs := f.run(t, "--assisted", "session", "renew", "--remote", "--wait", "--json", "--server", srv.URL)
	if code != ExitTempfail || time.Since(began) > 30*time.Second {
		t.Fatalf("exit %d after %s, %q %q", code, time.Since(began), out, errs)
	}
	var doc struct {
		Outcome, URL string
		Next         *stepDocument
	}
	if err := json.Unmarshal([]byte(out), &doc); err != nil || doc.Outcome != "pending" || doc.URL == "" || doc.Next == nil ||
		doc.Next.Who != "human" || *doc.Next.URL != doc.URL || !strings.Contains(doc.Next.Do, "Do not sign in again") {
		t.Fatalf("%v %q", err, out)
	}
}

// --timeout ends the wait with 75, the link shown before it, with --json
// too.
func TestWaitTimeout(t *testing.T) {
	srv := pendingServer(t)
	f := newRRFixture(t, srv.URL, remoterenewal.SignInBrowser)
	f.enroll(t)
	code, out, errs := f.run(t, "session", "renew", "--remote", "--wait", "--timeout", "1", "--json", "--server", srv.URL)
	if code != ExitTempfail || !strings.Contains(out, `"outcome": "pending"`) || !strings.Contains(errs, "Waiting for the answer") || !strings.Contains(errs, srv.URL) {
		t.Fatalf("exit %d, %q %q", code, out, errs)
	}
	for _, args := range [][]string{
		{"session", "renew", "--remote", "--timeout", "5"},
		{"session", "renew", "--remote", "--wait", "--timeout", "0"},
		{"session", "renew", "--remote", "--wait", "--timeout", "601"},
		{"session", "remote-renewal", "enable", "--no-wait", "--timeout", "5"},
	} {
		if code, _, errs := f.run(t, args...); code != ExitUsage || !strings.Contains(errs, "--timeout") {
			t.Errorf("%q: exit %d, %q", args, code, errs)
		}
	}
}
