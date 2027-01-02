// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/varlatch/varlatch/go/cmd/varlatch/internal/clientctx"
	"github.com/varlatch/varlatch/go/cmd/varlatch/internal/remoterenewal"
)

// offFake is a server whose remote renewal for the chain can be turned
// off, as varlatchd does it: disable closes the pending request as
// cancelled with the rule disabled, and a create afterwards is refused
// with that rule.
type offFake struct {
	*httptest.Server
	mu       sync.Mutex
	calls    []string
	request  string // "", "pending" or "cancelled"
	disabled bool
}

func newOffFake(t *testing.T) *offFake {
	s := &offFake{}
	s.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		s.mu.Lock()
		defer s.mu.Unlock()
		s.calls = append(s.calls, req.Method+" "+req.URL.Path)
		w.Header().Set("Content-Type", "application/json")
		switch {
		case req.URL.Path == "/v1/meta":
			_, _ = w.Write([]byte(`{"installationId":"inst_test"}`))
		case req.Method == "POST" && req.URL.Path == "/v1/me/credentials/cred_1/remote-renewal/disable":
			s.disabled = true
			if s.request == "pending" {
				s.request = "cancelled"
			}
			w.WriteHeader(http.StatusNoContent)
		case req.Method == "POST" && req.URL.Path == "/v1/auth/renewals" && s.disabled:
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte(`{"error":{"code":"PERMISSION_DENIED","message":"Remote renewal is turned off for this session","requestId":"req_1",` +
				`"details":{"reason":"renewal-refused","rule":"disabled"}}}`))
		case req.URL.Path == "/v1/auth/renewals":
			if req.Method == "POST" && s.request == "" {
				s.request = "pending"
			}
			switch s.request {
			case "":
				_, _ = w.Write([]byte(`{"status":"unknown","canAsk":true}`))
			case "cancelled":
				_, _ = w.Write([]byte(`{"status":"cancelled","id":"rr_1","rule":"disabled"}`))
			default:
				_, _ = w.Write([]byte(`{"status":"pending","id":"rr_1","requestedAt":"2026-12-05T10:00:00.000Z","expiresAt":"2100-01-01T00:00:00.000Z"}`))
			}
		default:
			http.Error(w, "404 Not Found", http.StatusNotFound)
		}
	}))
	t.Cleanup(s.Close)
	return s
}

func (s *offFake) seen() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.calls...)
}

func jsonDoc(t *testing.T, out string) map[string]any {
	t.Helper()
	var doc map[string]any
	if err := json.Unmarshal([]byte(out), &doc); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	return doc
}

func keyDisabledAt(t *testing.T, f *rrFixture) string {
	t.Helper()
	k, err := f.files().Key()
	if err != nil || k == nil {
		t.Fatalf("key: %+v %v", k, err)
	}
	return k.DisabledAt
}

// disable while a request is waiting: the request stays in the journal
// (an approval must stay installable), so status shows it next to
// disabled; the next renew settles it from the server's answer, cancelled
// with the rule disabled (81), and the key stays marked: the renew after
// that is refused here (79) without contacting the server.
func TestDisableWhileARequestWaits(t *testing.T) {
	srv := newOffFake(t)
	f := newRRFixture(t, srv.URL, remoterenewal.SignInBrowser)
	f.enroll(t)
	if code, out, errs := f.run(t, "session", "renew", "--remote", "--server", srv.URL, "--json"); code != ExitOK || jsonDoc(t, out)["outcome"] != "pending" {
		t.Fatalf("renew: %d %s %s", code, out, errs)
	}
	if code, out, errs := f.run(t, "session", "remote-renewal", "disable", "--server", srv.URL); code != ExitOK {
		t.Fatalf("disable: %d %s %s", code, out, errs)
	}
	rr := remoteRenewalOf(t, f)
	if rr["enrolled"] != true || rr["disabled"] != true || rr["pending"] == nil {
		t.Fatalf("after disable: %v", rr)
	}
	code, out, errs := f.run(t, "session", "renew", "--remote", "--server", srv.URL, "--json")
	doc := jsonDoc(t, out)
	if code != ExitRenewalCancelled || doc["outcome"] != "cancelled" || doc["rule"] != "disabled" {
		t.Fatalf("renew after disable: %d %v %q", code, doc, errs)
	}
	if keyDisabledAt(t, f) == "" {
		t.Fatal("the key is no longer marked")
	}
	rr = remoteRenewalOf(t, f)
	if rr["disabled"] != true || rr["pending"] != nil || rr["lastOutcome"] != "cancelled" {
		t.Fatalf("after the request settled: %v", rr)
	}
	calls := len(srv.seen())
	code, out, _ = f.run(t, "session", "renew", "--remote", "--server", srv.URL, "--json")
	if doc := jsonDoc(t, out); code != ExitRenewalRefused || doc["outcome"] != "refused" || doc["rule"] != "disabled" || len(srv.seen()) != calls {
		t.Fatalf("renew once settled: %d %v %v", code, doc, srv.seen()[calls:])
	}
}

// Turned off in the dashboard: the machine learns it from the server's
// refusal (rule disabled) and records it.
func TestDisabledLearnedFromTheServer(t *testing.T) {
	srv := newOffFake(t)
	srv.mu.Lock()
	srv.disabled = true
	srv.mu.Unlock()
	f := newRRFixture(t, srv.URL, remoterenewal.SignInBrowser)
	f.enroll(t)
	if rr := remoteRenewalOf(t, f); rr["disabled"] != nil {
		t.Fatalf("before: %v", rr)
	}
	code, out, _ := f.run(t, "session", "renew", "--remote", "--server", srv.URL, "--json")
	if doc := jsonDoc(t, out); code != ExitRenewalRefused || doc["outcome"] != "refused" || doc["rule"] != "disabled" {
		t.Fatalf("renew: %d %v", code, doc)
	}
	if rr := remoteRenewalOf(t, f); rr["enrolled"] != true || rr["disabled"] != true || rr["lastOutcome"] != "refused" {
		t.Fatalf("after: %v", rr)
	}
	if keyDisabledAt(t, f) == "" {
		t.Fatal("not recorded on the key")
	}
}

// The server turned it off but the machine cannot record it (here a
// journal that does not parse, which the lock's step reads first): the
// error says so and that running disable again is safe.
func TestDisableNotRecorded(t *testing.T) {
	srv := newOffFake(t)
	f := newRRFixture(t, srv.URL, remoterenewal.SignInBrowser)
	f.enroll(t)
	fileKey := clientctx.RenewalFileKey(f.server)
	if err := os.WriteFile(filepath.Join(f.config, "remote-renewal", fileKey+".json"), []byte("not json"), 0o600); err != nil {
		t.Fatal(err)
	}
	code, _, errs := f.run(t, "session", "remote-renewal", "disable", "--server", srv.URL)
	if code != ExitFailure || !strings.Contains(errs, "Remote renewal was turned off on ") ||
		!strings.Contains(errs, "but this machine could not record it") || !strings.Contains(errs, "running varlatch session remote-renewal disable again is safe") {
		t.Fatalf("%d %q", code, errs)
	}
	if !slices.Contains(srv.seen(), "POST /v1/me/credentials/cred_1/remote-renewal/disable") {
		t.Fatalf("the server was not asked: %v", srv.seen())
	}
	if keyDisabledAt(t, f) != "" {
		t.Fatal("recorded anyway")
	}
}
