// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/varlatch/varlatch/go/cmd/varlatch/internal/clientctx"
	"github.com/varlatch/varlatch/go/cmd/varlatch/internal/credseal"
	"github.com/varlatch/varlatch/go/cmd/varlatch/internal/credseal/credsealtest"
	"github.com/varlatch/varlatch/go/cmd/varlatch/internal/remoterenewal"
	"github.com/varlatch/varlatch/go/lib/jsjson"
)

// bearerFake answers the requests of whoami, login and logout, and keeps
// each with the bearer that made it.
type bearerFake struct {
	*httptest.Server
	mu    sync.Mutex
	calls []string
}

func newBearerFake(t *testing.T) *bearerFake {
	s := &bearerFake{}
	s.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		s.mu.Lock()
		s.calls = append(s.calls, req.Method+" "+req.URL.Path+" "+strings.TrimPrefix(req.Header.Get("Authorization"), "Bearer "))
		s.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		switch {
		case req.Method == "DELETE":
			w.WriteHeader(http.StatusNoContent)
		case req.URL.Path == "/v1/meta":
			_, _ = w.Write([]byte(`{"installationId":"inst_test","apiMajor":1,"serverVersion":"0.60.0","capabilities":["identity.whoami"]}`))
		case req.URL.Path == "/v1/me":
			_, _ = w.Write([]byte(`{"identity":{"id":"id_1","name":"Ada","kind":"person"},"organization":{"id":"org_1","name":"Acme"},"credential":{"id":"cred_1","name":"laptop"}}`))
		default:
			_, _ = w.Write([]byte(`{"items":[]}`))
		}
	}))
	t.Cleanup(s.Close)
	return s
}

// made is whether a request was made with the bearer.
func (s *bearerFake) made(request, bearer string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Contains(s.calls, request+" "+bearer)
}

func (s *bearerFake) count() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.calls)
}

func (f *rrFixture) protect(t *testing.T) {
	t.Helper()
	if err := clientctx.EnableProtection(f.env); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(f.stored(t), f.token) {
		t.Fatal("the token is stored in plain")
	}
}

// TestProtectedCommands: with the stored sign-in sealed, commands use it,
// a new sign-in is stored sealed and the one it replaced is revoked, and
// logout revokes.
func TestProtectedCommands(t *testing.T) {
	credsealtest.Use(t)
	srv := newBearerFake(t)
	f := newRRFixture(t, srv.URL, remoterenewal.SignInBrowser)
	f.protect(t)
	if code, out, errs := f.run(t, "whoami", "--server", srv.URL); code != ExitOK || !srv.made("GET /v1/me", f.token) {
		t.Fatalf("whoami: %d %s %s", code, out, errs)
	}

	next := rrToken(t)
	var stdout, stderr strings.Builder
	if code := Main([]string{"login", "--server", srv.URL, "--token-stdin"}, f.env, IO{Stdin: strings.NewReader(next), Stdout: &stdout, Stderr: &stderr}); code != ExitOK {
		t.Fatalf("login: %d %s %s", code, &stdout, &stderr)
	}
	if strings.Contains(f.stored(t), next) {
		t.Error("the new sign-in is stored in plain")
	}
	if !srv.made("DELETE /v1/me/credentials/cred_1", f.token) {
		t.Errorf("the replaced credential was not revoked: %s%s", &stdout, &stderr)
	}

	f = newRRFixture(t, srv.URL, remoterenewal.SignInBrowser)
	f.protect(t)
	if code, out, errs := f.run(t, "logout", "--server", srv.URL); code != ExitOK || !srv.made("DELETE /v1/me/credentials/cred_1", f.token) {
		t.Errorf("logout: %d %s %s", code, out, errs)
	}
	if strings.Contains(f.stored(t), "sealedToken") {
		t.Error("logout left the entry")
	}
}

// TestProtectedKeyUnusable: while the key cannot be used, commands that
// need the sign-in exit 77 and say so, without a request and without
// changing the store; status still lists it.
func TestProtectedKeyUnusable(t *testing.T) {
	credsealtest.Use(t)
	srv := newBearerFake(t)
	f := newRRFixture(t, srv.URL, remoterenewal.SignInBrowser)
	f.enroll(t)
	f.protect(t)
	before := f.stored(t)
	credsealtest.Use(t).Err = errors.New("locked")
	for _, args := range [][]string{{"whoami", "--server", srv.URL}, {"logout", "--server", srv.URL}, {"session", "cleanup"}, {"session", "renew", "--remote"}} {
		code, out, errs := f.run(t, args...)
		if code != ExitDenied || strings.Count(errs, "their key cannot be used now (locked)") != 1 || out != "" {
			t.Errorf("%v: %d %q %q", args, code, out, errs)
		}
	}
	code, out, errs := f.run(t, "status", "--json", "--probe")
	if code != ExitOK {
		t.Fatalf("status: %d %s", code, errs)
	}
	servers, _ := jsonDoc(t, out)["servers"].([]any)
	if len(servers) != 1 {
		t.Fatalf("status: %s", out)
	}
	entry := servers[0].(map[string]any)
	if probe, _ := entry["probe"].(map[string]any); entry["credentialId"] != "cred_1" || probe["state"] != "unreachable" {
		t.Errorf("status: %v", entry)
	}
	if srv.count() != 0 {
		t.Errorf("requests were made: %v", srv.calls)
	}
	if f.stored(t) != before {
		t.Error("the store changed")
	}
}

// protectionOf is status --json's credentialProtection state, "" when it is
// left out.
func protectionOf(t *testing.T, f *rrFixture) string {
	t.Helper()
	code, out, errs := f.run(t, "status", "--json")
	if code != ExitOK {
		t.Fatalf("status: %d %s", code, errs)
	}
	p, ok := jsonDoc(t, out)["credentialProtection"]
	if !ok {
		return ""
	}
	return p.(map[string]any)["state"].(string)
}

// TestSessionProtection turns protection on and off with the commands.
func TestSessionProtection(t *testing.T) {
	credsealtest.Use(t)
	f := newRRFixture(t, "https://one.example", remoterenewal.SignInBrowser)
	before := f.stored(t)
	if s := protectionOf(t, f); s != "" {
		t.Errorf("off, status says %q", s)
	}
	code, out, errs := f.run(t, "session", "protection", "enable")
	if code != ExitOK || !strings.Contains(out, "Protection is on") || strings.Contains(out, "may never expire") || errs != "" {
		t.Fatalf("enable: %d %q %q", code, out, errs)
	}
	if strings.Contains(f.stored(t), f.token) || protectionOf(t, f) != clientctx.ProtectionOn {
		t.Errorf("not on: %s", protectionOf(t, f))
	}
	if code, out, _ := f.run(t, "session", "protection", "enable", "--json"); code != ExitOK || jsonDoc(t, out)["changed"] != false {
		t.Errorf("enable again: %d %s", code, out)
	}
	if code, _, errs := f.run(t, "session", "protection", "reset"); code != ExitFailure || !strings.Contains(errs, "nothing was removed") {
		t.Errorf("reset while the key works: %d %q", code, errs)
	}
	if code, out, errs := f.run(t, "session", "protection", "disable"); code != ExitOK || !strings.Contains(out, "Protection is off") {
		t.Errorf("disable: %d %q %q", code, out, errs)
	}
	if !strings.Contains(f.stored(t), f.token) || protectionOf(t, f) != "" {
		t.Errorf("not off: was %s, is %s", before, f.stored(t))
	}

	// A credential that may never expire, and one an older CLI stored since.
	if err := clientctx.SaveCredential("https://two.example", jsjson.Object{{Key: "token", Value: rrToken(t)}}, f.env); err != nil {
		t.Fatal(err)
	}
	old := f.stored(t)
	if code, out, _ := f.run(t, "session", "protection", "enable"); code != ExitOK || !strings.Contains(out, "The credential for https://two.example may never expire") {
		t.Errorf("enable: %d %q", code, out)
	}
	if err := os.WriteFile(filepath.Join(f.config, "credentials.json"), []byte(old), 0o600); err != nil {
		t.Fatal(err)
	}
	if code, _, errs := f.run(t, "status"); code != ExitOK || !strings.Contains(errs, "still in plain text") || protectionOf(t, f) != clientctx.ProtectionIncomplete {
		t.Errorf("status after an older CLI: %d %q", code, errs)
	}
}

// TestSessionProtectionRefused: without a key store, or a key, the commands
// change nothing and exit 78; inside an agent-safe run too.
func TestSessionProtectionRefused(t *testing.T) {
	m := credsealtest.Use(t)
	f := newRRFixture(t, "https://one.example", remoterenewal.SignInBrowser)
	before := f.stored(t)
	refused := func(what string, args ...string) {
		t.Helper()
		if code, out, errs := f.run(t, append([]string{"session", "protection"}, args...)...); code != ExitConfig || out != "" || !strings.Contains(errs, "Nothing was") {
			t.Errorf("%s, %v: %d %q %q", what, args, code, out, errs)
		}
	}
	m.Err = errors.New("no chip")
	refused("no key", "enable")
	credseal.Machine = nil
	for _, sub := range []string{"enable", "disable", "reset"} {
		refused("no key store", sub)
	}
	f.env["VARLATCH_AGENT_RUN"] = "run_1"
	refused("agent-safe run", "enable")
	if f.stored(t) != before {
		t.Error("the store changed")
	}
	if files, _ := os.ReadDir(f.config); slices.ContainsFunc(files, func(e os.DirEntry) bool { return e.Name() == "credential-protection.json" }) {
		t.Error("a key file was written")
	}
}

// TestProtectionOnAnotherMachine is a copied directory: nothing opens, a
// sign-in is refused before it starts, logout removes only here, and reset
// starts over with protection on.
func TestProtectionOnAnotherMachine(t *testing.T) {
	credsealtest.Use(t)
	srv := newBearerFake(t)
	f := newRRFixture(t, srv.URL, remoterenewal.SignInBrowser)
	f.enroll(t)
	f.protect(t)
	copied := func() {
		t.Helper()
		credsealtest.Use(t)
		for _, args := range [][]string{{"whoami", "--server", srv.URL}, {"login", "--server", srv.URL}, {"login", "--server", srv.URL, "--start"}, {"session", "protection", "enable"}} {
			if code, out, errs := f.run(t, args...); code != ExitDenied || !strings.Contains(errs, "varlatch session protection reset") || out != "" {
				t.Errorf("%v: %d %q %q", args, code, out, errs)
			}
		}
		if s := protectionOf(t, f); s != clientctx.ProtectionUnavailable {
			t.Errorf("status says %q", s)
		}
	}
	copied()
	before := f.stored(t)
	code, out, errs := f.run(t, "session", "protection", "reset", "--json")
	doc := map[string]any{}
	if code == ExitOK {
		doc = jsonDoc(t, out)
	}
	if removed, _ := doc["removed"].([]any); len(removed) != 1 || f.files().Exists() || protectionOf(t, f) != clientctx.ProtectionOn {
		t.Errorf("reset: %d %q %q", code, out, errs)
	}

	f = newRRFixture(t, srv.URL, remoterenewal.SignInBrowser)
	f.protect(t)
	copied()
	if code, out, errs := f.run(t, "logout", "--server", srv.URL); code != ExitOK || !strings.Contains(out, "removed locally, not revoked") || strings.Contains(f.stored(t), "sealedToken") {
		t.Errorf("logout: %d %q %q", code, out, errs)
	}
	if srv.count() != 0 {
		t.Errorf("requests were made: %v", srv.calls)
	}
	if !strings.Contains(before, "sealedToken") {
		t.Error("the copied store was not sealed")
	}
}

// TestProtectionResetNotNow: a key that may work again later is only given
// up with --force.
func TestProtectionResetNotNow(t *testing.T) {
	m := credsealtest.Use(t)
	f := newRRFixture(t, "https://one.example", remoterenewal.SignInBrowser)
	f.protect(t)
	before := f.stored(t)
	machine := *m
	credsealtest.Use(t).Err = errors.New("locked")
	if code, _, errs := f.run(t, "session", "protection", "reset"); code != ExitDenied || !strings.Contains(errs, "--force") || f.stored(t) != before {
		t.Errorf("reset: %d %q", code, errs)
	}
	credseal.Machine = &machine
	if code, _, errs := f.run(t, "session", "protection", "disable"); code != ExitOK {
		t.Errorf("it works again: %d %q", code, errs)
	}
}
