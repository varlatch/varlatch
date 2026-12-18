// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/varlatch/varlatch/go/cmd/varlatch/internal/clientctx"
	"github.com/varlatch/varlatch/go/cmd/varlatch/internal/credseal/credsealtest"
	"github.com/varlatch/varlatch/go/cmd/varlatch/internal/remoterenewal"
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
