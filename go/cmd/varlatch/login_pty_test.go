// SPDX-License-Identifier: Apache-2.0

//go:build linux || darwin

package main

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// `varlatch login` with no known server, on a real pseudo-terminal: a
// person is asked for the address, a script or a coding agent never is.

const (
	serverQuestion = "Your Varlatch server's address"
	noServerError  = "varlatch login: no server; pass --server <url> the first time"
)

var signInCallback = regexp.MustCompile(`/enroll\?callback=(\S+)\s`)

func TestLoginAsksForTheServer(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/v1/me/credentials/cli":
			_, _ = w.Write([]byte(`{"id":"crd_asked","token":"vlt_cli_askedAAAA","expiresAt":"2099-01-01T00:00:00.000Z"}`))
		case "/v1/meta":
			_, _ = w.Write([]byte(`{"serverVersion":"0.65.0","apiMajor":1,"capabilities":[]}`))
		default:
			_, _ = w.Write([]byte(`{"items":[]}`))
		}
	}))
	t.Cleanup(srv.Close)
	dir, home := t.TempDir(), t.TempDir()
	master, cmd, out, mu := startOnTerminal(t, dir, home, []string{"VARLATCH_NO_BROWSER=1"}, "login")
	// Each answer that cannot work is asked again, and is not repeated.
	for _, c := range []struct{ typed, wrong string }{
		{"", "an address is needed here"},
		{"vault", "must be an origin"},
		{"http://vault.example.com", "must be https"},
		{"https://user:hunter2@vault.example.com", "must be an origin"},
		{"https://vault.example.com/enroll", "must be an origin"},
	} {
		answer(t, master, out, mu, serverQuestion, c.typed+"\r")
		waitFor(t, out, mu, "That does not work: "+c.wrong)
	}
	// As it is stored: in lower case, without the slash.
	answer(t, master, out, mu, serverQuestion, strings.Replace(srv.URL, "http", "HTTP", 1)+"/\r")
	waitFor(t, out, mu, "Complete passkey sign-in in your browser:")
	waitFor(t, out, mu, "/enroll?callback=")
	waitFor(t, out, mu, "\n") // the address's line is whole
	mu.Lock()
	m := signInCallback.FindStringSubmatch(out.String())
	mu.Unlock()
	if m == nil {
		t.Fatalf("no sign-in address in %q", out.String())
	}
	callback, err := url.QueryUnescape(m[1])
	if err != nil {
		t.Fatal(err)
	}
	res, err := http.Post(callback, "application/json", strings.NewReader(`{"token":"handoff"}`))
	if err != nil {
		t.Fatal(err)
	}
	_ = res.Body.Close()
	status, _, shown := finish(t, cmd, out, mu)
	if status != 0 || !strings.Contains(shown, "Logged in to "+srv.URL+" ") {
		t.Fatalf("status %d, terminal %q", status, shown)
	}
	stored, _ := os.ReadFile(filepath.Join(home, "config", "credentials.json"))
	if !strings.Contains(string(stored), `"`+srv.URL+`"`) {
		t.Fatalf("no sign-in stored for %s", srv.URL)
	}
}

func TestLoginInputEndsAtTheQuestion(t *testing.T) {
	master, cmd, out, mu := startOnTerminal(t, t.TempDir(), t.TempDir(), nil, "login")
	answer(t, master, out, mu, serverQuestion, "\x04") // Ctrl-D
	status, _, shown := finish(t, cmd, out, mu)
	if status != 1 || !strings.Contains(shown, "varlatch login: the input ended before an answer") {
		t.Fatalf("status %d, terminal %q", status, shown)
	}
}

// Even on a terminal, a coding agent and every option of a script's keep
// the usage error; an agent-safe run's refusal stays first.
func TestLoginNeverAsksAScript(t *testing.T) {
	for name, c := range map[string]struct {
		env, args []string
		want      string
	}{
		"assisted, by option": {args: []string{"--assisted", "login"}},
		"assisted, by marker": {env: []string{"CLAUDECODE=1"}, args: []string{"login"}},
		"--json":              {args: []string{"login", "--json"}},
		"--token-stdin":       {args: []string{"login", "--token-stdin"}},
		"--token":             {args: []string{"login", "--token", "x"}},
		"an empty --token":    {args: []string{"login", "--token", ""}},
		"--oidc":              {args: []string{"login", "--oidc", "--org", "acme"}},
		"--start":             {args: []string{"login", "--start"}},
		"--wait":              {args: []string{"login", "--wait"}},
		"an agent-safe run":   {env: []string{"VARLATCH_AGENT_RUN=run_1"}, args: []string{"login"}, want: "this command runs inside agent-safe run run_1"},
	} {
		t.Run(name, func(t *testing.T) {
			_, cmd, out, mu := startOnTerminal(t, t.TempDir(), t.TempDir(), c.env, c.args...)
			status, _, shown := finish(t, cmd, out, mu)
			want := c.want
			if want == "" {
				want = noServerError
			}
			if status != 64 || !strings.Contains(shown, want) || strings.Contains(shown, serverQuestion) {
				t.Fatalf("status %d, terminal %q", status, shown)
			}
		})
	}
}

// Without a terminal, or with its output elsewhere, nothing is asked.
func TestLoginWithoutATerminalAsksNothing(t *testing.T) {
	s := newSessionRun(t)
	status, stdout, stderr := s.run("vault.example.com\n", "login")
	if status != 64 || stdout != "" || !strings.HasPrefix(stderr, noServerError) {
		t.Fatalf("status %d, stdout %q, stderr %q", status, stdout, stderr)
	}
}

// A known server is used as before.
func TestLoginWithAKnownServerAsksNothing(t *testing.T) {
	_, cmd, out, mu := startOnTerminal(t, t.TempDir(), t.TempDir(), []string{"VARLATCH_NO_BROWSER=1", "VARLATCH_SERVER=https://vault.example.com"}, "login")
	waitFor(t, out, mu, "https://vault.example.com/enroll?callback=")
	_ = cmd.Process.Kill()
	_, _, shown := finish(t, cmd, out, mu)
	if strings.Contains(shown, serverQuestion) {
		t.Fatalf("asked: %q", shown)
	}
}
