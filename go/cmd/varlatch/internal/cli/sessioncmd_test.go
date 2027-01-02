// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/varlatch/varlatch/go/cmd/varlatch/internal/clientctx"
	"github.com/varlatch/varlatch/go/cmd/varlatch/internal/remoterenewal"
)

// The commands of remote renewal (ADR-0074) against a fake server: logout
// and session cleanup ending a chain, the refusals before anything is
// sent, and status --json's remoteRenewal.

// rrToken is a token in the CLI's format, made at run time.
func rrToken(t *testing.T) string {
	t.Helper()
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	return "vlt_cli_" + base64.RawURLEncoding.EncodeToString(b)
}

// rrServer is a fake server: the end route answers end (or 404 as a server
// older than the CLI), every call is recorded.
type rrServer struct {
	*httptest.Server
	mu      sync.Mutex
	calls   []string
	bearers [][]string
	end     string
	// renewals answers the renewal routes when set: "" (no request yet),
	// then "pending" after a create and "cancelled" after a cancel.
	renewals bool
	request  string
	proofs   int
}

func newRRServer(t *testing.T, end string) *rrServer {
	s := &rrServer{end: end}
	s.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		s.mu.Lock()
		defer s.mu.Unlock()
		s.calls = append(s.calls, req.Method+" "+req.URL.Path)
		switch {
		case req.Method == "POST" && req.URL.Path == "/v1/me/credentials/cred_1/remote-renewal/disable":
			w.WriteHeader(http.StatusNoContent)
		case req.URL.Path == "/v1/auth/renewal-chains/end" && s.end == "too-old":
			http.Error(w, "404 Not Found", http.StatusNotFound)
		case req.URL.Path == "/v1/auth/renewal-chains/end":
			body, _ := io.ReadAll(req.Body)
			var tokens struct{ Tokens []string }
			_ = json.Unmarshal(body, &tokens)
			s.bearers = append(s.bearers, append([]string{strings.TrimPrefix(req.Header.Get("Authorization"), "Bearer ")}, tokens.Tokens...))
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"status":"` + s.end + `"}`))
		case req.Method == "DELETE" && strings.HasPrefix(req.URL.Path, "/v1/me/credentials/"):
			w.WriteHeader(http.StatusNoContent)
		case s.renewals && req.URL.Path == "/v1/meta":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"installationId":"inst_test"}`))
		case s.renewals && (req.URL.Path == "/v1/auth/renewals" || req.URL.Path == "/v1/auth/renewals/rr_1"):
			if req.Header.Get(remoterenewal.ProofHeader) != "" {
				s.proofs++
			}
			switch {
			case req.Method == "POST" && s.request == "":
				s.request = "pending"
			case req.Method == "DELETE" && s.request == "pending":
				s.request = "cancelled"
			}
			w.Header().Set("Content-Type", "application/json")
			switch s.request {
			case "":
				_, _ = w.Write([]byte(`{"status":"unknown","canAsk":true}`))
			default:
				_, _ = w.Write([]byte(`{"status":"` + s.request + `","id":"rr_1","requestedAt":"2026-12-05T10:00:00.000Z","expiresAt":"2100-01-01T00:00:00.000Z"}`))
			}
		default:
			http.Error(w, "404 Not Found", http.StatusNotFound)
		}
	}))
	t.Cleanup(s.Close)
	return s
}

func (s *rrServer) seen() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.calls...)
}

// rrFixture is a configuration directory with one stored entry.
type rrFixture struct {
	env    MapEnv
	config string
	server string
	token  string
}

func newRRFixture(t *testing.T, server, method string) *rrFixture {
	t.Helper()
	f := &rrFixture{config: t.TempDir(), server: clientctx.StoredServerKey(server), token: rrToken(t)}
	f.env = MapEnv{"HOME": t.TempDir(), "VARLATCH_CONFIG_DIR": f.config}
	entry := map[string]string{"token": f.token, "credentialId": "cred_1", "expiresAt": "2100-01-01T00:00:00.000Z"}
	if method != "" {
		entry["signInMethod"] = method
	}
	data, _ := json.Marshal(map[string]any{"servers": map[string]any{f.server: entry}})
	if err := os.WriteFile(filepath.Join(f.config, "credentials.json"), data, 0o600); err != nil {
		t.Fatal(err)
	}
	return f
}

func (f *rrFixture) run(t *testing.T, args ...string) (int, string, string) {
	t.Helper()
	var stdout, stderr strings.Builder
	code := Main(args, f.env, IO{Stdin: strings.NewReader(""), Stdout: &stdout, Stderr: &stderr})
	return code, stdout.String(), stderr.String()
}

func (f *rrFixture) files() remoterenewal.Files { return remoterenewal.FilesOf(f.env, f.server) }

// enroll writes a confirmed key for the entry, made at run time.
func (f *rrFixture) enroll(t *testing.T) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.files().WriteKey(&remoterenewal.Key{
		CredentialID: "cred_1", EnrollmentOperationID: "op_" + hex.EncodeToString(pub[:8]),
		PublicKey: base64.RawURLEncoding.EncodeToString(pub), PrivateKey: base64.RawURLEncoding.EncodeToString(priv.Seed()),
		ChainID: "chain_1", CreatedAt: "2026-12-01T00:00:00.000Z",
	}); err != nil {
		t.Fatal(err)
	}
}

func (f *rrFixture) stored(t *testing.T) string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(f.config, "credentials.json"))
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

// remoteRenewalOf is status --json's remoteRenewal of the only server.
func remoteRenewalOf(t *testing.T, f *rrFixture) map[string]any {
	t.Helper()
	code, out, errs := f.run(t, "status", "--json")
	if code != 0 {
		t.Fatalf("status --json: %d %s", code, errs)
	}
	var doc struct {
		Servers []map[string]any `json:"servers"`
	}
	if err := json.Unmarshal([]byte(out), &doc); err != nil || len(doc.Servers) != 1 {
		t.Fatalf("status --json: %v\n%s", err, out)
	}
	rr, ok := doc.Servers[0]["remoteRenewal"].(map[string]any)
	if !ok && doc.Servers[0]["remoteRenewal"] != nil {
		t.Fatalf("remoteRenewal is not an object:\n%s", out)
	}
	return rr
}

func TestSessionRefusedInsideAnAgentSafeRun(t *testing.T) {
	f := newRRFixture(t, "https://varlatch.example", remoterenewal.SignInBrowser)
	f.env[clientctx.AgentRunEnv] = "run_1"
	for _, args := range [][]string{
		{"session", "renew", "--remote"},
		{"session", "renew", "--remote", "--cancel"},
		{"session", "remote-renewal", "enable"},
		{"session", "remote-renewal", "disable"},
		{"session", "cleanup"},
	} {
		code, _, errs := f.run(t, args...)
		if code != ExitConfig || !strings.Contains(errs, "not inside agent-safe run run_1") {
			t.Errorf("%v: %d %q", args, code, errs)
		}
	}
	if _, err := os.Stat(filepath.Join(f.config, "remote-renewal")); !os.IsNotExist(err) {
		t.Fatalf("a remote renewal directory was made: %v", err)
	}
}

func TestSessionHelp(t *testing.T) {
	f := newRRFixture(t, "https://varlatch.example", "")
	if code, out, _ := f.run(t, "session", "--help"); code != 0 || out != sessionUsage+"\n" {
		t.Fatalf("session --help: %d\n%s", code, out)
	}
	if code, _, errs := f.run(t, "session"); code != ExitUsage || !strings.Contains(errs, "varlatch session renew --remote") {
		t.Fatalf("session: %d %s", code, errs)
	}
	if code, _, errs := f.run(t, "session", "renew"); code != ExitUsage || !strings.Contains(errs, "only --remote") {
		t.Fatalf("session renew: %d %s", code, errs)
	}
}

// enable refuses a token entry and an entry without signInMethod (written
// by an older CLI) before anything is sent or written.
func TestEnableRefusals(t *testing.T) {
	srv := newRRServer(t, "ended")
	for method, reason := range map[string]string{
		remoterenewal.SignInToken: remoterenewal.RefuseTokenEntry,
		"":                        remoterenewal.RefuseNoSignInMethod,
	} {
		f := newRRFixture(t, srv.URL, method)
		code, out, errs := f.run(t, "session", "remote-renewal", "enable", "--server", srv.URL, "--json")
		var doc map[string]any
		if err := json.Unmarshal([]byte(out), &doc); err != nil || code != ExitRenewalRefused || doc["status"] != reason {
			t.Fatalf("%q: %d %v\n%s%s", method, code, err, out, errs)
		}
		if f.files().Exists() {
			t.Fatalf("%q: remote renewal files were written", method)
		}
	}
	if calls := srv.seen(); len(calls) != 0 {
		t.Fatalf("enable refusals contacted the server: %v", calls)
	}
}

func TestRenewRemoteNotEnrolled(t *testing.T) {
	srv := newRRServer(t, "ended")
	f := newRRFixture(t, srv.URL, remoterenewal.SignInBrowser)
	code, out, _ := f.run(t, "session", "renew", "--remote", "--server", srv.URL, "--json")
	var doc map[string]any
	if err := json.Unmarshal([]byte(out), &doc); err != nil || code != ExitRenewalRefused || doc["outcome"] != "not-enrolled" {
		t.Fatalf("%d %v\n%s", code, err, out)
	}
	if calls := srv.seen(); len(calls) != 0 {
		t.Fatalf("contacted the server: %v", calls)
	}
}

func TestStatusJSONRemoteRenewal(t *testing.T) {
	f := newRRFixture(t, "https://varlatch.example", remoterenewal.SignInBrowser)
	// Nothing to report: left out, as the TypeScript CLI prints status.
	if rr := remoteRenewalOf(t, f); rr != nil {
		t.Fatalf("not enrolled: %v", rr)
	}
	f.enroll(t)
	if err := f.files().WriteJournal(&remoterenewal.Journal{Renewal: &remoterenewal.Renewal{
		Source: json.RawMessage(`{"token":"` + f.token + `","credentialId":"cred_1"}`), ChainID: "chain_1", OperationID: "op_r1",
		FirstSentAt: "2026-12-05T10:00:00.000Z", RequestID: "rr_1", RequestedAt: "2026-12-05T10:00:00.000Z", ExpiresAt: "2026-12-05T10:10:00.000Z",
		Candidate: rrToken(t),
	}}); err != nil {
		t.Fatal(err)
	}
	rr := remoteRenewalOf(t, f)
	pending, _ := rr["pending"].(map[string]any)
	if rr["enrolled"] != true || pending == nil || pending["url"] != "https://varlatch.example/me/renewals/rr_1" ||
		pending["expiresAt"] != "2026-12-05T10:10:00.000Z" || pending["requestedAt"] != "2026-12-05T10:00:00.000Z" {
		t.Fatalf("pending: %v", rr)
	}
	if _, has := rr["disabled"]; has {
		t.Fatalf("disabled is left out when false: %v", rr)
	}
	// status --json is offline: the journal is as it was.
	if j, err := f.files().Journal(); err != nil || j.Renewal == nil || j.Renewal.RequestID != "rr_1" {
		t.Fatalf("journal: %+v %v", j, err)
	}
}

// logout of an enrolled entry ends the chain with the end route, with
// every bearer and no plain revoke; the key and the journal go.
func TestLogoutEndsTheChain(t *testing.T) {
	srv := newRRServer(t, "ended")
	f := newRRFixture(t, srv.URL, remoterenewal.SignInBrowser)
	f.enroll(t)
	code, out, errs := f.run(t, "logout", "--server", srv.URL)
	if code != 0 || !strings.Contains(out, "credential and its remote renewals revoked and removed.") {
		t.Fatalf("%d\n%s%s", code, out, errs)
	}
	if calls := srv.seen(); len(calls) != 1 || calls[0] != "POST /v1/auth/renewal-chains/end" || len(srv.bearers) != 1 || srv.bearers[0][0] != f.token {
		t.Fatalf("calls %v, bearers %d", calls, len(srv.bearers))
	}
	if f.files().Exists() || strings.Contains(f.stored(t), f.token) {
		t.Fatal("the key, the journal or the entry stayed")
	}
}

// logout while the server cannot be reached: removed locally, the record
// stays (chainEndPending), and session cleanup ends the chain later.
func TestLogoutUnreachableThenCleanup(t *testing.T) {
	srv := newRRServer(t, "ended")
	url := srv.URL
	f := newRRFixture(t, url, remoterenewal.SignInBrowser)
	f.enroll(t)
	srv.Close()
	code, out, errs := f.run(t, "logout", "--server", url)
	if code != 0 || !strings.Contains(out, ": removed locally; this machine's session and renewals stay live until ") ||
		!strings.Contains(out, " or until ended from the dashboard; the CLI will retry.") {
		t.Fatalf("%d\n%s%s", code, out, errs)
	}
	j, err := f.files().Journal()
	if err != nil || len(j.ChainEnds) != 1 || j.ChainEnds[0].Bearers[0] != f.token {
		t.Fatalf("journal: %+v %v", j, err)
	}
	if strings.Contains(f.stored(t), f.token) {
		t.Fatal("the entry stayed")
	}
	// Back up: cleanup ends it.
	up := newRRServer(t, "ended")
	f.server = clientctx.StoredServerKey(up.URL)
	moveFiles(t, f, url, up.URL)
	code, out, errs = f.run(t, "session", "cleanup", "--json")
	var doc struct {
		Servers []struct {
			ChainEnds []map[string]any `json:"chainEnds"`
		} `json:"servers"`
	}
	if err := json.Unmarshal([]byte(out), &doc); err != nil || code != 0 || len(doc.Servers) != 1 || len(doc.Servers[0].ChainEnds) != 1 || doc.Servers[0].ChainEnds[0]["answer"] != "ended" {
		t.Fatalf("cleanup: %d %v\n%s%s", code, err, out, errs)
	}
	if f.files().Exists() {
		t.Fatal("the record or the key stayed after ended")
	}
}

// moveFiles moves the remote renewal files of one server to another (the
// fake server came back on another port).
func moveFiles(t *testing.T, f *rrFixture, from, to string) {
	t.Helper()
	fromKey := clientctx.RenewalFileKey(from)
	toKey := clientctx.RenewalFileKey(to)
	dir := filepath.Join(f.config, "remote-renewal")
	for _, ext := range []string{".json", ".key"} {
		data, err := os.ReadFile(filepath.Join(dir, fromKey+ext))
		if os.IsNotExist(err) {
			continue
		}
		if err != nil {
			t.Fatal(err)
		}
		var v map[string]any
		if err := json.Unmarshal(data, &v); err != nil {
			t.Fatal(err)
		}
		v["server"] = clientctx.StoredServerKey(to)
		data, _ = json.Marshal(v)
		if err := os.WriteFile(filepath.Join(dir, toKey+ext), data, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Remove(filepath.Join(dir, fromKey+ext)); err != nil {
			t.Fatal(err)
		}
	}
}

func TestLogoutForgetChain(t *testing.T) {
	srv := newRRServer(t, "ended")
	f := newRRFixture(t, srv.URL, remoterenewal.SignInBrowser)
	f.enroll(t)
	code, out, errs := f.run(t, "logout", "--server", srv.URL, "--forget-chain")
	if code != 0 || !strings.Contains(out, "removed locally without contacting the server; this machine's session and renewals stay live until ") {
		t.Fatalf("%d\n%s%s", code, out, errs)
	}
	if calls := srv.seen(); len(calls) != 0 {
		t.Fatalf("contacted the server: %v", calls)
	}
	if f.files().Exists() || strings.Contains(f.stored(t), f.token) {
		t.Fatal("something stayed")
	}
}

// A server older than the CLI (the end route answers 404): the plain
// revoke still ends the stored credential, and the record stays.
func TestLogoutServerTooOld(t *testing.T) {
	srv := newRRServer(t, "too-old")
	f := newRRFixture(t, srv.URL, remoterenewal.SignInBrowser)
	f.enroll(t)
	code, out, errs := f.run(t, "logout", "--server", srv.URL)
	if code != 0 || !strings.Contains(out, "credential revoked and removed; the server does not support remote renewal (it is older than this CLI)") {
		t.Fatalf("%d\n%s%s", code, out, errs)
	}
	if j, err := f.files().Journal(); err != nil || len(j.ChainEnds) != 1 {
		t.Fatalf("journal: %+v %v", j, err)
	}
}

// Without a chain, logout is as before: the plain revoke.
func TestLogoutWithoutChainIsUnchanged(t *testing.T) {
	srv := newRRServer(t, "ended")
	f := newRRFixture(t, srv.URL, remoterenewal.SignInBrowser)
	code, out, errs := f.run(t, "logout", "--server", srv.URL)
	if code != 0 || !strings.Contains(out, ": credential revoked and removed.") {
		t.Fatalf("%d\n%s%s", code, out, errs)
	}
	if calls := srv.seen(); len(calls) != 1 || calls[0] != "DELETE /v1/me/credentials/cred_1" {
		t.Fatalf("calls: %v", calls)
	}
	if f.files().Exists() {
		t.Fatal("remote renewal files were made")
	}
}

// logout --all goes on past an enrolled server: every stored server is
// revoked and removed (review round 1, S1).
func TestLogoutAllPastAnEnrolledServer(t *testing.T) {
	one, two := newRRServer(t, "ended"), newRRServer(t, "ended")
	enrolled, plain := one, two
	if clientctx.StoredServerKey(two.URL) < clientctx.StoredServerKey(one.URL) {
		enrolled, plain = two, one
	}
	f := newRRFixture(t, enrolled.URL, remoterenewal.SignInBrowser)
	f.enroll(t)
	other := rrToken(t)
	var store map[string]map[string]any
	if err := json.Unmarshal([]byte(f.stored(t)), &store); err != nil {
		t.Fatal(err)
	}
	store["servers"][clientctx.StoredServerKey(plain.URL)] = map[string]string{"token": other, "credentialId": "cred_2", "signInMethod": remoterenewal.SignInBrowser}
	data, _ := json.Marshal(store)
	if err := os.WriteFile(filepath.Join(f.config, "credentials.json"), data, 0o600); err != nil {
		t.Fatal(err)
	}
	code, out, errs := f.run(t, "logout", "--all")
	if code != 0 || !strings.Contains(out, "credential and its remote renewals revoked and removed.") || !strings.Contains(out, ": credential revoked and removed.") {
		t.Fatalf("%d\n%s%s", code, out, errs)
	}
	if calls := enrolled.seen(); len(calls) != 1 || calls[0] != "POST /v1/auth/renewal-chains/end" {
		t.Fatalf("enrolled server: %v", calls)
	}
	if calls := plain.seen(); len(calls) != 1 || calls[0] != "DELETE /v1/me/credentials/cred_2" {
		t.Fatalf("plain server: %v", calls)
	}
	if stored := f.stored(t); strings.Contains(stored, f.token) || strings.Contains(stored, other) {
		t.Fatalf("an entry stayed:\n%s", stored)
	}
}

// The run parent's resume pass does not hold up the end of the run: stop
// cancels an in-flight call to a server that hangs (review round 1, S3).
func TestRenewalTickerStopsWithoutWaitingOnTheServer(t *testing.T) {
	asked := make(chan struct{}, 1)
	release := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		select {
		case asked <- struct{}{}:
		default:
		}
		select {
		case <-req.Context().Done():
		case <-release:
		}
	}))
	t.Cleanup(func() { close(release); srv.Close() })
	f := newRRFixture(t, srv.URL, remoterenewal.SignInBrowser)
	f.enroll(t)
	if err := f.files().WriteJournal(&remoterenewal.Journal{Renewal: &remoterenewal.Renewal{
		Source: json.RawMessage(`{"token":"` + f.token + `","credentialId":"cred_1"}`), ChainID: "chain_1", OperationID: "op_r1",
		FirstSentAt: "2026-12-05T10:00:00.000Z", RequestID: "rr_1", Candidate: rrToken(t),
	}}); err != nil {
		t.Fatal(err)
	}
	saved := renewalTickInterval
	renewalTickInterval = 10 * time.Millisecond
	t.Cleanup(func() { renewalTickInterval = saved })
	r, _ := testRun(f.env)
	stop := r.renewalTicker(f.server, func(string) {})
	select {
	case <-asked:
	case <-time.After(10 * time.Second):
		stop()
		t.Fatal("the ticker never contacted the server")
	}
	start := time.Now()
	stop()
	if waited := time.Since(start); waited > 3*time.Second {
		t.Fatalf("stop waited %v on a server that hangs", waited)
	}
}

// disable records that remote renewal is off: status --json says
// disabled (enrolled keeps its meaning), and enable and renew refuse with
// the rule disabled without contacting the server.
func TestDisableTurnsItOffHere(t *testing.T) {
	srv := newRRServer(t, "ended")
	f := newRRFixture(t, srv.URL, remoterenewal.SignInBrowser)
	f.enroll(t)
	code, out, errs := f.run(t, "session", "remote-renewal", "disable", "--server", srv.URL)
	if code != 0 || !strings.Contains(out, "Remote renewal is off") {
		t.Fatalf("disable: %d %q %q", code, out, errs)
	}
	if rr := remoteRenewalOf(t, f); rr["enrolled"] != true || rr["disabled"] != true {
		t.Fatalf("remoteRenewal: %v", rr)
	}
	calls := len(srv.seen())
	code, out, _ = f.run(t, "session", "remote-renewal", "enable", "--server", srv.URL, "--json")
	var doc map[string]any
	if err := json.Unmarshal([]byte(out), &doc); err != nil || code != ExitRenewalRefused || doc["status"] != "refused" || doc["rule"] != "disabled" ||
		doc["message"] != "Remote renewal was turned off for this session; sign in again, then turn it on." {
		t.Fatalf("enable: %d %s", code, out)
	}
	code, out, _ = f.run(t, "session", "renew", "--remote", "--server", srv.URL, "--json")
	doc = nil
	if err := json.Unmarshal([]byte(out), &doc); err != nil || code != ExitRenewalRefused || doc["outcome"] != "refused" || doc["rule"] != "disabled" ||
		!strings.Contains(doc["message"].(string), "turned off") {
		t.Fatalf("renew: %d %s", code, out)
	}
	if code, _, errs := f.run(t, "session", "renew", "--remote", "--server", srv.URL); code != ExitRenewalRefused ||
		!strings.Contains(errs, "Remote renewal was turned off for this machine's session on") {
		t.Fatalf("renew (text): %d %q", code, errs)
	}
	if got := srv.seen(); len(got) != calls {
		t.Fatalf("enable or renew contacted the server: %v", got[calls:])
	}
}

// renewDoc is session renew's --json document.
func renewDoc(t *testing.T, out string) map[string]any {
	t.Helper()
	var doc map[string]any
	if err := json.Unmarshal([]byte(out), &doc); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	return doc
}

func newRenewalServer(t *testing.T) *rrServer {
	srv := newRRServer(t, "ended")
	srv.renewals = true
	return srv
}

func (s *rrServer) signed() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.proofs
}

func (s *rrServer) count(call string) int {
	n := 0
	for _, c := range s.seen() {
		if c == call {
			n++
		}
	}
	return n
}

// --cancel does not wait: with --wait it is a usage error, before anything
// is read or sent.
func TestRenewCancelWithWait(t *testing.T) {
	srv := newRenewalServer(t)
	f := newRRFixture(t, srv.URL, remoterenewal.SignInBrowser)
	f.enroll(t)
	code, _, errs := f.run(t, "session", "renew", "--remote", "--cancel", "--wait", "--server", srv.URL)
	if code != ExitUsage || !strings.Contains(errs, "pass --cancel or --wait, not both") || len(srv.seen()) != 0 {
		t.Fatalf("%d %q %v", code, errs, srv.seen())
	}
}

// With no request outstanding --cancel has nothing to do: 0 and the
// outcome "none", nothing sent.
func TestRenewCancelNothingOutstanding(t *testing.T) {
	srv := newRenewalServer(t)
	f := newRRFixture(t, srv.URL, remoterenewal.SignInBrowser)
	f.enroll(t)
	code, out, errs := f.run(t, "session", "renew", "--remote", "--cancel", "--server", srv.URL, "--json")
	doc := renewDoc(t, out)
	if code != ExitOK || doc["outcome"] != "none" || doc["requestId"] != nil || doc["url"] != nil ||
		!strings.Contains(doc["message"].(string), "nothing to cancel") || errs != "" {
		t.Fatalf("%d %v %q", code, doc, errs)
	}
	code, out, _ = f.run(t, "session", "renew", "--remote", "--cancel", "--server", srv.URL)
	if code != ExitOK || !strings.HasPrefix(out, "No remote renewal request is outstanding for ") {
		t.Fatalf("%d %q", code, out)
	}
	if len(srv.seen()) != 0 {
		t.Fatalf("calls: %v", srv.seen())
	}
}

// --cancel cancels the outstanding request with the signed cancel route:
// 81, the journal clears and status --json records lastOutcome cancelled.
func TestRenewCancelPending(t *testing.T) {
	srv := newRenewalServer(t)
	f := newRRFixture(t, srv.URL, remoterenewal.SignInBrowser)
	f.enroll(t)
	code, out, errs := f.run(t, "session", "renew", "--remote", "--server", srv.URL, "--json")
	if doc := renewDoc(t, out); code != ExitOK || doc["outcome"] != "pending" || doc["requestId"] != "rr_1" {
		t.Fatalf("renew: %d %v %q", code, doc, errs)
	}
	code, out, errs = f.run(t, "session", "renew", "--remote", "--cancel", "--server", srv.URL, "--json")
	doc := renewDoc(t, out)
	if code != ExitRenewalCancelled || doc["outcome"] != "cancelled" || doc["requestId"] != nil || doc["version"] != float64(1) {
		t.Fatalf("cancel: %d %v %q", code, doc, errs)
	}
	signed := srv.count("DELETE /v1/auth/renewals/rr_1") + srv.count("POST /v1/auth/renewals") + srv.count("GET /v1/auth/renewals")
	if srv.count("DELETE /v1/auth/renewals/rr_1") != 1 || srv.signed() != signed {
		t.Fatalf("calls %v, %d signed", srv.seen(), srv.signed())
	}
	if j, err := f.files().Journal(); err != nil || j.Renewal != nil {
		t.Fatalf("journal: %+v %v", j, err)
	}
	if rr := remoteRenewalOf(t, f); rr["lastOutcome"] != "cancelled" || rr["pending"] != nil || rr["enrolled"] != true {
		t.Fatalf("remoteRenewal: %v", rr)
	}
	// Once cancelled there is nothing left to cancel.
	if code, out, _ := f.run(t, "session", "renew", "--remote", "--cancel", "--server", srv.URL, "--json"); code != ExitOK || renewDoc(t, out)["outcome"] != "none" {
		t.Fatalf("cancel again: %d %s", code, out)
	}
}

// A process waiting with --wait ends with the cancelled outcome on its next
// pass when another process (the desktop app's Cancel) cancels the request.
func TestRenewWaitEndsWhenCancelledElsewhere(t *testing.T) {
	poll, pollMax := sessionPoll, sessionPollMax
	sessionPoll, sessionPollMax = 10*time.Millisecond, 20*time.Millisecond
	t.Cleanup(func() { sessionPoll, sessionPollMax = poll, pollMax })
	srv := newRenewalServer(t)
	f := newRRFixture(t, srv.URL, remoterenewal.SignInBrowser)
	f.enroll(t)
	if code, out, errs := f.run(t, "session", "renew", "--remote", "--server", srv.URL, "--json"); code != ExitOK {
		t.Fatalf("renew: %d %s %s", code, out, errs)
	}
	type result struct {
		code      int
		out, errs string
	}
	waited := make(chan result, 1)
	go func() {
		var stdout, stderr strings.Builder
		code := Main([]string{"session", "renew", "--remote", "--wait", "--server", srv.URL, "--json"}, f.env,
			IO{Stdin: strings.NewReader(""), Stdout: &stdout, Stderr: &stderr})
		waited <- result{code, stdout.String(), stderr.String()}
	}()
	// The waiting process has read the pending status a few times.
	deadline := time.Now().Add(20 * time.Second)
	for srv.count("GET /v1/auth/renewals") < 4 {
		if time.Now().After(deadline) {
			t.Fatalf("the waiting process did not poll: %v", srv.seen())
		}
		time.Sleep(5 * time.Millisecond)
	}
	code, out, errs := f.run(t, "session", "renew", "--remote", "--cancel", "--server", srv.URL, "--json")
	if code != ExitRenewalCancelled || renewDoc(t, out)["outcome"] != "cancelled" {
		t.Fatalf("cancel: %d %s %s", code, out, errs)
	}
	select {
	case w := <-waited:
		doc := renewDoc(t, w.out)
		if w.code != ExitRenewalCancelled || doc["outcome"] != "cancelled" || !strings.Contains(doc["message"].(string), "was cancelled") {
			t.Fatalf("waiting process: %d %v %q", w.code, doc, w.errs)
		}
	case <-time.After(20 * time.Second):
		t.Fatal("the waiting process did not end")
	}
	if n := srv.count("DELETE /v1/auth/renewals/rr_1"); n != 1 {
		t.Fatalf("%d cancels", n)
	}
}

// Without a terminal nothing is asked: a sign-in that ended the previous
// session's permission to ask says how to turn it on again, and a sign-out
// keeps nothing of the computer's name.
func TestKeepAskingWithoutATerminal(t *testing.T) {
	var stdout, stderr strings.Builder
	r := &Run{IO: IO{Stdin: strings.NewReader("y\n"), Stdout: &stdout, Stderr: &stderr}, Env: MapEnv{}}
	r.keepAsking("https://v.example", "Desk\x1b PC", true, true, r.println)
	if out := stdout.String(); strings.Contains(out, "\x1b") || strings.Contains(out, "[Y/n]") ||
		!strings.Contains(out, "To turn it on again: varlatch session remote-renewal enable --server https://v.example") {
		t.Fatalf("%q", out)
	}
	stdout.Reset()
	r.keepAsking("https://v.example", "", true, true, r.println)
	if stdout.Len() != 0 {
		t.Fatalf("nothing was allowed: %q", stdout.String())
	}

	srv := newRRServer(t, "ended")
	f := newRRFixture(t, srv.URL, remoterenewal.SignInBrowser)
	if err := f.files().WriteJournal(&remoterenewal.Journal{MachineName: "Desk PC"}); err != nil {
		t.Fatal(err)
	}
	if code, out, errs := f.run(t, "logout", "--server", srv.URL); code != 0 {
		t.Fatalf("%d\n%s%s", code, out, errs)
	}
	if f.files().Exists() {
		t.Fatal("the name stayed after logout")
	}
}
