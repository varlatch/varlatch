// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build linux

package daemon

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/varlatch/varlatch/go/lib/watch"
	"github.com/varlatch/varlatch/go/server/config"
	"github.com/varlatch/varlatch/go/server/watcher"
)

// watchService is a watcher service for the daemon's tests: it pairs any
// code (each redemption a new generation; an attempt of a redemption seen
// before gets that redemption's answer again) and accepts beats with the
// credential it issued last.
type watchService struct {
	srv        *httptest.Server
	credential string
	mu         sync.Mutex
	beats      []watch.Beat
	// redemptions are the redemptions received, in order.
	redemptions []watch.Redemption
	generations map[string]int64
	generation  int64
	// redeem, when set, runs before a redemption is answered: lost drops
	// the connection; portal replaces the portal link.
	redeem func(r watch.Redemption) (lost bool, portal string)
	// refuse, when set, answers a redemption with status and body instead.
	refuse func(r watch.Redemption) (status int, body string)
}

// watchRef is an installation reference of the service's form.
var watchRef = "hbi_" + strings.Repeat("d", 26)

// watchPortal is the portal link the service sends: its public origin,
// not the watcher's.
var watchPortal = "https://portal.example/portal/" + watchRef

func watchToken(t *testing.T, prefix string) string {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	return prefix + base64.RawURLEncoding.EncodeToString(b)
}

func newWatchService(t *testing.T) *watchService {
	w := &watchService{credential: watchToken(t, "vlwh_"), generations: map[string]int64{}}
	w.srv = httptest.NewTLSServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(io.LimitReader(r.Body, watch.MaxBodyBytes+1))
		switch r.URL.Path {
		case "/watch/v1/pairings/redeem":
			red, derr := watch.DecodeRedemption(body)
			if derr != nil {
				rw.WriteHeader(400)
				return
			}
			w.mu.Lock()
			w.redemptions = append(w.redemptions, red)
			hook, refuse := w.redeem, w.refuse
			w.mu.Unlock()
			if refuse != nil {
				if status, out := refuse(red); status != 0 {
					rw.WriteHeader(status)
					io.WriteString(rw, out)
					return
				}
			}
			lost, portal := false, watchPortal
			if hook != nil {
				// Outside the lock: a hook may hold this answer.
				var p string
				if lost, p = hook(red); p != "" {
					portal = p
				}
			}
			if lost {
				conn, _, _ := rw.(http.Hijacker).Hijack()
				conn.Close()
				return
			}
			w.mu.Lock()
			defer w.mu.Unlock()
			gen, seen := w.generations[red.RedemptionID]
			if !seen {
				w.generation++
				gen = w.generation
				w.generations[red.RedemptionID] = gen
				w.credential = watchToken(t, "vlwh_")
			}
			fmt.Fprintf(rw, `{"watcherCredential":%q,"installationRef":%q,"attempt":%d,"generation":%d,"repaired":false,"portalUrl":%q}`, w.credential, watchRef, red.Attempt, gen, portal)
		case "/watch/v1/beats":
			w.mu.Lock()
			defer w.mu.Unlock()
			b, derr := watch.DecodeBeat(body)
			if derr != nil || r.Header.Get("Authorization") != "Bearer "+w.credential {
				rw.WriteHeader(401)
				io.WriteString(rw, `{"error":{"code":"INVALID_CREDENTIAL","message":"x","requestId":"r"}}`)
				return
			}
			w.beats = append(w.beats, b)
			io.WriteString(rw, `{"next":300,"monitoring":"watching","reason":"","warning":""}`)
		default:
			rw.WriteHeader(404)
		}
	}))
	t.Cleanup(w.srv.Close)
	old := watcherHTTP
	watcherHTTP = func() *http.Client {
		c := *w.srv.Client() // a copy: the server hands out one client to all
		c.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
		return &c
	}
	t.Cleanup(func() { watcherHTTP = old })
	return w
}

// asWatcherRoot runs pair and unpair as root would (adminAsRoot) and
// takes the test's own files as root's (watcher.TrustedUID).
func asWatcherRoot(t *testing.T) {
	t.Helper()
	oldRoot, oldUID := adminAsRoot, watcher.TrustedUID
	uid := os.Geteuid()
	adminAsRoot = func() bool { return true }
	watcher.TrustedUID = func() int { return uid }
	t.Cleanup(func() { adminAsRoot, watcher.TrustedUID = oldRoot, oldUID })
}

// set changes the service's hooks under its lock.
func (w *watchService) set(f func()) { w.mu.Lock(); defer w.mu.Unlock(); f() }

func (w *watchService) count() int {
	w.mu.Lock()
	defer w.mu.Unlock()
	return len(w.beats)
}

func watcherStatus(t *testing.T, conf string) (watcher.Status, string) {
	t.Helper()
	code, out, errOut := runAdmin(t, "watcher", "status", "--json", "--config", conf)
	var st watcher.Status
	if code != ExitOK || json.Unmarshal([]byte(out), &st) != nil {
		t.Fatalf("status: %d %q %q", code, out, errOut)
	}
	return st, out + errOut
}

// Paired and unpaired while varlatchd runs: pair writes the credential
// file and varlatchd.conf, the running varlatchd beats at once; unpair
// stops it and removes the file. The credential is never printed.
func TestWatcherPairAndUnpairWhileRunning(t *testing.T) {
	asWatcherRoot(t)
	svc := newWatchService(t)
	old := adminStdin
	code := watchToken(t, "vlwp_")
	adminStdin = func() io.Reader { return strings.NewReader(code + "\n") }
	t.Cleanup(func() { adminStdin = old })
	in := newInstall(t, "")
	start(t, in)
	if st, _ := watcherStatus(t, in.conf); st.Enabled {
		t.Fatalf("on before pairing: %+v", st)
	}
	status, out, errOut := runAdmin(t, "watcher", "pair", "--endpoint", svc.srv.URL, "--config", in.conf)
	if status != ExitOK || !strings.Contains(out, "Portal: "+watchPortal+"\n") || !strings.Contains(out, "sends its heartbeats now") {
		t.Fatalf("pair: %d %q %q", status, out, errOut)
	}
	conf, _ := os.ReadFile(in.conf)
	cred := filepath.Join(in.dir, watcher.CredentialFileName)
	if !strings.Contains(string(conf), "watcher = on\n") || !strings.Contains(string(conf), "watcher_endpoint = "+svc.srv.URL+"\n") || !strings.Contains(string(conf), "watcher_credential_file = "+cred+"\n") {
		t.Fatalf("varlatchd.conf:\n%s", conf)
	}
	if info, err := os.Stat(cred); err != nil || info.Mode().Perm() != 0o640 {
		t.Fatalf("credential file: %v %v", info, err)
	}
	deadline := time.Now().Add(10 * time.Second)
	for svc.count() == 0 && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
	}
	if svc.count() == 0 {
		t.Fatal("no beat after pairing")
	}
	// varlatchd records the beat's answer after the service sent it.
	st, shown := watcherStatus(t, in.conf)
	for st.LastAccepted == "" && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
		st, shown = watcherStatus(t, in.conf)
	}
	if !st.Enabled || !st.Ready || st.LastAccepted == "" || st.Monitoring != "watching" || !st.Watched || st.Coverage != watcher.CoverageWatched {
		t.Fatalf("status %+v", st)
	}
	_, text, textErr := runAdmin(t, "watcher", "status", "--config", in.conf)
	if !strings.Contains(text, "Being watched.") {
		t.Fatalf("status: %q %q", text, textErr)
	}
	marker := strings.TrimPrefix(svc.credential, "vlwh_")
	if all := out + errOut + shown + text + textErr; strings.Contains(all, marker) || strings.Contains(all, code[5:]) {
		t.Fatal("the credential or the code was printed")
	}
	status, out, errOut = runAdmin(t, "watcher", "unpair", "--config", in.conf)
	if status != ExitOK || !strings.Contains(out, "sends no more heartbeats") {
		t.Fatalf("unpair: %d %q %q", status, out, errOut)
	}
	conf, _ = os.ReadFile(in.conf)
	if strings.Contains(string(conf), "watcher") {
		t.Fatalf("varlatchd.conf:\n%s", conf)
	}
	if _, err := os.Stat(cred); !os.IsNotExist(err) {
		t.Fatal("the credential file is left")
	}
	if st, _ := watcherStatus(t, in.conf); st.Enabled {
		t.Fatalf("on after unpairing: %+v", st)
	}
}

// A missing or bad credential file never stops a start: varlatchd serves,
// and status says what is wrong.
func TestWatcherBadCredentialFileNeverStopsAStart(t *testing.T) {
	asWatcherRoot(t)
	for name, content := range map[string]string{"missing": "", "malformed": "{not json"} {
		t.Run(name, func(t *testing.T) {
			newWatchService(t)
			dir := t.TempDir()
			cred := filepath.Join(dir, "watcher-credential.json")
			if content != "" {
				if err := os.WriteFile(cred, []byte(content), 0o640); err != nil {
					t.Fatal(err)
				}
			}
			in := newInstall(t, "watcher = on\nwatcher_endpoint = https://watch.invalid\nwatcher_credential_file = "+cred+"\n")
			start(t, in)
			deadline := time.Now().Add(10 * time.Second)
			for {
				st, _ := watcherStatus(t, in.conf)
				if st.CredentialProblem != "" {
					if !st.Enabled || st.Watched {
						t.Fatalf("status %+v", st)
					}
					break
				}
				if time.Now().After(deadline) {
					t.Fatalf("status %+v", st)
				}
				time.Sleep(20 * time.Millisecond)
			}
		})
	}
}

func TestWatcherUsage(t *testing.T) {
	for _, args := range [][]string{{"watcher"}, {"watcher", "pair", "--endpoint", "http://w.example"}, {"watcher", "pair", "x"}, {"watcher", "status", "--yaml"}, {"watcher", "other"}} {
		if code, _, errOut := runAdmin(t, args...); code != 64 || !strings.Contains(errOut, "Usage: varlatchd admin watcher") {
			t.Errorf("%v: %d %q", args, code, errOut)
		}
	}
}

// Pair and unpair run as root alone, whoever owns the installation.
func TestWatcherPairAndUnpairNeedRoot(t *testing.T) {
	newWatchService(t)
	old := adminAsRoot
	adminAsRoot = func() bool { return false }
	t.Cleanup(func() { adminAsRoot = old })
	in := newInstall(t, "")
	before, _ := os.ReadFile(in.conf)
	for _, args := range [][]string{{"watcher", "pair", "--endpoint", "https://watch.example"}, {"watcher", "unpair"}} {
		code, out, errOut := runAdmin(t, append(args, "--config", in.conf)...)
		if code != ExitFailure || !strings.Contains(errOut, "run it as root") || out != "" {
			t.Errorf("%v: %d %q %q", args, code, out, errOut)
		}
	}
	if after, _ := os.ReadFile(in.conf); string(after) != string(before) {
		t.Fatal("varlatchd.conf changed")
	}
	if names, _ := filepath.Glob(filepath.Join(in.dir, "watcher-*")); len(names) != 0 {
		t.Fatalf("files written: %v", names)
	}
}

// pairWith runs pair for code against in's varlatchd.conf.
func pairWith(in install, endpoint, code string) (int, string, string) {
	var out, errb bytes.Buffer
	status := runWatcherPair(nil, in.conf, []string{"--endpoint", endpoint}, strings.NewReader(code+"\n"), &out, &errb)
	return status, out.String(), errb.String()
}

// credentialGeneration is the installed credential file's generation.
func credentialGeneration(t *testing.T, in install) int64 {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(in.dir, watcher.CredentialFileName))
	if err != nil {
		t.Fatal(err)
	}
	c, err := watcher.ParseCredential(raw)
	if err != nil {
		t.Fatal(err)
	}
	return c.Generation
}

// Two pairings at once run one after the other. A's delayed answer cannot
// install its (revoked) generation over B's: B waits for A's lock, and
// installs last.
func TestWatcherPairingsOverlapWithADelayedAnswer(t *testing.T) {
	asWatcherRoot(t)
	svc := newWatchService(t)
	in := newInstall(t, "")
	start(t, in)
	codeA, codeB := watchToken(t, "vlwp_"), watchToken(t, "vlwp_")
	arrived, release := make(chan struct{}), make(chan struct{})
	var once sync.Once
	svc.redeem = func(watch.Redemption) (bool, string) {
		once.Do(func() { close(arrived); <-release })
		return false, ""
	}
	type result struct {
		code     int
		out, err string
	}
	a, b := make(chan result, 1), make(chan result, 1)
	go func() { c, o, e := pairWith(in, svc.srv.URL, codeA); a <- result{c, o, e} }()
	select {
	case <-arrived:
	case r := <-a:
		t.Fatalf("A ended before its redemption arrived: %+v", r)
	case <-time.After(10 * time.Second):
		t.Fatal("A's redemption never arrived")
	}
	go func() { c, o, e := pairWith(in, svc.srv.URL, codeB); b <- result{c, o, e} }()
	time.Sleep(300 * time.Millisecond)
	svc.mu.Lock()
	sent := len(svc.redemptions)
	svc.mu.Unlock()
	if sent != 1 {
		t.Fatalf("B redeemed while A held the lock: %d redemptions", sent)
	}
	close(release)
	ra, rb := <-a, <-b
	if ra.code != ExitOK || rb.code != ExitOK {
		t.Fatalf("A: %+v\nB: %+v", ra, rb)
	}
	if !strings.Contains(ra.out, "generation 1") || !strings.Contains(rb.out, "generation 2") || credentialGeneration(t, in) != 2 {
		t.Fatalf("installed generation %d\nA: %q\nB: %q", credentialGeneration(t, in), ra.out, rb.out)
	}
	conf, _ := os.ReadFile(in.conf)
	if !strings.Contains(string(conf), "watcher_credential_file = "+filepath.Join(in.dir, watcher.CredentialFileName)) {
		t.Fatalf("varlatchd.conf:\n%s", conf)
	}
}

// A's answers are lost while B waits; B pairs; A run again with its code
// takes up its own redemption (its pending record was kept).
func TestWatcherPairingsOverlapWithALostAnswer(t *testing.T) {
	asWatcherRoot(t)
	svc := newWatchService(t)
	in := newInstall(t, "")
	start(t, in)
	codeA, codeB := watchToken(t, "vlwp_"), watchToken(t, "vlwp_")
	var mu sync.Mutex
	loseA := true
	var firstA string
	arrived := make(chan struct{})
	var once sync.Once
	svc.redeem = func(r watch.Redemption) (bool, string) {
		mu.Lock()
		defer mu.Unlock()
		if r.PairingCode == codeA {
			if firstA == "" {
				firstA = r.RedemptionID
			}
			once.Do(func() { close(arrived) })
			return loseA, ""
		}
		return false, ""
	}
	a := make(chan int, 1)
	go func() { c, _, _ := pairWith(in, svc.srv.URL, codeA); a <- c }()
	select {
	case <-arrived:
	case <-time.After(10 * time.Second):
		t.Fatal("A's redemption never arrived")
	}
	b := make(chan int, 1)
	go func() { c, _, _ := pairWith(in, svc.srv.URL, codeB); b <- c }()
	if c := <-a; c != ExitFailure {
		t.Fatalf("A with its answers lost: %d", c)
	}
	if c := <-b; c != ExitOK {
		t.Fatalf("B: %d", c)
	}
	mu.Lock()
	loseA = false
	mu.Unlock()
	status, out, errOut := pairWith(in, svc.srv.URL, codeA)
	svc.mu.Lock()
	last := svc.redemptions[len(svc.redemptions)-1]
	svc.mu.Unlock()
	if status != ExitOK || last.PairingCode != codeA || last.RedemptionID != firstA || last.Attempt < 2 {
		t.Fatalf("A again: %d %q %q, last %+v", status, out, errOut, last)
	}
}

// Through a successful pairing and one whose answer echoes the code, neither
// the code nor a credential is in the daemon's output and log, the CLI's
// output or a control response.
func TestWatcherPairingPrintsNoSecret(t *testing.T) {
	asWatcherRoot(t)
	svc := newWatchService(t)
	in := newInstall(t, "")
	r := start(t, in)
	var shown strings.Builder
	var issued []string
	note := func() {
		svc.mu.Lock()
		issued = append(issued, svc.credential)
		svc.mu.Unlock()
	}
	good := watchToken(t, "vlwp_")
	status, out, errOut := pairWith(in, svc.srv.URL, good)
	if status != ExitOK || !strings.Contains(out, "Portal: "+watchPortal+"\n") {
		t.Fatalf("pair: %d %q %q", status, out, errOut)
	}
	shown.WriteString(out + errOut)
	note()
	echoed := watchToken(t, "vlwp_")
	svc.set(func() {
		svc.redeem = func(watch.Redemption) (bool, string) {
			return false, "https://" + strings.ToLower(echoed[5:]) + ".example/portal/" + watchRef
		}
	})
	status, out, errOut = pairWith(in, svc.srv.URL, echoed)
	if status != ExitFailure || !strings.Contains(errOut, "repeats a secret") || strings.Contains(out, "Portal:") {
		t.Fatalf("an echo: %d %q %q", status, out, errOut)
	}
	shown.WriteString(out + errOut)
	note()
	// A refusal whose error.message carries the code, through the handler and
	// through varlatchd admin (what varlatch admin runs).
	svc.set(func() {
		svc.redeem = nil
		svc.refuse = func(r watch.Redemption) (int, string) {
			return 400, `{"error":{"code":"PAIRING_INVALID","message":"the code ` + r.PairingCode + ` is wrong","requestId":"r"}}`
		}
	})
	refused := watchToken(t, "vlwp_")
	status, out, errOut = pairWith(in, svc.srv.URL, refused)
	if status != ExitFailure || !strings.Contains(errOut, "PAIRING_INVALID") || out != "" {
		t.Fatalf("a refusal: %d %q %q", status, out, errOut)
	}
	shown.WriteString(out + errOut)
	old := adminStdin
	adminStdin = func() io.Reader { return strings.NewReader(refused + "\n") }
	t.Cleanup(func() { adminStdin = old })
	status, out, errOut = runAdmin(t, "watcher", "pair", "--endpoint", svc.srv.URL, "--config", in.conf)
	if status != ExitFailure || !strings.Contains(errOut, "PAIRING_INVALID") || out != "" {
		t.Fatalf("a refusal through varlatchd admin: %d %q %q", status, out, errOut)
	}
	shown.WriteString(out + errOut)
	svc.mu.Lock()
	sawRefused := 0
	for _, r := range svc.redemptions {
		if r.PairingCode == refused {
			sawRefused++
		}
	}
	svc.mu.Unlock()
	if sawRefused != 2 {
		t.Fatalf("the refused code reached the service %d times", sawRefused)
	}
	svc.set(func() { svc.refuse = nil })
	// What the running varlatchd answers on its socket, and logs.
	for _, args := range [][]string{{"watcher", "status", "--json"}, {"watcher", "status"}} {
		_, o, e := runAdmin(t, append(args, "--config", in.conf)...)
		shown.WriteString(o + e)
	}
	conn, err := net.DialUnix("unix", nil, &net.UnixAddr{Name: filepath.Join(in.data, ControlSocket), Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	if err := json.NewEncoder(conn).Encode(controlRequest{Args: []string{"watcher", "_reload"}}); err != nil {
		t.Fatal(err)
	}
	raw, _ := io.ReadAll(conn)
	conn.Close()
	shown.Write(raw)
	shown.WriteString(r.stderr.String())
	all := shown.String()
	for _, secret := range append([]string{good, echoed, refused}, issued...) {
		if watch.Echoes(all, secret) {
			t.Fatalf("a secret is shown:\n%s", all)
		}
	}
	if !strings.Contains(all, "Portal:") {
		t.Fatal("the search saw nothing")
	}
}

// With varlatchd stopped, watcher status reads varlatchd.conf and the
// credential file only: before the first start it makes no database and no
// installation.
func TestWatcherStatusOfflineOpensNothing(t *testing.T) {
	asWatcherRoot(t)
	in := newInstall(t, "watcher = on\nwatcher_endpoint = https://watch.example\nwatcher_credential_file = "+filepath.Join(t.TempDir(), "missing.json")+"\n")
	st, _ := watcherStatus(t, in.conf)
	if !st.Enabled || st.CredentialProblem == "" || st.Watched || st.Coverage != watcher.CoverageUnknown {
		t.Fatalf("status %+v", st)
	}
	_, text, _ := runAdmin(t, "watcher", "status", "--config", in.conf)
	if !strings.Contains(text, "varlatchd is not running") {
		t.Fatalf("status: %q", text)
	}
	// Nothing at all, the data directory's lock included.
	if names, _ := os.ReadDir(in.data); len(names) != 0 {
		var found []string
		for _, n := range names {
			found = append(found, n.Name())
		}
		t.Fatalf("made in the data directory: %v", found)
	}
	// Without a data directory yet, it still reports, and makes none.
	if err := os.Remove(in.data); err != nil {
		t.Fatal(err)
	}
	if st, _ := watcherStatus(t, in.conf); !st.Enabled || st.Coverage != watcher.CoverageUnknown {
		t.Fatalf("status without a data directory: %+v", st)
	}
	if _, err := os.Stat(in.data); !os.IsNotExist(err) {
		t.Fatalf("the data directory was made: %v", err)
	}
}

// watcherEvents are the installation's watcher audit events, in order, as
// "type metadata".
func watcherEvents(t *testing.T, conf string) []string {
	t.Helper()
	cfg, err := config.Load(conf)
	if err != nil {
		t.Fatal(err)
	}
	db, err := openReadOnly(cfg)
	if err != nil || db == nil {
		t.Fatalf("the database: %v", err)
	}
	defer db.Close()
	rows, err := db.Query(`SELECT event_type, coalesce(metadata, ''), coalesce(organization_id, ''), coalesce(actor_identity_id, '') FROM audit_events WHERE event_type LIKE 'installation.watcher_%' ORDER BY event_order`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var typ, meta, org, actor string
		if err := rows.Scan(&typ, &meta, &org, &actor); err != nil {
			t.Fatal(err)
		}
		if org != "" || actor != "" {
			t.Errorf("%s has an Organization or an actor: %q %q", typ, org, actor)
		}
		out = append(out, typ+" "+meta)
	}
	return out
}

// The running varlatchd's watcher, read-only, as the dashboard (GET
// /v1/installation/watcher, Installation Admins only) and doctor see it, and
// its transitions in the installation's audit log (paired, watched,
// unpaired), none holding the credential or the code.
func TestWatcherSurface(t *testing.T) {
	asWatcherRoot(t)
	svc := newWatchService(t)
	in := newInstall(t, "")
	r := start(t, in)
	_, out, _ := runAdmin(t, "bootstrap", "--cli-credential", "--config", in.conf)
	m := bootstrapCLI.FindStringSubmatch(out)
	if m == nil {
		t.Fatalf("bootstrap: %q", out)
	}
	get := func(token string) (int, string) {
		t.Helper()
		req, _ := http.NewRequest("GET", "http://"+r.addr+"/v1/installation/watcher", nil)
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		res, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		b, _ := io.ReadAll(res.Body)
		return res.StatusCode, string(b)
	}
	if code, _ := get(""); code != http.StatusUnauthorized {
		t.Fatalf("without a credential: %d", code)
	}
	code, body := get(m[2])
	var st watcher.Status
	if code != http.StatusOK || json.Unmarshal([]byte(body), &st) != nil || st.Enabled || st.Coverage != watcher.CoverageNotWatched {
		t.Fatalf("off: %d %s", code, body)
	}
	pairing := watchToken(t, "vlwp_")
	old := adminStdin
	adminStdin = func() io.Reader { return strings.NewReader(pairing + "\n") }
	t.Cleanup(func() { adminStdin = old })
	if status, out, errOut := runAdmin(t, "watcher", "pair", "--endpoint", svc.srv.URL, "--config", in.conf); status != ExitOK {
		t.Fatalf("pair: %d %q %q", status, out, errOut)
	}
	deadline := time.Now().Add(10 * time.Second)
	for {
		code, body = get(m[2])
		if json.Unmarshal([]byte(body), &st) == nil && st.Watched || time.Now().After(deadline) {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if code != http.StatusOK || !st.Enabled || st.Coverage != watcher.CoverageWatched || st.LastAccepted == "" || st.Monitoring != "watching" {
		t.Fatalf("paired: %d %s", code, body)
	}
	_, doctorOut, _ := runAdmin(t, "doctor", "--json", "--config", in.conf)
	if !strings.Contains(doctorOut, `"id":"watcher"`) || !strings.Contains(doctorOut, "being watched") {
		t.Fatalf("doctor: %s", doctorOut)
	}
	svc.mu.Lock()
	credential := svc.credential
	svc.mu.Unlock()
	if status, out, errOut := runAdmin(t, "watcher", "unpair", "--config", in.conf); status != ExitOK {
		t.Fatalf("unpair: %d %q %q", status, out, errOut)
	}
	var events []string
	for deadline := time.Now().Add(10 * time.Second); time.Now().Before(deadline); time.Sleep(50 * time.Millisecond) {
		if events = watcherEvents(t, in.conf); len(events) == 3 {
			break
		}
	}
	want := []string{`installation.watcher_paired {"generation":1}`, `installation.watcher_watched {"from":"","reason":""}`, `installation.watcher_unpaired {}`}
	if !slices.Equal(events, want) {
		t.Fatalf("audit events %q, want %q", events, want)
	}
	all := body + doctorOut + strings.Join(events, "\n") + r.stderr.String()
	for _, secret := range []string{pairing, credential} {
		if watch.Echoes(all, secret) {
			t.Fatal("a secret is shown")
		}
	}
}
