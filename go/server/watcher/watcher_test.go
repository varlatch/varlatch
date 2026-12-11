// SPDX-License-Identifier: AGPL-3.0-or-later

package watcher

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/varlatch/varlatch/go/lib/watch"
	"github.com/varlatch/varlatch/go/server/config"
)

// token is a random value of n bytes, base64url: credentials and codes
// are built at run time, never written in the source.
func token(t *testing.T, prefix string, n int) string {
	t.Helper()
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	return prefix + base64.RawURLEncoding.EncodeToString(b)
}

// fakeWatcher is a watcher service: it checks each beat's bearer and body
// as the service does and answers with answer.
type fakeWatcher struct {
	srv        *httptest.Server
	credential string
	mu         sync.Mutex
	beats      []watch.Beat
	answer     func(n int) (int, string)
	// redeem answers a redemption: nil drops the connection (a lost answer).
	redemptions []watch.Redemption
	redeem      func(n int, r watch.Redemption) (int, string, bool)
	// redirect, when set, answers every request with a redirect there.
	redirect string
}

func newFake(t *testing.T) *fakeWatcher {
	f := &fakeWatcher{credential: token(t, "vlwh_", 32)}
	f.answer = func(int) (int, string) {
		return 200, `{"next":300,"monitoring":"watching","reason":"","warning":""}`
	}
	f.srv = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(io.LimitReader(r.Body, watch.MaxBodyBytes+1))
		f.mu.Lock()
		defer f.mu.Unlock()
		if f.redirect != "" {
			http.Redirect(w, r, f.redirect+r.URL.Path, http.StatusTemporaryRedirect)
			return
		}
		switch r.URL.Path {
		case "/watch/v1/beats":
			if r.Header.Get("Authorization") != "Bearer "+f.credential {
				w.WriteHeader(401)
				_, _ = io.WriteString(w, `{"error":{"code":"INVALID_CREDENTIAL","message":"x","requestId":"r"}}`)
				return
			}
			b, derr := watch.DecodeBeat(body)
			if derr != nil {
				w.WriteHeader(400)
				_, _ = io.WriteString(w, `{"error":{"code":"VALIDATION_FAILED","message":"x","requestId":"r"}}`)
				return
			}
			f.beats = append(f.beats, b)
			status, out := f.answer(len(f.beats))
			w.WriteHeader(status)
			_, _ = io.WriteString(w, out)
		case "/watch/v1/pairings/redeem":
			red, derr := watch.DecodeRedemption(body)
			if derr != nil {
				w.WriteHeader(400)
				_, _ = io.WriteString(w, `{"error":{"code":"VALIDATION_FAILED","message":"x","requestId":"r"}}`)
				return
			}
			f.redemptions = append(f.redemptions, red)
			status, out, ok := f.redeem(len(f.redemptions), red)
			if !ok {
				conn, _, _ := w.(http.Hijacker).Hijack()
				conn.Close()
				return
			}
			w.WriteHeader(status)
			_, _ = io.WriteString(w, out)
		default:
			w.WriteHeader(404)
		}
	}))
	t.Cleanup(f.srv.Close)
	return f
}

func (f *fakeWatcher) client() *http.Client {
	c := f.srv.Client()
	c.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return c
}

func (f *fakeWatcher) sent() []watch.Beat {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]watch.Beat(nil), f.beats...)
}

// harness is a Service against a fake watcher, with its clock, readiness,
// hold and log in the test's hands.
type harness struct {
	t       *testing.T
	fake    *fakeWatcher
	svc     *Service
	cfg     *config.Watcher
	state   string
	elapsed time.Duration
	ready   bool
	held    bool
	logs    bytes.Buffer
	mu      sync.Mutex
	// events are the audit events recorded; refuse makes Record fail,
	// refuseType only for events of that type.
	events     []Event
	refuse     bool
	refuseType string
}

func newHarness(t *testing.T) *harness {
	asRoot(t)
	h := &harness{t: t, fake: newFake(t), ready: true, state: t.TempDir()}
	dir := t.TempDir()
	h.cfg = &config.Watcher{Endpoint: h.fake.srv.URL, CredentialFile: filepath.Join(dir, CredentialFileName)}
	h.writeCredential(h.fake.credential)
	h.restart()
	return h
}

func (h *harness) writeCredential(cred string) {
	h.t.Helper()
	b, _ := json.Marshal(Credential{WatcherCredential: cred, Endpoint: h.fake.srv.URL, InstallationRef: testRef, Generation: 1, Pairing: strings.Repeat("p", 22)})
	if err := os.WriteFile(h.cfg.CredentialFile, b, 0o600); err != nil {
		h.t.Fatal(err)
	}
}

// restart is a new Service over the same files, as after a restart of
// varlatchd.
func (h *harness) restart() {
	h.t.Helper()
	svc, err := New(Options{
		StateDir:       h.state,
		ServiceGID:     -1,
		Ready:          func(context.Context) bool { h.mu.Lock(); defer h.mu.Unlock(); return h.ready },
		Held:           func() bool { h.mu.Lock(); defer h.mu.Unlock(); return h.held },
		InstallationID: func(context.Context) (string, error) { return "inst_test", nil },
		HTTP:           h.fake.client,
		Log:            slog.New(slog.NewTextHandler(&lockedWriter{w: &h.logs, mu: &h.mu}, nil)),
		Elapsed:        func() time.Duration { h.mu.Lock(); defer h.mu.Unlock(); return h.elapsed },
		Jitter:         func() float64 { return 0.5 },
		Record: func(_ context.Context, e Event) error {
			h.mu.Lock()
			defer h.mu.Unlock()
			if h.refuse || e.Type == h.refuseType {
				return errors.New("the database is busy")
			}
			h.events = append(h.events, e)
			return nil
		},
	})
	if err != nil {
		h.t.Fatal(err)
	}
	if err := svc.Configure(h.cfg); err != nil {
		h.t.Fatal(err)
	}
	h.svc = svc
}

func (h *harness) advance(d time.Duration) { h.mu.Lock(); h.elapsed += d; h.mu.Unlock() }

func (h *harness) tick() time.Duration { return h.svc.Tick(context.Background()) }

// untilDue advances the clock to when the next beat is due.
func (h *harness) untilDue() {
	h.svc.mu.Lock()
	due := h.svc.dueLocked()
	h.svc.mu.Unlock()
	h.mu.Lock()
	h.elapsed = max(h.elapsed, due)
	h.mu.Unlock()
}

// beat advances to the next due beat and ticks.
func (h *harness) beat() time.Duration { h.untilDue(); return h.tick() }

func (h *harness) now() time.Duration { h.mu.Lock(); defer h.mu.Unlock(); return h.elapsed }

var watching = func(int) (int, string) {
	return 200, `{"next":300,"monitoring":"watching","reason":"","warning":""}`
}

type lockedWriter struct {
	w  io.Writer
	mu *sync.Mutex
}

func (l *lockedWriter) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.w.Write(p)
}

func errorAnswer(code watch.Code, status int) func(int) (int, string) {
	return func(int) (int, string) {
		return status, `{"error":{"code":"` + string(code) + `","message":"m","requestId":"r"}}`
	}
}

func TestNoBeatWhileNotReady(t *testing.T) {
	h := newHarness(t)
	h.ready = false
	if wait := h.tick(); wait != RetryInterval {
		t.Fatalf("wait %v", wait)
	}
	if n := len(h.fake.sent()); n != 0 {
		t.Fatalf("%d beats sent while not ready", n)
	}
	if st := h.svc.Status(); st.Ready || st.LastSent != "" {
		t.Fatalf("status %+v", st)
	}
	h.ready = true
	h.advance(RetryInterval)
	// The retry beats; the scheduled cycle (from the first tick) holds.
	if wait := h.tick(); wait != 240*time.Second {
		t.Fatalf("wait %v", wait)
	}
	if n := len(h.fake.sent()); n != 1 {
		t.Fatalf("%d beats sent once ready", n)
	}
}

func TestHeldBeatsSayHeld(t *testing.T) {
	h := newHarness(t)
	h.held = true
	h.beat()
	h.held = false
	h.beat()
	b := h.fake.sent()
	if len(b) != 2 || !b[0].Held || b[1].Held {
		t.Fatalf("beats %+v", b)
	}
	if b[0].Run != b[1].Run || !watch.ValidRun(b[0].Run) || b[0].InstallationID != "inst_test" {
		t.Fatalf("run %q %q", b[0].Run, b[1].Run)
	}
	h.restart()
	h.beat()
	if b := h.fake.sent(); b[2].Run == b[0].Run {
		t.Fatal("a restart kept its run")
	}
}

// Coverage is apart from acceptance. Suspended beats are accepted, and the
// host is not watched meanwhile.
func TestSuspendedIsNotWatched(t *testing.T) {
	h := newHarness(t)
	h.fake.answer = func(int) (int, string) {
		return 200, `{"next":300,"monitoring":"suspended","reason":"canaries","warning":""}`
	}
	h.beat()
	st := h.svc.Status()
	if st.Watched || st.Coverage != CoverageSuspended || st.Monitoring != "suspended" || st.Reason != "canaries" || st.LastAccepted == "" || !strings.Contains(st.Why, "suspended monitoring (canaries)") {
		t.Fatalf("status %+v", st)
	}
	h.fake.answer = watching
	h.beat()
	if st := h.svc.Status(); !st.Watched || st.Coverage != CoverageWatched || st.Why != "" {
		t.Fatalf("status %+v", st)
	}
}

// Before the first accepted answer, coverage is unknown (a fresh pairing
// whose watcher is unreachable is not "watched"); not watched at the
// 15-minute deadline.
func TestCoverageIsUnknownUntilABeatIsAccepted(t *testing.T) {
	h := newHarness(t)
	h.fake.answer = errorAnswer(watch.Internal, 500)
	h.beat()
	st := h.svc.Status()
	if st.Watched || st.Coverage != CoverageUnknown || !strings.Contains(st.Why, "no beat has been accepted yet") {
		t.Fatalf("status %+v", st)
	}
	h.advance(Unwatched)
	if st := h.svc.Status(); st.Watched || st.Coverage != CoverageNotWatched || !strings.Contains(st.Why, "15 minutes") {
		t.Fatalf("after 15 minutes: %+v", st)
	}
}

func TestPairAgain(t *testing.T) {
	for _, code := range []watch.Code{watch.RepairNeeded, watch.InvalidCredential, watch.CredentialRevoked} {
		t.Run(string(code), func(t *testing.T) {
			h := newHarness(t)
			h.fake.answer = errorAnswer(code, 401)
			// No retry: the normal cadence goes on.
			if wait := h.beat(); wait != 300*time.Second {
				t.Fatalf("wait %v", wait)
			}
			st := h.svc.Status()
			if st.PairAgain != string(code) || st.Watched || st.Coverage != CoverageNotWatched || !strings.Contains(st.Why, "pair again") {
				t.Fatalf("status %+v", st)
			}
			// The same after a restart, before any beat.
			h.restart()
			if st := h.svc.Status(); st.PairAgain != string(code) || st.Watched {
				t.Fatalf("after a restart: %+v", st)
			}
			// An accepted beat ends it, and its record.
			h.fake.answer = watching
			h.beat()
			if st := h.svc.Status(); st.PairAgain != "" || !st.Watched {
				t.Fatalf("after an accepted beat: %+v", st)
			}
			if _, err := os.Stat(filepath.Join(h.state, StateFileName)); !os.IsNotExist(err) {
				t.Fatalf("the record is still there: %v", err)
			}
			h.restart()
			if st := h.svc.Status(); st.PairAgain != "" {
				t.Fatalf("after a restart: %+v", st)
			}
		})
	}
}

// A "pair again" record that could not be written is written at the next
// refusal with the same code, so a restart still shows it.
func TestThePairAgainRecordIsWrittenUntilItIs(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root writes in a read-only directory")
	}
	h := newHarness(t)
	h.fake.answer = errorAnswer(watch.RepairNeeded, 401)
	if err := os.Chmod(h.state, 0o500); err != nil {
		t.Fatal(err)
	}
	h.beat()
	if err := os.Chmod(h.state, 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(h.state, StateFileName)); !os.IsNotExist(err) {
		t.Fatalf("written in a read-only directory: %v", err)
	}
	h.beat()
	if _, err := os.Stat(filepath.Join(h.state, StateFileName)); err != nil {
		t.Fatalf("not written at the next refusal: %v", err)
	}
	h.restart()
	if st := h.svc.Status(); st.PairAgain != string(watch.RepairNeeded) {
		t.Fatalf("after a restart: %+v", st)
	}
}

// A new pairing (another credential) ends "pair again" too.
func TestPairAgainEndsWithANewCredential(t *testing.T) {
	h := newHarness(t)
	h.fake.answer = errorAnswer(watch.RepairNeeded, 401)
	h.beat()
	h.fake.credential = token(t, "vlwh_", 32)
	h.writeCredential(h.fake.credential)
	h.restart()
	if st := h.svc.Status(); st.PairAgain != "" {
		t.Fatalf("status %+v", st)
	}
}

func TestDefiniteAnswersAreNotWatchedAtOnce(t *testing.T) {
	h := newHarness(t)
	h.fake.answer = errorAnswer(watch.InstallationMismatch, 409)
	if wait := h.beat(); wait != 300*time.Second {
		t.Fatalf("a definite answer waits %v", wait)
	}
	if st := h.svc.Status(); st.Watched || st.Coverage != CoverageNotWatched || !strings.Contains(st.Why, "another installation") {
		t.Fatalf("mismatch: %+v", st)
	}
	h.fake.answer = func(int) (int, string) {
		return 200, `{"next":300,"monitoring":"stopped","reason":"plan","warning":""}`
	}
	h.beat()
	if st := h.svc.Status(); st.Watched || st.Coverage != CoverageNotWatched || !strings.Contains(st.Why, "stopped") {
		t.Fatalf("stopped: %+v", st)
	}
}

func TestNotBeingWatchedAfter15Minutes(t *testing.T) {
	h := newHarness(t)
	h.beat()
	h.fake.answer = errorAnswer(watch.Internal, 500)
	for h.now() < 14*time.Minute {
		if wait := h.beat(); wait != RetryInterval {
			t.Fatalf("a failure at %v waits %v", h.now(), wait)
		}
	}
	if st := h.svc.Status(); !st.Watched {
		t.Fatalf("after 14 minutes: %+v", st)
	}
	h.advance(time.Minute)
	if st := h.svc.Status(); st.Watched || st.Coverage != CoverageNotWatched || !strings.Contains(st.Why, "15 minutes") {
		t.Fatalf("after 15 minutes: %+v", st)
	}
	// Never accepted since the start: the same.
	h.restart()
	h.ready = false
	h.advance(15 * time.Minute)
	if st := h.svc.Status(); st.Watched || st.Coverage != CoverageNotWatched {
		t.Fatalf("never accepted: %+v", st)
	}
}

func TestNextIsClampedAndSpread(t *testing.T) {
	h := newHarness(t)
	for _, c := range []struct {
		next int
		want time.Duration
	}{{10, 60 * time.Second}, {600, 600 * time.Second}, {5000, 900 * time.Second}, {10000000000, 900 * time.Second}} {
		h.fake.answer = func(int) (int, string) {
			return 200, fmt.Sprintf(`{"next":%d,"monitoring":"watching","reason":"","warning":""}`, c.next)
		}
		if wait := h.beat(); wait != c.want {
			t.Fatalf("next %d: wait %v", c.next, wait)
		}
	}
	h.svc.o.Jitter = func() float64 { return 0 }
	h.fake.answer = watching
	if wait := h.beat(); wait != 270*time.Second {
		t.Fatalf("spread %v", wait)
	}
	h.svc.o.Jitter = func() float64 { return 0.5 }
	// RATE_LIMITED's wait is taken, up to the longest next, and nothing is
	// sent before it.
	h.fake.answer = func(int) (int, string) {
		return 429, `{"error":{"code":"RATE_LIMITED","message":"m","requestId":"r","retryAfterSeconds":120}}`
	}
	if wait := h.beat(); wait != 120*time.Second {
		t.Fatalf("rate limited: wait %v", wait)
	}
	n := len(h.fake.sent())
	h.advance(119 * time.Second)
	h.tick()
	if len(h.fake.sent()) != n {
		t.Fatal("a beat before the wait asked for")
	}
}

// An enabled start sends one beat, not two (the configuration's wake is taken
// once).
func TestAnEnabledStartSendsOneBeat(t *testing.T) {
	h := newHarness(t)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { h.svc.Run(ctx); close(done) }()
	deadline := time.Now().Add(5 * time.Second)
	for len(h.fake.sent()) == 0 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	time.Sleep(300 * time.Millisecond)
	cancel()
	<-done
	if n := len(h.fake.sent()); n != 1 {
		t.Fatalf("%d beats at start", n)
	}
}

// A slow accepted beat does not stretch the cadence: the next scheduled beat
// counts from the send.
func TestASlowBeatKeepsTheCadence(t *testing.T) {
	h := newHarness(t)
	h.fake.answer = func(int) (int, string) {
		h.advance(40 * time.Second)
		return watching(0)
	}
	start := h.now()
	if wait := h.beat(); wait != 260*time.Second {
		t.Fatalf("after a slow beat: wait %v", wait)
	}
	h.beat()
	if at := h.now(); at-start != 300*time.Second+40*time.Second {
		t.Fatalf("the second beat's answer came at %v", at-start)
	}
}

// A failed scheduled beat is retried every minute inside the cadence; an
// accepted retry keeps the cycle's deadline.
func TestAFailedBeatRetriesThenTheCadenceHolds(t *testing.T) {
	h := newHarness(t)
	h.beat() // at 0: the next scheduled beat is at 300
	h.fake.answer = errorAnswer(watch.Internal, 500)
	if wait := h.beat(); h.now() != 300*time.Second || wait != RetryInterval {
		t.Fatalf("the scheduled beat at %v waits %v", h.now(), wait)
	}
	if wait := h.beat(); h.now() != 360*time.Second || wait != RetryInterval {
		t.Fatalf("a retry at %v waits %v", h.now(), wait)
	}
	h.fake.answer = watching
	// Accepted at 420: the cycle that began at 300 ends at 600.
	if wait := h.beat(); h.now() != 420*time.Second || wait != 180*time.Second {
		t.Fatalf("an accepted retry at %v waits %v", h.now(), wait)
	}
	h.beat()
	if h.now() != 600*time.Second || len(h.fake.sent()) != 5 {
		t.Fatalf("the next scheduled beat at %v, %d sent", h.now(), len(h.fake.sent()))
	}
}

// arrived waits for the held beat to reach the watcher.
func arrived(t *testing.T, started, ticked <-chan struct{}) {
	t.Helper()
	select {
	case <-started:
	case <-ticked:
		t.Fatal("the tick ended before its beat reached the watcher")
	case <-time.After(10 * time.Second):
		t.Fatal("the beat never reached the watcher")
	}
}

// heldBeat makes the next beat wait at the fake until release is closed;
// started is closed when it arrives.
func heldBeat(h *harness) (started, release chan struct{}) {
	started, release = make(chan struct{}), make(chan struct{})
	var once sync.Once
	h.fake.answer = func(int) (int, string) {
		once.Do(func() { close(started) })
		<-release
		return watching(0)
	}
	return started, release
}

// A beat held across a re-pair is cancelled and its late answer dropped: the
// new pairing is not "watched" on the old one's strength.
func TestABeatHeldAcrossARepairIsDropped(t *testing.T) {
	h := newHarness(t)
	started, release := heldBeat(h)
	ticked := make(chan struct{})
	go func() { h.tick(); close(ticked) }()
	arrived(t, started, ticked)
	// Re-paired: a new credential at the same watcher.
	next := &config.Watcher{Endpoint: h.cfg.Endpoint, CredentialFile: filepath.Join(t.TempDir(), CredentialFileName)}
	newCred := token(t, "vlwh_", 32)
	b, _ := json.Marshal(Credential{WatcherCredential: newCred, Endpoint: h.fake.srv.URL, InstallationRef: testRef, Generation: 2, Pairing: strings.Repeat("q", 22)})
	if err := os.WriteFile(next.CredentialFile, b, 0o600); err != nil {
		t.Fatal(err)
	}
	configured := make(chan error, 1)
	go func() { configured <- h.svc.Configure(next) }()
	select {
	case err := <-configured:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Configure waited for the held beat's answer")
	}
	<-ticked
	close(release)
	if st := h.svc.Status(); st.LastAccepted != "" || st.LastSent != "" || st.Coverage != CoverageUnknown || st.Watched {
		t.Fatalf("the old beat's answer counted: %+v", st)
	}
	h.fake.mu.Lock()
	h.fake.credential = newCred
	h.fake.answer = watching
	h.fake.mu.Unlock()
	h.beat()
	if st := h.svc.Status(); !st.Watched || st.LastAccepted == "" {
		t.Fatalf("the new pairing's beat: %+v", st)
	}
}

// A beat held across an unpair is cancelled; nothing is sent once
// Configure(nil) returns, and nothing is recorded.
func TestABeatHeldAcrossAnUnpairIsDropped(t *testing.T) {
	h := newHarness(t)
	started, release := heldBeat(h)
	ticked := make(chan struct{})
	go func() { h.tick(); close(ticked) }()
	arrived(t, started, ticked)
	if err := h.svc.Configure(nil); err != nil {
		t.Fatal(err)
	}
	<-ticked
	close(release)
	h.advance(time.Hour)
	h.tick()
	if n := len(h.fake.sent()); n != 1 {
		t.Fatalf("%d beats reached the watcher, the held one only expected", n)
	}
	if st := h.svc.Status(); st.Enabled || st.LastAccepted != "" || st.Watched || st.Coverage != CoverageNotWatched {
		t.Fatalf("status %+v", st)
	}
}

// A beat that already holds its answer (pair again) when a reload of the same
// credential begins records nothing: no status, no watcher-state.json, no
// log, and the reload does not read it back.
func TestAnAnswerInHandAcrossAReloadRecordsNothing(t *testing.T) {
	h := newHarness(t)
	h.fake.answer = errorAnswer(watch.RepairNeeded, 401)
	answered, release := make(chan struct{}), make(chan struct{})
	var once sync.Once
	h.svc.afterAnswer = func() { once.Do(func() { close(answered); <-release }) }
	ticked := make(chan struct{})
	go func() { h.tick(); close(ticked) }()
	select {
	case <-answered:
	case <-time.After(10 * time.Second):
		t.Fatal("the beat's answer never came")
	}
	h.svc.mu.Lock()
	gen := h.svc.gen
	h.svc.mu.Unlock()
	configured := make(chan error, 1)
	go func() { configured <- h.svc.Configure(h.cfg) }()
	for deadline := time.Now().Add(5 * time.Second); ; {
		h.svc.mu.Lock()
		moved := h.svc.gen != gen
		h.svc.mu.Unlock()
		if moved {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("Configure never ended the old generation")
		}
		time.Sleep(5 * time.Millisecond)
	}
	select {
	case <-configured:
		t.Fatal("Configure returned before the old beat was drained")
	case <-time.After(100 * time.Millisecond):
	}
	close(release)
	<-ticked
	if err := <-configured; err != nil {
		t.Fatal(err)
	}
	if st := h.svc.Status(); st.PairAgain != "" || st.LastError != "" || st.Coverage != CoverageUnknown {
		t.Fatalf("the old answer counted: %+v", st)
	}
	if _, err := os.Stat(filepath.Join(h.state, StateFileName)); !os.IsNotExist(err) {
		t.Fatalf("%s was written: %v", StateFileName, err)
	}
	h.mu.Lock()
	logs := h.logs.String()
	h.mu.Unlock()
	if strings.Contains(logs, "pair again") {
		t.Fatalf("the old answer was logged:\n%s", logs)
	}
	h.fake.answer = watching
	h.beat()
	if st := h.svc.Status(); !st.Watched || st.PairAgain != "" {
		t.Fatalf("after the reload: %+v", st)
	}
}

// A retry that would land within MinSpacing of the scheduled beat is merged
// into it: one send serves both, and the next follows the cadence.
func TestARetryJustBeforeTheDeadlineIsMerged(t *testing.T) {
	h := newHarness(t)
	h.fake.answer = func(int) (int, string) {
		return 429, `{"error":{"code":"RATE_LIMITED","message":"m","requestId":"r","retryAfterSeconds":285}}`
	}
	if wait := h.beat(); h.now() != 0 || wait != 300*time.Second {
		t.Fatalf("a failed beat at %v waits %v, not until the scheduled one", h.now(), wait)
	}
	h.fake.answer = watching
	if wait := h.beat(); h.now() != 300*time.Second || wait != 300*time.Second {
		t.Fatalf("the merged beat at %v waits %v", h.now(), wait)
	}
	h.beat()
	if h.now() != 600*time.Second || len(h.fake.sent()) != 3 {
		t.Fatalf("the next at %v, %d sent", h.now(), len(h.fake.sent()))
	}
}

// A shorter next answered on a late retry puts the deadline in the past: the
// next send waits for MinSpacing after the retry, never at once.
func TestAShorterNextOnALateRetryWaitsForTheSpacing(t *testing.T) {
	h := newHarness(t)
	h.beat() // at 0
	h.fake.answer = errorAnswer(watch.Internal, 500)
	h.beat() // at 300, fails
	h.beat() // at 360, fails
	h.fake.answer = func(int) (int, string) {
		return 200, `{"next":60,"monitoring":"watching","reason":"","warning":""}`
	}
	// Accepted at 420: the cycle from 300 would end at 360, past.
	if wait := h.beat(); h.now() != 420*time.Second || wait != MinSpacing {
		t.Fatalf("a late retry at %v waits %v", h.now(), wait)
	}
	if wait := h.tick(); wait != MinSpacing || len(h.fake.sent()) != 4 {
		t.Fatalf("a burst: wait %v, %d sent", wait, len(h.fake.sent()))
	}
	h.fake.answer = watching
	if wait := h.beat(); h.now() != 420*time.Second+MinSpacing || wait != 300*time.Second {
		t.Fatalf("the next scheduled beat at %v waits %v", h.now(), wait)
	}
}

func TestMissingOrMalformedCredentialStopsOnlyTheBeats(t *testing.T) {
	for name, content := range map[string]*string{"missing": nil, "malformed": ptr(`{"watcherCredential":`), "of another form": ptr(`{"watcherCredential":"x","endpoint":"https://a.example","installationRef":"hbi_a","generation":1,"pairing":"pppppppppppppppppppppp"}`)} {
		t.Run(name, func(t *testing.T) {
			h := newHarness(t)
			os.Remove(h.cfg.CredentialFile)
			if content != nil {
				if err := os.WriteFile(h.cfg.CredentialFile, []byte(*content), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			h.restart()
			if wait := h.beat(); wait != 300*time.Second {
				t.Fatalf("wait %v", wait)
			}
			st := h.svc.Status()
			if len(h.fake.sent()) != 0 || st.CredentialProblem == "" || st.Watched || st.Coverage != CoverageNotWatched {
				t.Fatalf("status %+v", st)
			}
		})
	}
	// Bound to its endpoint: a file for another origin sends nothing.
	h := newHarness(t)
	h.cfg = &config.Watcher{Endpoint: "https://elsewhere.example", CredentialFile: h.cfg.CredentialFile}
	if err := h.svc.Configure(h.cfg); err != nil {
		t.Fatal(err)
	}
	h.beat()
	if st := h.svc.Status(); !strings.Contains(st.CredentialProblem, "another watcher service") || len(h.fake.sent()) != 0 {
		t.Fatalf("status %+v", st)
	}
}

func ptr(s string) *string { return &s }

func TestRedirectsAreRefused(t *testing.T) {
	h := newHarness(t)
	var reached atomic.Bool
	other := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { reached.Store(true) }))
	defer other.Close()
	h.fake.mu.Lock()
	h.fake.redirect = other.URL
	h.fake.mu.Unlock()
	if wait := h.beat(); wait != RetryInterval {
		t.Fatalf("wait %v", wait)
	}
	if st := h.svc.Status(); !strings.Contains(st.LastError, "redirect") || reached.Load() {
		t.Fatalf("status %+v, reached %v", st, reached.Load())
	}
}

// TestTheCredentialIsNeverShown is a marker search (ADR-0040):
// through accepted, refused, failed and malformed beats, neither the
// credential nor its random part is in the log, an error or the status.
func TestTheCredentialIsNeverShown(t *testing.T) {
	h := newHarness(t)
	answers := []func(int) (int, string){
		watching,
		errorAnswer(watch.InvalidCredential, 401),
		errorAnswer(watch.InstallationMismatch, 409),
		errorAnswer(watch.Internal, 500),
		func(int) (int, string) { return 502, "<html>" + h.fake.credential + "</html>" },
		func(int) (int, string) { return 200, `{"next":300,"extra":"` + h.fake.credential + `"}` },
		func(int) (int, string) {
			return 401, `{"error":{"code":"REPAIR_NEEDED","message":"` + h.fake.credential + `","requestId":"r"}}`
		},
	}
	var shown bytes.Buffer
	for _, a := range answers {
		h.fake.answer = a
		h.beat()
		b, _ := json.Marshal(h.svc.Status())
		shown.Write(b)
	}
	h.writeCredential("not a credential " + h.fake.credential)
	h.beat()
	b, _ := json.Marshal(h.svc.Status())
	shown.Write(b)
	h.mu.Lock()
	shown.Write(h.logs.Bytes())
	h.mu.Unlock()
	if raw, _ := os.ReadFile(filepath.Join(h.state, StateFileName)); len(raw) > 0 {
		shown.Write(raw)
	}
	marker := strings.TrimPrefix(h.fake.credential, "vlwh_")
	if strings.Contains(shown.String(), marker) {
		t.Fatalf("the credential is shown:\n%s", shown.String())
	}
	if !strings.Contains(shown.String(), "REPAIR_NEEDED") {
		t.Fatal("the search saw nothing")
	}
}

// TestRunEndsWithItsContext: the loop runs on its own goroutine and ends
// with its context.
func TestRunEndsWithItsContext(t *testing.T) {
	h := newHarness(t)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { h.svc.Run(ctx); close(done) }()
	deadline := time.Now().Add(5 * time.Second)
	for len(h.fake.sent()) == 0 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	cancel()
	<-done
	if len(h.fake.sent()) == 0 {
		t.Fatal("no beat")
	}
}

// recorded is the audit events recorded since the last call, as
// "type key=value ...".
func (h *harness) recorded() []string {
	h.mu.Lock()
	defer h.mu.Unlock()
	var out []string
	for _, e := range h.events {
		line := e.Type
		for _, m := range e.Meta {
			line += fmt.Sprintf(" %s=%v", m.Key, m.Value)
		}
		out = append(out, line)
	}
	h.events = nil
	return out
}

func wantEvents(t *testing.T, h *harness, want ...string) {
	t.Helper()
	if got := h.recorded(); !slices.Equal(got, want) {
		t.Fatalf("audit events %q, want %q", got, want)
	}
}

// One installation-level audit event per transition: paired, coverage
// watched, suspended and not watched, pair again, unpaired.
func TestAuditEventsPerTransition(t *testing.T) {
	h := newHarness(t)
	h.beat()
	wantEvents(t, h, "installation.watcher_paired generation=1", "installation.watcher_watched from= reason=")
	h.fake.answer = func(int) (int, string) {
		return 200, `{"next":300,"monitoring":"suspended","reason":"canaries","warning":""}`
	}
	h.beat()
	wantEvents(t, h, "installation.watcher_suspended from=watched reason=the watcher service suspended monitoring (canaries)")
	h.fake.answer = watching
	h.beat()
	accepted := h.now()
	wantEvents(t, h, "installation.watcher_watched from=suspended reason=")
	// No accepted beat for 15 minutes: the tick due then records it (the
	// loop wakes for it).
	h.fake.answer = errorAnswer(watch.Internal, 500)
	for h.now() < accepted+Unwatched {
		h.advance(h.tick())
	}
	if h.now() != accepted+Unwatched {
		t.Fatalf("the loop woke at %v, not at the deadline %v", h.now(), accepted+Unwatched)
	}
	h.tick()
	wantEvents(t, h, "installation.watcher_unwatched from=watched reason=no beat has been accepted for 15 minutes")
	h.fake.answer = errorAnswer(watch.RepairNeeded, 401)
	h.beat()
	wantEvents(t, h, "installation.watcher_pair_again code=REPAIR_NEEDED")
	if err := h.svc.Configure(nil); err != nil {
		t.Fatal(err)
	}
	h.tick()
	wantEvents(t, h, "installation.watcher_unpaired")
	h.tick()
	wantEvents(t, h)
}

// The audit log is not flooded: a flapping network (beats failing and
// accepted in turn) records nothing past the first watched, and a restart
// that comes back to what was recorded records nothing.
func TestAuditEventsAreDebounced(t *testing.T) {
	h := newHarness(t)
	h.beat()
	wantEvents(t, h, "installation.watcher_paired generation=1", "installation.watcher_watched from= reason=")
	for i := range 20 {
		if i%2 == 0 {
			h.fake.answer = errorAnswer(watch.Internal, 503)
		} else {
			h.fake.answer = watching
		}
		h.beat()
	}
	wantEvents(t, h)
	h.restart()
	h.beat()
	h.beat()
	wantEvents(t, h)
	// A re-pair records paired, and its first accepted beat watched.
	newCred := token(t, "vlwh_", 32)
	b, _ := json.Marshal(Credential{WatcherCredential: newCred, Endpoint: h.fake.srv.URL, InstallationRef: testRef, Generation: 2, Pairing: strings.Repeat("r", 22)})
	if err := os.WriteFile(h.cfg.CredentialFile, b, 0o600); err != nil {
		t.Fatal(err)
	}
	h.fake.mu.Lock()
	h.fake.credential = newCred
	h.fake.mu.Unlock()
	if err := h.svc.Configure(h.cfg); err != nil {
		t.Fatal(err)
	}
	h.beat()
	wantEvents(t, h, "installation.watcher_paired generation=2", "installation.watcher_watched from= reason=")
}

// An event that cannot be recorded is tried again at the next turn, once it
// can, and nothing is recorded twice.
func TestAuditEventsAreRetried(t *testing.T) {
	h := newHarness(t)
	h.mu.Lock()
	h.refuse = true
	h.mu.Unlock()
	h.beat()
	wantEvents(t, h)
	h.mu.Lock()
	h.refuse = false
	h.mu.Unlock()
	h.tick()
	wantEvents(t, h, "installation.watcher_paired generation=1", "installation.watcher_watched from= reason=")
	h.tick()
	wantEvents(t, h)
	if raw, _ := os.ReadFile(filepath.Join(h.state, AuditFileName)); !strings.Contains(string(raw), `"coverage":"watched"`) {
		t.Fatalf("%s: %s", AuditFileName, raw)
	}
}

// No audit event holds the credential, through accepted, refused and failed
// beats.
func TestAuditEventsHoldNoCredential(t *testing.T) {
	h := newHarness(t)
	var all []string
	for _, answer := range []func(int) (int, string){watching, errorAnswer(watch.Internal, 500), errorAnswer(watch.InvalidCredential, 401)} {
		h.fake.answer = answer
		h.beat()
		all = append(all, h.recorded()...)
	}
	if len(all) < 3 {
		t.Fatalf("events %q", all)
	}
	if text := strings.Join(all, "\n"); watch.Echoes(text, h.fake.credential) || strings.Contains(text, h.fake.srv.URL) {
		t.Fatalf("a secret or the endpoint in an event:\n%s", text)
	}
}

// With varlatchd stopped, the status (and so doctor) still says "pair again"
// when the running varlatchd recorded it for this credential, and not for
// another one.
func TestOfflineStatusKeepsPairAgain(t *testing.T) {
	h := newHarness(t)
	if st := OfflineStatus(h.cfg, h.state); st.PairAgain != "" || st.Coverage != CoverageUnknown || st.CredentialProblem != "" {
		t.Fatalf("before: %+v", st)
	}
	h.fake.answer = errorAnswer(watch.CredentialRevoked, 401)
	h.beat()
	if st := OfflineStatus(h.cfg, h.state); st.PairAgain != string(watch.CredentialRevoked) || st.Coverage != CoverageNotWatched || !strings.Contains(st.Why, "pair again") {
		t.Fatalf("after: %+v", st)
	}
	h.writeCredential(token(t, "vlwh_", 32))
	if st := OfflineStatus(h.cfg, h.state); st.PairAgain != "" || st.Coverage != CoverageUnknown {
		t.Fatalf("another credential: %+v", st)
	}
	if st := OfflineStatus(nil, h.state); st.Enabled || st.Coverage != CoverageNotWatched {
		t.Fatalf("off: %+v", st)
	}
}

func (h *harness) refuseOnly(typ string) {
	h.mu.Lock()
	h.refuseType = typ
	h.mu.Unlock()
}

var suspendedAnswer = func(int) (int, string) {
	return 200, `{"next":300,"monitoring":"suspended","reason":"canaries","warning":""}`
}

// When the second of two events fails, the first is not recorded again; the
// second is, at the next turn, with nothing changed.
func TestAuditSecondEventFails(t *testing.T) {
	h := newHarness(t)
	h.refuseOnly(EventWatched)
	h.beat()
	wantEvents(t, h, "installation.watcher_paired generation=1")
	h.tick()
	wantEvents(t, h)
	h.refuseOnly("")
	h.tick()
	wantEvents(t, h, "installation.watcher_watched from= reason=")
	h.restart()
	h.tick()
	wantEvents(t, h)
}

// A transition whose event fails is kept, in order, whatever the state does
// meanwhile: suspended then watched, never only watched.
func TestAuditStateChangeWhileAnEventFails(t *testing.T) {
	h := newHarness(t)
	h.fake.answer = suspendedAnswer
	h.refuseOnly(EventSuspended)
	h.beat()
	wantEvents(t, h, "installation.watcher_paired generation=1")
	h.fake.answer = watching
	h.beat()
	wantEvents(t, h)
	h.refuseOnly("")
	h.tick()
	wantEvents(t, h, "installation.watcher_suspended from= reason=the watcher service suspended monitoring (canaries)", "installation.watcher_watched from=suspended reason=")
	if r := readAudit(h.state); r.Coverage != CoverageWatched {
		t.Fatalf("checkpoint %+v", r)
	}
}

// A checkpoint that cannot be written holds back the events after it; it is
// written again at the next turn with nothing changed, and a restart after it
// records nothing again.
func TestAuditCheckpointIsRetried(t *testing.T) {
	h := newHarness(t)
	// A directory where the file goes: every write fails.
	block := filepath.Join(h.state, AuditFileName)
	if err := os.MkdirAll(filepath.Join(block, "x"), 0o700); err != nil {
		t.Fatal(err)
	}
	h.beat()
	wantEvents(t, h, "installation.watcher_paired generation=1")
	h.tick()
	wantEvents(t, h)
	if err := os.RemoveAll(block); err != nil {
		t.Fatal(err)
	}
	h.tick()
	wantEvents(t, h, "installation.watcher_watched from= reason=")
	if r := readAudit(h.state); r.Coverage != CoverageWatched || r.Paired == "" {
		t.Fatalf("checkpoint %+v", r)
	}
	h.restart()
	h.tick()
	h.beat()
	wantEvents(t, h)
}

// A pair-again record or an audit checkpoint that holds anything but its own
// values is not one: nothing of it reaches the status, the offline status
// (doctor, the health response) or an audit event.
func TestStateRecordsAreValidated(t *testing.T) {
	h := newHarness(t)
	cred, _, err := ReadCredential(h.cfg.CredentialFile, h.cfg.Endpoint, -1, h.state)
	if err != nil {
		t.Fatal(err)
	}
	fp := cred.fingerprint()
	marker := "MARKER-" + strings.Repeat("s", 12)
	since := time.Now().UTC().Format(time.RFC3339)
	write := func(name string, v any) {
		t.Helper()
		b, _ := json.Marshal(v)
		if err := os.WriteFile(filepath.Join(h.state, name), b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	for _, r := range []stateRecord{
		{Code: watch.Code(marker), Credential: fp, Since: since},
		{Code: watch.RepairNeeded, Credential: marker, Since: since},
		{Code: watch.Code(watch.RateLimited), Credential: fp, Since: since},
	} {
		write(StateFileName, r)
		if readState(h.state) != nil {
			t.Fatalf("%+v was taken", r)
		}
		h.restart()
		st, _ := json.Marshal(h.svc.Status())
		off, _ := json.Marshal(OfflineStatus(h.cfg, h.state))
		if strings.Contains(string(st)+string(off), marker) || h.svc.Status().PairAgain != "" {
			t.Fatalf("the record reached the status: %s %s", st, off)
		}
	}
	write(StateFileName, stateRecord{Code: watch.RepairNeeded, Credential: fp, Since: since})
	if r := readState(h.state); r == nil || r.Code != watch.RepairNeeded {
		t.Fatalf("a valid record: %+v", r)
	}
	if err := removeState(h.state); err != nil {
		t.Fatal(err)
	}
	for _, r := range []map[string]string{
		{"paired": fp, "pairAgain": "", "coverage": marker},
		{"paired": marker, "pairAgain": "", "coverage": "watched"},
		{"paired": fp, "pairAgain": marker, "coverage": "watched"},
	} {
		write(AuditFileName, r)
		if got := readAudit(h.state); got != (auditRecord{}) {
			t.Fatalf("%v was taken: %+v", r, got)
		}
	}
	h.restart()
	h.beat()
	got := strings.Join(h.recorded(), "\n")
	if strings.Contains(got, marker) || !strings.Contains(got, "installation.watcher_watched from= reason=") {
		t.Fatalf("events %q", got)
	}
}

// A credential that cannot be used is named while the installation is not
// ready (waiting for its key), from the start and at each turn.
func TestCredentialProblemWhileNotReady(t *testing.T) {
	h := newHarness(t)
	h.mu.Lock()
	h.ready = false
	h.mu.Unlock()
	if err := os.Remove(h.cfg.CredentialFile); err != nil {
		t.Fatal(err)
	}
	h.restart()
	if st := h.svc.Status(); st.CredentialProblem == "" || st.Coverage != CoverageNotWatched {
		t.Fatalf("at the start: %+v", st)
	}
	h.writeCredential(h.fake.credential)
	h.beat()
	if st := h.svc.Status(); st.CredentialProblem != "" || st.Ready || len(h.fake.sent()) != 0 {
		t.Fatalf("fixed, not ready: %+v", st)
	}
	if err := os.Remove(h.cfg.CredentialFile); err != nil {
		t.Fatal(err)
	}
	h.beat()
	if st := h.svc.Status(); st.CredentialProblem == "" || len(h.fake.sent()) != 0 {
		t.Fatalf("removed, not ready: %+v", st)
	}
}
