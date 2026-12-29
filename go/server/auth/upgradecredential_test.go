// SPDX-License-Identifier: AGPL-3.0-or-later

package auth_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/varlatch/varlatch/go/lib/backup/hosted"
	"github.com/varlatch/varlatch/go/lib/release"
	"github.com/varlatch/varlatch/go/lib/upgraderequest"
	"github.com/varlatch/varlatch/go/server/backups"
	"github.com/varlatch/varlatch/go/server/domainerr"
	"github.com/varlatch/varlatch/go/server/jsvalue"
	"github.com/varlatch/varlatch/go/server/upgradecheck"
	"github.com/varlatch/varlatch/go/server/upgraderequests"
)

// A web upgrade on a hosted-only installation (ADR-0040): the request's read
// credential, with the real approvals.

// fakeHosted is the backup side: hosted-only or not, and a paste check
// that counts its calls (each one would be outbound work).
type fakeHosted struct {
	hostedOnly bool
	// hostedErr: the selection cannot be read.
	hostedErr error
	calls     atomic.Int32
	// tokens are the parsed tokens the checks were given (the request's
	// own copies, which it clears).
	tokens [][]byte
	refuse error
	// block, when set, holds the check until it is closed.
	block chan struct{}
	seen  []string
	mu    sync.Mutex
}

var testIdentity = backups.HostedIdentity{Name: "hosted", Origin: "https://backup.example", InstallationRef: "hbi_test"}

func (f *fakeHosted) HostedOnly() (bool, error) { return f.hostedOnly, f.hostedErr }

func (f *fakeHosted) PasteCheck(ctx context.Context, cred hosted.ReadCredential) (backups.HostedIdentity, error) {
	f.calls.Add(1)
	f.mu.Lock()
	f.seen = append(f.seen, cred.Kind())
	f.tokens = append(f.tokens, cred.Token)
	f.mu.Unlock()
	if f.block != nil {
		<-f.block
	}
	return testIdentity, f.refuse
}

// marker is a Download Token made at runtime, never a literal.
func marker(c string) string { return "vlbt_" + strings.Repeat(c, 43) }

func supplied(kind, value string) *upgraderequests.Supplied {
	return &upgraderequests.Supplied{Kind: kind, Secret: []byte(value), Received: time.Now()}
}

func (w *upgradeWorld) hostedOnly(f *fakeHosted) *upgraderequests.Staging {
	st := &upgraderequests.Staging{}
	w.svc.Hosted, w.svc.Staging = f, st
	return st
}

// approved asks for and approves the request id's step-up: its approval.
func (w *upgradeWorld) approved(t *testing.T, id string) string {
	t.Helper()
	a := w.ask(t, id)
	if err := w.approve(t, a, w.key); err != nil {
		t.Fatal(err)
	}
	return a
}

// assertNotPersisted searches every file the test made (the data and
// configuration directories, the database and its WAL) for each secret
// and its base64, hex and SHA-256 forms.
func assertNotPersisted(t *testing.T, root string, logs []byte, secrets ...string) {
	t.Helper()
	var forms [][]byte
	for _, s := range secrets {
		sum := sha256.Sum256([]byte(s))
		forms = append(forms, []byte(s), []byte(base64.StdEncoding.EncodeToString([]byte(s))), []byte(base64.RawURLEncoding.EncodeToString([]byte(s))),
			[]byte(hex.EncodeToString([]byte(s))), []byte(hex.EncodeToString(sum[:])))
	}
	check := func(where string, b []byte) {
		for _, f := range forms {
			if bytes.Contains(b, f) {
				t.Fatalf("the read credential (a form of it) is in %s", where)
			}
		}
	}
	check("the logs", logs)
	files := 0
	_ = filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return nil
		}
		b, err := os.ReadFile(p)
		if err == nil {
			files++
			check(p, b)
		}
		return nil
	})
	if files == 0 {
		t.Fatal("no file was searched")
	}
}

// Hosted-only: without a credential the approved request is refused
// before anything is filed; a credential before the step-up is refused
// (it travels once, with the approved request); a passing check stages
// it before the request is visible and files the request; nothing of it
// is ever written.
func TestAHostedOnlyUpgradeNeedsAPastedReadCredential(t *testing.T) {
	w := newUpgradeWorld(t)
	f := &fakeHosted{hostedOnly: true}
	st := w.hostedOnly(f)
	tok := marker("Q")
	if _, err := w.svc.RequestWith(w.e.ctx, w.req(), "0.52.0", requestID("a"), "", supplied("token", tok)); codeOf(err) != "VALIDATION_FAILED" {
		t.Fatalf("a credential before the step-up: %v", err)
	}
	a := w.approved(t, requestID("a"))
	if _, err := w.svc.RequestWith(w.e.ctx, w.req(), "0.52.0", requestID("a"), a, nil); reasonOf(err) != upgraderequests.ReasonCredentialNeeded {
		t.Fatalf("no credential: %v", err)
	}
	if f.calls.Load() != 0 {
		t.Fatal("a check ran without a credential")
	}
	c := supplied("token", tok)
	held := c.Secret
	s, err := w.svc.RequestWith(w.e.ctx, w.req(), "0.52.0", requestID("a"), a, c)
	if err != nil || s.State != "waiting" {
		t.Fatalf("%+v %v", s, err)
	}
	if !st.Held(requestID("a")) || f.calls.Load() != 1 {
		t.Fatal("the credential was not staged after its check")
	}
	if r, err := upgraderequest.ReadRequest(w.data); err != nil || r == nil || r.ID != requestID("a") {
		t.Fatalf("not filed: %+v %v", r, err)
	}
	if c.Secret != nil {
		t.Fatal("the request kept its own reference to the credential")
	}
	// Claimed once; its bytes zeroed when dropped.
	got := st.Claim(requestID("a"))
	if got == nil || string(got.Secret()) != tok || got.Identity != testIdentity || got.RequestedBy != w.me.identityID {
		t.Fatalf("the claim: %+v", got)
	}
	if st.Claim(requestID("a")) != nil {
		t.Fatal("claimed twice")
	}
	got.Drop()
	if len(held) != len(tok) || !bytes.Equal(held, make([]byte, len(held))) || got.Secret() != nil {
		t.Fatal("dropped, but not zeroed")
	}
	raw, _ := json.Marshal(s.JS())
	if bytes.Contains(raw, []byte(tok)) {
		t.Fatal("the answer carries the credential")
	}
	assertNotPersisted(t, filepath.Dir(w.data), nil, tok)
}

// With an S3 destination named the gate checks that copy: a credential
// sent anyway is refused before any call is made with it, and nothing is
// held; without one the request is filed as before.
func TestAReadCredentialIsRefusedWhenS3IsTheGate(t *testing.T) {
	w := newUpgradeWorld(t)
	f := &fakeHosted{hostedOnly: false}
	st := w.hostedOnly(f)
	a := w.approved(t, requestID("a"))
	if _, err := w.svc.RequestWith(w.e.ctx, w.req(), "0.52.0", requestID("a"), a, supplied("token", marker("S"))); reasonOf(err) != upgraderequests.ReasonCredentialNotUsed {
		t.Fatalf("%v", err)
	}
	if f.calls.Load() != 0 || st.Held(requestID("a")) {
		t.Fatal("the credential was used or held")
	}
	if s, err := w.svc.RequestWith(w.e.ctx, w.req(), "0.52.0", requestID("a"), a, nil); err != nil || s.State != "waiting" {
		t.Fatalf("the bucket's gate changed: %+v %v", s, err)
	}
}

// A refused check files nothing and holds nothing; the approval and the
// attempt are spent all the same; the message is the check's own.
// A malformed credential is refused before any call.
func TestARefusedPasteCheckFilesNothing(t *testing.T) {
	w := newUpgradeWorld(t)
	f := &fakeHosted{hostedOnly: true, refuse: &backups.PasteRefusal{Class: backups.PasteAmbiguous, Message: "this Download Token lists none of this host's archives"}}
	st := w.hostedOnly(f)
	a := w.approved(t, requestID("a"))
	if _, err := w.svc.RequestWith(w.e.ctx, w.req(), "0.52.0", requestID("a"), a, supplied("key", `{"kind":"varlatch-archive-read-key"}`)); codeOf(err) != "VALIDATION_FAILED" || f.calls.Load() != 0 {
		t.Fatalf("a malformed key: %v (%d calls)", err, f.calls.Load())
	}
	tok := marker("R")
	_, err := w.svc.RequestWith(w.e.ctx, w.req(), "0.52.0", requestID("a"), a, supplied("token", tok))
	var de *domainerr.Error
	if reasonOf(err) != upgraderequests.ReasonCredential || !strings.Contains(err.Error(), "lists none") {
		t.Fatalf("%v", err)
	}
	if asDomain(err, &de); !strings.Contains(stringifyDetails(de), `"check":"ambiguous"`) {
		t.Fatalf("details: %s", stringifyDetails(de))
	}
	if r, _ := upgraderequest.ReadRequest(w.data); r != nil || st.Held(requestID("a")) || w.events(upgraderequests.RequestedEvent) != 0 {
		t.Fatal("filed or held after a refused check")
	}
	// The approval was consumed before the check: a replay is refused.
	f.refuse = nil
	if _, err := w.svc.RequestWith(w.e.ctx, w.req(), "0.52.0", requestID("a"), a, supplied("token", tok)); err == nil {
		t.Fatal("the approval was used twice")
	}
	if f.calls.Load() != 1 {
		t.Fatalf("a replay reached the check (%d calls)", f.calls.Load())
	}
	assertNotPersisted(t, filepath.Dir(w.data), nil, tok)
}

// At most 5 attempts in a rolling hour, charged before any outbound work,
// whether they pass or fail; the sixth names the next allowed time.
func TestUpgradeAttemptsAreLimited(t *testing.T) {
	w := newUpgradeWorld(t)
	f := &fakeHosted{hostedOnly: true, refuse: &backups.PasteRefusal{Class: backups.PasteFailed, Message: "the listing failed"}}
	w.hostedOnly(f)
	ids := "abcdefgh"
	for i := 0; i < 5; i++ { // the ADR's 5, not the constant under test
		id := requestID(string(ids[i]))
		a := w.approved(t, id)
		if _, err := w.svc.RequestWith(w.e.ctx, w.req(), "0.52.0", id, a, supplied("token", marker("L"))); reasonOf(err) != upgraderequests.ReasonCredential {
			t.Fatalf("attempt %d: %v", i+1, err)
		}
	}
	id := requestID("g")
	a := w.approved(t, id)
	_, err := w.svc.RequestWith(w.e.ctx, w.req(), "0.52.0", id, a, supplied("token", marker("L")))
	var de *domainerr.Error
	if codeOf(err) != "RATE_LIMITED" || !asDomain(err, &de) || !strings.Contains(stringifyDetails(de), "nextAttemptAt") {
		t.Fatalf("the sixth: %v", err)
	}
	if f.calls.Load() != 5 {
		t.Fatalf("the sixth reached the check (%d calls)", f.calls.Load())
	}
	// An hour on, one more is allowed (the approval was not spent).
	w.e.clock.add(time.Hour)
	if _, err := w.svc.RequestWith(w.e.ctx, w.req(), "0.52.0", id, a, supplied("token", marker("L"))); codeOf(err) == "RATE_LIMITED" {
		t.Fatalf("an hour later: %v", err)
	}
}

// One request in flight: a second while one is being checked is refused
// (409) before anything.
func TestOneUpgradeRequestInFlight(t *testing.T) {
	w := newUpgradeWorld(t)
	f := &fakeHosted{hostedOnly: true, block: make(chan struct{})}
	st := w.hostedOnly(f)
	a := w.approved(t, requestID("a"))
	b := w.approved(t, requestID("b"))
	done := make(chan error, 1)
	go func() {
		_, err := w.svc.RequestWith(w.e.ctx, w.req(), "0.52.0", requestID("a"), a, supplied("token", marker("F")))
		done <- err
	}()
	for f.calls.Load() == 0 {
		time.Sleep(time.Millisecond)
	}
	if _, err := w.svc.RequestWith(w.e.ctx, w.req(), "0.52.0", requestID("b"), b, supplied("token", marker("G"))); reasonOf(err) != upgraderequests.ReasonInFlight {
		t.Fatalf("the second: %v", err)
	}
	close(f.block)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if !st.Held(requestID("a")) || st.Held(requestID("b")) {
		t.Fatal("the wrong credential is held")
	}
}

// Lifetime: a cancel and an expiry drop the held credential; the
// ceiling drops it, and a claim after it finds nothing.
func TestAHeldCredentialEndsWithItsRequest(t *testing.T) {
	w := newUpgradeWorld(t)
	f := &fakeHosted{hostedOnly: true}
	st := w.hostedOnly(f)
	a := w.approved(t, requestID("a"))
	if _, err := w.svc.RequestWith(w.e.ctx, w.req(), "0.52.0", requestID("a"), a, supplied("token", marker("C"))); err != nil {
		t.Fatal(err)
	}
	if _, err := w.svc.Cancel(w.e.ctx, w.req(), requestID("a")); err != nil || st.Held(requestID("a")) {
		t.Fatalf("held after its cancel: %v", err)
	}
	b := w.approved(t, requestID("b"))
	if _, err := w.svc.RequestWith(w.e.ctx, w.req(), "0.52.0", requestID("b"), b, supplied("token", marker("E"))); err != nil {
		t.Fatal(err)
	}
	w.e.clock.add(11 * time.Minute)
	if err := w.svc.Pass(w.e.ctx); err != nil || st.Held(requestID("b")) {
		t.Fatalf("held after its expiry: %v", err)
	}
	// The ceiling, by the staging's clock.
	now := time.Now()
	clockAt := now
	st.Now = func() time.Time { return clockAt }
	c := w.approved(t, requestID("c"))
	sc := supplied("token", marker("H"))
	sc.Received = now
	if _, err := w.svc.RequestWith(w.e.ctx, w.req(), "0.52.0", requestID("c"), c, sc); err != nil {
		t.Fatal(err)
	}
	clockAt = now.Add(30*time.Minute - time.Millisecond)
	if got := st.Claim(requestID("c")); got == nil {
		t.Fatal("dropped before its ceiling")
	} else {
		st.Stage(requestID("c"), &upgraderequests.Supplied{Kind: "token", Secret: []byte(marker("H")), Received: now}, testIdentity, "")
	}
	clockAt = now.Add(30 * time.Minute) // the ADR's 30 minutes
	if st.Claim(requestID("c")) != nil {
		t.Fatal("claimed past its ceiling")
	}
}

func asDomain(err error, de **domainerr.Error) bool {
	e, ok := err.(*domainerr.Error)
	if ok {
		*de = e
	}
	return ok
}

func stringifyDetails(de *domainerr.Error) string {
	if de == nil {
		return ""
	}
	return string(jsvalue.Stringify(de.Details))
}

// The pasted credential's bound: 8 KiB, a byte more refused before any
// call, even when its content would parse (a key padded with white space).
func TestAPastedCredentialIsBounded(t *testing.T) {
	w := newUpgradeWorld(t)
	f := &fakeHosted{hostedOnly: true}
	st := w.hostedOnly(f)
	key, _ := json.Marshal(map[string]any{"kind": hosted.ReadKeyKind, "version": 1, "installationId": "inst_test", "slot": "hbi_test", "endpoint": "https://store.example",
		"region": "r", "bucket": "bucket", "prefix": "hbi_test/", "accessKeyId": "AKIA" + strings.Repeat("B", 8), "secretAccessKey": strings.Repeat("b", 20)})
	if _, err := hosted.ParseReadKey(key); err != nil {
		t.Fatal(err)
	}
	padded := string(key) + strings.Repeat(" ", 8192+1-len(key))
	a := w.approved(t, requestID("a"))
	if _, err := w.svc.RequestWith(w.e.ctx, w.req(), "0.52.0", requestID("a"), a, supplied("key", padded)); codeOf(err) != "VALIDATION_FAILED" || !strings.Contains(err.Error(), "8192 bytes") {
		t.Fatalf("one byte over: %v", err)
	}
	if f.calls.Load() != 0 || st.Held(requestID("a")) {
		t.Fatal("an oversized credential was used or held")
	}
	if _, err := w.svc.RequestWith(w.e.ctx, w.req(), "0.52.0", requestID("a"), a, supplied("key", padded[:8192])); err != nil || f.calls.Load() != 1 {
		t.Fatalf("at the bound: %v", err)
	}
}

// On a host that is behind, the next release is offered and the newest is
// not, with a pasted read credential as without one.
func TestAHostOffersTheNextRelease(t *testing.T) {
	for _, hostedOnly := range []bool{false, true} {
		w := newUpgradeWorld(t)
		judged := w.svc.Preflight
		w.svc.Preflight = func(ctx context.Context) upgradecheck.Report {
			r := judged(ctx)
			r.Target.Version = "0.53.0"
			for _, v := range []string{"0.52.0", "0.53.0"} {
				r.Path = append(r.Path, upgradecheck.Step{PathStep: release.PathStep{Version: v}, RollbackSafe: true})
			}
			return r
		}
		if hostedOnly {
			w.hostedOnly(&fakeHosted{hostedOnly: true})
		}
		if _, err := w.svc.Request(w.e.ctx, w.req(), "0.53.0", requestID("a"), ""); reasonOf(err) != "not-offered" {
			t.Errorf("hosted-only %v, the newest: %v", hostedOnly, err)
		}
		if _, err := w.svc.Request(w.e.ctx, w.req(), "0.52.0", requestID("a"), ""); codeOf(err) != "STEP_UP_REQUIRED" {
			t.Errorf("hosted-only %v, the next one: %v", hostedOnly, err)
		}
	}
}
