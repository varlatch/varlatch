// SPDX-License-Identifier: AGPL-3.0-or-later

package httpserver

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/varlatch/varlatch/go/lib/backup/hosted"
	"github.com/varlatch/varlatch/go/lib/release"
	"github.com/varlatch/varlatch/go/server/backups"
	"github.com/varlatch/varlatch/go/server/upgradecheck"
	"github.com/varlatch/varlatch/go/server/upgraderequests"
	"github.com/varlatch/varlatch/go/server/write"
)

// The web upgrade's request on a hosted-only installation (ADR-0040): its 8
// KiB cap, counted as read, before anything is decoded; the Origin,
// besides the dashboard bearer; the credential never answered.

type countingHosted struct {
	calls int
	// notOnly: an S3 destination is named; err: that cannot be decided.
	notOnly bool
	err     error
}

func (c *countingHosted) HostedOnly() (bool, error) { return !c.notOnly && c.err == nil, c.err }
func (c *countingHosted) PasteCheck(context.Context, hosted.ReadCredential) (backups.HostedIdentity, error) {
	c.calls++
	return backups.HostedIdentity{}, &backups.PasteRefusal{Class: backups.PasteAmbiguous, Message: "lists none of this host's archives"}
}

func TestTheUpgradeRequestsBodyAndOrigin(t *testing.T) {
	ch := &countingHosted{}
	svc := &upgraderequests.Service{DataDir: t.TempDir(), ConfigDir: t.TempDir(), Version: "0.51.0",
		Installation: func(context.Context) (string, error) { return "inst_test", nil },
		Preflight: func(context.Context) upgradecheck.Report {
			return upgradecheck.Report{Target: &release.Target{Version: "0.52.0", Verified: &release.VerifiedTarget{}},
				Lines: []upgradecheck.Line{{ID: upgradecheck.LineHelper, Status: upgradecheck.Pass}}}
		},
		Hosted: ch, Staging: &upgraderequests.Staging{}}
	s, _, _, logs, ta := newTestServerAuth(t, func(o *Options) { o.UpgradeRequests = svc })
	svc.Writer, svc.Approvals = &write.Writer{Store: ta.store, Gates: write.NewGates()}, ta.svc
	const origin = "http://127.0.0.1:8686"
	browser := func(extra map[string]string) map[string]string {
		h := map[string]string{"Authorization": "Bearer " + ta.tokens["browser"], "Content-Type": "application/json", "Origin": origin}
		for k, v := range extra {
			if v == "" {
				delete(h, k)
			} else {
				h[k] = v
			}
		}
		return h
	}
	tok := "vlbt_" + strings.Repeat("M", 43)
	req := "upr_" + strings.Repeat("a", 26)
	body := func(pad int) string {
		return `{"version":"0.52.0","requestId":"` + req + `","readCredential":{"kind":"token","value":"` + tok + `"},"pad":"` + strings.Repeat("x", pad) + `"}`
	}
	exact := body(0)
	// The ADR's 8 KiB, as a number: not the constant under test.
	const capBytes = 8192
	at := body(capBytes - len(exact))
	over := at + " "
	if len(at) != capBytes || len(over) != capBytes+1 {
		t.Fatalf("sizes %d %d", len(at), len(over))
	}
	// One byte over, with Content-Length and chunked: refused before
	// anything is decoded or authenticated.
	if w := do(s, "POST", upgradeRequestPath, over, browser(nil)); w.Code != http.StatusRequestEntityTooLarge || strings.Contains(w.Body.String(), tok) {
		t.Fatalf("over, with Content-Length: %d %s", w.Code, w.Body.String())
	}
	r := httptest.NewRequest("POST", upgradeRequestPath, io.NopCloser(strings.NewReader(over)))
	r.ContentLength = -1
	for k, v := range browser(nil) {
		r.Header.Set(k, v)
	}
	w := httptest.NewRecorder()
	s.ServeHTTP(w, r)
	if w.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("over, chunked: %d %s", w.Code, w.Body.String())
	}
	// Without the Origin, or with another one: refused before any call.
	for _, o := range []string{"", "https://evil.example"} {
		if w := do(s, "POST", upgradeRequestPath, exact, browser(map[string]string{"Origin": o})); w.Code != http.StatusForbidden || !strings.Contains(w.Body.String(), `"reason":"origin"`) {
			t.Fatalf("origin %q: %d %s", o, w.Code, w.Body.String())
		}
	}
	// A cookie without the bearer is no dashboard session: exactly the
	// unauthenticated answer.
	if w := do(s, "POST", upgradeRequestPath, exact, browser(map[string]string{"Authorization": "", "Cookie": "varlatch_session=x"})); w.Code != http.StatusUnauthorized ||
		!strings.Contains(w.Body.String(), `"code":"AUTHENTICATION_REQUIRED"`) {
		t.Fatalf("a cookie alone: %d %s", w.Code, w.Body.String())
	}
	// At the cap: read and decoded (not 413); the credential before the
	// step-up is refused as such, never echoed.
	if w := do(s, "POST", upgradeRequestPath, at, browser(nil)); w.Code != http.StatusUnprocessableEntity || !strings.Contains(w.Body.String(), `"code":"VALIDATION_FAILED"`) ||
		!strings.Contains(w.Body.String(), "not before the step-up") || strings.Contains(w.Body.String(), tok) {
		t.Fatalf("at the cap: %d %s", w.Code, w.Body.String())
	}
	if ch.calls != 0 {
		t.Fatalf("the paste check ran %d times", ch.calls)
	}
	if strings.Contains(logs.String(), tok) || strings.Contains(logs.String(), "MMMMMMMM") {
		t.Fatal("the access log carries the credential")
	}
}
