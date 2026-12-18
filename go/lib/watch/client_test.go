// SPDX-License-Identifier: Apache-2.0

package watch

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func answering(t *testing.T, status int, body string) *Client {
	return testService(t, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(status)
		_, _ = w.Write([]byte(body))
	})
}

func beat(c *Client, cred string) (BeatAnswer, error) {
	return c.Beat(context.Background(), cred, Beat{InstallationID: "inst_test", Run: strings.Repeat("u", 22)})
}

func TestBeatAnswerNextIsClamped(t *testing.T) {
	cred := testCredential(t)
	for next, want := range map[string]time.Duration{"0": 60 * time.Second, "10": 60 * time.Second, "300": 300 * time.Second, "900": 900 * time.Second, "86400": 900 * time.Second} {
		c := answering(t, 200, `{"next":`+next+`,"monitoring":"watching","reason":"","warning":""}`)
		a, err := beat(c, cred)
		if err != nil || a.Next != want {
			t.Fatalf("next %s: got %v, %v; want %v", next, a.Next, err, want)
		}
	}
}

func TestBeatAnswerRefusesWhatIsNotTheContract(t *testing.T) {
	cred := testCredential(t)
	for name, body := range map[string]string{
		"an unknown member":       `{"next":300,"monitoring":"watching","reason":"","warning":"","extra":1}`,
		"a missing member":        `{"next":300,"monitoring":"watching","reason":""}`,
		"a name twice":            `{"next":300,"next":300,"monitoring":"watching","reason":"","warning":""}`,
		"a key in another case":   `{"Next":300,"monitoring":"watching","reason":"","warning":""}`,
		"null for a member":       `{"next":300,"monitoring":"watching","reason":null,"warning":""}`,
		"next written 300.0":      `{"next":300.0,"monitoring":"watching","reason":"","warning":""}`,
		"next as a string":        `{"next":"300","monitoring":"watching","reason":"","warning":""}`,
		"an unknown state":        `{"next":300,"monitoring":"paused","reason":"","warning":""}`,
		"a reason of another":     `{"next":300,"monitoring":"suspended","reason":"plan","warning":""}`,
		"watching with a reason":  `{"next":300,"monitoring":"watching","reason":"snoozed","warning":""}`,
		"an unknown warning":      `{"next":300,"monitoring":"watching","reason":"","warning":"other"}`,
		"trailing data":           `{"next":300,"monitoring":"watching","reason":"","warning":""}x`,
		"an array":                `[]`,
		"over 4 KiB":              `{"next":300,"monitoring":"watching","reason":"","warning":""}` + strings.Repeat(" ", MaxAnswerBytes),
		"a byte-order mark first": "\xef\xbb\xbf" + `{"next":300,"monitoring":"watching","reason":"","warning":""}`,
	} {
		c := answering(t, 200, body)
		_, err := beat(c, cred)
		f, ok := err.(*Failure)
		if !ok || f.Kind != KindMalformed {
			t.Errorf("%s: got %v, want malformed", name, err)
		}
	}
	for _, body := range []string{
		`{"next":300,"monitoring":"suspended","reason":"canaries","warning":""}`,
		`{"next":300,"monitoring":"stopped","reason":"customer","warning":"possible_overlap"}`,
		`{"next":300,"monitoring":"watching","reason":"","warning":""}` + " \n",
	} {
		if _, err := beat(answering(t, 200, body), cred); err != nil {
			t.Errorf("%s: %v", body, err)
		}
	}
}

func TestAnErrorAnswerOver4KiBIsMalformed(t *testing.T) {
	c := answering(t, 503, `{"error":{"code":"MAINTENANCE","message":"`+strings.Repeat("m", MaxAnswerBytes)+`"}}`)
	_, err := beat(c, testCredential(t))
	if f, ok := err.(*Failure); !ok || f.Kind != KindMalformed {
		t.Fatalf("got %v, want malformed", err)
	}
}

// TestRedirectsAreRefused: a 3xx is a failed request, never followed, and
// the credential never reaches the other origin.
func TestRedirectsAreRefused(t *testing.T) {
	var reached atomic.Int32
	other := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		reached.Add(1)
		w.WriteHeader(200)
		_, _ = fmt.Fprint(w, `{"next":300,"monitoring":"watching","reason":"","warning":""}`)
	}))
	defer other.Close()
	for _, status := range []int{301, 302, 307, 308} {
		c := testService(t, func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, other.URL+"/watch/v1/beats", status)
		})
		_, err := beat(c, testCredential(t))
		f, ok := err.(*Failure)
		if !ok || f.Kind != KindRetry || f.Status != status {
			t.Fatalf("%d: got %v, want a failure to retry", status, err)
		}
	}
	if reached.Load() != 0 {
		t.Fatal("a redirect was followed")
	}
}

func TestBeatSendsTheBearerAndTheBody(t *testing.T) {
	cred := testCredential(t)
	var got Beat
	var auth string
	c := testService(t, func(w http.ResponseWriter, r *http.Request) {
		auth = r.Header.Get("Authorization")
		buf := make([]byte, MaxBodyBytes+1)
		n, _ := r.Body.Read(buf)
		var derr *DecodeError
		got, derr = DecodeBeat(buf[:n])
		if derr != nil || r.URL.Path != "/watch/v1/beats" || r.Method != http.MethodPost {
			w.WriteHeader(400)
			return
		}
		_, _ = fmt.Fprint(w, `{"next":300,"monitoring":"watching","reason":"","warning":""}`)
	})
	run, _ := NewRun()
	if _, err := c.Beat(context.Background(), cred, Beat{InstallationID: "inst_test", Run: run, Held: true}); err != nil {
		t.Fatal(err)
	}
	if auth != "Bearer "+cred || !got.Held || got.Run != run || !ValidRun(run) {
		t.Fatalf("sent a bearer: %v, %+v", auth != "", got)
	}
}

func TestMetaAndRedeem(t *testing.T) {
	if _, err := answering(t, 200, `{"protocol":2,"beatSeconds":300}`).Meta(context.Background()); err == nil || err.(*Failure).Kind != KindUnsupported {
		t.Fatalf("protocol 2: %v", err)
	}
	if m, err := answering(t, 200, `{"protocol":1,"beatSeconds":300}`).Meta(context.Background()); err != nil || m.BeatSeconds != 300 {
		t.Fatalf("meta: %v %v", m, err)
	}
	cred := testCredential(t)
	ref := "hbi_" + strings.Repeat("abcd2345", 3) + "ab"
	// The portal is on the service's public origin, which may not be the
	// watcher's: its link is the one the service gave, as checked.
	ok := `{"watcherCredential":"` + cred + `","installationRef":"` + ref + `","attempt":2,"generation":3,"repaired":false,"portalUrl":"https://backup.example/portal/` + ref + `"}`
	c := answering(t, 200, ok)
	r := Redemption{PairingCode: testCode(t), RedemptionID: strings.Repeat("r", 22), Attempt: 2, InstallationID: "inst_test"}
	red, err := c.Redeem(context.Background(), r)
	if err != nil || red.WatcherCredential != cred || red.Generation != 3 || red.PortalURL != "https://backup.example/portal/"+ref {
		t.Fatalf("redeem: %+v %v", red.PortalURL, err)
	}
	r.Attempt = 1
	if _, err := c.Redeem(context.Background(), r); err == nil || err.(*Failure).Kind != KindMalformed {
		t.Fatalf("another attempt's answer: %v", err)
	}
}

// The installation reference is the service's form, and the portal link the
// service's https address of this server, echoing no secret; anything else is
// a malformed answer, never printed.
func TestRedeemedRefAndPortalLink(t *testing.T) {
	cred := testCredential(t)
	random := strings.TrimPrefix(cred, "vlwh_")
	ref := "hbi_" + strings.Repeat("q", 26)
	answer := func(ref, portal string) string {
		return `{"watcherCredential":"` + cred + `","installationRef":"` + ref + `","attempt":1,"generation":1,"repaired":false,"portalUrl":` + strconvQuote(portal) + `}`
	}
	r := Redemption{PairingCode: testCode(t), RedemptionID: strings.Repeat("r", 22), Attempt: 1, InstallationID: "inst_test"}
	good := "https://portal.example:8443/portal/" + ref
	if red, err := answering(t, 200, answer(ref, good)).Redeem(context.Background(), r); err != nil || red.PortalURL != good {
		t.Fatalf("a good link: %+v %v", red, err)
	}
	for name, c := range map[string][2]string{
		"a ref holding the credential": {"hbi_" + cred, good},
		"a ref of another form":        {"hbi_ABCDEFGHIJKLMNOPQRSTUVWXYZ", good},
		"a short ref":                  {"hbi_abc", good},
		"http":                         {ref, "http://portal.example/portal/" + ref},
		"another path":                 {ref, "https://portal.example/x/" + ref},
		"another ref in the path":      {ref, "https://portal.example/portal/hbi_" + strings.Repeat("z", 26)},
		"a query":                      {ref, good + "?k=" + random},
		"a fragment":                   {ref, good + "#" + random},
		"user information":             {ref, "https://" + random + "@portal.example/portal/" + ref},
		"the credential in the host":   {ref, "https://" + strings.ToLower(random[:20]) + ".example/portal/" + ref},
		"the whole credential":         {ref, "https://portal.example/portal/" + ref + "/" + cred},
		"escaped path":                 {ref, "https://portal.example/portal/%68bi_" + strings.Repeat("q", 26)},
		"not a URL":                    {ref, "portal"},
		"too long":                     {ref, "https://" + strings.Repeat("a", 600) + ".example/portal/" + ref},
	} {
		_, err := answering(t, 200, answer(c[0], c[1])).Redeem(context.Background(), r)
		var f *Failure
		if !errors.As(err, &f) || f.Kind != KindMalformed || strings.Contains(err.Error(), random) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// Next is clamped in seconds, so the largest whole number the contract takes,
// and one past a duration's range, are 900 seconds.
func TestNextIsClampedBeforeItIsADuration(t *testing.T) {
	for next, want := range map[string]time.Duration{
		"0": MinNext, "59": MinNext, "60": MinNext, "300": 300 * time.Second, "900": MaxNext, "901": MaxNext,
		"9223372036": MaxNext, "9223372037": MaxNext, "10000000000": MaxNext, "9007199254740991": MaxNext,
	} {
		a, f := decodeBeatAnswer([]byte(`{"next":` + next + `,"monitoring":"watching","reason":"","warning":""}`))
		if f != nil || a.Next != want {
			t.Errorf("next %s: %v %v", next, a.Next, f)
		}
	}
	if _, f := decodeBeatAnswer([]byte(`{"next":9007199254740992,"monitoring":"watching","reason":"","warning":""}`)); f == nil {
		t.Error("next past the largest safe integer was taken")
	}
}

// A known code is acted on only in the watch contract's envelope, with
// whole-number waits; WE1's bare and proxy 429s stay RATE_LIMITED with
// Retry-After's wait.
func TestTheErrorEnvelopeIsStrict(t *testing.T) {
	now := time.Now()
	env := func(inner string) []byte {
		return []byte(`{"error":{"code":"REPAIR_NEEDED","message":"m","requestId":"r"` + inner + `}}`)
	}
	if f := Classify(RouteBeat, 401, http.Header{}, env(""), now); f.Kind != KindError || f.Code != RepairNeeded {
		t.Fatalf("the contract's envelope: %+v", f)
	}
	for name, body := range map[string][]byte{
		"an unknown member":         env(`,"extra":1`),
		"an unknown top member":     []byte(`{"error":{"code":"REPAIR_NEEDED","message":"m","requestId":"r"},"x":1}`),
		"no requestId":              []byte(`{"error":{"code":"REPAIR_NEEDED","message":"m"}}`),
		"a number message":          []byte(`{"error":{"code":"REPAIR_NEEDED","message":1,"requestId":"r"}}`),
		"details not an object":     env(`,"details":"x"`),
		"a fractional wait":         env(`,"retryAfterSeconds":1.5`),
		"an exponent wait":          env(`,"retryAfterSeconds":1e2`),
		"a negative wait":           env(`,"retryAfterSeconds":-1`),
		"a wait past a safe number": env(`,"retryAfterSeconds":9007199254740992`),
	} {
		if f := Classify(RouteBeat, 401, http.Header{}, body, now); f.Kind != KindMalformed || PairAgain(f) {
			t.Errorf("%s: %+v", name, f)
		}
	}
	if f := Classify(RouteBeat, 503, http.Header{}, []byte(`{"error":{"code":"MAINTENANCE","message":"m","requestId":"r","retryAfterSeconds":120}}`), now); f.Kind != KindError || f.Wait != 120*time.Second {
		t.Fatalf("a whole-number wait: %+v", f)
	}
	header := http.Header{"Retry-After": {"90"}}
	for name, body := range map[string][]byte{
		"bare":                           nil,
		"a proxy's page":                 []byte("<html>slow down</html>"),
		"a loose envelope":               []byte(`{"error":{"code":"RATE_LIMITED","retryAfterSeconds":1.5}}`),
		"a loose envelope, another code": []byte(`{"error":{"code":"REPAIR_NEEDED"}}`),
	} {
		if f := Classify(RouteBeat, 429, header, body, now); f.Kind != KindError || f.Code != RateLimited || f.Wait != 90*time.Second {
			t.Errorf("429 %s: %+v", name, f)
		}
	}
	if f := Classify(RouteBeat, 429, header, []byte(`{"error":{"code":"RATE_LIMITED","message":"m","requestId":"r","retryAfterSeconds":120}}`), now); f.Code != RateLimited || f.Wait != 120*time.Second {
		t.Errorf("429 with the contract's wait: %+v", f)
	}
	if f := Classify(RouteBeat, 429, header, env(""), now); f.Kind != KindMalformed {
		t.Errorf("429 naming another code: %+v", f)
	}
	// A malformed answer's code and body wait are not acted on; a valid
	// Retry-After header still is.
	maint := http.Header{"Retry-After": {"240"}}
	for name, body := range map[string][]byte{
		"an extra member": []byte(`{"error":{"code":"MAINTENANCE","message":"m","requestId":"r","retryAfterSeconds":600,"extra":1}}`),
		"another status":  []byte(`{"error":{"code":"REPAIR_NEEDED","message":"m","requestId":"r","retryAfterSeconds":600}}`),
	} {
		if f := Classify(RouteBeat, 503, maint, body, now); f.Kind != KindMalformed || f.Code != "" || f.Wait != 240*time.Second {
			t.Errorf("a malformed 503, %s: %+v", name, f)
		}
	}
	if f := Classify(RouteBeat, 503, http.Header{"Retry-After": {"soon"}}, env(`,"x":1`), now); f.Kind != KindMalformed || f.Wait != 0 {
		t.Errorf("an invalid header: %+v", f)
	}
}

func strconvQuote(s string) string { b, _ := json.Marshal(s); return string(b) }

func TestOrigin(t *testing.T) {
	for in, want := range map[string]string{"https://Watch.Example": "https://watch.example", "https://w.example:443/": "https://w.example", "https://w.example:8443": "https://w.example:8443"} {
		if got, err := Origin(in); err != nil || got != want {
			t.Errorf("%s: %s %v", in, got, err)
		}
	}
	for _, in := range []string{"http://w.example", "https://w.example/watch", "https://u@w.example", "https://w.example?x", "w.example"} {
		if _, err := Origin(in); err == nil {
			t.Errorf("%s accepted", in)
		}
	}
}

func TestARefusedRedemptionKeepsItsReason(t *testing.T) {
	for _, reason := range []string{"not_entitled", "watcher_disabled", "no_verified_contact", "server_limit", "capacity", "trial_used"} {
		body := `{"error":{"code":"NOT_ENTITLED","message":"m","requestId":"r","details":{"reason":"` + reason + `"}}}`
		if f := Classify(RouteRedeem, 403, nil, []byte(body), time.Now()); f.Code != NotEntitled || f.DetailReason != reason {
			t.Errorf("%s: %+v", reason, f)
		}
	}
}
