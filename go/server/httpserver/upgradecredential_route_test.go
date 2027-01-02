// SPDX-License-Identifier: AGPL-3.0-or-later

package httpserver

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"sync"
	"testing"

	"github.com/varlatch/varlatch/go/lib/release"
	"github.com/varlatch/varlatch/go/server/upgradecheck"
	"github.com/varlatch/varlatch/go/server/upgraderequests"
	"github.com/varlatch/varlatch/go/server/write"
)

// readCredential.value is decoded by hand into bytes, and the body the
// generated decoder reads has no value.
func TestTakeCredentialValue(t *testing.T) {
	tok := "vlbt_" + strings.Repeat("V", 43)
	for _, c := range []struct {
		name, body, want string
		taken            bool
	}{
		{"plain", `{"version":"0.52.0","readCredential":{"kind":"token","value":"` + tok + `"}}`, tok, true},
		{"escapes", `{"readCredential":{"kind":"key","value":"{\"a\":\"b\\\\c\\/d\"}\n\t\u0041\u00e9\ud83d\ude00\/\b\f\r"}}`, "", true},
		{"lone surrogate", `{"readCredential":{"kind":"key","value":"x\ud800y\udc00z"}}`, "", true},
		{"no credential", `{"version":"0.52.0"}`, "", false},
		{"no value", `{"readCredential":{"kind":"token"}}`, "", false},
		{"a number", `{"readCredential":{"kind":"token","value":12}}`, "", false},
		{"not an object", `{"readCredential":"x"}`, "", false},
		{"not JSON", `{"readCredential":{"value":"` + tok + `"`, "", false},
	} {
		t.Run(c.name, func(t *testing.T) {
			stripped, value, refused := takeCredentialValue([]byte(c.body))
			if refused {
				t.Fatalf("refused")
			}
			if !c.taken {
				if value != nil || string(stripped) != c.body {
					t.Fatalf("changed: %q %q", stripped, value)
				}
				return
			}
			// As encoding/json reads it.
			var ref struct {
				ReadCredential struct{ Value string } `json:"readCredential"`
			}
			if err := json.Unmarshal([]byte(c.body), &ref); err != nil {
				t.Fatal(err)
			}
			if c.want == "" {
				c.want = ref.ReadCredential.Value
			}
			if string(value) != c.want || c.want != ref.ReadCredential.Value {
				t.Fatalf("value %q, want %q", value, c.want)
			}
			if bytes.Contains(stripped, []byte(`"value"`)) || bytes.Contains(stripped, []byte(tok)) {
				t.Fatalf("the decoder would see it: %s", stripped)
			}
			if !bytes.Contains(stripped, []byte(`"readCredential":{"kind":`)) {
				t.Fatalf("the rest is gone: %s", stripped)
			}
		})
	}
	for _, bad := range []string{`"a\x"`, `"a\u12"`, `"a\u12g4"`, `"a` + "\x01" + `"`, `"a"b"`, `"a\"`, `a`} {
		if v, ok := unquoteJSON([]byte(bad)); ok {
			t.Errorf("%q: %q", bad, v)
		}
	}
}

// upgradeServer is the route's server on a hosted layout h decides, with
// the held credential values the route kept (testHooks).
func upgradeServer(t *testing.T, h *countingHosted) (http.Handler, map[string]string, func() [][]byte) {
	t.Helper()
	svc := &upgraderequests.Service{DataDir: t.TempDir(), ConfigDir: t.TempDir(), Version: "0.51.0",
		Installation: func(context.Context) (string, error) { return "inst_test", nil },
		Preflight: func(context.Context) upgradecheck.Report {
			return upgradecheck.Report{Target: &release.Target{Version: "0.52.0", Verified: &release.VerifiedTarget{}},
				Lines: []upgradecheck.Line{{ID: upgradecheck.LineHelper, Status: upgradecheck.Pass}}}
		},
		Hosted: h, Staging: &upgraderequests.Staging{}}
	s, _, _, _, ta := newTestServerAuth(t, func(o *Options) { o.UpgradeRequests = svc })
	svc.Writer, svc.Approvals = &write.Writer{Store: ta.store, Gates: write.NewGates()}, ta.svc
	var mu sync.Mutex
	var held [][]byte
	testHooks.credentialHeld = func(c *credentialValue) {
		mu.Lock()
		held = append(held, c.b)
		mu.Unlock()
	}
	t.Cleanup(func() { testHooks.credentialHeld = nil })
	headers := map[string]string{"Authorization": "Bearer " + ta.tokens["browser"], "Content-Type": "application/json", "Origin": "http://127.0.0.1:8686"}
	return s, headers, func() [][]byte { mu.Lock(); defer mu.Unlock(); out := held; held = nil; return out }
}

func without(h map[string]string, k string) map[string]string {
	out := map[string]string{}
	for key, v := range h {
		if key != k {
			out[key] = v
		}
	}
	return out
}

// The bytes the route decoded are zeroed once the request is answered:
// refused before the request service (the Origin), and handed to it and
// refused there (before the step-up).
func TestTheRouteClearsTheCredentialItDecoded(t *testing.T) {
	s, headers, held := upgradeServer(t, &countingHosted{})
	tok := "vlbt_" + strings.Repeat("C", 43)
	body := `{"version":"0.52.0","requestId":"upr_` + strings.Repeat("c", 26) + `","readCredential":{"kind":"token","value":"` + tok + `"}}`
	for _, c := range []struct {
		name   string
		header map[string]string
		want   string
	}{
		{"refused for its Origin", without(headers, "Origin"), `"reason":"origin"`},
		{"handed over, refused before the step-up", headers, "not before the step-up"},
	} {
		w := do(s, "POST", upgradeRequestPath, body, c.header)
		if !strings.Contains(w.Body.String(), c.want) || strings.Contains(w.Body.String(), tok) {
			t.Fatalf("%s: %d %s", c.name, w.Code, w.Body.String())
		}
		got := held()
		if len(got) != 1 || len(got[0]) != len(tok) {
			t.Fatalf("%s: held %d values", c.name, len(got))
		}
		if !bytes.Equal(got[0], make([]byte, len(tok))) {
			t.Fatalf("%s: the decoded credential outlived the request", c.name)
		}
	}
}

// The Origin check applies where a read credential is at stake: one sent, a
// hosted-only installation, or one that cannot tell; an S3 installation's
// request without one is as before.
func TestTheOriginCheckWhereACredentialIsAtStake(t *testing.T) {
	req := `{"version":"0.52.0","requestId":"upr_` + strings.Repeat("o", 26) + `"}`
	withCred := `{"version":"0.52.0","requestId":"upr_` + strings.Repeat("o", 26) + `","readCredential":{"kind":"token","value":"vlbt_` + strings.Repeat("O", 43) + `"}}`
	for _, c := range []struct {
		name   string
		hosted *countingHosted
		body   string
		origin bool
	}{
		{"S3, no credential", &countingHosted{notOnly: true}, req, false},
		{"S3, a credential", &countingHosted{notOnly: true}, withCred, true},
		{"hosted-only, no credential", &countingHosted{}, req, true},
		{"undecided, no credential", &countingHosted{err: errors.New("unreadable")}, req, true},
	} {
		t.Run(c.name, func(t *testing.T) {
			s, headers, _ := upgradeServer(t, c.hosted)
			w := do(s, "POST", upgradeRequestPath, c.body, without(headers, "Origin"))
			refused := w.Code == http.StatusForbidden && strings.Contains(w.Body.String(), `"reason":"origin"`)
			if refused != c.origin {
				t.Fatalf("Origin checked %t, want %t: %d %s", refused, c.origin, w.Code, w.Body.String())
			}
			if !c.origin && !strings.Contains(w.Body.String(), "STEP_UP_REQUIRED") {
				t.Fatalf("not the request's own answer: %d %s", w.Code, w.Body.String())
			}
		})
	}
}

// The release answer says when whether a read credential is needed cannot be
// decided: readCredential false and the reason, never the error's own text;
// null otherwise.
func TestTheReleaseAnswerSaysWhenItCannotTell(t *testing.T) {
	host := upgradecheck.Host{Deployment: upgradecheck.Systemd, Schema: 7}
	s, _, _, _, ta := newTestServerAuth(t, func(o *Options) {
		o.ReleaseCheckDir, o.Version = t.TempDir(), "0.51.0"
		o.UpgradeHost = func(context.Context) upgradecheck.Host { return host }
	})
	get := func() map[string]any {
		t.Helper()
		w := do(s, "GET", "/v1/installation/release", "", map[string]string{"Authorization": "Bearer " + ta.tokens["valid"]})
		var doc map[string]any
		if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &doc) != nil {
			t.Fatalf("%d %s", w.Code, w.Body.String())
		}
		return doc
	}
	host.Backups.HostedOnly = true
	if doc := get(); doc["readCredential"] != true || doc["readCredentialError"] != nil {
		t.Fatalf("hosted-only: %v %v", doc["readCredential"], doc["readCredentialError"])
	}
	host.Backups.HostedOnly, host.Backups.HostedOnlyErr = false, errors.New("open /etc/varlatch/backup-destinations.json: permission denied")
	doc := get()
	why, _ := doc["readCredentialError"].(string)
	if doc["readCredential"] != false || !strings.Contains(why, "cannot be decided") || strings.Contains(why, "/etc/varlatch") {
		t.Fatalf("undecided: %v %q", doc["readCredential"], why)
	}
}
