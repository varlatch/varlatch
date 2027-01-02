// SPDX-License-Identifier: AGPL-3.0-or-later

package httpserver

import (
	"context"
	"encoding/json"
	"net"
	"slices"
	"strings"
	"testing"

	"github.com/varlatch/varlatch/go/server/auth"
	"github.com/varlatch/varlatch/go/server/notifyurl"
	"github.com/varlatch/varlatch/go/server/outbound"
)

// notifyServer is a browser server with notification URLs: an empty allow
// list and a resolver answering a public address for example.com and a
// private one for intranet.example.com. Nothing is delivered here.
func notifyServer(t *testing.T) (*Server, *testAuth) {
	t.Helper()
	s, ta := browserServer(t, browserOrigin)
	policy := outbound.New(nil, outbound.Options{
		Resolve: func(_ context.Context, name string) ([]outbound.Answer, error) {
			switch name {
			case "example.com":
				return []outbound.Answer{{Address: "93.184.216.34", Family: 4}}, nil
			case "intranet.example.com":
				return []outbound.Answer{{Address: "10.1.2.3", Family: 4}}, nil
			}
			return nil, &net.DNSError{Err: "no such host", Name: name, IsNotFound: true}
		},
	})
	t.Cleanup(policy.Close)
	svc := &notifyurl.Service{Auth: ta.svc, RootKeys: ta.svc.RootKeys(), Policy: policy}
	t.Cleanup(svc.Close)
	s.opts.NotifyURL = svc
	return s, ta
}

const notifyTopic = "/vl-topic-only-the-owner-knows"

func bearerHeader(token string) map[string]string {
	return map[string]string{"Authorization": "Bearer " + token, "Content-Type": "application/json"}
}

// The routes end to end: the passkey ceremony over HTTP sets the URL,
// reads show its host only, clear answers 204 and is repeatable, and no
// answer or audit event holds the URL's path.
func TestNotificationURLRoutes(t *testing.T) {
	s, ta := notifyServer(t)
	b := newBrowser(t, s, browserOrigin)
	_, key := enrollWithKey(t, b, ta)
	h := bearerHeader(mint(t, b))
	raw := "https://example.com" + notifyTopic + "?auth=QmVhcmVy"

	var meta struct{ Capabilities []string }
	decodeInto(t, do(s, "GET", "/v1/meta", "", nil), &meta)
	if !slices.Contains(meta.Capabilities, "account.notification-url") {
		t.Fatalf("capabilities %v", meta.Capabilities)
	}

	var none map[string]any
	decodeInto(t, do(s, "GET", "/v1/me/notification-url", "", h), &none)
	if none["configured"] != false || none["host"] != nil || none["updatedAt"] != nil {
		t.Fatalf("%v", none)
	}

	body, _ := json.Marshal(map[string]any{"url": raw})
	var opts struct{ PublicKey auth.RequestOptions }
	decodeInto(t, do(s, "POST", "/v1/me/notification-url/options", string(body), h), &opts)
	if opts.PublicKey.UserVerification != "required" || len(opts.PublicKey.AllowCredentials) != 1 {
		t.Fatalf("%+v", opts.PublicKey)
	}
	body, _ = json.Marshal(map[string]any{"url": raw, "assertion": json.RawMessage(key.Assert(t, opts.PublicKey, b.origin))})
	w := do(s, "PUT", "/v1/me/notification-url", string(body), h)
	var set map[string]any
	decodeInto(t, w, &set)
	if set["configured"] != true || set["host"] != "example.com" || set["readable"] != true || set["updatedAt"] == nil {
		t.Fatalf("%v", set)
	}
	if strings.Contains(w.Body.String(), notifyTopic) {
		t.Fatalf("the answer holds the URL: %s", w.Body.String())
	}
	if w := do(s, "GET", "/v1/me/notification-url", "", h); w.Code != 200 || !strings.Contains(w.Body.String(), `"host":"example.com"`) || strings.Contains(w.Body.String(), notifyTopic) {
		t.Fatalf("%d %s", w.Code, w.Body.String())
	}
	if w.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("cache-control %q", w.Header().Get("Cache-Control"))
	}

	// The assertion again (its challenge is spent): refused.
	if w := do(s, "PUT", "/v1/me/notification-url", string(body), h); w.Code != 403 {
		t.Fatalf("replayed: %d %s", w.Code, w.Body.String())
	}

	if w := do(s, "DELETE", "/v1/me/notification-url", "", h); w.Code != 204 {
		t.Fatalf("clear: %d %s", w.Code, w.Body.String())
	}
	if w := do(s, "DELETE", "/v1/me/notification-url", "", h); w.Code != 204 {
		t.Fatalf("clear again: %d %s", w.Code, w.Body.String())
	}
	decodeInto(t, do(s, "GET", "/v1/me/notification-url", "", h), &none)
	if none["configured"] != false {
		t.Fatalf("%v", none)
	}

	if n := countRows(t, ta, "SELECT count(*) FROM audit_events WHERE event_type IN ('identity.notification_url_set', 'identity.notification_url_cleared')"); n != 2 {
		t.Fatalf("%d audit events, want set and one cleared", n)
	}
	if n := countRows(t, ta, "SELECT count(*) FROM audit_events WHERE instr(coalesce(metadata, '') || coalesce(resource, ''), ?) > 0", notifyTopic); n != 0 {
		t.Fatalf("%d audit events hold the URL", n)
	}
	if n := countRows(t, ta, "SELECT count(*) FROM notification_urls WHERE instr(url_envelope, ?) > 0", notifyTopic); n != 0 {
		t.Fatal("the URL is stored in plaintext")
	}
}

// What is not public https is refused before any ceremony, naming why and
// never echoing the URL.
func TestNotificationURLRefusals(t *testing.T) {
	s, ta := notifyServer(t)
	b := newBrowser(t, s, browserOrigin)
	enrollWithKey(t, b, ta)
	h := bearerHeader(mint(t, b))
	for raw, reason := range map[string]string{
		"http://example.com" + notifyTopic:           "scheme",
		"https://intranet.example.com" + notifyTopic: "private_address",
		"https://127.0.0.1" + notifyTopic:            "host_only_address",
		"https://[::1]" + notifyTopic:                "host_only_address",
		"https://169.254.169.254" + notifyTopic:      "host_only_address",
		"https://user:pw@example.com" + notifyTopic:  "credentials",
		"https://nowhere.invalid" + notifyTopic:      "unresolved",
		"not a url":                                  "invalid",
	} {
		body, _ := json.Marshal(map[string]any{"url": raw})
		w := do(s, "POST", "/v1/me/notification-url/options", string(body), h)
		var e envelope
		_ = json.Unmarshal(w.Body.Bytes(), &e)
		if w.Code != 422 || e.Error.Code != "VALIDATION_FAILED" || e.Error.Details["reason"] != reason {
			t.Errorf("%s: %d %s, want reason %s", raw, w.Code, w.Body.String(), reason)
		}
		if strings.Contains(w.Body.String(), notifyTopic) {
			t.Errorf("%s: the answer holds the URL", raw)
		}
	}
	if w := do(s, "POST", "/v1/me/notification-url/options", `{}`, h); w.Code != 422 {
		t.Fatalf("no url: %d %s", w.Code, w.Body.String())
	}
	if w := do(s, "PUT", "/v1/me/notification-url", `{"url":"https://example.com/x"}`, h); w.Code != 422 {
		t.Fatalf("no assertion: %d %s", w.Code, w.Body.String())
	}
}

// A CLI credential reads the host but neither changes nor clears it: those
// need the dashboard session.
func TestNotificationURLNeedsTheDashboardSession(t *testing.T) {
	s, ta := notifyServer(t)
	b := newBrowser(t, s, browserOrigin)
	enrollWithKey(t, b, ta)
	var cli struct{ Token string }
	decodeInto(t, do(s, "POST", "/v1/me/credentials/cli", `{}`, bearerHeader(mint(t, b))), &cli)
	h := bearerHeader(cli.Token)
	if w := do(s, "GET", "/v1/me/notification-url", "", h); w.Code != 200 {
		t.Fatalf("read: %d %s", w.Code, w.Body.String())
	}
	for _, c := range []struct{ method, path, body string }{
		{"POST", "/v1/me/notification-url/options", `{"url":"https://example.com/x"}`},
		{"PUT", "/v1/me/notification-url", `{"url":"https://example.com/x","assertion":{}}`},
		{"DELETE", "/v1/me/notification-url", ""},
	} {
		if w := do(s, c.method, c.path, c.body, h); w.Code != 403 {
			t.Fatalf("%s %s: %d %s", c.method, c.path, w.Code, w.Body.String())
		}
	}
}
