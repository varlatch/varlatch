// SPDX-License-Identifier: AGPL-3.0-or-later

package httpserver

import (
	"crypto/ecdh"
	"encoding/base64"
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"github.com/varlatch/varlatch/go/server/auth"
	"github.com/varlatch/varlatch/go/server/notifyurl"
)

// The phone notification routes end to end, for the person's own dashboard
// session only; no answer holds the browser's push address.
func TestPushRoutes(t *testing.T) {
	s, ta := notifyServer(t)
	svc := &notifyurl.Push{Auth: ta.svc, RootKeys: ta.svc.RootKeys(), Policy: s.opts.NotifyURL.Policy}
	t.Cleanup(svc.Close)
	s.opts.Push = svc
	b := newBrowser(t, s, browserOrigin)
	_, key := enrollWithKey(t, b, ta)
	h := bearerHeader(mint(t, b))
	h["User-Agent"] = "Mozilla/5.0 (Linux; Android 10; K) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/143.0.0.0 Mobile Safari/537.36"

	var meta struct{ Capabilities []string }
	decodeInto(t, do(s, "GET", "/v1/meta", "", nil), &meta)
	if !slices.Contains(meta.Capabilities, "account.push") {
		t.Fatalf("capabilities %v", meta.Capabilities)
	}
	type state struct {
		PublicKey     string
		Subscriptions []struct {
			ID, Name               string
			Current                bool
			LastSentAt, LastResult *string
		}
	}
	var st state
	w := do(s, "GET", "/v1/me/push", "", h)
	decodeInto(t, w, &st)
	if len(st.PublicKey) != 87 || st.Subscriptions == nil || len(st.Subscriptions) != 0 || w.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("%s", w.Body.String())
	}

	phone, err := ecdh.P256().GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	endpoint := "https://example.com" + notifyTopic
	sub := map[string]any{"endpoint": endpoint, "p256dh": base64.RawURLEncoding.EncodeToString(phone.PublicKey().Bytes()), "auth": base64.RawURLEncoding.EncodeToString(make([]byte, 16))}
	send := func(method, path string, body any) (int, string) {
		raw := ""
		if body != nil {
			j, _ := json.Marshal(body)
			raw = string(j)
		}
		w := do(s, method, path, raw, h)
		if strings.Contains(w.Body.String(), notifyTopic) {
			t.Fatalf("%s %s: the answer holds the address", method, path)
		}
		return w.Code, w.Body.String()
	}
	if code, body := send("PUT", "/v1/me/push/session", map[string]any{"endpoint": endpoint}); code != 200 || !strings.Contains(body, `"kept":false`) {
		t.Fatalf("unknown browser: %d %s", code, body)
	}
	for _, c := range []struct{ method, path string }{{"POST", "/v1/me/push/options"}, {"POST", "/v1/me/push"}, {"PUT", "/v1/me/push/session"}} {
		if code, body := send(c.method, c.path, map[string]any{}); code != 422 {
			t.Errorf("%s %s without a body: %d %s", c.method, c.path, code, body)
		}
	}
	code, body := send("POST", "/v1/me/push/options", sub)
	var opts struct{ PublicKey auth.RequestOptions }
	if err := json.Unmarshal([]byte(body), &opts); err != nil || code != 200 || opts.PublicKey.UserVerification != "required" {
		t.Fatalf("%d %s", code, body)
	}
	sub["assertion"] = json.RawMessage(key.Assert(t, opts.PublicKey, b.origin))
	sub["model"] = "Pixel 9a"
	code, body = send("POST", "/v1/me/push", sub)
	if err := json.Unmarshal([]byte(body), &st); err != nil || code != 200 || len(st.Subscriptions) != 1 || st.Subscriptions[0].Name != "Pixel 9a" || !st.Subscriptions[0].Current || st.Subscriptions[0].LastSentAt != nil {
		t.Fatalf("%d %s", code, body)
	}
	if code, body := send("PUT", "/v1/me/push/session", map[string]any{"endpoint": endpoint}); code != 200 || !strings.Contains(body, `"kept":true`) {
		t.Fatalf("keep: %d %s", code, body)
	}
	if code, body := send("PATCH", "/v1/me/push/"+st.Subscriptions[0].ID, map[string]any{"name": "My phone"}); code != 204 {
		t.Fatalf("rename: %d %s", code, body)
	}
	if _, body := send("GET", "/v1/me/push", nil); !strings.Contains(body, `"name":"My phone"`) {
		t.Fatalf("renamed: %s", body)
	}
	if code, body := send("PATCH", "/v1/me/push/psh_nobody", map[string]any{"name": "x"}); code != 404 {
		t.Fatalf("rename of none: %d %s", code, body)
	}
	if code, body := send("POST", "/v1/me/push/psh_nobody/test", nil); code != 404 {
		t.Fatalf("test of none: %d %s", code, body)
	}
	for range 2 {
		if code, body := send("DELETE", "/v1/me/push/"+st.Subscriptions[0].ID, nil); code != 204 {
			t.Fatalf("remove: %d %s", code, body)
		}
	}
	var cli struct{ Token string }
	decodeInto(t, do(s, "POST", "/v1/me/credentials/cli", `{}`, h), &cli)
	if w := do(s, "GET", "/v1/me/push", "", bearerHeader(cli.Token)); w.Code != 403 {
		t.Fatalf("a CLI credential: %d %s", w.Code, w.Body.String())
	}
}
