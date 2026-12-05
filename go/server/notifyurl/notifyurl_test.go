// SPDX-License-Identifier: AGPL-3.0-or-later

package notifyurl

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/varlatch/varlatch/go/lib/envelope"
	"github.com/varlatch/varlatch/go/server/auth/authtest"
	"github.com/varlatch/varlatch/go/server/db/query"
)

// A URL's form: absolute https without a user name or password, at most
// 2048 characters; the fragment is dropped and the host is what is shown.
func TestParse(t *testing.T) {
	for raw, reason := range map[string]string{
		"http://example.com" + topicPath:                           ReasonScheme,
		"ftp://example.com/x":                                      ReasonScheme,
		"wss://example.com/x":                                      ReasonScheme,
		"https://user:pw@example.com" + topicPath:                  ReasonCredentials,
		"https://:token@example.com" + topicPath:                   ReasonCredentials,
		"not a url":                                                ReasonInvalid,
		"/relative" + topicPath:                                    ReasonInvalid,
		"https://example.com/" + strings.Repeat("a", MaxURLLength): ReasonTooLong,
	} {
		_, err := Parse(raw)
		if codeOf(err) != "VALIDATION_FAILED" || reasonOf(err) != reason {
			t.Errorf("%.60s: %v (reason %q), want %s", raw, err, reasonOf(err), reason)
		}
		if err != nil && strings.Contains(err.Error(), topicPath) {
			t.Errorf("%.60s: the refusal repeats the URL", raw)
		}
	}
	c, err := Parse("  https://Example.COM:8443" + topicPath + "?auth=abc#fragment ")
	if err != nil || c.URL != "https://example.com:8443"+topicPath+"?auth=abc" || c.Host != "example.com:8443" {
		t.Fatalf("%+v %v", c, err)
	}
	c, err = Parse("https://example.com:443/a b")
	if err != nil || c.URL != "https://example.com/a%20b" || c.Host != "example.com" {
		t.Fatalf("%+v %v", c, err)
	}
}

// Only public addresses: private, loopback, link-local, reserved and mixed
// answers are refused when the URL is checked, as is a name that does not
// resolve; the operator's allow list never applies (the policy has none).
func TestValidateRefusesWhatIsNotPublic(t *testing.T) {
	k := newKit(t)
	k.resolve("private.example", "10.1.2.3")
	k.resolve("loopback.example", "127.0.0.1")
	k.resolve("linklocal.example", "169.254.169.254")
	k.resolve("v6loop.example", "::1")
	k.resolve("mixed.example", publicAddress, "192.168.1.10")
	for raw, reason := range map[string]string{
		"https://private.example" + topicPath:   "private_address",
		"https://loopback.example" + topicPath:  "host_only_address",
		"https://linklocal.example" + topicPath: "host_only_address",
		"https://v6loop.example" + topicPath:    "host_only_address",
		"https://mixed.example" + topicPath:     "mixed_answers",
		"https://127.0.0.1" + topicPath:         "host_only_address",
		"https://[::1]" + topicPath:             "host_only_address",
		"https://10.0.0.1" + topicPath:          "private_address",
		"https://0.0.0.0" + topicPath:           "never_address",
		"https://nowhere.example" + topicPath:   ReasonUnresolved,
	} {
		_, err := Validate(k.ctx, k.svc.Policy, raw)
		if codeOf(err) != "VALIDATION_FAILED" || reasonOf(err) != reason {
			t.Errorf("%s: %v (reason %q), want %s", raw, err, reasonOf(err), reason)
		}
		// The ceremony is never started for a refused URL.
		if _, err := k.svc.StartChange(k.ctx, k.identity, k.session, raw); reasonOf(err) != reason {
			t.Errorf("%s: StartChange %v", raw, err)
		}
	}
	if k.count("SELECT count(*) FROM notification_url_challenges") != 0 {
		t.Fatal("a challenge for a refused URL")
	}
	if _, err := Validate(k.ctx, k.svc.Policy, "https://example.com"+topicPath); err != nil {
		t.Fatal(err)
	}
}

func (k *kit) count(q string, args ...any) int {
	k.t.Helper()
	var n int
	if err := k.store.Reader().QueryRowContext(k.ctx, q, args...).Scan(&n); err != nil {
		k.t.Fatal(err)
	}
	return n
}

// Set, read, change and clear: the URL is stored sealed under the Root KEK
// for this person only, never in plaintext; reads, answers and audit
// events show the host only.
func TestSetChangeClear(t *testing.T) {
	k := newKit(t)
	if st, err := k.svc.Get(k.ctx, k.identity); err != nil || st.Configured {
		t.Fatalf("%+v %v", st, err)
	}
	st := k.mustSet("https://example.com" + topicPath + "?auth=QmVhcmVy")
	if !st.Configured || !st.Readable || st.Host != "example.com" {
		t.Fatalf("%+v", st)
	}
	got, err := k.svc.Get(k.ctx, k.identity)
	if err != nil || got != st {
		t.Fatalf("Get = %+v %v, want %+v", got, err, st)
	}

	// The envelope round trip: under the active Root KEK, for this person.
	row, err := query.New(k.store.Reader()).NotificationURLOf(k.ctx, k.identity)
	if err != nil {
		t.Fatal(err)
	}
	if row.RootKekVersion != 1 || strings.Contains(row.UrlEnvelope, "example.com") || strings.Contains(row.UrlEnvelope, "alerts") {
		t.Fatalf("stored: %+v", row)
	}
	var env envelope.Envelope
	if err := json.Unmarshal([]byte(row.UrlEnvelope), &env); err != nil {
		t.Fatal(err)
	}
	plain, err := envelope.Open(k.key, env, envelope.NotificationURLContext(k.identity))
	if err != nil || string(plain) != "https://example.com"+topicPath+"?auth=QmVhcmVy" {
		t.Fatalf("open = %q %v", plain, err)
	}
	if _, err := envelope.Open(k.key, env, envelope.NotificationURLContext("idn_other")); err == nil {
		t.Fatal("opens for another person")
	}
	if _, err := envelope.Open(k.key, env, envelope.WebhookURLContext("org", "whk")); err == nil {
		t.Fatal("opens under another purpose")
	}

	// Changing it.
	k.resolve("push.example.com", publicAddress)
	if st := k.mustSet("https://push.example.com" + topicPath); st.Host != "push.example.com" {
		t.Fatalf("%+v", st)
	}
	if err := k.svc.Clear(k.ctx, k.identity, "req_clear"); err != nil {
		t.Fatal(err)
	}
	if st, _ := k.svc.Get(k.ctx, k.identity); st.Configured {
		t.Fatalf("after clear: %+v", st)
	}
	// Clearing none is not an error, and records nothing.
	if err := k.svc.Clear(k.ctx, k.identity, "req_clear2"); err != nil {
		t.Fatal(err)
	}
	rows := k.auditRows(EventSet, EventChanged, EventCleared)
	if len(rows) != 3 || !strings.HasPrefix(rows[0], EventSet) || !strings.HasPrefix(rows[1], EventChanged) || !strings.HasPrefix(rows[2], EventCleared) {
		t.Fatalf("events: %q", rows)
	}
	for _, want := range []string{`"host":"example.com"`, `"previousHost":"example.com"`, `"host":"push.example.com"`, `"previousHost":"push.example.com"`, `"userVerified":true`} {
		if !strings.Contains(strings.Join(rows, "\n"), want) {
			t.Errorf("no %s in %q", want, rows)
		}
	}
	for _, r := range rows {
		if strings.Contains(r, topicPath) || strings.Contains(r, "auth=") {
			t.Fatalf("an event holds the URL: %s", r)
		}
	}
}

// The passkey binding: a challenge is for this person, this dashboard
// session and this URL, once, with a trusted passkey that verifies the
// user. Every refusal uses the challenge up, is audited as
// authentication.failed, and writes no URL.
func TestPasskeyBinding(t *testing.T) {
	k := newKit(t)
	url := "https://example.com" + topicPath
	k.resolve("other.example.com", publicAddress)
	other := "https://other.example.com" + topicPath

	// Issued for url, used for another: url-mismatch, and spent.
	o, err := k.svc.StartChange(k.ctx, k.identity, k.session, url)
	if err != nil {
		t.Fatal(err)
	}
	if o.UserVerification != "required" || len(o.AllowCredentials) != 1 {
		t.Fatalf("options %+v", o)
	}
	assertion := k.passkey.Assert(t, o, origin)
	if _, err := k.svc.Change(k.ctx, k.identity, k.session, other, assertion, "req_1"); reasonOf(err) != "url-mismatch" {
		t.Fatalf("another URL: %v", err)
	}
	if _, err := k.svc.Change(k.ctx, k.identity, k.session, url, k.passkey.Assert(t, o, origin), "req_2"); reasonOf(err) != "challenge" {
		t.Fatalf("the spent challenge: %v", err)
	}

	// Another session of the same person.
	o, _ = k.svc.StartChange(k.ctx, k.identity, k.session, url)
	if _, err := k.svc.Change(k.ctx, k.identity, "ses_another", url, k.passkey.Assert(t, o, origin), "req_3"); reasonOf(err) != "challenge" {
		t.Fatalf("another session: %v", err)
	}

	// Another person, with their own trusted passkey and session, cannot
	// use this person's challenge, nor set this person's URL.
	bobKey := authtest.New(t)
	bob := k.enroll(bobKey)
	o, _ = k.svc.StartChange(k.ctx, k.identity, k.session, url)
	if _, err := k.svc.Change(k.ctx, bob.IdentityID, bob.Session.SessionID, url, bobKey.Assert(t, o, origin), "req_4"); reasonOf(err) != "challenge" {
		t.Fatalf("another person: %v", err)
	}
	// ...and this person's challenge with Bob's passkey.
	o, _ = k.svc.StartChange(k.ctx, k.identity, k.session, url)
	if _, err := k.svc.Change(k.ctx, k.identity, k.session, url, bobKey.Assert(t, o, origin), "req_5"); reasonOf(err) != "unknown-passkey" {
		t.Fatalf("another person's passkey: %v", err)
	}

	// Without user verification.
	k.passkey.NoUV = true
	o, _ = k.svc.StartChange(k.ctx, k.identity, k.session, url)
	if _, err := k.svc.Change(k.ctx, k.identity, k.session, url, k.passkey.Assert(t, o, origin), "req_6"); reasonOf(err) != "user-verification-required" {
		t.Fatalf("no user verification: %v", err)
	}
	k.passkey.NoUV = false

	// An expired challenge.
	o, _ = k.svc.StartChange(k.ctx, k.identity, k.session, url)
	k.exec("UPDATE notification_url_challenges SET expires_at = created_at + 1 WHERE challenge = ?", o.Challenge)
	if _, err := k.svc.Change(k.ctx, k.identity, k.session, url, k.passkey.Assert(t, o, origin), "req_7"); reasonOf(err) != "challenge" {
		t.Fatalf("expired: %v", err)
	}

	if k.count("SELECT count(*) FROM notification_urls") != 0 {
		t.Fatal("a refused change wrote a URL")
	}
	failed := k.auditRows("authentication.failed")
	if len(failed) != 7 {
		t.Fatalf("authentication.failed: %d: %q", len(failed), failed)
	}
	for _, f := range failed {
		if !strings.Contains(f, `"method":"notification-url"`) || strings.Contains(f, topicPath) {
			t.Fatalf("event %s", f)
		}
	}

	// A new challenge supersedes the session's earlier one.
	first, _ := k.svc.StartChange(k.ctx, k.identity, k.session, url)
	second, _ := k.svc.StartChange(k.ctx, k.identity, k.session, url)
	if _, err := k.svc.Change(k.ctx, k.identity, k.session, url, k.passkey.Assert(t, first, origin), "req_8"); reasonOf(err) != "challenge" {
		t.Fatalf("superseded: %v", err)
	}
	if _, err := k.svc.Change(k.ctx, k.identity, k.session, url, k.passkey.Assert(t, second, origin), "req_9"); err != nil {
		t.Fatalf("the current challenge: %v", err)
	}

	// Ten starts in ten minutes, then RATE_LIMITED.
	var lastErr error
	for range 10 {
		_, lastErr = k.svc.StartChange(k.ctx, k.identity, k.session, url)
	}
	if codeOf(lastErr) != "RATE_LIMITED" {
		t.Fatalf("the window: %v", lastErr)
	}
}

// A passkey a signed-in session added is unconfirmed: it is not offered
// and does not confirm a change.
func TestUnconfirmedPasskeyRefused(t *testing.T) {
	k := newKit(t)
	url := "https://example.com" + topicPath
	s, err := k.auth.SessionOf(k.ctx, k.sessionToken())
	if err != nil || s == nil {
		t.Fatalf("session: %v", err)
	}
	added := authtest.New(t)
	ro, err := k.auth.RegistrationOptions(k.ctx, browserBinding(), "", s)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := k.auth.Register(k.ctx, browserBinding(), s, added.Register(t, ro, origin), "Laptop", "", ""); err != nil {
		t.Fatal(err)
	}
	o, err := k.svc.StartChange(k.ctx, k.identity, k.session, url)
	if err != nil {
		t.Fatal(err)
	}
	if len(o.AllowCredentials) != 1 {
		t.Fatalf("offered %d passkeys", len(o.AllowCredentials))
	}
	if _, err := k.svc.Change(k.ctx, k.identity, k.session, url, added.Assert(t, o, origin), "req_1"); reasonOf(err) != "unknown-passkey" {
		t.Fatalf("unconfirmed passkey: %v", err)
	}
}
