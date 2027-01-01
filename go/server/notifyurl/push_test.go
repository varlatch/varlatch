// SPDX-License-Identifier: AGPL-3.0-or-later

package notifyurl

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/hkdf"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/varlatch/varlatch/go/lib/envelope"
	"github.com/varlatch/varlatch/go/lib/webpush"
	"github.com/varlatch/varlatch/go/server/auth"
	"github.com/varlatch/varlatch/go/server/auth/authtest"
)

// Phone notifications against the kit's receiver standing in for the push
// service; a browser here is its subscription and the keys to read with.

var b64 = base64.RawURLEncoding

type phone struct {
	sub  webpush.Subscription
	key  *ecdh.PrivateKey
	auth []byte
}

func newPhone(t *testing.T, path string) phone {
	t.Helper()
	key, err := ecdh.P256().GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	secret := []byte("sixteen byte key")
	return phone{key: key, auth: secret, sub: webpush.Subscription{
		Endpoint: "https://example.com" + path, P256dh: b64.EncodeToString(key.PublicKey().Bytes()), Auth: b64.EncodeToString(secret)}}
}

// read decrypts a push as the browser does (RFC 8291).
func (p phone) read(t *testing.T, r received) map[string]any {
	t.Helper()
	body := []byte(r.Body)
	salt, sender, sealed := body[:16], body[21:86], body[86:]
	pub, err := ecdh.P256().NewPublicKey(sender)
	if err != nil {
		t.Fatal(err)
	}
	shared, err := p.key.ECDH(pub)
	if err != nil {
		t.Fatal(err)
	}
	derive := func(secret, salt []byte, info string, n int) []byte {
		out, err := hkdf.Key(sha256.New, secret, salt, info, n)
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	ikm := derive(shared, p.auth, "WebPush: info\x00"+string(p.key.PublicKey().Bytes())+string(sender), 32)
	block, err := aes.NewCipher(derive(ikm, salt, "Content-Encoding: aes128gcm\x00", 16))
	if err != nil {
		t.Fatal(err)
	}
	gcm, _ := cipher.NewGCM(block)
	plain, err := gcm.Open(nil, derive(ikm, salt, "Content-Encoding: nonce\x00", 12), sealed, nil)
	if err != nil {
		t.Fatal(err)
	}
	var m struct {
		WebPush      int `json:"web_push"`
		Notification map[string]any
	}
	if err := json.Unmarshal([]byte(strings.TrimRight(string(plain), "\x02")), &m); err != nil || m.WebPush != 8030 {
		t.Fatalf("%q: %v", plain, err)
	}
	return m.Notification
}

func newPush(k *kit) *Push {
	p := &Push{Auth: k.auth, RootKeys: k.ring, Policy: k.svc.Policy, Dashboard: origin, Log: slog.New(slog.NewTextHandler(k.logs, nil)), Timeout: 5 * time.Second}
	p.alerts().delivered = k.svc.delivered
	k.t.Cleanup(p.Close)
	return p
}

func (k *kit) choose(p *Push, identity, session string, key *authtest.Key, sub webpush.Subscription) error {
	k.t.Helper()
	o, err := p.Start(k.ctx, identity, session, sub)
	if err != nil {
		return err
	}
	name := "Chrome on Android"
	return p.Subscribe(k.ctx, identity, session, sub, BrowserName{Label: name}, key.Assert(k.t, o, origin), "req_push")
}

func (k *kit) browsers(p *Push, identity, session string) []Browser {
	k.t.Helper()
	st, err := p.Get(k.ctx, identity, session)
	if err != nil {
		k.t.Fatal(err)
	}
	return st.Browsers
}

func (k *kit) answer(status int) {
	k.recv.mu.Lock()
	defer k.recv.mu.Unlock()
	k.recv.handle = func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(status)
		_, _ = io.WriteString(w, "")
	}
}

// A machine's request reaches the person's phone once, readable only there,
// and and nobody between. Nothing kept or logged holds the
// phone's address, and a phone that took its permission back is forgotten.
func TestPushEndToEnd(t *testing.T) {
	k := newKit(t)
	p := newPush(k)
	k.auth.SetRenewalNotifier(Notifiers{p})
	ph := newPhone(t, topicPath)
	if err := k.choose(p, k.identity, k.session, k.passkey, ph.sub); err != nil {
		t.Fatal(err)
	}
	m := k.enrollMachine()
	op, candidate := randomID(t), auth.GenerateToken(auth.KindCLI)
	req, _ := k.ask(m, op, candidate)
	if o := k.await(req.RequestID); o.result != pushDelivered {
		t.Fatalf("%+v", o)
	}
	k.ask(m, op, candidate)
	got := k.recv.requests()
	if len(got) != 1 || got[0].Path != topicPath || got[0].Header.Get("TTL") != "600" {
		t.Fatalf("%+v", got)
	}
	if strings.Contains(got[0].Body, "build-box") {
		t.Fatal("the push service can read the alert")
	}
	n := ph.read(t, got[0])
	if n["title"] != "build-box asks for more time" || n["navigate"] != origin+"/me/renewals/"+req.RequestID || n["tag"] != req.RequestID ||
		n["body"] != "About 2 hours. Tap to answer." {
		t.Fatalf("%v", n)
	}
	list := k.browsers(p, k.identity, k.session)
	if len(list) != 1 || list[0].Name != "Chrome on Android" || !list[0].Current || list[0].LastResult != pushDelivered || !list[0].LastSentAt.Valid {
		t.Fatalf("%+v", list)
	}

	k.answer(http.StatusInternalServerError)
	if r, err := p.Test(k.ctx, k.identity, list[0].ID); err != nil || r != pushFailed {
		t.Fatalf("a failing push service: %q %v", r, err)
	}
	k.answer(http.StatusGone)
	if r, err := p.Test(k.ctx, k.identity, list[0].ID); err != nil || r != pushFailed {
		t.Fatalf("gone within a minute of being chosen: %q %v", r, err)
	}
	k.exec("UPDATE push_subscriptions SET created_at = created_at - 61000000")
	if r, err := p.Test(k.ctx, k.identity, list[0].ID); err != nil || r != pushGone {
		t.Fatalf("gone: %q %v", r, err)
	}
	if list := k.browsers(p, k.identity, k.session); len(list) != 0 {
		t.Fatalf("still chosen: %+v", list)
	}
	events := k.auditRows(EventSubscribed, EventUnsubscribed)
	if len(events) != 2 || !strings.Contains(events[1], `"gone"`) {
		t.Fatalf("%q", events)
	}
	if strings.Contains(strings.Join(events, "")+k.logs.String(), topicPath) {
		t.Fatal("the phone's address reached an audit event or a log line")
	}
	if n := k.count("SELECT count(*) FROM push_subscriptions WHERE instr(subscription_envelope, ?) > 0", "example.com"); n != 0 {
		t.Fatal("the phone's address is stored in plaintext")
	}
}

// A request that closes takes its waiting alert with it.
func TestPushDroppedWhenClosed(t *testing.T) {
	k := newKit(t)
	p := newPush(k)
	if err := k.choose(p, k.identity, k.session, k.passkey, newPhone(t, "/a").sub); err != nil {
		t.Fatal(err)
	}
	entered, release, _ := k.block()
	defer release()
	p.RenewalRequested(k.ctx, auth.RenewalNotice{RequestID: "rnr_a", IdentityID: k.identity, Machine: "box", Page: origin + "/me/renewals/rnr_a"})
	<-entered
	p.RenewalClosed("rnr_a")
	if o := k.await("rnr_a"); o.result != "dropped" {
		t.Fatalf("%+v", o)
	}
	if b := k.browsers(p, k.identity, k.session); len(b) != 1 || b[0].LastSentAt.Valid {
		t.Fatalf("%+v", b)
	}
}

// The passkey confirms one subscription, in one session, once; and never a
// notification URL's challenge.
func TestPushPasskeyBinding(t *testing.T) {
	k := newKit(t)
	p := newPush(k)
	one, two := newPhone(t, "/one").sub, newPhone(t, "/two").sub
	o, err := p.Start(k.ctx, k.identity, k.session, one)
	if err != nil {
		t.Fatal(err)
	}
	assertion := k.passkey.Assert(t, o, origin)
	if err := p.Subscribe(k.ctx, k.identity, k.session, two, BrowserName{}, assertion, "r"); codeOf(err) != "PERMISSION_DENIED" || reasonOf(err) != "subscription-mismatch" {
		t.Fatalf("another subscription: %v", err)
	}
	if o, err = p.Start(k.ctx, k.identity, k.session, one); err != nil {
		t.Fatal(err)
	}
	assertion = k.passkey.Assert(t, o, origin)
	if err := p.Subscribe(k.ctx, k.identity, k.session, one, BrowserName{}, assertion, "r"); err != nil {
		t.Fatal(err)
	}
	if err := p.Subscribe(k.ctx, k.identity, k.session, one, BrowserName{}, assertion, "r"); codeOf(err) != "PERMISSION_DENIED" {
		t.Fatalf("replayed: %v", err)
	}
	urlOptions, err := k.svc.StartChange(k.ctx, k.identity, k.session, two.Endpoint)
	if err != nil {
		t.Fatal(err)
	}
	if err := p.Subscribe(k.ctx, k.identity, k.session, two, BrowserName{}, k.passkey.Assert(t, urlOptions, origin), "r"); codeOf(err) != "PERMISSION_DENIED" {
		t.Fatalf("a notification URL's challenge: %v", err)
	}
	if n := k.count("SELECT count(*) FROM push_subscriptions"); n != 1 {
		t.Fatalf("%d subscriptions", n)
	}
}

// The browser gives the address, so it is held to the notification URL's
// rule: nothing on this host or its network.
func TestPushRefusesAddresses(t *testing.T) {
	k := newKit(t)
	p := newPush(k)
	k.resolve("inside.example.com", "10.1.2.3")
	sub := newPhone(t, "/x").sub
	for endpoint, reason := range map[string]string{
		"http://example.com/x": "scheme", "https://inside.example.com/x": "private_address", "https://127.0.0.1/x": "host_only_address", "nonsense": "invalid",
	} {
		sub.Endpoint = endpoint
		if _, err := p.Start(k.ctx, k.identity, k.session, sub); codeOf(err) != "VALIDATION_FAILED" || reasonOf(err) != reason {
			t.Errorf("%s: %v", endpoint, err)
		}
	}
	bad := newPhone(t, "/x").sub
	bad.P256dh = "AAAA"
	if _, err := p.Start(k.ctx, k.identity, k.session, bad); codeOf(err) != "VALIDATION_FAILED" {
		t.Errorf("a bad key: %v", err)
	}
	// Public when chosen, private when sent: refused as it connects.
	if err := k.choose(p, k.identity, k.session, k.passkey, newPhone(t, "/later").sub); err != nil {
		t.Fatal(err)
	}
	k.resolve("example.com", "10.1.2.3")
	if r, err := p.Test(k.ctx, k.identity, k.browsers(p, k.identity, k.session)[0].ID); err != nil || r != pushFailed || len(k.recv.requests()) != 0 {
		t.Fatalf("%q %v", r, err)
	}
}

// A browser belongs to whoever chose it last, and only they see, test, keep
// or remove it.
func TestPushBelongsToOnePerson(t *testing.T) {
	k := newKit(t)
	p := newPush(k)
	sub := newPhone(t, "/shared").sub
	if err := k.choose(p, k.identity, k.session, k.passkey, sub); err != nil {
		t.Fatal(err)
	}
	mine := k.browsers(p, k.identity, k.session)[0].ID
	otherKey := authtest.New(t)
	other := k.enroll(otherKey)
	oid, osid := other.IdentityID, other.Session.SessionID
	if kept, err := p.Keep(k.ctx, oid, osid, sub.Endpoint, BrowserName{}); err != nil || kept {
		t.Fatalf("kept another's: %v %v", kept, err)
	}
	if _, err := p.Test(k.ctx, oid, mine); codeOf(err) != "RESOURCE_NOT_FOUND" {
		t.Fatalf("tested another's: %v", err)
	}
	if err := p.Remove(k.ctx, oid, mine, "r"); err != nil || len(k.browsers(p, k.identity, k.session)) != 1 {
		t.Fatalf("removed another's: %v", err)
	}
	if err := k.choose(p, oid, osid, otherKey, sub); err != nil {
		t.Fatal(err)
	}
	if len(k.browsers(p, k.identity, k.session)) != 0 || len(k.browsers(p, oid, osid)) != 1 {
		t.Fatal("the browser has two people")
	}
	if ev := k.auditRows(EventUnsubscribed); len(ev) != 1 || !strings.Contains(ev[0], "another-account") {
		t.Fatalf("%q", ev)
	}
}

// Signing out ends a browser's notifications; a session that only expired
// does not, and the next one takes them over.
func TestPushGoesWithSignOut(t *testing.T) {
	k := newKit(t)
	p := newPush(k)
	sub := newPhone(t, "/phone").sub
	if err := k.choose(p, k.identity, k.session, k.passkey, sub); err != nil {
		t.Fatal(err)
	}
	k.exec("UPDATE auth_sessions SET expires_at = 1 WHERE id = ?", k.session)
	if s, err := k.auth.SessionOf(k.ctx, k.token); err != nil || s != nil {
		t.Fatalf("expired: %+v %v", s, err)
	}
	if n := k.count("SELECT count(*) FROM auth_sessions"); n != 0 {
		t.Fatalf("%d sessions", n)
	}
	if n := k.count("SELECT count(*) FROM push_subscriptions"); n != 1 {
		t.Fatal("expiry ended the notifications")
	}
	if _, err := p.Keep(k.ctx, k.identity, k.session, sub.Endpoint, BrowserName{}); codeOf(err) != "INVALID_CREDENTIAL" {
		t.Fatalf("kept by a session that is over: %v", err)
	}
	o, err := k.auth.SignInOptions(browserBinding())
	if err != nil {
		t.Fatal(err)
	}
	in, err := k.auth.SignIn(k.ctx, browserBinding(), k.passkey.Assert(t, o, origin), "192.0.2.1", "test")
	if err != nil {
		t.Fatal(err)
	}
	if kept, err := p.Keep(k.ctx, k.identity, in.SessionID, sub.Endpoint, BrowserName{}); err != nil || !kept || !k.browsers(p, k.identity, in.SessionID)[0].Current {
		t.Fatalf("kept %v %v", kept, err)
	}
	if err := k.auth.EndSession(k.ctx, in.SessionToken); err != nil {
		t.Fatal(err)
	}
	if n := k.count("SELECT count(*) FROM push_subscriptions"); n != 0 {
		t.Fatal("signed out, still notified")
	}
}

// At most ten browsers, and ten tests in ten minutes.
func TestPushLimits(t *testing.T) {
	k := newKit(t)
	p := newPush(k)
	now := time.Now()
	p.Now = func() time.Time { return now }
	for i := range maxBrowsers {
		path := "/" + strings.Repeat("x", i+1)
		if err := k.choose(p, k.identity, k.session, k.passkey, newPhone(t, path).sub); err != nil {
			t.Fatal(i, err)
		}
	}
	k.exec("UPDATE notification_url_challenges SET created_at = created_at - 3600000000")
	eleventh := newPhone(t, "/more").sub
	if err := k.choose(p, k.identity, k.session, k.passkey, eleventh); codeOf(err) != "CONFLICT" {
		t.Fatalf("an eleventh: %v", err)
	}
	id := k.browsers(p, k.identity, k.session)[0].ID
	for range testsPerWindow {
		if r, err := p.Test(k.ctx, k.identity, id); err != nil || r != pushDelivered {
			t.Fatal(r, err)
		}
	}
	if _, err := p.Test(k.ctx, k.identity, id); codeOf(err) != "RATE_LIMITED" {
		t.Fatalf("an eleventh test: %v", err)
	}
	now = now.Add(testWindow)
	if _, err := p.Test(k.ctx, k.identity, id); err != nil {
		t.Fatal(err)
	}
}

// A signing key under a Root KEK this server no longer has is made anew;
// the browsers, which subscribed with the old one, have to be chosen again.
func TestPushKeyUnreadable(t *testing.T) {
	k := newKit(t)
	p := newPush(k)
	before, err := p.Get(k.ctx, k.identity, k.session)
	if err != nil {
		t.Fatal(err)
	}
	if err := k.choose(p, k.identity, k.session, k.passkey, newPhone(t, "/old").sub); err != nil {
		t.Fatal(err)
	}
	if again, err := p.Get(k.ctx, k.identity, k.session); err != nil || again.PublicKey != before.PublicKey {
		t.Fatalf("the key changed: %v", err)
	}
	k.exec("UPDATE push_keys SET root_kek_version = 9")
	after, err := p.Get(k.ctx, k.identity, k.session)
	if err != nil || after.PublicKey == before.PublicKey || len(after.PublicKey) != 87 || len(after.Browsers) != 0 {
		t.Fatalf("%+v %v", after, err)
	}
	var sealed string
	if err := k.store.Reader().QueryRowContext(k.ctx, "SELECT private_envelope FROM push_keys").Scan(&sealed); err != nil {
		t.Fatal(err)
	}
	if raw, ok := openSealed(k.ring, 1, sealed, envelope.PushKeyContext()); !ok || len(raw) != 32 {
		t.Fatal("the new key does not open")
	}
}

// A browser chosen before it gave its model gets that name as it opens the
// dashboard; the name its person chose stays. Nobody renames another's.
func TestPushNames(t *testing.T) {
	k := newKit(t)
	p := newPush(k)
	sub := newPhone(t, "/phone").sub
	if err := k.choose(p, k.identity, k.session, k.passkey, sub); err != nil {
		t.Fatal(err)
	}
	keep := func(model string) string {
		t.Helper()
		if kept, err := p.Keep(k.ctx, k.identity, k.session, sub.Endpoint, BrowserName{Model: model, Label: "Chrome on Android"}); err != nil || !kept {
			t.Fatalf("kept %v %v", kept, err)
		}
		return k.browsers(p, k.identity, k.session)[0].Name
	}
	if got := keep(""); got != "Chrome on Android" {
		t.Fatalf("without a model: %q", got)
	}
	if got := keep(" Pixel\u200b  9a "); got != "Pixel 9a" {
		t.Fatalf("with its model: %q", got)
	}
	id := k.browsers(p, k.identity, k.session)[0].ID
	if err := p.Rename(k.ctx, k.identity, id, " Robin's  phone ", "r"); err != nil {
		t.Fatal(err)
	}
	if got := keep("Pixel 9a"); got != "Robin's phone" {
		t.Fatalf("the chosen name went: %q", got)
	}
	if err := p.Rename(k.ctx, k.identity, id, "\u200b", "r"); codeOf(err) != "VALIDATION_FAILED" {
		t.Fatalf("an invisible name: %v", err)
	}
	if err := p.Rename(k.ctx, "idn_other", id, "Mine", "r"); codeOf(err) != "RESOURCE_NOT_FOUND" {
		t.Fatalf("another person's: %v", err)
	}
	if events := k.auditRows(EventRenamed); len(events) != 1 || !strings.Contains(events[0], "Pixel 9a") {
		t.Fatalf("%q", events)
	}
}
