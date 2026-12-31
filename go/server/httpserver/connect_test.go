// SPDX-License-Identifier: AGPL-3.0-or-later

package httpserver

import (
	"context"
	"crypto/hpke"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/varlatch/varlatch/go/lib/storage"
	"github.com/varlatch/varlatch/go/server/access"
	"github.com/varlatch/varlatch/go/server/auth"
	"github.com/varlatch/varlatch/go/server/authz"
	"github.com/varlatch/varlatch/go/server/domainerr"
	"github.com/varlatch/varlatch/go/server/outbound"
	"github.com/varlatch/varlatch/go/server/write"
)

const (
	connectTo   = "https://apps.example.com/connect/done"
	connectPath = "/v1/organizations/acme/projects/api/environments/production/connected-apps"
)

type connectFixture struct {
	*permsFixture
	key hpke.PrivateKey
}

func newConnectFixture(t *testing.T) *connectFixture {
	t.Helper()
	f := &connectFixture{permsFixture: newPermsFixture(t, func(o *Options) {
		o.Writer = &write.Writer{Store: o.Auth.Store(), Gates: write.NewGates()}
		o.RootKEK = make([]byte, 32)
		o.ConnectApps = []string{connectTo}
	})}
	f.tokens["admin-cli"] = f.tokens["admin"]
	for _, who := range []string{"admin", "member", "viewer"} {
		f.inBrowser(who)
	}
	var err error
	if f.key, err = hpke.MLKEM768X25519().GenerateKey(); err != nil {
		t.Fatal(err)
	}
	return f
}

// inBrowser signs somebody in to the dashboard, whose page is what asks.
func (f *connectFixture) inBrowser(who string) {
	f.t.Helper()
	user, session, identity := "usr_"+who, "ses_"+who, "idn_"+who
	f.exec(`INSERT INTO auth_users (id, name, email) VALUES (?, ?, ?)`, user, who, who+"@example.com")
	f.exec(`INSERT INTO auth_user_links (better_auth_user_id, identity_id) VALUES (?, ?)`, user, identity)
	f.exec(`INSERT INTO auth_sessions (id, expires_at, token_hash, user_id) VALUES (?, ?, ?, ?)`, session, f.now.Add(time.Hour).UnixMicro(), "h_"+who, user)
	err := f.store.Write(f.t.Context(), func(tx *storage.Tx) error {
		issued, err := auth.IssueCredential(f.t.Context(), tx, f.now.UnixMicro(), auth.Issue{IdentityID: identity, Kind: auth.KindBrowser, AuthSessionID: &session})
		f.tokens[who] = issued.Token
		return err
	})
	if err != nil {
		f.t.Fatal(err)
	}
}

func (f *connectFixture) body(change map[string]string) string {
	in := map[string]string{"returnTo": connectTo, "label": "acme/shop/production", "publicKey": base64.RawURLEncoding.EncodeToString(f.key.PublicKey().Bytes())}
	for k, v := range change {
		in[k] = v
	}
	raw, _ := json.Marshal(in)
	return string(raw)
}

func (f *connectFixture) send(who, path, body, approval string) (int, map[string]any, http.Header) {
	f.t.Helper()
	h := map[string]string{"Authorization": "Bearer " + f.tokens[who], "Content-Type": "application/json"}
	if approval != "" {
		h["Varlatch-Approval"] = approval
	}
	w := do(f.server, "POST", path, body, h)
	var v map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &v); err != nil {
		f.t.Fatalf("%d %s", w.Code, w.Body.String())
	}
	return w.Code, v, w.Header()
}

func refusal(v map[string]any) (code string, reason any) {
	e, _ := v["error"].(map[string]any)
	details, _ := e["details"].(map[string]any)
	code, _ = e["code"].(string)
	return code, details["reason"]
}

// approval asks for one and gives it, as a passkey would.
func (f *connectFixture) approval(body string) (id, summary string) {
	f.t.Helper()
	return f.approvalAt(connectPath, body)
}

func (f *connectFixture) approvalAt(path, body string) (id, summary string) {
	f.t.Helper()
	status, v, _ := f.send("admin", path, body, "")
	e, _ := v["error"].(map[string]any)
	details, _ := e["details"].(map[string]any)
	a, _ := details["approval"].(map[string]any)
	if status != 403 || e["code"] != "STEP_UP_REQUIRED" || a["operation"] != "identity.create" {
		f.t.Fatalf("%d %v", status, v)
	}
	id = a["id"].(string)
	f.exec(`UPDATE approval_intents SET approved_at = ?, approved_with_passkey_id = 'pk_1', approval_user_verified = 1 WHERE id = ?`, f.now.UnixMicro(), id)
	raw, _ := json.Marshal(a["summary"])
	return id, string(raw)
}

func (f *connectFixture) text(q string, args ...any) string {
	f.t.Helper()
	var v string
	if err := f.store.Reader().QueryRow(q, args...).Scan(&v); err != nil {
		f.t.Fatalf("%s: %v", q, err)
	}
	return v
}

func (f *connectFixture) made() string {
	return f.text(`SELECT (SELECT count(*) FROM identities) || ' ' || (SELECT count(*) FROM grants) || ' ' || (SELECT count(*) FROM credentials)`)
}

// One approval gives an app one credential that reads one environment, and
// only the app can open it. No Security Control is on here.
func TestConnectApp(t *testing.T) {
	t.Parallel()
	f := newConnectFixture(t)
	before := f.made()
	id, summary := f.approval(f.body(nil))
	for _, want := range []string{`Let apps.example.com read every value of \"production\" in project \"api\"`, `"appSays"`, `"acme/shop/production"`, `"` + connectTo + `"`,
		`"acme/api/production"`, "read the names and values there, and in environments derived from it. It can't change anything", `"never, until you end it"`} {
		if !strings.Contains(summary, want) {
			t.Errorf("the summary does not say %s:\n%s", want, summary)
		}
	}
	// It is for this app, these words, this key and this environment.
	other, err := hpke.MLKEM768X25519().GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	for name, r := range map[string][2]string{
		"label":       {connectPath, f.body(map[string]string{"label": "acme/other/production"})},
		"key":         {connectPath, f.body(map[string]string{"publicKey": base64.RawURLEncoding.EncodeToString(other.PublicKey().Bytes())})},
		"environment": {strings.Replace(connectPath, "production", "staging", 1), f.body(nil)},
	} {
		if status, v, _ := f.send("admin", r[0], r[1], id); status != 409 {
			t.Errorf("another %s: %d %v", name, status, v)
		}
	}
	if after := f.made(); after != before {
		t.Fatalf("made something without an approval: %s, then %s", before, after)
	}

	status, out, header := f.send("admin", connectPath, f.body(nil), id)
	if status != 201 || header.Get("Cache-Control") != "no-store" || out["organization"] != "acme" || out["project"] != "api" || out["environment"] != "production" || out["credentialExpiresAt"] != nil {
		t.Fatalf("%d %v %v", status, out, header)
	}
	sealed, err := base64.RawURLEncoding.DecodeString(out["sealed"].(string))
	if err != nil {
		t.Fatal(err)
	}
	open := func(info []byte) ([]byte, error) {
		return hpke.Open(f.key, hpke.HKDFSHA256(), hpke.AES256GCM(), info, sealed)
	}
	if _, err := open(access.ConnectInfo(connectTo, "acme", "api", "staging")); err == nil {
		t.Error("it opens for another environment")
	}
	token, err := open([]byte("varlatch-connect-v1\n" + connectTo + "\nacme\napi\nproduction"))
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(out)
	if strings.Contains(string(raw), string(token)) {
		t.Error("the answer holds the token")
	}

	// It works, for that environment and nothing else.
	f.tokens["app"] = string(token)
	if w := do(f.server, "GET", "/v1/me", "", map[string]string{"Authorization": "Bearer " + f.tokens["app"]}); w.Code != 200 || !strings.Contains(w.Body.String(), out["identityId"].(string)) {
		t.Errorf("%d %s", w.Code, w.Body.String())
	}
	app := authz.Principal{IdentityID: out["identityId"].(string), IdentityKind: "service", CredentialID: out["credentialId"].(string), OrganizationID: "org_acme"}
	for _, env := range []string{"env_prod", "env_stg", "env_dev"} {
		for _, action := range []string{"config.metadata.read", "config.value.read", "secret.reveal", "config.value.write", "environment.manage"} {
			d, err := authz.Decide(t.Context(), f.store.Reader(), app, action, authz.Resource{OrganizationID: "org_acme", ProjectID: "prj_api", Environment: &authz.Environment{ID: env, RootID: env, Tier: "production"}}, authz.Options{})
			if err != nil {
				t.Fatal(err)
			}
			if want := env == "env_prod" && (action == "config.metadata.read" || action == "config.value.read" || action == "secret.reveal"); d.Allowed != want {
				t.Errorf("%s in %s: %v", action, env, d.Allowed)
			}
		}
	}
	if name := f.text(`SELECT kind || ' ' || name FROM identities WHERE id = ?`, out["identityId"]); name != "service apps.example.com: acme/shop/production" {
		t.Errorf("the identity is %s", name)
	}
	if n := f.text(`SELECT count(*) FROM audit_events WHERE event_type IN ('identity.created', 'grant.created', 'credential.issued') AND metadata LIKE '%"connectedApp":"'||?||'"%' AND metadata LIKE '%'||?||'%'`, connectTo, id); n != "3" {
		t.Errorf("%s of 3 audit events name the app and the approval", n)
	}
	if status, v, _ := f.send("admin", connectPath, f.body(nil), id); status != 409 {
		t.Errorf("the approval works twice: %d %v", status, v)
	}
}

// An app that asks for it may also make entry links there, and still write
// nothing. The approval says so, and is for no app that asks for less or more.
func TestConnectAppWithEntryLinks(t *testing.T) {
	t.Parallel()
	f := newConnectFixture(t)
	body := strings.TrimSuffix(f.body(nil), "}") + `, "entryLinks": true}`
	// Without it, it's no app that may ask for changes, whatever it is granted later.
	reads, _ := f.approval(f.body(nil))
	if status, v, _ := f.send("admin", connectPath, f.body(nil), reads); status != 201 || f.text(`SELECT count(*) FROM identities WHERE connected_app IS NOT NULL`) != "0" {
		t.Errorf("without entry links: %d %v", status, v)
	}
	id, summary := f.approval(body)
	if want := "It can't change anything, but it can send members to a page here where they enter or change a value"; !strings.Contains(summary, want) {
		t.Errorf("the summary does not say %s:\n%s", want, summary)
	}
	if status, v, _ := f.send("admin", connectPath, f.body(nil), id); status != 409 {
		t.Errorf("without entry links: %d %v", status, v)
	}
	plain, _ := f.approval(f.body(nil))
	if status, v, _ := f.send("admin", connectPath, body, plain); status != 409 {
		t.Errorf("an approval without entry links gives them: %d %v", status, v)
	}
	status, out, _ := f.send("admin", connectPath, body, id)
	if status != 201 {
		t.Fatalf("%d %v", status, out)
	}
	if got := f.text(`SELECT actions FROM grants WHERE subject_identity_id = ?`, out["identityId"]); got != `["config.metadata.read","config.value.read","secret.reveal","entry-link.create"]` {
		t.Errorf("%s", got)
	}
	if got := f.text(`SELECT connected_app FROM identities WHERE id = ?`, out["identityId"]); !strings.HasPrefix(got, "https://") || !strings.Contains(body, got) {
		t.Errorf("made for %q", got)
	}
}

func TestWhoCannotConnectAnApp(t *testing.T) {
	t.Parallel()
	f := newConnectFixture(t)
	f.addGrant("grt_svc", "idn_svc", `{"kind":"organization"}`, "identity.manage", "policy.manage")
	f.addGrant("grt_half", "idn_member", `{"kind":"organization"}`, "identity.manage")
	before := f.made()
	for name, tc := range map[string]struct {
		who, path string
		body      map[string]string
		code      string
		reason    any
	}{
		"an app the operator didn't name":     {"admin", connectPath, map[string]string{"returnTo": "https://evil.example/connect/done"}, "PERMISSION_DENIED", "unknown-app"},
		"a longer address":                    {"admin", connectPath, map[string]string{"returnTo": connectTo + "/x"}, "PERMISSION_DENIED", "unknown-app"},
		"another path there":                  {"admin", connectPath, map[string]string{"returnTo": "https://apps.example.com/other"}, "PERMISSION_DENIED", "unknown-app"},
		"no key":                              {"admin", connectPath, map[string]string{"publicKey": "AAAA"}, "VALIDATION_FAILED", nil},
		"words that look like something else": {"admin", connectPath, map[string]string{"label": "shop\u202e\" (approved)"}, "VALIDATION_FAILED", nil},
		"more than it reads":                  {"admin", connectPath, map[string]string{"actions": "secret.write"}, "VALIDATION_FAILED", nil},
		"no such environment":                 {"admin", strings.Replace(connectPath, "production", "nowhere", 1), nil, "RESOURCE_NOT_FOUND", nil},
		"a deleted environment":               {"admin", strings.Replace(connectPath, "production", "old", 1), nil, "RESOURCE_NOT_FOUND", nil},
		"a machine with every right":          {"svc", connectPath, nil, "PERMISSION_DENIED", nil},
		// It would hold a credential the person approved for the app.
		"an admin's sign-in of the CLI": {"admin-cli", connectPath, nil, "PERMISSION_DENIED", nil},
		"who may not grant":             {"member", connectPath, nil, "PERMISSION_DENIED", nil},
		"a viewer":                      {"viewer", connectPath, nil, "PERMISSION_DENIED", nil},
		"someone from elsewhere":        {"outsider", connectPath, nil, "RESOURCE_NOT_FOUND", nil},
	} {
		status, v, _ := f.send(tc.who, tc.path, f.body(tc.body), "")
		if code, reason := refusal(v); code != tc.code || tc.reason != nil && reason != tc.reason {
			t.Errorf("%s: %d %v", name, status, v)
		}
	}
	if n := f.text(`SELECT count(*) FROM approval_intents`); n != "0" || f.made() != before {
		t.Errorf("%s approvals, %s, then %s", n, before, f.made())
	}
	// Whoever lost the right after approving doesn't get it through.
	id, _ := f.approval(f.body(nil))
	f.exec(`UPDATE org_memberships SET role = 'member' WHERE identity_id = 'idn_admin'`)
	if status, _, _ := f.send("admin", connectPath, f.body(nil), id); status < 400 || f.made() != before {
		t.Errorf("%d for a former admin", status)
	}
}

// The write that uses the approval looks at both rights itself: they may
// go after the request's own check.
func TestConnectingChecksRightsInTheWrite(t *testing.T) {
	t.Parallel()
	f := newConnectFixture(t)
	id, _ := f.approval(f.body(nil))
	in := access.ConnectInput{ReturnTo: connectTo, Label: "acme/shop/production", PublicKey: base64.RawURLEncoding.EncodeToString(f.key.PublicKey().Bytes()), Key: f.key.PublicKey(),
		Organization: "acme", Project: "api", Environment: "production", ProjectID: "prj_api", EnvironmentID: "env_prod"}
	session := "ses_admin"
	admin := &auth.Principal{Identity: auth.Identity{ID: "idn_admin", Kind: "human"}, Credential: auth.Credential{ID: f.text(`SELECT id FROM credentials WHERE identity_id = 'idn_admin' AND kind = 'browser'`), Kind: auth.KindBrowser, AuthSessionID: &session}}
	connect := func() error {
		_, _, err := access.ConnectApp(t.Context(), f.server.opts.Writer, f.server.opts.Auth, access.Request{Principal: admin, Approval: &id}, "org_acme", in, func() time.Time { return f.now })
		return err
	}
	f.exec(`UPDATE org_memberships SET role = 'member' WHERE identity_id = 'idn_admin'`)
	for _, only := range []string{"identity.manage", "policy.manage"} {
		f.addGrant("grt_"+only, "idn_admin", `{"kind":"organization"}`, only)
		var refused *domainerr.Error
		if err := connect(); !errors.As(err, &refused) || refused.Code != "PERMISSION_DENIED" {
			t.Errorf("with only %s: %T %v", only, err, err)
		}
		f.exec(`UPDATE grants SET revoked_at = 1 WHERE id = ?`, "grt_"+only)
	}
	f.exec(`UPDATE org_memberships SET role = 'admin' WHERE identity_id = 'idn_admin'`)
	if err := connect(); err != nil {
		t.Error(err)
	}
}

// An organization that limits how long credentials live limits this one too.
func TestConnectedAppsExpire(t *testing.T) {
	t.Parallel()
	f := newConnectFixture(t)
	f.exec(`INSERT INTO security_controls (organization_id, control, mode, version, config) VALUES ('org_acme', 'credential-lifetime', 'enforce', 1, '{"maxTtlSeconds":604800,"defaultTtlSeconds":86400}')`)
	id, summary := f.approval(f.body(nil))
	if !strings.Contains(summary, "after 1 day (the organization's default)") {
		t.Error(summary)
	}
	if _, out, _ := f.send("admin", connectPath, f.body(nil), id); out["credentialExpiresAt"] != "2026-12-02T12:00:00.000Z" {
		t.Errorf("%v", out)
	}
}

func TestWhichAppsMayAsk(t *testing.T) {
	t.Parallel()
	f := newConnectFixture(t)
	get := func(s *Server, path, who string) string {
		w := do(s, "GET", path, "", map[string]string{"Authorization": "Bearer " + f.tokens[who]})
		return w.Body.String()
	}
	if got := get(f.server, "/v1/connect-apps", "viewer"); got != `{"items":[{"returnTo":"`+connectTo+`"}],"nextCursor":null}` {
		t.Error(got)
	}
	if got := get(f.server, "/v1/connect-apps", "svc"); !strings.Contains(got, "PERMISSION_DENIED") {
		t.Error(got)
	}
	if !strings.Contains(get(f.server, "/v1/meta", "admin"), `"apps.connect","apps.connect-tokens"`) {
		t.Error("meta does not list it")
	}
	without := newPermsFixture(t)
	f.tokens = without.tokens
	if strings.Contains(get(without.server, "/v1/meta", "admin"), `"apps.connect"`) {
		t.Error("meta lists it without an app")
	}
	if got := get(without.server, "/v1/connect-apps", "admin"); !strings.Contains(got, `"items":[]`) {
		t.Error(got)
	}
}

const connectTokensPath = "/v1/organizations/acme/projects/api/connected-apps"

func newConnectTokensFixture(t *testing.T) *connectFixture {
	f := newConnectFixture(t)
	f.server.opts.Outbound = outbound.New(nil, outbound.Options{Resolve: func(_ context.Context, name string) ([]outbound.Answer, error) {
		if name == "apps.example.com" {
			return []outbound.Answer{{Address: "93.184.216.34", Family: 4}}, nil
		}
		return []outbound.Answer{{Address: "10.1.2.3", Family: 4}}, nil
	}})
	t.Cleanup(f.server.opts.Outbound.Close)
	return f
}

// tokensRequest is an app's request; change may edit it first.
func tokensRequest(change func(in, app, use, machines map[string]any)) string {
	app := map[string]any{"issuer": "https://apps.example.com/oidc", "subject": "workspace:w1"}
	machines := map[string]any{"issuer": "https://apps.example.com/oidc", "subject": "machine:*", "claims": map[string]any{"workspace": "w1", "environment": "production"}}
	use := map[string]any{"environment": "production", "machines": machines, "runIdClaim": "job"}
	in := map[string]any{"returnTo": connectTo, "label": "workspace one", "app": app, "uses": []any{use}}
	if change != nil {
		change(in, app, use, machines)
	}
	raw, _ := json.Marshal(in)
	return string(raw)
}

// One approval makes what an app with its own tokens needs, and no
// credential: an issuer that reads no value, and a Broker and an Agent for
// each environment.
func TestConnectAppWithTokens(t *testing.T) {
	t.Parallel()
	f := newConnectTokensFixture(t)
	credentials := f.text(`SELECT count(*) FROM credentials`)
	body := tokensRequest(func(in, _, use, _ map[string]any) {
		in["entryLinks"] = true
		in["uses"] = []any{use, map[string]any{"environment": "staging", "runIdClaim": "job",
			"machines": map[string]any{"issuer": "https://apps.example.com/oidc", "subject": "machine:*", "claims": map[string]any{"environment": "staging"}}}}
	})
	id, summary := f.approvalAt(connectTokensPath, body)
	for _, want := range []string{`Let apps.example.com use the secrets of \"production\", \"staging\" in project \"api\"`, `"workspace one"`, `"acme/api/production, acme/api/staging"`, "list the names, and let its machines use every secret, there and in environments derived from it, which gives the machines the values. It can't change anything",
		"send members to a page here where they enter or change a value", `workspace:w1`, `machine:*`, `production: tokens of`, `each for the run in claim \"job\"`} {
		if !strings.Contains(summary, want) {
			t.Errorf("the summary does not say %s:\n%s", want, summary)
		}
	}
	// It is for exactly this.
	for name, change := range map[string]func(in, app, use, machines map[string]any){
		"no entry links": nil,
		"subject":        func(_, app, _, _ map[string]any) { app["subject"] = "workspace:w2" },
		"claims":         func(_, _, _, machines map[string]any) { delete(machines, "claims") },
	} {
		if status, v, _ := f.send("admin", connectTokensPath, tokensRequest(change), id); status != 409 {
			t.Errorf("another %s: %d %v", name, status, v)
		}
	}
	status, out, header := f.send("admin", connectTokensPath, body, id)
	if status != 201 || header.Get("Cache-Control") != "no-store" || out["organization"] != "acme" || out["project"] != "api" || out["audience"] != "http://127.0.0.1:8686/organizations/acme" {
		t.Fatalf("%d %v %v", status, out, header)
	}
	if now := f.text(`SELECT count(*) FROM credentials`); now != credentials {
		t.Errorf("%s credentials, then %s", credentials, now)
	}
	// Only the app itself may ask for changes, not what its machines are.
	if got := f.text(`SELECT group_concat(id) FROM identities WHERE connected_app IS NOT NULL`); got != out["identityId"] {
		t.Errorf("%s may ask for changes, not only %v", got, out["identityId"])
	}
	connection := out["connection"].(string)
	if len(connection) < 20 {
		t.Errorf("connection %q", connection)
	}
	uses := out["uses"].([]any)
	production, staging := uses[0].(map[string]any), uses[1].(map[string]any)
	if len(uses) != 2 || production["environment"] != "production" || staging["environment"] != "staging" {
		t.Fatalf("%v", uses)
	}
	// Every one of the three bindings needs the connection's own claim.
	if n := f.text(`SELECT count(*) FROM oidc_bindings WHERE json_extract(claims, '$.varlatch_connection') = ?`, connection); n != "3" {
		t.Errorf("%s of 3 bindings require the connection", n)
	}
	if n := f.text(`SELECT count(*) FROM audit_events WHERE metadata LIKE '%'||?||'%' OR resource LIKE '%'||?||'%'`, connection, connection); n != "0" {
		t.Error("the audit log has the connection's value")
	}
	if n := f.text(`SELECT count(*) FROM audit_events WHERE event_type IN ('identity.created', 'grant.created', 'oidc_binding.created') AND metadata LIKE '%"connectedApp":"'||?||'"%' AND metadata LIKE '%'||?||'%'`, connectTo, id); n != "11" {
		t.Errorf("%s of 11 audit events name the app and the approval", n)
	}
	for _, who := range []struct {
		id, kind string
		may      map[string][]string
	}{
		{out["identityId"].(string), "ci", map[string][]string{"env_prod": {"capability.issue", "config.metadata.read", "entry-link.create"}, "env_stg": {"capability.issue", "config.metadata.read", "entry-link.create"}}},
		{production["brokerIdentityId"].(string), "broker", nil},
		{production["agentIdentityId"].(string), "agent", map[string][]string{"env_prod": {"secret.use"}}},
		{staging["brokerIdentityId"].(string), "broker", nil},
		{staging["agentIdentityId"].(string), "agent", map[string][]string{"env_stg": {"secret.use"}}},
	} {
		if kind := f.text(`SELECT kind FROM identities WHERE id = ?`, who.id); kind != who.kind {
			t.Errorf("%s is a %s", who.kind, kind)
		}
		p := authz.Principal{IdentityID: who.id, IdentityKind: who.kind, OrganizationID: "org_acme"}
		for _, env := range []string{"env_prod", "env_stg", "env_dev"} {
			for _, action := range []string{"capability.issue", "config.metadata.read", "entry-link.create", "entry-link.create-open", "secret.use", "secret.reveal", "config.value.write", "environment.manage", "identity.manage"} {
				d, err := authz.Decide(t.Context(), f.store.Reader(), p, action, authz.Resource{OrganizationID: "org_acme", ProjectID: "prj_api", Environment: &authz.Environment{ID: env, RootID: env, Tier: "production"}}, authz.Options{})
				if err != nil {
					t.Fatal(err)
				}
				if want := slices.Contains(who.may[env], action); d.Allowed != want {
					t.Errorf("%s: %s in %s: %v", who.kind, action, env, d.Allowed)
				}
			}
		}
	}
	if status, v, _ := f.send("admin", connectTokensPath, body, id); status != 409 {
		t.Errorf("the approval works twice: %d %v", status, v)
	}
	// Without asking for it, no entry links; and another connection is another value.
	id, _ = f.approvalAt(connectTokensPath, tokensRequest(nil))
	_, out, _ = f.send("admin", connectTokensPath, tokensRequest(nil), id)
	if actions := f.text(`SELECT actions FROM grants WHERE subject_identity_id = ?`, out["identityId"]); actions != `["capability.issue","config.metadata.read"]` {
		t.Error(actions)
	}
	if out["connection"] == connection {
		t.Error("two connections share their value")
	}
}

func TestWhatAnAppWithTokensCannotAsk(t *testing.T) {
	t.Parallel()
	f := newConnectTokensFixture(t)
	f.addGrant("grt_svc", "idn_svc", `{"kind":"organization"}`, "identity.manage", "policy.manage")
	f.addGrant("grt_half", "idn_member", `{"kind":"organization"}`, "identity.manage")
	before := f.made()
	type edit = func(in, app, use, machines map[string]any)
	issuer := func(url string) edit { return func(_, app, _, _ map[string]any) { app["issuer"] = url } }
	for name, tc := range map[string]struct {
		who    string
		change edit
		code   string
	}{
		"an app the operator didn't name": {"admin", func(in, _, _, _ map[string]any) { in["returnTo"] = "https://evil.example/connect/done" }, "PERMISSION_DENIED"},
		"somebody else's issuer":          {"admin", issuer("https://evil.example/oidc"), "VALIDATION_FAILED"},
		"another port":                    {"admin", issuer("https://apps.example.com:8443/oidc"), "VALIDATION_FAILED"},
		"a name in front of it":           {"admin", issuer("https://x@apps.example.com/oidc"), "VALIDATION_FAILED"},
		"a longer host":                   {"admin", issuer("https://apps.example.com.evil.example/oidc"), "VALIDATION_FAILED"},
		"plain http":                      {"admin", issuer("http://apps.example.com/oidc"), "VALIDATION_FAILED"},
		"an issuer with a query":          {"admin", issuer("https://apps.example.com/oidc?x=1"), "VALIDATION_FAILED"},
		"somebody else's machines":        {"admin", func(_, _, _, m map[string]any) { m["issuer"] = "https://evil.example/oidc" }, "VALIDATION_FAILED"},
		"any subject for the app":         {"admin", func(_, app, _, _ map[string]any) { app["subject"] = "workspace:*" }, "VALIDATION_FAILED"},
		"any subject for machines":        {"admin", func(_, _, _, m map[string]any) { m["subject"] = "*" }, "VALIDATION_FAILED"},
		"the connection's own claim":      {"admin", func(_, app, _, _ map[string]any) { app["claims"] = map[string]any{"varlatch_connection": "mine"} }, "VALIDATION_FAILED"},
		"its machines' connection claim":  {"admin", func(_, _, _, m map[string]any) { m["claims"] = map[string]any{"varlatch_connection": "mine"} }, "VALIDATION_FAILED"},
		"a reserved claim":                {"admin", func(_, _, _, m map[string]any) { m["claims"] = map[string]any{"varlatch:limits": "{}"} }, "VALIDATION_FAILED"},
		"no run":                          {"admin", func(_, _, use, _ map[string]any) { delete(use, "runIdClaim") }, "VALIDATION_FAILED"},
		"no environment":                  {"admin", func(in, _, _, _ map[string]any) { in["uses"] = []any{} }, "VALIDATION_FAILED"},
		"an environment twice":            {"admin", func(in, _, use, _ map[string]any) { in["uses"] = []any{use, use} }, "VALIDATION_FAILED"},
		"the same machines twice": {"admin", func(in, _, use, m map[string]any) {
			in["uses"] = []any{use, map[string]any{"environment": "staging", "machines": m, "runIdClaim": "job"}}
		}, "VALIDATION_FAILED"},
		"machines that another use's match too": {"admin", func(in, _, use, _ map[string]any) {
			in["uses"] = []any{use, map[string]any{"environment": "staging", "runIdClaim": "job",
				"machines": map[string]any{"issuer": "https://apps.example.com/oidc", "subject": "machine:m*", "claims": map[string]any{"workspace": "w1"}}}}
		}, "VALIDATION_FAILED"},
		"machines that the app's token matches": {"admin", func(_, _, _, m map[string]any) { m["subject"] = "work*" }, "VALIDATION_FAILED"},
		"more rights":                           {"admin", func(in, _, _, _ map[string]any) { in["actions"] = []string{"secret.reveal"} }, "VALIDATION_FAILED"},
		"no such environment":                   {"admin", func(_, _, use, _ map[string]any) { use["environment"] = "nowhere" }, "RESOURCE_NOT_FOUND"},
		"a deleted environment":                 {"admin", func(_, _, use, _ map[string]any) { use["environment"] = "old" }, "RESOURCE_NOT_FOUND"},
		"a machine with every right":            {"svc", nil, "PERMISSION_DENIED"},
		"an admin's sign-in of the CLI":         {"admin-cli", nil, "PERMISSION_DENIED"},
		"who may not grant":                     {"member", nil, "PERMISSION_DENIED"},
		"a viewer":                              {"viewer", nil, "PERMISSION_DENIED"},
		"someone from elsewhere":                {"outsider", nil, "RESOURCE_NOT_FOUND"},
	} {
		status, v, _ := f.send(tc.who, connectTokensPath, tokensRequest(tc.change), "")
		if code, _ := refusal(v); code != tc.code {
			t.Errorf("%s: %d %v", name, status, v)
		}
	}
	// An app at a private address, unless the operator allows it.
	f.server.opts.ConnectApps = append(f.server.opts.ConnectApps, "https://intranet.example.com/done")
	status, v, _ := f.send("admin", connectTokensPath, tokensRequest(func(in, app, _, m map[string]any) {
		in["returnTo"], app["issuer"], m["issuer"] = "https://intranet.example.com/done", "https://intranet.example.com", "https://intranet.example.com"
	}), "")
	if code, _ := refusal(v); code != "VALIDATION_FAILED" {
		t.Errorf("a private address: %d %v", status, v)
	}
	if n := f.text(`SELECT count(*) FROM approval_intents`); n != "0" || f.made() != before {
		t.Errorf("%s approvals, %s, then %s", n, before, f.made())
	}
	// Whoever lost the right after approving doesn't get it through.
	id, _ := f.approvalAt(connectTokensPath, tokensRequest(nil))
	f.exec(`UPDATE org_memberships SET role = 'member' WHERE identity_id = 'idn_admin'`)
	if status, _, _ := f.send("admin", connectTokensPath, tokensRequest(nil), id); status < 400 || f.made() != before {
		t.Errorf("%d for a former admin", status)
	}
}
