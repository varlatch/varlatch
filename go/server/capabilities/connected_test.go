// SPDX-License-Identifier: AGPL-3.0-or-later

package capabilities_test

import (
	"crypto/hpke"
	"encoding/base64"
	"encoding/json"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/varlatch/varlatch/go/lib/storage"
	"github.com/varlatch/varlatch/go/server/access"
	"github.com/varlatch/varlatch/go/server/auth"
)

// connectApp has Alice connect an app in the dashboard and approve it with her
// passkey.
func (w *world) connectApp(path string, body any) *httptest.ResponseRecorder {
	w.t.Helper()
	alice := w.idn("Alice")
	w.exec(`INSERT INTO auth_users (id, name, email) VALUES ('usr_x', 'alice', 'alice@connect.example')`)
	w.exec(`DELETE FROM auth_user_links WHERE identity_id = ?`, alice)
	w.exec(`INSERT INTO auth_user_links (better_auth_user_id, identity_id) VALUES ('usr_x', ?)`, alice)
	w.exec(`INSERT INTO auth_sessions (id, expires_at, token_hash, user_id) VALUES ('ses_x', ?, 'h_x', 'usr_x')`, w.now().Add(time.Hour).UnixMicro())
	session, browser := "ses_x", ""
	if err := w.store.Write(w.t.Context(), func(tx *storage.Tx) error {
		issued, err := auth.IssueCredential(w.t.Context(), tx, w.now().UnixMicro(), auth.Issue{IdentityID: alice, Kind: auth.KindBrowser, AuthSessionID: &session})
		browser = issued.Token
		return err
	}); err != nil {
		w.t.Fatal(err)
	}
	refused := w.want("unapproved", w.call("POST", path, browser, body), 403, "STEP_UP_REQUIRED")
	approval := refused.body["error"].(map[string]any)["details"].(map[string]any)["approval"].(map[string]any)["id"].(string)
	w.exec(`UPDATE approval_intents SET approved_at = ?, approved_with_passkey_id = 'pk_1', approval_user_verified = 1 WHERE id = ?`, w.now().UnixMicro(), approval)
	raw, _ := json.Marshal(body)
	req := httptest.NewRequest("POST", path, strings.NewReader(string(raw)))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+browser)
	req.Header.Set("Varlatch-Approval", approval)
	rec := httptest.NewRecorder()
	w.handler.ServeHTTP(rec, req)
	return rec
}

// An app that was connected with one approval issues a Capability with its
// own token, and its machine exercises it with one of its own: nobody made
// or carried a credential. Without the value answered to the app no token
// signs in, so whoever sent somebody else the link has nothing.
func TestAConnectedAppUsesASecret(t *testing.T) {
	w := newWorld(t)
	body := with{"returnTo": testIssuer + "/connected", "label": "workspace one",
		"app":  with{"issuer": testIssuer, "subject": "workspace:w1"},
		"uses": []any{with{"environment": "development", "runIdClaim": "job", "machines": with{"issuer": testIssuer, "subject": "machine:*", "claims": with{"workspace": "w1"}}}}}
	const path = "/v1/organizations/cap/projects/api/connected-apps"
	rec := w.connectApp(path, body)
	var made struct {
		Audience, Connection, IdentityID string
		Uses                             []struct{ BrokerIdentityID, AgentIdentityID string }
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &made); err != nil || rec.Code != 201 {
		t.Fatalf("%d %s", rec.Code, rec.Body)
	}

	app := map[string]any{"aud": made.Audience, "sub": "workspace:w1", "varlatch_connection": made.Connection}
	machine := map[string]any{"aud": made.Audience, "sub": "machine:m7", "workspace": "w1", "job": "job-1", "varlatch_connection": made.Connection}
	but := func(claims map[string]any, name string, value any) map[string]any {
		out := map[string]any{}
		for k, v := range claims {
			out[k] = v
		}
		out[name] = value
		return out
	}
	for name, claims := range map[string]map[string]any{
		"the app without the connection":    but(app, "varlatch_connection", nil),
		"the app with another":              but(app, "varlatch_connection", "con_guess"),
		"a machine without the connection":  but(machine, "varlatch_connection", nil),
		"another workspace of the app":      but(app, "sub", "workspace:w2"),
		"a machine of another workspace":    but(machine, "workspace", "w2"),
		"a token for another audience":      but(app, "aud", "varlatch"),
		"a machine's token that has no run": but(machine, "job", nil),
	} {
		w.want(name, w.exchange(w.token(claims)), 401, "INVALID_CREDENTIAL")
	}

	issuer := w.exchanged(w.token(app))
	use := made.Uses[0]
	issue := with{"agentIdentityId": use.AgentIdentityID, "brokerIdentityId": use.BrokerIdentityID, "runId": "job-1"}
	a := w.want("issue", w.call("POST", capsPath, issuer, w.issueBody(issue)), 201, "")
	if a.body["preflight"] != "ok" {
		t.Errorf("issued: %s", a.raw)
	}
	c := capability{a.body["id"].(string), a.body["secret"].(string)}
	w.want("the app itself", w.exercise(issuer, c, nil), 404, "RESOURCE_NOT_FOUND")
	w.want("another run", w.exercise(w.exchanged(w.token(but(machine, "job", "job-2"))), c, nil), 404, "RESOURCE_NOT_FOUND")
	broker := w.exchanged(w.token(machine))
	w.wantValue("its machine", w.exercise(broker, c, nil))
	w.want("in another environment", w.call("POST", prodPath, issuer, w.issueBody(issue)), 404, "")
	// Retiring the app's identity ends what it issued.
	w.want("retire", w.call("POST", "/v1/organizations/cap/identities/"+made.IdentityID+"/retire", "alice", nil), 200, "")
	if a := w.exercise(broker, c, nil); a.status < 400 {
		t.Errorf("still used after the app was retired: %s", a.raw)
	}
}

// An app that was connected with one approval reads what isn't secret too: a
// secret that refers to such a value arrives filled in, and nothing in the audit
// log says that the app was denied anything.
func TestAConnectedAppReadsWhatIsNotSecret(t *testing.T) {
	w := newWorld(t)
	item := func(name string, sensitive bool) any {
		return with{"name": name, "type": "string", "required": with{"kind": "never"}, "sensitive": sensitive}
	}
	pushed := w.want("push", w.call("POST", "/v1/organizations/cap/projects/api/contract/revisions", "alice", with{"provenance": with{"source": "api"},
		"contract": with{"schemaVersion": 1, "semanticsVersion": 3, "items": []any{item("DB_HOST", false), item("DB_LINK", true)}}}), 201, "")
	w.want("activate", w.call("POST", "/v1/organizations/cap/projects/api/contract/revisions/"+pushed.body["id"].(string)+"/activate", "alice", with{}), 200, "")
	for name, value := range map[string]string{"DB_HOST": "db.internal", "DB_LINK": "postgres://app:pw@${DB_HOST}/shop"} {
		w.want("set "+name, w.call("PUT", envPath+"/values/"+name, "alice", with{"value": value}), 200, "")
	}

	key, err := hpke.MLKEM768X25519().GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	returnTo := testIssuer + "/connected"
	rec := w.connectApp(envPath+"/connected-apps", with{"returnTo": returnTo, "label": "shop", "publicKey": b64(key.PublicKey().Bytes())})
	var made struct{ Sealed, IdentityID string }
	if err := json.Unmarshal(rec.Body.Bytes(), &made); err != nil || rec.Code != 201 {
		t.Fatalf("%d %s", rec.Code, rec.Body)
	}
	sealed, err := base64.RawURLEncoding.DecodeString(made.Sealed)
	if err != nil {
		t.Fatal(err)
	}
	token, err := hpke.Open(key, hpke.HKDFSHA256(), hpke.AES256GCM(), access.ConnectInfo(returnTo, "cap", "api", "development"), sealed)
	if err != nil {
		t.Fatal(err)
	}

	app := string(token)
	if a := w.want("the secret", w.call("POST", envPath+"/disclosures", app, with{"items": []string{"DB_LINK"}}), 200, ""); !strings.Contains(a.raw, `"value":"postgres://app:pw@db.internal/shop"`) {
		t.Errorf("not filled in: %s", a.raw)
	}
	if a := w.want("the rest", w.call("GET", envPath+"/effective-configuration?include=values", app, nil), 200, ""); !strings.Contains(a.raw, `"value":"db.internal"`) || strings.Contains(a.raw, "app:pw") {
		t.Errorf("what isn't secret, and only that: %s", a.raw)
	}
	if n := w.text(`SELECT count(*) FROM audit_events WHERE event_type = 'authorization.denied' AND actor_identity_id = ?`, made.IdentityID); n != "0" {
		t.Errorf("%s denials in the audit log", n)
	}
	w.want("a change", w.call("PUT", envPath+"/values/DB_HOST", app, with{"value": "elsewhere"}), 403, "PERMISSION_DENIED")
	w.want("another environment", w.call("GET", strings.Replace(envPath, "development", "production", 1)+"/effective-configuration?include=values", app, nil), 403, "PERMISSION_DENIED")
}
