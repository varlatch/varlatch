// SPDX-License-Identifier: AGPL-3.0-or-later

package httpserver

import (
	"context"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/varlatch/varlatch/go/server/auth"
	"github.com/varlatch/varlatch/go/server/auth/authtest"
)

// Remote renewal over HTTP (ADR-0074 slice 1a): the model's main trace,
// renew, approve, install and activate, through the real handlers, with a
// browser's passkey and a machine key made at run time; then the chain's
// end from the machine.

// renewalMachine signs a machine's calls with its key.
type renewalMachine struct {
	t     *testing.T
	s     *Server
	key   ed25519.PrivateKey
	mldsa *mldsa.PrivateKey // nil for none
	pub   string
	token string
}

func (m *renewalMachine) send(method, path, query string, body []byte, operation, operationID, token string) *httptest.ResponseRecorder {
	m.t.Helper()
	p := auth.Proof{Operation: operation, Method: method, Path: path, OperationID: operationID, Body: body, Timestamp: time.Now().Unix()}
	sig := ed25519.Sign(m.key, auth.ProofMessage("inst_test", auth.HashToken(token), p))
	h := map[string]string{
		"Authorization":          "Bearer " + token,
		"Varlatch-Renewal-Proof": fmt.Sprintf("v1; t=%d; op=%s; sig=%s", p.Timestamp, operationID, base64.RawURLEncoding.EncodeToString(sig)),
		"Content-Type":           "application/json",
		"User-Agent":             "varlatch-cli/0.58.0 (linux; x64)",
	}
	if m.mldsa != nil {
		sig, err := m.mldsa.Sign(nil, auth.ProofMessage("inst_test", auth.HashToken(token), p), &mldsa.Options{Context: auth.ProofMLDSAContext})
		if err != nil {
			m.t.Fatal(err)
		}
		h["Varlatch-Renewal-Proof-ML-DSA-65"] = base64.RawURLEncoding.EncodeToString(sig)
	}
	target := path
	if query != "" {
		target += "?" + query
	}
	return do(m.s, method, target, string(body), h)
}

func jsonOf(t *testing.T, w *httptest.ResponseRecorder, want int) map[string]any {
	t.Helper()
	if w.Code != want {
		t.Fatalf("want %d, got %d %s", want, w.Code, w.Body.String())
	}
	var out map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
		t.Fatalf("%s: %v", w.Body.String(), err)
	}
	return out
}

func randomOperationID(t *testing.T) string {
	b := make([]byte, 18)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	return base64.RawURLEncoding.EncodeToString(b)
}

func TestRemoteRenewalOverHTTP(t *testing.T) {
	s, ta := browserServer(t, browserOrigin)
	b := newBrowser(t, s, browserOrigin)
	// A person with a trusted passkey (the bootstrap enrollment), signed in.
	g, err := ta.svc.IssueBootstrapGrant(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	var creation struct{ PublicKey auth.CreationOptions }
	decodeInto(t, b.post("/auth/passkey/registration/options", map[string]any{"token": g.Token}), &creation)
	key := authtest.New(t)
	decodeInto(t, b.post("/auth/passkey/registration", map[string]any{"response": json.RawMessage(key.Register(t, creation.PublicKey, b.origin)), "name": "Phone"}), &struct{}{})
	bearer := func() string {
		var out struct{ Token string }
		decodeInto(t, b.post("/auth/varlatch-token", nil), &out)
		return out.Token
	}
	dash := map[string]string{"Authorization": "Bearer " + bearer(), "Content-Type": "application/json"}
	assert := func(path string, body string) string {
		t.Helper()
		var opts struct{ PublicKey auth.RequestOptions }
		w := do(s, "POST", path, body, dash)
		if w.Header().Get("Cache-Control") != "no-store" {
			t.Fatalf("%s: not no-store", path)
		}
		decodeInto(t, w, &opts)
		if opts.PublicKey.UserVerification != "required" {
			t.Fatalf("%s: user verification %q", path, opts.PublicKey.UserVerification)
		}
		raw, _ := json.Marshal(map[string]any{"assertion": json.RawMessage(key.Assert(t, opts.PublicKey, b.origin))})
		return string(raw)
	}

	// The machine's CLI session, by the dashboard's hand-off.
	cli := jsonOf(t, do(s, "POST", "/v1/me/credentials/cli", `{"ttlSeconds":7200}`, map[string]string{
		"Authorization": "Bearer " + bearer(), "Content-Type": "application/json", "User-Agent": "varlatch-cli/0.58.0 (linux; x64)",
	}), 201)
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	second, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatal(err)
	}
	m := &renewalMachine{t: t, s: s, key: priv, mldsa: second, pub: base64.RawURLEncoding.EncodeToString(pub), token: cli["token"].(string)}

	// Enroll: the machine proposes its key; the person confirms.
	eop := randomOperationID(t)
	ebody := fmt.Appendf(nil, `{"operation_id":%q,"public_key":%q,"public_key_mldsa65":%q,"machine_name":"thinkpad"}`, eop, m.pub, base64.RawURLEncoding.EncodeToString(second.PublicKey().Bytes()))
	w := m.send("POST", "/v1/auth/renewal-enrollments", "", ebody, auth.ProofEnrollmentCreate, eop, m.token)
	en := jsonOf(t, w, 201)
	if w.Header().Get("Cache-Control") != "no-store" || en["status"] != "pending" || !strings.HasPrefix(en["confirmUrl"].(string), browserOrigin+"/me/renewal-enrollments/") {
		t.Fatalf("enrollment %v", en)
	}
	enrollment := en["id"].(string)
	if again := jsonOf(t, m.send("POST", "/v1/auth/renewal-enrollments", "", ebody, auth.ProofEnrollmentCreate, eop, m.token), 200); again["id"] != enrollment {
		t.Fatalf("resend %v", again)
	}
	page := jsonOf(t, do(s, "GET", "/v1/me/renewal-enrollments/"+enrollment, "", dash), 200)
	if page["machine"] != "thinkpad" || page["nameTaken"] != false || page["suggestedName"] != "thinkpad" || page["blocked"] != false {
		t.Fatalf("enrollment page %v", page)
	}
	confirmed := jsonOf(t, do(s, "POST", "/v1/me/renewal-enrollments/"+enrollment+"/confirm", assert("/v1/me/renewal-enrollments/"+enrollment+"/options", ""), dash), 200)
	if confirmed["status"] != "confirmed" || confirmed["chainId"] == nil {
		t.Fatalf("confirmed %v", confirmed)
	}
	if st := jsonOf(t, m.send("GET", "/v1/auth/renewal-enrollments", "operation_id="+eop, nil, auth.ProofEnrollmentStatus, eop, m.token), 200); st["status"] != "confirmed" {
		t.Fatalf("enrollment status %v", st)
	}

	// It is one of the person's machines, seen and renamed by the dashboard only.
	w = do(s, "GET", "/v1/me/machines", "", dash)
	machines := jsonOf(t, w, 200)["machines"].([]any)
	if w.Header().Get("Cache-Control") != "no-store" || len(machines) != 1 {
		t.Fatalf("machines %v", machines)
	}
	mine := machines[0].(map[string]any)
	if mine["name"] != "thinkpad" || mine["state"] != "signed-in" || mine["id"] != confirmed["chainId"] || mine["request"] != nil || mine["rule"] != nil || mine["askUntil"] == nil {
		t.Fatalf("machine %v", mine)
	}
	machinePath := "/v1/me/machines/" + mine["id"].(string)
	asCLI := map[string]string{"Authorization": "Bearer " + m.token, "Content-Type": "application/json"}
	if w := do(s, "GET", "/v1/me/machines", "", asCLI); w.Code != 403 {
		t.Fatalf("a CLI bearer read the machines: %d", w.Code)
	}
	if w := do(s, "PATCH", machinePath, `{"name":"mine"}`, asCLI); w.Code != 403 {
		t.Fatalf("a CLI bearer renamed a machine: %d", w.Code)
	}
	if w := do(s, "PATCH", machinePath, `{}`, dash); w.Code != 422 {
		t.Fatalf("no name: %d", w.Code)
	}
	if w := do(s, "PATCH", machinePath, `{"name":"attic"}`, dash); w.Code != 204 {
		t.Fatalf("rename: %d %s", w.Code, w.Body)
	}

	// Remembered with a passkey once an admin allows it, by the dashboard only.
	if mine["remembered"] != false || mine["rememberRule"] != "remember-blocked" {
		t.Fatalf("machine %v", mine)
	}
	if w := do(s, "POST", machinePath+"/remember/options", "", dash); w.Code != 403 || decode(t, w).Error.Details["rule"] != "remember-blocked" {
		t.Fatalf("remembered while blocked: %d %s", w.Code, w.Body)
	}
	if st := jsonOf(t, do(s, "PUT", "/v1/installation/remote-renewal", `{"mode":"allowed","lengthSeconds":7200,"chainMaxAgeSeconds":604800,"remembered":"allowed"}`, dash), 200); st["remembered"] != "allowed" || st["rememberedPeriodSeconds"] != float64(90*86400) {
		t.Fatalf("settings %v", st)
	}
	if w := do(s, "POST", machinePath+"/remember/options", "", asCLI); w.Code != 403 {
		t.Fatalf("a CLI bearer started remembering: %d", w.Code)
	}
	if w := do(s, "POST", machinePath+"/remember", assert(machinePath+"/remember/options", ""), dash); w.Code != 204 {
		t.Fatalf("remember: %d %s", w.Code, w.Body)
	}
	listed := jsonOf(t, do(s, "GET", "/v1/me/machines", "", dash), 200)
	if m := listed["machines"].([]any)[0].(map[string]any); m["remembered"] != true || listed["remembering"].(map[string]any)["allowed"] != true {
		t.Fatalf("remembered %v", listed)
	}
	if w := do(s, "DELETE", machinePath+"/remember", "", asCLI); w.Code != 403 {
		t.Fatalf("a CLI bearer forgot a machine: %d", w.Code)
	}
	if w := do(s, "DELETE", machinePath+"/remember", "", dash); w.Code != 204 {
		t.Fatalf("forget: %d %s", w.Code, w.Body)
	}

	// Renew: the machine asks with a candidate it made.
	candidate := auth.GenerateToken(auth.KindCLI)
	op := randomOperationID(t)
	rbody := fmt.Appendf(nil, `{"operation_id":%q,"candidate_hash":%q}`, op, auth.HashToken(candidate))
	w = m.send("POST", "/v1/auth/renewals", "", rbody, auth.ProofRenewalCreate, op, m.token)
	req := jsonOf(t, w, 201)
	if req["status"] != "pending" || w.Header().Get("Cache-Control") != "no-store" || strings.Contains(w.Body.String(), auth.HashToken(candidate)) {
		t.Fatalf("request %s", w.Body.String())
	}
	// The machine enrolled an ML-DSA-65 key, so its proofs need both signatures.
	half := *m
	half.mldsa = nil
	w = half.send("GET", "/v1/auth/renewals", "operation_id="+op, nil, auth.ProofRenewalStatus, op, m.token)
	if e := decode(t, w); w.Code != 403 || e.Error.Details["reason"] != "bad-proof" {
		t.Fatalf("a proof without its ML-DSA-65 signature: %d %s", w.Code, w.Body.String())
	}
	id := req["id"].(string)
	list := jsonOf(t, do(s, "GET", "/v1/me/renewals", "", dash), 200)
	if items := list["items"].([]any); len(items) != 1 || items[0].(map[string]any)["id"] != id {
		t.Fatalf("pending list %v", list)
	}
	// The dashboard's pages take its session bearer, not the CLI's.
	if w := do(s, "GET", "/v1/me/renewals/"+id, "", map[string]string{"Authorization": "Bearer " + m.token}); w.Code != 403 {
		t.Fatalf("page with a CLI bearer: %d", w.Code)
	}
	rp := jsonOf(t, do(s, "GET", "/v1/me/renewals/"+id, "", dash), 200)
	quote, version := rp["quotedExpiresAt"].(string), rp["settingsVersion"].(float64)
	// Several at once: the dashboard's session only, 1 to 20, and every
	// request the caller's own. Approving a set comes further down.
	set := fmt.Sprintf(`"requests":[{"renewal":%q,"quotedExpiresAt":%q,"settingsVersion":%d}]`, id, quote, int(version))
	for _, c := range []struct {
		path, body string
		headers    map[string]string
		want       int
	}{
		{"/options", "{" + set + "}", asCLI, 403},
		{"", "{" + set + `,"assertion":{}}`, asCLI, 403},
		{"/options", `{"requests":[]}`, dash, 422},
		{"/options", `{}`, dash, 422},
		{"/options", strings.Replace("{"+set+"}", id, "rnw_nobody", 1), dash, 404},
		{"", "{" + set + "}", dash, 422},
		{"", "{" + set + `,"assertion":{}}`, dash, 403},
	} {
		if w := do(s, "POST", "/v1/me/renewal-approvals"+c.path, c.body, c.headers); w.Code != c.want {
			t.Fatalf("several %q %s: %d %s, want %d", c.path, c.body, w.Code, w.Body, c.want)
		}
	}
	options := fmt.Sprintf(`{"quotedExpiresAt":%q,"settingsVersion":%d}`, quote, int(version))
	approved := jsonOf(t, do(s, "POST", "/v1/me/renewals/"+id+"/approve", assert("/v1/me/renewals/"+id+"/options", options), dash), 200)
	request := approved["request"].(map[string]any)
	if request["status"] != "approved" || request["credential"].(map[string]any)["expiresAt"] != quote {
		t.Fatalf("approved %v", approved)
	}
	st := jsonOf(t, m.send("GET", "/v1/auth/renewals", "operation_id="+op, nil, auth.ProofRenewalStatus, op, m.token), 200)
	if st["status"] != "approved" || st["credential"].(map[string]any)["activated"] != false {
		t.Fatalf("status %v", st)
	}

	// Install: the first use activates; the source is superseded.
	if w := do(s, "GET", "/v1/me", "", map[string]string{"Authorization": "Bearer " + candidate}); w.Code != 200 {
		t.Fatalf("first use %d %s", w.Code, w.Body.String())
	}
	st = jsonOf(t, m.send("GET", "/v1/auth/renewals", "operation_id="+op, nil, auth.ProofRenewalStatus, op, candidate), 200)
	if st["status"] != "approved" || st["credential"].(map[string]any)["activated"] != true {
		t.Fatalf("status by the new credential %v", st)
	}
	if w := do(s, "GET", "/v1/me", "", map[string]string{"Authorization": "Bearer " + m.token}); w.Code != 401 {
		t.Fatalf("superseded source %d", w.Code)
	}
	creds := do(s, "GET", "/v1/me/credentials", "", dash)
	if !strings.Contains(creds.Body.String(), `"remoteRenewal":{"chainId":"`+confirmed["chainId"].(string)+`"`) {
		t.Fatalf("credentials %s", creds.Body.String())
	}
	// chainEndsAt: the chain's start plus the current chain max age (7
	// days by default), the same for both members; no remoteRenewal on a
	// credential outside a chain. It follows the admin's max age.
	chainEnds := func() []time.Time {
		t.Helper()
		var ends []time.Time
		outside := 0
		for _, item := range jsonOf(t, do(s, "GET", "/v1/me/credentials", "", dash), 200)["items"].([]any) {
			rr, ok := item.(map[string]any)["remoteRenewal"].(map[string]any)
			if !ok {
				outside++
				continue
			}
			raw, _ := rr["chainEndsAt"].(string)
			at, err := time.Parse(time.RFC3339Nano, raw)
			if err != nil {
				t.Fatalf("chainEndsAt %v: %v", rr["chainEndsAt"], err)
			}
			ends = append(ends, at)
		}
		if len(ends) != 2 || !ends[0].Equal(ends[1]) || outside == 0 {
			t.Fatalf("chain ends %v, %d outside a chain", ends, outside)
		}
		return ends
	}
	ends := chainEnds()
	if d := time.Until(ends[0]); d > 7*24*time.Hour || d < 7*24*time.Hour-5*time.Minute {
		t.Fatalf("chainEndsAt %v is not the chain's start plus 7 days", ends[0])
	}
	jsonOf(t, do(s, "PUT", "/v1/installation/remote-renewal", `{"mode":"allowed","lengthSeconds":7200,"chainMaxAgeSeconds":86400}`, dash), 200)
	if after := chainEnds(); !after[0].Equal(ends[0].Add(-6 * 24 * time.Hour)) {
		t.Fatalf("chainEndsAt %v after the max age became 1 day, was %v", after[0], ends[0])
	}

	// The renewed session asks again, approved this time as a set of one.
	sop := randomOperationID(t)
	third := auth.GenerateToken(auth.KindCLI)
	asked := jsonOf(t, m.send("POST", "/v1/auth/renewals", "", fmt.Appendf(nil, `{"operation_id":%q,"candidate_hash":%q}`, sop, auth.HashToken(third)), auth.ProofRenewalCreate, sop, candidate), 201)["id"].(string)
	rp = jsonOf(t, do(s, "GET", "/v1/me/renewals/"+asked, "", dash), 200)
	if rp["addressChanged"] != false {
		t.Fatalf("page %v", rp)
	}
	set = fmt.Sprintf(`"requests":[{"renewal":%q,"quotedExpiresAt":%q,"settingsVersion":%d}]`, asked, rp["quotedExpiresAt"], int(rp["settingsVersion"].(float64)))
	body := strings.TrimSuffix(assert("/v1/me/renewal-approvals/options", "{"+set+"}"), "}") + "," + set + "}"
	w = do(s, "POST", "/v1/me/renewal-approvals", body, dash)
	results := jsonOf(t, w, 200)["results"].([]any)
	if r := results[0].(map[string]any); len(results) != 1 || w.Header().Get("Cache-Control") != "no-store" || r["renewal"] != asked || r["quoteStale"] != false ||
		r["page"].(map[string]any)["request"].(map[string]any)["status"] != "approved" {
		t.Fatalf("several %v", results)
	}
	if w := do(s, "GET", "/v1/me", "", map[string]string{"Authorization": "Bearer " + third}); w.Code != 200 {
		t.Fatalf("first use after a set %d %s", w.Code, w.Body)
	}
	candidate = third

	// Proof failures, and the generic refusal of an unknown bearer.
	_, wrong, _ := ed25519.GenerateKey(rand.Reader)
	bad := &renewalMachine{t: t, s: s, key: wrong, token: candidate}
	nop := randomOperationID(t)
	nbody := fmt.Appendf(nil, `{"operation_id":%q,"candidate_hash":%q}`, nop, auth.HashToken(auth.GenerateToken(auth.KindCLI)))
	w = bad.send("POST", "/v1/auth/renewals", "", nbody, auth.ProofRenewalCreate, nop, candidate)
	if e := decode(t, w); w.Code != 403 || e.Error.Details["reason"] != "bad-proof" || e.Error.Details["proof"] != "signature" {
		t.Fatalf("wrong key: %d %s", w.Code, w.Body.String())
	}
	w = m.send("POST", "/v1/auth/renewals", "", nbody, auth.ProofRenewalCreate, nop, auth.GenerateToken(auth.KindCLI))
	if e := decode(t, w); w.Code != 401 || e.Error.Code != "INVALID_CREDENTIAL" {
		t.Fatalf("unknown bearer: %d %s", w.Code, w.Body.String())
	}
	if w := do(s, "POST", "/v1/auth/renewals", string(nbody), map[string]string{"Content-Type": "application/json"}); w.Code != 401 {
		t.Fatalf("no bearer: %d", w.Code)
	}
	// A missing or malformed proof header is bad-proof for a bearer the
	// server knows, before anything is looked up by operation id: the
	// enrollment's status and cancel do not answer unknown, and cancel
	// changes nothing; an unknown bearer gets the generic refusal.
	cbody := fmt.Appendf(nil, `{"operation_id":%q}`, eop)
	for _, proof := range []string{"", "v1; t=1; op=" + eop + "; sig=AAAA", "v2; garbage"} {
		h := map[string]string{"Authorization": "Bearer " + m.token, "Content-Type": "application/json"}
		if proof != "" {
			h["Varlatch-Renewal-Proof"] = proof
		}
		for _, c := range []struct{ method, target, body string }{
			{"GET", "/v1/auth/renewal-enrollments?operation_id=" + eop, ""},
			{"POST", "/v1/auth/renewal-enrollments/cancel", string(cbody)},
			{"GET", "/v1/auth/renewals?operation_id=" + op, ""},
			{"DELETE", "/v1/auth/renewals/" + id, ""},
		} {
			w := do(s, c.method, c.target, c.body, h)
			if e := decode(t, w); w.Code != 403 || e.Error.Details["reason"] != "bad-proof" || e.Error.Details["proof"] != "signature" {
				t.Fatalf("%s %s with proof %q: %d %s", c.method, c.target, proof, w.Code, w.Body.String())
			}
		}
	}
	unknownBearer := map[string]string{"Authorization": "Bearer " + auth.GenerateToken(auth.KindCLI), "Content-Type": "application/json"}
	if w := do(s, "POST", "/v1/auth/renewal-enrollments/cancel", string(cbody), unknownBearer); w.Code != 401 {
		t.Fatalf("cancel by an unknown bearer without a proof: %d %s", w.Code, w.Body.String())
	}
	if st := jsonOf(t, m.send("GET", "/v1/auth/renewal-enrollments", "operation_id="+eop, nil, auth.ProofEnrollmentStatus, eop, m.token), 200); st["status"] != "confirmed" {
		t.Fatalf("enrollment after the proofless calls %v", st)
	}

	// The renewed credential asks for the next renewal; a second request
	// while that one waits is refused with the rule pending.
	w = m.send("POST", "/v1/auth/renewals", "", nbody, auth.ProofRenewalCreate, nop, candidate)
	if w.Code != 201 {
		t.Fatalf("next renewal %d %s", w.Code, w.Body.String())
	}
	pop := randomOperationID(t)
	pbody := fmt.Appendf(nil, `{"operation_id":%q,"candidate_hash":%q}`, pop, auth.HashToken(auth.GenerateToken(auth.KindCLI)))
	w = m.send("POST", "/v1/auth/renewals", "", pbody, auth.ProofRenewalCreate, pop, candidate)
	if e := decode(t, w); w.Code != 403 || e.Error.Details["rule"] != "pending" {
		t.Fatalf("pending rule: %d %s", w.Code, w.Body.String())
	}
	// Deny, then the cooldown answers 429 with Retry-After.
	next := jsonOf(t, do(s, "GET", "/v1/me/renewals", "", dash), 200)["items"].([]any)[0].(map[string]any)["id"].(string)
	jsonOf(t, do(s, "POST", "/v1/me/renewals/"+next+"/deny", "", dash), 200)
	w = m.send("POST", "/v1/auth/renewals", "", pbody, auth.ProofRenewalCreate, pop, candidate)
	if e := decode(t, w); w.Code != 429 || e.Error.Code != "RATE_LIMITED" || e.Error.Details["rule"] != "cooldown" {
		t.Fatalf("cooldown: %d %s", w.Code, w.Body.String())
	}
	if ra, err := strconv.Atoi(w.Header().Get("Retry-After")); err != nil || ra < 3500 || ra > 3600 {
		t.Fatalf("Retry-After %q", w.Header().Get("Retry-After"))
	}

	// The machine ends the chain with its tip.
	end := jsonOf(t, do(s, "POST", "/v1/auth/renewal-chains/end", `{"tokens":["`+m.token+`"]}`, map[string]string{
		"Authorization": "Bearer " + candidate, "Content-Type": "application/json",
	}), 200)
	if end["status"] != "ended" || end["machineName"] == nil {
		t.Fatalf("end %v", end)
	}
	if w := do(s, "GET", "/v1/me", "", map[string]string{"Authorization": "Bearer " + candidate}); w.Code != 401 {
		t.Fatalf("after the end %d", w.Code)
	}
	if n := countRows(t, ta, `SELECT count(*) FROM credentials WHERE chain_id = ? AND revoked_at IS NULL`, confirmed["chainId"]); n != 0 {
		t.Fatalf("%d live credentials after the end", n)
	}
}
