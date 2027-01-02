// SPDX-License-Identifier: AGPL-3.0-or-later

package values_test

import (
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/varlatch/varlatch/go/server/auth"
	"github.com/varlatch/varlatch/go/server/daemon"
	"github.com/varlatch/varlatch/go/server/httpserver"
	"github.com/varlatch/varlatch/go/server/values"
)

// The viewer role (ADR-0068) through the real HTTP handlers: the routes'
// own guards, not the evaluator alone.

type httpWorld struct {
	*world
	h      http.Handler
	tokens map[string]string
}

// viewerHTTP is viewerWorld served over HTTP, with CLI credentials for
// alice (the admin) and Vic (the viewer).
func viewerHTTP(t *testing.T) *httpWorld {
	t.Helper()
	wd := viewerWorld(t)
	hw := &httpWorld{world: wd, tokens: map[string]string{}}
	for name, who := range map[string]string{"alice": "idn_a", "vic": "idn_v"} {
		// Low entropy on purpose: no key-shaped literal.
		token := "vlt_x_" + name + strings.Repeat("x", 40)
		wd.exec(`INSERT INTO credentials (id, identity_id, kind, token_hash) VALUES (?, ?, 'cli', ?)`, "crd_http_"+name, who, auth.HashToken(token))
		hw.tokens[name] = token
	}
	public, _ := url.Parse("http://127.0.0.1:8686")
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	approvals := auth.New(wd.store, auth.Options{Log: log, RootKEK: wd.rootKEK, PublicURL: public, PersonGate: wd.w.Gates.PersonGate, Now: time.Now})
	vs := values.New(wd.store, wd.rootKEK, values.Options{Log: log, Approvals: approvals, Gates: wd.w.Gates, Now: time.Now})
	t.Cleanup(vs.Settled)
	h, err := httpserver.New(httpserver.Options{
		Version: "0.0.0-test", Backend: daemon.NewBackend(wd.store, wd.rootKEK), Log: log, PublicURL: public,
		Auth: approvals, Values: vs, Writer: wd.w, RootKEK: wd.rootKEK, Now: time.Now,
	})
	if err != nil {
		t.Fatal(err)
	}
	hw.h = h
	return hw
}

func (hw *httpWorld) call(who, method, path, body string) (int, map[string]any, string) {
	hw.t.Helper()
	var r io.Reader
	if body != "" {
		r = strings.NewReader(body)
	}
	req := httptest.NewRequest(method, "http://127.0.0.1:8686"+path, r)
	req.Header.Set("Authorization", "Bearer "+hw.tokens[who])
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	rec := httptest.NewRecorder()
	hw.h.ServeHTTP(rec, req)
	var out map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	return rec.Code, out, rec.Body.String()
}

func (hw *httpWorld) activeRevision() string {
	hw.t.Helper()
	var id string
	if err := hw.store.Reader().QueryRow(`SELECT active_contract_revision_id FROM projects WHERE id = ?`, hw.project.ID).Scan(&id); err != nil {
		hw.t.Fatal(err)
	}
	return id
}

// A viewer without Grants is refused the active Contract and a historical
// revision, and strict retrieval withholds the Contract; an admin reads
// both; a contract.read Grant gives the viewer the full document.
func TestViewerContractRoutes(t *testing.T) {
	hw := viewerHTTP(t)
	contract := "/v1/organizations/acme/projects/api/contract"
	revision := contract + "/revisions/" + hw.activeRevision()
	strict := "/v1/organizations/acme/projects/api/environments/dev/retrievals"
	for _, path := range []string{contract, revision} {
		if code, out, raw := hw.call("vic", "GET", path, ""); code != http.StatusForbidden || mget(out, "error", "code") != "PERMISSION_DENIED" || strings.Contains(raw, "green") {
			t.Fatalf("a viewer's GET %s: %d %s", path, code, raw)
		}
		if code, _, raw := hw.call("alice", "GET", path, ""); code != http.StatusOK || !strings.Contains(raw, "green") {
			t.Fatalf("an admin's GET %s: %d %s", path, code, raw)
		}
	}
	code, out, raw := hw.call("vic", "POST", strict, `{"mode":"strict"}`)
	if code != http.StatusOK || out["contract"] != nil || mget(out, "callerView", "contractWithheld") != true || strings.Contains(raw, "green") {
		t.Fatalf("a viewer's strict retrieval: %d %s", code, raw)
	}
	if code, out, _ := hw.call("alice", "POST", strict, `{"mode":"strict"}`); code != http.StatusOK || out["contract"] == nil {
		t.Fatalf("an admin's strict retrieval: %d %v", code, out)
	}

	hw.grant("grt_contract", "", "contract.read")
	for _, path := range []string{contract, revision} {
		if code, _, raw := hw.call("vic", "GET", path, ""); code != http.StatusOK || !strings.Contains(raw, "green") {
			t.Fatalf("a viewer with a contract.read Grant, GET %s: %d %s", path, code, raw)
		}
	}
	if code, out, _ := hw.call("vic", "POST", strict, `{"mode":"strict"}`); code != http.StatusOK || out["contract"] == nil || mget(out, "callerView", "contractWithheld") != false {
		t.Fatalf("a viewer with a contract.read Grant, strict retrieval: %d %v", code, out)
	}
}

// mget walks a decoded JSON object by its keys.
func mget(v any, path ...string) any {
	for _, k := range path {
		m, ok := v.(map[string]any)
		if !ok {
			return nil
		}
		v = m[k]
	}
	return v
}

var requestID = regexp.MustCompile(`"requestId":"[^"]*"`)

// An exposure confirmation is authorized on where the version's value
// lives before anyone's exposure is read: a viewer refused it gets the same
// answer for a person who received the version and one who did not. An
// admin still confirms the first and is told the second never received it.
func TestExposureConfirmationRefusalHidesWhoReceivedIt(t *testing.T) {
	hw := viewerHTTP(t)
	var versionID, envID string
	if err := hw.store.Reader().QueryRow(`SELECT v.id, ev.environment_id FROM value_versions v JOIN env_values ev ON ev.id = v.value_id WHERE ev.item_name = 'MODE'`).Scan(&versionID, &envID); err != nil {
		t.Fatal(err)
	}
	hw.exec(`INSERT INTO identities (id, kind, name) VALUES ('idn_m', 'human', 'Mel'), ('idn_n', 'human', 'Ned')`)
	hw.exec(`INSERT INTO org_memberships (organization_id, identity_id, role) VALUES (?, 'idn_m', 'member'), (?, 'idn_n', 'member')`, hw.org, hw.org)
	hw.exec(`INSERT INTO member_exposure (organization_id, identity_id, version_id, item_name, environment_id, way, first_at, last_at) VALUES (?, 'idn_m', ?, 'MODE', ?, 'revealed', 1, 1)`,
		hw.org, versionID, envID)
	body := `{"versionId":"` + versionID + `"}`
	confirm := func(who, member string) (int, string) {
		t.Helper()
		code, _, raw := hw.call(who, "POST", "/v1/organizations/acme/members/"+member+"/exposure/confirmations", body)
		return code, requestID.ReplaceAllString(raw, `"requestId":""`)
	}
	receivedCode, received := confirm("vic", "idn_m")
	notCode, notReceived := confirm("vic", "idn_n")
	if receivedCode != http.StatusForbidden || receivedCode != notCode || received != notReceived {
		t.Fatalf("a viewer's refusals differ by exposure:\n received %d %s\n not      %d %s", receivedCode, received, notCode, notReceived)
	}
	if code, raw := confirm("alice", "idn_n"); code != http.StatusNotFound || !strings.Contains(raw, "not in this member's exposure") {
		t.Fatalf("an admin, a version not received: %d %s", code, raw)
	}
	if code, raw := confirm("alice", "idn_m"); code != http.StatusCreated {
		t.Fatalf("an admin's confirmation: %d %s", code, raw)
	}
}
