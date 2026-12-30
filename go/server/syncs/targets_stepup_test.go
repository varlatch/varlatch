// SPDX-License-Identifier: AGPL-3.0-or-later

package syncs_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/varlatch/varlatch/go/lib/storage"
	"github.com/varlatch/varlatch/go/server/auth"
	"github.com/varlatch/varlatch/go/server/jsvalue"
	"github.com/varlatch/varlatch/go/server/paritytest"
	"github.com/varlatch/varlatch/go/server/security"
	"github.com/varlatch/varlatch/go/server/syncs"
)

// stepUpServer is the targets fixture's API, with admin-step-up at mode.
type stepUpServer struct {
	t     *testing.T
	h     http.Handler
	store *storage.DB
	f     paritytest.Fixture
	path  func(string) string
}

func newStepUpServer(t *testing.T, mode string) *stepUpServer {
	t.Helper()
	f, err := paritytest.Read(paritytest.Path("targets-v0.22.0.json"))
	if err != nil {
		t.Fatal(err)
	}
	h, store, _, _, _, _ := targetsServer(t, f, true)
	s := &stepUpServer{t: t, h: h, store: store, f: f, path: targetsPath(t, f)}
	s.exec(`INSERT INTO security_controls (organization_id, control, mode, version) VALUES (?, 'admin-step-up', ?, 1)`, s.path("{acmeId}"), mode)
	return s
}

func (s *stepUpServer) exec(q string, args ...any) {
	s.t.Helper()
	ctx := context.Background()
	if err := s.store.Write(ctx, func(tx *storage.Tx) error { _, err := tx.ExecContext(ctx, q, args...); return err }); err != nil {
		s.t.Fatal(err)
	}
}

func (s *stepUpServer) text(q string, args ...any) string {
	s.t.Helper()
	var v string
	if err := s.store.Reader().QueryRow(q, args...).Scan(&v); err != nil {
		s.t.Fatalf("%s: %v", q, err)
	}
	return v
}

// send asks as who, with approval when it is not empty.
func (s *stepUpServer) send(who, method, p, body, approval string) (int, map[string]any) {
	s.t.Helper()
	req := httptest.NewRequest(method, "/v1/organizations/acme/projects/api/environments/"+s.path(p), strings.NewReader(s.path(body)))
	req.Header.Set("Authorization", "Bearer "+s.f.Tokens[who])
	req.Header.Set("Content-Type", "application/json")
	if approval != "" {
		req.Header.Set("Varlatch-Approval", approval)
	}
	rec := httptest.NewRecorder()
	s.h.ServeHTTP(rec, req)
	var v map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &v)
	return rec.Code, v
}

func errorOf(v map[string]any) (code string, details map[string]any) {
	e, _ := v["error"].(map[string]any)
	code, _ = e["code"].(string)
	details, _ = e["details"].(map[string]any)
	return code, details
}

func codeIn(v map[string]any) string { c, _ := errorOf(v); return c }

func reasonIn(v map[string]any) any { _, d := errorOf(v); return d["reason"] }

// ask wants STEP_UP_REQUIRED for operation: the approval's id, given with
// a passkey, and its summary as text.
func (s *stepUpServer) ask(method, p, body, operation string) (string, string) {
	s.t.Helper()
	status, v := s.send("alice", method, p, body, "")
	code, details := errorOf(v)
	approval, _ := details["approval"].(map[string]any)
	if status != 403 || code != "STEP_UP_REQUIRED" || approval["operation"] != operation {
		s.t.Fatalf("%s %s: %d %v, want STEP_UP_REQUIRED for %s", method, p, status, v, operation)
	}
	id := approval["id"].(string)
	s.exec(`UPDATE approval_intents SET approved_at = ?, approved_with_passkey_id = 'pk_1', approval_user_verified = 1 WHERE id = ?`, time.Now().UnixMicro(), id)
	return id, s.text(`SELECT summary FROM approval_intents WHERE id = ?`, id)
}

// targets is everything about the Targets a refused request must leave.
func (s *stepUpServer) targets() string {
	s.t.Helper()
	return s.text(`SELECT json_group_array(json_array(id, connection_id, destination, canonical_destination, mapping, remove_orphans, redeploy, version, generation)) FROM (SELECT * FROM sync_targets ORDER BY id)`)
}

func contains(t *testing.T, summary string, want ...string) {
	t.Helper()
	for _, w := range want {
		if !strings.Contains(summary, w) {
			t.Errorf("the summary does not say %s:\n%s", w, summary)
		}
	}
}

// Creating a Sync Target while admin-step-up is enforced: refused without
// an approval, with nothing written; an approval works once and for
// exactly the request it was given for; refusals that need no approval
// come first and leave none; the audit event names the approval.
func TestCreatingATargetAsksForAnApproval(t *testing.T) {
	s := newStepUpServer(t, "enforce")
	const create = "dev/sync-targets"
	body := func(repo, exclude string) string {
		return `{"connectionId":"{gh}","destination":{"repo":"` + repo + `"},"mapping":{"kind":"wildcard","exclude":["` + exclude + `"]}}`
	}
	before := s.targets()
	// No approval for what cannot be created: an unknown Connection, a
	// destination that is no destination, one another Target has.
	for _, bad := range []struct{ body, code string }{
		{`{"connectionId":"pcn_none","destination":{"repo":"x"},"mapping":{"kind":"wildcard"}}`, "RESOURCE_NOT_FOUND"},
		{`{"connectionId":"{gh}","destination":{"repo":"a/b"},"mapping":{"kind":"wildcard"}}`, "VALIDATION_FAILED"},
		{body("web", "TMP_*"), "VERSION_CONFLICT"},
	} {
		if _, v := s.send("alice", "POST", create, bad.body, ""); codeIn(v) != bad.code {
			t.Errorf("%s: %v, want %s", bad.body, v, bad.code)
		}
	}
	if n := s.text(`SELECT count(*) FROM approval_intents`); n != "0" {
		t.Fatalf("%s approvals asked for requests that cannot succeed", n)
	}

	id, summary := s.ask("POST", create, body("mine", "TMP_*"), "sync.target.create")
	contains(t, summary, `environment \"dev\"`, `project \"`, `\"github-actions\" at \"acme\", \"mine\"`, `connection \"GitHub\"`, `every value except [\"TMP_*\"]`)
	if after := s.targets(); after != before {
		t.Fatalf("a refused create changed\n%s\n%s", before, after)
	}
	// Another repo, other values, another environment, another option.
	for _, other := range []struct{ path, body string }{
		{create, body("theirs", "TMP_*")},
		{create, body("mine", "OTHER")},
		{"production/sync-targets", body("mine", "TMP_*")},
		{create, strings.TrimSuffix(body("mine", "TMP_*"), "}") + `,"removeOrphans":true}`},
		{create, strings.Replace(body("mine", "TMP_*"), "{gh}", "{gh2}", 1)},
	} {
		status, v := s.send("alice", "POST", other.path, other.body, id)
		if code, details := errorOf(v); status == 201 || code != "APPROVAL_INVALID" || details["reason"] != "mismatch" {
			t.Errorf("%s %s with another request's approval: %d %v", other.path, other.body, status, v)
		}
	}
	if after := s.targets(); after != before {
		t.Fatalf("another request's approval changed\n%s\n%s", before, after)
	}
	status, v := s.send("alice", "POST", create, body("mine", "TMP_*"), id)
	if status != 201 {
		t.Fatalf("approved: %d %v", status, v)
	}
	if md := s.text(`SELECT metadata FROM audit_events WHERE event_type = 'sync.target_created' ORDER BY event_order DESC LIMIT 1`); !strings.Contains(md, id) {
		t.Errorf("the audit event does not name the approval: %s", md)
	}
	// Used once: after a revoke, the same request needs a new one.
	if status, v := s.send("alice", "DELETE", create+"/"+v["id"].(string), "", ""); status >= 300 {
		t.Fatalf("revoking asks: %d %v", status, v)
	}
	if _, v := s.send("alice", "POST", create, body("mine", "TMP_*"), id); reasonIn(v) != "consumed" {
		t.Errorf("an approval used twice: %v", v)
	}
}

// Changing where a Sync Target points asks, for another repository,
// another GitHub environment of the same repository and another Connection
// to the same one; every other change goes through without an approval.
func TestRepointingATargetAsksForAnApproval(t *testing.T) {
	s := newStepUpServer(t, "enforce")
	const web, coolify = "dev/sync-targets/{tWeb}", "dev/sync-targets/{tCoolify}"
	version := func(target string) string {
		return s.text(`SELECT version FROM sync_targets WHERE id = ?`, s.path(target))
	}
	s.exec(`INSERT INTO sync_destination_names SELECT organization_id, canonical_destination, 'storefront', 1 FROM sync_targets WHERE id = ?`, s.path("{tCoolify}"))
	patch := func(target, fields string) string {
		return `{"expectedVersion":` + version(target) + `,` + fields + `}`
	}

	// What never asks: the mapping (an exclusion, or more items), the
	// toggles, a destination's options, and the destination sent back.
	for _, c := range []struct{ path, target, fields string }{
		{web, "{tWeb}", `"mapping":{"kind":"wildcard","exclude":["TMP_*"]}`},
		{web, "{tWeb}", `"removeOrphans":true,"redeploy":true`},
		{web, "{tWeb}", `"destination":{"repo":"WEB"},"connectionId":"{gh}"`},
		{coolify, "{tCoolify}", `"destination":{"applicationUuid":"app-uuid-1","runtimeOnly":["A"],"deployAction":"restart"}`},
	} {
		if status, v := s.send("alice", "PATCH", c.path, patch(c.target, c.fields), ""); status != 200 {
			t.Errorf("%s: %d %v, want no approval", c.fields, status, v)
		}
	}
	for _, action := range []string{"pause", "resume"} {
		if status, v := s.send("alice", "POST", web+"/"+action, "", ""); status != 200 {
			t.Errorf("%s: %d %v, want no approval", action, status, v)
		}
	}
	if n := s.text(`SELECT count(*) FROM approval_intents`); n != "0" {
		t.Fatalf("%s approvals asked", n)
	}

	for _, c := range []struct {
		name, fields string
		says         []string
		column, want string
	}{
		{"another repository", `"destination":{"repo":"theirs"}`, []string{`\"github-actions\" at \"acme\", \"theirs\" instead of \"github-actions\" at \"acme\", \"web\"`, `"field":"destination"`}, "destination", `{"repo":"theirs"}`},
		{"another GitHub environment", `"destination":{"repo":"theirs","environment":"live"}`, []string{`\"theirs#live\" instead of`}, "destination", `{"repo":"theirs","environment":"live"}`},
		{"another connection", `"connectionId":"{gh2}"`, []string{`through connection \"GitHub 2\"`, `instead of connection \"GitHub\"`}, "connection_id", s.path("{gh2}")},
	} {
		before := s.targets()
		body := patch("{tWeb}", c.fields)
		id, summary := s.ask("PATCH", web, body, "sync.target.repoint")
		contains(t, summary, append(c.says, `environment \"dev\"`, `every value except [\"TMP_*\"]`)...)
		if after := s.targets(); after != before {
			t.Fatalf("%s: a refused change changed\n%s\n%s", c.name, before, after)
		}
		// Not for another place, nor with something more in the patch.
		for _, other := range []string{`"destination":{"repo":"elsewhere"}`, c.fields + `,"mapping":{"kind":"wildcard"}`} {
			if _, v := s.send("alice", "PATCH", web, patch("{tWeb}", other), id); codeIn(v) != "APPROVAL_INVALID" {
				t.Errorf("%s: %s with its approval: %v", c.name, other, v)
			}
		}
		if status, v := s.send("alice", "PATCH", web, body, id); status != 200 {
			t.Fatalf("%s approved: %d %v", c.name, status, v)
		}
		if got := s.text(`SELECT `+c.column+` FROM sync_targets WHERE id = ?`, s.path("{tWeb}")); got != c.want {
			t.Errorf("%s: stored %s, want %s", c.name, got, c.want)
		}
	}

	// An application is said by the name it is known by, and by the UUID
	// that is approved; one without a known name by its UUID.
	_, summary := s.ask("PATCH", coolify, patch("{tCoolify}", `"destination":{"applicationUuid":"app-uuid-2"}`), "sync.target.repoint")
	contains(t, summary, `, \"app-uuid-2\" instead of \"coolify\" at `, `, \"storefront\" (\"app-uuid-1\")`)

	// A Target that changed while the approval waited: a conflict, and the
	// approval does not carry over to the newer version.
	stale := patch("{tWeb}", `"destination":{"repo":"later"}`)
	id, _ := s.ask("PATCH", web, stale, "sync.target.repoint")
	if status, v := s.send("alice", "PATCH", web, patch("{tWeb}", `"redeploy":false`), ""); status != 200 {
		t.Fatalf("a toggle: %d %v", status, v)
	}
	if _, v := s.send("alice", "PATCH", web, stale, id); codeIn(v) != "VERSION_CONFLICT" {
		t.Errorf("a changed Target: %v", v)
	}
	if _, v := s.send("alice", "PATCH", web, patch("{tWeb}", `"destination":{"repo":"later"}`), id); codeIn(v) != "APPROVAL_INVALID" {
		t.Errorf("an approval for an older version: %v", v)
	}
}

// A machine credential cannot create or re-point a Target under enforce,
// and no approval is created for it; what needs none it may still do.
func TestAMachineCannotAimATargetUnderEnforce(t *testing.T) {
	s := newStepUpServer(t, "enforce")
	carl := s.text(`SELECT id FROM identities WHERE name = 'carl'`)
	s.exec(`DELETE FROM org_memberships WHERE identity_id = ?`, carl)
	s.exec(`UPDATE identities SET kind = 'service', organization_id = ? WHERE id = ?`, s.path("{acmeId}"), carl)
	s.exec(`UPDATE credentials SET kind = 'service' WHERE identity_id = ?`, carl)
	before := s.targets()
	for _, c := range []struct{ method, path, body string }{
		{"POST", "production/sync-targets", `{"connectionId":"{gh}","destination":{"repo":"mine"},"mapping":{"kind":"explicit","items":[{"name":"PORT"}]}}`},
		{"PATCH", "production/sync-targets/{tApi}", `{"expectedVersion":1,"destination":{"repo":"mine"},"mapping":{"kind":"explicit","items":[{"name":"PORT"}]}}`},
	} {
		status, v := s.send("carl", c.method, c.path, c.body, "")
		if code, details := errorOf(v); status != 403 || code != "PERMISSION_DENIED" || details["reason"] != "machine-credential" {
			t.Errorf("%s %s: %d %v", c.method, c.path, status, v)
		}
	}
	if after := s.targets(); after != before {
		t.Errorf("a refused request changed\n%s\n%s", before, after)
	}
	if n := s.text(`SELECT count(*) FROM approval_intents`); n != "0" {
		t.Errorf("%s approvals", n)
	}
	if status, v := s.send("carl", "PATCH", "production/sync-targets/{tApi}", `{"expectedVersion":1,"mapping":{"kind":"explicit","items":[{"name":"PORT"}]}}`, ""); status != 200 {
		t.Errorf("narrowing by a machine: %d %v", status, v)
	}
}

// In report mode nothing asks, and exactly the creates and re-points that
// happened are counted.
func TestReportModeCountsAimingATarget(t *testing.T) {
	s := newStepUpServer(t, "report")
	for _, c := range []struct {
		method, path, body string
		want               int
	}{
		{"POST", "dev/sync-targets", `{"connectionId":"{gh}","destination":{"repo":"mine"},"mapping":{"kind":"wildcard"}}`, 201},
		{"POST", "dev/sync-targets", `{"connectionId":"{gh}","destination":{"repo":"mine"},"mapping":{"kind":"wildcard"}}`, 409},
		{"PATCH", "dev/sync-targets/{tWeb}", `{"expectedVersion":1,"redeploy":true}`, 200},
		{"PATCH", "dev/sync-targets/{tWeb}", `{"expectedVersion":2,"destination":{"repo":"theirs"}}`, 200},
	} {
		if status, v := s.send("alice", c.method, c.path, c.body, ""); status != c.want {
			t.Fatalf("%s %s: %d %v, want %d", c.method, c.body, status, v, c.want)
		}
	}
	if got, want := s.text(`SELECT group_concat(operation || ' ' || reason || ' ' || count, ', ') FROM (SELECT * FROM security_control_counters ORDER BY operation)`),
		"sync.target.create no-approval 1, sync.target.repoint no-approval 1"; got != want {
		t.Errorf("counted %s, want %s", got, want)
	}
}

// The requester's authority is checked again once the approval was used:
// whoever lost config.sync.manage or the right to disclose what the Target
// pushes changes nothing, and keeps the approval.
func TestAimingATargetRechecksAuthority(t *testing.T) {
	for _, lost := range []string{"config.sync.manage", "secret.reveal"} {
		t.Run(lost, func(t *testing.T) {
			wd, _, connectionID := newAllowanceWorld(t)
			ctx := context.Background()
			wd.exec(`INSERT INTO environments (id, project_id, name, kind, tier) VALUES ('env_a', ?, 'production', 'shared', 'production')`, moveProject)
			wd.exec(`INSERT INTO security_controls (organization_id, control, mode, version) VALUES (?, 'admin-step-up', 'enforce', 1)`, wd.org.ID)
			all := `["config.sync.manage","secret.reveal","config.value.read"]`
			wd.grant("grt_sync", "idn_c", projectScope, all)
			create := func(approval *string) (syncs.Target, error) {
				out, _, err := wd.s.CreateTarget(ctx, syncs.Request{Principal: carolBrowser, RequestID: "req_t", Approval: approval}, wd.org, moveProject, "env_a",
					syncs.TargetInput{ConnectionID: connectionID, Destination: jsvalue.Object{{Key: "applicationUuid", Value: moveApp}}, Mapping: syncs.Mapping{Wildcard: true}}, jsvalue.Object{})
				return out, err
			}
			_, err := security.WithApproval(ctx, wd.approvals, auth.RequesterOf(carolBrowser), func() (syncs.Target, error) { return create(nil) })
			view, _ := anyDetail(err, "approval").(jsvalue.Object)
			v, _ := view.Get("id")
			id, _ := v.(string)
			if code(err) != "STEP_UP_REQUIRED" || id == "" {
				t.Fatalf("asked: %v", err)
			}
			wd.exec(`UPDATE approval_intents SET approved_at = ?, approved_with_passkey_id = 'pk_1', approval_user_verified = 1 WHERE id = ?`, time.Now().UnixMicro(), id)
			wd.exec(`UPDATE grants SET actions = ? WHERE id = 'grt_sync'`, strings.Replace(all, `"`+lost+`",`, "", 1))
			if _, err := create(&id); err == nil {
				t.Fatal("created without " + lost)
			}
			if n := wd.count(`SELECT (SELECT count(*) FROM sync_targets) + (SELECT count(*) FROM approval_intents WHERE consumed_at IS NOT NULL)`); n != 0 {
				t.Fatalf("%d Targets or used approvals", n)
			}
			wd.exec(`UPDATE grants SET actions = ? WHERE id = 'grt_sync'`, all)
			if _, err := create(&id); err != nil {
				t.Fatalf("with it back: %v", err)
			}
		})
	}
}
