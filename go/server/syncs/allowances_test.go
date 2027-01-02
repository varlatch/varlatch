// SPDX-License-Identifier: AGPL-3.0-or-later

package syncs_test

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/varlatch/varlatch/go/lib/storage"
	vsync "github.com/varlatch/varlatch/go/lib/sync"
	"github.com/varlatch/varlatch/go/server/auth"
	"github.com/varlatch/varlatch/go/server/authz"
	"github.com/varlatch/varlatch/go/server/domainerr"
	"github.com/varlatch/varlatch/go/server/jsvalue"
	"github.com/varlatch/varlatch/go/server/security"
	"github.com/varlatch/varlatch/go/server/syncs"
)

// Import allowances and the member's path of a plan: an admin allows one
// move from a dashboard session with a passkey approval, always; a member
// holding config.sync.import on the Project plans only through it, with
// everything but the Project from the record; the allowance check and the
// audience run before the read and in the final job.

const (
	sessionA = "sess_alice_dashboard"
	sessionC = "sess_carol_dashboard"
)

var (
	aliceBrowser = browserPerson("idn_a", "crd_ab", sessionA)
	carolBrowser = browserPerson("idn_c", "crd_cb", sessionC)
	carol        = person("idn_c", "crd_c")
)

func browserPerson(id, credential, session string) *auth.Principal {
	s := session
	return &auth.Principal{Identity: auth.Identity{ID: id, Kind: "human"},
		Credential: auth.Credential{ID: credential, Kind: auth.KindBrowser, AuthSessionID: &s}}
}

// newAllowanceWorld is newMoveWorld with dashboard sessions for Alice (an
// admin) and Carol (a member who will hold config.sync.import on the
// Project).
func newAllowanceWorld(t *testing.T) (*world, *fakeCoolify, string) {
	t.Helper()
	wd, f, connectionID := newMoveWorld(t, richEnvs)
	wd.exec(`INSERT INTO identities (id, kind, name) VALUES ('idn_c', 'human', 'Carol')`)
	wd.exec(`INSERT INTO org_memberships (organization_id, identity_id, role) VALUES (?, 'idn_c', 'member')`, wd.org.ID)
	wd.exec(`INSERT INTO credentials (id, identity_id, kind, token_hash) VALUES ('crd_c', 'idn_c', 'cli', 'h_c')`)
	far := time.Now().Add(24 * time.Hour).UnixMicro()
	for _, p := range []struct{ user, identity, credential, session string }{
		{"usr_a", "idn_a", "crd_ab", sessionA}, {"usr_c", "idn_c", "crd_cb", sessionC},
	} {
		wd.exec(`INSERT INTO auth_users (id, name, email) VALUES (?, ?, ?)`, p.user, p.user, p.user+"@test.invalid")
		wd.exec(`INSERT INTO auth_user_links (better_auth_user_id, identity_id) VALUES (?, ?)`, p.user, p.identity)
		wd.exec(`INSERT INTO auth_sessions (id, user_id, token_hash, expires_at, created_at, updated_at) VALUES (?, ?, ?, ?, 1, 1)`,
			p.session, p.user, "h_"+p.session, far)
		wd.exec(`INSERT INTO credentials (id, identity_id, kind, token_hash, auth_session_id) VALUES (?, ?, 'browser', ?, ?)`,
			p.credential, p.identity, "h_"+p.credential, p.session)
	}
	return wd, f, connectionID
}

func (wd *world) grant(id, identity, scope, actions string) {
	wd.exec(`INSERT INTO grants (id, organization_id, subject_identity_id, scope, actions) VALUES (?, ?, ?, ?, ?)`, id, wd.org.ID, identity, scope, actions)
}

const projectScope = `{"kind":"project","projectId":"` + moveProject + `"}`

// importer gives Carol config.sync.import on the Project.
func (wd *world) importer() { wd.grant("grt_import", "idn_c", projectScope, `["config.sync.import"]`) }

func anyDetail(err error, key string) any {
	var de *domainerr.Error
	if !errors.As(err, &de) {
		return nil
	}
	v, _ := de.Details.Get(key)
	return v
}

func allowanceInput(connectionID, name, tier string) syncs.AllowanceInput {
	return syncs.AllowanceInput{ProjectID: moveProject, ConnectionID: connectionID, ApplicationUUID: moveApp, EnvironmentName: name, EnvironmentTier: tier}
}

// allow creates an allowance as Alice from her dashboard session: the
// first request asks for an approval, which is approved with her passkey,
// and the repeated request creates it.
func (wd *world) allow(t *testing.T, in syncs.AllowanceInput) (jsvalue.Object, string) {
	t.Helper()
	ctx := context.Background()
	req := syncs.Request{Principal: aliceBrowser, RequestID: "req_allow"}
	_, err := security.WithApproval(ctx, wd.approvals, auth.RequesterOf(aliceBrowser), func() (jsvalue.Object, error) {
		out, _, err := wd.s.CreateAllowance(ctx, req, wd.org, in)
		return out, err
	})
	if code(err) != "STEP_UP_REQUIRED" {
		t.Fatalf("without an approval: %v", err)
	}
	view, _ := anyDetail(err, "approval").(jsvalue.Object)
	approval, _ := view.Get("id")
	operation, _ := view.Get("operation")
	if operation != syncs.AllowanceOperation {
		t.Fatalf("approval for %v", operation)
	}
	id := approval.(string)
	// The admin reads that the move leaves a standing Sync Target pushing
	// to the application.
	var summary string
	if err := wd.store.Reader().QueryRow(`SELECT summary FROM approval_intents WHERE id = ?`, id).Scan(&summary); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(summary, `"standing Sync Target"`) || !strings.Contains(summary, "keeps sending this environment's values to "+in.ApplicationUUID) {
		t.Fatalf("summary %s", summary)
	}
	wd.exec(`UPDATE approval_intents SET approved_at = ?, approved_with_passkey_id = 'pk_1', approval_user_verified = 1 WHERE id = ?`, time.Now().UnixMicro(), id)
	req.Approval = &id
	out, _, err := wd.s.CreateAllowance(ctx, req, wd.org, in)
	if err != nil {
		t.Fatalf("with the approval: %v", err)
	}
	allowance, _ := out.Get("id")
	return out, allowance.(string)
}

// planBy plans as p through an allowance, with request fields that
// disagree with it: the record wins.
func (wd *world) planBy(p *auth.Principal, allowanceID string) (jsvalue.Object, error) {
	out, _, err := wd.s.PlanMove(context.Background(), syncs.Request{Principal: p, RequestID: "req_import"}, wd.org, syncs.MoveInput{
		ProjectID: moveProject, AllowanceID: allowanceID,
		ConnectionID: "pcn_other", ApplicationUUID: "another-app", EnvironmentName: "elsewhere", EnvironmentTier: "development",
	})
	return out, err
}

func (wd *world) seen(f *fakeCoolify) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.seen)
}

func TestAnAllowanceIsADashboardApprovalAlways(t *testing.T) {
	wd, f, connectionID := newAllowanceWorld(t)
	ctx := context.Background()
	in := allowanceInput(connectionID, "moved", "production")

	// Any credential but a dashboard session is refused before any intent:
	// a CLI credential, a machine.
	machine := &auth.Principal{Identity: auth.Identity{ID: "idn_m", Kind: "service"}, Credential: auth.Credential{ID: "crd_m", Kind: auth.KindService}}
	for name, p := range map[string]*auth.Principal{"cli": alice, "machine": machine} {
		_, _, err := wd.s.CreateAllowance(ctx, syncs.Request{Principal: p, RequestID: "r"}, wd.org, in)
		if code(err) != "PERMISSION_DENIED" || detail(err, "reason") != "dashboard-only" {
			t.Fatalf("%s: %v", name, err)
		}
	}
	if n := wd.count(`SELECT count(*) FROM approval_intents`); n != 0 {
		t.Fatalf("%d intents", n)
	}
	// A member, even one who may move apps in, cannot create one.
	wd.importer()
	if _, _, err := wd.s.CreateAllowance(ctx, syncs.Request{Principal: carolBrowser, RequestID: "r"}, wd.org, in); err == nil {
		t.Fatal("a member created an allowance")
	}

	out, id := wd.allow(t, in)
	if state, _ := out.Get("state"); state != "open" {
		t.Fatalf("state %v", state)
	}
	var created, expires int64
	if err := wd.store.Reader().QueryRow(`SELECT created_at, expires_at FROM sync_import_allowances WHERE id = ?`, id).Scan(&created, &expires); err != nil {
		t.Fatal(err)
	}
	if expires-created != syncs.AllowanceLifetime.Microseconds() || syncs.AllowanceLifetime != 30*24*time.Hour {
		t.Fatalf("lifetime %d", expires-created)
	}
	if n := wd.count(`SELECT count(*) FROM audit_events WHERE event_type = 'sync.import_allowance_created' AND json_extract(metadata, '$.approvalId') IS NOT NULL`); n != 1 {
		t.Fatalf("%d created events with an approval", n)
	}
	if n := wd.count(`SELECT count(*) FROM approval_intents WHERE consumed_at IS NOT NULL AND operation = 'sync.import_allowance.create'`); n != 1 {
		t.Fatalf("%d consumed intents", n)
	}
	// Creating one asks nothing of Coolify.
	if n := wd.seen(f); n != 0 {
		t.Fatalf("%d requests", n)
	}
	// The approval binds the audience: approved for one audience, it does
	// not create an allowance for a wider one.
	ctxReq := syncs.Request{Principal: aliceBrowser, RequestID: "r2"}
	_, err := security.WithApproval(ctx, wd.approvals, auth.RequesterOf(aliceBrowser), func() (jsvalue.Object, error) {
		out, _, err := wd.s.CreateAllowance(ctx, ctxReq, wd.org, allowanceInput(connectionID, "again", "production"))
		return out, err
	})
	view, _ := anyDetail(err, "approval").(jsvalue.Object)
	approval, _ := view.Get("id")
	second := approval.(string)
	wd.exec(`UPDATE approval_intents SET approved_at = ?, approved_with_passkey_id = 'pk_1', approval_user_verified = 1 WHERE id = ?`, time.Now().UnixMicro(), second)
	wd.grant("grt_wider", "idn_b", projectScope, `["secret.reveal"]`)
	ctxReq.Approval = &second
	if _, _, err := wd.s.CreateAllowance(ctx, ctxReq, wd.org, allowanceInput(connectionID, "again", "production")); code(err) != "APPROVAL_INVALID" {
		t.Fatalf("a wider audience with the approval of a narrower one: %v", err)
	}
}

// Only a live admin creates one: a member holding every action of the
// admin's plan is refused before any approval is asked, and an admin
// demoted while the approval is pending is refused when it is used, the
// approval left unused.
func TestOnlyALiveAdminCreatesAnAllowance(t *testing.T) {
	wd, _, connectionID := newAllowanceWorld(t)
	ctx := context.Background()
	in := allowanceInput(connectionID, "moved", "production")
	wd.grant("grt_all", "idn_c", `{"kind":"organization"}`,
		`["config.sync.manage","project.manage","config.value.write","secret.reveal","config.value.read","config.sync.import"]`)
	_, err := security.WithApproval(ctx, wd.approvals, auth.RequesterOf(carolBrowser), func() (jsvalue.Object, error) {
		out, _, err := wd.s.CreateAllowance(ctx, syncs.Request{Principal: carolBrowser, RequestID: "r"}, wd.org, in)
		return out, err
	})
	if code(err) != "PERMISSION_DENIED" || detail(err, "reason") != "admin-only" {
		t.Fatalf("a member with the actions: %v", err)
	}
	if n := wd.count(`SELECT count(*) FROM approval_intents`); n != 0 {
		t.Fatalf("%d intents", n)
	}

	req := syncs.Request{Principal: aliceBrowser, RequestID: "r"}
	_, err = security.WithApproval(ctx, wd.approvals, auth.RequesterOf(aliceBrowser), func() (jsvalue.Object, error) {
		out, _, err := wd.s.CreateAllowance(ctx, req, wd.org, in)
		return out, err
	})
	view, _ := anyDetail(err, "approval").(jsvalue.Object)
	approval, _ := view.Get("id")
	id, _ := approval.(string)
	if id == "" {
		t.Fatalf("no approval asked: %v", err)
	}
	wd.exec(`UPDATE approval_intents SET approved_at = ?, approved_with_passkey_id = 'pk_1', approval_user_verified = 1 WHERE id = ?`, time.Now().UnixMicro(), id)
	// Alice keeps every action through a Grant, but is no longer an admin.
	wd.grant("grt_alice", "idn_a", `{"kind":"organization"}`,
		`["config.sync.manage","project.manage","config.value.write","secret.reveal","config.value.read"]`)
	wd.exec(`UPDATE org_memberships SET role = 'member' WHERE identity_id = 'idn_a'`)
	req.Approval = &id
	if _, _, err := wd.s.CreateAllowance(ctx, req, wd.org, in); code(err) != "PERMISSION_DENIED" || detail(err, "reason") != "admin-only" {
		t.Fatalf("demoted: %v", err)
	}
	if n := wd.count(`SELECT count(*) FROM approval_intents WHERE consumed_at IS NOT NULL`); n != 0 {
		t.Fatal("the approval was used")
	}
	if n := wd.count(`SELECT count(*) FROM sync_import_allowances`); n != 0 {
		t.Fatalf("%d allowances", n)
	}
}

// The one place an intent is created holds the operation to an
// Organization, a dashboard session and a live admin: asked for from the
// CLI, with no Organization, or by a member, it is refused and nothing is
// stored.
func TestTheAllowanceApprovalIsAnOrganizationsFromTheDashboard(t *testing.T) {
	wd, _, _ := newAllowanceWorld(t)
	ctx := context.Background()
	org := wd.org.ID
	binding := func(org *string) auth.Binding {
		return auth.Binding{Operation: syncs.AllowanceOperation, OrganizationID: org,
			Target: map[string]string{"projectId": moveProject}, Body: jsvalue.Object{}, Query: map[string]string{},
			Summary: auth.ApprovalSummary{Title: "Allow moving an application in"}}
	}
	if err := wd.approvals.StepUpRequired(ctx, auth.RequesterOf(alice), binding(&org)); code(err) != "PERMISSION_DENIED" || detail(err, "reason") != "dashboard-only" {
		t.Fatalf("from the CLI: %v", err)
	}
	if err := wd.approvals.StepUpRequired(ctx, auth.RequesterOf(aliceBrowser), binding(nil)); err == nil || code(err) == "STEP_UP_REQUIRED" {
		t.Fatalf("with no Organization: %v", err)
	}
	if n := wd.count(`SELECT count(*) FROM approval_intents`); n != 0 {
		t.Fatalf("%d intents", n)
	}
	// A member is refused in the job that would insert the intent, however
	// the operation's own checks went before it.
	if err := wd.approvals.StepUpRequired(ctx, auth.RequesterOf(carolBrowser), binding(&org)); code(err) != "PERMISSION_DENIED" || detail(err, "reason") != "admin-only" {
		t.Fatalf("a member: %v", err)
	}
	if n := wd.count(`SELECT count(*) FROM approval_intents`); n != 0 {
		t.Fatalf("%d intents", n)
	}
	// From the dashboard, by an admin, for the Organization: asked for.
	if err := wd.approvals.StepUpRequired(ctx, auth.RequesterOf(aliceBrowser), binding(&org)); code(err) != "STEP_UP_REQUIRED" {
		t.Fatalf("from the dashboard: %v", err)
	}
	if n := wd.count(`SELECT count(*) FROM approval_intents WHERE origin = 'dashboard' AND organization_id IS NOT NULL`); n != 1 {
		t.Fatalf("%d intents", n)
	}
}

func TestAMemberPlansOnlyThroughAnAllowance(t *testing.T) {
	wd, f, connectionID := newAllowanceWorld(t)
	_, id := wd.allow(t, allowanceInput(connectionID, "moved", "production"))

	// Without config.sync.import: refused, nothing read.
	if _, err := wd.planBy(carol, id); err == nil {
		t.Fatal("a member without config.sync.import planned")
	}
	// With it, the move is the allowance's: its Connection, application,
	// name and tier, whatever the request said.
	wd.importer()
	out, err := wd.planBy(carol, id)
	if err != nil {
		t.Fatal(err)
	}
	for k, want := range map[string]any{"environmentName": "moved", "environmentTier": "production", "connectionId": connectionID,
		"applicationUuid": moveApp, "allowanceId": id, "state": "staged"} {
		if got, _ := out.Get(k); got != want {
			t.Errorf("%s = %v, want %v", k, got, want)
		}
	}
	if got := f.requests(); len(got) != len(planRequests) {
		t.Fatalf("requests %v", got)
	}
	onlyGETs(t, f)
	wd.nothingElse(t)
	if n := wd.count(`SELECT count(*) FROM audit_events WHERE event_type IN ('sync.move_planned', 'sync.platform_values_read')
		AND action = 'config.sync.import' AND json_extract(resource, '$.allowanceId') = ?`, id); n != 2 {
		t.Fatalf("%d events under config.sync.import", n)
	}
	// Planning does not use the allowance up: the handover does.
	if n := wd.count(`SELECT count(*) FROM sync_import_allowances WHERE consumed_by_move IS NULL AND id = ?`, id); n != 1 {
		t.Fatal("the plan consumed the allowance")
	}
	// A member's machine credential sees names only, as on the admin's path.
	if strings.Contains(string(jsvalue.Stringify(out)), secretOne) {
		t.Fatal("a value in the answer")
	}
}

func TestAnAllowanceIsCheckedBeforeTheRead(t *testing.T) {
	wd, f, connectionID := newAllowanceWorld(t)
	ctx := context.Background()
	wd.importer()
	_, id := wd.allow(t, allowanceInput(connectionID, "moved", "production"))
	wd.exec(`INSERT INTO projects (id, organization_id, slug, name, contract_authority) VALUES ('prj_other', ?, 'other', 'Other', 'managed')`, wd.org.ID)
	_, other := wd.allow(t, syncs.AllowanceInput{ProjectID: "prj_other", ConnectionID: connectionID, ApplicationUUID: moveApp, EnvironmentName: "moved", EnvironmentTier: "production"})

	check := func(name, wantCode, wantReason, allowance string) {
		t.Helper()
		before := wd.seen(f)
		_, err := wd.planBy(carol, allowance)
		if code(err) != wantCode || (wantReason != "" && detail(err, "reason") != wantReason) {
			t.Fatalf("%s: %v", name, err)
		}
		if wd.seen(f) != before {
			t.Fatalf("%s: Coolify was asked", name)
		}
	}
	check("no such allowance", "RESOURCE_NOT_FOUND", "", "sia_none")
	check("another project's", "RESOURCE_NOT_FOUND", "", other)

	// Expired: 30 days after it was made.
	wd.exec(`UPDATE sync_import_allowances SET expires_at = created_at + 1 WHERE id = ?`, other)
	wd.exec(`UPDATE sync_import_allowances SET project_id = ? WHERE id = ?`, moveProject, other)
	check("expired", "EXPIRED", "allowance-expired", other)

	// Consumed by a move's handover (the conditional consume), once.
	if _, err := wd.planBy(carol, id); err != nil {
		t.Fatal(err)
	}
	var moveID string
	if err := wd.store.Reader().QueryRow(`SELECT id FROM sync_moves WHERE allowance_id = ?`, id).Scan(&moveID); err != nil {
		t.Fatal(err)
	}
	consume := func(allowance, project string) bool {
		t.Helper()
		var used bool
		if err := wd.store.Write(ctx, func(tx *storage.Tx) error {
			var err error
			used, err = syncs.ConsumeAllowance(ctx, tx, wd.org.ID, project, allowance, moveID, "idn_c", "req_h", time.Now().UnixMicro())
			return err
		}); err != nil {
			t.Fatal(err)
		}
		return used
	}
	if consume(id, "prj_other") {
		t.Fatal("consumed for another Project")
	}
	if consume(other, moveProject) {
		t.Fatal("an expired allowance consumed")
	}
	if !consume(id, moveProject) {
		t.Fatal("not consumed")
	}
	if consume(id, moveProject) {
		t.Fatal("consumed twice")
	}
	if n := wd.count(`SELECT count(*) FROM audit_events WHERE event_type = 'sync.import_allowance_consumed'`); n != 1 {
		t.Fatalf("%d consumed events", n)
	}
	check("consumed", "CONSUMED", "allowance-consumed", id)

	// Revoked: by an admin, never a member; a used one cannot be revoked.
	_, third := wd.allow(t, allowanceInput(connectionID, "moved-too", "production"))
	if _, _, err := wd.s.RevokeAllowance(ctx, syncs.Request{Principal: carol, RequestID: "r"}, wd.org, moveProject, third); err == nil {
		t.Fatal("a member revoked an allowance")
	}
	if _, _, err := wd.s.RevokeAllowance(ctx, syncs.Request{Principal: alice, RequestID: "r"}, wd.org, moveProject, id); code(err) != "CONSUMED" {
		t.Fatalf("revoking a consumed one: %v", err)
	}
	out, _, err := wd.s.RevokeAllowance(ctx, syncs.Request{Principal: alice, RequestID: "r"}, wd.org, moveProject, third)
	if state, _ := out.Get("state"); err != nil || state != "revoked" {
		t.Fatalf("revoke: %v %v", state, err)
	}
	if _, _, err := wd.s.RevokeAllowance(ctx, syncs.Request{Principal: alice, RequestID: "r"}, wd.org, moveProject, third); code(err) != "STATE_CHANGED" {
		t.Fatalf("revoking twice: %v", err)
	}
	check("revoked", "EXPIRED", "allowance-revoked", third)
	if consume(third, moveProject) {
		t.Fatal("a revoked allowance consumed")
	}
}

func TestAWiderAudienceNeedsANewAllowance(t *testing.T) {
	wd, f, connectionID := newAllowanceWorld(t)
	wd.importer()
	// Bob may reveal production values when the admin approves: the
	// audience is Alice (admin) and Bob.
	wd.grant("grt_bob", "idn_b", `{"kind":"environments","projectId":"`+moveProject+`","selector":{"kind":"tier","tier":"production"}}`, `["secret.reveal"]`)
	_, id := wd.allow(t, allowanceInput(connectionID, "moved", "production"))

	// A grant that reaches the new environment, by its tier, for someone
	// the admin did not approve: refused before the read.
	wd.grant("grt_dave", "idn_c", `{"kind":"environments","projectId":"`+moveProject+`","selector":{"kind":"tier","tier":"production"}}`, `["secret.use"]`)
	before := wd.seen(f)
	if _, err := wd.planBy(carol, id); code(err) != "ALLOWANCE_AUDIENCE_CHANGED" || anyDetail(err, "widened") != 1 {
		t.Fatalf("wider: %v", err)
	}
	if wd.seen(f) != before {
		t.Fatal("Coolify was asked")
	}
	// A new access mode for an approved identity widens it too.
	wd.exec(`UPDATE grants SET revoked_at = 1 WHERE id = 'grt_dave'`)
	wd.exec(`UPDATE grants SET actions = '["secret.reveal","config.sync.manage"]' WHERE id = 'grt_bob'`)
	if _, err := wd.planBy(carol, id); code(err) != "ALLOWANCE_AUDIENCE_CHANGED" {
		t.Fatalf("a new mode: %v", err)
	}
	// Narrower is accepted: Bob loses his grant.
	wd.exec(`UPDATE grants SET revoked_at = 1 WHERE id = 'grt_bob'`)
	if _, err := wd.planBy(carol, id); err != nil {
		t.Fatalf("narrower: %v", err)
	}
	// Another tier's grant does not reach the environment.
	_, dev := wd.allow(t, allowanceInput(connectionID, "moved-dev", "production"))
	wd.grant("grt_staging", "idn_b", `{"kind":"environments","projectId":"`+moveProject+`","selector":{"kind":"tier","tier":"staging"}}`, `["secret.reveal"]`)
	if _, err := wd.planBy(carol, dev); err != nil {
		t.Fatalf("a staging grant: %v", err)
	}
}

func TestATailnetConditionRemovedWidensTheAudience(t *testing.T) {
	wd, _, connectionID := newAllowanceWorld(t)
	wd.importer()
	ctx := context.Background()
	_, id := wd.allow(t, allowanceInput(connectionID, "moved", "production"))
	var canonical string
	if err := wd.store.Reader().QueryRow(`SELECT canonical_destination FROM sync_import_allowances WHERE id = ?`, id).Scan(&canonical); err != nil {
		t.Fatal(err)
	}
	// The audience as approved under a Tailnet Requirement on production:
	// every mode conditioned on it.
	wd.exec(`INSERT INTO requirements (id, organization_id, kind, target, config) VALUES ('req_prod', ?, 'tailnet', '{"kind":"tier","tier":"production"}', '{"tailnet":"example.ts.net","tags":["tag:prod"]}')`, wd.org.ID)
	conditioned, err := syncs.ComputeAudience(ctx, wd.store.Reader(), wd.org.ID, moveProject, "production", canonical)
	if err != nil {
		t.Fatal(err)
	}
	text, _ := json.Marshal(conditioned)
	if !strings.Contains(string(text), `"reveal":"tailnet:req_prod@`) {
		t.Fatalf("audience %s", text)
	}
	wd.exec(`UPDATE sync_import_allowances SET audience = ?, audience_digest = ? WHERE id = ?`, string(text), conditioned.Digest(), id)
	if _, err := wd.planBy(carol, id); err != nil {
		t.Fatalf("the approved audience: %v", err)
	}
	// One more Requirement on the same tier conditions the same access
	// further: narrower, accepted.
	wd.exec(`INSERT INTO requirements (id, organization_id, kind, target, config) VALUES ('req_more', ?, 'tailnet', '{"kind":"tier","tier":"production"}', '{"tailnet":"example.ts.net","tags":["tag:ops"]}')`, wd.org.ID)
	if _, err := wd.planBy(carol, id); err != nil {
		t.Fatalf("a condition added: %v", err)
	}
	// The Requirement removed: the same identities now reach the values
	// without the condition.
	wd.exec(`UPDATE requirements SET revoked_at = 1 WHERE id = 'req_prod'`)
	if _, err := wd.planBy(carol, id); code(err) != "ALLOWANCE_AUDIENCE_CHANGED" {
		t.Fatalf("condition removed: %v", err)
	}
	// A tampered record is an error, never an approval.
	wd.exec(`UPDATE sync_import_allowances SET audience_digest = ? WHERE id = ?`, strings.Repeat("0", 64), id)
	if _, err := wd.planBy(carol, id); err == nil || code(err) != "" {
		t.Fatalf("tampered: %v", err)
	}
}

// runBlocked runs plan in the background until it reaches the env-list
// GET, then lets change happen, then lets it go on.
func runBlocked(t *testing.T, f *fakeCoolify, plan func() error, change func()) error {
	t.Helper()
	f.mu.Lock()
	f.block, f.reached = make(chan struct{}), make(chan struct{}, 1)
	block, reached := f.block, f.reached
	f.mu.Unlock()
	var once sync.Once
	release := func() { once.Do(func() { close(block) }) }
	defer release()
	done := make(chan error, 1)
	go func() { done <- plan() }()
	select {
	case <-reached:
	case err := <-done:
		t.Fatalf("the plan ended before its read: %v", err)
	case <-time.After(10 * time.Second):
		t.Fatal("the plan never reached its read")
	}
	change()
	release()
	select {
	case err := <-done:
		return err
	case <-time.After(10 * time.Second):
		t.Fatal("the plan never ended")
	}
	return nil
}

// The allowance is checked again before each request of the read and its
// retry: revoked while GET /version is in flight, nothing more is sent.
func TestTheAllowanceIsCheckedBeforeEachRequest(t *testing.T) {
	defer func(d time.Duration) { vsync.MoveRetryDelay = d }(vsync.MoveRetryDelay)
	vsync.MoveRetryDelay = time.Millisecond
	for name, status := range map[string]int{"the next request": 200, "the retry": 503} {
		t.Run(name, func(t *testing.T) {
			wd, f, connectionID := newAllowanceWorld(t)
			wd.importer()
			_, id := wd.allow(t, allowanceInput(connectionID, "moved", "production"))
			f.mu.Lock()
			f.blockOn = "/version"
			f.status["/api/v1/version"] = []int{status}
			f.mu.Unlock()
			err := runBlocked(t, f, func() error { _, err := wd.planBy(carol, id); return err }, func() {
				if _, _, err := wd.s.RevokeAllowance(context.Background(), syncs.Request{Principal: alice, RequestID: "r"}, wd.org, moveProject, id); err != nil {
					t.Error(err)
				}
			})
			if code(err) != "EXPIRED" || detail(err, "reason") != "allowance-revoked" {
				t.Fatalf("%v", err)
			}
			if got := f.requests(); !slices.Equal(got, []string{"GET /api/v1/version"}) {
				t.Fatalf("requests %v", got)
			}
			if n := wd.count(`SELECT count(*) FROM sync_moves`); n != 0 {
				t.Fatalf("%d moves staged", n)
			}
		})
	}
}

// Before a request the allowance is read again after the audience scan:
// a revocation committed during the scan sends nothing.
func TestARevocationDuringTheAudienceScanSendsNothing(t *testing.T) {
	wd, f, connectionID := newAllowanceWorld(t)
	wd.importer()
	_, id := wd.allow(t, allowanceInput(connectionID, "moved", "production"))
	calls := 0
	// The first check is the snapshot's; the second the one before GET
	// /version.
	defer syncs.SetAfterAllowanceAudience(func() {
		if calls++; calls == 2 {
			wd.exec(`UPDATE sync_import_allowances SET revoked_at = ?, revoked_by = 'idn_a' WHERE id = ?`, time.Now().UnixMicro(), id)
		}
	})()
	_, err := wd.planBy(carol, id)
	if code(err) != "EXPIRED" || detail(err, "reason") != "allowance-revoked" {
		t.Fatalf("%v", err)
	}
	if calls != 2 {
		t.Fatalf("%d checks", calls)
	}
	if got := f.requests(); len(got) != 0 {
		t.Fatalf("requests %v", got)
	}
	if n := wd.count(`SELECT count(*) FROM sync_moves`); n != 0 {
		t.Fatalf("%d moves staged", n)
	}
}

// The final job checks the allowance and the audience again: a change
// during the read stages nothing.
func TestTheFinalJobChecksTheAllowanceAgain(t *testing.T) {
	for name, c := range map[string]struct {
		change   func(wd *world, id string)
		wantCode string
	}{
		"revoked": {func(wd *world, id string) {
			if _, _, err := wd.s.RevokeAllowance(context.Background(), syncs.Request{Principal: alice, RequestID: "r"}, wd.org, moveProject, id); err != nil {
				t.Error(err)
			}
		}, "EXPIRED"},
		"expired": {func(wd *world, id string) {
			wd.exec(`UPDATE sync_import_allowances SET expires_at = created_at + 1 WHERE id = ?`, id)
		}, "EXPIRED"},
		"wider": {func(wd *world, id string) {
			wd.grant("grt_late", "idn_b", projectScope, `["secret.reveal"]`)
		}, "ALLOWANCE_AUDIENCE_CHANGED"},
		"grant lost": {func(wd *world, id string) {
			wd.exec(`UPDATE grants SET revoked_at = 1 WHERE id = 'grt_import'`)
		}, ""},
	} {
		t.Run(name, func(t *testing.T) {
			wd, f, connectionID := newAllowanceWorld(t)
			wd.importer()
			_, id := wd.allow(t, allowanceInput(connectionID, "moved", "production"))
			err := runBlocked(t, f, func() error { _, err := wd.planBy(carol, id); return err }, func() { c.change(wd, id) })
			if err == nil || (c.wantCode != "" && code(err) != c.wantCode) {
				t.Fatalf("%v", err)
			}
			if n := wd.count(`SELECT count(*) FROM sync_moves`); n != 0 {
				t.Fatalf("%d moves staged", n)
			}
		})
	}
}

// config.sync.import implies nothing else, and is decided on a Project
// only: an environments-scoped Grant of it matches nothing, and an older
// varlatchd, which never decides it, finds nothing in it either.
func TestTheImportActionImpliesNothing(t *testing.T) {
	importOnly := "config.sync.import"
	grants := []authz.Grant{
		{ID: "g1", Scope: authz.Scope{Kind: "organization"}, Actions: []*string{&importOnly}},
	}
	env := authz.Resource{OrganizationID: "org", ProjectID: "prj", Environment: &authz.Environment{ID: "env", RootID: "env", Tier: "development"}}
	for _, action := range append(append([]string{}, authz.Actions...), authz.CapabilityIssue, authz.EntryLinkCreate) {
		for _, r := range []authz.Resource{{OrganizationID: "org"}, {OrganizationID: "org", ProjectID: "prj"}, env} {
			if authz.Evaluate(authz.Input{Action: action, Resource: r, Grants: grants}).Allowed {
				t.Errorf("config.sync.import allows %s on %+v", action, r)
			}
		}
	}
	project := authz.Resource{OrganizationID: "org", ProjectID: "prj"}
	if !authz.Evaluate(authz.Input{Action: authz.SyncImport, Resource: project, Grants: grants}).Allowed {
		t.Fatal("an organization-scoped grant does not allow it")
	}
	scoped := []authz.Grant{{ID: "g2", Scope: authz.Scope{Kind: "environments", ProjectID: "prj", Selector: &authz.Selector{Kind: "tier", Tier: "development"}}, Actions: []*string{&importOnly}}}
	for _, r := range []authz.Resource{project, env} {
		if authz.Evaluate(authz.Input{Action: authz.SyncImport, Resource: r, Grants: scoped}).Allowed {
			t.Errorf("an environments-scoped grant allows it on %+v", r)
		}
	}
	// In the Admin bundle; not in the Member's or the Viewer's.
	for role, want := range map[string]bool{authz.Admin: true, authz.Member: false, authz.Viewer: false} {
		if got := authz.Evaluate(authz.Input{Action: authz.SyncImport, Resource: project, OrgRole: role}).Allowed; got != want {
			t.Errorf("%s: %v", role, got)
		}
	}
}

// The lists: a Project's and a Connection's, every state; a reader without
// detail sees counts, never identities.
func TestAllowanceLists(t *testing.T) {
	wd, _, connectionID := newAllowanceWorld(t)
	_, id := wd.allow(t, allowanceInput(connectionID, "moved", "production"))
	now := time.Now().UnixMicro()
	for _, c := range []struct {
		project, connection string
		detail              bool
	}{{moveProject, "", true}, {moveProject, "", false}, {"", connectionID, true}} {
		items, err := syncs.ListAllowances(context.Background(), wd.store.Reader(), wd.org.ID, c.project, c.connection, now, c.detail)
		if err != nil || len(items) != 1 {
			t.Fatalf("%+v: %v %v", c, items, err)
		}
		text := string(jsvalue.Stringify(items[0]))
		if !strings.Contains(text, id) || strings.Contains(text, `"identities"`) != c.detail || strings.Contains(text, "tailnet:") {
			t.Fatalf("%+v: %s", c, text)
		}
	}
}
