// SPDX-License-Identifier: AGPL-3.0-or-later

package httpserver

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/varlatch/varlatch/go/lib/storage"
	"github.com/varlatch/varlatch/go/server/auth"
	"github.com/varlatch/varlatch/go/server/authz"
	"github.com/varlatch/varlatch/go/server/db"
	"github.com/varlatch/varlatch/go/server/db/query"
)

type projectPermissionsResp struct {
	OrganizationID string   `json:"organizationId"`
	ProjectID      string   `json:"projectId"`
	Role           *string  `json:"role"`
	Actions        []string `json:"actions"`
	Environments   []struct {
		ID                 string   `json:"id"`
		Actions            []string `json:"actions"`
		ConditionalActions []string `json:"conditionalActions"`
	} `json:"environments"`
}

func (r projectPermissionsResp) env(t *testing.T, id string) (actions, conditional []string) {
	t.Helper()
	for _, e := range r.Environments {
		if e.ID == id {
			return e.Actions, e.ConditionalActions
		}
	}
	t.Fatalf("environment %q missing from response %+v", id, r)
	return nil, nil
}

type permsFixture struct {
	t      *testing.T
	store  *storage.DB
	server *Server
	now    time.Time
	tokens map[string]string
}

func newPermsFixture(t *testing.T, change ...func(*Options)) *permsFixture {
	t.Helper()
	ctx := context.Background()
	now := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	store, err := storage.Open(ctx, storage.Options{Path: filepath.Join(t.TempDir(), "varlatch.db")})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	if _, err := db.Init(ctx, store, "test"); err != nil {
		t.Fatal(err)
	}
	pub, _ := url.Parse("http://127.0.0.1:8686")
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	authSvc := auth.New(store, auth.Options{PublicURL: pub, Now: func() time.Time { return now }, RootKEK: make([]byte, 32)})
	opts := Options{
		Version:   "0.0.0-test",
		PublicURL: pub,
		Backend:   &fakeBackend{id: "inst_test", schema: true, kek: true, installation: true},
		Auth:      authSvc,
		Log:       log,
		Now:       func() time.Time { return now },
	}
	for _, c := range change {
		c(&opts)
	}
	srv, err := New(opts)
	if err != nil {
		t.Fatal(err)
	}
	f := &permsFixture{t: t, store: store, server: srv, now: now, tokens: map[string]string{}}

	f.exec(`INSERT INTO installation (id, kek_canary) VALUES ('inst_test', '{}')`)
	f.exec(`INSERT INTO organizations (id, slug, name, wrapped_org_kek, created_at) VALUES ('org_acme', 'acme', 'Acme', '{}', 1), ('org_other', 'other', 'Other', '{}', 1)`)
	f.exec(`INSERT INTO projects (id, organization_id, slug, name, contract_authority, created_at) VALUES
		('prj_api', 'org_acme', 'api', 'API', 'managed', 1),
		('prj_web', 'org_acme', 'web', 'Web', 'git', 2),
		('prj_gone', 'org_acme', 'gone', 'Gone', 'git', 3)`)
	f.exec(`UPDATE projects SET deleted_at = 10 WHERE id = 'prj_gone'`)
	f.exec(`INSERT INTO environments (id, project_id, name, kind, tier, parent_environment_id, created_at) VALUES
		('env_dev', 'prj_api', 'development', 'shared', 'development', NULL, 1),
		('env_dev_alex', 'prj_api', 'development/alex', 'personal', 'development', 'env_dev', 2),
		('env_stg', 'prj_api', 'staging', 'shared', 'staging', NULL, 3),
		('env_prod', 'prj_api', 'production', 'shared', 'production', NULL, 4),
		('env_deleted', 'prj_api', 'old', 'shared', 'development', NULL, 5),
		('env_web_dev', 'prj_web', 'development', 'shared', 'development', NULL, 6)`)
	f.exec(`UPDATE environments SET deleted_at = 10 WHERE id = 'env_deleted'`)

	f.addHuman("admin", "idn_admin", "org_acme", "admin")
	f.addHuman("member", "idn_member", "org_acme", "member")
	f.addHuman("viewer", "idn_viewer", "org_acme", "viewer")
	f.addHuman("viewer2", "idn_viewer2", "org_acme", "viewer")
	f.addHuman("outsider", "idn_outsider", "org_other", "admin")
	f.addMachine("svc", "idn_svc", "org_acme", "service")
	f.addMachine("agent", "idn_agent", "org_acme", "agent")
	f.addMachine("other_svc", "idn_other_svc", "org_other", "service")
	return f
}

func (f *permsFixture) exec(sqlStmt string, args ...any) {
	f.t.Helper()
	err := f.store.Write(context.Background(), func(tx *storage.Tx) error {
		_, err := tx.ExecContext(context.Background(), sqlStmt, args...)
		return err
	})
	if err != nil {
		f.t.Fatalf("exec %s: %v", sqlStmt, err)
	}
}

func (f *permsFixture) addHuman(key, id, orgID, role string) {
	f.t.Helper()
	err := f.store.Write(context.Background(), func(tx *storage.Tx) error {
		q := query.New(tx)
		if err := q.InsertHumanIdentity(context.Background(), query.InsertHumanIdentityParams{
			ID: id, Name: key, InstallationAdmin: false, CreatedAt: 1,
		}); err != nil {
			return err
		}
		if _, err := tx.ExecContext(context.Background(),
			`INSERT INTO org_memberships (organization_id, identity_id, role, created_at) VALUES (?, ?, ?, 1)`, orgID, id, role); err != nil {
			return err
		}
		issued, err := auth.IssueCredential(context.Background(), tx, f.now.UnixMicro(), auth.Issue{IdentityID: id, Kind: auth.KindCLI})
		if err != nil {
			return err
		}
		f.tokens[key] = issued.Token
		return nil
	})
	if err != nil {
		f.t.Fatal(err)
	}
}

func (f *permsFixture) addMachine(key, id, orgID, kind string) {
	f.t.Helper()
	err := f.store.Write(context.Background(), func(tx *storage.Tx) error {
		if _, err := tx.ExecContext(context.Background(),
			`INSERT INTO identities (id, kind, name, organization_id, created_at) VALUES (?, ?, ?, ?, 1)`, id, kind, key, orgID); err != nil {
			return err
		}
		issued, err := auth.IssueCredential(context.Background(), tx, f.now.UnixMicro(), auth.Issue{IdentityID: id, Kind: auth.KindService})
		if err != nil {
			return err
		}
		f.tokens[key] = issued.Token
		return nil
	})
	if err != nil {
		f.t.Fatal(err)
	}
}

func (f *permsFixture) addGrant(id, subjectID, scopeJSON string, actions ...string) {
	f.t.Helper()
	raw, err := json.Marshal(actions)
	if err != nil {
		f.t.Fatal(err)
	}
	f.exec(`INSERT INTO grants (id, organization_id, subject_identity_id, scope, actions, created_at) VALUES (?, 'org_acme', ?, ?, ?, 1)`,
		id, subjectID, scopeJSON, string(raw))
}

func (f *permsFixture) call(who, path string) (*httptest.ResponseRecorder, projectPermissionsResp) {
	f.t.Helper()
	w := do(f.server, "GET", path, "", map[string]string{"Authorization": "Bearer " + f.tokens[who]})
	var out projectPermissionsResp
	if w.Code == http.StatusOK {
		if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
			f.t.Fatalf("decode %s: %v (%s)", path, err, w.Body.String())
		}
	}
	return w, out
}

func TestMyProjectPermissions(t *testing.T) {
	f := newPermsFixture(t)
	apiPerms := "/v1/organizations/acme/projects/api/permissions"
	webPerms := "/v1/organizations/acme/projects/web/permissions"

	t.Run("admin", func(t *testing.T) {
		w, out := f.call("admin", apiPerms)
		if w.Code != http.StatusOK {
			t.Fatalf("status=%d body=%s", w.Code, w.Body.String())
		}
		if cc := w.Header().Get("Cache-Control"); cc != "no-store" {
			t.Errorf("Cache-Control=%q, want no-store", cc)
		}
		if out.OrganizationID != "org_acme" || out.ProjectID != "prj_api" || out.Role == nil || *out.Role != "admin" {
			t.Fatalf("header fields: %+v", out)
		}
		wantProject := []string{"project.read", "project.manage", "contract.read", "contract.submit", "contract.activate", "config.sync.manage", "config.sync.import"}
		if !slices.Equal(out.Actions, wantProject) {
			t.Errorf("project actions = %v, want %v", out.Actions, wantProject)
		}
		// Only live environments (env_deleted excluded).
		if len(out.Environments) != 4 {
			t.Fatalf("environments count = %d, want 4 (%+v)", len(out.Environments), out.Environments)
		}
		wantEnv := []string{"environment.read", "environment.manage", "config.metadata.read", "config.value.read", "config.value.write", "secret.reveal", "secret.use", "config.sync.manage"}
		for _, id := range []string{"env_dev", "env_dev_alex", "env_stg", "env_prod"} {
			got, cond := out.env(t, id)
			if !slices.Equal(got, wantEnv) || len(cond) != 0 {
				t.Errorf("env %s: actions=%v cond=%v, want %v []", id, got, cond, wantEnv)
			}
		}
	})

	t.Run("member", func(t *testing.T) {
		w, out := f.call("member", apiPerms)
		if w.Code != http.StatusOK {
			t.Fatalf("status=%d body=%s", w.Code, w.Body.String())
		}
		if out.Role == nil || *out.Role != "member" {
			t.Fatalf("role=%v", out.Role)
		}
		if !slices.Equal(out.Actions, []string{"project.read", "contract.read"}) {
			t.Errorf("project actions = %v", out.Actions)
		}
		wantDev := []string{"environment.read", "environment.manage", "config.metadata.read", "config.value.read", "config.value.write", "secret.reveal"}
		wantStg := []string{"environment.read", "config.metadata.read", "config.value.read", "secret.reveal"}
		wantProd := []string{"environment.read", "config.metadata.read"}
		for id, want := range map[string][]string{"env_dev": wantDev, "env_dev_alex": wantDev, "env_stg": wantStg, "env_prod": wantProd} {
			got, cond := out.env(t, id)
			if !slices.Equal(got, want) || len(cond) != 0 {
				t.Errorf("env %s: actions=%v cond=%v, want %v []", id, got, cond, want)
			}
		}
	})

	t.Run("viewer without grants", func(t *testing.T) {
		w, out := f.call("viewer", apiPerms)
		if w.Code != http.StatusOK {
			t.Fatalf("status=%d body=%s", w.Code, w.Body.String())
		}
		if out.Role == nil || *out.Role != "viewer" {
			t.Fatalf("role=%v", out.Role)
		}
		if !slices.Equal(out.Actions, []string{"project.read"}) {
			t.Errorf("project actions = %v", out.Actions)
		}
		want := []string{"environment.read", "config.metadata.read"}
		for _, id := range []string{"env_dev", "env_dev_alex", "env_stg", "env_prod"} {
			got, cond := out.env(t, id)
			if !slices.Equal(got, want) || len(cond) != 0 {
				t.Errorf("env %s: actions=%v cond=%v, want %v []", id, got, cond, want)
			}
		}
	})

	t.Run("viewer with development-tier config.value.write grant on one project", func(t *testing.T) {
		f.addGrant("grt_viewer_dev_write", "idn_viewer", `{"kind":"environments","projectId":"prj_api","selector":{"kind":"tier","tier":"development"}}`, "config.value.write")
		w, out := f.call("viewer", apiPerms)
		if w.Code != http.StatusOK {
			t.Fatalf("status=%d body=%s", w.Code, w.Body.String())
		}
		if strings.Contains(w.Body.String(), "grt_viewer_dev_write") {
			t.Errorf("response must not include grant ids: %s", w.Body.String())
		}
		wantDev := []string{"environment.read", "config.metadata.read", "config.value.write"}
		wantOther := []string{"environment.read", "config.metadata.read"}
		for id, want := range map[string][]string{"env_dev": wantDev, "env_dev_alex": wantDev, "env_stg": wantOther, "env_prod": wantOther} {
			got, _ := out.env(t, id)
			if !slices.Equal(got, want) {
				t.Errorf("api env %s: got %v, want %v", id, got, want)
			}
		}
		// Another project is unaffected.
		_, webOut := f.call("viewer", webPerms)
		gotWebDev, _ := webOut.env(t, "env_web_dev")
		if !slices.Equal(gotWebDev, wantOther) {
			t.Errorf("web dev env: got %v, want %v", gotWebDev, wantOther)
		}
		// Another viewer does not see viewer's grants.
		_, otherViewerOut := f.call("viewer2", apiPerms)
		gotOtherDev, _ := otherViewerOut.env(t, "env_dev")
		if !slices.Equal(gotOtherDev, wantOther) {
			t.Errorf("viewer2 dev env: got %v, want %v", gotOtherDev, wantOther)
		}
	})

	t.Run("member with project-scoped project.manage grant", func(t *testing.T) {
		f.addGrant("grt_member_pm", "idn_member", `{"kind":"project","projectId":"prj_api"}`, "project.manage")
		_, apiOut := f.call("member", apiPerms)
		if !slices.Equal(apiOut.Actions, []string{"project.read", "project.manage", "contract.read"}) {
			t.Errorf("api project actions = %v", apiOut.Actions)
		}
		_, webOut := f.call("member", webPerms)
		if !slices.Equal(webOut.Actions, []string{"project.read", "contract.read"}) {
			t.Errorf("web project actions = %v", webOut.Actions)
		}
	})

	t.Run("viewer with contract.submit and contract.activate grant", func(t *testing.T) {
		f.addGrant("grt_viewer_contract", "idn_viewer2", `{"kind":"project","projectId":"prj_api"}`, "contract.submit", "contract.activate")
		_, apiOut := f.call("viewer2", apiPerms)
		if !slices.Equal(apiOut.Actions, []string{"project.read", "contract.submit", "contract.activate"}) {
			t.Errorf("api project actions = %v", apiOut.Actions)
		}
		_, webOut := f.call("viewer2", webPerms)
		if !slices.Equal(webOut.Actions, []string{"project.read"}) {
			t.Errorf("web project actions = %v", webOut.Actions)
		}
	})

	t.Run("not-found for invisible, missing, or deleted project", func(t *testing.T) {
		for _, tc := range []struct {
			name string
			who  string
			path string
		}{
			{"outsider", "outsider", apiPerms},
			{"other-org machine", "other_svc", apiPerms},
			{"missing project", "viewer", "/v1/organizations/acme/projects/no-such/permissions"},
			{"deleted project", "admin", "/v1/organizations/acme/projects/gone/permissions"},
		} {
			w, _ := f.call(tc.who, tc.path)
			if w.Code != http.StatusNotFound {
				t.Errorf("%s: status=%d body=%s, want 404", tc.name, w.Code, w.Body.String())
			}
			var e envelope
			if err := json.Unmarshal(w.Body.Bytes(), &e); err != nil || e.Error.Code != "RESOURCE_NOT_FOUND" {
				t.Errorf("%s: error=%+v, want RESOURCE_NOT_FOUND", tc.name, e)
			}
		}
	})

	t.Run("machine principal", func(t *testing.T) {
		// Machine without project.read gets 403 (same as GetProject).
		wDenied, _ := f.call("svc", apiPerms)
		if wDenied.Code != http.StatusForbidden {
			t.Fatalf("machine without project.read: status=%d body=%s, want 403", wDenied.Code, wDenied.Body.String())
		}
		// Grant project.read on api plus dev read/use/capability.issue.
		f.addGrant("grt_svc_proj", "idn_svc", `{"kind":"project","projectId":"prj_api"}`, "project.read")
		f.addGrant("grt_svc_dev", "idn_svc", `{"kind":"environments","projectId":"prj_api","selector":{"kind":"tier","tier":"development"}}`,
			"config.value.read", "secret.use", authz.CapabilityIssue, authz.EntryLinkCreate)
		w, out := f.call("svc", apiPerms)
		if w.Code != http.StatusOK {
			t.Fatalf("machine status=%d body=%s", w.Code, w.Body.String())
		}
		if out.Role != nil {
			t.Errorf("machine role=%q, want nil", *out.Role)
		}
		if !slices.Equal(out.Actions, []string{"project.read"}) {
			t.Errorf("machine project actions=%v", out.Actions)
		}
		devActions, _ := out.env(t, "env_dev")
		wantDev := []string{"config.value.read", "secret.use", authz.CapabilityIssue, authz.EntryLinkCreate}
		if !slices.Equal(devActions, wantDev) {
			t.Errorf("machine dev actions=%v, want %v", devActions, wantDev)
		}
		prodActions, _ := out.env(t, "env_prod")
		if len(prodActions) != 0 {
			t.Errorf("machine prod actions=%v, want []", prodActions)
		}
		// An agent cannot exercise capability.issue even if granted.
		f.addGrant("grt_agent", "idn_agent", `{"kind":"project","projectId":"prj_api"}`, "project.read", authz.CapabilityIssue, "secret.use")
		wAgent, agentOut := f.call("agent", apiPerms)
		if wAgent.Code != http.StatusOK {
			t.Fatalf("agent status=%d body=%s", wAgent.Code, wAgent.Body.String())
		}
		agentDev, _ := agentOut.env(t, "env_dev")
		if !slices.Equal(agentDev, []string{"secret.use"}) {
			t.Errorf("agent dev actions=%v, want [secret.use]", agentDev)
		}
	})

	t.Run("tailnet-conditional actions", func(t *testing.T) {
		f.exec(`INSERT INTO requirements (id, organization_id, kind, target, config, version, created_at) VALUES
			('req_prod_tailnet', 'org_acme', 'tailnet', '{"kind":"tier","tier":"production"}', '{"tailnet":"acme.ts.net","tags":["tag:prod"]}', 1, 1)`)

		// Admin: production read/reveal/use move from actions to conditionalActions, never dropped.
		w, out := f.call("admin", apiPerms)
		if w.Code != http.StatusOK {
			t.Fatalf("admin status=%d body=%s", w.Code, w.Body.String())
		}
		if strings.Contains(w.Body.String(), "req_prod_tailnet") {
			t.Errorf("response must not expose requirement ids: %s", w.Body.String())
		}
		prodActions, prodCond := out.env(t, "env_prod")
		wantProdActions := []string{"environment.read", "environment.manage", "config.metadata.read", "config.value.write", "config.sync.manage"}
		wantProdCond := []string{"config.value.read", "secret.reveal", "secret.use"}
		if !slices.Equal(prodActions, wantProdActions) || !slices.Equal(prodCond, wantProdCond) {
			t.Errorf("admin prod: actions=%v cond=%v, want %v %v", prodActions, prodCond, wantProdActions, wantProdCond)
		}
		// Development is unaffected by the production Requirement.
		devActions, devCond := out.env(t, "env_dev")
		if !slices.Contains(devActions, "config.value.read") || len(devCond) != 0 {
			t.Errorf("admin dev should stay unconditional: actions=%v cond=%v", devActions, devCond)
		}

		// Member has no production read/reveal/use grant, so conditionalActions stays empty.
		_, memberOut := f.call("member", apiPerms)
		memberProd, memberCond := memberOut.env(t, "env_prod")
		if !slices.Equal(memberProd, []string{"environment.read", "config.metadata.read"}) || len(memberCond) != 0 {
			t.Errorf("member prod: actions=%v cond=%v", memberProd, memberCond)
		}

		// Even on a request with a satisfied TailnetContext, the report still marks them conditional.
		req := httptest.NewRequest("GET", apiPerms, nil)
		req.RemoteAddr = "192.0.2.10:40000"
		req.Header.Set("Authorization", "Bearer "+f.tokens["admin"])
		req = req.WithContext(authz.WithTailnet(req.Context(), &authz.TailnetContext{
			Tailnet: "acme.ts.net",
			NodeID:  "node_1",
			Tags:    []string{"tag:prod"},
		}, nil))
		rec := httptest.NewRecorder()
		f.server.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("tailnet req status=%d body=%s", rec.Code, rec.Body.String())
		}
		var tnOut projectPermissionsResp
		if err := json.Unmarshal(rec.Body.Bytes(), &tnOut); err != nil {
			t.Fatal(err)
		}
		tnProdActions, tnProdCond := tnOut.env(t, "env_prod")
		if !slices.Equal(tnProdActions, wantProdActions) || !slices.Equal(tnProdCond, wantProdCond) {
			t.Errorf("tailnet req prod: actions=%v cond=%v, want %v %v", tnProdActions, tnProdCond, wantProdActions, wantProdCond)
		}
	})

	t.Run("inspection allowed while frozen", func(t *testing.T) {
		f.exec(`INSERT INTO organization_freezes (id, organization_id, frozen_by, frozen_at, reason) VALUES ('frz_1', 'org_acme', 'idn_admin', 100, 'incident')`)
		w, out := f.call("viewer", apiPerms)
		if w.Code != http.StatusOK || out.ProjectID != "prj_api" {
			t.Fatalf("frozen viewer status=%d body=%s", w.Code, w.Body.String())
		}
	})
}

func TestMyProjectPermissionsRootGrantCoversDerived(t *testing.T) {
	f := newPermsFixture(t)
	apiPerms := "/v1/organizations/acme/projects/api/permissions"
	f.exec(`INSERT INTO environments (id, project_id, name, kind, tier, parent_environment_id, created_at) VALUES
		('env_prod_pr1', 'prj_api', 'production/pr-1', 'preview', 'production', 'env_prod', 7)`)

	// Explicit environment-id grants on root environments cover their derived
	// personal and preview children, without affecting unrelated roots.
	f.addGrant("grt_root_dev", "idn_viewer", `{"kind":"environments","projectId":"prj_api","selector":{"kind":"environments","environmentIds":["env_dev"]}}`,
		"config.value.read", "config.value.write")
	f.addGrant("grt_root_prod", "idn_viewer", `{"kind":"environments","projectId":"prj_api","selector":{"kind":"environments","environmentIds":["env_prod"]}}`,
		"config.value.read", "secret.reveal")

	w, out := f.call("viewer", apiPerms)
	if w.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", w.Code, w.Body.String())
	}
	wantDev := []string{"environment.read", "config.metadata.read", "config.value.read", "config.value.write"}
	wantProd := []string{"environment.read", "config.metadata.read", "config.value.read", "secret.reveal"}
	wantBase := []string{"environment.read", "config.metadata.read"}
	for id, want := range map[string][]string{
		"env_dev":      wantDev,
		"env_dev_alex": wantDev,
		"env_prod":     wantProd,
		"env_prod_pr1": wantProd,
		"env_stg":      wantBase,
	} {
		got, cond := out.env(t, id)
		if !slices.Equal(got, want) || len(cond) != 0 {
			t.Errorf("viewer env %s: actions=%v cond=%v, want %v []", id, got, cond, want)
		}
	}

	// A grant targeting only a derived child does not expand to its root.
	f.addGrant("grt_child_only", "idn_viewer2", `{"kind":"environments","projectId":"prj_api","selector":{"kind":"environments","environmentIds":["env_dev_alex"]}}`,
		"config.value.write")
	_, childOut := f.call("viewer2", apiPerms)
	if got, _ := childOut.env(t, "env_dev_alex"); !slices.Equal(got, []string{"environment.read", "config.metadata.read", "config.value.write"}) {
		t.Errorf("viewer2 derived child actions=%v", got)
	}
	if got, _ := childOut.env(t, "env_dev"); !slices.Equal(got, wantBase) {
		t.Errorf("viewer2 root actions=%v, want %v", got, wantBase)
	}

	// An explicit environment-id tailnet Requirement on a root also constrains
	// its derived preview child in conditionalActions.
	f.exec(`INSERT INTO requirements (id, organization_id, kind, target, config, version, created_at) VALUES
		('req_prod_id', 'org_acme', 'tailnet', '{"kind":"environments","environmentIds":["env_prod"]}', '{"tailnet":"acme.ts.net","tags":["tag:prod"]}', 1, 1)`)
	_, tnOut := f.call("viewer", apiPerms)
	wantCond := []string{"config.value.read", "secret.reveal"}
	for _, id := range []string{"env_prod", "env_prod_pr1"} {
		got, cond := tnOut.env(t, id)
		if !slices.Equal(got, wantBase) || !slices.Equal(cond, wantCond) {
			t.Errorf("tailnet viewer env %s: actions=%v cond=%v, want %v %v", id, got, cond, wantBase, wantCond)
		}
	}
}

// Who may manage integrations in the whole Organization is told beside the
// actions, never among them: their values were fixed before this was told.
func TestMyOrganizationPermissionsTellIntegrations(t *testing.T) {
	t.Parallel()
	f := newPermsFixture(t)
	f.addGrant("grt_sync", "idn_viewer2", `{"kind":"organization"}`, "config.sync.manage")
	for who, want := range map[string]bool{"admin": true, "viewer": false, "viewer2": true} {
		w := do(f.server, "GET", "/v1/organizations/acme/me/permissions", "", map[string]string{"Authorization": "Bearer " + f.tokens[who]})
		if body := w.Body.String(); w.Code != 200 || !strings.Contains(body, fmt.Sprintf(`"manageIntegrations":%t`, want)) || strings.Contains(body, "config.sync.manage") {
			t.Errorf("%s: %d %s", who, w.Code, body)
		}
	}
}
