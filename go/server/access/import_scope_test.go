// SPDX-License-Identifier: AGPL-3.0-or-later

package access_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/varlatch/varlatch/go/server/access"
	"github.com/varlatch/varlatch/go/server/authz"
	"github.com/varlatch/varlatch/go/server/domainerr"
	"github.com/varlatch/varlatch/go/server/jsvalue"
)

// config.sync.import is granted on an Organization or a Project: a Grant
// of it on environments or a team, by its actions or by its role's, is
// refused, and writes nothing.
func TestImportIsNeverGrantedOnEnvironments(t *testing.T) {
	wd := newWorld(t)
	ctx := context.Background()
	wd.exec(`INSERT INTO projects (id, organization_id, slug, name, contract_authority) VALUES ('prj_a', ?, 'web', 'Web', 'managed')`, wd.org)
	wd.exec(`INSERT INTO roles (id, organization_id, name, actions) VALUES ('rol_import', ?, 'Importer', '["project.read","config.sync.import"]')`, wd.org)
	wd.exec(`INSERT INTO roles (id, organization_id, name, actions) VALUES ('rol_read', ?, 'Reader', '["secret.reveal"]')`, wd.org)
	subject := "idn_b"
	environments := jsvalue.Object{{Key: "kind", Value: "environments"}, {Key: "projectId", Value: "prj_a"},
		{Key: "selector", Value: jsvalue.Object{{Key: "kind", Value: "tier"}, {Key: "tier", Value: "development"}}}}
	project := jsvalue.Object{{Key: "kind", Value: "project"}, {Key: "projectId", Value: "prj_a"}}
	wd.exec(`INSERT INTO groups (id, organization_id, name, kind) VALUES ('grp_team', ?, 'Platform', 'team')`, wd.org)
	wd.exec(`INSERT INTO team_projects (team_id, project_id) VALUES ('grp_team', 'prj_a')`)
	team := jsvalue.Object{{Key: "kind", Value: "team"}, {Key: "teamId", Value: "grp_team"}}
	role := func(id string) *string { return &id }
	create := func(d access.Declaration) error {
		d.SubjectIdentityID = &subject
		_, _, err := access.CreateGrant(ctx, wd.w, wd.approvals, access.Request{Principal: alice()}, wd.org, d, time.Now)
		return err
	}
	for name, d := range map[string]access.Declaration{
		"actions":   {Scope: environments, Actions: []string{"secret.reveal", "config.sync.import"}},
		"role":      {Scope: environments, RoleID: role("rol_import")},
		"team":      {Scope: team, Actions: []string{"config.sync.import"}},
		"team role": {Scope: team, RoleID: role("rol_import")},
	} {
		var de *domainerr.Error
		err := create(d)
		if !errors.As(err, &de) || de.Code != "VALIDATION_FAILED" {
			t.Fatalf("%s: %v", name, err)
		}
		if reason, _ := de.Details.Get("reason"); reason != "import-scope" {
			t.Fatalf("%s: %v", name, de.Details)
		}
	}
	var n int
	if err := wd.store.Reader().QueryRow(`SELECT count(*) FROM grants WHERE subject_identity_id = 'idn_b'`).Scan(&n); err != nil || n != 0 {
		t.Fatalf("%d grants, %v", n, err)
	}
	// On environments without it, and on a Project with it: accepted.
	for name, d := range map[string]access.Declaration{
		"another role": {Scope: environments, RoleID: role("rol_read")},
		"project":      {Scope: project, Actions: []string{"config.sync.import"}},
		"project role": {Scope: project, RoleID: role("rol_import")},
	} {
		if err := create(d); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
	}
	for _, scope := range []jsvalue.Object{environments, team} {
		if err := access.CheckImportScope(access.Declaration{Scope: scope, Actions: []string{"config.sync.import"}}); err == nil {
			t.Fatalf("CheckImportScope accepted it on %v", scope)
		}
	}
}

// A role a team-scoped Grant names may gain config.sync.import later: the
// team's expansion leaves it out, and keeps the role's other actions.
func TestATeamNeverGrantsImport(t *testing.T) {
	wd := newWorld(t)
	ctx := context.Background()
	wd.exec(`INSERT INTO projects (id, organization_id, slug, name, contract_authority) VALUES ('prj_a', ?, 'web', 'Web', 'managed')`, wd.org)
	wd.exec(`INSERT INTO groups (id, organization_id, name, kind) VALUES ('grp_team', ?, 'Platform', 'team')`, wd.org)
	wd.exec(`INSERT INTO team_projects (team_id, project_id) VALUES ('grp_team', 'prj_a')`)
	wd.exec(`INSERT INTO roles (id, organization_id, name, actions) VALUES ('rol_t', ?, 'Team', '["secret.reveal"]')`, wd.org)
	subject := "idn_b"
	team := jsvalue.Object{{Key: "kind", Value: "team"}, {Key: "teamId", Value: "grp_team"}}
	role := "rol_t"
	if _, _, err := access.CreateGrant(ctx, wd.w, wd.approvals, access.Request{Principal: alice()}, wd.org,
		access.Declaration{SubjectIdentityID: &subject, Scope: team, RoleID: &role}, time.Now); err != nil {
		t.Fatal(err)
	}
	// The role gains it afterwards (and a row written past the checks).
	wd.exec(`UPDATE roles SET actions = '["secret.reveal","config.sync.import"]', version = version + 1 WHERE id = 'rol_t'`)
	wd.exec(`INSERT INTO grants (id, organization_id, subject_identity_id, scope, actions) VALUES ('grt_raw', ?, 'idn_b', '{"kind":"team","teamId":"grp_team"}', '["config.sync.import"]')`, wd.org)
	grants, err := authz.LoadGrants(ctx, wd.store.Reader(), wd.org, "idn_b")
	if err != nil {
		t.Fatal(err)
	}
	project := authz.Resource{OrganizationID: wd.org, ProjectID: "prj_a"}
	in := func(action string) authz.Input {
		return authz.Input{Action: action, Resource: project, OrgRole: authz.Member, Grants: grants}
	}
	if authz.Evaluate(in(authz.SyncImport)).Allowed {
		t.Fatal("a team grants config.sync.import")
	}
	reveal := in("secret.reveal")
	reveal.Resource.Environment = &authz.Environment{ID: "env", RootID: "env", Tier: "production"}
	if !authz.Evaluate(reveal).Allowed {
		t.Fatal("the role's other actions are lost")
	}
	for _, g := range grants {
		if g.ID == "grt_raw" {
			t.Fatal("a grant of config.sync.import alone kept through a team")
		}
	}
}
