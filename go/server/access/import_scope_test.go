// SPDX-License-Identifier: AGPL-3.0-or-later

package access_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/varlatch/varlatch/go/server/access"
	"github.com/varlatch/varlatch/go/server/domainerr"
	"github.com/varlatch/varlatch/go/server/jsvalue"
)

// config.sync.import is granted on an Organization or a Project: a Grant
// of it on environments, by its actions or by its role's, is refused, and
// writes nothing.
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
	role := func(id string) *string { return &id }
	create := func(d access.Declaration) error {
		d.SubjectIdentityID = &subject
		_, _, err := access.CreateGrant(ctx, wd.w, wd.approvals, access.Request{Principal: alice()}, wd.org, d, time.Now)
		return err
	}
	for name, d := range map[string]access.Declaration{
		"actions": {Scope: environments, Actions: []string{"secret.reveal", "config.sync.import"}},
		"role":    {Scope: environments, RoleID: role("rol_import")},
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
	if err := access.CheckImportScope(access.Declaration{Scope: environments, Actions: []string{"config.sync.import"}}); err == nil {
		t.Fatal("CheckImportScope accepted it")
	}
}
