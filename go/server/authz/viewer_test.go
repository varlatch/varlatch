// SPDX-License-Identifier: AGPL-3.0-or-later

package authz

import (
	"slices"
	"testing"
)

// The viewer bundle (ADR-0068 Decision 2): organization.read and
// project.read, and environment.read and config.metadata.read in every
// Environment of every tier. Nothing else in any tier: no value, reveal,
// use or Contract action, no write and no *.manage.
func TestViewerBundle(t *testing.T) {
	allowed := []string{"organization.read", "project.read", "environment.read", "config.metadata.read"}
	envScoped := map[string]bool{"environment.read": true, "config.metadata.read": true}
	for _, tier := range []string{"", "development", "staging", "production"} {
		r := Resource{OrganizationID: "org_a", ProjectID: "prj_a"}
		if tier != "" {
			r.Environment = &Environment{ID: "env_a", RootID: "env_a", Tier: tier}
		}
		for _, action := range Actions {
			e := Evaluate(Input{Action: action, Resource: r, OrgRole: Viewer})
			want := slices.Contains(allowed, action) && (!envScoped[action] || tier != "")
			if e.Allowed != want {
				t.Errorf("tier %q, %s: allowed %v; want %v", tier, action, e.Allowed, want)
			}
			if e.Allowed && e.Provenance.Role != Viewer {
				t.Errorf("tier %q, %s: provenance role %q", tier, action, e.Provenance.Role)
			}
			if !e.Allowed && (e.Denial != NoGrant || e.Provenance.Role != "") {
				t.Errorf("tier %q, %s: %+v", tier, action, e)
			}
		}
	}
}

// Grants add to a viewer as to anyone: a development-tier Grant of
// config.value.read allows it there, with the Grant (not the role) as
// provenance, and nowhere else. contract.read comes only from a Grant.
func TestViewerGrantsAdd(t *testing.T) {
	read, contract := "config.value.read", "contract.read"
	grants := []Grant{
		{ID: "grt_dev", Scope: Scope{Kind: "environments", ProjectID: "prj_a", Selector: &Selector{Kind: "tier", Tier: "development"}}, Actions: []*string{&read}},
		{ID: "grt_contract", Scope: Scope{Kind: "project", ProjectID: "prj_a"}, Actions: []*string{&contract}},
	}
	dev := Resource{OrganizationID: "org_a", ProjectID: "prj_a", Environment: &Environment{ID: "env_d", RootID: "env_d", Tier: "development"}}
	prod := Resource{OrganizationID: "org_a", ProjectID: "prj_a", Environment: &Environment{ID: "env_p", RootID: "env_p", Tier: "production"}}
	if e := Evaluate(Input{Action: read, Resource: dev, OrgRole: Viewer, Grants: grants}); !e.Allowed || e.Provenance.Role != "" || !slices.Equal(e.Provenance.GrantIDs, []string{"grt_dev"}) {
		t.Fatalf("development read with a Grant: %+v", e)
	}
	if e := Evaluate(Input{Action: read, Resource: prod, OrgRole: Viewer, Grants: grants}); e.Allowed {
		t.Fatal("the development Grant allowed production")
	}
	project := Resource{OrganizationID: "org_a", ProjectID: "prj_a"}
	if e := Evaluate(Input{Action: contract, Resource: project, OrgRole: Viewer}); e.Allowed {
		t.Fatal("a viewer reads the Contract without a Grant")
	}
	if e := Evaluate(Input{Action: contract, Resource: project, OrgRole: Viewer, Grants: grants}); !e.Allowed {
		t.Fatal("a contract.read Grant did not allow it")
	}
	// A member keeps the Contract, as before.
	if e := Evaluate(Input{Action: contract, Resource: project, OrgRole: Member}); !e.Allowed || e.Provenance.Role != Member {
		t.Fatalf("a member's Contract: %+v", e)
	}
}
