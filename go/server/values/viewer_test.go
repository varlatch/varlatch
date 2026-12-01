// SPDX-License-Identifier: AGPL-3.0-or-later

package values_test

import (
	"context"
	"strings"
	"testing"

	"github.com/varlatch/varlatch/go/lib/storage"
	"github.com/varlatch/varlatch/go/server/auth"
	"github.com/varlatch/varlatch/go/server/authz"
	"github.com/varlatch/varlatch/go/server/contracts"
	"github.com/varlatch/varlatch/go/server/jsvalue"
	"github.com/varlatch/varlatch/go/server/values"
)

// A viewer (ADR-0068 Decision 2) reads metadata and never the Contract
// unless granted it, and a caller who cannot read the Contract never reads
// an enum's allowed values in a verdict's reason.

func viewer() *auth.Principal {
	return &auth.Principal{Identity: auth.Identity{ID: "idn_v", Kind: "human"}, Credential: auth.Credential{ID: "crd_v", Kind: auth.KindCLI}}
}

// viewerWorld is newWorld with Vic, a viewer, and an active Contract whose
// MODE item is an enum of blue and green, set to red in dev.
func viewerWorld(t *testing.T) *world {
	t.Helper()
	wd := newWorld(t)
	ctx := context.Background()
	rev, _, err := contracts.Push(ctx, wd.w, alice(), wd.org, wd.project.ID, jsvalue.Object{
		{Key: "schemaVersion", Value: 1.0},
		{Key: "items", Value: []any{jsvalue.Object{{Key: "name", Value: "MODE"}, {Key: "required", Value: jsvalue.Object{{Key: "kind", Value: "never"}}},
			{Key: "sensitive", Value: false}, {Key: "type", Value: "enum"}, {Key: "enumValues", Value: []any{"blue", "green"}}}}},
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := contracts.Activate(ctx, wd.w, alice(), wd.org, wd.project.ID, rev.ID); err != nil {
		t.Fatal(err)
	}
	wd.set("dev", "MODE", "red")
	wd.exec(`INSERT INTO identities (id, kind, name) VALUES ('idn_v', 'human', 'Vic')`)
	wd.exec(`INSERT INTO org_memberships (organization_id, identity_id, role) VALUES (?, 'idn_v', 'viewer')`, wd.org)
	return wd
}

func (wd *world) exec(q string, args ...any) {
	wd.t.Helper()
	if err := wd.store.Write(context.Background(), func(tx *storage.Tx) error { _, err := tx.ExecContext(context.Background(), q, args...); return err }); err != nil {
		wd.t.Fatal(err)
	}
}

// grant gives Vic actions, on the Project or (tier set) its Environments of
// that tier.
func (wd *world) grant(id, tier string, actions ...string) {
	wd.t.Helper()
	scope := `{"kind":"project","projectId":"` + wd.project.ID + `"}`
	if tier != "" {
		scope = `{"kind":"environments","projectId":"` + wd.project.ID + `","selector":{"kind":"tier","tier":"` + tier + `"}}`
	}
	wd.exec(`INSERT INTO grants (id, organization_id, subject_identity_id, scope, actions) VALUES (?, ?, 'idn_v', ?, ?)`,
		id, wd.org, scope, `["`+strings.Join(actions, `","`)+`"]`)
}

func (wd *world) validate(p *auth.Principal) jsvalue.Object {
	wd.t.Helper()
	out, err := wd.svc.Validate(context.Background(), values.Request{
		Principal: p, RequestID: "req_test", Method: "POST",
		Route: "/v1/organizations/:org/projects/:project/environments/:environment/validate",
		Org:   "acme", Project: "api", Environment: "dev",
	})
	if err != nil {
		wd.t.Fatal(err)
	}
	return out
}

func (wd *world) strict(p *auth.Principal) jsvalue.Object {
	wd.t.Helper()
	out, err := wd.svc.StrictRetrieval(context.Background(), values.Request{
		Principal: p, RequestID: "req_test", Method: "POST",
		Route: "/v1/organizations/:org/projects/:project/environments/:environment/retrievals",
		Org:   "acme", Project: "api", Environment: "dev",
	}, func() (any, error) { return jsvalue.Object{{Key: "mode", Value: "strict"}}, nil })
	if err != nil {
		wd.t.Fatal(err)
	}
	return out
}

func text(v any) string { return string(jsvalue.Stringify(v)) }

func get(v any, path ...string) any {
	for _, k := range path {
		o, ok := v.(jsvalue.Object)
		if !ok {
			return nil
		}
		v, _ = o.Get(k)
	}
	return v
}

// invalidReason is MODE's reason in a validation's invalid list; "" when
// it is not there.
func invalidReason(validation any) string {
	list, _ := get(validation, "invalid").([]any)
	for _, e := range list {
		if get(e, "name") == "MODE" {
			r, _ := get(e, "reason").(string)
			return r
		}
	}
	return ""
}

// What the Contract endpoints authorize: contract.read on the Project
// (GET …/contract and …/contract/revisions/{revision}, and the CLI's
// `varlatch types`, which reads them).
func (wd *world) mayReadContract(p *auth.Principal) bool {
	wd.t.Helper()
	d, err := authz.Decide(context.Background(), wd.store.Reader(), authz.Principal{IdentityID: p.Identity.ID, IdentityKind: "human", CredentialID: p.Credential.ID},
		"contract.read", authz.Resource{OrganizationID: wd.org, ProjectID: wd.project.ID}, authz.Options{})
	if err != nil {
		wd.t.Fatal(err)
	}
	return d.Allowed
}

func TestViewerWithoutGrantsHasNoContract(t *testing.T) {
	wd := viewerWorld(t)
	if wd.mayReadContract(viewer()) {
		t.Fatal("a viewer without Grants may read the Contract")
	}
	if !wd.mayReadContract(alice()) {
		t.Fatal("an admin may not read the Contract")
	}
	// Strict retrieval withholds it, and says so; the metadata stays.
	out := wd.strict(viewer())
	if get(out, "contract") != nil || get(out, "callerView", "contractWithheld") != true {
		t.Fatalf("strict retrieval: contract %v, withheld %v", get(out, "contract"), get(out, "callerView", "contractWithheld"))
	}
	items, _ := get(out, "items").([]any)
	if len(items) != 1 || get(items[0], "name") != "MODE" || get(items[0], "value") != nil {
		t.Fatalf("strict retrieval's items: %v", items)
	}
	if strings.Contains(text(out), "green") {
		t.Fatalf("an allowed value reached a viewer: %s", out)
	}
}

// With config.value.read and no contract.read, an invalid enum value's
// reason names no allowed value, in validation and in strict retrieval.
func TestWithheldContractGivesAGenericEnumReason(t *testing.T) {
	wd := viewerWorld(t)
	wd.grant("grt_dev", "development", "config.value.read")
	for name, v := range map[string]jsvalue.Object{"validation": wd.validate(viewer()), "strict retrieval": get(wd.strict(viewer()), "validation").(jsvalue.Object)} {
		if r := invalidReason(v); r != "not one of the Contract's allowed values" {
			t.Errorf("%s: MODE's reason %q", name, r)
		}
		if strings.Contains(text(v), "blue") || strings.Contains(text(v), "green") {
			t.Errorf("%s names an allowed value: %s", name, v)
		}
	}
	// The verdict itself stays.
	if get(wd.validate(viewer()), "valid") != false {
		t.Fatal("the verdict changed")
	}
}

// A viewer with a contract.read Grant gets the full Contract, and the
// validator's own reason.
func TestViewerWithAContractGrant(t *testing.T) {
	wd := viewerWorld(t)
	wd.grant("grt_dev", "development", "config.value.read")
	wd.grant("grt_contract", "", "contract.read")
	if !wd.mayReadContract(viewer()) {
		t.Fatal("the Grant did not allow contract.read")
	}
	out := wd.strict(viewer())
	if get(out, "contract") == nil || get(out, "callerView", "contractWithheld") != false {
		t.Fatalf("strict retrieval with the Grant: %v", out)
	}
	if !strings.Contains(text(get(out, "contract")), "green") {
		t.Fatalf("not the full Contract: %v", get(out, "contract"))
	}
	if r := invalidReason(wd.validate(viewer())); r != "must be one of: blue, green" {
		t.Fatalf("validation's reason %q", r)
	}
	if r := invalidReason(get(out, "validation")); r != "must be one of: blue, green" {
		t.Fatalf("strict retrieval's reason %q", r)
	}
}

// A caller who reads the Contract (an admin here) keeps the validator's
// reason.
func TestContractReaderKeepsTheEnumReason(t *testing.T) {
	wd := viewerWorld(t)
	if r := invalidReason(wd.validate(alice())); r != "must be one of: blue, green" {
		t.Fatalf("validation's reason %q", r)
	}
}
