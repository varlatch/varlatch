// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build !g6fixture

package db

import (
	"context"
	"fmt"
	"path/filepath"
	"testing"

	"github.com/varlatch/varlatch/go/server/db/schemadiff"
)

// Schema version 11 makes the six tables with a role CHECK, or a foreign key
// to one, again with 'viewer' accepted (ADR-0068): on a version 10 database
// holding memberships, invitations and historical removals with their
// authority, Requirements and conditions, every row is still there after the
// upgrade, every foreign key still holds and is still enforced, the schema is
// the one a new database gets, and the new role is accepted where the old
// one refused it. The step is not rollback-safe: the database records
// compatible_from 11, or a later step's own when that is higher (13 from
// schema 14 on).
func TestVersion11KeepsEveryRowAndAcceptsViewer(t *testing.T) {
	ctx := context.Background()
	older := openFile(t, filepath.Join(t.TempDir(), "v10.db"))
	defer older.Close()
	exec(t, older, schemaBefore(t, v10Marker),
		"INSERT INTO schema_version (version, compatible_from, created_at, created_by_release, updated_at, updated_by_release) VALUES (10, 1, 1, '0.54.1', 1, '0.54.1')",
		"INSERT INTO identities (id, kind, name) VALUES ('idn_a', 'human', 'Alice'), ('idn_b', 'human', 'Bob'), ('idn_c', 'human', 'Cleo'), ('idn_d', 'human', 'Dan')",
		"INSERT INTO organizations (id, slug, name, wrapped_org_kek) VALUES ('org_a', 'acme', 'Acme', '{}')",
		"INSERT INTO projects (id, organization_id, slug, name, contract_authority) VALUES ('prj_a', 'org_a', 'api', 'API', 'managed')",
		"INSERT INTO environments (id, project_id, name, kind, tier) VALUES ('env_a', 'prj_a', 'dev', 'shared', 'development'), ('env_b', 'prj_a', 'prod', 'shared', 'production')",
		"INSERT INTO org_memberships (organization_id, identity_id, role, created_at, removed_at, version) VALUES ('org_a', 'idn_a', 'admin', 10, NULL, 3), ('org_a', 'idn_b', 'member', 11, 20, 5), ('org_a', 'idn_c', 'admin', 12, 21, 1)",
		"INSERT INTO setup_grants (id, kind, token_hash, expires_at, invite_organization_id, invite_role, invite_name, created_by) VALUES ('sg_a', 'invite', 'h1', 99, 'org_a', 'member', 'Dan', 'idn_a'), ('sg_b', 'invite', 'h2', 99, 'org_a', 'admin', 'Eve', 'idn_a')",
		"INSERT INTO setup_grants (id, kind, token_hash, expires_at) VALUES ('sg_c', 'bootstrap', 'h3', 99)",
		"INSERT INTO membership_removals (id, organization_id, identity_id, role, actor_identity_id, removed_at) VALUES ('mrm_b', 'org_a', 'idn_b', 'member', 'idn_a', 20), ('mrm_c', 'org_a', 'idn_c', 'admin', 'idn_a', 21)",
		"INSERT INTO removal_authority (removal_id, environment_id, action, source, role, grant_id) VALUES ('mrm_b', 'env_a', 'config.value.read', 'role', 'member', NULL), ('mrm_b', 'env_b', 'config.metadata.read', 'grant:grt_a', NULL, 'grt_a'), ('mrm_c', 'env_b', 'secret.reveal', 'role', 'admin', NULL)",
		`INSERT INTO removal_requirements (removal_id, requirement_id, requirement_version, target, selector) VALUES ('mrm_b', 'req_a', 2, '{"kind":"tier","tier":"production"}', '{"tailnet":"t"}'), ('mrm_c', 'req_a', 2, '{"kind":"tier","tier":"production"}', '{"tailnet":"t"}')`,
		"INSERT INTO removal_conditions (removal_id, environment_id, requirement_id) VALUES ('mrm_b', 'env_b', 'req_a'), ('mrm_c', 'env_b', 'req_a')",
	)
	for _, bad := range []string{
		"INSERT INTO org_memberships (organization_id, identity_id, role) VALUES ('org_a', 'idn_d', 'viewer')",
		"INSERT INTO setup_grants (id, kind, token_hash, expires_at, invite_organization_id, invite_role) VALUES ('sg_v', 'invite', 'h4', 99, 'org_a', 'viewer')",
	} {
		if err := tryExec(older, bad); err == nil {
			t.Fatalf("version 10 accepted: %s", bad)
		}
	}
	// What every row reads as before the upgrade, table by table.
	tables := map[string]string{
		"org_memberships":      "SELECT organization_id, identity_id, role, created_at, removed_at, version FROM org_memberships ORDER BY identity_id",
		"setup_grants":         "SELECT id, kind, coalesce(invite_role, ''), coalesce(invite_name, ''), token_hash, expires_at, coalesce(created_by, '') FROM setup_grants ORDER BY id",
		"membership_removals":  "SELECT id, identity_id, role, actor_identity_id, removed_at FROM membership_removals ORDER BY id",
		"removal_authority":    "SELECT removal_id, environment_id, action, source, coalesce(role, ''), coalesce(grant_id, '') FROM removal_authority ORDER BY removal_id, environment_id, action",
		"removal_requirements": "SELECT removal_id, requirement_id, requirement_version, target, selector FROM removal_requirements ORDER BY removal_id",
		"removal_conditions":   "SELECT removal_id, environment_id, requirement_id FROM removal_conditions ORDER BY removal_id",
	}
	rowsOf := func(q string) []string {
		t.Helper()
		rows, err := older.Reader().QueryContext(ctx, q)
		if err != nil {
			t.Fatal(err)
		}
		defer rows.Close()
		cols, _ := rows.Columns()
		var out []string
		for rows.Next() {
			vals := make([]any, len(cols))
			ptrs := make([]any, len(cols))
			for i := range vals {
				ptrs[i] = &vals[i]
			}
			if err := rows.Scan(ptrs...); err != nil {
				t.Fatal(err)
			}
			line := ""
			for _, v := range vals {
				line += "|" + toText(v)
			}
			out = append(out, line)
		}
		if err := rows.Err(); err != nil {
			t.Fatal(err)
		}
		return out
	}
	before := map[string][]string{}
	want := map[string]int{"org_memberships": 3, "setup_grants": 3, "membership_removals": 2, "removal_authority": 3, "removal_requirements": 2, "removal_conditions": 2}
	for name, q := range tables {
		before[name] = rowsOf(q)
		if len(before[name]) != want[name] {
			t.Fatalf("%s holds %d rows before the upgrade; want %d", name, len(before[name]), want[name])
		}
	}

	up, err := Upgrade(ctx, older, testRelease)
	if err != nil || !up.Changed || up.From != 10 || up.To != SchemaVersion || up.CompatibleFrom < 11 || up.CompatibleFrom != CompatibleFrom {
		t.Fatalf("%+v %v", up, err)
	}
	for name, q := range tables {
		after := rowsOf(q)
		if len(after) != len(before[name]) {
			t.Fatalf("%s: %d rows after the upgrade, %d before", name, len(after), len(before[name]))
		}
		for i := range after {
			if after[i] != before[name][i] {
				t.Fatalf("%s row %d: %s after the upgrade, %s before", name, i, after[i], before[name][i])
			}
		}
	}
	count := func(q string) int {
		t.Helper()
		var n int
		if err := older.Reader().QueryRowContext(ctx, q).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	if n := count("SELECT count(*) FROM pragma_foreign_key_check"); n != 0 {
		t.Fatalf("%d foreign key violations after the upgrade", n)
	}
	if n := count("SELECT count(*) FROM sqlite_schema WHERE name LIKE '%_v10'"); n != 0 {
		t.Fatalf("%d set-aside tables are left", n)
	}
	for _, idx := range []string{"org_memberships_live_identity", "setup_grants_invite_org_idx"} {
		if count("SELECT count(*) FROM sqlite_schema WHERE type = 'index' AND name = '"+idx+"'") != 1 {
			t.Fatalf("index %s is gone", idx)
		}
	}
	if changes, err := schemadiff.Diff(ctx, schemaOf(t, openDB(t)), schemaOf(t, older)); err != nil || len(changes) != 0 {
		t.Fatalf("the upgraded schema differs from a new one: %v, %v", changes, err)
	}
	changes, err := schemadiff.Diff(ctx, schemaBefore(t, v10Marker), schemaBefore(t, v11Marker))
	if err != nil || schemadiff.Breaks(changes) || len(changes) != 4 {
		t.Fatalf("version 11's change: %v, %v", changes, err)
	}

	// The foreign keys are still enforced on the new tables: a removal's
	// children need it, and a condition needs its Requirement.
	for _, bad := range []string{
		"INSERT INTO removal_authority (removal_id, environment_id, action, source) VALUES ('mrm_none', 'env_a', 'config.value.read', 'role')",
		"INSERT INTO removal_requirements (removal_id, requirement_id, target, selector) VALUES ('mrm_none', 'req_a', '{}', '{}')",
		"INSERT INTO removal_conditions (removal_id, environment_id, requirement_id) VALUES ('mrm_b', 'env_a', 'req_none')",
		"DELETE FROM membership_removals WHERE id = 'mrm_b'",
		"INSERT INTO org_memberships (organization_id, identity_id, role) VALUES ('org_a', 'idn_d', 'guest')",
	} {
		if err := tryExec(older, bad); err == nil {
			t.Errorf("accepted after the upgrade: %s", bad)
		}
	}
	// And the new role is accepted in all four CHECKs.
	exec(t, older,
		"INSERT INTO org_memberships (organization_id, identity_id, role) VALUES ('org_a', 'idn_d', 'viewer')",
		"INSERT INTO setup_grants (id, kind, token_hash, expires_at, invite_organization_id, invite_role) VALUES ('sg_v', 'invite', 'h4', 99, 'org_a', 'viewer')",
		"UPDATE org_memberships SET removed_at = 30 WHERE identity_id = 'idn_d'",
		"INSERT INTO membership_removals (id, organization_id, identity_id, role, actor_identity_id) VALUES ('mrm_d', 'org_a', 'idn_d', 'viewer', 'idn_a')",
		"INSERT INTO removal_authority (removal_id, environment_id, action, source, role) VALUES ('mrm_d', 'env_b', 'config.metadata.read', 'role', 'viewer')",
	)
}

func toText(v any) string {
	if b, ok := v.([]byte); ok {
		return string(b)
	}
	return fmt.Sprint(v)
}
