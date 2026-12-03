// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build !g6fixture

package db

import (
	"context"
	"path/filepath"
	"testing"

	"github.com/varlatch/varlatch/go/server/db/schemadiff"
)

// Schema version 12 adds invitation_groups, the groups and teams an
// invitation names: one new table, so the step is rollback-safe. On a
// version 11 database holding invitations and groups, 0.56.0's start
// (its steps, up to schema 13, as a rollback-safe upgrade) applies it,
// every row is still there, the database stays compatible from 11, so a
// varlatchd of schema 11 (0.55.0) still opens it, and what schema 11
// writes to setup_grants and groups still works beside the new rows.
// (Schema 14 raises compatible_from to 13: this build's own start no
// longer upgrades a version 11 database, TestVersion14AddsSyncMovesRollbackSafe.)
func TestVersion12AddsInvitationGroupsRollbackSafe(t *testing.T) {
	ctx := context.Background()
	older := openFile(t, filepath.Join(t.TempDir(), "v11.db"))
	defer older.Close()
	exec(t, older, schemaBefore(t, v11Marker),
		"INSERT INTO schema_version (version, compatible_from, created_at, created_by_release, updated_at, updated_by_release) VALUES (11, 11, 1, '0.55.0', 1, '0.55.0')",
		"INSERT INTO identities (id, kind, name) VALUES ('idn_a', 'human', 'Alice')",
		"INSERT INTO organizations (id, slug, name, wrapped_org_kek) VALUES ('org_a', 'acme', 'Acme', '{}')",
		"INSERT INTO org_memberships (organization_id, identity_id, role) VALUES ('org_a', 'idn_a', 'admin')",
		"INSERT INTO groups (id, organization_id, name, kind) VALUES ('grp_a', 'org_a', 'Backend', 'group'), ('grp_t', 'org_a', 'Payments', 'team')",
		"INSERT INTO setup_grants (id, kind, token_hash, expires_at, invite_organization_id, invite_role, invite_name, created_by) VALUES ('sg_a', 'invite', 'h1', 99, 'org_a', 'viewer', 'Dan', 'idn_a')",
	)
	if err := tryExec(older, "SELECT count(*) FROM invitation_groups"); err == nil {
		t.Fatal("version 11 has invitation_groups")
	}

	up, err := upgradeAsReleased(ctx, older, 13)
	if err != nil || !up.Changed || up.From != 11 || up.To != 13 || up.CompatibleFrom != 11 {
		t.Fatalf("0.56.0's rollback-safe upgrade = %+v, %v", up, err)
	}
	if changes, err := schemadiff.Diff(ctx, schemaOf(t, newAt(t, v13Marker)), schemaOf(t, older)); err != nil || len(changes) != 0 {
		t.Fatalf("the upgraded schema differs from a new one: %v, %v", changes, err)
	}
	changes, err := schemadiff.Diff(ctx, schemaBefore(t, v11Marker), schemaBefore(t, v12Marker))
	if err != nil || schemadiff.Breaks(changes) || len(changes) != 1 {
		t.Fatalf("version 12's change: %v, %v", changes, err)
	}
	var version, compatible int64
	if err := older.Reader().QueryRowContext(ctx, "SELECT version, compatible_from FROM schema_version").Scan(&version, &compatible); err != nil {
		t.Fatal(err)
	}
	// A varlatchd of schema 11 opens a database when its version is its own
	// or newer with compatible_from at most 11 (Init).
	// (The upgrade goes on through schema 13, a marker.)
	if version != 13 || compatible > 11 {
		t.Fatalf("schema_version = %d, compatible from %d: schema 11's varlatchd would refuse it", version, compatible)
	}

	// The new table takes the rows varlatchd writes, and refuses what it never does.
	exec(t, older,
		"INSERT INTO invitation_groups (invitation_id, group_id) VALUES ('sg_a', 'grp_a'), ('sg_a', 'grp_t')",
		"UPDATE invitation_groups SET outcome = 'joined' WHERE group_id = 'grp_a'",
		"UPDATE invitation_groups SET outcome = 'skipped', skip_reason = 'group-deleted' WHERE group_id = 'grp_t'",
	)
	for _, bad := range []string{
		"INSERT INTO invitation_groups (invitation_id, group_id) VALUES ('sg_a', 'grp_a')",
		"INSERT INTO invitation_groups (invitation_id, group_id) VALUES ('sg_none', 'grp_a')",
		"INSERT INTO invitation_groups (invitation_id, group_id) VALUES ('sg_a', 'grp_none')",
		"UPDATE invitation_groups SET outcome = 'skipped', skip_reason = NULL WHERE group_id = 'grp_a'",
		"UPDATE invitation_groups SET outcome = NULL WHERE group_id = 'grp_t'",
		"UPDATE invitation_groups SET outcome = 'joined' WHERE group_id = 'grp_t'",
		"UPDATE invitation_groups SET skip_reason = 'whim' WHERE group_id = 'grp_t'",
		"UPDATE invitation_groups SET outcome = 'maybe', skip_reason = NULL WHERE group_id = 'grp_a'",
	} {
		if err := tryExec(older, bad); err == nil {
			t.Errorf("accepted: %s", bad)
		}
	}
	// What schema 11's varlatchd writes still works beside them: an
	// invitation consumed, a group revoked, a new invitation.
	exec(t, older,
		"UPDATE setup_grants SET consumed_at = 50 WHERE id = 'sg_a'",
		"UPDATE groups SET revoked_at = 60 WHERE id = 'grp_t'",
		"INSERT INTO setup_grants (id, kind, token_hash, expires_at, invite_organization_id, invite_role, invite_name, created_by) VALUES ('sg_b', 'invite', 'h2', 99, 'org_a', 'member', 'Eve', 'idn_a')",
	)

	// After a rollback, schema 11's varlatchd accepts an invitation that
	// names groups the way it accepts any: the person and their membership,
	// never reading invitation_groups. Served by schema 12 again, it reads
	// consumed, its groups not joined, their outcomes null.
	exec(t, older,
		"INSERT INTO setup_grants (id, kind, token_hash, expires_at, invite_organization_id, invite_role, invite_name, created_by) VALUES ('sg_c', 'invite', 'h3', 99, 'org_a', 'member', 'Finn', 'idn_a')",
		"INSERT INTO invitation_groups (invitation_id, group_id) VALUES ('sg_c', 'grp_a')",
		"INSERT INTO identities (id, kind, name) VALUES ('idn_f', 'human', 'Finn')",
		"INSERT INTO org_memberships (organization_id, identity_id, role) VALUES ('org_a', 'idn_f', 'member')",
		"UPDATE setup_grants SET consumed_at = 70 WHERE id = 'sg_c'",
	)
	var consumed, pending, joined int
	if err := older.Reader().QueryRowContext(ctx, `SELECT
		(SELECT count(*) FROM setup_grants WHERE id = 'sg_c' AND consumed_at IS NOT NULL),
		(SELECT count(*) FROM invitation_groups WHERE invitation_id = 'sg_c' AND outcome IS NULL AND skip_reason IS NULL),
		(SELECT count(*) FROM group_members WHERE identity_id = 'idn_f')`).Scan(&consumed, &pending, &joined); err != nil {
		t.Fatal(err)
	}
	if consumed != 1 || pending != 1 || joined != 0 {
		t.Fatalf("an invitation accepted by schema 11: consumed %d, outcome null %d, joined %d", consumed, pending, joined)
	}
	var n int
	if err := older.Reader().QueryRowContext(ctx, "SELECT count(*) FROM pragma_foreign_key_check").Scan(&n); err != nil || n != 0 {
		t.Fatalf("%d foreign key violations, %v", n, err)
	}
}
