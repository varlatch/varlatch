// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build !g6fixture

package db

import (
	"context"
	"path/filepath"
	"testing"

	"github.com/varlatch/varlatch/go/server/db/schemadiff"
)

// Schema version 15 adds sync_import_allowances and accepts the approval
// of creating one: one new table, and the approval tables made again with
// the operation added to their CHECK, so the step is rollback-safe. On a
// version 14 database (compatible from 13), the image's start applies it,
// every intent and challenge is still there, and a varlatchd of schema 13
// or 14 still opens it: it never writes the new operation or the table.
func TestVersion15AddsImportAllowancesRollbackSafe(t *testing.T) {
	ctx := context.Background()
	if releaseSteps[13].To != 15 || releaseSteps[13].CompatibleFrom != 13 || releaseSteps[14].CompatibleFrom != 13 {
		t.Fatal("schemas 15 and 16 are not rollback-safe from 13")
	}
	older := openFile(t, filepath.Join(t.TempDir(), "v14.db"))
	defer older.Close()
	intent := func(id, operation string) string {
		return "INSERT INTO approval_intents (id, credential_id, identity_id, auth_session_id, organization_id, operation, target, body_hash, query_hash, summary, origin, created_at, expires_at, poll_interval) " +
			"VALUES ('" + id + "', 'crd_a', 'idn_a', 'ses_a', 'org_a', '" + operation + "', '{}', 'b', 'q', '{}', 'dashboard', 1, 2, 5)"
	}
	exec(t, older, schemaBefore(t, v14Marker),
		"INSERT INTO schema_version (version, compatible_from, created_at, created_by_release, updated_at, updated_by_release) VALUES (14, 13, 1, 'test', 1, 'test')",
		"INSERT INTO identities (id, kind, name) VALUES ('idn_a', 'human', 'Alice')",
		"INSERT INTO credentials (id, identity_id, kind, token_hash) VALUES ('crd_a', 'idn_a', 'browser', 'h')",
		"INSERT INTO organizations (id, slug, name, wrapped_org_kek) VALUES ('org_a', 'acme', 'Acme', '{}')",
		"INSERT INTO projects (id, organization_id, slug, name, contract_authority) VALUES ('prj_a', 'org_a', 'web', 'Web', 'managed')",
		"INSERT INTO platform_connections (id, organization_id, platform, base_identity, name, credential_envelope) VALUES ('pc_a', 'org_a', 'coolify', 'https://coolify.example', 'Coolify', '{}')",
		intent("apr_one", "connection.create"),
		"INSERT INTO approval_intent_challenges (id, intent_id, identity_id, auth_session_id, challenge, created_at, expires_at) VALUES ('apc_one', 'apr_one', 'idn_a', 'ses_a', 'c1', 1, 2)",
	)
	if err := tryExec(older, intent("apr_new", "sync.import_allowance.create")); err == nil {
		t.Fatal("version 14 accepted the new operation")
	}
	if err := tryExec(older, "SELECT count(*) FROM sync_import_allowances"); err == nil {
		t.Fatal("version 14 has sync_import_allowances")
	}

	up, err := upgradeAsReleased(ctx, older, 16)
	if err != nil || !up.Changed || up.From != 14 || up.To != 16 || up.CompatibleFrom != 13 {
		t.Fatalf("schema 16's rollback-safe upgrade = %+v, %v", up, err)
	}
	if changes, err := schemadiff.Diff(ctx, schemaOf(t, newAt(t, v16Marker)), schemaOf(t, older)); err != nil || len(changes) != 0 {
		t.Fatalf("the upgraded schema differs from a new one: %v, %v", changes, err)
	}
	if changes, err := schemadiff.Diff(ctx, schemaBefore(t, v14Marker), schemaBefore(t, v15Marker)); err != nil || schemadiff.Breaks(changes) {
		t.Fatalf("version 15's change: %v, %v", changes, err)
	}
	count := func(q string) int {
		t.Helper()
		var n int
		if err := older.Reader().QueryRowContext(ctx, q).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	if count("SELECT count(*) FROM approval_intents") != 1 || count("SELECT count(*) FROM approval_intent_challenges") != 1 {
		t.Fatal("approval rows lost")
	}
	if count("SELECT count(*) FROM sqlite_schema WHERE name LIKE '%_v14'") != 0 {
		t.Fatal("the old tables are left")
	}
	if count("SELECT compatible_from FROM schema_version") > 13 {
		t.Fatal("schema 13's varlatchd would refuse it")
	}
	exec(t, older, intent("apr_new", "sync.import_allowance.create"), "DELETE FROM approval_intents WHERE id = 'apr_one'")
	if count("SELECT count(*) FROM approval_intent_challenges") != 0 {
		t.Fatal("the challenge does not go with its intent")
	}

	// The table takes an allowance, and refuses what varlatchd never writes.
	const cols = "id, organization_id, connection_id, app_uuid, canonical_destination, project_id, environment_name, environment_tier, audience, audience_digest, approval_id, created_by, created_at, expires_at"
	const vals = "'org_a', 'pc_a', 'app', 'coolify:x', 'prj_a', 'web', 'production', '{}', 'd', 'apr_new', 'idn_a', 1, 2"
	exec(t, older, "INSERT INTO sync_import_allowances ("+cols+") VALUES ('sia_a', "+vals+")")
	for _, bad := range []string{
		"UPDATE sync_import_allowances SET expires_at = 1 WHERE id = 'sia_a'",
		"UPDATE sync_import_allowances SET environment_tier = 'qa' WHERE id = 'sia_a'",
		"UPDATE sync_import_allowances SET environment_name = '' WHERE id = 'sia_a'",
		"UPDATE sync_import_allowances SET app_uuid = '' WHERE id = 'sia_a'",
		"UPDATE sync_import_allowances SET audience = 'not json' WHERE id = 'sia_a'",
		"UPDATE sync_import_allowances SET project_id = 'prj_none' WHERE id = 'sia_a'",
		"UPDATE sync_import_allowances SET connection_id = 'pc_none' WHERE id = 'sia_a'",
		"UPDATE sync_import_allowances SET consumed_at = 3 WHERE id = 'sia_a'",
		"UPDATE sync_import_allowances SET revoked_at = 3 WHERE id = 'sia_a'",
		"UPDATE sync_import_allowances SET consumed_by_move = 'mov_none', consumed_at = 3 WHERE id = 'sia_a'",
	} {
		if err := tryExec(older, bad); err == nil {
			t.Errorf("accepted: %s", bad)
		}
	}
	exec(t, older, "UPDATE sync_import_allowances SET revoked_at = 3, revoked_by = 'idn_a' WHERE id = 'sia_a'")
	if err := tryExec(older, "UPDATE sync_import_allowances SET consumed_by_move = 'mov_a', consumed_at = 3 WHERE id = 'sia_a'"); err == nil {
		t.Error("a revoked allowance consumed")
	}
	// What schema 13's varlatchd writes still works beside an allowance.
	exec(t, older,
		"UPDATE projects SET deleted_at = 50 WHERE id = 'prj_a'",
		"UPDATE platform_connections SET revoked_at = 60 WHERE id = 'pc_a'",
	)
	if n := count("SELECT count(*) FROM pragma_foreign_key_check"); n != 0 {
		t.Fatalf("%d foreign key violations", n)
	}
}
