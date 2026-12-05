// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build !g6fixture

package db

import (
	"context"
	"path/filepath"
	"testing"

	"github.com/varlatch/varlatch/go/server/db/schemadiff"
)

// Schema version 16 accepts the approval of handing a move over and an
// approval closed because the move it was given for changed: the approval
// tables made again with both CHECKs widened, so the step is rollback-safe.
// On a version 15 database (compatible from 13), the image's start applies
// it, every intent and challenge is still there, and a varlatchd of schema
// 13 to 15 still opens it.
func TestVersion16AcceptsTheHandoverApprovalRollbackSafe(t *testing.T) {
	ctx := context.Background()
	if !RollbackSafeFrom(13) || !RollbackSafeFrom(15) {
		t.Fatalf("schema %d (compatible from %d) is not rollback-safe from 13 and 15", SchemaVersion, CompatibleFrom)
	}
	older := openFile(t, filepath.Join(t.TempDir(), "v15.db"))
	defer older.Close()
	intent := func(id, operation string) string {
		return "INSERT INTO approval_intents (id, credential_id, identity_id, auth_session_id, organization_id, operation, target, body_hash, query_hash, summary, origin, created_at, expires_at, poll_interval) " +
			"VALUES ('" + id + "', 'crd_a', 'idn_a', 'ses_a', 'org_a', '" + operation + "', '{}', 'b', 'q', '{}', 'dashboard', 1, 2, 5)"
	}
	const invalidate = "UPDATE approval_intents SET closed_at = 3, close_reason = 'invalidated' WHERE id = 'apr_one'"
	exec(t, older, schemaBefore(t, v15Marker),
		"INSERT INTO schema_version (version, compatible_from, created_at, created_by_release, updated_at, updated_by_release) VALUES (15, 13, 1, 'test', 1, 'test')",
		"INSERT INTO identities (id, kind, name) VALUES ('idn_a', 'human', 'Alice')",
		"INSERT INTO credentials (id, identity_id, kind, token_hash) VALUES ('crd_a', 'idn_a', 'browser', 'h')",
		"INSERT INTO organizations (id, slug, name, wrapped_org_kek) VALUES ('org_a', 'acme', 'Acme', '{}')",
		intent("apr_one", "sync.import_allowance.create"),
		"INSERT INTO approval_intent_challenges (id, intent_id, identity_id, auth_session_id, challenge, created_at, expires_at) VALUES ('apc_one', 'apr_one', 'idn_a', 'ses_a', 'c1', 1, 2)",
	)
	if err := tryExec(older, intent("apr_new", "sync.move.handover")); err == nil {
		t.Fatal("version 15 accepted the new operation")
	}
	if err := tryExec(older, invalidate); err == nil {
		t.Fatal("version 15 accepted the new close reason")
	}

	up, err := UpgradeIfRollbackSafe(ctx, older, testRelease)
	if err != nil || !up.Changed || up.From != 15 || up.To != SchemaVersion || up.CompatibleFrom != 13 {
		t.Fatalf("UpgradeIfRollbackSafe = %+v, %v", up, err)
	}
	if changes, err := schemadiff.Diff(ctx, schemaOf(t, openDB(t)), schemaOf(t, older)); err != nil || len(changes) != 0 {
		t.Fatalf("the upgraded schema differs from a new one: %v, %v", changes, err)
	}
	if changes, err := schemadiff.Diff(ctx, schemaBefore(t, v15Marker), schemaBefore(t, v16Marker)); err != nil || schemadiff.Breaks(changes) || len(changes) == 0 {
		t.Fatalf("version 16's change: %v, %v", changes, err)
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
	if count("SELECT count(*) FROM sqlite_schema WHERE name LIKE '%_v15'") != 0 {
		t.Fatal("the old tables are left")
	}
	if count("SELECT compatible_from FROM schema_version") > 13 {
		t.Fatal("schema 13's varlatchd would refuse it")
	}
	exec(t, older, intent("apr_new", "sync.move.handover"), invalidate)
	for _, bad := range []string{
		"UPDATE approval_intents SET close_reason = 'stale' WHERE id = 'apr_one'",
		"UPDATE approval_intents SET operation = 'sync.move.undo' WHERE id = 'apr_new'",
	} {
		if err := tryExec(older, bad); err == nil {
			t.Errorf("accepted: %s", bad)
		}
	}
	exec(t, older, "DELETE FROM approval_intents WHERE id = 'apr_one'")
	if count("SELECT count(*) FROM approval_intent_challenges") != 0 {
		t.Fatal("the challenge does not go with its intent")
	}
	if n := count("SELECT count(*) FROM pragma_foreign_key_check"); n != 0 {
		t.Fatalf("%d foreign key violations", n)
	}
}
