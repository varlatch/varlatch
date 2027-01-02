// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build !g6fixture

package db

import (
	"context"
	"path/filepath"
	"testing"

	"github.com/varlatch/varlatch/go/server/db/schemadiff"
)

// Schema version 21 accepts the approvals of creating and re-pointing a
// Sync Target: the approval tables made again with the operations added to
// their CHECK, so the step is rollback-safe from 18, and every intent and
// challenge is still there.
func TestVersion21AcceptsTargetApprovalsRollbackSafe(t *testing.T) {
	ctx := context.Background()
	if releaseSteps[19].To != 21 || releaseSteps[19].CompatibleFrom != 18 {
		t.Fatal("schema 21 is not rollback-safe from 18")
	}
	older := openFile(t, filepath.Join(t.TempDir(), "v20.db"))
	defer older.Close()
	intent := func(id, operation string) string {
		return "INSERT INTO approval_intents (id, credential_id, identity_id, auth_session_id, organization_id, operation, target, body_hash, query_hash, summary, origin, created_at, expires_at, poll_interval) " +
			"VALUES ('" + id + "', 'crd_a', 'idn_a', 'ses_a', 'org_a', '" + operation + "', '{}', 'b', 'q', '{}', 'dashboard', 1, 2, 5)"
	}
	exec(t, older, schemaBefore(t, v20Marker),
		"INSERT INTO schema_version (version, compatible_from, created_at, created_by_release, updated_at, updated_by_release) VALUES (20, 18, 1, 'test', 1, 'test')",
		"INSERT INTO identities (id, kind, name) VALUES ('idn_a', 'human', 'Alice')",
		"INSERT INTO credentials (id, identity_id, kind, token_hash) VALUES ('crd_a', 'idn_a', 'browser', 'h')",
		"INSERT INTO organizations (id, slug, name, wrapped_org_kek) VALUES ('org_a', 'acme', 'Acme', '{}')",
		intent("apr_one", "connection.create"),
		"INSERT INTO approval_intent_challenges (id, intent_id, identity_id, auth_session_id, challenge, created_at, expires_at) VALUES ('apc_one', 'apr_one', 'idn_a', 'ses_a', 'c1', 1, 2)",
	)
	operations := []string{"sync.target.create", "sync.target.repoint"}
	for _, op := range operations {
		if err := tryExec(older, intent("apr_new", op)); err == nil {
			t.Fatalf("version 20 accepted %s", op)
		}
	}

	up, err := upgradeAsReleased(ctx, older, 21)
	if err != nil || !up.Changed || up.From != 20 || up.To != 21 || up.CompatibleFrom != 18 {
		t.Fatalf("schema 21's rollback-safe upgrade = %+v, %v", up, err)
	}
	if changes, err := schemadiff.Diff(ctx, schemaBefore(t, v21Marker), schemaOf(t, older)); err != nil || len(changes) != 0 {
		t.Fatalf("the upgraded schema differs from schema 21: %v, %v", changes, err)
	}
	if changes, err := schemadiff.Diff(ctx, schemaBefore(t, v20Marker), schemaBefore(t, v21Marker)); err != nil || schemadiff.Breaks(changes) || len(changes) == 0 {
		t.Fatalf("version 21's change: %v, %v", changes, err)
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
	if count("SELECT count(*) FROM sqlite_schema WHERE name LIKE '%_v20'") != 0 {
		t.Fatal("the old tables are left")
	}
	for _, op := range operations {
		exec(t, older, intent("apr_"+op, op))
	}
	exec(t, older, "DELETE FROM approval_intents WHERE id = 'apr_one'")
	if count("SELECT count(*) FROM approval_intent_challenges") != 0 {
		t.Fatal("the challenge does not go with its intent")
	}
	if n := count("SELECT count(*) FROM pragma_foreign_key_check"); n != 0 {
		t.Fatalf("%d foreign key violations", n)
	}
}
