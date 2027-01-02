// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build !g6fixture

package db

import (
	"context"
	"path/filepath"
	"strings"
	"testing"

	"github.com/varlatch/varlatch/go/lib/storage"
	"github.com/varlatch/varlatch/go/server/db/schemadiff"
)

// Schema version 19 adds organizations_root_kek_version_idx and
// organizations_non_idle_idx so snapshot backup checks and Root KEK rotation
// avoid full table scans on organizations. Both are pure index additions, so
// the step is rollback-safe (compatible from 18).
func TestVersion19AddsOrgKEKIndexesRollbackSafe(t *testing.T) {
	ctx := context.Background()
	if releaseSteps[17].To != 19 || releaseSteps[17].CompatibleFrom != 18 {
		t.Fatal("schema 19 is not rollback-safe from 18")
	}

	older := openFile(t, filepath.Join(t.TempDir(), "v18.db"))
	defer older.Close()
	exec(t, older, schemaBefore(t, v18Marker),
		"INSERT INTO schema_version (version, compatible_from, created_at, created_by_release, updated_at, updated_by_release) VALUES (18, 18, 1, 'test', 1, 'test')",
		"INSERT INTO organizations (id, slug, name, wrapped_org_kek, root_kek_version, key_rotation_state) VALUES ('org_a', 'acme', 'Acme', '{}', 1, 'idle')",
		"INSERT INTO organizations (id, slug, name, wrapped_org_kek, root_kek_version, key_rotation_state) VALUES ('org_b', 'beta', 'Beta', '{}', 2, 'rewrapping')",
	)

	wantIndexes := []string{"organizations_root_kek_version_idx", "organizations_non_idle_idx"}
	for _, idx := range wantIndexes {
		if indexExists(t, older, idx) {
			t.Fatalf("version 18 already has index %s", idx)
		}
	}

	up, err := UpgradeIfRollbackSafe(ctx, older, testRelease)
	if err != nil || !up.Changed || up.From != 18 || up.To != SchemaVersion || up.CompatibleFrom != 18 {
		t.Fatalf("UpgradeIfRollbackSafe from 18 = %+v, %v", up, err)
	}
	if changes, err := schemadiff.Diff(ctx, schemaSQL, schemaOf(t, older)); err != nil || len(changes) != 0 {
		t.Fatalf("the upgraded schema differs from a new one: %v, %v", changes, err)
	}
	changes, err := schemadiff.Diff(ctx, schemaBefore(t, v18Marker), schemaBefore(t, v19Marker))
	if err != nil || schemadiff.Breaks(changes) || len(changes) != 2 {
		t.Fatalf("version 19's change: %v, %v", changes, err)
	}
	for _, c := range changes {
		if c.Class != schemadiff.Additive {
			t.Fatalf("version 19's change is not additive: %v", c)
		}
	}

	var orgCount, compatFrom int
	if err := older.Reader().QueryRowContext(ctx, "SELECT count(*) FROM organizations").Scan(&orgCount); err != nil || orgCount != 2 {
		t.Fatalf("organizations after upgrade: %d, %v", orgCount, err)
	}
	if err := older.Reader().QueryRowContext(ctx, "SELECT compatible_from FROM schema_version").Scan(&compatFrom); err != nil || compatFrom != 18 {
		t.Fatalf("compatible_from after upgrade: %d, %v", compatFrom, err)
	}

	// Both indexes exist after upgrading from 18 and in a brand-new database.
	fresh := openDB(t)
	for _, tc := range []struct {
		name string
		s    *storage.DB
	}{
		{"upgraded", older},
		{"new", fresh},
	} {
		for _, idx := range wantIndexes {
			if !indexExists(t, tc.s, idx) {
				t.Errorf("%s database is missing index %s", tc.name, idx)
			}
		}
		assertBackupsCheckQueryPlan(t, tc.name, tc.s)
	}
}

func indexExists(t *testing.T, s *storage.DB, name string) bool {
	t.Helper()
	var n int
	if err := s.Reader().QueryRowContext(context.Background(),
		"SELECT count(*) FROM sqlite_schema WHERE type = 'index' AND tbl_name = 'organizations' AND name = ?",
		name,
	).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n == 1
}

// assertBackupsCheckQueryPlan verifies that the backups snapshot check uses
// both schema-19 indexes with no table scan of organizations.
func assertBackupsCheckQueryPlan(t *testing.T, label string, s *storage.DB) {
	t.Helper()
	const backupsCheckSQL = `SELECT EXISTS(SELECT 1 FROM organizations WHERE root_kek_version < ?)
		OR EXISTS(SELECT 1 FROM organizations WHERE root_kek_version > ?)
		OR EXISTS(SELECT 1 FROM organizations WHERE key_rotation_state <> 'idle')`

	rows, err := s.Reader().QueryContext(context.Background(), "EXPLAIN QUERY PLAN "+backupsCheckSQL, 1, 1)
	if err != nil {
		t.Fatalf("%s: EXPLAIN QUERY PLAN: %v", label, err)
	}
	defer rows.Close()

	var plan []string
	for rows.Next() {
		var id, parent, unused int
		var detail string
		if err := rows.Scan(&id, &parent, &unused, &detail); err != nil {
			t.Fatal(err)
		}
		plan = append(plan, detail)
		if detail == "SCAN organizations" || (strings.HasPrefix(detail, "SCAN organizations") && !strings.Contains(detail, "USING ")) {
			t.Errorf("%s: unexpected table scan in query plan: %q", label, detail)
		}
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	joined := strings.Join(plan, "; ")
	for _, wantIdx := range []string{"organizations_root_kek_version_idx", "organizations_non_idle_idx"} {
		if !strings.Contains(joined, wantIdx) {
			t.Errorf("%s: query plan %q does not use %s", label, joined, wantIdx)
		}
	}
	if strings.Contains(joined, "TEMP B-TREE") {
		t.Errorf("%s: query plan %q uses TEMP B-TREE", label, joined)
	}
	t.Logf("%s backups check plan: %s", label, joined)
}
