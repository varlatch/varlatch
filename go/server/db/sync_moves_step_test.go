// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build !g6fixture

package db

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"testing"

	"github.com/varlatch/varlatch/go/lib/storage"
	"github.com/varlatch/varlatch/go/server/db/schemadiff"
)

// Schema version 14 adds sync_moves, the records of moving an existing app
// in: one new table, so the step is rollback-safe, but compatible from 13
// (the marker): a moved app's Target relies on the Coolify options a
// varlatchd before schema 13 drops. On a version 13 database, the image's
// start (UpgradeIfRollbackSafe) applies it, every row is still there, the
// database is compatible from 13, so a varlatchd of schema 13 (0.56.0)
// still opens it, and what schema 13 writes to the tables a move refers to
// still works beside a staged move. On a version 11 or 12 database the
// image's start refuses the upgrade and changes nothing.
func TestVersion14AddsSyncMovesRollbackSafe(t *testing.T) {
	ctx := context.Background()
	if !RollbackSafeFrom(13) || RollbackSafeFrom(12) {
		t.Fatalf("schema %d (compatible from %d): want rollback-safe from 13 only", SchemaVersion, CompatibleFrom)
	}
	for _, from := range []struct {
		version int64
		marker  string
	}{{11, v11Marker}, {12, v12Marker}} {
		db := openFile(t, filepath.Join(t.TempDir(), "older.db"))
		exec(t, db, schemaBefore(t, from.marker),
			fmt.Sprintf("INSERT INTO schema_version (version, compatible_from, created_at, created_by_release, updated_at, updated_by_release) VALUES (%d, 11, 1, 'previous', 1, 'previous')", from.version))
		var nerr *NotRollbackSafeError
		if _, err := UpgradeIfRollbackSafe(ctx, db, testRelease); !errors.As(err, &nerr) || nerr.Database != from.version || nerr.CompatibleFrom != 13 {
			t.Fatalf("UpgradeIfRollbackSafe from %d: %v", from.version, err)
		}
		var version int64
		if err := db.Reader().QueryRowContext(ctx, "SELECT version FROM schema_version").Scan(&version); err != nil || version != from.version {
			t.Fatalf("the refused upgrade from %d recorded %d, %v", from.version, version, err)
		}
		if err := tryExec(db, "SELECT count(*) FROM sync_moves"); err == nil {
			t.Fatalf("the refused upgrade from %d made sync_moves", from.version)
		}
		db.Close()
	}

	older := openFile(t, filepath.Join(t.TempDir(), "v13.db"))
	defer older.Close()
	exec(t, older, schemaBefore(t, v13Marker),
		"INSERT INTO schema_version (version, compatible_from, created_at, created_by_release, updated_at, updated_by_release) VALUES (13, 11, 1, '0.56.0', 1, '0.56.0')",
		"INSERT INTO identities (id, kind, name) VALUES ('idn_a', 'human', 'Alice')",
		"INSERT INTO organizations (id, slug, name, wrapped_org_kek) VALUES ('org_a', 'acme', 'Acme', '{}')",
		"INSERT INTO projects (id, organization_id, slug, name, contract_authority) VALUES ('prj_a', 'org_a', 'web', 'Web', 'managed')",
		"INSERT INTO platform_connections (id, organization_id, platform, base_identity, name, credential_envelope) VALUES ('pc_a', 'org_a', 'coolify', 'https://coolify.example', 'Coolify', '{}')",
	)
	if err := tryExec(older, "SELECT count(*) FROM sync_moves"); err == nil {
		t.Fatal("version 13 has sync_moves")
	}

	up, err := UpgradeIfRollbackSafe(ctx, older, testRelease)
	if err != nil || !up.Changed || up.From != 13 || up.To != SchemaVersion || up.CompatibleFrom != 13 {
		t.Fatalf("UpgradeIfRollbackSafe = %+v, %v", up, err)
	}
	if changes, err := schemadiff.Diff(ctx, schemaOf(t, openDB(t)), schemaOf(t, older)); err != nil || len(changes) != 0 {
		t.Fatalf("the upgraded schema differs from a new one: %v, %v", changes, err)
	}
	changes, err := schemadiff.Diff(ctx, schemaBefore(t, v13Marker), schemaBefore(t, v14Marker))
	if err != nil || schemadiff.Breaks(changes) || len(changes) != 3 {
		t.Fatalf("version 14's change: %v, %v", changes, err)
	}
	var version, compatible int64
	if err := older.Reader().QueryRowContext(ctx, "SELECT version, compatible_from FROM schema_version").Scan(&version, &compatible); err != nil {
		t.Fatal(err)
	}
	if version != SchemaVersion || compatible != 13 {
		t.Fatalf("schema_version = %d, compatible from %d: want %d, compatible from 13", version, compatible, SchemaVersion)
	}
	// Step 14 itself raises compatibleFrom to 13, whatever later steps
	// record: a later step cannot hide a change here.
	pinned := false
	for _, st := range releaseSteps {
		if st.To == 14 {
			if st.CompatibleFrom != 13 {
				t.Fatalf("step 14 is compatible from %d, want 13", st.CompatibleFrom)
			}
			pinned = true
		}
	}
	if !pinned {
		t.Fatal("no step 14")
	}

	// The table takes a staged move, and refuses what varlatchd never writes.
	const cols = "id, organization_id, project_id, environment_name, environment_tier, connection_id, connection_version, canonical_destination, app_uuid, coolify_version, created_by, created_at, expires_at, plan, binding"
	const vals = "'org_a', 'prj_a', 'web', 'production', 'pc_a', 1, 'coolify:x', 'app', '4.7.10', 'idn_a', 1, 2, '{}', '{}'"
	exec(t, older,
		"INSERT INTO sync_moves ("+cols+", staged_ciphertext, safety_ciphertext, row_fingerprints) VALUES ('mov_a', "+vals+", '{}', '{}', '{}')",
	)
	for _, bad := range []string{
		// A staged move has its sealed records, and no environment or Target yet.
		"INSERT INTO sync_moves (" + cols + ") VALUES ('mov_b', " + vals + ")",
		"UPDATE sync_moves SET staged_ciphertext = NULL WHERE id = 'mov_a'",
		"UPDATE sync_moves SET environment_tier = 'qa' WHERE id = 'mov_a'",
		"UPDATE sync_moves SET state = 'gone' WHERE id = 'mov_a'",
		"UPDATE sync_moves SET state = 'invalidated' WHERE id = 'mov_a'",
		"UPDATE sync_moves SET state = 'adopted' WHERE id = 'mov_a'",
		"UPDATE sync_moves SET plan = 'not json' WHERE id = 'mov_a'",
		"UPDATE sync_moves SET project_id = 'prj_none' WHERE id = 'mov_a'",
		"UPDATE sync_moves SET connection_id = 'pc_none' WHERE id = 'mov_a'",
	} {
		if err := tryExec(older, bad); err == nil {
			t.Errorf("accepted: %s", bad)
		}
	}
	exec(t, older,
		"UPDATE sync_moves SET state = 'invalidated', invalid_reason = 'row-changed', version = 2 WHERE id = 'mov_a'",
		"UPDATE sync_moves SET state = 'discarded', invalid_reason = NULL, staged_ciphertext = NULL, safety_ciphertext = NULL WHERE id = 'mov_a'",
	)
	// What schema 13's varlatchd writes still works beside a move: the
	// Project and the Connection a move names soft-deleted and revoked.
	exec(t, older,
		"UPDATE projects SET deleted_at = 50 WHERE id = 'prj_a'",
		"UPDATE platform_connections SET revoked_at = 60 WHERE id = 'pc_a'",
	)
	var n int
	if err := older.Reader().QueryRowContext(ctx, "SELECT count(*) FROM pragma_foreign_key_check").Scan(&n); err != nil || n != 0 {
		t.Fatalf("%d foreign key violations, %v", n, err)
	}
}

// upgradeAsReleased is UpgradeIfRollbackSafe as the release of schema to
// ran it: the steps up to to, compatible from that step's own.
func upgradeAsReleased(ctx context.Context, s *storage.DB, to int64) (Upgraded, error) {
	st := releaseSteps[:to-1]
	return upgrade(ctx, s, testRelease, st, to, st[len(st)-1].CompatibleFrom, true)
}

// newAt is a new database of schema.sql as released before marker's
// section (schemaBefore), for comparing an upgrade that stops there.
func newAt(t *testing.T, marker string) *storage.DB {
	t.Helper()
	s := openFile(t, filepath.Join(t.TempDir(), "new.db"))
	t.Cleanup(func() { s.Close() })
	exec(t, s, schemaBefore(t, marker))
	return s
}
