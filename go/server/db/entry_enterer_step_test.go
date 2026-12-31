// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build !g6fixture

package db

import (
	"context"
	"path/filepath"
	"strings"
	"testing"

	"github.com/varlatch/varlatch/go/server/db/schemadiff"
)

// Schema version 24 marks the entry links that use the right of whoever
// enters the value, and the machines of a connected app, rollback-safe: the
// rows of a schema 23 database, and those its varlatchd still makes after a
// rollback, have neither mark.
func TestVersion24MarksAppsThatAskForValues(t *testing.T) {
	ctx := context.Background()
	older := openFile(t, filepath.Join(t.TempDir(), "v23.db"))
	defer older.Close()
	insert := func(id, hash, restricted string) string {
		return "INSERT INTO entry_links (id, token_hash, organization_id, project_id, environment_id, item_name, accepts, replaces, restricted_to, requested_by, credential_id, created_at, expires_at) VALUES ('" +
			id + "', '" + strings.Repeat(hash, 64) + "', 'org_a', 'prj_a', 'env_a', 'KEY', 'value', 0, '" + restricted + "', 'idn_a', 'crd_a', 1, 2)"
	}
	exec(t, older, schemaBefore(t, v23Marker),
		"INSERT INTO schema_version (version, compatible_from, created_at, created_by_release, updated_at, updated_by_release) VALUES (23, 18, 1, 'test', 1, 'test')",
		"INSERT INTO organizations (id, slug, name, wrapped_org_kek) VALUES ('org_a', 'acme', 'Acme', '{}')",
		"INSERT INTO projects (id, organization_id, slug, name, contract_authority) VALUES ('prj_a', 'org_a', 'shop', 'Shop', 'managed')",
		"INSERT INTO environments (id, project_id, name, kind, tier) VALUES ('env_a', 'prj_a', 'production', 'shared', 'production')",
		"INSERT INTO identities (id, kind, name) VALUES ('idn_a', 'human', 'Alice')",
		"INSERT INTO credentials (id, identity_id, kind, token_hash, expires_at) VALUES ('crd_a', 'idn_a', 'cli', 'hash_a', 100)",
		insert("elk_a", "a", "member"), insert("elk_b", "b", "anyone"),
	)
	up, err := upgradeAsReleased(ctx, older, 24)
	if err != nil || !up.Changed || up.From != 23 || up.To != 24 || up.CompatibleFrom != 18 {
		t.Fatalf("schema 24's rollback-safe upgrade = %+v, %v", up, err)
	}
	changes, err := schemadiff.Diff(ctx, schemaBefore(t, v23Marker), schemaOf(t, older))
	if err != nil || schemadiff.Breaks(changes) || len(changes) == 0 {
		t.Fatalf("version 24's change: %v, %v", changes, err)
	}
	exec(t, older, insert("elk_c", "c", "member"))
	var n int
	if err := older.Reader().QueryRowContext(ctx, "SELECT count(*) FROM entry_links WHERE as_enterer = 0").Scan(&n); err != nil || n != 3 {
		t.Fatalf("unmarked links after the upgrade: %d, %v", n, err)
	}
	if err := older.Reader().QueryRowContext(ctx, "SELECT count(*) FROM identities WHERE connected_app IS NULL").Scan(&n); err != nil || n != 1 {
		t.Fatalf("identities of no app after the upgrade: %d, %v", n, err)
	}
	exec(t, older, "UPDATE entry_links SET as_enterer = 1 WHERE id = 'elk_a'", "UPDATE identities SET connected_app = 'https://apps.example.com/connected'")
	for what, bad := range map[string]string{
		"a mark on a link for anyone": "UPDATE entry_links SET as_enterer = 1 WHERE id = 'elk_b'",
		"another number":              "UPDATE entry_links SET as_enterer = 2 WHERE id = 'elk_a'",
		"an app without an address":   "UPDATE identities SET connected_app = ''",
	} {
		if err := tryExec(older, bad); err == nil {
			t.Errorf("accepted %s", what)
		}
	}
}
