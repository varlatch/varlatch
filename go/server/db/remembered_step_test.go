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

// Schema version 25 adds remembered machines, rollback-safe: nothing is
// remembered, and remembering is blocked, after the upgrade.
func TestVersion25AddsRememberedMachines(t *testing.T) {
	ctx := context.Background()
	older := openFile(t, filepath.Join(t.TempDir(), "v24.db"))
	defer older.Close()
	enrollment := func(id, chain string) string {
		return "INSERT INTO renewal_enrollments (id, credential_id, identity_id, operation_id, body_hash, public_key, status, chain_id, passkey_id, user_verified, decided_at, created_at, expires_at) VALUES ('" +
			id + "', 'crd_a', 'idn_a', 'operation-id-" + id + "', '" + strings.Repeat("a", 64) + "', '" + strings.Repeat("A", 43) + "', 'confirmed', '" + chain + "', 'psk_a', 1, 1, 1, 2)"
	}
	exec(t, older, schemaBefore(t, v24Marker),
		"INSERT INTO schema_version (version, compatible_from, created_at, created_by_release, updated_at, updated_by_release) VALUES (24, 18, 1, 'test', 1, 'test')",
		"INSERT INTO identities (id, kind, name) VALUES ('idn_a', 'human', 'Alice')",
		"INSERT INTO credentials (id, identity_id, kind, token_hash, expires_at) VALUES ('crd_a', 'idn_a', 'cli', 'hash_a', 100)",
		enrollment("rne_a", "chn_a"),
	)
	up, err := upgradeAsReleased(ctx, older, 25)
	if err != nil || !up.Changed || up.From != 24 || up.To != 25 || up.CompatibleFrom != 18 {
		t.Fatalf("schema 25's rollback-safe upgrade = %+v, %v", up, err)
	}
	changes, err := schemadiff.Diff(ctx, schemaBefore(t, v24Marker), schemaOf(t, older))
	if err != nil || schemadiff.Breaks(changes) || len(changes) == 0 {
		t.Fatalf("version 25's change: %v, %v", changes, err)
	}
	exec(t, older, enrollment("rne_b", "chn_b"))
	var n int
	if err := older.Reader().QueryRowContext(ctx, "SELECT count(*) FROM renewal_enrollments WHERE remembered_at IS NULL").Scan(&n); err != nil || n != 2 {
		t.Fatalf("not remembered after the upgrade: %d, %v", n, err)
	}
	if err := tryExec(older, "UPDATE renewal_enrollments SET remembered_at = 1 WHERE id = 'rne_a'"); err == nil {
		t.Error("remembered a chain with one key")
	}
	exec(t, older, "UPDATE renewal_enrollments SET public_key_mldsa65 = '"+strings.Repeat("A", 2603)+"', remembered_at = 1 WHERE id = 'rne_a'")
}
