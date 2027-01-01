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

// Schema version 26 adds phone notifications, rollback-safe, and the
// older release still runs on it.
func TestVersion26AddsPhoneNotifications(t *testing.T) {
	ctx := context.Background()
	older := openFile(t, filepath.Join(t.TempDir(), "v25.db"))
	defer older.Close()
	exec(t, older, schemaBefore(t, v25Marker),
		"INSERT INTO schema_version (version, compatible_from, created_at, created_by_release, updated_at, updated_by_release) VALUES (25, 18, 1, 'test', 1, 'test')",
		"INSERT INTO identities (id, kind, name) VALUES ('idn_a', 'human', 'Alice')",
	)
	up, err := upgradeAsReleased(ctx, older, 26)
	if err != nil || !up.Changed || up.From != 25 || up.To != 26 || up.CompatibleFrom != 18 {
		t.Fatalf("schema 26's rollback-safe upgrade = %+v, %v", up, err)
	}
	if changes, err := schemadiff.Diff(ctx, schemaSQL, schemaOf(t, older)); err != nil || len(changes) != 0 {
		t.Fatalf("an upgraded schema is not a new one's: %v, %v", changes, err)
	}
	changes, err := schemadiff.Diff(ctx, schemaBefore(t, v25Marker), schemaOf(t, older))
	if err != nil || schemadiff.Breaks(changes) || len(changes) == 0 {
		t.Fatalf("version 26's change: %v, %v", changes, err)
	}

	browser := func(id, digit string) string {
		return "INSERT INTO push_subscriptions (id, identity_id, auth_session_id, endpoint_hash, subscription_envelope, root_kek_version, created_at) VALUES ('" +
			id + "', 'idn_a', 'ses_gone', '" + strings.Repeat(digit, 64) + "', '{}', 1, 1)"
	}
	exec(t, older, browser("psh_a", "a"))
	if err := tryExec(older, browser("psh_twice", "a")); err == nil {
		t.Error("one browser twice")
	}
	if err := tryExec(older, "INSERT INTO push_keys (id, public_key, private_envelope, root_kek_version, created_at) VALUES (2, '"+strings.Repeat("B", 87)+"', '{}', 1, 1)"); err == nil {
		t.Error("a second signing key")
	}
}
