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

// Schema version 23 only adds the table of what a platform calls a
// destination, one name per Organization and destination: rollback-safe
// from 18.
func TestVersion23AddsDestinationNamesRollbackSafe(t *testing.T) {
	ctx := context.Background()
	if last := releaseSteps[21]; last.To != 23 || last.CompatibleFrom != 18 {
		t.Fatal("schema 23 is not rollback-safe from 18")
	}
	older := openFile(t, filepath.Join(t.TempDir(), "v22.db"))
	defer older.Close()
	exec(t, older, schemaBefore(t, v22Marker),
		"INSERT INTO schema_version (version, compatible_from, created_at, created_by_release, updated_at, updated_by_release) VALUES (22, 18, 1, 'test', 1, 'test')",
		"INSERT INTO organizations (id, slug, name, wrapped_org_kek) VALUES ('org_a', 'acme', 'Acme', '{}'), ('org_b', 'beta', 'Beta', '{}')",
	)
	up, err := upgradeAsReleased(ctx, older, 23)
	if err != nil || !up.Changed || up.From != 22 || up.To != 23 || up.CompatibleFrom != 18 {
		t.Fatalf("schema 23's rollback-safe upgrade = %+v, %v", up, err)
	}
	changes, err := schemadiff.Diff(ctx, schemaBefore(t, v22Marker), schemaOf(t, older))
	if err != nil || schemadiff.Breaks(changes) || len(changes) == 0 {
		t.Fatalf("version 23's change: %v, %v", changes, err)
	}
	insert := func(org, name string) string {
		return "INSERT INTO sync_destination_names (organization_id, canonical_destination, name, seen_at) VALUES ('" + org + "', 'd', '" + name + "', 1)"
	}
	exec(t, older, insert("org_a", "web"), insert("org_b", strings.Repeat("é", 200)))
	for what, bad := range map[string]string{
		"a second name": insert("org_a", "other"), "an unknown Organization": insert("org_x", "web"),
	} {
		if err := tryExec(older, bad); err == nil {
			t.Errorf("accepted %s", what)
		}
	}
	for _, name := range []string{"", strings.Repeat("a", 201)} {
		if err := tryExec(older, "UPDATE sync_destination_names SET name = '"+name+"'"); err == nil {
			t.Errorf("accepted a name of %d characters", len(name))
		}
	}
}
