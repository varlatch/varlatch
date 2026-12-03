// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build !g6fixture

package db

import (
	"context"
	"path/filepath"
	"testing"

	"github.com/varlatch/varlatch/go/server/db/schemadiff"
)

// Schema version 13 is a marker: from it on, varlatchd honours and keeps a
// Coolify application Target's runtimeOnly and buildOnly options. It
// changes nothing in the schema, so a schema 12 database upgrades to it
// even as a rollback-safe upgrade (varlatchd serve's at start), records
// compatible_from 11, which a schema 11 or 12 varlatchd still opens, and
// keeps a Target's stored destination, options and all, byte for byte.
func TestVersion13IsAMarkerThatKeepsTheDestination(t *testing.T) {
	ctx := context.Background()
	if changes, err := schemadiff.Diff(ctx, schemaBefore(t, v12Marker), schemaSQL); err != nil || len(changes) != 0 {
		t.Fatalf("version 13's change: %v, %v", changes, err)
	}
	last := releaseSteps[len(releaseSteps)-1]
	if last.To != 13 || last.CompatibleFrom != 11 || last.SQL != "" {
		t.Fatalf("the step to 13: %+v", last)
	}
	const destination = `{"applicationUuid":"app-1","buildOnly":"ASSET_TOKEN","runtimeOnly":"API_KEY,DB_URL"}`
	older := openFile(t, filepath.Join(t.TempDir(), "v12.db"))
	defer older.Close()
	exec(t, older, schemaBefore(t, v12Marker),
		"INSERT INTO schema_version (version, compatible_from, created_at, created_by_release, updated_at, updated_by_release) VALUES (12, 11, 1, 'previous', 1, 'previous')",
		"INSERT INTO identities (id, kind, name) VALUES ('idn_a', 'human', 'Alice')",
		"INSERT INTO organizations (id, slug, name, wrapped_org_kek) VALUES ('org_a', 'acme', 'Acme', '{}')",
		"INSERT INTO projects (id, organization_id, slug, name, contract_authority) VALUES ('prj_a', 'org_a', 'api', 'API', 'managed')",
		"INSERT INTO environments (id, project_id, name, kind, tier) VALUES ('env_a', 'prj_a', 'prod', 'shared', 'production')",
		"INSERT INTO platform_connections (id, organization_id, platform, base_identity, name, credential_envelope, created_by) VALUES ('pcn_a', 'org_a', 'coolify', 'https://coolify.example', 'Coolify', '{}', 'idn_a')",
		`INSERT INTO sync_targets (id, organization_id, project_id, environment_id, connection_id, destination, canonical_destination, mapping, created_by)
		   VALUES ('snt_a', 'org_a', 'prj_a', 'env_a', 'pcn_a', '`+destination+`', '["coolify","https://coolify.example","app-1"]', '{"kind":"wildcard"}', 'idn_a')`,
	)
	up, err := UpgradeIfRollbackSafe(ctx, older, testRelease)
	if err != nil || !up.Changed || up.From != 12 || up.To != 13 || up.CompatibleFrom != 11 {
		t.Fatalf("the upgrade: %+v, %v", up, err)
	}
	var version, compatible int64
	var stored string
	if err := older.Reader().QueryRowContext(ctx, "SELECT version, compatible_from FROM schema_version").Scan(&version, &compatible); err != nil {
		t.Fatal(err)
	}
	if version != 13 || compatible != 11 {
		t.Fatalf("recorded %d, compatible from %d", version, compatible)
	}
	if err := older.Reader().QueryRowContext(ctx, "SELECT destination FROM sync_targets WHERE id = 'snt_a'").Scan(&stored); err != nil {
		t.Fatal(err)
	}
	if stored != destination {
		t.Fatalf("the destination after the upgrade: %s", stored)
	}
}
