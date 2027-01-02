// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build !g6fixture

package db

import (
	"context"
	"path/filepath"
	"strings"
	"testing"

	"github.com/varlatch/varlatch/go/lib/release"
)

func TestRootKEKRotationSchemaVersionMatchesStep(t *testing.T) {
	found := false
	for _, s := range releaseSteps {
		if strings.Contains(s.SQL, "CREATE TABLE root_kek_versions") {
			found = true
			if s.To != release.RootKEKRotationSchemaVersion {
				t.Fatalf("root_kek_versions migration step To = %d, want release.RootKEKRotationSchemaVersion (%d)", s.To, release.RootKEKRotationSchemaVersion)
			}
		}
	}
	if !found {
		t.Fatal("root_kek_versions migration step not found in releaseSteps")
	}
}

// Schema version 10 (ADR-0066 Decision 1a): creates root_kek_versions and its
// partial unique index for at most one in-flight (pending or aborting) row,
// and seeds the installation's active version with its canary.
func TestVersion10SeedsRootKEKVersionsAndLimitsInFlight(t *testing.T) {
	ctx := context.Background()
	older := openFile(t, filepath.Join(t.TempDir(), "v9.db"))
	defer older.Close()

	exec(t, older, schemaBefore(t, v9Marker),
		"INSERT INTO schema_version (version, compatible_from, created_at, created_by_release, updated_at, updated_by_release) VALUES (9, 1, 1, '0.52.0', 1, '0.52.0')",
		`INSERT INTO installation (id, kek_canary, created_at, root_kek_version, key_rotation_state) VALUES ('inst_v9', '{"formatVersion":1}', 42000, 1, 'idle')`,
	)

	up, err := Upgrade(ctx, older, testRelease)
	if err != nil || !up.Changed || up.From != 9 || up.To != SchemaVersion || up.CompatibleFrom != CompatibleFrom {
		t.Fatalf("Upgrade = %+v, %v", up, err)
	}

	var ver, createdAt, activatedAt int64
	var canary, state string
	if err := older.Reader().QueryRowContext(ctx, "SELECT version, canary, state, created_at, activated_at FROM root_kek_versions").Scan(&ver, &canary, &state, &createdAt, &activatedAt); err != nil {
		t.Fatalf("seeded row missing: %v", err)
	}
	if ver != 1 || canary != `{"formatVersion":1}` || state != "active" || createdAt != 42000 || activatedAt != 42000 {
		t.Fatalf("seeded row = (%d, %q, %q, %d, %d)", ver, canary, state, createdAt, activatedAt)
	}

	// Partial unique index allows one pending row, and refuses a second pending or aborting row.
	exec(t, older, `INSERT INTO root_kek_versions (version, canary, state, created_at) VALUES (2, '{"formatVersion":1}', 'pending', 50000)`)
	if err := tryExec(older, `INSERT INTO root_kek_versions (version, canary, state, created_at) VALUES (3, '{"formatVersion":1}', 'pending', 51000)`); err == nil {
		t.Fatal("second pending row was accepted")
	}
	if err := tryExec(older, `INSERT INTO root_kek_versions (version, canary, state, created_at) VALUES (3, '{"formatVersion":1}', 'aborting', 51000)`); err == nil {
		t.Fatal("aborting row alongside pending row was accepted")
	}
	// Transitioning version 2 to aborting still blocks another pending row.
	exec(t, older, `UPDATE root_kek_versions SET state = 'aborting' WHERE version = 2`)
	if err := tryExec(older, `INSERT INTO root_kek_versions (version, canary, state, created_at) VALUES (3, '{"formatVersion":1}', 'pending', 52000)`); err == nil {
		t.Fatal("pending row alongside aborting row was accepted")
	}
	// Multiple retired rows are allowed.
	exec(t, older, `DELETE FROM root_kek_versions WHERE version = 2`)
	exec(t, older, `INSERT INTO root_kek_versions (version, canary, state, created_at, activated_at, retired_at) VALUES (2, '{"formatVersion":1}', 'retired', 50000, 50000, 60000)`)
	exec(t, older, `INSERT INTO root_kek_versions (version, canary, state, created_at, activated_at, retired_at) VALUES (3, '{"formatVersion":1}', 'retired', 55000, 55000, 65000)`)
}
