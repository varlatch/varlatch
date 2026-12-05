// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build !g6fixture

package db

import (
	"context"
	"path/filepath"
	"testing"

	"github.com/varlatch/varlatch/go/server/db/schemadiff"
)

// Schema version 17 adds notification_urls and notification_url_challenges:
// two new tables, so the step is rollback-safe (schema 18 after it is not:
// renewal_step_test.go). On a
// version 16 database (compatible from 13), the image's start applies it,
// every row is still there, and a varlatchd of schema 13 to 16 still opens
// it: it never reads or writes the new tables.
func TestVersion17AddsNotificationURLsRollbackSafe(t *testing.T) {
	ctx := context.Background()
	if releaseSteps[15].To != 17 || releaseSteps[15].CompatibleFrom != 13 {
		t.Fatal("schema 17 is not rollback-safe from 13")
	}
	older := openFile(t, filepath.Join(t.TempDir(), "v16.db"))
	defer older.Close()
	exec(t, older, schemaBefore(t, v16Marker),
		"INSERT INTO schema_version (version, compatible_from, created_at, created_by_release, updated_at, updated_by_release) VALUES (16, 13, 1, 'test', 1, 'test')",
		"INSERT INTO identities (id, kind, name) VALUES ('idn_a', 'human', 'Alice')",
	)
	if err := tryExec(older, "SELECT count(*) FROM notification_urls"); err == nil {
		t.Fatal("version 16 has notification_urls")
	}

	up, err := upgradeAsReleased(ctx, older, 17)
	if err != nil || !up.Changed || up.From != 16 || up.To != 17 || up.CompatibleFrom != 13 {
		t.Fatalf("schema 17's rollback-safe upgrade = %+v, %v", up, err)
	}
	if changes, err := schemadiff.Diff(ctx, schemaOf(t, newAt(t, v17Marker)), schemaOf(t, older)); err != nil || len(changes) != 0 {
		t.Fatalf("the upgraded schema differs from a new one: %v, %v", changes, err)
	}
	if changes, err := schemadiff.Diff(ctx, schemaBefore(t, v16Marker), schemaBefore(t, v17Marker)); err != nil || schemadiff.Breaks(changes) || len(changes) == 0 {
		t.Fatalf("version 17's change: %v, %v", changes, err)
	}
	count := func(q string) int {
		t.Helper()
		var n int
		if err := older.Reader().QueryRowContext(ctx, q).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	if count("SELECT count(*) FROM identities") != 1 {
		t.Fatal("identity rows lost")
	}
	if count("SELECT compatible_from FROM schema_version") > 13 {
		t.Fatal("schema 13's varlatchd would refuse it")
	}
	exec(t, older,
		`INSERT INTO notification_urls (identity_id, url_envelope, root_kek_version, created_at, updated_at) VALUES ('idn_a', '{}', 1, 1, 1)`,
		"INSERT INTO notification_url_challenges (id, identity_id, auth_session_id, url_hash, challenge, created_at, expires_at) VALUES ('nuc_a', 'idn_a', 'ses_a', 'h', 'c1', 1, 2)",
	)
	for _, bad := range []string{
		// One per person.
		`INSERT INTO notification_urls (identity_id, url_envelope, root_kek_version, created_at, updated_at) VALUES ('idn_a', '{}', 1, 1, 1)`,
		// Never a plaintext URL: the envelope is JSON.
		`UPDATE notification_urls SET url_envelope = 'https://example.com/topic' WHERE identity_id = 'idn_a'`,
		`UPDATE notification_urls SET root_kek_version = 0 WHERE identity_id = 'idn_a'`,
		`INSERT INTO notification_urls (identity_id, url_envelope, root_kek_version, created_at, updated_at) VALUES ('idn_nobody', '{}', 1, 1, 1)`,
		// One use of one challenge.
		"INSERT INTO notification_url_challenges (id, identity_id, auth_session_id, url_hash, challenge, created_at, expires_at) VALUES ('nuc_b', 'idn_a', 'ses_a', 'h', 'c1', 1, 2)",
		"INSERT INTO notification_url_challenges (id, identity_id, auth_session_id, url_hash, challenge, created_at, expires_at) VALUES ('nuc_c', 'idn_a', 'ses_a', 'h', 'c2', 2, 2)",
		"INSERT INTO notification_url_challenges (id, identity_id, auth_session_id, url_hash, challenge, created_at, expires_at) VALUES ('nuc_d', 'idn_a', '', 'h', 'c3', 1, 2)",
	} {
		if err := tryExec(older, bad); err == nil {
			t.Errorf("accepted: %s", bad)
		}
	}
	if n := count("SELECT count(*) FROM pragma_foreign_key_check"); n != 0 {
		t.Fatalf("%d foreign key violations", n)
	}
}
