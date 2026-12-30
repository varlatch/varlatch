// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build !g6fixture

package db

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/varlatch/varlatch/go/server/db/schemadiff"
)

// Schema version 18 adds remote renewal (ADR-0074): columns on credentials
// and installation, and the enrollment, request and challenge tables. It
// is not rollback-safe (compatible from 18): a varlatchd of schema 17
// ignores superseded_at, so it would accept again a source credential that
// a renewal replaced. On a version 17 database the image's start
// refuses it and changes nothing; `varlatchd admin schema upgrade` applies
// it, keeps every row, and the result is schema.sql.
func TestVersion18AddsRemoteRenewal(t *testing.T) {
	ctx := context.Background()
	if releaseSteps[16].To != 18 || releaseSteps[16].CompatibleFrom != 18 {
		t.Fatal("schema 18: want compatible from 18 only")
	}
	older := openFile(t, filepath.Join(t.TempDir(), "v17.db"))
	defer older.Close()
	exec(t, older, schemaBefore(t, v17Marker),
		"INSERT INTO schema_version (version, compatible_from, created_at, created_by_release, updated_at, updated_by_release) VALUES (17, 13, 1, 'test', 1, 'test')",
		"INSERT INTO identities (id, kind, name) VALUES ('idn_a', 'human', 'Alice')",
		"INSERT INTO credentials (id, identity_id, kind, token_hash, expires_at) VALUES ('crd_a', 'idn_a', 'cli', 'hash_a', 100)",
	)
	var nerr *NotRollbackSafeError
	if _, err := upgradeAsReleased(ctx, older, 18); !errors.As(err, &nerr) || nerr.Database != 17 || nerr.CompatibleFrom != 18 {
		t.Fatalf("UpgradeIfRollbackSafe from 17: %v", err)
	}
	if err := tryExec(older, "SELECT count(*) FROM renewal_requests"); err == nil {
		t.Fatal("the refused upgrade made renewal_requests")
	}
	up, err := upgrade(ctx, older, testRelease, releaseSteps[:17], 18, 18, false)
	if err != nil || !up.Changed || up.From != 17 || up.To != 18 || up.CompatibleFrom != 18 {
		t.Fatalf("schema 18's upgrade = %+v, %v", up, err)
	}
	if changes, err := schemadiff.Diff(ctx, schemaOf(t, newAt(t, v18Marker)), schemaOf(t, older)); err != nil || len(changes) != 0 {
		t.Fatalf("the upgraded schema differs from a new one: %v, %v", changes, err)
	}
	changes, err := schemadiff.Diff(ctx, schemaBefore(t, v17Marker), schemaBefore(t, v18Marker))
	if err != nil || schemadiff.Breaks(changes) {
		t.Fatalf("version 18's change breaks: %v, %v", changes, err)
	}
	var n int
	if err := older.Reader().QueryRowContext(ctx,
		"SELECT count(*) FROM credentials WHERE id = 'crd_a' AND renewal_key IS NULL AND chain_id IS NULL AND activated_at IS NULL").Scan(&n); err != nil || n != 1 {
		t.Fatalf("the credential row after the upgrade: %d, %v", n, err)
	}

	key := strings.Repeat("A", 43)
	hex := strings.Repeat("a", 64)
	exec(t, older,
		"INSERT INTO installation (id, kek_canary) VALUES ('inst_a', '{}')",
		"UPDATE credentials SET renewal_key = '"+key+"', chain_id = 'rch_a', chain_started_at = 1 WHERE id = 'crd_a'",
		"INSERT INTO renewal_enrollments (id, credential_id, identity_id, operation_id, body_hash, public_key, created_at, expires_at) VALUES ('rne_a', 'crd_a', 'idn_a', 'operation-id-0001', '"+hex+"', '"+key+"', 1, 2)",
		"INSERT INTO renewal_requests (id, source_credential_id, identity_id, chain_id, operation_id, body_hash, candidate_hash, estimate_expires_at, created_at, expires_at) VALUES ('rnr_a', 'crd_a', 'idn_a', 'rch_a', 'operation-id-0001', '"+hex+"', '"+hex+"', 3, 1, 2)",
	)
	for _, bad := range []string{
		"UPDATE credentials SET renewal_key = 'short' WHERE id = 'crd_a'",
		"UPDATE credentials SET renewal_key = '" + strings.Repeat("+", 43) + "' WHERE id = 'crd_a'",
		"UPDATE installation SET remote_renewal = 'sometimes'",
		"UPDATE installation SET remote_renewal_length = 1799",
		"UPDATE installation SET remote_renewal_chain_max_age = 2592001",
		"UPDATE installation SET remote_renewal_settings_version = 0",
		"UPDATE renewal_enrollments SET status = 'confirmed' WHERE id = 'rne_a'",
		"UPDATE renewal_enrollments SET status = 'gone', decided_at = 3 WHERE id = 'rne_a'",
		// One request per source and operation id; a candidate hash once.
		"INSERT INTO renewal_requests (id, source_credential_id, identity_id, chain_id, operation_id, body_hash, candidate_hash, estimate_expires_at, created_at, expires_at) VALUES ('rnr_b', 'crd_a', 'idn_a', 'rch_a', 'operation-id-0001', '" + hex + "', '" + strings.Repeat("b", 64) + "', 3, 1, 2)",
		"INSERT INTO renewal_requests (id, source_credential_id, identity_id, chain_id, operation_id, body_hash, candidate_hash, estimate_expires_at, created_at, expires_at) VALUES ('rnr_c', 'crd_a', 'idn_a', 'rch_a', 'operation-id-0002', '" + hex + "', '" + hex + "', 3, 1, 2)",
		// Decided needs decided_at; approved needs its new credential.
		"UPDATE renewal_requests SET status = 'denied' WHERE id = 'rnr_a'",
		"UPDATE renewal_requests SET status = 'approved', decided_at = 3 WHERE id = 'rnr_a'",
		"UPDATE renewal_requests SET status = 'lost', decided_at = 3 WHERE id = 'rnr_a'",
		"INSERT INTO renewal_challenges (id, kind, target_id, identity_id, auth_session_id, challenge, created_at, expires_at) VALUES ('rnc_a', 'approval', 'rnr_a', 'idn_a', 'ses_a', 'c1', 1, 2)",
	} {
		if err := tryExec(older, bad); err == nil {
			t.Errorf("accepted: %s", bad)
		}
	}
	if err := older.Reader().QueryRowContext(ctx, "SELECT count(*) FROM pragma_foreign_key_check").Scan(&n); err != nil || n != 0 {
		t.Fatalf("%d foreign key violations, %v", n, err)
	}
}

// Schema version 20 adds an enrollment's ML-DSA-65 key, rollback-safe: the
// enrollments of a schema 19 database keep none, and one holds nothing but
// the base64url of 1952 bytes.
func TestVersion20AddsMLDSA65KeysRollbackSafe(t *testing.T) {
	ctx := context.Background()
	older := openFile(t, filepath.Join(t.TempDir(), "v19.db"))
	defer older.Close()
	exec(t, older, schemaBefore(t, v19Marker),
		"INSERT INTO schema_version (version, compatible_from, created_at, created_by_release, updated_at, updated_by_release) VALUES (19, 18, 1, 'test', 1, 'test')",
		"INSERT INTO identities (id, kind, name) VALUES ('idn_a', 'human', 'Alice')",
		"INSERT INTO credentials (id, identity_id, kind, token_hash, expires_at) VALUES ('crd_a', 'idn_a', 'cli', 'hash_a', 100)",
		"INSERT INTO renewal_enrollments (id, credential_id, identity_id, operation_id, body_hash, public_key, created_at, expires_at) VALUES ('rne_a', 'crd_a', 'idn_a', 'operation-id-0001', '"+strings.Repeat("a", 64)+"', '"+strings.Repeat("A", 43)+"', 1, 2)",
	)
	up, err := UpgradeIfRollbackSafe(ctx, older, testRelease)
	if err != nil || !up.Changed || up.From != 19 || up.To != SchemaVersion || up.CompatibleFrom != 18 {
		t.Fatalf("UpgradeIfRollbackSafe from 19 = %+v, %v", up, err)
	}
	var n int
	if err := older.Reader().QueryRowContext(ctx, "SELECT count(*) FROM renewal_enrollments WHERE public_key_mldsa65 IS NULL").Scan(&n); err != nil || n != 1 {
		t.Fatalf("the enrollment after the upgrade: %d, %v", n, err)
	}
	exec(t, older, "UPDATE renewal_enrollments SET public_key_mldsa65 = '"+strings.Repeat("A", 2603)+"'")
	for _, bad := range []string{"", strings.Repeat("A", 2602), strings.Repeat("+", 2603)} {
		if err := tryExec(older, "UPDATE renewal_enrollments SET public_key_mldsa65 = '"+bad+"'"); err == nil {
			t.Errorf("accepted a key of %d characters", len(bad))
		}
	}
}

// The retention invariant (ADR-0074 Decision 2): no query deletes a
// credential or a renewal record, so nothing of a chain goes while any of
// its credentials is within its expiry plus the grace window.
func TestNoQueryDeletesCredentialsOrRenewals(t *testing.T) {
	files, err := filepath.Glob("queries/*.sql")
	if err != nil || len(files) == 0 {
		t.Fatalf("queries: %v", err)
	}
	deletes := regexp.MustCompile(`(?is)\bDELETE\s+FROM\s+(credentials|renewal_enrollments|renewal_requests|renewal_challenges)\b`)
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		if m := deletes.Find(b); m != nil {
			t.Errorf("%s: %s", f, m)
		}
	}
	// Nor does a trigger or a foreign key cascade into them.
	cascade := regexp.MustCompile(`(?is)CREATE TABLE (renewal_\w+|credentials) \((.*?)\n\)`)
	for _, m := range cascade.FindAllStringSubmatch(schemaSQL, -1) {
		if strings.Contains(strings.ToUpper(m[2]), "ON DELETE CASCADE") {
			t.Errorf("%s cascades a delete", m[1])
		}
	}
}

// Schema version 22 adds an enrollment's machine name, rollback-safe: the
// enrollments of a schema 21 database keep none.
func TestVersion22AddsMachineNamesRollbackSafe(t *testing.T) {
	ctx := context.Background()
	older := openFile(t, filepath.Join(t.TempDir(), "v21.db"))
	defer older.Close()
	exec(t, older, schemaBefore(t, v21Marker),
		"INSERT INTO schema_version (version, compatible_from, created_at, created_by_release, updated_at, updated_by_release) VALUES (21, 18, 1, 'test', 1, 'test')",
		"INSERT INTO identities (id, kind, name) VALUES ('idn_a', 'human', 'Alice')",
		"INSERT INTO credentials (id, identity_id, kind, token_hash, expires_at) VALUES ('crd_a', 'idn_a', 'cli', 'hash_a', 100)",
		"INSERT INTO renewal_enrollments (id, credential_id, identity_id, operation_id, body_hash, public_key, created_at, expires_at) VALUES ('rne_a', 'crd_a', 'idn_a', 'operation-id-0001', '"+strings.Repeat("a", 64)+"', '"+strings.Repeat("A", 43)+"', 1, 2)",
	)
	up, err := UpgradeIfRollbackSafe(ctx, older, testRelease)
	if err != nil || !up.Changed || up.From != 21 || up.To != SchemaVersion || up.CompatibleFrom != 18 {
		t.Fatalf("UpgradeIfRollbackSafe from 21 = %+v, %v", up, err)
	}
	var n int
	if err := older.Reader().QueryRowContext(ctx, "SELECT count(*) FROM renewal_enrollments WHERE machine_name IS NULL").Scan(&n); err != nil || n != 1 {
		t.Fatalf("the enrollment after the upgrade: %d, %v", n, err)
	}
	exec(t, older, "UPDATE renewal_enrollments SET machine_name = '"+strings.Repeat("é", 64)+"'")
	for _, bad := range []string{"", strings.Repeat("a", 65)} {
		if err := tryExec(older, "UPDATE renewal_enrollments SET machine_name = '"+bad+"'"); err == nil {
			t.Errorf("accepted a name of %d characters", len(bad))
		}
	}
}
