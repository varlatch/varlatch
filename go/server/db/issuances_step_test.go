// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build !g6fixture

package db

import (
	"context"
	"fmt"
	"path/filepath"
	"strings"
	"testing"

	"github.com/varlatch/varlatch/go/lib/storage"
	"github.com/varlatch/varlatch/go/server/db/schemadiff"
)

// What starts what schema versions 2 to 9 added to schema.sql: what comes
// before is the version before's schema (0.50.0-rc.1's is version 1, 0.50.0's
// version 2, 0.50.2's version 3; CI's G6 job checks against a tag's own
// file).
const (
	rc1Marker = "\n-- Certificate issuances for the public HTTPS name"
	v2Marker  = "\n-- Audit reads of the repair of Capabilities"
	v3Marker  = "\n-- Exercise-only credentials and tokens exchanged once"
	v4Marker  = "\n-- One-time codes given (ADR-0061)"
	v5Marker  = "\n-- OAuth connections"
	v6Marker  = "\n-- Entry links (ADR-0063)"
	// v7Marker is no section of its own: schema version 8 widened
	// approval_intents' operation CHECK in place (installation.upgrade,
	// ADR-0065), so schema 7 is everything before v8Marker with the CHECK as
	// it was.
	v7Marker = ""
	v8Marker = "\n-- Webhook URLs under the Organization KEK"
	v9Marker = "\n-- Root KEK versions (ADR-0066 Decision 1a)"
	// v10Marker is no section of its own either: schema version 11 widened
	// the four role CHECKs in place (the viewer role, ADR-0068), so schema
	// 10 is all of schema.sql with those CHECKs as they were.
	v10Marker = "\x00v10"
	// v11Marker starts schema version 12's section (invitation groups):
	// schema 11 is everything before it.
	v11Marker = "\n-- Invitation groups: Go only, schema version 12"
	// v12Marker is no section of its own: schema version 13 is a marker
	// that changes nothing in schema.sql, so schema 12 is schema 13.
	v12Marker = "\x00v12"
	// v13Marker starts schema version 14's section (moving an app in):
	// schema 13 is everything before it.
	v13Marker = "\n-- Moving an existing app in: Go only, schema version 14"
	// v14Marker starts schema version 15's section (import allowances),
	// which also widened approval_intents' operation CHECK in place: schema
	// 14 is everything before it with that CHECK as it was.
	v14Marker = "\n-- Import allowances: Go only, schema version 15"
	// v15Marker is no section of its own: schema version 16 widened
	// approval_intents' operation and close_reason CHECKs in place (handing
	// a move over), so schema 15 is all of schema.sql with those CHECKs as
	// they were.
	v15Marker = "\x00v15"
	// v16Marker starts schema version 17's section (notification URLs):
	// schema 16 is everything before it.
	v16Marker = "\n-- Personal notification URLs: Go only, schema version 17"
	// v17Marker starts schema version 18's section (remote renewal, whose
	// columns of credentials and installation are ALTER TABLE statements
	// there): schema 17 is everything before it.
	v17Marker = "\n-- Remote renewal: Go only, schema version 18"
	// v18Marker starts schema version 19's section (organization Root KEK
	// version and non-idle rotation state indexes): schema 18 is everything
	// before it.
	v18Marker = "\n-- Organization Root KEK version and non-idle rotation state indexes: Go only, schema version 19"
	// v19Marker starts schema version 20's section (remote renewal's
	// ML-DSA-65 keys): schema 19 is everything before it.
	v19Marker = "\n-- Remote renewal ML-DSA-65 keys: Go only, schema version 20"
	// v20Marker is no section of its own: schema version 21 widened
	// approval_intents' operation CHECK in place (approvals for Sync
	// Targets), so schema 20 is all of schema.sql with that CHECK as it was.
	v20Marker = "\x00v20"
	// v21Marker starts schema version 22's section (machine names): schema
	// 21 is everything before it.
	v21Marker = "\n-- Machine names: Go only, schema version 22"
	// v22Marker starts schema version 23's section (destination names).
	v22Marker = "\n-- Destination names: Go only, schema version 23"
	// v23Marker starts schema version 24's section (apps that ask for
	// values).
	v23Marker = "\n-- Apps that ask for values: Go only, schema version 24"
	// v24Marker starts schema version 25's section (remembered machines).
	v24Marker = "\n-- Remembered machines: Go only, schema version 25"
	// v25Marker starts schema version 26's section (phone notifications).
	v25Marker = "\n-- Phone notifications: Go only, schema version 26"
)

// The operation CHECK's end before schema version 8, from it, from schema
// version 15, from 16 and from 21; the close_reason CHECK's list before schema
// version 16 and from it.
const (
	approvalOpsV7  = "'audit_export.change', 'audit_export.remove')),"
	approvalOpsV8  = "'audit_export.change', 'audit_export.remove', 'installation.upgrade')),"
	approvalOpsV15 = "'audit_export.change', 'audit_export.remove', 'installation.upgrade', 'sync.import_allowance.create')),"
	approvalOpsV16 = "'audit_export.change', 'audit_export.remove', 'installation.upgrade', 'sync.import_allowance.create', 'sync.move.handover')),"
	approvalOpsV21 = "'audit_export.change', 'audit_export.remove', 'installation.upgrade', 'sync.import_allowance.create', 'sync.move.handover', 'sync.target.create', 'sync.target.repoint')),"
	closeV15       = "close_reason IN ('cancelled', 'reset', 'organization-deleted', 'frozen'))"
	closeV16       = "close_reason IN ('cancelled', 'reset', 'organization-deleted', 'frozen', 'invalidated'))"
)

// The role CHECKs' list before schema version 11 and from it.
const (
	rolesV10 = "IN ('admin', 'member'))"
	rolesV11 = "IN ('admin', 'member', 'viewer'))"
)

// schemaBefore is schema.sql as released before marker's section, with
// approval_intents' operation CHECK as it was before schema version 8 for
// every version before 8, and the role CHECKs as they were before schema
// version 11 for every version before 11.
func schemaBefore(t *testing.T, marker string) string {
	t.Helper()
	if marker == v12Marker {
		marker = v13Marker
	}
	if !strings.Contains(schemaSQL, approvalOpsV21) || !strings.Contains(schemaSQL, closeV16) {
		t.Fatal("schema.sql has no sync.target.repoint in approval_intents' operation CHECK, or no invalidated in its close_reason CHECK")
	}
	if n := strings.Count(schemaSQL, rolesV11); n != 4 {
		t.Fatalf("schema.sql has %d role CHECKs with viewer; want 4", n)
	}
	schemaV25, _, found := strings.Cut(schemaSQL, v25Marker)
	if !found {
		t.Fatalf("schema.sql has no section %q", v25Marker)
	}
	schemaV25 += "\n"
	if marker == v25Marker {
		return schemaV25
	}
	schemaV24, _, found := strings.Cut(schemaV25, v24Marker)
	if !found {
		t.Fatalf("schema.sql has no section %q", v24Marker)
	}
	schemaV24 += "\n"
	if marker == v24Marker {
		return schemaV24
	}
	schemaV23, _, found := strings.Cut(schemaV24, v23Marker)
	if !found {
		t.Fatalf("schema.sql has no section %q", v23Marker)
	}
	schemaV23 += "\n"
	if marker == v23Marker {
		return schemaV23
	}
	schemaV22, _, found := strings.Cut(schemaV23, v22Marker)
	if !found {
		t.Fatalf("schema.sql has no section %q", v22Marker)
	}
	schemaV22 += "\n"
	if marker == v22Marker {
		return schemaV22
	}
	schemaV21, _, found := strings.Cut(schemaV22, v21Marker)
	if !found {
		t.Fatalf("schema.sql has no section %q", v21Marker)
	}
	schemaV21 += "\n"
	if marker == v21Marker {
		return schemaV21
	}
	schemaV20 := strings.Replace(schemaV21, approvalOpsV21, approvalOpsV16, 1)
	if marker == v20Marker {
		return schemaV20
	}
	if marker == v15Marker {
		s := strings.Replace(schemaBefore(t, v16Marker), approvalOpsV16, approvalOpsV15, 1)
		return strings.Replace(s, closeV16, closeV15, 1)
	}
	cut := marker
	switch marker {
	case v7Marker:
		cut = v8Marker
	case v10Marker:
		cut = v11Marker
	}
	i := strings.Index(schemaV20, cut)
	if i < 0 {
		t.Fatalf("schema.sql has no section %q", cut)
	}
	s := schemaV20[:i] + "\n"
	if marker == v16Marker || marker == v17Marker || marker == v18Marker || marker == v19Marker {
		return s
	}
	s = strings.Replace(s, approvalOpsV16, approvalOpsV8, 1)
	s = strings.Replace(s, closeV16, closeV15, 1)
	if marker == v11Marker || marker == v13Marker || marker == v14Marker {
		return s
	}
	s = strings.ReplaceAll(s, rolesV11, rolesV10)
	if marker == v8Marker || marker == v9Marker || marker == v10Marker {
		return s
	}
	return strings.Replace(s, approvalOpsV8, approvalOpsV7, 1)
}

// schemaOf is the schema a database holds, as statements.
func schemaOf(t *testing.T, s *storage.DB) string {
	t.Helper()
	rows, err := s.Reader().QueryContext(context.Background(), "SELECT sql FROM sqlite_schema WHERE sql IS NOT NULL ORDER BY CASE type WHEN 'table' THEN 0 WHEN 'index' THEN 1 WHEN 'view' THEN 2 ELSE 3 END, rowid")
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var b strings.Builder
	for rows.Next() {
		var q string
		if err := rows.Scan(&q); err != nil {
			t.Fatal(err)
		}
		b.WriteString(q + ";\n")
	}
	return b.String()
}

// Schema version 2: a database 0.50.0-rc.1 made (schema 1) upgrades to the
// schema a new database gets, and the step only adds (a table and its
// index), so it is rollback-safe: compatible_from stays 1.
func TestRC1DatabaseUpgradesToVersion2(t *testing.T) {
	ctx := context.Background()
	older := openFile(t, filepath.Join(t.TempDir(), "rc1.db"))
	defer older.Close()
	rc1 := schemaBefore(t, rc1Marker)
	exec(t, older, rc1,
		"INSERT INTO schema_version (version, compatible_from, created_at, created_by_release, updated_at, updated_by_release) VALUES (1, 1, 1, '0.50.0-rc.1', 1, '0.50.0-rc.1')")
	up, err := Upgrade(ctx, older, testRelease)
	if err != nil || !up.Changed || up.From != 1 || up.To != SchemaVersion || up.CompatibleFrom != CompatibleFrom {
		t.Fatalf("%+v, %v", up, err)
	}
	changes, err := schemadiff.Diff(ctx, rc1, schemaBefore(t, v2Marker))
	if err != nil || schemadiff.Breaks(changes) || len(changes) != 2 {
		t.Fatalf("version 2's change: %v, %v", changes, err)
	}
	// The table takes rows once upgraded.
	exec(t, older, "INSERT INTO certificate_issuances (name, started_at) VALUES ('vault.varlatch.test', 1)")
}

// Schema version 3: the step from a database 0.50.0 made (schema 2) only adds
// three non-unique indexes, so it is rollback-safe: compatible_from stays 1.
// The upgrade itself is covered by TestEveryEarlierVersionUpgrades.
func TestV2DatabaseUpgradesToVersion3(t *testing.T) {
	ctx := context.Background()
	v2 := schemaBefore(t, v2Marker)
	changes, err := schemadiff.Diff(ctx, v2, schemaBefore(t, v3Marker))
	if err != nil || schemadiff.Breaks(changes) || len(changes) != 3 {
		t.Fatalf("version 3's change: %v, %v", changes, err)
	}
	for _, c := range changes {
		if c.Class != schemadiff.Additive || !strings.HasPrefix(c.Object, "index audit_events_") && c.Object != "index capabilities_live_idx" {
			t.Fatalf("version 3's change: %v", c)
		}
	}
}

// A database that reached any earlier schema version upgrades to this one,
// to the schema a new database gets, and every step is additive. Each step
// is one a database got when it reached its version: what a later version
// adds is a step of its own, never more of that one.
func TestEveryEarlierVersionUpgrades(t *testing.T) {
	ctx := context.Background()
	markers := []string{rc1Marker, v2Marker, v3Marker, v4Marker, v5Marker, v6Marker, v7Marker, v8Marker, v9Marker, v10Marker, v11Marker, v12Marker, v13Marker, v14Marker, v15Marker, v16Marker, v17Marker, v18Marker, v19Marker, v20Marker, v21Marker, v22Marker, v23Marker, v24Marker, v25Marker}
	if len(markers) != SchemaVersion-1 {
		t.Fatalf("%d markers for schema version %d", len(markers), SchemaVersion)
	}
	for i, marker := range markers {
		from, before, next := int64(i+1), schemaBefore(t, marker), schemaSQL
		if i+1 < len(markers) {
			next = schemaBefore(t, markers[i+1])
		}
		// Every step changes the schema, but the marker (schema version 13).
		if changes, err := schemadiff.Diff(ctx, before, next); err != nil || schemadiff.Breaks(changes) || (len(changes) == 0) != (marker == v12Marker) {
			t.Fatalf("version %d's change: %v, %v", from+1, changes, err)
		}
		older := openFile(t, filepath.Join(t.TempDir(), "older.db"))
		defer older.Close()
		exec(t, older, before, fmt.Sprintf("INSERT INTO schema_version (version, compatible_from, created_at, created_by_release, updated_at, updated_by_release) VALUES (%d, 1, 1, 'earlier', 1, 'earlier')", from))
		up, err := Upgrade(ctx, older, testRelease)
		if err != nil || !up.Changed || up.From != from || up.To != SchemaVersion || up.CompatibleFrom != CompatibleFrom {
			t.Fatalf("from %d: %+v, %v", from, up, err)
		}
		if changes, err := schemadiff.Diff(ctx, schemaOf(t, openDB(t)), schemaOf(t, older)); err != nil || len(changes) != 0 {
			t.Fatalf("from %d: the upgraded schema differs from a new one: %v, %v", from, changes, err)
		}
		// The new tables take rows, checked.
		key := strings.Repeat("0f", 32)
		exec(t, older, "INSERT INTO oidc_token_uses (token_key, used_at, expires_at) VALUES ('"+key+"', 1, 2)")
		exec(t, older, "SELECT url_envelope FROM webhooks")
		for _, bad := range []string{
			"INSERT INTO webhooks (id, organization_id, url, secret_envelope, cursor_occurred_at, url_envelope) VALUES ('whk', 'org_none', 'https://a.test', '{}', 1, 'not json')",
			"INSERT INTO oidc_token_uses (token_key, used_at, expires_at) VALUES ('" + key + "', 1, 2)",
			"INSERT INTO oidc_token_uses (token_key, used_at, expires_at) VALUES ('jti', 1, 2)",
			"INSERT INTO exercise_credentials (credential_id, oidc_binding_id) VALUES ('crd_none', 'oib_none')",
			"INSERT INTO one_time_codes_given (version_id, step) VALUES ('ver_none', 1)",
			"INSERT INTO oauth_connections (value_id, version_id, status) VALUES ('val_none', 'ver_none', 'connected')",
			"INSERT INTO entry_links (id, token_hash, organization_id, project_id, environment_id, item_name, accepts, replaces, restricted_to, requested_by, credential_id, created_at, expires_at) VALUES ('enl', '" + key + "', 'org_none', 'prj_none', 'env_none', 'A', 'value', 0, 'anyone', 'idn_none', 'crd_none', 1, 2)",
		} {
			if err := tryExec(older, bad); err == nil {
				t.Errorf("from %d: accepted: %s", from, bad)
			}
		}
	}
}
