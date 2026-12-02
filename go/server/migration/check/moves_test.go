// SPDX-License-Identifier: AGPL-3.0-or-later

package check_test

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"github.com/varlatch/varlatch/go/lib/envelope"
	"github.com/varlatch/varlatch/go/server/migration/check"
)

// A move's sealed records are varlatchd's own classes: an import writes
// none, and a target holding one has each opened under its Organization's
// KEK with its context, counted; one sealed for another move fails at
// encryption-classes, naming its class and the move.
func TestMoveRecordsAreOpenedByTheClassesCheck(t *testing.T) {
	s := setUp(t)
	for _, c := range []string{envelope.PurposeSyncMoveStaged, envelope.PurposeSyncMoveSafety} {
		if !slices.Contains(check.TargetOnlyClassNames, c) || slices.Contains(check.ClassNames, c) {
			t.Errorf("%s is not a target-only class", c)
		}
	}
	db := openRO(t, s.db)
	var moves int
	var org, wrapped, project, connection, identity string
	err := db.QueryRow(`SELECT (SELECT count(*) FROM sync_moves), o.id, o.wrapped_org_kek, p.id, c.id, i.id
		FROM organizations o JOIN projects p ON p.organization_id = o.id JOIN platform_connections c ON c.organization_id = o.id
		JOIN identities i ON i.kind = 'human'
		WHERE o.wrapped_org_kek IS NOT NULL AND o.org_kek_destroyed_at IS NULL AND c.credential_kind = 'token'
		ORDER BY o.id, p.id, c.id, i.id LIMIT 1`).Scan(&moves, &org, &wrapped, &project, &connection, &identity)
	db.Close()
	if err != nil {
		t.Fatal(err)
	}
	if moves != 0 {
		t.Fatalf("an import wrote %d moves", moves)
	}
	var w envelope.Envelope
	if err := json.Unmarshal([]byte(wrapped), &w); err != nil {
		t.Fatal(err)
	}
	kek, err := envelope.UnwrapOrgKEK(s.source.RootKEK, w, org)
	if err != nil {
		t.Fatal(err)
	}
	const move, canonical = "smv_check", `["coolify","https://coolify.example","app"]`
	seal := func(purpose, moveID string) string {
		e, err := envelope.Seal(kek, []byte(`{"items":[]}`), envelope.SyncMoveContext(purpose, org, moveID, canonical))
		if err != nil {
			t.Fatal(err)
		}
		b, err := json.Marshal(e)
		if err != nil {
			t.Fatal(err)
		}
		return strings.ReplaceAll(string(b), "'", "''")
	}
	insert := func(staged string) string {
		return `INSERT INTO sync_moves (id, organization_id, project_id, environment_name, environment_tier, connection_id, connection_version,
			canonical_destination, app_uuid, coolify_version, created_by, created_at, expires_at, plan, binding, staged_ciphertext, safety_ciphertext, row_fingerprints)
			VALUES ('` + move + `', '` + org + `', '` + project + `', 'moved', 'production', '` + connection + `', 1, '` + canonical + `', 'app', '4.7.10', '` +
			identity + `', 1, 2, '{}', '{}', '` + staged + `', '` + seal(envelope.PurposeSyncMoveSafety, move) + `', '{}')`
	}
	baseline := run(t, s, copyDB(t, s), s.runKey).Result(check.Classes)
	if !baseline.Passed {
		t.Fatalf("the import's classes: %+v", baseline)
	}

	sealed := copyDB(t, s)
	damage(t, sealed, insert(seal(envelope.PurposeSyncMoveStaged, move)))
	got := run(t, s, sealed, s.runKey).Result(check.Classes)
	if !got.Passed || got.Checked != baseline.Checked+2 {
		t.Fatalf("a move's records: passed %v, checked %d (baseline %d)", got.Passed, got.Checked, baseline.Checked)
	}

	other := copyDB(t, s)
	damage(t, other, insert(seal(envelope.PurposeSyncMoveStaged, "smv_another")))
	rep := run(t, s, other, s.runKey)
	fs := failed(rep)[check.Classes]
	if len(fs) != 1 || fs[0].Class != envelope.PurposeSyncMoveStaged || !strings.Contains(fs[0].What, "does not open") || !strings.Contains(fs[0].What, move) {
		t.Fatalf("%+v\n%s", fs, rep.Text())
	}
}
