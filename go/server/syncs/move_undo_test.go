// SPDX-License-Identifier: AGPL-3.0-or-later

package syncs_test

import (
	"context"
	"encoding/json"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/varlatch/varlatch/go/server/auth"
	"github.com/varlatch/varlatch/go/server/db/query"
	"github.com/varlatch/varlatch/go/server/jsvalue"
	"github.com/varlatch/varlatch/go/server/syncs"
	"github.com/varlatch/varlatch/go/server/values"
	"github.com/varlatch/varlatch/go/server/write"
)

// Undoing a handed-over move, removing the environment it created, and
// discarding a move before its handover: all local, none sends a request
// to Coolify. And the sync loop's sweep of expired records, and of records
// of deleted Projects or environments.

// handed is a move handed over on one of the two paths, with its
// environment and Target.
type handedMove struct {
	movePath
	envID, targetID string
	imported        map[string]string
}

func handed(t *testing.T, member bool) handedMove {
	t.Helper()
	m := planned(t, member)
	approval := m.askHandover(t)
	out, err := m.wd.handover(m.planner, m.moveID, &approval)
	if err != nil {
		t.Fatal(err)
	}
	h := handedMove{movePath: m}
	env, _ := out.Get("environmentId")
	target, _ := out.Get("targetId")
	h.envID, h.targetID = env.(string), target.(string)
	var imported string
	if err := m.wd.store.Reader().QueryRow(`SELECT imported_versions FROM sync_moves WHERE id = ?`, m.moveID).Scan(&imported); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal([]byte(imported), &h.imported); err != nil {
		t.Fatal(err)
	}
	m.f.forget()
	return h
}

func (h handedMove) names() []string {
	var names []string
	for n := range h.imported {
		names = append(names, n)
	}
	slices.Sort(names)
	return names
}

func (wd *world) undo(p *auth.Principal, moveID string) (jsvalue.Object, error) {
	out, _, err := wd.s.UndoMove(context.Background(), syncs.Request{Principal: p, RequestID: "req_u"}, wd.org, moveProject, moveID)
	return out, err
}

func (wd *world) removeEnvironment(p *auth.Principal, moveID string) error {
	_, err := wd.s.RemoveMoveEnvironment(context.Background(), syncs.Request{Principal: p, RequestID: "req_r"}, wd.org, moveProject, moveID)
	return err
}

func (wd *world) discard(p *auth.Principal, moveID string) (jsvalue.Object, error) {
	out, _, err := wd.s.DiscardMove(context.Background(), syncs.Request{Principal: p, RequestID: "req_d"}, wd.org, moveProject, moveID)
	return out, err
}

// setValue writes item in the environment as Alice, an ordinary write.
func (wd *world) setValue(t *testing.T, envID, item, value string) {
	t.Helper()
	ctx := context.Background()
	q := query.New(wd.store.Reader())
	p, err := q.LiveProject(ctx, query.LiveProjectParams{OrganizationID: wd.org.ID, SlugOrID: moveProject})
	if err != nil {
		t.Fatal(err)
	}
	e, err := q.LiveEnvironment(ctx, query.LiveEnvironmentParams{ProjectID: moveProject, NameOrID: envID})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := values.SetValue(ctx, wd.w, wd.s.RootKEK, alice, values.Target{OrganizationID: wd.org.ID, Project: p, Env: e}, item,
		values.SetInput{Value: value}, write.Claim{}, time.Now); err != nil {
		t.Fatalf("%s: %v", item, err)
	}
}

// undoReport is an Undo's items by name: [value, attempts, lastOutcome].
func undoReport(t *testing.T, out jsvalue.Object) map[string][3]any {
	t.Helper()
	items, _ := out.Get("items")
	got := map[string][3]any{}
	for _, it := range items.([]any) {
		o := it.(jsvalue.Object)
		name, _ := o.Get("name")
		value, _ := o.Get("value")
		attempts, _ := o.Get("attempts")
		last, _ := o.Get("lastOutcome")
		got[name.(string)] = [3]any{value, attempts, last}
	}
	return got
}

// leakFree checks nothing in the texts holds a value Coolify held, a row
// fingerprint, a ledger fingerprint or Coolify's own text.
func leakFree(t *testing.T, wd *world, texts ...string) {
	t.Helper()
	leaks := []string{secretOne, "s3cr3t-two", "preview-copy", "coolify-test-token", "u-API_KEY", `"is_literal"`, "edited-in-varlatch"}
	for _, q := range []string{`SELECT fingerprint FROM sync_ledger WHERE fingerprint IS NOT NULL`,
		`SELECT j.value FROM sync_moves m, json_each(m.row_fingerprints) j WHERE m.row_fingerprints IS NOT NULL`} {
		rows, err := wd.store.Reader().Query(q)
		if err != nil {
			t.Fatal(err)
		}
		for rows.Next() {
			var fp string
			if err := rows.Scan(&fp); err != nil {
				t.Fatal(err)
			}
			leaks = append(leaks, fp)
		}
		rows.Close()
	}
	rows, err := wd.store.Reader().Query(`SELECT coalesce(metadata, '') || coalesce(resource, '') FROM audit_events`)
	if err != nil {
		t.Fatal(err)
	}
	for rows.Next() {
		var s string
		if err := rows.Scan(&s); err != nil {
			t.Fatal(err)
		}
		texts = append(texts, s)
	}
	rows.Close()
	for _, text := range texts {
		for _, leak := range leaks {
			if strings.Contains(text, leak) {
				t.Fatalf("%q in %s", leak, text)
			}
		}
	}
}

func TestUndoOnBothPaths(t *testing.T) {
	for name, member := range map[string]bool{"an admin's move": false, "a member's delegated Undo": true} {
		t.Run(name, func(t *testing.T) {
			h := handed(t, member)
			wd, f := h.wd, h.f
			undoer := alice
			if member {
				undoer = carol
			}
			// An item edited in Varlatch after the handover is kept.
			wd.setValue(t, h.envID, "API_KEY", "edited-in-varlatch")
			out, err := wd.undo(undoer, h.moveID)
			if err != nil {
				t.Fatal(err)
			}
			if got := f.requests(); len(got) != 0 {
				t.Fatalf("Undo sent %v", got)
			}
			move, _ := out.Get("move")
			if state, _ := move.(jsvalue.Object).Get("state"); state != "undone" {
				t.Fatalf("answer %s", jsvalue.Stringify(out))
			}
			report := undoReport(t, out)
			for _, n := range h.names() {
				want := [3]any{"removed", 0, nil}
				if n == "API_KEY" {
					want[0] = "kept"
				}
				if report[n] != want {
					t.Errorf("%s: %v, want %v", n, report[n], want)
				}
			}
			if len(report) != len(h.imported) {
				t.Errorf("report %v", report)
			}
			if removable, _ := out.Get("environmentRemovable"); removable != false {
				t.Error("an environment with a kept item is offered for removal")
			}
			// The Target is revoked, the kept item is live, the others are
			// deleted; the move is undone at a new version.
			if n := wd.count(`SELECT count(*) FROM sync_targets WHERE id = ? AND revoked_at IS NOT NULL`, h.targetID); n != 1 {
				t.Fatal("the Target is not revoked")
			}
			if n := wd.count(`SELECT count(*) FROM env_values WHERE environment_id = ? AND deleted_at IS NULL`, h.envID); n != 1 {
				t.Fatalf("%d live values", n)
			}
			if state, version := h.state(t); state != "undone" || version != 3 {
				t.Fatalf("move %s at %d", state, version)
			}
			want := []string{"sync.target_revoked", "sync.move_undone"}
			if got := auditTypes(t, wd, "sync.%"); !slices.Equal(got[len(got)-2:], want) {
				t.Fatalf("audit %v", got)
			}
			if n := wd.count(`SELECT count(*) FROM audit_events WHERE event_type = 'value.deleted' AND json_extract(metadata, '$.moveId') = ?`, h.moveID); n != len(h.imported)-1 {
				t.Fatalf("%d value.deleted", n)
			}
			var md string
			if err := wd.store.Reader().QueryRow(`SELECT metadata FROM audit_events WHERE event_type = 'sync.move_undone'`).Scan(&md); err != nil {
				t.Fatal(err)
			}
			if !strings.Contains(md, `"keptNames":"API_KEY"`) || !strings.Contains(md, `"delegated":`+map[bool]string{true: "true", false: "false"}[member]) {
				t.Fatalf("sync.move_undone %s", md)
			}
			leakFree(t, wd, string(jsvalue.Stringify(out)))

			// Undone, the move is not undone again, nor discarded.
			if _, err := wd.undo(undoer, h.moveID); code(err) != "STATE_CHANGED" || detail(err, "reason") != "move-not-adopted" {
				t.Fatalf("again: %v", err)
			}
			if _, err := wd.discard(undoer, h.moveID); code(err) != "STATE_CHANGED" || detail(err, "reason") != "move-not-discardable" {
				t.Fatalf("discard: %v", err)
			}
			// The environment holds the kept item: kept. Once it is deleted
			// the environment holds nothing else, and is removed.
			if err := wd.removeEnvironment(undoer, h.moveID); code(err) != "STATE_CHANGED" || detail(err, "holds") != "values" {
				t.Fatalf("removal with a kept item: %v", err)
			}
			wd.exec(`UPDATE env_values SET deleted_at = 1, current_version_id = NULL WHERE environment_id = ? AND item_name = 'API_KEY'`, h.envID)
			if err := wd.removeEnvironment(undoer, h.moveID); err != nil {
				t.Fatal(err)
			}
			if n := wd.count(`SELECT count(*) FROM environments WHERE id = ? AND deleted_at IS NOT NULL`, h.envID); n != 1 {
				t.Fatal("the environment is not removed")
			}
			if got := f.requests(); len(got) != 0 {
				t.Fatalf("the removal sent %v", got)
			}
			// Its environment removed, the move is no longer read.
			if _, err := syncs.GetMove(context.Background(), wd.store.Reader(), wd.org.ID, moveProject, h.moveID, time.Now().UnixMicro()); code(err) != "RESOURCE_NOT_FOUND" {
				t.Fatalf("read after removal: %v", err)
			}
		})
	}
}

// An item edited between the revoking job and its own job is kept.
func TestAnItemEditedDuringUndoIsKept(t *testing.T) {
	h := handed(t, false)
	defer syncs.SetBeforeUndoItems(func() { h.wd.setValue(t, h.envID, "TEMPLATE", "edited-in-varlatch") })()
	out, err := h.wd.undo(alice, h.moveID)
	if err != nil {
		t.Fatal(err)
	}
	if got := undoReport(t, out)["TEMPLATE"]; got[0] != "kept" {
		t.Fatalf("TEMPLATE %v", got)
	}
	if n := h.wd.count(`SELECT count(*) FROM env_values WHERE environment_id = ? AND item_name = 'TEMPLATE' AND deleted_at IS NULL`, h.envID); n != 1 {
		t.Fatal("TEMPLATE was deleted")
	}
}

// The report: per name, the push attempts since the handover and the last
// outcome the ledger confirmed after them.
func TestUndoReportsConfirmedAndFailedPushes(t *testing.T) {
	h := handed(t, false)
	wd, f := h.wd, h.f
	ctx := context.Background()
	// A Varlatch edit that is pushed and confirmed.
	wd.setValue(t, h.envID, "TEMPLATE", "pushed-from-varlatch")
	wd.s.RunOnce(ctx, syncs.RunOptions{})
	// One whose push fails.
	path := "/api/v1/applications/" + moveApp + "/envs"
	f.mu.Lock()
	f.status["PATCH "+path] = []int{500, 500, 500, 500}
	f.mu.Unlock()
	wd.setValue(t, h.envID, "BUILD_ONLY", "fails-to-push")
	wd.s.RunOnce(ctx, syncs.RunOptions{})
	var states []string
	rows, err := wd.store.Reader().Query(`SELECT dest_name || '=' || state FROM sync_ledger WHERE target_id = ? AND dest_name IN ('TEMPLATE', 'BUILD_ONLY') ORDER BY dest_name`, h.targetID)
	if err != nil {
		t.Fatal(err)
	}
	for rows.Next() {
		var s string
		_ = rows.Scan(&s)
		states = append(states, s)
	}
	rows.Close()
	if !slices.Equal(states, []string{"BUILD_ONLY=failed-write", "TEMPLATE=written"}) {
		t.Fatalf("ledger %v (requests %v)", states, f.requests())
	}
	f.forget()
	out, err := wd.undo(alice, h.moveID)
	if err != nil {
		t.Fatal(err)
	}
	if got := f.requests(); len(got) != 0 {
		t.Fatalf("Undo sent %v", got)
	}
	report := undoReport(t, out)
	if got := report["TEMPLATE"]; got[0] != "kept" || got[1] != 1 || got[2] != "confirmed" {
		t.Errorf("TEMPLATE %v", got)
	}
	if got := report["BUILD_ONLY"]; got[0] != "kept" || got[1] != 1 || got[2] != "failed" {
		t.Errorf("BUILD_ONLY %v", got)
	}
	if got := report["API_KEY"]; got != [3]any{"removed", 0, nil} {
		t.Errorf("API_KEY %v", got)
	}
	leakFree(t, wd, string(jsvalue.Stringify(out)))
}

// A push in flight when Undo revokes the Target is fenced: it records
// nothing more, and the report says its outcome is unknown.
func TestUndoFencesAPushInFlight(t *testing.T) {
	h := handed(t, false)
	wd, f := h.wd, h.f
	ctx := context.Background()
	wd.setValue(t, h.envID, "TEMPLATE", "in-flight")
	f.mu.Lock()
	f.block, f.reached, f.blockMethod = make(chan struct{}), make(chan struct{}, 1), "PATCH"
	f.mu.Unlock()
	done := make(chan struct{})
	go func() {
		wd.s.RunOnce(ctx, syncs.RunOptions{})
		close(done)
	}()
	<-f.reached
	before := f.requests()
	out, err := wd.undo(alice, h.moveID)
	if err != nil {
		t.Fatal(err)
	}
	if got := f.requests(); !slices.Equal(got, before) {
		t.Fatalf("Undo sent %v", got[len(before):])
	}
	if got := undoReport(t, out)["TEMPLATE"]; got[0] != "kept" || got[1] != 1 || got[2] != "unknown" {
		t.Fatalf("TEMPLATE %v", got)
	}
	close(f.block)
	<-done
	// Fenced: the PATCH was the run's last request, and its outcome is not
	// recorded.
	if got := f.requests(); len(got) != len(before) {
		t.Fatalf("the fenced run sent %v", got[len(before):])
	}
	if n := wd.count(`SELECT count(*) FROM sync_ledger WHERE target_id = ? AND dest_name = 'TEMPLATE' AND state = 'intent-write'`, h.targetID); n != 1 {
		t.Fatal("the fenced run recorded an outcome")
	}
	if n := wd.count(`SELECT count(*) FROM audit_events WHERE event_type = 'sync.push_result' AND json_extract(resource, '$.targetId') = ?`, h.targetID); n != 0 {
		t.Fatal("the fenced run recorded a result")
	}
}

// Delegated Undo: only the member who made the move, while they hold
// config.sync.import, and while the Target is still the move's (a pause
// aside); an admin undoes any move.
func TestDelegatedUndoLimits(t *testing.T) {
	h := handed(t, true)
	wd := h.wd
	wd.exec(`INSERT INTO identities (id, kind, name) VALUES ('idn_d', 'human', 'Dave')`)
	wd.exec(`INSERT INTO org_memberships (organization_id, identity_id, role) VALUES (?, 'idn_d', 'member')`, wd.org.ID)
	wd.exec(`INSERT INTO credentials (id, identity_id, kind, token_hash) VALUES ('crd_d', 'idn_d', 'cli', 'h_d')`)
	wd.grant("grt_import_d", "idn_d", projectScope, `["config.sync.import"]`)
	dave := person("idn_d", "crd_d")
	if _, err := wd.undo(dave, h.moveID); code(err) != "PERMISSION_DENIED" {
		t.Fatalf("another member: %v", err)
	}
	// A changed Target: refused, in the revoking job, with nothing written.
	for _, change := range []string{`redeploy = 1`, `remove_orphans = 1`, `mapping = '{"kind":"explicit","items":[{"name":"API_KEY","secretAffirmed":true}]}'`,
		`destination = '{"applicationUuid":"` + moveApp + `"}'`} {
		var saved [4]any
		if err := wd.store.Reader().QueryRow(`SELECT redeploy, remove_orphans, mapping, destination FROM sync_targets WHERE id = ?`, h.targetID).
			Scan(&saved[0], &saved[1], &saved[2], &saved[3]); err != nil {
			t.Fatal(err)
		}
		wd.exec(`UPDATE sync_targets SET `+change+` WHERE id = ?`, h.targetID)
		if _, err := wd.undo(carol, h.moveID); code(err) != "PERMISSION_DENIED" || detail(err, "reason") != "target-changed" {
			t.Fatalf("%s: %v", change, err)
		}
		if n := wd.count(`SELECT count(*) FROM sync_targets WHERE id = ? AND revoked_at IS NULL`, h.targetID); n != 1 {
			t.Fatalf("%s: revoked", change)
		}
		wd.exec(`UPDATE sync_targets SET redeploy = ?, remove_orphans = ?, mapping = ?, destination = ? WHERE id = ?`, saved[0], saved[1], saved[2], saved[3], h.targetID)
	}
	// Without the import action: refused.
	wd.exec(`DELETE FROM grants WHERE id = 'grt_import'`)
	if _, err := wd.undo(carol, h.moveID); code(err) != "PERMISSION_DENIED" {
		t.Fatalf("without the action: %v", err)
	}
	wd.importer2()
	// Paused, the Target is still the move's.
	if _, _, err := wd.s.SetTargetState(context.Background(), syncs.Request{Principal: alice, RequestID: "req_p"}, wd.org, h.targetID, syncs.Pause); err != nil {
		t.Fatal(err)
	}
	if _, err := wd.undo(carol, h.moveID); err != nil {
		t.Fatalf("after a pause: %v", err)
	}
	if state, _ := h.state(t); state != "undone" {
		t.Fatal(state)
	}
}

func (wd *world) importer2() {
	wd.grant("grt_import2", "idn_c", projectScope, `["config.sync.import"]`)
}

// An admin undoes a member's move even when its Target changed.
func TestAnAdminUndoesAChangedTarget(t *testing.T) {
	h := handed(t, true)
	h.wd.exec(`UPDATE sync_targets SET redeploy = 1 WHERE id = ?`, h.targetID)
	if _, err := h.wd.undo(carol, h.moveID); detail(err, "reason") != "target-changed" {
		t.Fatalf("the member: %v", err)
	}
	if _, err := h.wd.undo(alice, h.moveID); err != nil {
		t.Fatal(err)
	}
}

// The environment is removed only when, in the removing job, it holds
// nothing but what the move wrote.
func TestTheEnvironmentRemovalChecksInItsJob(t *testing.T) {
	h := handed(t, false)
	wd := h.wd
	if err := wd.removeEnvironment(alice, h.moveID); code(err) != "STATE_CHANGED" || detail(err, "reason") != "move-not-undone" {
		t.Fatalf("before Undo: %v", err)
	}
	out, err := wd.undo(alice, h.moveID)
	if err != nil {
		t.Fatal(err)
	}
	if removable, _ := out.Get("environmentRemovable"); removable != true {
		t.Fatalf("not offered: %s", jsvalue.Stringify(out))
	}
	kept := func(t *testing.T) {
		t.Helper()
		if n := wd.count(`SELECT count(*) FROM environments WHERE id = ? AND deleted_at IS NULL`, h.envID); n != 1 {
			t.Fatal("the environment was removed")
		}
	}
	// A value written between the offer and the removal.
	wd.setValue(t, h.envID, "NEW_ITEM", "x")
	if err := wd.removeEnvironment(alice, h.moveID); detail(err, "holds") != "values" {
		t.Fatalf("a value since the offer: %v", err)
	}
	kept(t)
	wd.exec(`UPDATE env_values SET deleted_at = 1, current_version_id = NULL WHERE environment_id = ? AND item_name = 'NEW_ITEM'`, h.envID)
	// A value racing the removal: written after its first check, before
	// its job.
	restore := syncs.SetBeforeEnvironmentRemoval(func() { wd.setValue(t, h.envID, "RACING", "x") })
	if err := wd.removeEnvironment(alice, h.moveID); detail(err, "holds") != "values" {
		t.Fatalf("a racing value: %v", err)
	}
	restore()
	kept(t)
	wd.exec(`UPDATE env_values SET deleted_at = 1, current_version_id = NULL WHERE environment_id = ? AND item_name = 'RACING'`, h.envID)
	// A derived environment.
	wd.exec(`INSERT INTO environments (id, project_id, name, kind, tier, parent_environment_id) VALUES ('env_child', ?, 'production/preview-1', 'preview', 'production', ?)`, moveProject, h.envID)
	if err := wd.removeEnvironment(alice, h.moveID); detail(err, "holds") != "derived-environments" {
		t.Fatalf("a derived environment: %v", err)
	}
	wd.exec(`UPDATE environments SET deleted_at = 1 WHERE id = 'env_child'`)
	// Another Target.
	wd.exec(`INSERT INTO sync_targets (id, organization_id, project_id, environment_id, connection_id, destination, canonical_destination, mapping, remove_orphans, redeploy, created_at)
		SELECT 'tgt_other', organization_id, project_id, environment_id, connection_id, destination, 'other', mapping, 0, 0, 1 FROM sync_targets WHERE id = ?`, h.targetID)
	if err := wd.removeEnvironment(alice, h.moveID); detail(err, "holds") != "targets" {
		t.Fatalf("another Target: %v", err)
	}
	wd.exec(`DELETE FROM sync_targets WHERE id = 'tgt_other'`)
	// Without project.manage, an admin's removal is refused.
	if err := wd.removeEnvironment(bob, h.moveID); code(err) != "PERMISSION_DENIED" {
		t.Fatalf("bob: %v", err)
	}
	if err := wd.removeEnvironment(alice, h.moveID); err != nil {
		t.Fatal(err)
	}
	if n := wd.count(`SELECT count(*) FROM audit_events WHERE event_type = 'environment.deleted' AND json_extract(resource, '$.environmentId') = ?`, h.envID); n != 1 {
		t.Fatal("no environment.deleted")
	}
	if got := h.f.requests(); len(got) != 0 {
		t.Fatalf("sent %v", got)
	}
}

func TestDiscard(t *testing.T) {
	t.Run("staged", func(t *testing.T) {
		m := planned(t, false)
		wd := m.wd
		approval := m.askHandover(t)
		if _, err := wd.discard(bob, m.moveID); code(err) != "PERMISSION_DENIED" {
			t.Fatalf("bob: %v", err)
		}
		out, err := wd.discard(alice, m.moveID)
		if err != nil {
			t.Fatal(err)
		}
		if state, _ := out.Get("state"); state != "discarded" {
			t.Fatalf("answer %s", jsvalue.Stringify(out))
		}
		if n := wd.count(`SELECT count(*) FROM sync_moves WHERE id = ? AND staged_ciphertext IS NULL AND safety_ciphertext IS NOT NULL AND version = 2`, m.moveID); n != 1 {
			t.Fatal("the staged values are kept")
		}
		if n := wd.count(`SELECT count(*) FROM audit_events WHERE event_type = 'sync.move_discarded' AND json_extract(metadata, '$.previousState') = 'staged'`); n != 1 {
			t.Fatal("no sync.move_discarded")
		}
		// Discarded, the move is not handed over, whatever approval it had.
		if _, err := wd.handover(m.planner, m.moveID, &approval); code(err) != "STATE_CHANGED" {
			t.Fatalf("handover after discard: %v", err)
		}
		if _, err := wd.discard(alice, m.moveID); detail(err, "reason") != "move-not-discardable" {
			t.Fatalf("again: %v", err)
		}
		if got := m.f.requests(); len(got) != 0 {
			t.Fatalf("sent %v", got)
		}
		m.wd.nothingElse(t)
		leakFree(t, wd, string(jsvalue.Stringify(out)))
	})
	t.Run("invalidated", func(t *testing.T) {
		m := planned(t, false)
		wd, f := m.wd, m.f
		approval := m.askHandover(t)
		f.mu.Lock()
		f.envs = strings.Replace(f.envs, secretOne, secretOne+"-changed", 1)
		f.mu.Unlock()
		if _, err := wd.handover(m.planner, m.moveID, &approval); code(err) != "MOVE_CHANGED" {
			t.Fatalf("handover: %v", err)
		}
		f.forget()
		if _, err := wd.discard(alice, m.moveID); err != nil {
			t.Fatal(err)
		}
		if n := wd.count(`SELECT count(*) FROM audit_events WHERE event_type = 'sync.move_discarded' AND json_extract(metadata, '$.invalidReason') = 'rows-changed'`); n != 1 {
			t.Fatal("no sync.move_discarded with the reason")
		}
		if got := f.requests(); len(got) != 0 {
			t.Fatalf("sent %v", got)
		}
	})
	t.Run("a member's move", func(t *testing.T) {
		m := planned(t, true)
		if _, err := m.wd.discard(bob, m.moveID); code(err) != "PERMISSION_DENIED" {
			t.Fatalf("bob: %v", err)
		}
		if _, err := m.wd.discard(carol, m.moveID); err != nil {
			t.Fatal(err)
		}
	})
	t.Run("after the handover", func(t *testing.T) {
		h := handed(t, false)
		if _, err := h.wd.discard(alice, h.moveID); detail(err, "reason") != "move-not-discardable" {
			t.Fatalf("discard: %v", err)
		}
	})
}

// The sweep, with a clock the test moves: nothing before 30 days; then
// expired records marked and removed, unused allowances recorded expired,
// the moved environment and Target left as they are.
func TestTheSweepExpiresAndRemoves(t *testing.T) {
	wd, f, connectionID := newAllowanceWorld(t)
	ctx := context.Background()
	now := time.Now()
	clock := now
	wd.s.Now = func() time.Time { return clock }
	wd.importer()
	_, open := wd.allow(t, allowanceInput(connectionID, "staging", "staging"))
	staged, err := wd.plan("alice", connectionID)
	if err != nil {
		t.Fatal(err)
	}
	stagedID, _ := staged.Get("id")
	_, used := wd.allow(t, allowanceInput(connectionID, "production", "production"))
	out, err := wd.planBy(carol, used)
	if err != nil {
		t.Fatal(err)
	}
	movedID, _ := out.Get("id")
	m := movePath{wd: wd, f: f, moveID: movedID.(string), planner: carolBrowser}
	approval := m.askHandover(t)
	adopted, err := wd.handover(carolBrowser, m.moveID, &approval)
	if err != nil {
		t.Fatal(err)
	}
	envID, _ := adopted.Get("environmentId")
	targetID, _ := adopted.Get("targetId")
	// The first run: the trigger scan past the handover's events, nothing
	// sent.
	wd.s.RunOnce(ctx, syncs.RunOptions{})
	f.forget()

	counts := func() (moves, allowances int) {
		return wd.count(`SELECT count(*) FROM sync_moves`), wd.count(`SELECT count(*) FROM sync_import_allowances`)
	}
	clock = now.Add(29 * 24 * time.Hour)
	if err := wd.s.SweepMoves(ctx); err != nil {
		t.Fatal(err)
	}
	if moves, allowances := counts(); moves != 2 || allowances != 2 {
		t.Fatalf("before 30 days: %d moves, %d allowances", moves, allowances)
	}
	targetRow := func() string {
		var row string
		if err := wd.store.Reader().QueryRow(`SELECT needs_sync || ':' || coalesce(next_attempt_at, '') || ':' || version || ':' || generation FROM sync_targets WHERE id = ?`, targetID).Scan(&row); err != nil {
			t.Fatal(err)
		}
		return row
	}
	beforeSweep := targetRow()
	clock = now.Add(30*24*time.Hour + time.Minute)
	// Every read refuses the expired records already.
	if _, err := syncs.GetMove(ctx, wd.store.Reader(), wd.org.ID, moveProject, stagedID.(string), clock.UnixMicro()); code(err) != "RESOURCE_NOT_FOUND" {
		t.Fatalf("an expired record read: %v", err)
	}
	if err := wd.s.SweepMoves(ctx); err != nil {
		t.Fatal(err)
	}
	if moves, allowances := counts(); moves != 0 || allowances != 0 {
		t.Fatalf("after 30 days: %d moves, %d allowances", moves, allowances)
	}
	expired := map[string]string{}
	rows, err := wd.store.Reader().Query(`SELECT json_extract(resource, '$.moveId'), json_extract(metadata, '$.previousState') FROM audit_events WHERE event_type = 'sync.move_expired'`)
	if err != nil {
		t.Fatal(err)
	}
	for rows.Next() {
		var id, state string
		if err := rows.Scan(&id, &state); err != nil {
			t.Fatal(err)
		}
		expired[id] = state
	}
	rows.Close()
	if len(expired) != 2 || expired[stagedID.(string)] != "staged" || expired[m.moveID] != "adopted" {
		t.Fatalf("sync.move_expired %v", expired)
	}
	// Only the unused allowance is recorded as expired.
	if n := wd.count(`SELECT count(*) FROM audit_events WHERE event_type = 'sync.import_allowance_expired'`); n != 1 ||
		wd.count(`SELECT count(*) FROM audit_events WHERE event_type = 'sync.import_allowance_expired' AND json_extract(resource, '$.allowanceId') = ?`, open) != 1 {
		t.Fatal("sync.import_allowance_expired")
	}
	// The moved app is ordinary: its environment and Target stay.
	if n := wd.count(`SELECT count(*) FROM environments WHERE id = ? AND deleted_at IS NULL`, envID); n != 1 {
		t.Fatal("the environment went with the record")
	}
	if n := wd.count(`SELECT count(*) FROM sync_targets WHERE id = ? AND revoked_at IS NULL`, targetID); n != 1 {
		t.Fatal("the Target went with the record")
	}
	// The sweep queues no converge and sends nothing.
	if got := targetRow(); got != beforeSweep {
		t.Fatalf("the sweep changed the Target: %s, was %s", got, beforeSweep)
	}
	if got := f.requests(); len(got) != 0 {
		t.Fatalf("sent %v", got)
	}
	// Like every sync.* event, the sweep's queue no converge.
	wd.exec(`UPDATE sync_targets SET needs_sync = 0, last_repair_at = ? WHERE id = ?`, clock.UnixMicro(), targetID)
	wd.s.RunOnce(ctx, syncs.RunOptions{})
	if n := wd.count(`SELECT count(*) FROM sync_targets WHERE id = ? AND needs_sync = 0`, targetID); n != 1 {
		t.Fatal("the sweep's events queued a converge")
	}
	if got := f.requests(); len(got) != 0 {
		t.Fatalf("sent %v", got)
	}
	leakFree(t, wd)
	// A second pass finds nothing.
	before := wd.count(`SELECT count(*) FROM audit_events`)
	if err := wd.s.SweepMoves(ctx); err != nil {
		t.Fatal(err)
	}
	if after := wd.count(`SELECT count(*) FROM audit_events`); after != before {
		t.Fatal("a second pass recorded more")
	}
}

// Records of a deleted Project or environment are removed, expired or not,
// with no expiry recorded.
func TestTheSweepRemovesRecordsOfDeletedScopes(t *testing.T) {
	t.Run("environment", func(t *testing.T) {
		h := handed(t, true)
		wd := h.wd
		wd.exec(`UPDATE environments SET deleted_at = 1 WHERE id = ?`, h.envID)
		if err := wd.s.SweepMoves(context.Background()); err != nil {
			t.Fatal(err)
		}
		if n := wd.count(`SELECT count(*) FROM sync_moves`); n != 0 {
			t.Fatal("the move of a deleted environment stays")
		}
		// The allowance it consumed went with it.
		if n := wd.count(`SELECT count(*) FROM sync_import_allowances WHERE id = ?`, h.allowanceID); n != 0 {
			t.Fatal("its allowance stays")
		}
		if n := wd.count(`SELECT count(*) FROM audit_events WHERE event_type IN ('sync.move_expired', 'sync.import_allowance_expired')`); n != 0 {
			t.Fatal("recorded as expired")
		}
	})
	t.Run("project", func(t *testing.T) {
		wd, _, connectionID := newAllowanceWorld(t)
		wd.importer()
		wd.allow(t, allowanceInput(connectionID, "staging", "staging"))
		if _, err := wd.plan("alice", connectionID); err != nil {
			t.Fatal(err)
		}
		wd.exec(`UPDATE projects SET deleted_at = 1 WHERE id = ?`, moveProject)
		wd.s.RunOnce(context.Background(), syncs.RunOptions{})
		if n := wd.count(`SELECT count(*) FROM sync_moves`) + wd.count(`SELECT count(*) FROM sync_import_allowances`); n != 0 {
			t.Fatalf("%d records of a deleted Project stay", n)
		}
		if n := wd.count(`SELECT count(*) FROM audit_events WHERE event_type IN ('sync.move_expired', 'sync.import_allowance_expired')`); n != 0 {
			t.Fatal("recorded as expired")
		}
	})
}
