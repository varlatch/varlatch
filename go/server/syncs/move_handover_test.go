// SPDX-License-Identifier: AGPL-3.0-or-later

package syncs_test

import (
	"context"
	"net/url"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	vsync "github.com/varlatch/varlatch/go/lib/sync"
	"github.com/varlatch/varlatch/go/server/auth"
	"github.com/varlatch/varlatch/go/server/freeze"
	"github.com/varlatch/varlatch/go/server/jsvalue"
	"github.com/varlatch/varlatch/go/server/security"
	"github.com/varlatch/varlatch/go/server/syncs"
	"github.com/varlatch/varlatch/go/server/write"
)

// Handing a move over: the planner, from a dashboard session, approves
// the handover with a passkey; the repeated request reads the application
// again (two GETs) and either publishes the move (a root environment, its
// values, an active Target whose ledger says they are already there) or
// invalidates it, in one final job.

var handoverRequests = []string{"GET /api/v1/version", "GET /api/v1/applications/" + moveApp + "/envs"}

func (wd *world) handover(p *auth.Principal, moveID string, approval *string) (jsvalue.Object, error) {
	out, _, err := wd.s.HandoverMove(context.Background(), syncs.Request{Principal: p, RequestID: "req_h", Approval: approval}, wd.org, moveProject, moveID)
	return out, err
}

// askHandover asks for the handover's approval as p, through the route's
// wrapper, and approves it with a passkey: its id.
func (wd *world) askHandover(t *testing.T, p *auth.Principal, moveID string) string {
	t.Helper()
	_, err := security.WithApproval(context.Background(), wd.approvals, auth.RequesterOf(p), func() (jsvalue.Object, error) {
		return wd.handover(p, moveID, nil)
	})
	if code(err) != "STEP_UP_REQUIRED" {
		t.Fatalf("without an approval: %v", err)
	}
	view, _ := anyDetail(err, "approval").(jsvalue.Object)
	approval, _ := view.Get("id")
	if operation, _ := view.Get("operation"); operation != syncs.HandoverOperation {
		t.Fatalf("approval for %v", operation)
	}
	id := approval.(string)
	wd.exec(`UPDATE approval_intents SET approved_at = ?, approved_with_passkey_id = 'pk_1', approval_user_verified = 1 WHERE id = ?`, time.Now().UnixMicro(), id)
	return id
}

func (f *fakeCoolify) forget() {
	f.mu.Lock()
	f.seen = nil
	f.mu.Unlock()
}

// movePath is a planned move on one of the two paths: Alice's (an admin)
// or Carol's through an allowance.
type movePath struct {
	wd           *world
	f            *fakeCoolify
	connectionID string
	moveID       string
	allowanceID  string
	planner      *auth.Principal // the planner's dashboard session
	adoptable    int
}

func planned(t *testing.T, member bool) movePath {
	t.Helper()
	wd, f, connectionID := newAllowanceWorld(t)
	m := movePath{wd: wd, f: f, connectionID: connectionID, planner: aliceBrowser}
	var out jsvalue.Object
	var err error
	if member {
		wd.importer()
		_, m.allowanceID = wd.allow(t, allowanceInput(connectionID, "production", "production"))
		out, err = wd.planBy(carol, m.allowanceID)
		m.planner = carolBrowser
	} else {
		out, err = wd.plan("alice", connectionID)
	}
	if err != nil {
		t.Fatal(err)
	}
	id, _ := out.Get("id")
	m.moveID = id.(string)
	n, _ := out.Get("adoptable")
	m.adoptable = n.(int)
	f.forget()
	return m
}

func (m movePath) state(t *testing.T) (state string, version int64) {
	t.Helper()
	if err := m.wd.store.Reader().QueryRow(`SELECT state, version FROM sync_moves WHERE id = ?`, m.moveID).Scan(&state, &version); err != nil {
		t.Fatal(err)
	}
	return state, version
}

// published checks nothing was published.
func (m movePath) unpublished(t *testing.T) {
	t.Helper()
	m.wd.nothingElse(t)
	if n := m.wd.count(`SELECT count(*) FROM audit_events WHERE event_type IN ('sync.move_handover', 'sync.target_created', 'sync.import_allowance_consumed')`); n != 0 {
		t.Fatalf("%d publish events", n)
	}
}

func auditTypes(t *testing.T, wd *world, like string) []string {
	t.Helper()
	rows, err := wd.store.Reader().Query(`SELECT event_type FROM audit_events WHERE event_type LIKE ? ORDER BY event_order`, like)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var types []string
	for rows.Next() {
		var typ string
		if err := rows.Scan(&typ); err != nil {
			t.Fatal(err)
		}
		types = append(types, typ)
	}
	return types
}

func TestHandoverPublishesTheMove(t *testing.T) {
	for name, member := range map[string]bool{"an admin's move": false, "a member's move through an allowance": true} {
		t.Run(name, func(t *testing.T) {
			m := planned(t, member)
			wd, f := m.wd, m.f
			ctx := context.Background()
			approval := m.askHandover(t)
			// Asking sent nothing and changed nothing.
			if got := f.requests(); len(got) != 0 {
				t.Fatalf("requests while asking %v", got)
			}
			out, err := wd.handover(m.planner, m.moveID, &approval)
			if err != nil {
				t.Fatal(err)
			}
			if got := f.requests(); !slices.Equal(got, handoverRequests) {
				t.Fatalf("requests %v, want %v", got, handoverRequests)
			}
			onlyGETs(t, f)

			state, _ := out.Get("state")
			envID, _ := out.Get("environmentId")
			targetID, _ := out.Get("targetId")
			if state != "adopted" || envID == nil || targetID == nil {
				t.Fatalf("answer %s", jsvalue.Stringify(out))
			}
			var envName, envKind string
			if err := wd.store.Reader().QueryRow(`SELECT name, kind FROM environments WHERE id = ?`, envID).Scan(&envName, &envKind); err != nil || envName != "production" || envKind != "shared" {
				t.Fatalf("environment %q %q %v", envName, envKind, err)
			}
			if n := wd.count(`SELECT count(*) FROM env_values WHERE environment_id = ?`, envID); n != m.adoptable {
				t.Fatalf("%d values, want %d", n, m.adoptable)
			}
			var removeOrphans, redeploy, generation int
			var targetState string
			var lastRepair *int64
			if err := wd.store.Reader().QueryRow(`SELECT state, remove_orphans, redeploy, generation, last_repair_at FROM sync_targets WHERE id = ?`, targetID).
				Scan(&targetState, &removeOrphans, &redeploy, &generation, &lastRepair); err != nil {
				t.Fatal(err)
			}
			if targetState != "active" || removeOrphans != 0 || redeploy != 0 || generation != 1 || lastRepair == nil {
				t.Fatalf("target %s %d %d %d %v", targetState, removeOrphans, redeploy, generation, lastRepair)
			}
			if n := wd.count(`SELECT count(*) FROM sync_ledger WHERE target_id = ? AND state = 'written' AND generation = 1 AND repaired_at = ?`, targetID, *lastRepair); n != m.adoptable {
				t.Fatalf("%d ledger rows, want %d", n, m.adoptable)
			}
			var imported, consumed *string
			var staged *string
			if err := wd.store.Reader().QueryRow(`SELECT m.imported_versions, m.staged_ciphertext, (SELECT consumed_at FROM approval_intents WHERE id = ?) FROM sync_moves m WHERE m.id = ?`, approval, m.moveID).
				Scan(&imported, &staged, &consumed); err != nil {
				t.Fatal(err)
			}
			if imported == nil || staged != nil || consumed == nil {
				t.Fatalf("imported %v, staged %v, consumed %v", imported, staged, consumed)
			}
			if n := wd.count(`SELECT count(*) FROM value_versions WHERE id IN (SELECT value FROM json_each(?))`, *imported); n != m.adoptable {
				t.Fatalf("%d imported versions recorded, want %d", n, m.adoptable)
			}
			types := auditTypes(t, wd, "sync.%")
			want := []string{"sync.platform_values_read", "sync.target_created", "sync.move_handover"}
			if member {
				want = []string{"sync.platform_values_read", "sync.import_allowance_consumed", "sync.target_created", "sync.move_handover"}
				if n := wd.count(`SELECT count(*) FROM sync_import_allowances WHERE id = ? AND consumed_by_move = ?`, m.allowanceID, m.moveID); n != 1 {
					t.Fatal("the allowance is not consumed by the move")
				}
			}
			if got := types[len(types)-len(want):]; !slices.Equal(got, want) {
				t.Fatalf("audit %v", types)
			}

			// Nothing answered, audited or summarized holds a value, a
			// fingerprint or Coolify's own text.
			var texts []string
			rows, err := wd.store.Reader().Query(`SELECT coalesce(metadata, '') || coalesce(resource, '') FROM audit_events
				UNION ALL SELECT summary FROM approval_intents
				UNION ALL SELECT coalesce(imported_versions, '') FROM sync_moves`)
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
			var fps string
			if err := wd.store.Reader().QueryRow(`SELECT row_fingerprints FROM sync_moves WHERE id = ?`, m.moveID).Scan(&fps); err != nil {
				t.Fatal(err)
			}
			leaks := []string{secretOne, "s3cr3t-two", "preview-copy", "coolify-test-token", "u-API_KEY", `"is_literal"`}
			ledger, err := wd.store.Reader().Query(`SELECT fingerprint FROM sync_ledger`)
			if err != nil {
				t.Fatal(err)
			}
			for ledger.Next() {
				var fp string
				if err := ledger.Scan(&fp); err != nil {
					t.Fatal(err)
				}
				leaks = append(leaks, fp)
			}
			ledger.Close()
			for _, fp := range strings.Split(strings.Trim(fps, "{}"), ",") {
				if _, v, ok := strings.Cut(fp, ":"); ok {
					leaks = append(leaks, strings.Trim(v, `"`))
				}
			}
			answer := string(jsvalue.Stringify(out))
			for _, text := range append(texts, answer) {
				for _, leak := range leaks {
					if strings.Contains(text, leak) {
						t.Fatalf("%q in %s", leak, text)
					}
				}
			}
			mv, err := syncs.GetMove(ctx, wd.store.Reader(), wd.org.ID, moveProject, m.moveID, time.Now().UnixMicro())
			if err != nil {
				t.Fatal(err)
			}
			for _, machine := range []bool{false, true} {
				text := string(jsvalue.Stringify(syncs.MoveJS(mv, machine)))
				for _, leak := range leaks {
					if strings.Contains(text, leak) {
						t.Fatalf("%q in %s", leak, text)
					}
				}
			}

			// The ledger says every value is already there: the first run
			// sends nothing, writes nothing, redeploys nothing.
			f.forget()
			wd.s.RunOnce(ctx, syncs.RunOptions{})
			if got := f.requests(); len(got) != 0 {
				t.Fatalf("the first run sent %v", got)
			}
			if n := wd.count(`SELECT count(*) FROM sync_ledger WHERE target_id = ? AND generation = 1 AND state = 'written'`, targetID); n != m.adoptable {
				t.Fatalf("the first run changed the ledger: %d", n)
			}
			if n := wd.count(`SELECT count(*) FROM sync_targets WHERE id = ? AND last_attempt_at IS NOT NULL AND needs_sync = 0`, targetID); n != 1 {
				t.Fatal("the first run did not run the Target")
			}
			// The control: a name the ledger does not have is written.
			wd.exec(`DELETE FROM sync_ledger WHERE target_id = ? AND dest_name = 'API_KEY'`, targetID)
			wd.exec(`UPDATE sync_targets SET needs_sync = 1 WHERE id = ?`, targetID)
			f.forget()
			wd.s.RunOnce(ctx, syncs.RunOptions{})
			var writes []string
			for _, r := range f.requests() {
				if !strings.HasPrefix(r, "GET ") {
					writes = append(writes, r)
				}
			}
			if len(writes) == 0 || wd.count(`SELECT count(*) FROM sync_ledger WHERE target_id = ? AND dest_name = 'API_KEY'`, targetID) != 1 {
				t.Fatalf("the control run sent %v", f.requests())
			}

			// Handed over, the move is no longer staged: the same approval,
			// or a new one, does nothing.
			if _, err := wd.handover(m.planner, m.moveID, &approval); code(err) != "STATE_CHANGED" || detail(err, "reason") != "move-not-staged" {
				t.Fatalf("again: %v", err)
			}
		})
	}
}

func (m movePath) askHandover(t *testing.T) string {
	return m.wd.askHandover(t, m.planner, m.moveID)
}

// No other credential asks for or consumes the approval, whatever it
// carries: refused before any intent, any request, any write.
func TestHandoverIsADashboardApprovalAlways(t *testing.T) {
	m := planned(t, false)
	wd := m.wd
	sessionless := &auth.Principal{Identity: auth.Identity{ID: "idn_a", Kind: "human"}, Credential: auth.Credential{ID: "crd_ab", Kind: auth.KindBrowser}}
	service := &auth.Principal{Identity: auth.Identity{ID: "idn_s", Kind: "service"}, Credential: auth.Credential{ID: "crd_s", Kind: auth.KindService}}
	agent := &auth.Principal{Identity: auth.Identity{ID: "idn_a", Kind: "human"}, Credential: auth.Credential{ID: "crd_r", Kind: auth.KindAgentRun}}
	approved := m.askHandover(t)
	for name, p := range map[string]*auth.Principal{"cli": alice, "a browser credential without a session": sessionless, "a service": service, "an agent run": agent} {
		for _, approval := range []*string{nil, &approved} {
			_, err := security.WithApproval(context.Background(), wd.approvals, auth.RequesterOf(p), func() (jsvalue.Object, error) {
				return wd.handover(p, m.moveID, approval)
			})
			if code(err) != "PERMISSION_DENIED" || detail(err, "reason") != "dashboard-only" {
				t.Fatalf("%s: %v", name, err)
			}
		}
	}
	// Only the planner's own request created an intent.
	if n := wd.count(`SELECT count(*) FROM approval_intents WHERE operation = ?`, syncs.HandoverOperation); n != 1 {
		t.Fatalf("%d handover intents", n)
	}
	if n := wd.count(`SELECT count(*) FROM approval_intents WHERE id = ? AND consumed_at IS NULL AND closed_at IS NULL`, approved); n != 1 {
		t.Fatal("the planner's approval was used")
	}
	if got := m.f.requests(); len(got) != 0 {
		t.Fatalf("requests %v", got)
	}
	m.unpublished(t)

	// Another person's dashboard session: only the planner hands over.
	if _, err := wd.handover(carolBrowser, m.moveID, nil); code(err) != "PERMISSION_DENIED" || detail(err, "reason") != "planned-by-another" {
		t.Fatalf("carol: %v", err)
	}
	// Another person's approval, presented by the planner: refused, nothing read.
	if _, err := wd.handover(m.planner, m.moveID, ptr("apr_none")); code(err) != "APPROVAL_INVALID" {
		t.Fatalf("an unknown approval: %v", err)
	}
	if got := m.f.requests(); len(got) != 0 {
		t.Fatalf("requests %v", got)
	}
}

func ptr(s string) *string { return &s }

// A read that fails after its one retry writes nothing, not even an audit
// event; the approval stays usable and the move staged.
func TestAFailedHandoverReadWritesNothing(t *testing.T) {
	defer func(d time.Duration) { vsync.MoveRetryDelay = d }(vsync.MoveRetryDelay)
	vsync.MoveRetryDelay = time.Millisecond
	m := planned(t, false)
	wd, f := m.wd, m.f
	approval := m.askHandover(t)
	before := wd.count(`SELECT count(*) FROM audit_events`)
	_, version := m.state(t)
	f.mu.Lock()
	f.status["/api/v1/applications/"+moveApp+"/envs"] = []int{500, 500}
	f.mu.Unlock()
	_, err := wd.handover(m.planner, m.moveID, &approval)
	if detail(err, "readReason") != "unexpected-status" {
		t.Fatalf("%v", err)
	}
	want := append(slices.Clone(handoverRequests), handoverRequests[1])
	if got := f.requests(); !slices.Equal(got, want) {
		t.Fatalf("requests %v", got)
	}
	if n := wd.count(`SELECT count(*) FROM audit_events`); n != before {
		t.Fatalf("%d audit events written", n-before)
	}
	if state, v := m.state(t); state != "staged" || v != version {
		t.Fatalf("move %s %d", state, v)
	}
	m.unpublished(t)
	if n := wd.count(`SELECT count(*) FROM approval_intents WHERE id = ? AND consumed_at IS NULL AND closed_at IS NULL`, approval); n != 1 {
		t.Fatal("the approval was used")
	}
	// The same approval hands over once Coolify answers.
	if _, err := wd.handover(m.planner, m.moveID, &approval); err != nil {
		t.Fatal(err)
	}
}

// What the approval bound, changed after it was given: the final job
// invalidates the move (its version advanced, the reason kept, the intent
// closed) and publishes nothing; the answer is MOVE_CHANGED.
func TestAChangedMoveIsInvalidated(t *testing.T) {
	for name, c := range map[string]struct {
		member bool
		reason string
		// before the repeated request; during runs while its read is in flight.
		before, during func(m movePath)
	}{
		"a row edited in Coolify": {reason: "rows-changed", before: func(m movePath) {
			m.f.mu.Lock()
			m.f.envs = strings.Replace(m.f.envs, secretOne, "s3cr3t-edited", 1)
			m.f.mu.Unlock()
		}},
		"a row added in Coolify": {reason: "rows-changed", before: func(m movePath) {
			m.f.mu.Lock()
			m.f.envs = strings.Replace(m.f.envs, "[", "["+envRow("ADDED", `,"value":"new"`)+",", 1)
			m.f.mu.Unlock()
		}},
		"Coolify upgraded": {reason: "coolify-version-changed", before: func(m movePath) {
			m.f.mu.Lock()
			m.f.version = `"4.7.11"`
			m.f.mu.Unlock()
		}},
		"the audience widened": {reason: "audience-changed", before: func(m movePath) {
			m.wd.grant("grt_late", "idn_b", projectScope, `["secret.reveal"]`)
		}},
		"the audience widened during the read": {reason: "audience-changed", during: func(m movePath) {
			m.wd.grant("grt_late", "idn_b", projectScope, `["secret.reveal"]`)
		}},
		"the name taken during the read": {reason: "environment-name-taken", during: func(m movePath) {
			m.wd.exec(`INSERT INTO environments (id, project_id, name, kind, tier) VALUES ('env_p', ?, 'production', 'shared', 'production')`, moveProject)
		}},
		"the allowance revoked during the read": {member: true, reason: "allowance-ended", during: func(m movePath) {
			if _, _, err := m.wd.s.RevokeAllowance(context.Background(), syncs.Request{Principal: alice, RequestID: "r"}, m.wd.org, moveProject, m.allowanceID); err != nil {
				panic(err)
			}
		}},
		"the importer's grant lost during the read": {member: true, reason: "permission-lost", during: func(m movePath) {
			m.wd.exec(`UPDATE grants SET revoked_at = 1 WHERE id = 'grt_import'`)
		}},
		"the project deleted during the read": {reason: "project-removed", during: func(m movePath) {
			m.wd.exec(`UPDATE projects SET deleted_at = 1 WHERE id = ?`, moveProject)
		}},
	} {
		t.Run(name, func(t *testing.T) {
			m := planned(t, c.member)
			wd := m.wd
			approval := m.askHandover(t)
			_, version := m.state(t)
			if c.before != nil {
				c.before(m)
			}
			var err error
			if c.during != nil {
				err = runBlocked(t, m.f, func() error { _, err := wd.handover(m.planner, m.moveID, &approval); return err }, func() { c.during(m) })
			} else {
				_, err = wd.handover(m.planner, m.moveID, &approval)
			}
			if code(err) != "MOVE_CHANGED" || detail(err, "reason") != c.reason || anyDetail(err, "version") != version+1 {
				t.Fatalf("%v (%v)", err, anyDetail(err, "version"))
			}
			if got := m.f.requests(); !slices.Equal(got, handoverRequests) {
				t.Fatalf("requests %v", got)
			}
			var state, reason string
			var staged *string
			var v int64
			if err := wd.store.Reader().QueryRow(`SELECT state, version, invalid_reason, staged_ciphertext FROM sync_moves WHERE id = ?`, m.moveID).Scan(&state, &v, &reason, &staged); err != nil {
				t.Fatal(err)
			}
			if state != "invalidated" || v != version+1 || reason != c.reason || staged != nil {
				t.Fatalf("move %s %d %s %v", state, v, reason, staged)
			}
			if n := wd.count(`SELECT count(*) FROM approval_intents WHERE id = ? AND closed_at IS NOT NULL AND close_reason = 'invalidated' AND consumed_at IS NULL`, approval); n != 1 {
				t.Fatal("the approval is not closed as invalidated")
			}
			if types := auditTypes(t, wd, "sync.move%"); !slices.Equal(types, []string{"sync.move_planned", "sync.move_invalidated"}) {
				t.Fatalf("audit %v", types)
			}
			if c.reason != "environment-name-taken" {
				m.unpublished(t)
			}
			if c.member {
				if n := wd.count(`SELECT count(*) FROM sync_import_allowances WHERE id = ? AND consumed_at IS NOT NULL`, m.allowanceID); n != 0 {
					t.Fatal("the allowance was consumed")
				}
			}
			// Read back, the reason is there; a machine sees it too.
			mv, err := syncs.GetMove(context.Background(), wd.store.Reader(), wd.org.ID, moveProject, m.moveID, time.Now().UnixMicro())
			if c.reason == "project-removed" {
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if text := string(jsvalue.Stringify(syncs.MoveJS(mv, false))); !strings.Contains(text, `"invalidReason":"`+c.reason+`"`) {
				t.Fatalf("projection %s", text)
			}
		})
	}
}

// A change before the repeated request's read that its checks see is a
// refusal, with nothing read and nothing written.
func TestHandoverRefusalsBeforeTheRead(t *testing.T) {
	for name, c := range map[string]struct {
		member bool
		change func(m movePath)
		code   string
	}{
		"name taken": {change: func(m movePath) {
			m.wd.exec(`INSERT INTO environments (id, project_id, name, kind, tier) VALUES ('env_p', ?, 'production', 'shared', 'production')`, moveProject)
		}, code: "VALIDATION_FAILED"},
		"connection revoked": {change: func(m movePath) {
			m.wd.exec(`UPDATE platform_connections SET revoked_at = 1 WHERE id = ?`, m.connectionID)
		}, code: "RESOURCE_NOT_FOUND"},
		"allowance revoked": {member: true, change: func(m movePath) {
			m.wd.exec(`UPDATE sync_import_allowances SET revoked_at = ?, revoked_by = 'idn_a' WHERE id = ?`, time.Now().UnixMicro(), m.allowanceID)
		}, code: "EXPIRED"},
		"allowance audience widened": {member: true, change: func(m movePath) {
			m.wd.grant("grt_late", "idn_b", projectScope, `["secret.reveal"]`)
		}, code: "ALLOWANCE_AUDIENCE_CHANGED"},
		"frozen": {change: func(m movePath) {
			if _, _, err := freeze.Freeze(context.Background(), m.wd.w, m.wd.approvals, freeze.FreezeInput{OrganizationID: m.wd.org.ID, Principal: alice, Reason: "drill", RequestID: "req_f"}, time.Now); err != nil {
				panic(err)
			}
		}, code: "ORGANIZATION_FROZEN"},
	} {
		t.Run(name, func(t *testing.T) {
			m := planned(t, c.member)
			approval := m.askHandover(t)
			_, version := m.state(t)
			const events = `SELECT count(*) FROM audit_events WHERE event_type IN ('sync.platform_values_read', 'sync.move_invalidated')`
			before := m.wd.count(events)
			c.change(m)
			_, err := m.wd.handover(m.planner, m.moveID, &approval)
			if code(err) != c.code {
				t.Fatalf("%v", err)
			}
			if got := m.f.requests(); len(got) != 0 {
				t.Fatalf("requests %v", got)
			}
			if state, v := m.state(t); state != "staged" || v != version {
				t.Fatalf("move %s %d", state, v)
			}
			if n := m.wd.count(events); n != before {
				t.Fatalf("%d events", n-before)
			}
		})
	}
}

// waitsForGate runs op in the background and waits until it waits on a
// gate.
func waitsForGate(t *testing.T, wd *world, op func() error) chan error {
	t.Helper()
	waiting := make(chan struct{})
	var once sync.Once
	wd.w.Gates.Observe(func(event string, _ write.Gate) {
		if event == "waiting" {
			once.Do(func() { close(waiting) })
		}
	})
	t.Cleanup(func() { wd.w.Gates.Observe(nil) })
	finished := make(chan error, 1)
	go func() { finished <- op() }()
	select {
	case <-waiting:
	case err := <-finished:
		t.Fatalf("finished during the handover's read: %v", err)
	case <-time.After(10 * time.Second):
		t.Fatal("never waited for the handover")
	}
	return finished
}

// Two handovers of one move, overlapping: the second waits for the first,
// which publishes; the second then finds the move adopted.
func TestOverlappingHandoversPublishOnce(t *testing.T) {
	m := planned(t, true)
	wd := m.wd
	approval := m.askHandover(t)
	var second chan error
	err := runBlocked(t, m.f, func() error { _, err := wd.handover(m.planner, m.moveID, &approval); return err }, func() {
		second = waitsForGate(t, wd, func() error { _, err := wd.handover(m.planner, m.moveID, &approval); return err })
	})
	if err != nil {
		t.Fatalf("the first: %v", err)
	}
	if err := <-second; code(err) != "STATE_CHANGED" || detail(err, "reason") != "move-not-staged" {
		t.Fatalf("the second: %v", err)
	}
	if n := wd.count(`SELECT count(*) FROM sync_targets`); n != 1 {
		t.Fatalf("%d targets", n)
	}
	if n := wd.count(`SELECT count(*) FROM environments`); n != 1 {
		t.Fatalf("%d environments", n)
	}
	if n := wd.count(`SELECT count(*) FROM audit_events WHERE event_type = 'sync.import_allowance_consumed'`); n != 1 {
		t.Fatalf("allowance consumed %d times", n)
	}
	if got := m.f.requests(); !slices.Equal(got, handoverRequests) {
		t.Fatalf("requests %v", got)
	}
}

// A freeze racing a handover has two outcomes: taken first, the handover
// refuses before any request (above); taken while the handover's read is
// in flight, it waits until the handover's final job committed.
func TestAFreezeWaitsForAHandoversRead(t *testing.T) {
	m := planned(t, false)
	wd := m.wd
	approval := m.askHandover(t)
	var finished chan error
	err := runBlocked(t, m.f, func() error { _, err := wd.handover(m.planner, m.moveID, &approval); return err }, func() {
		finished = waitsForGate(t, wd, func() error {
			_, _, err := freeze.Freeze(context.Background(), wd.w, wd.approvals, freeze.FreezeInput{OrganizationID: wd.org.ID, Principal: alice, Reason: "drill", RequestID: "req_f"}, time.Now)
			return err
		})
	})
	if err != nil {
		t.Fatalf("the handover: %v", err)
	}
	if err := <-finished; err != nil {
		t.Fatalf("the freeze: %v", err)
	}
	var handedOver, frozen int64
	if err := wd.store.Reader().QueryRow(`SELECT
		(SELECT event_order FROM audit_events WHERE event_type = 'sync.move_handover'),
		(SELECT event_order FROM audit_events WHERE event_type = 'organization.frozen')`).Scan(&handedOver, &frozen); err != nil {
		t.Fatal(err)
	}
	if handedOver >= frozen {
		t.Fatalf("the handover's event %d is not before the freeze's %d", handedOver, frozen)
	}
}

// The list: newest first, the same projection as a read, nothing of a
// move whose environment is gone and nothing the reader may not see; a
// page at a time, every filter applied in the query before the page is
// cut, and never more than a page and one row read, however many moves
// the Project holds.
func TestListMoves(t *testing.T) {
	m := planned(t, false)
	wd := m.wd
	ctx := context.Background()
	var ids []string
	for range 2 {
		out, err := wd.plan("alice", m.connectionID)
		if err != nil {
			t.Fatal(err)
		}
		id, _ := out.Get("id")
		ids = append(ids, id.(string))
	}
	ids = append(ids, m.moveID)
	// One creation time for all three: the id orders them then.
	wd.exec(`UPDATE sync_moves SET created_at = 1000`)
	slices.Sort(ids)
	slices.Reverse(ids) // newest first
	production := syncs.MoveVisibility{Tiers: map[string]bool{"production": true}}
	now := time.Now().UnixMicro()
	list := func(page syncs.MovePage, see syncs.MoveVisibility) ([]string, bool) {
		t.Helper()
		got, more, err := syncs.ListMoves(ctx, wd.store.Reader(), wd.org.ID, moveProject, now, page, see)
		if err != nil {
			t.Fatal(err)
		}
		var out []string
		for _, mv := range got {
			out = append(out, mv.Row.ID)
			text := string(jsvalue.Stringify(syncs.MoveJS(mv, false)))
			if strings.Contains(text, secretOne) || strings.Contains(text, "s3cr3t-two") {
				t.Fatalf("a value in %s", text)
			}
		}
		return out, more
	}
	if got, more := list(syncs.MovePage{Limit: 100}, production); !slices.Equal(got, ids) || more {
		t.Fatalf("list %v %v, want %v", got, more, ids)
	}
	// Pages of one, each after the last.
	var paged []string
	page := syncs.MovePage{Limit: 1}
	for {
		got, more := list(page, production)
		paged = append(paged, got...)
		if !more {
			break
		}
		page = syncs.MovePage{Limit: 1, After: true, AfterCreatedAt: 1000, AfterID: got[0]}
	}
	if !slices.Equal(paged, ids) {
		t.Fatalf("paged %v, want %v", paged, ids)
	}
	// Visibility applies before the page is cut: with the newest and the
	// oldest at a tier the reader does not see, the first page of one is
	// the middle move, and no more follow it.
	wd.exec(`UPDATE sync_moves SET environment_tier = 'staging' WHERE id IN (?, ?)`, ids[0], ids[2])
	if got, more := list(syncs.MovePage{Limit: 1}, production); !slices.Equal(got, ids[1:2]) || more {
		t.Fatalf("filtered page %v %v", got, more)
	}
	if got, _ := list(syncs.MovePage{Limit: 100}, syncs.MoveVisibility{}); len(got) != 0 {
		t.Fatalf("no tier: %v", got)
	}
	// A member sees only the moves they planned through an allowance.
	if got, _ := list(syncs.MovePage{Limit: 100}, syncs.MoveVisibility{MemberID: "idn_a", Tiers: map[string]bool{"production": true, "staging": true}}); len(got) != 0 {
		t.Fatalf("a member sees moves planned without an allowance: %v", got)
	}
	wd.exec(`UPDATE sync_moves SET environment_tier = 'production'`)

	// Handed over, then 40,000 more handed-over moves with its environment
	// (more than SQLite's bound on a statement's variables): a page of one
	// is read without error.
	approval := m.askHandover(t)
	out, err := wd.handover(m.planner, m.moveID, &approval)
	if err != nil {
		t.Fatal(err)
	}
	envID, _ := out.Get("environmentId")
	var cols []string
	rows, err := wd.store.Reader().Query(`SELECT name FROM pragma_table_info('sync_moves') WHERE name NOT IN ('id', 'created_at')`)
	if err != nil {
		t.Fatal(err)
	}
	for rows.Next() {
		var c string
		if err := rows.Scan(&c); err != nil {
			t.Fatal(err)
		}
		cols = append(cols, c)
	}
	rows.Close()
	const bulk = 40000
	list2 := strings.Join(cols, ", ")
	wd.exec(`WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < ?)
		INSERT INTO sync_moves (id, created_at, `+list2+`) SELECT printf('smv_bulk_%06d', i), 500, `+list2+` FROM n, sync_moves WHERE sync_moves.id = ?`, bulk, m.moveID)
	if got, more := list(syncs.MovePage{Limit: 1}, production); len(got) != 1 || got[0] != ids[0] || !more {
		t.Fatalf("first page of many %v %v", got, more)
	}
	got, more := list(syncs.MovePage{Limit: 2, After: true, AfterCreatedAt: 1000, AfterID: ids[2]}, production)
	if !slices.Equal(got, []string{"smv_bulk_040000", "smv_bulk_039999"}) || !more {
		t.Fatalf("a page into the many %v %v", got, more)
	}
	// Its environment deleted: none of them is listed, filtered in the query.
	wd.exec(`UPDATE environments SET deleted_at = 1 WHERE id = ?`, envID)
	if got, more := list(syncs.MovePage{Limit: 100}, production); len(got) != 2 || slices.Contains(got, m.moveID) || more {
		t.Fatalf("after the environment's deletion %v %v", got, more)
	}
	// Expired moves are not listed.
	expired, _, err := syncs.ListMoves(ctx, wd.store.Reader(), wd.org.ID, moveProject, time.Now().Add(syncs.MoveLifetime+time.Minute).UnixMicro(), syncs.MovePage{Limit: 100}, production)
	if err != nil || len(expired) != 0 {
		t.Fatalf("expired %v, %v", expired, err)
	}
}

// A member's list holds the moves they planned through an allowance, and
// none of an admin's; an admin's holds both.
func TestAMembersListHoldsTheirOwnMoves(t *testing.T) {
	m := planned(t, true)
	wd := m.wd
	admins, err := wd.plan("alice", m.connectionID)
	if err != nil {
		t.Fatal(err)
	}
	adminsID, _ := admins.Get("id")
	all := map[string]bool{"development": true, "staging": true, "production": true}
	ids := func(see syncs.MoveVisibility) []string {
		t.Helper()
		got, _, err := syncs.ListMoves(context.Background(), wd.store.Reader(), wd.org.ID, moveProject, time.Now().UnixMicro(), syncs.MovePage{Limit: 100}, see)
		if err != nil {
			t.Fatal(err)
		}
		var out []string
		for _, mv := range got {
			out = append(out, mv.Row.ID)
		}
		slices.Sort(out)
		return out
	}
	if got := ids(syncs.MoveVisibility{MemberID: "idn_c", Tiers: all}); !slices.Equal(got, []string{m.moveID}) {
		t.Fatalf("carol sees %v", got)
	}
	if got := ids(syncs.MoveVisibility{MemberID: "idn_b"}); len(got) != 0 {
		t.Fatalf("bob sees %v", got)
	}
	want := []string{m.moveID, adminsID.(string)}
	slices.Sort(want)
	if got := ids(syncs.MoveVisibility{Tiers: all}); !slices.Equal(got, want) {
		t.Fatalf("an admin sees %v", got)
	}
}

// An allowance change during the read, while a request is in flight or
// before a retry: no further request is sent, and the final job
// invalidates the move (MOVE_CHANGED), with nothing published.
func TestAnAllowanceChangeDuringTheReadInvalidates(t *testing.T) {
	defer func(d time.Duration) { vsync.MoveRetryDelay = d }(vsync.MoveRetryDelay)
	vsync.MoveRetryDelay = time.Millisecond
	revoke := func(m movePath) {
		if _, _, err := m.wd.s.RevokeAllowance(context.Background(), syncs.Request{Principal: alice, RequestID: "r"}, m.wd.org, moveProject, m.allowanceID); err != nil {
			panic(err)
		}
	}
	widen := func(m movePath) { m.wd.grant("grt_late", "idn_b", projectScope, `["secret.reveal"]`) }
	for name, c := range map[string]struct {
		status int // /version's first answer
		change func(m movePath)
		reason string
	}{
		"revoked during /version":         {200, revoke, "allowance-ended"},
		"revoked before /version's retry": {503, revoke, "allowance-ended"},
		"audience wider during /version":  {200, widen, "audience-changed"},
		"audience wider before the retry": {503, widen, "audience-changed"},
	} {
		t.Run(name, func(t *testing.T) {
			m := planned(t, true)
			wd := m.wd
			approval := m.askHandover(t)
			_, version := m.state(t)
			m.f.mu.Lock()
			m.f.blockOn = "/version"
			m.f.status["/api/v1/version"] = []int{c.status}
			m.f.mu.Unlock()
			reads := wd.count(`SELECT count(*) FROM audit_events WHERE event_type = 'sync.platform_values_read'`)
			err := runBlocked(t, m.f, func() error { _, err := wd.handover(m.planner, m.moveID, &approval); return err }, func() { c.change(m) })
			if code(err) != "MOVE_CHANGED" || detail(err, "reason") != c.reason {
				t.Fatalf("%v", err)
			}
			if got := m.f.requests(); !slices.Equal(got, []string{"GET /api/v1/version"}) {
				t.Fatalf("requests %v", got)
			}
			if state, v := m.state(t); state != "invalidated" || v != version+1 {
				t.Fatalf("move %s %d", state, v)
			}
			if n := wd.count(`SELECT count(*) FROM approval_intents WHERE id = ? AND close_reason = 'invalidated' AND consumed_at IS NULL`, approval); n != 1 {
				t.Fatal("the approval is not closed as invalidated")
			}
			if n := wd.count(`SELECT count(*) FROM audit_events WHERE event_type = 'sync.platform_values_read'`); n != reads {
				t.Fatal("a read recorded with no values read")
			}
			m.unpublished(t)
		})
	}
}

// The consume reads the clock itself: an allowance that expires between
// the final job's checks and the conditional update is not consumed, and
// the move is invalidated.
func TestAnAllowanceExpiringBeforeTheConsumeInvalidates(t *testing.T) {
	m := planned(t, true)
	wd := m.wd
	approval := m.askHandover(t)
	base := time.Now()
	var mu sync.Mutex
	offset := time.Duration(0)
	wd.s.Now = func() time.Time {
		mu.Lock()
		defer mu.Unlock()
		return base.Add(offset)
	}
	wd.exec(`UPDATE sync_import_allowances SET expires_at = ? WHERE id = ?`, base.Add(time.Hour).UnixMicro(), m.allowanceID)
	defer syncs.SetBeforeAllowanceConsume(func() {
		mu.Lock()
		offset = 2 * time.Hour
		mu.Unlock()
	})()
	_, err := wd.handover(m.planner, m.moveID, &approval)
	if code(err) != "MOVE_CHANGED" || detail(err, "reason") != "allowance-ended" {
		t.Fatalf("%v", err)
	}
	if n := wd.count(`SELECT count(*) FROM sync_import_allowances WHERE id = ? AND consumed_at IS NULL`, m.allowanceID); n != 1 {
		t.Fatal("the expired allowance was consumed")
	}
	m.unpublished(t)
}

// clockedApprovals replaces the world's approvals with one on clock.
func (wd *world) clockedApprovals(clock func() time.Time) {
	public, _ := url.Parse("http://127.0.0.1:8686")
	wd.approvals = auth.New(wd.store, auth.Options{PublicURL: public, RootKEK: wd.s.RootKEK, PersonGate: wd.w.Gates.PersonGate, Now: clock})
	wd.s.Approvals = wd.approvals
}

// The approval expiring inside the final job is the approval's refusal,
// with nothing written: not a changed audience, and no invalidation
// without the approval closed.
func TestAnApprovalExpiringInTheFinalJobWritesNothing(t *testing.T) {
	for name, change := range map[string]func(m movePath){
		"before its full check":   func(movePath) {},
		"before the invalidation": func(m movePath) { m.f.mu.Lock(); m.f.version = `"4.7.11"`; m.f.mu.Unlock() },
	} {
		t.Run(name, func(t *testing.T) {
			m := planned(t, false)
			wd := m.wd
			var mu sync.Mutex
			offset := time.Duration(0)
			wd.clockedApprovals(func() time.Time {
				mu.Lock()
				defer mu.Unlock()
				return time.Now().Add(offset)
			})
			approval := m.askHandover(t)
			_, version := m.state(t)
			change(m)
			before := wd.count(`SELECT count(*) FROM audit_events`)
			defer syncs.SetBeforeHandoverOutcome(func() {
				mu.Lock()
				offset = time.Hour
				mu.Unlock()
			})()
			_, err := wd.handover(m.planner, m.moveID, &approval)
			if code(err) != "APPROVAL_INVALID" || detail(err, "reason") != "expired" {
				t.Fatalf("%v", err)
			}
			if state, v := m.state(t); state != "staged" || v != version {
				t.Fatalf("move %s %d", state, v)
			}
			if n := wd.count(`SELECT count(*) FROM approval_intents WHERE id = ? AND closed_at IS NULL AND consumed_at IS NULL`, approval); n != 1 {
				t.Fatal("the approval was closed or used")
			}
			if n := wd.count(`SELECT count(*) FROM audit_events`); n != before {
				t.Fatalf("%d events written", n-before)
			}
			m.unpublished(t)
		})
	}
}

// A Security Control loosened after the approval widens who holds access
// under what: the handover's audience binds every control's mode, so the
// move is invalidated; an allowance counts a looser mode as a wider
// audience, and a stricter one as narrower.
func TestASecurityControlLoosenedWidensTheAudience(t *testing.T) {
	t.Run("an admin's handover", func(t *testing.T) {
		m := planned(t, false)
		wd := m.wd
		wd.exec(`INSERT INTO security_controls (organization_id, control, mode, version) VALUES (?, 'requirement-protection', 'enforce', 1)`, wd.org.ID)
		approval := m.askHandover(t)
		wd.exec(`UPDATE security_controls SET mode = 'report', version = 2 WHERE organization_id = ?`, wd.org.ID)
		_, err := wd.handover(m.planner, m.moveID, &approval)
		if code(err) != "MOVE_CHANGED" || detail(err, "reason") != "audience-changed" {
			t.Fatalf("%v", err)
		}
		m.unpublished(t)
	})
	t.Run("an allowance, looser", func(t *testing.T) {
		wd, _, connectionID := newAllowanceWorld(t)
		wd.importer()
		wd.exec(`INSERT INTO security_controls (organization_id, control, mode, version) VALUES (?, 'requirement-protection', 'enforce', 1)`, wd.org.ID)
		_, id := wd.allow(t, allowanceInput(connectionID, "production", "production"))
		wd.exec(`UPDATE security_controls SET mode = 'off', version = 2 WHERE organization_id = ?`, wd.org.ID)
		if _, err := wd.planBy(carol, id); code(err) != "ALLOWANCE_AUDIENCE_CHANGED" {
			t.Fatalf("%v", err)
		}
	})
	t.Run("an allowance, stricter", func(t *testing.T) {
		wd, _, connectionID := newAllowanceWorld(t)
		wd.importer()
		_, id := wd.allow(t, allowanceInput(connectionID, "production", "production"))
		wd.exec(`INSERT INTO security_controls (organization_id, control, mode, version) VALUES (?, 'requirement-protection', 'enforce', 1)`, wd.org.ID)
		if _, err := wd.planBy(carol, id); err != nil {
			t.Fatalf("%v", err)
		}
	})
}

// A request the outbound policy refuses at connect time is the one record
// a failed read keeps: outbound.refused, the policy's own; nothing of the
// move, which stays staged, its approval unused.
func TestAnOutboundRefusalRecordsOnlyItself(t *testing.T) {
	defer func(d time.Duration) { vsync.MoveRetryDelay = d }(vsync.MoveRetryDelay)
	vsync.MoveRetryDelay = time.Millisecond
	m := planned(t, false)
	wd := m.wd
	approval := m.askHandover(t)
	_, version := m.state(t)
	last := wd.count(`SELECT coalesce(max(event_order), 0) FROM audit_events`)
	m.f.mu.Lock()
	m.f.refuse = "/envs"
	m.f.mu.Unlock()
	if _, err := wd.handover(m.planner, m.moveID, &approval); err == nil {
		t.Fatal("handed over")
	}
	types := auditTypes(t, wd, "%")
	var after []string
	rows, err := wd.store.Reader().Query(`SELECT event_type FROM audit_events WHERE event_order > ? ORDER BY event_order`, last)
	if err != nil {
		t.Fatal(err)
	}
	for rows.Next() {
		var typ string
		if err := rows.Scan(&typ); err != nil {
			t.Fatal(err)
		}
		after = append(after, typ)
	}
	rows.Close()
	if len(after) == 0 {
		t.Fatalf("no refusal recorded (all events %v)", types)
	}
	for _, typ := range after {
		if typ != "outbound.refused" {
			t.Fatalf("recorded %v", after)
		}
	}
	if state, v := m.state(t); state != "staged" || v != version {
		t.Fatalf("move %s %d", state, v)
	}
	if n := wd.count(`SELECT count(*) FROM approval_intents WHERE id = ? AND closed_at IS NULL AND consumed_at IS NULL`, approval); n != 1 {
		t.Fatal("the approval was closed or used")
	}
	m.unpublished(t)
}

// What Coolify answers for its version beyond the numbers is kept only to
// compare: answers, audit events and the list show the numbers.
func TestTheVersionShownIsItsNumbers(t *testing.T) {
	m := planned(t, false)
	wd := m.wd
	// Planned again against a Coolify that adds text to its version.
	m.f.mu.Lock()
	m.f.version = `"4.7.10+arbitrarytext"`
	m.f.mu.Unlock()
	out, err := wd.plan("alice", m.connectionID)
	if err != nil {
		t.Fatal(err)
	}
	if v, _ := out.Get("coolifyVersion"); v != "4.7.10" {
		t.Fatalf("plan answers %v", v)
	}
	id, _ := out.Get("id")
	m.moveID = id.(string)
	approval := m.askHandover(t)
	moved, err := wd.handover(m.planner, m.moveID, &approval)
	if err != nil {
		t.Fatal(err)
	}
	if v, _ := moved.Get("coolifyVersion"); v != "4.7.10" {
		t.Fatalf("handover answers %v", v)
	}
	if n := wd.count(`SELECT count(*) FROM audit_events WHERE metadata LIKE '%arbitrarytext%' OR resource LIKE '%arbitrarytext%'`); n != 0 {
		t.Fatalf("%d events carry the text", n)
	}
	if n := wd.count(`SELECT count(*) FROM audit_events WHERE event_type IN ('sync.move_planned', 'sync.move_handover') AND metadata LIKE '%"coolifyVersion":"4.7.10"%'`); n != 3 {
		t.Fatalf("%d events with the version's numbers", n)
	}
	got, _, err := syncs.ListMoves(context.Background(), wd.store.Reader(), wd.org.ID, moveProject, time.Now().UnixMicro(), syncs.MovePage{Limit: 100},
		syncs.MoveVisibility{Tiers: map[string]bool{"production": true}})
	if err != nil {
		t.Fatal(err)
	}
	for _, mv := range got {
		if text := string(jsvalue.Stringify(syncs.MoveJS(mv, false))); strings.Contains(text, "arbitrarytext") {
			t.Fatalf("listed %s", text)
		}
	}
}
