// SPDX-License-Identifier: AGPL-3.0-or-later

package auth_test

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/varlatch/varlatch/go/lib/release"
	"github.com/varlatch/varlatch/go/lib/upgradejournal"
	"github.com/varlatch/varlatch/go/lib/upgraderequest"
	"github.com/varlatch/varlatch/go/server/upgradecheck"
	"github.com/varlatch/varlatch/go/server/upgraderequests"
)

// hostPlanWorld is a systemd host three releases behind, whose helper takes
// whatever request is there, and whose journal is root's.
type hostPlanWorld struct {
	*upgradeWorld
	all    []release.PathStep
	sums   map[string]string // what GitHub serves now
	lines  []upgradecheck.Line
	taken  []upgraderequest.Request
	onSums func() error
	hosted *fakeHosted
}

func newHostPlanWorld(t *testing.T) *hostPlanWorld {
	t.Helper()
	w := &hostPlanWorld{upgradeWorld: newUpgradeWorld(t), sums: map[string]string{}, hosted: &fakeHosted{},
		lines: []upgradecheck.Line{{ID: upgradecheck.LineBackup, Title: "Backup", Status: upgradecheck.Pass}, {ID: upgradecheck.LineHelper, Title: "Helper", Status: upgradecheck.Pass}}}
	for i, v := range []string{"0.52.0", "0.53.0", "0.54.0"} {
		w.sums[v] = strings.Repeat(string(rune('a'+i)), 64)
		w.all = append(w.all, release.PathStep{Version: v, SumsSHA256: w.sums[v]})
	}
	w.start("0.51.0")
	return w
}

// start is varlatchd starting as version: nothing kept in memory.
func (w *hostPlanWorld) start(version string) {
	old := w.svc
	w.svc = &upgraderequests.Service{DataDir: old.DataDir, ConfigDir: old.ConfigDir, Version: version, Writer: old.Writer, Approvals: old.Approvals,
		Installation: old.Installation, Now: old.Now, Hosted: w.hosted,
		VerifiedSums: func(_ context.Context, v string) (string, error) {
			if w.onSums != nil {
				if err := w.onSums(); err != nil {
					return "", err
				}
			}
			return w.sums[v], nil
		},
		Preflight: func(context.Context) upgradecheck.Report {
			i := slices.IndexFunc(w.all, func(s release.PathStep) bool { return s.Version == version }) + 1
			r := upgradecheck.Report{Target: &release.Target{Version: "0.54.0", Verified: &release.VerifiedTarget{}}, Lines: w.lines}
			if left := w.all[i:]; len(left) > 1 {
				r.Together = left
				for _, s := range left {
					r.Path = append(r.Path, upgradecheck.Step{PathStep: s, RollbackSafe: true})
				}
			}
			return r
		}}
}

func (w *hostPlanWorld) approvePlan(t *testing.T, versions ...string) {
	t.Helper()
	_, err := w.svc.RequestPlan(w.e.ctx, w.req(), planID, versions, "", false)
	id, _ := approvalOf(t, err)
	if err := w.approve(t, id, w.key); err != nil {
		t.Fatal(err)
	}
	if st, err := w.svc.RequestPlan(w.e.ctx, w.req(), planID, versions, id, false); err != nil || st.Plan == nil || st.Plan.Reached != 0 {
		t.Fatalf("filed: %+v %v", st, err)
	}
}

func (w *hostPlanWorld) pass(t *testing.T) {
	t.Helper()
	if err := w.svc.Pass(w.e.ctx); err != nil {
		t.Fatal(err)
	}
	if err := w.svc.PlanPass(w.e.ctx); err != nil {
		t.Fatal(err)
	}
}

// take is the helper taking request.json, whatever it holds.
func (w *hostPlanWorld) take(t *testing.T) bool {
	t.Helper()
	r, err := upgraderequest.ReadRequest(w.data)
	if err != nil {
		t.Fatal(err)
	}
	if r == nil {
		return false
	}
	w.upgradeWorld.take(t)
	w.taken = append(w.taken, *r)
	return true
}

func (w *hostPlanWorld) journalID() string {
	return strings.Repeat(string(rune('a'+len(w.taken))), 16)
}

// says is the helper's status record on the last request it took.
func (w *hostPlanWorld) says(t *testing.T, p upgraderequest.Phase, reason string) {
	t.Helper()
	id := w.journalID()
	if p == upgraderequest.Taken || p == upgraderequest.Verifying || p == upgraderequest.Refused {
		id = ""
	}
	w.status(t, w.taken[len(w.taken)-1].ID, p, reason, id)
}

// journal is root's, on the last request taken.
func (w *hostPlanWorld) journal(t *testing.T, from string, state upgradejournal.State, step upgradejournal.Step) {
	t.Helper()
	now := w.e.clock.now().UTC().Format(time.RFC3339)
	if err := upgradejournal.Write(w.etc, &upgradejournal.Journal{ID: w.journalID(), From: from, To: w.taken[len(w.taken)-1].Version, State: state, Step: step, StartedAt: now, UpdatedAt: now}); err != nil {
		t.Fatal(err)
	}
}

// upgrade is the helper making the step that waits, to its end: the release
// it brings starts, and the helper says done after.
func (w *hostPlanWorld) upgrade(t *testing.T) {
	t.Helper()
	w.pass(t)
	if !w.take(t) {
		t.Fatalf("not filed: %+v", w.plan(t))
	}
	from := w.svc.Version
	w.journal(t, from, upgradejournal.InProgress, upgradejournal.Started)
	w.says(t, upgraderequest.Checking, "")
	w.e.clock.add(time.Minute)
	w.journal(t, from, upgradejournal.Done, upgradejournal.Checked)
	w.start(w.taken[len(w.taken)-1].Version)
	w.says(t, upgraderequest.Done, "")
}

func (w *hostPlanWorld) plan(t *testing.T) *upgraderequests.PlanState {
	t.Helper()
	st, err := w.svc.Read(w.e.ctx)
	if err != nil {
		t.Fatal(err)
	}
	return st.Plan
}

func (w *hostPlanWorld) ended(t *testing.T, how, reason string, reached int) {
	t.Helper()
	p := w.plan(t)
	if p == nil || p.Ended != how || p.Reason != reason || p.Reached != reached {
		t.Fatalf("the plan: %+v, want %s %q after %d", p, how, reason, reached)
	}
	w.e.clock.add(time.Minute)
	w.pass(t)
	if w.take(t) {
		t.Fatal("a step followed the end")
	}
	if got := w.events(upgraderequests.PlanEndedEvent); got != 1 {
		t.Fatalf("%d events of the end", got)
	}
}

// One approval carries a host through every release, each step a request like
// any other, with varlatchd killed and started again after every look, and
// each step is filed once: only when root's journal says that the one before
// it is done.
func TestAHostPlanRunsEveryStepOnce(t *testing.T) {
	w := newHostPlanWorld(t)
	w.approvePlan(t, "0.52.0", "0.53.0", "0.54.0")
	for i, s := range w.all {
		for range 3 {
			w.pass(t)
			w.start(w.svc.Version)
		}
		if !w.take(t) || len(w.taken) != i+1 || w.taken[i].Version != s.Version || w.taken[i].RequestedBy != w.me.identityID {
			t.Fatalf("%s was not filed: %+v, %+v", s.Version, w.taken, w.plan(t))
		}
		from := w.svc.Version
		look := func(version string) {
			t.Helper()
			w.pass(t)
			w.start(version)
			w.pass(t)
			if w.take(t) {
				t.Fatalf("a step filed while %s is under way", s.Version)
			}
		}
		look(from)
		for _, p := range []upgraderequest.Phase{upgraderequest.Taken, upgraderequest.Verifying} {
			w.says(t, p, "")
			look(from)
		}
		w.journal(t, from, upgradejournal.InProgress, upgradejournal.Verified)
		for _, p := range []upgraderequest.Phase{upgraderequest.BackingUp, upgraderequest.Restart} {
			w.says(t, p, "")
			look(from)
		}
		w.says(t, upgraderequest.Checking, "")
		w.journal(t, from, upgradejournal.InProgress, upgradejournal.Started)
		look(s.Version)
		w.e.clock.add(5 * time.Minute)
		// Done by root's journal: the helper's own word may come later.
		w.journal(t, from, upgradejournal.Done, upgradejournal.Checked)
	}
	w.pass(t)
	w.ended(t, "done", "", 3)
	if n := w.e.count(`SELECT count(*) FROM audit_events r JOIN audit_events a ON a.event_type = ? AND json_extract(a.metadata, '$.approvalId') = json_extract(r.metadata, '$.approvalId') WHERE r.event_type = ? AND json_extract(r.metadata, '$.planId') = ? AND r.actor_identity_id = ?`,
		upgraderequests.PlanApprovedEvent, upgraderequests.RequestedEvent, planID, w.me.identityID); n != 3 || w.events(upgraderequests.RequestedEvent) != 3 {
		t.Fatalf("%d requests name the plan and its approval", n)
	}
}

// writeLast is a crash after last.json named the plan's step at: no event,
// and request.json only if withRequest.
func (w *hostPlanWorld) writeLast(t *testing.T, at int, withRequest bool) upgraderequest.Request {
	t.Helper()
	p := w.plan(t)
	file := upgraderequest.NewRequest(p.Steps[at].RequestID, p.Steps[at].Version, w.me.identityID, w.e.clock.now())
	b, _ := json.Marshal(upgraderequests.Last{ID: file.ID, From: w.svc.Version, Version: file.Version, RequestedBy: w.me.identityID, RequestedAt: file.RequestedAt, ExpiresAt: file.ExpiresAt})
	if err := os.WriteFile(filepath.Join(w.data, upgraderequest.Dir, "last.json"), b, 0o600); err != nil {
		t.Fatal(err)
	}
	if withRequest {
		if err := upgraderequest.WriteRequest(w.data, file); err != nil {
			t.Fatal(err)
		}
	}
	return file
}

// A crash in the job that files a step, on either side of request.json, at
// the first step and at the second: the request is made once, and on record.
func TestAHostPlanGoesOnAfterACrashWhileFiling(t *testing.T) {
	for _, at := range []int{0, 1} {
		for _, withRequest := range []bool{false, true} {
			w := newHostPlanWorld(t)
			w.approvePlan(t, "0.52.0", "0.53.0", "0.54.0")
			if at == 1 {
				w.upgrade(t)
			}
			file := w.writeLast(t, at, withRequest)
			w.start(w.svc.Version)
			w.pass(t)
			if !withRequest {
				if w.take(t) {
					t.Fatal("filed again before the helper could have said that it has it")
				}
				w.e.clock.add(upgraderequests.NoAnswer + time.Second)
				w.pass(t)
			}
			if !w.take(t) || w.taken[at].ID != file.ID {
				t.Fatalf("step %d, request.json %v: the helper took %+v", at, withRequest, w.taken)
			}
			w.says(t, upgraderequest.Taken, "")
			w.pass(t)
			w.pass(t)
			if n := w.events(upgraderequests.RequestedEvent); w.take(t) || n != at+1 {
				t.Fatalf("step %d, request.json %v: %d requests on record", at, withRequest, n)
			}
		}
	}

	// The helper took it, and said so, before the event was committed.
	w := newHostPlanWorld(t)
	w.approvePlan(t, "0.52.0", "0.53.0")
	w.writeLast(t, 0, true)
	w.take(t)
	w.says(t, upgraderequest.Taken, "")
	w.e.clock.add(10 * time.Minute)
	w.start("0.51.0")
	w.pass(t)
	if w.take(t) || w.events(upgraderequests.RequestedEvent) != 1 {
		t.Fatal("filed again, or not on record")
	}
}

// A step whose filing was cut off, which the helper says it has while the step
// is checked to be filed again, is not filed twice, however it went.
func TestAHostPlanDoesNotRepeatAStep(t *testing.T) {
	for phase, reason := range map[upgraderequest.Phase]string{upgraderequest.Refused: "not-rollback-safe", upgraderequest.Failed: "backup", upgraderequest.BackingUp: ""} {
		w := newHostPlanWorld(t)
		w.approvePlan(t, "0.52.0", "0.53.0")
		w.writeLast(t, 0, true)
		w.e.clock.add(upgraderequests.NoAnswer + time.Second)
		w.take(t)
		w.start("0.51.0")
		checked := false
		w.onSums = func() error { checked = true; w.says(t, phase, reason); return nil }
		w.pass(t)
		w.onSums = nil
		if !checked || w.take(t) {
			t.Fatalf("%s: checked %v, filed again", phase, checked)
		}
		w.pass(t)
		if w.take(t) || w.events(upgraderequests.RequestedEvent) != 1 {
			t.Fatalf("%s: filed again, or not on record", phase)
		}
		if phase != upgraderequest.BackingUp {
			w.ended(t, "stopped", string(phase), 0)
		}
	}

	// An upgrade from the terminal, undone before it stopped varlatchd.
	w := newHostPlanWorld(t)
	w.approvePlan(t, "0.52.0", "0.53.0")
	w.onSums = func() error {
		now := w.e.clock.now().UTC().Format(time.RFC3339)
		return upgradejournal.Write(w.etc, &upgradejournal.Journal{ID: strings.Repeat("f", 16), From: "0.51.0", To: "0.52.0", State: upgradejournal.Undone, Step: upgradejournal.Verified, StartedAt: now, UpdatedAt: now})
	}
	w.pass(t)
	w.pass(t)
	w.ended(t, "stopped", "changed", 0)
}

// Whatever no longer is as it was approved ends the plan, before the step.
func TestAHostPlanStopsWhenSomethingChanged(t *testing.T) {
	ends := func(p upgraderequest.Phase, reason string) func(t *testing.T, w *hostPlanWorld) {
		return func(t *testing.T, w *hostPlanWorld) {
			w.upgrade(t)
			w.pass(t)
			w.take(t)
			w.says(t, p, reason)
		}
	}
	for name, c := range map[string]struct {
		do          func(t *testing.T, w *hostPlanWorld)
		how, reason string
		reached     int
	}{
		"the second is undone":  {ends(upgraderequest.Undone, "health"), "stopped", "undone", 1},
		"the second is refused": {ends(upgraderequest.Refused, "not-rollback-safe"), "stopped", "refused", 1},
		"the second fails":      {ends(upgraderequest.Failed, "backup"), "stopped", "failed", 1},
		"the helper is silent": {func(t *testing.T, w *hostPlanWorld) {
			w.pass(t)
			w.e.clock.add(11 * time.Minute)
		}, "stopped", "no-answer", 0},
		"two hours are over": {func(t *testing.T, w *hostPlanWorld) { w.upgrade(t); w.e.clock.add(2 * time.Hour) }, "expired", "", 1},
		"two hours are over during the check": {func(t *testing.T, w *hostPlanWorld) {
			w.upgrade(t)
			w.onSums = func() error { w.onSums = nil; w.e.clock.add(2 * time.Hour); return nil }
		}, "expired", "", 1},
		"another SHA256SUMS": {func(t *testing.T, w *hostPlanWorld) { w.upgrade(t); w.sums["0.53.0"] = strings.Repeat("0", 64) }, "stopped", "not-as-approved", 1},
		"a release that does not verify": {func(t *testing.T, w *hostPlanWorld) {
			w.upgrade(t)
			w.onSums = func() error { return errors.New("SHA256SUMS does NOT verify") }
		}, "stopped", "invalid-release", 1},
		"no longer an Installation Admin": {func(t *testing.T, w *hostPlanWorld) {
			w.upgrade(t)
			w.e.exec(`UPDATE identities SET installation_admin = false WHERE id = ?`, w.me.identityID)
		}, "stopped", "approver", 1},
		"disabled during the check": {func(t *testing.T, w *hostPlanWorld) {
			w.onSums = func() error {
				w.e.exec(`UPDATE identities SET disabled = true WHERE id = ?`, w.me.identityID)
				return nil
			}
		}, "stopped", "approver", 0},
		"a read credential is needed now":    {func(t *testing.T, w *hostPlanWorld) { w.upgrade(t); w.hosted.hostedOnly = true }, "stopped", "read-credential-needed", 1},
		"whether one is needed is not known": {func(t *testing.T, w *hostPlanWorld) { w.upgrade(t); w.hosted.hostedErr = errors.New("x") }, "stopped", "read-credential-unknown", 1},
		"another plan file": {func(t *testing.T, w *hostPlanWorld) {
			p, err := upgraderequest.ReadPlan(w.data)
			if err != nil {
				t.Fatal(err)
			}
			p.Steps[1].SumsSHA256 = strings.Repeat("0", 64)
			if err := upgraderequest.WritePlan(w.data, *p); err != nil {
				t.Fatal(err)
			}
			w.start("0.51.0")
		}, "stopped", "changed", 0},
		"another release runs": {func(t *testing.T, w *hostPlanWorld) { w.start("0.52.1") }, "stopped", "changed", 0},
	} {
		t.Run(name, func(t *testing.T) {
			w := newHostPlanWorld(t)
			w.approvePlan(t, "0.52.0", "0.53.0", "0.54.0")
			c.do(t, w)
			w.pass(t)
			w.pass(t) // what changed during the check ends it at the next look
			w.ended(t, c.how, c.reason, c.reached)
		})
	}
}

// What passes by itself is waited for, five minutes at most: a pre-flight
// line, GitHub not being reached, and a journal that does not name the step.
func TestAHostPlanWaitsForWhatPasses(t *testing.T) {
	for name, c := range map[string]struct {
		set    func(t *testing.T, w *hostPlanWorld, broken bool)
		reason string
	}{
		"a line": {func(_ *testing.T, w *hostPlanWorld, broken bool) {
			w.lines[0].Status = map[bool]upgradecheck.Status{true: upgradecheck.Fail, false: upgradecheck.Pass}[broken]
		}, "not-offered"},
		"GitHub": {func(_ *testing.T, w *hostPlanWorld, broken bool) {
			w.onSums = nil
			if broken {
				w.onSums = func() error { return &release.UnreachableError{Err: errors.New("no route")} }
			}
		}, "unreachable"},
		"the journal": {func(t *testing.T, w *hostPlanWorld, broken bool) {
			from, to := filepath.Join(w.etc, upgradejournal.File), filepath.Join(w.etc, "aside")
			if !broken {
				from, to = to, from
			}
			if err := os.Rename(from, to); err != nil {
				t.Fatal(err)
			}
		}, "changed"},
	} {
		t.Run(name, func(t *testing.T) {
			w := newHostPlanWorld(t)
			w.approvePlan(t, "0.52.0", "0.53.0", "0.54.0")
			w.upgrade(t)
			c.set(t, w, true)
			for range 4 {
				w.pass(t)
				w.e.clock.add(time.Minute)
			}
			if p := w.plan(t); p.Ended != "" || w.take(t) {
				t.Fatalf("after four minutes: %+v", p)
			}
			c.set(t, w, false)
			w.upgrade(t)
			c.set(t, w, true)
			for range 6 {
				w.pass(t)
				w.e.clock.add(time.Minute)
			}
			w.ended(t, "stopped", c.reason, 2)
		})
	}
}

// What the approval is asked for: releases that are offered, verified now as
// recorded, on a host that needs no read credential.
func TestAHostPlansApproval(t *testing.T) {
	w := newHostPlanWorld(t)
	ask := func(withoutOffsite bool, versions ...string) error {
		_, err := w.svc.RequestPlan(w.e.ctx, w.req(), planID, versions, "", withoutOffsite)
		return err
	}
	if err := ask(true, "0.52.0", "0.53.0"); codeOf(err) != "VALIDATION_FAILED" {
		t.Errorf("without an off-site copy: %v", err)
	}
	if err := ask(false, "0.53.0", "0.54.0"); stateReason(t, err) != "not-offered" {
		t.Errorf("not the next: %v", err)
	}
	w.onSums = func() error { return &release.UnreachableError{Err: errors.New("no route")} }
	if err := ask(false, "0.52.0", "0.53.0"); stateReason(t, err) != "unreachable" {
		t.Errorf("GitHub not reached: %v", err)
	}
	w.onSums = nil
	w.sums["0.52.0"] = strings.Repeat("0", 64)
	if err := ask(false, "0.52.0", "0.53.0"); stateReason(t, err) != "not-as-approved" {
		t.Errorf("another SHA256SUMS than the check's: %v", err)
	}
	w.sums["0.52.0"] = w.all[0].SumsSHA256
	w.hosted.hostedOnly = true
	if err := ask(false, "0.52.0", "0.53.0"); stateReason(t, err) != "read-credential-needed" {
		t.Errorf("a read credential: %v", err)
	}
	w.hosted.hostedOnly = false
	w.lines[1].Status = upgradecheck.Fail
	if err := ask(false, "0.52.0", "0.53.0"); stateReason(t, err) != "not-offered" {
		t.Errorf("a line that fails: %v", err)
	}
	w.lines[1].Status = upgradecheck.Pass
	if err := ask(false, "0.52.0", "0.53.0"); codeOf(err) != "STEP_UP_REQUIRED" {
		t.Errorf("offered: %v", err)
	}
	if p, _ := upgraderequest.ReadPlan(w.data); p != nil {
		t.Errorf("a plan without an approval: %+v", p)
	}
}

// While a plan is active nothing else is accepted, and cancelling it, or its
// step, ends it and the step until the helper takes it. A request of its own
// then takes its place.
func TestAHostPlanIsAloneAndCancelled(t *testing.T) {
	w := newHostPlanWorld(t)
	w.approvePlan(t, "0.52.0", "0.53.0")
	if _, err := w.svc.Request(w.e.ctx, w.req(), "0.52.0", requestID("a"), ""); stateReason(t, err) != "plan-active" {
		t.Fatalf("a request of its own: %v", err)
	}
	w.hosted.hostedOnly = true
	if _, err := w.svc.Request(w.e.ctx, w.req(), "0.52.0", requestID("a"), ""); stateReason(t, err) != "plan-active" {
		t.Fatalf("a request of its own with a read credential: %v", err)
	}
	w.hosted.hostedOnly = false
	w.pass(t)
	st, err := w.svc.CancelPlan(w.e.ctx, w.req(), planID)
	if err != nil || st.State != "cancelled" || st.Cancelled == nil || !*st.Cancelled || w.take(t) {
		t.Fatalf("%+v %v", st, err)
	}
	w.ended(t, "cancelled", "", 0)
	w.file(t, requestID("a"))
	if w.plan(t) != nil {
		t.Fatal("the plan before the request is still shown")
	}

	// Its step's own cancel ends it too.
	w = newHostPlanWorld(t)
	w.approvePlan(t, "0.52.0", "0.53.0")
	w.pass(t)
	if st, err := w.svc.Cancel(w.e.ctx, w.req(), w.plan(t).Steps[0].RequestID); err != nil || !*st.Cancelled || st.Plan.Ended != "cancelled" {
		t.Fatalf("%+v %v", st, err)
	}
	w.ended(t, "cancelled", "", 0)

	// Too late for the step: it goes on, and none follows.
	w = newHostPlanWorld(t)
	w.approvePlan(t, "0.52.0", "0.53.0")
	w.pass(t)
	w.take(t)
	w.says(t, upgraderequest.BackingUp, "")
	if st, err := w.svc.CancelPlan(w.e.ctx, w.req(), planID); err != nil || *st.Cancelled || st.State != "backing-up" {
		t.Fatalf("%+v %v", st, err)
	}
	w.journal(t, "0.51.0", upgradejournal.Done, upgradejournal.Checked)
	w.start("0.52.0")
	w.ended(t, "cancelled", "", 0+1)

	// Cancelled while the step is checked: it is not filed.
	w = newHostPlanWorld(t)
	w.approvePlan(t, "0.52.0", "0.53.0")
	w.onSums = func() error {
		_, err := w.svc.CancelPlan(w.e.ctx, w.req(), planID)
		return err
	}
	w.pass(t)
	if w.take(t) {
		t.Fatal("filed after the cancel")
	}
	w.ended(t, "cancelled", "", 0)
}
