// SPDX-License-Identifier: AGPL-3.0-or-later

package auth_test

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/varlatch/varlatch/go/lib/launcherchan"
	"github.com/varlatch/varlatch/go/lib/release"
	"github.com/varlatch/varlatch/go/lib/upgraderequest"
	"github.com/varlatch/varlatch/go/server/upgradecheck"
	"github.com/varlatch/varlatch/go/server/upgraderequests"
)

const planID = "upl_aaaaaaaaaaaaaaaaaaaaaaaaaa"

// planWorld is an installation three releases behind, with a launcher that
// takes each request id once.
type planWorld struct {
	*containerWorld
	all    []release.PathStep
	lines  []upgradecheck.Line
	taken  []string
	onLine func()
}

func newPlanWorld(t *testing.T) *planWorld {
	t.Helper()
	w := &planWorld{containerWorld: newContainerWorld(t)}
	before := "0.51.0"
	for _, v := range []string{"0.52.0", "0.53.0", "0.54.0"} {
		files := containerReleaseFiles(t, v, before, 7, 7)
		for k, b := range files {
			w.source.files[k] = b
		}
		sum := sha256.Sum256(files[v+"/SHA256SUMS"])
		w.all = append(w.all, release.PathStep{Version: v, SumsSHA256: hex.EncodeToString(sum[:])})
		before = v
	}
	w.lines = []upgradecheck.Line{{ID: upgradecheck.LineLauncher, Status: upgradecheck.Pass}, {ID: upgradecheck.LineBackup, Status: upgradecheck.Pass}}
	w.start("0.51.0")
	return w
}

// start is varlatchd starting as version: nothing kept in memory.
func (w *planWorld) start(version string) {
	old := w.svc
	w.svc = &upgraderequests.Service{DataDir: old.DataDir, Version: version, SchemaVersion: 7, Arch: "amd64", ContainerMode: true, LauncherStatus: old.LauncherStatus,
		ReleaseSource: old.ReleaseSource, Writer: old.Writer, Approvals: old.Approvals, Installation: old.Installation, Now: old.Now,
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
		},
		ContainerPreflight: func(context.Context, string) []upgradecheck.Line {
			if w.onLine != nil {
				w.onLine()
			}
			return w.lines
		}}
}

func (w *planWorld) approvePlan(t *testing.T, withoutOffsite bool, versions ...string) {
	t.Helper()
	_, err := w.svc.RequestPlan(w.e.ctx, w.req(), planID, versions, "", withoutOffsite)
	id, _ := approvalOf(t, err)
	w.approve(t, id)
	st, err := w.svc.RequestPlan(w.e.ctx, w.req(), planID, versions, id, withoutOffsite)
	if err != nil {
		t.Fatal(err)
	}
	if st.Plan == nil || len(st.Plan.Steps) != len(versions) || st.Plan.Reached != 0 {
		t.Fatalf("filed: %+v", st.Plan)
	}
}

func (w *planWorld) pass(t *testing.T) {
	t.Helper()
	if err := w.svc.Pass(w.e.ctx); err != nil {
		t.Fatal(err)
	}
	if err := w.svc.PlanPass(w.e.ctx); err != nil {
		t.Fatal(err)
	}
}

// take is the launcher taking request.json, if it has not seen its id.
func (w *planWorld) take(t *testing.T) bool {
	t.Helper()
	r, err := upgraderequest.ReadContainerRequest(w.data)
	if err != nil {
		t.Fatal(err)
	}
	if r == nil || slices.Contains(w.taken, r.ID) {
		return false
	}
	w.taken = append(w.taken, r.ID)
	w.status.Operation = &launcherchan.OperationStatus{ID: "op_" + r.Version, Kind: r.Kind, RequestID: r.ID, From: w.svc.Version, To: r.Version, Phase: "claimed"}
	return true
}

// finish ends the launcher's operation.
func (w *planWorld) finish(outcome string) {
	op := w.status.Operation
	w.status.Operation = nil
	w.status.LastOperation = &launcherchan.LastOperationSummary{ID: op.ID, Kind: op.Kind, RequestID: op.RequestID, From: op.From, To: op.To, Outcome: outcome,
		FinishedAt: w.e.clock.now().UTC().Format(time.RFC3339Nano)}
}

func (w *planWorld) plan(t *testing.T) *upgraderequests.PlanState {
	t.Helper()
	st, err := w.svc.Read(w.e.ctx)
	if err != nil {
		t.Fatal(err)
	}
	return st.Plan
}

func (w *planWorld) ended(t *testing.T, how, reason string, reached int) {
	t.Helper()
	p := w.plan(t)
	if p == nil || p.Ended != how || p.Reason != reason || p.Reached != reached {
		t.Fatalf("the plan: %+v, want %s %q after %d", p, how, reason, reached)
	}
	n := len(w.taken)
	w.e.clock.add(time.Minute)
	w.pass(t)
	if w.take(t) || len(w.taken) != n {
		t.Fatal("a step followed the end")
	}
	if got := w.events(upgraderequests.PlanEndedEvent); got != 1 {
		t.Fatalf("%d events of the end", got)
	}
}

// One approval carries an installation through every release, each step an
// ordinary request that names it, with varlatchd killed and started again
// after every look, and each step runs once.
func TestAPlanRunsEveryStepOnce(t *testing.T) {
	w := newPlanWorld(t)
	w.approvePlan(t, false, "0.52.0", "0.53.0", "0.54.0")
	for i, s := range w.all {
		for range 3 {
			w.pass(t)
			w.start(w.svc.Version)
		}
		if !w.take(t) || len(w.taken) != i+1 {
			t.Fatalf("%s was not filed: %v, %+v", s.Version, w.taken, w.plan(t))
		}
		for _, phase := range []string{"verified", "stopping"} {
			w.status.Operation.Phase = phase
			w.pass(t)
			w.start(w.svc.Version)
		}
		w.status.Operation.Phase = "held"
		w.start(s.Version)
		w.pass(t)
		if w.take(t) {
			t.Fatal("a step before the one before it was committed")
		}
		w.e.clock.add(5 * time.Minute)
		w.finish("committed")
	}
	w.pass(t)
	w.ended(t, "done", "", 3)
	if n := w.events(upgraderequests.RequestedEvent); n != 3 {
		t.Fatalf("%d requests on record", n)
	}
	if n := w.e.count(`SELECT count(*) FROM audit_events r JOIN audit_events a ON a.event_type = ? AND json_extract(a.metadata, '$.approvalId') = json_extract(r.metadata, '$.approvalId') WHERE r.event_type = ? AND json_extract(r.metadata, '$.planId') = ? AND r.actor_identity_id = ?`,
		upgraderequests.PlanApprovedEvent, upgraderequests.RequestedEvent, planID, w.me.identityID); n != 3 {
		t.Fatalf("%d requests name the plan and its approval", n)
	}
	// An upgrade of its own takes the plan's place.
	if w.plan(t) == nil {
		t.Fatal("the plan's end is not shown")
	}
}

// A crash in the job that files a step, on either side of request.json: the
// same request is filed again, or its event is recorded, and the launcher
// runs it once.
func TestAPlanGoesOnAfterACrashWhileFiling(t *testing.T) {
	for _, withRequest := range []bool{false, true} {
		w := newPlanWorld(t)
		w.approvePlan(t, false, "0.52.0", "0.53.0")
		id := w.plan(t).Steps[0].RequestID
		now := w.e.clock.now()
		file := upgraderequest.NewContainerUpgradeRequest(id, "0.52.0", "stg_cut", w.me.identityID, now)
		b, _ := json.Marshal(upgraderequests.Last{ID: id, From: "0.51.0", Version: "0.52.0", Kind: "upgrade", StagingID: "stg_cut", RequestedBy: w.me.identityID, RequestedAt: file.RequestedAt, ExpiresAt: file.ExpiresAt})
		if err := os.WriteFile(filepath.Join(w.data, upgraderequest.Dir, "last.json"), b, 0o600); err != nil {
			t.Fatal(err)
		}
		if withRequest {
			if err := upgraderequest.WriteContainerRequest(w.data, file); err != nil {
				t.Fatal(err)
			}
		}
		w.start("0.51.0")
		w.pass(t)
		if n := w.events(upgraderequests.RequestedEvent); n != 1 {
			t.Fatalf("request.json %v: %d requests on record", withRequest, n)
		}
		if !w.take(t) || w.taken[0] != id {
			t.Fatalf("request.json %v: the launcher took %v, not %s", withRequest, w.taken, id)
		}
		w.pass(t)
		w.pass(t)
		if w.take(t) || w.events(upgraderequests.RequestedEvent) != 1 {
			t.Fatalf("request.json %v: filed again", withRequest)
		}
	}
}

// The approval is for these releases, in this order, with these SHA256SUMS,
// this plan, and this choice about the off-site copy; and it says so.
func TestAPlansApprovalNamesEveryStep(t *testing.T) {
	w := newPlanWorld(t)
	ask := func(id, approval string, withoutOffsite bool, versions ...string) error {
		_, err := w.svc.RequestPlan(w.e.ctx, w.req(), id, versions, approval, withoutOffsite)
		return err
	}
	for name, versions := range map[string][]string{"not the next": {"0.53.0", "0.54.0"}, "one left out": {"0.52.0", "0.54.0"}, "one more": {"0.52.0", "0.53.0", "0.54.0", "0.55.0"}} {
		if err := ask(planID, "", false, versions...); stateReason(t, err) != "not-offered" {
			t.Errorf("%s: %v", name, err)
		}
	}
	if err := ask(planID, "", false, "0.52.0"); codeOf(err) != "VALIDATION_FAILED" {
		t.Errorf("one release: %v", err)
	}
	if err := ask("upl_x", "", false, "0.52.0", "0.53.0"); codeOf(err) != "VALIDATION_FAILED" {
		t.Errorf("a bad id: %v", err)
	}
	b := upgraderequests.PlanBinding("inst_test", planID, "0.51.0", w.all, false)
	for _, part := range []string{"from 0.51.0 to 0.54.0", "0.52.0, 0.53.0, 0.54.0", "stops 3 times", "go back to 0.53.0 only", planID} {
		if !strings.Contains(b.Summary.Title, part) {
			t.Errorf("the approval does not say %q: %s", part, b.Summary.Title)
		}
	}
	if b := upgraderequests.PlanBinding("inst_test", planID, "0.51.0", w.all, true); !strings.Contains(b.Summary.Title, "WITHOUT an off-site copy") {
		t.Errorf("without an off-site copy: %s", b.Summary.Title)
	}

	id, _ := approvalOf(t, ask(planID, "", false, "0.52.0", "0.53.0"))
	w.approve(t, id)
	other := "upl_" + strings.Repeat("b", 26)
	if ask(planID, id, false, "0.52.0", "0.53.0", "0.54.0") == nil || ask(other, id, false, "0.52.0", "0.53.0") == nil {
		t.Fatal("the approval served for something else")
	}
	was := w.all[1].SumsSHA256
	w.all[1].SumsSHA256 = strings.Repeat("0", 64)
	if ask(planID, id, false, "0.52.0", "0.53.0") == nil {
		t.Fatal("the approval served for another SHA256SUMS")
	}
	w.all[1].SumsSHA256 = was
	if p, _ := upgraderequest.ReadPlan(w.data); p != nil || w.events(upgraderequests.PlanApprovedEvent) != 0 {
		t.Fatalf("a refused plan left %+v", p)
	}
	if err := ask(planID, id, false, "0.52.0", "0.53.0"); err != nil {
		t.Fatal(err)
	}
	// Its id and its approval are used.
	if _, err := w.svc.CancelPlan(w.e.ctx, w.req(), planID); err != nil {
		t.Fatal(err)
	}
	if ask(planID, id, false, "0.52.0", "0.53.0") == nil {
		t.Fatal("the same plan twice")
	}
}

// Whatever no longer is as it was approved ends the plan, before the step.
func TestAPlanStopsWhenSomethingChanged(t *testing.T) {
	done := func(t *testing.T, w *planWorld, outcome string) {
		w.pass(t)
		if !w.take(t) {
			t.Fatal("not filed")
		}
		w.e.clock.add(time.Minute)
		w.finish(outcome)
		if outcome == "committed" {
			w.start(w.svc.Version[:3] + string(w.svc.Version[3]+1) + ".0")
		}
	}
	for name, c := range map[string]struct {
		withoutOffsite bool
		do             func(t *testing.T, w *planWorld)
		how, reason    string
		reached        int
	}{
		"the first is undone":  {do: func(t *testing.T, w *planWorld) { done(t, w, "undone") }, how: "stopped", reason: "undone"},
		"the first is refused": {do: func(t *testing.T, w *planWorld) { done(t, w, "refused") }, how: "stopped", reason: "refused"},
		"the second is undone": {do: func(t *testing.T, w *planWorld) { done(t, w, "committed"); done(t, w, "undone") }, how: "stopped", reason: "undone", reached: 1},
		"two hours are over":   {do: func(t *testing.T, w *planWorld) { done(t, w, "committed"); w.e.clock.add(2 * time.Hour) }, how: "expired", reached: 1},
		"another SHA256SUMS": {do: func(t *testing.T, w *planWorld) {
			done(t, w, "committed")
			w.source.files["0.53.0/SHA256SUMS"] = append(w.source.files["0.53.0/SHA256SUMS"], '\n')
		}, how: "stopped", reason: "not-as-approved", reached: 1},
		"no longer an Installation Admin": {do: func(t *testing.T, w *planWorld) {
			done(t, w, "committed")
			w.e.exec(`UPDATE identities SET installation_admin = false WHERE id = ?`, w.me.identityID)
		}, how: "stopped", reason: "approver", reached: 1},
		"disabled during the download": {do: func(t *testing.T, w *planWorld) {
			w.onLine = func() { w.e.exec(`UPDATE identities SET disabled = true WHERE id = ?`, w.me.identityID) }
		}, how: "stopped", reason: "approver"},
		"two hours are over during the download": {do: func(t *testing.T, w *planWorld) {
			w.onLine = func() { w.onLine = nil; w.e.clock.add(2 * time.Hour) }
		}, how: "expired"},
		"another plan file, between two looks": {do: func(t *testing.T, w *planWorld) {
			w.lines[1].Status = upgradecheck.Fail
			w.pass(t)
			w.lines[1].Status = upgradecheck.Pass
			w.e.clock.add(time.Minute)
			alterPlan(t, w)
		}, how: "stopped", reason: "changed"},
		"another plan file, before a start": {do: func(t *testing.T, w *planWorld) {
			alterPlan(t, w)
			w.start("0.51.0")
		}, how: "stopped", reason: "changed"},
		"the launcher undid the next release before": {do: func(t *testing.T, w *planWorld) {
			done(t, w, "committed")
			w.status.Record.Undone = []string{"0.53.0"}
		}, how: "stopped", reason: "undone", reached: 1},
		"an off-site destination that can be used": {withoutOffsite: true, do: func(t *testing.T, w *planWorld) {
			done(t, w, "committed")
			w.lines = []upgradecheck.Line{w.lines[0], {ID: upgradecheck.LineBackup, Status: upgradecheck.Pass}}
		}, how: "stopped", reason: "offsite-usable", reached: 1},
		"another release runs": {do: func(t *testing.T, w *planWorld) { w.start("0.52.1") }, how: "stopped", reason: "changed"},
		"an irreversible release": {do: func(t *testing.T, w *planWorld) {
			for k, b := range makeIrreversibleReleaseFiles(t, "0.52.0", "0.51.0", 7, 8, 8) {
				w.source.files[k] = b
			}
		}, how: "stopped", reason: "not-as-approved"},
	} {
		t.Run(name, func(t *testing.T) {
			w := newPlanWorld(t)
			if c.withoutOffsite {
				w.lines[1].Status = upgradecheck.Warn
			}
			w.approvePlan(t, c.withoutOffsite, "0.52.0", "0.53.0", "0.54.0")
			c.do(t, w)
			w.pass(t)
			w.ended(t, c.how, c.reason, c.reached)
		})
	}
}

// alterPlan puts another SHA256SUMS in the plan's second step.
func alterPlan(t *testing.T, w *planWorld) {
	t.Helper()
	p, err := upgraderequest.ReadPlan(w.data)
	if err != nil {
		t.Fatal(err)
	}
	p.Steps[1].SumsSHA256 = strings.Repeat("0", 64)
	if err := upgraderequest.WritePlan(w.data, *p); err != nil {
		t.Fatal(err)
	}
}

// deadTUF is Sigstore's TUF repository, not reached.
type deadTUF struct{}

func (deadTUF) Fetch(ctx context.Context) (map[string][]byte, error) {
	return release.FetchTUFBundle(ctx, &http.Client{Transport: deadTransport{}}, release.StagedTUFFetchOptions{})
}

type deadTransport struct{}

func (deadTransport) RoundTrip(*http.Request) (*http.Response, error) {
	return nil, errors.New("no route")
}

// Sigstore's metadata not being reached passes, like any other download.
func TestAPlanWaitsForSigstore(t *testing.T) {
	w := newPlanWorld(t)
	w.approvePlan(t, false, "0.52.0", "0.53.0")
	w.svc.TUFSource = deadTUF{}
	w.pass(t)
	if p := w.plan(t); p.Ended != "" || w.take(t) {
		t.Fatalf("Sigstore not reached: %+v", p)
	}
	w.svc.TUFSource = nil
	w.e.clock.add(time.Minute)
	w.pass(t)
	if !w.take(t) {
		t.Fatal("not filed once Sigstore is reached")
	}
}

// writeLast is a crash after last.json named the plan's step at: no event,
// and request.json only if withRequest.
func (w *planWorld) writeLast(t *testing.T, at int, withRequest bool) {
	t.Helper()
	p := w.plan(t)
	file := upgraderequest.NewContainerUpgradeRequest(p.Steps[at].RequestID, p.Steps[at].Version, "stg_cut", w.me.identityID, w.e.clock.now())
	b, _ := json.Marshal(upgraderequests.Last{ID: file.ID, From: w.svc.Version, Version: file.Version, Kind: "upgrade", StagingID: "stg_cut", RequestedBy: w.me.identityID, RequestedAt: file.RequestedAt, ExpiresAt: file.ExpiresAt})
	if err := os.WriteFile(filepath.Join(w.data, upgraderequest.Dir, "last.json"), b, 0o600); err != nil {
		t.Fatal(err)
	}
	if withRequest {
		if err := upgraderequest.WriteContainerRequest(w.data, file); err != nil {
			t.Fatal(err)
		}
	}
}

// A step's request is on record exactly when it was made: also when the
// launcher finished it before varlatchd could record it, and not when only
// last.json names it.
func TestAPlansRecordAfterACrash(t *testing.T) {
	w := newPlanWorld(t)
	w.approvePlan(t, false, "0.52.0", "0.53.0", "0.54.0")
	w.writeLast(t, 0, true)
	if !w.take(t) {
		t.Fatal("not taken")
	}
	w.finish("committed")
	w.start("0.52.0")
	w.pass(t)
	if n := w.e.count(`SELECT count(*) FROM audit_events WHERE event_type = ? AND json_extract(metadata, '$.to') = '0.52.0'`, upgraderequests.RequestedEvent); n != 1 {
		t.Fatalf("%d requests of the step the launcher made", n)
	}

	w = newPlanWorld(t)
	w.approvePlan(t, false, "0.52.0", "0.53.0")
	w.writeLast(t, 0, false)
	w.e.clock.add(2 * time.Hour)
	w.start("0.51.0")
	w.pass(t)
	w.ended(t, "stopped", "no-answer", 0)
	if n := w.events(upgraderequests.RequestedEvent); n != 0 {
		t.Fatalf("%d requests on record, none was made", n)
	}
}

// A cancellation whose event could not be written, tried again, still
// cancels the step.
func TestCancellingAPlanAgain(t *testing.T) {
	w := newPlanWorld(t)
	w.approvePlan(t, false, "0.52.0", "0.53.0")
	w.pass(t)
	p := w.plan(t).Plan
	if err := upgraderequest.WritePlan(w.data, p.End(upgraderequest.PlanCancelled, "", "", 0, w.e.clock.now())); err != nil {
		t.Fatal(err)
	}
	st, err := w.svc.CancelPlan(w.e.ctx, w.req(), planID)
	if err != nil || st.Cancelled == nil || !*st.Cancelled || st.State != "cancelled" || w.take(t) {
		t.Fatalf("%+v %v", st, err)
	}
	w.ended(t, "cancelled", "", 0)
}

// A plan whose end is on record does not run again when the file's end was
// lost.
func TestAPlanOverOnRecordStaysOver(t *testing.T) {
	w := newPlanWorld(t)
	w.approvePlan(t, false, "0.52.0", "0.53.0")
	active := w.plan(t).Plan
	if _, err := w.svc.CancelPlan(w.e.ctx, w.req(), planID); err != nil {
		t.Fatal(err)
	}
	if err := upgraderequest.WritePlan(w.data, active); err != nil {
		t.Fatal(err)
	}
	w.start("0.51.0")
	w.pass(t)
	if w.take(t) || w.plan(t) != nil {
		t.Fatalf("it runs again: %+v", w.plan(t))
	}
}

// Without last.json, a step the launcher runs is not said to be cancelled;
// its plan ends.
func TestCancellingAStepWhoseRecordIsLost(t *testing.T) {
	w := newPlanWorld(t)
	w.approvePlan(t, false, "0.52.0", "0.53.0")
	w.pass(t)
	w.take(t)
	if err := os.Remove(filepath.Join(w.data, upgraderequest.Dir, "last.json")); err != nil {
		t.Fatal(err)
	}
	st, err := w.svc.Cancel(w.e.ctx, w.req(), w.taken[0])
	if err != nil || st.Cancelled == nil || *st.Cancelled || st.Plan.Ended != "cancelled" {
		t.Fatalf("%+v %v", st, err)
	}
}

// A download that fails, or a pre-flight line that does not pass yet, is
// tried again for five minutes; then the plan ends.
func TestAPlanWaitsForWhatPasses(t *testing.T) {
	w := newPlanWorld(t)
	w.approvePlan(t, false, "0.52.0", "0.53.0")
	w.lines[1].Status = upgradecheck.Fail
	for range 4 {
		w.pass(t)
		w.e.clock.add(time.Minute)
	}
	if p := w.plan(t); p.Ended != "" || w.take(t) {
		t.Fatalf("after four minutes: %+v", p)
	}
	w.lines[1].Status = upgradecheck.Pass
	w.pass(t)
	if !w.take(t) {
		t.Fatal("not filed once the line passes")
	}
	w.finish("committed")
	w.start("0.52.0")
	w.lines[1].Status = upgradecheck.Fail
	for range 6 {
		w.pass(t)
		w.e.clock.add(time.Minute)
	}
	w.ended(t, "stopped", "not-offered", 1)
}

// While a plan is active nothing else is accepted, and cancelling it, or its
// step, ends it and the step where that is still possible.
func TestAPlanIsAloneAndCancelled(t *testing.T) {
	w := newPlanWorld(t)
	w.approvePlan(t, false, "0.52.0", "0.53.0")
	refused := func() {
		t.Helper()
		for _, kind := range []string{upgraderequest.KindUpgrade, upgraderequest.KindRollback} {
			v := map[string]string{upgraderequest.KindUpgrade: "0.52.0"}[kind]
			if _, err := w.svc.RequestWithKind(w.e.ctx, w.req(), kind, v, requestID("b"), ""); stateReason(t, err) != "plan-active" {
				t.Fatalf("%s during a plan: %v", kind, err)
			}
		}
		if _, err := w.svc.UploadContainer(w.e.ctx, w.req(), "0.52.0", requestID("b"), strings.Repeat("a", 64), "", nil); stateReason(t, err) != "plan-active" {
			t.Fatalf("an upload during a plan: %v", err)
		}
		if _, err := w.svc.RequestPlan(w.e.ctx, w.req(), "upl_"+strings.Repeat("b", 26), []string{"0.52.0", "0.53.0"}, "", false); stateReason(t, err) != "plan-active" {
			t.Fatalf("a plan during a plan: %v", err)
		}
	}
	refused()
	w.pass(t)
	refused()
	st, err := w.svc.CancelPlan(w.e.ctx, w.req(), planID)
	if err != nil || st.Cancelled == nil || !*st.Cancelled || st.State != "cancelled" || st.Plan.Ended != "cancelled" {
		t.Fatalf("cancelled: %+v %+v %v", st, st.Plan, err)
	}
	w.ended(t, "cancelled", "", 0)

	// Cancelling the step's request, too late for the step.
	w = newPlanWorld(t)
	w.approvePlan(t, false, "0.52.0", "0.53.0")
	w.pass(t)
	w.take(t)
	w.status.Operation.Phase = "stopping"
	st, err = w.svc.Cancel(w.e.ctx, w.req(), w.taken[0])
	if err != nil || st.Cancelled == nil || *st.Cancelled || st.Plan.Ended != "cancelled" {
		t.Fatalf("too late: %+v %+v %v", st, st.Plan, err)
	}
	w.finish("committed")
	w.start("0.52.0")
	w.ended(t, "cancelled", "", 1)

	// Cancelled while the step's release is downloaded.
	w = newPlanWorld(t)
	w.approvePlan(t, false, "0.52.0", "0.53.0")
	w.onLine = func() {
		w.onLine = nil
		if _, err := w.svc.CancelPlan(w.e.ctx, w.req(), planID); err != nil {
			t.Error(err)
		}
	}
	w.pass(t)
	w.ended(t, "cancelled", "", 0)
	if left, _ := os.ReadDir(filepath.Join(w.data, upgraderequest.StagingDir)); len(left) != 0 {
		t.Fatalf("the download is left: %v", left)
	}
	// Then an ordinary upgrade is accepted, and replaces the plan.
	id := w.askAndApprove(t, upgraderequest.KindUpgrade, "0.52.0", requestID("c"))
	if st, err := w.svc.RequestWithKind(w.e.ctx, w.req(), upgraderequest.KindUpgrade, "0.52.0", requestID("c"), id); err != nil || st.Plan != nil {
		t.Fatalf("after the plan: %+v %v", st.Plan, err)
	}

	// Cancelled during the download by the id of the step's request, which is
	// not filed yet: the
	// first step's, and the second's while the last request is the first's.
	for _, at := range []int{0, 1} {
		w = newPlanWorld(t)
		w.approvePlan(t, false, "0.52.0", "0.53.0", "0.54.0")
		if at == 1 {
			w.pass(t)
			w.take(t)
			w.finish("committed")
			w.start("0.52.0")
		}
		steps := w.plan(t).Steps
		w.onLine = func() {
			w.onLine = nil
			if _, err := w.svc.Cancel(w.e.ctx, w.req(), steps[at+1].RequestID); codeOf(err) != "RESOURCE_NOT_FOUND" {
				t.Errorf("a step that is not next: %v", err)
			}
			st, err := w.svc.Cancel(w.e.ctx, w.req(), steps[at].RequestID)
			if err != nil || st.Cancelled == nil || !*st.Cancelled || st.Plan.Ended != "cancelled" {
				t.Errorf("step %d while it downloads: %+v %v", at+1, st, err)
			}
		}
		w.pass(t)
		w.ended(t, "cancelled", "", at)
	}
}

// Only the approved plan is run: a file without the approval's record (a
// crash before the commit, a restored database) and one that cannot be read
// are removed. TestAPlanStopsWhenSomethingChanged has one that says
// something else.
func TestOnlyTheApprovedPlanRuns(t *testing.T) {
	path := func(w *planWorld) string { return filepath.Join(w.data, upgraderequest.Dir, upgraderequest.PlanFile) }
	for name, change := range map[string]func(t *testing.T, w *planWorld, p upgraderequest.Plan){
		"no approval on record": func(t *testing.T, w *planWorld, p upgraderequest.Plan) {
			p.ID = "upl_" + strings.Repeat("c", 26)
			if err := upgraderequest.WritePlan(w.data, p); err != nil {
				t.Fatal(err)
			}
		},
		"damaged": func(t *testing.T, w *planWorld, p upgraderequest.Plan) {
			if err := os.WriteFile(path(w), []byte(`{"format":1`), 0o600); err != nil {
				t.Fatal(err)
			}
		},
	} {
		w := newPlanWorld(t)
		w.approvePlan(t, false, "0.52.0", "0.53.0")
		p, err := upgraderequest.ReadPlan(w.data)
		if err != nil {
			t.Fatal(err)
		}
		change(t, w, *p)
		w.start("0.51.0")
		w.pass(t)
		if _, err := os.Lstat(path(w)); !os.IsNotExist(err) || w.take(t) {
			t.Errorf("%s: the plan is still there (%v), or ran", name, err)
		}
	}
}
