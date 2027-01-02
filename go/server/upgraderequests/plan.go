// SPDX-License-Identifier: AGPL-3.0-or-later

package upgraderequests

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/varlatch/varlatch/go/lib/launcherchan"
	"github.com/varlatch/varlatch/go/lib/release"
	"github.com/varlatch/varlatch/go/lib/storage"
	"github.com/varlatch/varlatch/go/lib/upgradejournal"
	"github.com/varlatch/varlatch/go/lib/upgraderequest"
	"github.com/varlatch/varlatch/go/server/audit"
	"github.com/varlatch/varlatch/go/server/auth"
	"github.com/varlatch/varlatch/go/server/domainerr"
	"github.com/varlatch/varlatch/go/server/jsvalue"
	"github.com/varlatch/varlatch/go/server/upgradecheck"
)

// A plan is several upgrades that one approval covers (ADR-0080 Decision 3).
// Each step is an ordinary upgrade, with its own verification, backup and
// automatic undo; the container launcher, or the host helper (plan_host.go),
// does not know that there is a plan. varlatchd files the first step, and the
// release that step brings files the next.
//
// It fails closed: a step is filed only while everything the approval was
// given for still holds, and anything else ends the plan.

// PlanPatience is how long a step may wait for something that passes by
// itself (a download, a pre-flight line just after a restart) before the
// plan ends.
const PlanPatience = 5 * time.Minute

// planRetryEvery is how often a step that has to wait is tried.
const planRetryEvery = 20 * time.Second

// planStageTimeout bounds one step's download.
const planStageTimeout = 15 * time.Minute

// The reasons a plan stops with, beside those of a refused filing.
const (
	planChanged  = "changed"
	planApprover = "approver"
)

// PlanBinding is the step-up approval for one plan: this installation, the
// plan's id, the running release, and every step in order with the SHA-256
// of its signed SHA256SUMS.
func PlanBinding(installation, planID, from string, steps []release.PathStep, withoutOffsite bool) auth.Binding {
	var body []any
	var names []string
	for _, st := range steps {
		body = append(body, jsvalue.Object{{Key: "sumsSha256", Value: st.SumsSHA256}, {Key: "version", Value: st.Version}})
		names = append(names, st.Version)
	}
	n := len(steps)
	to, before := names[n-1], names[n-2]
	title := fmt.Sprintf("Upgrade Varlatch from %s to %s in %d steps, one after the other: %s. ", from, to, n, strings.Join(names, ", "))
	if withoutOffsite {
		title = fmt.Sprintf("Upgrade Varlatch from %s to %s WITHOUT an off-site copy, in %d steps, one after the other: %s. ", from, to, n, strings.Join(names, ", "))
	}
	title += fmt.Sprintf("Varlatch stops %d times, about a minute each. Every step is verified and backed up, and undone if it fails; then no step follows. Afterwards you can go back to %s only. ", n, before)
	b := auth.Binding{
		Operation: Operation, Target: map[string]string{"installationId": installation},
		Body:    jsvalue.Object{{Key: "from", Value: from}, {Key: "kind", Value: "plan"}, {Key: "planId", Value: planID}, {Key: "steps", Value: body}},
		Query:   map[string]string{},
		Summary: auth.ApprovalSummary{Changes: []auth.ApprovalChange{{Field: "version", From: &from, To: &to}}},
	}
	if withoutOffsite {
		b.Body = append(b.Body.(jsvalue.Object), jsvalue.Member{Key: "withoutOffsiteBackup", Value: true})
		title += noOffsiteSentence + " "
	}
	b.Summary.Title = title + "Plan " + planID
	return b
}

// PlanState is a plan as GET /v1/installation/upgrade-request answers it.
type PlanState struct {
	upgraderequest.Plan
	// Reached is how many of its steps are done.
	Reached int
}

// JS is the answer's plan.
func (p PlanState) JS() jsvalue.Object {
	orNil := func(v string) any {
		if v == "" {
			return nil
		}
		return v
	}
	steps := make([]any, 0, len(p.Steps))
	for _, st := range p.Steps {
		steps = append(steps, jsvalue.Object{{Key: "version", Value: st.Version}, {Key: "requestId", Value: st.RequestID}})
	}
	return jsvalue.Object{
		{Key: "id", Value: p.ID}, {Key: "from", Value: p.From}, {Key: "steps", Value: steps}, {Key: "reached", Value: p.Reached},
		{Key: "requestedBy", Value: p.RequestedBy}, {Key: "requestedAt", Value: p.RequestedAt}, {Key: "expiresAt", Value: p.ExpiresAt},
		{Key: "withoutOffsiteBackup", Value: p.WithoutOffsiteBackup},
		{Key: "ended", Value: orNil(p.Ended)}, {Key: "reason", Value: orNil(p.Reason)}, {Key: "detail", Value: orNil(p.Detail)}, {Key: "endedAt", Value: orNil(p.EndedAt)},
	}
}

// readPlan is the plan to show, nil for none or one that cannot be read
// (PlanPass removes that one).
func (s *Service) readPlan() *PlanState {
	p, err := upgraderequest.ReadPlan(s.DataDir)
	if err != nil || p == nil {
		return nil
	}
	return &PlanState{Plan: *p, Reached: s.reached(*p)}
}

func (s *Service) reached(p upgraderequest.Plan) int {
	// A step under way when the plan ended can still be done after it.
	return max(p.Reached, p.At(s.Version))
}

// planInTheWay refuses to file a request that is not planID's ("" for a
// request of its own) while a plan is active, and a step of a plan that is
// not. The caller holds s.mu.
func (s *Service) planInTheWay(planID string) error {
	p, err := upgraderequest.ReadPlan(s.DataDir)
	active := err == nil && p != nil && p.Ended == ""
	switch {
	case planID == "" && active:
		return stateChanged("plan-active", "An upgrade through several releases is under way: wait for it, or cancel it")
	case planID != "" && (!active || p.ID != planID):
		return stateChanged("plan-over", "The upgrade through several releases is over")
	}
	return nil
}

// RequestPlan files the plan of versions, in order, with planID, by the
// requester, consuming approvalID ("" asks for one: STEP_UP_REQUIRED). The
// versions are what the requester was shown: the start of the releases that
// the pre-flight says one approval can cover, two at least. PlanPass files
// the first step.
func (s *Service) RequestPlan(ctx context.Context, req auth.Requester, planID string, versions []string, approvalID string, withoutOffsite bool) (State, error) {
	if !s.PlansAvailable() {
		return State{}, domainerr.NotFound("Upgrade plan")
	}
	if withoutOffsite && !s.ContainerMode {
		return State{}, hostBacksUpOffsite()
	}
	if !upgraderequest.ValidPlanID(planID) {
		return State{}, &domainerr.Error{Code: "VALIDATION_FAILED", Message: "planId must be a fresh upl_ id"}
	}
	if len(versions) < 2 || len(versions) > upgraderequest.MaxPlanSteps {
		return State{}, &domainerr.Error{Code: "VALIDATION_FAILED", Message: fmt.Sprintf("versions must name 2 to %d releases", upgraderequest.MaxPlanSteps)}
	}
	installation, err := s.Installation(ctx)
	if err != nil {
		return State{}, err
	}
	if !s.ContainerMode && approvalID == "" {
		// Before a person approves: whether this varlatchd can check a step.
		steps, err := offeredTogether(s.Preflight(ctx), versions)
		if err != nil {
			return State{}, err
		}
		if err := s.checkSums(ctx, steps[0].Version, steps[0].SumsSHA256); err != nil {
			return State{}, err
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.fetching {
		return State{}, stateChanged("pending", "Another upgrade request is currently downloading its release")
	}
	if err := s.planInTheWay(""); err != nil {
		return State{}, err
	}
	if cur := s.current(); !cur.Final() {
		return State{}, stateChanged("pending", "Another upgrade request is pending or running: wait for it, or cancel it before Varlatch stops")
	}
	r := s.Preflight(ctx)
	steps, err := offeredTogether(r, versions)
	if err != nil {
		return State{}, err
	}
	if s.ContainerMode {
		ls := s.LauncherStatus()
		if ls == nil || ls.Record == nil || !ls.Record.Usable {
			return State{}, stateChanged("not-offered", "The container launcher is not ready in managed mode")
		}
		if err := s.checkContainerUpgradeOffered(ctx, ls, versions[0], withoutOffsite); err != nil {
			return State{}, err
		}
	} else if err := s.checkHostStep(r, versions[0]); err != nil {
		return State{}, err
	}
	b := PlanBinding(installation, planID, s.Version, steps, withoutOffsite)
	if approvalID == "" {
		return State{}, s.Approvals.StepUpRequired(ctx, req, b)
	}
	plan, err := upgraderequest.NewPlan(planID, s.Version, steps, req.IdentityID, withoutOffsite, s.now())
	if err != nil {
		return State{}, err
	}
	written := false
	err = s.Writer.Job(ctx, nil, func(ctx context.Context, tx *storage.Tx) error {
		if used, err := planEvent(ctx, tx, PlanApprovedEvent, planID); err != nil {
			return err
		} else if used != nil {
			return stateChanged("plan-id-used", "This plan id was used: start again for a new one")
		}
		approval, err := s.Approvals.ConsumeApproval(ctx, tx, req, approvalID, b)
		if err != nil {
			return err
		}
		var list []any
		for _, st := range plan.Steps {
			list = append(list, jsvalue.Object{{Key: "version", Value: st.Version}, {Key: "sumsSha256", Value: st.SumsSHA256}, {Key: "requestId", Value: st.RequestID}})
		}
		actor := req.IdentityID
		if _, err := audit.Record(ctx, tx, audit.Event{Type: PlanApprovedEvent, Decision: audit.Info, ActorIdentityID: &actor, Metadata: jsvalue.Object{
			{Key: "planId", Value: planID}, {Key: "planSha256", Value: plan.Digest()}, {Key: "from", Value: s.Version}, {Key: "to", Value: versions[len(versions)-1]}, {Key: "steps", Value: list},
			{Key: "expiresAt", Value: plan.ExpiresAt}, {Key: "withoutOffsiteBackup", Value: withoutOffsite},
			{Key: "approvalId", Value: approval.ID}, {Key: "passkeyId", Value: approval.PasskeyID}, {Key: "userVerified", Value: approval.UserVerified},
		}}); err != nil {
			return err
		}
		// The file last. One left by a crash before the commit has no event,
		// and is not run (PlanPass).
		written = true
		return upgraderequest.WritePlan(s.DataDir, plan)
	})
	if err != nil {
		if written {
			if rerr := upgraderequest.RemovePlan(s.DataDir); rerr != nil && s.Log != nil {
				s.Log.Warn("an upgrade plan whose approval was not recorded could not be removed; it is not run", "plan", planID, "error", rerr)
			}
		}
		return State{}, err
	}
	s.trouble = planTrouble{}
	return s.Read(ctx)
}

// offeredTogether is the steps to versions, when they are the start of the
// releases r says one approval can cover.
func offeredTogether(r upgradecheck.Report, versions []string) ([]release.PathStep, error) {
	if len(versions) <= len(r.Together) {
		steps := r.Together[:len(versions)]
		if slices.EqualFunc(steps, versions, func(st release.PathStep, v string) bool { return st.Version == v }) {
			return steps, nil
		}
	}
	return nil, stateChanged("not-offered", "These releases are not offered together now: look at the Updates tab again")
}

// approvedPlan is what the approval's audit event says of a plan.
type approvedPlan struct {
	approvalID, digest string
}

// planEvent is the event of typ that names planID, nil for none.
func planEvent(ctx context.Context, db interface {
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}, typ, planID string) (*approvedPlan, error) {
	var a approvedPlan
	err := db.QueryRowContext(ctx, `SELECT coalesce(json_extract(metadata, '$.approvalId'), ''), coalesce(json_extract(metadata, '$.planSha256'), '') FROM audit_events WHERE event_type = ? AND json_extract(metadata, '$.planId') = ? LIMIT 1`, typ, planID).Scan(&a.approvalID, &a.digest)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &a, nil
}

// CancelPlan ends the plan planID, and cancels the step under way where that
// is still possible, by the requester. The state's Cancelled is false when a
// step goes on (too late), or the plan was over.
func (s *Service) CancelPlan(ctx context.Context, req auth.Requester, planID string) (State, error) {
	if !s.PlansAvailable() {
		return State{}, domainerr.NotFound("Upgrade plan")
	}
	s.mu.Lock()
	p, _ := upgraderequest.ReadPlan(s.DataDir)
	if p == nil || p.ID != planID {
		s.mu.Unlock()
		return State{}, domainerr.NotFound("Upgrade plan")
	}
	was := p.Ended == ""
	if was {
		if err := s.endPlan(ctx, *p, upgraderequest.PlanCancelled, "", "", req.IdentityID); err != nil {
			s.mu.Unlock()
			return State{}, err
		}
	}
	st := s.current()
	s.mu.Unlock()
	// Also when the plan was over: a cancellation tried again after its event
	// could not be written still has the step to cancel.
	if st.Request != nil && !st.Final() && p.Step(func(x upgraderequest.PlanStep) bool { return x.RequestID == st.Request.ID }) >= 0 {
		return s.Cancel(ctx, req, st.Request.ID)
	}
	out, err := s.Read(ctx)
	out.Cancelled = &was
	return out, err
}

// endPlan ends p: the file first, so that no step follows, then its event,
// which PlanPass records if a crash comes between. The caller holds s.mu.
func (s *Service) endPlan(ctx context.Context, p upgraderequest.Plan, how, reason, detail, actor string) error {
	p = p.End(how, reason, detail, s.reached(p), s.now())
	if err := upgraderequest.WritePlan(s.DataDir, p); err != nil {
		return err
	}
	s.trouble = planTrouble{}
	return s.recordPlanEnd(ctx, p, actor)
}

// recordPlanEnd records the end of p, once.
func (s *Service) recordPlanEnd(ctx context.Context, p upgraderequest.Plan, actor string) error {
	key := p.ID + "/" + p.Ended
	if s.planSeen == key {
		return nil
	}
	meta := jsvalue.Object{{Key: "planId", Value: p.ID}, {Key: "from", Value: p.From}, {Key: "to", Value: p.Steps[len(p.Steps)-1].Version},
		{Key: "outcome", Value: p.Ended}, {Key: "reached", Value: p.Reached}, {Key: "steps", Value: len(p.Steps)}}
	if p.Reason != "" {
		meta = append(meta, jsvalue.Member{Key: "reason", Value: p.Reason})
	}
	if p.Detail != "" {
		meta = append(meta, jsvalue.Member{Key: "detail", Value: p.Detail})
	}
	e := audit.Event{Type: PlanEndedEvent, Decision: audit.Info, Metadata: meta}
	if actor != "" {
		e.ActorIdentityID = &actor
	}
	err := s.Writer.Job(ctx, nil, func(ctx context.Context, tx *storage.Tx) error {
		if done, err := planEvent(ctx, tx, PlanEndedEvent, p.ID); err != nil || done != nil {
			return err
		}
		_, err := audit.Record(ctx, tx, e)
		return err
	})
	if err == nil {
		s.planSeen = key
	}
	return err
}

// planDo is what to do with a plan now.
type planDo int

const (
	planWait  planDo = iota // a step is under way
	planFile                // file the step At
	planRetry               // what is seen does not fit yet: for PlanPatience at most
	planEnd                 // end it
)

// planMove is decidePlan's answer.
type planMove struct {
	do                  planDo
	at                  int
	how, reason, detail string
}

// decidePlan is what to do with an active plan, from what survives a crash
// at any point: the release that runs, what the launcher says, the last
// request filed (st, readContainer's), and whether a step's request is on
// record (filed).
func decidePlan(p upgraderequest.Plan, running string, ls *launcherchan.Status, st State, filed func(requestID string) (bool, error), now time.Time) (planMove, error) {
	stop := func(reason, detail string) (planMove, error) {
		return planMove{do: planEnd, how: upgraderequest.PlanStopped, reason: reason, detail: detail}, nil
	}
	retry := func(detail string) (planMove, error) {
		return planMove{do: planRetry, how: upgraderequest.PlanStopped, reason: planChanged, detail: detail}, nil
	}
	at := p.At(running)
	if at < 0 {
		return stop(planChanged, "Varlatch runs "+running+", which is not a release of this plan")
	}
	if ls == nil || ls.Record == nil || !ls.Record.Usable {
		return planMove{do: planWait}, nil
	}
	step := func(requestID string) int {
		return p.Step(func(s upgraderequest.PlanStep) bool { return s.RequestID == requestID })
	}
	if op := ls.Operation; op != nil {
		if step(op.RequestID) >= 0 {
			return planMove{do: planWait}, nil
		}
		return stop(planChanged, "The launcher runs another "+op.Kind)
	}
	last := ls.LastOperation
	k := -1
	if last != nil {
		k = step(last.RequestID)
	}
	switch {
	case k >= 0 && k == at-1 && last.Outcome == "committed":
		// The step before is done.
	case k >= 0 && k == at && last.Outcome != "committed":
		reason := last.Outcome
		switch last.Outcome {
		case "cancelled":
			return planMove{do: planEnd, how: upgraderequest.PlanCancelled}, nil
		case "refused":
			reason = classifyLauncherRefusal(last.Reason)
		case "undone", "interrupted":
		default:
			reason = "failed"
		}
		return stop(reason, last.Reason)
	case k >= 0:
		return retry("The launcher's last upgrade is not the one that leads to " + running)
	case last != nil && finishedAfter(last, p.Requested()):
		return stop(planChanged, "The launcher made another "+last.Kind+" since")
	case at > 0:
		return retry("The launcher does not name the upgrade to " + running + " as this plan's")
	}
	if at == len(p.Steps) {
		return planMove{do: planEnd, how: upgraderequest.PlanDone}, nil
	}
	id := p.Steps[at].RequestID
	was, err := filed(id)
	if err != nil {
		return planMove{}, err
	}
	if st.Request != nil && st.Request.ID == id {
		switch {
		case st.State == string(upgraderequest.Taken) && !was:
			// Cut off between last.json and the commit. If the launcher did
			// get the request, it takes the same id only once.
		case !st.Final():
			return planMove{do: planWait}, nil
		case st.State == "cancelled":
			return planMove{do: planEnd, how: upgraderequest.PlanCancelled}, nil
		default:
			return stop("no-answer", "The launcher did not take the upgrade to "+p.Steps[at].Version)
		}
	} else if !st.Final() {
		return planMove{do: planWait}, nil
	} else if was {
		return stop(planChanged, "The record of the upgrade to "+p.Steps[at].Version+" is gone")
	}
	if !p.Current(now) {
		return planMove{do: planEnd, how: upgraderequest.PlanExpired}, nil
	}
	return planMove{do: planFile, at: at}, nil
}

func finishedAfter(op *launcherchan.LastOperationSummary, t time.Time) bool {
	at, err := time.Parse(time.RFC3339, op.FinishedAt)
	return err == nil && at.After(t)
}

// planTrouble is since when a plan's step cannot be filed, and when it is
// tried again.
type planTrouble struct {
	key         string
	since, next time.Time
}

// WatchPlan runs PlanPass until ctx ends, each WatchEvery, while admit lets
// it. It has a loop of its own: a pass that files a step downloads a
// release, and Watch must go on.
func (s *Service) WatchPlan(ctx context.Context, admit func() (leave func(), ok bool)) {
	tick := time.NewTicker(WatchEvery)
	defer tick.Stop()
	logged := ""
	for {
		if leave, ok := admit(); ok {
			err := s.PlanPass(ctx)
			leave()
			switch {
			case err == nil:
				logged = ""
			case ctx.Err() == nil && s.Log != nil && logged != err.Error():
				logged = err.Error()
				s.Log.Warn("the upgrade plan's watch", "error", err)
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
	}
}

// PlanPass is one look at the plan: it files the next step, ends the plan,
// or waits.
func (s *Service) PlanPass(ctx context.Context) error {
	plan, at, err := s.planNext(ctx)
	if err != nil || plan == nil {
		return err
	}
	defer func() {
		s.mu.Lock()
		s.fetching = false
		s.mu.Unlock()
	}()
	if s.ContainerMode {
		err = s.fileStep(ctx, *plan, at)
	} else {
		err = s.fileHostStep(ctx, *plan, at)
	}
	if err != nil && ctx.Err() != nil {
		return ctx.Err() // varlatchd stops: the next one goes on
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err == nil {
		s.trouble = planTrouble{}
		return nil
	}
	reason, detail, passes := "error", "The next step could not be filed", true
	var de *domainerr.Error
	if errors.As(err, &de) {
		detail = de.Message
		if v, ok := de.Details.Get("reason"); ok {
			reason, _ = v.(string)
		}
		switch reason {
		case "plan-over":
			return nil // cancelled meanwhile
		case "not-offered", "offsite-confirmation-required", "pending", "unreachable", "error":
		default:
			passes = false
		}
	} else if s.Log != nil {
		s.Log.Warn("the next step of an upgrade plan could not be filed", "plan", plan.ID, "version", plan.Steps[at].Version, "error", err)
	}
	m := planMove{how: upgraderequest.PlanStopped, reason: reason, detail: detail}
	if reason == "expired" {
		m = planMove{how: upgraderequest.PlanExpired}
	}
	return s.planTroubled(ctx, *plan, at, m, passes)
}

// planTroubled waits for what keeps a step from being filed to pass, or ends
// the plan: at once when it does not pass by itself, else after
// PlanPatience. The caller holds s.mu.
func (s *Service) planTroubled(ctx context.Context, was upgraderequest.Plan, at int, m planMove, passes bool) error {
	p, err := upgraderequest.ReadPlan(s.DataDir)
	if err != nil || p == nil || p.ID != was.ID || p.Ended != "" {
		return err // cancelled meanwhile
	}
	now, key := s.now(), p.ID+"/"+strconv.Itoa(at)
	if s.trouble.key != key || now.Before(s.trouble.since) {
		s.trouble = planTrouble{key: key, since: now}
	}
	if passes && now.Sub(s.trouble.since) < PlanPatience {
		s.trouble.next = now.Add(planRetryEvery)
		return nil
	}
	return s.endPlan(ctx, *p, m.how, m.reason, m.detail, "")
}

// planNext is the plan whose step at is to be filed now, with s.fetching
// taken; nil when there is nothing to file.
func (s *Service) planNext(ctx context.Context) (*upgraderequest.Plan, int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	p, err := upgraderequest.ReadPlan(s.DataDir)
	if err != nil {
		// Not known to be what was approved: gone, whatever it was.
		s.warnOnce(upgraderequest.PlanFile, err)
		return nil, 0, upgraderequest.RemovePlan(s.DataDir)
	}
	if p == nil {
		return nil, 0, nil
	}
	if p.Ended != "" {
		return nil, 0, s.recordPlanEnd(ctx, *p, "")
	}
	reader := s.Writer.Store.Reader()
	if s.planSeen != p.ID {
		a, err := planEvent(ctx, reader, PlanApprovedEvent, p.ID)
		if err != nil {
			return nil, 0, err
		}
		if a == nil {
			if s.Log != nil {
				s.Log.Warn("an upgrade plan without the record of its approval was removed: nothing was upgraded with it", "plan", p.ID)
			}
			return nil, 0, upgraderequest.RemovePlan(s.DataDir)
		}
		if a.digest != p.Digest() {
			return nil, 0, s.endPlan(ctx, *p, upgraderequest.PlanStopped, planChanged, "The plan in the data directory is not the one that was approved", "")
		}
		// Over on record, and active in the file: a power failure lost the
		// file's end. It does not run again.
		if over, err := planEvent(ctx, reader, PlanEndedEvent, p.ID); err != nil {
			return nil, 0, err
		} else if over != nil {
			return nil, 0, upgraderequest.RemovePlan(s.DataDir)
		}
		s.planSeen = p.ID
	}
	if s.fetching {
		return nil, 0, nil
	}
	st := s.current()
	m, err := s.decide(ctx, *p, st)
	if err != nil {
		return nil, 0, err
	}
	if err := s.recordStep(ctx, *p, st, m); err != nil {
		return nil, 0, err
	}
	switch m.do {
	case planWait:
		s.trouble = planTrouble{}
	case planEnd:
		return nil, 0, s.endPlan(ctx, *p, m.how, m.reason, m.detail, "")
	case planRetry:
		return nil, 0, s.planTroubled(ctx, *p, p.At(s.Version), m, true)
	case planFile:
		if s.trouble.key == p.ID+"/"+strconv.Itoa(m.at) && s.now().Before(s.trouble.next) {
			return nil, 0, nil
		}
		s.fetching = true
		return p, m.at, nil
	}
	return nil, 0, nil
}

// decide is what to do with p now, the last request being as st says. The
// caller holds s.mu.
func (s *Service) decide(ctx context.Context, p upgraderequest.Plan, st State) (planMove, error) {
	filed := func(id string) (bool, error) {
		var n int
		err := s.Writer.Store.Reader().QueryRowContext(ctx, `SELECT count(*) FROM audit_events WHERE event_type = ? AND json_extract(metadata, '$.requestId') = ?`, RequestedEvent, id).Scan(&n)
		return n > 0, err
	}
	if !s.ContainerMode {
		j, err := upgradejournal.ReadWith(readFile, s.ConfigDir)
		return decideHostPlan(p, s.Version, j, err, st, filed, s.now())
	}
	var ls *launcherchan.Status
	if s.LauncherStatus != nil {
		ls = s.LauncherStatus()
	}
	return decidePlan(p, s.Version, ls, st, filed, s.now())
}

// recordStep records the request of a step that the launcher or the host got,
// or can still take, although a crash came before its event was committed. One that
// is filed again now gets its event then, and one that only last.json names
// was never made.
func (s *Service) recordStep(ctx context.Context, p upgraderequest.Plan, st State, m planMove) error {
	got := st.State == "waiting" || st.OperationID != "" || !s.ContainerMode && saidByHost(st)
	if st.Request == nil || st.Request.ID == s.stepSeen || !got {
		return nil
	}
	i := p.Step(func(x upgraderequest.PlanStep) bool { return x.RequestID == st.Request.ID })
	if i < 0 || m.do == planFile && m.at == i {
		return nil
	}
	a, err := planEvent(ctx, s.Writer.Store.Reader(), PlanApprovedEvent, p.ID)
	if err != nil || a == nil {
		return err
	}
	by := p.RequestedBy
	if _, err := s.recordOnce(ctx, st.Request.ID, audit.Event{Type: RequestedEvent, Decision: audit.Info, ActorIdentityID: &by, Metadata: append(jsvalue.Object{
		{Key: "from", Value: st.Request.From}, {Key: "to", Value: st.Request.Version}, {Key: "kind", Value: upgraderequest.KindUpgrade}, {Key: "requestId", Value: st.Request.ID}, {Key: "expiresAt", Value: st.Request.ExpiresAt},
	}, planAuthority(p, i, a.approvalID)...)}); err != nil {
		return err
	}
	s.stepSeen = st.Request.ID
	return nil
}

// planAuthority is what a step's event says authorized it.
func planAuthority(p upgraderequest.Plan, at int, approvalID string) jsvalue.Object {
	return jsvalue.Object{{Key: "planId", Value: p.ID}, {Key: "step", Value: at + 1}, {Key: "steps", Value: len(p.Steps)}, {Key: "approvalId", Value: approvalID}}
}

// checkApprover refuses a step once the person who approved the plan is no
// longer an Installation Admin who may sign in.
func checkApprover(ctx context.Context, db interface {
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}, identityID string) error {
	var n int
	if err := db.QueryRowContext(ctx, `SELECT count(*) FROM identities WHERE id = ? AND installation_admin AND NOT disabled`, identityID).Scan(&n); err != nil {
		return err
	}
	if n == 0 {
		return stateChanged(planApprover, "The person who approved this upgrade is no longer an Installation Admin")
	}
	return nil
}

// fileStep checks, downloads and files the step at of p. The caller holds
// s.fetching, not s.mu.
func (s *Service) fileStep(ctx context.Context, p upgraderequest.Plan, at int) error {
	step := p.Steps[at]
	ls := s.LauncherStatus()
	if !s.isManaged() || ls == nil {
		return stateChanged("not-offered", "The container launcher is not ready in managed mode")
	}
	if err := checkApprover(ctx, s.Writer.Store.Reader(), p.RequestedBy); err != nil {
		return err
	}
	if err := checkNotUndone(ls, step.Version); err != nil {
		return err
	}
	if err := s.checkExplicitVersion(ctx, step.Version, p.WithoutOffsiteBackup, nil); err != nil {
		return err
	}
	staged, cancel := context.WithTimeout(ctx, planStageTimeout)
	defer cancel()
	stagingID, class, err := s.stage(staged, ls, step.Version, staging{actor: p.RequestedBy, requestID: step.RequestID, sumsSHA256: step.SumsSHA256})
	if err != nil {
		if staged.Err() != nil && ctx.Err() == nil {
			return stateChanged("unreachable", "The download of "+step.Version+" took too long")
		}
		return err
	}
	_, err = s.fileContainer(ctx, filing{
		kind: upgraderequest.KindUpgrade, version: step.Version, requestID: step.RequestID, stagingID: stagingID, class: class,
		requestedBy: p.RequestedBy, withoutOffsite: p.WithoutOffsiteBackup, planID: p.ID,
		authorize: s.authorizeStep(p, at),
	})
	return err
}

// authorizeStep is what the write that files the step at of p checks again:
// the plan's life, the person who approved it, and the approval on record.
func (s *Service) authorizeStep(p upgraderequest.Plan, at int) func(ctx context.Context, tx *storage.Tx) (jsvalue.Object, error) {
	return func(ctx context.Context, tx *storage.Tx) (jsvalue.Object, error) {
		if !p.Current(s.now()) {
			return nil, stateChanged("expired", "The approval expired before this step")
		}
		if err := checkApprover(ctx, tx, p.RequestedBy); err != nil {
			return nil, err
		}
		a, err := planEvent(ctx, tx, PlanApprovedEvent, p.ID)
		if err != nil {
			return nil, err
		}
		if a == nil || a.digest != p.Digest() {
			return nil, stateChanged(planChanged, "The plan in the data directory is not the one that was approved")
		}
		return planAuthority(p, at, a.approvalID), nil
	}
}
