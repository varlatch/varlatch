// SPDX-License-Identifier: AGPL-3.0-or-later

package upgraderequests

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/varlatch/varlatch/go/lib/release"
	"github.com/varlatch/varlatch/go/lib/upgradejournal"
	"github.com/varlatch/varlatch/go/lib/upgraderequest"
	"github.com/varlatch/varlatch/go/server/domainerr"
	"github.com/varlatch/varlatch/go/server/outbound"
	"github.com/varlatch/varlatch/go/server/upgradecheck"
)

// A plan on a systemd host. The host helper takes each step's request as any
// other, and says how far it is in status.json; how the last upgrade ended is
// in root's journal, which varlatchd cannot write. The helper finds and
// verifies the release itself, but cannot see the plan: that the release is
// the approved one is checked here, just before the step is filed.

// planVerifyTimeout bounds the check of one step's SHA256SUMS.
const planVerifyTimeout = 2 * time.Minute

// PlansAvailable is whether one approval can cover several upgrades here: in
// a launcher-managed container, and on a systemd host.
func (s *Service) PlansAvailable() bool {
	return s != nil && (s.isManaged() || !s.ContainerMode && s.VerifiedSums != nil)
}

// current is the last request's state, wherever varlatchd runs.
func (s *Service) current() State {
	if s.ContainerMode {
		st, _ := s.readContainer()
		return st
	}
	st, _ := s.read()
	return st
}

func hostBacksUpOffsite() error {
	return &domainerr.Error{Code: "VALIDATION_FAILED", Message: "withoutOffsiteBackup is for a launcher-managed container: a host upgrade always backs up off the host"}
}

// saidByHost is whether the state is the helper's word on its request, not
// only that the file is gone.
func saidByHost(st State) bool { return st.UpdatedAt != "" }

// decideHostPlan is decidePlan on a systemd host: from the release that runs,
// root's journal (j, or jerr when it cannot be read), the last request filed
// (st, read's), and whether a step's request is on record (filed).
func decideHostPlan(p upgraderequest.Plan, running string, j *upgradejournal.Journal, jerr error, st State, filed func(requestID string) (bool, error), now time.Time) (planMove, error) {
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
	k, was := -1, false
	if st.Request != nil {
		k = p.Step(func(s upgraderequest.PlanStep) bool { return s.RequestID == st.Request.ID })
	}
	if at < len(p.Steps) {
		var err error
		if was, err = filed(p.Steps[at].RequestID); err != nil {
			return planMove{}, err
		}
	}
	// Named in last.json, not waiting, not on record, and the helper says
	// nothing of it: a crash cut its filing off.
	cutOff := k >= 0 && k == at && !was && !saidByHost(st) && (st.State == string(upgraderequest.Taken) || st.State == "interrupted")
	if !st.Final() && !cutOff {
		return planMove{do: planWait}, nil
	}
	if cutOff {
		// If the helper did get the request, it says so before it does
		// anything, and stops when it cannot.
		if asked, err := time.Parse(upgraderequest.TimeLayout, st.Request.RequestedAt); err == nil && !now.Before(asked) && now.Sub(asked) < NoAnswer {
			return planMove{do: planWait}, nil
		}
	} else if k >= 0 && k == at {
		to := p.Steps[at].Version
		switch st.State {
		case "done":
			return retry("The host says that the upgrade to " + to + " is done, and Varlatch runs " + running)
		case "cancelled":
			return planMove{do: planEnd, how: upgraderequest.PlanCancelled}, nil
		case "expired":
			return stop("no-answer", "The host helper did not take the upgrade to "+to)
		case "interrupted":
			return stop(st.State, "The upgrade to "+to+" was interrupted")
		case "undone":
			return stop(st.State, "The upgrade to "+to+" did not pass its health checks and was undone")
		}
		return stop(st.State, "The host helper "+map[bool]string{true: "refused", false: "did not finish"}[st.State == "refused"]+" the upgrade to "+to+" ("+st.Reason+")")
	}
	if jerr != nil {
		return retry("The host's record of its last upgrade cannot be read")
	}
	if at == 0 {
		if k > 0 {
			return retry("The last upgrade request is not the one that leads from " + running)
		}
		if j != nil && journalSince(j, p.Requested()) {
			return stop(planChanged, "The host made another upgrade or rollback since")
		}
	} else {
		before := p.From
		if at > 1 {
			before = p.Steps[at-2].Version
		}
		led := j != nil && j.Kind == upgradejournal.Upgrade && j.State == upgradejournal.Done && j.From == before && j.To == running && journalSince(j, p.Requested())
		// The step before: the last request, or, once this step's filing was
		// cut off, the one the last request took the place of.
		if !led || !cutOff && (k != at-1 || st.State != "done" || st.JournalID != j.ID) {
			return retry("The host's record does not name the upgrade to " + running + " as this plan's")
		}
	}
	if at == len(p.Steps) {
		return planMove{do: planEnd, how: upgraderequest.PlanDone}, nil
	}
	if was {
		return stop(planChanged, "The record of the upgrade to "+p.Steps[at].Version+" is gone")
	}
	if !p.Current(now) {
		return planMove{do: planEnd, how: upgraderequest.PlanExpired}, nil
	}
	return planMove{do: planFile, at: at}, nil
}

// journalSince is whether j's upgrade started after t.
func journalSince(j *upgradejournal.Journal, t time.Time) bool {
	at, err := time.Parse(time.RFC3339, j.StartedAt)
	return err == nil && !at.Before(t.Truncate(time.Second))
}

// checkHostStep refuses a step that the pre-flight does not offer now, or
// that needs a read credential: one is held in memory for one request, and
// does not outlive the restart between two steps.
func (s *Service) checkHostStep(r upgradecheck.Report, version string) error {
	switch hostedOnly, err := s.hostedOnly(); {
	case err != nil:
		return stateChanged(ReasonCredentialUnknown, "Whether an upgrade needs a read credential cannot be decided: the backup destinations cannot be read")
	case hostedOnly:
		return stateChanged(ReasonCredentialNeeded, "The backup destination needs a read credential for each upgrade: upgrade one release at a time")
	}
	if next := r.Next(); next == nil || next.Version != version {
		return stateChanged("not-offered", "An upgrade to "+version+" is not offered now: it is not the next release that the last release check found")
	}
	if !r.Offers(version) {
		return stateChanged("not-offered", containerNotOfferedMessage(version, r.Lines, false))
	}
	return nil
}

// checkSums verifies version's SHA256SUMS, as the release workflow signed it,
// and that it is the approved one.
func (s *Service) checkSums(ctx context.Context, version, approved string) error {
	verify, cancel := context.WithTimeout(ctx, planVerifyTimeout)
	defer cancel()
	got, err := s.VerifiedSums(verify, version)
	var unreachable *release.UnreachableError
	switch {
	case err != nil && ctx.Err() != nil:
		return ctx.Err()
	case err != nil && (verify.Err() != nil || errors.As(err, &unreachable) || outbound.RefusalOf(err) != nil):
		return stateChanged("unreachable", fmt.Sprintf("Varlatch cannot reach GitHub or Sigstore to check release %s (%v). Upgrade one release at a time, which the host checks itself", version, err))
	case err != nil:
		return stateChanged("invalid-release", fmt.Sprintf("Release %s could not be verified: %v", version, err))
	case got != approved:
		return stateChanged("not-as-approved", fmt.Sprintf("SHA256SUMS of %s is not the one that was approved (got %s, approved %s)", version, got, approved))
	}
	return nil
}

// fileHostStep checks and files the step at of p. The caller holds
// s.fetching, not s.mu.
func (s *Service) fileHostStep(ctx context.Context, p upgraderequest.Plan, at int) error {
	step := p.Steps[at]
	if s.VerifiedSums == nil {
		return stateChanged("not-offered", "This installation cannot check a release")
	}
	if err := checkApprover(ctx, s.Writer.Store.Reader(), p.RequestedBy); err != nil {
		return err
	}
	if err := s.checkHostStep(s.Preflight(ctx), step.Version); err != nil {
		return err
	}
	if err := s.checkSums(ctx, step.Version, step.SumsSHA256); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	cur, _ := s.read()
	if err := s.planInTheWay(p.ID); err != nil {
		return err
	}
	// The checks above take time, in which the helper may have said that it has
	// this step after all, or the host made another upgrade: the helper runs a
	// request each time it finds one, so the next look decides then.
	if m, err := s.decide(ctx, p, cur); err != nil || m.do != planFile || m.at != at {
		return err
	}
	return s.fileHost(ctx, hostFiling{version: step.Version, requestID: step.RequestID, requestedBy: p.RequestedBy, prev: cur.Request, authorize: s.authorizeStep(p, at)})
}
