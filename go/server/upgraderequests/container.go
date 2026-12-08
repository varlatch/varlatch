// SPDX-License-Identifier: AGPL-3.0-or-later

package upgraderequests

import (
	"context"
	"errors"
	"fmt"
	"runtime"
	"slices"
	"strings"
	"time"

	"github.com/varlatch/varlatch/go/lib/launcherchan"
	"github.com/varlatch/varlatch/go/lib/release"
	"github.com/varlatch/varlatch/go/lib/storage"
	"github.com/varlatch/varlatch/go/lib/upgraderequest"
	"github.com/varlatch/varlatch/go/server/audit"
	"github.com/varlatch/varlatch/go/server/auth"
	"github.com/varlatch/varlatch/go/server/domainerr"
	"github.com/varlatch/varlatch/go/server/jsvalue"
	"github.com/varlatch/varlatch/go/server/realtime"
	"github.com/varlatch/varlatch/go/server/upgradecheck"
)

// RollbackBinding is the step-up approval for one container fast-path rollback
// request (ADR-0076 owner decisions 5 & 7).
func RollbackBinding(installation, from, to, requestID string) auth.Binding {
	return auth.Binding{
		Operation: Operation, Target: map[string]string{"installationId": installation},
		Body:  jsvalue.Object{{Key: "from", Value: from}, {Key: "kind", Value: upgraderequest.KindRollback}, {Key: "requestId", Value: requestID}, {Key: "to", Value: to}},
		Query: map[string]string{},
		Summary: auth.ApprovalSummary{
			Title:   "Roll back Varlatch from " + from + " to " + to + ": the launcher stops Varlatch, starts the recorded previous release, and checks its health. Request " + requestID,
			Changes: []auth.ApprovalChange{{Field: "version", From: &from, To: &to}},
		},
	}
}

// Available reports whether upgrade requests are served on this installation:
// always true on a systemd host, and in a container image ONLY when the
// launcher reported managed mode with a usable record over the private channel.
func (s *Service) Available() bool {
	if s == nil {
		return false
	}
	if !s.ContainerMode {
		return true
	}
	return s.isManaged()
}

// IsContainerManaged reports whether this service is running in container
// managed mode as confirmed over the private launcher channel.
func (s *Service) IsContainerManaged() bool {
	if s == nil {
		return false
	}
	return s.isManaged()
}

func (s *Service) isManaged() bool {
	if !s.ContainerMode || s.LauncherStatus == nil {
		return false
	}
	st := s.LauncherStatus()
	return st != nil && st.Mode == "managed" && st.Record != nil && st.Record.Present && st.Record.Usable
}

func (s *Service) arch() string {
	if s.Arch != "" {
		return s.Arch
	}
	return runtime.GOARCH
}

// mapLauncherPhase maps a launcher operation phase to UpgradeRequestState.state.
func mapLauncherPhase(phase string) (state, reason string) {
	switch phase {
	case "claimed":
		return string(upgraderequest.Verifying), ""
	case "verified":
		return string(upgraderequest.BackingUp), ""
	case "stopping", "stopped", "backed-up", "copied", "kept", "swap-intent", "swapped",
		"undoing", "putting-back", "put-back", "undo-held":
		return string(upgraderequest.Restart), ""
	case "held", "committed":
		return string(upgraderequest.Checking), ""
	case "undo-blocked":
		return string(upgraderequest.Failed), "undo"
	default:
		return string(upgraderequest.Taken), ""
	}
}

// phaseBeforeStopping reports whether a launcher operation phase still honours
// cancellation via cancel.json (ADR-0076 Decision 6 step 4).
func phaseBeforeStopping(phase string) bool {
	return phase == "claimed" || phase == "verified"
}

// classifyLauncherRefusal maps a launcher refusal reason string to one of the
// standard refusal class tokens so the Release tab and CLI render structured
// reasons alongside the launcher's exact detail.
func classifyLauncherRefusal(reason string) string {
	low := strings.ToLower(reason)
	switch {
	case strings.Contains(low, "expired"):
		return "expired"
	case strings.Contains(low, "undone"):
		return "undone"
	case strings.Contains(low, "prerelease"):
		return "prerelease"
	case strings.Contains(low, "not newer") || strings.Contains(low, "older") || strings.Contains(low, "floor"):
		return "not-newer"
	case strings.Contains(low, "rollback window"):
		return "ends-rollback-window"
	case strings.Contains(low, "not rollback-safe") || strings.Contains(low, "irreversible"):
		return "not-rollback-safe"
	case strings.Contains(low, "restore hold") || strings.Contains(low, "held"):
		return "held"
	case strings.Contains(low, "maintenance"):
		return "maintenance"
	case strings.Contains(low, "schema"):
		return "schema"
	case strings.Contains(low, "destination") || strings.Contains(low, "hosted-only") || strings.Contains(low, "custody"):
		return "no-backup-destination"
	case strings.Contains(low, "already active") || strings.Contains(low, "pending"):
		return "pending"
	case strings.Contains(low, "verify") || strings.Contains(low, "signature") || strings.Contains(low, "sha256") || strings.Contains(low, "digest"):
		return "verification"
	case strings.Contains(low, "backup") || strings.Contains(low, "snapshot"):
		return "backup"
	default:
		return "refused"
	}
}

func (s *Service) readContainer() (State, errs) {
	bad := errs{}
	now := s.now()
	pending, err := upgraderequest.ReadContainerRequest(s.DataDir)
	if err != nil {
		bad[unreadableRequest] = err
	}
	last, err := s.readLast()
	if err != nil {
		bad[unreadableLast] = err
	}
	var ls *launcherchan.Status
	if s.LauncherStatus != nil {
		ls = s.LauncherStatus()
	}

	if last == nil {
		st := State{State: "none"}
		switch {
		case ls != nil && ls.Operation != nil:
			phase, reason := mapLauncherPhase(ls.Operation.Phase)
			st.State = phase
			st.Reason = reason
			st.LauncherPhase = ls.Operation.Phase
			st.JournalID = ls.Operation.ID
			st.UpdatedAt = ls.Operation.PhaseStartedAt
			st.SnapshotArchiveID = ls.Operation.SnapshotArchiveID
			if ls.Operation.Blocked {
				st.ReasonDetail = ls.Operation.BlockedReason
			}
			st.NoAnswer = ls.Operation.Overrun
		case pending != nil || bad[unreadableRequest] != nil:
			st.State = "waiting"
		}
		st.Unreadable = bad.names()
		return st, bad
	}

	st := State{Request: last}
	asked, _ := time.Parse(upgraderequest.TimeLayout, last.RequestedAt)

	// 1. Live active operation in the launcher matching this request.
	if ls != nil && ls.Operation != nil && ls.Operation.RequestID == last.ID {
		phase, reason := mapLauncherPhase(ls.Operation.Phase)
		st.State = phase
		st.Reason = reason
		st.LauncherPhase = ls.Operation.Phase
		st.JournalID = ls.Operation.ID
		st.UpdatedAt = ls.Operation.PhaseStartedAt
		st.SnapshotArchiveID = ls.Operation.SnapshotArchiveID
		if ls.Operation.Blocked {
			st.ReasonDetail = ls.Operation.BlockedReason
		} else if ls.Operation.UndoReason != "" {
			st.ReasonDetail = ls.Operation.UndoReason
		}
		st.NoAnswer = ls.Operation.Overrun
		st.Unreadable = bad.names()
		return st, bad
	}

	// 2. Completed operation in the launcher matching this request.
	if ls != nil && ls.LastOperation != nil && ls.LastOperation.RequestID == last.ID {
		lo := ls.LastOperation
		st.JournalID = lo.ID
		st.UpdatedAt = lo.FinishedAt
		st.SnapshotArchiveID = lo.SnapshotArchiveID
		st.ReasonDetail = lo.Reason
		switch lo.Outcome {
		case "committed":
			st.State = string(upgraderequest.Done)
		case "undone":
			st.State = string(upgraderequest.Undone)
			st.Reason = "health"
		case "refused":
			st.State = string(upgraderequest.Refused)
			st.Reason = classifyLauncherRefusal(lo.Reason)
		case "cancelled":
			st.State = "cancelled"
		case "interrupted":
			st.State = "interrupted"
		default:
			st.State = string(upgraderequest.Failed)
			st.Reason = "error"
		}
		st.Unreadable = bad.names()
		return st, bad
	}

	// 3. Ended locally by varlatchd (cancelled before claim or expired).
	if last.Ended != "" {
		st.State = last.Ended
		st.Unreadable = bad.names()
		return st, bad
	}

	// 4. Waiting for the launcher to claim request.json.
	if pending != nil && pending.ID == last.ID || pending == nil && bad[unreadableRequest] != nil {
		st.State = "waiting"
		st.NoAnswer = now.Sub(asked) > NoAnswer
		st.Unreadable = bad.names()
		return st, bad
	}

	// 5. Request file gone and launcher has no record of it yet.
	st.State = string(upgraderequest.Taken)
	st.NoAnswer = now.Sub(asked) > NoAnswer
	if until, err := time.Parse(upgraderequest.TimeLayout, last.ExpiresAt); err == nil && !now.Before(until) {
		st.State = "interrupted"
		st.NoAnswer = false
	}
	st.Unreadable = bad.names()
	return st, bad
}

func (s *Service) requestContainer(ctx context.Context, req auth.Requester, kind, version, requestID, approvalID string) (State, error) {
	if !s.isManaged() {
		return State{}, domainerr.NotFound("Upgrade request")
	}
	if kind == "" {
		kind = upgraderequest.KindUpgrade
	}
	if kind != upgraderequest.KindUpgrade && kind != upgraderequest.KindRollback {
		return State{}, &domainerr.Error{Code: "VALIDATION_FAILED", Message: fmt.Sprintf("kind must be %q or %q", upgraderequest.KindUpgrade, upgraderequest.KindRollback)}
	}
	if !upgraderequest.ValidRequestID(requestID) {
		return State{}, &domainerr.Error{Code: "VALIDATION_FAILED", Message: "requestId must be a fresh upr_ id"}
	}
	if kind == upgraderequest.KindUpgrade && !release.ValidVersion(version) {
		return State{}, &domainerr.Error{Code: "VALIDATION_FAILED", Message: "version must be a release version"}
	}
	if kind == upgraderequest.KindRollback && version != "" && !release.ValidVersion(version) {
		return State{}, &domainerr.Error{Code: "VALIDATION_FAILED", Message: "version must be empty or a release version"}
	}

	installation, err := s.Installation(ctx)
	if err != nil {
		return State{}, err
	}

	s.mu.Lock()
	if s.fetching {
		s.mu.Unlock()
		return State{}, stateChanged("pending", "Another upgrade request is currently downloading its release")
	}
	cur, _ := s.readContainer()
	if !cur.Final() {
		s.mu.Unlock()
		return State{}, stateChanged("pending", "Another upgrade request is pending or running: wait for it, or cancel it before the launcher stops Varlatch")
	}
	if cur.Request != nil && cur.Request.ID == requestID {
		s.mu.Unlock()
		return State{}, stateChanged("request-id-used", "This request id was used: start again for a new one")
	}
	ls := s.LauncherStatus()
	s.mu.Unlock()

	if ls == nil || ls.Record == nil || !ls.Record.Usable {
		return State{}, stateChanged("not-offered", "The container launcher is not ready in managed mode")
	}

	var binding auth.Binding
	switch kind {
	case upgraderequest.KindUpgrade:
		if err := s.checkContainerUpgradeOffered(ctx, ls, version); err != nil {
			return State{}, err
		}
		binding = Binding(installation, s.Version, version, requestID)
	case upgraderequest.KindRollback:
		target, err := s.checkContainerRollbackOffered(ctx, ls, version)
		if err != nil {
			return State{}, err
		}
		version = target
		binding = RollbackBinding(installation, s.Version, version, requestID)
	}

	if approvalID == "" {
		return State{}, s.Approvals.StepUpRequired(ctx, req, binding)
	}

	// Verify the approval BEFORE any outbound download so an unapproved or
	// mismatched approval never triggers network I/O.
	if err := s.Approvals.CheckApproval(ctx, req, approvalID, binding); err != nil {
		return State{}, err
	}

	// Step 2: Fetch & stage release files for forward upgrades (outside s.mu
	// and outside any DB transaction, guarded by s.fetching).
	var stagingID string
	if kind == upgraderequest.KindUpgrade {
		s.mu.Lock()
		if s.fetching {
			s.mu.Unlock()
			return State{}, stateChanged("pending", "Another upgrade request is currently downloading its release")
		}
		if cur2, _ := s.readContainer(); !cur2.Final() {
			s.mu.Unlock()
			return State{}, stateChanged("pending", "Another upgrade request is pending or running")
		}
		s.fetching = true
		s.mu.Unlock()
		defer func() {
			s.mu.Lock()
			s.fetching = false
			s.mu.Unlock()
		}()

		sid, serr := newStagingID()
		if serr != nil {
			return State{}, serr
		}
		allowUnsigned := ls.Unsigned && !ls.Signed
		if _, ferr := StageRelease(ctx, StageOptions{
			DataDir:        s.DataDir,
			StagingID:      sid,
			Version:        version,
			Arch:           s.arch(),
			RunningVersion: s.Version,
			RunningSchema:  s.SchemaVersion,
			AllowUnsigned:  allowUnsigned,
			Source:         s.ReleaseSource,
		}); ferr != nil {
			_ = RemoveStagingDir(s.DataDir, sid)
			var fe *FetchError
			if errors.As(ferr, &fe) {
				return State{}, stateChanged(fe.Reason, fe.Message)
			}
			return State{}, ferr
		}
		stagingID = sid
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	cur, _ = s.readContainer()
	if !cur.Final() {
		if stagingID != "" {
			_ = RemoveStagingDir(s.DataDir, stagingID)
		}
		return State{}, stateChanged("pending", "Another upgrade request is pending or running")
	}

	// Clear any leftover finished request.json / cancel.json from a prior
	// request that the launcher already processed (the launcher never deletes
	// files in the data volume).
	s.clearFinishedContainerFiles()

	now := s.now()
	var file upgraderequest.ContainerRequest
	if kind == upgraderequest.KindRollback {
		file = upgraderequest.NewContainerRollbackRequest(requestID, version, req.IdentityID, now)
	} else {
		file = upgraderequest.NewContainerUpgradeRequest(requestID, version, stagingID, req.IdentityID, now)
	}
	last := Last{
		ID:          requestID,
		From:        s.Version,
		Version:     version,
		Kind:        kind,
		StagingID:   stagingID,
		RequestedBy: req.IdentityID,
		RequestedAt: file.RequestedAt,
		ExpiresAt:   file.ExpiresAt,
	}
	lastWritten, written := false, false
	err = s.Writer.Job(ctx, nil, func(ctx context.Context, tx *storage.Tx) error {
		var used int
		if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM audit_events WHERE event_type = ? AND json_extract(metadata, '$.requestId') = ?`, RequestedEvent, requestID).Scan(&used); err != nil {
			return err
		}
		if used > 0 {
			return stateChanged("request-id-used", "This request id was used: start again for a new one")
		}
		approval, err := s.Approvals.ConsumeApproval(ctx, tx, req, approvalID, binding)
		if err != nil {
			return err
		}
		actor := req.IdentityID
		if _, err := audit.Record(ctx, tx, audit.Event{Type: RequestedEvent, Decision: audit.Info, ActorIdentityID: &actor, Metadata: jsvalue.Object{
			{Key: "from", Value: s.Version}, {Key: "to", Value: version}, {Key: "kind", Value: kind}, {Key: "requestId", Value: requestID}, {Key: "expiresAt", Value: file.ExpiresAt},
			{Key: "approvalId", Value: approval.ID}, {Key: "passkeyId", Value: approval.PasskeyID}, {Key: "userVerified", Value: approval.UserVerified},
		}}); err != nil {
			return err
		}
		if err := s.writeLast(last); err != nil {
			return err
		}
		lastWritten = true
		if err := upgraderequest.WriteContainerRequest(s.DataDir, file); err != nil {
			if errors.Is(err, upgraderequest.ErrPending) {
				return stateChanged("pending", "Another upgrade request is pending")
			}
			return err
		}
		written = true
		return nil
	})
	if err != nil {
		s.takeBackContainer(requestID, cur.Request, lastWritten, written)
		if stagingID != "" {
			_ = RemoveStagingDir(s.DataDir, stagingID)
		}
		return State{}, err
	}
	CleanupStaleStaging(s.DataDir, stagingID, now)
	return s.Read(ctx)
}

func (s *Service) checkContainerUpgradeOffered(ctx context.Context, ls *launcherchan.Status, version string) error {
	if cmp, ok := release.CompareVersions(version, s.Version); !ok || cmp <= 0 {
		return stateChanged("not-offered", fmt.Sprintf("Version %s is not newer than the running release %s", version, s.Version))
	}
	if ls.Record != nil && slices.Contains(ls.Record.Undone, version) {
		return stateChanged("undone", fmt.Sprintf("The launcher previously undid an upgrade to %s; clear it with `docker exec <container> launcher clear-undone %s` or upgrade to a newer release", version, version))
	}
	r := s.Preflight(ctx)
	if r.Target != nil && r.Target.Version == version {
		if !r.All() {
			return stateChanged("not-offered", containerNotOfferedMessage(version, r.Lines))
		}
		return nil
	}
	// Explicit target version (e.g. `varlatch upgrade --remote <version>` when
	// stepping one release at a time, or before the first daily check). Check
	// every non-release-check pre-flight line; StageRelease then verifies
	// boundedness against the downloaded release.json after approval.
	var lines []upgradecheck.Line
	if s.ContainerPreflight != nil {
		lines = s.ContainerPreflight(ctx, version)
	} else {
		lines = r.Lines
	}
	hasLauncher := false
	for _, l := range lines {
		if l.ID == upgradecheck.LineReleaseCheck || l.ID == upgradecheck.LineRollbackSafe {
			continue
		}
		if l.ID == upgradecheck.LineLauncher {
			hasLauncher = true
		}
		if l.Status != upgradecheck.Pass {
			return stateChanged("not-offered", fmt.Sprintf("An upgrade to %s is not offered now: %s (%s)", version, l.Title, l.Detail))
		}
	}
	if !hasLauncher {
		return stateChanged("not-offered", "The container launcher pre-flight is not ready")
	}
	return nil
}

func (s *Service) checkContainerRollbackOffered(ctx context.Context, ls *launcherchan.Status, version string) (string, error) {
	if ls.Record == nil || ls.Record.Previous == "" {
		return "", stateChanged("no-previous", "No previous release is recorded in the launcher; fast-path rollback is unavailable")
	}
	prev := ls.Record.Previous
	if version != "" && version != prev {
		return "", stateChanged("not-offered", fmt.Sprintf("Fast-path rollback can only return to the recorded previous release %s, not %s", prev, version))
	}
	if ls.Record.Floor != "" {
		if cmp, ok := release.CompareVersions(prev, ls.Record.Floor); ok && cmp < 0 {
			return "", stateChanged("not-offered", fmt.Sprintf("Recorded previous release %s is below the launcher security floor %s", prev, ls.Record.Floor))
		}
	}
	var lines []upgradecheck.Line
	if s.ContainerPreflight != nil {
		lines = s.ContainerPreflight(ctx, prev)
	} else {
		lines = s.Preflight(ctx).Lines
	}
	hasLauncher := false
	for _, l := range lines {
		if l.ID == upgradecheck.LineLauncher {
			hasLauncher = true
			if l.Status != upgradecheck.Pass {
				return "", stateChanged("not-offered", fmt.Sprintf("Rollback to %s is not offered now: %s (%s)", prev, l.Title, l.Detail))
			}
		}
		if l.ID == upgradecheck.LineInTheWay && l.Status != upgradecheck.Pass {
			return "", stateChanged("not-offered", fmt.Sprintf("Rollback to %s is blocked: %s", prev, l.Detail))
		}
	}
	if !hasLauncher {
		return "", stateChanged("not-offered", "The container launcher pre-flight is not ready")
	}
	return prev, nil
}

func containerNotOfferedMessage(version string, lines []upgradecheck.Line) string {
	for _, l := range lines {
		if l.Status != upgradecheck.Pass {
			return fmt.Sprintf("An upgrade to %s is not offered now: %s (%s)", version, l.Title, l.Detail)
		}
	}
	return "An upgrade to " + version + " is not offered now: every line of the Release tab's pre-flight must pass for it"
}

func (s *Service) clearFinishedContainerFiles() {
	if pending, err := upgraderequest.ReadContainerRequest(s.DataDir); err == nil && pending != nil {
		_ = upgraderequest.CancelContainerRequest(s.DataDir, pending.ID)
	}
	_ = upgraderequest.RemoveCancelMarker(s.DataDir)
}

func (s *Service) takeBackContainer(requestID string, prev *Last, lastWritten, written bool) {
	if written {
		_ = upgraderequest.CancelContainerRequest(s.DataDir, requestID)
	}
	if lastWritten {
		if err := s.restoreLast(prev); err != nil && s.Log != nil {
			s.Log.Warn("the record of an upgrade request whose filing failed could not be taken back", "request", requestID, "error", err)
		}
	}
}

func (s *Service) cancelContainer(ctx context.Context, req auth.Requester, requestID string) (State, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	last, _ := s.readLast()
	if last == nil || last.ID != requestID {
		return State{}, domainerr.NotFound("Upgrade request")
	}

	var ls *launcherchan.Status
	if s.LauncherStatus != nil {
		ls = s.LauncherStatus()
	}

	// Already completed by launcher or ended locally.
	if last.Ended != "" || (ls != nil && ls.LastOperation != nil && ls.LastOperation.RequestID == requestID) {
		st, err := s.Read(ctx)
		no := false
		st.Cancelled = &no
		return st, err
	}

	actor := req.IdentityID
	now := s.now()

	// Case A: launcher already claimed this request.
	if ls != nil && ls.Operation != nil && ls.Operation.RequestID == requestID {
		if !phaseBeforeStopping(ls.Operation.Phase) {
			if err := s.record(ctx, audit.Event{Type: TooLateEvent, Decision: audit.Info, ActorIdentityID: &actor,
				Metadata: jsvalue.Object{{Key: "requestId", Value: requestID}, {Key: "to", Value: last.Version}, {Key: "phase", Value: ls.Operation.Phase}}}); err != nil {
				return State{}, err
			}
			st, err := s.Read(ctx)
			no := false
			st.Cancelled = &no
			return st, err
		}
		// Claimed and still before `stopping`: write cancel.json for the launcher.
		marker := upgraderequest.NewCancelMarker(requestID, actor, now)
		if err := upgraderequest.WriteCancelMarker(s.DataDir, marker); err != nil {
			return State{}, err
		}
		last.CancelRequested = true
		_ = s.writeLast(*last)
		if _, err := s.recordOnce(ctx, requestID, audit.Event{Type: CancelledEvent, Decision: audit.Info, ActorIdentityID: &actor,
			Metadata: jsvalue.Object{{Key: "requestId", Value: requestID}, {Key: "to", Value: last.Version}, {Key: "reason", Value: "cancelled"}}}); err != nil {
			return State{}, err
		}
		st, err := s.Read(ctx)
		yes := true
		st.Cancelled = &yes
		return st, err
	}

	// Case B: not yet claimed by launcher -> remove request.json AND write
	// cancel.json (handles a race where the launcher opened request.json just
	// before unlink).
	err := upgraderequest.CancelContainerRequest(s.DataDir, requestID)
	switch {
	case err == nil:
		_ = upgraderequest.WriteCancelMarker(s.DataDir, upgraderequest.NewCancelMarker(requestID, actor, now))
		if last.StagingID != "" {
			_ = RemoveStagingDir(s.DataDir, last.StagingID)
		}
		last.Ended = "cancelled"
		werr := s.writeLast(*last)
		_, err = s.recordOnce(ctx, requestID, audit.Event{Type: CancelledEvent, Decision: audit.Info, ActorIdentityID: &actor,
			Metadata: jsvalue.Object{{Key: "requestId", Value: requestID}, {Key: "to", Value: last.Version}, {Key: "reason", Value: "cancelled"}}})
		if err == nil {
			err = werr
		}
		if err != nil {
			return State{}, err
		}
		st, err := s.Read(ctx)
		yes := true
		st.Cancelled = &yes
		return st, err
	case errors.Is(err, upgraderequest.ErrTaken):
		// Request file already gone; write cancel.json just in case the
		// launcher is between claim and stopping.
		_ = upgraderequest.WriteCancelMarker(s.DataDir, upgraderequest.NewCancelMarker(requestID, actor, now))
		if err := s.record(ctx, audit.Event{Type: TooLateEvent, Decision: audit.Info, ActorIdentityID: &actor,
			Metadata: jsvalue.Object{{Key: "requestId", Value: requestID}, {Key: "to", Value: last.Version}}}); err != nil {
			return State{}, err
		}
		st, err := s.Read(ctx)
		no := false
		st.Cancelled = &no
		return st, err
	default:
		return State{}, err
	}
}

func (s *Service) passContainer(ctx context.Context) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.isManaged() {
		return nil
	}
	now := s.now()
	last, _ := s.readLast()
	var ls *launcherchan.Status
	if s.LauncherStatus != nil {
		ls = s.LauncherStatus()
	}

	// Expire or clean up pending request.json.
	pending, err := upgraderequest.ReadContainerRequest(s.DataDir)
	claimedOrDone := func(id string) bool {
		if ls == nil {
			return false
		}
		if ls.Operation != nil && ls.Operation.RequestID == id {
			return true
		}
		if ls.LastOperation != nil && ls.LastOperation.RequestID == id {
			return true
		}
		return false
	}

	keepStaging := ""
	switch {
	case err != nil || pending == nil:
		s.cancelWarned = ""
	case claimedOrDone(pending.ID):
		// Launcher already copied the request and staged files into runtime
		// claims/<id>/; remove request.json so a future request can be written.
		_ = upgraderequest.CancelContainerRequest(s.DataDir, pending.ID)
		s.cancelWarned = ""
	case !now.Before(pending.Expires()):
		switch cerr := upgraderequest.CancelContainerRequest(s.DataDir, pending.ID); {
		case errors.Is(cerr, upgraderequest.ErrTaken):
			s.cancelWarned = ""
		case cerr == nil:
			s.cancelWarned = ""
			var writeErr error
			if last != nil && last.ID == pending.ID && last.Ended == "" {
				last.Ended = "expired"
				writeErr = s.writeLast(*last)
			}
			if _, recErr := s.recordOnce(ctx, pending.ID, audit.Event{Type: CancelledEvent, Decision: audit.Info,
				Metadata: jsvalue.Object{{Key: "requestId", Value: pending.ID}, {Key: "to", Value: pending.Version}, {Key: "reason", Value: "expired"}}}); recErr != nil {
				return recErr
			}
			if writeErr != nil {
				return writeErr
			}
		default:
			if key := pending.ID + "/" + cerr.Error(); s.cancelWarned != key {
				s.cancelWarned = key
				if s.Log != nil {
					s.Log.Warn("an expired container upgrade request cannot be removed; the launcher refuses it", "requestId", pending.ID, "error", cerr)
				}
			}
		}
	default:
		// Active unclaimed request: keep its staging directory until claimed.
		s.cancelWarned = ""
		keepStaging = pending.StagingID
	}

	// Clean up stale staging directories unless a fetch is currently in flight.
	if !s.fetching {
		CleanupStaleStaging(s.DataDir, keepStaging, now)
	}

	// Audit an undone operation reported by the launcher (once per operationId).
	if ls != nil && ls.LastOperation != nil && ls.LastOperation.Outcome == "undone" && ls.LastOperation.ID != "" && ls.LastOperation.From == s.Version {
		if err := s.recordLauncherUndone(ctx, ls.LastOperation); err != nil {
			return err
		}
	}

	st, bad := s.readContainer()
	for _, f := range []string{unreadableLast, unreadableRequest} {
		s.warnOnce(f, bad[f])
	}
	if st.Request == nil {
		s.withdraw("")
		return nil
	}
	if st.Final() {
		_ = upgraderequest.RemoveCancelMarker(s.DataDir)
	}

	id := st.Request.ID
	key := id + "/" + st.State + "/" + st.LauncherPhase + "/" + st.UpdatedAt
	if key == s.seen {
		return nil
	}
	s.seen = key

	switch {
	case st.State == string(upgraderequest.Restart) && s.announced != id:
		s.announced = id
		if s.Announce != nil {
			s.Announce(&realtime.Notice{Kind: realtime.NoticeUpgradeRestarting, Version: st.Request.Version})
		}
	case st.Final():
		s.withdraw(id)
	}

	switch st.State {
	case string(upgraderequest.Refused):
		meta := jsvalue.Object{{Key: "requestId", Value: id}, {Key: "to", Value: st.Request.Version}, {Key: "reason", Value: st.Reason}}
		if st.ReasonDetail != "" {
			meta = append(meta, jsvalue.Member{Key: "detail", Value: st.ReasonDetail})
		}
		_, err := s.recordOnce(ctx, id, audit.Event{Type: RefusedEvent, Decision: audit.Info, Metadata: meta})
		return err
	case "cancelled":
		_, err := s.recordOnce(ctx, id, audit.Event{Type: CancelledEvent, Decision: audit.Info,
			Metadata: jsvalue.Object{{Key: "requestId", Value: id}, {Key: "to", Value: st.Request.Version}, {Key: "reason", Value: "cancelled"}}})
		return err
	}
	return nil
}

func (s *Service) recordLauncherUndone(ctx context.Context, lo *launcherchan.LastOperationSummary) error {
	if s.Writer == nil || lo == nil || lo.ID == "" {
		return nil
	}
	return s.Writer.Job(ctx, nil, func(ctx context.Context, tx *storage.Tx) error {
		var n int
		if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM audit_events WHERE event_type = ? AND json_extract(metadata, '$.operationId') = ?`, UndoneEvent, lo.ID).Scan(&n); err != nil || n > 0 {
			return err
		}
		var reqID any
		if lo.RequestID != "" {
			reqID = lo.RequestID
		}
		meta := jsvalue.Object{
			{Key: "source", Value: "launcher"},
			{Key: "operationId", Value: lo.ID},
			{Key: "requestId", Value: reqID},
			{Key: "from", Value: lo.From},
			{Key: "to", Value: lo.To},
			{Key: "reason", Value: lo.Reason},
		}
		_, err := audit.Record(ctx, tx, audit.Event{Type: UndoneEvent, Decision: audit.Info, Metadata: meta})
		return err
	})
}
