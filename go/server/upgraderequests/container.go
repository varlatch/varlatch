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

// ConfirmBinding is the second passkey step-up approval for an irreversible
// container upgrade after its pre-flight checks have passed (ADR-0076
// Decisions 4 & 6). Bound to the operation id and verified from/to digests so
// it can only be consumed once for this exact upgrade operation.
//
// withoutOffsite (an operation the admin confirmed without an off-site copy)
// is bound too, and the title says so: the backup this upgrade can go back to
// is on this server only.
func ConfirmBinding(installation, operationID, requestID, from, to, fromDigest, toDigest string, withoutOffsite bool) auth.Binding {
	preflight := "pre-flight backup succeeded."
	if withoutOffsite {
		preflight = "pre-flight checks passed."
	}
	title := "Confirm irreversible upgrade from " + from + " to " + to + " (operation " + operationID + "): " + preflight + " Going back means restoring the backup taken during this upgrade; every change after it would be lost."
	if withoutOffsite {
		title += " " + noOffsiteSentence
	}
	b := auth.Binding{
		Operation: Operation,
		Target:    map[string]string{"installationId": installation},
		Body: jsvalue.Object{
			{Key: "from", Value: from},
			{Key: "fromDigest", Value: fromDigest},
			{Key: "kind", Value: "irreversible-confirm"},
			{Key: "operationId", Value: operationID},
			{Key: "requestId", Value: requestID},
			{Key: "to", Value: to},
			{Key: "toDigest", Value: toDigest},
		},
		Query: map[string]string{},
		Summary: auth.ApprovalSummary{
			Title: title,
			Changes: []auth.ApprovalChange{
				{Field: "version", From: &from, To: &to},
				{Field: "varlatchd", From: &fromDigest, To: &toDigest},
			},
		},
	}
	if withoutOffsite {
		b.Body = append(b.Body.(jsvalue.Object), jsvalue.Member{Key: "withoutOffsiteBackup", Value: true})
	}
	return b
}

// noOffsiteSentence is what an approval for an upgrade without an off-site
// copy adds to its title.
const noOffsiteSentence = "No off-site copy: the only backup is on this server, so if this server's disk fails during the upgrade there is no copy elsewhere."

// ContainerUpgradeBinding is the step-up approval for one container upgrade
// request. Without the waiver it is Binding, unchanged; with it, the body
// carries withoutOffsiteBackup, so an approval given for an upgrade with an
// off-site copy can never be replayed for one without, nor the other way
// round, and the title the admin approves says there is no off-site copy.
func ContainerUpgradeBinding(installation, from, to, requestID string, withoutOffsite bool) auth.Binding {
	b := Binding(installation, from, to, requestID)
	if withoutOffsite {
		b.Body = append(b.Body.(jsvalue.Object), jsvalue.Member{Key: "withoutOffsiteBackup", Value: true})
		b.Summary.Title = "Upgrade Varlatch from " + from + " to " + to + " WITHOUT an off-site copy: the launcher verifies the release, keeps a backup on this server, and restarts Varlatch (unavailable for about a minute). " + noOffsiteSentence + " Request " + requestID
	}
	return b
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
	case "awaiting-approval":
		return "awaiting-approval", ""
	case "stopping", "stopped", "backed-up", "copied", "kept", "swap-intent", "swapped",
		"undoing", "putting-back", "put-back", "undo-held":
		return string(upgraderequest.Restart), ""
	case "held", "restored", "committed":
		return string(upgraderequest.Checking), ""
	case "undo-blocked":
		return string(upgraderequest.Failed), "undo"
	case "restoring":
		return string(upgraderequest.Failed), "restore"
	default:
		return string(upgraderequest.Taken), ""
	}
}

// phaseBeforeStopping reports whether a launcher operation phase still honours
// cancellation via cancel.json (ADR-0076 Decision 6 step 4).
func phaseBeforeStopping(phase string) bool {
	return phase == "claimed" || phase == "verified" || phase == "awaiting-approval"
}

// classifyLauncherRefusal maps a launcher refusal reason string to one of the
// standard refusal class tokens so the Release tab and CLI render structured
// reasons alongside the launcher's exact detail.
func classifyLauncherRefusal(reason string) string {
	low := strings.ToLower(reason)
	switch {
	case strings.Contains(low, "withoutoffsitebackup") && strings.Contains(low, "unknown field"):
		// A launcher before 0.62.0 parses requests strictly and so refuses
		// an upgrade without an off-site copy: fail closed, update the image.
		return "minimum-launcher"
	case strings.Contains(low, "update the image") || strings.Contains(low, "minimumlauncher") || strings.Contains(low, "requires launcher"):
		return "minimum-launcher"
	case strings.Contains(low, "tuf") || strings.Contains(low, "trust update") || strings.Contains(low, "trust state"):
		return "trust-update"
	case strings.Contains(low, "expired"):
		return "expired"
	case strings.Contains(low, "undone"):
		return "undone"
	case strings.Contains(low, "prerelease"):
		return "prerelease"
	case strings.Contains(low, "varlatch_releases_accept") && strings.Contains(low, "already used"):
		return "accept-used"
	case strings.Contains(low, "varlatch_releases_accept"):
		return "accept-required"
	case strings.Contains(low, "cannot open the upgraded database") || strings.Contains(low, "previous upgrade was irreversible") || strings.Contains(low, "fast-path rollback refused"):
		return "rollback-refused"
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
			st.OperationID = ls.Operation.ID
			st.JournalID = ls.Operation.ID
			st.UpdatedAt = ls.Operation.PhaseStartedAt
			st.SnapshotArchiveID = ls.Operation.SnapshotArchiveID
			st.Class = ls.Operation.Class
			st.IrreversibleReasons = append([]string(nil), ls.Operation.IrreversibleReasons...)
			st.FromDigest = ls.Operation.FromDigest
			st.ToDigest = ls.Operation.ToDigest
			st.ApprovalDeadline = ls.Operation.ApprovalDeadline
			st.Warning = ls.Operation.Warning
			if ls.Operation.Blocked {
				st.ReasonDetail = ls.Operation.BlockedReason
			}
			st.NoAnswer = ls.Operation.OverrunAt(now)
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
		st.OperationID = ls.Operation.ID
		st.JournalID = ls.Operation.ID
		st.UpdatedAt = ls.Operation.PhaseStartedAt
		st.SnapshotArchiveID = ls.Operation.SnapshotArchiveID
		st.Class = ls.Operation.Class
		if st.Class == "" {
			st.Class = last.Class
		}
		st.IrreversibleReasons = append([]string(nil), ls.Operation.IrreversibleReasons...)
		st.FromDigest = ls.Operation.FromDigest
		st.ToDigest = ls.Operation.ToDigest
		st.ApprovalDeadline = ls.Operation.ApprovalDeadline
		st.Warning = ls.Operation.Warning
		if ls.Operation.Blocked {
			st.ReasonDetail = ls.Operation.BlockedReason
		} else if ls.Operation.UndoReason != "" {
			st.ReasonDetail = ls.Operation.UndoReason
		}
		st.NoAnswer = ls.Operation.OverrunAt(now)
		st.Unreadable = bad.names()
		return st, bad
	}

	// 2. Completed operation in the launcher matching this request.
	if ls != nil && ls.LastOperation != nil && ls.LastOperation.RequestID == last.ID {
		lo := ls.LastOperation
		st.OperationID = lo.ID
		st.JournalID = lo.ID
		st.UpdatedAt = lo.FinishedAt
		st.SnapshotArchiveID = lo.SnapshotArchiveID
		st.SnapshotSHA256 = lo.SnapshotSHA256
		st.SnapshotPath = lo.SnapshotPath
		st.Class = lo.Class
		if st.Class == "" {
			st.Class = last.Class
		}
		st.Warning = lo.Warning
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

func (s *Service) requestContainer(ctx context.Context, req auth.Requester, kind, version, requestID, approvalID string, withoutOffsite bool) (State, error) {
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
	if kind == upgraderequest.KindRollback && withoutOffsite {
		return State{}, &domainerr.Error{Code: "VALIDATION_FAILED", Message: "withoutOffsiteBackup goes with an upgrade, not a rollback"}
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
	if err := s.planInTheWay(""); err != nil {
		s.mu.Unlock()
		return State{}, err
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
		if err := s.checkContainerUpgradeOffered(ctx, ls, version, withoutOffsite); err != nil {
			return State{}, err
		}
		binding = ContainerUpgradeBinding(installation, s.Version, version, requestID, withoutOffsite)
	case upgraderequest.KindRollback:
		target, err := s.checkContainerRollbackOffered(ctx, req, ls, version, requestID)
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
	var reqClass string
	if kind == upgraderequest.KindUpgrade {
		s.mu.Lock()
		if s.fetching {
			s.mu.Unlock()
			return State{}, stateChanged("pending", "Another upgrade request is currently downloading its release")
		}
		if err := s.planInTheWay(""); err != nil {
			s.mu.Unlock()
			return State{}, err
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

		if stagingID, reqClass, err = s.stage(ctx, ls, version, staging{actor: req.IdentityID, requestID: requestID, acceptable: true}); err != nil {
			return State{}, err
		}
	}

	return s.fileContainer(ctx, filing{
		kind: kind, version: version, requestID: requestID, stagingID: stagingID, class: reqClass, requestedBy: req.IdentityID, withoutOffsite: withoutOffsite,
		authorize: func(ctx context.Context, tx *storage.Tx) (jsvalue.Object, error) {
			approval, err := s.Approvals.ConsumeApproval(ctx, tx, req, approvalID, binding)
			if err != nil {
				return nil, err
			}
			return jsvalue.Object{{Key: "approvalId", Value: approval.ID}, {Key: "passkeyId", Value: approval.PasskeyID}, {Key: "userVerified", Value: approval.UserVerified}}, nil
		},
	})
}

// staging is what stage needs beyond the release: who asked, with which
// request, whether an irreversible upgrade the operator accepted
// (VARLATCH_RELEASES_ACCEPT) may be staged, and the SHA256SUMS digest an
// approval names, if any.
type staging struct {
	actor, requestID string
	acceptable       bool
	sumsSHA256       string
}

// stage downloads and stages version for the launcher, and says whether the
// upgrade to it is bounded or irreversible. The caller holds s.fetching, not
// s.mu.
func (s *Service) stage(ctx context.Context, ls *launcherchan.Status, version string, o staging) (stagingID, class string, err error) {
	sid, serr := newStagingID()
	if serr != nil {
		return "", "", serr
	}
	allowUnsigned := ls.Unsigned && !ls.Signed
	allowIrreversible := o.acceptable && ls.Accept != nil && ls.Accept.Valid && !ls.Accept.Used && ls.Accept.Version == version
	acceptUsedOpID := ""
	if o.acceptable && ls.Accept != nil && ls.Accept.Used && ls.Accept.Version == version {
		acceptUsedOpID = ls.Accept.OperationID
		if acceptUsedOpID == "" {
			acceptUsedOpID = "an earlier operation"
		}
	}
	currentFloor := ""
	if ls.Record != nil {
		currentFloor = ls.Record.Floor
	}
	manifest, ferr := StageRelease(ctx, StageOptions{
		DataDir:           s.DataDir,
		StagingID:         sid,
		Version:           version,
		Arch:              s.arch(),
		RunningVersion:    s.Version,
		RunningSchema:     s.SchemaVersion,
		RunningLauncher:   ls.LauncherVersion,
		CurrentFloor:      currentFloor,
		AllowUnsigned:     allowUnsigned,
		AllowIrreversible: allowIrreversible,
		AcceptUsedOpID:    acceptUsedOpID,
		NextRelease:       s.nextRelease(version),
		SumsSHA256:        o.sumsSHA256,
		Source:            s.ReleaseSource,
		TUFSource:         s.TUFSource,
	})
	if ferr != nil {
		_ = RemoveStagingDir(s.DataDir, sid)
		var fe *FetchError
		if errors.As(ferr, &fe) {
			if (fe.Reason == "irreversible" || fe.Reason == "accept-used") && s.Writer != nil {
				actor := o.actor
				auditReason := "accept-required"
				if fe.Reason == "accept-used" {
					auditReason = "accept-used"
				}
				meta := jsvalue.Object{
					{Key: "requestId", Value: o.requestID},
					{Key: "from", Value: s.Version},
					{Key: "to", Value: version},
					{Key: "class", Value: "irreversible"},
					{Key: "reason", Value: auditReason},
					{Key: "detail", Value: fe.Message},
				}
				if ls.Accept != nil && ls.Accept.Version != "" {
					meta = append(meta, jsvalue.Member{Key: "acceptVersion", Value: ls.Accept.Version})
				}
				_, _ = s.recordOnce(ctx, o.requestID, audit.Event{Type: RefusedEvent, Decision: audit.Info, ActorIdentityID: &actor, Metadata: meta})
			}
			return "", "", stateChanged(fe.Reason, fe.Message)
		}
		return "", "", ferr
	}
	class = "bounded"
	if s.Version != "" && s.SchemaVersion > 0 && !manifest.Declaration.SafeFor(s.Version, s.SchemaVersion) {
		class = "irreversible"
	}
	if class == "bounded" && manifest.SecurityFloor != nil {
		if cmp, ok := release.CompareVersions(*manifest.SecurityFloor, s.Version); ok && cmp > 0 {
			class = "irreversible"
		}
	}
	if class == "bounded" && ls.Record != nil && ls.Record.Floor != "" {
		if cmp, ok := release.CompareVersions(s.Version, ls.Record.Floor); ok && cmp < 0 {
			class = "irreversible"
		}
	}
	return sid, class, nil
}

// filing is a request ready to be written for the launcher. authorize, in
// the job that records it, gives what authorizes it: the approval it consumes,
// or the plan it is a step of (planID).
type filing struct {
	kind, version, requestID, stagingID, class, requestedBy string
	withoutOffsite                                          bool
	planID                                                  string
	authorize                                               func(ctx context.Context, tx *storage.Tx) (jsvalue.Object, error)
}

// fileContainer records and writes a request, whole or not at all but for a
// crash: last.json and request.json are written inside the job, before it
// commits.
func (s *Service) fileContainer(ctx context.Context, f filing) (State, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	cur, _ := s.readContainer()
	if err := s.planInTheWay(f.planID); err != nil {
		if f.stagingID != "" {
			_ = RemoveStagingDir(s.DataDir, f.stagingID)
		}
		return State{}, err
	}
	// A plan's step whose filing a crash cut off is filed again.
	if !cur.Final() && !(f.planID != "" && cur.Request != nil && cur.Request.ID == f.requestID && cur.State == string(upgraderequest.Taken)) {
		if f.stagingID != "" {
			_ = RemoveStagingDir(s.DataDir, f.stagingID)
		}
		return State{}, stateChanged("pending", "Another upgrade request is pending or running")
	}

	// Clear any leftover finished request.json / cancel.json / confirm.json
	// from a prior request that the launcher already processed (the launcher
	// never deletes files in the data volume).
	s.clearFinishedContainerFiles()

	now := s.now()
	var file upgraderequest.ContainerRequest
	if f.kind == upgraderequest.KindRollback {
		file = upgraderequest.NewContainerRollbackRequest(f.requestID, f.version, f.requestedBy, now)
	} else {
		file = upgraderequest.NewContainerUpgradeRequest(f.requestID, f.version, f.stagingID, f.requestedBy, now)
		file.WithoutOffsiteBackup = f.withoutOffsite
	}
	last := Last{
		ID:          f.requestID,
		From:        s.Version,
		Version:     f.version,
		Kind:        f.kind,
		Class:       f.class,
		StagingID:   f.stagingID,
		RequestedBy: f.requestedBy,
		RequestedAt: file.RequestedAt,
		ExpiresAt:   file.ExpiresAt,

		WithoutOffsiteBackup: file.WithoutOffsiteBackup,
	}
	lastWritten, written := false, false
	err := s.Writer.Job(ctx, nil, func(ctx context.Context, tx *storage.Tx) error {
		var used int
		if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM audit_events WHERE event_type = ? AND json_extract(metadata, '$.requestId') = ?`, RequestedEvent, f.requestID).Scan(&used); err != nil {
			return err
		}
		if used > 0 {
			return stateChanged("request-id-used", "This request id was used: start again for a new one")
		}
		authority, err := f.authorize(ctx, tx)
		if err != nil {
			return err
		}
		actor := f.requestedBy
		meta := jsvalue.Object{
			{Key: "from", Value: s.Version}, {Key: "to", Value: f.version}, {Key: "kind", Value: f.kind}, {Key: "requestId", Value: f.requestID}, {Key: "expiresAt", Value: file.ExpiresAt},
		}
		meta = append(meta, authority...)
		if f.class != "" {
			meta = append(meta, jsvalue.Member{Key: "class", Value: f.class})
		}
		if file.WithoutOffsiteBackup {
			meta = append(meta, jsvalue.Member{Key: "withoutOffsiteBackup", Value: true})
		}
		if _, err := audit.Record(ctx, tx, audit.Event{Type: RequestedEvent, Decision: audit.Info, ActorIdentityID: &actor, Metadata: meta}); err != nil {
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
		s.takeBackContainer(f.requestID, cur.Request, lastWritten, written)
		if f.stagingID != "" {
			_ = RemoveStagingDir(s.DataDir, f.stagingID)
		}
		return State{}, err
	}
	CleanupStaleStaging(s.DataDir, f.stagingID, now)
	if f.planID == "" {
		// The plan before this request, over: the tab shows the request.
		_ = upgraderequest.RemovePlan(s.DataDir)
	}
	return s.Read(ctx)
}

func (s *Service) checkContainerUpgradeOffered(ctx context.Context, ls *launcherchan.Status, version string, withoutOffsite bool) error {
	if cmp, ok := release.CompareVersions(version, s.Version); !ok || cmp <= 0 {
		return stateChanged("not-offered", fmt.Sprintf("Version %s is not newer than the running release %s", version, s.Version))
	}
	if err := checkNotUndone(ls, version); err != nil {
		return err
	}
	r := s.Preflight(ctx)
	next := r.Next()
	if next != nil && next.Version != version && r.Target != nil && r.Target.Version == version {
		return stateChanged("not-offered", skipsMessage(version, next.Version))
	}
	if next != nil && next.Version == version {
		if len(r.Path) > 0 {
			// A step along the recorded way does not wait for a release check
			// that is old or failed: StageRelease verifies the download.
			r.Lines = slices.DeleteFunc(slices.Clone(r.Lines), func(l upgradecheck.Line) bool { return l.ID == upgradecheck.LineReleaseCheck })
		}
		if !r.AllWith(withoutOffsite) {
			if err := offsiteRefusal(r.Lines, withoutOffsite); err != nil {
				return err
			}
			return stateChanged("not-offered", containerNotOfferedMessage(version, r.Lines, withoutOffsite))
		}
		return nil
	}
	return s.checkExplicitVersion(ctx, version, withoutOffsite, r.Lines)
}

// checkNotUndone refuses a version the launcher undid here before.
func checkNotUndone(ls *launcherchan.Status, version string) error {
	if ls.Record != nil && slices.Contains(ls.Record.Undone, version) {
		return stateChanged("undone", fmt.Sprintf("The launcher previously undid an upgrade to %s; clear it with `docker exec <container> launcher clear-undone %s` once what went wrong is put right", version, version))
	}
	return nil
}

// checkExplicitVersion is the pre-flight for a version the release check does
// not offer by itself, and for a plan's step; lines is what to judge when
// there is no ContainerPreflight.
func (s *Service) checkExplicitVersion(ctx context.Context, version string, withoutOffsite bool, lines []upgradecheck.Line) error {
	// Explicit target version (e.g. `varlatch upgrade --remote <version>` when
	// stepping one release at a time, or before the first daily check). Check
	// every non-release-check pre-flight line; StageRelease then verifies
	// boundedness against the downloaded release.json after approval.
	if s.ContainerPreflight != nil {
		lines = s.ContainerPreflight(ctx, version)
	}
	hasLauncher := false
	var checked []upgradecheck.Line
	for _, l := range lines {
		if l.ID == upgradecheck.LineReleaseCheck || l.ID == upgradecheck.LineRollbackSafe {
			continue
		}
		if l.ID == upgradecheck.LineLauncher {
			hasLauncher = true
		}
		checked = append(checked, l)
	}
	for _, l := range checked {
		if !upgradecheck.LinePasses(l, withoutOffsite) {
			if err := offsiteRefusal(checked, withoutOffsite); err != nil {
				return err
			}
			return stateChanged("not-offered", fmt.Sprintf("An upgrade to %s is not offered now: %s (%s)", version, l.Title, l.Detail))
		}
	}
	if !hasLauncher {
		return stateChanged("not-offered", "The container launcher pre-flight is not ready")
	}
	if withoutOffsite && !upgradecheck.OffsiteWaivable(checked) {
		return stateChanged("not-offered", "An upgrade without an off-site copy requires a backup warning in pre-flight")
	}
	return nil
}

// offsiteRefusal is the refusal when the only thing between the request and
// an upgrade is the off-site question: every other line passes, and either
// the backup line warns (no usable off-site destination) but the request
// does not carry the admin's confirmation, or the request carries it but
// the off-site destination can be used. nil otherwise (the caller then
// names the failing line).
func offsiteRefusal(lines []upgradecheck.Line, withoutOffsite bool) error {
	var backup *upgradecheck.Line
	for i, l := range lines {
		if l.ID == upgradecheck.LineBackup {
			backup = &lines[i]
			continue
		}
		if l.ID == upgradecheck.LineReleaseCheck && l.Status != upgradecheck.Pass {
			continue
		}
		if l.Status != upgradecheck.Pass {
			return nil
		}
	}
	switch {
	case backup == nil:
		return nil
	case withoutOffsite && backup.Status == upgradecheck.Pass:
		return stateChanged("offsite-usable", "The off-site backup destination can be used, so this upgrade takes an off-site copy: file it again without withoutOffsiteBackup (the Release tab's usual upgrade, or varlatch upgrade --remote without --without-offsite-backup)")
	case !withoutOffsite && backup.Status == upgradecheck.Warn:
		reason := backup.Detail
		if i := strings.Index(reason, ". "); i >= 0 {
			reason = reason[:i+1]
		}
		return stateChanged("offsite-confirmation-required", reason+" The upgrade goes ahead without an off-site copy only once you confirm it: the Release tab's confirmation, or varlatch upgrade --remote --without-offsite-backup")
	}
	return nil
}

const containerRestoreDocURL = "https://docs.varlatch.com/self-hosting/docker-and-coolify/#restoring-from-a-backup"

func rollbackRefusalMessage(reason string, snap *launcherchan.PreviousSnapshotSummary) string {
	if snap == nil || snap.ArchiveID == "" {
		return fmt.Sprintf("%s; the launcher never restores a database automatically. To go back, stop the container and restore a backup archive using the previous release's image in pinned mode (without /var/lib/varlatch-runtime) with `admin backup restore --in <archive.vltbak>`, then run `varlatchd admin restore resume` (see %s).",
			reason, containerRestoreDocURL)
	}
	opID := snap.OperationID
	if opID == "" {
		opID = "<opID>"
	}
	relPath := snap.Path
	if relPath == "" {
		if snap.OperationID != "" {
			relPath = "snapshots/" + snap.OperationID + "/snapshot.vltbak"
		} else {
			relPath = "snapshots/<operation>/snapshot.vltbak"
		}
	}
	absPath := "/var/lib/varlatch-runtime/" + strings.TrimLeft(relPath, "/")
	sha := snap.SHA256
	if sha == "" {
		sha = "(see snapshot archive manifest)"
	}
	fallback := " (or follow the manual fallback with the copy delivered to your backup destination)"
	if snap.Offsite == launcherchan.OffsiteWaived {
		fallback = " (the upgrade saved this copy on the server only)"
	}
	return fmt.Sprintf("%s; the launcher never restores a database automatically. To go back, restore the pre-upgrade snapshot archive %s (SHA-256 %s, kept at %s / %s): stop the container, run `docker run --rm --read-only --cap-drop ALL --security-opt no-new-privileges -v /srv/varlatch/data:/var/lib/varlatch -v /srv/varlatch/keys:/keys:ro -v /srv/varlatch/varlatchd.conf:/etc/varlatch/varlatchd.conf:ro -v varlatch-runtime:/var/lib/varlatch-runtime <image> launcher restore %s`%s, start the container, then run `varlatchd admin restore resume` (see %s).",
		reason, snap.ArchiveID, sha, relPath, absPath, opID, fallback, containerRestoreDocURL)
}

func (s *Service) checkContainerRollbackOffered(ctx context.Context, req auth.Requester, ls *launcherchan.Status, version, requestID string) (string, error) {
	if ls.Record == nil || ls.Record.Previous == "" {
		return "", stateChanged("no-previous", "No previous release is recorded in the launcher; fast-path rollback is unavailable")
	}
	prev := ls.Record.Previous
	if version != "" && version != prev {
		return "", stateChanged("not-offered", fmt.Sprintf("Fast-path rollback can only return to the recorded previous release %s, not %s", prev, version))
	}
	if snap := ls.Record.PreviousSnapshot; snap != nil && snap.Class == "irreversible" {
		msg := rollbackRefusalMessage(
			fmt.Sprintf("fast-path rollback from %s to %s refused: the previous upgrade was irreversible", s.Version, prev),
			snap,
		)
		s.auditRollbackRefused(ctx, req, requestID, prev, snap, msg)
		return "", stateChanged("rollback-refused", msg,
			jsvalue.Member{Key: "snapshotArchiveId", Value: snap.ArchiveID},
			jsvalue.Member{Key: "snapshotSha256", Value: snap.SHA256},
			jsvalue.Member{Key: "snapshotPath", Value: snap.Path},
		)
	}
	if ls.Record.Floor != "" {
		if cmp, ok := release.CompareVersions(prev, ls.Record.Floor); ok && cmp < 0 {
			snap := ls.Record.PreviousSnapshot
			msg := rollbackRefusalMessage(
				fmt.Sprintf("Recorded previous release %s is below the launcher security floor %s", prev, ls.Record.Floor),
				snap,
			)
			s.auditRollbackRefused(ctx, req, requestID, prev, snap, msg)
			var extra []jsvalue.Member
			if snap != nil && snap.ArchiveID != "" {
				extra = append(extra,
					jsvalue.Member{Key: "snapshotArchiveId", Value: snap.ArchiveID},
					jsvalue.Member{Key: "snapshotSha256", Value: snap.SHA256},
					jsvalue.Member{Key: "snapshotPath", Value: snap.Path},
				)
			}
			return "", stateChanged("rollback-refused", msg, extra...)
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

func (s *Service) auditRollbackRefused(ctx context.Context, req auth.Requester, requestID, to string, snap *launcherchan.PreviousSnapshotSummary, detail string) {
	if s.Writer == nil {
		return
	}
	actor := req.IdentityID
	meta := jsvalue.Object{
		{Key: "requestId", Value: requestID},
		{Key: "kind", Value: upgraderequest.KindRollback},
		{Key: "from", Value: s.Version},
		{Key: "to", Value: to},
		{Key: "reason", Value: "rollback-refused"},
		{Key: "detail", Value: detail},
	}
	if snap != nil {
		if snap.Class != "" {
			meta = append(meta, jsvalue.Member{Key: "class", Value: snap.Class})
		}
		if snap.ArchiveID != "" {
			meta = append(meta, jsvalue.Member{Key: "snapshotArchiveId", Value: snap.ArchiveID})
		}
		if snap.SHA256 != "" {
			meta = append(meta, jsvalue.Member{Key: "snapshotSha256", Value: snap.SHA256})
		}
		if snap.Path != "" {
			meta = append(meta, jsvalue.Member{Key: "snapshotPath", Value: snap.Path})
		}
	}
	_, _ = s.recordOnce(ctx, requestID, audit.Event{Type: RefusedEvent, Decision: audit.Info, ActorIdentityID: &actor, Metadata: meta})
}

func (s *Service) confirmContainer(ctx context.Context, req auth.Requester, requestID, approvalID string) (State, error) {
	if !s.isManaged() {
		return State{}, domainerr.NotFound("Upgrade request")
	}
	if !upgraderequest.ValidRequestID(requestID) {
		return State{}, &domainerr.Error{Code: "VALIDATION_FAILED", Message: "requestId must be a valid upr_ id"}
	}
	installation, err := s.Installation(ctx)
	if err != nil {
		return State{}, err
	}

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
	if ls == nil || ls.Operation == nil || ls.Operation.RequestID != requestID {
		return State{}, stateChanged("not-awaiting-approval", "This upgrade request is not waiting for second-passkey confirmation")
	}
	op := ls.Operation
	if op.Phase != "awaiting-approval" {
		return State{}, stateChanged("not-awaiting-approval", fmt.Sprintf("This upgrade is in phase %s, not awaiting second-passkey confirmation", op.Phase))
	}
	if op.ID == "" || op.FromDigest == "" || op.ToDigest == "" {
		return State{}, stateChanged("not-awaiting-approval", "The launcher has not reported the operation id and verified digests needed for confirmation")
	}
	if last.ConfirmedOperationID == op.ID {
		return State{}, stateChanged("already-confirmed", "This irreversible upgrade has already been confirmed")
	}

	binding := ConfirmBinding(installation, op.ID, requestID, op.From, op.To, op.FromDigest, op.ToDigest, op.Offsite == launcherchan.OffsiteWaived)
	if approvalID == "" {
		return State{}, s.Approvals.StepUpRequired(ctx, req, binding)
	}

	now := s.now()
	marker := upgraderequest.NewConfirmMarker(requestID, op.ID, op.From, op.To, op.FromDigest, op.ToDigest, req.IdentityID, now)
	written := false
	err = s.Writer.Job(ctx, nil, func(ctx context.Context, tx *storage.Tx) error {
		var used int
		if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM audit_events WHERE event_type = ? AND json_extract(metadata, '$.operationId') = ?`, ConfirmedEvent, op.ID).Scan(&used); err != nil {
			return err
		}
		if used > 0 {
			return stateChanged("already-confirmed", "This irreversible upgrade has already been confirmed")
		}
		approval, err := s.Approvals.ConsumeApproval(ctx, tx, req, approvalID, binding)
		if err != nil {
			return err
		}
		actor := req.IdentityID
		meta := jsvalue.Object{
			{Key: "requestId", Value: requestID},
			{Key: "operationId", Value: op.ID},
			{Key: "from", Value: op.From},
			{Key: "to", Value: op.To},
			{Key: "fromDigest", Value: op.FromDigest},
			{Key: "toDigest", Value: op.ToDigest},
			{Key: "class", Value: "irreversible"},
			{Key: "snapshotArchiveId", Value: op.SnapshotArchiveID},
			{Key: "approvalId", Value: approval.ID},
			{Key: "passkeyId", Value: approval.PasskeyID},
			{Key: "userVerified", Value: approval.UserVerified},
		}
		if _, err := audit.Record(ctx, tx, audit.Event{Type: ConfirmedEvent, Decision: audit.Info, ActorIdentityID: &actor, Metadata: meta}); err != nil {
			return err
		}
		if err := upgraderequest.WriteConfirmMarker(s.DataDir, marker); err != nil {
			return err
		}
		written = true
		last.ConfirmedOperationID = op.ID
		return s.writeLast(*last)
	})
	if err != nil {
		if written {
			_ = upgraderequest.RemoveConfirmMarker(s.DataDir)
		}
		return State{}, err
	}
	return s.Read(ctx)
}

func containerNotOfferedMessage(version string, lines []upgradecheck.Line, withoutOffsite bool) string {
	for _, l := range lines {
		if !upgradecheck.LinePasses(l, withoutOffsite) {
			if l.Remedy != "" {
				return fmt.Sprintf("An upgrade to %s is not offered now: %s (%s) %s", version, l.Title, l.Detail, l.Remedy)
			}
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
	_ = upgraderequest.RemoveConfirmMarker(s.DataDir)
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
	filed := last != nil && last.ID == requestID
	p, _ := upgraderequest.ReadPlan(s.DataDir)
	step := -1
	if p != nil {
		step = p.Step(func(st upgraderequest.PlanStep) bool { return st.RequestID == requestID })
	}
	// The plan's next step, still downloading: it has an id, and no request.
	coming := step >= 0 && !filed && step == p.At(s.Version) && (p.Ended == "" || p.Ended == upgraderequest.PlanCancelled)
	if !filed && !coming {
		return State{}, domainerr.NotFound("Upgrade request")
	}
	// Cancelling a step ends its plan, first, so that no step follows.
	if step >= 0 && p.Ended == "" {
		if err := s.endPlan(ctx, *p, upgraderequest.PlanCancelled, "", "", req.IdentityID); err != nil {
			return State{}, err
		}
	}
	if coming {
		st, err := s.Read(ctx)
		// Not when the launcher has it all the same (last.json was lost).
		yes := true
		if s.LauncherStatus != nil {
			ls := s.LauncherStatus()
			yes = ls == nil || ls.Operation == nil || ls.Operation.RequestID != requestID
		}
		st.Cancelled = &yes
		return st, err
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

	// Audit the most recent launcher TUF trust update attempt (accepted or refused),
	// idempotently keyed by trustUpdateId (ADR-0076 Decision 10).
	if ls != nil && ls.LastTrustUpdate != nil && ls.LastTrustUpdate.ID != "" {
		if err := s.recordLauncherTrustUpdate(ctx, ls.LastTrustUpdate); err != nil {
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
		_ = upgraderequest.RemoveConfirmMarker(s.DataDir)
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
		if st.Request.Kind != "" {
			meta = append(meta, jsvalue.Member{Key: "kind", Value: st.Request.Kind})
		}
		if st.Class != "" {
			meta = append(meta, jsvalue.Member{Key: "class", Value: st.Class})
		}
		if ls != nil && ls.LastOperation != nil && ls.LastOperation.RequestID == id && ls.LastOperation.AcceptVersion != "" {
			meta = append(meta, jsvalue.Member{Key: "acceptVersion", Value: ls.LastOperation.AcceptVersion})
		} else if ls != nil && ls.Accept != nil && ls.Accept.Version != "" {
			meta = append(meta, jsvalue.Member{Key: "acceptVersion", Value: ls.Accept.Version})
		}
		if st.SnapshotArchiveID != "" {
			meta = append(meta, jsvalue.Member{Key: "snapshotArchiveId", Value: st.SnapshotArchiveID})
		}
		if st.SnapshotSHA256 != "" {
			meta = append(meta, jsvalue.Member{Key: "snapshotSha256", Value: st.SnapshotSHA256})
		}
		if st.SnapshotPath != "" {
			meta = append(meta, jsvalue.Member{Key: "snapshotPath", Value: st.SnapshotPath})
		}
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
		if lo.Class != "" {
			meta = append(meta, jsvalue.Member{Key: "class", Value: lo.Class})
		}
		if lo.AcceptVersion != "" {
			meta = append(meta, jsvalue.Member{Key: "acceptVersion", Value: lo.AcceptVersion})
		}
		if lo.SnapshotArchiveID != "" {
			meta = append(meta, jsvalue.Member{Key: "snapshotArchiveId", Value: lo.SnapshotArchiveID})
		}
		if lo.SnapshotSHA256 != "" {
			meta = append(meta, jsvalue.Member{Key: "snapshotSha256", Value: lo.SnapshotSHA256})
		}
		_, err := audit.Record(ctx, tx, audit.Event{Type: UndoneEvent, Decision: audit.Info, Metadata: meta})
		return err
	})
}

func (s *Service) recordLauncherTrustUpdate(ctx context.Context, tu *launcherchan.TrustUpdateSummary) error {
	if s.Writer == nil || tu == nil || tu.ID == "" {
		return nil
	}
	evType := TrustUpdatedEvent
	if tu.Outcome != "accepted" {
		evType = TrustUpdateRefusedEvent
	}
	return s.Writer.Job(ctx, nil, func(ctx context.Context, tx *storage.Tx) error {
		var n int
		if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM audit_events WHERE event_type = ? AND json_extract(metadata, '$.trustUpdateId') = ?`, evType, tu.ID).Scan(&n); err != nil || n > 0 {
			return err
		}
		meta := jsvalue.Object{
			{Key: "source", Value: "launcher"},
			{Key: "trustUpdateId", Value: tu.ID},
			{Key: "oldVersion", Value: tu.OldVersion},
			{Key: "outcome", Value: tu.Outcome},
			{Key: "at", Value: tu.At},
		}
		if tu.NewVersion > 0 {
			meta = append(meta, jsvalue.Member{Key: "newVersion", Value: tu.NewVersion})
		}
		if tu.ExpiresAt != "" {
			meta = append(meta, jsvalue.Member{Key: "expiresAt", Value: tu.ExpiresAt})
		}
		if tu.TrustedRootSHA256 != "" {
			meta = append(meta, jsvalue.Member{Key: "trustedRootSha256", Value: tu.TrustedRootSHA256})
		}
		if tu.OperationID != "" {
			meta = append(meta, jsvalue.Member{Key: "operationId", Value: tu.OperationID})
		}
		if tu.RequestID != "" {
			meta = append(meta, jsvalue.Member{Key: "requestId", Value: tu.RequestID})
		}
		if tu.Reason != "" {
			meta = append(meta, jsvalue.Member{Key: "reason", Value: tu.Reason})
		}
		_, err := audit.Record(ctx, tx, audit.Event{Type: evType, Decision: audit.Info, Metadata: meta})
		return err
	})
}
