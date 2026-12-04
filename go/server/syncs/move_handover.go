// SPDX-License-Identifier: AGPL-3.0-or-later

package syncs

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"maps"
	"slices"
	"strconv"
	"strings"

	"github.com/varlatch/varlatch/go/lib/contract"
	"github.com/varlatch/varlatch/go/lib/envelope"
	"github.com/varlatch/varlatch/go/lib/storage"
	vsync "github.com/varlatch/varlatch/go/lib/sync"
	"github.com/varlatch/varlatch/go/server/audit"
	"github.com/varlatch/varlatch/go/server/auth"
	"github.com/varlatch/varlatch/go/server/authz"
	"github.com/varlatch/varlatch/go/server/contracts"
	"github.com/varlatch/varlatch/go/server/db/query"
	"github.com/varlatch/varlatch/go/server/domainerr"
	"github.com/varlatch/varlatch/go/server/environments"
	"github.com/varlatch/varlatch/go/server/ids"
	"github.com/varlatch/varlatch/go/server/jsvalue"
	"github.com/varlatch/varlatch/go/server/outbound"
	"github.com/varlatch/varlatch/go/server/security"
	"github.com/varlatch/varlatch/go/server/values"
	"github.com/varlatch/varlatch/go/server/write"
)

// Moving an existing app in: the handover. The person who planned a move
// approves it with a passkey in a dashboard session (always, whatever the
// security controls' modes), and the handover reads the application once
// more as a protected effect: the checks in a read snapshot after the
// checkpoint, two GETs (the version, the variables) with only the
// process's gates held, then one final job that ends in exactly one of two
// commits. Publish: everything the approval bound is still so, and the job
// consumes the import allowance (on a member's path) and the approval,
// creates the root environment, writes the adopted values, and creates the
// Sync Target already converged (its ledger seeded at the read). Or
// invalidate: something differs, and the job advances the move's version,
// marks it invalidated with the reason and closes the approval. Nothing is
// written to Coolify, and no database write transaction is open during the
// reads.

// HandoverOperation is the step-up approval a move's handover consumes.
const HandoverOperation = "sync.move.handover"

// The reasons a handover invalidates a move: an outward enum, never a
// value or text from Coolify.
const (
	invalidProjectRemoved     = "project-removed"
	invalidPermissionLost     = "permission-lost"
	invalidAllowanceEnded     = "allowance-ended"
	invalidAudienceChanged    = "audience-changed"
	invalidConnectionChanged  = "connection-changed"
	invalidEnvironmentTaken   = "environment-name-taken"
	invalidDestinationClaimed = "destination-claimed"
	invalidCoolifyVersion     = "coolify-version-changed"
	invalidContractChanged    = "contract-changed"
	invalidRowsChanged        = "rows-changed"
)

// MoveChanged is MOVE_CHANGED: the handover found the move changed since
// it was approved, and invalidated it; nothing was published.
func MoveChanged(moveID, reason string, version int64) error {
	return &domainerr.Error{Code: "MOVE_CHANGED",
		Message: "The application, its Connection, or who could reach its Secrets changed since this move was approved, so nothing was moved: plan the move again",
		Details: jsvalue.Object{{Key: "reason", Value: reason}, {Key: "moveId", Value: moveID}, {Key: "version", Value: version}}}
}

// moveNotStaged is a move another request already handed over,
// invalidated or changed: refused, nothing written.
func moveNotStaged(row query.SyncMoveRow) error {
	return &domainerr.Error{Code: "STATE_CHANGED", Message: "This move was handed over, invalidated or changed since it was read; reload it",
		Details: jsvalue.Object{{Key: "reason", Value: "move-not-staged"}, {Key: "state", Value: row.State}, {Key: "version", Value: row.Version}}}
}

// handoverPath is the move's path, from its record: an Organization admin's
// (no allowance) or a member's through an import allowance.
type handoverPath struct {
	allowanceID string
	authority   []MoveCheck
	action      string
}

func pathOf(organizationID string, row query.SyncMoveRow) handoverPath {
	if row.AllowanceID.Valid {
		return handoverPath{allowanceID: row.AllowanceID.String, authority: ImportAuthority(organizationID, row.ProjectID), action: authz.SyncImport}
	}
	return handoverPath{authority: MoveAuthority(organizationID, row.ProjectID, row.EnvironmentTier), action: "config.sync.manage"}
}

// staged is a staged move's sealed record as the handover reads it.
type staged struct {
	binding      moveBinding
	fingerprints string // row_fingerprints, as stored
	sealed       string // staged_ciphertext
}

func stagedOf(ctx context.Context, db query.DBTX, organizationID, moveID string) (staged, error) {
	rec, err := query.New(db).StagedMoveRecord(ctx, query.StagedMoveRecordParams{OrganizationID: organizationID, ID: moveID})
	if errors.Is(err, sql.ErrNoRows) {
		return staged{}, domainerr.NotFound("Move")
	}
	if err != nil {
		return staged{}, err
	}
	out := staged{fingerprints: rec.RowFingerprints.String, sealed: rec.StagedCiphertext.String}
	if err := json.Unmarshal([]byte(rec.Binding), &out.binding); err != nil {
		return staged{}, err
	}
	return out, nil
}

// handoverRead is what the handover's call gives its final job: the read,
// its time (the verification moment) and the credential it used; or, when
// the allowance check before one of the read's requests refused, that
// refusal (stopped), with no read.
type handoverRead struct {
	read    vsync.MoveRead
	at      int64
	r       resolved
	stopped error
}

// allowanceStop is the allowance check's refusal before one of the read's
// requests: the read stops there and the final job decides what it means.
type allowanceStop struct{ err error }

func (e *allowanceStop) Error() string { return e.err.Error() }
func (e *allowanceStop) Unwrap() error { return e.err }

// beforeAllowanceConsume, when set (tests only), runs in a handover's
// final job right before the allowance's conditional consume; and
// beforeHandoverOutcome right after the final job compared everything,
// before the approval's full check and the outcome's writes.
var beforeAllowanceConsume, beforeHandoverOutcome func()

// handoverOutcome is the final job's answer: the adopted move, or the
// reason it was invalidated (committed).
type handoverOutcome struct {
	move    Move
	invalid string
	version int64
}

// HandoverMove hands a staged move over: the step-up approval
// (HandoverOperation) asked for when the request carries none, and with
// one, the protected effect that reads the application again and publishes
// or invalidates. Only the person who planned the move, from a dashboard
// session, on the move's own path (its record says which).
func (s *Service) HandoverMove(ctx context.Context, req Request, org authz.Organization, projectID, moveID string) (jsvalue.Object, []auth.PendingReport, error) {
	// Before anything, an intent above all: no other credential asks for
	// or consumes this approval, whatever the security controls' modes.
	if err := DashboardOnly(req.Principal, "Handing a move over"); err != nil {
		return nil, nil, err
	}
	actor := req.Principal.Identity.ID
	reader := s.store().Reader()
	if err := write.RefuseIfDeleting(ctx, reader, org.ID); err != nil {
		return nil, nil, err
	}
	m, err := GetMove(ctx, reader, org.ID, projectID, moveID, s.now().UnixMicro())
	if err != nil {
		return nil, nil, err
	}
	bound := m.Row
	if bound.State != "staged" {
		return nil, nil, moveNotStaged(bound)
	}
	if bound.CreatedBy != actor {
		return nil, nil, &domainerr.Error{Code: "PERMISSION_DENIED", Message: "Only the person who planned this move can hand it over",
			Details: jsvalue.Object{{Key: "reason", Value: "planned-by-another"}}}
	}
	rec, err := stagedOf(ctx, reader, org.ID, bound.ID)
	if err != nil {
		return nil, nil, err
	}
	c, err := s.checkInput(ctx, org.ID, CredentialInput{ConnectionID: bound.ConnectionID})
	if err != nil {
		return nil, nil, err
	}
	if c.adapter.Platform() != vsync.Coolify || c.app {
		return nil, nil, moveRefused("not-coolify-application")
	}
	canonical := vsync.CanonicalDestinationIdentity(vsync.Coolify, c.baseIdentity, bound.AppUuid)
	if canonical != bound.CanonicalDestination {
		return nil, nil, moveRefused("connection-changed")
	}
	refusal, err := s.baseIdentityRefusal(ctx, org.ID, c.baseIdentity, outbound.SyncCheck, c.connectionID, actor)
	if err != nil {
		return nil, nil, err
	}
	if refusal != nil {
		return nil, nil, refused(refusal)
	}
	path := pathOf(org.ID, bound)
	orgID := org.ID
	version := bound.Version
	target := map[string]string{"projectId": projectID, "moveId": bound.ID}
	// narrow is the approval as the checks before the read know it: this
	// operation, this move, this version.
	narrow := auth.Binding{Operation: HandoverOperation, OrganizationID: &orgID, Target: target, ExpectedVersion: &version, Query: map[string]string{}}

	// On a member's path, the allowance: open, this Project's, for this
	// destination, its audience no wider than approved; read again after
	// the audience scan, as the plan's check does.
	var allowanceOpen func(ctx context.Context, db query.DBTX) error
	if path.allowanceID != "" {
		open := func(ctx context.Context, db query.DBTX) (query.SyncImportAllowance, error) {
			a, err := CheckAllowance(ctx, db, org.ID, path.allowanceID, projectID, s.now().UnixMicro())
			if err == nil && a.CanonicalDestination != canonical {
				err = moveRefused("connection-changed")
			}
			return a, err
		}
		allowanceOpen = func(ctx context.Context, db query.DBTX) error {
			a, err := open(ctx, db)
			if err != nil {
				return err
			}
			if err := CheckAllowanceAudience(ctx, db, a); err != nil {
				return err
			}
			if afterAllowanceAudience != nil {
				afterAllowanceAudience()
			}
			_, err = open(ctx, db)
			return err
		}
	}
	// The checks before the read: the move still staged at the version the
	// request found, the Project live, the requester's authority, the
	// allowance, the Connection usable at the version the plan read with,
	// the environment's name free and the application unclaimed.
	checks := func(ctx context.Context, db query.DBTX) error {
		row, err := query.New(db).SyncMove(ctx, query.SyncMoveParams{OrganizationID: org.ID, ProjectID: projectID, ID: bound.ID})
		if errors.Is(err, sql.ErrNoRows) {
			return domainerr.NotFound("Move")
		}
		if err != nil {
			return err
		}
		if row.State != "staged" || row.Version != version || row.ExpiresAt <= s.now().UnixMicro() {
			return moveNotStaged(row)
		}
		if err := write.CheckLive(ctx, db, write.Scope{OrganizationID: org.ID, ProjectID: projectID}); err != nil {
			return err
		}
		if err := decideAll(ctx, db, req, path.authority); err != nil {
			return err
		}
		if allowanceOpen != nil {
			if err := allowanceOpen(ctx, db); err != nil {
				return err
			}
		}
		if _, err := usableConnection(ctx, db, org.ID, c.connectionID); err != nil {
			return err
		}
		stored, err := query.New(db).ConnectionCredential(ctx, c.connectionID)
		if err != nil {
			return err
		}
		if stored.Version != rec.binding.ConnectionVersion {
			return moveRefused("connection-changed")
		}
		return destinationFree(ctx, db, projectID, bound.EnvironmentName, canonical)
	}
	// bindingOf is the full binding, with the audience as it is in db.
	bindingOf := func(ctx context.Context, db query.DBTX) (auth.Binding, Audience, error) {
		audience, err := ComputeAudience(ctx, db, org.ID, projectID, bound.EnvironmentTier, canonical)
		if err != nil {
			return auth.Binding{}, Audience{}, err
		}
		b := narrow
		b.Body = handoverBody(bound, path, rec, audience.Digest())
		project, err := query.New(db).LiveProject(ctx, query.LiveProjectParams{OrganizationID: org.ID, SlugOrID: projectID})
		if err != nil {
			return auth.Binding{}, Audience{}, err
		}
		conn, err := usableConnection(ctx, db, org.ID, c.connectionID)
		if err != nil {
			return auth.Binding{}, Audience{}, err
		}
		b.Summary = handoverSummary(conn.Name, project.Name, bound, m.Plan, audience)
		return b, audience, nil
	}

	r := req.security(s.Approvals)
	requester := auth.RequesterOf(req.Principal)
	if r.ApprovalID == "" && !r.ApprovalMalformed {
		// No approval yet: the checks, then the binding to ask one for. The
		// routes store the intent (security.WithApproval).
		err := s.Writer.Job(ctx, []write.Gate{write.Organization(org.ID, write.Shared), r.RequesterGate()}, func(ctx context.Context, tx *storage.Tx) error {
			if _, err := write.Checkpoint(ctx, tx, req.Principal, org.ID); err != nil {
				return err
			}
			if err := checks(ctx, tx); err != nil {
				return err
			}
			b, _, err := bindingOf(ctx, tx)
			if err != nil {
				return err
			}
			return &auth.ApprovalNeeded{Binding: b}
		})
		return nil, nil, err
	}

	var res resolved
	out, reports, err := write.RunEffect(ctx, s.Writer, write.Effect[handoverRead, handoverOutcome]{
		// The requester's gate exclusive (the request carries an approval it
		// will consume): two handovers by one person run one after the other.
		OrganizationID: org.ID, People: []write.Gate{r.RequesterGate()}, Principal: req.Principal,
		Checked: func(ctx context.Context, tx *sql.Tx) error {
			if r.ApprovalMalformed {
				return auth.ApprovalInvalid("not-found", nil)
			}
			if err := checks(ctx, tx); err != nil {
				return err
			}
			// Approved, unexpired, for this operation, move and version:
			// checked, not consumed.
			if err := s.Approvals.CheckApprovedIntent(ctx, tx, requester, r.ApprovalID, narrow); err != nil {
				return err
			}
			var err error
			res, err = s.resolve(ctx, tx, org.ID, CredentialInput{ConnectionID: c.connectionID}, c.connectionID)
			if err == nil && res.storedVersion != rec.binding.ConnectionVersion {
				err = moveRefused("connection-changed")
			}
			return err
		},
		Call: func(ctx context.Context) (handoverRead, error) {
			// A new connection for each request, through the governed
			// outbound client; before each request and its one retry the
			// effect is alive and, on a member's path, the allowance open.
			client := s.singleRequestClientFor(org.ID, c.connectionID, outbound.SyncCheck)
			read := &vsync.Request{
				BaseIdentity: c.baseIdentity, Destination: vsync.Fields{{Key: "applicationUuid", Value: bound.AppUuid}},
				Credential: res.credential, CredentialKind: vsync.Token, Client: client,
				BeforeRead: func(ctx context.Context) error {
					if err := write.EffectAlive(ctx); err != nil {
						return err
					}
					if allowanceOpen != nil {
						if err := allowanceOpen(ctx, s.store().Reader()); isRefusal(err) {
							return &allowanceStop{err}
						} else if err != nil {
							return err
						}
					}
					return nil
				},
			}
			got, err := vsync.ReadCoolifyMove(ctx, read, false)
			var stop *allowanceStop
			if errors.As(err, &stop) {
				// The allowance changed during the read: no further request
				// is sent, and the final job invalidates the move when the
				// change holds there.
				return handoverRead{stopped: stop.err, at: s.now().UnixMicro(), r: res}, nil
			}
			var failed *vsync.MoveReadError
			if errors.As(err, &failed) {
				// Nothing of the move is written: the move stays staged,
				// the approval unconsumed until it expires, and no move
				// event is recorded. The one exception is the outbound
				// policy's own record: a request it refused at connect
				// time (an address it blocks) is audited as
				// outbound.refused, which RunEffect writes alone.
				return handoverRead{}, moveReadFailure(failed)
			}
			if err != nil {
				return handoverRead{}, err
			}
			return handoverRead{read: got, at: s.now().UnixMicro(), r: res}, nil
		},
		Final: func(ctx context.Context, tx *storage.Tx, got handoverRead) (handoverOutcome, error) {
			q := query.New(tx)
			at := s.now().UnixMicro()
			// 1. The move, staged at the bound version: otherwise another
			// attempt moved it on, and this one changes nothing.
			row, err := q.SyncMove(ctx, query.SyncMoveParams{OrganizationID: org.ID, ProjectID: projectID, ID: bound.ID})
			if errors.Is(err, sql.ErrNoRows) {
				return handoverOutcome{}, domainerr.NotFound("Move")
			}
			if err != nil {
				return handoverOutcome{}, err
			}
			if row.State != "staged" || row.Version != version || row.ExpiresAt <= at {
				return handoverOutcome{}, moveNotStaged(row)
			}
			// The approval still approved, for this move at this version.
			if err := s.Approvals.CheckApprovedIntent(ctx, tx, requester, r.ApprovalID, narrow); err != nil {
				return handoverOutcome{}, err
			}
			ev := moveEvents{req: req, org: org.ID, connectionID: c.connectionID, destination: "coolify:" + row.AppUuid, action: path.action,
				purpose: "move-handover",
				in:      MoveInput{ProjectID: projectID, EnvironmentName: row.EnvironmentName, EnvironmentTier: row.EnvironmentTier, AllowanceID: path.allowanceID}}
			if got.stopped != nil {
				// The read stopped at the allowance check, with no values
				// read: the move is invalidated when the change still holds
				// here; otherwise the refusal stands and nothing is written.
				reason, err := s.stoppedReason(ctx, tx, req, org.ID, row, path, canonical)
				if err != nil {
					return handoverOutcome{}, err
				}
				if reason == "" {
					return handoverOutcome{}, got.stopped
				}
				return s.invalidate(ctx, tx, requester, r.ApprovalID, narrow, ev, row, reason)
			}
			if _, err := ev.read(ctx, tx, row.ID, got.read, nil); err != nil {
				return handoverOutcome{}, err
			}
			kek, err := s.orgKEK(ctx, tx, org.ID)
			if err != nil {
				return handoverOutcome{}, err
			}
			defer clear(kek)
			// 2. Everything the approval bound, now.
			d, err := s.handoverDiffers(ctx, tx, req, org.ID, row, path, rec, canonical, got, kek)
			if err != nil {
				return handoverOutcome{}, err
			}
			if beforeHandoverOutcome != nil {
				beforeHandoverOutcome()
			}
			var b auth.Binding
			if d.reason == "" {
				b = narrow
				b.Body = handoverBody(row, path, rec, d.audience.Digest())
				// The narrow check passed, so a refusal here is the body's:
				// of the body, only the audience is not the move's own
				// record, which the checks above compared.
				if err := s.Approvals.PrecheckApproval(ctx, tx, requester, r.ApprovalID, b); err != nil {
					// Only a body that no longer matches is a change; any
					// other refusal (expired meanwhile) refuses, with
					// nothing written.
					if !approvalMismatch(err) {
						return handoverOutcome{}, err
					}
					d.reason = invalidAudienceChanged
				}
			}
			// 3. Publish: on a member's path the allowance consumed first,
			// conditionally; when no row changed, invalidate instead.
			if d.reason == "" && path.allowanceID != "" {
				if beforeAllowanceConsume != nil {
					beforeAllowanceConsume()
				}
				// The clock read at the conditional update itself: an
				// allowance that expired since the checks above is not
				// consumed, and the move is invalidated instead.
				ok, err := ConsumeAllowance(ctx, tx, org.ID, projectID, path.allowanceID, row.ID, actor, req.RequestID, s.now().UnixMicro())
				if err != nil {
					return handoverOutcome{}, err
				}
				if !ok {
					d.reason = invalidAllowanceEnded
				}
			}
			// 4. Invalidate, in this same job.
			if d.reason != "" {
				return s.invalidate(ctx, tx, requester, r.ApprovalID, narrow, ev, row, d.reason)
			}
			used, err := s.Approvals.ConsumeApproval(ctx, tx, requester, r.ApprovalID, b)
			if err != nil {
				return handoverOutcome{}, err
			}
			moved, err := s.publish(ctx, tx, org.ID, actor, row, path, d, got, kek, at)
			if err != nil {
				return handoverOutcome{}, err
			}
			md := jsvalue.Object{
				{Key: "destination", Value: ev.destination}, {Key: "environmentName", Value: row.EnvironmentName},
				{Key: "environmentTier", Value: row.EnvironmentTier}, {Key: "environmentId", Value: moved.environmentID},
				{Key: "targetId", Value: moved.targetID}, {Key: "coolifyVersion", Value: vsync.MoveVersionLabel(got.read.Version)},
				{Key: "adopted", Value: len(d.adoption.items)}, {Key: "adoptedNames", Value: strings.Join(d.adoption.plan.adoptedNames(), ",")},
				{Key: "excluded", Value: len(d.adoption.plan.Rows) - len(d.adoption.items)},
				{Key: "platformExpands", Value: strings.Join(d.adoption.plan.Options.PlatformExpands, ",")},
				{Key: "runtimeOnly", Value: strings.Join(d.adoption.plan.Options.RuntimeOnly, ",")},
				{Key: "buildOnly", Value: strings.Join(d.adoption.plan.Options.BuildOnly, ",")},
			}
			md = append(md, audienceCounts(d.audience)...)
			if _, err := audit.Record(ctx, tx, audit.Event{
				Type: "sync.move_handover", Decision: audit.Info, ActorIdentityID: &actor, OrganizationID: &orgID, Action: &path.action,
				Resource: ev.resource(row.ID), Metadata: append(md, security.ApprovalMetadata(&used)...), RequestID: &req.RequestID,
			}); err != nil {
				return handoverOutcome{}, err
			}
			adopted, err := GetMove(ctx, tx, org.ID, projectID, row.ID, at)
			return handoverOutcome{move: adopted}, err
		},
	})
	if err != nil {
		return nil, nil, err
	}
	if out.invalid != "" {
		return nil, reports, MoveChanged(bound.ID, out.invalid, out.version)
	}
	return MoveJS(out.move, false), reports, nil
}

// differences is what the final job found, now: the first reason the move
// is invalid ("" for none), and what a publish writes.
type differences struct {
	reason   string
	adoption adoption
	audience Audience
}

// isRefusal is whether err is a refusal (an answer), not a failure.
func isRefusal(err error) bool {
	var de *domainerr.Error
	return errors.As(err, &de)
}

// handoverDiffers re-checks, in the final job, everything the approval
// bound, and reports the first difference: the Project live; the
// requester's authority on the move's path; on a member's path the full
// allowance check and its audience; the Connection live at the version
// the read used; the environment's name free and the application
// unclaimed; Coolify's version as planned; the active Contract revision
// and each name's classification; the read's rows adopted again exactly as
// planned (names, options, row fingerprints, values). A refusal of one of
// these is a reason; a failure is an error.
func (s *Service) handoverDiffers(ctx context.Context, tx *storage.Tx, req Request, organizationID string, row query.SyncMoveRow, path handoverPath,
	rec staged, canonical string, got handoverRead, kek []byte) (differences, error) {
	var d differences
	q := query.New(tx)
	project, err := q.LiveProject(ctx, query.LiveProjectParams{OrganizationID: organizationID, SlugOrID: row.ProjectID})
	if errors.Is(err, sql.ErrNoRows) {
		d.reason = invalidProjectRemoved
		return d, nil
	}
	if err != nil {
		return d, err
	}
	if d.reason, err = authorityReason(ctx, tx, req, path); d.reason != "" || err != nil {
		return d, err
	}
	if d.reason, err = s.allowanceReason(ctx, tx, organizationID, row, path, canonical); d.reason != "" || err != nil {
		return d, err
	}
	if _, err := usableConnection(ctx, tx, organizationID, row.ConnectionID); isRefusal(err) {
		d.reason = invalidConnectionChanged
		return d, nil
	} else if err != nil {
		return d, err
	}
	stored, err := q.ConnectionCredential(ctx, row.ConnectionID)
	if err != nil {
		return d, err
	}
	if stored.Version != got.r.storedVersion || stored.Version != rec.binding.ConnectionVersion {
		d.reason = invalidConnectionChanged
		return d, nil
	}
	if err := destinationFree(ctx, tx, row.ProjectID, row.EnvironmentName, canonical); isRefusal(err) {
		d.reason = invalidEnvironmentTaken
		if detail, _ := err.(*domainerr.Error).Details.Get("reason"); detail == "destination-claimed" {
			d.reason = invalidDestinationClaimed
		}
		return d, nil
	} else if err != nil {
		return d, err
	}
	if got.read.Version != row.CoolifyVersion {
		d.reason = invalidCoolifyVersion
		return d, nil
	}
	revision := project.ActiveContractRevisionID
	if revision.Valid != (rec.binding.ContractRevisionID != nil) || revision.Valid && revision.String != *rec.binding.ContractRevisionID {
		d.reason = invalidContractChanged
		return d, nil
	}
	active, err := contracts.Active(ctx, tx, project.ID, revision)
	if err != nil {
		return d, err
	}
	d.adoption = adopt(got.read, row.AppUuid, plainIn(active))
	same, err := s.samePlan(d.adoption, rec, row, kek, active)
	if err != nil {
		return d, err
	}
	if !same.adopted {
		d.reason = invalidRowsChanged
		return d, nil
	}
	if !same.classified {
		d.reason = invalidContractChanged
		return d, nil
	}
	d.audience, err = ComputeAudience(ctx, tx, organizationID, row.ProjectID, row.EnvironmentTier, canonical)
	return d, err
}

type sameness struct{ adopted, classified bool }

// samePlan compares an adoption of the handover's read with the staged
// record: the same names (the mapping), options and destination, each
// adopted row with its planned fingerprint, each value the staged one; and
// each name's classification under the active Contract.
func (s *Service) samePlan(a adoption, rec staged, row query.SyncMoveRow, kek []byte, active *contract.Contract) (sameness, error) {
	b := rec.binding
	var out sameness
	names := make([]string, 0, len(a.items))
	for _, it := range a.items {
		names = append(names, it.name)
	}
	if len(names) == 0 || !slices.Equal(names, b.Mapping) ||
		!slices.Equal(a.plan.Options.PlatformExpands, b.Options.PlatformExpands) ||
		!slices.Equal(a.plan.Options.RuntimeOnly, b.Options.RuntimeOnly) ||
		!slices.Equal(a.plan.Options.BuildOnly, b.Options.BuildOnly) {
		return out, nil
	}
	if planned, err := fieldsOf(string(b.Destination)); err != nil || !slices.Equal(planned, a.destination) {
		return out, err
	}
	var planned map[string]string
	if err := json.Unmarshal([]byte(rec.fingerprints), &planned); err != nil {
		return out, err
	}
	fpKey, err := moveRowKey(kek, row.ID)
	if err != nil {
		return out, err
	}
	defer clear(fpKey)
	for _, it := range a.items {
		if fp, ok := planned[it.name]; !ok || fp != rowFingerprint(fpKey, it.row) {
			return out, nil
		}
	}
	var st stagedRecord
	if err := openJSON(kek, rec.sealed, envelope.SyncMoveContext(envelope.PurposeSyncMoveStaged, row.OrganizationID, row.ID, row.CanonicalDestination), &st); err != nil {
		return out, err
	}
	defer func() {
		for i := range st.Items {
			st.Items[i].Value = ""
		}
	}()
	if len(st.Items) != len(a.items) {
		return out, nil
	}
	for i, it := range a.items {
		if st.Items[i].Name != it.name || st.Items[i].Value != it.stored {
			return out, nil
		}
	}
	out.adopted = true
	inContract := map[string]bool{}
	if active != nil {
		for _, it := range active.Items {
			inContract[it.Name] = true
		}
	}
	classification := map[string]string{}
	for _, n := range names {
		classification[n] = "secret"
		if inContract[n] {
			classification[n] = "contract-secret"
		}
	}
	out.classified = maps.Equal(classification, b.Classification)
	return out, nil
}

// handoverBody is what the approval binds beyond the move's id and
// version: the path (the allowance), the Connection and its version, the
// destination, the planned rows (a digest of their fingerprints), the
// mapping and options, the active Contract revision and each name's
// classification, and the audience's digest. Only its keyed hash is
// stored.
func handoverBody(row query.SyncMoveRow, path handoverPath, rec staged, audienceDigest string) jsvalue.Object {
	b := rec.binding
	fp := sha256.Sum256([]byte(rec.fingerprints))
	var allowance, revision any
	if path.allowanceID != "" {
		allowance = path.allowanceID
	}
	if b.ContractRevisionID != nil {
		revision = *b.ContractRevisionID
	}
	classification := jsvalue.Object{}
	for _, n := range slices.Sorted(maps.Keys(b.Classification)) {
		classification = append(classification, jsvalue.Member{Key: n, Value: b.Classification[n]})
	}
	return jsvalue.Object{
		{Key: "moveId", Value: row.ID}, {Key: "allowanceId", Value: allowance},
		{Key: "connectionId", Value: row.ConnectionID}, {Key: "connectionVersion", Value: strconv.FormatInt(b.ConnectionVersion, 10)},
		{Key: "canonicalDestination", Value: row.CanonicalDestination}, {Key: "destination", Value: string(b.Destination)},
		{Key: "rowFingerprints", Value: hex.EncodeToString(fp[:])},
		{Key: "mapping", Value: strs(b.Mapping)},
		{Key: "options", Value: jsvalue.Object{
			{Key: "platformExpands", Value: strs(b.Options.PlatformExpands)},
			{Key: "runtimeOnly", Value: strs(b.Options.RuntimeOnly)},
			{Key: "buildOnly", Value: strs(b.Options.BuildOnly)},
		}},
		{Key: "contractRevisionId", Value: revision}, {Key: "classification", Value: classification},
		{Key: "audienceDigest", Value: audienceDigest},
	}
}

// audienceNames is who an audience gives one access mode, as an approver
// reads it: names, a machine's kind, and whether a Tailnet Requirement
// conditions it; "nobody" for none.
func audienceNames(a Audience, pick func(audienceIdentity) string) *string {
	var names []string
	for _, i := range a.Identities {
		m := pick(i)
		if m == "" {
			continue
		}
		n := i.Name
		if i.Kind != "human" {
			n += " (" + i.Kind + ")"
		}
		if m != always {
			n += " (needs tailnet)"
		}
		names = append(names, n)
	}
	out := "nobody"
	if len(names) > 0 {
		out = strings.Join(names, ", ")
	}
	return &out
}

// handoverSummary is what the person reads before approving: the names
// that move in and how, what stays in Coolify, the new environment, the
// standing Sync Target the move leaves, and who could reveal, use or sync
// the moved Secrets. Never a value.
func handoverSummary(connection, project string, row query.SyncMoveRow, plan movePlan, a Audience) auth.ApprovalSummary {
	to := func(s string) *string { return &s }
	list := func(l []string) *string {
		if len(l) == 0 {
			return to("none")
		}
		return to(strings.Join(l, ", "))
	}
	adopted := plan.adoptedNames()
	return auth.ApprovalSummary{
		Title: "Move Coolify application " + row.AppUuid + " into " + project,
		Changes: []auth.ApprovalChange{
			{Field: "connection", To: to(connection)},
			{Field: "application", To: to(row.AppUuid)},
			{Field: "environment", To: to(row.EnvironmentName + " (" + row.EnvironmentTier + ", new)")},
			{Field: "Secrets moved in (" + strconv.Itoa(len(adopted)) + ")", To: list(adopted), Loosens: true},
			{Field: "left for Coolify to resolve", To: list(plan.Options.PlatformExpands)},
			{Field: "runtime only", To: list(plan.Options.RuntimeOnly)},
			{Field: "build only", To: list(plan.Options.BuildOnly)},
			{Field: "stays in Coolify", To: to(strconv.Itoa(len(plan.Rows)-len(adopted)) + " variables, unchanged")},
			{Field: "standing Sync Target", To: to("a Sync Target that stays and pushes this environment's values to " + row.AppUuid +
				" through " + connection + ", writing over its variables, until someone removes it; a variable it creates again gets a preview copy in Coolify too"), Loosens: true},
			{Field: "may reveal the moved Secrets", To: audienceNames(a, func(i audienceIdentity) string { return i.Reveal }), Loosens: true},
			{Field: "may use them in runs or through a broker", To: audienceNames(a, func(i audienceIdentity) string { return i.Use }), Loosens: true},
			{Field: "may manage its Sync Target", To: audienceNames(a, func(i audienceIdentity) string { return i.Sync }), Loosens: true},
		},
	}
}

// invalidate is the handover's other commit: the move invalidated with
// the reason at a new version, the approval closed, sync.move_invalidated.
func (s *Service) invalidate(ctx context.Context, tx *storage.Tx, requester auth.Requester, approvalID string, narrow auth.Binding, ev moveEvents, row query.SyncMoveRow, reason string) (handoverOutcome, error) {
	n, err := query.New(tx).InvalidateMove(ctx, query.InvalidateMoveParams{Reason: sql.NullString{String: reason, Valid: true}, ID: row.ID, Version: row.Version})
	if err != nil {
		return handoverOutcome{}, err
	}
	if n != 1 {
		return handoverOutcome{}, moveNotStaged(row)
	}
	closed, err := s.Approvals.CloseApproval(ctx, tx, requester, approvalID, auth.CloseInvalidated)
	if err != nil {
		return handoverOutcome{}, err
	}
	if !closed {
		// The approval stopped being open meanwhile (it expired): the
		// approval's own refusal, with nothing written.
		if err := s.Approvals.CheckApprovedIntent(ctx, tx, requester, approvalID, narrow); err != nil {
			return handoverOutcome{}, err
		}
		return handoverOutcome{}, auth.ApprovalInvalid("not-found", &approvalID)
	}
	actor := ev.req.Principal.Identity.ID
	if _, err := audit.Record(ctx, tx, audit.Event{
		Type: "sync.move_invalidated", Decision: audit.Info, ActorIdentityID: &actor, OrganizationID: &ev.org, Action: &ev.action,
		Resource: ev.resource(row.ID),
		Metadata: jsvalue.Object{
			{Key: "reason", Value: reason}, {Key: "version", Value: row.Version + 1}, {Key: "approvalId", Value: approvalID},
		},
		RequestID: &ev.req.RequestID,
	}); err != nil {
		return handoverOutcome{}, err
	}
	return handoverOutcome{invalid: reason, version: row.Version + 1}, nil
}

// published is what a publish created.
type published struct{ environmentID, targetID string }

// publish is the handover's publish, after every check and the
// consumptions: the root environment with the move's name and tier, the
// adopted values (each version id recorded), the Sync Target active with
// the explicit mapping and the options, removeOrphans and redeploy off,
// converged at the read (its ledger seeded, its repair done then, the
// cycle closed), and the move adopted.
func (s *Service) publish(ctx context.Context, tx *storage.Tx, organizationID, actor string, row query.SyncMoveRow, path handoverPath,
	d differences, got handoverRead, kek []byte, at int64) (published, error) {
	q := query.New(tx)
	env, err := environments.CreateRootIn(ctx, tx, organizationID, row.ProjectID, actor, row.EnvironmentName, row.EnvironmentTier, at)
	if err != nil {
		return published{}, err
	}
	items := make([]values.ImportItem, 0, len(d.adoption.items))
	mapping := Mapping{}
	for _, it := range d.adoption.items {
		items = append(items, values.ImportItem{Name: it.name, Value: it.stored})
		mapping.Items = append(mapping.Items, MappingItem{Name: it.name, SecretAffirmed: true})
	}
	versions, err := values.ImportValues(ctx, tx, kek, organizationID, row.ProjectID, env.ID, actor, items, at)
	if err != nil {
		return published{}, err
	}
	destination := jsvalue.Object{{Key: "applicationUuid", Value: row.AppUuid}}
	for _, o := range []struct {
		key   string
		names []string
	}{{"platformExpands", d.adoption.plan.Options.PlatformExpands}, {"runtimeOnly", d.adoption.plan.Options.RuntimeOnly}, {"buildOnly", d.adoption.plan.Options.BuildOnly}} {
		if len(o.names) > 0 {
			destination = append(destination, jsvalue.Member{Key: o.key, Value: strings.Join(o.names, ",")})
		}
	}
	dest, err := vsync.CoolifyAdapter.CanonicalizeDestination(SyncObject(destination))
	if err != nil {
		return published{}, err
	}
	conn, err := q.AnyConnection(ctx, query.AnyConnectionParams{ID: row.ConnectionID, OrganizationID: organizationID})
	if err != nil {
		return published{}, err
	}
	canonical := vsync.CanonicalDestinationIdentity(vsync.Coolify, conn.BaseIdentity, dest.Key)
	if canonical != row.CanonicalDestination {
		return published{}, errors.New("syncs: a move's destination is not the one it was planned for")
	}
	targetID := ids.New(ids.SyncTarget)
	if err := claim(ctx, tx, canonical, targetID); err != nil {
		return published{}, err
	}
	if err := q.InsertTarget(ctx, query.InsertTargetParams{
		ID: targetID, OrganizationID: organizationID, ProjectID: row.ProjectID, EnvironmentID: env.ID, ConnectionID: row.ConnectionID,
		Destination: string(jsvalue.Stringify(jsvalue.Jsonb(fieldsJS(dest.Fields)))), CanonicalDestination: canonical,
		Mapping: mapping.stored(), RemoveOrphans: false, Redeploy: false,
		CreatedBy: sql.NullString{String: actor, Valid: true}, CreatedAt: at,
	}); err != nil {
		return published{}, err
	}
	// Converged at the read: each adopted name written at the engine's own
	// fingerprint of what the Target renders (Coolify's bytes), with repair
	// credit from the read; the repair cycle closed at it.
	if err := q.SeedMovedTarget(ctx, query.SeedMovedTargetParams{ReadAt: sql.NullInt64{Int64: got.at, Valid: true}, ID: targetID}); err != nil {
		return published{}, err
	}
	fpKey, err := ledgerKey(kek, targetID)
	if err != nil {
		return published{}, err
	}
	defer clear(fpKey)
	for _, it := range d.adoption.items {
		if err := q.SetLedger(ctx, query.SetLedgerParams{
			TargetID: targetID, DestName: it.name, Fingerprint: sql.NullString{String: ledgerFingerprint(fpKey, it.name, it.row.Value), Valid: true},
			State: "written", Generation: 1, Now: at, RepairedAt: sql.NullInt64{Int64: got.at, Valid: true},
		}); err != nil {
			return published{}, err
		}
	}
	if err := indexIntegration(ctx, tx, organizationID, actor, "target", targetID, []string{"created"}, at); err != nil {
		return published{}, err
	}
	md := jsvalue.Object{
		{Key: "platform", Value: string(vsync.Coolify)}, {Key: "destination", Value: string(vsync.Coolify) + ":" + dest.Key},
		{Key: "mapping", Value: mapping.summary()}, {Key: "removeOrphans", Value: false},
	}
	md = append(md, optionsMetadata(dest.Fields)...)
	if _, err := audit.Record(ctx, tx, audit.Event{
		Type: "sync.target_created", Decision: audit.Info, ActorIdentityID: &actor, OrganizationID: &organizationID, Action: &path.action,
		Resource: jsvalue.Object{{Key: "targetId", Value: targetID}, {Key: "environmentId", Value: env.ID}, {Key: "connectionId", Value: row.ConnectionID}},
		Metadata: append(md, jsvalue.Member{Key: "moveId", Value: row.ID}),
	}); err != nil {
		return published{}, err
	}
	imported, err := json.Marshal(versions)
	if err != nil {
		return published{}, err
	}
	n, err := q.AdoptMove(ctx, query.AdoptMoveParams{
		EnvironmentID: sql.NullString{String: env.ID, Valid: true}, TargetID: sql.NullString{String: targetID, Valid: true},
		ImportedVersions: sql.NullString{String: string(imported), Valid: true}, ID: row.ID, Version: row.Version,
	})
	if err != nil {
		return published{}, err
	}
	if n != 1 {
		return published{}, moveNotStaged(row)
	}
	return published{environmentID: env.ID, targetID: targetID}, nil
}

// openJSON opens a sealed JSON record into v.
func openJSON(kek []byte, text string, ctx envelope.Context, v any) error {
	var env envelope.Envelope
	if err := json.Unmarshal([]byte(text), &env); err != nil {
		return err
	}
	plain, err := envelope.Open(kek, env, ctx)
	if err != nil {
		return err
	}
	defer clear(plain)
	return json.Unmarshal(plain, v)
}

// MovePage is one page of a move list: at most Limit moves after the
// move (AfterCreatedAt, AfterID) when After is set, in the list's order.
type MovePage struct {
	Limit          int
	After          bool
	AfterCreatedAt int64
	AfterID        string
}

// MoveVisibility is which moves a reader of the list may see: with
// MemberID set, only the moves that identity planned through an import
// allowance; otherwise the moves of the tiers in Tiers.
type MoveVisibility struct {
	MemberID string
	Tiers    map[string]bool
}

// ListMoves is one page of a Project's moves whose records live (not
// expired, and once handed over, their environment not deleted), newest
// first by (created_at, id), of those see allows; and whether more follow
// the page. Every filter is the query's, applied before the page is cut,
// and the query reads at most Limit+1 rows whatever the Project holds.
func ListMoves(ctx context.Context, db query.DBTX, organizationID, projectID string, now int64, page MovePage, see MoveVisibility) ([]Move, bool, error) {
	flag := func(tier string) int64 {
		if see.MemberID == "" && see.Tiers[tier] {
			return 1
		}
		return 0
	}
	params := query.ProjectMovesParams{OrganizationID: organizationID, ProjectID: projectID, Now: now, MemberID: see.MemberID,
		Development: flag("development"), Staging: flag("staging"), Production: flag("production"), PageSize: int64(page.Limit) + 1}
	if page.After {
		params.AfterSet, params.AfterCreatedAt, params.AfterID = 1, page.AfterCreatedAt, page.AfterID
	}
	rows, err := query.New(db).ProjectMoves(ctx, params)
	if err != nil {
		return nil, false, err
	}
	more := len(rows) > page.Limit
	if more {
		rows = rows[:page.Limit]
	}
	out := make([]Move, 0, len(rows))
	for _, r := range rows {
		m := Move{Row: query.SyncMoveRow(r)}
		if err := json.Unmarshal([]byte(m.Row.Plan), &m.Plan); err != nil {
			return nil, false, err
		}
		out = append(out, m)
	}
	return out, more, nil
}

// authorityReason is permission-lost when the requester no longer holds
// every permission of the move's path.
func authorityReason(ctx context.Context, tx *storage.Tx, req Request, path handoverPath) (string, error) {
	for _, m := range path.authority {
		dec, err := authz.Decide(ctx, tx, authzPrincipal(req.Principal), m.Action, m.Resource, authz.Options{HideExistence: true, RequestID: req.RequestID})
		if err != nil {
			return "", err
		}
		if !dec.Allowed {
			return invalidPermissionLost, nil
		}
	}
	return "", nil
}

// allowanceReason is, on a member's path, why the allowance no longer
// stands: allowance-ended (consumed, revoked, expired, gone, or for
// another destination) or audience-changed (wider than approved).
func (s *Service) allowanceReason(ctx context.Context, tx *storage.Tx, organizationID string, row query.SyncMoveRow, path handoverPath, canonical string) (string, error) {
	if path.allowanceID == "" {
		return "", nil
	}
	a, err := CheckAllowance(ctx, tx, organizationID, path.allowanceID, row.ProjectID, s.now().UnixMicro())
	if isRefusal(err) || err == nil && a.CanonicalDestination != canonical {
		return invalidAllowanceEnded, nil
	}
	if err != nil {
		return "", err
	}
	if err := CheckAllowanceAudience(ctx, tx, a); isRefusal(err) {
		return invalidAudienceChanged, nil
	} else if err != nil {
		return "", err
	}
	return "", nil
}

// stoppedReason is, for a read the allowance check stopped, the reason to
// invalidate the move now: the Project gone, the authority lost, or the
// allowance no longer standing; "" when none holds any more.
func (s *Service) stoppedReason(ctx context.Context, tx *storage.Tx, req Request, organizationID string, row query.SyncMoveRow, path handoverPath, canonical string) (string, error) {
	_, err := query.New(tx).LiveProject(ctx, query.LiveProjectParams{OrganizationID: organizationID, SlugOrID: row.ProjectID})
	if errors.Is(err, sql.ErrNoRows) {
		return invalidProjectRemoved, nil
	}
	if err != nil {
		return "", err
	}
	if reason, err := authorityReason(ctx, tx, req, path); reason != "" || err != nil {
		return reason, err
	}
	return s.allowanceReason(ctx, tx, organizationID, row, path, canonical)
}

// approvalMismatch is whether err is APPROVAL_INVALID for a binding that
// does not match (reason mismatch), not for the approval's state.
func approvalMismatch(err error) bool {
	var de *domainerr.Error
	if !errors.As(err, &de) || de.Code != "APPROVAL_INVALID" {
		return false
	}
	reason, _ := de.Details.Get("reason")
	return reason == "mismatch"
}
