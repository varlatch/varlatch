// SPDX-License-Identifier: AGPL-3.0-or-later

package people

import (
	"context"
	"database/sql"
	"errors"
	"time"

	"github.com/varlatch/varlatch/go/lib/storage"
	"github.com/varlatch/varlatch/go/server/access"
	"github.com/varlatch/varlatch/go/server/audit"
	"github.com/varlatch/varlatch/go/server/auth"
	"github.com/varlatch/varlatch/go/server/authz"
	"github.com/varlatch/varlatch/go/server/db/query"
	"github.com/varlatch/varlatch/go/server/domainerr"
	"github.com/varlatch/varlatch/go/server/ids"
	"github.com/varlatch/varlatch/go/server/jsvalue"
	"github.com/varlatch/varlatch/go/server/security"
	"github.com/varlatch/varlatch/go/server/write"
)

// Invitations (ADR-0006, ADR-0010; domain/bootstrap.ts issueInviteGrant,
// domain/invitations.ts): links an admin hands out, never emails. An
// invitation is an `invite` setup grant: the token is shown once, at
// issuance, and only its hash is stored.

// InviteTTL is INVITE_TTL_MS: an invitation lasts seven days.
const InviteTTL = 7 * 24 * time.Hour

// Invitation is a setup grant of kind invite, as listed.
type Invitation struct {
	ID         string
	Name       sql.NullString
	Role       string
	CreatedAt  int64
	ExpiresAt  int64
	CreatedBy  sql.NullString
	ConsumedAt sql.NullInt64
	RevokedAt  sql.NullInt64
	// Groups are the groups and teams it names (InvitationGroups), nil
	// for none.
	Groups []any
}

// Status is invitationStatus, at now.
func (i Invitation) Status(now int64) string {
	switch {
	case i.RevokedAt.Valid:
		return "revoked"
	case i.ConsumedAt.Valid:
		return "consumed"
	case i.ExpiresAt <= now:
		return "expired"
	}
	return "pending"
}

func iso(n sql.NullInt64) any {
	if !n.Valid {
		return nil
	}
	return audit.ISOTime(n.Int64)
}

// JS is serializeInvitation: metadata only, nothing token-derived.
func (i Invitation) JS(now int64) jsvalue.Object {
	name := "Invited user"
	if i.Name.Valid {
		name = i.Name.String
	}
	var by any
	if i.CreatedBy.Valid {
		by = i.CreatedBy.String
	}
	out := jsvalue.Object{
		{Key: "id", Value: i.ID}, {Key: "name", Value: name}, {Key: "orgRole", Value: i.Role}, {Key: "status", Value: i.Status(now)},
		{Key: "createdAt", Value: audit.ISOTime(i.CreatedAt)}, {Key: "expiresAt", Value: audit.ISOTime(i.ExpiresAt)},
		{Key: "createdByIdentityId", Value: by}, {Key: "consumedAt", Value: iso(i.ConsumedAt)}, {Key: "revokedAt", Value: iso(i.RevokedAt)},
	}
	// groups only when it names some: an invitation without them answers
	// as before.
	if len(i.Groups) > 0 {
		out = append(out, jsvalue.Member{Key: "groups", Value: i.Groups})
	}
	return out
}

// MaxInvitationGroups is how many groups and teams one invitation may name.
const MaxInvitationGroups = 20

// InvitationGroups are the groups and teams an invitation names, by name,
// as the API gives them: each one's name now, whether it was deleted since,
// and what acceptance did with it (outcome null until then, joined or
// skipped, and the skip's reason). nil when it names none.
func InvitationGroups(ctx context.Context, db query.DBTX, invitationID string) ([]any, error) {
	rows, err := query.New(db).InvitationGroupsOf(ctx, invitationID)
	if err != nil || len(rows) == 0 {
		return nil, err
	}
	out := make([]any, len(rows))
	for i, r := range rows {
		var outcome, reason any
		if r.Outcome.Valid {
			outcome = r.Outcome.String
		}
		if r.SkipReason.Valid {
			reason = r.SkipReason.String
		}
		out[i] = jsvalue.Object{{Key: "id", Value: r.GroupID}, {Key: "name", Value: r.Name}, {Key: "kind", Value: r.Kind},
			{Key: "deleted", Value: r.RevokedAt.Valid}, {Key: "outcome", Value: outcome}, {Key: "skipReason", Value: reason}}
	}
	return out, nil
}

// UniqueGroups is the group IDs as given, each once, in their first order.
func UniqueGroups(ids []string) []string {
	seen := map[string]bool{}
	out := []string{}
	for _, id := range ids {
		if !seen[id] {
			seen[id] = true
			out = append(out, id)
		}
	}
	return out
}

// invitationGroupsNeedApproval is an invitation naming groups while the
// Organization's admin-step-up control is at enforce: each group join
// needs a person's approval with a passkey, which an invitation cannot
// carry for a person who does not exist yet.
func invitationGroupsNeedApproval() error {
	return &domainerr.Error{Code: "PERMISSION_DENIED",
		Message: "This organization's admin-step-up control needs an approval for each group join, which an invitation cannot carry: invite without groups, then add the person to each group once they join",
		Details: jsvalue.Object{{Key: "reason", Value: "admin-step-up"}, {Key: "control", Value: security.AdminStepUp}}}
}

// adminStepUpEnforced reports whether admin-step-up is at enforce.
func adminStepUpEnforced(ctx context.Context, db query.DBTX, organizationID string) (bool, error) {
	rows, err := query.New(db).ActiveSecurityControls(ctx, organizationID)
	if err != nil {
		return false, err
	}
	for _, r := range rows {
		if r.Control == security.AdminStepUp && r.Mode == "enforce" {
			return true, nil
		}
	}
	return false, nil
}

// policyManageIn decides policy.manage on the Organization in the job, as
// adding a member to a group does: a denial is deferred, audited after the
// job.
func policyManageIn(p *auth.Principal, organizationID, requestID string) func(ctx context.Context, tx query.DBTX) error {
	return func(ctx context.Context, tx query.DBTX) error {
		ap := authz.Principal{IdentityID: p.Identity.ID, IdentityKind: p.Identity.Kind, CredentialID: p.Credential.ID}
		if p.Identity.OrganizationID != nil {
			ap.OrganizationID = *p.Identity.OrganizationID
		}
		d, err := authz.Decide(ctx, tx, ap, "policy.manage", authz.Resource{OrganizationID: organizationID}, authz.Options{HideExistence: true, RequestID: requestID})
		if err != nil || d.Allowed {
			return err
		}
		if d.DenialEvent != nil {
			return &security.DeferredDenial{Err: d.Err, Event: *d.DenialEvent}
		}
		return d.Err
	}
}

// AdminInvitationRefused is an admin invitation by anyone but a live
// built-in admin of the Organization (a machine, or a person whose Grant
// holds identity.manage): PERMISSION_DENIED, as a visible denial is. The
// route audits it as authorization.denied.
type AdminInvitationRefused struct{ err *domainerr.Error }

func (e AdminInvitationRefused) Error() string { return e.err.Error() }

// Unwrap is the refusal the API answers.
func (e AdminInvitationRefused) Unwrap() error { return e.err }

func adminInvitationRefused() error {
	return AdminInvitationRefused{domainerr.New("PERMISSION_DENIED", "Only an Organization Admin can invite an admin")}
}

// CreateInvitation is issueInviteGrant: an invitation to the
// Organization as a member or an admin. Inviting an admin is a protected
// operation (admin-step-up's member.invite_admin), with identity.manage
// rechecked once its approval is consumed, and only a live built-in admin
// may ask for it: checked before an approval is asked for, and again in the
// job under the pinned membership. A person issues through a live
// membership, read in the job under their gate, so their removal comes
// first (refused here) or after (and revokes this invitation with their
// others). The token is generated by the job that commits and never bound.
//
// groups are the group and team IDs the invitee joins on accepting, each
// once (UniqueGroups): naming any needs policy.manage as well, decided in
// the job as adding a member to a group decides it, and each must be a live
// group or team of the Organization. Under admin-step-up at enforce they
// are refused (invitationGroupsNeedApproval); in report mode each is one
// more would-block of group.member_add or team.member_add.
func CreateInvitation(ctx context.Context, w *write.Writer, approvals *auth.Service, req Request, organizationID, name, role string, groups []string, now func() time.Time) (jsvalue.Object, []auth.PendingReport, error) {
	r := req.security(approvals)
	actor := req.Principal.Identity.ID
	person := req.Principal.Identity.Kind == "human"
	groups = UniqueGroups(groups)
	if err := pgText(groups...); err != nil {
		return nil, nil, err
	}
	var checks []security.Check
	if role == "admin" {
		checks = []security.Check{{Control: security.AdminStepUp, Operation: "member.invite_admin"}}
	}
	// The named groups, live in the Organization, read again in the job.
	named := func(ctx context.Context, db query.DBTX) ([]access.Group, error) {
		out := make([]access.Group, 0, len(groups))
		for _, id := range groups {
			g, err := access.RequireGroup(ctx, db, organizationID, id, "")
			if err != nil {
				return nil, err
			}
			out = append(out, g)
		}
		return out, nil
	}
	// The issuer's live membership, then, for an admin invitation, their
	// role: only a live built-in admin invites an admin.
	member := func(ctx context.Context, db query.DBTX) error {
		var m *Member
		if person {
			var err error
			if m, err = readMember(ctx, db, organizationID, actor); err != nil {
				return err
			}
			if m == nil {
				return orgNotFound()
			}
		}
		if role == "admin" && (m == nil || m.Role != "admin") {
			return adminInvitationRefused()
		}
		return nil
	}
	var out jsvalue.Object
	var reports []auth.PendingReport
	err := w.Job(ctx, r.Gates(organizationID), func(ctx context.Context, tx *storage.Tx) error {
		checks := checks
		var targets []access.Group
		if len(groups) > 0 {
			enforced, err := adminStepUpEnforced(ctx, tx, organizationID)
			if err != nil {
				return err
			}
			if enforced {
				return invitationGroupsNeedApproval()
			}
			if targets, err = named(ctx, tx); err != nil {
				return err
			}
			for _, g := range targets {
				checks = append(checks, security.Check{Control: security.AdminStepUp, Operation: access.GroupOperation(g.Kind, "member_add")})
			}
		}
		p, err := security.Prepare(ctx, tx, r, security.Protected{
			Scope:     write.Scope{OrganizationID: organizationID},
			Checks:    checks,
			Preflight: member,
			Binding: func(ctx context.Context, db query.DBTX, _ *int64) (*auth.Binding, error) {
				if err := member(ctx, db); err != nil {
					return nil, err
				}
				return inviteAdminBinding(organizationID, name), nil
			},
			AuthorizeIn: identityManageIn(req.Principal, organizationID, req.RequestID),
		}, now)
		if err != nil {
			return err
		}
		reports = p.Access
		if person {
			pinned, err := access.PinLiveMembership(ctx, tx, organizationID, actor)
			if err != nil {
				return err
			}
			if !pinned {
				return orgNotFound()
			}
		}
		// The role in this job, after the pin: a demotion since the checks
		// above refuses here.
		if role == "admin" {
			var m *Member
			if person {
				if m, err = readMember(ctx, tx, organizationID, actor); err != nil {
					return err
				}
			}
			if m == nil || m.Role != "admin" {
				return adminInvitationRefused()
			}
		}
		// Inviting (identity.manage) is decided again here, under the pin,
		// for every invitation: the route decided it before this job waited
		// for its gate, and only an approval's consumption rechecks it in
		// Prepare. An inviter who lost it since is refused.
		if err := identityManageIn(req.Principal, organizationID, req.RequestID)(ctx, tx); err != nil {
			return err
		}
		if len(groups) > 0 {
			// Adding members to groups (policy.manage), decided here too,
			// since a grouped invitation consumes no approval. Then the
			// groups read again: one deleted since is refused.
			if err := policyManageIn(req.Principal, organizationID, req.RequestID)(ctx, tx); err != nil {
				return err
			}
			if targets, err = named(ctx, tx); err != nil {
				return err
			}
		}
		stored, err := write.Text(name)
		if err != nil {
			return err
		}
		id, token := ids.New(ids.SetupGrant), auth.InviteToken()
		at := now()
		// new Date(Date.now() + INVITE_TTL_MS).toISOString(): milliseconds.
		expires := (at.UnixMilli() + InviteTTL.Milliseconds()) * 1000
		if err := query.New(tx).InsertInvitation(ctx, query.InsertInvitationParams{
			ID: id, TokenHash: auth.HashToken(token), ExpiresAt: expires,
			InviteOrganizationID: sql.NullString{String: organizationID, Valid: true}, InviteRole: sql.NullString{String: role, Valid: true},
			InviteName: sql.NullString{String: stored, Valid: true}, CreatedBy: sql.NullString{String: actor, Valid: true}, CreatedAt: at.UnixMicro(),
		}); err != nil {
			return err
		}
		for _, g := range targets {
			if err := query.New(tx).InsertInvitationGroup(ctx, query.InsertInvitationGroupParams{InvitationID: id, GroupID: g.ID}); err != nil {
				return err
			}
		}
		if err := p.Count(ctx, tx); err != nil {
			return err
		}
		action := "identity.manage"
		md := jsvalue.Object{{Key: "role", Value: role}, {Key: "inviteeName", Value: name}, {Key: "expiresAt", Value: audit.ISOTime(expires)}}
		if len(targets) > 0 {
			ids := make([]any, len(targets))
			for i, g := range targets {
				ids[i] = g.ID
			}
			md = append(md, jsvalue.Member{Key: "groupIds", Value: ids})
		}
		if _, err := audit.Record(ctx, tx, audit.Event{Type: "invitation.issued", Decision: audit.Info, ActorIdentityID: &actor, OrganizationID: &organizationID,
			Action: &action, Resource: jsvalue.Object{{Key: "invitationId", Value: id}}, Metadata: append(md, security.ApprovalMetadata(p.Approval)...)}); err != nil {
			return err
		}
		out = jsvalue.Object{{Key: "id", Value: id}, {Key: "token", Value: token}, {Key: "expiresAt", Value: audit.ISOTime(expires)}}
		if len(targets) > 0 {
			listed, err := InvitationGroups(ctx, tx, id)
			if err != nil {
				return err
			}
			out = append(out, jsvalue.Member{Key: "groups", Value: listed})
		}
		return nil
	})
	if err != nil {
		return nil, nil, err
	}
	return out, reports, nil
}

// RevokeInvitation is revokeInvitation: a pending invitation's token
// stops working at once (consumption takes the same row and refuses a
// revoked grant). Any other status is VERSION_CONFLICT naming it. Recovery
// while frozen; the requester's passkey-verification comes after the
// invitation is found.
func RevokeInvitation(ctx context.Context, w *write.Writer, p *auth.Principal, organizationID, invitationID string, now func() time.Time) ([]auth.PendingReport, error) {
	actor := p.Identity.ID
	var reports []auth.PendingReport
	gates := []write.Gate{write.Organization(organizationID, write.Shared), write.Person(actor, write.Shared)}
	err := w.Job(ctx, gates, func(ctx context.Context, tx *storage.Tx) error {
		if err := write.CheckLive(ctx, tx, write.Scope{OrganizationID: organizationID, DuringFreeze: authz.DuringFreezeRecovery}); err != nil {
			return err
		}
		if err := pgText(invitationID); err != nil {
			return err
		}
		q := query.New(tx)
		row, err := q.InvitationOf(ctx, query.InvitationOfParams{ID: invitationID, InviteOrganizationID: sql.NullString{String: organizationID, Valid: true}})
		if errors.Is(err, sql.ErrNoRows) {
			return domainerr.New("RESOURCE_NOT_FOUND", "Invitation not found")
		}
		if err != nil {
			return err
		}
		// Existence first, then passkey-verification (ADR-0054 Decision 7).
		if reports, err = write.Checkpoint(ctx, tx, p, organizationID); err != nil {
			return err
		}
		at := now().UnixMicro()
		inv := invitationOf(row)
		if status := inv.Status(at); status != "pending" {
			return &domainerr.Error{Code: "VERSION_CONFLICT", Message: "Invitation is no longer pending: it is " + status,
				Details: jsvalue.Object{{Key: "status", Value: status}}}
		}
		if err := q.RevokeInvitationRow(ctx, query.RevokeInvitationRowParams{RevokedAt: sql.NullInt64{Int64: at, Valid: true}, ID: invitationID}); err != nil {
			return err
		}
		action := "identity.manage"
		var invitee any
		if inv.Name.Valid {
			invitee = inv.Name.String
		}
		_, err = audit.Record(ctx, tx, audit.Event{Type: "invitation.revoked", Decision: audit.Info, ActorIdentityID: &actor, OrganizationID: &organizationID,
			Action: &action, Resource: jsvalue.Object{{Key: "invitationId", Value: invitationID}},
			Metadata: jsvalue.Object{{Key: "role", Value: inv.Role}, {Key: "inviteeName", Value: invitee}}})
		return err
	})
	return reports, err
}

func invitationOf(r query.InvitationOfRow) Invitation {
	return Invitation{ID: r.ID, Name: r.InviteName, Role: r.InviteRole.String, CreatedAt: r.CreatedAt, ExpiresAt: r.ExpiresAt,
		CreatedBy: r.CreatedBy, ConsumedAt: r.ConsumedAt, RevokedAt: r.RevokedAt}
}
