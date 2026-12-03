// SPDX-License-Identifier: AGPL-3.0-or-later

package auth

import (
	"context"
	"database/sql"
	"errors"

	"github.com/varlatch/varlatch/go/server/audit"
	"github.com/varlatch/varlatch/go/server/authz"
	"github.com/varlatch/varlatch/go/server/db/query"
	"github.com/varlatch/varlatch/go/server/jsvalue"
)

// Invitation groups (schema version 12): the groups and teams an
// invitation names, which the invitee joins in the job that accepts it,
// with their membership.

// The reasons a named group is skipped at acceptance.
const (
	// SkipGroupDeleted is a group or team deleted since the invitation
	// named it.
	SkipGroupDeleted = "group-deleted"
	// SkipInviterNotAuthorized is an inviter who may no longer add members
	// to groups: removed, disabled, or without policy.manage now.
	SkipInviterNotAuthorized = "inviter-not-authorized"
	// SkipApprovalRequired is admin-step-up at enforce: each join needs an
	// approval, which an acceptance cannot give.
	SkipApprovalRequired = "approval-required"
)

// InvitationGroupSkipped is the audit event of a named group an acceptance
// skipped (Go only).
const InvitationGroupSkipped = "invitation.group_skipped"

// joinInvitationGroups adds the person who accepted invitation g to the
// groups and teams it names, in the accepting job: the inviter's authority
// is decided again now, as adding a member to a group decides it
// (policy.manage on the Organization), with no Tailnet Context, since the
// inviter makes no request here. A group deleted since, every group when
// the inviter may no longer add members, and every group while
// admin-step-up is at enforce are skipped, and the membership still
// stands. Each join is audited as group.member_added (team.member_added),
// attributed to the inviter, each skip as invitation.group_skipped with its
// reason; the invitation's rows record what happened to each.
func joinInvitationGroups(ctx context.Context, tx query.DBTX, now int64, g query.SetupGrant, identityID string) error {
	q := query.New(tx)
	rows, err := q.InvitationGroupsOf(ctx, g.ID)
	if err != nil || len(rows) == 0 {
		return err
	}
	organizationID := g.InviteOrganizationID.String
	authorized, err := inviterMayAddMembers(ctx, tx, organizationID, g.CreatedBy)
	if err != nil {
		return err
	}
	stepUp, err := adminStepUpEnforced(ctx, tx, organizationID)
	if err != nil {
		return err
	}
	var inviter *string
	var inviterValue any
	if g.CreatedBy.Valid {
		inviter, inviterValue = &g.CreatedBy.String, g.CreatedBy.String
	}
	for _, r := range rows {
		reason := ""
		switch {
		case r.RevokedAt.Valid || r.OrganizationID != organizationID:
			reason = SkipGroupDeleted
		case !authorized:
			reason = SkipInviterNotAuthorized
		case stepUp:
			reason = SkipApprovalRequired
		}
		if reason != "" {
			if err := q.SetInvitationGroupOutcome(ctx, query.SetInvitationGroupOutcomeParams{
				Outcome: sql.NullString{String: "skipped", Valid: true}, SkipReason: sql.NullString{String: reason, Valid: true},
				InvitationID: g.ID, GroupID: r.GroupID,
			}); err != nil {
				return err
			}
			if _, err := audit.Record(ctx, tx, audit.Event{
				Type: InvitationGroupSkipped, Decision: audit.Info, ActorIdentityID: &identityID, OrganizationID: &organizationID,
				Resource: jsvalue.Object{{Key: "invitationId", Value: g.ID}, {Key: "groupId", Value: r.GroupID}, {Key: "identityId", Value: identityID}},
				Metadata: jsvalue.Object{{Key: "reason", Value: reason}, {Key: "kind", Value: r.Kind}, {Key: "inviterIdentityId", Value: inviterValue}},
			}); err != nil {
				return err
			}
			continue
		}
		if _, err := q.AddGroupMember(ctx, query.AddGroupMemberParams{GroupID: r.GroupID, IdentityID: identityID, CreatedAt: now}); err != nil {
			return err
		}
		if err := q.SetInvitationGroupOutcome(ctx, query.SetInvitationGroupOutcomeParams{
			Outcome: sql.NullString{String: "joined", Valid: true}, InvitationID: g.ID, GroupID: r.GroupID,
		}); err != nil {
			return err
		}
		action := "policy.manage"
		if _, err := audit.Record(ctx, tx, audit.Event{
			Type: r.Kind + ".member_added", Decision: audit.Info, ActorIdentityID: inviter, OrganizationID: &organizationID, Action: &action,
			Resource: jsvalue.Object{{Key: "groupId", Value: r.GroupID}, {Key: "identityId", Value: identityID}},
			Metadata: jsvalue.Object{{Key: "invitationId", Value: g.ID}},
		}); err != nil {
			return err
		}
	}
	return nil
}

// inviterMayAddMembers decides whether the inviter may add a member to a
// group of the Organization now: a live identity (a person through their
// role and Grants, a machine of the Organization through its Grants) with
// policy.manage there.
func inviterMayAddMembers(ctx context.Context, tx query.DBTX, organizationID string, inviter sql.NullString) (bool, error) {
	if !inviter.Valid {
		return false, nil
	}
	id, err := query.New(tx).GetIdentity(ctx, inviter.String)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if id.Disabled {
		return false, nil
	}
	p := authz.Principal{IdentityID: id.ID, IdentityKind: id.Kind, OrganizationID: id.OrganizationID.String}
	// The accepting request's Tailnet Context is the invitee's, not the
	// inviter's: decide with none.
	d, err := authz.Decide(authz.WithTailnet(ctx, nil, nil), tx, p, "policy.manage", authz.Resource{OrganizationID: organizationID}, authz.Options{HideExistence: true})
	if err != nil {
		return false, err
	}
	return d.Allowed, nil
}

// adminStepUpEnforced reports whether the Organization's admin-step-up
// control is at enforce.
func adminStepUpEnforced(ctx context.Context, tx query.DBTX, organizationID string) (bool, error) {
	rows, err := query.New(tx).ActiveSecurityControls(ctx, organizationID)
	if err != nil {
		return false, err
	}
	for _, r := range rows {
		if r.Control == "admin-step-up" && r.Mode == "enforce" {
			return true, nil
		}
	}
	return false, nil
}
