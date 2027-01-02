// SPDX-License-Identifier: AGPL-3.0-or-later

package people_test

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/varlatch/varlatch/go/server/auth"
	"github.com/varlatch/varlatch/go/server/domainerr"
	"github.com/varlatch/varlatch/go/server/jsvalue"
	"github.com/varlatch/varlatch/go/server/people"
	"github.com/varlatch/varlatch/go/server/security"
	"github.com/varlatch/varlatch/go/server/write"
)

// groupWorld is newWorld with a group and a team, and Cleo: a member whose
// Grant gives identity.manage (she may invite) and not policy.manage (she
// may not add members to groups).
func groupWorld(t *testing.T) *world {
	t.Helper()
	wd := newWorld(t)
	wd.exec(`INSERT INTO groups (id, organization_id, name, kind) VALUES ('grp_back', ?, 'Backend', 'group'), ('grp_pay', ?, 'Payments', 'team')`, wd.org, wd.org)
	wd.exec(`INSERT INTO identities (id, kind, name) VALUES ('idn_c', 'human', 'Cleo')`)
	wd.exec(`INSERT INTO org_memberships (organization_id, identity_id, role) VALUES (?, 'idn_c', 'member')`, wd.org)
	wd.exec(`INSERT INTO grants (id, organization_id, subject_identity_id, scope, actions) VALUES ('grt_inv', ?, 'idn_c', '{"kind":"organization"}', '["identity.manage"]')`, wd.org)
	return wd
}

func (wd *world) invite(by, name, role string, groups ...string) (jsvalue.Object, error) {
	out, _, err := people.CreateInvitation(context.Background(), wd.w, wd.approvals, people.Request{Principal: person(by)}, wd.org, name, role, groups, time.Now)
	return out, err
}

// accept consumes the invitation as the CLI's headless path does, in one
// write job: the person, their membership and the group joins.
func (wd *world) accept(out jsvalue.Object) (string, error) {
	wd.t.Helper()
	token, _ := out.Get("token")
	c, _, err := wd.approvals.ConsumeForCLICredential(context.Background(), token.(string), "", "laptop")
	return c.IdentityID, err
}

func codeIs(err error, code string) bool {
	var de *domainerr.Error
	return errors.As(err, &de) && de.Code == code
}

func groupsOf(t *testing.T, out jsvalue.Object) []jsvalue.Object {
	t.Helper()
	v, ok := out.Get("groups")
	if !ok {
		return nil
	}
	var gs []jsvalue.Object
	for _, g := range v.([]any) {
		gs = append(gs, g.(jsvalue.Object))
	}
	return gs
}

func field(o jsvalue.Object, key string) any { v, _ := o.Get(key); return v }

// An admin invites into a group and a team, any role: each named once, the
// answer names them by name, and the issue event lists their IDs. On
// accepting, the person is a member of the Organization and of both, in the
// same job, each join audited as a normal join attributed to the inviter
// and the invitation.
func TestInvitationJoinsItsGroupsOnAcceptance(t *testing.T) {
	for _, role := range []string{"viewer", "member", "admin"} {
		t.Run(role, func(t *testing.T) {
			wd := groupWorld(t)
			out, err := wd.invite("idn_b", "Nina", role, "grp_pay", "grp_back", "grp_pay")
			if err != nil {
				t.Fatal(err)
			}
			gs := groupsOf(t, out)
			if len(gs) != 2 || field(gs[0], "name") != "Backend" || field(gs[1], "name") != "Payments" || field(gs[1], "kind") != "team" ||
				field(gs[0], "outcome") != nil || field(gs[0], "deleted") != false {
				t.Fatalf("groups answered: %v", gs)
			}
			id, _ := out.Get("id")
			if n := wd.count(`SELECT count(*) FROM invitation_groups WHERE invitation_id = ?`, id); n != 2 {
				t.Fatalf("%d invitation_groups rows", n)
			}
			if n := wd.count(`SELECT count(*) FROM audit_events WHERE event_type = 'invitation.issued' AND metadata LIKE '%"groupIds":["grp_pay","grp_back"]%'`); n != 1 {
				t.Fatalf("%d invitation.issued events naming the groups", n)
			}

			joiner, err := wd.accept(out)
			if err != nil {
				t.Fatal(err)
			}
			if n := wd.count(`SELECT count(*) FROM org_memberships WHERE identity_id = ? AND role = ? AND removed_at IS NULL`, joiner, role); n != 1 {
				t.Fatalf("membership: %d", n)
			}
			if n := wd.count(`SELECT count(*) FROM group_members WHERE identity_id = ?`, joiner); n != 2 {
				t.Fatalf("%d group memberships", n)
			}
			if n := wd.count(`SELECT count(*) FROM invitation_groups WHERE invitation_id = ? AND outcome = 'joined'`, id); n != 2 {
				t.Fatalf("%d joined rows", n)
			}
			for _, typ := range []string{"group.member_added", "team.member_added"} {
				if n := wd.count(`SELECT count(*) FROM audit_events WHERE event_type = ? AND actor_identity_id = 'idn_b' AND action = 'policy.manage'
					AND json_extract(resource, '$.identityId') = ? AND json_extract(metadata, '$.invitationId') = ?`, typ, joiner, id); n != 1 {
					t.Fatalf("%d %s events attributed to the inviter and the invitation", n, typ)
				}
			}
			listed, err := people.InvitationGroups(context.Background(), wd.store.Reader(), id.(string))
			if err != nil || len(listed) != 2 || field(listed[0].(jsvalue.Object), "outcome") != "joined" {
				t.Fatalf("listed after acceptance: %v, %v", listed, err)
			}
		})
	}
}

// Naming groups needs policy.manage besides what inviting needs: a person
// who may invite but not add members to groups is refused, and so is a
// group or team the Organization does not have (or deleted). Nothing is
// created.
func TestInvitationGroupsAuthorityAtCreation(t *testing.T) {
	wd := groupWorld(t)
	if _, err := wd.invite("idn_c", "Nina", "member"); err != nil {
		t.Fatalf("Cleo may invite without groups: %v", err)
	}
	if _, err := wd.invite("idn_c", "Nina", "member", "grp_back"); !codeIs(err, "PERMISSION_DENIED") {
		t.Fatalf("Cleo naming a group: %v", err)
	}
	if _, err := wd.invite("idn_b", "Nina", "member", "grp_none"); !codeIs(err, "RESOURCE_NOT_FOUND") {
		t.Fatalf("an unknown group: %v", err)
	}
	wd.exec(`UPDATE groups SET revoked_at = 1 WHERE id = 'grp_back'`)
	if _, err := wd.invite("idn_b", "Nina", "member", "grp_pay", "grp_back"); !codeIs(err, "RESOURCE_NOT_FOUND") {
		t.Fatalf("a deleted group: %v", err)
	}
	if n := wd.count(`SELECT count(*) FROM setup_grants WHERE kind = 'invite'`); n != 1 {
		t.Fatalf("%d invitations, want Cleo's one without groups", n)
	}
	if n := wd.count(`SELECT count(*) FROM invitation_groups`); n != 0 {
		t.Fatalf("%d invitation_groups rows", n)
	}
}

// Under admin-step-up at enforce an invitation that names groups is
// refused (each join would need an approval, which an invitation cannot
// carry); in report mode it is issued, each group join one would-block.
func TestInvitationGroupsUnderAdminStepUp(t *testing.T) {
	wd := groupWorld(t)
	wd.exec(`INSERT INTO security_controls (organization_id, control, mode, version) VALUES (?, 'admin-step-up', 'report', 1)`, wd.org)
	if _, err := wd.invite("idn_b", "Nina", "member", "grp_back", "grp_pay"); err != nil {
		t.Fatalf("report mode: %v", err)
	}
	for _, op := range []string{"group.member_add", "team.member_add"} {
		if n := wd.count(`SELECT count(*) FROM security_control_counters WHERE control = 'admin-step-up' AND operation = ?`, op); n != 1 {
			t.Errorf("%d would-block counters for %s", n, op)
		}
	}
	wd.exec(`UPDATE security_controls SET mode = 'enforce', version = 2 WHERE organization_id = ?`, wd.org)
	var de *domainerr.Error
	if _, err := wd.invite("idn_b", "Omar", "member", "grp_back"); !errors.As(err, &de) || de.Code != "PERMISSION_DENIED" || !strings.Contains(de.Message, "admin-step-up") {
		t.Fatalf("enforce: %v", err)
	}
	var needed *auth.ApprovalNeeded
	if _, err := wd.invite("idn_b", "Omar", "admin", "grp_back"); errors.As(err, &needed) || !codeIs(err, "PERMISSION_DENIED") {
		t.Fatalf("an admin invitation with groups under enforce asks no approval it could not use: %v", err)
	}
	if _, err := wd.invite("idn_b", "Omar", "member"); err != nil {
		t.Fatalf("without groups under enforce: %v", err)
	}
}

// At acceptance the inviter's authority is decided again: a group deleted
// since is skipped, every group when the inviter may no longer add members,
// and every group while admin-step-up is at enforce. The membership still
// stands; each skip is audited with its reason and recorded on the
// invitation.
func TestInvitationGroupsSkippedAtAcceptance(t *testing.T) {
	cases := []struct {
		name   string
		change func(wd *world)
		reason map[string]string
	}{
		{"group deleted", func(wd *world) { wd.exec(`UPDATE groups SET revoked_at = 5 WHERE id = 'grp_back'`) },
			map[string]string{"grp_back": "group-deleted", "grp_pay": ""}},
		{"inviter demoted", func(wd *world) { wd.exec(`UPDATE org_memberships SET role = 'member' WHERE identity_id = 'idn_b'`) },
			map[string]string{"grp_back": "inviter-not-authorized", "grp_pay": "inviter-not-authorized"}},
		{"inviter removed", func(wd *world) { wd.exec(`UPDATE org_memberships SET removed_at = 5 WHERE identity_id = 'idn_b'`) },
			map[string]string{"grp_back": "inviter-not-authorized", "grp_pay": "inviter-not-authorized"}},
		{"inviter disabled", func(wd *world) { wd.exec(`UPDATE identities SET disabled = 1 WHERE id = 'idn_b'`) },
			map[string]string{"grp_back": "inviter-not-authorized", "grp_pay": "inviter-not-authorized"}},
		{"step-up enforced", func(wd *world) {
			wd.exec(`INSERT INTO security_controls (organization_id, control, mode, version) VALUES (?, 'admin-step-up', 'enforce', 1)`, wd.org)
		}, map[string]string{"grp_back": "approval-required", "grp_pay": "approval-required"}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			wd := groupWorld(t)
			out, err := wd.invite("idn_b", "Nina", "viewer", "grp_back", "grp_pay")
			if err != nil {
				t.Fatal(err)
			}
			id, _ := out.Get("id")
			c.change(wd)
			joiner, err := wd.accept(out)
			if err != nil {
				t.Fatal(err)
			}
			if n := wd.count(`SELECT count(*) FROM org_memberships WHERE identity_id = ? AND role = 'viewer' AND removed_at IS NULL`, joiner); n != 1 {
				t.Fatalf("membership: %d", n)
			}
			for group, reason := range c.reason {
				joined := wd.count(`SELECT count(*) FROM group_members WHERE group_id = ? AND identity_id = ?`, group, joiner)
				if reason == "" {
					if joined != 1 || wd.count(`SELECT count(*) FROM invitation_groups WHERE invitation_id = ? AND group_id = ? AND outcome = 'joined'`, id, group) != 1 {
						t.Errorf("%s: not joined", group)
					}
					continue
				}
				if joined != 0 {
					t.Errorf("%s: joined although %s", group, reason)
				}
				if n := wd.count(`SELECT count(*) FROM invitation_groups WHERE invitation_id = ? AND group_id = ? AND outcome = 'skipped' AND skip_reason = ?`, id, group, reason); n != 1 {
					t.Errorf("%s: no skipped row for %s", group, reason)
				}
				if n := wd.count(`SELECT count(*) FROM audit_events WHERE event_type = 'invitation.group_skipped' AND actor_identity_id = ?
					AND json_extract(resource, '$.groupId') = ? AND json_extract(resource, '$.invitationId') = ?
					AND json_extract(metadata, '$.reason') = ? AND json_extract(metadata, '$.inviterIdentityId') = 'idn_b'`, joiner, group, id, reason); n != 1 {
					t.Errorf("%s: %d skip events for %s", group, n, reason)
				}
			}
			listed, err := people.InvitationGroups(context.Background(), wd.store.Reader(), id.(string))
			if err != nil {
				t.Fatal(err)
			}
			for _, g := range listed {
				o := g.(jsvalue.Object)
				want := c.reason[field(o, "id").(string)]
				if want == "" && field(o, "outcome") != "joined" || want != "" && (field(o, "outcome") != "skipped" || field(o, "skipReason") != want) {
					t.Errorf("listed: %v", o)
				}
			}
		})
	}
}

// The membership and the group joins commit together or not at all: a
// group join that fails leaves the invitation unused and no person or
// membership behind.
func TestInvitationGroupJoinsShareTheAcceptingJob(t *testing.T) {
	wd := groupWorld(t)
	out, err := wd.invite("idn_b", "Nina", "member", "grp_back")
	if err != nil {
		t.Fatal(err)
	}
	wd.exec(`CREATE TRIGGER refuse_joins BEFORE INSERT ON group_members BEGIN SELECT RAISE(ABORT, 'refused for the test'); END`)
	if _, err := wd.accept(out); err == nil {
		t.Fatal("the acceptance succeeded with its group join refused")
	}
	if n := wd.count(`SELECT count(*) FROM setup_grants WHERE kind = 'invite' AND consumed_at IS NOT NULL`); n != 0 {
		t.Fatalf("%d invitations consumed", n)
	}
	if n := wd.count(`SELECT count(*) FROM identities WHERE name = 'Nina'`); n != 0 {
		t.Fatalf("%d people created", n)
	}
	if n := wd.count(`SELECT count(*) FROM invitation_groups WHERE outcome IS NOT NULL`); n != 0 {
		t.Fatalf("%d outcomes recorded", n)
	}
	wd.exec(`DROP TRIGGER refuse_joins`)
	joiner, err := wd.accept(out)
	if err != nil {
		t.Fatal(err)
	}
	if n := wd.count(`SELECT count(*) FROM group_members WHERE group_id = 'grp_back' AND identity_id = ?`, joiner); n != 1 {
		t.Fatalf("not joined on the retry: %d", n)
	}
}

// A revoked invitation's groups are never joined: its token stops working,
// and the rows stay as its record, with no outcome.
func TestRevokedInvitationJoinsNothing(t *testing.T) {
	wd := groupWorld(t)
	out, err := wd.invite("idn_b", "Nina", "member", "grp_back")
	if err != nil {
		t.Fatal(err)
	}
	id, _ := out.Get("id")
	if _, err := people.RevokeInvitation(context.Background(), wd.w, person("idn_b"), wd.org, id.(string), time.Now); err != nil {
		t.Fatal(err)
	}
	if _, err := wd.accept(out); err == nil {
		t.Fatal("a revoked invitation was accepted")
	}
	if n := wd.count(`SELECT count(*) FROM group_members WHERE group_id = 'grp_back'`); n != 0 {
		t.Fatalf("%d group members", n)
	}
	if n := wd.count(`SELECT count(*) FROM invitation_groups WHERE invitation_id = ? AND outcome IS NULL`, id); n != 1 {
		t.Fatalf("the revoked invitation's row: %d", n)
	}
}

// Both authorities are decided again in the job that writes a grouped
// invitation: an inviter who loses identity.manage, or policy.manage, while
// the invitation waits for their gate (after the route's checks) is refused,
// the denial deferred for the route to audit, and nothing is written.
func TestInvitationGroupsRecheckBothAuthoritiesInTheJob(t *testing.T) {
	for _, c := range []struct{ name, left, action string }{
		{"identity.manage lost", `["policy.manage"]`, "identity.manage"},
		{"policy.manage lost", `["identity.manage"]`, "policy.manage"},
	} {
		t.Run(c.name, func(t *testing.T) {
			wd := groupWorld(t)
			ctx := context.Background()
			wd.exec(`INSERT INTO identities (id, kind, name) VALUES ('idn_d', 'human', 'Dan')`)
			wd.exec(`INSERT INTO org_memberships (organization_id, identity_id, role) VALUES (?, 'idn_d', 'member')`, wd.org)
			wd.exec(`INSERT INTO grants (id, organization_id, subject_identity_id, scope, actions) VALUES ('grt_dan', ?, 'idn_d', '{"kind":"organization"}', '["identity.manage","policy.manage"]')`, wd.org)
			_, release, err := wd.w.Gates.Acquire(ctx, write.Person("idn_d", write.Exclusive))
			if err != nil {
				t.Fatal(err)
			}
			done := make(chan error, 1)
			go func() {
				_, err := wd.invite("idn_d", "Nina", "member", "grp_back")
				done <- err
			}()
			waitingFor(wd, write.Person("idn_d", write.Shared))
			wd.exec(`UPDATE grants SET actions = ? WHERE id = 'grt_dan'`, c.left)
			release()
			err = <-done
			var deferred *security.DeferredDenial
			if !codeIs(err, "PERMISSION_DENIED") || !errors.As(err, &deferred) || deferred.Event.Action == nil || *deferred.Event.Action != c.action {
				t.Fatalf("refusal: %v", err)
			}
			if n := wd.count(`SELECT count(*) FROM setup_grants WHERE kind = 'invite'`) + wd.count(`SELECT count(*) FROM invitation_groups`); n != 0 {
				t.Fatalf("%d rows written", n)
			}
		})
	}
}

// A plain invitation (no groups, no approval consumed) decides inviting
// again in its job too: an inviter who loses identity.manage while it waits
// for their gate is refused, the denial deferred for the route to audit,
// and nothing is written.
func TestPlainInvitationRechecksIdentityManageInTheJob(t *testing.T) {
	wd := groupWorld(t)
	ctx := context.Background()
	wd.exec(`INSERT INTO identities (id, kind, name) VALUES ('idn_d', 'human', 'Dan')`)
	wd.exec(`INSERT INTO org_memberships (organization_id, identity_id, role) VALUES (?, 'idn_d', 'member')`, wd.org)
	wd.exec(`INSERT INTO grants (id, organization_id, subject_identity_id, scope, actions) VALUES ('grt_dan', ?, 'idn_d', '{"kind":"organization"}', '["identity.manage"]')`, wd.org)
	_, release, err := wd.w.Gates.Acquire(ctx, write.Person("idn_d", write.Exclusive))
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		_, err := wd.invite("idn_d", "Nina", "member")
		done <- err
	}()
	waitingFor(wd, write.Person("idn_d", write.Shared))
	wd.exec(`UPDATE grants SET actions = '[]' WHERE id = 'grt_dan'`)
	release()
	err = <-done
	var deferred *security.DeferredDenial
	if !codeIs(err, "PERMISSION_DENIED") || !errors.As(err, &deferred) || deferred.Event.Action == nil || *deferred.Event.Action != "identity.manage" {
		t.Fatalf("refusal: %v", err)
	}
	if n := wd.count(`SELECT count(*) FROM setup_grants WHERE kind = 'invite'`); n != 0 {
		t.Fatalf("%d invitations written", n)
	}
}

// An invitation a schema 11 varlatchd accepted after a rollback (it never
// reads invitation_groups) lists, once schema 12 serves again, as consumed
// with each group's outcome and skip reason null, and joins nothing later:
// its token is spent.
func TestInvitationAcceptedAcrossARollbackKeepsNullOutcomes(t *testing.T) {
	wd := groupWorld(t)
	out, err := wd.invite("idn_b", "Nina", "member", "grp_back")
	if err != nil {
		t.Fatal(err)
	}
	id, _ := out.Get("id")
	wd.exec(`UPDATE setup_grants SET consumed_at = 70 WHERE id = ?`, id)
	listed, err := people.InvitationGroups(context.Background(), wd.store.Reader(), id.(string))
	if err != nil || len(listed) != 1 {
		t.Fatalf("listed: %v, %v", listed, err)
	}
	if g := listed[0].(jsvalue.Object); field(g, "outcome") != nil || field(g, "skipReason") != nil || field(g, "deleted") != false {
		t.Fatalf("listed: %v", g)
	}
	if _, err := wd.accept(out); err == nil {
		t.Fatal("a consumed invitation was accepted again")
	}
	if n := wd.count(`SELECT count(*) FROM group_members WHERE group_id = 'grp_back'`); n != 0 {
		t.Fatalf("%d group members", n)
	}
}
