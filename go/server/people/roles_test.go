// SPDX-License-Identifier: AGPL-3.0-or-later

package people_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/varlatch/varlatch/go/server/auth"
	"github.com/varlatch/varlatch/go/server/authz"
	"github.com/varlatch/varlatch/go/server/domainerr"
	"github.com/varlatch/varlatch/go/server/jsvalue"
	"github.com/varlatch/varlatch/go/server/people"
	"github.com/varlatch/varlatch/go/server/security"
)

// Role changes between any two of admin, member and viewer (ADR-0068
// Decision 5): classified by rank, admin above member above viewer.

var allRoles = []string{"admin", "member", "viewer"}

var rank = map[string]int{"viewer": 1, "member": 2, "admin": 3}

// roleWorld is newWorld (alice and bob, both admins) with Tess, the
// target, at role from, and CLI credentials for the callers.
func roleWorld(t *testing.T, from string) *world {
	t.Helper()
	wd := newWorld(t)
	wd.exec(`INSERT INTO identities (id, kind, name) VALUES ('idn_t', 'human', 'Tess'), ('idn_v', 'human', 'Vic')`)
	wd.exec(`INSERT INTO org_memberships (organization_id, identity_id, role) VALUES (?, 'idn_t', ?), (?, 'idn_v', 'viewer')`, wd.org, from, wd.org)
	wd.exec(`INSERT INTO credentials (id, identity_id, kind, token_hash) VALUES ('crd_idn_a', 'idn_a', 'cli', 'ha'), ('crd_idn_b', 'idn_b', 'cli', 'hb'), ('crd_idn_v', 'idn_v', 'cli', 'hv')`)
	return wd
}

func (wd *world) roleOf(id string) string {
	wd.t.Helper()
	var role string
	if err := wd.store.Reader().QueryRow(`SELECT role FROM org_memberships WHERE organization_id = ? AND identity_id = ? AND removed_at IS NULL`, wd.org, id).Scan(&role); err != nil {
		wd.t.Fatal(err)
	}
	return role
}

func (wd *world) changes() int {
	return wd.count(`SELECT count(*) FROM audit_events WHERE event_type = 'membership.role_changed'`)
}

func (wd *world) freeze() {
	wd.exec(`INSERT INTO organization_freezes (id, organization_id, frozen_by, reason, frozen_at) VALUES ('ofz_t', ?, 'idn_a', 'incident', 1)`, wd.org)
}

func (wd *world) enforceStepUp() {
	wd.exec(`INSERT INTO security_controls (organization_id, control, mode, version) VALUES (?, 'admin-step-up', 'enforce', 1)`, wd.org)
}

// change is the role change as the route runs it: an approval it needs
// and does not carry is stored and answered STEP_UP_REQUIRED.
func (wd *world) change(caller, target, role string, approval *string) (jsvalue.Object, error) {
	ctx := context.Background()
	p := person(caller)
	return security.WithApproval(ctx, wd.approvals, auth.RequesterOf(p), func() (jsvalue.Object, error) {
		out, _, err := people.ChangeMemberRole(ctx, wd.w, wd.approvals, people.Request{Principal: p, Approval: approval}, wd.org, target, role, time.Now)
		return out, err
	})
}

func codeOf(err error) string {
	var de *domainerr.Error
	if errors.As(err, &de) {
		return de.Code
	}
	return ""
}

// stepUp is the approval a STEP_UP_REQUIRED answer asks for: its id,
// operation and title, approved in the database as a passkey would.
func (wd *world) stepUp(err error, approve bool) (id, operation, title string) {
	wd.t.Helper()
	var de *domainerr.Error
	if !errors.As(err, &de) || de.Code != "STEP_UP_REQUIRED" {
		wd.t.Fatalf("want STEP_UP_REQUIRED, got %v", err)
	}
	v, _ := de.Details.Get("approval")
	view := v.(jsvalue.Object)
	idv, _ := view.Get("id")
	opv, _ := view.Get("operation")
	sv, _ := view.Get("summary")
	tv, _ := sv.(jsvalue.Object).Get("title")
	id, operation, title = idv.(string), opv.(string), tv.(string)
	if approve {
		wd.exec(`UPDATE approval_intents SET approved_at = ?, approved_with_passkey_id = 'pk_1', approval_user_verified = 1 WHERE id = ?`, time.Now().UnixMicro(), id)
	}
	return id, operation, title
}

func answerOf(t *testing.T, out jsvalue.Object) (role, previous string) {
	t.Helper()
	r, _ := out.Get("role")
	p, _ := out.Get("previousRole")
	return r.(string), p.(string)
}

// Every pair of roles, without controls: the role moves, the answer names
// both, and only a real change is recorded.
func TestRoleChangeEveryPair(t *testing.T) {
	for _, from := range allRoles {
		for _, to := range allRoles {
			t.Run(from+"-to-"+to, func(t *testing.T) {
				wd := roleWorld(t, from)
				out, err := wd.change("idn_a", "idn_t", to, nil)
				if err != nil {
					t.Fatal(err)
				}
				role, previous := answerOf(t, out)
				wantPrevious := from
				if from == to {
					wantPrevious = to
				}
				if role != to || previous != wantPrevious || wd.roleOf("idn_t") != to {
					t.Fatalf("answer %s from %s, stored %s", role, previous, wd.roleOf("idn_t"))
				}
				wantEvents := 1
				if from == to {
					wantEvents = 0
				}
				if n := wd.changes(); n != wantEvents {
					t.Fatalf("%d role_changed events; want %d", n, wantEvents)
				}
			})
		}
	}
}

// During an incident freeze a promotion (to a higher rank) is refused, a
// demotion (to a lower one) is recovery and allowed, and the same role is
// a no-op allowed under the recovery scope, admin to admin included.
func TestRoleChangeDuringFreeze(t *testing.T) {
	for _, from := range allRoles {
		for _, to := range allRoles {
			t.Run(from+"-to-"+to, func(t *testing.T) {
				wd := roleWorld(t, from)
				wd.freeze()
				out, err := wd.change("idn_a", "idn_t", to, nil)
				if rank[to] > rank[from] {
					if codeOf(err) != "ORGANIZATION_FROZEN" || wd.roleOf("idn_t") != from {
						t.Fatalf("a promotion while frozen: %v, stored %s", err, wd.roleOf("idn_t"))
					}
					return
				}
				if err != nil {
					t.Fatalf("while frozen: %v", err)
				}
				if role, _ := answerOf(t, out); role != to || wd.roleOf("idn_t") != to {
					t.Fatalf("answer %s, stored %s", role, wd.roleOf("idn_t"))
				}
				if from == to && wd.changes() != 0 {
					t.Fatal("a no-op was recorded")
				}
			})
		}
	}
}

// Under admin-step-up at enforce, each real change asks for an approval of
// the operation its rank gives, titled with both roles, and goes through
// once approved; the same role asks for nothing.
func TestRoleChangeApprovalBinding(t *testing.T) {
	for _, from := range allRoles {
		for _, to := range allRoles {
			t.Run(from+"-to-"+to, func(t *testing.T) {
				wd := roleWorld(t, from)
				wd.enforceStepUp()
				_, err := wd.change("idn_a", "idn_t", to, nil)
				if from == to {
					if err != nil {
						t.Fatalf("a no-op asked: %v", err)
					}
					if n := wd.count(`SELECT count(*) FROM approval_intents`); n != 0 {
						t.Fatalf("%d intents for a no-op", n)
					}
					return
				}
				id, op, title := wd.stepUp(err, true)
				wantOp := "member.demote"
				if rank[to] > rank[from] {
					wantOp = "member.promote"
				}
				if op != wantOp {
					t.Fatalf("operation %s; want %s", op, wantOp)
				}
				if want := `Change "Tess" (idn_t) from ` + from + ` to ` + to; title != want {
					t.Fatalf("title %q; want %q", title, want)
				}
				if wd.roleOf("idn_t") != from {
					t.Fatal("changed before the approval")
				}
				if _, err := wd.change("idn_a", "idn_t", to, &id); err != nil {
					t.Fatalf("with the approval: %v", err)
				}
				if wd.roleOf("idn_t") != to || wd.changes() != 1 {
					t.Fatalf("stored %s, %d events", wd.roleOf("idn_t"), wd.changes())
				}
			})
		}
	}
}

// Frozen and at enforce: viewer to member is a promotion, refused before
// any approval is asked for (never bound as member.demote, which the
// freeze lets through); member to viewer is a demotion asked for and
// allowed.
func TestRoleChangeFrozenAtEnforce(t *testing.T) {
	wd := roleWorld(t, "viewer")
	wd.freeze()
	wd.enforceStepUp()
	if _, err := wd.change("idn_a", "idn_t", "member", nil); codeOf(err) != "ORGANIZATION_FROZEN" {
		t.Fatalf("viewer to member while frozen: %v", err)
	}
	if n := wd.count(`SELECT count(*) FROM approval_intents`); n != 0 {
		t.Fatalf("%d intents for a refused promotion", n)
	}
	wd.exec(`UPDATE org_memberships SET role = 'member' WHERE identity_id = 'idn_t'`)
	_, err := wd.change("idn_a", "idn_t", "viewer", nil)
	id, op, _ := wd.stepUp(err, true)
	if op != "member.demote" {
		t.Fatalf("member to viewer is %s", op)
	}
	if _, err := wd.change("idn_a", "idn_t", "viewer", &id); err != nil || wd.roleOf("idn_t") != "viewer" {
		t.Fatalf("the demotion while frozen: %v", err)
	}
	// The same role while frozen and at enforce: nothing asked, nothing
	// recorded.
	before := wd.changes()
	if _, err := wd.change("idn_a", "idn_t", "viewer", nil); err != nil || wd.changes() != before {
		t.Fatalf("a no-op while frozen: %v", err)
	}
}

// An approval is bound to the membership version: retried after another
// admin changed the role underneath it, it is refused, unless the request
// has become a no-op, which answers the unchanged membership and leaves the
// approval unused.
func TestRoleChangeRetryAfterARoleChange(t *testing.T) {
	t.Run("refused", func(t *testing.T) {
		wd := roleWorld(t, "member")
		wd.enforceStepUp()
		_, err := wd.change("idn_a", "idn_t", "admin", nil)
		id, _, _ := wd.stepUp(err, true)
		// Bob demotes Tess to viewer meanwhile (version moves on).
		_, err = wd.change("idn_b", "idn_t", "viewer", nil)
		bobs, _, _ := wd.stepUp(err, true)
		if _, err := wd.change("idn_b", "idn_t", "viewer", &bobs); err != nil {
			t.Fatal(err)
		}
		if _, err := wd.change("idn_a", "idn_t", "admin", &id); err == nil || wd.roleOf("idn_t") != "viewer" {
			t.Fatalf("an approval for an earlier version was used: %v, stored %s", err, wd.roleOf("idn_t"))
		}
	})
	t.Run("now-a-no-op", func(t *testing.T) {
		wd := roleWorld(t, "member")
		wd.enforceStepUp()
		_, err := wd.change("idn_a", "idn_t", "viewer", nil)
		id, _, _ := wd.stepUp(err, true)
		_, err = wd.change("idn_b", "idn_t", "viewer", nil)
		bobs, _, _ := wd.stepUp(err, true)
		if _, err := wd.change("idn_b", "idn_t", "viewer", &bobs); err != nil {
			t.Fatal(err)
		}
		out, err := wd.change("idn_a", "idn_t", "viewer", &id)
		if err != nil {
			t.Fatalf("a retry that became a no-op: %v", err)
		}
		if role, previous := answerOf(t, out); role != "viewer" || previous != "viewer" {
			t.Fatalf("answer %s from %s", role, previous)
		}
		if n := wd.count(`SELECT count(*) FROM approval_intents WHERE id = ? AND consumed_at IS NULL`, id); n != 1 {
			t.Fatal("the no-op used its approval")
		}
		if wd.changes() != 1 {
			t.Fatalf("%d role_changed events; want Bob's alone", wd.changes())
		}
	})
}

// Live-admin authorization comes first: a caller who is not a live admin
// gets the same refusal whether the target exists or not, and whatever its
// role, frozen or not.
func TestRoleChangeNonAdminLearnsNothing(t *testing.T) {
	for _, frozen := range []bool{false, true} {
		answers := map[string][]string{}
		for _, target := range []string{"idn_t", "idn_none"} {
			for _, from := range allRoles {
				wd := roleWorld(t, from)
				if frozen {
					wd.freeze()
				}
				for _, to := range allRoles {
					_, err := wd.change("idn_v", target, to, nil)
					answers[to] = append(answers[to], codeOf(err))
				}
			}
		}
		for to, got := range answers {
			for _, a := range got {
				if a != got[0] || a == "" {
					t.Fatalf("frozen %v, to %s: the refusals differ by target: %v", frozen, to, got)
				}
			}
		}
	}
}

// The last admin cannot become a member or a viewer.
func TestLastAdminCannotBecomeViewer(t *testing.T) {
	wd := roleWorld(t, "viewer")
	wd.exec(`UPDATE org_memberships SET role = 'member' WHERE identity_id = 'idn_b'`)
	if _, err := wd.change("idn_a", "idn_a", "viewer", nil); codeOf(err) != "VALIDATION_FAILED" || wd.roleOf("idn_a") != authz.Admin {
		t.Fatalf("the last admin's demotion: %v", err)
	}
}

// A viewer can be invited without an approval under admin-step-up, as a
// member can; an admin invitation still asks.
func TestViewerInvitationNeedsNoStepUp(t *testing.T) {
	wd := roleWorld(t, "member")
	wd.enforceStepUp()
	ctx := context.Background()
	if _, _, err := people.CreateInvitation(ctx, wd.w, wd.approvals, people.Request{Principal: person("idn_a")}, wd.org, "Wren", "viewer", nil, time.Now); err != nil {
		t.Fatalf("a viewer invitation: %v", err)
	}
	if n := wd.count(`SELECT count(*) FROM setup_grants WHERE kind = 'invite' AND invite_role = 'viewer'`); n != 1 {
		t.Fatalf("%d viewer invitations", n)
	}
	var needed *auth.ApprovalNeeded
	if _, _, err := people.CreateInvitation(ctx, wd.w, wd.approvals, people.Request{Principal: person("idn_a")}, wd.org, "Ada", "admin", nil, time.Now); !errors.As(err, &needed) {
		t.Fatalf("an admin invitation: %v", err)
	}
}
