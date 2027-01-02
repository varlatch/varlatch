// SPDX-License-Identifier: AGPL-3.0-or-later

package httpserver

import (
	"context"
	"net/http"
	"regexp"
	"strconv"

	"github.com/varlatch/varlatch/go/lib/contract"
	"github.com/varlatch/varlatch/go/server/api"
	"github.com/varlatch/varlatch/go/server/auth"
	"github.com/varlatch/varlatch/go/server/authz"
	"github.com/varlatch/varlatch/go/server/domainerr"
	"github.com/varlatch/varlatch/go/server/jsvalue"
	"github.com/varlatch/varlatch/go/server/security"
	"github.com/varlatch/varlatch/go/server/syncs"
	"github.com/varlatch/varlatch/go/server/write"
)

// Moving an existing app in (server/syncs move.go, move_handover.go,
// move_undo.go): planning a move of a Coolify application into a new root
// environment of a Project, listing and reading moves back, handing a
// move over, undoing it (and removing the environment it created), and
// discarding a move that was not handed over. On the Organization admin's
// path the plan, the reads, the handover and discard need what the plan
// needs there (syncs.MoveAuthority), and Undo and the removal of its
// environment what Undo needs (syncs.UndoAuthority); on a member's path, a
// request that names an import allowance, config.sync.import on the
// Project (syncs.ImportAuthority). Each is authorized here, recorded when
// denied, and checked again by the service in its jobs.

const (
	planMovePattern      = "POST /v1/organizations/{org}/projects/{project}/moves"
	listMovesPattern     = "GET /v1/organizations/{org}/projects/{project}/moves"
	getMovePattern       = "GET /v1/organizations/{org}/projects/{project}/moves/{move}"
	handoverMovePattern  = "POST /v1/organizations/{org}/projects/{project}/moves/{move}/handover"
	undoMovePattern      = "POST /v1/organizations/{org}/projects/{project}/moves/{move}/undo"
	removeMoveEnvPattern = "POST /v1/organizations/{org}/projects/{project}/moves/{move}/remove-environment"
	discardMovePattern   = "POST /v1/organizations/{org}/projects/{project}/moves/{move}/discard"
	movesRoute           = "/v1/organizations/:org/projects/:project/moves"
)

func init() {
	for _, p := range []string{planMovePattern, listMovesPattern, getMovePattern, handoverMovePattern, undoMovePattern, removeMoveEnvPattern, discardMovePattern} {
		readsItself[p] = true
	}
}

func (r reply) VisitPlanMoveResponse(w http.ResponseWriter) error     { return r.visit(w) }
func (r reply) VisitListMovesResponse(w http.ResponseWriter) error    { return r.visit(w) }
func (r reply) VisitGetMoveResponse(w http.ResponseWriter) error      { return r.visit(w) }
func (r reply) VisitHandoverMoveResponse(w http.ResponseWriter) error { return r.visit(w) }
func (r reply) VisitUndoMoveResponse(w http.ResponseWriter) error     { return r.visit(w) }
func (r reply) VisitDiscardMoveResponse(w http.ResponseWriter) error  { return r.visit(w) }
func (r reply) VisitRemoveMoveEnvironmentResponse(w http.ResponseWriter) error {
	return r.visit(w)
}

var (
	planMoveBody = zObject{
		{name: "connectionId", schema: zString{min: 1}},
		{name: "applicationUuid", schema: zString{min: 1, max: 64}},
		{name: "environmentName", schema: zString{min: 1, max: 63}},
		{name: "environmentTier", schema: tiers},
	}
	// planImportBody is a member's plan: the allowance only; any other
	// member is dropped, so the record decides everything else.
	planImportBody = zObject{{name: "allowanceId", schema: zString{min: 1, max: 100}}}
)

// namesAllowance is whether a plan's body names an import allowance.
func namesAllowance(ctx context.Context) (bool, error) {
	raw, err := jsonBody(ctx)
	if err != nil {
		return false, err
	}
	obj, isObject := raw.(jsvalue.Object)
	if !isObject {
		return false, nil
	}
	_, has := obj.Get("allowanceId")
	return has, nil
}

// mayMoveAsAdmin is whether the caller holds the Organization admin's
// path's Organization and Project authority, decided without recording a
// denial.
func (p *projectRequest) mayMoveAsAdmin(ctx context.Context) (bool, error) {
	for _, m := range syncs.MoveAuthority(p.org.ID, p.project.ID, "") {
		if m.Resource.Environment != nil {
			continue
		}
		d, err := authz.Decide(ctx, p.o.s.opts.Auth.Store().Reader(), authzPrincipal(p.p), m.Action, m.Resource,
			authz.Options{HideExistence: true, RequestID: requestIDOf(p.r)})
		if err != nil {
			return false, err
		}
		if !d.Allowed {
			return false, nil
		}
	}
	return true, nil
}

// mayMoveTier is whether the caller holds the Organization admin's
// path's authority on an environment of tier, decided without recording a
// denial.
func (p *projectRequest) mayMoveTier(ctx context.Context, tier string) (bool, error) {
	for _, m := range syncs.MoveAuthority(p.org.ID, p.project.ID, tier) {
		if m.Resource.Environment == nil {
			continue
		}
		d, err := authz.Decide(ctx, p.o.s.opts.Auth.Store().Reader(), authzPrincipal(p.p), m.Action, m.Resource,
			authz.Options{HideExistence: true, RequestID: requestIDOf(p.r)})
		if err != nil {
			return false, err
		}
		if !d.Allowed {
			return false, nil
		}
	}
	return true, nil
}

// authorizeMove authorizes what a plan needs, in order: on the
// Organization and the Project (onEnvironment false), or on an
// environment of the tier (onEnvironment true).
func (p *projectRequest) authorizeMove(ctx context.Context, tier string, onEnvironment bool) error {
	for _, m := range syncs.MoveAuthority(p.org.ID, p.project.ID, tier) {
		if (m.Resource.Environment != nil) != onEnvironment {
			continue
		}
		if err := p.authorizeOn(ctx, m.Action, m.Resource); err != nil {
			return err
		}
	}
	return nil
}

// PlanMove is POST …/projects/{project}/moves: one protected effect that
// reads the application and stages the move; 201 with its projection,
// never cached.
func (o *operations) PlanMove(ctx context.Context, _ api.PlanMoveRequestObject) (api.PlanMoveResponseObject, error) {
	if err := o.assertSyncEnabled(); err != nil {
		return nil, err
	}
	p, err := o.enterProject(ctx, movesRoute, "")
	if err != nil {
		return nil, err
	}
	member, err := namesAllowance(ctx)
	if err != nil {
		return nil, err
	}
	if member {
		return o.planImport(ctx, p)
	}
	if err := p.authorizeMove(ctx, "", false); err != nil {
		return nil, err
	}
	body, err := parsedBody(ctx, planMoveBody)
	if err != nil {
		return nil, err
	}
	tier := str(body, "environmentTier")
	if err := p.authorizeMove(ctx, tier, true); err != nil {
		return nil, err
	}
	out, reports, err := o.syncService().PlanMove(ctx, p.syncRequest(ctx), p.org, syncs.MoveInput{
		ProjectID: p.project.ID, ConnectionID: str(body, "connectionId"), ApplicationUUID: str(body, "applicationUuid"),
		EnvironmentName: str(body, "environmentName"), EnvironmentTier: tier,
	})
	if err != nil {
		return nil, p.refused(ctx, err)
	}
	writerOf(ctx).Header().Set("Cache-Control", "no-store")
	return p.written(ctx, write.Response{Status: http.StatusCreated, Payload: out}, reports)
}

// planImport is a member's plan through an import allowance:
// config.sync.import on the Project, then the plan with everything but the
// Project read from the allowance.
func (o *operations) planImport(ctx context.Context, p *projectRequest) (api.PlanMoveResponseObject, error) {
	if err := p.authorizeOn(ctx, authz.SyncImport, p.resource()); err != nil {
		return nil, err
	}
	body, err := parsedBody(ctx, planImportBody)
	if err != nil {
		return nil, err
	}
	out, reports, err := o.syncService().PlanMove(ctx, p.syncRequest(ctx), p.org, syncs.MoveInput{
		ProjectID: p.project.ID, AllowanceID: str(body, "allowanceId"),
	})
	if err != nil {
		return nil, p.refused(ctx, err)
	}
	writerOf(ctx).Header().Set("Cache-Control", "no-store")
	return p.written(ctx, write.Response{Status: http.StatusCreated, Payload: out}, reports)
}

// GetMove is GET …/projects/{project}/moves/{move}: inspection while
// frozen, never cached. A move planned through an import allowance is
// also its planner's, while they hold config.sync.import on the Project.
func (o *operations) GetMove(ctx context.Context, _ api.GetMoveRequestObject) (api.GetMoveResponseObject, error) {
	p, err := o.enterProject(ctx, movesRoute+"/:move", authz.DuringFreezeInspection)
	if err != nil {
		return nil, err
	}
	// The Organization's and the Project's authority (or a member's) before
	// the move is looked up, so a caller without it learns nothing of it.
	admin, err := p.mayMoveAsAdmin(ctx)
	if err != nil {
		return nil, err
	}
	if !admin {
		if err := p.authorizeOn(ctx, authz.SyncImport, p.resource()); err != nil {
			return nil, err
		}
	} else if err := p.authorizeMove(ctx, "", false); err != nil {
		return nil, err
	}
	m, err := syncs.GetMove(ctx, o.s.opts.Auth.Store().Reader(), p.org.ID, p.project.ID, tryDecodeURIComponent(p.segs[6]), o.s.opts.Now().UnixMicro())
	if err != nil {
		return nil, p.refused(ctx, err)
	}
	if !admin {
		if !m.Row.AllowanceID.Valid || m.Row.CreatedBy != p.p.Identity.ID {
			return nil, domainerr.NotFound("Move")
		}
	} else if err := p.authorizeMove(ctx, m.Row.EnvironmentTier, true); err != nil {
		return nil, err
	}
	if err := p.settle(ctx); err != nil {
		return nil, err
	}
	writerOf(ctx).Header().Set("Cache-Control", "no-store")
	return ok(syncs.MoveJS(m, p.p.Identity.Kind != "human")), nil
}

// ListMoves is GET …/projects/{project}/moves: inspection while frozen,
// never cached; a page (limit, 1..500, 100 by default; cursor, from the
// previous page's nextCursor) newest first by (createdAt, id). An
// Organization admin sees the moves of the tiers they hold a plan's
// permissions on; a member who holds config.sync.import on the Project
// sees the moves they planned through an import allowance.
func (o *operations) ListMoves(ctx context.Context, _ api.ListMovesRequestObject) (api.ListMovesResponseObject, error) {
	p, err := o.enterProject(ctx, movesRoute, authz.DuringFreezeInspection)
	if err != nil {
		return nil, err
	}
	admin, err := p.mayMoveAsAdmin(ctx)
	if err != nil {
		return nil, err
	}
	tiers := map[string]bool{}
	if !admin {
		if err := p.authorizeOn(ctx, authz.SyncImport, p.resource()); err != nil {
			return nil, err
		}
	} else {
		if err := p.authorizeMove(ctx, "", false); err != nil {
			return nil, err
		}
		for _, tier := range contract.Tiers {
			if tiers[tier], err = p.mayMoveTier(ctx, tier); err != nil {
				return nil, err
			}
		}
	}
	raw := rawOf(ctx).query
	page := syncs.MovePage{}
	if page.Limit, err = invitationLimit(raw["limit"]); err != nil {
		return nil, err
	}
	if cursor, ok := raw["cursor"]; ok {
		if page.AfterCreatedAt, page.AfterID, ok = moveCursor(cursor[0]); !ok {
			return nil, domainerr.New("VALIDATION_FAILED", "Invalid cursor")
		}
		page.After = true
	}
	see := syncs.MoveVisibility{Tiers: tiers}
	if !admin {
		see.MemberID = p.p.Identity.ID
	}
	moves, more, err := syncs.ListMoves(ctx, o.s.opts.Auth.Store().Reader(), p.org.ID, p.project.ID, o.s.opts.Now().UnixMicro(), page, see)
	if err != nil {
		return nil, err
	}
	if err := p.settle(ctx); err != nil {
		return nil, err
	}
	machine := p.p.Identity.Kind != "human"
	items := make([]any, 0, len(moves))
	for _, m := range moves {
		items = append(items, syncs.MoveJS(m, machine))
	}
	var next any
	if more && len(moves) > 0 {
		last := moves[len(moves)-1].Row
		next = encodeCursor([]string{strconv.FormatInt(last.CreatedAt, 10), last.ID})
	}
	writerOf(ctx).Header().Set("Cache-Control", "no-store")
	return ok(jsvalue.Object{{Key: "items", Value: items}, {Key: "nextCursor", Value: next}}), nil
}

// moveCursor reads a move list's cursor: its last move's creation time (in
// microseconds, decimal) and id.
func moveCursor(cursor string) (int64, string, bool) {
	parts := decodeCursor(cursor)
	if len(parts) != 2 || parts[1] == "" || !moveCursorTime.MatchString(parts[0]) {
		return 0, "", false
	}
	t, err := strconv.ParseInt(parts[0], 10, 64)
	return t, parts[1], err == nil
}

var moveCursorTime = regexp.MustCompile(`^[0-9]{1,18}$`)

// HandoverMove is POST …/moves/{move}/handover: the move's own path's
// authority (an admin's move: the plan's permissions on the Organization,
// the Project and the tier; a move planned through an import allowance:
// config.sync.import on the Project, and only its planner sees it), then
// the handover behind its approval, always asked for from a dashboard
// session. 200 with the adopted move, never cached.
func (o *operations) HandoverMove(ctx context.Context, _ api.HandoverMoveRequestObject) (api.HandoverMoveResponseObject, error) {
	if err := o.assertSyncEnabled(); err != nil {
		return nil, err
	}
	p, err := o.enterProject(ctx, movesRoute+"/:move/handover", "")
	if err != nil {
		return nil, err
	}
	// The Organization's and the Project's authority (or a member's) before
	// the move is looked up, so a caller without it learns nothing of it.
	admin, err := p.mayMoveAsAdmin(ctx)
	if err != nil {
		return nil, err
	}
	if !admin {
		if err := p.authorizeOn(ctx, authz.SyncImport, p.resource()); err != nil {
			return nil, err
		}
	} else if err := p.authorizeMove(ctx, "", false); err != nil {
		return nil, err
	}
	moveID := tryDecodeURIComponent(p.segs[6])
	m, err := syncs.GetMove(ctx, o.s.opts.Auth.Store().Reader(), p.org.ID, p.project.ID, moveID, o.s.opts.Now().UnixMicro())
	if err != nil {
		return nil, p.refused(ctx, err)
	}
	if !admin && (!m.Row.AllowanceID.Valid || m.Row.CreatedBy != p.p.Identity.ID) {
		return nil, domainerr.NotFound("Move")
	}
	if m.Row.AllowanceID.Valid {
		err = p.authorizeOn(ctx, authz.SyncImport, p.resource())
	} else {
		err = p.authorizeMove(ctx, m.Row.EnvironmentTier, true)
	}
	if err != nil {
		return nil, err
	}
	type result struct {
		out     jsvalue.Object
		reports []auth.PendingReport
	}
	res, err := security.WithApproval(ctx, o.s.opts.Auth, auth.RequesterOf(p.p), func() (result, error) {
		out, reports, err := o.syncService().HandoverMove(ctx, p.syncRequest(ctx), p.org, p.project.ID, moveID)
		return result{out, reports}, err
	})
	if err != nil {
		return nil, p.refused(ctx, err)
	}
	writerOf(ctx).Header().Set("Cache-Control", "no-store")
	return p.written(ctx, write.Response{Status: http.StatusOK, Payload: res.out}, res.reports)
}

// enterMove is the entry of the move routes that need the plan's
// permissions (discard): the caller's authority
// before the move is looked up (an Organization admin's config.sync.manage
// on the Organization, or a member's config.sync.import on the Project),
// so a caller without it learns nothing of it; then the move, which a
// member reaches only when they planned it through an import allowance.
// The service decides the rest in its jobs.
func (o *operations) enterMove(ctx context.Context, route, during string) (*projectRequest, string, error) {
	p, err := o.enterProject(ctx, route, during)
	if err != nil {
		return nil, "", err
	}
	admin, err := p.mayMoveAsAdmin(ctx)
	if err != nil {
		return nil, "", err
	}
	if !admin {
		if err := p.authorizeOn(ctx, authz.SyncImport, p.resource()); err != nil {
			return nil, "", err
		}
	} else if err := p.authorizeMove(ctx, "", false); err != nil {
		return nil, "", err
	}
	moveID := tryDecodeURIComponent(p.segs[6])
	m, err := syncs.GetMove(ctx, o.s.opts.Auth.Store().Reader(), p.org.ID, p.project.ID, moveID, o.s.opts.Now().UnixMicro())
	if err != nil {
		return nil, "", p.refused(ctx, err)
	}
	if !admin && (!m.Row.AllowanceID.Valid || m.Row.CreatedBy != p.p.Identity.ID) {
		return nil, "", domainerr.NotFound("Move")
	}
	return p, moveID, nil
}

// mayAll is whether the caller holds every check, decided without
// recording a denial.
func (p *projectRequest) mayAll(ctx context.Context, checks []syncs.MoveCheck) (bool, error) {
	for _, m := range checks {
		d, err := authz.Decide(ctx, p.o.s.opts.Auth.Store().Reader(), authzPrincipal(p.p), m.Action, m.Resource,
			authz.Options{HideExistence: true, RequestID: requestIDOf(p.r)})
		if err != nil {
			return false, err
		}
		if !d.Allowed {
			return false, nil
		}
	}
	return true, nil
}

// enterUndo is Undo's entry, and with removal the entry of removing the
// environment of an undone move: an Organization admin's path is
// config.sync.manage on the Organization (with removal, project.manage on
// the Project) before the move is looked up, then config.value.write on
// the move's environment (syncs.UndoAuthority); the delegated path is the
// member who made the move through an import allowance, holding
// config.sync.import on the Project. A caller with neither learns nothing
// of the move. The service decides again in its jobs, as syncs.undoerOf.
func (o *operations) enterUndo(ctx context.Context, route string, removal bool) (*projectRequest, string, error) {
	p, err := o.enterProject(ctx, route, "")
	if err != nil {
		return nil, "", err
	}
	split := func(env authz.Environment) (top, onEnv []syncs.MoveCheck) {
		for _, c := range syncs.UndoAuthority(p.org.ID, p.project.ID, env, removal) {
			if c.Resource.Environment == nil {
				top = append(top, c)
			} else {
				onEnv = append(onEnv, c)
			}
		}
		return top, onEnv
	}
	top, _ := split(authz.Environment{})
	admin, err := p.mayAll(ctx, top)
	if err != nil {
		return nil, "", err
	}
	if !admin {
		if err := p.authorizeOn(ctx, authz.SyncImport, p.resource()); err != nil {
			return nil, "", err
		}
	} else {
		for _, c := range top {
			if err := p.authorizeOn(ctx, c.Action, c.Resource); err != nil {
				return nil, "", err
			}
		}
	}
	moveID := tryDecodeURIComponent(p.segs[6])
	m, err := syncs.GetMove(ctx, o.s.opts.Auth.Store().Reader(), p.org.ID, p.project.ID, moveID, o.s.opts.Now().UnixMicro())
	if err != nil {
		return nil, "", p.refused(ctx, err)
	}
	own := m.Row.AllowanceID.Valid && m.Row.CreatedBy == p.p.Identity.ID
	if !admin {
		if !own {
			return nil, "", domainerr.NotFound("Move")
		}
		return p, moveID, nil
	}
	// The environment check: the move's environment (before a handover, one
	// of its tier).
	envID := m.Row.EnvironmentID.String
	_, onEnv := split(authz.Environment{ID: envID, RootID: envID, Tier: m.Row.EnvironmentTier})
	ok, err := p.mayAll(ctx, onEnv)
	if err != nil {
		return nil, "", err
	}
	if !ok && own {
		// An admin's path short of the environment: the delegated Undo of
		// the member who made the move, when they hold its action.
		ok, err = p.mayAll(ctx, syncs.ImportAuthority(p.org.ID, p.project.ID))
		if err != nil {
			return nil, "", err
		}
	}
	if !ok {
		for _, c := range onEnv {
			if err := p.authorizeOn(ctx, c.Action, c.Resource); err != nil {
				return nil, "", err
			}
		}
	}
	return p, moveID, nil
}

// UndoMove is POST …/moves/{move}/undo: the move's Target revoked, the
// items it imported deleted while still at the version it wrote, the move
// undone; 200 with the move and its report, never cached. No approval.
func (o *operations) UndoMove(ctx context.Context, _ api.UndoMoveRequestObject) (api.UndoMoveResponseObject, error) {
	if err := o.assertSyncEnabled(); err != nil {
		return nil, err
	}
	p, moveID, err := o.enterUndo(ctx, movesRoute+"/:move/undo", false)
	if err != nil {
		return nil, err
	}
	out, reports, err := o.syncService().UndoMove(ctx, p.syncRequest(ctx), p.org, p.project.ID, moveID)
	if err != nil {
		return nil, p.refused(ctx, err)
	}
	writerOf(ctx).Header().Set("Cache-Control", "no-store")
	return p.written(ctx, write.Response{Status: http.StatusOK, Payload: out}, reports)
}

// RemoveMoveEnvironment is POST …/moves/{move}/remove-environment: the
// environment an undone move created removed, when it still holds only
// what the move wrote; 204.
func (o *operations) RemoveMoveEnvironment(ctx context.Context, _ api.RemoveMoveEnvironmentRequestObject) (api.RemoveMoveEnvironmentResponseObject, error) {
	if err := o.assertSyncEnabled(); err != nil {
		return nil, err
	}
	p, moveID, err := o.enterUndo(ctx, movesRoute+"/:move/remove-environment", true)
	if err != nil {
		return nil, err
	}
	reports, err := o.syncService().RemoveMoveEnvironment(ctx, p.syncRequest(ctx), p.org, p.project.ID, moveID)
	if err != nil {
		return nil, p.refused(ctx, err)
	}
	return p.written(ctx, write.Response{Status: http.StatusNoContent}, reports)
}

// DiscardMove is POST …/moves/{move}/discard: a move that was not handed
// over discarded, its staged values dropped; recovery while frozen; 200
// with the move, never cached.
func (o *operations) DiscardMove(ctx context.Context, _ api.DiscardMoveRequestObject) (api.DiscardMoveResponseObject, error) {
	p, moveID, err := o.enterMove(ctx, movesRoute+"/:move/discard", authz.DuringFreezeRecovery)
	if err != nil {
		return nil, err
	}
	out, reports, err := o.syncService().DiscardMove(ctx, p.syncRequest(ctx), p.org, p.project.ID, moveID)
	if err != nil {
		return nil, p.refused(ctx, err)
	}
	writerOf(ctx).Header().Set("Cache-Control", "no-store")
	return p.written(ctx, write.Response{Status: http.StatusOK, Payload: out}, reports)
}
