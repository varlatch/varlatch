// SPDX-License-Identifier: AGPL-3.0-or-later

package httpserver

import (
	"context"
	"net/http"

	"github.com/varlatch/varlatch/go/server/api"
	"github.com/varlatch/varlatch/go/server/authz"
	"github.com/varlatch/varlatch/go/server/syncs"
	"github.com/varlatch/varlatch/go/server/write"
)

// Moving an existing app in (server/syncs move.go): planning a move of a
// Coolify application into a new root environment of a Project, and
// reading a move back. Both need what the plan needs on the Organization
// admin's path (syncs.MoveAuthority), each authorized here, recorded when
// denied, and checked again by the plan's effect.

const (
	planMovePattern = "POST /v1/organizations/{org}/projects/{project}/moves"
	getMovePattern  = "GET /v1/organizations/{org}/projects/{project}/moves/{move}"
	movesRoute      = "/v1/organizations/:org/projects/:project/moves"
)

func init() {
	for _, p := range []string{planMovePattern, getMovePattern} {
		readsItself[p] = true
	}
}

func (r reply) VisitPlanMoveResponse(w http.ResponseWriter) error { return r.visit(w) }
func (r reply) VisitGetMoveResponse(w http.ResponseWriter) error  { return r.visit(w) }

var planMoveBody = zObject{
	{name: "connectionId", schema: zString{min: 1}},
	{name: "applicationUuid", schema: zString{min: 1, max: 64}},
	{name: "environmentName", schema: zString{min: 1, max: 63}},
	{name: "environmentTier", schema: tiers},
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

// GetMove is GET …/projects/{project}/moves/{move}: inspection while
// frozen, never cached.
func (o *operations) GetMove(ctx context.Context, _ api.GetMoveRequestObject) (api.GetMoveResponseObject, error) {
	p, err := o.enterProject(ctx, movesRoute+"/:move", authz.DuringFreezeInspection)
	if err != nil {
		return nil, err
	}
	// The Organization's and the Project's authority before the move is
	// looked up, so a caller without it learns nothing of it.
	if err := p.authorizeMove(ctx, "", false); err != nil {
		return nil, err
	}
	m, err := syncs.GetMove(ctx, o.s.opts.Auth.Store().Reader(), p.org.ID, p.project.ID, tryDecodeURIComponent(p.segs[6]), o.s.opts.Now().UnixMicro())
	if err != nil {
		return nil, p.refused(ctx, err)
	}
	if err := p.authorizeMove(ctx, m.Row.EnvironmentTier, true); err != nil {
		return nil, err
	}
	if err := p.settle(ctx); err != nil {
		return nil, err
	}
	writerOf(ctx).Header().Set("Cache-Control", "no-store")
	return ok(syncs.MoveJS(m, p.p.Identity.Kind != "human")), nil
}
