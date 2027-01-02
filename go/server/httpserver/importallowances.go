// SPDX-License-Identifier: AGPL-3.0-or-later

package httpserver

import (
	"context"
	"net/http"

	"github.com/varlatch/varlatch/go/server/api"
	"github.com/varlatch/varlatch/go/server/auth"
	"github.com/varlatch/varlatch/go/server/authz"
	"github.com/varlatch/varlatch/go/server/jsvalue"
	"github.com/varlatch/varlatch/go/server/security"
	"github.com/varlatch/varlatch/go/server/syncs"
	"github.com/varlatch/varlatch/go/server/write"
)

// Import allowances (server/syncs allowances.go): an Organization admin
// allows a member who holds config.sync.import on a Project to move one
// Coolify application in, once. Creating one needs the admin's move
// authority, a dashboard session and a step-up approval, always; revoking
// one needs config.sync.manage on the Organization. A Project's allowances
// are listed to its admins (with each audience by identity) and to the
// members who may move apps into it (with counts only); a Connection's to
// admins.

const (
	listProjectAllowancesPattern    = "GET /v1/organizations/{org}/projects/{project}/import-allowances"
	createAllowancePattern          = "POST /v1/organizations/{org}/projects/{project}/import-allowances"
	revokeAllowancePattern          = "POST /v1/organizations/{org}/projects/{project}/import-allowances/{allowance}/revoke"
	listConnectionAllowancesPattern = "GET /v1/organizations/{org}/platform-connections/{connection}/import-allowances"
	allowancesRoute                 = "/v1/organizations/:org/projects/:project/import-allowances"
)

func init() {
	for _, p := range []string{listProjectAllowancesPattern, createAllowancePattern, revokeAllowancePattern, listConnectionAllowancesPattern} {
		readsItself[p] = true
	}
}

func (r reply) VisitListProjectImportAllowancesResponse(w http.ResponseWriter) error {
	return r.visit(w)
}
func (r reply) VisitCreateImportAllowanceResponse(w http.ResponseWriter) error { return r.visit(w) }
func (r reply) VisitRevokeImportAllowanceResponse(w http.ResponseWriter) error { return r.visit(w) }
func (r reply) VisitListConnectionImportAllowancesResponse(w http.ResponseWriter) error {
	return r.visit(w)
}

// CreateImportAllowance is POST …/projects/{project}/import-allowances:
// the admin's move authority (the Organization's and the Project's before
// the body, the tier's after it), then the allowance behind its approval.
// 201, never cached.
func (o *operations) CreateImportAllowance(ctx context.Context, _ api.CreateImportAllowanceRequestObject) (api.CreateImportAllowanceResponseObject, error) {
	if err := o.assertSyncEnabled(); err != nil {
		return nil, err
	}
	p, err := o.enterProject(ctx, allowancesRoute, "")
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
	type result struct {
		out     jsvalue.Object
		reports []auth.PendingReport
	}
	res, err := security.WithApproval(ctx, o.s.opts.Auth, auth.RequesterOf(p.p), func() (result, error) {
		out, reports, err := o.syncService().CreateAllowance(ctx, p.syncRequest(ctx), p.org, syncs.AllowanceInput{
			ProjectID: p.project.ID, ConnectionID: str(body, "connectionId"), ApplicationUUID: str(body, "applicationUuid"),
			EnvironmentName: str(body, "environmentName"), EnvironmentTier: tier,
		})
		return result{out, reports}, err
	})
	if err != nil {
		return nil, p.refused(ctx, err)
	}
	writerOf(ctx).Header().Set("Cache-Control", "no-store")
	return p.written(ctx, write.Response{Status: http.StatusCreated, Payload: res.out}, res.reports)
}

// ListProjectImportAllowances is GET …/projects/{project}/import-allowances:
// inspection while frozen, never cached; an admin sees each audience by
// identity, a member who may move apps in sees counts.
func (o *operations) ListProjectImportAllowances(ctx context.Context, _ api.ListProjectImportAllowancesRequestObject) (api.ListProjectImportAllowancesResponseObject, error) {
	p, err := o.enterProject(ctx, allowancesRoute, authz.DuringFreezeInspection)
	if err != nil {
		return nil, err
	}
	reader := o.s.opts.Auth.Store().Reader()
	d, err := authz.Decide(ctx, reader, authzPrincipal(p.p), "config.sync.manage", authz.Resource{OrganizationID: p.org.ID},
		authz.Options{HideExistence: true, RequestID: requestIDOf(p.r)})
	if err != nil {
		return nil, err
	}
	admin := d.Allowed
	if admin {
		err = p.authorize(ctx, "config.sync.manage")
	} else {
		err = p.authorizeOn(ctx, authz.SyncImport, p.resource())
	}
	if err != nil {
		return nil, err
	}
	items, err := syncs.ListAllowances(ctx, reader, p.org.ID, p.project.ID, "", o.s.opts.Now().UnixMicro(), admin)
	if err != nil {
		return nil, err
	}
	if err := p.settle(ctx); err != nil {
		return nil, err
	}
	writerOf(ctx).Header().Set("Cache-Control", "no-store")
	return listed(items), nil
}

// RevokeImportAllowance is POST …/import-allowances/{allowance}/revoke:
// config.sync.manage on the Organization, recovery while frozen.
func (o *operations) RevokeImportAllowance(ctx context.Context, _ api.RevokeImportAllowanceRequestObject) (api.RevokeImportAllowanceResponseObject, error) {
	p, err := o.enterProject(ctx, allowancesRoute+"/:allowance/revoke", authz.DuringFreezeRecovery)
	if err != nil {
		return nil, err
	}
	if err := p.authorize(ctx, "config.sync.manage"); err != nil {
		return nil, err
	}
	out, reports, err := o.syncService().RevokeAllowance(ctx, p.syncRequest(ctx), p.org, p.project.ID, tryDecodeURIComponent(p.segs[6]))
	if err != nil {
		return nil, p.refused(ctx, err)
	}
	writerOf(ctx).Header().Set("Cache-Control", "no-store")
	return p.written(ctx, write.Response{Status: http.StatusOK, Payload: out}, reports)
}

// ListConnectionImportAllowances is GET …/platform-connections/
// {connection}/import-allowances: config.sync.manage on the Organization,
// inspection while frozen, never cached.
func (o *operations) ListConnectionImportAllowances(ctx context.Context, _ api.ListConnectionImportAllowancesRequestObject) (api.ListConnectionImportAllowancesResponseObject, error) {
	q, err := o.syncManage(ctx, connectionsRoute+"/:connection/import-allowances", authz.DuringFreezeInspection)
	if err != nil {
		return nil, err
	}
	reader := o.s.opts.Auth.Store().Reader()
	c, err := syncs.Get(ctx, reader, q.org.ID, pathSegment(q.r, 4))
	if err != nil {
		return nil, err
	}
	items, err := syncs.ListAllowances(ctx, reader, q.org.ID, "", c.ID, o.s.opts.Now().UnixMicro(), true)
	if err != nil {
		return nil, err
	}
	if err := q.settle(ctx); err != nil {
		return nil, err
	}
	writerOf(ctx).Header().Set("Cache-Control", "no-store")
	return listed(items), nil
}
