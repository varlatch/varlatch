// SPDX-License-Identifier: AGPL-3.0-or-later

package httpserver

import (
	"context"
	"net/http"

	"github.com/varlatch/varlatch/go/lib/upgraderequest"
	"github.com/varlatch/varlatch/go/server/api"
	"github.com/varlatch/varlatch/go/server/auth"
	"github.com/varlatch/varlatch/go/server/domainerr"
	"github.com/varlatch/varlatch/go/server/upgraderequests"
)

// Upgrades asked for in the web app (ADR-0065 phase 2, capability
// installation.upgrade, server/upgraderequests): an Installation Admin, on
// a dashboard session, files a request for the release the pre-flight
// offers, with a step-up approval for it; reads how far the host got; and
// cancels it until the host has taken it. Every answer is no-store
// (authn.go noStore).

func (r reply) VisitGetInstallationUpgradeRequestResponse(w http.ResponseWriter) error {
	return r.visit(w)
}
func (r reply) VisitRequestInstallationUpgradeResponse(w http.ResponseWriter) error {
	return r.visit(w)
}
func (r reply) VisitUploadInstallationUpgradeRequestResponse(w http.ResponseWriter) error {
	return r.visit(w)
}
func (r reply) VisitCancelInstallationUpgradeRequestResponse(w http.ResponseWriter) error {
	return r.visit(w)
}
func (r reply) VisitConfirmInstallationUpgradeRequestResponse(w http.ResponseWriter) error {
	return r.visit(w)
}

func (r reply) VisitRequestInstallationUpgradePlanResponse(w http.ResponseWriter) error {
	return r.visit(w)
}
func (r reply) VisitCancelInstallationUpgradePlanResponse(w http.ResponseWriter) error {
	return r.visit(w)
}

const upgradeOwnerRefusal = "An upgrade is asked for from the dashboard, by an Installation Admin signed in there with a passkey"
const containerUpgradeOwnerRefusal = "An upgrade is asked for by a human Installation Admin signed in to the dashboard or the CLI, with a passkey approval"
const rollbackCLIRefusal = "Fast-path rollback is available from the CLI only (varlatch upgrade --remote --rollback)"

// upgradeRoute is an upgrade request route's checks: served (a systemd
// host or a launcher-managed container), and an Installation Admin.
func (o *operations) upgradeRoute(ctx context.Context) error {
	if o.s.opts.UpgradeRequests == nil || !o.s.opts.UpgradeRequests.Available() {
		return domainerr.NotFound("Upgrade request")
	}
	return installationAdmin(ctx)
}

// upgradePerson is whether p is a person, on a dashboard session or a CLI
// credential.
func upgradePerson(p *auth.Principal) bool {
	isDashboard := p.Credential.Kind == auth.KindBrowser && p.Credential.AuthSessionID != nil
	return p.Identity.Kind == "human" && (isDashboard || p.Credential.Kind == auth.KindCLI)
}

// GetInstallationUpgradeRequest is GET /v1/installation/upgrade-request.
func (o *operations) GetInstallationUpgradeRequest(ctx context.Context, _ api.GetInstallationUpgradeRequestRequestObject) (api.GetInstallationUpgradeRequestResponseObject, error) {
	if err := o.upgradeRoute(ctx); err != nil {
		return nil, err
	}
	st, err := o.s.opts.UpgradeRequests.Read(ctx)
	if err != nil {
		return nil, err
	}
	return ok(st.JS()), nil
}

// RequestInstallationUpgrade is POST /v1/installation/upgrade-request: on a
// systemd host, a dashboard session's bearer only (ADR-0065); in a
// launcher-managed container (ADR-0076), a human Installation Admin on either
// a dashboard session (upgrade only) or a CLI credential (upgrade or rollback),
// always with a passkey step-up approval.
func (o *operations) RequestInstallationUpgrade(ctx context.Context, req api.RequestInstallationUpgradeRequestObject) (api.RequestInstallationUpgradeResponseObject, error) {
	if err := o.upgradeRoute(ctx); err != nil {
		return nil, err
	}
	managed := o.s.opts.UpgradeRequests.IsContainerManaged()
	p := principalOf(ctx)
	if !managed {
		if _, _, err := dashboardSession(ctx, upgradeOwnerRefusal); err != nil {
			return nil, err
		}
	} else {
		if !upgradePerson(p) {
			return nil, domainerr.New("PERMISSION_DENIED", containerUpgradeOwnerRefusal)
		}
	}
	// The Origin check where a read credential is or may be at stake: one
	// sent, or a hosted-only installation (or one that cannot tell).
	if o.s.opts.UpgradeRequests.OriginChecked(credentialSent(ctx, req.Body)) {
		if err := o.upgradeOrigin(ctx); err != nil {
			return nil, err
		}
	}
	approvalID, err := approvalHeader(req.Params.VarlatchApproval)
	if err != nil {
		return nil, err
	}
	if err := bodyError(ctx); err != nil {
		return nil, err
	}
	if req.Body == nil {
		return nil, validation("version: Invalid input: expected string, received undefined")
	}
	kind := upgraderequest.KindUpgrade
	if req.Body.Kind != nil && string(*req.Body.Kind) != "" {
		kind = string(*req.Body.Kind)
	}
	version := ""
	if req.Body.Version != nil {
		version = *req.Body.Version
	}
	if kind == upgraderequest.KindUpgrade && version == "" {
		return nil, validation("version: Invalid input: expected string, received undefined")
	}
	if kind == upgraderequest.KindRollback && p.Credential.Kind != auth.KindCLI {
		return nil, domainerr.New("PERMISSION_DENIED", rollbackCLIRefusal)
	}
	// The read credential, when there is one, goes to the service, which
	// clears its bytes whatever happens; it is never in an answer.
	opts := upgraderequests.RequestOptions{
		WithoutOffsiteBackup: req.Body.WithoutOffsiteBackup != nil && *req.Body.WithoutOffsiteBackup,
		Credential:           suppliedOf(ctx, req.Body),
	}
	st, err := o.s.opts.UpgradeRequests.RequestWithOptions(ctx, auth.RequesterOf(p), kind, version, req.Body.RequestId, approvalID, opts)
	if err != nil {
		return nil, err
	}
	return reply{status: http.StatusCreated, body: st.JS()}, nil
}

// UploadInstallationUpgradeRequest is POST /v1/installation/upgrade-request/upload:
// offline release upload (`varlatch upgrade --remote --from-dir`) into a
// launcher-managed container with the same authorization as
// RequestInstallationUpgrade (human Installation Admin on a dashboard session
// or CLI credential, always with a passkey step-up approval).
func (o *operations) UploadInstallationUpgradeRequest(ctx context.Context, req api.UploadInstallationUpgradeRequestRequestObject) (api.UploadInstallationUpgradeRequestResponseObject, error) {
	if err := o.upgradeRoute(ctx); err != nil {
		return nil, err
	}
	if !o.s.opts.UpgradeRequests.IsContainerManaged() {
		return nil, domainerr.NotFound("Upgrade request")
	}
	p := principalOf(ctx)
	if !upgradePerson(p) {
		return nil, domainerr.New("PERMISSION_DENIED", containerUpgradeOwnerRefusal)
	}
	approvalID, err := approvalHeader(req.Params.VarlatchApproval)
	if err != nil {
		return nil, err
	}
	st, err := o.s.opts.UpgradeRequests.UploadContainer(
		ctx,
		auth.RequesterOf(p),
		req.Params.Version,
		req.Params.RequestId,
		req.Params.SumsSha256,
		approvalID,
		req.Body,
	)
	if err != nil {
		return nil, err
	}
	return reply{status: http.StatusCreated, body: st.JS()}, nil
}

// CancelInstallationUpgradeRequest is POST
// /v1/installation/upgrade-request/{upgradeRequest}/cancel: any Installation
// Admin.
func (o *operations) CancelInstallationUpgradeRequest(ctx context.Context, req api.CancelInstallationUpgradeRequestRequestObject) (api.CancelInstallationUpgradeRequestResponseObject, error) {
	if err := o.upgradeRoute(ctx); err != nil {
		return nil, err
	}
	st, err := o.s.opts.UpgradeRequests.Cancel(ctx, auth.RequesterOf(principalOf(ctx)), req.UpgradeRequest)
	if err != nil {
		return nil, err
	}
	return ok(st.JS()), nil
}

// ConfirmInstallationUpgradeRequest is POST
// /v1/installation/upgrade-request/{upgradeRequest}/confirm: submits the
// second passkey step-up approval for an irreversible container upgrade waiting
// in awaiting-approval after its pre-flight backup succeeded (ADR-0076 L4).
func (o *operations) ConfirmInstallationUpgradeRequest(ctx context.Context, req api.ConfirmInstallationUpgradeRequestRequestObject) (api.ConfirmInstallationUpgradeRequestResponseObject, error) {
	if err := o.upgradeRoute(ctx); err != nil {
		return nil, err
	}
	if !o.s.opts.UpgradeRequests.IsContainerManaged() {
		return nil, domainerr.NotFound("Upgrade request")
	}
	p := principalOf(ctx)
	isDashboard := p.Identity.Kind == "human" && p.Credential.Kind == auth.KindBrowser && p.Credential.AuthSessionID != nil
	isCLI := p.Identity.Kind == "human" && p.Credential.Kind == auth.KindCLI
	if !isDashboard && !isCLI {
		return nil, domainerr.New("PERMISSION_DENIED", containerUpgradeOwnerRefusal)
	}
	approvalID, err := approvalHeader(req.Params.VarlatchApproval)
	if err != nil {
		return nil, err
	}
	st, err := o.s.opts.UpgradeRequests.Confirm(ctx, auth.RequesterOf(p), req.UpgradeRequest, approvalID)
	if err != nil {
		return nil, err
	}
	return ok(st.JS()), nil
}

// upgradePlanRoute is upgradeRoute for a plan of several upgrades.
func (o *operations) upgradePlanRoute(ctx context.Context) error {
	if err := o.upgradeRoute(ctx); err != nil {
		return err
	}
	if !o.s.opts.UpgradeRequests.PlansAvailable() {
		return domainerr.NotFound("Upgrade plan")
	}
	return nil
}

// RequestInstallationUpgradePlan is POST /v1/installation/upgrade-plan: a
// human Installation Admin approves several upgrades at once with one passkey
// approval that names each (ADR-0080): on a systemd host, on a dashboard
// session only, as for one upgrade there.
func (o *operations) RequestInstallationUpgradePlan(ctx context.Context, req api.RequestInstallationUpgradePlanRequestObject) (api.RequestInstallationUpgradePlanResponseObject, error) {
	if err := o.upgradePlanRoute(ctx); err != nil {
		return nil, err
	}
	p := principalOf(ctx)
	if !o.s.opts.UpgradeRequests.IsContainerManaged() {
		if _, _, err := dashboardSession(ctx, upgradeOwnerRefusal); err != nil {
			return nil, err
		}
	} else if !upgradePerson(p) {
		return nil, domainerr.New("PERMISSION_DENIED", containerUpgradeOwnerRefusal)
	}
	approvalID, err := approvalHeader(req.Params.VarlatchApproval)
	if err != nil {
		return nil, err
	}
	if err := bodyError(ctx); err != nil {
		return nil, err
	}
	if req.Body == nil {
		return nil, validation("planId: Invalid input: expected string, received undefined")
	}
	st, err := o.s.opts.UpgradeRequests.RequestPlan(ctx, auth.RequesterOf(p), req.Body.PlanId, req.Body.Versions, approvalID,
		req.Body.WithoutOffsiteBackup != nil && *req.Body.WithoutOffsiteBackup)
	if err != nil {
		return nil, err
	}
	return reply{status: http.StatusCreated, body: st.JS()}, nil
}

// CancelInstallationUpgradePlan is POST
// /v1/installation/upgrade-plan/{upgradePlan}/cancel: any Installation Admin.
func (o *operations) CancelInstallationUpgradePlan(ctx context.Context, req api.CancelInstallationUpgradePlanRequestObject) (api.CancelInstallationUpgradePlanResponseObject, error) {
	if err := o.upgradePlanRoute(ctx); err != nil {
		return nil, err
	}
	st, err := o.s.opts.UpgradeRequests.CancelPlan(ctx, auth.RequesterOf(principalOf(ctx)), req.UpgradePlan)
	if err != nil {
		return nil, err
	}
	return ok(st.JS()), nil
}
