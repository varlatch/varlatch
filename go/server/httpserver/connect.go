// SPDX-License-Identifier: AGPL-3.0-or-later

package httpserver

import (
	"context"
	"encoding/base64"
	"net/http"
	"regexp"
	"slices"

	"github.com/varlatch/varlatch/go/server/access"
	"github.com/varlatch/varlatch/go/server/api"
	"github.com/varlatch/varlatch/go/server/auth"
	"github.com/varlatch/varlatch/go/server/domainerr"
	"github.com/varlatch/varlatch/go/server/jsvalue"
	"github.com/varlatch/varlatch/go/server/security"
)

// Connected apps (server/access/connect.go): the calls behind the
// dashboard's /connect page.

const (
	listConnectAppsPattern = "GET /v1/connect-apps"
	connectAppPattern      = "POST /v1/organizations/{org}/projects/{project}/environments/{environment}/connected-apps"
	connectAppRoute        = "/v1/organizations/:org/projects/:project/environments/:environment/connected-apps"
)

func init() {
	readsItself[connectAppPattern] = true
	noStore[connectAppPattern] = true
}

func (r reply) VisitListConnectAppsResponse(w http.ResponseWriter) error { return r.visit(w) }
func (r reply) VisitConnectAppResponse(w http.ResponseWriter) error      { return r.visit(w) }

// connectAppBody leaves the label nothing to pass for anything else with.
var connectAppBody = zStrict{
	{name: "returnTo", schema: zString{min: 1, max: 2048}},
	{name: "label", schema: zString{min: 1, max: 100, pattern: regexp.MustCompile(connectLabel), source: connectLabel}},
	{name: "publicKey", schema: zString{min: 1, max: 4096}},
}

const connectAppRefusal = "Only a person signed in to the dashboard may connect an app; start in the app"

const connectLabel = `^[A-Za-z0-9][A-Za-z0-9 ._/-]*$`

// ListConnectApps is GET /v1/connect-apps: who may ask on the /connect
// page, for a signed-in person.
func (o *operations) ListConnectApps(ctx context.Context, _ api.ListConnectAppsRequestObject) (api.ListConnectAppsResponseObject, error) {
	if principalOf(ctx).Identity.Kind != "human" {
		return nil, domainerr.New("PERMISSION_DENIED", "Only a person connects an app")
	}
	items := make([]any, 0, len(o.s.opts.ConnectApps))
	for _, a := range o.s.opts.ConnectApps {
		items = append(items, jsvalue.Object{{Key: "returnTo", Value: a}})
	}
	return ok(jsvalue.Object{{Key: "items", Value: items}, {Key: "nextCursor", Value: nil}}), nil
}

// ConnectApp is POST …/connected-apps: identity.manage and policy.manage,
// from the dashboard only, then a protected operation that always asks for an approval. 201, never
// cached, with the credential sealed to the app's key.
func (o *operations) ConnectApp(ctx context.Context, _ api.ConnectAppRequestObject) (api.ConnectAppResponseObject, error) {
	p, env, err := o.enterEnvironment(ctx, connectAppRoute, "")
	if err != nil {
		return nil, err
	}
	for _, action := range []string{"identity.manage", "policy.manage"} {
		if err := p.authorize(ctx, action); err != nil {
			return nil, err
		}
	}
	// The answer goes to the caller, and only the dashboard's page takes it to
	// the app the approval names. Anything else that holds a sign-in would get
	// the approval in the app's name and keep the credential.
	if _, _, err := dashboardSession(ctx, connectAppRefusal); err != nil {
		return nil, err
	}
	body, err := parsedBody(ctx, connectAppBody)
	if err != nil {
		return nil, err
	}
	in := access.ConnectInput{ReturnTo: str(body, "returnTo"), Label: str(body, "label"), PublicKey: str(body, "publicKey"),
		Organization: p.org.Slug, Project: p.project.Slug, Environment: env.Name, ProjectID: p.project.ID, EnvironmentID: env.ID}
	if !slices.Contains(o.s.opts.ConnectApps, in.ReturnTo) {
		return nil, &domainerr.Error{Code: "PERMISSION_DENIED", Message: "This server's operator has not allowed this app to ask for access (connect_apps)",
			Details: jsvalue.Object{{Key: "reason", Value: "unknown-app"}}}
	}
	if in.Key, err = access.ConnectKey(in.PublicKey); err != nil {
		return nil, err
	}
	type result struct {
		out     access.Connected
		reports []auth.PendingReport
	}
	res, err := security.WithApproval(ctx, o.s.opts.Auth, auth.RequesterOf(p.p), func() (result, error) {
		out, reports, err := access.ConnectApp(ctx, o.s.opts.Writer, o.s.opts.Auth, p.accessRequest(ctx), p.org.ID, in, o.s.opts.Now)
		return result{out, reports}, err
	})
	if err != nil {
		return nil, p.refused(ctx, err)
	}
	if err := p.orgRequest.written(ctx, res.reports); err != nil {
		return nil, err
	}
	return reply{status: http.StatusCreated, body: jsvalue.Object{
		{Key: "identityId", Value: res.out.IdentityID}, {Key: "credentialId", Value: res.out.CredentialID},
		{Key: "credentialExpiresAt", Value: orNull(res.out.ExpiresAt, iso)},
		{Key: "organization", Value: in.Organization}, {Key: "project", Value: in.Project}, {Key: "environment", Value: in.Environment},
		{Key: "sealed", Value: base64.RawURLEncoding.EncodeToString(res.out.Sealed)},
	}}, nil
}
