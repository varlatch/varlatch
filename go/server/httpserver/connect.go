// SPDX-License-Identifier: AGPL-3.0-or-later

package httpserver

import (
	"context"
	"encoding/base64"
	"errors"
	"net/http"
	"regexp"
	"slices"
	"strings"

	"github.com/varlatch/varlatch/go/server/access"
	"github.com/varlatch/varlatch/go/server/api"
	"github.com/varlatch/varlatch/go/server/auth"
	"github.com/varlatch/varlatch/go/server/domainerr"
	"github.com/varlatch/varlatch/go/server/environments"
	"github.com/varlatch/varlatch/go/server/jsvalue"
	"github.com/varlatch/varlatch/go/server/security"
)

// Connected apps (server/access/connect.go): the calls behind the
// dashboard's /connect page.

const (
	listConnectAppsPattern = "GET /v1/connect-apps"
	connectAppPattern      = "POST /v1/organizations/{org}/projects/{project}/environments/{environment}/connected-apps"
	connectTokensPattern   = "POST /v1/organizations/{org}/projects/{project}/connected-apps"
	connectTokensRoute     = "/v1/organizations/:org/projects/:project/connected-apps"
	connectAppRoute        = "/v1/organizations/:org/projects/:project/environments/:environment/connected-apps"
)

func init() {
	for _, p := range []string{connectAppPattern, connectTokensPattern} {
		readsItself[p] = true
		noStore[p] = true
	}
}

func (r reply) VisitListConnectAppsResponse(w http.ResponseWriter) error { return r.visit(w) }
func (r reply) VisitConnectAppResponse(w http.ResponseWriter) error      { return r.visit(w) }
func (r reply) VisitConnectAppWithTokensResponse(w http.ResponseWriter) error {
	return r.visit(w)
}

// connectAppBody leaves the label nothing to pass for anything else with.
var connectAppBody = zStrict{
	{name: "returnTo", schema: zString{min: 1, max: 2048}},
	{name: "label", schema: zString{min: 1, max: 100, pattern: regexp.MustCompile(connectLabel), source: connectLabel}},
	{name: "publicKey", schema: zString{min: 1, max: 4096}},
	{name: "entryLinks", schema: zBool{}, optional: true},
}

// connectSignIn is whose tokens sign in as one of the identities.
var connectSignIn = zStrict{
	{name: "issuer", schema: zString{min: 1, max: 2000}},
	{name: "subject", schema: zString{min: 1, max: 500}},
	{name: "claims", schema: zRecord{value: zString{max: 500}}, optional: true},
}

var connectTokensBody = zStrict{
	{name: "returnTo", schema: zString{min: 1, max: 2048}},
	{name: "label", schema: zString{min: 1, max: 100, pattern: regexp.MustCompile(connectLabel), source: connectLabel}},
	{name: "app", schema: connectSignIn},
	{name: "entryLinks", schema: zBool{}, optional: true},
	{name: "uses", schema: zArray{min: 1, max: 5, element: zStrict{
		{name: "environment", schema: zString{min: 1, max: 200}},
		{name: "machines", schema: connectSignIn},
		{name: "runIdClaim", schema: zString{min: 1, max: 200}},
	}}},
}

const connectAppRefusal = "Only a person signed in to the dashboard may connect an app; start in the app"

const connectLabel = `^[A-Za-z0-9][A-Za-z0-9 ._/-]*$`

// mayAsk refuses an app the operator didn't name.
func (s *Server) mayAsk(returnTo string) error {
	if slices.Contains(s.opts.ConnectApps, returnTo) {
		return nil
	}
	return &domainerr.Error{Code: "PERMISSION_DENIED", Message: "This server's operator has not allowed this app to ask for access (connect_apps)",
		Details: jsvalue.Object{{Key: "reason", Value: "unknown-app"}}}
}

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
	in := access.ConnectInput{ReturnTo: str(body, "returnTo"), Label: str(body, "label"), PublicKey: str(body, "publicKey"), EntryLinks: boolean(body, "entryLinks"),
		Organization: p.org.Slug, Project: p.project.Slug, Environment: env.Name, ProjectID: p.project.ID, EnvironmentID: env.ID}
	if err := o.s.mayAsk(in.ReturnTo); err != nil {
		return nil, err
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

func signInOf(o jsvalue.Object, name string) access.ConnectSignIn {
	v, _ := o.Get(name)
	s, _ := v.(jsvalue.Object)
	c, _ := s.Get("claims")
	claims, _ := c.(jsvalue.Object)
	return access.ConnectSignIn{Issuer: str(s, "issuer"), Subject: str(s, "subject"), Claims: claims}
}

// ConnectAppWithTokens is POST …/projects/{project}/connected-apps:
// ConnectApp's rights and approval, for an app that signs in with its own
// OIDC tokens. 201, never cached, and no credential in it.
func (o *operations) ConnectAppWithTokens(ctx context.Context, _ api.ConnectAppWithTokensRequestObject) (api.ConnectAppWithTokensResponseObject, error) {
	p, err := o.enterProject(ctx, connectTokensRoute, "")
	if err != nil {
		return nil, err
	}
	for _, action := range []string{"identity.manage", "policy.manage"} {
		if err := p.authorize(ctx, action); err != nil {
			return nil, err
		}
	}
	// As ConnectApp: the approval names the app, and only the dashboard's
	// page takes the answer there.
	if _, _, err := dashboardSession(ctx, connectAppRefusal); err != nil {
		return nil, err
	}
	body, err := parsedBody(ctx, connectTokensBody)
	if err != nil {
		return nil, err
	}
	in := access.ConnectTokensInput{ReturnTo: str(body, "returnTo"), Label: str(body, "label"), Organization: p.org.Slug, Project: p.project.Slug, ProjectID: p.project.ID,
		App: signInOf(body, "app"), EntryLinks: boolean(body, "entryLinks")}
	if err := o.s.mayAsk(in.ReturnTo); err != nil {
		return nil, err
	}
	if o.s.opts.PublicURL == nil {
		return nil, errors.New("httpserver: connect_apps needs public_url")
	}
	in.Audience = strings.TrimRight(o.s.opts.PublicURL.String(), "/") + "/organizations/" + p.org.Slug
	uses, _ := body.Get("uses")
	for _, u := range uses.([]any) {
		u := u.(jsvalue.Object)
		env, err := environments.Get(ctx, o.s.opts.Auth.Store().Reader(), p.project.ID, str(u, "environment"))
		if err != nil {
			return nil, err
		}
		in.Uses = append(in.Uses, access.ConnectUse{Environment: env.Name, EnvironmentID: env.ID, Machines: signInOf(u, "machines"), RunIDClaim: str(u, "runIdClaim")})
	}
	type result struct {
		out     access.ConnectedTokens
		reports []auth.PendingReport
	}
	res, err := security.WithApproval(ctx, o.s.opts.Auth, auth.RequesterOf(p.p), func() (result, error) {
		out, reports, err := access.ConnectAppWithTokens(ctx, o.s.opts.Writer, o.s.opts.Auth, o.s.opts.Outbound, p.accessRequest(ctx), p.org.ID, in, o.s.opts.Now)
		return result{out, reports}, err
	})
	if err != nil {
		return nil, p.refused(ctx, err)
	}
	if err := p.orgRequest.written(ctx, res.reports); err != nil {
		return nil, err
	}
	made := make([]any, len(res.out.Uses))
	for i, u := range res.out.Uses {
		made[i] = jsvalue.Object{{Key: "environment", Value: u.Environment}, {Key: "brokerIdentityId", Value: u.BrokerIdentityID}, {Key: "agentIdentityId", Value: u.AgentIdentityID}}
	}
	return reply{status: http.StatusCreated, body: jsvalue.Object{
		{Key: "organization", Value: in.Organization}, {Key: "project", Value: in.Project}, {Key: "audience", Value: in.Audience},
		{Key: "identityId", Value: res.out.IdentityID}, {Key: "connection", Value: res.out.Connection}, {Key: "uses", Value: made},
	}}, nil
}
