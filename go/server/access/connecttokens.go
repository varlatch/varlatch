// SPDX-License-Identifier: AGPL-3.0-or-later

package access

import (
	"context"
	"database/sql"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/varlatch/varlatch/go/lib/storage"
	"github.com/varlatch/varlatch/go/lib/whatwg"
	"github.com/varlatch/varlatch/go/server/audit"
	"github.com/varlatch/varlatch/go/server/auth"
	"github.com/varlatch/varlatch/go/server/db/query"
	"github.com/varlatch/varlatch/go/server/domainerr"
	"github.com/varlatch/varlatch/go/server/identities"
	"github.com/varlatch/varlatch/go/server/ids"
	"github.com/varlatch/varlatch/go/server/jsvalue"
	"github.com/varlatch/varlatch/go/server/oidc/limits"
	"github.com/varlatch/varlatch/go/server/outbound"
	"github.com/varlatch/varlatch/go/server/security"
	"github.com/varlatch/varlatch/go/server/write"
)

// Connected apps that sign in with their own tokens: a program that signs
// OIDC tokens, for itself and for the machines it runs jobs on, needs no
// credential of Varlatch's. One approval makes what an admin would
// otherwise make by hand (docs/reference/ci-and-machines.md, ADR-0060): an
// identity for the app, which issues Capabilities and reads no value, and
// for each environment a Broker for its machines and an Agent whose
// secret.use the uses are checked against.
//
//   - Nothing is handed over, so there is nothing to keep or to steal on the
//     way. What the app gets is names of identities.
//   - The issuers are at the app's own address, the one the operator named:
//     whoever made the link can't have their own tokens let in.
//   - The app may serve many customers with one issuer, and anybody can send
//     somebody else a link with their own subject in it. So every binding
//     also requires ConnectionClaim, a value made here and answered only to
//     the app, by way of the person's browser (and readable to who manages
//     identities here). The app puts it in its tokens
//     once it knows that this person started the request; without it nothing
//     that was made can be used.

// ConnectionClaim is the claim a connected app's tokens carry.
const ConnectionClaim = "varlatch_connection"

// issueActions are all that the app itself may do; useActions all that is
// allowed in its jobs' name.
var (
	issueActions = []string{"capability.issue", "config.metadata.read"}
	useActions   = []string{"secret.use"}
)

// entryLinkAction is added when the app asked to let people enter values.
const entryLinkAction = "entry-link.create"

// ConnectSignIn is whose tokens sign in as one identity.
type ConnectSignIn struct {
	Issuer, Subject string
	// Claims are what the tokens carry besides, exactly; nil for none.
	Claims jsvalue.Object
}

// ConnectUse is one environment whose secrets the app's machines use.
type ConnectUse struct {
	Environment, EnvironmentID string
	Machines                   ConnectSignIn
	// RunIDClaim names the claim with the run a machine's token is for.
	RunIDClaim string
}

// ConnectTokensInput is such an app's request.
type ConnectTokensInput struct {
	// ReturnTo is one of connect_apps' addresses; the caller checked it.
	ReturnTo, Label       string
	Organization, Project string // slugs
	ProjectID             string
	// Audience is what the tokens are for: this Organization, here.
	Audience string
	App      ConnectSignIn
	// EntryLinks lets the app ask members to enter values.
	EntryLinks bool
	Uses       []ConnectUse
}

// ConnectedUse is what was made for one environment.
type ConnectedUse struct{ Environment, BrokerIdentityID, AgentIdentityID string }

// ConnectedTokens is what ConnectAppWithTokens answers.
type ConnectedTokens struct {
	IdentityID, Connection string
	Uses                   []ConnectedUse
}

func (in ConnectTokensInput) host() string { return ConnectInput{ReturnTo: in.ReturnTo}.host() }

func (in ConnectTokensInput) appActions() []string {
	if in.EntryLinks {
		return append(slices.Clone(issueActions), entryLinkAction)
	}
	return issueActions
}

// check refuses what is wider than an app needs, before anything is held.
func (in ConnectTokensInput) check() error {
	invalid := func(msg string) error { return domainerr.New("VALIDATION_FAILED", msg) }
	app, ok := whatwg.ParseURL(in.ReturnTo)
	if !ok {
		return invalid("returnTo: not an address")
	}
	signIn := func(at string, s ConnectSignIn) error {
		u, ok := whatwg.ParseURL(s.Issuer)
		if !ok || u.Protocol != "https:" || u.Search != "" || u.Hash != "" {
			return invalid(at + ".issuer: must be a plain https URL")
		}
		// User info too: it is in no origin, and makes an address look like another's.
		if u.Protocol != app.Protocol || u.Host != app.Host || u.Username != "" || u.Password != "" {
			return invalid(at + ".issuer: must be at the app's own address, " + app.Protocol + "//" + app.Host)
		}
		if err := limits.CheckClaims(s.Claims); err != nil {
			return err
		}
		if _, ok := s.Claims.Get(ConnectionClaim); ok {
			return invalid(at + ".claims: " + ConnectionClaim + " is Varlatch's to choose")
		}
		return nil
	}
	if err := signIn("app", in.App); err != nil {
		return err
	}
	if strings.HasSuffix(in.App.Subject, "*") {
		return invalid("app.subject: must be one exact subject")
	}
	seen := map[string]bool{}
	for i, u := range in.Uses {
		at := fmt.Sprintf("uses.%d.machines", i)
		if err := signIn(at, u.Machines); err != nil {
			return err
		}
		if u.Machines.Subject == "*" {
			return invalid(at + ".subject: must be a subject, or the beginning of one")
		}
		// A token that two bindings match signs in as neither.
		if overlap(in.App, u.Machines) {
			return invalid(at + ": a token could be both the app's and a machine's; give them another subject or claim")
		}
		for j, other := range in.Uses[:i] {
			if overlap(other.Machines, u.Machines) {
				return invalid(fmt.Sprintf("%s: a token could match uses.%d too; give each a claim or subject with its own value", at, j))
			}
		}
		if seen[u.EnvironmentID] {
			return invalid(fmt.Sprintf("uses.%d.environment: is there twice", i))
		}
		seen[u.EnvironmentID] = true
	}
	return nil
}

// overlap reports whether one token could match both.
func overlap(a, b ConnectSignIn) bool {
	if a.Issuer != b.Issuer {
		return false
	}
	for _, c := range a.Claims {
		if v, ok := b.Claims.Get(c.Key); ok && v != c.Value {
			return false
		}
	}
	pa, anyA := strings.CutSuffix(a.Subject, "*")
	pb, anyB := strings.CutSuffix(b.Subject, "*")
	switch {
	case anyA && anyB:
		return strings.HasPrefix(pa, pb) || strings.HasPrefix(pb, pa)
	case anyA:
		return strings.HasPrefix(b.Subject, pa)
	case anyB:
		return strings.HasPrefix(a.Subject, pb)
	}
	return a.Subject == b.Subject
}

func (s ConnectSignIn) js() jsvalue.Object {
	claims := s.Claims
	if claims == nil {
		claims = jsvalue.Object{}
	}
	return jsvalue.Object{{Key: "issuer", Value: s.Issuer}, {Key: "subject", Value: s.Subject}, {Key: "claims", Value: claims}}
}

func (s ConnectSignIn) words() string {
	out := "tokens of " + security.Quoted(s.Issuer) + " with subject " + security.Quoted(s.Subject)
	if len(s.Claims) > 0 {
		m := map[string]string{}
		for _, c := range s.Claims {
			m[c.Key], _ = c.Value.(string)
		}
		out += " and claims " + security.QuotedMap(m)
	}
	return out
}

func (in ConnectTokensInput) binding(organizationID string) *auth.Binding {
	may := "list the names, and let its machines use every secret, there and in environments derived from it, which gives the machines the values. It can't change anything"
	if in.EntryLinks {
		may += ", but it can send members to a page here where they enter or change a value"
	}
	names := make([]string, len(in.Uses))
	places := make([]string, len(in.Uses))
	uses := make([]any, len(in.Uses))
	changes := []auth.ApprovalChange{added("connectedApp", in.ReturnTo), added("appSays", in.Label)}
	for i, u := range in.Uses {
		names[i], places[i] = security.Quoted(u.Environment), in.Organization+"/"+in.Project+"/"+u.Environment
		uses[i] = jsvalue.Object{{Key: "environmentId", Value: u.EnvironmentID}, {Key: "machines", Value: u.Machines.js()}, {Key: "runIdClaim", Value: u.RunIDClaim}}
	}
	changes = append(changes, added("environment", strings.Join(places, ", ")), added("access", may), added("appSignIn", in.App.words()))
	for _, u := range in.Uses {
		changes = append(changes, added("machinesSignIn", u.Environment+": "+u.Machines.words()+", each for the run in claim "+security.Quoted(u.RunIDClaim)))
	}
	return binding("identity.create", organizationID, map[string]string{"organizationId": organizationID, "projectId": in.ProjectID},
		jsvalue.Object{
			{Key: "connectedApp", Value: in.ReturnTo}, {Key: "label", Value: in.Label}, {Key: "audience", Value: in.Audience}, {Key: "app", Value: in.App.js()},
			{Key: "actions", Value: stringsJS(in.appActions())}, {Key: "uses", Value: uses},
		}, nil, auth.ApprovalSummary{
			Title:   fmt.Sprintf("Let %s use the secrets of %s in project %s", in.host(), strings.Join(names, ", "), security.Quoted(in.Project)),
			Changes: changes,
		})
}

// ConnectAppWithTokens is POST …/projects/{project}/connected-apps: the
// identities, Grants and OIDC bindings of an app that signs in with its own
// tokens, made together after the person's approval. No credential.
func ConnectAppWithTokens(ctx context.Context, w *write.Writer, approvals *auth.Service, policy *outbound.Policy, req Request, organizationID string,
	in ConnectTokensInput, now func() time.Time) (ConnectedTokens, []auth.PendingReport, error) {
	if err := in.check(); err != nil {
		return ConnectedTokens{}, nil, err
	}
	r := req.security(approvals)
	actor := req.Principal.Identity.ID
	issuers := []string{in.App.Issuer}
	environments := make([]string, len(in.Uses))
	for i, u := range in.Uses {
		environments[i] = u.EnvironmentID
		if !slices.Contains(issuers, u.Machines.Issuer) {
			issuers = append(issuers, u.Machines.Issuer)
		}
	}
	for _, issuer := range issuers {
		if err := identities.CheckIssuer(ctx, w, policy, organizationID, actor, jsvalue.Object{{Key: "projectId", Value: in.ProjectID}}, issuer); err != nil {
			return ConnectedTokens{}, nil, err
		}
	}
	var out ConnectedTokens
	var reports []auth.PendingReport
	err := w.Job(ctx, r.Gates(organizationID), func(ctx context.Context, tx *storage.Tx) error {
		p, err := security.Prepare(ctx, tx, r, security.Protected{
			Scope:                 write.Scope{OrganizationID: organizationID, ProjectID: in.ProjectID, EnvironmentIDs: environments},
			ScopeBeforeCheckpoint: true,
			AlwaysApprove:         true,
			Checks:                []security.Check{{Control: security.AdminStepUp, Operation: "identity.create"}},
			Binding: func(context.Context, query.DBTX, *int64) (*auth.Binding, error) {
				return in.binding(organizationID), nil
			},
			AuthorizeIn: manageIn(req.Principal, organizationID, req.RequestID, "identity.manage", "policy.manage"),
		}, now)
		if err != nil {
			return err
		}
		reports = p.Access
		if err := p.Count(ctx, tx); err != nil {
			return err
		}
		at := now().UnixMicro()
		made := func() jsvalue.Object {
			return append(jsvalue.Object{{Key: "connectedApp", Value: in.ReturnTo}}, security.ApprovalMetadata(p.Approval)...)
		}
		machine := func(kind, name string) (string, error) {
			id, action := ids.New(ids.Identity), "identity.manage"
			if err := query.New(tx).InsertMachineIdentity(ctx, query.InsertMachineIdentityParams{
				ID: id, Kind: kind, Name: name, OrganizationID: sql.NullString{String: organizationID, Valid: true}, CreatedAt: at,
			}); err != nil {
				return "", err
			}
			_, err := audit.Record(ctx, tx, audit.Event{
				Type: "identity.created", Decision: audit.Info, ActorIdentityID: &actor, OrganizationID: &organizationID,
				Action: &action, Resource: jsvalue.Object{{Key: "identityId", Value: id}}, Metadata: append(jsvalue.Object{{Key: "kind", Value: kind}}, made()...),
			})
			return id, err
		}
		grant := func(identityID string, actions, environmentIDs []string) error {
			id := ids.New(ids.Grant)
			d := Declaration{SubjectIdentityID: &identityID, Actions: slices.Clone(actions), Scope: jsvalue.Object{
				{Key: "kind", Value: "environments"}, {Key: "projectId", Value: in.ProjectID},
				{Key: "selector", Value: jsvalue.Object{{Key: "kind", Value: "environments"}, {Key: "environmentIds", Value: stringsJS(environmentIDs)}}},
			}}
			if err := insertGrant(ctx, tx, id, organizationID, actor, d, at); err != nil {
				return err
			}
			_, err := audit.Record(ctx, tx, createdEvent(actor, organizationID, id, d, jsvalue.Object{{Key: "connectedApp", Value: in.ReturnTo}}, p.Approval))
			return err
		}
		out = ConnectedTokens{Connection: ids.New("con")}
		bind := func(identityID string, s ConnectSignIn, l limits.Limits) error {
			_, err := identities.InsertOIDCBinding(ctx, tx, organizationID, identityID, actor, identities.OIDCBindingInput{
				Issuer: s.Issuer, Audience: in.Audience, Subject: s.Subject, Limits: l,
				Claims: append(slices.Clone(s.Claims), jsvalue.Member{Key: ConnectionClaim, Value: out.Connection}),
			}, made(), at)
			return err
		}
		name := in.host() + ": " + in.Label
		if out.IdentityID, err = machine("ci", name); err != nil {
			return err
		}
		if in.EntryLinks {
			if err := mayAskForChanges(ctx, tx, out.IdentityID, in.ReturnTo); err != nil {
				return err
			}
		}
		if err := grant(out.IdentityID, in.appActions(), environments); err != nil {
			return err
		}
		if err := bind(out.IdentityID, in.App, limits.Limits{SingleExchange: true}); err != nil {
			return err
		}
		for _, u := range in.Uses {
			made := ConnectedUse{Environment: u.Environment}
			if made.BrokerIdentityID, err = machine("broker", name+", machines of "+u.Environment); err != nil {
				return err
			}
			if err := bind(made.BrokerIdentityID, u.Machines, limits.Limits{ExerciseOnly: true, RunIDClaim: u.RunIDClaim, SingleExchange: true}); err != nil {
				return err
			}
			if made.AgentIdentityID, err = machine("agent", name+", uses in "+u.Environment); err != nil {
				return err
			}
			if err := grant(made.AgentIdentityID, useActions, []string{u.EnvironmentID}); err != nil {
				return err
			}
			out.Uses = append(out.Uses, made)
		}
		return nil
	})
	if err != nil {
		return ConnectedTokens{}, nil, err
	}
	return out, reports, nil
}
