// SPDX-License-Identifier: AGPL-3.0-or-later

package access

import (
	"context"
	"crypto/hpke"
	"database/sql"
	"encoding/base64"
	"fmt"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/varlatch/varlatch/go/lib/storage"
	"github.com/varlatch/varlatch/go/server/audit"
	"github.com/varlatch/varlatch/go/server/auth"
	"github.com/varlatch/varlatch/go/server/db/query"
	"github.com/varlatch/varlatch/go/server/domainerr"
	"github.com/varlatch/varlatch/go/server/identities"
	"github.com/varlatch/varlatch/go/server/ids"
	"github.com/varlatch/varlatch/go/server/jsvalue"
	"github.com/varlatch/varlatch/go/server/security"
	"github.com/varlatch/varlatch/go/server/write"
)

// Connected apps: a program that needs one environment's values, such as a
// deployment platform, sends a person to the dashboard's /connect page
// instead of asking them to make a machine identity, a Grant and a
// credential and to carry its token over. One approval makes all three.
//
//   - Only a program the server's operator named by its exact return address
//     (connect_apps) can ask, so a link somebody else sent gets nobody's
//     access.
//   - The approval is always asked for, whatever the Organization's
//     controls, and is bound to the program, its key and the environment.
//   - The credential is answered only sealed to that key, so neither the
//     person's browser nor a log on the way sees it.

// connectActions are all a connected app may do: read everything there. What
// isn't secret too, or a Secret that refers to it arrives with the reference
// still in it.
var connectActions = []string{"config.metadata.read", "config.value.read", "secret.reveal"}

// actions are what this app gets: connectActions, and with EntryLinks the
// right to send members to the entry page, where they enter a value.
func (in ConnectInput) actions() []string {
	if in.EntryLinks {
		return append(slices.Clone(connectActions), entryLinkAction)
	}
	return slices.Clone(connectActions)
}

// ConnectInfo is what a sealed credential is bound to (HPKE's info): the
// app opens it with the names it was told, so an answer meant for another
// place does not open.
func ConnectInfo(returnTo, organization, project, environment string) []byte {
	return []byte(strings.Join([]string{"varlatch-connect-v1", returnTo, organization, project, environment}, "\n"))
}

// ConnectKey reads an app's public key: base64url without padding, of
// HPKE's MLKEM768-X25519, which stays closed to a later quantum computer.
func ConnectKey(encoded string) (hpke.PublicKey, error) {
	raw, err := base64.RawURLEncoding.Strict().DecodeString(encoded)
	if err == nil {
		var k hpke.PublicKey
		if k, err = hpke.MLKEM768X25519().NewPublicKey(raw); err == nil {
			return k, nil
		}
	}
	return nil, domainerr.New("VALIDATION_FAILED", "publicKey: not an MLKEM768-X25519 public key in base64url")
}

// ConnectInput is a connected app's request.
type ConnectInput struct {
	// ReturnTo is one of connect_apps' addresses; the caller checked it.
	ReturnTo string
	// Label is the app's own words for what the values are for.
	Label string
	// PublicKey is as sent; Key is what it says.
	PublicKey string
	Key       hpke.PublicKey
	// EntryLinks lets the app ask members to enter values.
	EntryLinks bool

	Organization, Project, Environment string // slugs, slug and name
	ProjectID, EnvironmentID           string
}

// Connected is what ConnectApp answers.
type Connected struct {
	IdentityID, CredentialID string
	ExpiresAt                *int64
	Sealed                   []byte
}

// host is how people know the app.
func (in ConnectInput) host() string {
	u, err := url.Parse(in.ReturnTo)
	if err != nil {
		return in.ReturnTo
	}
	return u.Host
}

func (in ConnectInput) binding(organizationID string, effective *int64) *auth.Binding {
	expires := "never, until you end it"
	var ttl any
	if effective != nil {
		ttl, expires = *effective, "after "+identities.DurationWords(*effective)+" (the organization's default)"
	}
	may := "read the names and values there, and in environments derived from it. It can't change anything"
	if in.EntryLinks {
		may += ", but it can send members to a page here where they enter or change a value"
	}
	return binding("identity.create", organizationID, map[string]string{"organizationId": organizationID, "environmentId": in.EnvironmentID},
		jsvalue.Object{
			{Key: "connectedApp", Value: in.ReturnTo}, {Key: "label", Value: in.Label}, {Key: "publicKey", Value: in.PublicKey},
			{Key: "actions", Value: stringsJS(in.actions())}, {Key: "effectiveTtlSeconds", Value: ttl},
		}, nil, auth.ApprovalSummary{
			Title: fmt.Sprintf("Let %s read every value of %s in project %s", in.host(), security.Quoted(in.Environment), security.Quoted(in.Project)),
			Changes: []auth.ApprovalChange{
				added("connectedApp", in.ReturnTo),
				added("appSays", in.Label),
				added("environment", in.Organization+"/"+in.Project+"/"+in.Environment),
				added("access", may),
				added("credentialExpiry", expires),
			},
		})
}

// mayAskForChanges marks a machine as the one of the app at returnTo, whose
// approval said that it can ask members to change values.
func mayAskForChanges(ctx context.Context, tx *storage.Tx, identityID, returnTo string) error {
	return query.New(tx).SetIdentityConnectedApp(ctx, query.SetIdentityConnectedAppParams{ID: identityID, ConnectedApp: sql.NullString{String: returnTo, Valid: true}})
}

// ConnectApp is POST …/environments/{environment}/connected-apps: a
// service identity with one Grant on the environment and one credential,
// made together after the person's approval.
func ConnectApp(ctx context.Context, w *write.Writer, approvals *auth.Service, req Request, organizationID string, in ConnectInput, now func() time.Time) (Connected, []auth.PendingReport, error) {
	r := req.security(approvals)
	actor := req.Principal.Identity.ID
	var out Connected
	var reports []auth.PendingReport
	err := w.Job(ctx, r.Gates(organizationID), func(ctx context.Context, tx *storage.Tx) error {
		p, err := security.Prepare(ctx, tx, r, security.Protected{
			Scope:                 write.Scope{OrganizationID: organizationID, ProjectID: in.ProjectID, EnvironmentIDs: []string{in.EnvironmentID}},
			ScopeBeforeCheckpoint: true,
			AlwaysApprove:         true,
			Checks: []security.Check{
				{Control: security.AdminStepUp, Operation: "identity.create"},
				{Control: security.CredentialLifetime, Operation: "identity.create"},
			},
			Binding: func(_ context.Context, _ query.DBTX, effective *int64) (*auth.Binding, error) {
				return in.binding(organizationID, effective), nil
			},
			AuthorizeIn: manageIn(req.Principal, organizationID, req.RequestID, "identity.manage", "policy.manage"),
		}, now)
		if err != nil {
			return err
		}
		reports = p.Access
		at := now().UnixMicro()
		name := in.host() + ": " + in.Label
		identityID, grantID := ids.New(ids.Identity), ids.New(ids.Grant)
		if err := query.New(tx).InsertMachineIdentity(ctx, query.InsertMachineIdentityParams{
			ID: identityID, Kind: "service", Name: name, OrganizationID: sql.NullString{String: organizationID, Valid: true}, CreatedAt: at,
		}); err != nil {
			return err
		}
		if in.EntryLinks {
			if err := mayAskForChanges(ctx, tx, identityID, in.ReturnTo); err != nil {
				return err
			}
		}
		d := Declaration{SubjectIdentityID: &identityID, Actions: in.actions(), Scope: jsvalue.Object{
			{Key: "kind", Value: "environments"}, {Key: "projectId", Value: in.ProjectID},
			{Key: "selector", Value: jsvalue.Object{{Key: "kind", Value: "environments"}, {Key: "environmentIds", Value: []any{in.EnvironmentID}}}},
		}}
		if err := insertGrant(ctx, tx, grantID, organizationID, actor, d, at); err != nil {
			return err
		}
		if err := p.Count(ctx, tx); err != nil {
			return err
		}
		app := jsvalue.Object{{Key: "connectedApp", Value: in.ReturnTo}}
		action := "identity.manage"
		if _, err := audit.Record(ctx, tx, audit.Event{
			Type: "identity.created", Decision: audit.Info, ActorIdentityID: &actor, OrganizationID: &organizationID,
			Action: &action, Resource: jsvalue.Object{{Key: "identityId", Value: identityID}},
			Metadata: slices.Concat(jsvalue.Object{{Key: "kind", Value: "service"}}, app, security.ApprovalMetadata(p.Approval)),
		}); err != nil {
			return err
		}
		if _, err := audit.Record(ctx, tx, createdEvent(actor, organizationID, grantID, d, slices.Clone(app), p.Approval)); err != nil {
			return err
		}
		out = Connected{IdentityID: identityID}
		if p.EffectiveTTL != nil {
			expires := at + *p.EffectiveTTL*1_000_000
			out.ExpiresAt = &expires
		}
		if p.TTLDefaulted {
			app = append(app, jsvalue.Member{Key: "lifetimeDefaulted", Value: true})
		}
		credential := name + " credential"
		issued, err := auth.IssueCredential(ctx, tx, at, auth.Issue{
			IdentityID: identityID, Kind: "service", Name: &credential, ExpiresAt: out.ExpiresAt, ActorIdentityID: &actor,
			OrganizationID: &organizationID, Metadata: append(app, security.ApprovalMetadata(p.Approval)...),
		})
		if err != nil {
			return err
		}
		out.CredentialID = issued.CredentialID
		out.Sealed, err = hpke.Seal(in.Key, hpke.HKDFSHA256(), hpke.AES256GCM(), ConnectInfo(in.ReturnTo, in.Organization, in.Project, in.Environment), []byte(issued.Token))
		return err
	})
	if err != nil {
		return Connected{}, nil, err
	}
	return out, reports, nil
}
