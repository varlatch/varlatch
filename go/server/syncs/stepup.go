// SPDX-License-Identifier: AGPL-3.0-or-later

package syncs

import (
	"context"
	"strconv"
	"strings"

	"github.com/varlatch/varlatch/go/server/auth"
	"github.com/varlatch/varlatch/go/server/authz"
	"github.com/varlatch/varlatch/go/server/db/query"
	"github.com/varlatch/varlatch/go/server/jsvalue"
	"github.com/varlatch/varlatch/go/server/security"
	"github.com/varlatch/varlatch/go/server/write"
)

// admin-step-up for Platform Connections (ADR-0054 Decision 5;
// domain/integrationstepup.ts' Connection part). The credential is
// secret-bearing input: the parsed value itself is in the bound body, so
// the keyed hash the intent stores covers it, and the summary says only
// that one is set or replaced. Each binds the query {}.
//
//   - connection.create, token shape: target the Organization; body
//     platform and baseIdentity as canonicalized, name and credential; no
//     version.
//   - connection.replace_credential: target the Connection; body
//     credential; the version the request expects.
//   - connection.delete: target the Connection; no body; the version the
//     server reads, checked again in the job.

// secretSet and secretKept are what the approver reads instead of a
// secret (SECRET_SET, SECRET_KEPT).
const (
	secretSet  = "a new value (not shown)"
	secretKept = "the current value"
)

func plural(n int64, word string) string {
	if n == 1 {
		return "1 " + word
	}
	return strconv.FormatInt(n, 10) + " " + word + "s"
}

func added(field, to string) auth.ApprovalChange { return auth.ApprovalChange{Field: field, To: &to} }

func label(c Connection) string { return security.LabelWithID("connection", c.Name, c.ID) }

// createBinding is connectionCreateBinding.
func createBinding(organizationID, platform, baseIdentity, name, credential string) *auth.Binding {
	org := organizationID
	return &auth.Binding{
		Operation: "connection.create", OrganizationID: &org,
		Target: map[string]string{"organizationId": organizationID},
		Body: jsvalue.Object{{Key: "platform", Value: platform}, {Key: "baseIdentity", Value: baseIdentity},
			{Key: "name", Value: name}, {Key: "credential", Value: credential}},
		Query: map[string]string{},
		Summary: auth.ApprovalSummary{
			Title: "Add connection " + security.Quoted(name) + " on platform " + security.Quoted(platform) +
				" for base identity " + security.Quoted(baseIdentity) + ", with a new credential",
			Changes: []auth.ApprovalChange{
				added("platform", security.Quoted(platform)), added("baseIdentity", security.Quoted(baseIdentity)),
				added("name", security.Quoted(name)), added("credential", secretSet),
			},
		},
	}
}

func liveTargets(ctx context.Context, db query.DBTX, connectionID string) (int64, error) {
	return query.New(db).CountConnectionTargets(ctx, connectionID)
}

// replaceBinding is connectionReplaceCredentialBinding.
func replaceBinding(ctx context.Context, db query.DBTX, organizationID string, c Connection, credential string, expectedVersion int64) (*auth.Binding, error) {
	n, err := liveTargets(ctx, db, c.ID)
	if err != nil {
		return nil, err
	}
	org, version := organizationID, expectedVersion
	from, to := secretKept, secretSet
	return &auth.Binding{
		Operation: "connection.replace_credential", OrganizationID: &org,
		Target:          map[string]string{"connectionId": c.ID},
		Body:            jsvalue.Object{{Key: "credential", Value: credential}},
		Query:           map[string]string{},
		ExpectedVersion: &version,
		Summary: auth.ApprovalSummary{
			Title: "Replace the credential of " + label(c) + " on platform " + security.Quoted(c.Platform) +
				" for base identity " + security.Quoted(c.BaseIdentity) + ". " + plural(n, "Sync Target") + " will push with it",
			Changes: []auth.ApprovalChange{{Field: "credential", From: &from, To: &to}},
		},
	}, nil
}

// deleteBinding is connectionDeleteBinding, at the version the server read.
func deleteBinding(ctx context.Context, db query.DBTX, organizationID string, c Connection) (*auth.Binding, error) {
	n, err := liveTargets(ctx, db, c.ID)
	if err != nil {
		return nil, err
	}
	verb := "are"
	if n == 1 {
		verb = "is"
	}
	org, version := organizationID, c.Version
	return &auth.Binding{
		Operation: "connection.delete", OrganizationID: &org,
		Target:          map[string]string{"connectionId": c.ID},
		Query:           map[string]string{},
		ExpectedVersion: &version,
		Summary:         auth.ApprovalSummary{Title: "Revoke " + label(c) + ". " + plural(n, "Sync Target") + " " + verb + " disabled", Changes: []auth.ApprovalChange{}},
	}, nil
}

// admin-step-up for Sync Targets: where an environment's values go. A
// Connection that was approved once can push to anything its credential
// reaches, so the destination asks for an approval of its own. Go only.
//
//   - sync.target.create: target the environment; body the Project, the
//     Connection, the canonical destination with its options, the mapping,
//     removeOrphans and redeploy; no version.
//   - sync.target.repoint: a patch that names another Connection or
//     another destination: target the Sync Target; body the same fields as
//     the patch leaves them; the version the request expects.
const (
	createTargetOperation  = "sync.target.create"
	repointTargetOperation = "sync.target.repoint"
)

// where is a place as the approver reads it: the platform, the base
// identity, and the destination on it (none for a Convex deployment, which
// the base identity already is), after the name it is known by, if any.
func (p place) where(ctx context.Context, db query.DBTX, organizationID string) (string, error) {
	out := security.Quoted(p.conn.Platform) + " at " + security.Quoted(p.conn.BaseIdentity)
	if p.dest.Key == "" {
		return out, nil
	}
	name, err := destinationName(ctx, db, organizationID, p.canonical)
	return out + ", " + namedDestination(name, security.Quoted(p.dest.Key)), err
}

func rowLabel(c query.AnyConnectionRow) string {
	return security.LabelWithID("connection", c.Name, c.ID)
}

// pushes is what a mapping pushes, every name spelled out.
func pushes(m Mapping) string {
	if m.Wildcard {
		if len(m.Exclude) == 0 {
			return "every value"
		}
		return "every value except " + security.QuotedList(m.Exclude)
	}
	items := make([]string, len(m.Items))
	for i, it := range m.Items {
		items[i] = security.Quoted(it.Name)
		if it.Rename != nil {
			items[i] += " as " + security.Quoted(*it.Rename)
		}
	}
	return security.LabelList(items)
}

func yesNo(v bool) string {
	if v {
		return "yes"
	}
	return "no"
}

// sourceLabel names the environment and Project of scope, both live.
func sourceLabel(ctx context.Context, db query.DBTX, scope write.Scope) (string, error) {
	q := query.New(db)
	project, err := q.LiveProject(ctx, query.LiveProjectParams{OrganizationID: scope.OrganizationID, SlugOrID: scope.ProjectID})
	if err != nil {
		return "", err
	}
	env, err := q.LiveEnvironment(ctx, query.LiveEnvironmentParams{ProjectID: project.ID, NameOrID: scope.EnvironmentIDs[0]})
	if err != nil {
		return "", err
	}
	return security.LabelWithID("environment", env.Name, env.ID) + " of " + security.LabelWithID("project", project.Name, project.ID), nil
}

func targetBody(projectID, environmentID string, to place, m Mapping, removeOrphans, redeploy bool) jsvalue.Object {
	return jsvalue.Object{
		{Key: "projectId", Value: projectID}, {Key: "environmentId", Value: environmentID}, {Key: "connectionId", Value: to.conn.ID},
		{Key: "destination", Value: fieldsJS(to.dest.Fields)}, {Key: "mapping", Value: m.JS()},
		{Key: "removeOrphans", Value: removeOrphans}, {Key: "redeploy", Value: redeploy},
	}
}

// optionChanges are the destination's options (every field that is not the
// destination itself), as the approver reads them.
func optionChanges(to place) []auth.ApprovalChange {
	var out []auth.ApprovalChange
	for _, f := range to.dest.Fields {
		switch f.Key {
		case "repo", "environment", "applicationUuid", "serviceUuid": // in where()
		case "platformExpands", "runtimeOnly", "buildOnly":
			out = append(out, added(f.Key, security.QuotedList(strings.Split(f.Value, ","))))
		default:
			out = append(out, added(f.Key, security.Quoted(f.Value)))
		}
	}
	return out
}

func createTargetBinding(ctx context.Context, db query.DBTX, scope write.Scope, to place, in TargetInput) (*auth.Binding, error) {
	source, err := sourceLabel(ctx, db, scope)
	if err != nil {
		return nil, err
	}
	org, environmentID := scope.OrganizationID, scope.EnvironmentIDs[0]
	there, err := to.where(ctx, db, org)
	if err != nil {
		return nil, err
	}
	return &auth.Binding{
		Operation: createTargetOperation, OrganizationID: &org,
		Target: map[string]string{"environmentId": environmentID},
		Body:   targetBody(scope.ProjectID, environmentID, to, in.Mapping, in.RemoveOrphans, in.Redeploy),
		Query:  map[string]string{},
		Summary: auth.ApprovalSummary{
			Title: "Push the values of " + source + " to " + there + ", through " + rowLabel(to.conn) + ", now and after every change",
			Changes: append([]auth.ApprovalChange{
				added("destination", there), added("connection", rowLabel(to.conn)), added("mapping", pushes(in.Mapping)),
				added("removeOrphans", yesNo(in.RemoveOrphans)), added("redeploy", yesNo(in.Redeploy)),
			}, optionChanges(to)...),
		},
	}, nil
}

func repointTargetBinding(ctx context.Context, db query.DBTX, scope write.Scope, to patched) (*auth.Binding, error) {
	source, err := sourceLabel(ctx, db, scope)
	if err != nil {
		return nil, err
	}
	old, err := query.New(db).AnyConnection(ctx, query.AnyConnectionParams{ID: to.current.ConnectionID, OrganizationID: scope.OrganizationID})
	if err != nil {
		return nil, err
	}
	// What it points at now, as stored; one this server cannot read is
	// said to be unreadable, never guessed.
	from := "a stored destination this server cannot read"
	if raw, err := StoredDestination(to.current.Destination); err == nil {
		if was, err := placeOf(old, raw); err == nil {
			if from, err = was.where(ctx, db, scope.OrganizationID); err != nil {
				return nil, err
			}
		}
	}
	there, err := to.where(ctx, db, scope.OrganizationID)
	if err != nil {
		return nil, err
	}
	change := func(field, from, to string) auth.ApprovalChange {
		return auth.ApprovalChange{Field: field, From: &from, To: &to}
	}
	changes := []auth.ApprovalChange{}
	if to.changed {
		changes = append(changes, change("destination", from, there))
	}
	if to.repointed {
		changes = append(changes, change("connection", rowLabel(old), rowLabel(to.conn)))
	}
	mapping := "a mapping this server cannot read"
	if !to.prevUnknown {
		mapping = pushes(to.prev)
	}
	changes = append(changes, change("mapping", mapping, pushes(to.mapping)))
	// Said when on, since it then acts on the new place, and when changed.
	if to.removeOrphans || to.current.RemoveOrphans {
		changes = append(changes, change("removeOrphans", yesNo(to.current.RemoveOrphans), yesNo(to.removeOrphans)))
	}
	if to.redeploy || to.current.Redeploy {
		changes = append(changes, change("redeploy", yesNo(to.current.Redeploy), yesNo(to.redeploy)))
	}
	org, version := scope.OrganizationID, to.current.Version
	title := "Push the values of " + source + " to " + there + " instead of " + from
	if !to.changed {
		title = "Push the values of " + source + " to " + there + " through " + rowLabel(to.conn) + " instead of " + rowLabel(old)
	}
	return &auth.Binding{
		Operation: repointTargetOperation, OrganizationID: &org,
		Target:          map[string]string{"targetId": to.current.ID},
		Body:            targetBody(scope.ProjectID, scope.EnvironmentIDs[0], to.place, to.mapping, to.removeOrphans, to.redeploy),
		Query:           map[string]string{},
		ExpectedVersion: &version,
		Summary:         auth.ApprovalSummary{Title: title, Changes: append(changes, optionChanges(to.place)...)},
	}, nil
}

// grantIn rechecks, once an approval was consumed, what the route checked
// before the job: config.sync.manage on the environment and the disclosure
// gate of the mapping (ADR-0031 §2), so whoever lost either while the
// approval waited changes nothing. A denial's event is recorded after the
// job.
func grantIn(req Request, organizationID, projectID, environmentID string, mapping func() Mapping) func(ctx context.Context, tx query.DBTX) error {
	return func(ctx context.Context, tx query.DBTX) error {
		resource, sensitive, err := environmentResource(ctx, tx, organizationID, projectID, environmentID)
		if err != nil {
			return err
		}
		for i, action := range append([]string{"config.sync.manage"}, RequiredDisclosureActions(mapping(), sensitive)...) {
			d, err := authz.Decide(ctx, tx, authzPrincipal(req.Principal), action, resource, authz.Options{HideExistence: i == 0, RequestID: req.RequestID})
			if err != nil {
				return err
			}
			if !d.Allowed {
				if d.DenialEvent != nil {
					return &security.DeferredDenial{Err: d.Err, Event: *d.DenialEvent}
				}
				return d.Err
			}
		}
		return nil
	}
}
