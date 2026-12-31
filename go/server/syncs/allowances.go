// SPDX-License-Identifier: AGPL-3.0-or-later

package syncs

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/varlatch/varlatch/go/lib/contract"
	"github.com/varlatch/varlatch/go/lib/storage"
	vsync "github.com/varlatch/varlatch/go/lib/sync"
	"github.com/varlatch/varlatch/go/server/audit"
	"github.com/varlatch/varlatch/go/server/auth"
	"github.com/varlatch/varlatch/go/server/authz"
	"github.com/varlatch/varlatch/go/server/db/query"
	"github.com/varlatch/varlatch/go/server/domainerr"
	"github.com/varlatch/varlatch/go/server/environments"
	"github.com/varlatch/varlatch/go/server/ids"
	"github.com/varlatch/varlatch/go/server/jsvalue"
	"github.com/varlatch/varlatch/go/server/outbound"
	"github.com/varlatch/varlatch/go/server/security"
	"github.com/varlatch/varlatch/go/server/write"
)

// Import allowances: how a project member moves an app in. A Connection
// reaches every application of its Coolify team, so config.sync.import
// alone would let its holder pull any application's secrets into a tier of
// their choice. An Organization admin therefore allows each move: one
// Connection, one Coolify application, one Project, the name and tier of
// the root environment the move will create. The admin approves it with a
// passkey in a dashboard session (no other credential can create one), and
// the allowance binds who could reveal, use or sync the imported Secrets in
// such an environment as the admin saw it (the audience). A move through it
// takes every one of those from the record, never from its request, and is
// refused when the audience is wider now. An allowance moves one app once
// (consumed by the move's handover), can be revoked, and expires 30 days
// after it was made; it is never extended.

// AllowanceLifetime is how long an import allowance lives.
const AllowanceLifetime = 30 * 24 * time.Hour

// AllowanceOperation is the step-up approval an allowance is created with.
const AllowanceOperation = "sync.import_allowance.create"

// AllowanceInput is what an admin allows.
type AllowanceInput struct {
	ProjectID       string
	ConnectionID    string
	ApplicationUUID string
	EnvironmentName string
	EnvironmentTier string
}

// ---- The audience

// Each access mode's value in an audience: "" none, "always", or
// "tailnet:" and the Requirements (id@version, sorted) that condition it.
const always = "always"

// tailnetMode prefixes a mode conditioned on Tailnet Requirements: their
// ids and versions, sorted, comma-separated ("tailnet:req_1@2,req_3@1").
const tailnetMode = "tailnet:"

// audienceIdentity is one identity's access to a new environment of the
// allowance's Project and tier: reveal (secret.reveal), use (secret.use,
// through runs or a broker) and sync (config.sync.manage, a standing
// Target's authority). Name is shown, never compared.
type audienceIdentity struct {
	ID     string `json:"id"`
	Kind   string `json:"kind"`
	Name   string `json:"name"`
	Reveal string `json:"reveal,omitempty"`
	Use    string `json:"use,omitempty"`
	Sync   string `json:"sync,omitempty"`
}

// controlMode is one Security Control's mode in an audience.
type controlMode struct {
	Control string `json:"control"`
	Mode    string `json:"mode"`
}

// Audience is who could reveal, use or sync the Secrets of a new root
// environment of a Project and tier, decided as authorization decides it
// now (built-in roles, Grants of every scope, roles, groups and teams,
// Tailnet Requirements), the Organization's Security Control modes that
// decide how that access is held (every control, in their order), and the
// destination a Target would push them to. An environment that does not
// exist yet has no id, so only Organization, Project and tier scopes reach
// it. An audience recorded before the modes were part of it has none.
type Audience struct {
	Destination string             `json:"destination"`
	Tier        string             `json:"tier"`
	Identities  []audienceIdentity `json:"identities"`
	Controls    []controlMode      `json:"controls,omitempty"`
}

// ComputeAudience is the audience of a new root environment of projectID
// at tier, for destination, read in db.
func ComputeAudience(ctx context.Context, db query.DBTX, organizationID, projectID, tier, destination string) (Audience, error) {
	q := query.New(db)
	requirements, err := authz.LoadRequirements(ctx, db, organizationID)
	if err != nil {
		return Audience{}, err
	}
	candidates, err := q.ImportAudienceCandidates(ctx, organizationID)
	if err != nil {
		return Audience{}, err
	}
	modes, err := q.SecurityControlsOf(ctx, organizationID)
	if err != nil {
		return Audience{}, err
	}
	resource := authz.Resource{OrganizationID: organizationID, ProjectID: projectID, Environment: &authz.Environment{Tier: tier}}
	out := Audience{Destination: destination, Tier: tier, Identities: []audienceIdentity{}, Controls: make([]controlMode, 0, len(security.Controls))}
	for _, control := range security.Controls {
		m := controlMode{Control: control, Mode: security.Off}
		for _, r := range modes {
			if r.Control == control {
				m.Mode = r.Mode
			}
		}
		out.Controls = append(out.Controls, m)
	}
	for _, c := range candidates {
		grants, err := authz.LoadGrants(ctx, db, organizationID, c.ID)
		if err != nil {
			return Audience{}, err
		}
		mode := func(action string) string {
			ev := authz.Evaluate(authz.Input{Action: action, Resource: resource, OrgRole: c.Role, Grants: grants, Requirements: requirements})
			switch {
			case ev.Allowed:
				return always
			case ev.Denial == authz.RequirementFailed:
				conditions := make([]string, 0, len(ev.Requirements))
				for _, o := range ev.Requirements {
					var v int64
					if o.RequirementVersion != nil {
						v = *o.RequirementVersion
					}
					conditions = append(conditions, fmt.Sprintf("%s@%d", o.RequirementID, v))
				}
				slices.Sort(conditions)
				return tailnetMode + strings.Join(conditions, ",")
			}
			return ""
		}
		id := audienceIdentity{ID: c.ID, Kind: c.Kind, Name: c.Name,
			Reveal: mode("secret.reveal"), Use: mode("secret.use"), Sync: mode("config.sync.manage")}
		if id.Reveal != "" || id.Use != "" || id.Sync != "" {
			out.Identities = append(out.Identities, id)
		}
	}
	slices.SortFunc(out.Identities, func(a, b audienceIdentity) int { return strings.Compare(a.ID, b.ID) })
	return out, nil
}

// Digest is the audience's digest: SHA-256 over a fixed encoding (a
// version tag, then each field's length as 8 bytes big-endian and its
// bytes) of the destination, the tier, each identity's id, kind and three
// access modes, in id order, and, when the audience has them, a marker
// then each Security Control and its mode, in their order. Names are not
// part of it. An audience without modes keeps the digest it was recorded
// with.
func (a Audience) Digest() string {
	h := sha256.New()
	var n [8]byte
	field := func(s string) {
		binary.BigEndian.PutUint64(n[:], uint64(len(s)))
		h.Write(n[:])
		h.Write([]byte(s))
	}
	h.Write([]byte("varlatch-import-audience/1\x00"))
	field(a.Destination)
	field(a.Tier)
	for _, i := range a.Identities {
		field(i.ID)
		field(i.Kind)
		field(i.Reveal)
		field(i.Use)
		field(i.Sync)
	}
	if a.Controls != nil {
		field("\x00controls")
		for _, c := range a.Controls {
			field(c.Control)
			field(c.Mode)
		}
	}
	return hex.EncodeToString(h.Sum(nil))
}

// covers is whether an approved access mode covers the mode now: none now,
// or approved unconditionally, or conditioned now on every Requirement it
// was approved under, at the same version (more conditions only narrow
// it). An approved Requirement gone or at another version does not.
func covers(approved, now string) bool {
	if now == "" || approved == always || approved == now {
		return true
	}
	a, aok := strings.CutPrefix(approved, tailnetMode)
	n, nok := strings.CutPrefix(now, tailnetMode)
	if !aok || !nok {
		return false
	}
	held := strings.Split(n, ",")
	for _, condition := range strings.Split(a, ",") {
		if !slices.Contains(held, condition) {
			return false
		}
	}
	return true
}

// loosened is whether a Security Control is at a looser mode now than
// approved (enforce, then report, then off): everyone's access is then
// held under less. A control the approved audience does not name, or an
// audience recorded without modes, is not compared.
func loosened(approved, now Audience) bool {
	for _, a := range approved.Controls {
		for _, n := range now.Controls {
			if n.Control == a.Control && modeRank(n.Mode) < modeRank(a.Mode) {
				return true
			}
		}
	}
	return false
}

func modeRank(mode string) int {
	switch mode {
	case security.Enforce:
		return 2
	case security.Report:
		return 1
	}
	return 0
}

// widenedBy is how many identities the audience now reaches beyond the
// approved one: an identity it did not have, a new access mode for one, or
// a Tailnet condition removed or changed; every identity (at least one)
// when a Security Control is looser now. A narrower audience, or a
// stricter mode, counts none.
func widenedBy(approved, now Audience) int {
	if approved.Destination != now.Destination || approved.Tier != now.Tier || loosened(approved, now) {
		return max(1, len(now.Identities))
	}
	byID := make(map[string]audienceIdentity, len(approved.Identities))
	for _, i := range approved.Identities {
		byID[i.ID] = i
	}
	n := 0
	for _, c := range now.Identities {
		a, ok := byID[c.ID]
		if !ok || a.Kind != c.Kind || !covers(a.Reveal, c.Reveal) || !covers(a.Use, c.Use) || !covers(a.Sync, c.Sync) {
			n++
		}
	}
	return n
}

// ---- The allowance check

func allowanceNotFound() error { return domainerr.NotFound("Import allowance") }

func allowanceEnded(code, reason, message string) error {
	return &domainerr.Error{Code: code, Message: message, Details: jsvalue.Object{{Key: "reason", Value: reason}}}
}

// AudienceChanged is ALLOWANCE_AUDIENCE_CHANGED: the audience of the
// allowance's environment is wider than the admin approved.
func AudienceChanged(widened int) error {
	return &domainerr.Error{Code: "ALLOWANCE_AUDIENCE_CHANGED",
		Message: "More people or machines could reach the moved Secrets than the admin approved with this import allowance: ask an admin for a new one",
		Details: jsvalue.Object{{Key: "reason", Value: "audience-wider"}, {Key: "widened", Value: widened}}}
}

// CheckAllowance is the allowance check, the same before each Coolify read
// and in each final job: the record exists in this Organization, is not
// consumed, not revoked, not expired at now, and is for projectID. An
// allowance of another Organization or Project is not found.
func CheckAllowance(ctx context.Context, db query.DBTX, organizationID, allowanceID, projectID string, now int64) (query.SyncImportAllowance, error) {
	a, err := query.New(db).ImportAllowance(ctx, query.ImportAllowanceParams{OrganizationID: organizationID, ID: allowanceID})
	if errors.Is(err, sql.ErrNoRows) || (err == nil && a.ProjectID != projectID) {
		return query.SyncImportAllowance{}, allowanceNotFound()
	}
	if err != nil {
		return query.SyncImportAllowance{}, err
	}
	switch {
	case a.ConsumedByMove.Valid:
		return a, allowanceEnded("CONSUMED", "allowance-consumed", "This import allowance was used for a move already; ask an admin for a new one")
	case a.RevokedAt.Valid:
		return a, allowanceEnded("EXPIRED", "allowance-revoked", "This import allowance was revoked; ask an admin for a new one")
	case a.ExpiresAt <= now:
		return a, allowanceEnded("EXPIRED", "allowance-expired", "This import allowance expired; ask an admin for a new one")
	}
	return a, nil
}

// CheckAllowanceAudience recomputes the audience of the allowance's
// environment in db and refuses it when it is wider than the approved one
// (ALLOWANCE_AUDIENCE_CHANGED); a narrower one passes.
func CheckAllowanceAudience(ctx context.Context, db query.DBTX, a query.SyncImportAllowance) error {
	var approved Audience
	if err := json.Unmarshal([]byte(a.Audience), &approved); err != nil {
		return err
	}
	if approved.Digest() != a.AudienceDigest {
		return errors.New("syncs: an import allowance's audience does not match its digest")
	}
	now, err := ComputeAudience(ctx, db, a.OrganizationID, a.ProjectID, a.EnvironmentTier, a.CanonicalDestination)
	if err != nil {
		return err
	}
	if now.Digest() == a.AudienceDigest {
		return nil
	}
	if n := widenedBy(approved, now); n > 0 {
		return AudienceChanged(n)
	}
	return nil
}

// ConsumeAllowance is the conditional consume of a move's handover, the
// first write of its publish: the allowance is used by moveID only while
// it is unconsumed, unrevoked, unexpired at now and for projectID. False
// when no row changed: the handover then invalidates the move instead of
// publishing it.
func ConsumeAllowance(ctx context.Context, tx *storage.Tx, organizationID, projectID, allowanceID, moveID, actor, requestID string, now int64) (bool, error) {
	n, err := query.New(tx).ConsumeImportAllowance(ctx, query.ConsumeImportAllowanceParams{
		MoveID: sql.NullString{String: moveID, Valid: true}, Now: sql.NullInt64{Int64: now, Valid: true},
		OrganizationID: organizationID, ProjectID: projectID, ID: allowanceID,
	})
	if err != nil || n == 0 {
		return false, err
	}
	action := authz.SyncImport
	_, err = audit.Record(ctx, tx, audit.Event{
		Type: "sync.import_allowance_consumed", Decision: audit.Info, ActorIdentityID: &actor, OrganizationID: &organizationID, Action: &action,
		Resource:  jsvalue.Object{{Key: "allowanceId", Value: allowanceID}, {Key: "projectId", Value: projectID}, {Key: "moveId", Value: moveID}},
		RequestID: &requestID,
	})
	return err == nil, err
}

// ---- Creating, revoking and listing

// checkDestination is a move destination's own checks: a valid root
// environment name and a tier.
func checkDestination(name, tier string) error {
	if !environments.ValidRootName(name) {
		return invalid("Invalid environment name")
	}
	if !slices.Contains(contract.Tiers, tier) {
		return invalid("Invalid environment tier")
	}
	return nil
}

// destinationFree is a destination's checks in a snapshot or a job: no
// live environment of the name in the Project, no Target claiming the
// application.
func destinationFree(ctx context.Context, db query.DBTX, projectID, name, canonical string) error {
	q := query.New(db)
	taken, err := q.LiveEnvironmentNameTaken(ctx, query.LiveEnvironmentNameTakenParams{ProjectID: projectID, Name: name})
	if err != nil {
		return err
	}
	if taken > 0 {
		return moveRefused("environment-name-taken")
	}
	n, err := q.DestinationClaimed(ctx, query.DestinationClaimedParams{Canonical: canonical, ID: ""})
	if err != nil {
		return err
	}
	if n > 0 {
		return moveRefused("destination-claimed")
	}
	return nil
}

// decideAll decides each check for the requester in db, existence hidden;
// the first denial refuses.
func decideAll(ctx context.Context, db query.DBTX, req Request, checks []MoveCheck) error {
	for _, m := range checks {
		d, err := authz.Decide(ctx, db, authzPrincipal(req.Principal), m.Action, m.Resource, authz.Options{HideExistence: true, RequestID: req.RequestID})
		if err != nil {
			return err
		}
		if !d.Allowed {
			return d.Err
		}
	}
	return nil
}

// DashboardOnly refuses any credential but a person's dashboard session:
// an import allowance is approved with a passkey there, never with a CLI
// or machine credential, whatever the security controls' modes.
func DashboardOnly(p *auth.Principal, what string) error {
	if p.Identity.Kind == "human" && p.Credential.Kind == auth.KindBrowser && p.Credential.AuthSessionID != nil {
		return nil
	}
	return &domainerr.Error{Code: "PERMISSION_DENIED",
		Message: what + " needs a person's approval with a passkey in a dashboard session; no other credential can give it",
		Details: jsvalue.Object{{Key: "reason", Value: "dashboard-only"}}}
}

// adminOnly refuses anyone without a live admin membership of the
// Organization: an allowance is an admin's, whatever Grants give someone
// the plan's actions.
func adminOnly(ctx context.Context, db query.DBTX, organizationID, identityID string) error {
	role, err := authz.OrgRole(ctx, db, organizationID, identityID)
	if err != nil {
		return err
	}
	if role == authz.Admin {
		return nil
	}
	return &domainerr.Error{Code: "PERMISSION_DENIED",
		Message: "Only an Organization admin can create an import allowance",
		Details: jsvalue.Object{{Key: "reason", Value: "admin-only"}}}
}

// CreateAllowance creates an import allowance: a live Organization
// admin's, with the plan's authority on the admin path, from a dashboard
// session only, always with a step-up approval bound to the Connection,
// the application, the Project, the environment's name and tier and the audience the admin
// is shown. Without an approval it answers *auth.ApprovalNeeded (the
// routes then ask for one); with one, it consumes it and creates the
// allowance in the same job. Nothing is asked of Coolify.
func (s *Service) CreateAllowance(ctx context.Context, req Request, org authz.Organization, in AllowanceInput) (jsvalue.Object, []auth.PendingReport, error) {
	if err := DashboardOnly(req.Principal, "An import allowance"); err != nil {
		return nil, nil, err
	}
	if err := write.RefuseIfDeleting(ctx, s.store().Reader(), org.ID); err != nil {
		return nil, nil, err
	}
	if err := checkDestination(in.EnvironmentName, in.EnvironmentTier); err != nil {
		return nil, nil, err
	}
	c, err := s.checkInput(ctx, org.ID, CredentialInput{ConnectionID: in.ConnectionID})
	if err != nil {
		return nil, nil, err
	}
	if c.adapter.Platform() != vsync.Coolify || c.app {
		return nil, nil, moveRefused("not-coolify-application")
	}
	dest, err := c.adapter.CanonicalizeDestination(vsync.Object{{Key: "applicationUuid", Value: in.ApplicationUUID}})
	if err != nil {
		return nil, nil, validation(err)
	}
	canonical := vsync.CanonicalDestinationIdentity(vsync.Coolify, c.baseIdentity, dest.Key)
	refusal, err := s.baseIdentityRefusal(ctx, org.ID, c.baseIdentity, outbound.SyncCheck, c.connectionID, req.Principal.Identity.ID)
	if err != nil {
		return nil, nil, err
	}
	if refusal != nil {
		return nil, nil, refused(refusal)
	}
	r := req.security(s.Approvals)
	carries := r.ApprovalID != "" || r.ApprovalMalformed
	authority := MoveAuthority(org.ID, in.ProjectID, in.EnvironmentTier)
	actor := req.Principal.Identity.ID
	var out jsvalue.Object
	var reports []auth.PendingReport
	err = s.Writer.Job(ctx, []write.Gate{write.Organization(org.ID, write.Shared), r.RequesterGate()}, func(ctx context.Context, tx *storage.Tx) error {
		reports = nil
		if err := write.CheckLive(ctx, tx, write.Scope{OrganizationID: org.ID, ProjectID: in.ProjectID}); err != nil {
			return err
		}
		var err error
		if reports, err = write.Checkpoint(ctx, tx, req.Principal, org.ID); err != nil {
			return err
		}
		if err := decideAll(ctx, tx, req, authority); err != nil {
			return err
		}
		// A live admin membership, in the job that asks for the approval
		// and again in the one that consumes it.
		if err := adminOnly(ctx, tx, org.ID, actor); err != nil {
			return err
		}
		conn, err := usableConnection(ctx, tx, org.ID, c.connectionID)
		if err != nil {
			return err
		}
		if err := destinationFree(ctx, tx, in.ProjectID, in.EnvironmentName, canonical); err != nil {
			return err
		}
		q := query.New(tx)
		project, err := q.LiveProject(ctx, query.LiveProjectParams{OrganizationID: org.ID, SlugOrID: in.ProjectID})
		if err != nil {
			return err
		}
		audience, err := ComputeAudience(ctx, tx, org.ID, in.ProjectID, in.EnvironmentTier, canonical)
		if err != nil {
			return err
		}
		name, err := destinationName(ctx, tx, org.ID, canonical)
		if err != nil {
			return err
		}
		digest := audience.Digest()
		orgID := org.ID
		b := auth.Binding{
			Operation: AllowanceOperation, OrganizationID: &orgID,
			Target: map[string]string{"projectId": in.ProjectID, "connectionId": c.connectionID},
			Body: jsvalue.Object{
				{Key: "connectionId", Value: c.connectionID}, {Key: "applicationUuid", Value: dest.Key}, {Key: "projectId", Value: in.ProjectID},
				{Key: "environmentName", Value: in.EnvironmentName}, {Key: "environmentTier", Value: in.EnvironmentTier},
				{Key: "audienceDigest", Value: digest},
			},
			Query:   map[string]string{},
			Summary: allowanceSummary(conn.Name, dest.Key, name, project.Name, in, audience),
		}
		if !carries {
			return &auth.ApprovalNeeded{Binding: b}
		}
		if r.ApprovalMalformed {
			return auth.ApprovalInvalid("not-found", nil)
		}
		used, err := s.Approvals.ConsumeApproval(ctx, tx, auth.RequesterOf(req.Principal), r.ApprovalID, b)
		if err != nil {
			return err
		}
		text, err := json.Marshal(audience)
		if err != nil {
			return err
		}
		id := ids.New(ids.SyncImportAllowance)
		at := s.now().UnixMicro()
		row := query.InsertImportAllowanceParams{
			ID: id, OrganizationID: org.ID, ConnectionID: c.connectionID, AppUuid: dest.Key, CanonicalDestination: canonical,
			ProjectID: in.ProjectID, EnvironmentName: in.EnvironmentName, EnvironmentTier: in.EnvironmentTier,
			Audience: string(text), AudienceDigest: digest, ApprovalID: used.ID, CreatedBy: actor, CreatedAt: at,
			ExpiresAt: at + AllowanceLifetime.Microseconds(),
		}
		if err := q.InsertImportAllowance(ctx, row); err != nil {
			return err
		}
		action := "config.sync.manage"
		md := append(jsvalue.Object{
			{Key: "applicationUuid", Value: dest.Key}, {Key: "environmentName", Value: in.EnvironmentName},
			{Key: "environmentTier", Value: in.EnvironmentTier}, {Key: "expiresAt", Value: audit.ISOTime(row.ExpiresAt)},
		}, audienceCounts(audience)...)
		if _, err := audit.Record(ctx, tx, audit.Event{
			Type: "sync.import_allowance_created", Decision: audit.Info, ActorIdentityID: &actor, OrganizationID: &orgID, Action: &action,
			Resource: allowanceResource(id, c.connectionID, in.ProjectID), Metadata: append(md, security.ApprovalMetadata(&used)...),
			RequestID: &req.RequestID,
		}); err != nil {
			return err
		}
		a, err := q.ImportAllowance(ctx, query.ImportAllowanceParams{OrganizationID: org.ID, ID: id})
		if err != nil {
			return err
		}
		out, err = AllowanceJS(a, name, at, true)
		return err
	})
	if err != nil {
		return nil, nil, err
	}
	return out, reports, nil
}

// allowanceSummary is what the admin reads before approving: the
// application, where it moves, the standing Sync Target the move leaves
// pushing to the application, who could reveal, use or sync what it
// moves, and that the allowance is one move within 30 days.
func allowanceSummary(connection, app, name, project string, in AllowanceInput, a Audience) auth.ApprovalSummary {
	to := func(s string) *string { return &s }
	who := func(pick func(audienceIdentity) string) *string { return audienceNames(a, pick) }
	return auth.ApprovalSummary{
		Title: "Allow moving Coolify application " + namedDestination(name, app) + " into " + project + " once",
		Changes: []auth.ApprovalChange{
			{Field: "connection", To: to(connection)},
			{Field: "application", To: to(namedDestination(name, app))},
			{Field: "environment", To: to(in.EnvironmentName + " (" + in.EnvironmentTier + ", new)")},
			{Field: "standing Sync Target", To: to("after the move, an integration keeps sending this environment's values to " +
				app + " through " + connection + ", writing over its variables, until someone stops it"), Loosens: true},
			{Field: "may reveal the moved Secrets", To: who(func(i audienceIdentity) string { return i.Reveal }), Loosens: true},
			{Field: "may use them in runs or through a broker", To: who(func(i audienceIdentity) string { return i.Use }), Loosens: true},
			{Field: "may manage its Sync Target", To: who(func(i audienceIdentity) string { return i.Sync }), Loosens: true},
			{Field: "expires", To: to("30 days after approval; not extendable")},
		},
	}
}

// audienceCounts is an audience as audit metadata: counts only.
func audienceCounts(a Audience) jsvalue.Object {
	reveal, use, sync, tailnet := 0, 0, 0, 0
	for _, i := range a.Identities {
		if i.Reveal != "" {
			reveal++
		}
		if i.Use != "" {
			use++
		}
		if i.Sync != "" {
			sync++
		}
		for _, m := range []string{i.Reveal, i.Use, i.Sync} {
			if m != "" && m != always {
				tailnet++
				break
			}
		}
	}
	return jsvalue.Object{{Key: "audienceReveal", Value: reveal}, {Key: "audienceUse", Value: use}, {Key: "audienceSync", Value: sync},
		{Key: "audienceTailnetConditioned", Value: tailnet}}
}

func allowanceResource(id, connectionID, projectID string) jsvalue.Object {
	return jsvalue.Object{{Key: "allowanceId", Value: id}, {Key: "connectionId", Value: connectionID}, {Key: "projectId", Value: projectID}}
}

// RevokeAllowance revokes an allowance nobody used yet: an Organization
// admin's (config.sync.manage), recovery while frozen, no approval (it
// narrows). A consumed allowance is CONSUMED, a revoked one STATE_CHANGED.
func (s *Service) RevokeAllowance(ctx context.Context, req Request, org authz.Organization, projectID, allowanceID string) (jsvalue.Object, []auth.PendingReport, error) {
	actor := req.Principal.Identity.ID
	var out jsvalue.Object
	var reports []auth.PendingReport
	gates := []write.Gate{write.Organization(org.ID, write.Shared), write.Person(actor, write.Shared)}
	err := s.Writer.Job(ctx, gates, func(ctx context.Context, tx *storage.Tx) error {
		reports = nil
		if err := write.CheckLive(ctx, tx, write.Scope{OrganizationID: org.ID, DuringFreeze: authz.DuringFreezeRecovery}); err != nil {
			return err
		}
		var err error
		if reports, err = write.Checkpoint(ctx, tx, req.Principal, org.ID); err != nil {
			return err
		}
		if err := decideAll(ctx, tx, req, []MoveCheck{{"config.sync.manage", authz.Resource{OrganizationID: org.ID}}}); err != nil {
			return err
		}
		q := query.New(tx)
		at := s.now().UnixMicro()
		n, err := q.RevokeImportAllowance(ctx, query.RevokeImportAllowanceParams{
			Now: sql.NullInt64{Int64: at, Valid: true}, RevokedBy: sql.NullString{String: actor, Valid: true},
			OrganizationID: org.ID, ProjectID: projectID, ID: allowanceID,
		})
		if err != nil {
			return err
		}
		a, err := q.ImportAllowance(ctx, query.ImportAllowanceParams{OrganizationID: org.ID, ID: allowanceID})
		if errors.Is(err, sql.ErrNoRows) || (err == nil && a.ProjectID != projectID) {
			return allowanceNotFound()
		}
		if err != nil {
			return err
		}
		if n == 0 {
			if a.ConsumedByMove.Valid {
				return allowanceEnded("CONSUMED", "allowance-consumed", "This import allowance was used for a move already, so it cannot be revoked")
			}
			return allowanceEnded("STATE_CHANGED", "allowance-revoked", "This import allowance is revoked already")
		}
		action := "config.sync.manage"
		if _, err := audit.Record(ctx, tx, audit.Event{
			Type: "sync.import_allowance_revoked", Decision: audit.Info, ActorIdentityID: &actor, OrganizationID: &org.ID, Action: &action,
			Resource: allowanceResource(a.ID, a.ConnectionID, a.ProjectID), RequestID: &req.RequestID,
		}); err != nil {
			return err
		}
		name, err := destinationName(ctx, tx, org.ID, a.CanonicalDestination)
		if err != nil {
			return err
		}
		out, err = AllowanceJS(a, name, at, true)
		return err
	})
	if err != nil {
		return nil, nil, err
	}
	return out, reports, nil
}

// ListAllowances is a Project's (projectID) or a Connection's
// (connectionID) import allowances, newest first, in every state. detail
// is whether the reader sees each audience's identities, or its counts
// only.
func ListAllowances(ctx context.Context, db query.DBTX, organizationID, projectID, connectionID string, now int64, detail bool) ([]any, error) {
	q := query.New(db)
	var rows []query.SyncImportAllowance
	var err error
	if connectionID != "" {
		rows, err = q.ConnectionImportAllowances(ctx, query.ConnectionImportAllowancesParams{OrganizationID: organizationID, ConnectionID: connectionID})
	} else {
		rows, err = q.ProjectImportAllowances(ctx, query.ProjectImportAllowancesParams{OrganizationID: organizationID, ProjectID: projectID})
	}
	if err != nil {
		return nil, err
	}
	canonical := make([]string, len(rows))
	for i, a := range rows {
		canonical[i] = a.CanonicalDestination
	}
	names, err := destinationNames(ctx, db, organizationID, canonical)
	if err != nil {
		return nil, err
	}
	out := make([]any, 0, len(rows))
	for _, a := range rows {
		o, err := AllowanceJS(a, names[a.CanonicalDestination], now, detail)
		if err != nil {
			return nil, err
		}
		out = append(out, o)
	}
	return out, nil
}

// AllowanceState is an allowance's state at now: consumed, revoked,
// expired or open.
func AllowanceState(a query.SyncImportAllowance, now int64) string {
	switch {
	case a.ConsumedByMove.Valid:
		return "consumed"
	case a.RevokedAt.Valid:
		return "revoked"
	case a.ExpiresAt <= now:
		return "expired"
	}
	return "open"
}

// AllowanceJS is an allowance as the API answers it. Its audience is each
// access mode's identities (id, kind, name, and whether a Tailnet
// Requirement conditions it) for a reader with detail, and counts only
// otherwise; never the Requirements or the digest.
func AllowanceJS(a query.SyncImportAllowance, name string, now int64, detail bool) (jsvalue.Object, error) {
	var audience Audience
	if err := json.Unmarshal([]byte(a.Audience), &audience); err != nil {
		return nil, err
	}
	nullable := func(s sql.NullString) any {
		if s.Valid {
			return s.String
		}
		return nil
	}
	nullableTime := func(t sql.NullInt64) any {
		if t.Valid {
			return audit.ISOTime(t.Int64)
		}
		return nil
	}
	counts := audienceCounts(audience)
	view := jsvalue.Object{
		{Key: "reveal", Value: counts[0].Value}, {Key: "use", Value: counts[1].Value}, {Key: "sync", Value: counts[2].Value},
		{Key: "tailnetConditioned", Value: counts[3].Value},
	}
	if detail {
		mode := func(m string) any {
			switch {
			case m == "":
				return nil
			case m == always:
				return always
			}
			return "tailnet"
		}
		list := make([]any, 0, len(audience.Identities))
		for _, i := range audience.Identities {
			list = append(list, jsvalue.Object{
				{Key: "id", Value: i.ID}, {Key: "kind", Value: i.Kind}, {Key: "name", Value: i.Name},
				{Key: "reveal", Value: mode(i.Reveal)}, {Key: "use", Value: mode(i.Use)}, {Key: "sync", Value: mode(i.Sync)},
			})
		}
		view = append(view, jsvalue.Member{Key: "identities", Value: list})
	}
	return withName(jsvalue.Object{
		{Key: "id", Value: a.ID}, {Key: "state", Value: AllowanceState(a, now)},
		{Key: "connectionId", Value: a.ConnectionID}, {Key: "applicationUuid", Value: a.AppUuid},
		{Key: "projectId", Value: a.ProjectID}, {Key: "environmentName", Value: a.EnvironmentName},
		{Key: "environmentTier", Value: a.EnvironmentTier},
		{Key: "createdBy", Value: a.CreatedBy}, {Key: "createdAt", Value: audit.ISOTime(a.CreatedAt)},
		{Key: "expiresAt", Value: audit.ISOTime(a.ExpiresAt)},
		{Key: "consumedByMove", Value: nullable(a.ConsumedByMove)}, {Key: "consumedAt", Value: nullableTime(a.ConsumedAt)},
		{Key: "revokedAt", Value: nullableTime(a.RevokedAt)}, {Key: "revokedBy", Value: nullable(a.RevokedBy)},
		{Key: "audience", Value: view},
	}, "applicationName", name), nil
}
