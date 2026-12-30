// SPDX-License-Identifier: AGPL-3.0-or-later

package syncs

import (
	"context"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/sha256"
	"database/sql"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strings"
	"time"

	"github.com/varlatch/varlatch/go/lib/contract"
	"github.com/varlatch/varlatch/go/lib/envelope"
	"github.com/varlatch/varlatch/go/lib/storage"
	vsync "github.com/varlatch/varlatch/go/lib/sync"
	"github.com/varlatch/varlatch/go/server/audit"
	"github.com/varlatch/varlatch/go/server/auth"
	"github.com/varlatch/varlatch/go/server/authz"
	"github.com/varlatch/varlatch/go/server/contracts"
	"github.com/varlatch/varlatch/go/server/db/query"
	"github.com/varlatch/varlatch/go/server/domainerr"
	"github.com/varlatch/varlatch/go/server/ids"
	"github.com/varlatch/varlatch/go/server/jsvalue"
	"github.com/varlatch/varlatch/go/server/outbound"
	"github.com/varlatch/varlatch/go/server/write"
)

// Moving an existing app in: the plan. An Organization admin names a
// Coolify application behind one of the Organization's Connections and the
// new root environment it will move into; varlatchd reads the application
// once, with the Connection's stored token, and stages every row it can
// adopt. The read is a protected external effect (write.RunEffect): the
// checks in a read snapshot after the checkpoint, the GETs with only the
// process's gates held, and one final job that checks again and commits
// the staged record or nothing. Nothing is written to Coolify, and nothing
// exists in Varlatch but the record: no environment, no value, no Target.

// MoveLifetime is how long a move record lives.
const MoveLifetime = 30 * 24 * time.Hour

// MoveInput is a plan's input. On a member's path it names an import
// allowance (AllowanceID), and every other field but ProjectID is read
// from the allowance's record, whatever the request said.
type MoveInput struct {
	ProjectID       string
	ConnectionID    string
	ApplicationUUID string
	EnvironmentName string
	EnvironmentTier string
	AllowanceID     string
}

// ImportAuthority is what a move needs on a member's path, with an import
// allowance for the Project: config.sync.import on the Project. The
// allowance stands in for the rest (the Connection's authority, the
// disclosure gate, and creating the one root environment it names).
func ImportAuthority(organizationID, projectID string) []MoveCheck {
	return []MoveCheck{{authz.SyncImport, authz.Resource{OrganizationID: organizationID, ProjectID: projectID}}}
}

// MoveAuthority is what a move needs on the Organization admin's path:
// config.sync.manage on the Organization (the Connection's authority),
// project.manage on the Project (creating a root environment), and on the
// destination environment (decided for a root environment of the move's
// tier) the disclosure gate's config.value.write, secret.reveal and
// config.value.read.
func MoveAuthority(organizationID, projectID, tier string) []MoveCheck {
	env := authz.Resource{OrganizationID: organizationID, ProjectID: projectID, Environment: &authz.Environment{Tier: tier}}
	return []MoveCheck{
		{"config.sync.manage", authz.Resource{OrganizationID: organizationID}},
		{"project.manage", authz.Resource{OrganizationID: organizationID, ProjectID: projectID}},
		{"config.value.write", env},
		{"secret.reveal", env},
		{"config.value.read", env},
	}
}

// MoveCheck is one action a move needs, on its resource.
type MoveCheck struct {
	Action   string
	Resource authz.Resource
}

// Move is a move record as its API shows it.
type Move struct {
	Row  query.SyncMoveRow
	Plan movePlan
	// Name is what Coolify calls the application, "" when not known.
	Name string
}

// moveRead is what the plan's call gives its final job.
type moveRead struct {
	read   vsync.MoveRead
	failed *vsync.MoveReadError
	r      resolved
}

// moveOutcome is the final job's answer: a staged move, or the reason the
// plan stopped after the read (its audit event committed).
type moveOutcome struct {
	move    Move
	failed  *vsync.MoveReadError
	nothing *movePlan
}

func moveRefused(reason string, details ...jsvalue.Member) error {
	message := map[string]string{
		"not-coolify-application": "Only a Coolify application can be moved in",
		"environment-name-taken":  "An environment with this name already exists in this project",
		"destination-claimed":     "A Sync Target already manages this application",
		"connection-changed":      "The Connection's credential changed while the application was read; plan the move again",
		"nothing-to-adopt":        "Nothing in this application can be moved in: no variable qualifies",
		"unsupported-version":     "This Coolify version is not supported yet: moving an app in needs Coolify 4.7",
		"platform-read-failed":    "Coolify did not answer the read",
	}[reason]
	return &domainerr.Error{Code: "VALIDATION_FAILED", Message: message,
		Details: append(jsvalue.Object{{Key: "reason", Value: reason}}, details...)}
}

// afterAllowanceAudience, when set (tests only), runs between an
// allowance check's audience scan and its second read of the allowance.
var afterAllowanceAudience func()

// PlanMove plans a move: one protected effect that reads the application
// (three GETs) and stages its record. On the Organization admin's path the
// request names the Connection, the application and the destination; on a
// member's path (in.AllowanceID) an import allowance does, and the
// allowance check and its audience run before the read and again in the
// final job. A machine identity's answer shows each name adopted or
// excluded, nothing more.
func (s *Service) PlanMove(ctx context.Context, req Request, org authz.Organization, in MoveInput) (jsvalue.Object, []auth.PendingReport, error) {
	actor := req.Principal.Identity.ID
	if err := write.RefuseIfDeleting(ctx, s.store().Reader(), org.ID); err != nil {
		return nil, nil, err
	}
	allowanceID := in.AllowanceID
	if allowanceID != "" {
		// Everything but the Project comes from the record. Checked again,
		// with the audience, before the read and in the final job.
		a, err := CheckAllowance(ctx, s.store().Reader(), org.ID, allowanceID, in.ProjectID, s.now().UnixMicro())
		if err != nil {
			return nil, nil, err
		}
		in = MoveInput{ProjectID: a.ProjectID, ConnectionID: a.ConnectionID, ApplicationUUID: a.AppUuid,
			EnvironmentName: a.EnvironmentName, EnvironmentTier: a.EnvironmentTier, AllowanceID: a.ID}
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
	refusal, err := s.baseIdentityRefusal(ctx, org.ID, c.baseIdentity, outbound.SyncCheck, c.connectionID, actor)
	if err != nil {
		return nil, nil, err
	}
	if refusal != nil {
		return nil, nil, refused(refusal)
	}
	authority, action := MoveAuthority(org.ID, in.ProjectID, in.EnvironmentTier), "config.sync.manage"
	if allowanceID != "" {
		authority, action = ImportAuthority(org.ID, in.ProjectID), authz.SyncImport
	}
	// On a member's path, the allowance: open, this Project's, for this
	// destination, its audience no wider than approved. Checked in the
	// snapshot, before each request of the read and its retry, and in the
	// final job. Before a request the reads are not one snapshot, so the
	// allowance is read again after the audience scan, last before the
	// request: a revocation committed during the scan is seen.
	var allowanceOpen func(ctx context.Context, db query.DBTX) error
	if allowanceID != "" {
		open := func(ctx context.Context, db query.DBTX) (query.SyncImportAllowance, error) {
			a, err := CheckAllowance(ctx, db, org.ID, allowanceID, in.ProjectID, s.now().UnixMicro())
			if err != nil {
				return a, err
			}
			if a.CanonicalDestination != canonical {
				return a, moveRefused("connection-changed")
			}
			return a, nil
		}
		allowanceOpen = func(ctx context.Context, db query.DBTX) error {
			a, err := open(ctx, db)
			if err != nil {
				return err
			}
			if err := CheckAllowanceAudience(ctx, db, a); err != nil {
				return err
			}
			if afterAllowanceAudience != nil {
				afterAllowanceAudience()
			}
			_, err = open(ctx, db)
			return err
		}
	}
	// The checks the snapshot and the final job make alike: the Project
	// live, the requester's authority, on a member's path the allowance,
	// the Connection usable, the name free, the application not claimed by
	// a Target.
	checks := func(ctx context.Context, db query.DBTX) error {
		if err := write.CheckLive(ctx, db, write.Scope{OrganizationID: org.ID, ProjectID: in.ProjectID}); err != nil {
			return err
		}
		if err := decideAll(ctx, db, req, authority); err != nil {
			return err
		}
		if allowanceOpen != nil {
			if err := allowanceOpen(ctx, db); err != nil {
				return err
			}
		}
		if _, err := usableConnection(ctx, db, org.ID, c.connectionID); err != nil {
			return err
		}
		return destinationFree(ctx, db, in.ProjectID, in.EnvironmentName, canonical)
	}
	var r resolved
	out, reports, err := write.RunEffect(ctx, s.Writer, write.Effect[moveRead, moveOutcome]{
		OrganizationID: org.ID, People: []write.Gate{write.Person(actor, write.Shared)}, Principal: req.Principal,
		// The checks after the requester's checkpoint, in the snapshot; then
		// the credential, decrypted.
		Checked: func(ctx context.Context, tx *sql.Tx) error {
			if err := checks(ctx, tx); err != nil {
				return err
			}
			var err error
			r, err = s.resolve(ctx, tx, org.ID, CredentialInput{ConnectionID: c.connectionID}, c.connectionID)
			return err
		},
		Call: func(ctx context.Context) (moveRead, error) {
			// A new connection for each request: net/http never replays one
			// past the allowance check made before it.
			client := s.singleRequestClientFor(org.ID, c.connectionID, outbound.SyncCheck)
			read := &vsync.Request{
				BaseIdentity: c.baseIdentity, Destination: dest.Fields, Credential: r.credential, CredentialKind: vsync.Token, Client: client,
			}
			if allowanceOpen != nil {
				read.BeforeRead = func(ctx context.Context) error { return allowanceOpen(ctx, s.store().Reader()) }
			}
			got, err := vsync.ReadCoolifyMove(ctx, read, true)
			var failed *vsync.MoveReadError
			if errors.As(err, &failed) {
				return moveRead{failed: failed, r: r}, nil
			}
			if err != nil {
				return moveRead{}, err
			}
			return moveRead{read: got, r: r}, nil
		},
		Final: func(ctx context.Context, tx *storage.Tx, got moveRead) (moveOutcome, error) {
			if err := checks(ctx, tx); err != nil {
				return moveOutcome{}, err
			}
			q := query.New(tx)
			stored, err := q.ConnectionCredential(ctx, c.connectionID)
			if err != nil {
				return moveOutcome{}, err
			}
			if stored.Version != got.r.storedVersion {
				return moveOutcome{}, moveRefused("connection-changed")
			}
			ev := moveEvents{req: req, org: org.ID, in: in, connectionID: c.connectionID, destination: "coolify:" + dest.Key, action: action}
			if got.failed != nil {
				_, err := ev.read(ctx, tx, "", got.read, got.failed)
				return moveOutcome{failed: got.failed}, err
			}
			if got.read.Name != "" {
				if err := rememberNames(ctx, tx, org.ID, map[string]string{canonical: got.read.Name}, s.now().UnixMicro()); err != nil {
					return moveOutcome{}, err
				}
			}
			project, err := q.LiveProject(ctx, query.LiveProjectParams{OrganizationID: org.ID, SlugOrID: in.ProjectID})
			if err != nil {
				return moveOutcome{}, err
			}
			active, err := contracts.Active(ctx, tx, project.ID, project.ActiveContractRevisionID)
			if err != nil {
				return moveOutcome{}, err
			}
			a := adopt(got.read, dest.Key, plainIn(active))
			if len(a.items) == 0 {
				_, err := ev.read(ctx, tx, "", got.read, nil)
				return moveOutcome{nothing: &a.plan}, err
			}
			id := ids.New(ids.SyncMove)
			at := s.now().UnixMicro()
			row, err := s.stage(ctx, tx, org.ID, id, canonical, got, a, active, project.ActiveContractRevisionID)
			if err != nil {
				return moveOutcome{}, err
			}
			row.ProjectID, row.EnvironmentName, row.EnvironmentTier = in.ProjectID, in.EnvironmentName, in.EnvironmentTier
			row.ConnectionID, row.ConnectionVersion, row.AppUuid = c.connectionID, stored.Version, dest.Key
			row.AllowanceID = sql.NullString{String: allowanceID, Valid: allowanceID != ""}
			row.CreatedBy, row.CreatedAt, row.ExpiresAt = actor, at, at+MoveLifetime.Microseconds()
			if err := q.InsertSyncMove(ctx, row); err != nil {
				return moveOutcome{}, err
			}
			if _, err := ev.read(ctx, tx, id, got.read, nil); err != nil {
				return moveOutcome{}, err
			}
			if err := ev.planned(ctx, tx, id, got.read.Version, a.plan); err != nil {
				return moveOutcome{}, err
			}
			m, err := GetMove(ctx, tx, org.ID, in.ProjectID, id, at)
			return moveOutcome{move: m}, err
		},
	})
	if err != nil {
		return nil, nil, err
	}
	switch {
	case out.failed != nil:
		return nil, reports, moveReadFailure(out.failed)
	case out.nothing != nil:
		return nil, reports, moveRefused("nothing-to-adopt", jsvalue.Member{Key: "move", Value: planJS(*out.nothing, req.Principal.Identity.Kind != "human")})
	}
	return MoveJS(out.move, req.Principal.Identity.Kind != "human"), reports, nil
}

// moveReadFailure is a read that stopped, as the API answers it: its step,
// its reason and the HTTP status, never Coolify's text.
func moveReadFailure(f *vsync.MoveReadError) error {
	reason := "platform-read-failed"
	if f.Reason == vsync.MoveUnsupportedVersion {
		reason = "unsupported-version"
	}
	details := []jsvalue.Member{{Key: "step", Value: f.Step}, {Key: "readReason", Value: string(f.Reason)}}
	if f.HTTPStatus != 0 {
		details = append(details, jsvalue.Member{Key: "httpStatus", Value: f.HTTPStatus})
	}
	if f.Reason == vsync.MoveAmbiguousKey && shownKey.MatchString(f.Key) {
		details = append(details, jsvalue.Member{Key: "name", Value: f.Key})
	}
	return moveRefused(reason, details...)
}

// plainIn is whether the active Contract names an item non-sensitive.
func plainIn(active *contract.Contract) func(string) bool {
	return func(name string) bool {
		if active == nil {
			return false
		}
		for _, it := range active.Items {
			if it.Name == name {
				return !it.Sensitive
			}
		}
		return false
	}
}

// The sealed parts of a move record.
type (
	stagedRecord struct {
		Items   []stagedItem `json:"items"`
		Options planOptions  `json:"options"`
	}
	stagedItem struct {
		Name  string `json:"name"`
		Value string `json:"value"`
	}
	safetyRow struct {
		UUID      string  `json:"uuid"`
		Key       string  `json:"key"`
		Preview   bool    `json:"preview"`
		State     string  `json:"state"`
		Value     *string `json:"value,omitempty"`
		Literal   *bool   `json:"isLiteral,omitempty"`
		Multiline *bool   `json:"isMultiline,omitempty"`
		BuildTime *bool   `json:"isBuildtime,omitempty"`
		Runtime   *bool   `json:"isRuntime,omitempty"`
		ShownOnce *bool   `json:"isShownOnce,omitempty"`
		Comment   *string `json:"comment,omitempty"`
	}
	moveBinding struct {
		ContractRevisionID *string           `json:"contractRevisionId"`
		Classification     map[string]string `json:"classification"`
		Mapping            []string          `json:"mapping"`
		Options            planOptions       `json:"options"`
		Destination        json.RawMessage   `json:"destination"`
		ConnectionVersion  int64             `json:"connectionVersion"`
	}
)

// stage seals a plan's records: the values to import and every row of
// both scopes as read, each under the Organization KEK bound to the
// Organization, the move and the destination; the row fingerprints (an
// HMAC keyed for this move); and the binding a later approval binds.
func (s *Service) stage(ctx context.Context, tx *storage.Tx, organizationID, moveID, canonical string, got moveRead, a adoption, active *contract.Contract, revision sql.NullString) (query.InsertSyncMoveParams, error) {
	kek, err := s.orgKEK(ctx, tx, organizationID)
	if err != nil {
		return query.InsertSyncMoveParams{}, err
	}
	defer clear(kek)
	staged := stagedRecord{Options: a.plan.Options}
	for _, it := range a.items {
		staged.Items = append(staged.Items, stagedItem{Name: it.name, Value: it.stored})
	}
	safety := make([]safetyRow, 0, len(got.read.Rows))
	for _, r := range got.read.Rows {
		sr := safetyRow{UUID: r.UUID, Key: r.Key, Preview: r.Preview, State: string(r.State), Literal: r.Literal, Multiline: r.Multiline,
			BuildTime: r.BuildTime, Runtime: r.Runtime, ShownOnce: r.ShownOnce, Comment: r.Comment}
		if r.State == vsync.MoveValue || r.State == vsync.MoveEmpty {
			v := r.Value
			sr.Value = &v
		}
		safety = append(safety, sr)
	}
	stagedText, err := sealJSON(kek, staged, envelope.SyncMoveContext(envelope.PurposeSyncMoveStaged, organizationID, moveID, canonical))
	if err != nil {
		return query.InsertSyncMoveParams{}, err
	}
	safetyText, err := sealJSON(kek, safety, envelope.SyncMoveContext(envelope.PurposeSyncMoveSafety, organizationID, moveID, canonical))
	if err != nil {
		return query.InsertSyncMoveParams{}, err
	}
	fpKey, err := moveRowKey(kek, moveID)
	if err != nil {
		return query.InsertSyncMoveParams{}, err
	}
	defer clear(fpKey)
	fingerprints := map[string]string{}
	classification := map[string]string{}
	mapping := []string{}
	for _, it := range a.items {
		fingerprints[it.name] = rowFingerprint(fpKey, it.row)
		classification[it.name] = "secret"
		if active != nil {
			for _, ci := range active.Items {
				if ci.Name == it.name {
					classification[it.name] = "contract-secret"
				}
			}
		}
		mapping = append(mapping, it.name)
	}
	binding := moveBinding{Classification: classification, Mapping: mapping, Options: a.plan.Options,
		Destination: json.RawMessage(jsvalue.Stringify(jsvalue.Jsonb(fieldsJS(a.destination)))), ConnectionVersion: got.r.storedVersion}
	if revision.Valid {
		binding.ContractRevisionID = &revision.String
	}
	plan, err := json.Marshal(a.plan)
	if err != nil {
		return query.InsertSyncMoveParams{}, err
	}
	fp, err := json.Marshal(fingerprints)
	if err != nil {
		return query.InsertSyncMoveParams{}, err
	}
	b, err := json.Marshal(binding)
	if err != nil {
		return query.InsertSyncMoveParams{}, err
	}
	return query.InsertSyncMoveParams{
		ID: moveID, OrganizationID: organizationID, CanonicalDestination: canonical, CoolifyVersion: got.read.Version,
		Plan: string(plan), StagedCiphertext: sql.NullString{String: stagedText, Valid: true},
		SafetyCiphertext: sql.NullString{String: safetyText, Valid: true}, RowFingerprints: sql.NullString{String: string(fp), Valid: true},
		Binding: string(b),
	}, nil
}

// moveRowKey is the move's row-fingerprint key, derived from the
// Organization KEK for this move only.
func moveRowKey(kek []byte, moveID string) ([]byte, error) {
	return hkdf.Key(sha256.New, kek, nil, "varlatch-sync-move-row:"+moveID, 32)
}

// rowFingerprint is the move's row fingerprint, the only encoder of it:
// HMAC-SHA256 under the move's row key over the row's uuid, key, value,
// its six flags (is_literal, is_multiline, is_buildtime, is_runtime,
// is_shown_once, is_preview) and its comment. Never interchanged with a
// Target's ledger fingerprint and never shown.
//
// The input is a fixed encoding, never JSON: a version tag, then each
// field in that order. A string is a presence byte (0 absent, 1 present)
// and, when present, its length as 8 bytes big-endian and its bytes. The
// value is folded with its state on purpose: a presence byte 0 for a value
// Coolify did not send (withheld or locked), 1 for a stored null, 2 for a
// string (empty included) and its length and bytes, so a row that turned
// from a value into a withheld one, or a null into an empty string,
// fingerprints differently. A flag is one byte: 0 absent, 1 false, 2 true.
func rowFingerprint(key []byte, r vsync.MoveRow) string {
	m := hmac.New(sha256.New, key)
	var n [8]byte
	bytes := func(b []byte) {
		binary.BigEndian.PutUint64(n[:], uint64(len(b)))
		m.Write(n[:])
		m.Write(b)
	}
	str := func(s *string) {
		if s == nil {
			m.Write([]byte{0})
			return
		}
		m.Write([]byte{1})
		bytes([]byte(*s))
	}
	flag := func(b *bool) {
		switch {
		case b == nil:
			m.Write([]byte{0})
		case *b:
			m.Write([]byte{2})
		default:
			m.Write([]byte{1})
		}
	}
	m.Write([]byte("varlatch-sync-move-row/1\x00"))
	uuid, k := r.UUID, r.Key
	str(&uuid)
	str(&k)
	switch r.State {
	case vsync.MoveValue, vsync.MoveEmpty:
		m.Write([]byte{2})
		bytes([]byte(r.Value))
	case vsync.MoveNull:
		m.Write([]byte{1})
	default:
		m.Write([]byte{0})
	}
	preview := r.Preview
	for _, f := range []*bool{r.Literal, r.Multiline, r.BuildTime, r.Runtime, r.ShownOnce, &preview} {
		flag(f)
	}
	str(r.Comment)
	return hex.EncodeToString(m.Sum(nil))
}

func sealJSON(kek []byte, v any, ctx envelope.Context) (string, error) {
	plain, err := json.Marshal(v)
	if err != nil {
		return "", err
	}
	defer clear(plain)
	sealed, err := envelope.Seal(kek, plain, ctx)
	if err != nil {
		return "", err
	}
	b, err := json.Marshal(sealed)
	return string(b), err
}

// moveEvents writes a plan's audit events, under the action of the
// requester's path.
type moveEvents struct {
	req                                    Request
	org, connectionID, destination, action string
	in                                     MoveInput
	// purpose is the read's: "move-plan" when empty, "move-handover".
	purpose string
}

// read is sync.platform_values_read: Coolify's values were read with the
// Connection's credential, before anything uses them. Counts and enums
// only.
func (e moveEvents) read(ctx context.Context, tx *storage.Tx, moveID string, read vsync.MoveRead, failed *vsync.MoveReadError) ([]audit.Recorded, error) {
	actor, action := e.req.Principal.Identity.ID, e.action
	production, preview := 0, 0
	for _, r := range read.Rows {
		if r.Preview {
			preview++
		} else {
			production++
		}
	}
	purpose := e.purpose
	if purpose == "" {
		purpose = "move-plan"
	}
	md := jsvalue.Object{{Key: "purpose", Value: purpose}, {Key: "platform", Value: string(vsync.Coolify)}, {Key: "destination", Value: e.destination}}
	if failed != nil {
		md = append(md, jsvalue.Member{Key: "outcome", Value: "failed"}, jsvalue.Member{Key: "step", Value: failed.Step},
			jsvalue.Member{Key: "reason", Value: string(failed.Reason)})
		if failed.HTTPStatus != 0 {
			md = append(md, jsvalue.Member{Key: "httpStatus", Value: failed.HTTPStatus})
		}
	} else {
		md = append(md, jsvalue.Member{Key: "outcome", Value: "read"}, jsvalue.Member{Key: "rows", Value: production},
			jsvalue.Member{Key: "previewRows", Value: preview})
	}
	return audit.Record(ctx, tx, audit.Event{
		Type: "sync.platform_values_read", Decision: audit.Info, ActorIdentityID: &actor, OrganizationID: &e.org, Action: &action,
		Resource: e.resource(moveID), Metadata: md, RequestID: &e.req.RequestID,
	})
}

// planned is sync.move_planned: the staged move, its adopted names and
// options and the number of rows it leaves in Coolify.
func (e moveEvents) planned(ctx context.Context, tx *storage.Tx, moveID, version string, plan movePlan) error {
	actor, action := e.req.Principal.Identity.ID, e.action
	adopted := plan.adoptedNames()
	_, err := audit.Record(ctx, tx, audit.Event{
		Type: "sync.move_planned", Decision: audit.Info, ActorIdentityID: &actor, OrganizationID: &e.org, Action: &action,
		Resource: e.resource(moveID),
		Metadata: jsvalue.Object{
			{Key: "destination", Value: e.destination}, {Key: "environmentName", Value: e.in.EnvironmentName},
			{Key: "environmentTier", Value: e.in.EnvironmentTier}, {Key: "coolifyVersion", Value: vsync.MoveVersionLabel(version)},
			{Key: "adopted", Value: len(adopted)}, {Key: "adoptedNames", Value: strings.Join(adopted, ",")},
			{Key: "excluded", Value: len(plan.Rows) - len(adopted)},
			{Key: "platformExpands", Value: strings.Join(plan.Options.PlatformExpands, ",")},
			{Key: "runtimeOnly", Value: strings.Join(plan.Options.RuntimeOnly, ",")},
			{Key: "buildOnly", Value: strings.Join(plan.Options.BuildOnly, ",")},
		},
		RequestID: &e.req.RequestID,
	})
	return err
}

// resource is the events' resource: the Connection, the Project, the move
// once it exists, and the import allowance on a member's path.
func (e moveEvents) resource(moveID string) jsvalue.Object {
	o := jsvalue.Object{{Key: "connectionId", Value: e.connectionID}, {Key: "projectId", Value: e.in.ProjectID}}
	if moveID != "" {
		o = append(o, jsvalue.Member{Key: "moveId", Value: moveID})
	}
	if e.in.AllowanceID != "" {
		o = append(o, jsvalue.Member{Key: "allowanceId", Value: e.in.AllowanceID})
	}
	return o
}

// GetMove is one move of a Project, live: its record not expired and its
// Project not deleted (and, once it has one, its environment not
// deleted); RESOURCE_NOT_FOUND otherwise. now is the reader's time.
func GetMove(ctx context.Context, db query.DBTX, organizationID, projectID, moveID string, now int64) (Move, error) {
	q := query.New(db)
	row, err := q.SyncMove(ctx, query.SyncMoveParams{OrganizationID: organizationID, ProjectID: projectID, ID: moveID})
	if errors.Is(err, sql.ErrNoRows) {
		return Move{}, domainerr.NotFound("Move")
	}
	if err != nil {
		return Move{}, err
	}
	if row.ExpiresAt <= now {
		return Move{}, domainerr.NotFound("Move")
	}
	if _, err := q.LiveProject(ctx, query.LiveProjectParams{OrganizationID: organizationID, SlugOrID: projectID}); errors.Is(err, sql.ErrNoRows) {
		return Move{}, domainerr.NotFound("Move")
	} else if err != nil {
		return Move{}, err
	}
	if row.EnvironmentID.Valid {
		live, err := q.LiveEnvironmentsOf(ctx, query.LiveEnvironmentsOfParams{ProjectID: projectID, Ids: []string{row.EnvironmentID.String}})
		if err != nil {
			return Move{}, err
		}
		if len(live) == 0 {
			return Move{}, domainerr.NotFound("Move")
		}
	}
	m := Move{Row: row}
	if err := json.Unmarshal([]byte(row.Plan), &m.Plan); err != nil {
		return Move{}, err
	}
	m.Name, err = destinationName(ctx, db, organizationID, row.CanonicalDestination)
	return m, err
}

// MoveJS is a move as the API answers it: the allowlisted projection. A
// machine credential sees each name adopted or excluded, nothing more.
func MoveJS(m Move, machine bool) jsvalue.Object {
	r := m.Row
	o := jsvalue.Object{
		{Key: "id", Value: r.ID}, {Key: "state", Value: r.State}, {Key: "version", Value: r.Version},
		{Key: "projectId", Value: r.ProjectID}, {Key: "environmentName", Value: r.EnvironmentName},
		{Key: "environmentTier", Value: r.EnvironmentTier}, {Key: "connectionId", Value: r.ConnectionID},
		{Key: "applicationUuid", Value: r.AppUuid}, {Key: "coolifyVersion", Value: vsync.MoveVersionLabel(r.CoolifyVersion)},
		{Key: "allowanceId", Value: allowanceOf(r)},
		{Key: "createdBy", Value: r.CreatedBy}, {Key: "createdAt", Value: audit.ISOTime(r.CreatedAt)},
		{Key: "expiresAt", Value: audit.ISOTime(r.ExpiresAt)},
		{Key: "environmentId", Value: nullString(r.EnvironmentID)}, {Key: "targetId", Value: nullString(r.TargetID)},
		{Key: "invalidReason", Value: nullString(r.InvalidReason)},
	}
	return append(withName(o, "applicationName", m.Name), planJS(m.Plan, machine)...)
}

func allowanceOf(r query.SyncMoveRow) any { return nullString(r.AllowanceID) }

func nullString(s sql.NullString) any {
	if s.Valid {
		return s.String
	}
	return nil
}

// planJS is a plan's rows, counts and options: names, states and reasons,
// or for a machine credential names and adopted or excluded only.
func planJS(p movePlan, machine bool) jsvalue.Object {
	rows := make([]any, 0, len(p.Rows))
	adopted, hidden := 0, 0
	counts := map[string]int{}
	for _, r := range p.Rows {
		if r.Adopted {
			adopted++
		}
		counts[r.Observed]++
		if r.Name == "" {
			hidden++
			continue
		}
		outcome := "excluded"
		if r.Adopted {
			outcome = "adoptable"
		}
		row := jsvalue.Object{{Key: "name", Value: r.Name}, {Key: "outcome", Value: outcome}}
		if !machine {
			row = append(row, jsvalue.Member{Key: "observed", Value: r.Observed})
			if r.Adopted {
				row = append(row, jsvalue.Member{Key: "form", Value: r.Form}, jsvalue.Member{Key: "exposure", Value: r.Exposure})
			} else {
				row = append(row, jsvalue.Member{Key: "reason", Value: r.Reason})
			}
		}
		rows = append(rows, row)
	}
	o := jsvalue.Object{
		{Key: "rows", Value: rows},
		{Key: "adoptable", Value: adopted}, {Key: "excluded", Value: len(p.Rows) - adopted}, {Key: "unnamedRows", Value: hidden},
	}
	if machine {
		return o
	}
	observed := jsvalue.Object{}
	for _, st := range []vsync.MoveRowState{vsync.MoveValue, vsync.MoveEmpty, vsync.MoveNull, vsync.MoveWithheld, vsync.MoveLocked} {
		observed = append(observed, jsvalue.Member{Key: string(st), Value: counts[string(st)]})
	}
	return append(o,
		jsvalue.Member{Key: "observed", Value: observed},
		jsvalue.Member{Key: "previewRows", Value: p.PreviewRows},
		jsvalue.Member{Key: "options", Value: jsvalue.Object{
			{Key: "platformExpands", Value: strs(p.Options.PlatformExpands)},
			{Key: "runtimeOnly", Value: strs(p.Options.RuntimeOnly)},
			{Key: "buildOnly", Value: strs(p.Options.BuildOnly)},
		}},
	)
}

func strs(l []string) []any {
	out := make([]any, len(l))
	for i, s := range l {
		out[i] = s
	}
	return out
}
