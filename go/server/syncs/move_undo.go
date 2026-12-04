// SPDX-License-Identifier: AGPL-3.0-or-later

package syncs

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"slices"
	"strings"

	"github.com/varlatch/varlatch/go/lib/storage"
	vsync "github.com/varlatch/varlatch/go/lib/sync"
	"github.com/varlatch/varlatch/go/server/audit"
	"github.com/varlatch/varlatch/go/server/auth"
	"github.com/varlatch/varlatch/go/server/authz"
	"github.com/varlatch/varlatch/go/server/db/query"
	"github.com/varlatch/varlatch/go/server/domainerr"
	"github.com/varlatch/varlatch/go/server/environments"
	"github.com/varlatch/varlatch/go/server/jsvalue"
	"github.com/varlatch/varlatch/go/server/write"
)

// Moving an existing app in: Undo, discard, and removing the environment
// an undone move created. All three are local: none sends a request to
// Coolify.
//
// Undo of an adopted move revokes its Sync Target first (the revocation
// fences a push in progress and never deletes what Coolify holds), then,
// one write job per imported item, deletes the item only while its current
// version is still the one the move wrote and no other live Target can
// consume it (an item edited since, or one another Target of the
// environment or of one derived from it maps, is kept and reported, so
// Undo never causes a remote delete), then marks the move undone. Its
// answer reports, per name, what Varlatch recorded since the handover: the
// push attempts and the last outcome the Target's ledger records for the
// last of them (confirmed, failed, or unknown for an attempt with no
// outcome recorded by its own run); never what Coolify holds. When
// the environment holds nothing but what the move wrote, the answer offers
// to remove it, which is a separate request that checks again, in the job
// that removes it.
//
// Undo needs an Organization admin's permissions (config.sync.manage on
// the Organization and config.value.write on the environment; removing the
// environment also project.manage on the Project), or it is delegated: the
// member who made the move through an import allowance, still holding
// config.sync.import on the Project, while the move's record lives and its
// Target is still exactly the one the move created (pausing and resuming
// aside), compared in the job that revokes it. No step-up: Undo stops a
// disclosure and removes copies the move made.
//
// Discarding a move before its handover (staged or invalidated) needs the
// plan's permissions on the move's path, and drops its staged values.

// The outcomes of an imported item in an Undo.
const (
	itemRemoved = "removed" // deleted by this Undo
	itemKept    = "kept"    // kept, for a reason below
	itemAbsent  = "absent"  // no live value any more (deleted since)
)

// Why an imported item was kept.
const (
	keptEdited = "edited"                   // its current version is not the move's
	keptInUse  = "in-use-by-another-target" // another live Target can consume it
)

// The last outcome the ledger confirms for a name attempted since the
// handover.
const (
	pushConfirmed = "confirmed"
	pushFailed    = "failed"
	pushUnknown   = "unknown"
)

// beforeUndoItems, when set (tests only), runs after Undo's revoking job,
// before its per-item jobs; beforeEnvironmentRemoval after a removal's
// check outside its job, before the job.
var beforeUndoItems, beforeEnvironmentRemoval func()

func moveNotAdopted(row query.SyncMoveRow) error {
	return &domainerr.Error{Code: "STATE_CHANGED", Message: "Only a handed-over move can be undone; reload it",
		Details: jsvalue.Object{{Key: "reason", Value: "move-not-adopted"}, {Key: "state", Value: row.State}, {Key: "version", Value: row.Version}}}
}

func moveNotDiscardable(row query.SyncMoveRow) error {
	return &domainerr.Error{Code: "STATE_CHANGED", Message: "Only a move that was not handed over can be discarded; a handed-over move is undone instead",
		Details: jsvalue.Object{{Key: "reason", Value: "move-not-discardable"}, {Key: "state", Value: row.State}, {Key: "version", Value: row.Version}}}
}

func moveNotUndone(row query.SyncMoveRow) error {
	return &domainerr.Error{Code: "STATE_CHANGED", Message: "Only the environment of an undone move can be removed here; undo the move first",
		Details: jsvalue.Object{{Key: "reason", Value: "move-not-undone"}, {Key: "state", Value: row.State}, {Key: "version", Value: row.Version}}}
}

func moveVersionChanged(row query.SyncMoveRow) error {
	return &domainerr.Error{Code: "STATE_CHANGED", Message: "This move changed since it was read; reload it",
		Details: jsvalue.Object{{Key: "reason", Value: "move-changed"}, {Key: "state", Value: row.State}, {Key: "version", Value: row.Version}}}
}

// targetChanged refuses a delegated Undo of a move whose Target is no
// longer the one the move created.
func targetChanged() error {
	return &domainerr.Error{Code: "PERMISSION_DENIED",
		Message: "This move's Sync Target was changed since the move, so undoing it needs an Organization admin's permissions",
		Details: jsvalue.Object{{Key: "reason", Value: "target-changed"}}}
}

// notMoveOwned refuses removing an environment that holds anything the
// move did not write.
func notMoveOwned(reason string) error {
	return &domainerr.Error{Code: "STATE_CHANGED",
		Message: "This environment holds more than the move wrote, so it was kept; remove it as any environment, after a review",
		Details: jsvalue.Object{{Key: "reason", Value: "environment-not-move-owned"}, {Key: "holds", Value: reason}}}
}

// UndoAuthority is an Organization admin's Undo: config.sync.manage on the
// Organization and config.value.write on the move's environment; with
// removal, project.manage on the Project too (removing a root
// environment).
func UndoAuthority(organizationID, projectID string, env authz.Environment, removal bool) []MoveCheck {
	checks := []MoveCheck{
		{"config.sync.manage", authz.Resource{OrganizationID: organizationID}},
		{"config.value.write", authz.Resource{OrganizationID: organizationID, ProjectID: projectID, Environment: &env}},
	}
	if removal {
		checks = append(checks, MoveCheck{"project.manage", authz.Resource{OrganizationID: organizationID, ProjectID: projectID}})
	}
	return checks
}

// undoer is who undoes a move and how: an admin's permissions, or the
// delegated Undo of the member who made it.
type undoer struct {
	delegated bool
	checks    []MoveCheck
	action    string
}

// undoerOf decides, in db, how the requester may undo (or, with removal,
// remove the environment of) the move: an admin's permissions when they
// hold them; otherwise the delegated Undo when they made the move through
// an import allowance and hold config.sync.import on the Project; the
// admin path's refusal otherwise. The delegated path's Target comparison
// is the caller's.
func undoerOf(ctx context.Context, db query.DBTX, req Request, row query.SyncMoveRow, removal bool) (undoer, error) {
	env := authz.Environment{ID: row.EnvironmentID.String, RootID: row.EnvironmentID.String, Tier: row.EnvironmentTier}
	admin := undoer{checks: UndoAuthority(row.OrganizationID, row.ProjectID, env, removal), action: "config.sync.manage"}
	adminErr := decideAll(ctx, db, req, admin.checks)
	if adminErr == nil || !isRefusal(adminErr) {
		return admin, adminErr
	}
	if !row.AllowanceID.Valid || row.CreatedBy != req.Principal.Identity.ID {
		return undoer{}, adminErr
	}
	member := undoer{delegated: true, checks: ImportAuthority(row.OrganizationID, row.ProjectID), action: authz.SyncImport}
	return member, decideAll(ctx, db, req, member.checks)
}

// adoptedRecord is what an adopted move's Undo works from.
type adoptedRecord struct {
	binding  moveBinding
	imported map[string]string // item -> value version the move wrote
}

func adoptedOf(ctx context.Context, db query.DBTX, organizationID, moveID string) (adoptedRecord, error) {
	rec, err := query.New(db).AdoptedMoveRecord(ctx, query.AdoptedMoveRecordParams{OrganizationID: organizationID, ID: moveID})
	if errors.Is(err, sql.ErrNoRows) {
		return adoptedRecord{}, domainerr.NotFound("Move")
	}
	if err != nil {
		return adoptedRecord{}, err
	}
	var out adoptedRecord
	if err := json.Unmarshal([]byte(rec.Binding), &out.binding); err != nil {
		return adoptedRecord{}, err
	}
	if !rec.ImportedVersions.Valid {
		return adoptedRecord{}, errors.New("syncs: an adopted move without its imported versions")
	}
	if err := json.Unmarshal([]byte(rec.ImportedVersions.String), &out.imported); err != nil {
		return adoptedRecord{}, err
	}
	return out, nil
}

// movedTarget is the Target a handover creates for a move, as stored: its
// destination (the application and the options), canonical, and its
// explicit mapping of the adopted names.
func movedTarget(appUUID string, mapping []string, options planOptions) (vsync.Destination, Mapping, error) {
	raw := jsvalue.Object{{Key: "applicationUuid", Value: appUUID}}
	for _, o := range []struct {
		key   string
		names []string
	}{{"platformExpands", options.PlatformExpands}, {"runtimeOnly", options.RuntimeOnly}, {"buildOnly", options.BuildOnly}} {
		if len(o.names) > 0 {
			raw = append(raw, jsvalue.Member{Key: o.key, Value: strings.Join(o.names, ",")})
		}
	}
	m := Mapping{}
	for _, n := range mapping {
		m.Items = append(m.Items, MappingItem{Name: n, SecretAffirmed: true})
	}
	dest, err := vsync.CoolifyAdapter.CanonicalizeDestination(SyncObject(raw))
	return dest, m, err
}

// storedFields is a destination's fields as a Target stores them.
func storedFields(f vsync.Fields) string {
	return string(jsvalue.Stringify(jsvalue.Jsonb(fieldsJS(f))))
}

// sameTarget is whether the move's Target is still exactly the one the
// move created: the same environment, Connection, canonical destination,
// destination options, explicit mapping, and removeOrphans and redeploy
// off. Pausing, resuming and revoking change none of these.
func sameTarget(t query.MovedTargetRow, row query.SyncMoveRow, b moveBinding) (bool, error) {
	if t.ConnectionID != row.ConnectionID || t.CanonicalDestination != row.CanonicalDestination || t.RemoveOrphans || t.Redeploy ||
		t.EnvironmentID != row.EnvironmentID.String {
		return false, nil
	}
	dest, mapping, err := movedTarget(row.AppUuid, b.Mapping, b.Options)
	if err != nil {
		return false, err
	}
	stored, err := StoredDestination(t.Destination)
	if err != nil {
		return false, nil
	}
	want, err := StoredDestination(storedFields(dest.Fields))
	if err != nil {
		return false, err
	}
	if string(jsvalue.Stringify(stored)) != string(jsvalue.Stringify(want)) {
		return false, nil
	}
	have, err := ParseMapping(t.Mapping)
	if err != nil {
		return false, nil
	}
	return have.stored() == mapping.stored(), nil
}

// undoItem is one imported item in an Undo's report.
type undoItem struct {
	name, value string
	reason      string // why a kept item was kept
	attempts    int
	last        string // "" when nothing was attempted
}

// mapsItem is whether a Target's stored mapping can consume an item: a
// wildcard that does not exclude it, or an explicit item of that name. A
// mapping that does not parse can consume anything.
func mapsItem(stored, name string) bool {
	m, err := ParseMapping(stored)
	if err != nil {
		return true
	}
	if m.Wildcard {
		return !slices.Contains(m.Exclude, name)
	}
	return slices.ContainsFunc(m.Items, func(it MappingItem) bool { return it.Name == name })
}

// consumedElsewhere is whether a live Target other than the move's, of the
// move's environment or of one derived from it, can consume the item now
// or later: deleting it could let that Target's run delete it in Coolify
// (with removeOrphans on now or later), so Undo keeps it. Such a Target is
// one whose current mapping can consume it; one whose ledger holds any
// row (a row the item could own: its own name, or another the stored data
// cannot tie to a source name, since a mapping may rename and the ledger
// keeps destination names only; an earlier mapping, or a later one mapping
// the name back, makes that row the item's); or one a run holds the lease
// of (it acts on the mapping it read at its lease, which a remap since
// does not fence). Undo is never the cause of a remote delete.
func consumedElsewhere(ctx context.Context, q *query.Queries, row query.SyncMoveRow, name string) (bool, error) {
	others, err := q.OtherLiveTargetsReaching(ctx, query.OtherLiveTargetsReachingParams{TargetID: row.TargetID.String, EnvironmentID: row.EnvironmentID.String})
	if err != nil {
		return false, err
	}
	return slices.ContainsFunc(others, func(t query.OtherLiveTargetsReachingRow) bool {
		return t.HasLedger || t.Leased || mapsItem(t.Mapping, name)
	}), nil
}

// UndoMove undoes an adopted move: the revoking job (the checks, the
// requester's permissions or the delegated Undo's limits, the Target
// revoked), one job per imported item, and the job that marks the move
// undone with sync.move_undone. Its answer is the undone move, each
// imported item's outcome and push report, and whether its environment
// may be removed. Nothing is sent to Coolify.
func (s *Service) UndoMove(ctx context.Context, req Request, org authz.Organization, projectID, moveID string) (jsvalue.Object, []auth.PendingReport, error) {
	actor := req.Principal.Identity.ID
	reader := s.store().Reader()
	if err := write.RefuseIfDeleting(ctx, reader, org.ID); err != nil {
		return nil, nil, err
	}
	m, err := GetMove(ctx, reader, org.ID, projectID, moveID, s.now().UnixMicro())
	if err != nil {
		return nil, nil, err
	}
	bound := m.Row
	if bound.State != "adopted" {
		return nil, nil, moveNotAdopted(bound)
	}
	rec, err := adoptedOf(ctx, reader, org.ID, bound.ID)
	if err != nil {
		return nil, nil, err
	}
	envID := bound.EnvironmentID.String
	gates := []write.Gate{write.Organization(org.ID, write.Shared), write.Person(actor, write.Shared)}
	scope := write.Scope{OrganizationID: org.ID, ProjectID: projectID, EnvironmentIDs: []string{envID}}
	// current is the move, still adopted at the version Undo started from,
	// its record live.
	current := func(ctx context.Context, db query.DBTX) (query.SyncMoveRow, error) {
		row, err := query.New(db).SyncMove(ctx, query.SyncMoveParams{OrganizationID: org.ID, ProjectID: projectID, ID: bound.ID})
		if errors.Is(err, sql.ErrNoRows) {
			return row, domainerr.NotFound("Move")
		}
		if err != nil {
			return row, err
		}
		if row.ExpiresAt <= s.now().UnixMicro() {
			return row, domainerr.NotFound("Move")
		}
		if row.State != "adopted" {
			return row, moveNotAdopted(row)
		}
		if row.Version != bound.Version {
			return row, moveVersionChanged(row)
		}
		return row, nil
	}

	// 1. The revoking job.
	var who undoer
	var reports []auth.PendingReport
	err = s.Writer.Job(ctx, gates, func(ctx context.Context, tx *storage.Tx) error {
		if err := write.CheckLive(ctx, tx, scope); err != nil {
			return err
		}
		var err error
		if reports, err = write.Checkpoint(ctx, tx, req.Principal, org.ID); err != nil {
			return err
		}
		row, err := current(ctx, tx)
		if err != nil {
			return err
		}
		if who, err = undoerOf(ctx, tx, req, row, false); err != nil {
			return err
		}
		q := query.New(tx)
		target, err := q.MovedTarget(ctx, query.MovedTargetParams{OrganizationID: org.ID, ID: row.TargetID.String})
		if err != nil {
			return err
		}
		if who.delegated {
			same, err := sameTarget(target, row, rec.binding)
			if err != nil {
				return err
			}
			if !same {
				return targetChanged()
			}
		}
		if target.RevokedAt.Valid {
			// An earlier Undo that stopped before its end, or someone who
			// removed the Target: nothing left to fence.
			return nil
		}
		at := sql.NullInt64{Int64: s.now().UnixMicro(), Valid: true}
		if err := q.RevokeTarget(ctx, query.RevokeTargetParams{At: at, ID: target.ID}); err != nil {
			return err
		}
		_, err = audit.Record(ctx, tx, audit.Event{
			Type: "sync.target_revoked", Decision: audit.Info, ActorIdentityID: &actor, OrganizationID: &org.ID, Action: &who.action,
			Resource:  jsvalue.Object{{Key: "targetId", Value: target.ID}, {Key: "environmentId", Value: envID}},
			Metadata:  jsvalue.Object{{Key: "moveId", Value: row.ID}},
			RequestID: &req.RequestID,
		})
		return err
	})
	if err != nil {
		return nil, nil, err
	}
	if beforeUndoItems != nil {
		beforeUndoItems()
	}

	// 2. One job per imported item, in name order: deleted only while its
	// current version is the one the move wrote and no other live Target
	// can consume it.
	names := make([]string, 0, len(rec.imported))
	for n := range rec.imported {
		names = append(names, n)
	}
	slices.Sort(names)
	items := make([]undoItem, 0, len(names))
	for _, name := range names {
		item := undoItem{name: name}
		err := s.Writer.Job(ctx, gates, func(ctx context.Context, tx *storage.Tx) error {
			if err := write.CheckLive(ctx, tx, scope); err != nil {
				return err
			}
			if _, err := write.Checkpoint(ctx, tx, req.Principal, org.ID); err != nil {
				return err
			}
			row, err := current(ctx, tx)
			if err != nil {
				return err
			}
			if err := decideAll(ctx, tx, req, who.checks); err != nil {
				return err
			}
			q := query.New(tx)
			live, err := q.ImportedValue(ctx, query.ImportedValueParams{EnvironmentID: envID, ItemName: name})
			if errors.Is(err, sql.ErrNoRows) {
				item.value = itemAbsent
				return nil
			}
			if err != nil {
				return err
			}
			if !live.Valid || live.String != rec.imported[name] {
				item.value, item.reason = itemKept, keptEdited
				return nil
			}
			if elsewhere, err := consumedElsewhere(ctx, q, row, name); err != nil {
				return err
			} else if elsewhere {
				item.value, item.reason = itemKept, keptInUse
				return nil
			}
			n, err := q.DeleteImportedValue(ctx, query.DeleteImportedValueParams{
				DeletedAt: sql.NullInt64{Int64: s.now().UnixMicro(), Valid: true}, EnvironmentID: envID, ItemName: name,
				VersionID: sql.NullString{String: rec.imported[name], Valid: true},
			})
			if err != nil {
				return err
			}
			if n != 1 {
				item.value, item.reason = itemKept, keptEdited
				return nil
			}
			item.value = itemRemoved
			action := "config.value.write"
			_, err = audit.Record(ctx, tx, audit.Event{
				Type: "value.deleted", Decision: audit.Info, ActorIdentityID: &actor, OrganizationID: &org.ID, Action: &action,
				Resource:  jsvalue.Object{{Key: "projectId", Value: projectID}, {Key: "environmentId", Value: envID}, {Key: "itemName", Value: name}},
				Metadata:  jsvalue.Object{{Key: "moveId", Value: row.ID}},
				RequestID: &req.RequestID,
			})
			return err
		})
		if err != nil {
			return nil, nil, err
		}
		items = append(items, item)
	}

	// 3. The move undone, with the report.
	var undone Move
	var removable bool
	err = s.Writer.Job(ctx, gates, func(ctx context.Context, tx *storage.Tx) error {
		if err := write.CheckLive(ctx, tx, scope); err != nil {
			return err
		}
		if _, err := write.Checkpoint(ctx, tx, req.Principal, org.ID); err != nil {
			return err
		}
		row, err := current(ctx, tx)
		if err != nil {
			return err
		}
		if err := decideAll(ctx, tx, req, who.checks); err != nil {
			return err
		}
		if err := pushReport(ctx, tx, row, items); err != nil {
			return err
		}
		holds, err := heldBeyond(ctx, tx, row, rec.imported)
		if err != nil {
			return err
		}
		removable = holds == ""
		q := query.New(tx)
		n, err := q.UndoMove(ctx, query.UndoMoveParams{ID: row.ID, Version: row.Version})
		if err != nil {
			return err
		}
		if n != 1 {
			return moveVersionChanged(row)
		}
		by := map[string][]string{}
		for _, it := range items {
			by[it.value] = append(by[it.value], it.name)
			if it.reason == keptInUse {
				by[keptInUse] = append(by[keptInUse], it.name)
			}
		}
		ev := moveEvents{connectionID: row.ConnectionID, in: MoveInput{ProjectID: projectID, AllowanceID: row.AllowanceID.String}}
		if _, err := audit.Record(ctx, tx, audit.Event{
			Type: "sync.move_undone", Decision: audit.Info, ActorIdentityID: &actor, OrganizationID: &org.ID, Action: &who.action,
			Resource: ev.resource(row.ID),
			Metadata: jsvalue.Object{
				{Key: "environmentId", Value: envID}, {Key: "targetId", Value: row.TargetID.String},
				{Key: "removed", Value: len(by[itemRemoved])}, {Key: "removedNames", Value: strings.Join(by[itemRemoved], ",")},
				{Key: "kept", Value: len(by[itemKept])}, {Key: "keptNames", Value: strings.Join(by[itemKept], ",")},
				{Key: "keptInUseNames", Value: strings.Join(by[keptInUse], ",")},
				{Key: "absent", Value: len(by[itemAbsent])}, {Key: "absentNames", Value: strings.Join(by[itemAbsent], ",")},
				{Key: "environmentRemovable", Value: removable}, {Key: "delegated", Value: who.delegated},
				{Key: "version", Value: row.Version + 1},
			},
			RequestID: &req.RequestID,
		}); err != nil {
			return err
		}
		undone, err = GetMove(ctx, tx, org.ID, projectID, row.ID, s.now().UnixMicro())
		return err
	})
	if err != nil {
		return nil, nil, err
	}
	list := make([]any, 0, len(items))
	for _, it := range items {
		var last, reason any
		if it.last != "" {
			last = it.last
		}
		if it.reason != "" {
			reason = it.reason
		}
		list = append(list, jsvalue.Object{{Key: "name", Value: it.name}, {Key: "value", Value: it.value}, {Key: "reason", Value: reason},
			{Key: "attempts", Value: it.attempts}, {Key: "lastOutcome", Value: last}})
	}
	return jsvalue.Object{
		{Key: "move", Value: MoveJS(undone, req.Principal.Identity.Kind != "human")},
		{Key: "items", Value: list},
		{Key: "environmentRemovable", Value: removable},
	}, reports, nil
}

// pushReport fills each item's push report from what Varlatch recorded
// since the handover: the move's Target's push attempts that named it
// (sync.push_attempted), and the outcome its ledger records for the last
// of them. Only an entry the attempt's own run recorded (its generation;
// a run's destination is fixed for its whole run) is that attempt's
// outcome. Any other is unknown: an entry still at its intent, none, or
// one a later run recorded, such as a read-back after the Target was
// pointed elsewhere, which confirms nothing about the attempt; Coolify may
// or may not have applied it.
func pushReport(ctx context.Context, db query.DBTX, row query.SyncMoveRow, items []undoItem) error {
	q := query.New(db)
	events, err := q.TargetPushAttempts(ctx, query.TargetPushAttemptsParams{OrganizationID: sql.NullString{String: row.OrganizationID, Valid: true}, Since: row.CreatedAt, TargetID: row.TargetID.String})
	if err != nil {
		return err
	}
	attempts, lastGen := map[string]int{}, map[string]int64{}
	for _, e := range events {
		if !e.Valid {
			continue
		}
		var md struct {
			Items      string `json:"items"`
			Deletes    string `json:"deletes"`
			Generation int64  `json:"generation"`
		}
		if err := json.Unmarshal([]byte(e.String), &md); err != nil {
			return err
		}
		var named []string
		for _, it := range strings.Split(md.Items, ",") {
			if name, _, ok := strings.Cut(it, "@"); ok && name != "" {
				named = append(named, name)
			}
		}
		for _, d := range strings.Split(md.Deletes, ",") {
			if d != "" {
				named = append(named, d)
			}
		}
		for _, n := range named {
			attempts[n]++
			lastGen[n] = max(lastGen[n], md.Generation)
		}
	}
	ledger, err := q.TargetLedgerGenerations(ctx, row.TargetID.String)
	if err != nil {
		return err
	}
	entries := map[string]query.TargetLedgerGenerationsRow{}
	for _, l := range ledger {
		entries[l.DestName] = l
	}
	for i := range items {
		it := &items[i]
		it.attempts = attempts[it.name]
		if it.attempts == 0 {
			continue
		}
		l, ok := entries[it.name]
		switch {
		case !ok || l.Generation != lastGen[it.name]:
			it.last = pushUnknown
		case l.State == "written" || l.State == "tombstone":
			it.last = pushConfirmed
		case l.State == "failed-write" || l.State == "failed-delete":
			it.last = pushFailed
		default:
			it.last = pushUnknown
		}
	}
	return nil
}

// heldBeyond is what the move's environment holds beyond what the move
// wrote, "" for nothing: a value the move did not write ("values"), a
// Target other than the move's or the move's still live ("targets"), a
// live derived environment ("derived-environments"), and what removing it
// would revoke or forget besides: an unrevoked capability
// ("capabilities"), an OAuth connection of one of its values
// ("oauth-connections"), a pending entry link ("entry-links"). The move
// creates none of these, so each was made after the handover. And an item
// of the active Contract whose selector names the environment
// ("contract"), which would refuse the removal.
func heldBeyond(ctx context.Context, db query.DBTX, row query.SyncMoveRow, imported map[string]string) (string, error) {
	q := query.New(db)
	envID := row.EnvironmentID.String
	holdings, err := q.EnvironmentHoldings(ctx, envID)
	if err != nil {
		return "", err
	}
	for _, h := range holdings {
		v, ok := imported[h.ItemName]
		if !ok || !h.CurrentVersionID.Valid || h.CurrentVersionID.String != v || h.RetiringVersionID.Valid {
			return "values", nil
		}
	}
	targets, err := q.EnvironmentTargetsAny(ctx, envID)
	if err != nil {
		return "", err
	}
	for _, t := range targets {
		if t.ID != row.TargetID.String || !t.RevokedAt.Valid {
			return "targets", nil
		}
	}
	children, err := q.LiveChildEnvironmentNames(ctx, sql.NullString{String: envID, Valid: true})
	if err != nil {
		return "", err
	}
	if len(children) > 0 {
		return "derived-environments", nil
	}
	bound, err := q.EnvironmentBindings(ctx, envID)
	if err != nil {
		return "", err
	}
	switch {
	case bound.Capabilities > 0:
		return "capabilities", nil
	case bound.OauthConnections > 0:
		return "oauth-connections", nil
	case bound.EntryLinks > 0:
		return "entry-links", nil
	}
	names, err := environments.ContractReferences(ctx, db, row.OrganizationID, row.ProjectID, envID)
	if err != nil {
		return "", err
	}
	if len(names) > 0 {
		return "contract", nil
	}
	return "", nil
}

// RemoveMoveEnvironment removes the environment an undone move created,
// when it holds nothing but what the move wrote: checked first, then
// again in the job that removes it, so a value, a Target, a derived
// environment, or a capability, OAuth connection or entry link that
// appeared since is never removed or revoked (the environment is kept,
// STATE_CHANGED; heldBeyond). The permissions are an admin's Undo with
// project.manage, or the delegated Undo's.
func (s *Service) RemoveMoveEnvironment(ctx context.Context, req Request, org authz.Organization, projectID, moveID string) ([]auth.PendingReport, error) {
	actor := req.Principal.Identity.ID
	reader := s.store().Reader()
	if err := write.RefuseIfDeleting(ctx, reader, org.ID); err != nil {
		return nil, err
	}
	m, err := GetMove(ctx, reader, org.ID, projectID, moveID, s.now().UnixMicro())
	if err != nil {
		return nil, err
	}
	bound := m.Row
	if bound.State != "undone" {
		return nil, moveNotUndone(bound)
	}
	rec, err := adoptedOf(ctx, reader, org.ID, bound.ID)
	if err != nil {
		return nil, err
	}
	if holds, err := heldBeyond(ctx, reader, bound, rec.imported); err != nil {
		return nil, err
	} else if holds != "" {
		return nil, notMoveOwned(holds)
	}
	if beforeEnvironmentRemoval != nil {
		beforeEnvironmentRemoval()
	}
	envID := bound.EnvironmentID.String
	var reports []auth.PendingReport
	gates := []write.Gate{write.Organization(org.ID, write.Shared), write.Person(actor, write.Shared)}
	err = s.Writer.Job(ctx, gates, func(ctx context.Context, tx *storage.Tx) error {
		if err := write.CheckLive(ctx, tx, write.Scope{OrganizationID: org.ID, ProjectID: projectID, EnvironmentIDs: []string{envID}}); err != nil {
			return err
		}
		var err error
		if reports, err = write.Checkpoint(ctx, tx, req.Principal, org.ID); err != nil {
			return err
		}
		q := query.New(tx)
		row, err := q.SyncMove(ctx, query.SyncMoveParams{OrganizationID: org.ID, ProjectID: projectID, ID: bound.ID})
		if errors.Is(err, sql.ErrNoRows) || err == nil && row.ExpiresAt <= s.now().UnixMicro() {
			return domainerr.NotFound("Move")
		}
		if err != nil {
			return err
		}
		if row.State != "undone" {
			return moveNotUndone(row)
		}
		who, err := undoerOf(ctx, tx, req, row, true)
		if err != nil {
			return err
		}
		if who.delegated {
			target, err := q.MovedTarget(ctx, query.MovedTargetParams{OrganizationID: org.ID, ID: row.TargetID.String})
			if err != nil {
				return err
			}
			same, err := sameTarget(target, row, rec.binding)
			if err != nil {
				return err
			}
			if !same {
				return targetChanged()
			}
		}
		// In the job that removes it: this environment still holds only what
		// the move wrote.
		holds, err := heldBeyond(ctx, tx, row, rec.imported)
		if err != nil {
			return err
		}
		if holds != "" {
			return notMoveOwned(holds)
		}
		env, err := environments.Get(ctx, tx, projectID, envID)
		if err != nil {
			return err
		}
		return environments.RemoveRootIn(ctx, tx, org.ID, projectID, actor, env, s.now().UnixMicro())
	})
	if err != nil {
		return nil, err
	}
	return reports, nil
}

// DiscardMove discards a move before its handover (staged, or invalidated
// by one): the plan's permissions on the move's path (a member's move by
// its planner; anyone else needs an admin's), its staged values dropped,
// sync.move_discarded. A recovery operation while frozen: it only narrows.
func (s *Service) DiscardMove(ctx context.Context, req Request, org authz.Organization, projectID, moveID string) (jsvalue.Object, []auth.PendingReport, error) {
	actor := req.Principal.Identity.ID
	var out Move
	var reports []auth.PendingReport
	gates := []write.Gate{write.Organization(org.ID, write.Shared), write.Person(actor, write.Shared)}
	err := s.Writer.Job(ctx, gates, func(ctx context.Context, tx *storage.Tx) error {
		if err := write.CheckLive(ctx, tx, write.Scope{OrganizationID: org.ID, ProjectID: projectID, DuringFreeze: authz.DuringFreezeRecovery}); err != nil {
			return err
		}
		var err error
		if reports, err = write.Checkpoint(ctx, tx, req.Principal, org.ID); err != nil {
			return err
		}
		at := s.now().UnixMicro()
		m, err := GetMove(ctx, tx, org.ID, projectID, moveID, at)
		if err != nil {
			return err
		}
		row := m.Row
		if row.State != "staged" && row.State != "invalidated" {
			return moveNotDiscardable(row)
		}
		path := pathOf(org.ID, row)
		if row.AllowanceID.Valid && row.CreatedBy != actor {
			path = handoverPath{authority: MoveAuthority(org.ID, row.ProjectID, row.EnvironmentTier), action: "config.sync.manage"}
		}
		if err := decideAll(ctx, tx, req, path.authority); err != nil {
			return err
		}
		n, err := query.New(tx).DiscardMove(ctx, query.DiscardMoveParams{ID: row.ID, Version: row.Version})
		if err != nil {
			return err
		}
		if n != 1 {
			return moveVersionChanged(row)
		}
		md := jsvalue.Object{{Key: "previousState", Value: row.State}, {Key: "version", Value: row.Version + 1}}
		if row.InvalidReason.Valid {
			md = append(md, jsvalue.Member{Key: "invalidReason", Value: row.InvalidReason.String})
		}
		ev := moveEvents{connectionID: row.ConnectionID, in: MoveInput{ProjectID: projectID, AllowanceID: row.AllowanceID.String}}
		if _, err := audit.Record(ctx, tx, audit.Event{
			Type: "sync.move_discarded", Decision: audit.Info, ActorIdentityID: &actor, OrganizationID: &org.ID, Action: &path.action,
			Resource: ev.resource(row.ID), Metadata: md, RequestID: &req.RequestID,
		}); err != nil {
			return err
		}
		out, err = GetMove(ctx, tx, org.ID, projectID, row.ID, at)
		return err
	})
	if err != nil {
		return nil, nil, err
	}
	return MoveJS(out, req.Principal.Identity.Kind != "human"), reports, nil
}
