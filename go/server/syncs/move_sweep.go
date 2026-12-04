// SPDX-License-Identifier: AGPL-3.0-or-later

package syncs

import (
	"context"
	"database/sql"

	"github.com/varlatch/varlatch/go/lib/storage"
	"github.com/varlatch/varlatch/go/server/audit"
	"github.com/varlatch/varlatch/go/server/db/query"
	"github.com/varlatch/varlatch/go/server/jsvalue"
)

// Moving an existing app in: the sync loop's sweep of move records and
// import allowances. Every read already refuses an expired record, or one
// whose Project (or, once handed over, environment) was deleted; the sweep
// makes that final:
//
//   - an import allowance whose 30 days ended is removed, recorded as
//     sync.import_allowance_expired when nobody used or revoked it; one of
//     a deleted Project is removed;
//   - a move whose 30 days ended is marked expired at a new version, every
//     sealed part of it dropped (its staged values, the safety record, its
//     row fingerprints), recorded as sync.move_expired; then removed;
//   - a move of a deleted Project or environment is removed.
//
// A removed move takes the allowance it consumed with it. A move's Target,
// environment and values are ordinary from its handover on: the sweep
// never touches them. Like every sync.* event, these queue no converge.

// sweepPage is how many records one job of the sweep handles; sweepJobs
// how many jobs of each kind one pass runs at most.
const (
	sweepPage = 100
	sweepJobs = 10
)

// SweepMoves is one pass of the sweep, at the Service's time.
func (s *Service) SweepMoves(ctx context.Context) error {
	now := s.now().UnixMicro()
	reader := query.New(s.store().Reader())
	for range sweepJobs {
		if due, err := reader.ExpiringAllowances(ctx, query.ExpiringAllowancesParams{Now: now, PageSize: 1}); err != nil || len(due) == 0 {
			if err != nil {
				return err
			}
			break
		}
		n, err := s.sweepJob(ctx, "move-sweep-allowances", func(ctx context.Context, tx *storage.Tx, q *query.Queries) (int, error) {
			return sweepAllowances(ctx, tx, q, now)
		})
		if err != nil {
			return err
		}
		if n < sweepPage {
			break
		}
	}
	for range sweepJobs {
		if due, err := reader.ExpiringMoves(ctx, query.ExpiringMovesParams{Now: now, PageSize: 1}); err != nil || len(due) == 0 {
			if err != nil {
				return err
			}
			break
		}
		n, err := s.sweepJob(ctx, "move-sweep-expire", func(ctx context.Context, tx *storage.Tx, q *query.Queries) (int, error) {
			return expireMoves(ctx, tx, q, now)
		})
		if err != nil {
			return err
		}
		if n < sweepPage {
			break
		}
	}
	for range sweepJobs {
		if due, err := reader.RemovableMoves(ctx, 1); err != nil || len(due) == 0 {
			if err != nil {
				return err
			}
			break
		}
		n, err := s.sweepJob(ctx, "move-sweep-remove", func(ctx context.Context, _ *storage.Tx, q *query.Queries) (int, error) {
			return removeMoves(ctx, q)
		})
		if err != nil {
			return err
		}
		if n < sweepPage {
			break
		}
	}
	return nil
}

func (s *Service) sweepJob(ctx context.Context, point string, fn func(context.Context, *storage.Tx, *query.Queries) (int, error)) (int, error) {
	var n int
	err := s.commit(ctx, nil, point, func(ctx context.Context, q *query.Queries, tx *storage.Tx) error {
		var err error
		n, err = fn(ctx, tx, q)
		return err
	})
	return n, err
}

// sweepAllowances removes one page of allowances whose 30 days ended at
// now, or whose Project was deleted.
func sweepAllowances(ctx context.Context, tx *storage.Tx, q *query.Queries, now int64) (int, error) {
	rows, err := q.ExpiringAllowances(ctx, query.ExpiringAllowancesParams{Now: now, PageSize: sweepPage})
	if err != nil {
		return 0, err
	}
	for _, a := range rows {
		if a.ExpiresAt <= now && !a.ConsumedByMove.Valid && !a.RevokedAt.Valid {
			org := a.OrganizationID
			if _, err := audit.Record(ctx, tx, audit.Event{
				Type: "sync.import_allowance_expired", Decision: audit.Info, OrganizationID: &org,
				Resource: allowanceResource(a.ID, a.ConnectionID, a.ProjectID),
				Metadata: jsvalue.Object{{Key: "expiresAt", Value: audit.ISOTime(a.ExpiresAt)}},
			}); err != nil {
				return 0, err
			}
		}
		if err := q.DeleteImportAllowance(ctx, a.ID); err != nil {
			return 0, err
		}
	}
	return len(rows), nil
}

// expireMoves marks one page of moves whose 30 days ended at now expired,
// their sealed parts dropped, each with sync.move_expired.
func expireMoves(ctx context.Context, tx *storage.Tx, q *query.Queries, now int64) (int, error) {
	rows, err := q.ExpiringMoves(ctx, query.ExpiringMovesParams{Now: now, PageSize: sweepPage})
	if err != nil {
		return 0, err
	}
	for _, m := range rows {
		n, err := q.ExpireMove(ctx, query.ExpireMoveParams{ID: m.ID, Now: now})
		if err != nil {
			return 0, err
		}
		if n != 1 {
			continue
		}
		ev := moveEvents{connectionID: m.ConnectionID, in: MoveInput{ProjectID: m.ProjectID, AllowanceID: m.AllowanceID.String}}
		md := jsvalue.Object{{Key: "previousState", Value: m.State}}
		if m.EnvironmentID.Valid {
			md = append(md, jsvalue.Member{Key: "environmentId", Value: m.EnvironmentID.String})
		}
		if m.TargetID.Valid {
			md = append(md, jsvalue.Member{Key: "targetId", Value: m.TargetID.String})
		}
		org := m.OrganizationID
		if _, err := audit.Record(ctx, tx, audit.Event{
			Type: "sync.move_expired", Decision: audit.Info, OrganizationID: &org, Resource: ev.resource(m.ID), Metadata: md,
		}); err != nil {
			return 0, err
		}
	}
	return len(rows), nil
}

// removeMoves removes one page of moves: expired ones, and those of a
// deleted Project or environment, each with the allowance it consumed.
func removeMoves(ctx context.Context, q *query.Queries) (int, error) {
	ids, err := q.RemovableMoves(ctx, sweepPage)
	if err != nil {
		return 0, err
	}
	for _, id := range ids {
		if err := q.DeleteAllowancesConsumedBy(ctx, sql.NullString{String: id, Valid: true}); err != nil {
			return 0, err
		}
		if err := q.DeleteMove(ctx, id); err != nil {
			return 0, err
		}
	}
	return len(ids), nil
}
