// SPDX-License-Identifier: AGPL-3.0-or-later

package kek

import (
	"context"
	"database/sql"
	"errors"
	"fmt"

	"github.com/varlatch/varlatch/go/server/db/query"
)

// OpenRotationError reports that a Root KEK rotation is open or unfinished,
// blocking an upgrade, rollback, schema change, or migration (ADR-0066 1e).
type OpenRotationError struct {
	Summary string
}

func (e *OpenRotationError) Error() string {
	return fmt.Sprintf("a Root KEK rotation is open (%s); finish or abort it first (`varlatchd admin kek rotate status` shows what is left)", e.Summary)
}

// CheckNoOpenRotationDB checks only the database (for example a database copy
// passed to `admin schema upgrade --database`): returns *OpenRotationError if
// the installation is not idle or has a pending or aborting row in
// root_kek_versions. An uninitialized database (no installation row) passes.
func CheckNoOpenRotationDB(ctx context.Context, db query.DBTX) error {
	var state string
	var activeVer int64
	err := db.QueryRowContext(ctx, "SELECT root_kek_version, key_rotation_state FROM installation LIMIT 1").Scan(&activeVer, &state)
	if errors.Is(err, sql.ErrNoRows) || isNoSuchTable(err) {
		return nil
	}
	if err != nil {
		return err
	}
	if state != "idle" {
		return &OpenRotationError{Summary: fmt.Sprintf("state is %q on active version %d", state, activeVer)}
	}
	var inFlightVer int64
	var inFlightState string
	err = db.QueryRowContext(ctx, "SELECT version, state FROM root_kek_versions WHERE state IN ('pending', 'aborting') LIMIT 1").Scan(&inFlightVer, &inFlightState)
	if err == nil {
		return &OpenRotationError{Summary: fmt.Sprintf("Root KEK version %d is %s", inFlightVer, inFlightState)}
	}
	if errors.Is(err, sql.ErrNoRows) || isNoSuchTable(err) {
		return nil
	}
	return err
}

// CheckNoOpenRotation checks both the database and the host's key files and
// drop-in (ADR-0066 1e): returns *OpenRotationError unless key_rotation_state
// is idle, there is no pending or aborting row, and the last rotation is
// finished (no active key in root-kek-next, no stray/leftover root-kek-next,
// and no rotation drop-in). An uninitialized database passes.
func CheckNoOpenRotation(ctx context.Context, db query.DBTX, primaryPath, nextPath string, dropInPresent bool) error {
	if err := CheckNoOpenRotationDB(ctx, db); err != nil {
		return err
	}
	if primaryPath == "" {
		return nil
	}
	st, err := ReadStatus(ctx, db, primaryPath, nextPath, dropInPresent)
	if errors.Is(err, sql.ErrNoRows) || isNoSuchTable(err) {
		return nil
	}
	if err != nil {
		return err
	}
	if !st.Open {
		return nil
	}
	return &OpenRotationError{Summary: st.NextAction}
}
