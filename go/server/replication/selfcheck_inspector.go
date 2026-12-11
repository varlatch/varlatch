// SPDX-License-Identifier: AGPL-3.0-or-later

package replication

import (
	"context"
	"database/sql"
	"fmt"
	"net/url"

	"github.com/varlatch/varlatch/go/lib/replica"
)

// SQLiteTipInspector checks a private rebuilt SQLite database without opening
// it for writes or recovery.
type SQLiteTipInspector struct {
	Context        context.Context
	InstallationID string
}

func (i SQLiteTipInspector) InspectTip(path string) (replica.TipState, error) {
	ctx := i.Context
	if ctx == nil {
		ctx = context.Background()
	}
	connector, err := sql.Open("sqlite", "file:"+url.PathEscape(path)+"?mode=ro&immutable=1")
	if err != nil {
		return replica.TipState{}, err
	}
	defer connector.Close()
	conn, err := connector.Conn(ctx)
	if err != nil {
		return replica.TipState{}, err
	}
	defer conn.Close()

	var result string
	if err := conn.QueryRowContext(ctx, "PRAGMA integrity_check").Scan(&result); err != nil {
		return replica.TipState{}, err
	}
	if result != "ok" {
		return replica.TipState{}, fmt.Errorf("%w: SQLite integrity check failed", replica.ErrIntegrity)
	}
	tip, err := ReadTipMetadata(ctx, conn)
	if err != nil {
		return replica.TipState{}, err
	}
	if i.InstallationID != "" && tip.InstallationID != i.InstallationID {
		return replica.TipState{}, fmt.Errorf("%w: rebuilt installation ID does not match", replica.ErrIntegrity)
	}
	return replica.TipState{
		AuditPosition:       tip.AuditPosition,
		Idle:                tip.Idle,
		RequiredKeyVersions: tip.RequiredKeyVersions,
	}, nil
}
