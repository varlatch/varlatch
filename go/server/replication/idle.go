// SPDX-License-Identifier: AGPL-3.0-or-later

package replication

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"

	"github.com/varlatch/varlatch/go/lib/replica"
)

// MaxDistinctOrgKeyVersions bounds the index-seek loop for distinct
// organization Root KEK versions at a tick cutover.
const MaxDistinctOrgKeyVersions = 16

// TipMetadata holds database metadata read atomically at a tick cutover or base boundary.
type TipMetadata struct {
	InstallationID      string
	AuditPosition       replica.AuditPosition
	Idle                bool
	TooManyKeyVersions  bool
	RequiredKeyVersions []int
}

// tipMetadataQueryFmt reads installation-level KEK idle state, bounded indexed
// min/max organization Root KEK versions (organizations_root_kek_version_idx),
// bounded partial-indexed non-idle organization existence
// (organizations_non_idle_idx), audit_events tip, and page_count.
const tipMetadataQueryFmt = `SELECT i.id, i.root_kek_version, i.key_rotation_state,
	%s,
	coalesce((SELECT root_kek_version FROM organizations ORDER BY root_kek_version ASC LIMIT 1), i.root_kek_version),
	coalesce((SELECT root_kek_version FROM organizations ORDER BY root_kek_version DESC LIMIT 1), i.root_kek_version),
	EXISTS(SELECT 1 FROM organizations WHERE key_rotation_state <> 'idle'),
	coalesce(a.event_order, 0), coalesce(a.id, ''),
	(SELECT page_count FROM pragma_page_count)
FROM installation i
LEFT JOIN (SELECT event_order, id FROM audit_events ORDER BY event_order DESC LIMIT 1) a ON 1=1 LIMIT 1`

func tipMetadataQuery(withVersions bool) string {
	if withVersions {
		return fmt.Sprintf(tipMetadataQueryFmt, "EXISTS(SELECT 1 FROM root_kek_versions WHERE state IN ('pending', 'aborting'))")
	}
	return fmt.Sprintf(tipMetadataQueryFmt, "0")
}

const nextOrgKeyVersionQuery = `SELECT root_kek_version FROM organizations WHERE root_kek_version > ? ORDER BY root_kek_version ASC LIMIT 1`

func prepareTipStmt(ctx context.Context, conn *sql.Conn) (*sql.Stmt, error) {
	stmt, err := conn.PrepareContext(ctx, tipMetadataQuery(true))
	if err != nil && strings.Contains(err.Error(), "no such table: root_kek_versions") {
		stmt, err = conn.PrepareContext(ctx, tipMetadataQuery(false))
	}
	if err != nil {
		return nil, fmt.Errorf("replication: prepare tip metadata: %w", err)
	}
	return stmt, nil
}

func prepareNextOrgVerStmt(ctx context.Context, conn *sql.Conn) (*sql.Stmt, error) {
	stmt, err := conn.PrepareContext(ctx, nextOrgKeyVersionQuery)
	if err != nil {
		return nil, fmt.Errorf("replication: prepare next organization key version: %w", err)
	}
	return stmt, nil
}

// queryDistinctOrgKeyVersions collects distinct organization Root KEK versions
// by bounded index seeks (organizations_root_kek_version_idx) starting from
// minOrgVer up to maxOrgVer, capped at MaxDistinctOrgKeyVersions.
func queryDistinctOrgKeyVersions(ctx context.Context, nextStmt *sql.Stmt, minOrgVer, maxOrgVer, instVer int) ([]int, bool, error) {
	vers := make([]int, 0, 4)
	haveInst := false
	distinct := 0
	if minOrgVer > 0 {
		vers = append(vers, minOrgVer)
		distinct = 1
		if minOrgVer == instVer {
			haveInst = true
		}
	}
	cur := minOrgVer
	for cur < maxOrgVer {
		var v int
		if cur+1 == maxOrgVer {
			v = maxOrgVer
		} else {
			err := nextStmt.QueryRowContext(ctx, cur).Scan(&v)
			if errors.Is(err, sql.ErrNoRows) {
				break
			}
			if err != nil {
				return nil, false, fmt.Errorf("replication: seek organization key version: %w", err)
			}
		}
		if v <= cur {
			break
		}
		distinct++
		if distinct > MaxDistinctOrgKeyVersions {
			return vers, true, nil
		}
		if v == instVer {
			haveInst = true
		}
		if v > 0 {
			vers = append(vers, v)
		}
		cur = v
	}
	if instVer > 0 && !haveInst {
		if len(vers) >= MaxDistinctOrgKeyVersions {
			return vers, true, nil
		}
		vers = append(vers, instVer)
		for i := len(vers) - 1; i > 0 && vers[i] < vers[i-1]; i-- {
			vers[i], vers[i-1] = vers[i-1], vers[i]
		}
	}
	return vers, false, nil
}

var testHookAfterTipHead func()

func queryTipMetadata(ctx context.Context, tipStmt, nextOrgVerStmt *sql.Stmt) (TipMetadata, uint32, error) {
	var m TipMetadata
	var keyVer, inFlight, minOrgVer, maxOrgVer, orgNonIdle int
	var pageCount uint32
	var rotState string
	if err := tipStmt.QueryRowContext(ctx).Scan(
		&m.InstallationID, &keyVer, &rotState, &inFlight,
		&minOrgVer, &maxOrgVer, &orgNonIdle,
		&m.AuditPosition.EventOrder, &m.AuditPosition.EventID,
		&pageCount,
	); err != nil {
		return TipMetadata{}, 0, fmt.Errorf("replication: read tip metadata: %w", err)
	}
	if testHookAfterTipHead != nil {
		testHookAfterTipHead()
	}
	orgsMatch := minOrgVer == keyVer && maxOrgVer == keyVer
	m.Idle = rotState == "idle" && inFlight == 0 && orgsMatch && orgNonIdle == 0
	if m.Idle && keyVer > 0 {
		m.RequiredKeyVersions = []int{keyVer}
	} else if !orgsMatch {
		vers, tooMany, err := queryDistinctOrgKeyVersions(ctx, nextOrgVerStmt, minOrgVer, maxOrgVer, keyVer)
		if err != nil {
			return TipMetadata{}, 0, err
		}
		m.RequiredKeyVersions = vers
		m.TooManyKeyVersions = tooMany
	}
	return m, pageCount, nil
}

// readTipMetadataInTx reads tip metadata on conn inside an already-open read
// transaction (such as SnapshotBase's pinned final snapshot).
func readTipMetadataInTx(ctx context.Context, conn *sql.Conn) (TipMetadata, uint32, error) {
	stmt, err := prepareTipStmt(ctx, conn)
	if err != nil {
		return TipMetadata{}, 0, err
	}
	defer stmt.Close()
	nextStmt, err := prepareNextOrgVerStmt(ctx, conn)
	if err != nil {
		return TipMetadata{}, 0, err
	}
	defer nextStmt.Close()
	return queryTipMetadata(ctx, stmt, nextStmt)
}

// ReadTipMetadata reads installation id, active Root KEK version, idle state,
// and AuditPosition on conn inside a single consistent read snapshot.
func ReadTipMetadata(ctx context.Context, conn *sql.Conn) (TipMetadata, error) {
	if _, err := conn.ExecContext(ctx, "BEGIN DEFERRED"); err != nil {
		return TipMetadata{}, fmt.Errorf("replication: begin tip metadata read: %w", err)
	}
	defer func() { _, _ = conn.ExecContext(context.Background(), "ROLLBACK") }()
	m, _, err := readTipMetadataInTx(ctx, conn)
	return m, err
}

// BuildLiveTree reads every logical database page from sqlite_dbpage on conn
// inside a consistent read snapshot and returns its RFC 6962 Merkle tree.
func BuildLiveTree(ctx context.Context, conn *sql.Conn, pageSize, maxPages int) (*replica.Tree, error) {
	if _, err := conn.ExecContext(ctx, "BEGIN DEFERRED"); err != nil {
		return nil, fmt.Errorf("replication: begin live tree read: %w", err)
	}
	defer func() { _, _ = conn.ExecContext(context.Background(), "ROLLBACK") }()
	rows, err := conn.QueryContext(ctx, "SELECT pgno, data FROM sqlite_dbpage ORDER BY pgno")
	if err != nil {
		return nil, fmt.Errorf("replication: query sqlite_dbpage: %w", err)
	}
	defer rows.Close()
	var leaves []replica.Digest
	for expected := uint32(1); rows.Next(); expected++ {
		var pgno uint32
		var data []byte
		if err := rows.Scan(&pgno, &data); err != nil {
			return nil, fmt.Errorf("replication: scan sqlite_dbpage: %w", err)
		}
		if pgno != expected || len(data) != pageSize || len(leaves) >= maxPages {
			return nil, fmt.Errorf("replication: invalid sqlite_dbpage row (pgno=%d want=%d len=%d)", pgno, expected, len(data))
		}
		leaves = append(leaves, replica.LeafHash(data))
	}
	if err := rows.Err(); err != nil || len(leaves) == 0 {
		return nil, fmt.Errorf("replication: sqlite_dbpage read failed (pages=%d err=%v)", len(leaves), err)
	}
	return replica.NewTree(pageSize, maxPages, leaves)
}
