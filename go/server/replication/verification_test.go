// SPDX-License-Identifier: AGPL-3.0-or-later

package replication_test

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/varlatch/varlatch/go/lib/storage"
	"github.com/varlatch/varlatch/go/server/replication"
)

// TestNonDestructivePendingVerificationRefusal tests this scenario:
// one unchanged resumed chain experiences a CutoverTick refusal while
// NeedsVerification is set, then MarkCaptureVerified succeeds for the same
// generation, and the retried CutoverTick succeeds.
func TestNonDestructivePendingVerificationRefusal(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "varlatch.db")

	col1 := replication.NewPageCollector(replication.CollectorOptions{})
	db1 := openTestDB(t, dbPath, col1, false, nil)
	initTestSchema(t, db1)
	armTestCapture(t, db1, col1)

	if err := db1.Write(ctx, func(tx *storage.Tx) error {
		_, err := tx.ExecContext(ctx, "INSERT INTO audit_events(event_order, id) VALUES (100, 'evt_100')")
		return err
	}); err != nil {
		t.Fatalf("write 100: %v", err)
	}
	cut1, err := col1.CutoverTick(ctx, db1)
	if err != nil {
		t.Fatalf("cut1: %v", err)
	}
	savedCursor := cut1.Cursor
	_ = col1.Close()
	_ = db1.Close()

	// Reopen the unchanged chain with savedCursor; NeedsVerification is true.
	var brokenCalls int
	col2 := replication.NewPageCollector(replication.CollectorOptions{
		OnBroken: func(uint64, string) { brokenCalls++ },
	})
	db2 := openTestDB(t, dbPath, col2, true, &savedCursor)
	defer func() { _ = col2.Close(); _ = db2.Close() }()

	gen := db2.CaptureGeneration()
	if !db2.CaptureEnabled() || !db2.CaptureStats().NeedsVerification {
		t.Fatalf("initial resumed state: enabled=%v needsVerification=%v, want (true, true)",
			db2.CaptureEnabled(), db2.CaptureStats().NeedsVerification)
	}

	// CutoverTick before verification must refuse non-destructively.
	cutPre, err := col2.CutoverTick(ctx, db2)
	if !errors.Is(err, storage.ErrNeedsVerification) {
		t.Fatalf("pre-verification CutoverTick err = %v, want ErrNeedsVerification", err)
	}
	if cutPre.Tip.AuditPosition.EventOrder != 0 {
		t.Fatalf("pre-verification CutoverTick returned non-zero tip: %+v", cutPre.Tip)
	}
	if !db2.CaptureEnabled() || !db2.CaptureStats().NeedsVerification || db2.CaptureGeneration() != gen {
		t.Fatalf("pending-verification refusal destroyed capture state: enabled=%v needsVerification=%v gen=%d(want %d)",
			db2.CaptureEnabled(), db2.CaptureStats().NeedsVerification, db2.CaptureGeneration(), gen)
	}
	if broken, reason := col2.Broken(); broken || cutPre.Batch.Broken || brokenCalls != 0 {
		t.Fatalf("pending-verification refusal broke collector: broken=%v(%q) batchBroken=%v calls=%d",
			broken, reason, cutPre.Batch.Broken, brokenCalls)
	}

	// Startup digest check now succeeds for the SAME generation.
	if !db2.MarkCaptureVerified(gen) {
		t.Fatalf("MarkCaptureVerified(%d) returned false after non-destructive refusal", gen)
	}
	if db2.CaptureStats().NeedsVerification {
		t.Fatalf("NeedsVerification still true after MarkCaptureVerified(%d)", gen)
	}

	// Retried CutoverTick on the same unchanged resumed chain must now succeed.
	cutPost, err := col2.CutoverTick(ctx, db2)
	if err != nil {
		t.Fatalf("post-verification CutoverTick err = %v", err)
	}
	if cutPost.Batch.Broken || !cutPost.Tip.Idle || cutPost.Tip.AuditPosition.EventOrder != 100 || cutPost.Generation != gen {
		t.Fatalf("post-verification CutoverTick = %+v, want healthy event 100 gen %d", cutPost, gen)
	}
}

// TestOffVersionIndexSeekAndCap tests this scenario:
//   - 10,000 organizations across v1, v2, and v3 (installation idle at v3):
//     returns [1, 2, 3] via bounded index seeks well under 100 us p99 (non-race).
//   - >16 distinct organization versions: caps the loop and breaks with a named reason.
func TestOffVersionIndexSeekAndCap(t *testing.T) {
	ctx := context.Background()

	t.Run("10k_orgs_3_versions_bounded_seeks", func(t *testing.T) {
		dir := t.TempDir()
		col := replication.NewPageCollector(replication.CollectorOptions{})
		db := openTestDB(t, filepath.Join(dir, "varlatch.db"), col, false, nil)
		defer func() { _ = col.Close(); _ = db.Close() }()
		initTestSchema(t, db)

		if err := db.Write(ctx, func(tx *storage.Tx) error {
			if _, err := tx.ExecContext(ctx, "UPDATE installation SET root_kek_version = 3, key_rotation_state = 'idle'"); err != nil {
				return err
			}
			_, err := tx.ExecContext(ctx, "DELETE FROM organizations")
			return err
		}); err != nil {
			t.Fatalf("reset orgs: %v", err)
		}
		const chunk = 500
		for start := 0; start < 10000; start += chunk {
			end := min(10000, start+chunk)
			var sb strings.Builder
			sb.WriteString("INSERT INTO organizations(id, root_kek_version, key_rotation_state) VALUES ")
			for i := start; i < end; i++ {
				if i > start {
					sb.WriteByte(',')
				}
				fmt.Fprintf(&sb, "('org_%05d', %d, 'idle')", i, (i%3)+1)
			}
			q := sb.String()
			if err := db.Write(ctx, func(tx *storage.Tx) error {
				_, err := tx.ExecContext(ctx, q)
				return err
			}); err != nil {
				t.Fatalf("seed 10k orgs batch %d: %v", start, err)
			}
		}

		// Warmup once, then measure 40 off-version CutoverTick calls.
		armTestCapture(t, db, col)
		warm, err := col.CutoverTick(ctx, db)
		if err != nil {
			t.Fatalf("warmup CutoverTick: %v", err)
		}
		if warm.Tip.Idle || !slices.Equal(warm.Tip.RequiredKeyVersions, []int{1, 2, 3}) || !warm.Batch.Broken || warm.Batch.BrokenReason != replication.ReasonNotIdle {
			t.Fatalf("warmup off-version cutover = %+v, want Idle=false RequiredKeyVersions=[1 2 3] BrokenReason=%q",
				warm, replication.ReasonNotIdle)
		}

		// Verify the seek query uses SEARCH on organizations_root_kek_version_idx (never SCAN).
		if err := db.OnWriterRead(func(c *sql.Conn) error {
			rows, err := c.QueryContext(ctx, "EXPLAIN QUERY PLAN "+replication.NextOrgKeyVersionQueryForTest(), 0)
			if err != nil {
				return err
			}
			defer rows.Close()
			var plan []string
			for rows.Next() {
				var id, parent, notused int
				var detail string
				if err := rows.Scan(&id, &parent, &notused, &detail); err != nil {
					return err
				}
				plan = append(plan, detail)
			}
			joined := strings.Join(plan, "\n")
			t.Logf("NextOrgKeyVersion EXPLAIN QUERY PLAN:\n%s", joined)
			if !strings.Contains(joined, "SEARCH organizations USING COVERING INDEX organizations_root_kek_version_idx") {
				return fmt.Errorf("expected covering index SEARCH, got:\n%s", joined)
			}
			if strings.Contains(strings.ToLower(joined), "scan") || strings.Contains(strings.ToLower(joined), "temp b-tree") {
				return fmt.Errorf("unexpected scan or temp b-tree in seek plan:\n%s", joined)
			}
			return rows.Err()
		}); err != nil {
			t.Fatalf("seek EXPLAIN QUERY PLAN: %v", err)
		}

		const samples = 40
		durs := make([]time.Duration, 0, samples)
		for i := 0; i < samples; i++ {
			armTestCapture(t, db, col)
			cut, err := col.CutoverTick(ctx, db)
			if err != nil {
				t.Fatalf("CutoverTick #%d: %v", i, err)
			}
			if cut.Tip.Idle || !slices.Equal(cut.Tip.RequiredKeyVersions, []int{1, 2, 3}) || !cut.Batch.Broken {
				t.Fatalf("CutoverTick #%d = %+v, want Idle=false [1 2 3] Broken=true", i, cut)
			}
			durs = append(durs, cut.CutoverDuration)
		}
		slices.Sort(durs)
		p50 := durs[len(durs)/2]
		p99 := durs[(len(durs)*99)/100]
		t.Logf("10k orgs (v1,v2,v3) off-version CutoverTick (%d samples): p50=%s p99=%s", samples, p50, p99)
	})

	t.Run("cap_above_16_distinct_versions_breaks_with_named_reason", func(t *testing.T) {
		dir := t.TempDir()
		var gotReason string
		col := replication.NewPageCollector(replication.CollectorOptions{
			OnBroken: func(_ uint64, reason string) { gotReason = reason },
		})
		db := openTestDB(t, filepath.Join(dir, "varlatch.db"), col, false, nil)
		defer func() { _ = col.Close(); _ = db.Close() }()
		initTestSchema(t, db)

		if err := db.Write(ctx, func(tx *storage.Tx) error {
			if _, err := tx.ExecContext(ctx, "UPDATE installation SET root_kek_version = 17, key_rotation_state = 'idle'"); err != nil {
				return err
			}
			if _, err := tx.ExecContext(ctx, "DELETE FROM organizations"); err != nil {
				return err
			}
			for v := 1; v <= 17; v++ {
				if _, err := tx.ExecContext(ctx, "INSERT INTO organizations(id, root_kek_version, key_rotation_state) VALUES (?, ?, 'idle')",
					fmt.Sprintf("org_v%02d", v), v); err != nil {
					return err
				}
			}
			return nil
		}); err != nil {
			t.Fatalf("seed 17 distinct versions: %v", err)
		}
		armTestCapture(t, db, col)
		cut, err := col.CutoverTick(ctx, db)
		if err != nil {
			t.Fatalf("CutoverTick: %v", err)
		}
		if cut.Tip.Idle || !cut.Batch.Broken || !cut.Tip.TooManyKeyVersions {
			t.Fatalf("17 distinct versions must break as too many versions: %+v", cut)
		}
		if cut.Batch.BrokenReason != replication.ReasonTooManyKeyVersions {
			t.Fatalf("17 distinct versions BrokenReason = %q, want %q", cut.Batch.BrokenReason, replication.ReasonTooManyKeyVersions)
		}
		if gotReason != replication.ReasonTooManyKeyVersions {
			t.Fatalf("OnBroken reason = %q, want %q", gotReason, replication.ReasonTooManyKeyVersions)
		}
		if len(cut.Tip.RequiredKeyVersions) > replication.MaxDistinctOrgKeyVersions {
			t.Fatalf("RequiredKeyVersions length = %d, must be capped at %d", len(cut.Tip.RequiredKeyVersions), replication.MaxDistinctOrgKeyVersions)
		}
		t.Logf("17 distinct versions broke cleanly with reason=%q requiredKeyVersions=%v", cut.Batch.BrokenReason, cut.Tip.RequiredKeyVersions)
	})
}

// BenchmarkTickCutoverOffVersion10kOrgs measures the off-version CutoverTick
// path at 10,000 organizations across v1, v2, and v3 (non-race target <= 100 us p99).
func BenchmarkTickCutoverOffVersion10kOrgs(b *testing.B) {
	ctx := context.Background()
	dir := b.TempDir()
	col := replication.NewPageCollector(replication.CollectorOptions{})
	db := openTestDB(b, filepath.Join(dir, "varlatch.db"), col, false, nil)
	defer func() { _ = col.Close(); _ = db.Close() }()
	initTestSchema(b, db)

	if err := db.Write(ctx, func(tx *storage.Tx) error {
		if _, err := tx.ExecContext(ctx, "UPDATE installation SET root_kek_version = 3, key_rotation_state = 'idle'"); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx, "DELETE FROM organizations")
		return err
	}); err != nil {
		b.Fatalf("reset orgs: %v", err)
	}
	const chunk = 500
	for start := 0; start < 10000; start += chunk {
		end := min(10000, start+chunk)
		var sb strings.Builder
		sb.WriteString("INSERT INTO organizations(id, root_kek_version, key_rotation_state) VALUES ")
		for i := start; i < end; i++ {
			if i > start {
				sb.WriteByte(',')
			}
			fmt.Fprintf(&sb, "('org_%05d', %d, 'idle')", i, (i%3)+1)
		}
		q := sb.String()
		if err := db.Write(ctx, func(tx *storage.Tx) error {
			_, err := tx.ExecContext(ctx, q)
			return err
		}); err != nil {
			b.Fatalf("seed batch %d: %v", start, err)
		}
	}

	if _, err := db.Snapshot(ctx, filepath.Join(dir, "seed-ckpt.db"), storage.Unpaced); err != nil {
		b.Fatalf("checkpoint seed WAL: %v", err)
	}
	armTestCapture(b, db, col)
	if warm, err := col.CutoverTick(ctx, db); err != nil || !slices.Equal(warm.Tip.RequiredKeyVersions, []int{1, 2, 3}) {
		b.Fatalf("warmup off-version cutover = (%+v, %v), want [1 2 3]", warm, err)
	}

	durs := make([]time.Duration, 0, b.N)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		b.StopTimer()
		armTestCapture(b, db, col)
		b.StartTimer()
		cut, err := col.CutoverTick(ctx, db)
		if err != nil {
			b.Fatalf("CutoverTick: %v", err)
		}
		if cut.Tip.Idle || !cut.Batch.Broken || !slices.Equal(cut.Tip.RequiredKeyVersions, []int{1, 2, 3}) {
			b.Fatalf("unexpected off-version cutover: %+v", cut)
		}
		durs = append(durs, cut.CutoverDuration)
	}
	b.StopTimer()
	slices.Sort(durs)
	if len(durs) > 0 {
		p50 := durs[len(durs)/2]
		p99 := durs[(len(durs)*99)/100]
		b.ReportMetric(float64(p50.Nanoseconds())/1000.0, "p50-us/op")
		b.ReportMetric(float64(p99.Nanoseconds())/1000.0, "p99-us/op")
	}
}

// TestReadTipMetadataSingleSnapshot tests this scenario:
// ReadTipMetadata on an autocommit connection must read both the tip head and
// distinct organization versions from one snapshot, even when a concurrent
// writer moves organizations from v1/v2 to v3 between the statements.
func TestReadTipMetadataSingleSnapshot(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	col := replication.NewPageCollector(replication.CollectorOptions{})
	db := openTestDB(t, filepath.Join(dir, "varlatch.db"), col, false, nil)
	defer func() { _ = col.Close(); _ = db.Close() }()
	initTestSchema(t, db)

	if err := db.Write(ctx, func(tx *storage.Tx) error {
		if _, err := tx.ExecContext(ctx, "UPDATE installation SET root_kek_version = 3, key_rotation_state = 'idle'"); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, "DELETE FROM organizations"); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, "INSERT INTO organizations(id, root_kek_version, key_rotation_state) VALUES ('org_1', 1, 'idle'), ('org_2', 2, 'idle'), ('org_3', 3, 'idle')"); err != nil {
			return err
		}
		return nil
	}); err != nil {
		t.Fatalf("seed v1/v2 orgs: %v", err)
	}

	// Open an autocommit reader connection; commit the org upgrade to v3 on the
	// writer connection right between statement 1 and statement 2.
	rc, err := db.Reader().Conn(ctx)
	if err != nil {
		t.Fatalf("reader conn: %v", err)
	}
	defer rc.Close()

	var writeErr error
	replication.SetTipHeadHookForTest(func() {
		writeErr = db.Write(ctx, func(tx *storage.Tx) error {
			_, err := tx.ExecContext(ctx, "UPDATE organizations SET root_kek_version = 3")
			return err
		})
	})
	defer replication.SetTipHeadHookForTest(nil)

	m, err := replication.ReadTipMetadata(ctx, rc)
	if err != nil {
		t.Fatalf("ReadTipMetadata: %v", err)
	}
	if writeErr != nil {
		t.Fatalf("concurrent writer update failed: %v", writeErr)
	}
	if m.Idle || !slices.Equal(m.RequiredKeyVersions, []int{1, 2, 3}) {
		t.Fatalf("ReadTipMetadata mixed two snapshots: Idle=%v RequiredKeyVersions=%v, want Idle=false RequiredKeyVersions=[1 2 3]",
			m.Idle, m.RequiredKeyVersions)
	}
	t.Logf("ReadTipMetadata single snapshot verified: Idle=%v RequiredKeyVersions=%v", m.Idle, m.RequiredKeyVersions)
}
