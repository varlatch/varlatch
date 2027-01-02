// SPDX-License-Identifier: AGPL-3.0-or-later

package replication_test

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	_ "modernc.org/sqlite"

	"github.com/varlatch/varlatch/go/lib/storage"
	"github.com/varlatch/varlatch/go/lib/storage/wal"
	"github.com/varlatch/varlatch/go/server/replication"
)

const testSchemaSQL = `
CREATE TABLE installation (
	id TEXT NOT NULL PRIMARY KEY,
	root_kek_version INTEGER NOT NULL DEFAULT 1,
	key_rotation_state TEXT NOT NULL DEFAULT 'idle'
) STRICT;
CREATE TABLE organizations (
	id TEXT NOT NULL PRIMARY KEY,
	root_kek_version INTEGER NOT NULL DEFAULT 1,
	key_rotation_state TEXT NOT NULL DEFAULT 'idle'
) STRICT;
CREATE INDEX organizations_root_kek_version_idx
	ON organizations (root_kek_version);
CREATE INDEX organizations_non_idle_idx
	ON organizations (key_rotation_state) WHERE key_rotation_state <> 'idle';
CREATE TABLE root_kek_versions (
	version INTEGER NOT NULL PRIMARY KEY,
	state TEXT NOT NULL
) STRICT;
CREATE UNIQUE INDEX root_kek_versions_one_in_flight
	ON root_kek_versions (1) WHERE state IN ('pending', 'aborting');
CREATE TABLE audit_events (
	event_order INTEGER NOT NULL PRIMARY KEY,
	id TEXT NOT NULL UNIQUE
) STRICT;
CREATE TABLE kv (
	k TEXT NOT NULL PRIMARY KEY,
	v BLOB NOT NULL
) STRICT;
INSERT INTO installation (id, root_kek_version, key_rotation_state) VALUES ('inst_test1', 1, 'idle');
INSERT INTO organizations (id, root_kek_version, key_rotation_state) VALUES ('org_1', 1, 'idle');
INSERT INTO root_kek_versions (version, state) VALUES (1, 'active');
`

func openTestDB(t testing.TB, dbPath string, col *replication.PageCollector, enabled bool, resume *wal.Cursor) *storage.DB {
	t.Helper()
	var capOpts *storage.CaptureOptions
	if col != nil {
		capOpts = &storage.CaptureOptions{
			Enabled:     enabled,
			Consumer:    col,
			Resume:      resume,
			OnResultGen: col.HandleResult,
		}
	}
	db, err := storage.Open(context.Background(), storage.Options{
		Path:         dbPath,
		WALBound:     8 << 20,
		PassiveEvery: time.Hour,
		Capture:      capOpts,
	})
	if err != nil {
		t.Fatalf("storage.Open: %v", err)
	}
	return db
}

func initTestSchema(t testing.TB, db *storage.DB) {
	t.Helper()
	if err := db.Write(context.Background(), func(tx *storage.Tx) error {
		_, err := tx.ExecContext(context.Background(), testSchemaSQL)
		return err
	}); err != nil {
		t.Fatalf("init schema: %v", err)
	}
}

func seedOrgs(t testing.TB, db *storage.DB, total int) {
	t.Helper()
	ctx := context.Background()
	const chunk = 500
	for start := 2; start <= total; start += chunk {
		end := min(total, start+chunk-1)
		var sb strings.Builder
		sb.WriteString("INSERT INTO organizations (id, root_kek_version, key_rotation_state) VALUES ")
		for i := start; i <= end; i++ {
			if i > start {
				sb.WriteByte(',')
			}
			fmt.Fprintf(&sb, "('org_%05d', 1, 'idle')", i)
		}
		q := sb.String()
		if err := db.Write(ctx, func(tx *storage.Tx) error {
			_, err := tx.ExecContext(ctx, q)
			return err
		}); err != nil {
			t.Fatalf("seed orgs %d..%d: %v", start, end, err)
		}
	}
}

func armTestCapture(t testing.TB, db *storage.DB, col *replication.PageCollector) uint64 {
	t.Helper()
	gen := db.RearmCapture(col.SetGeneration)
	if _, err := db.CaptureCatchUp(); err != nil {
		t.Fatalf("CaptureCatchUp: %v", err)
	}
	if !db.MarkCaptureVerified(gen) {
		t.Fatalf("MarkCaptureVerified(%d) returned false", gen)
	}
	col.DrainTick()
	return gen
}

func runConcurrentWriteBurst(t testing.TB, db *storage.DB, workers, perWorker int) []time.Duration {
	t.Helper()
	ctx := context.Background()
	latencies := make([]time.Duration, workers*perWorker)
	var errCount atomic.Int64
	var wg sync.WaitGroup
	payload := make([]byte, 8192)
	for i := range payload {
		payload[i] = byte(i*31 + 7)
	}
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func(w int) {
			defer wg.Done()
			for i := 0; i < perWorker; i++ {
				key := fmt.Sprintf("w%d-i%d", w, i)
				t0 := time.Now()
				err := db.Write(ctx, func(tx *storage.Tx) error {
					_, e := tx.ExecContext(ctx, "INSERT INTO kv(k, v) VALUES (?, ?)", key, payload)
					return e
				})
				latencies[w*perWorker+i] = time.Since(t0)
				if err != nil {
					errCount.Add(1)
				}
			}
		}(w)
	}
	wg.Wait()
	if errCount.Load() != 0 {
		t.Fatalf("db.Write errors = %d, want 0", errCount.Load())
	}
	slices.Sort(latencies)
	return latencies
}

// Initialize schema BEFORE arming capture, assert healthy
// armed state immediately before releasing workers, exceed TickMapCapBytes
// mid-burst while consumer stays blocked, verify single OnBroken notification
// and zero write errors, and compare against a matched capture-off baseline.
func TestTickCapBreakNeverBlocksWrites(t *testing.T) {
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "varlatch-on.db")

	var brokenCalls atomic.Int64
	brokenReasons := make(chan string, 4)
	col := replication.NewPageCollector(replication.CollectorOptions{
		TickMapCapBytes:     24 << 10, // 24 KiB: exceeded mid-burst by 8 KiB writes
		BaseOverlayCapBytes: 16 << 10,
		OnBroken: func(_ uint64, reason string) {
			brokenCalls.Add(1)
			select {
			case brokenReasons <- reason:
			default:
			}
		},
	})
	db := openTestDB(t, dbPath, col, false, nil)
	defer func() { _ = col.Close(); _ = db.Close() }()
	initTestSchema(t, db)
	if err := db.OnWriterRead(func(c *sql.Conn) error {
		_, err := c.ExecContext(context.Background(), "PRAGMA wal_checkpoint(TRUNCATE)")
		return err
	}); err != nil {
		t.Fatalf("checkpoint before arm: %v", err)
	}
	armTestCapture(t, db, col)

	if !db.CaptureEnabled() {
		t.Fatalf("expected capture enabled immediately before workload")
	}
	if broken, reason := col.Broken(); broken {
		t.Fatalf("expected healthy collector before workload, got broken=%q", reason)
	}
	if brokenCalls.Load() != 0 {
		t.Fatalf("OnBroken called %d times before workload", brokenCalls.Load())
	}

	unblockConsumer := make(chan struct{})
	var consumerWG sync.WaitGroup
	consumerWG.Add(1)
	go func() {
		defer consumerWG.Done()
		<-unblockConsumer
	}()
	defer func() {
		close(unblockConsumer)
		consumerWG.Wait()
	}()

	const workers = 4
	const perWorker = 30
	onLat := runConcurrentWriteBurst(t, db, workers, perWorker)

	broken, reason := col.Broken()
	if !broken || reason != replication.ReasonTickTooLarge {
		t.Fatalf("collector Broken=(%v, %q), want (true, %q)", broken, reason, replication.ReasonTickTooLarge)
	}
	if db.CaptureEnabled() {
		t.Fatalf("expected SyncWALCapture disabled immediately after tick cap break")
	}
	if got := brokenCalls.Load(); got != 1 {
		t.Fatalf("OnBroken called %d times for a single break, want 1", got)
	}

	offDB := openTestDB(t, filepath.Join(dir, "varlatch-off.db"), nil, false, nil)
	defer func() { _ = offDB.Close() }()
	initTestSchema(t, offDB)
	offLat := runConcurrentWriteBurst(t, offDB, workers, perWorker)

	p50 := func(d []time.Duration) time.Duration { return d[len(d)/2] }
	p99 := func(d []time.Duration) time.Duration { return d[(len(d)*99)/100] }
	t.Logf("Row10 capture-on  (%d commits): p50=%s p99=%s max=%s", len(onLat), p50(onLat), p99(onLat), onLat[len(onLat)-1])
	t.Logf("Row10 capture-off (%d commits): p50=%s p99=%s max=%s", len(offLat), p50(offLat), p99(offLat), offLat[len(offLat)-1])

	// Exact-limit overwrite of an existing tick page succeeds without breaking.
	var exactCalls atomic.Int64
	colExact := replication.NewPageCollector(replication.CollectorOptions{
		TickMapCapBytes:     8192,
		BaseOverlayCapBytes: 8192,
		OnBroken:            func(uint64, string) { exactCalls.Add(1) },
	})
	colExact.SetGeneration(1)
	p4k := make([]byte, 4096)
	p4kAlt := make([]byte, 4096)
	p4kAlt[0] = 0xAB
	if err := colExact.OnCommitPagesGen(1, []wal.PageRef{{Pgno: 1, Data: p4k}, {Pgno: 2, Data: p4k}}, 2); err != nil {
		t.Fatalf("fill exact tick limit: %v", err)
	}
	if err := colExact.OnCommitPagesGen(1, []wal.PageRef{{Pgno: 1, Data: p4kAlt}}, 2); err != nil {
		t.Fatalf("exact-limit overwrite of existing page failed: %v", err)
	}
	if broken, _ := colExact.Broken(); broken || exactCalls.Load() != 0 {
		t.Fatalf("exact-limit overwrite unexpectedly broke collector")
	}
	if err := colExact.OnCommitPagesGen(1, []wal.PageRef{{Pgno: 3, Data: p4k}}, 3); !errors.Is(err, replication.ErrTickTooLarge) {
		t.Fatalf("exceed tick cap err = %v, want ErrTickTooLarge", err)
	}
	colExact.HandleResult(1, wal.Result{}, replication.ErrTickTooLarge, storage.AnomalyConsumerStop)
	if got := exactCalls.Load(); got != 1 {
		t.Fatalf("OnBroken calls after cap break + HandleResult = %d, want 1", got)
	}

	// Base overlay under cap and overflow cap.
	colOv := replication.NewPageCollector(replication.CollectorOptions{
		TickMapCapBytes:     1 << 20,
		BaseOverlayCapBytes: 8192,
	})
	colOv.SetGeneration(1)
	tok1 := colOv.BeginOverlay()
	if err := colOv.OnCommitPagesGen(1, []wal.PageRef{{Pgno: 1, Data: p4k}, {Pgno: 2, Data: p4k}}, 2); err != nil {
		t.Fatalf("overlay under cap: %v", err)
	}
	pages, dbSize, err := colOv.EndOverlay(tok1)
	if err != nil || len(pages) != 2 || dbSize != 2 {
		t.Fatalf("EndOverlay under cap = (len=%d dbSize=%d err=%v), want (2, 2, nil)", len(pages), dbSize, err)
	}
	tok2 := colOv.BeginOverlay()
	if err := colOv.OnCommitPagesGen(1, []wal.PageRef{{Pgno: 1, Data: p4k}, {Pgno: 2, Data: p4k}, {Pgno: 3, Data: p4k}}, 3); err != nil {
		t.Fatalf("overlay overflow must not break tick: %v", err)
	}
	if _, _, err := colOv.EndOverlay(tok2); !errors.Is(err, replication.ErrOverlayTooLarge) {
		t.Fatalf("EndOverlay overflow err = %v, want ErrOverlayTooLarge", err)
	}
}

// Raw-connection commit before cutover, missing baseline, AND resumed cursor
// with NeedsVerification (including after an offline foreign write + TRUNCATE
// followed by an owned TRUNCATE) must fail closed until MarkCaptureVerified(gen)
// or a fresh base clears NeedsVerification.
func TestCutoverTickForeignCommitAndNoBaseline(t *testing.T) {
	ctx := context.Background()

	t.Run("foreign_commit_before_cutover_breaks", func(t *testing.T) {
		dir := t.TempDir()
		dbPath := filepath.Join(dir, "varlatch.db")
		var brokenCalls atomic.Int64
		col := replication.NewPageCollector(replication.CollectorOptions{
			OnBroken: func(uint64, string) { brokenCalls.Add(1) },
		})
		db := openTestDB(t, dbPath, col, false, nil)
		defer func() { _ = col.Close(); _ = db.Close() }()
		initTestSchema(t, db)
		armTestCapture(t, db, col)

		if err := db.Write(ctx, func(tx *storage.Tx) error {
			_, err := tx.ExecContext(ctx, "INSERT INTO audit_events(event_order, id) VALUES (100, 'evt_100')")
			return err
		}); err != nil {
			t.Fatalf("owned write 100: %v", err)
		}
		cut1, err := col.CutoverTick(ctx, db)
		if err != nil || cut1.Batch.Broken || cut1.Tip.AuditPosition.EventOrder != 100 {
			t.Fatalf("initial CutoverTick = (%+v, %v), want event 100 unbroken", cut1, err)
		}

		raw, err := sql.Open("sqlite", "file:"+dbPath+"?_pragma=busy_timeout(5000)")
		if err != nil {
			t.Fatalf("open raw sqlite: %v", err)
		}
		if _, err := raw.ExecContext(ctx, "INSERT INTO audit_events(event_order, id) VALUES (101, 'evt_101')"); err != nil {
			_ = raw.Close()
			t.Fatalf("raw insert 101: %v", err)
		}
		_ = raw.Close()

		cut2, err := col.CutoverTick(ctx, db)
		if err == nil {
			t.Fatalf("CutoverTick after foreign commit succeeded with tip=%+v, want error", cut2.Tip)
		}
		if !cut2.Batch.Broken || cut2.Batch.BrokenReason != "foreign write detected" {
			t.Fatalf("cut2.Batch = %+v, want Broken=true foreign write detected", cut2.Batch)
		}
		if cut2.Tip.AuditPosition.EventOrder != 0 {
			t.Fatalf("cut2 returned foreign AuditPosition=%+v, want zero", cut2.Tip.AuditPosition)
		}
		if db.CaptureEnabled() {
			t.Fatalf("expected capture disabled after foreign commit at cutover")
		}
		if brokenCalls.Load() != 1 {
			t.Fatalf("OnBroken calls = %d, want 1", brokenCalls.Load())
		}
	})

	t.Run("no_trusted_baseline_fails_closed", func(t *testing.T) {
		dir := t.TempDir()
		dbPath := filepath.Join(dir, "varlatch.db")
		col := replication.NewPageCollector(replication.CollectorOptions{})
		db := openTestDB(t, dbPath, col, false, nil)
		defer func() { _ = col.Close(); _ = db.Close() }()
		initTestSchema(t, db)

		db.RearmCapture(col.SetGeneration)
		cut, err := col.CutoverTick(ctx, db)
		if !errors.Is(err, storage.ErrNoTrustedBaseline) {
			t.Fatalf("CutoverTick without baseline err = %v, want ErrNoTrustedBaseline", err)
		}
		if !cut.Batch.Broken || db.CaptureEnabled() {
			t.Fatalf("expected chain broken and capture disabled, got broken=%v enabled=%v", cut.Batch.Broken, db.CaptureEnabled())
		}
	})

	t.Run("resumed_offline_truncate_and_owned_truncate_still_fails_until_verified", func(t *testing.T) {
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
		if err != nil || !cut1.Cursor.Valid || cut1.Tip.AuditPosition.EventOrder != 100 {
			t.Fatalf("cut1 = (%+v, %v)", cut1, err)
		}
		savedCursor := cut1.Cursor
		var savedRoot [32]byte
		if err := db1.OnWriterRead(func(c *sql.Conn) error {
			tr, terr := replication.BuildLiveTree(ctx, c, 4096, 1<<16)
			if terr != nil {
				return terr
			}
			savedRoot = tr.Root()
			return nil
		}); err != nil {
			t.Fatalf("build saved tree on db1: %v", err)
		}
		_ = col1.Close()
		if err := db1.Close(); err != nil {
			t.Fatalf("close db1: %v", err)
		}

		// Offline foreign commit event 101 + TRUNCATE while owner is stopped.
		raw, err := sql.Open("sqlite", "file:"+dbPath+"?_pragma=busy_timeout(5000)&_pragma=journal_mode(WAL)")
		if err != nil {
			t.Fatalf("open raw: %v", err)
		}
		if _, err := raw.ExecContext(ctx, "INSERT INTO audit_events(event_order, id) VALUES (101, 'evt_101')"); err != nil {
			_ = raw.Close()
			t.Fatalf("raw insert 101: %v", err)
		}
		if _, err := raw.ExecContext(ctx, "PRAGMA wal_checkpoint(TRUNCATE)"); err != nil {
			_ = raw.Close()
			t.Fatalf("raw truncate: %v", err)
		}
		_ = raw.Close()

		// Reopen with savedCursor; startup CatchUp saves current data_version and sets NeedsVerification.
		col2 := replication.NewPageCollector(replication.CollectorOptions{})
		db2 := openTestDB(t, dbPath, col2, true, &savedCursor)
		defer func() { _ = col2.Close(); _ = db2.Close() }()
		if !db2.CaptureStats().NeedsVerification {
			t.Fatalf("expected NeedsVerification=true after resumed open")
		}

		// Perform an owned snapshot (triggers owned TRUNCATE): must NOT clear NeedsVerification.
		if _, err := db2.Snapshot(ctx, filepath.Join(dir, "snap.db"), storage.Unpaced); err != nil {
			t.Fatalf("Snapshot: %v", err)
		}
		if !db2.CaptureStats().NeedsVerification {
			t.Fatalf("owned Snapshot/TRUNCATE must not clear NeedsVerification")
		}

		// CutoverTick MUST fail closed with ErrNeedsVerification without
		// destroying capture state; the subsequent digest check detects the
		// offline write + TRUNCATE and breaks the chain.
		cut2, err := col2.CutoverTick(ctx, db2)
		if !errors.Is(err, storage.ErrNeedsVerification) {
			t.Fatalf("CutoverTick on unverified resumed cursor err = %v (tip=%+v), want ErrNeedsVerification", err, cut2.Tip)
		}
		if cut2.Tip.AuditPosition.EventOrder != 0 || cut2.Batch.Broken || !db2.CaptureEnabled() || !db2.CaptureStats().NeedsVerification {
			t.Fatalf("expected non-destructive refusal (zero tip, capture still enabled & NeedsVerification); got tip=%+v broken=%v enabled=%v needsVer=%v",
				cut2.Tip, cut2.Batch.Broken, db2.CaptureEnabled(), db2.CaptureStats().NeedsVerification)
		}
		var liveRoot [32]byte
		if err := db2.OnWriterRead(func(c *sql.Conn) error {
			tr, terr := replication.BuildLiveTree(ctx, c, 4096, 1<<16)
			if terr != nil {
				return terr
			}
			liveRoot = tr.Root()
			return nil
		}); err != nil {
			t.Fatalf("build live tree on db2: %v", err)
		}
		if liveRoot == savedRoot {
			t.Fatalf("offline write + TRUNCATE was not detected by live digest check")
		}
		col2.Disable()
		db2.SetCaptureEnabled(false)
		if db2.CaptureEnabled() {
			t.Fatalf("expected capture disabled after digest mismatch break")
		}
	})

	t.Run("mark_verified_requires_matching_gen_and_allows_cutover", func(t *testing.T) {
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

		col2 := replication.NewPageCollector(replication.CollectorOptions{})
		db2 := openTestDB(t, dbPath, col2, true, &savedCursor)
		defer func() { _ = col2.Close(); _ = db2.Close() }()
		gen := db2.CaptureGeneration()
		if db2.MarkCaptureVerified(gen + 1) {
			t.Fatalf("MarkCaptureVerified succeeded with wrong generation")
		}
		if !db2.CaptureStats().NeedsVerification {
			t.Fatalf("wrong generation cleared NeedsVerification")
		}
		if !db2.MarkCaptureVerified(gen) {
			t.Fatalf("MarkCaptureVerified failed for current generation %d", gen)
		}
		if db2.CaptureStats().NeedsVerification {
			t.Fatalf("NeedsVerification still set after MarkCaptureVerified")
		}
		cut2, err := col2.CutoverTick(ctx, db2)
		if err != nil || cut2.Batch.Broken || cut2.Tip.AuditPosition.EventOrder != 100 {
			t.Fatalf("CutoverTick after MarkCaptureVerified = (%+v, %v), want event 100 healthy", cut2, err)
		}
	})
}

// End-to-end generation isolation through real storage, including pausing a
// nonempty cutover right after the tick swap while RearmCapture starts.
func TestGenerationIsolationThroughRealStorage(t *testing.T) {
	ctx := context.Background()

	t.Run("paused_cutover_blocks_rearm_and_matches_gen_pages_cursor", func(t *testing.T) {
		dir := t.TempDir()
		col := replication.NewPageCollector(replication.CollectorOptions{})
		db := openTestDB(t, filepath.Join(dir, "paused.db"), col, false, nil)
		defer func() { _ = col.Close(); _ = db.Close() }()
		initTestSchema(t, db)
		gen1 := armTestCapture(t, db, col)

		if err := db.Write(ctx, func(tx *storage.Tx) error {
			if _, err := tx.ExecContext(ctx, "INSERT INTO audit_events(event_order, id) VALUES (1, 'evt_1')"); err != nil {
				return err
			}
			_, err := tx.ExecContext(ctx, "INSERT INTO kv(k, v) VALUES ('k1', X'DEADBEEF')")
			return err
		}); err != nil {
			t.Fatalf("write nonempty tick: %v", err)
		}

		swapped := make(chan struct{})
		releaseSwap := make(chan struct{})
		var swapOnce, releaseOnce sync.Once
		release := func() { releaseOnce.Do(func() { col.SetCutoverHookAfterSwapForTest(nil); close(releaseSwap) }) }
		defer release()
		col.SetCutoverHookAfterSwapForTest(func() {
			swapOnce.Do(func() {
				close(swapped)
				<-releaseSwap
			})
		})

		type cutRes struct {
			cut replication.TickCutover
			err error
		}
		cutDone := make(chan cutRes, 1)
		go func() {
			c, err := col.CutoverTick(ctx, db)
			cutDone <- cutRes{c, err}
		}()

		<-swapped
		rearmDone := make(chan uint64, 1)
		go func() {
			rearmDone <- db.RearmCapture(col.SetGeneration)
		}()

		select {
		case g := <-rearmDone:
			release()
			<-cutDone
			t.Fatalf("RearmCapture returned gen %d before paused CutoverTick released lock", g)
		case <-time.After(30 * time.Millisecond):
		}

		release()

		cr := <-cutDone
		gen2 := <-rearmDone
		if cr.err != nil {
			t.Fatalf("paused CutoverTick err = %v", cr.err)
		}
		if gen2 <= gen1 {
			t.Fatalf("gen2=%d <= gen1=%d", gen2, gen1)
		}
		if cr.cut.Generation != gen1 {
			t.Fatalf("cut.Generation = %d, want %d", cr.cut.Generation, gen1)
		}
		if cr.cut.Batch.Broken || cr.cut.Batch.Commits == 0 || len(cr.cut.Batch.Pages) == 0 {
			t.Fatalf("expected nonempty unbroken batch, got %+v", cr.cut.Batch)
		}
		if !cr.cut.Cursor.Valid || cr.cut.Cursor.Frames == 0 {
			t.Fatalf("expected valid nonzero cursor matching gen1 swap, got %+v", cr.cut.Cursor)
		}
		if cr.cut.Tip.AuditPosition.EventOrder != 1 {
			t.Fatalf("cut.Tip.AuditPosition = %+v, want event 1", cr.cut.Tip.AuditPosition)
		}
	})

	t.Run("in_flight_delivery_across_rearm_barrier", func(t *testing.T) {
		dir := t.TempDir()
		dbPath := filepath.Join(dir, "varlatch.db")

		inDeliver := make(chan struct{})
		releaseDeliver := make(chan struct{})
		var pauseOnce sync.Once
		var brokenCalls atomic.Int64
		col := replication.NewPageCollector(replication.CollectorOptions{
			OnBroken: func(uint64, string) { brokenCalls.Add(1) },
		})
		db, err := storage.Open(ctx, storage.Options{
			Path:         dbPath,
			WALBound:     8 << 20,
			PassiveEvery: time.Hour,
			Capture: &storage.CaptureOptions{
				Enabled:  false,
				Consumer: col,
				OnResultGen: func(gen uint64, res wal.Result, err error, anomaly storage.CaptureAnomaly) bool {
					if anomaly != storage.AnomalyNone {
						pauseOnce.Do(func() {
							close(inDeliver)
							<-releaseDeliver
						})
					}
					return col.HandleResult(gen, res, err, anomaly)
				},
			},
		})
		if err != nil {
			t.Fatalf("storage.Open: %v", err)
		}
		defer func() { _ = col.Close(); _ = db.Close() }()
		initTestSchema(t, db)
		oldGen := armTestCapture(t, db, col)

		raw, err := sql.Open("sqlite", "file:"+dbPath+"?_pragma=busy_timeout(5000)")
		if err != nil {
			t.Fatalf("open raw: %v", err)
		}
		if _, err := raw.ExecContext(ctx, "INSERT INTO kv(k, v) VALUES ('foreign', X'01')"); err != nil {
			_ = raw.Close()
			t.Fatalf("raw insert: %v", err)
		}
		_ = raw.Close()

		writeDone := make(chan error, 1)
		go func() {
			writeDone <- db.Write(ctx, func(tx *storage.Tx) error {
				_, err := tx.ExecContext(ctx, "INSERT INTO kv(k, v) VALUES ('owned', X'02')")
				return err
			})
		}()

		<-inDeliver
		rearmDone := make(chan uint64, 1)
		go func() {
			rearmDone <- db.RearmCapture(col.SetGeneration)
		}()

		select {
		case g := <-rearmDone:
			t.Fatalf("RearmCapture finished (gen=%d) while oldGen=%d delivery was in flight", g, oldGen)
		case <-time.After(30 * time.Millisecond):
		}

		close(releaseDeliver)
		newGen := <-rearmDone
		if err := <-writeDone; err != nil {
			t.Fatalf("owned write: %v", err)
		}
		if newGen <= oldGen {
			t.Fatalf("newGen=%d <= oldGen=%d", newGen, oldGen)
		}
		if broken, reason := col.Broken(); broken {
			t.Fatalf("oldGen delivery leaked into newGen=%d: broken=%q", newGen, reason)
		}
		if !db.CaptureEnabled() {
			t.Fatalf("expected capture enabled on newGen=%d", newGen)
		}
		if _, err := db.CaptureCatchUp(); err != nil {
			t.Fatalf("CaptureCatchUp on newGen: %v", err)
		}
		col.DrainTick()

		beforeDropped := col.StaleDropped()
		if err := col.OnCommitPagesGen(oldGen, []wal.PageRef{{Pgno: 1, Data: make([]byte, 4096)}}, 1); err != nil {
			t.Fatalf("stale OnCommitPagesGen err = %v", err)
		}
		if stopped := col.HandleResult(oldGen, wal.Result{}, errors.New("late"), storage.AnomalyForeignWrite); stopped {
			t.Fatalf("stale HandleResult returned stop=true")
		}
		if got := col.StaleDropped() - beforeDropped; got != 2 {
			t.Fatalf("StaleDropped delta = %d, want 2", got)
		}
		if broken, _ := col.Broken(); broken {
			t.Fatalf("stale oldGen delivery broke newGen collector")
		}
		if b := col.DrainTick(); len(b.Pages) != 0 || b.Commits != 0 {
			t.Fatalf("stale oldGen pages leaked into newGen tick: commits=%d pages=%d", b.Commits, len(b.Pages))
		}
	})
}

// Overlay tokens bind BeginOverlay/EndOverlay to their exact generation and
// open instance; a replacement overlay on a newer generation never satisfies an
// invalidated older token.
func TestOverlayInvalidatedOnBreakAndGenChange(t *testing.T) {
	p4k := make([]byte, 4096)
	p4k2 := make([]byte, 4096)
	p4k2[0] = 0x77

	t.Run("break_after_first_page_in_overlay", func(t *testing.T) {
		col := replication.NewPageCollector(replication.CollectorOptions{
			TickMapCapBytes:     4096,
			BaseOverlayCapBytes: 64 << 10,
		})
		col.SetGeneration(1)
		tok := col.BeginOverlay()

		err := col.OnCommitPagesGen(1, []wal.PageRef{{Pgno: 1, Data: p4k}, {Pgno: 2, Data: p4k}}, 2)
		if !errors.Is(err, replication.ErrTickTooLarge) {
			t.Fatalf("OnCommitPagesGen err = %v, want ErrTickTooLarge", err)
		}
		pages, dbSize, ovErr := col.EndOverlay(tok)
		if !errors.Is(ovErr, replication.ErrOverlayBroken) || pages != nil || dbSize != 0 {
			t.Fatalf("EndOverlay = (len=%d dbSize=%d err=%v), want (nil, 0, ErrOverlayBroken)", len(pages), dbSize, ovErr)
		}
	})

	t.Run("replacement_overlay_does_not_satisfy_old_token", func(t *testing.T) {
		col := replication.NewPageCollector(replication.CollectorOptions{
			TickMapCapBytes:     64 << 10,
			BaseOverlayCapBytes: 64 << 10,
		})
		// Gen 1 opens overlay and captures page 1.
		col.SetGeneration(1)
		tok1 := col.BeginOverlay()
		if err := col.OnCommitPagesGen(1, []wal.PageRef{{Pgno: 1, Data: p4k}}, 1); err != nil {
			t.Fatalf("gen1 OnCommitPagesGen: %v", err)
		}
		// Rearm / SetGeneration(2) invalidates gen 1 overlay; gen 2 opens replacement overlay and captures page 2.
		col.SetGeneration(2)
		tok2 := col.BeginOverlay()
		if err := col.OnCommitPagesGen(2, []wal.PageRef{{Pgno: 2, Data: p4k2}}, 2); err != nil {
			t.Fatalf("gen2 OnCommitPagesGen: %v", err)
		}
		// Gen 1 caller ends its old token: must fail with ErrOverlayBroken and NOT consume gen 2's overlay.
		if pages, dbSize, err := col.EndOverlay(tok1); !errors.Is(err, replication.ErrOverlayBroken) || pages != nil || dbSize != 0 {
			t.Fatalf("old tok1 EndOverlay = (len=%d dbSize=%d err=%v), want (nil, 0, ErrOverlayBroken)", len(pages), dbSize, err)
		}
		// Gen 2 caller still receives its own overlay pages cleanly.
		pages, dbSize, err := col.EndOverlay(tok2)
		if err != nil || dbSize != 2 || len(pages) != 1 || pages[2][0] != 0x77 {
			t.Fatalf("gen2 tok2 EndOverlay = (len=%d dbSize=%d err=%v), want page 2 intact", len(pages), dbSize, err)
		}
	})

	t.Run("disable_invalidates_open_overlay", func(t *testing.T) {
		col := replication.NewPageCollector(replication.CollectorOptions{
			TickMapCapBytes:     64 << 10,
			BaseOverlayCapBytes: 64 << 10,
		})
		col.SetGeneration(1)
		tok := col.BeginOverlay()
		if err := col.OnCommitPagesGen(1, []wal.PageRef{{Pgno: 1, Data: p4k}}, 1); err != nil {
			t.Fatalf("OnCommitPagesGen: %v", err)
		}
		col.Disable()
		pages, _, ovErr := col.EndOverlay(tok)
		if !errors.Is(ovErr, replication.ErrOverlayBroken) || pages != nil {
			t.Fatalf("EndOverlay after Disable = (len=%d err=%v), want (nil, ErrOverlayBroken)", len(pages), ovErr)
		}
	})
}

// Non-idle cutover (installation state, pending/aborting version,
// off-version organization, or non-idle organization) breaks the chain permanently,
// populates RequiredKeyVersions with all versions in use on off-version orgs,
// and generation-tags OnBroken so a paused stale notification after rearm is
// ignored by a consumer on the new generation.
func TestNonIdleCutoverBreaksChainPermanently(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "varlatch.db")

	var dbRef atomic.Pointer[storage.DB]
	var brokenCalls atomic.Int64
	var lastBrokenGen atomic.Uint64
	var brokenReason atomic.Value
	var offWriterOK atomic.Bool

	col := replication.NewPageCollector(replication.CollectorOptions{
		OnBroken: func(gen uint64, reason string) {
			brokenCalls.Add(1)
			lastBrokenGen.Store(gen)
			brokenReason.Store(reason)
			if d := dbRef.Load(); d != nil {
				if err := d.OnWriterRead(func(*sql.Conn) error { return nil }); err == nil {
					offWriterOK.Store(true)
				}
			}
		},
	})
	db := openTestDB(t, dbPath, col, false, nil)
	dbRef.Store(db)
	defer func() { _ = col.Close(); _ = db.Close() }()
	initTestSchema(t, db)
	gen1 := armTestCapture(t, db, col)

	execSQL := func(q string) {
		t.Helper()
		if err := db.Write(ctx, func(tx *storage.Tx) error { _, err := tx.ExecContext(ctx, q); return err }); err != nil {
			t.Fatalf("exec %q: %v", q, err)
		}
	}

	// Installation rewrapping breaks and discards the tick.
	execSQL("UPDATE installation SET key_rotation_state = 'rewrapping'")
	execSQL("INSERT INTO kv(k, v) VALUES ('during_rot', X'CAFE')")

	cut, err := col.CutoverTick(ctx, db)
	if err != nil {
		t.Fatalf("non-idle CutoverTick err = %v", err)
	}
	if cut.Tip.Idle || cut.Tip.RequiredKeyVersions != nil {
		t.Fatalf("cut.Tip = %+v, want Idle=false", cut.Tip)
	}
	if !cut.Batch.Broken || cut.Batch.BrokenReason != replication.ReasonNotIdle || cut.Batch.Pages != nil {
		t.Fatalf("cut.Batch = %+v, want Broken=true ReasonNotIdle nil pages", cut.Batch)
	}
	if db.CaptureEnabled() {
		t.Fatalf("capture must be disabled after non-idle break")
	}
	if brokenCalls.Load() != 1 || lastBrokenGen.Load() != gen1 || brokenReason.Load() != replication.ReasonNotIdle || !offWriterOK.Load() {
		t.Fatalf("OnBroken state: calls=%d gen=%d(want %d) reason=%v offWriterOK=%v",
			brokenCalls.Load(), lastBrokenGen.Load(), gen1, brokenReason.Load(), offWriterOK.Load())
	}

	// Restore idle without rearming: old chain must NOT resume.
	execSQL("UPDATE installation SET key_rotation_state = 'idle'")
	cutRetry, retryErr := col.CutoverTick(ctx, db)
	if !errors.Is(retryErr, storage.ErrCaptureDisabled) || !cutRetry.Batch.Broken {
		t.Fatalf("CutoverTick after restoring idle = (broken=%v err=%v), want ErrCaptureDisabled + broken", cutRetry.Batch.Broken, retryErr)
	}

	// Idle installation at v2 with one org still on v1 blocks cutover AND
	// reports RequiredKeyVersions=[1, 2] (never omits v1).
	armTestCapture(t, db, col)
	execSQL("INSERT INTO root_kek_versions (version, state) VALUES (2, 'active')")
	execSQL("UPDATE installation SET root_kek_version = 2, key_rotation_state = 'idle'")
	execSQL("INSERT INTO organizations (id, root_kek_version, key_rotation_state) VALUES ('org_v2', 2, 'idle')")
	cutOffVer, err := col.CutoverTick(ctx, db)
	if err != nil {
		t.Fatalf("off-version CutoverTick err = %v", err)
	}
	if cutOffVer.Tip.Idle || !slices.Equal(cutOffVer.Tip.RequiredKeyVersions, []int{1, 2}) {
		t.Fatalf("off-version cut.Tip = %+v, want Idle=false RequiredKeyVersions=[1 2]", cutOffVer.Tip)
	}
	if !cutOffVer.Batch.Broken || cutOffVer.Batch.BrokenReason != replication.ReasonNotIdle || db.CaptureEnabled() {
		t.Fatalf("off-version org did not break chain: broken=%v reason=%q enabled=%v",
			cutOffVer.Batch.Broken, cutOffVer.Batch.BrokenReason, db.CaptureEnabled())
	}
	execSQL("UPDATE organizations SET root_kek_version = 2 WHERE id = 'org_1'")

	// Idle installation with one org in key_rotation_state='rewrapping' blocks cutover.
	armTestCapture(t, db, col)
	execSQL("UPDATE organizations SET key_rotation_state = 'rewrapping' WHERE id = 'org_1'")
	cutOrgState, err := col.CutoverTick(ctx, db)
	if err != nil {
		t.Fatalf("non-idle org CutoverTick err = %v", err)
	}
	if cutOrgState.Tip.Idle || !cutOrgState.Batch.Broken || cutOrgState.Batch.BrokenReason != replication.ReasonNotIdle || db.CaptureEnabled() {
		t.Fatalf("non-idle org did not break chain: tip=%+v broken=%v enabled=%v", cutOrgState.Tip, cutOrgState.Batch.Broken, db.CaptureEnabled())
	}
	execSQL("UPDATE organizations SET key_rotation_state = 'idle' WHERE id = 'org_1'")

	// Pending and aborting rows in root_kek_versions also break the chain.
	for _, state := range []string{"pending", "aborting"} {
		armTestCapture(t, db, col)
		execSQL(fmt.Sprintf("INSERT INTO root_kek_versions (version, state) VALUES (3, '%s')", state))
		c, cerr := col.CutoverTick(ctx, db)
		if cerr != nil || !c.Batch.Broken || c.Batch.BrokenReason != replication.ReasonNotIdle || db.CaptureEnabled() {
			t.Fatalf("state=%s cutover = (broken=%v reason=%q enabled=%v err=%v)", state, c.Batch.Broken, c.Batch.BrokenReason, db.CaptureEnabled(), cerr)
		}
		execSQL("DELETE FROM root_kek_versions WHERE version = 3")
	}

	// Paused off-writer ReasonNotIdle notification from genA after rearm to
	// genB carries genA so a consumer tracking activeGen=genB ignores it.
	t.Run("stale_non_idle_notification_ignored_after_rearm", func(t *testing.T) {
		var activeGen atomic.Uint64
		var activeStopped atomic.Int64
		var staleIgnored atomic.Int64

		colX1 := replication.NewPageCollector(replication.CollectorOptions{
			OnBroken: func(gen uint64, _ string) {
				if gen != activeGen.Load() {
					staleIgnored.Add(1)
					return
				}
				activeStopped.Add(1)
			},
		})
		dbX1 := openTestDB(t, filepath.Join(t.TempDir(), "x1.db"), colX1, false, nil)
		defer func() { _ = colX1.Close(); _ = dbX1.Close() }()
		initTestSchema(t, dbX1)
		genA := armTestCapture(t, dbX1, colX1)
		activeGen.Store(genA)

		if err := dbX1.Write(ctx, func(tx *storage.Tx) error {
			_, err := tx.ExecContext(ctx, "UPDATE installation SET key_rotation_state = 'rewrapping'")
			return err
		}); err != nil {
			t.Fatalf("set rewrapping: %v", err)
		}

		paused := make(chan struct{})
		release := make(chan struct{})
		var once sync.Once
		colX1.SetCutoverHookBeforeNotifyForTest(func() {
			once.Do(func() {
				close(paused)
				<-release
			})
		})

		done := make(chan error, 1)
		go func() {
			_, cerr := colX1.CutoverTick(ctx, dbX1)
			done <- cerr
		}()

		<-paused
		// Rotation completes and host rearms to genB before the stale notification fires.
		if err := dbX1.Write(ctx, func(tx *storage.Tx) error {
			_, err := tx.ExecContext(ctx, "UPDATE installation SET key_rotation_state = 'idle'")
			return err
		}); err != nil {
			t.Fatalf("restore idle: %v", err)
		}
		genB := armTestCapture(t, dbX1, colX1)
		activeGen.Store(genB)
		if genB <= genA {
			t.Fatalf("genB=%d <= genA=%d", genB, genA)
		}

		colX1.SetCutoverHookBeforeNotifyForTest(nil)
		close(release)
		if err := <-done; err != nil {
			t.Fatalf("CutoverTick genA err = %v", err)
		}
		if staleIgnored.Load() != 1 || activeStopped.Load() != 0 {
			t.Fatalf("notification gating: staleIgnored=%d activeStopped=%d, want (1, 0)", staleIgnored.Load(), activeStopped.Load())
		}
		if broken, _ := colX1.Broken(); broken || !dbX1.CaptureEnabled() {
			t.Fatalf("genB must remain healthy after stale genA notification")
		}
	})

	// Legacy schema fallback when root_kek_versions does not exist.
	execSQL("DROP TABLE root_kek_versions")
	if err := db.OnWriterRead(func(c *sql.Conn) error {
		m, err := replication.ReadTipMetadata(ctx, c)
		if err != nil {
			return err
		}
		if !m.Idle || !slices.Equal(m.RequiredKeyVersions, []int{2}) {
			return fmt.Errorf("legacy schema tip = %+v, want Idle=true [2]", m)
		}
		return nil
	}); err != nil {
		t.Fatalf("legacy schema ReadTipMetadata: %v", err)
	}
}

// Verify the writer-side tip query uses organizations_root_kek_version_idx
// and organizations_non_idle_idx with zero full table scan and zero TEMP B-TREE,
// and verify empty cutovers carry forward DBSize and LastCommitAt.
func TestIdleQueryBoundedAndEmptyCutoverCarriesSize(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	col := replication.NewPageCollector(replication.CollectorOptions{})
	db := openTestDB(t, filepath.Join(dir, "varlatch.db"), col, false, nil)
	defer func() { _ = col.Close(); _ = db.Close() }()
	initTestSchema(t, db)
	armTestCapture(t, db, col)

	seedOrgs(t, db, 1000)

	cut1, err := col.CutoverTick(ctx, db)
	if err != nil || cut1.Batch.Broken || !cut1.Tip.Idle {
		t.Fatalf("cut1 = (%+v, %v), want healthy idle", cut1, err)
	}
	if cut1.Batch.DBSize == 0 || cut1.LastCommitAt.IsZero() {
		t.Fatalf("cut1 DBSize=%d LastCommitAt=%v, want nonzero", cut1.Batch.DBSize, cut1.LastCommitAt)
	}

	cut2, err := col.CutoverTick(ctx, db)
	if err != nil || cut2.Batch.Broken {
		t.Fatalf("cut2 = (%+v, %v)", cut2, err)
	}
	if cut2.Batch.Commits != 0 || cut2.Batch.DBSize != cut1.Batch.DBSize || !cut2.LastCommitAt.Equal(cut1.LastCommitAt) {
		t.Fatalf("empty cutover mismatch: commits=%d dbSize=%d(want %d) lastCommit=%v(want %v)",
			cut2.Batch.Commits, cut2.Batch.DBSize, cut1.Batch.DBSize, cut2.LastCommitAt, cut1.LastCommitAt)
	}

	// Verify the query plan uses both indexes on organizations with zero full table scan.
	if err := db.OnWriterRead(func(c *sql.Conn) error {
		q := replication.TipMetadataQueryForTest()
		rows, err := c.QueryContext(ctx, "EXPLAIN QUERY PLAN "+q)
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
			low := strings.ToLower(detail)
			if strings.Contains(low, "organizations") && !strings.Contains(low, "using covering index") && !strings.Contains(low, "using index") {
				return fmt.Errorf("tip query plan scans organizations table without index: %s", detail)
			}
			if strings.Contains(low, "temp b-tree") {
				return fmt.Errorf("tip query plan uses temp b-tree: %s", detail)
			}
		}
		joined := strings.Join(plan, "\n")
		t.Logf("TipMetadata EXPLAIN QUERY PLAN:\n%s", joined)
		if !strings.Contains(joined, "organizations_root_kek_version_idx") {
			return fmt.Errorf("missing organizations_root_kek_version_idx in plan:\n%s", joined)
		}
		if !strings.Contains(joined, "organizations_non_idle_idx") {
			return fmt.Errorf("missing organizations_non_idle_idx in plan:\n%s", joined)
		}
		return rows.Err()
	}); err != nil {
		t.Fatalf("EXPLAIN QUERY PLAN check: %v", err)
	}
}

// Atomic tick cutover under concurrent writes: shadow DB reconstructed from
// drained pages must always match cut.Tip.AuditPosition exactly.
func TestCutoverTickAtomicityUnderConcurrentWrites(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "varlatch.db")
	col := replication.NewPageCollector(replication.CollectorOptions{})
	db, err := storage.Open(ctx, storage.Options{
		Path:         dbPath,
		ReadConns:    1,
		WALBound:     8 << 20,
		PassiveEvery: time.Hour,
		Capture: &storage.CaptureOptions{
			Enabled:     false,
			Consumer:    col,
			OnResultGen: col.HandleResult,
		},
	})
	if err != nil {
		t.Fatalf("storage.Open: %v", err)
	}
	defer func() { _ = col.Close(); _ = db.Close() }()
	initTestSchema(t, db)
	armTestCapture(t, db, col)

	shadowPages := make(map[uint32][]byte)
	var shadowDBSize uint32
	if err := db.OnWriterRead(func(c *sql.Conn) error {
		rows, err := c.QueryContext(ctx, "SELECT pgno, data FROM sqlite_dbpage ORDER BY pgno")
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var pgno uint32
			var data []byte
			if err := rows.Scan(&pgno, &data); err != nil {
				return err
			}
			cp := make([]byte, len(data))
			copy(cp, data)
			shadowPages[pgno] = cp
			if pgno > shadowDBSize {
				shadowDBSize = pgno
			}
		}
		col.DrainTick()
		return rows.Err()
	}); err != nil {
		t.Fatalf("snapshot shadow pages: %v", err)
	}

	stopWriter := make(chan struct{})
	var writerWG sync.WaitGroup
	writerWG.Add(1)
	go func() {
		defer writerWG.Done()
		for n := int64(1); ; n++ {
			select {
			case <-stopWriter:
				return
			default:
			}
			id := fmt.Sprintf("evt_%06d", n)
			if err := db.Write(ctx, func(tx *storage.Tx) error {
				_, err := tx.ExecContext(ctx, "INSERT INTO audit_events(event_order, id) VALUES (?, ?)", n, id)
				return err
			}); err != nil {
				return
			}
		}
	}()
	defer func() {
		close(stopWriter)
		writerWG.Wait()
	}()

	shadowPath := filepath.Join(dir, "shadow.db")
	const cutovers = 60
	var cutDurations []time.Duration
	var readerWG sync.WaitGroup
	defer readerWG.Wait()
	for i := 0; i < cutovers; i++ {
		time.Sleep(500 * time.Microsecond)
		var releaseReader func()
		if i%5 == 0 {
			rc, rerr := db.Reader().Conn(ctx)
			if rerr != nil {
				t.Fatalf("hold reader conn: %v", rerr)
			}
			done := make(chan struct{})
			readerWG.Add(1)
			go func() {
				defer readerWG.Done()
				select {
				case <-time.After(25 * time.Millisecond):
				case <-done:
				}
				_ = rc.Close()
			}()
			releaseReader = func() { close(done) }
		}
		cut, err := col.CutoverTick(ctx, db)
		if releaseReader != nil {
			releaseReader()
		}
		if err != nil {
			t.Fatalf("CutoverTick #%d: %v", i, err)
		}
		if cut.Batch.Broken {
			t.Fatalf("CutoverTick #%d broken: %s", i, cut.Batch.BrokenReason)
		}
		cutDurations = append(cutDurations, cut.CutoverDuration)

		for pgno, data := range cut.Batch.Pages {
			cp := make([]byte, len(data))
			copy(cp, data)
			shadowPages[pgno] = cp
		}
		if cut.Batch.DBSize > 0 {
			for pgno := range shadowPages {
				if pgno > cut.Batch.DBSize {
					delete(shadowPages, pgno)
				}
			}
			shadowDBSize = cut.Batch.DBSize
		}

		img := make([]byte, int(shadowDBSize)*4096)
		for pgno := uint32(1); pgno <= shadowDBSize; pgno++ {
			copy(img[(pgno-1)*4096:pgno*4096], shadowPages[pgno])
		}
		if err := os.WriteFile(shadowPath, img, 0o600); err != nil {
			t.Fatalf("write shadow.db: %v", err)
		}
		ro, err := sql.Open("sqlite", "file:"+shadowPath+"?mode=ro&immutable=1")
		if err != nil {
			t.Fatalf("open shadow.db: %v", err)
		}
		var gotOrder int64
		var gotID string
		err = ro.QueryRow("SELECT coalesce(max(event_order), 0), coalesce((SELECT id FROM audit_events ORDER BY event_order DESC LIMIT 1), '') FROM audit_events").Scan(&gotOrder, &gotID)
		_ = ro.Close()
		if err != nil {
			t.Fatalf("query shadow.db at cutover #%d: %v", i, err)
		}
		if gotOrder != cut.Tip.AuditPosition.EventOrder || gotID != cut.Tip.AuditPosition.EventID {
			t.Fatalf("cutover #%d non-atomic AuditPosition: shadow=(%d, %q) != cut.Tip=(%d, %q)",
				i, gotOrder, gotID, cut.Tip.AuditPosition.EventOrder, cut.Tip.AuditPosition.EventID)
		}
	}

	slices.Sort(cutDurations)
	t.Logf("CutoverTick under concurrent writes (%d samples): p50=%s p99=%s",
		len(cutDurations), cutDurations[len(cutDurations)/2], cutDurations[(len(cutDurations)*99)/100])
}

// Measure the complete CutoverTick writer operation at 1, 1,000, and 10,000
// organizations (non-race, target < 100 us p99).
func BenchmarkTickCutoverByOrgCount(b *testing.B) {
	ctx := context.Background()
	for _, orgCount := range []int{1, 1000, 10000} {
		b.Run(fmt.Sprintf("orgs=%d", orgCount), func(b *testing.B) {
			dir := b.TempDir()
			col := replication.NewPageCollector(replication.CollectorOptions{})
			db := openTestDB(b, filepath.Join(dir, "varlatch.db"), col, false, nil)
			defer func() { _ = col.Close(); _ = db.Close() }()
			initTestSchema(b, db)

			if orgCount > 1 {
				seedOrgs(b, db, orgCount)
			}
			if err := db.Write(ctx, func(tx *storage.Tx) error {
				for i := 1; i <= 50; i++ {
					if _, err := tx.ExecContext(ctx, "INSERT INTO audit_events(event_order, id) VALUES (?, ?)", i, fmt.Sprintf("evt_%d", i)); err != nil {
						return err
					}
				}
				return nil
			}); err != nil {
				b.Fatalf("seed audit_events: %v", err)
			}
			armTestCapture(b, db, col)

			if _, err := col.CutoverTick(ctx, db); err != nil {
				b.Fatalf("warmup CutoverTick: %v", err)
			}

			durs := make([]time.Duration, 0, b.N)
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				cut, err := col.CutoverTick(ctx, db)
				if err != nil {
					b.Fatalf("CutoverTick: %v", err)
				}
				if cut.Batch.Broken || !cut.Tip.Idle {
					b.Fatalf("unexpected cutover state: broken=%v idle=%v", cut.Batch.Broken, cut.Tip.Idle)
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
		})
	}
}
