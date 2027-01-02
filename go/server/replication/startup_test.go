// SPDX-License-Identifier: AGPL-3.0-or-later

package replication_test

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/binary"
	"errors"
	"fmt"
	"hash/crc32"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	_ "modernc.org/sqlite"

	"github.com/varlatch/varlatch/go/lib/backup"
	"github.com/varlatch/varlatch/go/lib/replica"
	"github.com/varlatch/varlatch/go/lib/storage"
	"github.com/varlatch/varlatch/go/lib/storage/wal"
	"github.com/varlatch/varlatch/go/server/replication"
)

func readLiveTree(t testing.TB, db *storage.DB) *replica.Tree {
	t.Helper()
	var tree *replica.Tree
	if err := db.OnWriterRead(func(c *sql.Conn) error {
		var err error
		tree, err = replication.BuildLiveTree(context.Background(), c, 4096, replica.MaxTreePages)
		return err
	}); err != nil {
		t.Fatalf("BuildLiveTree: %v", err)
	}
	return tree
}

func seedChainState(t *testing.T, db *storage.DB, store *replication.LeafStore, col *replication.PageCollector) (replication.ChainState, *replica.Tree) {
	t.Helper()
	col.DrainTick()
	tree := readLiveTree(t, db)
	cid, err := replica.NewChainID()
	if err != nil {
		t.Fatalf("NewChainID: %v", err)
	}
	salt, err := replication.NewChainSalt()
	if err != nil {
		t.Fatalf("NewChainSalt: %v", err)
	}
	if err := store.WriteLeaves(cid, tree); err != nil {
		t.Fatalf("WriteLeaves: %v", err)
	}
	st := replication.ChainState{
		FormatVersion:   1,
		ChainID:         cid,
		ChainSalt:       salt,
		LastSeq:         0,
		LastStateDigest: tree.Root(),
		PageSize:        4096,
		PageCount:       uint32(tree.Pages()),
		Cursor:          db.CaptureCursor(),
	}
	if err := store.SaveState(st); err != nil {
		t.Fatalf("SaveState: %v", err)
	}
	return st, tree
}

func commitTickToStore(t *testing.T, db *storage.DB, store *replication.LeafStore, col *replication.PageCollector, tree *replica.Tree, st replication.ChainState) replication.ChainState {
	t.Helper()
	cut, err := col.CutoverTick(context.Background(), db)
	if err != nil {
		t.Fatalf("CutoverTick: %v", err)
	}
	if cut.Batch.Broken {
		t.Fatalf("unexpected broken batch: %s", cut.Batch.BrokenReason)
	}
	entries := make([]replication.LeafEntry, 0, len(cut.Batch.Pages))
	for pgno, data := range cut.Batch.Pages {
		h := replica.LeafHash(data)
		if err := tree.Set(pgno, h); err != nil {
			t.Fatalf("tree.Set(%d): %v", pgno, err)
		}
		entries = append(entries, replication.LeafEntry{Pgno: pgno, Hash: h})
	}
	if cut.Batch.DBSize > 0 {
		if err := tree.Truncate(int(cut.Batch.DBSize)); err != nil {
			t.Fatalf("tree.Truncate(%d): %v", cut.Batch.DBSize, err)
		}
	}
	st.LastSeq++
	st.LastStateDigest = tree.Root()
	st.PageCount = uint32(tree.Pages())
	st.Cursor = cut.Cursor
	st.LastAuditPosition = cut.Tip.AuditPosition
	if err := store.AppendJournal(st.LastSeq, st.PageCount, st.LastStateDigest, entries); err != nil {
		t.Fatalf("AppendJournal: %v", err)
	}
	if err := store.SaveState(st); err != nil {
		t.Fatalf("SaveState: %v", err)
	}
	return st
}

func rawSQLiteExec(t *testing.T, dbPath string, stmts ...string) {
	t.Helper()
	raw, err := sql.Open("sqlite", dbPath+"?_pragma=busy_timeout(5000)&_pragma=journal_mode(WAL)")
	if err != nil {
		t.Fatalf("raw sql.Open: %v", err)
	}
	defer raw.Close()
	for _, s := range stmts {
		if _, err := raw.Exec(s); err != nil {
			t.Fatalf("raw exec %q: %v", s, err)
		}
	}
}

// Writes before catch-up (including an offline foreign commit with
// an empty WAL and an explicitly invalid persisted cursor) are always caught by
// live sqlite_dbpage comparison at startup.
func TestStartupRecoverPreCatchUpWriteCaughtByDigest(t *testing.T) {
	ctx := context.Background()

	t.Run("clean_restart_continues", func(t *testing.T) {
		dir := t.TempDir()
		dbPath := filepath.Join(dir, "varlatch.db")
		store := replication.NewLeafStore(dir)
		col1 := replication.NewPageCollector(replication.CollectorOptions{})
		db1 := openTestDB(t, dbPath, col1, true, nil)
		initTestSchema(t, db1)
		st, tree := seedChainState(t, db1, store, col1)

		if err := db1.Write(ctx, func(tx *storage.Tx) error {
			_, err := tx.ExecContext(ctx, "INSERT INTO kv(k, v) VALUES ('k1', zeroblob(128))")
			return err
		}); err != nil {
			t.Fatalf("write k1: %v", err)
		}
		st = commitTickToStore(t, db1, store, col1, tree, st)
		_ = col1.Close()
		if err := db1.Close(); err != nil {
			t.Fatalf("close db1: %v", err)
		}

		col2 := replication.NewPageCollector(replication.CollectorOptions{})
		db2 := openTestDB(t, dbPath, col2, true, &st.Cursor)
		defer func() { _ = col2.Close(); _ = db2.Close() }()

		res, err := replication.StartupRecover(ctx, replication.StartupOptions{
			Store: store, DB: db2, Collector: col2,
		})
		if err != nil {
			t.Fatalf("StartupRecover: %v", err)
		}
		if res.Action != replication.ActionContinue {
			t.Fatalf("Action = %v (reason=%q), want ActionContinue", res.Action, res.Reason)
		}
		if !res.VerifiedDigest {
			t.Fatalf("expected VerifiedDigest=true on resumed chain")
		}
		live := readLiveTree(t, db2)
		if res.Tree.Root() != live.Root() {
			t.Fatalf("recovered root %s != live root %s", res.Tree.Root(), live.Root())
		}
		// MarkCaptureVerified ran inside StartupRecover, so CutoverTick works immediately.
		if cut, cerr := col2.CutoverTick(ctx, db2); cerr != nil || cut.Batch.Broken {
			t.Fatalf("CutoverTick after verified StartupRecover = (broken=%v err=%v), want healthy", cut.Batch.Broken, cerr)
		}
	})

	t.Run("empty_wal_foreign_commit_with_invalid_persisted_cursor_rebases", func(t *testing.T) {
		dir := t.TempDir()
		dbPath := filepath.Join(dir, "varlatch.db")
		store := replication.NewLeafStore(dir)

		col1 := replication.NewPageCollector(replication.CollectorOptions{})
		db1 := openTestDB(t, dbPath, col1, true, nil)
		initTestSchema(t, db1)
		if err := db1.OnWriterRead(func(c *sql.Conn) error {
			_, err := c.ExecContext(ctx, "PRAGMA wal_checkpoint(TRUNCATE)")
			return err
		}); err != nil {
			t.Fatalf("truncate checkpoint: %v", err)
		}
		st, _ := seedChainState(t, db1, store, col1)
		// Persist explicitly invalid cursor (quiet base on checkpointed DB with empty WAL).
		st.Cursor = wal.Cursor{Valid: false}
		if err := store.SaveState(st); err != nil {
			t.Fatalf("SaveState invalid cursor: %v", err)
		}
		_ = col1.Close()
		if err := db1.Close(); err != nil {
			t.Fatalf("close db1: %v", err)
		}

		// Offline foreign commit + TRUNCATE leaves an empty WAL.
		rawSQLiteExec(t, dbPath,
			"INSERT INTO kv(k, v) VALUES ('offline_foreign', x'deadbeef')",
			"PRAGMA wal_checkpoint(TRUNCATE)",
		)
		if fi, err := os.Stat(dbPath + "-wal"); err == nil && fi.Size() != 0 {
			t.Fatalf("expected empty WAL, got %d bytes", fi.Size())
		}

		col2 := replication.NewPageCollector(replication.CollectorOptions{})
		db2 := openTestDB(t, dbPath, col2, true, &st.Cursor)
		defer func() { _ = col2.Close(); _ = db2.Close() }()

		// Capture reports NeedsVerification=false and 0 frames read because cursor was invalid and WAL is empty.
		preStats := db2.CaptureStats()
		if preStats.NeedsVerification || preStats.FramesRead != 0 || preStats.Anomalies != 0 {
			t.Fatalf("unexpected pre-recovery stats: %+v (want NeedsVerification=false, FramesRead=0, Anomalies=0)", preStats)
		}

		res, err := replication.StartupRecover(ctx, replication.StartupOptions{
			Store: store, DB: db2, Collector: col2,
		})
		if err != nil {
			t.Fatalf("StartupRecover: %v", err)
		}
		if res.Action != replication.ActionNeedBase || !res.VerifiedDigest || len(res.DiffPages) == 0 {
			t.Fatalf("got Action=%v VerifiedDigest=%v DiffPages=%v Reason=%q, want ActionNeedBase with digest diff",
				res.Action, res.VerifiedDigest, res.DiffPages, res.Reason)
		}
		if res.Reason != "startup digest mismatch" {
			t.Fatalf("Reason = %q, want %q", res.Reason, "startup digest mismatch")
		}
		if db2.CaptureEnabled() {
			t.Fatalf("expected capture disabled after digest mismatch")
		}
	})

	t.Run("raw_write_before_catchup_caught_by_digest", func(t *testing.T) {
		dir := t.TempDir()
		dbPath := filepath.Join(dir, "varlatch.db")
		store := replication.NewLeafStore(dir)
		col1 := replication.NewPageCollector(replication.CollectorOptions{})
		db1 := openTestDB(t, dbPath, col1, true, nil)
		initTestSchema(t, db1)
		st, tree := seedChainState(t, db1, store, col1)

		if err := db1.Write(ctx, func(tx *storage.Tx) error {
			_, err := tx.ExecContext(ctx, "INSERT INTO kv(k, v) VALUES ('k1', x'01020304')")
			return err
		}); err != nil {
			t.Fatalf("write k1: %v", err)
		}
		st = commitTickToStore(t, db1, store, col1, tree, st)
		_ = col1.Close()
		if err := db1.Close(); err != nil {
			t.Fatalf("close db1: %v", err)
		}

		rawSQLiteExec(t, dbPath,
			"INSERT INTO kv(k, v) VALUES ('raw_pre_catchup', x'deadbeef')",
			"PRAGMA wal_checkpoint(TRUNCATE)",
		)

		col2 := replication.NewPageCollector(replication.CollectorOptions{})
		db2 := openTestDB(t, dbPath, col2, true, &st.Cursor)
		defer func() { _ = col2.Close(); _ = db2.Close() }()

		res, err := replication.StartupRecover(ctx, replication.StartupOptions{
			Store: store, DB: db2, Collector: col2,
		})
		if err != nil {
			t.Fatalf("StartupRecover: %v", err)
		}
		if res.Action != replication.ActionNeedBase || !res.VerifiedDigest || len(res.DiffPages) == 0 {
			t.Fatalf("Action=%v VerifiedDigest=%v DiffPages=%v Reason=%q", res.Action, res.VerifiedDigest, res.DiffPages, res.Reason)
		}
		persisted, err := store.LoadState()
		if err != nil || !persisted.Broken {
			t.Fatalf("persisted state broken=%v err=%v, want broken=true", persisted.Broken, err)
		}
		if db2.CaptureEnabled() {
			t.Fatalf("expected capture disabled after digest mismatch")
		}
	})

	t.Run("raw_write_after_open_before_startup_recover_no_truncate", func(t *testing.T) {
		dir := t.TempDir()
		dbPath := filepath.Join(dir, "varlatch.db")
		store := replication.NewLeafStore(dir)
		col1 := replication.NewPageCollector(replication.CollectorOptions{})
		db1 := openTestDB(t, dbPath, col1, true, nil)
		initTestSchema(t, db1)
		st, tree := seedChainState(t, db1, store, col1)

		if err := db1.Write(ctx, func(tx *storage.Tx) error {
			_, err := tx.ExecContext(ctx, "INSERT INTO kv(k, v) VALUES ('k1', x'0102')")
			return err
		}); err != nil {
			t.Fatalf("write k1: %v", err)
		}
		st = commitTickToStore(t, db1, store, col1, tree, st)
		_ = col1.Close()
		if err := db1.Close(); err != nil {
			t.Fatalf("close db1: %v", err)
		}

		col2 := replication.NewPageCollector(replication.CollectorOptions{})
		db2 := openTestDB(t, dbPath, col2, true, &st.Cursor)
		defer func() { _ = col2.Close(); _ = db2.Close() }()

		rawSQLiteExec(t, dbPath, "INSERT INTO kv(k, v) VALUES ('raw_between_open_and_recover', x'cafe')")

		res, err := replication.StartupRecover(ctx, replication.StartupOptions{
			Store: store, DB: db2, Collector: col2,
		})
		if err != nil {
			t.Fatalf("StartupRecover: %v", err)
		}
		if res.Action != replication.ActionNeedBase || db2.CaptureEnabled() {
			t.Fatalf("Action=%v CaptureEnabled=%v, want ActionNeedBase + disabled", res.Action, db2.CaptureEnabled())
		}
	})
}

// Symlinked spool, symlinked journal, and permissive 0755 replica dir must
// fail closed before any RemoveStaleTemps, pruning, or silent chmod.
func TestStartupRecoverRejectsSymlinksAndPermissiveDirs(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX permissions and unprivileged symlinks tested on Unix")
	}
	ctx := context.Background()

	t.Run("symlinked_spool_fails_before_cleanup", func(t *testing.T) {
		dir := t.TempDir()
		extDir := t.TempDir()
		sentinelTemp := filepath.Join(extDir, ".vltrep-partial-keep")
		sentinelObj := filepath.Join(extDir, "0102030405060708090a0b0c0d0e0f10-0000000001.vltrep")
		for _, p := range []string{sentinelTemp, sentinelObj} {
			if err := os.WriteFile(p, []byte("keep"), 0o600); err != nil {
				t.Fatalf("write sentinel: %v", err)
			}
		}

		store := replication.NewLeafStore(dir)
		if err := os.Mkdir(store.Dir, 0o700); err != nil {
			t.Fatalf("mkdir replica: %v", err)
		}
		if err := os.Symlink(extDir, store.SpoolDir()); err != nil {
			t.Fatalf("symlink spool: %v", err)
		}

		col := replication.NewPageCollector(replication.CollectorOptions{})
		db := openTestDB(t, filepath.Join(dir, "varlatch.db"), col, true, nil)
		defer func() { _ = col.Close(); _ = db.Close() }()

		_, err := replication.StartupRecover(ctx, replication.StartupOptions{
			Store: store, DB: db, Collector: col,
		})
		if !errors.Is(err, replication.ErrUnsafeDir) {
			t.Fatalf("StartupRecover err = %v, want ErrUnsafeDir", err)
		}
		for _, p := range []string{sentinelTemp, sentinelObj} {
			if _, statErr := os.Stat(p); statErr != nil {
				t.Fatalf("symlink target %s was touched/removed: %v", p, statErr)
			}
		}
	})

	t.Run("symlinked_journal_fails_closed", func(t *testing.T) {
		dir := t.TempDir()
		extFile := filepath.Join(t.TempDir(), "external.txt")
		if err := os.WriteFile(extFile, []byte("do-not-truncate"), 0o600); err != nil {
			t.Fatalf("write external: %v", err)
		}

		store := replication.NewLeafStore(dir)
		col := replication.NewPageCollector(replication.CollectorOptions{})
		db := openTestDB(t, filepath.Join(dir, "varlatch.db"), col, true, nil)
		defer func() { _ = col.Close(); _ = db.Close() }()
		initTestSchema(t, db)
		seedChainState(t, db, store, col)

		if err := os.Symlink(extFile, store.JournalPath()); err != nil {
			t.Fatalf("symlink journal: %v", err)
		}

		_, err := replication.StartupRecover(ctx, replication.StartupOptions{
			Store: store, DB: db, Collector: col,
		})
		if !errors.Is(err, replication.ErrUnsafeFile) {
			t.Fatalf("StartupRecover err = %v, want ErrUnsafeFile", err)
		}
		if err := store.AppendJournal(1, 1, replica.Digest{}, nil); !errors.Is(err, replication.ErrUnsafeFile) {
			t.Fatalf("AppendJournal on symlink err = %v, want ErrUnsafeFile", err)
		}
		got, err := os.ReadFile(extFile)
		if err != nil || string(got) != "do-not-truncate" {
			t.Fatalf("external target modified: got=%q err=%v", string(got), err)
		}
	})

	t.Run("permissive_0755_replica_dir_fails_without_chmod", func(t *testing.T) {
		dir := t.TempDir()
		store := replication.NewLeafStore(dir)
		if err := os.Mkdir(store.Dir, 0o755); err != nil {
			t.Fatalf("mkdir 0755: %v", err)
		}
		if err := os.Chmod(store.Dir, 0o755); err != nil {
			t.Fatalf("chmod 0755: %v", err)
		}

		col := replication.NewPageCollector(replication.CollectorOptions{})
		db := openTestDB(t, filepath.Join(dir, "varlatch.db"), col, true, nil)
		defer func() { _ = col.Close(); _ = db.Close() }()

		_, err := replication.StartupRecover(ctx, replication.StartupOptions{
			Store: store, DB: db, Collector: col,
		})
		if !errors.Is(err, replication.ErrUnsafeDir) {
			t.Fatalf("StartupRecover err = %v, want ErrUnsafeDir", err)
		}
		fi, statErr := os.Lstat(store.Dir)
		if statErr != nil || fi.Mode().Perm() != 0o755 {
			t.Fatalf("replica dir mode after rejection = %o (err=%v), must remain 0755", fi.Mode().Perm(), statErr)
		}
	})

	t.Run("post_validation_replica_swap_touches_nothing_outside", func(t *testing.T) {
		dir := t.TempDir()
		outside := t.TempDir()
		outsideSpool := filepath.Join(outside, "spool")
		outsideWork := filepath.Join(outside, "work")
		if err := os.MkdirAll(outsideSpool, 0o700); err != nil {
			t.Fatalf("mkdir outside spool: %v", err)
		}
		if err := os.MkdirAll(outsideWork, 0o700); err != nil {
			t.Fatalf("mkdir outside work: %v", err)
		}
		outsideTemp := filepath.Join(outsideSpool, ".vltrep-partial-outside")
		outsideObj := filepath.Join(outsideSpool, "0102030405060708090a0b0c0d0e0f10-0000000001.vltrep")
		for _, p := range []string{outsideTemp, outsideObj} {
			if err := os.WriteFile(p, []byte("outside-keep"), 0o600); err != nil {
				t.Fatalf("write outside: %v", err)
			}
		}

		store := replication.NewLeafStore(dir)
		col := replication.NewPageCollector(replication.CollectorOptions{})
		db := openTestDB(t, filepath.Join(dir, "varlatch.db"), col, true, nil)
		defer func() { _ = col.Close(); _ = db.Close() }()
		initTestSchema(t, db)
		seedChainState(t, db, store, col)

		realTemp := filepath.Join(store.SpoolDir(), ".vltrep-partial-real")
		if err := os.WriteFile(realTemp, []byte("stale"), 0o600); err != nil {
			t.Fatalf("write realTemp: %v", err)
		}

		// After os.Root validation succeeds, replace <dir>/replica with a symlink
		// to outside. All subsequent cleanup/pruning/loads must stay confined to
		// the originally opened os.Root handle and touch nothing in outside.
		movedDir := filepath.Join(dir, "replica-moved")
		store.SetAfterValidateHookForTest(func() {
			if err := os.Rename(store.Dir, movedDir); err != nil {
				t.Errorf("rename replica: %v", err)
				return
			}
			if err := os.Symlink(outside, store.Dir); err != nil {
				t.Errorf("symlink replica -> outside: %v", err)
			}
		})
		defer store.SetAfterValidateHookForTest(nil)

		res, err := replication.StartupRecover(ctx, replication.StartupOptions{
			Store: store, DB: db, Collector: col,
		})
		if err != nil {
			t.Fatalf("StartupRecover: %v", err)
		}
		if res.Action != replication.ActionContinue {
			t.Fatalf("Action = %v (reason=%q), want ActionContinue on original root", res.Action, res.Reason)
		}
		// Original stale temp inside moved replica dir was removed via the open os.Root.
		if _, err := os.Stat(filepath.Join(movedDir, "spool", ".vltrep-partial-real")); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("expected original stale temp removed through os.Root, err=%v", err)
		}
		// Outside files behind the swapped symlink were completely untouched.
		for _, p := range []string{outsideTemp, outsideObj} {
			if _, err := os.Stat(p); err != nil {
				t.Fatalf("outside file %s behind swapped symlink was touched/deleted: %v", filepath.Base(p), err)
			}
		}
	})
}

// Bounded state.json reads, pre-allocation leaves.bin size/bound validation, and
// streaming journal replay stopping at LastSeq.
func TestLeafStoreBoundedReadsAndStreaming(t *testing.T) {
	t.Run("oversized_state_json_rejected", func(t *testing.T) {
		store := replication.NewLeafStore(t.TempDir())
		if err := store.EnsureDirs(); err != nil {
			t.Fatalf("EnsureDirs: %v", err)
		}
		big := make([]byte, (64<<10)+1024)
		for i := range big {
			big[i] = ' '
		}
		copy(big, `{"formatVersion":1}`)
		if err := os.WriteFile(store.StatePath(), big, 0o600); err != nil {
			t.Fatalf("write big state.json: %v", err)
		}
		if _, err := store.LoadState(); !errors.Is(err, replication.ErrCorruptState) {
			t.Fatalf("LoadState oversized err = %v, want ErrCorruptState", err)
		}
	})

	t.Run("sparse_oversized_leaves_bin_rejected_before_alloc", func(t *testing.T) {
		store := replication.NewLeafStore(t.TempDir())
		if err := store.EnsureDirs(); err != nil {
			t.Fatalf("EnsureDirs: %v", err)
		}
		var hdr [72]byte
		copy(hdr[0:8], "VLTLEAF1")
		binary.BigEndian.PutUint32(hdr[8:12], 1)
		binary.BigEndian.PutUint32(hdr[12:16], 4096)
		// Claim 10,000,000 pages (> maxPages=1024) in a sparse file.
		binary.BigEndian.PutUint32(hdr[32:36], 10_000_000)
		f, err := os.OpenFile(store.LeavesPath(), os.O_CREATE|os.O_RDWR|os.O_TRUNC, 0o600)
		if err != nil {
			t.Fatalf("create leaves.bin: %v", err)
		}
		if _, err := f.Write(hdr[:]); err != nil {
			_ = f.Close()
			t.Fatalf("write header: %v", err)
		}
		if err := f.Truncate(72 + int64(10_000_000)*32 + 4); err != nil {
			_ = f.Close()
			t.Fatalf("sparse truncate: %v", err)
		}
		_ = f.Close()

		if _, _, err := store.LoadLeaves(1024); !errors.Is(err, replication.ErrCorruptLeaves) {
			t.Fatalf("LoadLeaves sparse oversized err = %v, want ErrCorruptLeaves", err)
		}
	})

	t.Run("sparse_4k_max_tree_pages_rejected_before_alloc", func(t *testing.T) {
		// A journal (134,217,728 pages at 4 KiB) plus effectiveMax+1
		// (15,728,641 pages at 4 KiB): both fall within default MaxTreePages
		// but exceed 60 GiB / 4 KiB = 15,728,640 pages and must be rejected
		// before allocation on both amd64 and 386.
		for _, claimPages := range []uint32{uint32(replica.MaxPlaintextBytes/4096) + 1, uint32(replica.MaxTreePages)} {
			store := replication.NewLeafStore(t.TempDir())
			if err := store.EnsureDirs(); err != nil {
				t.Fatalf("EnsureDirs: %v", err)
			}
			var hdr [72]byte
			copy(hdr[0:8], "VLTLEAF1")
			binary.BigEndian.PutUint32(hdr[8:12], 1)
			binary.BigEndian.PutUint32(hdr[12:16], 4096)
			binary.BigEndian.PutUint32(hdr[32:36], claimPages)
			f, err := os.OpenFile(store.LeavesPath(), os.O_CREATE|os.O_RDWR|os.O_TRUNC, 0o600)
			if err != nil {
				t.Fatalf("create leaves.bin: %v", err)
			}
			if _, err := f.Write(hdr[:]); err != nil {
				_ = f.Close()
				t.Fatalf("write header: %v", err)
			}
			exactSize := int64(72) + int64(claimPages)*32 + 4
			if err := f.Truncate(exactSize); err != nil {
				_ = f.Close()
				t.Fatalf("sparse truncate to %d: %v", exactSize, err)
			}
			_ = f.Close()

			if _, _, err := store.LoadLeaves(replica.MaxTreePages); !errors.Is(err, replication.ErrCorruptLeaves) {
				t.Fatalf("LoadLeaves(MaxTreePages) on %d-page 4 KiB sparse file = %v, want ErrCorruptLeaves", claimPages, err)
			}
		}
	})

	t.Run("streaming_journal_stops_at_lastSeq_and_truncates_large_tail", func(t *testing.T) {
		store := replication.NewLeafStore(t.TempDir())
		cid, _ := replica.NewChainID()
		p := make([]byte, 4096)
		tree, err := replica.NewTree(4096, replica.MaxTreePages, []replica.Digest{replica.LeafHash(p)})
		if err != nil {
			t.Fatalf("NewTree: %v", err)
		}
		if err := store.WriteLeaves(cid, tree); err != nil {
			t.Fatalf("WriteLeaves: %v", err)
		}
		p[0] = 1
		h1 := replica.LeafHash(p)
		_ = tree.Set(1, h1)
		if err := store.AppendJournal(1, 1, tree.Root(), []replication.LeafEntry{{Pgno: 1, Hash: h1}}); err != nil {
			t.Fatalf("AppendJournal 1: %v", err)
		}
		fi1, err := os.Stat(store.JournalPath())
		if err != nil {
			t.Fatalf("stat journal: %v", err)
		}
		// Append 2 MiB of garbage after seq 1.
		f, err := os.OpenFile(store.JournalPath(), os.O_WRONLY|os.O_APPEND, 0o600)
		if err != nil {
			t.Fatalf("open journal: %v", err)
		}
		if _, err := f.Write(make([]byte, 2<<20)); err != nil {
			_ = f.Close()
			t.Fatalf("append tail: %v", err)
		}
		_ = f.Close()

		_, reloadTree, err := store.LoadLeaves(replica.MaxTreePages)
		if err != nil {
			t.Fatalf("LoadLeaves: %v", err)
		}
		gotSeq, truncated, err := store.ReplayJournal(reloadTree, 1)
		if err != nil || gotSeq != 1 || !truncated {
			t.Fatalf("ReplayJournal = (%d, %v, %v), want (1, true, nil)", gotSeq, truncated, err)
		}
		if fi2, err := os.Stat(store.JournalPath()); err != nil || fi2.Size() != fi1.Size() {
			t.Fatalf("journal size after trim = %d (err=%v), want %d", fi2.Size(), err, fi1.Size())
		}
	})
}

// the 1,073,741,825-entry malformed CRC-valid record (where entryCount*36
// wraps to 36 on 32-bit 386) must never panic and must truncate cleanly.
func TestReplayJournal386EntryCountOverflowNoPanic(t *testing.T) {
	store := replication.NewLeafStore(t.TempDir())
	cid, _ := replica.NewChainID()
	p := make([]byte, 4096)
	tree, err := replica.NewTree(4096, replica.MaxTreePages, []replica.Digest{replica.LeafHash(p)})
	if err != nil {
		t.Fatalf("NewTree: %v", err)
	}
	if err := store.WriteLeaves(cid, tree); err != nil {
		t.Fatalf("WriteLeaves: %v", err)
	}

	// Build a CRC32C-valid record with room for 1 entry (payloadLen = 48 + 36 = 84)
	// declaring entryCount = 1,073,741,825 (0x40000001; 0x40000001 * 36 == 36 mod 2^32).
	const payloadLen = 48 + 36
	rec := make([]byte, 8+payloadLen+4)
	copy(rec[0:4], "VLJR")
	binary.BigEndian.PutUint32(rec[4:8], payloadLen)
	binary.BigEndian.PutUint64(rec[8:16], 1)  // seq = 1
	binary.BigEndian.PutUint32(rec[16:20], 1) // pageCount = 1
	binary.BigEndian.PutUint32(rec[52:56], uint32(1073741825))
	binary.BigEndian.PutUint32(rec[56:60], 1) // entry 0 pgno = 1
	crc := crc32.Checksum(rec[:len(rec)-4], crc32.MakeTable(crc32.Castagnoli))
	binary.BigEndian.PutUint32(rec[len(rec)-4:], crc)

	if err := os.WriteFile(store.JournalPath(), rec, 0o600); err != nil {
		t.Fatalf("write crafted journal: %v", err)
	}

	gotSeq, truncated, err := store.ReplayJournal(tree, 1)
	if err != nil {
		t.Fatalf("ReplayJournal err = %v, want clean truncation", err)
	}
	if gotSeq != 0 || !truncated {
		t.Fatalf("got (seq=%d, truncated=%v), want (0, true)", gotSeq, truncated)
	}
	if fi, err := os.Stat(store.JournalPath()); err != nil || fi.Size() != 0 {
		t.Fatalf("journal size after truncation = %d (err=%v), want 0", fi.Size(), err)
	}
}

// ChainSalt persists in state.json and round-trips into
// replica.DeriveChainKey; missing/zero ChainSalt or zero PageCount breaks resume.
func TestChainSaltPersistenceAndZeroPageCount(t *testing.T) {
	ctx := context.Background()

	t.Run("chain_salt_round_trip_and_derive_chain_key", func(t *testing.T) {
		store := replication.NewLeafStore(t.TempDir())
		cid, _ := replica.NewChainID()
		salt, err := replication.NewChainSalt()
		if err != nil {
			t.Fatalf("NewChainSalt: %v", err)
		}
		st := replication.ChainState{
			FormatVersion: 1,
			ChainID:       cid,
			ChainSalt:     salt,
			PageSize:      4096,
			PageCount:     1,
		}
		if err := store.SaveState(st); err != nil {
			t.Fatalf("SaveState: %v", err)
		}
		loaded, err := store.LoadState()
		if err != nil {
			t.Fatalf("LoadState: %v", err)
		}
		if loaded.ChainSalt != salt {
			t.Fatalf("loaded ChainSalt = %s, want %s", loaded.ChainSalt, salt)
		}

		var seed [32]byte
		for i := range seed {
			seed[i] = byte(i + 1)
		}
		bek, err := backup.KeyBEK(seed[:])
		if err != nil {
			t.Fatalf("KeyBEK: %v", err)
		}
		ck1, err := replica.DeriveChainKey(bek, [16]byte(salt))
		if err != nil {
			t.Fatalf("DeriveChainKey original: %v", err)
		}
		defer ck1.Clear()
		ck2, err := replica.DeriveChainKey(bek, [16]byte(loaded.ChainSalt))
		if err != nil {
			t.Fatalf("DeriveChainKey loaded: %v", err)
		}
		defer ck2.Clear()
		var objSalt [32]byte
		objSalt[0] = 0x5A
		k1, err := replica.DeriveObjectKey(ck1, replica.KindSegment, cid, 1, objSalt)
		if err != nil {
			t.Fatalf("DeriveObjectKey 1: %v", err)
		}
		k2, err := replica.DeriveObjectKey(ck2, replica.KindSegment, cid, 1, objSalt)
		if err != nil {
			t.Fatalf("DeriveObjectKey 2: %v", err)
		}
		if k1 != k2 {
			t.Fatalf("derived object keys differ after state.json round trip")
		}
	})

	t.Run("missing_chain_salt_breaks_resume", func(t *testing.T) {
		dir := t.TempDir()
		store := replication.NewLeafStore(dir)
		col := replication.NewPageCollector(replication.CollectorOptions{})
		db := openTestDB(t, filepath.Join(dir, "varlatch.db"), col, true, nil)
		defer func() { _ = col.Close(); _ = db.Close() }()
		initTestSchema(t, db)
		st, _ := seedChainState(t, db, store, col)
		st.ChainSalt = replication.ChainSalt{}
		if err := store.SaveState(st); err != nil {
			t.Fatalf("SaveState zero salt: %v", err)
		}

		res, err := replication.StartupRecover(ctx, replication.StartupOptions{
			Store: store, DB: db, Collector: col,
		})
		if err != nil {
			t.Fatalf("StartupRecover: %v", err)
		}
		if res.Action != replication.ActionNeedBase || res.Reason != "missing chain salt" {
			t.Fatalf("got Action=%v Reason=%q, want ActionNeedBase / missing chain salt", res.Action, res.Reason)
		}
	})

	t.Run("zero_page_count_breaks_resume", func(t *testing.T) {
		dir := t.TempDir()
		store := replication.NewLeafStore(dir)
		col := replication.NewPageCollector(replication.CollectorOptions{})
		db := openTestDB(t, filepath.Join(dir, "varlatch.db"), col, true, nil)
		defer func() { _ = col.Close(); _ = db.Close() }()
		initTestSchema(t, db)
		st, _ := seedChainState(t, db, store, col)
		st.PageCount = 0
		if err := store.SaveState(st); err != nil {
			t.Fatalf("SaveState zero PageCount: %v", err)
		}

		res, err := replication.StartupRecover(ctx, replication.StartupOptions{
			Store: store, DB: db, Collector: col,
		})
		if err != nil {
			t.Fatalf("StartupRecover: %v", err)
		}
		if res.Action != replication.ActionNeedBase {
			t.Fatalf("Action = %v, want ActionNeedBase when PageCount=0", res.Action)
		}
	})
}

// Crash after publishing final-named uncommitted base B-0000000000.vltrep
// before state.json moves from A to B (both BEFORE and AFTER leaves.bin is
// replaced with B) removes B-0000000000.vltrep while keeping committed A
// objects and any prior-chain PendingSpool object.
func TestStartupRecoverSpoolEligibilityAndUncommittedBase(t *testing.T) {
	ctx := context.Background()

	runCase := func(t *testing.T, replaceLeavesWithB bool) {
		dir := t.TempDir()
		dbPath := filepath.Join(dir, "varlatch.db")
		store := replication.NewLeafStore(dir)
		col1 := replication.NewPageCollector(replication.CollectorOptions{})
		db1 := openTestDB(t, dbPath, col1, true, nil)
		initTestSchema(t, db1)
		stA, treeA := seedChainState(t, db1, store, col1)

		priorID, _ := replica.NewChainID()
		chainBID, _ := replica.NewChainID()

		stA.PendingSpool = []replication.PendingSpoolRange{{ChainID: priorID, FirstSeq: 1, LastSeq: 1}}
		if err := store.SaveState(stA); err != nil {
			t.Fatalf("SaveState A: %v", err)
		}

		spoolFile := func(cid replica.ChainID, seq uint64) string {
			return filepath.Join(store.SpoolDir(), fmt.Sprintf("%s-%010d.vltrep", cid.String(), seq))
		}
		keepFiles := []string{
			spoolFile(stA.ChainID, 0),
			spoolFile(priorID, 1),
		}
		dropFiles := []string{
			spoolFile(stA.ChainID, 1), // > LastSeq (0)
			spoolFile(priorID, 2),     // unlisted prior-chain segment
			spoolFile(chainBID, 0),    // final-named uncommitted base of chain B
		}
		for _, p := range append(append([]string{}, keepFiles...), dropFiles...) {
			if err := os.WriteFile(p, []byte("vltrep"), 0o600); err != nil {
				t.Fatalf("write %s: %v", p, err)
			}
		}

		if replaceLeavesWithB {
			// Crash happened AFTER leaves.bin moved to chain B, BEFORE state.json moved to B.
			if err := store.WriteLeaves(chainBID, treeA); err != nil {
				t.Fatalf("WriteLeaves B: %v", err)
			}
		}

		_ = col1.Close()
		if err := db1.Close(); err != nil {
			t.Fatalf("close db1: %v", err)
		}

		col2 := replication.NewPageCollector(replication.CollectorOptions{})
		db2 := openTestDB(t, dbPath, col2, true, &stA.Cursor)
		defer func() { _ = col2.Close(); _ = db2.Close() }()

		res, err := replication.StartupRecover(ctx, replication.StartupOptions{
			Store: store, DB: db2, Collector: col2,
		})
		if err != nil {
			t.Fatalf("StartupRecover: %v", err)
		}
		if replaceLeavesWithB {
			if res.Action != replication.ActionNeedBase {
				t.Fatalf("Action = %v, want ActionNeedBase when leaves.bin is B", res.Action)
			}
		} else {
			if res.Action != replication.ActionContinue {
				t.Fatalf("Action = %v (reason=%q), want ActionContinue", res.Action, res.Reason)
			}
		}
		if res.OrphansRemoved != len(dropFiles) {
			t.Fatalf("OrphansRemoved = %d, want %d", res.OrphansRemoved, len(dropFiles))
		}
		for _, p := range keepFiles {
			if _, err := os.Stat(p); err != nil {
				t.Fatalf("authorized spool object %s was deleted: %v", filepath.Base(p), err)
			}
		}
		for _, p := range dropFiles {
			if _, err := os.Stat(p); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("unauthorized spool object %s survived startup (err=%v)", filepath.Base(p), err)
			}
		}
	}

	t.Run("crash_before_leaves_replace", func(t *testing.T) { runCase(t, false) })
	t.Run("crash_after_leaves_replace", func(t *testing.T) { runCase(t, true) })

	t.Run("corrupt_state_quarantines_spool_until_next_base_commit", func(t *testing.T) {
		dir := t.TempDir()
		store := replication.NewLeafStore(dir)
		if err := store.EnsureDirs(); err != nil {
			t.Fatalf("EnsureDirs: %v", err)
		}
		chainA, _ := replica.NewChainID()
		chainB, _ := replica.NewChainID()
		nameA := fmt.Sprintf("%s-%010d.vltrep", chainA.String(), 0)
		nameB := fmt.Sprintf("%s-%010d.vltrep", chainB.String(), 0)
		for _, n := range []string{nameA, nameB} {
			if err := os.WriteFile(filepath.Join(store.SpoolDir(), n), []byte("vltrep-"+n), 0o600); err != nil {
				t.Fatalf("write spool %s: %v", n, err)
			}
		}
		// Corrupt state.json so LoadState fails.
		if err := os.WriteFile(store.StatePath(), []byte(`{corrupt`), 0o600); err != nil {
			t.Fatalf("write corrupt state: %v", err)
		}

		col := replication.NewPageCollector(replication.CollectorOptions{})
		db := openTestDB(t, filepath.Join(dir, "varlatch.db"), col, true, nil)
		defer func() { _ = col.Close(); _ = db.Close() }()

		res, err := replication.StartupRecover(ctx, replication.StartupOptions{
			Store: store, DB: db, Collector: col,
		})
		if err != nil {
			t.Fatalf("StartupRecover: %v", err)
		}
		if res.Action != replication.ActionNeedBase || res.QuarantinedObjects != 2 {
			t.Fatalf("got Action=%v QuarantinedObjects=%d, want ActionNeedBase + 2", res.Action, res.QuarantinedObjects)
		}
		// Spool must be empty (uncommitted B is not shippable) and both objects preserved in quarantine/.
		for _, n := range []string{nameA, nameB} {
			if _, err := os.Stat(filepath.Join(store.SpoolDir(), n)); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("spool object %s must not remain in shippable spool/, err=%v", n, err)
			}
			if _, err := os.Stat(filepath.Join(store.QuarantineDir(), n)); err != nil {
				t.Fatalf("quarantined object %s missing from quarantine/: %v", n, err)
			}
		}
		// Committing the next healthy base removes quarantine/.
		newCID, _ := replica.NewChainID()
		newSalt, _ := replication.NewChainSalt()
		if err := store.SaveState(replication.ChainState{
			FormatVersion: 1, ChainID: newCID, ChainSalt: newSalt, PageSize: 4096, PageCount: 1,
		}); err != nil {
			t.Fatalf("SaveState next base: %v", err)
		}
		if _, err := os.Stat(store.QuarantineDir()); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("quarantine/ should be removed after next base state commit, err=%v", err)
		}
	})

	t.Run("active_chain_pending_entry_above_lastSeq_removed", func(t *testing.T) {
		dir := t.TempDir()
		store := replication.NewLeafStore(dir)
		if err := store.EnsureDirs(); err != nil {
			t.Fatalf("EnsureDirs: %v", err)
		}
		chainA, _ := replica.NewChainID()
		priorP, _ := replica.NewChainID()
		saltA, _ := replication.NewChainSalt()
		st := replication.ChainState{
			FormatVersion: 1, ChainID: chainA, ChainSalt: saltA, LastSeq: 3, PageSize: 4096, PageCount: 1,
			PendingSpool: []replication.PendingSpoolRange{
				{ChainID: chainA, FirstSeq: 4, LastSeq: 4}, // stale active-chain entry must NOT authorize A/4
				{ChainID: priorP, FirstSeq: 0, LastSeq: 5}, // valid non-active prior-chain range
			},
		}
		a3 := filepath.Join(store.SpoolDir(), fmt.Sprintf("%s-%010d.vltrep", chainA.String(), 3))
		a4 := filepath.Join(store.SpoolDir(), fmt.Sprintf("%s-%010d.vltrep", chainA.String(), 4))
		p2 := filepath.Join(store.SpoolDir(), fmt.Sprintf("%s-%010d.vltrep", priorP.String(), 2))
		for _, p := range []string{a3, a4, p2} {
			if err := os.WriteFile(p, []byte("seg"), 0o600); err != nil {
				t.Fatalf("write %s: %v", p, err)
			}
		}
		removed, err := store.PruneUnauthorizedSpool(&st)
		if err != nil || removed != 1 {
			t.Fatalf("PruneUnauthorizedSpool = (%d, %v), want (1, nil)", removed, err)
		}
		if _, err := os.Stat(a4); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("active-chain A/4 above LastSeq survived via PendingSpool, err=%v", err)
		}
		for _, keep := range []string{a3, p2} {
			if _, err := os.Stat(keep); err != nil {
				t.Fatalf("authorized object %s was removed: %v", filepath.Base(keep), err)
			}
		}
	})
}

// PendingSpool uses compact ranges encoded without indentation, and SaveState
// checks the 64 KiB cap before replacing state.json so an oversized pending
// list leaves the previous commit intact and loadable.
func TestSaveStateCompactRangesAndPreCommitSizeCap(t *testing.T) {
	store := replication.NewLeafStore(t.TempDir())
	cid, _ := replica.NewChainID()
	salt, _ := replication.NewChainSalt()
	priorID, _ := replica.NewChainID()

	// 1,000 pending segments on a prior chain compress to one compact range well under 64 KiB.
	good := replication.ChainState{
		FormatVersion: 1, ChainID: cid, ChainSalt: salt, LastSeq: 7, PageSize: 4096, PageCount: 10,
		PendingSpool: []replication.PendingSpoolRange{{ChainID: priorID, FirstSeq: 0, LastSeq: 999}},
	}
	if err := store.SaveState(good); err != nil {
		t.Fatalf("SaveState compact range: %v", err)
	}
	fi, err := os.Stat(store.StatePath())
	if err != nil || fi.Size() >= 2048 {
		t.Fatalf("compact state.json size = %d (err=%v), want < 2048 bytes", fi.Size(), err)
	}

	// Build a PendingSpool list across 1,000 distinct prior chains exceeding 64 KiB.
	tooBig := good
	tooBig.LastSeq = 8
	tooBig.PendingSpool = make([]replication.PendingSpoolRange, 1000)
	for i := range tooBig.PendingSpool {
		p, _ := replica.NewChainID()
		tooBig.PendingSpool[i] = replication.PendingSpoolRange{ChainID: p, FirstSeq: 0, LastSeq: 10}
	}
	if err := store.SaveState(tooBig); !errors.Is(err, replication.ErrStateTooLarge) {
		t.Fatalf("SaveState oversized err = %v, want ErrStateTooLarge", err)
	}
	// Previous committed state.json must remain intact and loadable.
	loaded, err := store.LoadState()
	if err != nil {
		t.Fatalf("LoadState after rejected SaveState: %v", err)
	}
	if loaded.LastSeq != 7 || len(loaded.PendingSpool) != 1 || loaded.PendingSpool[0].LastSeq != 999 {
		t.Fatalf("previous committed state altered: %+v", loaded)
	}
}

type failingAfterNReader struct {
	r         io.Reader
	failAfter int64
	readSoFar int64
	err       error
}

func (f *failingAfterNReader) Read(p []byte) (int, error) {
	if f.readSoFar >= f.failAfter {
		return 0, f.err
	}
	rem := f.failAfter - f.readSoFar
	if int64(len(p)) > rem {
		p = p[:rem]
	}
	n, err := f.r.Read(p)
	f.readSoFar += int64(n)
	return n, err
}

// An unexpected I/O error while reading a committed journal propagates the
// error without truncating leaves.journal or marking state.json broken.
func TestReplayJournalIOErrorDoesNotTruncateOrRebase(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "varlatch.db")
	store := replication.NewLeafStore(dir)

	col1 := replication.NewPageCollector(replication.CollectorOptions{})
	db1 := openTestDB(t, dbPath, col1, true, nil)
	initTestSchema(t, db1)
	st, tree := seedChainState(t, db1, store, col1)

	for i := 1; i <= 2; i++ {
		if err := db1.Write(ctx, func(tx *storage.Tx) error {
			_, err := tx.ExecContext(ctx, "INSERT INTO kv(k, v) VALUES (?, ?)", fmt.Sprintf("k%d", i), []byte{byte(i)})
			return err
		}); err != nil {
			t.Fatalf("write %d: %v", i, err)
		}
		st = commitTickToStore(t, db1, store, col1, tree, st)
	}
	_ = col1.Close()
	if err := db1.Close(); err != nil {
		t.Fatalf("close db1: %v", err)
	}

	origJournal, err := os.ReadFile(store.JournalPath())
	if err != nil || len(origJournal) < 100 {
		t.Fatalf("read committed journal: len=%d err=%v", len(origJournal), err)
	}

	errDiskIO := errors.New("injected disk EIO")
	// Inject EIO once during frame 2 header read and once during frame 2 body read.
	for _, offset := range []int64{int64(len(origJournal) / 2), int64(len(origJournal)/2) + 20} {
		store.SetJournalReaderHookForTest(func(r io.Reader) io.Reader {
			return &failingAfterNReader{r: r, failAfter: offset, err: errDiskIO}
		})

		col2 := replication.NewPageCollector(replication.CollectorOptions{})
		db2 := openTestDB(t, dbPath, col2, true, &st.Cursor)
		_, recErr := replication.StartupRecover(ctx, replication.StartupOptions{
			Store: store, DB: db2, Collector: col2,
		})
		_ = col2.Close()
		_ = db2.Close()
		if !errors.Is(recErr, errDiskIO) {
			t.Fatalf("offset=%d StartupRecover err = %v, want injected %v", offset, recErr, errDiskIO)
		}
		afterJournal, err := os.ReadFile(store.JournalPath())
		if err != nil || !bytes.Equal(origJournal, afterJournal) {
			t.Fatalf("offset=%d leaves.journal modified/truncated on read error: orig=%d after=%d err=%v",
				offset, len(origJournal), len(afterJournal), err)
		}
		persisted, err := store.LoadState()
		if err != nil || persisted.Broken {
			t.Fatalf("offset=%d state.json altered on journal I/O error: broken=%v err=%v", offset, persisted.Broken, err)
		}
	}

	// Once the transient I/O error clears, StartupRecover succeeds cleanly.
	store.SetJournalReaderHookForTest(nil)
	col3 := replication.NewPageCollector(replication.CollectorOptions{})
	db3 := openTestDB(t, dbPath, col3, true, &st.Cursor)
	defer func() { _ = col3.Close(); _ = db3.Close() }()
	res, err := replication.StartupRecover(ctx, replication.StartupOptions{
		Store: store, DB: db3, Collector: col3,
	})
	if err != nil || res.Action != replication.ActionContinue || !res.VerifiedDigest {
		t.Fatalf("recovery after transient EIO cleared = (action=%v verified=%v reason=%q err=%v), want ActionContinue",
			res.Action, res.VerifiedDigest, res.Reason, err)
	}
}

// End-to-end StartupRecover verifies that stale temp + orphan spool cleanup
// runs through StartupRecover AND a successful catch-up with committed
// uncheckpointed WAL frames continues the chain with matching live digest.
func TestStartupRecoverEndToEndCleanupAndUncheckpointedCatchUp(t *testing.T) {
	ctx := context.Background()
	srcDir := t.TempDir()
	srcDBPath := filepath.Join(srcDir, "varlatch.db")
	srcStore := replication.NewLeafStore(srcDir)

	col1 := replication.NewPageCollector(replication.CollectorOptions{})
	db1 := openTestDB(t, srcDBPath, col1, true, nil)
	defer func() { _ = col1.Close(); _ = db1.Close() }()
	initTestSchema(t, db1)
	st, tree := seedChainState(t, db1, srcStore, col1)

	if err := db1.Write(ctx, func(tx *storage.Tx) error {
		_, err := tx.ExecContext(ctx, "INSERT INTO kv(k, v) VALUES ('tick1', x'1111')")
		return err
	}); err != nil {
		t.Fatalf("write tick1: %v", err)
	}
	st = commitTickToStore(t, db1, srcStore, col1, tree, st)

	// Write a second committed transaction into the WAL without committing a new tick to state.json.
	if err := db1.Write(ctx, func(tx *storage.Tx) error {
		_, err := tx.ExecContext(ctx, "INSERT INTO kv(k, v) VALUES ('uncheckpointed_after_state', x'22223333')")
		return err
	}); err != nil {
		t.Fatalf("write uncheckpointed: %v", err)
	}

	// Snapshot the live DB + WAL + replica dir into a crash directory (simulating SIGKILL
	// with uncheckpointed WAL frames still on disk, before clean Close() checkpoints them).
	crashDir := t.TempDir()
	crashDBPath := filepath.Join(crashDir, "varlatch.db")
	copyFile := func(src, dst string, mode os.FileMode) {
		t.Helper()
		b, err := os.ReadFile(src)
		if err != nil {
			t.Fatalf("read %s: %v", src, err)
		}
		if err := os.WriteFile(dst, b, mode); err != nil {
			t.Fatalf("write %s: %v", dst, err)
		}
	}
	copyFile(srcDBPath, crashDBPath, 0o600)
	copyFile(srcDBPath+"-wal", crashDBPath+"-wal", 0o600)

	crashStore := replication.NewLeafStore(crashDir)
	if err := crashStore.EnsureDirs(); err != nil {
		t.Fatalf("EnsureDirs crash: %v", err)
	}
	copyFile(srcStore.StatePath(), crashStore.StatePath(), 0o600)
	copyFile(srcStore.LeavesPath(), crashStore.LeavesPath(), 0o600)
	copyFile(srcStore.JournalPath(), crashStore.JournalPath(), 0o600)

	// Seed stale temps and an orphan spool object to verify StartupRecover cleans them end to end.
	staleSpool := filepath.Join(crashStore.SpoolDir(), ".vltrep-partial-999")
	staleWork := filepath.Join(crashStore.WorkDir(), ".vltrep-open-888")
	orphanSeg := filepath.Join(crashStore.SpoolDir(), fmt.Sprintf("%s-%010d.vltrep", st.ChainID.String(), st.LastSeq+1))
	keepSeg := filepath.Join(crashStore.SpoolDir(), fmt.Sprintf("%s-%010d.vltrep", st.ChainID.String(), st.LastSeq))
	for _, p := range []string{staleSpool, staleWork, orphanSeg, keepSeg} {
		if err := os.WriteFile(p, []byte("x"), 0o600); err != nil {
			t.Fatalf("seed %s: %v", p, err)
		}
	}

	col2 := replication.NewPageCollector(replication.CollectorOptions{})
	db2 := openTestDB(t, crashDBPath, col2, true, &st.Cursor)
	defer func() { _ = col2.Close(); _ = db2.Close() }()

	res, err := replication.StartupRecover(ctx, replication.StartupOptions{
		Store: crashStore, DB: db2, Collector: col2,
	})
	if err != nil {
		t.Fatalf("StartupRecover: %v", err)
	}
	if res.Action != replication.ActionContinue {
		t.Fatalf("Action = %v (reason=%q), want ActionContinue", res.Action, res.Reason)
	}
	if res.CaughtUp.Commits == 0 || len(res.CaughtUp.Pages) == 0 {
		t.Fatalf("expected uncheckpointed WAL frames caught up, got commits=%d pages=%d", res.CaughtUp.Commits, len(res.CaughtUp.Pages))
	}
	if !res.VerifiedDigest {
		t.Fatalf("expected VerifiedDigest=true")
	}
	if res.OrphansRemoved != 1 {
		t.Fatalf("OrphansRemoved = %d, want 1", res.OrphansRemoved)
	}
	live := readLiveTree(t, db2)
	if res.Tree.Root() != live.Root() {
		t.Fatalf("caught-up tree root %s != live root %s", res.Tree.Root(), live.Root())
	}
	for _, p := range []string{staleSpool, staleWork, orphanSeg} {
		if _, err := os.Stat(p); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("expected %s removed by StartupRecover, err=%v", filepath.Base(p), err)
		}
	}
	if _, err := os.Stat(keepSeg); err != nil {
		t.Fatalf("expected committed segment %s retained: %v", filepath.Base(keepSeg), err)
	}
}

// Row 7 (unit half): truncated/corrupt journal tails, entries past LastSeq,
// strict JSON state parsing, corrupt leaves.bin rejection, exact Tree.Root().
func TestLeafStoreJournalReplayTruncationAndCorruptFiles(t *testing.T) {
	ctx := context.Background()

	makePage := func(seed byte) []byte {
		b := make([]byte, 4096)
		for i := range b {
			b[i] = seed ^ byte(i)
		}
		return b
	}

	buildBaseAnd3Ticks := func(t *testing.T) (*replication.LeafStore, replica.ChainID, [4]replica.Digest, [4]int64) {
		t.Helper()
		dir := t.TempDir()
		store := replication.NewLeafStore(dir)
		if err := store.EnsureDirs(); err != nil {
			t.Fatalf("EnsureDirs: %v", err)
		}
		if runtime.GOOS != "windows" {
			fi, err := os.Stat(store.Dir)
			if err != nil || fi.Mode().Perm() != 0o700 {
				t.Fatalf("replica dir perm = %o (err=%v), want 0700", fi.Mode().Perm(), err)
			}
		}

		cid, _ := replica.NewChainID()
		leaves := []replica.Digest{
			replica.LeafHash(makePage(1)),
			replica.LeafHash(makePage(2)),
			replica.LeafHash(makePage(3)),
		}
		tree, err := replica.NewTree(4096, replica.MaxTreePages, leaves)
		if err != nil {
			t.Fatalf("NewTree: %v", err)
		}
		if err := store.WriteLeaves(cid, tree); err != nil {
			t.Fatalf("WriteLeaves: %v", err)
		}
		var roots [4]replica.Digest
		var sizes [4]int64
		roots[0] = tree.Root()

		for seq := uint64(1); seq <= 3; seq++ {
			h := replica.LeafHash(makePage(byte(10 + seq)))
			pgno := uint32(seq)
			if err := tree.Set(pgno, h); err != nil {
				t.Fatalf("tree.Set: %v", err)
			}
			roots[seq] = tree.Root()
			if err := store.AppendJournal(seq, uint32(tree.Pages()), roots[seq], []replication.LeafEntry{
				{Pgno: pgno, Hash: h},
			}); err != nil {
				t.Fatalf("AppendJournal(%d): %v", seq, err)
			}
			jfi, err := os.Stat(store.JournalPath())
			if err != nil {
				t.Fatalf("stat journal: %v", err)
			}
			sizes[seq] = jfi.Size()
		}
		return store, cid, roots, sizes
	}

	t.Run("seq_past_lastSeq_truncated", func(t *testing.T) {
		store, _, roots, sizes := buildBaseAnd3Ticks(t)
		_, tree, err := store.LoadLeaves(replica.MaxTreePages)
		if err != nil {
			t.Fatalf("LoadLeaves: %v", err)
		}
		gotSeq, truncated, err := store.ReplayJournal(tree, 2)
		if err != nil || gotSeq != 2 || !truncated || tree.Root() != roots[2] {
			t.Fatalf("got (seq=%d truncated=%v err=%v rootMatch=%v)", gotSeq, truncated, err, tree.Root() == roots[2])
		}
		if jfi, err := os.Stat(store.JournalPath()); err != nil || jfi.Size() != sizes[2] {
			t.Fatalf("journal size = %d (err=%v), want %d", jfi.Size(), err, sizes[2])
		}
	})

	t.Run("truncated_tail_trimmed", func(t *testing.T) {
		store, _, roots, sizes := buildBaseAnd3Ticks(t)
		if err := os.Truncate(store.JournalPath(), sizes[2]+17); err != nil {
			t.Fatalf("truncate journal: %v", err)
		}
		_, tree, err := store.LoadLeaves(replica.MaxTreePages)
		if err != nil {
			t.Fatalf("LoadLeaves: %v", err)
		}
		gotSeq, truncated, err := store.ReplayJournal(tree, 3)
		if err != nil || gotSeq != 2 || !truncated || tree.Root() != roots[2] {
			t.Fatalf("got (seq=%d truncated=%v err=%v rootMatch=%v)", gotSeq, truncated, err, tree.Root() == roots[2])
		}
		if jfi, err := os.Stat(store.JournalPath()); err != nil || jfi.Size() != sizes[2] {
			t.Fatalf("journal size = %d, want %d", jfi.Size(), sizes[2])
		}
	})

	t.Run("corrupt_crc_trailer_rejected_and_truncated", func(t *testing.T) {
		store, _, roots, sizes := buildBaseAnd3Ticks(t)
		raw, err := os.ReadFile(store.JournalPath())
		if err != nil {
			t.Fatalf("ReadFile journal: %v", err)
		}
		raw[len(raw)-1] ^= 0x01
		if err := os.WriteFile(store.JournalPath(), raw, 0o600); err != nil {
			t.Fatalf("WriteFile journal: %v", err)
		}
		_, tree, err := store.LoadLeaves(replica.MaxTreePages)
		if err != nil {
			t.Fatalf("LoadLeaves: %v", err)
		}
		gotSeq, truncated, err := store.ReplayJournal(tree, 3)
		if err != nil || gotSeq != 2 || !truncated || tree.Root() != roots[2] {
			t.Fatalf("got (seq=%d truncated=%v err=%v rootMatch=%v)", gotSeq, truncated, err, tree.Root() == roots[2])
		}
		if jfi, err := os.Stat(store.JournalPath()); err != nil || jfi.Size() != sizes[2] {
			t.Fatalf("journal size = %d, want %d", jfi.Size(), sizes[2])
		}
	})

	t.Run("strict_json_and_missing_state", func(t *testing.T) {
		dir := t.TempDir()
		store := replication.NewLeafStore(dir)
		if err := store.EnsureDirs(); err != nil {
			t.Fatalf("EnsureDirs: %v", err)
		}
		if err := os.WriteFile(store.StatePath(), []byte(`{"formatVersion":1,"extraField":true}`), 0o600); err != nil {
			t.Fatalf("write state: %v", err)
		}
		if _, err := store.LoadState(); !errors.Is(err, replication.ErrCorruptState) {
			t.Fatalf("unknown field err = %v, want ErrCorruptState", err)
		}
		if err := os.WriteFile(store.StatePath(), []byte(`{"formatVersion":1}{}`), 0o600); err != nil {
			t.Fatalf("write state: %v", err)
		}
		if _, err := store.LoadState(); !errors.Is(err, replication.ErrCorruptState) {
			t.Fatalf("trailing data err = %v, want ErrCorruptState", err)
		}
		_ = os.Remove(store.StatePath())
		col := replication.NewPageCollector(replication.CollectorOptions{})
		db := openTestDB(t, filepath.Join(dir, "varlatch.db"), col, true, nil)
		defer func() { _ = col.Close(); _ = db.Close() }()
		res, err := replication.StartupRecover(ctx, replication.StartupOptions{
			Store: store, DB: db, Collector: col,
		})
		if err != nil || res.Action != replication.ActionNeedBase {
			t.Fatalf("missing state StartupRecover = (%v, %v), want ActionNeedBase", res.Action, err)
		}
	})

	t.Run("corrupt_leaves_bin_rejected", func(t *testing.T) {
		store, _, _, _ := buildBaseAnd3Ticks(t)
		raw, err := os.ReadFile(store.LeavesPath())
		if err != nil {
			t.Fatalf("ReadFile leaves.bin: %v", err)
		}
		raw[len(raw)-1] ^= 0x80
		if err := os.WriteFile(store.LeavesPath(), raw, 0o600); err != nil {
			t.Fatalf("WriteFile leaves.bin: %v", err)
		}
		if _, _, err := store.LoadLeaves(replica.MaxTreePages); !errors.Is(err, replication.ErrCorruptLeaves) {
			t.Fatalf("LoadLeaves corrupt CRC err = %v, want ErrCorruptLeaves", err)
		}
	})
}

// Time to read and hash a 50 MiB and a 1 GiB database via
// BuildLiveTree. Gated behind VARLATCH_MEASURE_DIGEST=1 so routine tests stay fast.
func TestStartupDigestCostMeasurement(t *testing.T) {
	if os.Getenv("VARLATCH_MEASURE_DIGEST") != "1" {
		t.Skip("set VARLATCH_MEASURE_DIGEST=1 to run 50 MiB / 1 GiB startup digest timing")
	}
	ctx := context.Background()
	for _, targetMiB := range []int{50, 1024} {
		t.Run(fmt.Sprintf("%dMiB", targetMiB), func(t *testing.T) {
			dir := t.TempDir()
			dbPath := filepath.Join(dir, "digest.db")
			raw, err := sql.Open("sqlite", dbPath+"?_pragma=journal_mode(WAL)&_pragma=synchronous(OFF)")
			if err != nil {
				t.Fatalf("open: %v", err)
			}
			if _, err := raw.ExecContext(ctx, "CREATE TABLE blobdata (id INTEGER PRIMARY KEY, v BLOB NOT NULL) STRICT"); err != nil {
				_ = raw.Close()
				t.Fatalf("create table: %v", err)
			}
			// Insert 1 MiB blobs inside one transaction so creation is fast.
			tx, err := raw.BeginTx(ctx, nil)
			if err != nil {
				_ = raw.Close()
				t.Fatalf("begin: %v", err)
			}
			chunk := make([]byte, 1<<20)
			for i := 0; i < targetMiB; i++ {
				chunk[0] = byte(i)
				chunk[1] = byte(i >> 8)
				if _, err := tx.ExecContext(ctx, "INSERT INTO blobdata(id, v) VALUES (?, ?)", i+1, chunk); err != nil {
					_ = tx.Rollback()
					_ = raw.Close()
					t.Fatalf("insert %d: %v", i, err)
				}
			}
			if err := tx.Commit(); err != nil {
				_ = raw.Close()
				t.Fatalf("commit: %v", err)
			}
			if _, err := raw.ExecContext(ctx, "PRAGMA wal_checkpoint(TRUNCATE)"); err != nil {
				_ = raw.Close()
				t.Fatalf("checkpoint: %v", err)
			}
			fi, err := os.Stat(dbPath)
			if err != nil {
				_ = raw.Close()
				t.Fatalf("stat: %v", err)
			}

			conn, err := raw.Conn(ctx)
			if err != nil {
				_ = raw.Close()
				t.Fatalf("conn: %v", err)
			}
			t0 := time.Now()
			tree, err := replication.BuildLiveTree(ctx, conn, 4096, replica.MaxTreePages)
			dur := time.Since(t0)
			_ = conn.Close()
			_ = raw.Close()
			if err != nil {
				t.Fatalf("BuildLiveTree (%d MiB): %v", targetMiB, err)
			}
			t.Logf("BuildLiveTree %d MiB (file=%d bytes, pages=%d): %s (%.1f MiB/s)",
				targetMiB, fi.Size(), tree.Pages(), dur, float64(fi.Size())/(1024*1024)/dur.Seconds())
		})
	}
}
