// SPDX-License-Identifier: AGPL-3.0-or-later

package replication_test

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/varlatch/varlatch/go/lib/replica"
	"github.com/varlatch/varlatch/go/server/replication"
)

func listDirNames(t *testing.T, dir string) []string {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		t.Fatalf("ReadDir(%s): %v", dir, err)
	}
	names := make([]string, 0, len(entries))
	for _, e := range entries {
		names = append(names, e.Name())
	}
	slices.Sort(names)
	return names
}

// TestStartupSurfacesErrStateTooLarge tests this scenario:
// a valid state.json fits within a few bytes of 64 KiB; a transient live digest
// read failure triggers a break whose broken-state encoding exceeds 64 KiB.
// StartupRecover must surface ErrStateTooLarge with ReasonStateTooLarge, keep
// capture disabled for the run, leave the healthy state.json intact on disk,
// and allow a subsequent restart to resume once the read fault clears.
func TestStartupSurfacesErrStateTooLarge(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "varlatch.db")

	col1 := replication.NewPageCollector(replication.CollectorOptions{})
	db1 := openTestDB(t, dbPath, col1, false, nil)
	initTestSchema(t, db1)
	armTestCapture(t, db1, col1)

	cut1, err := col1.CutoverTick(ctx, db1)
	if err != nil {
		t.Fatalf("cut1: %v", err)
	}
	var liveTree *replica.Tree
	if err := db1.OnWriterRead(func(c *sql.Conn) error {
		var berr error
		liveTree, berr = replication.BuildLiveTree(ctx, c, 4096, 1<<16)
		return berr
	}); err != nil {
		t.Fatalf("BuildLiveTree: %v", err)
	}

	cid := replica.ChainID{0x11, 0x22, 0x33}
	salt := replication.ChainSalt{0xaa, 0xbb}
	store := replication.NewLeafStore(dir)
	if err := store.WriteLeaves(cid, liveTree); err != nil {
		t.Fatalf("WriteLeaves: %v", err)
	}

	st := replication.ChainState{
		FormatVersion:   1,
		ChainID:         cid,
		ChainSalt:       salt,
		LastSeq:         0,
		PageSize:        liveTree.PageSize(),
		PageCount:       uint32(liveTree.Pages()),
		LastStateDigest: liveTree.Root(),
		Cursor:          cut1.Cursor,
	}
	// Pad PendingSpool with distinct prior-chain ranges until encoded state.json
	// fits within ~80 bytes of the 64 KiB cap, so adding BrokenReason exceeds 64 KiB.
	const limit = 64 << 10
	for i := 1; ; i++ {
		var prior replica.ChainID
		prior[0] = 0x55
		prior[1] = byte(i >> 8)
		prior[2] = byte(i)
		cand := append(st.PendingSpool, replication.PendingSpoolRange{
			ChainID:  prior,
			FirstSeq: 1,
			LastSeq:  10,
		})
		probe := st
		probe.PendingSpool = cand
		raw, merr := json.Marshal(probe)
		if merr != nil {
			t.Fatalf("marshal probe: %v", merr)
		}
		if len(raw)+1 > limit {
			break
		}
		st.PendingSpool = cand
	}
	rawHealthy, err := json.Marshal(st)
	if err != nil {
		t.Fatalf("marshal healthy: %v", err)
	}
	if len(rawHealthy)+1 > limit || len(rawHealthy)+1 < limit-120 {
		t.Fatalf("healthy state size = %d, want within 120 bytes of %d", len(rawHealthy)+1, limit)
	}
	if err := store.SaveState(st); err != nil {
		t.Fatalf("SaveState healthy near-cap: %v", err)
	}
	_ = col1.Close()
	_ = db1.Close()

	// Run StartupRecover with a canceled context so BuildLiveTree fails with a
	// transient read error and adding BrokenReason pushes state.json over 64 KiB.
	col2 := replication.NewPageCollector(replication.CollectorOptions{})
	db2 := openTestDB(t, dbPath, col2, true, &cut1.Cursor)
	defer func() { _ = col2.Close(); _ = db2.Close() }()

	canceledCtx, cancel := context.WithCancel(ctx)
	cancel()
	res, err := replication.StartupRecover(canceledCtx, replication.StartupOptions{
		Store:     store,
		DB:        db2,
		Collector: col2,
	})
	if !errors.Is(err, replication.ErrStateTooLarge) {
		t.Fatalf("StartupRecover err = %v (res.Reason=%q), want ErrStateTooLarge", err, res.Reason)
	}
	if res.Action != replication.ActionNeedBase || res.Reason != replication.ReasonStateTooLarge {
		t.Fatalf("StartupRecover result = (Action=%v Reason=%q), want (ActionNeedBase, %q)",
			res.Action, res.Reason, replication.ReasonStateTooLarge)
	}
	if db2.CaptureEnabled() {
		t.Fatalf("capture must stay disabled for the run after ErrStateTooLarge")
	}

	// Persisted state.json on disk must remain the healthy chain and resume cleanly once read succeeds.
	persisted, err := store.LoadState()
	if err != nil || persisted.Broken || persisted.ChainID != cid {
		t.Fatalf("persisted state after ErrStateTooLarge = (%+v, %v), want healthy chain %x", persisted, err, cid[:3])
	}

	col3 := replication.NewPageCollector(replication.CollectorOptions{})
	db3 := openTestDB(t, dbPath, col3, true, &cut1.Cursor)
	defer func() { _ = col3.Close(); _ = db3.Close() }()
	res3, err := replication.StartupRecover(ctx, replication.StartupOptions{
		Store:     store,
		DB:        db3,
		Collector: col3,
	})
	if err != nil || res3.Action != replication.ActionContinue || !res3.VerifiedDigest {
		t.Fatalf("subsequent restart after transient read failure = (%+v, %v), want ActionContinue + VerifiedDigest", res3, err)
	}
	t.Logf("verified: surfaced ErrStateTooLarge (reason=%q, healthyBytes=%d), capture disabled, subsequent restart resumed cleanly",
		res.Reason, len(rawHealthy)+1)
}

// TestRepeatedFailedRebasesDoNotGrowQuarantine tests this scenario:
// after quarantining original object A, repeated failed replacement attempts
// that publish final-named bases B and C into spool/ and crash before
// committing state.json must delete B and C rather than appending them to
// quarantine/. Quarantine never grows past the original set {A}.
func TestRepeatedFailedRebasesDoNotGrowQuarantine(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "varlatch.db")

	col := replication.NewPageCollector(replication.CollectorOptions{})
	db := openTestDB(t, dbPath, col, false, nil)
	defer func() { _ = col.Close(); _ = db.Close() }()
	initTestSchema(t, db)

	store := replication.NewLeafStore(dir)
	if err := store.EnsureDirs(); err != nil {
		t.Fatalf("EnsureDirs: %v", err)
	}
	// Write corrupt state.json and original spool object A.
	if err := os.WriteFile(store.StatePath(), []byte("{corrupt"), 0o600); err != nil {
		t.Fatalf("write corrupt state: %v", err)
	}
	cidA := replica.ChainID{0x0a}
	objA := fmt.Sprintf("%s_%016x.vltrep", cidA.String(), 1)
	if err := os.WriteFile(filepath.Join(store.SpoolDir(), objA), []byte("orig-A"), 0o600); err != nil {
		t.Fatalf("write objA: %v", err)
	}

	// Startup #1: quarantines original object A.
	res1, err := replication.StartupRecover(ctx, replication.StartupOptions{Store: store, DB: db, Collector: col})
	if err != nil || res1.Action != replication.ActionNeedBase || res1.QuarantinedObjects != 1 {
		t.Fatalf("startup #1 = (%+v, %v), want ActionNeedBase QuarantinedObjects=1", res1, err)
	}
	if got := listDirNames(t, store.QuarantineDir()); !slices.Equal(got, []string{objA}) {
		t.Fatalf("quarantine after startup #1 = %v, want [%s]", got, objA)
	}
	if got := listDirNames(t, store.SpoolDir()); len(got) != 0 {
		t.Fatalf("spool after startup #1 = %v, want empty", got)
	}

	// Repeated failed replacement attempts (B, then C): publish final-named base
	// into spool/, record replacement in manifest, and crash before committing state.json.
	for attempt, idByte := range []byte{0x0b, 0x0c} {
		cidRep := replica.ChainID{idByte}
		objRep := fmt.Sprintf("%s_%016x.vltrep", cidRep.String(), 0)
		if err := os.WriteFile(filepath.Join(store.SpoolDir(), objRep), []byte("replacement-base"), 0o600); err != nil {
			t.Fatalf("attempt %d write replacement base: %v", attempt+1, err)
		}
		if err := store.RecordQuarantineReplacement(cidRep); err != nil {
			t.Fatalf("attempt %d RecordQuarantineReplacement: %v", attempt+1, err)
		}

		res, err := replication.StartupRecover(ctx, replication.StartupOptions{Store: store, DB: db, Collector: col})
		if err != nil || res.Action != replication.ActionNeedBase {
			t.Fatalf("startup after failed attempt %d = (%+v, %v), want ActionNeedBase", attempt+1, res, err)
		}
		if res.QuarantinedObjects != 0 || res.OrphansRemoved != 1 {
			t.Fatalf("startup after failed attempt %d: QuarantinedObjects=%d OrphansRemoved=%d, want (0, 1)",
				attempt+1, res.QuarantinedObjects, res.OrphansRemoved)
		}
		if got := listDirNames(t, store.QuarantineDir()); !slices.Equal(got, []string{objA}) {
			t.Fatalf("quarantine grew on failed attempt %d: got %v, want only original [%s]", attempt+1, got, objA)
		}
		if got := listDirNames(t, store.SpoolDir()); len(got) != 0 {
			t.Fatalf("spool still has stale replacement base after attempt %d: %v", attempt+1, got)
		}
	}
	t.Logf("verified: quarantine stayed bounded at original [%s] across repeated failed replacement attempts", objA)
}

// TestCrashAfterStateCommitFinishesQuarantineCleanupOnRestart tests
// After quarantining original object A, the replacement
// chain B publishes its base and durably commits state.json, then crashes
// before clearQuarantineRoot runs. Restarting on a quiet replica with no
// further SaveState calls must finish removing quarantine/ during recovery.
func TestCrashAfterStateCommitFinishesQuarantineCleanupOnRestart(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "varlatch.db")

	col1 := replication.NewPageCollector(replication.CollectorOptions{})
	db1 := openTestDB(t, dbPath, col1, false, nil)
	initTestSchema(t, db1)
	armTestCapture(t, db1, col1)

	store := replication.NewLeafStore(dir)
	if err := store.EnsureDirs(); err != nil {
		t.Fatalf("EnsureDirs: %v", err)
	}
	if err := os.WriteFile(store.StatePath(), []byte("{corrupt"), 0o600); err != nil {
		t.Fatalf("write corrupt state: %v", err)
	}
	cidA := replica.ChainID{0x0a}
	objA := fmt.Sprintf("%s_%016x.vltrep", cidA.String(), 1)
	if err := os.WriteFile(filepath.Join(store.SpoolDir(), objA), []byte("orig-A"), 0o600); err != nil {
		t.Fatalf("write objA: %v", err)
	}

	// Startup #1: quarantines original object A.
	res1, err := replication.StartupRecover(ctx, replication.StartupOptions{Store: store, DB: db1, Collector: col1})
	if err != nil || res1.Action != replication.ActionNeedBase || res1.QuarantinedObjects != 1 {
		t.Fatalf("startup #1 = (%+v, %v), want ActionNeedBase QuarantinedObjects=1", res1, err)
	}

	// Build replacement chain B, re-arm capture, and commit leaves.bin + state.json.
	armTestCapture(t, db1, col1)
	cutB, err := col1.CutoverTick(ctx, db1)
	if err != nil {
		t.Fatalf("cutB: %v", err)
	}
	var liveTree *replica.Tree
	if err := db1.OnWriterRead(func(c *sql.Conn) error {
		var berr error
		liveTree, berr = replication.BuildLiveTree(ctx, c, 4096, 1<<16)
		return berr
	}); err != nil {
		t.Fatalf("BuildLiveTree: %v", err)
	}

	cidB := replica.ChainID{0x0b}
	if err := store.WriteLeaves(cidB, liveTree); err != nil {
		t.Fatalf("WriteLeaves B: %v", err)
	}
	stB := replication.ChainState{
		FormatVersion:   1,
		ChainID:         cidB,
		ChainSalt:       replication.ChainSalt{0x12, 0x34},
		LastSeq:         0,
		PageSize:        liveTree.PageSize(),
		PageCount:       uint32(liveTree.Pages()),
		LastStateDigest: liveTree.Root(),
		Cursor:          cutB.Cursor,
	}

	// Publish replacement base B and record it in the quarantine manifest, then
	// simulate a crash right AFTER state.json commits and BEFORE clearQuarantineRoot runs.
	if err := store.RecordQuarantineReplacement(cidB); err != nil {
		t.Fatalf("RecordQuarantineReplacement B: %v", err)
	}
	store.SetSkipQuarantineClearForTest(true)
	if err := store.SaveState(stB); err != nil {
		t.Fatalf("SaveState B: %v", err)
	}
	store.SetSkipQuarantineClearForTest(false)
	// Confirm crash gap state: state.json commits B, while quarantine/ (with A)
	// and quarantine.json are still on disk.
	if got := listDirNames(t, store.QuarantineDir()); !slices.Equal(got, []string{objA}) {
		t.Fatalf("crash-gap precondition failed: quarantine = %v, want [%s]", got, objA)
	}
	if _, statErr := os.Stat(store.QuarantineManifestPath()); statErr != nil {
		t.Fatalf("crash-gap precondition failed: quarantine.json stat err = %v", statErr)
	}
	_ = col1.Close()
	_ = db1.Close()

	// Restart on a quiet replica with NO further SaveState calls: StartupRecover
	// must resume chain B AND finish removing quarantine/ and quarantine.json.
	col2 := replication.NewPageCollector(replication.CollectorOptions{})
	db2 := openTestDB(t, dbPath, col2, true, &cutB.Cursor)
	defer func() { _ = col2.Close(); _ = db2.Close() }()

	res2, err := replication.StartupRecover(ctx, replication.StartupOptions{Store: store, DB: db2, Collector: col2})
	if err != nil || res2.Action != replication.ActionContinue || !res2.VerifiedDigest {
		t.Fatalf("restart after crash gap = (%+v, %v), want ActionContinue + VerifiedDigest", res2, err)
	}
	if _, statErr := os.Stat(store.QuarantineDir()); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("quarantine directory still present after recovery on committed replacement chain B (stat err=%v, contents=%v)",
			statErr, listDirNames(t, store.QuarantineDir()))
	}
	if _, statErr := os.Stat(store.QuarantineManifestPath()); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("quarantine.json still present after recovery on committed replacement chain B (stat err=%v)", statErr)
	}
	t.Logf("verified: recovery on committed replacement chain B finished quarantine + manifest cleanup with no further SaveState")
}

// TestQuarantineKeptWhenReplacementChainDiffers verifies that
// StartupRecover only clears quarantine/ and quarantine.json when the
// committed healthy state.json names the manifest's replacement chain. If the
// manifest names replacement chain B while committed healthy state.json names
// a different chain C, recovery keeps quarantine/ (with its original objects)
// and quarantine.json intact and reports no cleanup.
func TestQuarantineKeptWhenReplacementChainDiffers(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "varlatch.db")

	col1 := replication.NewPageCollector(replication.CollectorOptions{})
	db1 := openTestDB(t, dbPath, col1, false, nil)
	initTestSchema(t, db1)
	armTestCapture(t, db1, col1)

	store := replication.NewLeafStore(dir)
	if err := store.EnsureDirs(); err != nil {
		t.Fatalf("EnsureDirs: %v", err)
	}
	if err := os.WriteFile(store.StatePath(), []byte("{corrupt"), 0o600); err != nil {
		t.Fatalf("write corrupt state: %v", err)
	}
	cidA := replica.ChainID{0x0a}
	objA := fmt.Sprintf("%s_%016x.vltrep", cidA.String(), 1)
	if err := os.WriteFile(filepath.Join(store.SpoolDir(), objA), []byte("orig-A"), 0o600); err != nil {
		t.Fatalf("write objA: %v", err)
	}

	// Startup #1: quarantines original object A.
	res1, err := replication.StartupRecover(ctx, replication.StartupOptions{Store: store, DB: db1, Collector: col1})
	if err != nil || res1.Action != replication.ActionNeedBase || res1.QuarantinedObjects != 1 {
		t.Fatalf("startup #1 = (%+v, %v), want ActionNeedBase QuarantinedObjects=1", res1, err)
	}

	// Commit healthy chain C via the store's own save path while retaining
	// quarantine/, then point quarantine.json at a different replacement chain B.
	armTestCapture(t, db1, col1)
	cutC, err := col1.CutoverTick(ctx, db1)
	if err != nil {
		t.Fatalf("cutC: %v", err)
	}
	var liveTree *replica.Tree
	if err := db1.OnWriterRead(func(c *sql.Conn) error {
		var berr error
		liveTree, berr = replication.BuildLiveTree(ctx, c, 4096, 1<<16)
		return berr
	}); err != nil {
		t.Fatalf("BuildLiveTree: %v", err)
	}

	cidC := replica.ChainID{0x0c}
	if err := store.WriteLeaves(cidC, liveTree); err != nil {
		t.Fatalf("WriteLeaves C: %v", err)
	}
	stC := replication.ChainState{
		FormatVersion:   1,
		ChainID:         cidC,
		ChainSalt:       replication.ChainSalt{0x12, 0x34},
		LastSeq:         0,
		PageSize:        liveTree.PageSize(),
		PageCount:       uint32(liveTree.Pages()),
		LastStateDigest: liveTree.Root(),
		Cursor:          cutC.Cursor,
	}

	store.SetSkipQuarantineClearForTest(true)
	if err := store.SaveState(stC); err != nil {
		t.Fatalf("SaveState C: %v", err)
	}
	store.SetSkipQuarantineClearForTest(false)

	cidB := replica.ChainID{0x0b}
	if err := store.RecordQuarantineReplacement(cidB); err != nil {
		t.Fatalf("RecordQuarantineReplacement B: %v", err)
	}

	// Confirm preconditions: committed healthy state names C, manifest names B,
	// and quarantine/ still holds original object A.
	persisted, err := store.LoadState()
	if err != nil || persisted.Broken || persisted.ChainID != cidC {
		t.Fatalf("precondition LoadState = (%+v, %v), want healthy chain C", persisted, err)
	}
	type manifestView struct {
		FormatVersion      int              `json:"formatVersion"`
		OriginalObjects    []string         `json:"originalObjects"`
		ReplacementChainID *replica.ChainID `json:"replacementChainId"`
	}
	readManifest := func(phase string) manifestView {
		t.Helper()
		raw, rerr := os.ReadFile(store.QuarantineManifestPath())
		if rerr != nil {
			t.Fatalf("%s: read quarantine.json: %v", phase, rerr)
		}
		var m manifestView
		if uerr := json.Unmarshal(raw, &m); uerr != nil {
			t.Fatalf("%s: unmarshal quarantine.json: %v", phase, uerr)
		}
		return m
	}
	preManifest := readManifest("precondition")
	if !slices.Equal(preManifest.OriginalObjects, []string{objA}) || preManifest.ReplacementChainID == nil || *preManifest.ReplacementChainID != cidB {
		t.Fatalf("precondition manifest = %+v, want originalObjects=[%s] replacementChainId=%s", preManifest, objA, cidB)
	}
	if got := listDirNames(t, store.QuarantineDir()); !slices.Equal(got, []string{objA}) {
		t.Fatalf("precondition quarantine = %v, want [%s]", got, objA)
	}
	_ = col1.Close()
	_ = db1.Close()

	// Restart: StartupRecover resumes committed chain C, must NOT clear
	// quarantine/ or quarantine.json because replacementChainId is B != C,
	// and must report no cleanup.
	col2 := replication.NewPageCollector(replication.CollectorOptions{})
	db2 := openTestDB(t, dbPath, col2, true, &cutC.Cursor)
	defer func() { _ = col2.Close(); _ = db2.Close() }()

	res2, err := replication.StartupRecover(ctx, replication.StartupOptions{Store: store, DB: db2, Collector: col2})
	if err != nil || res2.Action != replication.ActionContinue || !res2.VerifiedDigest || res2.State.ChainID != cidC {
		t.Fatalf("StartupRecover with mismatched replacement chain = (%+v, %v), want ActionContinue + VerifiedDigest on chain C", res2, err)
	}
	if res2.OrphansRemoved != 0 || res2.QuarantinedObjects != 0 || res2.JournalTruncated || res2.Reason != "" {
		t.Fatalf("StartupRecover reported unexpected cleanup/reason: OrphansRemoved=%d QuarantinedObjects=%d JournalTruncated=%v Reason=%q",
			res2.OrphansRemoved, res2.QuarantinedObjects, res2.JournalTruncated, res2.Reason)
	}
	if got := listDirNames(t, store.QuarantineDir()); !slices.Equal(got, []string{objA}) {
		t.Fatalf("quarantine/ changed after mismatched-chain recovery: got %v, want [%s]", got, objA)
	}
	if rawObj, rerr := os.ReadFile(filepath.Join(store.QuarantineDir(), objA)); rerr != nil || string(rawObj) != "orig-A" {
		t.Fatalf("quarantined object %s = (%q, %v), want (%q, nil)", objA, string(rawObj), rerr, "orig-A")
	}
	postManifest := readManifest("post-recovery")
	if !slices.Equal(postManifest.OriginalObjects, []string{objA}) || postManifest.ReplacementChainID == nil || *postManifest.ReplacementChainID != cidB {
		t.Fatalf("post-recovery manifest = %+v, want originalObjects=[%s] replacementChainId=%s", postManifest, objA, cidB)
	}
}
