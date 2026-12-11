// SPDX-License-Identifier: AGPL-3.0-or-later

package replication_test

import (
	"context"
	"crypto/md5"
	"crypto/sha256"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/varlatch/varlatch/go/lib/replica"
	"github.com/varlatch/varlatch/go/server/replication"
)

type fakeClock struct{ t time.Time }

func (c *fakeClock) Now() time.Time          { return c.t }
func (c *fakeClock) Advance(d time.Duration) { c.t = c.t.Add(d) }

func makeTestEntry(t *testing.T, sp *replication.Spool, cid replica.ChainID, seq uint64, payload []byte, replaces *replica.ChainID) replication.SpoolEntry {
	t.Helper()
	if err := sp.WriteObject(cid, seq, payload); err != nil {
		t.Fatalf("WriteObject(%s, %d): %v", cid, seq, err)
	}
	kind := "segment"
	if seq == 0 {
		kind = "base"
	}
	entry := replication.SpoolEntry{
		ObjectMeta: replication.ObjectMeta{
			ChainID:         cid,
			Seq:             seq,
			Kind:            kind,
			PaddedBytes:     int64(len(payload)),
			SHA256:          sha256.Sum256(payload),
			MD5:             md5.Sum(payload),
			ReplacesChainID: replaces,
		},
		RequiredKeyVersions: []int{1},
		AuditPosition:       replica.AuditPosition{EventOrder: int64(seq + 1), EventID: "evt_1"},
		StateDigest:         sha256.Sum256([]byte("state")),
	}
	if err := sp.Add(entry); err != nil {
		t.Fatalf("Spool.Add: %v", err)
	}
	return entry
}

func mustChainID(t *testing.T) replica.ChainID {
	t.Helper()
	cid, err := replica.NewChainID()
	if err != nil {
		t.Fatalf("NewChainID: %v", err)
	}
	return cid
}

func mustChainSalt(t *testing.T) replication.ChainSalt {
	t.Helper()
	salt, err := replication.NewChainSalt()
	if err != nil {
		t.Fatalf("NewChainSalt: %v", err)
	}
	return salt
}

func countVltrepFiles(t *testing.T, dir string) int {
	t.Helper()
	ents, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("ReadDir(%s): %v", dir, err)
	}
	n := 0
	for _, e := range ents {
		if filepath.Ext(e.Name()) == ".vltrep" {
			n++
		}
	}
	return n
}

func TestSpoolSegmentCapAndUnrecordedBaseAllowed(t *testing.T) {
	if got := replication.SpoolSegmentCap(1<<20, 0, 0); got != 16<<20 {
		t.Fatalf("small base cap = %d, want %d", got, 16<<20)
	}
	if got := replication.SpoolSegmentCap(50<<20, 0, 0); got != 50<<20 {
		t.Fatalf("mid base cap = %d, want %d", got, 50<<20)
	}
	if got := replication.SpoolSegmentCap(500<<20, 0, 0); got != 256<<20 {
		t.Fatalf("large base cap = %d, want %d", got, 256<<20)
	}

	clk := &fakeClock{t: time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC)}
	store := replication.NewLeafStore(t.TempDir())
	sp, err := replication.NewSpool(store, replication.SpoolOptions{
		MaxBytes: 64 << 10, MinSegFloor: 16 << 10, MaxAge: 24 * time.Hour, Now: clk.Now,
	})
	if err != nil {
		t.Fatalf("NewSpool: %v", err)
	}
	cid := mustChainID(t)
	// Chain's own unrecorded base (seq == 0) larger than MaxBytes is still allowed.
	bigBase := make([]byte, 128<<10)
	makeTestEntry(t, sp, cid, 0, bigBase, nil)
	if exceeded, reason := sp.CheckBounds(int64(len(bigBase)), 0); exceeded {
		t.Fatalf("unrecorded base exceeded bounds: %s", reason)
	}
	// Segments up to MaxBytes (64 KiB) are allowed alongside the unrecorded base.
	seg := make([]byte, 32<<10)
	makeTestEntry(t, sp, cid, 1, seg, nil)
	makeTestEntry(t, sp, cid, 2, seg, nil)
	if exceeded, reason := sp.CheckBounds(int64(len(bigBase)), 0); exceeded {
		t.Fatalf("segments at exact cap exceeded bounds: %s", reason)
	}
	// One extra byte of segments pushes over the 64 KiB cap.
	if exceeded, reason := sp.CheckBounds(int64(len(bigBase)), 1); !exceeded || reason != replication.ReasonSpoolSizeExceeded {
		t.Fatalf("CheckBounds(+1) = (%v, %q), want (true, %q)", exceeded, reason, replication.ReasonSpoolSizeExceeded)
	}
}

func TestSpoolAgeAndSizeDropsPreserveConfirmedPredAndReconnect(t *testing.T) {
	ctx := context.Background()
	clk := &fakeClock{t: time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC)}
	store := replication.NewLeafStore(t.TempDir())
	sp, err := replication.NewSpool(store, replication.SpoolOptions{
		MaxBytes: 32 << 10, MinSegFloor: 16 << 10, MaxAge: 24 * time.Hour, Now: clk.Now,
	})
	if err != nil {
		t.Fatalf("NewSpool: %v", err)
	}
	shipper := replication.NewFakeShipper()

	// Ship chain 1 base (gen 1) so ConfirmedPred becomes cid1.
	cid1 := mustChainID(t)
	st := replication.ChainState{
		FormatVersion: 1, ChainID: cid1, ChainSalt: mustChainSalt(t),
		PageSize: 4096, PageCount: 4, BasePaddedBytes: 16 << 10,
		BaseGeneration: replication.NextBaseGeneration(nil), BaseCreatedUnix: clk.Now().Unix(),
	}
	e1 := makeTestEntry(t, sp, cid1, 0, make([]byte, 16<<10), nil)
	e1.BaseGeneration = st.BaseGeneration
	if err := sp.Add(e1); err != nil {
		t.Fatalf("Spool.Add(e1): %v", err)
	}
	if err := store.SaveState(st); err != nil {
		t.Fatalf("SaveState: %v", err)
	}
	stats, err := replication.DrainSpool(ctx, sp, shipper, &st)
	if err != nil || stats.Recorded != 1 {
		t.Fatalf("DrainSpool(cid1 base) = (%+v, %v)", stats, err)
	}
	if st.ConfirmedPred == nil || *st.ConfirmedPred != cid1 {
		t.Fatalf("ConfirmedPred = %v, want %s", st.ConfirmedPred, cid1)
	}
	loaded, err := store.LoadState()
	if err != nil || loaded.ConfirmedPred == nil || *loaded.ConfirmedPred != cid1 {
		t.Fatalf("reloaded ConfirmedPred = %v (err=%v), want %s", loaded.ConfirmedPred, err, cid1)
	}

	// Simulate long network loss: shipper offline, queue committed segment 1 on cid1.
	shipper.SetOffline(errors.New("network unreachable"))
	makeTestEntry(t, sp, cid1, 1, make([]byte, 8<<10), nil)
	st.LastSeq = 1
	clk.Advance(23*time.Hour + 59*time.Minute)
	if stats, err = replication.DrainSpool(ctx, sp, shipper, &st); err == nil || stats.Dropped || st.Broken {
		t.Fatalf("expected transient offline error before 24h, got (%+v, %v, broken=%v)", stats, err, st.Broken)
	}
	if countVltrepFiles(t, store.SpoolDir()) != 1 {
		t.Fatalf("expected spooled segment retained before 24h")
	}

	// Advance past 24h fake-clock age bound: spool drops, chain breaks, ConfirmedPred preserved.
	clk.Advance(2 * time.Minute)
	stats, err = replication.DrainSpool(ctx, sp, shipper, &st)
	if err != nil || !stats.Dropped || stats.DropReason != replication.ReasonSpoolAgeExceeded {
		t.Fatalf("DrainSpool(24h+) = (%+v, %v), want age drop", stats, err)
	}
	if !st.Broken || st.BrokenReason != replication.ReasonSpoolAgeExceeded {
		t.Fatalf("state after age drop = broken:%v reason:%q", st.Broken, st.BrokenReason)
	}
	if countVltrepFiles(t, store.SpoolDir()) != 0 || len(sp.Pending()) != 0 {
		t.Fatalf("spool not empty after age drop")
	}
	loaded, err = store.LoadState()
	if err != nil || !loaded.Broken || loaded.ConfirmedPred == nil || *loaded.ConfirmedPred != cid1 {
		t.Fatalf("persisted state after age drop lost ConfirmedPred: %+v (err=%v)", loaded, err)
	}

	// Reconnect: start fresh chain cid2 (gen 2) naming persisted ConfirmedPred (cid1) as ReplacesChainID.
	shipper.SetOffline(nil)
	cid2 := mustChainID(t)
	pred := *loaded.ConfirmedPred
	st2 := replication.ChainState{
		FormatVersion: 1, ChainID: cid2, ChainSalt: mustChainSalt(t),
		PageSize: 4096, PageCount: 4, BasePaddedBytes: 16 << 10,
		ConfirmedPred: &pred, ConfirmedPredGen: loaded.ConfirmedPredGen,
		ReplacesChainID: &pred, BaseGeneration: replication.NextBaseGeneration(&loaded),
		BaseCreatedUnix: clk.Now().Unix(),
	}
	e2 := makeTestEntry(t, sp, cid2, 0, make([]byte, 16<<10), &pred)
	e2.BaseGeneration = st2.BaseGeneration
	if err := sp.Add(e2); err != nil {
		t.Fatalf("Spool.Add(e2): %v", err)
	}
	if err := store.SaveState(st2); err != nil {
		t.Fatalf("SaveState(cid2): %v", err)
	}
	// Verify state.json persisted cid2 and replacesChainId before issuance.
	preIssue, err := store.LoadState()
	if err != nil || preIssue.ChainID != cid2 || preIssue.ReplacesChainID == nil || *preIssue.ReplacesChainID != cid1 {
		t.Fatalf("pre-issuance state = %+v (err=%v)", preIssue, err)
	}
	stats, err = replication.DrainSpool(ctx, sp, shipper, &st2)
	if err != nil || stats.Recorded != 1 {
		t.Fatalf("DrainSpool(cid2 reconnect) = (%+v, %v)", stats, err)
	}
	if rep := shipper.ReplacesOf(cid2); rep == nil || *rep != cid1 {
		t.Fatalf("FakeShipper ReplacesOf(cid2) = %v, want %s", rep, cid1)
	}
	if st2.ConfirmedPred == nil || *st2.ConfirmedPred != cid2 {
		t.Fatalf("ConfirmedPred after cid2 confirm = %v, want %s", st2.ConfirmedPred, cid2)
	}
	postConfirm, err := store.LoadState()
	if err != nil || postConfirm.ConfirmedPred == nil || *postConfirm.ConfirmedPred != cid2 {
		t.Fatalf("persisted ConfirmedPred after cid2 = %v (err=%v)", postConfirm.ConfirmedPred, err)
	}

	// Now verify size-bound drop also preserves ConfirmedPred (cid2).
	shipper.SetOffline(errors.New("offline again"))
	makeTestEntry(t, sp, cid2, 1, make([]byte, 16<<10), nil)
	makeTestEntry(t, sp, cid2, 2, make([]byte, 4<<10), nil) // 20 KiB > 16 KiB cap (base=16 KiB)
	st2.LastSeq = 2
	stats, err = replication.DrainSpool(ctx, sp, shipper, &st2)
	if err != nil || !stats.Dropped || stats.DropReason != replication.ReasonSpoolSizeExceeded {
		t.Fatalf("DrainSpool(size exceeded) = (%+v, %v)", stats, err)
	}
	afterSize, err := store.LoadState()
	if err != nil || !afterSize.Broken || afterSize.ConfirmedPred == nil || *afterSize.ConfirmedPred != cid2 {
		t.Fatalf("persisted state after size drop = %+v (err=%v)", afterSize, err)
	}
	if countVltrepFiles(t, store.SpoolDir()) != 0 {
		t.Fatalf("spool files remained after size drop")
	}
}

func TestSpoolEvictDiskPressurePreservesConfirmedPred(t *testing.T) {
	clk := &fakeClock{t: time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC)}
	store := replication.NewLeafStore(t.TempDir())
	sp, err := replication.NewSpool(store, replication.SpoolOptions{Now: clk.Now})
	if err != nil {
		t.Fatalf("NewSpool: %v", err)
	}
	cid := mustChainID(t)
	pred := mustChainID(t)
	st := replication.ChainState{
		FormatVersion: 1, ChainID: cid, ChainSalt: mustChainSalt(t),
		PageSize: 4096, PageCount: 4, ConfirmedPred: &pred, ReplacesChainID: &pred,
	}
	makeTestEntry(t, sp, cid, 0, make([]byte, 12<<10), &pred)
	makeTestEntry(t, sp, cid, 1, make([]byte, 4<<10), nil)
	freed, err := sp.EvictSpool(&st)
	if err != nil {
		t.Fatalf("EvictSpool: %v", err)
	}
	if freed != 16<<10 {
		t.Fatalf("freed = %d, want %d", freed, 16<<10)
	}
	if !st.Broken || st.BrokenReason != replication.ReasonSpoolEvicted || countVltrepFiles(t, store.SpoolDir()) != 0 {
		t.Fatalf("unexpected state after EvictSpool: %+v", st)
	}
	loaded, err := store.LoadState()
	if err != nil || loaded.ConfirmedPred == nil || *loaded.ConfirmedPred != pred {
		t.Fatalf("ConfirmedPred lost after EvictSpool: %+v (err=%v)", loaded, err)
	}
}

func TestShipperCodesAndIdempotency(t *testing.T) {
	ctx := context.Background()
	clk := &fakeClock{t: time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC)}
	store := replication.NewLeafStore(t.TempDir())
	sp, err := replication.NewSpool(store, replication.SpoolOptions{Now: clk.Now})
	if err != nil {
		t.Fatalf("NewSpool: %v", err)
	}
	shipper := replication.NewFakeShipper()

	// 1. Pre-record base, then re-enqueue same bytes -> Issue returns already_recorded.
	cid := mustChainID(t)
	baseBytes := []byte("vltrep-base-payload-idempotent")
	st := replication.ChainState{FormatVersion: 1, ChainID: cid, ChainSalt: mustChainSalt(t), BasePaddedBytes: int64(len(baseBytes))}
	makeTestEntry(t, sp, cid, 0, baseBytes, nil)
	if stats, err := replication.DrainSpool(ctx, sp, shipper, &st); err != nil || stats.Recorded != 1 || stats.Skipped != 0 {
		t.Fatalf("initial ship = (%+v, %v)", stats, err)
	}
	st.ConfirmedPred = nil // reset in memory to prove already_recorded still sets ConfirmedPred
	makeTestEntry(t, sp, cid, 0, baseBytes, nil)
	if stats, err := replication.DrainSpool(ctx, sp, shipper, &st); err != nil || stats.Skipped != 1 || st.ConfirmedPred == nil || *st.ConfirmedPred != cid {
		t.Fatalf("idempotent ship = (%+v, %v, pred=%v)", stats, err, st.ConfirmedPred)
	}

	// 2. RATE_LIMITED pauses without dropping when within bounds.
	seg1 := []byte("vltrep-seg-1")
	makeTestEntry(t, sp, cid, 1, seg1, nil)
	st.LastSeq = 1
	shipper.OnIssue = func(_ replication.IssueRequest) (replication.IssueResponse, bool, error) {
		return replication.IssueResponse{Code: replication.CodeRateLimited, RetryAfter: time.Minute}, true, nil
	}
	if stats, err := replication.DrainSpool(ctx, sp, shipper, &st); err != nil || stats.LastCode != replication.CodeRateLimited || stats.Dropped || len(sp.Pending()) != 1 {
		t.Fatalf("rate limited = (%+v, %v, pending=%d)", stats, err, len(sp.Pending()))
	}

	// 3. CREDENTIAL_REVOKED pauses without dropping.
	shipper.OnIssue = func(_ replication.IssueRequest) (replication.IssueResponse, bool, error) {
		return replication.IssueResponse{Code: replication.CodeCredentialRevoked}, true, nil
	}
	if stats, err := replication.DrainSpool(ctx, sp, shipper, &st); err != nil || stats.LastCode != replication.CodeCredentialRevoked || stats.Dropped || len(sp.Pending()) != 1 {
		t.Fatalf("credential revoked = (%+v, %v)", stats, err)
	}

	// 4. CHAIN_SUPERSEDED drops spool, breaks chain, preserves ConfirmedPred.
	shipper.OnIssue = func(_ replication.IssueRequest) (replication.IssueResponse, bool, error) {
		return replication.IssueResponse{Code: replication.CodeChainSuperseded}, true, nil
	}
	if stats, err := replication.DrainSpool(ctx, sp, shipper, &st); err != nil || !stats.Dropped || !st.Broken || st.ConfirmedPred == nil || *st.ConfirmedPred != cid {
		t.Fatalf("chain superseded = (%+v, %v, broken=%v, pred=%v)", stats, err, st.Broken, st.ConfirmedPred)
	}
}

func TestSpoolReloadAndPendingSpoolRanges(t *testing.T) {
	clk := &fakeClock{t: time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC)}
	store := replication.NewLeafStore(t.TempDir())
	sp, err := replication.NewSpool(store, replication.SpoolOptions{Now: clk.Now})
	if err != nil {
		t.Fatalf("NewSpool: %v", err)
	}
	oldCID, activeCID := mustChainID(t), mustChainID(t)
	for _, seq := range []uint64{0, 1, 2, 5, 6} {
		makeTestEntry(t, sp, oldCID, seq, []byte("obj"), nil)
	}
	makeTestEntry(t, sp, activeCID, 0, []byte("active"), nil)

	prev := replication.ChainState{ChainID: oldCID, LastSeq: 6}
	ranges := sp.PendingSpoolRanges(activeCID, &prev)
	if len(ranges) != 2 || ranges[0].FirstSeq != 0 || ranges[0].LastSeq != 2 || ranges[1].FirstSeq != 5 || ranges[1].LastSeq != 6 {
		t.Fatalf("PendingSpoolRanges = %+v, want [0..2, 5..6]", ranges)
	}
	if nilRanges := sp.PendingSpoolRanges(activeCID, nil); len(nilRanges) != 0 {
		t.Fatalf("PendingSpoolRanges(nil prev) = %+v, want empty", nilRanges)
	}
	// Remove one file externally and verify reload prunes the missing index entry.
	if err := os.Remove(sp.ObjectPath(oldCID, 6)); err != nil {
		t.Fatalf("remove spool file: %v", err)
	}
	reloaded, err := replication.NewSpool(store, replication.SpoolOptions{Now: clk.Now})
	if err != nil {
		t.Fatalf("reload NewSpool: %v", err)
	}
	if len(reloaded.Pending()) != 5 {
		t.Fatalf("reloaded pending = %d, want 5", len(reloaded.Pending()))
	}
	// Corrupt spool.json -> ErrCorruptSpool.
	if err := os.WriteFile(filepath.Join(store.SpoolDir(), "spool.json"), []byte("{bad"), 0o600); err != nil {
		t.Fatalf("corrupt spool.json: %v", err)
	}
	if _, err := replication.NewSpool(store, replication.SpoolOptions{Now: clk.Now}); !errors.Is(err, replication.ErrCorruptSpool) {
		t.Fatalf("corrupt spool.json err = %v, want ErrCorruptSpool", err)
	}
}
