// SPDX-License-Identifier: AGPL-3.0-or-later

package replication

import (
	"context"
	"crypto/md5"
	"crypto/sha256"
	"errors"
	"io"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/varlatch/varlatch/go/lib/replica"
)

type r1Clock struct{ t time.Time }

func (c *r1Clock) Now() time.Time          { return c.t }
func (c *r1Clock) Advance(d time.Duration) { c.t = c.t.Add(d) }

func r1ChainID(t *testing.T) replica.ChainID {
	t.Helper()
	cid, err := replica.NewChainID()
	if err != nil {
		t.Fatalf("NewChainID: %v", err)
	}
	return cid
}

func r1ChainSalt(t *testing.T) ChainSalt {
	t.Helper()
	s, err := NewChainSalt()
	if err != nil {
		t.Fatalf("NewChainSalt: %v", err)
	}
	return s
}

func r1AddObject(t *testing.T, sp *Spool, cid replica.ChainID, seq uint64, payload []byte, replaces *replica.ChainID, gen uint64) SpoolEntry {
	t.Helper()
	if err := sp.WriteObject(cid, seq, payload); err != nil {
		t.Fatalf("WriteObject: %v", err)
	}
	kind := "segment"
	if seq == 0 {
		kind = "base"
	}
	e := SpoolEntry{
		ObjectMeta: ObjectMeta{
			ChainID: cid, Seq: seq, Kind: kind, PaddedBytes: int64(len(payload)),
			SHA256: sha256.Sum256(payload), MD5: md5.Sum(payload),
			ReplacesChainID: cloneChainIDPtr(replaces), BaseGeneration: gen,
		},
		RequiredKeyVersions: []int{1},
		AuditPosition:       replica.AuditPosition{EventOrder: int64(seq + 1), EventID: "evt_1"},
		StateDigest:         sha256.Sum256([]byte("state")),
	}
	if err := sp.Add(e); err != nil {
		t.Fatalf("Spool.Add: %v", err)
	}
	return e
}

type r1RecordHookShipper struct {
	inner       *FakeShipper
	afterRecord func(RecordRequest)
}

func (w *r1RecordHookShipper) Issue(ctx context.Context, req IssueRequest) (IssueResponse, error) {
	return w.inner.Issue(ctx, req)
}
func (w *r1RecordHookShipper) Upload(ctx context.Context, tok string, body io.ReadSeeker, size int64, md5Sum [16]byte) (UploadResponse, error) {
	return w.inner.Upload(ctx, tok, body, size, md5Sum)
}
func (w *r1RecordHookShipper) Record(ctx context.Context, req RecordRequest) (RecordResponse, error) {
	resp, err := w.inner.Record(ctx, req)
	if err == nil && w.afterRecord != nil {
		w.afterRecord(req)
	}
	return resp, err
}

func TestPredecessorDurableBeforeLocalDelete(t *testing.T) {
	ctx := context.Background()
	errKilled := errors.New("simulated crash")

	// Case 1: SaveState fails right after Record OK -> local file MUST stay intact for retry.
	t.Run("save_state_fails_keeps_local_file", func(t *testing.T) {
		clk := &r1Clock{t: time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC)}
		store := NewLeafStore(t.TempDir())
		sp, err := NewSpool(store, SpoolOptions{Now: clk.Now})
		if err != nil {
			t.Fatalf("NewSpool: %v", err)
		}
		fake := NewFakeShipper()
		cid0, cid1 := r1ChainID(t), r1ChainID(t)
		st := ChainState{
			FormatVersion: 1, ChainID: cid1, ChainSalt: r1ChainSalt(t),
			ConfirmedPred: &cid0, ConfirmedPredGen: 1, ReplacesChainID: &cid0,
			BaseGeneration: 2, BasePaddedBytes: 16,
		}
		r1AddObject(t, sp, cid1, 0, []byte("base-c1-payload!"), &cid0, 2)
		if err := store.SaveState(st); err != nil {
			t.Fatalf("SaveState: %v", err)
		}
		stateBackup, err := os.ReadFile(store.StatePath())
		if err != nil {
			t.Fatalf("read state.json: %v", err)
		}
		wrapped := &r1RecordHookShipper{
			inner: fake,
			afterRecord: func(_ RecordRequest) {
				_ = os.Remove(store.StatePath())
				_ = os.Mkdir(store.StatePath(), 0o700)
			},
		}
		_, drainErr := DrainSpool(ctx, sp, wrapped, &st)
		_ = os.Remove(store.StatePath())
		_ = os.WriteFile(store.StatePath(), stateBackup, 0o600)
		if drainErr == nil {
			t.Fatalf("expected SaveState failure")
		}
		if _, err := os.Stat(sp.ObjectPath(cid1, 0)); err != nil {
			t.Fatalf("local base object deleted before ConfirmedPred became durable: %v", err)
		}
	})

	// Case 2: Crash after Record OK + SaveState, right BEFORE MarkRecorded ->
	// restart sees ConfirmedPred == cid1, retry gets already_recorded and deletes local copy.
	t.Run("crash_before_mark_recorded", func(t *testing.T) {
		clk := &r1Clock{t: time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC)}
		store := NewLeafStore(t.TempDir())
		sp, err := NewSpool(store, SpoolOptions{Now: clk.Now})
		if err != nil {
			t.Fatalf("NewSpool: %v", err)
		}
		fake := NewFakeShipper()
		cid0, cid1 := r1ChainID(t), r1ChainID(t)
		st := ChainState{
			FormatVersion: 1, ChainID: cid1, ChainSalt: r1ChainSalt(t),
			ConfirmedPred: &cid0, ConfirmedPredGen: 1, ReplacesChainID: &cid0,
			BaseGeneration: 2, BasePaddedBytes: 16,
		}
		r1AddObject(t, sp, cid1, 0, []byte("base-c1-payload!"), &cid0, 2)
		if err := store.SaveState(st); err != nil {
			t.Fatalf("SaveState: %v", err)
		}
		sp.testHookBeforeMarkRecorded = func() error { return errKilled }
		if _, err := DrainSpool(ctx, sp, fake, &st); !errors.Is(err, errKilled) {
			t.Fatalf("DrainSpool err = %v, want %v", err, errKilled)
		}
		// Restart: ConfirmedPred is already durable as cid1 on disk!
		reloadedSt, err := store.LoadState()
		if err != nil || reloadedSt.ConfirmedPred == nil || *reloadedSt.ConfirmedPred != cid1 || reloadedSt.ConfirmedPredGen != 2 {
			t.Fatalf("restarted state = %+v (err=%v), want ConfirmedPred=%s gen=2", reloadedSt, err, cid1)
		}
		sp2, err := NewSpool(store, SpoolOptions{Now: clk.Now})
		if err != nil || len(sp2.Pending()) != 1 {
			t.Fatalf("restarted spool pending=%d (err=%v), want 1", len(sp2.Pending()), err)
		}
		// Retry gets already_recorded and removes local copy.
		stats, err := DrainSpool(ctx, sp2, fake, &reloadedSt)
		if err != nil || stats.Skipped != 1 || len(sp2.Pending()) != 0 {
			t.Fatalf("retry DrainSpool = (%+v, %v, pending=%d)", stats, err, len(sp2.Pending()))
		}
		if _, err := os.Stat(sp2.ObjectPath(cid1, 0)); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("local copy still present after retry: %v", err)
		}
	})

	// Case 3: Crash INSIDE MarkRecorded after Remove and before index rewrite ->
	// ConfirmedPred is already durable as cid1 on disk, so next base names cid1.
	t.Run("crash_inside_mark_recorded_after_remove", func(t *testing.T) {
		clk := &r1Clock{t: time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC)}
		store := NewLeafStore(t.TempDir())
		sp, err := NewSpool(store, SpoolOptions{Now: clk.Now})
		if err != nil {
			t.Fatalf("NewSpool: %v", err)
		}
		fake := NewFakeShipper()
		cid0, cid1 := r1ChainID(t), r1ChainID(t)
		st := ChainState{
			FormatVersion: 1, ChainID: cid1, ChainSalt: r1ChainSalt(t),
			ConfirmedPred: &cid0, ConfirmedPredGen: 1, ReplacesChainID: &cid0,
			BaseGeneration: 2, BasePaddedBytes: 16,
		}
		r1AddObject(t, sp, cid1, 0, []byte("base-c1-payload!"), &cid0, 2)
		if err := store.SaveState(st); err != nil {
			t.Fatalf("SaveState: %v", err)
		}
		sp.testHookInsideMarkRecordedAfterRemove = func() error { return errKilled }
		if _, err := DrainSpool(ctx, sp, fake, &st); !errors.Is(err, errKilled) {
			t.Fatalf("DrainSpool err = %v, want %v", err, errKilled)
		}
		reloadedSt, err := store.LoadState()
		if err != nil || reloadedSt.ConfirmedPred == nil || *reloadedSt.ConfirmedPred != cid1 || reloadedSt.ConfirmedPredGen != 2 {
			t.Fatalf("restarted state after crash inside MarkRecorded = %+v (err=%v), want ConfirmedPred=%s gen=2", reloadedSt, err, cid1)
		}
		// Next base names cid1.
		cid2 := r1ChainID(t)
		nextGen := NextBaseGeneration(&reloadedSt)
		if nextGen != 3 {
			t.Fatalf("NextBaseGeneration = %d, want 3", nextGen)
		}
		pred := *reloadedSt.ConfirmedPred
		sp2, err := NewSpool(store, SpoolOptions{Now: clk.Now})
		if err != nil {
			t.Fatalf("restarted NewSpool: %v", err)
		}
		st2 := ChainState{
			FormatVersion: 1, ChainID: cid2, ChainSalt: r1ChainSalt(t),
			ConfirmedPred: &pred, ConfirmedPredGen: reloadedSt.ConfirmedPredGen,
			ReplacesChainID: &pred, BaseGeneration: nextGen, BasePaddedBytes: 16,
		}
		r1AddObject(t, sp2, cid2, 0, []byte("base-c2-payload!"), &pred, nextGen)
		if _, err := DrainSpool(ctx, sp2, fake, &st2); err != nil {
			t.Fatalf("DrainSpool(cid2): %v", err)
		}
		if rep := fake.ReplacesOf(cid2); rep == nil || *rep != cid1 {
			t.Fatalf("ReplacesOf(cid2) = %v, want %s", rep, cid1)
		}
	})
}

func TestBrokenDurableBeforeUnlinkAndMissingFileBreaksLiveChain(t *testing.T) {
	errKilled := errors.New("simulated crash after partial unlink")

	// Case 1: Kill after partial unlink during DropAndBreak -> restart sees Broken=true
	// and NewSpool finishes cleaning up remaining spool files.
	t.Run("kill_after_partial_unlink_drop", func(t *testing.T) {
		clk := &r1Clock{t: time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC)}
		store := NewLeafStore(t.TempDir())
		sp, err := NewSpool(store, SpoolOptions{Now: clk.Now})
		if err != nil {
			t.Fatalf("NewSpool: %v", err)
		}
		cid := r1ChainID(t)
		st := ChainState{FormatVersion: 1, ChainID: cid, ChainSalt: r1ChainSalt(t), LastSeq: 1, BaseGeneration: 1, BasePaddedBytes: 16}
		r1AddObject(t, sp, cid, 0, []byte("base-payload-000"), nil, 1)
		r1AddObject(t, sp, cid, 1, []byte("seg1-payload-111"), nil, 1)
		if err := store.SaveState(st); err != nil {
			t.Fatalf("SaveState: %v", err)
		}
		sp.testHookAfterFirstEvictUnlink = func() error { return errKilled }
		if err := sp.DropAndBreak(&st, ReasonSpoolSizeExceeded); !errors.Is(err, errKilled) {
			t.Fatalf("DropAndBreak err = %v, want %v", err, errKilled)
		}
		// Even though unlink was killed halfway, state.json MUST already be Broken on disk!
		reloadedSt, err := store.LoadState()
		if err != nil || !reloadedSt.Broken || reloadedSt.BrokenReason != ReasonSpoolSizeExceeded {
			t.Fatalf("state after partial unlink = %+v (err=%v), want Broken=true", reloadedSt, err)
		}
		// Restarting NewSpool finishes removing the remaining .vltrep file.
		sp2, err := NewSpool(store, SpoolOptions{Now: clk.Now})
		if err != nil {
			t.Fatalf("restarted NewSpool: %v", err)
		}
		if len(sp2.Pending()) != 0 {
			t.Fatalf("restarted spool still has %d pending entries", len(sp2.Pending()))
		}
		ents, _ := os.ReadDir(store.SpoolDir())
		for _, e := range ents {
			if filepath.Ext(e.Name()) == ".vltrep" {
				t.Fatalf("leftover .vltrep file after broken-chain restart cleanup: %s", e.Name())
			}
		}
	})

	// Case 2: Live chain with a missing spool file on disk -> load() breaks the chain
	// instead of silently committing a shorter index over a live chain.
	t.Run("missing_file_on_live_chain_breaks_chain", func(t *testing.T) {
		clk := &r1Clock{t: time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC)}
		store := NewLeafStore(t.TempDir())
		sp, err := NewSpool(store, SpoolOptions{Now: clk.Now})
		if err != nil {
			t.Fatalf("NewSpool: %v", err)
		}
		cid := r1ChainID(t)
		st := ChainState{FormatVersion: 1, ChainID: cid, ChainSalt: r1ChainSalt(t), LastSeq: 1, BaseGeneration: 1, BasePaddedBytes: 16}
		r1AddObject(t, sp, cid, 0, []byte("base-payload-000"), nil, 1)
		r1AddObject(t, sp, cid, 1, []byte("seg1-payload-111"), nil, 1)
		if err := store.SaveState(st); err != nil {
			t.Fatalf("SaveState: %v", err)
		}
		if err := os.Remove(sp.ObjectPath(cid, 0)); err != nil {
			t.Fatalf("remove seq 0: %v", err)
		}
		sp2, err := NewSpool(store, SpoolOptions{Now: clk.Now})
		if err != nil {
			t.Fatalf("reload NewSpool: %v", err)
		}
		reloaded, err := store.LoadState()
		if err != nil || !reloaded.Broken || reloaded.BrokenReason != ReasonSpoolObjectMissing {
			t.Fatalf("state after missing live spool object = %+v (err=%v), want Broken (%q)", reloaded, err, ReasonSpoolObjectMissing)
		}
		if len(sp2.Pending()) != 0 {
			t.Fatalf("spool not cleaned after breaking live chain: %d pending", len(sp2.Pending()))
		}
	})
}

func TestSizeOutOfRangePausesWithNamedReason(t *testing.T) {
	ctx := context.Background()
	clk := &r1Clock{t: time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC)}
	store := NewLeafStore(t.TempDir())
	sp, err := NewSpool(store, SpoolOptions{MaxAge: 24 * time.Hour, Now: clk.Now})
	if err != nil {
		t.Fatalf("NewSpool: %v", err)
	}
	shipper := NewFakeShipper()
	cid := r1ChainID(t)
	st := ChainState{FormatVersion: 1, ChainID: cid, ChainSalt: r1ChainSalt(t), BaseGeneration: 1, BasePaddedBytes: 32}
	r1AddObject(t, sp, cid, 0, make([]byte, 32), nil, 1)
	shipper.OnIssue = func(_ IssueRequest) (IssueResponse, bool, error) {
		return IssueResponse{Code: CodeSizeOutOfRange}, true, nil
	}
	stats, err := DrainSpool(ctx, sp, shipper, &st)
	if err != nil {
		t.Fatalf("DrainSpool: %v", err)
	}
	if stats.Dropped || st.Broken || len(sp.Pending()) != 1 {
		t.Fatalf("SIZE_OUT_OF_RANGE dropped/broke chain: stats=%+v broken=%v pending=%d", stats, st.Broken, len(sp.Pending()))
	}
	if stats.LastCode != CodeSizeOutOfRange || stats.PauseReason != ReasonBaseTooLarge || stats.PauseText != ReasonBaseTooLargeText {
		t.Fatalf("SIZE_OUT_OF_RANGE pause metadata = (%q, %q, %q), want (%q, %q, %q)",
			stats.LastCode, stats.PauseReason, stats.PauseText, CodeSizeOutOfRange, ReasonBaseTooLarge, ReasonBaseTooLargeText)
	}
	// Spool age bound still applies while paused on SIZE_OUT_OF_RANGE.
	clk.Advance(24*time.Hour + time.Minute)
	stats2, err := DrainSpool(ctx, sp, shipper, &st)
	if err != nil || !stats2.Dropped || !st.Broken || stats2.DropReason != ReasonSpoolAgeExceeded {
		t.Fatalf("age bound under SIZE_OUT_OF_RANGE = (%+v, %v, broken=%v)", stats2, err, st.Broken)
	}
}

func TestConfirmedPredOnlyMovesForward(t *testing.T) {
	ctx := context.Background()
	clk := &r1Clock{t: time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC)}
	store := NewLeafStore(t.TempDir())
	sp, err := NewSpool(store, SpoolOptions{Now: clk.Now})
	if err != nil {
		t.Fatalf("NewSpool: %v", err)
	}
	shipper := NewFakeShipper()
	cid1, cid2 := r1ChainID(t), r1ChainID(t)
	b1, b2 := []byte("base-c1-bytes-01"), []byte("base-c2-bytes-02")

	st := ChainState{FormatVersion: 1, ChainID: cid1, ChainSalt: r1ChainSalt(t), BaseGeneration: 1, BasePaddedBytes: 16}
	r1AddObject(t, sp, cid1, 0, b1, nil, 1)
	if _, err := DrainSpool(ctx, sp, shipper, &st); err != nil {
		t.Fatalf("drain c1: %v", err)
	}
	st.ChainID, st.BaseGeneration = cid2, NextBaseGeneration(&st)
	if st.BaseGeneration != 2 {
		t.Fatalf("gen2 = %d, want 2", st.BaseGeneration)
	}
	r1AddObject(t, sp, cid2, 0, b2, &cid1, 2)
	if _, err := DrainSpool(ctx, sp, shipper, &st); err != nil {
		t.Fatalf("drain c2: %v", err)
	}
	if st.ConfirmedPred == nil || *st.ConfirmedPred != cid2 || st.ConfirmedPredGen != 2 {
		t.Fatalf("after C2 confirm: pred=%v gen=%d, want %s gen=2", st.ConfirmedPred, st.ConfirmedPredGen, cid2)
	}
	// Late duplicate of older C1 (gen 1) authorized via PendingSpool receives already_recorded -> ConfirmedPred MUST stay C2!
	r1AddObject(t, sp, cid1, 0, b1, nil, 1)
	st.PendingSpool = []PendingSpoolRange{{ChainID: cid1, FirstSeq: 0, LastSeq: 0}}
	stats, err := DrainSpool(ctx, sp, shipper, &st)
	if err != nil || stats.Skipped != 1 {
		t.Fatalf("late C1 drain = (%+v, %v)", stats, err)
	}
	if st.ConfirmedPred == nil || *st.ConfirmedPred != cid2 || st.ConfirmedPredGen != 2 {
		t.Fatalf("late C1 regressed ConfirmedPred to %v (gen=%d), want %s (gen=2)", st.ConfirmedPred, st.ConfirmedPredGen, cid2)
	}
	// Also across restart from state.json.
	reloaded, err := store.LoadState()
	if err != nil || reloaded.ConfirmedPred == nil || *reloaded.ConfirmedPred != cid2 || reloaded.ConfirmedPredGen != 2 {
		t.Fatalf("reloaded ConfirmedPred = %v (gen=%d, err=%v), want %s (gen=2)", reloaded.ConfirmedPred, reloaded.ConfirmedPredGen, err, cid2)
	}
	// Same-chain retry of C2 is idempotent.
	r1AddObject(t, sp, cid2, 0, b2, &cid1, 2)
	if stats, err := DrainSpool(ctx, sp, shipper, &reloaded); err != nil || stats.Skipped != 1 || *reloaded.ConfirmedPred != cid2 {
		t.Fatalf("same-chain retry C2 = (%+v, %v, pred=%v)", stats, err, reloaded.ConfirmedPred)
	}
}

func TestFakeShipperExactRepeatBeforeSuperseded(t *testing.T) {
	ctx := context.Background()
	clk := &r1Clock{t: time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC)}
	store := NewLeafStore(t.TempDir())
	sp, err := NewSpool(store, SpoolOptions{Now: clk.Now})
	if err != nil {
		t.Fatalf("NewSpool: %v", err)
	}
	shipper := NewFakeShipper()
	cid1, cid2 := r1ChainID(t), r1ChainID(t)
	b1, b2, seg1 := []byte("base-c1-bytes-01"), []byte("base-c2-bytes-02"), []byte("seg1-c2-bytes-01")

	st := ChainState{FormatVersion: 1, ChainID: cid1, ChainSalt: r1ChainSalt(t), BaseGeneration: 1, BasePaddedBytes: 16}
	r1AddObject(t, sp, cid1, 0, b1, nil, 1)
	if _, err := DrainSpool(ctx, sp, shipper, &st); err != nil {
		t.Fatalf("drain c1: %v", err)
	}
	st.ChainID, st.BaseGeneration = cid2, 2
	r1AddObject(t, sp, cid2, 0, b2, &cid1, 2)
	if _, err := DrainSpool(ctx, sp, shipper, &st); err != nil {
		t.Fatalf("drain c2: %v", err)
	}
	// Exact repeat of superseded C1 seq 0 (authorized via PendingSpool) followed by committed C2 seq 1 in spool.
	r1AddObject(t, sp, cid1, 0, b1, nil, 1)
	r1AddObject(t, sp, cid2, 1, seg1, nil, 2)
	st.LastSeq = 1
	st.PendingSpool = []PendingSpoolRange{{ChainID: cid1, FirstSeq: 0, LastSeq: 0}}
	stats, err := DrainSpool(ctx, sp, shipper, &st)
	if err != nil || stats.Dropped || st.Broken {
		t.Fatalf("exact repeat on superseded C1 failed: stats=%+v err=%v broken=%v", stats, err, st.Broken)
	}
	if stats.Skipped != 1 || stats.Recorded != 2 || len(sp.Pending()) != 0 {
		t.Fatalf("unexpected stats after exact repeat + seg1: %+v pending=%d", stats, len(sp.Pending()))
	}
	if st.ConfirmedPred == nil || *st.ConfirmedPred != cid2 || st.ConfirmedPredGen != 2 {
		t.Fatalf("ConfirmedPred changed on superseded repeat: %v (gen=%d)", st.ConfirmedPred, st.ConfirmedPredGen)
	}
	// Non-repeat (different hash) on superseded C1 still returns CHAIN_SUPERSEDED.
	bad := []byte("different-c1-byt")
	iresp, err := shipper.Issue(ctx, IssueRequest{ObjectMeta: ObjectMeta{
		ChainID: cid1, Seq: 0, Kind: "base", PaddedBytes: int64(len(bad)), SHA256: sha256.Sum256(bad), MD5: md5.Sum(bad),
	}})
	if err != nil || iresp.Code != CodeChainSuperseded {
		t.Fatalf("non-repeat on superseded chain = (%+v, %v), want CHAIN_SUPERSEDED", iresp, err)
	}
}

func TestRetryAfterHTTPStatusesAndSpoolTempPrefix(t *testing.T) {
	// HTTP status mapping table test.
	cases := []struct {
		code ResponseCode
		want int
	}{
		{CodeOK, HTTPStatusOK},
		{CodeChainSuperseded, HTTPStatusChainSuperseded},
		{CodeSequenceConflict, HTTPStatusSequenceConflict},
		{CodeCredentialRevoked, HTTPStatusCredentialRevoked},
		{CodeSizeOutOfRange, HTTPStatusSizeOutOfRange},
		{CodeNotEntitled, HTTPStatusNotEntitled},
		{CodeRateLimited, HTTPStatusRateLimited},
		{CodeMaintenance, HTTPStatusMaintenance},
		{ResponseCode("UNKNOWN"), 0},
	}
	wantCodeHTTP := map[ResponseCode]int{
		CodeOK: 200, CodeChainSuperseded: 409, CodeSequenceConflict: 409,
		CodeCredentialRevoked: 401, CodeSizeOutOfRange: 413, CodeNotEntitled: 403,
		CodeRateLimited: 429, CodeMaintenance: 503, ResponseCode("UNKNOWN"): 0,
	}
	for _, tc := range cases {
		if got := tc.code.HTTPStatus(); got != tc.want || got != wantCodeHTTP[tc.code] {
			t.Fatalf("ResponseCode(%q).HTTPStatus() = %d, want %d", tc.code, got, wantCodeHTTP[tc.code])
		}
	}

	// RetryAfter carried onto ShipStats on RATE_LIMITED.
	ctx := context.Background()
	clk := &r1Clock{t: time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC)}
	store := NewLeafStore(t.TempDir())
	sp, err := NewSpool(store, SpoolOptions{Now: clk.Now})
	if err != nil {
		t.Fatalf("NewSpool: %v", err)
	}
	shipper := NewFakeShipper()
	cid := r1ChainID(t)
	st := ChainState{FormatVersion: 1, ChainID: cid, ChainSalt: r1ChainSalt(t), BaseGeneration: 1, BasePaddedBytes: 16}
	r1AddObject(t, sp, cid, 0, []byte("base-n1-payload!"), nil, 1)
	shipper.OnIssue = func(_ IssueRequest) (IssueResponse, bool, error) {
		return IssueResponse{Code: CodeRateLimited, RetryAfter: 45 * time.Second}, true, nil
	}
	stats, err := DrainSpool(ctx, sp, shipper, &st)
	if err != nil || stats.LastCode != CodeRateLimited || stats.RetryAfter != 45*time.Second {
		t.Fatalf("RetryAfter = (%+v, %v), want RetryAfter=45s", stats, err)
	}

	// Leftover .vltrep-partial-* spool index temp cleaned by RemoveStaleTempsRoot.
	stale := filepath.Join(store.SpoolDir(), ".vltrep-partial-deadbeef")
	if err := os.WriteFile(stale, []byte("partial"), 0o600); err != nil {
		t.Fatalf("write stale temp: %v", err)
	}
	repRoot, spoolRoot, workRoot, err := store.openValidatedRoots(false)
	if err != nil {
		t.Fatalf("openValidatedRoots: %v", err)
	}
	defer func() { _ = workRoot.Close(); _ = spoolRoot.Close(); _ = repRoot.Close() }()
	if err := replica.RemoveStaleTempsRoot(spoolRoot); err != nil {
		t.Fatalf("RemoveStaleTempsRoot: %v", err)
	}
	if _, err := os.Stat(stale); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("stale .vltrep-partial temp was not cleaned: %v", err)
	}
}
