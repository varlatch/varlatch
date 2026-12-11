// SPDX-License-Identifier: Apache-2.0

package replica

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"
	"unsafe"

	"github.com/varlatch/varlatch/go/lib/backup"
)

type stubInspector struct {
	fn func(dbPath string) (TipState, error)
}

func (s stubInspector) InspectTip(dbPath string) (TipState, error) { return s.fn(dbPath) }

func matchSnapInspector(s chainSnapshot) TipInspector {
	return stubInspector{fn: func(string) (TipState, error) {
		return TipState{AuditPosition: s.audit, Idle: true, RequiredKeyVersions: s.keyVers}, nil
	}}
}

type chainSnapshot struct {
	seq      uint64
	wire     []byte
	sha      Digest
	dbBytes  []byte
	root     Digest
	audit    AuditPosition
	keyVers  []int
	cfgJSON  []byte
	pagesCnt uint32
}

type builtChain struct {
	bek      backup.BEK
	ck       *ChainKey
	salt     [16]byte
	cid      ChainID
	instID   string
	pageSize int
	snaps    []chainSnapshot // index == seq (0 is base)
}

func makeChainPage(seed string, pgno uint32, pageSize int) []byte {
	out := make([]byte, pageSize)
	for off := 0; off < pageSize; off += 32 {
		h := sha256.New()
		h.Write([]byte("rebuild-page:" + seed))
		var b [8]byte
		binary.BigEndian.PutUint32(b[0:4], pgno)
		binary.BigEndian.PutUint32(b[4:8], uint32(off))
		h.Write(b[:])
		copy(out[off:off+32], h.Sum(nil))
	}
	return out
}

func applyPagesToSlice(cur []byte, pageSize int, newCount uint32, pages []PageImage) []byte {
	want := int(newCount) * pageSize
	out := make([]byte, want)
	copy(out, cur[:min(len(cur), want)])
	for _, p := range pages {
		off := int(p.Pgno-1) * pageSize
		copy(out[off:off+pageSize], p.Data)
	}
	return out
}

func buildTestChainWithOpts(t *testing.T, label string, pageSize, basePages int, failedChainID *ChainID) *builtChain {
	t.Helper()
	kMat := seedBytes32("rebuild-bek-" + label)
	bek, err := backup.KeyBEK(kMat[:])
	if err != nil {
		t.Fatal(err)
	}
	salt := seedBytes16("rebuild-salt-" + label)
	ck, err := DeriveChainKey(bek, salt)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ck.Clear() })
	cid := ChainID(seedBytes16("rebuild-cid-" + label))
	instID := "inst_rebuild_01"

	rawDB := make([]byte, basePages*pageSize)
	leaves := make([]Digest, basePages)
	for i := range basePages {
		pg := makeChainPage(label+"-base", uint32(i+1), pageSize)
		copy(rawDB[i*pageSize:(i+1)*pageSize], pg)
		leaves[i] = LeafHash(pg)
	}
	tree, err := NewTree(pageSize, max(basePages, 1), leaves)
	if err != nil {
		t.Fatal(err)
	}
	dbPath := filepath.Join(t.TempDir(), "base.db")
	if err := os.WriteFile(dbPath, rawDB, 0o600); err != nil {
		t.Fatal(err)
	}
	cfg1 := []byte(`{"formatVersion":1,"gen":1}`)
	baseAudit := AuditPosition{EventOrder: 10, EventID: "evt_00010"}
	if basePages == 0 {
		baseAudit = AuditPosition{EventOrder: 0, EventID: ""}
	}
	baseMan := BaseManifest{
		InstallationID:      instID,
		ChainID:             cid,
		HostTime:            "2026-12-07T00:00:00Z",
		Release:             Release{Version: "0.51.0", APIMajor: 1, DatabaseSchema: 12},
		PageSize:            pageSize,
		PageCount:           uint32(basePages),
		RequiredKeyVersions: []int{1},
		AuditPosition:       baseAudit,
		StateDigest:         tree.Root(),
		FailedChainID:       cloneChainIDPtr(failedChainID),
	}
	baseOut := filepath.Join(t.TempDir(), "b.vltrep")
	st, err := SealBase(baseOut, dbPath, cfg1, baseMan, ck, salt, SealBaseOptions{})
	if err != nil {
		t.Fatalf("SealBase: %v", err)
	}
	baseWire, err := os.ReadFile(baseOut)
	if err != nil {
		t.Fatal(err)
	}
	return &builtChain{
		bek: bek, ck: ck, salt: salt, cid: cid, instID: instID, pageSize: pageSize,
		snaps: []chainSnapshot{{
			seq: 0, wire: baseWire, sha: st.SHA256, dbBytes: rawDB, root: tree.Root(),
			audit: baseAudit, keyVers: []int{1}, cfgJSON: cfg1, pagesCnt: uint32(basePages),
		}},
	}
}

func buildTestChain(t *testing.T, label string, basePages int) *builtChain {
	return buildTestChainWithOpts(t, label, 4096, basePages, nil)
}

func (bc *builtChain) appendSegment(t *testing.T, commits int, newCount uint32, pages []PageImage, cfgJSON []byte, keyVers []int, audit AuditPosition) chainSnapshot {
	t.Helper()
	prev := bc.snaps[len(bc.snaps)-1]
	seq := prev.seq + 1
	nextDB := applyPagesToSlice(prev.dbBytes, bc.pageSize, newCount, pages)
	leaves := make([]Digest, int(newCount))
	for i := range int(newCount) {
		leaves[i] = LeafHash(nextDB[i*bc.pageSize : (i+1)*bc.pageSize])
	}
	tree, err := NewTree(bc.pageSize, max(int(newCount), 1), leaves)
	if err != nil {
		t.Fatal(err)
	}
	root := tree.Root()
	man := SegmentManifest{
		InstallationID:      bc.instID,
		ChainID:             bc.cid,
		Seq:                 seq,
		PrevSHA256:          prev.sha,
		HostTime:            "2026-12-07T00:01:00Z",
		Commits:             commits,
		PageCount:           newCount,
		ChangedPages:        len(pages),
		RequiredKeyVersions: keyVers,
		AuditPosition:       audit,
		StateDigest:         root,
	}
	wire, st, err := SealSegmentBytes(pages, bc.pageSize, cfgJSON, man, bc.ck)
	if err != nil {
		t.Fatalf("SealSegmentBytes(seq=%d): %v", seq, err)
	}
	effCfg := prev.cfgJSON
	if len(cfgJSON) > 0 {
		effCfg = cfgJSON
	}
	snap := chainSnapshot{
		seq: seq, wire: wire, sha: st.SHA256, dbBytes: nextDB, root: root,
		audit: audit, keyVers: keyVers, cfgJSON: effCfg, pagesCnt: newCount,
	}
	bc.snaps = append(bc.snaps, snap)
	return snap
}

func (bc *builtChain) writeToDir(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "b.vltrep"), bc.snaps[0].wire, 0o600); err != nil {
		t.Fatal(err)
	}
	for _, s := range bc.snaps[1:] {
		p := filepath.Join(dir, segFileName(s.seq))
		if err := os.WriteFile(p, s.wire, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func (bc *builtChain) memSource() *MemoryObjectSource {
	segs := make(map[uint64][]byte, len(bc.snaps)-1)
	for _, s := range bc.snaps[1:] {
		segs[s.seq] = s.wire
	}
	return &MemoryObjectSource{BaseBytes: bc.snaps[0].wire, Segments: segs}
}

func segFileName(seq uint64) string { return filepath.Base(filepath.Join("/", padSeq(seq)+".vltrep")) }

func padSeq(seq uint64) string {
	b := []byte("0000000000")
	for i := 9; i >= 0; i-- {
		b[i] = byte('0' + seq%10)
		seq /= 10
	}
	return string(b)
}

func buildFiveSegChain(t *testing.T, label string) *builtChain {
	t.Helper()
	bc := buildTestChain(t, label, 4)
	bc.appendSegment(t, 2, 5, []PageImage{
		{Pgno: 2, Data: makeChainPage(label+"-s1", 2, bc.pageSize)},
		{Pgno: 5, Data: makeChainPage(label+"-s1", 5, bc.pageSize)},
	}, nil, []int{1}, AuditPosition{EventOrder: 12, EventID: "evt_00012"})
	bc.appendSegment(t, 0, 5, nil, nil, []int{1}, AuditPosition{EventOrder: 12, EventID: "evt_00012"})
	bc.appendSegment(t, 3, 12, []PageImage{
		{Pgno: 7, Data: makeChainPage(label+"-s3", 7, bc.pageSize)},
		{Pgno: 11, Data: makeChainPage(label+"-s3", 11, bc.pageSize)},
	}, []byte(`{"formatVersion":1,"gen":2}`), []int{2, 1}, AuditPosition{EventOrder: 15, EventID: "evt_00015"})
	bc.appendSegment(t, 1, 3, []PageImage{
		{Pgno: 1, Data: makeChainPage(label+"-s4", 1, bc.pageSize)},
	}, nil, []int{2, 1}, AuditPosition{EventOrder: 16, EventID: "evt_00016"})
	bc.appendSegment(t, 1, 3, []PageImage{
		{Pgno: 2, Data: makeChainPage(label+"-s5", 2, bc.pageSize)},
	}, nil, []int{2, 1}, AuditPosition{EventOrder: 17, EventID: "evt_00017"})
	return bc
}

func TestRebuildChainHappyPathsAndSparseGrowthShrink(t *testing.T) {
	bc := buildFiveSegChain(t, "happy")
	chainDir := bc.writeToDir(t)

	t.Run("dir-source-full-chain-with-inspector", func(t *testing.T) {
		src, err := NewDirObjectSource(chainDir)
		if err != nil {
			t.Fatal(err)
		}
		scratch := t.TempDir()
		outDB := filepath.Join(t.TempDir(), "rebuilt.db")
		wantTip := bc.snaps[5]
		inspected := false
		res, err := RebuildChain(src, bc.bek, outDB, scratch, RebuildOptions{
			Inspector: stubInspector{fn: func(dbPath string) (TipState, error) {
				inspected = true
				got, rerr := os.ReadFile(dbPath)
				if rerr != nil || !bytes.Equal(got, wantTip.dbBytes) {
					t.Errorf("inspector saw unexpected DB bytes (err=%v len=%d)", rerr, len(got))
				}
				return TipState{AuditPosition: wantTip.audit, Idle: true, RequiredKeyVersions: []int{1, 2}}, nil
			}},
		})
		if err != nil {
			t.Fatalf("RebuildChain: %v", err)
		}
		if !inspected || res.Stopped != nil || res.Tip.LastSeq != 5 || res.Tip.StateDigest != wantTip.root {
			t.Fatalf("unexpected result: %+v inspected=%v", res, inspected)
		}
		if res.Tip.WireSHA256 != wantTip.sha {
			t.Fatalf("Tip.WireSHA256 = %s, want %s", res.Tip.WireSHA256, wantTip.sha)
		}
		if res.Tip.RestoreID != RestoreID(bc.cid, 5) || string(res.Tip.ConfigJSON) != string(wantTip.cfgJSON) {
			t.Fatalf("tip metadata mismatch: %+v", res.Tip)
		}
		gotDB, err := os.ReadFile(outDB)
		if err != nil || !bytes.Equal(gotDB, wantTip.dbBytes) {
			t.Fatalf("outDB differs from expected seq 5 DB (err=%v)", err)
		}
		assertDirEmpty(t, scratch)
	})

	for _, stopSeq := range []uint64{0, 3} {
		t.Run("maxSeq-"+padSeq(stopSeq), func(t *testing.T) {
			scratch := t.TempDir()
			outDB := filepath.Join(t.TempDir(), "at.db")
			want := bc.snaps[stopSeq]
			res, err := RebuildChain(bc.memSource(), backup.BEK{}, outDB, scratch, RebuildOptions{
				ChainKey:  bc.ck,
				MaxSeq:    &stopSeq,
				Inspector: matchSnapInspector(want),
			})
			if err != nil {
				t.Fatalf("RebuildChain(MaxSeq=%d): %v", stopSeq, err)
			}
			if res.Stopped != nil || res.Tip.LastSeq != stopSeq || res.Tip.PageCount != want.pagesCnt || res.Tip.WireSHA256 != want.sha {
				t.Fatalf("unexpected tip at MaxSeq=%d: %+v", stopSeq, res)
			}
			got, _ := os.ReadFile(outDB)
			if !bytes.Equal(got, want.dbBytes) {
				t.Fatalf("outDB at MaxSeq=%d differs from snapshot", stopSeq)
			}
			assertDirEmpty(t, scratch)
		})
	}

	t.Run("empty-base-grow-and-shrink-to-zero", func(t *testing.T) {
		ebc := buildTestChain(t, "empty-grow-shrink", 0)
		ebc.appendSegment(t, 1, 5, []PageImage{
			{Pgno: 3, Data: makeChainPage("empty-s1", 3, ebc.pageSize)},
		}, nil, []int{1}, AuditPosition{EventOrder: 1, EventID: "evt_00001"})
		ebc.appendSegment(t, 1, 0, nil, nil, []int{1}, AuditPosition{EventOrder: 2, EventID: "evt_00002"})
		scratch := t.TempDir()
		outDB := filepath.Join(t.TempDir(), "zero.db")
		// Empty DB still requires a TipInspector.
		if _, err := RebuildChain(ebc.memSource(), backup.BEK{}, outDB, scratch, RebuildOptions{ChainKey: ebc.ck}); !errors.Is(err, ErrFormat) {
			t.Fatalf("empty DB without inspector: got %v, want ErrFormat", err)
		}
		if _, err := os.Stat(outDB); !os.IsNotExist(err) {
			t.Fatalf("empty DB published without inspector")
		}
		res, err := RebuildChain(ebc.memSource(), backup.BEK{}, outDB, scratch, RebuildOptions{
			ChainKey:  ebc.ck,
			Inspector: matchSnapInspector(ebc.snaps[2]),
		})
		if err != nil {
			t.Fatalf("RebuildChain(0->5->0): %v", err)
		}
		if res.Tip.LastSeq != 2 || res.Tip.PageCount != 0 || res.Tip.StateDigest != emptyTreeRoot || res.Tip.WireSHA256 != ebc.snaps[2].sha {
			t.Fatalf("unexpected 0->5->0 tip: %+v", res.Tip)
		}
		got, err := os.ReadFile(outDB)
		if err != nil || len(got) != 0 {
			t.Fatalf("expected 0-byte outDB, got len=%d err=%v", len(got), err)
		}
		assertDirEmpty(t, scratch)
	})
}

func TestRebuilderRefusesEveryCheckAndEnforcesPrefixRule(t *testing.T) {
	bc := buildFiveSegChain(t, "checks")

	t.Run("check1-base-corrupt", func(t *testing.T) {
		badBase := bytes.Clone(bc.snaps[0].wire)
		badBase[BaseHeaderSize+32] ^= 0x01
		src := &MemoryObjectSource{BaseBytes: badBase}
		scratch, outDB := t.TempDir(), filepath.Join(t.TempDir(), "out.db")
		if _, err := RebuildChain(src, backup.BEK{}, outDB, scratch, RebuildOptions{
			ChainKey:  bc.ck,
			Inspector: matchSnapInspector(bc.snaps[0]),
		}); !errors.Is(err, ErrIntegrity) {
			t.Fatalf("corrupt base: got %v, want ErrIntegrity", err)
		}
		if _, err := os.Stat(outDB); !os.IsNotExist(err) {
			t.Fatalf("corrupt base created outDB")
		}
		assertDirEmpty(t, scratch)
	})

	t.Run("check6-base-wrong-digest", func(t *testing.T) {
		badMan := BaseManifest{
			InstallationID:      bc.instID,
			ChainID:             bc.cid,
			HostTime:            "2026-12-07T00:00:00Z",
			Release:             Release{Version: "0.51.0", APIMajor: 1, DatabaseSchema: 12},
			PageSize:            bc.pageSize,
			PageCount:           1,
			RequiredKeyVersions: []int{1},
			AuditPosition:       AuditPosition{EventOrder: 1, EventID: "evt_00001"},
			StateDigest:         Digest(seedBytes32("wrong-base-root")),
		}
		manBytes, _ := MarshalBaseManifest(badMan)
		zBytes := compressZstdWithFCS(t, make([]byte, bc.pageSize))
		badPath := sealCraftedBase(t, bc.ck, bc.cid, bc.salt, buildPlainFrame(manBytes, []byte(`{"a":1}`), zBytes, nil))
		badWire, _ := os.ReadFile(badPath)
		scratch, outDB := t.TempDir(), filepath.Join(t.TempDir(), "out.db")
		disable := false
		rb, err := NewRebuilder(backup.BEK{}, outDB, scratch, RebuildOptions{
			ChainKey:             bc.ck,
			Inspector:            matchSnapInspector(bc.snaps[0]),
			VerifyDiskOnFinalize: &disable,
		})
		if err != nil {
			t.Fatal(err)
		}
		defer rb.Close()
		if _, err := rb.ApplyBase(bytes.NewReader(badWire), int64(len(badWire))); !errors.Is(err, ErrDigestMismatch) {
			t.Fatalf("ApplyBase wrong digest: got %v, want ErrDigestMismatch", err)
		}
		if _, err := os.Stat(outDB); !os.IsNotExist(err) {
			t.Fatalf("bad-digest base created outDB")
		}
		assertDirEmpty(t, scratch)
	})

	makeSeg3 := func(t *testing.T, cid ChainID, instID string, seq uint64, prev Digest, commits int, pageCount uint32, pages []PageImage, state Digest) []byte {
		t.Helper()
		man := SegmentManifest{
			InstallationID:      instID,
			ChainID:             cid,
			Seq:                 seq,
			PrevSHA256:          prev,
			HostTime:            "2026-12-07T00:05:00Z",
			Commits:             commits,
			PageCount:           pageCount,
			ChangedPages:        len(pages),
			RequiredKeyVersions: []int{1},
			AuditPosition:       AuditPosition{EventOrder: 20, EventID: "evt_00020"},
			StateDigest:         state,
		}
		wire, _, err := SealSegmentBytes(pages, bc.pageSize, nil, man, bc.ck)
		if err != nil {
			t.Fatalf("SealSegmentBytes: %v", err)
		}
		return wire
	}

	otherCID := ChainID(seedBytes16("spliced-other-chain"))
	p1 := PageImage{Pgno: 1, Data: makeChainPage("bad-s3", 1, bc.pageSize)}
	corruptSeg3 := bytes.Clone(bc.snaps[3].wire)
	corruptSeg3[SegmentHeaderSize+20] ^= 0x01

	segCases := []struct {
		name    string
		seg3    []byte
		wantErr error
	}{
		{"check1-byte-flipped", corruptSeg3, ErrIntegrity},
		{"check2-spliced-chainId", makeSeg3(t, otherCID, bc.instID, 3, bc.snaps[2].sha, 1, 5, []PageImage{p1}, bc.snaps[2].root), ErrChainMismatch},
		{"check2-wrong-installationId", makeSeg3(t, bc.cid, "inst_other_99", 3, bc.snaps[2].sha, 1, 5, []PageImage{p1}, bc.snaps[2].root), ErrInstallationMismatch},
		{"check3-reordered-gap-seq4", bc.snaps[4].wire, ErrSequenceOrder},
		{"check3-replayed-seq2", bc.snaps[2].wire, ErrSequenceOrder},
		{"check4-wrong-prevSha256", makeSeg3(t, bc.cid, bc.instID, 3, Digest(seedBytes32("swapped-prev")), 1, 5, []PageImage{p1}, bc.snaps[2].root), ErrPrevHashMismatch},
		{"check5-heartbeat-pagecount-changed", makeSeg3(t, bc.cid, bc.instID, 3, bc.snaps[2].sha, 0, 6, nil, bc.snaps[2].root), ErrPageCountMismatch},
		{"check6-wrong-stateDigest", makeSeg3(t, bc.cid, bc.instID, 3, bc.snaps[2].sha, 1, 5, []PageImage{p1}, Digest(seedBytes32("wrong-seg-root"))), ErrDigestMismatch},
	}

	for _, tc := range segCases {
		t.Run("prefix/"+tc.name, func(t *testing.T) {
			scratch := t.TempDir()
			outDB := filepath.Join(t.TempDir(), "prefix.db")
			rb, err := NewRebuilder(backup.BEK{}, outDB, scratch, RebuildOptions{
				ChainKey:  bc.ck,
				Inspector: matchSnapInspector(bc.snaps[2]),
			})
			if err != nil {
				t.Fatal(err)
			}
			defer rb.Close()
			if _, err := rb.ApplyBase(bytes.NewReader(bc.snaps[0].wire), int64(len(bc.snaps[0].wire))); err != nil {
				t.Fatal(err)
			}
			if _, err := rb.ApplySegment(bc.snaps[1].wire); err != nil {
				t.Fatal(err)
			}
			if _, err := rb.ApplySegment(bc.snaps[2].wire); err != nil {
				t.Fatal(err)
			}
			if _, err := rb.ApplySegment(tc.seg3); !errors.Is(err, tc.wantErr) {
				t.Fatalf("%s: ApplySegment(seg3) = %v, want %v", tc.name, err, tc.wantErr)
			}
			if _, err := rb.ApplySegment(bc.snaps[4].wire); !errors.Is(err, ErrChainStopped) {
				t.Fatalf("%s: ApplySegment(seg4) = %v, want ErrChainStopped", tc.name, err)
			}
			if _, err := rb.ApplySegment(bc.snaps[5].wire); !errors.Is(err, ErrChainStopped) {
				t.Fatalf("%s: ApplySegment(seg5) = %v, want ErrChainStopped", tc.name, err)
			}
			if rb.tree.Root() != bc.snaps[2].root {
				t.Fatalf("%s: tree mutated after failed seg3", tc.name)
			}
			res, err := rb.Finalize()
			if err != nil {
				t.Fatalf("%s: Finalize: %v", tc.name, err)
			}
			if res.Stopped == nil || res.Stopped.Seq != 3 || !errors.Is(res.Stopped.Err, tc.wantErr) {
				t.Fatalf("%s: Stopped = %+v, want seq=3 err=%v", tc.name, res.Stopped, tc.wantErr)
			}
			if res.Tip.LastSeq != 2 || res.Tip.StateDigest != bc.snaps[2].root || res.Tip.WireSHA256 != bc.snaps[2].sha {
				t.Fatalf("%s: Tip = %+v, want seq=2", tc.name, res.Tip)
			}
			got, _ := os.ReadFile(outDB)
			if !bytes.Equal(got, bc.snaps[2].dbBytes) {
				t.Fatalf("%s: outDB not byte-identical to seg 2", tc.name)
			}
		})
	}

	t.Run("dir-source-missing-gap", func(t *testing.T) {
		dir := bc.writeToDir(t)
		if err := os.Remove(filepath.Join(dir, "0000000002.vltrep")); err != nil {
			t.Fatal(err)
		}
		src, err := NewDirObjectSource(dir)
		if err != nil {
			t.Fatal(err)
		}
		scratch, outDB := t.TempDir(), filepath.Join(t.TempDir(), "gap.db")
		res, err := RebuildChain(src, backup.BEK{}, outDB, scratch, RebuildOptions{
			ChainKey:  bc.ck,
			Inspector: matchSnapInspector(bc.snaps[1]),
		})
		if err != nil {
			t.Fatalf("RebuildChain(gap): %v", err)
		}
		if res.Stopped == nil || res.Stopped.Seq != 2 || !errors.Is(res.Stopped.Err, ErrSequenceOrder) || res.Tip.LastSeq != 1 {
			t.Fatalf("gap result mismatch: %+v", res)
		}
		got, _ := os.ReadFile(outDB)
		if !bytes.Equal(got, bc.snaps[1].dbBytes) {
			t.Fatalf("gap outDB differs from seg 1")
		}
	})

	for _, tc := range []struct {
		name    string
		state   TipState
		wantErr error
	}{
		{"check7-not-idle", TipState{AuditPosition: bc.snaps[0].audit, Idle: false, RequiredKeyVersions: []int{1}}, ErrNotIdle},
		{"check7-wrong-audit-order", TipState{AuditPosition: AuditPosition{EventOrder: 99, EventID: "evt_00010"}, Idle: true, RequiredKeyVersions: []int{1}}, ErrAuditPositionMismatch},
		{"check7-wrong-audit-id", TipState{AuditPosition: AuditPosition{EventOrder: 10, EventID: "evt_wrong"}, Idle: true, RequiredKeyVersions: []int{1}}, ErrAuditPositionMismatch},
		{"check7-wrong-key-versions", TipState{AuditPosition: bc.snaps[0].audit, Idle: true, RequiredKeyVersions: []int{1, 2}}, ErrKeyVersionsMismatch},
	} {
		t.Run(tc.name, func(t *testing.T) {
			scratch, outDB := t.TempDir(), filepath.Join(t.TempDir(), "out.db")
			var zero uint64
			_, err := RebuildChain(bc.memSource(), backup.BEK{}, outDB, scratch, RebuildOptions{
				ChainKey:  bc.ck,
				MaxSeq:    &zero,
				Inspector: stubInspector{fn: func(string) (TipState, error) { return tc.state, nil }},
			})
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("%s: got %v, want %v", tc.name, err, tc.wantErr)
			}
			if _, err := os.Stat(outDB); !os.IsNotExist(err) {
				t.Fatalf("%s published outDB despite Check 7 failure", tc.name)
			}
			assertDirEmpty(t, scratch)
		})
	}
}

// Nil TipInspector cannot publish via RebuildChain or Rebuilder.Finalize.
func TestRebuilderRequiresTipInspector(t *testing.T) {
	bc := buildTestChain(t, "nil-inspector", 2)

	t.Run("RebuildChain-nil-inspector", func(t *testing.T) {
		scratch, outDB := t.TempDir(), filepath.Join(t.TempDir(), "out.db")
		if _, err := RebuildChain(bc.memSource(), backup.BEK{}, outDB, scratch, RebuildOptions{ChainKey: bc.ck}); !errors.Is(err, ErrFormat) {
			t.Fatalf("RebuildChain(nil Inspector): got %v, want ErrFormat", err)
		}
		if _, err := os.Stat(outDB); !os.IsNotExist(err) {
			t.Fatalf("RebuildChain published outDB with nil Inspector")
		}
		assertDirEmpty(t, scratch)
	})

	t.Run("Finalize-nil-inspector", func(t *testing.T) {
		scratch, outDB := t.TempDir(), filepath.Join(t.TempDir(), "out.db")
		rb, err := NewRebuilder(backup.BEK{}, outDB, scratch, RebuildOptions{ChainKey: bc.ck})
		if err != nil {
			t.Fatal(err)
		}
		defer rb.Close()
		if _, err := rb.ApplyBase(bytes.NewReader(bc.snaps[0].wire), int64(len(bc.snaps[0].wire))); err != nil {
			t.Fatal(err)
		}
		if _, err := rb.Finalize(); !errors.Is(err, ErrFormat) {
			t.Fatalf("Finalize(nil Inspector): got %v, want ErrFormat", err)
		}
		if _, err := os.Stat(outDB); !os.IsNotExist(err) {
			t.Fatalf("Finalize published outDB with nil Inspector")
		}
	})
}

// An inspector that alters the working DB and returns matching metadata is refused.
func TestFinalizeRefusesMutatingInspector(t *testing.T) {
	bc := buildTestChain(t, "mutating-inspector", 2)
	want := bc.snaps[0]

	t.Run("verifyDisk-true-catches-in-place-byte-flip-with-preserved-mtime", func(t *testing.T) {
		scratch, outDB := t.TempDir(), filepath.Join(t.TempDir(), "out.db")
		var zero uint64
		_, err := RebuildChain(bc.memSource(), backup.BEK{}, outDB, scratch, RebuildOptions{
			ChainKey: bc.ck,
			MaxSeq:   &zero,
			Inspector: stubInspector{fn: func(dbPath string) (TipState, error) {
				fi, err := os.Stat(dbPath)
				if err != nil {
					return TipState{}, err
				}
				f, err := os.OpenFile(dbPath, os.O_RDWR, 0)
				if err != nil {
					return TipState{}, err
				}
				var b [1]byte
				_, _ = f.ReadAt(b[:], 17)
				b[0] ^= 0x01
				_, _ = f.WriteAt(b[:], 17)
				_ = f.Close()
				// Even restoring mtime cannot hide the modification from the post-Inspect re-read.
				_ = os.Chtimes(dbPath, fi.ModTime(), fi.ModTime())
				return TipState{AuditPosition: want.audit, Idle: true, RequiredKeyVersions: want.keyVers}, nil
			}},
		})
		if !errors.Is(err, ErrDigestMismatch) {
			t.Fatalf("mutating inspector (verifyDisk=true): got %v, want ErrDigestMismatch", err)
		}
		if _, err := os.Stat(outDB); !os.IsNotExist(err) {
			t.Fatalf("mutated DB was published")
		}
		assertDirEmpty(t, scratch)
	})

	t.Run("verifyDisk-false-catches-mtime-and-size-change", func(t *testing.T) {
		disable := false
		for _, mode := range []string{"mtime", "size", "replace"} {
			t.Run(mode, func(t *testing.T) {
				if mode == "replace" && runtime.GOOS == "windows" {
					t.Skip("replaces an open file, as Unix allows")
				}
				scratch, outDB := t.TempDir(), filepath.Join(t.TempDir(), "out.db")
				var zero uint64
				_, err := RebuildChain(bc.memSource(), backup.BEK{}, outDB, scratch, RebuildOptions{
					ChainKey:             bc.ck,
					MaxSeq:               &zero,
					VerifyDiskOnFinalize: &disable,
					Inspector: stubInspector{fn: func(dbPath string) (TipState, error) {
						fi, err := os.Stat(dbPath)
						if err != nil {
							return TipState{}, err
						}
						switch mode {
						case "mtime":
							f, _ := os.OpenFile(dbPath, os.O_RDWR, 0)
							_, _ = f.WriteAt([]byte{0xff}, 0)
							_ = f.Close()
							next := fi.ModTime().Add(2 * time.Second)
							_ = os.Chtimes(dbPath, next, next)
						case "size":
							f, _ := os.OpenFile(dbPath, os.O_WRONLY|os.O_APPEND, 0)
							_, _ = f.Write([]byte("x"))
							_ = f.Close()
						case "replace":
							_ = os.Remove(dbPath)
							_ = os.WriteFile(dbPath, make([]byte, fi.Size()), 0o600)
							_ = os.Chtimes(dbPath, fi.ModTime(), fi.ModTime())
						}
						return TipState{AuditPosition: want.audit, Idle: true, RequiredKeyVersions: want.keyVers}, nil
					}},
				})
				if err == nil {
					t.Fatalf("mode %s: expected error, got nil", mode)
				}
				if _, err := os.Stat(outDB); !os.IsNotExist(err) {
					t.Fatalf("mode %s: mutated DB was published", mode)
				}
				assertDirEmpty(t, scratch)
			})
		}
	})
}

// Cross-filesystem staging copy is verified before linking and removed on mismatch.
func TestCrossFSPublicationVerifiesStagedCopy(t *testing.T) {
	bc := buildTestChain(t, "cross-fs", 3)
	want := bc.snaps[0]

	origLink := linkFile
	origStage := testAfterCrossFSStage
	t.Cleanup(func() {
		linkFile = origLink
		testAfterCrossFSStage = origStage
	})
	linkFile = func(string, string) error { return errors.New("simulated EXDEV") }

	t.Run("happy-cross-fs-verified-publish", func(t *testing.T) {
		testAfterCrossFSStage = nil
		scratch := t.TempDir()
		outDir := t.TempDir()
		outDB := filepath.Join(outDir, "rebuilt.db")
		res, err := RebuildChain(bc.memSource(), backup.BEK{}, outDB, scratch, RebuildOptions{
			ChainKey:  bc.ck,
			Inspector: matchSnapInspector(want),
		})
		if err != nil {
			t.Fatalf("cross-FS RebuildChain: %v", err)
		}
		if res.Tip.StateDigest != want.root {
			t.Fatalf("unexpected tip: %+v", res.Tip)
		}
		got, err := os.ReadFile(outDB)
		if err != nil || !bytes.Equal(got, want.dbBytes) {
			t.Fatalf("cross-FS published bytes mismatch (err=%v)", err)
		}
		entries, _ := os.ReadDir(outDir)
		if len(entries) != 1 || entries[0].Name() != "rebuilt.db" {
			t.Fatalf("unexpected leftover files in outDir: %v", entries)
		}
		assertDirEmpty(t, scratch)
	})

	t.Run("corrupted-staged-copy-refused-and-removed", func(t *testing.T) {
		var stagedSeen string
		testAfterCrossFSStage = func(stagedPath string) {
			stagedSeen = stagedPath
			f, err := os.OpenFile(stagedPath, os.O_RDWR, 0)
			if err != nil {
				return
			}
			var b [1]byte
			_, _ = f.ReadAt(b[:], 9)
			b[0] ^= 0xff
			_, _ = f.WriteAt(b[:], 9)
			_ = f.Close()
		}
		scratch := t.TempDir()
		outDir := t.TempDir()
		outDB := filepath.Join(outDir, "rebuilt.db")
		_, err := RebuildChain(bc.memSource(), backup.BEK{}, outDB, scratch, RebuildOptions{
			ChainKey:  bc.ck,
			Inspector: matchSnapInspector(want),
		})
		if !errors.Is(err, ErrDigestMismatch) {
			t.Fatalf("corrupted cross-FS stage: got %v, want ErrDigestMismatch", err)
		}
		if stagedSeen == "" {
			t.Fatalf("expected cross-FS staging hook to run")
		}
		assertDirEmpty(t, outDir)
		assertDirEmpty(t, scratch)
	})
}

// MaxPages and MaxTreeBytes are enforced on the authenticated base manifest
// BEFORE any zstd check or page decompression.
func TestApplyBaseChecksLimitsBeforeDecompression(t *testing.T) {
	bc := buildTestChain(t, "base-pre-extract", 1)
	man := BaseManifest{
		InstallationID:      bc.instID,
		ChainID:             bc.cid,
		HostTime:            "2026-12-07T00:00:00Z",
		Release:             Release{Version: "0.51.0", APIMajor: 1, DatabaseSchema: 12},
		PageSize:            bc.pageSize,
		PageCount:           64,
		RequiredKeyVersions: []int{1},
		AuditPosition:       AuditPosition{EventOrder: 1, EventID: "evt_00001"},
		StateDigest:         Digest(seedBytes32("unused-root")),
	}
	manBytes, _ := MarshalBaseManifest(man)
	// Invalid zstd bytes: if extraction or checkFrame were reached, OpenBase
	// would fail with ErrCompression instead of ErrSize.
	badZstd := []byte{0xde, 0xad, 0xbe, 0xef, 0x01, 0x02, 0x03, 0x04}
	craftedPath := sealCraftedBase(t, bc.ck, bc.cid, bc.salt, buildPlainFrame(manBytes, []byte(`{"a":1}`), badZstd, nil))
	craftedWire, err := os.ReadFile(craftedPath)
	if err != nil {
		t.Fatal(err)
	}

	cases := []struct {
		name string
		opts RebuildOptions
	}{
		{"over-MaxPages", RebuildOptions{ChainKey: bc.ck, MaxPages: 16}},
		{"over-MaxTreeBytes", RebuildOptions{ChainKey: bc.ck, MaxTreeBytes: 1024}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			beforeExtractCalled := false
			tc.opts.BeforeExtract = func(int64) error {
				beforeExtractCalled = true
				return nil
			}
			scratch, outDB := t.TempDir(), filepath.Join(t.TempDir(), "out.db")
			rb, err := NewRebuilder(backup.BEK{}, outDB, scratch, tc.opts)
			if err != nil {
				t.Fatal(err)
			}
			defer rb.Close()
			if _, err := rb.ApplyBase(bytes.NewReader(craftedWire), int64(len(craftedWire))); !errors.Is(err, ErrSize) {
				t.Fatalf("%s: got %v, want ErrSize (must check before zstd)", tc.name, err)
			}
			if beforeExtractCalled {
				t.Fatalf("%s: BeforeExtract was called; limit check happened too late", tc.name)
			}
			assertDirEmpty(t, scratch)
		})
	}
}

// MaxTreeBytes refuses oversized segment growth before allocating the tree,
// stops the chain, and keeps the last good prefix publishable.
func TestRebuilderMaxTreeBytesBlocksOversizedGrowthBeforeAllocation(t *testing.T) {
	t.Run("512-byte-page-ceiling-growth-default-512MiB-budget", func(t *testing.T) {
		bc := buildTestChainWithOpts(t, "budget-512", 512, 4, nil)
		base := bc.snaps[0]
		const ceilingPages = uint32(MaxPlaintextBytes / 512) // 125,829,120 pages
		p1 := PageImage{Pgno: 1, Data: makeChainPage("huge-grow", 1, 512)}
		man := SegmentManifest{
			InstallationID:      bc.instID,
			ChainID:             bc.cid,
			Seq:                 1,
			PrevSHA256:          base.sha,
			HostTime:            "2026-12-07T00:02:00Z",
			Commits:             1,
			PageCount:           ceilingPages,
			ChangedPages:        1,
			RequiredKeyVersions: []int{1},
			AuditPosition:       AuditPosition{EventOrder: 11, EventID: "evt_00011"},
			StateDigest:         base.root,
		}
		segWire, _, err := SealSegmentBytes([]PageImage{p1}, 512, nil, man, bc.ck)
		if err != nil {
			t.Fatalf("SealSegmentBytes(ceiling): %v", err)
		}

		scratch, outDB := t.TempDir(), filepath.Join(t.TempDir(), "prefix.db")
		rb, err := NewRebuilder(backup.BEK{}, outDB, scratch, RebuildOptions{
			ChainKey:  bc.ck,
			Inspector: matchSnapInspector(base),
		})
		if err != nil {
			t.Fatal(err)
		}
		defer rb.Close()
		if _, err := rb.ApplyBase(bytes.NewReader(base.wire), int64(len(base.wire))); err != nil {
			t.Fatal(err)
		}

		var before, after runtime.MemStats
		runtime.ReadMemStats(&before)
		_, applyErr := rb.ApplySegment(segWire)
		runtime.ReadMemStats(&after)

		if !errors.Is(applyErr, ErrSize) {
			t.Fatalf("ceiling growth ApplySegment: got %v, want ErrSize", applyErr)
		}
		// Allocating 125M leaves would consume >= 4 GiB; refusing beforehand uses < 32 MiB.
		if allocDelta := after.TotalAlloc - before.TotalAlloc; allocDelta >= 32<<20 {
			t.Fatalf("ApplySegment allocated %d bytes before refusing oversized growth", allocDelta)
		}
		if rb.tree.Pages() != 4 || rb.tree.MaxPages() != 4 || rb.tree.Root() != base.root {
			t.Fatalf("live tree modified: pages=%d maxPages=%d", rb.tree.Pages(), rb.tree.MaxPages())
		}
		res, err := rb.Finalize()
		if err != nil {
			t.Fatalf("Finalize prefix after budget refusal: %v", err)
		}
		if res.Stopped == nil || res.Stopped.Seq != 1 || !errors.Is(res.Stopped.Err, ErrSize) || res.Tip.LastSeq != 0 {
			t.Fatalf("unexpected prefix result: %+v", res)
		}
		got, _ := os.ReadFile(outDB)
		if !bytes.Equal(got, base.dbBytes) {
			t.Fatalf("published prefix differs from base")
		}
	})

	t.Run("custom-small-MaxTreeBytes-stops-growth-and-keeps-prefix", func(t *testing.T) {
		bc := buildTestChain(t, "budget-small", 4)
		base := bc.snaps[0]
		p1 := PageImage{Pgno: 1, Data: makeChainPage("small-grow", 1, bc.pageSize)}
		man := SegmentManifest{
			InstallationID:      bc.instID,
			ChainID:             bc.cid,
			Seq:                 1,
			PrevSHA256:          base.sha,
			HostTime:            "2026-12-07T00:02:00Z",
			Commits:             1,
			PageCount:           256,
			ChangedPages:        1,
			RequiredKeyVersions: []int{1},
			AuditPosition:       AuditPosition{EventOrder: 11, EventID: "evt_00011"},
			StateDigest:         base.root,
		}
		segWire, _, err := SealSegmentBytes([]PageImage{p1}, bc.pageSize, nil, man, bc.ck)
		if err != nil {
			t.Fatal(err)
		}
		scratch, outDB := t.TempDir(), filepath.Join(t.TempDir(), "prefix.db")
		// Fits 4-page base (projected = 2*224 + 128 = 576 B) but refuses 256-page growth.
		rb, err := NewRebuilder(backup.BEK{}, outDB, scratch, RebuildOptions{
			ChainKey:     bc.ck,
			Inspector:    matchSnapInspector(base),
			MaxTreeBytes: 4096,
		})
		if err != nil {
			t.Fatal(err)
		}
		defer rb.Close()
		if _, err := rb.ApplyBase(bytes.NewReader(base.wire), int64(len(base.wire))); err != nil {
			t.Fatal(err)
		}
		if _, err := rb.ApplySegment(segWire); !errors.Is(err, ErrSize) {
			t.Fatalf("over-budget growth: got %v, want ErrSize", err)
		}
		if rb.tree.Pages() != 4 || rb.tree.MaxPages() != 4 {
			t.Fatalf("tree unexpectedly grown: pages=%d maxPages=%d", rb.tree.Pages(), rb.tree.MaxPages())
		}
		if res, err := rb.Finalize(); err != nil || res.Tip.LastSeq != 0 || res.Stopped == nil || !errors.Is(res.Stopped.Err, ErrSize) {
			t.Fatalf("Finalize after budget stop: (%+v, %v)", res, err)
		}
	})

	t.Run("negative-MaxTreeBytes-refused", func(t *testing.T) {
		if _, err := NewRebuilder(backup.BEK{}, filepath.Join(t.TempDir(), "a.db"), t.TempDir(), RebuildOptions{MaxTreeBytes: -1}); !errors.Is(err, ErrSize) {
			t.Fatalf("negative MaxTreeBytes: got %v, want ErrSize", err)
		}
	})
}

// Failed publish is terminal; LinkedError carries verified tip and prefix-stop metadata.
func TestFinalizeTerminalFailureAndLinkedErrorMetadata(t *testing.T) {
	bc := buildFiveSegChain(t, "s6-terminal")

	t.Run("collision-failure-is-terminal", func(t *testing.T) {
		scratch := t.TempDir()
		existing := filepath.Join(t.TempDir(), "exists.db")
		if err := os.WriteFile(existing, []byte("keep"), 0o600); err != nil {
			t.Fatal(err)
		}
		rb, err := NewRebuilder(backup.BEK{}, existing, scratch, RebuildOptions{
			ChainKey:  bc.ck,
			Inspector: matchSnapInspector(bc.snaps[0]),
		})
		if err != nil {
			t.Fatal(err)
		}
		defer rb.Close()
		if _, err := rb.ApplyBase(bytes.NewReader(bc.snaps[0].wire), int64(len(bc.snaps[0].wire))); err != nil {
			t.Fatal(err)
		}
		if _, err := rb.Finalize(); !errors.Is(err, os.ErrExist) {
			t.Fatalf("first Finalize: got %v, want os.ErrExist", err)
		}
		// Calling Finalize again must return a clear terminal error without panicking.
		if _, err := rb.Finalize(); !errors.Is(err, ErrChainStopped) || !errors.Is(err, os.ErrExist) {
			t.Fatalf("second Finalize after publish failure: got %v, want ErrChainStopped wrapping os.ErrExist", err)
		}
	})

	t.Run("LinkedError-preserves-tip-and-prefix-stop", func(t *testing.T) {
		origSync := syncDir
		t.Cleanup(func() { syncDir = origSync })
		errSync := errors.New("injected dir fsync failure")
		syncDir = func(string) error { return errSync }

		corruptSeg3 := bytes.Clone(bc.snaps[3].wire)
		corruptSeg3[SegmentHeaderSize+20] ^= 0x01
		scratch, outDB := t.TempDir(), filepath.Join(t.TempDir(), "linked.db")
		rb, err := NewRebuilder(backup.BEK{}, outDB, scratch, RebuildOptions{
			ChainKey:  bc.ck,
			Inspector: matchSnapInspector(bc.snaps[2]),
		})
		if err != nil {
			t.Fatal(err)
		}
		defer rb.Close()
		if _, err := rb.ApplyBase(bytes.NewReader(bc.snaps[0].wire), int64(len(bc.snaps[0].wire))); err != nil {
			t.Fatal(err)
		}
		if _, err := rb.ApplySegment(bc.snaps[1].wire); err != nil {
			t.Fatal(err)
		}
		if _, err := rb.ApplySegment(bc.snaps[2].wire); err != nil {
			t.Fatal(err)
		}
		if _, err := rb.ApplySegment(corruptSeg3); !errors.Is(err, ErrIntegrity) {
			t.Fatalf("corrupt seg3: got %v", err)
		}

		res, err := rb.Finalize()
		var le *LinkedError
		if !errors.As(err, &le) || !errors.Is(err, errSync) {
			t.Fatalf("Finalize(syncDir fail): got %v, want *LinkedError wrapping errSync", err)
		}
		if le.Path != outDB || le.Result == nil {
			t.Fatalf("LinkedError missing path/result: %+v", le)
		}
		for label, got := range map[string]RebuildResult{"return": res, "LinkedError.Result": *le.Result} {
			if !got.Published {
				t.Fatalf("%s expected Published=true, got false", label)
			}
			if got.Tip.LastSeq != 2 || got.Tip.WireSHA256 != bc.snaps[2].sha || got.Tip.StateDigest != bc.snaps[2].root {
				t.Fatalf("%s tip mismatch: %+v", label, got.Tip)
			}
			if got.Stopped == nil || got.Stopped.Seq != 3 || !errors.Is(got.Stopped.Err, ErrIntegrity) {
				t.Fatalf("%s stopped mismatch: %+v", label, got.Stopped)
			}
		}
		// File was actually linked on disk.
		if b, rerr := os.ReadFile(outDB); rerr != nil || !bytes.Equal(b, bc.snaps[2].dbBytes) {
			t.Fatalf("linked outDB bytes mismatch (err=%v)", rerr)
		}
		// Subsequent Finalize is terminal.
		if _, err := rb.Finalize(); !errors.Is(err, ErrChainStopped) {
			t.Fatalf("second Finalize after LinkedError: got %v, want ErrChainStopped", err)
		}
	})
}

// Unadopted OpenedBase is retained on cleanup failure for Close retry, and
// RebuildChain surfaces deferred Close errors.
func TestCleanupFailureRetentionAndRebuildChainCloseError(t *testing.T) {
	bc := buildTestChain(t, "s7-cleanup", 1)

	t.Run("ApplyBase-retains-unadopted-OpenedBase-for-Close-retry", func(t *testing.T) {
		badMan := BaseManifest{
			InstallationID:      bc.instID,
			ChainID:             bc.cid,
			HostTime:            "2026-12-07T00:00:00Z",
			Release:             Release{Version: "0.51.0", APIMajor: 1, DatabaseSchema: 12},
			PageSize:            bc.pageSize,
			PageCount:           1,
			RequiredKeyVersions: []int{1},
			AuditPosition:       AuditPosition{EventOrder: 1, EventID: "evt_00001"},
			StateDigest:         Digest(seedBytes32("wrong-s7-root")),
		}
		manBytes, _ := MarshalBaseManifest(badMan)
		zBytes := compressZstdWithFCS(t, make([]byte, bc.pageSize))
		badPath := sealCraftedBase(t, bc.ck, bc.cid, bc.salt, buildPlainFrame(manBytes, []byte(`{"a":1}`), zBytes, nil))
		badWire, _ := os.ReadFile(badPath)

		origRemoveAll := removeAll
		t.Cleanup(func() { removeAll = origRemoveAll })
		errRemove := errors.New("injected scratch removeAll failure")
		removeAll = func(string) error { return errRemove }

		scratch, outDB := t.TempDir(), filepath.Join(t.TempDir(), "out.db")
		rb, err := NewRebuilder(backup.BEK{}, outDB, scratch, RebuildOptions{
			ChainKey:  bc.ck,
			Inspector: matchSnapInspector(bc.snaps[0]),
		})
		if err != nil {
			t.Fatal(err)
		}
		_, applyErr := rb.ApplyBase(bytes.NewReader(badWire), int64(len(badWire)))
		if !errors.Is(applyErr, ErrDigestMismatch) || !errors.Is(applyErr, errRemove) {
			t.Fatalf("ApplyBase: got %v, want joined ErrDigestMismatch + errRemove", applyErr)
		}
		if rb.baseOpen == nil {
			t.Fatalf("expected unadopted OpenedBase to be retained on cleanup failure")
		}
		if entries, _ := os.ReadDir(scratch); len(entries) != 1 {
			t.Fatalf("expected 1 retained scratch dir before Close retry, got %d", len(entries))
		}
		removeAll = origRemoveAll
		if err := rb.Close(); err != nil {
			t.Fatalf("retry Close: %v", err)
		}
		assertDirEmpty(t, scratch)
	})

	t.Run("RebuildChain-returns-PublishedError-on-deferred-Close-error", func(t *testing.T) {
		origRemoveAll := removeAll
		t.Cleanup(func() { removeAll = origRemoveAll })
		errRemove := errors.New("injected deferred close error")
		removeAll = func(string) error { return errRemove }

		scratch, outDB := t.TempDir(), filepath.Join(t.TempDir(), "out.db")
		res, err := RebuildChain(bc.memSource(), backup.BEK{}, outDB, scratch, RebuildOptions{
			ChainKey:  bc.ck,
			Inspector: matchSnapInspector(bc.snaps[0]),
		})
		var pe *PublishedError
		if !errors.As(err, &pe) || !errors.Is(err, errRemove) {
			t.Fatalf("RebuildChain deferred Close error: got %v, want *PublishedError wrapping %v", err, errRemove)
		}
		if !res.Published || !pe.Result.Published || pe.Path != outDB {
			t.Fatalf("PublishedError metadata mismatch: res=%+v pe=%+v", res, pe)
		}
		if b, rerr := os.ReadFile(outDB); rerr != nil || !bytes.Equal(b, bc.snaps[0].dbBytes) {
			t.Fatalf("published outDB bytes mismatch (err=%v)", rerr)
		}
		removeAll = origRemoveAll
		if err := RemoveStaleTemps(scratch); err != nil {
			t.Fatal(err)
		}
	})
}

type trackingSource struct {
	base   []byte
	closed bool
}

type trackingRC struct {
	io.Reader
	onClose func()
}

func (r *trackingRC) Close() error { r.onClose(); return nil }

func (s *trackingSource) Base() (io.ReadCloser, int64, error) {
	return &trackingRC{Reader: bytes.NewReader(s.base), onClose: func() { s.closed = true }}, int64(len(s.base)), nil
}
func (s *trackingSource) Segment(uint64) ([]byte, error) { return nil, ErrSequenceOrder }
func (s *trackingSource) MaxAvailableSeq() uint64        { return 0 }

// A panic in Pace still closes the source base reader and cleans scratch.
func TestRebuildChainClosesBaseReaderOnPacePanic(t *testing.T) {
	bc := buildTestChain(t, "s8-panic", 2)
	src := &trackingSource{base: bc.snaps[0].wire}
	scratch, outDB := t.TempDir(), filepath.Join(t.TempDir(), "out.db")

	var panicked any
	func() {
		defer func() { panicked = recover() }()
		_, _ = RebuildChain(src, backup.BEK{}, outDB, scratch, RebuildOptions{
			ChainKey:  bc.ck,
			Inspector: matchSnapInspector(bc.snaps[0]),
			Pace:      func(int64) error { panic("pace boom") },
		})
	}()
	if panicked != "pace boom" {
		t.Fatalf("expected pace panic, got %v", panicked)
	}
	if !src.closed {
		t.Fatalf("source base ReadCloser was not closed on Pace panic")
	}
	assertDirEmpty(t, scratch)
}

// Failed shrink, failed growth (in-place and candidate), and write failure
// after the first page write.
func TestRollbackShrinkGrowthAndPartialWriteFailure(t *testing.T) {
	bc := buildFiveSegChain(t, "s10-rollback")
	wrongRoot := Digest(seedBytes32("s10-wrong-root"))

	makeBadSeg := func(t *testing.T, seq uint64, prev Digest, pageCount uint32, pages []PageImage) []byte {
		t.Helper()
		man := SegmentManifest{
			InstallationID:      bc.instID,
			ChainID:             bc.cid,
			Seq:                 seq,
			PrevSHA256:          prev,
			HostTime:            "2026-12-07T00:05:00Z",
			Commits:             1,
			PageCount:           pageCount,
			ChangedPages:        len(pages),
			RequiredKeyVersions: []int{2, 1},
			AuditPosition:       AuditPosition{EventOrder: 99, EventID: "evt_00099"},
			StateDigest:         wrongRoot,
		}
		wire, _, err := SealSegmentBytes(pages, bc.pageSize, nil, man, bc.ck)
		if err != nil {
			t.Fatal(err)
		}
		return wire
	}

	t.Run("failed-shrink-rolls-back-tree-and-pageCount", func(t *testing.T) {
		scratch, outDB := t.TempDir(), filepath.Join(t.TempDir(), "shrink.db")
		rb, err := NewRebuilder(backup.BEK{}, outDB, scratch, RebuildOptions{
			ChainKey:  bc.ck,
			Inspector: matchSnapInspector(bc.snaps[3]),
		})
		if err != nil {
			t.Fatal(err)
		}
		defer rb.Close()
		if _, err := rb.ApplyBase(bytes.NewReader(bc.snaps[0].wire), int64(len(bc.snaps[0].wire))); err != nil {
			t.Fatal(err)
		}
		for seq := 1; seq <= 3; seq++ {
			if _, err := rb.ApplySegment(bc.snaps[seq].wire); err != nil {
				t.Fatal(err)
			}
		}
		// At seq 3: 12 pages. Try shrinking 12 -> 3 with wrong StateDigest.
		badShrink := makeBadSeg(t, 4, bc.snaps[3].sha, 3, []PageImage{{Pgno: 1, Data: makeChainPage("bad-shrink", 1, bc.pageSize)}})
		if _, err := rb.ApplySegment(badShrink); !errors.Is(err, ErrDigestMismatch) {
			t.Fatalf("bad shrink: got %v, want ErrDigestMismatch", err)
		}
		if rb.tree.Pages() != 12 || rb.tree.Root() != bc.snaps[3].root {
			t.Fatalf("failed shrink did not roll back: pages=%d root=%s", rb.tree.Pages(), rb.tree.Root())
		}
		res, err := rb.Finalize()
		if err != nil || res.Tip.LastSeq != 3 || res.Tip.PageCount != 12 {
			t.Fatalf("Finalize after failed shrink: (%+v, %v)", res, err)
		}
		if got, _ := os.ReadFile(outDB); !bytes.Equal(got, bc.snaps[3].dbBytes) {
			t.Fatalf("outDB after failed shrink differs from seq 3")
		}
	})

	t.Run("failed-growth-candidate-and-in-place-roll-back", func(t *testing.T) {
		// 1. Growth above MaxPages (candidate tree path): at seq 2 (5 pages), grow to 15.
		scratch, outDB := t.TempDir(), filepath.Join(t.TempDir(), "grow-cand.db")
		rb, err := NewRebuilder(backup.BEK{}, outDB, scratch, RebuildOptions{
			ChainKey:  bc.ck,
			Inspector: matchSnapInspector(bc.snaps[2]),
		})
		if err != nil {
			t.Fatal(err)
		}
		defer rb.Close()
		if _, err := rb.ApplyBase(bytes.NewReader(bc.snaps[0].wire), int64(len(bc.snaps[0].wire))); err != nil {
			t.Fatal(err)
		}
		for seq := 1; seq <= 2; seq++ {
			if _, err := rb.ApplySegment(bc.snaps[seq].wire); err != nil {
				t.Fatal(err)
			}
		}
		badGrow := makeBadSeg(t, 3, bc.snaps[2].sha, 15, []PageImage{
			{Pgno: 2, Data: makeChainPage("bad-grow", 2, bc.pageSize)},
			{Pgno: 14, Data: makeChainPage("bad-grow", 14, bc.pageSize)},
		})
		if _, err := rb.ApplySegment(badGrow); !errors.Is(err, ErrDigestMismatch) {
			t.Fatalf("bad candidate growth: got %v, want ErrDigestMismatch", err)
		}
		if rb.tree.Pages() != 5 || rb.tree.Root() != bc.snaps[2].root {
			t.Fatalf("candidate growth mutated tree: pages=%d", rb.tree.Pages())
		}
		if _, err := rb.Finalize(); err != nil {
			t.Fatalf("Finalize after bad candidate growth: %v", err)
		}
		if got, _ := os.ReadFile(outDB); !bytes.Equal(got, bc.snaps[2].dbBytes) {
			t.Fatalf("outDB after bad candidate growth differs from seq 2")
		}

		// 2. Growth within MaxPages (in-place rollback path): at seq 4 (pages=3, maxPages=12), grow to 8.
		scratch2, outDB2 := t.TempDir(), filepath.Join(t.TempDir(), "grow-inplace.db")
		rb2, err := NewRebuilder(backup.BEK{}, outDB2, scratch2, RebuildOptions{
			ChainKey:  bc.ck,
			Inspector: matchSnapInspector(bc.snaps[4]),
		})
		if err != nil {
			t.Fatal(err)
		}
		defer rb2.Close()
		if _, err := rb2.ApplyBase(bytes.NewReader(bc.snaps[0].wire), int64(len(bc.snaps[0].wire))); err != nil {
			t.Fatal(err)
		}
		for seq := 1; seq <= 4; seq++ {
			if _, err := rb2.ApplySegment(bc.snaps[seq].wire); err != nil {
				t.Fatal(err)
			}
		}
		badInPlaceGrow := makeBadSeg(t, 5, bc.snaps[4].sha, 8, []PageImage{
			{Pgno: 1, Data: makeChainPage("bad-inplace", 1, bc.pageSize)},
			{Pgno: 7, Data: makeChainPage("bad-inplace", 7, bc.pageSize)},
		})
		if _, err := rb2.ApplySegment(badInPlaceGrow); !errors.Is(err, ErrDigestMismatch) {
			t.Fatalf("bad in-place growth: got %v, want ErrDigestMismatch", err)
		}
		if rb2.tree.Pages() != 3 || rb2.tree.Root() != bc.snaps[4].root {
			t.Fatalf("in-place growth did not roll back: pages=%d", rb2.tree.Pages())
		}
		if _, err := rb2.Finalize(); err != nil {
			t.Fatalf("Finalize after bad in-place growth: %v", err)
		}
		if got, _ := os.ReadFile(outDB2); !bytes.Equal(got, bc.snaps[4].dbBytes) {
			t.Fatalf("outDB after bad in-place growth differs from seq 4")
		}
	})

	t.Run("write-failure-after-first-page-sets-diskErr-and-refuses-publish", func(t *testing.T) {
		origWrite := applyPageWrite
		t.Cleanup(func() { applyPageWrite = origWrite })
		errDisk := errors.New("injected EIO on second page write")
		writes := 0
		applyPageWrite = func(f *os.File, data []byte, off int64) (int, error) {
			writes++
			if writes == 2 {
				return 0, errDisk
			}
			return f.WriteAt(data, off)
		}
		scratch, outDB := t.TempDir(), filepath.Join(t.TempDir(), "mixed.db")
		disable := false
		rb, err := NewRebuilder(backup.BEK{}, outDB, scratch, RebuildOptions{
			ChainKey:             bc.ck,
			Inspector:            matchSnapInspector(bc.snaps[0]),
			VerifyDiskOnFinalize: &disable,
		})
		if err != nil {
			t.Fatal(err)
		}
		defer rb.Close()
		if _, err := rb.ApplyBase(bytes.NewReader(bc.snaps[0].wire), int64(len(bc.snaps[0].wire))); err != nil {
			t.Fatal(err)
		}
		// Seq 1 writes 2 pages (pgno 2 and pgno 5); 1st write succeeds, 2nd fails.
		if _, err := rb.ApplySegment(bc.snaps[1].wire); !errors.Is(err, errDisk) {
			t.Fatalf("ApplySegment with 2nd-page EIO: got %v, want %v", err, errDisk)
		}
		if writes != 2 || rb.diskErr == nil {
			t.Fatalf("expected 2 writes and non-nil diskErr, got writes=%d diskErr=%v", writes, rb.diskErr)
		}
		if _, err := rb.Finalize(); !errors.Is(err, ErrIntegrity) || !errors.Is(err, errDisk) {
			t.Fatalf("Finalize after partial disk write: got %v, want ErrIntegrity wrapping errDisk", err)
		}
		if _, err := os.Stat(outDB); !os.IsNotExist(err) {
			t.Fatalf("mixed prefix was published despite diskErr")
		}
	})
}

// FailedChainID from an authenticated base is forwarded in the result and
// preserved even when the newer chain later fails Check 7.
func TestFailedChainIDForwardedIncludingOnCheck7Failure(t *testing.T) {
	failedID := ChainID(seedBytes16("prior-failed-chain"))
	bc := buildTestChainWithOpts(t, "s12-failed-chain", 4096, 2, &failedID)
	bc.appendSegment(t, 1, 2, []PageImage{
		{Pgno: 1, Data: makeChainPage("s12-s1", 1, bc.pageSize)},
	}, nil, []int{1}, AuditPosition{EventOrder: 11, EventID: "evt_00011"})

	t.Run("forwarded-on-success", func(t *testing.T) {
		scratch, outDB := t.TempDir(), filepath.Join(t.TempDir(), "ok.db")
		res, err := RebuildChain(bc.memSource(), backup.BEK{}, outDB, scratch, RebuildOptions{
			ChainKey:  bc.ck,
			Inspector: matchSnapInspector(bc.snaps[1]),
		})
		if err != nil {
			t.Fatalf("RebuildChain: %v", err)
		}
		if res.Tip.FailedChainID == nil || *res.Tip.FailedChainID != failedID {
			t.Fatalf("Tip.FailedChainID = %v, want %s", res.Tip.FailedChainID, failedID)
		}
	})

	t.Run("preserved-when-Check7-fails", func(t *testing.T) {
		scratch, outDB := t.TempDir(), filepath.Join(t.TempDir(), "fail.db")
		res, err := RebuildChain(bc.memSource(), backup.BEK{}, outDB, scratch, RebuildOptions{
			ChainKey: bc.ck,
			Inspector: stubInspector{fn: func(string) (TipState, error) {
				return TipState{AuditPosition: bc.snaps[1].audit, Idle: false, RequiredKeyVersions: []int{1}}, nil
			}},
		})
		if !errors.Is(err, ErrNotIdle) {
			t.Fatalf("expected ErrNotIdle, got %v", err)
		}
		if _, serr := os.Stat(outDB); !os.IsNotExist(serr) {
			t.Fatalf("outDB published despite Check 7 failure")
		}
		if res.Tip.FailedChainID == nil || *res.Tip.FailedChainID != failedID {
			t.Fatalf("Tip.FailedChainID lost on Check 7 failure: got %v, want %s", res.Tip.FailedChainID, failedID)
		}
		var pe *PublishedError
		var le *LinkedError
		if res.Published || errors.As(err, &pe) || errors.As(err, &le) {
			t.Fatalf("Check 7 failure must have Published=false and not wrap PublishedError/LinkedError: res=%+v err=%v", res, err)
		}
		assertDirEmpty(t, scratch)
	})
}

// Replacing the verified path inside testAfterFileRead (on both same-FS and
// cross-FS paths) is caught by post-link identity checking, returns
// *OutputConflictError (wrapping ErrIntegrity) with Published=false, and
// NEVER unlinks the entry at outDBPath.
func TestPublishRefusesSwappedInodeFromTestAfterFileRead(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("replaces an open file, as Unix allows")
	}
	bc := buildTestChain(t, "s1-swap-inode", 2)
	want := bc.snaps[0]
	foreignBytes := bytes.Repeat([]byte{0x5a}, len(want.dbBytes))

	t.Run("same-fs-swap-returns-OutputConflictError-without-unlinking", func(t *testing.T) {
		origAfter := testAfterFileRead
		t.Cleanup(func() { testAfterFileRead = origAfter })

		scratch, outDir := t.TempDir(), t.TempDir()
		outDB := filepath.Join(outDir, "out.db")
		rb, err := NewRebuilder(backup.BEK{}, outDB, scratch, RebuildOptions{
			ChainKey:  bc.ck,
			Inspector: matchSnapInspector(want),
		})
		if err != nil {
			t.Fatal(err)
		}
		defer rb.Close()
		if _, err := rb.ApplyBase(bytes.NewReader(want.wire), int64(len(want.wire))); err != nil {
			t.Fatal(err)
		}
		workPath := rb.baseOpen.PagesPath()
		calls := 0
		testAfterFileRead = func() {
			calls++
			if calls == 2 {
				_ = os.Remove(workPath)
				_ = os.WriteFile(workPath, foreignBytes, 0o600)
			}
		}
		res, err := rb.Finalize()
		var oce *OutputConflictError
		if !errors.As(err, &oce) || !errors.Is(err, ErrIntegrity) || oce.Path != outDB || res.Published {
			t.Fatalf("same-FS inode swap: got (published=%v, err=%v), want (false, *OutputConflictError)", res.Published, err)
		}
		if calls != 2 {
			t.Fatalf("expected 2 verify calls, got %d", calls)
		}
		got, rerr := os.ReadFile(outDB)
		if rerr != nil || !bytes.Equal(got, foreignBytes) {
			t.Fatalf("swapped-in file at outDBPath must remain untouched (err=%v len=%d)", rerr, len(got))
		}
	})

	t.Run("cross-fs-swap-returns-OutputConflictError-without-unlinking", func(t *testing.T) {
		origLink := linkFile
		origAfter := testAfterFileRead
		t.Cleanup(func() {
			linkFile = origLink
			testAfterFileRead = origAfter
		})
		linkFile = func(string, string) error { return errors.New("simulated EXDEV") }

		scratch, outDir := t.TempDir(), t.TempDir()
		outDB := filepath.Join(outDir, "out.db")
		swapped := false
		testAfterFileRead = func() {
			entries, _ := os.ReadDir(outDir)
			for _, e := range entries {
				if strings.HasPrefix(e.Name(), partialPrefix) {
					p := filepath.Join(outDir, e.Name())
					_ = os.Remove(p)
					_ = os.WriteFile(p, foreignBytes, 0o600)
					swapped = true
				}
			}
		}
		res, err := RebuildChain(bc.memSource(), backup.BEK{}, outDB, scratch, RebuildOptions{
			ChainKey:  bc.ck,
			Inspector: matchSnapInspector(want),
		})
		if !swapped {
			t.Fatalf("expected testAfterFileRead to replace cross-FS staging entry")
		}
		var oce *OutputConflictError
		if !errors.As(err, &oce) || !errors.Is(err, ErrIntegrity) || oce.Path != outDB || res.Published {
			t.Fatalf("cross-FS inode swap: got (published=%v, err=%v), want (false, *OutputConflictError)", res.Published, err)
		}
		got, rerr := os.ReadFile(outDB)
		if rerr != nil || !bytes.Equal(got, foreignBytes) {
			t.Fatalf("swapped-in file at outDBPath must remain untouched (err=%v len=%d)", rerr, len(got))
		}
		entries, _ := os.ReadDir(outDir)
		if len(entries) != 1 || entries[0].Name() != "out.db" {
			t.Fatalf("expected only out.db in outDir, got %v", entries)
		}
		assertDirEmpty(t, scratch)
	})
}

// Private output-directory precondition: group/other writable dirs, symlinks,
// and foreign-UID dirs are refused with ErrUnsafeOutputDir.
func TestPrivateOutputDirEnforced(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Unix permission/UID checks do not apply on Windows")
	}
	bc := buildTestChain(t, "priv-outdir", 1)
	want := bc.snaps[0]

	t.Run("group-writable-dir-refused", func(t *testing.T) {
		outDir := t.TempDir()
		if err := os.Chmod(outDir, 0o770); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(outDir, 0o700) })
		outDB := filepath.Join(outDir, "out.db")
		res, err := RebuildChain(bc.memSource(), backup.BEK{}, outDB, t.TempDir(), RebuildOptions{
			ChainKey:  bc.ck,
			Inspector: matchSnapInspector(want),
		})
		if !errors.Is(err, ErrUnsafeOutputDir) || res.Published {
			t.Fatalf("group-writable outDir: got (published=%v, err=%v), want ErrUnsafeOutputDir", res.Published, err)
		}
		assertDirEmpty(t, outDir)
	})

	t.Run("symlink-dir-refused", func(t *testing.T) {
		realDir := t.TempDir()
		linkDir := filepath.Join(t.TempDir(), "sym")
		if err := os.Symlink(realDir, linkDir); err != nil {
			t.Fatal(err)
		}
		outDB := filepath.Join(linkDir, "out.db")
		res, err := RebuildChain(bc.memSource(), backup.BEK{}, outDB, t.TempDir(), RebuildOptions{
			ChainKey:  bc.ck,
			Inspector: matchSnapInspector(want),
		})
		if !errors.Is(err, ErrUnsafeOutputDir) || res.Published {
			t.Fatalf("symlink outDir: got (published=%v, err=%v), want ErrUnsafeOutputDir", res.Published, err)
		}
		assertDirEmpty(t, realDir)
	})

	t.Run("foreign-uid-dir-refused", func(t *testing.T) {
		var foreignDir string
		if os.Geteuid() == 0 {
			foreignDir = t.TempDir()
			if err := os.Chown(foreignDir, 65534, 65534); err != nil {
				t.Skipf("chown unavailable: %v", err)
			}
		} else {
			// On Unix non-root runs, "/" is owned by uid 0 with mode 0755 (not group/other writable).
			fi, err := os.Lstat("/")
			if err != nil || fi.Mode().Perm()&0o022 != 0 {
				t.Skip("no foreign-owned non-group-writable directory available")
			}
			foreignDir = "/"
		}
		outDB := filepath.Join(foreignDir, "varlatch-should-never-exist.db")
		res, err := RebuildChain(bc.memSource(), backup.BEK{}, outDB, t.TempDir(), RebuildOptions{
			ChainKey:  bc.ck,
			Inspector: matchSnapInspector(want),
		})
		if !errors.Is(err, ErrUnsafeOutputDir) || res.Published {
			t.Fatalf("foreign-uid outDir %q: got (published=%v, err=%v), want ErrUnsafeOutputDir", foreignDir, res.Published, err)
		}
	})
}

// Streaming RFC 6962 root matches BuildTreeFromFile for n=0..130 and sparse
// sizes, DefaultMaxTreeBytes matches architecture word size, and the
// 128-page overwrite scenario enforces exact savedLeaf capacity.
func TestStreamingRootDefaultsAnd128PageCapacityBudget(t *testing.T) {
	t.Run("DefaultMaxTreeBytes-by-IntSize", func(t *testing.T) {
		want := int64(384 << 20)
		if strconv.IntSize >= 64 {
			want = 1 << 30
		}
		if DefaultMaxTreeBytes != want {
			t.Fatalf("DefaultMaxTreeBytes = %d, want %d (IntSize=%d)", DefaultMaxTreeBytes, want, strconv.IntSize)
		}
	})

	t.Run("streamTreeRoot-matches-BuildTreeFromFile-0-to-130-and-sparse", func(t *testing.T) {
		const pageSize = 512
		dir := t.TempDir()
		sizes := make([]int, 0, 141)
		for n := 0; n <= 130; n++ {
			sizes = append(sizes, n)
		}
		sizes = append(sizes, 255, 256, 257, 511, 512, 513, 1000, 1023, 1024, 1025)
		maxN := sizes[len(sizes)-1]
		full := make([]byte, maxN*pageSize)
		for i := range maxN {
			copy(full[i*pageSize:(i+1)*pageSize], makeChainPage("stream-eq", uint32(i+1), pageSize))
		}
		for _, n := range sizes {
			p := filepath.Join(dir, "db.bin")
			if err := os.WriteFile(p, full[:n*pageSize], 0o600); err != nil {
				t.Fatal(err)
			}
			tree, err := BuildTreeFromFile(p, pageSize, max(n, 1))
			if err != nil {
				t.Fatalf("BuildTreeFromFile(n=%d): %v", n, err)
			}
			f, err := os.Open(p)
			if err != nil {
				t.Fatal(err)
			}
			gotPages, gotRoot, err := streamTreeRoot(f, pageSize, max(n, 1))
			_ = f.Close()
			if err != nil {
				t.Fatalf("streamTreeRoot(n=%d): %v", n, err)
			}
			if gotPages != tree.Pages() || gotRoot != tree.Root() {
				t.Fatalf("n=%d: stream=(%d,%s) != BuildTreeFromFile=(%d,%s)", n, gotPages, gotRoot, tree.Pages(), tree.Root())
			}
		}
	})

	t.Run("128-page-overwrite-charges-savedLeaf-sizeof", func(t *testing.T) {
		bc := buildTestChain(t, "s2-128", 128)
		pages := make([]PageImage, 128)
		for i := range 128 {
			pages[i] = PageImage{Pgno: uint32(i + 1), Data: makeChainPage("s2-128-ow", uint32(i+1), bc.pageSize)}
		}
		bc.appendSegment(t, 1, 128, pages, nil, []int{1}, AuditPosition{EventOrder: 11, EventID: "evt_00011"})
		// 128-page tree = 255 * 32 = 8160 B; 128 * sizeof(savedLeaf) = 128 * 36 = 4608 B; peak = 12768 B.
		exactPeak := treeHashBytes(128) + int64(128)*int64(unsafe.Sizeof(savedLeaf{}))
		if exactPeak != 12768 {
			t.Fatalf("expected exactPeak 12768, got %d", exactPeak)
		}

		disable := false
		// the exact scenario: MaxTreeBytes=12256 accepts the 128-page base (8160 B)
		// and refuses the 128-page overwrite segment (12768 B > 12256 B) with ErrSize.
		scratch, outDB := t.TempDir(), filepath.Join(t.TempDir(), "prefix.db")
		rb, err := NewRebuilder(backup.BEK{}, outDB, scratch, RebuildOptions{
			ChainKey:             bc.ck,
			Inspector:            matchSnapInspector(bc.snaps[0]),
			VerifyDiskOnFinalize: &disable,
			MaxTreeBytes:         12256,
		})
		if err != nil {
			t.Fatal(err)
		}
		defer rb.Close()
		if _, err := rb.ApplyBase(bytes.NewReader(bc.snaps[0].wire), int64(len(bc.snaps[0].wire))); err != nil {
			t.Fatalf("128-page base under 12256 budget: %v", err)
		}
		if _, err := rb.ApplySegment(bc.snaps[1].wire); !errors.Is(err, ErrSize) {
			t.Fatalf("128-page overwrite under 12256 budget: got %v, want ErrSize", err)
		}
		res, err := rb.Finalize()
		if err != nil || !res.Published || res.Tip.LastSeq != 0 || res.Stopped == nil || !errors.Is(res.Stopped.Err, ErrSize) {
			t.Fatalf("prefix Finalize after 12256 refusal: (%+v, %v)", res, err)
		}

		// With MaxTreeBytes == exactPeak (12768), the 128-page overwrite succeeds.
		scratch2, outDB2 := t.TempDir(), filepath.Join(t.TempDir(), "full.db")
		res2, err := RebuildChain(bc.memSource(), backup.BEK{}, outDB2, scratch2, RebuildOptions{
			ChainKey:             bc.ck,
			Inspector:            matchSnapInspector(bc.snaps[1]),
			VerifyDiskOnFinalize: &disable,
			MaxTreeBytes:         exactPeak,
		})
		if err != nil || !res2.Published || res2.Tip.LastSeq != 1 {
			t.Fatalf("128-page overwrite at exact budget %d: (%+v, %v)", exactPeak, res2, err)
		}
	})

	t.Run("128-to-65-shrink-rollback-within-budget", func(t *testing.T) {
		bc := buildTestChain(t, "s2-128-shrink65", 128)
		base := bc.snaps[0]
		// Shrink 128 -> 65 with 0 changed pages and wrong StateDigest to trigger rollback.
		badShrinkMan := SegmentManifest{
			InstallationID:      bc.instID,
			ChainID:             bc.cid,
			Seq:                 1,
			PrevSHA256:          base.sha,
			HostTime:            "2026-12-07T00:02:00Z",
			Commits:             1,
			PageCount:           65,
			ChangedPages:        0,
			RequiredKeyVersions: []int{1},
			AuditPosition:       AuditPosition{EventOrder: 11, EventID: "evt_00011"},
			StateDigest:         Digest(seedBytes32("wrong-shrink65-root")),
		}
		badShrinkWire, _, err := SealSegmentBytes(nil, bc.pageSize, nil, badShrinkMan, bc.ck)
		if err != nil {
			t.Fatal(err)
		}
		// Projected peak: origLeaves (4096) + old interior (4064) + shrunken interior (2240) = 10400 B.
		wantPeak := int64(128)*digestBytes + treeInteriorBytes(128) + treeInteriorBytes(65)
		if wantPeak != 10400 {
			t.Fatalf("expected shrink rollback peak 10400, got %d", wantPeak)
		}

		// the exact budget 12256: projected peak 10400 <= 12256, completes rollback
		// reusing the original 128-slot leaf backing array (no second leaf array).
		disable := false
		scratch, outDB := t.TempDir(), filepath.Join(t.TempDir(), "s65.db")
		rb, err := NewRebuilder(backup.BEK{}, outDB, scratch, RebuildOptions{
			ChainKey:             bc.ck,
			Inspector:            matchSnapInspector(base),
			VerifyDiskOnFinalize: &disable,
			MaxTreeBytes:         12256,
		})
		if err != nil {
			t.Fatal(err)
		}
		defer rb.Close()
		if _, err := rb.ApplyBase(bytes.NewReader(base.wire), int64(len(base.wire))); err != nil {
			t.Fatal(err)
		}
		origLeafPtr := &rb.tree.levels[0][0]
		if gotPeak := inPlaceTreePeakBytes(rb.tree, 65); gotPeak > 12256 || gotPeak != wantPeak {
			t.Fatalf("inPlaceTreePeakBytes(128->65) = %d, want %d (<= 12256)", gotPeak, wantPeak)
		}
		if _, err := rb.ApplySegment(badShrinkWire); !errors.Is(err, ErrDigestMismatch) {
			t.Fatalf("128->65 bad shrink under 12256: got %v, want ErrDigestMismatch", err)
		}
		if rb.tree.Pages() != 128 || rb.tree.Root() != base.root || rb.tree.allocatedHashBytes() != 8160 {
			t.Fatalf("rollback state mismatch: pages=%d alloc=%d", rb.tree.Pages(), rb.tree.allocatedHashBytes())
		}
		if &rb.tree.levels[0][0] != origLeafPtr {
			t.Fatalf("rollback allocated a second leaf backing array instead of reusing origLeaves")
		}

		// Below the real rollback peak (10000 < 10400): refused up front with ErrSize.
		rb2, err := NewRebuilder(backup.BEK{}, filepath.Join(t.TempDir(), "s65b.db"), t.TempDir(), RebuildOptions{
			ChainKey:             bc.ck,
			Inspector:            matchSnapInspector(base),
			VerifyDiskOnFinalize: &disable,
			MaxTreeBytes:         10000,
		})
		if err != nil {
			t.Fatal(err)
		}
		defer rb2.Close()
		if _, err := rb2.ApplyBase(bytes.NewReader(base.wire), int64(len(base.wire))); err != nil {
			t.Fatal(err)
		}
		if _, err := rb2.ApplySegment(badShrinkWire); !errors.Is(err, ErrSize) {
			t.Fatalf("128->65 shrink under 10000 budget: got %v, want ErrSize", err)
		}
	})
}

// Staging-file removal errors are surfaced (joined before link, or wrapped in
// PublishedError after link); Close does NOT retry by pathname, leaving
// cleanup of ".vltrep-partial-*" files to RemoveStaleTemps.
func TestCrossFSStagingRemovalErrorsLeftForRemoveStaleTemps(t *testing.T) {
	bc := buildTestChain(t, "s4-stage-rm", 2)
	want := bc.snaps[0]
	errRm := errors.New("injected staging remove EACCES")

	t.Run("remove-failure-before-link-surfaced-and-Close-does-not-touch-path", func(t *testing.T) {
		origLink, origStage, origRm := linkFile, testAfterCrossFSStage, removeFile
		t.Cleanup(func() {
			linkFile, testAfterCrossFSStage, removeFile = origLink, origStage, origRm
		})
		linkFile = func(string, string) error { return errors.New("simulated EXDEV") }
		var stagedPath string
		testAfterCrossFSStage = func(p string) {
			stagedPath = p
			f, err := os.OpenFile(p, os.O_RDWR, 0)
			if err == nil {
				_, _ = f.WriteAt([]byte{0xff}, 5)
				_ = f.Close()
			}
		}
		removeFile = func(string) error { return errRm }

		scratch, outDir := t.TempDir(), t.TempDir()
		outDB := filepath.Join(outDir, "out.db")
		rb, err := NewRebuilder(backup.BEK{}, outDB, scratch, RebuildOptions{
			ChainKey:  bc.ck,
			Inspector: matchSnapInspector(want),
		})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := rb.ApplyBase(bytes.NewReader(want.wire), int64(len(want.wire))); err != nil {
			t.Fatal(err)
		}
		res, err := rb.Finalize()
		var pe *PublishedError
		var le *LinkedError
		if res.Published || errors.As(err, &pe) || errors.As(err, &le) {
			t.Fatalf("pre-link failure must not report published: res=%+v err=%v", res, err)
		}
		if !errors.Is(err, ErrDigestMismatch) || !errors.Is(err, errRm) {
			t.Fatalf("pre-link removal error: got %v, want joined ErrDigestMismatch + errRm", err)
		}
		if _, serr := os.Stat(outDB); !os.IsNotExist(serr) {
			t.Fatalf("outDB must not exist on pre-link mismatch")
		}
		// Close must NOT unlink stagedPath by pathname.
		removeFile = origRm
		if cerr := rb.Close(); cerr != nil {
			t.Fatalf("Close: %v", cerr)
		}
		if _, serr := os.Stat(stagedPath); serr != nil {
			t.Fatalf("Close must not touch leftover staging path %s (err=%v)", stagedPath, serr)
		}
		// RemoveStaleTemps owns the .vltrep-partial-* namespace and cleans it up.
		if err := RemoveStaleTemps(outDir); err != nil {
			t.Fatalf("RemoveStaleTemps: %v", err)
		}
		assertDirEmpty(t, outDir)
		assertDirEmpty(t, scratch)
	})

	t.Run("remove-failure-after-link-returns-PublishedError-and-Close-does-not-touch-path", func(t *testing.T) {
		origLink, origStage, origRm := linkFile, testAfterCrossFSStage, removeFile
		t.Cleanup(func() {
			linkFile, testAfterCrossFSStage, removeFile = origLink, origStage, origRm
		})
		linkFile = func(string, string) error { return errors.New("simulated EXDEV") }
		var stagedPath string
		testAfterCrossFSStage = func(p string) { stagedPath = p }
		removeFile = func(string) error { return errRm }

		scratch, outDir := t.TempDir(), t.TempDir()
		outDB := filepath.Join(outDir, "out.db")
		rb, err := NewRebuilder(backup.BEK{}, outDB, scratch, RebuildOptions{
			ChainKey:  bc.ck,
			Inspector: matchSnapInspector(want),
		})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := rb.ApplyBase(bytes.NewReader(want.wire), int64(len(want.wire))); err != nil {
			t.Fatal(err)
		}
		res, err := rb.Finalize()
		var pe *PublishedError
		if !res.Published || !errors.As(err, &pe) || !pe.Result.Published || !errors.Is(err, errRm) || pe.Path != outDB {
			t.Fatalf("post-link removal error: got (res=%+v, err=%v), want PublishedError wrapping errRm", res, err)
		}
		if b, rerr := os.ReadFile(outDB); rerr != nil || !bytes.Equal(b, want.dbBytes) {
			t.Fatalf("published outDB bytes mismatch (err=%v)", rerr)
		}
		// Close must NOT unlink stagedPath by pathname.
		removeFile = origRm
		if cerr := rb.Close(); cerr != nil {
			t.Fatalf("Close: %v", cerr)
		}
		if _, serr := os.Stat(stagedPath); serr != nil {
			t.Fatalf("Close must not touch leftover staging path %s (err=%v)", stagedPath, serr)
		}
		// RemoveStaleTemps removes the leftover .vltrep-partial-* while leaving out.db intact.
		if err := RemoveStaleTemps(outDir); err != nil {
			t.Fatalf("RemoveStaleTemps: %v", err)
		}
		entries, _ := os.ReadDir(outDir)
		if len(entries) != 1 || entries[0].Name() != "out.db" {
			t.Fatalf("expected only out.db after RemoveStaleTemps, got %v", entries)
		}
		assertDirEmpty(t, scratch)
	})
}

func TestFinalizeDetectsDiskBitFlipBehindRebuilderBack(t *testing.T) {
	bc := buildFiveSegChain(t, "disk-flip")

	t.Run("default-VerifyDiskOnFinalize-true-catches-flip", func(t *testing.T) {
		scratch, outDB := t.TempDir(), filepath.Join(t.TempDir(), "out.db")
		rb, err := NewRebuilder(backup.BEK{}, outDB, scratch, RebuildOptions{
			ChainKey:  bc.ck,
			Inspector: matchSnapInspector(bc.snaps[1]),
		})
		if err != nil {
			t.Fatal(err)
		}
		defer rb.Close()
		if _, err := rb.ApplyBase(bytes.NewReader(bc.snaps[0].wire), int64(len(bc.snaps[0].wire))); err != nil {
			t.Fatal(err)
		}
		if _, err := rb.ApplySegment(bc.snaps[1].wire); err != nil {
			t.Fatal(err)
		}
		f, err := os.OpenFile(rb.baseOpen.PagesPath(), os.O_RDWR, 0)
		if err != nil {
			t.Fatal(err)
		}
		var b [1]byte
		_, _ = f.ReadAt(b[:], 42)
		b[0] ^= 0x80
		_, _ = f.WriteAt(b[:], 42)
		_ = f.Close()

		if _, err := rb.Finalize(); !errors.Is(err, ErrDigestMismatch) {
			t.Fatalf("Finalize after disk flip: got %v, want ErrDigestMismatch", err)
		}
		if _, err := os.Stat(outDB); !os.IsNotExist(err) {
			t.Fatalf("Finalize published corrupted DB")
		}
	})

	t.Run("explicit-VerifyDiskOnFinalize-false-skips-reread", func(t *testing.T) {
		scratch, outDB := t.TempDir(), filepath.Join(t.TempDir(), "out.db")
		disable := false
		rb, err := NewRebuilder(backup.BEK{}, outDB, scratch, RebuildOptions{
			ChainKey:             bc.ck,
			Inspector:            matchSnapInspector(bc.snaps[0]),
			VerifyDiskOnFinalize: &disable,
		})
		if err != nil {
			t.Fatal(err)
		}
		defer rb.Close()
		if _, err := rb.ApplyBase(bytes.NewReader(bc.snaps[0].wire), int64(len(bc.snaps[0].wire))); err != nil {
			t.Fatal(err)
		}
		if res, err := rb.Finalize(); err != nil || res.Tip.LastSeq != 0 {
			t.Fatalf("Finalize(VerifyDiskOnFinalize=false): (%+v, %v)", res, err)
		}
	})
}

func TestRebuilderRefusesPeekOnlyCorruptPayloadAndCleansUpOnAbort(t *testing.T) {
	bc := buildTestChain(t, "peek-and-abort", 2)

	t.Run("peek-succeeds-but-apply-segment-refuses-bad-zstd", func(t *testing.T) {
		man := SegmentManifest{
			InstallationID:      bc.instID,
			ChainID:             bc.cid,
			Seq:                 1,
			PrevSHA256:          bc.snaps[0].sha,
			HostTime:            "2026-12-07T00:01:00Z",
			Commits:             1,
			PageCount:           2,
			ChangedPages:        1,
			RequiredKeyVersions: []int{1},
			AuditPosition:       AuditPosition{EventOrder: 11, EventID: "evt_00011"},
			StateDigest:         bc.snaps[0].root,
		}
		manBytes, _ := MarshalSegmentManifest(man)
		badZstd := []byte{0xde, 0xad, 0xbe, 0xef, 0x01, 0x02, 0x03, 0x04}
		wire := sealCraftedSegment(t, bc.ck, bc.cid, 1, buildPlainFrame(manBytes, nil, badZstd, make([]byte, 32)))
		if _, _, _, err := PeekSegmentManifest(wire, bc.ck); err != nil {
			t.Fatalf("expected PeekSegmentManifest to succeed on valid header/manifest/padding, got %v", err)
		}
		scratch, outDB := t.TempDir(), filepath.Join(t.TempDir(), "out.db")
		rb, err := NewRebuilder(backup.BEK{}, outDB, scratch, RebuildOptions{
			ChainKey:  bc.ck,
			Inspector: matchSnapInspector(bc.snaps[0]),
		})
		if err != nil {
			t.Fatal(err)
		}
		defer rb.Close()
		if _, err := rb.ApplyBase(bytes.NewReader(bc.snaps[0].wire), int64(len(bc.snaps[0].wire))); err != nil {
			t.Fatal(err)
		}
		if _, err := rb.ApplySegment(wire); !errors.Is(err, ErrCompression) {
			t.Fatalf("ApplySegment(bad zstd): got %v, want ErrCompression", err)
		}
	})

	t.Run("reserved-outDBPath-refused", func(t *testing.T) {
		if _, err := NewRebuilder(backup.BEK{}, filepath.Join(t.TempDir(), ".vltrep-db"), t.TempDir(), RebuildOptions{}); !errors.Is(err, ErrFormat) {
			t.Fatalf("reserved outDBPath: got %v, want ErrFormat", err)
		}
	})

	t.Run("abort-and-stale-temp-recovery", func(t *testing.T) {
		scratch, outDB := t.TempDir(), filepath.Join(t.TempDir(), "out.db")
		errAbort := errors.New("abort mid-apply")
		if _, err := RebuildChain(bc.memSource(), backup.BEK{}, outDB, scratch, RebuildOptions{
			ChainKey:  bc.ck,
			Inspector: matchSnapInspector(bc.snaps[0]),
			Pace:      func(int64) error { return errAbort },
		}); !errors.Is(err, errAbort) {
			t.Fatalf("Pace abort: got %v, want %v", err, errAbort)
		}
		if _, err := os.Stat(outDB); !os.IsNotExist(err) {
			t.Fatalf("aborted rebuild created outDB")
		}
		assertDirEmpty(t, scratch)

		rb, err := NewRebuilder(backup.BEK{}, outDB, scratch, RebuildOptions{
			ChainKey:  bc.ck,
			Inspector: matchSnapInspector(bc.snaps[0]),
		})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := rb.ApplyBase(bytes.NewReader(bc.snaps[0].wire), int64(len(bc.snaps[0].wire))); err != nil {
			t.Fatal(err)
		}
		_ = rb.workFile.Close()
		rb.workFile = nil
		if entries, _ := os.ReadDir(scratch); len(entries) != 1 {
			t.Fatalf("expected 1 abandoned .vltrep-open-* dir in scratch, got %d", len(entries))
		}
		if err := RemoveStaleTemps(scratch); err != nil {
			t.Fatalf("RemoveStaleTemps: %v", err)
		}
		assertDirEmpty(t, scratch)
	})

	t.Run("no-overwrite-and-maxPages-cap", func(t *testing.T) {
		scratch := t.TempDir()
		existing := filepath.Join(t.TempDir(), "existing.db")
		if err := os.WriteFile(existing, []byte("preserve"), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := RebuildChain(bc.memSource(), backup.BEK{}, existing, scratch, RebuildOptions{
			ChainKey:  bc.ck,
			Inspector: matchSnapInspector(bc.snaps[0]),
		}); !errors.Is(err, os.ErrExist) {
			t.Fatalf("overwrite existing outDB: got %v, want os.ErrExist", err)
		}
		if b, _ := os.ReadFile(existing); string(b) != "preserve" {
			t.Fatalf("existing outDB was modified")
		}
		assertDirEmpty(t, scratch)

		outDB := filepath.Join(t.TempDir(), "capped.db")
		if _, err := RebuildChain(bc.memSource(), backup.BEK{}, outDB, scratch, RebuildOptions{
			ChainKey:  bc.ck,
			Inspector: matchSnapInspector(bc.snaps[0]),
			MaxPages:  1,
		}); !errors.Is(err, ErrSize) {
			t.Fatalf("base exceeding MaxPages: got %v, want ErrSize", err)
		}
		assertDirEmpty(t, scratch)
	})
}
