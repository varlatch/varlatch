// SPDX-License-Identifier: Apache-2.0

package replica

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"os"
	"path/filepath"
	"testing"

	"github.com/varlatch/varlatch/go/lib/backup"
)

const (
	vecBEKSeedLabel   = "varlatch vltrep01 vector v1 bek seed"
	vecPassphraseText = "varlatch vltrep01 vector passphrase v1"
	vecRawChainLabel  = "varlatch vltrep01 vector v1 raw chain"
)

// detRandReader supplies deterministic bytes to the unexported seal.go randRead
// seam. Because randRead is process-wide and unsynchronized, callers of
// withDetRand (vector generation and TestVLTREP01SealerMatchesFrozenContract)
// must run strictly serially without t.Parallel.
type detRandReader struct {
	label string
	ctr   uint64
}

func (d *detRandReader) Read(p []byte) (int, error) {
	written := 0
	for written < len(p) {
		h := sha256.New()
		h.Write([]byte("vltrep01-det-rand:"))
		h.Write([]byte(d.label))
		var b [8]byte
		binary.BigEndian.PutUint64(b[:], d.ctr)
		h.Write(b[:])
		sum := h.Sum(nil)
		n := copy(p[written:], sum)
		written += n
		d.ctr++
	}
	return written, nil
}

// withDetRand temporarily overrides the unexported process-wide randRead seam.
// Callers must run serially (no t.Parallel).
func withDetRand(t *testing.T, label string, fn func()) {
	t.Helper()
	orig := randRead
	dr := &detRandReader{label: label}
	randRead = dr.Read
	defer func() { randRead = orig }()
	fn()
}

func vecSeed32(label string) [32]byte { return sha256.Sum256([]byte("vltrep01-vec32:" + label)) }

func vecSeed16(label string) [16]byte {
	s := sha256.Sum256([]byte("vltrep01-vec16:" + label))
	var out [16]byte
	copy(out[:], s[:16])
	return out
}

func vecSeed12(label string) [12]byte {
	s := sha256.Sum256([]byte("vltrep01-vec12:" + label))
	var out [12]byte
	copy(out[:], s[:12])
	return out
}

func vecPage(tag string, pgno uint32, pageSize int) []byte {
	out := make([]byte, pageSize)
	for off := 0; off < pageSize; off += 32 {
		h := sha256.New()
		h.Write([]byte("vltrep01-vec-page:"))
		h.Write([]byte(tag))
		var b [8]byte
		binary.BigEndian.PutUint32(b[0:4], pgno)
		binary.BigEndian.PutUint32(b[4:8], uint32(off))
		h.Write(b[:])
		copy(out[off:off+32], h.Sum(nil))
	}
	return out
}

type builtPositiveVector struct {
	name       string
	relPath    string
	kind       ObjectKind
	wire       []byte
	sha        Digest
	ck         *ChainKey
	rawPayload []byte
	configJSON []byte
	baseMan    *BaseManifest
	segMan     *SegmentManifest
	pages      []PageImage
	chainSalt  [16]byte
}

type positiveVectorBundle struct {
	pageSize  int
	chainID   ChainID
	chainSalt [16]byte
	passSalt  [16]byte
	chainCK   *ChainKey
	rawCK     *ChainKey
	passCK    *ChainKey
	base      builtPositiveVector
	segs      [3]builtPositiveVector
	emptyBase builtPositiveVector
	passSeg   builtPositiveVector
}

func (b *positiveVectorBundle) clearKeys() {
	b.chainCK.Clear()
	b.rawCK.Clear()
	b.passCK.Clear()
}

func encodeSegRecords(pages []PageImage, pageSize int) []byte {
	out := make([]byte, 0, len(pages)*(4+pageSize))
	for _, p := range pages {
		out = binary.BigEndian.AppendUint32(out, p.Pgno)
		out = append(out, p.Data...)
	}
	return out
}

// buildPositiveVectors seals all six positive v1 vectors deterministically in
// t.TempDir() using today's SealBase and SealSegmentBytes. If prevOverrides is
// non-nil (length 3), those frozen prevSha256 digests are used for chain
// segments 1-3 so manifest JSON stays independent of zstd library changes.
// Callers must run serially (uses process-wide randRead).
func buildPositiveVectors(t *testing.T, prevOverrides []Digest) *positiveVectorBundle {
	t.Helper()
	const pageSize = 4096

	keySeed := sha256.Sum256([]byte(vecBEKSeedLabel))
	keyBEK, err := backup.KeyBEK(keySeed[:])
	if err != nil {
		t.Fatal(err)
	}
	chainSalt := vecSeed16("chain-bek-salt")
	chainCK, err := DeriveChainKey(keyBEK, chainSalt)
	if err != nil {
		t.Fatal(err)
	}
	chainID := ChainID(vecSeed16("chain-bek-id"))

	// 1. Multi-chunk base (280 incompressible 4 KiB pages = 1,146,880 B -> 1.25 MiB).
	const basePages = 280
	rawDB := make([]byte, basePages*pageSize)
	leaves := make([]Digest, basePages)
	for i := range basePages {
		pg := vecPage("base", uint32(i+1), pageSize)
		copy(rawDB[i*pageSize:(i+1)*pageSize], pg)
		leaves[i] = LeafHash(pg)
	}
	tree, err := NewTree(pageSize, basePages+16, leaves)
	if err != nil {
		t.Fatal(err)
	}
	baseRoot := tree.Root()
	tmpDB := filepath.Join(t.TempDir(), "base.db")
	if err := os.WriteFile(tmpDB, rawDB, 0o600); err != nil {
		t.Fatal(err)
	}
	baseCfg := []byte(`{"formatVersion":1,"mode":"primary","slot":"v1"}`)
	baseMan := BaseManifest{
		InstallationID:      "inst_vec_v1_0001",
		ChainID:             chainID,
		HostTime:            "2026-12-01T00:00:00Z",
		Release:             Release{Version: "0.51.0", APIMajor: 1, DatabaseSchema: 12},
		PageSize:            pageSize,
		PageCount:           basePages,
		RequiredKeyVersions: []int{1},
		AuditPosition:       AuditPosition{EventOrder: 100, EventID: "evt_00100"},
		StateDigest:         baseRoot,
	}
	tmpBase := filepath.Join(t.TempDir(), "b.vltrep")
	var baseStats SealStats
	withDetRand(t, "chain-bek-base", func() {
		baseStats, err = SealBase(tmpBase, tmpDB, baseCfg, baseMan, chainCK, chainSalt, SealBaseOptions{})
	})
	if err != nil {
		t.Fatalf("SealBase(chain): %v", err)
	}
	baseWire, err := os.ReadFile(tmpBase)
	if err != nil {
		t.Fatal(err)
	}
	baseSHA := Digest(sha256.Sum256(baseWire))
	if baseSHA != baseStats.SHA256 || len(baseWire) != 5<<18 {
		t.Fatalf("unexpected chain base size/sha: len=%d", len(baseWire))
	}

	prev1 := baseSHA
	if len(prevOverrides) == 3 {
		prev1 = prevOverrides[0]
	}
	// Segment 1 (16 KiB): update page 2, append page 281.
	s1p2 := vecPage("seg1", 2, pageSize)
	s1p281 := vecPage("seg1", 281, pageSize)
	_ = tree.Set(2, LeafHash(s1p2))
	_ = tree.Set(281, LeafHash(s1p281))
	seg1Root := tree.Root()
	seg1Pages := []PageImage{{Pgno: 2, Data: s1p2}, {Pgno: 281, Data: s1p281}}
	seg1Man := SegmentManifest{
		InstallationID:      "inst_vec_v1_0001",
		ChainID:             chainID,
		Seq:                 1,
		PrevSHA256:          prev1,
		HostTime:            "2026-12-01T00:01:00Z",
		Commits:             3,
		PageCount:           281,
		ChangedPages:        2,
		RequiredKeyVersions: []int{1},
		AuditPosition:       AuditPosition{EventOrder: 103, EventID: "evt_00103"},
		StateDigest:         seg1Root,
	}
	var seg1Wire []byte
	withDetRand(t, "chain-bek-seg1", func() {
		seg1Wire, _, err = SealSegmentBytes(seg1Pages, pageSize, nil, seg1Man, chainCK)
	})
	if err != nil {
		t.Fatalf("SealSegmentBytes(seg1): %v", err)
	}
	seg1SHA := Digest(sha256.Sum256(seg1Wire))

	prev2 := seg1SHA
	if len(prevOverrides) == 3 {
		prev2 = prevOverrides[1]
	}
	// Segment 2 (16 KiB): empty heartbeat (FCS=0).
	seg2Man := SegmentManifest{
		InstallationID:      "inst_vec_v1_0001",
		ChainID:             chainID,
		Seq:                 2,
		PrevSHA256:          prev2,
		HostTime:            "2026-12-01T00:02:00Z",
		Commits:             0,
		PageCount:           281,
		ChangedPages:        0,
		RequiredKeyVersions: []int{1},
		AuditPosition:       AuditPosition{EventOrder: 103, EventID: "evt_00103"},
		StateDigest:         seg1Root,
	}
	var seg2Wire []byte
	withDetRand(t, "chain-bek-seg2", func() {
		seg2Wire, _, err = SealSegmentBytes(nil, pageSize, nil, seg2Man, chainCK)
	})
	if err != nil {
		t.Fatalf("SealSegmentBytes(seg2): %v", err)
	}
	seg2SHA := Digest(sha256.Sum256(seg2Wire))

	prev3 := seg2SHA
	if len(prevOverrides) == 3 {
		prev3 = prevOverrides[2]
	}
	// Segment 3 (32 KiB multi-rung): 6 incompressible pages + shrink to 275 + config.
	_ = tree.Truncate(275)
	seg3Pgnos := []uint32{1, 5, 10, 50, 100, 275}
	seg3Pages := make([]PageImage, len(seg3Pgnos))
	for i, pg := range seg3Pgnos {
		d := vecPage("seg3", pg, pageSize)
		_ = tree.Set(pg, LeafHash(d))
		seg3Pages[i] = PageImage{Pgno: pg, Data: d}
	}
	seg3Root := tree.Root()
	seg3Cfg := []byte(`{"formatVersion":1,"mode":"primary","slot":"v1","sync":"full"}`)
	seg3Man := SegmentManifest{
		InstallationID:      "inst_vec_v1_0001",
		ChainID:             chainID,
		Seq:                 3,
		PrevSHA256:          prev3,
		HostTime:            "2026-12-01T00:03:00Z",
		Commits:             4,
		PageCount:           275,
		ChangedPages:        len(seg3Pages),
		RequiredKeyVersions: []int{1, 2},
		AuditPosition:       AuditPosition{EventOrder: 107, EventID: "evt_00107"},
		StateDigest:         seg3Root,
	}
	var seg3Wire []byte
	withDetRand(t, "chain-bek-seg3", func() {
		seg3Wire, _, err = SealSegmentBytes(seg3Pages, pageSize, seg3Cfg, seg3Man, chainCK)
	})
	if err != nil {
		t.Fatalf("SealSegmentBytes(seg3): %v", err)
	}
	if len(seg3Wire) != 32<<10 {
		t.Fatalf("expected 32 KiB multi-rung seg3, got %d", len(seg3Wire))
	}
	seg3SHA := Digest(sha256.Sum256(seg3Wire))

	// 2. Empty base (0 pages, FCS=0, failedChainId set) with raw ChainKey.
	rawCK := NewChainKeyFromBytes(sha256.Sum256([]byte(vecRawChainLabel)))
	emptyCID := ChainID(vecSeed16("empty-base-id"))
	failedCID := ChainID(vecSeed16("empty-base-failed-id"))
	emptySalt := vecSeed16("empty-base-salt")
	emptyTree, _ := NewTree(pageSize, 1, nil)
	emptyDB := filepath.Join(t.TempDir(), "empty.db")
	if err := os.WriteFile(emptyDB, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	emptyCfg := []byte(`{"formatVersion":1,"empty":true}`)
	emptyMan := BaseManifest{
		InstallationID:      "inst_vec_v1_0002",
		ChainID:             emptyCID,
		HostTime:            "2026-12-01T01:00:00Z",
		Release:             Release{Version: "0.51.0", APIMajor: 1, DatabaseSchema: 12},
		PageSize:            pageSize,
		PageCount:           0,
		RequiredKeyVersions: []int{1},
		AuditPosition:       AuditPosition{EventOrder: 0, EventID: ""},
		StateDigest:         emptyTree.Root(),
		FailedChainID:       &failedCID,
	}
	tmpEmpty := filepath.Join(t.TempDir(), "empty-b.vltrep")
	withDetRand(t, "empty-base-raw", func() {
		_, err = SealBase(tmpEmpty, emptyDB, emptyCfg, emptyMan, rawCK, emptySalt, SealBaseOptions{})
	})
	if err != nil {
		t.Fatalf("SealBase(empty): %v", err)
	}
	emptyWire, err := os.ReadFile(tmpEmpty)
	if err != nil {
		t.Fatal(err)
	}
	if len(emptyWire) != 1<<20 {
		t.Fatalf("expected 1 MiB empty base, got %d", len(emptyWire))
	}
	emptySHA := Digest(sha256.Sum256(emptyWire))

	// 3. Passphrase-BEK segment (DeriveScrypt passphrase path).
	passBEK, err := backup.PassphraseBEK([]byte(vecPassphraseText))
	if err != nil {
		t.Fatal(err)
	}
	passSalt := vecSeed16("pass-seg-salt")
	passCK, err := DeriveChainKey(passBEK, passSalt)
	if err != nil {
		t.Fatal(err)
	}
	passCID := ChainID(vecSeed16("pass-seg-id"))
	passPage := vecPage("pass-seg", 1, pageSize)
	passTree, _ := NewTree(pageSize, 1, []Digest{LeafHash(passPage)})
	passPages := []PageImage{{Pgno: 1, Data: passPage}}
	passMan := SegmentManifest{
		InstallationID:      "inst_vec_v1_0003",
		ChainID:             passCID,
		Seq:                 1,
		PrevSHA256:          Digest(vecSeed32("pass-seg-prev")),
		HostTime:            "2026-12-01T02:00:00Z",
		Commits:             1,
		PageCount:           1,
		ChangedPages:        1,
		RequiredKeyVersions: []int{1},
		AuditPosition:       AuditPosition{EventOrder: 1, EventID: "evt_00001"},
		StateDigest:         passTree.Root(),
	}
	var passWire []byte
	withDetRand(t, "passphrase-seg", func() {
		passWire, _, err = SealSegmentBytes(passPages, pageSize, nil, passMan, passCK)
	})
	if err != nil {
		t.Fatalf("SealSegmentBytes(passphrase): %v", err)
	}
	passSHA := Digest(sha256.Sum256(passWire))

	return &positiveVectorBundle{
		pageSize:  pageSize,
		chainID:   chainID,
		chainSalt: chainSalt,
		passSalt:  passSalt,
		chainCK:   chainCK,
		rawCK:     rawCK,
		passCK:    passCK,
		base: builtPositiveVector{
			name: "chain-bek/base", relPath: "chain-bek/b.vltrep", kind: KindBase,
			wire: baseWire, sha: baseSHA, ck: chainCK, rawPayload: rawDB, configJSON: baseCfg, baseMan: &baseMan, chainSalt: chainSalt,
		},
		segs: [3]builtPositiveVector{
			{
				name: "chain-bek/seg1", relPath: "chain-bek/0000000001.vltrep", kind: KindSegment,
				wire: seg1Wire, sha: seg1SHA, ck: chainCK, rawPayload: encodeSegRecords(seg1Pages, pageSize), segMan: &seg1Man, pages: seg1Pages,
			},
			{
				name: "chain-bek/seg2-heartbeat", relPath: "chain-bek/0000000002.vltrep", kind: KindSegment,
				wire: seg2Wire, sha: seg2SHA, ck: chainCK, rawPayload: nil, segMan: &seg2Man,
			},
			{
				name: "chain-bek/seg3-32k", relPath: "chain-bek/0000000003.vltrep", kind: KindSegment,
				wire: seg3Wire, sha: seg3SHA, ck: chainCK, rawPayload: encodeSegRecords(seg3Pages, pageSize), configJSON: seg3Cfg, segMan: &seg3Man, pages: seg3Pages,
			},
		},
		emptyBase: builtPositiveVector{
			name: "empty-base", relPath: "empty-base/b.vltrep", kind: KindBase,
			wire: emptyWire, sha: emptySHA, ck: rawCK, rawPayload: nil, configJSON: emptyCfg, baseMan: &emptyMan, chainSalt: emptySalt,
		},
		passSeg: builtPositiveVector{
			name: "passphrase-seg", relPath: "passphrase-seg/0000000001.vltrep", kind: KindSegment,
			wire: passWire, sha: passSHA, ck: passCK, rawPayload: encodeSegRecords(passPages, pageSize), segMan: &passMan, pages: passPages,
		},
	}
}

func vecCheckDigest(tag string, b []byte) string {
	h := sha256.New()
	h.Write([]byte(tag))
	h.Write(b)
	return hex.EncodeToString(h.Sum(nil))
}
