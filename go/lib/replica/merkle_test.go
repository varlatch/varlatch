// SPDX-License-Identifier: Apache-2.0

package replica

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"math/rand/v2"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"
)

func makeTestPage(pageSize int, id uint64) []byte {
	b := make([]byte, pageSize)
	binary.BigEndian.PutUint64(b[0:8], id)
	binary.BigEndian.PutUint64(b[pageSize-8:], ^id)
	return b
}

// rawLeaf computes SHA-256(0x00 || page) independently of LeafHash.
func rawLeaf(page []byte) Digest {
	buf := make([]byte, 1+len(page))
	buf[0] = 0x00
	copy(buf[1:], page)
	return sha256.Sum256(buf)
}

// rawNode computes SHA-256(0x01 || left || right) independently of nodeHash.
func rawNode(l, r Digest) Digest {
	var buf [65]byte
	buf[0] = 0x01
	copy(buf[1:33], l[:])
	copy(buf[33:65], r[:])
	return sha256.Sum256(buf[:])
}

// rfc6962MTH is the direct recursive definition from RFC 6962 Section 2.1:
// MTH({}) = SHA-256(""), MTH({d0}) = SHA-256(0x00 || d0),
// MTH(D[n]) = SHA-256(0x01 || MTH(D[0:k]) || MTH(D[k:n])) where k is the
// largest power of 2 strictly less than n.
func rfc6962MTH(pages [][]byte) Digest {
	n := len(pages)
	if n == 0 {
		return sha256.Sum256(nil)
	}
	if n == 1 {
		return rawLeaf(pages[0])
	}
	k := 1
	for k<<1 < n {
		k <<= 1
	}
	return rawNode(rfc6962MTH(pages[:k]), rfc6962MTH(pages[k:]))
}

func TestMerkleHandComputedRFC6962(t *testing.T) {
	const ps = 512
	p := make([][]byte, 7)
	l := make([]Digest, 7)
	for i := range p {
		p[i] = makeTestPage(ps, uint64(i+1))
		l[i] = rawLeaf(p[i])
		if got := LeafHash(p[i]); got != l[i] {
			t.Fatalf("LeafHash(page %d) mismatch", i+1)
		}
	}

	// Explicit hand-expanded RFC 6962 formulas for 0, 1, 2, 3, 4, 5, and 7 leaves.
	n01 := rawNode(l[0], l[1])
	n23 := rawNode(l[2], l[3])
	n45 := rawNode(l[4], l[5])
	n0123 := rawNode(n01, n23)

	cases := []struct {
		count int
		want  Digest
	}{
		{0, sha256.Sum256(nil)},
		{1, l[0]},
		{2, n01},
		{3, rawNode(n01, l[2])},
		{4, n0123},
		{5, rawNode(n0123, l[4])},
		{7, rawNode(n0123, rawNode(n45, l[6]))},
	}

	for _, tc := range cases {
		tree, err := NewTree(ps, 16, l[:tc.count])
		if err != nil {
			t.Fatalf("NewTree(%d): %v", tc.count, err)
		}
		if got := tree.Root(); got != tc.want {
			t.Errorf("NewTree(%d).Root() = %s, want %s", tc.count, got, tc.want)
		}
		if got := rfc6962MTH(p[:tc.count]); got != tc.want {
			t.Errorf("rfc6962MTH(%d) = %s, want %s", tc.count, got, tc.want)
		}
		// BuildTreeFromReader must produce the exact same root.
		var raw bytes.Buffer
		for _, page := range p[:tc.count] {
			raw.Write(page)
		}
		fromReader, err := BuildTreeFromReader(&raw, ps, 16)
		if err != nil {
			t.Fatalf("BuildTreeFromReader(%d): %v", tc.count, err)
		}
		if got := fromReader.Root(); got != tc.want {
			t.Errorf("BuildTreeFromReader(%d).Root() = %s, want %s", tc.count, got, tc.want)
		}
	}

	// Domain separation: leaf hash of 64 bytes must differ from node hash of two 32-byte halves.
	concat := append(bytes.Clone(l[0][:]), l[1][:]...)
	if LeafHash(concat) == rawNode(l[0], l[1]) {
		t.Fatal("domain separation failed between leaf and internal node")
	}
}

func TestMerkleMatchesRecursiveRFC6962AllCounts(t *testing.T) {
	const ps = 512
	pages := make([][]byte, 130)
	leaves := make([]Digest, 130)
	for i := range pages {
		pages[i] = makeTestPage(ps, uint64(1000+i))
		leaves[i] = LeafHash(pages[i])
	}
	for n := 0; n <= len(pages); n++ {
		tree, err := NewTree(ps, 256, leaves[:n])
		if err != nil {
			t.Fatalf("NewTree(%d): %v", n, err)
		}
		want := rfc6962MTH(pages[:n])
		if got := tree.Root(); got != want {
			t.Fatalf("count %d: got %s, want %s", n, got, want)
		}
	}
}

func TestMerkleSparseGrowthMatchesBuildTreeFromFile(t *testing.T) {
	const ps = 4096
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "sparse.db")

	f, err := os.OpenFile(dbPath, os.O_RDWR|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()

	tree, err := NewTree(ps, 64, nil)
	if err != nil {
		t.Fatal(err)
	}

	writePage := func(pgno uint32, id uint64) {
		t.Helper()
		page := makeTestPage(ps, id)
		if _, err := f.WriteAt(page, int64(pgno-1)*ps); err != nil {
			t.Fatal(err)
		}
		if err := tree.Set(pgno, LeafHash(page)); err != nil {
			t.Fatal(err)
		}
	}
	assertMatchesFile := func(step string) {
		t.Helper()
		if err := f.Sync(); err != nil {
			t.Fatal(err)
		}
		fromFile, err := BuildTreeFromFile(dbPath, ps, 64)
		if err != nil {
			t.Fatalf("%s: BuildTreeFromFile: %v", step, err)
		}
		if tree.Pages() != fromFile.Pages() {
			t.Fatalf("%s: pages = %d, file = %d", step, tree.Pages(), fromFile.Pages())
		}
		if got, want := tree.Root(), fromFile.Root(); got != want {
			t.Fatalf("%s: Tree.Root() = %s != BuildTreeFromFile = %s", step, got, want)
		}
	}

	// Sparse growth from empty directly to page 5 (pages 1..4 are zero-filled on disk).
	writePage(5, 50)
	assertMatchesFile("empty->page5")

	// Sparse growth across another height boundary: page 5 -> page 17.
	writePage(17, 170)
	assertMatchesFile("page5->page17")

	// Fill one of the previously zero pages and update an existing page.
	writePage(2, 20)
	writePage(5, 51)
	assertMatchesFile("update-sparse-and-existing")

	// Grow via Truncate (adds zero pages 18..21).
	if err := f.Truncate(21 * ps); err != nil {
		t.Fatal(err)
	}
	if err := tree.Truncate(21); err != nil {
		t.Fatal(err)
	}
	assertMatchesFile("truncate-grow-21")

	// Shrink via Truncate (21 -> 6).
	if err := f.Truncate(6 * ps); err != nil {
		t.Fatal(err)
	}
	if err := tree.Truncate(6); err != nil {
		t.Fatal(err)
	}
	assertMatchesFile("truncate-shrink-6")

	// Shrink to 0 and re-grow sparsely.
	if err := f.Truncate(0); err != nil {
		t.Fatal(err)
	}
	if err := tree.Truncate(0); err != nil {
		t.Fatal(err)
	}
	assertMatchesFile("truncate-zero")

	writePage(3, 300)
	assertMatchesFile("regrow-from-zero-to-3")
}

func TestMerkleIncrementalMatchesFullRebuildSeeded(t *testing.T) {
	const ps = 512
	zeroLeaf := LeafHash(make([]byte, ps))

	// Explicit height-boundary growth transitions (including large sparse jump triggering reshape).
	for _, pair := range [][2]int{{0, 1}, {1, 2}, {1, 5}, {2, 5}, {2, 17}, {3, 4}, {3, 9}, {4, 5}, {7, 8}, {8, 9}, {2, 150}} {
		oldN, newN := pair[0], pair[1]
		leaves := make([]Digest, oldN)
		for i := range leaves {
			leaves[i] = LeafHash(makeTestPage(ps, uint64(i+1)))
		}
		tree, err := NewTree(ps, 256, leaves)
		if err != nil {
			t.Fatal(err)
		}
		_ = tree.Root()
		target := LeafHash(makeTestPage(ps, uint64(9000+newN)))
		if err := tree.Set(uint32(newN), target); err != nil {
			t.Fatal(err)
		}
		expected := make([]Digest, newN)
		copy(expected, leaves)
		for i := oldN; i < newN-1; i++ {
			expected[i] = zeroLeaf
		}
		expected[newN-1] = target
		fresh, err := NewTree(ps, 256, expected)
		if err != nil {
			t.Fatal(err)
		}
		if got, want := tree.Root(), fresh.Root(); got != want {
			t.Fatalf("growth %d->%d: got %s, want %s", oldN, newN, got, want)
		}
	}

	// Seeded randomized sequence of Set, sparse grow, Truncate shrink/grow, and Root calls.
	rng := rand.New(rand.NewPCG(0x0075d1b1, 0x20261207))
	var model []Digest
	tree, err := NewTree(ps, 64, nil)
	if err != nil {
		t.Fatal(err)
	}
	var seq uint64 = 1
	for step := range 400 {
		op := rng.IntN(10)
		switch {
		case op < 5: // update existing or append/sparse-grow
			maxPg := min(64, len(model)+8)
			pg := uint32(rng.IntN(maxPg) + 1)
			seq++
			leaf := LeafHash(makeTestPage(ps, seq))
			if err := tree.Set(pg, leaf); err != nil {
				t.Fatalf("step %d Set(%d): %v", step, pg, err)
			}
			for len(model) < int(pg) {
				model = append(model, zeroLeaf)
			}
			model[pg-1] = leaf
		case op < 8: // truncate (shrink, grow, or same)
			n := rng.IntN(45)
			if err := tree.Truncate(n); err != nil {
				t.Fatalf("step %d Truncate(%d): %v", step, n, err)
			}
			if n < len(model) {
				model = model[:n]
			} else {
				for len(model) < n {
					model = append(model, zeroLeaf)
				}
			}
		default: // multi-op batch before calling Root
			continue
		}

		if rng.IntN(10) < 7 || step == 399 {
			fresh, err := NewTree(ps, 64, model)
			if err != nil {
				t.Fatal(err)
			}
			if tree.Pages() != len(model) {
				t.Fatalf("step %d: Pages=%d, want %d", step, tree.Pages(), len(model))
			}
			if got, want := tree.Root(), fresh.Root(); got != want {
				t.Fatalf("step %d (n=%d): incremental root %s != full rebuild %s", step, len(model), got, want)
			}
		}
	}
}

// TestMerkleMaxPagesCapAndNoOveralloc checks that exact maxPages succeeds and
// maxPages+1 fails without growing or allocating.
func TestMerkleMaxPagesCapAndNoOveralloc(t *testing.T) {
	const ps = 4096
	const capPages = 8

	tree, err := NewTree(ps, capPages, nil)
	if err != nil {
		t.Fatal(err)
	}
	if tree.MaxPages() != capPages {
		t.Fatalf("MaxPages() = %d, want %d", tree.MaxPages(), capPages)
	}

	leaf := LeafHash(makeTestPage(ps, 1))
	// Growing to capPages+1 fails without allocating.
	capBefore := cap(tree.levels[0])
	if err := tree.Set(capPages+1, leaf); !errors.Is(err, ErrSize) {
		t.Fatalf("Set(maxPages+1) err = %v, want ErrSize", err)
	}
	if tree.Pages() != 0 || cap(tree.levels[0]) != capBefore {
		t.Fatalf("Set(maxPages+1) mutated tree: pages=%d cap=%d (before %d)", tree.Pages(), cap(tree.levels[0]), capBefore)
	}
	if err := tree.Truncate(capPages + 1); !errors.Is(err, ErrSize) {
		t.Fatalf("Truncate(maxPages+1) err = %v, want ErrSize", err)
	}
	if tree.Pages() != 0 || cap(tree.levels[0]) != capBefore {
		t.Fatalf("Truncate(maxPages+1) mutated tree: pages=%d cap=%d", tree.Pages(), cap(tree.levels[0]))
	}

	// Exact maxPages succeeds for both Set and Truncate.
	if err := tree.Set(capPages, leaf); err != nil {
		t.Fatalf("Set(maxPages): %v", err)
	}
	if tree.Pages() != capPages {
		t.Fatalf("Pages() = %d, want %d", tree.Pages(), capPages)
	}
	if err := tree.Truncate(capPages); err != nil {
		t.Fatalf("Truncate(maxPages): %v", err)
	}

	// Builders accept exact capPages and reject capPages+1.
	exactBytes := make([]byte, capPages*ps)
	if _, err := BuildTreeFromReader(bytes.NewReader(exactBytes), ps, capPages); err != nil {
		t.Fatalf("BuildTreeFromReader(maxPages): %v", err)
	}
	overBytes := make([]byte, (capPages+1)*ps)
	if _, err := BuildTreeFromReader(bytes.NewReader(overBytes), ps, capPages); !errors.Is(err, ErrSize) {
		t.Fatalf("BuildTreeFromReader(maxPages+1) err = %v, want ErrSize", err)
	}
	dir := t.TempDir()
	exactPath := filepath.Join(dir, "exact.db")
	overPath := filepath.Join(dir, "over.db")
	if err := os.WriteFile(exactPath, exactBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(overPath, overBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := BuildTreeFromFile(exactPath, ps, capPages); err != nil {
		t.Fatalf("BuildTreeFromFile(maxPages): %v", err)
	}
	if _, err := BuildTreeFromFile(overPath, ps, capPages); !errors.Is(err, ErrSize) {
		t.Fatalf("BuildTreeFromFile(maxPages+1) err = %v, want ErrSize", err)
	}
}

// TestMerkleShrinkReleasesMemory checks that substantial truncate compacts the
// leaf slice and clears unused upper level pointers.
func TestMerkleShrinkReleasesMemory(t *testing.T) {
	const ps = 512
	leaves := make([]Digest, 256)
	for i := range leaves {
		leaves[i] = LeafHash(makeTestPage(ps, uint64(i+1)))
	}
	tree, err := NewTree(ps, 512, leaves)
	if err != nil {
		t.Fatal(err)
	}
	_ = tree.Root()
	if len(tree.levels) != 9 {
		t.Fatalf("expected 9 levels for 256 leaves, got %d", len(tree.levels))
	}

	// Shrink removing more than half the leaves (256 -> 10).
	if err := tree.Truncate(10); err != nil {
		t.Fatal(err)
	}
	if cap(tree.levels[0]) != 10 {
		t.Fatalf("expected compacted leaf cap 10, got %d", cap(tree.levels[0]))
	}
	got := tree.Root()
	fresh, _ := NewTree(ps, 512, leaves[:10])
	if got != fresh.Root() {
		t.Fatalf("root after compacted shrink mismatch")
	}
	// Discarded slots in levels backing array must be nil.
	fullLevels := tree.levels[:cap(tree.levels)]
	for i := len(tree.levels); i < len(fullLevels); i++ {
		if fullLevels[i] != nil {
			t.Fatalf("discarded levels[%d] not cleared to nil", i)
		}
	}

	// Shrink to 0 releases leaf slice and upper levels completely.
	if err := tree.Truncate(0); err != nil {
		t.Fatal(err)
	}
	if got := tree.Root(); got != sha256.Sum256(nil) {
		t.Fatalf("empty root mismatch")
	}
	if tree.levels[0] != nil || len(tree.levels) != 1 {
		t.Fatalf("empty tree retained slice: len=%d levels[0]=%v", len(tree.levels), tree.levels[0] != nil)
	}
}

// TestMerkleBuildTreeFromFileDetectsChange checks that size or mtime changes
// during BuildTreeFromFile return ErrSize.
func TestMerkleBuildTreeFromFileDetectsChange(t *testing.T) {
	const ps = 4096
	dir := t.TempDir()
	path := filepath.Join(dir, "live.db")
	if err := os.WriteFile(path, make([]byte, 2*ps), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { testAfterFileRead = nil })

	// Modification time change during read.
	testAfterFileRead = func() {
		future := time.Now().Add(10 * time.Second)
		_ = os.Chtimes(path, future, future)
	}
	if _, err := BuildTreeFromFile(path, ps, 16); !errors.Is(err, ErrSize) {
		t.Errorf("mtime change during read: err = %v, want ErrSize", err)
	}

	// Size change during read.
	testAfterFileRead = func() {
		_ = os.Truncate(path, ps)
	}
	if _, err := BuildTreeFromFile(path, ps, 16); !errors.Is(err, ErrSize) {
		t.Errorf("size change during read: err = %v, want ErrSize", err)
	}
}

func TestMerkleRejections(t *testing.T) {
	// Invalid page sizes on NewTree, BuildTreeFromReader, BuildTreeFromFile.
	for _, ps := range []int{-4096, 0, 1, 256, 511, 513, 4095, 4097, 131072} {
		if _, err := NewTree(ps, 16, nil); !errors.Is(err, ErrSize) {
			t.Errorf("NewTree(%d) err = %v, want ErrSize", ps, err)
		}
		if _, err := BuildTreeFromReader(bytes.NewReader(nil), ps, 16); !errors.Is(err, ErrSize) {
			t.Errorf("BuildTreeFromReader(%d) err = %v, want ErrSize", ps, err)
		}
		if _, err := BuildTreeFromFile("nonexistent", ps, 16); !errors.Is(err, ErrSize) {
			t.Errorf("BuildTreeFromFile(%d) err = %v, want ErrSize", ps, err)
		}
	}

	// Invalid maxPages (0, negative, above MaxTreePages).
	for _, mp := range []int{-1, 0, MaxTreePages + 1} {
		if _, err := NewTree(4096, mp, nil); !errors.Is(err, ErrSize) {
			t.Errorf("NewTree(maxPages=%d) err = %v, want ErrSize", mp, err)
		}
		if _, err := BuildTreeFromReader(bytes.NewReader(nil), 4096, mp); !errors.Is(err, ErrSize) {
			t.Errorf("BuildTreeFromReader(maxPages=%d) err = %v, want ErrSize", mp, err)
		}
		if _, err := BuildTreeFromFile("nonexistent", 4096, mp); !errors.Is(err, ErrSize) {
			t.Errorf("BuildTreeFromFile(maxPages=%d) err = %v, want ErrSize", mp, err)
		}
	}

	// NewTree with leaves exceeding maxPages.
	if _, err := NewTree(4096, 2, make([]Digest, 3)); !errors.Is(err, ErrSize) {
		t.Errorf("NewTree(leaves > maxPages) err = %v, want ErrSize", err)
	}

	// Overflow checks on a 4 KiB tree at the maximum allowed cap (MaxTreePages).
	tree, err := NewTree(4096, MaxTreePages, nil)
	if err != nil {
		t.Fatal(err)
	}
	if tree.PageSize() != 4096 {
		t.Fatalf("PageSize() = %d, want 4096", tree.PageSize())
	}
	if tree.MaxPages() != MaxPlaintextBytes/4096 {
		t.Fatalf("effective MaxPages() = %d, want %d", tree.MaxPages(), MaxPlaintextBytes/4096)
	}

	// Page 0 must be rejected.
	zeroLeaf := LeafHash(make([]byte, 4096))
	if err := tree.Set(0, zeroLeaf); !errors.Is(err, ErrInvalidPageRecord) {
		t.Errorf("Set(0) err = %v, want ErrInvalidPageRecord", err)
	}
	if _, ok := tree.Leaf(0); ok {
		t.Error("Leaf(0) returned ok=true, want false")
	}

	// Truncate(1<<51) signed multiplication wraparound on 64-bit, plus Set overflow boundaries.
	overflowCount := int64(1) << 51
	if int64(int(overflowCount)) == overflowCount {
		if err := tree.Truncate(int(overflowCount)); !errors.Is(err, ErrSize) {
			t.Errorf("Truncate(1<<51) err = %v, want ErrSize", err)
		}
	}
	if err := tree.Set(^uint32(0), zeroLeaf); !errors.Is(err, ErrSize) {
		t.Errorf("Set(MaxUint32) err = %v, want ErrSize", err)
	}
	tooManyPages := uint32(MaxPlaintextBytes/4096) + 1
	if err := tree.Set(tooManyPages, zeroLeaf); !errors.Is(err, ErrSize) {
		t.Errorf("Set(tooManyPages) err = %v, want ErrSize", err)
	}
	if err := tree.Truncate(-1); !errors.Is(err, ErrSize) {
		t.Errorf("Truncate(-1) err = %v, want ErrSize", err)
	}
	if err := tree.Truncate(int(tooManyPages)); !errors.Is(err, ErrSize) {
		t.Errorf("Truncate(tooManyPages) err = %v, want ErrSize", err)
	}

	// Trailing partial page rejected in BuildTreeFromReader and BuildTreeFromFile.
	partial := make([]byte, 4096+17)
	if _, err := BuildTreeFromReader(bytes.NewReader(partial), 4096, 16); !errors.Is(err, ErrSize) {
		t.Errorf("BuildTreeFromReader partial err = %v, want ErrSize", err)
	}
	dir := t.TempDir()
	badFile := filepath.Join(dir, "partial.db")
	if err := os.WriteFile(badFile, partial, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := BuildTreeFromFile(badFile, 4096, 16); !errors.Is(err, ErrSize) {
		t.Errorf("BuildTreeFromFile partial err = %v, want ErrSize", err)
	}

	// Directory rejected by BuildTreeFromFile.
	if _, err := BuildTreeFromFile(dir, 4096, 16); !errors.Is(err, ErrSize) {
		t.Errorf("BuildTreeFromFile dir err = %v, want ErrSize", err)
	}
}

func TestMerkleCloneLeavesAndDiff(t *testing.T) {
	const ps = 512
	leaves := make([]Digest, 10)
	for i := range leaves {
		leaves[i] = LeafHash(makeTestPage(ps, uint64(i+1)))
	}
	origCopy := slices.Clone(leaves)
	a, err := NewTree(ps, 32, leaves)
	if err != nil {
		t.Fatal(err)
	}
	// Mutating caller's input slice must not mutate tree.
	leaves[0] = Digest{}
	gotLeaf, ok := a.Leaf(1)
	if !ok || gotLeaf != origCopy[0] {
		t.Fatalf("input slice aliasing detected")
	}
	// Mutating Leaves() return slice must not mutate tree.
	snap := a.Leaves()
	snap[1] = Digest{}
	if l2, _ := a.Leaf(2); l2 != origCopy[1] {
		t.Fatalf("Leaves() slice aliasing detected")
	}
	if _, ok := a.Leaf(11); ok {
		t.Fatal("Leaf(11) out of range returned ok=true")
	}

	// Clone while dirty must carry pending dirty entries before any update on the clone.
	leaf3New := LeafHash(makeTestPage(ps, 999))
	if err := a.Set(3, leaf3New); err != nil {
		t.Fatal(err)
	}
	b := a.Clone()

	wantALeaves := slices.Clone(origCopy)
	wantALeaves[2] = leaf3New
	freshA, _ := NewTree(ps, 32, wantALeaves)
	wantARoot := freshA.Root()

	// Check clone root BEFORE mutating b, and check original a against independent rebuild.
	if got := b.Root(); got != wantARoot {
		t.Fatalf("Clone root before update = %s, want %s (dirty state lost)", got, wantARoot)
	}
	if got := a.Root(); got != wantARoot {
		t.Fatalf("original root after Clone = %s, want %s", got, wantARoot)
	}

	// Now update page 7 on b and verify both roots against independent rebuilds.
	leaf7New := LeafHash(makeTestPage(ps, 777))
	if err := b.Set(7, leaf7New); err != nil {
		t.Fatal(err)
	}
	wantBLeaves := slices.Clone(wantALeaves)
	wantBLeaves[6] = leaf7New
	freshB, _ := NewTree(ps, 32, wantBLeaves)
	if got, want := b.Root(), freshB.Root(); got != want {
		t.Fatalf("Clone root after update = %s, want %s", got, want)
	}
	if got := a.Root(); got != wantARoot {
		t.Fatalf("original root changed after mutating Clone")
	}

	// Clone while reshape is pending (Truncate before Root).
	if err := b.Truncate(4); err != nil {
		t.Fatal(err)
	}
	bReshapeClone := b.Clone()
	freshB4, _ := NewTree(ps, 32, wantBLeaves[:4])
	if got, want := bReshapeClone.Root(), freshB4.Root(); got != want {
		t.Fatalf("Clone during reshape = %s, want %s", got, want)
	}

	// Restore b for Diff check against a.
	b, _ = NewTree(ps, 32, wantBLeaves)
	if diff := a.Diff(a, 0); len(diff) != 0 {
		t.Errorf("self Diff = %v, want empty", diff)
	}
	if diff := a.Diff(b, 0); !slices.Equal(diff, []uint32{7}) {
		t.Errorf("Diff(a, b) = %v, want [7]", diff)
	}

	// Unequal lengths (3 vs 5) where shared prefix matches except page 2, plus extra pages 4 and 5.
	t3, _ := NewTree(ps, 32, origCopy[:3])
	t5, _ := NewTree(ps, 32, origCopy[:5])
	_ = t5.Set(2, LeafHash(makeTestPage(ps, 2222)))
	if diff := t3.Diff(t5, 0); !slices.Equal(diff, []uint32{2, 4, 5}) {
		t.Errorf("Diff(t3, t5) = %v, want [2 4 5]", diff)
	}
	if diff := t5.Diff(t3, 0); !slices.Equal(diff, []uint32{2, 4, 5}) {
		t.Errorf("Diff(t5, t3) = %v, want [2 4 5]", diff)
	}
	// maxPages cap.
	if diff := t3.Diff(t5, 2); !slices.Equal(diff, []uint32{2, 4}) {
		t.Errorf("Diff(t3, t5, max=2) = %v, want [2 4]", diff)
	}
	// Equal non-power-of-two trees with one shared prefix and two extra pages.
	t5same, _ := NewTree(ps, 32, origCopy[:5])
	if diff := t3.Diff(t5same, 0); !slices.Equal(diff, []uint32{4, 5}) {
		t.Errorf("Diff(t3, t5same) = %v, want [4 5]", diff)
	}
	// Crafted leaf collision across different leaf spans.
	t4, _ := NewTree(ps, 32, origCopy[:4])
	collLeaves := []Digest{origCopy[0], origCopy[1], rawNode(origCopy[2], origCopy[3])}
	t3Coll, _ := NewTree(ps, 32, collLeaves)
	if diff := t3Coll.Diff(t4, 0); !slices.Equal(diff, []uint32{3, 4}) {
		t.Errorf("Diff(t3Coll, t4) = %v, want [3 4]", diff)
	}
	// Both empty.
	e1, _ := NewTree(ps, 32, nil)
	e2, _ := NewTree(ps, 32, nil)
	if diff := e1.Diff(e2, 0); len(diff) != 0 {
		t.Errorf("Diff(empty, empty) = %v, want empty", diff)
	}
}
