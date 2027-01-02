// SPDX-License-Identifier: Apache-2.0

package replica

import (
	"bufio"
	"crypto/sha256"
	"fmt"
	"io"
	"unsafe"
)

// MaxTreePages is the hard upper ceiling on pages an in-memory Merkle Tree may
// hold (1 << 27, matching MaxPageCount). Callers pass a tighter maxPages per
// tree (from a validated manifest or server config) to bound memory allocation.
const MaxTreePages = MaxObjectBytes / MinPageSize

// emptyTreeRoot is RFC 6962 Section 2.1's MTH({}) = SHA-256("").
var emptyTreeRoot = sha256.Sum256(nil)

// testAfterFileRead is an unexported hook used only by tests to simulate a
// concurrent file change between reading and the final Stat in BuildTreeFromFile.
var testAfterFileRead func()

// LeafHash computes the RFC 6962 leaf hash SHA-256(0x00 || page).
func LeafHash(page []byte) Digest {
	h := sha256.New()
	h.Write([]byte{0x00})
	h.Write(page)
	var out Digest
	h.Sum(out[:0])
	return out
}

func nodeHash(l, r Digest) Digest {
	var buf [1 + 32 + 32]byte
	buf[0] = 0x01
	copy(buf[1:33], l[:])
	copy(buf[33:65], r[:])
	return sha256.Sum256(buf[:])
}

func treePageLimit(pageSize, maxPages int) (int, error) {
	if !ValidPageSize(pageSize) {
		return 0, fmt.Errorf("%w: invalid page size %d", ErrSize, pageSize)
	}
	if maxPages <= 0 || maxPages > MaxTreePages {
		return 0, fmt.Errorf("%w: invalid maxPages %d", ErrSize, maxPages)
	}
	return min(maxPages, int(int64(MaxPlaintextBytes)/int64(pageSize))), nil
}

// Tree is an in-memory RFC 6962 binary Merkle tree over database pages in page
// order (ADR-0075 Decision 2). Updates and appends rehash only dirty paths in
// O(k log n); shrinking triggers a full level rebuild on the next Root call.
// Sparse gaps created by Set or Truncate growth are filled with LeafHash of an
// all-zero pageSize page so Tree.Root always equals BuildTreeFromFile.
type Tree struct {
	pageSize int
	maxPages int // effective page cap: min(caller maxPages, MaxPlaintextBytes/pageSize)
	zeroLeaf Digest
	levels   [][]Digest // levels[0] holds leaves
	dirty    []map[int]struct{}
	reshape  bool
}

// NewTree constructs a Merkle tree for pageSize-byte pages bounded by maxPages
// (1..MaxTreePages), initialized with a copy of leaves (nil for an empty tree).
func NewTree(pageSize, maxPages int, leaves []Digest) (*Tree, error) {
	limit, err := treePageLimit(pageSize, maxPages)
	if err != nil {
		return nil, err
	}
	if len(leaves) > limit {
		return nil, fmt.Errorf("%w: leaf count %d exceeds cap %d", ErrSize, len(leaves), limit)
	}
	var cp []Digest
	if len(leaves) > 0 {
		cp = make([]Digest, len(leaves))
		copy(cp, leaves)
	}
	return newTreeOwned(pageSize, maxPages, cp)
}

// newTreeOwned constructs a Tree taking ownership of leaves without copying it.
func newTreeOwned(pageSize, maxPages int, leaves []Digest) (*Tree, error) {
	limit, err := treePageLimit(pageSize, maxPages)
	if err != nil {
		return nil, err
	}
	if len(leaves) > limit {
		return nil, fmt.Errorf("%w: leaf count %d exceeds cap %d", ErrSize, len(leaves), limit)
	}
	t := &Tree{
		pageSize: pageSize,
		maxPages: limit,
		zeroLeaf: LeafHash(make([]byte, pageSize)),
		levels:   [][]Digest{leaves},
	}
	t.rebuild()
	return t, nil
}

// streamTreeRoot computes the RFC 6962 Merkle root over pageSize-byte pages
// streamed from r using O(log n) stack space and one fixed pageSize buffer.
func streamTreeRoot(r io.Reader, pageSize, maxPages int) (int, Digest, error) {
	limit, err := treePageLimit(pageSize, maxPages)
	if err != nil {
		return 0, Digest{}, err
	}
	buf := make([]byte, pageSize)
	var peaks [64]Digest
	var n uint64
	for {
		k, rerr := io.ReadFull(r, buf)
		if rerr == io.EOF && k == 0 {
			break
		}
		if rerr == io.ErrUnexpectedEOF {
			return 0, Digest{}, fmt.Errorf("%w: trailing %d-byte partial page", ErrSize, k)
		}
		if rerr != nil {
			return 0, Digest{}, rerr
		}
		if n >= uint64(limit) {
			return 0, Digest{}, fmt.Errorf("%w: page count exceeds cap %d", ErrSize, limit)
		}
		h, lv := LeafHash(buf), 0
		for (n>>lv)&1 == 1 {
			h, lv = nodeHash(peaks[lv], h), lv+1
		}
		peaks[lv], n = h, n+1
	}
	if n == 0 {
		return 0, emptyTreeRoot, nil
	}
	var root Digest
	for lv, have := 0, false; lv < len(peaks); lv++ {
		if (n>>lv)&1 == 0 {
			continue
		}
		if !have {
			root, have = peaks[lv], true
		} else {
			root = nodeHash(peaks[lv], root)
		}
	}
	return int(n), root, nil
}

// BuildTreeFromReader streams pageSize-byte pages from r up to maxPages and
// builds their Tree. A trailing partial page or count above maxPages returns ErrSize.
func BuildTreeFromReader(r io.Reader, pageSize, maxPages int) (*Tree, error) {
	limit, err := treePageLimit(pageSize, maxPages)
	if err != nil {
		return nil, err
	}
	buf := make([]byte, pageSize)
	var leaves []Digest
	for {
		n, err := io.ReadFull(r, buf)
		if err == io.EOF && n == 0 {
			break
		}
		if err == io.ErrUnexpectedEOF {
			return nil, fmt.Errorf("%w: trailing %d-byte partial page", ErrSize, n)
		}
		if err != nil {
			return nil, err
		}
		if len(leaves) >= limit {
			return nil, fmt.Errorf("%w: page count exceeds cap %d", ErrSize, limit)
		}
		leaves = append(leaves, LeafHash(buf))
	}
	return NewTree(pageSize, maxPages, leaves)
}

// BuildTreeFromFile opens path (rejecting non-regular files and symlinks without
// blocking on FIFOs) and builds its Merkle tree over pageSize-byte pages up to
// maxPages. Callers must hold the file stable or pass a snapshot (for example,
// the Rebuilder's private file or under the daemon's checkpoint lock); detectable
// size or modification-time changes during the read return ErrSize.
func BuildTreeFromFile(path string, pageSize, maxPages int) (*Tree, error) {
	limit, err := treePageLimit(pageSize, maxPages)
	if err != nil {
		return nil, err
	}
	f, fi1, err := openRegularFile(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	if fi1.Size()%int64(pageSize) != 0 {
		return nil, fmt.Errorf("%w: file size %d not a multiple of %d", ErrSize, fi1.Size(), pageSize)
	}
	expectedPages := fi1.Size() / int64(pageSize)
	if expectedPages > int64(limit) {
		return nil, fmt.Errorf("%w: file pages %d exceed cap %d", ErrSize, expectedPages, limit)
	}
	tree, err := BuildTreeFromReader(bufio.NewReaderSize(f, 1<<20), pageSize, maxPages)
	if err != nil {
		return nil, err
	}
	if testAfterFileRead != nil {
		testAfterFileRead()
	}
	fi2, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if int64(tree.Pages()) != expectedPages || fi2.Size() != fi1.Size() || !fi2.ModTime().Equal(fi1.ModTime()) {
		return nil, fmt.Errorf("%w: file %s changed during read", ErrSize, path)
	}
	return tree, nil
}

func (t *Tree) rebuild() {
	clear(t.levels[1:])
	t.levels = t.levels[:1]
	cur := t.levels[0]
	for len(cur) > 1 {
		next := make([]Digest, (len(cur)+1)/2)
		for i := range next {
			if 2*i+1 < len(cur) {
				next[i] = nodeHash(cur[2*i], cur[2*i+1])
			} else {
				next[i] = cur[2*i]
			}
		}
		t.levels = append(t.levels, next)
		cur = next
	}
	clear(t.dirty)
	t.dirty = make([]map[int]struct{}, len(t.levels))
	for i := range t.dirty {
		t.dirty[i] = map[int]struct{}{}
	}
}

// PageSize returns the page size in bytes.
func (t *Tree) PageSize() int { return t.pageSize }

// MaxPages returns the effective maximum number of pages this tree may hold.
func (t *Tree) MaxPages() int { return t.maxPages }

// Pages returns the number of pages (leaves) currently in the tree.
func (t *Tree) Pages() int { return len(t.levels[0]) }

// allocatedHashBytes returns the exact byte capacity currently allocated across
// all hash levels of t.
func (t *Tree) allocatedHashBytes() int64 {
	var total int64
	for _, lv := range t.levels {
		total += int64(cap(lv))
	}
	return total * int64(unsafe.Sizeof(Digest{}))
}

func (t *Tree) levelCap(lv int) int {
	if lv < 0 || lv >= len(t.levels) {
		return 0
	}
	return cap(t.levels[lv])
}

// Leaf returns the leaf hash of 1-based page pgno.
func (t *Tree) Leaf(pgno uint32) (Digest, bool) {
	if pgno == 0 || uint64(pgno) > uint64(len(t.levels[0])) {
		return Digest{}, false
	}
	return t.levels[0][int(pgno)-1], true
}

// Leaves returns a copy of all leaf hashes in page order.
func (t *Tree) Leaves() []Digest {
	out := make([]Digest, len(t.levels[0]))
	copy(out, t.levels[0])
	return out
}

// Set replaces 1-based page pgno's leaf. Growing past the current page count
// fills any skipped pages with LeafHash of an all-zero page. Rejects pgno == 0
// or pgno > MaxPages() before allocating.
func (t *Tree) Set(pgno uint32, leaf Digest) error {
	if pgno == 0 {
		return fmt.Errorf("%w: page number 0", ErrInvalidPageRecord)
	}
	if uint64(pgno) > uint64(t.maxPages) {
		return fmt.Errorf("%w: page %d exceeds cap %d", ErrSize, pgno, t.maxPages)
	}
	idx := int(pgno) - 1
	oldLen := len(t.levels[0])
	if idx >= oldLen {
		newLen := idx + 1
		t.growLeaves(newLen)
		for k := oldLen; k < idx; k++ {
			t.levels[0][k] = t.zeroLeaf
		}
		t.levels[0][idx] = leaf
		if oldLen == 0 || t.reshape || (newLen-oldLen > oldLen && newLen-oldLen > 64) {
			t.reshape = true
			return nil
		}
		for k := oldLen; k <= idx; k++ {
			t.dirty[0][k] = struct{}{}
		}
		return nil
	}
	t.levels[0][idx] = leaf
	if !t.reshape {
		t.dirty[0][idx] = struct{}{}
	}
	return nil
}

// Truncate sets the tree's page count to pageCount. Growing fills new slots
// with LeafHash of an all-zero page; shrinking marks the tree for rebuild and
// compacts the leaf slice when more than half the leaves are removed.
func (t *Tree) Truncate(pageCount int) error {
	if pageCount < 0 || pageCount > t.maxPages {
		return fmt.Errorf("%w: page count %d out of range [0,%d]", ErrSize, pageCount, t.maxPages)
	}
	oldLen := len(t.levels[0])
	if pageCount == oldLen {
		return nil
	}
	if pageCount < oldLen {
		removed := oldLen - pageCount
		if removed > oldLen/2 || cap(t.levels[0]) > 2*pageCount {
			if pageCount == 0 {
				t.levels[0] = nil
			} else {
				compacted := make([]Digest, pageCount)
				copy(compacted, t.levels[0][:pageCount])
				t.levels[0] = compacted
			}
		} else {
			clear(t.levels[0][pageCount:oldLen])
			t.levels[0] = t.levels[0][:pageCount:pageCount]
		}
		t.reshape = true
		return nil
	}
	t.growLeaves(pageCount)
	for k := oldLen; k < pageCount; k++ {
		t.levels[0][k] = t.zeroLeaf
	}
	if oldLen == 0 || t.reshape || (pageCount-oldLen > oldLen && pageCount-oldLen > 64) {
		t.reshape = true
		return nil
	}
	for k := oldLen; k < pageCount; k++ {
		t.dirty[0][k] = struct{}{}
	}
	return nil
}

func (t *Tree) growLeaves(want int) {
	if want <= cap(t.levels[0]) {
		t.levels[0] = t.levels[0][:want]
		return
	}
	newCap := min(t.maxPages, want+want/4+64)
	if newCap < want {
		newCap = want
	}
	grown := make([]Digest, want, newCap)
	copy(grown, t.levels[0])
	t.levels[0] = grown
}

// Root applies any pending updates and returns the RFC 6962 Merkle root.
func (t *Tree) Root() Digest {
	if len(t.levels[0]) == 0 {
		clear(t.levels)
		t.levels = [][]Digest{nil}
		clear(t.dirty)
		t.dirty = []map[int]struct{}{{}}
		t.reshape = false
		return emptyTreeRoot
	}
	if t.reshape {
		t.reshape = false
		t.rebuild()
		return t.levels[len(t.levels)-1][0]
	}
	for lv := 0; len(t.levels[lv]) > 1; lv++ {
		cur := t.levels[lv]
		want := (len(cur) + 1) / 2
		if lv+1 == len(t.levels) {
			t.levels = append(t.levels, make([]Digest, want, want+want/4+16))
			t.dirty = append(t.dirty, map[int]struct{}{})
		} else if len(t.levels[lv+1]) < want {
			next := t.levels[lv+1]
			if want <= cap(next) {
				t.levels[lv+1] = next[:want]
			} else {
				grown := make([]Digest, want, want+want/4+16)
				copy(grown, next)
				t.levels[lv+1] = grown
			}
		}
		for i := range t.dirty[lv] {
			p := i / 2
			if 2*p+1 < len(cur) {
				t.levels[lv+1][p] = nodeHash(cur[2*p], cur[2*p+1])
			} else {
				t.levels[lv+1][p] = cur[2*p]
			}
			t.dirty[lv+1][p] = struct{}{}
		}
		clear(t.dirty[lv])
	}
	clear(t.dirty[len(t.levels)-1])
	return t.levels[len(t.levels)-1][0]
}

// Clone returns an independent deep copy of t (including pending dirty state)
// without mutating t.
func (t *Tree) Clone() *Tree {
	cp := &Tree{
		pageSize: t.pageSize,
		maxPages: t.maxPages,
		zeroLeaf: t.zeroLeaf,
		levels:   make([][]Digest, len(t.levels)),
		dirty:    make([]map[int]struct{}, len(t.dirty)),
		reshape:  t.reshape,
	}
	for i, lv := range t.levels {
		cp.levels[i] = append([]Digest(nil), lv...)
	}
	for i, d := range t.dirty {
		m := make(map[int]struct{}, len(d))
		for k := range d {
			m[k] = struct{}{}
		}
		cp.dirty[i] = m
	}
	return cp
}

// Diff walks t and other top-down, skipping equal aligned subtrees, and returns
// up to maxPages differing 1-based page numbers in ascending order (maxPages <= 0
// returns all differing pages).
func (t *Tree) Diff(other *Tree, maxPages int) []uint32 {
	if t == other {
		return nil
	}
	t.Root()
	other.Root()
	nA, nB := t.Pages(), other.Pages()
	maxN := max(nA, nB)
	if maxN == 0 {
		return nil
	}
	topLv := max(len(t.levels), len(other.levels)) - 1
	var out []uint32
	var walk func(lv, idx int)
	walk = func(lv, idx int) {
		if maxPages > 0 && len(out) >= maxPages {
			return
		}
		start := idx << lv
		if start >= maxN {
			return
		}
		end := (idx + 1) << lv
		if start >= min(nA, nB) {
			limit := min(end, maxN)
			for p := start; p < limit && (maxPages <= 0 || len(out) < maxPages); p++ {
				out = append(out, uint32(p+1))
			}
			return
		}
		// Both trees cover the exact same leaf span iff min(end, nA) == min(end, nB).
		if lv < len(t.levels) && lv < len(other.levels) &&
			idx < len(t.levels[lv]) && idx < len(other.levels[lv]) &&
			min(end, nA) == min(end, nB) &&
			t.levels[lv][idx] == other.levels[lv][idx] {
			return
		}
		if lv == 0 {
			out = append(out, uint32(idx+1))
			return
		}
		walk(lv-1, idx*2)
		walk(lv-1, idx*2+1)
	}
	walk(topLv, 0)
	return out
}
