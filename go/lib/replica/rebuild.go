// SPDX-License-Identifier: Apache-2.0

package replica

import (
	"bufio"
	"bytes"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"unsafe"

	"github.com/varlatch/varlatch/go/lib/backup"
	"github.com/varlatch/varlatch/go/lib/preread"
)

// DefaultMaxTreeBytes is the default working-memory budget for in-memory
// Merkle tree hashes and rollback logs in Rebuilder: 1 GiB on 64-bit builds
// and 384 MiB on 32-bit builds (selected by strconv.IntSize).
//
// Final disk verification streams an O(log n) RFC 6962 root with a fixed 64 KiB
// read buffer (no second tree or leaf slice). At 4 KiB pages (~64 bytes/page in
// steady state, ~96 bytes/page during a large in-place shrink rollback because
// both old and shrunken interior trees can coexist before GC, and ~128 bytes/page
// on worst-case candidate growth holding two full trees):
//   - 64-bit (1 GiB): covers the full 60 GiB MaxPlaintextBytes ceiling in
//     steady state (960 MiB), ~42 GiB on a large in-place shrink (a 60 GiB
//     shrink needs ~480 MiB of extra rollback interior hashes), and ~32 GiB on
//     worst-case candidate growth.
//   - 32-bit (384 MiB): covers ~24 GiB in steady state, ~16 GiB on a large
//     in-place shrink, and ~12 GiB on worst-case candidate growth.
//
// Exceeding MaxTreeBytes stops with ErrSize while keeping the last good prefix
// publishable; callers with more RAM can raise MaxTreeBytes.
const DefaultMaxTreeBytes int64 = (384 << 20) + (strconv.IntSize/64)*(640<<20)

const (
	fixedReadBufBytes = 64 << 10
	digestBytes       = int64(unsafe.Sizeof(Digest{}))
	savedLeafBytes    = int64(unsafe.Sizeof(savedLeaf{}))
)

type savedLeaf struct {
	pgno uint32
	leaf Digest
}

// Package-private test hooks for simulating OS faults and cross-FS publication.
var (
	linkFile              = os.Link
	removeFile            = os.Remove
	testAfterCrossFSStage func(stagedPath string)
	applyPageWrite        = func(f *os.File, data []byte, off int64) (int, error) {
		return f.WriteAt(data, off)
	}
)

// ErrUnsafeOutputDir reports that filepath.Dir(outDBPath) failed the private
// output-directory check (symlink, non-directory, wrong owner UID, or
// group/other write bits set on Unix). Nothing is linked or staged.
var ErrUnsafeOutputDir = errors.New("replica: unsafe output directory")

// PublishedError reports that outDBPath was verified, linked, and directory-
// synced on disk (Result.Published == true), but a subsequent cleanup or Close
// step failed. Callers must check errors.As for *PublishedError, *LinkedError,
// or *OutputConflictError: when any matches, callers must never fall back
// automatically into the same output path.
type PublishedError struct {
	Path   string
	Result RebuildResult
	Err    error
}

func (e *PublishedError) Error() string {
	return fmt.Sprintf("replica: output %s was published, but cleanup failed: %v", e.Path, e.Err)
}

func (e *PublishedError) Unwrap() error { return e.Err }

// OutputConflictError reports that an entry exists at Path after a link
// attempt, but its inode identity did not match the verified source file.
// Rebuilder never unlinks Path; Result.Published stays false, the entry at
// Path did NOT pass verification, and callers must neither use it nor fall
// back automatically into the same Path (an operator must inspect it).
type OutputConflictError struct {
	Path string
	Err  error
}

func (e *OutputConflictError) Error() string {
	return fmt.Sprintf("replica: output %s has an unverified conflicting file: %v", e.Path, e.Err)
}

func (e *OutputConflictError) Unwrap() error { return e.Err }

// TipState is the database-level metadata reported by TipInspector for Check 7.
type TipState struct {
	AuditPosition       AuditPosition
	Idle                bool
	RequiredKeyVersions []int
}

// TipInspector supplies Check 7 database truth without pulling SQLite into
// go/lib/replica (Decision 7). Implementations MUST open dbPath strictly
// read-only (e.g. SQLite "mode=ro" and "immutable=1") and MUST close all
// handles before returning; Finalize re-syncs and re-verifies the file after
// InspectTip returns and refuses publication if it changed.
type TipInspector interface {
	InspectTip(dbPath string) (TipState, error)
}

// ObjectSource provides a chain's base object and sequential segment objects.
type ObjectSource interface {
	Base() (io.ReadCloser, int64, error)
	Segment(seq uint64) ([]byte, error)
	// MaxAvailableSeq reports listing availability, not freshness or
	// authenticity. Explicit restores must check TipSummary.ChainID and LastSeq.
	MaxAvailableSeq() uint64
}

// DirObjectSource reads a chain stored as b.vltrep and <10-digit seq>.vltrep in dir.
type DirObjectSource struct {
	dir    string
	maxSeq uint64
}

// NewDirObjectSource inspects dir and returns a DirObjectSource for its chain.
func NewDirObjectSource(dir string) (*DirObjectSource, error) {
	f, err := preread.Open(dir)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	entries, err := f.ReadDir(-1)
	if err != nil {
		return nil, err
	}
	var maxSeq uint64
	for _, e := range entries {
		name := e.Name()
		if len(name) == 10+len(".vltrep") && strings.HasSuffix(name, ".vltrep") {
			if seq, err := strconv.ParseUint(name[:10], 10, 64); err == nil && seq > maxSeq {
				maxSeq = seq
			}
		}
	}
	return &DirObjectSource{dir: dir, maxSeq: maxSeq}, nil
}

func (d *DirObjectSource) Base() (io.ReadCloser, int64, error) {
	f, fi, err := openReplicaSourceFile(filepath.Join(d.dir, "b.vltrep"))
	if err != nil {
		return nil, 0, err
	}
	return f, fi.Size(), nil
}

func (d *DirObjectSource) Segment(seq uint64) ([]byte, error) {
	if seq == 0 {
		return nil, fmt.Errorf("%w: segment seq 0", ErrSequenceOrder)
	}
	f, fi, err := openReplicaSourceFile(filepath.Join(d.dir, fmt.Sprintf("%010d.vltrep", seq)))
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, fmt.Errorf("%w: missing segment %d", ErrSequenceOrder, seq)
		}
		return nil, err
	}
	defer f.Close()
	if fi.Size() > MaxSegmentObjectBytes {
		return nil, fmt.Errorf("%w: segment %d size %d exceeds %d", ErrSize, seq, fi.Size(), MaxSegmentObjectBytes)
	}
	raw := make([]byte, int(fi.Size()))
	if _, err := io.ReadFull(f, raw); err != nil {
		return nil, fmt.Errorf("%w: reading segment %d: %v", ErrSize, seq, err)
	}
	if err := requireEOF(f); err != nil {
		return nil, err
	}
	return raw, nil
}

func openReplicaSourceFile(path string) (*os.File, os.FileInfo, error) {
	f, err, kept := preread.Kept(path)
	if !kept {
		return openRegularFile(path)
	}
	if err != nil {
		return nil, nil, err
	}
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() {
		_ = f.Close()
		return nil, nil, fmt.Errorf("%w: kept replica object is not a regular file", ErrFormat)
	}
	return f, info, nil
}

func (d *DirObjectSource) MaxAvailableSeq() uint64 { return d.maxSeq }

// MemoryObjectSource is an in-memory ObjectSource.
type MemoryObjectSource struct {
	BaseBytes []byte
	Segments  map[uint64][]byte
}

func (m *MemoryObjectSource) Base() (io.ReadCloser, int64, error) {
	if len(m.BaseBytes) == 0 {
		return nil, 0, fmt.Errorf("%w: empty base object", ErrSize)
	}
	return io.NopCloser(bytes.NewReader(m.BaseBytes)), int64(len(m.BaseBytes)), nil
}

func (m *MemoryObjectSource) Segment(seq uint64) ([]byte, error) {
	b, ok := m.Segments[seq]
	if !ok {
		return nil, fmt.Errorf("%w: missing segment %d", ErrSequenceOrder, seq)
	}
	return bytes.Clone(b), nil
}

func (m *MemoryObjectSource) MaxAvailableSeq() uint64 {
	var maxSeq uint64
	for seq := range m.Segments {
		if seq > maxSeq {
			maxSeq = seq
		}
	}
	return maxSeq
}

// RebuildOptions configures Rebuilder and RebuildChain.
//
// Threat-model precondition: filepath.Dir(outDBPath) belongs exclusively to the
// restoring process. ADR-0075's attacker is the untrusted cloud, not a local
// user with write access to the data directory. On Unix, Finalize enforces a
// real directory owned by os.Geteuid() with mode&0o022 == 0 (returning
// ErrUnsafeOutputDir otherwise); on Windows, the caller must restrict the ACL.
type RebuildOptions struct {
	// MaxSeq is an upper bound on segment sequences applied by RebuildChain;
	// a shorter listing or failing segment stops earlier.
	MaxSeq               *uint64
	Inspector            TipInspector // mandatory Check 7 inspector; nil refuses publication
	Pace                 func(done int64) error
	BeforeExtract        func(total int64) error
	VerifyDiskOnFinalize *bool     // nil defaults to true (Decision 11)
	ChainKey             *ChainKey // optional pre-derived key (caller retains ownership)
	MaxPages             int       // optional database page cap (0 = protocol ceiling)
	MaxTreeBytes         int64     // optional hash/rollback memory cap (0 = DefaultMaxTreeBytes)
}

// TipSummary is the verified state at a chain's last good point.
type TipSummary struct {
	ChainID             ChainID
	InstallationID      string
	LastSeq             uint64
	RestoreID           string
	WireSHA256          Digest
	PageSize            int
	PageCount           uint32
	HostTime            string
	AuditPosition       AuditPosition
	RequiredKeyVersions []int
	StateDigest         Digest
	ConfigJSON          []byte
	FailedChainID       *ChainID
	Release             Release
}

// PrefixStop records the first segment sequence that failed Checks 1-6.
type PrefixStop struct {
	Seq uint64
	Err error
}

// RebuildResult holds the verified last good point, any prefix stop, and
// whether outDBPath was linked on disk.
type RebuildResult struct {
	Tip       TipSummary
	Stopped   *PrefixStop
	Published bool
}

// Rebuilder performs object-by-object chain verification (ADR-0075 Decision 5
// Checks 1-7) and atomic database reconstruction under a private
// ".vltrep-open-*" directory inside scratchDir until Finalize publishes
// outDBPath.
//
// Concurrency, threat-model, and operational requirements:
//   - Calls on a Rebuilder must be serialized (not concurrency-safe).
//   - scratchDir and filepath.Dir(outDBPath) belong exclusively to the
//     restoring process. On Unix, Finalize enforces that filepath.Dir(outDBPath)
//     is a real directory owned by os.Geteuid() with no group or other write
//     bits (ErrUnsafeOutputDir); on Windows, the caller must restrict both ACLs.
//   - Call Close when finished. RemoveStaleTemps(scratchDir) must wait until
//     every Rebuilder and OpenedBase using scratchDir has closed.
//   - Cross-filesystem publication stages a verified copy in
//     filepath.Dir(outDBPath), needing space for a second full database copy.
//     If removing the ".vltrep-partial-*" staging file fails, the error is
//     surfaced (joined before link, or *PublishedError after link); Close does
//     not retry by pathname, leaving cleanup to RemoveStaleTemps once idle.
type Rebuilder struct {
	bek        backup.BEK
	outDBPath  string
	scratchDir string
	opts       RebuildOptions

	chainKey     *ChainKey
	ownsChainKey bool
	baseOpen     *OpenedBase
	workFile     *os.File
	tree         *Tree

	baseApplied    bool
	finalized      bool
	publishErr     error
	closed         bool
	diskErr        error
	chainID        ChainID
	installationID string
	pageSize       int
	lastSeq        uint64
	lastWireSHA256 Digest
	tip            TipSummary
	stopped        *PrefixStop
}

// NewRebuilder creates a Rebuilder that publishes to outDBPath on Finalize.
func NewRebuilder(bek backup.BEK, outDBPath, scratchDir string, opts RebuildOptions) (*Rebuilder, error) {
	if outDBPath == "" {
		return nil, fmt.Errorf("%w: empty output database path", ErrFormat)
	}
	if err := checkOutPath(outDBPath); err != nil {
		return nil, err
	}
	if opts.MaxPages < 0 || opts.MaxPages > MaxTreePages {
		return nil, fmt.Errorf("%w: invalid MaxPages %d", ErrSize, opts.MaxPages)
	}
	if opts.MaxTreeBytes < 0 {
		return nil, fmt.Errorf("%w: invalid MaxTreeBytes %d", ErrSize, opts.MaxTreeBytes)
	}
	if opts.ChainKey != nil && !opts.ChainKey.valid {
		return nil, fmt.Errorf("%w: cleared chain key", ErrIntegrity)
	}
	return &Rebuilder{bek: bek, outDBPath: outDBPath, scratchDir: scratchDir, opts: opts, chainKey: opts.ChainKey}, nil
}

func (rb *Rebuilder) verifyDisk() bool {
	return rb.opts.VerifyDiskOnFinalize == nil || *rb.opts.VerifyDiskOnFinalize
}

func (rb *Rebuilder) maxTreeBytes() int64 {
	if rb.opts.MaxTreeBytes > 0 {
		return rb.opts.MaxTreeBytes
	}
	return DefaultMaxTreeBytes
}

// ApplyBase authenticates and unpacks the base object (Check 1), validates
// header/manifest binding (Check 2), enforces MaxPages and MaxTreeBytes before
// decompression, verifies page count (Check 5) and Merkle digest (Check 6).
func (rb *Rebuilder) ApplyBase(r io.Reader, size int64) (man BaseManifest, err error) {
	if rb.closed || rb.finalized || rb.publishErr != nil {
		return BaseManifest{}, ErrChainStopped
	}
	if rb.baseApplied {
		return BaseManifest{}, fmt.Errorf("%w: base already applied", ErrSequenceOrder)
	}
	if rb.stopped != nil {
		return BaseManifest{}, fmt.Errorf("%w: base previously failed: %w", ErrChainStopped, rb.stopped.Err)
	}
	var (
		ck      = rb.chainKey
		ownsKey bool
		ob      *OpenedBase
		wf      *os.File
		adopted bool
	)
	defer func() {
		if adopted {
			return
		}
		if wf != nil {
			if cerr := wf.Close(); cerr != nil {
				err = errors.Join(err, cerr)
			}
		}
		if ob != nil {
			if cerr := ob.Close(); cerr != nil {
				rb.baseOpen = ob
				err = errors.Join(err, cerr)
			}
		}
		if ownsKey && ck != nil {
			ck.Clear()
		}
		if rb.stopped != nil && err != nil {
			rb.stopped.Err = err
		}
	}()
	fail := func(e error) (BaseManifest, error) {
		rb.stopped = &PrefixStop{Seq: 0, Err: e}
		return BaseManifest{}, e
	}
	if r == nil || size < 0 || size > MaxObjectBytes {
		return fail(fmt.Errorf("%w: invalid base input (size %d)", ErrSize, size))
	}
	hdr, err := ParseHeader(r)
	if err != nil {
		return fail(err)
	}
	if _, err := basePlainSize(hdr, size); err != nil {
		return fail(err)
	}
	if ck == nil {
		if ck, err = DeriveChainKey(rb.bek, hdr.ChainSalt); err != nil {
			return fail(err)
		}
		ownsKey = true
	}
	checkBaseManifest := func(m BaseManifest) error {
		return validateBaseLimits(m, rb.opts.MaxPages, rb.maxTreeBytes())
	}
	if ob, err = openBaseReaderChecked(r, size, hdr, ck, rb.scratchDir, OpenBaseOptions{
		Pace: rb.opts.Pace, BeforeExtract: rb.opts.BeforeExtract,
	}, checkBaseManifest); err != nil {
		return fail(err)
	}
	man = ob.Manifest
	tree, err := buildTreeFromBaseFile(ob.PagesPath(), man.PageSize, int(man.PageCount))
	if err != nil {
		return fail(err)
	}
	if err := validateBaseCheck56(man, tree.Pages(), tree.Root()); err != nil {
		return fail(err)
	}
	if wf, err = os.OpenFile(ob.PagesPath(), os.O_RDWR, 0); err != nil {
		return fail(err)
	}

	adopted = true
	rb.chainKey, rb.ownsChainKey, rb.baseOpen, rb.workFile, rb.tree = ck, ownsKey, ob, wf, tree
	rb.baseApplied, rb.chainID, rb.installationID, rb.pageSize = true, man.ChainID, man.InstallationID, man.PageSize
	rb.lastSeq, rb.lastWireSHA256 = 0, ob.SHA256
	rb.tip = TipSummary{
		ChainID: man.ChainID, InstallationID: man.InstallationID, LastSeq: 0,
		RestoreID: RestoreID(man.ChainID, 0), WireSHA256: ob.SHA256, PageSize: man.PageSize,
		PageCount: man.PageCount, HostTime: man.HostTime, AuditPosition: man.AuditPosition,
		RequiredKeyVersions: slices.Clone(man.RequiredKeyVersions), StateDigest: man.StateDigest,
		ConfigJSON: bytes.Clone(ob.ConfigJSON), FailedChainID: cloneChainIDPtr(man.FailedChainID), Release: man.Release,
	}
	return man, nil
}

// ApplySegment authenticates raw through OpenSegment, checks Checks 2-6
// speculatively before writing to disk, and permanently stops on any failure.
func (rb *Rebuilder) ApplySegment(raw []byte) (SegmentManifest, error) {
	if rb.closed || rb.finalized || rb.publishErr != nil {
		return SegmentManifest{}, ErrChainStopped
	}
	if rb.stopped != nil {
		return SegmentManifest{}, fmt.Errorf("%w: stopped at seq %d: %w", ErrChainStopped, rb.stopped.Seq, rb.stopped.Err)
	}
	if !rb.baseApplied {
		return SegmentManifest{}, fmt.Errorf("%w: apply base before segments", ErrSequenceOrder)
	}
	if rb.lastSeq == math.MaxUint64 {
		return rb.recordStop(math.MaxUint64, fmt.Errorf("%w: sequence overflow", ErrSequenceOrder))
	}
	wantSeq := rb.lastSeq + 1
	seg, err := OpenSegment(raw, rb.pageSize, rb.chainKey)
	if err != nil {
		return rb.recordStop(wantSeq, err)
	}
	man := seg.Manifest
	if err := validateSegmentChecks2to5(man, rb.chainID, rb.installationID, wantSeq, rb.lastWireSHA256, rb.tree.Pages(), rb.pageSize, rb.opts.MaxPages); err != nil {
		return rb.recordStop(wantSeq, err)
	}
	if err := rb.checkSegmentTreeBudget(man.PageCount, len(seg.Pages)); err != nil {
		return rb.recordStop(wantSeq, err)
	}
	nextTree, err := applySegmentSpeculative(rb.tree, man.PageCount, seg.Pages, man.StateDigest)
	if err != nil {
		return rb.recordStop(wantSeq, err)
	}
	if err := applyPagesToFile(rb.workFile, rb.pageSize, man.PageCount, seg.Pages); err != nil {
		rb.diskErr = err
		return rb.recordStop(wantSeq, err)
	}

	rb.tree, rb.lastSeq, rb.lastWireSHA256 = nextTree, man.Seq, seg.SHA256
	rb.tip.LastSeq, rb.tip.RestoreID, rb.tip.WireSHA256 = man.Seq, RestoreID(rb.chainID, man.Seq), seg.SHA256
	rb.tip.PageCount, rb.tip.HostTime, rb.tip.AuditPosition = man.PageCount, man.HostTime, man.AuditPosition
	rb.tip.RequiredKeyVersions, rb.tip.StateDigest = slices.Clone(man.RequiredKeyVersions), man.StateDigest
	if len(seg.ConfigJSON) > 0 {
		rb.tip.ConfigJSON = bytes.Clone(seg.ConfigJSON)
	}
	return man, nil
}

func (rb *Rebuilder) recordStop(seq uint64, err error) (SegmentManifest, error) {
	rb.stopped = &PrefixStop{Seq: seq, Err: err}
	return SegmentManifest{}, err
}

// Finalize syncs and verifies the working database, runs mandatory Check 7 via
// Inspector, re-syncs and re-verifies while holding the verified fd open across
// publication, checks the linked output's inode identity, and publishes
// outDBPath. A failed publication is terminal. When Check 7 or pre-link checks
// fail, Result.Published is false while Result preserves authenticated tip
// metadata (including FailedChainID). Caller rule: when errors.As matches
// *PublishedError, *LinkedError, or *OutputConflictError, callers must never
// fall back automatically into the same output path.
func (rb *Rebuilder) Finalize() (RebuildResult, error) {
	if rb.closed || rb.finalized {
		return RebuildResult{}, ErrChainStopped
	}
	if rb.publishErr != nil {
		return rb.buildResult(false), fmt.Errorf("%w: previous publish failed: %w", ErrChainStopped, rb.publishErr)
	}
	if !rb.baseApplied {
		if rb.stopped != nil {
			return RebuildResult{}, rb.stopped.Err
		}
		return RebuildResult{}, fmt.Errorf("%w: no base applied", ErrSequenceOrder)
	}
	res := rb.buildResult(false)
	if rb.opts.Inspector == nil {
		return res, fmt.Errorf("%w: nil TipInspector", ErrFormat)
	}
	if rb.diskErr != nil {
		return res, fmt.Errorf("%w: working db corrupted by earlier write error: %w", ErrIntegrity, rb.diskErr)
	}
	if err := checkOutputDir(filepath.Dir(rb.outDBPath)); err != nil {
		return res, err
	}
	if err := rb.workFile.Sync(); err != nil {
		return res, err
	}
	workPath, wantBytes := rb.baseOpen.PagesPath(), int64(rb.tip.PageCount)*int64(rb.pageSize)
	fiBefore, err := rb.workFile.Stat()
	if err != nil {
		return res, err
	}
	if fiBefore.Size() != wantBytes {
		return res, fmt.Errorf("%w: working db size %d != %d", ErrPageCountMismatch, fiBefore.Size(), wantBytes)
	}
	verifyDisk := rb.verifyDisk()
	if verifyDisk {
		vfPre, _, err := rb.openAndVerifyFile(workPath)
		if err != nil {
			return res, err
		}
		_ = vfPre.Close()
	}
	ts, err := rb.opts.Inspector.InspectTip(workPath)
	if err != nil {
		return res, err
	}
	if err := rb.checkTipState(ts); err != nil {
		return res, err
	}
	if err := rb.workFile.Sync(); err != nil {
		return res, err
	}
	fiAfter, err := rb.workFile.Stat()
	if err != nil {
		return res, err
	}
	fiPath, err := os.Lstat(workPath)
	if err != nil {
		return res, err
	}
	if !os.SameFile(fiAfter, fiPath) {
		return res, fmt.Errorf("%w: working db replaced during inspection", ErrIntegrity)
	}
	if fiAfter.Size() != wantBytes {
		return res, fmt.Errorf("%w: working db size changed during inspection (%d != %d)", ErrPageCountMismatch, fiAfter.Size(), wantBytes)
	}
	vf, vfi, err := rb.openVerifiedPostInspect(workPath, verifyDisk, fiBefore, fiAfter, wantBytes)
	if err != nil {
		return res, err
	}
	defer func() {
		if vf != nil {
			_ = vf.Close()
		}
	}()
	if !os.SameFile(fiAfter, vfi) {
		return res, fmt.Errorf("%w: verified working db inode differs from workFile", ErrIntegrity)
	}
	if err := rb.workFile.Close(); err != nil {
		rb.workFile, rb.publishErr = nil, err
		return res, err
	}
	rb.workFile = nil

	pub := rb.publishVerified(workPath, &vf, vfi, verifyDisk)
	if !pub.published {
		rb.publishErr = pub.err
		return res, pub.err
	}
	rb.finalized, res = true, rb.buildResult(true)
	if pub.syncErr != nil {
		resCopy := rb.buildResult(true)
		le := &LinkedError{Path: rb.outDBPath, Result: &resCopy, Err: pub.syncErr}
		retErr := errors.Join(le, pub.cleanupErr)
		if pub.cleanupErr == nil {
			retErr = le
		}
		rb.publishErr = retErr
		return res, retErr
	}
	if pub.cleanupErr != nil {
		pe := &PublishedError{Path: rb.outDBPath, Result: rb.buildResult(true), Err: pub.cleanupErr}
		rb.publishErr = pe
		return res, pe
	}
	return res, nil
}

func (rb *Rebuilder) checkTipState(ts TipState) error {
	return validateTipState(ts, rb.tip.AuditPosition, rb.tip.RequiredKeyVersions)
}

func validateTipState(ts TipState, wantAudit AuditPosition, wantKeys []int) error {
	if !ts.Idle {
		return fmt.Errorf("%w: rebuilt tip is not idle", ErrNotIdle)
	}
	if ts.AuditPosition != wantAudit {
		return fmt.Errorf("%w: disk audit %+v != manifest %+v", ErrAuditPositionMismatch, ts.AuditPosition, wantAudit)
	}
	if !equalKeyVersionSets(ts.RequiredKeyVersions, wantKeys) {
		return fmt.Errorf("%w: disk key versions %v != manifest %v", ErrKeyVersionsMismatch, ts.RequiredKeyVersions, wantKeys)
	}
	return nil
}

func validateBaseLimits(man BaseManifest, maxPages int, maxTreeBytes int64) error {
	if maxPages > 0 && int(man.PageCount) > maxPages {
		return fmt.Errorf("%w: base pageCount %d exceeds MaxPages %d", ErrSize, man.PageCount, maxPages)
	}
	return checkBaseBudget(int(man.PageCount), maxTreeBytes)
}

func validateBaseCheck56(man BaseManifest, gotPages int, gotRoot Digest) error {
	if gotPages != int(man.PageCount) {
		return fmt.Errorf("%w: base file pages %d != manifest %d", ErrPageCountMismatch, gotPages, man.PageCount)
	}
	if gotRoot != man.StateDigest {
		return fmt.Errorf("%w: base stateDigest mismatch", ErrDigestMismatch)
	}
	return nil
}

func validateSegmentChecks2to5(man SegmentManifest, chainID ChainID, instID string, wantSeq uint64, lastWireSHA256 Digest, curPages, pageSize, maxPages int) error {
	if int64(man.PageCount)*int64(pageSize) > MaxPlaintextBytes {
		return fmt.Errorf("%w: segment pageCount %d * pageSize %d exceeds %d", ErrSize, man.PageCount, pageSize, int64(MaxPlaintextBytes))
	}
	if man.ChainID != chainID {
		return fmt.Errorf("%w: segment chainId %s != base %s", ErrChainMismatch, man.ChainID, chainID)
	}
	if man.InstallationID != instID {
		return fmt.Errorf("%w: segment installationId %q != base %q", ErrInstallationMismatch, man.InstallationID, instID)
	}
	if man.Seq != wantSeq {
		return fmt.Errorf("%w: got seq %d, want %d", ErrSequenceOrder, man.Seq, wantSeq)
	}
	if man.PrevSHA256 != lastWireSHA256 {
		return fmt.Errorf("%w: segment %d prevSha256 mismatch", ErrPrevHashMismatch, man.Seq)
	}
	if maxPages > 0 && int(man.PageCount) > maxPages {
		return fmt.Errorf("%w: segment %d pageCount %d exceeds MaxPages %d", ErrSize, man.Seq, man.PageCount, maxPages)
	}
	if man.Commits == 0 && int(man.PageCount) != curPages {
		return fmt.Errorf("%w: heartbeat changed pageCount from %d to %d", ErrPageCountMismatch, curPages, man.PageCount)
	}
	return nil
}

func (rb *Rebuilder) openVerifiedPostInspect(workPath string, verifyDisk bool, fiBefore, fiAfter os.FileInfo, wantBytes int64) (*os.File, os.FileInfo, error) {
	if verifyDisk {
		return rb.openAndVerifyFile(workPath)
	}
	if !fiAfter.ModTime().Equal(fiBefore.ModTime()) {
		return nil, nil, fmt.Errorf("%w: working db modified during inspection", ErrIntegrity)
	}
	vf, vfi, err := openRegularFile(workPath)
	if err != nil {
		return nil, nil, err
	}
	if vfi.Size() != wantBytes {
		_ = vf.Close()
		return nil, nil, fmt.Errorf("%w: working db size changed during open", ErrPageCountMismatch)
	}
	return vf, vfi, nil
}

// openAndVerifyFile opens path as a regular file, streams an O(log n) RFC 6962
// root check, verifies size/mtime stability, and returns the still-open fd.
func (rb *Rebuilder) openAndVerifyFile(path string) (*os.File, os.FileInfo, error) {
	f, fi1, err := openRegularFile(path)
	if err != nil {
		return nil, nil, err
	}
	keep := false
	defer func() {
		if !keep {
			_ = f.Close()
		}
	}()
	if wantBytes := int64(rb.tip.PageCount) * int64(rb.pageSize); fi1.Size() != wantBytes {
		return nil, nil, fmt.Errorf("%w: disk file size %d != %d", ErrPageCountMismatch, fi1.Size(), wantBytes)
	}
	pages, root, err := streamTreeRoot(bufio.NewReaderSize(f, fixedReadBufBytes), rb.pageSize, max(int(rb.tip.PageCount), 1))
	if err != nil {
		return nil, nil, err
	}
	if testAfterFileRead != nil {
		testAfterFileRead()
	}
	fi2, err := f.Stat()
	if err != nil {
		return nil, nil, err
	}
	if fi2.Size() != fi1.Size() || !fi2.ModTime().Equal(fi1.ModTime()) {
		return nil, nil, fmt.Errorf("%w: file %s changed during read", ErrSize, path)
	}
	if pages != int(rb.tip.PageCount) {
		return nil, nil, fmt.Errorf("%w: disk pages %d != tip %d", ErrPageCountMismatch, pages, rb.tip.PageCount)
	}
	if root != rb.tip.StateDigest {
		return nil, nil, fmt.Errorf("%w: disk stateDigest disagrees with tip manifest", ErrDigestMismatch)
	}
	keep = true
	return f, fi2, nil
}

// Close closes workFile, clears any owned ChainKey, and removes scratch.
// Leftover cross-filesystem ".vltrep-partial-*" files are not retried by
// pathname here; reclaim them with RemoveStaleTemps once no publish is active.
func (rb *Rebuilder) Close() error {
	if rb == nil {
		return nil
	}
	rb.closed = true
	var errs []error
	if rb.workFile != nil {
		if err := rb.workFile.Close(); err != nil {
			errs = append(errs, err)
		}
		rb.workFile = nil
	}
	if rb.ownsChainKey && rb.chainKey != nil {
		rb.chainKey.Clear()
		rb.chainKey, rb.ownsChainKey = nil, false
	}
	if rb.baseOpen != nil {
		if err := rb.baseOpen.Close(); err != nil {
			errs = append(errs, err)
		} else {
			rb.baseOpen = nil
		}
	}
	return errors.Join(errs...)
}

func (rb *Rebuilder) buildResult(published bool) RebuildResult {
	res := RebuildResult{Tip: rb.cloneTip(), Published: published}
	if rb.stopped != nil {
		cp := *rb.stopped
		res.Stopped = &cp
	}
	return res
}

func (rb *Rebuilder) cloneTip() TipSummary {
	t := rb.tip
	t.RequiredKeyVersions = slices.Clone(t.RequiredKeyVersions)
	t.ConfigJSON = bytes.Clone(t.ConfigJSON)
	t.FailedChainID = cloneChainIDPtr(t.FailedChainID)
	return t
}

// RebuildChain verifies and rebuilds a chain from src into outDBPath, stopping
// at opts.MaxSeq (an upper bound) or the first failing segment, and running
// mandatory Check 7 via opts.Inspector. If publication succeeds and deferred
// Close fails, it returns *PublishedError (or joins into *LinkedError).
// Callers must never fall back automatically into outDBPath when errors.As
// matches *PublishedError, *LinkedError, or *OutputConflictError.
func RebuildChain(src ObjectSource, bek backup.BEK, outDBPath, scratchDir string, opts RebuildOptions) (res RebuildResult, err error) {
	if src == nil || opts.Inspector == nil {
		return RebuildResult{}, fmt.Errorf("%w: RebuildChain requires non-nil source and TipInspector", ErrFormat)
	}
	rb, err := NewRebuilder(bek, outDBPath, scratchDir, opts)
	if err != nil {
		return RebuildResult{}, err
	}
	defer func() {
		if cerr := rb.Close(); cerr != nil {
			if res.Published {
				var le *LinkedError
				var pe *PublishedError
				if errors.As(err, &le) {
					err = errors.Join(err, cerr)
				} else if errors.As(err, &pe) {
					pe.Err = errors.Join(pe.Err, cerr)
				} else {
					err = &PublishedError{Path: outDBPath, Result: res, Err: cerr}
				}
			} else {
				err = errors.Join(err, cerr)
			}
		}
	}()

	if err := func() error {
		baseRC, baseSize, err := src.Base()
		if err != nil {
			return err
		}
		defer func() { _ = baseRC.Close() }()
		_, err = rb.ApplyBase(baseRC, baseSize)
		return err
	}(); err != nil {
		return RebuildResult{}, err
	}

	maxSeq := src.MaxAvailableSeq()
	if opts.MaxSeq != nil && *opts.MaxSeq < maxSeq {
		maxSeq = *opts.MaxSeq
	}
	for seq := uint64(1); seq <= maxSeq; seq++ {
		raw, err := src.Segment(seq)
		if err != nil {
			_, _ = rb.recordStop(seq, err)
			break
		}
		if _, err := rb.ApplySegment(raw); err != nil {
			break
		}
	}
	return rb.Finalize()
}

// buildTreeFromBaseFile builds the base Merkle tree with an exact preallocated
// leaf slice and fixed 64 KiB read buffer (no append doubling or double copy).
func buildTreeFromBaseFile(path string, pageSize, expectedPages int) (*Tree, error) {
	f, fi1, err := openRegularFile(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	if wantBytes := int64(expectedPages) * int64(pageSize); fi1.Size() != wantBytes {
		return nil, fmt.Errorf("%w: base file size %d != %d", ErrPageCountMismatch, fi1.Size(), wantBytes)
	}
	var leaves []Digest
	if expectedPages > 0 {
		leaves = make([]Digest, expectedPages)
		br, buf := bufio.NewReaderSize(f, fixedReadBufBytes), make([]byte, pageSize)
		for i := range expectedPages {
			if _, err := io.ReadFull(br, buf); err != nil {
				return nil, fmt.Errorf("%w: reading base page %d: %v", ErrSize, i+1, err)
			}
			leaves[i] = LeafHash(buf)
		}
		if err := requireEOF(br); err != nil {
			return nil, err
		}
	}
	fi2, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if fi2.Size() != fi1.Size() || !fi2.ModTime().Equal(fi1.ModTime()) {
		return nil, fmt.Errorf("%w: base file %s changed during read", ErrSize, path)
	}
	return newTreeOwned(pageSize, max(expectedPages, 1), leaves)
}

func treeHashBytes(pages int64) int64 {
	if pages <= 0 {
		return 0
	}
	return pages*digestBytes + treeInteriorBytes(pages)
}

func treeInteriorBytes(pages int64) int64 {
	var total int64
	for cur := pages; cur > 1; {
		cur = (cur + 1) / 2
		total += cur
	}
	return total * digestBytes
}

func checkBaseBudget(pages int, maxTreeBytes int64) error {
	if maxTreeBytes <= 0 {
		maxTreeBytes = DefaultMaxTreeBytes
	}
	if projected := treeHashBytes(int64(pages)); projected > maxTreeBytes {
		return fmt.Errorf("%w: base projected tree memory %d exceeds MaxTreeBytes %d", ErrSize, projected, maxTreeBytes)
	}
	return nil
}

// treeCapacityState is a Merkle Tree's page count, page cap, and per-level
// hash slice capacities, which the tree's memory budget is computed from.
type treeCapacityState struct {
	pages     int
	maxPages  int
	levelCaps []int
}

func treeCapacityOf(t *Tree) treeCapacityState {
	caps := make([]int, len(t.levels))
	for i, lv := range t.levels {
		caps[i] = cap(lv)
	}
	return treeCapacityState{pages: t.Pages(), maxPages: t.MaxPages(), levelCaps: caps}
}

func (c treeCapacityState) levelCap(lv int) int {
	if lv < 0 || lv >= len(c.levelCaps) {
		return 0
	}
	return c.levelCaps[lv]
}

func (c treeCapacityState) allocatedHashBytes() int64 {
	var total int64
	for _, n := range c.levelCaps {
		total += int64(n)
	}
	return total * digestBytes
}

func (c treeCapacityState) inPlacePeakBytes(newN int64) int64 {
	oldN, live := int64(c.pages), c.allocatedHashBytes()
	if newN == oldN {
		return live
	}
	if newN < oldN {
		// Speculative shrink keeps origLeaves intact (zero second leaf array on
		// rollback, zero truncatedTail copy). Peak during rollback holds
		// origLeaves plus old and shrunken interior trees; peak on commit
		// compaction overlaps origLeaves with the newN compacted leaf copy.
		cap0 := int64(c.levelCap(0))
		rollbackPeak := cap0*digestBytes + treeInteriorBytes(oldN) + treeInteriorBytes(newN)
		compactPeak := (cap0+newN)*digestBytes + treeInteriorBytes(newN)
		return max(live, rollbackPeak, compactPeak)
	}
	oldCap0 := int64(c.levelCap(0))
	cap0, maxOverlap := oldCap0, int64(0)
	if newN > oldCap0 {
		cap0 = min(int64(c.maxPages), max(newN, newN+newN/4+64))
		maxOverlap = oldCap0 * digestBytes
	}
	total := cap0 * digestBytes
	for lv, cur := 1, newN; cur > 1; lv++ {
		want, oldCap := (cur+1)/2, int64(c.levelCap(lv))
		lvCap := oldCap
		if want > oldCap {
			lvCap = want + want/4 + 16
			maxOverlap = max(maxOverlap, oldCap*digestBytes)
		}
		total += lvCap * digestBytes
		cur = want
	}
	return max(live, total+maxOverlap)
}

func checkSegmentBudget(st treeCapacityState, newCount uint32, changedPages int, maxTreeBytes int64) error {
	if maxTreeBytes <= 0 {
		maxTreeBytes = DefaultMaxTreeBytes
	}
	newN := int64(newCount)
	var projected int64
	if newN > int64(st.maxPages) {
		projected = st.allocatedHashBytes() + treeHashBytes(newN)
	} else {
		projected = st.inPlacePeakBytes(newN) + int64(changedPages)*savedLeafBytes
	}
	if projected > maxTreeBytes {
		return fmt.Errorf("%w: segment projected tree memory %d exceeds MaxTreeBytes %d", ErrSize, projected, maxTreeBytes)
	}
	return nil
}

func (rb *Rebuilder) checkSegmentTreeBudget(newCount uint32, changedPages int) error {
	return checkSegmentBudget(treeCapacityOf(rb.tree), newCount, changedPages, rb.maxTreeBytes())
}

func inPlaceTreePeakBytes(t *Tree, newN int64) int64 {
	return treeCapacityOf(t).inPlacePeakBytes(newN)
}

func applySegmentSpeculative(t *Tree, pageCount uint32, pages []PageImage, wantRoot Digest) (*Tree, error) {
	newCount := int(pageCount)
	if newCount > t.MaxPages() {
		leaves := make([]Digest, newCount)
		oldCount := t.Pages()
		copy(leaves[:oldCount], t.levels[0])
		for i := oldCount; i < newCount; i++ {
			leaves[i] = t.zeroLeaf
		}
		for _, p := range pages {
			if p.Pgno == 0 || int(p.Pgno) > newCount {
				return nil, fmt.Errorf("%w: page %d out of range [1,%d]", ErrInvalidPageRecord, p.Pgno, newCount)
			}
			leaves[int(p.Pgno)-1] = LeafHash(p.Data)
		}
		cand, err := newTreeOwned(t.PageSize(), newCount, leaves)
		if err != nil {
			return nil, err
		}
		if cand.Root() != wantRoot {
			return nil, fmt.Errorf("%w: segment stateDigest mismatch", ErrDigestMismatch)
		}
		return cand, nil
	}

	oldCount := t.Pages()
	overwritten := make([]savedLeaf, 0, len(pages))
	for _, p := range pages {
		if prev, ok := t.Leaf(p.Pgno); ok {
			overwritten = append(overwritten, savedLeaf{pgno: p.Pgno, leaf: prev})
		}
	}
	if newCount < oldCount {
		// Reuse origLeaves without clipping or compacting until Check 6 passes,
		// so rollback needs zero extra leaf allocation and zero tail copy.
		origLeaves := t.levels[0]
		if newCount == 0 {
			t.levels[0] = nil
		} else {
			t.levels[0] = origLeaves[:newCount]
		}
		var err error
		for _, p := range pages {
			if p.Pgno == 0 || int(p.Pgno) > newCount {
				err = fmt.Errorf("%w: page %d out of range [1,%d]", ErrInvalidPageRecord, p.Pgno, newCount)
				break
			}
			t.levels[0][int(p.Pgno)-1] = LeafHash(p.Data)
		}
		t.reshape = true
		if err == nil && t.Root() != wantRoot {
			err = fmt.Errorf("%w: segment stateDigest mismatch", ErrDigestMismatch)
		}
		if err != nil {
			t.levels[0] = origLeaves
			for _, s := range overwritten {
				t.levels[0][int(s.pgno)-1] = s.leaf
			}
			t.reshape = true
			t.Root()
			return nil, err
		}
		if newCount > 0 {
			if oldCount-newCount > oldCount/2 || cap(origLeaves) > 2*newCount {
				compacted := make([]Digest, newCount)
				copy(compacted, t.levels[0])
				t.levels[0] = compacted
			} else {
				clear(origLeaves[newCount:oldCount])
				t.levels[0] = origLeaves[:newCount:newCount]
			}
		}
		return t, nil
	}

	err := t.Truncate(newCount)
	for i := 0; err == nil && i < len(pages); i++ {
		err = t.Set(pages[i].Pgno, LeafHash(pages[i].Data))
	}
	if err == nil && t.Root() != wantRoot {
		err = fmt.Errorf("%w: segment stateDigest mismatch", ErrDigestMismatch)
	}
	if err != nil {
		_ = t.Truncate(oldCount)
		for _, s := range overwritten {
			_ = t.Set(s.pgno, s.leaf)
		}
		t.Root()
		return nil, err
	}
	return t, nil
}

func applyPagesToFile(f *os.File, pageSize int, pageCount uint32, pages []PageImage) error {
	wantSize := int64(pageCount) * int64(pageSize)
	for _, p := range pages {
		if _, err := applyPageWrite(f, p.Data, int64(p.Pgno-1)*int64(pageSize)); err != nil {
			return err
		}
	}
	fi, err := f.Stat()
	if err != nil {
		return err
	}
	if fi.Size() != wantSize {
		return f.Truncate(wantSize)
	}
	return nil
}

type publishOutcome struct {
	published  bool
	syncErr    error
	cleanupErr error
	err        error
}

func (rb *Rebuilder) publishVerified(srcPath string, verifiedFD **os.File, verifiedFI os.FileInfo, verifyDisk bool) publishOutcome {
	if err := checkOutputDir(filepath.Dir(rb.outDBPath)); err != nil {
		return publishOutcome{err: err}
	}
	if err := linkFile(srcPath, rb.outDBPath); err == nil {
		if idErr := verifyLinkedIdentity(rb.outDBPath, verifiedFI); idErr != nil {
			return publishOutcome{err: idErr}
		}
		_ = (*verifiedFD).Close()
		*verifiedFD = nil
		if serr := syncDir(filepath.Dir(rb.outDBPath)); serr != nil {
			return publishOutcome{published: true, syncErr: serr}
		}
		return publishOutcome{published: true}
	} else if errors.Is(err, os.ErrExist) {
		return publishOutcome{err: err}
	}
	return rb.publishCrossFS(verifiedFD, verifyDisk)
}

func (rb *Rebuilder) publishCrossFS(srcFD **os.File, verifyDisk bool) publishOutcome {
	if err := checkOutPath(rb.outDBPath); err != nil {
		return publishOutcome{err: err}
	}
	if _, err := (*srcFD).Seek(0, io.SeekStart); err != nil {
		return publishOutcome{err: err}
	}
	var suf [8]byte
	if _, err := rand.Read(suf[:]); err != nil {
		return publishOutcome{err: err}
	}
	dir := filepath.Dir(rb.outDBPath)
	partial := filepath.Join(dir, fmt.Sprintf("%s%x", partialPrefix, suf))
	f, err := os.OpenFile(partial, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return publishOutcome{err: err}
	}
	cleanupPartial := func() error {
		if rerr := removeFile(partial); rerr != nil && !errors.Is(rerr, os.ErrNotExist) {
			return rerr
		}
		return nil
	}
	failBeforeLink := func(mainErr error) publishOutcome {
		if f != nil {
			_ = f.Close()
			f = nil
		}
		return publishOutcome{err: errors.Join(mainErr, cleanupPartial())}
	}
	bw := bufio.NewWriterSize(f, fixedReadBufBytes)
	if _, err := io.Copy(bw, *srcFD); err != nil {
		return failBeforeLink(err)
	}
	if err := bw.Flush(); err != nil {
		return failBeforeLink(err)
	}
	if err := f.Sync(); err != nil {
		return failBeforeLink(err)
	}
	if err := f.Close(); err != nil {
		f = nil
		return failBeforeLink(err)
	}
	f = nil
	_ = (*srcFD).Close()
	*srcFD = nil

	if testAfterCrossFSStage != nil {
		testAfterCrossFSStage(partial)
	}
	var (
		svf  *os.File
		svfi os.FileInfo
	)
	if verifyDisk {
		if svf, svfi, err = rb.openAndVerifyFile(partial); err != nil {
			return failBeforeLink(err)
		}
	} else {
		if svf, svfi, err = openRegularFile(partial); err != nil {
			return failBeforeLink(err)
		}
		if wantBytes := int64(rb.tip.PageCount) * int64(rb.pageSize); svfi.Size() != wantBytes {
			_ = svf.Close()
			return failBeforeLink(fmt.Errorf("%w: staged file size %d != %d", ErrPageCountMismatch, svfi.Size(), wantBytes))
		}
	}
	if err := os.Link(partial, rb.outDBPath); err != nil {
		_ = svf.Close()
		return failBeforeLink(err)
	}
	if idErr := verifyLinkedIdentity(rb.outDBPath, svfi); idErr != nil {
		_ = svf.Close()
		return failBeforeLink(idErr)
	}
	_ = svf.Close()

	syncErr := syncDir(dir)
	rmErr := cleanupPartial()
	return publishOutcome{published: true, syncErr: syncErr, cleanupErr: rmErr}
}

func verifyLinkedIdentity(outPath string, verifiedFI os.FileInfo) error {
	outFI, err := os.Lstat(outPath)
	if err != nil {
		return &OutputConflictError{Path: outPath, Err: fmt.Errorf("%w: lstat linked output: %v", ErrIntegrity, err)}
	}
	if os.SameFile(verifiedFI, outFI) {
		return nil
	}
	return &OutputConflictError{Path: outPath, Err: fmt.Errorf("%w: linked output inode differs from verified source", ErrIntegrity)}
}

func equalKeyVersionSets(a, b []int) bool {
	if len(a) != len(b) {
		return false
	}
	sa, sb := slices.Clone(a), slices.Clone(b)
	slices.Sort(sa)
	slices.Sort(sb)
	return slices.Equal(sa, sb)
}

func cloneChainIDPtr(p *ChainID) *ChainID {
	if p == nil {
		return nil
	}
	cp := *p
	return &cp
}
