// SPDX-License-Identifier: AGPL-3.0-or-later

package replication

import (
	"bytes"
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"hash"
	"io"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"time"

	"github.com/varlatch/varlatch/go/lib/replica"
)

const (
	DefaultSpoolMaxBytes    int64 = 256 << 20
	DefaultSpoolMinSegFloor int64 = 16 << 20
	DefaultSpoolMaxAge            = 24 * time.Hour

	ReasonSpoolAgeExceeded   = "spool age bound exceeded"
	ReasonSpoolSizeExceeded  = "spool size bound exceeded"
	ReasonSpoolEvicted       = "spool evicted for disk pressure"
	ReasonSpoolObjectMissing = "spool object missing on disk"

	spoolIndexVersion  = 1
	spoolIndexName     = "spool.json"
	maxSpoolIndexBytes = 256 << 10
)

var ErrCorruptSpool = errors.New("replication: corrupt spool.json")

func SpoolObjectName(chainID replica.ChainID, seq uint64) string {
	return fmt.Sprintf("%s-%010d.vltrep", chainID, seq)
}

// SpoolSegmentCap returns min(maxBytes, max(basePaddedBytes, minFloor)).
func SpoolSegmentCap(basePaddedBytes, maxBytes, minFloor int64) int64 {
	return min(cmp.Or(maxBytes, DefaultSpoolMaxBytes), max(basePaddedBytes, cmp.Or(minFloor, DefaultSpoolMinSegFloor)))
}

// ObjectMeta identifies one sealed VLTREP01 object for spooling and shipping.
type ObjectMeta struct {
	ChainID         replica.ChainID  `json:"chainId"`
	Seq             uint64           `json:"seq"`
	Kind            string           `json:"kind"` // "base" or "segment"
	PaddedBytes     int64            `json:"paddedBytes"`
	SHA256          replica.Digest   `json:"sha256"`
	MD5             [16]byte         `json:"md5"`
	ReplacesChainID *replica.ChainID `json:"replacesChainId,omitempty"`
	BaseGeneration  uint64           `json:"baseGeneration,omitempty"`
}

func (m ObjectMeta) clone() ObjectMeta {
	m.ReplacesChainID = cloneChainIDPtr(m.ReplacesChainID)
	return m
}

// SpoolEntry records one sealed VLTREP01 object queued for upload and recording.
type SpoolEntry struct {
	ObjectMeta
	QueuedUnix          int64                 `json:"queuedUnix"`
	RequiredKeyVersions []int                 `json:"requiredKeyVersions,omitempty"`
	AuditPosition       replica.AuditPosition `json:"auditPosition"`
	StateDigest         replica.Digest        `json:"stateDigest"`
	VersionID           string                `json:"versionId,omitempty"`
	Uploaded            bool                  `json:"uploaded,omitempty"`
}

func (e SpoolEntry) clone() SpoolEntry {
	e.ObjectMeta = e.ObjectMeta.clone()
	e.RequiredKeyVersions = slices.Clone(e.RequiredKeyVersions)
	return e
}

type spoolIndex struct {
	FormatVersion int          `json:"formatVersion"`
	Entries       []SpoolEntry `json:"entries"`
}

type SpoolOptions struct {
	MaxBytes, MinSegFloor int64
	MaxAge                time.Duration
	Now                   func() time.Time
}

// Spool manages sealed replica objects under <data dir>/replica/spool/ through
// os.Root, enforcing size/age bounds and exposing disk-pressure eviction.
type Spool struct {
	store                 *LeafStore
	maxBytes, minSegFloor int64
	maxAge                time.Duration
	now                   func() time.Time
	mu                    sync.Mutex
	entries               []SpoolEntry

	// Unexported test hooks for crash-ordering verification.
	testHookBeforeMarkRecorded            func() error
	testHookInsideMarkRecordedAfterRemove func() error
	testHookAfterFirstEvictUnlink         func() error
	testHookBeforeDiscardSaveIndex        func() error
}

func NewSpool(store *LeafStore, opts SpoolOptions) (*Spool, error) {
	if store == nil {
		return nil, errors.New("replication: NewSpool requires Store")
	}
	now := opts.Now
	if now == nil {
		now = time.Now
	}
	sp := &Spool{
		store: store, now: now,
		maxBytes: cmp.Or(opts.MaxBytes, DefaultSpoolMaxBytes), minSegFloor: cmp.Or(opts.MinSegFloor, DefaultSpoolMinSegFloor),
		maxAge: cmp.Or(opts.MaxAge, DefaultSpoolMaxAge),
	}
	return sp, sp.load()
}

func (s *Spool) ObjectPath(cid replica.ChainID, seq uint64) string {
	return filepath.Join(s.store.SpoolDir(), SpoolObjectName(cid, seq))
}
func (s *Spool) findLocked(cid replica.ChainID, seq uint64) int {
	return slices.IndexFunc(s.entries, func(e SpoolEntry) bool { return e.ChainID == cid && e.Seq == seq })
}
func (s *Spool) DropAndBreak(st *ChainState, reason string) error {
	_, err := s.evict(st, reason)
	return err
}
func (s *Spool) EvictSpool(st *ChainState) (int64, error) { return s.evict(st, ReasonSpoolEvicted) }

func (s *Spool) withRoots(create bool, fn func(repRoot, spoolRoot *os.Root) error) error {
	repRoot, spoolRoot, workRoot, err := s.store.openValidatedRoots(create)
	if err != nil {
		return err
	}
	defer func() { _ = workRoot.Close(); _ = spoolRoot.Close(); _ = repRoot.Close() }()
	return fn(repRoot, spoolRoot)
}

// Reload re-reads spool.json against current state.json using the same
// startup rules (Broken-first on missing committed object, index-first
// cleanup of uncommitted leftovers).
func (s *Spool) Reload() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.load()
}

func (s *Spool) load() error {
	return s.withRoots(true, func(repRoot, spoolRoot *os.Root) error {
		st, stErr := loadStateRoot(repRoot)
		stateOK := stErr == nil
		if stateOK && st.SpoolDropped {
			_, err := s.unlinkAllLocked(spoolRoot)
			return err
		}
		f, fi, err := openRegularInRoot(spoolRoot, spoolIndexName, os.O_RDONLY, 0)
		if errors.Is(err, os.ErrNotExist) {
			s.entries = nil
			return nil
		}
		if err != nil {
			return err
		}
		defer f.Close()
		raw, err := io.ReadAll(io.LimitReader(f, maxSpoolIndexBytes+1))
		if err != nil {
			return err
		}
		var idx spoolIndex
		dec := json.NewDecoder(bytes.NewReader(raw))
		dec.DisallowUnknownFields()
		if fi.Size() > maxSpoolIndexBytes || len(raw) > maxSpoolIndexBytes ||
			dec.Decode(&idx) != nil || dec.Decode(&struct{}{}) != io.EOF || idx.FormatVersion != spoolIndexVersion {
			return ErrCorruptSpool
		}
		var committedEntries []SpoolEntry
		var uncommittedFiles []string
		missingCommitted := false
		for _, e := range idx.Entries {
			name := SpoolObjectName(e.ChainID, e.Seq)
			if stateOK && !st.SpoolDropped && !st.authorizesSpoolEntry(e.ChainID, e.Seq) {
				uncommittedFiles = append(uncommittedFiles, name)
				continue
			}
			lfi, lerr := spoolRoot.Lstat(name)
			present := lerr == nil && lfi.Mode().IsRegular()
			if stateOK && !st.SpoolDropped {
				committedEntries = append(committedEntries, e)
				if !present {
					missingCommitted = true
				}
			} else if present {
				committedEntries = append(committedEntries, e)
			}
		}
		if missingCommitted && stateOK && !st.SpoolDropped {
			// Persist Broken and SpoolDropped BEFORE any index write that could
			// forget a committed name; only then clean up remaining spool files.
			st.Broken, st.BrokenReason, st.SpoolDropped, st.PendingSpool = true, ReasonSpoolObjectMissing, true, nil
			if s.store.testHookBeforeLoadBrokenSave != nil {
				if herr := s.store.testHookBeforeLoadBrokenSave(); herr != nil {
					return herr
				}
			}
			if serr := saveStateRoot(repRoot, st, s.store.testSkipQuarantineClearAfterSave); serr != nil {
				return serr
			}
			_, uerr := s.unlinkAllLocked(spoolRoot)
			return uerr
		}
		if len(uncommittedFiles) > 0 {
			// Remove uncommitted leftovers index-first (fsync index that still
			// names every committed entry, then unlink leftovers) without
			// breaking the chain.
			s.entries = committedEntries
			if serr := s.saveIndexRoot(spoolRoot); serr != nil {
				s.entries = nil
				return serr
			}
			for _, name := range uncommittedFiles {
				if rerr := spoolRoot.Remove(name); rerr != nil && !errors.Is(rerr, os.ErrNotExist) {
					return rerr
				}
			}
			if serr := syncRoot(spoolRoot); serr != nil {
				return serr
			}
		} else {
			s.entries = committedEntries
		}
		return nil
	})
}

func (s *Spool) saveIndexRoot(spoolRoot *os.Root) error {
	raw, err := json.Marshal(spoolIndex{FormatVersion: spoolIndexVersion, Entries: s.entries})
	if err != nil {
		return err
	}
	return atomicWritePrefixedInRoot(spoolRoot, ".vltrep-partial-", spoolIndexName, append(raw, '\n'))
}

func (s *Spool) queuedSegBytesLocked() (total int64) {
	for _, e := range s.entries {
		if e.Seq > 0 {
			total += e.PaddedBytes
		}
	}
	return total
}

func (s *Spool) QueuedSegmentBytes() int64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.queuedSegBytesLocked()
}

// CheckBounds tests whether queued objects exceed MaxAge or queued segments
// (plus extraSegBytes) exceed SpoolSegmentCap. A chain's own unrecorded base
// (seq == 0) is excluded from the queued-segment byte sum.
func (s *Spool) CheckBounds(basePaddedBytes, extraSegBytes int64) (bool, string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.entries) > 0 {
		oldest := s.entries[0].QueuedUnix
		for _, e := range s.entries[1:] {
			oldest = min(oldest, e.QueuedUnix)
		}
		if s.now().Sub(time.Unix(oldest, 0)) >= s.maxAge {
			return true, ReasonSpoolAgeExceeded
		}
	}
	if seg := s.queuedSegBytesLocked(); (extraSegBytes > 0 || seg > 0) && seg+extraSegBytes > SpoolSegmentCap(basePaddedBytes, s.maxBytes, s.minSegFloor) {
		return true, ReasonSpoolSizeExceeded
	}
	return false, ""
}

// WriteObject atomically writes a sealed object into spool/ via os.Root using
// the .vltrep-partial- prefix so startup cleans crashed partials.
func (s *Spool) WriteObject(chainID replica.ChainID, seq uint64, data []byte) error {
	return s.withRoots(true, func(_, spoolRoot *os.Root) error {
		return atomicWritePrefixedInRootMarked(spoolRoot, ".vltrep-partial-", SpoolObjectName(chainID, seq), data, CrashSealMid)
	})
}

// ErrSpoolObjectChanged means a spooled object is not the one that was sealed.
var ErrSpoolObjectChanged = errors.New("replication: spool object differs from its sealed size or hash")

// spoolObject streams one spooled object to one upload, so that no object is
// ever held in memory whole. It hashes what it hands out, from the one file
// it opened: verifyRead decides about exactly the bytes that were sent. An
// http.Transport may go on reading after the upload returned, hence mu.
type spoolObject struct {
	ctx  context.Context
	meta ObjectMeta
	f    *os.File
	mu   sync.Mutex
	n    int64
	sum  hash.Hash
}

// openObject opens an object to upload. The caller closes it.
func (s *Spool) openObject(ctx context.Context, meta ObjectMeta) (*spoolObject, error) {
	o := &spoolObject{ctx: ctx, meta: meta, sum: sha256.New()}
	return o, s.withRoots(false, func(_, spoolRoot *os.Root) error {
		f, fi, err := openRegularInRoot(spoolRoot, SpoolObjectName(meta.ChainID, meta.Seq), os.O_RDONLY, 0)
		if err != nil {
			return err
		}
		if fi.Size() != meta.PaddedBytes {
			_ = f.Close()
			return ErrSpoolObjectChanged
		}
		o.f = f
		return nil
	})
}

func (o *spoolObject) Read(p []byte) (int, error) {
	o.mu.Lock()
	defer o.mu.Unlock()
	if err := o.ctx.Err(); err != nil {
		return 0, err
	}
	n, err := o.f.Read(p)
	o.n += int64(n)
	_, _ = o.sum.Write(p[:n])
	return n, err
}

// Seek only starts the object again.
func (o *spoolObject) Seek(offset int64, whence int) (int64, error) {
	if offset != 0 || whence != io.SeekStart {
		return 0, errors.ErrUnsupported
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	o.n = 0
	o.sum.Reset()
	return o.f.Seek(0, io.SeekStart)
}

// verifyRead checks that what was read since the start is the sealed object.
func (o *spoolObject) verifyRead() error {
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.n != o.meta.PaddedBytes || replica.Digest(o.sum.Sum(nil)) != o.meta.SHA256 {
		return ErrSpoolObjectChanged
	}
	return nil
}

func (o *spoolObject) Close() error { return o.f.Close() }

func (s *Spool) Add(entry SpoolEntry) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	entry.QueuedUnix = cmp.Or(entry.QueuedUnix, s.now().Unix())
	return s.withRoots(true, func(_, spoolRoot *os.Root) error {
		cp := entry.clone()
		if idx := s.findLocked(cp.ChainID, cp.Seq); idx >= 0 {
			s.entries[idx] = cp
		} else {
			s.entries = append(s.entries, cp)
		}
		return s.saveIndexRoot(spoolRoot)
	})
}

func (s *Spool) MarkUploaded(chainID replica.ChainID, seq uint64, versionID string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	idx := s.findLocked(chainID, seq)
	if idx < 0 {
		return os.ErrNotExist
	}
	return s.withRoots(false, func(_, spoolRoot *os.Root) error {
		s.entries[idx].Uploaded, s.entries[idx].VersionID = true, versionID
		return s.saveIndexRoot(spoolRoot)
	})
}

// ClearUploaded clears Uploaded and VersionID on a spool entry so it can be
// re-issued and re-uploaded after 404 ARCHIVE_UNKNOWN or 400 versionId mismatch.
func (s *Spool) ClearUploaded(chainID replica.ChainID, seq uint64) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	idx := s.findLocked(chainID, seq)
	if idx < 0 {
		return os.ErrNotExist
	}
	return s.withRoots(false, func(_, spoolRoot *os.Root) error {
		s.entries[idx].Uploaded, s.entries[idx].VersionID = false, ""
		return s.saveIndexRoot(spoolRoot)
	})
}

func (s *Spool) MarkRecorded(chainID replica.ChainID, seq uint64) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.testHookBeforeMarkRecorded != nil {
		if err := s.testHookBeforeMarkRecorded(); err != nil {
			return err
		}
	}
	return s.withRoots(false, func(_, spoolRoot *os.Root) error {
		if err := spoolRoot.Remove(SpoolObjectName(chainID, seq)); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		if s.testHookInsideMarkRecordedAfterRemove != nil {
			if err := s.testHookInsideMarkRecordedAfterRemove(); err != nil {
				return err
			}
		}
		if idx := s.findLocked(chainID, seq); idx >= 0 {
			s.entries = slices.Delete(s.entries, idx, idx+1)
		}
		return errors.Join(s.saveIndexRoot(spoolRoot), syncRoot(spoolRoot))
	})
}

// Discard removes an uncommitted spool entry index-first during error rollback
// before state.json commits. If writing the shortened index fails, the entry
// stays in memory, the object file is left intact on disk, and the error is
// returned to the caller.
func (s *Spool) Discard(chainID replica.ChainID, seq uint64) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.withRoots(false, func(_, spoolRoot *os.Root) error {
		if idx := s.findLocked(chainID, seq); idx >= 0 {
			removed := s.entries[idx]
			s.entries = slices.Delete(s.entries, idx, idx+1)
			var serr error
			if s.testHookBeforeDiscardSaveIndex != nil {
				serr = s.testHookBeforeDiscardSaveIndex()
			}
			if serr == nil {
				serr = s.saveIndexRoot(spoolRoot)
			}
			if serr != nil {
				s.entries = slices.Insert(s.entries, idx, removed)
				return serr
			}
		}
		if err := spoolRoot.Remove(SpoolObjectName(chainID, seq)); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		return syncRoot(spoolRoot)
	})
}

func (s *Spool) Pending() []SpoolEntry {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]SpoolEntry, len(s.entries))
	for i, e := range s.entries {
		out[i] = e.clone()
	}
	return out
}

// PendingSpoolRanges compacts contiguous sequence ranges for non-active chains
// that are both present in the spool and already authorized by prev. Passing a
// nil prev authorizes no prior entries so rolled-back leftovers are never
// promoted into PendingSpool.
func (s *Spool) PendingSpoolRanges(activeChain replica.ChainID, prev *ChainState) []PendingSpoolRange {
	if prev == nil || prev.SpoolDropped {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	type item struct {
		cid replica.ChainID
		seq uint64
	}
	var prior []item
	for _, e := range s.entries {
		if !e.ChainID.IsZero() && e.ChainID != activeChain && prev.authorizesSpoolEntry(e.ChainID, e.Seq) {
			prior = append(prior, item{e.ChainID, e.Seq})
		}
	}
	slices.SortFunc(prior, func(a, b item) int { return cmp.Or(bytes.Compare(a.cid[:], b.cid[:]), cmp.Compare(a.seq, b.seq)) })
	var ranges []PendingSpoolRange
	for _, it := range prior {
		if n := len(ranges); n > 0 && ranges[n-1].ChainID == it.cid && it.seq <= ranges[n-1].LastSeq+1 {
			ranges[n-1].LastSeq = max(ranges[n-1].LastSeq, it.seq)
			continue
		}
		ranges = append(ranges, PendingSpoolRange{ChainID: it.cid, FirstSeq: it.seq, LastSeq: it.seq})
	}
	return ranges
}

func (s *Spool) unlinkAllLocked(spoolRoot *os.Root) (int64, error) {
	d, err := spoolRoot.Open(".")
	if err != nil {
		return 0, err
	}
	ents, rerr := d.ReadDir(-1)
	_ = d.Close()
	if rerr != nil {
		return 0, rerr
	}
	var freed int64
	unlinked := 0
	for _, e := range ents {
		if name := e.Name(); filepath.Ext(name) == ".vltrep" {
			if fi, serr := spoolRoot.Lstat(name); serr == nil && fi.Mode().IsRegular() {
				freed += fi.Size()
			}
			if err := spoolRoot.Remove(name); err != nil && !errors.Is(err, os.ErrNotExist) {
				return freed, err
			}
			unlinked++
			if unlinked == 1 && s.testHookAfterFirstEvictUnlink != nil {
				if herr := s.testHookAfterFirstEvictUnlink(); herr != nil {
					return freed, herr
				}
			}
		}
	}
	s.entries = nil
	return freed, errors.Join(s.saveIndexRoot(spoolRoot), syncRoot(spoolRoot))
}

func (s *Spool) evict(st *ChainState, reason string) (int64, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var freed int64
	return freed, s.withRoots(true, func(repRoot, spoolRoot *os.Root) error {
		// Persist Broken, SpoolDropped, and cleared PendingSpool BEFORE unlinking
		// any files so a crash mid-unlink finishes wiping on restart.
		if st != nil {
			st.Broken, st.BrokenReason, st.SpoolDropped, st.PendingSpool = true, reason, true, nil
			if serr := saveStateRoot(repRoot, *st, s.store.testSkipQuarantineClearAfterSave); serr != nil {
				return serr
			}
		}
		var uerr error
		freed, uerr = s.unlinkAllLocked(spoolRoot)
		return uerr
	})
}
