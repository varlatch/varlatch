// SPDX-License-Identifier: AGPL-3.0-or-later

package replication

import (
	"bytes"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash/crc32"
	"io"
	"math"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"

	"github.com/varlatch/varlatch/go/lib/replica"
	"github.com/varlatch/varlatch/go/lib/storage/wal"
)

const (
	stateFormatVersion      = 1
	quarantineFormatVersion = 1
	quarantineManifestName  = "quarantine.json"
	maxStateFileBytes       = 64 << 10
	leavesFileMagic         = "VLTLEAF1"
	leavesFileVersion       = uint32(1)
	leavesHeaderSize        = 72
	journalRecMagic         = "VLJR"
	journalHeaderSize       = 8
	journalFixedBody        = 48
	journalEntrySize        = 36
	maxJournalRecBytes      = 64 << 20
	ReasonStateTooLarge     = "state.json exceeds size limit"
)

var (
	be                = binary.BigEndian
	crc32cTable       = crc32.MakeTable(crc32.Castagnoli)
	ErrCorruptLeaves  = errors.New("replication: corrupt leaves.bin")
	ErrCorruptState   = errors.New("replication: corrupt state.json")
	ErrStateTooLarge  = errors.New("replication: " + ReasonStateTooLarge)
	ErrCorruptJournal = errors.New("replication: corrupt leaves.journal")
	ErrUnsafeDir      = errors.New("replication: unsafe replica directory")
	ErrUnsafeFile     = errors.New("replication: unsafe replica file")
)

func putCRC(buf []byte) {
	be.PutUint32(buf[len(buf)-4:], crc32.Checksum(buf[:len(buf)-4], crc32cTable))
}

// ChainSalt is a random 16-byte per-chain KDF salt encoded as 32 lowercase hex chars.
type ChainSalt [16]byte

func NewChainSalt() (ChainSalt, error) {
	var s ChainSalt
	for {
		if _, err := rand.Read(s[:]); err != nil {
			return ChainSalt{}, err
		}
		if !s.IsZero() {
			return s, nil
		}
	}
}

func (s ChainSalt) IsZero() bool                 { return s == (ChainSalt{}) }
func (s ChainSalt) String() string               { return hex.EncodeToString(s[:]) }
func (s ChainSalt) MarshalText() ([]byte, error) { return []byte(s.String()), nil }
func (s *ChainSalt) UnmarshalText(text []byte) error {
	if len(text) != 32 {
		return fmt.Errorf("%w: invalid chainSalt", ErrCorruptState)
	}
	for _, c := range text {
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return fmt.Errorf("%w: invalid chainSalt", ErrCorruptState)
		}
	}
	_, err := hex.Decode(s[:], text)
	return err
}

// PendingSpoolRange identifies a contiguous inclusive range of spool sequence
// numbers from a prior (non-active) committed chain still pending shipment.
type PendingSpoolRange struct {
	ChainID  replica.ChainID `json:"chainId"`
	FirstSeq uint64          `json:"firstSeq"`
	LastSeq  uint64          `json:"lastSeq"`
}

// ChainState is persisted atomically in <data dir>/replica/state.json as the
// single commit point for the active replication chain.
type ChainState struct {
	FormatVersion       int                   `json:"formatVersion"`
	ChainID             replica.ChainID       `json:"chainId"`
	ChainSalt           ChainSalt             `json:"chainSalt"`
	LastSeq             uint64                `json:"lastSeq"`
	LastWireSHA256      replica.Digest        `json:"lastWireSha256"`
	LastStateDigest     replica.Digest        `json:"lastStateDigest"`
	PageSize            int                   `json:"pageSize"`
	PageCount           uint32                `json:"pageCount"`
	BasePaddedBytes     int64                 `json:"basePaddedBytes"`
	ChainSegPaddedBytes int64                 `json:"chainSegPaddedBytes"`
	LastConfigSHA256    replica.Digest        `json:"lastConfigSha256"`
	Cursor              wal.Cursor            `json:"cursor"`
	Broken              bool                  `json:"broken"`
	BrokenReason        string                `json:"brokenReason,omitempty"`
	SpoolDropped        bool                  `json:"spoolDropped,omitempty"`
	FailedChainID       *replica.ChainID      `json:"failedChainId,omitempty"`
	ConfirmedPred       *replica.ChainID      `json:"confirmedPred,omitempty"`
	ConfirmedPredGen    uint64                `json:"confirmedPredGen,omitempty"`
	ReplacesChainID     *replica.ChainID      `json:"replacesChainId,omitempty"`
	BaseGeneration      uint64                `json:"baseGeneration,omitempty"`
	BaseCreatedUnix     int64                 `json:"baseCreatedUnix,omitempty"`
	LastAuditPosition   replica.AuditPosition `json:"lastAuditPosition"`
	PendingSpool        []PendingSpoolRange   `json:"pendingSpool,omitempty"`
}

// NextBaseGeneration returns the next strictly monotonic host base generation.
func NextBaseGeneration(prev *ChainState) uint64 {
	if prev == nil {
		return 1
	}
	return max(prev.BaseGeneration, prev.ConfirmedPredGen) + 1
}

func cloneChainIDPtr(p *replica.ChainID) *replica.ChainID {
	if p == nil {
		return nil
	}
	cp := *p
	return &cp
}

func (st ChainState) authorizesPendingPrior(cid replica.ChainID, seq uint64) bool {
	for _, r := range st.PendingSpool {
		if !r.ChainID.IsZero() && r.ChainID != st.ChainID && r.ChainID == cid &&
			r.FirstSeq <= r.LastSeq && seq >= r.FirstSeq && seq <= r.LastSeq {
			return true
		}
	}
	return false
}

// authorizesSpoolEntry reports whether (cid, seq) is committed by st: either on
// the active chain with seq <= st.LastSeq (seq 0 only once st.ChainID == cid)
// or within st.PendingSpool for a prior chain.
func (st ChainState) authorizesSpoolEntry(cid replica.ChainID, seq uint64) bool {
	if cid.IsZero() {
		return false
	}
	if !st.ChainID.IsZero() && cid == st.ChainID {
		return seq <= st.LastSeq
	}
	return st.authorizesPendingPrior(cid, seq)
}

type LeafEntry struct {
	Pgno uint32
	Hash replica.Digest
}

type quarantineManifest struct {
	FormatVersion      int              `json:"formatVersion"`
	OriginalObjects    []string         `json:"originalObjects"`
	ReplacementChainID *replica.ChainID `json:"replacementChainId,omitempty"`
}

// LeafStore manages <data dir>/replica/{state.json,leaves.bin,leaves.journal,spool/,work/,quarantine/,quarantine.json}.
type LeafStore struct {
	Dir                              string
	testWrapJournalReader            func(io.Reader) io.Reader
	testHookAfterValidate            func()
	testSkipQuarantineClearAfterSave bool
	testHookBeforeLoadBrokenSave     func() error
}

func NewLeafStore(dataDir string) *LeafStore {
	return &LeafStore{Dir: filepath.Join(dataDir, "replica")}
}
func (s *LeafStore) SpoolDir() string      { return filepath.Join(s.Dir, "spool") }
func (s *LeafStore) WorkDir() string       { return filepath.Join(s.Dir, "work") }
func (s *LeafStore) QuarantineDir() string { return filepath.Join(s.Dir, "quarantine") }
func (s *LeafStore) QuarantineManifestPath() string {
	return filepath.Join(s.Dir, quarantineManifestName)
}
func (s *LeafStore) StatePath() string   { return filepath.Join(s.Dir, "state.json") }
func (s *LeafStore) LeavesPath() string  { return filepath.Join(s.Dir, "leaves.bin") }
func (s *LeafStore) JournalPath() string { return filepath.Join(s.Dir, "leaves.journal") }

func validateOpenedDir(root *os.Root, label string, lfi os.FileInfo) error {
	d, err := root.Open(".")
	if err != nil {
		return err
	}
	ffi, serr := d.Stat()
	_ = d.Close()
	if serr != nil {
		return serr
	}
	if !ffi.IsDir() || (lfi != nil && !os.SameFile(lfi, ffi)) {
		return fmt.Errorf("%w: %s is not a real directory", ErrUnsafeDir, label)
	}
	return checkPrivateDirOwnerPerm(label, ffi)
}

func openSubdirRoot(parent *os.Root, name string, create bool) (*os.Root, error) {
	lfi, err := parent.Lstat(name)
	if errors.Is(err, os.ErrNotExist) && create {
		if mkErr := parent.Mkdir(name, 0o700); mkErr != nil && !errors.Is(mkErr, os.ErrExist) {
			return nil, mkErr
		}
		lfi, err = parent.Lstat(name)
	}
	if err != nil {
		return nil, err
	}
	if lfi.Mode()&os.ModeSymlink != 0 || !lfi.IsDir() {
		return nil, fmt.Errorf("%w: %s is not a real directory", ErrUnsafeDir, name)
	}
	sub, err := parent.OpenRoot(name)
	if err != nil {
		return nil, err
	}
	if err := validateOpenedDir(sub, name, lfi); err != nil {
		_ = sub.Close()
		return nil, err
	}
	return sub, nil
}

// openReplicaRoot opens and validates the replica root relative to the parent
// data directory. All subsequent directory and file operations stay confined to
// the opened os.Root handle without reopening pathnames.
func (s *LeafStore) openReplicaRoot(create bool) (*os.Root, error) {
	parentPath := filepath.Dir(s.Dir)
	if create {
		if _, err := os.Stat(parentPath); errors.Is(err, os.ErrNotExist) {
			if mkErr := os.MkdirAll(parentPath, 0o700); mkErr != nil {
				return nil, mkErr
			}
		} else if err != nil {
			return nil, err
		}
	}
	parentRoot, err := os.OpenRoot(parentPath)
	if err != nil {
		return nil, err
	}
	defer parentRoot.Close()
	return openSubdirRoot(parentRoot, filepath.Base(s.Dir), create)
}

func (s *LeafStore) openValidatedRoots(create bool) (repRoot, spoolRoot, workRoot *os.Root, err error) {
	repRoot, err = s.openReplicaRoot(create)
	if err != nil {
		return nil, nil, nil, err
	}
	spoolRoot, err = openSubdirRoot(repRoot, "spool", create)
	if err != nil {
		_ = repRoot.Close()
		return nil, nil, nil, err
	}
	workRoot, err = openSubdirRoot(repRoot, "work", create)
	if err != nil {
		_ = spoolRoot.Close()
		_ = repRoot.Close()
		return nil, nil, nil, err
	}
	return repRoot, spoolRoot, workRoot, nil
}

func openRegularInRoot(r *os.Root, name string, flags int, perm os.FileMode) (*os.File, os.FileInfo, error) {
	lfi, lerr := r.Lstat(name)
	if lerr != nil {
		if flags&os.O_CREATE == 0 || !errors.Is(lerr, os.ErrNotExist) {
			return nil, nil, lerr
		}
	} else if !lfi.Mode().IsRegular() {
		return nil, nil, fmt.Errorf("%w: %s is not a regular file", ErrUnsafeFile, name)
	}
	f, err := r.OpenFile(name, flags|noFollowFileFlags, perm)
	if err != nil {
		return nil, nil, err
	}
	ffi, err := f.Stat()
	if err != nil || !ffi.Mode().IsRegular() || (lerr == nil && !os.SameFile(lfi, ffi)) {
		_ = f.Close()
		if err != nil {
			return nil, nil, err
		}
		return nil, nil, fmt.Errorf("%w: %s changed during open", ErrUnsafeFile, name)
	}
	return f, ffi, nil
}

// EnsureDirs creates missing replica, spool, and work directories with mode
// 0700 and validates each opened directory handle (real directory, owned, 0700).
func (s *LeafStore) EnsureDirs() error {
	repRoot, spoolRoot, workRoot, err := s.openValidatedRoots(true)
	if err != nil {
		return err
	}
	return errors.Join(workRoot.Close(), spoolRoot.Close(), repRoot.Close())
}

// SaveState encodes state.json compactly without indentation, enforces the
// 64 KiB cap before touching disk, records the replacement chain in any active
// quarantine manifest, writes state.json atomically through os.Root, and
// removes any quarantine directory once a healthy state commits.
func (s *LeafStore) SaveState(st ChainState) error {
	repRoot, spoolRoot, workRoot, err := s.openValidatedRoots(true)
	if err != nil {
		return err
	}
	defer func() { _ = workRoot.Close(); _ = spoolRoot.Close(); _ = repRoot.Close() }()
	return saveStateRoot(repRoot, st, s.testSkipQuarantineClearAfterSave)
}

// RecordQuarantineReplacement records replacementChainID in quarantine.json
// when a quarantine manifest is active, associating the quarantine with the
// published replacement base so recovery can finish cleanup if a crash occurs
// right after state.json commits that chain.
func (s *LeafStore) RecordQuarantineReplacement(replacementChainID replica.ChainID) error {
	if replacementChainID.IsZero() {
		return nil
	}
	repRoot, err := s.openReplicaRoot(false)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	defer repRoot.Close()
	return recordQuarantineReplacementRoot(repRoot, replacementChainID)
}

func saveStateRoot(repRoot *os.Root, st ChainState, skipQuarantineClear bool) error {
	if st.FormatVersion == 0 {
		st.FormatVersion = stateFormatVersion
	}
	raw, err := json.Marshal(st)
	if err != nil {
		return err
	}
	raw = append(raw, '\n')
	if len(raw) > maxStateFileBytes {
		return fmt.Errorf("%w: encoded %d bytes (limit %d)", ErrStateTooLarge, len(raw), maxStateFileBytes)
	}
	if !st.Broken && !st.ChainID.IsZero() {
		if rerr := recordQuarantineReplacementRoot(repRoot, st.ChainID); rerr != nil {
			return rerr
		}
	}
	if err := atomicWriteInRoot(repRoot, "state.json", raw); err != nil {
		return err
	}
	if !st.Broken && !st.ChainID.IsZero() && !skipQuarantineClear {
		_ = clearQuarantineRoot(repRoot)
	}
	return nil
}

// LoadState strictly decodes state.json with a 64 KiB cap through os.Root.
func (s *LeafStore) LoadState() (ChainState, error) {
	repRoot, err := s.openReplicaRoot(false)
	if err != nil {
		return ChainState{}, err
	}
	defer repRoot.Close()
	return loadStateRoot(repRoot)
}

func loadStateRoot(repRoot *os.Root) (ChainState, error) {
	f, fi, err := openRegularInRoot(repRoot, "state.json", os.O_RDONLY, 0)
	if err != nil {
		return ChainState{}, err
	}
	defer f.Close()
	if fi.Size() > maxStateFileBytes {
		return ChainState{}, fmt.Errorf("%w: state.json exceeds %d bytes", ErrCorruptState, maxStateFileBytes)
	}
	raw, err := io.ReadAll(io.LimitReader(f, maxStateFileBytes+1))
	if err != nil {
		return ChainState{}, err
	}
	if len(raw) > maxStateFileBytes {
		return ChainState{}, fmt.Errorf("%w: state.json exceeds %d bytes", ErrCorruptState, maxStateFileBytes)
	}
	var st ChainState
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&st); err != nil {
		return ChainState{}, fmt.Errorf("%w: %v", ErrCorruptState, err)
	}
	if err := dec.Decode(&struct{}{}); err != io.EOF || st.FormatVersion != stateFormatVersion {
		return ChainState{}, ErrCorruptState
	}
	return st, nil
}

// WriteLeaves atomically writes leaves.bin for chainID and removes leaves.journal.
func (s *LeafStore) WriteLeaves(chainID replica.ChainID, tree *replica.Tree) error {
	repRoot, spoolRoot, workRoot, err := s.openValidatedRoots(true)
	if err != nil {
		return err
	}
	defer func() { _ = workRoot.Close(); _ = spoolRoot.Close(); _ = repRoot.Close() }()
	root, leaves := tree.Root(), tree.Leaves()
	buf := make([]byte, leavesHeaderSize+len(leaves)*32+4)
	copy(buf[0:8], leavesFileMagic)
	be.PutUint32(buf[8:12], leavesFileVersion)
	be.PutUint32(buf[12:16], uint32(tree.PageSize()))
	copy(buf[16:32], chainID[:])
	be.PutUint32(buf[32:36], uint32(len(leaves)))
	copy(buf[40:72], root[:])
	for i, d := range leaves {
		copy(buf[leavesHeaderSize+i*32:], d[:])
	}
	putCRC(buf)
	if err := atomicWriteInRoot(repRoot, "leaves.bin", buf); err != nil {
		return err
	}
	if lfi, lerr := repRoot.Lstat("leaves.journal"); lerr == nil && !lfi.Mode().IsRegular() {
		return fmt.Errorf("%w: leaves.journal is not a regular file", ErrUnsafeFile)
	}
	if err := repRoot.Remove("leaves.journal"); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return syncRoot(repRoot)
}

// LoadLeaves validates leaves.bin header, page size, effective tree limit,
// 32-bit representable allocation bound, and exact file size before allocating.
func (s *LeafStore) LoadLeaves(maxPages int) (replica.ChainID, *replica.Tree, error) {
	repRoot, err := s.openReplicaRoot(false)
	if err != nil {
		return replica.ChainID{}, nil, err
	}
	defer repRoot.Close()
	return loadLeavesRoot(repRoot, maxPages)
}

func loadLeavesRoot(repRoot *os.Root, maxPages int) (replica.ChainID, *replica.Tree, error) {
	if maxPages <= 0 || maxPages > replica.MaxTreePages {
		return replica.ChainID{}, nil, ErrCorruptLeaves
	}
	maxRepresentable := min(int64(maxPages), int64(math.MaxInt)/64)
	maxFileBytes := int64(leavesHeaderSize) + maxRepresentable*32 + 4
	if lfi, lerr := repRoot.Lstat("leaves.bin"); lerr == nil && lfi.Mode().IsRegular() && lfi.Size() > maxFileBytes {
		return replica.ChainID{}, nil, ErrCorruptLeaves
	}
	f, fi, err := openRegularInRoot(repRoot, "leaves.bin", os.O_RDONLY, 0)
	if err != nil {
		return replica.ChainID{}, nil, err
	}
	defer f.Close()
	if fi.Size() < leavesHeaderSize+4 || fi.Size() > maxFileBytes {
		return replica.ChainID{}, nil, ErrCorruptLeaves
	}
	var hdr [leavesHeaderSize]byte
	if _, err := io.ReadFull(f, hdr[:]); err != nil {
		return replica.ChainID{}, nil, ErrCorruptLeaves
	}
	if string(hdr[0:8]) != leavesFileMagic || be.Uint32(hdr[8:12]) != leavesFileVersion {
		return replica.ChainID{}, nil, ErrCorruptLeaves
	}
	ps, pc := int(be.Uint32(hdr[12:16])), be.Uint32(hdr[32:36])
	if !replica.ValidPageSize(ps) {
		return replica.ChainID{}, nil, ErrCorruptLeaves
	}
	effectiveMax := min(maxRepresentable, int64(replica.MaxPlaintextBytes)/int64(ps))
	if pc == 0 || int64(pc) > effectiveMax || fi.Size() != int64(leavesHeaderSize)+int64(pc)*32+4 {
		return replica.ChainID{}, nil, ErrCorruptLeaves
	}
	var cid replica.ChainID
	var wantRoot replica.Digest
	copy(cid[:], hdr[16:32])
	copy(wantRoot[:], hdr[40:72])

	h := crc32.New(crc32cTable)
	_, _ = h.Write(hdr[:])
	leaves := make([]replica.Digest, int(pc))
	chunk := make([]byte, 1024*32)
	for i := 0; i < int(pc); {
		n := min(int(pc)-i, 1024)
		buf := chunk[:n*32]
		if _, err := io.ReadFull(f, buf); err != nil {
			return replica.ChainID{}, nil, ErrCorruptLeaves
		}
		_, _ = h.Write(buf)
		for j := 0; j < n; j++ {
			copy(leaves[i+j][:], buf[j*32:(j+1)*32])
		}
		i += n
	}
	var trailer [4]byte
	if _, err := io.ReadFull(f, trailer[:]); err != nil || h.Sum32() != be.Uint32(trailer[:]) {
		return replica.ChainID{}, nil, ErrCorruptLeaves
	}
	var extra [1]byte
	if n, err := f.Read(extra[:]); n != 0 || err != io.EOF {
		return replica.ChainID{}, nil, ErrCorruptLeaves
	}
	tree, err := replica.NewTree(ps, maxPages, leaves)
	if err != nil || tree.Root() != wantRoot {
		return replica.ChainID{}, nil, fmt.Errorf("%w: %v", ErrCorruptLeaves, err)
	}
	return cid, tree, nil
}

// AppendJournal appends one CRC32C-framed tick entry to leaves.journal and fsyncs it.
func (s *LeafStore) AppendJournal(seq uint64, pageCount uint32, root replica.Digest, entries []LeafEntry) error {
	repRoot, spoolRoot, workRoot, err := s.openValidatedRoots(true)
	if err != nil {
		return err
	}
	defer func() { _ = workRoot.Close(); _ = spoolRoot.Close(); _ = repRoot.Close() }()
	payloadLen := journalFixedBody + len(entries)*journalEntrySize
	buf := make([]byte, journalHeaderSize+payloadLen+4)
	copy(buf[0:4], journalRecMagic)
	be.PutUint32(buf[4:8], uint32(payloadLen))
	be.PutUint64(buf[8:16], seq)
	be.PutUint32(buf[16:20], pageCount)
	copy(buf[20:52], root[:])
	be.PutUint32(buf[52:56], uint32(len(entries)))
	for i, e := range entries {
		off := journalHeaderSize + journalFixedBody + i*journalEntrySize
		be.PutUint32(buf[off:off+4], e.Pgno)
		copy(buf[off+4:off+36], e.Hash[:])
	}
	putCRC(buf)
	f, _, err := openRegularInRoot(repRoot, "leaves.journal", os.O_WRONLY|os.O_CREATE|os.O_APPEND, 0o600)
	if err != nil {
		return err
	}
	werr := writeJournalRecord(f, buf)
	return errors.Join(werr, f.Sync(), f.Close())
}

// ReplayJournal streams valid CRC32C-checked entries up to maxSeq into tree,
// stopping at maxSeq without reading trailing bytes. Unexpected I/O errors are
// returned immediately without truncating the file.
func (s *LeafStore) ReplayJournal(tree *replica.Tree, maxSeq uint64) (lastSeq uint64, truncated bool, err error) {
	repRoot, err := s.openReplicaRoot(false)
	if err != nil {
		return 0, false, err
	}
	defer repRoot.Close()
	return s.replayJournalRoot(repRoot, tree, maxSeq)
}

func (s *LeafStore) replayJournalRoot(repRoot *os.Root, tree *replica.Tree, maxSeq uint64) (lastSeq uint64, truncated bool, err error) {
	f, fi, err := openRegularInRoot(repRoot, "leaves.journal", os.O_RDONLY, 0)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return 0, false, nil
		}
		return 0, false, err
	}
	var reader io.Reader = f
	if s.testWrapJournalReader != nil {
		reader = s.testWrapJournalReader(f)
	}
	fileSize := fi.Size()
	var validOff int64
	var hdr [journalHeaderSize]byte
	for validOff < fileSize && lastSeq < maxSeq {
		remaining := fileSize - validOff
		if remaining < journalHeaderSize {
			break
		}
		if _, rerr := io.ReadFull(reader, hdr[:]); rerr != nil {
			if errors.Is(rerr, io.EOF) || errors.Is(rerr, io.ErrUnexpectedEOF) {
				break
			}
			_ = f.Close()
			return lastSeq, false, fmt.Errorf("replication: read journal header: %w", rerr)
		}
		if string(hdr[0:4]) != journalRecMagic {
			break
		}
		payloadLen := uint64(be.Uint32(hdr[4:8]))
		if payloadLen < journalFixedBody || payloadLen > maxJournalRecBytes || (payloadLen-journalFixedBody)%journalEntrySize != 0 {
			break
		}
		recLen := int64(journalHeaderSize) + int64(payloadLen) + 4
		if remaining < recLen {
			break
		}
		body := make([]byte, int(payloadLen)+4)
		if _, rerr := io.ReadFull(reader, body); rerr != nil {
			if errors.Is(rerr, io.EOF) || errors.Is(rerr, io.ErrUnexpectedEOF) {
				break
			}
			_ = f.Close()
			return lastSeq, false, fmt.Errorf("replication: read journal frame: %w", rerr)
		}
		h := crc32.New(crc32cTable)
		_, _ = h.Write(hdr[:])
		_, _ = h.Write(body[:payloadLen])
		if h.Sum32() != be.Uint32(body[payloadLen:]) {
			break
		}
		seq, pageCount, entryCount := be.Uint64(body[0:8]), be.Uint32(body[8:12]), be.Uint32(body[44:48])
		expectedEntries := (payloadLen - journalFixedBody) / journalEntrySize
		if seq > maxSeq || seq != lastSeq+1 || uint64(entryCount) != expectedEntries {
			break
		}
		var wantRoot replica.Digest
		copy(wantRoot[:], body[12:44])
		for i := uint64(0); i < expectedEntries; i++ {
			off := journalFixedBody + int(i)*journalEntrySize
			var d replica.Digest
			copy(d[:], body[off+4:off+36])
			if serr := tree.Set(be.Uint32(body[off:off+4]), d); serr != nil {
				_ = f.Close()
				return lastSeq, false, fmt.Errorf("%w: %v", ErrCorruptJournal, serr)
			}
		}
		if terr := tree.Truncate(int(pageCount)); terr != nil || tree.Root() != wantRoot {
			_ = f.Close()
			return lastSeq, false, fmt.Errorf("%w: seq %d (%v)", ErrCorruptJournal, seq, terr)
		}
		lastSeq, validOff = seq, validOff+recLen
	}
	_ = f.Close()
	if validOff < fileSize {
		wf, _, oerr := openRegularInRoot(repRoot, "leaves.journal", os.O_WRONLY, 0)
		if oerr != nil {
			return lastSeq, false, oerr
		}
		return lastSeq, true, errors.Join(wf.Truncate(validOff), wf.Sync(), wf.Close())
	}
	return lastSeq, false, nil
}

func parseSpoolObjectName(name string) (replica.ChainID, uint64, bool) {
	if !strings.HasSuffix(name, ".vltrep") {
		return replica.ChainID{}, 0, false
	}
	stem := strings.TrimSuffix(name, ".vltrep")
	if len(stem) <= 33 || stem[32] != '-' {
		return replica.ChainID{}, 0, false
	}
	cid, err := replica.ParseChainID(stem[:32])
	if err != nil {
		return replica.ChainID{}, 0, false
	}
	seq, err := strconv.ParseUint(stem[33:], 10, 64)
	if err != nil {
		return replica.ChainID{}, 0, false
	}
	return cid, seq, true
}

// PruneUnauthorizedSpool removes any .vltrep file in spool/ not authorized by
// committed state st. Active-chain objects require seq <= st.LastSeq;
// PendingSpool ranges authorize only non-active chains.
func (s *LeafStore) PruneUnauthorizedSpool(st *ChainState) (int, error) {
	repRoot, spoolRoot, workRoot, err := s.openValidatedRoots(false)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return 0, nil
		}
		return 0, err
	}
	defer func() { _ = workRoot.Close(); _ = spoolRoot.Close(); _ = repRoot.Close() }()
	return pruneUnauthorizedSpoolRoot(spoolRoot, st)
}

func pruneUnauthorizedSpoolRoot(spoolRoot *os.Root, st *ChainState) (int, error) {
	d, err := spoolRoot.Open(".")
	if err != nil {
		return 0, err
	}
	entries, rerr := d.ReadDir(-1)
	_ = d.Close()
	if rerr != nil {
		return 0, rerr
	}
	removed := 0
	for _, e := range entries {
		name := e.Name()
		if !strings.HasSuffix(name, ".vltrep") {
			continue
		}
		if cid, seq, ok := parseSpoolObjectName(name); ok && st != nil && !st.SpoolDropped && st.authorizesSpoolEntry(cid, seq) {
			continue
		}
		if rerr := spoolRoot.Remove(name); rerr != nil && !errors.Is(rerr, os.ErrNotExist) {
			return removed, rerr
		}
		removed++
	}
	if removed > 0 {
		return removed, syncRoot(spoolRoot)
	}
	return 0, nil
}

func loadQuarantineManifestRoot(repRoot *os.Root) (quarantineManifest, bool, error) {
	f, fi, err := openRegularInRoot(repRoot, quarantineManifestName, os.O_RDONLY, 0)
	if errors.Is(err, os.ErrNotExist) {
		return quarantineManifest{}, false, nil
	}
	if err != nil {
		return quarantineManifest{}, false, err
	}
	defer f.Close()
	if fi.Size() > maxStateFileBytes {
		return quarantineManifest{}, false, fmt.Errorf("%w: quarantine manifest exceeds %d bytes", ErrCorruptState, maxStateFileBytes)
	}
	raw, err := io.ReadAll(io.LimitReader(f, maxStateFileBytes+1))
	if err != nil {
		return quarantineManifest{}, false, err
	}
	if len(raw) > maxStateFileBytes {
		return quarantineManifest{}, false, fmt.Errorf("%w: quarantine manifest exceeds %d bytes", ErrCorruptState, maxStateFileBytes)
	}
	var m quarantineManifest
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&m); err != nil {
		return quarantineManifest{}, false, fmt.Errorf("%w: quarantine manifest: %v", ErrCorruptState, err)
	}
	if err := dec.Decode(&struct{}{}); err != io.EOF || m.FormatVersion != quarantineFormatVersion {
		return quarantineManifest{}, false, fmt.Errorf("%w: invalid quarantine manifest", ErrCorruptState)
	}
	return m, true, nil
}

func saveQuarantineManifestRoot(repRoot *os.Root, m quarantineManifest) error {
	m.FormatVersion = quarantineFormatVersion
	slices.Sort(m.OriginalObjects)
	m.OriginalObjects = slices.Compact(m.OriginalObjects)
	raw, err := json.Marshal(m)
	if err != nil {
		return err
	}
	raw = append(raw, '\n')
	if len(raw) > maxStateFileBytes {
		return fmt.Errorf("%w: quarantine manifest %d bytes", ErrStateTooLarge, len(raw))
	}
	return atomicWriteInRoot(repRoot, quarantineManifestName, raw)
}

func recordQuarantineReplacementRoot(repRoot *os.Root, replacementChainID replica.ChainID) error {
	m, ok, err := loadQuarantineManifestRoot(repRoot)
	if err != nil || !ok {
		return err
	}
	if m.ReplacementChainID != nil && *m.ReplacementChainID == replacementChainID {
		return nil
	}
	cid := replacementChainID
	m.ReplacementChainID = &cid
	return saveQuarantineManifestRoot(repRoot, m)
}

// reconcileQuarantineRoot finishes removing quarantine/ and quarantine.json
// during recovery when a committed healthy state.json names the manifest's
// replacement chain.
func reconcileQuarantineRoot(repRoot *os.Root, st ChainState) (bool, error) {
	if st.Broken || st.ChainID.IsZero() {
		return false, nil
	}
	m, ok, err := loadQuarantineManifestRoot(repRoot)
	if err != nil {
		if errors.Is(err, ErrUnsafeDir) || errors.Is(err, ErrUnsafeFile) {
			return false, err
		}
		return false, nil
	}
	if !ok || m.ReplacementChainID == nil || *m.ReplacementChainID != st.ChainID {
		return false, nil
	}
	if err := clearQuarantineRoot(repRoot); err != nil {
		return false, err
	}
	return true, nil
}

// quarantineSpoolRoot protects original spool objects under quarantine/ and
// records them in quarantine.json on the first unreadable-state startup. On
// later startups while state.json remains unreadable, any final-named spool
// object not in the original manifest (such as a previous failed replacement
// attempt's base) is deleted rather than appended to quarantine/.
func quarantineSpoolRoot(repRoot, spoolRoot *os.Root) (quarantined int, orphansRemoved int, err error) {
	d, err := spoolRoot.Open(".")
	if err != nil {
		return 0, 0, err
	}
	entries, rerr := d.ReadDir(-1)
	_ = d.Close()
	if rerr != nil {
		return 0, 0, rerr
	}
	var spoolNames []string
	for _, e := range entries {
		if strings.HasSuffix(e.Name(), ".vltrep") {
			spoolNames = append(spoolNames, e.Name())
		}
	}

	manifest, hasManifest, merr := loadQuarantineManifestRoot(repRoot)
	if merr != nil {
		if errors.Is(merr, ErrUnsafeDir) || errors.Is(merr, ErrUnsafeFile) {
			return 0, 0, merr
		}
		hasManifest = false
	}
	if hasManifest {
		if len(spoolNames) == 0 {
			return 0, 0, nil
		}
		origSet := make(map[string]struct{}, len(manifest.OriginalObjects))
		for _, name := range manifest.OriginalObjects {
			origSet[name] = struct{}{}
		}
		var quarRoot *os.Root
		defer func() {
			if quarRoot != nil {
				_ = quarRoot.Close()
			}
		}()
		for _, name := range spoolNames {
			if _, isOrig := origSet[name]; isOrig {
				if quarRoot == nil {
					var qerr error
					quarRoot, qerr = openSubdirRoot(repRoot, "quarantine", true)
					if qerr != nil {
						return quarantined, orphansRemoved, qerr
					}
				}
				if err := repRoot.Rename("spool/"+name, "quarantine/"+name); err != nil && !errors.Is(err, os.ErrNotExist) {
					return quarantined, orphansRemoved, err
				}
				quarantined++
				continue
			}
			if err := spoolRoot.Remove(name); err != nil && !errors.Is(err, os.ErrNotExist) {
				return quarantined, orphansRemoved, err
			}
			orphansRemoved++
		}
		var syncErr error
		if quarRoot != nil {
			syncErr = syncRoot(quarRoot)
		}
		if quarantined > 0 || orphansRemoved > 0 {
			syncErr = errors.Join(syncErr, syncRoot(spoolRoot))
		}
		return quarantined, orphansRemoved, syncErr
	}

	// No manifest yet: gather any already-moved quarantine entries (in case of a
	// crash mid-initial-quarantine) plus all current spool objects as the original set.
	var existingQuar []string
	if qd, qerr := openSubdirRoot(repRoot, "quarantine", false); qerr == nil {
		if f, ferr := qd.Open("."); ferr == nil {
			if qentries, derr := f.ReadDir(-1); derr == nil {
				for _, e := range qentries {
					if strings.HasSuffix(e.Name(), ".vltrep") {
						existingQuar = append(existingQuar, e.Name())
					}
				}
			}
			_ = f.Close()
		}
		_ = qd.Close()
	} else if !errors.Is(qerr, os.ErrNotExist) {
		return 0, 0, qerr
	}

	if len(spoolNames) == 0 && len(existingQuar) == 0 {
		return 0, 0, nil
	}
	quarRoot, err := openSubdirRoot(repRoot, "quarantine", true)
	if err != nil {
		return 0, 0, err
	}
	defer quarRoot.Close()
	for _, name := range spoolNames {
		if err := repRoot.Rename("spool/"+name, "quarantine/"+name); err != nil && !errors.Is(err, os.ErrNotExist) {
			return quarantined, 0, err
		}
		quarantined++
	}
	if err := errors.Join(syncRoot(quarRoot), syncRoot(spoolRoot)); err != nil {
		return quarantined, 0, err
	}
	origAll := append(existingQuar, spoolNames...)
	if err := saveQuarantineManifestRoot(repRoot, quarantineManifest{OriginalObjects: origAll}); err != nil {
		return quarantined, 0, err
	}
	return quarantined, 0, nil
}

func clearQuarantineRoot(repRoot *os.Root) error {
	removed := false
	if lfi, err := repRoot.Lstat("quarantine"); err == nil {
		if lfi.Mode()&os.ModeSymlink != 0 || !lfi.IsDir() {
			return fmt.Errorf("%w: quarantine is not a real directory", ErrUnsafeDir)
		}
		if err := repRoot.RemoveAll("quarantine"); err != nil {
			return err
		}
		removed = true
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if lfi, err := repRoot.Lstat(quarantineManifestName); err == nil {
		if !lfi.Mode().IsRegular() {
			return fmt.Errorf("%w: %s is not a regular file", ErrUnsafeFile, quarantineManifestName)
		}
		if err := repRoot.Remove(quarantineManifestName); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		removed = true
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if removed {
		return syncRoot(repRoot)
	}
	return nil
}

func atomicWriteInRoot(r *os.Root, name string, data []byte) error {
	return atomicWritePrefixedInRoot(r, ".state-tmp-", name, data)
}

func atomicWritePrefixedInRoot(r *os.Root, prefix, name string, data []byte) error {
	return atomicWritePrefixedInRootMarked(r, prefix, name, data, "")
}

func atomicWritePrefixedInRootMarked(r *os.Root, prefix, name string, data []byte, preRenameMark string) error {
	if lfi, err := r.Lstat(name); err == nil && !lfi.Mode().IsRegular() {
		return fmt.Errorf("%w: %s is not a regular file", ErrUnsafeFile, name)
	}
	var rnd [8]byte
	if _, err := rand.Read(rnd[:]); err != nil {
		return err
	}
	tmpName := fmt.Sprintf("%s%x", prefix, rnd)
	tmp, err := r.OpenFile(tmpName, os.O_WRONLY|os.O_CREATE|os.O_EXCL|noFollowFileFlags, 0o600)
	if err != nil {
		return err
	}
	cleanup := true
	defer func() {
		if cleanup {
			_ = r.Remove(tmpName)
		}
	}()
	_, werr := tmp.Write(data)
	if err := errors.Join(tmp.Chmod(0o600), werr, tmp.Sync(), tmp.Close()); err != nil {
		return err
	}
	crashPoint(nil, preRenameMark)
	if err := r.Rename(tmpName, name); err != nil {
		return err
	}
	cleanup = false
	return syncRoot(r)
}

func syncRoot(r *os.Root) error {
	if runtime.GOOS == "windows" {
		return nil
	}
	d, err := r.Open(".")
	if err != nil {
		return err
	}
	return errors.Join(d.Sync(), d.Close())
}
