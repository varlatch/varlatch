// SPDX-License-Identifier: Apache-2.0

package replica

import (
	"bufio"
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/varlatch/varlatch/go/lib/backup"
	"github.com/varlatch/varlatch/go/lib/internal/gcm"
)

const minBaseObjectSize = int64(BaseHeaderSize) + int64(plainFramePrefixSize) + int64(gcm.TagSize)

// Test hooks for simulating cleanup failures.
var (
	removeAll  = os.RemoveAll
	removePack = os.Remove
)

// OpenBaseOptions configures OpenBase and OpenBaseWithChainKey.
type OpenBaseOptions struct {
	Pace          func(done int64) error  // called during decrypt, padding check, and decompress
	BeforeExtract func(total int64) error // called after auth and padding check, before decompressing pages
}

// OpenedBase holds an authenticated VLTREP01 base object and its extracted
// database image inside a private scratch directory. Call Close when finished.
type OpenedBase struct {
	Header     Header
	Manifest   BaseManifest
	ConfigJSON []byte
	SHA256     Digest
	dir        string
	pagesPath  string
}

// PagesPath returns the path to the extracted database image, valid until Close.
func (b *OpenedBase) PagesPath() string {
	if b == nil {
		return ""
	}
	return b.pagesPath
}

// Close removes the scratch directory holding the extracted base pages.
// If removal fails, the handle keeps its directory path so the caller can
// retry Close later.
func (b *OpenedBase) Close() error {
	if b == nil || b.dir == "" {
		return nil
	}
	if err := removeAll(b.dir); err != nil {
		return err
	}
	b.dir, b.pagesPath = "", ""
	return nil
}

// OpenedSegment holds an authenticated, decompressed VLTREP01 segment object.
type OpenedSegment struct {
	Header     Header
	Manifest   SegmentManifest
	ConfigJSON []byte
	Pages      []PageImage
	SHA256     Digest
}

// OpenBase authenticates and extracts a VLTREP01 base object at objPath using
// bek (deriving the chain key from the header's chainSalt) into a ".vltrep-open-*"
// directory inside scratchDir. No plaintext is inspected or returned until the
// streaming AES-256-GCM tag verifies, and all scratch files are removed on error.
//
// Scratch space: scratchDir must have free space for both the full padded
// plaintext authenticated.pack and the extracted pages.db simultaneously (the
// padded pack is written before BeforeExtract can check space for pages.db,
// and removed once pages.db is complete). Callers must supply a private
// scratchDir they own; on Windows file mode bits do not restrict access, so
// scratchDir's ACL must restrict access to the service account. To reclaim
// directories left by a killed process, call RemoveStaleTemps(scratchDir)
// only when no OpenBase call is in flight and every OpenedBase from
// scratchDir has been closed (its pages.db lives there); for a scratchDir
// shared by several restores, clean once at process startup.
func OpenBase(objPath string, bek backup.BEK, scratchDir string, opts OpenBaseOptions) (*OpenedBase, error) {
	return openBaseFile(objPath, &bek, nil, scratchDir, opts)
}

// OpenBaseWithChainKey authenticates and extracts a VLTREP01 base object using
// a pre-derived chainKey. The caller must retain exclusive ownership of chainKey
// until this call returns (do not call chainKey.Clear concurrently). See
// OpenBase for scratch-space, access-control, and crash-recovery requirements.
func OpenBaseWithChainKey(objPath string, chainKey *ChainKey, scratchDir string, opts OpenBaseOptions) (*OpenedBase, error) {
	if chainKey == nil || !chainKey.valid {
		return nil, fmt.Errorf("%w: missing or cleared chain key", ErrIntegrity)
	}
	return openBaseFile(objPath, nil, chainKey, scratchDir, opts)
}

func openBaseFile(objPath string, bek *backup.BEK, chainKey *ChainKey, scratchDir string, opts OpenBaseOptions) (*OpenedBase, error) {
	f, fi1, err := openRegularFile(objPath)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	if fi1.Size() > MaxObjectBytes {
		return nil, fmt.Errorf("%w: base object size %d exceeds %d", ErrSize, fi1.Size(), int64(MaxObjectBytes))
	}
	hdr, err := ParseHeader(f)
	if err != nil {
		return nil, err
	}
	if _, err := basePlainSize(hdr, fi1.Size()); err != nil {
		return nil, err
	}
	if bek != nil {
		if chainKey, err = DeriveChainKey(*bek, hdr.ChainSalt); err != nil {
			return nil, err
		}
		defer chainKey.Clear()
	}
	ob, err := openBaseReader(f, fi1.Size(), hdr, chainKey, scratchDir, opts)
	if err != nil {
		return nil, err
	}
	fi2, err := f.Stat()
	if err != nil || fi2.Size() != fi1.Size() || !fi2.ModTime().Equal(fi1.ModTime()) {
		_ = ob.Close()
		if err != nil {
			return nil, err
		}
		return nil, fmt.Errorf("%w: base object changed while opening", ErrSize)
	}
	return ob, nil
}

// ReadBaseManifest authenticates the base and reads its manifest without
// expanding the database. The result says nothing about SQLite's tip state.
func ReadBaseManifest(r io.Reader, size int64, bek backup.BEK, scratchDir string) (BaseManifest, error) {
	hdr, err := ParseHeader(r)
	if err != nil {
		return BaseManifest{}, err
	}
	key, err := DeriveChainKey(bek, hdr.ChainSalt)
	if err != nil {
		return BaseManifest{}, err
	}
	defer key.Clear()
	done := errors.New("base manifest authenticated")
	var manifest BaseManifest
	_, err = openBaseReaderChecked(r, size, hdr, key, scratchDir, OpenBaseOptions{}, func(m BaseManifest) error {
		manifest = m
		return done
	})
	if err != done {
		return BaseManifest{}, err
	}
	return manifest, nil
}

func basePlainSize(hdr Header, size int64) (int64, error) {
	if hdr.Kind != KindBase {
		return 0, fmt.Errorf("%w: expected base object, got %s", ErrFormat, hdr.Kind)
	}
	if size < minBaseObjectSize {
		return 0, fmt.Errorf("%w: truncated or invalid base object (%d bytes)", ErrSize, size)
	}
	if size > MaxObjectBytes {
		return 0, fmt.Errorf("%w: base object size %d exceeds %d", ErrSize, size, int64(MaxObjectBytes))
	}
	return size - int64(BaseHeaderSize) - int64(gcm.TagSize), nil
}

// openBaseReader streams a base object's ciphertext and tag (after hdr was read)
// into a private temp file, verifies the GCM tag before reading any plaintext,
// validates framing, zero padding, and zstd frame, and extracts pages.db.
func openBaseReader(r io.Reader, size int64, hdr Header, chainKey *ChainKey, scratchDir string, opts OpenBaseOptions) (*OpenedBase, error) {
	return openBaseReaderChecked(r, size, hdr, chainKey, scratchDir, opts, nil)
}

func openBaseReaderChecked(r io.Reader, size int64, hdr Header, chainKey *ChainKey, scratchDir string, opts OpenBaseOptions, beforeManifest func(BaseManifest) error) (*OpenedBase, error) {
	plainSize, err := basePlainSize(hdr, size)
	if err != nil {
		return nil, err
	}
	objKey, err := DeriveObjectKey(chainKey, KindBase, hdr.ChainID, 0, hdr.ObjectSalt)
	if err != nil {
		return nil, err
	}
	gs, err := gcm.New(objKey[:], hdr.Nonce[:], hdr.Raw, true)
	clear(objKey[:])
	if err != nil {
		return nil, err
	}
	dir, err := os.MkdirTemp(scratchDir, openScratchPrefix)
	if err != nil {
		return nil, err
	}
	keep := false
	defer func() {
		if !keep {
			_ = os.RemoveAll(dir)
		}
	}()
	packPath := filepath.Join(dir, "authenticated.pack")
	pack, err := os.OpenFile(packPath, os.O_RDWR|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return nil, err
	}
	defer pack.Close()

	wireHash := sha256.New()
	wireHash.Write(hdr.Raw)
	var done int64
	pace := func() error {
		if opts.Pace != nil {
			return opts.Pace(done)
		}
		return nil
	}
	if err := decryptBaseToPack(r, pack, wireHash, gs, plainSize, &done, pace); err != nil {
		return nil, err
	}
	pf, err := readPlainFraming(pack, plainSize, true)
	if err != nil {
		return nil, err
	}
	man, err := ParseBaseManifest(pf.manBytes)
	if err != nil {
		return nil, err
	}
	if man.ChainID != hdr.ChainID {
		return nil, fmt.Errorf("%w: base header and manifest chainId differ", ErrChainMismatch)
	}
	if err := verifyZeroPaddingReader(io.NewSectionReader(pack, pf.padOff, pf.padLen), pf.padLen, pace); err != nil {
		return nil, err
	}
	expectedRaw := int64(man.PageCount) * int64(man.PageSize)
	if expectedRaw < 0 || expectedRaw > MaxPlaintextBytes {
		return nil, fmt.Errorf("%w: base raw size %d exceeds %d", ErrSize, expectedRaw, int64(MaxPlaintextBytes))
	}
	if beforeManifest != nil {
		if err := beforeManifest(man); err != nil {
			return nil, err
		}
	}
	if opts.BeforeExtract != nil {
		if err := opts.BeforeExtract(expectedRaw); err != nil {
			return nil, err
		}
	}
	if err := checkFrame(io.NewSectionReader(pack, pf.zstdOff, pf.zstdLen), pf.zstdLen, expectedRaw, pace); err != nil {
		return nil, err
	}
	pagesPath := filepath.Join(dir, "pages.db")
	pagesFile, err := os.OpenFile(pagesPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return nil, err
	}
	defer pagesFile.Close()
	dec, err := newDecompressor(io.NewSectionReader(pack, pf.zstdOff, pf.zstdLen), pace)
	if err != nil {
		return nil, err
	}
	defer dec.Close()
	pw := bufio.NewWriterSize(pagesFile, streamChunk)
	if written, err := io.CopyN(pw, dec, expectedRaw); err != nil {
		if errors.Is(err, io.EOF) {
			return nil, fmt.Errorf("%w: base decompressed %d bytes, expected %d", ErrCompression, written, expectedRaw)
		}
		return nil, err
	}
	if err := readExactEOF(dec); err != nil {
		return nil, err
	}
	if err := pw.Flush(); err != nil {
		return nil, err
	}
	if err := pagesFile.Close(); err != nil {
		return nil, err
	}
	if err := pack.Close(); err != nil {
		return nil, err
	}
	if err := removePack(packPath); err != nil {
		return nil, err
	}

	var sum Digest
	wireHash.Sum(sum[:0])
	keep = true
	return &OpenedBase{Header: hdr, Manifest: man, ConfigJSON: pf.cfgBytes, SHA256: sum, dir: dir, pagesPath: pagesPath}, nil
}

func decryptBaseToPack(r io.Reader, pack *os.File, wireHash io.Writer, gs *gcm.Stream, plainSize int64, done *int64, pace func() error) error {
	if err := pace(); err != nil {
		return err
	}
	buf := make([]byte, streamChunk)
	defer clear(buf)
	for ct := io.LimitReader(r, plainSize); ; {
		n, rerr := ct.Read(buf)
		if n > 0 {
			_, _ = wireHash.Write(buf[:n])
			// Safe in-place: internal/gcm hashes ciphertext before CTR XOR.
			if err := gs.XOR(buf[:n], buf[:n]); err != nil {
				return fmt.Errorf("%w: %v", ErrIntegrity, err)
			}
			// Write decrypted chunks straight to pack so no extra plaintext copy lingers in bufio.
			if _, err := pack.Write(buf[:n]); err != nil {
				return err
			}
			*done += int64(n)
			if err := pace(); err != nil {
				return err
			}
		}
		if rerr == io.EOF {
			break
		} else if rerr != nil {
			return rerr
		}
	}
	if *done != plainSize {
		return fmt.Errorf("%w: base ciphertext ended at %d of %d bytes", ErrSize, *done, plainSize)
	}
	var tag [gcm.TagSize]byte
	if _, err := io.ReadFull(r, tag[:]); err != nil {
		return fmt.Errorf("%w: truncated base GCM tag", ErrSize)
	}
	_, _ = wireHash.Write(tag[:])
	if err := requireEOF(r); err != nil {
		return err
	}
	// Do not read or act on any byte of authenticated.pack before tag verification.
	if !gs.Verify(tag[:]) {
		return fmt.Errorf("%w: base authentication failed", ErrIntegrity)
	}
	return nil
}

// requireEOF demands a definitive io.EOF from r, retrying legal (0, nil) reads
// a bounded number of times so appended bytes behind a zero-length read cannot
// slip past verification.
func requireEOF(r io.Reader) error {
	var extra [1]byte
	for range 16 {
		n, err := r.Read(extra[:])
		if n > 0 {
			return fmt.Errorf("%w: trailing bytes past base object", ErrSize)
		}
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return err
		}
	}
	return fmt.Errorf("%w: reader failed to reach EOF after base tag", ErrSize)
}

// PeekSegmentManifest authenticates a VLTREP01 segment and validates its
// header, manifest, optional configuration JSON, and zero padding without
// decompressing its page records.
//
// The returned metadata is authenticated for candidate discovery only:
// PeekSegmentManifest can succeed on a segment with an invalid zstd stream, a
// mismatched state digest, or a position outside the valid chain prefix.
// Restore selection must use the verified tip from a full chain rebuild.
func PeekSegmentManifest(raw []byte, chainKey *ChainKey) (Header, SegmentManifest, Digest, error) {
	sp, err := openSegmentPlain(raw, chainKey)
	if err != nil {
		return Header{}, SegmentManifest{}, Digest{}, err
	}
	clear(sp.plain)
	return sp.hdr, sp.man, sp.wireHash, nil
}

// OpenSegment authenticates a VLTREP01 segment in memory, validates its
// manifest, zero padding, and zstd frame against the exact byte size implied
// by changedPages and pageSize before allocating the output buffer, and
// decodes canonical ascending (pgno, pageImage) records.
func OpenSegment(raw []byte, pageSize int, chainKey *ChainKey) (*OpenedSegment, error) {
	if !ValidPageSize(pageSize) {
		return nil, fmt.Errorf("%w: invalid page size %d", ErrSize, pageSize)
	}
	sp, err := openSegmentPlain(raw, chainKey)
	if err != nil {
		return nil, err
	}
	defer clear(sp.plain)

	if int64(sp.man.PageCount)*int64(pageSize) > MaxPlaintextBytes {
		return nil, fmt.Errorf("%w: segment pageCount %d * pageSize %d exceeds %d", ErrSize, sp.man.PageCount, pageSize, int64(MaxPlaintextBytes))
	}
	recSize := int64(4) + int64(pageSize)
	expectedRaw := int64(sp.man.ChangedPages) * recSize
	if expectedRaw < 0 || expectedRaw > MaxSegmentRawBytes {
		return nil, fmt.Errorf("%w: segment raw size %d exceeds %d", ErrSize, expectedRaw, MaxSegmentRawBytes)
	}
	zstdSlice := sp.plain[sp.pf.zstdOff : sp.pf.zstdOff+sp.pf.zstdLen]
	if err := checkFrame(bytes.NewReader(zstdSlice), sp.pf.zstdLen, expectedRaw, nil); err != nil {
		return nil, err
	}
	dec, err := newDecompressor(bytes.NewReader(zstdSlice), nil)
	if err != nil {
		return nil, err
	}
	defer dec.Close()

	var pages []PageImage
	if expectedRaw > 0 {
		rawRecs := make([]byte, int(expectedRaw))
		keepRaw := false
		defer func() {
			if !keepRaw {
				clear(rawRecs)
			}
		}()
		if _, err := io.ReadFull(dec, rawRecs); err != nil {
			if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
				return nil, fmt.Errorf("%w: truncated segment zstd stream", ErrCompression)
			}
			return nil, err
		}
		if err := readExactEOF(dec); err != nil {
			return nil, err
		}
		pages = make([]PageImage, sp.man.ChangedPages)
		var prevPg uint32
		step := int(recSize)
		for i := range sp.man.ChangedPages {
			off := i * step
			pgno := binary.BigEndian.Uint32(rawRecs[off : off+4])
			if pgno == 0 || pgno > sp.man.PageCount || (i > 0 && pgno <= prevPg) {
				return nil, fmt.Errorf("%w: invalid page record at index %d (pgno %d)", ErrInvalidPageRecord, i, pgno)
			}
			prevPg = pgno
			pages[i] = PageImage{Pgno: pgno, Data: rawRecs[off+4 : off+step]}
		}
		keepRaw = true
	} else if err := readExactEOF(dec); err != nil {
		return nil, err
	}
	return &OpenedSegment{Header: sp.hdr, Manifest: sp.man, ConfigJSON: sp.pf.cfgBytes, Pages: pages, SHA256: sp.wireHash}, nil
}

type segPlain struct {
	hdr      Header
	man      SegmentManifest
	pf       plainFrame
	plain    []byte
	wireHash Digest
}

func openSegmentPlain(raw []byte, chainKey *ChainKey) (segPlain, error) {
	if chainKey == nil || !chainKey.valid {
		return segPlain{}, fmt.Errorf("%w: missing or cleared chain key", ErrIntegrity)
	}
	if int64(len(raw)) > MaxSegmentObjectBytes {
		return segPlain{}, fmt.Errorf("%w: segment object size %d exceeds %d", ErrSize, len(raw), MaxSegmentObjectBytes)
	}
	hdr, err := ParseHeader(bytes.NewReader(raw))
	if err != nil {
		return segPlain{}, err
	}
	if hdr.Kind != KindSegment {
		return segPlain{}, fmt.Errorf("%w: expected segment object, got %s", ErrFormat, hdr.Kind)
	}
	if len(raw) < SegmentHeaderSize+plainFramePrefixSize+gcm.TagSize {
		return segPlain{}, fmt.Errorf("%w: truncated segment object (%d bytes)", ErrSize, len(raw))
	}
	objKey, err := DeriveObjectKey(chainKey, KindSegment, hdr.ChainID, hdr.Seq, hdr.ObjectSalt)
	if err != nil {
		return segPlain{}, err
	}
	blk, err := aes.NewCipher(objKey[:])
	clear(objKey[:])
	if err != nil {
		return segPlain{}, err
	}
	aead, err := cipher.NewGCM(blk)
	if err != nil {
		return segPlain{}, err
	}
	plain, err := aead.Open(nil, hdr.Nonce[:], raw[SegmentHeaderSize:], hdr.Raw)
	if err != nil {
		return segPlain{}, fmt.Errorf("%w: segment authentication failed", ErrIntegrity)
	}
	keepPlain := false
	defer func() {
		if !keepPlain {
			clear(plain)
		}
	}()
	pf, err := readPlainFraming(bytes.NewReader(plain), int64(len(plain)), false)
	if err != nil {
		return segPlain{}, err
	}
	man, err := ParseSegmentManifest(pf.manBytes)
	if err != nil {
		return segPlain{}, err
	}
	if man.ChainID != hdr.ChainID {
		return segPlain{}, fmt.Errorf("%w: segment header and manifest chainId differ", ErrChainMismatch)
	}
	if man.Seq != hdr.Seq {
		return segPlain{}, fmt.Errorf("%w: segment header and manifest seq differ", ErrSequenceOrder)
	}
	if hasNonZero(plain[pf.padOff:]) {
		return segPlain{}, fmt.Errorf("%w: non-zero segment padding byte", ErrPadding)
	}
	keepPlain = true
	return segPlain{hdr: hdr, man: man, pf: pf, plain: plain, wireHash: sha256.Sum256(raw)}, nil
}

type plainFrame struct {
	manBytes, cfgBytes               []byte
	zstdOff, zstdLen, padOff, padLen int64
}

// readPlainFraming checks every declared length in the authenticated plaintext
// against protocol ceilings and plainSize before allocating any slice.
func readPlainFraming(r io.ReaderAt, plainSize int64, requireConfig bool) (plainFrame, error) {
	if plainSize < plainFramePrefixSize {
		return plainFrame{}, fmt.Errorf("%w: plaintext too short (%d bytes)", ErrSize, plainSize)
	}
	var pf plainFrame
	var err error
	if pf.manBytes, err = readSizedField(r, 0, 2, MaxManifestBytes, plainSize-12, "manifest"); err != nil {
		return plainFrame{}, err
	}
	cfgOff, minCfg := 4+int64(len(pf.manBytes)), int64(0)
	if requireConfig {
		minCfg = 1
	}
	if pf.cfgBytes, err = readSizedField(r, cfgOff, minCfg, MaxConfigurationBytes, plainSize-cfgOff-8, "config"); err != nil {
		return plainFrame{}, err
	}
	if len(pf.cfgBytes) > 0 && !json.Valid(pf.cfgBytes) {
		return plainFrame{}, fmt.Errorf("%w: invalid configuration json", ErrManifest)
	}
	zstdLenOff := cfgOff + 4 + int64(len(pf.cfgBytes))
	var u8 [8]byte
	if _, err := r.ReadAt(u8[:], zstdLenOff); err != nil {
		return plainFrame{}, err
	}
	pf.zstdOff = zstdLenOff + 8
	rem := plainSize - pf.zstdOff
	zstdLenU64 := binary.BigEndian.Uint64(u8[:])
	if zstdLenU64 == 0 || zstdLenU64 > uint64(rem) {
		return plainFrame{}, fmt.Errorf("%w: zstd length %d exceeds remaining plaintext %d", ErrSize, zstdLenU64, rem)
	}
	pf.zstdLen = int64(zstdLenU64)
	pf.padOff = pf.zstdOff + pf.zstdLen
	pf.padLen = plainSize - pf.padOff
	return pf, nil
}

// readSizedField reads a uint32_be length prefix at off, validates it against
// [minLen, maxLen] and avail bytes BEFORE allocating, and reads the payload.
func readSizedField(r io.ReaderAt, off, minLen, maxLen, avail int64, name string) ([]byte, error) {
	var u4 [4]byte
	if _, err := r.ReadAt(u4[:], off); err != nil {
		return nil, err
	}
	n := int64(binary.BigEndian.Uint32(u4[:]))
	if n < minLen || n > maxLen {
		return nil, fmt.Errorf("%w: %s length %d out of range", ErrManifest, name, n)
	}
	if 4+n > avail {
		return nil, fmt.Errorf("%w: %s length %d exceeds available %d", ErrSize, name, n, avail-4)
	}
	if n == 0 {
		return nil, nil
	}
	buf := make([]byte, int(n))
	_, err := r.ReadAt(buf, off+4)
	return buf, err
}

func verifyZeroPaddingReader(r io.Reader, padLen int64, beat func() error) error {
	buf := make([]byte, int(min(padLen, int64(64<<10))))
	for rem := padLen; rem > 0; {
		n, err := io.ReadFull(r, buf[:int(min(rem, int64(len(buf))))])
		if err != nil {
			return fmt.Errorf("%w: short padding read: %v", ErrSize, err)
		}
		if hasNonZero(buf[:n]) {
			return fmt.Errorf("%w: non-zero padding byte", ErrPadding)
		}
		rem -= int64(n)
		if beat != nil {
			if berr := beat(); berr != nil {
				return berr
			}
		}
	}
	return nil
}

func hasNonZero(b []byte) bool {
	for _, v := range b {
		if v != 0 {
			return true
		}
	}
	return false
}
