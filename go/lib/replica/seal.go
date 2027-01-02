// SPDX-License-Identifier: Apache-2.0

package replica

import (
	"bufio"
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/md5"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/varlatch/varlatch/go/lib/backup"
	"github.com/varlatch/varlatch/go/lib/internal/gcm"
)

const (
	// MaxSegmentRawBytes bounds the decompressed page-record payload of one
	// in-memory segment (128 MiB = 134,217,728 bytes). At Decision 1's default
	// 64 MiB page-map capture limit, even 512-byte pages produce at most ~64.5 MiB
	// of records. Any raised capture limit must fit both MaxSegmentRawBytes and
	// MaxSegmentObjectBytes; ErrSize from SealSegment or SealSegmentBytes signals
	// the caller to break the chain and take a new base.
	//
	// Peak heap budget in SealSegmentBytes for overlapping buffers (raw records,
	// compressed buffer + 1 MiB zstd encoder window, padded plaintext, and GCM
	// ciphertext) is at most ~605,000,000 bytes (~577 MiB) at these ceilings
	// (134,217,728 + ~135,332,000 + 167,772,067 + 167,772,160 bytes), and roughly
	// half that (~288 MiB) at the default 64 MiB capture limit.
	MaxSegmentRawBytes int64 = 128 << 20
	// MaxSegmentObjectBytes bounds one complete wire segment loaded in memory
	// (160 MiB = 167,772,160 bytes: 128 MiB raw + 16 MiB configuration + 1 MiB
	// manifest + one 16 MiB ladder step).
	MaxSegmentObjectBytes int64 = 160 << 20

	plainFramePrefixSize = 4 + 4 + 8 // manifestLen(4) + configLen(4) + zstdLen(8)
	streamChunk          = 1 << 20
)

var (
	// randRead and syncDir are overridden only in tests.
	randRead = rand.Read
	syncDir  = backup.SyncDir
)

// PageImage is one 1-based database page image included in a segment.
type PageImage struct {
	Pgno uint32
	Data []byte
}

// SealStats reports sizes and wire hashes of a sealed VLTREP01 object.
type SealStats struct {
	RawBytes        int64
	CompressedBytes int64
	UnpaddedBytes   int64
	PaddedBytes     int64
	SHA256          Digest
	MD5             [16]byte
	StateDigest     Digest
}

// LinkedError reports that a sealed object or rebuilt database was atomically
// linked into Path and is already published on disk, but syncing its parent
// directory failed so the directory entry may not survive a crash yet. Callers
// detect this via errors.As and can recover the published file using Stats
// (for SealBase and SealSegment) or Result (for Rebuilder.Finalize and
// RebuildChain) without repeating the work.
type LinkedError struct {
	Path   string
	Stats  SealStats
	Result *RebuildResult
	Err    error
}

func (e *LinkedError) Error() string {
	return fmt.Sprintf("replica: object %s was linked, but its directory could not be synced: %v", e.Path, e.Err)
}

func (e *LinkedError) Unwrap() error { return e.Err }

// SealBaseOptions configures SealBase.
type SealBaseOptions struct {
	Pace func(done int64) error
}

// SealBase streams pages from a stable snapshot at dbPath, checks the Merkle
// state digest against manifest.StateDigest (holding about 96 bytes per page in
// memory during the check), compresses with zstd into an ephemerally encrypted
// scratch file, pads to PadBase, encrypts as one streaming AES-256-GCM message,
// and atomically links the file into outPath.
//
// Callers must pass a fresh cryptographically random chainSalt per chain and
// pass the same salt to DeriveChainKey; must keep dbPath unmodified for the
// duration of the call (size or mtime changes are refused with ErrSize); and
// must not call chainKey.Clear concurrently. Scratch space is outside the
// sealed-object budget and requires free disk space of roughly twice the
// compressed image size (encrypted pass-1 scratch plus pass-2 partial output).
// A *LinkedError means outPath is already published with complete Stats, while
// directory fsync failed.
func SealBase(outPath, dbPath string, configJSON []byte, manifest BaseManifest, chainKey *ChainKey, chainSalt [16]byte, opts SealBaseOptions) (SealStats, error) {
	var st SealStats
	if err := checkOutPath(outPath); err != nil {
		return st, err
	}
	if chainKey == nil || !chainKey.valid {
		return st, fmt.Errorf("%w: missing or cleared chain key", ErrIntegrity)
	}
	if len(configJSON) == 0 || len(configJSON) > MaxConfigurationBytes || !json.Valid(configJSON) {
		return st, fmt.Errorf("%w: invalid base configuration", ErrManifest)
	}
	manBytes, err := MarshalBaseManifest(manifest)
	if err != nil {
		return st, err
	}
	in, fi1, err := openRegularFile(dbPath)
	if err != nil {
		return st, err
	}
	defer in.Close()
	rawBytes := int64(manifest.PageCount) * int64(manifest.PageSize)
	if fi1.Size() != rawBytes {
		return st, fmt.Errorf("%w: db size %d != %d pages * %d", ErrPageCountMismatch, fi1.Size(), manifest.PageCount, manifest.PageSize)
	}
	st.RawBytes = rawBytes

	// Pass 1: stream pages through zstd and ephemeral AES-256-GCM into a scratch
	// file while computing the Merkle digest; on kill -9 only unreadable ciphertext remains.
	var scratchKey [32]byte
	var scratchNonce [12]byte
	defer clear(scratchKey[:])
	if _, err := io.ReadFull(rand.Reader, scratchKey[:]); err != nil {
		return st, err
	}
	if _, err := io.ReadFull(rand.Reader, scratchNonce[:]); err != nil {
		return st, err
	}
	encScratch, err := gcm.New(scratchKey[:], scratchNonce[:], scratchAAD, false)
	if err != nil {
		return st, err
	}
	tmpZ, err := os.CreateTemp(filepath.Dir(outPath), scratchZstdPrefix+"*")
	if err != nil {
		return st, err
	}
	tmpZPath := tmpZ.Name()
	defer func() { _ = tmpZ.Close(); _ = os.Remove(tmpZPath) }()
	gw := &gcmEncryptWriter{w: bufio.NewWriterSize(tmpZ, streamChunk), s: encScratch, buf: make([]byte, streamChunk)}
	zw, err := newCompressor(gw, rawBytes)
	if err != nil {
		return st, err
	}
	br := bufio.NewReaderSize(in, streamChunk)
	pageBuf := make([]byte, manifest.PageSize)
	defer clear(pageBuf)
	leaves := make([]Digest, 0, manifest.PageCount)
	var done int64
	if opts.Pace != nil {
		if err := opts.Pace(0); err != nil {
			return st, err
		}
	}
	for range manifest.PageCount {
		if _, err := io.ReadFull(br, pageBuf); err != nil {
			return st, err
		}
		leaves = append(leaves, LeafHash(pageBuf))
		if _, err := zw.Write(pageBuf); err != nil {
			return st, err
		}
		done += int64(manifest.PageSize)
		if opts.Pace != nil && done%streamChunk == 0 {
			if err := opts.Pace(done); err != nil {
				return st, err
			}
		}
	}
	if err := zw.Close(); err != nil {
		return st, err
	}
	if err := gw.w.Flush(); err != nil {
		return st, err
	}
	scratchTag := encScratch.Tag()

	fi2, err := in.Stat()
	if err != nil {
		return st, err
	}
	if fi2.Size() != fi1.Size() || !fi2.ModTime().Equal(fi1.ModTime()) {
		return st, fmt.Errorf("%w: base db changed while sealing", ErrSize)
	}
	tree, err := NewTree(manifest.PageSize, max(int(manifest.PageCount), 1), leaves)
	if err != nil {
		return st, err
	}
	if root := tree.Root(); root != manifest.StateDigest {
		return st, fmt.Errorf("%w: base db digest disagrees with manifest", ErrDigestMismatch)
	}
	st.StateDigest = manifest.StateDigest
	zfi, err := tmpZ.Stat()
	if err != nil {
		return st, err
	}
	st.CompressedBytes = zfi.Size()

	// Read back and verify the encrypted scratch file's tag before using it in pass 2.
	if err := verifyEncryptedScratch(tmpZ, scratchKey[:], scratchNonce[:], scratchTag[:], st.CompressedBytes); err != nil {
		return st, err
	}
	if _, err := tmpZ.Seek(0, io.SeekStart); err != nil {
		return st, err
	}
	decScratch, err := gcm.New(scratchKey[:], scratchNonce[:], scratchAAD, true)
	clear(scratchKey[:])
	if err != nil {
		return st, err
	}

	// Pass 2: stream-encrypt header + framing + zstd + zero padding + GCM tag.
	unpaddedPlain := int64(plainFramePrefixSize) + int64(len(manBytes)) + int64(len(configJSON)) + st.CompressedBytes
	unpaddedTotal := int64(BaseHeaderSize) + unpaddedPlain + int64(gcm.TagSize)
	paddedTotal, err := PadBase(unpaddedTotal)
	if err != nil {
		return st, err
	}
	padLen := paddedTotal - unpaddedTotal
	st.UnpaddedBytes, st.PaddedBytes = unpaddedTotal, paddedTotal

	var objSalt [32]byte
	var nonce [12]byte
	if _, err := io.ReadFull(randReader{}, objSalt[:]); err != nil {
		return st, err
	}
	if _, err := io.ReadFull(randReader{}, nonce[:]); err != nil {
		return st, err
	}
	hdr := encodeBaseHeader(manifest.ChainID, chainSalt, objSalt, nonce)
	objKey, err := DeriveObjectKey(chainKey, KindBase, manifest.ChainID, 0, objSalt)
	if err != nil {
		return st, err
	}
	gs, err := gcm.New(objKey[:], nonce[:], hdr, false)
	clear(objKey[:])
	if err != nil {
		return st, err
	}

	prefix := encodePlainPrefix(manBytes, configJSON, uint64(st.CompressedBytes))
	scratchReader := &gcmDecryptReader{r: bufio.NewReaderSize(tmpZ, streamChunk), s: decScratch, tag: scratchTag, want: st.CompressedBytes}
	plainReader := io.MultiReader(bytes.NewReader(prefix), scratchReader, io.LimitReader(zeroReader{}, padLen))
	shaSum, md5Sum := sha256.New(), md5.New()
	linked, err := writeAtomic(outPath, func(w io.Writer) error {
		mw := io.MultiWriter(w, shaSum, md5Sum)
		if _, err := mw.Write(hdr); err != nil {
			return err
		}
		buf := make([]byte, streamChunk)
		defer clear(buf)
		outBuf := make([]byte, streamChunk)
		for {
			n, rerr := plainReader.Read(buf)
			if n > 0 {
				if err := gs.XOR(outBuf[:n], buf[:n]); err != nil {
					return err
				}
				if _, err := mw.Write(outBuf[:n]); err != nil {
					return err
				}
				done += int64(n)
				if opts.Pace != nil {
					if err := opts.Pace(done); err != nil {
						return err
					}
				}
			}
			if rerr == io.EOF {
				break
			}
			if rerr != nil {
				return rerr
			}
		}
		tag := gs.Tag()
		if _, err := mw.Write(tag[:]); err != nil {
			return err
		}
		shaSum.Sum(st.SHA256[:0])
		md5Sum.Sum(st.MD5[:0])
		return nil
	})
	if err != nil {
		if linked {
			return st, &LinkedError{Path: outPath, Stats: st, Err: err}
		}
		return SealStats{}, err
	}
	return st, nil
}

// SealSegmentBytes encodes, compresses, pads to PadSegment, and seals one
// VLTREP01 segment as a single AES-256-GCM message in memory. The caller must
// not call chainKey.Clear concurrently while sealing.
func SealSegmentBytes(pages []PageImage, pageSize int, configJSON []byte, manifest SegmentManifest, chainKey *ChainKey) ([]byte, SealStats, error) {
	var st SealStats
	if chainKey == nil || !chainKey.valid {
		return nil, st, fmt.Errorf("%w: missing or cleared chain key", ErrIntegrity)
	}
	if !ValidPageSize(pageSize) {
		return nil, st, fmt.Errorf("%w: invalid page size %d", ErrSize, pageSize)
	}
	// The same database-size ceiling OpenSegment enforces, so Seal never
	// publishes a segment Open refuses.
	if int64(manifest.PageCount)*int64(pageSize) > MaxPlaintextBytes {
		return nil, st, fmt.Errorf("%w: segment pageCount %d * pageSize %d exceeds %d", ErrSize, manifest.PageCount, pageSize, int64(MaxPlaintextBytes))
	}
	if len(configJSON) > MaxConfigurationBytes || (len(configJSON) > 0 && !json.Valid(configJSON)) {
		return nil, st, fmt.Errorf("%w: invalid segment configuration", ErrManifest)
	}
	manBytes, err := MarshalSegmentManifest(manifest)
	if err != nil {
		return nil, st, err
	}
	if len(pages) != manifest.ChangedPages {
		return nil, st, fmt.Errorf("%w: pages len %d != manifest changedPages %d", ErrInvalidPageRecord, len(pages), manifest.ChangedPages)
	}
	rawLen := int64(len(pages)) * int64(4+pageSize)
	if rawLen > MaxSegmentRawBytes {
		return nil, st, fmt.Errorf("%w: segment raw size %d exceeds %d", ErrSize, rawLen, MaxSegmentRawBytes)
	}
	raw := make([]byte, 0, rawLen)
	defer clear(raw)
	var prevPg uint32
	for i, p := range pages {
		if p.Pgno == 0 || p.Pgno > manifest.PageCount || (i > 0 && p.Pgno <= prevPg) || len(p.Data) != pageSize {
			return nil, st, fmt.Errorf("%w: invalid page record at index %d (pgno %d)", ErrInvalidPageRecord, i, p.Pgno)
		}
		prevPg = p.Pgno
		raw = binary.BigEndian.AppendUint32(raw, p.Pgno)
		raw = append(raw, p.Data...)
	}
	st.RawBytes = rawLen

	var zbuf bytes.Buffer
	zw, err := newCompressor(&zbuf, rawLen)
	if err != nil {
		return nil, st, err
	}
	if _, err := zw.Write(raw); err != nil {
		return nil, st, err
	}
	if err := zw.Close(); err != nil {
		return nil, st, err
	}
	zbytes := zbuf.Bytes()
	st.CompressedBytes = int64(len(zbytes))

	unpaddedPlain := int64(plainFramePrefixSize) + int64(len(manBytes)) + int64(len(configJSON)) + st.CompressedBytes
	unpaddedTotal := int64(SegmentHeaderSize) + unpaddedPlain + int64(gcm.TagSize)
	paddedTotal, err := PadSegment(unpaddedTotal)
	if err != nil {
		return nil, st, err
	}
	if paddedTotal > MaxSegmentObjectBytes {
		return nil, st, fmt.Errorf("%w: padded segment %d exceeds %d", ErrSize, paddedTotal, MaxSegmentObjectBytes)
	}
	st.UnpaddedBytes, st.PaddedBytes, st.StateDigest = unpaddedTotal, paddedTotal, manifest.StateDigest

	plain := make([]byte, paddedTotal-int64(SegmentHeaderSize)-int64(gcm.TagSize)) // trailing bytes are zero padding
	defer clear(plain)
	off := copy(plain, encodePlainPrefix(manBytes, configJSON, uint64(len(zbytes))))
	copy(plain[off:], zbytes)

	var objSalt [32]byte
	var nonce [12]byte
	if _, err := io.ReadFull(randReader{}, objSalt[:]); err != nil {
		return nil, st, err
	}
	if _, err := io.ReadFull(randReader{}, nonce[:]); err != nil {
		return nil, st, err
	}
	hdr := encodeSegmentHeader(manifest.ChainID, manifest.Seq, objSalt, nonce)
	objKey, err := DeriveObjectKey(chainKey, KindSegment, manifest.ChainID, manifest.Seq, objSalt)
	if err != nil {
		return nil, st, err
	}
	blk, err := aes.NewCipher(objKey[:])
	clear(objKey[:])
	if err != nil {
		return nil, st, err
	}
	aead, err := cipher.NewGCM(blk)
	if err != nil {
		return nil, st, err
	}
	out := aead.Seal(hdr, nonce[:], plain, hdr)
	st.SHA256 = sha256.Sum256(out)
	st.MD5 = md5.Sum(out)
	return out, st, nil
}

// SealSegment seals a segment and writes it atomically into outPath.
// A *LinkedError means outPath is already published with complete Stats, while
// directory fsync failed.
func SealSegment(outPath string, pages []PageImage, pageSize int, configJSON []byte, manifest SegmentManifest, chainKey *ChainKey) (SealStats, error) {
	if err := checkOutPath(outPath); err != nil {
		return SealStats{}, err
	}
	wire, st, err := SealSegmentBytes(pages, pageSize, configJSON, manifest, chainKey)
	if err != nil {
		return st, err
	}
	linked, err := writeAtomic(outPath, func(w io.Writer) error {
		_, err := w.Write(wire)
		return err
	})
	if err != nil {
		if linked {
			return st, &LinkedError{Path: outPath, Stats: st, Err: err}
		}
		return SealStats{}, err
	}
	return st, nil
}

func encodePlainPrefix(manBytes, configJSON []byte, zstdLen uint64) []byte {
	b := make([]byte, 0, plainFramePrefixSize+len(manBytes)+len(configJSON))
	b = binary.BigEndian.AppendUint32(b, uint32(len(manBytes)))
	b = append(b, manBytes...)
	b = binary.BigEndian.AppendUint32(b, uint32(len(configJSON)))
	b = append(b, configJSON...)
	b = binary.BigEndian.AppendUint64(b, zstdLen)
	return b
}

func writeAtomic(outPath string, fn func(w io.Writer) error) (linked bool, err error) {
	if err := checkOutPath(outPath); err != nil {
		return false, err
	}
	var suf [8]byte
	if _, err := rand.Read(suf[:]); err != nil {
		return false, err
	}
	dir := filepath.Dir(outPath)
	partial := filepath.Join(dir, fmt.Sprintf("%s%x", partialPrefix, suf))
	f, err := os.OpenFile(partial, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return false, err
	}
	defer func() { _ = f.Close(); _ = os.Remove(partial) }()
	bw := bufio.NewWriterSize(f, streamChunk)
	if err := fn(bw); err != nil {
		return false, err
	}
	if err := bw.Flush(); err != nil {
		return false, err
	}
	if err := f.Sync(); err != nil {
		return false, err
	}
	if err := f.Close(); err != nil {
		return false, err
	}
	if err := os.Link(partial, outPath); err != nil {
		return false, err
	}
	if err := syncDir(dir); err != nil {
		return true, err
	}
	return true, nil
}

type zeroReader struct{}

func (zeroReader) Read(p []byte) (int, error) { clear(p); return len(p), nil }

type randReader struct{}

func (randReader) Read(p []byte) (int, error) { return randRead(p) }
