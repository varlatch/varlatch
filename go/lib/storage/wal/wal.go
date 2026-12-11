// SPDX-License-Identifier: Apache-2.0

// Package wal reads committed frames from a SQLite write-ahead log file
// starting at a saved cursor, without opening or touching the -shm file.
package wal

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"
)

const (
	hdrSize                = 32
	frameHdrSize           = 24
	magicLE                = 0x377f0682
	magicBE                = 0x377f0683
	defaultReadBuf         = 128 << 10
	maxRetainedSpill       = 4 << 20
	DefaultMaxStagingBytes = 32 << 20 // 32 MiB raw WAL frame staging cap
	minPageSize            = 512
	maxPageSize            = 65536
)

var (
	ErrBadHeader         = errors.New("wal: bad header")
	ErrBadCursor         = errors.New("wal: bad resume cursor")
	ErrShortCommittedWAL = errors.New("wal: short WAL before expected commit frame")
	ErrBadCommittedFrame = errors.New("wal: corrupt frame before expected commit frame")
	ErrUnexpectedCommit  = errors.New("wal: unexpected commit frame beyond committed snapshot")
	ErrStagingLimit      = errors.New("wal: transaction staging budget exceeded")
)

// Cursor records how far a Capturer has consumed the current WAL cycle.
type Cursor struct {
	Valid          bool   `json:"valid"`
	Salt1          uint32 `json:"salt1"`
	Salt2          uint32 `json:"salt2"`
	CkptSeq        uint32 `json:"ckptSeq"`
	Frames         int64  `json:"frames"`
	S1             uint32 `json:"s1"`
	S2             uint32 `json:"s2"`
	PageSize       int    `json:"pageSize"`
	BigEndianCksum bool   `json:"bigEndianCksum"`
}

func (c Cursor) String() string {
	return fmt.Sprintf("cycle(salt1=%d ckpt=%d) frames=%d", c.Salt1, c.CkptSeq, c.Frames)
}

// PageRef references one committed page inside Capturer's reusable read buffer.
// Data is valid only until PageConsumer.OnCommitPages returns.
type PageRef struct {
	Pgno uint32
	Data []byte
}

// PageConsumer receives committed pages directly without per-frame heap
// allocations. Returning a non-nil error stops capture and breaks the chain.
type PageConsumer interface {
	OnCommitPages(pages []PageRef, dbSize uint32) error
}

// ScanOptions configures verification checks for one Capture call.
type ScanOptions struct {
	// ExpectCommit causes Capture to fail closed with ErrShortCommittedWAL or
	// ErrBadCommittedFrame if no valid commit frame is found.
	ExpectCommit bool
	// EndFrame, when > 0, caps scanning at frame EndFrame (SQLite's published
	// WAL endpoint from sqlite3_wal_hook) and requires a valid commit frame at
	// exactly EndFrame. Frames beyond EndFrame are never read or delivered.
	EndFrame int64
	// MaxCommits, when > 0, fails closed with ErrUnexpectedCommit (without
	// delivering the extra commit) if more than MaxCommits checksum-valid
	// commit frames appear in the WAL tail.
	MaxCommits int
	// VerifyCommit, when non-nil, is invoked on the final commit frame's (pgno,
	// dbSize, pageData) before delivering that commit to PageConsumer.
	// Returning a non-nil error aborts delivery and returns ErrUnexpectedCommit.
	VerifyCommit func(pgno, dbSize uint32, data []byte) error
}

// Result describes what one Capture call observed in the WAL.
type Result struct {
	CommitCount     int
	FramesRead      int64
	NewCycles       int
	CycleGap        bool
	PrevCycleFrames int64
	PrevCkptSeq     uint32
	NewCkptSeq      uint32
	UncommittedAt   int64
	ConsumerStopped bool
}

type header struct {
	bigEndian    bool
	pageSize     int
	ckptSeq      uint32
	salt1, salt2 uint32
	cks1, cks2   uint32
}

func validPageSize(ps int) bool { return ps >= minPageSize && ps <= maxPageSize && ps&(ps-1) == 0 }

func readHeader(b []byte) (header, error) {
	var h header
	switch binary.BigEndian.Uint32(b[0:4]) {
	case magicLE:
	case magicBE:
		h.bigEndian = true
	default:
		return h, ErrBadHeader
	}
	ps := int(binary.BigEndian.Uint32(b[8:12]))
	if ps == 1 {
		ps = maxPageSize
	}
	if !validPageSize(ps) {
		return h, ErrBadHeader
	}
	h.pageSize = ps
	h.ckptSeq = binary.BigEndian.Uint32(b[12:16])
	h.salt1, h.salt2 = binary.BigEndian.Uint32(b[16:20]), binary.BigEndian.Uint32(b[20:24])
	h.cks1, h.cks2 = binary.BigEndian.Uint32(b[24:28]), binary.BigEndian.Uint32(b[28:32])
	if s1, s2 := checksum(h.bigEndian, b[:24], 0, 0); s1 != h.cks1 || s2 != h.cks2 {
		return h, ErrBadHeader
	}
	return h, nil
}

func checksum(bigEndian bool, b []byte, s1, s2 uint32) (uint32, uint32) {
	if bigEndian {
		for i := 0; i+8 <= len(b); i += 8 {
			s1 += binary.BigEndian.Uint32(b[i:]) + s2
			s2 += binary.BigEndian.Uint32(b[i+4:]) + s1
		}
		return s1, s2
	}
	for i := 0; i+8 <= len(b); i += 8 {
		s1 += binary.LittleEndian.Uint32(b[i:]) + s2
		s2 += binary.LittleEndian.Uint32(b[i+4:]) + s1
	}
	return s1, s2
}

// Capturer reads committed WAL frames from its cursor, keeping a single WAL
// file descriptor open and reusing bounded buffers. It never opens or touches
// the -shm file. Not safe for concurrent use.
type Capturer struct {
	Path            string
	Cursor          Cursor
	MaxStagingBytes int // defaults to DefaultMaxStagingBytes (32 MiB)

	f          *os.File
	readAtHook func([]byte, int64) (int, error)
	hdrBuf     [hdrSize]byte
	frameHdr   [frameHdrSize]byte
	readBuf    []byte
	pending    []PageRef
	spillBuf   []byte
}

func (c *Capturer) stagingLimit() int {
	if c.MaxStagingBytes > 0 {
		return c.MaxStagingBytes
	}
	return DefaultMaxStagingBytes
}

func (c *Capturer) clearPending(release bool) {
	clear(c.pending[:cap(c.pending)])
	if release {
		c.pending, c.spillBuf = nil, nil
		return
	}
	c.pending = c.pending[:0]
	if cap(c.spillBuf) > maxRetainedSpill {
		c.spillBuf = nil
	} else {
		c.spillBuf = c.spillBuf[:0]
	}
}

func (c *Capturer) ResetFile() { _ = c.Close() }

func (c *Capturer) Close() error {
	c.clearPending(true)
	if c.f == nil {
		return nil
	}
	err := c.f.Close()
	c.f = nil
	return err
}

// verifyCursorBoundary checks that a same-cycle cursor with Frames > 0 lands on
// a real commit frame whose salts and cumulative checksum match the cursor.
// Rejects oversized or corrupted resume cursors before scanning.
func (c *Capturer) verifyCursorBoundary(cur Cursor) error {
	if cur.Frames <= 0 {
		return nil
	}
	frameSz := int64(frameHdrSize + cur.PageSize)
	off := int64(hdrSize) + (cur.Frames-1)*frameSz
	nr, err := c.f.ReadAt(c.frameHdr[:], off)
	if err != nil && !errors.Is(err, io.EOF) {
		return err
	}
	if nr < frameHdrSize {
		return ErrBadCursor
	}
	pg := binary.BigEndian.Uint32(c.frameHdr[0:4])
	size := binary.BigEndian.Uint32(c.frameHdr[4:8])
	salt1 := binary.BigEndian.Uint32(c.frameHdr[8:12])
	salt2 := binary.BigEndian.Uint32(c.frameHdr[12:16])
	cks1 := binary.BigEndian.Uint32(c.frameHdr[16:20])
	cks2 := binary.BigEndian.Uint32(c.frameHdr[20:24])
	if pg == 0 || size == 0 || salt1 != cur.Salt1 || salt2 != cur.Salt2 || cks1 != cur.S1 || cks2 != cur.S2 {
		return ErrBadCursor
	}
	return nil
}

// Capture reads every committed transaction after c.Cursor in the current WAL
// cycle and advances the cursor. Callers hold SQLite's write lock so no other
// writer can append frames concurrently.
func (c *Capturer) Capture(consumer PageConsumer, opts ScanOptions) (Result, error) {
	var res Result
	var h header
	for reopened := false; ; reopened = true {
		if c.f == nil {
			f, err := os.Open(c.Path)
			if errors.Is(err, os.ErrNotExist) {
				if opts.ExpectCommit {
					return res, ErrShortCommittedWAL
				}
				return res, nil
			}
			if err != nil {
				return res, err
			}
			c.f = f
			reopened = true
		}
		nr, err := c.f.ReadAt(c.hdrBuf[:], 0)
		if nr < hdrSize || (err != nil && !errors.Is(err, io.EOF)) {
			c.ResetFile()
			if !reopened {
				continue
			}
			if err != nil && !errors.Is(err, io.EOF) {
				return res, err
			}
			if opts.ExpectCommit {
				return res, ErrShortCommittedWAL
			}
			return res, nil
		}
		if h, err = readHeader(c.hdrBuf[:]); err != nil {
			c.ResetFile()
			if !reopened {
				continue
			}
			return res, err
		}
		break
	}

	cur := c.Cursor
	if cur.Valid && h.salt1 == cur.Salt1 && h.salt2 == cur.Salt2 {
		if cur.PageSize != h.pageSize || cur.BigEndianCksum != h.bigEndian || cur.Frames < 0 || cur.CkptSeq != h.ckptSeq {
			return res, ErrBadCursor
		}
		if err := c.verifyCursorBoundary(cur); err != nil {
			return res, err
		}
		if opts.EndFrame > 0 && opts.EndFrame <= cur.Frames {
			return res, ErrShortCommittedWAL
		}
	} else {
		if cur.Valid {
			res.NewCycles = 1
			res.PrevCycleFrames, res.PrevCkptSeq, res.NewCkptSeq = cur.Frames, cur.CkptSeq, h.ckptSeq
			res.CycleGap = h.ckptSeq != cur.CkptSeq+1
		}
		cur = Cursor{
			Valid: true, Salt1: h.salt1, Salt2: h.salt2, CkptSeq: h.ckptSeq,
			S1: h.cks1, S2: h.cks2, PageSize: h.pageSize, BigEndianCksum: h.bigEndian,
		}
	}

	ps := cur.PageSize
	frameSz := frameHdrSize + ps
	if len(c.readBuf) < frameSz || len(c.readBuf)%frameSz != 0 {
		want := (max(defaultReadBuf, frameSz*4) / frameSz) * frameSz
		c.readBuf = make([]byte, want)
	}

	limit := c.stagingLimit()
	c.clearPending(false)
	spilledCount, stagedBytes := 0, 0
	s1, s2, n := cur.S1, cur.S2, cur.Frames
	var pendingFrames int64
	badFrame := false
	partialTail := false

	for {
		buf := c.readBuf
		if opts.EndFrame > 0 {
			rem := opts.EndFrame - n
			if rem <= 0 {
				break
			}
			maxBytes := rem * int64(frameSz)
			if maxBytes < int64(len(buf)) {
				buf = buf[:int(maxBytes)]
			}
		}
		off := int64(hdrSize) + n*int64(frameSz)
		var rn int
		var rerr error
		if c.readAtHook != nil {
			rn, rerr = c.readAtHook(buf, off)
		} else {
			rn, rerr = c.f.ReadAt(buf, off)
		}
		if rerr != nil && !errors.Is(rerr, io.EOF) {
			c.ResetFile()
			return res, rerr
		}
		if rn%frameSz != 0 {
			partialTail = true
		}
		fullFrames := rn / frameSz
		if fullFrames == 0 {
			break
		}
		stopped := false
		for i := 0; i < fullFrames; i++ {
			frame := c.readBuf[i*frameSz : (i+1)*frameSz]
			pg := binary.BigEndian.Uint32(frame[0:4])
			size := binary.BigEndian.Uint32(frame[4:8])
			salt1 := binary.BigEndian.Uint32(frame[8:12])
			salt2 := binary.BigEndian.Uint32(frame[12:16])
			if salt1 != cur.Salt1 || salt2 != cur.Salt2 {
				stopped = true
				break
			}
			if pg == 0 {
				badFrame = true
				stopped = true
				break
			}
			a, b := checksum(cur.BigEndianCksum, frame[0:8], s1, s2)
			a, b = checksum(cur.BigEndianCksum, frame[frameHdrSize:], a, b)
			if a != binary.BigEndian.Uint32(frame[16:20]) || b != binary.BigEndian.Uint32(frame[20:24]) {
				badFrame = true
				stopped = true
				break
			}
			if stagedBytes+frameSz > limit {
				c.clearPending(true)
				return res, ErrStagingLimit
			}
			stagedBytes += frameSz
			s1, s2 = a, b
			n++
			pendingFrames++
			res.FramesRead++
			c.pending = append(c.pending, PageRef{Pgno: pg, Data: frame[frameHdrSize:]})
			if size != 0 {
				if opts.MaxCommits > 0 && res.CommitCount >= opts.MaxCommits {
					c.clearPending(true)
					c.Cursor = cur
					return res, ErrUnexpectedCommit
				}
				if opts.EndFrame > 0 && opts.MaxCommits == 1 && n != opts.EndFrame {
					c.clearPending(true)
					c.Cursor = cur
					return res, ErrUnexpectedCommit
				}
				if opts.VerifyCommit != nil && (opts.EndFrame == 0 || n == opts.EndFrame) {
					if verr := opts.VerifyCommit(pg, size, frame[frameHdrSize:]); verr != nil {
						c.clearPending(true)
						c.Cursor = cur
						return res, fmt.Errorf("%w: %v", ErrUnexpectedCommit, verr)
					}
				}
				var cbErr error
				if consumer != nil {
					cbErr = consumer.OnCommitPages(c.pending, size)
				}
				res.CommitCount++
				cur.Frames, cur.S1, cur.S2 = n, s1, s2
				c.clearPending(cap(c.spillBuf) > maxRetainedSpill)
				spilledCount, stagedBytes, pendingFrames = 0, 0, 0
				if cbErr != nil {
					res.ConsumerStopped = true
					c.Cursor = cur
					return res, cbErr
				}
			}
		}
		if stopped || (opts.EndFrame > 0 && n >= opts.EndFrame) || rn < len(buf) || (rerr != nil && errors.Is(rerr, io.EOF)) {
			break
		}
		if len(c.pending) > spilledCount {
			for i := spilledCount; i < len(c.pending); i++ {
				c.spillBuf = append(c.spillBuf, c.pending[i].Data...)
			}
			spilledCount = len(c.pending)
			for i := 0; i < spilledCount; i++ {
				c.pending[i].Data = c.spillBuf[i*ps : (i+1)*ps]
			}
		}
	}

	c.clearPending(cap(c.spillBuf) > maxRetainedSpill)
	res.UncommittedAt = pendingFrames
	c.Cursor = cur
	if opts.EndFrame > 0 && cur.Frames != opts.EndFrame {
		if badFrame {
			return res, ErrBadCommittedFrame
		}
		return res, ErrShortCommittedWAL
	}
	if opts.ExpectCommit && res.CommitCount == 0 {
		if badFrame {
			return res, ErrBadCommittedFrame
		}
		return res, ErrShortCommittedWAL
	}
	if partialTail && res.CommitCount == 0 {
		return res, ErrShortCommittedWAL
	}
	return res, nil
}
