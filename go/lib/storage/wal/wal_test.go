// SPDX-License-Identifier: Apache-2.0

package wal

import (
	"bytes"
	"encoding/binary"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

type walFrameSpec struct {
	pgno   uint32
	dbSize uint32
	data   []byte
}

func buildWAL(t *testing.T, bigEndian bool, pageSize int, ckptSeq, salt1, salt2 uint32, frames []walFrameSpec) []byte {
	t.Helper()
	var buf bytes.Buffer
	hdr := make([]byte, hdrSize)
	if bigEndian {
		binary.BigEndian.PutUint32(hdr[0:4], magicBE)
	} else {
		binary.BigEndian.PutUint32(hdr[0:4], magicLE)
	}
	binary.BigEndian.PutUint32(hdr[4:8], 3007000)
	psField := uint32(pageSize)
	if pageSize == maxPageSize {
		psField = 1
	}
	binary.BigEndian.PutUint32(hdr[8:12], psField)
	binary.BigEndian.PutUint32(hdr[12:16], ckptSeq)
	binary.BigEndian.PutUint32(hdr[16:20], salt1)
	binary.BigEndian.PutUint32(hdr[20:24], salt2)
	s1, s2 := checksum(bigEndian, hdr[:24], 0, 0)
	binary.BigEndian.PutUint32(hdr[24:28], s1)
	binary.BigEndian.PutUint32(hdr[28:32], s2)
	buf.Write(hdr)

	for _, fr := range frames {
		fh := make([]byte, frameHdrSize)
		binary.BigEndian.PutUint32(fh[0:4], fr.pgno)
		binary.BigEndian.PutUint32(fh[4:8], fr.dbSize)
		binary.BigEndian.PutUint32(fh[8:12], salt1)
		binary.BigEndian.PutUint32(fh[12:16], salt2)
		s1, s2 = checksum(bigEndian, fh[0:8], s1, s2)
		s1, s2 = checksum(bigEndian, fr.data, s1, s2)
		binary.BigEndian.PutUint32(fh[16:20], s1)
		binary.BigEndian.PutUint32(fh[20:24], s2)
		buf.Write(fh)
		buf.Write(fr.data)
	}
	return buf.Bytes()
}

type capturedCommit struct {
	pages  map[uint32][]byte
	dbSize uint32
}

type sliceConsumer struct {
	commits []capturedCommit
	stopErr error
}

func (s *sliceConsumer) OnCommitPages(pages []PageRef, dbSize uint32) error {
	pm := make(map[uint32][]byte, len(pages))
	for _, p := range pages {
		cp := make([]byte, len(p.Data))
		copy(cp, p.Data)
		pm[p.Pgno] = cp
	}
	s.commits = append(s.commits, capturedCommit{pages: pm, dbSize: dbSize})
	return s.stopErr
}

func TestWALHeaderAndResumeCursorValidation(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "bad.db-wal")

	c := &Capturer{Path: path}
	defer c.Close()
	if res, err := c.Capture(nil, ScanOptions{}); err != nil || res.CommitCount != 0 {
		t.Fatalf("missing wal = (%+v, %v), want empty/nil", res, err)
	}
	if _, err := c.Capture(nil, ScanOptions{ExpectCommit: true}); !errors.Is(err, ErrShortCommittedWAL) {
		t.Fatalf("missing wal with ExpectCommit err = %v, want ErrShortCommittedWAL", err)
	}

	if err := os.WriteFile(path, []byte("short"), 0o600); err != nil {
		t.Fatal(err)
	}
	if res, err := c.Capture(nil, ScanOptions{}); err != nil || res.CommitCount != 0 {
		t.Fatalf("short wal = (%+v, %v), want empty/nil", res, err)
	}

	bad := make([]byte, hdrSize)
	if err := os.WriteFile(path, bad, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Capture(nil, ScanOptions{}); !errors.Is(err, ErrBadHeader) {
		t.Fatalf("bad magic err = %v, want ErrBadHeader", err)
	}

	badPS := make([]byte, hdrSize)
	binary.BigEndian.PutUint32(badPS[0:4], magicLE)
	binary.BigEndian.PutUint32(badPS[8:12], 3000)
	s1, s2 := checksum(false, badPS[:24], 0, 0)
	binary.BigEndian.PutUint32(badPS[24:28], s1)
	binary.BigEndian.PutUint32(badPS[28:32], s2)
	if err := os.WriteFile(path, badPS, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Capture(nil, ScanOptions{}); !errors.Is(err, ErrBadHeader) {
		t.Fatalf("bad page size err = %v, want ErrBadHeader", err)
	}

	good := buildWAL(t, false, 4096, 3, 11, 22, []walFrameSpec{
		{pgno: 1, dbSize: 0, data: bytes.Repeat([]byte{0x11}, 4096)},
		{pgno: 2, dbSize: 2, data: bytes.Repeat([]byte{0x22}, 4096)},
	})
	badCks := append([]byte(nil), good...)
	badCks[31] ^= 0xff
	if err := os.WriteFile(path, badCks, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Capture(nil, ScanOptions{}); !errors.Is(err, ErrBadHeader) {
		t.Fatalf("bad checksum err = %v, want ErrBadHeader", err)
	}

	// Capture once to obtain a genuine cursor at frame 2.
	if err := os.WriteFile(path, good, 0o600); err != nil {
		t.Fatal(err)
	}
	baseCap := &Capturer{Path: path}
	defer baseCap.Close()
	if _, err := baseCap.Capture(nil, ScanOptions{}); err != nil {
		t.Fatal(err)
	}
	validCur := baseCap.Cursor
	if !validCur.Valid || validCur.Frames != 2 {
		t.Fatalf("unexpected validCur = %+v", validCur)
	}

	// Append stale old-cycle frames after frame 2 so the file is larger than 5 frames,
	// proving oversized resume cursors fail even when the WAL file is preallocated.
	staleTail := buildWAL(t, false, 4096, 2, 99, 88, []walFrameSpec{
		{pgno: 1, dbSize: 1, data: bytes.Repeat([]byte{0xaa}, 4096)},
		{pgno: 2, dbSize: 2, data: bytes.Repeat([]byte{0xbb}, 4096)},
		{pgno: 3, dbSize: 3, data: bytes.Repeat([]byte{0xcc}, 4096)},
	})[hdrSize:]
	if err := os.WriteFile(path, append(append([]byte(nil), good...), staleTail...), 0o600); err != nil {
		t.Fatal(err)
	}

	badCursors := []struct {
		name string
		cur  Cursor
	}{
		{"pageSize=-24", Cursor{Valid: true, Salt1: 11, Salt2: 22, CkptSeq: 3, PageSize: -24}},
		{"pageSize=0", Cursor{Valid: true, Salt1: 11, Salt2: 22, CkptSeq: 3, PageSize: 0}},
		{"pageSize=8192", Cursor{Valid: true, Salt1: 11, Salt2: 22, CkptSeq: 3, PageSize: 8192}},
		{"frames=-1", Cursor{Valid: true, Salt1: 11, Salt2: 22, CkptSeq: 3, PageSize: 4096, Frames: -1}},
		{"wrong endian", Cursor{Valid: true, Salt1: 11, Salt2: 22, CkptSeq: 3, PageSize: 4096, BigEndianCksum: true}},
		{"wrong ckptSeq", Cursor{Valid: true, Salt1: 11, Salt2: 22, CkptSeq: 9, PageSize: 4096}},
		{"oversized beyond EOF", Cursor{Valid: true, Salt1: 11, Salt2: 22, CkptSeq: 3, PageSize: 4096, Frames: 10, S1: validCur.S1, S2: validCur.S2}},
		{"oversized into stale cycle tail", Cursor{Valid: true, Salt1: 11, Salt2: 22, CkptSeq: 3, PageSize: 4096, Frames: 4, S1: validCur.S1, S2: validCur.S2}},
		{"non-commit boundary frame", Cursor{Valid: true, Salt1: 11, Salt2: 22, CkptSeq: 3, PageSize: 4096, Frames: 1, S1: validCur.S1, S2: validCur.S2}},
		{"wrong checksum at boundary", Cursor{Valid: true, Salt1: 11, Salt2: 22, CkptSeq: 3, PageSize: 4096, Frames: 2, S1: validCur.S1 ^ 1, S2: validCur.S2}},
	}
	for _, tc := range badCursors {
		t.Run(tc.name, func(t *testing.T) {
			cc := &Capturer{Path: path, Cursor: tc.cur}
			defer cc.Close()
			if _, err := cc.Capture(nil, ScanOptions{}); !errors.Is(err, ErrBadCursor) {
				t.Fatalf("cursor %s err = %v, want ErrBadCursor", tc.name, err)
			}
		})
	}

	// Genuine cursor at frame 2 still succeeds cleanly.
	goodResume := &Capturer{Path: path, Cursor: validCur}
	defer goodResume.Close()
	if res, err := goodResume.Capture(nil, ScanOptions{}); err != nil || res.CommitCount != 0 {
		t.Fatalf("valid resume = (%+v, %v), want empty/nil", res, err)
	}
}

func TestWALCaptureEndianSpillRollbackAndCycleGap(t *testing.T) {
	for _, bigEndian := range []bool{false, true} {
		name := "le"
		if bigEndian {
			name = "be"
		}
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			path := filepath.Join(dir, "test.db-wal")
			const ps = 4096

			var frames []walFrameSpec
			for i := 1; i <= 45; i++ {
				var dbSz uint32
				if i == 45 {
					dbSz = 45
				}
				frames = append(frames, walFrameSpec{pgno: uint32(i), dbSize: dbSz, data: bytes.Repeat([]byte{byte(i)}, ps)})
			}
			for i := 46; i <= 47; i++ {
				frames = append(frames, walFrameSpec{pgno: uint32(i), dbSize: 0, data: bytes.Repeat([]byte{0xee}, ps)})
			}

			raw := buildWAL(t, bigEndian, ps, 5, 100, 200, frames)
			if err := os.WriteFile(path, raw, 0o600); err != nil {
				t.Fatal(err)
			}

			c := &Capturer{Path: path}
			defer c.Close()
			var cons sliceConsumer
			res, err := c.Capture(&cons, ScanOptions{ExpectCommit: true})
			if err != nil {
				t.Fatalf("Capture: %v", err)
			}
			if res.CommitCount != 1 || len(cons.commits) != 1 || res.UncommittedAt != 2 || c.Cursor.Frames != 45 {
				t.Fatalf("res=%+v commits=%d cursor=%+v", res, len(cons.commits), c.Cursor)
			}
			for i := 1; i <= 45; i++ {
				if got := cons.commits[0].pages[uint32(i)]; !bytes.Equal(got, bytes.Repeat([]byte{byte(i)}, ps)) {
					t.Fatalf("page %d content mismatch", i)
				}
			}
			for i := 0; i < cap(c.pending); i++ {
				if c.pending[:cap(c.pending)][i].Data != nil {
					t.Fatalf("pending[%d].Data remained non-nil after commit", i)
				}
			}

			raw2 := buildWAL(t, bigEndian, ps, 7, 101, 201, []walFrameSpec{
				{pgno: 1, dbSize: 45, data: bytes.Repeat([]byte{0xab}, ps)},
			})
			if err := os.WriteFile(path, raw2, 0o600); err != nil {
				t.Fatal(err)
			}
			var cons2 sliceConsumer
			res2, err := c.Capture(&cons2, ScanOptions{ExpectCommit: true})
			if err != nil {
				t.Fatalf("Capture cycle 2: %v", err)
			}
			if res2.NewCycles != 1 || !res2.CycleGap || res2.PrevCycleFrames != 45 || res2.PrevCkptSeq != 5 || res2.NewCkptSeq != 7 {
				t.Fatalf("cycle 2 res = %+v", res2)
			}
			if len(cons2.commits) != 1 || !bytes.Equal(cons2.commits[0].pages[1], bytes.Repeat([]byte{0xab}, ps)) {
				t.Fatalf("cycle 2 commit mismatch")
			}
		})
	}
}

func TestCapturerExpectedCommitShortCorruptAndAbandonedExtraCommit(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "tail.db-wal")
	const ps = 4096

	full := buildWAL(t, false, ps, 1, 77, 88, []walFrameSpec{
		{pgno: 1, dbSize: 1, data: bytes.Repeat([]byte{0x01}, ps)},
		{pgno: 2, dbSize: 2, data: bytes.Repeat([]byte{0x02}, ps)},
	})

	// Truncate frame 1 halfway through its payload: fails closed with ErrShortCommittedWAL.
	if err := os.WriteFile(path, full[:hdrSize+frameHdrSize+ps/2], 0o600); err != nil {
		t.Fatal(err)
	}
	cShort := &Capturer{Path: path}
	defer cShort.Close()
	if _, err := cShort.Capture(nil, ScanOptions{ExpectCommit: true}); !errors.Is(err, ErrShortCommittedWAL) {
		t.Fatalf("truncated frame 1 err = %v, want ErrShortCommittedWAL", err)
	}

	// Corrupt checksum on frame 1 when ExpectCommit is set: fails closed with ErrBadCommittedFrame.
	corrupt := append([]byte(nil), full...)
	corrupt[hdrSize+frameHdrSize+10] ^= 0xff
	if err := os.WriteFile(path, corrupt, 0o600); err != nil {
		t.Fatal(err)
	}
	cCorrupt := &Capturer{Path: path}
	defer cCorrupt.Close()
	if _, err := cCorrupt.Capture(nil, ScanOptions{ExpectCommit: true}); !errors.Is(err, ErrBadCommittedFrame) {
		t.Fatalf("corrupt frame 1 err = %v, want ErrBadCommittedFrame", err)
	}

	// MaxCommits=1 rejects a second checksum-valid commit frame (abandoned
	// foreign commit) without delivering it to the consumer or advancing cursor.
	if err := os.WriteFile(path, full, 0o600); err != nil {
		t.Fatal(err)
	}
	cExtra := &Capturer{Path: path}
	defer cExtra.Close()
	var cons sliceConsumer
	res, err := cExtra.Capture(&cons, ScanOptions{ExpectCommit: true, MaxCommits: 1})
	if !errors.Is(err, ErrUnexpectedCommit) {
		t.Fatalf("extra commit err = %v, want ErrUnexpectedCommit", err)
	}
	if len(cons.commits) != 1 || res.CommitCount != 1 || cExtra.Cursor.Frames != 1 {
		t.Fatalf("extra commit was delivered or advanced cursor: commits=%d res=%+v cur=%+v", len(cons.commits), res, cExtra.Cursor)
	}

	// VerifyCommit rejecting frame 1 prevents delivering it to the consumer.
	cVerify := &Capturer{Path: path}
	defer cVerify.Close()
	var consV sliceConsumer
	_, err = cVerify.Capture(&consV, ScanOptions{
		VerifyCommit: func(uint32, uint32, []byte) error { return errors.New("mismatch") },
	})
	if !errors.Is(err, ErrUnexpectedCommit) || len(consV.commits) != 0 || cVerify.Cursor.Frames != 0 {
		t.Fatalf("VerifyCommit reject: err=%v commits=%d cur=%+v", err, len(consV.commits), cVerify.Cursor)
	}

	// EndFrame caps scanning strictly at the published endpoint: frame 2 is never
	// read or delivered when EndFrame=1.
	cCap := &Capturer{Path: path}
	defer cCap.Close()
	var consCap sliceConsumer
	resCap, err := cCap.Capture(&consCap, ScanOptions{ExpectCommit: true, EndFrame: 1, MaxCommits: 1})
	if err != nil || resCap.CommitCount != 1 || resCap.FramesRead != 1 || cCap.Cursor.Frames != 1 || len(consCap.commits) != 1 {
		t.Fatalf("EndFrame=1 capture: err=%v res=%+v cur=%+v commits=%d", err, resCap, cCap.Cursor, len(consCap.commits))
	}
	// EndFrame=2 with MaxCommits=1 rejects an earlier commit frame at n=1 before delivering.
	cEarly := &Capturer{Path: path}
	defer cEarly.Close()
	var consEarly sliceConsumer
	if _, err := cEarly.Capture(&consEarly, ScanOptions{ExpectCommit: true, EndFrame: 2, MaxCommits: 1}); !errors.Is(err, ErrUnexpectedCommit) || len(consEarly.commits) != 0 {
		t.Fatalf("EndFrame=2 early commit: err=%v commits=%d, want ErrUnexpectedCommit and 0 commits", err, len(consEarly.commits))
	}
	// EndFrame pointing past EOF fails closed with ErrShortCommittedWAL.
	cPast := &Capturer{Path: path}
	defer cPast.Close()
	if _, err := cPast.Capture(nil, ScanOptions{ExpectCommit: true, EndFrame: 5}); !errors.Is(err, ErrShortCommittedWAL) {
		t.Fatalf("EndFrame=5 past EOF: err=%v, want ErrShortCommittedWAL", err)
	}

	// Partial non-EOF ReadAt error must propagate immediately.
	ioErr := errors.New("injected partial read EIO")
	cIO := &Capturer{Path: path}
	defer cIO.Close()
	cIO.readAtHook = func(b []byte, off int64) (int, error) {
		n, _ := cIO.f.ReadAt(b[:frameHdrSize+ps], off)
		return n, ioErr
	}
	if _, err := cIO.Capture(nil, ScanOptions{}); !errors.Is(err, ioErr) {
		t.Fatalf("partial non-EOF error = %v, want %v", err, ioErr)
	}
}

func TestCapturerStagingBudgetOverrunAndRepeatedSpills(t *testing.T) {
	dir := t.TempDir()
	const ps = 4096
	frameSz := frameHdrSize + ps

	path1 := filepath.Join(dir, "bulk.db-wal")
	var bulk []walFrameSpec
	for i := 1; i <= 40; i++ {
		var dbSz uint32
		if i == 40 {
			dbSz = 40
		}
		bulk = append(bulk, walFrameSpec{pgno: uint32(i), dbSize: dbSz, data: bytes.Repeat([]byte{byte(i)}, ps)})
	}
	if err := os.WriteFile(path1, buildWAL(t, false, ps, 1, 10, 20, bulk), 0o600); err != nil {
		t.Fatal(err)
	}
	c1 := &Capturer{Path: path1, MaxStagingBytes: 10 * frameSz}
	defer c1.Close()
	if _, err := c1.Capture(nil, ScanOptions{}); !errors.Is(err, ErrStagingLimit) {
		t.Fatalf("bulk overrun err = %v, want ErrStagingLimit", err)
	}
	if c1.pending != nil || c1.spillBuf != nil {
		t.Fatalf("staging buffers not released after ErrStagingLimit: pending=%d spill=%d", cap(c1.pending), cap(c1.spillBuf))
	}

	path2 := filepath.Join(dir, "repeat-spill.db-wal")
	var repeat []walFrameSpec
	for i := 1; i <= 50; i++ {
		var dbSz uint32
		if i == 50 {
			dbSz = 2
		}
		repeat = append(repeat, walFrameSpec{pgno: 2, dbSize: dbSz, data: bytes.Repeat([]byte{byte(i)}, ps)})
	}
	if err := os.WriteFile(path2, buildWAL(t, false, ps, 1, 30, 40, repeat), 0o600); err != nil {
		t.Fatal(err)
	}
	c2 := &Capturer{Path: path2, MaxStagingBytes: 12 * frameSz}
	defer c2.Close()
	if _, err := c2.Capture(nil, ScanOptions{}); !errors.Is(err, ErrStagingLimit) {
		t.Fatalf("repeated same-page spill overrun err = %v, want ErrStagingLimit", err)
	}
	if c2.pending != nil || c2.spillBuf != nil {
		t.Fatalf("staging buffers not released after repeated spill overrun")
	}

	stopErr := errors.New("tick map cap reached")
	c3 := &Capturer{Path: path1, MaxStagingBytes: 100 * frameSz}
	defer c3.Close()
	cons := &sliceConsumer{stopErr: stopErr}
	res, err := c3.Capture(cons, ScanOptions{})
	if !errors.Is(err, stopErr) || !res.ConsumerStopped {
		t.Fatalf("consumer stop = (%+v, %v), want ConsumerStopped=true err=%v", res, err, stopErr)
	}
}
