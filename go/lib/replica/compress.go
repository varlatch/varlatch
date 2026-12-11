// SPDX-License-Identifier: Apache-2.0

package replica

import (
	"bufio"
	"fmt"
	"io"

	"github.com/klauspost/compress/zstd"
)

const (
	zstdWindow    = 1 << 20
	maxZstdWindow = 8 << 20
	beatBytes     = 16 << 20
)

// emptyZstdFrame is the canonical 13-byte RFC 8878 single-segment checksummed
// zstd frame with explicit FrameContentSize = 0 (magic || FHD 0x24 || FCS 0x00
// || empty raw last block 0x01,0x00,0x00 || xxHash64("") low 32 bits LE).
// klauspost/compress/zstd's streaming encoder omits FCS for zero-byte streams,
// so size == 0 writes this frame directly to satisfy strict Open readers.
var emptyZstdFrame = []byte{
	0x28, 0xb5, 0x2f, 0xfd,
	0x24, 0x00,
	0x01, 0x00, 0x00,
	0x99, 0xe9, 0xd8, 0x51,
}

type emptyFrameWriter struct {
	w      io.Writer
	closed bool
}

func (e *emptyFrameWriter) Write(p []byte) (int, error) {
	if len(p) > 0 {
		return 0, fmt.Errorf("%w: unexpected non-empty write to 0-byte zstd frame", ErrSize)
	}
	return 0, nil
}

func (e *emptyFrameWriter) Close() error {
	if e.closed {
		return nil
	}
	e.closed = true
	_, err := e.w.Write(emptyZstdFrame)
	return err
}

// newCompressor writes a single zstd frame with SpeedFastest, a 1 MiB window,
// checksum enabled, and exact declared FrameContentSize (including FCS = 0).
func newCompressor(w io.Writer, size int64) (io.WriteCloser, error) {
	if size == 0 {
		return &emptyFrameWriter{w: w}, nil
	}
	enc, err := zstd.NewWriter(nil, zstd.WithEncoderLevel(zstd.SpeedFastest),
		zstd.WithWindowSize(zstdWindow), zstd.WithEncoderConcurrency(1),
		zstd.WithLowerEncoderMem(true), zstd.WithZeroFrames(true))
	if err != nil {
		return nil, err
	}
	enc.ResetContentSize(w, size)
	return enc, nil
}

// decompressor reads a zstd frame accepted by checkFrame with bounded memory.
// Decoder errors wrap ErrCompression; underlying input/beat errors stay intact.
type decompressor struct {
	z  *zstd.Decoder
	in *beating
}

func newDecompressor(r io.Reader, beat func() error) (*decompressor, error) {
	in := &beating{r: r, beat: beat}
	z, err := zstd.NewReader(in, zstd.WithDecoderConcurrency(1), zstd.WithDecoderLowmem(true), zstd.WithDecoderMaxWindow(maxZstdWindow))
	if err != nil {
		return nil, err
	}
	return &decompressor{z: z, in: in}, nil
}

func (d *decompressor) Read(p []byte) (int, error) {
	n, err := d.z.Read(p)
	if err != nil && err != io.EOF {
		if d.in.err != nil {
			return n, d.in.err
		}
		return n, fmt.Errorf("%w: %w", ErrCompression, err)
	}
	return n, err
}

func (d *decompressor) Close() { d.z.Close() }

type beating struct {
	r    io.Reader
	beat func() error
	err  error
}

func (b *beating) Read(p []byte) (int, error) {
	if b.err == nil && b.beat != nil {
		b.err = b.beat()
	}
	if b.err != nil {
		return 0, b.err
	}
	n, err := b.r.Read(p)
	if err != nil && err != io.EOF {
		b.err = err
	}
	return n, err
}

// checkFrame verifies that the size bytes of r are one zstd frame matching
// content uncompressed bytes without decompressing: no skippable frame, no
// dictionary, checksum required, window <= maxZstdWindow, FrameContentSize
// present and equal to content (including 0), raw/RLE output <= content, and
// zero trailing bytes.
func checkFrame(r io.Reader, size, content int64, beat func() error) error {
	if size <= 0 || content < 0 {
		return ErrCompression
	}
	in := bufio.NewReaderSize(io.LimitReader(r, size), int(min(max(size, int64(zstd.HeaderMaxSize)), int64(1<<16))))
	head, err := in.Peek(int(min(size, int64(zstd.HeaderMaxSize))))
	if err != nil && err != io.EOF {
		return err
	}
	var h zstd.Header
	if h.Decode(head) != nil || h.Skippable || h.DictionaryID != 0 || !h.HasCheckSum ||
		h.WindowSize > maxZstdWindow || (h.SingleSegment && h.FrameContentSize > maxZstdWindow) ||
		!h.HasFCS || h.FrameContentSize != uint64(content) {
		return ErrCompression
	}
	var at, beaten, rawProduced int64
	skip := func(n int) error {
		k, err := in.Discard(n)
		if at += int64(k); err == io.EOF || (err == nil && at > size) {
			return ErrCompression
		}
		return err
	}
	if err := skip(h.HeaderSize); err != nil {
		return err
	}
	for last := false; !last; {
		b, err := in.Peek(3)
		if err == io.EOF {
			return ErrCompression
		}
		if err != nil {
			return err
		}
		v := uint32(b[0]) | uint32(b[1])<<8 | uint32(b[2])<<16
		last = v&1 != 0
		length, kind := int(v>>3), v>>1&3
		if (length == 0 && (!last || kind != 0)) || kind == 3 {
			return ErrCompression
		}
		if kind == 0 || kind == 1 {
			if rawProduced += int64(length); rawProduced > content {
				return ErrCompression
			}
		}
		if kind == 1 {
			length = 1
		}
		if err := skip(3 + length); err != nil {
			return err
		}
		if beat != nil && at-beaten >= beatBytes {
			beaten = at
			if err := beat(); err != nil {
				return err
			}
		}
	}
	if err := skip(4); err != nil {
		return err
	}
	if at != size {
		return ErrCompression
	}
	return nil
}

// readExactEOF drains r to io.EOF (verifying zstd's trailing checksum) and
// refuses any unexpected extra decompressed byte.
func readExactEOF(r io.Reader) error {
	var probe [1]byte
	for {
		n, err := r.Read(probe[:])
		if n > 0 {
			return fmt.Errorf("%w: decompressed output exceeds declared size", ErrCompression)
		}
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return err
		}
	}
}
