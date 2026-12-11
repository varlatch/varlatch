// SPDX-License-Identifier: Apache-2.0

package replica

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"io"
)

// Header is the plaintext wire header of a VLTREP01 base (93 bytes) or segment
// (77 bytes) object, authenticated as AES-256-GCM additional data (Decision 2).
type Header struct {
	Kind       ObjectKind
	ChainID    ChainID
	Seq        uint64
	ChainSalt  [16]byte // KindBase only
	ObjectSalt [32]byte
	Nonce      [12]byte
	Raw        []byte
}

// ParseHeader reads and validates a VLTREP01 base (93-byte) or segment (77-byte)
// header from r without performing any key derivation.
func ParseHeader(r io.Reader) (Header, error) {
	var buf [BaseHeaderSize]byte
	if _, err := io.ReadFull(r, buf[:SegmentHeaderSize]); err != nil {
		return Header{}, fmt.Errorf("%w: short header: %v", ErrFormat, err)
	}
	if string(buf[0:8]) != Magic {
		return Header{}, fmt.Errorf("%w: bad magic", ErrFormat)
	}
	kind := ObjectKind(buf[8])
	var cid ChainID
	copy(cid[:], buf[9:25])
	seq := binary.BigEndian.Uint64(buf[25:33])
	if cid.IsZero() || !validKindSeq(kind, seq) {
		return Header{}, fmt.Errorf("%w: invalid header kind/seq/chainId", ErrFormat)
	}
	h := Header{Kind: kind, ChainID: cid, Seq: seq}
	switch kind {
	case KindBase:
		if _, err := io.ReadFull(r, buf[SegmentHeaderSize:BaseHeaderSize]); err != nil {
			return Header{}, fmt.Errorf("%w: short base header: %v", ErrFormat, err)
		}
		copy(h.ChainSalt[:], buf[33:49])
		copy(h.ObjectSalt[:], buf[49:81])
		copy(h.Nonce[:], buf[81:93])
		h.Raw = bytes.Clone(buf[:BaseHeaderSize])
	case KindSegment:
		copy(h.ObjectSalt[:], buf[33:65])
		copy(h.Nonce[:], buf[65:77])
		h.Raw = bytes.Clone(buf[:SegmentHeaderSize])
	default:
		return Header{}, fmt.Errorf("%w: unknown kind %d", ErrFormat, kind)
	}
	return h, nil
}

func encodeBaseHeader(chainID ChainID, chainSalt [16]byte, objectSalt [32]byte, nonce [12]byte) []byte {
	b := make([]byte, BaseHeaderSize)
	copy(b[0:8], Magic)
	b[8] = byte(KindBase)
	copy(b[9:25], chainID[:])
	binary.BigEndian.PutUint64(b[25:33], 0)
	copy(b[33:49], chainSalt[:])
	copy(b[49:81], objectSalt[:])
	copy(b[81:93], nonce[:])
	return b
}

func encodeSegmentHeader(chainID ChainID, seq uint64, objectSalt [32]byte, nonce [12]byte) []byte {
	b := make([]byte, SegmentHeaderSize)
	copy(b[0:8], Magic)
	b[8] = byte(KindSegment)
	copy(b[9:25], chainID[:])
	binary.BigEndian.PutUint64(b[25:33], seq)
	copy(b[33:65], objectSalt[:])
	copy(b[65:77], nonce[:])
	return b
}
