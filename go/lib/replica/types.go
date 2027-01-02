// SPDX-License-Identifier: Apache-2.0

// Package replica implements the VLTREP01 client-side-encrypted replication
// format, key derivation, padding ladders, RFC 6962 Merkle state digest,
// chain verification, and restore selection (ADR-0075). It is Apache-2.0 and
// holds no network or storage engine code.
package replica

import (
	"crypto/rand"
	"crypto/sha1"
	"encoding/hex"
	"errors"
	"fmt"
)

const (
	// Magic is the 8-byte wire format identifier for all VLTREP01 objects.
	Magic = "VLTREP01"

	// BaseHeaderSize is the plaintext header length of a base object (93 bytes).
	BaseHeaderSize = 8 + 1 + 16 + 8 + 16 + 32 + 12
	// SegmentHeaderSize is the plaintext header length of a segment object (77 bytes).
	SegmentHeaderSize = 8 + 1 + 16 + 8 + 32 + 12

	// MaxManifestBytes bounds a sealed object's JSON manifest (matches lib/backup).
	MaxManifestBytes = 1 << 20
	// MaxConfigurationBytes bounds configuration.json inside an object (matches lib/backup).
	MaxConfigurationBytes = 16 << 20
	// MaxPlaintextBytes bounds an object's uncompressed database payload (60 GiB).
	MaxPlaintextBytes = 60 << 30
	// MaxObjectBytes is the v1 wire format ceiling (64 GiB), distinct from the
	// cloud's configurable max_archive_bytes and the per-slot quota.
	// It sits on both padding ladders (a base just over the 56 GiB rung pads to
	// 64 GiB) and stays below single-message AES-256-GCM's (2^32 - 2) * 16 byte
	// limit once either header (93 or 77 bytes) and the 16-byte tag are removed.
	// The in-memory segment open path enforces its own smaller allocation
	// bound independent of this wire ceiling.
	MaxObjectBytes = 64 << 30

	// MinPageSize and MaxPageSize are SQLite's valid power-of-two page sizes.
	MinPageSize = 512
	MaxPageSize = 65536

	// MaxProtocolInt is the fixed 32-bit signed wire ceiling (2^31 - 1) used for
	// bounded integer manifest fields so 32-bit and 64-bit builds agree.
	MaxProtocolInt = 1<<31 - 1
	// MaxPageCount bounds pageCount in manifests: a database larger than the
	// largest wire base cannot replicate. The seal path enforces the exact frame size,
	// using the chain's real page size, before any allocation or decompression.
	MaxPageCount = MaxObjectBytes / MinPageSize
	// MaxChangedPages bounds changedPages in a segment manifest at the minimum
	// record size (MinPageSize + 4). The seal path enforces the exact frame size, using
	// the chain's real page size, before any allocation or decompression.
	MaxChangedPages = MaxObjectBytes / (MinPageSize + 4)

	// MaxEventIDBytes and MaxReleaseVersionBytes bound strict ASCII manifest strings.
	MaxEventIDBytes        = 128
	MaxReleaseVersionBytes = 64
)

var (
	ErrFormat                = errors.New("replica: unsupported format or header")
	ErrSize                  = errors.New("replica: invalid size")
	ErrIntegrity             = errors.New("replica: integrity check failed")
	ErrManifest              = errors.New("replica: invalid manifest")
	ErrCompression           = errors.New("replica: invalid compressed payload")
	ErrPadding               = errors.New("replica: invalid padding")
	ErrChainMismatch         = errors.New("replica: chain id mismatch")
	ErrInstallationMismatch  = errors.New("replica: installation id mismatch")
	ErrSequenceOrder         = errors.New("replica: out-of-order or gapped sequence")
	ErrPrevHashMismatch      = errors.New("replica: previous object sha256 mismatch")
	ErrPageCountMismatch     = errors.New("replica: page count mismatch")
	ErrDigestMismatch        = errors.New("replica: state digest mismatch")
	ErrInvalidPageRecord     = errors.New("replica: invalid page record")
	ErrNotIdle               = errors.New("replica: tip failed idle rule")
	ErrAuditPositionMismatch = errors.New("replica: audit position mismatch")
	ErrKeyVersionsMismatch   = errors.New("replica: required key versions mismatch")
	ErrChainStopped          = errors.New("replica: chain stopped at earlier error")
)

// ObjectKind distinguishes base (seq 0) and segment (seq >= 1) wire objects.
type ObjectKind uint8

const (
	KindBase    ObjectKind = 0
	KindSegment ObjectKind = 1
)

func (k ObjectKind) String() string {
	switch k {
	case KindBase:
		return "base"
	case KindSegment:
		return "segment"
	default:
		return fmt.Sprintf("unknown(%d)", k)
	}
}

// ChainID is a random 128-bit chain identifier encoded as 32 lowercase hex chars.
type ChainID [16]byte

// NewChainID generates a random non-zero 128-bit chain identifier.
func NewChainID() (ChainID, error) {
	var id ChainID
	for {
		if _, err := rand.Read(id[:]); err != nil {
			return ChainID{}, err
		}
		if !id.IsZero() {
			return id, nil
		}
	}
}

// ParseChainID parses a 32-character lowercase hex chain ID.
func ParseChainID(s string) (ChainID, error) {
	var id ChainID
	if !decodeLowerHex(id[:], s) {
		return ChainID{}, fmt.Errorf("%w: invalid chain id", ErrFormat)
	}
	return id, nil
}

func (id ChainID) String() string               { return hex.EncodeToString(id[:]) }
func (id ChainID) IsZero() bool                 { return id == (ChainID{}) }
func (id ChainID) MarshalText() ([]byte, error) { return []byte(id.String()), nil }
func (id *ChainID) UnmarshalText(text []byte) error {
	parsed, err := ParseChainID(string(text))
	if err != nil {
		return err
	}
	*id = parsed
	return nil
}

// Digest is a 32-byte SHA-256 digest encoded as 64 lowercase hex characters.
type Digest [32]byte

// ParseDigest parses a 64-character lowercase hex SHA-256 digest.
func ParseDigest(s string) (Digest, error) {
	var d Digest
	if !decodeLowerHex(d[:], s) {
		return Digest{}, fmt.Errorf("%w: invalid digest", ErrFormat)
	}
	return d, nil
}

func (d Digest) String() string               { return hex.EncodeToString(d[:]) }
func (d Digest) IsZero() bool                 { return d == (Digest{}) }
func (d Digest) MarshalText() ([]byte, error) { return []byte(d.String()), nil }
func (d *Digest) UnmarshalText(text []byte) error {
	parsed, err := ParseDigest(string(text))
	if err != nil {
		return err
	}
	*d = parsed
	return nil
}

func decodeLowerHex(dst []byte, s string) bool {
	if len(s) != len(dst)*2 {
		return false
	}
	for i := range len(s) {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	_, err := hex.Decode(dst, []byte(s))
	return err == nil
}

// AuditPosition is the highest audit_events.event_order and its event ID at an
// object's state. An empty audit table is {EventOrder: 0, EventID: ""}.
type AuditPosition struct {
	EventOrder int64  `json:"eventOrder"`
	EventID    string `json:"eventId"`
}

// Release records the varlatchd release and schema version that produced a base.
type Release struct {
	Version        string `json:"version"`
	APIMajor       int    `json:"apiMajor"`
	DatabaseSchema int    `json:"databaseSchema"`
}

// ValidPageSize reports whether pageSize is a valid SQLite power-of-two page size.
func ValidPageSize(pageSize int) bool {
	return pageSize >= MinPageSize && pageSize <= MaxPageSize && pageSize&(pageSize-1) == 0
}

// RFC 9562 Appendix C DNS namespace UUID (6ba7b810-9dad-11d1-80b4-00c04fd430c8)
// and Varlatch's derived replica namespace UUIDv5(NamespaceDNS, "replica.varlatch.com").
var (
	namespaceDNS     = [16]byte{0x6b, 0xa7, 0xb8, 0x10, 0x9d, 0xad, 0x11, 0xd1, 0x80, 0xb4, 0x00, 0xc0, 0x4f, 0xd4, 0x30, 0xc8}
	replicaNamespace = uuidv5(namespaceDNS, "replica.varlatch.com")
)

// RestoreID returns the deterministic RFC 9562 UUIDv5 for restoring chainID at
// seq, so retrying a restore to the same point reuses the same gate and hold ID
// (ADR-0075 Decision 9). SHA-1 is mandated by RFC 9562 Section 5.5 for UUIDv5.
func RestoreID(chainID ChainID, seq uint64) string {
	u := uuidv5(replicaNamespace, fmt.Sprintf("%s:%s:%d", Magic, chainID.String(), seq))
	return fmt.Sprintf("%08x-%04x-%04x-%04x-%012x", u[0:4], u[4:6], u[6:8], u[8:10], u[10:16])
}

func uuidv5(ns [16]byte, name string) [16]byte {
	h := sha1.New()
	h.Write(ns[:])
	h.Write([]byte(name))
	var sum [sha1.Size]byte
	h.Sum(sum[:0])
	var u [16]byte
	copy(u[:], sum[:16])
	u[6] = (u[6] & 0x0f) | 0x50
	u[8] = (u[8] & 0x3f) | 0x80
	return u
}
