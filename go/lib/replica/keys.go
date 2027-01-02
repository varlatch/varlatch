// SPDX-License-Identifier: Apache-2.0

package replica

import (
	"crypto/hkdf"
	"crypto/sha256"
	"encoding/binary"
	"fmt"

	"github.com/varlatch/varlatch/go/lib/backup"
)

// ChainKey is the 32-byte key derived once per chain via scrypt(BEK, chainSalt)
// using the archive parameters (ADR-0075 Decision 2).
type ChainKey struct {
	raw   [32]byte
	valid bool
}

// DeriveChainKey derives a chain's key from bek and its 16-byte chainSalt via
// backup.BEK.DeriveScrypt (N=32768, r=8, p=1), zeroing temporary buffers.
// Callers must generate a fresh cryptographically random chainSalt per chain
// and pass the same salt to SealBase so the chain can be restored from bek.
func DeriveChainKey(bek backup.BEK, chainSalt [16]byte) (*ChainKey, error) {
	derived, err := bek.DeriveScrypt(chainSalt[:])
	if err != nil {
		return nil, err
	}
	ck := &ChainKey{valid: true}
	copy(ck.raw[:], derived)
	clear(derived)
	return ck, nil
}

// NewChainKeyFromBytes wraps an already-derived 32-byte chain key (for daemon
// chain resume).
func NewChainKeyFromBytes(raw [32]byte) *ChainKey {
	return &ChainKey{raw: raw, valid: true}
}

// Clear zeroes the chain key material and marks it unusable. Clear requires
// exclusive ownership and must not be called concurrently while any Seal or
// Open operation is using k.
func (k *ChainKey) Clear() {
	if k == nil {
		return
	}
	clear(k.raw[:])
	k.valid = false
}

// DeriveObjectKey derives the 32-byte per-object AES-256-GCM key using
// HKDF-SHA256(chainKey, objectSalt, info) where info is the 33-byte value
// "VLTREP01" || kind || chainID (16 bytes) || uint64_be(seq).
func DeriveObjectKey(chainKey *ChainKey, kind ObjectKind, chainID ChainID, seq uint64, objectSalt [32]byte) ([32]byte, error) {
	if chainKey == nil || !chainKey.valid {
		return [32]byte{}, fmt.Errorf("%w: missing or cleared chain key", ErrIntegrity)
	}
	if chainID.IsZero() || !validKindSeq(kind, seq) {
		return [32]byte{}, fmt.Errorf("%w: invalid kind/seq/chainId for key derivation", ErrFormat)
	}
	var info [8 + 1 + 16 + 8]byte
	copy(info[0:8], Magic)
	info[8] = byte(kind)
	copy(info[9:25], chainID[:])
	binary.BigEndian.PutUint64(info[25:33], seq)
	derived, err := hkdf.Key(sha256.New, chainKey.raw[:], objectSalt[:], string(info[:]), 32)
	if err != nil {
		return [32]byte{}, err
	}
	var out [32]byte
	copy(out[:], derived)
	clear(derived)
	return out, nil
}

func validKindSeq(kind ObjectKind, seq uint64) bool {
	return (kind == KindBase && seq == 0) || (kind == KindSegment && seq >= 1)
}
