// SPDX-License-Identifier: Apache-2.0

package replica

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"io"
	"math"
	"testing"

	"golang.org/x/crypto/hkdf"
	"golang.org/x/crypto/scrypt"

	"github.com/varlatch/varlatch/go/lib/backup"
)

func seedBytes32(label string) [32]byte { return sha256.Sum256([]byte("seed32:" + label)) }

func seedBytes16(label string) [16]byte {
	s := sha256.Sum256([]byte("seed16:" + label))
	var out [16]byte
	copy(out[:], s[:16])
	return out
}

func seedBytes12(label string) [12]byte {
	s := sha256.Sum256([]byte("seed12:" + label))
	var out [12]byte
	copy(out[:], s[:12])
	return out
}

func TestDeriveChainKeyAndClear(t *testing.T) {
	keySeed := seedBytes32("bek-key-file")
	salt := seedBytes16("chain-salt")
	pass := []byte("varlatch replica test passphrase v1")

	keyBEK, err := backup.KeyBEK(keySeed[:])
	if err != nil {
		t.Fatal(err)
	}
	passBEK, err := backup.PassphraseBEK(pass)
	if err != nil {
		t.Fatal(err)
	}

	// Empty BEK rejected without incrementing Derivations.
	before := backup.Derivations()
	if _, err := DeriveChainKey(backup.BEK{}, salt); err == nil {
		t.Fatal("expected error for empty BEK")
	}
	if backup.Derivations() != before {
		t.Fatalf("Derivations changed on error: %d != %d", backup.Derivations(), before)
	}

	// Key-file BEK and passphrase BEK both match scrypt(N=32768, r=8, p=1) and increment Derivations.
	for _, tc := range []struct {
		name     string
		bek      backup.BEK
		material []byte
	}{
		{"key", keyBEK, keySeed[:]},
		{"passphrase", passBEK, pass},
	} {
		n0 := backup.Derivations()
		ck, err := DeriveChainKey(tc.bek, salt)
		if err != nil {
			t.Fatalf("%s DeriveChainKey: %v", tc.name, err)
		}
		if backup.Derivations() != n0+1 {
			t.Errorf("%s Derivations = %d, want %d", tc.name, backup.Derivations(), n0+1)
		}
		want, err := scrypt.Key(tc.material, salt[:], 32768, 8, 1, 32)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(ck.raw[:], want) {
			t.Errorf("%s ChainKey mismatch", tc.name)
		}
		ck.Clear()
		if ck.valid || ck.raw != ([32]byte{}) {
			t.Errorf("%s Clear did not zero and invalidate ChainKey", tc.name)
		}
		if _, err := DeriveObjectKey(ck, KindBase, seedChainID("c1"), 0, seedBytes32("os")); !errors.Is(err, ErrIntegrity) {
			t.Errorf("%s cleared ChainKey err = %v, want ErrIntegrity", tc.name, err)
		}
	}

	// Nil ChainKey Clear is a no-op and DeriveObjectKey rejects nil.
	var nilCK *ChainKey
	nilCK.Clear()
	if _, err := DeriveObjectKey(nil, KindBase, seedChainID("c1"), 0, seedBytes32("os")); !errors.Is(err, ErrIntegrity) {
		t.Errorf("nil ChainKey err = %v, want ErrIntegrity", err)
	}
}

func TestDeriveObjectKey(t *testing.T) {
	ckRaw := seedBytes32("chain-key-raw")
	ck := NewChainKeyFromBytes(ckRaw)
	cid := seedChainID("obj-key-chain")
	objSalt := seedBytes32("obj-salt-1")

	// Cross-check against independent x/crypto/hkdf with exact 33-byte info.
	for _, tc := range []struct {
		kind ObjectKind
		seq  uint64
	}{
		{KindBase, 0},
		{KindSegment, 1},
		{KindSegment, math.MaxUint64},
	} {
		got, err := DeriveObjectKey(ck, tc.kind, cid, tc.seq, objSalt)
		if err != nil {
			t.Fatalf("DeriveObjectKey(%s, %d): %v", tc.kind, tc.seq, err)
		}
		info := make([]byte, 0, 33)
		info = append(info, Magic...)
		info = append(info, byte(tc.kind))
		info = append(info, cid[:]...)
		info = binary.BigEndian.AppendUint64(info, tc.seq)
		if len(info) != 33 {
			t.Fatalf("info len = %d, want 33", len(info))
		}
		var want [32]byte
		if _, err := io.ReadFull(hkdf.New(sha256.New, ckRaw[:], objSalt[:], info), want[:]); err != nil {
			t.Fatal(err)
		}
		if got != want {
			t.Errorf("DeriveObjectKey(%s, %d) mismatch with x/crypto/hkdf", tc.kind, tc.seq)
		}
	}

	// Changing any input parameter changes the derived key.
	kBase, _ := DeriveObjectKey(ck, KindBase, cid, 0, objSalt)
	kSeg1, _ := DeriveObjectKey(ck, KindSegment, cid, 1, objSalt)
	kSeg2, _ := DeriveObjectKey(ck, KindSegment, cid, 2, objSalt)
	kOtherChain, _ := DeriveObjectKey(ck, KindSegment, seedChainID("other"), 1, objSalt)
	kOtherSalt, _ := DeriveObjectKey(ck, KindSegment, cid, 1, seedBytes32("obj-salt-2"))
	kOtherCK, _ := DeriveObjectKey(NewChainKeyFromBytes(seedBytes32("chain-key-2")), KindSegment, cid, 1, objSalt)
	for name, other := range map[string][32]byte{
		"base vs seg1":      kBase,
		"seg2 vs seg1":      kSeg2,
		"other chain":       kOtherChain,
		"other object salt": kOtherSalt,
		"other chain key":   kOtherCK,
	} {
		if other == kSeg1 {
			t.Errorf("derived key collision: %s", name)
		}
	}

	// Invalid kind/seq/chainID combinations rejected.
	for _, tc := range []struct {
		name string
		kind ObjectKind
		cid  ChainID
		seq  uint64
	}{
		{"zero chainID", KindBase, ChainID{}, 0},
		{"base seq 1", KindBase, cid, 1},
		{"segment seq 0", KindSegment, cid, 0},
		{"unknown kind", ObjectKind(2), cid, 0},
	} {
		if _, err := DeriveObjectKey(ck, tc.kind, tc.cid, tc.seq, objSalt); !errors.Is(err, ErrFormat) {
			t.Errorf("%s: err = %v, want ErrFormat", tc.name, err)
		}
	}
}

func TestParseHeader(t *testing.T) {
	cid := seedChainID("header-chain")
	csalt := seedBytes16("header-chain-salt")
	osalt := seedBytes32("header-obj-salt")
	nonce := seedBytes12("header-nonce")

	baseRaw := encodeBaseHeader(cid, csalt, osalt, nonce)
	if len(baseRaw) != BaseHeaderSize {
		t.Fatalf("base header len = %d, want %d", len(baseRaw), BaseHeaderSize)
	}
	bh, err := ParseHeader(bytes.NewReader(baseRaw))
	if err != nil {
		t.Fatalf("ParseHeader(base): %v", err)
	}
	if bh.Kind != KindBase || bh.ChainID != cid || bh.Seq != 0 ||
		bh.ChainSalt != csalt || bh.ObjectSalt != osalt || bh.Nonce != nonce ||
		!bytes.Equal(bh.Raw, baseRaw) {
		t.Fatalf("parsed base header mismatch: %+v", bh)
	}

	for _, seq := range []uint64{1, math.MaxUint64} {
		segRaw := encodeSegmentHeader(cid, seq, osalt, nonce)
		if len(segRaw) != SegmentHeaderSize {
			t.Fatalf("segment header len = %d, want %d", len(segRaw), SegmentHeaderSize)
		}
		sh, err := ParseHeader(bytes.NewReader(segRaw))
		if err != nil {
			t.Fatalf("ParseHeader(seg %d): %v", seq, err)
		}
		if sh.Kind != KindSegment || sh.ChainID != cid || sh.Seq != seq ||
			sh.ChainSalt != ([16]byte{}) || sh.ObjectSalt != osalt || sh.Nonce != nonce ||
			!bytes.Equal(sh.Raw, segRaw) {
			t.Fatalf("parsed segment header (%d) mismatch: %+v", seq, sh)
		}
	}

	// Reject malformed and truncated headers.
	badMagic := bytes.Clone(baseRaw)
	badMagic[7] = '2'
	badKind := bytes.Clone(baseRaw)
	badKind[8] = 2
	zeroCID := bytes.Clone(baseRaw)
	clear(zeroCID[9:25])
	baseSeq1 := bytes.Clone(baseRaw)
	binary.BigEndian.PutUint64(baseSeq1[25:33], 1)
	segSeq0 := encodeSegmentHeader(cid, 0, osalt, nonce)

	for _, tc := range []struct {
		name string
		raw  []byte
	}{
		{"empty", nil},
		{"short segment 76B", encodeSegmentHeader(cid, 1, osalt, nonce)[:76]},
		{"truncated base 77B", baseRaw[:77]},
		{"truncated base 92B", baseRaw[:92]},
		{"bad magic", badMagic},
		{"unknown kind", badKind},
		{"zero chainID", zeroCID},
		{"base seq 1", baseSeq1},
		{"segment seq 0", segSeq0},
	} {
		if _, err := ParseHeader(bytes.NewReader(tc.raw)); !errors.Is(err, ErrFormat) {
			t.Errorf("%s: ParseHeader err = %v, want ErrFormat", tc.name, err)
		}
	}
}
