// SPDX-License-Identifier: Apache-2.0

package replica

import (
	"crypto/sha1"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"math"
	"regexp"
	"strings"
	"testing"
)

func seedChainID(label string) ChainID {
	sum := sha256.Sum256([]byte("chain:" + label))
	var id ChainID
	copy(id[:], sum[:16])
	return id
}

func seedDigest(label string) Digest {
	return sha256.Sum256([]byte("digest:" + label))
}

func TestChainIDAndDigest(t *testing.T) {
	a, err := NewChainID()
	if err != nil {
		t.Fatalf("NewChainID: %v", err)
	}
	b, err := NewChainID()
	if err != nil {
		t.Fatalf("NewChainID: %v", err)
	}
	if a.IsZero() || b.IsZero() || a == b {
		t.Fatalf("unexpected generated chain IDs: %s, %s", a, b)
	}
	if len(a.String()) != 32 {
		t.Fatalf("chain ID string length = %d, want 32", len(a.String()))
	}
	parsed, err := ParseChainID(a.String())
	if err != nil || parsed != a {
		t.Fatalf("ParseChainID round-trip = (%s, %v), want %s", parsed, err, a)
	}
	txt, err := a.MarshalText()
	if err != nil {
		t.Fatalf("MarshalText: %v", err)
	}
	var unmarshaled ChainID
	if err := unmarshaled.UnmarshalText(txt); err != nil || unmarshaled != a {
		t.Fatalf("UnmarshalText = (%s, %v), want %s", unmarshaled, err, a)
	}

	d := seedDigest("sample")
	if d.IsZero() || len(d.String()) != 64 {
		t.Fatalf("unexpected digest: %s", d)
	}
	pd, err := ParseDigest(d.String())
	if err != nil || pd != d {
		t.Fatalf("ParseDigest round-trip = (%s, %v), want %s", pd, err, d)
	}
	dtxt, err := d.MarshalText()
	if err != nil {
		t.Fatalf("Digest.MarshalText: %v", err)
	}
	var ud Digest
	if err := ud.UnmarshalText(dtxt); err != nil || ud != d {
		t.Fatalf("Digest.UnmarshalText = (%s, %v), want %s", ud, err, d)
	}

	badChain := []string{
		"",
		strings.Repeat("a", 31),
		strings.Repeat("a", 33),
		strings.ToUpper(a.String()),
		strings.Repeat("g", 32),
		" " + a.String(),
	}
	for _, s := range badChain {
		if _, err := ParseChainID(s); !errors.Is(err, ErrFormat) {
			t.Errorf("ParseChainID(%q) err = %v, want ErrFormat", s, err)
		}
		var target ChainID
		if err := target.UnmarshalText([]byte(s)); !errors.Is(err, ErrFormat) {
			t.Errorf("ChainID.UnmarshalText(%q) err = %v, want ErrFormat", s, err)
		}
	}

	badDigest := []string{
		"",
		strings.Repeat("a", 63),
		strings.Repeat("a", 65),
		strings.ToUpper(d.String()),
		strings.Repeat("z", 64),
	}
	for _, s := range badDigest {
		if _, err := ParseDigest(s); !errors.Is(err, ErrFormat) {
			t.Errorf("ParseDigest(%q) err = %v, want ErrFormat", s, err)
		}
		var target Digest
		if err := target.UnmarshalText([]byte(s)); !errors.Is(err, ErrFormat) {
			t.Errorf("Digest.UnmarshalText(%q) err = %v, want ErrFormat", s, err)
		}
	}
}

func TestObjectKindString(t *testing.T) {
	if got := KindBase.String(); got != "base" {
		t.Errorf("KindBase.String() = %q, want base", got)
	}
	if got := KindSegment.String(); got != "segment" {
		t.Errorf("KindSegment.String() = %q, want segment", got)
	}
	if got := ObjectKind(99).String(); got != "unknown(99)" {
		t.Errorf("ObjectKind(99).String() = %q, want unknown(99)", got)
	}
}

func TestValidPageSize(t *testing.T) {
	valid := []int{512, 1024, 2048, 4096, 8192, 16384, 32768, 65536}
	for _, ps := range valid {
		if !ValidPageSize(ps) {
			t.Errorf("ValidPageSize(%d) = false, want true", ps)
		}
	}
	invalid := []int{-4096, 0, 1, 256, 511, 513, 3000, 4095, 4097, 65535, 65537, 131072}
	for _, ps := range invalid {
		if ValidPageSize(ps) {
			t.Errorf("ValidPageSize(%d) = true, want false", ps)
		}
	}
}

func TestRestoreIDStability(t *testing.T) {
	uuidv5Pattern := regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-5[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`)

	// Independent RFC 9562 UUIDv5 reference calculation.
	refUUIDv5 := func(ns []byte, name string) [16]byte {
		h := sha1.New()
		h.Write(ns)
		h.Write([]byte(name))
		sum := h.Sum(nil)
		var out [16]byte
		copy(out[:], sum[:16])
		out[6] = (out[6] & 0x0f) | 0x50
		out[8] = (out[8] & 0x3f) | 0x80
		return out
	}
	dnsBytes, err := hex.DecodeString("6ba7b8109dad11d180b400c04fd430c8")
	if err != nil {
		t.Fatal(err)
	}
	wantNS := refUUIDv5(dnsBytes, "replica.varlatch.com")
	if replicaNamespace != wantNS {
		t.Fatalf("replicaNamespace mismatch: got %x, want %x", replicaNamespace, wantNS)
	}

	cid1 := seedChainID("restore-stability-1")
	cid2 := seedChainID("restore-stability-2")

	for _, seq := range []uint64{0, 1, 42, 1<<53 + 7, math.MaxUint64} {
		got := RestoreID(cid1, seq)
		if !uuidv5Pattern.MatchString(got) {
			t.Fatalf("RestoreID(cid1, %d) = %q does not match RFC 9562 UUIDv5", seq, got)
		}
		wantBytes := refUUIDv5(wantNS[:], fmt.Sprintf("VLTREP01:%s:%d", cid1.String(), seq))
		want := fmt.Sprintf("%08x-%04x-%04x-%04x-%012x", wantBytes[0:4], wantBytes[4:6], wantBytes[6:8], wantBytes[8:10], wantBytes[10:16])
		if got != want {
			t.Errorf("RestoreID(cid1, %d) = %q, want %q", seq, got, want)
		}
		if RestoreID(cid1, seq) != got {
			t.Errorf("RestoreID not deterministic for seq %d", seq)
		}
	}

	// Distinct chain IDs and distinct sequence numbers must produce distinct restore IDs.
	if RestoreID(cid1, 0) == RestoreID(cid1, 1) {
		t.Error("RestoreID(cid1, 0) == RestoreID(cid1, 1)")
	}
	if RestoreID(cid1, 0) == RestoreID(cid2, 0) {
		t.Error("RestoreID(cid1, 0) == RestoreID(cid2, 0)")
	}

	// Pinned golden outputs across releases for seedChainID("restore-stability-1"),
	// independently cross-checked with Python stdlib uuid.uuid5.
	pinned := []struct {
		seq  uint64
		want string
	}{
		{0, "5b236516-7d85-5468-adbc-bf2ed9b216cc"},
		{1, "9534346a-36d4-51f1-b369-dbb6ba4794b7"},
		{42, "c60d3b00-3bc5-5a96-82f4-e5abdf2af18c"},
	}
	for _, tc := range pinned {
		if got := RestoreID(cid1, tc.seq); got != tc.want {
			t.Errorf("pinned RestoreID(cid1, %d) = %q, want %q", tc.seq, got, tc.want)
		}
	}
}
