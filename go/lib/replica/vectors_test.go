// SPDX-License-Identifier: Apache-2.0

package replica

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/klauspost/compress/zstd"
	"golang.org/x/crypto/scrypt"

	"github.com/varlatch/varlatch/go/lib/backup"
)

// Fixed test-only fixture schema: intentionally decoupled from production
// BaseManifest / SegmentManifest structs so removing or renaming a struct field
// cannot silently hide a regression in vectors.json decoding.
type fixtureRelease struct {
	Version        string `json:"version"`
	APIMajor       int    `json:"apiMajor"`
	DatabaseSchema int    `json:"databaseSchema"`
}

type fixtureAuditPos struct {
	EventOrder int64  `json:"eventOrder"`
	EventID    string `json:"eventId"`
}

type fixtureBaseManifest struct {
	InstallationID      string          `json:"installationId"`
	ChainID             string          `json:"chainId"`
	HostTime            string          `json:"hostTime"`
	Release             fixtureRelease  `json:"release"`
	PageSize            int             `json:"pageSize"`
	PageCount           uint32          `json:"pageCount"`
	RequiredKeyVersions []int           `json:"requiredKeyVersions"`
	AuditPosition       fixtureAuditPos `json:"auditPosition"`
	StateDigest         string          `json:"stateDigest"`
	FailedChainID       *string         `json:"failedChainId,omitempty"`
}

type fixtureSegManifest struct {
	InstallationID      string          `json:"installationId"`
	ChainID             string          `json:"chainId"`
	Seq                 uint64          `json:"seq"`
	PrevSHA256          string          `json:"prevSha256"`
	HostTime            string          `json:"hostTime"`
	Commits             int             `json:"commits"`
	PageCount           uint32          `json:"pageCount"`
	ChangedPages        int             `json:"changedPages"`
	RequiredKeyVersions []int           `json:"requiredKeyVersions"`
	AuditPosition       fixtureAuditPos `json:"auditPosition"`
	StateDigest         string          `json:"stateDigest"`
}

type vectorPageMeta struct {
	Pgno   uint32 `json:"pgno"`
	SHA256 string `json:"sha256"`
}

type vectorBaseMeta struct {
	Path        string              `json:"path"`
	Bytes       int64               `json:"bytes"`
	SHA256      string              `json:"sha256"`
	PagesSHA256 string              `json:"pagesSha256"`
	RestoreID   string              `json:"restoreId"`
	ConfigJSON  string              `json:"configJson"`
	Manifest    fixtureBaseManifest `json:"manifest"`
}

type vectorSegMeta struct {
	Path       string             `json:"path"`
	Bytes      int64              `json:"bytes"`
	SHA256     string             `json:"sha256"`
	RestoreID  string             `json:"restoreId"`
	ConfigJSON string             `json:"configJson,omitempty"`
	Pages      []vectorPageMeta   `json:"pages,omitempty"`
	Manifest   fixtureSegManifest `json:"manifest"`
}

type vectorChainMeta struct {
	ChainID   string          `json:"chainId"`
	ChainSalt string          `json:"chainSalt"`
	PageSize  int             `json:"pageSize"`
	Base      vectorBaseMeta  `json:"base"`
	Segments  []vectorSegMeta `json:"segments"`
}

type vectorPassSegMeta struct {
	ChainSalt string        `json:"chainSalt"`
	PageSize  int           `json:"pageSize"`
	Segment   vectorSegMeta `json:"segment"`
}

type vectorNegMeta struct {
	Name    string `json:"name"`
	Path    string `json:"path"`
	Bytes   int64  `json:"bytes"`
	SHA256  string `json:"sha256"`
	Op      string `json:"op"`
	WantErr string `json:"wantErr"`
}

type vectorSet struct {
	Version       int               `json:"version"`
	KeyBEKSeed    string            `json:"bekSeed"`
	Passphrase    string            `json:"bekPhrase"`
	RawChainSeed  string            `json:"rawChainSeed"`
	ChainBEK      vectorChainMeta   `json:"chainBek"`
	EmptyBase     vectorBaseMeta    `json:"emptyBase"`
	PassphraseSeg vectorPassSegMeta `json:"passphraseSeg"`
	Negatives     []vectorNegMeta   `json:"negatives"`
}

// Pinned literal wire header fields and KDF input/check-digest constants.
// Assembled independent of encodeBaseHeader, encodeSegmentHeader, ParseHeader,
// DeriveChainKey, and DeriveObjectKey so coordinated encoder/parser drift fails.
const (
	pinnedMagicHex           = "564c545245503031" // "VLTREP01"
	pinnedBaseKindHex        = "00"
	pinnedSegKindHex         = "01"
	pinnedBaseSeqHex         = "0000000000000000"
	pinnedSeg1SeqHex         = "0000000000000001"
	pinnedChainIDHex         = "99e233fd920902f00655651a6b70abd0"
	pinnedChainSaltHex       = "145769355465ce01fe6c5ba23c83b372"
	pinnedPassSaltHex        = "e0d67b4116d0e165b08ae4ebf9e80d57"
	pinnedBaseObjSaltHex     = "1d4fd906510ecc2e54b921483c1b41882930a285f308aad35130488e7caa19ca"
	pinnedBaseNonceHex       = "fa05d9008d78941f1523832e"
	pinnedSeg1ObjSaltHex     = "be9b6fe409a5a2f8ed03cd4d00637f645f6e68207c13452799ce37a889fb188a"
	pinnedSeg1NonceHex       = "949ae2a583ff93438bdedb17"
	pinnedScryptBEKDigest    = "823f0b516be2a10881058101acd55399144843696f1af6ecbd5e5399f8149efb"
	pinnedScryptPhraseDigest = "f1afd6378a9d710088921507b4561a1fc93e7c18c9e6ee2668551ad9e82ba4dd"
	pinnedBaseHKDFDigest     = "395362f1a84c6e66bac41795bb5c57fa5dbd447c5cc727148d41fb9328b692eb"
	pinnedSeg1HKDFDigest     = "9d48bef4626554e3b5846b2b5c642fef89cc4572793ced21267d7e5be48b358d"
)

func loadVectorSet(t *testing.T) vectorSet {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", "vectors", "v1", "vectors.json"))
	if err != nil {
		t.Fatalf("read vectors.json: %v", err)
	}
	var vs vectorSet
	if err := json.Unmarshal(b, &vs); err != nil {
		t.Fatalf("unmarshal vectors.json: %v", err)
	}
	return vs
}

func readPinnedFile(t *testing.T, rel string, wantBytes int64, wantSHA string) ([]byte, Digest) {
	t.Helper()
	p := filepath.Join("testdata", "vectors", "v1", rel)
	raw, err := os.ReadFile(p)
	if err != nil {
		t.Fatalf("read %s: %v", rel, err)
	}
	if int64(len(raw)) != wantBytes {
		t.Fatalf("%s size = %d, want %d", rel, len(raw), wantBytes)
	}
	sum := Digest(sha256.Sum256(raw))
	if sum.String() != wantSHA {
		t.Fatalf("%s sha256 = %s, want %s", rel, sum.String(), wantSHA)
	}
	return raw, sum
}

func decodeHexExact(t *testing.T, s string, wantLen int) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil || len(b) != wantLen {
		t.Fatalf("decodeHexExact(%q): len=%d want=%d err=%v", s, len(b), wantLen, err)
	}
	return b
}

func assertBaseManifestMatchesFixture(t *testing.T, got BaseManifest, want fixtureBaseManifest) {
	t.Helper()
	if got.InstallationID != want.InstallationID || got.ChainID.String() != want.ChainID ||
		got.HostTime != want.HostTime || got.PageSize != want.PageSize || got.PageCount != want.PageCount ||
		got.Release.Version != want.Release.Version || got.Release.APIMajor != want.Release.APIMajor ||
		got.Release.DatabaseSchema != want.Release.DatabaseSchema ||
		!slices.Equal(got.RequiredKeyVersions, want.RequiredKeyVersions) ||
		got.AuditPosition.EventOrder != want.AuditPosition.EventOrder ||
		got.AuditPosition.EventID != want.AuditPosition.EventID ||
		got.StateDigest.String() != want.StateDigest {
		t.Fatalf("base manifest mismatch:\n got: %+v\nwant: %+v", got, want)
	}
	if want.FailedChainID == nil {
		if got.FailedChainID != nil {
			t.Fatalf("unexpected non-nil FailedChainID: %s", got.FailedChainID.String())
		}
	} else {
		if got.FailedChainID == nil || got.FailedChainID.String() != *want.FailedChainID {
			t.Fatalf("FailedChainID = %v, want %s", got.FailedChainID, *want.FailedChainID)
		}
	}
}

func assertSegManifestMatchesFixture(t *testing.T, got SegmentManifest, want fixtureSegManifest) {
	t.Helper()
	if got.InstallationID != want.InstallationID || got.ChainID.String() != want.ChainID ||
		got.Seq != want.Seq || got.PrevSHA256.String() != want.PrevSHA256 ||
		got.HostTime != want.HostTime || got.Commits != want.Commits ||
		got.PageCount != want.PageCount || got.ChangedPages != want.ChangedPages ||
		!slices.Equal(got.RequiredKeyVersions, want.RequiredKeyVersions) ||
		got.AuditPosition.EventOrder != want.AuditPosition.EventOrder ||
		got.AuditPosition.EventID != want.AuditPosition.EventID ||
		got.StateDigest.String() != want.StateDigest {
		t.Fatalf("segment manifest mismatch:\n got: %+v\nwant: %+v", got, want)
	}
}

func TestVLTREP01PinnedHeadersAndHKDF(t *testing.T) {
	vs := loadVectorSet(t)

	// 1. Pin literal 93-byte base header and 77-byte segment header independently
	// of encodeBaseHeader, encodeSegmentHeader, and ParseHeader, and also check
	// today's header encoders produce those exact literal bytes.
	wantBaseHdrHex := pinnedMagicHex + pinnedBaseKindHex + pinnedChainIDHex + pinnedBaseSeqHex +
		pinnedChainSaltHex + pinnedBaseObjSaltHex + pinnedBaseNonceHex
	wantSeg1HdrHex := pinnedMagicHex + pinnedSegKindHex + pinnedChainIDHex + pinnedSeg1SeqHex +
		pinnedSeg1ObjSaltHex + pinnedSeg1NonceHex

	baseWire, _ := readPinnedFile(t, vs.ChainBEK.Base.Path, vs.ChainBEK.Base.Bytes, vs.ChainBEK.Base.SHA256)
	seg1Wire, _ := readPinnedFile(t, vs.ChainBEK.Segments[0].Path, vs.ChainBEK.Segments[0].Bytes, vs.ChainBEK.Segments[0].SHA256)

	if got := hex.EncodeToString(baseWire[:BaseHeaderSize]); got != wantBaseHdrHex {
		t.Fatalf("frozen base header bytes mismatch:\n got: %s\nwant: %s", got, wantBaseHdrHex)
	}
	if got := hex.EncodeToString(seg1Wire[:SegmentHeaderSize]); got != wantSeg1HdrHex {
		t.Fatalf("frozen seg1 header bytes mismatch:\n got: %s\nwant: %s", got, wantSeg1HdrHex)
	}

	var cid ChainID
	var chainSalt [16]byte
	var baseObjSalt, seg1ObjSalt [32]byte
	var baseNonce, seg1Nonce [12]byte
	copy(cid[:], decodeHexExact(t, pinnedChainIDHex, 16))
	copy(chainSalt[:], decodeHexExact(t, pinnedChainSaltHex, 16))
	copy(baseObjSalt[:], decodeHexExact(t, pinnedBaseObjSaltHex, 32))
	copy(baseNonce[:], decodeHexExact(t, pinnedBaseNonceHex, 12))
	copy(seg1ObjSalt[:], decodeHexExact(t, pinnedSeg1ObjSaltHex, 32))
	copy(seg1Nonce[:], decodeHexExact(t, pinnedSeg1NonceHex, 12))

	if got := hex.EncodeToString(encodeBaseHeader(cid, chainSalt, baseObjSalt, baseNonce)); got != wantBaseHdrHex {
		t.Fatalf("encodeBaseHeader disagrees with pinned hex:\n got: %s\nwant: %s", got, wantBaseHdrHex)
	}
	if got := hex.EncodeToString(encodeSegmentHeader(cid, 1, seg1ObjSalt, seg1Nonce)); got != wantSeg1HdrHex {
		t.Fatalf("encodeSegmentHeader disagrees with pinned hex:\n got: %s\nwant: %s", got, wantSeg1HdrHex)
	}

	// 2. Pin scrypt BEK derivation (key-file and passphrase) independently via x/crypto/scrypt.
	keyMat := sha256.Sum256([]byte(vs.KeyBEKSeed))
	keyBEK, err := backup.KeyBEK(keyMat[:])
	if err != nil {
		t.Fatal(err)
	}
	indepKeyChain, err := scrypt.Key(keyMat[:], chainSalt[:], 32768, 8, 1, 32)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(indepKeyChain)
	ck, err := DeriveChainKey(keyBEK, chainSalt)
	if err != nil {
		t.Fatal(err)
	}
	defer ck.Clear()
	if !bytes.Equal(ck.raw[:], indepKeyChain) {
		t.Fatal("DeriveChainKey(keyBEK) disagrees with independent scrypt(N=32768,r=8,p=1)")
	}
	if got := vecCheckDigest("vltrep01-scrypt-check:", indepKeyChain); got != pinnedScryptBEKDigest {
		t.Fatalf("key-BEK scrypt check digest = %s, want %s", got, pinnedScryptBEKDigest)
	}

	passBEK, err := backup.PassphraseBEK([]byte(vs.Passphrase))
	if err != nil {
		t.Fatal(err)
	}
	var passSalt [16]byte
	copy(passSalt[:], decodeHexExact(t, pinnedPassSaltHex, 16))
	indepPassChain, err := scrypt.Key([]byte(vs.Passphrase), passSalt[:], 32768, 8, 1, 32)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(indepPassChain)
	passCK, err := DeriveChainKey(passBEK, passSalt)
	if err != nil {
		t.Fatal(err)
	}
	defer passCK.Clear()
	if !bytes.Equal(passCK.raw[:], indepPassChain) {
		t.Fatal("DeriveChainKey(passBEK) disagrees with independent scrypt(N=32768,r=8,p=1)")
	}
	if got := vecCheckDigest("vltrep01-scrypt-check:", indepPassChain); got != pinnedScryptPhraseDigest {
		t.Fatalf("passphrase-BEK scrypt check digest = %s, want %s", got, pinnedScryptPhraseDigest)
	}

	// 3. Pin literal 33-byte HKDF info and output check-digests independently via crypto/hkdf.
	baseInfo := decodeHexExact(t, pinnedMagicHex+pinnedBaseKindHex+pinnedChainIDHex+pinnedBaseSeqHex, 33)
	indepBaseOK, err := hkdf.Key(sha256.New, indepKeyChain, baseObjSalt[:], string(baseInfo), 32)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(indepBaseOK)
	gotBaseOK, err := DeriveObjectKey(ck, KindBase, cid, 0, baseObjSalt)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(gotBaseOK[:])
	if !bytes.Equal(gotBaseOK[:], indepBaseOK) {
		t.Fatal("DeriveObjectKey(base) disagrees with independent HKDF-SHA256")
	}
	if got := vecCheckDigest("vltrep01-hkdf-check:", indepBaseOK); got != pinnedBaseHKDFDigest {
		t.Fatalf("base HKDF check digest = %s, want %s", got, pinnedBaseHKDFDigest)
	}

	seg1Info := decodeHexExact(t, pinnedMagicHex+pinnedSegKindHex+pinnedChainIDHex+pinnedSeg1SeqHex, 33)
	indepSeg1OK, err := hkdf.Key(sha256.New, indepKeyChain, seg1ObjSalt[:], string(seg1Info), 32)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(indepSeg1OK)
	gotSeg1OK, err := DeriveObjectKey(ck, KindSegment, cid, 1, seg1ObjSalt)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(gotSeg1OK[:])
	if !bytes.Equal(gotSeg1OK[:], indepSeg1OK) {
		t.Fatal("DeriveObjectKey(seg1) disagrees with independent HKDF-SHA256")
	}
	if got := vecCheckDigest("vltrep01-hkdf-check:", indepSeg1OK); got != pinnedSeg1HKDFDigest {
		t.Fatalf("seg1 HKDF check digest = %s, want %s", got, pinnedSeg1HKDFDigest)
	}
}

func splitRawPlainFrame(t *testing.T, plain []byte) (prefixBytes, zstdLenBytes, zstdBytes, padBytes []byte) {
	t.Helper()
	if len(plain) < plainFramePrefixSize {
		t.Fatalf("plaintext too short: %d", len(plain))
	}
	manLen := int(binary.BigEndian.Uint32(plain[0:4]))
	cfgOff := 4 + manLen
	cfgLen := int(binary.BigEndian.Uint32(plain[cfgOff : cfgOff+4]))
	zLenOff := cfgOff + 4 + cfgLen
	zLen := int(binary.BigEndian.Uint64(plain[zLenOff : zLenOff+8]))
	zStart := zLenOff + 8
	zEnd := zStart + zLen
	if zEnd > len(plain) {
		t.Fatalf("zstd end %d exceeds plaintext %d", zEnd, len(plain))
	}
	return plain[:zLenOff], plain[zLenOff:zStart], plain[zStart:zEnd], plain[zEnd:]
}

func stdlibDecryptVector(t *testing.T, wire []byte, ck *ChainKey) (hdrBytes, plain []byte) {
	t.Helper()
	hdr, err := ParseHeader(bytes.NewReader(wire))
	if err != nil {
		t.Fatalf("ParseHeader: %v", err)
	}
	objKey, err := DeriveObjectKey(ck, hdr.Kind, hdr.ChainID, hdr.Seq, hdr.ObjectSalt)
	if err != nil {
		t.Fatalf("DeriveObjectKey: %v", err)
	}
	blk, err := aes.NewCipher(objKey[:])
	clear(objKey[:])
	if err != nil {
		t.Fatal(err)
	}
	aead, err := cipher.NewGCM(blk)
	if err != nil {
		t.Fatal(err)
	}
	plain, err = aead.Open(nil, hdr.Nonce[:], wire[len(hdr.Raw):], hdr.Raw)
	if err != nil {
		t.Fatalf("stdlib GCM Open failed: %v", err)
	}
	return wire[:len(hdr.Raw)], plain
}

// TestVLTREP01SealerMatchesFrozenContract seals every positive v1 vector
// with today's SealBase / SealSegmentBytes into t.TempDir() and compares the
// result against the committed frozen vectors: exact byte identity for headers,
// decrypted framing (manifest JSON, config JSON, lengths), padding rung/zeros,
// and final wire size, plus independent v1 frame-constraint and payload checks
// on the zstd frame (allowing future conforming zstd encoder differences).
// Strictly serial (uses process-wide randRead seam; no t.Parallel).
func TestVLTREP01SealerMatchesFrozenContract(t *testing.T) {
	vs := loadVectorSet(t)
	prev1, _ := ParseDigest(vs.ChainBEK.Base.SHA256)
	prev2, _ := ParseDigest(vs.ChainBEK.Segments[0].SHA256)
	prev3, _ := ParseDigest(vs.ChainBEK.Segments[1].SHA256)

	bundle := buildPositiveVectors(t, []Digest{prev1, prev2, prev3})
	defer bundle.clearKeys()

	all := []builtPositiveVector{
		bundle.base,
		bundle.segs[0],
		bundle.segs[1],
		bundle.segs[2],
		bundle.emptyBase,
		bundle.passSeg,
	}
	for _, v := range all {
		t.Run(v.name, func(t *testing.T) {
			frozenWire, err := os.ReadFile(filepath.Join("testdata", "vectors", "v1", v.relPath))
			if err != nil {
				t.Fatalf("read frozen %s: %v", v.relPath, err)
			}
			if len(v.wire) != len(frozenWire) {
				t.Fatalf("wire size = %d, want frozen %d", len(v.wire), len(frozenWire))
			}

			gotHdr, gotPlain := stdlibDecryptVector(t, v.wire, v.ck)
			frozenHdr, frozenPlain := stdlibDecryptVector(t, frozenWire, v.ck)
			if !bytes.Equal(gotHdr, frozenHdr) {
				t.Fatalf("header bytes differ from frozen vector")
			}

			gotPrefix, gotZLenBytes, gotZstd, gotPad := splitRawPlainFrame(t, gotPlain)
			frozenPrefix, frozenZLenBytes, frozenZstd, frozenPad := splitRawPlainFrame(t, frozenPlain)
			if !bytes.Equal(gotPrefix, frozenPrefix) {
				t.Fatalf("plaintext framing prefix (manifest/config lengths and bytes) differs from frozen vector")
			}
			for i, b := range gotPad {
				if b != 0 {
					t.Fatalf("non-zero padding byte 0x%02x at pad offset %d", b, i)
				}
			}
			if len(gotZstd) == len(frozenZstd) {
				if !bytes.Equal(gotZLenBytes, frozenZLenBytes) {
					t.Fatalf("zstd length field differs")
				}
				if !bytes.Equal(gotPad, frozenPad) {
					t.Fatalf("padding bytes/length differ from frozen vector")
				}
			}

			// Independently verify v1 zstd frame constraints without requiring zstd byte identity.
			dec, err := zstd.NewReader(nil, zstd.WithDecoderConcurrency(1), zstd.WithDecoderMaxWindow(maxZstdWindow))
			if err != nil {
				t.Fatal(err)
			}
			defer dec.Close()
			frozenPayload, err := dec.DecodeAll(frozenZstd, nil)
			if err != nil {
				t.Fatalf("decode frozen zstd: %v", err)
			}
			var zh zstd.Header
			if err := zh.Decode(gotZstd); err != nil {
				t.Fatalf("decode sealed zstd header: %v", err)
			}
			if zh.Skippable || zh.DictionaryID != 0 || !zh.HasCheckSum || !zh.HasFCS ||
				zh.FrameContentSize != uint64(len(frozenPayload)) ||
				zh.WindowSize > maxZstdWindow || (zh.SingleSegment && zh.FrameContentSize > maxZstdWindow) {
				t.Fatalf("sealed zstd header violates v1 constraints: %+v", zh)
			}
			if len(frozenPayload) <= zstdWindow && !zh.SingleSegment {
				t.Fatalf("expected single-segment frame for %d-byte payload: %+v", len(frozenPayload), zh)
			}
			if err := checkFrame(bytes.NewReader(gotZstd), int64(len(gotZstd)), int64(len(frozenPayload)), nil); err != nil {
				t.Fatalf("sealed zstd frame failed single-frame check: %v", err)
			}
			gotPayload, err := dec.DecodeAll(gotZstd, nil)
			if err != nil {
				t.Fatalf("decode sealed zstd: %v", err)
			}
			if !bytes.Equal(gotPayload, frozenPayload) {
				t.Fatalf("decompressed payload differs from frozen payload")
			}
			if bytes.Equal(v.wire, frozenWire) {
				t.Logf("%s: today's sealed wire output is byte-identical to frozen v1 vector", v.name)
			}
		})
	}
}

func TestVLTREP01Vectors(t *testing.T) {
	vs := loadVectorSet(t)

	// 1. Key-file BEK short chain: multi-chunk base (1.25 MiB) + segments 1..3.
	keyMat := sha256.Sum256([]byte(vs.KeyBEKSeed))
	keyBEK, err := backup.KeyBEK(keyMat[:])
	if err != nil {
		t.Fatal(err)
	}
	var chainSalt [16]byte
	copy(chainSalt[:], decodeHexExact(t, vs.ChainBEK.ChainSalt, 16))
	chainCK, err := DeriveChainKey(keyBEK, chainSalt)
	if err != nil {
		t.Fatal(err)
	}
	defer chainCK.Clear()

	_, baseWireSHA := readPinnedFile(t, vs.ChainBEK.Base.Path, vs.ChainBEK.Base.Bytes, vs.ChainBEK.Base.SHA256)
	basePath := filepath.Join("testdata", "vectors", "v1", vs.ChainBEK.Base.Path)
	scratch := t.TempDir()
	ob, err := OpenBase(basePath, keyBEK, scratch, OpenBaseOptions{})
	if err != nil {
		t.Fatalf("OpenBase(chain-bek): %v", err)
	}
	defer ob.Close()
	if ob.SHA256 != baseWireSHA {
		t.Fatalf("chain base wire hash mismatch")
	}
	assertBaseManifestMatchesFixture(t, ob.Manifest, vs.ChainBEK.Base.Manifest)
	if string(ob.ConfigJSON) != vs.ChainBEK.Base.ConfigJSON {
		t.Fatalf("chain base config mismatch: got %q", ob.ConfigJSON)
	}
	if got := RestoreID(ob.Manifest.ChainID, 0); got != vs.ChainBEK.Base.RestoreID {
		t.Fatalf("chain base RestoreID = %s, want %s", got, vs.ChainBEK.Base.RestoreID)
	}
	basePages, err := os.ReadFile(ob.PagesPath())
	if err != nil {
		t.Fatal(err)
	}
	if got := Digest(sha256.Sum256(basePages)).String(); got != vs.ChainBEK.Base.PagesSHA256 {
		t.Fatalf("chain base pages sha256 = %s, want %s", got, vs.ChainBEK.Base.PagesSHA256)
	}
	tree, err := BuildTreeFromFile(ob.PagesPath(), vs.ChainBEK.PageSize, int(ob.Manifest.PageCount)+16)
	if err != nil {
		t.Fatal(err)
	}
	if tree.Root() != ob.Manifest.StateDigest {
		t.Fatalf("chain base Merkle root mismatch: got %s, want %s", tree.Root(), ob.Manifest.StateDigest)
	}

	prevSHA := baseWireSHA
	for _, sm := range vs.ChainBEK.Segments {
		segWire, segSHA := readPinnedFile(t, sm.Path, sm.Bytes, sm.SHA256)
		hdr, peekMan, peekSHA, err := PeekSegmentManifest(segWire, chainCK)
		if err != nil {
			t.Fatalf("PeekSegmentManifest(%s): %v", sm.Path, err)
		}
		if peekSHA != segSHA || hdr.Seq != sm.Manifest.Seq {
			t.Fatalf("peek header/hash mismatch on %s", sm.Path)
		}
		assertSegManifestMatchesFixture(t, peekMan, sm.Manifest)
		seg, err := OpenSegment(segWire, vs.ChainBEK.PageSize, chainCK)
		if err != nil {
			t.Fatalf("OpenSegment(%s): %v", sm.Path, err)
		}
		if seg.SHA256 != segSHA || string(seg.ConfigJSON) != sm.ConfigJSON {
			t.Fatalf("segment hash/config mismatch on %s", sm.Path)
		}
		assertSegManifestMatchesFixture(t, seg.Manifest, sm.Manifest)
		if seg.Manifest.PrevSHA256 != prevSHA {
			t.Fatalf("%s prevSha256 = %s, want %s", sm.Path, seg.Manifest.PrevSHA256, prevSHA)
		}
		if got := RestoreID(seg.Manifest.ChainID, seg.Manifest.Seq); got != sm.RestoreID {
			t.Fatalf("%s RestoreID = %s, want %s", sm.Path, got, sm.RestoreID)
		}
		if len(seg.Pages) != len(sm.Pages) {
			t.Fatalf("%s page count = %d, want %d", sm.Path, len(seg.Pages), len(sm.Pages))
		}
		if int(seg.Manifest.PageCount) < tree.Pages() {
			if err := tree.Truncate(int(seg.Manifest.PageCount)); err != nil {
				t.Fatal(err)
			}
		}
		for i, wantP := range sm.Pages {
			gotP := seg.Pages[i]
			if gotP.Pgno != wantP.Pgno || Digest(sha256.Sum256(gotP.Data)).String() != wantP.SHA256 {
				t.Fatalf("%s page %d mismatch", sm.Path, i)
			}
			if err := tree.Set(gotP.Pgno, LeafHash(gotP.Data)); err != nil {
				t.Fatal(err)
			}
		}
		if tree.Root() != seg.Manifest.StateDigest {
			t.Fatalf("%s Merkle root = %s, want %s", sm.Path, tree.Root(), seg.Manifest.StateDigest)
		}
		prevSHA = segSHA
	}

	// 2. Empty base (0 pages, FCS=0, failedChainId set) with raw ChainKey.
	rawCK := NewChainKeyFromBytes(sha256.Sum256([]byte(vs.RawChainSeed)))
	defer rawCK.Clear()
	emptyWire, emptySHA := readPinnedFile(t, vs.EmptyBase.Path, vs.EmptyBase.Bytes, vs.EmptyBase.SHA256)
	emptyPath := filepath.Join("testdata", "vectors", "v1", vs.EmptyBase.Path)
	eob, err := OpenBaseWithChainKey(emptyPath, rawCK, scratch, OpenBaseOptions{})
	if err != nil {
		t.Fatalf("OpenBaseWithChainKey(empty-base): %v", err)
	}
	defer eob.Close()
	if eob.SHA256 != emptySHA || string(eob.ConfigJSON) != vs.EmptyBase.ConfigJSON {
		t.Fatalf("empty base hash/config mismatch")
	}
	// Explicitly verify failedChainId against independently decoded fixture schema.
	if vs.EmptyBase.Manifest.FailedChainID == nil {
		t.Fatal("empty base fixture missing expected failedChainId")
	}
	assertBaseManifestMatchesFixture(t, eob.Manifest, vs.EmptyBase.Manifest)
	if got := RestoreID(eob.Manifest.ChainID, 0); got != vs.EmptyBase.RestoreID {
		t.Fatalf("empty base RestoreID = %s, want %s", got, vs.EmptyBase.RestoreID)
	}
	ePages, _ := os.ReadFile(eob.PagesPath())
	if len(ePages) != 0 || Digest(sha256.Sum256(ePages)).String() != vs.EmptyBase.PagesSHA256 {
		t.Fatalf("empty base pages mismatch: len=%d", len(ePages))
	}
	eTree, err := BuildTreeFromFile(eob.PagesPath(), eob.Manifest.PageSize, 1)
	if err != nil || eTree.Root() != eob.Manifest.StateDigest {
		t.Fatalf("empty base Merkle root mismatch: err=%v", err)
	}

	// 3. Passphrase-BEK segment (DeriveScrypt passphrase path) with every check.
	passBEK, err := backup.PassphraseBEK([]byte(vs.Passphrase))
	if err != nil {
		t.Fatal(err)
	}
	var passSalt [16]byte
	copy(passSalt[:], decodeHexExact(t, vs.PassphraseSeg.ChainSalt, 16))
	passCK, err := DeriveChainKey(passBEK, passSalt)
	if err != nil {
		t.Fatal(err)
	}
	defer passCK.Clear()
	ps := vs.PassphraseSeg.Segment
	passWire, passSHA := readPinnedFile(t, ps.Path, ps.Bytes, ps.SHA256)
	pseg, err := OpenSegment(passWire, vs.PassphraseSeg.PageSize, passCK)
	if err != nil {
		t.Fatalf("OpenSegment(passphrase): %v", err)
	}
	if pseg.SHA256 != passSHA || RestoreID(pseg.Manifest.ChainID, 1) != ps.RestoreID {
		t.Fatalf("passphrase segment hash/RestoreID mismatch")
	}
	assertSegManifestMatchesFixture(t, pseg.Manifest, ps.Manifest)
	if string(pseg.ConfigJSON) != ps.ConfigJSON || (ps.ConfigJSON == "" && pseg.ConfigJSON != nil) {
		t.Fatalf("passphrase segment ConfigJSON = %q, want %q", pseg.ConfigJSON, ps.ConfigJSON)
	}
	if len(pseg.Pages) != len(ps.Pages) || pseg.Pages[0].Pgno != ps.Pages[0].Pgno ||
		Digest(sha256.Sum256(pseg.Pages[0].Data)).String() != ps.Pages[0].SHA256 {
		t.Fatalf("passphrase segment page mismatch: got pgno=%d len=%d", pseg.Pages[0].Pgno, len(pseg.Pages))
	}
	pTree, _ := NewTree(vs.PassphraseSeg.PageSize, 1, []Digest{LeafHash(pseg.Pages[0].Data)})
	if pTree.Root() != pseg.Manifest.StateDigest {
		t.Fatalf("passphrase segment Merkle root mismatch")
	}

	// 4. Negative vectors + cross-kind confusion.
	errMap := map[string]error{
		"ErrIntegrity":     ErrIntegrity,
		"ErrFormat":        ErrFormat,
		"ErrChainMismatch": ErrChainMismatch,
		"ErrSize":          ErrSize,
		"ErrPadding":       ErrPadding,
	}
	for _, neg := range vs.Negatives {
		t.Run("negative/"+neg.Name, func(t *testing.T) {
			raw, _ := readPinnedFile(t, neg.Path, neg.Bytes, neg.SHA256)
			if neg.Name == "wrong-kind" {
				// Prove the fixture parses as a valid base header before opening as segment.
				hdr, err := ParseHeader(bytes.NewReader(raw))
				if err != nil || hdr.Kind != KindBase || hdr.Seq != 0 || hdr.ChainID.IsZero() {
					t.Fatalf("wrong-kind fixture must parse as a valid base header: hdr=%+v err=%v", hdr, err)
				}
			}
			want := errMap[neg.WantErr]
			if want == nil {
				t.Fatalf("unknown WantErr %q", neg.WantErr)
			}
			if _, err := OpenSegment(raw, vs.ChainBEK.PageSize, chainCK); !errors.Is(err, want) {
				t.Fatalf("OpenSegment(%s): got %v, want %v", neg.Name, err, want)
			}
			if _, _, _, err := PeekSegmentManifest(raw, chainCK); !errors.Is(err, want) {
				t.Fatalf("PeekSegmentManifest(%s): got %v, want %v", neg.Name, err, want)
			}
		})
	}
	// Cross-direction kind confusion: real base as segment and real segment as base.
	if _, err := OpenSegment(emptyWire, 4096, rawCK); !errors.Is(err, ErrFormat) {
		t.Fatalf("empty base opened as segment: got %v, want ErrFormat", err)
	}
	seg1Path := filepath.Join("testdata", "vectors", "v1", vs.ChainBEK.Segments[0].Path)
	if _, err := OpenBaseWithChainKey(seg1Path, chainCK, scratch, OpenBaseOptions{}); !errors.Is(err, ErrFormat) {
		t.Fatalf("seg1 opened as base: got %v, want ErrFormat", err)
	}
}
