// SPDX-License-Identifier: Apache-2.0

package replica

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/md5"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"io"
	"math/rand/v2"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/klauspost/compress/zstd"
	"github.com/varlatch/varlatch/go/lib/internal/gcm"
)

// decryptWithStdlibGCM opens a sealed VLTREP01 wire object using Go's stdlib
// crypto/cipher.NewGCM to independently verify SealBase (streaming internal/gcm)
// and SealSegmentBytes produce standard single-message AES-256-GCM output.
func decryptWithStdlibGCM(t *testing.T, wire []byte, ck *ChainKey) (Header, []byte, []byte, []byte) {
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
	if err != nil {
		t.Fatal(err)
	}
	aead, err := cipher.NewGCM(blk)
	if err != nil {
		t.Fatal(err)
	}
	plain, err := aead.Open(nil, hdr.Nonce[:], wire[len(hdr.Raw):], hdr.Raw)
	if err != nil {
		t.Fatalf("stdlib GCM Open failed: %v", err)
	}
	manLen := int(binary.BigEndian.Uint32(plain[0:4]))
	manBytes := plain[4 : 4+manLen]
	cfgLen := int(binary.BigEndian.Uint32(plain[4+manLen : 8+manLen]))
	cfgBytes := plain[8+manLen : 8+manLen+cfgLen]
	zOff := 8 + manLen + cfgLen + 8
	zLen := int(binary.BigEndian.Uint64(plain[zOff-8 : zOff]))
	zBytes := plain[zOff : zOff+zLen]
	// Every trailing padding byte must be 0x00.
	for i, b := range plain[zOff+zLen:] {
		if b != 0 {
			t.Fatalf("non-zero padding byte 0x%02x at pad offset %d", b, i)
		}
	}
	// Verify zstd frame header has checksum, explicit FrameContentSize, and no dictionary.
	var zh zstd.Header
	if err := zh.Decode(zBytes); err != nil {
		t.Fatalf("zstd header decode: %v", err)
	}
	if !zh.HasCheckSum || zh.DictionaryID != 0 || zh.Skippable || !zh.HasFCS {
		t.Fatalf("unexpected zstd header flags (must have CheckSum and FCS): %+v", zh)
	}
	dec, err := zstd.NewReader(bytes.NewReader(zBytes))
	if err != nil {
		t.Fatal(err)
	}
	defer dec.Close()
	payload, err := dec.DecodeAll(zBytes, nil)
	if err != nil {
		t.Fatalf("zstd decode: %v", err)
	}
	if zh.FrameContentSize != uint64(len(payload)) {
		t.Fatalf("zstd FrameContentSize = %d, want %d", zh.FrameContentSize, len(payload))
	}
	if len(payload) == 0 && !zh.SingleSegment {
		t.Fatalf("empty zstd frame must be single-segment with FCS=0: %+v", zh)
	}
	return hdr, manBytes, cfgBytes, payload
}

func TestSealBaseSmallMultiChunkAndEmpty(t *testing.T) {
	ck := NewChainKeyFromBytes(seedBytes32("seal-base-ck"))
	chainSalt := seedBytes16("seal-base-salt")
	cfgJSON := []byte(`{"formatVersion":1,"settings":{"listen":"127.0.0.1:8080"}}`)

	for _, tc := range []struct {
		name      string
		pageSize  int
		pageCount int
		random    bool
		wantMin   int64
	}{
		{"small 4 pages pads to 1 MiB", 4096, 4, false, 1 << 20},
		{"empty 0 pages pads to 1 MiB", 4096, 0, false, 1 << 20},
		{"multi-chunk >1 MiB incompressible", 4096, 320, true, 5 << 18}, // ~1.28 MiB random -> >= 1.25 MiB
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			dbPath := filepath.Join(dir, "varlatch.db")
			outPath := filepath.Join(dir, "b.vltrep")

			rawDB := make([]byte, tc.pageCount*tc.pageSize)
			if tc.random {
				rng := rand.New(rand.NewPCG(0x752b01, 0x20261207))
				for i := 0; i < len(rawDB); i += 8 {
					binary.LittleEndian.PutUint64(rawDB[i:i+8], rng.Uint64())
				}
			} else {
				for p := range tc.pageCount {
					copy(rawDB[p*tc.pageSize:(p+1)*tc.pageSize], makeTestPage(tc.pageSize, uint64(p+1)))
				}
			}
			if err := os.WriteFile(dbPath, rawDB, 0o600); err != nil {
				t.Fatal(err)
			}
			tree, err := BuildTreeFromFile(dbPath, tc.pageSize, max(tc.pageCount, 1))
			if err != nil {
				t.Fatal(err)
			}
			man := sampleBaseManifest()
			man.PageSize = tc.pageSize
			man.PageCount = uint32(tc.pageCount)
			man.StateDigest = tree.Root()

			st, err := SealBase(outPath, dbPath, cfgJSON, man, ck, chainSalt, SealBaseOptions{})
			if err != nil {
				t.Fatalf("SealBase: %v", err)
			}
			wire, err := os.ReadFile(outPath)
			if err != nil {
				t.Fatal(err)
			}
			if int64(len(wire)) != st.PaddedBytes || st.PaddedBytes < tc.wantMin {
				t.Fatalf("padded size = %d (file %d), want >= %d", st.PaddedBytes, len(wire), tc.wantMin)
			}
			wantPad, err := PadBase(st.UnpaddedBytes)
			if err != nil || st.PaddedBytes != wantPad {
				t.Fatalf("padded %d != PadBase(%d)=%d", st.PaddedBytes, st.UnpaddedBytes, wantPad)
			}
			if st.SHA256 != sha256.Sum256(wire) {
				t.Error("SealStats.SHA256 mismatch")
			}
			if st.MD5 != md5.Sum(wire) {
				t.Error("SealStats.MD5 mismatch")
			}

			hdr, manBytes, gotCfg, gotPages := decryptWithStdlibGCM(t, wire, ck)
			if hdr.Kind != KindBase || hdr.ChainID != man.ChainID || hdr.Seq != 0 || hdr.ChainSalt != chainSalt {
				t.Fatalf("header mismatch: %+v", hdr)
			}
			gotMan, err := ParseBaseManifest(manBytes)
			if err != nil || gotMan.StateDigest != man.StateDigest || gotMan.PageCount != man.PageCount {
				t.Fatalf("manifest mismatch: (%+v, %v)", gotMan, err)
			}
			if !bytes.Equal(gotCfg, cfgJSON) {
				t.Error("configuration.json mismatch")
			}
			if !bytes.Equal(gotPages, rawDB) {
				t.Error("decompressed base pages differ from source db")
			}

			// Single-bit flip in header AAD, ciphertext body, or tag must fail GCM auth.
			for name, pos := range map[string]int{
				"header":     10,
				"ciphertext": BaseHeaderSize + 16,
				"padding":    len(wire) - 20,
				"tag":        len(wire) - 1,
			} {
				bad := bytes.Clone(wire)
				bad[pos] ^= 0x01
				h2, err := ParseHeader(bytes.NewReader(bad))
				if err != nil {
					continue // header flip already caught by ParseHeader
				}
				okKey, _ := DeriveObjectKey(ck, h2.Kind, h2.ChainID, h2.Seq, h2.ObjectSalt)
				blk, _ := aes.NewCipher(okKey[:])
				aead, _ := cipher.NewGCM(blk)
				if _, err := aead.Open(nil, h2.Nonce[:], bad[len(h2.Raw):], h2.Raw); err == nil {
					t.Errorf("bit flip at %s still authenticated", name)
				}
			}
		})
	}
}

func TestSealBasePaceAbortAndRejections(t *testing.T) {
	ck := NewChainKeyFromBytes(seedBytes32("seal-base-reject-ck"))
	salt := seedBytes16("seal-base-reject-salt")
	cfg := []byte(`{"formatVersion":1,"settings":{}}`)
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "db")
	rawDB := makeTestPage(4096, 1)
	if err := os.WriteFile(dbPath, rawDB, 0o600); err != nil {
		t.Fatal(err)
	}
	tree, _ := BuildTreeFromFile(dbPath, 4096, 4)
	man := sampleBaseManifest()
	man.PageSize = 4096
	man.PageCount = 1
	man.StateDigest = tree.Root()

	// Pace abort leaves no output or temp files behind.
	stop := errors.New("stop pace")
	outAbort := filepath.Join(dir, "aborted.vltrep")
	if _, err := SealBase(outAbort, dbPath, cfg, man, ck, salt, SealBaseOptions{
		Pace: func(int64) error { return stop },
	}); !errors.Is(err, stop) {
		t.Fatalf("Pace abort err = %v, want stop", err)
	}
	if _, err := os.Stat(outAbort); !os.IsNotExist(err) {
		t.Errorf("aborted SealBase left output file")
	}
	if left, _ := filepath.Glob(filepath.Join(dir, ".*")); len(left) != 0 {
		t.Errorf("aborted SealBase left temp files: %v", left)
	}

	// Refuse overwriting existing outPath.
	existing := filepath.Join(dir, "existing.vltrep")
	if err := os.WriteFile(existing, []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := SealBase(existing, dbPath, cfg, man, ck, salt, SealBaseOptions{}); err == nil {
		t.Error("SealBase overwrote existing file")
	}
	if b, _ := os.ReadFile(existing); string(b) != "keep" {
		t.Error("existing file was modified")
	}

	// Error paths: cleared chainKey, missing/bad config, wrong pageCount, wrong StateDigest.
	cleared := NewChainKeyFromBytes(seedBytes32("cleared"))
	cleared.Clear()
	if _, err := SealBase(filepath.Join(dir, "a.vltrep"), dbPath, cfg, man, cleared, salt, SealBaseOptions{}); !errors.Is(err, ErrIntegrity) {
		t.Errorf("cleared key err = %v, want ErrIntegrity", err)
	}
	if _, err := SealBase(filepath.Join(dir, "b.vltrep"), dbPath, nil, man, ck, salt, SealBaseOptions{}); !errors.Is(err, ErrManifest) {
		t.Errorf("empty config err = %v, want ErrManifest", err)
	}
	if _, err := SealBase(filepath.Join(dir, "c.vltrep"), dbPath, []byte("{bad"), man, ck, salt, SealBaseOptions{}); !errors.Is(err, ErrManifest) {
		t.Errorf("invalid config json err = %v, want ErrManifest", err)
	}
	badCount := man
	badCount.PageCount = 2
	if _, err := SealBase(filepath.Join(dir, "d.vltrep"), dbPath, cfg, badCount, ck, salt, SealBaseOptions{}); !errors.Is(err, ErrPageCountMismatch) {
		t.Errorf("page count mismatch err = %v, want ErrPageCountMismatch", err)
	}
	badDigest := man
	badDigest.StateDigest = seedDigest("wrong-root")
	if _, err := SealBase(filepath.Join(dir, "e.vltrep"), dbPath, cfg, badDigest, ck, salt, SealBaseOptions{}); !errors.Is(err, ErrDigestMismatch) {
		t.Errorf("digest mismatch err = %v, want ErrDigestMismatch", err)
	}
}

func TestSealSegmentNormalEmptyMultiRungAndRejections(t *testing.T) {
	ck := NewChainKeyFromBytes(seedBytes32("seal-seg-ck"))
	cfg := []byte(`{"formatVersion":1,"settings":{"sync":"on"}}`)

	// Normal segment with 3 ascending pages and config.
	pages := []PageImage{
		{Pgno: 1, Data: makeTestPage(4096, 101)},
		{Pgno: 4, Data: makeTestPage(4096, 104)},
		{Pgno: 9, Data: makeTestPage(4096, 109)},
	}
	man := sampleSegmentManifest()
	man.PageCount = 10
	man.ChangedPages = len(pages)

	wire, st, err := SealSegmentBytes(pages, 4096, cfg, man, ck)
	if err != nil {
		t.Fatalf("SealSegmentBytes: %v", err)
	}
	if int64(len(wire)) != st.PaddedBytes || st.PaddedBytes != 16<<10 {
		t.Fatalf("padded size = %d (wire %d), want 16 KiB", st.PaddedBytes, len(wire))
	}
	if st.SHA256 != sha256.Sum256(wire) || st.MD5 != md5.Sum(wire) {
		t.Fatal("segment wire hashes mismatch")
	}
	hdr, manBytes, gotCfg, payload := decryptWithStdlibGCM(t, wire, ck)
	if hdr.Kind != KindSegment || hdr.ChainID != man.ChainID || hdr.Seq != man.Seq {
		t.Fatalf("segment header mismatch: %+v", hdr)
	}
	gotMan, err := ParseSegmentManifest(manBytes)
	if err != nil || gotMan.Seq != man.Seq || gotMan.ChangedPages != 3 {
		t.Fatalf("segment manifest mismatch: (%+v, %v)", gotMan, err)
	}
	if !bytes.Equal(gotCfg, cfg) {
		t.Error("segment config mismatch")
	}
	recSize := 4 + 4096
	if len(payload) != len(pages)*recSize {
		t.Fatalf("payload len = %d, want %d", len(payload), len(pages)*recSize)
	}
	for i, want := range pages {
		off := i * recSize
		if pg := binary.BigEndian.Uint32(payload[off : off+4]); pg != want.Pgno {
			t.Errorf("record %d pgno = %d, want %d", i, pg, want.Pgno)
		}
		if !bytes.Equal(payload[off+4:off+recSize], want.Data) {
			t.Errorf("record %d page data differs", i)
		}
	}

	// Empty heartbeat segment (commits=0, changedPages=0, nil config) -> 16 KiB.
	hbMan := sampleSegmentManifest()
	hbMan.Commits = 0
	hbMan.ChangedPages = 0
	hbWire, hbSt, err := SealSegmentBytes(nil, 4096, nil, hbMan, ck)
	if err != nil {
		t.Fatalf("heartbeat SealSegmentBytes: %v", err)
	}
	if hbSt.PaddedBytes != 16<<10 || len(hbWire) != 16<<10 {
		t.Fatalf("heartbeat size = %d, want 16 KiB", len(hbWire))
	}
	_, _, hbCfg, hbPayload := decryptWithStdlibGCM(t, hbWire, ck)
	if len(hbCfg) != 0 || len(hbPayload) != 0 {
		t.Fatalf("heartbeat expected empty cfg/payload, got %d/%d", len(hbCfg), len(hbPayload))
	}

	// Larger incompressible segment crosses 16 KiB -> 32 KiB rung.
	rng := rand.New(rand.NewPCG(0x752b02, 0x20261207))
	bigPages := make([]PageImage, 6)
	for i := range bigPages {
		d := make([]byte, 4096)
		for j := 0; j < len(d); j += 8 {
			binary.LittleEndian.PutUint64(d[j:j+8], rng.Uint64())
		}
		bigPages[i] = PageImage{Pgno: uint32(i + 1), Data: d}
	}
	bigMan := sampleSegmentManifest()
	bigMan.PageCount = 10
	bigMan.ChangedPages = len(bigPages)
	_, bigSt, err := SealSegmentBytes(bigPages, 4096, nil, bigMan, ck)
	if err != nil {
		t.Fatalf("multi-rung SealSegmentBytes: %v", err)
	}
	if bigSt.PaddedBytes != 32<<10 {
		t.Fatalf("6 random 4 KiB pages padded to %d, want 32 KiB", bigSt.PaddedBytes)
	}

	// SealSegment writes atomically and refuses to overwrite.
	dir := t.TempDir()
	segPath := filepath.Join(dir, "0000000001.vltrep")
	if _, err := SealSegment(segPath, pages, 4096, cfg, man, ck); err != nil {
		t.Fatalf("SealSegment: %v", err)
	}
	if _, err := SealSegment(segPath, pages, 4096, cfg, man, ck); err == nil {
		t.Error("SealSegment overwrote existing file")
	}
	// A final name in the temporary namespace is refused, so RemoveStaleTemps
	// can never delete a published object.
	for _, name := range []string{".vltrep-open-seg.vltrep", ".vltrep-partial-x", ".vltrep-other"} {
		if _, err := SealSegment(filepath.Join(dir, name), pages, 4096, cfg, man, ck); !errors.Is(err, ErrFormat) {
			t.Errorf("SealSegment to %s err = %v, want ErrFormat", name, err)
		}
		if _, err := os.Lstat(filepath.Join(dir, name)); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("SealSegment to %s left a file: %v", name, err)
		}
	}

	// Rejections: bad pageSize, unsorted/duplicate/zero/out-of-range pgno, wrong data len, count mismatch, bad config.
	if _, _, err := SealSegmentBytes(pages, 3000, nil, man, ck); !errors.Is(err, ErrSize) {
		t.Errorf("bad pageSize err = %v, want ErrSize", err)
	}
	if _, _, err := SealSegmentBytes(pages, 4096, []byte("not-json"), man, ck); !errors.Is(err, ErrManifest) {
		t.Errorf("bad config err = %v, want ErrManifest", err)
	}
	if _, _, err := SealSegmentBytes(pages[:2], 4096, nil, man, ck); !errors.Is(err, ErrInvalidPageRecord) {
		t.Errorf("len mismatch err = %v, want ErrInvalidPageRecord", err)
	}
	for name, badPages := range map[string][]PageImage{
		"pgno 0":         {{Pgno: 0, Data: makeTestPage(4096, 1)}, pages[1], pages[2]},
		"pgno > count":   {pages[0], pages[1], {Pgno: 11, Data: makeTestPage(4096, 11)}},
		"duplicate pgno": {pages[0], {Pgno: 1, Data: makeTestPage(4096, 2)}, pages[2]},
		"unsorted pgno":  {pages[1], pages[0], pages[2]},
		"wrong data len": {{Pgno: 1, Data: make([]byte, 100)}, pages[1], pages[2]},
	} {
		if _, _, err := SealSegmentBytes(badPages, 4096, nil, man, ck); !errors.Is(err, ErrInvalidPageRecord) {
			t.Errorf("%s: err = %v, want ErrInvalidPageRecord", name, err)
		}
	}
}

// Isolate GCM AAD authentication by flipping a ChainSalt byte in the header while
// keeping the exact derived object key and nonce from the unflipped header.
func TestSealBaseHeaderAADAuthentication(t *testing.T) {
	ck := NewChainKeyFromBytes(seedBytes32("aad-iso-ck"))
	defer ck.Clear()
	salt := seedBytes16("aad-iso-salt")
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "db")
	if err := os.WriteFile(dbPath, makeTestPage(4096, 7), 0o600); err != nil {
		t.Fatal(err)
	}
	tree, err := BuildTreeFromFile(dbPath, 4096, 4)
	if err != nil {
		t.Fatal(err)
	}
	man := sampleBaseManifest()
	man.PageSize, man.PageCount, man.StateDigest = 4096, 1, tree.Root()
	outPath := filepath.Join(dir, "b.vltrep")
	if _, err := SealBase(outPath, dbPath, []byte(`{"a":1}`), man, ck, salt, SealBaseOptions{}); err != nil {
		t.Fatalf("SealBase: %v", err)
	}
	wire, err := os.ReadFile(outPath)
	if err != nil {
		t.Fatal(err)
	}
	hdr, err := ParseHeader(bytes.NewReader(wire))
	if err != nil {
		t.Fatalf("ParseHeader: %v", err)
	}
	objKey, err := DeriveObjectKey(ck, KindBase, hdr.ChainID, 0, hdr.ObjectSalt)
	if err != nil {
		t.Fatalf("DeriveObjectKey: %v", err)
	}
	blk, err := aes.NewCipher(objKey[:])
	if err != nil {
		t.Fatal(err)
	}
	aead, err := cipher.NewGCM(blk)
	if err != nil {
		t.Fatal(err)
	}
	// Baseline: unflipped header AAD authenticates with this key and nonce.
	if _, err := aead.Open(nil, hdr.Nonce[:], wire[BaseHeaderSize:], hdr.Raw); err != nil {
		t.Fatalf("baseline stdlib GCM Open failed: %v", err)
	}
	// Flip a ChainSalt byte (offset 33: not an input to DeriveObjectKey or nonce).
	flippedAAD := bytes.Clone(hdr.Raw)
	flippedAAD[33] ^= 0x01
	if _, err := aead.Open(nil, hdr.Nonce[:], wire[BaseHeaderSize:], flippedAAD); err == nil {
		t.Fatal("stdlib GCM Open succeeded despite flipped ChainSalt byte in AAD")
	}
}

// Directory fsync failure after os.Link returns *LinkedError with complete
// stats so the caller can recover the published object without resealing.
func TestSealLinkedErrorRecovery(t *testing.T) {
	ck := NewChainKeyFromBytes(seedBytes32("linked-err-ck"))
	defer ck.Clear()
	salt := seedBytes16("linked-err-salt")
	cfg := []byte(`{"formatVersion":1,"settings":{}}`)
	errDirSync := errors.New("injected dir fsync EIO")

	origSync := syncDir
	t.Cleanup(func() { syncDir = origSync })

	t.Run("base", func(t *testing.T) {
		dir := t.TempDir()
		dbPath := filepath.Join(dir, "db")
		if err := os.WriteFile(dbPath, makeTestPage(4096, 3), 0o600); err != nil {
			t.Fatal(err)
		}
		tree, _ := BuildTreeFromFile(dbPath, 4096, 4)
		man := sampleBaseManifest()
		man.PageSize, man.PageCount, man.StateDigest = 4096, 1, tree.Root()
		outPath := filepath.Join(dir, "b.vltrep")

		syncDir = func(string) error { return errDirSync }
		st, err := SealBase(outPath, dbPath, cfg, man, ck, salt, SealBaseOptions{})
		var le *LinkedError
		if !errors.As(err, &le) || !errors.Is(err, errDirSync) {
			t.Fatalf("expected *LinkedError wrapping errDirSync, got %v", err)
		}
		if le.Path != outPath || le.Stats != st {
			t.Fatalf("LinkedError path/stats mismatch: %+v vs %+v", le, st)
		}
		wire, rerr := os.ReadFile(outPath)
		if rerr != nil {
			t.Fatalf("published base not readable: %v", rerr)
		}
		if int64(len(wire)) != le.Stats.PaddedBytes || sha256.Sum256(wire) != le.Stats.SHA256 ||
			md5.Sum(wire) != le.Stats.MD5 || le.Stats.StateDigest != man.StateDigest {
			t.Fatalf("LinkedError stats disagree with published base on disk: %+v", le.Stats)
		}
		decryptWithStdlibGCM(t, wire, ck)

		// Pre-link failure (file already exists) must NOT return *LinkedError.
		_, err2 := SealBase(outPath, dbPath, cfg, man, ck, salt, SealBaseOptions{})
		var le2 *LinkedError
		if err2 == nil || errors.As(err2, &le2) {
			t.Fatalf("pre-link failure returned wrong error: %v", err2)
		}
	})

	t.Run("segment", func(t *testing.T) {
		dir := t.TempDir()
		pages := []PageImage{{Pgno: 1, Data: makeTestPage(4096, 5)}}
		man := sampleSegmentManifest()
		man.PageCount, man.ChangedPages = 4, 1
		outPath := filepath.Join(dir, "0000000001.vltrep")

		syncDir = func(string) error { return errDirSync }
		st, err := SealSegment(outPath, pages, 4096, cfg, man, ck)
		var le *LinkedError
		if !errors.As(err, &le) || !errors.Is(err, errDirSync) {
			t.Fatalf("expected *LinkedError wrapping errDirSync, got %v", err)
		}
		if le.Path != outPath || le.Stats != st {
			t.Fatalf("LinkedError path/stats mismatch: %+v vs %+v", le, st)
		}
		wire, rerr := os.ReadFile(outPath)
		if rerr != nil {
			t.Fatalf("published segment not readable: %v", rerr)
		}
		if int64(len(wire)) != le.Stats.PaddedBytes || sha256.Sum256(wire) != le.Stats.SHA256 ||
			md5.Sum(wire) != le.Stats.MD5 || le.Stats.StateDigest != man.StateDigest {
			t.Fatalf("LinkedError stats disagree with published segment on disk: %+v", le.Stats)
		}
		decryptWithStdlibGCM(t, wire, ck)

		_, err2 := SealSegment(outPath, pages, 4096, cfg, man, ck)
		var le2 *LinkedError
		if err2 == nil || errors.As(err2, &le2) {
			t.Fatalf("pre-link segment failure returned wrong error: %v", err2)
		}
	})
}

// Base pass-1 scratch is encrypted with an ephemeral key, aborting in pass 1 or
// pass 2 cleans up both temp names, tampered scratch fails integrity, and
// RemoveStaleTemps removes only package temp prefixes.
func TestSealBaseEncryptedScratchAbortsAndRemoveStaleTemps(t *testing.T) {
	ck := NewChainKeyFromBytes(seedBytes32("scratch-ck"))
	defer ck.Clear()
	salt := seedBytes16("scratch-salt")
	cfg := []byte(`{"formatVersion":1,"settings":{}}`)
	dbDir := t.TempDir()
	dbPath := filepath.Join(dbDir, "db")
	rawDB := makeTestPage(4096, 11)
	if err := os.WriteFile(dbPath, rawDB, 0o600); err != nil {
		t.Fatal(err)
	}
	tree, _ := BuildTreeFromFile(dbPath, 4096, 4)
	man := sampleBaseManifest()
	man.PageSize, man.PageCount, man.StateDigest = 4096, 1, tree.Root()
	errAbort := errors.New("abort seal")

	t.Run("reserved-output-name", func(t *testing.T) {
		outDir := t.TempDir()
		out := filepath.Join(outDir, ".vltrep-open-base.vltrep")
		if _, err := SealBase(out, dbPath, cfg, man, ck, salt, SealBaseOptions{}); !errors.Is(err, ErrFormat) {
			t.Fatalf("SealBase to a reserved name err = %v, want ErrFormat", err)
		}
		if ents, _ := os.ReadDir(outDir); len(ents) != 0 {
			t.Fatalf("SealBase to a reserved name left %d entries", len(ents))
		}
	})

	// Abort during pass 1: verify .vltrep-zstd-* exists at abort time and is gone after.
	t.Run("abort-pass-1", func(t *testing.T) {
		outDir := t.TempDir()
		sawScratch := false
		_, err := SealBase(filepath.Join(outDir, "b.vltrep"), dbPath, cfg, man, ck, salt, SealBaseOptions{
			Pace: func(int64) error {
				entries, _ := os.ReadDir(outDir)
				for _, e := range entries {
					if strings.HasPrefix(e.Name(), scratchZstdPrefix) {
						sawScratch = true
					}
				}
				return errAbort
			},
		})
		if !errors.Is(err, errAbort) || !sawScratch {
			t.Fatalf("pass-1 abort: err=%v sawScratch=%v", err, sawScratch)
		}
		if entries, _ := os.ReadDir(outDir); len(entries) != 0 {
			t.Fatalf("pass-1 abort left files: %v", entries)
		}
	})

	// Abort during pass 2 (encryption): verify BOTH .vltrep-zstd-* (ciphertext,
	// not plaintext zstd) and .vltrep-partial-* exist at abort, and both are gone after.
	t.Run("abort-pass-2-and-scratch-is-ciphertext", func(t *testing.T) {
		outDir := t.TempDir()
		calls := 0
		var sawScratch, sawPartial bool
		_, err := SealBase(filepath.Join(outDir, "b.vltrep"), dbPath, cfg, man, ck, salt, SealBaseOptions{
			Pace: func(int64) error {
				calls++
				if calls == 1 {
					return nil // let pass 1 complete and pass 2 start writing
				}
				entries, _ := os.ReadDir(outDir)
				for _, e := range entries {
					switch {
					case strings.HasPrefix(e.Name(), scratchZstdPrefix):
						sawScratch = true
						b, rerr := os.ReadFile(filepath.Join(outDir, e.Name()))
						if rerr != nil || len(b) == 0 {
							t.Errorf("scratch file unreadable or empty: len=%d err=%v", len(b), rerr)
						}
						// Must not contain zstd magic or decode as plaintext zstd.
						var zh zstd.Header
						if zh.Decode(b) == nil || bytes.Contains(b, []byte{0x28, 0xb5, 0x2f, 0xfd}) {
							t.Errorf("scratch file appears to contain plaintext zstd")
						}
					case strings.HasPrefix(e.Name(), partialPrefix):
						sawPartial = true
					}
				}
				return errAbort
			},
		})
		if !errors.Is(err, errAbort) || !sawScratch || !sawPartial {
			t.Fatalf("pass-2 abort: err=%v sawScratch=%v sawPartial=%v", err, sawScratch, sawPartial)
		}
		if entries, _ := os.ReadDir(outDir); len(entries) != 0 {
			t.Fatalf("pass-2 abort left files: %v", entries)
		}
	})

	// Tampering with encrypted scratch file fails verifyEncryptedScratch and gcmDecryptReader.
	t.Run("tampered-scratch-rejected", func(t *testing.T) {
		key := seedBytes32("tamper-scratch-key")
		nonce := seedBytes12("tamper-scratch-nonce")
		f, err := os.CreateTemp(t.TempDir(), scratchZstdPrefix+"*")
		if err != nil {
			t.Fatal(err)
		}
		defer f.Close()
		enc, _ := gcm.New(key[:], nonce[:], scratchAAD, false)
		ct := make([]byte, 128)
		_ = enc.XOR(ct, bytes.Repeat([]byte{0x33}, 128))
		tag := enc.Tag()
		_, _ = f.Write(ct)
		if err := verifyEncryptedScratch(f, key[:], nonce[:], tag[:], 128); err != nil {
			t.Fatalf("baseline verifyEncryptedScratch: %v", err)
		}
		// Flip 1 ciphertext byte on disk.
		ct[10] ^= 0x01
		_, _ = f.WriteAt(ct[10:11], 10)
		if err := verifyEncryptedScratch(f, key[:], nonce[:], tag[:], 128); !errors.Is(err, ErrIntegrity) {
			t.Fatalf("tampered verifyEncryptedScratch: got %v, want ErrIntegrity", err)
		}
		_, _ = f.Seek(0, 0)
		dec, _ := gcm.New(key[:], nonce[:], scratchAAD, true)
		gr := &gcmDecryptReader{r: f, s: dec, tag: tag, want: 128}
		if _, err := io.ReadAll(gr); !errors.Is(err, ErrIntegrity) {
			t.Fatalf("tampered gcmDecryptReader: got %v, want ErrIntegrity", err)
		}
	})

	// RemoveStaleTemps removes planted package temp files/dirs and keeps non-matching files.
	t.Run("RemoveStaleTemps", func(t *testing.T) {
		dir := t.TempDir()
		removeFiles := []string{
			filepath.Join(dir, scratchZstdPrefix+"12345"),
			filepath.Join(dir, partialPrefix+"deadbeef"),
		}
		for _, p := range removeFiles {
			if err := os.WriteFile(p, []byte("stale"), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		openDir := filepath.Join(dir, openScratchPrefix+"abc")
		if err := os.MkdirAll(openDir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(openDir, "pages.db"), []byte("stale"), 0o600); err != nil {
			t.Fatal(err)
		}
		keepFiles := []string{
			filepath.Join(dir, "b.vltrep"),
			filepath.Join(dir, "0000000001.vltrep"),
			filepath.Join(dir, ".vltrep-other"),
			filepath.Join(dir, "unrelated.partial"),
			filepath.Join(dir, "keep.tmp"),
		}
		for _, p := range keepFiles {
			if err := os.WriteFile(p, []byte("keep"), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		if err := RemoveStaleTemps(dir); err != nil {
			t.Fatalf("RemoveStaleTemps: %v", err)
		}
		for _, p := range append(removeFiles, openDir) {
			if _, err := os.Stat(p); !os.IsNotExist(err) {
				t.Errorf("RemoveStaleTemps did not remove %s", p)
			}
		}
		for _, p := range keepFiles {
			if b, err := os.ReadFile(p); err != nil || string(b) != "keep" {
				t.Errorf("RemoveStaleTemps disturbed non-matching file %s (err=%v)", p, err)
			}
		}
	})
}

// Concurrent DB size change or mtime change during pass 1 must be refused.
func TestSealBaseConcurrentDBChangeRefused(t *testing.T) {
	ck := NewChainKeyFromBytes(seedBytes32("concurrent-db-ck"))
	defer ck.Clear()
	salt := seedBytes16("concurrent-db-salt")
	cfg := []byte(`{"formatVersion":1,"settings":{}}`)

	for _, tc := range []struct {
		name   string
		mutate func(t *testing.T, dbPath string, origMod time.Time)
	}{
		{
			name: "size-changed-same-mtime",
			mutate: func(t *testing.T, dbPath string, origMod time.Time) {
				f, err := os.OpenFile(dbPath, os.O_WRONLY|os.O_APPEND, 0o600)
				if err != nil {
					t.Fatal(err)
				}
				_, _ = f.Write(make([]byte, 4096))
				_ = f.Close()
				_ = os.Chtimes(dbPath, origMod, origMod)
			},
		},
		{
			name: "mtime-changed-same-size",
			mutate: func(t *testing.T, dbPath string, origMod time.Time) {
				later := origMod.Add(5 * time.Second)
				if err := os.Chtimes(dbPath, later, later); err != nil {
					t.Fatal(err)
				}
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dbDir := t.TempDir()
			outDir := t.TempDir()
			dbPath := filepath.Join(dbDir, "db")
			if err := os.WriteFile(dbPath, makeTestPage(4096, 13), 0o600); err != nil {
				t.Fatal(err)
			}
			fi, err := os.Stat(dbPath)
			if err != nil {
				t.Fatal(err)
			}
			tree, _ := BuildTreeFromFile(dbPath, 4096, 4)
			man := sampleBaseManifest()
			man.PageSize, man.PageCount, man.StateDigest = 4096, 1, tree.Root()

			mutated := false
			_, err = SealBase(filepath.Join(outDir, "b.vltrep"), dbPath, cfg, man, ck, salt, SealBaseOptions{
				Pace: func(int64) error {
					if !mutated {
						mutated = true
						tc.mutate(t, dbPath, fi.ModTime())
					}
					return nil
				},
			})
			if !errors.Is(err, ErrSize) {
				t.Fatalf("%s: got err=%v, want ErrSize", tc.name, err)
			}
			if entries, _ := os.ReadDir(outDir); len(entries) != 0 {
				t.Fatalf("%s left temp/output files: %v", tc.name, entries)
			}
		})
	}
}
