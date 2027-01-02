// SPDX-License-Identifier: Apache-2.0

package replica

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"io"
	"math"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/klauspost/compress/zstd"
	"github.com/varlatch/varlatch/go/lib/backup"
	"github.com/varlatch/varlatch/go/lib/internal/gcm"
)

func testKeyBEK(t *testing.T, label string) backup.BEK {
	t.Helper()
	k := seedBytes32(label)
	bek, err := backup.KeyBEK(k[:])
	if err != nil {
		t.Fatalf("KeyBEK: %v", err)
	}
	return bek
}

func testPassBEK(t *testing.T, phrase string) backup.BEK {
	t.Helper()
	bek, err := backup.PassphraseBEK([]byte(phrase))
	if err != nil {
		t.Fatalf("PassphraseBEK: %v", err)
	}
	return bek
}

func makeTestDB(t *testing.T, pageSize, pageCount int) (string, Digest, []byte) {
	t.Helper()
	raw := make([]byte, pageSize*pageCount)
	for i := range pageCount {
		raw[i*pageSize] = byte(i + 1)
		raw[(i+1)*pageSize-1] = byte(0xa0 + i)
	}
	p := filepath.Join(t.TempDir(), "test.db")
	if err := os.WriteFile(p, raw, 0o600); err != nil {
		t.Fatalf("write test db: %v", err)
	}
	tree, err := BuildTreeFromFile(p, pageSize, max(pageCount, 1))
	if err != nil {
		t.Fatalf("BuildTreeFromFile: %v", err)
	}
	return p, tree.Root(), raw
}

func makeBaseManifest(cid ChainID, pageSize int, pageCount uint32, root Digest) BaseManifest {
	return BaseManifest{
		InstallationID:      "inst_test_open_01",
		ChainID:             cid,
		HostTime:            "2026-12-07T12:00:00Z",
		Release:             Release{Version: "0.51.0", APIMajor: 1, DatabaseSchema: 12},
		PageSize:            pageSize,
		PageCount:           pageCount,
		RequiredKeyVersions: []int{1},
		AuditPosition:       AuditPosition{EventOrder: 10, EventID: "evt_00010"},
		StateDigest:         root,
	}
}

func makeSegManifest(cid ChainID, seq uint64, prev Digest, commits int, pageCount uint32, changedPages int, state Digest) SegmentManifest {
	return SegmentManifest{
		InstallationID:      "inst_test_open_01",
		ChainID:             cid,
		Seq:                 seq,
		PrevSHA256:          prev,
		HostTime:            "2026-12-07T12:00:05Z",
		Commits:             commits,
		PageCount:           pageCount,
		ChangedPages:        changedPages,
		RequiredKeyVersions: []int{1},
		AuditPosition:       AuditPosition{EventOrder: 10 + int64(commits), EventID: "evt_00010"},
		StateDigest:         state,
	}
}

// sealCraftedSegment builds a valid AES-256-GCM segment wire object with
// arbitrary plaintext framing, optional custom header chainID/seq, and custom
// trailing padding (for adversarial OpenSegment/PeekSegmentManifest tests).
func sealCraftedSegment(t *testing.T, ck *ChainKey, hdrChain ChainID, hdrSeq uint64, plain []byte) []byte {
	t.Helper()
	objSalt := seedBytes32("crafted-seg-salt-" + hdrChain.String())
	nonce := seedBytes12("crafted-seg-nonce-" + hdrChain.String())
	hdr := encodeSegmentHeader(hdrChain, hdrSeq, objSalt, nonce)
	objKey, err := DeriveObjectKey(ck, KindSegment, hdrChain, hdrSeq, objSalt)
	if err != nil {
		t.Fatalf("DeriveObjectKey: %v", err)
	}
	blk, err := aes.NewCipher(objKey[:])
	clear(objKey[:])
	if err != nil {
		t.Fatalf("aes.NewCipher: %v", err)
	}
	aead, err := cipher.NewGCM(blk)
	if err != nil {
		t.Fatalf("cipher.NewGCM: %v", err)
	}
	return aead.Seal(hdr, nonce[:], plain, hdr)
}

// sealCraftedBase builds a valid streaming AES-256-GCM base wire file with
// arbitrary plaintext framing and trailing padding (for adversarial OpenBase tests).
func sealCraftedBase(t *testing.T, ck *ChainKey, hdrChain ChainID, chainSalt [16]byte, plain []byte) string {
	t.Helper()
	objSalt := seedBytes32("crafted-base-salt-" + hdrChain.String())
	nonce := seedBytes12("crafted-base-nonce-" + hdrChain.String())
	hdr := encodeBaseHeader(hdrChain, chainSalt, objSalt, nonce)
	objKey, err := DeriveObjectKey(ck, KindBase, hdrChain, 0, objSalt)
	if err != nil {
		t.Fatalf("DeriveObjectKey: %v", err)
	}
	gs, err := gcm.New(objKey[:], nonce[:], hdr, false)
	clear(objKey[:])
	if err != nil {
		t.Fatalf("gcm.New: %v", err)
	}
	ct := make([]byte, len(plain))
	if err := gs.XOR(ct, plain); err != nil {
		t.Fatalf("gs.XOR: %v", err)
	}
	tag := gs.Tag()
	out := make([]byte, 0, len(hdr)+len(ct)+len(tag))
	out = append(out, hdr...)
	out = append(out, ct...)
	out = append(out, tag[:]...)
	p := filepath.Join(t.TempDir(), "crafted.vltrep")
	if err := os.WriteFile(p, out, 0o600); err != nil {
		t.Fatalf("write crafted base: %v", err)
	}
	return p
}

func compressZstdWithFCS(t *testing.T, raw []byte) []byte {
	t.Helper()
	if len(raw) == 0 {
		// Single-segment checksummed zstd frame with explicit FCS=0. Magic(4) +
		// FHD(0x24: SingleSegment|Checksum, 1-byte FCS) + FCS(0) + empty raw last
		// block(0x01,0x00,0x00) + xxHash64("") low 32 bits LE.
		return []byte{
			0x28, 0xb5, 0x2f, 0xfd,
			0x24, 0x00,
			0x01, 0x00, 0x00,
			0x99, 0xe9, 0xd8, 0x51,
		}
	}
	var buf bytes.Buffer
	zw, err := newCompressor(&buf, int64(len(raw)))
	if err != nil {
		t.Fatalf("newCompressor: %v", err)
	}
	if _, err := zw.Write(raw); err != nil {
		t.Fatalf("zw.Write: %v", err)
	}
	if err := zw.Close(); err != nil {
		t.Fatalf("zw.Close: %v", err)
	}
	return buf.Bytes()
}

func buildPlainFrame(manBytes, cfgBytes, zstdBytes, pad []byte) []byte {
	p := encodePlainPrefix(manBytes, cfgBytes, uint64(len(zstdBytes)))
	p = append(p, zstdBytes...)
	p = append(p, pad...)
	return p
}

func assertDirEmpty(t *testing.T, dir string) {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("ReadDir(%s): %v", dir, err)
	}
	if len(entries) != 0 {
		names := make([]string, len(entries))
		for i, e := range entries {
			names[i] = e.Name()
		}
		t.Fatalf("scratch dir %s not empty: %v", dir, names)
	}
}

func TestOpenBaseRoundTrip(t *testing.T) {
	t.Run("small-key-and-passphrase-bek", func(t *testing.T) {
		for _, tc := range []struct {
			name string
			bek  backup.BEK
		}{
			{"key-bek", testKeyBEK(t, "open-base-key-bek")},
			{"passphrase-bek", testPassBEK(t, "open base passphrase bek v1")},
		} {
			t.Run(tc.name, func(t *testing.T) {
				salt := seedBytes16("open-base-salt-" + tc.name)
				ck, err := DeriveChainKey(tc.bek, salt)
				if err != nil {
					t.Fatalf("DeriveChainKey: %v", err)
				}
				defer ck.Clear()

				cid := ChainID(seedBytes16("open-base-cid-" + tc.name))
				dbPath, root, rawPages := makeTestDB(t, 4096, 5)
				cfg := []byte(`{"version":1,"mode":"primary"}`)
				man := makeBaseManifest(cid, 4096, 5, root)
				objPath := filepath.Join(t.TempDir(), "b.vltrep")
				st, err := SealBase(objPath, dbPath, cfg, man, ck, salt, SealBaseOptions{})
				if err != nil {
					t.Fatalf("SealBase: %v", err)
				}

				scratch := t.TempDir()
				ob, err := OpenBase(objPath, tc.bek, scratch, OpenBaseOptions{})
				if err != nil {
					t.Fatalf("OpenBase: %v", err)
				}
				// While open, scratch has one .vltrep-open-* dir holding only pages.db.
				entries, err := os.ReadDir(scratch)
				if err != nil || len(entries) != 1 || !strings.HasPrefix(entries[0].Name(), ".vltrep-open-") {
					t.Fatalf("unexpected scratch entries while open: %v (err=%v)", entries, err)
				}
				inner, err := os.ReadDir(filepath.Join(scratch, entries[0].Name()))
				if err != nil || len(inner) != 1 || inner[0].Name() != "pages.db" {
					t.Fatalf("expected only pages.db inside scratch dir, got %v (err=%v)", inner, err)
				}
				if ob.Header.Kind != KindBase || ob.Header.ChainID != cid || ob.Header.ChainSalt != salt {
					t.Fatalf("header mismatch: %+v", ob.Header)
				}
				if ob.Manifest.StateDigest != root || ob.Manifest.PageCount != 5 || ob.SHA256 != st.SHA256 {
					t.Fatalf("manifest/hash mismatch: %+v sha=%x want=%x", ob.Manifest, ob.SHA256, st.SHA256)
				}
				if !bytes.Equal(ob.ConfigJSON, cfg) {
					t.Fatalf("config mismatch: got %q want %q", ob.ConfigJSON, cfg)
				}
				gotPages, err := os.ReadFile(ob.PagesPath())
				if err != nil {
					t.Fatalf("read PagesPath: %v", err)
				}
				if !bytes.Equal(gotPages, rawPages) {
					t.Fatalf("extracted pages differ from source DB")
				}
				if err := ob.Close(); err != nil {
					t.Fatalf("Close: %v", err)
				}
				assertDirEmpty(t, scratch)
			})
		}
	})

	t.Run("crafted-zero-page-base-with-explicit-fcs0", func(t *testing.T) {
		ck := NewChainKeyFromBytes(seedBytes32("open-crafted-zero-base-ck"))
		defer ck.Clear()
		cid := ChainID(seedBytes16("open-crafted-zero-base-cid"))
		salt := seedBytes16("open-crafted-zero-base-salt")
		_, root, _ := makeTestDB(t, 4096, 0)
		cfg := []byte(`{"empty":true}`)
		manBytes, err := MarshalBaseManifest(makeBaseManifest(cid, 4096, 0, root))
		if err != nil {
			t.Fatalf("MarshalBaseManifest: %v", err)
		}
		p := sealCraftedBase(t, ck, cid, salt, buildPlainFrame(manBytes, cfg, compressZstdWithFCS(t, nil), make([]byte, 128)))
		scratch := t.TempDir()
		ob, err := OpenBaseWithChainKey(p, ck, scratch, OpenBaseOptions{})
		if err != nil {
			t.Fatalf("OpenBaseWithChainKey(crafted FCS=0 base): %v", err)
		}
		defer ob.Close()
		got, err := os.ReadFile(ob.PagesPath())
		if err != nil || len(got) != 0 || !bytes.Equal(ob.ConfigJSON, cfg) {
			t.Fatalf("crafted zero-page base mismatch: len=%d err=%v cfg=%q", len(got), err, ob.ConfigJSON)
		}
	})

	t.Run("zero-page-base", func(t *testing.T) {
		ck := NewChainKeyFromBytes(seedBytes32("open-zero-base-ck"))
		defer ck.Clear()
		cid := ChainID(seedBytes16("open-zero-base-cid"))
		salt := seedBytes16("open-zero-base-salt")
		dbPath, root, _ := makeTestDB(t, 4096, 0)
		cfg := []byte(`{"empty":true}`)
		man := makeBaseManifest(cid, 4096, 0, root)
		objPath := filepath.Join(t.TempDir(), "b-empty.vltrep")
		st, err := SealBase(objPath, dbPath, cfg, man, ck, salt, SealBaseOptions{})
		if err != nil {
			t.Fatalf("SealBase(0 pages): %v", err)
		}
		scratch := t.TempDir()
		ob, err := OpenBaseWithChainKey(objPath, ck, scratch, OpenBaseOptions{})
		if err != nil {
			t.Fatalf("OpenBaseWithChainKey(0 pages): %v", err)
		}
		defer ob.Close()
		if ob.Manifest.PageCount != 0 || ob.SHA256 != st.SHA256 {
			t.Fatalf("zero-page manifest/hash mismatch: %+v", ob.Manifest)
		}
		got, err := os.ReadFile(ob.PagesPath())
		if err != nil || len(got) != 0 {
			t.Fatalf("expected 0-byte extracted pages, got len=%d err=%v", len(got), err)
		}
	})

	t.Run("multi-chunk-base", func(t *testing.T) {
		ck := NewChainKeyFromBytes(seedBytes32("open-multi-base-ck"))
		defer ck.Clear()
		cid := ChainID(seedBytes16("open-multi-base-cid"))
		salt := seedBytes16("open-multi-base-salt")
		// 320 pseudo-random 4 KiB pages = 1.28 MiB incompressible (> 1 MiB streamChunk).
		const pageCount = 320
		rawPages := make([]byte, pageCount*4096)
		for p := range pageCount {
			blk := rawPages[p*4096 : (p+1)*4096]
			for off := 0; off < 4096; off += 32 {
				var in [8]byte
				binary.BigEndian.PutUint32(in[0:4], uint32(p))
				binary.BigEndian.PutUint32(in[4:8], uint32(off))
				sum := sha256.Sum256(in[:])
				copy(blk[off:off+32], sum[:])
			}
		}
		dbPath := filepath.Join(t.TempDir(), "multi.db")
		if err := os.WriteFile(dbPath, rawPages, 0o600); err != nil {
			t.Fatalf("write multi.db: %v", err)
		}
		tree, err := BuildTreeFromFile(dbPath, 4096, pageCount)
		if err != nil {
			t.Fatalf("BuildTreeFromFile: %v", err)
		}
		cfg := []byte(`{"multiChunk":true}`)
		man := makeBaseManifest(cid, 4096, pageCount, tree.Root())
		objPath := filepath.Join(t.TempDir(), "b-multi.vltrep")
		st, err := SealBase(objPath, dbPath, cfg, man, ck, salt, SealBaseOptions{})
		if err != nil {
			t.Fatalf("SealBase(multi): %v", err)
		}
		if st.PaddedBytes <= streamChunk {
			t.Fatalf("expected multi-chunk padded base > %d, got %d", streamChunk, st.PaddedBytes)
		}
		var paceCalls int
		var lastDone, beforeTotal int64
		scratch := t.TempDir()
		ob, err := OpenBaseWithChainKey(objPath, ck, scratch, OpenBaseOptions{
			Pace: func(done int64) error {
				if done < lastDone {
					t.Errorf("non-monotonic Pace: %d < %d", done, lastDone)
				}
				lastDone = done
				paceCalls++
				return nil
			},
			BeforeExtract: func(total int64) error {
				beforeTotal = total
				return nil
			},
		})
		if err != nil {
			t.Fatalf("OpenBaseWithChainKey(multi): %v", err)
		}
		defer ob.Close()
		if paceCalls < 3 {
			t.Fatalf("expected >= 3 Pace calls for multi-chunk base, got %d", paceCalls)
		}
		if beforeTotal != int64(len(rawPages)) {
			t.Fatalf("BeforeExtract got %d, want %d", beforeTotal, len(rawPages))
		}
		got, err := os.ReadFile(ob.PagesPath())
		if err != nil || !bytes.Equal(got, rawPages) {
			t.Fatalf("multi-chunk extracted DB mismatch (err=%v, len=%d)", err, len(got))
		}
	})
}

func TestOpenSegmentRoundTrip(t *testing.T) {
	ck := NewChainKeyFromBytes(seedBytes32("open-seg-rt-ck"))
	defer ck.Clear()
	cid := ChainID(seedBytes16("open-seg-rt-cid"))
	prev := Digest(seedBytes32("open-seg-rt-prev"))
	state := Digest(seedBytes32("open-seg-rt-state"))

	t.Run("normal-with-config", func(t *testing.T) {
		p2 := bytes.Repeat([]byte{0x22}, 4096)
		p5 := bytes.Repeat([]byte{0x55}, 4096)
		pages := []PageImage{{Pgno: 2, Data: p2}, {Pgno: 5, Data: p5}}
		cfg := []byte(`{"updated":true}`)
		man := makeSegManifest(cid, 1, prev, 3, 5, 2, state)
		wire, st, err := SealSegmentBytes(pages, 4096, cfg, man, ck)
		if err != nil {
			t.Fatalf("SealSegmentBytes: %v", err)
		}
		hdr, peekMan, peekHash, err := PeekSegmentManifest(wire, ck)
		if err != nil {
			t.Fatalf("PeekSegmentManifest: %v", err)
		}
		if hdr.Seq != 1 || peekMan.ChangedPages != 2 || peekHash != st.SHA256 {
			t.Fatalf("peek mismatch: hdr=%+v man=%+v", hdr, peekMan)
		}
		seg, err := OpenSegment(wire, 4096, ck)
		if err != nil {
			t.Fatalf("OpenSegment: %v", err)
		}
		if seg.SHA256 != st.SHA256 || !bytes.Equal(seg.ConfigJSON, cfg) || len(seg.Pages) != 2 {
			t.Fatalf("segment mismatch: pages=%d cfg=%q", len(seg.Pages), seg.ConfigJSON)
		}
		if seg.Pages[0].Pgno != 2 || !bytes.Equal(seg.Pages[0].Data, p2) ||
			seg.Pages[1].Pgno != 5 || !bytes.Equal(seg.Pages[1].Data, p5) {
			t.Fatalf("segment page images mismatch")
		}
	})

	t.Run("crafted-heartbeat-with-explicit-fcs0", func(t *testing.T) {
		man := makeSegManifest(cid, 2, prev, 0, 5, 0, state)
		manBytes, err := MarshalSegmentManifest(man)
		if err != nil {
			t.Fatalf("MarshalSegmentManifest: %v", err)
		}
		wire := sealCraftedSegment(t, ck, cid, 2, buildPlainFrame(manBytes, nil, compressZstdWithFCS(t, nil), make([]byte, 64)))
		seg, err := OpenSegment(wire, 4096, ck)
		if err != nil {
			t.Fatalf("OpenSegment(crafted FCS=0 heartbeat): %v", err)
		}
		if seg.ConfigJSON != nil || len(seg.Pages) != 0 || seg.Manifest.Commits != 0 {
			t.Fatalf("crafted heartbeat mismatch: %+v", seg)
		}
	})

	t.Run("heartbeat", func(t *testing.T) {
		man := makeSegManifest(cid, 2, prev, 0, 5, 0, state)
		wire, st, err := SealSegmentBytes(nil, 4096, nil, man, ck)
		if err != nil {
			t.Fatalf("SealSegmentBytes(heartbeat): %v", err)
		}
		seg, err := OpenSegment(wire, 4096, ck)
		if err != nil {
			t.Fatalf("OpenSegment(heartbeat): %v", err)
		}
		if seg.SHA256 != st.SHA256 || seg.ConfigJSON != nil || len(seg.Pages) != 0 || seg.Manifest.Commits != 0 {
			t.Fatalf("heartbeat open mismatch: %+v", seg)
		}
	})

	t.Run("multi-rung-32k", func(t *testing.T) {
		// 6 pseudo-random 4 KiB pages (~24 KiB incompressible -> 32 KiB rung).
		pages := make([]PageImage, 6)
		for i := range pages {
			data := make([]byte, 4096)
			for off := 0; off < 4096; off += 32 {
				var in [8]byte
				binary.BigEndian.PutUint32(in[0:4], uint32(i+1))
				binary.BigEndian.PutUint32(in[4:8], uint32(off))
				sum := sha256.Sum256(in[:])
				copy(data[off:off+32], sum[:])
			}
			pages[i] = PageImage{Pgno: uint32(i + 1), Data: data}
		}
		man := makeSegManifest(cid, 3, prev, 1, 6, 6, state)
		segPath := filepath.Join(t.TempDir(), "0000000003.vltrep")
		st, err := SealSegment(segPath, pages, 4096, nil, man, ck)
		if err != nil {
			t.Fatalf("SealSegment(32k): %v", err)
		}
		if st.PaddedBytes != 32<<10 {
			t.Fatalf("expected 32 KiB rung, got %d", st.PaddedBytes)
		}
		wire, err := os.ReadFile(segPath)
		if err != nil {
			t.Fatalf("ReadFile: %v", err)
		}
		seg, err := OpenSegment(wire, 4096, ck)
		if err != nil {
			t.Fatalf("OpenSegment(32k): %v", err)
		}
		if len(seg.Pages) != 6 || seg.SHA256 != st.SHA256 {
			t.Fatalf("32k segment mismatch: len=%d", len(seg.Pages))
		}
		for i, want := range pages {
			if seg.Pages[i].Pgno != want.Pgno || !bytes.Equal(seg.Pages[i].Data, want.Data) {
				t.Fatalf("page %d mismatch", i)
			}
		}
	})

	t.Run("off-ladder-zero-padding-accepted", func(t *testing.T) {
		man := makeSegManifest(cid, 4, prev, 0, 5, 0, state)
		manBytes, err := MarshalSegmentManifest(man)
		if err != nil {
			t.Fatalf("MarshalSegmentManifest: %v", err)
		}
		zBytes := compressZstdWithFCS(t, nil)
		for _, padLen := range []int{0, 137} {
			plain := buildPlainFrame(manBytes, nil, zBytes, make([]byte, padLen))
			wire := sealCraftedSegment(t, ck, cid, 4, plain)
			if _, err := OpenSegment(wire, 4096, ck); err != nil {
				t.Fatalf("OpenSegment(off-ladder padLen=%d): %v", padLen, err)
			}
		}
	})
}

func TestOpenRefusesEverySingleBitFlip(t *testing.T) {
	ck := NewChainKeyFromBytes(seedBytes32("bitflip-ck"))
	defer ck.Clear()
	cid := ChainID(seedBytes16("bitflip-cid"))
	prev := Digest(seedBytes32("bitflip-prev"))
	state := Digest(seedBytes32("bitflip-state"))

	t.Run("segment", func(t *testing.T) {
		pages := []PageImage{{Pgno: 1, Data: bytes.Repeat([]byte{0xab}, 4096)}}
		man := makeSegManifest(cid, 7, prev, 1, 4, 1, state)
		wire, _, err := SealSegmentBytes(pages, 4096, []byte(`{"a":1}`), man, ck)
		if err != nil {
			t.Fatalf("SealSegmentBytes: %v", err)
		}
		// Flip bits across every header byte, ciphertext body, padding region, and every tag byte.
		offsets := make([]int, 0, SegmentHeaderSize+gcm.TagSize+16)
		for i := range SegmentHeaderSize {
			offsets = append(offsets, i)
		}
		bodyStart := SegmentHeaderSize
		tagStart := len(wire) - gcm.TagSize
		offsets = append(offsets, bodyStart, bodyStart+1, bodyStart+16, bodyStart+100, bodyStart+500, (bodyStart+tagStart)/2, tagStart-1)
		for i := tagStart; i < len(wire); i++ {
			offsets = append(offsets, i)
		}
		for _, off := range offsets {
			for _, mask := range []byte{0x01, 0x80} {
				mut := bytes.Clone(wire)
				mut[off] ^= mask
				if _, err := OpenSegment(mut, 4096, ck); !errors.Is(err, ErrFormat) && !errors.Is(err, ErrIntegrity) {
					t.Fatalf("segment bit flip at off=%d mask=0x%02x: got err=%v, want ErrFormat or ErrIntegrity", off, mask, err)
				}
				if _, _, _, err := PeekSegmentManifest(mut, ck); !errors.Is(err, ErrFormat) && !errors.Is(err, ErrIntegrity) {
					t.Fatalf("peek bit flip at off=%d mask=0x%02x: got err=%v, want ErrFormat or ErrIntegrity", off, mask, err)
				}
			}
		}
	})

	t.Run("base", func(t *testing.T) {
		salt := seedBytes16("bitflip-base-salt")
		dbPath, root, _ := makeTestDB(t, 4096, 2)
		man := makeBaseManifest(cid, 4096, 2, root)
		objPath := filepath.Join(t.TempDir(), "b.vltrep")
		if _, err := SealBase(objPath, dbPath, []byte(`{"k":1}`), man, ck, salt, SealBaseOptions{}); err != nil {
			t.Fatalf("SealBase: %v", err)
		}
		wire, err := os.ReadFile(objPath)
		if err != nil {
			t.Fatalf("ReadFile: %v", err)
		}
		tagStart := len(wire) - gcm.TagSize
		// Representative byte in every header field, body, encrypted padding, and tag.
		offsets := []int{
			0, 7, // magic
			8,     // kind
			9, 24, // chainID
			25, 32, // seq
			33, 48, // chainSalt
			49, 80, // objectSalt
			81, 92, // nonce
			BaseHeaderSize, BaseHeaderSize + 10, BaseHeaderSize + 256, // body
			BaseHeaderSize + 100000, tagStart - 1, // encrypted padding
			tagStart, tagStart + 7, tagStart + 15, // GCM tag
		}
		scratch := t.TempDir()
		mutPath := filepath.Join(t.TempDir(), "mut.vltrep")
		for _, off := range offsets {
			mut := bytes.Clone(wire)
			mut[off] ^= 0x01
			if err := os.WriteFile(mutPath, mut, 0o600); err != nil {
				t.Fatalf("WriteFile: %v", err)
			}
			if _, err := OpenBaseWithChainKey(mutPath, ck, scratch, OpenBaseOptions{}); !errors.Is(err, ErrFormat) && !errors.Is(err, ErrIntegrity) {
				t.Fatalf("base bit flip at off=%d: got err=%v, want ErrFormat or ErrIntegrity", off, err)
			}
			assertDirEmpty(t, scratch)
		}
	})
}

func TestOpenRefusesKindChainSeqAndKeyConfusion(t *testing.T) {
	bek := testKeyBEK(t, "confusion-bek")
	wrongBEK := testKeyBEK(t, "confusion-wrong-bek")
	salt := seedBytes16("confusion-salt")
	ck, err := DeriveChainKey(bek, salt)
	if err != nil {
		t.Fatalf("DeriveChainKey: %v", err)
	}
	defer ck.Clear()
	wrongCK := NewChainKeyFromBytes(seedBytes32("confusion-wrong-ck"))
	defer wrongCK.Clear()
	clearedCK := NewChainKeyFromBytes(seedBytes32("confusion-cleared-ck"))
	clearedCK.Clear()

	cid := ChainID(seedBytes16("confusion-cid"))
	otherCID := ChainID(seedBytes16("confusion-other-cid"))
	prev := Digest(seedBytes32("confusion-prev"))
	state := Digest(seedBytes32("confusion-state"))

	dbPath, root, _ := makeTestDB(t, 4096, 1)
	basePath := filepath.Join(t.TempDir(), "b.vltrep")
	if _, err := SealBase(basePath, dbPath, []byte(`{"b":1}`), makeBaseManifest(cid, 4096, 1, root), ck, salt, SealBaseOptions{}); err != nil {
		t.Fatalf("SealBase: %v", err)
	}
	baseWire, err := os.ReadFile(basePath)
	if err != nil {
		t.Fatalf("ReadFile(base): %v", err)
	}
	segWire, _, err := SealSegmentBytes([]PageImage{{Pgno: 1, Data: bytes.Repeat([]byte{0x11}, 4096)}}, 4096, nil, makeSegManifest(cid, 1, prev, 1, 1, 1, state), ck)
	if err != nil {
		t.Fatalf("SealSegmentBytes: %v", err)
	}
	segPath := filepath.Join(t.TempDir(), "0000000001.vltrep")
	if err := os.WriteFile(segPath, segWire, 0o600); err != nil {
		t.Fatalf("WriteFile(seg): %v", err)
	}

	scratch := t.TempDir()
	// Kind confusion.
	if _, err := OpenSegment(baseWire, 4096, ck); !errors.Is(err, ErrFormat) {
		t.Fatalf("base as segment: got %v, want ErrFormat", err)
	}
	if _, _, _, err := PeekSegmentManifest(baseWire, ck); !errors.Is(err, ErrFormat) {
		t.Fatalf("peek base as segment: got %v, want ErrFormat", err)
	}
	if _, err := OpenBaseWithChainKey(segPath, ck, scratch, OpenBaseOptions{}); !errors.Is(err, ErrFormat) {
		t.Fatalf("segment as base: got %v, want ErrFormat", err)
	}
	if _, err := OpenBase(segPath, bek, scratch, OpenBaseOptions{}); !errors.Is(err, ErrFormat) {
		t.Fatalf("segment as base (BEK): got %v, want ErrFormat", err)
	}
	assertDirEmpty(t, scratch)

	// Wrong / nil / cleared keys.
	if _, err := OpenBase(basePath, wrongBEK, scratch, OpenBaseOptions{}); !errors.Is(err, ErrIntegrity) {
		t.Fatalf("base wrong BEK: got %v, want ErrIntegrity", err)
	}
	if _, err := OpenBaseWithChainKey(basePath, wrongCK, scratch, OpenBaseOptions{}); !errors.Is(err, ErrIntegrity) {
		t.Fatalf("base wrong ChainKey: got %v, want ErrIntegrity", err)
	}
	if _, err := OpenBaseWithChainKey(basePath, nil, scratch, OpenBaseOptions{}); !errors.Is(err, ErrIntegrity) {
		t.Fatalf("base nil ChainKey: got %v, want ErrIntegrity", err)
	}
	if _, err := OpenBaseWithChainKey(basePath, clearedCK, scratch, OpenBaseOptions{}); !errors.Is(err, ErrIntegrity) {
		t.Fatalf("base cleared ChainKey: got %v, want ErrIntegrity", err)
	}
	assertDirEmpty(t, scratch)

	if _, err := OpenSegment(segWire, 4096, wrongCK); !errors.Is(err, ErrIntegrity) {
		t.Fatalf("seg wrong ChainKey: got %v, want ErrIntegrity", err)
	}
	if _, err := OpenSegment(segWire, 4096, nil); !errors.Is(err, ErrIntegrity) {
		t.Fatalf("seg nil ChainKey: got %v, want ErrIntegrity", err)
	}
	if _, err := OpenSegment(segWire, 4096, clearedCK); !errors.Is(err, ErrIntegrity) {
		t.Fatalf("seg cleared ChainKey: got %v, want ErrIntegrity", err)
	}

	// Header vs manifest ChainID mismatch (base and segment).
	baseManBytes, _ := MarshalBaseManifest(makeBaseManifest(otherCID, 4096, 0, root))
	badBaseChain := sealCraftedBase(t, ck, cid, salt, buildPlainFrame(baseManBytes, []byte(`{"a":1}`), compressZstdWithFCS(t, nil), nil))
	if _, err := OpenBaseWithChainKey(badBaseChain, ck, scratch, OpenBaseOptions{}); !errors.Is(err, ErrChainMismatch) {
		t.Fatalf("base chainId mismatch: got %v, want ErrChainMismatch", err)
	}
	assertDirEmpty(t, scratch)

	segManBytes, _ := MarshalSegmentManifest(makeSegManifest(otherCID, 1, prev, 0, 1, 0, state))
	badSegChain := sealCraftedSegment(t, ck, cid, 1, buildPlainFrame(segManBytes, nil, compressZstdWithFCS(t, nil), nil))
	if _, err := OpenSegment(badSegChain, 4096, ck); !errors.Is(err, ErrChainMismatch) {
		t.Fatalf("seg chainId mismatch: got %v, want ErrChainMismatch", err)
	}
	if _, _, _, err := PeekSegmentManifest(badSegChain, ck); !errors.Is(err, ErrChainMismatch) {
		t.Fatalf("peek chainId mismatch: got %v, want ErrChainMismatch", err)
	}

	// Header vs manifest Seq mismatch (segment).
	segManSeq2, _ := MarshalSegmentManifest(makeSegManifest(cid, 2, prev, 0, 1, 0, state))
	badSegSeq := sealCraftedSegment(t, ck, cid, 1, buildPlainFrame(segManSeq2, nil, compressZstdWithFCS(t, nil), nil))
	if _, err := OpenSegment(badSegSeq, 4096, ck); !errors.Is(err, ErrSequenceOrder) {
		t.Fatalf("seg seq mismatch: got %v, want ErrSequenceOrder", err)
	}
	if _, _, _, err := PeekSegmentManifest(badSegSeq, ck); !errors.Is(err, ErrSequenceOrder) {
		t.Fatalf("peek seq mismatch: got %v, want ErrSequenceOrder", err)
	}
}

func TestOpenRefusesTruncationAndExtension(t *testing.T) {
	ck := NewChainKeyFromBytes(seedBytes32("trunc-ext-ck"))
	defer ck.Clear()
	cid := ChainID(seedBytes16("trunc-ext-cid"))
	salt := seedBytes16("trunc-ext-salt")
	prev := Digest(seedBytes32("trunc-ext-prev"))
	state := Digest(seedBytes32("trunc-ext-state"))

	segWire, _, err := SealSegmentBytes([]PageImage{{Pgno: 1, Data: bytes.Repeat([]byte{0x44}, 4096)}}, 4096, nil, makeSegManifest(cid, 1, prev, 1, 1, 1, state), ck)
	if err != nil {
		t.Fatalf("SealSegmentBytes: %v", err)
	}
	for _, n := range []int{0, 10, SegmentHeaderSize - 1, SegmentHeaderSize, SegmentHeaderSize + 15, len(segWire) - gcm.TagSize - 1, len(segWire) - 1} {
		if _, err := OpenSegment(segWire[:n], 4096, ck); err == nil {
			t.Fatalf("segment truncated to %d unexpectedly succeeded", n)
		}
	}
	for _, ext := range [][]byte{{0x00}, {0xff}, make([]byte, 16), make([]byte, 4096)} {
		extended := append(bytes.Clone(segWire), ext...)
		if _, err := OpenSegment(extended, 4096, ck); !errors.Is(err, ErrIntegrity) {
			t.Fatalf("segment extended by %d bytes: got %v, want ErrIntegrity", len(ext), err)
		}
	}

	dbPath, root, _ := makeTestDB(t, 4096, 1)
	basePath := filepath.Join(t.TempDir(), "b.vltrep")
	if _, err := SealBase(basePath, dbPath, []byte(`{"x":1}`), makeBaseManifest(cid, 4096, 1, root), ck, salt, SealBaseOptions{}); err != nil {
		t.Fatalf("SealBase: %v", err)
	}
	baseWire, err := os.ReadFile(basePath)
	if err != nil {
		t.Fatalf("ReadFile: %v", err)
	}
	scratch := t.TempDir()
	tmpFile := filepath.Join(t.TempDir(), "mut-base.vltrep")
	for _, n := range []int{0, 10, BaseHeaderSize - 1, BaseHeaderSize, BaseHeaderSize + 15, len(baseWire) - gcm.TagSize - 1, len(baseWire) - 1} {
		if err := os.WriteFile(tmpFile, baseWire[:n], 0o600); err != nil {
			t.Fatalf("WriteFile: %v", err)
		}
		if _, err := OpenBaseWithChainKey(tmpFile, ck, scratch, OpenBaseOptions{}); err == nil {
			t.Fatalf("base truncated to %d unexpectedly succeeded", n)
		}
		assertDirEmpty(t, scratch)
	}
	for _, ext := range [][]byte{{0x00}, {0xff}, make([]byte, 16), make([]byte, 4096)} {
		extended := append(bytes.Clone(baseWire), ext...)
		if err := os.WriteFile(tmpFile, extended, 0o600); err != nil {
			t.Fatalf("WriteFile: %v", err)
		}
		if _, err := OpenBaseWithChainKey(tmpFile, ck, scratch, OpenBaseOptions{}); !errors.Is(err, ErrIntegrity) {
			t.Fatalf("base extended by %d bytes: got %v, want ErrIntegrity", len(ext), err)
		}
		assertDirEmpty(t, scratch)
	}
	// Trailing byte beyond declared size in openBaseReader.
	hdr, err := ParseHeader(bytes.NewReader(baseWire))
	if err != nil {
		t.Fatalf("ParseHeader: %v", err)
	}
	withExtra := append(bytes.Clone(baseWire[BaseHeaderSize:]), 0x00)
	if _, err := openBaseReader(bytes.NewReader(withExtra), int64(len(baseWire)), hdr, ck, scratch, OpenBaseOptions{}); !errors.Is(err, ErrSize) {
		t.Fatalf("openBaseReader trailing byte: got %v, want ErrSize", err)
	}
	assertDirEmpty(t, scratch)
}

func TestOpenRefusesNonZeroPadding(t *testing.T) {
	ck := NewChainKeyFromBytes(seedBytes32("nonzero-pad-ck"))
	defer ck.Clear()
	cid := ChainID(seedBytes16("nonzero-pad-cid"))
	salt := seedBytes16("nonzero-pad-salt")
	prev := Digest(seedBytes32("nonzero-pad-prev"))
	state := Digest(seedBytes32("nonzero-pad-state"))

	segManBytes, _ := MarshalSegmentManifest(makeSegManifest(cid, 1, prev, 0, 1, 0, state))
	zEmpty := compressZstdWithFCS(t, nil)
	for _, pos := range []int{0, 50, 255} {
		pad := make([]byte, 256)
		pad[pos] = 0x01
		wire := sealCraftedSegment(t, ck, cid, 1, buildPlainFrame(segManBytes, nil, zEmpty, pad))
		if _, err := OpenSegment(wire, 4096, ck); !errors.Is(err, ErrPadding) {
			t.Fatalf("segment non-zero pad at %d: got %v, want ErrPadding", pos, err)
		}
		if _, _, _, err := PeekSegmentManifest(wire, ck); !errors.Is(err, ErrPadding) {
			t.Fatalf("peek non-zero pad at %d: got %v, want ErrPadding", pos, err)
		}
	}

	_, root, _ := makeTestDB(t, 4096, 0)
	baseManBytes, _ := MarshalBaseManifest(makeBaseManifest(cid, 4096, 0, root))
	scratch := t.TempDir()
	for _, pos := range []int{0, 70000, 131071} {
		pad := make([]byte, 131072) // spans > 64 KiB padding-check chunk
		pad[pos] = 0x80
		p := sealCraftedBase(t, ck, cid, salt, buildPlainFrame(baseManBytes, []byte(`{"p":1}`), zEmpty, pad))
		if _, err := OpenBaseWithChainKey(p, ck, scratch, OpenBaseOptions{}); !errors.Is(err, ErrPadding) {
			t.Fatalf("base non-zero pad at %d: got %v, want ErrPadding", pos, err)
		}
		assertDirEmpty(t, scratch)
	}
}

func TestOpenRefusesFrameAndChangedPagesMismatch(t *testing.T) {
	ck := NewChainKeyFromBytes(seedBytes32("mismatch-ck"))
	defer ck.Clear()
	cid := ChainID(seedBytes16("mismatch-cid"))
	salt := seedBytes16("mismatch-salt")
	prev := Digest(seedBytes32("mismatch-prev"))
	state := Digest(seedBytes32("mismatch-state"))

	onePageRec := make([]byte, 4+4096)
	binary.BigEndian.PutUint32(onePageRec[:4], 1)
	twoPageRec := make([]byte, 2*(4+4096))
	binary.BigEndian.PutUint32(twoPageRec[:4], 1)
	binary.BigEndian.PutUint32(twoPageRec[4+4096:8+4096], 2)

	zZero := compressZstdWithFCS(t, nil)
	zOne := compressZstdWithFCS(t, onePageRec)
	zTwo := compressZstdWithFCS(t, twoPageRec)

	cases := []struct {
		name         string
		changedPages int
		zBytes       []byte
	}{
		{"changed2-frame1", 2, zOne},
		{"changed1-frame2", 1, zTwo},
		{"changed1-frame0", 1, zZero},
		{"changed0-frame1", 0, zOne},
		{"concatenated-two-frames", 1, append(bytes.Clone(zOne), zZero...)},
		{"trailing-garbage", 1, append(bytes.Clone(zOne), 0x00)},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			commits := 1
			if tc.changedPages == 0 {
				commits = 0
			}
			manBytes, err := MarshalSegmentManifest(makeSegManifest(cid, 1, prev, commits, 4, tc.changedPages, state))
			if err != nil {
				t.Fatalf("MarshalSegmentManifest: %v", err)
			}
			wire := sealCraftedSegment(t, ck, cid, 1, buildPlainFrame(manBytes, nil, tc.zBytes, nil))
			if _, err := OpenSegment(wire, 4096, ck); !errors.Is(err, ErrCompression) {
				t.Fatalf("%s: got %v, want ErrCompression", tc.name, err)
			}
		})
	}

	// A frame missing FCS (even for 0-byte heartbeat!) must be refused.
	t.Run("missing-fcs-zero-byte-refused", func(t *testing.T) {
		// Magic + FHD(0x04: Checksum only, SingleSegment=0, FCS_Flag=0) +
		// Window_Descriptor(0x00) + empty raw last block + xxHash64("") checksum.
		noFCSZero := []byte{
			0x28, 0xb5, 0x2f, 0xfd,
			0x04, 0x00,
			0x01, 0x00, 0x00,
			0x99, 0xe9, 0xd8, 0x51,
		}
		var h zstd.Header
		if err := h.Decode(noFCSZero); err != nil || h.HasFCS || !h.HasCheckSum {
			t.Fatalf("crafted no-FCS frame invalid: err=%v HasFCS=%v HasCheckSum=%v", err, h.HasFCS, h.HasCheckSum)
		}
		manBytes, _ := MarshalSegmentManifest(makeSegManifest(cid, 1, prev, 0, 4, 0, state))
		wire := sealCraftedSegment(t, ck, cid, 1, buildPlainFrame(manBytes, nil, noFCSZero, nil))
		if _, err := OpenSegment(wire, 4096, ck); !errors.Is(err, ErrCompression) {
			t.Fatalf("missing FCS on empty heartbeat: got %v, want ErrCompression", err)
		}
	})

	// Corrupted zstd frame checksum (valid GCM, valid zstd framing, flipped xxHash64).
	t.Run("corrupt-zstd-checksum", func(t *testing.T) {
		badSum := bytes.Clone(zOne)
		badSum[len(badSum)-1] ^= 0x01
		manBytes, _ := MarshalSegmentManifest(makeSegManifest(cid, 1, prev, 1, 4, 1, state))
		wire := sealCraftedSegment(t, ck, cid, 1, buildPlainFrame(manBytes, nil, badSum, nil))
		if _, err := OpenSegment(wire, 4096, ck); !errors.Is(err, ErrCompression) {
			t.Fatalf("corrupt zstd checksum: got %v, want ErrCompression", err)
		}
	})

	// Base frame/pageCount mismatch refused and scratch cleaned up.
	t.Run("base-pagecount-mismatch", func(t *testing.T) {
		_, root, raw1 := makeTestDB(t, 4096, 1)
		manBytes, _ := MarshalBaseManifest(makeBaseManifest(cid, 4096, 2, root))
		p := sealCraftedBase(t, ck, cid, salt, buildPlainFrame(manBytes, []byte(`{"a":1}`), compressZstdWithFCS(t, raw1), nil))
		scratch := t.TempDir()
		if _, err := OpenBaseWithChainKey(p, ck, scratch, OpenBaseOptions{}); !errors.Is(err, ErrCompression) {
			t.Fatalf("base pageCount mismatch: got %v, want ErrCompression", err)
		}
		assertDirEmpty(t, scratch)
	})
}

func TestOpenRefusesOversizeBeforeAllocation(t *testing.T) {
	ck := NewChainKeyFromBytes(seedBytes32("oversize-ck"))
	defer ck.Clear()
	cid := ChainID(seedBytes16("oversize-cid"))
	prev := Digest(seedBytes32("oversize-prev"))
	state := Digest(seedBytes32("oversize-state"))

	measureAlloc := func(fn func()) uint64 {
		runtime.GC()
		var before, after runtime.MemStats
		runtime.ReadMemStats(&before)
		fn()
		runtime.ReadMemStats(&after)
		if after.TotalAlloc < before.TotalAlloc {
			return 0
		}
		return after.TotalAlloc - before.TotalAlloc
	}

	// 1. Tiny ciphertext declaring manifestLen = 0xffffffff (> MaxManifestBytes).
	t.Run("manifestLen-over-max", func(t *testing.T) {
		plain := make([]byte, 64)
		binary.BigEndian.PutUint32(plain[0:4], 0xffffffff)
		wire := sealCraftedSegment(t, ck, cid, 1, plain)
		var gotErr error
		alloc := measureAlloc(func() { _, gotErr = OpenSegment(wire, 4096, ck) })
		if !errors.Is(gotErr, ErrManifest) {
			t.Fatalf("got %v, want ErrManifest", gotErr)
		}
		if alloc > 256<<10 {
			t.Fatalf("allocated %d bytes before refusing oversize manifestLen", alloc)
		}
	})

	// 2. Tiny ciphertext declaring manifestLen = MaxManifestBytes (1 MiB) inside 64 bytes.
	t.Run("manifestLen-exceeds-plaintext", func(t *testing.T) {
		plain := make([]byte, 64)
		binary.BigEndian.PutUint32(plain[0:4], MaxManifestBytes)
		wire := sealCraftedSegment(t, ck, cid, 1, plain)
		var gotErr error
		alloc := measureAlloc(func() { _, gotErr = OpenSegment(wire, 4096, ck) })
		if !errors.Is(gotErr, ErrSize) {
			t.Fatalf("got %v, want ErrSize", gotErr)
		}
		if alloc > 256<<10 {
			t.Fatalf("allocated %d bytes (should not allocate 1 MiB manifest)", alloc)
		}
	})

	// 3. Tiny ciphertext declaring configLen = 16 MiB inside 256 bytes.
	t.Run("configLen-exceeds-plaintext", func(t *testing.T) {
		manBytes, _ := MarshalSegmentManifest(makeSegManifest(cid, 1, prev, 0, 1, 0, state))
		plain := make([]byte, 4+len(manBytes)+4+8+16)
		binary.BigEndian.PutUint32(plain[0:4], uint32(len(manBytes)))
		copy(plain[4:], manBytes)
		binary.BigEndian.PutUint32(plain[4+len(manBytes):8+len(manBytes)], MaxConfigurationBytes)
		wire := sealCraftedSegment(t, ck, cid, 1, plain)
		var gotErr error
		alloc := measureAlloc(func() { _, gotErr = OpenSegment(wire, 4096, ck) })
		if !errors.Is(gotErr, ErrSize) {
			t.Fatalf("got %v, want ErrSize", gotErr)
		}
		if alloc > 256<<10 {
			t.Fatalf("allocated %d bytes (should not allocate 16 MiB config)", alloc)
		}
	})

	// 4. Tiny ciphertext declaring zstdLen = 1 << 50.
	t.Run("zstdLen-huge", func(t *testing.T) {
		manBytes, _ := MarshalSegmentManifest(makeSegManifest(cid, 1, prev, 0, 1, 0, state))
		plain := encodePlainPrefix(manBytes, nil, 1<<50)
		wire := sealCraftedSegment(t, ck, cid, 1, plain)
		var gotErr error
		alloc := measureAlloc(func() { _, gotErr = OpenSegment(wire, 4096, ck) })
		if !errors.Is(gotErr, ErrSize) {
			t.Fatalf("got %v, want ErrSize", gotErr)
		}
		if alloc > 256<<10 {
			t.Fatalf("allocated %d bytes before refusing huge zstdLen", alloc)
		}
	})

	// 5. ChangedPages * (4+pageSize) exceeds MaxSegmentRawBytes (128 MiB), including
	// MaxChangedPages at 4096 (508 GiB, overflowing 32-bit int if unchecked).
	for _, tc := range []struct {
		name         string
		pageSize     int
		pageCount    uint32
		changedPages int
	}{
		{"64k-pages-137MiB", 65536, 3000, 2100},
		{"4k-pages-MaxChangedPages", 4096, uint32(MaxChangedPages), MaxChangedPages},
	} {
		t.Run(tc.name, func(t *testing.T) {
			manBytes, err := MarshalSegmentManifest(makeSegManifest(cid, 1, prev, 1, tc.pageCount, tc.changedPages, state))
			if err != nil {
				t.Fatalf("MarshalSegmentManifest: %v", err)
			}
			wire := sealCraftedSegment(t, ck, cid, 1, buildPlainFrame(manBytes, nil, compressZstdWithFCS(t, nil), nil))
			var gotErr error
			alloc := measureAlloc(func() { _, gotErr = OpenSegment(wire, tc.pageSize, ck) })
			if !errors.Is(gotErr, ErrSize) {
				t.Fatalf("%s: got %v, want ErrSize", tc.name, gotErr)
			}
			if alloc > 256<<10 {
				t.Fatalf("%s: allocated %d bytes before refusing oversize changedPages", tc.name, alloc)
			}
		})
	}

	// 6. Within 128 MiB cap (41 MiB declared) but tiny zstd frame declares FCS=0:
	// checkFrame must refuse BEFORE allocating 41 MiB!
	t.Run("declared-41MiB-rejected-by-checkFrame-before-alloc", func(t *testing.T) {
		manBytes, _ := MarshalSegmentManifest(makeSegManifest(cid, 1, prev, 1, 10000, 10000, state))
		wire := sealCraftedSegment(t, ck, cid, 1, buildPlainFrame(manBytes, nil, compressZstdWithFCS(t, nil), nil))
		var gotErr error
		alloc := measureAlloc(func() { _, gotErr = OpenSegment(wire, 4096, ck) })
		if !errors.Is(gotErr, ErrCompression) {
			t.Fatalf("got %v, want ErrCompression", gotErr)
		}
		if alloc > 512<<10 {
			t.Fatalf("allocated %d bytes (should reject via checkFrame before 41 MiB alloc)", alloc)
		}
	})

	// 7. Wire segment > MaxSegmentObjectBytes refused before any allocation.
	t.Run("segment-over-MaxSegmentObjectBytes", func(t *testing.T) {
		if ^uint(0)>>63 == 0 {
			t.Skip("skipping 160 MiB slice header test on 32-bit")
		}
		huge := make([]byte, MaxSegmentObjectBytes+1)
		var gotErr error
		alloc := measureAlloc(func() { _, gotErr = OpenSegment(huge, 4096, ck) })
		if !errors.Is(gotErr, ErrSize) {
			t.Fatalf("got %v, want ErrSize", gotErr)
		}
		if alloc > 64<<10 {
			t.Fatalf("allocated %d bytes before refusing oversize segment wire object", alloc)
		}
	})

	// 8. Sparse base file > MaxObjectBytes refused before reading or creating scratch.
	t.Run("base-over-MaxObjectBytes-sparse", func(t *testing.T) {
		p := filepath.Join(t.TempDir(), "huge.vltrep")
		f, err := os.OpenFile(p, os.O_CREATE|os.O_RDWR, 0o600)
		if err != nil {
			t.Fatalf("create sparse: %v", err)
		}
		if err := f.Truncate(MaxObjectBytes + 1); err != nil {
			f.Close()
			t.Skipf("filesystem does not support sparse >64 GiB truncate: %v", err)
		}
		f.Close()
		scratch := t.TempDir()
		var gotErr error
		alloc := measureAlloc(func() { _, gotErr = OpenBaseWithChainKey(p, ck, scratch, OpenBaseOptions{}) })
		if !errors.Is(gotErr, ErrSize) {
			t.Fatalf("got %v, want ErrSize", gotErr)
		}
		if alloc > 256<<10 {
			t.Fatalf("allocated %d bytes on oversize base", alloc)
		}
		assertDirEmpty(t, scratch)
	})
}

func TestOpenRefusesZstdBombs(t *testing.T) {
	ck := NewChainKeyFromBytes(seedBytes32("bomb-ck"))
	defer ck.Clear()
	cid := ChainID(seedBytes16("bomb-cid"))
	salt := seedBytes16("bomb-salt")
	prev := Digest(seedBytes32("bomb-prev"))
	state := Digest(seedBytes32("bomb-state"))

	// Tiny compressed frame (~100 bytes) expanding to 2 MiB of zeros.
	bombFrame := compressZstdWithFCS(t, make([]byte, 2<<20))
	if len(bombFrame) > 1024 {
		t.Fatalf("expected tiny zstd bomb frame, got %d bytes", len(bombFrame))
	}

	t.Run("segment-bomb-fcs-mismatch", func(t *testing.T) {
		manBytes, _ := MarshalSegmentManifest(makeSegManifest(cid, 1, prev, 1, 2, 1, state))
		wire := sealCraftedSegment(t, ck, cid, 1, buildPlainFrame(manBytes, nil, bombFrame, nil))
		runtime.GC()
		var before, after runtime.MemStats
		runtime.ReadMemStats(&before)
		_, err := OpenSegment(wire, 4096, ck)
		runtime.ReadMemStats(&after)
		if !errors.Is(err, ErrCompression) {
			t.Fatalf("segment zstd bomb: got %v, want ErrCompression", err)
		}
		if after.TotalAlloc > before.TotalAlloc && after.TotalAlloc-before.TotalAlloc > 512<<10 {
			t.Fatalf("segment zstd bomb allocated %d bytes", after.TotalAlloc-before.TotalAlloc)
		}
	})

	t.Run("segment-bomb-forged-fcs-rle", func(t *testing.T) {
		// Forged zstd frame with explicit 64 KiB window (fitting the 8192-byte RLE
		// block), valid xxHash64 checksum of 8192 zero bytes, and declared
		// FrameContentSize = 4100 (matching changedPages=1 at 4096). FHD = 0x44 (2-byte
		// FCS, SingleSegment=0, Checksum=1), Window = 0x30 (64 KiB), 2-byte FCS =
		// 4100-256 = 3844 (0x04, 0x0f), last RLE block of 8192 zero bytes.
		real8192 := compressZstdWithFCS(t, make([]byte, 8192))
		checksum8192 := real8192[len(real8192)-4:]
		forgedRLE := append([]byte{
			0x28, 0xb5, 0x2f, 0xfd,
			0x44, 0x30, 0x04, 0x0f,
			0x03, 0x00, 0x01, 0x00,
		}, checksum8192...)
		var h zstd.Header
		if err := h.Decode(forgedRLE); err != nil || !h.HasFCS || h.FrameContentSize != 4100 || !h.HasCheckSum || h.WindowSize != 64<<10 {
			t.Fatalf("forged RLE header decode failed: err=%v h=%+v", err, h)
		}
		// CheckFrame itself must reject the forged RLE frame before decompression.
		if err := checkFrame(bytes.NewReader(forgedRLE), int64(len(forgedRLE)), 4100, nil); !errors.Is(err, ErrCompression) {
			t.Fatalf("checkFrame(forgedRLE): got %v, want ErrCompression", err)
		}
		manBytes, _ := MarshalSegmentManifest(makeSegManifest(cid, 1, prev, 1, 2, 1, state))
		wire := sealCraftedSegment(t, ck, cid, 1, buildPlainFrame(manBytes, nil, forgedRLE, nil))
		if _, err := OpenSegment(wire, 4096, ck); !errors.Is(err, ErrCompression) {
			t.Fatalf("forged-FCS RLE bomb: got %v, want ErrCompression", err)
		}
	})

	t.Run("segment-bomb-forged-fcs-compressed-block", func(t *testing.T) {
		// Compress 17,600 bytes of structured repeating pattern into a real
		// kind=2 compressed block (~100 bytes), then patch its 2-byte FCS header
		// to 4100. checkFrame itself accepts the header and block layout, and
		// bounded decompression in OpenSegment rejects it with ErrCompression.
		raw := bytes.Repeat([]byte("varlatch-zstd-compressed-block-bomb-pattern!"), 400)
		frame := compressZstdWithFCS(t, raw)
		var h zstd.Header
		if err := h.Decode(frame); err != nil || !h.HasFCS || h.HeaderSize < 7 {
			t.Fatalf("unexpected zstd frame header: err=%v h=%+v", err, h)
		}
		binary.LittleEndian.PutUint16(frame[h.HeaderSize-2:h.HeaderSize], uint16(4100-256))
		if err := h.Decode(frame); err != nil || !h.HasFCS || h.FrameContentSize != 4100 {
			t.Fatalf("patched compressed-block header decode failed: err=%v h=%+v", err, h)
		}
		// Verify checkFrame accepts this compressed-block frame so OpenSegment's
		// failure is proven to come from bounded decompression, not checkFrame.
		if err := checkFrame(bytes.NewReader(frame), int64(len(frame)), 4100, nil); err != nil {
			t.Fatalf("checkFrame(forged compressed block): got %v, want nil", err)
		}
		manBytes, _ := MarshalSegmentManifest(makeSegManifest(cid, 1, prev, 1, 2, 1, state))
		wire := sealCraftedSegment(t, ck, cid, 1, buildPlainFrame(manBytes, nil, frame, nil))
		if _, err := OpenSegment(wire, 4096, ck); !errors.Is(err, ErrCompression) {
			t.Fatalf("forged-FCS compressed-block bomb: got %v, want ErrCompression", err)
		}
	})

	t.Run("segment-bomb-oversize-window", func(t *testing.T) {
		// Frame declaring a 16 MiB window (> maxZstdWindow = 8 MiB).
		// Window_Descriptor: Exponent=14 -> 1<<(10+14) = 16 MiB -> 14<<3 = 0x70.
		bigWin := []byte{
			0x28, 0xb5, 0x2f, 0xfd,
			0x44, 0x70, 0x04, 0x0f, // Checksum=1, 2-byte FCS=4100, Window=16MiB
			0x01, 0x00, 0x00,
			0x00, 0x00, 0x00, 0x00,
		}
		var h zstd.Header
		if err := h.Decode(bigWin); err != nil || h.WindowSize <= maxZstdWindow {
			t.Fatalf("oversize-window header unexpected: err=%v win=%d", err, h.WindowSize)
		}
		manBytes, _ := MarshalSegmentManifest(makeSegManifest(cid, 1, prev, 1, 2, 1, state))
		wire := sealCraftedSegment(t, ck, cid, 1, buildPlainFrame(manBytes, nil, bigWin, nil))
		if _, err := OpenSegment(wire, 4096, ck); !errors.Is(err, ErrCompression) {
			t.Fatalf("oversize window bomb: got %v, want ErrCompression", err)
		}
	})

	t.Run("base-bomb-cleans-temp-files", func(t *testing.T) {
		_, root, _ := makeTestDB(t, 4096, 1)
		manBytes, _ := MarshalBaseManifest(makeBaseManifest(cid, 4096, 1, root))
		p := sealCraftedBase(t, ck, cid, salt, buildPlainFrame(manBytes, []byte(`{"b":1}`), bombFrame, nil))
		scratch := t.TempDir()
		if _, err := OpenBaseWithChainKey(p, ck, scratch, OpenBaseOptions{}); !errors.Is(err, ErrCompression) {
			t.Fatalf("base zstd bomb: got %v, want ErrCompression", err)
		}
		assertDirEmpty(t, scratch)
	})
}

func TestOpenBaseTempCleanupOnCallbacksAndConfigErrors(t *testing.T) {
	ck := NewChainKeyFromBytes(seedBytes32("cleanup-ck"))
	defer ck.Clear()
	cid := ChainID(seedBytes16("cleanup-cid"))
	salt := seedBytes16("cleanup-salt")
	dbPath, root, _ := makeTestDB(t, 4096, 2)
	objPath := filepath.Join(t.TempDir(), "b.vltrep")
	if _, err := SealBase(objPath, dbPath, []byte(`{"ok":true}`), makeBaseManifest(cid, 4096, 2, root), ck, salt, SealBaseOptions{}); err != nil {
		t.Fatalf("SealBase: %v", err)
	}

	errStop := errors.New("caller stop")
	scratch := t.TempDir()

	// Tampered base must fail GCM Verify before BeforeExtract ever runs, and clean scratch.
	wire, err := os.ReadFile(objPath)
	if err != nil {
		t.Fatalf("ReadFile: %v", err)
	}
	wire[len(wire)-1] ^= 0x01
	tampered := filepath.Join(t.TempDir(), "tampered.vltrep")
	if err := os.WriteFile(tampered, wire, 0o600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	beforeCalled := false
	if _, err := OpenBaseWithChainKey(tampered, ck, scratch, OpenBaseOptions{
		BeforeExtract: func(int64) error {
			beforeCalled = true
			return nil
		},
	}); !errors.Is(err, ErrIntegrity) {
		t.Fatalf("tampered base: got %v, want ErrIntegrity", err)
	}
	if beforeCalled {
		t.Fatalf("BeforeExtract was called on an unauthenticated base")
	}
	assertDirEmpty(t, scratch)

	// Abort via BeforeExtract.
	if _, err := OpenBaseWithChainKey(objPath, ck, scratch, OpenBaseOptions{
		BeforeExtract: func(int64) error { return errStop },
	}); !errors.Is(err, errStop) {
		t.Fatalf("BeforeExtract abort: got %v, want %v", err, errStop)
	}
	assertDirEmpty(t, scratch)

	// Select Pace faults by phase (inspecting scratch for authenticated.pack vs pages.db),
	// exercising decrypt error, post-pages.db error, and post-pages.db panic.
	hasFileInOpenDir := func(name string) bool {
		entries, _ := os.ReadDir(scratch)
		for _, e := range entries {
			if strings.HasPrefix(e.Name(), openScratchPrefix) {
				if _, serr := os.Stat(filepath.Join(scratch, e.Name(), name)); serr == nil {
					return true
				}
			}
		}
		return false
	}

	// Phase 1: abort during decrypt (authenticated.pack exists, pages.db does not).
	sawDecryptPhase := false
	_, err = OpenBaseWithChainKey(objPath, ck, scratch, OpenBaseOptions{
		Pace: func(int64) error {
			if hasFileInOpenDir("authenticated.pack") && !hasFileInOpenDir("pages.db") {
				sawDecryptPhase = true
				return errStop
			}
			return nil
		},
	})
	if !errors.Is(err, errStop) || !sawDecryptPhase {
		t.Fatalf("decrypt-phase Pace abort: err=%v sawDecryptPhase=%v", err, sawDecryptPhase)
	}
	assertDirEmpty(t, scratch)

	// Phase 2: abort with error AFTER pages.db exists.
	sawPagesErr := false
	_, err = OpenBaseWithChainKey(objPath, ck, scratch, OpenBaseOptions{
		Pace: func(int64) error {
			if hasFileInOpenDir("pages.db") {
				sawPagesErr = true
				return errStop
			}
			return nil
		},
	})
	if !errors.Is(err, errStop) || !sawPagesErr {
		t.Fatalf("extract-phase Pace abort: err=%v sawPagesErr=%v", err, sawPagesErr)
	}
	assertDirEmpty(t, scratch)

	// Phase 3: panic AFTER pages.db exists must still clean up scratch via defer.
	sawPagesPanic := false
	var recovered any
	func() {
		defer func() { recovered = recover() }()
		_, _ = OpenBaseWithChainKey(objPath, ck, scratch, OpenBaseOptions{
			Pace: func(int64) error {
				if hasFileInOpenDir("pages.db") {
					sawPagesPanic = true
					panic("boom after pages.db created")
				}
				return nil
			},
		})
	}()
	if !sawPagesPanic || recovered == nil {
		t.Fatalf("extract-phase panic: sawPagesPanic=%v recovered=%v", sawPagesPanic, recovered)
	}
	assertDirEmpty(t, scratch)

	// Base with configLen == 0 refused and cleaned up.
	manBytes, _ := MarshalBaseManifest(makeBaseManifest(cid, 4096, 0, root))
	noCfg := sealCraftedBase(t, ck, cid, salt, buildPlainFrame(manBytes, nil, compressZstdWithFCS(t, nil), nil))
	if _, err := OpenBaseWithChainKey(noCfg, ck, scratch, OpenBaseOptions{}); !errors.Is(err, ErrManifest) {
		t.Fatalf("base configLen=0: got %v, want ErrManifest", err)
	}
	assertDirEmpty(t, scratch)

	// Base with invalid config JSON refused and cleaned up.
	badCfg := sealCraftedBase(t, ck, cid, salt, buildPlainFrame(manBytes, []byte("{bad"), compressZstdWithFCS(t, nil), nil))
	if _, err := OpenBaseWithChainKey(badCfg, ck, scratch, OpenBaseOptions{}); !errors.Is(err, ErrManifest) {
		t.Fatalf("base bad config JSON: got %v, want ErrManifest", err)
	}
	assertDirEmpty(t, scratch)
}

func TestOpenSegmentRefusesBadPageRecords(t *testing.T) {
	ck := NewChainKeyFromBytes(seedBytes32("badrec-ck"))
	defer ck.Clear()
	cid := ChainID(seedBytes16("badrec-cid"))
	prev := Digest(seedBytes32("badrec-prev"))
	state := Digest(seedBytes32("badrec-state"))

	makeRecs := func(pgnos ...uint32) []byte {
		out := make([]byte, 0, len(pgnos)*(4+4096))
		for _, pg := range pgnos {
			out = binary.BigEndian.AppendUint32(out, pg)
			out = append(out, make([]byte, 4096)...)
		}
		return out
	}

	cases := []struct {
		name      string
		pageCount uint32
		pgnos     []uint32
	}{
		{"pgno-zero", 4, []uint32{0}},
		{"pgno-gt-pageCount", 4, []uint32{5}},
		{"duplicate-pgno", 4, []uint32{2, 2}},
		{"unsorted-pgno", 4, []uint32{3, 1}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			manBytes, _ := MarshalSegmentManifest(makeSegManifest(cid, 1, prev, 1, tc.pageCount, len(tc.pgnos), state))
			wire := sealCraftedSegment(t, ck, cid, 1, buildPlainFrame(manBytes, nil, compressZstdWithFCS(t, makeRecs(tc.pgnos...)), nil))
			if _, err := OpenSegment(wire, 4096, ck); !errors.Is(err, ErrInvalidPageRecord) {
				t.Fatalf("%s: got %v, want ErrInvalidPageRecord", tc.name, err)
			}
		})
	}
}

// RemoveStaleTemps removes abandoned .vltrep-open-* directories recursively,
// leaves unrelated files and directories intact, and unlinks matching symlinks
// without touching their target outside the scratch directory.
func TestRemoveStaleTempsOpenDirsAndSymlink(t *testing.T) {
	scratch := t.TempDir()
	outside := t.TempDir()
	precious := filepath.Join(outside, "precious.txt")
	if err := os.WriteFile(precious, []byte("keep-outside"), 0o600); err != nil {
		t.Fatal(err)
	}

	abandoned := filepath.Join(scratch, openScratchPrefix+"x")
	if err := os.MkdirAll(abandoned, 0o700); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"authenticated.pack", "pages.db"} {
		if err := os.WriteFile(filepath.Join(abandoned, name), []byte("stale"), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	keepDir := filepath.Join(scratch, "unrelated-dir")
	if err := os.MkdirAll(keepDir, 0o700); err != nil {
		t.Fatal(err)
	}
	keepDirFile := filepath.Join(keepDir, "note.txt")
	if err := os.WriteFile(keepDirFile, []byte("keep-dir"), 0o600); err != nil {
		t.Fatal(err)
	}
	keepFile := filepath.Join(scratch, "unrelated.txt")
	if err := os.WriteFile(keepFile, []byte("keep-file"), 0o600); err != nil {
		t.Fatal(err)
	}

	symPath := filepath.Join(scratch, openScratchPrefix+"y")
	if err := os.Symlink(outside, symPath); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}

	if err := RemoveStaleTemps(scratch); err != nil {
		t.Fatalf("RemoveStaleTemps: %v", err)
	}
	if _, err := os.Lstat(abandoned); !os.IsNotExist(err) {
		t.Errorf("abandoned open dir still exists: %v", err)
	}
	if _, err := os.Lstat(symPath); !os.IsNotExist(err) {
		t.Errorf("matching symlink still exists: %v", err)
	}
	if b, err := os.ReadFile(precious); err != nil || string(b) != "keep-outside" {
		t.Errorf("symlink target was disturbed: err=%v data=%q", err, b)
	}
	if b, err := os.ReadFile(keepDirFile); err != nil || string(b) != "keep-dir" {
		t.Errorf("unrelated dir was disturbed: err=%v data=%q", err, b)
	}
	if b, err := os.ReadFile(keepFile); err != nil || string(b) != "keep-file" {
		t.Errorf("unrelated file was disturbed: err=%v data=%q", err, b)
	}
}

// Pack unlink errors propagate and clean up scratch; a failed OpenedBase.Close
// keeps the directory on the handle so a retry succeeds.
func TestOpenBasePackUnlinkErrorAndCloseRetry(t *testing.T) {
	ck := NewChainKeyFromBytes(seedBytes32("s2-open-ck"))
	defer ck.Clear()
	cid := ChainID(seedBytes16("s2-open-cid"))
	salt := seedBytes16("s2-open-salt")
	dbPath, root, _ := makeTestDB(t, 4096, 1)
	objPath := filepath.Join(t.TempDir(), "b.vltrep")
	if _, err := SealBase(objPath, dbPath, []byte(`{"ok":true}`), makeBaseManifest(cid, 4096, 1, root), ck, salt, SealBaseOptions{}); err != nil {
		t.Fatalf("SealBase: %v", err)
	}

	t.Run("pack-unlink-error-propagates-and-cleans-scratch", func(t *testing.T) {
		origRemovePack := removePack
		t.Cleanup(func() { removePack = origRemovePack })
		errUnlink := errors.New("injected pack unlink error")
		removePack = func(string) error { return errUnlink }

		scratch := t.TempDir()
		if _, err := OpenBaseWithChainKey(objPath, ck, scratch, OpenBaseOptions{}); !errors.Is(err, errUnlink) {
			t.Fatalf("got err=%v, want %v", err, errUnlink)
		}
		assertDirEmpty(t, scratch)
	})

	t.Run("close-failure-retains-dir-for-retry", func(t *testing.T) {
		origRemoveAll := removeAll
		t.Cleanup(func() { removeAll = origRemoveAll })

		scratch := t.TempDir()
		ob, err := OpenBaseWithChainKey(objPath, ck, scratch, OpenBaseOptions{})
		if err != nil {
			t.Fatalf("OpenBaseWithChainKey: %v", err)
		}
		pagesPath := ob.PagesPath()
		errBusy := errors.New("injected busy dir")
		removeAll = func(string) error { return errBusy }

		if err := ob.Close(); !errors.Is(err, errBusy) {
			t.Fatalf("first Close got %v, want %v", err, errBusy)
		}
		if ob.PagesPath() != pagesPath {
			t.Fatalf("failed Close cleared PagesPath: got %q, want %q", ob.PagesPath(), pagesPath)
		}
		if _, err := os.Stat(pagesPath); err != nil {
			t.Fatalf("pages.db should still exist before retry: %v", err)
		}

		removeAll = origRemoveAll
		if err := ob.Close(); err != nil {
			t.Fatalf("retry Close failed: %v", err)
		}
		if ob.PagesPath() != "" {
			t.Fatalf("successful Close left PagesPath=%q", ob.PagesPath())
		}
		assertDirEmpty(t, scratch)
	})
}

type zeroReadTailReader struct {
	body      *bytes.Reader
	zeroReads int
	trailing  []byte
	endless   bool
}

func (z *zeroReadTailReader) Read(p []byte) (int, error) {
	if z.body.Len() > 0 {
		return z.body.Read(p)
	}
	if z.endless {
		return 0, nil
	}
	if z.zeroReads > 0 {
		z.zeroReads--
		return 0, nil
	}
	if len(z.trailing) > 0 {
		n := copy(p, z.trailing)
		z.trailing = z.trailing[n:]
		return n, nil
	}
	return 0, io.EOF
}

// After the GCM tag, (0, nil) reads must be retried until definitive io.EOF so
// appended bytes behind a zero-length read are refused.
func TestOpenBaseRequireEOFZeroReadBeforeTrailingBytes(t *testing.T) {
	ck := NewChainKeyFromBytes(seedBytes32("s3-eof-ck"))
	defer ck.Clear()
	cid := ChainID(seedBytes16("s3-eof-cid"))
	salt := seedBytes16("s3-eof-salt")
	dbPath, root, _ := makeTestDB(t, 4096, 1)
	objPath := filepath.Join(t.TempDir(), "b.vltrep")
	if _, err := SealBase(objPath, dbPath, []byte(`{"ok":true}`), makeBaseManifest(cid, 4096, 1, root), ck, salt, SealBaseOptions{}); err != nil {
		t.Fatalf("SealBase: %v", err)
	}
	wire, err := os.ReadFile(objPath)
	if err != nil {
		t.Fatal(err)
	}
	hdr, err := ParseHeader(bytes.NewReader(wire))
	if err != nil {
		t.Fatal(err)
	}
	body := wire[BaseHeaderSize:]

	t.Run("zero-read-then-appended-byte-refused", func(t *testing.T) {
		scratch := t.TempDir()
		r := &zeroReadTailReader{body: bytes.NewReader(body), zeroReads: 2, trailing: []byte{0x00}}
		if _, err := openBaseReader(r, int64(len(wire)), hdr, ck, scratch, OpenBaseOptions{}); !errors.Is(err, ErrSize) {
			t.Fatalf("got %v, want ErrSize", err)
		}
		assertDirEmpty(t, scratch)
	})

	t.Run("zero-read-then-clean-eof-accepted", func(t *testing.T) {
		scratch := t.TempDir()
		r := &zeroReadTailReader{body: bytes.NewReader(body), zeroReads: 2}
		ob, err := openBaseReader(r, int64(len(wire)), hdr, ck, scratch, OpenBaseOptions{})
		if err != nil {
			t.Fatalf("got %v, want nil", err)
		}
		_ = ob.Close()
		assertDirEmpty(t, scratch)
	})

	t.Run("endless-zero-reads-refused", func(t *testing.T) {
		scratch := t.TempDir()
		r := &zeroReadTailReader{body: bytes.NewReader(body), endless: true}
		if _, err := openBaseReader(r, int64(len(wire)), hdr, ck, scratch, OpenBaseOptions{}); !errors.Is(err, ErrSize) {
			t.Fatalf("got %v, want ErrSize", err)
		}
		assertDirEmpty(t, scratch)
	})
}

// Negative wire sizes (including math.MinInt64) and sizes below the minimum
// header + prefix + tag size are refused before subtracting overhead.
func TestOpenBaseNegativeAndMinInt64SizeRefused(t *testing.T) {
	ck := NewChainKeyFromBytes(seedBytes32("s4-size-ck"))
	defer ck.Clear()
	cid := ChainID(seedBytes16("s4-size-cid"))
	hdr := Header{
		Kind:       KindBase,
		ChainID:    cid,
		Seq:        0,
		ChainSalt:  seedBytes16("s4-chain-salt"),
		ObjectSalt: seedBytes32("s4-obj-salt"),
		Nonce:      seedBytes12("s4-nonce"),
		Raw:        encodeBaseHeader(cid, seedBytes16("s4-chain-salt"), seedBytes32("s4-obj-salt"), seedBytes12("s4-nonce")),
	}
	scratch := t.TempDir()
	for _, size := range []int64{math.MinInt64, math.MinInt64 + 109, -1, 0, minBaseObjectSize - 1} {
		if _, err := openBaseReader(bytes.NewReader(nil), size, hdr, ck, scratch, OpenBaseOptions{}); !errors.Is(err, ErrSize) {
			t.Fatalf("openBaseReader(size=%d): got %v, want ErrSize", size, err)
		}
		assertDirEmpty(t, scratch)
	}
}

// Seal and Open apply the same database-size ceiling (pageCount * pageSize
// <= MaxPlaintextBytes): a segment at the ceiling round-trips, and one page
// past it is refused by Seal, so Seal never publishes what Open refuses.
func TestSegmentDatabaseSizeCeilingSealOpen(t *testing.T) {
	ck := NewChainKeyFromBytes(seedBytes32("open-seg-ceiling-ck"))
	defer ck.Clear()
	cid := ChainID(seedBytes16("open-seg-ceiling-cid"))
	prev := Digest(seedBytes32("open-seg-ceiling-prev"))
	state := Digest(seedBytes32("open-seg-ceiling-state"))
	const pageSize = 4096
	ceiling := uint32(int64(MaxPlaintextBytes) / pageSize)
	for _, tc := range []struct {
		name      string
		pageCount uint32
		wantErr   bool
	}{{"at ceiling", ceiling, false}, {"one page past", ceiling + 1, true}} {
		t.Run(tc.name, func(t *testing.T) {
			pages := []PageImage{
				{Pgno: tc.pageCount - 1, Data: bytes.Repeat([]byte{0x11}, pageSize)},
				{Pgno: tc.pageCount, Data: bytes.Repeat([]byte{0x22}, pageSize)},
			}
			man := makeSegManifest(cid, 1, prev, 1, tc.pageCount, 2, state)
			wire, _, err := SealSegmentBytes(pages, pageSize, nil, man, ck)
			if tc.wantErr {
				if !errors.Is(err, ErrSize) {
					t.Fatalf("SealSegmentBytes err = %v, want ErrSize", err)
				}
				return
			}
			if err != nil {
				t.Fatalf("SealSegmentBytes: %v", err)
			}
			if _, err := OpenSegment(wire, pageSize, ck); err != nil {
				t.Fatalf("OpenSegment at the ceiling: %v", err)
			}
		})
	}
}
