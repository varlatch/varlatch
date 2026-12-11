// SPDX-License-Identifier: Apache-2.0

//go:build genvectors

package replica

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const genOutEnvVar = "VLTREP_GEN_OUT"

func sealCraftedVecSegment(t *testing.T, ck *ChainKey, hdrChain ChainID, hdrSeq uint64, label string, plain []byte) []byte {
	t.Helper()
	objSalt := vecSeed32(label + "-salt")
	nonce := vecSeed12(label + "-nonce")
	hdr := encodeSegmentHeader(hdrChain, hdrSeq, objSalt, nonce)
	objKey, err := DeriveObjectKey(ck, KindSegment, hdrChain, hdrSeq, objSalt)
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
	return aead.Seal(hdr, nonce[:], plain, hdr)
}

// resolveGenOutDir checks that generation requires an existing, empty output
// directory that does not resolve inside the immutable testdata/vectors/v1 tree.
func resolveGenOutDir(raw string) (string, error) {
	if strings.TrimSpace(raw) == "" {
		return "", fmt.Errorf("%s is unset; specify an existing empty output directory", genOutEnvVar)
	}
	absOut, err := filepath.Abs(raw)
	if err != nil {
		return "", err
	}
	fi, err := os.Stat(absOut)
	if err != nil {
		return "", fmt.Errorf("output directory %q unavailable: %w", raw, err)
	}
	if !fi.IsDir() {
		return "", fmt.Errorf("output path %q is not a directory", raw)
	}
	realOut, err := filepath.EvalSymlinks(absOut)
	if err != nil {
		return "", err
	}
	absV1, err := filepath.Abs(filepath.Join("testdata", "vectors", "v1"))
	if err != nil {
		return "", err
	}
	realV1 := absV1
	if evalV1, serr := filepath.EvalSymlinks(absV1); serr == nil {
		realV1 = evalV1
	}
	if rel, err := filepath.Rel(realV1, realOut); err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return "", fmt.Errorf("refusing to write inside immutable %s", absV1)
	}
	entries, err := os.ReadDir(realOut)
	if err != nil {
		return "", err
	}
	if len(entries) != 0 {
		return "", fmt.Errorf("output directory %q is not empty (%d entries)", raw, len(entries))
	}
	return realOut, nil
}

func TestResolveGenOutDirRejectsInvalidTargets(t *testing.T) {
	if _, err := resolveGenOutDir(""); err == nil {
		t.Fatal("expected error for empty path")
	}
	if _, err := resolveGenOutDir(filepath.Join(t.TempDir(), "does-not-exist")); err == nil {
		t.Fatal("expected error for missing directory")
	}
	nonEmpty := t.TempDir()
	if err := os.WriteFile(filepath.Join(nonEmpty, "keep"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := resolveGenOutDir(nonEmpty); err == nil {
		t.Fatal("expected error for non-empty directory")
	}
	if _, err := resolveGenOutDir(filepath.Join("testdata", "vectors", "v1")); err == nil {
		t.Fatal("expected error for testdata/vectors/v1")
	}
	if _, err := resolveGenOutDir(filepath.Join("testdata", "vectors", "v1", "negative")); err == nil {
		t.Fatal("expected error for subdirectory inside testdata/vectors/v1")
	}
	sym := filepath.Join(t.TempDir(), "link-to-v1")
	absV1, _ := filepath.Abs(filepath.Join("testdata", "vectors", "v1"))
	if err := os.Symlink(absV1, sym); err == nil {
		if _, err := resolveGenOutDir(sym); err == nil {
			t.Fatal("expected error for symlink resolving to testdata/vectors/v1")
		}
	}
	fresh := t.TempDir()
	if got, err := resolveGenOutDir(fresh); err != nil || got == "" {
		t.Fatalf("expected fresh empty dir to pass: (%q, %v)", got, err)
	}
}

// TestGenerateVLTREP01Vectors generates a fresh VLTREP01 candidate vector set
// into the empty directory named by VLTREP_GEN_OUT. It never writes inside
// testdata/vectors/v1. This test is strictly serial (process-wide randRead).
func TestGenerateVLTREP01Vectors(t *testing.T) {
	outDir, err := resolveGenOutDir(os.Getenv(genOutEnvVar))
	if err != nil {
		t.Fatalf("invalid %s: %v", genOutEnvVar, err)
	}

	b := buildPositiveVectors(t, nil)
	defer b.clearKeys()

	// Build negative vectors in memory before writing anything to outDir.
	flipped := bytes.Clone(b.segs[0].wire)
	flipped[SegmentHeaderSize+16] ^= 0x01

	wkHdr := encodeBaseHeader(b.chainID, b.chainSalt, vecSeed32("neg-wk-salt"), vecSeed12("neg-wk-nonce"))
	wkWire := append(wkHdr, make([]byte, 64)...)

	wcMan := *b.segs[1].segMan
	wcMan.ChainID = b.emptyBase.baseMan.ChainID
	wcManBytes, err := MarshalSegmentManifest(wcMan)
	if err != nil {
		t.Fatal(err)
	}
	wcPlain := append(encodePlainPrefix(wcManBytes, nil, uint64(len(emptyZstdFrame))), emptyZstdFrame...)
	wcWire := sealCraftedVecSegment(t, b.chainCK, b.chainID, 2, "neg-wrong-chain", wcPlain)

	trWire := bytes.Clone(b.segs[0].wire[:80])

	nzManBytes, err := MarshalSegmentManifest(*b.segs[1].segMan)
	if err != nil {
		t.Fatal(err)
	}
	nzPad := make([]byte, 32)
	nzPad[31] = 0x01
	nzPlain := append(encodePlainPrefix(nzManBytes, nil, uint64(len(emptyZstdFrame))), emptyZstdFrame...)
	nzPlain = append(nzPlain, nzPad...)
	nzWire := sealCraftedVecSegment(t, b.chainCK, b.chainID, 2, "neg-nonzero-pad", nzPlain)

	type pendingFile struct {
		rel  string
		data []byte
	}
	files := []pendingFile{
		{b.base.relPath, b.base.wire},
		{b.segs[0].relPath, b.segs[0].wire},
		{b.segs[1].relPath, b.segs[1].wire},
		{b.segs[2].relPath, b.segs[2].wire},
		{b.emptyBase.relPath, b.emptyBase.wire},
		{b.passSeg.relPath, b.passSeg.wire},
		{"negative/flipped-bit.vltrep", flipped},
		{"negative/wrong-kind.vltrep", wkWire},
		{"negative/wrong-chain.vltrep", wcWire},
		{"negative/truncated.vltrep", trWire},
		{"negative/nonzero-padding.vltrep", nzWire},
	}

	toFixtureBase := func(m BaseManifest) fixtureBaseManifest {
		var fid *string
		if m.FailedChainID != nil {
			s := m.FailedChainID.String()
			fid = &s
		}
		return fixtureBaseManifest{
			InstallationID: m.InstallationID, ChainID: m.ChainID.String(), HostTime: m.HostTime,
			Release:  fixtureRelease{Version: m.Release.Version, APIMajor: m.Release.APIMajor, DatabaseSchema: m.Release.DatabaseSchema},
			PageSize: m.PageSize, PageCount: m.PageCount, RequiredKeyVersions: m.RequiredKeyVersions,
			AuditPosition: fixtureAuditPos{EventOrder: m.AuditPosition.EventOrder, EventID: m.AuditPosition.EventID},
			StateDigest:   m.StateDigest.String(), FailedChainID: fid,
		}
	}
	toFixtureSeg := func(m SegmentManifest) fixtureSegManifest {
		return fixtureSegManifest{
			InstallationID: m.InstallationID, ChainID: m.ChainID.String(), Seq: m.Seq,
			PrevSHA256: m.PrevSHA256.String(), HostTime: m.HostTime, Commits: m.Commits,
			PageCount: m.PageCount, ChangedPages: m.ChangedPages, RequiredKeyVersions: m.RequiredKeyVersions,
			AuditPosition: fixtureAuditPos{EventOrder: m.AuditPosition.EventOrder, EventID: m.AuditPosition.EventID},
			StateDigest:   m.StateDigest.String(),
		}
	}
	pageDigests := func(ps []PageImage) []vectorPageMeta {
		out := make([]vectorPageMeta, len(ps))
		for i, p := range ps {
			out[i] = vectorPageMeta{Pgno: p.Pgno, SHA256: Digest(sha256.Sum256(p.Data)).String()}
		}
		return out
	}
	negMeta := func(name, rel, wantErr string, data []byte) vectorNegMeta {
		return vectorNegMeta{Name: name, Path: rel, Bytes: int64(len(data)), SHA256: Digest(sha256.Sum256(data)).String(), Op: "segment", WantErr: wantErr}
	}

	meta := vectorSet{
		Version:      1,
		KeyBEKSeed:   vecBEKSeedLabel,
		Passphrase:   vecPassphraseText,
		RawChainSeed: vecRawChainLabel,
		ChainBEK: vectorChainMeta{
			ChainID:   b.chainID.String(),
			ChainSalt: hex.EncodeToString(b.chainSalt[:]),
			PageSize:  b.pageSize,
			Base: vectorBaseMeta{
				Path: b.base.relPath, Bytes: int64(len(b.base.wire)), SHA256: b.base.sha.String(),
				PagesSHA256: Digest(sha256.Sum256(b.base.rawPayload)).String(),
				RestoreID:   RestoreID(b.chainID, 0), ConfigJSON: string(b.base.configJSON),
				Manifest: toFixtureBase(*b.base.baseMan),
			},
			Segments: []vectorSegMeta{
				{Path: b.segs[0].relPath, Bytes: int64(len(b.segs[0].wire)), SHA256: b.segs[0].sha.String(), RestoreID: RestoreID(b.chainID, 1), Pages: pageDigests(b.segs[0].pages), Manifest: toFixtureSeg(*b.segs[0].segMan)},
				{Path: b.segs[1].relPath, Bytes: int64(len(b.segs[1].wire)), SHA256: b.segs[1].sha.String(), RestoreID: RestoreID(b.chainID, 2), Manifest: toFixtureSeg(*b.segs[1].segMan)},
				{Path: b.segs[2].relPath, Bytes: int64(len(b.segs[2].wire)), SHA256: b.segs[2].sha.String(), RestoreID: RestoreID(b.chainID, 3), ConfigJSON: string(b.segs[2].configJSON), Pages: pageDigests(b.segs[2].pages), Manifest: toFixtureSeg(*b.segs[2].segMan)},
			},
		},
		EmptyBase: vectorBaseMeta{
			Path: b.emptyBase.relPath, Bytes: int64(len(b.emptyBase.wire)), SHA256: b.emptyBase.sha.String(),
			PagesSHA256: Digest(sha256.Sum256(nil)).String(),
			RestoreID:   RestoreID(b.emptyBase.baseMan.ChainID, 0), ConfigJSON: string(b.emptyBase.configJSON),
			Manifest: toFixtureBase(*b.emptyBase.baseMan),
		},
		PassphraseSeg: vectorPassSegMeta{
			ChainSalt: hex.EncodeToString(b.passSalt[:]),
			PageSize:  b.pageSize,
			Segment:   vectorSegMeta{Path: b.passSeg.relPath, Bytes: int64(len(b.passSeg.wire)), SHA256: b.passSeg.sha.String(), RestoreID: RestoreID(b.passSeg.segMan.ChainID, 1), Pages: pageDigests(b.passSeg.pages), Manifest: toFixtureSeg(*b.passSeg.segMan)},
		},
		Negatives: []vectorNegMeta{
			negMeta("flipped-bit", "negative/flipped-bit.vltrep", "ErrIntegrity", flipped),
			negMeta("wrong-kind", "negative/wrong-kind.vltrep", "ErrFormat", wkWire),
			negMeta("wrong-chain", "negative/wrong-chain.vltrep", "ErrChainMismatch", wcWire),
			negMeta("truncated", "negative/truncated.vltrep", "ErrSize", trWire),
			negMeta("nonzero-padding", "negative/nonzero-padding.vltrep", "ErrPadding", nzWire),
		},
	}
	jbytes, err := json.MarshalIndent(meta, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	files = append(files, pendingFile{"vectors.json", append(jbytes, '\n')})

	// All sizes and assertions passed; write outputs atomically to fresh outDir.
	for _, f := range files {
		dst := filepath.Join(outDir, f.rel)
		if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(dst, f.data, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	fmt.Printf("Generated VLTREP01 candidate vectors in %s\n", outDir)
}
