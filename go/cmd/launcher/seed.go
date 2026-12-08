// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"

	"github.com/sigstore/sigstore-go/pkg/root"

	"github.com/varlatch/varlatch/go/lib/release"
)

const (
	maxSumsBytes        = 1 << 20 // 1 MiB
	maxBundleBytes      = 1 << 20 // 1 MiB
	maxManifestBytes    = 1 << 20 // 1 MiB
	maxTrustedRootBytes = 4 << 20 // 4 MiB
	maxRecordBytes      = 1 << 20 // 1 MiB
)

type verifiedSeed struct {
	file              *os.File
	varlatchdFile     *os.File
	varlatchFile      *os.File
	version           string
	signed            bool
	manifest          release.Manifest
	manifestBytes     []byte
	minimumLauncher   string
	totalBytes        int64
	binaries          RecordedBinaries
	sumsRole          release.SumsRole
	sumsBytes         []byte
	sumsSHA256        string
	bundleBytes       []byte
	bundleSHA256      string
	trustedRootBytes  []byte
	trustedRootSHA256 string
}

func (v *verifiedSeed) Close() {
	if v == nil {
		return
	}
	seen := map[*os.File]bool{}
	for _, f := range []*os.File{v.file, v.varlatchdFile, v.varlatchFile} {
		if f != nil && !seen[f] {
			seen[f] = true
			_ = f.Close()
		}
	}
	v.file = nil
	v.varlatchdFile = nil
	v.varlatchFile = nil
}

func sha256Hex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func hashAndCheckFile(f *os.File, sums release.Sums, entry string) (string, error) {
	want, ok := sums[entry]
	if !ok {
		return "", fmt.Errorf("%s: %w", entry, release.ErrNotListed)
	}
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", fmt.Errorf("reading %s: %w", entry, err)
	}
	got := h.Sum(nil)
	if !bytes.Equal(got, want[:]) {
		return "", fmt.Errorf("%w: %s", release.ErrMismatch, entry)
	}
	return hex.EncodeToString(got), nil
}

// hasUnsignedMarker reports whether dir contains a regular UNSIGNED file.
// A symlink or non-regular file at that path is refused.
func hasUnsignedMarker(dir string) (bool, error) {
	markerPath := filepath.Join(dir, "UNSIGNED")
	fi, err := os.Lstat(markerPath)
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("checking %s: %w", markerPath, err)
	}
	if !fi.Mode().IsRegular() {
		return false, fmt.Errorf("%s must be a regular file", markerPath)
	}
	return true, nil
}

func readRegularFileBounded(path string, maxBytes int64) ([]byte, error) {
	f, err := openRegularNoFollow(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil {
		return nil, fmt.Errorf("reading %s: %w", path, err)
	}
	if int64(len(data)) > maxBytes {
		return nil, fmt.Errorf("%s exceeds %d bytes", path, maxBytes)
	}
	return data, nil
}

// verifySeed verifies SEED-SHA256SUMS (offline against the baked Sigstore
// trusted root unless the UNSIGNED marker is present) and SHA-256 checks
// every seed file (release.json, varlatchd, varlatch) before returning the
// open verified descriptor of targetBinary ("varlatchd", "varlatch", or ""
// when only metadata/hashes are needed).
func verifySeed(paths Paths, targetBinary string) (*verifiedSeed, error) {
	if targetBinary != "" && targetBinary != "varlatchd" && targetBinary != "varlatch" {
		return nil, fmt.Errorf("unknown seed binary %q", targetBinary)
	}

	sumsPath := filepath.Join(paths.SeedDir, "SEED-SHA256SUMS")
	sumsBytes, err := readRegularFileBounded(sumsPath, maxSumsBytes)
	if err != nil {
		return nil, fmt.Errorf("reading seed manifest: %w", err)
	}

	seedVersion, parsedSums, err := release.ParseSeedSums(sumsBytes)
	if err != nil {
		return nil, fmt.Errorf("parsing seed manifest: %w", err)
	}

	unsigned, err := hasUnsignedMarker(paths.SeedDir)
	if err != nil {
		return nil, err
	}

	var (
		sums             release.Sums
		bundleBytes      []byte
		trustedRootBytes []byte
	)
	bundlePath := filepath.Join(paths.SeedDir, "SEED-SHA256SUMS.sigstore.json")
	if unsigned {
		// An image carrying both UNSIGNED and a signature bundle is inconsistent:
		// refuse to start rather than silently ignoring the signature.
		if _, berr := os.Lstat(bundlePath); berr == nil {
			return nil, fmt.Errorf("inconsistent seed: both UNSIGNED marker and %s are present", bundlePath)
		} else if !errors.Is(berr, fs.ErrNotExist) {
			return nil, fmt.Errorf("checking %s: %w", bundlePath, berr)
		}
		sums = parsedSums
	} else {
		bundleBytes, err = readRegularFileBounded(bundlePath, maxBundleBytes)
		if err != nil {
			return nil, fmt.Errorf("missing or unreadable signature bundle %s (no UNSIGNED marker): %w", bundlePath, err)
		}
		trustedRootBytes, err = readRegularFileBounded(paths.TrustedRoot, maxTrustedRootBytes)
		if err != nil {
			return nil, fmt.Errorf("missing or unreadable Sigstore trusted root %s: %w", paths.TrustedRoot, err)
		}
		tr, err := root.NewTrustedRootFromJSON(trustedRootBytes)
		if err != nil {
			return nil, fmt.Errorf("parsing Sigstore trusted root %s: %w", paths.TrustedRoot, err)
		}
		v, err := release.NewVerifier(tr)
		if err != nil {
			return nil, fmt.Errorf("initializing verifier: %w", err)
		}
		sums, err = v.VerifySumsWithRole(release.RoleSeed, seedVersion, sumsBytes, bundleBytes)
		if err != nil {
			return nil, fmt.Errorf("verifying seed signature: %w", err)
		}
	}

	// Verify release.json hash and confirm its version matches SEED-SHA256SUMS.
	manifestPath := filepath.Join(paths.SeedDir, release.ManifestAsset)
	manifestBytes, err := readRegularFileBounded(manifestPath, maxManifestBytes)
	if err != nil {
		return nil, fmt.Errorf("reading seed %s: %w", release.ManifestAsset, err)
	}
	if err := sums.Check(release.SeedEntryPrefix+release.ManifestAsset, bytes.NewReader(manifestBytes)); err != nil {
		return nil, fmt.Errorf("seed %s: %w", release.ManifestAsset, err)
	}
	manifest, err := release.ParseManifest(manifestBytes)
	if err != nil {
		return nil, fmt.Errorf("parsing seed %s: %w", release.ManifestAsset, err)
	}
	if manifest.Version != seedVersion {
		return nil, fmt.Errorf("seed %s declares version %s, but SEED-SHA256SUMS declares %s", release.ManifestAsset, manifest.Version, seedVersion)
	}

	// Hash-check every seed binary before executing any of them. Keep only
	// targetBinary's open verified descriptor.
	var (
		targetFile *os.File
		bins       = RecordedBinaries{ReleaseJSON: sha256Hex(manifestBytes)}
	)
	closeTarget := func() {
		if targetFile != nil {
			_ = targetFile.Close()
			targetFile = nil
		}
	}
	for _, bin := range []string{"varlatchd", "varlatch"} {
		binPath := filepath.Join(paths.SeedDir, bin)
		f, err := openRegularNoFollow(binPath)
		if err != nil {
			closeTarget()
			return nil, fmt.Errorf("opening seed %s: %w", bin, err)
		}
		entry := fmt.Sprintf("%s%s-%s-linux-%s", release.SeedEntryPrefix, bin, seedVersion, paths.Arch)
		digest, err := hashAndCheckFile(f, sums, entry)
		if err != nil {
			_ = f.Close()
			closeTarget()
			return nil, fmt.Errorf("seed %s (%s): %w", bin, entry, err)
		}
		if bin == "varlatchd" {
			bins.Varlatchd = digest
		} else {
			bins.Varlatch = digest
		}
		if bin == targetBinary {
			if _, err := f.Seek(0, io.SeekStart); err != nil {
				_ = f.Close()
				closeTarget()
				return nil, fmt.Errorf("rewinding seed %s: %w", bin, err)
			}
			targetFile = f
		} else {
			_ = f.Close()
		}
	}

	out := &verifiedSeed{
		file:             targetFile,
		version:          seedVersion,
		signed:           !unsigned,
		manifest:         manifest,
		minimumLauncher:  derefString(manifest.MinimumLauncher),
		binaries:         bins,
		sumsRole:         release.RoleSeed,
		sumsBytes:        sumsBytes,
		sumsSHA256:       sha256Hex(sumsBytes),
		bundleBytes:      bundleBytes,
		trustedRootBytes: trustedRootBytes,
	}
	if len(bundleBytes) > 0 {
		out.bundleSHA256 = sha256Hex(bundleBytes)
	}
	if len(trustedRootBytes) > 0 {
		out.trustedRootSHA256 = sha256Hex(trustedRootBytes)
	}
	return out, nil
}

func derefString(p *string) string {
	if p == nil {
		return ""
	}
	return *p
}
