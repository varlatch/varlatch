// SPDX-License-Identifier: Apache-2.0

package release

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"strings"
)

// Sums maps an asset's file name to its SHA-256, as SHA256SUMS lists it.
type Sums map[string][sha256.Size]byte

// SumsRole distinguishes the release's final SHA256SUMS from the container
// image's SEED-SHA256SUMS (ADR-0076 Decision 1). Both are signed by the
// release workflow's identity, so the role is part of the signed bytes and
// a verifier refuses the wrong one.
type SumsRole string

const (
	// RoleRelease is a release's final SHA256SUMS (no header, plain asset names).
	RoleRelease SumsRole = "release"
	// RoleSeed is a container image's SEED-SHA256SUMS (first line
	// "# varlatch seed manifest <version>", entries named "seed/<file>").
	RoleSeed SumsRole = "seed"

	// SeedManifestHeaderPrefix starts line 1 of every SEED-SHA256SUMS.
	SeedManifestHeaderPrefix = "# varlatch seed manifest "
	// SeedEntryPrefix prefixes every file name in SEED-SHA256SUMS.
	SeedEntryPrefix = "seed/"
)

var (
	// ErrNotListed means SHA256SUMS has no line for the asset.
	ErrNotListed = errors.New("release: the asset is not listed in SHA256SUMS")
	// ErrMismatch means the asset's content is not what SHA256SUMS lists:
	// changed, or cut off.
	ErrMismatch = errors.New("release: the asset does not match SHA256SUMS")
	// ErrWrongRole means a seed manifest was presented where a release
	// SHA256SUMS was expected, or the reverse.
	ErrWrongRole = errors.New("release: checksum manifest has the wrong role")
)

// ParseSums reads SHA256SUMS in the format sha256sum writes: one line per
// file, 64 hex digits, a space, then a space (text) or '*' (binary), then
// the name. Names are plain file names; a line that is not well formed, or
// a name listed twice, is an error. A seed manifest is refused with
// ErrWrongRole.
func ParseSums(data []byte) (Sums, error) {
	sums := Sums{}
	sc := bufio.NewScanner(bytes.NewReader(data))
	for n := 1; sc.Scan(); n++ {
		line := strings.TrimSuffix(sc.Text(), "\r")
		if n == 1 && strings.HasPrefix(line, SeedManifestHeaderPrefix) {
			return nil, fmt.Errorf("%w: got a seed manifest, want release SHA256SUMS", ErrWrongRole)
		}
		if line == "" {
			continue
		}
		digest, name, err := parseSumLine("SHA256SUMS", n, line)
		if err != nil {
			return nil, err
		}
		if strings.ContainsAny(name, "/\\\x00") || name == "." || name == ".." {
			return nil, fmt.Errorf("release: SHA256SUMS line %d names a path, not a file", n)
		}
		if _, dup := sums[name]; dup {
			return nil, fmt.Errorf("release: SHA256SUMS lists %s twice", name)
		}
		sums[name] = digest
	}
	if err := sc.Err(); err != nil {
		return nil, fmt.Errorf("release: reading SHA256SUMS: %w", err)
	}
	if len(sums) == 0 {
		return nil, errors.New("release: SHA256SUMS lists nothing")
	}
	return sums, nil
}

// ParseSeedSums reads SEED-SHA256SUMS (ADR-0076 Decision 1): line 1 must be
// "# varlatch seed manifest <version>" with a valid release version, and
// every non-empty following line must list "seed/<file>" where <file> is a
// plain file name. A release SHA256SUMS (missing the header) is refused
// with ErrWrongRole. Returned keys keep the "seed/" prefix.
func ParseSeedSums(data []byte) (string, Sums, error) {
	sums := Sums{}
	sc := bufio.NewScanner(bytes.NewReader(data))
	if !sc.Scan() {
		if err := sc.Err(); err != nil {
			return "", nil, fmt.Errorf("release: reading SEED-SHA256SUMS: %w", err)
		}
		return "", nil, errors.New("release: SEED-SHA256SUMS is empty")
	}
	first := strings.TrimSuffix(sc.Text(), "\r")
	if !strings.HasPrefix(first, SeedManifestHeaderPrefix) {
		return "", nil, fmt.Errorf("%w: SEED-SHA256SUMS line 1 must start with %q", ErrWrongRole, SeedManifestHeaderPrefix)
	}
	version := strings.TrimPrefix(first, SeedManifestHeaderPrefix)
	if !IsVersion(version) {
		return "", nil, fmt.Errorf("release: SEED-SHA256SUMS line 1 has invalid version %q: %w", version, ErrVersion)
	}
	for n := 2; sc.Scan(); n++ {
		line := strings.TrimSuffix(sc.Text(), "\r")
		if line == "" {
			continue
		}
		digest, name, err := parseSumLine("SEED-SHA256SUMS", n, line)
		if err != nil {
			return "", nil, err
		}
		if !strings.HasPrefix(name, SeedEntryPrefix) {
			return "", nil, fmt.Errorf("release: SEED-SHA256SUMS line %d entry %q must start with %q", n, name, SeedEntryPrefix)
		}
		file := strings.TrimPrefix(name, SeedEntryPrefix)
		if file == "" || strings.ContainsAny(file, "/\\\x00") || file == "." || file == ".." {
			return "", nil, fmt.Errorf("release: SEED-SHA256SUMS line %d names %q, not seed/<file>", n, name)
		}
		if _, dup := sums[name]; dup {
			return "", nil, fmt.Errorf("release: SEED-SHA256SUMS lists %s twice", name)
		}
		sums[name] = digest
	}
	if err := sc.Err(); err != nil {
		return "", nil, fmt.Errorf("release: reading SEED-SHA256SUMS: %w", err)
	}
	if len(sums) == 0 {
		return "", nil, errors.New("release: SEED-SHA256SUMS lists nothing")
	}
	return version, sums, nil
}

// ParseSumsWithRole parses data as role. For RoleSeed, if expectedVersion
// is non-empty, the header version must equal expectedVersion.
func ParseSumsWithRole(role SumsRole, expectedVersion string, data []byte) (Sums, error) {
	switch role {
	case RoleRelease:
		return ParseSums(data)
	case RoleSeed:
		ver, sums, err := ParseSeedSums(data)
		if err != nil {
			return nil, err
		}
		if expectedVersion != "" && ver != expectedVersion {
			return nil, fmt.Errorf("release: SEED-SHA256SUMS declares version %s, want %s", ver, expectedVersion)
		}
		return sums, nil
	default:
		return nil, fmt.Errorf("release: unknown checksum manifest role %q", role)
	}
}

func parseSumLine(what string, n int, line string) ([sha256.Size]byte, string, error) {
	var zero [sha256.Size]byte
	if len(line) < 67 || line[64] != ' ' || (line[65] != ' ' && line[65] != '*') {
		return zero, "", fmt.Errorf("release: %s line %d is not \"<sha256>  <name>\"", what, n)
	}
	digest, err := hex.DecodeString(line[:64])
	if err != nil {
		return zero, "", fmt.Errorf("release: %s line %d has no SHA-256", what, n)
	}
	return [sha256.Size]byte(digest), line[66:], nil
}

// Check reads an asset to the end and compares it with its line. A cut-off
// download fails as a mismatch.
func (s Sums) Check(name string, r io.Reader) error {
	want, ok := s[name]
	if !ok {
		return ErrNotListed
	}
	h := sha256.New()
	if _, err := io.Copy(h, r); err != nil {
		return fmt.Errorf("release: reading %s: %w", name, err)
	}
	if subtle.ConstantTimeCompare(h.Sum(nil), want[:]) != 1 {
		return fmt.Errorf("%w: %s", ErrMismatch, name)
	}
	return nil
}
