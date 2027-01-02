// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/sigstore/sigstore-go/pkg/root"
	"github.com/sigstore/sigstore-go/pkg/tuf"
	"github.com/theupdateframework/go-tuf/v2/metadata"

	"github.com/varlatch/varlatch/go/lib/launcherchan"
	"github.com/varlatch/varlatch/go/lib/release"
	"github.com/varlatch/varlatch/go/lib/upgraderequest"
)

const (
	trustStateFormat = 1
	trustDirName     = "trust"
	trustStateFile   = "state.json"
	maxTrustStateLen = 16 << 20 // 16 MiB

	// envDevTUFRootFile is honored ONLY on UNSIGNED development images so
	// real-image tests can anchor offline TUF updates against a runtime-built
	// test TUF root without baking test keys into the image. Signed images
	// ignore this variable unconditionally.
	envDevTUFRootFile = "VARLATCH_DEV_TUF_ROOT_FILE"
)

// TrustState is the launcher's single-file atomic TUF trust state stored at
// <runtimeDir>/trust/state.json (ADR-0076 Decision 10). Storing all verified
// TUF metadata and the verified trusted_root.json target in one atomic file
// (temp, fsync, rename, fsync dir) guarantees a crash never leaves a half-
// updated trust directory.
type TrustState struct {
	Format             int    `json:"format"`
	RepositoryURL      string `json:"repositoryUrl"`
	RootVersion        int    `json:"rootVersion"`
	RootExpiresAt      string `json:"rootExpiresAt"`
	TimestampVersion   int    `json:"timestampVersion"`
	TimestampExpiresAt string `json:"timestampExpiresAt"`
	SnapshotVersion    int    `json:"snapshotVersion"`
	TargetsVersion     int    `json:"targetsVersion"`
	RootJSON           []byte `json:"rootJson"`
	TimestampJSON      []byte `json:"timestampJson"`
	SnapshotJSON       []byte `json:"snapshotJson"`
	TargetsJSON        []byte `json:"targetsJson"`
	TrustedRootJSON    []byte `json:"trustedRootJson"`
	TrustedRootSHA256  string `json:"trustedRootSha256"`
	UpdatedAt          string `json:"updatedAt"`
}

// TrustUpdateRecord persists the most recent TUF trust update outcome
// (accepted or refused) inside record.json so varlatchd can audit it once
// connected over the private channel.
type TrustUpdateRecord struct {
	ID                string `json:"id"`
	OperationID       string `json:"operationId,omitempty"`
	RequestID         string `json:"requestId,omitempty"`
	Outcome           string `json:"outcome"` // "accepted" | "refused"
	OldVersion        int    `json:"oldVersion"`
	NewVersion        int    `json:"newVersion,omitempty"`
	ExpiresAt         string `json:"expiresAt,omitempty"`
	TrustedRootSHA256 string `json:"trustedRootSha256,omitempty"`
	Reason            string `json:"reason,omitempty"`
	At                string `json:"at"`
}

func summarizeTrustUpdate(r *TrustUpdateRecord) *launcherchan.TrustUpdateSummary {
	if r == nil {
		return nil
	}
	return &launcherchan.TrustUpdateSummary{
		ID:                r.ID,
		OperationID:       r.OperationID,
		RequestID:         r.RequestID,
		Outcome:           r.Outcome,
		OldVersion:        r.OldVersion,
		NewVersion:        r.NewVersion,
		ExpiresAt:         r.ExpiresAt,
		TrustedRootSHA256: r.TrustedRootSHA256,
		Reason:            r.Reason,
		At:                r.At,
	}
}

func generateTrustUpdateID() string {
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		return fmt.Sprintf("tu_%d", time.Now().UTC().UnixNano())
	}
	return "tu_" + hex.EncodeToString(b[:])
}

func isTempTrustEntry(name string) bool {
	return strings.HasPrefix(name, ".state.tmp-") || strings.HasPrefix(name, ".work-")
}

// loadStoredTrust inspects <runtimeDir>/trust/.
// Returns:
//   - (state, nil, false, nil) when trust/state.json is present and valid.
//   - (nil, legacyTrustedRoot, false, nil) when legacy trust/trusted_root.json is present (L3a compat).
//   - (nil, nil, true, nil) ONLY when trust/ is absent or contains no non-temp files (empty).
//   - (nil, nil, false, err) when trust/ is corrupt, a symlink, unreadable, or has unexpected files.
//
// Once trust/ has accepted anything, callers MUST NEVER fall back to the built-in root.
func loadStoredTrust(runtimeDir string) (state *TrustState, legacyRoot []byte, empty bool, err error) {
	if runtimeDir == "" {
		return nil, nil, true, nil
	}
	trustDir := filepath.Join(runtimeDir, trustDirName)
	fi, lerr := os.Lstat(trustDir)
	if errors.Is(lerr, fs.ErrNotExist) {
		return nil, nil, true, nil
	}
	if lerr != nil {
		return nil, nil, false, fmt.Errorf("inspecting %s: %w", trustDir, lerr)
	}
	if fi.Mode()&os.ModeSymlink != 0 || !fi.IsDir() {
		return nil, nil, false, fmt.Errorf("runtime trust path %s must be a directory, not a symlink or file", trustDir)
	}

	entries, err := os.ReadDir(trustDir)
	if err != nil {
		return nil, nil, false, fmt.Errorf("reading %s: %w", trustDir, err)
	}

	var hasState, hasLegacy bool
	var unexpected []string
	for _, e := range entries {
		name := e.Name()
		if isTempTrustEntry(name) {
			continue
		}
		switch name {
		case trustStateFile:
			hasState = true
		case "trusted_root.json":
			hasLegacy = true
		default:
			unexpected = append(unexpected, name)
		}
	}
	if !hasState && !hasLegacy {
		if len(unexpected) > 0 {
			return nil, nil, false, fmt.Errorf("runtime trust directory %s is non-empty without %s (unexpected entries: %s); refusing to fall back to built-in root",
				trustDir, trustStateFile, strings.Join(unexpected, ", "))
		}
		return nil, nil, true, nil
	}
	if hasState {
		st, err := readTrustStateFile(filepath.Join(trustDir, trustStateFile))
		if err != nil {
			return nil, nil, false, fmt.Errorf("unusable TUF trust state in %s (refusing to fall back to built-in root): %w", trustDir, err)
		}
		return st, nil, false, nil
	}

	trPath := filepath.Join(trustDir, "trusted_root.json")
	tfi, terr := os.Lstat(trPath)
	if terr != nil {
		return nil, nil, false, fmt.Errorf("inspecting %s: %w", trPath, terr)
	}
	if tfi.Mode()&os.ModeSymlink != 0 || !tfi.Mode().IsRegular() {
		return nil, nil, false, fmt.Errorf("runtime trust root %s must be a regular file", trPath)
	}
	raw, err := readRegularFileBounded(trPath, maxTrustedRootBytes)
	if err != nil {
		return nil, nil, false, fmt.Errorf("reading %s: %w", trPath, err)
	}
	return nil, raw, false, nil
}

func readTrustStateFile(path string) (*TrustState, error) {
	fi, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if fi.Mode()&os.ModeSymlink != 0 || !fi.Mode().IsRegular() {
		return nil, fmt.Errorf("%s must be a regular file", path)
	}
	raw, err := readRegularFileBounded(path, maxTrustStateLen)
	if err != nil {
		return nil, err
	}
	var st TrustState
	dec := json.NewDecoder(strings.NewReader(string(raw)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&st); err != nil {
		return nil, fmt.Errorf("parsing %s: %w", path, err)
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return nil, fmt.Errorf("trailing data in %s", path)
	}
	if err := validateTrustState(&st); err != nil {
		return nil, err
	}
	return &st, nil
}

func validateTrustState(st *TrustState) error {
	if st == nil {
		return errors.New("trust state is nil")
	}
	if st.Format != trustStateFormat {
		return fmt.Errorf("unsupported trust state format %d", st.Format)
	}
	if st.RootVersion < 1 || st.TimestampVersion < 1 || st.SnapshotVersion < 1 || st.TargetsVersion < 1 {
		return fmt.Errorf("invalid trust metadata versions (root=%d ts=%d snap=%d targets=%d)",
			st.RootVersion, st.TimestampVersion, st.SnapshotVersion, st.TargetsVersion)
	}
	if _, err := time.Parse(time.RFC3339, st.RootExpiresAt); err != nil {
		return fmt.Errorf("invalid rootExpiresAt %q: %w", st.RootExpiresAt, err)
	}
	if _, err := time.Parse(time.RFC3339, st.TimestampExpiresAt); err != nil {
		return fmt.Errorf("invalid timestampExpiresAt %q: %w", st.TimestampExpiresAt, err)
	}
	if len(st.RootJSON) == 0 || len(st.TimestampJSON) == 0 || len(st.SnapshotJSON) == 0 || len(st.TargetsJSON) == 0 || len(st.TrustedRootJSON) == 0 {
		return errors.New("incomplete trust state metadata")
	}
	if !isHexSHA256(st.TrustedRootSHA256) || sha256Hex(st.TrustedRootJSON) != st.TrustedRootSHA256 {
		return errors.New("trustedRootSha256 mismatch in trust state")
	}
	if _, err := root.NewTrustedRootFromJSON(st.TrustedRootJSON); err != nil {
		return fmt.Errorf("invalid trustedRootJson in trust state: %w", err)
	}
	return nil
}

func trustStateExpiry(st *TrustState) (time.Time, error) {
	rootExp, err := time.Parse(time.RFC3339, st.RootExpiresAt)
	if err != nil {
		return time.Time{}, err
	}
	tsExp, err := time.Parse(time.RFC3339, st.TimestampExpiresAt)
	if err != nil {
		return time.Time{}, err
	}
	if tsExp.Before(rootExp) {
		return tsExp.UTC(), nil
	}
	return rootExp.UTC(), nil
}

func checkTrustStateFresh(st *TrustState, now time.Time) error {
	now = now.UTC()
	rootExp, err := time.Parse(time.RFC3339, st.RootExpiresAt)
	if err != nil {
		return fmt.Errorf("invalid TUF root expiry %q: %w", st.RootExpiresAt, err)
	}
	if !rootExp.After(now) {
		return fmt.Errorf("TUF root v%d expired at %s; stage a fresh TUF update or update the container image", st.RootVersion, st.RootExpiresAt)
	}
	tsExp, err := time.Parse(time.RFC3339, st.TimestampExpiresAt)
	if err != nil {
		return fmt.Errorf("invalid TUF timestamp expiry %q: %w", st.TimestampExpiresAt, err)
	}
	if !tsExp.After(now) {
		return fmt.Errorf("TUF timestamp metadata (root v%d) expired at %s; stage a fresh TUF update or update the container image", st.RootVersion, st.TimestampExpiresAt)
	}
	return nil
}

func writeTrustStateAtomic(runtimeDir string, st *TrustState, crashFn func(string) error) error {
	if err := validateTrustState(st); err != nil {
		return err
	}
	trustDir := filepath.Join(runtimeDir, trustDirName)
	if err := os.MkdirAll(trustDir, 0o755); err != nil {
		return fmt.Errorf("creating trust directory %s: %w", trustDir, err)
	}
	if err := ensureNotSymlinkMode(trustDir, true, 0o755); err != nil {
		return fmt.Errorf("validating trust directory %s: %w", trustDir, err)
	}

	raw, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return fmt.Errorf("marshaling trust state: %w", err)
	}
	raw = append(raw, '\n')

	var randBuf [8]byte
	_, _ = rand.Read(randBuf[:])
	tmpPath := filepath.Join(trustDir, ".state.tmp-"+hex.EncodeToString(randBuf[:]))
	finalPath := filepath.Join(trustDir, trustStateFile)

	f, err := os.OpenFile(tmpPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o444)
	if err != nil {
		return fmt.Errorf("creating temp trust state %s: %w", tmpPath, err)
	}
	cleanup := func() { _ = os.Remove(tmpPath) }
	if _, err := f.Write(raw); err != nil {
		_ = f.Close()
		cleanup()
		return fmt.Errorf("writing temp trust state: %w", err)
	}
	if err := f.Chmod(0o444); err != nil {
		_ = f.Close()
		cleanup()
		return fmt.Errorf("chmod temp trust state: %w", err)
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		cleanup()
		return fmt.Errorf("syncing temp trust state: %w", err)
	}
	if err := f.Close(); err != nil {
		cleanup()
		return fmt.Errorf("closing temp trust state: %w", err)
	}

	if crashFn != nil {
		if err := crashFn("trust-before-rename"); err != nil {
			return err
		}
	}
	if err := os.Rename(tmpPath, finalPath); err != nil {
		cleanup()
		return fmt.Errorf("renaming trust state into place: %w", err)
	}
	if err := fsyncDir(trustDir); err != nil {
		return fmt.Errorf("syncing trust dir %s: %w", trustDir, err)
	}
	if err := fsyncDir(runtimeDir); err != nil {
		return fmt.Errorf("syncing runtime dir %s: %w", runtimeDir, err)
	}
	if crashFn != nil {
		if err := crashFn("trust-written"); err != nil {
			return err
		}
	}
	return nil
}

func cleanupStaleTrustTemps(runtimeDir string) {
	if runtimeDir == "" {
		return
	}
	trustDir := filepath.Join(runtimeDir, trustDirName)
	entries, err := os.ReadDir(trustDir)
	if err != nil {
		return
	}
	for _, e := range entries {
		if isTempTrustEntry(e.Name()) {
			_ = os.RemoveAll(filepath.Join(trustDir, e.Name()))
		}
	}
}

// inspectTrustStatus summarizes <runtimeDir>/trust/ for status, health,
// doctor, and the Release tab (ADR-0076 Decisions 10 & 11).
func inspectTrustStatus(paths Paths, signed bool) *launcherchan.TrustStatus {
	if paths.RuntimeDir == "" {
		return defaultTrustStatus(signed)
	}
	st, legacyRoot, empty, err := loadStoredTrust(paths.RuntimeDir)
	if err != nil {
		return &launcherchan.TrustStatus{
			Source: "tuf",
			Detail: "unusable trust state: " + err.Error(),
		}
	}
	if empty {
		return defaultTrustStatus(signed)
	}
	if st != nil {
		// Doctor formats `<Detail> (TUF v<Version>), expires <ExpiresAt>`,
		// so keep Detail concise without duplicating version or expiry.
		exp := st.RootExpiresAt
		if earliest, eerr := trustStateExpiry(st); eerr == nil {
			exp = earliest.Format(time.RFC3339)
		}
		return &launcherchan.TrustStatus{
			Source:    "tuf",
			Version:   st.RootVersion,
			ExpiresAt: exp,
			Detail:    "TUF root",
		}
	}
	if len(legacyRoot) > 0 {
		return &launcherchan.TrustStatus{
			Source: "pinned-root",
			Detail: "pinned runtime trusted_root.json",
		}
	}
	return defaultTrustStatus(signed)
}

func builtInTUFRoot(paths Paths, imageUnsigned bool) ([]byte, error) {
	if len(paths.TUFRoot) > 0 {
		return paths.TUFRoot, nil
	}
	if imageUnsigned {
		if p := strings.TrimSpace(paths.getenv(envDevTUFRootFile)); p != "" {
			b, err := readRegularFileBounded(p, upgraderequest.MaxTUFFileBytes)
			if err != nil {
				return nil, fmt.Errorf("reading %s (%s): %w", envDevTUFRootFile, p, err)
			}
			return b, nil
		}
	}
	return tuf.DefaultRoot(), nil
}

func effectiveTUFRepoURL(paths Paths, existing *TrustState) string {
	if existing != nil && existing.RepositoryURL != "" {
		return existing.RepositoryURL
	}
	if strings.TrimSpace(paths.TUFRepoURL) != "" {
		return strings.TrimRight(strings.TrimSpace(paths.TUFRepoURL), "/")
	}
	return strings.TrimRight(tuf.DefaultMirror, "/")
}

// fileBackedTUFFetcher serves TUF metadata and target files strictly from an
// already-claimed runtime directory (claims/<id>/tuf/) opened with openat2
// RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS. It opens no network sockets.
type fileBackedTUFFetcher struct {
	dir     *dataDirHandle
	baseURL string
}

func (f *fileBackedTUFFetcher) DownloadFile(urlPath string, maxLength int64, _ time.Duration) ([]byte, error) {
	prefix := strings.TrimRight(f.baseURL, "/") + "/"
	rel, ok := strings.CutPrefix(urlPath, prefix)
	if !ok {
		return nil, fmt.Errorf("unexpected offline TUF URL %q", urlPath)
	}
	rel = strings.TrimPrefix(rel, "targets/")
	if !release.IsValidStagedTUFFile(rel) {
		return nil, fmt.Errorf("disallowed staged TUF filename %q", rel)
	}
	limit := maxLength
	if limit <= 0 || limit > upgraderequest.MaxTUFFileBytes {
		limit = upgraderequest.MaxTUFFileBytes
	}
	data, present, err := f.dir.readOptionalRegular(rel, limit)
	if err != nil {
		return nil, fmt.Errorf("reading staged TUF file %s: %w", rel, err)
	}
	if !present && strings.HasSuffix(rel, ".trusted_root.json") {
		// go-tuf picks a hash prefix (sha256 vs sha512) from a map in random
		// order; fall back to unprefixed trusted_root.json (go-tuf still
		// verifies all hashes from targets.json against the returned bytes).
		data, present, err = f.dir.readOptionalRegular("trusted_root.json", limit)
		if err != nil {
			return nil, fmt.Errorf("reading staged TUF file trusted_root.json: %w", err)
		}
	}
	if !present {
		return nil, &metadata.ErrDownloadHTTP{StatusCode: http.StatusNotFound, URL: urlPath}
	}
	return data, nil
}

// admitTrustForRelease handles ADR-0076 Decision 10 trust admission for both
// claimed releases (allowStagedTrustedRoot=false) and dev-op staged releases
// (allowStagedTrustedRoot=true):
//
//  1. If <relDir>/tuf/ is present, it runs an offline TUF update using
//     sigstore-go/pkg/tuf with a file-backed fetcher reading ONLY the staged
//     tuf/ directory, starting from existing trust/state.json (never falling
//     back to the built-in root once trust/ is non-empty) or the built-in TUF
//     root when trust/ is empty. On success it atomically writes
//     <runtimeDir>/trust/state.json and returns the verified trusted_root.json
//     bytes plus an accepted TrustUpdateRecord. On failure it leaves trust/
//     untouched and returns a refused TrustUpdateRecord and error.
//  2. If <relDir>/tuf/ is absent:
//     - On unsigned dev images with unsigned releases, returns nil bytes (no
//     Sigstore root required).
//     - Otherwise, if trust/ is corrupt or unexpected, fails closed.
//     - If trust/ is populated (state.json or legacy trusted_root.json),
//     refuses any planted trusted_root.json, checks expiry at now, and
//     returns ONLY the stored trusted_root.json (NEVER falling back to a
//     planted or built-in root).
//     - Only when trust/ is empty: if allowStagedTrustedRoot is true (dev-op
//     test/local trigger path) and stagedDir contains trusted_root.json,
//     uses it; otherwise reads built-in paths.TrustedRoot.
func admitTrustForRelease(
	paths Paths,
	stagedDir *dataDirHandle,
	claimRelDir string,
	opID, reqID string,
	imageUnsigned, relUnsigned, allowStagedTrustedRoot bool,
	now time.Time,
	crashFn func(string) error,
) ([]byte, *TrustUpdateRecord, error) {
	now = now.UTC()
	tufRel := filepath.Join(claimRelDir, upgraderequest.StagedTUFDir)
	tufDir, tufErr := openSubDirBeneath(paths.RuntimeDir, tufRel)
	hasStagedTUF := false
	if tufErr == nil {
		hasStagedTUF = true
		defer tufDir.Close()
	} else if !errors.Is(tufErr, fs.ErrNotExist) {
		return nil, nil, fmt.Errorf("opening staged %s directory: %w", upgraderequest.StagedTUFDir, tufErr)
	}

	existingState, legacyRoot, empty, loadErr := loadStoredTrust(paths.RuntimeDir)

	if hasStagedTUF {
		oldVer := 0
		if existingState != nil {
			oldVer = existingState.RootVersion
		}
		refusedRec := func(reason string) *TrustUpdateRecord {
			return &TrustUpdateRecord{
				ID:          generateTrustUpdateID(),
				OperationID: opID,
				RequestID:   reqID,
				Outcome:     "refused",
				OldVersion:  oldVer,
				Reason:      reason,
				At:          now.Format(time.RFC3339),
			}
		}
		if loadErr != nil {
			return nil, refusedRec(loadErr.Error()), loadErr
		}
		if len(legacyRoot) > 0 && existingState == nil {
			reason := "runtime trust directory holds a manually pinned trusted_root.json without TUF state; refusing staged TUF update"
			return nil, refusedRec(reason), errors.New(reason)
		}

		var anchorRoot []byte
		if existingState != nil {
			anchorRoot = existingState.RootJSON
		} else {
			if !empty {
				reason := "runtime trust directory is non-empty without TUF state; refusing fallback to built-in root"
				return nil, refusedRec(reason), errors.New(reason)
			}
			var berr error
			anchorRoot, berr = builtInTUFRoot(paths, imageUnsigned)
			if berr != nil {
				return nil, refusedRec(berr.Error()), berr
			}
			if sum, serr := release.ParseTUFMetadataSummary(anchorRoot); serr == nil {
				oldVer = sum.Version
			}
		}

		newState, err := runOfflineTUFUpdate(paths, tufDir, existingState, anchorRoot, now)
		if err != nil {
			return nil, refusedRec(err.Error()), fmt.Errorf("TUF trust update refused (trust/ unchanged): %w", err)
		}
		if err := writeTrustStateAtomic(paths.RuntimeDir, newState, crashFn); err != nil {
			if errors.Is(err, errSimulatedCrash) {
				return nil, nil, err
			}
			return nil, refusedRec(err.Error()), fmt.Errorf("persisting updated TUF trust state: %w", err)
		}

		exp := newState.RootExpiresAt
		if earliest, eerr := trustStateExpiry(newState); eerr == nil {
			exp = earliest.Format(time.RFC3339)
		}
		accepted := &TrustUpdateRecord{
			ID:                generateTrustUpdateID(),
			OperationID:       opID,
			RequestID:         reqID,
			Outcome:           "accepted",
			OldVersion:        oldVer,
			NewVersion:        newState.RootVersion,
			ExpiresAt:         exp,
			TrustedRootSHA256: newState.TrustedRootSHA256,
			At:                now.Format(time.RFC3339),
		}
		return newState.TrustedRootJSON, accepted, nil
	}

	// No staged TUF update in <relDir>/tuf/.
	if relUnsigned {
		return nil, nil, nil
	}
	if loadErr != nil {
		return nil, nil, loadErr
	}
	if existingState != nil || len(legacyRoot) > 0 || !empty {
		if allowStagedTrustedRoot && stagedDir != nil {
			_, trPresent, trErr := stagedDir.readOptionalRegular("trusted_root.json", maxTrustedRootBytes)
			if trErr != nil {
				return nil, nil, fmt.Errorf("checking planted trusted_root.json in %s: %w", claimRelDir, trErr)
			}
			if trPresent {
				return nil, nil, fmt.Errorf("refusing planted trusted_root.json in %s once runtime trust state is populated", claimRelDir)
			}
		}
	}
	if existingState != nil {
		if err := checkTrustStateFresh(existingState, now); err != nil {
			return nil, nil, err
		}
		return existingState.TrustedRootJSON, nil, nil
	}
	if len(legacyRoot) > 0 {
		return legacyRoot, nil, nil
	}
	if !empty {
		return nil, nil, errors.New("runtime trust directory is non-empty; refusing to fall back to built-in root")
	}
	// trust/ is empty: on the dev-op trigger path only, allow a staged
	// trusted_root.json so L2b dev-op tests without a TUF repo continue to
	// work before any runtime trust state is accepted.
	if allowStagedTrustedRoot && stagedDir != nil {
		trBytes, trPresent, trErr := stagedDir.readOptionalRegular("trusted_root.json", maxTrustedRootBytes)
		if trErr != nil {
			return nil, nil, fmt.Errorf("reading trusted_root.json in %s: %w", claimRelDir, trErr)
		}
		if trPresent {
			return trBytes, nil, nil
		}
	}
	b, err := readRegularFileBounded(paths.TrustedRoot, maxTrustedRootBytes)
	if err != nil {
		return nil, nil, fmt.Errorf("reading built-in trusted root %s: %w", paths.TrustedRoot, err)
	}
	return b, nil, nil
}

func runOfflineTUFUpdate(paths Paths, tufDir *dataDirHandle, existing *TrustState, anchorRoot []byte, now time.Time) (*TrustState, error) {
	cleanupStaleTrustTemps(paths.RuntimeDir)

	trustDir := filepath.Join(paths.RuntimeDir, trustDirName)
	if err := os.MkdirAll(trustDir, 0o755); err != nil {
		return nil, fmt.Errorf("creating trust directory %s: %w", trustDir, err)
	}
	if err := ensureNotSymlinkMode(trustDir, true, 0o755); err != nil {
		return nil, fmt.Errorf("validating trust directory %s: %w", trustDir, err)
	}

	var randBuf [8]byte
	_, _ = rand.Read(randBuf[:])
	workDir := filepath.Join(trustDir, ".work-"+hex.EncodeToString(randBuf[:]))
	if err := os.Mkdir(workDir, 0o700); err != nil {
		return nil, fmt.Errorf("creating TUF work dir: %w", err)
	}
	defer os.RemoveAll(workDir)

	repoURL := effectiveTUFRepoURL(paths, existing)
	metaDir := filepath.Join(workDir, tuf.URLToPath(repoURL))
	if err := os.MkdirAll(filepath.Join(metaDir, "targets"), 0o700); err != nil {
		return nil, fmt.Errorf("creating TUF cache dir: %w", err)
	}
	if existing != nil {
		// Seed the temporary TUF cache with the previously accepted metadata so
		// go-tuf enforces monotonic versions across all four TUF roles.
		seedFiles := map[string][]byte{
			"root.json":      existing.RootJSON,
			"timestamp.json": existing.TimestampJSON,
			"snapshot.json":  existing.SnapshotJSON,
			"targets.json":   existing.TargetsJSON,
		}
		for name, data := range seedFiles {
			if err := os.WriteFile(filepath.Join(metaDir, name), data, 0o600); err != nil {
				return nil, fmt.Errorf("seeding TUF work %s: %w", name, err)
			}
		}
	}

	opts := tuf.DefaultOptions().
		WithRoot(anchorRoot).
		WithRepositoryBaseURL(repoURL).
		WithCachePath(workDir).
		WithCacheValidity(0).
		WithFetcher(&fileBackedTUFFetcher{dir: tufDir, baseURL: repoURL})

	tc, err := tuf.New(opts)
	if err != nil {
		return nil, fmt.Errorf("verifying staged TUF metadata: %w", err)
	}
	trBytes, err := tc.GetTarget("trusted_root.json")
	if err != nil {
		return nil, fmt.Errorf("verifying staged trusted_root.json target: %w", err)
	}
	if int64(len(trBytes)) > maxTrustedRootBytes {
		return nil, fmt.Errorf("trusted_root.json exceeds %d bytes", maxTrustedRootBytes)
	}
	if _, err := root.NewTrustedRootFromJSON(trBytes); err != nil {
		return nil, fmt.Errorf("staged trusted_root.json is invalid: %w", err)
	}

	readMeta := func(name string) ([]byte, release.TUFMetadataSummary, error) {
		b, err := readRegularFileBounded(filepath.Join(metaDir, name), upgraderequest.MaxTUFFileBytes)
		if err != nil {
			return nil, release.TUFMetadataSummary{}, fmt.Errorf("reading verified %s: %w", name, err)
		}
		sum, err := release.ParseTUFMetadataSummary(b)
		if err != nil {
			return nil, release.TUFMetadataSummary{}, fmt.Errorf("parsing verified %s: %w", name, err)
		}
		if !sum.Expires.After(now) {
			return nil, release.TUFMetadataSummary{}, fmt.Errorf("TUF %s v%d expired at %s", sum.Type, sum.Version, sum.Expires.Format(time.RFC3339))
		}
		return b, sum, nil
	}

	rootBytes, rootSum, err := readMeta("root.json")
	if err != nil {
		return nil, err
	}
	tsBytes, tsSum, err := readMeta("timestamp.json")
	if err != nil {
		return nil, err
	}
	snapBytes, snapSum, err := readMeta("snapshot.json")
	if err != nil {
		return nil, err
	}
	targetsBytes, targetsSum, err := readMeta("targets.json")
	if err != nil {
		return nil, err
	}

	if existing != nil {
		if rootSum.Version < existing.RootVersion {
			return nil, fmt.Errorf("TUF root version rollback (%d < %d)", rootSum.Version, existing.RootVersion)
		}
		if tsSum.Version < existing.TimestampVersion {
			return nil, fmt.Errorf("TUF timestamp version rollback (%d < %d)", tsSum.Version, existing.TimestampVersion)
		}
		if snapSum.Version < existing.SnapshotVersion {
			return nil, fmt.Errorf("TUF snapshot version rollback (%d < %d)", snapSum.Version, existing.SnapshotVersion)
		}
		if targetsSum.Version < existing.TargetsVersion {
			return nil, fmt.Errorf("TUF targets version rollback (%d < %d)", targetsSum.Version, existing.TargetsVersion)
		}
	}

	st := &TrustState{
		Format:             trustStateFormat,
		RepositoryURL:      repoURL,
		RootVersion:        rootSum.Version,
		RootExpiresAt:      rootSum.Expires.Format(time.RFC3339),
		TimestampVersion:   tsSum.Version,
		TimestampExpiresAt: tsSum.Expires.Format(time.RFC3339),
		SnapshotVersion:    snapSum.Version,
		TargetsVersion:     targetsSum.Version,
		RootJSON:           rootBytes,
		TimestampJSON:      tsBytes,
		SnapshotJSON:       snapBytes,
		TargetsJSON:        targetsBytes,
		TrustedRootJSON:    trBytes,
		TrustedRootSHA256:  sha256Hex(trBytes),
		UpdatedAt:          now.Format(time.RFC3339),
	}
	return st, nil
}
