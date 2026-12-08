// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/varlatch/varlatch/go/lib/release"
	"github.com/varlatch/varlatch/go/lib/upgraderequest"
)

var (
	errNoPendingRequest   = errors.New("no pending upgrade request")
	errRequestAlreadySeen = errors.New("upgrade request already seen in record")
	errRequestCancelled   = errors.New("upgrade request cancelled before stopping")
)

// claimedRequest holds the runtime-volume copy of a claimed request and its
// staged files (ADR-0076 Decision 6 step 4).
type claimedRequest struct {
	Req           upgraderequest.ContainerRequest
	RequestSHA256 string
	ClaimRelDir   string // relative to RuntimeDir, e.g. "claims/<requestId>"
	ReleaseBytes  int64  // total bytes of copied release files for space checks
}

// claimRefusal describes a request that was rejected or cancelled before
// entering PhaseClaimed (e.g., expired, hostile staged file, malformed JSON,
// or pre-claim cancel).
type claimRefusal struct {
	RequestID     string
	RequestSHA256 string
	Kind          OperationKind
	To            string
	Outcome       string // "refused" or "cancelled"
	Reason        string
}

func (r *claimRefusal) Error() string { return r.Reason }

// readPendingRequestHostile reads upgrade-request/request.json via hostile-path
// I/O without claiming it. Returns (nil, "", false, nil) if absent.
func readPendingRequestHostile(dataDir *dataDirHandle) ([]byte, string, bool, error) {
	if dataDir == nil {
		return nil, "", false, errors.New("data directory handle is not open")
	}
	reqRel := filepath.Join(upgraderequest.Dir, upgraderequest.RequestFile)
	raw, present, err := dataDir.readOptionalRegular(reqRel, upgraderequest.MaxBytes)
	if err != nil {
		return nil, "", true, err
	}
	if !present {
		return nil, "", false, nil
	}
	return raw, sha256Hex(raw), true, nil
}

// checkCancelMarkerHostile checks whether <dataDir>/upgrade-request/cancel.json
// exists and validly cancels requestID (ADR-0076 Decision 6 step 4).
func checkCancelMarkerHostile(dataDir *dataDirHandle, requestID string) bool {
	if dataDir == nil || requestID == "" {
		return false
	}
	rel := filepath.Join(upgraderequest.Dir, upgraderequest.CancelFile)
	raw, present, err := dataDir.readOptionalRegular(rel, upgraderequest.MaxBytes)
	if err != nil || !present {
		return false
	}
	cm, err := upgraderequest.ParseCancelMarker(raw)
	if err != nil {
		return false
	}
	return cm.RequestID == requestID
}

// checkConfirmMarkerHostile checks whether <dataDir>/upgrade-request/confirm.json
// exists and validly confirms op (bound to requestId, operationId, from/to
// versions, and from/to digests, and unexpired at now). Treated as hostile-path
// UX input; the launcher's security gates remain ACCEPT and the offline archive.
func checkConfirmMarkerHostile(dataDir *dataDirHandle, op *Operation, now time.Time) (upgraderequest.ConfirmMarker, bool) {
	if dataDir == nil || op == nil || op.RequestID == "" || op.ID == "" {
		return upgraderequest.ConfirmMarker{}, false
	}
	rel := filepath.Join(upgraderequest.Dir, upgraderequest.ConfirmFile)
	raw, present, err := dataDir.readOptionalRegular(rel, upgraderequest.MaxBytes)
	if err != nil || !present {
		return upgraderequest.ConfirmMarker{}, false
	}
	cm, err := upgraderequest.ParseConfirmMarker(raw)
	if err != nil {
		return upgraderequest.ConfirmMarker{}, false
	}
	if !cm.Current(now) {
		return upgraderequest.ConfirmMarker{}, false
	}
	if cm.RequestID != op.RequestID || cm.OperationID != op.ID ||
		cm.From != op.From || cm.To != op.To ||
		cm.FromDigest != op.FromDigest || cm.ToDigest != op.ToDigest {
		return upgraderequest.ConfirmMarker{}, false
	}
	return cm, true
}

// claimStagedRequest inspects <dataDir>/upgrade-request/request.json under the
// caller's exclusive operation lock, rejects duplicates/expired/hostile files,
// and copies the request and all staged files through hostile-path I/O into a
// fresh <runtimeDir>/claims/<request id>/ directory, fsynced.
//
// Returns:
//   - (*claimedRequest, nil, nil) when a fresh request was durably claimed;
//   - (nil, nil, errNoPendingRequest) when no request.json is present;
//   - (nil, nil, errRequestAlreadySeen) when request id or SHA-256 is already in rec;
//   - (nil, *claimRefusal, nil) when the request was refused or cancelled cleanly.
func claimStagedRequest(paths Paths, dataDir *dataDirHandle, rec *Record, now time.Time) (*claimedRequest, *claimRefusal, error) {
	raw, reqSHA, present, err := readPendingRequestHostile(dataDir)
	if err != nil {
		return nil, &claimRefusal{
			Outcome: "refused",
			Reason:  fmt.Sprintf("refusing hostile or unreadable upgrade request: %v", err),
		}, nil
	}
	if !present {
		return nil, nil, errNoPendingRequest
	}
	if hasSeenRequest(rec, "", reqSHA) {
		return nil, nil, errRequestAlreadySeen
	}

	req, err := upgraderequest.ParseContainerRequest(raw)
	if err != nil {
		return nil, &claimRefusal{
			RequestSHA256: reqSHA,
			Outcome:       "refused",
			Reason:        fmt.Sprintf("invalid container upgrade request: %v", err),
		}, nil
	}
	if hasSeenRequest(rec, req.ID, reqSHA) {
		return nil, nil, errRequestAlreadySeen
	}

	opKind := OpKindUpgrade
	if req.Kind == upgraderequest.KindRollback {
		opKind = OpKindRollback
	}
	if !req.Current(now) {
		return nil, &claimRefusal{
			RequestID:     req.ID,
			RequestSHA256: reqSHA,
			Kind:          opKind,
			To:            req.Version,
			Outcome:       "refused",
			Reason:        fmt.Sprintf("upgrade request %s expired (expiresAt=%s, requestedAt=%s)", req.ID, req.ExpiresAt, req.RequestedAt),
		}, nil
	}
	if checkCancelMarkerHostile(dataDir, req.ID) {
		return nil, &claimRefusal{
			RequestID:     req.ID,
			RequestSHA256: reqSHA,
			Kind:          opKind,
			To:            req.Version,
			Outcome:       "cancelled",
			Reason:        fmt.Sprintf("upgrade request %s was cancelled before claim", req.ID),
		}, nil
	}

	claimsRoot := filepath.Join(paths.RuntimeDir, "claims")
	if err := os.MkdirAll(claimsRoot, 0o700); err != nil {
		return nil, nil, fmt.Errorf("creating claims directory %s: %w", claimsRoot, err)
	}
	if err := ensureNotSymlinkMode(claimsRoot, true, 0o700); err != nil {
		return nil, nil, fmt.Errorf("validating claims directory %s: %w", claimsRoot, err)
	}

	finalDir := filepath.Join(claimsRoot, req.ID)
	if _, err := os.Lstat(finalDir); err == nil {
		// Claim directory already exists (e.g., from an earlier run before
		// record write, or duplicate request id): never overwrite an existing
		// claim if already recorded, otherwise remove stale unclaimed dir?
		// Wait: since hasSeenRequest was false and rec.Operation == nil, any
		// leftover claims/<req.ID> without a record entry came from a crash
		// right between claims rename and PhaseClaimed write. Remove stale
		// unclaimed copy so the fresh claim succeeds cleanly.
		if err := os.RemoveAll(finalDir); err != nil {
			return nil, nil, fmt.Errorf("removing stale unclaimed directory %s: %w", finalDir, err)
		}
	} else if !errors.Is(err, fs.ErrNotExist) {
		return nil, nil, fmt.Errorf("checking claim directory %s: %w", finalDir, err)
	}

	partialDir := filepath.Join(claimsRoot, req.ID+".partial")
	_ = os.RemoveAll(partialDir)
	if err := os.Mkdir(partialDir, 0o700); err != nil {
		return nil, nil, fmt.Errorf("creating partial claim dir %s: %w", partialDir, err)
	}
	cleanupPartial := func() { _ = os.RemoveAll(partialDir) }

	// Write the exact request bytes we hashed and parsed.
	if err := writeClaimFileAtomic(filepath.Join(partialDir, upgraderequest.RequestFile), raw, 0o444); err != nil {
		cleanupPartial()
		return nil, nil, fmt.Errorf("writing claimed request.json: %w", err)
	}

	var totalReleaseBytes int64
	if req.Kind == upgraderequest.KindUpgrade {
		stagedRel := filepath.Join(upgraderequest.StagingDir, req.StagingID)
		stagedDir, err := dataDir.openSubDir(stagedRel)
		if err != nil {
			cleanupPartial()
			return nil, &claimRefusal{
				RequestID:     req.ID,
				RequestSHA256: reqSHA,
				Kind:          opKind,
				To:            req.Version,
				Outcome:       "refused",
				Reason:        fmt.Sprintf("cannot open staged release directory %s: %v", stagedRel, err),
			}, nil
		}
		defer stagedDir.Close()

		for _, spec := range upgraderequest.StagedReleaseFiles(req.Version, paths.Arch) {
			dst := filepath.Join(partialDir, spec.Name)
			n, _, cerr := stagedDir.copyRegularBounded(spec.Name, dst, spec.MaxBytes, 0o444)
			if cerr != nil {
				if spec.Optional && errors.Is(cerr, fs.ErrNotExist) {
					continue
				}
				cleanupPartial()
				return nil, &claimRefusal{
					RequestID:     req.ID,
					RequestSHA256: reqSHA,
					Kind:          opKind,
					To:            req.Version,
					Outcome:       "refused",
					Reason:        fmt.Sprintf("claiming staged file %s: %v", spec.Name, cerr),
				}, nil
			}
			totalReleaseBytes += n
		}

		// Copy optional TUF metadata subdirectory if present, enforcing
		// hostile-path rules and strict file count and byte bounds.
		tufSub, tufErr := stagedDir.openSubDir(upgraderequest.StagedTUFDir)
		if tufErr != nil {
			if !errors.Is(tufErr, fs.ErrNotExist) {
				cleanupPartial()
				return nil, &claimRefusal{
					RequestID:     req.ID,
					RequestSHA256: reqSHA,
					Kind:          opKind,
					To:            req.Version,
					Outcome:       "refused",
					Reason:        fmt.Sprintf("claiming staged %s directory: %v", upgraderequest.StagedTUFDir, tufErr),
				}, nil
			}
		} else {
			defer tufSub.Close()
			if err := copyStagedTUFDir(tufSub, filepath.Join(partialDir, upgraderequest.StagedTUFDir)); err != nil {
				cleanupPartial()
				return nil, &claimRefusal{
					RequestID:     req.ID,
					RequestSHA256: reqSHA,
					Kind:          opKind,
					To:            req.Version,
					Outcome:       "refused",
					Reason:        fmt.Sprintf("claiming staged TUF metadata: %v", err),
				}, nil
			}
		}
	}

	if err := fsyncDir(partialDir); err != nil {
		cleanupPartial()
		return nil, nil, fmt.Errorf("syncing partial claim dir %s: %w", partialDir, err)
	}
	if err := os.Rename(partialDir, finalDir); err != nil {
		cleanupPartial()
		return nil, nil, fmt.Errorf("committing claim dir %s: %w", finalDir, err)
	}
	if err := fsyncDir(claimsRoot); err != nil {
		return nil, nil, fmt.Errorf("syncing claims dir %s: %w", claimsRoot, err)
	}
	if err := fsyncDir(paths.RuntimeDir); err != nil {
		return nil, nil, fmt.Errorf("syncing runtime dir %s: %w", paths.RuntimeDir, err)
	}

	return &claimedRequest{
		Req:           req,
		RequestSHA256: reqSHA,
		ClaimRelDir:   filepath.Join("claims", req.ID),
		ReleaseBytes:  totalReleaseBytes,
	}, nil, nil
}

func writeClaimFileAtomic(dstPath string, data []byte, mode os.FileMode) error {
	f, err := os.OpenFile(dstPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode)
	if err != nil {
		return err
	}
	cleanup := func() { _ = os.Remove(dstPath) }
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		cleanup()
		return err
	}
	if err := f.Chmod(mode); err != nil {
		_ = f.Close()
		cleanup()
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		cleanup()
		return err
	}
	if err := f.Close(); err != nil {
		cleanup()
		return err
	}
	return nil
}

func copyStagedTUFDir(src *dataDirHandle, dstDir string) error {
	names, err := src.readDirNames()
	if err != nil {
		return err
	}
	if len(names) > upgraderequest.MaxTUFFiles {
		return fmt.Errorf("too many TUF metadata files (%d > %d)", len(names), upgraderequest.MaxTUFFiles)
	}
	if err := os.Mkdir(dstDir, 0o700); err != nil {
		return err
	}
	var total int64
	for _, name := range names {
		if !release.IsValidStagedTUFFile(name) {
			return fmt.Errorf("invalid TUF metadata filename %q", name)
		}
		n, _, err := src.copyRegularBounded(name, filepath.Join(dstDir, name), upgraderequest.MaxTUFFileBytes, 0o444)
		if err != nil {
			return fmt.Errorf("file %s: %w", name, err)
		}
		total += n
		if total > upgraderequest.MaxTUFTotalBytes {
			return fmt.Errorf("total TUF metadata exceeds %d bytes", upgraderequest.MaxTUFTotalBytes)
		}
	}
	return fsyncDir(dstDir)
}

var errMinimumLauncher = errors.New("minimum launcher requirement not satisfied")

// checkMinimumLauncher enforces manifest.minimumLauncher when present
// (ADR-0076 Decision 8). Returns nil when minLauncher is empty.
func checkMinimumLauncher(minLauncher, currentLauncher string) error {
	if strings.TrimSpace(minLauncher) == "" {
		return nil
	}
	if !release.ValidVersion(minLauncher) {
		return fmt.Errorf("%w: invalid minimumLauncher version %q", errMinimumLauncher, minLauncher)
	}
	if !release.ValidVersion(currentLauncher) {
		return fmt.Errorf("%w: launcher version %q is invalid; cannot satisfy minimumLauncher %s", errMinimumLauncher, currentLauncher, minLauncher)
	}
	cmp, ok := release.CompareVersions(currentLauncher, minLauncher)
	if !ok || cmp < 0 {
		return fmt.Errorf("%w: release requires launcher %s or newer (running %s); update the image using the verified digest in varlatchd-image.txt or the Release tab", errMinimumLauncher, minLauncher, currentLauncher)
	}
	return nil
}
