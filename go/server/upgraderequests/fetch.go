// SPDX-License-Identifier: AGPL-3.0-or-later

package upgraderequests

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/varlatch/varlatch/go/lib/release"
	"github.com/varlatch/varlatch/go/lib/upgraderequest"
	"github.com/varlatch/varlatch/go/server/outbound"
)

// ReleaseSource fetches release assets for a given version under the outbound
// policy (ADR-0076 Decision 6 step 2).
type ReleaseSource interface {
	Get(ctx context.Context, version, name string, limit int64) ([]byte, error)
}

// GitHubSource downloads release assets from GitHub through release.Downloader
// and varlatchd's outbound policy.
type GitHubSource struct {
	Downloader release.Downloader
}

// Get fetches one release asset for version from GitHub.
func (g GitHubSource) Get(ctx context.Context, version, name string, limit int64) ([]byte, error) {
	return g.Downloader.Get(ctx, release.DownloadURL(version, name), limit)
}

// DevBaseURLSource downloads release assets from an explicit base URL (for
// unsigned development images and tests ONLY; never used when the launcher
// reports a signed image). Requests still go through Transport (varlatchd's
// outbound policy).
type DevBaseURLSource struct {
	BaseURL   string
	Transport http.RoundTripper
	UserAgent string
}

// Get fetches <BaseURL>/v<version>/<name> bounded to limit bytes.
func (d DevBaseURLSource) Get(ctx context.Context, version, name string, limit int64) ([]byte, error) {
	if d.Transport == nil {
		return nil, errors.New("release: dev source requires a Transport")
	}
	base := strings.TrimRight(d.BaseURL, "/")
	rawURL := base + "/v" + url.PathEscape(version) + "/" + url.PathEscape(name)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, err
	}
	if d.UserAgent != "" {
		req.Header.Set("User-Agent", d.UserAgent)
	}
	client := &http.Client{
		Transport:     d.Transport,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		Timeout:       2 * time.Minute,
	}
	res, err := client.Do(req)
	if err != nil {
		return nil, &release.UnreachableError{Err: fmt.Errorf("release: could not download %s: %w", rawURL, err)}
	}
	defer res.Body.Close()
	switch {
	case res.StatusCode == http.StatusNotFound:
		return nil, fmt.Errorf("%s: %w", rawURL, release.ErrNotFound)
	case res.StatusCode == http.StatusTooManyRequests || res.StatusCode >= 500:
		return nil, &release.UnreachableError{Err: fmt.Errorf("release: %s answered %d", rawURL, res.StatusCode)}
	case res.StatusCode != http.StatusOK:
		return nil, fmt.Errorf("release: %s answered %d", rawURL, res.StatusCode)
	}
	if res.ContentLength > limit {
		return nil, fmt.Errorf("release: %s is larger than %d bytes", rawURL, limit)
	}
	body, err := io.ReadAll(io.LimitReader(res.Body, limit+1))
	if err != nil {
		return nil, &release.UnreachableError{Err: fmt.Errorf("release: downloading %s: %w", rawURL, err)}
	}
	if int64(len(body)) > limit {
		return nil, fmt.Errorf("release: %s is larger than %d bytes", rawURL, limit)
	}
	if res.ContentLength >= 0 && int64(len(body)) != res.ContentLength {
		return nil, &release.UnreachableError{Err: fmt.Errorf("release: downloading %s: cut off", rawURL)}
	}
	return body, nil
}

// StageOptions configures StageRelease (ADR-0076 Decision 6 step 2).
type StageOptions struct {
	DataDir           string
	StagingID         string
	Version           string
	Arch              string
	RunningVersion    string
	RunningSchema     int64
	AllowUnsigned     bool
	AllowIrreversible bool
	AcceptUsedOpID    string
	Source            ReleaseSource
}

// FetchError classifies an early staging failure so callers can surface clear
// messages (outbound policy refusal, hash mismatch, oversize, irreversible, or
// unreachable).
type FetchError struct {
	Reason  string // "outbound-refused", "hash-mismatch", "oversize", "irreversible", "unreachable", "invalid-release", "not-found"
	Message string
	Err     error
}

func (e *FetchError) Error() string { return e.Message }
func (e *FetchError) Unwrap() error { return e.Err }

func classifyDownloadErr(asset string, err error) *FetchError {
	if ref := outbound.RefusalOf(err); ref != nil {
		return &FetchError{
			Reason:  "outbound-refused",
			Message: fmt.Sprintf("downloading %s was refused by the outbound policy: %s", asset, ref.Error()),
			Err:     err,
		}
	}
	if errors.Is(err, release.ErrNotFound) {
		return &FetchError{
			Reason:  "not-found",
			Message: fmt.Sprintf("release asset %s was not found", asset),
			Err:     err,
		}
	}
	if strings.Contains(err.Error(), "larger than") {
		return &FetchError{
			Reason:  "oversize",
			Message: fmt.Sprintf("release asset %s exceeds the size bound: %v", asset, err),
			Err:     err,
		}
	}
	var unreach *release.UnreachableError
	if errors.As(err, &unreach) {
		return &FetchError{
			Reason:  "unreachable",
			Message: fmt.Sprintf("could not download %s: %v", asset, err),
			Err:     err,
		}
	}
	return &FetchError{
		Reason:  "invalid-release",
		Message: fmt.Sprintf("could not download %s: %v", asset, err),
		Err:     err,
	}
}

// StageRelease downloads the release files for o.Version / o.Arch into
// <DataDir>/upgrade-staging/<StagingID>/ under the outbound policy, checks
// every file's SHA-256 against SHA256SUMS, checks size bounds and bounded
// rollback-safety, and atomically publishes the staging directory.
//
// TUF metadata is skipped (ADR-0076 L5). The staged files are untrusted input
// to the container launcher, which re-verifies signatures and hashes itself.
func StageRelease(ctx context.Context, o StageOptions) (release.Manifest, error) {
	if !release.ValidVersion(o.Version) {
		return release.Manifest{}, &FetchError{Reason: "invalid-release", Message: fmt.Sprintf("invalid release version %q", o.Version)}
	}
	if !upgraderequest.ValidStagingID(o.StagingID) {
		return release.Manifest{}, &FetchError{Reason: "invalid-release", Message: fmt.Sprintf("invalid staging id %q", o.StagingID)}
	}
	if o.Arch != "amd64" && o.Arch != "arm64" {
		return release.Manifest{}, &FetchError{Reason: "invalid-release", Message: fmt.Sprintf("unsupported Linux architecture %q", o.Arch)}
	}
	if o.Source == nil {
		return release.Manifest{}, &FetchError{Reason: "unreachable", Message: "no release download source is configured"}
	}

	sumsBytes, err := o.Source.Get(ctx, o.Version, "SHA256SUMS", upgraderequest.MaxSumsBytes)
	if err != nil {
		return release.Manifest{}, classifyDownloadErr("SHA256SUMS", err)
	}
	sums, err := release.ParseSumsWithRole(release.RoleRelease, o.Version, sumsBytes)
	if err != nil {
		return release.Manifest{}, &FetchError{
			Reason:  "invalid-release",
			Message: fmt.Sprintf("SHA256SUMS of %s is invalid: %v", o.Version, err),
			Err:     err,
		}
	}

	files := map[string][]byte{
		"SHA256SUMS": sumsBytes,
	}

	// Signature bundle (required unless unsigned dev image).
	bundleBytes, berr := o.Source.Get(ctx, o.Version, "SHA256SUMS.sigstore.json", upgraderequest.MaxBundleBytes)
	switch {
	case berr == nil:
		files["SHA256SUMS.sigstore.json"] = bundleBytes
	case o.AllowUnsigned && errors.Is(berr, release.ErrNotFound):
		unsignedBytes, uerr := o.Source.Get(ctx, o.Version, "UNSIGNED", upgraderequest.MaxUnsignedMarkerBytes)
		if uerr != nil {
			return release.Manifest{}, classifyDownloadErr("UNSIGNED", uerr)
		}
		files["UNSIGNED"] = unsignedBytes
	default:
		return release.Manifest{}, classifyDownloadErr("SHA256SUMS.sigstore.json", berr)
	}

	// Download release.json and the two Linux binaries for o.Arch, enforcing
	// L3a size bounds and checking every SHA-256 against SHA256SUMS early.
	var manifest release.Manifest
	for _, spec := range upgraderequest.StagedReleaseFiles(o.Version, o.Arch) {
		if spec.Name == "SHA256SUMS" || spec.Name == "SHA256SUMS.sigstore.json" || spec.Name == "UNSIGNED" {
			continue
		}
		wantSum, listed := sums[spec.Name]
		if !listed {
			return release.Manifest{}, &FetchError{
				Reason:  "invalid-release",
				Message: fmt.Sprintf("SHA256SUMS of %s does not list %s", o.Version, spec.Name),
			}
		}
		data, derr := o.Source.Get(ctx, o.Version, spec.Name, spec.MaxBytes)
		if derr != nil {
			return release.Manifest{}, classifyDownloadErr(spec.Name, derr)
		}
		if int64(len(data)) > spec.MaxBytes {
			return release.Manifest{}, &FetchError{
				Reason:  "oversize",
				Message: fmt.Sprintf("downloaded %s is %d bytes (max %d)", spec.Name, len(data), spec.MaxBytes),
			}
		}
		gotSum := sha256.Sum256(data)
		if gotSum != wantSum {
			return release.Manifest{}, &FetchError{
				Reason:  "hash-mismatch",
				Message: fmt.Sprintf("downloaded %s does not match SHA256SUMS of %s (got %x, expected %x)", spec.Name, o.Version, gotSum, wantSum),
			}
		}
		if spec.Name == release.ManifestAsset {
			m, merr := release.ParseManifest(data)
			if merr != nil {
				return release.Manifest{}, &FetchError{
					Reason:  "invalid-release",
					Message: fmt.Sprintf("release.json of %s is invalid: %v", o.Version, merr),
					Err:     merr,
				}
			}
			if m.Version != o.Version {
				return release.Manifest{}, &FetchError{
					Reason:  "invalid-release",
					Message: fmt.Sprintf("release.json declares version %q, expected %q", m.Version, o.Version),
				}
			}
			if o.RunningVersion != "" && o.RunningSchema > 0 {
				if !m.Declaration.SafeFor(o.RunningVersion, o.RunningSchema) && !o.AllowIrreversible {
					if o.AcceptUsedOpID != "" {
						return release.Manifest{}, &FetchError{
							Reason:  "accept-used",
							Message: fmt.Sprintf("VARLATCH_RELEASES_ACCEPT=%s was already used by operation %s and stays spent (removing the variable does not retry it). If that attempt ended before stopping, run `docker exec <container> launcher clear-accept %s` to re-arm it; otherwise wait for a newer release", o.Version, o.AcceptUsedOpID, o.Version),
						}
					}
					return release.Manifest{}, &FetchError{
						Reason:  "irreversible",
						Message: fmt.Sprintf("upgrade %s -> %s is not rollback-safe for this installation; set VARLATCH_RELEASES_ACCEPT=%s as a Coolify field or Compose variable, then restart the container", o.RunningVersion, o.Version, o.Version),
					}
				}
			}
			manifest = m
		}
		files[spec.Name] = data
	}

	if err := writeStagingDir(o.DataDir, o.StagingID, files); err != nil {
		return release.Manifest{}, fmt.Errorf("staging release %s: %w", o.Version, err)
	}
	return manifest, nil
}

func stagingRootDir(dataDir string) string {
	return filepath.Join(dataDir, upgraderequest.StagingDir)
}

func checkStagingRoot(dataDir string) (string, error) {
	root := stagingRootDir(dataDir)
	info, err := os.Lstat(root)
	if err != nil {
		return root, err
	}
	if !info.IsDir() {
		return root, fmt.Errorf("upgrade-staging path %s is a symlink or not a directory", root)
	}
	return root, nil
}

func makeStagingRoot(dataDir string) (string, error) {
	root := stagingRootDir(dataDir)
	if err := os.Mkdir(root, 0o700); err != nil && !errors.Is(err, os.ErrExist) {
		return "", err
	}
	return checkStagingRoot(dataDir)
}

func writeStagingDir(dataDir, stagingID string, files map[string][]byte) error {
	root, err := makeStagingRoot(dataDir)
	if err != nil {
		return err
	}
	finalDir := filepath.Join(root, stagingID)
	if _, err := os.Lstat(finalDir); err == nil {
		return fmt.Errorf("staging directory %s already exists", stagingID)
	} else if !errors.Is(err, fs.ErrNotExist) {
		return err
	}

	var rnd [6]byte
	if _, err := rand.Read(rnd[:]); err != nil {
		return err
	}
	tmpDir := filepath.Join(root, ".tmp-"+stagingID+"-"+hex.EncodeToString(rnd[:]))
	if err := os.Mkdir(tmpDir, 0o700); err != nil {
		return err
	}
	cleanup := func() { _ = os.RemoveAll(tmpDir) }

	for name, data := range files {
		if name != filepath.Base(name) || name == "" || name == "." || name == ".." {
			cleanup()
			return fmt.Errorf("invalid staged filename %q", name)
		}
		p := filepath.Join(tmpDir, name)
		f, err := os.OpenFile(p, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if err != nil {
			cleanup()
			return err
		}
		if _, err := f.Write(data); err != nil {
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
	}
	if dirF, err := os.Open(tmpDir); err == nil {
		_ = dirF.Sync()
		_ = dirF.Close()
	}
	if err := os.Rename(tmpDir, finalDir); err != nil {
		cleanup()
		return err
	}
	if rootF, err := os.Open(root); err == nil {
		_ = rootF.Sync()
		_ = rootF.Close()
	}
	return nil
}

// RemoveStagingDir removes <dataDir>/upgrade-staging/<stagingID> if it exists
// and stagingID is valid.
func RemoveStagingDir(dataDir, stagingID string) error {
	if !upgraderequest.ValidStagingID(stagingID) {
		return nil
	}
	root, err := checkStagingRoot(dataDir)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	return os.RemoveAll(filepath.Join(root, stagingID))
}

// CleanupStaleStaging removes every entry under <dataDir>/upgrade-staging/
// except keepID (when non-empty) and in-flight .tmp-* directories younger than
// tmpGrace.
func CleanupStaleStaging(dataDir, keepID string, now time.Time) {
	root, err := checkStagingRoot(dataDir)
	if err != nil {
		return
	}
	entries, err := os.ReadDir(root)
	if err != nil {
		return
	}
	const tmpGrace = 10 * time.Minute
	for _, e := range entries {
		name := e.Name()
		if keepID != "" && name == keepID {
			continue
		}
		if strings.HasPrefix(name, ".tmp-") {
			if info, ierr := e.Info(); ierr == nil && now.Sub(info.ModTime()) < tmpGrace {
				continue
			}
		}
		_ = os.RemoveAll(filepath.Join(root, name))
	}
}

func newStagingID() (string, error) {
	var b [12]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return "stg_" + hex.EncodeToString(b[:]), nil
}
