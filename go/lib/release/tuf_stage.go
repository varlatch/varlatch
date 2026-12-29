// SPDX-License-Identifier: Apache-2.0

package release

import (
	"context"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/sigstore/sigstore-go/pkg/root"
	"github.com/sigstore/sigstore-go/pkg/tuf"
)

var (
	tufRootFilePattern      = regexp.MustCompile(`^[1-9][0-9]*\.root\.json$`)
	tufSnapshotFilePattern  = regexp.MustCompile(`^([1-9][0-9]*\.)?snapshot\.json$`)
	tufTargetsFilePattern   = regexp.MustCompile(`^([1-9][0-9]*\.)?targets\.json$`)
	tufTrustedRootPattern   = regexp.MustCompile(`^([0-9a-f]{64,128}\.)?trusted_root\.json$`)
	tufMetadataRolePatterns = []*regexp.Regexp{tufRootFilePattern, tufSnapshotFilePattern, tufTargetsFilePattern, tufTrustedRootPattern}
)

// IsValidStagedTUFFile reports whether name is a single flat filename
// belonging to the Sigstore TUF metadata or trusted-root target set
// (ADR-0076 Decisions 6 & 10):
//   - <N>.root.json
//   - timestamp.json
//   - [<N>.]snapshot.json
//   - [<N>.]targets.json
//   - [<hex-hash>.]trusted_root.json
func IsValidStagedTUFFile(name string) bool {
	if name == "" || name == "." || name == ".." || strings.ContainsAny(name, `/\`) || strings.ContainsRune(name, 0) {
		return false
	}
	if name == "timestamp.json" {
		return true
	}
	for _, p := range tufMetadataRolePatterns {
		if p.MatchString(name) {
			return true
		}
	}
	return false
}

// TUFMetadataSummary holds the signed version and expiry extracted from a
// TUF metadata JSON file (root, timestamp, snapshot, or targets).
type TUFMetadataSummary struct {
	Type    string
	Version int
	Expires time.Time
}

// ParseTUFMetadataSummary extracts the signed role type, version, and expiry
// from a TUF metadata JSON document without verifying signatures (callers run
// go-tuf / sigstore-go verification before trusting the metadata).
func ParseTUFMetadataSummary(data []byte) (TUFMetadataSummary, error) {
	var env struct {
		Signed struct {
			Type    string `json:"_type"`
			Version int    `json:"version"`
			Expires string `json:"expires"`
		} `json:"signed"`
	}
	if err := json.Unmarshal(data, &env); err != nil {
		return TUFMetadataSummary{}, fmt.Errorf("release: parsing TUF metadata: %w", err)
	}
	if env.Signed.Type == "" || env.Signed.Version < 1 {
		return TUFMetadataSummary{}, fmt.Errorf("release: invalid TUF metadata type %q or version %d", env.Signed.Type, env.Signed.Version)
	}
	exp, err := time.Parse(time.RFC3339, env.Signed.Expires)
	if err != nil {
		return TUFMetadataSummary{}, fmt.Errorf("release: invalid TUF %s expiry %q: %w", env.Signed.Type, env.Signed.Expires, err)
	}
	return TUFMetadataSummary{
		Type:    env.Signed.Type,
		Version: env.Signed.Version,
		Expires: exp.UTC(),
	}, nil
}

// StagedTUFFetchOptions bounds and configures FetchTUFBundle.
type StagedTUFFetchOptions struct {
	// RepositoryURL is the TUF mirror base URL (default: tuf.DefaultMirror).
	RepositoryURL string
	// AnchorRoot is the starting TUF root.json (default: tuf.DefaultRoot()).
	AnchorRoot []byte
	// MaxFiles bounds the number of recorded TUF files (default: 32).
	MaxFiles int
	// MaxFileBytes bounds any single recorded TUF file (default: 4 MiB).
	MaxFileBytes int64
	// MaxTotalBytes bounds total recorded TUF bytes (default: 16 MiB).
	MaxTotalBytes int64
	// DisableConsistentSnapshot disables hash-prefixed targets / versioned
	// snapshots when fetching from a mirror that does not use them.
	DisableConsistentSnapshot bool
}

// FetchTUFBundle refreshes Sigstore TUF metadata and the trusted_root.json
// target through client (varlatchd's outbound policy client, never
// http.DefaultClient) and returns every downloaded TUF metadata and target
// file keyed by its flat basename, ready to be staged into
// upgrade-staging/<id>/tuf/ for offline verification by the container launcher
// (ADR-0076 Decisions 6 & 10).
func FetchTUFBundle(ctx context.Context, client *http.Client, o StagedTUFFetchOptions) (map[string][]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if client == nil {
		return nil, errors.New("release: FetchTUFBundle requires an HTTP client")
	}
	repoURL := strings.TrimRight(o.RepositoryURL, "/")
	if repoURL == "" {
		repoURL = strings.TrimRight(tuf.DefaultMirror, "/")
	}
	anchor := o.AnchorRoot
	if len(anchor) == 0 {
		anchor = tuf.DefaultRoot()
	}
	maxFiles := o.MaxFiles
	if maxFiles <= 0 {
		maxFiles = 32
	}
	maxFileBytes := o.MaxFileBytes
	if maxFileBytes <= 0 {
		maxFileBytes = 4 << 20
	}
	maxTotalBytes := o.MaxTotalBytes
	if maxTotalBytes <= 0 {
		maxTotalBytes = 16 << 20
	}

	rec := &recordingTUFFetcher{
		inner:         &ctxFetcher{ctx: ctx, client: client},
		repoURL:       repoURL,
		maxFiles:      maxFiles,
		maxFileBytes:  maxFileBytes,
		maxTotalBytes: maxTotalBytes,
		files:         map[string][]byte{},
	}

	opts := tuf.DefaultOptions().
		WithContext(ctx).
		WithRoot(anchor).
		WithRepositoryBaseURL(repoURL).
		WithDisableLocalCache().
		WithFetcher(rec)
	if o.DisableConsistentSnapshot {
		opts = opts.WithDisableConsistentSnapshot()
	}

	tc, err := tuf.New(opts)
	if err != nil {
		return nil, rec.unreachable(fmt.Errorf("release: fetching Sigstore TUF metadata: %w", err))
	}
	trBytes, err := tc.GetTarget("trusted_root.json")
	if err != nil {
		return nil, rec.unreachable(fmt.Errorf("release: fetching Sigstore trusted_root.json target: %w", err))
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if _, err := root.NewTrustedRootFromJSON(trBytes); err != nil {
		return nil, fmt.Errorf("release: fetched trusted_root.json is invalid: %w", err)
	}

	rec.mu.Lock()
	defer rec.mu.Unlock()
	if rec.recordErr != nil {
		return nil, rec.recordErr
	}
	// go-tuf iterates target hashes (a Go map of sha256/sha512) in random order
	// when constructing consistent-snapshot target URLs (<hash>.trusted_root.json).
	// Record the verified trusted_root.json under both hash prefixes and the
	// unprefixed name so offline go-tuf verification never 404s on map order.
	sum256 := sha256.Sum256(trBytes)
	sum512 := sha512.Sum512(trBytes)
	aliases := []string{
		"trusted_root.json",
		hex.EncodeToString(sum256[:]) + ".trusted_root.json",
		hex.EncodeToString(sum512[:]) + ".trusted_root.json",
	}
	for _, alias := range aliases {
		if _, exists := rec.files[alias]; exists {
			continue
		}
		if len(rec.files)+1 > rec.maxFiles {
			return nil, fmt.Errorf("release: TUF metadata exceeds %d files", rec.maxFiles)
		}
		if rec.total+int64(len(trBytes)) > rec.maxTotalBytes {
			return nil, fmt.Errorf("release: total TUF metadata exceeds %d bytes", rec.maxTotalBytes)
		}
		cp := make([]byte, len(trBytes))
		copy(cp, trBytes)
		rec.files[alias] = cp
		rec.total += int64(len(cp))
	}
	out := make(map[string][]byte, len(rec.files))
	for k, v := range rec.files {
		cp := make([]byte, len(v))
		copy(cp, v)
		out[k] = cp
	}
	return out, nil
}

type recordingTUFFetcher struct {
	inner         *ctxFetcher
	repoURL       string
	maxFiles      int
	maxFileBytes  int64
	maxTotalBytes int64

	mu        sync.Mutex
	files     map[string][]byte
	total     int64
	recordErr error
	lost      error // the last download's error, when the host was not reached
}

// unreachable is err as an UnreachableError when the download behind it only
// did not reach the host. go-tuf does not keep every error it wraps, so the
// download's own error is the cause.
func (f *recordingTUFFetcher) unreachable(err error) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.lost == nil {
		return err
	}
	return &UnreachableError{fmt.Errorf("release: fetching Sigstore TUF metadata: %w", f.lost)}
}

func (f *recordingTUFFetcher) DownloadFile(urlPath string, maxLength int64, _ time.Duration) ([]byte, error) {
	if maxLength > f.maxFileBytes {
		maxLength = f.maxFileBytes
	}
	data, lost, err := f.inner.fetch(urlPath, maxLength)
	f.mu.Lock()
	f.lost = nil
	if lost {
		f.lost = err
	}
	f.mu.Unlock()
	if err != nil {
		return nil, err
	}
	name, ok := flatTUFFilenameFromURL(f.repoURL, urlPath)
	if !ok {
		f.mu.Lock()
		f.recordErr = fmt.Errorf("release: unexpected TUF file URL %q", urlPath)
		f.mu.Unlock()
		return nil, f.recordErr
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if int64(len(data)) > f.maxFileBytes {
		f.recordErr = fmt.Errorf("release: TUF file %s exceeds %d bytes", name, f.maxFileBytes)
		return nil, f.recordErr
	}
	if prev, exists := f.files[name]; exists {
		f.total -= int64(len(prev))
	} else if len(f.files)+1 > f.maxFiles {
		f.recordErr = fmt.Errorf("release: TUF metadata exceeds %d files", f.maxFiles)
		return nil, f.recordErr
	}
	if f.total+int64(len(data)) > f.maxTotalBytes {
		f.recordErr = fmt.Errorf("release: total TUF metadata exceeds %d bytes", f.maxTotalBytes)
		return nil, f.recordErr
	}
	cp := make([]byte, len(data))
	copy(cp, data)
	f.files[name] = cp
	f.total += int64(len(cp))
	return data, nil
}

func flatTUFFilenameFromURL(repoBaseURL, rawURL string) (string, bool) {
	prefix := strings.TrimRight(repoBaseURL, "/") + "/"
	rel, ok := strings.CutPrefix(rawURL, prefix)
	if !ok {
		return "", false
	}
	rel = strings.TrimPrefix(rel, "targets/")
	if !IsValidStagedTUFFile(rel) {
		return "", false
	}
	return rel, true
}
