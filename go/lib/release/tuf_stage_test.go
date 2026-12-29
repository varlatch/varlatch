// SPDX-License-Identifier: Apache-2.0

package release_test

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/sigstore/sigstore-go/pkg/root"
	"github.com/sigstore/sigstore-go/pkg/tuf"
	"github.com/theupdateframework/go-tuf/v2/metadata"

	"github.com/varlatch/varlatch/go/lib/release"
	"github.com/varlatch/varlatch/go/lib/release/releasetest"
)

type dirTUFFetcher struct {
	dir     string
	baseURL string
}

func (f *dirTUFFetcher) DownloadFile(urlPath string, maxLength int64, _ time.Duration) ([]byte, error) {
	rel, ok := strings.CutPrefix(urlPath, strings.TrimRight(f.baseURL, "/")+"/")
	if !ok {
		return nil, fmt.Errorf("unexpected URL %q", urlPath)
	}
	rel = strings.TrimPrefix(rel, "targets/")
	if !release.IsValidStagedTUFFile(rel) {
		return nil, fmt.Errorf("invalid staged TUF filename %q", rel)
	}
	b, err := os.ReadFile(filepath.Join(f.dir, rel))
	if os.IsNotExist(err) {
		return nil, &metadata.ErrDownloadHTTP{StatusCode: http.StatusNotFound, URL: urlPath}
	}
	if err != nil {
		return nil, err
	}
	if int64(len(b)) > maxLength {
		return nil, fmt.Errorf("%s exceeds maxLength %d", rel, maxLength)
	}
	return b, nil
}

// TestOfflineBundleVerifyFromStagedTUFRoot closes the ADR-0076 Open Check:
// a release bundle with all required timestamps (CT log SCT, Rekor transparency
// log entry, and observer timestamp) is verified completely offline using a
// trusted_root.json delivered via a staged TUF update (including a v1 -> v2
// root rotation) with zero network access during verification.
func TestOfflineBundleVerifyFromStagedTUFRoot(t *testing.T) {
	now := time.Now().UTC()
	sig := releasetest.New()

	// Build a runtime TUF repository anchored at v1, rotate root v1 -> v2,
	// and publish the runtime Sigstore trusted root as the target.
	repo := releasetest.NewTUF(sig.TrustedRootJSON(), now)
	v1Root := repo.RootV1()
	repo.RotateRoot(now)

	// Fetch staged TUF files over loopback HTTP (simulating varlatchd staging).
	srv := httptest.NewServer(repo.HTTPHandler())
	t.Cleanup(srv.Close)

	stagedFiles, err := release.FetchTUFBundle(context.Background(), srv.Client(), release.StagedTUFFetchOptions{
		RepositoryURL: srv.URL,
		AnchorRoot:    v1Root,
	})
	if err != nil {
		t.Fatalf("FetchTUFBundle: %v", err)
	}
	if _, ok := stagedFiles["2.root.json"]; !ok {
		t.Fatalf("expected 2.root.json in staged TUF files, got keys: %v", mapKeys(stagedFiles))
	}
	if _, ok := stagedFiles["timestamp.json"]; !ok {
		t.Fatalf("expected timestamp.json in staged TUF files")
	}

	// Shut down the server before offline verification to prove zero network access.
	srv.Close()

	stagedDir := t.TempDir()
	for name, data := range stagedFiles {
		if err := os.WriteFile(filepath.Join(stagedDir, name), data, 0o444); err != nil {
			t.Fatal(err)
		}
	}

	// Run sigstore-go/pkg/tuf completely offline against stagedDir.
	cacheDir := t.TempDir()
	offlineOpts := tuf.DefaultOptions().
		WithRoot(v1Root).
		WithRepositoryBaseURL(srv.URL).
		WithCachePath(cacheDir).
		WithFetcher(&dirTUFFetcher{dir: stagedDir, baseURL: srv.URL})
	tc, err := tuf.New(offlineOpts)
	if err != nil {
		t.Fatalf("offline tuf.New: %v", err)
	}
	trBytes, err := tc.GetTarget("trusted_root.json")
	if err != nil {
		t.Fatalf("offline GetTarget(trusted_root.json): %v", err)
	}
	tr, err := root.NewTrustedRootFromJSON(trBytes)
	if err != nil {
		t.Fatalf("NewTrustedRootFromJSON: %v", err)
	}

	// Sign a release SHA256SUMS document with Fulcio cert + CT SCT + Rekor SET
	// (all required timestamps) and verify it offline against the staged root.
	const version = "1.2.3"
	artifact := []byte("fake-release-binary-bytes\n")
	sums := releasetest.Sums(map[string][]byte{
		"varlatchd-" + version + "-linux-amd64": artifact,
	})
	bundleJSON := sig.Sign(sums, release.Identity(version), release.Issuer)

	verifier, err := release.NewVerifier(tr)
	if err != nil {
		t.Fatalf("NewVerifier: %v", err)
	}
	parsed, err := verifier.VerifySums(version, sums, bundleJSON)
	if err != nil {
		t.Fatalf("offline VerifySums failed: %v", err)
	}
	if _, ok := parsed["varlatchd-"+version+"-linux-amd64"]; !ok {
		t.Fatalf("expected varlatchd entry in parsed sums: %v", parsed)
	}
}

type failingTransport struct{ err error }

func (f failingTransport) RoundTrip(*http.Request) (*http.Response, error) { return nil, f.err }

// Only a repository that is not reached, or does not give its whole answer,
// is unreachable: metadata that does not verify is not.
func TestFetchTUFBundleUnreachable(t *testing.T) {
	now := time.Now().UTC()
	sig := releasetest.New()
	repo := releasetest.NewTUF(sig.TrustedRootJSON(), now)
	other := releasetest.NewTUF(sig.TrustedRootJSON(), now)
	srv := httptest.NewServer(repo.HTTPHandler())
	t.Cleanup(srv.Close)
	busy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "timestamp.json") {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		repo.HTTPHandler().ServeHTTP(w, r)
	}))
	t.Cleanup(busy.Close)
	denied := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusForbidden) }))
	t.Cleanup(denied.Close)
	cause := errors.New("no route")
	for name, c := range map[string]struct {
		client      *http.Client
		url         string
		root        []byte
		unreachable bool
	}{
		"no route":     {&http.Client{Transport: failingTransport{cause}}, srv.URL, repo.RootV1(), true},
		"busy":         {srv.Client(), busy.URL, repo.RootV1(), true},
		"denied":       {srv.Client(), denied.URL, repo.RootV1(), false},
		"another root": {srv.Client(), srv.URL, other.RootV1(), false},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			_, err := release.FetchTUFBundle(context.Background(), c.client, release.StagedTUFFetchOptions{RepositoryURL: c.url, AnchorRoot: c.root})
			var ue *release.UnreachableError
			if err == nil || errors.As(err, &ue) != c.unreachable {
				t.Fatalf("unreachable is not %v: %v", c.unreachable, err)
			}
			if name == "no route" && !errors.Is(err, cause) {
				t.Errorf("the cause is lost: %v", err)
			}
		})
	}
}

func TestFetchTUFBundleBoundsAndValidation(t *testing.T) {
	now := time.Now().UTC()
	sig := releasetest.New()
	repo := releasetest.NewTUF(sig.TrustedRootJSON(), now)
	v1Root := repo.RootV1()
	repo.RotateRoot(now)

	srv := httptest.NewServer(repo.HTTPHandler())
	t.Cleanup(srv.Close)

	if _, err := release.FetchTUFBundle(context.Background(), srv.Client(), release.StagedTUFFetchOptions{
		RepositoryURL: srv.URL,
		AnchorRoot:    v1Root,
		MaxFileBytes:  64,
	}); err == nil {
		t.Fatal("expected MaxFileBytes failure")
	}

	if _, err := release.FetchTUFBundle(context.Background(), srv.Client(), release.StagedTUFFetchOptions{
		RepositoryURL: srv.URL,
		AnchorRoot:    v1Root,
		MaxTotalBytes: 256,
	}); err == nil {
		t.Fatal("expected MaxTotalBytes failure")
	}

	if _, err := release.FetchTUFBundle(context.Background(), srv.Client(), release.StagedTUFFetchOptions{
		RepositoryURL: srv.URL,
		AnchorRoot:    v1Root,
		MaxFiles:      2,
	}); err == nil {
		t.Fatal("expected MaxFiles failure")
	}
}

func TestIsValidStagedTUFFile(t *testing.T) {
	valid := []string{
		"1.root.json",
		"14.root.json",
		"timestamp.json",
		"snapshot.json",
		"3.snapshot.json",
		"targets.json",
		"12.targets.json",
		"trusted_root.json",
		strings.Repeat("a", 64) + ".trusted_root.json",
		strings.Repeat("0", 128) + ".trusted_root.json",
	}
	for _, name := range valid {
		if !release.IsValidStagedTUFFile(name) {
			t.Errorf("IsValidStagedTUFFile(%q) = false, want true", name)
		}
	}
	invalid := []string{
		"",
		".",
		"..",
		"0.root.json",
		"root.json",
		"../1.root.json",
		"targets/trusted_root.json",
		"1.root.json.bak",
		"evil.json",
		"SHA256SUMS",
		strings.Repeat("A", 64) + ".trusted_root.json",
		strings.Repeat("a", 63) + ".trusted_root.json",
	}
	for _, name := range invalid {
		if release.IsValidStagedTUFFile(name) {
			t.Errorf("IsValidStagedTUFFile(%q) = true, want false", name)
		}
	}
}

func mapKeys(m map[string][]byte) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	return out
}
