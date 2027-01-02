// SPDX-License-Identifier: Apache-2.0

package hosted

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/varlatch/varlatch/go/lib/backup"
)

// Downloads ("Downloads"): a presigned GET of one archive version, or the
// Archive Read Key's GET of one version, written to a new file. Every
// download is bounded:
//
//   - the expected size and SHA-256 come from the local progress record,
//     never from the answer alone; on a bare machine, from the service's
//     listing (or the provider's version listing), refused above the
//     archive file's real upper bound;
//   - free space for the expected size is checked before the first byte;
//   - a Content-Length that differs from the expected size refuses the
//     download before the body is read;
//   - the body is written through a limit of the expected size plus one
//     byte: the extra byte stops the write, the partial file is removed,
//     and the download is refused; a shorter body is refused too;
//   - the SHA-256 is checked before the file is put in place, and the file
//     is put in place by a link that never replaces anything;
//   - the version is bound twice: the presigned URL must name exactly the
//     expected version (its one versionId parameter, checked before the
//     request is made), and the answer's x-amz-version-id must be that
//     version (a missing header refuses the download before its body is
//     read). The size and SHA-256 alone do not tell two versions with the
//     same bytes apart, and a check is recorded against one version;
//   - an answer's headers must come within 30 seconds of the request, a
//     transfer with no progress for 60 seconds ends, and each has an
//     overall deadline of 10 minutes plus one second per 256 KiB;
//   - redirects are refused, and the address check runs on the connection.
//
// A failure names the step and what went wrong only: never a URL.

// Expect is what a download must be.
type Expect struct {
	// Size is the exact size in bytes.
	Size int64
	// SHA256 is the hex SHA-256; "" only on a bare machine with the
	// Archive Read Key, which has no other record of the bytes: the
	// archive's own seal is then the check (restore opens it).
	SHA256 string
	// VersionID is the version the download must be: required for a
	// presigned URL (Storage.Fetch), whose URL and answer must both name
	// it. The Archive Read Key's read names its version itself.
	VersionID string
}

// Received is what a download wrote.
type Received struct {
	Size   int64
	SHA256 string
}

// freeSpace is freeBytes (tests replace it).
var freeSpace = freeBytes

// responseHeaderTimeout bounds the wait for an answer's headers on both
// download transports (tests shorten it).
var responseHeaderTimeout = 30 * time.Second

// newDownloads is the storage transport of a download: NewStorage's,
// with the answer's headers bounded.
func newDownloads(o StorageOptions) *Storage {
	s := NewStorage(o)
	if t, ok := s.client.Transport.(*http.Transport); ok {
		t.ResponseHeaderTimeout = responseHeaderTimeout
	}
	return s
}

// headerVersion is the version header S3 and B2 answer a versioned read
// with.
const headerVersion = "X-Amz-Version-Id"

// urlVersion is the one versionId parameter of a presigned URL's query; ok is
// false when there is none, or several, or when any pair of the query is
// malformed: every pair is key=value, with its '='. The query is parsed by
// hand: url.Query drops a malformed pair (a bad escape, a semicolon), so a
// second versionId could hide in one that the storage reads otherwise.
func urlVersion(u *url.URL) (string, bool) {
	if u.RawQuery == "" || u.ForceQuery {
		return "", false
	}
	version, count := "", 0
	for _, pair := range strings.Split(u.RawQuery, "&") {
		if pair == "" || strings.Contains(pair, ";") {
			return "", false
		}
		rawKey, rawValue, ok := strings.Cut(pair, "=")
		if !ok {
			return "", false
		}
		key, err := url.QueryUnescape(rawKey)
		if err != nil || key == "" {
			return "", false
		}
		value, err := url.QueryUnescape(rawValue)
		if err != nil {
			return "", false
		}
		if key == "versionId" {
			version, count = value, count+1
		}
	}
	if count != 1 || version == "" {
		return "", false
	}
	return version, true
}

// ErrDownloadSpace is a download refused for the space it needs.
var ErrDownloadSpace = errors.New("not enough free space for the archive")

// check refuses an expectation no download may have.
func (e Expect) check(route Route) error {
	if e.Size < 1 || e.Size > backup.MaxFileBytes {
		return malformed(route, 0, "the archive's size is outside what an archive can be")
	}
	if e.SHA256 != "" && !sha256Pattern.MatchString(e.SHA256) {
		return malformed(route, 0, "the archive's SHA-256 is not valid")
	}
	return nil
}

// Fetch GETs the presigned URL into out, a new file (0600), bounded as
// above. Nothing is sent but the request: no Authorization, no cookies.
func (s *Storage) Fetch(ctx context.Context, rawURL string, exp Expect, out string) (Received, error) {
	if err := exp.check(RouteFetch); err != nil {
		return Received{}, err
	}
	u, ok := storageURL(rawURL)
	if !ok {
		return Received{}, malformed(RouteFetch, 0, "the download URL is not an https URL")
	}
	if exp.VersionID == "" {
		return Received{}, malformed(RouteFetch, 0, "no version is expected of the download")
	}
	if v, ok := urlVersion(u); !ok || v != exp.VersionID {
		return Received{}, malformed(RouteFetch, 0, "the download URL does not name exactly the expected version")
	}
	if err := roomFor(out, exp.Size); err != nil {
		return Received{}, err
	}
	ctx, cancel := context.WithTimeout(ctx, transferDeadline(exp.Size))
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return Received{}, &Failure{Kind: KindRetry, Route: RouteFetch, Reason: "the request could not be made"}
	}
	resp, err := s.client.Do(req)
	if err != nil {
		return Received{}, &Failure{Kind: KindRetry, Route: RouteFetch, Reason: netReason(err)}
	}
	defer resp.Body.Close()
	if err := fetchAnswer(RouteFetch, resp.StatusCode, resp.ContentLength, exp); err != nil {
		return Received{}, err
	}
	if err := answerVersion(RouteFetch, resp.Header.Values(headerVersion), exp.VersionID); err != nil {
		return Received{}, err
	}
	return receive(ctx, cancel, resp.Body, exp, out, s.stall, RouteFetch)
}

// fetchAnswer refuses an answer before its body is read: anything but
// 200 (a 3xx is never followed), and a Content-Length other than the
// expected size.
func fetchAnswer(route Route, status int, contentLength int64, exp Expect) error {
	switch {
	case status >= 300 && status <= 399:
		return &Failure{Kind: KindRetry, Route: route, Status: status, Reason: "a redirect, refused"}
	case status == http.StatusNotFound:
		return &Failure{Kind: KindRetry, Route: route, Status: status, Reason: "not found"}
	case status == http.StatusForbidden || status == http.StatusUnauthorized:
		return &Failure{Kind: KindRetry, Route: route, Status: status, Reason: "refused"}
	case status != http.StatusOK:
		return &Failure{Kind: KindRetry, Route: route, Status: status, Reason: "the storage did not serve the archive"}
	case contentLength >= 0 && contentLength != exp.Size:
		return malformed(route, status, "the download's Content-Length is not the archive's size")
	}
	return nil
}

// answerVersion refuses an answer that does not name exactly the
// expected version in its one x-amz-version-id header: missing, empty,
// repeated or another.
func answerVersion(route Route, values []string, want string) error {
	switch {
	case len(values) == 0 || values[0] == "":
		return malformed(route, http.StatusOK, "the answer names no version")
	case len(values) != 1 || values[0] != want:
		return malformed(route, http.StatusOK, "the answer is another version")
	}
	return nil
}

// roomFor refuses a download the file system has no room for, before the
// first byte.
func roomFor(out string, size int64) error {
	if free, known := freeSpace(filepath.Dir(out)); known && free < uint64(size) {
		return fmt.Errorf("%w (%d bytes needed, %d free in %s)", ErrDownloadSpace, size, free, filepath.Dir(out))
	}
	return nil
}

// receive writes body to out through a partial file beside it: at most
// exp.Size + 1 bytes are read, the size and the SHA-256 are checked, and
// only then is the file linked into place (never over another file). Any
// failure removes the partial file.
func receive(ctx context.Context, cancel func(), body io.Reader, exp Expect, out string, stall time.Duration, route Route) (Received, error) {
	suffix := make([]byte, 6)
	if _, err := rand.Read(suffix); err != nil {
		return Received{}, err
	}
	partial := fmt.Sprintf("%s.partial-%x", out, suffix)
	f, err := os.OpenFile(partial, os.O_WRONLY|os.O_CREATE|os.O_EXCL|noFollow, 0o600)
	if err != nil {
		return Received{}, err
	}
	// The partial name goes in every case: after a link, the archive is
	// at out.
	defer os.Remove(partial)
	progress := &watched{r: io.LimitReader(body, exp.Size+1)}
	stop := progress.watch(ctx, cancel, stall)
	h := sha256.New()
	n, err := io.Copy(io.MultiWriter(f, h), progress)
	stop()
	if err != nil {
		f.Close()
		reason := netReason(err)
		if progress.stalled.Load() || errors.Is(err, errAnswerStalled) {
			reason = "no progress for 60 seconds"
		}
		var pe *os.PathError
		if errors.As(err, &pe) {
			// The write, not the network: the disk.
			return Received{}, fmt.Errorf("the download could not be written: %w", pe.Err)
		}
		return Received{}, &Failure{Kind: KindRetry, Route: route, Reason: reason}
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return Received{}, err
	}
	if err := f.Close(); err != nil {
		return Received{}, err
	}
	switch {
	case n > exp.Size:
		return Received{}, malformed(route, 0, "the download is longer than the archive's size")
	case n < exp.Size:
		return Received{}, &Failure{Kind: KindRetry, Route: route, Reason: "the download ended before the archive's size"}
	}
	sum := hex.EncodeToString(h.Sum(nil))
	if exp.SHA256 != "" && sum != exp.SHA256 {
		return Received{}, malformed(route, 0, "the download's SHA-256 is not the archive's")
	}
	if err := os.Link(partial, out); err != nil {
		if errors.Is(err, os.ErrExist) {
			return Received{}, fmt.Errorf("%s exists: a download is written to a new file only", out)
		}
		return Received{}, err
	}
	if err := backup.SyncDir(filepath.Dir(out)); err != nil {
		return Received{}, err
	}
	return Received{Size: n, SHA256: sum}, nil
}
