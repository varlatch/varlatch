// SPDX-License-Identifier: Apache-2.0

package hosted

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/varlatch/varlatch/go/lib/backup"
)

// The download bounds (ADR-0040 "Downloads", C7's "a download longer than the
// expected size", P10's "then the download bounds"): data files under
// testdata/conformance/v1/downloads, generated from the table below (go test
// ./lib/backup/hosted -run TestGenerateDownloadVectors -update), never edited
// by hand, and each case replayed through Storage.Fetch against a TLS storage
// server.
//
// A case is what the storage serves for a presigned GET and what the
// client expects (the record's size and SHA-256): the outcome, and whether
// anything is left at the output path (never a partial file).

// downloadCase is one case.
type downloadCase struct {
	Name string `json:"name"`
	// Status and Headers are the storage's answer; ContentLength is
	// "exact", "none" (a chunked body), or a number of bytes.
	Status        int               `json:"status"`
	Headers       map[string]string `json:"headers,omitempty"`
	ContentLength string            `json:"contentLength"`
	// Body is "exact" (the archive's bytes), "plus1", "minus1" or
	// "other" (other bytes of the same size), "huge" (the archive's bytes
	// and 1 MiB more).
	Body string `json:"body"`
	// Expect is the expectation: "record" (the archive's size and
	// SHA-256), "size0", "oversize", "size-only" (a bare machine with the
	// Archive Read Key: no SHA-256).
	Expect string `json:"expect"`
	// URL is "https" (the storage's), "http", "userinfo", "redirect"
	// (a 302 to a second server, which must never be asked).
	URL string `json:"url"`
	// Version is how the version is named: "" (the URL's one versionId
	// and the answer's x-amz-version-id are the expected version),
	// "url-other", "url-none" or "url-twice" (the URL names another, none
	// or two; the answer names the expected one: refused before any
	// request), "answer-none" or "answer-other" (the URL is right, the
	// answer names none or another).
	Version string `json:"version,omitempty"`
	// Before is a condition set up first: "" or "out-exists",
	// "no-space", "address-refused".
	Before  string `json:"before,omitempty"`
	Outcome string `json:"outcome"`
	// Leaves is "file" (the archive at the output path, its SHA-256 the
	// archive's) or "nothing" (no file at all, no partial file).
	Leaves string `json:"leaves"`
}

type downloadFile struct {
	Vector string         `json:"vector"`
	Title  string         `json:"title"`
	Source string         `json:"source"`
	Note   string         `json:"note,omitempty"`
	Cases  []downloadCase `json:"cases"`
}

func generatedDownloads() []downloadFile {
	src := "ADR-0040"
	ok, bad, retry := "accepted", "malformed", "retry"
	c7 := []downloadCase{
		{Name: "the archive, Content-Length exact", Status: 200, ContentLength: "exact", Body: "exact", Expect: "record", URL: "https", Outcome: ok, Leaves: "file"},
		{Name: "the archive, chunked (no Content-Length)", Status: 200, ContentLength: "none", Body: "exact", Expect: "record", URL: "https", Outcome: ok, Leaves: "file"},
		{Name: "Content-Length one byte more: refused before the body", Status: 200, ContentLength: "plus1", Body: "plus1", Expect: "record", URL: "https", Outcome: bad, Leaves: "nothing"},
		{Name: "Content-Length one byte less: refused before the body", Status: 200, ContentLength: "minus1", Body: "minus1", Expect: "record", URL: "https", Outcome: bad, Leaves: "nothing"},
		{Name: "a chunked body one byte longer: the extra byte stops the write", Status: 200, ContentLength: "none", Body: "plus1", Expect: "record", URL: "https", Outcome: bad, Leaves: "nothing"},
		{Name: "a chunked body 1 MiB longer: the write stops at size + 1", Status: 200, ContentLength: "none", Body: "huge", Expect: "record", URL: "https", Outcome: bad, Leaves: "nothing"},
		{Name: "a chunked body one byte shorter", Status: 200, ContentLength: "none", Body: "minus1", Expect: "record", URL: "https", Outcome: retry, Leaves: "nothing"},
		{Name: "other bytes of the same size: the SHA-256 refuses them", Status: 200, ContentLength: "exact", Body: "other", Expect: "record", URL: "https", Outcome: bad, Leaves: "nothing"},
		{Name: "a bare machine's key download: size only, other bytes kept for the seal to judge", Status: 200, ContentLength: "exact", Body: "other", Expect: "size-only", URL: "https", Outcome: ok, Leaves: "file"},
		{Name: "a bare machine's key download: one byte more is still refused", Status: 200, ContentLength: "none", Body: "plus1", Expect: "size-only", URL: "https", Outcome: bad, Leaves: "nothing"},
		{Name: "a URL for another version, the same bytes: refused before any request", Status: 200, ContentLength: "exact", Body: "exact", Expect: "record", URL: "https", Version: "url-other", Outcome: bad, Leaves: "nothing"},
		{Name: "a URL naming no version: refused before any request", Status: 200, ContentLength: "exact", Body: "exact", Expect: "record", URL: "https", Version: "url-none", Outcome: bad, Leaves: "nothing"},
		{Name: "a URL naming two versions: refused before any request", Status: 200, ContentLength: "exact", Body: "exact", Expect: "record", URL: "https", Version: "url-twice", Outcome: bad, Leaves: "nothing"},
		{Name: "an answer naming no version: refused", Status: 200, ContentLength: "exact", Body: "exact", Expect: "record", URL: "https", Version: "answer-none", Outcome: bad, Leaves: "nothing"},
		{Name: "an answer naming another version, the same bytes: refused", Status: 200, ContentLength: "exact", Body: "exact", Expect: "record", URL: "https", Version: "answer-other", Outcome: bad, Leaves: "nothing"},
	}
	p10 := []downloadCase{
		{Name: "a redirect is never followed", Status: 302, ContentLength: "exact", Body: "exact", Expect: "record", URL: "redirect", Outcome: retry, Leaves: "nothing"},
		{Name: "not found", Status: 404, ContentLength: "exact", Body: "exact", Expect: "record", URL: "https", Outcome: retry, Leaves: "nothing"},
		{Name: "refused", Status: 403, ContentLength: "exact", Body: "exact", Expect: "record", URL: "https", Outcome: retry, Leaves: "nothing"},
		{Name: "an http URL: refused before any request", Status: 200, ContentLength: "exact", Body: "exact", Expect: "record", URL: "http", Outcome: bad, Leaves: "nothing"},
		{Name: "a URL with user information: refused before any request", Status: 200, ContentLength: "exact", Body: "exact", Expect: "record", URL: "userinfo", Outcome: bad, Leaves: "nothing"},
		{Name: "an expected size of 0: refused before any request", Status: 200, ContentLength: "exact", Body: "exact", Expect: "size0", URL: "https", Outcome: bad, Leaves: "nothing"},
		{Name: "an expected size above an archive's bound: refused before any request", Status: 200, ContentLength: "exact", Body: "exact", Expect: "oversize", URL: "https", Outcome: bad, Leaves: "nothing"},
		{Name: "the output path exists: never replaced", Status: 200, ContentLength: "exact", Body: "exact", Expect: "record", URL: "https", Before: "out-exists", Outcome: "error", Leaves: "kept"},
		{Name: "no room for the expected size: refused before the first byte", Status: 200, ContentLength: "exact", Body: "exact", Expect: "record", URL: "https", Before: "no-space", Outcome: "error", Leaves: "nothing"},
		{Name: "an address the check refuses: no connection", Status: 200, ContentLength: "exact", Body: "exact", Expect: "record", URL: "https", Before: "address-refused", Outcome: retry, Leaves: "nothing"},
	}
	return []downloadFile{
		{Vector: "C7-download", Title: "A download longer, shorter or other than expected", Source: src, Cases: c7},
		{Vector: "P10-download", Title: "The download's transfer rules", Source: src, Cases: p10},
	}
}

func downloadDir() string { return filepath.Join("testdata", "conformance", "v1", "downloads") }

// TestGenerateDownloadVectors writes the files with -update, and otherwise
// checks the files are what the table generates.
func TestGenerateDownloadVectors(t *testing.T) {
	if *update {
		os.MkdirAll(downloadDir(), 0o755)
	}
	for _, f := range generatedDownloads() {
		b, err := json.MarshalIndent(f, "", "  ")
		if err != nil {
			t.Fatal(err)
		}
		b = append(b, '\n')
		path := filepath.Join(downloadDir(), f.Vector+".json")
		if *update {
			if err := os.WriteFile(path, b, 0o644); err != nil {
				t.Fatal(err)
			}
			continue
		}
		disk, err := os.ReadFile(path)
		if err != nil || string(disk) != string(b) {
			t.Errorf("%s is not what the table generates: run go test ./lib/backup/hosted -run TestGenerateDownloadVectors -update", path)
		}
	}
}

// TestDownloadVectors replays every case through Storage.Fetch.
func TestDownloadVectors(t *testing.T) {
	entries, err := os.ReadDir(downloadDir())
	if err != nil {
		t.Fatal(err)
	}
	archive := []byte(strings.Repeat("archive-bytes-", 2000))
	sum := sha256.Sum256(archive)
	digest := hex.EncodeToString(sum[:])
	var current downloadCase
	var elsewhere atomic.Int32
	other := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		elsewhere.Add(1)
		w.Write(archive)
	}))
	defer other.Close()
	var asked atomic.Int32
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c := current
		asked.Add(1)
		switch c.Version {
		case "answer-none":
		case "answer-other":
			w.Header().Set("x-amz-version-id", "v2")
		default:
			w.Header().Set("x-amz-version-id", "v1")
		}
		if r.Header.Get("Authorization") != "" || r.Header.Get("Cookie") != "" {
			w.WriteHeader(400)
			return
		}
		body := archive
		switch c.Body {
		case "plus1":
			body = append(append([]byte{}, archive...), 'x')
		case "minus1":
			body = archive[:len(archive)-1]
		case "other":
			body = []byte(strings.Repeat("X", len(archive)))
		case "huge":
			body = append(append([]byte{}, archive...), make([]byte, 1<<20)...)
		}
		if c.URL == "redirect" {
			w.Header().Set("Location", other.URL+"/get")
		}
		switch c.ContentLength {
		case "exact":
			w.Header().Set("Content-Length", strconv.Itoa(len(archive)))
		case "plus1":
			w.Header().Set("Content-Length", strconv.Itoa(len(archive)+1))
		case "minus1":
			w.Header().Set("Content-Length", strconv.Itoa(len(archive)-1))
		}
		if c.ContentLength == "exact" && len(body) != len(archive) {
			body = body[:min(len(body), len(archive))]
		}
		w.WriteHeader(c.Status)
		if c.ContentLength == "none" {
			// Chunked: flushed in pieces, so no length is known.
			for i := 0; i < len(body); i += 4096 {
				w.Write(body[i:min(i+4096, len(body))])
				w.(http.Flusher).Flush()
			}
			return
		}
		w.Write(body)
	}))
	defer srv.Close()
	pool := srv.Client().Transport.(*http.Transport).TLSClientConfig.RootCAs
	pool.AddCert(other.Certificate())
	count := 0
	for _, e := range entries {
		raw, err := os.ReadFile(filepath.Join(downloadDir(), e.Name()))
		if err != nil {
			t.Fatal(err)
		}
		var f downloadFile
		if err := json.Unmarshal(raw, &f); err != nil {
			t.Fatalf("%s: %v", e.Name(), err)
		}
		for _, c := range f.Cases {
			count++
			t.Run(f.Vector+"/"+c.Name, func(t *testing.T) {
				current = c
				elsewhere.Store(0)
				asked.Store(0)
				check := AddressCheck(allowAll)
				if c.Before == "address-refused" {
					check = func(string, int, netip.Addr) error { return errors.New("no") }
				}
				st := NewStorage(StorageOptions{RootCAs: pool, Check: check})
				exp := Expect{Size: int64(len(archive)), SHA256: digest, VersionID: "v1"}
				switch c.Expect {
				case "size0":
					exp.Size = 0
				case "oversize":
					exp.Size = backup.MaxFileBytes + 1
				case "size-only":
					exp.SHA256 = ""
				}
				url := srv.URL + "/get/x?versionId=v1&sig=s"
				switch c.Version {
				case "url-other":
					url = srv.URL + "/get/x?versionId=v2&sig=s"
				case "url-none":
					url = srv.URL + "/get/x?sig=s"
				case "url-twice":
					url = srv.URL + "/get/x?versionId=v1&versionId=v2&sig=s"
				}
				switch c.URL {
				case "http":
					url = strings.Replace(url, "https://", "http://", 1)
				case "userinfo":
					url = strings.Replace(url, "https://", "https://u:p@", 1)
				}
				dir := t.TempDir()
				out := filepath.Join(dir, "a.vltbak")
				switch c.Before {
				case "out-exists":
					os.WriteFile(out, []byte("mine"), 0o600)
				case "no-space":
					freeSpace = func(string) (uint64, bool) { return 100, true }
					defer func() { freeSpace = freeBytes }()
				}
				got, err := st.Fetch(context.Background(), url, exp, out)
				if outcome := fetchOutcome(err); outcome != c.Outcome {
					t.Fatalf("outcome %q (%v), want %q", outcome, err, c.Outcome)
				}
				if err != nil && strings.Contains(err.Error(), "sig=s") {
					t.Fatalf("the error names the URL: %v", err)
				}
				if elsewhere.Load() != 0 {
					t.Fatal("a redirect was followed")
				}
				if strings.HasPrefix(c.Version, "url-") && asked.Load() != 0 {
					t.Fatal("a URL for another version was asked")
				}
				names, _ := os.ReadDir(dir)
				switch c.Leaves {
				case "file":
					b, rerr := os.ReadFile(out)
					s := sha256.Sum256(b)
					if rerr != nil || len(names) != 1 || got.SHA256 != hex.EncodeToString(s[:]) || got.Size != exp.Size {
						t.Fatalf("left %v %v, received %+v", names, rerr, got)
					}
					if info, _ := os.Stat(out); runtime.GOOS != "windows" && info.Mode().Perm() != 0o600 {
						t.Fatalf("mode %v", info.Mode())
					}
				case "kept":
					if b, _ := os.ReadFile(out); string(b) != "mine" || len(names) != 1 {
						t.Fatalf("the file there was touched: %q %v", b, names)
					}
				default:
					if len(names) != 0 {
						t.Fatalf("left %v", names)
					}
				}
			})
		}
	}
	if count < 20 {
		t.Fatalf("only %d cases ran", count)
	}
}

func fetchOutcome(err error) string {
	if err == nil {
		return "accepted"
	}
	var f *Failure
	if errors.As(err, &f) {
		switch f.Kind {
		case KindMalformed:
			return "malformed"
		case KindRetry:
			return "retry"
		}
		return fmt.Sprintf("kind %d", f.Kind)
	}
	return "error"
}

// countingReader serves bytes up to a cap, counting what was read.
type countingReader struct {
	n, cap int64
}

func (c *countingReader) Read(p []byte) (int, error) {
	if c.n >= c.cap {
		return 0, io.EOF
	}
	k := int64(len(p))
	if c.n+k > c.cap {
		k = c.cap - c.n
	}
	for i := range p[:k] {
		p[i] = 'x'
	}
	c.n += k
	return int(k), nil
}

// TestDownloadStopsAtSizePlusOne: a body far longer than expected is read
// no further than the expected size plus one byte, and nothing is left.
func TestDownloadStopsAtSizePlusOne(t *testing.T) {
	body := &countingReader{cap: 64 << 20}
	out := filepath.Join(t.TempDir(), "a")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	_, err := receive(ctx, cancel, body, Expect{Size: 1000}, out, time.Minute, RouteFetch)
	if fetchOutcome(err) != "malformed" || body.n != 1001 {
		t.Fatalf("%v, %d bytes read", err, body.n)
	}
	if names, _ := os.ReadDir(filepath.Dir(out)); len(names) != 0 {
		t.Fatalf("left %v", names)
	}
}
