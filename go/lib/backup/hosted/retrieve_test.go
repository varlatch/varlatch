// SPDX-License-Identifier: Apache-2.0

package hosted

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/varlatch/varlatch/go/lib/backup"
)

// Retrieval with a read credential: on a configured host, exactly the
// confirmed version and bytes; on a bare machine, the listing's (token) or
// the one locked version (key).

type fakeReadService struct {
	srv      *httptest.Server
	store    *httptest.Server
	body     []byte
	answer   func(id string) string // the download answer's members
	gets     atomic.Int32
	pages    atomic.Int32
	tokenErr string
	// query, when set, is the presigned URL's query for id (default: the
	// answer's version, then a signature).
	query func(id string) string
	// header, when set, is the storage's x-amz-version-id values for the
	// URL's query (default: the version the URL names).
	header func(q url.Values) []string
}

func newFakeReadService(t *testing.T, body []byte) (*fakeReadService, *Control, StorageOptions) {
	t.Helper()
	f := &fakeReadService{body: body}
	f.store = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.gets.Add(1)
		vs := r.URL.Query()["versionId"]
		if f.header != nil {
			vs = f.header(r.URL.Query())
		}
		for _, v := range vs {
			w.Header().Add("x-amz-version-id", v)
		}
		w.Write(f.body)
	}))
	t.Cleanup(f.store.Close)
	sum := sha256.Sum256(body)
	digest := hex.EncodeToString(sum[:])
	f.answer = func(id string) string {
		return fmt.Sprintf(`"versionId":"v-%s","size":%d,"sha256":"%s"`, id[:4], len(body), digest)
	}
	f.srv = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+testToken() {
			w.WriteHeader(401)
			w.Write([]byte(`{"error":{"code":"INVALID_CREDENTIAL","message":"m","requestId":"5f0e2a1c-3b4d-4e5f-8a6b-7c8d9e0f1a2b"}}`))
			return
		}
		ts := FormatTimestamp(time.Now().Add(-time.Minute))
		until := FormatTimestamp(time.Now().Add(90 * 24 * time.Hour))
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/v1/archives":
			// Two pages: the archive is on the second.
			f.pages.Add(1)
			if r.URL.Query().Get("cursor") == "" {
				fmt.Fprintf(w, `{"archives":[{"archiveId":"1b3a4c5d-6e7f-4a8b-9c0d-1e2f3a4b5c6d","confirmed":{%s,"deliveredAt":"%s","retainUntil":"%s"}}],"nextCursor":"c1"}`, f.answer("1b3a"), ts, until)
				return
			}
			fmt.Fprintf(w, `{"archives":[{"archiveId":"0b3a4c5d-6e7f-4a8b-9c0d-1e2f3a4b5c6d","confirmed":{%s,"deliveredAt":"%s","retainUntil":"%s"}}],"nextCursor":null}`, f.answer("0b3a"), ts, until)
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/download"):
			id := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/v1/archives/"), "/download")
			if id == "2b3a4c5d-6e7f-4a8b-9c0d-1e2f3a4b5c6d" {
				w.WriteHeader(404)
				w.Write([]byte(`{"error":{"code":"ARCHIVE_UNKNOWN","message":"m","requestId":"5f0e2a1c-3b4d-4e5f-8a6b-7c8d9e0f1a2b"}}`))
				return
			}
			q := "versionId=v-" + id[:4] + "&sig=s"
			if f.query != nil {
				q = f.query(id)
			}
			fmt.Fprintf(w, `{"url":"%s/get/%s?%s","expiresAt":"%s",%s}`, f.store.URL, id, q, FormatTimestamp(time.Now().Add(time.Minute)), f.answer(id))
		default:
			w.WriteHeader(404)
		}
	}))
	t.Cleanup(f.srv.Close)
	pool := f.srv.Client().Transport.(*http.Transport).TLSClientConfig.RootCAs
	pool.AddCert(f.store.Certificate())
	ctl, err := NewControl(f.srv.URL, Options{RootCAs: pool})
	if err != nil {
		t.Fatal(err)
	}
	return f, ctl, StorageOptions{RootCAs: pool, Check: allowAll}
}

func testToken() string { return "vlbt_" + strings.Repeat("k", 43) }

func TestRetrieveRecordedWithAToken(t *testing.T) {
	body := []byte(strings.Repeat("archive", 3000))
	f, ctl, opts := newFakeReadService(t, body)
	sum := sha256.Sum256(body)
	rec := Recorded{VersionID: "v-0b3a", Size: int64(len(body)), SHA256: hex.EncodeToString(sum[:])}
	r := Retrieval{Credential: ReadCredential{Token: []byte(testToken())}, Control: ctl, Storage: opts}
	id := "0b3a4c5d-6e7f-4a8b-9c0d-1e2f3a4b5c6d"
	ctx := context.Background()
	got, err := RetrieveRecorded(ctx, r, id, rec, filepath.Join(t.TempDir(), "a"))
	if err != nil || got.VersionID != rec.VersionID || got.SHA256 != rec.SHA256 {
		t.Fatalf("%+v %v", got, err)
	}
	// The download naming another version, size or SHA-256 than the one
	// confirmed: refused, nothing fetched.
	for name, over := range map[string]Recorded{
		"another version": {VersionID: "v-other", Size: rec.Size, SHA256: rec.SHA256},
		"another size":    {VersionID: rec.VersionID, Size: rec.Size + 1, SHA256: rec.SHA256},
		"another SHA-256": {VersionID: rec.VersionID, Size: rec.Size, SHA256: strings.Repeat("0", 64)},
	} {
		f.gets.Store(0)
		dir := t.TempDir()
		if _, err := RetrieveRecorded(ctx, r, id, over, filepath.Join(dir, "a")); !errors.Is(err, ErrDisagrees) || f.gets.Load() != 0 {
			t.Errorf("%s: %v (%d fetches)", name, err, f.gets.Load())
		}
		if names, _ := os.ReadDir(dir); len(names) != 0 {
			t.Errorf("%s: left %v", name, names)
		}
	}
	// A refused token says what to do, never "pair again".
	bad := Retrieval{Credential: ReadCredential{Token: []byte("vlbt_" + strings.Repeat("x", 43))}, Control: ctl, Storage: opts}
	if _, err := RetrieveRecorded(ctx, bad, id, rec, filepath.Join(t.TempDir(), "a")); err == nil || !strings.Contains(err.Error(), "get a new Download Token in the portal") || strings.Contains(err.Error(), "pair again") {
		t.Fatalf("%v", err)
	}
	// An archive the service does not serve.
	if _, err := RetrieveRecorded(ctx, r, "2b3a4c5d-6e7f-4a8b-9c0d-1e2f3a4b5c6d", rec, filepath.Join(t.TempDir(), "a")); err == nil || !strings.Contains(err.Error(), "not available") {
		t.Fatalf("%v", err)
	}
}

func TestRetrieveRecordedWithAKey(t *testing.T) {
	f, store, opts := newFakeStore(t)
	k, _ := ParseReadKey(keyFile(t, store, nil))
	id := "0b3a4c5d-6e7f-4a8b-9c0d-1e2f3a4b5c6d"
	body := []byte(strings.Repeat("k", 4096))
	sum := sha256.Sum256(body)
	f.objects[provRef+"/"+id+".vltbak"] = []fakeVersion{{id: "v9", body: body, until: time.Now().Add(time.Hour)}}
	r := Retrieval{Credential: ReadCredential{Key: k}, Storage: opts, Store: &store, InstallationRef: provRef, InstallationID: provID}
	rec := Recorded{VersionID: "v9", Size: 4096, SHA256: hex.EncodeToString(sum[:])}
	if _, err := RetrieveRecorded(context.Background(), r, id, rec, filepath.Join(t.TempDir(), "a")); err != nil {
		t.Fatal(err)
	}
	// The locked version is not the confirmed one.
	rec.VersionID = "v8"
	if _, err := RetrieveRecorded(context.Background(), r, id, rec, filepath.Join(t.TempDir(), "a")); !errors.Is(err, ErrDisagrees) {
		t.Fatalf("%v", err)
	}
	// No pinned store.
	r.Store = nil
	if _, err := RetrieveRecorded(context.Background(), r, id, rec, filepath.Join(t.TempDir(), "a")); !errors.Is(err, ErrNoStore) {
		t.Fatalf("%v", err)
	}
}

func TestRetrieveBare(t *testing.T) {
	body := []byte(strings.Repeat("bare", 6000))
	f, ctl, opts := newFakeReadService(t, body)
	r := Retrieval{Credential: ReadCredential{Token: []byte(testToken())}, Control: ctl, Storage: opts}
	ctx := context.Background()
	id := "0b3a4c5d-6e7f-4a8b-9c0d-1e2f3a4b5c6d"
	out := filepath.Join(t.TempDir(), "a.vltbak")
	got, err := RetrieveBare(ctx, r, id, out)
	if err != nil || got.Size != int64(len(body)) || f.pages.Load() != 2 {
		t.Fatalf("%+v %v (%d pages)", got, err, f.pages.Load())
	}
	// A download that disagrees with the listing.
	f.answer = func(id string) string {
		sum := sha256.Sum256(body)
		size := len(body)
		if strings.HasPrefix(id, "0b3a4c5d-") {
			size++ // the download names another size than the listing
		}
		return fmt.Sprintf(`"versionId":"v-%s","size":%d,"sha256":"%s"`, id[:4], size, hex.EncodeToString(sum[:]))
	}
	if _, err := RetrieveBare(ctx, r, id, filepath.Join(t.TempDir(), "a")); err == nil {
		t.Fatal("a listing and a download that disagree")
	}
	// An archive the listing does not hold.
	if _, err := RetrieveBare(ctx, r, "3b3a4c5d-6e7f-4a8b-9c0d-1e2f3a4b5c6d", filepath.Join(t.TempDir(), "a")); err == nil || !strings.Contains(err.Error(), "lists no archive") {
		t.Fatalf("%v", err)
	}
	// With the key: the one locked version, its size from the store.
	fs, store, sopts := newFakeStore(t)
	k, _ := ParseReadKey(keyFile(t, store, nil))
	fs.objects[provRef+"/"+id+".vltbak"] = []fakeVersion{{id: "v1", body: body, until: time.Now().Add(time.Hour)}}
	kr := Retrieval{Credential: ReadCredential{Key: k}, Storage: sopts, Store: &store, InstallationRef: provRef}
	if got, err := RetrieveBare(ctx, kr, id, filepath.Join(t.TempDir(), "k")); err != nil || got.VersionID != "v1" {
		t.Fatalf("%+v %v", got, err)
	}
}

func TestPublicCheck(t *testing.T) {
	check := PublicCheck(nil)
	for _, a := range []string{"127.0.0.1", "10.1.2.3", "172.16.0.1", "192.168.1.1", "169.254.169.254", "100.64.0.1", "0.0.0.0", "::1", "fd00::1", "fe80::1", "::ffff:10.0.0.1", "192.0.2.1", "198.18.0.1", "224.0.0.1", "2001:db8::1", "64:ff9b::a00:1"} {
		if check("h", 443, mustAddr(a)) == nil {
			t.Errorf("%s allowed", a)
		}
	}
	for _, a := range []string{"8.8.8.8", "1.1.1.1", "2606:4700:4700::1111", "::ffff:8.8.8.8"} {
		if err := check("h", 443, mustAddr(a)); err != nil {
			t.Errorf("%s refused: %v", a, err)
		}
	}
	allow, err := ParseAllowPrefixes("127.0.0.0/8, 10.0.0.0/8")
	if err != nil || PublicCheck(allow)("h", 443, mustAddr("127.0.0.1")) != nil || PublicCheck(allow)("h", 443, mustAddr("192.168.1.1")) == nil {
		t.Fatalf("%v", err)
	}
	if _, err := ParseAllowPrefixes("127.0.0.1"); err == nil {
		t.Fatal("an address without its length")
	}
}

func mustAddr(s string) netip.Addr { return netip.MustParseAddr(s) }

// The version is bound twice (P1): the presigned URL must name exactly
// the expected version, checked before any request, and the storage's
// answer must name it in x-amz-version-id, a missing header refused. The
// bytes are the same in every case: only the version tells them apart.
func TestDownloadIsBoundToTheVersion(t *testing.T) {
	body := []byte(strings.Repeat("same bytes", 2000))
	sum := sha256.Sum256(body)
	rec := Recorded{VersionID: "v-0b3a", Size: int64(len(body)), SHA256: hex.EncodeToString(sum[:])}
	id := "0b3a4c5d-6e7f-4a8b-9c0d-1e2f3a4b5c6d"
	ctx := context.Background()
	retrievals := map[string]func(r Retrieval, out string) (Retrieved, error){
		"recorded": func(r Retrieval, out string) (Retrieved, error) { return RetrieveRecorded(ctx, r, id, rec, out) },
		"bare":     func(r Retrieval, out string) (Retrieved, error) { return RetrieveBare(ctx, r, id, out) },
	}
	for which, retrieve := range retrievals {
		// The URL: another version (the storage would answer with the
		// expected one), none, or two. Refused before the GET.
		for name, q := range map[string]string{
			"a URL for another version": "versionId=v-other&sig=s",
			"a URL naming no version":   "sig=s",
			"a URL naming two versions": "versionId=v-0b3a&versionId=v-other&sig=s",
			"an empty versionId":        "versionId=&sig=s",
		} {
			f, ctl, opts := newFakeReadService(t, body)
			f.query = func(string) string { return q }
			f.header = func(url.Values) []string { return []string{rec.VersionID} }
			dir := t.TempDir()
			_, err := retrieve(Retrieval{Credential: ReadCredential{Token: []byte(testToken())}, Control: ctl, Storage: opts}, filepath.Join(dir, "a"))
			if err == nil || !strings.Contains(err.Error(), "does not name exactly the expected version") || f.gets.Load() != 0 {
				t.Errorf("%s, %s: %v (%d GETs)", which, name, err, f.gets.Load())
			}
			if names, _ := os.ReadDir(dir); len(names) != 0 {
				t.Errorf("%s, %s: left %v", which, name, names)
			}
		}
		// The answer: no version header, another, or two. Refused, nothing
		// left.
		for name, h := range map[string][]string{
			"no x-amz-version-id":      nil,
			"an empty version":         {""},
			"another version answered": {"v-other"},
			"two versions answered":    {rec.VersionID, "v-other"},
		} {
			f, ctl, opts := newFakeReadService(t, body)
			f.header = func(url.Values) []string { return h }
			dir := t.TempDir()
			_, err := retrieve(Retrieval{Credential: ReadCredential{Token: []byte(testToken())}, Control: ctl, Storage: opts}, filepath.Join(dir, "a"))
			var fl *Failure
			if !errors.As(err, &fl) || fl.Route != RouteFetch || !strings.Contains(err.Error(), "version") || f.gets.Load() != 1 {
				t.Errorf("%s, %s: %v (%d GETs)", which, name, err, f.gets.Load())
			}
			if names, _ := os.ReadDir(dir); len(names) != 0 {
				t.Errorf("%s, %s: left %v", which, name, names)
			}
		}
		// Both naming the expected version: taken.
		_, ctl, opts := newFakeReadService(t, body)
		if got, err := retrieve(Retrieval{Credential: ReadCredential{Token: []byte(testToken())}, Control: ctl, Storage: opts}, filepath.Join(t.TempDir(), "a")); err != nil || got.VersionID != rec.VersionID {
			t.Errorf("%s: %+v %v", which, got, err)
		}
	}
	// Storage.Fetch refuses a download that expects no version.
	if _, err := newDownloads(StorageOptions{Check: allowAll}).Fetch(ctx, "https://storage.example/get/x?versionId=v1", Expect{Size: 10, SHA256: rec.SHA256}, filepath.Join(t.TempDir(), "a")); err == nil {
		t.Fatal("a download with no expected version")
	}
}

// An answer's headers are bounded on both download transports.
func TestDownloadAnswerHeadersAreBounded(t *testing.T) {
	old := responseHeaderTimeout
	responseHeaderTimeout = 300 * time.Millisecond
	t.Cleanup(func() { responseHeaderTimeout = old })
	release := make(chan struct{})
	slow := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-release:
		case <-time.After(10 * time.Second):
		}
	}))
	t.Cleanup(slow.Close)
	t.Cleanup(func() { close(release) })
	pool := slow.Client().Transport.(*http.Transport).TLSClientConfig.RootCAs
	opts := StorageOptions{RootCAs: pool, Check: allowAll}
	start := time.Now()
	_, err := newDownloads(opts).Fetch(context.Background(), slow.URL+"/get/x?versionId=v1", Expect{Size: 10, VersionID: "v1"}, filepath.Join(t.TempDir(), "a"))
	var fl *Failure
	if !errors.As(err, &fl) || fl.Kind != KindRetry || time.Since(start) > 5*time.Second {
		t.Fatalf("the presigned GET: %v after %s", err, time.Since(start))
	}
	k, _ := ParseReadKey(keyFile(t, backup.ArchiveStore{Endpoint: slow.URL, Region: "us-east-1", Bucket: "archives"}, nil))
	p, err := NewProvider(backup.ArchiveStore{Endpoint: slow.URL, Region: "us-east-1", Bucket: "archives"}, k, provRef, provID, ProviderOptions{Storage: opts})
	if err != nil {
		t.Fatal(err)
	}
	start = time.Now()
	_, err = p.LockedVersion(context.Background(), "0b3a4c5d-6e7f-4a8b-9c0d-1e2f3a4b5c6d")
	var pe *ProviderError
	if !errors.As(err, &pe) || time.Since(start) > 5*time.Second {
		t.Fatalf("the provider: %v after %s", err, time.Since(start))
	}
}
