// SPDX-License-Identifier: Apache-2.0

package hosted

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/varlatch/varlatch/go/lib/backup"
)

// The Archive Read Key: its file read strictly, matched to the pinned store
// and slot before any call, and its provider requests (SigV4, path style, the
// pinned origin only, no redirect, closed error reasons) against a fake S3
// store.

const (
	provRef = "hbi_providertest"
	provID  = "inst_providertest"
)

// runtimeKey is an Archive Read Key's access key, made at run time (no
// key-shaped literal is kept).
func runtimeKey(t *testing.T) (id, secret string) {
	t.Helper()
	b := make([]byte, 24)
	rand.Read(b)
	return "testkeyid" + hex.EncodeToString(b[:6]), hex.EncodeToString(b)
}

func keyFile(t *testing.T, store backup.ArchiveStore, over map[string]any) []byte {
	t.Helper()
	id, secret := runtimeKey(t)
	m := map[string]any{"kind": ReadKeyKind, "version": 1, "installationId": provID, "slot": provRef, "endpoint": store.Endpoint,
		"region": store.Region, "bucket": store.Bucket, "prefix": provRef + "/", "accessKeyId": id, "secretAccessKey": secret}
	for k, v := range over {
		if v == nil {
			delete(m, k)
		} else {
			m[k] = v
		}
	}
	b, _ := json.Marshal(m)
	return b
}

func TestParseReadKey(t *testing.T) {
	store := backup.ArchiveStore{Endpoint: "https://s3.example.net", Region: "test-region-1", Bucket: "archives"}
	k, err := ParseReadKey(keyFile(t, store, nil))
	if err != nil || k.Slot != provRef || k.Endpoint != "https://s3.example.net" {
		t.Fatalf("%+v %v", k, err)
	}
	for name, raw := range map[string][]byte{
		"an unknown member":        keyFile(t, store, map[string]any{"extra": "x"}),
		"a member in another case": []byte(strings.Replace(string(keyFile(t, store, nil)), `"accessKeyId"`, `"AccessKeyId"`, 1)),
		"a missing member":         keyFile(t, store, map[string]any{"prefix": nil}),
		"another kind":             keyFile(t, store, map[string]any{"kind": "varlatch-other"}),
		"version 2":                keyFile(t, store, map[string]any{"version": 2}),
		"version 1.0":              []byte(strings.Replace(string(keyFile(t, store, nil)), `"version":1`, `"version":1.0`, 1)),
		"an http endpoint":         keyFile(t, store, map[string]any{"endpoint": "http://s3.example.net"}),
		"a slot out of its form":   keyFile(t, store, map[string]any{"slot": "hbi_a/b"}),
		"a member twice":           []byte(strings.Replace(string(keyFile(t, store, nil)), `{"accessKeyId"`, `{"slot":"x","accessKeyId"`, 1)),
		"trailing data":            append(keyFile(t, store, nil), []byte(" {}")...),
		"not JSON":                 []byte("vlbt_x"),
	} {
		if _, err := ParseReadKey(raw); err == nil {
			t.Errorf("%s: accepted", name)
		} else if k, _ := ParseReadKey(keyFile(t, store, nil)); k != nil && strings.Contains(err.Error(), string(k.SecretAccessKey)) {
			t.Errorf("%s: the error names the secret", name)
		}
	}
	// The error never carries the secret.
	raw := keyFile(t, store, map[string]any{"bucket": "UPPER"})
	var m map[string]any
	json.Unmarshal(raw, &m)
	if _, err := ParseReadKey(raw); err == nil || strings.Contains(err.Error(), m["secretAccessKey"].(string)) || strings.Contains(err.Error(), m["accessKeyId"].(string)) {
		t.Fatalf("%v", err)
	}
}

func TestReadKeyMatch(t *testing.T) {
	store := backup.ArchiveStore{Endpoint: "https://s3.example.net", Region: "test-region-1", Bucket: "archives"}
	k, _ := ParseReadKey(keyFile(t, store, nil))
	if err := k.Match(store, provRef, provID); err != nil {
		t.Fatal(err)
	}
	if err := k.Match(backup.ArchiveStore{Endpoint: "https://S3.example.net:443/", Region: store.Region, Bucket: store.Bucket}, provRef, ""); err != nil {
		t.Fatalf("the same origin written otherwise: %v", err)
	}
	for name, c := range map[string]struct {
		store     backup.ArchiveStore
		ref, inst string
	}{
		"another endpoint":     {backup.ArchiveStore{Endpoint: "https://s3.example.org", Region: store.Region, Bucket: store.Bucket}, provRef, provID},
		"another port":         {backup.ArchiveStore{Endpoint: "https://s3.example.net:8443", Region: store.Region, Bucket: store.Bucket}, provRef, provID},
		"another region":       {backup.ArchiveStore{Endpoint: store.Endpoint, Region: "us-west-002", Bucket: store.Bucket}, provRef, provID},
		"another bucket":       {backup.ArchiveStore{Endpoint: store.Endpoint, Region: store.Region, Bucket: "other"}, provRef, provID},
		"another slot":         {store, "hbi_other", provID},
		"another installation": {store, provRef, "inst_other"},
	} {
		if err := k.Match(c.store, c.ref, c.inst); !errors.Is(err, ErrKeyForAnother) {
			t.Errorf("%s: %v", name, err)
		}
	}
	k2, _ := ParseReadKey(keyFile(t, store, map[string]any{"prefix": provRef + "/sub/"}))
	if err := k2.Match(store, provRef, provID); !errors.Is(err, ErrKeyForAnother) {
		t.Fatalf("a prefix other than the slot's: %v", err)
	}
}

func TestReadCredentialForms(t *testing.T) {
	tok := "vlbt_" + strings.Repeat("t", 43)
	if c, err := ParseReadCredential("token", []byte(tok+"\n")); err != nil || string(c.Token) != tok || c.Kind() != "Download Token" {
		t.Fatalf("%+v %v", c, err)
	}
	for _, bad := range []string{"vlbd_" + strings.Repeat("t", 43), "vlbt_short", tok + " x", ""} {
		if _, err := ParseReadCredential("token", []byte(bad)); err == nil || strings.Contains(err.Error(), bad) && bad != "" {
			t.Errorf("%q: %v", bad, err)
		}
	}
	dir := t.TempDir()
	big := filepath.Join(dir, "big")
	os.WriteFile(big, make([]byte, MaxReadCredentialBytes+1), 0o600)
	if _, err := ReadSecretFile(big); err == nil {
		t.Fatal("a file over the bound was read")
	}
	if _, err := ReadSecretFile(dir); err == nil {
		t.Fatal("a directory was read")
	}
}

// fakeStore is an S3-compatible store with versions and retention.
type fakeStore struct {
	mu       sync.Mutex
	objects  map[string][]fakeVersion // object name -> versions
	requests []*http.Request
	signed   atomic.Int32
	status   int // answer every request with this, when set
	redirect string
	// noVersionHeader: the archive's read answers with no
	// x-amz-version-id.
	noVersionHeader bool
	// answer, when set, answers a request itself (true) before the store.
	answer func(w http.ResponseWriter, r *http.Request) bool
}

type fakeVersion struct {
	id    string
	body  []byte
	until time.Time
}

func (f *fakeStore) handler(bucket string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		f.requests = append(f.requests, r.Clone(context.Background()))
		if strings.HasPrefix(r.Header.Get("Authorization"), "AWS4-HMAC-SHA256 ") {
			f.signed.Add(1)
		}
		if f.answer != nil && f.answer(w, r) {
			return
		}
		if f.redirect != "" {
			w.Header().Set("Location", f.redirect)
			w.WriteHeader(301)
			return
		}
		if f.status != 0 {
			w.WriteHeader(f.status)
			fmt.Fprintf(w, `<?xml version="1.0"?><Error><Code>AccessDenied</Code><Message>key %s refused at %s</Message></Error>`, r.Header.Get("Authorization"), r.URL)
			return
		}
		path := strings.TrimPrefix(r.URL.Path, "/")
		b, name, _ := strings.Cut(path, "/")
		if b != bucket {
			w.WriteHeader(404)
			return
		}
		q := r.URL.Query()
		switch {
		case name == "" && q.Has("versions"):
			prefix := q.Get("prefix")
			var sb strings.Builder
			sb.WriteString(`<?xml version="1.0"?><ListVersionsResult><Name>` + bucket + `</Name><IsTruncated>false</IsTruncated>`)
			for obj, vs := range f.objects {
				if !strings.HasPrefix(obj, prefix) {
					continue
				}
				for _, v := range vs {
					fmt.Fprintf(&sb, `<Version><Key>%s</Key><VersionId>%s</VersionId><Size>%d</Size><IsLatest>false</IsLatest><LastModified>2026-11-30T12:00:00.000Z</LastModified></Version>`, obj, v.id, len(v.body))
				}
			}
			sb.WriteString(`</ListVersionsResult>`)
			w.Write([]byte(sb.String()))
		case q.Has("retention"):
			for _, v := range f.objects[name] {
				if v.id == q.Get("versionId") {
					if v.until.IsZero() {
						w.WriteHeader(404)
						w.Write([]byte(`<?xml version="1.0"?><Error><Code>NoSuchObjectLockConfiguration</Code></Error>`))
						return
					}
					fmt.Fprintf(w, `<?xml version="1.0"?><Retention><Mode>COMPLIANCE</Mode><RetainUntilDate>%s</RetainUntilDate></Retention>`, v.until.UTC().Format(time.RFC3339))
					return
				}
			}
			w.WriteHeader(404)
			w.Write([]byte(`<?xml version="1.0"?><Error><Code>NoSuchVersion</Code></Error>`))
		default:
			for _, v := range f.objects[name] {
				if v.id == q.Get("versionId") {
					if !f.noVersionHeader {
						w.Header().Set("x-amz-version-id", v.id)
					}
					w.Header().Set("Content-Length", fmt.Sprint(len(v.body)))
					w.Write(v.body)
					return
				}
			}
			w.WriteHeader(404)
			w.Write([]byte(`<?xml version="1.0"?><Error><Code>NoSuchKey</Code></Error>`))
		}
	})
}

func (f *fakeStore) count() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.requests)
}

func newFakeStore(t *testing.T) (*fakeStore, backup.ArchiveStore, StorageOptions) {
	t.Helper()
	f := &fakeStore{objects: map[string][]fakeVersion{}}
	srv := httptest.NewTLSServer(f.handler("archives"))
	t.Cleanup(srv.Close)
	pool := srv.Client().Transport.(*http.Transport).TLSClientConfig.RootCAs
	return f, backup.ArchiveStore{Endpoint: srv.URL, Region: "us-east-1", Bucket: "archives"}, StorageOptions{RootCAs: pool, Check: allowAll}
}

func TestProviderLockedVersion(t *testing.T) {
	f, store, opts := newFakeStore(t)
	k, err := ParseReadKey(keyFile(t, store, nil))
	if err != nil {
		t.Fatal(err)
	}
	id := "0b3a4c5d-6e7f-4a8b-9c0d-1e2f3a4b5c6d"
	name := provRef + "/" + id + ".vltbak"
	body := []byte(strings.Repeat("v", 5000))
	future := time.Now().Add(90 * 24 * time.Hour)
	f.objects[name] = []fakeVersion{{id: "v-old", body: []byte("old"), until: time.Now().Add(-time.Hour)}, {id: "v-locked", body: body, until: future}, {id: "v-none", body: body}}
	f.objects[provRef+"/notes.txt"] = []fakeVersion{{id: "n", body: []byte("x"), until: future}}
	p, err := NewProvider(store, k, provRef, provID, ProviderOptions{Storage: opts})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	v, err := p.LockedVersion(ctx, id)
	if err != nil || v.VersionID != "v-locked" || v.Size != 5000 {
		t.Fatalf("%+v %v", v, err)
	}
	// Every request signed, to the pinned origin, path style.
	for _, r := range f.requests {
		if !strings.HasPrefix(r.URL.Path, "/archives") || !strings.HasPrefix(r.Header.Get("Authorization"), "AWS4-HMAC-SHA256 ") {
			t.Fatalf("a request %s %s", r.Method, r.URL)
		}
	}
	out := filepath.Join(t.TempDir(), "a.vltbak")
	sum := sha256.Sum256(body)
	got, err := p.Fetch(ctx, v, Expect{Size: 5000, SHA256: hex.EncodeToString(sum[:])}, out)
	if err != nil || got.Size != 5000 {
		t.Fatalf("%+v %v", got, err)
	}
	// Several locked: none is taken.
	f.objects[name] = append(f.objects[name], fakeVersion{id: "v-locked-2", body: body, until: future})
	if _, err := p.LockedVersion(ctx, id); !errors.Is(err, ErrSeveralLocked) {
		t.Fatalf("several: %v", err)
	}
	// None locked.
	f.objects[name] = []fakeVersion{{id: "v-none", body: body}}
	if _, err := p.LockedVersion(ctx, id); !errors.Is(err, ErrNoLockedVersion) {
		t.Fatalf("none: %v", err)
	}
	// A bare machine's listing: one locked version per archive.
	f.objects[name] = []fakeVersion{{id: "v-locked", body: body, until: future}}
	id2 := "1b3a4c5d-6e7f-4a8b-9c0d-1e2f3a4b5c6d"
	f.objects[provRef+"/"+id2+".vltbak"] = []fakeVersion{{id: "a", body: body, until: future}, {id: "b", body: body, until: future}}
	list, skipped, err := p.List(ctx)
	if err != nil || len(list) != 1 || list[0].ArchiveID != id || skipped != 1 {
		t.Fatalf("%+v %d %v", list, skipped, err)
	}
}

func TestProviderReplicaVersions(t *testing.T) {
	f, store, opts := newFakeStore(t)
	key, err := ParseReadKey(keyFile(t, store, nil))
	if err != nil {
		t.Fatal(err)
	}
	p, err := NewProvider(store, key, provRef, "", ProviderOptions{Storage: opts})
	if err != nil {
		t.Fatal(err)
	}
	const chain = "a123456789ab4def8123456789abcdef"
	namespace := provRef + "/r/"
	base := namespace + chain + "/b.vltrep"
	segment := namespace + chain + "/0000000001.vltrep"
	body := []byte("replica ciphertext")
	f.objects[base] = []fakeVersion{{id: "v1", body: body}, {id: "another", body: body}}
	f.objects[segment] = []fakeVersion{{id: "pinned+version=", body: body}}
	for _, name := range []string{
		namespace + chain + "/0000000000.vltrep",
		namespace + chain + "/00000000001.vltrep",
		namespace + chain + "/x/b.vltrep",
		namespace + strings.Repeat("0", 32) + "/b.vltrep",
		namespace + strings.ToUpper(chain) + "/b.vltrep",
		"other-slot/r/" + chain + "/b.vltrep",
	} {
		f.objects[name] = []fakeVersion{{id: "ignore", body: body}}
	}
	ctx := context.Background()
	versions, err := p.ListReplicaVersions(ctx)
	if err != nil || len(versions) != 3 || f.count() != 1 {
		t.Fatalf("list = %+v, %v; requests = %d", versions, err, f.count())
	}
	var pin ReplicaVersion
	for _, v := range versions {
		if v.ChainID.String() != chain || v.Size != int64(len(body)) {
			t.Fatalf("listed %+v", v)
		}
		if v.Seq == 1 {
			pin = v
		}
	}
	out := filepath.Join(t.TempDir(), "segment")
	if err := p.FetchReplica(ctx, pin, out); err != nil {
		t.Fatal(err)
	}
	if got, err := os.ReadFile(out); err != nil || string(got) != string(body) {
		t.Fatalf("received %q, %v", got, err)
	}
	if r := f.requests[1]; r.URL.Path != "/archives/"+segment || r.URL.Query().Get("versionId") != pin.VersionID || f.signed.Load() != 2 {
		t.Fatal("read did not use the signed slot path and exact version")
	}

	for _, tc := range []struct {
		name    string
		status  int
		headers []string
	}{
		{"partial status", http.StatusPartialContent, []string{pin.VersionID}},
		{"missing version", http.StatusOK, nil},
		{"different version", http.StatusOK, []string{"another"}},
		{"repeated version", http.StatusOK, []string{pin.VersionID, pin.VersionID}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f.answer = func(w http.ResponseWriter, _ *http.Request) bool {
				for _, v := range tc.headers {
					w.Header().Add(headerVersion, v)
				}
				w.Header().Set("Content-Length", fmt.Sprint(len(body)))
				w.WriteHeader(tc.status)
				w.Write(body)
				return true
			}
			out := filepath.Join(t.TempDir(), "segment")
			if err := p.FetchReplica(ctx, pin, out); err == nil {
				t.Fatal("invalid storage answer accepted")
			}
			if _, err := os.Stat(out); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("failed download published the file: %v", err)
			}
		})
	}
}

func TestProviderReplicaVersionListingRejectsRepeatedMarker(t *testing.T) {
	f, store, opts := newFakeStore(t)
	key, err := ParseReadKey(keyFile(t, store, nil))
	if err != nil {
		t.Fatal(err)
	}
	p, err := NewProvider(store, key, provRef, "", ProviderOptions{Storage: opts})
	if err != nil {
		t.Fatal(err)
	}
	f.answer = func(w http.ResponseWriter, r *http.Request) bool {
		fmt.Fprintf(w, `<ListVersionsResult><IsTruncated>true</IsTruncated><NextKeyMarker>%smarker</NextKeyMarker><NextVersionIdMarker>v1</NextVersionIdMarker></ListVersionsResult>`, r.URL.Query().Get("prefix"))
		return true
	}
	if _, err := p.ListReplicaVersions(context.Background()); err == nil || f.count() != 2 {
		t.Fatalf("listing error = %v, requests = %d", err, f.count())
	}
}

func TestProviderRefusesBeforeAnyCall(t *testing.T) {
	f, store, opts := newFakeStore(t)
	other := store
	other.Bucket = "another"
	k, _ := ParseReadKey(keyFile(t, other, nil))
	if _, err := NewProvider(store, k, provRef, provID, ProviderOptions{Storage: opts}); !errors.Is(err, ErrKeyForAnother) {
		t.Fatalf("%v", err)
	}
	k2, _ := ParseReadKey(keyFile(t, store, map[string]any{"slot": "hbi_someoneelse", "prefix": "hbi_someoneelse/"}))
	if _, err := NewProvider(store, k2, provRef, provID, ProviderOptions{Storage: opts}); !errors.Is(err, ErrKeyForAnother) {
		t.Fatalf("%v", err)
	}
	if f.count() != 0 {
		t.Fatalf("%d requests reached the store", f.count())
	}
}

func TestProviderErrorsAreClosed(t *testing.T) {
	f, store, opts := newFakeStore(t)
	raw := keyFile(t, store, nil)
	k, _ := ParseReadKey(raw)
	p, _ := NewProvider(store, k, provRef, provID, ProviderOptions{Storage: opts})
	id := "0b3a4c5d-6e7f-4a8b-9c0d-1e2f3a4b5c6d"
	f.status = 403
	_, err := p.LockedVersion(context.Background(), id)
	var pe *ProviderError
	if !errors.As(err, &pe) || pe.Reason != ReasonRefused {
		t.Fatalf("%v", err)
	}
	for _, leak := range []string{k.AccessKeyID, string(k.SecretAccessKey), "AWS4", "X-Amz", store.Endpoint} {
		if strings.Contains(err.Error(), leak) {
			t.Fatalf("the error carries %q: %v", leak, err)
		}
	}
	// A redirect is never followed.
	var hit atomic.Int32
	elsewhere := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { hit.Add(1) }))
	defer elsewhere.Close()
	f.status, f.redirect = 0, elsewhere.URL+"/archives"
	if _, err := p.LockedVersion(context.Background(), id); err == nil || hit.Load() != 0 {
		t.Fatalf("a redirect: %v (%d requests elsewhere)", err, hit.Load())
	}
	// The address check runs on the provider's connections too.
	f.redirect = ""
	refusing := opts
	refusing.Check = func(string, int, netip.Addr) error { return errors.New("no") }
	p2, _ := NewProvider(store, k, provRef, provID, ProviderOptions{Storage: refusing})
	before := f.count()
	if _, err := p2.LockedVersion(context.Background(), id); !errors.As(err, &pe) || pe.Reason != ReasonNetwork || f.count() != before {
		t.Fatalf("an address refused: %v", err)
	}
}
