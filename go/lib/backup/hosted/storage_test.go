// SPDX-License-Identifier: Apache-2.0

package hosted

import (
	"context"
	"crypto/md5"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func archiveFile(t *testing.T, n int) (string, Sums) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "a.vltbak")
	b := []byte(strings.Repeat("z", n))
	os.WriteFile(path, b, 0o600)
	s := sha256.Sum256(b)
	m := md5.Sum(b)
	return path, Sums{Size: int64(n), SHA256: hex.EncodeToString(s[:]), MD5: base64.StdEncoding.EncodeToString(m[:])}
}

func TestHashFile(t *testing.T) {
	path, want := archiveFile(t, 3<<20)
	calls := 0
	got, err := HashFile(path, func(int64) error { calls++; return nil })
	if err != nil || got != want || calls < 3 {
		t.Fatalf("%+v %v (%d paces)", got, err, calls)
	}
}

func allowAll(string, int, netip.Addr) error { return nil }

func TestUploadRules(t *testing.T) {
	path, sums := archiveFile(t, 1000)
	var puts atomic.Int32
	var seen http.Header
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		puts.Add(1)
		seen = r.Header.Clone()
		io.Copy(io.Discard, r.Body)
		if r.URL.Path == "/redirect" {
			w.Header().Set("Location", "/elsewhere")
			w.WriteHeader(307)
			return
		}
		if r.URL.Path != "/noversion" {
			w.Header().Set("x-amz-version-id", "v7")
		}
		w.WriteHeader(200)
	}))
	defer srv.Close()
	pool := srv.Client().Transport.(*http.Transport).TLSClientConfig.RootCAs
	st := NewStorage(StorageOptions{RootCAs: pool, Check: allowAll})
	headers := map[string]string{"content-length": "1000", "content-md5": sums.MD5}
	ctx := context.Background()
	v, err := st.Upload(ctx, srv.URL+"/put?sig=s", headers, path, sums.Size, sums.MD5)
	if err != nil || v != "v7" {
		t.Fatalf("%q %v", v, err)
	}
	if seen.Get("Authorization") != "" || seen.Get("Cookie") != "" || seen.Get("Content-MD5") != sums.MD5 {
		t.Fatalf("headers sent: %v", seen)
	}
	before := puts.Load()
	for name, c := range map[string]struct {
		url     string
		headers map[string]string
	}{
		"an extra header":  {srv.URL + "/put", map[string]string{"content-length": "1000", "content-md5": sums.MD5, "x-amz-acl": "public-read"}},
		"another size":     {srv.URL + "/put", map[string]string{"content-length": "999", "content-md5": sums.MD5}},
		"another MD5":      {srv.URL + "/put", map[string]string{"content-length": "1000", "content-md5": "AAAAAAAAAAAAAAAAAAAAAA=="}},
		"a header missing": {srv.URL + "/put", map[string]string{"content-length": "1000"}},
		"http":             {strings.Replace(srv.URL, "https", "http", 1) + "/put", headers},
		"user information": {strings.Replace(srv.URL, "https://", "https://u:p@", 1) + "/put", headers},
	} {
		if _, err := st.Upload(ctx, c.url, c.headers, path, sums.Size, sums.MD5); err == nil {
			t.Errorf("%s: uploaded", name)
		} else if strings.Contains(err.Error(), "sig=") || strings.Contains(err.Error(), srv.URL) {
			t.Errorf("%s: the URL is in the error: %v", name, err)
		}
	}
	if puts.Load() != before {
		t.Fatalf("a refused upload sent %d requests", puts.Load()-before)
	}
	if _, err := st.Upload(ctx, srv.URL+"/redirect", headers, path, sums.Size, sums.MD5); err == nil {
		t.Fatal("a redirect was followed or taken")
	}
	if _, err := st.Upload(ctx, srv.URL+"/noversion", headers, path, sums.Size, sums.MD5); err == nil {
		t.Fatal("an answer without a version was taken")
	}
	// The address check runs on the connection: the default refuses all,
	// and nothing reaches the server.
	before = puts.Load()
	strict := NewStorage(StorageOptions{RootCAs: pool, Check: func(_ string, _ int, ip netip.Addr) error {
		if ip.IsLoopback() {
			return errors.New("loopback")
		}
		return nil
	}})
	_, err = strict.Upload(ctx, srv.URL+"/put", headers, path, sums.Size, sums.MD5)
	var f *Failure
	if !errors.As(err, &f) || f.Reason != "address not allowed" || puts.Load() != before {
		t.Fatalf("a refused address: %v, %d requests", err, puts.Load()-before)
	}
}

func TestUploadStall(t *testing.T) {
	path, sums := archiveFile(t, 4<<20)
	release := make(chan struct{})
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		<-release // never reads the body
	}))
	defer srv.Close()
	defer close(release)
	pool := srv.Client().Transport.(*http.Transport).TLSClientConfig.RootCAs
	st := NewStorage(StorageOptions{RootCAs: pool, Check: allowAll, Stall: 300 * time.Millisecond})
	start := time.Now()
	_, err := st.Upload(context.Background(), srv.URL+"/put", map[string]string{"content-length": fmt.Sprint(sums.Size), "content-md5": sums.MD5}, path, sums.Size, sums.MD5)
	if err == nil || time.Since(start) > 20*time.Second {
		t.Fatalf("a stalled upload: %v after %v", err, time.Since(start))
	}
}

// L4 across pages: a cursor followed twice, an archive ID received twice,
// and more than 1,000 pages or 10,000 entries fail the listing as a whole.
func TestListingAcrossPages(t *testing.T) {
	var mode atomic.Value
	var calls atomic.Int32
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := int(calls.Add(1))
		cur := r.URL.Query().Get("cursor")
		ts := func(s string) string {
			s = strings.ReplaceAll(s, "{{ts-60}}", FormatTimestamp(time.Now().Add(-time.Minute)))
			return strings.ReplaceAll(s, "{{ts+86400}}", FormatTimestamp(time.Now().Add(24*time.Hour)))
		}
		id := func(i int) string { return fmt.Sprintf("%08x-6e7f-4a8b-9c0d-1e2f3a4b5c6d", i) }
		one := func(i int) string { return ts(strings.Replace(entry(""), vecArchive, id(i), 1)) }
		switch mode.Load().(string) {
		case "repeat-cursor":
			fmt.Fprintf(w, `{"archives":[%s],"nextCursor":"same"}`, one(n))
		case "repeat-id":
			next := `"c` + fmt.Sprint(n) + `"`
			if n > 2 {
				next = "null"
			}
			fmt.Fprintf(w, `{"archives":[%s],"nextCursor":%s}`, one(1), next)
		case "pages":
			fmt.Fprintf(w, `{"archives":[],"nextCursor":"c%d"}`, n)
		case "entries":
			var items []string
			for i := 0; i < 100; i++ {
				items = append(items, one(n*100+i))
			}
			fmt.Fprintf(w, `{"archives":[%s],"nextCursor":"c%d"}`, strings.Join(items, ","), n)
		case "three":
			if cur == "" {
				fmt.Fprintf(w, `{"archives":[%s],"nextCursor":"c1"}`, one(1))
			} else if cur == "c1" {
				fmt.Fprintf(w, `{"archives":[],"nextCursor":"c2"}`)
			} else {
				fmt.Fprintf(w, `{"archives":[%s],"nextCursor":null}`, one(2))
			}
		}
	}))
	defer srv.Close()
	pool := srv.Client().Transport.(*http.Transport).TLSClientConfig.RootCAs
	ctl, _ := NewControl(srv.URL, Options{RootCAs: pool})
	mode.Store("three")
	if l, err := ctl.List(context.Background(), "token"); err != nil || len(l) != 2 {
		t.Fatalf("three pages, one empty: %d %v", len(l), err)
	}
	for _, m := range []string{"repeat-cursor", "repeat-id", "pages", "entries"} {
		mode.Store(m)
		calls.Store(0)
		l, err := ctl.List(context.Background(), "token")
		var f *Failure
		if !errors.As(err, &f) || f.Kind != KindMalformed || l != nil {
			t.Errorf("%s: %d entries, %v", m, len(l), err)
		}
	}
}

// Only an upload refused before its request went out is NotSent; an answer of
// any status, none at all, or a 2xx naming no version may follow a PUT the
// storage stored, and is asked about first.
func TestUploadNotSentOnlyBeforeTheRequest(t *testing.T) {
	path, sums := archiveFile(t, 1000)
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.Copy(io.Discard, r.Body)
		switch r.URL.Path {
		case "/502":
			w.WriteHeader(http.StatusBadGateway)
		case "/403":
			w.WriteHeader(http.StatusForbidden)
		case "/noversion":
			w.WriteHeader(200)
		case "/drop":
			if conn, _, err := http.NewResponseController(w).Hijack(); err == nil {
				conn.Close()
			}
		}
	}))
	defer srv.Close()
	pool := srv.Client().Transport.(*http.Transport).TLSClientConfig.RootCAs
	st := NewStorage(StorageOptions{RootCAs: pool, Check: allowAll})
	headers := map[string]string{"content-length": "1000", "content-md5": sums.MD5}
	ctx := context.Background()
	for _, p := range []string{"/502", "/403", "/noversion", "/drop"} {
		if _, err := st.Upload(ctx, srv.URL+p, headers, path, sums.Size, sums.MD5); err == nil || NotSent(err) {
			t.Fatalf("%s: %v, NotSent %v", p, err, NotSent(err))
		}
	}
	for name, up := range map[string]func() error{
		"http URL": func() error {
			_, err := st.Upload(ctx, "http://example.test/p", headers, path, sums.Size, sums.MD5)
			return err
		},
		"headers": func() error {
			_, err := st.Upload(ctx, srv.URL+"/502", map[string]string{"content-md5": sums.MD5}, path, sums.Size, sums.MD5)
			return err
		},
		"no archive": func() error {
			_, err := st.Upload(ctx, srv.URL+"/502", headers, path+".gone", sums.Size, sums.MD5)
			return err
		},
		"size changed": func() error {
			_, err := st.Upload(ctx, srv.URL+"/502", headers, path, sums.Size+1, sums.MD5)
			return err
		},
	} {
		if err := up(); err == nil || !NotSent(err) {
			t.Fatalf("%s: %v, NotSent %v", name, err, NotSent(err))
		}
	}
	var f *Failure
	if _, err := st.Upload(ctx, "http://example.test/p", headers, path, sums.Size, sums.MD5); !errors.As(err, &f) || f.Route != RouteUpload {
		t.Fatalf("a NotSent failure is still a Failure: %v", err)
	}
}
