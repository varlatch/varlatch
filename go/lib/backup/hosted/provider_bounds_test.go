// SPDX-License-Identifier: Apache-2.0

package hosted

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/varlatch/varlatch/go/lib/backup"
)

// The Archive Read Key's read of a version must be answered with that
// version: a missing x-amz-version-id is refused, as another is.
func TestProviderReadNamesTheVersion(t *testing.T) {
	f, store, opts := newFakeStore(t)
	k, _ := ParseReadKey(keyFile(t, store, nil))
	id := "0b3a4c5d-6e7f-4a8b-9c0d-1e2f3a4b5c6d"
	body := []byte(strings.Repeat("v", 3000))
	f.objects[provRef+"/"+id+".vltbak"] = []fakeVersion{{id: "v-locked", body: body, until: time.Now().Add(time.Hour)}}
	p, err := NewProvider(store, k, provRef, provID, ProviderOptions{Storage: opts})
	if err != nil {
		t.Fatal(err)
	}
	v, err := p.LockedVersion(context.Background(), id)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := p.Fetch(context.Background(), v, Expect{Size: v.Size}, filepath.Join(t.TempDir(), "a")); err != nil {
		t.Fatalf("named: %v", err)
	}
	f.noVersionHeader = true
	var pe *ProviderError
	if _, err := p.Fetch(context.Background(), v, Expect{Size: v.Size}, filepath.Join(t.TempDir(), "a")); !errors.As(err, &pe) || !strings.Contains(pe.Reason, "no version named") {
		t.Fatalf("no version header: %v", err)
	}
}

// Every provider answer but the archive's own bytes is bounded before the SDK
// reads it: an error's body and a version listing.
func TestProviderAnswersAreBounded(t *testing.T) {
	f, store, opts := newFakeStore(t)
	k, _ := ParseReadKey(keyFile(t, store, nil))
	id := "0b3a4c5d-6e7f-4a8b-9c0d-1e2f3a4b5c6d"
	p, err := NewProvider(store, k, provRef, provID, ProviderOptions{Storage: opts})
	if err != nil {
		t.Fatal(err)
	}
	// An error's body past 64 KiB (valid XML, so only the bound refuses
	// it), with and without a Content-Length.
	for _, chunked := range []bool{false, true} {
		f.answer = func(w http.ResponseWriter, r *http.Request) bool {
			b := []byte(`<?xml version="1.0"?><Error><Code>InternalError</Code><Message>` + strings.Repeat("m", maxSmallAnswer) + `</Message></Error>`)
			if !chunked {
				w.Header().Set("Content-Length", fmt.Sprint(len(b)))
			}
			w.WriteHeader(500)
			w.Write(b)
			return true
		}
		var pe *ProviderError
		if _, err := p.LockedVersion(context.Background(), id); !errors.As(err, &pe) || pe.Reason != ReasonMalformed+" (too large)" {
			t.Fatalf("an oversized error (chunked %t): %v", chunked, err)
		}
	}
	// A version listing past 1 MiB: valid XML, one version the listing
	// would otherwise take, padded by a member the SDK skips, so only the
	// bound refuses it.
	f.answer = func(w http.ResponseWriter, r *http.Request) bool {
		if !r.URL.Query().Has("versions") {
			return false
		}
		fmt.Fprintf(w, `<?xml version="1.0"?><ListVersionsResult><Name>archives</Name><IsTruncated>false</IsTruncated><Padding>%s</Padding>`+
			`<Version><Key>%s/%s.vltbak</Key><VersionId>v1</VersionId><Size>3000</Size><IsLatest>true</IsLatest><LastModified>2026-11-30T12:00:00.000Z</LastModified></Version></ListVersionsResult>`,
			strings.Repeat("p", maxListingAnswer), provRef, id)
		return true
	}
	var pe *ProviderError
	if _, err := p.LockedVersion(context.Background(), id); !errors.As(err, &pe) || pe.Reason != ReasonMalformed+" (too large)" {
		t.Fatalf("an oversized listing: %v", err)
	}
	// Within the bounds, the same answers are read.
	f.answer = nil
	f.objects[provRef+"/"+id+".vltbak"] = []fakeVersion{{id: "v1", body: []byte(strings.Repeat("a", 2000)), until: time.Now().Add(time.Hour)}}
	if v, err := p.LockedVersion(context.Background(), id); err != nil || v.VersionID != "v1" {
		t.Fatalf("%+v %v", v, err)
	}
}

func TestBoundedBody(t *testing.T) {
	read := func(n int, limit int64, contentLength int64) error {
		b := &boundedBody{rc: io.NopCloser(bytes.NewReader(make([]byte, n))), left: limit, over: contentLength > limit}
		_, err := io.ReadAll(b)
		return err
	}
	if err := read(100, 100, 100); err != nil {
		t.Fatalf("at the bound: %v", err)
	}
	if err := read(101, 100, -1); !errors.Is(err, errAnswerTooLarge) {
		t.Fatalf("one past: %v", err)
	}
	if err := read(10, 100, 101); !errors.Is(err, errAnswerTooLarge) {
		t.Fatalf("a Content-Length past: %v", err)
	}
	get := func(rawURL string, status int, w *callWatch) int64 {
		req, _ := http.NewRequest(http.MethodGet, rawURL, nil)
		return answerBound(req, status, w)
	}
	// The archive's read is never exempt: its expected size plus one byte,
	// the small bound when none is known.
	archive := &callWatch{size: 3000}
	switch {
	case get("https://s/archives?versions&prefix=x", 200, nil) != maxListingAnswer,
		get("https://s/archives/k?retention&versionId=v", 200, archive) != maxSmallAnswer,
		get("https://s/archives/k?versionId=v", 200, archive) != 3001,
		get("https://s/archives/k?versionId=v", 200, nil) != maxSmallAnswer,
		get("https://s/archives/k?versionId=v", 200, &callWatch{}) != maxSmallAnswer,
		get("https://s/archives/k?versionId=v", 403, archive) != maxSmallAnswer,
		get("https://s/archives?versions", 500, nil) != maxSmallAnswer:
		t.Fatal("the bounds")
	}
}

// The read key's errors are fixed texts: a member's name, which may be a
// secret pasted in the wrong place, never appears in one.
func TestReadKeyErrorsNameNoInput(t *testing.T) {
	store := backup.ArchiveStore{Endpoint: "https://s3.example.net", Region: "test-region-1", Bucket: "archives"}
	id, secret := runtimeKey(t)
	want := errReadKey.Error() + ": it has a member this release does not know"
	for _, name := range []string{secret, "vlbt_" + secret[:43], id + secret, "\x1b[2J" + secret, strings.Repeat("s", 300)} {
		_, err := ParseReadKey(keyFile(t, store, map[string]any{name: "x"}))
		if err == nil || err.Error() != want {
			t.Fatalf("%v", err)
		}
		for i := 0; i+6 <= len(name); i++ {
			if strings.Contains(err.Error(), name[i:i+6]) {
				t.Fatalf("the error %q carries the member's name", err)
			}
		}
	}
}

// The bare machine's classes are varlatchd's (the tables' equality is tested
// in go/server/backups): a host-only address opens only with a prefix inside
// its own range, a never one not at all.
func TestBareMachineAddressClasses(t *testing.T) {
	refused := func(allow string, addr string) bool {
		a, err := ParseAllowPrefixes(allow)
		if err != nil {
			t.Fatal(err)
		}
		return PublicCheck(a)("h", 443, netip.MustParseAddr(addr)) != nil
	}
	for _, a := range []string{"168.63.129.16", "100.100.100.200", "fd00:ec2::254", "3fff::1", "5f00::1", "64:ff9b::7f00:1", "::ffff:169.254.169.254", "::127.0.0.1"} {
		if !refused("", a) {
			t.Errorf("%s allowed", a)
		}
	}
	for _, c := range []struct {
		allow, addr string
		refused     bool
	}{
		{"0.0.0.0/0", "127.0.0.1", true},
		{"0.0.0.0/0", "169.254.169.254", true},
		{"0.0.0.0/0", "168.63.129.16", true},
		{"0.0.0.0/0", "10.1.2.3", false},
		{"127.0.0.0/8", "127.0.0.1", false},
		{"::ffff:127.0.0.0/104", "127.0.0.1", false},
		{"168.63.129.16/32", "168.63.129.16", false},
		{"224.0.0.0/4", "224.0.0.1", true},
		{"0.0.0.0/8", "0.0.0.1", true},
		{"::/0", "::1", true},
		{"::1/128", "::1", false},
		{"10.0.0.0/8", "64:ff9b::a00:1", false},
	} {
		if got := refused(c.allow, c.addr); got != c.refused {
			t.Errorf("%s with %s: refused %t", c.addr, c.allow, got)
		}
	}
}
