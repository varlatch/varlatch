// SPDX-License-Identifier: Apache-2.0

package hosted

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// The archive's own read is bounded by the transport too: an answer whose
// headers the SDK refuses (a malformed Last-Modified) has its body drained by
// the SDK before Fetch's guards see it, so the transport caps it at the
// expected size plus one byte, and ends it when it stalls.
func TestProviderArchiveReadBoundedByTheTransport(t *testing.T) {
	for _, c := range []struct {
		name    string
		endless bool
	}{{"endless", true}, {"stalled", false}} {
		t.Run(c.name, func(t *testing.T) {
			f, store, opts := newFakeStore(t)
			opts.Stall = 300 * time.Millisecond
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
			var served atomic.Int64
			f.answer = func(w http.ResponseWriter, r *http.Request) bool {
				q := r.URL.Query()
				if !q.Has("versionId") || q.Has("retention") {
					return false
				}
				w.Header().Set("x-amz-version-id", "v-locked")
				w.Header().Set("Last-Modified", "not a date")
				w.WriteHeader(200)
				chunk := []byte(strings.Repeat("x", 4096))
				if !c.endless {
					chunk = chunk[:100] // below the archive's size
				}
				for i := 0; ; i++ {
					if !c.endless && i == 1 {
						// One chunk, then nothing until the host gives up.
						select {
						case <-r.Context().Done():
						case <-time.After(20 * time.Second):
						}
						return true
					}
					n, err := w.Write(chunk)
					served.Add(int64(n))
					if err != nil || served.Load() > 1<<30 {
						return true
					}
					w.(http.Flusher).Flush()
				}
			}
			start := time.Now()
			_, err = p.Fetch(context.Background(), v, Expect{Size: v.Size}, filepath.Join(t.TempDir(), "a"))
			took := time.Since(start)
			var pe *ProviderError
			if !errors.As(err, &pe) {
				t.Fatalf("%v", err)
			}
			if took > 5*time.Second {
				t.Fatalf("the read took %s (%v)", took, err)
			}
			// What the host took is the cap, plus what the connection's
			// buffers held: far from the endless answer's gigabyte.
			if c.endless && served.Load() > 64<<20 {
				t.Fatalf("%d bytes served before the read ended", served.Load())
			}
			want := ReasonMalformed + " (too large)"
			if !c.endless {
				want = ReasonNetwork + " (no progress)"
			}
			if pe.Reason != want {
				t.Fatalf("reason %q, want %q", pe.Reason, want)
			}
		})
	}
}

// An SDK call whose answer went past its bound fails, also when the SDK
// parsed a complete answer before the bound was reached and only logged what
// the reader said after it: padding after the closing tag.
func TestProviderPaddingAfterTheAnswerFails(t *testing.T) {
	f, store, opts := newFakeStore(t)
	k, _ := ParseReadKey(keyFile(t, store, nil))
	id := "0b3a4c5d-6e7f-4a8b-9c0d-1e2f3a4b5c6d"
	f.objects[provRef+"/"+id+".vltbak"] = []fakeVersion{{id: "v1", body: []byte(strings.Repeat("a", 2000)), until: time.Now().Add(time.Hour)}}
	p, err := NewProvider(store, k, provRef, provID, ProviderOptions{Storage: opts})
	if err != nil {
		t.Fatal(err)
	}
	// The listing, complete, then whitespace past 1 MiB.
	f.answer = func(w http.ResponseWriter, r *http.Request) bool {
		if !r.URL.Query().Has("versions") {
			return false
		}
		fmt.Fprintf(w, `<?xml version="1.0"?><ListVersionsResult><Name>archives</Name><IsTruncated>false</IsTruncated>`+
			`<Version><Key>%s/%s.vltbak</Key><VersionId>v1</VersionId><Size>2000</Size><IsLatest>true</IsLatest><LastModified>2026-11-30T12:00:00.000Z</LastModified></Version></ListVersionsResult>%s`,
			provRef, id, strings.Repeat(" ", maxListingAnswer+10))
		return true
	}
	var pe *ProviderError
	if _, err := p.LockedVersion(context.Background(), id); !errors.As(err, &pe) || pe.Step != "the version listing" || pe.Reason != ReasonMalformed+" (too large)" {
		t.Fatalf("a padded listing: %v", err)
	}
	// The retention read, complete, then whitespace past 64 KiB.
	f.answer = func(w http.ResponseWriter, r *http.Request) bool {
		if !r.URL.Query().Has("retention") {
			return false
		}
		fmt.Fprintf(w, `<?xml version="1.0"?><Retention><Mode>COMPLIANCE</Mode><RetainUntilDate>%s</RetainUntilDate></Retention>%s`,
			time.Now().Add(time.Hour).UTC().Format(time.RFC3339), strings.Repeat("\n", maxSmallAnswer+10))
		return true
	}
	if _, err := p.LockedVersion(context.Background(), id); !errors.As(err, &pe) || pe.Step != "the retention read" || pe.Reason != ReasonMalformed+" (too large)" {
		t.Fatalf("a padded retention: %v", err)
	}
	f.answer = nil
	if v, err := p.LockedVersion(context.Background(), id); err != nil || v.VersionID != "v1" {
		t.Fatalf("unpadded: %+v %v", v, err)
	}
}

// A presigned URL's query is parsed strictly: any malformed pair refuses it,
// as does any number of versionId but one.
func TestURLVersionIsStrict(t *testing.T) {
	for _, c := range []struct {
		query string
		want  string
		ok    bool
	}{
		{"versionId=v1&X-Amz-Signature=ab", "v1", true},
		{"X-Amz-Algorithm=AWS4-HMAC-SHA256&versionId=v%2B1&X-Amz-Expires=300", "v+1", true},
		{"versionId=v1&versionId=v2", "", false},
		{"versionId=v1&versionId=v1", "", false},
		{"versionId=", "", false},
		{"other=1", "", false},
		{"versionId=v1&bad=%zz", "", false},
		{"versionId=v1&%zz=1", "", false},
		{"versionId=v1;versionId=v2", "", false},
		{"versionId=v1&a=1;b=2", "", false},
		{"versionId=v1&&a=1", "", false},
		{"versionId=v1&", "", false},
		{"versionId=v1&=x", "", false},
		{"versionId=%76%31", "v1", true},
		{"version%49d=v2&versionId=v1", "", false},
		{"versionId=v1&broken", "", false},
		{"broken&versionId=v1", "", false},
		{"versionId", "", false},
		{"versionId=v1&X-Amz-Signature", "", false},
		{"versionId=v1&X-Amz-Signature=", "v1", true},
	} {
		u, err := url.Parse("https://s.example.net/archives/k?" + c.query)
		if err != nil {
			t.Fatal(err)
		}
		got, ok := urlVersion(u)
		if ok != c.ok || got != c.want {
			t.Errorf("%q: %q %t", c.query, got, ok)
		}
	}
	u, _ := url.Parse("https://s.example.net/archives/k?")
	if _, ok := urlVersion(u); ok {
		t.Error("an empty query")
	}
}
