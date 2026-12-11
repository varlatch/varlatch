// SPDX-License-Identifier: Apache-2.0

package hosted

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"
)

// Every pair of a presigned URL's query has its '=': a bare key is malformed,
// and refuses the URL.
func TestURLVersionNeedsEveryEquals(t *testing.T) {
	for _, q := range []string{"versionId=v1&broken", "broken&versionId=v1", "versionId", "versionId=v1&X-Amz-Signature"} {
		u, err := url.Parse("https://s.example.net/archives/k?" + q)
		if err != nil {
			t.Fatal(err)
		}
		if got, ok := urlVersion(u); ok {
			t.Errorf("%q: taken as %q", q, got)
		}
	}
	u, _ := url.Parse("https://s.example.net/archives/k?versionId=v1&X-Amz-Signature=")
	if got, ok := urlVersion(u); !ok || got != "v1" {
		t.Errorf("an empty value: %q %t", got, ok)
	}
}

// A metadata call whose complete answer is followed by a body that stalls
// until the call's deadline ends it fails: the SDK parsed the answer and only
// logged the drain's error, but the deadline ended the call.
func TestProviderDeadlineDuringTheDrainFails(t *testing.T) {
	f, store, opts := newFakeStore(t)
	opts.Stall = time.Minute // past the deadline: only the deadline ends it
	k, _ := ParseReadKey(keyFile(t, store, nil))
	id := "0b3a4c5d-6e7f-4a8b-9c0d-1e2f3a4b5c6d"
	f.objects[provRef+"/"+id+".vltbak"] = []fakeVersion{{id: "v1", body: []byte(strings.Repeat("a", 2000)), until: time.Now().Add(time.Hour)}}
	p, err := NewProvider(store, k, provRef, provID, ProviderOptions{Storage: opts})
	if err != nil {
		t.Fatal(err)
	}
	f.answer = func(w http.ResponseWriter, r *http.Request) bool {
		if !r.URL.Query().Has("retention") {
			return false
		}
		fmt.Fprintf(w, `<?xml version="1.0"?><Retention><Mode>COMPLIANCE</Mode><RetainUntilDate>%s</RetainUntilDate></Retention>`,
			time.Now().Add(time.Hour).UTC().Format(time.RFC3339))
		w.(http.Flusher).Flush()
		select {
		case <-r.Context().Done():
		case <-time.After(20 * time.Second):
		}
		return true
	}
	ctx, cancel := context.WithTimeout(context.Background(), 700*time.Millisecond)
	defer cancel()
	var pe *ProviderError
	if v, err := p.LockedVersion(ctx, id); !errors.As(err, &pe) || pe.Step != "the retention read" || !strings.HasPrefix(pe.Reason, ReasonNetwork) {
		t.Fatalf("a retention read the deadline ended: %+v %v", v, err)
	}
	f.answer = nil
	if v, err := p.LockedVersion(context.Background(), id); err != nil || v.VersionID != "v1" {
		t.Fatalf("an answer that ends: %+v %v", v, err)
	}
}
