// SPDX-License-Identifier: Apache-2.0

package backup

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"sync/atomic"
	"testing"
)

// A one-time read key's client follows no redirect: the host a destination
// sends it to never gets a request (nor the key's session token), and the
// download fails as a retrieval that is neither a missing copy nor a
// refused key.
func TestReadClientFollowsNoRedirect(t *testing.T) {
	var elsewhere atomic.Int64
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		elsewhere.Add(1)
		_, _ = w.Write([]byte("not the archive"))
	}))
	defer target.Close()
	for _, status := range []int{http.StatusMovedPermanently, http.StatusFound, http.StatusTemporaryRedirect, http.StatusPermanentRedirect} {
		origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, target.URL+"/other-bucket/other.vltbak", status)
		}))
		k := &ReadKey{AccessKeyID: []byte("read"), SecretAccessKey: []byte("secret"), SessionToken: []byte("session")}
		c := NewReadClient(Destination{Endpoint: origin.URL, Region: "us-east-1", Bucket: "b", ForcePathStyle: true, Prefix: "varlatch/"}, k, &http.Client{})
		_, err := c.Download(context.Background(), "varlatch/00000000-0000-4000-8000-000000000001.vltbak", filepath.Join(t.TempDir(), "out"))
		origin.Close()
		var rerr *RetrievalError
		if !errors.As(err, &rerr) || rerr.Missing || rerr.Refused {
			t.Errorf("HTTP %d: %v", status, err)
		}
		if _, err := c.ReadAccess(context.Background(), "varlatch/x.vltbak"); err == nil {
			t.Errorf("HTTP %d: a HEAD redirected was taken as an answer", status)
		}
	}
	if n := elsewhere.Load(); n != 0 {
		t.Fatalf("the redirect's target got %d requests", n)
	}
}
