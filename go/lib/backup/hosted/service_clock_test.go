// SPDX-License-Identifier: Apache-2.0

package hosted

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

// Only the service's own answers move the estimate of its clock: a 2xx, or an error in its envelope. A proxy's error
// page, an answer without the envelope, a redirect or a transport failure
// never does, whatever Date it carries.
func TestOnlyTheServicesAnswersGiveItsClock(t *testing.T) {
	host := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	skewed := host.Add(2 * time.Hour)
	var status int
	var body string
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Date", skewed.Format(http.TimeFormat))
		w.WriteHeader(status)
		fmt.Fprint(w, body)
	}))
	defer srv.Close()
	pool := srv.Client().Transport.(*http.Transport).TLSClientConfig.RootCAs
	var seen []time.Time
	ctl, err := NewControl(srv.URL, Options{RootCAs: pool, Now: func() time.Time { return host }, Observe: func(d time.Time) { seen = append(seen, d) }})
	if err != nil {
		t.Fatal(err)
	}
	complete := func() {
		ctl.Complete(context.Background(), "vlbd_x", CompleteRequest{ArchiveID: "00000000-1111-4111-8111-111111111111"})
	}
	meta := `{"protocol":1,"minArchiveBytes":1,"urlExpirySeconds":60,"retryWindowSeconds":604800,"uploadHeaders":["content-length","content-md5"]}`
	for _, c := range []struct {
		name     string
		status   int
		body     string
		call     func()
		observed bool
	}{
		{"a proxy's 502 page", 502, "<html>bad gateway</html>", complete, false},
		{"a 503 without the envelope", 503, `{"message":"down"}`, complete, false},
		{"a 401 without the envelope", 401, "denied", complete, false},
		{"a redirect", 302, "", complete, false},
		{"a 429 without the envelope", 429, "slow down", complete, false},
		{"the service's ARCHIVE_UNKNOWN", 404, `{"error":{"code":"ARCHIVE_UNKNOWN","message":"x","requestId":"r"}}`, complete, true},
		{"the service's meta", 200, meta, func() { ctl.Meta(context.Background()) }, true},
	} {
		seen, status, body = nil, c.status, c.body
		c.call()
		if got := len(seen) == 1 && seen[0].Equal(skewed); got != c.observed || len(seen) > 1 {
			t.Errorf("%s: observed %v, want %v", c.name, seen, c.observed)
		}
	}
	// No answer at all.
	srv.Close()
	seen = nil
	complete()
	if len(seen) != 0 {
		t.Errorf("a transport failure observed %v", seen)
	}
}
