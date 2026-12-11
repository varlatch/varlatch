// SPDX-License-Identifier: Apache-2.0

package watch

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// The watch protocol's vectors, the service's own (testdata/conformance/watch/v1,
// never edited here): WE1 runs through the client against a TLS test
// service; the request vectors run on this package's decoders of the
// service's side, and the positive ones must be what the encoders write.

const vectorsDir = "testdata/conformance/watch/v1"

type responseCase struct {
	Name    string            `json:"name"`
	Route   Route             `json:"route"`
	Status  int               `json:"status"`
	Headers map[string]string `json:"headers"`
	Body    string            `json:"body"`
	Outcome string            `json:"outcome"`
}

type requestCase struct {
	Name       string         `json:"name"`
	Route      Route          `json:"route"`
	Body       *string        `json:"body"`
	BodyBase64 string         `json:"bodyBase64"`
	Chunked    bool           `json:"chunked"`
	Hold       bool           `json:"hold"`
	Credential string         `json:"credential"`
	Expect     requestExpect  `json:"expect"`
	Decoded    map[string]any `json:"decoded"`
}

type requestExpect struct {
	Status   int    `json:"status"`
	Code     string `json:"code"`
	Field    string `json:"field"`
	Accepted bool   `json:"accepted"`
}

func readVector[T any](t *testing.T, path string) []T {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var v struct {
		Cases []T `json:"cases"`
	}
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatalf("%s: %v", path, err)
	}
	if len(v.Cases) == 0 {
		t.Fatalf("%s has no cases", path)
	}
	return v.Cases
}

// testService is a TLS test service answering every request with h, and
// a client of it.
func testService(t *testing.T, h http.HandlerFunc) *Client {
	t.Helper()
	srv := httptest.NewTLSServer(h)
	t.Cleanup(srv.Close)
	hc := srv.Client()
	hc.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	c, err := NewClient(srv.URL, hc, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// testCredential is a Watcher Credential of the right form, built at run
// time (no token-shaped literal in the source).
func testCredential(t *testing.T) string {
	t.Helper()
	s, err := random(32)
	if err != nil {
		t.Fatal(err)
	}
	return "vlwh_" + s
}

func testCode(t *testing.T) string {
	t.Helper()
	s, err := random(32)
	if err != nil {
		t.Fatal(err)
	}
	return "vlwp_" + s
}

func callRoute(c *Client, route Route, cred string) error {
	ctx := context.Background()
	var err error
	switch route {
	case RouteMeta:
		_, err = c.Meta(ctx)
	case RouteRedeem:
		_, err = c.Redeem(ctx, Redemption{PairingCode: "vlwp_" + strings.Repeat("x", 43), RedemptionID: strings.Repeat("r", 22), Attempt: 1, InstallationID: "inst_test"})
	case RouteBeat:
		_, err = c.Beat(ctx, cred, Beat{InstallationID: "inst_test", Run: strings.Repeat("u", 22)})
	}
	return err
}

func TestVectorsWE1(t *testing.T) {
	cases := readVector[responseCase](t, filepath.Join(vectorsDir, "responses", "WE1.json"))
	cred := testCredential(t)
	for _, tc := range cases {
		t.Run(tc.Name, func(t *testing.T) {
			c := testService(t, func(w http.ResponseWriter, r *http.Request) {
				for k, v := range tc.Headers {
					w.Header().Set(k, v)
				}
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(tc.Status)
				_, _ = w.Write([]byte(tc.Body))
			})
			err := callRoute(c, tc.Route, cred)
			f, ok := err.(*Failure)
			if !ok {
				t.Fatalf("got %v, want a *Failure", err)
			}
			switch {
			case tc.Outcome == "malformed":
				if f.Kind != KindMalformed {
					t.Fatalf("got %v (kind %d), want malformed", f, f.Kind)
				}
			case strings.HasPrefix(tc.Outcome, "error "):
				want := Code(strings.TrimPrefix(tc.Outcome, "error "))
				if f.Kind != KindError || f.Code != want {
					t.Fatalf("got %v, want the error %s", f, want)
				}
				if tc.Headers["Retry-After"] == "300" && f.Wait != 300*time.Second {
					t.Fatalf("wait %v, want 300s", f.Wait)
				}
			default:
				t.Fatalf("unknown outcome %q", tc.Outcome)
			}
			if strings.Contains(f.Error(), cred) || strings.Contains(f.Error(), "requestId") {
				t.Fatalf("the failure's text carries the credential or the service's text: %s", f)
			}
		})
	}
}

// TestVectorsRequests runs the request vectors on the decoders. A case
// that needs the service's state (the recovery hold, a credential the
// service issued or revoked, the installation of the credential's slot)
// is the service's to run; a refusal other than VALIDATION_FAILED is past
// the decoder, so the decoder accepts the body.
func TestVectorsRequests(t *testing.T) {
	files, err := filepath.Glob(filepath.Join(vectorsDir, "requests", "*.json"))
	if err != nil || len(files) != 16 {
		t.Fatalf("want the 16 request vectors, got %d (%v)", len(files), err)
	}
	code, unknown := testCode(t), testCode(t)
	ran := 0
	for _, file := range files {
		for _, tc := range readVector[requestCase](t, file) {
			name := filepath.Base(file) + "/" + tc.Name
			if tc.Hold || tc.Credential != "" || tc.Expect.Code == string(InstallationMismatch) || tc.Route == RouteMeta {
				continue
			}
			var body []byte
			switch {
			case tc.BodyBase64 != "":
				body, err = base64.StdEncoding.DecodeString(tc.BodyBase64)
				if err != nil {
					t.Fatalf("%s: %v", name, err)
				}
			case tc.Body != nil:
				s := strings.ReplaceAll(*tc.Body, "{{watchCode:unknown}}", unknown)
				body = []byte(strings.ReplaceAll(s, "{{watchCode}}", code))
			}
			var derr *DecodeError
			var got any
			switch tc.Route {
			case RouteRedeem:
				var r Redemption
				r, derr = DecodeRedemption(body)
				got = r
			case RouteBeat:
				var b Beat
				b, derr = DecodeBeat(body)
				got = b
			default:
				t.Fatalf("%s: unknown route %q", name, tc.Route)
			}
			ran++
			accepted := tc.Expect.Accepted || tc.Expect.Code != "" && tc.Expect.Code != string(ValidationFailed)
			if accepted {
				if derr != nil {
					t.Errorf("%s: refused (%v), want accepted", name, derr)
					continue
				}
				checkDecoded(t, name, got, tc.Decoded)
				if tc.Expect.Accepted && tc.Expect.Status == 200 {
					// A positive request: the encoder writes exactly it.
					var enc []byte
					switch v := got.(type) {
					case Redemption:
						enc = v.Encode()
					case Beat:
						enc = v.Encode()
					}
					if string(enc) != string(body) {
						t.Errorf("%s: the encoder wrote %s, want %s", name, enc, body)
					}
				}
				continue
			}
			if derr == nil {
				t.Errorf("%s: accepted, want VALIDATION_FAILED", name)
				continue
			}
			if tc.Expect.Field != "" && derr.Field != tc.Expect.Field {
				t.Errorf("%s: refused on %q (%v), want %q", name, derr.Field, derr, tc.Expect.Field)
			}
		}
	}
	if ran < 60 {
		t.Fatalf("only %d request cases ran", ran)
	}
}

func checkDecoded(t *testing.T, name string, got any, want map[string]any) {
	t.Helper()
	if len(want) == 0 {
		return
	}
	raw, _ := json.Marshal(got)
	var m map[string]any
	_ = json.Unmarshal(raw, &m)
	for k, v := range want {
		if m[k] != v {
			t.Errorf("%s: decoded %s = %v, want %v", name, k, m[k], v)
		}
	}
}
