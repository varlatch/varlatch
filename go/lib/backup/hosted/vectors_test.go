// SPDX-License-Identifier: Apache-2.0

package hosted

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"
)

// The client's conformance vectors (ADR-0040): data files under
// testdata/conformance/v1/responses, one vector each, every case one answer
// and how varlatchd must take it.
//
//   - E1.json is the service's file, copied here unchanged.
//   - The others are generated here from the tables below, never edited by
//     hand: go test ./lib/backup/hosted -run TestGenerateVectors -update.
//
// Every case is replayed through the client itself, over TLS: the control
// transport, its limits, the classification of errors and the decoders.
// Placeholders stand for runtime values, so no file holds a credential.

var tsPlaceholder = regexp.MustCompile(`\{\{ts([+-][0-9]+)\}\}`)

var update = flag.Bool("update", false, "write the generated vector files")

// vectorFile is one vector, as the service's ResponseFile.
type vectorFile struct {
	Vector string         `json:"vector"`
	Title  string         `json:"title"`
	Source string         `json:"source"`
	Note   string         `json:"note,omitempty"`
	Cases  []vectorAnswer `json:"cases"`
}

// vectorAnswer is one answer. Outcome is "accepted", "malformed",
// "unsupported", "retry" or "error <CODE>". Expect holds what an accepted
// or refused answer must give (decoded members, the wait in seconds, the
// display values).
type vectorAnswer struct {
	Name    string            `json:"name"`
	Route   string            `json:"route"`
	Status  int               `json:"status"`
	Headers map[string]string `json:"headers,omitempty"`
	Body    string            `json:"body"`
	// Pad grows the body to exactly this many bytes with an unknown
	// member (L3), so the file stays small.
	Pad     int               `json:"pad,omitempty"`
	Outcome string            `json:"outcome"`
	Expect  map[string]string `json:"expect,omitempty"`
}

const (
	vecCredential = "{{deliveryCredential}}"
	vecOrigin     = "{{origin}}"
)

// runtimeCredential is a valid Delivery Credential's form, built at run
// time (no credential-shaped literal is kept).
func runtimeCredential() string { return "vlbd_" + strings.Repeat("x", 43) }

func meta(extra string) string {
	return `{"protocol":1,"minArchiveBytes":16384,"urlExpirySeconds":60,"retryWindowSeconds":604800,"uploadHeaders":["content-length","content-md5"]` + extra + `}`
}

func redemption(over map[string]string) string {
	members := []struct{ k, v string }{
		{"deliveryCredential", `"` + vecCredential + `"`}, {"installationRef", `"hbi_abcdefghijklmnopqrstuvwxyz"`},
		{"attempt", "2"}, {"generation", "3"}, {"repaired", "false"}, {"portalUrl", `"` + vecOrigin + `/portal/hbi_abcdefghijklmnopqrstuvwxyz"`},
	}
	var parts []string
	for _, m := range members {
		v := m.v
		if o, ok := over[m.k]; ok {
			if o == "" {
				continue
			}
			v = o
		}
		parts = append(parts, `"`+m.k+`":`+v)
	}
	if extra, ok := over[""]; ok {
		parts = append(parts, extra)
	}
	return "{" + strings.Join(parts, ",") + "}"
}

func errorBody(code, extra string) string {
	return `{"error":{"code":"` + code + `","message":"m","requestId":"5f0e2a1c-3b4d-4e5f-8a6b-7c8d9e0f1a2b"` + extra + `}}`
}

// generated are the vectors this package writes.
func generated() []vectorFile {
	ok := "accepted"
	bad := "malformed"
	var p1 []vectorAnswer
	p1 = append(p1,
		vectorAnswer{Name: "the positive answer", Route: "meta", Status: 200, Body: meta(""), Outcome: ok, Expect: map[string]string{"minArchiveBytes": "16384"}},
		vectorAnswer{Name: "uploadHeaders in another order and case", Route: "meta", Status: 200, Body: strings.Replace(meta(""), `["content-length","content-md5"]`, `["Content-MD5","CONTENT-LENGTH"]`, 1), Outcome: ok},
		vectorAnswer{Name: "protocol 2 is unsupported, not malformed", Route: "meta", Status: 200, Body: strings.Replace(meta(""), `"protocol":1`, `"protocol":2`, 1), Outcome: "unsupported"},
		vectorAnswer{Name: "uploadHeaders with a third name", Route: "meta", Status: 200, Body: strings.Replace(meta(""), `"content-md5"]`, `"content-md5","x-amz-acl"]`, 1), Outcome: bad},
		vectorAnswer{Name: "uploadHeaders with one name twice", Route: "meta", Status: 200, Body: strings.Replace(meta(""), `["content-length","content-md5"]`, `["content-length","Content-Length"]`, 1), Outcome: bad},
		vectorAnswer{Name: "uploadHeaders missing content-md5", Route: "meta", Status: 200, Body: strings.Replace(meta(""), `,"content-md5"]`, `]`, 1), Outcome: bad},
	)
	p2 := []vectorAnswer{
		{Name: "the positive answer, for the attempt sent", Route: "redemption", Status: 200, Body: redemption(nil), Outcome: ok,
			Expect: map[string]string{"installationRef": "hbi_abcdefghijklmnopqrstuvwxyz", "generation": "3", "portalUrl": vecOrigin + "/portal/hbi_abcdefghijklmnopqrstuvwxyz"}},
		{Name: "an answer for another attempt is refused", Route: "redemption", Status: 200, Body: redemption(map[string]string{"attempt": "1"}), Outcome: bad},
		{Name: "portalUrl on another origin: the link is built from the slot instead", Route: "redemption", Status: 200, Body: redemption(map[string]string{"portalUrl": `"https://portal.example.net/p"`}), Outcome: ok, Expect: map[string]string{"portalUrl": vecOrigin + "/portal/hbi_abcdefghijklmnopqrstuvwxyz"}},
		{Name: "portalUrl over http: the link is built from the slot instead", Route: "redemption", Status: 200, Body: redemption(map[string]string{"portalUrl": `"http://backup.example.com/portal"`}), Outcome: ok, Expect: map[string]string{"portalUrl": vecOrigin + "/portal/hbi_abcdefghijklmnopqrstuvwxyz"}},
		{Name: "portalUrl with user information: the link is built from the slot instead", Route: "redemption", Status: 200, Body: redemption(map[string]string{"portalUrl": `"https://user@` + strings.TrimPrefix(vecOrigin, "https://") + `/portal"`}), Outcome: ok, Expect: map[string]string{"portalUrl": vecOrigin + "/portal/hbi_abcdefghijklmnopqrstuvwxyz"}},
		{Name: "portalUrl with a terminal escape: the link is built from the slot instead (D1)", Route: "redemption", Status: 200, Body: redemption(map[string]string{"portalUrl": `"` + vecOrigin + `/portal/\u001b[2J"`}), Outcome: ok, Expect: map[string]string{"portalUrl": vecOrigin + "/portal/hbi_abcdefghijklmnopqrstuvwxyz"}},
		{Name: "a credential of another form", Route: "redemption", Status: 200, Body: redemption(map[string]string{"deliveryCredential": `"vlbt_short"`}), Outcome: bad},
	}
	c1 := []vectorAnswer{
		{Name: "an unknown top-level member", Route: "meta", Status: 200, Body: meta(`,"newMember":{"a":[1,2]}`), Outcome: ok},
		{Name: "an unknown member whose value is null", Route: "meta", Status: 200, Body: meta(`,"newMember":null`), Outcome: ok},
		{Name: "an unknown member in a redemption", Route: "redemption", Status: 200, Body: redemption(map[string]string{"": `"hint":"x"`}), Outcome: ok},
	}
	c2 := []vectorAnswer{
		{Name: "a required member missing", Route: "meta", Status: 200, Body: strings.Replace(meta(""), `"minArchiveBytes":16384,`, "", 1), Outcome: bad},
		{Name: "a wrong type", Route: "meta", Status: 200, Body: strings.Replace(meta(""), `"minArchiveBytes":16384`, `"minArchiveBytes":"16384"`, 1), Outcome: bad},
		{Name: "out of range", Route: "meta", Status: 200, Body: strings.Replace(meta(""), `"minArchiveBytes":16384`, `"minArchiveBytes":0`, 1), Outcome: bad},
		{Name: "a status other than 200 for meta", Route: "meta", Status: 202, Body: meta(""), Outcome: bad},
		{Name: "repaired as a string", Route: "redemption", Status: 200, Body: redemption(map[string]string{"repaired": `"false"`}), Outcome: bad},
		{Name: "installationRef out of its pattern", Route: "redemption", Status: 200, Body: redemption(map[string]string{"installationRef": `"hbi_a/b"`}), Outcome: bad},
		{Name: "a top-level array", Route: "meta", Status: 200, Body: `[` + meta("") + `]`, Outcome: bad},
		{Name: "trailing data", Route: "meta", Status: 200, Body: meta("") + `{}`, Outcome: bad},
		{Name: "a byte-order mark", Route: "meta", Status: 200, Body: "\ufeff" + meta(""), Outcome: bad},
	}
	c3 := []vectorAnswer{
		{Name: "MinArchiveBytes beside minArchiveBytes is an unknown member", Route: "meta", Status: 200, Body: meta(`,"MinArchiveBytes":1`), Outcome: ok, Expect: map[string]string{"minArchiveBytes": "16384"}},
		{Name: "MinArchiveBytes instead of minArchiveBytes", Route: "meta", Status: 200, Body: strings.Replace(meta(""), `"minArchiveBytes"`, `"MinArchiveBytes"`, 1), Outcome: bad},
	}
	c4 := []vectorAnswer{
		{Name: "a known member twice", Route: "meta", Status: 200, Body: meta(`,"minArchiveBytes":1`), Outcome: bad},
		{Name: "an unknown member twice", Route: "meta", Status: 200, Body: meta(`,"x":1,"x":1`), Outcome: bad},
		{Name: "a member twice in a nested unknown object", Route: "meta", Status: 200, Body: meta(`,"x":{"a":1,"a":2}`), Outcome: bad},
		{Name: "a redemption member twice", Route: "redemption", Status: 200, Body: redemption(map[string]string{"": `"generation":4`}), Outcome: bad},
	}
	var c5 []vectorAnswer
	for _, lit := range []string{"1", "0", "9007199254740991"} {
		outcome := ok
		if lit == "0" {
			outcome = bad // minArchiveBytes is at least 1
		}
		c5 = append(c5, vectorAnswer{Name: "minArchiveBytes " + lit, Route: "meta", Status: 200, Body: strings.Replace(meta(""), "16384", lit, 1), Outcome: outcome})
	}
	for _, lit := range []string{"1.0", "1e0", "1E+0", "10e-1", "-0", "-00", "01", "1.5", "9007199254740992"} {
		c5 = append(c5, vectorAnswer{Name: "minArchiveBytes " + lit, Route: "meta", Status: 200, Body: strings.Replace(meta(""), "16384", lit, 1), Outcome: bad})
	}
	c5 = append(c5, vectorAnswer{Name: "attempt 2.0", Route: "redemption", Status: 200, Body: redemption(map[string]string{"attempt": "2.0"}), Outcome: bad})
	c10 := []vectorAnswer{
		{Name: "Retry-After: 120", Route: "announce", Status: 503, Headers: map[string]string{"Retry-After": "120"}, Body: errorBody("MAINTENANCE", ""), Outcome: "error MAINTENANCE", Expect: map[string]string{"wait": "120"}},
		{Name: "Retry-After as an HTTP date", Route: "announce", Status: 503, Headers: map[string]string{"Retry-After": "{{date+300}}"}, Body: errorBody("MAINTENANCE", ""), Outcome: "error MAINTENANCE", Expect: map[string]string{"wait": "300"}},
		{Name: "Retry-After as a date in the past", Route: "announce", Status: 503, Headers: map[string]string{"Retry-After": "{{date-300}}"}, Body: errorBody("MAINTENANCE", ""), Outcome: "error MAINTENANCE", Expect: map[string]string{"wait": "0"}},
		{Name: "Retry-After: soon is ignored", Route: "announce", Status: 503, Headers: map[string]string{"Retry-After": "soon"}, Body: errorBody("MAINTENANCE", ""), Outcome: "error MAINTENANCE", Expect: map[string]string{"wait": "0"}},
		{Name: "Retry-After: -5 is ignored", Route: "announce", Status: 503, Headers: map[string]string{"Retry-After": "-5"}, Body: errorBody("MAINTENANCE", ""), Outcome: "error MAINTENANCE", Expect: map[string]string{"wait": "0"}},
		{Name: "Retry-After: 1.5 is ignored", Route: "announce", Status: 503, Headers: map[string]string{"Retry-After": "1.5"}, Body: errorBody("MAINTENANCE", ""), Outcome: "error MAINTENANCE", Expect: map[string]string{"wait": "0"}},
		{Name: "Retry-After: 999999 is capped at a day", Route: "announce", Status: 503, Headers: map[string]string{"Retry-After": "999999"}, Body: errorBody("MAINTENANCE", ""), Outcome: "error MAINTENANCE", Expect: map[string]string{"wait": "86400"}},
		{Name: "a 3xx is a failed request, never followed", Route: "meta", Status: 302, Headers: map[string]string{"Location": "https://elsewhere.example.net/v1/meta"}, Body: "", Outcome: "retry"},
		{Name: "a 301 on a redemption", Route: "redemption", Status: 301, Headers: map[string]string{"Location": "/v1/pairings/redeem2"}, Body: "", Outcome: "retry"},
		{Name: "a 401 without the envelope is never revocation", Route: "announce", Status: 401, Body: "<html>no</html>", Outcome: "retry"},
		{Name: "a 403 envelope-like JSON is not the envelope", Route: "announce", Status: 403, Body: `{"code":"NOT_ENTITLED"}`, Outcome: "retry"},
		{Name: "any Content-Type is not relied on", Route: "meta", Status: 200, Headers: map[string]string{"Content-Type": "text/html"}, Body: meta(""), Outcome: ok},
		{Name: "Retry-After and retryAfterSeconds: the body's larger", Route: "announce", Status: 503, Headers: map[string]string{"Retry-After": "60"}, Body: `{"error":{"code":"MAINTENANCE","message":"m","requestId":"r","retryAfterSeconds":120}}`, Outcome: "error MAINTENANCE", Expect: map[string]string{"wait": "120"}},
		{Name: "Retry-After and retryAfterSeconds: the header's larger", Route: "announce", Status: 503, Headers: map[string]string{"Retry-After": "600"}, Body: `{"error":{"code":"MAINTENANCE","message":"m","requestId":"r","retryAfterSeconds":2.5}}`, Outcome: "error MAINTENANCE", Expect: map[string]string{"wait": "600"}},
		{Name: "Retry-After and retryAfterSeconds: each capped first", Route: "complete", Status: 429, Headers: map[string]string{"Retry-After": "999999"}, Body: `{"error":{"code":"RATE_LIMITED","message":"m","requestId":"r","retryAfterSeconds":1e9}}`, Outcome: "error RATE_LIMITED", Expect: map[string]string{"wait": "86400"}},
		{Name: "the meta route's MAINTENANCE from a front proxy", Route: "meta", Status: 503, Headers: map[string]string{"Retry-After": "60"}, Body: errorBody("MAINTENANCE", ""), Outcome: "error MAINTENANCE", Expect: map[string]string{"wait": "60"}},
	}
	c11 := []vectorAnswer{
		{Name: "message missing", Route: "redemption", Status: 400, Body: `{"error":{"code":"PAIRING_INVALID","requestId":"r"}}`, Outcome: "error PAIRING_INVALID", Expect: map[string]string{"message": ""}},
		{Name: "message null", Route: "redemption", Status: 400, Body: `{"error":{"code":"PAIRING_INVALID","message":null}}`, Outcome: "error PAIRING_INVALID", Expect: map[string]string{"message": ""}},
		{Name: "message a number", Route: "redemption", Status: 400, Body: `{"error":{"code":"PAIRING_INVALID","message":5}}`, Outcome: "error PAIRING_INVALID", Expect: map[string]string{"message": ""}},
		{Name: "details of a wrong type", Route: "announce", Status: 400, Body: `{"error":{"code":"VALIDATION_FAILED","message":"m","details":[1]}}`, Outcome: "error VALIDATION_FAILED", Expect: map[string]string{"field": ""}},
		{Name: "details.field shown", Route: "announce", Status: 400, Body: `{"error":{"code":"VALIDATION_FAILED","message":"m","details":{"field":"size"}}}`, Outcome: "error VALIDATION_FAILED", Expect: map[string]string{"field": "size"}},
		{Name: "details.cutoff shown", Route: "announce", Status: 403, Body: `{"error":{"code":"NOT_ENTITLED","message":"m","details":{"cutoff":"2026-12-31T00:00:00.000Z"}}}`, Outcome: "error NOT_ENTITLED", Expect: map[string]string{"cutoff": "2026-12-31T00:00:00.000Z"}},
	}
	d1 := []vectorAnswer{
		{Name: "a message with a terminal escape", Route: "redemption", Status: 400, Body: `{"error":{"code":"PAIRING_INVALID","message":"bad\u001b[31mred"}}`, Outcome: "error PAIRING_INVALID", Expect: map[string]string{"message": "bad\uFFFD[31mred"}},
		{Name: "a message with a bidirectional override", Route: "redemption", Status: 400, Body: `{"error":{"code":"PAIRING_INVALID","message":"a\u202eb"}}`, Outcome: "error PAIRING_INVALID", Expect: map[string]string{"message": "a\uFFFDb"}},
		{Name: "a message with a newline", Route: "redemption", Status: 400, Body: `{"error":{"code":"PAIRING_INVALID","message":"a\nb"}}`, Outcome: "error PAIRING_INVALID", Expect: map[string]string{"message": "a\uFFFDb"}},
		{Name: "a message over 1,000 bytes is cut", Route: "redemption", Status: 400, Body: `{"error":{"code":"PAIRING_INVALID","message":"` + strings.Repeat("é", 600) + `"}}`, Outcome: "error PAIRING_INVALID", Expect: map[string]string{"message": strings.Repeat("é", 500)}},
	}
	l3 := []vectorAnswer{
		{Name: "an answer of exactly 64 KiB", Route: "meta", Status: 200, Body: meta(""), Pad: MaxAnswerBytes, Outcome: ok},
		{Name: "an answer of 64 KiB + 1", Route: "meta", Status: 200, Body: meta(""), Pad: MaxAnswerBytes + 1, Outcome: bad},
		{Name: "an error answer of 64 KiB + 1", Route: "redemption", Status: 400, Body: errorBody("PAIRING_INVALID", ""), Pad: MaxAnswerBytes + 1, Outcome: bad},
	}
	src := "ADR-0040"
	files := []vectorFile{
		{Vector: "P1", Title: "GET /v1/meta", Source: src, Cases: p1},
		{Vector: "P2", Title: "Redemption", Source: src, Note: "{{origin}} is the test service's origin; the attempt sent is 2", Cases: p2},
		{Vector: "C1", Title: "Unknown members are ignored", Source: src, Cases: c1},
		{Vector: "C2", Title: "Known members are checked", Source: src, Cases: c2},
		{Vector: "C3", Title: "Key case", Source: src, Cases: c3},
		{Vector: "C4", Title: "Duplicate keys", Source: src, Cases: c4},
		{Vector: "C5", Title: "Number forms", Source: src, Cases: c5},
		{Vector: "C10", Title: "Answers without the envelope, and waits", Source: src, Note: "{{date+N}} is the host's clock plus N seconds, as an HTTP date", Cases: c10},
		{Vector: "C11", Title: "The error envelope's display members", Source: src, Cases: c11},
		{Vector: "D1", Title: "Display values", Source: src, Cases: d1},
		{Vector: "L3", Title: "Client size limits (control answers)", Source: src, Note: "pad grows the body with an unknown member to exactly that many bytes; the listing's rows are in L3-listing", Cases: l3},
	}
	return append(files, generatedDelivery()...)
}

func vectorDir() string { return filepath.Join("testdata", "conformance", "v1", "responses") }

// TestGenerateVectors writes the generated files with -update, and
// otherwise checks the files on disk are what the tables generate.
func TestGenerateVectors(t *testing.T) {
	for _, f := range generated() {
		b, err := json.MarshalIndent(f, "", "  ")
		if err != nil {
			t.Fatal(err)
		}
		b = append(b, '\n')
		path := filepath.Join(vectorDir(), f.Vector+".json")
		if *update {
			if err := os.WriteFile(path, b, 0o644); err != nil {
				t.Fatal(err)
			}
			continue
		}
		disk, err := os.ReadFile(path)
		if err != nil || string(disk) != string(b) {
			t.Errorf("%s is not what the tables generate: run go test ./lib/backup/hosted -run TestGenerateVectors -update", path)
		}
	}
}

// TestResponseVectors replays every case of every file through the client.
func TestResponseVectors(t *testing.T) {
	entries, err := os.ReadDir(vectorDir())
	if err != nil {
		t.Fatal(err)
	}
	var current vectorAnswer
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c := current
		for k, v := range c.Headers {
			w.Header().Set(k, v)
		}
		w.WriteHeader(c.Status)
		w.Write([]byte(c.Body))
	}))
	defer srv.Close()
	origin := srv.URL
	pool := srv.Client().Transport.(*http.Transport).TLSClientConfig.RootCAs
	now := time.Now().Truncate(time.Second)
	ctl, err := NewControl(origin, Options{RootCAs: pool, Now: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	count := 0
	for _, e := range entries {
		raw, err := os.ReadFile(filepath.Join(vectorDir(), e.Name()))
		if err != nil {
			t.Fatal(err)
		}
		var f vectorFile
		if err := json.Unmarshal(raw, &f); err != nil {
			t.Fatalf("%s: %v", e.Name(), err)
		}
		for _, c := range f.Cases {
			c = instantiate(c, origin, now)
			count++
			t.Run(f.Vector+"/"+c.Name+"/"+c.Route, func(t *testing.T) {
				current = c
				outcome, got := replay(ctl, c, now)
				if outcome != c.Outcome {
					t.Fatalf("outcome %q, want %q (status %d, body %.120q)", outcome, c.Outcome, c.Status, c.Body)
				}
				for k, want := range c.Expect {
					if got[k] != want {
						t.Errorf("%s = %q, want %q", k, got[k], want)
					}
				}
			})
		}
	}
	if count < 280 {
		t.Fatalf("only %d cases ran", count)
	}
}

func instantiate(c vectorAnswer, origin string, now time.Time) vectorAnswer {
	c.Body = strings.ReplaceAll(c.Body, vecCredential, runtimeCredential())
	c.Body = strings.ReplaceAll(c.Body, vecOrigin, origin)
	c.Body = tsPlaceholder.ReplaceAllStringFunc(c.Body, func(m string) string {
		n, _ := strconv.Atoi(tsPlaceholder.FindStringSubmatch(m)[1])
		return FormatTimestamp(now.Add(time.Duration(n) * time.Second))
	})
	for k, v := range c.Expect {
		c.Expect[k] = strings.ReplaceAll(v, vecOrigin, origin)
	}
	headers := map[string]string{}
	for k, v := range c.Headers {
		if strings.HasPrefix(v, "{{date") {
			n, _ := strconv.Atoi(strings.TrimSuffix(strings.TrimPrefix(v, "{{date"), "}}"))
			v = now.Add(time.Duration(n) * time.Second).UTC().Format(http.TimeFormat)
		}
		headers[k] = v
	}
	c.Headers = headers
	if c.Pad > 0 {
		// {"...":...,"pad":"xxx"} grown to exactly Pad bytes.
		base := strings.TrimSuffix(c.Body, "}") + `,"pad":""}`
		c.Body = strings.TrimSuffix(base, `""}`) + `"` + strings.Repeat("x", c.Pad-len(base)) + `"}`
	}
	return c
}

// replay sends the case's answer to the client: meta and redemption
// through their calls, every other route's non-2xx answer through the
// same classification the delivery's calls use.
func replay(ctl *Control, c vectorAnswer, now time.Time) (string, map[string]string) {
	got := map[string]string{}
	var err error
	switch Route(c.Route) {
	case RouteMeta:
		var m Meta
		m, err = ctl.Meta(context.Background())
		got["minArchiveBytes"] = fmt.Sprint(m.MinArchiveBytes)
	case RouteRedeem:
		var r Redemption
		r, err = ctl.Redeem(context.Background(), RedeemRequest{PairingCode: "vlbp_" + strings.Repeat("y", 22), RedemptionID: strings.Repeat("z", 22), Attempt: 2, InstallationID: "inst_x", Release: "0.54.0"})
		got["installationRef"], got["generation"], got["portalUrl"] = r.InstallationRef, fmt.Sprint(r.Generation), r.PortalURL
	case RouteAnnounce:
		var a Answer
		a, err = ctl.Announce(context.Background(), "cred", AnnounceRequest{ArchiveID: vecArchive, InstallationID: "inst_x", Size: 24488, SHA256: vecSHA, ContentMD5: vecMD5})
		got["status"], got["wait"] = a.Status, fmt.Sprint(int64(a.Wait/time.Second))
	case RouteComplete:
		var a Answer
		a, err = ctl.Complete(context.Background(), "cred", CompleteRequest{ArchiveID: vecArchive, InstallationID: "inst_x"})
		got["status"], got["reason"], got["size"], got["sha256"], got["announceId"] = a.Status, a.Reason, fmt.Sprint(a.Size), a.SHA256, a.AnnounceID
		got["wait"] = fmt.Sprint(int64(a.Wait / time.Second))
	case RouteReport:
		err = ctl.SendReport(context.Background(), "cred", Report{ReportVersion: 1, ArchiveID: vecArchive})
	case RouteListing:
		var l []Listed
		l, err = ctl.List(context.Background(), "token")
		reported := 0
		for _, e := range l {
			if e.Reported != nil {
				reported++
			}
		}
		got["count"], got["reported"] = fmt.Sprint(len(l)), fmt.Sprint(reported)
	case RouteDownload:
		var d Download
		d, err = ctl.DownloadURL(context.Background(), "token", vecArchive)
		got["size"] = fmt.Sprint(d.Size)
	default:
		_, err = ctl.do(context.Background(), Route(c.Route), http.MethodPost, "/v1/archives", "", map[string]string{}, MaxAnswerBytes)
	}
	if err == nil {
		return "accepted", got
	}
	f, ok := err.(*Failure)
	if !ok {
		return "error " + err.Error(), got
	}
	got["wait"] = fmt.Sprint(int64(f.Wait / time.Second))
	got["message"], got["field"], got["cutoff"] = f.Message, f.Field, f.Cutoff
	switch f.Kind {
	case KindError:
		return "error " + string(f.Code), got
	case KindMalformed:
		return "malformed", got
	case KindUnsupported:
		return "unsupported", got
	}
	return "retry", got
}

// TestTimestamps is T1 (as R7): the one form, and a real date.
func TestTimestamps(t *testing.T) {
	for _, s := range []string{"2026-11-30T12:00:00Z", "2026-11-30T12:00:00.123Z", "2026-11-30T12:00:00.123456789Z", "2028-02-29T00:00:00Z"} {
		if _, ok := ParseTimestamp(s); !ok {
			t.Errorf("%s refused", s)
		}
	}
	for _, s := range []string{"2026-11-30T12:00Z", "2026-11-30T12:00:00.1234567890Z", "2026-11-30T12:00:00+00:00", "2026-11-30t12:00:00Z",
		"2026-11-30T12:00:00z", "2026-02-30T00:00:00Z", "2027-02-29T00:00:00Z", "2026-11-30T23:59:60Z", " 2026-11-30T12:00:00Z", "2026-11-30T12:00:00Z "} {
		if _, ok := ParseTimestamp(s); ok {
			t.Errorf("%s accepted", s)
		}
	}
}

// TestRetryAfterSeconds is C5's retryAfterSeconds forms: any non-negative
// number, rounded up, capped at a day.
func TestRetryAfterSeconds(t *testing.T) {
	for lit, want := range map[string]int64{"3": 3, "2.5": 3, "86400.4": 86400, "1e9": 86400, "0": 0} {
		got, ok := waitOf(lit)
		if !ok || got != want {
			t.Errorf("%s: %d %t, want %d", lit, got, ok, want)
		}
	}
	for _, lit := range []string{"-1", "-0.5"} {
		if _, ok := waitOf(lit); ok {
			t.Errorf("%s accepted", lit)
		}
	}
}

// NOT_ENTITLED's details.reason is kept when it is a value this release
// knows, and only for that code.
func TestDetailReason(t *testing.T) {
	answer := func(code Code, status int, reason string) string {
		body := fmt.Sprintf(`{"error":{"code":%q,"message":"m","details":{"reason":%q}}}`, code, reason)
		return classify(RouteRedeem, status, nil, []byte(body), time.Now()).DetailReason
	}
	for _, reason := range detailReasons {
		if got := answer(NotEntitled, 403, reason); got != reason {
			t.Errorf("%s: %q", reason, got)
		}
	}
	if got := answer(NotEntitled, 403, "other\x1b"); got != "" {
		t.Errorf("an unknown reason: %q", got)
	}
	if got := answer(PairingInvalid, 400, "trial_used"); got != "" {
		t.Errorf("another code's reason: %q", got)
	}
}
