// SPDX-License-Identifier: Apache-2.0

package sync

import (
	"context"
	"errors"
	"io"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"
)

// fakeCoolify answers the move reader's requests from a table keyed by
// "METHOD path"; each answer is used once per entry in order, the last one
// repeating. It records every request.
type fakeCoolify struct {
	mu      sync.Mutex
	answers map[string][]fakeAnswer
	seen    []string
}

type fakeAnswer struct {
	status int
	body   string
	fail   bool // a network error
}

func (f *fakeCoolify) RoundTrip(r *http.Request) (*http.Response, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	key := r.Method + " " + r.URL.RequestURI()
	f.seen = append(f.seen, key)
	list := f.answers[key]
	if len(list) == 0 {
		return &http.Response{StatusCode: 599, Body: io.NopCloser(strings.NewReader("")), Request: r}, nil
	}
	a := list[0]
	if len(list) > 1 {
		f.answers[key] = list[1:]
	}
	if a.fail {
		return nil, errors.New("connection reset")
	}
	return &http.Response{StatusCode: a.status, Header: http.Header{"Content-Type": {"application/json"}},
		Body: io.NopCloser(strings.NewReader(a.body)), Request: r}, nil
}

const moveApp = "app-uuid-1"

func moveRequest(f *fakeCoolify) *Request {
	return &Request{BaseIdentity: "https://coolify.example", Destination: Fields{{"applicationUuid", moveApp}},
		Credential: "token", Client: &http.Client{Transport: f}}
}

func newFake(envs string) *fakeCoolify {
	return &fakeCoolify{answers: map[string][]fakeAnswer{
		"GET /api/v1/version":                           {{status: 200, body: `"4.7.10"`}},
		"GET /api/v1/applications/" + moveApp:           {{status: 200, body: `{"uuid":"` + moveApp + `","name":"web"}`}},
		"GET /api/v1/applications/" + moveApp + "/envs": {{status: 200, body: envs}},
	}}
}

func row(key, extra string) string {
	return `{"uuid":"u-` + key + `","key":"` + key + `","is_preview":false,"is_literal":true,"is_multiline":true,"is_buildtime":true,"is_runtime":true,"is_shown_once":false` + extra + `}`
}

func TestMoveReaderStatesAndRequests(t *testing.T) {
	envs := "[" + strings.Join([]string{
		row("A", `,"value":"one"`),
		row("B", `,"value":""`),
		row("C", `,"value":null`),
		row("D", ``),
		`{"uuid":"u-E","key":"E","is_preview":false,"is_shown_once":true}`,
		row("A", `,"value":"preview","is_preview":true`),
		`{"uuid":"u-F","key":"F","value":"x","comment":"note"}`,
	}, ",") + "]"
	f := newFake(envs)
	read, err := ReadCoolifyMove(context.Background(), moveRequest(f), true)
	if err != nil {
		t.Fatal(err)
	}
	if read.Version != "4.7.10" {
		t.Errorf("version %q", read.Version)
	}
	want := []struct {
		key     string
		state   MoveRowState
		preview bool
	}{{"A", MoveValue, false}, {"B", MoveEmpty, false}, {"C", MoveNull, false}, {"D", MoveWithheld, false}, {"E", MoveLocked, false}, {"A", MoveValue, true}, {"F", MoveValue, false}}
	if len(read.Rows) != len(want) {
		t.Fatalf("%d rows", len(read.Rows))
	}
	for i, w := range want {
		r := read.Rows[i]
		if r.Key != w.key || r.State != w.state || r.Preview != w.preview {
			t.Errorf("row %d: %+v", i, r)
		}
	}
	if read.Rows[0].Value != "one" || read.Rows[6].Comment == nil || *read.Rows[6].Comment != "note" || read.Rows[6].Literal != nil {
		t.Errorf("values and flags: %+v %+v", read.Rows[0], read.Rows[6])
	}
	if got := strings.Join(f.seen, "; "); got != "GET /api/v1/version; GET /api/v1/applications/"+moveApp+"; GET /api/v1/applications/"+moveApp+"/envs" {
		t.Errorf("requests: %s", got)
	}
	// Without the application read: two GETs.
	f = newFake("[]")
	if _, err := ReadCoolifyMove(context.Background(), moveRequest(f), false); err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(f.seen, "; "); got != "GET /api/v1/version; GET /api/v1/applications/"+moveApp+"/envs" {
		t.Errorf("requests: %s", got)
	}
}

func TestMoveReaderRefusesWhatItCannotReadExactly(t *testing.T) {
	for name, envs := range map[string]string{
		"not an array":        `{"data":[]}`,
		"not json":            `<html>`,
		"row not an object":   `[1]`,
		"row an array":        `[[]]`,
		"no uuid":             `[{"key":"A","value":"x"}]`,
		"number key":          `[{"uuid":"u","key":3,"value":"x"}]`,
		"empty key":           `[{"uuid":"u","key":"","value":"x"}]`,
		"number value":        `[{"uuid":"u","key":"A","value":3}]`,
		"object value":        `[{"uuid":"u","key":"A","value":{}}]`,
		"string flag":         `[{"uuid":"u","key":"A","value":"x","is_literal":"true"}]`,
		"number preview flag": `[{"uuid":"u","key":"A","value":"x","is_preview":0}]`,
		"number comment":      `[{"uuid":"u","key":"A","value":"x","comment":1}]`,
	} {
		t.Run(name, func(t *testing.T) {
			_, err := ReadCoolifyMove(context.Background(), moveRequest(newFake(envs)), true)
			var me *MoveReadError
			if !errors.As(err, &me) || me.Reason != MoveMalformed || me.Step != "envs" {
				t.Fatalf("got %v", err)
			}
		})
	}
	// Two production rows with one key stop the move; a preview copy does not.
	_, err := ReadCoolifyMove(context.Background(), moveRequest(newFake("["+row("A", `,"value":"1"`)+","+row("A", `,"value":"2"`)+"]")), true)
	var me *MoveReadError
	if !errors.As(err, &me) || me.Reason != MoveAmbiguousKey || me.Key != "A" {
		t.Fatalf("duplicate key: %v", err)
	}
	if _, err := ReadCoolifyMove(context.Background(), moveRequest(newFake("["+row("A", `,"value":"1"`)+","+row("A", `,"value":"2","is_preview":true`)+"]")), true); err != nil {
		t.Fatalf("a preview copy: %v", err)
	}
}

func TestMoveReaderVersionAndApplication(t *testing.T) {
	for name, c := range map[string]struct {
		version, app string
		want         MoveReadReason
	}{
		"4.6":            {`"4.6.2"`, "", MoveUnsupportedVersion},
		"5.0":            {`"5.0.0"`, "", MoveUnsupportedVersion},
		"a sign-in page": {`<html>`, "", MoveNotCoolify},
		"another app":    {`"4.7.10"`, `{"uuid":"other"}`, MoveWrongApplication},
		"not an object":  {`"4.7.10"`, `[]`, MoveWrongApplication},
	} {
		t.Run(name, func(t *testing.T) {
			f := newFake("[]")
			f.answers["GET /api/v1/version"] = []fakeAnswer{{status: 200, body: c.version}}
			if c.app != "" {
				f.answers["GET /api/v1/applications/"+moveApp] = []fakeAnswer{{status: 200, body: c.app}}
			}
			_, err := ReadCoolifyMove(context.Background(), moveRequest(f), true)
			var me *MoveReadError
			if !errors.As(err, &me) || me.Reason != c.want {
				t.Fatalf("got %v", err)
			}
		})
	}
	for _, v := range []string{`"4.7.0"`, `"v4.7.10"`, `4.7.10`, `"4.7.10-beta.1"`, `"4.7"`} {
		f := newFake("[]")
		f.answers["GET /api/v1/version"] = []fakeAnswer{{status: 200, body: v}}
		if _, err := ReadCoolifyMove(context.Background(), moveRequest(f), false); err != nil {
			t.Errorf("%s: %v", v, err)
		}
	}
}

func TestMoveReaderClassifiesRefusals(t *testing.T) {
	for name, c := range map[string]struct {
		status int
		body   string
		want   MoveReadReason
	}{
		"401":          {401, `{"message":"Unauthenticated."}`, MoveTokenRejected},
		"400":          {400, `{"message":"Invalid token."}`, MoveTokenRejected},
		"404":          {404, `{"message":"Application not found"}`, MoveNotFound},
		"ability":      {403, `{"message":"Missing required permissions: read"}`, MoveAbilityDenied},
		"scope":        {403, `{"message":"This API token is limited to selected projects, environments, or resources, so it cannot use this endpoint."}`, MoveScopeDenied},
		"resource":     {403, `{"message":"This action is unauthorized."}`, MoveResourceDenied},
		"api disabled": {403, `{"message":"API is disabled."}`, MoveAPIDisabled},
		"address":      {403, `{"message":"You are not allowed to access the API."}`, MoveAddressNotAllowed},
		"other 403":    {403, `nope`, MoveForbidden},
		"422":          {422, `{}`, MoveUnexpectedStatus},
	} {
		t.Run(name, func(t *testing.T) {
			f := newFake("[]")
			f.answers["GET /api/v1/applications/"+moveApp+"/envs"] = []fakeAnswer{{status: c.status, body: c.body}}
			_, err := ReadCoolifyMove(context.Background(), moveRequest(f), true)
			var me *MoveReadError
			if !errors.As(err, &me) || me.Reason != c.want || me.Step != "envs" || me.HTTPStatus != c.status {
				t.Fatalf("got %v", err)
			}
			if strings.Contains(err.Error(), "required") || strings.Contains(err.Error(), "unauthorized") {
				t.Fatalf("Coolify's text came through: %v", err)
			}
			if n := strings.Count(strings.Join(f.seen, ";"), "/envs"); n != 1 {
				t.Fatalf("a %d answer was retried: %d requests", c.status, n)
			}
		})
	}
}

func TestMoveReaderRetriesOnceOnNetworkErrorsAnd5xx(t *testing.T) {
	defer func(d time.Duration) { MoveRetryDelay = d }(MoveRetryDelay)
	MoveRetryDelay = time.Millisecond
	envs := "GET /api/v1/applications/" + moveApp + "/envs"
	// One failure, then the answer: read.
	for name, first := range map[string]fakeAnswer{"network": {fail: true}, "502": {status: 502}} {
		f := newFake("[]")
		f.answers[envs] = []fakeAnswer{first, {status: 200, body: "[]"}}
		if _, err := ReadCoolifyMove(context.Background(), moveRequest(f), true); err != nil {
			t.Errorf("%s then 200: %v", name, err)
		}
		if n := strings.Count(strings.Join(f.seen, ";"), "/envs"); n != 2 {
			t.Errorf("%s: %d requests", name, n)
		}
	}
	// Two failures: stopped after the one retry.
	for name, a := range map[string]fakeAnswer{"network": {fail: true}, "503": {status: 503}} {
		f := newFake("[]")
		f.answers[envs] = []fakeAnswer{a, a, {status: 200, body: "[]"}}
		_, err := ReadCoolifyMove(context.Background(), moveRequest(f), true)
		var me *MoveReadError
		if !errors.As(err, &me) {
			t.Fatalf("%s twice: %v", name, err)
		}
		if n := strings.Count(strings.Join(f.seen, ";"), "/envs"); n != 2 {
			t.Errorf("%s twice: %d requests", name, n)
		}
	}
	// An ended context retries nothing.
	f := newFake("[]")
	f.answers["GET /api/v1/version"] = []fakeAnswer{{status: 500}, {status: 200, body: `"4.7.10"`}}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := ReadCoolifyMove(ctx, moveRequest(f), true); err == nil {
		t.Fatal("read with an ended context")
	}
	if len(f.seen) > 1 {
		t.Errorf("requests after the context ended: %v", f.seen)
	}
}

// Every request the reader sends is a GET, whatever the answers.
func TestMoveReaderOnlyReads(t *testing.T) {
	defer func(d time.Duration) { MoveRetryDelay = d }(MoveRetryDelay)
	MoveRetryDelay = time.Millisecond
	for _, status := range []int{200, 401, 403, 404, 422, 500} {
		f := newFake("[]")
		for k := range f.answers {
			f.answers[k] = []fakeAnswer{{status: status, body: `"4.7.10"`}}
		}
		_, _ = ReadCoolifyMove(context.Background(), moveRequest(f), true)
		for _, s := range f.seen {
			if !strings.HasPrefix(s, "GET ") {
				t.Fatalf("status %d: %s", status, s)
			}
		}
	}
}

// A version is shown as its numbers, and a beta number when Coolify names
// one: nothing else of what it answered.
func TestMoveVersionLabel(t *testing.T) {
	for in, want := range map[string]string{
		"4.7.10": "4.7.10", "4.7": "4.7", "4.7.10+arbitrarytext": "4.7.10", "4.7.0-beta.3": "4.7.0-beta.3",
		"4.7.0-beta.3+build.9": "4.7.0-beta.3", "4.7-rc1": "4.7", "4.7.2_any-thing": "4.7.2", "not a version": "",
	} {
		if got := MoveVersionLabel(in); got != want {
			t.Errorf("MoveVersionLabel(%q) = %q, want %q", in, got, want)
		}
	}
}
