// SPDX-License-Identifier: Apache-2.0

package sync

import (
	"context"
	"io"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// A Coolify application's runtimeOnly and buildOnly options: a list, or a
// comma-separated string, of env keys, stored canonical (deduplicated,
// sorted, comma-separated) after platformExpands; at most 500 each, never
// the same name in both, never with the Target-wide buildTime, never on a
// service. An empty list is no option.
func TestCoolifyExposureOptions(t *testing.T) {
	canonical := func(raw Object) (Fields, string) {
		t.Helper()
		d, err := CoolifyAdapter.CanonicalizeDestination(raw)
		if err != nil {
			return nil, err.Error()
		}
		return d.Fields, ""
	}
	fields, problem := canonical(Object{{"applicationUuid", "app-1"}, {"buildOnly", "ASSET_TOKEN"},
		{"runtimeOnly", []any{"DB_URL", " API_KEY ", "DB_URL", ""}}, {"platformExpands", []any{"HOST"}}, {"deployAction", "restart"}})
	want := Fields{{"applicationUuid", "app-1"}, {"deployAction", "restart"}, {"platformExpands", "HOST"},
		{"runtimeOnly", "API_KEY,DB_URL"}, {"buildOnly", "ASSET_TOKEN"}}
	if problem != "" || !slices.Equal(fields, want) {
		t.Fatalf("got %v %q, want %v", fields, problem, want)
	}
	// Absent, null, "" and [] are no option.
	for _, empty := range []any{nil, "", []any{}} {
		fields, problem := canonical(Object{{"applicationUuid", "app-1"}, {"runtimeOnly", empty}, {"buildOnly", empty}})
		if problem != "" || !slices.Equal(fields, Fields{{"applicationUuid", "app-1"}}) {
			t.Fatalf("%#v: %v %q", empty, fields, problem)
		}
	}
	// A service takes an empty list, as with platformExpands.
	if fields, problem := canonical(Object{{"serviceUuid", "svc-1"}, {"runtimeOnly", []any{}}}); problem != "" || !slices.Equal(fields, Fields{{"serviceUuid", "svc-1"}}) {
		t.Fatalf("a service with an empty list: %v %q", fields, problem)
	}
	many := make([]any, 501)
	for i := range many {
		many[i] = "N" + strconv.Itoa(i)
	}
	for name, tc := range map[string]struct {
		raw  Object
		want string
	}{
		"in both":          {Object{{"applicationUuid", "app-1"}, {"runtimeOnly", "A,B"}, {"buildOnly", []any{"B"}}}, `runtimeOnly and buildOnly both list "B"`},
		"with buildTime":   {Object{{"applicationUuid", "app-1"}, {"buildTime", false}, {"runtimeOnly", "A"}}, "runtimeOnly cannot be combined with buildTime"},
		"build, buildTime": {Object{{"applicationUuid", "app-1"}, {"buildTime", "true"}, {"buildOnly", []any{"A"}}}, "buildOnly cannot be combined with buildTime"},
		"not a key":        {Object{{"applicationUuid", "app-1"}, {"runtimeOnly", "1A"}}, `Coolify runtimeOnly: "1A" is not an env key`},
		"not a list":       {Object{{"applicationUuid", "app-1"}, {"buildOnly", true}}, "Coolify buildOnly must be a list of env keys"},
		"not names":        {Object{{"applicationUuid", "app-1"}, {"buildOnly", []any{1.0}}}, "Coolify buildOnly must be a list of env keys"},
		"too many":         {Object{{"applicationUuid", "app-1"}, {"runtimeOnly", many}}, "Coolify runtimeOnly lists at most 500 names"},
		"a service":        {Object{{"serviceUuid", "svc-1"}, {"runtimeOnly", "A"}}, "A Coolify service takes no runtimeOnly option"},
		"a service, build": {Object{{"serviceUuid", "svc-1"}, {"buildOnly", []any{"A"}}}, "A Coolify service takes no buildOnly option"},
	} {
		if _, problem := canonical(tc.raw); !strings.Contains(problem, tc.want) {
			t.Errorf("%s: %q, want %q", name, problem, tc.want)
		}
	}
	if _, problem := canonical(Object{{"applicationUuid", "app-1"}, {"runtimeOnly", many[:500]}}); problem != "" {
		t.Errorf("500 names: %q", problem)
	}
	// Only a Coolify application takes them: GitHub and Convex refuse them.
	if _, err := GitHubActionsAdapter.CanonicalizeDestination(Object{{"repo", "api"}, {"runtimeOnly", []any{"A"}}}); err == nil ||
		!strings.Contains(err.Error(), "A GitHub destination takes no runtimeOnly option") {
		t.Errorf("GitHub: %v", err)
	}
	if d, err := GitHubActionsAdapter.CanonicalizeDestination(Object{{"repo", "api"}, {"buildOnly", []any{}}}); err != nil || len(d.Fields) != 1 {
		t.Errorf("GitHub with an empty list: %+v %v", d, err)
	}
	if _, err := ConvexAdapter.CanonicalizeDestination(Object{{"buildOnly", "A"}}); err == nil {
		t.Error("Convex took buildOnly")
	}
	// Options never enter the identity.
	if d, err := CoolifyAdapter.CanonicalizeDestination(Object{{"applicationUuid", "app-1"}, {"runtimeOnly", "A"}}); err != nil || d.Key != "app-1" {
		t.Fatalf("the key: %+v %v", d, err)
	}
	// A patch keeps them unless it names a service.
	keeper := CoolifyAdapter.(OptionKeeper)
	if got := keeper.KeptOptions(Object{{"applicationUuid", "app-2"}}); !slices.Equal(got, []string{"runtimeOnly", "buildOnly"}) {
		t.Errorf("kept for an application: %v", got)
	}
	if got := keeper.KeptOptions(Object{{"serviceUuid", "svc-1"}}); got != nil {
		t.Errorf("kept for a service: %v", got)
	}
}

// coolifyExchange is a fake Coolify: GET …/envs answers rows, and each
// POST answers status (201 unless the queue says otherwise); every write
// body is recorded.
type coolifyExchange struct {
	rows    string
	answers []int
	// refusal, when set, is the body of every answer that is not 2xx.
	refusal string
	writes  []string
}

func (c *coolifyExchange) request(destination Fields) *Request {
	client := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		answer := func(status int, body string) (*http.Response, error) {
			return &http.Response{StatusCode: status, Header: http.Header{"Content-Type": {"application/json"}},
				Body: io.NopCloser(strings.NewReader(body)), Request: r}, nil
		}
		if r.Method == "GET" {
			return answer(200, c.rows)
		}
		b, _ := io.ReadAll(r.Body)
		c.writes = append(c.writes, r.Method+" "+string(b))
		status := 201
		if len(c.answers) > 0 {
			status, c.answers = c.answers[0], c.answers[1:]
		}
		if status >= 300 && c.refusal != "" {
			return answer(status, c.refusal)
		}
		return answer(status, `{"uuid":"x"}`)
	})}
	return &Request{BaseIdentity: "https://coolify.example.com", Destination: destination, Credential: "tok", Client: client}
}

// A key Coolify does not have yet is created with the flags its exposure
// gives: runtime-only (is_buildtime false, is_runtime true), build-only
// (the reverse), and a name in neither with no flag at all, as before, so
// Coolify's default applies. An existing key keeps its own flags, whatever
// the options say: the update sends none (see
// TestCoolifyUpdateLeavesTheExposureFlagsAlone).
func TestCoolifyCreateSendsTheNamesExposure(t *testing.T) {
	d, err := CoolifyAdapter.CanonicalizeDestination(Object{{"applicationUuid", "app-1"},
		{"runtimeOnly", []any{"API_KEY", "KEPT"}}, {"buildOnly", []any{"ASSET_TOKEN"}}})
	if err != nil {
		t.Fatal(err)
	}
	c := &coolifyExchange{rows: `[{"uuid":"r1","key":"KEPT","value":"old","is_literal":true,"is_multiline":true,"is_buildtime":true,"is_runtime":true,"is_preview":false}]`}
	outcomes, err := CoolifyAdapter.WriteValues(context.Background(), c.request(d.Fields),
		[]SyncItem{{Name: "API_KEY", Value: "a"}, {Name: "ASSET_TOKEN", Value: "b"}, {Name: "PLAIN", Value: "c"}, {Name: "KEPT", Value: "d"}})
	if err != nil {
		t.Fatal(err)
	}
	for _, o := range outcomes {
		if !o.OK {
			t.Fatalf("outcome %+v", o)
		}
	}
	want := []string{
		`POST {"key":"API_KEY","value":"a","is_preview":false,"is_literal":true,"is_multiline":true,"is_buildtime":false,"is_runtime":true}`,
		`POST {"key":"ASSET_TOKEN","value":"b","is_preview":false,"is_literal":true,"is_multiline":true,"is_buildtime":true,"is_runtime":false}`,
		`POST {"key":"PLAIN","value":"c","is_preview":false,"is_literal":true,"is_multiline":true}`,
		`PATCH {"key":"KEPT","value":"d","is_preview":false,"is_literal":true,"is_multiline":true,"is_shown_once":false}`,
	}
	if !slices.Equal(c.writes, want) {
		t.Fatalf("sent\n%s\nwant\n%s", strings.Join(c.writes, "\n"), strings.Join(want, "\n"))
	}

	// Without the options, a create sends no flag: today's behaviour.
	plain, err := CoolifyAdapter.CanonicalizeDestination(Object{{"applicationUuid", "app-1"}})
	if err != nil {
		t.Fatal(err)
	}
	c = &coolifyExchange{rows: `[]`}
	if _, err := CoolifyAdapter.WriteValues(context.Background(), c.request(plain.Fields), []SyncItem{{Name: "API_KEY", Value: "a"}}); err != nil {
		t.Fatal(err)
	}
	if want := []string{`POST {"key":"API_KEY","value":"a","is_preview":false,"is_literal":true,"is_multiline":true}`}; !slices.Equal(c.writes, want) {
		t.Fatalf("without options: %v", c.writes)
	}
}

// An instance that refuses the current vocabulary (422, nothing written)
// is asked again in the legacy one, which has only the build-time flag: a
// runtime-only name is sent is_build_time false, a build-only one true.
func TestCoolifyLegacyCreateSendsTheBuildTimeFlag(t *testing.T) {
	d, err := CoolifyAdapter.CanonicalizeDestination(Object{{"applicationUuid", "app-1"}, {"runtimeOnly", "API_KEY"}, {"buildOnly", "ASSET_TOKEN"}})
	if err != nil {
		t.Fatal(err)
	}
	c := &coolifyExchange{rows: `[]`, answers: []int{422}}
	if _, err := CoolifyAdapter.WriteValues(context.Background(), c.request(d.Fields),
		[]SyncItem{{Name: "API_KEY", Value: "a"}, {Name: "ASSET_TOKEN", Value: "b"}, {Name: "PLAIN", Value: "c"}}); err != nil {
		t.Fatal(err)
	}
	want := []string{
		`POST {"key":"API_KEY","value":"a","is_preview":false,"is_literal":true,"is_multiline":true,"is_buildtime":false,"is_runtime":true}`,
		`POST {"key":"API_KEY","value":"a","is_preview":false,"is_literal":true,"is_build_time":false}`,
		`POST {"key":"ASSET_TOKEN","value":"b","is_preview":false,"is_literal":true,"is_build_time":true}`,
		`POST {"key":"PLAIN","value":"c","is_preview":false,"is_literal":true}`,
	}
	if !slices.Equal(c.writes, want) {
		t.Fatalf("sent\n%s\nwant\n%s", strings.Join(c.writes, "\n"), strings.Join(want, "\n"))
	}
}

// A repair after a row was deleted in Coolify: the run reads the rows, the
// name is gone, and the create that brings it back sends its exposure, so
// a runtime-only secret does not come back build-time too.
func TestCoolifyRecreatedRowKeepsItsExposure(t *testing.T) {
	d, err := CoolifyAdapter.CanonicalizeDestination(Object{{"applicationUuid", "app-1"}, {"runtimeOnly", "API_KEY"}})
	if err != nil {
		t.Fatal(err)
	}
	// The stored destination, as a run reads it back from the database.
	stored := Fields{}
	for _, f := range d.Fields {
		stored = append(stored, Field{f.Key, f.Value})
	}
	c := &coolifyExchange{rows: `[{"uuid":"r2","key":"OTHER","value":"x","is_literal":true,"is_multiline":true,"is_buildtime":false,"is_runtime":true,"is_preview":false}]`}
	if _, err := CoolifyAdapter.WriteValues(context.Background(), c.request(stored), []SyncItem{{Name: "API_KEY", Value: "a"}}); err != nil {
		t.Fatal(err)
	}
	if want := []string{`POST {"key":"API_KEY","value":"a","is_preview":false,"is_literal":true,"is_multiline":true,"is_buildtime":false,"is_runtime":true}`}; !slices.Equal(c.writes, want) {
		t.Fatalf("the recreation: %v", c.writes)
	}
	// A stored destination that lists a name in both (none the adapter
	// writes) makes it runtime-only, every time.
	both := Fields{{"applicationUuid", "app-1"}, {"runtimeOnly", "API_KEY"}, {"buildOnly", "API_KEY"}}
	for range 20 {
		if got := exposureOf(both)["API_KEY"]; got != exposureRuntime {
			t.Fatalf("a name in both: %v", got)
		}
	}
}

// An update of an existing key in the current vocabulary sends no
// build-time or runtime flag: every Coolify that speaks it keeps a flag a
// PATCH omits, so a flag changed in Coolify during a push stays as it was
// set. The Target-wide buildTime option still sends both, as it decides
// them. The legacy vocabulary resets an omitted flag, so there the row's
// is_build_time is sent back.
func TestCoolifyUpdateLeavesTheExposureFlagsAlone(t *testing.T) {
	rows := `[{"uuid":"r1","key":"SECRET","value":"old","is_literal":true,"is_multiline":true,"is_shown_once":true,"is_buildtime":false,"is_runtime":true,"is_preview":false}]`
	for _, tc := range []struct {
		name        string
		destination Object
		want        string
	}{
		{"no option", Object{{"applicationUuid", "app-1"}},
			`PATCH {"key":"SECRET","value":"new","is_preview":false,"is_literal":true,"is_multiline":true,"is_shown_once":true}`},
		{"listed in an exposure list", Object{{"applicationUuid", "app-1"}, {"buildOnly", []any{"SECRET"}}},
			`PATCH {"key":"SECRET","value":"new","is_preview":false,"is_literal":true,"is_multiline":true,"is_shown_once":true}`},
		{"buildTime true", Object{{"applicationUuid", "app-1"}, {"buildTime", true}},
			`PATCH {"key":"SECRET","value":"new","is_preview":false,"is_literal":true,"is_multiline":true,"is_shown_once":true,"is_buildtime":true,"is_runtime":true}`},
		{"buildTime false", Object{{"applicationUuid", "app-1"}, {"buildTime", false}},
			`PATCH {"key":"SECRET","value":"new","is_preview":false,"is_literal":true,"is_multiline":true,"is_shown_once":true,"is_buildtime":false,"is_runtime":true}`},
	} {
		d, err := CoolifyAdapter.CanonicalizeDestination(tc.destination)
		if err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		c := &coolifyExchange{rows: rows}
		if _, err := CoolifyAdapter.WriteValues(context.Background(), c.request(d.Fields), []SyncItem{{Name: "SECRET", Value: "new"}}); err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		if !slices.Equal(c.writes, []string{tc.want}) {
			t.Errorf("%s: sent %v\nwant %s", tc.name, c.writes, tc.want)
		}
	}
	// The legacy vocabulary: the row's flag goes back, as an omitted one
	// would be reset to false.
	c := &coolifyExchange{rows: `[{"uuid":"r1","key":"SECRET","value":"old","is_literal":true,"is_build_time":true,"is_preview":false}]`}
	plain, err := CoolifyAdapter.CanonicalizeDestination(Object{{"applicationUuid", "app-1"}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := CoolifyAdapter.WriteValues(context.Background(), c.request(plain.Fields), []SyncItem{{Name: "SECRET", Value: "new"}}); err != nil {
		t.Fatal(err)
	}
	if want := []string{`PATCH {"key":"SECRET","value":"new","is_preview":false,"is_literal":true,"is_build_time":true}`}; !slices.Equal(c.writes, want) {
		t.Errorf("legacy: sent %v, want %v", c.writes, want)
	}
}

// Some v4.0.0 betas take only key, value, is_preview and is_literal on an
// env create or update, and refuse every other field with a 422 naming
// it. For a Target with runtimeOnly or buildOnly, such a refusal says the
// Coolify cannot set the exposure and to upgrade it; any other 422, or
// one for a Target without the lists, is reported as before.
func TestCoolifyRefusedFlagsSayToUpgrade(t *testing.T) {
	const refused = `{"message":"Validation failed.","errors":{"is_multiline":["This field is not allowed."],"is_buildtime":["This field is not allowed."]}}`
	const refusedLegacy = `{"message":"Validation failed.","errors":{"is_build_time":["This field is not allowed."]}}`
	const otherwise = `{"message":"Validation failed.","errors":{"value":["The value field is required."]}}`
	currentRow := `[{"uuid":"r1","key":"API_KEY","value":"old","is_literal":true,"is_buildtime":true,"is_runtime":true,"is_preview":false}]`
	lists := Object{{"applicationUuid", "app-1"}, {"runtimeOnly", []any{"API_KEY"}}}
	for _, tc := range []struct {
		name        string
		destination Object
		rows        string
		answers     []int
		refusal     string
		want        string
		writes      int
	}{
		// A create is tried in the current vocabulary, then the legacy one:
		// the beta refuses both.
		{"create", lists, `[]`, []int{422, 422}, refused, coolifyExposureUnsupported, 2},
		{"create, legacy refusal", lists, `[]`, []int{422, 422}, refusedLegacy, coolifyExposureUnsupported, 2},
		{"update", lists, currentRow, []int{422}, refused, coolifyExposureUnsupported, 1},
		{"another field refused", lists, currentRow, []int{422}, otherwise, "HTTP 422", 1},
		{"no lists", Object{{"applicationUuid", "app-1"}}, currentRow, []int{422}, refused, "HTTP 422", 1},
		{"buildOnly alone", Object{{"applicationUuid", "app-1"}, {"buildOnly", "API_KEY"}}, currentRow, []int{422}, refused, coolifyExposureUnsupported, 1},
	} {
		d, err := CoolifyAdapter.CanonicalizeDestination(tc.destination)
		if err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		c := &coolifyExchange{rows: tc.rows, answers: tc.answers, refusal: tc.refusal}
		outcomes, err := CoolifyAdapter.WriteValues(context.Background(), c.request(d.Fields), []SyncItem{{Name: "API_KEY", Value: "a"}})
		if err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		if len(outcomes) != 1 || outcomes[0].OK || outcomes[0].Error != tc.want {
			t.Errorf("%s: %+v, want %q", tc.name, outcomes, tc.want)
		}
		if len(c.writes) != tc.writes {
			t.Errorf("%s: sent %v", tc.name, c.writes)
		}
	}
}
