// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"github.com/varlatch/varlatch/go/cmd/varlatch/internal/apiclient"
	"github.com/varlatch/varlatch/go/lib/jsjson"
	vsync "github.com/varlatch/varlatch/go/lib/sync"
)

// integrationsServer is a server with two environments: production, with an
// "All items" integration (snt_all) that excludes OLD_* and an explicit one
// (snt_list), and locked, which this identity may not read. It keeps every
// request that is not a read.
type integrationsServer struct {
	url           string
	mapping       string // snt_all's
	extra         string // more members of snt_all
	noSync        bool   // the identity lacks config.sync.manage
	noConnections bool
	writes        []string
	reads         []string
}

const integrationsBase = "/v1/organizations/acme/projects/web"

func newIntegrationsServer(t *testing.T) (*integrationsServer, func(assisted string, args ...string) (int, string, string)) {
	t.Helper()
	s := &integrationsServer{mapping: `{"kind":"wildcard","exclude":["OLD_*"]}`}
	srv := httptest.NewServer(http.HandlerFunc(s.serve))
	t.Cleanup(srv.Close)
	s.url = srv.URL
	_, env := setupMemberTestRepo(t, srv.URL)
	return s, func(assisted string, args ...string) (int, string, string) {
		env["VARLATCH_ASSISTED"] = assisted
		var stdout, stderr bytes.Buffer
		code := Main(args, env, IO{Stdin: strings.NewReader(""), Stdout: &stdout, Stderr: &stderr})
		return code, stdout.String(), stderr.String()
	}
}

func (s *integrationsServer) all() string {
	return `{"id":"snt_all","connectionId":"con_1","destination":{"repo":"api","environment":"live"},"mapping":` + s.mapping +
		`,"removeOrphans":false,"redeploy":false,"state":"active","disabledReason":null,"failureCount":0,"needsSync":false,"lastAttemptAt":"2026-12-20T10:00:00.000Z","lastResult":"ok","lastNotes":null,"drained":true,"version":4` + s.extra + `}`
}

const listTarget = `{"id":"snt_list","connectionId":"con_1","destination":{"repo":"other"},"mapping":{"kind":"explicit","items":[{"name":"API_KEY","rename":"KEY","secretAffirmed":true},{"name":"LOG_LEVEL","secretAffirmed":false},{"name":"OLD_ONE","secretAffirmed":false}]},"removeOrphans":true,"redeploy":false,"state":"active","disabledReason":null,"failureCount":3,"needsSync":true,"lastAttemptAt":null,"lastResult":"degraded: AdapterError: bad (401)","lastNotes":null,"version":1}`

func (s *integrationsServer) serve(w http.ResponseWriter, req *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	body, _ := io.ReadAll(req.Body)
	refuse := func(status int, code string) {
		w.WriteHeader(status)
		_, _ = io.WriteString(w, `{"error":{"code":"`+code+`","message":"no"}}`)
	}
	target := integrationsBase + "/environments/production/sync-targets"
	if req.Method != "GET" {
		s.writes = append(s.writes, req.Method+" "+strings.TrimPrefix(req.URL.Path, integrationsBase)+" "+string(body))
	} else {
		s.reads = append(s.reads, strings.TrimPrefix(req.URL.Path, integrationsBase))
	}
	withNames := func(t, names string) string { return strings.TrimSuffix(t, "}") + `,"names":[` + names + `]}` }
	switch req.Method + " " + req.URL.Path {
	case "GET " + integrationsBase + "/environments":
		_, _ = io.WriteString(w, `{"items":[{"id":"env_1","name":"production"},{"id":"env_2","name":"locked"}],"nextCursor":null}`)
	case "GET " + target:
		if s.noSync {
			refuse(403, "PERMISSION_DENIED")
			return
		}
		_, _ = io.WriteString(w, `{"items":[`+s.all()+`,`+listTarget+`],"nextCursor":null}`)
	case "GET " + target + "/snt_all":
		_, _ = io.WriteString(w, withNames(s.all(), `{"name":"API_KEY","state":"written","updatedAt":"2026-12-20T10:00:00.000Z","error":null},`+
			`{"name":"GHOST","state":"written","updatedAt":"2026-12-01T10:00:00.000Z","error":null},{"name":"GONE","state":"tombstone","updatedAt":"2026-12-01T10:00:00.000Z","error":null}`))
	case "GET " + target + "/snt_list":
		_, _ = io.WriteString(w, withNames(listTarget, ""))
	case "GET /v1/organizations/acme/platform-connections":
		if s.noConnections {
			refuse(403, "PERMISSION_DENIED")
			return
		}
		_, _ = io.WriteString(w, `{"items":[{"id":"con_1","platform":"github-actions","baseIdentity":"acme-org","name":"GitHub"}],"nextCursor":null}`)
	case "GET " + integrationsBase + "/environments/production/effective-configuration":
		_, _ = io.WriteString(w, `{"environmentId":"env_1","items":[{"name":"API_KEY","sensitive":true},{"name":"LOG_LEVEL","sensitive":false,"value":"debug"},{"name":"OLD_ONE","sensitive":true},{"name":"OLD_TWO","sensitive":true}]}`)
	case "GET " + integrationsBase + "/permissions":
		actions := `"project.read","config.sync.manage"`
		if s.noSync {
			actions = `"project.read"`
		}
		_, _ = io.WriteString(w, `{"actions":[`+actions+`],"environments":[{"id":"env_1","actions":[],"conditionalActions":[]}]}`)
	case "PATCH " + target + "/snt_all":
		_, _ = io.WriteString(w, s.all())
	case "DELETE " + target + "/snt_all":
		w.WriteHeader(204)
	default:
		refuse(404, "RESOURCE_NOT_FOUND")
	}
}

// TestIntegrationsList: every environment of the project, each integration
// with what it pushes, what it left on the platform, and its exclusions;
// an environment this identity may not read is named, not hidden.
func TestIntegrationsList(t *testing.T) {
	s, run := newIntegrationsServer(t)
	code, out, errs := run("1", "integrations", "list", "--json")
	if code != ExitOK || errs != "varlatch: not listed: you may not read the integrations of locked\n" {
		t.Fatalf("exit %d, stderr %q", code, errs)
	}
	var doc struct {
		Integrations []struct {
			ID, Environment, Platform, Base, Target, Status, StatusDetail, Items string
			LastPushAt                                                           *string
			Exclusions                                                           []string
			Names                                                                []struct {
				Name, State string
				Pushed      *bool
			}
		}
		NotReadable []string
	}
	if err := json.Unmarshal([]byte(out), &doc); err != nil {
		t.Fatal(err)
	}
	if len(doc.Integrations) != 2 || !slices.Equal(doc.NotReadable, []string{"locked"}) {
		t.Fatalf("%s", out)
	}
	names := func(i int) string {
		var all []string
		for _, n := range doc.Integrations[i].Names {
			pushed := "no"
			if n.Pushed == nil {
				pushed = "?"
			} else if *n.Pushed {
				pushed = "yes"
			}
			all = append(all, n.Name+" "+n.State+" "+pushed)
		}
		return strings.Join(all, ", ")
	}
	a, l := doc.Integrations[0], doc.Integrations[1]
	if a.ID != "snt_all" || a.Environment != "production" || a.Platform != "github-actions" || a.Base != "acme-org" || a.Items != "all" ||
		a.Target != "github-actions acme-org/api (GitHub environment live)" || a.Status != "In sync" || !slices.Equal(a.Exclusions, []string{"OLD_*"}) ||
		a.LastPushAt == nil || *a.LastPushAt != "2026-12-20T10:00:00.000Z" {
		t.Errorf("snt_all: %+v", a)
	}
	if got, want := names(0), "API_KEY written yes, GHOST written no, GONE tombstone no, LOG_LEVEL pending yes"; got != want {
		t.Errorf("snt_all's names %q, want %q", got, want)
	}
	// Renamed; OLD_ONE is a Secret nobody approved for the list.
	if got, want := names(1), "KEY pending yes, LOG_LEVEL pending yes"; got != want || l.Items != "listed" || l.LastPushAt != nil {
		t.Errorf("snt_list: %q, want %q: %+v", got, want, l)
	}
	if l.Status != "Failing" || l.StatusDetail != "3 failed attempts: bad (401)" {
		t.Errorf("snt_list's status %q (%q)", l.Status, l.StatusDetail)
	}
	if strings.Contains(out, "debug") {
		t.Errorf("a value was printed: %s", out)
	}
	code, out, _ = run("0", "integrations", "list", "-e", "production")
	for _, want := range []string{
		"snt_all  github-actions acme-org/api (GitHub environment live)\n", "  pushes: all items except OLD_*\n", "  pushed (1): API_KEY\n",
		"  no longer pushed, may still be on the platform (1): GHOST\n", "  removed from the platform (1): GONE\n",
	} {
		if code != ExitOK || !strings.Contains(out, want) {
			t.Errorf("exit %d, no %q in\n%s", code, want, out)
		}
	}
	// Refused where it was the only environment asked for.
	if code, _, _ := run("0", "integrations", "list", "-e", "locked"); code == ExitOK {
		t.Error("an environment that is not readable listed as empty")
	}
	// Without the connections, the destination still says the platform.
	s.noConnections = true
	if code, out, _ := run("0", "integrations", "list", "-e", "production"); code != ExitOK || !strings.Contains(out, "snt_all  github-actions api (GitHub environment live) (account unknown: connection con_1)\n") {
		t.Errorf("exit %d\n%s", code, out)
	}
	if len(s.writes) != 0 {
		t.Errorf("list wrote: %q", s.writes)
	}
}

// TestIntegrationsChanges: what each change sends, and that assisted mode
// refuses each until --confirm names exactly what it changes.
func TestIntegrationsChanges(t *testing.T) {
	const path = "/environments/production/sync-targets/snt_all "
	patch := func(exclude string) string {
		return "PATCH " + path + `{"expectedVersion":4,"mapping":{"kind":"wildcard","exclude":[` + exclude + `]}}`
	}
	for _, c := range []struct {
		name     string
		assisted bool
		args     string
		mapping  string
		extra    string
		code     int
		write    string
		says     string
	}{
		{name: "revoke, a person", args: "revoke snt_all", write: "DELETE " + path, says: "is no longer pushed to github-actions acme-org/api"},
		{name: "revoke, assisted", assisted: true, args: "revoke snt_all", code: ExitConfig, says: "add --confirm snt_all. "},
		{name: "revoke, confirmed", assisted: true, args: "revoke snt_all --confirm snt_all", write: "DELETE " + path, says: "stays on the platform"},
		{name: "revoke, another id confirmed", assisted: true, args: "revoke snt_all --confirm snt_list", code: ExitUsage, says: "never covers another"},
		{name: "revoke, unknown", args: "revoke snt_none", code: ExitFailure, says: "You may not read the integrations of locked."},
		{name: "revoke, other environment", args: "revoke snt_all -e locked", code: ExitFailure},

		{name: "exclude, a person", args: "exclude snt_all API_KEY", write: patch(`"OLD_*","API_KEY"`), says: "The platform keeps the copy it has"},
		{name: "exclude, orphans removed", args: "exclude snt_all API_KEY", extra: `,"removeOrphans":true`, write: patch(`"OLD_*","API_KEY"`), says: "its next push deletes"},
		{name: "exclude, assisted, orphans removed", assisted: true, args: "exclude snt_all API_KEY", extra: `,"removeOrphans":true`, code: ExitConfig, says: "and delete what it wrote under them there"},
		{name: "exclude, push under way", args: "exclude snt_all API_KEY", extra: `,"drained":false`, write: patch(`"OLD_*","API_KEY"`), says: "may still write them once"},
		{name: "exclude, paused", args: "exclude snt_all API_KEY", extra: `,"state":"paused"`, write: patch(`"OLD_*","API_KEY"`), says: "when it is resumed"},
		{name: "exclude, misspelled", args: "exclude snt_all API_KYE", write: patch(`"OLD_*","API_KYE"`), says: "check the spelling"},
		{name: "exclude, assisted", assisted: true, args: "exclude snt_all API_KEY LOG_* --confirm API_KEY", code: ExitConfig, says: "add --confirm 'LOG_*'. "},
		{name: "exclude, confirmed", assisted: true, args: "exclude snt_all API_KEY LOG_* --confirm API_KEY --confirm LOG_*", write: patch(`"OLD_*","API_KEY","LOG_*"`)},
		{name: "exclude, stray confirm", assisted: true, args: "exclude snt_all API_KEY --confirm LOG_LEVEL", code: ExitUsage, says: "never covers another"},
		{name: "exclude, already", assisted: true, args: "exclude snt_all OLD_ONE", says: "Already excluded"},
		{name: "exclude, everything", args: "exclude snt_all *", code: ExitUsage},
		{name: "exclude, a list", args: "exclude snt_list API_KEY", code: ExitFailure, says: "has no exclusions"},

		{name: "include, a person", args: "include snt_all OLD_*", write: patch(""), says: "Its next push sends: OLD_ONE, OLD_TWO."},
		{name: "include, prefix unconfirmed", assisted: true, args: "include snt_all OLD_*", code: ExitConfig, says: "add --confirm OLD_ONE --confirm OLD_TWO. "},
		{name: "include, prefix itself confirmed", assisted: true, args: "include snt_all OLD_* --confirm OLD_*", code: ExitConfig, says: "add --confirm OLD_ONE --confirm OLD_TWO. "},
		{name: "include, one of two confirmed", assisted: true, args: "include snt_all OLD_* --confirm OLD_ONE", code: ExitConfig, says: "add --confirm OLD_TWO. "},
		{name: "include, each confirmed", assisted: true, args: "include snt_all OLD_* --confirm OLD_ONE --confirm OLD_TWO", write: patch("")},
		{name: "include, stray confirm", assisted: true, args: "include snt_all OLD_* --confirm API_KEY", code: ExitUsage, says: "never covers another"},
		{name: "include, inside a prefix", args: "include snt_all OLD_ONE", code: ExitFailure, says: "is excluded by OLD_*"},
		{name: "include, not excluded", args: "include snt_all API_KEY", says: "Not excluded"},
		{name: "include, still held by another entry", args: "include snt_all OLD_ONE", mapping: `{"kind":"wildcard","exclude":["OLD_*","OLD_ONE"]}`, code: ExitFailure, says: "is excluded by OLD_*"},
		{name: "include, not stored yet", assisted: true, args: "include snt_all NEW_KEY", mapping: `{"kind":"wildcard","exclude":["NEW_KEY"]}`, code: ExitConfig, says: "add --confirm NEW_KEY. "},
		{name: "include, entries inside the prefix", args: "include snt_all OLD_*", mapping: `{"kind":"wildcard","exclude":["API_KEY","OLD_ONE","OLD_T*"]}`, write: patch(`"API_KEY"`), says: "OLD_ONE, OLD_TWO"},

		{name: "no names", args: "exclude snt_all", code: ExitUsage},
		{name: "unknown subcommand", args: "create snt_all", code: ExitUsage, says: "unknown subcommand create"},
		{name: "misspelled option", args: "revoke snt_all --confrim snt_all", code: ExitUsage, says: "unknown option --confrim"},
	} {
		t.Run(c.name, func(t *testing.T) {
			s, run := newIntegrationsServer(t)
			if c.mapping != "" {
				s.mapping = c.mapping
			}
			s.extra = c.extra
			assisted := "0"
			if c.assisted {
				assisted = "1"
			}
			code, out, errs := run(assisted, append([]string{"integrations"}, strings.Fields(c.args)...)...)
			var want []string
			if c.write != "" {
				want = []string{c.write}
			}
			if code != c.code || !slices.Equal(s.writes, want) || !strings.Contains(out+errs, c.says) {
				t.Errorf("exit %d (want %d), sent %q (want %q)\nstdout %s\nstderr %s", code, c.code, s.writes, want, out, errs)
			}
			if code != ExitOK && out != "" {
				t.Errorf("a refusal on stdout: %q", out)
			}
			if code == ExitUsage && len(s.reads) != 0 && !strings.Contains(c.name, "stray") {
				t.Errorf("a wrong command line read %q", s.reads)
			}
		})
	}
}

// TestSyncCheckExclusions: an item the integration to this destination
// excludes is reported as excluded, never as drift, and only for that
// destination; an identity that may not see integrations is not refused,
// and asks for nothing it would be denied.
func TestSyncCheckExclusions(t *testing.T) {
	s, run := newIntegrationsServer(t)
	check := func(args ...string) (int, map[string]string, map[string]any, string) {
		code, out, errs := run("1", append([]string{"sync", "check", "--platform", "github-actions", "-e", "production", "--json"}, args...)...)
		var doc struct {
			Keys   []struct{ Name, Status string }
			Counts map[string]any
		}
		if err := json.Unmarshal([]byte(out), &doc); err != nil {
			t.Fatalf("%v: %s %s", err, out, errs)
		}
		got := map[string]string{}
		for _, k := range doc.Keys {
			got[k.Name] = k.Status
		}
		return code, got, doc.Counts, errs
	}
	live := []string{"--base", "acme-org", "--repo", "api", "--gh-environment", "live"}
	code, got, counts, _ := check(live...)
	if code != 2 || got["OLD_ONE"] != "excluded" || got["OLD_TWO"] != "excluded" || got["API_KEY"] != "unreadable" || counts["excluded"] != 2.0 {
		t.Errorf("exit %d, %v, %v", code, got, counts)
	}
	for name, args := range map[string][]string{
		"another repository":  {"--base", "acme-org", "--repo", "other", "--gh-environment", "live"},
		"another environment": {"--base", "acme-org", "--repo", "api"},
		"another owner":       {"--base", "someone", "--repo", "api", "--gh-environment", "live"},
		"--map":               append(slices.Clone(live), "--map", "OLD_ONE"),
	} {
		if _, got, counts, _ := check(args...); got["OLD_ONE"] != "unreadable" || counts["excluded"] != nil {
			t.Errorf("%s: %v, %v", name, got, counts)
		}
	}
	// config.sync.manage on the project alone does not show the account.
	s.noConnections = true
	if code, got, _, errs := check(live...); code != 2 || got["OLD_ONE"] != "unreadable" || !strings.Contains(errs, "an integration that excludes OLD_* may push to this destination") {
		t.Errorf("without the connections: exit %d, %v, %s", code, got, errs)
	}
	s.noSync, s.reads = true, nil
	if _, got, _, _ := check(live...); got["OLD_ONE"] != "unreadable" || slices.ContainsFunc(s.reads, func(p string) bool { return strings.Contains(p, "sync-targets") }) {
		t.Errorf("without config.sync.manage: %v, read %q", got, s.reads)
	}
}

// TestCoolifyExclusionsWithoutConnections: an application's UUID is enough
// to know the integration when its account may not be seen.
func TestCoolifyExclusionsWithoutConnections(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case strings.HasSuffix(req.URL.Path, "/permissions"):
			_, _ = io.WriteString(w, `{"actions":[],"environments":[{"id":"env_1","actions":["config.sync.manage"]}]}`)
		case strings.HasSuffix(req.URL.Path, "/sync-targets"):
			_, _ = io.WriteString(w, `{"items":[{"id":"snt_1","connectionId":"con_1","destination":{"applicationUuid":"app1"},"mapping":{"kind":"wildcard","exclude":["OLD_*"]}}]}`)
		default:
			w.WriteHeader(403)
			_, _ = io.WriteString(w, `{"error":{"code":"PERMISSION_DENIED","message":"no"}}`)
		}
	}))
	t.Cleanup(srv.Close)
	api := apiclient.New(apiclient.Options{Server: srv.URL, Token: "t"})
	adapter, err := vsync.GetAdapter("coolify")
	if err != nil {
		t.Fatal(err)
	}
	effective := jsjson.Object{{Key: "environmentId", Value: "env_1"}}
	for app, want := range map[string][]string{"app1": {"OLD_*"}, "app2": nil} {
		got, unread, err := integrationExclusions(api, "acme", "web", "production", effective, adapter, "https://coolify.example.com", vsync.Fields{{Key: "applicationUuid", Value: app}})
		if err != nil || unread != "" || !slices.Equal(got, want) {
			t.Errorf("%s: %q, %q, %v, want %q", app, got, unread, err, want)
		}
	}
}

// TestCompareKeysExcluded: whatever either side holds, an excluded key is
// excluded, and is no drift.
func TestCompareKeysExcluded(t *testing.T) {
	a, b := "a", "b"
	pairs := []keyPair{{name: "DIFFERS", destination: "DIFFERS", excluded: true}, {name: "MISSING", destination: "MISSING", excluded: true},
		{name: "EXTRA", destination: "EXTRA", excluded: true}, {name: "BAD", destination: "BAD", excluded: true, invalid: true}, {name: "SAME", destination: "SAME"}}
	keys := compareKeys(pairs, map[string]*string{"DIFFERS": &a, "MISSING": &a, "SAME": &a}, map[string]*string{"DIFFERS": &b, "EXTRA": &b, "SAME": &a})
	for _, k := range keys[:4] {
		if k.status != "excluded" {
			t.Errorf("%s: %s", k.name, k.status)
		}
	}
	if code := checkExitCode(keys); code != 0 {
		t.Errorf("exit %d", code)
	}
}

// TestIntegrationStatusWords: the dashboard's status for each state
// (apps/web/src/features/sync/status.ts, targetStatus).
func TestIntegrationStatusWords(t *testing.T) {
	for _, c := range []struct{ target, want string }{
		{`{"state":"paused","drained":false}`, "Pausing"},
		{`{"state":"paused"}`, "Paused"},
		{`{"state":"disabled","disabledReason":"connection-revoked"}`, "Stopped"},
		{`{"state":"active","lastResult":"A: became a Secret; re-affirmation required"}`, "Needs re-affirmation"},
		{`{"state":"active","lastResult":"outbound_refused: private_address"}`, "Destination refused"},
		{`{"state":"active","failureCount":1,"lastResult":"x"}`, "Failing"},
		{`{"state":"active","failureCount":0,"lastResult":"ok; redeploy failed (500)"}`, "Redeploy failed"},
		{`{"state":"active","lastNotes":[{"code":"held","name":"A"}],"lastResult":"ok"}`, "Values held"},
		{`{"state":"active","drained":false}`, "Pushing"},
		{`{"state":"active","lastAttemptAt":null}`, "Waiting for first push"},
		{`{"state":"active","lastAttemptAt":"2026-12-20T10:00:00.000Z","needsSync":true}`, "Syncing"},
		{`{"state":"active","lastAttemptAt":"2026-12-20T10:00:00.000Z","needsSync":false}`, "In sync"},
	} {
		v, err := jsjson.Parse([]byte(c.target))
		if err != nil {
			t.Fatal(err)
		}
		if got, _ := integrationStatus(v); got != c.want {
			t.Errorf("%s: %q, want %q", c.target, got, c.want)
		}
	}
}
