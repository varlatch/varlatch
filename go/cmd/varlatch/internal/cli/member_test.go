// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func setupMemberTestRepo(t *testing.T, serverURL string) (string, MapEnv) {
	t.Helper()
	dir := t.TempDir()
	config := filepath.Join(dir, "config")
	repo := filepath.Join(dir, "repo")
	for _, d := range []string{config, repo} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(
		filepath.Join(repo, "varlatch.toml"),
		[]byte("server = \""+serverURL+"\"\norganization = \"acme\"\nproject = \"web\"\ndefault_environment = \"dev\"\n"),
		0o600,
	); err != nil {
		t.Fatal(err)
	}
	t.Chdir(repo)
	return repo, MapEnv{
		"HOME":                dir,
		"VARLATCH_CONFIG_DIR": config,
		"VARLATCH_TOKEN":      "vlt_cli_testtoken",
		"VARLATCH_ASSISTED":   "0",
	}
}

func TestInviteViewerRole(t *testing.T) {
	inviteTok := "vlt_invite_" + strings.Repeat("v", 43)
	var gotBody map[string]string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if req.Method != "POST" || req.URL.Path != "/v1/organizations/acme/invitations" {
			w.WriteHeader(404)
			_, _ = io.WriteString(w, `{"error":{"code":"NOT_FOUND","message":"no"}}`)
			return
		}
		raw, _ := io.ReadAll(req.Body)
		gotBody = map[string]string{}
		_ = json.Unmarshal(raw, &gotBody)
		w.WriteHeader(201)
		body, _ := json.Marshal(map[string]string{
			"id":        "inv_1",
			"token":     inviteTok,
			"expiresAt": "2026-12-08T10:00:00.000Z",
		})
		_, _ = w.Write(body)
	}))
	defer srv.Close()
	_, env := setupMemberTestRepo(t, srv.URL)

	// Default stays member.
	var stdout, stderr bytes.Buffer
	code := Main([]string{"invite", "Grace"}, env, IO{Stdin: strings.NewReader(""), Stdout: &stdout, Stderr: &stderr})
	if code != ExitOK || gotBody["role"] != "member" || !strings.Contains(stdout.String(), "Hand this one-time enrollment link to Grace (member):") {
		t.Fatalf("default invite: exit %d, body %v\nstdout %q\nstderr %q", code, gotBody, stdout.String(), stderr.String())
	}

	// --role viewer sends viewer and prints (viewer).
	stdout.Reset()
	stderr.Reset()
	code = Main([]string{"invite", "Alan", "--role", "viewer"}, env, IO{Stdin: strings.NewReader(""), Stdout: &stdout, Stderr: &stderr})
	if code != ExitOK || gotBody["name"] != "Alan" || gotBody["role"] != "viewer" ||
		!strings.Contains(stdout.String(), "Hand this one-time enrollment link to Alan (viewer):") ||
		!strings.Contains(stdout.String(), "/enroll#"+inviteTok+"\n") {
		t.Fatalf("viewer invite: exit %d, body %v\nstdout %q\nstderr %q", code, gotBody, stdout.String(), stderr.String())
	}

	// Missing name prints updated usage mentioning viewer.
	stdout.Reset()
	stderr.Reset()
	code = Main([]string{"invite"}, env, IO{Stdin: strings.NewReader(""), Stdout: &stdout, Stderr: &stderr})
	if code != ExitUsage || stderr.String() != "Usage: varlatch invite <name> [--role member|admin|viewer] [--group <name-or-id>]...\n" {
		t.Fatalf("invite usage: exit %d, stderr %q", code, stderr.String())
	}
}

// invite --group resolves each group or team by ID or exact name before
// anything is created, sends their IDs once each, and names them in the
// printed result; an unknown or ambiguous name, a missing value, or a
// server without invitations.groups creates nothing.
func TestInviteIntoGroups(t *testing.T) {
	inviteTok := "vlt_invite_" + strings.Repeat("g", 43)
	caps := `["invitations.manage","invitations.groups"]`
	var posts []map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case req.Method == "GET" && req.URL.Path == "/v1/meta":
			_, _ = io.WriteString(w, `{"apiMajor":1,"serverVersion":"0.56.0","capabilities":`+caps+`}`)
		case req.Method == "GET" && req.URL.Path == "/v1/organizations/acme/groups":
			_, _ = io.WriteString(w, `{"items":[{"id":"grp_1","name":"Backend","kind":"group","version":1,"updatedAt":null},`+
				`{"id":"grp_2","name":"Ops","kind":"group","version":1,"updatedAt":null}],"nextCursor":null}`)
		case req.Method == "GET" && req.URL.Path == "/v1/organizations/acme/teams":
			_, _ = io.WriteString(w, `{"items":[{"id":"tem_1","name":"Payments","kind":"team","version":1,"updatedAt":null},`+
				`{"id":"tem_2","name":"Ops","kind":"team","version":1,"updatedAt":null}],"nextCursor":null}`)
		case req.Method == "POST" && req.URL.Path == "/v1/organizations/acme/invitations":
			raw, _ := io.ReadAll(req.Body)
			body := map[string]any{}
			_ = json.Unmarshal(raw, &body)
			posts = append(posts, body)
			w.WriteHeader(201)
			_, _ = io.WriteString(w, `{"id":"sgr_1","token":"`+inviteTok+`","expiresAt":"2026-12-09T10:00:00.000Z"}`)
		default:
			w.WriteHeader(404)
			_, _ = io.WriteString(w, `{"error":{"code":"NOT_FOUND","message":"no"}}`)
		}
	}))
	defer srv.Close()
	_, env := setupMemberTestRepo(t, srv.URL)
	run := func(args ...string) (int, string, string) {
		var stdout, stderr bytes.Buffer
		code := Main(args, env, IO{Stdin: strings.NewReader(""), Stdout: &stdout, Stderr: &stderr})
		return code, stdout.String(), stderr.String()
	}

	code, out, errOut := run("invite", "--group", "Backend", "Ada", "-e", "dev", "--role", "viewer", "--group", "tem_1", "--group", "grp_1")
	if code != ExitOK || len(posts) != 1 {
		t.Fatalf("exit %d, %d posts\nstdout %q\nstderr %q", code, len(posts), out, errOut)
	}
	groups, _ := posts[0]["groups"].([]any)
	if posts[0]["role"] != "viewer" || len(groups) != 2 || groups[0] != "grp_1" || groups[1] != "tem_1" {
		t.Fatalf("body %v", posts[0])
	}
	if !strings.Contains(out, "/enroll#"+inviteTok+"\n") || !strings.HasSuffix(out, "On accepting they join group Backend (grp_1), team Payments (tem_1).\n") {
		t.Fatalf("stdout %q", out)
	}

	// Without --group: no groups member, no group listing needed.
	if code, out, errOut := run("invite", "Bo"); code != ExitOK || len(posts) != 2 || posts[1]["groups"] != nil || strings.Contains(out, "join") {
		t.Fatalf("plain invite: exit %d body %v\nstdout %q\nstderr %q", code, posts[1], out, errOut)
	}

	for _, c := range []struct {
		args []string
		code int
		msg  string
	}{
		{[]string{"invite", "Cy", "--group", "Ops"}, ExitFailure, "Several groups and teams are named Ops; name one by its ID: group grp_2, team tem_2. Nothing was created."},
		{[]string{"invite", "Cy", "--group", "Frontend"}, ExitFailure, "No group or team Frontend in this organization. Nothing was created."},
		{[]string{"invite", "Cy", "--group"}, ExitUsage, "varlatch invite: --group needs a value"},
		{[]string{"invite", "Cy", "--group=Backend"}, ExitUsage, "varlatch invite: unknown option --group=[redacted]"},
		{[]string{"invite", "Cy", "--groups", "Backend"}, ExitUsage, "varlatch invite: unknown option --groups"},
		{[]string{"invite", "Cy", "--group", "--role", "admin"}, ExitUsage, "varlatch invite: --group needs a value"},
		{[]string{"invite", "Cy", "Dee", "--group", "Backend"}, ExitUsage, "varlatch invite: unexpected argument Dee"},
		{[]string{"invite", "Cy", "--role", "admin", "--role", "viewer", "--group", "Backend"}, ExitUsage, "varlatch invite: --role given twice"},
		{[]string{"invite", "Cy", "--rol", "admin", "--group", "Backend"}, ExitUsage, "varlatch invite: unknown option --rol"},
	} {
		code, out, errOut := run(c.args...)
		if code != c.code || !strings.Contains(errOut, c.msg) || out != "" {
			t.Errorf("%v: exit %d\nstdout %q\nstderr %q", c.args, code, out, errOut)
		}
	}
	caps = `["invitations.manage"]`
	if code, _, errOut := run("invite", "Cy", "--group", "grp_1"); code != ExitFailure || !strings.Contains(errOut, "This server (0.56.0) cannot invite into groups. Nothing was created") {
		t.Errorf("an older server: exit %d stderr %q", code, errOut)
	}
	if len(posts) != 2 {
		t.Fatalf("%d invitations created, want 2", len(posts))
	}
}

func TestMemberRoleAllPairs(t *testing.T) {
	identities := `{"items":[` +
		`{"id":"idn_ada","name":"Ada","kind":"human","disabled":false,"orgRole":"admin","removedAt":null,"lastSeenAt":null},` +
		`{"id":"idn_bob","name":"Bob","kind":"human","disabled":false,"orgRole":"member","removedAt":null,"lastSeenAt":null},` +
		`{"id":"idn_alan","name":"Alan","kind":"human","disabled":false,"orgRole":"viewer","removedAt":null,"lastSeenAt":null}` +
		`],"nextCursor":null}`
	var (
		patchCalls int
		lastRole   string
		replyPrev  string
		omitPrev   bool
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case req.Method == "GET" && req.URL.Path == "/v1/meta":
			_, _ = io.WriteString(w, `{"apiMajor":1,"serverVersion":"0.55.0","capabilities":["members.lifecycle"]}`)
		case req.Method == "GET" && req.URL.Path == "/v1/organizations/acme/identities":
			_, _ = io.WriteString(w, identities)
		case req.Method == "PATCH" && strings.HasPrefix(req.URL.Path, "/v1/organizations/acme/members/"):
			patchCalls++
			raw, _ := io.ReadAll(req.Body)
			var body struct {
				Role string `json:"role"`
			}
			_ = json.Unmarshal(raw, &body)
			lastRole = body.Role
			resp := map[string]any{
				"identityId": strings.TrimPrefix(req.URL.Path, "/v1/organizations/acme/members/"),
				"role":       body.Role,
			}
			if !omitPrev {
				resp["previousRole"] = replyPrev
			}
			out, _ := json.Marshal(resp)
			_, _ = w.Write(out)
		default:
			w.WriteHeader(404)
			_, _ = io.WriteString(w, `{"error":{"code":"NOT_FOUND","message":"no"}}`)
		}
	}))
	defer srv.Close()
	_, env := setupMemberTestRepo(t, srv.URL)

	const grantsStay = " Grants given to them directly or through groups stay; review them in the dashboard's Access page."
	cases := []struct {
		who  string
		prev string
		to   string
		want string
	}{
		// No-ops.
		{"Ada", "admin", "admin", "Ada is already an admin of acme. Nothing was changed.\n"},
		{"Bob", "member", "member", "Bob is already a member of acme. Nothing was changed.\n"},
		{"Alan", "viewer", "viewer", "Alan is already a viewer of acme. Nothing was changed.\n"},
		// Promotions: name target and previous role, no demotion grants reminder.
		{"Alan", "viewer", "member", "Alan is now a member of acme. Previous role: viewer.\n"},
		{"Alan", "viewer", "admin", "Alan is now an admin of acme. Previous role: viewer.\n"},
		{"Bob", "member", "admin", "Bob is now an admin of acme. Previous role: member.\n"},
		// Demotions: name target, previous role, and grants reminder.
		{"Ada", "admin", "member", "Ada is now a member of acme. Previous role: admin." + grantsStay + "\n"},
		{"Ada", "admin", "viewer", "Ada is now a viewer of acme. Previous role: admin." + grantsStay + "\n"},
		{"Bob", "member", "viewer", "Bob is now a viewer of acme. Previous role: member." + grantsStay + "\n"},
	}
	for _, c := range cases {
		omitPrev = false
		replyPrev = c.prev
		var stdout, stderr bytes.Buffer
		code := Main([]string{"member", "role", c.who, c.to}, env, IO{Stdin: strings.NewReader(""), Stdout: &stdout, Stderr: &stderr})
		if code != ExitOK || lastRole != c.to || stdout.String() != c.want || stderr.String() != "" {
			t.Errorf("%s %s->%s: exit %d, sent %q\nstdout %q\nwant   %q\nstderr %q", c.who, c.prev, c.to, code, lastRole, stdout.String(), c.want, stderr.String())
		}
	}

	// When the server omits previousRole, the target role is still named and
	// non-admin targets still carry the conservative grants reminder.
	omitPrev = true
	for _, c := range []struct {
		who, to, want string
	}{
		{"Bob", "admin", "Bob is now an admin of acme.\n"},
		{"Ada", "member", "Ada is now a member of acme." + grantsStay + "\n"},
		{"Bob", "viewer", "Bob is now a viewer of acme." + grantsStay + "\n"},
	} {
		var stdout, stderr bytes.Buffer
		code := Main([]string{"member", "role", c.who, c.to}, env, IO{Stdin: strings.NewReader(""), Stdout: &stdout, Stderr: &stderr})
		if code != ExitOK || stdout.String() != c.want || stderr.String() != "" {
			t.Errorf("no previousRole %s->%s: exit %d\nstdout %q\nwant   %q\nstderr %q", c.who, c.to, code, stdout.String(), c.want, stderr.String())
		}
	}

	// Unknown role is refused locally with usage naming all three roles, sending no request.
	before := patchCalls
	var stdout, stderr bytes.Buffer
	code := Main([]string{"member", "role", "Alan", "owner"}, env, IO{Stdin: strings.NewReader(""), Stdout: &stdout, Stderr: &stderr})
	if code != ExitUsage || patchCalls != before || stderr.String() != memberUsage+"\n" || !strings.Contains(stderr.String(), "admin|member|viewer") {
		t.Fatalf("unknown role: exit %d, patches %d->%d, stderr %q", code, before, patchCalls, stderr.String())
	}
}

func TestMemberListAndExposureShowViewer(t *testing.T) {
	identities := `{"items":[` +
		`{"id":"idn_ada","name":"Ada","kind":"human","disabled":false,"orgRole":"admin","removedAt":null,"lastSeenAt":"2026-12-01T10:00:00.000Z"},` +
		`{"id":"idn_alan","name":"Alan","kind":"human","disabled":false,"orgRole":"viewer","removedAt":null,"lastSeenAt":"2026-12-01T11:00:00.000Z"},` +
		`{"id":"idn_former","name":"Former Viewer","kind":"human","disabled":false,"orgRole":null,"removedAt":"2026-11-30T10:00:00.000Z","lastSeenAt":null}` +
		`],"nextCursor":null}`
	exposureLive := `{"member":{"identityId":"idn_alan","name":"Alan","role":"viewer","removedAt":null},"coverage":{"complete":true,"from":null,"to":null},"received":[],"authorityAtRemoval":null,"indirect":{"syncTargets":[],"connections":[],"webhooks":[],"oidcBindings":[],"credentials":[],"personalEnvironments":[]}}`
	exposureRemoved := `{"member":{"identityId":"idn_former","name":"Former Viewer","role":null,"removedAt":"2026-11-30T10:00:00.000Z"},"coverage":{"complete":true,"from":null,"to":null},"received":[],"authorityAtRemoval":{"removalId":"mrm_v1","removedAt":"2026-11-30T10:00:00.000Z","role":"viewer","left":false,"environments":[{"environmentId":"env_dev","actions":[{"action":"config.metadata.read","sources":[{"source":"role:viewer","role":"viewer","grantId":null,"viaGroupId":null,"roleId":null}]}],"conditionalOn":[]}],"requirements":[]},"indirect":{"syncTargets":[],"connections":[],"webhooks":[],"oidcBindings":[],"credentials":[],"personalEnvironments":[]}}`
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch req.URL.Path {
		case "/v1/meta":
			_, _ = io.WriteString(w, `{"apiMajor":1,"serverVersion":"0.55.0","capabilities":["members.lifecycle"]}`)
		case "/v1/organizations/acme/identities":
			_, _ = io.WriteString(w, identities)
		case "/v1/organizations/acme/projects":
			_, _ = io.WriteString(w, `{"items":[{"slug":"web","name":"Web"}],"nextCursor":null}`)
		case "/v1/organizations/acme/projects/web/environments":
			_, _ = io.WriteString(w, `{"items":[{"id":"env_dev","name":"development"}],"nextCursor":null}`)
		case "/v1/organizations/acme/members/idn_alan/exposure":
			_, _ = io.WriteString(w, exposureLive)
		case "/v1/organizations/acme/members/idn_former/exposure":
			_, _ = io.WriteString(w, exposureRemoved)
		default:
			w.WriteHeader(404)
			_, _ = io.WriteString(w, `{"error":{"code":"NOT_FOUND","message":"no"}}`)
		}
	}))
	defer srv.Close()
	_, env := setupMemberTestRepo(t, srv.URL)

	// member list (text)
	var stdout, stderr bytes.Buffer
	code := Main([]string{"member", "list"}, env, IO{Stdin: strings.NewReader(""), Stdout: &stdout, Stderr: &stderr})
	if code != ExitOK || !strings.Contains(stdout.String(), "idn_alan  Alan  (viewer, last seen 2026-12-01T11:00:00.000Z)") {
		t.Fatalf("member list text: exit %d\nstdout %q\nstderr %q", code, stdout.String(), stderr.String())
	}

	// member list --json
	stdout.Reset()
	stderr.Reset()
	code = Main([]string{"member", "list", "--json"}, env, IO{Stdin: strings.NewReader(""), Stdout: &stdout, Stderr: &stderr})
	if code != ExitOK {
		t.Fatalf("member list --json: exit %d, stderr %q", code, stderr.String())
	}
	var listDoc struct {
		Members []struct {
			ID   string  `json:"id"`
			Role *string `json:"role"`
		} `json:"members"`
	}
	if err := json.Unmarshal(stdout.Bytes(), &listDoc); err != nil {
		t.Fatalf("member list --json parse: %v\n%s", err, stdout.String())
	}
	foundViewer := false
	for _, m := range listDoc.Members {
		if m.ID == "idn_alan" && m.Role != nil && *m.Role == "viewer" {
			foundViewer = true
		}
	}
	if !foundViewer {
		t.Fatalf("member list --json missing viewer: %s", stdout.String())
	}

	// member exposure (live viewer, text)
	stdout.Reset()
	stderr.Reset()
	code = Main([]string{"member", "exposure", "Alan"}, env, IO{Stdin: strings.NewReader(""), Stdout: &stdout, Stderr: &stderr})
	if code != ExitOK || !strings.Contains(stdout.String(), "Exposure report for Alan (viewer).") {
		t.Fatalf("member exposure text: exit %d\nstdout %q\nstderr %q", code, stdout.String(), stderr.String())
	}

	// member exposure (live viewer, --json)
	stdout.Reset()
	stderr.Reset()
	code = Main([]string{"member", "exposure", "idn_alan", "--json"}, env, IO{Stdin: strings.NewReader(""), Stdout: &stdout, Stderr: &stderr})
	if code != ExitOK {
		t.Fatalf("member exposure --json: exit %d, stderr %q", code, stderr.String())
	}
	lines := strings.Split(strings.TrimSpace(stdout.String()), "\n")
	if len(lines) < 2 {
		t.Fatalf("expected >=2 NDJSON lines, got %q", stdout.String())
	}
	var first map[string]any
	if err := json.Unmarshal([]byte(lines[0]), &first); err != nil || first["kind"] != "member" || first["role"] != "viewer" {
		t.Fatalf("member exposure --json first record: err=%v, line=%q", err, lines[0])
	}

	// member exposure (removed viewer, text and --json)
	stdout.Reset()
	stderr.Reset()
	code = Main([]string{"member", "exposure", "Former Viewer"}, env, IO{Stdin: strings.NewReader(""), Stdout: &stdout, Stderr: &stderr})
	if code != ExitOK || !strings.Contains(stdout.String(), "Exposure report for Former Viewer (former member, removed 2026-11-30T10:00:00.000Z).") ||
		!strings.Contains(stdout.String(), "web / development: config.metadata.read (reading values unconditional)") {
		t.Fatalf("removed viewer exposure text: exit %d\nstdout %q\nstderr %q", code, stdout.String(), stderr.String())
	}
	stdout.Reset()
	stderr.Reset()
	code = Main([]string{"member", "exposure", "idn_former", "--json"}, env, IO{Stdin: strings.NewReader(""), Stdout: &stdout, Stderr: &stderr})
	if code != ExitOK || !strings.Contains(stdout.String(), `"role":"viewer"`) {
		t.Fatalf("removed viewer exposure --json: exit %d\nstdout %q\nstderr %q", code, stdout.String(), stderr.String())
	}
}
