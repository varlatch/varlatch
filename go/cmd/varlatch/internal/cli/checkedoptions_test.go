// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
)

// checkedRun runs the CLI in a repository connected to a server.
func checkedRun(t *testing.T, server string, args ...string) (int, string, string) {
	t.Helper()
	dir := t.TempDir()
	toml := "server = \"" + server + "\"\norganization = \"acme\"\nproject = \"web\"\ndefault_environment = \"development\"\n"
	if err := os.WriteFile(filepath.Join(dir, "varlatch.toml"), []byte(toml), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Chdir(dir)
	var out, errs bytes.Buffer
	env := MapEnv{"HOME": dir, "XDG_CONFIG_HOME": filepath.Join(dir, "config"), "VARLATCH_TOKEN": "test-token"}
	code := Main(args, env, IO{Stdin: strings.NewReader(""), Stdout: &out, Stderr: &errs})
	return code, out.String(), errs.String()
}

// Every command refuses an option it does not take, before any request. Run,
// values set and rotate, and scan say so in their own words
// .
func TestEveryCommandRefusesAnUnknownOption(t *testing.T) {
	var requests atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		requests.Add(1)
		w.WriteHeader(http.StatusInternalServerError)
	}))
	t.Cleanup(srv.Close)
	lines := [][]string{
		{"whoami"}, {"server"}, {"import", "x.env"}, {"values", "delete", "A"},
		{"sync", "check"}, {"member", "list"}, {"security", "status"}, {"session", "renew"}, {"browser", "list"},
		{"integrations", "list"}, {"credential", "issue", "x"}, {"identity", "reach", "x"}, {"invite", "x", "--group", "g"}, {"login"}, {"init"},
	}
	for name, spec := range checkedOptions {
		line := strings.Fields(name)
		for range spec.Positionals {
			line = append(line, "x")
		}
		lines = append(lines, line)
	}
	for _, line := range lines {
		t.Run(strings.Join(line, " "), func(t *testing.T) {
			code, out, errs := checkedRun(t, srv.URL, append(line, "--nosuch")...)
			named := "--nosuch"
			if line[0] == "values" && line[1] != "delete" {
				named = "unknown option at argument" // it may be a value
			}
			if code != ExitUsage || out != "" || !strings.Contains(errs, named) {
				t.Fatalf("exit %d, stdout %q, stderr %q", code, out, errs)
			}
		})
	}
	for _, line := range []string{"run --nosuch -- true", "values set A --nosuch", "values rotate A --nosuch", "scan . --nosuch"} {
		code, out, errs := checkedRun(t, srv.URL, strings.Fields(line)...)
		want := ExitUsage
		if strings.HasPrefix(line, "scan") {
			want = ExitFailure // every failure of scan is 1
		}
		if code != want || out != "" || !strings.Contains(errs, "unknown option") {
			t.Errorf("%s: exit %d, stdout %q, stderr %q", line, code, out, errs)
		}
	}
	if n := requests.Load(); n != 0 {
		t.Fatalf("%d requests were sent", n)
	}
}

// A command gets its arguments first, wherever the options stood.
func TestCheckedArgumentsComeFirst(t *testing.T) {
	for _, tc := range []struct{ line, want string }{
		{"invite --role admin bob", "bob --role admin"},
		{"invite --env production bob", "bob --environment production"},
		{"project create web --managed Shop --org acme", "create web Shop --org acme --managed"},
		{"credential list --json ident_1", "list ident_1 --json"},
		{"env-delete --env production production", "production --environment production"},
		{"sync push --exclude A --base x --exclude B", "push --base x --exclude A --exclude B"},
	} {
		words := strings.Fields(tc.line)
		r := &Run{Command: words[0], Args: withEnvironmentAlias(words[0], words[1:])}
		if err := r.checkOptions(); err != nil || strings.Join(r.Args, " ") != tc.want {
			t.Errorf("%s: %q, %v", tc.line, r.Args, err)
		}
	}
	// A stray argument of values may be a Secret, and the name is the
	// environment for env use.
	for _, line := range []string{"values list hunter2-secret", "values rotate-complete A hunter2-secret", "env use --env production", "env use -e production", "audit export --deleted-orgs x", "audit export --deleted-org=x"} {
		code, out, errs := checkedRun(t, "http://127.0.0.1:1", strings.Fields(line)...)
		if code != ExitUsage || out != "" || strings.Contains(errs, "hunter2") {
			t.Errorf("%s: exit %d, %q, %q", line, code, out, errs)
		}
	}
}

// An option is never read as the name a command line leaves out: `invite
// --role admin` invited somebody called "--role". Every command of the table
// that takes an argument says its usage and sends nothing.
func TestAMissingNameIsNeverAnOption(t *testing.T) {
	var requests atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		requests.Add(1)
		w.WriteHeader(http.StatusInternalServerError)
	}))
	t.Cleanup(srv.Close)
	lines := [][]string{{"invite", "--role", "admin"}, {"audit", "list", "--deleted-org", "org_x"}}
	for name, spec := range checkedOptions {
		if spec.Positionals == 0 {
			continue
		}
		for _, option := range spec.Values {
			lines = append(lines, append(strings.Fields(name), option, srv.URL))
		}
		for _, option := range spec.Booleans {
			lines = append(lines, append(strings.Fields(name), option))
		}
	}
	for _, line := range lines {
		code, out, errs := checkedRun(t, srv.URL, line...)
		if code != ExitUsage || !strings.Contains(errs, "sage") {
			t.Errorf("%q: exit %d, %q, %q", line, code, out, errs)
		}
		if slices.Contains(line, "--json") != strings.Contains(out, `"USAGE"`) {
			t.Errorf("%q: %q on stdout", line, out)
		}
	}
	if n := requests.Load(); n != 0 {
		t.Errorf("%d requests were sent", n)
	}
}

// Each "command sub" in the table is a command line that exists.
func TestCheckedOptionsNameCommands(t *testing.T) {
	for name := range checkedOptions {
		if !slices.Contains(CommandNames(), strings.Fields(name)[0]) {
			t.Errorf("%q is no command", name)
		}
	}
}

func TestUnknownOptionHints(t *testing.T) {
	for _, tc := range []struct{ line, want string }{
		{"validate --enviroment production", "unknown option --enviroment (did you mean --environment?)"},
		{"validate --environment=production", `(write --environment <value>, without "=")`},
		{"validate --env=production", `(write --environment <value>, without "=")`},
		{"validate --jsn", "(did you mean --json?)"},
		{"tailnet require --teir production", "(did you mean --tier?)"},
		{"validate --zzzzzzzzzz", "unknown option --zzzzzzzzzz\n"},
		{"validate production", "unexpected argument production"},
	} {
		code, _, errs := checkedRun(t, "http://127.0.0.1:1", strings.Fields(tc.line)...)
		if code != ExitUsage || !strings.Contains(errs, tc.want) {
			t.Errorf("%s: exit %d, %q", tc.line, code, errs)
		}
	}
}

// --env is --environment, but never inside the command `run` starts.
func TestEnvIsEnvironment(t *testing.T) {
	got := withEnvironmentAlias("run", []string{"--env", "a", "--", "x", "--env", "b"})
	if want := []string{"--environment", "a", "--", "x", "--env", "b"}; !slices.Equal(got, want) {
		t.Fatalf("%q", got)
	}
	if got := withEnvironmentAlias("request", []string{"--env"}); got[0] != "--env" {
		t.Fatalf("%q", got)
	}
}

func TestUnknownCommandIsShort(t *testing.T) {
	for _, tc := range []struct{ word, want string }{
		{"validte", "Did you mean: varlatch validate\n"},
		{"secrets", "Did you mean: varlatch values\n"},
		{"envs", "Did you mean: varlatch env list\n"},
		{"sesion", "Did you mean: varlatch session\n"},
		{"frobnicate", "varlatch: unknown command frobnicate\nEvery command"},
	} {
		for _, args := range [][]string{{tc.word}, {"help", tc.word}} {
			code, out, errs := checkedRun(t, "http://127.0.0.1:1", args...)
			if args[0] == "help" && strings.HasPrefix(tc.want, "varlatch:") {
				continue
			}
			if code != ExitUsage || out != "" || !strings.Contains(errs, tc.want) || len(errs) > 400 {
				t.Errorf("%q: exit %d, %d bytes, %q", args, code, len(errs), errs)
			}
		}
	}
	for word, meant := range otherWords {
		if lookup(word) != nil || lookup(strings.Fields(meant)[0]) == nil {
			t.Errorf("%q → %q: the word is a command, or what it means is none", word, meant)
		}
	}
}

// The overview names every command, so the full text is never needed to
// learn that one exists.
func TestOverviewNamesEveryCommand(t *testing.T) {
	words := strings.FieldsFunc(Overview, func(r rune) bool { return strings.ContainsRune(" ,;|\n", r) })
	names := CommandNames()
	for name := range goOnlyCommands {
		names = append(names, name)
	}
	for _, name := range names {
		if name != "--version" && !slices.Contains(words, name) {
			t.Errorf("the overview does not name %s", name)
		}
	}
	if len(Overview) > 3500 {
		t.Errorf("the overview is %d bytes", len(Overview))
	}
}

func contractServer(t *testing.T, report string) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if strings.HasSuffix(req.URL.Path, "/environments") {
			_, _ = w.Write([]byte(`{"items":[{"name":"development"},{"name":"production","id":"env_01abc"}]}`))
			return
		}
		if report == "" {
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(`{"error":{"code":"RESOURCE_NOT_FOUND","message":"Not found","requestId":"req_1"}}`))
			return
		}
		_, _ = w.Write([]byte(report))
	}))
	t.Cleanup(srv.Close)
	return srv
}

// Without an active Contract nothing was checked: never "valid".
func TestValidateWithoutAContract(t *testing.T) {
	srv := contractServer(t, `{"valid":true,"complete":true,"contractRevisionId":null,"missing":[],"invalid":[],"unresolved":[],"notEvaluated":[]}`)
	code, out, errs := checkedRun(t, srv.URL, "validate")
	if code != validateIncomplete || out != "" || !strings.Contains(errs, "no active Contract") {
		t.Fatalf("exit %d, %q, %q", code, out, errs)
	}
	code, out, _ = checkedRun(t, srv.URL, "validate", "--json")
	if code != validateIncomplete || !strings.Contains(out, `"result": "no-contract"`) || !strings.Contains(out, `"complete": false`) ||
		!strings.Contains(out, `"exitCode": 2`) {
		t.Fatalf("exit %d, %q", code, out)
	}
	// A server that does not say keeps the meaning it had.
	srv = contractServer(t, `{"valid":true,"complete":true,"missing":[],"invalid":[],"unresolved":[],"notEvaluated":[]}`)
	if code, out, errs = checkedRun(t, srv.URL, "validate"); code != ExitOK {
		t.Fatalf("exit %d, %q, %q", code, out, errs)
	}
}

func TestEnvironmentNotFoundNamesTheOthers(t *testing.T) {
	srv := contractServer(t, "")
	code, _, errs := checkedRun(t, srv.URL, "validate", "--env", "prod")
	if code == ExitOK || !strings.Contains(errs, "no environment prod. It has: development, production") {
		t.Fatalf("exit %d, %q", code, errs)
	}
	_, out, _ := checkedRun(t, srv.URL, "validate", "--env", "prod", "--json")
	if doc := errorOf(t, out); doc.Error.Code != "RESOURCE_NOT_FOUND" || doc.Error.Next == nil || !strings.Contains(doc.Error.Next.Do, "development, production") {
		t.Fatalf("%q", out)
	}
	// The environment exists, so something else was not found.
	for _, name := range []string{"production", "env_01abc"} {
		if _, _, errs = checkedRun(t, srv.URL, "validate", "--env", name); strings.Contains(errs, "It has:") {
			t.Fatalf("%s: %q", name, errs)
		}
	}
}
