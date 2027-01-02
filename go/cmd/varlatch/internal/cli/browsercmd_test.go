// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"bytes"
	"encoding/json"
	"errors"
	"io/fs"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/varlatch/varlatch/go/cmd/varlatch/internal/browsers"
	"github.com/varlatch/varlatch/go/cmd/varlatch/internal/clientctx"
	"github.com/varlatch/varlatch/go/cmd/varlatch/internal/transcript"
)

// rootFS is the real filesystem under root, seen as a Linux one ("/bin"
// is root/bin), every regular file executable, so a Linux table is
// looked up on any operating system the tests run on.
type rootFS struct{ root string }

func (f rootFS) path(name string) string { return filepath.Join(f.root, filepath.FromSlash(name)) }

type execInfo struct{ fs.FileInfo }

func (i execInfo) Mode() fs.FileMode {
	m := i.FileInfo.Mode()
	if m.IsRegular() {
		m |= 0o755
	}
	return m
}

func wrap(fi fs.FileInfo, err error) (fs.FileInfo, error) {
	if err != nil {
		return nil, err
	}
	return execInfo{fi}, nil
}

func (f rootFS) Lstat(name string) (fs.FileInfo, error) { return wrap(os.Lstat(f.path(name))) }
func (f rootFS) Stat(name string) (fs.FileInfo, error)  { return wrap(os.Stat(f.path(name))) }
func (f rootFS) ReadFile(name string) ([]byte, error)   { return os.ReadFile(f.path(name)) }
func (f rootFS) Readlink(name string) (string, error)   { return os.Readlink(f.path(name)) }
func (f rootFS) ReadPrefix(name string, n int64) ([]byte, error) {
	return browsers.OSFS{}.ReadPrefix(f.path(name), n)
}

// starts records every launch; failing programs fail to start.
type starts struct {
	mu      sync.Mutex
	calls   [][]string
	failing map[string]bool
}

func (s *starts) start(argv, env []string) (<-chan error, error) {
	s.mu.Lock()
	s.calls = append(s.calls, append([]string(nil), argv...))
	s.mu.Unlock()
	if s.failing[argv[0]] {
		return nil, errors.New("cannot start")
	}
	done := make(chan error, 1)
	done <- nil
	return done, nil
}

func (s *starts) recorded() [][]string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.calls)
}

// browserFixture is a machine with Chrome (Default "Personal" with a
// colour, Profile 1 "Work" with an account picture and a colour) and
// Chromium (no profiles), and an empty configuration directory. It replaces the lookup and the starter for the test.
type browserFixture struct {
	config  string
	starts  *starts
	lookups int
	env     MapEnv
}

func newBrowserFixture(t *testing.T) *browserFixture {
	t.Helper()
	root := t.TempDir()
	for _, d := range []string{"bin", "cfg/google-chrome/Default", "cfg/google-chrome/Profile 1", "cfg/chromium"} {
		if err := os.MkdirAll(filepath.Join(root, filepath.FromSlash(d)), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	files := map[string]string{
		"bin/google-chrome":             "\x7fELF",
		"bin/chromium":                  "\x7fELF",
		"cfg/google-chrome/Local State": `{"profile":{"info_cache":{"Default":{"name":"Personal","default_avatar_fill_color":-14344441},"Profile 1":{"name":"Work","user_name":"me@work.example","gaia_picture_file_name":"Google Profile Picture.png","profile_highlight_color":-15261648},"Profile 2":{"name":"Gone"}}}}`,
		"cfg/chromium/Local State":      `{}`,
		// The account picture (ADR-0073 Amendment 2): only list --json
		// gives its path.
		"cfg/google-chrome/Profile 1/Google Profile Picture.png": "\x89PNG\r\n\x1a\nrest",
	}
	for name, text := range files {
		if err := os.WriteFile(filepath.Join(root, filepath.FromSlash(name)), []byte(text), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	f := &browserFixture{config: t.TempDir(), starts: &starts{failing: map[string]bool{}}}
	f.env = MapEnv{"HOME": t.TempDir(), "VARLATCH_CONFIG_DIR": f.config}
	savedLookup, savedStart := browserLookup, browserStart
	t.Cleanup(func() { browserLookup, browserStart = savedLookup, savedStart })
	browserLookup = func(browsers.Env) *browsers.SystemLookup {
		f.lookups++
		return &browsers.SystemLookup{GOOS: "linux", Env: MapEnv{"PATH": "/bin", "XDG_CONFIG_HOME": "/cfg", "HOME": "/home"}, FS: rootFS{root}}
	}
	browserStart = f.starts.start
	return f
}

func (f *browserFixture) run(t *testing.T, stdin string, args ...string) (int, string, string) {
	t.Helper()
	return f.runEnv(t, f.env, stdin, args...)
}

func (f *browserFixture) runEnv(t *testing.T, env MapEnv, stdin string, args ...string) (int, string, string) {
	t.Helper()
	var stdout, stderr strings.Builder
	code := Main(args, env, IO{Stdin: strings.NewReader(stdin), Stdout: &stdout, Stderr: &stderr})
	return code, stdout.String(), stderr.String()
}

func (f *browserFixture) settings(t *testing.T) string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(f.config, "settings.json"))
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		t.Fatal(err)
	}
	return string(data)
}

// TestBrowserRefusedForAgents: inside an agent-safe run (with an
// alternate configuration directory, which operatorStoreBlocked allows)
// and in assisted mode, every browser command is refused before any
// lookup, launch or write; so is the browser sign-in that login and
// guided init share.
func TestBrowserRefusedForAgents(t *testing.T) {
	f := newBrowserFixture(t)
	modes := map[string]struct {
		env    MapEnv
		prefix []string
	}{
		"agent-safe": {MapEnv{"HOME": f.env["HOME"], "VARLATCH_CONFIG_DIR": f.config, clientctx.AgentRunEnv: "run_1"}, nil},
		"marker":     {MapEnv{"HOME": f.env["HOME"], "VARLATCH_CONFIG_DIR": f.config, "CLAUDECODE": "1"}, nil},
		"option":     {f.env, []string{"--assisted"}},
	}
	commands := [][]string{
		{"browser"},
		{"browser", "list", "--json"},
		{"browser", "show", "--default"},
		{"browser", "set", "--default", "chrome", "--profile", "Work"},
		{"browser", "unset", "--server", "https://vl.example.com"},
		{"browser", "open", "--system", "https://vl.example.com/"},
		{"browser", "open", "--server", "https://vl.example.com", "--url-stdin"},
		{"browser", "nonsense"},
	}
	for name, m := range modes {
		for _, c := range commands {
			code, out, errs := f.runEnv(t, m.env, "https://vl.example.com/\n", append(slices.Clone(m.prefix), c...)...)
			if code != ExitConfig || transcript.WithoutErrorDocument(out, code) != "" || !strings.Contains(errs, "Nothing was looked up or opened") {
				t.Errorf("%s %q: exit %d, stdout %q, stderr %q", name, c, code, out, errs)
			}
		}
	}
	if f.lookups != 0 || len(f.starts.recorded()) != 0 || f.settings(t) != "" {
		t.Errorf("looked up %d times, started %q, settings %q", f.lookups, f.starts.recorded(), f.settings(t))
	}
	if entries, _ := os.ReadDir(f.config); len(entries) != 0 {
		t.Errorf("the configuration directory has %d entries", len(entries))
	}

	// The browser sign-in itself, as login and guided init call it.
	for name, run := range map[string]*Run{
		"agent-safe": {Env: modes["agent-safe"].env},
		"assisted":   {Env: f.env, Assisted: AssistedMode{On: true, Source: "option"}},
	} {
		var stdout, stderr strings.Builder
		run.IO = IO{Stdin: strings.NewReader(""), Stdout: &stdout, Stderr: &stderr}
		run.Secrets = &Secrets{}
		token, err := run.browserLogin("https://vl.example.com")
		var e *exitError
		if token != "" || !errors.As(err, &e) || e.code != ExitConfig || stdout.Len() != 0 {
			t.Errorf("%s browserLogin: %q %v, stdout %q", name, token, err, stdout.String())
		}
	}
	// login inside an agent-safe run is refused before the sign-in.
	code, _, errs := f.runEnv(t, modes["agent-safe"].env, "", "login", "--server", "https://vl.example.com")
	if code != ExitUsage || !strings.Contains(errs, "agent-safe run run_1") {
		t.Errorf("login: %d %q", code, errs)
	}
	if f.lookups != 0 || len(f.starts.recorded()) != 0 {
		t.Errorf("the sign-in looked up %d times, started %q", f.lookups, f.starts.recorded())
	}
}

// TestBrowserSetShowUnset: the stored choices, keyed by the stored server
// form, every other key kept, and the refusals of what set cannot store.
func TestBrowserSetShowUnset(t *testing.T) {
	f := newBrowserFixture(t)
	if err := os.WriteFile(filepath.Join(f.config, "settings.json"), []byte(`{"defaultServer":"https://vl.example.com"}`+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	ok := func(want string, args ...string) {
		t.Helper()
		code, out, errs := f.run(t, "", args...)
		if code != 0 || errs != "" || !strings.Contains(out, want) {
			t.Errorf("%q: exit %d, stdout %q, stderr %q", args, code, out, errs)
		}
	}
	ok("now open in chrome, profile Profile 1, the server's own pages in an app window", "browser", "set", "--server", "https://vl.example.com/", "chrome", "--profile", "Work", "--app")
	ok("now open in chromium.", "browser", "set", "--default", "chromium")
	ok("now open in the default browser", "browser", "set", "--server", "https://other.example", "system")
	ok("now open in chrome, profile Default.", "browser", "set", "--server", "https://third.example:8443", "chrome", "--profile", "Default")
	want := `{
  "defaultServer": "https://vl.example.com",
  "browsers": {
    "servers": {
      "https://vl.example.com": {
        "install": "chrome",
        "profile": "Profile 1",
        "app": true
      },
      "https://other.example": {
        "install": "system"
      },
      "https://third.example:8443": {
        "install": "chrome",
        "profile": "Default"
      }
    },
    "default": {
      "install": "chromium"
    }
  }
}
`
	if got := f.settings(t); got != want {
		t.Errorf("settings.json:\n%s\nwant\n%s", got, want)
	}
	for _, c := range []struct {
		args []string
		want string
	}{
		{[]string{"--server", "https://vl.example.com"}, `{"version":1,"source":"server","install":"chrome","profile":"Profile 1","app":true}`},
		{[]string{"--server", "https://other.example/"}, `{"version":1,"source":"server","install":"system"}`},
		{[]string{"--server", "https://new.example"}, `{"version":1,"source":"default","install":"chromium","app":false}`},
		{[]string{"--default"}, `{"version":1,"source":"default","install":"chromium","app":false}`},
	} {
		code, out, errs := f.run(t, "", append(append([]string{"browser", "show"}, c.args...), "--json")...)
		if compact := strings.Join(strings.Fields(out), ""); code != 0 || errs != "" || compact != strings.ReplaceAll(c.want, " ", "") {
			t.Errorf("show %q: %d %s %q", c.args, code, out, errs)
		}
	}
	ok("profile: Profile 1\napp window: yes (the server's own pages)\nfrom: this server's own choice", "browser", "show", "--server", "https://vl.example.com")
	ok("now follow the default choice", "browser", "unset", "--server", "https://vl.example.com")
	ok("now follow the default choice", "browser", "unset", "--server", "https://other.example")
	ok("now follow the default choice", "browser", "unset", "--server", "https://third.example:8443")
	ok("No default browser choice", "browser", "unset", "--default")
	if got := f.settings(t); got != "{\n  \"defaultServer\": \"https://vl.example.com\"\n}\n" {
		t.Errorf("after unset: %s", got)
	}
	ok("install: system (the default browser)\nfrom: nothing chosen", "browser", "show", "--server", "https://vl.example.com")

	for _, c := range []struct {
		args []string
		code int
		want string
	}{
		{[]string{"set", "--default", "system"}, ExitUsage, "system is for --server only"},
		{[]string{"set", "--server", "https://a.example", "system", "--app"}, ExitUsage, "takes no --profile and no --app"},
		{[]string{"set", "--server", "https://a.example", "firefox"}, ExitUsage, `"firefox" is not a browser`},
		{[]string{"set", "--server", "https://a.example", "Chrome"}, ExitUsage, `"Chrome" is not a browser`},
		{[]string{"set", "--server", "https://a.example", "edge"}, ExitFailure, "edge is not installed here"},
		{[]string{"set", "--server", "https://a.example", "chrome", "--profile", "Gone"}, ExitFailure, "no usable profile by that directory, local name or account"},
		{[]string{"set", "--server", "https://a.example", "chrome", "--profile", "../Default"}, ExitFailure, "no usable profile"},
		{[]string{"set", "--server", "https://a.example", "chrome", "--profile", "Default --incognito"}, ExitFailure, "no usable profile"},
		{[]string{"set", "--server", "https://a.example", "chrome", "--profile", "Nobody"}, ExitFailure, "no usable profile by that"},
		{[]string{"set", "--server", "https://a.example", "--default", "chrome"}, ExitUsage, "give one of --server <url> or --default"},
		{[]string{"set", "chrome"}, ExitUsage, "give one of --server <url> or --default"},
		{[]string{"set", "--server", "https://a.example"}, ExitUsage, "give the browser"},
		{[]string{"set", "--server", "ftp://a.example", "chrome"}, ExitUsage, "--server takes an http: or https: URL"},
		{[]string{"set", "--server", "https://u:p@a.example", "chrome"}, ExitUsage, "user name or password"},
		{[]string{"set", "--default", "chrome", "--app", "--app"}, ExitUsage, "--app given twice"},
		{[]string{"show"}, ExitUsage, "give one of --server <url> or --default"},
		{[]string{"show", "--system"}, ExitUsage, "unknown option --system"},
		{[]string{"unset", "--server", "https://a.example", "extra"}, ExitUsage, "unexpected argument extra"},
		{[]string{"frobnicate"}, ExitUsage, "unknown subcommand frobnicate"},
	} {
		code, out, errs := f.run(t, "", append([]string{"browser"}, c.args...)...)
		if code != c.code || out != "" || !strings.Contains(errs, c.want) {
			t.Errorf("%q: exit %d, stdout %q, stderr %q", c.args, code, out, errs)
		}
	}
	if got := f.settings(t); got != "{\n  \"defaultServer\": \"https://vl.example.com\"\n}\n" {
		t.Errorf("a refused set wrote: %s", got)
	}
	// A local name given is never repeated in a diagnostic (Decision 3).
	if _, _, errs := f.run(t, "", "browser", "set", "--default", "chrome", "--profile", "Someone Private"); strings.Contains(errs, "Someone") {
		t.Errorf("the local name was repeated: %q", errs)
	}
	// An account picks its profile (letter case ignored), and is never
	// repeated in set's output, a diagnostic, show or open (amendment 1).
	if _, _, errs := f.run(t, "", "browser", "set", "--default", "chrome", "--profile", "nobody@private.example"); strings.Contains(errs, "private") {
		t.Errorf("an unknown account was repeated: %q", errs)
	}
	code, out, errs := f.run(t, "", "browser", "set", "--default", "chrome", "--profile", "Me@Work.Example")
	if code != 0 || strings.Contains(strings.ToLower(out+errs), "work.example") || !strings.Contains(f.settings(t), `"profile": "Profile 1"`) {
		t.Errorf("set by account: %d %q %q %s", code, out, errs, f.settings(t))
	}
	if _, out, errs := f.run(t, "", "browser", "show", "--default", "--json"); strings.Contains(out+errs, "work.example") {
		t.Errorf("show repeated the account: %q %q", out, errs)
	}
	if code, out, _ := f.run(t, "", "browser"); code != ExitUsage || out != "" {
		t.Errorf("no subcommand: %d", code)
	}
	if code, out, _ := f.run(t, "", "browser", "--help"); code != 0 || out != browserUsage+"\n" {
		t.Errorf("--help: %d %q", code, out)
	}
	if code, out, _ := f.run(t, "", "help", "browser"); code != 0 || out != browserUsage+"\n" {
		t.Errorf("help browser: %d %q", code, out)
	}
}

// TestBrowserList: the established installations and their usable
// profiles; the account picture's path and the colour only in --json,
// each absent when not established.
func TestBrowserList(t *testing.T) {
	f := newBrowserFixture(t)
	code, out, errs := f.run(t, "", "browser", "list", "--json")
	want := `{"version":1,"installations":[{"install":"chrome","profiles":[` +
		`{"directory":"Default","localName":"Personal","account":"","color":"#251f07"},` +
		`{"directory":"Profile 1","localName":"Work","account":"me@work.example","avatar":"/cfg/google-chrome/Profile 1/Google Profile Picture.png","color":"#172030"}]},` +
		`{"install":"chromium","profiles":[]}]}`
	var compact bytes.Buffer
	if err := json.Compact(&compact, []byte(out)); code != 0 || errs != "" || err != nil || compact.String() != want {
		t.Errorf("list --json: %d %s %q", code, out, errs)
	}
	code, out, _ = f.run(t, "", "browser", "list")
	if code != 0 || out != "chrome    Default      Personal\nchrome    Profile 1    Work      me@work.example\nchromium  (no profiles yet: links open in its last-used profile)\n" {
		t.Errorf("list: %d %q", code, out)
	}
}

// TestBrowserOpen: Decision 8's results and exit statuses; the fallback's
// one line names the installation and the profile, never the link; the
// link is never printed, whichever way it came.
func TestBrowserOpen(t *testing.T) {
	f := newBrowserFixture(t)
	if err := os.WriteFile(filepath.Join(f.config, "settings.json"), []byte(`{"browsers":{
		"default":{"install":"chromium"},
		"servers":{
			"https://vl.example.com":{"install":"chrome","profile":"Profile 1","app":true},
			"https://gone.example":{"install":"chrome","profile":"Profile 2"},
			"https://odd.example":{"install":"chrome --remote-debugging-port=1"},
			"https://sys.example":{"install":"system"}
		}}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	const nonce = "nOnCe-SeCrEt_42"
	link := "https://vl.example.com/enroll?callback=http%3A%2F%2F127.0.0.1%3A4242%2F" + nonce + "#x=1%202"
	for _, c := range []struct {
		args  []string
		stdin string
		code  int
		json  string
		argv  []string
		warn  string
	}{
		{[]string{"--server", "https://vl.example.com", link}, "", 0,
			`{"version":1,"opened":"chosen","install":"chrome","profile":"Profile 1","app":true}`,
			[]string{"/bin/google-chrome", "--user-data-dir=/cfg/google-chrome", "--profile-directory=Profile 1", "--app=" + link}, ""},
		{[]string{"--server", "https://vl.example.com/", "--url-stdin"}, link + "\r\n", 0,
			`{"version":1,"opened":"chosen","install":"chrome","profile":"Profile 1","app":true}`,
			[]string{"/bin/google-chrome", "--user-data-dir=/cfg/google-chrome", "--profile-directory=Profile 1", "--app=" + link}, ""},
		{[]string{"--server", "https://vl.example.com", "https://github.com/varlatch/varlatch/releases"}, "", 0,
			`{"version":1,"opened":"chosen","install":"chrome","profile":"Profile 1","app":false}`,
			[]string{"/bin/google-chrome", "--user-data-dir=/cfg/google-chrome", "--profile-directory=Profile 1", "https://github.com/varlatch/varlatch/releases"}, ""},
		{[]string{"--default", link}, "", 0, `{"version":1,"opened":"chosen","install":"chromium","app":false}`,
			[]string{"/bin/chromium", "--user-data-dir=/cfg/chromium", link}, ""},
		{[]string{"--server", "https://new.example", "https://new.example/"}, "", 0, `{"version":1,"opened":"chosen","install":"chromium","app":false}`,
			[]string{"/bin/chromium", "--user-data-dir=/cfg/chromium", "https://new.example/"}, ""},
		{[]string{"--system", link}, "", 0, `{"version":1,"opened":"system"}`, []string{"xdg-open", link}, ""},
		{[]string{"--server", "https://sys.example", link}, "", 0, `{"version":1,"opened":"system"}`, []string{"xdg-open", link}, ""},
		{[]string{"--server", "https://gone.example", link}, "", 0, `{"version":1,"opened":"fallback","reason":"profile-missing"}`,
			[]string{"xdg-open", link}, `chrome has no usable profile "Profile 2". To choose again: varlatch browser set --server https://gone.example`},
		{[]string{"--server", "https://odd.example", link}, "", 0, `{"version":1,"opened":"fallback","reason":"install-unknown"}`,
			[]string{"xdg-open", link}, `the chosen browser "chrome --remote-debugging-port=1" is not one of chrome`},
	} {
		before := len(f.starts.recorded())
		code, out, errs := f.run(t, c.stdin, append(append([]string{"browser", "open"}, c.args...), "--json")...)
		if code != c.code || strings.Join(strings.Fields(out), "") != strings.ReplaceAll(c.json, " ", "") {
			t.Errorf("%q: exit %d, stdout %s, stderr %q", c.args, code, out, errs)
		}
		got := f.starts.recorded()[before:]
		if len(got) == 0 || !slices.Equal(got[len(got)-1], c.argv) {
			t.Errorf("%q: started %q, want %q", c.args, got, c.argv)
		}
		if c.warn == "" && errs != "" || c.warn != "" && !strings.Contains(errs, c.warn) {
			t.Errorf("%q: stderr %q", c.args, errs)
		}
		if strings.Contains(out+errs, nonce) || strings.Contains(out+errs, "enroll") {
			t.Errorf("%q: the link was printed: %q %q", c.args, out, errs)
		}
		if strings.Contains(out+errs, "Picture") || strings.Contains(out+errs, "avatar") || strings.Contains(out+errs, "color") {
			t.Errorf("%q: the picture or colour was printed: %q %q", c.args, out, errs)
		}
	}
	// None: the chosen launcher and the system opener both fail.
	f.starts.failing["/bin/google-chrome"] = true
	f.starts.failing["xdg-open"] = true
	code, out, errs := f.run(t, "", "browser", "open", "--server", "https://vl.example.com", link, "--json")
	if code != ExitFailure || strings.Join(strings.Fields(out), "") != `{"version":1,"opened":"none","reason":"system-opener-failed"}` ||
		!strings.Contains(errs, "chrome did not start") || strings.Contains(out+errs, nonce) {
		t.Errorf("none: %d %s %q", code, out, errs)
	}
	code, out, errs = f.run(t, "", "browser", "open", "--system", link)
	if code != ExitFailure || out != "" || !strings.Contains(errs, "the default browser did not start") || strings.Contains(errs, nonce) {
		t.Errorf("none without --json: %d %q %q", code, out, errs)
	}
	delete(f.starts.failing, "xdg-open")
	code, out, errs = f.run(t, "", "browser", "open", "--server", "https://vl.example.com", link)
	if code != 0 || out != "" || !strings.Contains(errs, "the link went to the default browser instead: chrome did not start") {
		t.Errorf("fallback without --json: %d %q %q", code, out, errs)
	}

	// Refused links, never echoed.
	for _, c := range []struct {
		args  []string
		stdin string
		want  string
	}{
		{[]string{"--system", "javascript:alert('" + nonce + "')"}, "", "it was not opened"},
		{[]string{"--system", "https://u:" + nonce + "@vl.example.com/"}, "", "it was not opened"},
		{[]string{"--system", "--url-stdin"}, "https://vl.example.com/" + nonce + "\nsecond line\n", "it was not opened"},
		{[]string{"--system", "--url-stdin"}, "", "it was not opened"},
		{[]string{"--system", "--url-stdin", "https://vl.example.com/" + nonce}, "", "not both"},
		{[]string{"https://vl.example.com/" + nonce}, "", "give one of --server <url>, --default or --system"},
		{[]string{"--system", "--default", "https://vl.example.com/" + nonce}, "", "give one of"},
		{[]string{"--system"}, "", "give the link"},
	} {
		before := len(f.starts.recorded())
		code, out, errs := f.run(t, c.stdin, append([]string{"browser", "open"}, c.args...)...)
		if code != ExitUsage || out != "" || !strings.Contains(errs, c.want) || strings.Contains(errs, nonce) {
			t.Errorf("%q: exit %d, stdout %q, stderr %q", c.args, code, out, errs)
		}
		if len(f.starts.recorded()) != before {
			t.Errorf("%q: something was started", c.args)
		}
	}
}

// TestSignInOpensTheChosenBrowser: the sign-in page opens through the
// server's choice (an app window for the server's own origin), the
// callback unchanged on the browser's command line; with
// VARLATCH_NO_BROWSER nothing is started; a fallback says so without the
// link, and the sign-in completes either way.
func TestSignInOpensTheChosenBrowser(t *testing.T) {
	f := newBrowserFixture(t)
	if err := os.WriteFile(filepath.Join(f.config, "settings.json"), []byte(`{"browsers":{"servers":{
		"https://vl.example.com":{"install":"chrome","profile":"Profile 1","app":true},
		"https://gone.example":{"install":"chrome","profile":"Profile 9"}}}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	signIn := func(server string, env MapEnv) (argv [][]string, stdout, stderr string) {
		t.Helper()
		before := len(f.starts.recorded())
		var out, errs syncBuffer
		r := &Run{IO: IO{Stdin: strings.NewReader(""), Stdout: &out, Stderr: &errs}, Env: env, Secrets: &Secrets{}}
		done := make(chan error, 1)
		go func() {
			token, err := r.browserLogin(server)
			if err == nil && token != "vlt_web_handoff" {
				err = errors.New("token " + token)
			}
			done <- err
		}()
		var callback string
		for i := 0; i < 500 && callback == ""; i++ {
			if m := printedCallback.FindStringSubmatch(out.String()); m != nil {
				callback, _ = url.QueryUnescape(m[1])
			}
			time.Sleep(10 * time.Millisecond)
		}
		// The launch happens before the wait; give it its moment.
		for i := 0; i < 200 && env["VARLATCH_NO_BROWSER"] == "" && len(f.starts.recorded()) == before; i++ {
			time.Sleep(10 * time.Millisecond)
		}
		res, err := http.Post(callback, "application/json", strings.NewReader(`{"token":"vlt_web_handoff"}`))
		if err != nil {
			t.Fatal(err)
		}
		res.Body.Close()
		if err := <-done; err != nil {
			t.Fatal(err)
		}
		return f.starts.recorded()[before:], out.String(), errs.String()
	}
	argv, stdout, stderr := signIn("https://vl.example.com/", f.env)
	m := printedCallback.FindStringSubmatch(stdout)
	if m == nil {
		t.Fatalf("no address printed: %q", stdout)
	}
	address := "https://vl.example.com/enroll?callback=" + m[1]
	want := []string{"/bin/google-chrome", "--user-data-dir=/cfg/google-chrome", "--profile-directory=Profile 1", "--app=" + address}
	if len(argv) != 1 || !slices.Equal(argv[0], want) || stderr != "" {
		t.Errorf("started %q, want %q; stderr %q", argv, want, stderr)
	}

	noBrowser := MapEnv{"HOME": f.env["HOME"], "VARLATCH_CONFIG_DIR": f.config, "VARLATCH_NO_BROWSER": "1"}
	if argv, _, _ := signIn("https://vl.example.com", noBrowser); len(argv) != 0 {
		t.Errorf("VARLATCH_NO_BROWSER: started %q", argv)
	}

	argv, stdout, stderr = signIn("https://gone.example", f.env)
	m = printedCallback.FindStringSubmatch(stdout)
	if len(argv) != 1 || argv[0][0] != "xdg-open" || m == nil || argv[0][1] != "https://gone.example/enroll?callback="+m[1] {
		t.Errorf("fallback started %q", argv)
	}
	if !strings.Contains(stderr, `chrome has no usable profile "Profile 9"`) || strings.Contains(stderr, "enroll") || strings.Contains(stderr, "127.0.0.1") {
		t.Errorf("fallback stderr %q", stderr)
	}
}
