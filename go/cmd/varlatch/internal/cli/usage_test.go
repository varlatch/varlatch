// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
)

// TestUsageTextIsNeverMasked: every usage error that prints a usage text
// prints the constant byte for byte, after the fail-safe, whatever the
// message before it echoes (a credentialed URL included), so usage text
// stays as TypeScript prints it. Usage itself holds "@<file>" after
// colons: through the fail-safe it would be masked.
func TestUsageTextIsNeverMasked(t *testing.T) {
	dir := t.TempDir()
	repo := filepath.Join(dir, "repo")
	if err := os.MkdirAll(repo, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repo, "varlatch.toml"), []byte("organization = \"acme\"\nproject = \"web\"\nserver = \"https://h.example\"\ndefault_environment = \"development\"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	login, ok := CommandHelp("login")
	if !ok {
		t.Fatal("no help for login")
	}
	const cred = "https://u:PW@h.example"
	for _, c := range []struct {
		args    []string
		message string // what comes before the usage text, after the fail-safe: the whole stderr is message, usage, newline
		usage   string
	}{
		// The usage text alone.
		{[]string{"agents"}, "", agentsUsage},
		{[]string{"agents", "nosuch"}, "", agentsUsage},
		{[]string{"init", "--project", "web"}, "", initUsage}, // outside the repository, as every init case
		{[]string{"server", "use"}, "", serverUsage},
		{[]string{"env"}, "", envUsage},
		{[]string{"env", "nosuch"}, "", envUsage},
		{[]string{"env", "use"}, "", envUseUsage},
		// A message, then the usage text.
		{[]string{cred}, "varlatch:[redacted]@h.example: unknown command\n", WhereCommandsAre},
		{[]string{"nosuch"}, "varlatch: unknown command nosuch\n", WhereCommandsAre},
		{[]string{"help", cred}, "varlatch:[redacted]@h.example: not a command\n", WhereCommandsAre},
		{[]string{"server", "--nosuch=" + cred}, "varlatch server: unknown option --nosuch=[redacted]\n", serverUsage},
		{[]string{"server", "use", cred, "extra"}, "varlatch server use: unexpected argument extra\n", serverUsage},
		{[]string{"whoami", "--nosuch"}, "varlatch whoami: unknown option --nosuch\n", whoamiUsage},
		{[]string{"login", "--nosuch", cred}, "varlatch login: unknown option --nosuch\n", login},
		{[]string{"agents", "guide", "--nosuch"}, "varlatch agents guide: unknown option --nosuch\n", agentsUsage},
		{[]string{"init", "--org", "acme", "--project", "web", "--nosuch", cred}, "varlatch init: unknown option --nosuch\n", initUsage},
	} {
		if c.args[0] == "init" {
			t.Chdir(dir)
		} else {
			t.Chdir(repo)
		}
		var stdout, stderr strings.Builder
		code := Main(c.args, MapEnv{"HOME": filepath.Join(dir, "home"), "VARLATCH_CONFIG_DIR": filepath.Join(dir, "config")}, IO{Stdin: strings.NewReader(""), Stdout: &stdout, Stderr: &stderr})
		got := stderr.String()
		usageOK := got == c.message+c.usage+"\n"
		if code != ExitUsage || stdout.String() != "" || !usageOK || strings.Contains(got, "PW") {
			t.Errorf("%q: exit %d, stdout %q, stderr\n%q\nwant\n%q", c.args, code, stdout.String(), got, c.message+c.usage+"\n")
		}
	}
}

// TestHelpIsTheUsageText: every command's --help and `varlatch help
// <command>` print its entry of Usage byte for byte on stdout (`admin`'s
// is the Go installation's, the accepted difference admin-usage), and no
// arguments or --help print the Overview, `help --all` Usage itself.
func TestHelpIsTheUsageText(t *testing.T) {
	run := func(args ...string) (int, string, string) {
		var stdout, stderr strings.Builder
		code := Main(args, MapEnv{"HOME": t.TempDir(), "VARLATCH_CONFIG_DIR": t.TempDir()}, IO{Stdin: strings.NewReader(""), Stdout: &stdout, Stderr: &stderr})
		return code, stdout.String(), stderr.String()
	}
	for _, args := range [][]string{{}, {"--help"}, {"-h"}, {"help"}} {
		if code, out, errs := run(args...); code != ExitOK || out != Overview+"\n" || errs != "" {
			t.Errorf("%q: exit %d, stdout is not Overview byte for byte (stderr %q)", args, code, errs)
		}
	}
	for _, args := range [][]string{{"help", "--all"}, {"--help", "--all"}, {"help", "all"}} {
		if code, out, errs := run(args...); code != ExitOK || out != Usage+"\n" || errs != "" {
			t.Errorf("%q: exit %d, stdout is not Usage byte for byte (stderr %q)", args, code, errs)
		}
	}
	for _, c := range commands {
		help, ok := commandHelp(c.name) // the TypeScript text but for an accepted difference (self-update-usage)
		if !ok {
			continue
		}
		switch c.name {
		case "admin":
			help = adminUsage
		case "doctor":
			help = doctorUsage
		case "setup":
			help = setupUsage
		}
		switch c.name {
		case "move":
			help = moveUsage
		case "tailnet":
			help = TailnetHelp()
		case "values":
			help = ValuesHelp()
		}
		for _, args := range [][]string{{c.name, "--help"}, {"help", c.name}} {
			if code, out, errs := run(args...); code != ExitOK || out != help+"\n" || errs != "" {
				t.Errorf("%q: exit %d, stdout\n%q\nwant\n%q (stderr %q)", args, code, out, help+"\n", errs)
			}
		}
	}
}

// TestUsageIsAGoInstallations: the whole usage has a Go installation's host
// commands, each entry once, and none of a Compose installation's; the rest
// is the TypeScript text, in its order.
func TestUsageIsAGoInstallations(t *testing.T) {
	for _, text := range []string{setupUsage, moveUsage, doctorUsage, adminUsage, InviteHelp, MemberHelp, selfUpdateUsage, upgradeUsage, migrateUsage, browserUsage, sessionUsage, integrationsUsage, "x\n" + tailnetRepinEntry, "x\n" + valuesPadEntry} {
		_, entries, _ := strings.Cut(text, "\n")
		if strings.Count(Usage, entries) != 1 {
			t.Errorf("%d times in the usage:\n%s", strings.Count(Usage, entries), entries)
		}
	}
	for _, gone := range []string{"varlatch adopt", "compose-dir", "<compose-directory>]", "docker-compose", "--escrow", "backup create", "varlatch-ts setup"} {
		if i := strings.Index(Usage, gone); i >= 0 && !strings.Contains(migrateUsage, gone) {
			t.Errorf("the usage has %q", gone)
		}
	}
	start := regexp.MustCompile(`^ {2}(?:sudo )?varlatch (\S+)`)
	replaced := func(line string) bool {
		m := start.FindStringSubmatch(line)
		return m != nil && slices.Contains([]string{"admin", "setup", "adopt", "move", "doctor", "invite", "member", "self-update", "upgrade", "migrate", "browser", "session", "integrations"}, m[1])
	}
	// Without the replaced entries and the title's dash, both texts
	// are the same.
	rest := func(text string) string {
		var out []string
		dropping := false
		for _, line := range strings.Split(strings.Replace(strings.NewReplacer(tailnetRepinEntry+"\n", "", valuesPadEntry+"\n", "").Replace(text), "varlatch \u2014 ", "varlatch: ", 1), "\n") {
			if start.MatchString(line) {
				dropping = replaced(line)
			} else if !entryMore.MatchString(line) {
				dropping = false
			}
			if !dropping {
				out = append(out, line)
			}
		}
		return strings.Join(out, "\n")
	}
	if got, want := rest(Usage), rest(TypeScriptUsage); got != want {
		t.Errorf("the rest differs:\n%s\nwant\n%s", got, want)
	}
}

// TestNoUsageTextThroughTheFailSafe: a go/ast check over the package: no
// usage text (an identifier ending in "Usage" or "usage", or a string
// literal starting with "Usage:") is part of the message of UsageError or
// Fail, which goes through the fail-safe; usage text goes in
// UsageErrorWithUsage's usage argument or UsageOnly.
func TestNoUsageTextThroughTheFailSafe(t *testing.T) {
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	fset := token.NewFileSet()
	for _, name := range files {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		f, err := parser.ParseFile(fset, name, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		ast.Inspect(f, func(n ast.Node) bool {
			call, ok := n.(*ast.CallExpr)
			if !ok || len(call.Args) == 0 {
				return true
			}
			fn, ok := call.Fun.(*ast.Ident)
			var message ast.Expr
			switch {
			case ok && (fn.Name == "UsageError" || fn.Name == "Fail"):
				message = call.Args[0]
			case ok && fn.Name == "UsageErrorWithUsage":
				message = call.Args[0]
			default:
				return true
			}
			ast.Inspect(message, func(m ast.Node) bool {
				switch v := m.(type) {
				case *ast.Ident:
					if strings.HasSuffix(v.Name, "Usage") || v.Name == "usage" {
						t.Errorf("%s: %s's message holds usage text %s; pass it as the usage (UsageErrorWithUsage, UsageOnly)", fset.Position(v.Pos()), fn.Name, v.Name)
					}
				case *ast.BasicLit:
					if v.Kind == token.STRING && strings.HasPrefix(strings.Trim(v.Value, "\"`"), "Usage:") {
						t.Errorf("%s: %s's message is a usage text literal; make it a constant and use UsageOnly", fset.Position(v.Pos()), fn.Name)
					}
				}
				return true
			})
			return true
		})
	}
}
