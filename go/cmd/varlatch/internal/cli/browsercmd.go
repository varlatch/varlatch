// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"errors"
	"fmt"
	"io"
	"runtime"
	"strings"
	"unicode/utf8"

	"github.com/varlatch/varlatch/go/cmd/varlatch/internal/browsers"
	"github.com/varlatch/varlatch/go/cmd/varlatch/internal/clientctx"
	"github.com/varlatch/varlatch/go/lib/jsjson"
	"github.com/varlatch/varlatch/go/lib/whatwg"
)

// `varlatch browser` (ADR-0073): which Chromium-family browser profile a
// server's links open in. A Go-only command (goOnlyCommands): the
// TypeScript CLI has none.

// browserUsage is the group's help, and its entries in the whole usage.
const browserUsage = `Usage:
  varlatch browser list [--json]                         # the browsers and profiles links can open in (Chrome, Chromium,
                                                       # Edge, Brave)
  varlatch browser show (--server <url> | --default) [--json]
                                                       # the browser that opens a server's links, and where that comes from
  varlatch browser set (--server <url> | --default) <install> [--profile <directory|local-name|account>] [--app]
               (<install> is chrome, chromium, edge or brave, as browser list shows them, or system: the default
                browser, for --server only. --app opens the server's own pages in a window without tabs)
  varlatch browser unset (--server <url> | --default)    # the server's links follow the default again
  varlatch browser open (--server <url> | --default | --system) (<url> | --url-stdin) [--json]
                                                       # opens one link in the chosen browser, else in the default one`

// Seams for tests: how installations are looked up and how a browser is
// started.
var (
	browserLookup = browsers.HostLookup
	browserStart  = browsers.StartDetached
)

// browserRefusal is Decision 10: inside an agent-safe run and in assisted
// mode, nothing is looked up and nothing opened. what names the command.
// It is checked before anything else, and does not rely on
// operatorStoreBlocked (an alternate configuration directory changes
// nothing here).
func (r *Run) browserRefusal(what string) error {
	if run := clientctx.AgentRunOf(r.Env); run != "" {
		return Fail("varlatch "+what+": not inside agent-safe run "+run+": choosing and opening a browser is the person's, at their "+
			"desktop. Nothing was looked up or opened.", ExitConfig)
	}
	if r.Assisted.On {
		return Fail("varlatch "+what+": not in assisted mode ("+DescribeAssisted(r.Assisted)+"): choosing and opening a browser is "+
			"the person's, at their desktop. Nothing was looked up or opened.", ExitConfig)
	}
	return nil
}

// browserGroup is `varlatch browser`.
func browserGroup(r *Run) error {
	if err := r.browserRefusal("browser"); err != nil {
		return err
	}
	if len(r.Args) == 0 {
		return UsageOnly(browserUsage)
	}
	sub, args := r.Args[0], r.Args[1:]
	switch sub {
	case "list":
		return r.browserList(args)
	case "show":
		return r.browserShow(args)
	case "set":
		return r.browserSet(args)
	case "unset":
		return r.browserUnset(args)
	case "open":
		return r.browserOpen(args)
	}
	return UsageErrorWithUsage("varlatch browser: unknown subcommand "+shownArgument(sub), "\n"+browserUsage)
}

// browserSelector is --server <url> or --default (and --system for open):
// exactly one.
type browserSelector struct {
	server    string // the StoredServerKey form; "" for --default and --system
	isDefault bool
	system    bool
}

// flag is the selector as a command line gives it, for the hints.
func (s browserSelector) flag() string {
	switch {
	case s.system:
		return "--system"
	case s.isDefault:
		return "--default"
	}
	return "--server " + shownServer(s.server)
}

func parseSelector(command string, parsed *ParsedOptions, allowSystem bool) (browserSelector, error) {
	server, hasServer := parsed.Value("--server")
	var given []string
	if hasServer {
		given = append(given, "--server")
	}
	if parsed.Has("--default") {
		given = append(given, "--default")
	}
	if allowSystem && parsed.Has("--system") {
		given = append(given, "--system")
	}
	want := "--server <url> or --default"
	if allowSystem {
		want = "--server <url>, --default or --system"
	}
	if len(given) != 1 {
		return browserSelector{}, UsageErrorWithUsage("varlatch browser "+command+": give one of "+want, "\n"+browserUsage)
	}
	switch given[0] {
	case "--default":
		return browserSelector{isDefault: true}, nil
	case "--system":
		return browserSelector{system: true}, nil
	}
	u, ok := whatwg.ParseURL(server)
	if !ok || u.Protocol != "http:" && u.Protocol != "https:" || u.Host == "" {
		return browserSelector{}, UsageError("varlatch browser " + command + ": --server takes an http: or https: URL, not " + shownArgument(server))
	}
	if u.Username != "" || u.Password != "" {
		return browserSelector{}, UsageError("varlatch browser " + command + ": " + shownServer(server) + ": a URL with a user name or password can't be used; remove them and try again")
	}
	return browserSelector{server: clientctx.StoredServerKey(server)}, nil
}

func (r *Run) browserOptions(command string, args []string, spec OptionSpec) (*ParsedOptions, error) {
	spec.OnceBooleans = true
	return strictOptions("browser "+command, args, spec, browserUsage)
}

// browserList is `varlatch browser list [--json]`.
func (r *Run) browserList(args []string) error {
	parsed, err := r.browserOptions("list", args, OptionSpec{Booleans: []string{"--json"}})
	if err != nil {
		return err
	}
	listed := browserLookup(r.Env).List()
	if parsed.Has("--json") {
		installs := []any{}
		for _, l := range listed {
			profiles := []any{}
			for _, p := range l.Profiles {
				profile := jsjson.Object{{Key: "directory", Value: p.Directory}, {Key: "localName", Value: p.LocalName}, {Key: "account", Value: p.Account}}
				// The picture's path is identifying data: only here, never
				// in open's JSON, an error or a log (ADR-0073 Amendment 2).
				if p.Avatar != "" {
					profile = append(profile, jsjson.Member{Key: "avatar", Value: p.Avatar})
				}
				if p.Color != "" {
					profile = append(profile, jsjson.Member{Key: "color", Value: p.Color})
				}
				profiles = append(profiles, profile)
			}
			installs = append(installs, jsjson.Object{{Key: "install", Value: l.ID}, {Key: "profiles", Value: profiles}})
		}
		return r.printJSON(jsjson.Object{{Key: "version", Value: 1}, {Key: "installations", Value: installs}})
	}
	if len(listed) == 0 {
		return r.println("No browser links can open in here (Chrome, Chromium, Edge or Brave, installed natively). Links open in the default browser.")
	}
	nameWidth := 0
	for _, l := range listed {
		for _, p := range l.Profiles {
			nameWidth = max(nameWidth, utf8.RuneCountInString(Printable(p.LocalName)))
		}
	}
	for _, l := range listed {
		if len(l.Profiles) == 0 {
			if err := r.println(fmt.Sprintf("%-9s (no profiles yet: links open in its last-used profile)", l.ID)); err != nil {
				return err
			}
		}
		for _, p := range l.Profiles {
			name := Printable(p.LocalName)
			line := fmt.Sprintf("%-9s %-12s %s", l.ID, p.Directory, name)
			if p.Account != "" {
				line += strings.Repeat(" ", nameWidth-utf8.RuneCountInString(name)+2) + Printable(p.Account)
			}
			if err := r.println(strings.TrimRight(line, " ")); err != nil {
				return err
			}
		}
	}
	return nil
}

// browserShow is `varlatch browser show (--server <url> | --default) [--json]`.
func (r *Run) browserShow(args []string) error {
	parsed, err := r.browserOptions("show", args, OptionSpec{Values: []string{"--server"}, Booleans: []string{"--default", "--json"}})
	if err != nil {
		return err
	}
	sel, err := parseSelector("show", parsed, false)
	if err != nil {
		return err
	}
	settings, err := clientctx.ReadSettings(r.Env)
	if err != nil {
		return err
	}
	c := browsers.Resolve(settings, sel.server)
	if parsed.Has("--json") {
		doc := jsjson.Object{{Key: "version", Value: 1}, {Key: "source", Value: c.Source}, {Key: "install", Value: c.Install}}
		if c.HasProfile {
			doc = append(doc, jsjson.Member{Key: "profile", Value: c.Profile})
		}
		if c.Install != browsers.System {
			doc = append(doc, jsjson.Member{Key: "app", Value: c.App})
		}
		return r.printJSON(doc)
	}
	from := map[string]string{
		browsers.SourceServer:  "this server's own choice",
		browsers.SourceDefault: "the default choice (browser set --default)",
		browsers.SourceSystem:  "nothing chosen",
	}[c.Source]
	lines := []string{"install: " + Printable(c.Install)}
	if c.Install == browsers.System {
		lines[0] += " (the default browser)"
	}
	if c.HasProfile {
		lines = append(lines, "profile: "+Printable(c.Profile))
	}
	if c.Install != browsers.System {
		app := "no"
		if c.App {
			app = "yes (the server's own pages)"
		}
		lines = append(lines, "app window: "+app)
	}
	lines = append(lines, "from: "+from)
	return r.println(strings.Join(lines, "\n"))
}

// browserSet is `varlatch browser set (--server <url> | --default)
// <install> [--profile <directory|local-name|account>] [--app]`.
func (r *Run) browserSet(args []string) error {
	parsed, err := r.browserOptions("set", args, OptionSpec{Values: []string{"--server", "--profile"}, Booleans: []string{"--default", "--app"}, Positionals: 1})
	if err != nil {
		return err
	}
	sel, err := parseSelector("set", parsed, false)
	if err != nil {
		return err
	}
	if len(parsed.Positionals) == 0 {
		return UsageErrorWithUsage("varlatch browser set: give the browser: chrome, chromium, edge or brave (or system, with --server)", "\n"+browserUsage)
	}
	install := parsed.Positionals[0]
	given, hasProfile := parsed.Value("--profile")
	var entry jsjson.Object
	switch {
	case install == browsers.System:
		if sel.isDefault {
			return UsageError("varlatch browser set: system is for --server only; to have no default, run varlatch browser unset --default")
		}
		if hasProfile || parsed.Has("--app") {
			return UsageError("varlatch browser set: system is the default browser, which takes no --profile and no --app")
		}
		entry = browsers.Entry(browsers.System, "", false)
	case browsers.Known(install):
		lookup := browserLookup(r.Env)
		inst, reason := lookup.Discover(install)
		if reason != "" {
			return Fail("varlatch browser set: "+notUsable(install, reason)+". Nothing was changed; varlatch browser list shows what links can open in.", ExitFailure)
		}
		profile := ""
		if hasProfile {
			// A local name or an account is identifying data (ADR-0073
			// Decision 3, amendment 1): the errors below never repeat what
			// was given.
			p, err := lookup.MatchProfile(inst, given)
			switch {
			case errors.Is(err, browsers.ErrAmbiguousProfile):
				return Fail("varlatch browser set: more than one "+install+" profile matches that local name or account; give its directory, as varlatch browser list shows it. Nothing was changed.", ExitFailure)
			case err != nil:
				return Fail("varlatch browser set: "+install+" has no usable profile by that directory, local name or account (varlatch browser list shows them). Nothing was changed.", ExitFailure)
			}
			profile = p.Directory
		}
		entry = browsers.Entry(install, profile, parsed.Has("--app"))
	default:
		return UsageError("varlatch browser set: " + quoted(install) + " is not a browser: give chrome, chromium, edge or brave (or system, with --server)")
	}
	err = clientctx.UpdateSettings(r.Env, func(settings jsjson.Object) (jsjson.Object, bool, error) {
		if sel.isDefault {
			return browsers.WithDefault(settings, entry), true, nil
		}
		return browsers.WithServer(settings, sel.server, entry), true, nil
	})
	if err != nil {
		return contextError(err)
	}
	return r.println(setMessage(sel, entry))
}

// setMessage says what was stored.
func setMessage(sel browserSelector, entry jsjson.Object) string {
	whose := "Links for " + shownServer(sel.server)
	if sel.isDefault {
		whose = "Links for servers without a choice of their own"
	}
	install, _ := entry.Value("install").(string)
	if install == browsers.System {
		return whose + " now open in the default browser."
	}
	text := whose + " now open in " + install
	if profile, ok := entry.Value("profile").(string); ok {
		text += ", profile " + profile
	}
	if entry.Value("app") == true {
		text += ", the server's own pages in an app window"
	}
	return text + "."
}

// browserUnset is `varlatch browser unset (--server <url> | --default)`.
func (r *Run) browserUnset(args []string) error {
	parsed, err := r.browserOptions("unset", args, OptionSpec{Values: []string{"--server"}, Booleans: []string{"--default"}})
	if err != nil {
		return err
	}
	sel, err := parseSelector("unset", parsed, false)
	if err != nil {
		return err
	}
	err = clientctx.UpdateSettings(r.Env, func(settings jsjson.Object) (jsjson.Object, bool, error) {
		if sel.isDefault {
			return browsers.WithDefault(settings, nil), true, nil
		}
		return browsers.WithServer(settings, sel.server, nil), true, nil
	})
	if err != nil {
		return contextError(err)
	}
	if sel.isDefault {
		return r.println("No default browser choice: links of servers without a choice of their own open in the default browser.")
	}
	return r.println("Links for " + shownServer(sel.server) + " now follow the default choice (varlatch browser show --default).")
}

// maxURLStdin is how long a link read with --url-stdin may be.
const maxURLStdin = 64 << 10

// browserOpen is `varlatch browser open (--server <url> | --default |
// --system) (<url> | --url-stdin) [--json]`.
func (r *Run) browserOpen(args []string) error {
	parsed, err := r.browserOptions("open", args, OptionSpec{
		Values:      []string{"--server"},
		Booleans:    []string{"--default", "--system", "--url-stdin", "--json"},
		Positionals: 1,
	})
	if err != nil {
		return err
	}
	// The link is held before anything can echo it: a sign-in link holds
	// its callback's nonce.
	for _, p := range parsed.Positionals {
		r.holdValue(p)
	}
	sel, err := parseSelector("open", parsed, true)
	if err != nil {
		return err
	}
	var raw string
	switch {
	case parsed.Has("--url-stdin") && len(parsed.Positionals) > 0:
		return UsageErrorWithUsage("varlatch browser open: give the link or --url-stdin, not both", "\n"+browserUsage)
	case parsed.Has("--url-stdin"):
		data, err := io.ReadAll(io.LimitReader(r.Stdin, maxURLStdin+1))
		if err != nil {
			return err
		}
		if len(data) > maxURLStdin {
			return UsageError("varlatch browser open: the link on standard input is longer than 64 KiB")
		}
		raw = strings.TrimSuffix(strings.TrimSuffix(string(data), "\n"), "\r")
		r.holdValue(raw)
	case len(parsed.Positionals) == 1:
		raw = parsed.Positionals[0]
	default:
		return UsageErrorWithUsage("varlatch browser open: give the link, or --url-stdin to read it from standard input", "\n"+browserUsage)
	}
	canonical, origin, err := browsers.CanonicalURL(raw)
	if err != nil {
		return UsageError("varlatch browser open: the link is " + browsers.ErrURL.Error() + "; it was not opened")
	}
	r.holdValue(canonical)
	choice := browsers.SystemChoice
	serverOrigin := ""
	if !sel.system {
		settings, err := clientctx.ReadSettings(r.Env)
		if err != nil {
			return contextError(err)
		}
		choice = browsers.Resolve(settings, sel.server)
		serverOrigin = browsers.Origin(sel.server)
	}
	result := r.browserOpener().Open(choice, browsers.Link{URL: canonical, Origin: origin, ServerOrigin: serverOrigin})
	if err := r.reportFallback(sel, choice, result); err != nil {
		return err
	}
	if parsed.Has("--json") {
		doc := jsjson.Object{{Key: "version", Value: 1}, {Key: "opened", Value: result.Opened}}
		switch result.Opened {
		case browsers.OpenedChosen:
			doc = append(doc, jsjson.Member{Key: "install", Value: result.Install})
			if result.Profile != "" {
				doc = append(doc, jsjson.Member{Key: "profile", Value: result.Profile})
			}
			doc = append(doc, jsjson.Member{Key: "app", Value: result.App})
		case browsers.OpenedFallback, browsers.OpenedNone:
			doc = append(doc, jsjson.Member{Key: "reason", Value: result.Reason})
		}
		if err := r.printJSON(doc); err != nil {
			return err
		}
		if result.Opened == browsers.OpenedNone {
			return ExitWith(ExitFailure)
		}
		return nil
	}
	if result.Opened == browsers.OpenedNone {
		return Fail("varlatch browser open: the link could not be opened: the default browser did not start.", ExitFailure)
	}
	return nil
}

// browserOpener is the opener of this run: this system's installations,
// started detached with the run's environment.
func (r *Run) browserOpener() *browsers.Opener {
	return &browsers.Opener{Lookup: browserLookup(r.Env), Start: browserStart, Environ: environ(r)}
}

// reportFallback is Decision 8's one line on standard error when the
// chosen browser was not used: what was missing and how to fix it, naming
// the installation and the profile directory, never the link.
func (r *Run) reportFallback(sel browserSelector, choice browsers.Choice, result browsers.Result) error {
	if choice.Install == browsers.System || result.Opened == browsers.OpenedChosen {
		return nil
	}
	why := result.Reason
	if result.Opened == browsers.OpenedNone {
		why = result.ChosenReason
	}
	where := "the default browser instead"
	if result.Opened == browsers.OpenedNone {
		where = "the default browser, which did not start either"
	}
	what := notUsable(choice.Install, why)
	if why == browsers.ReasonProfileMissing {
		what = Printable(choice.Install) + " has no usable profile " + quoted(choice.Profile)
	}
	fix := "varlatch browser set " + sel.flag() + " <install> [--profile <directory>], or varlatch browser unset " + sel.flag()
	if choice.Source == browsers.SourceDefault && !sel.isDefault {
		fix = "varlatch browser set --default <install> [--profile <directory>], or varlatch browser set " + sel.flag() + " system"
	}
	return r.warn("varlatch: the link went to " + where + ": " + what + ". To choose again: " + fix + " (varlatch browser list shows what is here).")
}

// notUsable says why an installation cannot be used, by reason.
func notUsable(install, reason string) string {
	shown := quoted(install)
	if browsers.Known(install) {
		shown = install
	}
	switch reason {
	case browsers.ReasonInstallUnknown:
		return "the chosen browser " + shown + " is not one of chrome, chromium, edge or brave"
	case browsers.ReasonInstallManaged:
		return shown + "'s user data directory is set by a managed UserDataDir policy, which Varlatch does not support"
	case browsers.ReasonPolicyUnreadable:
		return "whether a managed UserDataDir policy applies to " + shown + " could not be read"
	case browsers.ReasonLaunchFailed:
		return shown + " did not start"
	case browsers.ReasonProfileMissing:
		return shown + " has no usable profile by that name"
	}
	return shown + " is not installed here in a form Varlatch can use (a native install with its Local State; Flatpak and Snap are not supported)"
}

// quoted is a value from a file or the command line, quoted and with its
// control characters escaped.
func quoted(s string) string { return `"` + Printable(s) + `"` }

// openSignInPage is Decision 9: the sign-in page opened through the same
// resolver as `browser open --server <server>`. A link the launch
// serializer refuses (a server address with a user name, say) goes to
// the system opener as it always has.
func (r *Run) openSignInPage(server, address string) {
	opener := r.browserOpener()
	canonical, origin, err := browsers.CanonicalURL(address)
	if err != nil {
		_ = browsers.Launch(opener.Start, browsers.SystemOpener(runtime.GOOS, address), opener.Environ, browsers.Wait)
		return
	}
	choice := browsers.SystemChoice
	if settings, err := clientctx.ReadSettings(r.Env); err == nil {
		choice = browsers.Resolve(settings, clientctx.StoredServerKey(server))
	} else {
		_ = r.warn("varlatch: which browser to use could not be read (" + errText(err) + "); using the system's.")
	}
	sel := browserSelector{server: clientctx.StoredServerKey(server)}
	result := opener.Open(choice, browsers.Link{URL: canonical, Origin: origin, ServerOrigin: browsers.Origin(server)})
	_ = r.reportFallback(sel, choice, result)
}
