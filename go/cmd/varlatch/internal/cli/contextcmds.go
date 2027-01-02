// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"errors"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/varlatch/varlatch/go/cmd/varlatch/internal/apiclient"
	"github.com/varlatch/varlatch/go/cmd/varlatch/internal/clientctx"
	"github.com/varlatch/varlatch/go/cmd/varlatch/internal/jsval"
	"github.com/varlatch/varlatch/go/cmd/varlatch/internal/remoterenewal"
	"github.com/varlatch/varlatch/go/lib/jsjson"
	"github.com/varlatch/varlatch/go/lib/whatwg"
)

// The offline commands of slice 5.1b (internal docs/design/go-cli.md):
// `status` without --probe (apps/cli/src/status.ts and main.ts), `server`
// and `server use` (serverCommand.ts), and `context` (main.ts), over the
// context and credential store of internal/clientctx.

// hasArg is main.ts's has(): the option anywhere in the arguments.
func hasArg(args []string, name string) bool { return slices.Contains(args, name) }

// flagArg is main.ts's flag(): what follows the first occurrence of name,
// false when name is absent or last.
func flagArg(args []string, name string) (string, bool) {
	i := slices.Index(args, name)
	if i < 0 || i+1 >= len(args) {
		return "", false
	}
	return args[i+1], true
}

// contextError turns a *ContextError into the failure main.ts's catch
// prints (status 1); any other error is left to escape, as TypeScript lets
// it.
func contextError(err error) error {
	if message, ok := clientctx.IsContextError(err); ok {
		return Fail(message, ExitFailure)
	}
	return err
}

// resolveFromArgs is main.ts's context(args): --environment (else -e) and
// --server read leniently from the command's arguments.
func (r *Run) resolveFromArgs(cwd string) (*clientctx.Context, error) {
	return r.resolveArgs(cwd, r.Args)
}

// resolveArgs is main.ts's context(args) for the arguments given.
func (r *Run) resolveArgs(cwd string, args []string) (*clientctx.Context, error) {
	options := clientctx.ResolveOptions{Cwd: cwd}
	environment, ok := flagArg(args, "--environment")
	if !ok {
		environment, _ = flagArg(args, "-e")
	}
	options.Environment = environment
	options.Server, _ = flagArg(args, "--server")
	ctx, err := clientctx.ResolveContext(options, r.Env)
	r.used = ctx
	return ctx, err
}

// printJSON writes JSON.stringify(doc, null, 2) and a newline, every
// string value of the document through the fail-safe first (RedactValue),
// then straight to stdout (outJSON): keys are left alone, never redacted
// or made the same. Every --json document goes through it;
// TestEveryWriteGoesThroughTheFailSafe fails on any other way to stdout.
func (r *Run) printJSON(doc any) error {
	redacted, err := redactJSON(doc, r.inFlight...)
	if err != nil {
		return err
	}
	return r.outJSON(redacted)
}

// printValue writes JSON.stringify(v, null, 2) of any value a server sent
// (console.log of undefined for none), every string through the fail-safe
// first (RedactValue): `contract show`.
func (r *Run) printValue(v any) error {
	if v == apiclient.Undefined {
		return r.println("undefined")
	}
	return r.printJSON(v)
}

// statusSchemaVersion is status.ts's STATUS_SCHEMA_VERSION, the version of
// every --json document.
const statusSchemaVersion = 1

// warnLifetimeFraction: warn when less than this fraction of a
// credential's lifetime remains (status.ts).
const warnLifetimeFraction = 0.2

// ExpiryState is status.ts's expiryState: "ok", "expiring", "expired", or
// "" when the lifetime is unknowable (no issuedAt or expiresAt, a
// timestamp that does not parse, or an expiry not after the issue).
func ExpiryState(credential any, now float64) string {
	if credential == nil {
		return ""
	}
	issuedAt, _ := jsval.Get(credential, "issuedAt")
	expiresAt, _ := jsval.Get(credential, "expiresAt")
	if !jsjson.Truthy(issuedAt) || !jsjson.Truthy(expiresAt) {
		return ""
	}
	issued, ok1 := jsval.DateParse(jsjson.String(issuedAt))
	expires, ok2 := jsval.DateParse(jsjson.String(expiresAt))
	if !ok1 || !ok2 || expires <= issued {
		return ""
	}
	if now >= expires {
		return "expired"
	}
	if expires-now < (expires-issued)*warnLifetimeFraction {
		return "expiring"
	}
	return "ok"
}

// serverStatus is status.ts's serverStatus: the stored metadata as it is,
// with expired and expiring derived.
func serverStatus(server string, credential any, now float64) (jsjson.Object, error) {
	if credential == nil {
		return nil, &clientctx.TypeError{Message: "credentials.json: a stored entry is null, not an object"}
	}
	field := func(name string) any {
		v, _ := jsval.Get(credential, name)
		return v // undefined ?? null and null are both null
	}
	var expired any
	if expiresAt := field("expiresAt"); jsjson.Truthy(expiresAt) {
		at, ok := jsval.DateParse(jsjson.String(expiresAt))
		expired = ok && at <= now
	}
	var expiring any
	if state := ExpiryState(credential, now); state != "" {
		expiring = state == "expiring"
	}
	return jsjson.Object{
		{Key: "server", Value: clientctx.DisplayServer(server)},
		{Key: "name", Value: field("name")},
		{Key: "issuedAt", Value: field("issuedAt")},
		{Key: "expiresAt", Value: field("expiresAt")},
		{Key: "credentialId", Value: field("credentialId")},
		{Key: "expired", Value: expired},
		{Key: "expiring", Value: expiring},
	}, nil
}

// repoStatus is status.ts's repoStatus. The cached tier belongs to the
// locally selected Environment only: a flag or variable selects another,
// whose tier is unknown. The tier is masked as it is read (maskedTier).
func (r *Run) repoStatus(ctx *clientctx.Context, local any) (jsjson.Object, error) {
	tier, tierGiven, err := clientctx.LocalField(local, "selectedTier")
	if err != nil {
		return nil, err
	}
	applies := false
	if tierGiven {
		selected, _, _ := clientctx.LocalField(local, "selectedEnvironment")
		applies = jsval.StrictEqual(selected, ctx.Environment)
	}
	var shownTier, cachedAt any
	if applies {
		if shownTier, err = r.maskedTier(tier); err != nil {
			return nil, err
		}
		cachedAt, _, _ = clientctx.LocalField(local, "tierCachedAt")
	}
	return jsjson.Object{
		{Key: "server", Value: clientctx.DisplayServerValue(ctx.Server)},
		{Key: "organization", Value: ctx.Organization},
		{Key: "project", Value: ctx.Project},
		{Key: "environment", Value: ctx.Environment},
		{Key: "environmentSource", Value: ctx.EnvironmentSource},
		{Key: "repoRoot", Value: ctx.RepoRoot},
		{Key: "tier", Value: shownTier},
		{Key: "tierCachedAt", Value: cachedAt},
		{Key: "serverSource", Value: ctx.ServerSource},
	}, nil
}

// maskedTier is a cached tier as status and context show it: what a
// server answered once, kept by `env use`, possibly by an older CLI that
// stored it as it came. Every credential the run knows (VARLATCH_TOKEN,
// the stored ones, Secrets.Mask) and every value it holds is taken out
// before it is shown, so a bearer a server once echoed there never shows,
// offline included; a URL's user name and password are masked where it
// is printed, as before.
func (r *Run) maskedTier(tier any) (any, error) {
	if text, ok := tier.(string); ok {
		return RedactOutput(r.Secrets.Mask(text), r.inFlight...), nil
	}
	return RedactValue(tier, r.inFlight...)
}

// statusCommand is `varlatch status [--json]`: the stored credentials and
// the repository's context, offline (ADR-0032). Its options are read
// leniently, as TypeScript's has() reads them; --environment, -e and
// --server reach the repository's context. --probe goes online for each
// stored credential (probeServer).
func statusCommand(r *Run) error {
	list, err := clientctx.ListCredentials(r.Env)
	if err != nil {
		return err
	}
	servers := []any{}
	for _, e := range list {
		credential := e.Credential
		var probe jsjson.Object
		if hasArg(r.Args, "--probe") {
			if credential == nil {
				return &clientctx.TypeError{Message: "Cannot read properties of null (reading 'token')"}
			}
			// Remote renewal first (ADR-0074 Decision 5): the pending chain
			// end, then one resume pass, which may change the entry.
			if remoterenewal.FilesOf(r.Env, e.Server).Exists() {
				r.beforeContact(e.Server)
			}
			opened, err := clientctx.LoadCredential(e.Server, r.Env)
			var sealed *clientctx.ProtectionError
			switch {
			case errors.As(err, &sealed):
				// Nothing was asked: the credential may well be valid.
				probe = jsjson.Object{{Key: "state", Value: "unreachable"}, {Key: "detail", Value: err.Error()}}
			case err != nil:
				return err
			default:
				if opened == nil {
					opened = credential
				}
				token, tokenOK := jsval.Get(opened, "token")
				probe = r.probeServer(e.Server, token, tokenOK)
				if probe.Value("state") == "invalid" && probe.Value("detail") == "INVALID_CREDENTIAL" {
					r.checkCanAsk(e.Server) // for remoteRenewal below
				}
			}
			// The probe may have backfilled metadata; report the stored
			// state as it is now, not as it was before the probe.
			reloaded, err := clientctx.LoadEntry(e.Server, r.Env)
			if err != nil {
				return err
			}
			if reloaded != nil {
				credential = reloaded
			}
		}
		s, err := serverStatus(e.Server, credential, float64(time.Now().UnixMilli()))
		if err != nil {
			return err
		}
		if probe != nil {
			s = append(s, jsjson.Member{Key: "probe", Value: probe})
		}
		if rr := r.remoteRenewalStatus(e.Server, credential); rr != nil {
			s = append(s, jsjson.Member{Key: "remoteRenewal", Value: rr})
		}
		servers = append(servers, s)
	}
	var repo any
	cwd, err := Cwd()
	if err != nil {
		return err
	}
	if root := clientctx.FindRepoRoot(cwd); root != "" {
		// Inside a repository with incomplete context, the user-level status still prints.
		if ctx, err := r.resolveFromArgs(cwd); err == nil {
			if status, err := r.repoStatus(ctx, clientctx.LoadLocalState(root)); err == nil {
				repo = status
			}
		}
	}
	doc := jsjson.Object{{Key: "version", Value: statusSchemaVersion}, {Key: "servers", Value: servers}, {Key: "repo", Value: repo}}
	// Left out while it is off, as it is for everyone who did not ask for it.
	protection, err := clientctx.ReadProtection(r.Env)
	if err != nil {
		return err
	}
	if hasArg(r.Args, "--json") {
		if protection != nil {
			doc = append(doc, jsjson.Member{Key: "credentialProtection", Value: protectionJSON(protection)})
		}
		return r.printJSON(doc)
	}
	if err := r.println(formatStatusHuman(servers, repo)); err != nil {
		return err
	}
	if note := protectionNote(protection); note != "" {
		return r.warn(note)
	}
	return nil
}

// formatStatusHuman is status.ts's formatStatusHuman, a frozen format
// (ADR-0032 Decision 6): every line escaped, since credential names and the
// cached tier came from servers.
func formatStatusHuman(servers []any, repo any) string {
	var lines []string
	if len(servers) == 0 {
		lines = append(lines, "No stored credentials. Run: varlatch login --server <url>")
	}
	for _, v := range servers {
		s := v.(jsjson.Object)
		var bits []string
		switch {
		case s.Value("expired") == true:
			bits = append(bits, "EXPIRED")
		case jsjson.Truthy(s.Value("expiresAt")):
			at, _ := SafeTime(s.Value("expiresAt"))
			bits = append(bits, "expires "+at)
		default:
			bits = append(bits, "no expiry recorded")
		}
		if name := s.Value("name"); jsjson.Truthy(name) {
			bits = append(bits, shownValue(jsjson.String(name)))
		}
		if p, ok := s.Value("probe").(jsjson.Object); ok {
			bit := "probe: " + jsjson.String(p.Value("state"))
			if detail := p.Value("detail"); jsjson.Truthy(detail) {
				bit += " (" + shownValue(jsjson.String(detail)) + ")"
			}
			bits = append(bits, bit)
		}
		lines = append(lines, s.Value("server").(string)+"  ("+strings.Join(bits, ", ")+")")
	}
	if o, ok := repo.(jsjson.Object); ok {
		tier := ""
		if t := o.Value("tier"); jsjson.Truthy(t) {
			tier = ", tier " + shownValue(jsjson.String(t))
		}
		lines = append(lines,
			"",
			"Repo          "+shownValue(jsjson.String(o.Value("repoRoot"))),
			"Project       "+shownValue(jsjson.String(o.Value("organization")))+"/"+shownValue(jsjson.String(o.Value("project"))),
			"Environment   "+shownValue(jsjson.String(o.Value("environment")))+" ("+jsjson.String(o.Value("environmentSource"))+tier+")",
		)
	}
	for i, line := range lines {
		lines[i] = Printable(line)
	}
	return strings.Join(lines, "\n")
}

// serverUsage is serverCommand.ts's SERVER_USAGE.
const serverUsage = "Usage: varlatch server [--json]          the server commands here use, and the remembered default\n" +
	"       varlatch server use <url>         make <url>, which you are signed in to, the default"

// serverSourceWords is serverCommand.ts's SERVER_SOURCE_WORDS.
var serverSourceWords = map[string]string{
	clientctx.ServerFlag:           "from --server",
	clientctx.ServerEnvVar:         "from VARLATCH_SERVER",
	clientctx.ServerLocalOverride:  "from .varlatch/local.json",
	clientctx.ServerRepository:     "from varlatch.toml",
	clientctx.ServerDefault:        "the default server",
	clientctx.ServerOnlyCredential: "the only server you are signed in to",
}

// strictOptions is main.ts's strictOptions: the command line parsed
// strictly, or exit 64 naming the problem, then the usage.
func strictOptions(command string, args []string, spec OptionSpec, usage string) (*ParsedOptions, error) {
	parsed, err := ParseOptions(args, spec)
	if err != nil {
		var o *OptionsError
		if errors.As(err, &o) {
			hint := ""
			if o.Rejected == "unknown" {
				hint = optionHint(args[o.Index], spec)
			}
			return nil, UsageErrorWithUsage("varlatch "+command+": "+o.Message+hint, "\n"+usage)
		}
		return nil, err
	}
	return parsed, nil
}

// serverCommand is `varlatch server [--json]` and `varlatch server use
// <url> [--json]` (ADR-0058 Decision 1).
func serverCommand(r *Run) error {
	if len(r.Args) > 0 && r.Args[0] == "use" {
		parsed, err := strictOptions("server use", r.Args[1:], OptionSpec{Booleans: []string{"--json"}, Positionals: 1}, serverUsage)
		if err != nil {
			return err
		}
		if len(parsed.Positionals) == 0 {
			return UsageOnly(serverUsage)
		}
		return r.useServer(parsed.Positionals[0], parsed.Has("--json"))
	}
	parsed, err := strictOptions("server", r.Args, OptionSpec{Booleans: []string{"--json"}}, serverUsage)
	if err != nil {
		return err
	}
	return r.showServer(parsed.Has("--json"))
}

// showServer is serverCommand.ts's showServer: what a command here would
// use, the default, and the servers signed in to.
func (r *Run) showServer(asJSON bool) error {
	cwd, err := Cwd()
	if err != nil {
		return err
	}
	resolved, err := clientctx.ResolveServer(cwd, "", r.Env)
	problem := ""
	if err != nil {
		message, ok := clientctx.IsContextError(err)
		if !ok {
			return err
		}
		resolved, problem = nil, message
	}
	remembered, err := clientctx.DefaultServer(r.Env)
	if err != nil {
		return err
	}
	signedIn, err := clientctx.StoredServers(r.Env)
	if err != nil {
		return err
	}
	if asJSON {
		var server, source, def any
		if resolved != nil {
			server, source = clientctx.DisplayServerValue(resolved.Server), resolved.Source
		}
		if remembered != "" {
			def = clientctx.DisplayServer(remembered)
		}
		list := make([]any, len(signedIn))
		for i, s := range signedIn {
			list[i] = clientctx.DisplayServer(s)
		}
		return r.printJSON(jsjson.Object{
			{Key: "version", Value: 1},
			{Key: "server", Value: server},
			{Key: "serverSource", Value: source},
			{Key: "defaultServer", Value: def},
			{Key: "signedIn", Value: list},
		})
	}
	here := "Server here: none"
	if resolved != nil {
		here = "Server here: " + jsjson.String(clientctx.DisplayServerValue(resolved.Server)) + " (" + serverSourceWords[resolved.Source] + ")"
	} else if problem != "" {
		here += " (" + clientctx.MaskUserinfoInText(problem) + ")" // the net; a varlatch.toml parse error quotes no line of a file with an at-sign
	}
	def := "none"
	if remembered != "" {
		def = clientctx.DisplayServer(remembered)
	}
	in := "none"
	if len(signedIn) > 0 {
		in = strings.Join(clientctx.DisplayServers(signedIn), ", ")
	}
	return r.println(here + "\nDefault server: " + def + "\nSigned in to: " + in)
}

// useServer is serverCommand.ts's useServer: only a server with a stored
// credential, matched exactly in the form credentials.json keys on
// (trailing slashes removed, path kept).
func (r *Run) useServer(server string, asJSON bool) error {
	if _, ok := whatwg.ParseURL(server); !ok {
		return UsageError("varlatch server use: not a URL: " + clientctx.DisplayServer(server))
	}
	key := clientctx.StoredServerKey(server)
	signedIn, err := clientctx.StoredServers(r.Env)
	if err != nil {
		return err
	}
	if !slices.Contains(signedIn, key) {
		shown := clientctx.DisplayServer(key)
		list := strings.Join(clientctx.DisplayServers(signedIn), ", ")
		command := "varlatch login --server " + shellWord(shown)
		if shown != key {
			command = "varlatch login --server and its URL" // a command naming what is shown would not work
		}
		message := "varlatch server use: you are not signed in to " + shown + ". Sign in first: " + command
		if len(signedIn) > 0 {
			message += "\nSigned in to: " + list
		}
		return UsageError(message)
	}
	if err := clientctx.SetDefaultServer(key, true, r.Env); err != nil {
		return contextError(err)
	}
	if asJSON {
		return r.printJSON(jsjson.Object{{Key: "version", Value: 1}, {Key: "defaultServer", Value: clientctx.DisplayServer(key)}})
	}
	return r.println("Default server: " + clientctx.DisplayServer(key))
}

// placeholderValue is agentRun.ts's PLACEHOLDER_VALUE.
var placeholderValue = regexp.MustCompile(`^vlch_ph_v1_[0-9a-f]{32}$`)

// placeholderNames is agentRun.ts's placeholderNames: the variables that
// hold Placeholders, names only, sorted.
func placeholderNames(env map[string]string) []string {
	var names []string
	for name, value := range env {
		if placeholderValue.MatchString(value) {
			names = append(names, name)
		}
	}
	slices.SortFunc(names, jsval.CompareUTF16)
	return names
}

// contextCommand is `varlatch context [--json]`: the resolved context, and
// inside an agent-safe run which variables hold Placeholders.
func contextCommand(r *Run) error {
	cwd, err := Cwd()
	if err != nil {
		return err
	}
	ctx, err := r.resolveFromArgs(cwd)
	if err != nil {
		return contextError(err)
	}
	repo, err := r.repoStatus(ctx, clientctx.LoadLocalState(ctx.RepoRoot))
	if err != nil {
		return err
	}
	runID := clientctx.AgentRunOf(r.Env)
	var placeholders []string
	if runID != "" {
		placeholders = placeholderNames(r.Environ())
	}
	if hasArg(r.Args, "--json") {
		doc := append(jsjson.Object{{Key: "version", Value: statusSchemaVersion}}, repo...)
		if runID != "" {
			list := make([]any, len(placeholders))
			for i, p := range placeholders {
				list[i] = p
			}
			doc = append(doc, jsjson.Member{Key: "agentRun", Value: jsjson.Object{{Key: "id", Value: runID}, {Key: "placeholders", Value: list}}})
		}
		return r.printJSON(doc)
	}
	lines := []string{
		"Server        " + jsjson.String(clientctx.DisplayServerValue(ctx.Server)),
		"Organization  " + shownValue(ctx.Organization),
		"Project       " + shownValue(ctx.Project),
		"Environment   " + shownValue(jsjson.String(ctx.Environment)),
		"Source        " + ctx.EnvironmentSource,
	}
	if tier := repo.Value("tier"); jsjson.Truthy(tier) {
		lines = append(lines, "Tier          "+Printable(shownValue(jsjson.String(tier)))+" (cached "+Printable(shownValue(jsjson.String(repo.Value("tierCachedAt"))))+")")
	}
	lines = append(lines, "Repo root     "+shownValue(ctx.RepoRoot))
	if runID != "" {
		shown := strings.Join(placeholders, ", ")
		if shown == "" {
			shown = "none"
		}
		lines = append(lines, "Agent run     "+shownValue(runID)+" (Placeholders: "+shownValue(shown)+")")
	}
	return r.println(strings.Join(lines, "\n"))
}
