// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"errors"
	"maps"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/varlatch/varlatch/go/cmd/varlatch/internal/apiclient"
	"github.com/varlatch/varlatch/go/cmd/varlatch/internal/clientctx"
	"github.com/varlatch/varlatch/go/cmd/varlatch/internal/jsval"
	"github.com/varlatch/varlatch/go/lib/jsjson"
	vsync "github.com/varlatch/varlatch/go/lib/sync"
)

// `varlatch integrations`: the Sync Targets of this project from the
// terminal (ADR-0031, amendment 2026-12-23). A Go-only command
// (goOnlyCommands). It lists them, revokes one, and changes which items an
// "All items" integration leaves out; every change is the server's, with
// its authorization, disclosure gate and audit event.
//
// Creating an integration and changing where one points are not here on
// purpose: whoever aims an integration at a repository or application they
// control receives every Secret of the environment, and no confirmation
// option guards against that. The refusals of assisted mode below are
// accident prevention, like every other one: the server never sees them.

const integrationsUsage = `Usage:
  varlatch integrations list [-e <env>] [--server <url>] [--json]
               (what pushes this project's values to GitHub Actions, Coolify and Convex, in every environment or the
                one named: destination, status, last push, the names it pushes and its exclusions; never a value)
  varlatch integrations revoke <id> [--confirm <id>] [-e <env>] [--server <url>]
               (stops the integration for good; what it pushed stays on the platform. In assisted mode only with
                --confirm <id>, the human's decision)
  varlatch integrations exclude <id> <NAME|PREFIX*>... [--confirm <NAME|PREFIX*>]... [-e <env>] [--server <url>]
               (an "All items" integration stops pushing these; the platform keeps its copy, unless the integration
                removes names that leave. varlatch sync check reports them as excluded, not as drift. In assisted
                mode only with --confirm for each one)
  varlatch integrations include <id> <NAME|PREFIX*>... [--confirm <NAME>]... [-e <env>] [--server <url>]
               (takes exclusions away: the items are sent to the platform again. In assisted mode only with --confirm
                for each item that is sent, each approved by the human, also for a PREFIX*)
                                                       # to create an integration, or change where one points, use the
                                                       # dashboard: the CLI has no command for it, on purpose`

var (
	integrationID    = regexp.MustCompile(`^[A-Za-z0-9_-]{1,100}$`)
	exclusionPattern = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*\*?$`)
)

// maxIntegrationNames bounds one command's names (the server's own limit on
// an integration's exclusions).
const maxIntegrationNames = 200

func integrationsGroup(r *Run) error {
	if len(r.Args) == 0 {
		return UsageOnly(integrationsUsage)
	}
	sub, args := r.Args[0], r.Args[1:]
	switch sub {
	case "list":
		return r.integrationsList(args)
	case "revoke":
		return r.integrationsRevoke(args)
	case "exclude":
		return r.integrationsExclude(args)
	case "include":
		return r.integrationsInclude(args)
	}
	return UsageErrorWithUsage("varlatch integrations: unknown subcommand "+shownArgument(sub), "\n"+integrationsUsage)
}

// ---------------------------------------------------------------------------
// The project's integrations.

// integrationScope is where a command looks: the project of the current
// repository, and its environments or the one -e names.
type integrationScope struct {
	r            *Run
	api          *apiclient.Client
	ctx          *clientctx.Context
	where        []string // the -e and --server given, for suggested commands
	org, project string
	environment  string
	only         bool // -e was given
	// denied are the environments this identity may not read the
	// integrations of.
	denied []string
}

func (r *Run) integrationScope(parsed *ParsedOptions) (*integrationScope, error) {
	s := &integrationScope{r: r}
	if s.environment, s.only = parsed.Value("--environment"); s.only {
		s.where = append(s.where, "--environment", s.environment)
	}
	if server, ok := parsed.Value("--server"); ok {
		s.where = append(s.where, "--server", server)
	}
	cwd, err := Cwd()
	if err != nil {
		return nil, err
	}
	if s.ctx, err = r.resolveArgs(cwd, s.where); err != nil {
		return nil, contextError(err)
	}
	s.org, s.project = s.ctx.Organization, s.ctx.Project
	s.api, err = r.client(s.ctx).get()
	return s, err
}

// integration is one Sync Target, with the environment it pushes.
type integration struct {
	environment string
	target      any
}

func textField(x any, key string) string {
	v, _ := syncGet(x, key)
	s, _ := v.(string)
	return s
}

func (i integration) id() string { return textField(i.target, "id") }

// notReadable is whether err says this identity may not read what it asked
// for, or that it is not there: a server hides which. Every other failure
// (not signed in, a frozen organization, a sign-in without a passkey) is
// the command's.
func notReadable(err error) bool {
	var a *apiclient.APIError
	if !errors.As(err, &a) {
		return false
	}
	code, _ := a.Code.(string)
	return code == "PERMISSION_DENIED" || code == "RESOURCE_NOT_FOUND"
}

// integrations are the scope's, by environment. An environment this
// identity may not read is noted in s.denied; when it is the only one, or
// every one is, that refusal is the command's.
func (s *integrationScope) integrations() ([]integration, error) {
	names := []string{s.environment}
	if !s.only {
		answer, err := s.api.ListEnvironments(bg, s.org, s.project)
		if err != nil {
			return nil, err
		}
		list, err := pageItems(answer, "envs", "map")
		if err != nil {
			return nil, err
		}
		names = nil
		for _, e := range list {
			if name := textField(e, "name"); name != "" {
				names = append(names, name)
			}
		}
	}
	var out []integration
	var first error
	for _, name := range names {
		answer, err := s.api.ListSyncTargets(bg, s.org, s.project, name)
		if err != nil {
			if !notReadable(err) || s.only {
				return nil, err
			}
			if first == nil {
				first = err
			}
			s.denied = append(s.denied, name)
			continue
		}
		list, err := pageItems(answer, "targets", "map")
		if err != nil {
			return nil, err
		}
		for _, t := range list {
			out = append(out, integration{environment: name, target: t})
		}
	}
	if first != nil && len(s.denied) == len(names) {
		return nil, first
	}
	return out, nil
}

// find is the integration with this id in the scope.
func (s *integrationScope) find(command, id string) (integration, error) {
	list, err := s.integrations()
	if err != nil {
		return integration{}, err
	}
	for _, i := range list {
		if i.id() == id {
			return i, nil
		}
	}
	where := "project " + s.project
	if s.only {
		where = s.environment + " of " + where
	}
	message := "varlatch integrations " + command + ": no integration " + id + " in " + where + "."
	if len(s.denied) > 0 {
		message += " You may not read the integrations of " + strings.Join(s.denied, ", ") + "."
	}
	return integration{}, Fail(message+" varlatch integrations list shows them. Nothing was changed.", ExitFailure)
}

// connections are the organization's platform connections by id; nil when
// this identity may not list them.
func (s *integrationScope) connections() (map[string]any, error) {
	answer, err := s.api.ListPlatformConnections(bg, s.org)
	if notReadable(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	list, err := pageItems(answer, "connections", "map")
	if err != nil {
		return nil, err
	}
	out := map[string]any{}
	for _, c := range list {
		out[textField(c, "id")] = c
	}
	return out, nil
}

// storedItems are the names stored in an environment, each with whether it
// is a Secret; nil when this identity may not list them.
func (s *integrationScope) storedItems(environment string) (map[string]bool, error) {
	effective, err := s.api.EffectiveConfiguration(bg, s.org, s.project, environment, false)
	if notReadable(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	items, err := syncItems(effective, "effective.items", true)
	if err != nil {
		return nil, err
	}
	out := map[string]bool{}
	for _, i := range items {
		sensitive, _ := syncGet(i, "sensitive")
		out[textField(i, "name")] = sensitive != false
	}
	return out, nil
}

// integrationPlatform is the platform of a Target: its Connection's, or,
// when that is not readable, the one its destination's fields say.
func integrationPlatform(target, connection any) string {
	if p := textField(connection, "platform"); p != "" {
		return p
	}
	destination, _ := syncGet(target, "destination")
	switch {
	case textField(destination, "repo") != "":
		return string(vsync.GitHubActions)
	case textField(destination, "applicationUuid") != "", textField(destination, "serviceUuid") != "":
		return string(vsync.Coolify)
	}
	return string(vsync.Convex)
}

// integrationLabel is where a Target pushes, in one line. An account this
// identity may not see is named by its connection's id.
func integrationLabel(target, connection any) string {
	platform, base := integrationPlatform(target, connection), textField(connection, "baseIdentity")
	destination, _ := syncGet(target, "destination")
	var parts []string
	if repo := textField(destination, "repo"); repo != "" {
		if base != "" {
			repo = base + "/" + repo
		}
		parts = append(parts, repo)
		if e := textField(destination, "environment"); e != "" {
			parts = append(parts, "(GitHub environment "+e+")")
		}
	} else {
		if base != "" {
			parts = append(parts, base)
		}
		if app := textField(destination, "applicationUuid"); app != "" {
			parts = append(parts, "application "+app)
		} else if service := textField(destination, "serviceUuid"); service != "" {
			parts = append(parts, "service "+service)
		}
	}
	if connection == nil {
		parts = append(parts, "(account unknown: connection "+textField(target, "connectionId")+")")
	}
	return shownValue(strings.Join(append([]string{platform}, parts...), " "))
}

// exclusionsOf are a Target's exclusions, and whether it pushes all items
// (an explicit list has no exclusions).
func exclusionsOf(target any) (exclude []string, wildcard bool) {
	mapping, _ := syncGet(target, "mapping")
	exclude = []string{}
	if textField(mapping, "kind") != "wildcard" {
		return exclude, false
	}
	for _, e := range listOf(mapping, "exclude") {
		if s, ok := e.(string); ok {
			exclude = append(exclude, s)
		}
	}
	return exclude, true
}

// pushedNames are the destination names a Target pushes now, given the
// stored items: what its mapping selects.
func pushedNames(target any, platform string, stored map[string]bool) []string {
	canonical := func(name string) string { return name }
	if adapter, err := vsync.GetAdapter(platform); err == nil {
		canonical = adapter.CanonicalizeName
	}
	var out []string
	if exclude, wildcard := exclusionsOf(target); wildcard {
		for name := range stored {
			if !excludedBy(exclude, name) {
				out = append(out, canonical(name))
			}
		}
	} else {
		mapping, _ := syncGet(target, "mapping")
		for _, m := range listOf(mapping, "items") {
			name := textField(m, "name")
			sensitive, ok := stored[name]
			if affirmed, _ := syncGet(m, "secretAffirmed"); !ok || sensitive && affirmed != true {
				continue // not stored, or a Secret nobody approved for this list
			}
			if rename := textField(m, "rename"); rename != "" {
				name = rename
			}
			out = append(out, canonical(name))
		}
	}
	slices.SortFunc(out, jsval.CompareUTF16)
	return slices.Compact(out)
}

// integrationName is one destination name of an integration. pushed is nil
// when this identity may not list the stored items.
type integrationName struct {
	name, state, updatedAt string
	pushed                 *bool
}

// integrationNames are the names the dashboard shows (what the integration
// wrote, or tried to), each with whether the integration still pushes it,
// and those it pushes and has not tried yet.
func integrationNames(detail any, platform string, stored map[string]bool) []integrationName {
	held := map[string]bool{}
	for _, n := range listOf(detail, "lastNotes") {
		if textField(n, "code") == "held" {
			held[textField(n, "name")] = true
		}
	}
	var current []string
	if stored != nil {
		current = pushedNames(detail, platform, stored)
	}
	var out []integrationName
	for _, n := range listOf(detail, "names") {
		e := integrationName{name: textField(n, "name"), state: textField(n, "state"), updatedAt: textField(n, "updatedAt")}
		if stored != nil {
			pushed := slices.Contains(current, e.name)
			e.pushed = &pushed
			current = slices.DeleteFunc(current, func(c string) bool { return c == e.name })
		}
		if held[e.name] {
			e.state = "held"
		}
		out = append(out, e)
	}
	for _, name := range current {
		yes, state := true, "pending"
		if held[name] {
			state = "held"
		}
		out = append(out, integrationName{name: name, state: state, pushed: &yes})
	}
	slices.SortStableFunc(out, func(a, b integrationName) int { return jsval.CompareUTF16(a.name, b.name) })
	return out
}

// ---------------------------------------------------------------------------
// The status, in the dashboard's words (apps/web/src/features/sync/status.ts,
// targetStatus).

var (
	outboundRefused  = regexp.MustCompile(`^outbound_refused(?::\s*([a-z_]+))?`)
	redeployFailed   = regexp.MustCompile(`(?s); redeploy failed \((.*?)\)?$`)
	degradedPrefix   = regexp.MustCompile(`(?i)^degraded:\s*`)
	errorClassPrefix = regexp.MustCompile(`^[A-Za-z]*Error:\s*`)
)

func cleanSyncError(text string) string {
	return strings.TrimSpace(errorClassPrefix.ReplaceAllString(degradedPrefix.ReplaceAllString(text, ""), ""))
}

// integrationStatus is a Target's status label and its detail.
func integrationStatus(t any) (label, detail string) {
	result := textField(t, "lastResult")
	failures := 0.0
	if v, _ := syncGet(t, "failureCount"); v != nil {
		failures, _ = v.(float64)
	}
	drained, _ := syncGet(t, "drained")
	needsSync, _ := syncGet(t, "needsSync")
	attempts := jsNum(failures) + " failed attempts"
	if failures == 1 {
		attempts = "1 failed attempt"
	}
	withError := func(detail, err string) string {
		if err == "" {
			return detail
		}
		return detail + ": " + err
	}
	switch textField(t, "state") {
	case "paused":
		if drained == false {
			return "Pausing", "a push is finishing"
		}
		return "Paused", ""
	case "disabled":
		if textField(t, "disabledReason") == "connection-revoked" {
			return "Stopped", "connection revoked"
		}
		return "Stopped", withError("after "+attempts, cleanSyncError(result))
	}
	if strings.Contains(result, "re-affirmation required") {
		return "Needs re-affirmation", "a mapped item became a secret"
	}
	if m := outboundRefused.FindStringSubmatch(result); m != nil {
		reason := outboundRefusalLabels[m[1]]
		if reason == "" {
			reason = "not allowed here"
		}
		return "Destination refused", "waiting for the host operator: " + reason
	}
	if failures > 0 {
		return "Failing", withError(attempts, cleanSyncError(result))
	}
	if m := redeployFailed.FindStringSubmatch(result); m != nil {
		return "Redeploy failed", withError("values pushed", cleanSyncError(m[1]))
	}
	heldCount := 0
	for _, n := range listOf(t, "lastNotes") {
		switch textField(n, "code") {
		case "held":
			heldCount++
		case "held-more":
			more, _ := syncGet(n, "count")
			count, _ := more.(float64)
			heldCount += int(count)
		}
	}
	switch {
	case heldCount == 1:
		return "Values held", "1 name not pushed"
	case heldCount > 1:
		return "Values held", strconv.Itoa(heldCount) + " names not pushed"
	case strings.Contains(result, "; held: "):
		return "Values held", "some names not pushed"
	case drained == false:
		return "Pushing", ""
	case textField(t, "lastAttemptAt") == "":
		return "Waiting for first push", ""
	case needsSync == true:
		return "Syncing", ""
	}
	return "In sync", ""
}

// ---------------------------------------------------------------------------
// integrations list

func (r *Run) integrationsList(args []string) error {
	parsed, err := strictOptions("integrations list", args, OptionSpec{
		Values: []string{"--environment", "--server"}, Booleans: []string{"--json"}, Aliases: []Alias{{"-e", "--environment"}},
	}, integrationsUsage)
	if err != nil {
		return err
	}
	s, err := r.integrationScope(parsed)
	if err != nil {
		return err
	}
	list, err := s.integrations()
	if err != nil {
		return err
	}
	var connections map[string]any
	if len(list) > 0 {
		if connections, err = s.connections(); err != nil {
			return err
		}
	}
	stored := map[string]map[string]bool{}
	docs := []any{}
	var lines []string
	for _, i := range list {
		detail, err := s.api.GetSyncTarget(bg, s.org, s.project, i.environment, i.id())
		if notReadable(err) {
			continue // revoked since it was listed
		}
		if err != nil {
			return err
		}
		if _, read := stored[i.environment]; !read {
			if stored[i.environment], err = s.storedItems(i.environment); err != nil {
				return err
			}
		}
		connection := connections[textField(detail, "connectionId")]
		names := integrationNames(detail, integrationPlatform(detail, connection), stored[i.environment])
		docs = append(docs, r.integrationDocument(s.project, i.environment, detail, connection, names))
		lines = append(lines, r.integrationLines(i.environment, detail, connection, names)...)
	}
	if len(s.denied) > 0 {
		if err := r.warn("varlatch: not listed: you may not read the integrations of " + Printable(strings.Join(s.denied, ", "))); err != nil {
			return err
		}
	}
	if parsed.Has("--json") {
		denied := make([]any, len(s.denied))
		for i, e := range s.denied {
			denied[i] = e
		}
		return r.printDoc(jsjson.Object{{Key: "project", Value: s.project}, {Key: "integrations", Value: docs}, {Key: "notReadable", Value: denied}})
	}
	if len(docs) == 0 {
		where := "project " + s.project
		if s.only {
			where = s.environment
		}
		return r.println("No integrations in " + Printable(where) + ".")
	}
	for _, l := range lines {
		if err := r.println(l); err != nil {
			return err
		}
	}
	return nil
}

func orNil(s string) any {
	if s == "" {
		return nil
	}
	return s
}

// integrationDocument is one integration of `integrations list --json`:
// names and states, never a value.
func (r *Run) integrationDocument(project, environment string, t, connection any, names []integrationName) jsjson.Object {
	label, detail := integrationStatus(t)
	exclude, wildcard := exclusionsOf(t)
	excluded := make([]any, len(exclude))
	for i, e := range exclude {
		excluded[i] = e
	}
	items := "listed"
	if wildcard {
		items = "all"
	}
	list := make([]any, len(names))
	for i, n := range names {
		var pushed any
		if n.pushed != nil {
			pushed = *n.pushed
		}
		list[i] = jsjson.Object{{Key: "name", Value: n.name}, {Key: "state", Value: n.state}, {Key: "pushed", Value: pushed}, {Key: "updatedAt", Value: orNil(n.updatedAt)}}
	}
	destination, _ := syncGet(t, "destination")
	removes, _ := syncGet(t, "removeOrphans")
	redeploys, _ := syncGet(t, "redeploy")
	return jsjson.Object{
		{Key: "id", Value: textField(t, "id")}, {Key: "project", Value: project}, {Key: "environment", Value: environment},
		{Key: "platform", Value: integrationPlatform(t, connection)}, {Key: "base", Value: orNil(textField(connection, "baseIdentity"))},
		{Key: "connection", Value: orNil(textField(connection, "name"))}, {Key: "destination", Value: destination},
		{Key: "target", Value: integrationLabel(t, connection)},
		{Key: "status", Value: label}, {Key: "statusDetail", Value: orNil(r.Secrets.Mask(detail))}, {Key: "state", Value: textField(t, "state")},
		{Key: "lastPushAt", Value: orNil(textField(t, "lastAttemptAt"))},
		{Key: "items", Value: items}, {Key: "exclusions", Value: excluded},
		{Key: "removesNamesThatLeave", Value: removes == true}, {Key: "redeploysAfterChanges", Value: redeploys == true},
		{Key: "names", Value: list},
	}
}

func (r *Run) integrationLines(environment string, t, connection any, names []integrationName) []string {
	label, detail := integrationStatus(t)
	if detail != "" {
		label += " (" + r.Secrets.Mask(detail) + ")"
	}
	last := "never"
	if at := textField(t, "lastAttemptAt"); at != "" {
		last = templateTime(at)
	}
	pushes := "a list of items"
	if exclude, wildcard := exclusionsOf(t); wildcard {
		pushes = "all items"
		if len(exclude) > 0 {
			pushes += " except " + strings.Join(exclude, ", ")
		}
	}
	if removes, _ := syncGet(t, "removeOrphans"); removes == true {
		pushes += "; removes names that leave"
	}
	groups := map[string][]string{}
	add := func(group, name string) { groups[group] = append(groups[group], name) }
	for _, n := range names {
		switch {
		case n.state == "tombstone":
			add("removed from the platform", n.name)
		case n.pushed != nil && !*n.pushed:
			add("no longer pushed, may still be on the platform", n.name)
		case strings.HasPrefix(n.state, "failed"):
			add("failed", n.name)
		case n.state == "held":
			add("held, not pushed", n.name)
		case n.state == "written":
			add("pushed", n.name)
		default:
			add("waiting", n.name)
		}
	}
	out := []string{
		textField(t, "id") + "  " + integrationLabel(t, connection),
		"  environment: " + environment,
		"  status: " + label,
		"  last push: " + last,
		"  pushes: " + pushes,
	}
	for _, group := range []string{"pushed", "waiting", "failed", "held, not pushed", "no longer pushed, may still be on the platform", "removed from the platform"} {
		if list := groups[group]; len(list) > 0 {
			out = append(out, "  "+group+" ("+strconv.Itoa(len(list))+"): "+strings.Join(list, ", "))
		}
	}
	return printableAll(out)
}

// ---------------------------------------------------------------------------
// integrations revoke

// integrationArgument is the command's <id>.
func integrationArgument(command, id string) error {
	if !integrationID.MatchString(id) {
		return UsageErrorWithUsage("varlatch integrations "+command+": "+shownArgument(id)+" is not an integration's id (varlatch integrations list shows them)", "\n"+integrationsUsage)
	}
	return nil
}

func (r *Run) integrationsRevoke(args []string) error {
	parsed, err := strictOptions("integrations revoke", args, OptionSpec{
		Values: []string{"--confirm", "--environment", "--server"}, Positionals: 1, Aliases: []Alias{{"-e", "--environment"}},
	}, integrationsUsage)
	if err != nil {
		return err
	}
	if len(parsed.Positionals) < 1 {
		return UsageOnly(integrationsUsage)
	}
	id := parsed.Positionals[0]
	if err := integrationArgument("revoke", id); err != nil {
		return err
	}
	confirm, confirmed := parsed.Value("--confirm")
	if confirmed && confirm != id {
		return UsageErrorWithUsage("varlatch integrations revoke: --confirm names "+shownArgument(confirm)+", but this command revokes "+id+
			"; approval for one integration never covers another.", "\n"+integrationsUsage)
	}
	s, err := r.integrationScope(parsed)
	if err != nil {
		return err
	}
	i, err := s.find("revoke", id)
	if err != nil {
		return err
	}
	connections, err := s.connections()
	if err != nil {
		return err
	}
	label := Printable(integrationLabel(i.target, connections[textField(i.target, "connectionId")]))
	// Assisted mode: revoking needs the integration named with --confirm.
	// It is looked up first (reads only), so the human approves what it is,
	// not an id. As elsewhere, --confirm records the intent; it does not
	// prove that a human approved it.
	if r.Assisted.On && !confirmed {
		return Fail("varlatch integrations revoke: "+id+" pushes "+i.environment+" to "+label+". Revoking it is the human's decision, for this integration. "+
			"Ask them, and with their approval, add --confirm "+id+". "+
			"Or the human runs, in their own terminal:\n  varlatch integrations revoke "+id+" "+r.contextOptions(s.where, shellWord(i.environment), s.ctx.Server)+"\nNothing was revoked.", ExitConfig)
	}
	if _, err := s.api.RevokeSyncTarget(bg, s.org, s.project, i.environment, id); err != nil {
		return err
	}
	return r.printLinesOf(func() []string {
		return []string{
			"Integration " + id + " revoked: " + Printable(i.environment) + " is no longer pushed to " + label + ".",
			"What it pushed stays on the platform: delete it there if it should go. To push again, add the integration again in the dashboard.",
		}
	})
}

// ---------------------------------------------------------------------------
// integrations exclude and include

// exclusionArguments parses `exclude` and `include`: the id, the names
// (each once), and what --confirm names.
func (r *Run) exclusionArguments(command string, args []string) (parsed *ParsedOptions, id string, names, confirmed []string, err error) {
	parsed, err = strictOptions("integrations "+command, args, OptionSpec{
		Values: []string{"--environment", "--server"}, Lists: []string{"--confirm"}, Positionals: 1 + maxIntegrationNames, Aliases: []Alias{{"-e", "--environment"}},
	}, integrationsUsage)
	if err != nil {
		return
	}
	if len(parsed.Positionals) < 2 {
		err = UsageOnly(integrationsUsage)
		return
	}
	id = parsed.Positionals[0]
	if err = integrationArgument(command, id); err != nil {
		return
	}
	for _, n := range parsed.Positionals[1:] {
		if !exclusionPattern.MatchString(n) {
			err = UsageErrorWithUsage("varlatch integrations "+command+": "+shownArgument(n)+": give an item's exact name, or a prefix ending in * (quoted, so the shell leaves it alone)", "\n"+integrationsUsage)
			return
		}
		if !slices.Contains(names, n) {
			names = append(names, n)
		}
	}
	return parsed, id, names, parsed.Lists["--confirm"], nil
}

// strayConfirm is the usage error of a --confirm that names something this
// command does not change.
func strayConfirm(command string, confirmed, known []string) error {
	for _, c := range confirmed {
		if !slices.Contains(known, c) {
			return UsageErrorWithUsage("varlatch integrations "+command+": --confirm names "+shownArgument(c)+", which this command does not "+command+
				"; approval for one item never covers another.", "\n"+integrationsUsage)
		}
	}
	return nil
}

func without(list, remove []string) []string {
	var out []string
	for _, x := range list {
		if !slices.Contains(remove, x) {
			out = append(out, x)
		}
	}
	return out
}

func confirmOptions(names []string) string {
	words := make([]string, len(names))
	for i, n := range names {
		words[i] = "--confirm " + shellWord(n)
	}
	return strings.Join(words, " ")
}

func shellWords(names []string) string {
	words := make([]string, len(names))
	for i, n := range names {
		words[i] = shellWord(n)
	}
	return strings.Join(words, " ")
}

// findWildcard is find for an integration whose exclusions can change: one
// that pushes all items. Its label comes with it.
func (s *integrationScope) findWildcard(command, id string) (integration, string, []string, error) {
	i, err := s.find(command, id)
	if err != nil {
		return i, "", nil, err
	}
	connections, err := s.connections()
	if err != nil {
		return i, "", nil, err
	}
	label := Printable(integrationLabel(i.target, connections[textField(i.target, "connectionId")]))
	exclude, wildcard := exclusionsOf(i.target)
	if !wildcard {
		return i, label, nil, Fail("varlatch integrations "+command+": "+id+" ("+label+") pushes a list of chosen items, so it has no exclusions: "+
			"only an \"All items\" integration does. Its list is set when it is added in the dashboard. Nothing was changed.", ExitFailure)
	}
	return i, label, exclude, nil
}

// setExclusions sends the new exclusions, at the version they were read at.
func (s *integrationScope) setExclusions(i integration, exclude []string) (any, error) {
	v, _ := syncGet(i.target, "version")
	version, ok := v.(float64)
	if !ok {
		return nil, Fail("varlatch: the server did not say which version of the integration it sent. Nothing was changed.", ExitFailure)
	}
	return s.api.SetSyncTargetExclusions(bg, s.org, s.project, i.environment, i.id(), version, exclude)
}

// stateNote says when a change waits: a paused or stopped integration
// pushes nothing until it is resumed.
func stateNote(target any) []string {
	if state := textField(target, "state"); state == "paused" || state == "disabled" {
		return []string{"The integration is " + map[string]string{"paused": "paused", "disabled": "stopped"}[state] + ": this takes effect when it is resumed."}
	}
	return nil
}

func (r *Run) integrationsExclude(args []string) error {
	parsed, id, names, confirmed, err := r.exclusionArguments("exclude", args)
	if err != nil {
		return err
	}
	if err := strayConfirm("exclude", confirmed, names); err != nil {
		return err
	}
	s, err := r.integrationScope(parsed)
	if err != nil {
		return err
	}
	i, label, current, err := s.findWildcard("exclude", id)
	if err != nil {
		return err
	}
	var added []string
	for _, n := range names {
		if !coveredBy(current, n) {
			added = append(added, n)
		}
	}
	if len(added) == 0 {
		return r.println("Already excluded from " + id + " (" + label + "): " + strings.Join(names, ", ") + ". Nothing was changed.")
	}
	if missing := without(added, confirmed); r.Assisted.On && len(missing) > 0 {
		effect := ""
		if removes, _ := syncGet(i.target, "removeOrphans"); removes == true {
			effect = " and delete what it wrote under them there"
		}
		return Fail("varlatch integrations exclude: "+id+" would stop pushing "+strings.Join(missing, ", ")+" from "+i.environment+" to "+label+effect+
			", which can break a deployment that needs it. That is the human's decision, for each one. Ask them, and with their approval, add "+confirmOptions(missing)+". "+
			"Or the human runs, in their own terminal:\n  varlatch integrations exclude "+id+" "+shellWords(names)+" "+r.contextOptions(s.where, shellWord(i.environment), s.ctx.Server)+"\nNothing was changed.", ExitConfig)
	}
	stored, err := s.storedItems(i.environment)
	if err != nil {
		return err
	}
	updated, err := s.setExclusions(i, append(slices.Clone(current), added...))
	if err != nil {
		return err
	}
	lines := []string{"Excluded from " + id + " (" + label + "): " + strings.Join(added, ", ") + "."}
	if removes, _ := syncGet(updated, "removeOrphans"); removes == true {
		lines = append(lines, "This integration removes names that leave: its next push deletes what it wrote under them from the platform.")
	} else {
		lines = append(lines, "The platform keeps the copy it has, which Varlatch no longer updates: delete it there if it should go.")
	}
	lines = append(lines, stateNote(updated)...)
	if drained, _ := syncGet(updated, "drained"); drained == false {
		lines = append(lines, "A push was already under way and may still write them once: wait for it to end (varlatch integrations list) before you delete anything on the platform.")
	}
	if stored != nil {
		for _, n := range added {
			if !slices.ContainsFunc(slices.Collect(maps.Keys(stored)), func(name string) bool { return excludedBy([]string{n}, name) }) {
				if err := r.warn("varlatch: no item stored in " + Printable(i.environment) + " matches " + n + ": check the spelling. The exclusion applies to one added later."); err != nil {
					return err
				}
			}
		}
	}
	return r.printLinesOf(func() []string { return lines })
}

// coveredBy is whether one of the exclusions covers n, a name or a
// PREFIX*, entirely.
func coveredBy(exclude []string, n string) bool { return coveringEntry(exclude, n) != "" }

func coveringEntry(exclude []string, n string) string {
	for _, e := range exclude {
		broad, isPrefix := strings.CutSuffix(e, "*")
		if e == n || isPrefix && strings.HasPrefix(strings.TrimSuffix(n, "*"), broad) {
			return e
		}
	}
	return ""
}

func (r *Run) integrationsInclude(args []string) error {
	parsed, id, names, confirmed, err := r.exclusionArguments("include", args)
	if err != nil {
		return err
	}
	s, err := r.integrationScope(parsed)
	if err != nil {
		return err
	}
	i, label, current, err := s.findWildcard("include", id)
	if err != nil {
		return err
	}
	// An exclusion goes when it is named, or lies within a PREFIX* that is.
	next := []string{}
	for _, e := range current {
		if !coveredBy(names, e) {
			next = append(next, e)
		}
	}
	for _, n := range names {
		if e := coveringEntry(next, n); e != "" {
			return Fail("varlatch integrations include: "+n+" is excluded by "+e+", which covers more than that. Include "+shellWord(e)+
				" instead, then exclude what should stay out. Nothing was changed.", ExitFailure)
		}
	}
	if len(next) == len(current) {
		return r.println("Not excluded from " + id + " (" + label + "): " + strings.Join(names, ", ") + ". Nothing was changed.")
	}
	stored, err := s.storedItems(i.environment)
	if err != nil {
		return err
	}
	// What is sent again: every stored item an exclusion kept out until
	// now, and each name given that is not stored yet.
	var sent []string
	for name := range stored {
		if excludedBy(current, name) && !excludedBy(next, name) {
			sent = append(sent, name)
		}
	}
	slices.SortFunc(sent, jsval.CompareUTF16)
	approve := slices.Clone(sent)
	for _, n := range names {
		sends := slices.ContainsFunc(sent, func(name string) bool { return excludedBy([]string{n}, name) })
		if !sends && slices.ContainsFunc(current, func(e string) bool { return coveredBy([]string{n}, e) }) {
			approve = append(approve, n)
		}
	}
	if err := strayConfirm("include", confirmed, append(slices.Clone(approve), names...)); err != nil {
		return err
	}
	if r.Assisted.On {
		if stored == nil && slices.ContainsFunc(names, func(n string) bool { return strings.HasSuffix(n, "*") }) {
			return Fail("varlatch integrations include: you may not list the items of "+i.environment+", so the ones a prefix sends cannot be named for approval. "+
				"Name each item instead. Nothing was changed.", ExitConfig)
		}
		if missing := without(approve, confirmed); len(missing) > 0 {
			return Fail("varlatch integrations include: this sends "+strings.Join(missing, ", ")+" from "+i.environment+" to "+label+
				" again. That is the human's decision, for each item. Ask them, and with their approval for each, add "+confirmOptions(missing)+". "+
				"Or the human runs, in their own terminal:\n  varlatch integrations include "+id+" "+shellWords(names)+" "+r.contextOptions(s.where, shellWord(i.environment), s.ctx.Server)+"\nNothing was changed.", ExitConfig)
		}
	}
	updated, err := s.setExclusions(i, next)
	if err != nil {
		return err
	}
	lines := []string{"No longer excluded from " + id + " (" + label + "): " + strings.Join(without(current, next), ", ") + "."}
	if len(sent) > 0 {
		lines = append(lines, "Its next push sends: "+Printable(strings.Join(sent, ", "))+".")
	}
	lines = append(lines, stateNote(updated)...)
	return r.printLinesOf(func() []string { return lines })
}
