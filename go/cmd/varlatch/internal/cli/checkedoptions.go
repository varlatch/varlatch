// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"slices"
	"strings"

	"github.com/varlatch/varlatch/go/cmd/varlatch/internal/clientctx"
)

// Commands that read their options one by one (flagArg, hasArg) would run
// as if a mistyped option were absent: `validate --enviroment production`
// judged the default environment and called it valid. checkOptions refuses
// what such a command does not take, before it reads or sends anything.
// The other commands parse strictly themselves (strictOptions).

// contextSpec is a command in a repository's context: --environment (or
// -e) and --server, with what else the command takes.
func contextSpec(positionals int, values, booleans []string) OptionSpec {
	return OptionSpec{
		Values:      append([]string{"--environment", "--server"}, values...),
		Booleans:    booleans,
		Positionals: positionals,
		Aliases:     []Alias{{"-e", "--environment"}},
	}
}

var jsonOption = []string{"--json"}

// checkedOptions are the command lines checkOptions checks, by command or
// by command and subcommand.
var checkedOptions = map[string]OptionSpec{
	"status":   contextSpec(0, nil, []string{"--json", "--probe"}),
	"context":  contextSpec(0, nil, jsonOption),
	"validate": contextSpec(0, nil, jsonOption),
	"types":    contextSpec(0, []string{"--out", "--revision"}, []string{"--check"}),
	"logout":   {Values: []string{"--server"}, Booleans: []string{"--all", "--forget-chain"}},
	"invite":   contextSpec(1, []string{"--role"}, nil),

	"env list":   contextSpec(0, nil, jsonOption),
	"env use":    {Positionals: 1}, // the name is the environment; -e would be a second one
	"env-create": contextSpec(1, []string{"--tier", "--parent", "--kind"}, nil),
	"env-delete": contextSpec(1, []string{"--confirm"}, nil),

	"values list":            contextSpec(0, nil, jsonOption),
	"values rotate-complete": contextSpec(1, nil, nil),

	"contract push":     contextSpec(0, []string{"--schema", "--file", "--semantics"}, jsonOption),
	"contract activate": contextSpec(1, nil, nil),
	"contract show":     contextSpec(0, nil, jsonOption), // always JSON

	"org list":       {Values: []string{"--server"}, Booleans: jsonOption},
	"org create":     {Values: []string{"--server"}, Positionals: 2},
	"project create": {Values: []string{"--server", "--org"}, Booleans: []string{"--managed"}, Positionals: 2},
	"project list":   contextSpec(0, nil, jsonOption),
	"project rename": contextSpec(2, nil, nil),

	"identity list":       contextSpec(0, nil, jsonOption),
	"identity rename":     contextSpec(2, nil, nil),
	"identity retire":     contextSpec(1, []string{"--confirm"}, nil),
	"identity reactivate": contextSpec(1, nil, nil),
	"credential list":     contextSpec(1, nil, jsonOption),
	"credential revoke":   contextSpec(2, nil, nil),
	"audit list":          contextSpec(0, nil, jsonOption),
	"audit export":        contextSpec(0, nil, jsonOption), // always NDJSON

	"tailnet require":      contextSpec(0, []string{"--tier", "--tailnet", "--tags", "--nodes", "--users"}, nil),
	"tailnet requirements": contextSpec(0, nil, jsonOption),
	"tailnet remove":       contextSpec(1, nil, nil),

	"sync push": {
		Values:  append([]string{"--environment", "--server"}, "--platform", "--base", "--repo", "--gh-environment", "--app", "--service", "--build-time", "--token-env"),
		Lists:   []string{"--map", "--exclude", "--platform-expands"},
		Aliases: []Alias{{"-e", "--environment"}},
	},
}

// checkOptions refuses (64) an option or argument the command line does not
// take, and puts what it takes in one order: the arguments, then the
// options. Those commands find their arguments by place, so an option before
// one was read as the argument: `invite --role admin bob` invited "--role".
// A command that is not in checkedOptions checks its own.
func (r *Run) checkOptions() error {
	if r.Command == "invite" && mentionsGroups(r.Args) {
		return nil // inviteCommand parses it strictly itself
	}
	if r.Command == "audit" && len(r.Args) > 0 && r.Args[0] == "export" && hasArg(r.Args, "--deleted-org") {
		return nil // auditExportEvents parses it strictly itself
	}
	name := r.Command
	spec, ok := checkedOptions[name]
	first := 0 // where the command's own arguments begin
	if !ok && len(r.Args) > 0 {
		name += " " + r.Args[0]
		spec, ok = checkedOptions[name]
		spec.Positionals++ // the subcommand
		first = 1
	}
	if !ok {
		return nil
	}
	help, _ := commandHelp(r.Command)
	parse := strictOptions
	if r.Command == "values" {
		parse = valueFreeOptions // a stray argument may be a value
	}
	parsed, err := parse(name, r.Args, spec, help)
	if err != nil {
		return err
	}
	ordered := slices.Clone(parsed.Positionals)
	if spec.Positionals > first && len(ordered) == first && len(r.Args) > first {
		// The first argument is always required; the command would take an
		// option for it. With nothing after its name it says so itself.
		return UsageErrorWithUsage("varlatch "+name+": what it acts on is missing; an option is not a name", "\n"+help)
	}
	for _, option := range parsed.ValueOrder {
		ordered = append(ordered, option, parsed.Values[option])
	}
	for _, option := range parsed.ListOrder {
		for _, value := range parsed.Lists[option] {
			ordered = append(ordered, option, value)
		}
	}
	r.Args = append(ordered, parsed.Booleans...)
	return nil
}

// environmentCommands take --environment (or -e), and --env, the spelling
// people and coding agents guess first.
var environmentCommands = []string{
	"status", "context", "validate", "types", "invite", "env", "env-create", "env-delete", "values", "contract", "project",
	"identity", "credential", "audit", "tailnet", "sync", "run", "import", "integrations", "scan",
}

// withEnvironmentAlias is args with --env, before any `--`, written as
// --environment.
func withEnvironmentAlias(command string, args []string) []string {
	if !slices.Contains(environmentCommands, command) {
		return args
	}
	end := slices.Index(args, "--")
	if end < 0 {
		end = len(args)
	}
	if !slices.Contains(args[:end], "--env") {
		return args
	}
	args = slices.Clone(args)
	for i, a := range args[:end] {
		if a == "--env" {
			args[i] = "--environment"
		}
	}
	return args
}

// optionHint is what an unknown option's message adds: the option meant,
// when one is close, or how to write a value attached with "=". "" when
// there is nothing to suggest.
func optionHint(arg string, spec OptionSpec) string {
	known := slices.Concat(spec.Values, spec.Lists, spec.Booleans)
	for _, a := range spec.Aliases {
		known = append(known, a.From)
	}
	if name, _, attached := strings.Cut(arg, "="); attached {
		if name == "--env" && slices.Contains(spec.Values, "--environment") {
			name = "--environment"
		}
		if slices.Contains(spec.Values, name) || slices.Contains(spec.Lists, name) {
			return " (write " + name + " <value>, without \"=\")"
		}
		arg = name
	}
	if near := closest(arg, known); near != "" {
		return " (did you mean " + near + "?)"
	}
	return ""
}

// closest is the one of names a mistyped word most likely meant: the first
// with the fewest edits, at most two and fewer than a third of the word's
// letters; "" when none is that close.
func closest(word string, names []string) string {
	best, fewest := "", min(2, (len(word)-1)/3)+1
	if len(word) > 64 {
		return ""
	}
	for _, n := range names {
		if d := edits(word, n); d < fewest {
			best, fewest = n, d
		}
	}
	return best
}

// edits is how many letters to change, add, leave out or swap with the next
// to turn one word into the other, in bytes.
func edits(a, b string) int {
	rows := make([][]int, len(a)+1)
	for i := range rows {
		rows[i] = make([]int, len(b)+1)
		rows[i][0] = i
	}
	for j := range rows[0] {
		rows[0][j] = j
	}
	for i := 1; i <= len(a); i++ {
		for j := 1; j <= len(b); j++ {
			change := rows[i-1][j-1]
			if a[i-1] != b[j-1] {
				change++
			}
			rows[i][j] = min(change, rows[i-1][j]+1, rows[i][j-1]+1)
			if i > 1 && j > 1 && a[i-1] == b[j-2] && a[i-2] == b[j-1] {
				rows[i][j] = min(rows[i][j], rows[i-2][j-2]+1)
			}
		}
	}
	return rows[len(a)][len(b)]
}

// otherWords are commands people and coding agents guess that the CLI
// spells otherwise.
var otherWords = map[string]string{
	"check": "validate", "config": "context", "delete": "values delete", "environment": "env list", "environments": "env list",
	"envs": "env list", "exec": "run", "get": "values list", "install": "agents install", "list": "values list", "ls": "values list",
	"organization": "org list", "organizations": "org list", "orgs": "org list", "projects": "project list", "pull": "run",
	"rotate": "values rotate", "secret": "values", "secrets": "values", "set": "values set", "signin": "login", "signout": "logout",
	"update": "self-update", "value": "values", "variables": "values", "vars": "values",
}

// WhereCommandsAre ends the message for a word that is no command.
const WhereCommandsAre = "Every command: varlatch --help. One command: varlatch <command> --help."

// unknownWord is the message for a word that is no command: what was meant,
// when that is clear, and where the commands are listed.
func unknownWord(word, before, after string) error {
	shown := shownArgument(word)
	message := before + shown
	if after != "unknown command" {
		message += ": " + after
	}
	if clientctx.HasAtSign(shown) {
		message = "varlatch: " + shown + ": " + after // the explanation follows the URL
	}
	names := CommandNames()
	for name := range goOnlyCommands {
		names = append(names, name)
	}
	slices.Sort(names)
	meant := otherWords[strings.ToLower(word)]
	if meant == "" {
		meant = closest(word, names)
	}
	if meant != "" {
		message += "\nDid you mean: varlatch " + meant
	}
	return UsageErrorWithUsage(message, "\n"+WhereCommandsAre)
}
