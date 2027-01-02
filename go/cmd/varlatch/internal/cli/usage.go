// SPDX-License-Identifier: Apache-2.0

package cli

import (
	_ "embed"
	"regexp"
	"strings"
)

// TypeScriptUsage is the TypeScript CLI's usage text, byte for byte
// apps/cli/src/usage.ts's USAGE. usage.txt is a copy; the framework vectors
// hold the TypeScript text, and TestUsageIsTypeScripts fails when they
// differ.
//
//go:embed usage.txt
var TypeScriptUsage string

// overviewText is what `varlatch --help` and `varlatch` alone print: every command
// in a screenful, and how to read more. The full text is 41 KB, which a coding
// agent pays for each time it asks.
//
//go:embed overview.txt
var overviewText string

// Overview is overview.txt without its last line break, which println adds.
var Overview = strings.TrimSuffix(overviewText, "\n")

// Usage is the CLI's usage text: `varlatch help --all` prints all of it,
// `varlatch <command> --help` the entries for that command, both on stdout with
// status 0 (ADR-0043 Decision 10). It is TypeScriptUsage with the host commands'
// entries a Go installation's (go/README.md, the accepted difference
// host-usage).
var Usage = hostUsage(TypeScriptUsage)

var (
	entryStart = regexp.MustCompile(`^ {2}varlatch (\S+)`)
	entryMore  = regexp.MustCompile(`^ {3,}\S`)
)

// hostUsage is TypeScriptUsage with every entry of a Compose installation's
// host commands taken out, and a Go installation's own in their place:
// `adopt`, which a Go installation has no use for, goes; `migrate`,
// `tailnet repin`, `values --pad`, `browser` and `session` (after `logout`) and
// `integrations` (after `sync`), which only the Go CLI has, come.
func hostUsage(text string) string {
	instead := map[string][]string{
		// In the order they are used on a host.
		"admin":       {setupUsage, moveUsage, doctorUsage, adminUsage},
		"setup":       nil,
		"adopt":       nil,
		"move":        nil,
		"doctor":      nil,
		"invite":      {InviteHelp},
		"member":      {MemberHelp},
		"self-update": {selfUpdateUsage},
		"upgrade":     {upgradeUsage, migrateUsage},
	}
	var out []string
	dropping, command := false, ""
	done := map[string]bool{}
	after := func() {
		switch command {
		case "tailnet":
			out = append(out, tailnetRepinEntry)
		case "values":
			out = append(out, valuesPadEntry)
		case "sync":
			out = append(out, strings.TrimPrefix(integrationsUsage, "Usage:\n"))
		case "logout":
			out = append(out, strings.TrimPrefix(browserUsage, "Usage:\n"), strings.TrimPrefix(sessionUsage, "Usage:\n"))
		}
		command = ""
	}
	for _, line := range strings.Split(text, "\n") {
		m := entryStart.FindStringSubmatch(line)
		switch {
		case m != nil:
			if m[1] != command { // after the command's last entry
				after()
			}
			command = m[1]
			var texts []string
			if texts, dropping = instead[command]; dropping && !done[command] {
				done[command] = true
				for _, t := range texts {
					out = append(out, strings.TrimPrefix(t, "Usage:\n"))
				}
			}
		case !entryMore.MatchString(line):
			after()
			dropping = false
		}
		if !dropping {
			out = append(out, line)
		}
	}
	// The TypeScript title has a dash the Go CLI's text does without.
	out[0] = strings.Replace(out[0], "varlatch \u2014 ", "varlatch: ", 1)
	return strings.Join(out, "\n")
}

// InviteHelp is `invite`'s help: includes the viewer role and
// --group (capability invitations.groups).
const InviteHelp = `Usage:
  varlatch invite <name> [--role member|admin|viewer] [--group <name-or-id>]...
                                                       # a one-time enrollment link; each --group (repeatable) is a group
                                                       # or team, by name or ID, the person joins on accepting`

// MemberHelp is `member`'s help: includes the viewer role (ADR-0068).
const MemberHelp = `Usage:
  varlatch member <list [--json]|remove <member> --confirm <member>|leave --confirm <organization>|role <member> admin|member|viewer>
                                                       # people in the organization; former members are listed too
  varlatch member exposure <member> [--json]           # what a current or former member received, and what is still
                                                       # served; read-only, never a value (--json: NDJSON)`

// tailnetRepinEntry is `tailnet repin`'s entry.
var tailnetRepinEntry = "  " + strings.TrimPrefix(repinUsage, "Usage: ") + `
               (on the installation's host: pins the server to the tailnet its node is on now, after a change it
                refused: a renamed tailnet, or --adopt when the pin is missing. Without --yes it shows what it would
                pin and, on a terminal and without --json, asks)`

// valuesPadEntry is `--pad`'s entry, which only the Go CLI has.
const valuesPadEntry = `  varlatch values <set|rotate> <ITEM> --pad [--stdin|--from-file <path>] [--replace <ITEM>] [-e <env>]
               (a Secret shorter than 8 bytes, stored behind random letters so output masking covers it: the code that
                reads it from its environment takes everything after the first ":"; prompts without showing the value)`

// ValuesHelp is `values`'s help: the TypeScript text and --pad's entry.
func ValuesHelp() string {
	help, _ := CommandHelp("values")
	return help + "\n" + valuesPadEntry
}

// TailnetHelp is `tailnet`'s help: the TypeScript text and repin's entry.
func TailnetHelp() string {
	help, _ := CommandHelp("tailnet")
	return help + "\n" + tailnetRepinEntry
}

// CommandHelp is usage.ts's commandHelp: the usage entries for command,
// each starting at a line `  varlatch <command> ...` and running through
// the more deeply indented lines under it; false when it has none.
func CommandHelp(command string) (string, bool) {
	var entries [][]string
	var current []string
	open := false
	for _, line := range strings.Split(TypeScriptUsage, "\n") {
		if m := entryStart.FindStringSubmatch(line); m != nil {
			open = m[1] == command
			if open {
				current = []string{line}
				entries = append(entries, current)
			}
		} else if open && entryMore.MatchString(line) {
			current = append(current, line)
			entries[len(entries)-1] = current
		} else {
			open = false
		}
	}
	if len(entries) == 0 {
		return "", false
	}
	lines := []string{"Usage:"}
	for _, e := range entries {
		lines = append(lines, e...)
	}
	return strings.Join(lines, "\n"), true
}

// commandHelp is what `varlatch help <command>` and `<command> --help`
// print: CommandHelp, except for `admin`, `doctor`, `move`, `setup` and
// `upgrade`, whose forms are a Go installation's (adminUsage, doctorUsage,
// moveUsage, setupUsage, upgradeUsage; go/README.md, the accepted
// differences admin-usage, doctor-usage, move-usage, setup-usage and
// upgrade-usage), `self-update`, whose forms are the Go CLI's
// (selfUpdateUsage; the accepted difference self-update-usage), and
// `tailnet`, which has `repin` too (the accepted difference tailnet-usage).
func commandHelp(command string) (string, bool) {
	switch command {
	case "admin":
		return adminUsage, true
	case "doctor":
		return doctorUsage, true
	case "setup":
		return setupUsage, true
	case "tailnet":
		return TailnetHelp(), true
	case "values":
		return ValuesHelp(), true
	case "invite":
		return InviteHelp, true
	case "member":
		return MemberHelp, true
	case "move":
		return moveUsage, true
	case "self-update":
		return selfUpdateUsage, true
	case "upgrade":
		return upgradeUsage, true
	case "browser":
		return browserUsage, true
	case "session":
		return sessionUsage, true
	case "integrations":
		return integrationsUsage, true
	}
	return CommandHelp(command)
}
