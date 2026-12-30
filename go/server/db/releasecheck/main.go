// SPDX-License-Identifier: AGPL-3.0-or-later

// Command releasecheck checks a Go release's rollback-safety declaration
// (go/release/release.json) and writes its manifest (ADR-0059 Decision 8,
// G6; internal docs/design/go-step6.md decision 5). It is run from go/ by
// G6's CI job and the release; it is not shipped.
//
//	releasecheck declaration [--declaration <file>]
//	    the declaration's rules hold, and it matches this build's schema
//	    (db.SchemaVersion, db.CompatibleFrom)
//	releasecheck manifest --version <version> [--declaration <file>]
//	    the same checks, then the release's release.json on standard output
//	releasecheck schema --previous <schema.sql> [--current <schema.sql>] [--declaration <file>] [--json]
//	    the changes from the previous release's schema to this one's (or to
//	    --current), held against the declaration (schemadiff.Judge); then
//	    this build's upgrade steps after the previous release's schema
//	    version, run in turn on its schema: each step's changes held
//	    against the step's own compatibleFrom (schemadiff.JudgeSteps), and
//	    the schema they give is the one checked (schema.sql, or --current)
//	releasecheck previous --tags <file> [--declaration <file>] [--withdrawn <file>]
//	    the declaration's previous release is the last Go release among
//	    the tags in the file (one per line: the v* tags reachable from
//	    HEAD), compared as semantic versions (rc.10 after rc.9, 0.50.0
//	    after its release candidates); none of them when it names none.
//	    Releases after it may be passed over only when release/withdrawn.json
//	    names each one, and it may not be one of them
//	releasecheck withdrawn [--declaration <file>] [--withdrawn <file>]
//	    the withdrawn releases this one passes over, one version per line
//	releasecheck steps
//	    this build's upgrade steps, with the SHA-256 of each one's SQL
//	releasecheck carried --from <release.json> [--steps <file>] [--declaration <file>]
//	    this release keeps what a withdrawn one brought (its checked-in
//	    declaration, and its `releasecheck steps`): its schema steps
//	    unchanged, and no lower securityFloor or minimumLauncher
//
// The declaration defaults to release/release.json, the withdrawn releases
// to release/withdrawn.json. Exit 0 when the checks
// pass, 1 when they fail, 64 on a usage error.
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"

	"golang.org/x/mod/semver"

	"github.com/varlatch/varlatch/go/lib/release"
	"github.com/varlatch/varlatch/go/server/db"
	"github.com/varlatch/varlatch/go/server/db/schemadiff"
)

const (
	exitOK      = 0
	exitFailed  = 1
	exitUsage   = 64
	declDefault = "release/release.json"

	withdrawnDefault = "release/withdrawn.json"
)

func main() { os.Exit(run(os.Args[1:], os.Stdout, os.Stderr)) }

// upgradeSteps are this build's schema upgrade steps (db.Steps); the
// tests replace them.
var upgradeSteps = db.Steps

// goLine is the first Go release's lowest version: tags below it are the
// TypeScript server's (0.22, 0.23), never a Go release's previous.
const goLine = "v0.50.0-0"

// newerReleases are the Go release tags after previous (all of them when
// previous is nil), newest first, compared as semantic versions. A line
// that is not a release tag (v<version>) is ignored.
func newerReleases(tags []string, previous *release.Previous) []string {
	floor := goLine
	if previous != nil {
		floor = "v" + previous.Version
	}
	var newer []string
	for _, t := range tags {
		t = strings.TrimSpace(t)
		if !strings.HasPrefix(t, "v") || !release.IsVersion(strings.TrimPrefix(t, "v")) || !semver.IsValid(t) {
			continue
		}
		if semver.Compare(t, goLine) < 0 {
			continue
		}
		if previous == nil || semver.Compare(t, floor) > 0 {
			newer = append(newer, t)
		}
	}
	slices.SortFunc(newer, func(a, b string) int { return semver.Compare(b, a) })
	return newer
}

func run(args []string, stdout, stderr io.Writer) int {
	usage := func(msg string) int {
		fmt.Fprintf(stderr, "releasecheck: %s\nUsage: releasecheck declaration|manifest|schema|previous|withdrawn|steps|carried [flags] (see the package comment)\n", msg)
		return exitUsage
	}
	if len(args) == 0 {
		return usage("no command")
	}
	fs := flag.NewFlagSet("releasecheck "+args[0], flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	declPath := fs.String("declaration", declDefault, "")
	version := fs.String("version", "", "")
	previous := fs.String("previous", "", "")
	current := fs.String("current", "", "")
	asJSON := fs.Bool("json", false, "")
	tags := fs.String("tags", "", "")
	withdrawnPath := fs.String("withdrawn", withdrawnDefault, "")
	from := fs.String("from", "", "")
	stepsPath := fs.String("steps", "", "")
	if err := fs.Parse(args[1:]); err != nil {
		return usage(err.Error())
	}
	if fs.NArg() > 0 {
		return usage("unexpected argument " + fs.Arg(0))
	}
	// only is whether no flag but the named ones was given.
	only := func(names ...string) bool {
		ok := true
		fs.Visit(func(f *flag.Flag) { ok = ok && slices.Contains(names, f.Name) })
		return ok
	}
	// Usage first: nothing is read for a command that cannot run.
	switch args[0] {
	case "withdrawn":
		if !only("declaration", "withdrawn") {
			return usage("withdrawn takes only --declaration and --withdrawn")
		}
	case "steps":
		if !only() {
			return usage("steps takes no flags")
		}
	case "carried":
		if *from == "" {
			return usage("carried needs --from")
		}
		if !only("from", "steps", "declaration") {
			return usage("carried takes only --from, --steps and --declaration")
		}
	case "declaration":
		if *version != "" || *previous != "" || *current != "" || *asJSON {
			return usage("declaration takes only --declaration")
		}
	case "manifest":
		if *version == "" {
			return usage("manifest needs --version")
		}
		if *previous != "" || *current != "" || *asJSON {
			return usage("manifest takes only --version and --declaration")
		}
	case "previous":
		if *tags == "" {
			return usage("previous needs --tags")
		}
		if *version != "" || *previous != "" || *current != "" || *asJSON {
			return usage("previous takes only --tags, --declaration and --withdrawn")
		}
	case "schema":
		if *previous == "" {
			return usage("schema needs --previous")
		}
		if *version != "" {
			return usage("schema does not take --version")
		}
	default:
		return usage("unknown command " + args[0])
	}
	fail := func(format string, a ...any) int {
		fmt.Fprintf(stderr, "releasecheck %s: "+format+"\n", append([]any{args[0]}, a...)...)
		return exitFailed
	}
	if args[0] == "steps" {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(stepSums()); err != nil {
			return fail("%v", err)
		}
		return exitOK
	}
	raw, err := os.ReadFile(*declPath)
	if err != nil {
		return fail("%v", err)
	}
	decl, err := release.ParseDeclaration(raw)
	if err != nil {
		return fail("%s: %v", *declPath, err)
	}
	matches := func() error {
		if decl.SchemaVersion != db.SchemaVersion || decl.CompatibleFrom != db.CompatibleFrom {
			return fmt.Errorf("%s declares schemaVersion %d and compatibleFrom %d; this varlatchd's schema is %d, compatible from %d",
				*declPath, decl.SchemaVersion, decl.CompatibleFrom, db.SchemaVersion, db.CompatibleFrom)
		}
		return nil
	}

	switch args[0] {
	case "declaration":
		if err := matches(); err != nil {
			return fail("%v", err)
		}
		extra := ""
		if decl.SecurityFloor != nil {
			extra += ", securityFloor " + *decl.SecurityFloor
		}
		if decl.MinimumLauncher != nil {
			extra += ", minimumLauncher " + *decl.MinimumLauncher
		}
		fmt.Fprintf(stdout, "%s holds: schema %d, compatible from %d, rollback-safe %v, previous %s, %s%s\n",
			*declPath, decl.SchemaVersion, decl.CompatibleFrom, decl.RollbackSafe, previousName(decl), windowName(decl), extra)
		return exitOK

	case "manifest":
		if err := matches(); err != nil {
			return fail("%v", err)
		}
		var (
			m   release.Manifest
			err error
		)
		if decl.SecurityFloor != nil || decl.MinimumLauncher != nil {
			m, err = release.NewManifestV3(*version, decl)
		} else {
			m, err = release.NewManifest(*version, decl)
		}
		if err != nil {
			return fail("%v", err)
		}
		b, err := m.Bytes()
		if err != nil {
			return fail("%v", err)
		}
		_, _ = stdout.Write(b)
		return exitOK

	case "previous":
		raw, err := os.ReadFile(*tags)
		if err != nil {
			return fail("%v", err)
		}
		list, err := readWithdrawn(*withdrawnPath)
		if err != nil {
			return fail("%v", err)
		}
		if err := checkPrevious(decl, strings.Split(string(raw), "\n"), list); err != nil {
			return fail("%s's %v", *declPath, err)
		}
		if over := passedOver(list, decl.Previous); len(over) > 0 {
			fmt.Fprintf(stdout, "%s's previous (%s) is the last good Go release; withdrawn since: %s\n", *declPath, previousName(decl), strings.Join(over, ", "))
			return exitOK
		}
		fmt.Fprintf(stdout, "%s's previous (%s) is the last Go release reachable\n", *declPath, previousName(decl))
		return exitOK

	case "withdrawn":
		list, err := readWithdrawn(*withdrawnPath)
		if err != nil {
			return fail("%v", err)
		}
		for _, v := range passedOver(list, decl.Previous) {
			fmt.Fprintln(stdout, v)
		}
		return exitOK

	case "carried":
		if err := matches(); err != nil {
			return fail("%v", err)
		}
		raw, err := os.ReadFile(*from)
		if err != nil {
			return fail("%v", err)
		}
		theirs, err := release.ParseDeclaration(raw)
		if err != nil {
			return fail("%s: %v", *from, err)
		}
		var steps []stepSum
		if *stepsPath != "" {
			b, err := os.ReadFile(*stepsPath)
			if err != nil {
				return fail("%v", err)
			}
			if err := json.Unmarshal(b, &steps); err != nil {
				return fail("%s: %v", *stepsPath, err)
			}
		}
		if problems := notCarried(decl, theirs, steps); len(problems) > 0 {
			for _, p := range problems {
				fmt.Fprintln(stdout, "  PROBLEM: "+p)
			}
			return fail("%d problems: this release does not keep what the withdrawn one brought", len(problems))
		}
		fmt.Fprintf(stdout, "%s keeps what the withdrawn release brought (schema %d)\n", *declPath, theirs.SchemaVersion)
		return exitOK

	case "schema":
		older, err := os.ReadFile(*previous)
		if err != nil {
			return fail("%v", err)
		}
		newer := db.Schema()
		if *current != "" {
			b, err := os.ReadFile(*current)
			if err != nil {
				return fail("%v", err)
			}
			newer = string(b)
		} else if err := matches(); err != nil {
			return fail("%v", err)
		}
		changes, err := schemadiff.Diff(context.Background(), string(older), newer)
		if err != nil {
			return fail("%v", err)
		}
		problems, notes := schemadiff.Judge(changes, decl)
		steps, stepProblems, stepNotes, err := judgeSteps(context.Background(), decl, string(older), newer)
		if err != nil {
			return fail("%v", err)
		}
		problems, notes = append(problems, stepProblems...), append(notes, stepNotes...)
		if *asJSON {
			doc := struct {
				Previous string                   `json:"previous"`
				Changes  []schemadiff.Change      `json:"changes"`
				Steps    []schemadiff.StepChanges `json:"steps"`
				Problems []string                 `json:"problems"`
				Notes    []string                 `json:"notes"`
			}{previousName(decl), nonNil(changes), nonNil(steps), nonNil(problems), nonNil(notes)}
			for i := range doc.Steps {
				doc.Steps[i].Changes = nonNil(doc.Steps[i].Changes)
			}
			enc := json.NewEncoder(stdout)
			enc.SetIndent("", "  ")
			if err := enc.Encode(doc); err != nil {
				return fail("%v", err)
			}
		} else {
			fmt.Fprintf(stdout, "against %s: %d schema changes, rollback-safe %v\n", previousName(decl), len(changes), decl.RollbackSafe)
			for _, n := range notes {
				fmt.Fprintln(stdout, "  note: "+n)
			}
			for _, p := range problems {
				fmt.Fprintln(stdout, "  PROBLEM: "+p)
			}
		}
		if len(problems) > 0 {
			return fail("%d problems: the declaration does not hold", len(problems))
		}
		return exitOK
	}
	return exitUsage // not reached: the switch above took every command
}

// judgeSteps holds this build's upgrade steps after the previous release's
// schema version to their own declarations: each is run in turn on older
// (the previous release's schema), its changes judged against its
// compatibleFrom (schemadiff.JudgeSteps), and the schema the last one
// leaves must be newer's, the schema the declaration was held against;
// otherwise what the upgrade runs is not what was judged. Without a
// previous release there is nothing to start from (Judge says so), and
// steps that do not reach the declaration's schema version are not this
// declaration's (a --current schema of another version): a note says they
// are not judged.
func judgeSteps(ctx context.Context, d release.Declaration, older, newer string) ([]schemadiff.StepChanges, []string, []string, error) {
	if d.Previous == nil {
		return nil, nil, nil, nil
	}
	all := upgradeSteps()
	if reached := int64(len(all)) + 1; reached != d.SchemaVersion {
		return nil, nil, []string{fmt.Sprintf("this build's upgrade steps reach schema %d, not the declaration's %d: they are not judged", reached, d.SchemaVersion)}, nil
	}
	from := d.Previous.SchemaVersion // between 1 and SchemaVersion (release.ParseDeclaration)
	var steps []schemadiff.Step
	for _, st := range all[from-1:] {
		steps = append(steps, schemadiff.Step{To: st.To, CompatibleFrom: st.CompatibleFrom, SQL: st.SQL})
	}
	judged, rest, err := schemadiff.DiffSteps(ctx, older, steps, newer)
	if err != nil {
		return nil, nil, nil, err
	}
	problems, notes := schemadiff.JudgeSteps(judged)
	for _, c := range rest {
		problems = append(problems, fmt.Sprintf("the upgrade steps from schema %d do not give the schema checked here (a step is missing, or does other than the schema shows): %s", from, c))
	}
	return judged, problems, notes, nil
}

// windowName is what the declaration says of a migration's rollback window
// (go-step7.md decision 17).
func windowName(d release.Declaration) string {
	if d.EndsRollbackWindow {
		return "ends the rollback window"
	}
	return "reversible to " + *d.ReversibleTo
}

func previousName(d release.Declaration) string {
	if d.Previous == nil {
		return "no previous release"
	}
	return fmt.Sprintf("%s (schema %d)", d.Previous.Version, d.Previous.SchemaVersion)
}

func nonNil[T any](s []T) []T {
	if s == nil {
		return []T{}
	}
	return s
}
