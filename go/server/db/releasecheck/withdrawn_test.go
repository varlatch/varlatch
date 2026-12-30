// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"encoding/json"
	"fmt"
	"path/filepath"
	"strings"
	"testing"

	"github.com/varlatch/varlatch/go/server/db"
)

// quoted is a JSON string, or null for "".
func quoted(s string) string {
	if s == "" {
		return "null"
	}
	return `"` + s + `"`
}

// sinceDecl is a declaration of this build's schema against previous, whose
// schema version is schema.
func sinceDecl(t *testing.T, previous string, schema int64, floor, launcher string) string {
	t.Helper()
	return declOf(t, db.SchemaVersion, previous, schema, floor, launcher)
}

func declOf(t *testing.T, version int64, previous string, schema int64, floor, launcher string) string {
	t.Helper()
	return writeFile(t, "release.json", fmt.Sprintf(`{"schemaVersion": %d, "compatibleFrom": %d, "rollbackSafe": true, "previous": {"version": "%s", "schemaVersion": %d}, "reversibleTo": null, "endsRollbackWindow": true, "securityFloor": %s, "minimumLauncher": %s}`,
		version, min(version, db.CompatibleFrom), previous, schema, quoted(floor), quoted(launcher)))
}

func TestAWithdrawnReleaseMayBePassedOver(t *testing.T) {
	entry := func(vs ...string) string {
		var out []string
		for _, v := range vs {
			out = append(out, fmt.Sprintf(`{"version": "%s", "reason": "does not start"}`, v))
		}
		return "[" + strings.Join(out, ",") + "]"
	}
	tags := writeFile(t, "tags", "v0.70.0\nv0.71.0-rc.1\nv0.71.0\nv0.71.1\n")
	for _, c := range []struct {
		name, previous, withdrawn string
		over                      string // what `withdrawn` prints
		refused                   string
	}{
		{"the last release", "0.71.1", entry(), "", ""},
		{"not named", "0.70.0", entry(), "", "v0.71.1, v0.71.0, v0.71.0-rc.1 came after it"},
		{"one of them named", "0.70.0", entry("0.71.0", "0.71.1"), "0.71.0\n0.71.1\n", ": v0.71.0-rc.1 came after it"},
		{"all named", "0.70.0", entry("0.71.1", "0.71.0", "0.71.0-rc.1"), "0.71.0-rc.1\n0.71.0\n0.71.1\n", ""},
		{"an earlier one stays named", "0.71.1", entry("0.71.0"), "", ""},
		{"through a withdrawn one", "0.71.1", entry("0.71.1"), "", "is withdrawn"},
	} {
		decl, list := sinceDecl(t, c.previous, db.SchemaVersion, "", ""), writeFile(t, "withdrawn.json", c.withdrawn)
		code, out, errs := runIt(t, "previous", "--tags", tags, "--declaration", decl, "--withdrawn", list)
		if (c.refused == "") != (code == exitOK) || !strings.Contains(errs, c.refused) {
			t.Errorf("%s: %d %q %q", c.name, code, out, errs)
		}
		if code, out, errs := runIt(t, "withdrawn", "--declaration", decl, "--withdrawn", list); code != exitOK || out != c.over {
			t.Errorf("%s: withdrawn: %d %q %q", c.name, code, out, errs)
		}
	}
}

func TestTheWithdrawnFileIsStrict(t *testing.T) {
	if _, err := readWithdrawn(filepath.Join("..", "..", "..", "release", "withdrawn.json")); err != nil {
		t.Errorf("the checked-in file: %v", err)
	}
	for text, want := range map[string]string{
		`[{"version": "v0.71.0", "reason": "x"}]`:                                      "not a release version",
		`[{"version": "0.71.0", "reason": " "}]`:                                       "no reason",
		`[{"version": "0.71.0"}]`:                                                      "no reason",
		`[{"version": "0.71.0", "reason": "x"}, {"version": "0.71.0", "reason": "y"}]`: "twice",
		`[{"version": "0.71.0", "reason": "x", "by": "me"}]`:                           "unknown field",
		`[] []`: "more than one",
		``:      "EOF",
	} {
		if _, err := readWithdrawn(writeFile(t, "withdrawn.json", text)); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v, want %q", text, err, want)
		}
	}
}

// The fix of a withdrawn release keeps what that one brought: installations
// that ran it have its steps, those that skip it need its limits.
func TestTheFixKeepsWhatTheWithdrawnReleaseBrought(t *testing.T) {
	const last = int64(db.SchemaVersion)
	code, out, errs := runIt(t, "steps")
	if code != exitOK {
		t.Fatalf("steps: %d %q", code, errs)
	}
	var steps []stepSum
	if err := json.Unmarshal([]byte(out), &steps); err != nil || int64(len(steps)) != last-1 || len(steps[0].SQLSHA256) != 64 {
		t.Fatalf("steps: %v, %+v", err, steps)
	}
	same := writeFile(t, "steps.json", out)
	steps[len(steps)-1].SQLSHA256 = strings.Repeat("0", 64)
	b, err := json.Marshal(steps)
	if err != nil {
		t.Fatal(err)
	}
	edited := writeFile(t, "steps.json", string(b))
	none := writeFile(t, "steps.json", "[]")

	for _, c := range []struct {
		name            string
		ours, withdrawn string
		steps           string
		refused         string
	}{
		{"the same step", sinceDecl(t, "0.70.0", last-1, "", ""), sinceDecl(t, "0.70.0", last-1, "", ""), same, ""},
		{"an edited step", sinceDecl(t, "0.70.0", last-1, "", ""), sinceDecl(t, "0.70.0", last-1, "", ""), edited, fmt.Sprintf("the step to schema %d is not the one it ran", last)},
		{"an unknown step", sinceDecl(t, "0.70.0", last-1, "", ""), sinceDecl(t, "0.70.0", last-1, "", ""), none, fmt.Sprintf("its step to schema %d is not known", last)},
		{"an edited step, and a previous that hides it", sinceDecl(t, "0.70.0", last, "", ""), sinceDecl(t, "0.70.0", last-1, "", ""), edited, fmt.Sprintf("the step to schema %d is not the one it ran", last)},
		{"no step of its own", sinceDecl(t, "0.70.0", last, "", ""), sinceDecl(t, "0.70.0", last, "", ""), none, ""},
		{"the correction in a new step", sinceDecl(t, "0.70.0", last-2, "", ""), declOf(t, last-1, "0.70.0", last-2, "", ""), same, ""},
		{"a dropped step", sinceDecl(t, "0.70.0", last, "", ""), declOf(t, last+1, "0.70.0", last, "", ""), same, "a database it wrote would be refused"},
		{"its limits kept", sinceDecl(t, "0.70.0", last, "0.71.0", "0.2.0"), sinceDecl(t, "0.70.0", last, "0.70.0", "0.2.0"), none, ""},
		{"a lower floor", sinceDecl(t, "0.70.0", last, "0.69.0", ""), sinceDecl(t, "0.70.0", last, "0.70.0", ""), none, "securityFloor 0.70.0, this one 0.69.0"},
		{"no floor", sinceDecl(t, "0.70.0", last, "", ""), sinceDecl(t, "0.70.0", last, "0.70.0", ""), none, "securityFloor 0.70.0, this one none"},
		{"an older launcher", sinceDecl(t, "0.70.0", last, "", "0.1.0"), sinceDecl(t, "0.70.0", last, "", "0.2.0"), none, "minimumLauncher 0.2.0, this one 0.1.0"},
	} {
		code, out, errs := runIt(t, "carried", "--declaration", c.ours, "--from", c.withdrawn, "--steps", c.steps)
		if (c.refused == "") != (code == exitOK) || !strings.Contains(out, c.refused) {
			t.Errorf("%s: %d %q %q", c.name, code, out, errs)
		}
	}
	for _, args := range [][]string{{"carried"}, {"carried", "--from", "x", "--tags", "y"}, {"steps", "--json"}, {"withdrawn", "--tags", "x"}} {
		if code, _, _ := runIt(t, args...); code != exitUsage {
			t.Errorf("%v: %d", args, code)
		}
	}
}
