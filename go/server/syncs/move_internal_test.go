// SPDX-License-Identifier: AGPL-3.0-or-later

package syncs

import (
	"fmt"
	"testing"

	vsync "github.com/varlatch/varlatch/go/lib/sync"
)

func flagPtr(b bool) *bool { return &b }

func literalRow(key, value string) vsync.MoveRow {
	return vsync.MoveRow{UUID: "u-" + key, Key: key, State: vsync.MoveValue, Value: value,
		Literal: flagPtr(true), Multiline: flagPtr(true), BuildTime: flagPtr(true), Runtime: flagPtr(true), ShownOnce: flagPtr(false)}
}

func defaultRow(key, value string) vsync.MoveRow {
	r := literalRow(key, value)
	r.Literal, r.Multiline = flagPtr(false), flagPtr(false)
	return r
}

func reasons(a adoption) map[string]string {
	out := map[string]string{}
	for _, r := range a.plan.Rows {
		if r.Adopted {
			out[r.Name] = "adopted"
		} else {
			out[r.Name] = r.Reason
		}
	}
	return out
}

func never(string) bool { return false }

// The limits apply to the rows that pass the value rule and the renderer:
// a row that fails them leaves its place to the next one.
func TestTheLimitsCountOnlyRowsThatQualify(t *testing.T) {
	// 101 default-form rows, the first failing the stricter rule a name
	// Coolify resolves must pass: the other 100 fit.
	var rows []vsync.MoveRow
	for i := range 101 {
		v := "plain"
		if i == 0 {
			v = "it's"
		}
		rows = append(rows, defaultRow(fmt.Sprintf("E%03d", i), v))
	}
	a := adopt(vsync.MoveRead{Rows: rows}, "app", never)
	got := reasons(a)
	if got["E000"] != excludedValueRule || len(a.items) != 100 || len(a.plan.Options.PlatformExpands) != 100 {
		t.Fatalf("default form: E000 %q, %d adopted, %d expands", got["E000"], len(a.items), len(a.plan.Options.PlatformExpands))
	}
	for k, r := range got {
		if k != "E000" && r != "adopted" {
			t.Fatalf("%s: %s", k, r)
		}
	}
	// One more qualifying default-form row is over the limit.
	rows = append(rows, defaultRow("E101", "plain"))
	if got := reasons(adopt(vsync.MoveRead{Rows: rows}, "app", never)); got["E101"] != excludedExpandsLimit {
		t.Fatalf("E101: %q", got["E101"])
	}

	// 501 literal rows, the first failing the value rule: 500 fit.
	rows = nil
	for i := range 501 {
		v := "x"
		if i == 0 {
			v = "x "
		}
		rows = append(rows, literalRow(fmt.Sprintf("L%03d", i), v))
	}
	a = adopt(vsync.MoveRead{Rows: rows}, "app", never)
	if got := reasons(a); got["L000"] != excludedValueRule || len(a.items) != maxMoveItems {
		t.Fatalf("literal: L000 %q, %d adopted", got["L000"], len(a.items))
	}
	rows = append(rows, literalRow("L501", "x"))
	if got := reasons(adopt(vsync.MoveRead{Rows: rows}, "app", never)); got["L501"] != excludedMappingLimit {
		t.Fatalf("L501: %q", got["L501"])
	}
}

// The row fingerprint covers the uuid, the key, the value with its state,
// the six flags and the comment, and nothing else changes it.
func TestTheRowFingerprintCoversTheRowExactly(t *testing.T) {
	key := []byte("0123456789abcdef0123456789abcdef")
	base := literalRow("API_KEY", `<&>"x"`)
	comment := "note"
	base.Comment = &comment
	fp := rowFingerprint(key, base)
	if fp != rowFingerprint(key, base) || len(fp) != 64 {
		t.Fatalf("fingerprint %q", fp)
	}
	if rowFingerprint([]byte("another key, 32 bytes long......"), base) == fp {
		t.Fatal("the key does not change it")
	}
	changes := map[string]func(r *vsync.MoveRow){
		"uuid":         func(r *vsync.MoveRow) { r.UUID = "u-other" },
		"key":          func(r *vsync.MoveRow) { r.Key = "API_KEY2" },
		"value":        func(r *vsync.MoveRow) { r.Value = `<&>"y"` },
		"empty":        func(r *vsync.MoveRow) { r.State, r.Value = vsync.MoveEmpty, "" },
		"null":         func(r *vsync.MoveRow) { r.State, r.Value = vsync.MoveNull, "" },
		"withheld":     func(r *vsync.MoveRow) { r.State, r.Value = vsync.MoveWithheld, "" },
		"is_literal":   func(r *vsync.MoveRow) { r.Literal = flagPtr(false) },
		"is_multiline": func(r *vsync.MoveRow) { r.Multiline = nil },
		"is_buildtime": func(r *vsync.MoveRow) { r.BuildTime = flagPtr(false) },
		"is_runtime":   func(r *vsync.MoveRow) { r.Runtime = flagPtr(false) },
		"shown once":   func(r *vsync.MoveRow) { r.ShownOnce = flagPtr(true) },
		"is_preview":   func(r *vsync.MoveRow) { r.Preview = true },
		"comment":      func(r *vsync.MoveRow) { c := "other"; r.Comment = &c },
		"no comment":   func(r *vsync.MoveRow) { r.Comment = nil },
		"key|value":    func(r *vsync.MoveRow) { r.Key, r.Value = "API_KEY<", `&>"x"` },
	}
	seen := map[string]string{fp: "base"}
	for name, change := range changes {
		r := base
		change(&r)
		got := rowFingerprint(key, r)
		if other, dup := seen[got]; dup {
			t.Errorf("%s fingerprints as %s", name, other)
		}
		seen[got] = name
	}
	// An empty value and a withheld one differ from a stored null too.
	empty, null := base, base
	empty.State, empty.Value = vsync.MoveEmpty, ""
	null.State, null.Value = vsync.MoveNull, ""
	if rowFingerprint(key, empty) == rowFingerprint(key, null) {
		t.Error("empty and null fingerprint alike")
	}
}
