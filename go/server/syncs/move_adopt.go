// SPDX-License-Identifier: AGPL-3.0-or-later

package syncs

import (
	"regexp"
	"slices"
	"strings"
	"unicode/utf8"

	vsync "github.com/varlatch/varlatch/go/lib/sync"
	"github.com/varlatch/varlatch/go/server/values"
)

// What moving an app in adopts (the adoption rules). A production row is
// adopted only when the Target the move creates would never have a reason
// to write it: evaluated with the code that Target runs (the adapter's
// value rule and stored-form rule, the Target's renderer). Every other row
// stays in Coolify, with its reason.

// The reasons a row is excluded: an outward enum, never a value or text
// from Coolify.
const (
	excludedInvalidName    = "invalid-name"
	excludedCoolifyOwned   = "coolify-owned"
	excludedContractPlain  = "contract-plain"
	excludedOtherForm      = "other-form"
	excludedValueRule      = "value-rule"
	excludedInvalidValue   = "invalid-value"
	excludedRenderMismatch = "render-mismatch"
	excludedExpandsLimit   = "expands-limit"
	excludedMappingLimit   = "mapping-limit"
)

// maxMoveExpands is the most names a move leaves for Coolify to resolve
// (the adapter's platformExpands bound); maxMoveItems the most an explicit
// mapping holds.
const (
	maxMoveExpands = 100
	maxMoveItems   = 500
)

// shownKey is a key the projection names: one that could be a variable's
// name at all, at most as long as a Contract item's name (256). Any other
// key is counted, never shown, and never adopted: a row the plan cannot
// name is excluded before any other rule.
var shownKey = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]{0,255}$`)

// planRow is one production row in the plan's projection.
type planRow struct {
	// Name is the row's key, "" when it is not one the projection shows.
	Name string `json:"name"`
	// Observed is what Coolify gave (vsync.MoveRowState).
	Observed string `json:"observed"`
	// Adopted, or excluded with Reason.
	Adopted bool   `json:"adopted"`
	Reason  string `json:"reason,omitempty"`
	// Form ("literal" or "default") and Exposure ("both", "runtime-only",
	// "build-only") of an adopted row.
	Form     string `json:"form,omitempty"`
	Exposure string `json:"exposure,omitempty"`
}

// planOptions are the destination options the move's Target gets.
type planOptions struct {
	PlatformExpands []string `json:"platformExpands"`
	RuntimeOnly     []string `json:"runtimeOnly"`
	BuildOnly       []string `json:"buildOnly"`
}

// movePlan is the plan's projection, stored with the move (sync_moves.plan):
// names, states, reasons and options, never a value.
type movePlan struct {
	Rows        []planRow   `json:"rows"`
	PreviewRows int         `json:"previewRows"`
	Options     planOptions `json:"options"`
}

// adoptedItem is one adopted row: the value as Varlatch stores it (escaped
// so the Target's renderer gives back Coolify's bytes) and the row it came
// from.
type adoptedItem struct {
	name, stored string
	row          vsync.MoveRow
}

// adoption is what the rules give for one read.
type adoption struct {
	plan        movePlan
	items       []adoptedItem
	destination vsync.Fields
}

// escapeReferences is the import's escaping: ${ becomes $${, so a
// value is stored as a literal and Varlatch's reference expansion gives
// back the bytes Coolify holds.
func escapeReferences(value string) string { return strings.ReplaceAll(value, "${", "$${") }

// adopt applies the rules to a read's rows for an application. plain says
// whether the Project's active Contract names an item non-sensitive.
func adopt(read vsync.MoveRead, applicationUUID string, plain func(string) bool) adoption {
	var out adoption
	type candidate struct {
		idx     int
		expands bool
	}
	var candidates []candidate
	for _, r := range read.Rows {
		if r.Preview {
			out.plan.PreviewRows++
			continue
		}
		row := planRow{Observed: string(r.State)}
		if shownKey.MatchString(r.Key) {
			row.Name = r.Key
		}
		out.plan.Rows = append(out.plan.Rows, row)
		i := len(out.plan.Rows) - 1
		exclude := func(reason string) { out.plan.Rows[i].Reason = reason }
		switch {
		case row.Name == "" || values.CheckItemName(r.Key) != nil || vsync.CoolifyAdapter.ValidateName(r.Key, nil) != "":
			exclude(excludedInvalidName)
		case vsync.CoolifyOwnsName(r.Key) || strings.HasPrefix(r.Key, "SERVICE_") || strings.HasPrefix(r.Key, "COOLIFY_"):
			exclude(excludedCoolifyOwned)
		case r.State != vsync.MoveValue:
			exclude(string(r.State))
		case plain(r.Key):
			exclude(excludedContractPlain)
		case !utf8.ValidString(r.Value) || len(r.Value) > values.MaxExpandedBytes:
			exclude(excludedInvalidValue)
		default:
			expands, ok := rowForm(r)
			if !ok {
				exclude(excludedOtherForm)
				continue
			}
			candidates = append(candidates, candidate{idx: i, expands: expands})
		}
	}

	rowOf := map[int]vsync.MoveRow{}
	{
		k := 0
		for _, r := range read.Rows {
			if !r.Preview {
				rowOf[k] = r
				k++
			}
		}
	}
	slices.SortStableFunc(candidates, func(a, b candidate) int { return strings.Compare(rowOf[a.idx].Key, rowOf[b.idx].Key) })
	destination := func(cs []candidate) vsync.Fields {
		f := vsync.Fields{{Key: "applicationUuid", Value: applicationUUID}}
		var expands []string
		for _, c := range cs {
			if c.expands {
				expands = append(expands, rowOf[c.idx].Key)
			}
		}
		if len(expands) > 0 {
			slices.Sort(expands)
			f = append(f, vsync.Field{Key: "platformExpands", Value: strings.Join(expands, ",")})
		}
		return f
	}
	// verify runs the value rule and the renderer over a set, against the
	// destination that set gives, and marks and drops the rows that fail.
	verify := func(cs []candidate) (kept []candidate, dropped bool) {
		dest := destination(cs)
		stored := map[string]string{}
		for _, c := range cs {
			r := rowOf[c.idx]
			stored[r.Key] = escapeReferences(r.Value)
		}
		for _, c := range cs {
			r := rowOf[c.idx]
			if vsync.CoolifyAdapter.(vsync.ValueChecker).ValueProblem(dest, r.Key, r.Value, nil) != "" {
				out.plan.Rows[c.idx].Reason = excludedValueRule
				dropped = true
				continue
			}
			rendered, err := values.ExpandForSync(stored[r.Key], func(n string) (string, bool) {
				v, ok := stored[n]
				return v, ok
			})
			if err != nil || rendered != r.Value {
				out.plan.Rows[c.idx].Reason = excludedRenderMismatch
				dropped = true
				continue
			}
			kept = append(kept, c)
		}
		return kept, dropped
	}
	// The value rule and the renderer first, over every candidate; then the
	// limits (at most maxMoveExpands names left for Coolify to resolve, at
	// most maxMoveItems in all, in name order) on what survives, the set
	// they pick verified again against its own destination. A row that
	// fails then leaves room for the next candidate: repeat until the
	// picked set verifies whole. Rows only ever leave, so it ends.
	survivors, _ := verify(candidates)
	var kept []candidate
	for {
		var overflow []candidate
		kept = kept[:0]
		expandsCount := 0
		for _, c := range survivors {
			switch {
			case c.expands && expandsCount >= maxMoveExpands:
				out.plan.Rows[c.idx].Reason = excludedExpandsLimit
				overflow = append(overflow, c)
			case len(kept) >= maxMoveItems:
				out.plan.Rows[c.idx].Reason = excludedMappingLimit
				overflow = append(overflow, c)
			default:
				out.plan.Rows[c.idx].Reason = ""
				if c.expands {
					expandsCount++
				}
				kept = append(kept, c)
			}
		}
		verified, dropped := verify(kept)
		if !dropped {
			out.destination = destination(kept)
			break
		}
		// Drop the failed rows from the survivors, keep the overflow for
		// the next pick.
		failed := map[int]bool{}
		for _, c := range kept {
			failed[c.idx] = true
		}
		for _, c := range verified {
			failed[c.idx] = false
		}
		next := survivors[:0:0]
		for _, c := range survivors {
			if !failed[c.idx] {
				next = append(next, c)
			}
		}
		survivors = next
	}

	for _, c := range kept {
		r := rowOf[c.idx]
		row := &out.plan.Rows[c.idx]
		row.Adopted, row.Form, row.Exposure = true, "literal", "both"
		if c.expands {
			row.Form = "default"
			out.plan.Options.PlatformExpands = append(out.plan.Options.PlatformExpands, r.Key)
		}
		switch {
		case *r.Runtime && !*r.BuildTime:
			row.Exposure = "runtime-only"
			out.plan.Options.RuntimeOnly = append(out.plan.Options.RuntimeOnly, r.Key)
		case *r.BuildTime && !*r.Runtime:
			row.Exposure = "build-only"
			out.plan.Options.BuildOnly = append(out.plan.Options.BuildOnly, r.Key)
		}
		out.items = append(out.items, adoptedItem{name: r.Key, stored: escapeReferences(r.Value), row: r})
	}
	slices.SortStableFunc(out.plan.Rows, func(a, b planRow) int { return strings.Compare(a.Name, b.Name) })
	for _, l := range []*[]string{&out.plan.Options.PlatformExpands, &out.plan.Options.RuntimeOnly, &out.plan.Options.BuildOnly} {
		if *l == nil {
			*l = []string{}
		}
	}
	return out
}

// rowForm is a row's stored form as the Target would judge it: literal
// and multiline (Varlatch's own form), or neither (Coolify's default form,
// adopted by listing the name in platformExpands). It must report every
// flag the forms need, be build-time or runtime or both, and not be stored
// otherwise by the adapter's own rule.
func rowForm(r vsync.MoveRow) (expands, ok bool) {
	if r.Literal == nil || r.Multiline == nil || r.BuildTime == nil || r.Runtime == nil {
		return false, false
	}
	if !*r.BuildTime && !*r.Runtime {
		return false, false
	}
	switch {
	case *r.Literal && *r.Multiline:
		expands = false
	case !*r.Literal && !*r.Multiline:
		expands = true
	default:
		return false, false
	}
	if r.StoredOtherwise(expands) {
		return false, false
	}
	return expands, true
}

// adoptedNames are the plan's adopted names, in name order.
func (p movePlan) adoptedNames() []string {
	var names []string
	for _, r := range p.Rows {
		if r.Adopted {
			names = append(names, r.Name)
		}
	}
	return names
}
