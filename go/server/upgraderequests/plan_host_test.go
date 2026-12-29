// SPDX-License-Identifier: AGPL-3.0-or-later

package upgraderequests

import (
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/varlatch/varlatch/go/lib/release"
	"github.com/varlatch/varlatch/go/lib/upgradejournal"
	"github.com/varlatch/varlatch/go/lib/upgraderequest"
)

// TestDecidePlan on a systemd host: which release runs, what root's journal
// and the helper's status say, what last.json and request.json say, and
// whether the step's event was committed.
func TestDecideHostPlan(t *testing.T) {
	made := time.Date(2026, 12, 1, 8, 0, 0, 0, time.UTC)
	sums := strings.Repeat("ab", 32)
	p, err := upgraderequest.NewPlan("upl_"+strings.Repeat("a", 26), "0.51.0",
		[]release.PathStep{{Version: "0.52.0", SumsSHA256: sums}, {Version: "0.53.0", SumsSHA256: sums}, {Version: "0.54.0", SumsSHA256: sums}},
		"idn_"+strings.Repeat("a", 26), false, made)
	if err != nil {
		t.Fatal(err)
	}
	one, two, three := p.Steps[0].RequestID, p.Steps[1].RequestID, p.Steps[2].RequestID
	other := "upr_" + strings.Repeat("z", 26)
	journal := func(id, from, to string, state upgradejournal.State, started time.Duration) *upgradejournal.Journal {
		return &upgradejournal.Journal{ID: id, From: from, To: to, State: state, StartedAt: made.Add(started).Format(time.RFC3339)}
	}
	first := journal("j1", "0.51.0", "0.52.0", upgradejournal.Done, time.Minute)
	last := journal("j3", "0.53.0", "0.54.0", upgradejournal.Done, 20*time.Minute)
	rollback := journal("r1", "0.52.0", "0.51.0", upgradejournal.Done, 10*time.Minute)
	rollback.Kind = upgradejournal.Rollback
	before := journal("j0", "0.50.0", "0.51.0", upgradejournal.Done, -time.Hour)

	none := State{State: "none"}
	// asked is a request the helper has said nothing of; said one it has.
	asked := func(id, state string) State {
		return State{Request: &Last{ID: id, RequestedAt: made.Format(upgraderequest.TimeLayout)}, State: state}
	}
	said := func(id, state, journalID string) State {
		st := asked(id, state)
		st.UpdatedAt, st.JournalID, st.Reason = made.Format(upgraderequest.TimeLayout), journalID, "backup"
		return st
	}

	for name, c := range map[string]struct {
		running string
		j       *upgradejournal.Journal
		st      State
		filed   []string
		after   time.Duration
		do      planDo
		at      int
		how     string
		reason  string
	}{
		// The first step.
		"approved, nothing filed":                       {"0.51.0", nil, none, nil, 0, planFile, 0, "", ""},
		"approved, an older upgrade before it":          {"0.51.0", before, said(other, "done", "j0"), nil, 0, planFile, 0, "", ""},
		"cut off after last.json, just now":             {"0.51.0", before, asked(one, "taken"), nil, time.Minute, planWait, 0, "", ""},
		"cut off after last.json":                       {"0.51.0", before, asked(one, "taken"), nil, 3 * time.Minute, planFile, 0, "", ""},
		"cut off after last.json, long ago":             {"0.51.0", before, asked(one, "interrupted"), nil, 20 * time.Minute, planFile, 0, "", ""},
		"cut off, the plan's life is over":              {"0.51.0", before, asked(one, "interrupted"), nil, 2 * time.Hour, planEnd, 0, "expired", ""},
		"cut off after request.json, before the commit": {"0.51.0", nil, asked(one, "waiting"), nil, 0, planWait, 0, "", ""},
		"filed":                                 {"0.51.0", nil, asked(one, "waiting"), []string{one}, 0, planWait, 0, "", ""},
		"taken, the helper has not said so yet": {"0.51.0", nil, asked(one, "taken"), []string{one}, 0, planWait, 0, "", ""},
		"the helper is on it, its event not committed": {"0.51.0", nil, said(one, "taken", ""), nil, 5 * time.Minute, planWait, 0, "", ""},
		"the helper is on it":                          {"0.51.0", journal("j1", "0.51.0", "0.52.0", upgradejournal.InProgress, time.Minute), said(one, "backing-up", "j1"), []string{one}, 3 * time.Hour, planWait, 0, "", ""},
		"undone":                                       {"0.51.0", journal("j1", "0.51.0", "0.52.0", upgradejournal.Undone, time.Minute), said(one, "undone", "j1"), []string{one}, 0, planEnd, 0, "stopped", "undone"},
		"refused":                                      {"0.51.0", before, said(one, "refused", ""), []string{one}, 0, planEnd, 0, "stopped", "refused"},
		"failed":                                       {"0.51.0", before, said(one, "failed", ""), []string{one}, 0, planEnd, 0, "stopped", "failed"},
		"interrupted":                                  {"0.51.0", before, said(one, "interrupted", ""), []string{one}, 0, planEnd, 0, "stopped", "interrupted"},
		"taken, and never a word":                      {"0.51.0", before, asked(one, "interrupted"), []string{one}, 0, planEnd, 0, "stopped", "interrupted"},
		"cancelled":                                    {"0.51.0", before, asked(one, "cancelled"), []string{one}, 0, planEnd, 0, "cancelled", ""},
		"the helper never took it":                     {"0.51.0", before, asked(one, "expired"), []string{one}, 0, planEnd, 0, "stopped", "no-answer"},
		"filed, its record lost":                       {"0.51.0", before, none, []string{one}, 0, planEnd, 0, "stopped", "changed"},
		"another request waits":                        {"0.51.0", nil, asked(other, "waiting"), nil, 0, planWait, 0, "", ""},
		"expired before the first step":                {"0.51.0", nil, none, nil, 2 * time.Hour, planEnd, 0, "expired", ""},
		"done, but the release before runs":            {"0.51.0", first, said(one, "done", "j1"), []string{one}, 0, planRetry, 0, "stopped", "changed"},
		"an upgrade from the terminal, undone":         {"0.51.0", journal("t1", "0.51.0", "0.52.0", upgradejournal.Undone, time.Minute), none, nil, 0, planEnd, 0, "stopped", "changed"},
		"an upgrade from the terminal, under way":      {"0.51.0", journal("t1", "0.51.0", "0.52.0", upgradejournal.InProgress, time.Minute), none, nil, 0, planEnd, 0, "stopped", "changed"},
		"another release runs":                         {"0.52.1", nil, none, nil, 0, planEnd, 0, "stopped", "changed"},
		// Between two steps.
		"the new release serves, its journal not over":     {"0.52.0", journal("j1", "0.51.0", "0.52.0", upgradejournal.InProgress, time.Minute), said(one, "checking", "j1"), []string{one}, 0, planWait, 0, "", ""},
		"the first is done":                                {"0.52.0", first, said(one, "done", "j1"), []string{one}, 0, planFile, 1, "", ""},
		"the first is done, its event was never committed": {"0.52.0", first, said(one, "done", "j1"), nil, 0, planFile, 1, "", ""},
		"the first is done by the helper's word only":      {"0.52.0", before, said(one, "done", "j1"), []string{one}, 0, planRetry, 0, "stopped", "changed"},
		"another journal than the helper's":                {"0.52.0", journal("t1", "0.51.0", "0.52.0", upgradejournal.Done, time.Minute), said(one, "done", "j1"), []string{one}, 0, planRetry, 0, "stopped", "changed"},
		"an upgrade from the terminal brought it":          {"0.52.0", first, none, nil, 0, planRetry, 0, "stopped", "changed"},
		"the terminal brought it, the step refused":        {"0.52.0", first, said(one, "refused", ""), []string{one}, 0, planRetry, 0, "stopped", "changed"},
		"no journal":                                      {"0.52.0", nil, said(one, "done", "j1"), []string{one}, 0, planRetry, 0, "stopped", "changed"},
		"the second cut off after last.json":              {"0.52.0", first, asked(two, "taken"), []string{one}, 3 * time.Minute, planFile, 1, "", ""},
		"the second cut off, the journal is another's":    {"0.52.0", journal("t1", "0.52.1", "0.52.0", upgradejournal.Done, 5*time.Minute), asked(two, "taken"), []string{one}, 10 * time.Minute, planRetry, 0, "stopped", "changed"},
		"the second is filed":                             {"0.52.0", first, asked(two, "waiting"), []string{one, two}, 0, planWait, 0, "", ""},
		"the second is undone":                            {"0.52.0", journal("j2", "0.52.0", "0.53.0", upgradejournal.Undone, 5*time.Minute), said(two, "undone", "j2"), []string{one, two}, 0, planEnd, 0, "stopped", "undone"},
		"the first is done, the plan's life is over":      {"0.52.0", first, said(one, "done", "j1"), []string{one}, 2 * time.Hour, planEnd, 0, "expired", ""},
		"rolled back":                                     {"0.51.0", rollback, said(one, "done", "j1"), []string{one}, 0, planRetry, 0, "stopped", "changed"},
		"the second's record lost, its request on record": {"0.52.0", first, said(one, "done", "j1"), []string{one, two}, 0, planEnd, 0, "stopped", "changed"},
		// The end.
		"the last serves, its journal not over": {"0.54.0", journal("j3", "0.53.0", "0.54.0", upgradejournal.InProgress, 20*time.Minute), said(three, "checking", "j3"), []string{one, two, three}, 0, planWait, 0, "", ""},
		"done":                                  {"0.54.0", last, said(three, "done", "j3"), []string{one, two, three}, 0, planEnd, 0, "done", ""},
		"done past its life":                    {"0.54.0", last, said(three, "done", "j3"), []string{one, two, three}, 5 * time.Hour, planEnd, 0, "done", ""},
	} {
		filed := func(id string) (bool, error) { return slices.Contains(c.filed, id), nil }
		m, err := decideHostPlan(p, c.running, c.j, nil, c.st, filed, made.Add(c.after))
		if err != nil || m.do != c.do || m.do == planFile && m.at != c.at || m.how != c.how || m.reason != c.reason {
			t.Errorf("%s: %+v %v", name, m, err)
		}
	}
	never := func(string) (bool, error) { return false, nil }
	if m, err := decideHostPlan(p, "0.51.0", nil, errors.New("x"), none, never, made); err != nil || m.do != planRetry {
		t.Errorf("a journal that cannot be read: %+v %v", m, err)
	}
}
