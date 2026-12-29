// SPDX-License-Identifier: AGPL-3.0-or-later

package upgraderequests

import (
	"strings"
	"testing"
	"time"

	"github.com/varlatch/varlatch/go/lib/launcherchan"
	"github.com/varlatch/varlatch/go/lib/release"
	"github.com/varlatch/varlatch/go/lib/upgraderequest"
)

// What to do with a plan follows from what survives a crash. Each case is a
// state one can leave: which release runs, what the launcher says, what
// last.json and request.json say, and whether the step's event was committed.
func TestDecidePlan(t *testing.T) {
	made := time.Date(2026, 12, 1, 8, 0, 0, 0, time.UTC)
	sums := strings.Repeat("ab", 32)
	p, err := upgraderequest.NewPlan("upl_"+strings.Repeat("a", 26), "0.51.0",
		[]release.PathStep{{Version: "0.52.0", SumsSHA256: sums}, {Version: "0.53.0", SumsSHA256: sums}, {Version: "0.54.0", SumsSHA256: sums}},
		"idn_"+strings.Repeat("a", 26), false, made)
	if err != nil {
		t.Fatal(err)
	}
	one, two, three := p.Steps[0].RequestID, p.Steps[1].RequestID, p.Steps[2].RequestID
	at := func(d time.Duration) string { return made.Add(d).Format(time.RFC3339) }
	usable := &launcherchan.RecordSummary{Present: true, Usable: true}
	op := func(id string) *launcherchan.Status {
		return &launcherchan.Status{Record: usable, Operation: &launcherchan.OperationStatus{RequestID: id, Kind: "upgrade"}}
	}
	last := func(id, outcome string, d time.Duration) *launcherchan.Status {
		return &launcherchan.Status{Record: usable, LastOperation: &launcherchan.LastOperationSummary{RequestID: id, Kind: "upgrade", Outcome: outcome, FinishedAt: at(d)}}
	}
	idle := &launcherchan.Status{Record: usable}
	none := State{State: "none"}
	req := func(id, state string) State { return State{Request: &Last{ID: id}, State: state} }
	other := "upr_" + strings.Repeat("z", 26)

	for name, c := range map[string]struct {
		running string
		ls      *launcherchan.Status
		st      State
		filed   []string
		after   time.Duration
		do      planDo
		at      int
		how     string
		reason  string
	}{
		// The first step.
		"approved, nothing filed":                       {"0.51.0", idle, none, nil, 0, planFile, 0, "", ""},
		"approved, an older upgrade before it":          {"0.51.0", last(other, "committed", -time.Hour), req(other, "done"), nil, 0, planFile, 0, "", ""},
		"approved, an older upgrade undone":             {"0.51.0", last(other, "undone", -time.Hour), req(other, "undone"), nil, 0, planFile, 0, "", ""},
		"cut off after last.json":                       {"0.51.0", idle, req(one, "taken"), nil, 0, planFile, 0, "", ""},
		"cut off after request.json, before the commit": {"0.51.0", idle, req(one, "waiting"), nil, 0, planWait, 0, "", ""},
		"filed": {"0.51.0", idle, req(one, "waiting"), []string{one}, 0, planWait, 0, "", ""},
		"taken, the launcher has not said so yet":     {"0.51.0", idle, req(one, "taken"), []string{one}, 0, planWait, 0, "", ""},
		"the launcher is on it":                       {"0.51.0", op(one), req(one, "backing-up"), []string{one}, 0, planWait, 0, "", ""},
		"the launcher is on it, past the plan's life": {"0.51.0", op(one), req(one, "backing-up"), []string{one}, 3 * time.Hour, planWait, 0, "", ""},
		"the launcher is on it, last.json lost":       {"0.51.0", op(one), none, nil, 0, planWait, 0, "", ""},
		"no word from the launcher":                   {"0.51.0", nil, none, nil, 0, planWait, 0, "", ""},
		"the launcher's record cannot be used":        {"0.51.0", &launcherchan.Status{}, none, nil, 0, planWait, 0, "", ""},
		"undone":                                      {"0.51.0", last(one, "undone", time.Minute), req(one, "undone"), []string{one}, 0, planEnd, 0, "stopped", "undone"},
		"undone, last.json lost":                      {"0.51.0", last(one, "undone", time.Minute), none, []string{one}, 0, planEnd, 0, "stopped", "undone"},
		"refused":                                     {"0.51.0", last(one, "refused", time.Minute), req(one, "refused"), []string{one}, 0, planEnd, 0, "stopped", "refused"},
		"interrupted":                                 {"0.51.0", last(one, "interrupted", time.Minute), req(one, "interrupted"), []string{one}, 0, planEnd, 0, "stopped", "interrupted"},
		"an outcome of a later launcher":              {"0.51.0", last(one, "parked", time.Minute), req(one, "failed"), []string{one}, 0, planEnd, 0, "stopped", "failed"},
		"the launcher cancelled it":                   {"0.51.0", last(one, "cancelled", time.Minute), req(one, "cancelled"), []string{one}, 0, planEnd, 0, "cancelled", ""},
		"cancelled before the launcher took it":       {"0.51.0", idle, req(one, "cancelled"), []string{one}, 0, planEnd, 0, "cancelled", ""},
		"the launcher never took it":                  {"0.51.0", idle, req(one, "expired"), []string{one}, 0, planEnd, 0, "stopped", "no-answer"},
		"filed, its record lost":                      {"0.51.0", idle, none, []string{one}, 0, planEnd, 0, "stopped", "changed"},
		"another request waits":                       {"0.51.0", idle, req(other, "waiting"), nil, 0, planWait, 0, "", ""},
		"expired before the first step":               {"0.51.0", idle, none, nil, 2 * time.Hour, planEnd, 0, "expired", ""},
		"committed, but the release before runs":      {"0.51.0", last(one, "committed", time.Minute), req(one, "done"), []string{one}, 0, planRetry, 0, "stopped", "changed"},
		"another upgrade since":                       {"0.51.0", last(other, "refused", time.Minute), none, nil, 0, planEnd, 0, "stopped", "changed"},
		"the launcher is on another":                  {"0.51.0", op(other), none, nil, 0, planEnd, 0, "stopped", "changed"},
		"another release runs":                        {"0.52.1", idle, none, nil, 0, planEnd, 0, "stopped", "changed"},
		// Between two steps.
		"the new release serves, not committed":            {"0.52.0", op(one), req(one, "checking"), []string{one}, 0, planWait, 0, "", ""},
		"the first is done":                                {"0.52.0", last(one, "committed", time.Minute), req(one, "done"), []string{one}, 0, planFile, 1, "", ""},
		"the first is done, its event was never committed": {"0.52.0", last(one, "committed", time.Minute), req(one, "done"), nil, 0, planFile, 1, "", ""},
		"the second cut off after last.json":               {"0.52.0", last(one, "committed", time.Minute), req(two, "taken"), []string{one}, 0, planFile, 1, "", ""},
		"the second is filed":                              {"0.52.0", last(one, "committed", time.Minute), req(two, "waiting"), []string{one, two}, 0, planWait, 0, "", ""},
		"the second is undone":                             {"0.52.0", last(two, "undone", 2*time.Minute), req(two, "undone"), []string{one, two}, 0, planEnd, 0, "stopped", "undone"},
		"the first is done, the plan's life is over":       {"0.52.0", last(one, "committed", time.Minute), req(one, "done"), []string{one}, 2 * time.Hour, planEnd, 0, "expired", ""},
		"the launcher's word is behind":                    {"0.52.0", last(other, "committed", -time.Hour), req(one, "taken"), []string{one}, 0, planRetry, 0, "stopped", "changed"},
		"the launcher says nothing of the first":           {"0.52.0", idle, req(one, "taken"), []string{one}, 0, planRetry, 0, "stopped", "changed"},
		"a new image brought the next release":             {"0.53.0", last(one, "committed", time.Minute), req(one, "done"), []string{one}, 0, planRetry, 0, "stopped", "changed"},
		"rolled back":                                      {"0.51.0", last(other, "committed", 2*time.Minute), req(one, "done"), []string{one}, 0, planEnd, 0, "stopped", "changed"},
		// The end.
		"the last serves, not committed": {"0.54.0", op(three), req(three, "checking"), []string{one, two, three}, 0, planWait, 0, "", ""},
		"done":                           {"0.54.0", last(three, "committed", time.Hour), req(three, "done"), []string{one, two, three}, 0, planEnd, 0, "done", ""},
		"done past its life":             {"0.54.0", last(three, "committed", time.Hour), req(three, "done"), []string{one, two, three}, 5 * time.Hour, planEnd, 0, "done", ""},
	} {
		filed := func(id string) (bool, error) {
			for _, f := range c.filed {
				if f == id {
					return true, nil
				}
			}
			return false, nil
		}
		m, err := decidePlan(p, c.running, c.ls, c.st, filed, made.Add(c.after))
		if err != nil || m.do != c.do || m.do == planFile && m.at != c.at || m.how != c.how || m.reason != c.reason {
			t.Errorf("%s: %+v %v", name, m, err)
		}
	}
}
