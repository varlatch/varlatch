// SPDX-License-Identifier: AGPL-3.0-or-later

package audit

import (
	"context"
	"slices"
	"strings"
	"testing"

	"github.com/varlatch/varlatch/go/lib/storage"
)

// A list of event types and prefixes finds each of them and nothing else,
// together with the other filters; a list with a bad entry is refused.
func TestFilterEventTypes(t *testing.T) {
	s := openStore(t)
	ctx := context.Background()
	for id, e := range map[string]Event{
		"evt_1": {Type: "value.written", Decision: Info},
		"evt_2": {Type: "grant.created", Decision: Info},
		"evt_3": {Type: "group.created", Decision: Info},
		"evt_4": {Type: "secret.disclosed", Decision: Allow},
		"evt_5": {Type: "grant.revoked", Decision: Deny},
	} {
		e.ID = id
		if err := s.Write(ctx, func(tx *storage.Tx) error { _, err := Record(ctx, tx, e); return err }); err != nil {
			t.Fatal(err)
		}
	}
	find := func(q map[string]string) []string {
		t.Helper()
		f, err := ParseFilters(func(name string) []string {
			if v, ok := q[name]; ok {
				return []string{v}
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
		conds, args := f.Conditions()
		rows, err := s.Reader().QueryContext(ctx, "SELECT id FROM audit_events WHERE "+strings.Join(append(conds, "id LIKE 'evt_%'"), " AND ")+" ORDER BY id", args...)
		if err != nil {
			t.Fatal(err)
		}
		defer rows.Close()
		var out []string
		for rows.Next() {
			var id string
			if err := rows.Scan(&id); err != nil {
				t.Fatal(err)
			}
			out = append(out, id)
		}
		if err := rows.Err(); err != nil {
			t.Fatal(err)
		}
		return out
	}
	if got := find(map[string]string{"eventType": "value.written,grant.*"}); !slices.Equal(got, []string{"evt_1", "evt_2", "evt_5"}) {
		t.Errorf("a list: %v", got)
	}
	if got := find(map[string]string{"eventType": "value.written,grant.*", "decision": "info"}); !slices.Equal(got, []string{"evt_1", "evt_2"}) {
		t.Errorf("a list and a decision: %v", got)
	}
	if got := find(map[string]string{"eventType": "grant.*"}); !slices.Equal(got, []string{"evt_2", "evt_5"}) {
		t.Errorf("one prefix: %v", got)
	}
	for _, bad := range []string{"value.written,", ",", "value.written,Grant.*", strings.Repeat("a.b,", maxEventTypes) + "a.b"} {
		if _, err := ParseFilters(func(name string) []string {
			if name == "eventType" {
				return []string{bad}
			}
			return nil
		}); err == nil {
			t.Errorf("%q was accepted", bad)
		}
	}
}
