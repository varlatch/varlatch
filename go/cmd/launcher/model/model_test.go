// SPDX-License-Identifier: AGPL-3.0-or-later

package model

import (
	"strings"
	"testing"
)

// TestADRHolds verifies that the ADR-0076 L2b operation machine holds all five
// invariants (a)-(e) and progress across every reachable crash and hostile
// data-volume writer interleaving.
func TestADRHolds(t *testing.T) {
	r := Check(Options{})
	if r.Violation != "" {
		t.Fatalf("%s after %d states:\n%s", r.Violation, r.States, strings.Join(r.Trace, "\n"))
	}
	if r.States < 100 {
		t.Fatalf("unexpectedly tiny state space (%d states); model may be disconnected", r.States)
	}
	t.Logf("%d reachable states explored, all invariants (a)-(e) and progress hold", r.States)
}

// TestCatchesRemovedFixes proves that removing any of the three core L2b
// safety mechanisms (durable swap intent, put-back instead of re-swap, or the
// single atomic commit write) breaks an invariant.
func TestCatchesRemovedFixes(t *testing.T) {
	cases := []struct {
		name string
		opts Options
		want string
	}{
		{
			name: "remove durable swap intent",
			opts: Options{NoSwapIntent: true},
			want: "invariant (a) schema-match",
		},
		{
			name: "re-swap instead of put-back",
			opts: Options{ReSwapInsteadOfPutBack: true},
			want: "invariant (c) no-double-swap",
		},
		{
			name: "split single commit write",
			opts: Options{SplitCommitWrite: true},
			want: "invariant (d) single-commit-write",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := Check(tc.opts)
			if r.Violation == "" {
				t.Fatalf("removed fix %q was NOT caught (%d states)", tc.name, r.States)
			}
			if !strings.Contains(r.Violation, tc.want) {
				t.Fatalf("violation = %q, want substring %q\n%s", r.Violation, tc.want, strings.Join(r.Trace, "\n"))
			}
			t.Logf("caught after %d states: %s\n%s", r.States, r.Violation, strings.Join(r.Trace, "\n"))
		})
	}
}
