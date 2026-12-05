// SPDX-License-Identifier: Apache-2.0

package model

import (
	"strings"
	"testing"
)

// The ADR as written: no reachable state breaks an invariant.
func TestADRHolds(t *testing.T) {
	r := Check(Options{})
	if r.Violation != "" {
		t.Fatalf("%s after %d states:\n%s", r.Violation, r.States, strings.Join(r.Trace, "\n"))
	}
	t.Logf("%d reachable states, all invariants hold", r.States)
}

// Each earlier review finding, re-introduced, is caught.
func TestCatchesRemovedRules(t *testing.T) {
	for name, o := range map[string]Options{
		"round 11 P1-1: dropping an end record loses the renewal": {NoRestoreOnDrop: true},
		"round 10 P1-2: step 6 drops an activated successor":      {NoStep6Install: true},
		"amendment 1 (TLA+ C4): logout splits its lock hold":      {SplitLogoutLock: true},
		"round 9-10: approval does not cap the source":            {NoExpiryCap: true},
	} {
		t.Run(name, func(t *testing.T) {
			r := Check(o)
			if r.Violation == "" {
				t.Fatalf("not caught (%d states)", r.States)
			}
			t.Logf("caught: %s\n%s", r.Violation, strings.Join(r.Trace, "\n"))
		})
	}
}
