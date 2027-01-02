// SPDX-License-Identifier: Apache-2.0

package remoterenewal

import (
	"context"
	"testing"
)

func TestCheckCanAsk(t *testing.T) {
	for _, tc := range []struct {
		name string
		over bool
	}{{"still", false}, {"over", true}} {
		t.Run(tc.name, func(t *testing.T) {
			h := newHarness(t)
			h.f.sGrace = tc.over
			got, err := h.m.CheckCanAsk(context.Background())
			if err != nil || got == nil || got.CanAsk == tc.over {
				t.Fatalf("answer: %+v %v", got, err)
			}
			j := journal(t, h)
			if j.Renewal != nil || j.Ask == nil || j.Ask.CanAsk == tc.over {
				t.Fatalf("journal: %+v", j)
			}
			entry, err := loadEntry(h)
			if err != nil {
				t.Fatal(err)
			}
			if st, err := ReadStatus(h.env, h.server, entry); err != nil || st.Ask == nil || st.Ask.CanAsk == tc.over {
				t.Fatalf("status: %+v %v", st, err)
			}
		})
	}
}

// An outstanding request already has its own answer: nothing is asked.
func TestCheckCanAskLeavesAnOutstandingRenewal(t *testing.T) {
	h := newHarness(t)
	startPending(t, h)
	if got, err := h.m.CheckCanAsk(context.Background()); got != nil || err != nil {
		t.Fatalf("answer: %+v %v", got, err)
	}
	if j := journal(t, h); j.Renewal == nil || j.Ask != nil {
		t.Fatalf("journal: %+v", j)
	}
}
