// SPDX-License-Identifier: Apache-2.0

package broker

import (
	"encoding/json"
	"os"
	"testing"
)

// TestCanonicalSelectorIsVarlatchds: a destination has the form here that
// varlatchd records it in, or none in both, by the vectors varlatchd's own
// reading is tested with. A form of it that differs would refuse a run that
// asked for that destination.
func TestCanonicalSelectorIsVarlatchds(t *testing.T) {
	raw, err := os.ReadFile("../../../../server/authz/testdata/ts-vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var vectors struct {
		DestinationHosts []struct {
			Input     string
			Canonical *string
			IsIP      int
		}
		DestinationSelectors []struct {
			Input     string
			Formatted *string
		}
	}
	if err := json.Unmarshal(raw, &vectors); err != nil {
		t.Fatal(err)
	}
	if len(vectors.DestinationSelectors) == 0 || len(vectors.DestinationHosts) == 0 {
		t.Fatal("no destination vectors")
	}
	check := func(input string, want *string) {
		t.Helper()
		got, ok := canonicalSelector(input)
		if ok != (want != nil) || ok && got != *want {
			t.Errorf("canonicalSelector(%q) = %q, %v; varlatchd's is %v", input, got, ok, deref(want))
		}
		if ok {
			// What varlatchd answers with is its own canonical form.
			if again, ok := canonicalSelector(got); !ok || again != got {
				t.Errorf("canonicalSelector(%q) = %q, %v, not itself", got, again, ok)
			}
		}
	}
	for _, v := range vectors.DestinationSelectors {
		check(v.Input, v.Formatted)
	}
	for _, v := range vectors.DestinationHosts {
		// With a port, a host is a selector, but for what a selector reads
		// otherwise: an IPv6 literal without brackets, a bracket, a wildcard.
		if v.IsIP == 6 || v.Input != "" && (v.Input[0] == '[' || v.Input[0] == '*') {
			continue
		}
		var want *string
		if v.Canonical != nil {
			selector := *v.Canonical + ":8443"
			want = &selector
		}
		check(v.Input+":8443", want)
	}
}

func deref(s *string) string {
	if s == nil {
		return "none"
	}
	return *s
}
