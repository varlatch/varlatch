// SPDX-License-Identifier: AGPL-3.0-or-later

package syncs

import "testing"

func audienceOf(ids ...audienceIdentity) Audience {
	return Audience{Destination: "coolify:https://c.test/app:a", Tier: "production", Identities: ids}
}

// The comparison of an audience now with the approved one: narrower is
// accepted, wider in any way counts each identity it reaches beyond.
func TestAudienceWidening(t *testing.T) {
	alice := audienceIdentity{ID: "idn_a", Kind: "human", Name: "Alice", Reveal: always, Use: always, Sync: always}
	bob := audienceIdentity{ID: "idn_b", Kind: "human", Name: "Bob", Reveal: "tailnet:req_1@1"}
	approved := audienceOf(alice, bob)

	renamed := bob
	renamed.Name = "Robert"
	if audienceOf(alice, renamed).Digest() != approved.Digest() {
		t.Fatal("a name is part of the digest")
	}
	for name, c := range map[string]struct {
		now  Audience
		want int
	}{
		"same":              {approved, 0},
		"one fewer":         {audienceOf(alice), 0},
		"none":              {audienceOf(), 0},
		"a mode fewer":      {audienceOf(alice, audienceIdentity{ID: "idn_b", Kind: "human"}), 0},
		"condition added":   {audienceOf(audienceIdentity{ID: "idn_a", Kind: "human", Reveal: "tailnet:req_1@1", Use: always, Sync: always}, bob), 0},
		"another condition": {audienceOf(alice, audienceIdentity{ID: "idn_b", Kind: "human", Reveal: "tailnet:req_0@3,req_1@1"}), 0},
		"one of two gone":   {audienceOf(alice, audienceIdentity{ID: "idn_b", Kind: "human", Reveal: "tailnet:req_2@1"}), 1},
		"someone new":       {audienceOf(alice, bob, audienceIdentity{ID: "idn_c", Kind: "service", Use: always}), 1},
		"a new mode":        {audienceOf(alice, audienceIdentity{ID: "idn_b", Kind: "human", Reveal: "tailnet:req_1@1", Sync: "tailnet:req_1@1"}), 1},
		"condition removed": {audienceOf(alice, audienceIdentity{ID: "idn_b", Kind: "human", Reveal: always}), 1},
		"condition changed": {audienceOf(alice, audienceIdentity{ID: "idn_b", Kind: "human", Reveal: "tailnet:req_1@2"}), 1},
		"kind changed":      {audienceOf(alice, audienceIdentity{ID: "idn_b", Kind: "service", Reveal: "tailnet:req_1@1"}), 1},
		"another tier":      {Audience{Destination: approved.Destination, Tier: "staging", Identities: []audienceIdentity{alice}}, 1},
	} {
		if got := widenedBy(approved, c.now); got != c.want {
			t.Errorf("%s: %d, want %d", name, got, c.want)
		}
		if same := c.now.Digest() == approved.Digest(); same != (name == "same") {
			t.Errorf("%s: digest equal %v", name, same)
		}
	}
	// Approved under two Requirements, conditioned now on one of them only:
	// wider.
	two := audienceOf(audienceIdentity{ID: "idn_b", Kind: "human", Reveal: "tailnet:req_1@1,req_2@1"})
	if got := widenedBy(two, audienceOf(audienceIdentity{ID: "idn_b", Kind: "human", Reveal: "tailnet:req_1@1"})); got != 1 {
		t.Errorf("one of two approved conditions left: %d", got)
	}
	if got := widenedBy(two, audienceOf(audienceIdentity{ID: "idn_b", Kind: "human", Reveal: "tailnet:req_1@1,req_2@1,req_3@4"})); got != 0 {
		t.Errorf("a third condition: %d", got)
	}
	// The encoding is length-prefixed: moving bytes between fields changes it.
	a := audienceOf(audienceIdentity{ID: "idn_ab", Kind: "human"})
	b := audienceOf(audienceIdentity{ID: "idn_a", Kind: "bhuman"})
	if a.Digest() == b.Digest() {
		t.Fatal("ambiguous encoding")
	}
}
