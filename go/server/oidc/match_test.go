// SPDX-License-Identifier: AGPL-3.0-or-later

package oidc

import (
	"database/sql"
	"testing"

	"github.com/varlatch/varlatch/go/server/db/query"
	"github.com/varlatch/varlatch/go/server/jsvalue"
	"github.com/varlatch/varlatch/go/server/oidc/limits"
)

// A binding whose reserved claim this server does not understand matches
// no token, even one that carries that very claim, and still counts as
// limited among its identity's bindings. One it understands matches by its
// plain claims, with its limits.
func TestABindingWithAnUnknownLimitMatchesNothing(t *testing.T) {
	const reserved = limits.ReservedPrefix + "limits"
	binding := func(id, identity, claims string) query.OidcBinding {
		return query.OidcBinding{ID: id, IdentityID: identity, Issuer: "https://issuer.example", Audience: "varlatch", Subject: "machine:*",
			Claims: sql.NullString{String: claims, Valid: claims != ""}}
	}
	text := func(o jsvalue.Object) string { return string(jsvalue.Stringify(jsvalue.Jsonb(o))) }
	unknown := `{"v":2,"exerciseOnly":true,"singleExchange":true}`
	damaged := `{"v":1,"exerciseOnly":true}`
	known := limits.Limits{ExerciseOnly: true, SingleExchange: true}
	bindings := []query.OidcBinding{
		binding("oib_unknown", "idn_a", text(jsvalue.Object{{Key: "team", Value: "a"}, {Key: reserved, Value: unknown}})),
		binding("oib_damaged", "idn_b", text(jsvalue.Object{{Key: reserved, Value: damaged}})),
		binding("oib_known", "idn_c", text(limits.Join(jsvalue.Object{{Key: "team", Value: "c"}}, known))),
		binding("oib_plain", "idn_d", text(jsvalue.Object{{Key: "team", Value: "d"}})),
	}
	token := func(extra ...jsvalue.Member) jsvalue.Object {
		return append(jsvalue.Object{{Key: "aud", Value: "varlatch"}, {Key: "sub", Value: "machine:m1"}}, extra...)
	}
	for _, c := range []struct {
		name   string
		claims jsvalue.Object
		want   string
	}{
		{"the unknown limit's own claims", token(jsvalue.Member{Key: "team", Value: "a"}, jsvalue.Member{Key: reserved, Value: unknown}), ""},
		{"the damaged limit's own claim", token(jsvalue.Member{Key: reserved, Value: damaged}), ""},
		{"the unknown limit's plain claim only", token(jsvalue.Member{Key: "team", Value: "a"}), ""},
		{"the known limit's plain claim", token(jsvalue.Member{Key: "team", Value: "c"}), "oib_known"},
		{"a plain binding's claim", token(jsvalue.Member{Key: "team", Value: "d"}), "oib_plain"},
	} {
		matched, each, kinds, err := matchBindings(c.claims, bindings)
		if err != nil {
			t.Fatal(err)
		}
		var got string
		if len(matched) > 1 {
			t.Fatalf("%s: %v", c.name, matched)
		}
		if len(matched) == 1 {
			got = matched[0].ID
		}
		if got != c.want {
			t.Errorf("%s: matched %q, want %q", c.name, got, c.want)
		}
		if got == "oib_known" && each[0] != known || got == "oib_plain" && each[0].Any() {
			t.Errorf("%s: limits %+v", c.name, each[0])
		}
		for identity, limited := range map[string]bool{"idn_a": true, "idn_b": true, "idn_c": true, "idn_d": false} {
			if k := kinds[identity]; len(k) != 1 || !k[limited] {
				t.Errorf("%s: %s's kinds %v", c.name, identity, k)
			}
		}
	}
}
