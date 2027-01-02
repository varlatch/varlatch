// SPDX-License-Identifier: AGPL-3.0-or-later

package limits

import (
	"reflect"
	"testing"

	"github.com/varlatch/varlatch/go/server/jsvalue"
)

func TestJoinAndSplit(t *testing.T) {
	plain := jsvalue.Object{{Key: "team", Value: "a"}}
	for _, l := range []Limits{
		{}, {SingleExchange: true}, {ExerciseOnly: true, SingleExchange: true}, {ExerciseOnly: true, SingleExchange: true, RunIDClaim: `a"b`},
	} {
		for _, claims := range []jsvalue.Object{nil, plain} {
			joined := Join(claims, l)
			if l.Any() == (len(joined) == len(claims)) {
				t.Errorf("%+v: joined %v", l, joined)
			}
			// As the column gives it back.
			v, err := jsvalue.Parse(jsvalue.Stringify(jsvalue.Jsonb(joined)))
			if err != nil {
				t.Fatal(err)
			}
			got, gotLimits, understood := Split(v.(jsvalue.Object))
			if !understood || gotLimits != l || len(got) != len(claims) || len(got) > 0 && !reflect.DeepEqual(got, claims) {
				t.Errorf("%+v with %v: %v, %+v", l, claims, got, gotLimits)
			}
		}
	}
	if len(plain) != 1 {
		t.Error("Join changed its argument")
	}
}

// A reserved claim that is not exactly what Join writes is not understood:
// it limits nothing, the claims come back as they are (as the API shows
// them), and the exchange matches its binding to no token.
func TestAnUnknownLimitIsNotUnderstood(t *testing.T) {
	for _, text := range []string{
		"", "{}", "x", "null", `{"v":1}`, `{"v":2,"exerciseOnly":true,"singleExchange":true}`, `{"v":1,"exerciseOnly":true}`,
		`{"v":1,"exerciseOnly":true,"singleExchange":true,"more":1}`, `{"v":1,"exerciseOnly":"true","singleExchange":true}`,
		`{"v":1,"runIdClaim":"job","singleExchange":true}`, `{"v":1,"singleExchange":false}`, ` {"v":1,"singleExchange":true}`,
		`{"v":1,"singleExchange":true,"singleExchange":true}`, `{"singleExchange":true,"v":1}`, `{"v":true,"singleExchange":true}`,
	} {
		claims := jsvalue.Object{{Key: "team", Value: "a"}, {Key: claim, Value: text}}
		if rest, l, understood := Split(claims); understood || l.Any() || !reflect.DeepEqual(rest, claims) {
			t.Errorf("%q: %v, %+v, %v", text, rest, l, understood)
		}
	}
	for _, v := range []any{1, true, nil, jsvalue.Object{{Key: "v", Value: 1}}} {
		if _, l, understood := Split(jsvalue.Object{{Key: claim, Value: v}}); understood || l.Any() {
			t.Errorf("a claim that is no string (%v)", v)
		}
	}
	if rest, l, understood := Split(nil); rest != nil || l.Any() || !understood {
		t.Error("no claims")
	}
	plain := jsvalue.Object{{Key: "team", Value: "a"}, {Key: "varlatch", Value: "b"}, {Key: "Varlatch:limits", Value: "c"}}
	if rest, l, understood := Split(plain); !understood || l.Any() || !reflect.DeepEqual(rest, plain) {
		t.Errorf("plain claims: %v, %+v, %v", rest, l, understood)
	}
}

// A token's claims, or a caller's, that name a reserved one.
func TestHasReserved(t *testing.T) {
	for _, c := range []struct {
		claims jsvalue.Object
		want   bool
	}{
		{nil, false},
		{jsvalue.Object{{Key: "sub", Value: "x"}, {Key: "varlatch", Value: "y"}, {Key: "Varlatch:limits", Value: "z"}, {Key: "x:varlatch:limits", Value: "z"}}, false},
		{jsvalue.Object{{Key: "sub", Value: "x"}, {Key: claim, Value: `{"v":1,"singleExchange":true}`}}, true},
		{jsvalue.Object{{Key: ReservedPrefix, Value: 1}}, true},
		{jsvalue.Object{{Key: ReservedPrefix + "anything", Value: jsvalue.Object{}}}, true},
	} {
		if got := HasReserved(c.claims); got != c.want {
			t.Errorf("%v: %v", c.claims, got)
		}
		if err := CheckClaims(c.claims); (err != nil) != c.want {
			t.Errorf("CheckClaims %v: %v", c.claims, err)
		}
	}
}

func TestCombine(t *testing.T) {
	ex, run := Limits{ExerciseOnly: true, SingleExchange: true}, Limits{ExerciseOnly: true, SingleExchange: true, RunIDClaim: "job"}
	for _, c := range []struct{ a, b, want Limits }{
		{Limits{}, Limits{}, Limits{}}, {Limits{}, ex, ex}, {ex, run, run}, {run, run, run}, {Limits{SingleExchange: true}, Limits{}, Limits{SingleExchange: true}},
	} {
		for _, p := range [][2]Limits{{c.a, c.b}, {c.b, c.a}} {
			if got, ok := Combine(p[0], p[1]); !ok || got != c.want {
				t.Errorf("%+v and %+v: %+v, %v", p[0], p[1], got, ok)
			}
		}
	}
	if _, ok := Combine(run, Limits{ExerciseOnly: true, SingleExchange: true, RunIDClaim: "run"}); ok {
		t.Error("two run claims combine")
	}
}

func TestIsLimited(t *testing.T) {
	if IsLimited(nil) || IsLimited(jsvalue.Object{{Key: "team", Value: "a"}}) {
		t.Error("plain claims reported as limited")
	}
	if !IsLimited(Join(nil, Limits{SingleExchange: true})) {
		t.Error("known limit not reported as limited")
	}
	if !IsLimited(jsvalue.Object{{Key: claim, Value: `{"v":2,"future":true}`}}) {
		t.Error("unknown reserved limit not reported as limited")
	}
}
