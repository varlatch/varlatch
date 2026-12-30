// SPDX-License-Identifier: Apache-2.0

package sync

import (
	"context"
	"net/http"
	"strings"
	"testing"
)

// A destination's name is platform text an approver reads: one visible
// line of bounded length, or nothing.
func TestDestinationNameIsOneVisibleLine(t *testing.T) {
	for _, c := range []struct {
		in   any
		want string
	}{
		{"storefront", "storefront"},
		{"  acme \n\t store ", "acme store"},
		{"café 商店", "café 商店"},
		{strings.Repeat("é", 100), strings.Repeat("é", 100)},
		{strings.Repeat("é", 101), strings.Repeat("é", 99) + "…"},
		{"", ""}, {"   ", ""}, {nil, ""}, {4.0, ""},
		{"web\x00", "web"}, {"web\x1b[31m", "web[31m"}, {"web\u202egnp", "webgnp"}, {"we\u200bb", "web"},
		{"👨\u200d💻 production", "👨💻 production"}, {"❤\ufe0f shop", "❤ shop"},
		{"\u3164", ""}, {"\u115f \u034f\u2800", ""}, {"a \u3164 b", "a b"}, {"web\U000e0100", "web"}, {"web\xff", ""},
	} {
		if got := DestinationName(c.in); got != c.want {
			t.Errorf("%q: %q, want %q", c.in, got, c.want)
		}
	}
}

// The name comes from the reads that are made anyway, and never reaches
// the check's answer.
func TestReadsOfAnApplicationGiveItsName(t *testing.T) {
	f := newFake("[]")
	f.answers["GET /api/v1/applications/"+moveApp] = []fakeAnswer{{status: 200, body: `{"uuid":"` + moveApp + `","name":" acme\nstorefront "}`}}
	read, err := ReadCoolifyMove(context.Background(), moveRequest(f), true)
	if err != nil || read.Name != "acme storefront" {
		t.Fatalf("the move's read: %q, %v", read.Name, err)
	}
	req := moveRequest(f)
	req.Client = &http.Client{Transport: f}
	check := CoolifyAdapter.CheckAccess(context.Background(), req)
	if check.Status != StatusOK || check.DestinationName != "acme storefront" {
		t.Fatalf("the check: %+v", check)
	}
	if b, err := check.MarshalJSON(); err != nil || strings.Contains(string(b), "storefront") {
		t.Fatalf("the answer %s, %v", b, err)
	}
}
