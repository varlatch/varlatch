// SPDX-License-Identifier: Apache-2.0

package release

import (
	"context"
	"errors"
	"testing"
)

func TestPath(t *testing.T) {
	previous := map[string]string{"0.70.0": "0.69.0", "0.69.0": "0.68.0", "0.68.0": "0.67.0", "0.67.0": "0.50.2", "0.50.2": "0.50.0", "0.50.0": "", "0.80.0": "0.81.0",
		"0.75.0": "0.70.0", "0.75.1": "0.70.0"} // 0.75.0 is withdrawn: its fix names the release before it
	unreachable := errors.New("unreachable")
	read := func(_ context.Context, v string) (Manifest, error) {
		p, ok := previous[v]
		if !ok {
			return Manifest{}, unreachable
		}
		m := Manifest{Version: v}
		if p != "" {
			m.Previous = &Previous{Version: p}
		}
		return m, nil
	}
	for _, c := range []struct {
		installed, newest string
		want              []string
		err               error
	}{
		{"0.67.0", "0.70.0", []string{"0.68.0", "0.69.0", "0.70.0"}, nil},
		{"0.69.0", "0.70.0", []string{"0.70.0"}, nil},
		{"0.70.0", "0.70.0", nil, nil},
		{"0.50.0", "0.67.0", []string{"0.50.2", "0.67.0"}, nil},
		{"0.50.1", "0.70.0", nil, ErrNoPath}, // not on the line
		{"0.23.1", "0.70.0", nil, ErrNoPath}, // before its first release
		{"0.70.0", "0.69.0", nil, ErrNoPath}, // older
		{"0.70.0", "0.71.0", nil, unreachable},
		{"0.69.0", "0.75.1", []string{"0.70.0", "0.75.1"}, nil}, // never through 0.75.0
		{"0.75.0", "0.75.1", nil, ErrNoPath},                    // no tested step from it
	} {
		got, err := Path(context.Background(), c.installed, c.newest, read)
		if !errors.Is(err, c.err) || len(got) != len(c.want) {
			t.Errorf("%s -> %s: %v, %v", c.installed, c.newest, got, err)
			continue
		}
		for i, m := range got {
			if m.Version != c.want[i] {
				t.Errorf("%s -> %s: step %d is %s, want %s", c.installed, c.newest, i, m.Version, c.want[i])
			}
		}
	}
	// A release that names a newer one as its previous never loops.
	if _, err := Path(context.Background(), "0.70.0", "0.80.0", read); err == nil {
		t.Error("a previous release above the release was accepted")
	}
	wrong := func(context.Context, string) (Manifest, error) { return Manifest{Version: "0.1.0"}, nil }
	if _, err := Path(context.Background(), "0.67.0", "0.70.0", wrong); err == nil {
		t.Error("another release's manifest was accepted")
	}
}

func TestKeepsWayBack(t *testing.T) {
	p := &Previous{Version: "0.67.0", SchemaVersion: 21}
	floor := func(v string) *string { return &v }
	for name, c := range map[string]struct {
		d    Declaration
		want bool
	}{
		"rollback-safe":              {Declaration{SchemaVersion: 21, CompatibleFrom: 18, RollbackSafe: true, Previous: p}, true},
		"not rollback-safe":          {Declaration{SchemaVersion: 22, CompatibleFrom: 22, Previous: p}, false},
		"no previous":                {Declaration{SchemaVersion: 21, CompatibleFrom: 18}, false},
		"a floor at the previous":    {Declaration{SchemaVersion: 21, CompatibleFrom: 18, RollbackSafe: true, Previous: p, SecurityFloor: floor("0.67.0")}, true},
		"a floor above the previous": {Declaration{SchemaVersion: 21, CompatibleFrom: 18, RollbackSafe: true, Previous: p, SecurityFloor: floor("0.68.0")}, false},
	} {
		if got := c.d.KeepsWayBack(); got != c.want {
			t.Errorf("%s: %v", name, got)
		}
	}
}
