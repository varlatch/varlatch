// SPDX-License-Identifier: Apache-2.0

package release

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func pathTarget(version, previous string) VerifiedTarget {
	return VerifiedTarget{SchemaVersion: 7, CompatibleFrom: 7, RollbackSafe: true, Previous: &Previous{Version: previous, SchemaVersion: 7},
		Image: "ghcr.io/varlatch/varlatchd:" + version + "@sha256:" + strings.Repeat("0123456789abcdef", 4)}
}

// The way found is recorded and read back as it was; a record that is not a
// way, or not a record, is refused.
func TestReleasePathRecord(t *testing.T) {
	line := map[string]VerifiedTarget{"0.52.0": pathTarget("0.52.0", "0.51.1"), "0.51.1": pathTarget("0.51.1", "0.51.0"), "0.51.0": pathTarget("0.51.0", "0.50.0")}
	verified := func(_ context.Context, v string) (VerifiedTarget, string, error) {
		if vt, ok := line[v]; ok {
			return vt, strings.Repeat("ab", 32), nil
		}
		return VerifiedTarget{}, "", ErrNotFound
	}
	p, err := FindReleasePath(context.Background(), "0.51.0", "0.52.0", verified)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	if got, err := ReadReleasePath(dir); got != nil || err != nil {
		t.Fatalf("never recorded: %+v %v", got, err)
	}
	if _, err := RecordReleasePath(dir, p, time.Now()); err != nil {
		t.Fatal(err)
	}
	got, err := ReadReleasePath(dir)
	if err != nil || len(got.Steps) != 2 || got.Steps[0].Version != "0.51.1" || got.Steps[1].Version != "0.52.0" || got.Steps[0].Verified.Image != line["0.51.1"].Image || got.Steps[1].SumsSHA256 != strings.Repeat("ab", 32) {
		t.Fatalf("%+v %v", got, err)
	}
	for _, c := range []struct {
		from, to string
		steps    int
	}{{"0.51.0", "0.52.0", 2}, {"0.51.1", "0.52.0", 1}, {"0.51.0", "0.51.1", 1}, {"0.52.0", "0.52.0", 0}, {"0.51.0", "0.53.0", 0}, {"0.50.0", "0.52.0", 0}, {"0.52.0", "0.51.1", 0}} {
		if between := got.Between(c.from, c.to); len(between) != c.steps || c.steps > 0 && between[c.steps-1].Version != c.to {
			t.Errorf("%s to %s: %+v", c.from, c.to, between)
		}
	}
	if (*ReleasePath)(nil).Between("0.51.0", "0.52.0") != nil {
		t.Error("no record leads somewhere")
	}
	if _, err := FindReleasePath(context.Background(), "0.49.0", "0.52.0", verified); !errors.Is(err, ErrNotFound) {
		t.Errorf("a release that is not there: %v", err)
	}

	for name, bad := range map[string]ReleasePath{
		"empty":        {From: "0.51.0"},
		"a gap":        {From: "0.51.0", Steps: p.Steps[1:]},
		"wrong order":  {From: "0.51.0", Steps: []PathStep{p.Steps[1], p.Steps[0]}},
		"no version":   {From: "newest", Steps: p.Steps},
		"other image":  {From: "0.51.0", Steps: []PathStep{{Version: "0.51.1", Verified: func() VerifiedTarget { v := line["0.51.1"]; v.Image = line["0.52.0"].Image; return v }()}}},
		"not a digest": {From: "0.51.0", Steps: []PathStep{{Version: "0.51.1", Verified: func() VerifiedTarget { v := line["0.51.1"]; v.Image = "ghcr.io/varlatch/varlatchd:0.51.1"; return v }()}}},
	} {
		if _, err := RecordReleasePath(dir, bad, time.Now()); err == nil {
			t.Errorf("%s: recorded", name)
		}
	}
	if err := os.WriteFile(filepath.Join(dir, ReleasePathFile), []byte(`{"from":"0.51.0","checkedAt":"2026-12-29T00:00:00Z","steps":[],"more":1}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadReleasePath(dir); err == nil {
		t.Error("an unknown member was read")
	}
}
