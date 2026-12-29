// SPDX-License-Identifier: Apache-2.0

package upgraderequest

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/varlatch/varlatch/go/lib/release"
)

func testPlan(t *testing.T, now time.Time) Plan {
	t.Helper()
	sums := strings.Repeat("ab", 32)
	p, err := NewPlan("upl_"+strings.Repeat("a", 26), "0.51.0", []release.PathStep{{Version: "0.52.0", SumsSHA256: sums}, {Version: "0.53.0", SumsSHA256: sums}},
		"idn_"+strings.Repeat("a", 26), false, now)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

// The file and its digest are read by the releases that follow: the release
// that a step brings must find the plan its predecessor wrote, and the digest
// that the approval's event names. A change here ends every plan under way.
func TestPlanFormatIsStable(t *testing.T) {
	const file = `{"format":1,"id":"upl_aaaaaaaaaaaaaaaaaaaaaaaaaa","from":"0.51.0","steps":[` +
		`{"version":"0.52.0","sumsSha256":"abababababababababababababababababababababababababababababababab","requestId":"upr_aaaaaaaaaaaaaaaaaaaaaaaaaa"},` +
		`{"version":"0.53.0","sumsSha256":"cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd","requestId":"upr_bbbbbbbbbbbbbbbbbbbbbbbbbb"}],` +
		`"requestedBy":"idn_aaaaaaaaaaaaaaaaaaaaaaaaaa","withoutOffsiteBackup":false,"requestedAt":"2026-12-01T08:00:00.000Z","expiresAt":"2026-12-01T10:00:00.000Z"}`
	dir := t.TempDir()
	if err := MakeDir(dir); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, Dir, PlanFile)
	if err := os.WriteFile(path, []byte(file+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	p, err := ReadPlan(dir)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256([]byte(file))
	if want := hex.EncodeToString(sum[:]); p.Digest() != want {
		t.Errorf("digest %s, want %s", p.Digest(), want)
	}
	if err := WritePlan(dir, *p); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(path); string(b) != file+"\n" {
		t.Errorf("written again: %s", b)
	}
}

// A plan reads back as it was written, active and ended, and its digest is
// what was approved, whatever its end.
func TestPlanRecord(t *testing.T) {
	now := time.Date(2026, 12, 1, 8, 0, 0, 0, time.UTC)
	dir := t.TempDir()
	if p, err := ReadPlan(dir); p != nil || err != nil {
		t.Fatalf("none: %+v %v", p, err)
	}
	if err := RemovePlan(dir); err != nil {
		t.Fatalf("removing none: %v", err)
	}
	p := testPlan(t, now)
	if p.Steps[0].RequestID == p.Steps[1].RequestID {
		t.Fatal("two steps with one request id")
	}
	for _, w := range []Plan{p, p.End(PlanStopped, "undone", strings.Repeat("é", 2000), 1, now.Add(time.Minute))} {
		if err := WritePlan(dir, w); err != nil {
			t.Fatal(err)
		}
		got, err := ReadPlan(dir)
		if err != nil || got.Ended != w.Ended || got.Detail != w.Detail || got.Digest() != p.Digest() {
			t.Fatalf("%+v %v", got, err)
		}
	}
	changed := p
	changed.Steps = append([]PlanStep(nil), p.Steps...)
	changed.Steps[1].Version = "0.54.0"
	if changed.Digest() == p.Digest() {
		t.Error("another release, the same digest")
	}
	for v, want := range map[string]int{"0.51.0": 0, "0.52.0": 1, "0.53.0": 2, "0.50.0": -1, "0.52.1": -1} {
		if at := p.At(v); at != want {
			t.Errorf("%s is at %d, not %d", v, at, want)
		}
	}
	for d, want := range map[time.Duration]bool{0: true, PlanLifetime - time.Second: true, PlanLifetime: false, -MaxSkew - time.Second: false} {
		if p.Current(now.Add(d)) != want {
			t.Errorf("current %s after: not %v", d, want)
		}
	}
	if err := RemovePlan(dir); err != nil {
		t.Fatal(err)
	}
	if got, err := ReadPlan(dir); got != nil || err != nil {
		t.Fatalf("removed: %+v %v", got, err)
	}
}

func TestPlanRefusesWhatIsNotOne(t *testing.T) {
	now := time.Now()
	for name, change := range map[string]func(*Plan){
		"one step":        func(p *Plan) { p.Steps = p.Steps[:1] },
		"an older step":   func(p *Plan) { p.Steps[1].Version = "0.50.0" },
		"no digest":       func(p *Plan) { p.Steps[0].SumsSHA256 = "" },
		"one request id":  func(p *Plan) { p.Steps[1].RequestID = p.Steps[0].RequestID },
		"a longer life":   func(p *Plan) { p.ExpiresAt = now.Add(3 * time.Hour).UTC().Format(TimeLayout) },
		"an unknown end":  func(p *Plan) { *p = p.End("paused", "", "", 0, now) },
		"reached too far": func(p *Plan) { *p = p.End(PlanDone, "", "", 3, now) },
		"another format":  func(p *Plan) { p.Format = 2 },
	} {
		p := testPlan(t, now)
		change(&p)
		if err := WritePlan(t.TempDir(), p); err == nil {
			t.Errorf("%s: written", name)
		}
	}

	dir := t.TempDir()
	if err := WritePlan(dir, testPlan(t, now)); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, Dir, PlanFile)
	whole, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	for name, b := range map[string]string{
		"cut short":         string(whole[:len(whole)/2]),
		"empty":             "",
		"an unknown member": strings.Replace(string(whole), `{"format"`, `{"next":1,"format"`, 1),
		"two values":        string(whole) + "{}",
		"too large":         string(whole) + strings.Repeat(" ", maxPlanBytes),
	} {
		if err := os.WriteFile(path, []byte(b), 0o600); err != nil {
			t.Fatal(err)
		}
		if p, err := ReadPlan(dir); p != nil || err == nil {
			t.Errorf("%s: read as %+v", name, p)
		}
	}
}
