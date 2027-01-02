// SPDX-License-Identifier: Apache-2.0

package hosted

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"
)

// suppliedRecord is a delivered archive's progress record whose remote
// check is a web upgrade's, passing.
func suppliedRecord(checkedAt time.Time) *Progress {
	return &Progress{
		ArchiveID: "0c0c0c0c-1111-4222-8333-444444444444", Endpoint: "https://backup.example", InstallationRef: "hbi_x", CreatedAt: "2026-12-01T00:00:00.000Z",
		Size: 10, SHA256: strings.Repeat("a", 64), State: StateDelivered, Priority: Operator,
		Confirmed: &Confirmed{VersionID: "v1", RetainUntil: "2027-01-01T00:00:00.000Z", DeliveredAt: "2026-12-01T00:00:01.000Z", ConfirmedAt: "2026-12-01T00:00:02.000Z"},
		Remote: &RemoteCheck{VersionID: "v1", SHA256: strings.Repeat("a", 64), Integrity: true, Compatibility: true, KeyMatch: true, TargetRelease: "0.53.0",
			CheckedAt: checkedAt.UTC().Format("2006-01-02T15:04:05.000Z"), Source: SourceSupplied, RequestID: "upr_" + strings.Repeat("a", 26)},
	}
}

func suppliedWant(start, now time.Time) SuppliedWant {
	return SuppliedWant{RequestID: "upr_" + strings.Repeat("a", 26), ArchiveID: "0c0c0c0c-1111-4222-8333-444444444444", SHA256: strings.Repeat("a", 64), Start: start, Now: now}
}

// CheckedAt 1 ms before the run's start is refused; equal to
// it, or to the helper's clock, passes; 1 second after the helper's clock
// is refused.
func TestSuppliedRecordFreshness(t *testing.T) {
	start := time.Date(2026, 12, 1, 3, 0, 0, 0, time.UTC)
	now := start.Add(5 * time.Minute)
	for _, c := range []struct {
		name string
		at   time.Time
		ok   bool
	}{
		{"1 ms before the start", start.Add(-time.Millisecond), false},
		{"at the start", start, true},
		{"at the helper's clock", now, true},
		{"1 s after the helper's clock", now.Add(time.Second), false},
	} {
		t.Run(c.name, func(t *testing.T) {
			err := suppliedWant(start, now).Check(suppliedRecord(c.at))
			if (err == nil) != c.ok || err != nil && !errors.Is(err, ErrNotVerified) {
				t.Fatalf("%v", err)
			}
		})
	}
	// The record's ms: a start within the same ms still passes.
	if err := suppliedWant(start.Add(500*time.Microsecond), now).Check(suppliedRecord(start)); err != nil {
		t.Fatalf("within the start's ms: %v", err)
	}
}

// Each condition alone refuses.
func TestSuppliedRecordMismatch(t *testing.T) {
	start := time.Date(2026, 12, 1, 3, 0, 0, 0, time.UTC)
	now, at := start.Add(time.Minute), start.Add(30*time.Second)
	for _, c := range []struct {
		name string
		edit func(*Progress, *SuppliedWant)
	}{
		{"another archive ID", func(p *Progress, _ *SuppliedWant) { p.ArchiveID = "0d0d0d0d-1111-4222-8333-444444444444" }},
		{"another version ID", func(p *Progress, _ *SuppliedWant) { p.Remote.VersionID = "v0" }},
		{"another request ID", func(p *Progress, _ *SuppliedWant) { p.Remote.RequestID = "upr_" + strings.Repeat("b", 26) }},
		{"a SHA-256 other than root's kept copy's", func(_ *Progress, w *SuppliedWant) { w.SHA256 = strings.Repeat("b", 64) }},
		{"a credential file's check", func(p *Progress, _ *SuppliedWant) { p.Remote.Source = SourceCredentialFile }},
		{"no source", func(p *Progress, _ *SuppliedWant) { p.Remote.Source = "" }},
		{"a failed check", func(p *Progress, _ *SuppliedWant) { p.Remote.KeyMatch = false }},
		{"no confirmation", func(p *Progress, _ *SuppliedWant) { p.Confirmed = nil }},
		{"no remote check", func(p *Progress, _ *SuppliedWant) { p.Remote = nil }},
		{"an unreadable time", func(p *Progress, _ *SuppliedWant) { p.Remote.CheckedAt = "soon" }},
	} {
		t.Run(c.name, func(t *testing.T) {
			p, w := suppliedRecord(at), suppliedWant(start, now)
			if err := w.Check(p); err != nil {
				t.Fatalf("the unedited record: %v", err)
			}
			c.edit(p, &w)
			if err := w.Check(p); !errors.Is(err, ErrNotVerified) {
				t.Fatalf("passed: %v", err)
			}
		})
	}
}

// ParseProgress reads exactly: an unknown member or a member twice is
// refused, and so is a record over its bound.
func TestParseProgressIsExact(t *testing.T) {
	raw, _ := json.Marshal(suppliedRecord(time.Now()))
	if p, err := ParseProgress(raw); err != nil || p.Remote.Source != SourceSupplied {
		t.Fatalf("%+v %v", p, err)
	}
	for name, bad := range map[string][]byte{
		"an unknown member": append(raw[:len(raw)-1:len(raw)-1], []byte(`,"extra":1}`)...),
		"a member twice":    append(raw[:len(raw)-1:len(raw)-1], []byte(`,"state":"delivered"}`)...),
		"over its bound":    append(append(raw[:len(raw)-1:len(raw)-1], []byte(`,"warning":"`+strings.Repeat("x", MaxProgressBytes)+`"`)...), '}'),
	} {
		if _, err := ParseProgress(bad); err == nil {
			t.Fatalf("%s: accepted", name)
		}
	}
}
