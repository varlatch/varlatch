// SPDX-License-Identifier: Apache-2.0

package hosted

import (
	"strings"
	"testing"
	"time"
)

func TestSummary(t *testing.T) {
	now := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	ts := func(d time.Duration) string { return FormatTimestamp(now.Add(d)) }
	records := []*Progress{
		{ArchiveID: "a", State: StateDelivered, Size: 10, SHA256: strings.Repeat("a", 64), CreatedAt: ts(-50 * time.Hour),
			Confirmed: &Confirmed{VersionID: "v1", ConfirmedAt: ts(-49 * time.Hour)},
			Remote:    &RemoteCheck{VersionID: "v1", SHA256: strings.Repeat("a", 64), Integrity: true, Compatibility: true, KeyMatch: true, CheckedAt: ts(-31 * 24 * time.Hour)}},
		{ArchiveID: "b", State: StateDelivered, Size: 10, SHA256: strings.Repeat("b", 64), CreatedAt: ts(-2 * time.Hour),
			Confirmed: &Confirmed{VersionID: "v2", ConfirmedAt: ts(-time.Hour)},
			// A check of another version never counts.
			Remote: &RemoteCheck{VersionID: "v9", SHA256: strings.Repeat("b", 64), Integrity: true, Compatibility: true, KeyMatch: true, CheckedAt: ts(-time.Minute)}},
		{ArchiveID: "c", State: StatePending, Size: 20, CreatedAt: ts(-time.Hour), RetryWindowEndsAt: ts(-time.Minute)},
		{ArchiveID: "d", State: StateQueued, Size: 30, CreatedAt: ts(-time.Minute), Announce: &Announce{ID: "x", Sent: true}},
		{ArchiveID: "e", State: StateLostAtService, CreatedAt: ts(-3 * time.Hour)},
	}
	s := Summary{Name: "hosted"}
	s.Summarize(records, []string{"bad"}, now)
	if s.LastConfirmedArchive != "b" || s.LastRemoteCheckArchive != "a" || !s.LastRemoteCheckPassed || s.Held != 2 || s.HeldBytes != 50 ||
		s.Unreconciled != 1 || s.PendingOverWindow != 1 || s.Unreadable != 1 || s.Underway() != 2 || s.OldestCreatedAt != ts(-50*time.Hour) {
		t.Fatalf("%+v", s)
	}
	w := strings.Join(s.Warnings(now), "\n")
	for _, want := range []string{"pending longer than their retry window", "no hosted copy", "cannot be read", "over 30 days ago"} {
		if !strings.Contains(w, want) {
			t.Errorf("%q not in %q", want, w)
		}
	}
	s.PairAgain, s.NotEntitled = "CREDENTIAL_REVOKED", "-"
	w = strings.Join(s.Warnings(now), "\n")
	if !strings.Contains(w, "pair again: sudo varlatch admin backup pair --name hosted") || !strings.Contains(w, "no active plan") {
		t.Fatalf("%q", w)
	}
}
