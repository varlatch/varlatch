// SPDX-License-Identifier: Apache-2.0

package hosted

import (
	"fmt"
	"strings"
	"time"
)

// A hosted destination's summary ("backup status" and "doctor"): what its
// progress records and its standing answers say, for status, doctor and the
// dashboard. It holds no credential and no URL.

// Summary is one hosted destination's.
type Summary struct {
	Name            string `json:"name"`
	Named           bool   `json:"named"`
	Endpoint        string `json:"endpoint"`
	InstallationRef string `json:"installationRef"`
	// ArchiveStore is whether an archive store is pinned (an Archive Read
	// Key can be used).
	ArchiveStore bool `json:"archiveStore"`
	// PairAgain is the code that stopped the destination until it is
	// paired again (CREDENTIAL_REVOKED, INVALID_CREDENTIAL); "" when none.
	PairAgain string `json:"pairAgain,omitempty"`
	// NotEntitled is the service's NOT_ENTITLED cutoff, sanitized, when it
	// stopped the destination ("-" when it gave none).
	NotEntitled string `json:"notEntitled,omitempty"`
	// CredentialAcceptedAt is the host's clock at the last answer that
	// accepted the Delivery Credential.
	CredentialAcceptedAt string `json:"credentialAcceptedAt,omitempty"`
	// LastConfirmed is the newest confirmed delivery: its archive and the
	// host's clock when the confirmation arrived.
	LastConfirmedArchive string `json:"lastConfirmedArchive,omitempty"`
	LastConfirmedAt      string `json:"lastConfirmedAt,omitempty"`
	// LastRemoteCheck is the newest retrieval and restore check of this
	// destination's copy (exact version), and whether it passed.
	LastRemoteCheckArchive string `json:"lastRemoteCheckArchive,omitempty"`
	LastRemoteCheckAt      string `json:"lastRemoteCheckAt,omitempty"`
	LastRemoteCheckPassed  bool   `json:"lastRemoteCheckPassed,omitempty"`
	// States counts the records by state.
	States map[string]int `json:"states"`
	// Unreconciled counts announcements with no recorded answer.
	Unreconciled int `json:"unreconciled,omitempty"`
	// Held and HeldBytes are the archives held on this host for a hosted
	// delivery (beyond backup_keep when there are more).
	Held      int   `json:"held"`
	HeldBytes int64 `json:"heldBytes"`
	// PendingOverWindow counts archives pending past their retry window.
	PendingOverWindow int `json:"pendingOverWindow,omitempty"`
	// Unreadable counts records that cannot be read (their archives are
	// held).
	Unreadable int `json:"unreadable,omitempty"`
	// OldestCreatedAt is the oldest record's archive's creation.
	OldestCreatedAt string `json:"oldestCreatedAt,omitempty"`
}

// Summarize fills the summary's record-derived members from records and the
// unreadable ones (bad), judged at serviceNow: the service's clock as the
// host estimates it, since a retry window's end is the service's timestamp.
func (s *Summary) Summarize(records []*Progress, bad []string, serviceNow time.Time) {
	s.States = map[string]int{}
	s.Unreadable = len(bad)
	var confirmedAt, checkedAt time.Time
	for _, p := range records {
		s.States[p.State]++
		if s.OldestCreatedAt == "" || p.CreatedAt < s.OldestCreatedAt {
			s.OldestCreatedAt = p.CreatedAt
		}
		if p.Unreconciled() {
			s.Unreconciled++
		}
		if p.Held() {
			s.Held++
			s.HeldBytes += p.Size
		}
		if p.State == StatePending && p.RetryWindowEndsAt != "" {
			if end, ok := ParseTimestamp(p.RetryWindowEndsAt); ok && serviceNow.After(end) {
				s.PendingOverWindow++
			}
		}
		if p.State == StateDelivered && p.Confirmed != nil {
			if t, ok := ParseTimestamp(p.Confirmed.ConfirmedAt); ok && t.After(confirmedAt) {
				confirmedAt, s.LastConfirmedArchive, s.LastConfirmedAt = t, p.ArchiveID, p.Confirmed.ConfirmedAt
			}
		}
		if rc := p.Remote; rc != nil && p.Confirmed != nil && rc.VersionID == p.Confirmed.VersionID && rc.SHA256 == p.SHA256 {
			if t, ok := ParseTimestamp(rc.CheckedAt); ok && t.After(checkedAt) {
				checkedAt, s.LastRemoteCheckArchive, s.LastRemoteCheckAt, s.LastRemoteCheckPassed = t, p.ArchiveID, rc.CheckedAt, rc.Passed()
			}
		}
	}
}

// Underway counts the archives still to be settled.
func (s Summary) Underway() int {
	return s.States[StateQueued] + s.States[StateAccepted] + s.States[StateUploaded] + s.States[StatePending]
}

// Thresholds of the warnings (Decision 6).
const (
	// DeliveryMaxAge is how old the newest confirmed delivery may be (the
	// service's own alert: 26 hours by default).
	DeliveryMaxAge = 26 * time.Hour
	// RemoteCheckMaxAge is how old the newest remote check may be, once
	// one was made.
	RemoteCheckMaxAge = 30 * 24 * time.Hour
)

// Warnings are the destination's warnings at now (backup status and doctor):
// "pair again", NOT_ENTITLED, archives pending past their window, lost,
// refused or skipped, and an old remote check. A destination that was never
// checked remotely is not warned about: a Delivery Credential never reads,
// and the service sends the 30-day reminder.
func (s Summary) Warnings(now time.Time) []string {
	var w []string
	if s.PairAgain != "" {
		w = append(w, fmt.Sprintf("the hosted destination %s refused the Delivery Credential (%s): pair again: sudo varlatch admin backup pair --name %s", s.Name, s.PairAgain, s.Name))
	}
	if s.NotEntitled != "" {
		cut := ""
		if s.NotEntitled != "-" {
			cut = " (cutoff " + s.NotEntitled + ")"
		}
		w = append(w, fmt.Sprintf("the hosted destination %s is not delivering: the account has no active plan for it%s; see the portal", s.Name, cut))
	}
	if s.PendingOverWindow > 0 {
		w = append(w, fmt.Sprintf("the hosted destination %s: %d archives pending longer than their retry window", s.Name, s.PendingOverWindow))
	}
	if n := s.States[StateLostAtService]; n > 0 {
		w = append(w, fmt.Sprintf("the hosted destination %s: %d archives have no hosted copy (the service no longer knows them)", s.Name, n))
	}
	if n := s.States[StateLostLocally]; n > 0 {
		w = append(w, fmt.Sprintf("the hosted destination %s: %d archives were removed from this host before their hosted delivery", s.Name, n))
	}
	if n := s.States[StateRefused]; n > 0 {
		w = append(w, fmt.Sprintf("the hosted destination %s: %d archives were refused and will not be delivered", s.Name, n))
	}
	if n := s.States[StateSkipped]; n > 0 {
		w = append(w, fmt.Sprintf("the hosted destination %s: %d archives were skipped, superseded by a newer delivered one", s.Name, n))
	}
	if s.Unreadable > 0 {
		w = append(w, fmt.Sprintf("the hosted destination %s: %d progress records cannot be read (their archives are kept)", s.Name, s.Unreadable))
	}
	if t, ok := ParseTimestamp(s.LastRemoteCheckAt); ok && now.Sub(t) > RemoteCheckMaxAge {
		w = append(w, fmt.Sprintf("the hosted destination %s's copy was last checked remotely %s, over 30 days ago", s.Name, s.LastRemoteCheckAt))
	}
	return w
}

// Describe is a one-line account of the destination, for doctor.
func (s Summary) Describe() string {
	var parts []string
	if s.LastConfirmedAt != "" {
		parts = append(parts, "last confirmed delivery "+s.LastConfirmedAt+" ("+s.LastConfirmedArchive+")")
	} else {
		parts = append(parts, "no confirmed delivery yet")
	}
	if s.CredentialAcceptedAt != "" {
		parts = append(parts, "credential last accepted "+s.CredentialAcceptedAt)
	}
	if s.LastRemoteCheckAt != "" {
		res := "passed"
		if !s.LastRemoteCheckPassed {
			res = "FAILED"
		}
		parts = append(parts, "last remote check "+s.LastRemoteCheckAt+" ("+res+")")
	} else {
		parts = append(parts, "no remote check yet")
	}
	return strings.Join(parts, "; ")
}
