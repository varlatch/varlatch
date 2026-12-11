// SPDX-License-Identifier: AGPL-3.0-or-later

package backups

import (
	"encoding/json"
	"fmt"
	"path/filepath"

	"github.com/varlatch/varlatch/go/lib/backup"
	"github.com/varlatch/varlatch/go/lib/backup/hosted"
)

// backup status with its hosted detail ("backup status"): the status record
// keeps its format member for member, so the change is in the answer only,
// additive in the API (varlatchd admin backup status, and GET
// /v1/installation/backups for the dashboard):
//
//   - a top-level destinations list: each with its name, kind (s3 or
//     hosted) and whether it is the named or the additional one;
//   - per archive, for each hosted destination, hosted: the state, the
//     confirmed version, retainUntil, deliveredAt, the host's time of the
//     confirmation, the last error code and the remote check;
//   - the hosted destinations' warnings (Summary.Warnings), and one while
//     an additional hosted destination's copy of the newest archive is
//     behind.
//
// With no hosted destination selected the answer is exactly the status
// (no member added), as before.

// DestinationStatus is one destination of the answer.
type DestinationStatus struct {
	Name string `json:"name"`
	// Kind is "s3" or "hosted"; Role "named" or "additional".
	Kind string `json:"kind"`
	Role string `json:"role"`
	// Hosted is a hosted destination's summary.
	Hosted *hosted.Summary `json:"hosted,omitempty"`
}

// ArchiveHosted is one archive's delivery to one hosted destination.
type ArchiveHosted struct {
	Destination string `json:"destination"`
	State       string `json:"state"`
	VersionID   string `json:"versionId,omitempty"`
	RetainUntil string `json:"retainUntil,omitempty"`
	DeliveredAt string `json:"deliveredAt,omitempty"`
	ConfirmedAt string `json:"confirmedAt,omitempty"`
	LastError   string `json:"lastError,omitempty"`
	Warning     string `json:"warning,omitempty"`
	// RemoteCheckedAt and RemoteCheckPassed are the check of this exact
	// version, when one was made.
	RemoteCheckedAt   string `json:"remoteCheckedAt,omitempty"`
	RemoteCheckPassed *bool  `json:"remoteCheckPassed,omitempty"`
}

// ArchiveStatus is a status record with its hosted deliveries.
type ArchiveStatus struct {
	backup.StatusRecord
	Hosted []ArchiveHosted `json:"hosted,omitempty"`
}

// StatusAnswer is the status with its hosted detail.
type StatusAnswer struct {
	Archives           []ArchiveStatus       `json:"archives"`
	TypeScriptArchives []backup.StatusRecord `json:"typescriptArchives,omitempty"`
	Warnings           []string              `json:"warnings"`
	Destinations       []DestinationStatus   `json:"destinations,omitempty"`
}

// HostedSummaries are the selected hosted destinations' summaries, named
// one first (doctor's and status's). The progress records are read as the
// service's own user: in a running varlatchd, or offline as its owner.
func (s *Service) HostedSummaries() ([]hosted.Summary, error) {
	targets, err := s.targets()
	if err != nil {
		return nil, err
	}
	var out []hosted.Summary
	for _, t := range targets {
		out = append(out, s.summary(t))
	}
	return out, nil
}

func (s *Service) summary(t target) hosted.Summary {
	key := t.entry.IdentityKey()
	sum := hosted.Summary{Name: t.entry.Name, Named: t.named, Endpoint: t.entry.Origin(), InstallationRef: t.entry.InstallationRef,
		ArchiveStore: t.entry.ArchiveStore != nil}
	records, bad, err := hosted.ListProgress(filepath.Join(s.dir, Dir), key)
	if err != nil {
		bad = append(bad, "the backups directory: "+err.Error())
	}
	// A retry window's end is the service's time: judged by its clock.
	sum.Summarize(records, bad, s.serviceNow(key))
	st := s.readState(key)
	sum.PairAgain, sum.CredentialAcceptedAt = st.PairAgain, st.CredentialAcceptedAt
	if until, ok := hosted.ParseTimestamp(st.NotEntitledUntil); ok && s.o.Now().Before(until) {
		sum.NotEntitled = st.Cutoff
		if sum.NotEntitled == "" {
			sum.NotEntitled = "-"
		}
	}
	return sum
}

// StatusAnswer is Status with the hosted detail.
func (s *Service) StatusAnswer() (StatusAnswer, error) {
	st, err := s.Status()
	if err != nil {
		return StatusAnswer{}, err
	}
	a := StatusAnswer{TypeScriptArchives: st.TypeScriptArchives, Warnings: st.Warnings}
	for _, r := range st.Archives {
		a.Archives = append(a.Archives, ArchiveStatus{StatusRecord: r})
	}
	if a.Archives == nil {
		a.Archives = []ArchiveStatus{}
	}
	if a.Warnings == nil {
		a.Warnings = []string{}
	}
	targets, err := s.targets()
	if err != nil || len(targets) == 0 {
		return a, nil
	}
	file, name := s.Selection()
	if sel, err := backup.ReadSelection(file, name, s.stateDir(file)); err == nil && sel.S3 != nil {
		a.Destinations = append(a.Destinations, DestinationStatus{Name: name, Kind: "s3", Role: "named"})
	}
	now := s.o.Now()
	for _, t := range targets {
		sum := s.summary(t)
		role := "additional"
		if t.named {
			role = "named"
		}
		a.Destinations = append(a.Destinations, DestinationStatus{Name: t.entry.Name, Kind: "hosted", Role: role, Hosted: &sum})
		a.Warnings = append(a.Warnings, sum.Warnings(now)...)
		records, _, _ := hosted.ListProgress(filepath.Join(s.dir, Dir), t.entry.IdentityKey())
		by := map[string]*hosted.Progress{}
		for _, p := range records {
			by[p.ArchiveID] = p
		}
		for i := range a.Archives {
			p := by[a.Archives[i].ArchiveID]
			if p == nil {
				continue
			}
			a.Archives[i].Hosted = append(a.Archives[i].Hosted, archiveHosted(t.entry.Name, p))
		}
		// The additional destination's copy of the newest archive behind
		// (the named one's shows as "not delivered" already).
		if !t.named && len(a.Archives) > 0 {
			newest := a.Archives[0]
			if p := by[newest.ArchiveID]; p == nil || p.State != hosted.StateDelivered {
				state := "no delivery record"
				if p != nil {
					state = p.State
				}
				a.Warnings = append(a.Warnings, fmt.Sprintf("the hosted destination %s has not confirmed the newest archive %s (%s)", t.entry.Name, newest.ArchiveID, state))
			}
		}
	}
	return a, nil
}

func archiveHosted(dest string, p *hosted.Progress) ArchiveHosted {
	h := ArchiveHosted{Destination: dest, State: p.State, LastError: p.LastError, Warning: p.Warning}
	if c := p.Confirmed; c != nil {
		h.VersionID, h.RetainUntil, h.DeliveredAt, h.ConfirmedAt = c.VersionID, c.RetainUntil, c.DeliveredAt, c.ConfirmedAt
		if rc := p.Remote; rc != nil && rc.VersionID == c.VersionID && rc.SHA256 == p.SHA256 {
			passed := rc.Passed()
			h.RemoteCheckedAt, h.RemoteCheckPassed = rc.CheckedAt, &passed
		}
	}
	return h
}

// statusAnswerJSON is the answer as JSON (StatusJSON's).
func (s *Service) statusAnswerJSON() ([]byte, error) {
	a, err := s.StatusAnswer()
	if err != nil {
		return nil, err
	}
	return json.Marshal(a)
}
