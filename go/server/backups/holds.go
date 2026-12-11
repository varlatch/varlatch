// SPDX-License-Identifier: AGPL-3.0-or-later

package backups

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/varlatch/varlatch/go/lib/backup"
	"github.com/varlatch/varlatch/go/lib/backup/hosted"
)

// Local retention and disk pressure with hosted deliveries (ADR-0040, "Local
// retention" and "Disk pressure"). An archive whose hosted delivery is still
// to be settled is held beyond backup_keep, and one an operation depends on
// is held in every state. When space is short, held archives are evicted in a
// fixed order, and never one that was accepted, uploaded or is pending, one
// with an unreconciled announcement, or one an operation depends on.

// holdsByArchive is every progress record, by archive ID. A recheck holds its
// archive only while its destination is selected: an entry removed or no
// longer named without an unpair ends the hold, as an unpair does
// (markDetached), and a re-pair marks it again (reattach). The record on disk
// is left as it is (the follow-up clears it, stepWith); when the selection
// cannot be read, every recheck holds.
func (s *Service) holdsByArchive() map[string][]*hosted.Progress {
	records, bad, err := hosted.ListProgress(filepath.Join(s.dir, Dir), "")
	if err != nil {
		s.o.Log.Warn("backup: the hosted progress records cannot be read; every archive is kept", "error", err)
		return nil
	}
	selected, known := s.selectedKeys()
	out := map[string][]*hosted.Progress{}
	for _, p := range records {
		if p.Recheck && known && !selected[p.Identity()] {
			q := *p
			q.Recheck = false
			p = &q
		}
		out[p.ArchiveID] = append(out[p.ArchiveID], p)
	}
	for _, name := range bad {
		// A record that cannot be read holds its archive: never removed on
		// a guess.
		if id, _, ok := strings.Cut(name, ".hosted-"); ok {
			out[id] = append(out[id], &hosted.Progress{ArchiveID: id, State: hosted.StateQueued, Operation: &hosted.Operation{Kind: "unreadable-record"}})
		}
	}
	return out
}

// selectedKeys are the identity keys of the hosted destinations selected
// now (targets); known is false when the selection cannot be read.
func (s *Service) selectedKeys() (map[string]bool, bool) {
	targets, err := s.targets()
	if err != nil {
		return nil, false
	}
	out := map[string]bool{}
	for _, t := range targets {
		out[t.entry.IdentityKey()] = true
	}
	return out, true
}

func anyHeld(records []*hosted.Progress) bool {
	return slices.ContainsFunc(records, (*hosted.Progress).Held)
}

func anyProtected(records []*hosted.Progress) bool {
	return slices.ContainsFunc(records, (*hosted.Progress).Protected)
}

// evict removes an archive's file and marks its records evicted, with the
// free space at that moment.
func (s *Service) evict(id string, records []*hosted.Progress, free int64) error {
	if err := os.Remove(s.archivePath(id)); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	for _, p := range records {
		if !p.Underway() {
			continue
		}
		p.State, p.Warning = hosted.StateEvicted, fmt.Sprintf("evicted from this host for space (%s free); it was never delivered", size(free))
		_ = s.save(p)
	}
	s.o.Log.Warn("backup: an archive awaiting hosted delivery was evicted for space", "archiveId", id)
	return nil
}

// localArchive is a Go archive on the host, as retention sees it.
type localArchive struct {
	id        string
	createdAt string
}

// localArchives are the Go archives on the host with a readable status
// record, newest first.
func (s *Service) localArchives(backups string) []localArchive {
	var out []localArchive
	entries, _ := os.ReadDir(backups)
	for _, e := range entries {
		id, ok := strings.CutSuffix(e.Name(), ".vltbak")
		if !ok || !e.Type().IsRegular() || len(id) != 36 {
			continue
		}
		// Read bounded, never through a link or waiting on a pipe.
		r, err := backup.ReadStatusRecord(s.dir, id)
		if err != nil || !r.Go() {
			continue
		}
		out = append(out, localArchive{id, r.CreatedAt})
	}
	slices.SortStableFunc(out, func(a, b localArchive) int { return strings.Compare(b.createdAt, a.createdAt) })
	return out
}

// queuedBeyondKeep applies the hard limit: of the archives beyond
// backup_keep held only by routine queued deliveries, at most backup_keep
// are kept; the oldest others are evicted.
func (s *Service) queuedBeyondKeep(backups string, holds map[string][]*hosted.Progress) {
	keep := s.o.Config.BackupKeep
	archives := s.localArchives(backups)
	if len(archives) <= keep {
		return
	}
	held := 0
	for _, a := range archives[keep:] {
		records := holds[a.id]
		if !anyHeld(records) || anyProtected(records) {
			continue
		}
		if held++; held > keep {
			free, _ := s.o.FreeSpace(backups)
			if err := s.evict(a.id, records, free); err != nil {
				s.o.Log.Warn("backup: cannot evict an archive", "archiveId", a.id, "error", err)
			}
		}
	}
}

// reclaim is the disk-pressure step at the start of a run, after retain and
// before checkSpace: while free space is under what the run needs, or under
// 10% of the file system (a trigger, not a floor), held archives are evicted
// one at a time: first routine queued archives a newer delivery of their
// destination superseded, oldest first; then other queued archives, oldest
// first, never a destination's newest. It returns the archives still held,
// for a refusal's message.
func (s *Service) reclaim(backups string, need int64) []string {
	holds := s.holdsByArchive()
	if holds == nil && s.o.EvictSpool == nil {
		return nil
	}
	free, err := s.o.FreeSpace(backups)
	if err != nil {
		return nil
	}
	total := s.totalSpace(backups)
	short := func() bool { return free < need || total > 0 && free < total/10 }
	if short() && s.o.EvictSpool != nil {
		if _, err := s.o.EvictSpool(); err != nil {
			s.o.Log.Warn("backup: cannot evict replication spool", "error", err)
		} else {
			f, err := s.o.FreeSpace(backups)
			if err != nil {
				return nil
			}
			free = f
		}
	}
	if holds == nil {
		return nil
	}
	archives := s.localArchives(backups)
	newest := map[string]string{} // destination identity -> its newest held archive
	for _, a := range archives {
		for _, p := range holds[a.id] {
			if _, ok := newest[p.Identity()]; !ok {
				newest[p.Identity()] = a.id
			}
		}
	}
	type candidate struct {
		localArchive
		superseded, operator bool
	}
	var candidates []candidate
	for _, a := range archives {
		records := holds[a.id]
		if !anyHeld(records) || anyProtected(records) {
			continue
		}
		c := candidate{localArchive: a, superseded: true}
		for _, p := range records {
			c.operator = c.operator || p.Priority == hosted.Operator
			c.superseded = c.superseded && s.supersededFor(p, holds)
		}
		candidates = append(candidates, c)
	}
	// Superseded first; then the oldest; routine before operator at the
	// same age.
	slices.SortStableFunc(candidates, func(a, b candidate) int {
		if a.superseded != b.superseded {
			if a.superseded {
				return -1
			}
			return 1
		}
		if c := strings.Compare(a.createdAt, b.createdAt); c != 0 {
			return c
		}
		if a.operator != b.operator {
			if a.operator {
				return 1
			}
			return -1
		}
		return 0
	})
	for _, c := range candidates {
		if !short() {
			break
		}
		if !c.superseded && slices.ContainsFunc(holds[c.id], func(p *hosted.Progress) bool { return newest[p.Identity()] == c.id }) {
			continue
		}
		if err := s.evict(c.id, holds[c.id], free); err != nil {
			s.o.Log.Warn("backup: cannot evict an archive", "archiveId", c.id, "error", err)
			continue
		}
		if f, err := s.o.FreeSpace(backups); err == nil {
			free = f
		}
	}
	if short() {
		s.o.Log.Warn("backup: free space is under 10% of the data file system", "free", size(free))
	}
	var held []string
	for _, a := range s.localArchives(backups) {
		for _, p := range holds[a.id] {
			if p.Held() {
				held = append(held, fmt.Sprintf("%s (%s, %s)", a.id, p.State, holdReason(p)))
				break
			}
		}
	}
	return held
}

func holdReason(p *hosted.Progress) string {
	switch {
	case p.Operation != nil:
		return "an operation depends on it"
	case p.Unreconciled():
		return "its announcement is not reconciled"
	case p.Recheck:
		return "its delivery is being checked again with the hosted service"
	case p.Protected():
		return "accepted by the hosted service"
	}
	return "awaiting hosted delivery"
}

// supersededFor is whether a newer archive of p's destination is
// confirmed delivered.
func (s *Service) supersededFor(p *hosted.Progress, holds map[string][]*hosted.Progress) bool {
	for _, records := range holds {
		for _, q := range records {
			if q.Identity() == p.Identity() && q.State == hosted.StateDelivered && q.CreatedAt > p.CreatedAt {
				return true
			}
		}
	}
	return false
}

func (s *Service) totalSpace(dir string) int64 {
	f := s.o.TotalSpace
	if f == nil {
		f = totalSpace
	}
	n, err := f(dir)
	if err != nil {
		return 0
	}
	return n
}

// markDetached is unpair's step 3 in this daemon: the destination's
// records still under way become unpaired, each keeping its prior state.
// A delivered record awaiting a recheck no longer holds its archive (an
// unpair ends the destination's holds); a re-pair marks it again.
func (s *Service) markDetached(identityKey string) DetachCounts {
	var c DetachCounts
	records, _, err := hosted.ListProgress(filepath.Join(s.dir, Dir), identityKey)
	if err != nil {
		return c
	}
	for _, p := range records {
		if !p.Underway() {
			if p.Recheck {
				p.Recheck = false
				_ = s.save(p)
			}
			continue
		}
		switch p.State {
		case hosted.StateQueued:
			c.Queued++
		case hosted.StatePending:
			c.Pending++
		default:
			c.Accepted++
		}
		p.Prior, p.State = p.State, hosted.StateUnpaired
		_ = s.save(p)
	}
	return c
}

// reattach is a re-pair's effect on the records: for
// each destination now selected, its unpaired records whose archive is
// still here get their prior state back, and every delivered one is
// checked again with the service, whether or not its archive is still on
// this host (the question needs no bytes; one the service no longer has
// is never kept as delivered, and without a local copy it is lost at the
// service, which status warns of), unless its retention ended in the
// service's time (retentionOver); the destinations' standing answers
// (pair again, NOT_ENTITLED) and recorded waits are cleared. The caller
// holds the run lock.
func (s *Service) reattach() {
	entries, _ := os.ReadDir(filepath.Join(s.dir, Dir))
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), "hosted-") && strings.HasSuffix(e.Name(), ".state.json") {
			st := s.readState(strings.TrimSuffix(strings.TrimPrefix(e.Name(), "hosted-"), ".state.json"))
			st.PairAgain, st.NotEntitledUntil, st.Cutoff = "", "", ""
			s.writeState(strings.TrimSuffix(strings.TrimPrefix(e.Name(), "hosted-"), ".state.json"), st)
		}
	}
	targets, err := s.targets()
	if err != nil {
		return
	}
	for _, t := range targets {
		records, _, err := hosted.ListProgress(filepath.Join(s.dir, Dir), t.entry.IdentityKey())
		if err != nil {
			continue
		}
		for _, p := range records {
			here := present(s.archivePath(p.ArchiveID))
			changed := p.RetryAt != ""
			p.RetryAt = ""
			switch {
			case p.State == hosted.StateUnpaired && here && p.Prior != "":
				p.State, p.Prior = p.Prior, ""
			case p.State == hosted.StateDelivered:
				// Not once its retention ended in the service's time: the
				// service may have let it go then.
				p.Recheck = !s.retentionOver(p)
			case !changed:
				continue
			}
			_ = s.save(p)
		}
	}
	s.eng().mu.Lock()
	clear(s.eng().due)
	clear(s.eng().backoff)
	clear(s.eng().pending)
	s.eng().mu.Unlock()
	s.Wake()
}
