// SPDX-License-Identifier: AGPL-3.0-or-later

package backups

import (
	"context"
	"errors"
	"path/filepath"
	"sync"

	"github.com/varlatch/varlatch/go/lib/backup"
	"github.com/varlatch/varlatch/go/server/config"
)

// The running selection (ADR-0040 "Activation in the running daemon"):
// backup_destinations_file and backup_destination as varlatchd took them, at
// start, or from a reload that pair and unpair ask for through the control
// socket. A reload swaps these two only, under the run lock, so never during
// a run, a delivery or a remote check.

type selection struct {
	mu sync.Mutex
	// reloaded is set once a reload swapped the settings in; until then
	// they are the configuration's.
	reloaded   bool
	file, name string
}

// Selection is the running backup_destinations_file and
// backup_destination.
func (s *Service) Selection() (file, name string) {
	s.sel.mu.Lock()
	defer s.sel.mu.Unlock()
	if !s.sel.reloaded {
		return s.o.Config.BackupDestinationsFile, s.o.Config.BackupDestination
	}
	return s.sel.file, s.sel.name
}

// cloudProblem is why a managed container's Cloud settings are left out, nil
// when they are not: at the start, until a reload read them again, or their
// hosted destinations now.
func (s *Service) cloudProblem() error {
	s.sel.mu.Lock()
	reloaded := s.sel.reloaded
	s.sel.mu.Unlock()
	if err := s.o.Config.CloudError; err != nil && !reloaded {
		return err
	}
	return backup.CloudProblem()
}

// runningConfig is the configuration with the running selection, for an
// archive's configuration.json.
func (s *Service) runningConfig() *config.Config {
	c := *s.o.Config
	c.BackupDestinationsFile, c.BackupDestination = s.Selection()
	return &c
}

// setSelection swaps the running selection; the caller holds the run lock.
func (s *Service) setSelection(file, name string) {
	s.sel.mu.Lock()
	defer s.sel.mu.Unlock()
	s.sel.file, s.sel.name, s.sel.reloaded = file, name, true
}

// lockRuns waits for the run lock until ctx ends: no run, delivery or
// remote check is under way while it is held. A follow-up step holding it
// is cancelled rather than waited for.
func (s *Service) lockRuns(ctx context.Context) (func(), error) {
	if err := s.lockRun(ctx, true); err != nil {
		return nil, err
	}
	return s.running.Unlock, nil
}

// Reload is a reload's outcome.
type Reload struct {
	// Changed is whether the running selection changed.
	Changed bool `json:"changed"`
	// Restart lists the other settings whose value in varlatchd.conf
	// differs from the running one: they apply after a restart.
	Restart []string `json:"restart"`
}

// Activate is the end of pair and unpair, under the run lock: it clears the
// destinations' "pair again" state and wakes the delivery loop; with reload,
// it first swaps in backup_destinations_file and backup_destination as file
// (varlatchd.conf, read again and checked whole by the caller) names them.
// running are the running settings, against which the others are compared.
func (s *Service) Activate(ctx context.Context, reload *ReloadInput) (Reload, error) {
	var r Reload
	// Under the run lock in every case: reattach writes progress records.
	unlock, err := s.lockRuns(ctx)
	if err != nil {
		return r, err
	}
	defer unlock()
	if reload != nil {
		file, name := s.Selection()
		r.Changed = file != reload.File || name != reload.Name
		s.setSelection(reload.File, reload.Name)
		for _, k := range reload.Keys {
			if k == "backup_destinations_file" || k == "backup_destination" {
				continue
			}
			if reload.Running[k] != reload.Settings[k] {
				r.Restart = append(r.Restart, k)
			}
		}
	}
	if r.Restart == nil {
		r.Restart = []string{}
	}
	// A re-pair restores what an unpair ended, rechecks deliveries with
	// the service, clears "pair again", and wakes the follow-up.
	s.reattach()
	return r, nil
}

// ReloadInput is varlatchd.conf as read again: the two settings swapped
// in, and every setting's raw value beside the running ones.
type ReloadInput struct {
	File, Name        string
	Keys              []string
	Settings, Running map[string]string
}

// Detach is unpair's step 2 and 3 in this daemon: it waits for the run lock,
// so no new delivery to the destination starts (the detach record keeps it
// from being selected) and the one in flight has ended, then marks the
// destination's progress records unpaired. It returns how many were queued,
// accepted or pending.
func (s *Service) Detach(ctx context.Context, identityKey string) (DetachCounts, error) {
	unlock, err := s.lockRuns(ctx)
	if err != nil {
		return DetachCounts{}, err
	}
	defer unlock()
	// An upload the follow-up runs without the lock to this destination
	// ends first: the follow-up records it only after this, on the
	// unpaired record, which it leaves as it is. One that has not ended
	// within the wait fails the detach, the records unchanged: never a
	// success while a PUT may still be landing. An upload to another
	// destination goes on: this unpair is not its concern.
	if err := s.stopUpload(ctx, identityKey); err != nil {
		return DetachCounts{}, err
	}
	return s.markDetached(identityKey), nil
}

// DetachCounts are the records an unpair ended the hold of.
type DetachCounts struct {
	Queued   int `json:"queued"`
	Accepted int `json:"accepted"`
	Pending  int `json:"pending"`
}

// namedHosted is whether the named entry is a hosted one and, when it is,
// whether an unpair's detach record names it. A detach record that cannot
// be read is an error: no delivery starts then.
func (s *Service) namedHosted(file, name string) (hosted, detached bool, err error) {
	f, err := backup.ReadDestinations(file)
	if err != nil || !f.IsHosted(name) {
		return false, false, nil
	}
	h, err := f.Hosted(name)
	if err != nil {
		return true, false, err
	}
	stateDir := s.o.ConfigDir
	if stateDir == "" {
		stateDir = filepath.Dir(file)
	}
	d, err := backup.ReadDetach(stateDir)
	if err != nil {
		return true, false, err
	}
	return true, d.Names(h), nil
}

// hostedNamed is whether err is the S3 path asked for a hosted entry.
func hostedNamed(err error) bool {
	var h *backup.HostedNamedError
	return errors.As(err, &h)
}
