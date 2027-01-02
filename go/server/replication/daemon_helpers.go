// SPDX-License-Identifier: AGPL-3.0-or-later

package replication

import (
	"context"
	"errors"
	"os"
	"time"

	"github.com/varlatch/varlatch/go/lib/backup"
	"github.com/varlatch/varlatch/go/lib/storage/wal"
)

// OfflineStatus reads replication.json (and state.json when enabled) without
// opening the database or creating any files.
func OfflineStatus(configDir, dataDir string) Status {
	cfg, exists, err := LoadConfig(configDir)
	if err != nil {
		return Status{Capture: "off", Shipping: "stopped", Reason: "invalid_config", ReasonText: err.Error()}
	}
	if !exists || !cfg.Enabled {
		return Status{Capture: "off", Shipping: "stopped", Reason: ReasonReplicationDisabled, ReasonText: "replication is disabled"}
	}
	st := Status{Enabled: true, Capture: "off", Shipping: "stopped", Reason: "daemon_not_running", ReasonText: "varlatchd is not running"}
	if !cfg.Capture {
		st.Reason, st.ReasonText = ReasonCaptureDisabledByOperator, "capture turned off by operator; shipping stopped"
	}
	if dataDir != "" {
		if cs, lerr := NewLeafStore(dataDir).LoadState(); lerr == nil && !cs.ChainID.IsZero() {
			st.ChainID, st.LastSeq, st.Broken = cs.ChainID.String(), cs.LastSeq, cs.Broken
		}
	}
	return st
}

// ReloadConfig re-reads <ConfigDir>/replication.json and replica-credential.json
// and applies the enabled, destination, and capture state live.
func (s *Service) ReloadConfig(_ context.Context) error {
	s.opMu.Lock()
	defer func() { s.refreshSnapshotLocked(); s.opMu.Unlock() }()
	cfg, exists, err := LoadConfig(s.opts.ConfigDir)
	if err != nil {
		return err
	}
	if !exists || !cfg.Enabled {
		s.enabled, s.captureWanted, s.operatorOff, s.needBase = false, false, true, true
		s.enabledFlag.Store(false)
		s.cred = credState{}
		s.syncCredSnapLocked()
		s.disableCaptureLocked()
		return nil
	}
	if s.spool == nil {
		if ierr := s.initPipelineLocked(cfg.Capture); ierr != nil {
			return ierr
		}
	}
	s.enabled = true
	s.enabledFlag.Store(true)
	s.destination = cfg.Destination
	if s.shipState.BaseTooLargePadded > 0 {
		if err := s.retireOversizedBaseLocked(); err != nil {
			return err
		}
	}
	next := s.shipState
	next.PairOrEnrolNeeded, next.NotEntitledReason, next.NotEntitledCutoff = "", "", ""
	next.PauseReason, next.PauseText, next.BaseTooLargePadded, next.BaseTooLargePages = "", "", 0, 0
	if err := s.commitShipStateLocked(next); err != nil {
		return err
	}
	s.backoffAttempts, s.backoffUntil = 0, time.Time{}
	s.inspectCredentialLocked()
	return s.setCaptureLocked(cfg.Capture)
}

// LoadResumeCursor returns the saved WAL cursor for an unbroken chain without creating files.
func LoadResumeCursor(dataDir string) *wal.Cursor {
	if st, err := NewLeafStore(dataDir).LoadState(); dataDir != "" && err == nil && !st.Broken && !st.ChainID.IsZero() && st.Cursor.Valid {
		cp := st.Cursor
		return &cp
	}
	return nil
}

// LoadBEKFile reads a Backup Encryption Key file for replication sealing.
func LoadBEKFile(path string) (backup.BEK, error) {
	if path == "" {
		return backup.BEK{}, errors.New("replication: backup_key_file is not configured")
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return backup.BEK{}, err
	}
	defer clear(raw)
	key, err := backup.ParseKey(string(raw))
	if err != nil {
		return backup.BEK{}, err
	}
	defer clear(key)
	return backup.KeyBEK(key)
}
