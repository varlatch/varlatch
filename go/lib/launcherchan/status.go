// SPDX-License-Identifier: Apache-2.0

package launcherchan

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
)

// StatusFile is the display-only status file the launcher writes atomically
// into the data directory (ADR-0076 Decisions 2, 3, 11).
const StatusFile = "launcher-status.json"

// MaxStatusBytes bounds reads of launcher-status.json.
const MaxStatusBytes = 64 << 10

// Status is the launcher's current status, served read-only over its health
// socket (`launcher health` / `launcher status`) and written to
// launcher-status.json for display (e.g., `varlatchd admin doctor`).
//
// Top-level healthy/state/launcherVersion/mode/signed/unsigned/seedVersion/pid
// preserve the L1 HealthReport JSON contract.
type Status struct {
	Healthy         bool                  `json:"healthy"`
	State           string                `json:"state"`
	LauncherVersion string                `json:"launcherVersion"`
	Mode            string                `json:"mode"`
	Signed          bool                  `json:"signed"`
	Unsigned        bool                  `json:"unsigned,omitempty"`
	SeedVersion     string                `json:"seedVersion,omitempty"`
	SeedNotice      string                `json:"seedNotice,omitempty"`
	PID             int                   `json:"pid,omitempty"`
	Sandbox         SandboxStatus         `json:"sandbox"`
	Runtime         RuntimeStatus         `json:"runtime"`
	Record          *RecordSummary        `json:"record,omitempty"`
	Child           ChildStatus           `json:"child"`
	Operation       *OperationStatus      `json:"operation,omitempty"`
	LastOperation   *LastOperationSummary `json:"lastOperation,omitempty"`
	Refusal         *RefusalStatus        `json:"refusal,omitempty"`
	Trust           *TrustStatus          `json:"trust,omitempty"`
	Warnings        []string              `json:"warnings,omitempty"`
	UpdatedAt       string                `json:"updatedAt,omitempty"`
}

// TrustStatus reports the launcher's Sigstore verification trust root state
// (ADR-0076 Decisions 10 & 11). Until L5 adds TUF updates, Source is
// "built-in-root" and Detail is "built-in root".
type TrustStatus struct {
	Source    string `json:"source"`
	Version   int    `json:"version,omitempty"`
	ExpiresAt string `json:"expiresAt,omitempty"`
	Detail    string `json:"detail,omitempty"`
}

// OperationStatus reports an active or blocked operation (ADR-0076 Decisions 7 & 11).
type OperationStatus struct {
	ID                   string `json:"id"`
	Kind                 string `json:"kind"`
	RequestID            string `json:"requestId,omitempty"`
	RequestSHA256        string `json:"requestSha256,omitempty"`
	From                 string `json:"from"`
	To                   string `json:"to"`
	Class                string `json:"class"`
	Phase                string `json:"phase"`
	StartedAt            string `json:"startedAt,omitempty"`
	PhaseStartedAt       string `json:"phaseStartedAt,omitempty"`
	AgeSeconds           int64  `json:"ageSeconds"`
	PhaseAgeSeconds      int64  `json:"phaseAgeSeconds"`
	PhaseDeadlineSeconds int64  `json:"phaseDeadlineSeconds,omitempty"`
	Overrun              bool   `json:"overrun,omitempty"`
	SwapIntent           bool   `json:"swapIntent,omitempty"`
	Blocked              bool   `json:"blocked,omitempty"`
	BlockedReason        string `json:"blockedReason,omitempty"`
	UndoReason           string `json:"undoReason,omitempty"`
	FinalizationPending  bool   `json:"finalizationPending,omitempty"`
	FinalizationError    string `json:"finalizationError,omitempty"`
	SnapshotArchiveID    string `json:"snapshotArchiveId,omitempty"`
}

// LastOperationSummary records the outcome of the most recent completed,
// undone, refused, cancelled, or interrupted operation for status display.
type LastOperationSummary struct {
	ID                string `json:"id"`
	Kind              string `json:"kind"`
	RequestID         string `json:"requestId,omitempty"`
	RequestSHA256     string `json:"requestSha256,omitempty"`
	From              string `json:"from"`
	To                string `json:"to"`
	Outcome           string `json:"outcome"`
	Reason            string `json:"reason,omitempty"`
	SnapshotArchiveID string `json:"snapshotArchiveId,omitempty"`
	SnapshotSHA256    string `json:"snapshotSha256,omitempty"`
	StartedAt         string `json:"startedAt,omitempty"`
	FinishedAt        string `json:"finishedAt,omitempty"`
}

// SandboxStatus reports Landlock availability and enforcement.
type SandboxStatus struct {
	Available bool   `json:"available"`
	Active    bool   `json:"active"`
	Required  bool   `json:"required"`
	ABI       int    `json:"abi"`
	Reason    string `json:"reason,omitempty"`
}

// RuntimeStatus reports the state of /var/lib/varlatch-runtime.
type RuntimeStatus struct {
	Mounted    bool    `json:"mounted"`
	Separate   bool    `json:"separate"`
	Writable   bool    `json:"writable"`
	Executable bool    `json:"executable"`
	FreeBytes  *uint64 `json:"freeBytes,omitempty"`
	Reason     string  `json:"reason,omitempty"`
}

// RecordSummary is a display summary of /var/lib/varlatch-runtime/record.json.
type RecordSummary struct {
	Present        bool     `json:"present"`
	Usable         bool     `json:"usable"`
	Format         int      `json:"format,omitempty"`
	Launcher       string   `json:"launcher,omitempty"`
	Current        string   `json:"current,omitempty"`
	Previous       string   `json:"previous,omitempty"`
	Floor          string   `json:"floor,omitempty"`
	Undone         []string `json:"undone,omitempty"`
	Accepted       []string `json:"accepted,omitempty"`
	Operation      bool     `json:"operation,omitempty"`
	OperationID    string   `json:"operationId,omitempty"`
	OperationPhase string   `json:"operationPhase,omitempty"`
	Reason         string   `json:"reason,omitempty"`
}

// ChildStatus reports the supervised server child's state.
type ChildStatus struct {
	State         string `json:"state"`
	PID           int    `json:"pid,omitempty"`
	Version       string `json:"version,omitempty"`
	SchemaVersion int64  `json:"schemaVersion,omitempty"`
	ChannelActive bool   `json:"channelActive,omitempty"`
	Healthy       bool   `json:"healthy"`
	HealthDetail  string `json:"healthDetail,omitempty"`
	LastCheckAt   string `json:"lastCheckAt,omitempty"`
}

// RefusalStatus explains why the launcher refused to start a child and what
// the operator should do.
type RefusalStatus struct {
	Code   string `json:"code"`
	Reason string `json:"reason"`
	Remedy string `json:"remedy,omitempty"`
}

// ReadStatusFile reads and parses <dataDir>/launcher-status.json, bounded to
// MaxStatusBytes. Returns (nil, nil) when the file does not exist.
func ReadStatusFile(dataDir string) (*Status, error) {
	path := filepath.Join(dataDir, StatusFile)
	fi, err := os.Lstat(path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if !fi.Mode().IsRegular() {
		return nil, fmt.Errorf("%s is not a regular file", path)
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	ffi, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !ffi.Mode().IsRegular() {
		return nil, fmt.Errorf("%s is not a regular file", path)
	}
	raw, err := io.ReadAll(io.LimitReader(f, MaxStatusBytes+1))
	if err != nil {
		return nil, err
	}
	if len(raw) > MaxStatusBytes {
		return nil, fmt.Errorf("%s exceeds %d bytes", path, MaxStatusBytes)
	}
	var st Status
	if err := json.Unmarshal(raw, &st); err != nil {
		return nil, fmt.Errorf("parsing %s: %w", path, err)
	}
	return &st, nil
}
