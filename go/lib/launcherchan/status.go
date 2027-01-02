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
	"time"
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
	Arch            string                `json:"arch,omitempty"`
	Mode            string                `json:"mode"`
	Signed          bool                  `json:"signed"`
	Unsigned        bool                  `json:"unsigned,omitempty"`
	SeedVersion     string                `json:"seedVersion,omitempty"`
	SeedNotice      string                `json:"seedNotice,omitempty"`
	PID             int                   `json:"pid,omitempty"`
	Sandbox         SandboxStatus         `json:"sandbox"`
	Runtime         RuntimeStatus         `json:"runtime"`
	Record          *RecordSummary        `json:"record,omitempty"`
	Accept          *AcceptStatus         `json:"accept,omitempty"`
	Child           ChildStatus           `json:"child"`
	Operation       *OperationStatus      `json:"operation,omitempty"`
	LastOperation   *LastOperationSummary `json:"lastOperation,omitempty"`
	Refusal         *RefusalStatus        `json:"refusal,omitempty"`
	Trust           *TrustStatus          `json:"trust,omitempty"`
	LastTrustUpdate *TrustUpdateSummary   `json:"lastTrustUpdate,omitempty"`
	Warnings        []string              `json:"warnings,omitempty"`
	UpdatedAt       string                `json:"updatedAt,omitempty"`
}

// AcceptStatus reports whether VARLATCH_RELEASES_ACCEPT is set in the
// launcher's environment at start and whether it was already consumed
// (ADR-0076 Decision 4 Option A, L4).
type AcceptStatus struct {
	Version           string `json:"version"`
	Valid             bool   `json:"valid"`
	Used              bool   `json:"used"`
	OperationID       string `json:"operationId,omitempty"`
	UsedAt            string `json:"usedAt,omitempty"`
	SnapshotArchiveID string `json:"snapshotArchiveId,omitempty"`
	SnapshotSHA256    string `json:"snapshotSha256,omitempty"`
}

// PreviousSnapshotSummary summarizes the pre-upgrade snapshot associated with
// the current/previous release pair in record.json.
type PreviousSnapshotSummary struct {
	OperationID string `json:"operationId"`
	ArchiveID   string `json:"archiveId"`
	SHA256      string `json:"sha256"`
	Path        string `json:"path"`
	Class       string `json:"class,omitempty"`
	Offsite     string `json:"offsite,omitempty"`
}

// TrustStatus reports the launcher's Sigstore verification trust root state
// (ADR-0076 Decisions 10 & 11). Source is "built-in-root" while runtime
// trust/ is empty and "tuf" once a staged TUF update has been accepted.
type TrustStatus struct {
	Source    string `json:"source"`
	Version   int    `json:"version,omitempty"`
	ExpiresAt string `json:"expiresAt,omitempty"`
	Detail    string `json:"detail,omitempty"`
}

// TrustUpdateSummary records the most recent TUF trust update attempt
// (accepted or refused) so varlatchd can audit it once connected.
type TrustUpdateSummary struct {
	ID                string `json:"id"`
	OperationID       string `json:"operationId,omitempty"`
	RequestID         string `json:"requestId,omitempty"`
	Outcome           string `json:"outcome"` // "accepted" | "refused"
	OldVersion        int    `json:"oldVersion"`
	NewVersion        int    `json:"newVersion,omitempty"`
	ExpiresAt         string `json:"expiresAt,omitempty"`
	TrustedRootSHA256 string `json:"trustedRootSha256,omitempty"`
	Reason            string `json:"reason,omitempty"`
	At                string `json:"at"`
}

// OperationStatus reports an active or blocked operation (ADR-0076 Decisions 7 & 11).
type OperationStatus struct {
	ID                   string   `json:"id"`
	Kind                 string   `json:"kind"`
	RequestID            string   `json:"requestId,omitempty"`
	RequestSHA256        string   `json:"requestSha256,omitempty"`
	From                 string   `json:"from"`
	To                   string   `json:"to"`
	Class                string   `json:"class"`
	IrreversibleReasons  []string `json:"irreversibleReasons,omitempty"`
	AcceptVersion        string   `json:"acceptVersion,omitempty"`
	FromDigest           string   `json:"fromDigest,omitempty"`
	ToDigest             string   `json:"toDigest,omitempty"`
	ApprovalDeadline     string   `json:"approvalDeadline,omitempty"`
	Phase                string   `json:"phase"`
	StartedAt            string   `json:"startedAt,omitempty"`
	PhaseStartedAt       string   `json:"phaseStartedAt,omitempty"`
	AgeSeconds           int64    `json:"ageSeconds"`
	PhaseAgeSeconds      int64    `json:"phaseAgeSeconds"`
	PhaseDeadlineSeconds int64    `json:"phaseDeadlineSeconds,omitempty"`
	Overrun              bool     `json:"overrun,omitempty"`
	SwapIntent           bool     `json:"swapIntent,omitempty"`
	Blocked              bool     `json:"blocked,omitempty"`
	BlockedReason        string   `json:"blockedReason,omitempty"`
	UndoReason           string   `json:"undoReason,omitempty"`
	FinalizationPending  bool     `json:"finalizationPending,omitempty"`
	FinalizationError    string   `json:"finalizationError,omitempty"`
	SnapshotArchiveID    string   `json:"snapshotArchiveId,omitempty"`
	Warning              string   `json:"warning,omitempty"`
	// Offsite is "waived" for an upgrade without an off-site copy.
	Offsite string `json:"offsite,omitempty"`
}

// LastOperationSummary records the outcome of the most recent completed,
// undone, refused, cancelled, or interrupted operation for status display.
type LastOperationSummary struct {
	ID                string `json:"id"`
	Kind              string `json:"kind"`
	Class             string `json:"class,omitempty"`
	AcceptVersion     string `json:"acceptVersion,omitempty"`
	AcceptUsedAt      string `json:"acceptUsedAt,omitempty"`
	RequestID         string `json:"requestId,omitempty"`
	RequestSHA256     string `json:"requestSha256,omitempty"`
	From              string `json:"from"`
	To                string `json:"to"`
	Outcome           string `json:"outcome"`
	Reason            string `json:"reason,omitempty"`
	Warning           string `json:"warning,omitempty"`
	SnapshotArchiveID string `json:"snapshotArchiveId,omitempty"`
	SnapshotSHA256    string `json:"snapshotSha256,omitempty"`
	SnapshotPath      string `json:"snapshotPath,omitempty"`
	StartedAt         string `json:"startedAt,omitempty"`
	FinishedAt        string `json:"finishedAt,omitempty"`
	// Offsite is "waived" for an upgrade without an off-site copy.
	Offsite string `json:"offsite,omitempty"`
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
	Present          bool                     `json:"present"`
	Usable           bool                     `json:"usable"`
	Format           int                      `json:"format,omitempty"`
	Launcher         string                   `json:"launcher,omitempty"`
	Current          string                   `json:"current,omitempty"`
	Previous         string                   `json:"previous,omitempty"`
	PreviousSnapshot *PreviousSnapshotSummary `json:"previousSnapshot,omitempty"`
	Floor            string                   `json:"floor,omitempty"`
	Undone           []string                 `json:"undone,omitempty"`
	Accepted         []string                 `json:"accepted,omitempty"`
	Operation        bool                     `json:"operation,omitempty"`
	OperationID      string                   `json:"operationId,omitempty"`
	OperationPhase   string                   `json:"operationPhase,omitempty"`
	Reason           string                   `json:"reason,omitempty"`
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

// PreFlightDeadline is how long an operation may stay in phase verified,
// while varlatchd still serves, before it counts as overrun. The off-site
// backup and the check of its copy run there, paced so that requests stay fast,
// and end by themselves after 30 minutes; a shorter deadline would report an installation unhealthy, and a
// proxy that follows the image's HEALTHCHECK would stop sending it requests,
// only because its backup takes a few minutes.
const PreFlightDeadline = 35 * time.Minute

// OverrunAt is whether the operation has overrun its phase at now. Launchers
// before 0.64.0 gave phase verified 2 minutes; the launcher is the image's,
// so one may run beside a newer varlatchd: that phase is judged here.
func (op *OperationStatus) OverrunAt(now time.Time) bool {
	if op.Overrun && op.Phase == "verified" {
		if at, err := time.Parse(time.RFC3339, op.PhaseStartedAt); err == nil {
			return now.Sub(at) > PreFlightDeadline
		}
	}
	return op.Overrun
}
