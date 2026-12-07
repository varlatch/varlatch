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
	Healthy         bool           `json:"healthy"`
	State           string         `json:"state"`
	LauncherVersion string         `json:"launcherVersion"`
	Mode            string         `json:"mode"`
	Signed          bool           `json:"signed"`
	Unsigned        bool           `json:"unsigned,omitempty"`
	SeedVersion     string         `json:"seedVersion,omitempty"`
	SeedNotice      string         `json:"seedNotice,omitempty"`
	PID             int            `json:"pid,omitempty"`
	Sandbox         SandboxStatus  `json:"sandbox"`
	Runtime         RuntimeStatus  `json:"runtime"`
	Record          *RecordSummary `json:"record,omitempty"`
	Child           ChildStatus    `json:"child"`
	Refusal         *RefusalStatus `json:"refusal,omitempty"`
	Warnings        []string       `json:"warnings,omitempty"`
	UpdatedAt       string         `json:"updatedAt,omitempty"`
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
	Mounted    bool   `json:"mounted"`
	Separate   bool   `json:"separate"`
	Writable   bool   `json:"writable"`
	Executable bool   `json:"executable"`
	Reason     string `json:"reason,omitempty"`
}

// RecordSummary is a display summary of /var/lib/varlatch-runtime/record.json.
type RecordSummary struct {
	Present   bool     `json:"present"`
	Usable    bool     `json:"usable"`
	Format    int      `json:"format,omitempty"`
	Launcher  string   `json:"launcher,omitempty"`
	Current   string   `json:"current,omitempty"`
	Previous  string   `json:"previous,omitempty"`
	Floor     string   `json:"floor,omitempty"`
	Undone    []string `json:"undone,omitempty"`
	Accepted  []string `json:"accepted,omitempty"`
	Operation bool     `json:"operation,omitempty"`
	Reason    string   `json:"reason,omitempty"`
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
