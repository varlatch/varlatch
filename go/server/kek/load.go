// SPDX-License-Identifier: AGPL-3.0-or-later

// Package kek manages Root KEK versions, start-time key loading and
// relabelling, and online Root KEK rotation (ADR-0066 Decision 1).
package kek

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"strings"
	"time"

	"github.com/varlatch/varlatch/go/lib/envelope"
	"github.com/varlatch/varlatch/go/lib/preread"
	"github.com/varlatch/varlatch/go/server/db/query"
)

// VersionRow is one row of root_kek_versions with its parsed canary envelope.
type VersionRow struct {
	Version     int64
	Canary      envelope.Envelope
	CanaryRaw   string
	State       string
	CreatedAt   int64
	ActivatedAt sql.NullInt64
	RetiredAt   sql.NullInt64
}

// KeyFile is the result of reading one Root KEK file (root-kek or
// root-kek-next) before matching it against the installation's canaries.
type KeyFile struct {
	Path     string
	Present  bool
	Key      []byte
	ReadErr  error
	ParseErr error
}

// Clear zeroes any parsed key material in f.
func (f *KeyFile) Clear() {
	if f != nil && len(f.Key) > 0 {
		clear(f.Key)
		f.Key = nil
	}
}

// ReadKeyFile reads and parses a Root KEK file. A missing file returns
// Present: false with nil errors; an unreadable file (such as EACCES or a
// non-regular file) returns Present: true with ReadErr set, and a file whose
// contents do not parse as a 32-byte Root KEK returns Present: true with
// ParseErr set, so callers can decide whether the current rotation state
// requires that file (ADR-0066 1b).
func ReadKeyFile(path string) (KeyFile, error) {
	if path == "" {
		return KeyFile{}, nil
	}
	raw, err := preread.ReadKey(path)
	return parseKeyFile(path, raw, err), nil
}

// parseKeyFile is the KeyFile for what a read of path returned. It clears
// raw.
func parseKeyFile(path string, raw []byte, err error) KeyFile {
	defer clear(raw)
	if errors.Is(err, fs.ErrNotExist) {
		return KeyFile{Path: path}
	}
	if err != nil {
		return KeyFile{Path: path, Present: true, ReadErr: err}
	}
	k, err := envelope.ParseRootKEK(string(raw))
	if err != nil {
		return KeyFile{Path: path, Present: true, ParseErr: err}
	}
	return KeyFile{Path: path, Present: true, Key: k}
}

// LoadConfigError is a start-time key configuration error (exit 78): the
// installation was read, and the required Root KEK(s) for its rotation state
// are missing or do not open the installation's canary.
type LoadConfigError struct {
	Msg string
}

func (e *LoadConfigError) Error() string { return e.Msg }

// LoadResult is what Load verified and loaded into Ring.
type LoadResult struct {
	Ring           *envelope.KeyRing
	InstallationID string
	ActiveVersion  int64
	RotationState  string
	InFlight       *VersionRow
	Versions       []VersionRow
	PrimaryVersion int64
	NextVersion    int64
	NextPresent    bool
	NextWrong      bool
	StrayNext      bool
	LeftoverNext   bool
	ActiveFromNext bool
	Warnings       []string
}

// ReadVersions reads installation metadata and all rows of root_kek_versions.
// If root_kek_versions has no rows (a database written before schema 10), a
// synthetic active row from installation is returned.
func ReadVersions(ctx context.Context, db query.DBTX) (inst query.GetInstallationRow, activeCanary envelope.Envelope, rows []VersionRow, err error) {
	q := query.New(db)
	inst, err = q.GetInstallation(ctx)
	if err != nil {
		return inst, activeCanary, nil, err
	}
	if err := json.Unmarshal([]byte(inst.KekCanary), &activeCanary); err != nil {
		return inst, activeCanary, nil, fmt.Errorf("the installation's canary is not an envelope: %w", err)
	}
	dbRows, err := q.ListRootKEKVersions(ctx)
	if err != nil && !isNoSuchTable(err) {
		return inst, activeCanary, nil, err
	}
	for _, r := range dbRows {
		var c envelope.Envelope
		if err := json.Unmarshal([]byte(r.Canary), &c); err != nil {
			return inst, activeCanary, nil, fmt.Errorf("root_kek_versions version %d canary is not an envelope: %w", r.Version, err)
		}
		rows = append(rows, VersionRow{
			Version:     r.Version,
			Canary:      c,
			CanaryRaw:   r.Canary,
			State:       r.State,
			CreatedAt:   r.CreatedAt,
			ActivatedAt: r.ActivatedAt,
			RetiredAt:   r.RetiredAt,
		})
	}
	if len(rows) == 0 {
		rows = []VersionRow{{
			Version:   inst.RootKekVersion,
			Canary:    activeCanary,
			CanaryRaw: inst.KekCanary,
			State:     "active",
		}}
	}
	return inst, activeCanary, rows, nil
}

func isNoSuchTable(err error) bool {
	return err != nil && strings.Contains(err.Error(), "no such table")
}

// Load matches primary (root-kek) and next (root-kek-next) against the
// installation's root_kek_versions canaries and enforces ADR-0066 1b ("Which
// keys a start loads"). On a missing or wrong required key it returns a
// *LoadConfigError naming the rotation state and recovery command (never key
// material).
func Load(ctx context.Context, db query.DBTX, primary, next KeyFile) (LoadResult, error) {
	inst, activeCanary, rows, err := ReadVersions(ctx, db)
	if err != nil {
		return LoadResult{}, err
	}
	res := LoadResult{
		InstallationID: inst.ID,
		ActiveVersion:  inst.RootKekVersion,
		RotationState:  inst.KeyRotationState,
		Versions:       rows,
		NextPresent:    next.Present,
	}

	byVersion := make(map[int64]*VersionRow, len(rows))
	var inFlight *VersionRow
	for i := range rows {
		r := &rows[i]
		byVersion[r.Version] = r
		if r.State == "pending" || r.State == "aborting" {
			cp := *r
			inFlight = &cp
		}
	}
	res.InFlight = inFlight

	matchKey := func(k []byte) int64 {
		if len(k) == 0 {
			return 0
		}
		// Check the active canary first.
		if envelope.VerifyCanary(k, activeCanary, inst.ID) {
			return inst.RootKekVersion
		}
		for _, r := range rows {
			if r.Version == inst.RootKekVersion {
				continue
			}
			if envelope.VerifyCanary(k, r.Canary, inst.ID) {
				return r.Version
			}
		}
		return 0
	}

	if primary.Present && primary.ReadErr == nil && primary.ParseErr == nil {
		res.PrimaryVersion = matchKey(primary.Key)
	}
	if next.Present && next.ReadErr == nil && next.ParseErr == nil {
		res.NextVersion = matchKey(next.Key)
	}

	// Active version must be opened by either root-kek or root-kek-next.
	var activeKey []byte
	switch {
	case res.PrimaryVersion == inst.RootKekVersion:
		activeKey = primary.Key
	case res.NextVersion == inst.RootKekVersion:
		activeKey = next.Key
		res.ActiveFromNext = true
	default:
		return LoadResult{}, activeKeyMissingError(inst, rows, byVersion, primary, next, res.PrimaryVersion)
	}

	ring := envelope.NewKeyRing(inst.RootKekVersion, activeKey)
	var pendingVer, retiredVer int64
	aborting := inFlight != nil && inFlight.State == "aborting"

	needsBoth := inst.KeyRotationState == "rewrapping" || inst.KeyRotationState == "verifying" || aborting
	if needsBoth {
		if inFlight == nil {
			return LoadResult{}, &LoadConfigError{Msg: fmt.Sprintf(
				"a Root KEK rotation is in state %q (active version %d) with no pending or aborting version row: run varlatchd admin kek rotate status",
				inst.KeyRotationState, inst.RootKekVersion,
			)}
		}
		var nextKey []byte
		switch {
		case res.NextVersion == inFlight.Version:
			nextKey = next.Key
		case res.PrimaryVersion == inFlight.Version:
			nextKey = primary.Key
		default:
			stateLabel := inst.KeyRotationState
			if aborting {
				stateLabel = "aborting"
			}
			why := "root-kek-next is missing"
			switch {
			case next.Present && next.ReadErr != nil:
				why = fmt.Sprintf("root-kek-next cannot be read (%v)", next.ReadErr)
			case next.Present && next.ParseErr != nil:
				why = "root-kek-next does not hold a valid Root KEK"
			case next.Present:
				why = fmt.Sprintf("root-kek-next does not open version %d's canary", inFlight.Version)
			}
			return LoadResult{}, &LoadConfigError{Msg: fmt.Sprintf(
				"a rotation from %d to %d is %s and needs both keys; %s: restore version %d from escrow, then start again (varlatchd admin kek rotate status shows the state)",
				inst.RootKekVersion, inFlight.Version, stateLabel, why, inFlight.Version,
			)}
		}
		ring.SetKey(inFlight.Version, nextKey)
		pendingVer = inFlight.Version
	} else if inFlight != nil {
		// idle with a pending row: serving under active N still works even if
		// root-kek-next is missing or wrong; warn loudly and leave pendingVer
		// loaded only if root-kek-next matches it.
		switch {
		case res.NextVersion == inFlight.Version:
			ring.SetKey(inFlight.Version, next.Key)
			pendingVer = inFlight.Version
		case !next.Present:
			res.Warnings = append(res.Warnings, fmt.Sprintf(
				"a Root KEK rotation to version %d is pending, but root-kek-next is missing: serving under version %d; restore version %d or run varlatchd admin kek rotate abort",
				inFlight.Version, inst.RootKekVersion, inFlight.Version,
			))
		case next.ReadErr != nil:
			res.NextWrong = true
			res.Warnings = append(res.Warnings, fmt.Sprintf(
				"a Root KEK rotation to version %d is pending, but root-kek-next cannot be read (%v): ignoring it and serving under version %d; fix its permissions, restore version %d, or run varlatchd admin kek rotate abort",
				inFlight.Version, next.ReadErr, inst.RootKekVersion, inFlight.Version,
			))
		default:
			res.NextWrong = true
			res.Warnings = append(res.Warnings, fmt.Sprintf(
				"a Root KEK rotation to version %d is pending, but root-kek-next does not open version %d's canary: ignoring it and serving under version %d; restore version %d or run varlatchd admin kek rotate abort",
				inFlight.Version, inFlight.Version, inst.RootKekVersion, inFlight.Version,
			))
		}
	} else {
		// idle with no pending/aborting row.
		if res.ActiveFromNext {
			// After switch, before finish: root-kek may still hold retired N
			// (loaded for HMAC verification only).
			if res.PrimaryVersion > 0 && res.PrimaryVersion != inst.RootKekVersion {
				if row := byVersion[res.PrimaryVersion]; row != nil && row.State == "retired" {
					ring.SetKey(res.PrimaryVersion, primary.Key)
					retiredVer = res.PrimaryVersion
				}
			}
			res.Warnings = append(res.Warnings, fmt.Sprintf(
				"Root KEK rotation switched to version %d, but the active key still comes from root-kek-next: run varlatchd admin kek rotate finish once a backup archive under version %d is delivered",
				inst.RootKekVersion, inst.RootKekVersion,
			))
		} else if next.Present {
			if next.ReadErr != nil {
				res.StrayNext = true
				res.NextWrong = true
				res.Warnings = append(res.Warnings, fmt.Sprintf(
					"ignoring unreadable stray root-kek-next (%v) with no pending rotation (serving under version %d): run varlatchd admin kek rotate abort to remove it",
					next.ReadErr, inst.RootKekVersion,
				))
			} else if res.NextVersion == inst.RootKekVersion {
				res.LeftoverNext = true
				res.Warnings = append(res.Warnings, fmt.Sprintf(
					"root-kek-next holds the same active Root KEK (version %d) as root-kek, left over from an interrupted finish: run varlatchd admin kek rotate finish to remove it",
					inst.RootKekVersion,
				))
			} else {
				res.StrayNext = true
				if res.NextVersion == 0 {
					res.NextWrong = true
				}
				res.Warnings = append(res.Warnings, fmt.Sprintf(
					"ignoring stray root-kek-next with no pending rotation (serving under version %d): run varlatchd admin kek rotate abort to remove it",
					inst.RootKekVersion,
				))
			}
		}
	}

	ring.UpdateRotation(inst.RootKekVersion, pendingVer, retiredVer, inst.KeyRotationState, aborting, res.ActiveFromNext)
	res.Ring = ring
	return res, nil
}

func activeKeyMissingError(inst query.GetInstallationRow, rows []VersionRow, byVersion map[int64]*VersionRow, primary, next KeyFile, primaryVer int64) error {
	if primaryVer > 0 {
		if row := byVersion[primaryVer]; row != nil && row.State == "retired" {
			when := "an earlier rotation"
			if row.RetiredAt.Valid {
				when = "a rotation on " + time.UnixMicro(row.RetiredAt.Int64).UTC().Format("2006-01-02")
			}
			return &LoadConfigError{Msg: fmt.Sprintf(
				"the Root KEK in root-kek is version %d, retired by %s; the active version %d is expected in root-kek-next: restore it from escrow (admin kek restore), or if rotate finish was interrupted, run varlatchd admin kek rotate finish again",
				primaryVer, when, inst.RootKekVersion,
			)}
		}
	}
	if len(rows) > 1 || inst.RootKekVersion > 1 || inst.KeyRotationState != "idle" {
		detail := "neither root-kek nor root-kek-next opens it"
		switch {
		case !next.Present:
			detail = "root-kek does not open it and root-kek-next is not present"
		case next.ReadErr != nil:
			detail = fmt.Sprintf("root-kek does not open it and root-kek-next cannot be read (%v)", next.ReadErr)
		}
		return &LoadConfigError{Msg: fmt.Sprintf(
			"the active Root KEK is version %d (rotation state %s), and %s: restore version %d from escrow (admin kek restore), then start again (varlatchd admin kek rotate status shows the state)",
			inst.RootKekVersion, inst.KeyRotationState, detail, inst.RootKekVersion,
		)}
	}
	// Preserve the exact pre-rotation error message for installations that have never rotated.
	return &LoadConfigError{Msg: "the configured Root KEK does not open this installation's canary; refusing to start with a wrong key (ADR-0019): configure this installation's Root KEK and start varlatchd again"}
}
