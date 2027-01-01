// SPDX-License-Identifier: AGPL-3.0-or-later

package kek

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/varlatch/varlatch/go/lib/envelope"
	"github.com/varlatch/varlatch/go/lib/keyenv"
	"github.com/varlatch/varlatch/go/lib/storage"
	"github.com/varlatch/varlatch/go/server/audit"
	"github.com/varlatch/varlatch/go/server/custody"
	"github.com/varlatch/varlatch/go/server/db/query"
	"github.com/varlatch/varlatch/go/server/jsvalue"
	"github.com/varlatch/varlatch/go/server/write"
)

// Security Audit Event types recorded during Root KEK rotation (ADR-0066 1f).
const (
	RotationStartedEvent = "installation.kek_rotation_started"
	RotatedEvent         = "installation.kek_rotated"
	RotationAbortedEvent = "installation.kek_rotation_aborted"
	RetiredEvent         = "installation.kek_retired"
)

// VerifyError is returned when the verify step cannot open the target canary,
// one or more Organization KEKs under the target Root KEK, or one or more
// signing keys, draining audit-export credentials, notification URLs or
// phone notifications under the active Root KEK.
// The installation stays in verifying and does not switch (ADR-0066 1b step 4).
type VerifyError struct {
	TargetVersion   int64
	SourceVersion   int64
	OrganizationIDs []string
	SigningKeyIDs   []string
	AuditExportIDs  []string
	// NotificationURLIdentityIDs are the people whose notification URL did
	// not open (never the URL itself).
	NotificationURLIdentityIDs []string
	// PushIDs are what of the phone notifications did not open: pushKeyID,
	// or a subscription's id (never its address).
	PushIDs      []string
	CanaryFailed bool
}

func (e *VerifyError) Error() string {
	if e.CanaryFailed {
		return fmt.Sprintf("verification failed: Root KEK version %d did not open its canary; installation remains in verifying", e.TargetVersion)
	}
	var parts []string
	if len(e.OrganizationIDs) > 0 {
		parts = append(parts, fmt.Sprintf("%d Organization(s) did not open under Root KEK version %d (%s)",
			len(e.OrganizationIDs), e.TargetVersion, strings.Join(e.OrganizationIDs, ", ")))
	}
	if len(e.SigningKeyIDs) > 0 {
		parts = append(parts, fmt.Sprintf("%d signing key(s) did not open under Root KEK version %d (%s)",
			len(e.SigningKeyIDs), e.SourceVersion, strings.Join(e.SigningKeyIDs, ", ")))
	}
	if len(e.AuditExportIDs) > 0 {
		parts = append(parts, fmt.Sprintf("%d draining audit export(s) did not open under Root KEK version %d (%s)",
			len(e.AuditExportIDs), e.SourceVersion, strings.Join(e.AuditExportIDs, ", ")))
	}
	if len(e.NotificationURLIdentityIDs) > 0 {
		parts = append(parts, fmt.Sprintf("%d notification URL(s) did not open under Root KEK version %d (identities %s)",
			len(e.NotificationURLIdentityIDs), e.SourceVersion, strings.Join(e.NotificationURLIdentityIDs, ", ")))
	}
	if len(e.PushIDs) > 0 {
		parts = append(parts, fmt.Sprintf("%d phone notification secret(s) did not open under Root KEK version %d (%s)",
			len(e.PushIDs), e.SourceVersion, strings.Join(e.PushIDs, ", ")))
	}
	return fmt.Sprintf("verification failed: %s; installation remains in verifying", strings.Join(parts, "; "))
}

// ResumeState describes an automatic startup rotation resume in the running
// daemon (ADR-0066 1b).
type ResumeState struct {
	Active    bool   `json:"active"`
	Direction string `json:"direction,omitempty"`
	Completed bool   `json:"completed,omitempty"`
	Error     string `json:"error,omitempty"`
}

// Progress reports per-Organization progress during rewrapping or aborting.
type Progress struct {
	Phase          string `json:"phase"`
	OrganizationID string `json:"organizationId,omitempty"`
	Done           int    `json:"done"`
	Total          int    `json:"total"`
}

// VersionSummary is one row of root_kek_versions for status output.
type VersionSummary struct {
	Version     int64   `json:"version"`
	State       string  `json:"state"`
	CreatedAt   string  `json:"createdAt"`
	ActivatedAt *string `json:"activatedAt,omitempty"`
	RetiredAt   *string `json:"retiredAt,omitempty"`
}

// Status summarizes the installation's Root KEK rotation state, versions,
// Organizations per version, key files on disk, and what remains to be done.
type Status struct {
	InstallationID     string           `json:"installationId"`
	ActiveVersion      int64            `json:"activeVersion"`
	RotationState      string           `json:"rotationState"`
	InFlightVersion    int64            `json:"inFlightVersion,omitempty"`
	InFlightState      string           `json:"inFlightState,omitempty"`
	Versions           []VersionSummary `json:"versions"`
	OrganizationsByVer map[int64]int    `json:"organizationsByVersion"`
	PrimaryFile        string           `json:"primaryFile,omitempty"`
	PrimaryPresent     bool             `json:"primaryPresent"`
	PrimaryVersion     int64            `json:"primaryVersion,omitempty"`
	NextFile           string           `json:"nextFile,omitempty"`
	NextPresent        bool             `json:"nextPresent"`
	NextVersion        int64            `json:"nextVersion,omitempty"`
	NextWrong          bool             `json:"nextWrong,omitempty"`
	ActiveFromNext     bool             `json:"activeFromNext,omitempty"`
	StrayNext          bool             `json:"strayNext,omitempty"`
	LeftoverNext       bool             `json:"leftoverNext,omitempty"`
	DropInPresent      bool             `json:"dropInPresent,omitempty"`
	NewFile            string           `json:"newFile,omitempty"`
	LeftoverNew        bool             `json:"leftoverNew,omitempty"`
	NewVersion         int64            `json:"newVersion,omitempty"`
	// NewProblem says why a leftover root-kek.new could not be read as a
	// key file (a symlink, a FIFO, too large, unreadable, not a key).
	NewProblem string `json:"newProblem,omitempty"`
	// StagedFiles are copies staged by an interrupted `rotate finish` or
	// `admin kek promote` (StagedPrefix), each with the version it holds.
	StagedFiles []StagedCopy `json:"stagedFiles,omitempty"`
	// ActiveKeyFile is the key file that holds the active version, read
	// now: root-kek, then root-kek-next, then a leftover root-kek.new, then
	// a staged copy. It is empty when none of them does (or none could be
	// read).
	ActiveKeyFile string       `json:"activeKeyFile,omitempty"`
	Unfinished    bool         `json:"unfinished"`
	Open          bool         `json:"open"`
	NextAction    string       `json:"nextAction"`
	Resume        *ResumeState `json:"resume,omitempty"`
}

// StagedCopy is a staged copy of a key left by an interrupted finish or
// promote, and the Root KEK version it holds (0: none of the installation's,
// or it could not be read; Problem says why when it could not).
type StagedCopy struct {
	Path    string `json:"path"`
	Version int64  `json:"version,omitempty"`
	Problem string `json:"problem,omitempty"`
}

// ReadStatus inspects the database and the key files without modifying either.
func ReadStatus(ctx context.Context, db query.DBTX, primaryPath, nextPath string, dropInPresent bool) (Status, error) {
	inst, activeCanary, rows, err := ReadVersions(ctx, db)
	if err != nil {
		return Status{}, err
	}
	st := Status{
		InstallationID:     inst.ID,
		ActiveVersion:      inst.RootKekVersion,
		RotationState:      inst.KeyRotationState,
		OrganizationsByVer: map[int64]int{},
		PrimaryFile:        primaryPath,
		NextFile:           nextPath,
		DropInPresent:      dropInPresent,
	}
	if primaryPath != "" {
		// Finish's step (a) writes root-kek.new and renames it over root-kek;
		// a crash between the two leaves it behind.
		st.NewFile = primaryPath + ".new"
		if _, err := os.Lstat(st.NewFile); err == nil {
			st.LeftoverNew = true
		}
		for _, p := range StagedFiles(primaryPath) {
			st.StagedFiles = append(st.StagedFiles, StagedCopy{Path: p})
		}
	}
	var inFlight *VersionRow
	for i := range rows {
		r := &rows[i]
		vs := VersionSummary{
			Version:   r.Version,
			State:     r.State,
			CreatedAt: formatMicro(r.CreatedAt),
		}
		if r.ActivatedAt.Valid {
			s := formatMicro(r.ActivatedAt.Int64)
			vs.ActivatedAt = &s
		}
		if r.RetiredAt.Valid {
			s := formatMicro(r.RetiredAt.Int64)
			vs.RetiredAt = &s
		}
		st.Versions = append(st.Versions, vs)
		if r.State == "pending" || r.State == "aborting" {
			cp := *r
			inFlight = &cp
			st.InFlightVersion = r.Version
			st.InFlightState = r.State
		}
	}

	orgs, err := query.New(db).ListOrganizationsForKEK(ctx)
	if err != nil {
		return Status{}, err
	}
	for _, o := range orgs {
		st.OrganizationsByVer[o.RootKekVersion]++
	}

	matchKey := func(k []byte) int64 {
		if len(k) == 0 {
			return 0
		}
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

	primary, err := ReadKeyFile(primaryPath)
	if err == nil {
		defer primary.Clear()
		st.PrimaryPresent = primary.Present
		if primary.Present && primary.ReadErr == nil && primary.ParseErr == nil {
			st.PrimaryVersion = matchKey(primary.Key)
		}
	}
	next, err := ReadKeyFile(nextPath)
	if err == nil {
		defer next.Clear()
		st.NextPresent = next.Present
		if next.Present && next.ReadErr == nil && next.ParseErr == nil {
			st.NextVersion = matchKey(next.Key)
		}
	}

	// Leftovers are read without blocking or following a link
	// (ReadKeyFileNoFollow): a FIFO under their names cannot hang status or
	// the start-time check that reads it.
	leftoverVersion := func(path string) (int64, string) {
		kf := ReadKeyFileNoFollow(path)
		defer kf.Clear()
		switch {
		case !kf.Present:
			return 0, "gone since it was listed"
		case kf.ReadErr != nil:
			return 0, kf.ReadErr.Error()
		case kf.ParseErr != nil:
			return 0, "does not hold a Root KEK"
		}
		return matchKey(kf.Key), ""
	}
	if st.LeftoverNew {
		st.NewVersion, st.NewProblem = leftoverVersion(st.NewFile)
	}
	for i := range st.StagedFiles {
		st.StagedFiles[i].Version, st.StagedFiles[i].Problem = leftoverVersion(st.StagedFiles[i].Path)
	}
	switch inst.RootKekVersion {
	case st.PrimaryVersion:
		st.ActiveKeyFile = primaryPath
	case st.NextVersion:
		st.ActiveKeyFile = nextPath
	case st.NewVersion:
		st.ActiveKeyFile = st.NewFile
	default:
		for _, c := range st.StagedFiles {
			if c.Version == inst.RootKekVersion {
				st.ActiveKeyFile = c.Path
				break
			}
		}
	}

	if st.PrimaryVersion != inst.RootKekVersion && st.NextVersion == inst.RootKekVersion {
		st.ActiveFromNext = true
	}
	if inFlight != nil {
		if next.Present && st.NextVersion != inFlight.Version {
			st.NextWrong = true
		}
	} else if next.Present {
		switch {
		case st.ActiveFromNext:
			// Unfinished rotation after switch: root-kek-next holds active.
		case st.PrimaryVersion == inst.RootKekVersion && st.NextVersion == inst.RootKekVersion:
			st.LeftoverNext = true
		default:
			st.StrayNext = true
		}
	}

	st.Unfinished = st.ActiveFromNext || st.LeftoverNext || (inFlight == nil && dropInPresent && !st.StrayNext)
	st.Open = st.RotationState != "idle" || inFlight != nil || st.Unfinished || st.StrayNext || dropInPresent

	st.NextAction = describeNextAction(st)
	return st, nil
}

// StagedPrefix is the name prefix of the copy `rotate finish` on a host and
// `admin kek promote` stage next to root-kek (a new file created with
// O_EXCL under a random name), so they never write over a root-kek.new
// that may be the one copy of a key.
func StagedPrefix(primaryPath string) string {
	return primaryPath + ".staged."
}

// StagedFiles lists the files named StagedPrefix(primaryPath)* in
// root-kek's directory: copies an interrupted finish or promote left.
func StagedFiles(primaryPath string) []string {
	prefix := filepath.Base(StagedPrefix(primaryPath))
	entries, err := os.ReadDir(filepath.Dir(primaryPath))
	if err != nil {
		return nil
	}
	var out []string
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), prefix) {
			out = append(out, filepath.Join(filepath.Dir(primaryPath), e.Name()))
		}
	}
	return out
}

// leftoverAction is the next action for a leftover root-kek.new or staged
// copy. It advises removing them only once root-kek holds the active
// version; otherwise one of them may be the one copy that does.
func leftoverAction(st Status) string {
	var files []string
	if st.LeftoverNew {
		files = append(files, st.NewFile)
	}
	holder := ""
	if st.NewVersion == st.ActiveVersion && st.LeftoverNew {
		holder = st.NewFile
	}
	for _, c := range st.StagedFiles {
		files = append(files, c.Path)
		if holder == "" && c.Version == st.ActiveVersion {
			holder = c.Path
		}
	}
	names := strings.Join(files, ", ")
	switch {
	case st.PrimaryVersion == st.ActiveVersion:
		if keyenv.InImage() {
			return fmt.Sprintf("idle on version %d, with leftover %s from an interrupted finish; root-kek holds version %d, so it is safe to remove: /keys is read-only in the container, so stop the container and run `varlatchd admin kek promote` in a one-off container with /keys mounted read-write (the command `rotate finish` prints; see docs/operations/key-rotation.md), which removes it", st.ActiveVersion, names, st.ActiveVersion)
		}
		return fmt.Sprintf("idle on version %d, with leftover %s from an interrupted finish; root-kek holds version %d: run `varlatchd admin kek rotate finish` to remove it", st.ActiveVersion, names, st.ActiveVersion)
	case holder != "":
		return fmt.Sprintf("idle on version %d, but root-kek does not hold it and the leftover %s does: do not delete it. Copy it to %s (keep %s), check the copy with `varlatchd admin kek verify --file %s` (it must print \"KEK backup matches this installation.\"), then run `varlatchd admin kek rotate finish`", st.ActiveVersion, holder, st.NextFile, holder, st.NextFile)
	default:
		return fmt.Sprintf("idle on version %d, but neither root-kek nor root-kek-next holds it: do not delete %s. `varlatchd admin kek verify --file <file>` prints \"KEK backup matches this installation.\" for a file that holds version %d; copy such a file to %s, or restore version %d there from escrow (see \"Aborting before the switch\" in docs/operations/key-rotation.md), then run `varlatchd admin kek rotate finish`", st.ActiveVersion, names, st.ActiveVersion, st.NextFile, st.ActiveVersion)
	}
}

func formatMicro(us int64) string {
	if us == 0 {
		return ""
	}
	return time.UnixMicro(us).UTC().Format(time.RFC3339)
}

func describeNextAction(st Status) string {
	switch {
	case st.InFlightState == "aborting":
		return fmt.Sprintf("aborting rotation from version %d to %d: start varlatchd or run `varlatchd admin kek rotate abort` to complete the abort", st.ActiveVersion, st.InFlightVersion)
	case st.RotationState == "rewrapping":
		return fmt.Sprintf("rewrapping Organizations from version %d to %d: varlatchd resumes on start, or run `varlatchd admin kek rotate run` (or `rotate abort` to cancel)", st.ActiveVersion, st.InFlightVersion)
	case st.RotationState == "verifying":
		return fmt.Sprintf("verifying Organizations under version %d: varlatchd resumes on start, or run `varlatchd admin kek rotate run` (or `rotate abort` to cancel)", st.InFlightVersion)
	case st.InFlightState == "pending":
		if !st.NextPresent {
			return fmt.Sprintf("version %d is pending, but root-kek-next is missing: restore version %d from escrow or run `varlatchd admin kek rotate abort`", st.InFlightVersion, st.InFlightVersion)
		}
		if st.NextWrong {
			return fmt.Sprintf("version %d is pending, but root-kek-next does not match version %d: replace root-kek-next with version %d or run `varlatchd admin kek rotate abort`", st.InFlightVersion, st.InFlightVersion, st.InFlightVersion)
		}
		return fmt.Sprintf("version %d is pending: run `varlatchd admin kek rotate run` to rewrap and switch (or `rotate abort` to cancel)", st.InFlightVersion)
	case st.ActiveFromNext:
		return fmt.Sprintf("switched to version %d, but root-kek still holds version %d: run `varlatchd admin backup run` to deliver an archive under version %d, then run `varlatchd admin kek rotate finish`", st.ActiveVersion, st.PrimaryVersion, st.ActiveVersion)
	case st.LeftoverNext || (st.DropInPresent && !st.StrayNext):
		return fmt.Sprintf("switched to version %d, with leftover rotation files: run `varlatchd admin kek rotate finish` to clean up", st.ActiveVersion)
	case st.StrayNext || st.DropInPresent:
		return "stray root-kek-next or rotation drop-in found with no pending rotation: run `varlatchd admin kek rotate abort` to remove it"
	case st.LeftoverNew || len(st.StagedFiles) > 0:
		return leftoverAction(st)
	default:
		return fmt.Sprintf("idle on version %d; no rotation in progress", st.ActiveVersion)
	}
}

// BeginResult is returned by BeginRecord.
type BeginResult struct {
	InstallationID string              `json:"installationId"`
	FromVersion    int64               `json:"fromVersion"`
	ToVersion      int64               `json:"toVersion"`
	Attestation    custody.Attestation `json:"attestation"`
}

// BeginRecord commits step 1 of ADR-0066 1b: in a single write transaction
// (under the maintenance admission, when provided), it verifies the
// installation is idle with no pending or aborting version, inserts the
// pending row for nextVersion with its canary, and records a Custody
// Attestation for nextVersion.
func BeginRecord(ctx context.Context, writer *write.Writer, admit func() (func(), error), nextVersion int64, canaryJSON, custodyMethod string, now func() time.Time) (BeginResult, error) {
	if now == nil {
		now = time.Now
	}
	if admit != nil {
		done, err := admit()
		if err != nil {
			return BeginResult{}, err
		}
		defer done()
	}
	var env envelope.Envelope
	if err := json.Unmarshal([]byte(canaryJSON), &env); err != nil {
		return BeginResult{}, fmt.Errorf("invalid canary envelope: %w", err)
	}
	var res BeginResult
	err := writer.Job(ctx, nil, func(ctx context.Context, tx *storage.Tx) error {
		q := query.New(tx)
		inst, err := q.GetInstallation(ctx)
		if err != nil {
			return err
		}
		if inst.KeyRotationState != "idle" {
			return fmt.Errorf("a rotation is already in state %q; run `varlatchd admin kek rotate status`", inst.KeyRotationState)
		}
		if inFlight, err := q.GetInFlightRootKEKVersion(ctx); err == nil {
			return fmt.Errorf("Root KEK version %d is already %s; run `varlatchd admin kek rotate status` or `varlatchd admin kek rotate abort`", inFlight.Version, inFlight.State)
		} else if !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		versions, err := q.ListRootKEKVersions(ctx)
		if err != nil {
			return err
		}
		maxVer := inst.RootKekVersion
		for _, v := range versions {
			if v.Version > maxVer {
				maxVer = v.Version
			}
		}
		wantVersion := maxVer + 1
		if nextVersion != wantVersion {
			return fmt.Errorf("expected next Root KEK version %d, got %d", wantVersion, nextVersion)
		}
		ts := now().UTC().UnixMicro()
		if err := q.InsertRootKEKVersion(ctx, query.InsertRootKEKVersionParams{
			Version:   nextVersion,
			Canary:    canaryJSON,
			State:     "pending",
			CreatedAt: ts,
		}); err != nil {
			return fmt.Errorf("insert pending Root KEK version: %w", err)
		}
		att, err := custody.AttestVersion(ctx, tx, "root-kek", custodyMethod, nextVersion)
		if err != nil {
			return err
		}
		res = BeginResult{
			InstallationID: inst.ID,
			FromVersion:    inst.RootKekVersion,
			ToVersion:      nextVersion,
			Attestation:    att,
		}
		return nil
	})
	return res, err
}

// RunResult summarizes a completed forward rotation (rewrap, verify, switch).
type RunResult struct {
	FromVersion            int64 `json:"fromVersion"`
	ToVersion              int64 `json:"toVersion"`
	OrganizationsRewrapped int   `json:"organizationsRewrapped"`
	SigningKeysRewrapped   int   `json:"signingKeysRewrapped"`
	DrainsRewrapped        int   `json:"drainsRewrapped"`
	// NotificationURLsRewrapped counts people's notification URLs rewrapped
	// in the switch.
	NotificationURLsRewrapped int `json:"notificationUrlsRewrapped"`
	// PushRewrapped counts the phone notifications' signing key and the
	// subscriptions rewrapped in the switch.
	PushRewrapped int   `json:"pushRewrapped"`
	DurationMs    int64 `json:"durationMs"`
}

// AbortResult summarizes an aborted rotation.
type AbortResult struct {
	FromVersion                int64     `json:"fromVersion"`
	ToVersion                  int64     `json:"toVersion"`
	Stage                      string    `json:"stage"`
	OrganizationsRewrappedBack int       `json:"organizationsRewrappedBack"`
	HMACWindowStart            time.Time `json:"hmacWindowStart,omitempty"`
	HMACWindowEnd              time.Time `json:"hmacWindowEnd,omitempty"`
	HadHMACWindow              bool      `json:"hadHmacWindow"`
}

// ErrResumeInProgress indicates a startup rotation resume is already running.
var ErrResumeInProgress = errors.New("a startup Root KEK rotation resume is already in progress; check `varlatchd admin kek rotate status`")

// Engine drives Root KEK rotation forward (Run) or backward before switch
// (Abort) in one process, keeping the in-memory KeyRing synchronized with the
// database's committed state.
type Engine struct {
	Writer            *write.Writer
	RootKeys          *envelope.KeyRing
	Admit             func() (func(), error)
	Now               func() time.Time
	Log               *slog.Logger
	OnBeforeLeaveIdle func()
	OnRotationIdle    func(activeVersion int64)

	// Unexported test hooks for deterministic crash/restart tests within package kek.
	afterStartRewrap func() error
	afterOrgRewrap   func(orgID string, done, total int) error
	afterVerifyState func() error
	beforeSwitch     func() error
	afterAbortStart  func() error
	afterAbortOrg    func(orgID string, done, total int) error

	mu        sync.Mutex
	running   bool
	cancelRun context.CancelFunc
	runDone   chan struct{}
	resume    *ResumeState
}

// SetResumeStarted records that a startup resume goroutine has begun in dir
// ("forward" or "abort").
func (e *Engine) SetResumeStarted(dir string) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.resume = &ResumeState{Active: true, Direction: dir}
}

// SetResumeFinished records the outcome of a startup resume goroutine.
func (e *Engine) SetResumeFinished(err error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.resume == nil {
		e.resume = &ResumeState{}
	}
	e.resume.Active = false
	if err != nil {
		e.resume.Error = err.Error()
		e.resume.Completed = false
	} else {
		e.resume.Error = ""
		e.resume.Completed = true
	}
}

// ResumeState returns a copy of the startup resume state, or nil if no startup
// resume ran in this process.
func (e *Engine) ResumeState() *ResumeState {
	if e == nil {
		return nil
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.resume == nil {
		return nil
	}
	cp := *e.resume
	return &cp
}

func (e *Engine) now() time.Time {
	if e.Now != nil {
		return e.Now()
	}
	return time.Now()
}

func (e *Engine) log() *slog.Logger {
	if e.Log != nil {
		return e.Log
	}
	return slog.New(slog.DiscardHandler)
}

func (e *Engine) enterAdmit() (func(), error) {
	if e.Admit == nil {
		return func() {}, nil
	}
	return e.Admit()
}

// runStateTx executes fn inside the single-writer transaction and updates
// e.RootKeys.UpdateRotation inside the same critical section (before the
// writer releases to the next queued job, e.g. approval or idempotency
// writes, ADR-0066 1c). If the transaction fails to commit, the previous
// KeyRing rotation metadata is restored.
func (e *Engine) runStateTx(ctx context.Context, fn func(context.Context, *storage.Tx) error, active, pending, retired int64, state string, aborting, activeFromNext bool) error {
	release, err := e.enterAdmit()
	if err != nil {
		return err
	}
	defer release()

	var prev envelope.RotationState
	updated := false
	err = e.Writer.Job(ctx, nil, func(ctx context.Context, tx *storage.Tx) error {
		if err := fn(ctx, tx); err != nil {
			return err
		}
		if e.RootKeys != nil {
			prev = e.RootKeys.Rotation()
			e.RootKeys.UpdateRotation(active, pending, retired, state, aborting, activeFromNext)
			updated = true
		}
		return nil
	})
	if err != nil && updated && e.RootKeys != nil {
		e.RootKeys.UpdateRotation(prev.Active, prev.Pending, prev.Retired, prev.State, prev.Aborting, prev.ActiveFromNext)
	}
	return err
}

// Run drives a pending, rewrapping, or verifying rotation through rewrap,
// verify, and switch (ADR-0066 1b steps 3-5). Both active (N) and pending
// (N+1) keys must be loaded in e.RootKeys.
func (e *Engine) Run(ctx context.Context, onProgress func(Progress)) (RunResult, error) {
	e.mu.Lock()
	if e.running {
		resuming := e.resume != nil && e.resume.Active
		e.mu.Unlock()
		if resuming {
			return RunResult{}, ErrResumeInProgress
		}
		return RunResult{}, errors.New("a Root KEK rotation job is already running; check `varlatchd admin kek rotate status`")
	}
	runCtx, cancel := context.WithCancel(ctx)
	doneCh := make(chan struct{})
	e.running = true
	e.cancelRun = cancel
	e.runDone = doneCh
	e.mu.Unlock()
	defer func() {
		cancel()
		e.mu.Lock()
		e.running = false
		e.cancelRun = nil
		e.runDone = nil
		close(doneCh)
		e.mu.Unlock()
	}()

	return e.runLocked(runCtx, onProgress)
}

func (e *Engine) runLocked(ctx context.Context, onProgress func(Progress)) (RunResult, error) {
	inst, activeCanary, rows, err := ReadVersions(ctx, e.Writer.Store.Reader())
	if err != nil {
		return RunResult{}, err
	}
	var inFlight *VersionRow
	for i := range rows {
		if rows[i].State == "pending" || rows[i].State == "aborting" {
			cp := rows[i]
			inFlight = &cp
			break
		}
	}
	if inFlight == nil {
		return RunResult{}, fmt.Errorf("no pending Root KEK rotation (active version %d, state %q); run `varlatchd admin kek rotate begin` first", inst.RootKekVersion, inst.KeyRotationState)
	}
	if inFlight.State == "aborting" {
		return RunResult{}, fmt.Errorf("rotation from version %d to %d is aborting; cannot run forward (check `varlatchd admin kek rotate status`)", inst.RootKekVersion, inFlight.Version)
	}

	fromVer := inst.RootKekVersion
	toVer := inFlight.Version
	keyFrom, okFrom := e.RootKeys.Key(fromVer)
	if !okFrom || !envelope.VerifyCanary(keyFrom, activeCanary, inst.ID) {
		return RunResult{}, fmt.Errorf("active Root KEK version %d is not loaded in varlatchd", fromVer)
	}
	keyTo, okTo := e.RootKeys.Key(toVer)
	if !okTo || !envelope.VerifyCanary(keyTo, inFlight.Canary, inst.ID) {
		return RunResult{}, fmt.Errorf("pending Root KEK version %d is not loaded in varlatchd; restart varlatchd with root-kek-next before running `rotate run`", toVer)
	}

	startedAt := e.rotationStartedAt(ctx, fromVer, toVer)
	state := inst.KeyRotationState

	// Step 3a: idle -> rewrapping in one transaction (and KeyRing update in the
	// same single-writer critical section, ADR-0066 1c).
	if state == "idle" {
		err = e.runStateTx(ctx, func(ctx context.Context, tx *storage.Tx) error {
			q := query.New(tx)
			cur, err := q.GetInstallation(ctx)
			if err != nil {
				return err
			}
			if cur.KeyRotationState != "idle" || cur.RootKekVersion != fromVer {
				return fmt.Errorf("rotation state changed concurrently (state=%q, version=%d)", cur.KeyRotationState, cur.RootKekVersion)
			}
			inf, err := q.GetInFlightRootKEKVersion(ctx)
			if err != nil {
				return fmt.Errorf("pending Root KEK version disappeared: %w", err)
			}
			if inf.State != "pending" || inf.Version != toVer {
				return fmt.Errorf("in-flight Root KEK version changed concurrently (version=%d, state=%q)", inf.Version, inf.State)
			}
			if e.OnBeforeLeaveIdle != nil {
				e.OnBeforeLeaveIdle()
			}
			if err := q.UpdateInstallationRotationState(ctx, "rewrapping"); err != nil {
				return err
			}
			rec, err := audit.Record(ctx, tx, audit.Event{
				Type:     RotationStartedEvent,
				Decision: audit.Info,
				Metadata: jsvalue.Object{
					{Key: "fromVersion", Value: float64(fromVer)},
					{Key: "toVersion", Value: float64(toVer)},
				},
			})
			if err != nil {
				return err
			}
			startedAt = time.UnixMicro(rec[0].OccurredAt).UTC()
			return nil
		}, fromVer, toVer, 0, "rewrapping", false, false)
		if err != nil {
			return RunResult{}, err
		}
		state = "rewrapping"
		if onProgress != nil {
			onProgress(Progress{Phase: "rewrapping"})
		}
		if err := ctx.Err(); err != nil {
			return RunResult{}, err
		}
		if e.afterStartRewrap != nil {
			if err := e.afterStartRewrap(); err != nil {
				return RunResult{}, err
			}
		}
	}

	rewrappedOrgs := 0

	// Step 3b: rewrap each Organization, one writer job per Organization.
	if state == "rewrapping" {
		e.RootKeys.UpdateRotation(fromVer, toVer, 0, "rewrapping", false, false)
		for {
			orgs, err := query.New(e.Writer.Store.Reader()).ListOrganizationsForKEK(ctx)
			if err != nil {
				return RunResult{}, err
			}
			var pendingOrgs []query.ListOrganizationsForKEKRow
			for _, o := range orgs {
				if o.RootKekVersion != toVer {
					pendingOrgs = append(pendingOrgs, o)
				}
			}
			if len(pendingOrgs) == 0 {
				break
			}
			total := len(pendingOrgs)
			for i, o := range pendingOrgs {
				if err := ctx.Err(); err != nil {
					return RunResult{}, err
				}
				did, err := e.rewrapOneOrg(ctx, o.ID, toVer, false)
				if err != nil {
					return RunResult{}, err
				}
				if did {
					rewrappedOrgs++
				}
				if onProgress != nil {
					onProgress(Progress{Phase: "rewrapping", OrganizationID: o.ID, Done: i + 1, Total: total})
				}
				if err := ctx.Err(); err != nil {
					return RunResult{}, err
				}
				if e.afterOrgRewrap != nil {
					if err := e.afterOrgRewrap(o.ID, i+1, total); err != nil {
						return RunResult{}, err
					}
				}
			}
		}

		// Transition rewrapping -> verifying in one transaction.
		err = e.runStateTx(ctx, func(ctx context.Context, tx *storage.Tx) error {
			q := query.New(tx)
			cur, err := q.GetInstallation(ctx)
			if err != nil {
				return err
			}
			if cur.KeyRotationState != "rewrapping" {
				return fmt.Errorf("rotation state changed from rewrapping to %q", cur.KeyRotationState)
			}
			inf, err := q.GetInFlightRootKEKVersion(ctx)
			if err != nil || inf.State != "pending" || inf.Version != toVer {
				return errors.New("rotation was aborted before entering verifying")
			}
			var remaining int
			if err := tx.QueryRowContext(ctx, "SELECT COUNT(*) FROM organizations WHERE root_kek_version != ?", toVer).Scan(&remaining); err != nil {
				return err
			}
			if remaining > 0 {
				return fmt.Errorf("%d Organization(s) still not on version %d", remaining, toVer)
			}
			return q.UpdateInstallationRotationState(ctx, "verifying")
		}, fromVer, toVer, 0, "verifying", false, false)
		if err != nil {
			return RunResult{}, err
		}
		state = "verifying"
		if e.afterVerifyState != nil {
			if err := e.afterVerifyState(); err != nil {
				return RunResult{}, err
			}
		}
	}

	if state != "verifying" {
		return RunResult{}, fmt.Errorf("unexpected rotation state %q", state)
	}
	e.RootKeys.UpdateRotation(fromVer, toVer, 0, "verifying", false, false)

	// Step 4: Verify every Organization KEK and the target canary open under N+1,
	// and verify every signing key, draining audit-export credential and
	// notification URL opens under N before entering the switch transaction
	// (ADR-0066 1b step 4).
	if onProgress != nil {
		onProgress(Progress{Phase: "verifying"})
	}
	if err := ctx.Err(); err != nil {
		return RunResult{}, err
	}
	if !envelope.VerifyCanary(keyTo, inFlight.Canary, inst.ID) {
		return RunResult{}, &VerifyError{TargetVersion: toVer, SourceVersion: fromVer, CanaryFailed: true}
	}
	qRead := query.New(e.Writer.Store.Reader())
	orgs, err := qRead.ListOrganizationsForKEK(ctx)
	if err != nil {
		return RunResult{}, err
	}
	verifiedIDs := make(map[string]struct{}, len(orgs))
	var failedIDs []string
	for _, o := range orgs {
		if o.RootKekVersion != toVer {
			failedIDs = append(failedIDs, o.ID)
			continue
		}
		if !o.WrappedOrgKek.Valid {
			verifiedIDs[o.ID] = struct{}{}
			continue
		}
		var env envelope.Envelope
		if err := json.Unmarshal([]byte(o.WrappedOrgKek.String), &env); err != nil {
			failedIDs = append(failedIDs, o.ID)
			continue
		}
		plain, err := envelope.UnwrapOrgKEK(keyTo, env, o.ID)
		if err != nil {
			failedIDs = append(failedIDs, o.ID)
			continue
		}
		clear(plain)
		verifiedIDs[o.ID] = struct{}{}
	}
	skeysRead, err := qRead.ListSigningKeysForKEK(ctx)
	if err != nil {
		return RunResult{}, err
	}
	var failedSigningIDs []string
	for _, sk := range skeysRead {
		var env envelope.Envelope
		if err := json.Unmarshal([]byte(sk.PrivateKeyWrapped), &env); err != nil {
			failedSigningIDs = append(failedSigningIDs, sk.ID)
			continue
		}
		plain, err := envelope.Open(keyFrom, env, envelope.JWTSigningKeyContext(sk.ID))
		if err != nil {
			failedSigningIDs = append(failedSigningIDs, sk.ID)
			continue
		}
		clear(plain)
	}
	drainsRead, err := qRead.ListDrainingAuditExportsForKEK(ctx)
	if err != nil {
		return RunResult{}, err
	}
	var failedDrainIDs []string
	for _, d := range drainsRead {
		if !d.CredentialEnvelope.Valid {
			continue
		}
		var env envelope.Envelope
		if err := json.Unmarshal([]byte(d.CredentialEnvelope.String), &env); err != nil {
			failedDrainIDs = append(failedDrainIDs, d.ID)
			continue
		}
		plain, err := envelope.Open(keyFrom, env, envelope.AuditExportDrainContext(d.OrganizationID, d.ID))
		if err != nil {
			failedDrainIDs = append(failedDrainIDs, d.ID)
			continue
		}
		clear(plain)
	}
	notifyRead, err := qRead.ListNotificationURLsForKEK(ctx)
	if err != nil {
		return RunResult{}, err
	}
	var failedNotifyIDs []string
	for _, n := range notifyRead {
		if n.RootKekVersion != fromVer {
			// Sealed under a version no longer loaded (an older release
			// rotated after a rollback): already unreadable, and the
			// person is asked to set it again. Nothing to rewrap.
			continue
		}
		plain, err := openNotificationURL(keyFrom, n.UrlEnvelope, n.IdentityID)
		if err != nil {
			failedNotifyIDs = append(failedNotifyIDs, n.IdentityID)
			continue
		}
		clear(plain)
	}
	pushRead, err := pushSecretsUnder(ctx, qRead, fromVer)
	if err != nil {
		return RunResult{}, err
	}
	var failedPushIDs []string
	for _, s := range pushRead {
		plain, err := s.open(keyFrom)
		if err != nil {
			failedPushIDs = append(failedPushIDs, s.id)
			continue
		}
		clear(plain)
	}
	if len(failedPushIDs) > 0 || len(failedIDs) > 0 || len(failedSigningIDs) > 0 || len(failedDrainIDs) > 0 || len(failedNotifyIDs) > 0 {
		return RunResult{}, &VerifyError{
			TargetVersion:              toVer,
			SourceVersion:              fromVer,
			OrganizationIDs:            failedIDs,
			SigningKeyIDs:              failedSigningIDs,
			AuditExportIDs:             failedDrainIDs,
			NotificationURLIdentityIDs: failedNotifyIDs,
			PushIDs:                    failedPushIDs,
		}
	}
	if e.beforeSwitch != nil {
		if err := e.beforeSwitch(); err != nil {
			return RunResult{}, err
		}
	}

	// Step 5: Switch in a single transaction (and keep N loaded as retired for
	// HMAC verification only, updated in the same single-writer critical section).
	if onProgress != nil {
		onProgress(Progress{Phase: "switching"})
	}
	var signingRewrapped, drainsRewrapped, notifyRewrapped, pushRewrapped, totalOrgs int
	var durationMs int64
	err = e.runStateTx(ctx, func(ctx context.Context, tx *storage.Tx) error {
		q := query.New(tx)
		cur, err := q.GetInstallation(ctx)
		if err != nil {
			return err
		}
		if cur.KeyRotationState != "verifying" || cur.RootKekVersion != fromVer {
			return fmt.Errorf("rotation state changed before switch (state=%q, version=%d)", cur.KeyRotationState, cur.RootKekVersion)
		}
		inf, err := q.GetInFlightRootKEKVersion(ctx)
		if err != nil || inf.State != "pending" || inf.Version != toVer {
			return errors.New("rotation was aborted before switch")
		}
		// Verify any Organization created between Verify's read and this Switch tx.
		txOrgs, err := q.ListOrganizationsForKEK(ctx)
		if err != nil {
			return err
		}
		totalOrgs = len(txOrgs)
		var lateFailed []string
		for _, o := range txOrgs {
			if o.RootKekVersion != toVer {
				lateFailed = append(lateFailed, o.ID)
				continue
			}
			if _, already := verifiedIDs[o.ID]; already || !o.WrappedOrgKek.Valid {
				continue
			}
			var env envelope.Envelope
			if err := json.Unmarshal([]byte(o.WrappedOrgKek.String), &env); err != nil {
				lateFailed = append(lateFailed, o.ID)
				continue
			}
			plain, err := envelope.UnwrapOrgKEK(keyTo, env, o.ID)
			if err != nil {
				lateFailed = append(lateFailed, o.ID)
				continue
			}
			clear(plain)
		}
		if len(lateFailed) > 0 {
			return &VerifyError{TargetVersion: toVer, OrganizationIDs: lateFailed}
		}

		// Rewrap signing_keys.private_key_wrapped from N to N+1.
		skeys, err := q.ListSigningKeysForKEK(ctx)
		if err != nil {
			return err
		}
		signingRewrapped = 0
		for _, sk := range skeys {
			var env envelope.Envelope
			if err := json.Unmarshal([]byte(sk.PrivateKeyWrapped), &env); err != nil {
				return fmt.Errorf("signing key %s envelope: %w", sk.ID, err)
			}
			plain, err := envelope.Open(keyFrom, env, envelope.JWTSigningKeyContext(sk.ID))
			if err != nil {
				return fmt.Errorf("signing key %s open under version %d: %w", sk.ID, fromVer, err)
			}
			rewrapped, err := envelope.Seal(keyTo, plain, envelope.JWTSigningKeyContext(sk.ID))
			clear(plain)
			if err != nil {
				return fmt.Errorf("signing key %s seal under version %d: %w", sk.ID, toVer, err)
			}
			raw, err := json.Marshal(rewrapped)
			if err != nil {
				return err
			}
			if err := q.UpdateSigningKeyWrapped(ctx, query.UpdateSigningKeyWrappedParams{
				PrivateKeyWrapped: string(raw),
				ID:                sk.ID,
			}); err != nil {
				return err
			}
			signingRewrapped++
		}

		// Rewrap draining audit_exports.credential_envelope from N to N+1.
		drains, err := q.ListDrainingAuditExportsForKEK(ctx)
		if err != nil {
			return err
		}
		drainsRewrapped = 0
		for _, d := range drains {
			if !d.CredentialEnvelope.Valid {
				continue
			}
			var env envelope.Envelope
			if err := json.Unmarshal([]byte(d.CredentialEnvelope.String), &env); err != nil {
				return fmt.Errorf("draining audit export %s envelope: %w", d.ID, err)
			}
			plain, err := envelope.Open(keyFrom, env, envelope.AuditExportDrainContext(d.OrganizationID, d.ID))
			if err != nil {
				return fmt.Errorf("draining audit export %s open under version %d: %w", d.ID, fromVer, err)
			}
			rewrapped, err := envelope.Seal(keyTo, plain, envelope.AuditExportDrainContext(d.OrganizationID, d.ID))
			clear(plain)
			if err != nil {
				return fmt.Errorf("draining audit export %s seal under version %d: %w", d.ID, toVer, err)
			}
			raw, err := json.Marshal(rewrapped)
			if err != nil {
				return err
			}
			if err := q.UpdateAuditExportCredential(ctx, query.UpdateAuditExportCredentialParams{
				CredentialEnvelope: sql.NullString{String: string(raw), Valid: true},
				ID:                 d.ID,
			}); err != nil {
				return err
			}
			drainsRewrapped++
		}

		// Rewrap notification_urls.url_envelope from N to N+1: every one
		// sealed under N, including any set since the verify step read
		// them (a write job seals under the active version, which is N
		// until this one commits).
		notify, err := q.ListNotificationURLsForKEK(ctx)
		if err != nil {
			return err
		}
		notifyRewrapped = 0
		for _, n := range notify {
			if n.RootKekVersion != fromVer {
				continue
			}
			plain, err := openNotificationURL(keyFrom, n.UrlEnvelope, n.IdentityID)
			if err != nil {
				return fmt.Errorf("notification URL of %s open under version %d: %w", n.IdentityID, fromVer, err)
			}
			rewrapped, err := envelope.Seal(keyTo, plain, envelope.NotificationURLContext(n.IdentityID))
			clear(plain)
			if err != nil {
				return fmt.Errorf("notification URL of %s seal under version %d: %w", n.IdentityID, toVer, err)
			}
			raw, err := json.Marshal(rewrapped)
			if err != nil {
				return err
			}
			if err := q.UpdateNotificationURLWrapped(ctx, query.UpdateNotificationURLWrappedParams{
				UrlEnvelope: string(raw), RootKekVersion: toVer, IdentityID: n.IdentityID,
			}); err != nil {
				return err
			}
			notifyRewrapped++
		}

		// Rewrap the phone notifications' signing key and every
		// subscription, by the same rule.
		push, err := pushSecretsUnder(ctx, q, fromVer)
		if err != nil {
			return err
		}
		for _, s := range push {
			if err := s.rewrap(ctx, q, keyFrom, keyTo, toVer); err != nil {
				return fmt.Errorf("phone notification secret %s from version %d to %d: %w", s.id, fromVer, toVer, err)
			}
		}
		pushRewrapped = len(push)

		// Update root_kek_versions: N -> retired, N+1 -> active.
		nowTime := e.now().UTC()
		nowUS := nowTime.UnixMicro()
		if !startedAt.IsZero() && nowTime.After(startedAt) {
			durationMs = nowTime.Sub(startedAt).Milliseconds()
		}
		var fromActivated sql.NullInt64
		for _, r := range rows {
			if r.Version == fromVer {
				fromActivated = r.ActivatedAt
				break
			}
		}
		if _, err := q.UpdateRootKEKVersionState(ctx, query.UpdateRootKEKVersionStateParams{
			State:       "retired",
			ActivatedAt: fromActivated,
			RetiredAt:   sql.NullInt64{Int64: nowUS, Valid: true},
			Version:     fromVer,
		}); err != nil {
			return err
		}
		if _, err := q.UpdateRootKEKVersionState(ctx, query.UpdateRootKEKVersionStateParams{
			State:       "active",
			ActivatedAt: sql.NullInt64{Int64: nowUS, Valid: true},
			Version:     toVer,
		}); err != nil {
			return err
		}
		if err := q.SwitchInstallationRootKEK(ctx, query.SwitchInstallationRootKEKParams{
			KekCanary:      inFlight.CanaryRaw,
			RootKekVersion: toVer,
		}); err != nil {
			return err
		}
		orgsCount := rewrappedOrgs
		if orgsCount == 0 && totalOrgs > 0 {
			// Resumed in verifying after a crash: all live/destroyed orgs were rewrapped.
			orgsCount = totalOrgs
		}
		_, err = audit.Record(ctx, tx, audit.Event{
			Type:     RotatedEvent,
			Decision: audit.Info,
			Metadata: jsvalue.Object{
				{Key: "fromVersion", Value: float64(fromVer)},
				{Key: "toVersion", Value: float64(toVer)},
				{Key: "organizationsRewrapped", Value: float64(orgsCount)},
				{Key: "durationMs", Value: float64(durationMs)},
			},
		})
		return err
	}, toVer, 0, fromVer, "idle", false, true)
	if err != nil {
		return RunResult{}, err
	}
	if e.OnRotationIdle != nil {
		e.OnRotationIdle(toVer)
	}

	orgsCount := rewrappedOrgs
	if orgsCount == 0 && totalOrgs > 0 {
		orgsCount = totalOrgs
	}
	return RunResult{
		FromVersion:               fromVer,
		ToVersion:                 toVer,
		OrganizationsRewrapped:    orgsCount,
		SigningKeysRewrapped:      signingRewrapped,
		DrainsRewrapped:           drainsRewrapped,
		NotificationURLsRewrapped: notifyRewrapped,
		PushRewrapped:             pushRewrapped,
		DurationMs:                durationMs,
	}, nil
}

// rewrapOneOrg opens one Organization's wrapped KEK under its current version
// and wraps it under targetVer with the same AAD, in one write job.
func (e *Engine) rewrapOneOrg(ctx context.Context, orgID string, targetVer int64, aborting bool) (bool, error) {
	keyTarget, ok := e.RootKeys.Key(targetVer)
	if !ok {
		return false, fmt.Errorf("Root KEK version %d is not loaded", targetVer)
	}
	release, err := e.enterAdmit()
	if err != nil {
		return false, err
	}
	defer release()

	var did bool
	err = e.Writer.Job(ctx, nil, func(ctx context.Context, tx *storage.Tx) error {
		q := query.New(tx)
		inst, err := q.GetInstallation(ctx)
		if err != nil {
			return err
		}
		if inst.KeyRotationState != "rewrapping" {
			return fmt.Errorf("rotation state changed from rewrapping to %q", inst.KeyRotationState)
		}
		inf, err := q.GetInFlightRootKEKVersion(ctx)
		if err != nil {
			return fmt.Errorf("in-flight Root KEK version disappeared: %w", err)
		}
		if aborting {
			if inf.State != "aborting" {
				return fmt.Errorf("expected aborting version row, got %q", inf.State)
			}
		} else {
			if inf.State != "pending" {
				return errors.New("rotation is aborting; stopping forward rewrap")
			}
		}

		var wrapped sql.NullString
		var curVer int64
		err = tx.QueryRowContext(ctx, "SELECT wrapped_org_kek, root_kek_version FROM organizations WHERE id = ?", orgID).Scan(&wrapped, &curVer)
		if errors.Is(err, sql.ErrNoRows) || curVer == targetVer {
			return nil
		}
		if err != nil {
			return err
		}
		if !wrapped.Valid {
			n, err := q.UpdateDestroyedOrganizationKEKVersion(ctx, query.UpdateDestroyedOrganizationKEKVersionParams{
				RootKekVersion:  targetVer,
				ID:              orgID,
				ExpectedVersion: curVer,
			})
			if err != nil {
				return err
			}
			did = n > 0
			return nil
		}
		keyCur, ok := e.RootKeys.Key(curVer)
		if !ok {
			return fmt.Errorf("Organization %s is wrapped under Root KEK version %d, which is not loaded", orgID, curVer)
		}
		var env envelope.Envelope
		if err := json.Unmarshal([]byte(wrapped.String), &env); err != nil {
			return fmt.Errorf("Organization %s wrapped KEK envelope: %w", orgID, err)
		}
		plain, err := envelope.UnwrapOrgKEK(keyCur, env, orgID)
		if err != nil {
			return fmt.Errorf("Organization %s unwrap under version %d: %w", orgID, curVer, err)
		}
		newEnv, err := envelope.Seal(keyTarget, plain, envelope.OrgKEKContext(orgID))
		clear(plain)
		if err != nil {
			return fmt.Errorf("Organization %s wrap under version %d: %w", orgID, targetVer, err)
		}
		raw, err := json.Marshal(newEnv)
		if err != nil {
			return err
		}
		n, err := q.UpdateOrganizationKEK(ctx, query.UpdateOrganizationKEKParams{
			WrappedOrgKek:   sql.NullString{String: string(raw), Valid: true},
			RootKekVersion:  targetVer,
			ID:              orgID,
			ExpectedVersion: curVer,
		})
		if err != nil {
			return err
		}
		did = n > 0
		return nil
	})
	return did, err
}

// Abort abandons a rotation before the switch (ADR-0066 1b "Abort"):
//   - If idle with a pending row: deletes the pending row and records
//     installation.kek_rotation_aborted.
//   - If rewrapping or verifying with a pending row, or rewrapping with an
//     aborting row: marks the row aborting (state rewrapping), rewraps any
//     moved Organizations back to N, then deletes the aborting row, returns to
//     idle, and records installation.kek_rotation_aborted.
func (e *Engine) Abort(ctx context.Context, onProgress func(Progress)) (AbortResult, error) {
	// If a forward Run is currently executing in this process, cancel it and
	// wait for it to stop before beginning the abort.
	for {
		e.mu.Lock()
		if !e.running {
			runCtx, cancel := context.WithCancel(ctx)
			doneCh := make(chan struct{})
			e.running = true
			e.cancelRun = cancel
			e.runDone = doneCh
			e.mu.Unlock()
			defer func() {
				cancel()
				e.mu.Lock()
				e.running = false
				e.cancelRun = nil
				e.runDone = nil
				close(doneCh)
				e.mu.Unlock()
			}()
			return e.abortLocked(runCtx, onProgress)
		}
		cancel := e.cancelRun
		waitCh := e.runDone
		e.mu.Unlock()
		if cancel != nil {
			cancel()
		}
		select {
		case <-waitCh:
		case <-ctx.Done():
			return AbortResult{}, ctx.Err()
		}
	}
}

func (e *Engine) abortLocked(ctx context.Context, onProgress func(Progress)) (AbortResult, error) {
	inst, activeCanary, rows, err := ReadVersions(ctx, e.Writer.Store.Reader())
	if err != nil {
		return AbortResult{}, err
	}
	var inFlight *VersionRow
	for i := range rows {
		if rows[i].State == "pending" || rows[i].State == "aborting" {
			cp := rows[i]
			inFlight = &cp
			break
		}
	}
	if inFlight == nil {
		return AbortResult{}, ErrNoInFlightRotation
	}

	fromVer := inst.RootKekVersion
	toVer := inFlight.Version

	// Fast path: idle + pending (nothing moved yet, no HMACs written under N+1).
	if inst.KeyRotationState == "idle" && inFlight.State == "pending" {
		err = e.runStateTx(ctx, func(ctx context.Context, tx *storage.Tx) error {
			q := query.New(tx)
			cur, err := q.GetInstallation(ctx)
			if err != nil {
				return err
			}
			if cur.KeyRotationState != "idle" {
				return fmt.Errorf("rotation state changed from idle to %q; run abort again", cur.KeyRotationState)
			}
			var onNext int
			if err := tx.QueryRowContext(ctx, "SELECT COUNT(*) FROM organizations WHERE root_kek_version = ?", toVer).Scan(&onNext); err != nil {
				return err
			}
			if onNext > 0 {
				return fmt.Errorf("%d Organization(s) are already on version %d; cannot skip rewrap back", onNext, toVer)
			}
			n, err := q.DeleteInFlightRootKEKVersion(ctx, toVer)
			if err != nil {
				return err
			}
			if n == 0 {
				return ErrNoInFlightRotation
			}
			_, err = audit.Record(ctx, tx, audit.Event{
				Type:     RotationAbortedEvent,
				Decision: audit.Info,
				Metadata: jsvalue.Object{
					{Key: "fromVersion", Value: float64(fromVer)},
					{Key: "toVersion", Value: float64(toVer)},
					{Key: "stage", Value: "pending"},
					{Key: "organizationsRewrappedBack", Value: float64(0)},
				},
			})
			return err
		}, fromVer, 0, 0, "idle", false, false)
		if err != nil {
			return AbortResult{}, err
		}
		if e.OnRotationIdle != nil {
			e.OnRotationIdle(fromVer)
		}
		return AbortResult{
			FromVersion: fromVer,
			ToVersion:   toVer,
			Stage:       "pending",
		}, nil
	}

	// Rewrapping, verifying, or already aborting: needs both N and N+1 loaded.
	if e.RootKeys == nil {
		return AbortResult{}, fmt.Errorf("aborting from state %q needs both Root KEK versions %d and %d loaded", inst.KeyRotationState, fromVer, toVer)
	}
	keyFrom, okFrom := e.RootKeys.Key(fromVer)
	if !okFrom || !envelope.VerifyCanary(keyFrom, activeCanary, inst.ID) {
		return AbortResult{}, fmt.Errorf("active Root KEK version %d is not loaded", fromVer)
	}
	keyTo, okTo := e.RootKeys.Key(toVer)
	if !okTo || !envelope.VerifyCanary(keyTo, inFlight.Canary, inst.ID) {
		return AbortResult{}, fmt.Errorf("Root KEK version %d is not loaded; restore version %d from escrow to complete the abort", toVer, toVer)
	}

	stage := inst.KeyRotationState
	if inFlight.State == "aborting" {
		stage = "aborting"
	}
	startedAt := e.rotationStartedAt(ctx, fromVer, toVer)
	if startedAt.IsZero() && inFlight.CreatedAt > 0 {
		startedAt = time.UnixMicro(inFlight.CreatedAt).UTC()
	}

	// Mark row aborting and state rewrapping in one transaction (and switch
	// KeyRing back to N in the same single-writer critical section, ADR-0066 1c).
	if inFlight.State == "pending" {
		err = e.runStateTx(ctx, func(ctx context.Context, tx *storage.Tx) error {
			q := query.New(tx)
			cur, err := q.GetInstallation(ctx)
			if err != nil {
				return err
			}
			if cur.RootKekVersion != fromVer {
				return fmt.Errorf("rotation already switched to version %d; abort is only available before the switch", cur.RootKekVersion)
			}
			if e.OnBeforeLeaveIdle != nil {
				e.OnBeforeLeaveIdle()
			}
			if _, err := q.UpdateRootKEKVersionState(ctx, query.UpdateRootKEKVersionStateParams{
				State:   "aborting",
				Version: toVer,
			}); err != nil {
				return err
			}
			return q.UpdateInstallationRotationState(ctx, "rewrapping")
		}, fromVer, toVer, 0, "rewrapping", true, false)
		if err != nil {
			return AbortResult{}, err
		}
		if e.afterAbortStart != nil {
			if err := e.afterAbortStart(); err != nil {
				return AbortResult{}, err
			}
		}
	} else {
		e.RootKeys.UpdateRotation(fromVer, toVer, 0, "rewrapping", true, false)
	}
	abortStartedAt := e.now().UTC()

	// Rewrap any Organizations on toVer back to fromVer, one job per Organization.
	rewrappedBack := 0
	for {
		orgs, err := query.New(e.Writer.Store.Reader()).ListOrganizationsForKEK(ctx)
		if err != nil {
			return AbortResult{}, err
		}
		var toMove []query.ListOrganizationsForKEKRow
		for _, o := range orgs {
			if o.RootKekVersion != fromVer {
				toMove = append(toMove, o)
			}
		}
		if len(toMove) == 0 {
			break
		}
		total := len(toMove)
		for i, o := range toMove {
			if err := ctx.Err(); err != nil {
				return AbortResult{}, err
			}
			did, err := e.rewrapOneOrg(ctx, o.ID, fromVer, true)
			if err != nil {
				return AbortResult{}, err
			}
			if did {
				rewrappedBack++
			}
			if onProgress != nil {
				onProgress(Progress{Phase: "aborting", OrganizationID: o.ID, Done: i + 1, Total: total})
			}
			if err := ctx.Err(); err != nil {
				return AbortResult{}, err
			}
			if e.afterAbortOrg != nil {
				if err := e.afterAbortOrg(o.ID, i+1, total); err != nil {
					return AbortResult{}, err
				}
			}
		}
	}

	// Final abort transaction: delete aborting row, return to idle, record audit event.
	err = e.runStateTx(ctx, func(ctx context.Context, tx *storage.Tx) error {
		q := query.New(tx)
		var remaining int
		if err := tx.QueryRowContext(ctx, "SELECT COUNT(*) FROM organizations WHERE root_kek_version != ?", fromVer).Scan(&remaining); err != nil {
			return err
		}
		if remaining > 0 {
			return fmt.Errorf("%d Organization(s) still not back on version %d", remaining, fromVer)
		}
		if _, err := q.DeleteInFlightRootKEKVersion(ctx, toVer); err != nil {
			return err
		}
		if err := q.UpdateInstallationRotationState(ctx, "idle"); err != nil {
			return err
		}
		_, err = audit.Record(ctx, tx, audit.Event{
			Type:     RotationAbortedEvent,
			Decision: audit.Info,
			Metadata: jsvalue.Object{
				{Key: "fromVersion", Value: float64(fromVer)},
				{Key: "toVersion", Value: float64(toVer)},
				{Key: "stage", Value: stage},
				{Key: "organizationsRewrappedBack", Value: float64(rewrappedBack)},
			},
		})
		return err
	}, fromVer, 0, 0, "idle", false, false)
	if err != nil {
		return AbortResult{}, err
	}
	if e.OnRotationIdle != nil {
		e.OnRotationIdle(fromVer)
	}

	return AbortResult{
		FromVersion:                fromVer,
		ToVersion:                  toVer,
		Stage:                      stage,
		OrganizationsRewrappedBack: rewrappedBack,
		HMACWindowStart:            startedAt,
		HMACWindowEnd:              abortStartedAt,
		HadHMACWindow:              true,
	}, nil
}

// AbortRecord is the latest installation.kek_rotation_aborted event.
type AbortRecord struct {
	At          time.Time
	FromVersion int64
	ToVersion   int64
}

// LastAbort returns the latest recorded rotation abort, if any. Image begin
// uses its time to refuse a root-kek-next left over from that abort.
func LastAbort(ctx context.Context, db query.DBTX) (AbortRecord, bool, error) {
	var at int64
	var raw sql.NullString
	err := db.QueryRowContext(ctx,
		"SELECT occurred_at, metadata FROM audit_events WHERE event_type = ? ORDER BY event_order DESC LIMIT 1",
		RotationAbortedEvent).Scan(&at, &raw)
	if errors.Is(err, sql.ErrNoRows) {
		return AbortRecord{}, false, nil
	}
	if err != nil {
		return AbortRecord{}, false, fmt.Errorf("read the last rotation abort: %w", err)
	}
	rec := AbortRecord{At: time.UnixMicro(at).UTC()}
	if raw.Valid {
		var meta struct {
			FromVersion int64 `json:"fromVersion"`
			ToVersion   int64 `json:"toVersion"`
		}
		if json.Unmarshal([]byte(raw.String), &meta) == nil {
			rec.FromVersion, rec.ToVersion = meta.FromVersion, meta.ToVersion
		}
	}
	return rec, true, nil
}

// ErrNoInFlightRotation indicates no pending or aborting row exists in
// root_kek_versions.
var ErrNoInFlightRotation = errors.New("no pending or aborting Root KEK rotation")

func (e *Engine) rotationStartedAt(ctx context.Context, fromVer, toVer int64) time.Time {
	rows, err := e.Writer.Store.Reader().QueryContext(ctx,
		"SELECT occurred_at, metadata FROM audit_events WHERE event_type = ? ORDER BY event_order DESC LIMIT 20",
		RotationStartedEvent)
	if err != nil {
		return time.Time{}
	}
	defer rows.Close()
	for rows.Next() {
		var at int64
		var raw sql.NullString
		if err := rows.Scan(&at, &raw); err != nil || !raw.Valid {
			continue
		}
		var meta struct {
			FromVersion int64 `json:"fromVersion"`
			ToVersion   int64 `json:"toVersion"`
		}
		if json.Unmarshal([]byte(raw.String), &meta) == nil && meta.FromVersion == fromVer && meta.ToVersion == toVer {
			return time.UnixMicro(at).UTC()
		}
	}
	return time.Time{}
}

// RecordRetiredIfNeeded records installation.kek_retired for every retired
// version in root_kek_versions that does not yet have an installation.kek_retired
// audit event. It is idempotent and returns the versions recorded.
func RecordRetiredIfNeeded(ctx context.Context, writer *write.Writer) ([]int64, error) {
	versions, err := query.New(writer.Store.Reader()).ListRootKEKVersions(ctx)
	if err != nil {
		if isNoSuchTable(err) {
			return nil, nil
		}
		return nil, err
	}
	var retired []int64
	for _, v := range versions {
		if v.State == "retired" {
			retired = append(retired, v.Version)
		}
	}
	if len(retired) == 0 {
		return nil, nil
	}
	recorded := map[int64]bool{}
	rows, err := writer.Store.Reader().QueryContext(ctx,
		"SELECT metadata FROM audit_events WHERE event_type = ?", RetiredEvent)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var raw sql.NullString
		if err := rows.Scan(&raw); err != nil || !raw.Valid {
			continue
		}
		var meta struct {
			Version int64 `json:"version"`
		}
		if json.Unmarshal([]byte(raw.String), &meta) == nil && meta.Version > 0 {
			recorded[meta.Version] = true
		}
	}
	rows.Close()

	var missing []int64
	for _, v := range retired {
		if !recorded[v] {
			missing = append(missing, v)
		}
	}
	if len(missing) == 0 {
		return nil, nil
	}
	slices.Sort(missing)

	var out []int64
	err = writer.Job(ctx, nil, func(ctx context.Context, tx *storage.Tx) error {
		// Re-check inside tx to keep idempotent under concurrent calls.
		txRecorded := map[int64]bool{}
		r2, err := tx.QueryContext(ctx, "SELECT metadata FROM audit_events WHERE event_type = ?", RetiredEvent)
		if err != nil {
			return err
		}
		for r2.Next() {
			var raw sql.NullString
			if err := r2.Scan(&raw); err != nil || !raw.Valid {
				continue
			}
			var meta struct {
				Version int64 `json:"version"`
			}
			if json.Unmarshal([]byte(raw.String), &meta) == nil && meta.Version > 0 {
				txRecorded[meta.Version] = true
			}
		}
		r2.Close()
		out = out[:0]
		for _, v := range missing {
			if txRecorded[v] {
				continue
			}
			if _, err := audit.Record(ctx, tx, audit.Event{
				Type:     RetiredEvent,
				Decision: audit.Info,
				Metadata: jsvalue.Object{
					{Key: "version", Value: float64(v)},
				},
			}); err != nil {
				return err
			}
			out = append(out, v)
		}
		return nil
	})
	return out, err
}

// openNotificationURL opens a person's notification URL envelope under
// key. The error never holds the URL.
func openNotificationURL(key []byte, sealed, identityID string) ([]byte, error) {
	var env envelope.Envelope
	if err := json.Unmarshal([]byte(sealed), &env); err != nil {
		return nil, errors.New("not an envelope")
	}
	return envelope.Open(key, env, envelope.NotificationURLContext(identityID))
}
