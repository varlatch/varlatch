// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/sigstore/sigstore-go/pkg/root"

	"github.com/varlatch/varlatch/go/lib/launcherchan"
	"github.com/varlatch/varlatch/go/lib/release"
)

const (
	// RecordFormat is the record.json format written and read by this launcher.
	RecordFormat = 1

	// RecordFile is the record's filename inside the runtime volume.
	RecordFile = "record.json"

	// BuiltinMinimumFloor is the lowest Varlatch release version this launcher
	// will run in managed mode (the first release speaking the private channel
	// protocol; prereleases of 0.60.0 such as 0.60.0-dev and 0.60.0-rc.1 sort
	// above 0.60.0-0, while 0.59.x and earlier sort below it).
	BuiltinMinimumFloor = "0.60.0-0"
)

// Record is /var/lib/varlatch-runtime/record.json (ADR-0076 Decision 5).
type Record struct {
	Format           int                 `json:"format"`
	Launcher         string              `json:"launcher"`
	Current          *RecordedRelease    `json:"current"`
	Previous         *RecordedRelease    `json:"previous,omitempty"`
	PreviousSnapshot *PairSnapshot       `json:"previousSnapshot,omitempty"`
	Floor            string              `json:"floor"`
	Undone           []string            `json:"undone,omitempty"`
	Accepted         []AcceptedUse       `json:"accepted,omitempty"`
	Operation        *Operation          `json:"operation,omitempty"`
	LastOperation    *CompletedOperation `json:"lastOperation,omitempty"`
	LastTrustUpdate  *TrustUpdateRecord  `json:"lastTrustUpdate,omitempty"`
	SeenOperations   []string            `json:"seenOperations,omitempty"`
	SeenRequests     []string            `json:"seenRequests,omitempty"`
}

// AcceptedOutcome classifies whether an irreversible operation that consumed
// VARLATCH_RELEASES_ACCEPT ended before PhaseStopping (safe for an operator to
// clear with `launcher clear-accept <version>`) or reached PhaseStopping
// (never clearable).
type AcceptedOutcome string

const (
	AcceptedOutcomeAbortedPreStop  AcceptedOutcome = "aborted-pre-stop"
	AcceptedOutcomeReachedStopping AcceptedOutcome = "reached-stopping"
)

// AcceptedUse records that VARLATCH_RELEASES_ACCEPT=<Version> was consumed
// once by an irreversible operation (ADR-0076 Decision 4 Option A, L4).
// Persisted in record.json so a restart, a second request, or a crash never
// reuses the operator's env var.
type AcceptedUse struct {
	Version           string          `json:"version"`
	OperationID       string          `json:"operationId,omitempty"`
	UsedAt            string          `json:"usedAt,omitempty"`
	Outcome           AcceptedOutcome `json:"outcome,omitempty"`
	SnapshotArchiveID string          `json:"snapshotArchiveId,omitempty"`
	SnapshotSHA256    string          `json:"snapshotSha256,omitempty"`
}

// UnmarshalJSON accepts both the L4 structured object and legacy string entries
// written before L4.
func (a *AcceptedUse) UnmarshalJSON(data []byte) error {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) > 0 && trimmed[0] == '"' {
		var ver string
		if err := json.Unmarshal(trimmed, &ver); err != nil {
			return err
		}
		*a = AcceptedUse{Version: ver}
		return nil
	}
	type alias AcceptedUse
	var raw alias
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&raw); err != nil {
		return err
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return errors.New("trailing data in accepted entry")
	}
	*a = AcceptedUse(raw)
	return nil
}

// PairSnapshot records the pre-upgrade snapshot taken by the committed upgrade
// that established the active current/previous release pair. It stays with the
// pair across subsequent refused or undone attempts until a newer upgrade or
// rollback commits.
type PairSnapshot struct {
	OperationID string         `json:"operationId"`
	ArchiveID   string         `json:"archiveId"`
	SHA256      string         `json:"sha256"`
	Class       OperationClass `json:"class,omitempty"`
	Offsite     string         `json:"offsite,omitempty"`
}

// OperationKind identifies the kind of launcher operation (ADR-0076 Decision 5).
type OperationKind string

const (
	OpKindUpgrade  OperationKind = "upgrade"
	OpKindRollback OperationKind = "rollback"
	OpKindRestore  OperationKind = "restore"
	OpKindImage    OperationKind = "image"
	OpKindAdopt    OperationKind = "adopt"
)

// OperationClass identifies whether an operation is bounded or irreversible.
type OperationClass string

const (
	OpClassBounded      OperationClass = "bounded"
	OpClassIrreversible OperationClass = "irreversible"
)

// OperationPhase is a durable phase in the operation machine (ADR-0076 Decisions 5-7).
type OperationPhase string

const (
	PhaseClaimed          OperationPhase = "claimed"
	PhaseVerified         OperationPhase = "verified"
	PhaseAwaitingApproval OperationPhase = "awaiting-approval"
	PhaseStopping         OperationPhase = "stopping"
	PhaseStopped          OperationPhase = "stopped"
	PhaseBackedUp         OperationPhase = "backed-up"
	PhaseCopied           OperationPhase = "copied"
	PhaseKept             OperationPhase = "kept"
	PhaseSwapIntent       OperationPhase = "swap-intent"
	PhaseSwapped          OperationPhase = "swapped"
	PhaseHeld             OperationPhase = "held"
	PhaseCommitted        OperationPhase = "committed"
	PhaseUndoing          OperationPhase = "undoing"
	PhasePuttingBack      OperationPhase = "putting-back"
	PhasePutBack          OperationPhase = "put-back"
	PhaseUndoHeld         OperationPhase = "undo-held"
	PhaseUndoBlocked      OperationPhase = "undo-blocked"
	PhaseRestoring        OperationPhase = "restoring"
	PhaseRestored         OperationPhase = "restored"
)

// DataStepRecord records the intent and result of one engine data operation
// together with the SHA-256 digests of the database and WAL files it consumes
// and produces (ADR-0076 Decision 6 step 8).
type DataStepRecord struct {
	Op         string            `json:"op"`
	Status     string            `json:"status"` // "intent", "ok", "error"
	Inputs     map[string]string `json:"inputs,omitempty"`
	Outputs    map[string]string `json:"outputs,omitempty"`
	Error      string            `json:"error,omitempty"`
	StartedAt  string            `json:"startedAt"`
	FinishedAt string            `json:"finishedAt,omitempty"`
}

// Operation is the single active operation stored in record.json (ADR-0076 Decision 5).
type Operation struct {
	ID                  string           `json:"id"`
	Kind                OperationKind    `json:"kind"`
	RequestID           string           `json:"requestId"`
	RequestSHA256       string           `json:"requestSha256"`
	From                string           `json:"from"`
	To                  string           `json:"to"`
	ToRelease           *RecordedRelease `json:"toRelease,omitempty"`
	ToSchemaVersion     int64            `json:"toSchemaVersion,omitempty"`
	ToSecurityFloor     string           `json:"toSecurityFloor,omitempty"`
	FloorBefore         string           `json:"floorBefore,omitempty"`
	Class               OperationClass   `json:"class"`
	IrreversibleReasons []string         `json:"irreversibleReasons,omitempty"`
	Approval            string           `json:"approval,omitempty"`
	AcceptVersion       string           `json:"acceptVersion,omitempty"`
	AcceptUsedAt        string           `json:"acceptUsedAt,omitempty"`
	FromDigest          string           `json:"fromDigest,omitempty"`
	ToDigest            string           `json:"toDigest,omitempty"`
	ApprovalDeadline    string           `json:"approvalDeadline,omitempty"`
	EngineJournalID     string           `json:"engineJournalId,omitempty"`
	InstallationID      string           `json:"installationId,omitempty"`
	DevTrigger          bool             `json:"devTrigger,omitempty"`
	SnapshotOperationID string           `json:"snapshotOperationId,omitempty"`
	SnapshotArchiveID   string           `json:"snapshotArchiveId,omitempty"`
	SnapshotSHA256      string           `json:"snapshotSha256,omitempty"`
	SnapshotNote        string           `json:"snapshotNote,omitempty"`
	// SnapshotDeliveredAt is when the snapshot's off-site copy was read back
	// byte-equal, and SnapshotDestination the destination's fingerprint
	// (offsiteFingerprint). Both are "" for a snapshot without that check.
	SnapshotDeliveredAt string           `json:"snapshotDeliveredAt,omitempty"`
	SnapshotDestination string           `json:"snapshotDestination,omitempty"`
	Phase               OperationPhase   `json:"phase"`
	StartedAt           string           `json:"startedAt"`
	PhaseStartedAt      string           `json:"phaseStartedAt"`
	SwapIntent          bool             `json:"swapIntent,omitempty"`
	DataSteps           []DataStepRecord `json:"dataSteps,omitempty"`
	UndoReason          string           `json:"undoReason,omitempty"`
	UndoSkipUndone      bool             `json:"undoSkipUndone,omitempty"`
	BlockedReason       string           `json:"blockedReason,omitempty"`
	Warning             string           `json:"warning,omitempty"`
	Interrupted         bool             `json:"interrupted,omitempty"`
	// Offsite is "waived" when the admin's passkey-approved request
	// confirmed upgrading without an off-site copy (0.62.0): the launcher
	// keeps and checks its local offline snapshot only.
	Offsite string `json:"offsite,omitempty"`
}

// CompletedOperation records the outcome of the most recent operation.
type CompletedOperation struct {
	ID                string         `json:"id"`
	Kind              OperationKind  `json:"kind"`
	Class             OperationClass `json:"class,omitempty"`
	AcceptVersion     string         `json:"acceptVersion,omitempty"`
	AcceptUsedAt      string         `json:"acceptUsedAt,omitempty"`
	RequestID         string         `json:"requestId,omitempty"`
	RequestSHA256     string         `json:"requestSha256,omitempty"`
	From              string         `json:"from"`
	To                string         `json:"to"`
	FloorBefore       string         `json:"floorBefore,omitempty"`
	FloorAfter        string         `json:"floorAfter,omitempty"`
	Outcome           string         `json:"outcome"` // "committed", "undone", "refused", "cancelled", "interrupted"
	Reason            string         `json:"reason,omitempty"`
	Warning           string         `json:"warning,omitempty"`
	SnapshotArchiveID string         `json:"snapshotArchiveId,omitempty"`
	SnapshotSHA256    string         `json:"snapshotSha256,omitempty"`
	SnapshotPath      string         `json:"snapshotPath,omitempty"`
	StartedAt         string         `json:"startedAt,omitempty"`
	FinishedAt        string         `json:"finishedAt"`
	// Offsite is "waived" for an upgrade without an off-site copy.
	Offsite string `json:"offsite,omitempty"`
	// SnapshotDeliveredAt and SnapshotDestination are a committed upgrade's
	// (Operation's fields): recentDelivery reads them.
	SnapshotDeliveredAt string `json:"snapshotDeliveredAt,omitempty"`
	SnapshotDestination string `json:"snapshotDestination,omitempty"`
}

const (
	maxSeenHistory = 64
	retentionAge   = 30 * 24 * time.Hour
)

// RecordedRelease identifies a release admitted into releases/<version>/.
type RecordedRelease struct {
	Version      string               `json:"version"`
	Binaries     RecordedBinaries     `json:"binaries"`
	SumsRole     release.SumsRole     `json:"sumsRole"`
	SumsSHA256   string               `json:"sumsSha256"`
	Verification VerificationEvidence `json:"verification"`
}

// RecordedBinaries holds lowercase hex SHA-256 digests of a release's files.
type RecordedBinaries struct {
	Varlatchd   string `json:"varlatchd"`
	Varlatch    string `json:"varlatch"`
	ReleaseJSON string `json:"releaseJson"`
}

// VerificationEvidence records the offline verification artifacts stored with
// the release in releases/<version>/.
type VerificationEvidence struct {
	Signed            bool   `json:"signed"`
	Unsigned          bool   `json:"unsigned,omitempty"`
	BundleSHA256      string `json:"bundleSha256,omitempty"`
	TrustedRootSHA256 string `json:"trustedRootSha256,omitempty"`
}

// recordError categorizes why a present record.json is unusable.
type recordError struct {
	code   string
	reason string
	remedy string
}

func (e *recordError) Error() string { return e.reason }

func isHexSHA256(s string) bool {
	if len(s) != sha256.Size*2 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}

// computeFloor returns max(minFloor, securityFloor). When securityFloor is
// empty, minFloor is returned.
func computeFloor(minFloor, securityFloor string) (string, error) {
	if !release.ValidVersion(minFloor) {
		return "", fmt.Errorf("invalid minimum floor %q", minFloor)
	}
	if securityFloor == "" {
		return minFloor, nil
	}
	if !release.ValidVersion(securityFloor) {
		return "", fmt.Errorf("invalid securityFloor %q", securityFloor)
	}
	cmp, ok := release.CompareVersions(securityFloor, minFloor)
	if !ok {
		return "", fmt.Errorf("cannot compare securityFloor %q with minimum floor %q", securityFloor, minFloor)
	}
	if cmp > 0 {
		return securityFloor, nil
	}
	return minFloor, nil
}

func validateRecordedRelease(label string, rr *RecordedRelease) error {
	if rr == nil {
		return fmt.Errorf("%s release is missing", label)
	}
	if !release.ValidVersion(rr.Version) {
		return fmt.Errorf("%s version %q is not a valid release version", label, rr.Version)
	}
	if !isHexSHA256(rr.Binaries.Varlatchd) || !isHexSHA256(rr.Binaries.Varlatch) || !isHexSHA256(rr.Binaries.ReleaseJSON) {
		return fmt.Errorf("%s has invalid binary SHA-256 digest(s)", label)
	}
	if rr.SumsRole != release.RoleSeed && rr.SumsRole != release.RoleRelease {
		return fmt.Errorf("%s has invalid sumsRole %q", label, rr.SumsRole)
	}
	if !isHexSHA256(rr.SumsSHA256) {
		return fmt.Errorf("%s has invalid sumsSha256", label)
	}
	if rr.Verification.Signed {
		if rr.Verification.Unsigned {
			return fmt.Errorf("%s cannot be both signed and unsigned", label)
		}
		if !isHexSHA256(rr.Verification.BundleSHA256) || !isHexSHA256(rr.Verification.TrustedRootSHA256) {
			return fmt.Errorf("%s is signed but missing valid bundleSha256 or trustedRootSha256", label)
		}
	} else {
		if !rr.Verification.Unsigned {
			return fmt.Errorf("%s is neither signed nor marked unsigned", label)
		}
		if rr.Verification.BundleSHA256 != "" || rr.Verification.TrustedRootSHA256 != "" {
			return fmt.Errorf("%s is unsigned but carries signature evidence", label)
		}
	}
	return nil
}

func validateRecord(rec *Record, currentLauncherVersion string) *recordError {
	if rec.Format > RecordFormat {
		return &recordError{
			code:   "record-newer-launcher",
			reason: fmt.Sprintf("record format %d is newer than supported format %d (written by a newer launcher)", rec.Format, RecordFormat),
			remedy: "Deploy a newer Varlatch container image whose launcher supports this record format.",
		}
	}
	if rec.Format != RecordFormat {
		return &recordError{
			code:   "record-invalid",
			reason: fmt.Sprintf("record has unsupported format %d", rec.Format),
			remedy: "Inspect or repair /var/lib/varlatch-runtime/record.json, or re-adopt with a clean runtime volume.",
		}
	}
	if !release.ValidVersion(rec.Launcher) {
		return &recordError{
			code:   "record-invalid",
			reason: fmt.Sprintf("record has invalid launcher version %q", rec.Launcher),
			remedy: "Inspect /var/lib/varlatch-runtime/record.json.",
		}
	}
	if currentLauncherVersion != "" && release.ValidVersion(currentLauncherVersion) {
		if cmp, ok := release.CompareVersions(rec.Launcher, currentLauncherVersion); ok && cmp > 0 {
			return &recordError{
				code:   "record-newer-launcher",
				reason: fmt.Sprintf("record was written by a newer launcher (%s > %s)", rec.Launcher, currentLauncherVersion),
				remedy: "Deploy a container image with launcher " + rec.Launcher + " or newer.",
			}
		}
	}
	if err := validateRecordedRelease("current", rec.Current); err != nil {
		return &recordError{
			code:   "record-invalid",
			reason: "unusable record: " + err.Error(),
			remedy: "Inspect /var/lib/varlatch-runtime/record.json or re-adopt with a clean runtime volume.",
		}
	}
	if rec.Previous != nil {
		if err := validateRecordedRelease("previous", rec.Previous); err != nil {
			return &recordError{
				code:   "record-invalid",
				reason: "unusable record: " + err.Error(),
				remedy: "Inspect /var/lib/varlatch-runtime/record.json.",
			}
		}
	}
	if rec.PreviousSnapshot != nil {
		if !validSafeToken(rec.PreviousSnapshot.OperationID) || rec.PreviousSnapshot.ArchiveID == "" || !isHexSHA256(rec.PreviousSnapshot.SHA256) ||
			(rec.PreviousSnapshot.Class != "" && !isKnownOperationClass(rec.PreviousSnapshot.Class)) {
			return &recordError{
				code:   "record-invalid",
				reason: "unusable record: invalid previousSnapshot metadata",
				remedy: "Inspect /var/lib/varlatch-runtime/record.json.",
			}
		}
	}
	if !release.ValidVersion(rec.Floor) {
		return &recordError{
			code:   "record-invalid",
			reason: fmt.Sprintf("unusable record: invalid floor %q", rec.Floor),
			remedy: "Inspect /var/lib/varlatch-runtime/record.json.",
		}
	}
	if cmp, ok := release.CompareVersions(rec.Current.Version, rec.Floor); !ok || cmp < 0 {
		return &recordError{
			code:   "record-below-floor",
			reason: fmt.Sprintf("unusable record: current release %s is below floor %s", rec.Current.Version, rec.Floor),
			remedy: "A release below the recorded floor cannot run. Deploy an image at or above " + rec.Floor + ".",
		}
	}
	for _, v := range rec.Undone {
		if !release.ValidVersion(v) {
			return &recordError{
				code:   "record-invalid",
				reason: fmt.Sprintf("unusable record: invalid undone version %q", v),
				remedy: "Inspect /var/lib/varlatch-runtime/record.json.",
			}
		}
	}
	for _, a := range rec.Accepted {
		if !release.ValidVersion(a.Version) {
			return &recordError{
				code:   "record-invalid",
				reason: fmt.Sprintf("unusable record: invalid accepted version %q", a.Version),
				remedy: "Inspect /var/lib/varlatch-runtime/record.json.",
			}
		}
		if a.OperationID != "" && !validSafeToken(a.OperationID) {
			return &recordError{
				code:   "record-invalid",
				reason: fmt.Sprintf("unusable record: invalid accepted operationId %q", a.OperationID),
				remedy: "Inspect /var/lib/varlatch-runtime/record.json.",
			}
		}
		if a.SnapshotSHA256 != "" && !isHexSHA256(a.SnapshotSHA256) {
			return &recordError{
				code:   "record-invalid",
				reason: fmt.Sprintf("unusable record: invalid accepted snapshotSha256 for %s", a.Version),
				remedy: "Inspect /var/lib/varlatch-runtime/record.json.",
			}
		}
		if a.Outcome != "" && a.Outcome != AcceptedOutcomeAbortedPreStop && a.Outcome != AcceptedOutcomeReachedStopping {
			return &recordError{
				code:   "record-invalid",
				reason: fmt.Sprintf("unusable record: invalid accepted outcome %q for %s", a.Outcome, a.Version),
				remedy: "Inspect /var/lib/varlatch-runtime/record.json.",
			}
		}
	}
	if rec.Operation != nil {
		if rerr := validateOperation(rec, rec.Operation); rerr != nil {
			return rerr
		}
	}
	return nil
}

func validSafeToken(s string) bool {
	if s == "" || len(s) > 128 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		ok := (c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '-' || c == '_'
		if !ok {
			return false
		}
	}
	return true
}

func isKnownOperationKind(k OperationKind) bool {
	switch k {
	case OpKindUpgrade, OpKindRollback, OpKindRestore, OpKindImage, OpKindAdopt:
		return true
	default:
		return false
	}
}

func isKnownOperationClass(c OperationClass) bool {
	switch c {
	case OpClassBounded, OpClassIrreversible:
		return true
	default:
		return false
	}
}

func isKnownOperationPhase(p OperationPhase) bool {
	switch p {
	case PhaseClaimed, PhaseVerified, PhaseAwaitingApproval, PhaseStopping, PhaseStopped, PhaseBackedUp,
		PhaseCopied, PhaseKept, PhaseSwapIntent, PhaseSwapped, PhaseHeld,
		PhaseCommitted, PhaseUndoing, PhasePuttingBack, PhasePutBack,
		PhaseUndoHeld, PhaseUndoBlocked, PhaseRestoring, PhaseRestored:
		return true
	default:
		return false
	}
}

func phaseBeforeStopping(p OperationPhase) bool {
	return p == PhaseClaimed || p == PhaseVerified || p == PhaseAwaitingApproval
}

func validateOperation(rec *Record, op *Operation) *recordError {
	invalid := func(reason string) *recordError {
		return &recordError{
			code:   "record-invalid",
			reason: "unusable record operation: " + reason,
			remedy: "Inspect /var/lib/varlatch-runtime/record.json.",
		}
	}
	if !validSafeToken(op.ID) {
		return invalid(fmt.Sprintf("invalid operation id %q", op.ID))
	}
	if !isKnownOperationKind(op.Kind) {
		return &recordError{
			code:   "record-operation-unsupported",
			reason: fmt.Sprintf("record carries unknown operation kind %q (requires a newer launcher)", op.Kind),
			remedy: "Deploy a newer Varlatch container image whose launcher supports this operation kind.",
		}
	}
	if !isKnownOperationClass(op.Class) {
		return &recordError{
			code:   "record-operation-unsupported",
			reason: fmt.Sprintf("record carries unknown operation class %q (requires a newer launcher)", op.Class),
			remedy: "Deploy a newer Varlatch container image whose launcher supports this operation class.",
		}
	}
	if !isKnownOperationPhase(op.Phase) {
		return &recordError{
			code:   "record-operation-unsupported",
			reason: fmt.Sprintf("record carries unknown operation phase %q (requires a newer launcher)", op.Phase),
			remedy: "Deploy a newer Varlatch container image whose launcher supports this operation phase.",
		}
	}
	if !release.ValidVersion(op.From) || !release.ValidVersion(op.To) {
		return invalid(fmt.Sprintf("invalid from=%q or to=%q", op.From, op.To))
	}
	if op.RequestSHA256 != "" && !isHexSHA256(op.RequestSHA256) {
		return invalid("invalid requestSha256")
	}
	if op.SnapshotOperationID != "" && !validSafeToken(op.SnapshotOperationID) {
		return invalid(fmt.Sprintf("invalid snapshotOperationId %q", op.SnapshotOperationID))
	}
	if op.SnapshotSHA256 != "" && !isHexSHA256(op.SnapshotSHA256) {
		return invalid("invalid snapshotSha256")
	}
	if op.EngineJournalID != "" && !validSafeToken(op.EngineJournalID) {
		return invalid(fmt.Sprintf("invalid engineJournalId %q", op.EngineJournalID))
	}
	if op.ToSecurityFloor != "" && !release.ValidVersion(op.ToSecurityFloor) {
		return invalid(fmt.Sprintf("invalid toSecurityFloor %q", op.ToSecurityFloor))
	}
	if op.FloorBefore != "" && !release.ValidVersion(op.FloorBefore) {
		return invalid(fmt.Sprintf("invalid floorBefore %q", op.FloorBefore))
	}
	if op.ToRelease != nil {
		if err := validateRecordedRelease("operation.toRelease", op.ToRelease); err != nil {
			return invalid(err.Error())
		}
		if op.ToRelease.Version != op.To {
			return invalid(fmt.Sprintf("operation.toRelease version %s does not match to %s", op.ToRelease.Version, op.To))
		}
	}
	if (op.Phase == PhaseSwapIntent || op.Phase == PhaseSwapped) && !op.SwapIntent {
		return invalid(fmt.Sprintf("phase %s requires swapIntent=true", op.Phase))
	}
	if op.Kind == OpKindRestore {
		if op.SnapshotOperationID == "" {
			return invalid("restore operation requires snapshotOperationId")
		}
		if op.ToRelease == nil {
			return invalid("restore operation requires toRelease")
		}
		if op.SnapshotArchiveID == "" || !isHexSHA256(op.SnapshotSHA256) {
			return invalid("restore operation requires snapshotArchiveId and snapshotSha256")
		}
		switch op.Phase {
		case PhaseRestoring, PhaseRestored, PhaseCommitted:
		default:
			return invalid(fmt.Sprintf("restore operation has unsupported phase %s", op.Phase))
		}
		if cmp, ok := release.CompareVersions(op.To, rec.Floor); !ok || cmp < 0 {
			return &recordError{
				code:   "record-below-floor",
				reason: fmt.Sprintf("unusable record: restore target %s is below floor %s", op.To, rec.Floor),
				remedy: "A release below the recorded floor cannot run. Deploy an image at or above " + rec.Floor + ".",
			}
		}
	}
	// Structural commit-point invariant (ADR-0076 Decision 5):
	// current changes only in the commit write that sets phase=committed.
	if op.Phase == PhaseCommitted {
		if rec.Current.Version != op.To {
			return invalid(fmt.Sprintf("committed operation has to=%s but record current=%s", op.To, rec.Current.Version))
		}
	} else {
		if rec.Current.Version != op.From {
			return invalid(fmt.Sprintf("uncommitted operation (phase %s) has from=%s but record current=%s", op.Phase, op.From, rec.Current.Version))
		}
	}
	return nil
}

// readRecord inspects <runtimeDir>/record.json.
// Returns (nil, nil) if record.json does not exist.
// Returns (rec, nil) when present and structurally valid for this launcher.
// Returns (recOrNil, *recordError) when present but unusable.
func readRecord(runtimeDir, currentLauncherVersion string) (*Record, *recordError) {
	recordPath := filepath.Join(runtimeDir, RecordFile)
	fi, err := os.Lstat(recordPath)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, &recordError{
			code:   "record-unreadable",
			reason: fmt.Sprintf("cannot inspect %s: %v", recordPath, err),
			remedy: "Check runtime volume mount and permissions on /var/lib/varlatch-runtime.",
		}
	}
	if !fi.Mode().IsRegular() {
		return nil, &recordError{
			code:   "record-invalid",
			reason: fmt.Sprintf("%s is not a regular file", recordPath),
			remedy: "Remove the non-regular file at /var/lib/varlatch-runtime/record.json or replace the runtime volume and adopt.",
		}
	}
	raw, err := readRegularFileBounded(recordPath, maxRecordBytes)
	if err != nil {
		return nil, &recordError{
			code:   "record-unreadable",
			reason: fmt.Sprintf("reading %s: %v", recordPath, err),
			remedy: "Check runtime volume permissions and integrity.",
		}
	}

	// Peek format and launcher before strict decode so a record written by
	// a newer launcher with new fields still reports "newer launcher".
	var peek struct {
		Format   int    `json:"format"`
		Launcher string `json:"launcher"`
	}
	if json.Unmarshal(raw, &peek) == nil {
		if peek.Format > RecordFormat {
			return nil, &recordError{
				code:   "record-newer-launcher",
				reason: fmt.Sprintf("record format %d is newer than supported format %d (written by a newer launcher)", peek.Format, RecordFormat),
				remedy: "Deploy a newer Varlatch container image whose launcher supports this record format.",
			}
		}
		if peek.Launcher != "" && currentLauncherVersion != "" &&
			release.ValidVersion(peek.Launcher) && release.ValidVersion(currentLauncherVersion) {
			if cmp, ok := release.CompareVersions(peek.Launcher, currentLauncherVersion); ok && cmp > 0 {
				return nil, &recordError{
					code:   "record-newer-launcher",
					reason: fmt.Sprintf("record was written by a newer launcher (%s > %s)", peek.Launcher, currentLauncherVersion),
					remedy: "Deploy a container image with launcher " + peek.Launcher + " or newer.",
				}
			}
		}
	}

	var rec Record
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&rec); err != nil {
		return nil, &recordError{
			code:   "record-parse-error",
			reason: fmt.Sprintf("record %s cannot be parsed: %v", recordPath, err),
			remedy: "Do not fall back to the seed automatically; inspect the runtime volume or re-adopt with a fresh runtime volume.",
		}
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return nil, &recordError{
			code:   "record-parse-error",
			reason: fmt.Sprintf("record %s has trailing data", recordPath),
			remedy: "Inspect the runtime volume or re-adopt with a fresh runtime volume.",
		}
	}
	if rerr := validateRecord(&rec, currentLauncherVersion); rerr != nil {
		return &rec, rerr
	}
	return &rec, nil
}

func summarizeRecord(rec *Record, rerr *recordError) *launcherchan.RecordSummary {
	if rec == nil && rerr == nil {
		return &launcherchan.RecordSummary{Present: false, Usable: false}
	}
	s := &launcherchan.RecordSummary{
		Present: true,
		Usable:  rerr == nil,
	}
	if rec != nil {
		s.Format = rec.Format
		s.Launcher = rec.Launcher
		s.Floor = rec.Floor
		if rec.Current != nil {
			s.Current = rec.Current.Version
		}
		if rec.Previous != nil {
			s.Previous = rec.Previous.Version
		}
		if rec.PreviousSnapshot != nil {
			s.PreviousSnapshot = &launcherchan.PreviousSnapshotSummary{
				OperationID: rec.PreviousSnapshot.OperationID,
				ArchiveID:   rec.PreviousSnapshot.ArchiveID,
				SHA256:      rec.PreviousSnapshot.SHA256,
				Path:        snapshotRelPath(rec.PreviousSnapshot.OperationID),
				Class:       string(rec.PreviousSnapshot.Class),
				Offsite:     rec.PreviousSnapshot.Offsite,
			}
		}
		s.Undone = rec.Undone
		if len(rec.Accepted) > 0 {
			s.Accepted = make([]string, 0, len(rec.Accepted))
			for _, a := range rec.Accepted {
				s.Accepted = append(s.Accepted, a.Version)
			}
		}
		if rec.Operation != nil {
			s.Operation = true
			s.OperationID = rec.Operation.ID
			s.OperationPhase = string(rec.Operation.Phase)
		}
	}
	if rerr != nil {
		s.Reason = rerr.reason
	}
	return s
}

// recordDurabilityError indicates that a record.json write reached os.Rename
// and either the rename itself or the subsequent parent directory fsync
// returned an error. Until record.json and the runtime directory are synced
// and record.json is re-read under operation.lock, whether the old or new
// record is on disk (or survives a power loss) is uncertain.
type recordDurabilityError struct {
	dir string
	err error
}

func (e *recordDurabilityError) Error() string {
	return fmt.Sprintf("uncertain record durability in %s: %v", e.dir, e.err)
}

func (e *recordDurabilityError) Unwrap() error { return e.err }

// writeRecordDurably writes <runtimeDir>/record.json atomically: temp file,
// fsync file, rename, fsync directory (ADR-0076 Decision 5). beforeRename is
// an optional test hook invoked right after fsyncing and closing the temp file
// and right before rename; returning an error aborts before rename.
func writeRecordDurably(runtimeDir string, rec *Record, currentLauncherVersion string, beforeRename func(tmpPath string) error) error {
	return writeRecordDurablyWithOps(runtimeDir, rec, currentLauncherVersion, beforeRename, os.Rename, fsyncDir)
}

func writeRecordDurablyWithOps(runtimeDir string, rec *Record, currentLauncherVersion string, beforeRename func(tmpPath string) error, renameFn func(oldpath, newpath string) error, syncDir func(string) error) error {
	if renameFn == nil {
		renameFn = os.Rename
	}
	if syncDir == nil {
		syncDir = fsyncDir
	}
	if rec.Format == 0 {
		rec.Format = RecordFormat
	}
	if rerr := validateRecord(rec, currentLauncherVersion); rerr != nil {
		return rerr
	}
	b, err := json.MarshalIndent(rec, "", "  ")
	if err != nil {
		return fmt.Errorf("marshaling record: %w", err)
	}
	b = append(b, '\n')

	f, err := os.CreateTemp(runtimeDir, "."+RecordFile+".*")
	if err != nil {
		return fmt.Errorf("creating temp record in %s: %w", runtimeDir, err)
	}
	tmpPath := f.Name()
	cleanup := func() { _ = os.Remove(tmpPath) }
	if _, err := f.Write(b); err != nil {
		_ = f.Close()
		cleanup()
		return fmt.Errorf("writing temp record: %w", err)
	}
	if err := f.Chmod(0o644); err != nil {
		_ = f.Close()
		cleanup()
		return fmt.Errorf("chmod temp record: %w", err)
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		cleanup()
		return fmt.Errorf("syncing temp record: %w", err)
	}
	if err := f.Close(); err != nil {
		cleanup()
		return fmt.Errorf("closing temp record: %w", err)
	}
	if beforeRename != nil {
		if err := beforeRename(tmpPath); err != nil {
			cleanup()
			return err
		}
	}
	dest := filepath.Join(runtimeDir, RecordFile)
	if err := renameFn(tmpPath, dest); err != nil {
		cleanup()
		return &recordDurabilityError{
			dir: runtimeDir,
			err: fmt.Errorf("renaming record into place (outcome uncertain): %w", err),
		}
	}
	if err := syncDir(runtimeDir); err != nil {
		return &recordDurabilityError{dir: runtimeDir, err: err}
	}
	return nil
}

func fsyncDir(dir string) error {
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}

func fsyncRecordFile(path string) error {
	f, err := openRegularNoFollow(path)
	if err != nil {
		return err
	}
	defer f.Close()
	return f.Sync()
}

// syncRecordAndDir confirms durability of an existing <runtimeDir>/record.json
// by fsyncing both the record file itself and its parent runtime directory (N1/N3).
func syncRecordAndDir(runtimeDir string, syncFile, syncDir func(string) error) error {
	if syncFile == nil {
		syncFile = fsyncRecordFile
	}
	if syncDir == nil {
		syncDir = fsyncDir
	}
	recPath := filepath.Join(runtimeDir, RecordFile)
	if _, err := os.Lstat(recPath); errors.Is(err, fs.ErrNotExist) {
		return nil
	} else if err != nil {
		return &recordDurabilityError{dir: runtimeDir, err: err}
	}
	if err := syncFile(recPath); err != nil {
		return &recordDurabilityError{dir: runtimeDir, err: fmt.Errorf("syncing %s: %w", recPath, err)}
	}
	if err := syncDir(runtimeDir); err != nil {
		return &recordDurabilityError{dir: runtimeDir, err: err}
	}
	return nil
}

// ensureFileMode resets a non-symlink file or directory's permissions when a
// Landlocked child (same uid) may have changed its mode (ADR-0076 Decision 3:
// "the launcher treats every file's metadata as untrusted: it re-hashes before
// executing, and resets modes it relies on").
func ensureNotSymlinkMode(path string, wantDir bool, mode os.FileMode) error {
	fi, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if fi.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("%s must not be a symlink", path)
	}
	if wantDir && !fi.IsDir() {
		return fmt.Errorf("%s is not a directory", path)
	}
	if !wantDir && !fi.Mode().IsRegular() {
		return fmt.Errorf("%s is not a regular file", path)
	}
	if fi.Mode().Perm() != mode {
		if err := os.Chmod(path, mode); err != nil {
			return fmt.Errorf("resetting mode on %s: %w", path, err)
		}
	}
	return nil
}

// verifyRecordedRelease verifies rec.Current from <runtimeDir>/releases/<ver>/
// offline, checking signature (unless both the running image and the recorded
// release are UNSIGNED dev builds), sums hash, release.json, and both binaries
// from open file descriptors, returning an open verified descriptor for
// targetBinary ("varlatchd", "varlatch", or "" for verification only).
func verifyRecordedRelease(paths Paths, rec *Record, targetBinary string) (*verifiedSeed, error) {
	if rec == nil || rec.Current == nil {
		return nil, errors.New("record has no current release")
	}
	return verifyRecordedReleaseByMeta(paths, rec.Current, rec.Floor, targetBinary)
}

// verifyRecordedReleaseByMeta verifies an arbitrary recorded release (current,
// previous, or operation target) against floor and its stored evidence.
func verifyRecordedReleaseByMeta(paths Paths, rr *RecordedRelease, floor, targetBinary string) (*verifiedSeed, error) {
	if targetBinary != "" && targetBinary != "varlatchd" && targetBinary != "varlatch" {
		return nil, fmt.Errorf("unknown binary %q", targetBinary)
	}
	if rr == nil {
		return nil, errors.New("release metadata is missing")
	}

	// Enforce floor on every start, operation, and shim invocation.
	if floor != "" {
		if cmp, ok := release.CompareVersions(rr.Version, floor); !ok || cmp < 0 {
			return nil, fmt.Errorf("release %s is below floor %s", rr.Version, floor)
		}
	}

	// Unsigned dev current is ONLY accepted when the running image itself
	// carries the UNSIGNED marker (ADR-0076 L2a unsigned dev rule).
	imageUnsigned, err := hasUnsignedMarker(paths.SeedDir)
	if err != nil {
		return nil, fmt.Errorf("checking image UNSIGNED marker: %w", err)
	}
	if !rr.Verification.Signed && !imageUnsigned {
		return nil, fmt.Errorf("recorded release %s is unsigned, but this image is signed; refusing unsigned release", rr.Version)
	}

	relRoot := filepath.Join(paths.RuntimeDir, "releases")
	if err := ensureNotSymlinkMode(relRoot, true, 0o755); err != nil {
		return nil, fmt.Errorf("releases directory: %w", err)
	}
	relDir := filepath.Join(relRoot, rr.Version)
	if err := ensureNotSymlinkMode(relDir, true, 0o755); err != nil {
		return nil, fmt.Errorf("release directory %s: %w", relDir, err)
	}

	sumsName := "SHA256SUMS"
	entryPrefix := ""
	if rr.SumsRole == release.RoleSeed {
		sumsName = "SEED-SHA256SUMS"
		entryPrefix = release.SeedEntryPrefix
	}
	sumsPath := filepath.Join(relDir, sumsName)
	if err := ensureNotSymlinkMode(sumsPath, false, 0o444); err != nil {
		return nil, fmt.Errorf("release sums %s: %w", sumsPath, err)
	}
	sumsBytes, err := readRegularFileBounded(sumsPath, maxSumsBytes)
	if err != nil {
		return nil, fmt.Errorf("reading %s: %w", sumsPath, err)
	}
	if got := sha256Hex(sumsBytes); got != rr.SumsSHA256 {
		return nil, fmt.Errorf("%s SHA-256 mismatch against record (got %s, want %s)", sumsPath, got, rr.SumsSHA256)
	}

	bundlePath := filepath.Join(relDir, sumsName+".sigstore.json")
	var sums release.Sums
	if rr.Verification.Signed {
		if _, uerr := os.Lstat(filepath.Join(relDir, "UNSIGNED")); uerr == nil {
			return nil, fmt.Errorf("inconsistent release %s: signed record but UNSIGNED marker present", rr.Version)
		}
		if err := ensureNotSymlinkMode(bundlePath, false, 0o444); err != nil {
			return nil, fmt.Errorf("release bundle %s: %w", bundlePath, err)
		}
		bundleBytes, err := readRegularFileBounded(bundlePath, maxBundleBytes)
		if err != nil {
			return nil, fmt.Errorf("reading %s: %w", bundlePath, err)
		}
		if got := sha256Hex(bundleBytes); got != rr.Verification.BundleSHA256 {
			return nil, fmt.Errorf("%s SHA-256 mismatch against record", bundlePath)
		}
		trPath := filepath.Join(relDir, "trusted_root.json")
		if err := ensureNotSymlinkMode(trPath, false, 0o444); err != nil {
			return nil, fmt.Errorf("release trusted root %s: %w", trPath, err)
		}
		trBytes, err := readRegularFileBounded(trPath, maxTrustedRootBytes)
		if err != nil {
			return nil, fmt.Errorf("reading %s: %w", trPath, err)
		}
		if got := sha256Hex(trBytes); got != rr.Verification.TrustedRootSHA256 {
			return nil, fmt.Errorf("%s SHA-256 mismatch against record", trPath)
		}
		tr, err := root.NewTrustedRootFromJSON(trBytes)
		if err != nil {
			return nil, fmt.Errorf("parsing %s: %w", trPath, err)
		}
		v, err := release.NewVerifier(tr)
		if err != nil {
			return nil, fmt.Errorf("initializing verifier: %w", err)
		}
		sums, err = v.VerifySumsWithRole(rr.SumsRole, rr.Version, sumsBytes, bundleBytes)
		if err != nil {
			return nil, fmt.Errorf("verifying recorded release %s signature: %w", rr.Version, err)
		}
	} else {
		relUnsigned, err := hasUnsignedMarker(relDir)
		if err != nil || !relUnsigned {
			return nil, fmt.Errorf("unsigned recorded release %s is missing UNSIGNED marker in %s", rr.Version, relDir)
		}
		if _, berr := os.Lstat(bundlePath); berr == nil {
			return nil, fmt.Errorf("inconsistent unsigned release %s: signature bundle also present", rr.Version)
		}
		sums, err = release.ParseSumsWithRole(rr.SumsRole, rr.Version, sumsBytes)
		if err != nil {
			return nil, fmt.Errorf("parsing %s: %w", sumsPath, err)
		}
	}

	// Verify release.json against both sums and record.
	manifestPath := filepath.Join(relDir, release.ManifestAsset)
	if err := ensureNotSymlinkMode(manifestPath, false, 0o444); err != nil {
		return nil, fmt.Errorf("release %s: %w", release.ManifestAsset, err)
	}
	manifestBytes, err := readRegularFileBounded(manifestPath, maxManifestBytes)
	if err != nil {
		return nil, fmt.Errorf("reading %s: %w", manifestPath, err)
	}
	if err := sums.Check(entryPrefix+release.ManifestAsset, bytes.NewReader(manifestBytes)); err != nil {
		return nil, fmt.Errorf("release %s: %w", manifestPath, err)
	}
	if got := sha256Hex(manifestBytes); got != rr.Binaries.ReleaseJSON {
		return nil, fmt.Errorf("%s SHA-256 mismatch against record", manifestPath)
	}
	manifest, err := release.ParseManifest(manifestBytes)
	if err != nil {
		return nil, fmt.Errorf("parsing %s: %w", manifestPath, err)
	}
	if manifest.Version != rr.Version {
		return nil, fmt.Errorf("%s declares version %s, record has %s", manifestPath, manifest.Version, rr.Version)
	}
	if err := checkMinimumLauncher(derefString(manifest.MinimumLauncher), paths.LauncherVersion); err != nil {
		return nil, err
	}

	// Re-hash both binaries from open fds before executing either.
	var targetFile *os.File
	closeTarget := func() {
		if targetFile != nil {
			_ = targetFile.Close()
			targetFile = nil
		}
	}
	for _, bin := range []string{"varlatchd", "varlatch"} {
		binPath := filepath.Join(relDir, bin)
		if err := ensureNotSymlinkMode(binPath, false, 0o555); err != nil {
			closeTarget()
			return nil, fmt.Errorf("release binary %s: %w", binPath, err)
		}
		f, err := openRegularNoFollow(binPath)
		if err != nil {
			closeTarget()
			return nil, fmt.Errorf("opening %s: %w", binPath, err)
		}
		entry := fmt.Sprintf("%s%s-%s-linux-%s", entryPrefix, bin, rr.Version, paths.Arch)
		digest, err := hashAndCheckFile(f, sums, entry)
		if err != nil {
			_ = f.Close()
			closeTarget()
			return nil, fmt.Errorf("release %s (%s): %w", bin, entry, err)
		}
		wantRecord := rr.Binaries.Varlatchd
		if bin == "varlatch" {
			wantRecord = rr.Binaries.Varlatch
		}
		if digest != wantRecord {
			_ = f.Close()
			closeTarget()
			return nil, fmt.Errorf("%s SHA-256 mismatch against record (got %s, want %s)", binPath, digest, wantRecord)
		}
		if bin == targetBinary {
			if _, err := f.Seek(0, io.SeekStart); err != nil {
				_ = f.Close()
				closeTarget()
				return nil, fmt.Errorf("rewinding %s: %w", binPath, err)
			}
			targetFile = f
		} else {
			_ = f.Close()
		}
	}

	return &verifiedSeed{
		file:       targetFile,
		version:    rr.Version,
		signed:     rr.Verification.Signed,
		manifest:   manifest,
		binaries:   rr.Binaries,
		sumsRole:   rr.SumsRole,
		sumsSHA256: rr.SumsSHA256,
	}, nil
}

// publishSeedToRuntime copies the verified seed release into
// <runtimeDir>/releases/<version>/ atomically and returns its RecordedRelease.
func publishSeedToRuntime(paths Paths, seed *verifiedSeed) (*RecordedRelease, error) {
	return publishReleaseToRuntime(paths, paths.SeedDir, seed)
}

// publishReleaseToRuntime copies a verified release (seed or staged upgrade)
// from srcDir into <runtimeDir>/releases/<version>/ atomically via
// <version>.partial + fsync + rename + fsync parent.
func publishReleaseToRuntime(paths Paths, srcDir string, ver *verifiedSeed) (*RecordedRelease, error) {
	relRoot := filepath.Join(paths.RuntimeDir, "releases")
	if err := os.MkdirAll(relRoot, 0o755); err != nil {
		return nil, fmt.Errorf("creating %s: %w", relRoot, err)
	}
	if err := ensureNotSymlinkMode(relRoot, true, 0o755); err != nil {
		return nil, err
	}
	finalDir := filepath.Join(relRoot, ver.version)
	partialDir := filepath.Join(relRoot, ver.version+".partial")

	// Clean any interrupted partial directory from an earlier crash.
	_ = os.RemoveAll(partialDir)
	if err := os.Mkdir(partialDir, 0o755); err != nil {
		return nil, fmt.Errorf("creating %s: %w", partialDir, err)
	}
	cleanup := func() { _ = os.RemoveAll(partialDir) }

	copyFromReader := func(r io.Reader, dst string, mode os.FileMode) error {
		out, err := os.OpenFile(dst, os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode)
		if err != nil {
			return err
		}
		if _, err := io.Copy(out, r); err != nil {
			_ = out.Close()
			return err
		}
		if err := out.Chmod(mode); err != nil {
			_ = out.Close()
			return err
		}
		if err := out.Sync(); err != nil {
			_ = out.Close()
			return err
		}
		return out.Close()
	}

	copyFile := func(src, dst string, mode os.FileMode) error {
		in, err := openRegularNoFollow(src)
		if err != nil {
			return err
		}
		defer in.Close()
		return copyFromReader(in, dst, mode)
	}

	writeFile := func(dst string, data []byte, mode os.FileMode) error {
		return copyFromReader(bytes.NewReader(data), dst, mode)
	}

	sumsName := "SHA256SUMS"
	if ver.sumsRole == release.RoleSeed {
		sumsName = "SEED-SHA256SUMS"
	}

	// Copy binaries: when ver carries already-verified open descriptors (staged
	// release verified through a runtime-relative openat2 directory fd), copy
	// directly from those fds without ever re-opening a pathname.
	for _, bin := range []string{"varlatchd", "varlatch"} {
		var openFD *os.File
		if bin == "varlatchd" {
			openFD = ver.varlatchdFile
		} else {
			openFD = ver.varlatchFile
		}
		if openFD != nil {
			if _, err := openFD.Seek(0, io.SeekStart); err != nil {
				cleanup()
				return nil, fmt.Errorf("rewinding verified %s: %w", bin, err)
			}
			if err := copyFromReader(openFD, filepath.Join(partialDir, bin), 0o555); err != nil {
				cleanup()
				return nil, fmt.Errorf("copying verified release %s: %w", bin, err)
			}
			continue
		}
		src := filepath.Join(srcDir, bin)
		if _, err := os.Lstat(src); errors.Is(err, fs.ErrNotExist) {
			src = filepath.Join(srcDir, fmt.Sprintf("%s-%s-linux-%s", bin, ver.version, paths.Arch))
		}
		if err := copyFile(src, filepath.Join(partialDir, bin), 0o555); err != nil {
			cleanup()
			return nil, fmt.Errorf("copying release %s: %w", bin, err)
		}
	}
	if len(ver.manifestBytes) > 0 {
		if err := writeFile(filepath.Join(partialDir, release.ManifestAsset), ver.manifestBytes, 0o444); err != nil {
			cleanup()
			return nil, fmt.Errorf("writing verified release %s: %w", release.ManifestAsset, err)
		}
	} else if err := copyFile(filepath.Join(srcDir, release.ManifestAsset), filepath.Join(partialDir, release.ManifestAsset), 0o444); err != nil {
		cleanup()
		return nil, fmt.Errorf("copying release %s: %w", release.ManifestAsset, err)
	}
	if err := writeFile(filepath.Join(partialDir, sumsName), ver.sumsBytes, 0o444); err != nil {
		cleanup()
		return nil, fmt.Errorf("writing %s: %w", sumsName, err)
	}
	var evidence VerificationEvidence
	if ver.signed {
		if err := writeFile(filepath.Join(partialDir, sumsName+".sigstore.json"), ver.bundleBytes, 0o444); err != nil {
			cleanup()
			return nil, fmt.Errorf("writing %s.sigstore.json: %w", sumsName, err)
		}
		if err := writeFile(filepath.Join(partialDir, "trusted_root.json"), ver.trustedRootBytes, 0o444); err != nil {
			cleanup()
			return nil, fmt.Errorf("writing trusted_root.json: %w", err)
		}
		evidence = VerificationEvidence{
			Signed:            true,
			BundleSHA256:      ver.bundleSHA256,
			TrustedRootSHA256: ver.trustedRootSHA256,
		}
	} else {
		if err := writeFile(filepath.Join(partialDir, "UNSIGNED"), []byte("unsigned development image\n"), 0o444); err != nil {
			cleanup()
			return nil, fmt.Errorf("writing UNSIGNED marker: %w", err)
		}
		evidence = VerificationEvidence{
			Signed:   false,
			Unsigned: true,
		}
	}

	if err := fsyncDir(partialDir); err != nil {
		cleanup()
		return nil, fmt.Errorf("syncing %s: %w", partialDir, err)
	}

	// Replace any stale directory at finalDir (e.g. from an earlier interrupted
	// adoption or undone upgrade). If finalDir is already in place for the same
	// release and not an active dir, swap cleanly.
	if _, err := os.Lstat(finalDir); err == nil {
		if err := os.RemoveAll(finalDir); err != nil {
			cleanup()
			return nil, fmt.Errorf("replacing stale %s: %w", finalDir, err)
		}
	}
	if err := os.Rename(partialDir, finalDir); err != nil {
		cleanup()
		return nil, fmt.Errorf("publishing %s: %w", finalDir, err)
	}
	if err := fsyncDir(relRoot); err != nil {
		return nil, fmt.Errorf("syncing %s: %w", relRoot, err)
	}
	_ = fsyncDir(paths.RuntimeDir)

	return &RecordedRelease{
		Version:      ver.version,
		Binaries:     ver.binaries,
		SumsRole:     ver.sumsRole,
		SumsSHA256:   ver.sumsSHA256,
		Verification: evidence,
	}, nil
}

// normalizeRuntimeRelPath lexically converts a release directory path (either
// runtime-relative or absolute inside runtimeDir) to a clean relative path
// without following symlinks. Symlink and escape enforcement happen in the
// kernel via openat2(RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS).
func normalizeRuntimeRelPath(runtimeDir, targetPath string) (string, error) {
	if runtimeDir == "" || targetPath == "" || strings.ContainsRune(targetPath, 0) {
		return "", fmt.Errorf("invalid release dir %q", targetPath)
	}
	var rel string
	if filepath.IsAbs(targetPath) {
		cleanRT := filepath.Clean(runtimeDir)
		cleanTarget := filepath.Clean(targetPath)
		var err error
		rel, err = filepath.Rel(cleanRT, cleanTarget)
		if err != nil {
			return "", fmt.Errorf("release dir %s must be a subdirectory inside runtime volume %s", targetPath, runtimeDir)
		}
	} else {
		rel = filepath.Clean(targetPath)
	}
	if rel == "." || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) || filepath.IsAbs(rel) {
		return "", fmt.Errorf("release dir %s must be a subdirectory inside runtime volume %s", targetPath, runtimeDir)
	}
	return rel, nil
}

// verifyStagedReleaseDir verifies a release directory inside paths.RuntimeDir
// through a runtime-relative directory fd (openat2 / RESOLVE_BENEATH |
// RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS) using release.RoleRelease
// (SHA256SUMS, never SEED-SHA256SUMS). Unsigned releases are only accepted
// when the running image carries UNSIGNED. Trust resolution routes through
// admitTrustForRelease (once trust/ is populated, only trust/ is used and both
// planted and baked roots are refused; a planted trusted_root.json is allowed
// only while trust/ is empty). The returned verifiedSeed holds open,
// already-hashed descriptors for varlatchd and varlatch so publishing never
// re-opens a pathname; callers must call ver.Close().
func verifyStagedReleaseDir(paths Paths, relDir, targetBinary string) (*verifiedSeed, error) {
	ver, _, err := verifyStagedReleaseDirWithTrust(paths, relDir, targetBinary, "", "", paths.now(), nil)
	return ver, err
}

func verifyStagedReleaseDirWithTrust(paths Paths, relDir, targetBinary, opID, reqID string, now time.Time, crashFn func(string) error) (*verifiedSeed, *TrustUpdateRecord, error) {
	return verifyStagedReleaseDirWithOpts(paths, relDir, targetBinary, "", true, opID, reqID, now, crashFn)
}

// verifyClaimedReleaseDir verifies a claimed release copy in claims/<reqId>/
// strictly against the launcher's own trust root (runtime/trust/ updated via
// offline TUF if claims/<reqId>/tuf/ is staged, else runtime/trust/ if
// non-empty, else built-in paths.TrustedRoot; never a trusted_root.json
// planted directly in the claimed directory) and checks that the verified
// manifest version equals expectedVersion.
func verifyClaimedReleaseDir(paths Paths, relDir, expectedVersion string) (*verifiedSeed, error) {
	ver, _, err := verifyClaimedReleaseDirWithTrust(paths, relDir, expectedVersion, "", "", paths.now(), nil)
	return ver, err
}

func verifyClaimedReleaseDirWithTrust(paths Paths, relDir, expectedVersion, opID, reqID string, now time.Time, crashFn func(string) error) (*verifiedSeed, *TrustUpdateRecord, error) {
	return verifyStagedReleaseDirWithOpts(paths, relDir, "", expectedVersion, false, opID, reqID, now, crashFn)
}

func verifyStagedReleaseDirWithOpts(paths Paths, relDir, targetBinary, expectedVersion string, allowStagedTrustedRoot bool, opID, reqID string, now time.Time, crashFn func(string) error) (*verifiedSeed, *TrustUpdateRecord, error) {
	if targetBinary != "" && targetBinary != "varlatchd" && targetBinary != "varlatch" {
		return nil, nil, fmt.Errorf("unknown binary %q", targetBinary)
	}
	relSubdir, err := normalizeRuntimeRelPath(paths.RuntimeDir, relDir)
	if err != nil {
		return nil, nil, err
	}
	stagedDir, err := openSubDirBeneath(paths.RuntimeDir, relSubdir)
	if err != nil {
		return nil, nil, fmt.Errorf("opening staged release dir %s beneath %s: %w", relSubdir, paths.RuntimeDir, err)
	}
	defer stagedDir.Close()

	manifestBytes, err := stagedDir.readRegular(release.ManifestAsset, maxManifestBytes)
	if err != nil {
		return nil, nil, fmt.Errorf("reading %s in %s: %w", release.ManifestAsset, relSubdir, err)
	}
	manifest, err := release.ParseManifest(manifestBytes)
	if err != nil {
		return nil, nil, fmt.Errorf("parsing %s in %s: %w", release.ManifestAsset, relSubdir, err)
	}
	ver := manifest.Version
	if expectedVersion != "" && ver != expectedVersion {
		return nil, nil, fmt.Errorf("claimed %s declares version %s, but request asked for %s", release.ManifestAsset, ver, expectedVersion)
	}

	sumsBytes, err := stagedDir.readRegular("SHA256SUMS", maxSumsBytes)
	if err != nil {
		return nil, nil, fmt.Errorf("reading SHA256SUMS in %s: %w", relSubdir, err)
	}

	imageUnsigned, err := hasUnsignedMarker(paths.SeedDir)
	if err != nil {
		return nil, nil, fmt.Errorf("checking image UNSIGNED marker: %w", err)
	}
	_, relUnsigned, err := stagedDir.readOptionalRegular("UNSIGNED", 4<<10)
	if err != nil {
		return nil, nil, fmt.Errorf("checking UNSIGNED marker in %s: %w", relSubdir, err)
	}
	if relUnsigned && !imageUnsigned {
		return nil, nil, fmt.Errorf("staged release %s is unsigned, but this image is signed; refusing unsigned release", ver)
	}

	var (
		sums             release.Sums
		bundleBytes      []byte
		trustedRootBytes []byte
		trustRec         *TrustUpdateRecord
		signed           bool
	)
	// Release trust admission (ADR-0076 Decision 10): route both claimed and
	// dev-op admission through admitTrustForRelease so trust/state.json is
	// always authoritative once populated and corrupt/expired trust/ fails
	// closed without falling back to a planted or built-in root.
	trBytes, trec, terr := admitTrustForRelease(paths, stagedDir, relSubdir, opID, reqID, imageUnsigned, relUnsigned, allowStagedTrustedRoot, now, crashFn)
	trustRec = trec
	if terr != nil {
		return nil, trustRec, terr
	}
	trustedRootBytes = trBytes

	if relUnsigned {
		_, bundlePresent, berr := stagedDir.readOptionalRegular("SHA256SUMS.sigstore.json", maxBundleBytes)
		if berr != nil {
			return nil, trustRec, fmt.Errorf("checking SHA256SUMS.sigstore.json in %s: %w", relSubdir, berr)
		}
		if bundlePresent {
			return nil, trustRec, fmt.Errorf("inconsistent release %s: both UNSIGNED marker and SHA256SUMS.sigstore.json are present", ver)
		}
		sums, err = release.ParseSumsWithRole(release.RoleRelease, ver, sumsBytes)
		if err != nil {
			return nil, trustRec, fmt.Errorf("parsing SHA256SUMS in %s: %w", relSubdir, err)
		}
		signed = false
	} else {
		bundleBytes, err = stagedDir.readRegular("SHA256SUMS.sigstore.json", maxBundleBytes)
		if err != nil {
			return nil, trustRec, fmt.Errorf("missing or unreadable signature bundle in %s: %w", relSubdir, err)
		}
		tr, err := root.NewTrustedRootFromJSON(trustedRootBytes)
		if err != nil {
			return nil, trustRec, fmt.Errorf("parsing trusted root: %w", err)
		}
		v, err := release.NewVerifier(tr)
		if err != nil {
			return nil, trustRec, fmt.Errorf("initializing verifier: %w", err)
		}
		sums, err = v.VerifySumsWithRole(release.RoleRelease, ver, sumsBytes, bundleBytes)
		if err != nil {
			return nil, trustRec, fmt.Errorf("verifying release %s signature: %w", ver, err)
		}
		signed = true
	}

	if err := sums.Check(release.ManifestAsset, bytes.NewReader(manifestBytes)); err != nil {
		return nil, trustRec, fmt.Errorf("release %s %s: %w", ver, release.ManifestAsset, err)
	}

	var (
		targetFile    *os.File
		varlatchdFile *os.File
		varlatchFile  *os.File
		totalBytes    = int64(len(manifestBytes) + len(sumsBytes) + len(bundleBytes) + len(trustedRootBytes))
		bins          = RecordedBinaries{ReleaseJSON: sha256Hex(manifestBytes)}
	)
	closeFiles := func() {
		for _, f := range []*os.File{varlatchdFile, varlatchFile} {
			if f != nil {
				_ = f.Close()
			}
		}
		varlatchdFile = nil
		varlatchFile = nil
		targetFile = nil
	}
	for _, bin := range []string{"varlatchd", "varlatch"} {
		entry := fmt.Sprintf("%s-%s-linux-%s", bin, ver, paths.Arch)
		f, err := stagedDir.openRegular(bin)
		if errors.Is(err, fs.ErrNotExist) {
			f, err = stagedDir.openRegular(entry)
		}
		if err != nil {
			closeFiles()
			return nil, trustRec, fmt.Errorf("opening %s in %s: %w", bin, relSubdir, err)
		}
		if fi, serr := f.Stat(); serr == nil && fi.Size() > 0 {
			totalBytes += fi.Size()
		}
		digest, err := hashAndCheckFile(f, sums, entry)
		if err != nil {
			_ = f.Close()
			closeFiles()
			return nil, trustRec, fmt.Errorf("release %s %s (%s): %w", ver, bin, entry, err)
		}
		if _, err := f.Seek(0, io.SeekStart); err != nil {
			_ = f.Close()
			closeFiles()
			return nil, trustRec, fmt.Errorf("rewinding %s in %s: %w", bin, relSubdir, err)
		}
		if bin == "varlatchd" {
			bins.Varlatchd = digest
			varlatchdFile = f
		} else {
			bins.Varlatch = digest
			varlatchFile = f
		}
		if bin == targetBinary {
			targetFile = f
		}
	}

	out := &verifiedSeed{
		file:             targetFile,
		varlatchdFile:    varlatchdFile,
		varlatchFile:     varlatchFile,
		version:          ver,
		signed:           signed,
		manifest:         manifest,
		manifestBytes:    manifestBytes,
		minimumLauncher:  derefString(manifest.MinimumLauncher),
		totalBytes:       totalBytes,
		binaries:         bins,
		sumsRole:         release.RoleRelease,
		sumsBytes:        sumsBytes,
		sumsSHA256:       sha256Hex(sumsBytes),
		bundleBytes:      bundleBytes,
		trustedRootBytes: trustedRootBytes,
	}
	if len(bundleBytes) > 0 {
		out.bundleSHA256 = sha256Hex(bundleBytes)
	}
	if len(trustedRootBytes) > 0 {
		out.trustedRootSHA256 = sha256Hex(trustedRootBytes)
	}
	return out, trustRec, nil
}

// cloneRecord returns a deep copy of rec so failed durable writes never leave
// mutated in-memory state behind.
func cloneRecord(rec *Record) *Record {
	if rec == nil {
		return nil
	}
	b, err := json.Marshal(rec)
	if err != nil {
		return nil
	}
	var out Record
	if err := json.Unmarshal(b, &out); err != nil {
		return nil
	}
	return &out
}

func hasUndone(rec *Record, version string) bool {
	if rec == nil {
		return false
	}
	return slices.Contains(rec.Undone, version)
}

func addUndone(rec *Record, version string) {
	if rec == nil || version == "" || slices.Contains(rec.Undone, version) {
		return
	}
	rec.Undone = append(rec.Undone, version)
}

func removeUndone(rec *Record, version string) bool {
	if rec == nil {
		return false
	}
	idx := slices.Index(rec.Undone, version)
	if idx < 0 {
		return false
	}
	rec.Undone = append(rec.Undone[:idx], rec.Undone[idx+1:]...)
	return true
}

func hasSeenOperation(rec *Record, opID string) bool {
	if rec == nil || opID == "" {
		return false
	}
	if rec.Operation != nil && rec.Operation.ID == opID {
		return true
	}
	if rec.LastOperation != nil && rec.LastOperation.ID == opID {
		return true
	}
	return slices.Contains(rec.SeenOperations, opID)
}

func hasSeenRequest(rec *Record, reqID, reqSHA string) bool {
	if rec == nil {
		return false
	}
	if reqID != "" {
		if rec.Operation != nil && rec.Operation.RequestID == reqID {
			return true
		}
		if rec.LastOperation != nil && rec.LastOperation.RequestID == reqID {
			return true
		}
		if slices.Contains(rec.SeenRequests, "id:"+reqID) {
			return true
		}
	}
	if reqSHA != "" {
		if rec.Operation != nil && rec.Operation.RequestSHA256 == reqSHA {
			return true
		}
		if rec.LastOperation != nil && rec.LastOperation.RequestSHA256 == reqSHA {
			return true
		}
		if slices.Contains(rec.SeenRequests, "sha:"+reqSHA) {
			return true
		}
	}
	return false
}

func recordCompletedOperation(rec *Record, co CompletedOperation) {
	if rec == nil {
		return
	}
	rec.LastOperation = &co
	if co.ID != "" && !slices.Contains(rec.SeenOperations, co.ID) {
		rec.SeenOperations = append(rec.SeenOperations, co.ID)
		if len(rec.SeenOperations) > maxSeenHistory {
			rec.SeenOperations = rec.SeenOperations[len(rec.SeenOperations)-maxSeenHistory:]
		}
	}
	if co.RequestID != "" {
		key := "id:" + co.RequestID
		if !slices.Contains(rec.SeenRequests, key) {
			rec.SeenRequests = append(rec.SeenRequests, key)
		}
	}
	if co.RequestSHA256 != "" {
		key := "sha:" + co.RequestSHA256
		if !slices.Contains(rec.SeenRequests, key) {
			rec.SeenRequests = append(rec.SeenRequests, key)
		}
	}
	if len(rec.SeenRequests) > maxSeenHistory*2 {
		rec.SeenRequests = rec.SeenRequests[len(rec.SeenRequests)-maxSeenHistory*2:]
	}
}

// pruneRuntimeRetention enforces ADR-0076 Decision 6 "What is kept":
//   - releases/: keep current, previous, undone, and seedVersion; remove the rest;
//   - snapshots/: keep last operation id and entries younger than 30 days;
//   - claims/: keep last operation request id and entries younger than 30 days.
func pruneRuntimeRetention(runtimeDir string, rec *Record, seedVersion string, now time.Time) {
	keepReleases := map[string]bool{}
	if rec != nil {
		if rec.Current != nil && rec.Current.Version != "" {
			keepReleases[rec.Current.Version] = true
		}
		if rec.Previous != nil && rec.Previous.Version != "" {
			keepReleases[rec.Previous.Version] = true
		}
		for _, v := range rec.Undone {
			if v != "" {
				keepReleases[v] = true
			}
		}
		if rec.Operation != nil {
			if rec.Operation.From != "" {
				keepReleases[rec.Operation.From] = true
			}
			if rec.Operation.To != "" {
				keepReleases[rec.Operation.To] = true
			}
		}
	}
	if seedVersion != "" {
		keepReleases[seedVersion] = true
	}

	relRoot := filepath.Join(runtimeDir, "releases")
	if entries, err := os.ReadDir(relRoot); err == nil {
		for _, e := range entries {
			if keepReleases[e.Name()] {
				continue
			}
			_ = os.RemoveAll(filepath.Join(relRoot, e.Name()))
		}
	}

	cutoff := now.Add(-retentionAge)
	keepSnap := map[string]bool{}
	keepClaim := map[string]bool{}
	if rec != nil {
		if rec.PreviousSnapshot != nil && rec.PreviousSnapshot.OperationID != "" {
			keepSnap[rec.PreviousSnapshot.OperationID] = true
		}
		if rec.LastOperation != nil {
			if rec.LastOperation.ID != "" {
				keepSnap[rec.LastOperation.ID] = true
			}
			if opID := snapshotOpIDFromRelPath(rec.LastOperation.SnapshotPath); opID != "" {
				keepSnap[opID] = true
			}
			if rec.LastOperation.RequestID != "" {
				keepClaim[rec.LastOperation.RequestID] = true
			}
		}
		if rec.Operation != nil {
			if rec.Operation.ID != "" {
				keepSnap[rec.Operation.ID] = true
			}
			if rec.Operation.SnapshotOperationID != "" {
				keepSnap[rec.Operation.SnapshotOperationID] = true
			}
			if rec.Operation.RequestID != "" {
				keepClaim[rec.Operation.RequestID] = true
			}
		}
	}
	pruneDirByAge := func(dir string, keep map[string]bool) {
		entries, err := os.ReadDir(dir)
		if err != nil {
			return
		}
		for _, e := range entries {
			if (rec == nil || rec.Operation == nil) && strings.HasSuffix(e.Name(), ".partial") {
				_ = os.RemoveAll(filepath.Join(dir, e.Name()))
				continue
			}
			if keep[e.Name()] {
				continue
			}
			info, err := e.Info()
			if err != nil {
				continue
			}
			if info.ModTime().Before(cutoff) {
				_ = os.RemoveAll(filepath.Join(dir, e.Name()))
			}
		}
	}
	pruneDirByAge(filepath.Join(runtimeDir, "snapshots"), keepSnap)
	pruneDirByAge(filepath.Join(runtimeDir, "claims"), keepClaim)
}

// releaseFilesMatch reports whether a verified seed matches a recorded release
// (same version and identical binary + release.json SHA-256 digests).
func releaseFilesMatch(seed *verifiedSeed, rr *RecordedRelease) bool {
	if seed == nil || rr == nil {
		return false
	}
	return seed.version == rr.Version &&
		seed.binaries.Varlatchd == rr.Binaries.Varlatchd &&
		seed.binaries.Varlatch == rr.Binaries.Varlatch &&
		seed.binaries.ReleaseJSON == rr.Binaries.ReleaseJSON
}

func findAcceptedUse(rec *Record, version string) *AcceptedUse {
	if rec == nil || version == "" {
		return nil
	}
	for i := range rec.Accepted {
		if rec.Accepted[i].Version == version {
			cp := rec.Accepted[i]
			return &cp
		}
	}
	return nil
}

func findAcceptedUseForOp(rec *Record, version, opID string) *AcceptedUse {
	if rec == nil || version == "" || opID == "" {
		return nil
	}
	for i := range rec.Accepted {
		if rec.Accepted[i].Version == version && rec.Accepted[i].OperationID == opID {
			cp := rec.Accepted[i]
			return &cp
		}
	}
	return nil
}

func recordAcceptedUse(rec *Record, use AcceptedUse) {
	if rec == nil || use.Version == "" {
		return
	}
	for i := range rec.Accepted {
		if rec.Accepted[i].Version == use.Version {
			return
		}
	}
	rec.Accepted = append(rec.Accepted, use)
}

func bindAcceptedSnapshot(rec *Record, version, opID, archiveID, sha string) bool {
	if rec == nil || version == "" || opID == "" {
		return false
	}
	for i := range rec.Accepted {
		if rec.Accepted[i].Version == version && rec.Accepted[i].OperationID == opID {
			rec.Accepted[i].SnapshotArchiveID = archiveID
			rec.Accepted[i].SnapshotSHA256 = sha
			return true
		}
	}
	return false
}

// setAcceptedOutcome records whether the operation that consumed version ended
// before stopping or reached PhaseStopping. ReachedStopping is sticky and is
// never downgraded to AbortedPreStop.
func setAcceptedOutcome(rec *Record, version, opID string, outcome AcceptedOutcome) bool {
	if rec == nil || version == "" || opID == "" || outcome == "" {
		return false
	}
	for i := range rec.Accepted {
		if rec.Accepted[i].Version == version && rec.Accepted[i].OperationID == opID {
			if rec.Accepted[i].Outcome == AcceptedOutcomeReachedStopping {
				return true
			}
			rec.Accepted[i].Outcome = outcome
			return true
		}
	}
	return false
}

func removeAcceptedUse(rec *Record, version string) bool {
	if rec == nil || version == "" {
		return false
	}
	for i := range rec.Accepted {
		if rec.Accepted[i].Version == version {
			rec.Accepted = append(rec.Accepted[:i], rec.Accepted[i+1:]...)
			return true
		}
	}
	return false
}

func snapshotRelPath(opID string) string {
	if opID == "" {
		return ""
	}
	return filepath.Join("snapshots", opID, "snapshot.vltbak")
}

func snapshotOpIDFromRelPath(rel string) string {
	if rel == "" {
		return ""
	}
	parts := strings.Split(filepath.ToSlash(filepath.Clean(rel)), "/")
	if len(parts) == 3 && parts[0] == "snapshots" && parts[2] == "snapshot.vltbak" && validSafeToken(parts[1]) {
		return parts[1]
	}
	return ""
}

// cleanEnv strips VARLATCH_RELEASES_ADOPT, VARLATCH_RELEASES_ACCEPT, and any
// previous VARLATCH_LAUNCHER_FD, and sets VARLATCH_LAUNCHER_FD when non-empty.
func childEnvWithFD(base []string, launcherFD string) []string {
	fdPrefix := launcherchan.EnvFD + "="
	adoptPrefix := envReleasesAdopt + "="
	acceptPrefix := envReleasesAccept + "="
	out := make([]string, 0, len(base)+1)
	for _, kv := range base {
		if strings.HasPrefix(kv, fdPrefix) || strings.HasPrefix(kv, adoptPrefix) || strings.HasPrefix(kv, acceptPrefix) {
			continue
		}
		out = append(out, kv)
	}
	if launcherFD != "" {
		out = append(out, fdPrefix+launcherFD)
	}
	return out
}
