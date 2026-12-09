// SPDX-License-Identifier: Apache-2.0

package upgraderequest

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"time"

	"github.com/varlatch/varlatch/go/lib/release"
)

// Container request and staging constants (ADR-0076 Decision 6 steps 2-4).
//
// Container requests use ContainerFormat (2) so a host upgrade helper (which
// strictly accepts Format 1 with no unknown fields) always refuses them.
const (
	ContainerFormat = 2

	// StagingDir is the untrusted staging directory in varlatchd's data volume
	// where downloads or uploads are placed under upgrade-staging/<stagingId>/.
	StagingDir = "upgrade-staging"

	// StagedTUFDir is the optional subdirectory inside upgrade-staging/<id>/
	// holding staged Sigstore TUF metadata files.
	StagedTUFDir = "tuf"

	// CancelFile is written by varlatchd in upgrade-request/ when an admin
	// cancels a request that the container launcher may already have claimed.
	// Before claiming, varlatchd removes request.json directly; after claiming
	// (and before stopping), the launcher honours cancel.json.
	CancelFile = "cancel.json"

	// ConfirmFile is written by varlatchd in upgrade-request/ after the second
	// dashboard/CLI passkey approval for an irreversible container upgrade
	// succeeds (ADR-0076 Decision 4, L4). Bound to the operation id and from/to
	// digests; the launcher treats it as hostile-path UX input before stopping.
	ConfirmFile = "confirm.json"

	KindUpgrade  = "upgrade"
	KindRollback = "rollback"
)

// Size bounds for staged files in upgrade-staging/<id>/ (ADR-0076 Decision 6).
const (
	MaxSumsBytes           int64 = 1 << 20   // 1 MiB for SHA256SUMS
	MaxBundleBytes         int64 = 1 << 20   // 1 MiB for SHA256SUMS.sigstore.json
	MaxManifestBytes       int64 = 1 << 20   // 1 MiB for release.json
	MaxBinaryBytes         int64 = 256 << 20 // 256 MiB per Linux binary
	MaxUnsignedMarkerBytes int64 = 4 << 10   // 4 KiB for UNSIGNED dev marker
	MaxTUFFileBytes        int64 = 4 << 20   // 4 MiB per TUF metadata file
	MaxTUFTotalBytes       int64 = 16 << 20  // 16 MiB total across TUF metadata files
	MaxTUFFiles                  = 32
	// MaxUploadTotalBytes bounds an entire multipart/form-data offline release
	// upload (L3a per-file limits plus multipart framing overhead).
	MaxUploadTotalBytes int64 = MaxSumsBytes + MaxBundleBytes + MaxManifestBytes + 2*MaxBinaryBytes + MaxUnsignedMarkerBytes + MaxTUFTotalBytes + (1 << 20)
)

var stagingIDPattern = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_-]{0,63}$`)

// ValidStagingID reports whether id is a valid staging directory name (no path
// separators, dots, or traversal).
func ValidStagingID(id string) bool { return stagingIDPattern.MatchString(id) }

// StagedFileSpec describes one file inside upgrade-staging/<id>/ and its
// maximum allowed byte size.
type StagedFileSpec struct {
	Name     string
	MaxBytes int64
	Optional bool
}

// StagedReleaseFiles returns the expected staged file set and size bounds for a
// Linux container release of version and arch (e.g. "amd64", "arm64").
func StagedReleaseFiles(version, arch string) []StagedFileSpec {
	return []StagedFileSpec{
		{Name: "SHA256SUMS", MaxBytes: MaxSumsBytes, Optional: false},
		{Name: "SHA256SUMS.sigstore.json", MaxBytes: MaxBundleBytes, Optional: true},
		{Name: release.ManifestAsset, MaxBytes: MaxManifestBytes, Optional: false},
		{Name: fmt.Sprintf("varlatchd-%s-linux-%s", version, arch), MaxBytes: MaxBinaryBytes, Optional: false},
		{Name: fmt.Sprintf("varlatch-%s-linux-%s", version, arch), MaxBytes: MaxBinaryBytes, Optional: false},
		{Name: "UNSIGNED", MaxBytes: MaxUnsignedMarkerBytes, Optional: true},
	}
}

// ValidateUploadPartName checks whether a multipart part name (form field or
// filename) belongs to the strict allowed set for a Linux container release of
// version and arch: either a top-level file from StagedReleaseFiles or
// "tuf/<valid-tuf-filename>". Returns whether it is a TUF file, its clean
// basename, its byte bound, and whether it is allowed.
func ValidateUploadPartName(name, version, arch string) (isTUF bool, cleanName string, maxBytes int64, ok bool) {
	if name == "" || name == "." || name == ".." {
		return false, "", 0, false
	}
	if len(name) > 256 {
		return false, "", 0, false
	}
	const tufPrefix = StagedTUFDir + "/"
	if len(name) > len(tufPrefix) && name[:len(tufPrefix)] == tufPrefix {
		leaf := name[len(tufPrefix):]
		if release.IsValidStagedTUFFile(leaf) {
			return true, leaf, MaxTUFFileBytes, true
		}
		return false, "", 0, false
	}
	for _, spec := range StagedReleaseFiles(version, arch) {
		if name == spec.Name {
			return false, spec.Name, spec.MaxBytes, true
		}
	}
	return false, "", 0, false
}

// ContainerRequest is one upgrade or rollback request written by varlatchd for
// the container launcher (ADR-0076 Decision 6 step 3).
//
// Format is ContainerFormat (2), so a systemd host helper calling ParseRequest
// refuses it cleanly.
type ContainerRequest struct {
	Format      int    `json:"format"`
	ID          string `json:"id"`
	Kind        string `json:"kind"`
	Version     string `json:"version,omitempty"`
	StagingID   string `json:"stagingId,omitempty"`
	RequestedBy string `json:"requestedBy"`
	RequestedAt string `json:"requestedAt"`
	ExpiresAt   string `json:"expiresAt"`
	// WithoutOffsiteBackup is the admin's passkey-approved confirmation to
	// upgrade with only the launcher's local snapshot, because no off-site
	// destination can be used (0.62.0). Written only when true: a launcher
	// before 0.62.0 parses strictly and refuses a request that carries it,
	// which fails closed.
	WithoutOffsiteBackup bool `json:"withoutOffsiteBackup,omitempty"`
}

// NewContainerUpgradeRequest builds a container upgrade request expiring after
// Lifetime.
func NewContainerUpgradeRequest(id, version, stagingID, identityID string, now time.Time) ContainerRequest {
	return ContainerRequest{
		Format:      ContainerFormat,
		ID:          id,
		Kind:        KindUpgrade,
		Version:     version,
		StagingID:   stagingID,
		RequestedBy: identityID,
		RequestedAt: now.UTC().Format(TimeLayout),
		ExpiresAt:   now.Add(Lifetime).UTC().Format(TimeLayout),
	}
}

// NewContainerRollbackRequest builds a container fast-path rollback request
// expiring after Lifetime. targetVersion may be empty (roll back to recorded
// previous) or name the expected previous version.
func NewContainerRollbackRequest(id, targetVersion, identityID string, now time.Time) ContainerRequest {
	return ContainerRequest{
		Format:      ContainerFormat,
		ID:          id,
		Kind:        KindRollback,
		Version:     targetVersion,
		RequestedBy: identityID,
		RequestedAt: now.UTC().Format(TimeLayout),
		ExpiresAt:   now.Add(Lifetime).UTC().Format(TimeLayout),
	}
}

// Expires is when the container request expires.
func (r ContainerRequest) Expires() time.Time {
	t, _ := time.Parse(TimeLayout, r.ExpiresAt)
	return t
}

// Current reports whether the container request may be acted on at now: not
// expired and not dated more than MaxSkew ahead of now.
func (r ContainerRequest) Current(now time.Time) bool {
	at, err := time.Parse(TimeLayout, r.RequestedAt)
	return err == nil && now.Before(r.Expires()) && !at.After(now.Add(MaxSkew))
}

// Check validates r's strict container request schema.
func (r ContainerRequest) Check() error {
	if r.Format != ContainerFormat {
		return fmt.Errorf("container upgrade request: format %d, not %d", r.Format, ContainerFormat)
	}
	if !ValidRequestID(r.ID) || !identityIDPattern.MatchString(r.RequestedBy) {
		return errors.New("container upgrade request: invalid id or identity")
	}
	switch r.Kind {
	case KindUpgrade:
		if !release.ValidVersion(r.Version) {
			return fmt.Errorf("container upgrade request: invalid target version %q", r.Version)
		}
		if !ValidStagingID(r.StagingID) {
			return fmt.Errorf("container upgrade request: invalid stagingId %q", r.StagingID)
		}
	case KindRollback:
		if r.StagingID != "" {
			return errors.New("container upgrade request: rollback request must not set stagingId")
		}
		if r.WithoutOffsiteBackup {
			return errors.New("container upgrade request: a rollback takes no withoutOffsiteBackup")
		}
		if r.Version != "" && !release.ValidVersion(r.Version) {
			return fmt.Errorf("container upgrade request: invalid rollback version %q", r.Version)
		}
	default:
		return fmt.Errorf("container upgrade request: unknown kind %q", r.Kind)
	}
	at, err1 := time.Parse(TimeLayout, r.RequestedAt)
	until, err2 := time.Parse(TimeLayout, r.ExpiresAt)
	if err1 != nil || err2 != nil || !until.After(at) || until.Sub(at) > Lifetime {
		return errors.New("container upgrade request: invalid timestamps or expiry")
	}
	return nil
}

// ParseContainerRequest strictly parses a container request file bounded to
// MaxBytes, rejecting unknown fields, trailing data, and invalid fields.
func ParseContainerRequest(b []byte) (ContainerRequest, error) {
	var r ContainerRequest
	if len(b) > MaxBytes {
		return r, fmt.Errorf("container upgrade request: more than %d bytes", MaxBytes)
	}
	if err := strictObject(b, &r, []string{"format", "id", "kind", "requestedBy", "requestedAt", "expiresAt"}); err != nil {
		return ContainerRequest{}, fmt.Errorf("container upgrade request: %w", err)
	}
	return r, r.Check()
}

// Encode serializes r after validating it.
func (r ContainerRequest) Encode() ([]byte, error) {
	if err := r.Check(); err != nil {
		return nil, err
	}
	b, err := json.Marshal(r)
	if err != nil {
		return nil, err
	}
	return append(b, '\n'), nil
}

// WriteContainerRequest atomically writes r into <dataDir>/upgrade-request/request.json,
// refusing if request.json already exists.
func WriteContainerRequest(dataDir string, r ContainerRequest) error {
	b, err := r.Encode()
	if err != nil {
		return err
	}
	if err := MakeDir(dataDir); err != nil {
		return err
	}
	path := filepath.Join(dataDir, Dir, RequestFile)
	if _, err := os.Lstat(path); err == nil {
		return ErrPending
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	err = release.WriteDurably(path, b, 0o600)
	if errors.Is(err, release.ErrNotDurable) {
		return nil
	}
	return err
}

// ReadContainerRequest reads dataDir's pending container request (format 2):
// nil when there is none.
func ReadContainerRequest(dataDir string) (*ContainerRequest, error) {
	if err := checkDirToRead(dataDir); err != nil {
		return nil, err
	}
	b, err := readSmall(filepath.Join(dataDir, Dir, RequestFile))
	if b == nil || err != nil {
		return nil, err
	}
	r, err := ParseContainerRequest(b)
	if err != nil {
		return nil, err
	}
	return &r, nil
}

// CancelContainerRequest removes dataDir's container request.json when it holds
// format-2 request id: returns ErrTaken when absent or holding another id.
func CancelContainerRequest(dataDir, id string) error {
	return cancelContainerRequest(dataDir, id)
}

// RemoveCancelMarker removes <dataDir>/upgrade-request/cancel.json if present.
func RemoveCancelMarker(dataDir string) error {
	if err := checkDirToRead(dataDir); err != nil {
		return err
	}
	err := os.Remove(filepath.Join(dataDir, Dir, CancelFile))
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	return err
}

// RemoveConfirmMarker removes <dataDir>/upgrade-request/confirm.json if present.
func RemoveConfirmMarker(dataDir string) error {
	if err := checkDirToRead(dataDir); err != nil {
		return err
	}
	err := os.Remove(filepath.Join(dataDir, Dir, ConfirmFile))
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	return err
}

// ConfirmMarker is written to <dataDir>/upgrade-request/confirm.json when an
// Installation Admin completes the second passkey approval for an irreversible
// container upgrade after the pre-flight backup succeeded (ADR-0076 Decision 4).
// It is bound to the launcher's operation id and the from/to release digests.
type ConfirmMarker struct {
	Format      int    `json:"format"`
	RequestID   string `json:"requestId"`
	OperationID string `json:"operationId"`
	From        string `json:"from"`
	To          string `json:"to"`
	FromDigest  string `json:"fromDigest"`
	ToDigest    string `json:"toDigest"`
	ConfirmedBy string `json:"confirmedBy,omitempty"`
	ConfirmedAt string `json:"confirmedAt"`
	ExpiresAt   string `json:"expiresAt"`
}

var (
	operationIDPattern = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_-]{0,63}$`)
	hexSHA256Pattern   = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

// NewConfirmMarker builds a second-approval confirmation marker expiring after Lifetime.
func NewConfirmMarker(requestID, operationID, from, to, fromDigest, toDigest, identityID string, now time.Time) ConfirmMarker {
	return ConfirmMarker{
		Format:      ContainerFormat,
		RequestID:   requestID,
		OperationID: operationID,
		From:        from,
		To:          to,
		FromDigest:  fromDigest,
		ToDigest:    toDigest,
		ConfirmedBy: identityID,
		ConfirmedAt: now.UTC().Format(TimeLayout),
		ExpiresAt:   now.Add(Lifetime).UTC().Format(TimeLayout),
	}
}

// Expires is when the confirmation marker expires.
func (c ConfirmMarker) Expires() time.Time {
	t, _ := time.Parse(TimeLayout, c.ExpiresAt)
	return t
}

// Current reports whether c is valid at now (not expired and not future-skewed).
func (c ConfirmMarker) Current(now time.Time) bool {
	at, err := time.Parse(TimeLayout, c.ConfirmedAt)
	return err == nil && now.Before(c.Expires()) && !at.After(now.Add(MaxSkew))
}

// Check validates c's strict schema.
func (c ConfirmMarker) Check() error {
	if c.Format != ContainerFormat {
		return fmt.Errorf("confirm marker: format %d, not %d", c.Format, ContainerFormat)
	}
	if !ValidRequestID(c.RequestID) {
		return errors.New("confirm marker: invalid requestId")
	}
	if !operationIDPattern.MatchString(c.OperationID) {
		return errors.New("confirm marker: invalid operationId")
	}
	if !release.ValidVersion(c.From) || !release.ValidVersion(c.To) {
		return errors.New("confirm marker: invalid from or to version")
	}
	if !hexSHA256Pattern.MatchString(c.FromDigest) || !hexSHA256Pattern.MatchString(c.ToDigest) {
		return errors.New("confirm marker: invalid fromDigest or toDigest")
	}
	if c.ConfirmedBy != "" && !identityIDPattern.MatchString(c.ConfirmedBy) {
		return errors.New("confirm marker: invalid confirmedBy")
	}
	at, err1 := time.Parse(TimeLayout, c.ConfirmedAt)
	until, err2 := time.Parse(TimeLayout, c.ExpiresAt)
	if err1 != nil || err2 != nil || !until.After(at) || until.Sub(at) > Lifetime {
		return errors.New("confirm marker: invalid timestamps or expiry")
	}
	return nil
}

// ParseConfirmMarker strictly parses a confirm.json file bounded to MaxBytes.
func ParseConfirmMarker(b []byte) (ConfirmMarker, error) {
	var c ConfirmMarker
	if len(b) > MaxBytes {
		return c, fmt.Errorf("confirm marker: more than %d bytes", MaxBytes)
	}
	if err := strictObject(b, &c, []string{"format", "requestId", "operationId", "from", "to", "fromDigest", "toDigest", "confirmedAt", "expiresAt"}); err != nil {
		return ConfirmMarker{}, fmt.Errorf("confirm marker: %w", err)
	}
	return c, c.Check()
}

// Encode serializes c after validating it.
func (c ConfirmMarker) Encode() ([]byte, error) {
	if err := c.Check(); err != nil {
		return nil, err
	}
	b, err := json.Marshal(c)
	if err != nil {
		return nil, err
	}
	return append(b, '\n'), nil
}

// WriteConfirmMarker atomically writes c into <dataDir>/upgrade-request/confirm.json.
func WriteConfirmMarker(dataDir string, c ConfirmMarker) error {
	b, err := c.Encode()
	if err != nil {
		return err
	}
	if err := MakeDir(dataDir); err != nil {
		return err
	}
	path := filepath.Join(dataDir, Dir, ConfirmFile)
	err = release.WriteDurably(path, b, 0o600)
	if errors.Is(err, release.ErrNotDurable) {
		return nil
	}
	return err
}

// CancelMarker is written to <dataDir>/upgrade-request/cancel.json to request
// cancellation of an already-claimed container operation before it enters
// `stopping` (ADR-0076 Decision 6 step 4).
type CancelMarker struct {
	Format      int    `json:"format"`
	RequestID   string `json:"requestId"`
	RequestedBy string `json:"requestedBy,omitempty"`
	RequestedAt string `json:"requestedAt"`
}

// NewCancelMarker builds a cancellation marker for requestID.
func NewCancelMarker(requestID, identityID string, now time.Time) CancelMarker {
	return CancelMarker{
		Format:      ContainerFormat,
		RequestID:   requestID,
		RequestedBy: identityID,
		RequestedAt: now.UTC().Format(TimeLayout),
	}
}

// Check validates a CancelMarker.
func (c CancelMarker) Check() error {
	if c.Format != ContainerFormat {
		return fmt.Errorf("cancel marker: format %d, not %d", c.Format, ContainerFormat)
	}
	if !ValidRequestID(c.RequestID) {
		return errors.New("cancel marker: invalid requestId")
	}
	if c.RequestedBy != "" && !identityIDPattern.MatchString(c.RequestedBy) {
		return errors.New("cancel marker: invalid requestedBy")
	}
	if _, err := time.Parse(TimeLayout, c.RequestedAt); err != nil {
		return errors.New("cancel marker: invalid requestedAt")
	}
	return nil
}

// ParseCancelMarker strictly parses a cancel.json file bounded to MaxBytes.
func ParseCancelMarker(b []byte) (CancelMarker, error) {
	var c CancelMarker
	if len(b) > MaxBytes {
		return c, fmt.Errorf("cancel marker: more than %d bytes", MaxBytes)
	}
	if err := strictObject(b, &c, []string{"format", "requestId", "requestedAt"}); err != nil {
		return CancelMarker{}, fmt.Errorf("cancel marker: %w", err)
	}
	return c, c.Check()
}

// Encode serializes c after validating it.
func (c CancelMarker) Encode() ([]byte, error) {
	if err := c.Check(); err != nil {
		return nil, err
	}
	b, err := json.Marshal(c)
	if err != nil {
		return nil, err
	}
	return append(b, '\n'), nil
}

// WriteCancelMarker atomically writes c into <dataDir>/upgrade-request/cancel.json.
func WriteCancelMarker(dataDir string, c CancelMarker) error {
	b, err := c.Encode()
	if err != nil {
		return err
	}
	if err := MakeDir(dataDir); err != nil {
		return err
	}
	path := filepath.Join(dataDir, Dir, CancelFile)
	err = release.WriteDurably(path, b, 0o600)
	if errors.Is(err, release.ErrNotDurable) {
		return nil
	}
	return err
}

func strictObject(b []byte, v any, required []string) error {
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return err
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return errors.New("more than one JSON value")
	}
	var given map[string]json.RawMessage
	if err := json.Unmarshal(b, &given); err != nil {
		return err
	}
	for _, k := range required {
		if _, ok := given[k]; !ok {
			return fmt.Errorf("no member %q", k)
		}
	}
	return nil
}
