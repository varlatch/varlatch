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
	"strings"
	"syscall"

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
	Format    int              `json:"format"`
	Launcher  string           `json:"launcher"`
	Current   *RecordedRelease `json:"current"`
	Previous  *RecordedRelease `json:"previous,omitempty"`
	Floor     string           `json:"floor"`
	Undone    []string         `json:"undone,omitempty"`
	Accepted  []string         `json:"accepted,omitempty"`
	Operation json.RawMessage  `json:"operation,omitempty"`
}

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
	if op := bytes.TrimSpace(rec.Operation); len(op) > 0 && !bytes.Equal(op, []byte("null")) {
		return &recordError{
			code:   "record-operation-unsupported",
			reason: "record carries an operation, which requires a newer launcher",
			remedy: "Deploy a newer Varlatch container image whose launcher supports operations (ADR-0076 L2b+).",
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
	for _, v := range rec.Accepted {
		if !release.ValidVersion(v) {
			return &recordError{
				code:   "record-invalid",
				reason: fmt.Sprintf("unusable record: invalid accepted version %q", v),
				remedy: "Inspect /var/lib/varlatch-runtime/record.json.",
			}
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

	// Peek format/launcher/operation before strict decode so a record written by
	// a newer launcher with new fields still reports "newer launcher".
	var peek struct {
		Format    int             `json:"format"`
		Launcher  string          `json:"launcher"`
		Operation json.RawMessage `json:"operation"`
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
		s.Undone = rec.Undone
		s.Accepted = rec.Accepted
		if op := bytes.TrimSpace(rec.Operation); len(op) > 0 && !bytes.Equal(op, []byte("null")) {
			s.Operation = true
		}
	}
	if rerr != nil {
		s.Reason = rerr.reason
	}
	return s
}

// writeRecordDurably writes <runtimeDir>/record.json atomically: temp file,
// fsync file, rename, fsync directory (ADR-0076 Decision 5). beforeRename is
// an optional test hook invoked right after fsyncing and closing the temp file
// and right before rename; returning an error aborts before rename.
func writeRecordDurably(runtimeDir string, rec *Record, currentLauncherVersion string, beforeRename func(tmpPath string) error) error {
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
	if err := os.Rename(tmpPath, dest); err != nil {
		cleanup()
		return fmt.Errorf("renaming record into place: %w", err)
	}
	if err := fsyncDir(runtimeDir); err != nil {
		return fmt.Errorf("syncing runtime directory %s: %w", runtimeDir, err)
	}
	return nil
}

func fsyncDir(dir string) error {
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	if err := d.Sync(); err != nil && !errors.Is(err, syscall.EINVAL) && !errors.Is(err, syscall.ENOTSUP) {
		return err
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
// targetBinary ("varlatchd" or "varlatch").
func verifyRecordedRelease(paths Paths, rec *Record, targetBinary string) (*verifiedSeed, error) {
	if targetBinary != "varlatchd" && targetBinary != "varlatch" {
		return nil, fmt.Errorf("unknown binary %q", targetBinary)
	}
	rr := rec.Current
	if rr == nil {
		return nil, errors.New("record has no current release")
	}

	// Enforce floor on every start and shim invocation.
	if cmp, ok := release.CompareVersions(rr.Version, rec.Floor); !ok || cmp < 0 {
		return nil, fmt.Errorf("current release %s is below floor %s", rr.Version, rec.Floor)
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
// <runtimeDir>/releases/<version>/ atomically (via <version>.partial + fsync +
// rename + fsync parent) and returns its RecordedRelease metadata.
func publishSeedToRuntime(paths Paths, seed *verifiedSeed) (*RecordedRelease, error) {
	relRoot := filepath.Join(paths.RuntimeDir, "releases")
	if err := os.MkdirAll(relRoot, 0o755); err != nil {
		return nil, fmt.Errorf("creating %s: %w", relRoot, err)
	}
	if err := ensureNotSymlinkMode(relRoot, true, 0o755); err != nil {
		return nil, err
	}
	finalDir := filepath.Join(relRoot, seed.version)
	partialDir := filepath.Join(relRoot, seed.version+".partial")

	// Clean any interrupted partial directory from an earlier crash.
	_ = os.RemoveAll(partialDir)
	if err := os.Mkdir(partialDir, 0o755); err != nil {
		return nil, fmt.Errorf("creating %s: %w", partialDir, err)
	}
	cleanup := func() { _ = os.RemoveAll(partialDir) }

	copyFile := func(src, dst string, mode os.FileMode) error {
		in, err := openRegularNoFollow(src)
		if err != nil {
			return err
		}
		defer in.Close()
		out, err := os.OpenFile(dst, os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode)
		if err != nil {
			return err
		}
		if _, err := io.Copy(out, in); err != nil {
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

	writeFile := func(dst string, data []byte, mode os.FileMode) error {
		out, err := os.OpenFile(dst, os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode)
		if err != nil {
			return err
		}
		if _, err := out.Write(data); err != nil {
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

	if err := copyFile(filepath.Join(paths.SeedDir, "varlatchd"), filepath.Join(partialDir, "varlatchd"), 0o555); err != nil {
		cleanup()
		return nil, fmt.Errorf("copying seed varlatchd: %w", err)
	}
	if err := copyFile(filepath.Join(paths.SeedDir, "varlatch"), filepath.Join(partialDir, "varlatch"), 0o555); err != nil {
		cleanup()
		return nil, fmt.Errorf("copying seed varlatch: %w", err)
	}
	if err := copyFile(filepath.Join(paths.SeedDir, release.ManifestAsset), filepath.Join(partialDir, release.ManifestAsset), 0o444); err != nil {
		cleanup()
		return nil, fmt.Errorf("copying seed %s: %w", release.ManifestAsset, err)
	}
	if err := writeFile(filepath.Join(partialDir, "SEED-SHA256SUMS"), seed.sumsBytes, 0o444); err != nil {
		cleanup()
		return nil, fmt.Errorf("writing SEED-SHA256SUMS: %w", err)
	}
	var evidence VerificationEvidence
	if seed.signed {
		if err := writeFile(filepath.Join(partialDir, "SEED-SHA256SUMS.sigstore.json"), seed.bundleBytes, 0o444); err != nil {
			cleanup()
			return nil, fmt.Errorf("writing SEED-SHA256SUMS.sigstore.json: %w", err)
		}
		if err := writeFile(filepath.Join(partialDir, "trusted_root.json"), seed.trustedRootBytes, 0o444); err != nil {
			cleanup()
			return nil, fmt.Errorf("writing trusted_root.json: %w", err)
		}
		evidence = VerificationEvidence{
			Signed:            true,
			BundleSHA256:      seed.bundleSHA256,
			TrustedRootSHA256: seed.trustedRootSHA256,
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

	// If an earlier interrupted adoption left a release directory without a
	// record, remove it before renaming partialDir into place.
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
		Version:      seed.version,
		Binaries:     seed.binaries,
		SumsRole:     release.RoleSeed,
		SumsSHA256:   seed.sumsSHA256,
		Verification: evidence,
	}, nil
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

// cleanEnv strips VARLATCH_RELEASES_ADOPT (and any previous VARLATCH_LAUNCHER_FD)
// if desired, or replaces VARLATCH_LAUNCHER_FD with fdStr when non-empty.
func childEnvWithFD(base []string, launcherFD string) []string {
	prefix := launcherchan.EnvFD + "="
	out := make([]string, 0, len(base)+1)
	for _, kv := range base {
		if strings.HasPrefix(kv, prefix) {
			continue
		}
		out = append(out, kv)
	}
	if launcherFD != "" {
		out = append(out, prefix+launcherFD)
	}
	return out
}
