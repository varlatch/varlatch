// SPDX-License-Identifier: Apache-2.0

package release

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"time"

	"github.com/sigstore/sigstore-go/pkg/root"
)

// ReleasePathFile is the releases between the installed one and the newest
// (ADR-0080 Decision 1), recorded by the release check when there are any,
// beside ReleaseTargetFile and read the same way: display state, not
// authority. A file of its own, so that a release before this one still
// reads the target.
const ReleasePathFile = "release-path.json"

// PathStep is one release on the way: what it declares, verified as the
// target is.
type PathStep struct {
	Version  string         `json:"version"`
	Verified VerifiedTarget `json:"verified"`
	// SumsSHA256 is the SHA-256 of its signed SHA256SUMS, which an approval
	// for several releases names; "" when the check did not record it.
	SumsSHA256 string `json:"sumsSha256,omitempty"`
}

var sumsSHA256Pattern = regexp.MustCompile(`^[0-9a-f]{64}$`)

// ValidSumsSHA256 is whether s is a SHA-256 in lowercase hex.
func ValidSumsSHA256(s string) bool { return sumsSHA256Pattern.MatchString(s) }

// ReleasePath is the record: the releases to go through after From, oldest
// first, the last one the newest.
type ReleasePath struct {
	From      string     `json:"from"`
	CheckedAt string     `json:"checkedAt"`
	Steps     []PathStep `json:"steps"`
}

// Between is the releases to go through after installed, up to and including
// target; nil when p does not lead from the one to the other. An installation
// that went a step along the recorded way is still on it.
func (p *ReleasePath) Between(installed, target string) []PathStep {
	if p == nil {
		return nil
	}
	from, to := -1, -1
	if p.From == installed {
		from = 0
	}
	for i, s := range p.Steps {
		if s.Version == installed {
			from = i + 1
		}
		if s.Version == target {
			to = i + 1
		}
	}
	if from < 0 || to <= from {
		return nil
	}
	return p.Steps[from:to]
}

func (p ReleasePath) check() error {
	if len(p.From) > 100 || !ValidVersion(p.From) {
		return fmt.Errorf("release path: %q is not a release version", p.From)
	}
	if len(p.Steps) == 0 || len(p.Steps) > maxPathSteps {
		return fmt.Errorf("release path: %d releases, not 1 to %d", len(p.Steps), maxPathSteps)
	}
	at := p.From
	for _, s := range p.Steps {
		if err := (Target{Version: s.Version, Verified: &s.Verified}).check(); err != nil {
			return err
		}
		if s.SumsSHA256 != "" && !ValidSumsSHA256(s.SumsSHA256) {
			return fmt.Errorf("release path: the SHA256SUMS digest of %s is not one", s.Version)
		}
		if s.Verified.Previous == nil || s.Verified.Previous.Version != at {
			return fmt.Errorf("release path: %s does not follow %s", s.Version, at)
		}
		if order, ok := CompareVersions(at, s.Version); !ok || order >= 0 {
			return fmt.Errorf("release path: %s is not newer than %s", s.Version, at)
		}
		at = s.Version
	}
	return nil
}

// FindReleasePath reads the way from installed to newest; verified gives
// what a release declares, verified against its signed SHA256SUMS, and that
// file's SHA-256 ("" when the caller does not record it).
func FindReleasePath(ctx context.Context, installed, newest string, verified func(ctx context.Context, version string) (VerifiedTarget, string, error)) (ReleasePath, error) {
	found := map[string]PathStep{}
	manifests, err := Path(ctx, installed, newest, func(ctx context.Context, version string) (Manifest, error) {
		v, sums, err := verified(ctx, version)
		if err != nil {
			return Manifest{}, err
		}
		found[version] = PathStep{Version: version, Verified: v, SumsSHA256: sums}
		return Manifest{Version: version, Declaration: v.Declaration()}, nil
	})
	if err != nil {
		return ReleasePath{}, err
	}
	p := ReleasePath{From: installed}
	for _, m := range manifests {
		p.Steps = append(p.Steps, found[m.Version])
	}
	return p, nil
}

// ParseReleasePathSteps reads the steps as `admin release-check record-path`
// is given them.
func ParseReleasePathSteps(raw string) ([]PathStep, error) {
	var steps []PathStep
	dec := json.NewDecoder(bytes.NewReader([]byte(raw)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&steps); err != nil || dec.More() {
		return nil, errors.New("release path: the steps are not a list of releases")
	}
	return steps, nil
}

// ReadReleasePath reads the record: nil when none was ever recorded, an
// error when it is unreadable.
func ReadReleasePath(dir string) (*ReleasePath, error) {
	raw, err := os.ReadFile(filepath.Join(dir, ReleasePathFile))
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var p ReleasePath
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&p); err != nil {
		return nil, fmt.Errorf("release path: %s is not a release path: %w", ReleasePathFile, err)
	}
	if _, err := time.Parse(time.RFC3339, p.CheckedAt); err != nil {
		return nil, errors.New("release path: checkedAt is not a date and time")
	}
	if err := p.check(); err != nil {
		return nil, err
	}
	return &p, nil
}

// RecordReleasePath records p, checked at now, durably, replacing the record
// before it whatever it was.
func RecordReleasePath(dir string, p ReleasePath, now time.Time) (*ReleasePath, error) {
	if err := p.check(); err != nil {
		return nil, err
	}
	p.CheckedAt = now.UTC().Format("2006-01-02T15:04:05.000Z")
	b, err := json.Marshal(p)
	if err != nil {
		return nil, err
	}
	if err := WriteDurably(filepath.Join(dir, ReleasePathFile), append(b, '\n'), 0o644); err != nil && !errors.Is(err, ErrNotDurable) {
		return nil, err
	}
	return &p, nil
}

// TrustedOnce is fetch, asked until it answers once: several releases
// verified in a row need Sigstore's trusted root fetched only once.
func TrustedOnce(fetch func(context.Context) (root.TrustedMaterial, error)) func(context.Context) (root.TrustedMaterial, error) {
	if fetch == nil {
		return nil
	}
	var trusted root.TrustedMaterial
	return func(ctx context.Context) (root.TrustedMaterial, error) {
		if trusted == nil {
			t, err := fetch(ctx)
			if err != nil {
				return nil, err
			}
			trusted = t
		}
		return trusted, nil
	}
}
