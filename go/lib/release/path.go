// SPDX-License-Identifier: Apache-2.0

package release

import (
	"context"
	"errors"
	"fmt"
)

// maxPathSteps bounds how many releases Path reads.
const maxPathSteps = 50

// ErrNoPath is an installed release that the releases from newest back do
// not lead to: one that is not on that line, or too far behind.
var ErrNoPath = errors.New("release: no path from the installed release")

// Path is the releases to go through from installed (left out) to newest,
// oldest first (ADR-0080 Decision 1). Each release names the one it was
// checked against, its previous, so the path is read from newest back;
// a list of releases by version would send an installation through one that
// is not on it. manifest gives a release's manifest, verified by the caller
// against its signed SHA256SUMS. The path is empty when newest is installed.
func Path(ctx context.Context, installed, newest string, manifest func(ctx context.Context, version string) (Manifest, error)) ([]Manifest, error) {
	var path []Manifest
	for at := newest; at != installed; {
		if order, ok := CompareVersions(at, installed); !ok || order < 0 || len(path) == maxPathSteps {
			return nil, fmt.Errorf("%w (%s) to %s", ErrNoPath, installed, newest)
		}
		m, err := manifest(ctx, at)
		if err != nil {
			return nil, err
		}
		if m.Version != at {
			return nil, fmt.Errorf("release: the manifest of %s is for %s", at, m.Version)
		}
		if m.Previous == nil {
			return nil, fmt.Errorf("%w (%s) to %s", ErrNoPath, installed, newest)
		}
		if order, ok := CompareVersions(m.Previous.Version, at); !ok || order >= 0 {
			return nil, fmt.Errorf("release: %s names %s as the release before it", at, m.Previous.Version)
		}
		path = append([]Manifest{m}, path...)
		at = m.Previous.Version
	}
	return path, nil
}

// KeepsWayBack is whether the release's own declaration keeps the way back
// to its previous release: rollback-safe for it, and no security floor above
// it. Whether it ends an open rollback window is the installation's to say.
func (d Declaration) KeepsWayBack() bool {
	if d.Previous == nil || !d.SafeFor(d.Previous.Version, d.Previous.SchemaVersion) {
		return false
	}
	if d.SecurityFloor == nil {
		return true
	}
	order, ok := CompareVersions(*d.SecurityFloor, d.Previous.Version)
	return ok && order <= 0
}
