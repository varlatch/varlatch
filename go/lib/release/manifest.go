// SPDX-License-Identifier: Apache-2.0

package release

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
)

// ManifestAsset is the Go release's manifest, one of its assets and listed
// in its signed SHA256SUMS (ADR-0059 Decision 8; internal
// docs/design/go-step6.md decision 5).
const ManifestAsset = "release.json"

// ManifestVersion is the manifest format this package writes. Format 2
// adds what a release declares about the migration's rollback window
// (reversibleTo, endsRollbackWindow; internal docs/design/go-step7.md
// decision 17). Format 3 (ADR-0076 Decision 8, L5) adds securityFloor and
// minimumLauncher; this release reads format 3 while still writing format 2
// so existing readers can upgrade before a future release switches to format 3.
// Format 1 (0.50.0-rc.1 and rc.2, before any migration existed) is still read,
// as declaring nothing about the window. A manifest of a later format is
// refused: a newer CLI reads it.
const ManifestVersion = 2

// MaxManifestVersion is the highest manifest format this reader accepts.
const MaxManifestVersion = 3

// LastTypeScriptRelease is the TypeScript release a migration starts from,
// and the only one a reverse migration returns to (ADR-0059 Decision 9 and
// amendment 4; go-step7.md O1).
const LastTypeScriptRelease = "0.23.1"

// RootKEKRotationSchemaVersion is the database schema version that introduced
// Root KEK rotation (ADR-0066 Decision 1a, `root_kek_versions`). Rolling back
// past this schema on a rotated installation (root_kek_version > 1) triggers
// the ADR-0066 1e warning.
const RootKEKRotationSchemaVersion int64 = 10

// RollbackWindowNotice is what `varlatch upgrade` says before upgrading to a
// release that ends the migration's rollback window.
const RollbackWindowNotice = "This release ends the migration's rollback window: after it, `varlatch migrate --rollback` can no longer return this installation to the TypeScript release (" + LastTypeScriptRelease + "). Its data stays; only the way back goes."

// Declaration is what a release declares about its database schema,
// checked in as go/release/release.json and checked by G6: the schema
// version varlatchd records, the oldest version whose varlatchd may open a
// database of it, whether the release is rollback-safe, and the previous
// release that was checked against; and what it declares about a
// migration's rollback window (decision 17): the TypeScript release a
// reverse migration of its data returns to (ReversibleTo), or that it
// ends the window (EndsRollbackWindow), exactly one of them.
type Declaration struct {
	SchemaVersion      int64     `json:"schemaVersion"`
	CompatibleFrom     int64     `json:"compatibleFrom"`
	RollbackSafe       bool      `json:"rollbackSafe"`
	Previous           *Previous `json:"previous"`
	ReversibleTo       *string   `json:"reversibleTo"`
	EndsRollbackWindow bool      `json:"endsRollbackWindow"`
	// Format 3 (ADR-0076 Decision 8): optional in go/release/release.json and
	// required (as version string or null) in a format-3 release.json manifest.
	SecurityFloor   *string `json:"securityFloor,omitempty"`
	MinimumLauncher *string `json:"minimumLauncher,omitempty"`
}

// DeclaredFor is whether the declaration says its release is rollback-safe
// for the installed release: rollbackSafe, checked against exactly that
// release (its previous). A release checked against another one (an upgrade
// that skips releases) declares nothing about this one.
func (d Declaration) DeclaredFor(installed string) bool {
	return d.RollbackSafe && d.Previous != nil && d.Previous.Version == installed
}

// SafeFor is whether going back to the installed release, of schema
// version schema, would keep the database: the declaration says so for it
// (DeclaredFor), and its compatibleFrom lets that schema version open the
// upgraded database. `varlatch upgrade` and the dashboard's pre-flight
// (ADR-0065 Decision 4) both judge by it.
func (d Declaration) SafeFor(installed string, schema int64) bool {
	return d.DeclaredFor(installed) && d.CompatibleFrom <= schema
}

// Previous is the release a declaration was checked against: the release
// before it on the Go line.
type Previous struct {
	Version       string `json:"version"`
	SchemaVersion int64  `json:"schemaVersion"`
}

// Manifest is a release's release.json: its declaration, with the format and
// the release's version.
type Manifest struct {
	ManifestVersion int    `json:"manifestVersion"`
	Version         string `json:"version"`
	Declaration
}

// manifestJSON fixes the key order of the format-2 asset.
type manifestJSON struct {
	ManifestVersion    int       `json:"manifestVersion"`
	Version            string    `json:"version"`
	SchemaVersion      int64     `json:"schemaVersion"`
	CompatibleFrom     int64     `json:"compatibleFrom"`
	RollbackSafe       bool      `json:"rollbackSafe"`
	Previous           *Previous `json:"previous"`
	ReversibleTo       *string   `json:"reversibleTo"`
	EndsRollbackWindow bool      `json:"endsRollbackWindow"`
}

// manifestV3JSON fixes the key order of the format-3 asset (ADR-0076 Decision 8).
type manifestV3JSON struct {
	ManifestVersion    int       `json:"manifestVersion"`
	Version            string    `json:"version"`
	SchemaVersion      int64     `json:"schemaVersion"`
	CompatibleFrom     int64     `json:"compatibleFrom"`
	RollbackSafe       bool      `json:"rollbackSafe"`
	Previous           *Previous `json:"previous"`
	ReversibleTo       *string   `json:"reversibleTo"`
	EndsRollbackWindow bool      `json:"endsRollbackWindow"`
	SecurityFloor      *string   `json:"securityFloor"`
	MinimumLauncher    *string   `json:"minimumLauncher"`
}

// manifestV1JSON is format 1, read for releases before format 2.
type manifestV1JSON struct {
	ManifestVersion int       `json:"manifestVersion"`
	Version         string    `json:"version"`
	SchemaVersion   int64     `json:"schemaVersion"`
	CompatibleFrom  int64     `json:"compatibleFrom"`
	RollbackSafe    bool      `json:"rollbackSafe"`
	Previous        *Previous `json:"previous"`
}

var (
	declarationKeys         = []string{"schemaVersion", "compatibleFrom", "rollbackSafe", "previous", "reversibleTo", "endsRollbackWindow"}
	declarationOptionalKeys = []string{"securityFloor", "minimumLauncher"}
	manifestV1Keys          = []string{"manifestVersion", "version", "schemaVersion", "compatibleFrom", "rollbackSafe", "previous"}
	manifestKeys            = append([]string{"manifestVersion", "version"}, declarationKeys...)
	manifestV3Keys          = append(append([]string(nil), manifestKeys...), "securityFloor", "minimumLauncher")
)

// ParseDeclaration reads go/release/release.json: the required declaration
// keys, optional format-3 keys (securityFloor, minimumLauncher), no unknown
// keys, and the rules Check holds.
func ParseDeclaration(data []byte) (Declaration, error) {
	var raw map[string]json.RawMessage
	if err := strictDecode(data, &raw); err != nil {
		return Declaration{}, fmt.Errorf("release: the declaration: %w", err)
	}
	if err := keysRequiredAndOptional(raw, declarationKeys, declarationOptionalKeys); err != nil {
		return Declaration{}, fmt.Errorf("release: the declaration: %w", err)
	}
	var d Declaration
	if err := strictDecode(data, &d); err != nil {
		return Declaration{}, fmt.Errorf("release: the declaration: %w", err)
	}
	if err := d.Check(); err != nil {
		return Declaration{}, err
	}
	return d, nil
}

// ParseManifest reads a release's release.json (format 1, 2, or 3), refusing
// any other format, a missing or unknown key, and a manifest that breaks
// Check's rules. Format 2 continues to reject securityFloor and minimumLauncher.
func ParseManifest(data []byte) (Manifest, error) {
	var raw map[string]json.RawMessage
	if err := strictDecode(data, &raw); err != nil {
		return Manifest{}, fmt.Errorf("release: %s: %w", ManifestAsset, err)
	}
	var format int
	if v, ok := raw["manifestVersion"]; !ok || json.Unmarshal(v, &format) != nil || (format != 1 && format != ManifestVersion && format != MaxManifestVersion) {
		return Manifest{}, fmt.Errorf("release: %s is not of manifest format 1, %d or %d", ManifestAsset, ManifestVersion, MaxManifestVersion)
	}
	var out Manifest
	switch format {
	case 1:
		if err := keysExactly(raw, manifestV1Keys...); err != nil {
			return Manifest{}, fmt.Errorf("release: %s: %w", ManifestAsset, err)
		}
		var m manifestV1JSON
		if err := strictDecode(data, &m); err != nil {
			return Manifest{}, fmt.Errorf("release: %s: %w", ManifestAsset, err)
		}
		out = Manifest{ManifestVersion: 1, Version: m.Version, Declaration: Declaration{
			SchemaVersion: m.SchemaVersion, CompatibleFrom: m.CompatibleFrom, RollbackSafe: m.RollbackSafe, Previous: m.Previous,
		}}
	case ManifestVersion:
		if err := keysExactly(raw, manifestKeys...); err != nil {
			return Manifest{}, fmt.Errorf("release: %s: %w", ManifestAsset, err)
		}
		var m manifestJSON
		if err := strictDecode(data, &m); err != nil {
			return Manifest{}, fmt.Errorf("release: %s: %w", ManifestAsset, err)
		}
		out = Manifest{ManifestVersion: m.ManifestVersion, Version: m.Version, Declaration: Declaration{
			SchemaVersion: m.SchemaVersion, CompatibleFrom: m.CompatibleFrom, RollbackSafe: m.RollbackSafe, Previous: m.Previous,
			ReversibleTo: m.ReversibleTo, EndsRollbackWindow: m.EndsRollbackWindow,
		}}
	case MaxManifestVersion:
		if err := keysExactly(raw, manifestV3Keys...); err != nil {
			return Manifest{}, fmt.Errorf("release: %s: %w", ManifestAsset, err)
		}
		var m manifestV3JSON
		if err := strictDecode(data, &m); err != nil {
			return Manifest{}, fmt.Errorf("release: %s: %w", ManifestAsset, err)
		}
		out = Manifest{ManifestVersion: m.ManifestVersion, Version: m.Version, Declaration: Declaration{
			SchemaVersion: m.SchemaVersion, CompatibleFrom: m.CompatibleFrom, RollbackSafe: m.RollbackSafe, Previous: m.Previous,
			ReversibleTo: m.ReversibleTo, EndsRollbackWindow: m.EndsRollbackWindow,
			SecurityFloor: m.SecurityFloor, MinimumLauncher: m.MinimumLauncher,
		}}
	}
	if err := out.Check(); err != nil {
		return Manifest{}, err
	}
	return out, nil
}

// NewManifest is the format-2 manifest of release version with declaration d.
func NewManifest(version string, d Declaration) (Manifest, error) {
	m := Manifest{ManifestVersion: ManifestVersion, Version: version, Declaration: d}
	if err := m.Check(); err != nil {
		return Manifest{}, err
	}
	return m, nil
}

// NewManifestV3 is the format-3 manifest of release version with declaration d
// (carrying securityFloor and minimumLauncher, ADR-0076 Decision 8).
func NewManifestV3(version string, d Declaration) (Manifest, error) {
	m := Manifest{ManifestVersion: MaxManifestVersion, Version: version, Declaration: d}
	if err := m.Check(); err != nil {
		return Manifest{}, err
	}
	return m, nil
}

func (m Manifest) asJSON() any {
	switch m.ManifestVersion {
	case 1:
		return manifestV1JSON{m.ManifestVersion, m.Version, m.SchemaVersion, m.CompatibleFrom, m.RollbackSafe, m.Previous}
	case MaxManifestVersion:
		return manifestV3JSON{m.ManifestVersion, m.Version, m.SchemaVersion, m.CompatibleFrom, m.RollbackSafe, m.Previous, m.ReversibleTo, m.Declaration.EndsRollbackWindow, m.SecurityFloor, m.MinimumLauncher}
	default:
		return manifestJSON{m.ManifestVersion, m.Version, m.SchemaVersion, m.CompatibleFrom, m.RollbackSafe, m.Previous, m.ReversibleTo, m.Declaration.EndsRollbackWindow}
	}
}

// MarshalJSON writes the asset: its keys in a fixed order.
func (m Manifest) MarshalJSON() ([]byte, error) {
	return json.Marshal(m.asJSON())
}

// Bytes is the asset as the release attaches it: indented, with a final
// newline.
func (m Manifest) Bytes() ([]byte, error) {
	b, err := json.MarshalIndent(m.asJSON(), "", "  ")
	if err != nil {
		return nil, err
	}
	return append(b, '\n'), nil
}

// EndsRollbackWindow reports whether upgrading to this release ends a
// migration's rollback window: its manifest says so. A format 1 manifest
// predates migrations and says nothing; it ends nothing.
func (m Manifest) EndsRollbackWindow() bool {
	return m.ManifestVersion >= 2 && m.Declaration.EndsRollbackWindow
}

// Check holds the manifest's rules: its format and version, then the
// declaration's (format 1: the schema's only, as it predates the window;
// format 3: securityFloor <= version and valid minimumLauncher).
func (m Manifest) Check() error {
	if m.ManifestVersion != 1 && m.ManifestVersion != ManifestVersion && m.ManifestVersion != MaxManifestVersion {
		return fmt.Errorf("release: %s is not of manifest format 1, %d or %d", ManifestAsset, ManifestVersion, MaxManifestVersion)
	}
	if !versionPattern.MatchString(m.Version) {
		return fmt.Errorf("release: %s: %q is not a release version", ManifestAsset, m.Version)
	}
	if m.Previous != nil && m.Previous.Version == m.Version {
		return fmt.Errorf("release: %s: the previous release is this one (%s)", ManifestAsset, m.Version)
	}
	if m.ManifestVersion < MaxManifestVersion {
		if m.SecurityFloor != nil || m.MinimumLauncher != nil {
			return fmt.Errorf("release: %s: format %d does not support securityFloor or minimumLauncher", ManifestAsset, m.ManifestVersion)
		}
	}
	if m.ManifestVersion == 1 {
		if m.ReversibleTo != nil || m.Declaration.EndsRollbackWindow {
			return fmt.Errorf("release: %s: format 1 declares nothing about the rollback window", ManifestAsset)
		}
		return m.Declaration.checkSchema()
	}
	if err := m.Declaration.Check(); err != nil {
		return err
	}
	if m.SecurityFloor != nil {
		cmp, ok := CompareVersions(*m.SecurityFloor, m.Version)
		if !ok || cmp > 0 {
			return fmt.Errorf("release: %s: securityFloor %s is above version %s", ManifestAsset, *m.SecurityFloor, m.Version)
		}
	}
	return nil
}

// Check holds the declaration's rules: the schema's (checkSchema), and the
// rollback window's: exactly one of reversibleTo, naming
// LastTypeScriptRelease, and endsRollbackWindow. A release that declares
// neither fails, so no release ends the window without saying so. When
// present, securityFloor and minimumLauncher must be valid release/launcher
// versions.
func (d Declaration) Check() error {
	if err := d.checkSchema(); err != nil {
		return err
	}
	switch {
	case d.ReversibleTo != nil && d.EndsRollbackWindow:
		return errors.New("release: the declaration: reversibleTo and endsRollbackWindow both set: a release either keeps the rollback window or ends it")
	case d.ReversibleTo == nil && !d.EndsRollbackWindow:
		return fmt.Errorf("release: the declaration: neither reversibleTo nor endsRollbackWindow: declare reversibleTo %q if a reverse migration of this release's data returns to it (G5 checks it), or endsRollbackWindow true", LastTypeScriptRelease)
	case d.ReversibleTo != nil && *d.ReversibleTo != LastTypeScriptRelease:
		return fmt.Errorf("release: the declaration: reversibleTo %q is not the last TypeScript release, %s", *d.ReversibleTo, LastTypeScriptRelease)
	}
	if d.SecurityFloor != nil && !versionPattern.MatchString(*d.SecurityFloor) {
		return fmt.Errorf("release: the declaration: securityFloor %q is not a release version", *d.SecurityFloor)
	}
	if d.MinimumLauncher != nil && !versionPattern.MatchString(*d.MinimumLauncher) {
		return fmt.Errorf("release: the declaration: minimumLauncher %q is not a valid launcher version", *d.MinimumLauncher)
	}
	return nil
}

// checkSchema holds the schema's rules:
//
//   - a schema version of 1 or more, and compatibleFrom between 1 and it;
//   - no previous release (the first Go release): not rollback-safe, since
//     there is nothing to go back to;
//   - a previous release: a release version, its schema version between 1
//     and this one's; rollback-safe only if its varlatchd may open this
//     schema (compatibleFrom at or below its schema version), and, if not
//     rollback-safe, compatibleFrom above it, so the previous varlatchd
//     refuses the database instead of misreading it.
func (d Declaration) checkSchema() error {
	fail := func(format string, args ...any) error {
		return fmt.Errorf("release: the declaration: "+format, args...)
	}
	if d.SchemaVersion < 1 {
		return fail("schemaVersion %d is not 1 or more", d.SchemaVersion)
	}
	if d.CompatibleFrom < 1 || d.CompatibleFrom > d.SchemaVersion {
		return fail("compatibleFrom %d is not between 1 and schemaVersion %d", d.CompatibleFrom, d.SchemaVersion)
	}
	p := d.Previous
	if p == nil {
		if d.RollbackSafe {
			return fail("rollbackSafe without a previous release: the first Go release has nothing to go back to")
		}
		return nil
	}
	if !versionPattern.MatchString(p.Version) {
		return fail("the previous release's version %q is not a release version", p.Version)
	}
	if p.SchemaVersion < 1 || p.SchemaVersion > d.SchemaVersion {
		return fail("the previous release's schemaVersion %d is not between 1 and %d", p.SchemaVersion, d.SchemaVersion)
	}
	if d.RollbackSafe && d.CompatibleFrom > p.SchemaVersion {
		return fail("rollbackSafe, but compatibleFrom %d keeps %s's varlatchd (schema %d) out", d.CompatibleFrom, p.Version, p.SchemaVersion)
	}
	if !d.RollbackSafe && d.CompatibleFrom <= p.SchemaVersion {
		return fail("not rollbackSafe, but compatibleFrom %d lets %s's varlatchd (schema %d) open the database: raise the schema version and compatibleFrom", d.CompatibleFrom, p.Version, p.SchemaVersion)
	}
	return nil
}

func strictDecode(data []byte, v any) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return err
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return errors.New("more than one JSON value")
	}
	return nil
}

func keysExactly(raw map[string]json.RawMessage, want ...string) error {
	return keysRequiredAndOptional(raw, want, nil)
}

func keysRequiredAndOptional(raw map[string]json.RawMessage, required, optional []string) error {
	for _, k := range required {
		if _, ok := raw[k]; !ok {
			return fmt.Errorf("no %q", k)
		}
	}
	for k := range raw {
		found := false
		for _, w := range required {
			found = found || k == w
		}
		for _, w := range optional {
			found = found || k == w
		}
		if !found {
			return fmt.Errorf("an unknown key %q", k)
		}
	}
	return nil
}
