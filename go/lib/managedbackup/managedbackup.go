// SPDX-License-Identifier: Apache-2.0

// Package managedbackup is the one rule both the container launcher and
// varlatchd's Release tab pre-flight apply to a managed-mode installation's
// off-site backup destination (ADR-0076 Decision 6 step 8): where the
// destinations file and its write credentials may live, and whether the
// configured destination can be written to and read back offline during an
// upgrade. Sharing it keeps the launcher, which decides, and the pre-flight,
// which only shows, from drifting apart.
package managedbackup

import (
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"strings"

	"github.com/varlatch/varlatch/go/lib/backup"
	"github.com/varlatch/varlatch/go/lib/pathguard"
)

// Mounts are the container's mount points as the caller knows them. ConfDir
// is the read-only configuration mount (/etc/varlatch), KeysDir the read-only
// keys mount (/keys). DataDir (/var/lib/varlatch) is writable by varlatchd;
// RuntimeDir (/var/lib/varlatch-runtime) is the launcher's.
type Mounts struct {
	DataDir    string
	RuntimeDir string
	ConfDir    string
	KeysDir    string
}

// readOnlyMounts are the mounts a managed-mode backup configuration file may
// live on: ConfDir and KeysDir, each only when it is itself disjoint from the
// data and runtime volumes (a misconfigured mount must not place either inside
// a writable volume).
func (m Mounts) readOnlyMounts() []string {
	var out []string
	for _, dir := range []string{m.ConfDir, m.KeysDir} {
		if dir == "" {
			continue
		}
		if ok, err := pathguard.DisjointDirs(m.DataDir, dir); err != nil || !ok {
			continue
		}
		if m.RuntimeDir != "" {
			if ok, err := pathguard.DisjointDirs(m.RuntimeDir, dir); err != nil || !ok {
				continue
			}
		}
		out = append(out, dir)
	}
	return out
}

// Places names the places a file may live, for error text: "the read-only
// configuration mount (/etc/varlatch) or the keys mount (/keys)".
func (m Mounts) Places() string {
	switch {
	case m.ConfDir != "" && m.KeysDir != "":
		return fmt.Sprintf("the read-only configuration mount (%s) or the keys mount (%s)", m.ConfDir, m.KeysDir)
	case m.KeysDir != "":
		return fmt.Sprintf("the read-only keys mount (%s)", m.KeysDir)
	default:
		return fmt.Sprintf("the read-only configuration mount (%s)", m.ConfDir)
	}
}

// LocationError is a backup configuration file in a place managed mode
// refuses. It is a configuration mistake to correct, never a reason to
// upgrade without an off-site copy.
type LocationError struct{ msg string }

func (e *LocationError) Error() string { return e.msg }

// CheckLocation enforces the location rule on one file (label names it in
// the error, for example "backup_destinations_file"): it must resolve outside
// the data volume and the runtime volume, and inside ConfDir or KeysDir.
func CheckLocation(m Mounts, label, path string) error {
	if ok, err := pathguard.DisjointFromDir(m.DataDir, path); err != nil {
		return &LocationError{fmt.Sprintf("%s (%s) cannot be resolved: %v", label, path, err)}
	} else if !ok {
		return &LocationError{fmt.Sprintf("%s (%s) is inside the data volume %s; in managed mode it must live on %s", label, path, m.DataDir, m.Places())}
	}
	if m.RuntimeDir != "" {
		if ok, err := pathguard.DisjointFromDir(m.RuntimeDir, path); err != nil {
			return &LocationError{fmt.Sprintf("%s (%s) cannot be resolved against the runtime volume: %v", label, path, err)}
		} else if !ok {
			return &LocationError{fmt.Sprintf("%s (%s) must not be inside the runtime volume %s; in managed mode it must live on %s", label, path, m.RuntimeDir, m.Places())}
		}
	}
	for _, dir := range m.readOnlyMounts() {
		if ok, err := pathguard.WithinDir(dir, path); err == nil && ok {
			return nil
		}
	}
	return &LocationError{fmt.Sprintf("%s (%s) must be on %s, outside the data volume and the runtime volume", label, path, m.Places())}
}

// Offsite is what a managed upgrade can do with the configured off-site
// backup destination.
type Offsite string

const (
	// Usable: an S3-compatible destination the launcher writes to and reads
	// back before stopping and while stopped.
	Usable Offsite = "usable"
	// None: no backup destination is configured.
	None Offsite = "none"
	// HostedOnly: the destination is hosted-only; it cannot be read back
	// offline.
	HostedOnly Offsite = "hosted-only"
	// UploadOnly: the destination's key may upload but not read; the copy
	// cannot be read back.
	UploadOnly Offsite = "upload-only"
)

// Waivable reports whether a managed upgrade may run without an off-site copy
// after the admin confirms it: only when there is no destination the launcher
// could verify. A usable destination is never waived.
func (o Offsite) Waivable() bool {
	return o == None || o == HostedOnly || o == UploadOnly
}

// Reason is the off-site state in words, for the pre-flight line and refusals.
func (o Offsite) Reason(destination string) string {
	switch o {
	case None:
		return "No off-site backup destination is configured (backup_destination)"
	case HostedOnly:
		return "Backup destination " + destination + " is hosted-only: its copy cannot be read back during the upgrade"
	case UploadOnly:
		return "Backup destination " + destination + " is upload-only: its copy cannot be read back during the upgrade"
	}
	return "Backup destination " + destination + " can be written to and read back"
}

// Unverifiable reports whether the named entry of a destinations file is a
// hosted-only or an upload-only destination ("" when it is neither, or the
// file does not parse: backup.ReadDestination then says why).
func Unverifiable(destinationsJSON []byte, name string) Offsite {
	var all map[string]map[string]any
	if err := json.Unmarshal(destinationsJSON, &all); err != nil {
		return ""
	}
	entry, ok := all[name]
	if !ok {
		return ""
	}
	if t, ok := entry["type"].(string); ok && strings.EqualFold(strings.TrimSpace(t), "hosted") {
		return HostedOnly
	}
	if h, ok := entry["hosted"].(bool); ok && h {
		return HostedOnly
	}
	if _, hasDelivery := entry["deliveryCredentialFile"]; hasDelivery {
		return HostedOnly
	}
	if u, ok := entry["uploadOnly"].(bool); ok && u {
		return UploadOnly
	}
	return ""
}

// Files reads a destinations file and checks a credentials file. The launcher
// and varlatchd pass their own bounded, regular-file-only readers.
type Files struct {
	// Read returns the destinations file's bytes (bounded, regular file only).
	Read func(path string) ([]byte, error)
	// CheckCredentials returns nil when the credentials file exists and is a
	// regular file; it never reads its bytes.
	CheckCredentials func(path string) error
}

// Classify applies the whole rule: no destination is None; a destinations
// file or credentials file in a refused place is a *LocationError; a
// hosted-only or upload-only destination is HostedOnly or UploadOnly; an
// S3-compatible destination whose files are in place is Usable. Any other
// error (an unreadable file, an unknown destination) is returned as is: a
// configuration to correct, not waivable.
func Classify(m Mounts, destinationsFile, destination string, f Files) (Offsite, error) {
	if destinationsFile == "" || destination == "" {
		return None, nil
	}
	if err := CheckLocation(m, "backup_destinations_file", destinationsFile); err != nil {
		return "", err
	}
	resolved, err := pathguard.Resolve(destinationsFile)
	if err != nil {
		return "", fmt.Errorf("resolving backup_destinations_file %s: %w", destinationsFile, err)
	}
	raw, err := f.Read(resolved)
	if err != nil {
		return "", fmt.Errorf("reading backup_destinations_file %s: %w", destinationsFile, err)
	}
	if kind := Unverifiable(raw, destination); kind != "" {
		return kind, nil
	}
	dest, err := backup.ReadDestination(resolved, destination)
	if err != nil {
		return "", fmt.Errorf("reading backup destination %q from %s: %w", destination, destinationsFile, err)
	}
	credPath := dest.WriteCredentialsFile
	if credPath == "" {
		return "", fmt.Errorf("backup destination %q names no writeCredentialsFile", destination)
	}
	if !filepath.IsAbs(credPath) {
		credPath = filepath.Join(filepath.Dir(destinationsFile), credPath)
	}
	if err := CheckLocation(m, fmt.Sprintf("backup destination %q credentials file", destination), credPath); err != nil {
		return "", err
	}
	resolvedCred, err := pathguard.Resolve(credPath)
	if err != nil {
		return "", fmt.Errorf("resolving credentials file %s: %w", credPath, err)
	}
	if f.CheckCredentials != nil {
		if err := f.CheckCredentials(resolvedCred); err != nil {
			return "", fmt.Errorf("backup destination %q credentials file %s: %w", destination, credPath, err)
		}
	}
	return Usable, nil
}

// IsLocationError reports whether err is a refused location.
func IsLocationError(err error) bool {
	var le *LocationError
	return errors.As(err, &le)
}
