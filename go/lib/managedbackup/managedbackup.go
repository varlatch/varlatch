// SPDX-License-Identifier: Apache-2.0

// Package managedbackup is the one rule both the container launcher and
// varlatchd's Release tab pre-flight apply to a managed-mode installation's
// off-site backup destination (ADR-0076 Decision 6 step 8): where the
// destinations file and its write credentials may live, and whether the
// configured destination can be written to and read back offline during an
// upgrade. Sharing it, with the same mounts (ContainerMounts) and the same
// file reader (ContainerFiles), keeps the launcher, which decides, and the
// pre-flight, which only shows, from drifting apart.
package managedbackup

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/varlatch/varlatch/go/lib/backup"
	"github.com/varlatch/varlatch/go/lib/clouddir"
	"github.com/varlatch/varlatch/go/lib/pathguard"
)

// Mounts are the container's mount points. ConfDir is the read-only
// configuration mount (/etc/varlatch), KeysDir the read-only keys mount
// (/keys). DataDir (/var/lib/varlatch) is writable by varlatchd; RuntimeDir
// (/var/lib/varlatch-runtime) is the launcher's.
type Mounts struct {
	DataDir    string
	RuntimeDir string
	ConfDir    string
	KeysDir    string
}

// ContainerMounts are the managed container's mounts
// (docs/self-hosting/docker-and-coolify.md). The launcher's defaults and
// varlatchd's pre-flight both use them, so the keys mount is /keys whatever
// root_kek_file names.
var ContainerMounts = Mounts{
	DataDir:    ContainerDataDir,
	RuntimeDir: ContainerRuntimeDir,
	ConfDir:    ContainerConfDir,
	KeysDir:    ContainerKeysDir,
}

// The managed container's mount points, one by one.
const (
	ContainerDataDir    = "/var/lib/varlatch"
	ContainerRuntimeDir = "/var/lib/varlatch-runtime"
	ContainerConfDir    = "/etc/varlatch"
	ContainerKeysDir    = "/keys"
)

// readOnlyMount is one of ConfDir and KeysDir, and why it is not accepted
// ("" when it is).
type readOnlyMount struct {
	label, dir, overlap string
}

// readOnlyMounts are ConfDir and KeysDir. Each is accepted only when it is
// disjoint from the data and runtime volumes: a mount that contains a
// writable volume, or is inside one, is not a read-only place.
func (m Mounts) readOnlyMounts() []readOnlyMount {
	var out []readOnlyMount
	for _, rm := range []readOnlyMount{{label: "configuration mount", dir: m.ConfDir}, {label: "keys mount", dir: m.KeysDir}} {
		if rm.dir == "" {
			continue
		}
		for _, vol := range []struct{ name, dir string }{{"data volume", m.DataDir}, {"runtime volume", m.RuntimeDir}} {
			if vol.dir == "" || rm.overlap != "" {
				continue
			}
			if ok, err := pathguard.DisjointDirs(vol.dir, rm.dir); err != nil || !ok {
				rm.overlap = fmt.Sprintf("the %s %s overlaps the %s %s, so it is not a read-only place", rm.label, rm.dir, vol.name, vol.dir)
			}
		}
		out = append(out, rm)
	}
	return out
}

// Places names the places a file may live, for error text ("the read-only
// configuration mount (/etc/varlatch) or the keys mount (/keys)"), followed
// by why a mount that overlaps a writable volume is not one of them.
func (m Mounts) Places() string {
	var ok, notes []string
	for _, rm := range m.readOnlyMounts() {
		if rm.overlap != "" {
			notes = append(notes, rm.overlap)
			continue
		}
		ok = append(ok, fmt.Sprintf("the read-only %s (%s)", rm.label, rm.dir))
	}
	out := strings.Join(ok, " or ")
	if out == "" {
		out = "a read-only configuration or keys mount"
	}
	if len(notes) > 0 {
		out += " (" + strings.Join(notes, "; ") + ")"
	}
	return out
}

// LocationError is a backup configuration file in a place managed mode
// refuses. It is a configuration mistake to correct, never a reason to
// upgrade without an off-site copy.
type LocationError struct{ msg string }

func (e *LocationError) Error() string { return e.msg }

// maxLinkHops bounds the symlinks followed resolving one path (as the
// kernel's own limit does).
const maxLinkHops = 40

// walk resolves path one component at a time, as the kernel does, and
// returns every component as reached and the fully resolved path. Keep ".."
// in the pending components until earlier symlinks have been followed.
func walk(path string) (visited []string, resolved string, err error) {
	sep := string(filepath.Separator)
	root := filepath.VolumeName(path) + sep
	rest := strings.Split(strings.TrimPrefix(path, root), sep)
	cur := root
	hops := 0
	for len(rest) > 0 {
		c := rest[0]
		rest = rest[1:]
		switch c {
		case "", ".":
			continue
		case "..":
			cur = filepath.Dir(cur)
			continue
		}
		next := filepath.Join(cur, c)
		visited = append(visited, next)
		fi, err := os.Lstat(next)
		if err != nil {
			return visited, "", err
		}
		if fi.Mode()&os.ModeSymlink == 0 {
			if len(rest) > 0 && !fi.IsDir() {
				return visited, "", fmt.Errorf("%s is not a directory", next)
			}
			cur = next
			continue
		}
		if hops++; hops > maxLinkHops {
			return visited, "", fmt.Errorf("more than %d symbolic links", maxLinkHops)
		}
		target, err := os.Readlink(next)
		if err != nil {
			return visited, "", err
		}
		if filepath.IsAbs(target) {
			cur = filepath.VolumeName(target) + sep
			target = strings.TrimPrefix(target, cur)
		}
		rest = append(strings.Split(target, sep), rest...)
	}
	return visited, cur, nil
}

// lexicallyWithin reports whether p is dir or below it, comparing the paths
// as written.
func lexicallyWithin(dir, p string) bool {
	dir, p = filepath.Clean(dir), filepath.Clean(p)
	return p == dir || strings.HasPrefix(p, strings.TrimSuffix(dir, string(filepath.Separator))+string(filepath.Separator))
}

// volumeForms are a volume's path as configured and as resolved: a path is
// in the volume when it is lexically within either.
func volumeForms(dir string) []string {
	if dir == "" {
		return nil
	}
	forms := []string{filepath.Clean(dir)}
	if r, err := pathguard.Resolve(dir); err == nil && r != forms[0] {
		forms = append(forms, r)
	}
	return forms
}

// CheckLocation enforces the location rule on one file (label names it in
// the error, for example "backup_destinations_file") and returns the file's
// resolved path. The path must be absolute; neither it nor any path its
// resolution passes through (a parent directory, a symlink, a symlink's
// target) may be in the data volume or the runtime volume, which the
// launcher's and varlatchd's processes can change between this check and
// the backup that reopens the path; and it must resolve inside ConfDir or
// KeysDir.
func CheckLocation(m Mounts, label, path string) (string, error) {
	if !filepath.IsAbs(path) {
		return "", &LocationError{fmt.Sprintf("%s (%s) must be an absolute path on %s", label, path, m.Places())}
	}
	visited, resolved, err := walk(path)
	for _, v := range visited {
		for _, vol := range []struct{ name, dir string }{{"data volume", m.DataDir}, {"runtime volume", m.RuntimeDir}} {
			for _, form := range volumeForms(vol.dir) {
				if lexicallyWithin(form, v) {
					how := "is inside"
					if v != filepath.Clean(path) {
						how = "reaches " + v + ", inside"
					}
					return "", &LocationError{fmt.Sprintf("%s (%s) %s the %s %s; in managed mode it must live on %s", label, path, how, vol.name, vol.dir, m.Places())}
				}
			}
		}
	}
	if err != nil {
		return "", &LocationError{fmt.Sprintf("%s (%s) cannot be resolved: %v", label, path, err)}
	}
	for _, rm := range m.readOnlyMounts() {
		if rm.overlap != "" {
			continue
		}
		if ok, err := pathguard.WithinDir(rm.dir, resolved); err == nil && ok {
			return resolved, nil
		}
	}
	return "", &LocationError{fmt.Sprintf("%s (%s) must be on %s, outside the data volume and the runtime volume", label, path, m.Places())}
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
		return "Backup destination " + destination + " is hosted-only: this server may deliver copies there but not read them, so the upgrade cannot check that one arrived and can be restored"
	case UploadOnly:
		return "Backup destination " + destination + " is upload-only: its copy cannot be read back during the upgrade"
	}
	return "Backup destination " + destination + " can be written to and read back"
}

// Unverifiable reports whether the named entry of a destinations file is a
// hosted-only or an upload-only destination ("" when it is neither, or the
// file or a hosted entry does not parse: Classify then says why).
func Unverifiable(destinationsJSON []byte, name string) Offsite {
	var all map[string]map[string]any
	if err := json.Unmarshal(destinationsJSON, &all); err != nil {
		return ""
	}
	entry, ok := all[name]
	if !ok {
		return ""
	}
	if k, ok := entry["kind"].(string); ok && k == backup.KindHosted {
		// An entry that cannot be used is one to correct, never waived.
		f, err := backup.ParseDestinations(destinationsJSON)
		if err != nil {
			return ""
		}
		if _, err := f.Hosted(name); err != nil {
			return ""
		}
		return HostedOnly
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

// MaxDestinationsFileBytes bounds a destinations file.
const MaxDestinationsFileBytes = 256 << 10

// Files reads a destinations file and checks a credentials file.
type Files struct {
	// Read returns the destinations file's bytes (bounded, regular file only).
	Read func(path string) ([]byte, error)
	// CheckCredentials returns nil when the credentials file exists and is a
	// regular file; it never reads its bytes.
	CheckCredentials func(path string) error
}

// ContainerFiles is the reader both the launcher and varlatchd use: the
// destinations file is opened without following a final symlink and without
// blocking (a named pipe with no writer cannot stall it), checked to be a
// regular file on the open descriptor, and read up to
// MaxDestinationsFileBytes; the credentials file is only checked, with
// lstat, to be a regular file.
var ContainerFiles = Files{
	Read: func(path string) ([]byte, error) { return readRegularBounded(path, MaxDestinationsFileBytes) },
	CheckCredentials: func(path string) error {
		fi, err := os.Lstat(path)
		if err != nil {
			return fmt.Errorf("is inaccessible: %w", err)
		}
		if !fi.Mode().IsRegular() {
			return errors.New("is not a regular file")
		}
		return nil
	},
}

// Classify applies the whole rule: no destination is None; a destinations
// file or credentials file in a refused place is a *LocationError; a
// hosted-only or upload-only destination is HostedOnly or UploadOnly; an
// S3-compatible destination whose files are in place is Usable. Any other
// error (an unreadable file, an unknown destination) is returned as is: a
// configuration to correct, not waivable. The destination is parsed from
// the bounded bytes read once, never from a second read of the file.
func Classify(m Mounts, destinationsFile, destination string, f Files) (Offsite, error) {
	if destinationsFile == "" || destination == "" {
		return None, nil
	}
	// The file a pairing in the container wrote (lib/clouddir): varlatchd
	// itself cannot write it. Only a hosted destination is taken from it.
	if m.RuntimeDir != "" && filepath.Clean(destinationsFile) == filepath.Join(m.RuntimeDir, clouddir.Name, clouddir.DestinationsFile) {
		raw, err := f.Read(destinationsFile)
		if err != nil {
			return "", fmt.Errorf("reading backup_destinations_file %s: %w", destinationsFile, err)
		}
		if Unverifiable(raw, destination) == HostedOnly {
			return HostedOnly, nil
		}
	}
	resolved, err := CheckLocation(m, "backup_destinations_file", destinationsFile)
	if err != nil {
		return "", err
	}
	raw, err := f.Read(resolved)
	if err != nil {
		return "", fmt.Errorf("reading backup_destinations_file %s: %w", destinationsFile, err)
	}
	if kind := Unverifiable(raw, destination); kind != "" {
		return kind, nil
	}
	dest, err := backup.ParseDestination(raw, destination)
	var named *backup.HostedNamedError
	if errors.As(err, &named) {
		if f, perr := backup.ParseDestinations(raw); perr == nil {
			if _, herr := f.Hosted(destination); herr != nil {
				err = herr
			}
		}
	}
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
	resolvedCred, err := CheckLocation(m, fmt.Sprintf("backup destination %q credentials file", destination), credPath)
	if err != nil {
		return "", err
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

// OffsiteWarning is what an admin reads before confirming a managed upgrade
// without an off-site copy (the Release tab, varlatch upgrade --remote
// --without-offsite-backup, and the pre-flight's backup line): what is still
// protected, and what is not.
const OffsiteWarning = "Varlatch keeps a backup on this server and goes back on its own if the new release does not come up. If this server's disk fails during the upgrade, there is no copy elsewhere."

// ConfirmPhrase is what the admin types to confirm an upgrade without an
// off-site copy. The installation has no name of its own, so the phrase is
// fixed, and the same in the web app and the CLI.
const ConfirmPhrase = "no off-site copy"

// Confirmed reports whether typed is the confirmation phrase, ignoring case
// and surrounding spaces.
func Confirmed(typed string) bool {
	return strings.EqualFold(strings.TrimSpace(typed), ConfirmPhrase)
}
