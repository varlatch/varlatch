// SPDX-License-Identifier: Apache-2.0

// Package clouddir says where the files of the hosted backup service,
// client-side replication and the offline watcher live: the pairing
// records, the credentials, the destinations they add and the settings
// pairing changes.
//
// On a host they are beside varlatchd.conf, and nothing here changes that.
// In a managed container /etc/varlatch and /keys are mounted read-only, on
// purpose, so they live in the runtime volume's cloud directory instead.
// The launcher's sandbox lets the varlatchd it runs read that volume but
// never write it, so no release can point backups elsewhere by itself;
// `docker exec <container> varlatchd admin ...` is the operator's own
// process and can. The volume is not in archives or replicas, and a
// restore never touches it.
package clouddir

import (
	"errors"
	"os"
	"path/filepath"
)

const (
	// Name is the directory's, in the runtime volume.
	Name = "cloud"
	// ConfFile holds the settings pairing makes there, over varlatchd.conf.
	ConfFile = "cloud.conf"
	// DestinationsFile is the destinations file pairing makes.
	DestinationsFile = "backup-destinations.json"
	// imageMarker is keyenv.ImageMarker (keyenv imports backup, which
	// imports this package).
	imageMarker = "VARLATCH_IMAGE"
)

// RuntimeDir is the managed container's runtime volume (tests replace it).
var RuntimeDir = "/var/lib/varlatch-runtime"

// InImage is whether this process runs in the container image.
func InImage() bool { return os.Getenv(imageMarker) != "" }

// Managed is whether this is a managed container: the image, with the
// launcher's record in the runtime volume. With a record the launcher
// always sandboxes varlatchd. A runtime volume that cannot be read counts as
// managed: what is in it is then a problem to report, never "no settings".
func Managed() bool {
	if !InImage() {
		return false
	}
	info, err := os.Lstat(filepath.Join(RuntimeDir, "record.json"))
	if err != nil {
		return !errors.Is(err, os.ErrNotExist)
	}
	return info.Mode().IsRegular()
}

// Dir is where the files live: configDir, varlatchd.conf's directory, or
// the runtime volume's cloud directory in a managed container.
func Dir(configDir string) string {
	if Managed() {
		return filepath.Join(RuntimeDir, Name)
	}
	return configDir
}

// ConfPath is the file pairing changes settings in: configPath
// (varlatchd.conf), or cloud.conf in a managed container.
func ConfPath(configPath string) string {
	if Managed() {
		return filepath.Join(RuntimeDir, Name, ConfFile)
	}
	return configPath
}

// FileMode is a credential's: the service's group reads root's file on a
// host; in a container there is one user.
func FileMode() os.FileMode {
	if Managed() {
		return 0o600
	}
	return 0o640
}

// OwnerUID is the user, beside root, whose files are trusted as root's are:
// root on a host, and the container's one user in a managed container.
func OwnerUID() int {
	if Managed() {
		return os.Geteuid()
	}
	return 0
}
