// SPDX-License-Identifier: Apache-2.0

package managedbackup

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// P1-1: a relative backup_destinations_file is refused, whatever the working
// directory: the launcher's configuration parser requires an absolute path,
// so the pre-flight must too (before, a relative path resolved under /keys
// from varlatchd's working directory passed).
func TestRelativeDestinationsFileIsRefused(t *testing.T) {
	l := newLayout(t)
	cred := write(t, filepath.Join(l.Mount.KeysDir, "s3-write.json"), "{}")
	write(t, filepath.Join(l.Mount.KeysDir, "backup-destinations.json"), s3Dest(cred))
	t.Chdir(l.Mount.KeysDir)
	off, err := Classify(l.Mount, "backup-destinations.json", "offsite", files)
	if err == nil || !IsLocationError(err) || !strings.Contains(err.Error(), "absolute") {
		t.Fatalf("Classify(relative) = %q, %v; want a location error asking for an absolute path", off, err)
	}
}

// P1-2: no path the resolution passes through may be in a writable volume,
// where it could be swapped between the check and the backup that reopens
// the configured path.
func TestAliasesThroughWritableVolumesAreRefused(t *testing.T) {
	link := func(t *testing.T, target, at string) string {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(at), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(target, at); err != nil {
			t.Fatal(err)
		}
		return at
	}
	for _, tc := range []struct {
		name string
		want string
		set  func(t *testing.T, l layout) string
	}{
		{"configured on the data volume, linked to /keys", "data volume", func(t *testing.T, l layout) string {
			cred := write(t, filepath.Join(l.Mount.KeysDir, "s3-write.json"), "{}")
			real := write(t, filepath.Join(l.Mount.KeysDir, "backup-destinations.json"), s3Dest(cred))
			return link(t, real, filepath.Join(l.Mount.DataDir, "dests.json"))
		}},
		{"configured on the runtime volume, linked to /keys", "runtime volume", func(t *testing.T, l layout) string {
			cred := write(t, filepath.Join(l.Mount.KeysDir, "s3-write.json"), "{}")
			real := write(t, filepath.Join(l.Mount.KeysDir, "backup-destinations.json"), s3Dest(cred))
			return link(t, real, filepath.Join(l.Mount.RuntimeDir, "dests.json"))
		}},
		{"on /keys, through a hop on the data volume back to /keys", "data volume", func(t *testing.T, l layout) string {
			cred := write(t, filepath.Join(l.Mount.KeysDir, "s3-write.json"), "{}")
			real := write(t, filepath.Join(l.Mount.KeysDir, "real.json"), s3Dest(cred))
			hop := link(t, real, filepath.Join(l.Mount.DataDir, "hop.json"))
			return link(t, hop, filepath.Join(l.Mount.KeysDir, "backup-destinations.json"))
		}},
		{"through a directory on the data volume linked to /keys", "data volume", func(t *testing.T, l layout) string {
			cred := write(t, filepath.Join(l.Mount.KeysDir, "s3-write.json"), "{}")
			write(t, filepath.Join(l.Mount.KeysDir, "backup-destinations.json"), s3Dest(cred))
			dir := link(t, l.Mount.KeysDir, filepath.Join(l.Mount.DataDir, "keys-alias"))
			return filepath.Join(dir, "backup-destinations.json")
		}},
		{"credentials through a hop on the data volume", "data volume", func(t *testing.T, l layout) string {
			real := write(t, filepath.Join(l.Mount.KeysDir, "s3-write.json"), "{}")
			hop := link(t, real, filepath.Join(l.Mount.DataDir, "cred-hop.json"))
			cred := link(t, hop, filepath.Join(l.Mount.KeysDir, "cred.json"))
			return write(t, filepath.Join(l.Mount.KeysDir, "backup-destinations.json"), s3Dest(cred))
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			l := newLayout(t)
			dests := tc.set(t, l)
			off, err := Classify(l.Mount, dests, "offsite", files)
			if err == nil || !IsLocationError(err) || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("Classify = %q, %v; want a location error naming the %s", off, err, tc.want)
			}
		})
	}
	t.Run("links that stay on /keys pass", func(t *testing.T) {
		l := newLayout(t)
		cred := write(t, filepath.Join(l.Mount.KeysDir, "s3-write.json"), "{}")
		real := write(t, filepath.Join(l.Mount.KeysDir, "v2", "backup-destinations.json"), s3Dest(cred))
		dests := link(t, real, filepath.Join(l.Mount.KeysDir, "backup-destinations.json"))
		if off, err := Classify(l.Mount, dests, "offsite", files); err != nil || off != Usable {
			t.Fatalf("Classify = %q, %v; want usable", off, err)
		}
	})
}

// P2-1: the destination is parsed from the bounded bytes Read returned, not
// from a second read of the file (which could be larger, or different).
func TestClassifyParsesTheBytesItRead(t *testing.T) {
	l := newLayout(t)
	cred := write(t, filepath.Join(l.Mount.KeysDir, "s3-write.json"), "{}")
	dests := write(t, filepath.Join(l.Mount.KeysDir, "backup-destinations.json"), "not json, and replaced after the bounded read")
	f := files
	f.Read = func(string) ([]byte, error) { return []byte(s3Dest(cred)), nil }
	if off, err := Classify(l.Mount, dests, "offsite", f); err != nil || off != Usable {
		t.Fatalf("Classify = %q, %v; want usable from the bytes read", off, err)
	}
	f.Read = func(string) ([]byte, error) { return nil, errors.New("larger than 262144 bytes") }
	if _, err := Classify(l.Mount, dests, "offsite", f); err == nil || !strings.Contains(err.Error(), "larger than") {
		t.Fatalf("Classify with a refused read = %v", err)
	}
}

// P2-2: a keys mount that contains the data volume is not a read-only place,
// even for a file outside the data volume, and the error says why instead of
// offering it as an allowed place.
func TestKeysMountContainingTheDataVolumeIsNamed(t *testing.T) {
	l := newLayout(t)
	l.Mount.KeysDir = filepath.Dir(l.Mount.DataDir) // <root>/var/lib contains <root>/var/lib/varlatch
	cred := write(t, filepath.Join(l.Mount.KeysDir, "s3-write.json"), "{}")
	dests := write(t, filepath.Join(l.Mount.KeysDir, "backup-destinations.json"), s3Dest(cred))
	_, err := Classify(l.Mount, dests, "offsite", files)
	if err == nil || !IsLocationError(err) {
		t.Fatalf("Classify = %v; want a location error", err)
	}
	msg := err.Error()
	if !strings.Contains(msg, "overlaps the data volume") || strings.Contains(msg, "the read-only keys mount ("+l.Mount.KeysDir+")") {
		t.Fatalf("error does not name the overlap, or still offers the keys mount: %s", msg)
	}
	if !strings.Contains(msg, "the read-only configuration mount ("+l.Mount.ConfDir+")") {
		t.Fatalf("error does not name the configuration mount: %s", msg)
	}
}
