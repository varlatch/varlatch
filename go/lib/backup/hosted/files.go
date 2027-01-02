// SPDX-License-Identifier: Apache-2.0

package hosted

import (
	"crypto/rand"
	"encoding/json"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"

	"github.com/varlatch/varlatch/go/lib/backup"
)

// Root's files of pairing are read, written and removed through a trusted
// directory, open (backup.OpenTrusted): every operation is relative to its
// descriptor, after the check, so nothing can be moved in between.

// TrustedDir is backup.TrustedDir.
func TrustedDir(dir string) error { return backup.TrustedDir(dir) }

// WriteFileSynced writes b at path through a temporary file in the same
// directory: written, given its owner (uid, gid; -1 keeps one) and mode,
// synced, renamed into place, and the directory synced. Every error is
// returned. For varlatchd's own files in its data directory; root's files
// go through a trusted directory (backup.WriteFileIn).
func WriteFileSynced(path string, b []byte, mode fs.FileMode, uid, gid int) error {
	suffix := make([]byte, 8)
	if _, err := rand.Read(suffix); err != nil {
		return err
	}
	temp := fmt.Sprintf("%s.%x.tmp", path, suffix)
	f, err := os.OpenFile(temp, os.O_WRONLY|os.O_CREATE|os.O_EXCL|noFollow, 0o600)
	if err != nil {
		return err
	}
	defer os.Remove(temp)
	err = func() error {
		if _, err := f.Write(b); err != nil {
			return err
		}
		if uid >= 0 || gid >= 0 {
			if err := f.Chown(uid, gid); err != nil {
				return err
			}
		}
		if err := f.Chmod(mode); err != nil {
			return err
		}
		return f.Sync()
	}()
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return err
	}
	if err := os.Rename(temp, path); err != nil {
		return err
	}
	return backup.SyncDir(filepath.Dir(path))
}

// writeSynced is WriteFileSynced keeping the owner.
func writeSynced(path string, b []byte, mode fs.FileMode, gid int) error {
	return WriteFileSynced(path, b, mode, -1, gid)
}

// writeRecordIn writes a record in a trusted directory (root's, 0600, or
// 0640 with gid).
func writeRecordIn(d *backup.Dir, name string, v any, gid int) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	mode := fs.FileMode(0o600)
	if gid >= 0 {
		mode = 0o640
	}
	return d.Write(name, b, mode, -1, gid)
}

// readRecordIn reads a record in a trusted directory: nil when there is
// none.
func readRecordIn(d *backup.Dir, name string) ([]byte, error) {
	raw, _, err := d.Read(name, backup.MaxRecordBytes)
	return raw, err
}

// in is whether path names a file directly in d.
func in(d *backup.Dir, path string) bool {
	return filepath.IsAbs(path) && filepath.Dir(filepath.Clean(path)) == d.Path()
}

// exists is whether anything (a link included) is at path.
func exists(path string) bool {
	_, err := os.Lstat(path)
	return err == nil
}
