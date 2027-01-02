// SPDX-License-Identifier: Apache-2.0

package keyprotect

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/varlatch/varlatch/go/lib/preread"
)

// ErrUnfinished: a credential without the drop-in that has the unit load it.
var ErrUnfinished = errors.New("an interrupted `varlatchd admin kek protect` leaves this: run it again. If you did not run it, check the key protection settings")

// Installed recognizes the managed systemd layout. Never infer protection
// from a suffix or fall back to leftover plaintext on a partial conversion.
func Installed() (*Policy, error) {
	return installed(DropInPath, "/etc/varlatch", 0)
}

func installed(dropIn, dir string, uid int) (*Policy, error) {
	info, err := os.Lstat(dropIn)
	if errors.Is(err, os.ErrNotExist) {
		for _, name := range []string{"root-kek.cred", "backup-key.cred", "root-kek-next.cred"} {
			path := filepath.Join(dir, name)
			if _, err := os.Lstat(path); err == nil {
				return nil, fmt.Errorf("%s exists without %s: %w", path, dropIn, ErrUnfinished)
			} else if !errors.Is(err, os.ErrNotExist) {
				return nil, err
			}
		}
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if OwnerUID(info) != uid || !info.Mode().IsRegular() || info.Mode().Perm()&0o022 != 0 {
		return nil, fmt.Errorf("%s must be a regular file writable only by root", dropIn)
	}
	f, err := preread.OpenRegular(dropIn)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	opened, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !os.SameFile(info, opened) {
		return nil, fmt.Errorf("%s changed while checking key protection", dropIn)
	}
	data, err := io.ReadAll(io.LimitReader(f, maxSize))
	if err != nil {
		return nil, err
	}
	p, err := ParseDropIn(data)
	if err != nil {
		return nil, err
	}
	return &p, nil
}
