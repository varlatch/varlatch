// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build unix

package daemon

import (
	"io/fs"
	"os"
	"syscall"
)

func preserveFileOwner(srcInfo fs.FileInfo, dst *os.File) error {
	if srcInfo == nil {
		return nil
	}
	st, ok := srcInfo.Sys().(*syscall.Stat_t)
	if !ok {
		return nil
	}
	return dst.Chown(int(st.Uid), int(st.Gid))
}
