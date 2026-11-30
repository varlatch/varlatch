// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build !unix

package daemon

import (
	"io/fs"
	"os"
)

func preserveFileOwner(fs.FileInfo, *os.File) error { return nil }
