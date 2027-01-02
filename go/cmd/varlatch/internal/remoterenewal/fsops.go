// SPDX-License-Identifier: Apache-2.0

package remoterenewal

import (
	"os"
	"path/filepath"

	"github.com/varlatch/varlatch/go/cmd/varlatch/internal/clientctx"
)

func statFile(p string) (os.FileInfo, error) { return os.Stat(p) }

func renameFile(from, to string) error { return clientctx.ReplaceFile(from, to) }

func syncParent(p string) error { return clientctx.SyncDir(filepath.Dir(p)) }
