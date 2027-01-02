// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build !unix

package replication

import (
	"errors"
	"io/fs"
	"sync"
)

var configDirLockMu sync.Mutex

func readRootFile(string, int64) ([]byte, fs.FileInfo, error) {
	return nil, nil, errors.New("replication: root-owned credential file checks require Unix")
}

func LockConfigDir(string) (func(), error) {
	configDirLockMu.Lock()
	return configDirLockMu.Unlock, nil
}
