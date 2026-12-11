// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build !unix

package watcher

import (
	"errors"
	"time"
)

// LockPairing: pair and unpair run on a Unix host only.
func LockPairing(string, time.Duration) (func(), error) {
	return nil, errors.New("varlatch admin watcher pair and unpair need a Unix system")
}
