// SPDX-License-Identifier: Apache-2.0

//go:build !unix

package hosted

import (
	"errors"

	"github.com/varlatch/varlatch/go/lib/backup"
)

// lockIn: pairing runs on a Linux or macOS host.
func lockIn(*backup.Dir) (func(), error) {
	return nil, errors.New("pairing a hosted backup destination runs on a Linux or macOS host")
}

const noFollow = 0
