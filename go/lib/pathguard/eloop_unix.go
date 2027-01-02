// SPDX-License-Identifier: Apache-2.0

//go:build unix

package pathguard

import (
	"errors"
	"syscall"
)

func isSymlinkLoopErr(err error) bool {
	return errors.Is(err, syscall.ELOOP)
}
