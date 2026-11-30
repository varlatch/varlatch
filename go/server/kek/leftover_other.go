// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build !unix

package kek

import (
	"fmt"
	"os"
)

// openNoFollowNonblock refuses anything but a regular file before it opens
// path: this platform has no O_NOFOLLOW or FIFOs to block on.
func openNoFollowNonblock(path string) (*os.File, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("is %s, not a regular key file", DescribeMode(info.Mode()))
	}
	return os.Open(path)
}
