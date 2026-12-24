// SPDX-License-Identifier: Apache-2.0

//go:build !unix

package keyprotect

import "io/fs"

// OwnerUID is unknown on this platform.
func OwnerUID(fs.FileInfo) int { return -1 }
