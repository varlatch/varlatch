// SPDX-License-Identifier: Apache-2.0

//go:build !windows

package clientctx

import "os"

// ReplaceFile renames from over to: atomic on Unix, whoever has the file open.
func ReplaceFile(from, to string) error { return os.Rename(from, to) }
