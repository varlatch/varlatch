// SPDX-License-Identifier: Apache-2.0

//go:build !unix

package cli

import "os"

// keepOwner: a Go installation runs on Linux; nothing to keep elsewhere.
func keepOwner(*os.File, os.FileInfo) {}

// moveLock: a Go installation's move runs on Linux; nothing to lock elsewhere.
func moveLock(string) (func(), bool, error) { return func() {}, true, nil }
