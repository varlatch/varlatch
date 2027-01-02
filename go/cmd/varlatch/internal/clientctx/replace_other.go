// SPDX-License-Identifier: Apache-2.0

//go:build !windows

package clientctx

import "os"

// ReplaceFile renames from over to: atomic on Unix, whoever has the file open.
func ReplaceFile(from, to string) error { return os.Rename(from, to) }

// readFile is os.ReadFile: nobody else's open file blocks a read on Unix.
func readFile(path string) ([]byte, error) { return os.ReadFile(path) }

// readHeld is a read another program blocks, which Unix does not have.
func readHeld(error) bool { return false }
