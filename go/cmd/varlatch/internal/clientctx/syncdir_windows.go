// SPDX-License-Identifier: Apache-2.0

//go:build windows

package clientctx

// SyncDir is a no-op on Windows: a directory cannot be opened for a flush
// there, and NTFS journals the rename (MoveFileEx) itself.
func SyncDir(dir string) error { return nil }
