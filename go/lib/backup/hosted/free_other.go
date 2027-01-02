// SPDX-License-Identifier: Apache-2.0

//go:build !unix

package hosted

// freeBytes is not known here: the download's own write fails when the
// disk fills, and the partial file is removed.
func freeBytes(string) (uint64, bool) { return 0, false }
