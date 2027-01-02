// SPDX-License-Identifier: Apache-2.0

//go:build !windows

package cli

// consoleShows is Windows's question: a terminal elsewhere has no window of
// its own that could be hidden.
func consoleShows() bool { return true }
