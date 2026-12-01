// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build crashpoint || rehearsal || reversetest

package daemon

// A test build that reverses this release's varlatchd on purpose (G5, the
// rehearsals): see reverseTestBuild.
func init() { reverseTestBuild = true }
