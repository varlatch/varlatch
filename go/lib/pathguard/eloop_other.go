// SPDX-License-Identifier: Apache-2.0

//go:build !unix

package pathguard

func isSymlinkLoopErr(error) bool {
	return false
}
