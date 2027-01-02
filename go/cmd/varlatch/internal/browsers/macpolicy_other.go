// SPDX-License-Identifier: Apache-2.0

//go:build !darwin

package browsers

import "errors"

// hostMacPolicy is the preferences check of a system that is not macOS:
// it cannot tell, so a macOS table looked up here is never established.
func hostMacPolicy(string) (bool, error) {
	return false, errors.New("no macOS preferences on this system")
}
