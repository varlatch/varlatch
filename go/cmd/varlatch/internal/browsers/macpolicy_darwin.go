// SPDX-License-Identifier: Apache-2.0

//go:build darwin

package browsers

// hostMacPolicy is the real preferences check, through the system's
// osascript.
func hostMacPolicy(domain string) (bool, error) { return readMacPolicy("/usr/bin/osascript", domain) }
