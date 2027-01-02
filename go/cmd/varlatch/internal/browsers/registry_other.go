// SPDX-License-Identifier: Apache-2.0

//go:build !windows

package browsers

import "errors"

// hostRegistry is the registry of a system that has none: reading it is
// an error, so a Windows table looked up here is never established.
type hostRegistry struct{}

var errNoRegistry = errors.New("no Windows registry on this system")

// String implements Registry.
func (hostRegistry) String(Root, string, string) (string, bool, error) {
	return "", false, errNoRegistry
}

// Exists implements Registry.
func (hostRegistry) Exists(Root, string, string) (bool, error) { return false, errNoRegistry }
