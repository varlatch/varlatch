// SPDX-License-Identifier: AGPL-3.0-or-later

package daemon

// This package's tests run the reverse machinery against this release's
// varlatchd (the barrier, the reverse export, the window); the tests of
// the refusal itself turn it off (reverseguard_test.go).
func init() { reverseTestBuild = true }
