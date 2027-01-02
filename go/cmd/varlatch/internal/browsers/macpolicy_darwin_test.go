// SPDX-License-Identifier: Apache-2.0

//go:build darwin

package browsers

import "testing"

// TestHostMacPolicy: the real Core Foundation check, through osascript,
// answers for a domain no policy manages.
func TestHostMacPolicy(t *testing.T) {
	forced, err := hostMacPolicy("com.example.varlatch-test-unmanaged")
	if err != nil || forced {
		t.Fatalf("forced %v, err %v", forced, err)
	}
}
