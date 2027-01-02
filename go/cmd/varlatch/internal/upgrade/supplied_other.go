// SPDX-License-Identifier: Apache-2.0

//go:build !linux

package upgrade

import "errors"

// readRecord: the web upgrade's helper runs on a systemd host (Linux).
func readRecord(string, string) ([]byte, error) {
	return nil, errors.New("the web upgrade's verification record is read on Linux only")
}
