// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build !unix

package daemon

// guardSecrets: varlatchd runs on Linux only; elsewhere the package still
// builds and vets.
func guardSecrets() error { return nil }

func coreLimit() (uint64, uint64, error) { return 0, 0, nil }
