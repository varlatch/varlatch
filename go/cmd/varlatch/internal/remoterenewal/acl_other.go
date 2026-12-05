// SPDX-License-Identifier: Apache-2.0

//go:build !windows

package remoterenewal

// ownerOnly is a no-op outside Windows: the modes (0700, 0600) already
// keep the files to their owner.
func ownerOnly(string, bool) error { return nil }
