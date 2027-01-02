// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build !linux

package daemon

import "net"

// watchHangUp: varlatchd runs on Linux only; elsewhere a remote check ends
// at its deadline.
func watchHangUp(*net.UnixConn, func()) func() { return func() {} }
