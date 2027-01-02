// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build !(linux || darwin || freebsd || openbsd || netbsd)

package daemon

import "io"

// readSecretLines has no terminal prompt here: the read key comes from
// --read-credentials-file.
func readSecretLines(io.Writer, ...string) ([][]byte, bool, error) { return nil, false, nil }
