// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build !unix

package replication

import "os"

const noFollowFileFlags = 0

func checkPrivateDirOwnerPerm(string, os.FileInfo) error { return nil }
