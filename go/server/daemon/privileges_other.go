// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build !unix

package daemon

import (
	"io"
	"os"

	"github.com/varlatch/varlatch/go/server/config"
)

func becomeOwner(*config.Config, func(), io.Writer) error { return nil }

func keepReplicaDir(string, string) {}

func rootsAlone(string) bool { return false }

func rootsOnlyName(os.FileInfo) bool { return false }

// statOwner is -1: no uid to keep.
func statOwner(os.FileInfo) int { return -1 }

func holdsLock(string) bool { return false }
