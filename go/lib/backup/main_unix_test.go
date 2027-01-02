// SPDX-License-Identifier: Apache-2.0

//go:build unix

package backup

import (
	"os"
	"path/filepath"
	"testing"
)

// TestMain resolves the temporary directory, which TrustedDir refuses as a
// symbolic link (macOS: /var is one).
func TestMain(m *testing.M) {
	if dir, err := filepath.EvalSymlinks(os.TempDir()); err == nil {
		os.Setenv("TMPDIR", dir)
	}
	os.Exit(m.Run())
}
