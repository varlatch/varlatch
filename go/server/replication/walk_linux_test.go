// SPDX-License-Identifier: AGPL-3.0-or-later

package replication

import (
	"os"
	"path/filepath"
	"testing"
)

// A managed container's sandbox lets varlatchd pass through the
// directories above its volumes but not read them: the credential is read
// all the same.
func TestReadRootFileThroughADirectoryItCannotList(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root lists any directory")
	}
	prev := TrustedUID
	TrustedUID = os.Geteuid
	t.Cleanup(func() { TrustedUID = prev })
	above := t.TempDir()
	path := filepath.Join(above, "cloud", "c.json")
	if err := os.Mkdir(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(above, 0o100); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Chmod(above, 0o700) })
	if raw, _, err := readRootFile(path, 10); err != nil || string(raw) != "x" {
		t.Fatalf("%q %v", raw, err)
	}
}
