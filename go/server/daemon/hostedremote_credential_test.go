// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build linux

package daemon

import (
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/varlatch/varlatch/go/lib/backup/hosted"
	"github.com/varlatch/varlatch/go/lib/preread"
	"github.com/varlatch/varlatch/go/server/config"
)

// A root-only credential file is opened before the command becomes the
// data directory's owner (keepForOwner), and read from what was kept
// after: here the file is unreadable by the time it is read, as it would
// be for varlatchd's user.
func TestReadCredentialFileKeptBeforeTheOwner(t *testing.T) {
	dir := t.TempDir()
	in := newInstall(t, bekConf(t, dir))
	cfg, err := config.Load(in.conf)
	if err != nil {
		t.Fatal(err)
	}
	path, tok := tokenFile(t, dir)
	t.Cleanup(preread.Forget)
	keepForOwner(cfg, filepath.Dir(in.conf), "backup", []string{"run", "--json", "--verify-remote", "--download-token-file", path})
	if err := os.Chmod(path, 0); err != nil {
		t.Fatal(err)
	}
	if f, err := os.Open(path); err == nil {
		f.Close()
		t.Skip("the test's user reads a mode 0 file (root)")
	}
	raw, err := hosted.ReadSecretFile(path)
	if err != nil || strings.TrimSpace(string(raw)) != tok {
		t.Fatalf("the kept file: %v", err)
	}
	// "-" is standard input: nothing is kept for it.
	preread.Forget()
	keepForOwner(cfg, filepath.Dir(in.conf), "backup", []string{"run", "--json", "--verify-remote", "--download-token-file", "-"})
	if _, _, ok := preread.Kept("-"); ok {
		t.Fatal("standard input was kept as a file")
	}
}

// "-" reads the credential from standard input, checked as a file's is.
func TestReadCredentialFromStandardInput(t *testing.T) {
	dir := t.TempDir()
	in := newInstall(t, bekConf(t, dir))
	old := adminStdin
	t.Cleanup(func() { adminStdin = old })
	secret := "vlbt_" + strings.Repeat("q", 43)
	adminStdin = func() io.Reader { return strings.NewReader(secret + "\n") }
	code, _, errOut := runAdmin(t, "backup", "run", "--json", "--verify-remote", "--download-token-file", "-", "--config", in.conf)
	if code != ExitFailure || !strings.Contains(errOut, "no hosted backup destination is selected") || strings.Contains(errOut, secret) {
		t.Fatalf("%d %q", code, errOut)
	}
	adminStdin = func() io.Reader { return strings.NewReader("vlbd_" + strings.Repeat("x", 43)) }
	code, _, errOut = runAdmin(t, "backup", "run", "--json", "--verify-remote", "--download-token-file", "-", "--config", in.conf)
	if code != ExitConfig || !strings.Contains(errOut, "does not hold a Download Token") {
		t.Fatalf("%d %q", code, errOut)
	}
	adminStdin = func() io.Reader { return strings.NewReader(strings.Repeat("v", hosted.MaxReadCredentialBytes+1)) }
	code, _, errOut = runAdmin(t, "backup", "run", "--json", "--verify-remote", "--download-token-file", "-", "--config", in.conf)
	if code != ExitFailure || !strings.Contains(errOut, "larger than") {
		t.Fatalf("%d %q", code, errOut)
	}
}
