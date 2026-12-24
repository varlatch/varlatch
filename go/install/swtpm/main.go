// SPDX-License-Identifier: Apache-2.0

//go:build linux

// The probe runs only in the throwaway guest created by boot.sh.
package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"github.com/varlatch/varlatch/go/lib/keyprotect"
)

// Match the stock unit's credentials. Neither plaintext source exists.
// The service must receive the original bytes through the encrypted
// overrides, even though its user cannot open the source files.
const unit = `[Service]
Type=oneshot
User=nobody
PrivateDevices=yes
LoadCredential=root-kek:/etc/varlatch/root-kek
LoadCredential=backup-key:/etc/varlatch/backup-key
ExecStart=/bin/sh -ec 'cd "$$CREDENTIALS_DIRECTORY"; exec sha256sum --status -c /run/expected'
`

func check(err error) {
	if err != nil {
		fmt.Println("SWTPM FAIL:", err)
		os.Exit(1)
	}
}

func key() []byte {
	var raw [32]byte
	rand.Read(raw[:])
	return append(hex.AppendEncode(nil, raw[:]), '\n')
}

func main() {
	product, err := os.ReadFile("/sys/class/dmi/id/product_name")
	if err != nil || strings.TrimSpace(string(product)) != "Varlatch swtpm test" || os.Geteuid() != 0 {
		check(fmt.Errorf("requires the disposable software TPM VM"))
	}
	ctx := context.Background()
	if !keyprotect.HasTPM(ctx) {
		check(fmt.Errorf("systemd-creds has-tpm2 did not report full support"))
	}
	check(os.Mkdir("/etc/varlatch", 0o700))
	check(os.Mkdir(filepath.Dir(keyprotect.DropInPath), 0o755))
	check(os.WriteFile("/etc/systemd/system/varlatchd.service", []byte(unit), 0o644))
	for _, p := range []keyprotect.Policy{
		{WithKey: "host"}, {WithKey: "host+tpm2", PCRs: "7"}, {WithKey: "tpm2"},
	} {
		fmt.Println("SWTPM checking", p.WithKey)
		dropIn, err := p.DropIn()
		check(err)
		check(os.WriteFile(keyprotect.DropInPath, dropIn, 0o644))
		var expected bytes.Buffer
		for _, name := range []string{"root-kek", "backup-key"} {
			raw := key()
			sealed, err := p.Encrypt(ctx, name, raw)
			check(err)
			check(os.WriteFile("/etc/varlatch/"+name+".cred", sealed, 0o600))
			fmt.Fprintf(&expected, "%x  %s\n", sha256.Sum256(raw), name)
		}
		check(os.WriteFile("/run/expected", expected.Bytes(), 0o644))
		check(exec.Command("systemctl", "daemon-reload").Run())
		check(exec.Command("systemctl", "start", "varlatchd").Run())
	}
	next, err := (keyprotect.Policy{WithKey: "tpm2"}).Encrypt(ctx, "root-kek-next", key())
	check(err)
	if _, err := keyprotect.Decrypt(ctx, "root-kek", next); err == nil {
		check(fmt.Errorf("accepted a next key as the active key"))
	}
	hostCommands()
	checkUnavailable()
	fmt.Println("SWTPM PASS")
}

func admin(args ...string) {
	fmt.Println("SWTPM admin", strings.Join(args, " "))
	cmd := exec.Command("/usr/local/bin/varlatchd", append([]string{"admin"}, args...)...)
	cmd.Stderr = os.Stderr
	check(cmd.Run()) // discard stdout, including the bootstrap credential
}

func hostCommands() {
	check(os.WriteFile("/etc/varlatch/varlatchd.conf", []byte("public_url = http://localhost:8686\n"), 0o600))
	check(os.Mkdir("/var/lib/varlatch", 0o700))
	check(os.Chown("/var/lib/varlatch", 65534, 65534))
	admin("bootstrap", "--cli-credential")
	admin("kek", "verify")
	admin("kek", "rotate", "status")
	admin("schema", "status")
	admin("schema", "upgrade")
	admin("backup", "run")
	archives, err := filepath.Glob("/var/lib/varlatch/backups/*.vltbak")
	check(err)
	if len(archives) != 1 {
		check(fmt.Errorf("expected one backup, got %d", len(archives)))
	}
	admin("backup", "restore", "--check", "--opens", "--in", archives[0])
	// Offline checks unrelated to key files can fail on this minimal host.
	out, _ := exec.Command("/usr/local/bin/varlatchd", "admin", "doctor").Output()
	if !bytes.Contains(out, []byte("PASS    files.keys")) || bytes.Count(out, []byte("encrypted systemd credential (tpm2)")) != 2 || !bytes.Contains(out, []byte("off-host escrow")) {
		check(fmt.Errorf("doctor did not identify both encrypted keys"))
	}
}

// Simulate an unusable credential with a valid plaintext leftover. The
// configured credential must still be authoritative. The escrow path is
// independent, and doctor can still diagnose files without a working TPM.
func checkUnavailable() {
	const path = "/etc/varlatch/root-kek.cred"
	sealed, err := os.ReadFile(path)
	check(err)
	raw, err := keyprotect.Decrypt(context.Background(), "root-kek", sealed)
	check(err)
	defer clear(raw)
	check(os.WriteFile("/run/escrow", raw, 0o600))
	check(os.Symlink("/run/escrow", "/etc/varlatch/root-kek"))
	check(os.WriteFile(path, []byte("unavailable"), 0o600))
	for _, args := range [][]string{{"kek", "verify"}, {"schema", "upgrade"}} {
		cmd := exec.Command("/usr/local/bin/varlatchd", append([]string{"admin"}, args...)...)
		out, err := cmd.CombinedOutput()
		if err == nil || !bytes.Contains(out, []byte("cannot open "+path)) || bytes.Contains(out, bytes.TrimSpace(raw)) {
			check(fmt.Errorf("expected safe refusal of %s", args[0]))
		}
	}
	admin("kek", "verify", "--file", "/run/escrow")
	out, _ := exec.Command("/usr/local/bin/varlatchd", "admin", "doctor").Output()
	if !bytes.Contains(out, []byte("leftover plaintext")) {
		check(fmt.Errorf("doctor missed leftover plaintext"))
	}
}
