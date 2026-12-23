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
		{WithKey: "tpm2"}, {WithKey: "host+tpm2", PCRs: "7"}, {WithKey: "host"},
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
	fmt.Println("SWTPM PASS")
}
