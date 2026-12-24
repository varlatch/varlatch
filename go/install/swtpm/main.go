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
	"errors"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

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
	check(os.WriteFile("/etc/varlatch/varlatchd.conf", []byte("public_url = http://localhost:8686\n"), 0o600))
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
	rotation()
	conversion()
	checkUnavailable()
	freshSetup()
	newHardware()
	webUpgradeHelper()
	plainAgain()
	fmt.Println("SWTPM PASS")
}

func admin(args ...string) {
	fmt.Println("SWTPM admin", strings.Join(args, " "))
	cmd := exec.Command("/usr/local/bin/varlatchd", append([]string{"admin"}, args...)...)
	cmd.Stderr = os.Stderr
	check(cmd.Run()) // discard stdout, including the bootstrap credential
}

func hostCommands() {
	check(os.Mkdir("/var/lib/varlatch", 0o700))
	check(os.Chown("/var/lib/varlatch", 65534, 65534))
	admin("bootstrap", "--cli-credential")
	admin("kek", "verify")
	admin("kek", "rotate", "status")
	admin("schema", "status")
	admin("schema", "upgrade")
	// As `varlatch move` checks a configuration before it takes its place.
	staged, err := os.ReadFile("/etc/varlatch/varlatchd.conf")
	check(err)
	check(os.WriteFile("/etc/varlatch/.varlatchd.conf.move-check", staged, 0o600))
	admin("config", "check", "--config", "/etc/varlatch/.varlatchd.conf.move-check")
	check(os.Remove("/etc/varlatch/.varlatchd.conf.move-check"))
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

func systemctl(args ...string) { run("systemctl", args...) }

func run(name string, args ...string) {
	out, err := exec.Command(name, args...).CombinedOutput()
	if err != nil {
		check(fmt.Errorf("%s %s: %w: %s", name, strings.Join(args, " "), err, out))
	}
}

// A whole rotation with varlatchd running on the credentials systemd gives
// it, a lost next key put back as docs/operations/key-rotation.md says, and
// an aborted rotation. No key file ever holds a plain key.
func rotation() {
	const next = "/etc/varlatch/root-kek-next.cred"
	service, _, _ := strings.Cut(unit, "ExecStart=")
	service = strings.Replace(service, "Type=oneshot", "Type=exec", 1) +
		"ExecStart=/usr/local/bin/varlatchd serve --config /etc/varlatch/varlatchd.conf\n"
	check(os.WriteFile("/etc/systemd/system/varlatchd.service", []byte(service), 0o644))
	check(os.Chmod("/etc/varlatch", 0o755))
	check(os.Chmod("/etc/varlatch/varlatchd.conf", 0o644))
	systemctl("daemon-reload")
	systemctl("start", "varlatchd")
	defer systemctl("stop", "varlatchd")

	admin("kek", "rotate", "begin", "--out", "/run/escrow-v2")
	escrow, err := os.ReadFile("/run/escrow-v2")
	check(err)
	noPlainKey(escrow)
	admin("kek", "rotate", "run")
	admin("backup", "run")

	check(os.WriteFile(next, []byte("unavailable"), 0o600))
	refused("holds the active Root KEK version 2", "kek", "rotate", "finish", "--confirm-no-offhost-backup")
	admin("kek", "verify", "--file", "/run/escrow-v2")
	putBack("root-kek-next", "/run/escrow-v2")
	admin("kek", "rotate", "finish", "--confirm-no-offhost-backup")
	finished(escrow)
	admin("kek", "rotate", "begin", "--out", "/run/escrow-v3")
	check(os.WriteFile("/etc/varlatch/root-kek.cred", []byte("unavailable"), 0o600))
	refused("Put version 2 back", "kek", "rotate", "abort")
	putBack("root-kek", "/run/escrow-v2")
	admin("kek", "rotate", "abort")
	finished(escrow)
}

// putBack is the documented way to put a key back from escrow.
func putBack(name, key string) {
	path := "/etc/varlatch/" + name + ".cred"
	out, err := exec.Command("systemd-creds", "--name="+name, "--with-key=tpm2", "--tpm2-pcrs=",
		"encrypt", key, path+".restore").CombinedOutput()
	if err != nil {
		check(fmt.Errorf("systemd-creds encrypt: %w: %s", err, out))
	}
	check(os.Chmod(path+".restore", 0o600))
	check(os.Rename(path+".restore", path))
}

func refused(want string, args ...string) {
	out, err := exec.Command("/usr/local/bin/varlatchd", append([]string{"admin"}, args...)...).CombinedOutput()
	if err == nil || !bytes.Contains(out, []byte(want)) {
		check(fmt.Errorf("%s: want a refusal with %q", strings.Join(args, " "), want))
	}
}

func noPlainKey(key []byte) {
	entries, err := os.ReadDir("/etc/varlatch")
	check(err)
	for _, e := range entries {
		raw, err := os.ReadFile("/etc/varlatch/" + e.Name())
		check(err)
		if bytes.Contains(raw, bytes.TrimSpace(key)) {
			check(fmt.Errorf("%s holds a plain key", e.Name()))
		}
	}
}

// finished checks that key alone is installed and that varlatchd runs on it.
func finished(key []byte) {
	noPlainKey(key)
	sealed, err := os.ReadFile("/etc/varlatch/root-kek.cred")
	check(err)
	opened, err := keyprotect.Decrypt(context.Background(), "root-kek", sealed)
	check(err)
	if !bytes.Equal(opened, key) {
		check(fmt.Errorf("root-kek.cred does not hold the expected key"))
	}
	for _, gone := range []string{"/etc/varlatch/root-kek-next.cred", "/etc/systemd/system/varlatchd.service.d/rotation.conf"} {
		if _, err := os.Lstat(gone); !os.IsNotExist(err) {
			check(fmt.Errorf("%s is still there", gone))
		}
	}
	systemctl("is-active", "varlatchd")
	admin("kek", "verify")
}

// An installation as `varlatch setup` leaves it, with plain key files and the
// shipped unit, converted by `admin kek protect --tpm`.
func conversion() {
	keys := map[string][]byte{}
	for _, name := range []string{"root-kek", "backup-key"} {
		path := "/etc/varlatch/" + name
		sealed, err := os.ReadFile(path + ".cred")
		check(err)
		keys[name], err = keyprotect.Decrypt(context.Background(), name, sealed)
		check(err)
		check(os.WriteFile(path, keys[name], 0o600))
		check(os.Remove(path + ".cred"))
	}
	check(os.Remove(keyprotect.DropInPath))
	shipped, err := os.ReadFile("/usr/local/share/varlatchd.service")
	check(err)
	check(os.WriteFile("/etc/systemd/system/varlatchd.service", shipped, 0o644))
	run("useradd", "--system", "--user-group", "--shell", "/usr/sbin/nologin", "varlatch")
	run("chown", "-R", "varlatch:varlatch", "/var/lib/varlatch")
	run("chown", "root:varlatch", "/etc/varlatch/varlatchd.conf")
	systemctl("daemon-reload")
	systemctl("start", "varlatchd")

	refused("no off-host copy of backup-key is recorded", "kek", "protect", "--tpm")
	admin("custody", "attest", "--key", "backup-key", "--method", "copy")
	admin("kek", "protect", "--tpm")
	for name, key := range keys {
		noPlainKey(key)
		if _, err := os.Lstat("/etc/varlatch/" + name); !os.IsNotExist(err) {
			check(fmt.Errorf("the plain %s is still there", name))
		}
	}
	finished(keys["root-kek"])
	admin("kek", "protect", "--tpm") // nothing left to do
	systemctl("revert", "varlatchd") // takes the drop-in away
	if _, err := os.Lstat(keyprotect.DropInPath); !os.IsNotExist(err) {
		check(fmt.Errorf("the drop-in is still there"))
	}
	refused("admin kek protect", "kek", "verify")
	admin("kek", "protect", "--tpm")
	systemctl("restart", "varlatchd")
	finished(keys["root-kek"])
	systemctl("stop", "varlatchd")
}

// `varlatch setup` on a host without an installation, its keys encrypted from
// the start; then the same host as a replacement machine, whose TPM opens
// nothing of the old one, restored from an archive and the escrowed keys.
func freshSetup() {
	wipe := func() {
		run("systemctl", "stop", "varlatchd")
		for _, dir := range []string{"/etc/varlatch", "/var/lib/varlatch", filepath.Dir(keyprotect.DropInPath)} {
			check(os.RemoveAll(dir))
		}
		systemctl("daemon-reload")
	}
	setup := func(args ...string) {
		fmt.Println("SWTPM setup", strings.Join(args, " "))
		out, err := exec.Command("/usr/local/bin/varlatch", append([]string{"setup", "--ingress", "localhost", "--backups", "host",
			"--key-protection", "tpm2", "--admin-link-out", "/run/link", "--admin-wait", "0s", "--accept-slow-disk"}, args...)...).CombinedOutput()
		// 75: it waits for the first administrator's passkey, after the start.
		if exit := new(exec.ExitError); !errors.As(err, &exit) || exit.ExitCode() != 75 {
			check(fmt.Errorf("setup: %v: %s", err, out))
		}
	}
	installed := func() map[string][]byte {
		keys := map[string][]byte{}
		for _, name := range []string{"root-kek", "backup-key"} {
			sealed, err := os.ReadFile("/etc/varlatch/" + name + ".cred")
			check(err)
			keys[name], err = keyprotect.Decrypt(context.Background(), name, sealed)
			check(err)
			noPlainKey(keys[name])
		}
		systemctl("is-active", "varlatchd")
		admin("kek", "verify")
		return keys
	}

	wipe()
	setup("--root-kek-out", "/run/written-later", "--backup-key-out", "/run/written-later-too")
	keys := installed()
	for name, key := range keys { // the operator's copies
		check(os.WriteFile("/run/copy-"+name, key, 0o600))
	}
	admin("backup", "run")
	archives, err := filepath.Glob("/var/lib/varlatch/backups/*.vltbak")
	check(err)
	if len(archives) != 1 {
		check(fmt.Errorf("expected one backup, got %d", len(archives)))
	}
	run("cp", archives[0], "/run/archive.vltbak")
	wipe()
	setup("--restore", "/run/archive.vltbak", "--root-kek-file", "/run/copy-root-kek", "--backup-key-file", "/run/copy-backup-key")
	for name, key := range installed() {
		if !bytes.Equal(key, keys[name]) {
			check(fmt.Errorf("%s.cred is not the operator's key", name))
		}
	}
}

// The restored installation after its TPM was cleared, which is what a new
// mainboard looks like: neither key opens, and both come back from the
// operator's copies.
func newHardware() {
	replace := func() {
		systemctl("stop", "varlatchd")
		run("tpm2_clear", "-T", "device:/dev/tpmrm0", "-c", "lockout")
		for _, name := range []string{"root-kek", "backup-key"} {
			sealed, err := os.ReadFile("/etc/varlatch/" + name + ".cred")
			check(err)
			if _, err := keyprotect.Decrypt(context.Background(), name, sealed); err == nil {
				check(fmt.Errorf("%s.cred still opens after the TPM was cleared", name))
			}
		}
		if exec.Command("systemctl", "start", "varlatchd").Run() == nil {
			check(errors.New("varlatchd started without its keys"))
		}
	}

	// On a machine without a TPM: plain files.
	replace()
	run("sh", "-ec", `cd /etc/varlatch; mkdir -m 700 old-keys; mv *.cred old-keys/`)
	for _, name := range []string{"root-kek", "backup-key"} {
		run("install", "-m", "600", "-o", "root", "-g", "root", "/run/copy-"+name, "/etc/varlatch/"+name)
	}
	check(os.Remove(keyprotect.DropInPath))
	systemctl("daemon-reload")
	restartReady()
	admin("kek", "verify")
	for _, name := range []string{"root-kek", "backup-key"} {
		admin("custody", "attest", "--key", name, "--method", "copy")
	}
	admin("kek", "protect", "--tpm")

	replace()
	admin("kek", "verify", "--file", "/run/copy-root-kek")
	putBack("root-kek", "/run/copy-root-kek")
	putBack("backup-key", "/run/copy-backup-key")
	restartReady()
	admin("kek", "verify")
	admin("backup", "restore", "--check", "--opens", "--in", "/run/archive.vltbak")
}

// The web upgrade's helper opens the encrypted keys inside its units' sandbox:
// a device policy there would take the TPM away from it.
func webUpgradeHelper() {
	run("/usr/local/bin/varlatch", "upgrade", "--enable-web")
	for _, name := range []string{"varlatch-upgrade.service", "varlatch-upgrade-recover.service"} {
		installed, err := os.ReadFile("/etc/systemd/system/" + name)
		check(err)
		before, _, ok := strings.Cut(string(installed), "ExecStart=")
		if !ok {
			check(fmt.Errorf("%s has no ExecStart=", name))
		}
		fmt.Println("SWTPM kek verify in", name)
		before = strings.ReplaceAll(before, "ConditionPathExists=", "#")
		check(os.WriteFile("/etc/systemd/system/sandbox-test.service", []byte(before+"ExecStart=/usr/local/bin/varlatchd admin kek verify\n"), 0o644))
		systemctl("daemon-reload")
		if exec.Command("systemctl", "start", "sandbox-test").Run() != nil {
			log, _ := exec.Command("journalctl", "-u", "sandbox-test", "-n", "8", "--no-pager", "-o", "cat").CombinedOutput()
			check(fmt.Errorf("the keys do not open in %s's sandbox: %s", name, log))
		}
	}
	run("/usr/local/bin/varlatch", "upgrade", "--disable-web")
}

// "Going back to plain key files" in docs/self-hosting/operate.md.
func plainAgain() {
	const decrypt, remove = `umask 077; cd /etc/varlatch
  for file in root-kek backup-key root-kek-next.cred; do
    if [ -e $file ]; then echo "stop: /etc/varlatch/$file is there" >&2; exit 1; fi
  done
  for key in root-kek backup-key; do
    systemd-creds --name=$key decrypt $key.cred $key || { rm -f root-kek backup-key; exit 1; }
  done
  sync; echo "Both keys are decrypted."`, `cd /etc/varlatch
  for key in root-kek backup-key; do
    systemd-creds --name=$key decrypt $key.cred - | cmp - $key
  done
  rm root-kek.cred backup-key.cred; echo "The encrypted files are gone."`
	const old = "/etc/varlatch/backup-key"
	refuses := func(script string) {
		if out, err := exec.Command("sh", "-ec", script).CombinedOutput(); err == nil {
			check(fmt.Errorf("went on with another plain backup key: %s", out))
		}
	}
	check(os.WriteFile(old, key(), 0o600))
	refuses(decrypt)
	if _, err := os.Lstat("/etc/varlatch/root-kek"); !os.IsNotExist(err) {
		check(errors.New("a refused run left a plain Root KEK"))
	}
	check(os.Remove(old))
	run("sh", "-ec", decrypt)
	check(os.Remove(keyprotect.DropInPath))
	systemctl("daemon-reload")
	restartReady()
	good, err := os.ReadFile(old)
	check(err)
	check(os.WriteFile(old, key(), 0o600))
	refuses(remove)
	check(os.WriteFile(old, good, 0o600))
	run("sh", "-ec", remove)
	for _, name := range []string{"root-kek", "backup-key"} {
		if _, err := os.Lstat("/etc/varlatch/" + name + ".cred"); !os.IsNotExist(err) {
			check(fmt.Errorf("%s.cred is still there", name))
		}
		info, err := os.Stat("/etc/varlatch/" + name)
		check(err)
		if info.Mode().Perm() != 0o600 {
			check(fmt.Errorf("%s has mode %o", name, info.Mode().Perm()))
		}
	}
	admin("kek", "verify")
	admin("backup", "restore", "--check", "--opens", "--in", "/run/archive.vltbak")
}

// restartReady starts varlatchd, also after failed starts, and waits until it
// answers.
func restartReady() {
	systemctl("reset-failed", "varlatchd")
	systemctl("restart", "varlatchd")
	deadline := time.Now().Add(time.Minute)
	for {
		res, err := http.Get("http://127.0.0.1:8686/readyz")
		if err == nil {
			res.Body.Close()
			if res.StatusCode == http.StatusOK {
				return
			}
			err = errors.New(res.Status)
		}
		if time.Now().After(deadline) {
			check(fmt.Errorf("varlatchd is not ready: %w", err))
		}
		time.Sleep(time.Second)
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
