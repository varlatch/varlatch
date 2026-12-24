// SPDX-License-Identifier: AGPL-3.0-or-later

package daemon

import (
	"bytes"
	"context"
	"crypto/subtle"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/varlatch/varlatch/go/lib/backup"
	"github.com/varlatch/varlatch/go/lib/envelope"
	"github.com/varlatch/varlatch/go/lib/keyenv"
	"github.com/varlatch/varlatch/go/lib/keyprotect"
	"github.com/varlatch/varlatch/go/server/config"
	"github.com/varlatch/varlatch/go/server/custody"
	"github.com/varlatch/varlatch/go/server/kek"
	"github.com/varlatch/varlatch/go/server/maintenance"
)

const kekProtectUsage = "Usage: varlatchd admin kek protect --tpm [--host-key] [--tpm2-pcrs <list>] | --host-key"

const hostKeyWarning = "The host key that opens them is on the same disk: a copy of the whole disk still opens both."

// kekProtectArgs is the protection `admin kek protect` asks for, or why its
// arguments are wrong. The mode is always named: a missing TPM never selects
// the weaker host key.
func kekProtectArgs(args []string) (p keyprotect.Policy, msg string) {
	var tpm, host bool
	for i := 0; i < len(args); i++ {
		switch args[i] {
		case "--tpm":
			tpm = true
		case "--host-key":
			host = true
		case "--tpm2-pcrs":
			if i+1 >= len(args) || args[i+1] == "" {
				return p, "kek protect: --tpm2-pcrs needs a list such as 7 or 7+11\n" + kekProtectUsage
			}
			i++
			p.PCRs = args[i]
		default:
			return p, "kek protect: unknown argument " + args[i] + "\n" + kekProtectUsage
		}
	}
	switch {
	case tpm && host:
		p.WithKey = "host+tpm2"
	case tpm:
		p.WithKey = "tpm2"
	case host:
		p.WithKey = "host"
	default:
		return p, kekProtectUsage
	}
	if err := p.Validate(); err != nil {
		return p, "kek protect: " + err.Error()
	}
	return p, ""
}

// protectedKeys are the credentials a protected installation has: the name
// sealed into each, which is also its plain file's.
var protectedKeys = []string{"root-kek", "backup-key"}

// protection is one conversion of the installation's key files to encrypted
// credentials (ADR-0066 Decision 3), under the key directory's lock. In
// order: the credentials are written beside the plain files, the drop-in that
// has the unit load them (from then on the installation is protected),
// varlatchd restarts on them, and only then the plain files go. A new run
// completes whatever an interrupted one left: until the drop-in is there the
// plain files are the installation's keys and the credentials are only
// copies; after it, a plain file goes once its credential opens to the same
// key.
type protection struct {
	cfg    *config.Config
	h      *rotationHost
	policy keyprotect.Policy
	dir    *keyDir
	dropIn string
	keys   []*protectedKey
}

type protectedKey struct {
	name  string
	plain keyFileRead
	// line is the key: the plain file's, else what the credential holds.
	line []byte
	// sealed is the credential to write, nil to keep the one there.
	sealed []byte
}

func (h *rotationHost) protectionDropIn() string {
	return filepath.Join(filepath.Dir(h.dropInPath), filepath.Base(keyprotect.DropInPath))
}

func (h *rotationHost) step(name string) error {
	if h.protectStep != nil {
		return h.protectStep(name)
	}
	return nil
}

// runKekProtect is `varlatchd admin kek protect`: on a systemd host only.
func runKekProtect(cfg *config.Config, configPath string, args []string, stdout, stderr io.Writer) int {
	fail := func(err error) int {
		fmt.Fprintf(stderr, "varlatchd admin kek protect: %v\n", err)
		return ExitFailure
	}
	policy, msg := kekProtectArgs(args)
	if msg != "" {
		fmt.Fprintln(stderr, msg)
		return 64
	}
	h := kekRotateHost()
	if keyenv.InImage() || !h.hasUnit() {
		return fail(errors.New("needs varlatchd's systemd unit: the encrypted keys are systemd credentials, which a container does not have; nothing was changed"))
	}
	if uid, _ := currentOwner(); uid != credentialOwner {
		return fail(errors.New("run it as root; nothing was changed"))
	}
	if maintenance.Open(cfg.DataDir, nil).Isolated() {
		return fail(errors.New(MaintenanceRefusal))
	}
	if err := guardSecretsHook(); err != nil {
		return fail(fmt.Errorf("cannot keep keys out of core dumps: %w", err))
	}
	dir, err := openKeyDir(filepath.Dir(cfg.RootKEKFile), h.fileTrace)
	if err != nil {
		return fail(err)
	}
	defer dir.close()
	if err := dir.lock(); err != nil {
		return fail(err)
	}
	if err := layoutChanged(cfg, h); err != nil {
		return fail(err)
	}
	p := &protection{cfg: cfg, h: h, policy: policy, dir: dir, dropIn: h.protectionDropIn()}
	defer p.clear()
	if lost, err := p.lostDropIn(); err != nil {
		return fail(fmt.Errorf("%w; nothing was changed", err))
	} else if lost {
		if err := p.restoreDropIn(stdout); err != nil {
			return fail(err)
		}
		return ExitOK
	}
	if err := p.checkInstallation(); err != nil {
		return fail(fmt.Errorf("%w; nothing was changed", err))
	}
	if err := p.read(); err != nil {
		return fail(fmt.Errorf("%w; nothing was changed", err))
	}
	if !p.plainLeft() {
		// An earlier run may have ended before systemd read the drop-in.
		if err := p.reload(); err != nil {
			return fail(err)
		}
		fmt.Fprintf(stdout, "Both keys are already encrypted (%s) and no plain copy is left in %s: nothing to do.\n", cfg.KeyProtection.WithKey, dir.path)
		return ExitOK
	}
	// The plain files go only after varlatchd has started on the credentials,
	// so it has to start on the plain ones: one that does not would look like
	// a failed conversion.
	if cfg.KeyProtection == nil && !(h.isActive() && waitReady(cfg, configPath, 30*time.Second)) {
		return fail(fmt.Errorf("%s is not running, or not ready: start it first (`systemctl start %s`; `journalctl -u varlatchd` says what is wrong), so that this command can check that it also starts with the encrypted keys; nothing was changed", h.unitName, h.unitName))
	}
	if err := p.write(); err != nil {
		return fail(fmt.Errorf("%w. The plain key files were kept: run this command again to continue", err))
	}
	fmt.Fprintf(stdout, "Restarting %s with the encrypted keys...\n", h.unitName)
	if err := h.restartAndWait(cfg, configPath, 30*time.Second); err != nil {
		return fail(p.rollBack(configPath, err))
	}
	if err := p.removePlain(); err != nil {
		return fail(fmt.Errorf("%w. varlatchd uses the encrypted keys: run this command again to finish", err))
	}
	fmt.Fprintf(stdout, "Both keys are now encrypted systemd credentials (%s), and their plain files are gone from %s.\n", policy.WithKey, dir.path)
	fmt.Fprintln(stdout, "Keep your off-host copies of both keys: without them, a replaced machine or a cleared TPM means the data is lost.")
	fmt.Fprintln(stdout, "Removing a file does not reliably erase it from the disk, or from snapshots and backups made earlier. Rotate the Root KEK now, so the new key was never there in plain text: `varlatchd admin kek rotate begin`.")
	if policy.WithKey == "host" {
		fmt.Fprintln(stdout, hostKeyWarning)
	}
	return ExitOK
}

func (p *protection) clear() {
	for _, k := range p.keys {
		k.plain.clear()
		clear(k.line)
	}
}

func (p *protection) plainLeft() bool {
	for _, k := range p.keys {
		if k.plain.present {
			return true
		}
	}
	return false
}

// checkInstallation refuses while a rotation is open (its files and drop-in
// are begin's, for the layout it started on), and without a recorded
// off-host copy of both keys: a credential opens on this machine alone.
func (p *protection) checkInstallation() error {
	conn, err := openForKeyCheck(p.cfg)
	if err == nil && conn == nil {
		err = errors.New("installation is not initialized")
	}
	if err != nil {
		return err
	}
	defer conn.Close()
	st, err := kek.ReadStatus(context.Background(), conn, p.dir.full("root-kek"), p.dir.full("root-kek-next"), p.h.dropInPresent())
	if err != nil {
		return err
	}
	_, encryptedNext, err := p.dir.kind("root-kek-next.cred")
	if err != nil {
		return err
	}
	if st.InFlightVersion > 0 || st.RotationState != "idle" || st.NextPresent || st.DropInPresent || encryptedNext {
		return errors.New("a Root KEK rotation is open: finish or abort it first (`varlatchd admin kek rotate status` shows the next step), then run this command")
	}
	if p.cfg.KeyProtection == nil {
		// Plain copies that nothing would look for once the keys are encrypted.
		if left := leftoverCopies(p.cfg); len(left) > 0 {
			return fmt.Errorf("%s was left by an interrupted `rotate finish`: run `varlatchd admin kek rotate finish` first", strings.Join(left, ", "))
		}
	}
	att, err := custody.StatusOf(context.Background(), conn)
	if err != nil {
		return fmt.Errorf("cannot read the custody attestations: %w", err)
	}
	for _, key := range protectedKeys {
		if att.Attestations[key] == nil {
			return fmt.Errorf("no off-host copy of %s is recorded, and an encrypted key opens on this machine alone: store one, record it with `varlatchd admin custody attest --key %s --method <how>`, then run this command again", key, key)
		}
	}
	return nil
}

// read reads and checks every key file, and seals what has to be written, in
// memory: when it fails, nothing has changed.
func (p *protection) read() error {
	for _, name := range protectedKeys {
		k := &protectedKey{name: name}
		p.keys = append(p.keys, k)
		var err error
		if k.plain, err = p.dir.read(name); err != nil {
			return err
		}
		cred, err := p.dir.read(name + ".cred")
		if err != nil {
			return err
		}
		var opened []byte
		var openErr error
		if cred.present {
			opened, openErr = openProtected(p.dir, name+".cred", cred)
		}
		switch {
		case !k.plain.present && !cred.present:
			return fmt.Errorf("neither %s nor %s is there", p.dir.full(name), p.dir.full(name+".cred"))
		case !k.plain.present && openErr != nil:
			return openErr
		case !k.plain.present:
			k.line = bytes.Clone(opened)
		default:
			k.line = bytes.Clone(k.plain.raw)
		}
		key, err := k.parse()
		if err != nil {
			clear(opened)
			return fmt.Errorf("%s does not hold a key: %w", p.dir.full(name), err)
		}
		same := opened != nil && k.same(opened, key)
		clear(opened)
		if name == "root-kek" {
			holds, active, err := opensActiveCanary(p.cfg, key)
			if err == nil && !holds {
				err = fmt.Errorf("%s does not hold the active Root KEK version %d", p.dir.full(name), active)
				if k.plain.present && openErr == nil && cred.present {
					err = fmt.Errorf("%w (compare %s, which varlatchd loads). If it is a key you no longer need here, move it to your escrow storage, then run this command again", err, p.dir.full(name+".cred"))
				}
			}
			if err != nil {
				clear(key)
				return err
			}
		}
		clear(key)
		if k.plain.present && cred.present && openErr == nil && !same {
			return fmt.Errorf("%s and %s hold different keys: keep both, find out which one this installation uses (`varlatchd admin kek verify --file <path>` for the Root KEK), and move the other to your escrow storage", p.dir.full(name), p.dir.full(name+".cred"))
		}
		if k.plain.present && (!same || !p.samePolicy()) {
			if k.sealed, err = sealCredential(p.policy, context.Background(), name, k.line); err != nil {
				return sealError(p.policy, err)
			}
		}
	}
	if p.cfg.KeyProtection != nil && !p.samePolicy() {
		for _, k := range p.keys {
			if !k.plain.present {
				return fmt.Errorf("the keys are already encrypted with %s: run this command again with the options you gave it then; changing them is not supported", p.cfg.KeyProtection.WithKey)
			}
		}
	}
	return nil
}

func (p *protection) samePolicy() bool {
	return p.cfg.KeyProtection != nil && *p.cfg.KeyProtection == p.policy
}

// sealError adds what an operator can do about a refusal by systemd-creds.
func sealError(p keyprotect.Policy, err error) error {
	hint := ""
	switch {
	case p.WithKey != "host" && !hasTPM(context.Background()):
		hint = " (`systemd-creds has-tpm2` finds no usable TPM on this machine)"
	case p.WithKey != "host" && p.PCRs == "":
		// systemd 252 (Debian 12) cannot reopen a credential bound to no PCR.
		hint = " (some systemd versions open a TPM credential only when it is bound to a PCR: try --tpm2-pcrs 7, after reading what that means for firmware updates in docs/self-hosting/operate.md)"
	}
	return fmt.Errorf("cannot encrypt the keys: %w%s", err, hint)
}

func (k *protectedKey) parse() ([]byte, error) { return k.parseLine(k.line) }

func (k *protectedKey) parseLine(line []byte) ([]byte, error) {
	if k.name == "backup-key" {
		return backup.ParseKey(string(line))
	}
	return envelope.ParseRootKEK(string(line))
}

func (k *protectedKey) same(line, key []byte) bool {
	other, err := k.parseLine(line)
	defer clear(other)
	return err == nil && subtle.ConstantTimeCompare(other, key) == 1
}

// write puts the credentials and then the drop-in in place.
func (p *protection) write() error {
	uid, gid := currentOwner()
	for _, k := range p.keys {
		if k.sealed == nil {
			continue
		}
		staged, err := p.dir.stage(filepath.Base(kek.StagedPrefix(k.name+".cred")), k.sealed, 0o600, false, uid, gid)
		if err != nil {
			return err
		}
		if err := p.h.step("staged " + k.name); err != nil {
			return err
		}
		if err := p.dir.rename(staged, k.name+".cred"); err != nil {
			_ = p.dir.unlink(staged)
			return err
		}
		if err := p.dir.sync(); err != nil {
			return err
		}
		if err := p.h.step("wrote " + k.name); err != nil {
			return err
		}
	}
	content, err := p.policy.DropIn()
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(p.dropIn), 0o755); err != nil {
		return err
	}
	if err := writeAtomicFile(p.dropIn, content, 0o644, nil); err != nil {
		return fmt.Errorf("write %s: %w", p.dropIn, err)
	}
	// Its directory may be new too.
	if err := syncDir(filepath.Dir(filepath.Dir(p.dropIn))); err != nil {
		return err
	}
	if err := p.h.step("drop-in"); err != nil {
		return err
	}
	return p.reload()
}

// plainLeftovers is a plain key file on an installation that keeps its keys
// encrypted, "" when there is none.
func plainLeftovers(cfg *config.Config) string {
	if cfg.KeyProtection != nil {
		for _, path := range []string{cfg.RootKEKFile, cfg.BackupKeyFile} {
			if plain := strings.TrimSuffix(path, ".cred"); fileExists(plain) {
				return plain
			}
		}
	}
	return ""
}

// lostDropIn is whether the drop-in alone is missing (`systemctl revert`, or a
// copy of /etc/varlatch put back): a key is here as a credential only, so the
// unit cannot start on the plain files, and every other admin command refuses
// until it loads the credentials again.
func (p *protection) lostDropIn() (bool, error) {
	if p.cfg.KeyProtection != nil {
		return false, nil
	}
	for _, name := range protectedKeys {
		_, plain, err := p.dir.kind(name)
		if err != nil {
			return false, err
		}
		_, cred, err := p.dir.kind(name + ".cred")
		if err != nil {
			return false, err
		}
		if cred && !plain {
			return true, nil
		}
	}
	return false, nil
}

// restoreDropIn puts the drop-in back, and a rotation's with it. It removes nothing and needs no key to
// open: with the drop-in there, `rotate status` and the guide say what else is
// missing. What does open is encrypted again, so that the mode the drop-in
// records, which the next rotation uses, is true.
func (p *protection) restoreDropIn(stdout io.Writer) error {
	closed := map[string]string{}
	for _, name := range append(slices.Clone(protectedKeys), "root-kek-next") {
		cred, err := p.dir.read(name + ".cred")
		if err != nil {
			return fmt.Errorf("%w; nothing was changed", err)
		}
		if !cred.present {
			continue
		}
		line, err := openProtected(p.dir, name+".cred", cred)
		if err != nil {
			closed[name] = err.Error()
			continue
		}
		k := &protectedKey{name: name, line: line}
		p.keys = append(p.keys, k)
		if k.sealed, err = sealCredential(p.policy, context.Background(), name, line); err != nil {
			return fmt.Errorf("%w; nothing was changed", sealError(p.policy, err))
		}
	}
	// The rotation's first: once key-protection.conf is there, a rerun does
	// not come here.
	next := "root-kek-next.cred"
	if _, present, err := p.dir.kind(next); err != nil {
		return err
	} else if present && !p.h.dropInPresent() {
		if err := p.h.writeDropIn(p.dir.full(next), true); err != nil {
			return fmt.Errorf("%w. Run this command again to continue", err)
		}
	}
	if err := p.write(); err != nil {
		return fmt.Errorf("%w. Run this command again to continue", err)
	}
	fmt.Fprintf(stdout, "%s was missing, and is back: %s loads the encrypted keys (%s) again.\n", p.dropIn, p.h.unitName, p.policy.WithKey)
	for _, name := range slices.Sorted(maps.Keys(closed)) {
		fmt.Fprintf(stdout, "Warning: %s. %s\n", closed[name], protectedKeyHelp)
	}
	if p.policy.WithKey == "host" {
		fmt.Fprintln(stdout, hostKeyWarning)
	}
	fmt.Fprintf(stdout, "Next: `varlatchd admin kek rotate status` says whether a key or a rotation needs something first. Then run `systemctl restart %s`.\n", p.h.unitName)
	for _, name := range protectedKeys {
		if _, plain, err := p.dir.kind(name); err == nil && plain && closed[name] != "" {
			fmt.Fprintf(stdout, "%s is still there as a plain file: keep it until that key opens again.\n", p.dir.full(name))
		} else if err == nil && plain {
			fmt.Fprintf(stdout, "%s is still there as a plain file: once %s runs, run this command again to remove it.\n", p.dir.full(name), p.h.unitName)
		}
	}
	return nil
}

func (p *protection) reload() error {
	if out, err := p.h.systemctl("daemon-reload"); err != nil {
		return fmt.Errorf("systemctl daemon-reload: %v (%s)", err, strings.TrimSpace(string(out)))
	}
	return nil
}

// rollBack puts varlatchd back on the plain files after it did not become
// ready on the credentials, when both are still there.
func (p *protection) rollBack(configPath string, cause error) error {
	for _, k := range p.keys {
		if !k.plain.present {
			return fmt.Errorf("%w. The plain key files that are left were kept", cause)
		}
	}
	cause = fmt.Errorf("varlatchd did not start with the encrypted keys: %w", cause)
	if err := os.Remove(p.dropIn); err != nil {
		return fmt.Errorf("%w. Going back to the plain files failed too: %v", cause, err)
	}
	if err := errors.Join(syncDir(filepath.Dir(p.dropIn)), p.reload(), p.h.restartAndWait(p.cfg, configPath, 30*time.Second)); err != nil {
		return fmt.Errorf("%w. The unit uses the plain files again, but varlatchd is not ready with them either: %v", cause, err)
	}
	for _, k := range p.keys {
		if err := p.dir.unlink(k.name + ".cred"); err != nil {
			return fmt.Errorf("%w. varlatchd runs on the plain files again: %v", cause, err)
		}
	}
	return fmt.Errorf("%w. It runs on the plain files again, and the encrypted copies were removed", errors.Join(cause, p.dir.sync()))
}

// removePlain removes each plain file that still holds the bytes read at the
// start, once its credential, read again now, opens to the same key. Staged
// credentials of an interrupted run go too.
func (p *protection) removePlain() error {
	for _, k := range p.keys {
		if !k.plain.present {
			continue
		}
		if err := p.removeOne(k); err != nil {
			return err
		}
		if err := p.h.step("removed " + k.name); err != nil {
			return err
		}
	}
	// This run opened both credentials: a staged copy is not the only one.
	for _, k := range p.keys {
		staged, err := p.dir.names(kek.StagedPrefix(k.name + ".cred"))
		if err != nil {
			return err
		}
		for _, name := range staged {
			if err := p.dir.unlink(name); err != nil {
				return err
			}
		}
	}
	return p.dir.sync()
}

func (p *protection) removeOne(k *protectedKey) error {
	cred, err := p.dir.read(k.name + ".cred")
	if err != nil {
		return err
	}
	line, err := openProtected(p.dir, k.name+".cred", cred)
	if err != nil {
		return err
	}
	defer clear(line)
	key, err := k.parse()
	if err != nil {
		return err
	}
	defer clear(key)
	if !k.same(line, key) {
		return fmt.Errorf("%s changed while this command ran: %s was kept", p.dir.full(k.name+".cred"), p.dir.full(k.name))
	}
	now, err := p.dir.read(k.name)
	if err != nil {
		return err
	}
	defer now.clear()
	if !now.present || !bytes.Equal(now.raw, k.plain.raw) || now.id == cred.id {
		return fmt.Errorf("%s changed while this command ran: it was kept", p.dir.full(k.name))
	}
	if err := p.dir.unlink(k.name); err != nil {
		return err
	}
	return p.dir.sync()
}
