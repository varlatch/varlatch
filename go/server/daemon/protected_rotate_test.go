// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build linux

package daemon

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/varlatch/varlatch/go/lib/keyprotect"
	"github.com/varlatch/varlatch/go/server/config"
	"github.com/varlatch/varlatch/go/server/kek"
)

// protectedHost is an installation whose keys are encrypted credentials in
// etc, with a stand-in for systemd-creds and a systemd that, as the real one
// does, hands varlatchd the decrypted credentials its unit names when it
// starts. go/install/swtpm runs the same commands against the real ones.
type protectedHost struct {
	reloads int     // of systemd
	in      install // the running varlatchd's view: its credentials directory
	cfg     *config.Config
	etc     string
	dropIn  string
	k1, bek []byte
	daemon  *running
	hooks   rotationHost
	sealErr error
	// restartErr, when set, is asked before each restart.
	restartErr func() error
	// restarted, when set, runs after each restart.
	restarted func()
	// broken holds credentials the stand-in cannot open, as after a TPM reset.
	broken map[string]bool
}

func (h *protectedHost) seal(_ keyprotect.Policy, _ context.Context, name string, material []byte) ([]byte, error) {
	if h.sealErr != nil {
		return nil, h.sealErr
	}
	// Different bytes each time, like the real one.
	sealed := append([]byte(rand.Text()+" "+name+"\n"), material...)
	for i := bytes.IndexByte(sealed, '\n') + 1; i < len(sealed); i++ {
		sealed[i] ^= 0x5a
	}
	return sealed, nil
}

func (h *protectedHost) open(_ context.Context, name string, sealed []byte) ([]byte, error) {
	head, body, ok := bytes.Cut(sealed, []byte("\n"))
	if !ok || !strings.HasSuffix(string(head), " "+name) {
		return nil, errors.New("stand-in: not a credential of that name")
	}
	if h.broken[string(sealed)] {
		return nil, errors.New("stand-in: the TPM refused")
	}
	line := bytes.Clone(body)
	for i := range line {
		line[i] ^= 0x5a
	}
	return line, nil
}

func newProtectedHost(t *testing.T) *protectedHost {
	t.Helper()
	in := newInstall(t, "")
	start(t, in).stop(t)
	h := &protectedHost{in: in, etc: t.TempDir(), k1: readKeyHex(t, in.kekFile), broken: map[string]bool{}}
	seedTestOrgs(t, in, h.k1, 1, "org_p1", "org_p2")

	oldOpen, oldSeal, oldOwner, oldHost, oldTPM := openCredential, sealCredential, credentialOwner, kekRotateHost, hasTPM
	hasTPM = func(context.Context) bool { return h.sealErr == nil }
	openCredential, sealCredential, credentialOwner = h.open, h.seal, os.Geteuid()
	t.Cleanup(func() {
		openCredential, sealCredential, credentialOwner, kekRotateHost, hasTPM = oldOpen, oldSeal, oldOwner, oldHost, oldTPM
		h.stop(t)
	})

	h.cfg = loadConfig(t, in)
	h.cfg.KeyProtection = &keyprotect.Policy{WithKey: "tpm2"}
	h.cfg.RootKEKFile = filepath.Join(h.etc, "root-kek.cred")
	h.cfg.BackupKeyFile = filepath.Join(h.etc, "backup-key.cred")
	h.put(t, "root-kek.cred", "root-kek", h.k1)

	sys := t.TempDir()
	unit := filepath.Join(sys, "varlatchd.service")
	if err := os.WriteFile(unit, []byte("[Unit]\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	h.dropIn = filepath.Join(sys, "varlatchd.service.d", "rotation.conf")
	conf, err := h.cfg.KeyProtection.DropIn()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(h.dropIn), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(h.protectionDropIn(), conf, 0o644); err != nil {
		t.Fatal(err)
	}
	kekRotateHost = func() *rotationHost {
		host := h.hooks
		host.unitPath, host.dropInPath, host.unitName = unit, h.dropIn, "varlatchd"
		host.systemctl = func(args ...string) ([]byte, error) {
			switch args[0] {
			case "is-active":
				if h.daemon == nil {
					return nil, errors.New("inactive")
				}
			case "daemon-reload":
				h.reloads++
			case "restart":
				if h.restartErr != nil {
					if err := h.restartErr(); err != nil {
						return nil, err
					}
				}
				h.start(t)
				if h.restarted != nil {
					h.restarted()
				}
			}
			return nil, nil
		}
		return &host
	}
	return h
}

func (h *protectedHost) stop(t *testing.T) {
	if h.daemon != nil {
		h.daemon.stop(t)
		h.daemon = nil
	}
}

// put seals key into file under name.
func (h *protectedHost) put(t *testing.T, file, name string, key []byte) {
	t.Helper()
	sealed, err := h.seal(keyprotect.Policy{}, nil, name, []byte(hex.EncodeToString(key)+"\n"))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(h.etc, file), sealed, 0o600); err != nil {
		t.Fatal(err)
	}
}

func (h *protectedHost) breaks(t *testing.T, file string) {
	t.Helper()
	h.broken[string(mustRead(t, filepath.Join(h.etc, file)))] = true
}

// start is `systemctl start varlatchd`.
func (h *protectedHost) start(t *testing.T) {
	t.Helper()
	h.stop(t)
	h.deliver(t)
	h.daemon = start(t, h.in)
}

// deliver is systemd starting the unit: the credentials it names, opened
// under their names, and nothing else.
func (h *protectedHost) deliver(t *testing.T) {
	t.Helper()
	creds := map[string]string{"root-kek": filepath.Join(h.etc, "root-kek.cred")}
	if _, err := os.Stat(h.protectionDropIn()); err != nil && h.cfg.KeyProtection == nil {
		if err := os.WriteFile(h.in.kekFile, mustRead(t, h.cfg.RootKEKFile), 0o600); err != nil {
			t.Fatal(err)
		}
		return
	}
	if conf, err := os.ReadFile(h.dropIn); err == nil {
		_, source, ok := strings.Cut(strings.TrimSpace(string(conf)), "\nLoadCredentialEncrypted=root-kek-next:")
		if !ok {
			t.Fatalf("the drop-in does not load an encrypted credential: %q", conf)
		}
		creds["root-kek-next"] = source
	}
	_ = os.Remove(filepath.Join(h.in.dir, "root-kek-next"))
	for name, source := range creds {
		sealed, err := os.ReadFile(source)
		if err != nil {
			t.Fatalf("243/CREDENTIALS: %v", err)
		}
		line, err := h.open(t.Context(), name, sealed)
		if err != nil {
			t.Fatalf("243/CREDENTIALS: %s: %v", source, err)
		}
		if err := os.WriteFile(filepath.Join(h.in.dir, name), line, 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

// rotate runs `admin kek rotate` as Admin does on a protected host.
func (h *protectedHost) rotate(t *testing.T, args ...string) (int, string) {
	t.Helper()
	forget, err := prepareProtected(h.cfg, "kek", append([]string{"rotate"}, args...))
	if err != nil {
		t.Fatal(err)
	}
	defer forget()
	var out, diag bytes.Buffer
	code := runKekRotate(h.cfg, h.in.conf, args, nil, &out, &diag)
	return code, out.String() + diag.String()
}

func (h *protectedHost) ok(t *testing.T, args ...string) string {
	t.Helper()
	code, out := h.rotate(t, args...)
	if code != ExitOK {
		t.Fatalf("rotate %v = %d: %s", args, code, out)
	}
	return out
}

func (h *protectedHost) refused(t *testing.T, want string, args ...string) {
	t.Helper()
	if code, out := h.rotate(t, args...); code == ExitOK || !strings.Contains(out, want) {
		t.Fatalf("rotate %v = %d, want a refusal with %q: %s", args, code, want, out)
	}
}

// files is every file in etc with its bytes. It fails on a plain key.
func (h *protectedHost) files(t *testing.T, keys ...[]byte) map[string]string {
	t.Helper()
	all := map[string]string{}
	entries, err := os.ReadDir(h.etc)
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range entries {
		name := entry.Name()
		raw := mustRead(t, filepath.Join(h.etc, name))
		for _, k := range append(keys, h.k1) {
			if bytes.Contains(raw, []byte(hex.EncodeToString(k))) || bytes.Contains(raw, k) {
				t.Fatalf("%s holds a plain key", name)
			}
		}
		all[name] = string(raw)
	}
	return all
}

// finished checks that key alone is installed, sealed as root-kek.
func (h *protectedHost) finished(t *testing.T, key []byte) {
	t.Helper()
	files := h.files(t, key)
	if len(files) != 1 {
		t.Fatalf("key files after the rotation: %d, want root-kek.cred alone", len(files))
	}
	line, err := h.open(t.Context(), "root-kek", []byte(files["root-kek.cred"]))
	if err != nil || strings.TrimSpace(string(line)) != hex.EncodeToString(key) {
		t.Fatalf("root-kek.cred does not hold the expected key (%v)", err)
	}
	if info, err := os.Stat(h.cfg.RootKEKFile); err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("root-kek.cred: %v %v, want mode 0600", info, err)
	}
	if _, err := os.Stat(h.dropIn); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("rotation drop-in: %v, want it gone", err)
	}
	h.start(t)
	assertReadyz(t, h.daemon.addr)
}

// switched is a host whose rotation to the returned key has switched and
// waits for finish.
func switchedProtectedHost(t *testing.T) (*protectedHost, []byte) {
	t.Helper()
	h := newProtectedHost(t)
	escrow := filepath.Join(t.TempDir(), "escrow")
	h.ok(t, "begin", "--out", escrow)
	k2 := readKeyHex(t, escrow)
	h.files(t, k2)
	h.ok(t, "run")
	return h, k2
}

const noOffhost = "--confirm-no-offhost-backup"

func TestProtectedRotation(t *testing.T) {
	h, k2 := switchedProtectedHost(t)
	h.refused(t, "already switched", "abort")
	h.ok(t, "finish", noOffhost)
	h.finished(t, k2)
	if out := h.ok(t, "status"); !strings.Contains(out, "idle on version 2; no rotation in progress") {
		t.Fatalf("status after finish: %s", out)
	}
	// And the next one aborts back to the same key.
	h.ok(t, "begin", "--out", filepath.Join(t.TempDir(), "escrow"))
	h.ok(t, "abort")
	h.finished(t, k2)
}

// A crash anywhere in finish leaves a state that finish completes, and
// never a plain key on disk.
func TestProtectedFinishCrashes(t *testing.T) {
	crash := func() error { return errors.New("injected crash") }
	for name, hooks := range map[string]rotationHost{
		"before_sealing":   {beforeReplacePrimary: crash},
		"copy_staged":      {afterWriteNew: crash},
		"primary_replaced": {afterReplacePrimary: crash},
		"drop_in_removed":  {afterRemoveDropIn: crash},
		"next_removed":     {afterRemoveNext: crash},
	} {
		t.Run(name, func(t *testing.T) {
			h, k2 := switchedProtectedHost(t)
			h.hooks = hooks
			h.refused(t, "injected crash", "finish", noOffhost)
			h.files(t, k2)
			h.hooks = rotationHost{}
			h.ok(t, "finish", noOffhost)
			h.finished(t, k2)
		})
	}
}

func TestProtectedBeginRefusals(t *testing.T) {
	h := newProtectedHost(t)
	before := h.files(t)
	unchanged := func(what string) {
		t.Helper()
		after := h.files(t)
		if len(after) != len(before) || after["root-kek.cred"] != before["root-kek.cred"] {
			t.Fatalf("%s changed the key files", what)
		}
		if _, err := os.Stat(h.dropIn); !errors.Is(err, fs.ErrNotExist) {
			t.Fatalf("%s left a drop-in: %v", what, err)
		}
	}
	escrow := filepath.Join(t.TempDir(), "escrow")
	h.sealErr = errors.New("stand-in: no TPM")
	h.refused(t, "cannot encrypt the new key; nothing was changed", "begin", "--out", escrow)
	if _, err := os.Stat(escrow); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("begin asked for an escrow copy of a key it could not encrypt: %v", err)
	}
	unchanged("a failed encryption")
	h.sealErr = nil
	h.refused(t, "separate escrow path", "begin", "--out", filepath.Join(h.etc, "root-kek-next"))
	unchanged("an escrow path among the keys")
	h.breaks(t, "root-kek.cred")
	h.refused(t, "Putting a key back on a protected installation", "begin", "--out", escrow)
	unchanged("an unusable active key")
}

// An encryption that fails in finish changes no key file.
func TestProtectedFinishCannotSeal(t *testing.T) {
	h, k2 := switchedProtectedHost(t)
	before := h.files(t, k2)
	h.sealErr = errors.New("stand-in: no TPM")
	h.refused(t, "cannot encrypt the active key", "finish", noOffhost)
	after := h.files(t, k2)
	if len(after) != 2 || after["root-kek.cred"] != before["root-kek.cred"] || after["root-kek-next.cred"] != before["root-kek-next.cred"] {
		t.Fatal("a failed encryption changed the key files")
	}
	h.sealErr = nil
	h.ok(t, "finish", noOffhost)
	h.finished(t, k2)
}

// A credential that does not open is reported, never taken for a key that
// may go, and does not block the command that repairs it.
func TestProtectedUnopenedCredential(t *testing.T) {
	const reason = "stand-in: the TPM refused"
	t.Run("retired_key", func(t *testing.T) {
		h, k2 := switchedProtectedHost(t)
		h.breaks(t, "root-kek.cred")
		h.refused(t, reason, "abort")
		h.ok(t, "finish", noOffhost)
		h.finished(t, k2)
	})
	t.Run("pending_key", func(t *testing.T) {
		h := newProtectedHost(t)
		h.ok(t, "begin", "--out", filepath.Join(t.TempDir(), "escrow"))
		h.breaks(t, "root-kek-next.cred")
		if out := h.ok(t, "status"); !strings.Contains(out, reason) || !strings.Contains(out, protectedKeyHelp) {
			t.Fatalf("status does not say why or what to do: %s", out)
		}
		h.refused(t, reason, "run")
		h.ok(t, "abort")
		h.finished(t, h.k1)
	})
	t.Run("active_key", func(t *testing.T) {
		h, k2 := switchedProtectedHost(t)
		h.breaks(t, "root-kek-next.cred")
		before := h.files(t, k2)
		h.refused(t, reason, "finish", noOffhost)
		if out := h.ok(t, "status"); !strings.Contains(out, protectedKeyHelp) || !strings.Contains(out, h.cfg.NextRootKEKFile()+" does not hold version 2: put version 2 back there") {
			t.Fatalf("status does not say where the active key goes: %s", out)
		}
		if after := h.files(t, k2); after["root-kek-next.cred"] != before["root-kek-next.cred"] || after["root-kek.cred"] != before["root-kek.cred"] {
			t.Fatal("a refused finish changed the key files")
		}
		// The key from escrow, sealed under the name it is loaded as.
		clear(h.broken)
		h.put(t, "root-kek-next.cred", "root-kek", k2)
		h.refused(t, "not a credential of that name", "finish", noOffhost)
		h.put(t, "root-kek-next.cred", "root-kek-next", k2)
		h.ok(t, "finish", noOffhost)
		h.finished(t, k2)
	})
	// Files swapped by hand: the active key in root-kek-next, and what may
	// be a retired key in root-kek. Only finish checks the backups first.
	t.Run("abort_keeps_it", func(t *testing.T) {
		h := newProtectedHost(t)
		h.ok(t, "begin", "--out", filepath.Join(t.TempDir(), "escrow"))
		h.start(t) // the running varlatchd does the database step
		h.put(t, "root-kek-next.cred", "root-kek-next", h.k1)
		h.breaks(t, "root-kek.cred")
		before := h.files(t)
		h.refused(t, "may be the retired key", "abort")
		if after := h.files(t); after["root-kek.cred"] != before["root-kek.cred"] || after["root-kek-next.cred"] != before["root-kek-next.cred"] {
			t.Fatal("a refused abort changed the key files")
		}
	})
}

// After a TPM reset with a rotation open, both credentials are lost. status
// names the version each file needs, one at a time, and following it brings
// the rotation back.
func TestProtectedRecoveryDuringRotation(t *testing.T) {
	for _, end := range []string{"run", "abort"} {
		t.Run(end, func(t *testing.T) {
			h := newProtectedHost(t)
			escrow := filepath.Join(t.TempDir(), "escrow")
			h.ok(t, "begin", "--out", escrow)
			k2 := readKeyHex(t, escrow)
			h.breaks(t, "root-kek.cred")

			// The next key is fine: only the active one must be put back.
			wantActive := h.cfg.RootKEKFile + " does not hold version 1: put version 1 back there"
			if out := h.ok(t, "status"); !strings.Contains(out, wantActive) {
				t.Fatalf("status with the active key lost: %s", out)
			}
			h.breaks(t, "root-kek-next.cred")
			if out := h.ok(t, "status"); !strings.Contains(out, wantActive) {
				t.Fatalf("status with both keys lost: %s", out)
			}
			for _, sub := range []string{"run", "abort"} {
				h.refused(t, "Put version 1 back", sub)
			}

			h.put(t, "root-kek.cred", "root-kek", h.k1)
			if out := h.ok(t, "status"); !strings.Contains(out, h.cfg.NextRootKEKFile()+" does not hold version 2: put version 2 back there") {
				t.Fatalf("status with the next key lost: %s", out)
			}
			if end == "abort" {
				h.ok(t, "abort")
				h.finished(t, h.k1)
				return
			}
			h.put(t, "root-kek-next.cred", "root-kek-next", k2)
			h.ok(t, "run")
			h.ok(t, "finish", noOffhost)
			h.finished(t, k2)
		})
	}
	// Once Organizations have moved, an abort needs the new key as well.
	t.Run("rewrapping", func(t *testing.T) {
		st := kek.Status{ActiveVersion: 1, PrimaryVersion: 1, InFlightVersion: 2, InFlightState: "pending", RotationState: "rewrapping", NextFile: "next"}
		protectedNextAction(&st)
		if !strings.Contains(st.NextAction, "next does not hold version 2") || strings.Contains(st.NextAction, "rotate abort") {
			t.Fatalf("next action: %s", st.NextAction)
		}
	})
	// Files swapped by hand: root-kek-next may be the only copy of version 1.
	t.Run("swapped", func(t *testing.T) {
		st := kek.Status{ActiveVersion: 1, NextVersion: 1, NextPresent: true, InFlightVersion: 2, InFlightState: "pending", RotationState: "idle", PrimaryFile: "primary", NextFile: "next"}
		protectedNextAction(&st)
		if !strings.Contains(st.NextAction, "primary does not hold version 1") {
			t.Fatalf("next action: %s", st.NextAction)
		}
	})
	t.Run("no_rotation", func(t *testing.T) {
		h := newProtectedHost(t)
		h.breaks(t, "root-kek.cred")
		if out := h.ok(t, "status"); !strings.Contains(out, h.cfg.RootKEKFile+" does not hold version 1: put version 1 back there") {
			t.Fatalf("status: %s", out)
		}
		h.put(t, "root-kek.cred", "root-kek", h.k1)
		h.finished(t, h.k1)
	})
}

// After the switch, with an off-host destination that has no archive under the
// new key yet, finish waits for `backup run`, which needs root-kek to open.
// Following status gets there, whichever credentials were lost.
func TestProtectedRecoveryAfterSwitch(t *testing.T) {
	for _, lost := range []string{"active", "next", "both", "active_and_next_gone"} {
		t.Run(lost, func(t *testing.T) {
			h, k2 := switchedProtectedHost(t)
			h.stop(t)
			h.cfg.BackupDestinationsFile, h.cfg.BackupDestination = filepath.Join(t.TempDir(), "destinations"), "offsite"
			file, name := "root-kek.cred", "root-kek"
			if lost == "next" {
				file, name = "root-kek-next.cred", "root-kek-next"
			}
			h.breaks(t, file)
			switch lost {
			case "both":
				h.breaks(t, "root-kek-next.cred")
			case "active_and_next_gone":
				if err := os.Remove(h.cfg.NextRootKEKFile()); err != nil {
					t.Fatal(err)
				}
			}
			if out := h.ok(t, "status"); !strings.Contains(out, filepath.Join(h.etc, file)+" does not hold version 2: put version 2 back there") {
				t.Fatalf("status: %s", out)
			}
			h.put(t, file, name, k2)
			if lost == "both" {
				// The next key's file is of no use any more, and the unit
				// does not start with it.
				if out := h.ok(t, "status"); !strings.Contains(out, "run `varlatchd admin kek rotate abort` to remove it") {
					t.Fatalf("status with the active key back: %s", out)
				}
				h.ok(t, "abort")
				h.finished(t, k2)
				return
			}
			if out := h.ok(t, "status"); !strings.Contains(out, "`varlatchd admin kek rotate finish`") {
				t.Fatalf("status with the active key back: %s", out)
			}
			h.refused(t, "run `varlatchd admin backup run` first", "finish")
			h.offlineBackup(t)
			h.ok(t, "finish")
			h.finished(t, k2)
		})
	}
}

// offlineBackup is `admin backup run` with varlatchd stopped, as far as the
// keys go: it opens the installation, then records a delivered archive.
func (h *protectedHost) offlineBackup(t *testing.T) {
	t.Helper()
	forget, err := prepareProtected(h.cfg, "backup", []string{"run"})
	if err != nil {
		t.Fatal(err)
	}
	defer forget()
	var diag bytes.Buffer
	env, status := openOffline(h.cfg, "backup run", &diag)
	if status != ExitOK {
		t.Fatalf("backup run cannot open the installation: %s", diag.String())
	}
	if err := env.store.Close(); err != nil {
		t.Fatal(err)
	}
	conn, err := openReadOnly(h.cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	st, err := kek.ReadStatus(t.Context(), conn, h.cfg.RootKEKFile, h.cfg.NextRootKEKFile(), true)
	if err != nil {
		t.Fatal(err)
	}
	writeArchiveRecord(t, h.cfg.DataDir, st.InstallationID, 2, true)
}

func TestManagedKeyPath(t *testing.T) {
	cfg := &config.Config{RootKEKFile: "/etc/x/root-kek.cred", BackupKeyFile: "/etc/x/backup-key.cred", KeyProtection: &keyprotect.Policy{WithKey: "host"}}
	managed := []string{"root-kek", "root-kek.cred", "root-kek-next", "root-kek-next.cred", "backup-key", "backup-key.cred"}
	for _, name := range append(slices.Clone(managed), "escrow") {
		if got := managedKeyPath(cfg, "/etc/x/"+name); got != slices.Contains(managed, name) {
			t.Errorf("managedKeyPath(%s) = %v", name, got)
		}
	}
}
