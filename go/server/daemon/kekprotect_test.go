// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build linux

package daemon

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/hex"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/varlatch/varlatch/go/lib/envelope"
	"github.com/varlatch/varlatch/go/lib/keyprotect"
	"github.com/varlatch/varlatch/go/server/custody"
	"github.com/varlatch/varlatch/go/server/write"
)

// newPlainHost is newProtectedHost before its conversion: both keys in plain
// files, both attested, varlatchd running.
func newPlainHost(t *testing.T) *protectedHost {
	t.Helper()
	h := newProtectedHost(t)
	h.cfg.KeyProtection = nil
	h.cfg.RootKEKFile = filepath.Join(h.etc, "root-kek")
	h.cfg.BackupKeyFile = filepath.Join(h.etc, "backup-key")
	for _, path := range []string{filepath.Join(h.etc, "root-kek.cred"), h.protectionDropIn()} {
		if err := os.Remove(path); err != nil {
			t.Fatal(err)
		}
	}
	h.bek = envelope.GenerateKey()
	h.plain(t, "root-kek", h.k1)
	h.plain(t, "backup-key", h.bek)
	withStore(t, h.in, func(ctx context.Context, w *write.Writer) {
		for _, key := range custody.Keys {
			if _, err := custody.Attest(ctx, w.Store, key, "copy"); err != nil {
				t.Fatal(err)
			}
		}
	})
	h.start(t)
	return h
}

func (h *protectedHost) plain(t *testing.T, name string, key []byte) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(h.etc, name), []byte(hex.EncodeToString(key)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
}

func (h *protectedHost) write(t *testing.T, name, content string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(h.etc, name), []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

// unattest makes the recorded attestations another version's.
func (h *protectedHost) unattest(t *testing.T) {
	t.Helper()
	h.stop(t)
	conn, err := sql.Open("sqlite", "file:"+filepath.Join(h.in.data, "varlatch.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	for _, q := range []string{"DROP TRIGGER IF EXISTS audit_events_no_delete", "DELETE FROM audit_events WHERE event_type = 'installation.custody_attested'"} {
		if _, err := conn.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
}

func (h *protectedHost) protectionDropIn() string {
	return filepath.Join(filepath.Dir(h.dropIn), "key-protection.conf")
}

// protect runs `admin kek protect`, with the configuration a new process
// loads: protected once the drop-in is there.
func (h *protectedHost) protect(t *testing.T, args ...string) (int, string) {
	t.Helper()
	cfg := *h.cfg
	if raw, err := os.ReadFile(h.protectionDropIn()); err == nil {
		policy, err := keyprotect.ParseDropIn(raw)
		if err != nil {
			t.Fatal(err)
		}
		cfg.KeyProtection = &policy
		cfg.RootKEKFile = filepath.Join(h.etc, "root-kek.cred")
		cfg.BackupKeyFile = filepath.Join(h.etc, "backup-key.cred")
	}
	var out, diag bytes.Buffer
	code := runKekProtect(&cfg, h.in.conf, args, &out, &diag)
	all := out.String() + diag.String()
	for _, key := range [][]byte{h.k1, h.bek} {
		if strings.Contains(all, hex.EncodeToString(key)) {
			t.Fatal("printed a key")
		}
	}
	return code, all
}

func (h *protectedHost) names(t *testing.T) []string {
	t.Helper()
	entries, err := os.ReadDir(h.etc)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, e := range entries {
		names = append(names, e.Name())
	}
	return names
}

func (h *protectedHost) converted(t *testing.T) {
	t.Helper()
	if got := h.names(t); !slices.Equal(got, []string{"backup-key.cred", "root-kek.cred"}) {
		t.Fatalf("key files after the conversion: %v", got)
	}
	for name, key := range map[string][]byte{"root-kek": h.k1, "backup-key": h.bek} {
		line, err := h.open(t.Context(), name, mustRead(t, filepath.Join(h.etc, name+".cred")))
		if err != nil || strings.TrimSpace(string(line)) != hex.EncodeToString(key) {
			t.Fatalf("%s.cred does not hold the key (%v)", name, err)
		}
	}
	h.start(t)
	assertReadyz(t, h.daemon.addr)
}

// untouched: still the plain installation, with varlatchd running on it.
func (h *protectedHost) untouched(t *testing.T) {
	t.Helper()
	if got := h.names(t); !slices.Equal(got, []string{"backup-key", "root-kek"}) {
		t.Fatalf("key files: %v, want the two plain ones", got)
	}
	if _, err := os.Stat(h.protectionDropIn()); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("drop-in: %v, want none", err)
	}
	assertReadyz(t, h.daemon.addr)
}

func TestKekProtect(t *testing.T) {
	h := newPlainHost(t)
	code, out := h.protect(t, "--tpm")
	if code != ExitOK || !strings.Contains(out, "kek rotate begin") || !strings.Contains(out, "off-host copies") {
		t.Fatalf("protect = %d: %s", code, out)
	}
	h.converted(t)
	if code, out := h.protect(t, "--tpm"); code != ExitOK || !strings.Contains(out, "nothing to do") {
		t.Fatalf("protect again = %d: %s", code, out)
	}
	if code, out := h.protect(t, "--host-key"); code == ExitOK || !strings.Contains(out, "with the options you gave it then") {
		t.Fatalf("another mode = %d: %s", code, out)
	}
	h.converted(t)
}

// A crash after any step leaves a host that starts, and that the same
// command converts.
func TestKekProtectCrashes(t *testing.T) {
	steps := []string{"staged root-kek", "wrote root-kek", "staged backup-key", "wrote backup-key", "drop-in", "removed root-kek", "removed backup-key"}
	for _, at := range steps {
		t.Run(strings.ReplaceAll(at, " ", "_"), func(t *testing.T) {
			h := newPlainHost(t)
			reached := false
			h.hooks.protectStep = func(step string) error {
				if step == at {
					reached = true
					return errors.New("injected crash")
				}
				return nil
			}
			if code, out := h.protect(t, "--tpm"); code == ExitOK || !strings.Contains(out, "injected crash") || !reached {
				t.Fatalf("protect = %d: %s", code, out)
			}
			h.start(t) // as after a reboot
			assertReadyz(t, h.daemon.addr)
			h.hooks = rotationHost{}
			if code, out := h.protect(t, "--tpm"); code != ExitOK {
				t.Fatalf("protect again = %d: %s", code, out)
			}
			h.converted(t)
		})
	}
}

func TestKekProtectRefusals(t *testing.T) {
	for name, c := range map[string]struct {
		args  []string
		setup func(t *testing.T, h *protectedHost)
		want  string
	}{
		"no_tpm":       {nil, func(t *testing.T, h *protectedHost) { h.sealErr = errors.New("stand-in: no TPM") }, "finds no usable TPM"},
		"not_attested": {nil, func(t *testing.T, h *protectedHost) { h.unattest(t) }, "no off-host copy of root-kek is recorded"},
		"other_key":    {nil, func(t *testing.T, h *protectedHost) { h.plain(t, "root-kek", envelope.GenerateKey()) }, "does not hold the active Root KEK"},
		"not_a_key":    {nil, func(t *testing.T, h *protectedHost) { h.write(t, "backup-key", "nothing") }, "backup-key does not hold a key"},
		"no_backup_key": {nil, func(t *testing.T, h *protectedHost) {
			if err := os.Remove(filepath.Join(h.etc, "backup-key")); err != nil {
				t.Fatal(err)
			}
		}, "neither"},
		"leftover": {nil, func(t *testing.T, h *protectedHost) { h.write(t, "root-kek.new", "x") }, "interrupted `rotate finish`"},
		"next_key": {nil, func(t *testing.T, h *protectedHost) { h.plain(t, "root-kek-next", envelope.GenerateKey()) }, "rotation is open"},
		"other_credential": {nil, func(t *testing.T, h *protectedHost) {
			h.put(t, "backup-key.cred", "backup-key", envelope.GenerateKey())
		}, "hold different keys"},
	} {
		t.Run(name, func(t *testing.T) {
			h := newPlainHost(t)
			c.setup(t, h)
			before := map[string]string{}
			for _, n := range h.names(t) {
				before[n] = string(mustRead(t, filepath.Join(h.etc, n)))
			}
			code, out := h.protect(t, "--tpm")
			if code == ExitOK || !strings.Contains(out, c.want) || !strings.Contains(out, "nothing was changed") {
				t.Fatalf("protect = %d, want a refusal with %q: %s", code, c.want, out)
			}
			for _, n := range h.names(t) {
				if before[n] != string(mustRead(t, filepath.Join(h.etc, n))) {
					t.Fatalf("a refusal changed %s", n)
				}
			}
			if len(h.names(t)) != len(before) {
				t.Fatalf("a refusal left %v", h.names(t))
			}
		})
	}
}

// varlatchd that does not become ready on the credentials goes back to the
// plain files.
func TestKekProtectRollsBack(t *testing.T) {
	h := newPlainHost(t)
	h.restartErr = func() error {
		if _, err := os.Stat(h.protectionDropIn()); err == nil {
			return errors.New("stand-in: 243/CREDENTIALS")
		}
		return nil
	}
	code, out := h.protect(t, "--tpm")
	if code == ExitOK || !strings.Contains(out, "runs on the plain files again") {
		t.Fatalf("protect = %d: %s", code, out)
	}
	h.untouched(t)
	h.restartErr = nil
	if code, out := h.protect(t, "--tpm"); code != ExitOK {
		t.Fatalf("protect again = %d: %s", code, out)
	}
	h.converted(t)
}

// New hardware: the credentials of the old machine do not open here. The
// keys from escrow, put beside them in plain files, are encrypted again.
func TestKekProtectAfterNewHardware(t *testing.T) {
	h := newPlainHost(t)
	if code, out := h.protect(t, "--tpm"); code != ExitOK {
		t.Fatalf("protect = %d: %s", code, out)
	}
	h.stop(t)
	h.breaks(t, "root-kek.cred")
	h.breaks(t, "backup-key.cred")
	h.plain(t, "root-kek", h.k1)
	if code, out := h.protect(t, "--tpm"); code == ExitOK || !strings.Contains(out, "cannot open") {
		t.Fatalf("protect without the backup key = %d: %s", code, out)
	}
	h.plain(t, "backup-key", h.bek)
	if code, out := h.protect(t, "--tpm"); code != ExitOK {
		t.Fatalf("protect = %d: %s", code, out)
	}
	h.converted(t)
}

// A run that ended after the drop-in, on a host whose systemd cannot load the
// credentials: the next run must not take a stopped varlatchd for a good one.
func TestKekProtectNeedsAStart(t *testing.T) {
	h := newPlainHost(t)
	h.hooks.protectStep = func(step string) error {
		if step == "drop-in" {
			return errors.New("injected crash")
		}
		return nil
	}
	if code, out := h.protect(t, "--tpm"); code == ExitOK {
		t.Fatalf("protect = %d: %s", code, out)
	}
	h.hooks = rotationHost{}
	h.stop(t)
	h.restartErr = func() error {
		if _, err := os.Stat(h.protectionDropIn()); err == nil {
			return errors.New("stand-in: 243/CREDENTIALS")
		}
		return nil
	}
	if code, out := h.protect(t, "--tpm"); code == ExitOK || !strings.Contains(out, "runs on the plain files again") {
		t.Fatalf("protect again = %d: %s", code, out)
	}
	h.untouched(t)
	// Nor does it convert an installation it cannot check.
	h.restartErr = nil
	h.stop(t)
	if code, out := h.protect(t, "--tpm"); code == ExitOK || !strings.Contains(out, "start it first") || !slices.Equal(h.names(t), []string{"backup-key", "root-kek"}) {
		t.Fatalf("protect with varlatchd stopped = %d: %s", code, out)
	}
}

// The drop-in alone is gone, as after `systemctl revert varlatchd`.
func TestKekProtectRestoresTheDropIn(t *testing.T) {
	lose := func(t *testing.T, h *protectedHost) {
		t.Helper()
		h.stop(t)
		if err := os.Remove(h.protectionDropIn()); err != nil {
			t.Fatal(err)
		}
	}
	t.Run("idle", func(t *testing.T) {
		h := newPlainHost(t)
		if code, out := h.protect(t, "--tpm"); code != ExitOK {
			t.Fatalf("protect = %d: %s", code, out)
		}
		lose(t, h)
		before := mustRead(t, filepath.Join(h.etc, "root-kek.cred"))
		if code, out := h.protect(t, "--host-key"); code != ExitOK || !strings.Contains(out, "is back") || !strings.Contains(out, hostKeyWarning) {
			t.Fatalf("protect = %d: %s", code, out)
		}
		if bytes.Equal(before, mustRead(t, filepath.Join(h.etc, "root-kek.cred"))) {
			t.Error("the key was not encrypted again in the mode now recorded")
		}
		if p, err := keyprotect.ParseDropIn(mustRead(t, h.protectionDropIn())); err != nil || p.WithKey != "host" {
			t.Errorf("drop-in %+v %v", p, err)
		}
		// A run may end before systemd reads the drop-in: the next one tells it.
		reloads := h.reloads
		if code, out := h.protect(t, "--host-key"); code != ExitOK || !strings.Contains(out, "nothing to do") || h.reloads == reloads {
			t.Errorf("protect again = %d, %d reloads: %s", code, h.reloads-reloads, out)
		}
		h.converted(t)
	})
	t.Run("rotation_open", func(t *testing.T) {
		h, k2 := switchedProtectedHost(t)
		h.breaks(t, "root-kek.cred")
		h.bek = envelope.GenerateKey()
		h.put(t, "backup-key.cred", "backup-key", h.bek)
		lose(t, h)
		if err := os.Remove(h.dropIn); err != nil { // revert takes both
			t.Fatal(err)
		}
		h.cfg.KeyProtection = nil
		// Interrupted, it leaves nothing that a rerun does not see.
		h.hooks.protectStep = func(step string) error {
			if step == "drop-in" {
				return errors.New("injected crash")
			}
			return nil
		}
		if code, out := h.protect(t, "--tpm"); code == ExitOK {
			t.Fatalf("protect = %d: %s", code, out)
		}
		h.hooks = rotationHost{}
		if !strings.Contains(string(mustRead(t, h.dropIn)), "root-kek-next.cred") {
			t.Error("key-protection.conf is back before the rotation's drop-in")
		}
		lose(t, h)
		if code, out := h.protect(t, "--tpm"); code != ExitOK || !strings.Contains(out, "root-kek.cred: stand-in: the TPM refused") {
			t.Fatalf("protect = %d: %s", code, out)
		}
		line, err := h.open(t.Context(), "root-kek-next", mustRead(t, filepath.Join(h.etc, "root-kek-next.cred")))
		if err != nil || strings.TrimSpace(string(line)) != hex.EncodeToString(k2) {
			t.Fatalf("root-kek-next.cred does not hold the active key (%v)", err)
		}
		h.cfg.KeyProtection = &keyprotect.Policy{WithKey: "tpm2"}
		if out := h.ok(t, "status"); !strings.Contains(out, "root-kek.cred does not hold version 2: put version 2 back there") {
			t.Fatalf("status: %s", out)
		}
		h.put(t, "root-kek.cred", "root-kek", k2)
		h.start(t) // delivers root-kek-next too: rotation.conf is back
		if !strings.Contains(string(mustRead(t, h.dropIn)), "root-kek-next.cred") {
			t.Error("the rotation's drop-in does not load the next key")
		}
	})
	t.Run("one_plain_file_left", func(t *testing.T) {
		h := newPlainHost(t)
		h.hooks.protectStep = func(step string) error {
			if step == "removed root-kek" {
				return errors.New("injected crash")
			}
			return nil
		}
		if code, out := h.protect(t, "--tpm"); code == ExitOK {
			t.Fatalf("protect = %d: %s", code, out)
		}
		h.hooks = rotationHost{}
		lose(t, h)
		h.breaks(t, "backup-key.cred")
		if code, out := h.protect(t, "--tpm"); code != ExitOK || !strings.Contains(out, "backup-key is still there as a plain file: keep it") || strings.Contains(out, "to remove it") {
			t.Fatalf("protect with a key that does not open = %d: %s", code, out)
		}
		h.put(t, "backup-key.cred", "backup-key", h.bek)
		lose(t, h)
		if code, out := h.protect(t, "--tpm"); code != ExitOK || !strings.Contains(out, "run this command again to remove it") {
			t.Fatalf("protect = %d: %s", code, out)
		}
		h.start(t)
		if code, out := h.protect(t, "--tpm"); code != ExitOK {
			t.Fatalf("protect again = %d: %s", code, out)
		}
		h.converted(t)
	})
}

// A credential that changes after varlatchd started on it keeps its plain
// file.
func TestKekProtectChecksBeforeRemoving(t *testing.T) {
	for name, change := range map[string]func(t *testing.T, h *protectedHost){
		"broken":      func(t *testing.T, h *protectedHost) { h.breaks(t, "root-kek.cred") },
		"another_key": func(t *testing.T, h *protectedHost) { h.put(t, "root-kek.cred", "root-kek", envelope.GenerateKey()) },
	} {
		t.Run(name, func(t *testing.T) {
			h := newPlainHost(t)
			h.restarted = func() { change(t, h) }
			if code, out := h.protect(t, "--tpm"); code == ExitOK {
				t.Fatalf("protect = %d: %s", code, out)
			}
			for _, name := range []string{"root-kek", "backup-key"} {
				if !slices.Contains(h.names(t), name) {
					t.Errorf("%s was removed", name)
				}
			}
		})
	}
}

// A rotation would leave the plain files of an interrupted conversion behind
// with a retired key.
func TestBeginRefusesPlainLeftovers(t *testing.T) {
	for _, left := range []string{"root-kek", "backup-key"} {
		h := newProtectedHost(t)
		h.plain(t, left, h.k1)
		h.refused(t, "run `varlatchd admin kek protect` again", "begin", "--out", filepath.Join(t.TempDir(), "escrow"))
	}
}

// begin started before the conversion must not write a plain next key into
// the protected installation, nor run beside it.
func TestBeginDuringProtect(t *testing.T) {
	h := newPlainHost(t)
	begin := func(want string) {
		t.Helper()
		var out, diag bytes.Buffer
		escrow := filepath.Join(t.TempDir(), "escrow")
		if code := runKekRotateBegin(h.cfg, h.in.conf, []string{"--out", escrow}, nil, &out, &diag); code == ExitOK || !strings.Contains(diag.String(), want) {
			t.Fatalf("begin = %d, want %q: %s", code, want, diag.String())
		}
		if _, err := os.Stat(escrow); !errors.Is(err, fs.ErrNotExist) {
			t.Fatalf("escrow file after a refusal: %v", err)
		}
	}
	h.hooks.protectStep = func(step string) error {
		if step == "wrote root-kek" {
			begin("changing the key files")
		}
		return nil
	}
	if code, out := h.protect(t, "--tpm"); code != ExitOK {
		t.Fatalf("protect = %d: %s", code, out)
	}
	begin("changed while this command ran")
	h.converted(t)
}

func TestKekProtectArgs(t *testing.T) {
	for args, want := range map[string]keyprotect.Policy{
		"--tpm":                          {WithKey: "tpm2"},
		"--host-key":                     {WithKey: "host"},
		"--tpm --host-key --tpm2-pcrs 7": {WithKey: "host+tpm2", PCRs: "7"},
	} {
		if got, msg := kekProtectArgs(strings.Fields(args)); msg != "" || got != want {
			t.Errorf("%s = %+v %q", args, got, msg)
		}
	}
	for _, args := range []string{"", "--tpm2-pcrs 7", "--host-key --tpm2-pcrs 7", "--tpm --tpm2-pcrs", "--tpm --tpm2-pcrs 99", "--tpm now"} {
		if _, msg := kekProtectArgs(strings.Fields(args)); msg == "" {
			t.Errorf("%q accepted", args)
		}
	}
}
