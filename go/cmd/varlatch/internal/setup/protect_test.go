// SPDX-License-Identifier: Apache-2.0

package setup

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/varlatch/varlatch/go/lib/keyprotect"
)

const offer = "Protect the keys with this machine's TPM?"

func (h *fakeHost) has(p string) bool {
	_, err := os.Lstat(h.Path(p))
	return err == nil
}

// key is the key a protected host keeps at path.
func (h *fakeHost) key(t *testing.T, path string) string {
	t.Helper()
	sealed, err := os.ReadFile(h.Path(path + ".cred"))
	if err != nil {
		t.Fatal(err)
	}
	key, err := h.Unseal(t.Context(), filepath.Base(path), sealed)
	if err != nil {
		t.Fatal(err)
	}
	return strings.TrimSpace(string(key))
}

// assertProtected checks a host whose keys are encrypted by p: no file under
// its root holds one of them in plain text, and the unit loads both.
func assertProtected(t *testing.T, h *fakeHost, p keyprotect.Policy) (kek, bek string) {
	t.Helper()
	kek, bek = h.key(t, RootKEK), h.key(t, BackupKey)
	if len(kek) != 64 || len(bek) != 64 || kek == bek {
		t.Error("not two keys")
	}
	want, err := p.DropIn()
	if err != nil {
		t.Fatal(err)
	}
	if got, err := os.ReadFile(h.Path(keyprotect.DropInPath)); err != nil || !bytes.Equal(got, want) {
		t.Errorf("drop-in %q %v", got, err)
	}
	for path, want := range map[string]fs.FileMode{RootKEK + ".cred": 0o600, BackupKey + ".cred": 0o600, keyprotect.DropInPath: 0o644} {
		if got := mode(t, h.Path(path)); got != want {
			t.Errorf("%s: %04o, want %04o", path, got, want)
		}
	}
	err = filepath.WalkDir(h.root, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		raw, err := os.ReadFile(p)
		if bytes.Contains(raw, []byte(kek)) || bytes.Contains(raw, []byte(bek)) {
			t.Errorf("%s holds a plain key", p)
		}
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	if h.has(RootKEK) || h.has(BackupKey) {
		t.Error("a plain key file")
	}
	return kek, bek
}

func TestSetupEncryptsTheKeys(t *testing.T) {
	skipOffUnix(t)
	for _, p := range []keyprotect.Policy{{WithKey: "tpm2"}, {WithKey: "host+tpm2", PCRs: "7"}, {WithKey: "host"}} {
		t.Run(p.WithKey, func(t *testing.T) {
			h, said, out := newFakeHost(t), &recorder{}, t.TempDir()
			o := options(h, said, out)
			o.Given.KeyProtection = p.WithKey
			o.Given.TPM2PCRs = p.PCRs
			if err := Run(t.Context(), o); err != nil {
				t.Fatal(err)
			}
			kek, bek := assertProtected(t, h, p)
			for name, key := range map[string]string{"root-kek.copy": kek, "backup-key.copy": bek} {
				if got, _ := os.ReadFile(filepath.Join(out, name)); strings.TrimSpace(string(got)) != key {
					t.Errorf("%s is not the key", name)
				}
			}
			reload, start := slices.Index(h.systemctl, "daemon-reload"), slices.Index(h.systemctl, "enable --now varlatchd.service")
			if reload < 0 || start < reload {
				t.Errorf("systemctl %q", h.systemctl)
			}
			if conf, _ := os.ReadFile(h.Path(ConfigFile)); !strings.Contains(string(conf), RootKEK+".cred") {
				t.Errorf("config: %s", conf)
			}

			before := snapshot(t, h.root)
			if err := Run(t.Context(), options(h, &recorder{}, out)); err != nil {
				t.Fatal(err)
			}
			if after := snapshot(t, h.root); fmt.Sprint(after) != fmt.Sprint(before) {
				t.Errorf("a rerun changed the host:\n%v\n%v", before, after)
			}
			o.Given.KeyProtection = Off
			o.Given.TPM2PCRs = ""
			var usage *UsageError
			if err := Run(t.Context(), o); !errors.As(err, &usage) || !strings.Contains(err.Error(), "admin kek protect") {
				t.Errorf("another protection on a rerun: %v", err)
			}
		})
	}
}

// Interrupted anywhere, setup continues with the keys it made, encrypted.
func TestSetupEncryptsTheKeysInterrupted(t *testing.T) {
	skipOffUnix(t)
	tpm := keyprotect.Policy{WithKey: "tpm2"}
	for _, stop := range Steps[:len(Steps)-1] {
		h, out := newFakeHost(t), t.TempDir()
		o := options(h, &recorder{}, out)
		o.Given.KeyProtection, o.StopAfter = "tpm2", stop
		if err := Run(t.Context(), o); !errors.Is(err, ErrStopped) {
			t.Fatalf("%s: %v", stop, err)
		}
		if err := Run(t.Context(), options(h, &recorder{}, out)); err != nil {
			t.Fatalf("resumed after %s: %v", stop, err)
		}
		assertProtected(t, h, tpm)
	}

	h, out := newFakeHost(t), t.TempDir()
	h.sealErr = func(name string) error {
		if name == "backup-key" {
			return errors.New("the TPM is busy")
		}
		return nil
	}
	// First answered on a rerun, when no step before the keys is left to
	// save the journal.
	o := options(h, &recorder{}, out)
	o.StopAfter = "probe"
	if err := Run(t.Context(), o); !errors.Is(err, ErrStopped) {
		t.Fatal(err)
	}
	o.StopAfter, o.Given.KeyProtection = "", "tpm2"
	if err := Run(t.Context(), o); err == nil || !strings.Contains(err.Error(), "the TPM is busy") {
		t.Fatal(err)
	}
	first := h.key(t, RootKEK)
	h.sealErr = nil
	// The other key is kept the same way, whatever the next run says.
	o.Given.TPM2PCRs = "7"
	var usage *UsageError
	if err := Run(t.Context(), o); !errors.As(err, &usage) || h.has(BackupKey+".cred") {
		t.Fatalf("PCRs added once the Root KEK is made: %v", err)
	}
	if err := Run(t.Context(), options(h, &recorder{}, out)); err != nil {
		t.Fatal(err)
	}
	if kek, _ := assertProtected(t, h, tpm); kek != first {
		t.Error("the Root KEK was made again")
	}
}

// The offer: on a terminal, with a TPM that works, for keys setup makes.
func TestSetupOffersTheTPM(t *testing.T) {
	skipOffUnix(t)
	broken := func(name string) error { return errors.New("cannot reopen it") }
	for name, c := range map[string]struct {
		tpm, yes, asked, protected bool
		sealErr                    func(string) error
		given                      string
		existing                   bool
	}{
		"yes":          {tpm: true, yes: true, asked: true, protected: true},
		"no":           {tpm: true, asked: true},
		"no_tpm":       {yes: true},
		"unusable_tpm": {tpm: true, yes: true, sealErr: broken},
		"off":          {tpm: true, yes: true, given: Off},
		"existing_key": {tpm: true, yes: true, existing: true},
	} {
		t.Run(name, func(t *testing.T) {
			h, said := newFakeHost(t), &recorder{}
			h.tpm, h.sealErr = c.tpm, c.sealErr
			ask := &tpmAsker{fakeAsker: fakeAsker{confirm: true}, yes: c.yes}
			ask.secret = func(q string) []byte {
				path := BackupKey
				if strings.Contains(q, "Root KEK") {
					path = RootKEK
				}
				if c.protected {
					return []byte(h.key(t, path))
				}
				raw, _ := os.ReadFile(h.Path(path))
				return bytes.TrimSpace(raw)
			}
			if c.existing {
				if err := os.MkdirAll(h.Path(EtcDir), 0o750); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(h.Path(RootKEK), []byte(strings.Repeat("ab", 32)+"\n"), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			o := Options{Host: h, Ask: ask, Given: localhostAnswers(), Say: said.say, AdminWait: time.Second, PollEvery: time.Millisecond,
				ShowKeys: func(kek, bek []byte) error { return nil }, ShowLink: func(string, string) error { return nil }}
			o.Given.KeyProtection = c.given
			if err := Run(t.Context(), o); err != nil {
				t.Fatal(err)
			}
			if got := slices.Contains(ask.asked, offer); got != c.asked {
				t.Errorf("asked: %v, want %v", got, c.asked)
			}
			lines := strings.Join(said.lines, "\n")
			if c.asked && (!ask.defaultYes || !strings.Contains(lines, "It does not protect against root on this server")) {
				t.Errorf("default yes: %v, said %q", ask.defaultYes, lines)
			}
			if c.sealErr != nil && !strings.Contains(lines, "cannot reopen it") {
				t.Errorf("an unusable TPM is not explained: %q", lines)
			}
			if c.protected {
				assertProtected(t, h, keyprotect.Policy{WithKey: "tpm2"})
			} else if !h.has(RootKEK) || !h.has(BackupKey) || h.has(RootKEK+".cred") || h.has(keyprotect.DropInPath) {
				t.Error("not two plain key files")
			}
		})
	}
}

type tpmAsker struct {
	fakeAsker
	yes, defaultYes bool
}

func (a *tpmAsker) Confirm(q string, defaultYes bool) (bool, error) {
	if q == offer {
		a.asked, a.defaultYes = append(a.asked, q), defaultYes
		return a.yes, nil
	}
	return a.fakeAsker.Confirm(q, defaultYes)
}

func TestSetupKeyProtectionRefusals(t *testing.T) {
	skipOffUnix(t)
	run := func(t *testing.T, h *fakeHost, protection, pcrs, want string) {
		t.Helper()
		before := snapshot(t, h.root)
		o := options(h, &recorder{}, t.TempDir())
		o.Given.KeyProtection = protection
		o.Given.TPM2PCRs = pcrs
		var usage *UsageError
		if err := Run(context.Background(), o); !errors.As(err, &usage) || !strings.Contains(err.Error(), want) {
			t.Errorf("%s %s: %v, want %q", protection, pcrs, err, want)
		}
		if after := snapshot(t, h.root); fmt.Sprint(after) != fmt.Sprint(before) {
			t.Error("a refusal changed the host")
		}
	}
	run(t, newFakeHost(t), "auto", "", "--key-protection")
	run(t, newFakeHost(t), "host", "7", "PCRs require TPM")
	run(t, newFakeHost(t), "", "7", "--tpm2-pcrs")
	h := newFakeHost(t)
	h.sealErr = func(string) error { return errors.New("no TPM here") }
	run(t, h, "tpm2", "", "no TPM here")
	for _, name := range []string{RootKEK, BackupKey, RootKEK + ".cred"} {
		h := newFakeHost(t)
		if err := os.MkdirAll(h.Path(EtcDir), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(h.Path(name), []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
		run(t, h, "tpm2", "", name+" is there already")
		if strings.HasSuffix(name, ".cred") {
			run(t, h, "tpm2", "", "only opens on the machine that made it")
		}
	}
}

// Without a terminal nothing is asked: setup keeps plain files, as before,
// and says how to have them encrypted.
func TestSetupMentionsTheTPM(t *testing.T) {
	skipOffUnix(t)
	h, said := newFakeHost(t), &recorder{}
	h.tpm = true
	if err := Run(t.Context(), options(h, said, t.TempDir())); err != nil {
		t.Fatal(err)
	}
	if !h.has(RootKEK) || !strings.Contains(strings.Join(said.lines, "\n"), "give --key-protection tpm2") {
		t.Errorf("said %q", said.lines)
	}
}

// Replacement hardware: a restore encrypts the operator's keys for this host.
func TestRestoreEncryptsTheKeys(t *testing.T) {
	skipOffUnix(t)
	h, said, out := newFakeHost(t), &recorder{}, t.TempDir()
	h.restoreURL = "http://localhost:8686"
	kek, bek := operatorKeys(t, out)
	o := options(h, said, out)
	o.RootKEKOut, o.BackupKeyOut = "", ""
	o.Restore, o.RootKEKIn, o.BackupKeyIn, o.Given.KeyProtection, o.StopAfter = "/srv/backups/old.vltbak", kek, bek, "tpm2", "keys"
	if err := Run(t.Context(), o); !errors.Is(err, ErrStopped) {
		t.Fatal(err)
	}
	// Another key is refused, as over a plain file.
	other, _ := operatorKeys(t, t.TempDir())
	o.RootKEKIn = other
	if err := Run(t.Context(), o); err == nil || !strings.Contains(err.Error(), RootKEK+".cred already holds another Root KEK") {
		t.Fatal(err)
	}
	o.RootKEKIn, o.StopAfter = kek, ""
	if err := Run(t.Context(), o); err != nil {
		t.Fatal(err)
	}
	gotKEK, gotBEK := assertProtected(t, h, keyprotect.Policy{WithKey: "tpm2"})
	for in, got := range map[string]string{kek: gotKEK, bek: gotBEK} {
		if want, _ := os.ReadFile(in); strings.TrimSpace(string(want)) != got {
			t.Error("not the operator's key")
		}
	}
	if !slices.Contains(h.adminCalls, "backup restore --in /srv/backups/old.vltbak") {
		t.Errorf("admin calls %q", h.adminCalls)
	}
}

// An installation converted after setup (`admin kek protect`): a rerun makes
// no new key and changes nothing.
func TestSetupRerunAfterConversion(t *testing.T) {
	skipOffUnix(t)
	h, out := newFakeHost(t), t.TempDir()
	if err := Run(t.Context(), options(h, &recorder{}, out)); err != nil {
		t.Fatal(err)
	}
	p := keyprotect.Policy{WithKey: "tpm2"}
	for _, path := range []string{RootKEK, BackupKey} {
		raw, err := os.ReadFile(h.Path(path))
		if err != nil {
			t.Fatal(err)
		}
		sealed, _ := h.Seal(t.Context(), p, filepath.Base(path), raw)
		if err := errors.Join(os.WriteFile(h.Path(path+".cred"), sealed, 0o600), os.Remove(h.Path(path))); err != nil {
			t.Fatal(err)
		}
	}
	dropIn, _ := p.DropIn()
	if err := errors.Join(os.MkdirAll(filepath.Dir(h.Path(keyprotect.DropInPath)), 0o755), os.WriteFile(h.Path(keyprotect.DropInPath), dropIn, 0o644)); err != nil {
		t.Fatal(err)
	}
	before := snapshot(t, h.root)
	if err := Run(t.Context(), options(h, &recorder{}, out)); err != nil {
		t.Fatal(err)
	}
	if after := snapshot(t, h.root); fmt.Sprint(after) != fmt.Sprint(before) {
		t.Errorf("a rerun changed the host:\n%v\n%v", before, after)
	}
	assertProtected(t, h, p)
}

// What an earlier installation left cannot make the unit load another key
// than setup's, or none.
func TestSetupFindsALeftoverProtection(t *testing.T) {
	skipOffUnix(t)
	sealed, err := newFakeHost(t).Seal(t.Context(), keyprotect.Policy{WithKey: "tpm2"}, "root-kek", []byte(strings.Repeat("ab", 32)+"\n"))
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct{ left, holds, want string }{
		{keyprotect.DropInPath, "x", "remove that file"},
		{RootKEK + ".cred", string(sealed), "encrypted key of an earlier installation"},
		{RootKEK + ".cred", "another machine's", "cannot open"},
		{RootKEK + "-next.cred", "x", "an earlier installation's rotation"},
	} {
		left, want := c.left, c.want
		h, out := newFakeHost(t), t.TempDir()
		if err := os.MkdirAll(filepath.Dir(h.Path(left)), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(h.Path(left), []byte(c.holds), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := Run(t.Context(), options(h, &recorder{}, out)); err == nil || !strings.Contains(err.Error(), want) || h.active {
			t.Errorf("%s: %v, started %v", left, err, h.active)
		}
		if err := os.Remove(h.Path(left)); err != nil {
			t.Fatal(err)
		}
		if err := Run(t.Context(), options(h, &recorder{}, out)); err != nil {
			t.Error(err)
		}
	}
}
