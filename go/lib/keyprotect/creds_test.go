// SPDX-License-Identifier: Apache-2.0

//go:build linux

package keyprotect

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Exercise actual argv and pipes without probing this machine's TPM.
func stub(t *testing.T, script string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "systemd-creds")
	if err := os.WriteFile(path, []byte("#!/bin/sh\nset -eu\n"+script), 0o700); err != nil {
		t.Fatal(err)
	}
	old := credsPath
	credsPath = path
	t.Cleanup(func() { credsPath = old })
}

func TestCredentialPipes(t *testing.T) {
	stub(t, `
case "$*" in
  '--version') echo 'systemd 251 (251.1)' ;;
  '--quiet has-tpm2') exit 0 ;;
  '--name=root-kek --with-key=tpm2 --tpm2-pcrs= encrypt - -'|\
  '--name=backup-key --with-key=host encrypt - -'|\
  '--name=root-kek-next --with-key=host+tpm2 --tpm2-pcrs=7+11 encrypt - -')
    printf '%s\n' "$1"
    cat ;;
  '--name='*' --newline=no decrypt - -')
    read -r name
    [ "$name" = "$1" ] && cat ;;
  *) exit 2 ;;
esac
`)
	ctx := t.Context()
	if !HasTPM(ctx) {
		t.Fatal("missed full TPM support")
	}
	for name, policy := range map[string]Policy{
		"root-kek": {"tpm2", ""}, "backup-key": {"host", ""}, "root-kek-next": {"host+tpm2", "7+11"},
	} {
		key := []byte(rand.Text())
		sealed, err := policy.Encrypt(ctx, name, key)
		if err != nil {
			t.Fatal(err)
		}
		got, err := Decrypt(ctx, name, sealed)
		if err != nil || !bytes.Equal(got, key) {
			t.Fatalf("wrong material for %s: %v", name, err)
		}
		if name == "root-kek-next" {
			if _, err := Decrypt(ctx, "root-kek", sealed); err == nil {
				t.Fatal("next credential promoted without resealing")
			}
		}
	}
}

func TestCredentialFailures(t *testing.T) {
	ctx := t.Context()
	p := Policy{WithKey: "tpm2"}
	key := []byte(rand.Text())
	for _, script := range []string{
		"cat; echo diagnostic >&2; exit 1",
		"cat >/dev/null",
		"cat >/dev/null; head -c 4097 /dev/zero",
	} {
		stub(t, `
case "$*" in
  '--version') echo 'systemd 252'; exit ;;
  '--quiet has-tpm2') exit 1 ;;
esac
`+script)
		if HasTPM(ctx) {
			t.Fatal("partial TPM support reported as full")
		}
		for _, op := range []func(context.Context, string, []byte) ([]byte, error){p.Encrypt, Decrypt} {
			out, err := op(ctx, "root-kek", key)
			if err == nil || out != nil || strings.Contains(err.Error(), string(key)) || strings.Contains(err.Error(), "diagnostic") {
				t.Fatal("child failure not contained")
			}
		}
	}
	stub(t, `if [ "$1" = --version ]; then echo 'systemd 251'; else cat; echo different; fi`)
	if out, err := p.Encrypt(ctx, "root-kek", key); out != nil || err == nil || !strings.Contains(err.Error(), "different key") {
		t.Fatal("accepted credential without confirming the round trip")
	}
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := p.Encrypt(canceled, "root-kek", key); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancellation: %v", err)
	}
}

func TestCredentialInputs(t *testing.T) {
	stub(t, "if [ \"$1\" = --version ]; then echo 'systemd 250'; else cat; fi")
	if _, err := (Policy{WithKey: "host"}).Encrypt(t.Context(), "backup-key", []byte(rand.Text())); err == nil {
		t.Fatal("accepted old systemd")
	}
	if _, err := Decrypt(t.Context(), "", []byte(rand.Text())); err == nil {
		t.Fatal("allowed unnamed credential")
	}
	for _, data := range [][]byte{nil, {}, make([]byte, maxSize+1)} {
		if _, err := Decrypt(t.Context(), "backup-key", data); err == nil {
			t.Fatal("accepted bad input size")
		}
	}
}

func TestInstalled(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "key-protection.conf")
	load := func() (*Policy, error) { return installed(path, dir, os.Geteuid()) }
	if p, err := load(); p != nil || err != nil {
		t.Fatalf("plain host: %v %v", p, err)
	}
	if err := os.WriteFile(filepath.Join(dir, "backup-key.cred"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := load(); err == nil {
		t.Fatal("accepted a partial conversion")
	}
	p := Policy{WithKey: "host+tpm2", PCRs: "7"}
	data, err := p.DropIn()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, data, 0o644); err != nil {
		t.Fatal(err)
	}
	if got, err := load(); err != nil || got == nil || *got != p {
		t.Fatalf("policy: %v %v", got, err)
	}
	if _, err := installed(path, dir, os.Geteuid()+1); err == nil {
		t.Fatal("accepted another owner's policy")
	}
	if err := os.Chmod(path, 0o664); err != nil {
		t.Fatal(err)
	}
	if _, err := load(); err == nil {
		t.Fatal("accepted a group-writable policy")
	}
	if err := os.Rename(path, path+".old"); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path+".old", 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(path+".old", path); err != nil {
		t.Fatal(err)
	}
	if _, err := load(); err == nil {
		t.Fatal("followed a symlink")
	}
}
