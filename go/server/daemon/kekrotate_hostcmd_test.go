// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build linux

package daemon

import (
	"bytes"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/varlatch/varlatch/go/lib/envelope"
	"github.com/varlatch/varlatch/go/lib/keyenv"
)

func keyLine() []byte {
	return []byte(hex.EncodeToString(envelope.GenerateKey()) + "\n")
}

func assertAbsent(t *testing.T, path, what string) {
	t.Helper()
	if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("%s: %v, want it absent", what, err)
	}
}

// TestKekRotateIdleAbortSurfacesRefusal: abort with no rotation in progress
// and a leftover root-kek.new, while root-kek does not hold the active
// version, refuses with the reason and names the kept root-kek.new, as
// finish does, instead of saying there is nothing to abort.
func TestKekRotateIdleAbortSurfacesRefusal(t *testing.T) {
	in := newInstall(t, "")
	r := start(t, in)
	r.stop(t)
	cfg := loadConfig(t, in)
	noSystemdHost(t, &rotationHost{})
	active, err := os.ReadFile(in.kekFile)
	if err != nil {
		t.Fatal(err)
	}
	newPath := in.kekFile + ".new"
	if err := os.WriteFile(newPath, active, 0o400); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(in.kekFile, keyLine(), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, image := range []bool{false, true} {
		marker := ""
		if image {
			marker = "1"
		}
		t.Setenv(keyenv.ImageMarker, marker)
		var out, errBuf bytes.Buffer
		code := runKekRotateAbort(cfg, in.conf, nil, &out, &errBuf)
		if code == ExitOK || !strings.Contains(errBuf.String(), "holds the active Root KEK version 1; nothing was removed") || !strings.Contains(errBuf.String(), newPath+", left by an interrupted finish, was kept") || strings.Contains(errBuf.String(), "nothing to abort") {
			t.Fatalf("image=%v idle abort = %d out=%q err=%q, want the refusal naming %s", image, code, out.String(), errBuf.String(), newPath)
		}
		if got, err := os.ReadFile(newPath); err != nil || !bytes.Equal(got, active) {
			t.Fatalf("image=%v root-kek.new after the refusal: err=%v, want it kept", image, err)
		}
	}
}

// TestKekRotateFinishRefusesSymlinkPrimary: on a host, finish's copy refuses
// a root-kek that is a symlink (the rename would replace the link, not its
// target) and changes nothing.
func TestKekRotateFinishRefusesSymlinkPrimary(t *testing.T) {
	in := newInstall(t, "")
	r := start(t, in)
	r.stop(t)
	cfg := loadConfig(t, in)
	k1 := readKeyHex(t, in.kekFile)
	seedTestOrgs(t, in, k1, 1, "org_sl1")
	noSystemdHost(t, &rotationHost{})
	escrow := filepath.Join(t.TempDir(), "escrow")
	var out, errBuf bytes.Buffer
	if code := runKekRotateBegin(cfg, in.conf, []string{"--out", escrow}, nil, &out, &errBuf); code != ExitOK {
		t.Fatalf("begin = %d err=%q", code, errBuf.String())
	}
	k2 := readKeyHex(t, escrow)
	r = start(t, in)
	out.Reset()
	errBuf.Reset()
	if code := runKekRotateRun(cfg, in.conf, nil, &out, &errBuf); code != ExitOK {
		t.Fatalf("run = %d err=%q", code, errBuf.String())
	}
	r.stop(t)

	rawPrimary, err := os.ReadFile(in.kekFile)
	if err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(t.TempDir(), "root-kek-elsewhere")
	if err := os.WriteFile(target, rawPrimary, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(in.kekFile); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, in.kekFile); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	errBuf.Reset()
	if code := runKekRotateFinish(cfg, in.conf, []string{"--confirm-no-offhost-backup"}, nil, &out, &errBuf); code == ExitOK || !strings.Contains(errBuf.String(), "is a symlink, not a regular key file") {
		t.Fatalf("finish with root-kek a symlink = %d out=%q err=%q, want a refusal", code, out.String(), errBuf.String())
	}
	if info, err := os.Lstat(in.kekFile); err != nil || info.Mode()&os.ModeSymlink == 0 {
		t.Fatalf("root-kek after the refusal: %v, want the symlink kept", err)
	}
	if got, err := os.ReadFile(target); err != nil || !bytes.Equal(got, rawPrimary) {
		t.Fatalf("the symlink's target changed: %v", err)
	}
	if got := readKeyHex(t, cfg.NextRootKEKFile()); !bytes.Equal(got, k2) {
		t.Fatal("root-kek-next changed by the refusal")
	}
	assertAbsent(t, in.kekFile+".new", "root-kek.new after the refusal")

	// A regular root-kek is replaced.
	if err := os.Remove(in.kekFile); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(in.kekFile, rawPrimary, 0o600); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	errBuf.Reset()
	if code := runKekRotateFinish(cfg, in.conf, []string{"--confirm-no-offhost-backup"}, nil, &out, &errBuf); code != ExitOK {
		t.Fatalf("finish with a regular root-kek = %d err=%q", code, errBuf.String())
	}
	if got := readKeyHex(t, in.kekFile); !bytes.Equal(got, k2) {
		t.Fatal("root-kek does not hold version 2 after finish")
	}
}

// TestKekRotateFinishedBranchChecksPrimary: after a finished rotation, finish
// reports success or asks for a restart only while root-kek holds the active
// version, read now; otherwise it refuses, on a host and in the image, and
// keeps a leftover root-kek.new (here the one copy of the active key). Once
// root-kek holds it again, finish reports the rotation finished and removes
// root-kek.new.
func TestKekRotateFinishedBranchChecksPrimary(t *testing.T) {
	in := newInstall(t, "")
	r := start(t, in)
	r.stop(t)
	cfg := loadConfig(t, in)
	k1 := readKeyHex(t, in.kekFile)
	seedTestOrgs(t, in, k1, 1, "org_fb1")
	noSystemdHost(t, &rotationHost{})
	escrow := filepath.Join(t.TempDir(), "escrow")
	var out, errBuf bytes.Buffer
	if code := runKekRotateBegin(cfg, in.conf, []string{"--out", escrow}, nil, &out, &errBuf); code != ExitOK {
		t.Fatalf("begin = %d err=%q", code, errBuf.String())
	}
	r = start(t, in)
	out.Reset()
	errBuf.Reset()
	if code := runKekRotateRun(cfg, in.conf, nil, &out, &errBuf); code != ExitOK {
		t.Fatalf("run = %d err=%q", code, errBuf.String())
	}
	r.stop(t)
	out.Reset()
	errBuf.Reset()
	if code := runKekRotateFinish(cfg, in.conf, []string{"--confirm-no-offhost-backup"}, nil, &out, &errBuf); code != ExitOK {
		t.Fatalf("finish = %d err=%q", code, errBuf.String())
	}
	active, err := os.ReadFile(in.kekFile)
	if err != nil {
		t.Fatal(err)
	}

	// root-kek loses the active key; the only copy is a staged root-kek.new.
	newPath := in.kekFile + ".new"
	if err := os.WriteFile(newPath, active, 0o400); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(in.kekFile, keyLine(), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, image := range []bool{false, true} {
		marker := ""
		if image {
			marker = "1"
		}
		t.Setenv(keyenv.ImageMarker, marker)
		out.Reset()
		errBuf.Reset()
		if code := runKekRotateFinish(cfg, in.conf, []string{"--confirm-no-offhost-backup"}, nil, &out, &errBuf); code == ExitOK || !strings.Contains(errBuf.String(), "holds the active Root KEK version 2; nothing was removed") {
			t.Fatalf("image=%v finish with root-kek not holding version 2 = %d out=%q err=%q, want a refusal", image, code, out.String(), errBuf.String())
		}
		if strings.Contains(out.String(), "already") || strings.Contains(strings.ToLower(out.String()), "restart") {
			t.Fatalf("image=%v finish reported success or asked for a restart: %q", image, out.String())
		}
		if got, err := os.ReadFile(newPath); err != nil || !bytes.Equal(got, active) {
			t.Fatalf("image=%v root-kek.new after the refusal: err=%v, want it kept", image, err)
		}
	}

	t.Setenv(keyenv.ImageMarker, "")
	if err := os.WriteFile(in.kekFile, active, 0o600); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	errBuf.Reset()
	if code := runKekRotateFinish(cfg, in.conf, []string{"--confirm-no-offhost-backup"}, nil, &out, &errBuf); code != ExitOK {
		t.Fatalf("finish with root-kek holding version 2 = %d out=%q err=%q", code, out.String(), errBuf.String())
	}
	assertAbsent(t, newPath, "root-kek.new once root-kek holds the active version")
}

// TestKekRotateAbortRefusalKeepsLeftoverNew: abort of a pending rotation
// removes a leftover root-kek.new only once a key file is known to hold the
// active version. With root-kek changed (and root-kek-next holding the
// pending key) abort refuses, and root-kek.new, here the one copy of the
// active key, is kept.
func TestKekRotateAbortRefusalKeepsLeftoverNew(t *testing.T) {
	in := newInstall(t, "")
	r := start(t, in)
	r.stop(t)
	cfg := loadConfig(t, in)
	noSystemdHost(t, &rotationHost{})
	var out, errBuf bytes.Buffer
	if code := runKekRotateBegin(cfg, in.conf, []string{"--out", filepath.Join(t.TempDir(), "escrow")}, nil, &out, &errBuf); code != ExitOK {
		t.Fatalf("begin = %d err=%q", code, errBuf.String())
	}
	active, err := os.ReadFile(in.kekFile)
	if err != nil {
		t.Fatal(err)
	}
	newPath := in.kekFile + ".new"
	if err := os.WriteFile(newPath, active, 0o400); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(in.kekFile, keyLine(), 0o600); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	errBuf.Reset()
	if code := runKekRotateAbort(cfg, in.conf, nil, &out, &errBuf); code == ExitOK || !strings.Contains(errBuf.String(), "neither root-kek nor root-kek-next opens it") {
		t.Fatalf("abort with root-kek not holding version 1 = %d out=%q err=%q, want a refusal", code, out.String(), errBuf.String())
	}
	if got, err := os.ReadFile(newPath); err != nil || !bytes.Equal(got, active) {
		t.Fatalf("root-kek.new after the refusal: err=%v, want it kept", err)
	}
}
