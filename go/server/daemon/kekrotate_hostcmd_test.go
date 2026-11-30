// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build linux

package daemon

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/varlatch/varlatch/go/lib/envelope"
	"github.com/varlatch/varlatch/go/lib/keyenv"
)

// hostChain returns the host command chain printed in out (its first line
// starts with "  sudo " or "  ( set", each line but the last ends with &&),
// ready to run in bash on the test's files: without sudo, and without
// install's owner flags (the test does not run as root).
func hostChain(t *testing.T, out string) string {
	t.Helper()
	var lines []string
	for _, l := range strings.Split(out, "\n") {
		if len(lines) == 0 && !strings.HasPrefix(l, "  sudo ") && !strings.HasPrefix(l, "  ( set") {
			continue
		}
		lines = append(lines, strings.TrimSpace(l))
		if !strings.HasSuffix(l, "&&") {
			break
		}
	}
	if len(lines) == 0 {
		t.Fatalf("output = %q, want a host command chain", out)
	}
	chain := strings.Join(lines, "\n")
	chain = strings.ReplaceAll(chain, "sudo ", "")
	return strings.ReplaceAll(chain, "-o 65532 -g 65532 ", "")
}

func runChain(t *testing.T, chain string) error {
	t.Helper()
	b, err := exec.Command("bash", "-c", chain).CombinedOutput()
	if err != nil {
		t.Logf("chain stopped: %v %s", err, b)
	}
	return err
}

func keyLine() []byte {
	return []byte(hex.EncodeToString(envelope.GenerateKey()) + "\n")
}

func assertAbsent(t *testing.T, path, what string) {
	t.Helper()
	if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("%s: %v, want it absent", what, err)
	}
}

// TestKekRotateHostDigestCheckFailsWhenCatFails: the printed check fails
// when `cat` fails, even when the bytes hashed before the failure (here the
// salt alone, the digest of an empty file) match the digest.
func TestKekRotateHostDigestCheckFailsWhenCatFails(t *testing.T) {
	dir := t.TempDir()
	salt := rand.Text()
	empty := filepath.Join(dir, "empty")
	if err := os.WriteFile(empty, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	digest := saltedDigest(salt, nil)
	run := func(path string) error {
		line := strings.TrimSuffix(strings.ReplaceAll(hostDigestCheck(salt, path, digest), "sudo ", ""), " &&")
		return exec.Command("bash", "-c", line).Run()
	}
	if err := run(empty); err != nil {
		t.Fatalf("check of the file it was made for: %v, want it to pass", err)
	}
	if err := run(filepath.Join(dir, "missing")); err == nil {
		t.Fatal("check passed although cat failed")
	}
}

// TestKekRotateImageAbortReplayAfterLaterRotation: abort's host command in
// the image is bound to the root-kek-next abort read. Run after a later
// rotation put a new key in root-kek-next (root-kek unchanged), it stops and
// deletes nothing; on the files it was printed for, it deletes the file.
func TestKekRotateImageAbortReplayAfterLaterRotation(t *testing.T) {
	t.Setenv(keyenv.ImageMarker, "1")
	in := newInstall(t, "")
	r := start(t, in)
	r.stop(t)
	cfg := loadConfig(t, in)
	nextPath := cfg.NextRootKEKFile()
	aborted := keyLine()
	if err := os.WriteFile(nextPath, aborted, 0o600); err != nil {
		t.Fatal(err)
	}
	var out, errBuf bytes.Buffer
	if code := runKekRotateBegin(cfg, in.conf, []string{"--confirm-escrow"}, nil, &out, &errBuf); code != ExitOK {
		t.Fatalf("image begin = %d err=%q", code, errBuf.String())
	}
	out.Reset()
	errBuf.Reset()
	if code := runKekRotateAbort(cfg, in.conf, nil, &out, &errBuf); code != ExitOK {
		t.Fatalf("image abort = %d err=%q", code, errBuf.String())
	}
	chain := hostChain(t, out.String())
	if !strings.HasSuffix(chain, "rm "+nextPath) {
		t.Fatalf("abort's chain = %q, want it to end removing %s", chain, nextPath)
	}
	primary, err := os.ReadFile(in.kekFile)
	if err != nil {
		t.Fatal(err)
	}

	// The operator did not run it; a later rotation begins with a fresh key.
	later := keyLine()
	if err := os.WriteFile(nextPath, later, 0o600); err != nil {
		t.Fatal(err)
	}
	fresh := time.Now().Add(2 * time.Second)
	if err := os.Chtimes(nextPath, fresh, fresh); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	errBuf.Reset()
	if code := runKekRotateBegin(cfg, in.conf, []string{"--confirm-escrow"}, nil, &out, &errBuf); code != ExitOK {
		t.Fatalf("later image begin = %d err=%q", code, errBuf.String())
	}

	if err := runChain(t, chain); err == nil {
		t.Fatal("the old abort command ran to the end after a later rotation")
	}
	if got, err := os.ReadFile(nextPath); err != nil || !bytes.Equal(got, later) {
		t.Fatalf("root-kek-next after the replay: err=%v, want the later rotation's key kept", err)
	}
	if got, err := os.ReadFile(in.kekFile); err != nil || !bytes.Equal(got, primary) {
		t.Fatalf("root-kek changed by the replay: %v", err)
	}

	// On the files it was printed for, it deletes root-kek-next.
	if err := os.WriteFile(nextPath, aborted, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := runChain(t, chain); err != nil {
		t.Fatalf("abort's command on the files it was printed for: %v", err)
	}
	assertAbsent(t, nextPath, "root-kek-next after abort's command")
}

// TestKekRotateImageAbortNextAlreadyGone: when root-kek-next is already gone
// on the host, the image's abort says so and prints no command.
func TestKekRotateImageAbortNextAlreadyGone(t *testing.T) {
	t.Setenv(keyenv.ImageMarker, "1")
	in := newInstall(t, "")
	r := start(t, in)
	r.stop(t)
	cfg := loadConfig(t, in)
	nextPath := cfg.NextRootKEKFile()
	if err := os.WriteFile(nextPath, keyLine(), 0o600); err != nil {
		t.Fatal(err)
	}
	var out, errBuf bytes.Buffer
	if code := runKekRotateBegin(cfg, in.conf, []string{"--confirm-escrow"}, nil, &out, &errBuf); code != ExitOK {
		t.Fatalf("image begin = %d err=%q", code, errBuf.String())
	}
	if err := os.Remove(nextPath); err != nil {
		t.Fatal(err)
	}
	plan, err := imageHostCommands(cfg)
	if err != nil || !plan.nextAbsent || plan.fromNext || len(plan.cmds) != 0 {
		t.Fatalf("imageHostCommands with root-kek-next gone = %+v, %v; want nextAbsent and no commands", plan, err)
	}
	out.Reset()
	errBuf.Reset()
	if code := runKekRotateAbort(cfg, in.conf, nil, &out, &errBuf); code != ExitOK {
		t.Fatalf("image abort = %d err=%q", code, errBuf.String())
	}
	if !strings.Contains(out.String(), nextPath+" is already gone on the host") || strings.Contains(out.String(), "rm ") || strings.Contains(out.String(), "sha256sum") {
		t.Fatalf("image abort with root-kek-next gone = %q, want it to say so and print no command", out.String())
	}
}

// TestKekRotateImageFinishChainRefusesSymlinkOrDirectory: finish's host
// command in the image stops before it stages anything when root-kek is a
// symlink or a directory, and replaces a regular root-kek with `mv -T`.
func TestKekRotateImageFinishChainRefusesSymlinkOrDirectory(t *testing.T) {
	t.Setenv(keyenv.ImageMarker, "1")
	in := newInstall(t, "")
	r := start(t, in)
	r.stop(t)
	k1 := readKeyHex(t, in.kekFile)
	seedTestOrgs(t, in, k1, 1, "org_mv1")
	cfg := loadConfig(t, in)
	nextPath := cfg.NextRootKEKFile()
	k2 := envelope.GenerateKey()
	if err := os.WriteFile(nextPath, []byte(hex.EncodeToString(k2)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	var out, errBuf bytes.Buffer
	if code := Admin([]string{"kek", "rotate", "begin", "--confirm-escrow", "--custody-method", "copy", "--config", in.conf}, &out, &errBuf); code != ExitOK {
		t.Fatalf("image begin = %d err=%q", code, errBuf.String())
	}
	r = start(t, in)
	out.Reset()
	errBuf.Reset()
	if code := Admin([]string{"kek", "rotate", "run", "--config", in.conf}, &out, &errBuf); code != ExitOK {
		t.Fatalf("image run = %d err=%q", code, errBuf.String())
	}
	out.Reset()
	errBuf.Reset()
	if code := Admin([]string{"kek", "rotate", "finish", "--confirm-no-offhost-backup", "--config", in.conf}, &out, &errBuf); code != ExitOK {
		t.Fatalf("image finish = %d err=%q", code, errBuf.String())
	}
	r.stop(t)
	chain := hostChain(t, out.String())
	newPath := in.kekFile + ".new"
	rawPrimary, err := os.ReadFile(in.kekFile)
	if err != nil {
		t.Fatal(err)
	}
	untouched := func(what string) {
		t.Helper()
		assertAbsent(t, newPath, "root-kek.new after "+what)
		if _, err := os.Stat(nextPath); err != nil {
			t.Fatalf("root-kek-next after %s: %v, want it kept", what, err)
		}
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
	if err := runChain(t, chain); err == nil {
		t.Fatal("finish's command ran to the end with root-kek a symlink")
	}
	if info, err := os.Lstat(in.kekFile); err != nil || info.Mode()&os.ModeSymlink == 0 {
		t.Fatalf("root-kek after the symlink refusal: %v, want the symlink kept", err)
	}
	if got, err := os.ReadFile(target); err != nil || !bytes.Equal(got, rawPrimary) {
		t.Fatalf("the symlink's target changed: %v", err)
	}
	untouched("the symlink refusal")

	if err := os.Remove(in.kekFile); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(in.kekFile, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := runChain(t, chain); err == nil {
		t.Fatal("finish's command ran to the end with root-kek a directory")
	}
	if info, err := os.Lstat(in.kekFile); err != nil || !info.IsDir() {
		t.Fatalf("root-kek after the directory refusal: %v, want the directory kept", err)
	}
	untouched("the directory refusal")

	if err := os.Remove(in.kekFile); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(in.kekFile, rawPrimary, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := runChain(t, chain); err != nil {
		t.Fatalf("finish's command on a regular root-kek: %v", err)
	}
	if got := readKeyHex(t, in.kekFile); !bytes.Equal(got, k2) {
		t.Fatal("root-kek does not hold version 2 after finish's command")
	}
	assertAbsent(t, nextPath, "root-kek-next after finish's command")
	assertAbsent(t, newPath, "root-kek.new after finish's command")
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
	if code := runKekRotateFinish(cfg, in.conf, []string{"--confirm-no-offhost-backup"}, nil, &out, &errBuf); code == ExitOK || !strings.Contains(errBuf.String(), "is a symlink or a directory") {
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
