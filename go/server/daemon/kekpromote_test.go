// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build linux

package daemon

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/varlatch/varlatch/go/lib/envelope"
	"github.com/varlatch/varlatch/go/lib/keyenv"
	"github.com/varlatch/varlatch/go/server/config"
	"github.com/varlatch/varlatch/go/server/kek"
)

// promoteFixture is an image installation switched to Root KEK version 2
// and stopped: root-kek holds version 1 (retired), root-kek-next version 2
// (active). Promote never changes the database, so one fixture serves
// every case: set puts the key files in a state, and each case runs
// promote on it.
type promoteFixture struct {
	in       install
	cfg      *config.Config
	k1, k2   []byte // key file lines
	next     string
	trace    []string
	hookHost rotationHost
}

func newPromoteFixture(t *testing.T) *promoteFixture {
	t.Helper()
	t.Setenv(keyenv.ImageMarker, "1")
	in := newInstall(t, "")
	r := start(t, in)
	r.stop(t)
	seedTestOrgs(t, in, readKeyHex(t, in.kekFile), 1, "org_pr1")
	cfg := loadConfig(t, in)
	k2 := []byte(hex.EncodeToString(envelope.GenerateKey()) + "\n")
	if err := os.WriteFile(cfg.NextRootKEKFile(), k2, 0o400); err != nil {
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
	r.stop(t)
	k1, err := os.ReadFile(in.kekFile)
	if err != nil {
		t.Fatal(err)
	}
	f := &promoteFixture{in: in, cfg: cfg, k1: k1, k2: k2, next: cfg.NextRootKEKFile()}
	origHost := kekRotateHost
	t.Cleanup(func() { kekRotateHost = origHost })
	kekRotateHost = func() *rotationHost {
		h := f.hookHost
		h.fileTrace = func(s string) { f.trace = append(f.trace, s) }
		return &h
	}
	return f
}

// set replaces the key files: root-kek and root-kek-next with primary and
// next (nil: absent), and no leftover copy.
func (f *promoteFixture) set(t *testing.T, primary, next []byte) {
	t.Helper()
	for _, p := range append([]string{f.in.kekFile, f.next, f.in.kekFile + ".new"}, kek.StagedFiles(f.in.kekFile)...) {
		if err := os.RemoveAll(p); err != nil {
			t.Fatal(err)
		}
	}
	if primary != nil {
		if err := os.WriteFile(f.in.kekFile, primary, 0o400); err != nil {
			t.Fatal(err)
		}
	}
	if next != nil {
		if err := os.WriteFile(f.next, next, 0o400); err != nil {
			t.Fatal(err)
		}
	}
	f.trace = nil
	f.hookHost = rotationHost{}
}

// promote runs `admin kek promote` with args, adding the backup
// confirmation the fixture's finish would carry (it has no off-host
// destination) unless args hold --abort.
func (f *promoteFixture) promote(t *testing.T, args ...string) (int, string, string) {
	t.Helper()
	if !slices.Contains(args, "--abort") {
		args = append(args, "--confirm-no-offhost-backup")
	}
	return f.promoteRaw(t, f.cfg, args...)
}

func (f *promoteFixture) promoteRaw(t *testing.T, cfg *config.Config, args ...string) (int, string, string) {
	t.Helper()
	var out, errBuf bytes.Buffer
	code := runKekPromote(cfg, args, &out, &errBuf)
	return code, out.String(), errBuf.String()
}

// abort runs `admin kek promote --abort` bound to root-kek-next as it is
// now, as the command `rotate abort` printed for it would be.
func (f *promoteFixture) abort(t *testing.T) (int, string, string) {
	t.Helper()
	return f.promote(t, "--abort", "--next-fingerprint", f.fingerprint(t))
}

// fingerprint is nextFingerprint of root-kek-next as it is now.
func (f *promoteFixture) fingerprint(t *testing.T) string {
	t.Helper()
	raw, err := os.ReadFile(f.next)
	if errors.Is(err, os.ErrNotExist) {
		raw = nil
	} else if err != nil {
		t.Fatal(err)
	}
	return nextFingerprint(testInstallationID(t, f.cfg), raw)
}

// testInstallationID reads the installation's ID from its database.
func testInstallationID(t *testing.T, cfg *config.Config) string {
	t.Helper()
	conn, err := openReadOnly(cfg)
	if err != nil || conn == nil {
		t.Fatalf("open the database: %v", err)
	}
	defer conn.Close()
	inst, _, _, err := kek.ReadVersions(t.Context(), conn)
	if err != nil {
		t.Fatal(err)
	}
	return inst.ID
}

// holdKeyDirLock takes the key directory's lock as another promotion
// would, until the test ends or the returned function is called.
func holdKeyDirLock(t *testing.T, dir string) func() {
	t.Helper()
	fd, err := syscall.Open(dir, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	if err := syscall.Flock(fd, syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		t.Fatal(err)
	}
	var once bool
	release := func() {
		if !once {
			once = true
			_ = syscall.Close(fd)
		}
	}
	t.Cleanup(release)
	return release
}

// unchanged fails unless path holds exactly want (nil: absent), and is
// not a symlink.
func unchanged(t *testing.T, path string, want []byte, what string) {
	t.Helper()
	if want == nil {
		assertAbsent(t, path, what)
		return
	}
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() {
		t.Fatalf("%s: %v %v, want a regular file", what, info, err)
	}
	if got, err := os.ReadFile(path); err != nil || !bytes.Equal(got, want) {
		t.Fatalf("%s: %q %v, want %q", what, got, err, want)
	}
}

// promoted fails unless root-kek holds version 2 and nothing else is left.
func (f *promoteFixture) promoted(t *testing.T, what string) {
	t.Helper()
	unchanged(t, f.in.kekFile, f.k2, "root-kek after "+what)
	assertAbsent(t, f.next, "root-kek-next after "+what)
	assertAbsent(t, f.in.kekFile+".new", "root-kek.new after "+what)
	if staged := kek.StagedFiles(f.in.kekFile); len(staged) != 0 {
		t.Fatalf("staged copies after %s: %v", what, staged)
	}
}

// TestKekPromote runs `admin kek promote` in every state of the key files.
func TestKekPromote(t *testing.T) {
	f := newPromoteFixture(t)
	random := func() []byte { return []byte(hex.EncodeToString(envelope.GenerateKey()) + "\n") }

	t.Run("copies root-kek-next, fsyncs the directory before the unlink", func(t *testing.T) {
		f.set(t, f.k1, f.k2)
		code, out, errOut := f.promote(t)
		if code != ExitOK || !strings.Contains(out, "Installed the active Root KEK version 2") {
			t.Fatalf("promote = %d out=%q err=%q", code, out, errOut)
		}
		f.promoted(t, "promote")
		if info, err := os.Stat(f.in.kekFile); err != nil || info.Mode().Perm() != 0o400 {
			t.Fatalf("root-kek mode = %v (%v), want root-kek's 0400", info.Mode().Perm(), err)
		}
		// The staged copy is written and fsynced, renamed over root-kek,
		// the directory fsynced, and only then is root-kek-next unlinked
		// and the directory fsynced again.
		if len(f.trace) != 6 || !strings.HasPrefix(f.trace[0], "write root-kek.staged.") {
			t.Fatalf("steps = %q", f.trace)
		}
		staged := strings.TrimPrefix(f.trace[0], "write ")
		want := []string{"write " + staged, "sync " + staged, "rename " + staged + " root-kek", "sync-dir", "unlink root-kek-next", "sync-dir"}
		if !slices.Equal(f.trace, want) {
			t.Fatalf("steps = %q, want %q", f.trace, want)
		}
	})

	t.Run("idempotent", func(t *testing.T) {
		f.set(t, f.k2, nil)
		code, out, errOut := f.promote(t)
		if code != ExitOK || !strings.Contains(out, "nothing to do") || len(f.trace) != 0 {
			t.Fatalf("promote when done = %d out=%q err=%q steps=%q", code, out, errOut, f.trace)
		}
		f.promoted(t, "a second promote")
	})

	t.Run("crash between rename and unlink", func(t *testing.T) {
		// Both files hold version 2: the state a crash right after the
		// rename leaves.
		f.set(t, f.k2, f.k2)
		code, out, errOut := f.promote(t)
		if code != ExitOK {
			t.Fatalf("promote = %d out=%q err=%q", code, out, errOut)
		}
		if want := []string{"unlink root-kek-next", "sync-dir"}; !slices.Equal(f.trace, want) {
			t.Fatalf("steps = %q, want %q", f.trace, want)
		}
		f.promoted(t, "promote")
	})

	t.Run("crash after staging, then a partial staged file", func(t *testing.T) {
		f.set(t, f.k1, f.k2)
		f.hookHost.afterWriteNew = func() error { return errors.New("injected crash after staging") }
		if code, out, errOut := f.promote(t); code == ExitOK {
			t.Fatalf("promote through a crash = %d out=%q err=%q", code, out, errOut)
		}
		staged := kek.StagedFiles(f.in.kekFile)
		if len(staged) != 1 {
			t.Fatalf("staged copies after the crash: %v, want one", staged)
		}
		unchanged(t, staged[0], f.k2, "the staged copy")
		unchanged(t, f.in.kekFile, f.k1, "root-kek before the rename")
		unchanged(t, f.next, f.k2, "root-kek-next")
		// A second, partial staged copy (a crash during its write).
		if err := os.WriteFile(kek.StagedPrefix(f.in.kekFile)+"partial", f.k2[:10], 0o400); err != nil {
			t.Fatal(err)
		}
		f.hookHost = rotationHost{}
		code, out, errOut := f.promote(t)
		if code != ExitOK || strings.Count(out, "Removed the leftover") != 2 {
			t.Fatalf("promote again = %d out=%q err=%q", code, out, errOut)
		}
		f.promoted(t, "promote again")
	})

	t.Run("refuses a symlink at each key path", func(t *testing.T) {
		target := filepath.Join(t.TempDir(), "elsewhere")
		for _, name := range []string{"root-kek", "root-kek-next", "root-kek.new", "root-kek.staged.link"} {
			f.set(t, f.k1, f.k2)
			_ = os.Remove(target)
			if err := os.WriteFile(target, f.k2, 0o400); err != nil {
				t.Fatal(err)
			}
			link := filepath.Join(filepath.Dir(f.in.kekFile), name)
			_ = os.Remove(link)
			if err := os.Symlink(target, link); err != nil {
				t.Fatal(err)
			}
			code, out, errOut := f.promote(t)
			if code == ExitOK || !strings.Contains(errOut, link+" is a symlink, not a regular key file; nothing was changed") {
				t.Fatalf("%s a symlink: promote = %d out=%q err=%q, want a refusal", name, code, out, errOut)
			}
			if len(f.trace) != 0 {
				t.Fatalf("%s a symlink: steps %q, want none", name, f.trace)
			}
			unchanged(t, target, f.k2, "the symlink's target")
			if info, err := os.Lstat(link); err != nil || info.Mode()&os.ModeSymlink == 0 {
				t.Fatalf("%s after the refusal: %v, want the symlink kept", name, err)
			}
			if name != "root-kek" {
				unchanged(t, f.in.kekFile, f.k1, "root-kek after the refusal")
			}
			if name != "root-kek-next" {
				unchanged(t, f.next, f.k2, "root-kek-next after the refusal")
			}
		}
	})

	t.Run("refuses a FIFO or a directory, without blocking", func(t *testing.T) {
		for _, name := range []string{"root-kek", "root-kek-next", "root-kek.new", "root-kek.staged.fifo"} {
			for _, kind := range []string{"FIFO", "directory"} {
				f.set(t, f.k1, f.k2)
				p := filepath.Join(filepath.Dir(f.in.kekFile), name)
				_ = os.Remove(p)
				var err error
				if kind == "FIFO" {
					err = syscall.Mkfifo(p, 0o600)
				} else {
					err = os.Mkdir(p, 0o700)
				}
				if err != nil {
					t.Fatal(err)
				}
				type res struct {
					code        int
					out, errOut string
				}
				done := make(chan res, 1)
				go func() {
					code, out, errOut := f.promote(t)
					done <- res{code, out, errOut}
				}()
				var r res
				select {
				case r = <-done:
				case <-time.After(15 * time.Second):
					t.Fatalf("promote blocked on a %s at %s", kind, name)
				}
				wantKind := "a named pipe (FIFO)"
				if kind == "directory" {
					wantKind = "a directory"
				}
				if r.code == ExitOK || !strings.Contains(r.errOut, p+" is "+wantKind+", not a regular key file") || len(f.trace) != 0 {
					t.Fatalf("%s a %s: promote = %d out=%q err=%q steps=%q, want a refusal", name, kind, r.code, r.out, r.errOut, f.trace)
				}
				if name != "root-kek" {
					unchanged(t, f.in.kekFile, f.k1, "root-kek after the refusal")
				}
				if name != "root-kek-next" {
					unchanged(t, f.next, f.k2, "root-kek-next after the refusal")
				}
				_ = os.RemoveAll(p)
			}
		}
	})

	t.Run("refuses when neither file holds the active version", func(t *testing.T) {
		other := random()
		for _, abort := range []bool{false, true} {
			// root-kek holds the aborted key (none of the
			// installation's versions), not the retired version 1.
			f.set(t, other, random())
			// A leftover holding version 2 is kept and named.
			newPath := f.in.kekFile + ".new"
			if err := os.WriteFile(newPath, f.k2, 0o400); err != nil {
				t.Fatal(err)
			}
			nextKey, _ := os.ReadFile(f.next)
			var code int
			var out, errOut string
			if abort {
				code, out, errOut = f.abort(t)
			} else {
				code, out, errOut = f.promote(t)
			}
			if code == ExitOK || !strings.Contains(errOut, "neither "+f.in.kekFile+" nor "+f.next+" holds the active Root KEK version 2; nothing was removed") || !strings.Contains(errOut, newPath+", left by an interrupted finish, was kept") {
				t.Fatalf("promote (abort %v) with neither file holding version 2 = %d out=%q err=%q, want a refusal", abort, code, out, errOut)
			}
			if len(f.trace) != 0 {
				t.Fatalf("promote (abort %v): steps %q, want none", abort, f.trace)
			}
			unchanged(t, f.in.kekFile, other, "root-kek")
			unchanged(t, f.next, nextKey, "root-kek-next")
			unchanged(t, newPath, f.k2, "root-kek.new")
		}
		// root-kek-next missing too.
		f.set(t, other, nil)
		if code, out, errOut := f.abort(t); code == ExitOK || !strings.Contains(errOut, "holds the active Root KEK version 2; nothing was removed") {
			t.Fatalf("promote with root-kek-next missing = %d out=%q err=%q, want a refusal", code, out, errOut)
		}
		unchanged(t, f.in.kekFile, other, "root-kek")
	})

	t.Run("keeps a root-kek-next that is not the active key unless --abort", func(t *testing.T) {
		other := random()
		f.set(t, f.k2, other)
		code, out, errOut := f.promote(t)
		if code == ExitOK || !strings.Contains(errOut, "it was kept and nothing was changed") || !strings.Contains(errOut, "admin kek promote --abort") {
			t.Fatalf("promote with a stray root-kek-next = %d out=%q err=%q, want a refusal", code, out, errOut)
		}
		unchanged(t, f.next, other, "root-kek-next")
		code, out, errOut = f.abort(t)
		if code != ExitOK || !strings.Contains(out, "removed "+f.next) {
			t.Fatalf("promote --abort = %d out=%q err=%q", code, out, errOut)
		}
		if want := []string{"unlink root-kek-next", "sync-dir"}; !slices.Equal(f.trace, want) {
			t.Fatalf("steps = %q, want %q", f.trace, want)
		}
		f.promoted(t, "promote --abort")
	})

	t.Run("refuses a root-kek-next changed before the copy", func(t *testing.T) {
		other := random()
		f.set(t, f.k1, f.k2)
		f.hookHost.beforeReplacePrimary = func() error {
			if err := os.Remove(f.next); err != nil {
				return err
			}
			return os.WriteFile(f.next, other, 0o400)
		}
		code, out, errOut := f.promote(t)
		if code == ExitOK || !strings.Contains(errOut, "does not hold the active Root KEK version 2 (it changed since this command read it)") {
			t.Fatalf("promote with root-kek-next changed = %d out=%q err=%q", code, out, errOut)
		}
		unchanged(t, f.in.kekFile, f.k1, "root-kek")
		unchanged(t, f.next, other, "root-kek-next")
		if staged := kek.StagedFiles(f.in.kekFile); len(staged) != 0 {
			t.Fatalf("staged copies: %v", staged)
		}
	})

	t.Run("refuses while a rotation is in flight", func(t *testing.T) {
		f.set(t, f.k2, nil)
		fresh := random()
		if err := os.WriteFile(f.next, fresh, 0o400); err != nil {
			t.Fatal(err)
		}
		later := time.Now().Add(2 * time.Second)
		if err := os.Chtimes(f.next, later, later); err != nil {
			t.Fatal(err)
		}
		var out, errBuf bytes.Buffer
		if code := runKekRotateBegin(f.cfg, f.in.conf, []string{"--confirm-escrow"}, nil, &out, &errBuf); code != ExitOK {
			t.Fatalf("begin = %d err=%q", code, errBuf.String())
		}
		for _, args := range [][]string{nil, {"--abort", "--next-fingerprint", f.fingerprint(t)}} {
			code, o, errOut := f.promote(t, args...)
			if code == ExitOK || !strings.Contains(errOut, "Root KEK version 3 is pending: no key file was changed") {
				t.Fatalf("promote %v during a pending rotation = %d out=%q err=%q", args, code, o, errOut)
			}
			unchanged(t, f.next, fresh, "the pending key")
		}
	})
}

// TestKekPromoteImageOnly: on a host, promote refuses and points to
// `rotate finish` and `rotate abort`, which change the key files in order
// with the systemd drop-in and the restart.
func TestKekPromoteImageOnly(t *testing.T) {
	f := newPromoteFixture(t)
	f.set(t, f.k1, f.k2)
	t.Setenv(keyenv.ImageMarker, "")
	for _, args := range [][]string{{"--confirm-no-offhost-backup"}, {"--abort", "--next-fingerprint", f.fingerprint(t)}} {
		code, out, errOut := f.promoteRaw(t, f.cfg, args...)
		if code == ExitOK || !strings.Contains(errOut, "promote runs only in the container image") || !strings.Contains(errOut, "`varlatchd admin kek rotate finish` (or `rotate abort`)") {
			t.Fatalf("promote %v on a host = %d out=%q err=%q, want a refusal", args, code, out, errOut)
		}
		if len(f.trace) != 0 {
			t.Fatalf("promote %v on a host: steps %q, want none", args, f.trace)
		}
		unchanged(t, f.in.kekFile, f.k1, "root-kek")
		unchanged(t, f.next, f.k2, "root-kek-next")
	}
}

// TestKekPromoteArgs: promote takes --abort (only with --next-fingerprint),
// --confirm-no-offhost-backup and --json.
func TestKekPromoteArgs(t *testing.T) {
	var out, errBuf bytes.Buffer
	if code := Admin([]string{"kek", "promote", "--force"}, &out, &errBuf); code != 64 || !strings.Contains(errBuf.String(), kekPromoteUsage) {
		t.Fatalf("promote --force = %d err=%q", code, errBuf.String())
	}
	fp := strings.Repeat("0a", 16)
	if a, msg := kekPromoteArgs([]string{"--abort", "--next-fingerprint", fp, "--json"}); !a.discardNext || a.nextFingerprint != fp || !a.asJSON || a.confirmNoOffhost || msg != "" {
		t.Fatalf("kekPromoteArgs = %+v %q", a, msg)
	}
	if a, msg := kekPromoteArgs([]string{"--confirm-no-offhost-backup"}); a.discardNext || !a.confirmNoOffhost || msg != "" {
		t.Fatalf("kekPromoteArgs = %+v %q", a, msg)
	}
	if a, msg := kekPromoteArgs([]string{"--next-fingerprint", "none", "--abort"}); !a.discardNext || a.nextFingerprint != noNext || msg != "" {
		t.Fatalf("kekPromoteArgs = %+v %q", a, msg)
	}
	for _, bad := range [][]string{{"--abort"}, {"--next-fingerprint", fp}, {"--abort", "--next-fingerprint"}, {"--abort", "--next-fingerprint", "--json"}, {"--abort", "--next-fingerprint", "0A" + fp[2:]}, {"--abort", "--next-fingerprint", fp[:30]}} {
		if _, msg := kekPromoteArgs(bad); msg == "" {
			t.Fatalf("kekPromoteArgs(%q) accepted, want a usage error", bad)
		}
		errBuf.Reset()
		if code := Admin(append([]string{"kek", "promote"}, bad...), &out, &errBuf); code != 64 {
			t.Fatalf("promote %q = %d err=%q, want 64", bad, code, errBuf.String())
		}
	}
}

// TestKekPromoteCommandQuoting: the printed command's container-side paths
// reach docker as one word each, whatever they hold; the host paths are in
// single quotes, so a host path with $, a backquote, spaces or colons put
// inside them reaches docker as it is, and nothing in it is run.
func TestKekPromoteCommandQuoting(t *testing.T) {
	cfg := &config.Config{RootKEKFile: "/keys dir/it's/root-kek", DataDir: "/var/lib/var latch"}
	canary := filepath.Join(t.TempDir(), "ran")
	hostKeys := "/srv/my keys:$(touch " + canary + ")/`touch " + canary + "`/$HOME:x"
	for _, run := range []promoteRun{{abort: true, nextFingerprint: strings.Repeat("0a", 16)}, {confirmNoOffhost: true}} {
		lines := promoteCommandLines(cfg, "/etc/varlatch/my conf", run)
		var ws []string
		for _, l := range lines {
			l = strings.ReplaceAll(l, promoteImageRef, "IMAGE")
			// The operator puts the deployment's host path inside the
			// quotes.
			l = strings.Replace(l, "source='"+defaultHostKeysDir+"'", "source='"+hostKeys+"'", 1)
			ws = append(ws, strings.TrimSuffix(strings.TrimSpace(l), "\\"))
		}
		script := "for a in " + strings.Join(ws, " ") + "; do printf '%s\\n' \"$a\"; done"
		got, err := exec.Command("sh", "-c", script).Output()
		if err != nil {
			t.Fatal(err)
		}
		if _, err := os.Stat(canary); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("the shell ran a command from the host path: %v", err)
		}
		words := strings.Split(strings.TrimSuffix(string(got), "\n"), "\n")
		want := []string{
			"type=bind,source=" + hostKeys + ",target=/keys dir/it's",
			"type=bind,source=/srv/varlatch/data,target=/var/lib/var latch,readonly",
			"type=bind,source=/srv/varlatch/varlatchd.conf,target=/etc/varlatch/my conf,readonly",
			"/etc/varlatch/my conf",
		}
		if run.abort {
			want = append(want, "--abort", "--next-fingerprint", run.nextFingerprint)
		} else {
			want = append(want, "--confirm-no-offhost-backup")
		}
		for _, w := range want {
			if !slices.Contains(words, w) {
				t.Fatalf("words %q, want %q", words, w)
			}
		}
		if slices.Contains(words, "--abort") != run.abort {
			t.Fatalf("words %q: --abort present = %v, want %v", words, !run.abort, run.abort)
		}
		if !strings.HasPrefix(lines[1], "  --mount type=bind,source='/srv/varlatch/keys',target=") || strings.Contains(lines[1], "readonly") || !strings.HasSuffix(lines[2], `,readonly \`) || !strings.HasSuffix(lines[3], `,readonly \`) {
			t.Fatalf("lines = %q, want the keys directory read-write and the rest read-only", lines)
		}
	}
	if !strings.Contains(promoteImageHint, "a single quote, a double quote, a comma or a newline is not supported") || !strings.Contains(promoteImageHint, "{{index .RepoDigests 0}}") || !strings.Contains(promoteImageHint, "@sha256:") {
		t.Fatalf("hint = %q", promoteImageHint)
	}
}

// TestKekPromoteBinaryEndToEnd runs the varlatchd binary the way the
// operator's one-off container does: `varlatchd admin kek promote` with the
// image marker, a key directory it may write, and a data directory it may
// not (the container's read-only mount).
func TestKekPromoteBinaryEndToEnd(t *testing.T) {
	goBin, err := exec.LookPath("go")
	if err != nil {
		t.Skip("no go toolchain to build varlatchd")
	}
	if os.Geteuid() == 0 {
		t.Skip("root writes a read-only directory anyway")
	}
	_, file, _, _ := runtime.Caller(0)
	bin := filepath.Join(t.TempDir(), "varlatchd")
	build := exec.Command(goBin, "build", "-o", bin, "./cmd/varlatchd")
	build.Dir = filepath.Join(filepath.Dir(file), "..", "..")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build varlatchd: %v %s", err, out)
	}
	f := newPromoteFixture(t)
	f.set(t, f.k1, f.k2)
	staged := kek.StagedPrefix(f.in.kekFile) + "left"
	if err := os.WriteFile(staged, f.k2[:20], 0o400); err != nil {
		t.Fatal(err)
	}
	abortArgs := []string{"--abort", "--next-fingerprint", f.fingerprint(t)}
	// A write-ahead log with content: varlatchd running, or not stopped
	// cleanly. The database file alone may be stale: refused.
	wal := f.cfg.DatabasePath() + "-wal"
	if err := os.WriteFile(wal, []byte("not empty"), 0o600); err != nil {
		t.Fatal(err)
	}
	// The data directory as the container mounts it: read-only.
	if err := os.Chmod(f.in.data, 0o500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(f.in.data, 0o700) })

	run := func(args ...string) (int, string) {
		t.Helper()
		cmd := exec.Command(bin, append([]string{"admin", "kek", "promote"}, append(args, "--config", f.in.conf)...)...)
		cmd.Env = append(os.Environ(), keyenv.ImageMarker+"=varlatchd")
		out, err := cmd.CombinedOutput()
		if err != nil && cmd.ProcessState == nil {
			t.Fatal(err)
		}
		return cmd.ProcessState.ExitCode(), string(out)
	}
	if code, out := run("--confirm-no-offhost-backup"); code == ExitOK || !strings.Contains(out, "-wal is not empty: varlatchd is running, or did not stop cleanly") {
		t.Fatalf("promote with a write-ahead log = %d %s, want a refusal", code, out)
	}
	unchanged(t, f.in.kekFile, f.k1, "root-kek after the refusal")
	unchanged(t, f.next, f.k2, "root-kek-next after the refusal")
	if err := os.Chmod(f.in.data, 0o700); err != nil {
		t.Fatal(err)
	}
	// varlatchd running with a write-ahead log it just truncated (it
	// does while it serves): the empty log proves nothing, the lock it
	// holds on varlatchd.lock does. Refused, nothing changed.
	if err := os.Truncate(wal, 0); err != nil {
		t.Fatal(err)
	}
	unlock, err := lockDataDir(f.in.data)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(f.in.data, 0o500); err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{{"--confirm-no-offhost-backup"}, abortArgs} {
		if code, out := run(args...); code == ExitOK || !strings.Contains(out, "varlatchd is running on "+f.in.data) {
			t.Fatalf("promote %v while varlatchd holds its lock, with an empty write-ahead log = %d %s, want a refusal", args, code, out)
		}
		unchanged(t, f.in.kekFile, f.k1, "root-kek after the refusal")
		unchanged(t, f.next, f.k2, "root-kek-next after the refusal")
	}
	unlock()
	if err := os.Chmod(f.in.data, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(wal); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(f.in.data, 0o500); err != nil {
		t.Fatal(err)
	}
	before := dirListing(t, f.in.data)

	code, out := run("--json", "--confirm-no-offhost-backup")
	if code != ExitOK {
		t.Fatalf("varlatchd admin kek promote = %d %s", code, out)
	}
	var res struct {
		ActiveVersion    int64    `json:"activeVersion"`
		InstalledNext    bool     `json:"installedNext"`
		RemovedNext      bool     `json:"removedNext"`
		RemovedLeftovers []string `json:"removedLeftovers"`
	}
	if err := json.Unmarshal([]byte(out), &res); err != nil {
		t.Fatalf("promote --json output %q: %v", out, err)
	}
	if res.ActiveVersion != 2 || !res.InstalledNext || !res.RemovedNext || len(res.RemovedLeftovers) != 1 {
		t.Fatalf("promote result = %+v", res)
	}
	f.promoted(t, "varlatchd admin kek promote")
	if after := dirListing(t, f.in.data); !slices.Equal(before, after) {
		t.Fatalf("data directory changed: %q -> %q", before, after)
	}
	// Run again: nothing to do.
	if code, out := run("--confirm-no-offhost-backup"); code != ExitOK || !strings.Contains(out, "nothing to do") {
		t.Fatalf("second promote = %d %s", code, out)
	}
	// A symlinked root-kek-next is refused by the binary too.
	if err := os.Symlink(f.in.kekFile, f.next); err != nil {
		t.Fatal(err)
	}
	if code, out := run("--abort", "--next-fingerprint", noNext); code == ExitOK || !strings.Contains(out, "is a symlink, not a regular key file") {
		t.Fatalf("promote with a symlinked root-kek-next = %d %s", code, out)
	}
	unchanged(t, f.in.kekFile, f.k2, "root-kek after the refusal")
}

// TestKekPromoteRefusesOneFileUnderTwoNames: root_kek_file set to the
// next key's name, or root-kek and root-kek-next hard links to one file,
// would let promote remove the active key while both "hold" it.
func TestKekPromoteRefusesOneFileUnderTwoNames(t *testing.T) {
	f := newPromoteFixture(t)

	t.Run("root_kek_file is root-kek-next", func(t *testing.T) {
		f.set(t, nil, f.k2)
		cfg := *f.cfg
		cfg.RootKEKFile = f.next
		for _, args := range [][]string{{"--confirm-no-offhost-backup"}, {"--abort", "--next-fingerprint", f.fingerprint(t)}} {
			code, out, errOut := f.promoteRaw(t, &cfg, args...)
			if code == ExitOK || !strings.Contains(errOut, "root_kek_file is "+f.next+", the name a rotation's next key takes: nothing was changed") {
				t.Fatalf("promote %v = %d out=%q err=%q, want a refusal", args, code, out, errOut)
			}
			if len(f.trace) != 0 {
				t.Fatalf("steps %q, want none", f.trace)
			}
			unchanged(t, f.next, f.k2, "the only key")
		}
	})

	t.Run("hard links", func(t *testing.T) {
		f.set(t, f.k2, nil)
		if err := os.Link(f.in.kekFile, f.next); err != nil {
			t.Fatal(err)
		}
		for _, args := range [][]string{{"--confirm-no-offhost-backup"}, {"--abort", "--next-fingerprint", f.fingerprint(t)}} {
			code, out, errOut := f.promoteRaw(t, f.cfg, args...)
			if code == ExitOK || !strings.Contains(errOut, "are the same file (hard links to one inode): nothing was changed") {
				t.Fatalf("promote %v = %d out=%q err=%q, want a refusal", args, code, out, errOut)
			}
			if len(f.trace) != 0 {
				t.Fatalf("steps %q, want none", f.trace)
			}
			unchanged(t, f.in.kekFile, f.k2, "root-kek")
			unchanged(t, f.next, f.k2, "root-kek-next")
		}
	})
}

// TestKekPromoteSerialized: promote, and the key file steps of a host's
// finish and abort, take the key directory's lock before any check, and
// refuse while another holds it; the rename target is checked again right
// before the rename.
func TestKekPromoteSerialized(t *testing.T) {
	f := newPromoteFixture(t)
	dir := filepath.Dir(f.in.kekFile)

	t.Run("promote refuses while the lock is held", func(t *testing.T) {
		f.set(t, f.k1, f.k2)
		release := holdKeyDirLock(t, dir)
		for _, args := range [][]string{nil, {"--abort", "--next-fingerprint", f.fingerprint(t)}} {
			code, out, errOut := f.promote(t, args...)
			if code == ExitOK || !strings.Contains(errOut, "holds the lock on the key directory); nothing was changed") {
				t.Fatalf("promote %v under another's lock = %d out=%q err=%q, want a refusal", args, code, out, errOut)
			}
			if len(f.trace) != 0 {
				t.Fatalf("steps %q, want none", f.trace)
			}
			unchanged(t, f.in.kekFile, f.k1, "root-kek")
			unchanged(t, f.next, f.k2, "root-kek-next")
		}
		release()
		if code, out, errOut := f.promote(t); code != ExitOK {
			t.Fatalf("promote once the lock is free = %d out=%q err=%q", code, out, errOut)
		}
		f.promoted(t, "promote")
	})

	t.Run("host finish and abort take the same lock", func(t *testing.T) {
		t.Setenv(keyenv.ImageMarker, "")
		f.set(t, f.k1, f.k2)
		holdKeyDirLock(t, dir)
		var out, errBuf bytes.Buffer
		if code := runKekRotateFinish(f.cfg, f.in.conf, []string{"--confirm-no-offhost-backup"}, nil, &out, &errBuf); code == ExitOK || !strings.Contains(errBuf.String(), "holds the lock on the key directory") {
			t.Fatalf("host finish under another's lock = %d out=%q err=%q, want a refusal", code, out.String(), errBuf.String())
		}
		unchanged(t, f.in.kekFile, f.k1, "root-kek after finish")
		unchanged(t, f.next, f.k2, "root-kek-next after finish")
		stray := []byte(hex.EncodeToString(envelope.GenerateKey()) + "\n")
		f.set(t, f.k2, stray)
		out.Reset()
		errBuf.Reset()
		if code := runKekRotateAbort(f.cfg, f.in.conf, nil, &out, &errBuf); code == ExitOK || !strings.Contains(errBuf.String(), "holds the lock on the key directory") {
			t.Fatalf("host abort under another's lock = %d out=%q err=%q, want a refusal", code, out.String(), errBuf.String())
		}
		unchanged(t, f.in.kekFile, f.k2, "root-kek after abort")
		unchanged(t, f.next, stray, "root-kek-next after abort")
		if len(f.trace) != 0 {
			t.Fatalf("steps %q, want none", f.trace)
		}
	})

	t.Run("root-kek changed before the rename", func(t *testing.T) {
		f.set(t, f.k1, f.k2)
		other := []byte(hex.EncodeToString(envelope.GenerateKey()) + "\n")
		f.hookHost.afterWriteNew = func() error {
			// What a writer that takes no lock does between the copy and
			// the rename.
			if err := os.Remove(f.in.kekFile); err != nil {
				return err
			}
			return os.WriteFile(f.in.kekFile, other, 0o400)
		}
		code, out, errOut := f.promote(t)
		if code == ExitOK || !strings.Contains(errOut, f.in.kekFile+" changed since this command read it: it was not replaced") {
			t.Fatalf("promote with root-kek changed before the rename = %d out=%q err=%q, want a refusal", code, out, errOut)
		}
		if slices.ContainsFunc(f.trace, func(s string) bool { return strings.HasPrefix(s, "rename ") }) {
			t.Fatalf("steps %q, want no rename", f.trace)
		}
		unchanged(t, f.in.kekFile, other, "root-kek")
		unchanged(t, f.next, f.k2, "root-kek-next")
		if staged := kek.StagedFiles(f.in.kekFile); len(staged) != 0 {
			t.Fatalf("staged copies: %v, want the copy removed", staged)
		}
	})
}

// TestKekPromoteBackupGate: promote finishing a rotation (root-kek-next
// holds the active version) checks the backup as `rotate finish` does; with
// --abort it refuses a rotation that switched.
func TestKekPromoteBackupGate(t *testing.T) {
	f := newPromoteFixture(t)
	for _, state := range [][2][]byte{{f.k1, f.k2}, {f.k2, f.k2}} {
		f.set(t, state[0], state[1])
		// No off-host destination: the confirmation, as finish asks it.
		code, out, errOut := f.promoteRaw(t, f.cfg)
		if code == ExitOK || !strings.Contains(errOut, "no off-host backup destination is configured; pass --confirm-no-offhost-backup") {
			t.Fatalf("promote without the confirmation = %d out=%q err=%q, want a refusal", code, out, errOut)
		}
		// An off-host destination with no verified archive delivered.
		cfg := *f.cfg
		cfg.BackupDestinationsFile, cfg.BackupDestination = filepath.Join(t.TempDir(), "destinations"), "offsite"
		code, out, errOut = f.promoteRaw(t, &cfg, "--confirm-no-offhost-backup")
		if code == ExitOK || !strings.Contains(errOut, "no verified backup archive under Root KEK version 2 has been delivered to offsite") {
			t.Fatalf("promote with no delivered archive = %d out=%q err=%q, want a refusal", code, out, errOut)
		}
		if len(f.trace) != 0 {
			t.Fatalf("steps %q, want none", f.trace)
		}
		unchanged(t, f.in.kekFile, state[0], "root-kek")
		unchanged(t, f.next, state[1], "root-kek-next")
	}
	// --abort on a switched rotation: root-kek holds the retired version.
	f.set(t, f.k1, f.k2)
	code, out, errOut := f.abort(t)
	if code == ExitOK || !strings.Contains(errOut, "holds Root KEK version 1 (retired), not the active version 2: the rotation has switched") {
		t.Fatalf("promote --abort after the switch = %d out=%q err=%q, want a refusal", code, out, errOut)
	}
	unchanged(t, f.in.kekFile, f.k1, "root-kek")
	unchanged(t, f.next, f.k2, "root-kek-next")
	// Leftovers alone (nothing finishes): no backup check.
	f.set(t, f.k2, nil)
	if err := os.WriteFile(f.in.kekFile+".new", f.k2, 0o400); err != nil {
		t.Fatal(err)
	}
	if code, out, errOut := f.promoteRaw(t, f.cfg); code != ExitOK {
		t.Fatalf("promote removing a leftover = %d out=%q err=%q", code, out, errOut)
	}
	f.promoted(t, "promote")
}

// TestKekPromoteAbortBoundToAbortedKey: the `promote --abort` that image
// abort prints removes root-kek-next only while it is the file abort read:
// run again after a fresh key was made for the next rotation, it refuses
// and keeps that key.
func TestKekPromoteAbortBoundToAbortedKey(t *testing.T) {
	t.Setenv(keyenv.ImageMarker, "1")
	in := newInstall(t, "")
	r := start(t, in)
	r.stop(t)
	cfg := loadConfig(t, in)
	nextPath := cfg.NextRootKEKFile()
	aborted := []byte(hex.EncodeToString(envelope.GenerateKey()) + "\n")
	if err := os.WriteFile(nextPath, aborted, 0o400); err != nil {
		t.Fatal(err)
	}
	var out, errBuf bytes.Buffer
	if code := runKekRotateBegin(cfg, in.conf, []string{"--confirm-escrow"}, nil, &out, &errBuf); code != ExitOK {
		t.Fatalf("image begin = %d err=%q", code, errBuf.String())
	}
	out.Reset()
	if code := runKekRotateAbort(cfg, in.conf, nil, &out, &errBuf); code != ExitOK {
		t.Fatalf("image abort = %d err=%q", code, errBuf.String())
	}
	m := regexp.MustCompile(`admin kek promote --abort --next-fingerprint ([0-9a-f]{32})`).FindStringSubmatch(out.String())
	if m == nil || m[1] != nextFingerprint(testInstallationID(t, cfg), aborted) {
		t.Fatalf("image abort output = %q, want promote --abort bound to the aborted key", out.String())
	}
	promote := func(fp string) (int, string) {
		t.Helper()
		var o, e bytes.Buffer
		code := runKekPromote(cfg, []string{"--abort", "--next-fingerprint", fp}, &o, &e)
		return code, e.String()
	}
	// A fresh key made since for the next rotation: kept.
	fresh := []byte(hex.EncodeToString(envelope.GenerateKey()) + "\n")
	if err := os.Remove(nextPath); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(nextPath, fresh, 0o400); err != nil {
		t.Fatal(err)
	}
	for _, fp := range []string{m[1], noNext} {
		if code, errOut := promote(fp); code == ExitOK || !strings.Contains(errOut, "it may be a key made since for a new rotation, so it was kept and nothing was changed") {
			t.Fatalf("saved promote --abort (%s) on a fresh key = %d err=%q, want a refusal", fp, code, errOut)
		}
		unchanged(t, nextPath, fresh, "the fresh key")
	}
	// The aborted key itself: removed.
	if err := os.Remove(nextPath); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(nextPath, aborted, 0o400); err != nil {
		t.Fatal(err)
	}
	if code, errOut := promote(m[1]); code != ExitOK {
		t.Fatalf("promote --abort on the aborted key = %d err=%q", code, errOut)
	}
	assertAbsent(t, nextPath, "the aborted key")
	// The printed command run again: the cleanup is already done.
	var o, e bytes.Buffer
	if code := runKekPromote(cfg, []string{"--abort", "--next-fingerprint", m[1]}, &o, &e); code != ExitOK || !strings.Contains(o.String(), "is gone: already done, nothing to do.") {
		t.Fatalf("promote --abort run again after the removal = %d out=%q err=%q, want exit 0, already done", code, o.String(), e.String())
	}
	assertAbsent(t, nextPath, "the aborted key after the rerun")
}

// TestKekRotateImageBeginRefusesIrregularLeftover: image begin goes on past
// a leftover copy only when it is a regular file; anything else (which
// promote would refuse at the end) refuses begin, naming how to remove it.
func TestKekRotateImageBeginRefusesIrregularLeftover(t *testing.T) {
	t.Setenv(keyenv.ImageMarker, "1")
	in := newInstall(t, "")
	r := start(t, in)
	r.stop(t)
	cfg := loadConfig(t, in)
	if err := os.WriteFile(cfg.NextRootKEKFile(), []byte(hex.EncodeToString(envelope.GenerateKey())+"\n"), 0o400); err != nil {
		t.Fatal(err)
	}
	dir := filepath.Dir(in.kekFile)
	for _, c := range []struct{ name, kind, rm string }{
		{"root-kek.new", "symlink", "sudo rm -- /srv/varlatch/keys/root-kek.new"},
		{filepath.Base(kek.StagedPrefix(in.kekFile)) + "x", "FIFO", "sudo rm -- /srv/varlatch/keys/" + filepath.Base(kek.StagedPrefix(in.kekFile)) + "x"},
		{"root-kek.new", "directory", "sudo rm -r -- /srv/varlatch/keys/root-kek.new"},
	} {
		p := filepath.Join(dir, c.name)
		var err error
		switch c.kind {
		case "symlink":
			err = os.Symlink(in.kekFile, p)
		case "FIFO":
			err = syscall.Mkfifo(p, 0o600)
		default:
			err = os.Mkdir(p, 0o700)
		}
		if err != nil {
			t.Fatal(err)
		}
		var out, errBuf bytes.Buffer
		code := runKekRotateBegin(cfg, in.conf, []string{"--confirm-escrow"}, nil, &out, &errBuf)
		if code == ExitOK || !strings.Contains(errBuf.String(), p+" is a") || !strings.Contains(errBuf.String(), "not a regular file") || !strings.Contains(errBuf.String(), c.rm) {
			t.Fatalf("image begin with a %s leftover = %d out=%q err=%q, want a refusal naming %q", c.kind, code, out.String(), errBuf.String(), c.rm)
		}
		if pending, _ := rotationRows(t, cfg, 2); pending != 0 {
			t.Fatalf("pending rows after the refusal = %d, want 0", pending)
		}
		if err := os.RemoveAll(p); err != nil {
			t.Fatal(err)
		}
	}
	// A regular leftover: begin goes on (promote removes it at the end).
	if err := os.WriteFile(in.kekFile+".new", []byte("partial"), 0o400); err != nil {
		t.Fatal(err)
	}
	var out, errBuf bytes.Buffer
	if code := runKekRotateBegin(cfg, in.conf, []string{"--confirm-escrow"}, nil, &out, &errBuf); code != ExitOK {
		t.Fatalf("image begin with a regular leftover = %d err=%q", code, errBuf.String())
	}
}

func dirListing(t *testing.T, dir string) []string {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, e := range entries {
		info, err := e.Info()
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, e.Name()+" "+info.ModTime().String())
	}
	return out
}
