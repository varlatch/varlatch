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

func (f *promoteFixture) promote(t *testing.T, args ...string) (int, string, string) {
	t.Helper()
	var out, errBuf bytes.Buffer
	code := runKekPromote(f.cfg, args, &out, &errBuf)
	return code, out.String(), errBuf.String()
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
		for _, args := range [][]string{nil, {"--abort"}} {
			f.set(t, f.k1, other)
			// A leftover holding version 2 is kept and named.
			newPath := f.in.kekFile + ".new"
			if err := os.WriteFile(newPath, f.k2, 0o400); err != nil {
				t.Fatal(err)
			}
			code, out, errOut := f.promote(t, args...)
			if code == ExitOK || !strings.Contains(errOut, "neither "+f.in.kekFile+" nor "+f.next+" holds the active Root KEK version 2; nothing was removed") || !strings.Contains(errOut, newPath+", left by an interrupted finish, was kept") {
				t.Fatalf("promote %v with neither file holding version 2 = %d out=%q err=%q, want a refusal", args, code, out, errOut)
			}
			if len(f.trace) != 0 {
				t.Fatalf("promote %v: steps %q, want none", args, f.trace)
			}
			unchanged(t, f.in.kekFile, f.k1, "root-kek")
			unchanged(t, f.next, other, "root-kek-next")
			unchanged(t, newPath, f.k2, "root-kek.new")
		}
		// root-kek-next missing too.
		f.set(t, f.k1, nil)
		if code, out, errOut := f.promote(t, "--abort"); code == ExitOK || !strings.Contains(errOut, "holds the active Root KEK version 2; nothing was removed") {
			t.Fatalf("promote with root-kek-next missing = %d out=%q err=%q, want a refusal", code, out, errOut)
		}
		unchanged(t, f.in.kekFile, f.k1, "root-kek")
	})

	t.Run("keeps a root-kek-next that is not the active key unless --abort", func(t *testing.T) {
		other := random()
		f.set(t, f.k2, other)
		code, out, errOut := f.promote(t)
		if code == ExitOK || !strings.Contains(errOut, "it was kept and nothing was changed") || !strings.Contains(errOut, "admin kek promote --abort") {
			t.Fatalf("promote with a stray root-kek-next = %d out=%q err=%q, want a refusal", code, out, errOut)
		}
		unchanged(t, f.next, other, "root-kek-next")
		code, out, errOut = f.promote(t, "--abort")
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
		for _, args := range [][]string{nil, {"--abort"}} {
			code, o, errOut := f.promote(t, args...)
			if code == ExitOK || !strings.Contains(errOut, "Root KEK version 3 is pending: no key file was changed") {
				t.Fatalf("promote %v during a pending rotation = %d out=%q err=%q", args, code, o, errOut)
			}
			unchanged(t, f.next, fresh, "the pending key")
		}
	})
}

// TestKekPromoteRefusesWithDropIn: on a host, promote leaves a rotation
// drop-in's root-kek-next to `rotate finish` or `rotate abort`, which
// remove the drop-in first.
func TestKekPromoteRefusesWithDropIn(t *testing.T) {
	in := newInstall(t, "")
	r := start(t, in)
	r.stop(t)
	cfg := loadConfig(t, in)
	dropIn := filepath.Join(t.TempDir(), "rotation.conf")
	if err := os.WriteFile(dropIn, []byte("[Service]\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	fakeSystemdHost(t, dropIn)
	var out, errBuf bytes.Buffer
	if code := runKekPromote(cfg, nil, &out, &errBuf); code == ExitOK || !strings.Contains(errBuf.String(), "rotation drop-in") {
		t.Fatalf("promote with a drop-in = %d out=%q err=%q", code, out.String(), errBuf.String())
	}
}

// TestKekPromoteArgs: promote takes --abort and --json only.
func TestKekPromoteArgs(t *testing.T) {
	var out, errBuf bytes.Buffer
	if code := Admin([]string{"kek", "promote", "--force"}, &out, &errBuf); code != 64 || !strings.Contains(errBuf.String(), kekPromoteUsage) {
		t.Fatalf("promote --force = %d err=%q", code, errBuf.String())
	}
	if d, j, msg := kekPromoteArgs([]string{"--abort", "--json"}); !d || !j || msg != "" {
		t.Fatalf("kekPromoteArgs = %v %v %q", d, j, msg)
	}
}

// TestKekPromoteCommandQuoting: the printed command's container-side paths
// reach docker as one word each, whatever they hold; the host paths are in
// double quotes.
func TestKekPromoteCommandQuoting(t *testing.T) {
	cfg := &config.Config{RootKEKFile: "/keys dir/it's/root-kek", DataDir: "/var/lib/var latch"}
	lines := promoteCommandLines(cfg, "/etc/varlatch/my conf", true)
	script := "for a in " + strings.Join(func() []string {
		var ws []string
		for _, l := range lines {
			l = strings.ReplaceAll(l, promoteImageRef, "IMAGE")
			ws = append(ws, strings.TrimSuffix(strings.TrimSpace(l), "\\"))
		}
		return ws
	}(), " ") + "; do printf '%s\\n' \"$a\"; done"
	got, err := exec.Command("sh", "-c", script).Output()
	if err != nil {
		t.Fatal(err)
	}
	words := strings.Split(strings.TrimSuffix(string(got), "\n"), "\n")
	for _, want := range []string{"/srv/varlatch/keys:/keys dir/it's", "/srv/varlatch/data:/var/lib/var latch:ro", "/srv/varlatch/varlatchd.conf:/etc/varlatch/my conf:ro", "--abort", "/etc/varlatch/my conf"} {
		if !slices.Contains(words, want) {
			t.Fatalf("words %q, want %q", words, want)
		}
	}
	if !strings.HasPrefix(lines[1], `  -v "/srv/varlatch/keys":`) || strings.Contains(lines[1], ":ro") || !strings.HasSuffix(lines[2], `:ro \`) || !strings.HasSuffix(lines[3], `:ro \`) {
		t.Fatalf("lines = %q, want the keys directory read-write and the rest read-only", lines)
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
	if code, out := run(); code == ExitOK || !strings.Contains(out, "-wal is not empty: varlatchd is running, or did not stop cleanly") {
		t.Fatalf("promote with a write-ahead log = %d %s, want a refusal", code, out)
	}
	unchanged(t, f.in.kekFile, f.k1, "root-kek after the refusal")
	unchanged(t, f.next, f.k2, "root-kek-next after the refusal")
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

	code, out := run("--json")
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
	if code, out := run(); code != ExitOK || !strings.Contains(out, "nothing to do") {
		t.Fatalf("second promote = %d %s", code, out)
	}
	// A symlinked root-kek-next is refused by the binary too.
	if err := os.Symlink(f.in.kekFile, f.next); err != nil {
		t.Fatal(err)
	}
	if code, out := run("--abort"); code == ExitOK || !strings.Contains(out, "is a symlink, not a regular key file") {
		t.Fatalf("promote with a symlinked root-kek-next = %d %s", code, out)
	}
	unchanged(t, f.in.kekFile, f.k2, "root-kek after the refusal")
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
