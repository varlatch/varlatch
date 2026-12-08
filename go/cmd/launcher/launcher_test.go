// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build linux

package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/varlatch/varlatch/go/lib/buildinfo"
	"github.com/varlatch/varlatch/go/lib/release"
	"github.com/varlatch/varlatch/go/lib/release/releasetest"
	"github.com/varlatch/varlatch/go/server/config"
)

func TestMain(m *testing.M) {
	if len(os.Args) > 1 && os.Args[1] == sandboxSubcommand {
		if os.Getenv("VARLATCH_TEST_RESTRICT_SELF_FAIL") == "1" {
			landlockRestrictSelf = func(int) error {
				return fmt.Errorf("landlock_restrict_self: %w", syscall.EPERM)
			}
		}
		os.Exit(runSandboxStub(os.Args[2:], os.Stderr))
	}
	code := m.Run()
	if builtVarlatchPath != "" {
		_ = os.RemoveAll(filepath.Dir(builtVarlatchPath))
	}
	os.Exit(code)
}

func sampleManifest(version string) []byte {
	return []byte(fmt.Sprintf(`{
  "manifestVersion": 2,
  "version": %q,
  "schemaVersion": 11,
  "compatibleFrom": 11,
  "rollbackSafe": true,
  "previous": {"version": "0.59.0", "schemaVersion": 11},
  "reversibleTo": "0.23.1",
  "endsRollbackWindow": false
}
`, version))
}

type seedFixture struct {
	paths    Paths
	sigstore *releasetest.Sigstore
	version  string
}

func shortTempDir(t *testing.T) string {
	t.Helper()
	base := "/tmp"
	if td := os.TempDir(); td != "" && len(td) <= 40 {
		base = td
	}
	d, err := os.MkdirTemp(base, "vl-l-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(d) })
	return d
}

func makeSeedFixture(t *testing.T, version string, signed bool, varlatchdBytes, varlatchBytes []byte) seedFixture {
	t.Helper()
	rootDir := shortTempDir(t)
	optDir := filepath.Join(rootDir, "opt")
	seedDir := filepath.Join(optDir, "seed")
	runtimeDir := filepath.Join(rootDir, "runtime")
	dataDir := filepath.Join(rootDir, "data")
	confDir := filepath.Join(rootDir, "conf")
	keysDir := filepath.Join(rootDir, "keys")
	for _, d := range []struct {
		p string
		m os.FileMode
	}{
		{seedDir, 0o755},
		{runtimeDir, 0o700},
		{dataDir, 0o700},
		{confDir, 0o755},
		{keysDir, 0o700},
	} {
		if err := os.MkdirAll(d.p, d.m); err != nil {
			t.Fatal(err)
		}
	}
	if varlatchdBytes == nil {
		varlatchdBytes = []byte("#!/bin/sh\nexit 0\n")
	}
	if varlatchBytes == nil {
		varlatchBytes = []byte("#!/bin/sh\nexit 0\n")
	}
	manifestBytes := sampleManifest(version)

	write := func(path string, data []byte, mode os.FileMode) {
		if err := os.WriteFile(path, data, mode); err != nil {
			t.Fatal(err)
		}
	}
	write(filepath.Join(seedDir, "varlatchd"), varlatchdBytes, 0o555)
	write(filepath.Join(seedDir, "varlatch"), varlatchBytes, 0o555)
	write(filepath.Join(seedDir, "release.json"), manifestBytes, 0o444)

	arch := runtime.GOARCH
	files := map[string][]byte{
		"release.json": manifestBytes,
		"varlatchd-" + version + "-linux-" + arch: varlatchdBytes,
		"varlatch-" + version + "-linux-" + arch:  varlatchBytes,
	}
	seedSums := releasetest.SeedSums(version, files)
	write(filepath.Join(seedDir, "SEED-SHA256SUMS"), seedSums, 0o444)

	trustedPath := filepath.Join(optDir, "trusted_root.json")
	var sig *releasetest.Sigstore
	if signed {
		sig = releasetest.New()
		bundle := sig.Sign(seedSums, release.Identity(version), release.Issuer)
		write(filepath.Join(seedDir, "SEED-SHA256SUMS.sigstore.json"), bundle, 0o444)
		write(trustedPath, sig.TrustedRootJSON(), 0o444)
	} else {
		write(filepath.Join(seedDir, "UNSIGNED"), []byte("unsigned development image\n"), 0o444)
	}

	return seedFixture{
		paths: Paths{
			SeedDir:       seedDir,
			OptDir:        optDir,
			TrustedRoot:   trustedPath,
			RuntimeDir:    runtimeDir,
			DataDir:       dataDir,
			ConfDir:       confDir,
			KeysDir:       keysDir,
			ConfPath:      filepath.Join(confDir, "varlatchd.conf"),
			Arch:          arch,
			StopGrace:     300 * time.Millisecond,
			ExitOnRefusal: true,
		},
		sigstore: sig,
		version:  version,
	}
}

func TestVerifySeedSignedAndUnsigned(t *testing.T) {
	// Signed seed verifies offline against baked trusted_root.json.
	fx := makeSeedFixture(t, "0.60.0", true, nil, nil)
	got, err := verifySeed(fx.paths, "varlatchd")
	if err != nil {
		t.Fatalf("signed verifySeed: %v", err)
	}
	_ = got.file.Close()
	if !got.signed || got.version != "0.60.0" {
		t.Fatalf("got signed=%v version=%q", got.signed, got.version)
	}

	// Unsigned seed with UNSIGNED marker verifies hashes and reports signed=false.
	ufx := makeSeedFixture(t, "0.0.0-check.1", false, nil, nil)
	ugot, err := verifySeed(ufx.paths, "varlatch")
	if err != nil {
		t.Fatalf("unsigned verifySeed: %v", err)
	}
	_ = ugot.file.Close()
	if ugot.signed || ugot.version != "0.0.0-check.1" {
		t.Fatalf("got signed=%v version=%q", ugot.signed, ugot.version)
	}
}

func TestVerifySeedRefusals(t *testing.T) {
	t.Run("hash mismatch on varlatchd", func(t *testing.T) {
		fx := makeSeedFixture(t, "0.60.0", true, []byte("original-varlatchd"), []byte("original-varlatch"))
		p := filepath.Join(fx.paths.SeedDir, "varlatchd")
		_ = os.Chmod(p, 0o644)
		if err := os.WriteFile(p, []byte("tampered-varlatchd"), 0o555); err != nil {
			t.Fatal(err)
		}
		if _, err := verifySeed(fx.paths, "varlatchd"); err == nil || !errors.Is(err, release.ErrMismatch) {
			t.Fatalf("got %v, want ErrMismatch", err)
		}
	})

	t.Run("hash mismatch on other binary still refuses", func(t *testing.T) {
		// Every seed file is hash-checked before any binary runs.
		fx := makeSeedFixture(t, "0.60.0", false, []byte("good-d"), []byte("good-cli"))
		p := filepath.Join(fx.paths.SeedDir, "varlatch")
		_ = os.Chmod(p, 0o644)
		if err := os.WriteFile(p, []byte("bad-cli"), 0o555); err != nil {
			t.Fatal(err)
		}
		if _, err := verifySeed(fx.paths, "varlatchd"); err == nil || !errors.Is(err, release.ErrMismatch) {
			t.Fatalf("got %v, want ErrMismatch", err)
		}
	})

	t.Run("hash mismatch on release.json refuses", func(t *testing.T) {
		fx := makeSeedFixture(t, "0.60.0", false, nil, nil)
		p := filepath.Join(fx.paths.SeedDir, "release.json")
		_ = os.Chmod(p, 0o644)
		if err := os.WriteFile(p, sampleManifest("0.60.1"), 0o444); err != nil {
			t.Fatal(err)
		}
		if _, err := verifySeed(fx.paths, "varlatchd"); err == nil || !errors.Is(err, release.ErrMismatch) {
			t.Fatalf("got %v, want ErrMismatch", err)
		}
	})

	t.Run("missing bundle without UNSIGNED marker refuses", func(t *testing.T) {
		fx := makeSeedFixture(t, "0.60.0", true, nil, nil)
		if err := os.Remove(filepath.Join(fx.paths.SeedDir, "SEED-SHA256SUMS.sigstore.json")); err != nil {
			t.Fatal(err)
		}
		if _, err := verifySeed(fx.paths, "varlatchd"); err == nil || !strings.Contains(err.Error(), "no UNSIGNED marker") {
			t.Fatalf("got %v, want missing bundle refusal", err)
		}
	})

	t.Run("both UNSIGNED marker and bundle present refuses", func(t *testing.T) {
		fx := makeSeedFixture(t, "0.60.0", true, nil, nil)
		if err := os.WriteFile(filepath.Join(fx.paths.SeedDir, "UNSIGNED"), []byte("dev\n"), 0o444); err != nil {
			t.Fatal(err)
		}
		if _, err := verifySeed(fx.paths, "varlatchd"); err == nil || !strings.Contains(err.Error(), "inconsistent seed") {
			t.Fatalf("got %v, want inconsistent seed refusal", err)
		}
	})

	t.Run("bad signature without UNSIGNED marker refuses", func(t *testing.T) {
		fx := makeSeedFixture(t, "0.60.0", true, nil, nil)
		other := releasetest.New()
		sumsBytes, _ := os.ReadFile(filepath.Join(fx.paths.SeedDir, "SEED-SHA256SUMS"))
		badBundle := other.Sign(sumsBytes, release.Identity(fx.version), release.Issuer)
		p := filepath.Join(fx.paths.SeedDir, "SEED-SHA256SUMS.sigstore.json")
		_ = os.Chmod(p, 0o644)
		if err := os.WriteFile(p, badBundle, 0o444); err != nil {
			t.Fatal(err)
		}
		if _, err := verifySeed(fx.paths, "varlatchd"); err == nil {
			t.Fatal("seed signed by untrusted Sigstore verified")
		}
	})

	t.Run("release SHA256SUMS in place of SEED-SHA256SUMS refuses", func(t *testing.T) {
		fx := makeSeedFixture(t, "0.60.0", true, nil, nil)
		relSums := releasetest.Sums(map[string][]byte{"release.json": sampleManifest("0.60.0")})
		relBundle := fx.sigstore.Sign(relSums, release.Identity("0.60.0"), release.Issuer)
		sp := filepath.Join(fx.paths.SeedDir, "SEED-SHA256SUMS")
		bp := filepath.Join(fx.paths.SeedDir, "SEED-SHA256SUMS.sigstore.json")
		_ = os.Chmod(sp, 0o644)
		_ = os.Chmod(bp, 0o644)
		_ = os.WriteFile(sp, relSums, 0o444)
		_ = os.WriteFile(bp, relBundle, 0o444)
		if _, err := verifySeed(fx.paths, "varlatchd"); !errors.Is(err, release.ErrWrongRole) {
			t.Fatalf("got %v, want ErrWrongRole", err)
		}
	})
}

func TestReleasesModeHandling(t *testing.T) {
	dir := t.TempDir()
	// Absent file -> pinned.
	mode, err := loadReleasesMode(filepath.Join(dir, "missing.conf"))
	if err != nil || mode != config.ReleasesPinned {
		t.Fatalf("missing conf: got %q %v, want pinned", mode, err)
	}

	writeConf := func(name, content string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	// Key absent -> pinned.
	if mode, err := loadReleasesMode(writeConf("absent.conf", "listen = 0.0.0.0:8686\n")); err != nil || mode != config.ReleasesPinned {
		t.Fatalf("absent key: got %q %v", mode, err)
	}
	// Key pinned -> pinned.
	if mode, err := loadReleasesMode(writeConf("pinned.conf", "releases = pinned\n")); err != nil || mode != config.ReleasesPinned {
		t.Fatalf("pinned: got %q %v", mode, err)
	}
	// Key managed -> managed.
	if mode, err := loadReleasesMode(writeConf("managed.conf", "releases = managed\n")); err != nil || mode != config.ReleasesManaged {
		t.Fatalf("managed: got %q %v, want managed", mode, err)
	}
	// Garbage -> refused.
	if _, err := loadReleasesMode(writeConf("garbage.conf", "releases = yolo\n")); err == nil {
		t.Fatal("garbage releases mode accepted")
	}

	// Garbage mode is refused on serve, admin one-off, and shims alike.
	fx := makeSeedFixture(t, "0.60.0", false, nil, nil)
	fx.paths.ConfPath = writeConf("garbage-all.conf", "releases = yolo\n")
	for _, argv := range [][]string{
		{"/opt/varlatch/launcher", "serve"},
		{"/opt/varlatch/launcher", "admin", "status"},
		{"/opt/varlatch/varlatchd", "admin", "status"},
		{"/opt/varlatch/varlatch", "--version"},
	} {
		var out, errBuf bytes.Buffer
		if code := run(argv, fx.paths, &out, &errBuf); code != exitConfig {
			t.Errorf("argv=%v with releases=yolo: exit=%d stderr=%q", argv, code, errBuf.String())
		}
	}
}

func TestUnusableRecordRefuses(t *testing.T) {
	fx := makeSeedFixture(t, "0.60.0", false, nil, nil)
	recordPath := filepath.Join(fx.paths.RuntimeDir, "record.json")
	if err := os.WriteFile(recordPath, []byte(`{"current":{"version":"0.60.0"}}`), 0o600); err != nil {
		t.Fatal(err)
	}

	var out, errBuf bytes.Buffer
	code := run([]string{"/opt/varlatch/launcher", "serve"}, fx.paths, &out, &errBuf)
	if code != exitConfig {
		t.Fatalf("serve with unusable record.json: exit %d, want %d (stderr=%q)", code, exitConfig, errBuf.String())
	}

	// Shims must also refuse next to an unusable record.
	errBuf.Reset()
	code = run([]string{"/opt/varlatch/varlatchd", "--version"}, fx.paths, &out, &errBuf)
	if code != exitConfig {
		t.Fatalf("varlatchd shim with unusable record.json: exit %d stderr=%q", code, errBuf.String())
	}
	errBuf.Reset()
	code = run([]string{"/opt/varlatch/varlatch", "--version"}, fx.paths, &out, &errBuf)
	if code != exitConfig {
		t.Fatalf("varlatch shim with unusable record.json: exit %d stderr=%q", code, errBuf.String())
	}
}

func TestArgv0DispatchAndVersion(t *testing.T) {
	signedFx := makeSeedFixture(t, "0.60.0", true, nil, nil)
	unsignedFx := makeSeedFixture(t, "0.0.0-check.1", false, nil, nil)

	// Unknown argv[0] refused.
	var out, errBuf bytes.Buffer
	if code := run([]string{"/opt/varlatch/other"}, signedFx.paths, &out, &errBuf); code != exitUsage {
		t.Fatalf("unknown argv[0]: exit %d, want %d", code, exitUsage)
	}

	// Empty argv refused.
	if code := run(nil, signedFx.paths, &out, &errBuf); code != exitUsage {
		t.Fatalf("empty argv: exit %d, want %d", code, exitUsage)
	}

	// Missing launcher subcommand refused.
	if code := run([]string{"launcher"}, signedFx.paths, &out, &errBuf); code != exitUsage {
		t.Fatalf("missing subcommand: exit %d, want %d", code, exitUsage)
	}

	// Signed launcher version (via `version` and `--launcher-version`).
	for _, flag := range []string{"version", "--launcher-version"} {
		out.Reset()
		errBuf.Reset()
		if code := run([]string{"/opt/varlatch/launcher", flag}, signedFx.paths, &out, &errBuf); code != exitOK {
			t.Fatalf("signed %s: exit %d stderr=%q", flag, code, errBuf.String())
		}
		if got, want := strings.TrimSpace(out.String()), "launcher "+buildinfo.LauncherVersion; got != want {
			t.Fatalf("signed %s: got %q, want %q", flag, got, want)
		}
	}

	// Unsigned launcher version reports "unsigned".
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"launcher", "version"}, unsignedFx.paths, &out, &errBuf); code != exitOK {
		t.Fatalf("unsigned version: exit %d stderr=%q", code, errBuf.String())
	}
	if got, want := strings.TrimSpace(out.String()), "launcher "+buildinfo.LauncherVersion+" (unsigned)"; got != want {
		t.Fatalf("unsigned version: got %q, want %q", got, want)
	}
}

func TestHealthServerAndSubcommand(t *testing.T) {
	// Test both filesystem socket (mounted runtime volume) and abstract socket
	// (read-only/missing runtime dir).
	for _, tc := range []struct {
		name     string
		override string
		useFS    bool
	}{
		{"runtime volume socket", "", true},
		{"abstract unix socket", fmt.Sprintf("\x00varlatch-test-health-%d-%d", os.Getpid(), time.Now().UnixNano()), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			runtimeDir := shortTempDir(t)
			if !tc.useFS {
				runtimeDir = filepath.Join(shortTempDir(t), "not-mounted")
			}
			paths := Paths{
				RuntimeDir:           runtimeDir,
				HealthSocketOverride: tc.override,
			}

			// Unhealthy when server is not running.
			var out, errBuf bytes.Buffer
			if code := run([]string{"launcher", "health"}, paths, &out, &errBuf); code != exitFail {
				t.Fatalf("health before start: exit %d, want %d", code, exitFail)
			}

			hs, err := startHealthServer(paths, HealthReport{
				Healthy:         false,
				State:           "starting",
				LauncherVersion: buildinfo.LauncherVersion,
				Mode:            config.ReleasesPinned,
				Signed:          false,
				Unsigned:        true,
				SeedVersion:     "0.0.0-test.1",
			}, nil)
			if err != nil {
				t.Fatalf("startHealthServer: %v", err)
			}
			defer hs.Close()

			// Starting -> exit 1, output reports unsigned.
			out.Reset()
			errBuf.Reset()
			if code := run([]string{"launcher", "health"}, paths, &out, &errBuf); code != exitFail {
				t.Fatalf("health while starting: exit %d, want %d (out=%q err=%q)", code, exitFail, out.String(), errBuf.String())
			}
			if !strings.Contains(out.String(), `"unsigned":true`) {
				t.Fatalf("health output missing unsigned flag: %q", out.String())
			}

			// Serving -> exit 0.
			hs.Set(HealthReport{
				Healthy:         true,
				State:           "serving",
				LauncherVersion: buildinfo.LauncherVersion,
				Mode:            config.ReleasesPinned,
				Signed:          true,
				SeedVersion:     "0.60.0",
				PID:             1234,
			})
			out.Reset()
			errBuf.Reset()
			if code := run([]string{"launcher", "health"}, paths, &out, &errBuf); code != exitOK {
				t.Fatalf("health while serving: exit %d, want %d (out=%q err=%q)", code, exitOK, out.String(), errBuf.String())
			}
			var rep HealthReport
			if err := json.Unmarshal(out.Bytes(), &rep); err != nil {
				t.Fatalf("unmarshal health: %v (%q)", err, out.String())
			}
			if !rep.Healthy || rep.State != "serving" || !rep.Signed || rep.Unsigned || rep.PID != 1234 {
				t.Fatalf("unexpected health report: %+v", rep)
			}
		})
	}
}

// buildFakeChild compiles a tiny standalone Go binary used as the seed
// varlatchd/varlatch in process tests (signal forwarding, SIGKILL grace,
// zombie reaping, exit status pass-through, and lock fd survival across exec).
func buildFakeChild(t *testing.T) []byte {
	t.Helper()
	srcDir := t.TempDir()
	src := `package main

import (
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"strconv"
	"syscall"
	"time"
)

func main() {
	mode := os.Getenv("FAKE_CHILD_MODE")
	switch mode {
	case "exit":
		code, _ := strconv.Atoi(os.Getenv("FAKE_CHILD_EXIT"))
		os.Exit(code)
	case "echo-args":
		for i, a := range os.Args {
			if i > 0 {
				fmt.Print(" ")
			}
			fmt.Print(a)
		}
		fmt.Println()
		os.Exit(0)
	case "catch-term":
		ch := make(chan os.Signal, 2)
		signal.Notify(ch, syscall.SIGTERM, syscall.SIGINT)
		_ = os.WriteFile(os.Getenv("FAKE_READY_FILE"), []byte(strconv.Itoa(os.Getpid())), 0o600)
		sig := <-ch
		_ = os.WriteFile(os.Getenv("FAKE_SIG_FILE"), []byte(sig.String()), 0o600)
		os.Exit(0)
	case "ignore-term":
		ch := make(chan os.Signal, 2)
		signal.Notify(ch, syscall.SIGTERM, syscall.SIGINT)
		_ = os.WriteFile(os.Getenv("FAKE_READY_FILE"), []byte(strconv.Itoa(os.Getpid())), 0o600)
		for {
			select {
			case <-ch:
			case <-time.After(30 * time.Second):
				os.Exit(0)
			}
		}
	case "spawn-zombie":
		// Spawn a middle process that spawns a grandchild and exits immediately,
		// so the grandchild is orphaned and reparented to the subreaper (launcher).
		exe, _ := os.Executable()
		cmd := exec.Command(exe)
		cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
		cmd.Env = append(os.Environ(), "FAKE_CHILD_MODE=zombie-middle")
		if err := cmd.Start(); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(2)
		}
		_ = cmd.Wait()
		_ = os.WriteFile(os.Getenv("FAKE_READY_FILE"), []byte("ready"), 0o600)
		deadline := time.Now().Add(10 * time.Second)
		for time.Now().Before(deadline) {
			if _, err := os.Stat(os.Getenv("FAKE_DONE_FILE")); err == nil {
				os.Exit(0)
			}
			time.Sleep(20 * time.Millisecond)
		}
		os.Exit(0)
	case "zombie-middle":
		exe, _ := os.Executable()
		cmd := exec.Command(exe)
		cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
		cmd.Env = append(os.Environ(), "FAKE_CHILD_MODE=zombie-grandchild")
		if err := cmd.Start(); err != nil {
			os.Exit(3)
		}
		_ = os.WriteFile(os.Getenv("FAKE_GRANDCHILD_PID"), []byte(strconv.Itoa(cmd.Process.Pid)), 0o600)
		// Exit immediately without waiting for grandchild so grandchild is
		// reparented to the subreaper (launcher).
		os.Exit(0)
	case "zombie-grandchild":
		time.Sleep(50 * time.Millisecond)
		os.Exit(0)
	case "hold-lock":
		_ = os.WriteFile(os.Getenv("FAKE_READY_FILE"), []byte(strconv.Itoa(os.Getpid())), 0o600)
		deadline := time.Now().Add(10 * time.Second)
		for time.Now().Before(deadline) {
			if _, err := os.Stat(os.Getenv("FAKE_DONE_FILE")); err == nil {
				os.Exit(0)
			}
			time.Sleep(20 * time.Millisecond)
		}
		os.Exit(0)
	default:
		fmt.Fprintf(os.Stderr, "unknown FAKE_CHILD_MODE %q\n", mode)
		os.Exit(99)
	}
}
`
	if err := os.WriteFile(filepath.Join(srcDir, "main.go"), []byte(src), 0o600); err != nil {
		t.Fatal(err)
	}
	binPath := filepath.Join(srcDir, "fakechild")
	cmd := exec.Command("go", "build", "-o", binPath, filepath.Join(srcDir, "main.go"))
	cmd.Env = append(os.Environ(), "CGO_ENABLED=0")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("building fake child: %v\n%s", err, out)
	}
	b, err := os.ReadFile(binPath)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func waitForFile(t *testing.T, path string, timeout time.Duration) string {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		b, err := os.ReadFile(path)
		if err == nil && len(b) > 0 {
			return string(b)
		}
		time.Sleep(15 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", path)
	return ""
}

// TestLauncherHelperSubprocess is invoked by process tests as a subprocess so
// each supervision / shim scenario runs in its own real OS process (and with
// PR_SET_CHILD_SUBREAPER for zombie reaping).
func TestLauncherHelperSubprocess(t *testing.T) {
	if os.Getenv("VARLATCH_LAUNCHER_HELPER") != "1" {
		return
	}
	if os.Getenv("VARLATCH_HELPER_SUBREAPER") == "1" {
		if err := unix.Prctl(unix.PR_SET_CHILD_SUBREAPER, 1, 0, 0, 0); err != nil {
			fmt.Fprintf(os.Stderr, "PR_SET_CHILD_SUBREAPER: %v\n", err)
			os.Exit(98)
		}
	}
	grace, _ := time.ParseDuration(os.Getenv("VARLATCH_HELPER_GRACE"))
	paths := Paths{
		SeedDir:              os.Getenv("VARLATCH_HELPER_SEED"),
		OptDir:               os.Getenv("VARLATCH_HELPER_OPT"),
		TrustedRoot:          os.Getenv("VARLATCH_HELPER_TRUSTED"),
		RuntimeDir:           os.Getenv("VARLATCH_HELPER_RUNTIME"),
		DataDir:              os.Getenv("VARLATCH_HELPER_DATA"),
		ConfDir:              os.Getenv("VARLATCH_HELPER_CONF_DIR"),
		KeysDir:              os.Getenv("VARLATCH_HELPER_KEYS"),
		ConfPath:             os.Getenv("VARLATCH_HELPER_CONF"),
		Arch:                 runtime.GOARCH,
		StopGrace:            grace,
		HealthSocketOverride: os.Getenv("VARLATCH_HELPER_HEALTH_SOCK"),
		ExitOnRefusal:        os.Getenv("VARLATCH_HELPER_EXIT_REFUSAL") == "1",
	}
	var argv []string
	if err := json.Unmarshal([]byte(os.Getenv("VARLATCH_HELPER_ARGV")), &argv); err != nil {
		fmt.Fprintf(os.Stderr, "bad helper argv: %v\n", err)
		os.Exit(97)
	}
	os.Exit(run(argv, paths, os.Stdout, os.Stderr))
}

func startHelper(t *testing.T, fx seedFixture, argv []string, extraEnv ...string) *exec.Cmd {
	t.Helper()
	testBin, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	argvJSON, err := json.Marshal(argv)
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(testBin, "-test.run=^TestLauncherHelperSubprocess$")
	cmd.Env = append(os.Environ(),
		"VARLATCH_LAUNCHER_HELPER=1",
		"VARLATCH_HELPER_SEED="+fx.paths.SeedDir,
		"VARLATCH_HELPER_OPT="+fx.paths.OptDir,
		"VARLATCH_HELPER_TRUSTED="+fx.paths.TrustedRoot,
		"VARLATCH_HELPER_RUNTIME="+fx.paths.RuntimeDir,
		"VARLATCH_HELPER_DATA="+fx.paths.DataDir,
		"VARLATCH_HELPER_CONF_DIR="+fx.paths.ConfDir,
		"VARLATCH_HELPER_KEYS="+fx.paths.KeysDir,
		"VARLATCH_HELPER_CONF="+fx.paths.ConfPath,
		"VARLATCH_HELPER_GRACE="+fx.paths.StopGrace.String(),
		"VARLATCH_HELPER_HEALTH_SOCK="+fx.paths.HealthSocketOverride,
		"VARLATCH_HELPER_ARGV="+string(argvJSON),
	)
	cmd.Env = append(cmd.Env, extraEnv...)
	return cmd
}

func TestProcessSupervision(t *testing.T) {
	fakeBin := buildFakeChild(t)

	t.Run("launcher --version forwards to seed varlatchd unchanged", func(t *testing.T) {
		fx := makeSeedFixture(t, "0.60.0", true, fakeBin, fakeBin)
		cmd := startHelper(t, fx, []string{"/opt/varlatch/launcher", "--version"},
			"FAKE_CHILD_MODE=echo-args",
		)
		out, err := cmd.Output()
		if err != nil {
			t.Fatalf("launcher --version: %v", err)
		}
		if got, want := strings.TrimSpace(string(out)), "/opt/varlatch/varlatchd --version"; got != want {
			t.Fatalf("launcher --version forwarded argv = %q, want %q", got, want)
		}
	})

	t.Run("exit status passes through", func(t *testing.T) {
		fx := makeSeedFixture(t, "0.60.0", true, fakeBin, fakeBin)
		for _, want := range []int{0, 1, 42, 78} {
			cmd := startHelper(t, fx, []string{"/opt/varlatch/launcher", "serve"},
				"FAKE_CHILD_MODE=exit",
				"FAKE_CHILD_EXIT="+strconv.Itoa(want),
			)
			err := cmd.Run()
			got := 0
			if err != nil {
				var ee *exec.ExitError
				if !errors.As(err, &ee) {
					t.Fatalf("want exit %d: %v", want, err)
				}
				got = ee.ExitCode()
			}
			if got != want {
				t.Fatalf("exit status: got %d, want %d", got, want)
			}
		}
	})

	t.Run("SIGTERM is forwarded and health reports serving", func(t *testing.T) {
		fx := makeSeedFixture(t, "0.60.0", true, fakeBin, fakeBin)
		readyFile := filepath.Join(fx.paths.DataDir, "ready")
		sigFile := filepath.Join(fx.paths.DataDir, "sig")
		cmd := startHelper(t, fx, []string{"/opt/varlatch/launcher", "serve"},
			"FAKE_CHILD_MODE=catch-term",
			"FAKE_READY_FILE="+readyFile,
			"FAKE_SIG_FILE="+sigFile,
		)
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		waitForFile(t, readyFile, 5*time.Second)

		// Verify health reports healthy while child serves. The child writes
		// its ready file before the launcher records "serving", so poll.
		var rep HealthReport
		var err error
		for deadline := time.Now().Add(10 * time.Second); ; {
			rep, err = queryHealth(fx.paths)
			if err == nil && rep.Healthy && rep.State == "serving" {
				break
			}
			if time.Now().After(deadline) {
				break
			}
			time.Sleep(50 * time.Millisecond)
		}
		if err != nil || !rep.Healthy || rep.State != "serving" || !rep.Signed {
			t.Fatalf("queryHealth while serving: rep=%+v err=%v", rep, err)
		}

		if err := cmd.Process.Signal(syscall.SIGTERM); err != nil {
			t.Fatal(err)
		}
		if err := cmd.Wait(); err != nil {
			t.Fatalf("launcher wait after SIGTERM: %v", err)
		}
		gotSig := waitForFile(t, sigFile, time.Second)
		if gotSig != syscall.SIGTERM.String() {
			t.Fatalf("child received %q, want %q", gotSig, syscall.SIGTERM.String())
		}
	})

	t.Run("SIGKILL comes after grace period", func(t *testing.T) {
		fx := makeSeedFixture(t, "0.60.0", false, fakeBin, fakeBin)
		fx.paths.StopGrace = 250 * time.Millisecond
		readyFile := filepath.Join(fx.paths.DataDir, "ready")
		cmd := startHelper(t, fx, []string{"/opt/varlatch/launcher", "serve"},
			"FAKE_CHILD_MODE=ignore-term",
			"FAKE_READY_FILE="+readyFile,
		)
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		waitForFile(t, readyFile, 5*time.Second)

		start := time.Now()
		if err := cmd.Process.Signal(syscall.SIGTERM); err != nil {
			t.Fatal(err)
		}
		err := cmd.Wait()
		elapsed := time.Since(start)
		var ee *exec.ExitError
		if !errors.As(err, &ee) || ee.ExitCode() != 128+int(syscall.SIGKILL) {
			t.Fatalf("after grace SIGKILL: got err=%v, want exit %d", err, 128+int(syscall.SIGKILL))
		}
		if elapsed < 200*time.Millisecond || elapsed > 5*time.Second {
			t.Fatalf("grace elapsed %v, expected ~250ms", elapsed)
		}
	})

	t.Run("zombies are reaped", func(t *testing.T) {
		fx := makeSeedFixture(t, "0.60.0", false, fakeBin, fakeBin)
		readyFile := filepath.Join(fx.paths.DataDir, "ready")
		doneFile := filepath.Join(fx.paths.DataDir, "done")
		gcPIDFile := filepath.Join(fx.paths.DataDir, "gc.pid")

		cmd := startHelper(t, fx, []string{"/opt/varlatch/launcher", "serve"},
			"VARLATCH_HELPER_SUBREAPER=1",
			"FAKE_CHILD_MODE=spawn-zombie",
			"FAKE_READY_FILE="+readyFile,
			"FAKE_DONE_FILE="+doneFile,
			"FAKE_GRANDCHILD_PID="+gcPIDFile,
		)
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		defer func() {
			_ = os.WriteFile(doneFile, []byte("go"), 0o600)
			_ = cmd.Wait()
		}()

		waitForFile(t, readyFile, 5*time.Second)
		gcPIDStr := strings.TrimSpace(waitForFile(t, gcPIDFile, 5*time.Second))
		gcPID, err := strconv.Atoi(gcPIDStr)
		if err != nil {
			t.Fatalf("bad grandchild pid %q: %v", gcPIDStr, err)
		}

		// Wait until the orphaned grandchild has exited AND been reaped by
		// launcher (no longer present in /proc, not stuck in Z state).
		deadline := time.Now().Add(5 * time.Second)
		reaped := false
		for time.Now().Before(deadline) {
			if err := syscall.Kill(gcPID, 0); errors.Is(err, syscall.ESRCH) {
				reaped = true
				break
			}
			time.Sleep(25 * time.Millisecond)
		}
		if !reaped {
			stat, _ := os.ReadFile(fmt.Sprintf("/proc/%d/stat", gcPID))
			t.Fatalf("orphaned grandchild %d was not reaped by launcher (stat=%q)", gcPID, string(stat))
		}
	})

	t.Run("shim lock fd survives exec and exclusive lock blocks shim", func(t *testing.T) {
		fx := makeSeedFixture(t, "0.60.0", true, fakeBin, fakeBin)
		work := t.TempDir()
		readyFile := filepath.Join(work, "ready")
		doneFile := filepath.Join(work, "done")
		lockPath := filepath.Join(fx.paths.RuntimeDir, "operation.lock")

		// 1. Run shim (argv[0] = /opt/varlatch/varlatchd); it acquires shared
		// lock and execveat's the fake child, keeping the lock fd open.
		cmd := startHelper(t, fx, []string{"/opt/varlatch/varlatchd", "admin", "status"},
			"FAKE_CHILD_MODE=hold-lock",
			"FAKE_READY_FILE="+readyFile,
			"FAKE_DONE_FILE="+doneFile,
		)
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		waitForFile(t, readyFile, 5*time.Second)

		// Try taking an exclusive non-blocking flock: MUST fail with
		// EWOULDBLOCK because the exec'd child still holds the shared lock fd!
		lf, err := os.OpenFile(lockPath, os.O_RDWR, 0o600)
		if err != nil {
			t.Fatalf("opening operation.lock: %v", err)
		}
		if err := unix.Flock(int(lf.Fd()), unix.LOCK_EX|unix.LOCK_NB); !errors.Is(err, syscall.EWOULDBLOCK) {
			_ = lf.Close()
			t.Fatalf("expected EWOULDBLOCK while shim child holds shared lock, got %v", err)
		}

		// Let the exec'd child exit; the shared lock must release automatically.
		if err := os.WriteFile(doneFile, []byte("done"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := cmd.Wait(); err != nil {
			_ = lf.Close()
			t.Fatalf("shim child wait: %v", err)
		}
		if err := unix.Flock(int(lf.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
			_ = lf.Close()
			t.Fatalf("expected exclusive lock to succeed after shim child exited: %v", err)
		}

		// 2. While exclusive lock is held, a new shim invocation must refuse!
		blocked := startHelper(t, fx, []string{"/opt/varlatch/varlatch", "--version"},
			"FAKE_CHILD_MODE=exit",
			"FAKE_CHILD_EXIT=0",
		)
		out, err := blocked.CombinedOutput()
		_ = lf.Close()
		if err == nil {
			t.Fatalf("shim succeeded while exclusive operation lock was held (output=%q)", string(out))
		}
		if !strings.Contains(string(out), "operation.lock") {
			t.Fatalf("expected refusal naming operation.lock, got: %q", string(out))
		}
	})
}
