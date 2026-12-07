// SPDX-License-Identifier: AGPL-3.0-or-later

// Command launcher is the single-container image's PID 1 supervisor, shim,
// and health probe (ADR-0076 slice L1, pinned mode only).
//
// Multi-call by argv[0]:
//
//   - launcher serve [--config <file>]   verify the seed, bind the health
//     socket, and supervise the seed varlatchd as PID 1.
//   - launcher health                    query the running launcher's health
//     socket and exit 0 (healthy) or 1 (unhealthy).
//   - launcher version | --launcher-version  print the launcher's version (and
//     whether the seed is unsigned).
//   - launcher <other args...>           forward to the verified seed varlatchd
//     unchanged (e.g. `docker run IMAGE --version` or `admin ...`), taking the
//     operation lock shared if the runtime volume is mounted.
//   - varlatchd ...                      shim: take the operation lock shared
//     (if mounted), verify the seed, and execveat the seed varlatchd keeping
//     the lock descriptor open across the exec.
//   - varlatch ...                       shim: same for the seed varlatch CLI.
//
// The launcher does not open the database, does not read keys, and opens no
// outbound network connection.
package main

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/varlatch/varlatch/go/lib/buildinfo"
	"github.com/varlatch/varlatch/go/server/config"
)

const (
	exitOK     = 0
	exitFail   = 1
	exitUsage  = 64
	exitConfig = 78

	defaultSeedDir     = "/opt/varlatch/seed"
	defaultTrustedRoot = "/opt/varlatch/trusted_root.json"
	defaultRuntimeDir  = "/var/lib/varlatch-runtime"
	defaultStopGrace   = 20 * time.Second
)

// Paths holds the filesystem paths and runtime settings the launcher reads.
// Tests replace these to run without touching container paths.
type Paths struct {
	SeedDir              string
	TrustedRoot          string
	RuntimeDir           string
	ConfPath             string
	Arch                 string
	StopGrace            time.Duration
	HealthSocketOverride string
	// Stdio is inherited by supervised children; nil entries fall back to
	// os.Stdin, os.Stdout, os.Stderr.
	Stdio [3]*os.File
}

func defaultPaths() Paths {
	return Paths{
		SeedDir:     defaultSeedDir,
		TrustedRoot: defaultTrustedRoot,
		RuntimeDir:  defaultRuntimeDir,
		ConfPath:    config.DefaultPath,
		Arch:        runtime.GOARCH,
		StopGrace:   defaultStopGrace,
	}
}

func main() {
	os.Exit(run(os.Args, defaultPaths(), os.Stdout, os.Stderr))
}

func run(argv []string, paths Paths, stdout, stderr io.Writer) int {
	if len(argv) == 0 {
		fmt.Fprintln(stderr, "launcher: missing argv[0]")
		return exitUsage
	}
	if paths.Arch == "" {
		paths.Arch = runtime.GOARCH
	}
	if paths.StopGrace <= 0 {
		paths.StopGrace = defaultStopGrace
	}
	if paths.ConfPath == "" {
		paths.ConfPath = config.DefaultPath
	}

	switch filepath.Base(argv[0]) {
	case "varlatchd":
		return runShim(paths, "varlatchd", argv, stderr)
	case "varlatch":
		return runShim(paths, "varlatch", argv, stderr)
	case "launcher":
		return runLauncher(paths, argv[1:], stdout, stderr)
	default:
		fmt.Fprintf(stderr, "launcher: unknown invocation name %q (expected launcher, varlatchd, or varlatch)\n", argv[0])
		return exitUsage
	}
}

func runLauncher(paths Paths, args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprintln(stderr, "Usage: launcher serve [--config <file>] | launcher health | launcher version | launcher <varlatchd args...>")
		return exitUsage
	}
	switch args[0] {
	case "health":
		if len(args) != 1 {
			fmt.Fprintln(stderr, "Usage: launcher health")
			return exitUsage
		}
		return runHealth(paths, stdout, stderr)
	case "version", "--launcher-version":
		if len(args) != 1 {
			fmt.Fprintln(stderr, "Usage: launcher version")
			return exitUsage
		}
		return runVersion(paths, stdout, stderr)
	case "serve":
		return runServe(paths, args, stdout, stderr)
	default:
		// Forward all other arguments (including `--version` and `admin ...`)
		// unchanged to the verified seed varlatchd so `docker run IMAGE ...`
		// preserves existing container behavior.
		return runOneOff(paths, args, stderr)
	}
}

func runVersion(paths Paths, stdout, stderr io.Writer) int {
	unsigned, err := hasUnsignedMarker(paths.SeedDir)
	if err != nil {
		fmt.Fprintf(stderr, "launcher: %v\n", err)
		return exitConfig
	}
	if unsigned {
		fmt.Fprintf(stdout, "launcher %s (unsigned)\n", buildinfo.LauncherVersion)
		return exitOK
	}
	fmt.Fprintf(stdout, "launcher %s\n", buildinfo.LauncherVersion)
	return exitOK
}

// checkNoRecord refuses to start when /var/lib/varlatch-runtime/record.json
// exists (or cannot be inspected cleanly). Slice L1 never runs a seed next to
// a managed record (ADR-0076 Decision 2).
func checkNoRecord(runtimeDir string) error {
	recordPath := filepath.Join(runtimeDir, "record.json")
	_, err := os.Lstat(recordPath)
	if err == nil {
		return fmt.Errorf("%s exists, which requires a newer launcher supporting managed records; refusing to run the seed next to a record", recordPath)
	}
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	return fmt.Errorf("checking %s: %w", recordPath, err)
}

// configPathFromArgs extracts --config <path> (or --config=<path>) from args,
// falling back to defaultPath.
func configPathFromArgs(args []string, defaultPath string) string {
	path := defaultPath
	for i := 0; i < len(args); i++ {
		if args[i] == "--config" && i+1 < len(args) {
			path = args[i+1]
			i++
			continue
		}
		if v, ok := strings.CutPrefix(args[i], "--config="); ok {
			path = v
		}
	}
	return path
}

// checkReleasesMode reads only the `releases` key of confPath using
// go/server/config's parser. Absent or "pinned" returns ReleasesPinned;
// "managed" or any other value is refused.
func checkReleasesMode(confPath string) (string, error) {
	mode, err := config.LoadReleases(confPath)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return config.ReleasesPinned, nil
		}
		return "", fmt.Errorf("reading releases mode from %s: %w", confPath, err)
	}
	switch mode {
	case "", config.ReleasesPinned:
		return config.ReleasesPinned, nil
	case config.ReleasesManaged:
		return "", fmt.Errorf("releases = managed in %s is not supported by this launcher yet; set releases = pinned or omit releases", confPath)
	default:
		return "", fmt.Errorf("unsupported releases mode %q in %s", mode, confPath)
	}
}

func newLogger(w io.Writer) *slog.Logger {
	return slog.New(slog.NewJSONHandler(w, nil)).With("component", "launcher")
}

func runServe(paths Paths, args []string, stdout, stderr io.Writer) int {
	log := newLogger(stdout)
	fail := func(code int, msg string, attrs ...any) int {
		log.Error(msg, attrs...)
		fmt.Fprintf(stderr, "launcher: %s\n", msg)
		return code
	}

	if err := disableDumps(); err != nil {
		return fail(exitFail, "could not set PR_SET_DUMPABLE to 0: "+err.Error())
	}

	if err := checkNoRecord(paths.RuntimeDir); err != nil {
		return fail(exitConfig, err.Error())
	}
	confPath := configPathFromArgs(args[1:], paths.ConfPath)
	mode, err := checkReleasesMode(confPath)
	if err != nil {
		return fail(exitConfig, err.Error(), "config", confPath)
	}

	seed, err := verifySeed(paths, "varlatchd")
	if err != nil {
		return fail(exitConfig, "seed verification failed: "+err.Error())
	}
	defer seed.file.Close()

	if !seed.signed {
		log.Warn("running unsigned development seed image; Sigstore signature verification is disabled because UNSIGNED marker is present",
			"launcherVersion", buildinfo.LauncherVersion,
			"seedVersion", seed.version,
			"mode", mode,
		)
	}

	initialHealth := HealthReport{
		Healthy:         false,
		State:           "starting",
		LauncherVersion: buildinfo.LauncherVersion,
		Mode:            mode,
		Signed:          seed.signed,
		Unsigned:        !seed.signed,
		SeedVersion:     seed.version,
	}
	hs, err := startHealthServer(paths, initialHealth)
	if err != nil {
		return fail(exitFail, "could not bind health socket: "+err.Error())
	}
	defer hs.Close()

	childArgv := append([]string{"/opt/varlatch/varlatchd"}, args...)
	log.Info("starting seed varlatchd",
		"launcherVersion", buildinfo.LauncherVersion,
		"seedVersion", seed.version,
		"mode", mode,
		"signed", seed.signed,
	)

	code, err := superviseChild(seed.file, childArgv, os.Environ(), paths.Stdio, paths.StopGrace, log,
		func(pid int) {
			// Slice L1 health reports child process liveness (starting -> serving
			// -> stopping -> exited). Per ADR-0076 Decision 2, the launcher reads
			// only the `releases` key of varlatchd.conf (not `listen`) and opens no
			// network connections; slice L2 replaces this with the child's /healthz
			// result over the private channel.
			hs.Set(HealthReport{
				Healthy:         true,
				State:           "serving",
				LauncherVersion: buildinfo.LauncherVersion,
				Mode:            mode,
				Signed:          seed.signed,
				Unsigned:        !seed.signed,
				SeedVersion:     seed.version,
				PID:             pid,
			})
		},
		func() {
			hs.Set(HealthReport{
				Healthy:         false,
				State:           "stopping",
				LauncherVersion: buildinfo.LauncherVersion,
				Mode:            mode,
				Signed:          seed.signed,
				Unsigned:        !seed.signed,
				SeedVersion:     seed.version,
			})
		},
	)
	hs.Set(HealthReport{
		Healthy:         false,
		State:           "exited",
		LauncherVersion: buildinfo.LauncherVersion,
		Mode:            mode,
		Signed:          seed.signed,
		Unsigned:        !seed.signed,
		SeedVersion:     seed.version,
	})
	if err != nil {
		return fail(exitFail, "failed to run seed varlatchd: "+err.Error())
	}
	return code
}

func runOneOff(paths Paths, args []string, stderr io.Writer) int {
	if err := checkNoRecord(paths.RuntimeDir); err != nil {
		fmt.Fprintf(stderr, "launcher: %v\n", err)
		return exitConfig
	}
	confPath := configPathFromArgs(args[1:], paths.ConfPath)
	if _, err := checkReleasesMode(confPath); err != nil {
		fmt.Fprintf(stderr, "launcher: %v\n", err)
		return exitConfig
	}
	lockFile, err := acquireSharedOpLock(paths.RuntimeDir)
	if err != nil {
		fmt.Fprintf(stderr, "launcher: %v\n", err)
		return exitFail
	}
	if lockFile != nil {
		defer lockFile.Close()
	}

	seed, err := verifySeed(paths, "varlatchd")
	if err != nil {
		fmt.Fprintf(stderr, "launcher: seed verification failed: %v\n", err)
		return exitConfig
	}
	defer seed.file.Close()

	if !seed.signed {
		fmt.Fprintf(stderr, "launcher: WARNING: running unsigned development seed image (%s)\n", seed.version)
	}

	childArgv := append([]string{"/opt/varlatch/varlatchd"}, args...)
	log := newLogger(io.Discard)
	code, err := superviseChild(seed.file, childArgv, os.Environ(), paths.Stdio, paths.StopGrace, log, nil, nil)
	if err != nil {
		fmt.Fprintf(stderr, "launcher: failed to run seed varlatchd: %v\n", err)
		return exitFail
	}
	return code
}

func runShim(paths Paths, target string, argv []string, stderr io.Writer) int {
	if err := checkNoRecord(paths.RuntimeDir); err != nil {
		fmt.Fprintf(stderr, "%s: %v\n", target, err)
		return exitConfig
	}
	confPath := paths.ConfPath
	if target == "varlatchd" && len(argv) > 1 {
		confPath = configPathFromArgs(argv[1:], paths.ConfPath)
	}
	if _, err := checkReleasesMode(confPath); err != nil {
		fmt.Fprintf(stderr, "%s: %v\n", target, err)
		return exitConfig
	}
	lockFile, err := acquireSharedOpLock(paths.RuntimeDir)
	if err != nil {
		fmt.Fprintf(stderr, "%s: %v\n", target, err)
		return exitFail
	}
	if lockFile != nil {
		if err := clearCloexec(int(lockFile.Fd())); err != nil {
			_ = lockFile.Close()
			fmt.Fprintf(stderr, "%s: keeping operation lock across exec: %v\n", target, err)
			return exitFail
		}
	}

	seed, err := verifySeed(paths, target)
	if err != nil {
		if lockFile != nil {
			_ = lockFile.Close()
		}
		fmt.Fprintf(stderr, "%s: seed verification failed: %v\n", target, err)
		return exitConfig
	}

	if !seed.signed {
		fmt.Fprintf(stderr, "%s: WARNING: running unsigned development seed image (%s)\n", target, seed.version)
	}

	err = execVerifiedFD(int(seed.file.Fd()), argv, os.Environ())
	runtime.KeepAlive(lockFile)
	runtime.KeepAlive(seed.file)
	if lockFile != nil {
		_ = lockFile.Close()
	}
	_ = seed.file.Close()
	fmt.Fprintf(stderr, "%s: exec seed binary: %v\n", target, err)
	return exitFail
}
