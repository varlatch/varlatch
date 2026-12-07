// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build linux

package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"syscall"
	"unsafe"

	"golang.org/x/sys/unix"

	"github.com/varlatch/varlatch/go/lib/launcherchan"
)

const (
	requiredLandlockABI = 3
	sandboxSubcommand   = "__sandbox-exec"
)

const (
	landlockABI1Mask uint64 = unix.LANDLOCK_ACCESS_FS_EXECUTE |
		unix.LANDLOCK_ACCESS_FS_WRITE_FILE |
		unix.LANDLOCK_ACCESS_FS_READ_FILE |
		unix.LANDLOCK_ACCESS_FS_READ_DIR |
		unix.LANDLOCK_ACCESS_FS_REMOVE_DIR |
		unix.LANDLOCK_ACCESS_FS_REMOVE_FILE |
		unix.LANDLOCK_ACCESS_FS_MAKE_CHAR |
		unix.LANDLOCK_ACCESS_FS_MAKE_DIR |
		unix.LANDLOCK_ACCESS_FS_MAKE_REG |
		unix.LANDLOCK_ACCESS_FS_MAKE_SOCK |
		unix.LANDLOCK_ACCESS_FS_MAKE_FIFO |
		unix.LANDLOCK_ACCESS_FS_MAKE_BLOCK |
		unix.LANDLOCK_ACCESS_FS_MAKE_SYM

	landlockABI2Mask uint64 = landlockABI1Mask | unix.LANDLOCK_ACCESS_FS_REFER
	landlockABI3Mask uint64 = landlockABI2Mask | unix.LANDLOCK_ACCESS_FS_TRUNCATE

	// Data directory: read and write, no execute, no device nodes.
	landlockDataAccess uint64 = unix.LANDLOCK_ACCESS_FS_READ_FILE |
		unix.LANDLOCK_ACCESS_FS_READ_DIR |
		unix.LANDLOCK_ACCESS_FS_WRITE_FILE |
		unix.LANDLOCK_ACCESS_FS_REMOVE_DIR |
		unix.LANDLOCK_ACCESS_FS_REMOVE_FILE |
		unix.LANDLOCK_ACCESS_FS_MAKE_DIR |
		unix.LANDLOCK_ACCESS_FS_MAKE_REG |
		unix.LANDLOCK_ACCESS_FS_MAKE_SOCK |
		unix.LANDLOCK_ACCESS_FS_MAKE_FIFO |
		unix.LANDLOCK_ACCESS_FS_MAKE_SYM |
		unix.LANDLOCK_ACCESS_FS_REFER |
		unix.LANDLOCK_ACCESS_FS_TRUNCATE

	// Config and keys: read-only.
	landlockReadDirAccess  uint64 = unix.LANDLOCK_ACCESS_FS_READ_FILE | unix.LANDLOCK_ACCESS_FS_READ_DIR
	landlockReadFileAccess uint64 = unix.LANDLOCK_ACCESS_FS_READ_FILE

	// /opt/varlatch and /var/lib/varlatch-runtime: read and execute only.
	landlockReadExecDirAccess  uint64 = unix.LANDLOCK_ACCESS_FS_READ_FILE | unix.LANDLOCK_ACCESS_FS_READ_DIR | unix.LANDLOCK_ACCESS_FS_EXECUTE
	landlockReadExecFileAccess uint64 = unix.LANDLOCK_ACCESS_FS_READ_FILE | unix.LANDLOCK_ACCESS_FS_EXECUTE
)

// sandboxPolicy is passed to the launcher binary in child stub mode.
type sandboxPolicy struct {
	DataDir              string `json:"dataDir"`
	ConfDir              string `json:"confDir"`
	KeysDir              string `json:"keysDir"`
	OptDir               string `json:"optDir"`
	RuntimeDir           string `json:"runtimeDir"`
	Required             bool   `json:"required"`
	IncludeSystemRuntime bool   `json:"includeSystemRuntime"`
}

// sandboxConfirm is written by the sandbox stub to its confirmation pipe right
// after landlock_restrict_self succeeds (or fails) and before execveat.
type sandboxConfirm struct {
	Active bool   `json:"active"`
	ABI    int    `json:"abi"`
	Error  string `json:"error,omitempty"`
}

// landlockRestrictSelf invokes landlock_restrict_self(2); tests override this
// in TestMain to simulate seccomp blocking restrict_self after create_ruleset.
var landlockRestrictSelf = func(rulesetFD int) error {
	_, _, errno := unix.Syscall(unix.SYS_LANDLOCK_RESTRICT_SELF, uintptr(rulesetFD), 0, 0)
	if errno != 0 {
		return fmt.Errorf("landlock_restrict_self: %w", errno)
	}
	return nil
}

func handledMaskForABI(abi int) uint64 {
	switch {
	case abi >= 3:
		return landlockABI3Mask
	case abi == 2:
		return landlockABI2Mask
	case abi == 1:
		return landlockABI1Mask
	default:
		return 0
	}
}

func queryLandlockABI() (int, error) {
	abi, _, errno := unix.Syscall(
		unix.SYS_LANDLOCK_CREATE_RULESET,
		0,
		0,
		unix.LANDLOCK_CREATE_RULESET_VERSION,
	)
	if errno != 0 {
		return 0, errno
	}
	return int(abi), nil
}

// buildLandlockRuleset creates a Landlock ruleset descriptor for abi and
// populates all path-beneath rules for policy. Caller must close the returned fd.
func buildLandlockRuleset(abi int, policy sandboxPolicy) (int, error) {
	handled := handledMaskForABI(abi)
	if handled == 0 {
		return -1, fmt.Errorf("landlock ABI %d is unsupported", abi)
	}
	// Pass only the first uint64 (Handled_access_fs, 8 bytes) so older kernels
	// with ABI 1..3 accept the struct size cleanly.
	attr := unix.LandlockRulesetAttr{Handled_access_fs: handled}
	rfd, _, errno := unix.Syscall(
		unix.SYS_LANDLOCK_CREATE_RULESET,
		uintptr(unsafe.Pointer(&attr)),
		unsafe.Sizeof(attr.Handled_access_fs),
		0,
	)
	if errno != 0 {
		return -1, fmt.Errorf("landlock_create_ruleset: %w", errno)
	}
	rulesetFD := int(rfd)
	fail := func(err error) (int, error) {
		_ = unix.Close(rulesetFD)
		return -1, err
	}

	addPath := func(path string, dirAccess, fileAccess uint64, mustExist bool) error {
		if path == "" {
			return nil
		}
		fd, err := unix.Open(path, unix.O_PATH|unix.O_CLOEXEC, 0)
		if err != nil {
			if !mustExist && errors.Is(err, fs.ErrNotExist) {
				return nil
			}
			return fmt.Errorf("opening %s for landlock rule: %w", path, err)
		}
		defer unix.Close(fd)

		var st unix.Stat_t
		if err := unix.Fstat(fd, &st); err != nil {
			return fmt.Errorf("fstat %s for landlock rule: %w", path, err)
		}
		access := fileAccess
		if st.Mode&unix.S_IFMT == unix.S_IFDIR {
			access = dirAccess
		}
		access &= handled
		if access == 0 {
			return nil
		}
		rule := unix.LandlockPathBeneathAttr{
			Allowed_access: access,
			Parent_fd:      int32(fd),
		}
		_, _, errno := unix.Syscall6(
			unix.SYS_LANDLOCK_ADD_RULE,
			uintptr(rulesetFD),
			unix.LANDLOCK_RULE_PATH_BENEATH,
			uintptr(unsafe.Pointer(&rule)),
			0, 0, 0,
		)
		if errno != 0 {
			return fmt.Errorf("landlock_add_rule(%s): %w", path, errno)
		}
		return nil
	}

	// addRegularFile grants fileAccess ONLY when path resolves to a regular
	// file (never a directory, preventing e.g. SSL_CERT_FILE=/etc from
	// broadening the ruleset).
	addRegularFile := func(path string, fileAccess uint64) error {
		if path == "" {
			return nil
		}
		fd, err := unix.Open(path, unix.O_PATH|unix.O_CLOEXEC, 0)
		if err != nil {
			if errors.Is(err, fs.ErrNotExist) {
				return nil
			}
			return fmt.Errorf("opening %s for landlock rule: %w", path, err)
		}
		defer unix.Close(fd)

		var st unix.Stat_t
		if err := unix.Fstat(fd, &st); err != nil {
			return fmt.Errorf("fstat %s for landlock rule: %w", path, err)
		}
		if st.Mode&unix.S_IFMT != unix.S_IFREG {
			return nil
		}
		access := fileAccess & handled
		if access == 0 {
			return nil
		}
		rule := unix.LandlockPathBeneathAttr{
			Allowed_access: access,
			Parent_fd:      int32(fd),
		}
		_, _, errno := unix.Syscall6(
			unix.SYS_LANDLOCK_ADD_RULE,
			uintptr(rulesetFD),
			unix.LANDLOCK_RULE_PATH_BENEATH,
			uintptr(unsafe.Pointer(&rule)),
			0, 0, 0,
		)
		if errno != 0 {
			return fmt.Errorf("landlock_add_rule(%s): %w", path, errno)
		}
		return nil
	}

	// Core ADR-0076 Decision 3 ruleset:
	// - read+write on /var/lib/varlatch
	// - read on /etc/varlatch and /keys
	// - read+execute on /opt/varlatch and /var/lib/varlatch-runtime
	if err := addPath(policy.DataDir, landlockDataAccess, landlockReadFileAccess|unix.LANDLOCK_ACCESS_FS_WRITE_FILE, policy.Required); err != nil {
		return fail(err)
	}
	if err := addPath(policy.ConfDir, landlockReadDirAccess, landlockReadFileAccess, false); err != nil {
		return fail(err)
	}
	if err := addPath(policy.KeysDir, landlockReadDirAccess, landlockReadFileAccess, false); err != nil {
		return fail(err)
	}
	if err := addPath(policy.OptDir, landlockReadExecDirAccess, landlockReadExecFileAccess, policy.Required); err != nil {
		return fail(err)
	}
	if err := addPath(policy.RuntimeDir, landlockReadExecDirAccess, landlockReadExecFileAccess, policy.Required); err != nil {
		return fail(err)
	}

	// Narrow read-only system runtime files needed by Go's pure-Go DNS resolver,
	// TLS root loader (SSL_CERT_FILE), and timezone lookup inside distroless
	// containers. Never grants write access and never opens /etc as a whole.
	// SSL_CERT_FILE is granted strictly when it is a regular file, never a dir.
	if policy.IncludeSystemRuntime {
		sysReadFiles := []string{
			"/etc/resolv.conf",
			"/etc/hosts",
			"/etc/nsswitch.conf",
			"/etc/localtime",
		}
		if certFile := os.Getenv("SSL_CERT_FILE"); certFile != "" {
			sysReadFiles = append(sysReadFiles, certFile)
		}
		for _, p := range sysReadFiles {
			_ = addRegularFile(p, landlockReadFileAccess)
		}
		for _, p := range []string{"/etc/ssl/certs", "/usr/share/zoneinfo"} {
			_ = addPath(p, landlockReadDirAccess, landlockReadFileAccess, false)
		}
	}

	return rulesetFD, nil
}

// probeLandlock checks the kernel's Landlock ABI and dry-runs ruleset creation
// (without restricting the launcher process itself) to confirm seccomp/LSM
// permits creating the ruleset.
func probeLandlock(policy sandboxPolicy) launcherchan.SandboxStatus {
	abi, err := queryLandlockABI()
	if err != nil {
		return launcherchan.SandboxStatus{
			Available: false,
			ABI:       0,
			Reason:    fmt.Sprintf("Landlock unavailable: %v", err),
		}
	}
	if abi < 1 {
		return launcherchan.SandboxStatus{
			Available: false,
			ABI:       abi,
			Reason:    fmt.Sprintf("Landlock ABI %d is unsupported", abi),
		}
	}
	rfd, err := buildLandlockRuleset(abi, policy)
	if err != nil {
		return launcherchan.SandboxStatus{
			Available: false,
			ABI:       abi,
			Reason:    fmt.Sprintf("Landlock ruleset probe failed: %v", err),
		}
	}
	_ = unix.Close(rfd)
	return launcherchan.SandboxStatus{
		Available: true,
		ABI:       abi,
	}
}

// applyLandlockSelf locks the current OS thread under the Landlock ruleset.
// Must be called on a thread locked with runtime.LockOSThread() right before
// execveat on that same thread.
func applyLandlockSelf(abi int, policy sandboxPolicy) error {
	rfd, err := buildLandlockRuleset(abi, policy)
	if err != nil {
		return err
	}
	defer unix.Close(rfd)

	if err := unix.Prctl(unix.PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0); err != nil {
		return fmt.Errorf("PR_SET_NO_NEW_PRIVS: %w", err)
	}
	return landlockRestrictSelf(rfd)
}

func markAllExtraFDsCloexec(fallbackFDs []int) error {
	// Prefer Linux 5.11+ close_range(3, ~0U, CLOSE_RANGE_CLOEXEC), which works
	// without /proc access even after Landlock is active.
	if err := unix.CloseRange(3, ^uint(0), unix.CLOSE_RANGE_CLOEXEC); err == nil {
		return nil
	} else if !errors.Is(err, syscall.ENOSYS) && !errors.Is(err, syscall.EINVAL) {
		return fmt.Errorf("close_range(CLOSE_RANGE_CLOEXEC): %w", err)
	}
	for _, fd := range fallbackFDs {
		if fd >= 3 {
			_, _ = unix.FcntlInt(uintptr(fd), unix.F_SETFD, unix.FD_CLOEXEC)
		}
	}
	return nil
}

func listOpenFDs() []int {
	entries, err := os.ReadDir("/proc/self/fd")
	if err != nil {
		return nil
	}
	var out []int
	for _, e := range entries {
		if n, err := strconv.Atoi(e.Name()); err == nil && n >= 3 {
			out = append(out, n)
		}
	}
	return out
}

// runSandboxStub is the child stub mode of the launcher binary (ADR-0076
// Decision 3). It locks its OS thread, applies the Landlock ruleset, marks
// every descriptor except execFD and keepFDs close-on-exec, and calls
// execveat(AT_EMPTY_PATH) on execFD.
//
// Invocation:
//
//	launcher __sandbox-exec --policy <json> --exec-fd <fd> [--confirm-fd <fd>] [--keep-fd <fd> ...] -- <child argv...>
func runSandboxStub(args []string, stderr io.Writer) int {
	var (
		policyJSON string
		execFD     = -1
		confirmFD  = -1
		keepFDs    []int
		childArgv  []string
	)
	for i := 0; i < len(args); i++ {
		switch args[i] {
		case "--":
			childArgv = args[i+1:]
			i = len(args)
		case "--policy":
			if i+1 >= len(args) {
				fmt.Fprintln(stderr, "launcher sandbox stub: missing --policy value")
				return exitUsage
			}
			policyJSON = args[i+1]
			i++
		case "--exec-fd":
			if i+1 >= len(args) {
				fmt.Fprintln(stderr, "launcher sandbox stub: missing --exec-fd value")
				return exitUsage
			}
			n, err := strconv.Atoi(args[i+1])
			if err != nil || n < 3 {
				fmt.Fprintf(stderr, "launcher sandbox stub: invalid --exec-fd %q\n", args[i+1])
				return exitUsage
			}
			execFD = n
			i++
		case "--confirm-fd":
			if i+1 >= len(args) {
				fmt.Fprintln(stderr, "launcher sandbox stub: missing --confirm-fd value")
				return exitUsage
			}
			n, err := strconv.Atoi(args[i+1])
			if err != nil || n < 3 {
				fmt.Fprintf(stderr, "launcher sandbox stub: invalid --confirm-fd %q\n", args[i+1])
				return exitUsage
			}
			confirmFD = n
			i++
		case "--keep-fd":
			if i+1 >= len(args) {
				fmt.Fprintln(stderr, "launcher sandbox stub: missing --keep-fd value")
				return exitUsage
			}
			n, err := strconv.Atoi(args[i+1])
			if err != nil || n < 3 {
				fmt.Fprintf(stderr, "launcher sandbox stub: invalid --keep-fd %q\n", args[i+1])
				return exitUsage
			}
			keepFDs = append(keepFDs, n)
			i++
		default:
			fmt.Fprintf(stderr, "launcher sandbox stub: unknown flag %q\n", args[i])
			return exitUsage
		}
	}
	if execFD < 0 || len(childArgv) == 0 || policyJSON == "" {
		fmt.Fprintln(stderr, "launcher sandbox stub: missing required arguments")
		return exitUsage
	}

	writeConfirm := func(c sandboxConfirm) {
		if confirmFD < 0 {
			return
		}
		b, err := json.Marshal(c)
		if err == nil {
			b = append(b, '\n')
			for len(b) > 0 {
				n, werr := unix.Write(confirmFD, b)
				if errors.Is(werr, syscall.EINTR) {
					continue
				}
				if werr != nil || n <= 0 {
					break
				}
				b = b[n:]
			}
		}
		_ = unix.Close(confirmFD)
		confirmFD = -1
	}

	var policy sandboxPolicy
	if err := json.Unmarshal([]byte(policyJSON), &policy); err != nil {
		writeConfirm(sandboxConfirm{Active: false, Error: fmt.Sprintf("invalid policy: %v", err)})
		fmt.Fprintf(stderr, "launcher sandbox stub: invalid policy: %v\n", err)
		return exitConfig
	}

	// Capture open fds before Landlock blocks /proc, as fallback for kernels
	// without close_range.
	fallbackFDs := listOpenFDs()

	// Lock the OS thread so PR_SET_NO_NEW_PRIVS, landlock_restrict_self, and
	// execveat execute on the exact same kernel thread.
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	if err := disableDumps(); err != nil {
		writeConfirm(sandboxConfirm{Active: false, Error: fmt.Sprintf("PR_SET_DUMPABLE: %v", err)})
		fmt.Fprintf(stderr, "launcher sandbox stub: PR_SET_DUMPABLE: %v\n", err)
		return exitFail
	}

	abi, err := queryLandlockABI()
	if err != nil || abi < 1 {
		reason := fmt.Sprintf("Landlock unavailable: %v", err)
		if err == nil {
			reason = fmt.Sprintf("Landlock ABI %d is unsupported", abi)
		}
		writeConfirm(sandboxConfirm{Active: false, ABI: abi, Error: reason})
		if policy.Required {
			fmt.Fprintf(stderr, "launcher sandbox stub: Landlock ABI >= %d is required: %s\n", requiredLandlockABI, reason)
			return exitConfig
		}
	} else if policy.Required && abi < requiredLandlockABI {
		reason := fmt.Sprintf("Landlock ABI %d is below required ABI %d", abi, requiredLandlockABI)
		writeConfirm(sandboxConfirm{Active: false, ABI: abi, Error: reason})
		fmt.Fprintf(stderr, "launcher sandbox stub: %s\n", reason)
		return exitConfig
	} else {
		if err := applyLandlockSelf(abi, policy); err != nil {
			writeConfirm(sandboxConfirm{Active: false, ABI: abi, Error: err.Error()})
			if policy.Required {
				fmt.Fprintf(stderr, "launcher sandbox stub: applying Landlock sandbox failed: %v\n", err)
				return exitConfig
			}
			fmt.Fprintf(stderr, "launcher sandbox stub: WARNING: best-effort Landlock sandbox failed: %v\n", err)
		} else {
			writeConfirm(sandboxConfirm{Active: true, ABI: abi})
		}
	}

	if err := markAllExtraFDsCloexec(fallbackFDs); err != nil {
		fmt.Fprintf(stderr, "launcher sandbox stub: closing extra descriptors: %v\n", err)
		return exitFail
	}
	for _, kfd := range keepFDs {
		if err := clearCloexec(kfd); err != nil {
			fmt.Fprintf(stderr, "launcher sandbox stub: keeping fd %d: %v\n", kfd, err)
			return exitFail
		}
	}

	err = execVerifiedFD(execFD, childArgv, os.Environ())
	fmt.Fprintf(stderr, "launcher sandbox stub: execveat: %v\n", err)
	return exitFail
}

// buildStubArgs constructs argv for launching the sandbox stub via /proc/self/exe.
func buildStubArgs(policy sandboxPolicy, execFD, confirmFD int, keepFDs []int, childArgv []string) ([]string, error) {
	b, err := json.Marshal(policy)
	if err != nil {
		return nil, err
	}
	args := []string{
		"launcher",
		sandboxSubcommand,
		"--policy", string(b),
		"--exec-fd", strconv.Itoa(execFD),
	}
	if confirmFD >= 3 {
		args = append(args, "--confirm-fd", strconv.Itoa(confirmFD))
	}
	for _, kfd := range keepFDs {
		args = append(args, "--keep-fd", strconv.Itoa(kfd))
	}
	args = append(args, "--")
	args = append(args, childArgv...)
	return args, nil
}

// stubExecutablePath returns the path to the current launcher binary for
// invoking sandbox stub children. Overridable in tests when the test binary
// dispatches sandboxSubcommand via TestLauncherHelperSubprocess.
func stubExecutablePath(paths Paths) (string, []string, error) {
	if paths.StubExeOverride != "" {
		return paths.StubExeOverride, paths.StubPrefixArgs, nil
	}
	exe, err := os.Executable()
	if err != nil {
		return "", nil, err
	}
	// Resolve symlinks only if /proc/self/exe is readable; os.Executable on
	// Linux reads /proc/self/exe directly.
	return filepath.Clean(exe), nil, nil
}
