// SPDX-License-Identifier: AGPL-3.0-or-later

package daemon

import (
	"bufio"
	"bytes"
	"context"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/varlatch/varlatch/go/lib/backup"
	"github.com/varlatch/varlatch/go/lib/envelope"
	"github.com/varlatch/varlatch/go/lib/keyenv"
	"github.com/varlatch/varlatch/go/server/config"
	"github.com/varlatch/varlatch/go/server/custody"
	"github.com/varlatch/varlatch/go/server/kek"
	"github.com/varlatch/varlatch/go/server/maintenance"
	"github.com/varlatch/varlatch/go/server/write"
)

const kekRotateUsage = "Usage: varlatchd admin kek rotate <begin | run | status | finish | abort> [options]"

const (
	defaultUnitPath   = "/etc/systemd/system/varlatchd.service"
	defaultDropInPath = "/etc/systemd/system/varlatchd.service.d/rotation.conf"
	defaultUnitName   = "varlatchd"
)

// kekRotateInternalEnv marks a `varlatchd admin kek rotate _db ...` process
// started by runRotateDB for its privilege drop. `_db` records rows and
// attestations without escrow or key files, so the CLI refuses it without
// this marker.
const kekRotateInternalEnv = "VARLATCHD_KEK_ROTATE_INTERNAL"

// rotationHost abstracts systemd drop-in and restart operations so tests can
// exercise both systemd and non-systemd hosts deterministically.
type rotationHost struct {
	unitPath   string
	dropInPath string
	unitName   string
	systemctl  func(args ...string) ([]byte, error)

	// Unexported fault-injection hooks for finish/abort ordering & crash tests.
	beforeReplacePrimary func() error
	afterWriteNew        func() error
	afterReplacePrimary  func() error
	beforeRemoveDropIn   func() error
	afterRemoveDropIn    func() error
	afterRemoveNext      func() error
	// fileTrace, when set, is told each key file step (keyDir.trace).
	fileTrace func(step string)
	// protectStep, when set, runs after each step of `kek protect` that a
	// crash can follow.
	protectStep func(step string) error
}

var defaultRotationHost = func() *rotationHost {
	return &rotationHost{
		unitPath:   defaultUnitPath,
		dropInPath: defaultDropInPath,
		unitName:   defaultUnitName,
		systemctl: func(args ...string) ([]byte, error) {
			return exec.Command("systemctl", args...).CombinedOutput()
		},
	}
}

// kekRotateHost is replaced in tests to direct drop-in writes and systemctl
// calls at a test directory.
var kekRotateHost = defaultRotationHost

// kekRotateIsTTY is replaced in tests exercising interactive paste-back.
var kekRotateIsTTY = isInteractiveTerminal

func (h *rotationHost) hasUnit() bool {
	if keyenv.InImage() || h == nil || h.unitPath == "" {
		return false
	}
	_, err := os.Stat(h.unitPath)
	return err == nil
}

func (h *rotationHost) dropInPresent() bool {
	if keyenv.InImage() || h == nil || h.dropInPath == "" {
		return false
	}
	_, err := os.Stat(h.dropInPath)
	return err == nil
}

// lockLayout keeps `kek protect` out while begin writes files for the layout
// it read at its start, plain or encrypted, and refuses if that changed.
func lockLayout(cfg *config.Config, h *rotationHost) (func(), error) {
	dir, err := openKeyDir(filepath.Dir(cfg.RootKEKFile), nil)
	if err != nil {
		return nil, err
	}
	if err := dir.lock(); err != nil {
		dir.close()
		return nil, err
	}
	if err := layoutChanged(cfg, h); err != nil {
		dir.close()
		return nil, err
	}
	return dir.close, nil
}

// layoutChanged refuses when the keys were encrypted since cfg was loaded.
func layoutChanged(cfg *config.Config, h *rotationHost) error {
	if h.hasUnit() && fileExists(h.protectionDropIn()) != (cfg.KeyProtection != nil) {
		return fmt.Errorf("the protection of the key files changed while this command ran, or it runs with another configuration than the installation's (%s); nothing was changed: run it again", config.DefaultPath)
	}
	return nil
}

// writeDropIn has the unit load root-kek-next, encrypted on a protected
// installation.
func (h *rotationHost) writeDropIn(nextPath string, encrypted bool) error {
	if !h.hasUnit() {
		return nil
	}
	dir := filepath.Dir(h.dropInPath)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return fmt.Errorf("create drop-in directory %s: %w", dir, err)
	}
	setting := "LoadCredential"
	if encrypted {
		setting = "LoadCredentialEncrypted"
	}
	content := fmt.Sprintf("# Managed by varlatchd admin kek rotate (ADR-0066). Removed by rotate finish or abort.\n[Service]\n%s=root-kek-next:%s\n", setting, nextPath)
	if err := writeAtomicFile(h.dropInPath, []byte(content), 0o644, nil); err != nil {
		return fmt.Errorf("write rotation drop-in %s: %w", h.dropInPath, err)
	}
	if out, err := h.systemctl("daemon-reload"); err != nil {
		return fmt.Errorf("systemctl daemon-reload: %v (%s)", err, strings.TrimSpace(string(out)))
	}
	return nil
}

// removeDropIn removes the rotation drop-in and always reloads systemd when
// the unit exists, even if the file is already gone: a crash or a failed
// reload after an earlier removal leaves systemd with LoadCredential for
// root-kek-next, and the next restart would fail with 243/CREDENTIALS once
// that file is removed.
func (h *rotationHost) removeDropIn() error {
	if keyenv.InImage() || h == nil {
		return nil
	}
	if h.beforeRemoveDropIn != nil {
		if err := h.beforeRemoveDropIn(); err != nil {
			return err
		}
	}
	if h.dropInPath != "" {
		if err := os.Remove(h.dropInPath); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return fmt.Errorf("remove rotation drop-in %s: %w", h.dropInPath, err)
		}
		// Remove empty drop-in directory if nothing else is in it; ignore errors.
		_ = os.Remove(filepath.Dir(h.dropInPath))
	}
	if h.hasUnit() {
		if out, err := h.systemctl("daemon-reload"); err != nil {
			return fmt.Errorf("systemctl daemon-reload: %v (%s)", err, strings.TrimSpace(string(out)))
		}
	}
	if h.afterRemoveDropIn != nil {
		if err := h.afterRemoveDropIn(); err != nil {
			return err
		}
	}
	return nil
}

func (h *rotationHost) isActive() bool {
	if !h.hasUnit() {
		return false
	}
	_, err := h.systemctl("is-active", "--quiet", h.unitName)
	return err == nil
}

func (h *rotationHost) restartAndWait(cfg *config.Config, configPath string, timeout time.Duration) error {
	if !h.hasUnit() {
		return nil
	}
	if out, err := h.systemctl("show", "-p", "NeedDaemonReload", "--value", h.unitName); err == nil && strings.TrimSpace(string(out)) == "yes" {
		if rOut, rErr := h.systemctl("daemon-reload"); rErr != nil {
			return fmt.Errorf("systemctl daemon-reload: %v (%s)", rErr, strings.TrimSpace(string(rOut)))
		}
	}
	if out, err := h.systemctl("restart", h.unitName); err != nil {
		return fmt.Errorf("systemctl restart %s: %v (%s)", h.unitName, err, strings.TrimSpace(string(out)))
	}
	if !waitReady(cfg, configPath, timeout) {
		return fmt.Errorf("%s did not become ready within %s after restart (check journalctl -u %s)", h.unitName, timeout, h.unitName)
	}
	return nil
}

// waitReady waits until the running varlatchd is ready.
func waitReady(cfg *config.Config, configPath string, timeout time.Duration) bool {
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if controlAnswers(cfg.DataDir, 500*time.Millisecond) && daemonReady(cfg, configPath) {
			return true
		}
		time.Sleep(150 * time.Millisecond)
	}
	return false
}

func daemonReady(cfg *config.Config, configPath string) bool {
	var out, errBuf bytes.Buffer
	if route(cfg, filepath.Dir(configPath), []string{"status", "--json"}, &out, &errBuf) != ExitOK {
		return false
	}
	var st struct {
		Serving bool `json:"serving"`
		Ready   struct {
			Schema       bool `json:"schema"`
			RootKEK      bool `json:"rootKek"`
			Installation bool `json:"installation"`
		} `json:"ready"`
	}
	if json.Unmarshal(out.Bytes(), &st) != nil {
		return false
	}
	return st.Serving && st.Ready.Schema && st.Ready.RootKEK && st.Ready.Installation
}

// writeAtomicFile writes data to an exclusive temporary file in dst's
// directory, applies mode (and preserves preserveOwner's uid/gid when non-nil),
// fsyncs, renames over dst, and fsyncs dst's directory.
func writeAtomicFile(dst string, data []byte, mode fs.FileMode, preserveOwner fs.FileInfo) error {
	dir, base := filepath.Split(dst)
	if dir == "" {
		dir = "."
	}
	f, err := os.CreateTemp(dir, "."+base+".*.tmp")
	if err != nil {
		return err
	}
	if err := writeSyncedFile(f, data, mode, preserveOwner); err != nil {
		return err
	}
	return renameSynced(f.Name(), dst)
}

// writeSyncedFile applies mode (and preserveOwner's uid/gid when non-nil) to
// the open, empty file f, writes data, fsyncs and closes it. On an error it
// removes the file.
func writeSyncedFile(f *os.File, data []byte, mode fs.FileMode, preserveOwner fs.FileInfo) error {
	tmp := f.Name()
	cleanup := func() { _ = os.Remove(tmp) }
	if err := f.Chmod(mode); err != nil {
		_ = f.Close()
		cleanup()
		return err
	}
	if err := preserveFileOwner(preserveOwner, f); err != nil {
		_ = f.Close()
		cleanup()
		return err
	}
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		cleanup()
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		cleanup()
		return err
	}
	if err := f.Close(); err != nil {
		cleanup()
		return err
	}
	return nil
}

// renameSynced renames tmp over dst (in the same directory) and fsyncs the
// directory. On an error it removes tmp.
func renameSynced(tmp, dst string) error {
	if err := os.Rename(tmp, dst); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return syncDir(filepath.Dir(dst))
}

// syncDir fsyncs the directory dir, so a file created, renamed or removed
// in it is on disk.
func syncDir(dir string) error {
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}

// newPrimaryPath is the fixed temporary name an earlier release's finish
// used for step (a) (ADR-0066 1b): `root-kek.new` next to root-kek. A crash
// left it behind; `rotate status` and doctor report it, and a promotion
// (keyPromotion) removes it once root-kek holds the active version. Finish
// now stages its copy under kek.StagedPrefix instead.
func newPrimaryPath(cfg *config.Config) string {
	return cfg.RootKEKFile + ".new"
}

// leftoverCopies lists a root-kek.new and any staged copies
// (kek.StagedPrefix) that an interrupted finish or promote left.
func leftoverCopies(cfg *config.Config) []string {
	var out []string
	if p := newPrimaryPath(cfg); fileExists(p) {
		out = append(out, p)
	}
	return append(out, kek.StagedFiles(cfg.RootKEKFile)...)
}

// opensActiveCanary reads the installation's active version and canary now
// and reports whether key opens it.
func opensActiveCanary(cfg *config.Config, key []byte) (bool, int64, error) {
	conn, err := openForKeyCheck(cfg)
	if err == nil && conn == nil {
		err = errors.New("installation is not initialized")
	}
	if err != nil {
		return false, 0, err
	}
	defer conn.Close()
	inst, activeCanary, _, err := kek.ReadVersions(context.Background(), conn)
	if err != nil {
		return false, 0, err
	}
	return envelope.VerifyCanary(key, activeCanary, inst.ID), inst.RootKekVersion, nil
}

// neitherHoldsActive is the refusal when neither root-kek nor root-kek-next
// opens the active canary: removing either file, or the drop-in, could leave
// the host without the key the installation runs on. A root-kek.new or a
// staged copy left by an interrupted finish is kept then (it may be the one
// copy that does), and the refusal names it.
func neitherHoldsActive(cfg *config.Config, active int64) string {
	if cfg.KeyProtection != nil {
		return fmt.Sprintf("neither %s nor %s holds the active Root KEK version %d; nothing was removed. Put version %d back (`varlatchd admin kek rotate status` names the file), then run this command again. %s", cfg.RootKEKFile, cfg.NextRootKEKFile(), active, active, protectedKeyHelp)
	}
	msg := fmt.Sprintf("neither %s nor %s holds the active Root KEK version %d; nothing was removed. Restore version %d from your escrow into %s (see \"Aborting before the switch\" in docs/operations/key-rotation.md), confirm it with `varlatchd admin kek rotate status`, then run this command again", cfg.RootKEKFile, cfg.NextRootKEKFile(), active, active, cfg.NextRootKEKFile())
	for _, p := range leftoverCopies(cfg) {
		msg += fmt.Sprintf(". %s, left by an interrupted finish, was kept: `varlatchd admin kek verify --file %s` says whether it holds version %d", p, p, active)
	}
	return msg
}

// irregularLeftoverRefusal is image begin's refusal of a leftover copy
// name (root-kek.new, a staged copy) that is not a regular file: a symlink,
// a directory, a FIFO or a device, which promote would refuse at the end of
// the rotation. It names the entry and how to remove it on the host.
func irregularLeftoverRefusal(cfg *config.Config) string {
	for _, p := range leftoverCopies(cfg) {
		info, err := os.Lstat(p)
		if err != nil || info.Mode().IsRegular() {
			continue
		}
		hostPath := defaultHostKeysDir + "/" + filepath.Base(p)
		rm := "sudo rm -- " + shellWord(hostPath)
		if info.IsDir() {
			rm = "sudo rm -r -- " + shellWord(hostPath)
		}
		return fmt.Sprintf("%s is %s, not a regular file, left where an interrupted finish keeps its copies: `admin kek promote` refuses it, so the rotation could not be finished; nothing was changed. On the host, check it is not a key you need, remove that entry (in your host keys directory; with the default: %s; for a symlink this removes the link only), then run `varlatchd admin kek rotate begin` again", p, kek.DescribeMode(info.Mode()), rm)
	}
	return ""
}

// fileExists reports whether anything (even a broken symlink) is at path.
func fileExists(path string) bool {
	_, err := os.Lstat(path)
	return err == nil
}

// primaryHoldsActiveRefusal re-reads root-kek (without following a link or
// blocking: kek.ReadKeyFileNoFollow) and the active canary now, and returns
// a refusal unless root-kek is a regular file that holds the active
// version: before a finish or abort that does not copy root-kek-next
// removes anything (root-kek.new included) or reports the rotation
// finished.
func primaryHoldsActiveRefusal(cfg *config.Config) string {
	kf := kek.ReadKeyFileNoFollow(cfg.RootKEKFile)
	defer kf.Clear()
	if kf.ReadErr != nil {
		return fmt.Sprintf("%s: %v; nothing was removed: make it a regular file that holds the active Root KEK version, then run this command again", cfg.RootKEKFile, kf.ReadErr)
	}
	holds, active, err := opensActiveCanary(cfg, kf.Key)
	if err != nil {
		return fmt.Sprintf("cannot re-read the active Root KEK version before changing any key file: %v", err)
	}
	if kf.Key == nil || !holds {
		return neitherHoldsActive(cfg, active)
	}
	return ""
}

// writeExclusiveFile creates a brand-new file with O_EXCL (refusing to
// overwrite an existing file), fsyncs it, and fsyncs its parent directory.
func writeExclusiveFile(path string, data []byte, mode fs.FileMode) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode)
	if err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		_ = os.Remove(path)
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		_ = os.Remove(path)
		return err
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(path)
		return err
	}
	return syncDir(filepath.Dir(path))
}

// kekRotateArgs validates `admin kek rotate ...` arguments before running.
func kekRotateArgs(rest []string) string {
	if len(rest) == 0 {
		return kekRotateUsage
	}
	switch rest[0] {
	case "begin":
		_, msg := kekRotateBeginArgs(rest[1:])
		return msg
	case "run", "status", "abort":
		for i := 1; i < len(rest); i++ {
			if rest[i] != "--json" {
				return "kek rotate " + rest[0] + ": unknown argument " + rest[i]
			}
		}
		return ""
	case "finish":
		for i := 1; i < len(rest); i++ {
			switch rest[i] {
			case "--confirm-no-offhost-backup", "--json":
			default:
				return "kek rotate finish: unknown argument " + rest[i]
			}
		}
		return ""
	case "_db":
		if len(rest) < 2 {
			return kekRotateUsage
		}
		return ""
	default:
		return kekRotateUsage
	}
}

// kekBeginArgs are `admin kek rotate begin`'s arguments.
type kekBeginArgs struct {
	out, method           string
	confirmEscrow, asJSON bool
}

// kekRotateBeginArgs parses `admin kek rotate begin`'s arguments, or says
// why they are wrong: an unknown argument, or --out or --custody-method
// with no value (last, empty, or followed by another flag: `--out --json`
// must not write an escrow file named --json). Both the dispatch check and
// runKekRotateBegin parse with it, so a direct call refuses the same way.
func kekRotateBeginArgs(args []string) (kekBeginArgs, string) {
	var a kekBeginArgs
	for i := 0; i < len(args); i++ {
		switch f := args[i]; f {
		case "--out", "--custody-method":
			if i+1 >= len(args) || args[i+1] == "" || strings.HasPrefix(args[i+1], "--") {
				return a, "kek rotate begin: " + f + " needs a value"
			}
			if f == "--out" {
				a.out = args[i+1]
			} else {
				a.method = args[i+1]
			}
			i++
		case "--confirm-escrow":
			a.confirmEscrow = true
		case "--json":
			a.asJSON = true
		default:
			return a, "kek rotate begin: unknown argument " + f
		}
	}
	return a, ""
}

// runKekRotate is the root-side dispatcher for `varlatchd admin kek rotate ...`.
func runKekRotate(cfg *config.Config, configPath string, rest []string, stdin io.Reader, stdout, stderr io.Writer) int {
	if msg := kekRotateArgs(rest); msg != "" {
		fmt.Fprintln(stderr, msg)
		return 64
	}
	sub := rest[0]
	args := rest[1:]
	if sub != "_db" {
		warnUnopened(cfg, stderr)
	}
	switch sub {
	case "status":
		return runKekRotateStatus(cfg, configPath, args, stdout, stderr)
	case "begin":
		return runKekRotateBegin(cfg, configPath, args, stdin, stdout, stderr)
	case "run":
		return runKekRotateRun(cfg, configPath, args, stdout, stderr)
	case "finish":
		return runKekRotateFinish(cfg, configPath, args, stdin, stdout, stderr)
	case "abort":
		return runKekRotateAbort(cfg, configPath, args, stdout, stderr)
	case "_db":
		// Internal: only runRotateDB's privilege drop starts it, with the
		// marker set. Run by hand it would record a pending row and a Custody
		// Attestation for a key that was never escrowed or written.
		if os.Getenv(kekRotateInternalEnv) != "1" {
			fmt.Fprintln(stderr, "varlatchd admin kek rotate _db: internal command, not for direct use; run `varlatchd admin kek rotate begin|run|finish|abort` instead")
			return 64
		}
		return route(cfg, filepath.Dir(configPath), append([]string{"kek", "rotate"}, rest...), stdout, stderr)
	default:
		fmt.Fprintln(stderr, kekRotateUsage)
		return 64
	}
}

// runRotateDB routes an internal DB operation to the running daemon over its
// control socket, or offline as the data directory's owner so root never writes
// SQLite files owned by uid 0 into a varlatch-owned data directory.
func runRotateDB(cfg *config.Config, configPath string, dbArgs []string, stdout, stderr io.Writer) int {
	full := append([]string{"kek", "rotate", "_db"}, dbArgs...)
	if controlAnswers(cfg.DataDir, 2*time.Second) || !rootOverOwner(cfg.DataDir) {
		return route(cfg, filepath.Dir(configPath), full, stdout, stderr)
	}
	exe, err := os.Executable()
	if err != nil {
		fmt.Fprintf(stderr, "varlatchd admin kek rotate: cannot locate executable for privilege drop: %v\n", err)
		return ExitFailure
	}
	cmdArgs := append([]string{"admin"}, full...)
	cmdArgs = append(cmdArgs, "--config", configPath)
	cmd := exec.Command(exe, cmdArgs...)
	cmd.Env = append(os.Environ(), kekRotateInternalEnv+"=1")
	cmd.Stdout = stdout
	cmd.Stderr = stderr
	err = cmd.Run()
	if err == nil {
		return ExitOK
	}
	var exitErr *exec.ExitError
	if errors.As(err, &exitErr) && exitErr.ExitCode() > 0 {
		return exitErr.ExitCode()
	}
	fmt.Fprintf(stderr, "varlatchd admin kek rotate: %v\n", err)
	return ExitFailure
}

// runKekRotateStatus prints the installation's rotation state, versions,
// Organizations per version, key files, and what remains to be done.
func runKekRotateStatus(cfg *config.Config, configPath string, args []string, stdout, stderr io.Writer) int {
	asJSON := slices.Contains(args, "--json")
	conn, err := openReadOnly(cfg)
	if err == nil && conn == nil {
		err = errors.New("installation is not initialized")
	}
	if err != nil {
		fmt.Fprintf(stderr, "varlatchd admin kek rotate status: %v\n", err)
		return ExitFailure
	}
	defer conn.Close()

	h := kekRotateHost()
	st, err := kek.ReadStatus(context.Background(), conn, cfg.RootKEKFile, cfg.NextRootKEKFile(), h.dropInPresent())
	if err != nil {
		fmt.Fprintf(stderr, "varlatchd admin kek rotate status: %v\n", err)
		return ExitFailure
	}
	if controlAnswers(cfg.DataDir, 2*time.Second) {
		_, resume, _ := kekRotateQueryLoaded(cfg, configPath)
		st.Resume = resume
	}
	if cfg.KeyProtection != nil {
		protectedNextAction(&st)
	}
	if asJSON {
		b, err := json.MarshalIndent(st, "", "  ")
		if err != nil {
			fmt.Fprintf(stderr, "varlatchd admin kek rotate status: %v\n", err)
			return ExitFailure
		}
		fmt.Fprintln(stdout, string(b))
		return ExitOK
	}
	fmt.Fprintf(stdout, "Active Root KEK version: %d\n", st.ActiveVersion)
	fmt.Fprintf(stdout, "Rotation state:          %s\n", st.RotationState)
	if st.InFlightVersion > 0 {
		fmt.Fprintf(stdout, "In-flight version:       %d (%s)\n", st.InFlightVersion, st.InFlightState)
	}
	if st.Resume != nil {
		switch {
		case st.Resume.Active:
			fmt.Fprintf(stdout, "Startup resume:          in progress (%s)\n", st.Resume.Direction)
		case st.Resume.Error != "":
			fmt.Fprintf(stdout, "Startup resume error:    %s\n", st.Resume.Error)
		case st.Resume.Completed:
			fmt.Fprintf(stdout, "Startup resume:          completed (%s)\n", st.Resume.Direction)
		}
	}
	fmt.Fprintf(stdout, "Versions:\n")
	for _, v := range st.Versions {
		line := fmt.Sprintf("  v%d  %-8s  created %s", v.Version, v.State, v.CreatedAt)
		if v.ActivatedAt != nil {
			line += "  activated " + *v.ActivatedAt
		}
		if v.RetiredAt != nil {
			line += "  retired " + *v.RetiredAt
		}
		fmt.Fprintln(stdout, line)
	}
	fmt.Fprintf(stdout, "Organizations per version:\n")
	if len(st.OrganizationsByVer) == 0 {
		fmt.Fprintln(stdout, "  (none)")
	} else {
		vers := make([]int64, 0, len(st.OrganizationsByVer))
		for v := range st.OrganizationsByVer {
			vers = append(vers, v)
		}
		slices.Sort(vers)
		for _, v := range vers {
			fmt.Fprintf(stdout, "  v%d: %d\n", v, st.OrganizationsByVer[v])
		}
	}
	fmt.Fprintf(stdout, "Key files:\n")
	fmt.Fprintf(stdout, "  root-kek:      %s (present=%v, version=%d)\n", st.PrimaryFile, st.PrimaryPresent, st.PrimaryVersion)
	fmt.Fprintf(stdout, "  root-kek-next: %s (present=%v, version=%d)\n", st.NextFile, st.NextPresent, st.NextVersion)
	if st.DropInPresent {
		fmt.Fprintf(stdout, "  drop-in:       %s (present)\n", h.dropInPath)
	}
	// A leftover copy may go only while root-kek holds the active version:
	// otherwise it may be the one copy that does.
	leftoverNote := "keep it: root-kek does not hold the active version (see Next action)"
	if st.PrimaryVersion == st.ActiveVersion {
		if keyenv.InImage() {
			leftoverNote = "root-kek holds the active version; /keys is read-only here: `admin kek promote` in a one-off container removes it"
		} else {
			leftoverNote = "root-kek holds the active version; `rotate finish` or `rotate abort` removes it"
		}
	}
	leftoverLine := func(label, path string, version int64, problem string) {
		what := fmt.Sprintf("version=%d", version)
		if problem != "" {
			what = "not read: " + problem
		}
		fmt.Fprintf(stdout, "  %-14s %s (%s, from an interrupted finish; %s)\n", label, path, what, leftoverNote)
	}
	if st.LeftoverNew {
		leftoverLine("leftover:", st.NewFile, st.NewVersion, st.NewProblem)
	}
	for _, c := range st.StagedFiles {
		leftoverLine("staged:", c.Path, c.Version, c.Problem)
	}
	if st.ActiveKeyFile != "" {
		fmt.Fprintf(stdout, "Active key in:  %s\n", st.ActiveKeyFile)
	} else {
		fmt.Fprintf(stdout, "Active key in:  none of the key files above holds version %d\n", st.ActiveVersion)
	}
	fmt.Fprintf(stdout, "Next action: %s\n", st.NextAction)
	return ExitOK
}

// runKekRotateBegin implements ADR-0066 1b step 1 and 1f.
func runKekRotateBegin(cfg *config.Config, configPath string, args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	fail := func(msg string) int {
		fmt.Fprintf(stderr, "varlatchd admin kek rotate begin: %s\n", msg)
		return ExitFailure
	}
	parsed, msg := kekRotateBeginArgs(args)
	if msg != "" {
		fmt.Fprintln(stderr, msg)
		return 64
	}
	if maintenance.Open(cfg.DataDir, nil).Isolated() {
		return fail(MaintenanceRefusal)
	}
	outFile, method, confirmEscrow, asJSON := parsed.out, parsed.method, parsed.confirmEscrow, parsed.asJSON
	if method == "" {
		method = "copy"
	}
	if !slices.Contains(custody.Methods, method) {
		return fail("invalid --custody-method; must be one of " + strings.Join(custody.Methods, ", "))
	}
	if outFile != "" && keyenv.InImage() {
		// In the image the key is made on the host and begin never writes
		// an escrow file: refuse rather than claim a copy that does not exist.
		return fail(fmt.Sprintf("--out does not apply in the container image: the new key is the one you created on the host as %s, and its escrow copy is made from that file on the host (for example: install -m 600 -o root -g root /srv/varlatch/keys/root-kek-next /root/root-kek-next.escrow, then move it to your off-host escrow); run `varlatchd admin kek rotate begin --confirm-escrow` once it is escrowed", cfg.NextRootKEKFile()))
	}

	if outFile != "" && cfg.KeyProtection != nil && managedKeyPath(cfg, outFile) {
		return fail(escrowPathRefusal)
	}

	conn, err := openReadOnly(cfg)
	if err == nil && conn == nil {
		err = errors.New("installation is not initialized")
	}
	if err != nil {
		return fail(err.Error())
	}
	h := kekRotateHost()
	st, err := kek.ReadStatus(context.Background(), conn, cfg.RootKEKFile, cfg.NextRootKEKFile(), h.dropInPresent())
	var lastAbort kek.AbortRecord
	var abortFound bool
	if err == nil && keyenv.InImage() {
		lastAbort, abortFound, err = kek.LastAbort(context.Background(), conn)
	}
	_ = conn.Close()
	if err != nil {
		return fail(err.Error())
	}

	// Refuse if any rotation is pending/aborting, non-idle, or unfinished.
	if st.InFlightVersion > 0 {
		return fail(fmt.Sprintf("Root KEK version %d is already %s; run `varlatchd admin kek rotate status` or `varlatchd admin kek rotate abort`", st.InFlightVersion, st.InFlightState))
	}
	if st.RotationState != "idle" {
		return fail(fmt.Sprintf("rotation state is %q, not idle; run `varlatchd admin kek rotate status`", st.RotationState))
	}
	if st.ActiveFromNext || st.LeftoverNext {
		return fail(fmt.Sprintf("previous rotation to version %d is not finished; run `varlatchd admin kek rotate finish` first (`varlatchd admin kek rotate status` shows details)", st.ActiveVersion))
	}
	if !keyenv.InImage() && (st.StrayNext || st.DropInPresent) {
		return fail("a stray root-kek-next file or rotation drop-in exists; run `varlatchd admin kek rotate abort` to remove it first (`varlatchd admin kek rotate status` shows details)")
	}
	if cfg.KeyProtection != nil && st.PrimaryVersion != st.ActiveVersion {
		// varlatchd may still run on the key it loaded, but the restart of
		// `rotate run` would not find it: put it right before a rotation.
		return fail(neitherHoldsActive(cfg, st.ActiveVersion))
	}
	var leftoverNote string
	if st.LeftoverNew || len(st.StagedFiles) > 0 {
		// A copy left by an interrupted finish goes only while root-kek
		// holds the active version, read now (never through a symlink): it
		// may be the one copy that does.
		if msg := primaryHoldsActiveRefusal(cfg); msg != "" {
			return fail(msg)
		}
		if keyenv.InImage() {
			// /keys is read-only here, and root-kek-next already holds
			// the new key: the rotation goes on, and the `admin kek
			// promote` that finish prints removes the leftovers. Only
			// regular files: promote (and so finish) refuses anything
			// else, and begin is the last step that can say so before
			// the rotation is under way.
			if msg := irregularLeftoverRefusal(cfg); msg != "" {
				return fail(msg)
			}
			leftoverNote = fmt.Sprintf("Note: the leftover %s from an interrupted finish is kept for now (root-kek holds the active Root KEK version %d); `admin kek promote`, which `rotate finish` prints, removes it.", strings.Join(leftoverCopies(cfg), ", "), st.ActiveVersion)
		} else if err := cleanLeftovers(cfg, h); err != nil {
			return fail(err.Error())
		}
	}

	var maxVer int64 = st.ActiveVersion
	for _, v := range st.Versions {
		if v.Version > maxVer {
			maxVer = v.Version
		}
	}
	nextVer := maxVer + 1
	nextPath := cfg.NextRootKEKFile()

	var nextKey []byte
	defer func() { clear(nextKey) }()

	if keyenv.InImage() {
		// In the container image, /keys is read-only: the operator created
		// /keys/root-kek-next on the host before running `rotate begin`.
		kf, err := kek.ReadKeyFile(nextPath)
		if err != nil {
			return fail(fmt.Sprintf("cannot read %s: %v", nextPath, err))
		}
		if kf.ReadErr != nil {
			return fail(fmt.Sprintf("cannot read %s: %v", nextPath, kf.ReadErr))
		}
		if !kf.Present {
			return fail(fmt.Sprintf("%s does not exist; create it on the host first (for example: openssl rand -hex 32 | install -m 400 -o 65532 -g 65532 /dev/stdin /srv/varlatch/keys/root-kek-next), then run `varlatchd admin kek rotate begin` again", nextPath))
		}
		if kf.ParseErr != nil {
			return fail(fmt.Sprintf("%s does not hold a valid 32-byte Root KEK", nextPath))
		}
		if st.NextVersion > 0 {
			kf.Clear()
			return fail(fmt.Sprintf("%s already matches existing Root KEK version %d; generate a fresh random key", nextPath, st.NextVersion))
		}
		// An abort deletes the aborted key's row, so its canary is gone, but
		// the file stays on the host until the operator removes it (/keys is
		// read-only here). A root-kek-next last changed before the latest
		// abort is that key, or one made before it: never register it again.
		if abortFound {
			if fi, statErr := os.Stat(nextPath); statErr == nil && fi.ModTime().Before(lastAbort.At) {
				kf.Clear()
				return fail(fmt.Sprintf("%s was last changed at %s, before the rotation to Root KEK version %d was aborted at %s: an aborted key is never registered again. Remove it on the host, create a fresh key (for example: openssl rand -hex 32 | install -m 400 -o 65532 -g 65532 /dev/stdin /srv/varlatch/keys/root-kek-next), then run `varlatchd admin kek rotate begin` again",
					nextPath, fi.ModTime().UTC().Format(time.RFC3339), lastAbort.ToVersion, lastAbort.At.UTC().Format(time.RFC3339)))
			}
		}
		nextKey = kf.Key
		if !confirmEscrow {
			if err := pasteBackKey(stdin, stderr, nextKey, nextVer, false); err != nil {
				return fail(err.Error())
			}
		}
	} else {
		// On a host: generate a fresh random key, escrow it FIRST, then write
		// root-kek-next and the systemd drop-in, and ONLY THEN commit the DB tx.
		unlock, err := lockLayout(cfg, h)
		if err != nil {
			return fail(err.Error())
		}
		defer unlock()
		if left := plainLeftovers(cfg); left != "" {
			return fail(fmt.Sprintf("%s is a plain copy of a key that this installation keeps encrypted: run `varlatchd admin kek protect` again with the options you gave it, which removes it, then run this command again; nothing was changed", left))
		}
		nextKey = envelope.GenerateKey()
		content := []byte(hex.EncodeToString(nextKey) + "\n")
		defer func() { clear(content) }()
		if cfg.KeyProtection != nil {
			// Encrypted in memory, before anything asks for an escrow copy:
			// a host that cannot do it changes nothing, and the plain key
			// never reaches its disk.
			sealed, err := sealFor(cfg, "root-kek-next", nextKey)
			if err != nil {
				return fail(fmt.Sprintf("cannot encrypt the new key; nothing was changed: %v", err))
			}
			clear(content)
			content = sealed
		}
		if outFile != "" {
			if err := writeNewEscrowFile(outFile, nextKey); err != nil {
				return fail(err.Error())
			}
		} else {
			if err := pasteBackKey(stdin, stderr, nextKey, nextVer, true); err != nil {
				return fail(err.Error())
			}
		}
		if err := writeExclusiveFile(nextPath, content, 0o600); err != nil {
			if errors.Is(err, fs.ErrExist) {
				return fail(fmt.Sprintf("%s already exists (another rotate begin may have run concurrently); run `varlatchd admin kek rotate status` or `varlatchd admin kek rotate abort`", nextPath))
			}
			return fail(fmt.Sprintf("write %s: %v", nextPath, err))
		}
		if err := h.writeDropIn(nextPath, cfg.KeyProtection != nil); err != nil {
			return fail(err.Error())
		}
	}

	canary, err := envelope.NewCanary(nextKey, st.InstallationID)
	if err != nil {
		return fail(err.Error())
	}
	canaryJSON, err := json.Marshal(canary)
	if err != nil {
		return fail(err.Error())
	}

	// ADR-0066 1b step 1: the key is escrowed and on disk (with its drop-in)
	// before this one transaction inserts the pending row and attestation.
	var dbOut, dbErr bytes.Buffer
	code := kekRotateRunDB(cfg, configPath, []string{
		"begin",
		"--version", strconv.FormatInt(nextVer, 10),
		"--canary", string(canaryJSON),
		"--custody-method", method,
	}, &dbOut, &dbErr)
	if code != ExitOK {
		_, _ = stderr.Write(dbErr.Bytes())
		return code
	}

	var res kek.BeginResult
	if err := json.Unmarshal(dbOut.Bytes(), &res); err != nil {
		return fail(fmt.Sprintf("decode begin result: %v", err))
	}
	if asJSON {
		b, _ := json.MarshalIndent(res, "", "  ")
		fmt.Fprintln(stdout, string(b))
		return ExitOK
	}
	fmt.Fprintf(stdout, "Root KEK version %d is pending (from version %d) and attested (%s).\n", res.ToVersion, res.FromVersion, res.Attestation.Method)
	if leftoverNote != "" {
		fmt.Fprintln(stdout, leftoverNote)
	}
	if outFile != "" {
		fmt.Fprintf(stdout, "Escrow copy written to %s (mode 0600); move it to your off-host escrow and remove the local copy.\n", outFile)
	}
	if keyenv.InImage() {
		fmt.Fprintln(stdout, "Next step: restart the container so varlatchd loads both keys, then run `varlatchd admin kek rotate run`.")
	} else {
		fmt.Fprintln(stdout, "Next step: run `varlatchd admin kek rotate run` to restart varlatchd with both keys, rewrap Organizations, verify, and switch.")
	}
	return ExitOK
}

func writeNewEscrowFile(path string, key []byte) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return fmt.Errorf("create escrow file %s: %w (must be a new file)", path, err)
	}
	line := []byte(hex.EncodeToString(key) + "\n")
	defer clear(line)
	if _, err := f.Write(line); err != nil {
		_ = f.Close()
		_ = os.Remove(path)
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		_ = os.Remove(path)
		return err
	}
	return f.Close()
}

// pasteBackKey shows the key (when show is true) on the terminal only and asks
// the operator to paste back the copy they saved, checking all 32 bytes in
// constant time (up to 3 attempts), clearing every buffer. It refuses before
// printing anything unless both stdin and stderr are interactive terminals.
func pasteBackKey(stdin io.Reader, stderr io.Writer, key []byte, version int64, show bool) error {
	if !kekRotateIsTTY(stdin, stderr) {
		if keyenv.InImage() {
			return errors.New("no interactive terminal on stdin/stderr (refusing to prompt without a TTY): pass --confirm-escrow for non-interactive image runs")
		}
		return errors.New("no interactive terminal on stdin/stderr (refusing to print the Root KEK to a non-terminal): pass --out <file> for non-interactive runs")
	}
	if show {
		hexKey := []byte(hex.EncodeToString(key))
		fmt.Fprintf(stderr, "\nNew Root KEK (version %d). Save this copy in your off-host escrow now; it will not be shown again:\n\n  %s\n\n", version, string(hexKey))
		clear(hexKey)
	} else {
		fmt.Fprintf(stderr, "\nConfirm you have saved an off-host escrow copy of Root KEK version %d by pasting it back below.\n\n", version)
	}
	var reader *bufio.Reader
	for attempt := 0; attempt < 3; attempt++ {
		prompt := fmt.Sprintf("Paste Root KEK version %d to confirm escrow: ", version)
		var line string
		var err error
		if hidden, ok, herr := readHidden(prompt, stderr); ok {
			line, err = hidden, herr
		} else {
			if stdin == nil {
				return errors.New("no TTY: supply --out <file> (or --confirm-escrow in the image) for non-interactive runs")
			}
			fmt.Fprint(stderr, prompt)
			if reader == nil {
				reader = bufio.NewReader(stdin)
			}
			line, err = reader.ReadString('\n')
			if errors.Is(err, io.EOF) && len(strings.TrimSpace(line)) > 0 {
				err = nil
			}
		}
		if err != nil {
			return fmt.Errorf("cannot read paste-back: %w (use --out <file> for non-interactive runs)", err)
		}
		parsed, perr := envelope.ParseRootKEK(line)
		match := perr == nil && subtle.ConstantTimeCompare(parsed, key) == 1
		clear(parsed)
		if match {
			return nil
		}
		fmt.Fprintf(stderr, "That is not Root KEK version %d: check the copy you saved, and paste it again.\n", version)
	}
	return fmt.Errorf("the Root KEK version %d pasted back did not match three times: nothing was written", version)
}

// runKekRotateRun implements ADR-0066 1b steps 2-5.
func runKekRotateRun(cfg *config.Config, configPath string, args []string, stdout, stderr io.Writer) int {
	fail := func(msg string) int {
		fmt.Fprintf(stderr, "varlatchd admin kek rotate run: %s\n", msg)
		return ExitFailure
	}
	if maintenance.Open(cfg.DataDir, nil).Isolated() {
		return fail(MaintenanceRefusal)
	}
	asJSON := slices.Contains(args, "--json")

	conn, err := openReadOnly(cfg)
	if err == nil && conn == nil {
		err = errors.New("installation is not initialized")
	}
	if err != nil {
		return fail(err.Error())
	}
	h := kekRotateHost()
	st, err := kek.ReadStatus(context.Background(), conn, cfg.RootKEKFile, cfg.NextRootKEKFile(), h.dropInPresent())
	_ = conn.Close()
	if err != nil {
		return fail(err.Error())
	}

	if st.InFlightVersion == 0 {
		if st.ActiveFromNext || st.LeftoverNext {
			msg := fmt.Sprintf("rotation to Root KEK version %d already completed; run `varlatchd admin backup run` to deliver an archive under version %d, then run `varlatchd admin kek rotate finish`", st.ActiveVersion, st.ActiveVersion)
			if asJSON {
				b, _ := json.MarshalIndent(map[string]any{
					"activeVersion":    st.ActiveVersion,
					"alreadyCompleted": true,
					"nextAction":       st.NextAction,
				}, "", "  ")
				fmt.Fprintln(stdout, string(b))
			} else {
				fmt.Fprintln(stdout, msg+".")
			}
			return ExitOK
		}
		return fail("no pending Root KEK rotation; run `varlatchd admin kek rotate begin` first (`varlatchd admin kek rotate status` shows details)")
	}
	if st.InFlightState == "aborting" {
		return fail(fmt.Sprintf("rotation from version %d to %d is aborting; run `varlatchd admin kek rotate abort` to complete the abort", st.ActiveVersion, st.InFlightVersion))
	}
	if msg := openRotationNeedsActive(cfg, st); msg != "" {
		return fail(msg)
	}
	if !st.NextPresent || st.NextWrong {
		return fail(fmt.Sprintf("root-kek-next does not hold Root KEK version %d; restore it from escrow or run `varlatchd admin kek rotate abort`", st.InFlightVersion))
	}

	// If varlatchd is running, check whether a startup resume is already in
	// progress and whether it has loaded the pending version. On a systemd host,
	// restart varlatchd so LoadCredential loads root-kek-next.
	if controlAnswers(cfg.DataDir, 2*time.Second) {
		loaded, resume, _ := kekRotateQueryLoaded(cfg, configPath)
		if resume != nil && resume.Active {
			return fail(fmt.Sprintf("startup rotation resume (%s) is already in progress; run `varlatchd admin kek rotate status`", resume.Direction))
		}
		if !slices.Contains(loaded, st.InFlightVersion) {
			if h.hasUnit() {
				if !asJSON {
					fmt.Fprintf(stdout, "Restarting %s to load Root KEK versions %d and %d...\n", h.unitName, st.ActiveVersion, st.InFlightVersion)
				}
				if err := h.restartAndWait(cfg, configPath, 30*time.Second); err != nil {
					return fail(err.Error())
				}
			} else if keyenv.InImage() {
				return fail(fmt.Sprintf("varlatchd has not loaded Root KEK version %d yet: restart the container so /keys/root-kek-next is loaded, then run `varlatchd admin kek rotate run` again", st.InFlightVersion))
			} else {
				return fail(fmt.Sprintf("running varlatchd has not loaded Root KEK version %d yet: restart varlatchd so root-kek-next is loaded, then run `varlatchd admin kek rotate run` again", st.InFlightVersion))
			}
		}
	} else if h.hasUnit() {
		if !asJSON {
			fmt.Fprintf(stdout, "Starting %s with Root KEK versions %d and %d...\n", h.unitName, st.ActiveVersion, st.InFlightVersion)
		}
		if err := h.restartAndWait(cfg, configPath, 30*time.Second); err != nil {
			return fail(err.Error())
		}
	}

	var dbOut, dbErr bytes.Buffer
	dbArgs := []string{"run"}
	var errTarget io.Writer = &dbErr
	if !asJSON {
		dbArgs = append(dbArgs, "--progress")
		errTarget = stderr
	}
	code := runRotateDB(cfg, configPath, dbArgs, &dbOut, errTarget)
	if code != ExitOK {
		if asJSON {
			_, _ = stderr.Write(dbErr.Bytes())
		}
		return code
	}

	var res kek.RunResult
	if err := json.Unmarshal(dbOut.Bytes(), &res); err != nil {
		return fail(fmt.Sprintf("decode run result: %v", err))
	}
	if asJSON {
		b, _ := json.MarshalIndent(res, "", "  ")
		fmt.Fprintln(stdout, string(b))
		return ExitOK
	}
	fmt.Fprintf(stdout, "Rotated Root KEK from version %d to version %d (%d Organization(s) rewrapped in %d ms).\n",
		res.FromVersion, res.ToVersion, res.OrganizationsRewrapped, res.DurationMs)
	fmt.Fprintf(stdout, "Note: version %d stays loaded for HMAC verification until `rotate finish`. After finish, step-up approvals and Idempotency-Keys created before this rotation will stop matching.\n", res.FromVersion)
	fmt.Fprintf(stdout, "Next step: run `varlatchd admin backup run` to deliver a backup archive under version %d, then run `varlatchd admin kek rotate finish`.\n", res.ToVersion)
	return ExitOK
}

var (
	kekRotateQueryLoaded = queryLoadedAndResume
	kekRotateRunDB       = runRotateDB
)

func queryLoadedAndResume(cfg *config.Config, configPath string) ([]int64, *kek.ResumeState, error) {
	var out, errBuf bytes.Buffer
	if code := kekRotateRunDB(cfg, configPath, []string{"loaded"}, &out, &errBuf); code != ExitOK {
		msg := strings.TrimSpace(errBuf.String())
		if msg == "" {
			msg = fmt.Sprintf("exit %d", code)
		}
		return nil, nil, fmt.Errorf("query loaded keys: %s", msg)
	}
	var resp struct {
		Versions []int64          `json:"versions"`
		Resume   *kek.ResumeState `json:"resume"`
	}
	if err := json.Unmarshal(out.Bytes(), &resp); err != nil {
		return nil, nil, fmt.Errorf("decode loaded keys: %w", err)
	}
	return resp.Versions, resp.Resume, nil
}

// runKekRotateFinish implements ADR-0066 1b step 6 and 1f.
func runKekRotateFinish(cfg *config.Config, configPath string, args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	fail := func(msg string) int {
		fmt.Fprintf(stderr, "varlatchd admin kek rotate finish: %s\n", msg)
		return ExitFailure
	}
	if maintenance.Open(cfg.DataDir, nil).Isolated() {
		return fail(MaintenanceRefusal)
	}
	confirmNoOffhost := slices.Contains(args, "--confirm-no-offhost-backup")
	asJSON := slices.Contains(args, "--json")

	conn, err := openReadOnly(cfg)
	if err == nil && conn == nil {
		err = errors.New("installation is not initialized")
	}
	if err != nil {
		return fail(err.Error())
	}
	h := kekRotateHost()
	st, err := kek.ReadStatus(context.Background(), conn, cfg.RootKEKFile, cfg.NextRootKEKFile(), h.dropInPresent())
	_ = conn.Close()
	if err != nil {
		return fail(err.Error())
	}

	if st.InFlightVersion > 0 || st.RotationState != "idle" {
		return fail(fmt.Sprintf("rotation is not switched yet (state=%q, in-flight version=%d); run `varlatchd admin kek rotate status`", st.RotationState, st.InFlightVersion))
	}

	// Already finished or never rotated?
	if !st.ActiveFromNext && !st.LeftoverNext && !st.DropInPresent {
		// root-kek must hold the active version, read now, before this
		// reports the rotation finished, asks for a restart, or removes a
		// leftover root-kek.new (it may be the one copy that holds it).
		if msg := primaryHoldsActiveRefusal(cfg); msg != "" {
			return fail(msg)
		}
		if len(leftoverCopies(cfg)) > 0 {
			if keyenv.InImage() {
				// /keys is read-only here: promote removes them.
				fmt.Fprintf(stderr, "Leftover %s from an interrupted finish: root-kek holds the active Root KEK version %d, so they may go. Stop the container and run this on the host to remove them, then start the container:\n", strings.Join(leftoverCopies(cfg), ", "), st.ActiveVersion)
				printPromoteCommand(stderr, cfg, configPath, promoteRun{})
			} else if err := cleanLeftovers(cfg, h); err != nil {
				return fail(err.Error())
			}
		}
		if st.StrayNext {
			return fail("a stray root-kek-next exists that does not match the active version; run `varlatchd admin kek rotate abort` to remove it")
		}
		hasRetired := false
		for _, v := range st.Versions {
			if v.State == "retired" {
				hasRetired = true
				break
			}
		}
		if !hasRetired {
			return fail(fmt.Sprintf("no rotation to finish (installation is on Root KEK version %d)", st.ActiveVersion))
		}
		loaded, _, loadedErr := kekRotateQueryLoaded(cfg, configPath)
		needsRestart := loadedErr != nil
		for _, v := range loaded {
			if v != st.ActiveVersion {
				needsRestart = true
				break
			}
		}
		restarted := false
		if !keyenv.InImage() && h.isActive() {
			if needsRestart || !daemonReady(cfg, configPath) {
				if err := h.restartAndWait(cfg, configPath, 30*time.Second); err != nil {
					return fail(err.Error())
				}
				restarted = true
			}
		} else if needsRestart {
			if asJSON {
				payload := map[string]any{
					"activeVersion": st.ActiveVersion,
					"finished":      false,
					"restartNeeded": true,
					"nextStep":      "restart varlatchd (or the container) so it unloads retired Root KEK versions",
				}
				if len(loaded) > 0 {
					payload["loadedVersions"] = loaded
				}
				if loadedErr != nil {
					payload["loadedError"] = loadedErr.Error()
				}
				b, _ := json.MarshalIndent(payload, "", "  ")
				fmt.Fprintln(stdout, string(b))
			} else if loadedErr != nil {
				fmt.Fprintf(stdout, "Key files are already updated to Root KEK version %d, but loaded key versions could not be checked (%v). Restart varlatchd (or the container) so it unloads any retired Root KEK versions.\n", st.ActiveVersion, loadedErr)
			} else {
				fmt.Fprintf(stdout, "Key files are already updated to Root KEK version %d, but varlatchd still has retired Root KEK version(s) loaded (%v). Restart varlatchd (or the container) so it unloads them.\n", st.ActiveVersion, loaded)
			}
			return ExitOK
		}
		var dbOut, dbErr bytes.Buffer
		if code := kekRotateRunDB(cfg, configPath, []string{"retire"}, &dbOut, &dbErr); code != ExitOK {
			if dbErr.Len() > 0 {
				_, _ = stderr.Write(dbErr.Bytes())
			} else {
				fmt.Fprintf(stderr, "varlatchd admin kek rotate finish: recording retirement failed (exit %d)\n", code)
			}
			return code
		}
		if asJSON {
			b, _ := json.MarshalIndent(map[string]any{
				"activeVersion": st.ActiveVersion,
				"finished":      true,
				"alreadyDone":   !restarted,
				"restarted":     restarted,
			}, "", "  ")
			fmt.Fprintln(stdout, string(b))
		} else if restarted {
			fmt.Fprintf(stdout, "Finished rotation to Root KEK version %d; restarted varlatchd to unload retired Root KEK.\n", st.ActiveVersion)
		} else {
			fmt.Fprintf(stdout, "Rotation to Root KEK version %d is already finished.\n", st.ActiveVersion)
		}
		return ExitOK
	}

	if keyenv.InImage() {
		// Archive check (ADR-0066 1b step 6, Owner decision #2). Here
		// nothing changes: promote checks again, under its lock.
		if err := finishBackupGate(cfg, st.InstallationID, st.ActiveVersion, confirmNoOffhost, stdin, stderr); err != nil {
			return fail(err.Error())
		}
		hasDest := cfg.BackupDestinationsFile != "" && cfg.BackupDestination != ""
		// /keys is read-only here: check the files as promote will, and
		// print the one-off container that changes them.
		p, err := newKeyPromotion(cfg, h, promoteOptions{})
		if err != nil {
			return fail(err.Error())
		}
		nothing := p.nothingToDo()
		p.close()
		// The promote command checks the backup again, as finish did: it
		// carries the confirmation finish was given when no off-host
		// destination is configured.
		run := promoteRun{confirmNoOffhost: !hasDest}
		const restart = "start the container again so varlatchd loads the active Root KEK alone"
		if asJSON {
			payload := map[string]any{
				"activeVersion": st.ActiveVersion,
				"imageMode":     true,
				"nextStep":      restart,
			}
			if !nothing {
				payload["promoteCommand"] = promoteCommandLine(cfg, configPath, run)
				payload["nextStep"] = "stop the container, run promoteCommand on the host, then " + restart
			}
			b, _ := json.MarshalIndent(payload, "", "  ")
			fmt.Fprintln(stdout, string(b))
		} else if nothing {
			fmt.Fprintf(stdout, "Backup check passed for Root KEK version %d. %s holds it and %s is already gone: there is nothing to run on the host. Now restart the container so varlatchd loads the active Root KEK alone.\n", st.ActiveVersion, cfg.RootKEKFile, cfg.NextRootKEKFile())
			fmt.Fprintln(stdout, "Keep your escrowed copies of retired Root KEK versions for as long as any retained backup archive names them.")
		} else {
			fmt.Fprintf(stdout, "Backup check passed for Root KEK version %d. /keys is read-only in this container, so the key files are changed by `varlatchd admin kek promote`, run in a one-off container that mounts your host keys directory read-write for this step only. Stop the container (in Coolify: Stop; with Docker: docker stop <container>), then run this on the host:\n", st.ActiveVersion)
			printPromoteCommand(stdout, cfg, configPath, run)
			fmt.Fprintf(stdout, "promote checks root-kek and root-kek-next against the active Root KEK version %d (read from the database, opened read-only) before it changes anything; it installs version %d as root-kek, checks it, then removes root-kek-next and any leftover copy. If it is interrupted, run it again: it completes the same steps. When it reports success, %s.\n", st.ActiveVersion, st.ActiveVersion, restart)
			fmt.Fprintln(stdout, "Keep your escrowed copies of retired Root KEK versions for as long as any retained backup archive names them.")
		}
		return ExitOK
	}

	// Host finish in crash-safe order: (a) leave the active key in root-kek
	// (copied from root-kek-next when it is there, fsynced, renamed, the
	// directory fsynced, checked) and remove leftover copies, (b) remove the
	// drop-in & reload systemd, (c) remove root-kek-next and fsync the
	// directory, (d) restart varlatchd. keyPromotion refuses, changing
	// nothing, when neither file holds the active version.
	p, err := newKeyPromotion(cfg, h, promoteOptions{})
	if err != nil {
		return fail(err.Error())
	}
	defer p.close()
	// Archive check (ADR-0066 1b step 6, Owner decision #2), under the keys
	// directory's lock and for the active version read under it, so no
	// other promotion changes what it was checked for.
	if p.active != st.ActiveVersion {
		return fail(fmt.Sprintf("the active Root KEK version changed from %d to %d while this command ran; nothing was changed: run `varlatchd admin kek rotate status`", st.ActiveVersion, p.active))
	}
	if err := finishBackupGate(cfg, p.instID, p.active, confirmNoOffhost, stdin, stderr); err != nil {
		return fail(err.Error())
	}
	copied := p.copies()
	if err := p.installPrimary(); err != nil {
		return fail(err.Error())
	}
	if copied && h.afterReplacePrimary != nil {
		if err := h.afterReplacePrimary(); err != nil {
			return fail(err.Error())
		}
	}

	if err := h.removeDropIn(); err != nil {
		return fail(err.Error())
	}

	if err := p.removeNext(); err != nil {
		return fail(err.Error())
	}
	if h.afterRemoveNext != nil {
		if err := h.afterRemoveNext(); err != nil {
			return fail(err.Error())
		}
	}

	if h.isActive() {
		if err := h.restartAndWait(cfg, configPath, 30*time.Second); err != nil {
			return fail(err.Error())
		}
	}

	var dbOut, dbErr bytes.Buffer
	code := runRotateDB(cfg, configPath, []string{"retire"}, &dbOut, &dbErr)
	if code != ExitOK {
		_, _ = stderr.Write(dbErr.Bytes())
		return code
	}

	var retired []int64
	_ = json.Unmarshal(dbOut.Bytes(), &retired)

	if asJSON {
		b, _ := json.MarshalIndent(map[string]any{
			"activeVersion":   st.ActiveVersion,
			"finished":        true,
			"retiredRecorded": retired,
		}, "", "  ")
		fmt.Fprintln(stdout, string(b))
		return ExitOK
	}
	fmt.Fprintf(stdout, "Finished Root KEK rotation to version %d; the previous Root KEK has been removed from this host.\n", st.ActiveVersion)
	fmt.Fprintln(stdout, "Note: step-up approvals and Idempotency-Keys created before the rotation will no longer match once the old key is unloaded.")
	fmt.Fprintln(stdout, "Keep your escrowed copies of retired Root KEK versions for as long as any retained backup archive names them.")
	return ExitOK
}

// finishBackupGate is the check before the retired Root KEK leaves the host
// (ADR-0066 1b step 6, Owner decision #2), shared by `rotate finish` and
// `admin kek promote`: with an off-host destination configured, a verified
// archive under the active version must have been delivered there; without
// one, the operator confirms (--confirm-no-offhost-backup, or typed on
// stdin when it is not nil).
func finishBackupGate(cfg *config.Config, instID string, active int64, confirmNoOffhost bool, stdin io.Reader, stderr io.Writer) error {
	hasLocal, hasDelivered, err := hasVerifiedArchiveForVersion(cfg, instID, int(active))
	if err != nil {
		return fmt.Errorf("cannot read backup status: %v", err)
	}
	if cfg.BackupDestinationsFile != "" && cfg.BackupDestination != "" {
		if !hasDelivered {
			return fmt.Errorf("no verified backup archive under Root KEK version %d has been delivered to %s; run `varlatchd admin backup run` first, then run `varlatchd admin kek rotate finish` again", active, cfg.BackupDestination)
		}
		return nil
	}
	if confirmNoOffhost {
		return nil
	}
	return confirmNoOffhostBackup(stdin, stderr, active, hasLocal)
}

func hasVerifiedArchiveForVersion(cfg *config.Config, instID string, ver int) (hasLocal, hasDelivered bool, err error) {
	st, err := backup.ReadStatusFor(cfg.DataDir, time.Now(), backup.Lifecycle{InstallationID: instID})
	if err != nil {
		return false, false, err
	}
	for _, a := range st.Archives {
		if instID != "" && a.InstallationID != instID {
			continue
		}
		if !slices.Contains(a.RequiredKeyVersions, ver) {
			continue
		}
		if a.Verification == nil || !a.Verification.Integrity || !a.Verification.Compatibility || !a.Verification.KeyMatch {
			continue
		}
		hasLocal = true
		if a.Delivery != nil && a.Delivery.UploadedAt != "" && a.Delivery.Destination == cfg.BackupDestination {
			if a.Delivery.RemoteVerification == nil || (a.Delivery.RemoteVerification.Integrity && a.Delivery.RemoteVerification.Compatibility && a.Delivery.RemoteVerification.KeyMatch) {
				hasDelivered = true
				break
			}
		}
	}
	return hasLocal, hasDelivered, nil
}

func confirmNoOffhostBackup(stdin io.Reader, stderr io.Writer, version int64, hasLocal bool) error {
	if hasLocal {
		fmt.Fprintf(stderr, "No off-host backup destination is configured (a local archive exists for Root KEK version %d, but no off-host copy was delivered).\n", version)
	} else {
		fmt.Fprintf(stderr, "Warning: no off-host backup destination is configured and no backup archive exists for Root KEK version %d.\n", version)
	}
	if stdin == nil {
		return errors.New("no off-host backup destination is configured; pass --confirm-no-offhost-backup for non-interactive runs, or configure backup_destination and run `varlatchd admin backup run` first")
	}
	fmt.Fprint(stderr, "Type `no off-host backup` to confirm removing the previous Root KEK anyway: ")
	line, err := bufio.NewReader(stdin).ReadString('\n')
	if err != nil && (!errors.Is(err, io.EOF) || strings.TrimSpace(line) == "") {
		return errors.New("confirmation cancelled (pass --confirm-no-offhost-backup for non-interactive runs)")
	}
	if strings.TrimSpace(line) != "no off-host backup" {
		return errors.New("confirmation did not match `no off-host backup`; nothing was changed")
	}
	return nil
}

// runKekRotateAbort implements ADR-0066 1b "Abort" and 1c's abort warning.
func runKekRotateAbort(cfg *config.Config, configPath string, args []string, stdout, stderr io.Writer) int {
	fail := func(msg string) int {
		fmt.Fprintf(stderr, "varlatchd admin kek rotate abort: %s\n", msg)
		return ExitFailure
	}
	if maintenance.Open(cfg.DataDir, nil).Isolated() {
		return fail(MaintenanceRefusal)
	}
	asJSON := slices.Contains(args, "--json")

	conn, err := openReadOnly(cfg)
	if err == nil && conn == nil {
		err = errors.New("installation is not initialized")
	}
	if err != nil {
		return fail(err.Error())
	}
	h := kekRotateHost()
	st, err := kek.ReadStatus(context.Background(), conn, cfg.RootKEKFile, cfg.NextRootKEKFile(), h.dropInPresent())
	_ = conn.Close()
	if err != nil {
		return fail(err.Error())
	}

	// Never abort after the switch. A pending or aborting row means the
	// rotation has not switched, whatever the key files say: root-kek-next
	// holding the active version then means the files were swapped by hand,
	// which the cleanup below repairs.
	if st.InFlightVersion == 0 && (st.ActiveFromNext || st.LeftoverNext) {
		return fail(fmt.Sprintf("the rotation has already switched to Root KEK version %d; abort is only available before the switch (run `varlatchd admin kek rotate finish`, or start a new rotation to version %d)", st.ActiveVersion, st.ActiveVersion+1))
	}

	// Case 1: No in-flight row, clean up stray root-kek-next or leftover drop-in.
	if st.InFlightVersion == 0 && st.RotationState == "idle" {
		if !st.StrayNext && !st.DropInPresent {
			// A leftover root-kek.new goes only while root-kek holds the
			// active version: it may be the one copy that does. When it
			// does not, the refusal says so and names the copies kept.
			if st.LeftoverNew || len(st.StagedFiles) > 0 {
				if msg := primaryHoldsActiveRefusal(cfg); msg != "" {
					return fail(msg)
				}
				if keyenv.InImage() {
					fmt.Fprintf(stderr, "Leftover %s from an interrupted finish: root-kek holds the active Root KEK version %d, so they may go. Stop the container and run this on the host to remove them, then start the container:\n", strings.Join(leftoverCopies(cfg), ", "), st.ActiveVersion)
					printPromoteCommand(stderr, cfg, configPath, promoteRun{})
				} else if err := cleanLeftovers(cfg, h); err != nil {
					return fail(err.Error())
				}
			}
			return fail("no rotation is in progress; nothing to abort")
		}
		if keyenv.InImage() {
			return imageAbortCleanup(cfg, configPath, h, asJSON, stdout, stderr, map[string]any{"activeVersion": st.ActiveVersion},
				"No rotation is pending in the database.")
		}
		if code := hostAbortFiles(cfg, configPath, h, fail); code != ExitOK {
			return code
		}
		if asJSON {
			b, _ := json.MarshalIndent(map[string]any{
				"cleanedUp":     true,
				"activeVersion": st.ActiveVersion,
			}, "", "  ")
			fmt.Fprintln(stdout, string(b))
		} else {
			fmt.Fprintln(stdout, "Removed stray rotation files; installation remains idle on version", st.ActiveVersion)
		}
		return ExitOK
	}

	// Case 2: In-flight pending/aborting rotation in DB.
	if msg := openRotationNeedsActive(cfg, st); msg != "" {
		return fail(msg)
	}
	var dbOut, dbErr bytes.Buffer
	code := runRotateDB(cfg, configPath, []string{"abort"}, &dbOut, &dbErr)
	if code != ExitOK {
		_, _ = stderr.Write(dbErr.Bytes())
		return code
	}

	var res kek.AbortResult
	if err := json.Unmarshal(dbOut.Bytes(), &res); err != nil {
		return fail(fmt.Sprintf("decode abort result: %v", err))
	}

	if keyenv.InImage() {
		var payload map[string]any
		if asJSON {
			b, _ := json.Marshal(res)
			_ = json.Unmarshal(b, &payload)
		} else {
			printAbortResult(stdout, res)
		}
		return imageAbortCleanup(cfg, configPath, h, asJSON, stdout, stderr, payload,
			fmt.Sprintf("Next step: %s holds the aborted Root KEK version %d (`rotate begin` refuses to register it again).", cfg.NextRootKEKFile(), res.ToVersion))
	}
	if code := hostAbortFiles(cfg, configPath, h, fail); code != ExitOK {
		return code
	}

	if asJSON {
		b, _ := json.MarshalIndent(res, "", "  ")
		fmt.Fprintln(stdout, string(b))
		return ExitOK
	}
	printAbortResult(stdout, res)
	return ExitOK
}

// printAbortResult prints what abort's database step did.
func printAbortResult(stdout io.Writer, res kek.AbortResult) {
	fmt.Fprintf(stdout, "Aborted Root KEK rotation from version %d to version %d (stage: %s, %d Organization(s) rewrapped back).\n",
		res.FromVersion, res.ToVersion, res.Stage, res.OrganizationsRewrappedBack)
	if res.HadHMACWindow {
		fmt.Fprintf(stdout, "Warning: hashes made under Root KEK version %d between %s and %s will stop matching once version %d is unloaded: step-up approvals asked for during that window must be requested again, and a retry of a write made during it with the same Idempotency-Key will be refused with IDEMPOTENCY_CONFLICT.\n",
			res.ToVersion, res.HMACWindowStart.UTC().Format(time.RFC3339), res.HMACWindowEnd.UTC().Format(time.RFC3339), res.ToVersion)
	}
}

// hostAbortFiles is abort's key file step on a host, after the database
// step (or with none in flight): it leaves the active key in root-kek
// alone (copying it from root-kek-next when the files were swapped by
// hand), removes the drop-in FIRST, then root-kek-next, then restarts the
// unit. It refuses, changing nothing, when neither file holds the active
// version.
func hostAbortFiles(cfg *config.Config, configPath string, h *rotationHost, fail func(string) int) int {
	p, err := newKeyPromotion(cfg, h, promoteOptions{discardNext: true})
	if err != nil {
		return fail(err.Error())
	}
	defer p.close()
	if err := p.installPrimary(); err != nil {
		return fail(err.Error())
	}
	if err := h.removeDropIn(); err != nil {
		return fail(err.Error())
	}
	if err := p.removeNext(); err != nil {
		return fail(err.Error())
	}
	if h.afterRemoveNext != nil {
		if err := h.afterRemoveNext(); err != nil {
			return fail(err.Error())
		}
	}
	if h.isActive() {
		if err := h.restartAndWait(cfg, configPath, 30*time.Second); err != nil {
			return fail(err.Error())
		}
	}
	return ExitOK
}

// imageAbortCleanup prints abort's key file step in the image, where
// /keys is read-only: the `admin kek promote --abort` one-off container,
// or that there is nothing to run. It checks the files as promote will
// first, and refuses (printing no command) when neither root-kek nor
// root-kek-next holds the active version. payload, when asJSON, is the
// JSON object it completes and prints.
func imageAbortCleanup(cfg *config.Config, configPath string, h *rotationHost, asJSON bool, stdout, stderr io.Writer, payload map[string]any, lead string) int {
	p, err := newKeyPromotion(cfg, h, promoteOptions{discardNext: true})
	if err != nil {
		fmt.Fprintf(stderr, "varlatchd admin kek rotate abort: %s\n", err)
		return ExitFailure
	}
	nothing, copies := p.nothingToDo(), p.copies()
	// The printed command removes root-kek-next only while it is the file
	// read here: run again later, it never removes a key made since for a
	// new rotation.
	run := promoteRun{abort: true, nextFingerprint: nextFingerprint(p.instID, p.nextRaw)}
	p.close()
	if asJSON {
		if payload == nil {
			payload = map[string]any{}
		}
		payload["imageMode"] = true
		if !nothing {
			payload["promoteCommand"] = promoteCommandLine(cfg, configPath, run)
			payload["nextStep"] = "stop the container, run promoteCommand on the host, then start the container"
		} else {
			payload["nextStep"] = "restart the container"
		}
		b, _ := json.MarshalIndent(payload, "", "  ")
		fmt.Fprintln(stdout, string(b))
		return ExitOK
	}
	if nothing {
		fmt.Fprintf(stdout, "%s holds the active Root KEK version and %s is already gone: there is nothing to run on the host. Restart the container.\n", cfg.RootKEKFile, cfg.NextRootKEKFile())
		return ExitOK
	}
	what := fmt.Sprintf("it checks that %s holds the active Root KEK version (read from the database, opened read-only), then removes %s and any leftover copy", cfg.RootKEKFile, cfg.NextRootKEKFile())
	if copies {
		what = fmt.Sprintf("%s holds the active Root KEK version and %s does not: it installs it as %s, checks it, then removes %s and any leftover copy", cfg.NextRootKEKFile(), cfg.RootKEKFile, cfg.RootKEKFile, cfg.NextRootKEKFile())
	}
	fmt.Fprintf(stdout, "%s /keys is read-only in this container, so the key files are changed by `varlatchd admin kek promote --abort`, run in a one-off container that mounts your host keys directory read-write for this step only (%s; it changes nothing when neither file holds the active version). Stop the container (in Coolify: Stop; with Docker: docker stop <container>), then run this on the host:\n", lead, what)
	printPromoteCommand(stdout, cfg, configPath, run)
	fmt.Fprintln(stdout, "If it is interrupted, run it again. Then start the container. A new rotation needs a freshly made key.")
	return ExitOK
}

// runKekRotateDB executes inside the running daemon (over control socket) or
// offline as the data directory's owner.
func runKekRotateDB(ctx context.Context, env *hostEnv, rest []string, stdout, stderr io.Writer) int {
	if len(rest) < 3 || rest[0] != "rotate" || rest[1] != "_db" {
		fmt.Fprintln(stderr, kekRotateUsage)
		return 64
	}
	op := rest[2]
	args := rest[3:]

	admit := func() (func(), error) {
		if env.admission == nil {
			return func() {}, nil
		}
		leave, ok := env.admission.Enter()
		if !ok {
			return nil, errors.New(MaintenanceRefusal)
		}
		return leave, nil
	}
	writer := &write.Writer{Store: env.store, Gates: env.gates}
	engine := env.kekEngine
	if engine == nil {
		engine = &kek.Engine{Writer: writer, RootKeys: env.rootKeys, Admit: admit, Now: time.Now, Log: env.log}
	}

	switch op {
	case "loaded":
		b, _ := json.Marshal(map[string]any{
			"versions": env.rootKeys.LoadedVersions(),
			"resume":   engine.ResumeState(),
		})
		fmt.Fprintln(stdout, string(b))
		return ExitOK

	case "begin":
		var verStr, canaryJSON, method string
		for i := 0; i < len(args); i++ {
			switch args[i] {
			case "--version":
				if i+1 < len(args) {
					verStr = args[i+1]
					i++
				}
			case "--canary":
				if i+1 < len(args) {
					canaryJSON = args[i+1]
					i++
				}
			case "--custody-method":
				if i+1 < len(args) {
					method = args[i+1]
					i++
				}
			}
		}
		ver, err := strconv.ParseInt(verStr, 10, 64)
		if err != nil || ver < 2 || canaryJSON == "" || method == "" {
			fmt.Fprintln(stderr, "varlatchd admin kek rotate begin: invalid internal begin arguments")
			return 64
		}
		res, err := kek.BeginRecord(ctx, writer, admit, ver, canaryJSON, method, time.Now)
		if err != nil {
			fmt.Fprintf(stderr, "varlatchd admin kek rotate begin: %v\n", err)
			return ExitFailure
		}
		b, _ := json.Marshal(res)
		fmt.Fprintln(stdout, string(b))
		return ExitOK

	case "run":
		var onProgress func(kek.Progress)
		if slices.Contains(args, "--progress") {
			onProgress = func(p kek.Progress) {
				switch p.Phase {
				case "rewrapping":
					if p.OrganizationID != "" {
						fmt.Fprintf(stderr, "Rewrapping Organization %s (%d/%d)...\n", p.OrganizationID, p.Done, p.Total)
					} else {
						fmt.Fprintln(stderr, "Rewrapping Organizations...")
					}
				case "verifying":
					fmt.Fprintln(stderr, "Verifying envelopes under new Root KEK...")
				case "switching":
					fmt.Fprintln(stderr, "Switching active Root KEK...")
				}
			}
		}
		res, err := engine.Run(ctx, onProgress)
		if err != nil {
			fmt.Fprintf(stderr, "varlatchd admin kek rotate run: %v\n", err)
			return ExitFailure
		}
		b, _ := json.Marshal(res)
		fmt.Fprintln(stdout, string(b))
		return ExitOK

	case "abort":
		res, err := engine.Abort(ctx, nil)
		if err != nil {
			fmt.Fprintf(stderr, "varlatchd admin kek rotate abort: %v\n", err)
			return ExitFailure
		}
		b, _ := json.Marshal(res)
		fmt.Fprintln(stdout, string(b))
		return ExitOK

	case "retire":
		retired, err := kek.RecordRetiredIfNeeded(ctx, writer)
		if err != nil {
			fmt.Fprintf(stderr, "varlatchd admin kek rotate finish: %v\n", err)
			return ExitFailure
		}
		b, _ := json.Marshal(retired)
		fmt.Fprintln(stdout, string(b))
		return ExitOK

	default:
		fmt.Fprintln(stderr, kekRotateUsage)
		return 64
	}
}
