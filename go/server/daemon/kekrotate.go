// SPDX-License-Identifier: AGPL-3.0-or-later

package daemon

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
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

func (h *rotationHost) writeDropIn(nextPath string) error {
	if !h.hasUnit() {
		return nil
	}
	dir := filepath.Dir(h.dropInPath)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return fmt.Errorf("create drop-in directory %s: %w", dir, err)
	}
	content := fmt.Sprintf("# Managed by varlatchd admin kek rotate (ADR-0066). Removed by rotate finish or abort.\n[Service]\nLoadCredential=root-kek-next:%s\n", nextPath)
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
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if controlAnswers(cfg.DataDir, 500*time.Millisecond) && daemonReady(cfg, configPath) {
			return nil
		}
		time.Sleep(150 * time.Millisecond)
	}
	return fmt.Errorf("%s did not become ready within %s after restart (check journalctl -u %s)", h.unitName, timeout, h.unitName)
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
	if d, err := os.Open(filepath.Dir(dst)); err == nil {
		_ = d.Sync()
		_ = d.Close()
	}
	return nil
}

// newPrimaryPath is finish's fixed temporary name for step (a) (ADR-0066 1b):
// `root-kek.new` next to root-kek. A crash leaves it behind; `rotate status`
// and doctor report it, and finish and abort remove it once a key file is
// known to hold the active version.
func newPrimaryPath(cfg *config.Config) string {
	return cfg.RootKEKFile + ".new"
}

// leftoverCopies lists a root-kek.new and any copies staged by the image's
// host commands (kek.StagedPrefix) that an interrupted finish left.
func leftoverCopies(cfg *config.Config) []string {
	var out []string
	if p := newPrimaryPath(cfg); fileExists(p) {
		out = append(out, p)
	}
	return append(out, kek.StagedFiles(cfg.RootKEKFile)...)
}

// removeLeftoverNew removes a root-kek.new, and copies staged by the
// image's host commands, left by an interrupted finish. Callers run it only
// once a key file is known to hold the active version.
func removeLeftoverNew(cfg *config.Config) error {
	for _, p := range leftoverCopies(cfg) {
		if err := os.Remove(p); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return fmt.Errorf("remove leftover %s: %w", p, err)
		}
	}
	return nil
}

// replacePrimaryFromNext copies root-kek-next to root-kek.new (fsynced, with
// root-kek's mode and owner) and renames it over root-kek: finish's step (a),
// also used by abort when root-kek-next holds the active version. It refuses
// when root-kek is a symlink or a directory, as the image's `mv -T` step
// does.
//
// The file is checked against the installation's ACTIVE canary right before
// the copy: the status read at the start of finish or abort may be stale (the
// file replaced since, or abort's database step in between), and root-kek is
// replaced only by the key the installation runs on.
func replacePrimaryFromNext(cfg *config.Config, h *rotationHost) error {
	if h.beforeReplacePrimary != nil {
		if err := h.beforeReplacePrimary(); err != nil {
			return err
		}
	}
	nextPath := cfg.NextRootKEKFile()
	rawNext, err := os.ReadFile(nextPath)
	if err != nil {
		return fmt.Errorf("cannot read %s: %v", nextPath, err)
	}
	defer clear(rawNext)
	parsed, err := envelope.ParseRootKEK(string(rawNext))
	if err != nil {
		return fmt.Errorf("%s does not hold a valid Root KEK", nextPath)
	}
	defer clear(parsed)
	if err := nextOpensActiveCanary(cfg, parsed); err != nil {
		return err
	}
	// The rename would replace a symlink itself, not its target, and
	// cannot replace a directory: neither is a root-kek to overwrite.
	if info, err := os.Lstat(cfg.RootKEKFile); err == nil && (info.Mode()&fs.ModeSymlink != 0 || info.IsDir()) {
		return fmt.Errorf("%s is a symlink or a directory, not a key file; nothing was replaced: make it a regular file, then run this command again", cfg.RootKEKFile)
	}
	primaryMode := fs.FileMode(0o600)
	primaryInfo, statErr := os.Stat(cfg.RootKEKFile)
	if statErr == nil {
		primaryMode = primaryInfo.Mode().Perm()
	}
	newPath := newPrimaryPath(cfg)
	if err := removeLeftoverNew(cfg); err != nil {
		return err
	}
	f, err := os.OpenFile(newPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return fmt.Errorf("create %s: %v", newPath, err)
	}
	if err := writeSyncedFile(f, rawNext, primaryMode, primaryInfo); err != nil {
		return fmt.Errorf("write %s: %v", newPath, err)
	}
	if h.afterWriteNew != nil {
		if err := h.afterWriteNew(); err != nil {
			return err
		}
	}
	if err := renameSynced(newPath, cfg.RootKEKFile); err != nil {
		return fmt.Errorf("replace %s: %v", cfg.RootKEKFile, err)
	}
	return nil
}

// opensActiveCanary reads the installation's active version and canary now
// and reports whether key opens it.
func opensActiveCanary(cfg *config.Config, key []byte) (bool, int64, error) {
	conn, err := openReadOnly(cfg)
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

// nextOpensActiveCanary reads the installation's active version and canary
// now and refuses unless key opens it.
func nextOpensActiveCanary(cfg *config.Config, key []byte) error {
	ok, active, err := opensActiveCanary(cfg, key)
	if err != nil {
		return fmt.Errorf("cannot re-read the active Root KEK version before replacing %s: %v", cfg.RootKEKFile, err)
	}
	if !ok {
		return fmt.Errorf("%s does not hold the active Root KEK version %d (it changed since this command read it); %s was not replaced: run `varlatchd admin kek rotate status`", cfg.NextRootKEKFile(), active, cfg.RootKEKFile)
	}
	return nil
}

// saltedDigest is the SHA-256 of salt followed by raw, as hex: what
// hostDigestCheck compares a host file against.
func saltedDigest(salt string, raw []byte) string {
	sum := sha256.New()
	sum.Write([]byte(salt))
	sum.Write(raw)
	return hex.EncodeToString(sum.Sum(nil))
}

// keyFileHoldsActive reports whether the file at path holds a Root KEK that
// opens the installation's active canary, read now. When it does, digest is
// saltedDigest(salt, the file's bytes): the image's host commands check the
// file they install against it before they replace or remove anything. The
// salt is a fresh random value per command, so the printed digest is never a
// bare hash of the key and matches nothing outside that one check. A missing
// or unreadable file does not hold it; err reports only a failure to read the
// database.
func keyFileHoldsActive(cfg *config.Config, path, salt string) (holds bool, digest string, active int64, err error) {
	raw, readErr := os.ReadFile(path)
	defer clear(raw)
	var key []byte
	if readErr == nil {
		key, _ = envelope.ParseRootKEK(string(raw))
		defer clear(key)
	}
	if key == nil {
		// Still read the active version, for the caller's message.
		_, active, err = opensActiveCanary(cfg, nil)
		return false, "", active, err
	}
	holds, active, err = opensActiveCanary(cfg, key)
	if err != nil || !holds {
		return false, "", active, err
	}
	return true, saltedDigest(salt, raw), active, nil
}

// neitherHoldsActive is the refusal when neither root-kek nor root-kek-next
// opens the active canary: removing either file, or the drop-in, could leave
// the host without the key the installation runs on. A root-kek.new left by
// an interrupted finish is kept then (it may be the one copy that does), and
// the refusal names it.
func neitherHoldsActive(cfg *config.Config, active int64) string {
	msg := fmt.Sprintf("neither %s nor %s holds the active Root KEK version %d; nothing was removed. Restore version %d from your escrow into %s (see \"Aborting before the switch\" in docs/operations/key-rotation.md), confirm it with `varlatchd admin kek rotate status`, then run this command again", cfg.RootKEKFile, cfg.NextRootKEKFile(), active, active, cfg.NextRootKEKFile())
	for _, p := range leftoverCopies(cfg) {
		msg += fmt.Sprintf(". %s, left by an interrupted finish, was kept: `varlatchd admin kek verify --file %s` says whether it holds version %d", p, p, active)
	}
	return msg
}

// fileExists reports whether anything (even a broken symlink) is at path.
func fileExists(path string) bool {
	_, err := os.Lstat(path)
	return err == nil
}

// primaryHoldsActiveRefusal re-reads root-kek and the active canary now and
// returns neitherHoldsActive's refusal unless root-kek holds the active
// version: before a finish or abort that does not copy root-kek-next removes
// anything (root-kek.new included) or reports the rotation finished.
func primaryHoldsActiveRefusal(cfg *config.Config) string {
	holds, _, active, err := keyFileHoldsActive(cfg, cfg.RootKEKFile, "")
	if err != nil {
		return fmt.Sprintf("cannot re-read the active Root KEK version before changing any key file: %v", err)
	}
	if !holds {
		return neitherHoldsActive(cfg, active)
	}
	return ""
}

// hostDigestCheck is one step of the image's host commands: it succeeds only
// if the file word names holds exactly the bytes whose saltedDigest is
// digest. word is ready for the shell (hostWord, or "$t"). The chain runs
// under `set -o pipefail` (hostCommandLines), so a failed `cat` fails the
// step whatever the bytes before the failure hash to.
func hostDigestCheck(salt, word, digest string) string {
	return fmt.Sprintf(`{ printf %%s %s; sudo cat %s; } | sha256sum | grep -q "^%s "`, salt, word, digest)
}

// hostWord quotes s as one word for the bash script of the host commands:
// unchanged when it holds only characters the shell never interprets.
func hostWord(s string) string {
	safe := s != ""
	for _, r := range s {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || strings.ContainsRune("/._+:,@%=-", r)) {
			safe = false
			break
		}
	}
	if safe {
		return s
	}
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

// hostCommandLines wraps steps as one `bash -c '...'` command, one step per
// line: every line but the last ends with &&, so each step runs only if the
// one before it succeeded, and the first sets pipefail. Run through bash
// explicitly, it behaves the same whatever the operator's shell is (dash,
// /bin/sh on Debian and Ubuntu, has no pipefail). Single quotes in a step
// are escaped for the outer quotes.
func hostCommandLines(steps []string) []string {
	lines := []string{"bash -c 'set -o pipefail &&"}
	for i, st := range steps {
		st = strings.ReplaceAll(st, "'", `'\''`)
		if i < len(steps)-1 {
			st += " &&"
		} else {
			st += "'"
		}
		lines = append(lines, st)
	}
	return lines
}

// imageHostPlan is what imageHostCommands found: the host command, one
// line per step (hostCommandLines), and which file it keeps.
type imageHostPlan struct {
	cmds []string
	// fromNext: root-kek-next holds the active version and the command
	// installs it as root-kek.
	fromNext bool
	// nextAbsent: root-kek holds the active version and root-kek-next is
	// already gone, so there is nothing to run on the host (cmds is empty).
	nextAbsent bool
}

// imageHostCommands returns the host command that leaves the active Root KEK
// in root-kek alone. Every file it replaces or removes is bound to the bytes
// read here by a salted digest (hostDigestCheck), so a command printed
// earlier and run after the files changed (for example an old command after
// a later rotation put a new root-kek-next in place) stops before it changes
// anything:
//   - root-kek-next holds it: refuse if root-kek is a symlink or a directory;
//     check root-kek-next is the file verified here before writing
//     anything; stage a copy in a new file that `mktemp` creates exclusively
//     (kek.StagedPrefix, never root-kek.new, which may be the one copy of a
//     key and is never written or removed here); check the copy; rename it
//     over root-kek with `mv -T`; check root-kek; check root-kek-next is
//     still the file verified, and only then remove it;
//   - root-kek holds it: check root-kek, check root-kek-next is the file read
//     here, and only then remove it; when root-kek-next is already gone,
//     there is nothing to run (nextAbsent).
//
// Each step runs only if the one before it succeeded, so a failed or partial
// copy never removes the only copy. It refuses (neitherHoldsActive) when
// neither file holds the active version.
func imageHostCommands(cfg *config.Config) (imageHostPlan, error) {
	nextPath, primaryPath := cfg.NextRootKEKFile(), cfg.RootKEKFile
	next, primary := hostWord(nextPath), hostWord(primaryPath)
	salt := rand.Text() // base32: safe unquoted in the shell
	holds, digest, active, err := keyFileHoldsActive(cfg, nextPath, salt)
	if err != nil {
		return imageHostPlan{}, fmt.Errorf("cannot read the active Root KEK version: %v", err)
	}
	if holds {
		return imageHostPlan{fromNext: true, cmds: hostCommandLines([]string{
			fmt.Sprintf("sudo test ! -L %s && sudo test ! -d %s", primary, primary),
			hostDigestCheck(salt, next, digest),
			fmt.Sprintf("t=$(sudo mktemp %sXXXXXXXXXX)", hostWord(kek.StagedPrefix(primaryPath))),
			fmt.Sprintf(`sudo install -m 400 -o 65532 -g 65532 %s "$t"`, next),
			hostDigestCheck(salt, `"$t"`, digest),
			fmt.Sprintf(`sudo mv -T "$t" %s`, primary),
			hostDigestCheck(salt, primary, digest),
			hostDigestCheck(salt, next, digest),
			fmt.Sprintf("sudo rm %s", next),
		})}, nil
	}
	holds, digest, active, err = keyFileHoldsActive(cfg, primaryPath, salt)
	if err != nil {
		return imageHostPlan{}, fmt.Errorf("cannot read the active Root KEK version: %v", err)
	}
	if !holds {
		return imageHostPlan{}, errors.New(neitherHoldsActive(cfg, active))
	}
	rawNext, err := os.ReadFile(nextPath)
	defer clear(rawNext)
	if errors.Is(err, fs.ErrNotExist) {
		return imageHostPlan{nextAbsent: true}, nil
	}
	if err != nil {
		return imageHostPlan{}, fmt.Errorf("cannot read %s: %v", nextPath, err)
	}
	return imageHostPlan{cmds: hostCommandLines([]string{
		hostDigestCheck(salt, primary, digest),
		hostDigestCheck(salt, next, saltedDigest(salt, rawNext)),
		fmt.Sprintf("sudo rm %s", next),
	})}, nil
}

// printHostCommands prints the command one step per line (hostCommandLines):
// pasted as a whole it runs as one command.
func printHostCommands(w io.Writer, cmds []string) {
	for i, c := range cmds {
		indent := "  "
		if i > 0 {
			indent = "    "
		}
		fmt.Fprintln(w, indent+c)
	}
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
	if d, err := os.Open(filepath.Dir(path)); err == nil {
		_ = d.Sync()
		_ = d.Close()
	}
	return nil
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
			leftoverNote = "root-kek holds the active version; /keys is read-only here: remove it on the host"
		} else {
			leftoverNote = "root-kek holds the active version; `rotate finish` or `rotate abort` removes it"
		}
	}
	if st.LeftoverNew {
		fmt.Fprintf(stdout, "  leftover:      %s (version=%d, from an interrupted finish; %s)\n", st.NewFile, st.NewVersion, leftoverNote)
	}
	for _, p := range st.StagedFiles {
		fmt.Fprintf(stdout, "  staged:        %s (from interrupted host commands of finish; %s)\n", p, leftoverNote)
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
	if st.LeftoverNew || len(st.StagedFiles) > 0 {
		// A copy left by an interrupted finish goes only while root-kek
		// holds the active version, read now: it may be the one copy that
		// does.
		if msg := primaryHoldsActiveRefusal(cfg); msg != "" {
			return fail(msg)
		}
		if keyenv.InImage() {
			return fail(fmt.Sprintf("a leftover %s from an interrupted finish is present; root-kek holds the active Root KEK version %d, so it is safe to remove: /keys is read-only in the container, so remove it on the host (in your host keys directory), then run `varlatchd admin kek rotate begin` again", strings.Join(leftoverCopies(cfg), ", "), st.ActiveVersion))
		}
		if err := removeLeftoverNew(cfg); err != nil {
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
		nextKey = envelope.GenerateKey()
		if outFile != "" {
			if err := writeNewEscrowFile(outFile, nextKey); err != nil {
				return fail(err.Error())
			}
		} else {
			if err := pasteBackKey(stdin, stderr, nextKey, nextVer, true); err != nil {
				return fail(err.Error())
			}
		}
		hexLine := []byte(hex.EncodeToString(nextKey) + "\n")
		defer clear(hexLine)
		if err := writeExclusiveFile(nextPath, hexLine, 0o600); err != nil {
			if errors.Is(err, fs.ErrExist) {
				return fail(fmt.Sprintf("%s already exists (another rotate begin may have run concurrently); run `varlatchd admin kek rotate status` or `varlatchd admin kek rotate abort`", nextPath))
			}
			return fail(fmt.Sprintf("write %s: %v", nextPath, err))
		}
		if err := h.writeDropIn(nextPath); err != nil {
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
		if !keyenv.InImage() {
			if err := removeLeftoverNew(cfg); err != nil {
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

	// Archive check (ADR-0066 1b step 6, Owner decision #2).
	hasLocal, hasDelivered, err := hasVerifiedArchiveForVersion(cfg, st.InstallationID, int(st.ActiveVersion))
	if err != nil {
		return fail(fmt.Sprintf("cannot read backup status: %v", err))
	}
	hasDest := cfg.BackupDestinationsFile != "" && cfg.BackupDestination != ""
	if hasDest {
		if !hasDelivered {
			return fail(fmt.Sprintf("no verified backup archive under Root KEK version %d has been delivered to %s; run `varlatchd admin backup run` first, then run `varlatchd admin kek rotate finish` again", st.ActiveVersion, cfg.BackupDestination))
		}
	} else {
		if !confirmNoOffhost {
			if err := confirmNoOffhostBackup(stdin, stderr, st.ActiveVersion, hasLocal); err != nil {
				return fail(err.Error())
			}
		}
	}

	if keyenv.InImage() {
		plan, err := imageHostCommands(cfg)
		if err != nil {
			return fail(err.Error())
		}
		const restart = "restart the container so varlatchd loads the active Root KEK alone"
		if asJSON {
			hostCmds := []string{}
			if len(plan.cmds) > 0 {
				hostCmds = []string{strings.Join(plan.cmds, " ")}
			}
			b, _ := json.MarshalIndent(map[string]any{
				"activeVersion": st.ActiveVersion,
				"imageMode":     true,
				"hostCommands":  hostCmds,
				"nextStep":      restart,
			}, "", "  ")
			fmt.Fprintln(stdout, string(b))
		} else if plan.nextAbsent {
			fmt.Fprintf(stdout, "Backup check passed for Root KEK version %d. %s holds it and %s is already gone on the host: there is nothing to run on the host. Now %s.\n", st.ActiveVersion, cfg.RootKEKFile, cfg.NextRootKEKFile(), restart)
			fmt.Fprintln(stdout, "Keep your escrowed copies of retired Root KEK versions for as long as any retained backup archive names them.")
		} else {
			fmt.Fprintf(stdout, "Backup check passed for Root KEK version %d. Because /keys is read-only inside the container, run this on the host as one command (paste all its lines at once; using your host keys directory path in place of /keys). It runs its steps in bash, whatever your shell; each runs only if the one before it succeeded, and each sha256sum step checks that a file it stages, installs or removes holds exactly what this command just read. It stages the copy in a new %s* file and never writes or removes %s:\n\n", st.ActiveVersion, kek.StagedPrefix(cfg.RootKEKFile), newPrimaryPath(cfg))
			printHostCommands(stdout, plan.cmds)
			fmt.Fprintln(stdout)
			fmt.Fprintln(stdout, "If it stops with an error, nothing after the failed step ran: run `varlatchd admin kek rotate status` (it lists a staged copy left behind, and which file holds the active key) and this command again. When it completes, "+restart+".")
			fmt.Fprintln(stdout, "Keep your escrowed copies of retired Root KEK versions for as long as any retained backup archive names them.")
		}
		return ExitOK
	}

	// Host finish in crash-safe order: (a) replace root-kek, (b) remove drop-in
	// & reload systemd, (c) remove root-kek-next, (d) restart varlatchd.
	nextPath := cfg.NextRootKEKFile()
	if st.ActiveFromNext {
		if err := replacePrimaryFromNext(cfg, h); err != nil {
			return fail(err.Error())
		}
		if h.afterReplacePrimary != nil {
			if err := h.afterReplacePrimary(); err != nil {
				return fail(err.Error())
			}
		}
	} else {
		// No copy: root-kek must already hold the active version, read
		// now (root-kek-next may have changed since the status read).
		if msg := primaryHoldsActiveRefusal(cfg); msg != "" {
			return fail(msg)
		}
		if err := removeLeftoverNew(cfg); err != nil {
			return fail(err.Error())
		}
	}

	if err := h.removeDropIn(); err != nil {
		return fail(err.Error())
	}

	if err := os.Remove(nextPath); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return fail(fmt.Sprintf("remove %s: %v", nextPath, err))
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
				if !keyenv.InImage() {
					if err := removeLeftoverNew(cfg); err != nil {
						return fail(err.Error())
					}
				}
			}
			return fail("no rotation is in progress; nothing to abort")
		}
		var plan imageHostPlan
		if keyenv.InImage() {
			var err error
			if plan, err = imageHostCommands(cfg); err != nil {
				return fail(err.Error())
			}
		} else {
			if msg := primaryHoldsActiveRefusal(cfg); msg != "" {
				return fail(msg)
			}
			if err := removeLeftoverNew(cfg); err != nil {
				return fail(err.Error())
			}
			if err := h.removeDropIn(); err != nil {
				return fail(err.Error())
			}
			if err := os.Remove(cfg.NextRootKEKFile()); err != nil && !errors.Is(err, fs.ErrNotExist) {
				return fail(fmt.Sprintf("remove %s: %v", cfg.NextRootKEKFile(), err))
			}
			if h.isActive() {
				if err := h.restartAndWait(cfg, configPath, 30*time.Second); err != nil {
					return fail(err.Error())
				}
			}
		}
		if asJSON {
			b, _ := json.MarshalIndent(map[string]any{
				"cleanedUp":     true,
				"activeVersion": st.ActiveVersion,
			}, "", "  ")
			fmt.Fprintln(stdout, string(b))
		} else if keyenv.InImage() {
			switch {
			case plan.nextAbsent:
				fmt.Fprintf(stdout, "No rotation is pending in the database, and %s is already gone on the host: there is nothing to run on the host. Restart the container.\n", cfg.NextRootKEKFile())
			case plan.fromNext:
				fmt.Fprintf(stdout, "No rotation is pending in the database. %s holds the active Root KEK version %d and %s does not. On the host (using your host keys directory path in place of /keys), run this as one command (paste all its lines at once); it runs its steps in bash, and each runs only if the one before it succeeded:\n\n", cfg.NextRootKEKFile(), st.ActiveVersion, cfg.RootKEKFile)
				printHostCommands(stdout, plan.cmds)
				fmt.Fprintln(stdout, "\nThen restart the container.")
			default:
				fmt.Fprintf(stdout, "No rotation is pending in the database. Remove %s on the host and restart the container. Run this on the host (using your host keys directory path in place of /keys); each step runs only if the one before it succeeded, and it deletes the file only if it and %s still hold what this command just read:\n\n", cfg.NextRootKEKFile(), cfg.RootKEKFile)
				printHostCommands(stdout, plan.cmds)
			}
		} else {
			fmt.Fprintln(stdout, "Removed stray rotation files; installation remains idle on version", st.ActiveVersion)
		}
		return ExitOK
	}

	// Case 2: In-flight pending/aborting rotation in DB.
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

	// Remove drop-in FIRST, then root-kek-next, then restart systemd unit.
	// When root-kek-next holds the active version (files swapped by hand),
	// it is copied over root-kek first: removing it would leave no active
	// key on the host.
	if !keyenv.InImage() {
		if st.ActiveFromNext {
			if err := replacePrimaryFromNext(cfg, h); err != nil {
				return fail(err.Error())
			}
		} else {
			if msg := primaryHoldsActiveRefusal(cfg); msg != "" {
				return fail(msg)
			}
			if err := removeLeftoverNew(cfg); err != nil {
				return fail(err.Error())
			}
		}
		if err := h.removeDropIn(); err != nil {
			return fail(err.Error())
		}
		if err := os.Remove(cfg.NextRootKEKFile()); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return fail(fmt.Sprintf("remove %s: %v", cfg.NextRootKEKFile(), err))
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
	}

	if asJSON {
		b, _ := json.MarshalIndent(res, "", "  ")
		fmt.Fprintln(stdout, string(b))
		return ExitOK
	}
	fmt.Fprintf(stdout, "Aborted Root KEK rotation from version %d to version %d (stage: %s, %d Organization(s) rewrapped back).\n",
		res.FromVersion, res.ToVersion, res.Stage, res.OrganizationsRewrappedBack)
	if res.HadHMACWindow {
		fmt.Fprintf(stdout, "Warning: hashes made under Root KEK version %d between %s and %s will stop matching once version %d is unloaded: step-up approvals asked for during that window must be requested again, and a retry of a write made during it with the same Idempotency-Key will be refused with IDEMPOTENCY_CONFLICT.\n",
			res.ToVersion, res.HMACWindowStart.UTC().Format(time.RFC3339), res.HMACWindowEnd.UTC().Format(time.RFC3339), res.ToVersion)
	}
	if keyenv.InImage() {
		plan, err := imageHostCommands(cfg)
		if err != nil {
			return fail(err.Error())
		}
		switch {
		case plan.nextAbsent:
			fmt.Fprintf(stdout, "Next step: %s is already gone on the host and %s holds the active Root KEK version %d: there is nothing to run on the host. Restart the container.\n", cfg.NextRootKEKFile(), cfg.RootKEKFile, res.FromVersion)
			return ExitOK
		case plan.fromNext:
			fmt.Fprintf(stdout, "Next step: %s holds the active Root KEK version %d and %s does not. On the host (using your host keys directory path in place of /keys), run this as one command (paste all its lines at once); it runs its steps in bash, and each runs only if the one before it succeeded:\n\n", cfg.NextRootKEKFile(), res.FromVersion, cfg.RootKEKFile)
		default:
			fmt.Fprintf(stdout, "Next step: delete %s on the host now (it holds the aborted Root KEK version %d; `rotate begin` refuses to register it again). Run this on the host (using your host keys directory path in place of /keys); it deletes the file only if %s holds the active Root KEK version %d and %s is still the file this command just read:\n\n", cfg.NextRootKEKFile(), res.ToVersion, cfg.RootKEKFile, res.FromVersion, cfg.NextRootKEKFile())
		}
		printHostCommands(stdout, plan.cmds)
		fmt.Fprintln(stdout, "\nThen restart the container. A new rotation needs a freshly made key.")
	}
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
