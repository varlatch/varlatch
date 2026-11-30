// SPDX-License-Identifier: AGPL-3.0-or-later

package daemon

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"github.com/varlatch/varlatch/go/lib/envelope"
	"github.com/varlatch/varlatch/go/server/config"
	"github.com/varlatch/varlatch/go/server/kek"
)

const kekPromoteUsage = "Usage: varlatchd admin kek promote [--abort] [--json]"

// kekPromoteArgs parses `admin kek promote`'s arguments, or says why they
// are wrong.
func kekPromoteArgs(args []string) (discardNext, asJSON bool, msg string) {
	for _, a := range args {
		switch a {
		case "--abort":
			discardNext = true
		case "--json":
			asJSON = true
		default:
			return false, false, "kek promote: unknown argument " + a + "\n" + kekPromoteUsage
		}
	}
	return discardNext, asJSON, ""
}

// notRegularError refuses a key file name that is not a regular file: a
// symlink (never followed: a rename would replace the link, and a removal
// the link, while the key stayed elsewhere), a directory, a FIFO (never
// opened blocking) or a device.
type notRegularError struct {
	path string
	mode fs.FileMode
}

func (e *notRegularError) Error() string {
	return fmt.Sprintf("%s is %s, not a regular key file; nothing was changed: make it a regular file (or move it away, after checking it is not a key you need), then run this command again", e.path, kek.DescribeMode(e.mode))
}

// keyPromotion leaves the installation's active Root KEK in root-kek alone:
// `admin kek promote` in the container image (as one one-off container with
// the keys directory mounted read-write for this step only), and the key
// file steps of `rotate finish` and `rotate abort` on a host. Every file
// operation is on root-kek's directory, opened once (keyDir): no name is
// followed if it is a symlink, a FIFO is never opened blocking, and every
// key file is checked to be a regular file before it is read.
//
// It only ever runs with the database idle and no rotation in flight, and
// it checks every key it keeps or installs against the installation's
// ACTIVE canary, read again from the database (opened read-only) each time.
// In order:
//
//  1. installPrimary: when root-kek does not hold the active version and
//     root-kek-next does, it re-reads and re-checks root-kek-next, stages
//     its bytes in a new file (O_EXCL, random name, kek.StagedPrefix, with
//     root-kek's mode and owner), fsyncs it, renames it over root-kek
//     (renameat), fsyncs the directory, and re-reads root-kek to check it
//     holds the active version. Then it removes a leftover root-kek.new and
//     staged copies, and fsyncs the directory.
//  2. removeNext: it re-reads root-kek-next (it must be the bytes read at
//     the start) and root-kek (it must still hold the active version),
//     removes root-kek-next, and fsyncs the directory.
//
// A host's rotation drop-in goes between the two. Every state a crash can
// leave is one a new run completes: a staged copy is a leftover, a rename
// without the unlink leaves both files holding the active version. When
// neither root-kek nor root-kek-next holds the active version, it refuses
// and changes nothing.
type keyPromotion struct {
	cfg *config.Config
	h   *rotationHost
	dir *keyDir

	primary, next string // names in dir
	leftovers     []string
	active        int64
	discardNext   bool

	primaryHolds bool
	nextHolds    bool
	// nextRaw is root-kek-next as read at the start (nil when absent):
	// removeNext removes it only while it still holds exactly these bytes.
	nextRaw []byte
}

// newKeyPromotion reads the database and the key files and decides; it
// changes nothing. discardNext (abort's cleanup) lets removeNext remove a
// root-kek-next that does not hold the active version (an aborted key);
// without it such a file is kept and the promotion refuses.
func newKeyPromotion(cfg *config.Config, discardNext bool, h *rotationHost) (_ *keyPromotion, err error) {
	dirPath := filepath.Dir(cfg.RootKEKFile)
	if filepath.Dir(cfg.NextRootKEKFile()) != dirPath {
		return nil, fmt.Errorf("%s and %s are not in the same directory", cfg.RootKEKFile, cfg.NextRootKEKFile())
	}
	conn, err := openForKeyCheck(cfg)
	if err == nil && conn == nil {
		err = errors.New("installation is not initialized")
	}
	if err != nil {
		return nil, fmt.Errorf("cannot read the database (opened read-only): %v", err)
	}
	inst, _, rows, err := kek.ReadVersions(context.Background(), conn)
	_ = conn.Close()
	if err != nil {
		return nil, fmt.Errorf("cannot read the active Root KEK version: %v", err)
	}
	if inst.KeyRotationState != "idle" {
		return nil, fmt.Errorf("rotation state is %q, not idle: no key file was changed; run `varlatchd admin kek rotate status`", inst.KeyRotationState)
	}
	for _, r := range rows {
		if r.State == "pending" || r.State == "aborting" {
			return nil, fmt.Errorf("Root KEK version %d is %s: no key file was changed; finish or abort the rotation first (`varlatchd admin kek rotate status` shows the next step)", r.Version, r.State)
		}
	}
	var trace func(string)
	if h != nil {
		trace = h.fileTrace
	}
	d, err := openKeyDir(dirPath, trace)
	if err != nil {
		return nil, err
	}
	p := &keyPromotion{cfg: cfg, h: h, dir: d, primary: filepath.Base(cfg.RootKEKFile), next: filepath.Base(cfg.NextRootKEKFile()),
		active: inst.RootKekVersion, discardNext: discardNext}
	defer func() {
		if err != nil {
			p.close()
		}
	}()
	if p.leftovers, err = leftoverNames(d, p.primary); err != nil {
		return nil, err
	}
	// Every name is checked before anything is read or changed.
	for _, name := range append([]string{p.primary, p.next}, p.leftovers...) {
		mode, present, err := d.kind(name)
		if err != nil {
			return nil, err
		}
		if present && !mode.IsRegular() {
			return nil, &notRegularError{path: d.full(name), mode: mode}
		}
	}
	prim, err := d.read(p.primary)
	if err != nil {
		return nil, err
	}
	defer prim.clear()
	if p.primaryHolds, err = p.holdsActive(prim); err != nil {
		return nil, err
	}
	nxt, err := d.read(p.next)
	if err != nil {
		return nil, err
	}
	if nxt.present {
		p.nextRaw = nxt.raw
		if p.nextHolds, err = p.holdsActive(nxt); err != nil {
			return nil, err
		}
	}
	switch {
	case p.primaryHolds:
		if nxt.present && !p.nextHolds && !discardNext {
			return nil, fmt.Errorf("%s holds the active Root KEK version %d, but %s does not: it was kept and nothing was changed. If it is the key of an aborted rotation, `varlatchd admin kek rotate abort` removes it (in the container image: `admin kek promote --abort`); if it is a new rotation's key, keep it", cfg.RootKEKFile, p.active, cfg.NextRootKEKFile())
		}
	case p.nextHolds:
	default:
		return nil, errors.New(neitherHoldsActive(cfg, p.active))
	}
	return p, nil
}

// openForKeyCheck opens the database read-only for a key file check. Where
// the data directory cannot be written (the read-only mount of promote's
// one-off container), SQLite cannot make the shared-memory file a
// read-only open of a write-ahead-log database needs, so it opens the
// database file as immutable instead, and only when there is no
// write-ahead log with content: that is what a varlatchd that stopped
// cleanly leaves. A log with content means varlatchd is running, or did
// not stop cleanly, and the database file alone may be stale: it refuses.
func openForKeyCheck(cfg *config.Config) (*sql.DB, error) {
	if dirWritable(cfg.DataDir) {
		return openReadOnly(cfg)
	}
	if info, err := os.Stat(cfg.DatabasePath() + "-wal"); err == nil && info.Size() > 0 {
		return nil, fmt.Errorf("%s-wal is not empty: varlatchd is running, or did not stop cleanly. Stop the container (or start it and stop it once, so it closes the database cleanly), then run this command again", cfg.DatabasePath())
	} else if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return nil, err
	}
	return openReadOnlyWith(cfg, "mode=ro&immutable=1")
}

// leftoverNames lists root-kek.new and staged copies in d.
func leftoverNames(d *keyDir, primary string) ([]string, error) {
	names, err := d.names(primary + ".")
	if err != nil {
		return nil, err
	}
	staged := filepath.Base(kek.StagedPrefix(primary))
	var out []string
	for _, n := range names {
		if n == primary+".new" || strings.HasPrefix(n, staged) {
			out = append(out, n)
		}
	}
	return out, nil
}

func (p *keyPromotion) close() {
	if p.dir != nil {
		p.dir.close()
		p.dir = nil
	}
	clear(p.nextRaw)
}

// holdsActive reports whether r holds a Root KEK that opens the
// installation's active canary, read from the database now. It fails if
// the active version is no longer the one this promotion started on.
func (p *keyPromotion) holdsActive(r keyFileRead) (bool, error) {
	if !r.present {
		return false, nil
	}
	key, perr := envelope.ParseRootKEK(string(r.raw))
	if perr != nil {
		return false, nil
	}
	defer clear(key)
	ok, active, err := opensActiveCanary(p.cfg, key)
	if err != nil {
		return false, fmt.Errorf("cannot re-read the active Root KEK version: %v", err)
	}
	if active != p.active {
		return false, fmt.Errorf("the active Root KEK version changed from %d to %d while this command ran; stopped: run `varlatchd admin kek rotate status`", p.active, active)
	}
	return ok, nil
}

// nothingToDo: root-kek holds the active version, root-kek-next is gone and
// there is no leftover copy.
func (p *keyPromotion) nothingToDo() bool {
	return p.primaryHolds && p.nextRaw == nil && len(p.leftovers) == 0
}

// copies reports whether installPrimary installs root-kek-next as root-kek.
func (p *keyPromotion) copies() bool { return !p.primaryHolds }

// installPrimary is step 1 (see keyPromotion).
func (p *keyPromotion) installPrimary() error {
	d := p.dir
	if !p.primaryHolds {
		if p.h != nil && p.h.beforeReplacePrimary != nil {
			if err := p.h.beforeReplacePrimary(); err != nil {
				return err
			}
		}
		nxt, err := d.read(p.next)
		if err != nil {
			return err
		}
		defer nxt.clear()
		holds, err := p.holdsActive(nxt)
		if err != nil {
			return err
		}
		if !holds {
			return fmt.Errorf("%s does not hold the active Root KEK version %d (it changed since this command read it); %s was not replaced: run `varlatchd admin kek rotate status`", p.cfg.NextRootKEKFile(), p.active, p.cfg.RootKEKFile)
		}
		// root-kek takes its own mode and owner when it is there, else
		// root-kek-next's.
		perm, uid, gid := nxt.mode&0o777, nxt.uid, nxt.gid
		mode, present, err := d.kind(p.primary)
		if err != nil {
			return err
		}
		if present && !mode.IsRegular() {
			return &notRegularError{path: d.full(p.primary), mode: mode}
		}
		if present {
			prim, err := d.read(p.primary)
			if err != nil {
				return err
			}
			prim.clear()
			if prim.present {
				perm, uid, gid = prim.mode&0o777, prim.uid, prim.gid
			}
		}
		euid, egid := currentOwner()
		staged, err := d.stage(filepath.Base(kek.StagedPrefix(p.primary)), nxt.raw, perm, uid != euid || gid != egid, uid, gid)
		if err != nil {
			return err
		}
		if p.h != nil && p.h.afterWriteNew != nil {
			if err := p.h.afterWriteNew(); err != nil {
				return err
			}
		}
		if err := d.rename(staged, p.primary); err != nil {
			_ = d.unlink(staged)
			return err
		}
		if err := d.sync(); err != nil {
			return err
		}
		clear(p.nextRaw)
		p.nextRaw = bytes.Clone(nxt.raw)
		prim, err := d.read(p.primary)
		if err != nil {
			return err
		}
		defer prim.clear()
		if !bytes.Equal(prim.raw, nxt.raw) {
			return fmt.Errorf("%s changed right after it was replaced; %s was kept: run `varlatchd admin kek rotate status`", p.cfg.RootKEKFile, p.cfg.NextRootKEKFile())
		}
	}
	if err := p.checkPrimary(); err != nil {
		return err
	}
	p.primaryHolds = true
	// root-kek holds the active version: leftover copies may go.
	removed := false
	for _, name := range p.leftovers {
		mode, present, err := d.kind(name)
		if err != nil {
			return err
		}
		if !present {
			continue
		}
		if !mode.IsRegular() {
			return &notRegularError{path: d.full(name), mode: mode}
		}
		if err := d.unlink(name); err != nil {
			return err
		}
		removed = true
	}
	if removed {
		return d.sync()
	}
	return nil
}

// checkPrimary re-reads root-kek and fails unless it holds the active
// version.
func (p *keyPromotion) checkPrimary() error {
	prim, err := p.dir.read(p.primary)
	if err != nil {
		return err
	}
	defer prim.clear()
	holds, err := p.holdsActive(prim)
	if err != nil {
		return err
	}
	if !holds {
		return fmt.Errorf("%s does not hold the active Root KEK version %d (it changed while this command ran); %s was kept: run `varlatchd admin kek rotate status`", p.cfg.RootKEKFile, p.active, p.cfg.NextRootKEKFile())
	}
	return nil
}

// removeNext is step 2 (see keyPromotion); installPrimary must have run.
func (p *keyPromotion) removeNext() error {
	if !p.primaryHolds {
		return errors.New("internal: root-kek-next removed before root-kek was checked")
	}
	nxt, err := p.dir.read(p.next)
	if err != nil {
		return err
	}
	defer nxt.clear()
	if !nxt.present {
		// Gone (or never there): nothing left to remove.
		return nil
	}
	if p.nextRaw == nil || !bytes.Equal(nxt.raw, p.nextRaw) {
		return fmt.Errorf("%s changed since this command read it: it was kept. Run `varlatchd admin kek rotate status`", p.cfg.NextRootKEKFile())
	}
	if err := p.checkPrimary(); err != nil {
		return err
	}
	if err := p.dir.unlink(p.next); err != nil {
		return err
	}
	return p.dir.sync()
}

// shellWord quotes s as one shell word: unchanged when it holds only
// characters the shell never interprets.
func shellWord(s string) string {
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

// Host paths the printed promote command shows: the defaults of
// docs/self-hosting/docker-and-coolify.md, which the operator replaces
// with the deployment's (inside the quotes) when they differ.
const (
	defaultHostKeysDir = "/srv/varlatch/keys"
	defaultHostDataDir = "/srv/varlatch/data"
	defaultHostConf    = "/srv/varlatch/varlatchd.conf"
	promoteImageRef    = "ghcr.io/varlatch/varlatchd@sha256:<deployed-digest>"
)

// promoteCommandLines is the one-off container command that runs `admin
// kek promote` (with --abort for abort's cleanup) on the host: the keys
// directory mounted read-write for this step only, the data directory and
// the configuration read-only, no network. The container-side paths are
// this installation's (from its configuration); the only substitutions are
// the host paths, inside double quotes, and the image digest.
func promoteCommandLines(cfg *config.Config, configPath string, discardNext bool) []string {
	conf := configPath
	if abs, err := filepath.Abs(conf); err == nil {
		conf = abs
	}
	run := "  " + promoteImageRef + " admin kek promote"
	if discardNext {
		run += " --abort"
	}
	if conf != config.DefaultPath {
		run += " --config " + shellWord(conf)
	}
	return []string{
		"docker run --rm --user 65532:65532 --network none --read-only \\",
		`  -v "` + defaultHostKeysDir + `":` + shellWord(filepath.Dir(cfg.RootKEKFile)) + ` \`,
		`  -v "` + defaultHostDataDir + `":` + shellWord(cfg.DataDir) + `:ro \`,
		`  -v "` + defaultHostConf + `":` + shellWord(conf) + `:ro \`,
		run,
	}
}

// promoteCommandLine is promoteCommandLines as one line (for --json).
func promoteCommandLine(cfg *config.Config, configPath string, discardNext bool) string {
	var parts []string
	for _, l := range promoteCommandLines(cfg, configPath, discardNext) {
		parts = append(parts, strings.TrimSpace(strings.TrimSuffix(l, "\\")))
	}
	return strings.Join(parts, " ")
}

// printPromoteCommand prints the command, indented, then how to fill it in.
func printPromoteCommand(w io.Writer, cfg *config.Config, configPath string, discardNext bool) {
	fmt.Fprintln(w)
	for _, l := range promoteCommandLines(cfg, configPath, discardNext) {
		fmt.Fprintln(w, "  "+l)
	}
	fmt.Fprintln(w)
	fmt.Fprintln(w, "The quoted paths are the host paths of the keys directory, the data directory and the configuration (the defaults are shown); use your deployment's, inside the quotes. Use the image your deployment runs, by digest: `docker inspect -f '{{.Config.Image}}' <container>` prints it.")
}

// runKekPromote is `varlatchd admin kek promote [--abort] [--json]`.
func runKekPromote(cfg *config.Config, args []string, stdout, stderr io.Writer) int {
	discardNext, asJSON, msg := kekPromoteArgs(args)
	if msg != "" {
		fmt.Fprintln(stderr, msg)
		return 64
	}
	fail := func(msg string) int {
		fmt.Fprintf(stderr, "varlatchd admin kek promote: %s\n", msg)
		return ExitFailure
	}
	h := kekRotateHost()
	if h.dropInPresent() {
		return fail(fmt.Sprintf("the rotation drop-in %s is present: on a host, run `varlatchd admin kek rotate finish` (or `rotate abort`), which removes it before root-kek-next; nothing was changed", h.dropInPath))
	}
	p, err := newKeyPromotion(cfg, discardNext, h)
	if err != nil {
		return fail(err.Error())
	}
	defer p.close()
	copied, hadNext, leftovers := p.copies(), p.nextRaw != nil, append([]string(nil), p.leftovers...)
	already := p.nothingToDo()
	if !already {
		if err := p.installPrimary(); err != nil {
			return fail(err.Error())
		}
		if err := p.removeNext(); err != nil {
			return fail(err.Error())
		}
	}
	if asJSON {
		b, _ := json.MarshalIndent(map[string]any{
			"activeVersion":    p.active,
			"alreadyDone":      already,
			"installedNext":    copied,
			"removedNext":      hadNext,
			"removedLeftovers": leftovers,
		}, "", "  ")
		fmt.Fprintln(stdout, string(b))
		return ExitOK
	}
	switch {
	case already:
		fmt.Fprintf(stdout, "%s already holds the active Root KEK version %d and %s is gone: nothing to do.\n", cfg.RootKEKFile, p.active, cfg.NextRootKEKFile())
	case copied:
		fmt.Fprintf(stdout, "Installed the active Root KEK version %d from %s as %s, checked it, and removed %s.\n", p.active, cfg.NextRootKEKFile(), cfg.RootKEKFile, cfg.NextRootKEKFile())
	case hadNext:
		fmt.Fprintf(stdout, "%s holds the active Root KEK version %d; removed %s.\n", cfg.RootKEKFile, p.active, cfg.NextRootKEKFile())
	default:
		fmt.Fprintf(stdout, "%s holds the active Root KEK version %d.\n", cfg.RootKEKFile, p.active)
	}
	for _, l := range leftovers {
		fmt.Fprintf(stdout, "Removed the leftover %s.\n", filepath.Join(filepath.Dir(cfg.RootKEKFile), l))
	}
	fmt.Fprintln(stdout, "Now start (or restart) the container so varlatchd loads the active Root KEK alone.")
	return ExitOK
}

// cleanLeftovers removes a leftover root-kek.new and staged copies once
// root-kek, read now without following a link, holds the active version;
// it leaves root-kek-next alone. It refuses, changing nothing, when
// root-kek or a leftover is not a regular file or root-kek does not hold
// the active version.
func cleanLeftovers(cfg *config.Config, h *rotationHost) error {
	if len(leftoverCopies(cfg)) == 0 {
		return nil
	}
	if msg := primaryHoldsActiveRefusal(cfg); msg != "" {
		return errors.New(msg)
	}
	// discardNext: root-kek-next is never removed here (removeNext is not
	// called), so its contents do not matter.
	p, err := newKeyPromotion(cfg, true, h)
	if err != nil {
		return err
	}
	defer p.close()
	if !p.primaryHolds {
		return errors.New(neitherHoldsActive(cfg, p.active))
	}
	return p.installPrimary()
}
