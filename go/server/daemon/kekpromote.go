// SPDX-License-Identifier: AGPL-3.0-or-later

package daemon

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"github.com/varlatch/varlatch/go/lib/envelope"
	"github.com/varlatch/varlatch/go/lib/keyenv"
	"github.com/varlatch/varlatch/go/server/config"
	"github.com/varlatch/varlatch/go/server/kek"
)

const kekPromoteUsage = "Usage: varlatchd admin kek promote [--abort --next-fingerprint <fingerprint|none>] [--confirm-no-offhost-backup] [--json]"

// promoteArgs are `admin kek promote`'s arguments.
type promoteArgs struct {
	// discardNext (--abort): abort's cleanup, bound to the root-kek-next
	// that `rotate abort` read by nextFingerprint (--next-fingerprint).
	discardNext      bool
	nextFingerprint  string
	confirmNoOffhost bool
	asJSON           bool
}

// kekPromoteArgs parses `admin kek promote`'s arguments, or says why they
// are wrong.
func kekPromoteArgs(args []string) (a promoteArgs, msg string) {
	bad := func(m string) (promoteArgs, string) {
		return promoteArgs{}, "kek promote: " + m + "\n" + kekPromoteUsage
	}
	for i := 0; i < len(args); i++ {
		switch args[i] {
		case "--abort":
			a.discardNext = true
		case "--next-fingerprint":
			if i+1 >= len(args) || !validNextFingerprint(args[i+1]) {
				return bad("--next-fingerprint needs the fingerprint `rotate abort` printed (or none)")
			}
			i++
			a.nextFingerprint = args[i]
		case "--confirm-no-offhost-backup":
			a.confirmNoOffhost = true
		case "--json":
			a.asJSON = true
		default:
			return bad("unknown argument " + args[i])
		}
	}
	if a.discardNext != (a.nextFingerprint != "") {
		return bad("--abort and --next-fingerprint go together: run the command `varlatchd admin kek rotate abort` printed")
	}
	return a, ""
}

// noNext is the --next-fingerprint of a root-kek-next that was absent.
const noNext = "none"

// nextFingerprint identifies the root-kek-next file `rotate abort` read, for
// the `admin kek promote --abort` it prints: promote --abort removes
// root-kek-next only while it holds exactly these bytes, so a saved command
// run again later never removes a key made since for the next rotation. It
// is a digest of the file salted with the installation ID, cut to 128 bits:
// it names the file without revealing the key.
func nextFingerprint(installationID string, raw []byte) string {
	if raw == nil {
		return noNext
	}
	h := sha256.New()
	h.Write([]byte("varlatch root-kek-next fingerprint v1\x00"))
	h.Write([]byte(installationID))
	h.Write([]byte{0})
	h.Write(raw)
	return hex.EncodeToString(h.Sum(nil)[:16])
}

func validNextFingerprint(s string) bool {
	if s == noNext {
		return true
	}
	if len(s) != 32 {
		return false
	}
	_, err := hex.DecodeString(s)
	return err == nil && strings.ToLower(s) == s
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
// operation is on root-kek's directory, opened once (keyDir) and locked
// (flock, exclusive) before anything is read, so two promotions never
// interleave: no name is followed if it is a symlink, a FIFO is never opened
// blocking, and every key file is checked to be a regular file before it is
// read.
//
// It only ever runs with the database idle and no rotation in flight, and
// it checks every key it keeps or installs against the installation's
// ACTIVE canary, read again from the database (opened read-only) each time.
// In order:
//
//  1. installPrimary: when root-kek does not hold the active version and
//     root-kek-next does, it re-reads and re-checks root-kek-next, stages
//     its bytes in a new file (O_EXCL, random name, kek.StagedPrefix, with
//     root-kek's mode and owner), fsyncs it, checks root-kek still holds the
//     bytes read at the start, renames the copy over root-kek (renameat),
//     fsyncs the directory, and re-reads root-kek to check it holds the
//     active version. Then it removes a leftover root-kek.new and staged
//     copies, and fsyncs the directory.
//  2. removeNext: it re-reads root-kek-next (it must be the bytes read at
//     the start) and root-kek (it must still hold the active version, and
//     not be the same file), removes root-kek-next, and fsyncs the
//     directory.
//
// A host's rotation drop-in goes between the two. Every state a crash can
// leave is one a new run completes: a staged copy is a leftover, a rename
// without the unlink leaves both files holding the active version. When
// neither root-kek nor root-kek-next holds the active version, it refuses
// and changes nothing.
//
// On a protected installation the files are encrypted credentials. Keys are
// checked by opening them, but what a file "still holds" is compared as the
// bytes on disk. A credential's name is sealed into it, so installPrimary
// encrypts root-kek-next's key again as root-kek and stages that.
type keyPromotion struct {
	cfg *config.Config
	h   *rotationHost
	dir *keyDir
	// stopped releases the shared lock on the data directory's
	// varlatchd.lock (promote's proof that varlatchd is stopped).
	stopped func()

	primary, next string // names in dir
	leftovers     []string
	active        int64
	instID        string
	discardNext   bool

	primaryHolds bool
	nextHolds    bool
	// unopened says why a credential could not be opened, for a refusal: it
	// counts as not holding the active version.
	unopened []string
	// primaryRaw is root-kek as read at the start (nil when absent):
	// installPrimary renames over it only while it still holds these bytes.
	primaryRaw []byte
	// nextRaw is root-kek-next as read at the start (nil when absent):
	// removeNext removes it only while it still holds exactly these bytes.
	nextRaw []byte
}

// promoteOptions say what a promotion may do and must check.
type promoteOptions struct {
	// discardNext (abort's cleanup) lets removeNext remove a root-kek-next
	// that does not hold the active version (an aborted key); without it
	// such a file is kept and the promotion refuses.
	discardNext bool
	// nextFingerprint, when set, binds discardNext to the root-kek-next
	// `rotate abort` read (nextFingerprint; noNext: it was absent).
	nextFingerprint string
	// requireStopped: varlatchd must not be running on the data directory
	// (lockDaemonStopped), for as long as the promotion is open.
	requireStopped bool
}

// newKeyPromotion locks the key directory, then reads the database and the
// key files and decides; it changes nothing. Close it to release its locks.
func newKeyPromotion(cfg *config.Config, h *rotationHost, opt promoteOptions) (_ *keyPromotion, err error) {
	dirPath := filepath.Dir(cfg.RootKEKFile)
	if filepath.Dir(cfg.NextRootKEKFile()) != dirPath {
		return nil, fmt.Errorf("%s and %s are not in the same directory", cfg.RootKEKFile, cfg.NextRootKEKFile())
	}
	if filepath.Base(cfg.RootKEKFile) == filepath.Base(cfg.NextRootKEKFile()) {
		return nil, fmt.Errorf("root_kek_file is %s, the name a rotation's next key takes: nothing was changed. Set root_kek_file to another name in that directory (root-kek is the default), with the active key in it, then run this command again", cfg.RootKEKFile)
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
		discardNext: opt.discardNext}
	defer func() {
		if err != nil {
			p.close()
		}
	}()
	// The lock comes before every check: what is read below stays true
	// until close, as far as any other promotion is concerned.
	if err := d.lock(); err != nil {
		return nil, err
	}
	if opt.requireStopped {
		if p.stopped, err = lockDaemonStopped(cfg.DataDir); err != nil {
			return nil, err
		}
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
	p.active, p.instID = inst.RootKekVersion, inst.ID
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
	if prim.present {
		p.primaryRaw = bytes.Clone(prim.raw)
	}
	nxt, err := d.read(p.next)
	if err != nil {
		return nil, err
	}
	defer nxt.clear()
	if prim.present && nxt.present && prim.id == nxt.id {
		// Two names of one file (a hard link): removing root-kek-next
		// would be removing root-kek's key from under it.
		return nil, fmt.Errorf("%s and %s are the same file (hard links to one inode): nothing was changed. Make %s a separate copy of the key it should hold, then run this command again", cfg.RootKEKFile, cfg.NextRootKEKFile(), cfg.RootKEKFile)
	}
	holds := func(name string, r keyFileRead) (bool, error) {
		ok, err := p.holdsActive(name, r)
		var closed *unopenedError
		if errors.As(err, &closed) {
			p.unopened = append(p.unopened, closed.Error())
			return false, nil
		}
		return ok, err
	}
	refuse := func(msg string) error {
		return errors.New(strings.Join(append([]string{msg}, p.unopened...), ". "))
	}
	if p.primaryHolds, err = holds(p.primary, prim); err != nil {
		return nil, err
	}
	primaryUnopened := len(p.unopened) > 0
	if nxt.present {
		p.nextRaw = bytes.Clone(nxt.raw)
		if p.nextHolds, err = holds(p.next, nxt); err != nil {
			return nil, err
		}
	}
	// root-kek-next gone and root-kek holding the active version is the
	// cleanup an abort asks for, already done (a rerun of the printed
	// command after it removed the aborted key): nothing is left for the
	// fingerprint to protect.
	if opt.nextFingerprint != "" && !(p.nextRaw == nil && p.primaryHolds) {
		if got := nextFingerprint(inst.ID, p.nextRaw); got != opt.nextFingerprint {
			what := fmt.Sprintf("%s is not the file `rotate abort` read (its fingerprint is %s, not %s)", cfg.NextRootKEKFile(), got, opt.nextFingerprint)
			if opt.nextFingerprint == noNext {
				what = fmt.Sprintf("%s is there, but `rotate abort` found none", cfg.NextRootKEKFile())
			}
			return nil, fmt.Errorf("%s: it may be a key made since for a new rotation, so it was kept and nothing was changed. Run `varlatchd admin kek rotate status`; to clean up after an abort, run `rotate abort` again and the command it prints now", what)
		}
	}
	switch {
	case p.primaryHolds:
		if nxt.present && !p.nextHolds && !opt.discardNext {
			return nil, refuse(fmt.Sprintf("%s holds the active Root KEK version %d, but %s does not: it was kept and nothing was changed. If it is the key of an aborted rotation, `varlatchd admin kek rotate abort` removes it (in the container image it prints the `admin kek promote --abort` command that does); if it is a new rotation's key, keep it", cfg.RootKEKFile, p.active, cfg.NextRootKEKFile()))
		}
	case p.nextHolds:
		if opt.discardNext && prim.present {
			// root-kek holding a known, non-active version is the retired
			// key of a rotation that switched: only finish (and its backup
			// check) may replace it with root-kek-next.
			if primaryUnopened {
				return nil, refuse(fmt.Sprintf("%s holds the active Root KEK version %d, and %s cannot be opened, so it may be the retired key of a rotation that switched; nothing was changed", cfg.NextRootKEKFile(), p.active, cfg.RootKEKFile))
			}
			line, err := p.open(p.primary, prim)
			if err != nil {
				return nil, err
			}
			defer clear(line)
			if key, perr := envelope.ParseRootKEK(string(line)); perr == nil {
				defer clear(key)
				for _, r := range rows {
					if r.Version != p.active && envelope.VerifyCanary(key, r.Canary, inst.ID) {
						return nil, fmt.Errorf("%s holds Root KEK version %d (%s), not the active version %d: the rotation has switched, so it is not aborted and --abort does not apply; nothing was changed. Run `varlatchd admin kek rotate finish` (in the container image it prints the `admin kek promote` command)", cfg.RootKEKFile, r.Version, r.State, p.active)
					}
				}
			}
		}
	default:
		return nil, refuse(neitherHoldsActive(cfg, p.active))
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
	if p.stopped != nil {
		p.stopped()
		p.stopped = nil
	}
	clear(p.nextRaw)
	clear(p.primaryRaw)
}

// unopenedError: a credential that could not be decrypted, which says
// nothing about the key in it.
type unopenedError struct{ err error }

func (e *unopenedError) Error() string { return e.err.Error() }

// open is the key line in r, read at name: the file's own bytes, or on a
// protected installation what the credential decrypts to. The caller clears
// it.
func (p *keyPromotion) open(name string, r keyFileRead) ([]byte, error) {
	if p.cfg.KeyProtection == nil {
		return bytes.Clone(r.raw), nil
	}
	line, err := openProtected(p.dir, name, r)
	if err != nil {
		return nil, &unopenedError{err}
	}
	return line, nil
}

// holdsActive reports whether r, read at name, holds a Root KEK that opens the
// installation's active canary, read from the database now. It fails if
// the active version is no longer the one this promotion started on, or
// (unopenedError) if the credential cannot be opened.
func (p *keyPromotion) holdsActive(name string, r keyFileRead) (bool, error) {
	if !r.present {
		return false, nil
	}
	line, err := p.open(name, r)
	if err != nil {
		return false, err
	}
	defer clear(line)
	key, perr := envelope.ParseRootKEK(string(line))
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
		holds, err := p.holdsActive(p.next, nxt)
		if err != nil {
			return err
		}
		if !holds {
			return fmt.Errorf("%s does not hold the active Root KEK version %d (it changed since this command read it); %s was not replaced: run `varlatchd admin kek rotate status`", p.cfg.NextRootKEKFile(), p.active, p.cfg.RootKEKFile)
		}
		// root-kek takes its own mode and owner when it is there, else
		// root-kek-next's.
		perm, uid, gid := nxt.mode&0o777, nxt.uid, nxt.gid
		prim, err := p.primaryAsRead()
		if err != nil {
			return err
		}
		if prim.present {
			perm, uid, gid = prim.mode&0o777, prim.uid, prim.gid
		}
		prim.clear()
		euid, egid := currentOwner()
		content := nxt.raw
		if p.cfg.KeyProtection != nil {
			if content, err = p.resealAsPrimary(nxt); err != nil {
				return err
			}
			perm, uid, gid = 0o600, euid, egid
		}
		staged, err := d.stage(filepath.Base(kek.StagedPrefix(p.primary)), content, perm, uid != euid || gid != egid, uid, gid)
		if err != nil {
			return err
		}
		if p.h != nil && p.h.afterWriteNew != nil {
			if err := p.h.afterWriteNew(); err != nil {
				return err
			}
		}
		// The rename target, right before the rename: still what this
		// promotion read (and checked) under its lock.
		prim, err = p.primaryAsRead()
		prim.clear()
		if err != nil {
			_ = d.unlink(staged)
			_ = d.sync()
			return err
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
		clear(p.primaryRaw)
		p.primaryRaw = bytes.Clone(content)
		prim, err = d.read(p.primary)
		if err != nil {
			return err
		}
		defer prim.clear()
		if !bytes.Equal(prim.raw, content) {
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

// resealAsPrimary encrypts root-kek-next's key again under root-kek's name:
// systemd refuses a credential loaded under any other than its own.
func (p *keyPromotion) resealAsPrimary(nxt keyFileRead) ([]byte, error) {
	line, err := p.open(p.next, nxt)
	if err != nil {
		return nil, err
	}
	defer clear(line)
	key, err := envelope.ParseRootKEK(string(line))
	if err != nil {
		return nil, err
	}
	defer clear(key)
	sealed, err := sealFor(p.cfg, "root-kek", key)
	if err != nil {
		return nil, fmt.Errorf("cannot encrypt the active key as %s; no key file was changed: %w", p.cfg.RootKEKFile, err)
	}
	return sealed, nil
}

// primaryAsRead re-reads root-kek and fails unless it still holds exactly
// the bytes read at the start (or is still absent).
func (p *keyPromotion) primaryAsRead() (keyFileRead, error) {
	prim, err := p.dir.read(p.primary)
	if err != nil {
		return keyFileRead{}, err
	}
	if prim.present != (p.primaryRaw != nil) || !bytes.Equal(prim.raw, p.primaryRaw) {
		prim.clear()
		return keyFileRead{}, fmt.Errorf("%s changed since this command read it: it was not replaced, and %s was kept. Run `varlatchd admin kek rotate status`", p.cfg.RootKEKFile, p.cfg.NextRootKEKFile())
	}
	return prim, nil
}

// checkPrimary re-reads root-kek and fails unless it holds the active
// version.
func (p *keyPromotion) checkPrimary() error {
	prim, err := p.dir.read(p.primary)
	if err != nil {
		return err
	}
	defer prim.clear()
	holds, err := p.holdsActive(p.primary, prim)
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
	if id, present, err := p.dir.id(p.primary); err != nil {
		return err
	} else if present && id == nxt.id {
		return fmt.Errorf("%s and %s are the same file (hard links to one inode): %s was kept. Run `varlatchd admin kek rotate status`", p.cfg.RootKEKFile, p.cfg.NextRootKEKFile(), p.cfg.NextRootKEKFile())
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
// with the deployment's (inside the single quotes) when they differ.
const (
	defaultHostKeysDir = "/srv/varlatch/keys"
	defaultHostDataDir = "/srv/varlatch/data"
	defaultHostConf    = "/srv/varlatch/varlatchd.conf"
	promoteImageRef    = "ghcr.io/varlatch/varlatchd@sha256:<deployed-digest>"
)

// promoteRun is what the printed promote command runs: abort's cleanup
// (bound to the root-kek-next abort read, by fingerprint), or finish's
// promotion (with the backup confirmation finish was given, if any).
type promoteRun struct {
	abort            bool
	nextFingerprint  string
	confirmNoOffhost bool
}

// args is the arguments after `admin kek promote`.
func (r promoteRun) args() string {
	var a string
	if r.abort {
		a += " --abort --next-fingerprint " + r.nextFingerprint
	}
	if r.confirmNoOffhost {
		a += " --confirm-no-offhost-backup"
	}
	return a
}

// bindMount is one --mount argument: the host path in single quotes (the
// shell expands nothing in them; docker reads the commas), the container
// path as one shell word.
func bindMount(host, target string, readonly bool) string {
	m := "--mount type=bind,source='" + host + "',target=" + shellWord(target)
	if readonly {
		m += ",readonly"
	}
	return m
}

// promoteCommandLines is the one-off container command that runs `admin
// kek promote` on the host: the keys directory mounted read-write for this
// step only, the data directory and the configuration read-only, no
// network. The container-side paths are this installation's (from its
// configuration); the only substitutions are the host paths, inside single
// quotes, and the image digest.
func promoteCommandLines(cfg *config.Config, configPath string, run promoteRun) []string {
	conf := configPath
	if abs, err := filepath.Abs(conf); err == nil {
		conf = abs
	}
	cmd := "  " + promoteImageRef + " admin kek promote" + run.args()
	if conf != config.DefaultPath {
		cmd += " --config " + shellWord(conf)
	}
	return []string{
		"docker run --rm --user 65532:65532 --network none --read-only \\",
		"  " + bindMount(defaultHostKeysDir, filepath.Dir(cfg.RootKEKFile), false) + " \\",
		"  " + bindMount(defaultHostDataDir, cfg.DataDir, true) + " \\",
		"  " + bindMount(defaultHostConf, conf, true) + " \\",
		cmd,
	}
}

// promoteCommandLine is promoteCommandLines as one line (for --json).
func promoteCommandLine(cfg *config.Config, configPath string, run promoteRun) string {
	var parts []string
	for _, l := range promoteCommandLines(cfg, configPath, run) {
		parts = append(parts, strings.TrimSpace(strings.TrimSuffix(l, "\\")))
	}
	return strings.Join(parts, " ")
}

// promoteImageHint says how to fill in the printed command.
const promoteImageHint = "The single-quoted paths are the host paths of the keys directory, the data directory and the configuration (the defaults are shown); put your deployment's inside the quotes (a host path that contains a single quote, a double quote, a comma or a newline is not supported: move or link it to a plain path first). Use the image your deployment runs, by digest: `docker inspect -f '{{index .RepoDigests 0}}' \"$(docker inspect -f '{{.Image}}' <container>)\"` prints it (if `docker inspect -f '{{.Config.Image}}' <container>` already shows an @sha256: reference, use that)."

// printPromoteCommand prints the command, indented, then how to fill it in.
func printPromoteCommand(w io.Writer, cfg *config.Config, configPath string, run promoteRun) {
	fmt.Fprintln(w)
	for _, l := range promoteCommandLines(cfg, configPath, run) {
		fmt.Fprintln(w, "  "+l)
	}
	fmt.Fprintln(w)
	fmt.Fprintln(w, promoteImageHint)
}

// runKekPromote is `varlatchd admin kek promote`: in the container image
// only, as a one-off container while varlatchd is stopped.
func runKekPromote(cfg *config.Config, args []string, stdout, stderr io.Writer) int {
	a, msg := kekPromoteArgs(args)
	if msg != "" {
		fmt.Fprintln(stderr, msg)
		return 64
	}
	fail := func(msg string) int {
		fmt.Fprintf(stderr, "varlatchd admin kek promote: %s\n", msg)
		return ExitFailure
	}
	if !keyenv.InImage() {
		// On a host, finish and abort change the key files themselves,
		// in order with the systemd drop-in and the restart.
		return fail("promote runs only in the container image (as the one-off container `rotate finish` and `rotate abort` print there); on a host, run `varlatchd admin kek rotate finish` (or `rotate abort`), which change the key files themselves; nothing was changed")
	}
	h := kekRotateHost()
	p, err := newKeyPromotion(cfg, h, promoteOptions{discardNext: a.discardNext, nextFingerprint: a.nextFingerprint, requireStopped: true})
	if err != nil {
		return fail(err.Error())
	}
	defer p.close()
	if !a.discardNext && p.nextHolds {
		// root-kek-next holds the active version: this finishes the
		// rotation, and replaces (or replaced) the retired key in
		// root-kek. The same backup check as `rotate finish`.
		if err := finishBackupGate(cfg, p.instID, p.active, a.confirmNoOffhost, nil, stderr); err != nil {
			return fail(err.Error())
		}
	}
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
	if a.asJSON {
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
		fmt.Fprintf(stdout, "%s already holds the active Root KEK version %d and %s is gone: already done, nothing to do.\n", cfg.RootKEKFile, p.active, cfg.NextRootKEKFile())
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
	p, err := newKeyPromotion(cfg, h, promoteOptions{discardNext: true})
	if err != nil {
		return err
	}
	defer p.close()
	if !p.primaryHolds {
		return errors.New(neitherHoldsActive(cfg, p.active))
	}
	return p.installPrimary()
}
