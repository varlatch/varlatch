// SPDX-License-Identifier: Apache-2.0

// Package upgrade is `varlatch upgrade`'s engine for a Go installation
// (ADR-0059 Decision 8; internal docs/design/go-step6.md, decision 6, slice
// 6.6b). It runs decision 6's steps, each recorded in the journal
// (go/lib/upgradejournal) before the next begins, and undoes what a failed
// step leaves, so an upgrade ends in a stated state: the previous release
// serving on its database as it was, or the new release serving after its
// health checks.
//
//	verified   the release's varlatch, varlatchd and release.json, verified
//	           against its signed SHA256SUMS (by the caller, with
//	           selfupdate.FetchAssets), are staged; the installed release's
//	           binaries are kept beside them; the SHA-256 of all four is in
//	           the journal, and nothing else is put in place or run
//	snapshot   `varlatchd admin backup run`: the pre-upgrade snapshot, an
//	           archive encrypted with the Backup Encryption Key, copied into
//	           root's own directory (Snapshots), its SHA-256 in the journal,
//	           and kept 30 days
//	stopping   recorded before the stop: from here until checked, varlatchd
//	           starts only as the journal allows (its Start)
//	stopped    varlatchd is stopped
//	prepared   a copy of the database gets the new release's schema
//	           (`varlatchd admin schema upgrade --database`, the new
//	           varlatchd), and is one file
//	kept       the original database's files have second names, a set that
//	           stays whole until the upgrade is over
//	installed  the new binaries replace the old ones: from here the varlatchd
//	           in place is one that reads the journal
//	swapped    the copy takes the database's place, by one rename
//	started    varlatchd is started
//	checked    the new varlatchd answers `admin status` as the new release,
//	           serving, its schema, Root KEK and installation ready; nothing
//	           else counts as healthy (unknown blocks like a failure). From
//	           here on the upgrade is only ever finished
//
// Before anything is written, the disks must hold the upgrade (a copy of
// the database, a snapshot, the binaries, a margin). A failure before the
// stop changes nothing; a failure after it, or failed checks, stops
// varlatchd, puts the original database back from its set, then the
// previous binaries, each recorded, and ends by starting the previous
// release and checking it: it never takes the service to be running. An
// interrupted upgrade (a kill, a power cut) is finished or undone by the
// next run (Recover) from the journal: after checked it is finished, before
// it undone, the undo going on from where it got. An undo that cannot
// complete is recorded as failed, with what is left and the snapshot to
// restore from.
//
// The database is never changed in place: the schema update writes the
// copy, and an undo puts back the files the original release last wrote.
// What is done in the data directory is done as its owner (datadir.go).
package upgrade

import (
	"bytes"
	"context"
	"crypto/rand"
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
	"strings"
	"time"

	"github.com/varlatch/varlatch/go/lib/backup"
	"github.com/varlatch/varlatch/go/lib/release"
	journal "github.com/varlatch/varlatch/go/lib/upgradejournal"
)

// keepSnapshots is how long an upgrade's directory (its snapshot) is kept.
const keepSnapshots = 30 * 24 * time.Hour

// Service is varlatchd's service on the host.
type Service interface {
	Stop(ctx context.Context) error
	Start(ctx context.Context) error
	// Config is the configuration file it starts varlatchd with: beside it
	// varlatchd looks for the journal.
	Config(ctx context.Context) (string, error)
}

// Systemd is the varlatchd unit, through systemctl.
type Systemd struct{ Unit string }

func (s Systemd) Stop(ctx context.Context) error  { return systemctl(ctx, "stop", s.Unit) }
func (s Systemd) Start(ctx context.Context) error { return systemctl(ctx, "start", s.Unit) }

// Config is the --config of the unit's ExecStart.
func (s Systemd) Config(ctx context.Context) (string, error) {
	out, err := exec.CommandContext(ctx, "systemctl", "show", "--property=ExecStart", "--value", s.Unit).Output()
	if err != nil {
		return "", fmt.Errorf("systemctl show %s: %v", s.Unit, err)
	}
	path, ok := configOf(string(out))
	if !ok {
		return "", fmt.Errorf("the unit %s does not say how varlatchd is started (systemctl show --property=ExecStart %s: %q)", s.Unit, s.Unit, strings.TrimSpace(string(out)))
	}
	return path, nil
}

// configOf is the configuration file in what systemctl shows of an
// ExecStart ("{ path=... ; argv[]=/usr/local/bin/varlatchd serve --config
// /etc/varlatch/varlatchd.conf ; ignore_errors=no ; ... }"): varlatchd's
// default when it names none.
func configOf(shown string) (string, bool) {
	_, rest, ok := strings.Cut(shown, "argv[]=")
	if !ok {
		return "", false
	}
	line, _, _ := strings.Cut(rest, " ; ")
	words := strings.Fields(line)
	for i, w := range words {
		if v, ok := strings.CutPrefix(w, "--config="); ok {
			return v, true
		}
		if w == "--config" && i+1 < len(words) {
			return words[i+1], true
		}
	}
	return defaultConfig, len(words) > 0
}

// defaultConfig is varlatchd's without --config.
const defaultConfig = "/etc/varlatch/varlatchd.conf"

func systemctl(ctx context.Context, verb, unit string) error {
	out, err := exec.CommandContext(ctx, "systemctl", verb, unit).CombinedOutput()
	if err != nil {
		return fmt.Errorf("systemctl %s %s: %v: %s", verb, unit, err, strings.TrimSpace(string(out)))
	}
	return nil
}

// Release is the release to install, verified.
type Release struct {
	Version             string
	Varlatch, Varlatchd []byte
	Manifest            release.Manifest
}

// Installed is the release the host runs.
type Installed struct {
	// Version is varlatchd's release, Schema its schema version, DataDir
	// its data directory. Database is the database's schema version: newer
	// than Schema once a rollback-safe release wrote it and this one is
	// back, Schema otherwise.
	Version          string
	Schema, Database int64
	DataDir          string
}

// DeclaredRollbackSafe is whether the release's manifest declares itself
// rollback-safe for the installed release: rollbackSafe, checked against
// exactly that release (its previous). A release checked against another
// one (an upgrade that skips releases) declares nothing about this one.
func DeclaredRollbackSafe(m release.Manifest, installed Installed) bool {
	return m.Declaration.DeclaredFor(installed.Version)
}

// RollbackSafe is whether going back to the installed release would keep
// the database: the release declares itself rollback-safe for it, and its
// manifest lets the installed schema version open the upgraded database.
func RollbackSafe(m release.Manifest, installed Installed) bool {
	return m.Declaration.SafeFor(installed.Version, installed.Schema)
}

// SchemaRefusal refuses a release whose schema is below the database's:
// its varlatchd could not be given the database. nil for any other.
func SchemaRefusal(inst Installed, version string, m release.Manifest) error {
	if m.SchemaVersion >= inst.Database {
		return nil
	}
	return &Error{Message: fmt.Sprintf("the database's schema is version %d (a release later than %s wrote it), and %s's is %d: upgrade to a release of schema %d or later; nothing was changed", inst.Database, inst.Version, version, m.SchemaVersion, inst.Database)}
}

// Error is an upgrade that did not happen, or did not end as asked:
// Journal says where it stands.
type Error struct {
	Message string
	Journal *journal.Journal
}

func (e *Error) Error() string { return e.Message }

// errKilled is a run stopped at a crash point (the tests' kill).
var errKilled = errors.New("upgrade: stopped at a crash point")

// Upgrader upgrades one host.
type Upgrader struct {
	// BinDir holds varlatch and varlatchd; ConfigPath is varlatchd.conf,
	// whose directory holds the journal.
	BinDir, ConfigPath string
	Service            Service
	// Log gets a line for each step; nil discards them. The CLI shows them
	// through its fail-safe.
	Log func(line string)
	// Now is the clock; nil is time.Now.
	Now func() time.Time
	// HealthTimeout bounds the wait for a started varlatchd's checks;
	// zero is a minute.
	HealthTimeout time.Duration
	// VerifyRemote takes the pre-upgrade snapshot with `admin backup run
	// --json --verify-remote`: refused without a backup destination, and
	// failed unless the delivered copy, downloaded back, checks out. An
	// upgrade the web app asked for sets it (ADR-0065 Decision 5); one
	// from a terminal keeps the archive without a destination.
	VerifyRemote bool
	// Supplied, with VerifyRemote, is a web upgrade on a hosted-only
	// installation (ADR-0040): the snapshot run names its request (`--request
	// <id>`), whose pasted read credential varlatchd holds and root never
	// sees, and before the stop root re-checks the verification record that
	// run wrote.
	Supplied *Supplied
	// OnStep, when set, is told each step a run records, once it is
	// recorded, before the run goes on: the host helper's progress for the
	// web app. It runs before the stop when told Snapshot.
	OnStep func(j *journal.Journal, s journal.Step)
	// ChildProgram is the program that runs the data directory's work as
	// its owner; "" is this one.
	ChildProgram string
	// Crash, ChildCrash, Fault and trace are the tests' seams: Crash stops
	// the run at a named point as a kill would (nothing undone), ChildCrash
	// names the one at which the owner's child is killed; Fault fails a
	// write to a path as a full disk would; trace is told each change of
	// the data directory made in this process.
	Crash      func(point string) bool
	ChildCrash string
	Fault      func(path string) error
	trace      func(fsEvent)
	boot       func() string
	// run stands in for running a varlatchd (the tests').
	run func(binary string, args ...string) ([]byte, error)
	// version stands in for a varlatch's --version (the tests').
	version func(path string) string
	// encrypted stands in for keysEncrypted (the tests').
	encrypted func() bool
	// free stands in for FreeSpace (the tests').
	free func(path string) (uint64, uint64, error)
	// poll is the time between two health checks; zero is half a second.
	poll time.Duration
	// held is the upgrade lock while a run holds it.
	held *os.File
}

// hold takes the upgrade lock for a run, once the directories it works in
// are only root's to change.
func (u *Upgrader) hold(ctx context.Context) (release func(), err error) {
	if err := u.Trusted(); err != nil {
		return nil, err
	}
	if err := u.theUnits(ctx); err != nil {
		return nil, err
	}
	if u.held, err = lock(u.configDir()); err != nil {
		return nil, err
	}
	return func() { u.held.Close(); u.held = nil }, nil
}

// theUnits checks that the configuration is the one the unit starts
// varlatchd with: the journal is beside it, and a varlatchd that reads none,
// or another, would serve a database an upgrade may go back on.
func (u *Upgrader) theUnits(ctx context.Context) error {
	theirs, err := u.Service.Config(ctx)
	if err != nil {
		return err
	}
	a, aerr := filepath.EvalSymlinks(u.ConfigPath)
	b, berr := filepath.EvalSymlinks(theirs)
	switch {
	case aerr != nil:
		return aerr
	case berr != nil:
		return fmt.Errorf("the configuration varlatchd's unit names: %w", berr)
	case a != b:
		return fmt.Errorf("--config %s is not the configuration varlatchd's unit starts it with, which is %s: an upgrade works only with that one", u.ConfigPath, theirs)
	}
	return nil
}

// able checks, before anything is changed, what the journal rests on: the
// kernel's boot id, which the start it allows names, and directories that
// can be made durable. What is there now may be lost later; then the run
// stops where it is.
func (u *Upgrader) able(ctx context.Context, dataDir string) error {
	if u.bootID() == "" {
		return errors.New("this host's boot id cannot be read (/proc/sys/kernel/random/boot_id): without it varlatchd cannot tell the upgrade's own start from a reboot's")
	}
	for _, dir := range []string{u.configDir(), u.BinDir, u.Releases()} {
		for !exists(dir) && dir != filepath.Dir(dir) {
			dir = filepath.Dir(dir)
		}
		if err := u.fsys("probe:").syncDir(dir); err != nil {
			return fmt.Errorf("%s cannot be made durable, so an upgrade interrupted there could lose what was written: %w", dir, err)
		}
	}
	if _, err := u.data(ctx, dataOp{Op: "probe", DataDir: dataDir}); err != nil {
		return fmt.Errorf("%s cannot be made durable, so an upgrade interrupted there could lose what was written: %w", dataDir, err)
	}
	return nil
}

// bind makes cmd hold the upgrade lock as long as it runs.
func (u *Upgrader) bind(cmd *exec.Cmd) {
	if u.held != nil {
		cmd.ExtraFiles = append(cmd.ExtraFiles, u.held)
	}
}

func (u *Upgrader) bootID() string {
	if u.boot != nil {
		return u.boot()
	}
	return bootID()
}

func (u *Upgrader) now() time.Time {
	if u.Now != nil {
		return u.Now()
	}
	return time.Now()
}

func (u *Upgrader) logf(format string, a ...any) {
	if u.Log != nil {
		u.Log(fmt.Sprintf(format, a...))
	}
}

func (u *Upgrader) configDir() string { return filepath.Dir(u.ConfigPath) }
func (u *Upgrader) varlatchd() string { return filepath.Join(u.BinDir, "varlatchd") }

// Releases is where each release's binaries are kept: beside BinDir, in
// lib/varlatch/releases (/usr/local/lib/varlatch/releases), root's.
func (u *Upgrader) Releases() string {
	return filepath.Join(filepath.Dir(u.BinDir), "lib", "varlatch", "releases")
}

// admin runs a varlatchd with args and the configuration, and returns
// what it printed on its standard output; a failure carries its message.
func (u *Upgrader) admin(ctx context.Context, binary string, args ...string) ([]byte, error) {
	if u.run != nil {
		return u.run(binary, args...)
	}
	cmd := exec.CommandContext(ctx, binary, append(args, "--config", u.ConfigPath)...)
	u.bind(cmd)
	// Both pipes read whole, at once: what varlatchd answers, and what it
	// says when it refuses, which a failure carries.
	answerPipe, err := cmd.StdoutPipe()
	if err != nil {
		return nil, err
	}
	saidPipe, err := cmd.StderrPipe()
	if err != nil {
		return nil, err
	}
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	saidCh := make(chan []byte, 1)
	go func() { b, _ := io.ReadAll(saidPipe); saidCh <- b }()
	answer, _ := io.ReadAll(answerPipe)
	said := <-saidCh
	if err := cmd.Wait(); err != nil {
		msg := strings.TrimSpace(string(said))
		if msg == "" {
			msg = err.Error()
		}
		return nil, errors.New(msg)
	}
	return answer, nil
}

// Inspect reads the installed release: varlatchd's version, and its
// schema and data directory (`admin schema status`). The database must be
// one it serves.
func (u *Upgrader) Inspect(ctx context.Context) (Installed, error) {
	if err := u.Trusted(); err != nil {
		return Installed{}, err
	}
	out, err := exec.CommandContext(ctx, u.varlatchd(), "--version").Output()
	if err != nil {
		return Installed{}, fmt.Errorf("%s --version: %v", u.varlatchd(), err)
	}
	version, ok := strings.CutPrefix(strings.TrimSpace(string(out)), "varlatchd ")
	if !ok || !release.ValidVersion(version) {
		return Installed{}, fmt.Errorf("%s is not a release's varlatchd (it says %q): upgrade replaces an installed release", u.varlatchd(), strings.TrimSpace(string(out)))
	}
	raw, err := u.admin(ctx, u.varlatchd(), "admin", "schema", "status", "--json")
	if err != nil {
		return Installed{}, fmt.Errorf("varlatchd admin schema status: %v", err)
	}
	var st struct {
		Binary struct {
			SchemaVersion int64 `json:"schemaVersion"`
		} `json:"binary"`
		Database *struct {
			SchemaVersion int64 `json:"schemaVersion"`
		} `json:"database"`
		Opens              bool   `json:"opens"`
		DataDir            string `json:"dataDir"`
		KeyRotationOpen    bool   `json:"keyRotationOpen"`
		KeyRotationStatus  string `json:"keyRotationStatus"`
		KeyRotationError   string `json:"keyRotationError"`
		KeyRotationSummary string `json:"keyRotationSummary"`
	}
	if err := json.Unmarshal(raw, &st); err != nil || st.DataDir == "" || st.Binary.SchemaVersion < 1 {
		return Installed{}, errors.New("varlatchd admin schema status gave no schema or data directory")
	}
	if st.Database == nil {
		return Installed{}, fmt.Errorf("there is no database in %s yet: set the installation up (varlatch setup) before an upgrade", st.DataDir)
	}
	if st.KeyRotationStatus == "unknown" || st.KeyRotationError != "" {
		detail := st.KeyRotationError
		if detail == "" {
			detail = "rotation state could not be read"
		}
		return Installed{}, fmt.Errorf("cannot verify Root KEK rotation state (%s); check `varlatchd admin kek rotate status` before upgrading", detail)
	}
	if st.KeyRotationOpen || st.KeyRotationStatus == "open" {
		summary := st.KeyRotationSummary
		if summary == "" {
			summary = "finish or abort the Root KEK rotation first"
		}
		return Installed{}, fmt.Errorf("a Root KEK rotation is open (%s); run `varlatchd admin kek rotate status` and finish or abort it before upgrading", summary)
	}
	if !st.Opens || st.Database.SchemaVersion < st.Binary.SchemaVersion {
		return Installed{}, fmt.Errorf("the database's schema (version %d) is not the installed varlatchd's (%d): check the installation (varlatch doctor) before an upgrade", st.Database.SchemaVersion, st.Binary.SchemaVersion)
	}
	return Installed{Version: version, Schema: st.Binary.SchemaVersion, Database: st.Database.SchemaVersion, DataDir: st.DataDir}, nil
}

// write records j, durably: an error that is release.ErrNotDurable left it
// in place, not known to survive a power cut, and nothing may be done that
// relies on it, nor on the one before; any other left the one before.
func (u *Upgrader) write(j *journal.Journal) error {
	path := filepath.Join(u.configDir(), journal.File)
	if err := u.fault(path); err != nil {
		return err
	}
	j.UpdatedAt = u.now().UTC().Format(time.RFC3339)
	b, err := j.Encode()
	if err != nil {
		return err
	}
	f := u.fsys("journal:")
	temp := filepath.Join(u.configDir(), "."+journal.File+".new")
	if err := f.remove(temp); err != nil {
		return err
	}
	if _, err := f.create(temp, 0o644, bytes.NewReader(b)); err != nil {
		return err
	}
	if err := os.Rename(temp, path); err != nil {
		_ = os.Remove(temp)
		return err
	}
	if err := f.did("rename", temp, path); err != nil {
		return err
	}
	if err := f.syncDir(u.configDir()); errors.Is(err, errKilled) {
		return err
	} else if err != nil {
		return fmt.Errorf("%w: %v", release.ErrNotDurable, err)
	}
	return nil
}

// reach records step s, the start allowed before it gone (but for Checked,
// which keeps it), then stops there if a test kills the run. On an error the
// step is the one before.
func (u *Upgrader) reach(j *journal.Journal, s journal.Step) error {
	was, start := j.Step, j.Start
	j.Step = s
	if s != journal.Checked && s != journal.Started {
		j.Start = nil
	}
	if err := u.write(j); err != nil {
		j.Step, j.Start = was, start
		return err
	}
	if u.OnStep != nil {
		u.OnStep(j, s)
	}
	return u.point(string(s))
}

// undone records how far an undo got.
func (u *Upgrader) undone(j *journal.Journal, s journal.UndoStep) error {
	was, start := j.Undo, j.Start
	j.Undo, j.Start = s, nil
	if err := u.write(j); err != nil {
		j.Undo, j.Start = was, start
		return err
	}
	return u.point("undo:" + string(s))
}

// notDurable says that a run stopped at a record it cannot rely on.
func (u *Upgrader) notDurable(j *journal.Journal, err error) error {
	return fmt.Errorf("the upgrade journal in %s could not be made durable (%v), so nothing more was done: whether the %s to %s is at step %q or the next is not known until it can be. varlatchd may be stopped. Put the disk right, then run sudo varlatch upgrade", u.configDir(), err, change(j), j.To, j.Step)
}

func (u *Upgrader) point(name string) error {
	if u.Crash != nil && u.Crash(name) {
		return errKilled
	}
	return nil
}

func (u *Upgrader) fault(path string) error {
	if u.Fault != nil {
		return u.Fault(path)
	}
	return nil
}

// Run upgrades the installed release to rel. Its error is an *Error unless
// a crash point stopped it.
func (u *Upgrader) Run(ctx context.Context, inst Installed, rel Release) (*journal.Journal, error) {
	unlock, err := u.hold(ctx)
	if err != nil {
		return nil, &Error{Message: err.Error() + "; nothing was changed"}
	}
	defer unlock()
	prev, err := journal.Read(u.configDir())
	if err != nil {
		return nil, &Error{Message: err.Error()}
	} else if prev.Pending() {
		return prev, &Error{Message: fmt.Sprintf("%s from %s to %s is not over (%s at step %q): run varlatch upgrade again to finish or undo it first", kindName(prev), prev.From, prev.To, prev.State, prev.Step), Journal: prev}
	}
	m := rel.Manifest
	if m.Version != rel.Version {
		return nil, &Error{Message: fmt.Sprintf("the release's manifest is for %s, not %s; nothing was changed", m.Version, rel.Version)}
	}
	if err := SchemaRefusal(inst, rel.Version, m); err != nil {
		return nil, err
	}
	if err := u.able(ctx, inst.DataDir); err != nil {
		return nil, &Error{Message: err.Error() + "; nothing was changed"}
	}
	if err := u.makeReleases(); err != nil {
		return nil, &Error{Message: err.Error() + "; nothing was changed"}
	}
	// <data>/upgrades is checked before anything reads or removes there.
	if _, err := u.data(ctx, dataOp{Op: "begin", DataDir: inst.DataDir}); err != nil {
		return nil, &Error{Message: err.Error() + "; nothing was changed"}
	}
	if err := u.enoughSpace(ctx, inst, rel); err != nil {
		return nil, &Error{Message: err.Error() + "; nothing was changed"}
	}
	u.prune(ctx, inst.DataDir, prev)
	id := make([]byte, 8)
	if _, err := rand.Read(id); err != nil {
		return nil, &Error{Message: err.Error()}
	}
	start := u.now().UTC().Format(time.RFC3339)
	j := &journal.Journal{
		ID: hex.EncodeToString(id), From: inst.Version, To: rel.Version, FromSchema: inst.Schema, ToSchema: m.SchemaVersion,
		RollbackSafe: RollbackSafe(m, inst), DeclaredRollbackSafe: DeclaredRollbackSafe(m, inst), State: journal.InProgress, StartedAt: start,
		BinDir: u.BinDir, Releases: u.Releases(), DataDir: inst.DataDir,
	}
	j.Work = filepath.Join(inst.DataDir, "upgrades", j.ID)
	// Nothing is recorded until the release is staged, and, from a release
	// whose varlatch could not read the record, its varlatch is in place: the
	// installed varlatch can always go on with what is recorded.
	if err := u.prepareHost(j, rel); err != nil {
		if errors.Is(err, errKilled) {
			return j, err
		}
		return nil, &Error{Message: err.Error() + "; nothing was changed"}
	}
	err = u.steps(ctx, j)
	switch {
	case err == nil:
		return j, nil
	case errors.Is(err, errKilled):
		return j, err
	case errors.Is(err, release.ErrNotDurable) && !j.Reached(journal.Checked):
		return j, &Error{Message: u.notDurable(j, err).Error(), Journal: j}
	case j.Reached(journal.Checked):
		// Its checks passed, and the journal says so: never undone.
		return j, &Error{Message: u.unfinished(j, err), Journal: j}
	}
	reason := err.Error()
	if uerr := u.undo(ctx, j, reason); uerr != nil {
		if errors.Is(uerr, errKilled) {
			return j, uerr
		}
		return j, &Error{Message: uerr.Error(), Journal: j}
	}
	return j, &Error{Message: fmt.Sprintf("the upgrade to %s did not complete (%s); it was undone: %s serves, on its database as it was", rel.Version, reason, inst.Version), Journal: j}
}

// unfinished says that a checked upgrade's end could not be recorded.
func (u *Upgrader) unfinished(j *journal.Journal, err error) string {
	return fmt.Sprintf("%s serves, after its health checks, but the upgrade's end could not be recorded: %v. Run sudo varlatch upgrade to finish it", j.To, err)
}

// prepareHost stages the release and makes the journal's first record
// (Verified). Its failure leaves no journal, and the host as it was.
func (u *Upgrader) prepareHost(j *journal.Journal, rel Release) error {
	back := func(err error) error {
		if errors.Is(err, errKilled) {
			return err
		}
		if older(j) && j.Binaries != nil {
			if berr := u.install(j, j.From, j.Binaries.From, "varlatch"); berr != nil {
				err = fmt.Errorf("%w (and %s's varlatch is not back in %s: %v)", err, j.From, u.BinDir, berr)
			}
		}
		_ = os.RemoveAll(filepath.Join(j.Releases, j.To))
		return err
	}
	if err := u.stage(j, rel); err != nil {
		return back(err)
	}
	if older(j) {
		if err := u.install(j, j.To, j.Binaries.To, "varlatch"); err != nil {
			return back(fmt.Errorf("putting %s's varlatch in place: %w", j.To, err))
		}
	}
	if err := u.reach(j, journal.Verified); errors.Is(err, errKilled) {
		return err
	} else if errors.Is(err, release.ErrNotDurable) {
		// In place for now: an upgrade that did nothing, which the next run
		// undoes.
		return fmt.Errorf("the upgrade journal in %s could not be made durable: %w", u.configDir(), err)
	} else if err != nil {
		return back(fmt.Errorf("cannot write the upgrade journal in %s: %w", u.configDir(), err))
	}
	return nil
}

// steps runs decision 6's steps from the first record on.
func (u *Upgrader) steps(ctx context.Context, j *journal.Journal) error {
	u.logf("Verified %s and staged it; %s's binaries are kept in %s.", j.To, j.From, filepath.Join(j.Releases, j.From))

	if err := u.snapshot(ctx, j); err != nil {
		return fmt.Errorf("the pre-upgrade snapshot: %w", err)
	}
	if err := u.reach(j, journal.Snapshot); err != nil {
		return err
	}
	u.logf("Took the pre-upgrade snapshot: %s (kept 30 days).", j.Snapshot)

	// Recorded before the stop: a run that ends between the stop and its
	// record (a kill, a power cut, a journal it cannot write) leaves a
	// journal that says the service may be down, and that it may not start.
	if err := u.reach(j, journal.Stopping); err != nil {
		return err
	}
	if err := u.Service.Stop(ctx); err != nil {
		return fmt.Errorf("stopping varlatchd: %w", err)
	}
	if err := u.point("stop:done"); err != nil {
		return err
	}
	if err := u.reach(j, journal.Stopped); err != nil {
		return err
	}
	u.logf("Stopped varlatchd %s.", j.From)

	if err := u.prepare(ctx, j); err != nil {
		return fmt.Errorf("the schema update on a copy of the database: %w", err)
	}
	if err := u.reach(j, journal.Prepared); err != nil {
		return err
	}
	u.logf("Updated a copy of the database to schema version %d with %s.", j.ToSchema, j.To)

	if _, err := u.data(ctx, dataOp{Op: "keep-original", DataDir: j.DataDir, ID: j.ID}); err != nil {
		return fmt.Errorf("keeping the original database: %w", err)
	}
	if err := u.reach(j, journal.Kept); err != nil {
		return err
	}
	// The binaries before the database: whatever is started from here on is
	// a varlatchd that reads the journal.
	if err := u.install(j, j.To, j.Binaries.To, binaryNames...); err != nil {
		return fmt.Errorf("putting %s's binaries in place: %w", j.To, err)
	}
	if err := u.reach(j, journal.Installed); err != nil {
		return err
	}
	if _, err := u.data(ctx, dataOp{Op: "swap", DataDir: j.DataDir, ID: j.ID}); err != nil {
		return fmt.Errorf("putting the updated database in place: %w", err)
	}
	if err := u.reach(j, journal.Swapped); err != nil {
		return err
	}

	if err := u.start(ctx, j, j.To); err != nil {
		return err
	}
	if err := u.reach(j, journal.Started); err != nil {
		return err
	}
	if err := u.check(ctx, j.To, j.ToSchema, j.Installation); err != nil {
		return fmt.Errorf("the health checks of %s: %w", j.To, err)
	}
	if err := u.reach(j, journal.Checked); err != nil {
		return err
	}
	return u.promote(ctx, j)
}

// start records that version may start, now, and starts varlatchd.
func (u *Upgrader) start(ctx context.Context, j *journal.Journal, version string) error {
	if j.Format != journal.FormatOne {
		j.Start = &journal.Start{Version: version, BootID: u.bootID(), At: u.now().UTC().Format(time.RFC3339)}
		if err := u.write(j); err != nil {
			return err
		}
	}
	if err := u.point("start:" + version); err != nil {
		return err
	}
	if err := u.Service.Start(ctx); err != nil {
		return fmt.Errorf("starting varlatchd %s: %w", version, err)
	}
	return nil
}

// Trusted checks that only root may change what an upgrade runs and works
// in: the installed binaries, their directory, the journal's, and, as far as
// it is there, the releases'. Before anything of theirs is run as root, and
// before anything is made there.
func (u *Upgrader) Trusted() error {
	for _, path := range []string{u.configDir(), u.BinDir, u.varlatchd(), filepath.Join(u.BinDir, "varlatch"), u.Releases()} {
		for !exists(path) && path != filepath.Dir(path) {
			path = filepath.Dir(path)
		}
		if err := rootOwned(path); err != nil {
			return err
		}
	}
	return nil
}

// makeReleases makes the releases' directory, one level at a time, each in
// one that is trusted.
func (u *Upgrader) makeReleases() error {
	var missing []string
	for p := u.Releases(); !exists(p); p = filepath.Dir(p) {
		missing = append(missing, p)
	}
	slices.Reverse(missing)
	for _, p := range missing {
		if err := rootOwned(filepath.Dir(p)); err != nil {
			return err
		}
		if err := u.rootFS().mkdir(p, 0o755); err != nil && !errors.Is(err, fs.ErrExist) {
			return err
		}
		if err := u.rootFS().syncDir(filepath.Dir(p)); err != nil {
			return err
		}
	}
	return rootOwned(u.Releases())
}

// The order they are put in place in: varlatch first, so that whatever
// varlatchd holds because of the journal, the varlatch installed reads it.
var binaryNames = []string{"varlatch", "varlatchd"}

func sumOf(b journal.BinarySums, name string) string {
	if name == "varlatch" {
		return b.Varlatch
	}
	return b.Varlatchd
}

// stage writes the new release's binaries into Releases/<to>, and keeps
// the installed ones in Releases/<from>, replacing what is there under
// those names that is not them; and records the SHA-256 of each: the new
// ones' as downloaded and verified, the installed ones' as installed.
func (u *Upgrader) stage(j *journal.Journal, rel Release) error {
	sums := &journal.Binaries{}
	for _, v := range []struct {
		version string
		sums    *journal.BinarySums
		open    func(name string) (io.ReadCloser, error)
	}{
		{j.To, &sums.To, func(name string) (io.ReadCloser, error) {
			if name == "varlatch" {
				return io.NopCloser(bytes.NewReader(rel.Varlatch)), nil
			}
			return io.NopCloser(bytes.NewReader(rel.Varlatchd)), nil
		}},
		{j.From, &sums.From, func(name string) (io.ReadCloser, error) { return os.Open(filepath.Join(u.BinDir, name)) }},
	} {
		dir := filepath.Join(j.Releases, v.version)
		if err := u.rootFS().mkdir(dir, 0o755); err != nil && !errors.Is(err, fs.ErrExist) {
			return fmt.Errorf("staging: %w", err)
		}
		if err := rootOwned(dir); err != nil {
			return fmt.Errorf("staging: %w", err)
		}
		for _, name := range binaryNames {
			if v.version == j.From && name == "varlatch" && u.keptVarlatch(j) {
				sum, err := fileSum(filepath.Join(dir, name))
				if err != nil {
					return fmt.Errorf("staging %s's %s: %w", v.version, name, err)
				}
				v.sums.Varlatch = sum
				continue
			}
			r, err := v.open(name)
			if err != nil {
				return fmt.Errorf("staging %s's %s: %w", v.version, name, err)
			}
			sum, err := u.putBinary(filepath.Join(dir, name), r, "")
			r.Close()
			if err != nil {
				return fmt.Errorf("staging %s's %s: %w", v.version, name, err)
			}
			if name == "varlatch" {
				v.sums.Varlatch = sum
			} else {
				v.sums.Varlatchd = sum
			}
		}
		if err := u.rootFS().syncDir(dir); err != nil {
			return fmt.Errorf("staging: %w", err)
		}
	}
	if err := u.rootFS().syncDir(j.Releases); err != nil {
		return fmt.Errorf("staging: %w", err)
	}
	j.Binaries = sums
	return nil
}

// keptVarlatch is whether the previous release's varlatch is kept, and is not
// the one installed: an attempt before was cut short once it had put another
// in its place. The kept one is then what there is to go back to.
func (u *Upgrader) keptVarlatch(j *journal.Journal) bool {
	want := "varlatch " + j.From
	kept := filepath.Join(j.Releases, j.From, "varlatch")
	return u.versionOf(filepath.Join(u.BinDir, "varlatch")) != want && rootOwned(kept) == nil && u.versionOf(kept) == want
}

// versionOf is what a varlatch says its version is, "" when it says nothing.
func (u *Upgrader) versionOf(path string) string {
	if u.version != nil {
		return u.version(path)
	}
	out, err := exec.Command(path, "--version").Output()
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(out))
}

// rootFS is the file system for root's own directories.
func (u *Upgrader) rootFS() fsys { return u.fsys("root:") }

// putBinary puts r's content at path, whole, through a temporary name, when
// its SHA-256 is want ("" for any), and returns it.
func (u *Upgrader) putBinary(path string, r io.Reader, want string) (string, error) {
	if err := u.fault(path); err != nil {
		return "", err
	}
	temp := filepath.Join(filepath.Dir(path), "."+filepath.Base(path)+".new")
	f := u.rootFS()
	if err := f.remove(temp); err != nil {
		return "", err
	}
	sum, err := f.create(temp, 0o755, r)
	if err != nil {
		return "", err
	}
	if want != "" && sum != want {
		_ = os.Remove(temp)
		return "", fmt.Errorf("it is not the one the upgrade recorded (SHA-256 %s, not %s)", sum, want)
	}
	if err := f.rename(temp, path); err != nil {
		_ = os.Remove(temp)
		return "", err
	}
	return sum, nil
}

// Snapshots is where each upgrade's pre-upgrade archive is kept, in a
// directory of its id: beside the releases, root's, so that nothing but
// root changes what a rollback restores.
func (u *Upgrader) Snapshots() string { return filepath.Join(filepath.Dir(u.Releases()), "snapshots") }

// snapshot takes the pre-upgrade archive with the installed varlatchd and
// keeps root's copy of it.
func (u *Upgrader) snapshot(ctx context.Context, j *journal.Journal) error {
	if _, err := u.data(ctx, dataOp{Op: "begin", DataDir: j.DataDir, ID: j.ID}); err != nil {
		return err
	}
	args := []string{"admin", "backup", "run", "--json"}
	if u.VerifyRemote {
		args = append(args, "--verify-remote")
		if u.Supplied != nil {
			args = append(args, "--request", u.Supplied.RequestID)
		}
	}
	// The run's start, by root's clock: the record must be of this run.
	started := u.now()
	out, err := u.admin(ctx, u.varlatchd(), args...)
	if err != nil {
		return err
	}
	var res struct {
		Path      string `json:"path"`
		ArchiveID string `json:"archiveId"`
		CreatedAt string `json:"createdAt"`
		Capture   struct {
			DumpBytes int64 `json:"dumpBytes"`
		} `json:"capture"`
	}
	if err := json.Unmarshal(out, &res); err != nil || res.Path == "" {
		return errors.New("varlatchd admin backup run named no archive")
	}
	dir := filepath.Join(u.Snapshots(), j.ID)
	f := u.rootFS()
	for _, d := range []string{u.Snapshots(), dir} {
		if err := f.mkdir(d, 0o700); err != nil && !errors.Is(err, fs.ErrExist) {
			return err
		}
		if err := rootOwned(d); err != nil {
			return err
		}
	}
	// The archive is the service user's: opened as a file of that user's,
	// and nothing it can make of it changes the copy.
	in, err := openRegular(res.Path)
	if err != nil {
		return err
	}
	defer in.Close()
	kept := filepath.Join(dir, "snapshot.vltbak")
	if err := f.remove(kept); err != nil {
		return err
	}
	sum, err := f.create(kept, 0o600, in)
	if err != nil {
		return err
	}
	for _, d := range []string{dir, u.Snapshots(), filepath.Dir(u.Snapshots())} {
		if err := f.syncDir(d); err != nil {
			return err
		}
	}
	j.Snapshot, j.SnapshotSHA256, j.SnapshotAt, j.SnapshotArchive, j.SnapshotBytes = kept, sum, res.CreatedAt, res.ArchiveID, res.Capture.DumpBytes
	if u.VerifyRemote && u.Supplied != nil {
		// The gate, re-checked by root: the record of this request, this
		// archive, its confirmed version, the bytes root kept, this run.
		if err := u.Supplied.Check(j.DataDir, res.ArchiveID, sum, started, u.now()); err != nil {
			return err
		}
	}
	if order, ok := release.CompareVersions(j.From, journal.FormatSince); !ok || order < 0 {
		return nil // it cannot say more, and no rollback returns to it
	}
	// What is in it, from the kept copy, opened with the host's keys.
	c, err := u.checkSnapshot(ctx, u.varlatchd(), kept)
	if err != nil {
		return fmt.Errorf("it does not restore: %w", err)
	}
	if c.ArchiveID != j.SnapshotArchive {
		return fmt.Errorf("%s is the archive %s, not %s", kept, c.ArchiveID, j.SnapshotArchive)
	}
	j.SnapshotHistory, j.Installation = c.History, c.Installation
	return nil
}

// checked is what `admin backup restore --check` says of an archive.
type checked struct {
	ArchiveID    string `json:"archiveId"`
	Installation string `json:"installation"`
	History      int64  `json:"history"`
	Sessions     int64  `json:"sessions"`
}

// checkSnapshot checks that varlatchd restores the archive, with the host's
// keys, and says what is in it.
func (u *Upgrader) checkSnapshot(ctx context.Context, varlatchd, archive string) (c checked, err error) {
	out, err := u.admin(ctx, varlatchd, "admin", "backup", "restore", "--check", "--json", "--in", archive)
	if err == nil {
		err = json.Unmarshal(out, &c)
	}
	return c, err
}

// prune removes earlier upgrades' directories and snapshots after 30 days,
// but the last one's.
func (u *Upgrader) prune(ctx context.Context, dataDir string, last *journal.Journal) {
	keep := []string{}
	for j := last; j != nil; j = j.Upgraded {
		keep = append(keep, j.ID)
	}
	before := u.now().Add(-keepSnapshots)
	if _, err := u.data(ctx, dataOp{Op: "prune", DataDir: dataDir, Keep: keep, Before: before}); err != nil {
		u.logf("Could not remove what earlier upgrades left: %v", err)
	}
	entries, _ := os.ReadDir(u.Snapshots())
	for _, e := range entries {
		if info, err := e.Info(); err == nil && info.ModTime().Before(before) && !slices.Contains(keep, e.Name()) {
			if err := os.RemoveAll(filepath.Join(u.Snapshots(), e.Name())); err != nil {
				u.logf("Could not remove an earlier upgrade's snapshot: %v", err)
			}
		}
	}
}

// prepare copies the stopped varlatchd's database files into the upgrade's
// directory and runs the new varlatchd's schema update on the copy.
func (u *Upgrader) prepare(ctx context.Context, j *journal.Journal) error {
	if _, err := u.data(ctx, dataOp{Op: "copy-database", DataDir: j.DataDir, ID: j.ID}); err != nil {
		return err
	}
	newd, err := u.kept(j, j.To, "varlatchd")
	if err != nil {
		return err
	}
	out, err := u.admin(ctx, newd, "admin", "schema", "upgrade", "--json", "--database", filepath.Join(j.Work, copyDir, databaseFile))
	if err != nil {
		return err
	}
	var up struct {
		To int64 `json:"to"`
	}
	if err := json.Unmarshal(out, &up); err != nil {
		return errors.New("the new varlatchd's schema update gave no version")
	}
	if up.To != j.ToSchema {
		return fmt.Errorf("the copy's schema is version %d, not the manifest's %d", up.To, j.ToSchema)
	}
	_, err = u.data(ctx, dataOp{Op: "settle", DataDir: j.DataDir, ID: j.ID})
	return err
}

// kept is a kept release's binary, once it is the one the journal records
// and nobody but root can change it.
func (u *Upgrader) kept(j *journal.Journal, version, name string) (string, error) {
	path := filepath.Join(j.Releases, version, name)
	if err := rootOwned(path); err != nil {
		return "", err
	}
	if j.Binaries == nil {
		return path, nil // format 1 records none
	}
	want := j.Binaries.To
	if version == j.From {
		want = j.Binaries.From
	}
	sum, err := fileSum(path)
	if err != nil {
		return "", err
	}
	if sum != sumOf(want, name) {
		return "", fmt.Errorf("%s is not the one the upgrade recorded (SHA-256 %s, not %s): it is not run", path, sum, sumOf(want, name))
	}
	return path, nil
}

// install puts version's kept binaries of these names, of these SHA-256s, in
// BinDir.
func (u *Upgrader) install(j *journal.Journal, version string, sums journal.BinarySums, names ...string) error {
	for _, name := range names {
		if _, err := u.kept(j, version, name); err != nil {
			return err
		}
	}
	for _, name := range names {
		r, err := os.Open(filepath.Join(j.Releases, version, name))
		if err != nil {
			return err
		}
		_, err = u.putBinary(filepath.Join(u.BinDir, name), r, sumOf(sums, name))
		r.Close()
		if err != nil {
			return fmt.Errorf("%s: %w", name, err)
		}
		if err := u.point("install:" + version + ":" + name); err != nil {
			return err
		}
	}
	return u.rootFS().syncDir(u.BinDir)
}

// check waits for the running varlatchd to answer `admin status` as
// version, serving its database: schema, Root KEK and installation ready, and
// the installation the one named ("" for any; a release before FormatSince
// names none).
func (u *Upgrader) check(ctx context.Context, version string, schema int64, installation string) error {
	timeout := u.HealthTimeout
	if timeout == 0 {
		timeout = time.Minute
	}
	wait := u.poll
	if wait == 0 {
		wait = 500 * time.Millisecond
	}
	deadline := time.Now().Add(timeout)
	last := "it did not answer"
	for {
		out, err := u.admin(ctx, u.varlatchd(), "admin", "status", "--json")
		if err == nil {
			var st struct {
				Version       string `json:"version"`
				SchemaVersion int64  `json:"schemaVersion"`
				Serving       bool   `json:"serving"`
				Ready         struct {
					Schema       bool `json:"schema"`
					RootKEK      bool `json:"rootKek"`
					Installation bool `json:"installation"`
				} `json:"ready"`
				Installation string `json:"installation"`
			}
			order, _ := release.CompareVersions(version, journal.FormatSince)
			switch {
			case json.Unmarshal(out, &st) != nil:
				last = "its status is not one varlatchd gives"
			case st.Version != version:
				last = fmt.Sprintf("it runs %s, not %s", st.Version, version)
			case st.SchemaVersion != schema:
				last = fmt.Sprintf("its schema is version %d, not %d", st.SchemaVersion, schema)
			case !st.Serving:
				last = "it does not serve yet"
			case !st.Ready.Schema || !st.Ready.RootKEK || !st.Ready.Installation:
				last = fmt.Sprintf("it is not ready (schema %v, Root KEK %v, installation %v)", st.Ready.Schema, st.Ready.RootKEK, st.Ready.Installation)
			case installation != "" && order >= 0 && st.Installation != installation:
				last = fmt.Sprintf("it serves the installation %q, not %s: the configuration may name another data directory than the one the change was begun in", st.Installation, installation)
			default:
				return nil
			}
		} else {
			last = err.Error()
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("after %s: %s", timeout, last)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(wait):
		}
	}
}

// promote ends a checked upgrade: recorded first, durably, then the copy's
// and the original's leftovers go; the snapshot and the kept binaries stay.
func (u *Upgrader) promote(ctx context.Context, j *journal.Journal) error {
	reason, start := j.Reason, j.Start
	j.State, j.Reason, j.Start = journal.Done, "", nil
	if err := u.write(j); err != nil {
		j.State, j.Reason, j.Start = journal.InProgress, reason, start
		return err
	}
	if err := u.point("done"); err != nil {
		return err
	}
	if err := u.tidy(ctx, j); err != nil {
		return err
	}
	u.opened(ctx)
	u.logf("varlatchd %s serves, after its health checks.", j.To)
	return nil
}

// opened waits, a little, until the varlatchd that was held has read that
// the upgrade is over: what comes after an upgrade finds it serving.
func (u *Upgrader) opened(ctx context.Context) {
	for deadline := time.Now().Add(10 * time.Second); time.Now().Before(deadline); time.Sleep(50 * time.Millisecond) {
		var st struct {
			UpgradeHold string `json:"upgradeHold"`
		}
		out, err := u.admin(ctx, u.varlatchd(), "admin", "status", "--json")
		if err != nil || json.Unmarshal(out, &st) != nil || st.UpgradeHold == "" {
			return
		}
	}
	u.logf("varlatchd has not opened yet: varlatch doctor says why.")
}

// tidy removes what an ended upgrade left in the data directory; what it
// cannot remove, the next run, or the next upgrade's prune, does. Its error
// is a test's kill.
func (u *Upgrader) tidy(ctx context.Context, j *journal.Journal) error {
	_, err := u.data(ctx, dataOp{Op: "clean", DataDir: j.DataDir, ID: j.ID, Rollback: j.Kind == journal.Rollback && j.State == journal.Done})
	if errors.Is(err, errKilled) {
		return err
	}
	if err != nil {
		u.logf("Could not remove what the upgrade left in %s: %v", j.Work, err)
	}
	return nil
}

// tidyAfter tidies up after what is over and was stopped before it had: the
// last change, and its rollback that was undone.
func (u *Upgrader) tidyAfter(ctx context.Context, j *journal.Journal) error {
	if j == nil {
		return nil
	}
	if leftBehind(j) {
		if err := u.tidy(ctx, j); err != nil {
			return err
		}
	}
	if r := j.LastRollback; r != nil {
		back := &journal.Journal{ID: r.ID, Kind: journal.Rollback, State: journal.Undone, DataDir: j.DataDir, Work: filepath.Join(j.DataDir, "upgrades", r.ID)}
		if exists(back.Work) {
			return u.tidy(ctx, back)
		}
	}
	return nil
}

// leftBehind is whether an ended upgrade or rollback left what tidy removes.
func leftBehind(j *journal.Journal) bool {
	for _, name := range workDirs {
		if exists(filepath.Join(j.Work, name)) && !(j.Kind == journal.Rollback && j.State == journal.Done && name == originalDir) {
			return true
		}
	}
	return false
}

// undo brings the host back to the previous release on its database as it
// was, from wherever j stands, and from wherever an undo before got (Undo):
// varlatchd stopped, the original database back from its set, then the
// previous binaries, each recorded before the next; then the previous
// release started and checked, and the undo recorded. It records failed,
// with what is left, when one of them fails. It never takes the service to
// be running. It has no deadline but its checks': the one the upgrade ran
// under may be what stopped it.
func (u *Upgrader) undo(ctx context.Context, j *journal.Journal, why string) error {
	ctx = context.WithoutCancel(ctx)
	j.Reason = why
	if u.mayHaveServed(j) {
		return u.forward(ctx, j, why)
	}
	if j.Reached(journal.Stopping) {
		if err := u.restore(ctx, j); errors.Is(err, errKilled) {
			return err
		} else if errors.Is(err, errHeld) {
			// The journal stays as it is: nothing was done.
			return fmt.Errorf("%w. Nothing was changed. To keep the restored database:\n  %s", err, strings.Join(u.keepRestored(j), "\n  "))
		} else if errors.Is(err, release.ErrNotDurable) {
			return u.notDurable(j, err)
		} else if err != nil {
			return u.failed(j, why, err)
		}
	} else {
		// The service was never stopped: the staged release goes, the
		// snapshot stays with the upgrade.
		_ = os.RemoveAll(filepath.Join(j.Releases, j.To))
	}
	if err := u.start(ctx, j, j.From); errors.Is(err, errKilled) {
		return err
	} else if errors.Is(err, release.ErrNotDurable) {
		return u.notDurable(j, err)
	} else if err != nil {
		return u.failed(j, why, err)
	}
	if err := u.check(ctx, j.From, j.FromSchema, j.Installation); err != nil {
		return u.failed(j, why, fmt.Errorf("the health checks of %s: %w", j.From, err))
	}
	if err := u.point("undo:checked"); err != nil {
		return err
	}
	start := j.Start
	j.State, j.Start = journal.Undone, nil
	record := j
	if j.Kind == journal.Rollback {
		// The upgrade is the last one again, and can be rolled back.
		record = j.Upgraded
		record.LastRollback = &journal.RollbackEnd{ID: j.ID, At: u.now().UTC().Format(time.RFC3339), Reason: why}
	}
	err := u.write(record)
	if err == nil && older(j) {
		err = u.leave(j)
	}
	if errors.Is(err, errKilled) {
		return err
	}
	if err != nil {
		j.State, j.Start = journal.InProgress, start
		return fmt.Errorf("the %s to %s was undone (%s serves, after its checks), but the journal could not record it: %v", change(j), j.To, j.From, err)
	}
	if err := u.point("undone"); err != nil {
		return err
	}
	if err := u.tidy(ctx, j); err != nil {
		return err
	}
	u.opened(ctx)
	if j.Reached(journal.Stopping) {
		u.logf("Undone: %s serves again, on its database as it was, after its health checks.", j.From)
	} else {
		u.logf("Undone: nothing was changed; %s serves, after its health checks.", j.From)
	}
	return nil
}

// older is whether the release an upgrade came from reads no journal of this
// format: its varlatch would refuse it, so it is put back only once the
// journal is away (leave), and until then the new one, which can go on.
func older(j *journal.Journal) bool {
	order, ok := release.CompareVersions(j.From, journal.FormatSince)
	return j.Format != journal.FormatOne && ok && order < 0
}

// leave moves an undone upgrade's journal aside, then puts the older
// release's varlatch back.
func (u *Upgrader) leave(j *journal.Journal) error {
	if err := u.fsys("journal:").rename(filepath.Join(u.configDir(), journal.File), u.aside(j)); err != nil {
		return err
	}
	if err := u.rootFS().syncDir(u.configDir()); err != nil {
		return err
	}
	if err := u.install(j, j.From, j.Binaries.From, "varlatch"); err != nil {
		if errors.Is(err, errKilled) {
			return err
		}
		u.logf("%s's varlatch is not back in %s (%v): install it, or go on with %s's.", j.From, u.BinDir, err, j.To)
	}
	return nil
}

// aside is where an upgrade's journal goes when it may not stay.
func (u *Upgrader) aside(j *journal.Journal) string {
	return filepath.Join(u.configDir(), "upgrade-"+j.ID+".json")
}

// restore stops varlatchd and puts the original database and the previous
// binaries back, as far as they were replaced and are not back yet.
func (u *Upgrader) restore(ctx context.Context, j *journal.Journal) error {
	if j.Start != nil {
		// Whatever start was allowed is not any more.
		j.Start = nil
		if err := u.write(j); err != nil {
			return err
		}
	}
	if err := u.Service.Stop(ctx); err != nil {
		return fmt.Errorf("stopping varlatchd: %w", err)
	}
	if err := u.point("undo:stopped"); err != nil {
		return err
	}
	if j.Format == journal.FormatOne {
		return u.restoreFormatOne(ctx, j)
	}
	// Until the new binaries are in place nothing was swapped: the database
	// is the previous release's, and what it may have written since (one
	// that does not read the journal, started by a reboot) stays.
	if j.Undo == journal.UndoNone && j.Reached(journal.Installed) && !keepsDatabase(j) {
		if _, err := u.data(ctx, dataOp{Op: "put-back", DataDir: j.DataDir, ID: j.ID, Rollback: j.Kind == journal.Rollback, Archive: j.SnapshotArchive}); err != nil {
			return fmt.Errorf("the original database: %w", err)
		}
		if err := u.undone(j, journal.FilesBack); err != nil {
			return err
		}
	}
	if j.Undo != journal.BinariesBack && j.Reached(journal.Kept) {
		names := binaryNames
		if older(j) {
			names = []string{"varlatchd"}
		}
		if err := u.install(j, j.From, j.Binaries.From, names...); err != nil {
			if errors.Is(err, errKilled) {
				return err
			}
			return fmt.Errorf("%s's binaries: %w", j.From, err)
		}
		if err := u.undone(j, journal.BinariesBack); err != nil {
			return err
		}
	}
	return nil
}

// keepsDatabase is whether j never replaces the database: a rollback of the
// binaries only.
func keepsDatabase(j *journal.Journal) bool { return j.Kind == journal.Rollback && j.RollbackSafe }

// change names what the journal records: an upgrade or a rollback.
func change(j *journal.Journal) string {
	if j.Kind == journal.Rollback {
		return "rollback"
	}
	return "upgrade"
}

// restoreFormatOne undoes an upgrade an earlier release's varlatch (0.50.0
// before rc.4) left pending: its database files moved aside one by one, no
// set of them, and no SHA-256 of its binaries.
func (u *Upgrader) restoreFormatOne(ctx context.Context, j *journal.Journal) error {
	if _, err := u.data(ctx, dataOp{Op: "put-back-1", DataDir: j.DataDir, ID: j.ID}); err != nil {
		return fmt.Errorf("the original database: %w", err)
	}
	if err := u.point("undo:" + string(journal.FilesBack)); err != nil {
		return err
	}
	if !j.Reached(journal.Prepared) {
		return nil
	}
	return u.installFormatOne(j, j.From)
}

// installFormatOne puts a release's kept binaries in place, whose SHA-256 a
// format 1 journal does not record.
func (u *Upgrader) installFormatOne(j *journal.Journal, version string) error {
	for _, name := range binaryNames {
		path, err := u.kept(j, version, name)
		if err != nil {
			return fmt.Errorf("%s's binaries: %w", version, err)
		}
		r, err := os.Open(path)
		if err != nil {
			return err
		}
		_, err = u.putBinary(filepath.Join(u.BinDir, name), r, "")
		r.Close()
		if err != nil {
			return fmt.Errorf("%s's %s: %w", version, name, err)
		}
	}
	return u.rootFS().syncDir(u.BinDir)
}

// mayHaveServed is whether an earlier release's upgrade may have had its new
// release serve: its database is in the original's place. That engine started
// it, as any start of the host's would, with nothing holding it, so what it
// took is not to be discarded.
func (u *Upgrader) mayHaveServed(j *journal.Journal) bool {
	return j.Format == journal.FormatOne && dataOp{DataDir: j.DataDir, ID: j.ID}.another()
}

// forward finishes an earlier release's interrupted upgrade, when the new
// release passes its health checks; otherwise it stops there, with both
// databases kept, and says how to go either way. Run again, it tries again.
func (u *Upgrader) forward(ctx context.Context, j *journal.Journal, why string) error {
	stop := func(err error) error {
		if errors.Is(err, errKilled) {
			return err
		}
		if errors.Is(err, release.ErrNotDurable) {
			return u.notDurable(j, err)
		}
		_ = u.Service.Stop(ctx)
		j.State, j.Start = journal.Failed, nil
		j.Reason = fmt.Sprintf("%s; %s could not be brought to serve on the database in place, which may hold what was written since: %v. Both databases are kept: that one in %s, %s's in %s. To go on, put right what it says and run sudo varlatch upgrade. To go back to %s instead, losing what was written since:\n  %s",
			why, j.To, err, j.DataDir, j.From, filepath.Join(j.Work, originalDir), j.From, strings.Join(u.backByHand(j), "\n  "))
		if werr := u.write(j); werr != nil {
			return fmt.Errorf("%s; and the journal could not record it: %v", j.Reason, werr)
		}
		return errors.New(j.Reason)
	}
	if err := u.Service.Stop(ctx); err != nil {
		return stop(fmt.Errorf("stopping varlatchd: %w", err))
	}
	if err := u.point("forward:stopped"); err != nil {
		return err
	}
	if err := u.upgradedCopy(ctx, j); errors.Is(err, errKilled) {
		return err
	} else if err != nil {
		return stop(err)
	}
	if err := u.installFormatOne(j, j.To); err != nil {
		return stop(err)
	}
	// From here on the new varlatchd may start (held, when it reads this).
	if !j.Reached(journal.Started) {
		if err := u.reach(j, journal.Started); err != nil {
			return stop(err)
		}
	}
	if err := u.Service.Start(ctx); err != nil {
		return stop(fmt.Errorf("starting varlatchd %s: %w", j.To, err))
	}
	if err := u.point("forward:started"); err != nil {
		return err
	}
	if err := u.check(ctx, j.To, j.ToSchema, j.Installation); err != nil {
		return stop(fmt.Errorf("the health checks of %s: %w", j.To, err))
	}
	if err := u.reach(j, journal.Checked); err != nil {
		return stop(err)
	}
	return u.promote(ctx, j)
}

// identity is whose the database in a directory is, and how far its history
// goes, as `admin schema identity` says.
type identity struct {
	Installation string `json:"installation"`
	History      int64  `json:"history"`
	// Release last changed the database's schema.
	Release            string `json:"release"`
	RootKEKVersion     int64  `json:"rootKekVersion"`
	KeyRotationOpen    bool   `json:"keyRotationOpen"`
	KeyRotationStatus  string `json:"keyRotationStatus"`
	KeyRotationError   string `json:"keyRotationError"`
	KeyRotationSummary string `json:"keyRotationSummary"`
	// LimitedOIDCBindings are its live limited OIDC bindings, nil from a
	// varlatchd that does not count them (limitedBindings).
	LimitedOIDCBindings *int64 `json:"limitedOidcBindings"`
}

func (u *Upgrader) identity(ctx context.Context, varlatchd, dir string) (id identity, err error) {
	out, err := u.admin(ctx, varlatchd, "admin", "schema", "identity", "--json", "--database", filepath.Join(dir, databaseFile))
	if err == nil {
		err = json.Unmarshal(out, &id)
	}
	return id, err
}

// upgradedCopy checks that the database in place is the original's upgraded
// copy: the same installation's, with at least its history. A release before
// rc.4 that finds no database makes a new one, and a reboot in the middle of
// its swap has it do so.
func (u *Upgrader) upgradedCopy(ctx context.Context, j *journal.Journal) error {
	if order, ok := release.CompareVersions(j.To, journal.FormatSince); !ok || order < 0 {
		return fmt.Errorf("%s's varlatchd cannot say whether the database in place is the original's upgraded copy", j.To)
	}
	varlatchd, err := u.kept(j, j.To, "varlatchd")
	if err != nil {
		return err
	}
	original, err := u.identity(ctx, varlatchd, filepath.Join(j.Work, originalDir))
	if err != nil {
		return fmt.Errorf("the original database: %w", err)
	}
	inPlace, err := u.identity(ctx, varlatchd, j.DataDir)
	if err != nil {
		return fmt.Errorf("the database in place: %w", err)
	}
	if original.Installation == "" || inPlace.Installation != original.Installation || inPlace.History < original.History {
		return fmt.Errorf("the database in place is not the original's upgraded copy (installation %q with %d events; the original is %q with %d)", inPlace.Installation, inPlace.History, original.Installation, original.History)
	}
	return nil
}

// damaged says what to do about a journal that cannot be read: nothing runs
// on from it, so each way out is by hand, and whole. What the journal said is
// not known: a database kept beside the one in place may be the original of an
// upgrade that was under way, or what a rollback that is over replaced.
func (u *Upgrader) damaged(ctx context.Context, err error) string {
	path := filepath.Join(u.configDir(), journal.File)
	said := fmt.Sprintf("%v. If a newer varlatch wrote it, run that one's upgrade. Otherwise %s is damaged: varlatchd does not start beside it, and what an upgrade had done is put right by hand", err, path)
	aside := fmt.Sprintf("sudo mv %s %s", shellWord(path), shellWord(freeName(path+".damaged")))
	var st struct {
		DataDir  string `json:"dataDir"`
		Opens    bool   `json:"opens"`
		Database *struct {
			UpdatedByRelease string `json:"updatedByRelease"`
		} `json:"database"`
	}
	if out, err := u.admin(ctx, u.varlatchd(), "admin", "schema", "status", "--json"); err != nil || json.Unmarshal(out, &st) != nil || st.DataDir == "" {
		return said + ": say what the data directory is (data_dir in " + u.ConfigPath + "), whether it holds " + databaseFile + ", and whether " + filepath.Join("<data_dir>", "upgrades", "*", originalDir) + " holds a database: that is the original of an upgrade that was under way, or what an earlier rollback replaced. Keep both, and start no varlatchd until you know which is which"
	}
	live, releases, kept := filepath.Join(st.DataDir, databaseFile), u.keptReleases(), keptSets(st.DataDir)
	// What was kept of the database in place: nothing but its log.
	lacksLog := exists(live) && !exists(live+walSuffix) && slices.ContainsFunc(kept, func(k keptSet) bool { return !k.database })
	goOn := func() string {
		inPlace := "the database in place"
		if st.Database != nil && st.Database.UpdatedByRelease != "" {
			inPlace += " (its schema last changed by " + st.Database.UpdatedByRelease + ")"
		}
		if st.Opens {
			return "To go on with " + inPlace + ":\n  " + strings.Join([]string{"sudo systemctl stop varlatchd", aside, "sudo systemctl start varlatchd"}, "\n  ")
		}
		from := releases.of(u.releaseOf(ctx, releases.says, st.DataDir), false)
		return fmt.Sprintf("To go on with %s, which the installed varlatchd does not open as it is, and its release%s:\n  %s", inPlace, unknown(from), strings.Join(u.goBack(from, u.Releases(), "", aside), "\n  "))
	}
	if len(kept) == 0 {
		if !exists(live) {
			return fmt.Sprintf("%s. There is no database in %s, and none is kept in %s: a varlatchd that starts would make an empty one. Start none; restore a backup, or the pre-upgrade snapshot kept in %s, with %s admin backup restore",
				said, st.DataDir, filepath.Join(st.DataDir, "upgrades"), u.Snapshots(), u.varlatchd())
		}
		return fmt.Sprintf("%s. No other database is kept in %s, so the one in place is the only one. %s", said, filepath.Join(st.DataDir, "upgrades"), goOn())
	}
	if len(releases.others) > 0 {
		said += fmt.Sprintf(" (the releases kept in %s: %s)", u.Releases(), strings.Join(releases.all(), ", "))
	}
	said += ". Beside the database's place is what was kept of another: the original of an upgrade that was under way, or what an earlier rollback replaced, which is kept 30 days and may be an earlier one's copy. Replace nothing until you know which is which"
	if releases.says != "" {
		said += ". Whose each is, how far its history goes, and the release that last changed its schema:"
		for _, db := range append([]string{live}, kept.databases()...) {
			if exists(db) {
				said += fmt.Sprintf("\n  sudo %s admin schema identity --database %s --config %s", shellWord(releases.says), shellWord(db), shellWord(u.ConfigPath))
			}
		}
		said += "\n"
	} else {
		said += ". "
	}
	switch {
	case lacksLog:
		said += "The database in place may lack its log: start no varlatchd before that is put back"
	case exists(live):
		said += goOn()
	default:
		said += fmt.Sprintf("There is no database in %s: a varlatchd that starts there would make an empty one, so start none before one is back", st.DataDir)
	}
	for _, k := range kept {
		what, losing, of := "To go back to the database kept in %s (%s; it may be an earlier one's copy), and its release", ", losing what was written to the one in place, which is moved beside it", k.dir
		// Where no database says its release: with none in place, or one the
		// installed release does not open, an earlier release's swap was cut
		// before the binaries, and what it kept is the installed release's.
		installed := !(exists(live) && st.Opens)
		switch {
		case k.database && sameFile(filepath.Join(k.dir, databaseFile), live):
			said += fmt.Sprintf("\nThe database kept in %s (%s) is the one in place, under a second name", k.dir, k.date)
			continue
		case !k.database && !lacksLog:
			said += fmt.Sprintf("\nIn %s (%s) is a log without its database: keep it", k.dir, k.date)
			continue
		case !k.database:
			// An undo of an earlier release, cut short.
			what, losing, of, installed = "In %s (%s) is a log without its database: most likely of the one in place, which an undo that was cut short had put back, and which lacks what was written last. To put the log back, with the release it is of", "", st.DataDir, false
		case !exists(live):
			losing = ""
		}
		from := releases.of(u.releaseOf(ctx, releases.says, of), installed)
		said += fmt.Sprintf("\n"+what+"%s%s:\n  %s", k.dir, k.date, losing, unknown(from), strings.Join(u.goBack(from, u.Releases(), u.placeByHand(st.DataDir, k.work), aside), "\n  "))
	}
	return said
}

// unknown says what a release that is not known stands for.
func unknown(release string) string {
	if release != anyRelease {
		return ""
	}
	return " (" + anyRelease + " is the one that database is of)"
}

// keptSet is what an upgrade or a rollback keeps of a database that was
// replaced, in an upgrade's directory.
type keptSet struct {
	work, dir, date string
	database        bool // the database itself, not its log alone
}

type keptDatabases []keptSet

func (k keptDatabases) databases() (paths []string) {
	for _, s := range k {
		if s.database {
			paths = append(paths, filepath.Join(s.dir, databaseFile))
		}
	}
	return paths
}

// keptSets are the sets in a data directory, the newest first.
func keptSets(dataDir string) (kept keptDatabases) {
	dirs, _ := filepath.Glob(filepath.Join(dataDir, "upgrades", "*", originalDir))
	times := map[string]time.Time{}
	for _, dir := range dirs {
		info, err := os.Lstat(dir)
		database := exists(filepath.Join(dir, databaseFile))
		if err != nil || !info.IsDir() || !database && !exists(filepath.Join(dir, databaseFile+walSuffix)) {
			continue
		}
		times[dir] = info.ModTime()
		kept = append(kept, keptSet{work: filepath.Dir(dir), dir: dir, date: "kept " + info.ModTime().UTC().Format("2006-01-02 15:04 UTC"), database: database})
	}
	slices.SortStableFunc(kept, func(a, b keptSet) int { return times[b.dir].Compare(times[a.dir]) })
	return kept
}

// anyRelease is printed where which release is not known.
const anyRelease = "<release>"

// keptReleases are the releases whose binaries are kept.
type keptReleases struct {
	installed string   // "" when the installed varlatchd is none of them
	others    []string // the rest
	says      string   // a varlatchd that says whose a database is, "" for none
}

func (u *Upgrader) keptReleases() (k keptReleases) {
	says := func(version string) bool {
		order, ok := release.CompareVersions(version, journal.FormatSince)
		return ok && order >= 0
	}
	now, _ := fileSum(u.varlatchd())
	entries, _ := os.ReadDir(u.Releases())
	for _, e := range entries {
		sum, err := fileSum(filepath.Join(u.Releases(), e.Name(), "varlatchd"))
		switch {
		case err != nil:
		case sum == now:
			k.installed = e.Name()
		default:
			k.others = append(k.others, e.Name())
		}
	}
	if k.installed == "" || says(k.installed) {
		k.says = u.varlatchd()
		return k
	}
	for _, name := range k.others {
		if says(name) {
			k.says = filepath.Join(u.Releases(), name, "varlatchd")
		}
	}
	return k
}

func (k keptReleases) all() []string {
	if k.installed == "" {
		return k.others
	}
	return append([]string{k.installed}, k.others...)
}

// of is the kept release a database is of: the one its schema says, or else
// the installed one, or the only other one.
func (k keptReleases) of(said string, installed bool) string {
	switch {
	case said != "" && slices.Contains(k.all(), said):
		return said
	case installed && k.installed != "":
		return k.installed
	case !installed && len(k.others) == 1:
		return k.others[0]
	}
	return anyRelease
}

// releaseOf is the release that last changed the schema of the database in a
// directory, "" when that cannot be said.
func (u *Upgrader) releaseOf(ctx context.Context, varlatchd, dir string) string {
	if varlatchd == "" {
		return ""
	}
	id, err := u.identity(ctx, varlatchd, dir)
	if err != nil {
		return ""
	}
	return id.Release
}

// freeName is path, or path with the first number that is not taken.
func freeName(path string) string {
	name := path
	for n := 2; exists(name); n++ {
		name = fmt.Sprintf("%s-%d", path, n)
	}
	return name
}

// backByHand are the commands that go back to an earlier release's upgrade's
// previous release, with the original database.
func (u *Upgrader) backByHand(j *journal.Journal) []string {
	return u.goBack(j.From, j.Releases, u.placeByHand(j.DataDir, j.Work), fmt.Sprintf("sudo mv %s %s", shellWord(filepath.Join(u.configDir(), journal.File)), shellWord(u.aside(j))))
}

// goBack are the commands that go back to a kept release: data puts its
// database in place, and is "" where it is.
func (u *Upgrader) goBack(from, releases, data, aside string) []string {
	binary := func(name string) string {
		path := filepath.Join(releases, from, name)
		if from == anyRelease {
			return path
		}
		return shellWord(path)
	}
	lines := []string{
		"sudo systemctl disable --now varlatchd",
		fmt.Sprintf("sudo install -m 755 %s %s %s", binary("varlatch"), binary("varlatchd"), shellWord(u.BinDir)),
	}
	if data != "" {
		lines = append(lines, data)
	}
	return append(lines, aside, "sudo systemctl enable --now varlatchd")
}

// placeByHand is the command that puts what is kept in work in the database's
// place, its log with it, and what stands there into a directory of its own.
// Nothing is overwritten, and what is kept stays. With no database in place (an
// earlier release moves it aside file by file), a log there is the kept
// database's own, unless that has one.
func (u *Upgrader) placeByHand(dataDir, work string) string {
	const script = `cd "$1"; mkdir "$3"; chown --reference=. "$3"; ` +
		`if [ -e "$2/varlatch.db" ]; then ` +
		`if [ -e varlatch.db ] || [ -e "$2/varlatch.db-wal" ]; then for f in varlatch.db varlatch.db-wal; do if [ -e $f ]; then mv $f "$3/"; fi; done; fi; ` +
		`if [ -e varlatch.db-shm ]; then mv varlatch.db-shm "$3/"; fi; ` +
		`[ ! -e varlatch.db ]; cp -pP "$2/varlatch.db" .; fi; ` +
		`if [ -e "$2/varlatch.db-wal" ]; then [ ! -e varlatch.db-wal ]; cp -pP "$2/varlatch.db-wal" .; fi`
	return fmt.Sprintf("sudo sh -ec '%s' sh %s %s %s", script, shellWord(dataDir), shellWord(filepath.Join(work, originalDir)), shellWord(freeName(filepath.Join(work, "replaced"))))
}

// keepRestored are the commands that keep a database restored since an
// upgrade began, which is then over.
func (u *Upgrader) keepRestored(j *journal.Journal) []string {
	return []string{
		fmt.Sprintf("sudo mv %s %s", shellWord(filepath.Join(u.configDir(), journal.File)), shellWord(u.aside(j))),
		"sudo systemctl start varlatchd",
		"sudo varlatch admin restore resume",
	}
}

// restoreByHand are the commands that go back to the previous release by
// restoring the pre-upgrade snapshot with it, and, from the step they were
// taken to, those that go back on them. The unit is disabled first: an earlier
// release reads no journal, and would serve what stands in the middle.
func (u *Upgrader) restoreByHand(j *journal.Journal) (steps, back []string) {
	kept := filepath.Join(j.Releases, j.From)
	keep := filepath.Join(filepath.Dir(j.Releases), "by-hand-"+j.ID)
	path, aside := filepath.Join(u.configDir(), journal.File), u.aside(j)
	uid, gid, _, err := ownerToBe(j.DataDir)
	owner := fmt.Sprintf("%d:%d", uid, gid)
	if err != nil {
		owner = "<its owner>"
	}
	database := shellWord(filepath.Join(j.DataDir, databaseFile))
	install := func(dir string) string {
		return fmt.Sprintf("sudo install -m 755 %s %s %s", shellWord(filepath.Join(dir, "varlatch")), shellWord(filepath.Join(dir, "varlatchd")), shellWord(u.BinDir))
	}
	steps = []string{
		fmt.Sprintf("sudo %s admin backup restore --check --opens --in %s --config %s", shellWord(u.varlatchd()), shellWord(j.Snapshot), shellWord(u.ConfigPath)),
		"sudo systemctl disable --now varlatchd",
		fmt.Sprintf("sudo sh -c \"mkdir -m 700 %s && cp -p %s %s %s* %s/\"", shellWord(keep), shellWord(filepath.Join(u.BinDir, "varlatch")), shellWord(u.varlatchd()), database, shellWord(keep)),
		fmt.Sprintf("sudo mv %s %s", shellWord(path), shellWord(aside)),
		install(kept),
		fmt.Sprintf("sudo %s admin backup restore --in %s --config %s", shellWord(u.varlatchd()), shellWord(j.Snapshot), shellWord(u.ConfigPath)),
		// An earlier release's restore runs as root and leaves root's files.
		fmt.Sprintf("sudo chown -R --no-dereference --from=0 %s %s", owner, shellWord(j.DataDir)),
		"sudo systemctl enable --now varlatchd",
	}
	back = []string{
		"sudo systemctl disable --now varlatchd",
		fmt.Sprintf("sudo sh -c \"rm -f %s* %s %s && cp -p %s* %s/\"", database, shellWord(filepath.Join(j.DataDir, backup.GateFile)), shellWord(filepath.Join(j.DataDir, backup.HoldFile)), shellWord(filepath.Join(keep, databaseFile)), shellWord(j.DataDir)),
		install(keep),
		fmt.Sprintf("sudo mv %s %s", shellWord(aside), shellWord(path)),
		"sudo systemctl enable --now varlatchd",
	}
	return steps, back
}

// byHandText is the commands of restoreByHand, each on a line of its own,
// and what they lose.
func (u *Upgrader) byHandText(j *journal.Journal) string {
	steps, back := u.restoreByHand(j)
	cutoff := "taken right after the upgrade began, " + j.StartedAt
	if j.SnapshotAt != "" {
		cutoff = "taken " + j.SnapshotAt
	}
	keep := filepath.Join(filepath.Dir(j.Releases), "by-hand-"+j.ID)
	return fmt.Sprintf("losing every change made since the pre-upgrade snapshot (%s), also those made before the upgrade stopped the server (the third command keeps the binaries and the database it replaces in %s):\n  %s\nTo go back on it, from the first line that names the last command taken, down:\n  8: %s\n  6, 7: %s\n  5: %s\n  4: %s\n  2, 3: %s\nBack, remove what was kept before the commands are taken again: sudo rm -r %s",
		cutoff, keep, strings.Join(steps, "\n  "), back[0], back[1], back[2], back[3], back[4], shellWord(keep))
}

// shellWord is s as one word of a shell's.
func shellWord(s string) string {
	if strings.IndexFunc(s, func(r rune) bool {
		return !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || strings.ContainsRune("/._-+:@%", r))
	}) < 0 && s != "" {
		return s
	}
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

// failed records an undo that did not complete, with what is left.
func (u *Upgrader) failed(j *journal.Journal, why string, left error) error {
	j.State, j.Start = journal.Failed, nil
	j.Reason = fmt.Sprintf("%s; the undo did not complete: %v. varlatchd does not start until it does: put right what it says, then run sudo varlatch upgrade. The pre-upgrade snapshot is %s", why, left, j.Snapshot)
	if errors.Is(left, errNoOriginal) {
		j.Reason = fmt.Sprintf("%s; the undo did not complete: %v. Put the original database's files back into %s, then run sudo varlatch upgrade; or restore the pre-upgrade snapshot, %s",
			why, left, filepath.Join(j.Work, originalDir), u.byHandText(j))
	}
	if errors.Is(left, errNoOriginal) && j.Kind == journal.Rollback {
		// The snapshot is the release's that the undo leaves.
		j.Reason = fmt.Sprintf("%s; the undo did not complete: %v. Put the replaced database's files back into %s, then run sudo varlatch upgrade", why, left, filepath.Join(j.Work, originalDir))
	}
	if err := u.write(j); err != nil {
		return fmt.Errorf("the %s to %s failed, its undo did not complete (%s), and the journal could not record it: %v", change(j), j.To, j.Reason, err)
	}
	return fmt.Errorf("the %s to %s failed and its undo did not complete: %s", change(j), j.To, j.Reason)
}

// Recover finishes or undoes an upgrade the journal says is not over: one
// interrupted after its checks is finished, any other undone (a failed
// undo is tried again). It returns the journal, nil when nothing was
// pending.
func (u *Upgrader) Recover(ctx context.Context) (*journal.Journal, error) {
	unlock, err := u.hold(ctx)
	if err != nil {
		return nil, &Error{Message: err.Error()}
	}
	defer unlock()
	j, err := journal.Read(u.configDir())
	if err != nil {
		return nil, &Error{Message: u.damaged(ctx, err)}
	}
	if !j.Pending() {
		// One that is over, and was stopped before it had tidied up. Nothing
		// goes before its record is durable for certain.
		away := j != nil && j.State == journal.Undone && older(j)
		if away || j != nil && leftBehind(j) {
			if err := u.write(j); errors.Is(err, errKilled) {
				return j, err
			} else if err != nil {
				return j, &Error{Message: u.notDurable(j, err).Error(), Journal: j}
			}
		}
		if away {
			if err := u.leave(j); errors.Is(err, errKilled) {
				return j, err
			} else if err != nil {
				return j, &Error{Message: err.Error(), Journal: j}
			}
		}
		if err := u.tidyAfter(ctx, j); err != nil {
			return j, err
		}
		return nil, nil
	}
	// What is read may not survive a power cut, if the run that wrote it
	// could not make it durable: first it does.
	if err := u.write(j); errors.Is(err, errKilled) {
		return j, err
	} else if err != nil {
		return j, &Error{Message: u.notDurable(j, err).Error(), Journal: j}
	}
	if j.State == journal.InProgress && j.Reached(journal.Checked) {
		if err := u.promote(ctx, j); errors.Is(err, errKilled) {
			return j, err
		} else if err != nil {
			return j, &Error{Message: u.unfinished(j, err), Journal: j}
		}
		// It may not run: a reboot's start may have been refused.
		if err := u.Service.Start(ctx); err != nil {
			return j, &Error{Message: fmt.Sprintf("the upgrade to %s is finished, but varlatchd does not start: %v", j.To, err), Journal: j}
		}
		if err := u.check(ctx, j.To, j.ToSchema, j.Installation); err != nil {
			return j, &Error{Message: fmt.Sprintf("the upgrade to %s is finished, but it does not serve: %v", j.To, err), Journal: j}
		}
		return j, nil
	}
	why := j.Reason
	if j.State == journal.InProgress && why == "" {
		why = fmt.Sprintf("interrupted after step %q", j.Step)
		if j.Step == journal.None {
			why = "interrupted before its first step"
		}
	}
	j.State = journal.InProgress
	if err := u.undo(ctx, j, why); err != nil {
		if errors.Is(err, errKilled) {
			return j, err
		}
		return j, &Error{Message: err.Error(), Journal: j}
	}
	return j, nil
}

// Pending is the upgrade left pending, nil when there is none: what
// Recover would finish or undo.
func (u *Upgrader) Pending() (*journal.Journal, error) {
	j, err := journal.Read(u.configDir())
	if err != nil || !j.Pending() {
		return nil, err
	}
	return j, nil
}

// spaceMargin is kept free beyond what an upgrade writes.
const spaceMargin = 64 << 20

// FreeSpace is the space free to root on path's filesystem and that
// filesystem's identity; a variable so the tests can run a full disk.
var FreeSpace = freeSpace

// enoughSpace refuses an upgrade the disks cannot hold, before anything is
// written: on the data directory's filesystem, a copy of the database (and
// its log) and a snapshot of about its size; on the binaries' filesystem,
// the new binaries staged and written beside their places, the installed
// ones kept, and root's copy of the snapshot; each with spaceMargin to spare.
func (u *Upgrader) enoughSpace(ctx context.Context, inst Installed, rel Release) error {
	size, err := u.data(ctx, dataOp{Op: "size", DataDir: inst.DataDir})
	if err != nil {
		return err
	}
	var installed int64
	for _, name := range []string{"varlatch", "varlatchd"} {
		if info, err := os.Stat(filepath.Join(u.BinDir, name)); err == nil {
			installed += info.Size()
		}
	}
	return u.spaceFor("the upgrade", []need{
		{inst.DataDir, 2 * size.Bytes, "a copy of the database and a snapshot"},
		{u.BinDir, 2*int64(len(rel.Varlatch)+len(rel.Varlatchd)) + installed + size.Bytes, "the new binaries, the kept ones and the kept snapshot"},
	})
}

// need is what is written on a path's filesystem.
type need struct {
	path  string
	bytes int64
	what  string
}

// spaceFor refuses needs the filesystems cannot hold, each with spaceMargin
// to spare.
func (u *Upgrader) spaceFor(change string, all []need) error {
	// What each filesystem must hold: one sum when both are on one.
	type fsNeed struct {
		path        string
		bytes, free int64
		what        []string
	}
	var needs []*fsNeed
	byFS := map[uint64]*fsNeed{}
	for _, n := range all {
		space := FreeSpace
		if u.free != nil {
			space = u.free
		}
		free, fsid, err := space(n.path)
		if err != nil {
			// Unknown: the writes themselves still fail cleanly.
			continue
		}
		if byFS[fsid] == nil {
			byFS[fsid] = &fsNeed{path: n.path, free: int64(free)}
			needs = append(needs, byFS[fsid])
		}
		byFS[fsid].bytes += n.bytes
		byFS[fsid].what = append(byFS[fsid].what, n.what)
	}
	for _, n := range needs {
		if want := n.bytes + spaceMargin; n.free < want {
			return fmt.Errorf("not enough space on the filesystem of %s: %s needs %d MiB free there (%s, and %d MiB to spare), it has %d MiB",
				n.path, change, want>>20, strings.Join(n.what, ", "), spaceMargin>>20, n.free>>20)
		}
	}
	return nil
}
