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
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/varlatch/varlatch/go/lib/backup"
	"github.com/varlatch/varlatch/go/lib/backup/hosted"
	"github.com/varlatch/varlatch/go/lib/buildinfo"
	"github.com/varlatch/varlatch/go/lib/clouddir"
	"github.com/varlatch/varlatch/go/lib/preread"
	"github.com/varlatch/varlatch/go/server/backups"
	"github.com/varlatch/varlatch/go/server/config"
)

// Pairing a hosted backup destination on this host (ADR-0040). pair and
// unpair run as root and stay root: they write root's files beside
// varlatchd.conf (the destinations file, the credential file, the pending and
// detach records) and varlatchd.conf itself. Whatever touches the data
// directory goes through the running varlatchd's control socket, or, with
// none running, a child process as the data directory's owner (runHostedDB),
// as kek rotate's database steps do:
//
//	varlatchd admin backup pair [--endpoint <origin>] [--name <name>] [--archive-store <origin>,<region>,<bucket>]
//	varlatchd admin backup unpair [--name <name>]
//
// and, internal, through the socket:
//
//	varlatchd admin backup _hosted activate [--reload]
//	varlatchd admin backup _hosted detach --identity <key> [--reload]
//
// Writers other than root and this user are refused for the destinations
// file, varlatchd.conf, the Delivery Credential file and their directories.
// A trusted writer is not fenced off: do not let configuration management
// replace those files or directories while pair or unpair runs. Each such
// replacement is checked for where it is cheap (the directory still the one
// checked, the file still the one read just before it is replaced), which
// narrows the window but does not close it. A replacement noticed after the
// Pairing Code was redeemed leaves the Delivery Credential file and pair's
// pending record in place: pair again resumes from them.

const (
	pairUsage   = "Usage: varlatchd admin backup pair [--endpoint <https origin>] [--name <name>] [--archive-store <origin>,<region>,<bucket>] (the Pairing Code on standard input)"
	unpairUsage = "Usage: varlatchd admin backup unpair [--name <name>]"
	// defaultHostedName is pair's --name.
	defaultHostedName = "hosted"
	// defaultDestinationsFile is where pair puts a destinations file when
	// varlatchd.conf names none: beside varlatchd.conf.
	defaultDestinationsFile = "backup-destinations.json"
	// hostedOpTimeout bounds an internal _hosted operation: it waits for a
	// run in progress to end.
	hostedOpTimeout = time.Hour
)

// hostedControl makes the client of an endpoint (tests replace it).
var hostedControl = func(endpoint string) (*hosted.Control, error) {
	return hosted.NewControl(endpoint, hosted.Options{})
}

// adminStdin is pair's standard input (tests replace it).
var adminStdin = func() io.Reader { return os.Stdin }

// pairOptions are pair's and unpair's options.
type pairOptions struct {
	endpoint     string
	name         string
	archiveStore *backup.ArchiveStore
	// installing is told the redemption whose credential is about to be
	// installed; an error stops there (nil for none).
	installing func(redemption string) error
}

func pairArgs(rest []string, unpair bool) (pairOptions, string) {
	o := pairOptions{endpoint: backup.DefaultHostedEndpoint, name: defaultHostedName}
	usage := pairUsage
	if unpair {
		usage = unpairUsage
	}
	seen := map[string]bool{}
	for i := 0; i < len(rest); i++ {
		flag := rest[i]
		if i+1 >= len(rest) || seen[flag] {
			return o, usage
		}
		seen[flag] = true
		v := rest[i+1]
		i++
		switch {
		case flag == "--name":
			if !backup.HostedNamePattern.MatchString(v) {
				return o, usage + " (a name is 1 to 32 of a-z, 0-9 and -)"
			}
			o.name = v
		case flag == "--endpoint" && !unpair:
			origin, err := backup.HTTPSOrigin(v)
			if err != nil {
				return o, usage + " (--endpoint is " + err.Error() + ")"
			}
			o.endpoint = origin
		case flag == "--archive-store" && !unpair:
			a, err := parseArchiveStore(v)
			if err != nil {
				return o, usage + " (--archive-store: " + err.Error() + ")"
			}
			o.archiveStore = a
		default:
			return o, usage
		}
	}
	return o, ""
}

// parseArchiveStore reads <origin>,<region>,<bucket>.
func parseArchiveStore(v string) (*backup.ArchiveStore, error) {
	parts := strings.Split(v, ",")
	if len(parts) != 3 || parts[1] == "" || parts[2] == "" {
		return nil, errors.New("give <https origin>,<region>,<bucket>")
	}
	origin, err := backup.HTTPSOrigin(parts[0])
	if err != nil {
		return nil, err
	}
	return &backup.ArchiveStore{Endpoint: origin, Region: parts[1], Bucket: parts[2]}, nil
}

// hostedArgs checks `backup _hosted ...`.
func hostedArgs(rest []string) (op string, identity string, reload bool, ok bool) {
	if len(rest) < 1 {
		return "", "", false, false
	}
	op = rest[0]
	args := rest[1:]
	if n := len(args); n > 0 && args[n-1] == "--reload" {
		reload, args = true, args[:n-1]
	}
	switch {
	case op == "activate" && len(args) == 0:
		return op, "", reload, true
	case op == "detach" && len(args) == 2 && args[0] == "--identity" && len(args[1]) == 16:
		return op, args[1], reload, true
	}
	return "", "", false, false
}

// destinationsPath is the destinations file pair writes: the configured
// one, else backup-destinations.json beside varlatchd.conf.
func destinationsPath(cfg *config.Config, configPath string) string {
	if cfg.BackupDestinationsFile != "" {
		return cfg.BackupDestinationsFile
	}
	return filepath.Join(clouddir.Dir(filepath.Dir(configPath)), defaultDestinationsFile)
}

// hostedHost is pair's and unpair's host (hosted.PairHost, UnpairHost).
type hostedHost struct {
	cfg        *config.Config
	configPath string
	// conf is the file the settings are changed in: configPath, or
	// cloud.conf in a managed container (lib/clouddir).
	conf   string
	file   string
	gid    int
	stderr io.Writer
	// installing is pairOptions.installing.
	installing func(redemption string) error
}

func newHostedHost(cfg *config.Config, configPath string, stderr io.Writer) *hostedHost {
	path := destinationsPath(cfg, configPath)
	if clouddir.Managed() {
		// The configured file may be the operator's, on a read-only mount.
		path = filepath.Join(clouddir.Dir(""), defaultDestinationsFile)
	}
	file, err := filepath.Abs(path)
	if err != nil {
		file = path
	}
	h := &hostedHost{cfg: cfg, configPath: configPath, conf: clouddir.ConfPath(configPath), file: file, gid: -1, stderr: stderr}
	// The service's group is the data directory's.
	if st, err := os.Stat(cfg.DataDir); err == nil {
		if g, ok := backup.FileGID(st); ok {
			h.gid = g
		}
	}
	return h
}

func (h *hostedHost) DestinationsFile() string { return h.file }

// read is the destinations file, an empty one when there is none.
func (h *hostedHost) read() (*backup.Destinations, error) {
	f, err := h.readFile(h.file)
	if err != nil || h.cfg.BackupDestinationsFile == "" || !clouddir.Managed() {
		return f, err
	}
	if err := backup.CloudProblem(); err != nil {
		return nil, fmt.Errorf("%w; nothing was changed", err)
	}
	return backup.ReadDestinations(h.cfg.BackupDestinationsFile)
}

// readFile reads file with the checks its rewrite makes (editDestinations:
// a trusted directory, a trusted regular file), so that pair and unpair
// refuse a file they could not rewrite before they redeem, record or
// deselect anything.
func (h *hostedHost) readFile(file string) (*backup.Destinations, error) {
	d, err := backup.OpenTrusted(filepath.Dir(file))
	if err != nil {
		return nil, fmt.Errorf("%w; nothing was changed", err)
	}
	defer d.Close()
	raw, _, err := d.Read(filepath.Base(file), maxDestinationsBytes)
	if err != nil {
		return nil, fmt.Errorf("%w; nothing was changed", err)
	}
	if raw == nil {
		raw = []byte("{}")
	}
	return backup.ParseDestinations(raw)
}

func (h *hostedHost) Entry(name string) (*backup.HostedDestination, error) {
	return h.entryIn(h.file, name)
}

// unpairHost is the host unpair sees: the destinations file it reads and
// writes is the one its record kept.
type unpairHost struct{ *hostedHost }

func (u unpairHost) Entry(file, name string) (*backup.HostedDestination, error) {
	return u.entryIn(file, name)
}
func (u unpairHost) Remove(r backup.DetachRecord) error {
	return u.editDestinations(r.DestinationsFile, func(f *backup.Destinations) (bool, error) {
		return f.RemoveRecorded(r)
	})
}

// CleanReplica is unpair's step 6 (replication.go).
func (u unpairHost) CleanReplica(r backup.DetachRecord) error {
	return cleanReplica(u.cfg, u.configPath, r, u.stderr)
}

func (h *hostedHost) entryIn(file, name string) (*backup.HostedDestination, error) {
	if err := h.checkConf(); err != nil {
		return nil, err
	}
	f, err := h.readFile(file)
	if err != nil {
		return nil, err
	}
	if !f.Has(name) {
		return nil, nil
	}
	if !f.IsHosted(name) {
		return nil, fmt.Errorf("the destination %s in %s is a bucket, not a hosted destination: choose another --name", name, file)
	}
	e, err := f.Hosted(name)
	if err != nil {
		return nil, err
	}
	return &e, nil
}

// named is the entry varlatchd.conf names, when the file has it.
func (h *hostedHost) named(f *backup.Destinations) (string, bool) {
	if h.cfg.BackupDestinationsFile == "" || !f.Has(h.cfg.BackupDestination) {
		return "", false
	}
	return h.cfg.BackupDestination, true
}

// Additional picks the layout: beside a named S3 destination, the entry is
// additional and varlatchd.conf is left alone; with none, the hosted entry is
// the named one.
func (h *hostedHost) Additional(name string) (bool, error) {
	// The selection as it is now, under the pairing lock: another pair may
	// have changed it since this command read it.
	cfg, err := config.LoadHost(h.configPath, config.HostEnv(os.Getenv, h.configPath, adminAsRoot()))
	if err != nil {
		return false, err
	}
	h.cfg = cfg
	f, err := h.read()
	if err != nil {
		return false, err
	}
	if file := h.cfg.BackupDestinationsFile; file != "" && clouddir.Managed() && filepath.Clean(file) != h.file {
		// The operator's own file, on a read-only mount: its names win over
		// pairing's, so this one's would never be used.
		raw, err := preread.ReadFile(file)
		if err != nil {
			return false, err
		}
		own, err := backup.ParseDestinations(raw)
		if err != nil {
			return false, err
		}
		if own.IsHosted(name) {
			return false, fmt.Errorf("%s already has a hosted destination %s, which pairing cannot change: choose another --name, or remove it from that file and recreate the container", file, name)
		}
	}
	for _, other := range f.Names() {
		if other == name || !f.IsHosted(other) {
			continue
		}
		if e, err := f.Hosted(other); err == nil && e.Additional {
			return false, fmt.Errorf("the hosted destination %s is already paired beside the bucket; pair it again with --name %s, or unpair it first", other, other)
		}
	}
	named, ok := h.named(f)
	if h.conf != h.configPath && (!ok || f.IsHosted(named)) {
		// The pairing would have to change the selection, and cloud.conf
		// cannot where varlatchd.conf makes it: said before the code is used.
		raw, err := os.ReadFile(h.configPath)
		if err != nil {
			return false, err
		}
		if set := config.SetsAny(raw, "backup_destinations_file", "backup_destination"); set != "" {
			return false, fmt.Errorf("varlatchd.conf sets %s, and it is mounted read-only, so this pairing could not take effect: remove backup_destinations_file and backup_destination from it (or make them name a bucket to keep), recreate the container and run pair again with the same code", set)
		}
	}
	switch {
	case f.Has(name) && !f.IsHosted(name):
		return false, fmt.Errorf("the destination %s is a bucket, not a hosted destination: choose another --name", name)
	case !ok:
		return false, nil
	case named == name && !f.IsHosted(named):
		return false, fmt.Errorf("backup_destination names the bucket %s: choose another --name", name)
	case named == name:
		return false, nil
	case f.IsHosted(named):
		return false, fmt.Errorf("backup_destination names the hosted destination %s: pair it again with --name %s, or unpair it first", named, named)
	}
	return true, nil
}

// maxDestinationsBytes bounds the destinations file pair and unpair
// rewrite.
const maxDestinationsBytes = 1 << 20

// destinationsRead runs between an edit's read and its write (tests).
var destinationsRead = func() {}

// confRead runs between editConf's read and its write (tests).
var confRead = func() {}

// editDestinations reads the destinations file and writes it back with
// edit's change, both through ONE trusted directory, open (backup.Dir):
// what is rewritten is what was read, in the directory that was checked,
// whatever the path leads to meanwhile. The file is read as a trusted
// record (regular, no link followed, root's or this user's, writable by
// no one else, bounded); none is an empty one. It is written root's with
// the service's group and 0640, through a temporary file that has them
// before it is renamed into place (a retry repairs them), and only while
// the name still leads to the file read (backup.Dir.Replace). Nothing is
// written when edit changed nothing.
func (h *hostedHost) editDestinations(file string, edit func(*backup.Destinations) (bool, error)) error {
	d, err := backup.OpenTrusted(filepath.Dir(file))
	if err != nil {
		return err
	}
	defer d.Close()
	return h.editIn(d, filepath.Base(file), edit)
}

// editIn is editDestinations in the open trusted directory d.
func (h *hostedHost) editIn(d *backup.Dir, name string, edit func(*backup.Destinations) (bool, error)) error {
	raw, info, err := d.Read(name, maxDestinationsBytes)
	if err != nil {
		return fmt.Errorf("%w; nothing was written", err)
	}
	if raw == nil {
		raw = []byte("{}")
	}
	f, err := backup.ParseDestinations(raw)
	if err != nil {
		return err
	}
	changed, err := edit(f)
	if err != nil || !changed {
		return err
	}
	destinationsRead()
	uid := -1
	if adminAsRoot() {
		uid = 0
	}
	return d.Replace(name, f.Marshal(), clouddir.FileMode(), uid, h.gid, info)
}

// Install writes the entry through dir, the directory the credential file
// was written in, so that the entry and its file are in one directory;
// first, the destinations file's path must still lead to dir.
func (h *hostedHost) Install(dir *backup.Dir, e backup.HostedDestination) error {
	if dir.Path() != filepath.Dir(h.file) {
		return fmt.Errorf("the credential file was written in %s, not beside %s; the entry was not written", dir.Path(), h.file)
	}
	if err := dir.Resolves(); err != nil {
		return fmt.Errorf("%w; the entry was not written: run pair again", err)
	}
	if h.installing != nil {
		c, err := hosted.ReadCredentialFile(e.CredentialPath(h.file))
		if err == nil {
			err = h.installing(c.Pairing)
		}
		if err != nil {
			return fmt.Errorf("%w; the entry was not written: run pair again", err)
		}
	}
	return h.editIn(dir, filepath.Base(h.file), func(f *backup.Destinations) (bool, error) {
		f.Set(e)
		return true, nil
	})
}

// checkConf reads varlatchd.conf with the checks editConf makes, so that
// pair and unpair refuse one they could not rewrite before they redeem,
// record or deselect anything.
//
// In a managed container, settings is what the caller will change: when
// varlatchd.conf sets one of them, cloud.conf could not change it.
func (h *hostedHost) checkConf(settings ...string) error {
	if h.configPath == "" {
		return nil
	}
	if h.conf != h.configPath {
		raw, err := os.ReadFile(h.configPath)
		if err != nil {
			return err
		}
		if name := config.SetsAny(raw, settings...); name != "" {
			return fmt.Errorf("varlatchd.conf sets %s, and it is mounted read-only: remove that line, recreate the container and run this again; nothing was changed", name)
		}
	}
	d, err := backup.OpenTrusted(filepath.Dir(h.conf))
	if err != nil {
		return fmt.Errorf("%w; nothing was changed", err)
	}
	defer d.Close()
	if _, _, err := d.Read(filepath.Base(h.conf), maxDestinationsBytes); err != nil {
		return fmt.Errorf("%w; nothing was changed", err)
	}
	return nil
}

// editConf writes varlatchd.conf with set's settings set and remove's
// removed, every other line kept, after checking the whole file as
// varlatchd would read it.
func (h *hostedHost) editConf(set map[string]string, remove []string) error {
	// The same checks as the destinations file: a trusted directory, a
	// regular file only root or this user can write, read and replaced
	// through one directory handle, and only while it is still the file read.
	if err := h.checkConf(slices.Concat(remove, slices.Collect(maps.Keys(set)))...); err != nil {
		return err
	}
	d, err := backup.OpenTrusted(filepath.Dir(h.conf))
	if err != nil {
		return fmt.Errorf("%w; varlatchd.conf was left as it is", err)
	}
	defer d.Close()
	// Hosted and watcher pairing hold locks of their own; both edit this
	// file. The directory's lock is held from here to the rename.
	if err := d.Lock(); err != nil {
		return fmt.Errorf("cannot lock %s: %w; varlatchd.conf was left as it is", d.Path(), err)
	}
	name := filepath.Base(h.conf)
	raw, info, err := d.Read(name, maxDestinationsBytes)
	if err != nil {
		return fmt.Errorf("%w; varlatchd.conf was left as it is", err)
	}
	confRead()
	mode := clouddir.FileMode()
	if info != nil {
		mode = info.Mode().Perm()
	} else if h.conf == h.configPath {
		return fmt.Errorf("%s does not exist; nothing was changed", h.configPath)
	}
	out := editSettings(raw, set, remove)
	whole := out
	if h.conf != h.configPath {
		base, err := os.ReadFile(h.configPath)
		if err != nil {
			return err
		}
		whole = config.WithCloud(base, out)
	}
	if _, err := config.Parse(bytes.NewReader(whole), config.HostEnv(os.Getenv, h.configPath, adminAsRoot())); err != nil {
		return fmt.Errorf("varlatchd.conf would not be valid after the change, so it was left as it is: %w", err)
	}
	gid := -1
	if info != nil {
		if g, ok := backup.FileGID(info); ok {
			gid = g
		}
	}
	return d.Replace(name, out, mode, -1, gid, info)
}

// editSettings is raw with set's settings set (in place, else appended)
// and remove's removed.
func editSettings(raw []byte, set map[string]string, remove []string) []byte {
	var out []string
	done := map[string]bool{}
	lines := strings.Split(string(raw), "\n")
	if n := len(lines); n > 0 && lines[n-1] == "" {
		lines = lines[:n-1]
	}
	for _, line := range lines {
		name, _, ok := strings.Cut(line, "=")
		name = strings.TrimSpace(name)
		if ok && !strings.HasPrefix(strings.TrimSpace(line), "#") {
			if slices.Contains(remove, name) {
				continue
			}
			if v, found := set[name]; found {
				out = append(out, name+" = "+v)
				done[name] = true
				continue
			}
		}
		out = append(out, line)
	}
	for _, name := range []string{"backup_destinations_file", "backup_destination", "watcher", "watcher_endpoint", "watcher_credential_file"} {
		if v, found := set[name]; found && !done[name] {
			out = append(out, name+" = "+v)
		}
	}
	return []byte(strings.Join(out, "\n") + "\n")
}

// Select names e in varlatchd.conf, when it does not already.
func (h *hostedHost) Select(e backup.HostedDestination) error {
	if h.cfg.BackupDestinationsFile == h.file && h.cfg.BackupDestination == e.Name && h.cfg.Settings["backup_destination"] != "" {
		return nil
	}
	return h.editConf(map[string]string{"backup_destinations_file": h.file, "backup_destination": e.Name}, nil)
}

// Deselect removes both settings when varlatchd.conf names name in file,
// the detach record's destinations file (unpair step 1): the same
// absolute path, or the same file (device and inode). Naming name in
// another destinations file is another destination: nothing is changed,
// and unpair stops (backup.ErrDetachMismatch).
func (h *hostedHost) Deselect(file, name string) (bool, error) {
	raw, err := config.ReadFile(h.configPath)
	if err != nil {
		return false, err
	}
	cfg, err := config.Parse(bytes.NewReader(raw), config.HostEnv(os.Getenv, h.configPath, adminAsRoot()))
	if err != nil {
		return false, err
	}
	if cfg.BackupDestinationsFile == "" || cfg.BackupDestination != name {
		return false, nil
	}
	if !sameFile(cfg.BackupDestinationsFile, file) {
		return false, &detachMismatch{fmt.Sprintf("varlatchd.conf now names %s in %s, not in %s, which this unpair recorded, so nothing was changed: set backup_destinations_file back to %s and run unpair again",
			name, cfg.BackupDestinationsFile, file, file)}
	}
	return true, h.editConf(nil, []string{"backup_destinations_file", "backup_destination"})
}

// sameFile is whether the absolute paths a and b are one destinations
// file: the same path, or the same device and inode.
func sameFile(a, b string) bool {
	if filepath.Clean(a) == filepath.Clean(b) {
		return true
	}
	x, errx := os.Stat(a)
	y, erry := os.Stat(b)
	return errx == nil && erry == nil && os.SameFile(x, y)
}

// detachMismatch is backup.ErrDetachMismatch with its own remedy.
type detachMismatch struct{ msg string }

func (e *detachMismatch) Error() string { return e.msg }
func (e *detachMismatch) Unwrap() error { return backup.ErrDetachMismatch }

// Activate is pair's step 7: one control-socket call, when a varlatchd runs.
func (h *hostedHost) Activate(reload bool) (bool, error) {
	if !controlAnswers(h.cfg.DataDir, 2*time.Second) {
		return false, nil
	}
	args := []string{"activate"}
	if reload {
		args = append(args, "--reload")
	}
	var out, errb bytes.Buffer
	if status := runHostedDB(h.cfg, h.configPath, args, &out, &errb); status != ExitOK {
		return true, errors.New(strings.TrimSpace(errb.String()))
	}
	var r backups.Reload
	if json.Unmarshal(out.Bytes(), &r) == nil && len(r.Restart) > 0 {
		fmt.Fprintf(h.stderr, "varlatchd admin backup: restart varlatchd to apply: %s\n", strings.Join(r.Restart, ", "))
	}
	return true, nil
}

// Detach is unpair's steps 2 and 3: through the running varlatchd, which
// must answer when it runs, else offline as the data directory's owner.
func (h *hostedHost) Detach(r backup.DetachRecord, reload bool) (hosted.UnpairCounts, error) {
	args := []string{"detach", "--identity", backup.IdentityKey(r.Endpoint, r.InstallationRef)}
	if reload {
		args = append(args, "--reload")
	}
	var out, errb bytes.Buffer
	if status := runHostedDB(h.cfg, h.configPath, args, &out, &errb); status != ExitOK {
		return hosted.UnpairCounts{}, errors.New(strings.TrimSpace(errb.String()))
	}
	var c hosted.UnpairCounts
	if err := json.Unmarshal(bytes.TrimSpace(out.Bytes()), &c); err != nil {
		return c, fmt.Errorf("varlatchd's answer to detach is not valid: %w", err)
	}
	return c, nil
}

// runHostedDB runs `backup _hosted <args>`: through the running daemon's
// socket, else offline as the data directory's owner, so root never
// writes into the data directory (runRotateDB's pattern).
func runHostedDB(cfg *config.Config, configPath string, args []string, stdout, stderr io.Writer) int {
	full := append([]string{"backup", "_hosted"}, args...)
	if controlAnswers(cfg.DataDir, 2*time.Second) || !rootOverOwner(cfg.DataDir) {
		return route(cfg, filepath.Dir(configPath), full, stdout, stderr)
	}
	exe, err := os.Executable()
	if err != nil {
		fmt.Fprintf(stderr, "varlatchd admin backup: cannot locate the executable to drop privileges: %v\n", err)
		return ExitFailure
	}
	cmd := exec.Command(exe, append(append([]string{"admin"}, full...), "--config", configPath)...)
	cmd.Stdout, cmd.Stderr = stdout, stderr
	err = cmd.Run()
	var exit *exec.ExitError
	switch {
	case err == nil:
		return ExitOK
	case errors.As(err, &exit) && exit.ExitCode() > 0:
		return exit.ExitCode()
	}
	fmt.Fprintf(stderr, "varlatchd admin backup: %v\n", err)
	return ExitFailure
}

// installationID is the running varlatchd's installation (admin status),
// else the database's, read only.
func installationID(cfg *config.Config, configPath string) (string, error) {
	if controlAnswers(cfg.DataDir, 2*time.Second) {
		var out, errb bytes.Buffer
		if route(cfg, filepath.Dir(configPath), []string{"status", "--json"}, &out, &errb) == ExitOK {
			var st struct {
				Installation string `json:"installation"`
			}
			if json.Unmarshal(bytes.TrimSpace(out.Bytes()), &st) == nil && st.Installation != "" {
				return st.Installation, nil
			}
		}
		return "", errors.New("the running varlatchd did not say its installation; check that it is ready")
	}
	conn, err := openReadOnly(cfg)
	if err != nil {
		return "", err
	}
	if conn == nil {
		return "", errors.New("this host has no installation yet: run varlatch setup first")
	}
	defer conn.Close()
	var id string
	err = conn.QueryRow("SELECT id FROM installation").Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		return "", errors.New("this host has no installation yet: run varlatch setup first")
	}
	return id, err
}

// readPairingCode reads the Pairing Code from standard input (never an
// argument).
func readPairingCode(stdin io.Reader) func() ([]byte, error) {
	return func() ([]byte, error) {
		raw, err := io.ReadAll(io.LimitReader(stdin, 4<<10))
		defer clear(raw)
		if err != nil {
			return nil, err
		}
		return hosted.ReadCode(raw)
	}
}

func runHostedPair(cfg *config.Config, configPath string, rest []string, stdin io.Reader, stdout, stderr io.Writer) int {
	if abs, err := filepath.Abs(configPath); err == nil {
		configPath = abs
	}
	fail := func(err error) int {
		fmt.Fprintf(stderr, "varlatchd admin backup pair: %s\n", err.Error())
		return ExitFailure
	}
	o, msg := pairArgs(rest, false)
	if msg != "" {
		fmt.Fprintln(stderr, msg)
		return 64
	}
	p, err := pairHosted(cfg, configPath, o, readPairingCode(stdin), stderr)
	if err != nil {
		return fail(pairFailure(err, o.endpoint))
	}
	res := p.res
	printPaired(stdout, o.endpoint, res)
	if res.ActivateErr != nil {
		fmt.Fprintf(stderr, "varlatchd admin backup pair: the pairing is saved, but the running varlatchd did not take it (%s): %s\n", res.ActivateErr, restartHint())
	}
	autoEnrolReplicaAfterPair(p.cfg, configPath, res.Entry, p.installationID, p.gid, stdout, stderr)
	return ExitOK
}

// pairedHost is a pairing pairHosted made, and what it was made with.
type pairedHost struct {
	cfg            *config.Config
	installationID string
	gid            int
	res            hosted.PairResult
}

// pairHosted pairs this host with the hosted backup service.
func pairHosted(cfg *config.Config, configPath string, o pairOptions, code func() ([]byte, error), stderr io.Writer) (p pairedHost, err error) {
	if o.archiveStore == nil {
		o.archiveStore = backup.DefaultArchiveStore(o.endpoint)
	}
	if p.cfg, err = cloudReady(cfg, configPath); err != nil {
		return p, err
	}
	if p.installationID, err = installationID(p.cfg, configPath); err != nil {
		return p, err
	}
	control, err := hostedControl(o.endpoint)
	if err != nil {
		return p, err
	}
	defer control.CloseIdle()
	host := newHostedHost(p.cfg, configPath, stderr)
	host.installing = o.installing
	p.gid = host.gid
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	p.res, err = hosted.Pair(ctx, hosted.PairOptions{
		StateDir: filepath.Dir(host.conf), Name: o.name, Endpoint: o.endpoint, InstallationID: p.installationID, Release: buildinfo.Version,
		ArchiveStore: o.archiveStore, Code: code, Control: control, Host: host, Mode: clouddir.FileMode(), GID: host.gid,
	})
	for _, left := range p.res.Left {
		fmt.Fprintf(stderr, "varlatchd admin backup pair: %s is not this pairing's file and was left alone\n", left)
	}
	return p, err
}

// pairFailure says what a refused redemption means (E1).
func pairFailure(err error, endpoint string) error {
	var f *hosted.Failure
	if errors.As(err, &f) {
		if words := refusalWords(f.DetailReason, portalAt(endpoint)); words != "" {
			return errors.New(words)
		}
	}
	switch {
	case hosted.Is(err, hosted.PairingInvalid):
		return fmt.Errorf("the Pairing Code is wrong, expired or used (%w); if this host's pairing was saved and only its activation was interrupted, %s activates it", err, restartHint())
	case hosted.Is(err, hosted.NotEntitled):
		return fmt.Errorf("the service is not taking this pairing now; nothing was paired and the code stays usable: run pair again later with the same code (%w)", err)
	case hosted.Is(err, hosted.PairingSuperseded):
		return fmt.Errorf("this installation was paired again since, and the newer pairing stands: get a new Pairing Code to pair this host (%w)", err)
	case hosted.Is(err, hosted.PairingStaleAttempt):
		return fmt.Errorf("a newer attempt of this pairing was already processed: run pair again (%w)", err)
	}
	return err
}

func printPaired(w io.Writer, endpoint string, res hosted.PairResult) {
	portal := res.PortalURL
	fmt.Fprintf(w, "Paired with the hosted backup service at %s (credential generation %d).\n", res.Entry.Origin(), res.Generation)
	if res.Entry.Additional {
		fmt.Fprintf(w, "Each backup is delivered to the hosted destination %s as well as to the bucket backup_destination names.\n", res.Entry.Name)
	} else {
		fmt.Fprintf(w, "The hosted destination %s is the backup destination (backup_destination).\n", res.Entry.Name)
	}
	if res.Entry.ArchiveStore == nil {
		fmt.Fprintln(w, "No archive store is pinned for this destination: an Archive Read Key cannot be used with it until one is (pair --archive-store); a Download Token can.")
	}
	fmt.Fprintf(w, "Portal: %s\n", portal)
	fmt.Fprintln(w, "Keep the Archive Read Key off this host: it reads every archive of this installation.")
}

func runHostedUnpair(cfg *config.Config, configPath string, rest []string, stdout, stderr io.Writer) int {
	if abs, err := filepath.Abs(configPath); err == nil {
		configPath = abs
	}
	o, msg := pairArgs(rest, true)
	if msg != "" {
		fmt.Fprintln(stderr, msg)
		return 64
	}
	cfg, err := cloudReady(cfg, configPath)
	if err != nil {
		fmt.Fprintf(stderr, "varlatchd admin backup unpair: %s\n", err)
		return ExitFailure
	}
	host := newHostedHost(cfg, configPath, stderr)
	res, err := hosted.Unpair(filepath.Dir(host.conf), host.conf, o.name, unpairHost{host}, host.gid, nil)
	if res.Left != "" {
		fmt.Fprintf(stderr, "varlatchd admin backup unpair: %s is not a credential file of this destination and was left alone\n", res.Left)
	}
	if err != nil {
		fmt.Fprintf(stderr, "varlatchd admin backup unpair: %s\n", err.Error())
		return ExitFailure
	}
	c := res.Counts
	fmt.Fprintf(stdout, "Unpaired the hosted destination %s: nothing more is delivered there.\n", res.Record.Name)
	fmt.Fprintf(stdout, "Deliveries that were under way: %d queued, %d accepted, %d pending; the service ends them by its retry window.\n", c.Queued, c.Accepted, c.Pending)
	fmt.Fprintf(stdout, "The Delivery Credential is not revoked by this command (the protocol has no call for it): revoke it in the portal, %s.\n", hosted.PortalURL(res.Record.Endpoint, res.Record.InstallationRef))
	return ExitOK
}

// runHostedOp is `backup _hosted ...` in a host environment: the running
// daemon's, or offline.
func runHostedOp(ctx context.Context, env *hostEnv, rest []string, stdout, stderr io.Writer) int {
	op, identity, reload, _ := hostedArgs(rest)
	ctx, cancel := context.WithTimeout(ctx, hostedOpTimeout-time.Minute)
	defer cancel()
	fail := func(err error) int {
		fmt.Fprintf(stderr, "varlatchd admin backup _hosted %s: %s\n", op, err.Error())
		return ExitFailure
	}
	var in *backups.ReloadInput
	if reload && env.configPath != "" {
		next, err := config.Load(env.configPath)
		if err == nil {
			err = next.CloudError
		}
		if err != nil {
			return fail(fmt.Errorf("varlatchd.conf was not taken (nothing changed): %w", err))
		}
		in = &backups.ReloadInput{File: next.BackupDestinationsFile, Name: next.BackupDestination, Keys: config.Keys(), Settings: next.Settings, Running: env.cfg.Settings}
	}
	r, err := env.backups.Activate(ctx, in)
	if err != nil {
		return fail(err)
	}
	if op == "detach" {
		c, err := env.backups.Detach(ctx, identity)
		if err != nil {
			return fail(err)
		}
		b, _ := json.Marshal(c)
		fmt.Fprintln(stdout, string(b))
		return ExitOK
	}
	b, _ := json.Marshal(r)
	fmt.Fprintln(stdout, string(b))
	return ExitOK
}
