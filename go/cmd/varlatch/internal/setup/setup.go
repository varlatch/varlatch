// SPDX-License-Identifier: Apache-2.0

// Package setup is `varlatch setup` for a Go installation on a systemd
// host (ADR-0059 Decision 8; internal docs/design/go-step6.md, decision 7,
// slice 6.4a): the questions and their flags, the answers file,
// /etc/varlatch/varlatchd.conf, the two keys, the varlatch user, the data
// directory and its fsync probe, the unit started, and a journal in
// /etc/varlatch so that a rerun continues where it stopped and changes
// nothing once done.
//
// The keys: the Root KEK and the Backup Encryption Key, 32 random bytes
// each, made here and written straight into /etc/varlatch (root, 0600),
// where the unit loads them as credentials. They never go into an
// argument, the environment, the journal, a log or a temporary file
// outside /etc/varlatch. Interactively they are shown once on the
// terminal; a run without a terminal writes them to the files the
// operator named (0600, never over another file). A rerun never replaces
// a key it made.
package setup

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
	"path"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/varlatch/varlatch/go/lib/diskprobe"
	"github.com/varlatch/varlatch/go/lib/keyprotect"
)

// The installation's paths on the host.
const (
	EtcDir     = "/etc/varlatch"
	ConfigFile = "/etc/varlatch/varlatchd.conf"
	RootKEK    = "/etc/varlatch/root-kek"
	BackupKey  = "/etc/varlatch/backup-key"
	// TailnetAuthKey is varlatchd's copy of the tailnet auth key.
	TailnetAuthKey = "/etc/varlatch/tailnet-auth-key"
	Journal        = "/etc/varlatch/setup.json"
	DataDir        = "/var/lib/varlatch"
	UnitFile       = "/etc/systemd/system/varlatchd.service"
	Unit           = "varlatchd.service"
	User           = "varlatch"
)

// Steps, in order. The journal records each once it is done.
var Steps = []string{"answers", "user", "data-dir", "probe", "keys", "config", "restore", "issuances", "name", "unit", "ready", "admin", "key-copies", "custody", "pair", "backup", "doctor"}

// Host is what setup changes on the host; tests replace it.
type Host interface {
	// Path is where the host path p is (tests: under a root).
	Path(p string) string
	// LookupUser is the user's ids; found false when there is none.
	LookupUser(name string) (uid, gid int, found bool, err error)
	// CreateUser makes the system user (no home, no login).
	CreateUser(name string) error
	// LoginShell is the user's login shell ("" when none is set).
	LoginShell(name string) (string, error)
	// SupplementaryGroups are the groups the user is in beyond its own
	// (primary) group, as the name service sees them: systemd gives
	// varlatchd every one of them.
	SupplementaryGroups(name string) ([]string, error)
	// DeleteUser removes the user (and its own group): a migration's
	// target undone removes the user it made.
	DeleteUser(name string) error
	// SysUIDMax is the top of the system accounts' uids (login.defs'
	// SYS_UID_MAX, 999 when it says none).
	SysUIDMax() int
	Chown(path string, uid, gid int) error
	// ChownFile is Chown of an open file.
	ChownFile(f *os.File, uid, gid int) error
	// Owner is path's owner and group.
	Owner(path string) (uid, gid int, err error)
	// Systemctl runs systemctl with args.
	Systemctl(args ...string) (string, error)
	// SystemctlStdout runs systemctl with args: its standard output alone
	// (a state it prints, without its warnings).
	SystemctlStdout(args ...string) (string, error)
	// LookupGroup is whether the group is there.
	LookupGroup(name string) (bool, error)
	// Probe measures dir's disk (diskprobe, with files without a name).
	Probe(ctx context.Context, dir string) (diskprobe.Result, error)
	// CheckConfig is `varlatchd admin config check --config path`: "" when
	// the configuration is valid, what varlatchd said otherwise.
	CheckConfig(path string) (string, error)
	// Ready waits until the plain listener's /readyz answers 200.
	Ready(ctx context.Context, listen string) error
	// Admin runs `varlatchd admin <args> --config /etc/varlatch/varlatchd.conf`
	// as a child process, as root, with CREDENTIALS_DIRECTORY set to
	// /etc/varlatch so the configuration finds the keys as the unit would;
	// that varlatchd goes through the running unit's control socket, or
	// runs offline when none answers (the restore). It returns what the
	// child printed, which may hold a one-time link and is never logged;
	// its error carries what the child said on failure.
	Admin(ctx context.Context, args ...string) ([]byte, error)
	// HasTPM is whether systemd can use a TPM on this host. Seal encrypts a
	// key as the credential called name and checks that it opens again;
	// Unseal opens one (package keyprotect).
	HasTPM(ctx context.Context) bool
	Seal(ctx context.Context, p keyprotect.Policy, name string, key []byte) ([]byte, error)
	Unseal(ctx context.Context, name string, sealed []byte) ([]byte, error)
}

// Asker asks the operator (nil without a terminal).
type Asker interface {
	Choose(question string, options []string, preselected int) (int, error)
	Confirm(question string, defaultYes bool) (bool, error)
	Text(question, defaultValue string) (string, error)
	// Secret reads a line without echo (the paste-back of a key).
	Secret(question string) ([]byte, error)
}

// Options are a run's.
type Options struct {
	Host Host
	// OutboundAllow is a migration target's outbound_allow: the source's
	// VARLATCH_OUTBOUND_ALLOW, carried as it is (the entries are the same
	// on both lines). PrepareTarget only; setup asks no such question.
	OutboundAllow string
	// Given are the answers from the flags and the answers file.
	Given Answers
	// Ask is nil without a terminal: every answer must be given.
	Ask Asker
	// Say writes a line of progress (never a key).
	Say func(string) error
	// ShowKeys shows the two keys on the terminal (interactive runs only).
	ShowKeys func(rootKEK, backupKey []byte) error
	// ShowLink shows the first administrator's one-time enrollment link on
	// the terminal (interactive runs only).
	ShowLink func(link, expires string) error
	// AdminLinkOut is where a run without a terminal writes that link
	// (0600): never its output.
	AdminLinkOut string
	// AdminWait is how long setup waits for the passkey; zero issues the
	// link and stops (ErrPending), for a rerun to continue.
	AdminWait time.Duration
	// PollEvery is how often the wait asks varlatchd (2 s by default).
	PollEvery time.Duration
	// Attest is the operator's statement, without a terminal, that both
	// keys' copies are stored off this host (--attest).
	Attest bool
	// Doctor runs `varlatch doctor` and shows its report: ok is false when
	// a mandatory check failed. Nil skips the step.
	Doctor func(ctx context.Context) (ok bool, err error)
	// RootKEKOut and BackupKeyOut are where a run without a terminal
	// writes the keys' copies.
	RootKEKOut, BackupKeyOut string
	// Restore is a restore onto this fresh host (slice 6.4c): the archive,
	// and the operator's two key files, installed in place of new keys.
	Restore                string
	HostedRestore          *HostedRestore
	RootKEKIn, BackupKeyIn string
	// AcceptSlowDisk continues on a disk the probe found slow.
	AcceptSlowDisk bool
	// AcceptExistingUser uses a varlatch user that exists already and is
	// not a system account.
	AcceptExistingUser bool
	// Ours are the items an earlier run of the same migration made of its
	// target (PrepareTarget only): migrate's, so made again where needed,
	// never judged as what was there.
	Ours []string
	// StopAfter ends the run once that step is done (tests of resuming).
	StopAfter string
	Now       func() time.Time
}

// JournalDoc is /etc/varlatch/setup.json: the answers, the steps done and
// the probe's measure. Never a key.
type JournalDoc struct {
	FormatVersion int               `json:"formatVersion"`
	Answers       Answers           `json:"answers"`
	Done          map[string]string `json:"done"`
	Probe         *ProbeRecord      `json:"probe,omitempty"`
	// BucketStage identifies a tested bucket's two files
	// until the service group exists and both files are in place.
	BucketStage string `json:"bucketStage,omitempty"`
	// FirstBackup is the first backup's archive id, once verified.
	FirstBackup string `json:"firstBackup,omitempty"`
	// Restore is set on a restore: the archive, and once restored what it
	// held.
	Restore *RestoreRecord `json:"restore,omitempty"`
}

// RestoreRecord is a restore's account in the journal.
type RestoreRecord struct {
	Archive        string         `json:"archive"`
	Hosted         *HostedRestore `json:"hosted,omitempty"`
	ArchiveID      string         `json:"archiveId,omitempty"`
	InstallationID string         `json:"installationId,omitempty"`
	// TailnetOperation is the tailnet handoff's (a restore with the
	// tailnet's authority): its temporary names carry it.
	TailnetOperation string `json:"tailnetOperation,omitempty"`
	// TailnetEnrolled is that the handoff's `tailnet enroll` succeeded (its
	// node held under the temporary name, its tags checked): only then is
	// the enrolment not done again.
	TailnetEnrolled bool `json:"tailnetEnrolled,omitempty"`
}

// HostedRestore is a restore's source preference. The journal keeps the
// credential file's path and the pinned store for direct reads.
type HostedRestore struct {
	TokenFile    string `json:"tokenFile,omitempty"`
	ReadKeyFile  string `json:"readKeyFile,omitempty"`
	ArchiveStore string `json:"archiveStore,omitempty"`
	Endpoint     string `json:"endpoint,omitempty"`
	StorageAllow string `json:"storageAllow,omitempty"`
	From         string `json:"from,omitempty"`
	Chain        string `json:"chain,omitempty"`
	Sequence     string `json:"sequence,omitempty"`
}

// ProbeRecord is what the fsync probe measured, and whether a slow disk
// was accepted.
type ProbeRecord struct {
	AppendP99Ms  float64 `json:"appendP99Ms"`
	RewriteP99Ms float64 `json:"rewriteP99Ms"`
	Pass         bool    `json:"pass"`
	Accepted     bool    `json:"accepted"`
}

// Errors a run ends with.
var (
	// ErrStopped: StopAfter ended the run.
	ErrStopped = errors.New("setup: stopped after a step, as asked")
	// ErrNotAnswered: a run without a terminal lacks an answer.
	ErrNotAnswered = errors.New("setup: an answer is missing")
	// ErrPending: setup waits for the operator (the passkey, the keys'
	// custody); a rerun continues.
	ErrPending = errors.New("setup: waiting for you")
	// ErrDoctor: setup is done, and doctor found something to fix.
	ErrDoctor = errors.New("setup: doctor found something to fix")
)

// UsageError is an answer's problem: the operator fixes the command line.
type UsageError struct{ Msg string }

func (e *UsageError) Error() string { return e.Msg }

type run struct {
	o Options
	h Host
	j JournalDoc
	// configExtra is appended to the configuration setup writes: a
	// migration's target under a test root names its data directory there.
	configExtra string
	// keepEtc: /etc/varlatch was there before a migration's target was
	// made in it, and is used as it is (never chmodded or chowned).
	keepEtc   bool
	newBucket bool
}

// Run runs setup, continuing where an earlier run stopped.
func Run(ctx context.Context, o Options) error {
	if o.Now == nil {
		o.Now = time.Now
	}
	if o.PollEvery <= 0 {
		o.PollEvery = 2 * time.Second
	}
	if o.Say == nil {
		o.Say = func(string) error { return nil }
	}
	r := &run{o: o, h: o.Host}
	if err := r.loadJournal(); err != nil {
		return err
	}
	// Without a terminal, the keys' copies need their files: refused
	// before anything is changed, as a missing answer is.
	if err := r.restoreIntent(); err != nil {
		return err
	}
	if err := r.pairIntent(); err != nil {
		return err
	}
	if o.Ask == nil && r.j.Restore == nil && r.j.Done["key-copies"] == "" && (o.RootKEKOut == "" || o.BackupKeyOut == "") {
		return fmt.Errorf("%w: without a terminal the keys are written to files you name: give --root-kek-out <file> and --backup-key-out <file>", ErrNotAnswered)
	}
	if o.Ask == nil && r.j.Done["admin"] == "" && o.AdminLinkOut == "" {
		return fmt.Errorf("%w: without a terminal the first administrator's enrollment link is written to a file you name: give --admin-link-out <file>", ErrNotAnswered)
	}
	for _, step := range Steps {
		var err error
		switch step {
		case "answers":
			err = r.answers()
			if err == nil {
				err = r.keyProtection(ctx)
			}
			if err == nil && r.newBucket {
				err = r.askBucket(ctx)
			}
		case "user":
			err = r.user()
		case "data-dir":
			err = r.dataDir()
		case "probe":
			err = r.probe(ctx)
		case "keys":
			err = r.keys(ctx)
		case "key-copies":
			err = r.keyCopies(ctx)
		case "config":
			err = r.config()
		case "restore":
			err = r.restore(ctx)
		case "issuances":
			err = r.issuanceCheck(ctx)
		case "name":
			err = r.nameCheck(ctx)
		case "unit":
			err = r.unit()
		case "ready":
			err = r.ready(ctx)
		case "admin":
			err = r.admin(ctx)
		case "custody":
			err = r.custody(ctx)
		case "pair":
			err = r.pair(ctx)
		case "backup":
			err = r.backup(ctx)
		case "doctor":
			if err = r.dropTailnetKey(); err == nil {
				err = r.doctor(ctx)
			}
		}
		if errors.Is(err, ErrDoctor) && r.backupsStayHere() {
			// Setup is done all the same.
			return errors.Join(o.Say(HostBackupsOnly), err)
		}
		if err != nil {
			return err
		}
		if err := r.done(step); err != nil {
			return err
		}
		if step == o.StopAfter {
			return ErrStopped
		}
	}
	// The configuration's address: a move, or the operator, may have changed
	// it since setup asked.
	address := r.configValue("public_url")
	if address == "" {
		address = r.j.Answers.PublicURL
	}
	if err := o.Say("Setup is done. Varlatch runs, and its first backup is made and checked.\nOpen " + address + " and sign in with your passkey."); err != nil {
		return err
	}
	if r.backupsStayHere() {
		return o.Say(HostBackupsOnly)
	}
	return nil
}

// HostBackupsOnly is setup's warning when no backup leaves this host: right
// after that choice, and again once setup is done.
const HostBackupsOnly = "Warning: backups stay on this host only. If you lose this server, you lose its backups too. Copy them off it, or send them to a bucket: https://docs.varlatch.com/operations/backup/#s3-compatible-destinations"

// backupsStayHere is whether no backup leaves this host: so setup was
// answered, and the configuration names no destination since (a rerun of a
// finished setup, once the operator gave it a bucket).
func (r *run) backupsStayHere() bool {
	conf, _ := os.ReadFile(r.path(ConfigFile))
	return r.j.Answers.Backups == "host" && !namesDestination.Match(conf)
}

var namesDestination = regexp.MustCompile(`(?m)^\s*backup_destination`)

func (r *run) path(p string) string { return r.h.Path(p) }

func (r *run) loadJournal() error {
	b, err := os.ReadFile(r.path(Journal))
	if errors.Is(err, fs.ErrNotExist) {
		r.j = JournalDoc{FormatVersion: 1, Done: map[string]string{}}
		return nil
	}
	if err != nil {
		return fmt.Errorf("setup: cannot read its journal %s: %w", Journal, err)
	}
	if err := json.Unmarshal(b, &r.j); err != nil || r.j.FormatVersion != 1 {
		return fmt.Errorf("setup: its journal %s is not one this setup reads; it changes nothing", Journal)
	}
	if r.j.Done == nil {
		r.j.Done = map[string]string{}
	}
	return nil
}

// done records step in the journal, the first time only (a rerun leaves
// the journal as it is).
func (r *run) done(step string) error {
	if r.j.Done[step] != "" {
		return nil
	}
	r.j.Done[step] = r.o.Now().UTC().Format(time.RFC3339)
	return r.saveJournal()
}

func (r *run) saveJournal() error {
	if err := os.MkdirAll(r.path(EtcDir), 0o750); err != nil {
		return err
	}
	b, err := json.MarshalIndent(r.j, "", "  ")
	if err != nil {
		return err
	}
	return replacePrivate(r.path(Journal), append(b, '\n'))
}

// answers: the journal's answers are final; given ones must agree; the
// missing ones are asked, or, without a terminal, refused.
func (r *run) answers() error {
	a := r.j.Answers
	// Once answered, a tailnet installation's control server is answered
	// too, Tailscale's written as no URL: a URL given on a rerun is another
	// answer, refused before anything is saved.
	if r.j.Done["answers"] != "" && a.Ingress == Tailnet && a.TailnetControlURL == "" && r.o.Given.TailnetControlURL != "" {
		return &UsageError{"setup already answered --tailnet-control-url differently for this host (Tailscale's control server, " + Journal + "); setup does not change an installation: moving it is `varlatch move`"}
	}
	// The browser endpoint likewise: a journal of a release that did not
	// record it as off answered it so.
	if r.j.Done["answers"] != "" && a.Ingress == Tailnet && a.TailnetHTTPSPort == "" {
		a.TailnetHTTPSPort = Off
	}
	if was, given := a.TailnetHTTPSPort, r.o.Given.TailnetHTTPSPort; a.Ingress == Tailnet && was != "" && given != "" && given != was {
		return &UsageError{"setup already answered --tailnet-https-port differently for this host (" + was + ", " + Journal + "); setup does not change an installation: set tailnet_https_port in " + ConfigFile + " and restart varlatchd"}
	}
	// One key may be made already: the other has to be kept the same way.
	for _, g := range [][2]string{{r.o.Given.KeyProtection, a.KeyProtection}, {r.o.Given.TPM2PCRs, a.TPM2PCRs}} {
		if g[0] != "" && g[0] != g[1] && (r.j.Done["keys"] != "" || r.j.Done["answers"] != "" && a.KeyProtection != "") {
			return &UsageError{"setup: --key-protection and --tpm2-pcrs are for the keys setup makes, and this host's were already answered or made (" + Journal + "): plain key files are encrypted with `sudo varlatchd admin kek protect`"}
		}
	}
	if differ := a.Merge(r.o.Given); len(differ) > 0 {
		return &UsageError{fmt.Sprintf("setup already answered --%s differently for this host (%s); setup does not change an installation: moving it is `varlatch move`", strings.Join(differ, ", --"), Journal)}
	}
	// A self-hosted control server, for now a restore's only (setup's fresh
	// installation on one is not built yet): refused before any question.
	if a.TailnetControlURL != "" && r.j.Restore == nil {
		return &UsageError{"setup: --tailnet-control-url goes with --restore for now: setup does not yet set up a fresh installation on a self-hosted control server"}
	}
	for {
		missing := a.missing(r.j.Done["answers"] != "")
		if missing == "" && r.o.Ask != nil {
			missing = a.optional()
		}
		if missing == "" {
			break
		}
		if r.o.Ask == nil {
			return fmt.Errorf("%w: give --%s (or the answers file's %q), or run setup on a terminal", ErrNotAnswered, missing, jsonName(missing))
		}
		if err := r.ask(&a, missing); err != nil {
			return err
		}
	}
	a.Defaults()
	if err := a.Check(); err != nil {
		return &UsageError{err.Error()}
	}
	// The takeover's authority (Tailscale's OAuth client, or a Headscale
	// API key): varlatchd reads its file at the takeover, after the node
	// enrols, and refuses one open to group or others; so the file is
	// checked now (never read by setup), before anything is made, and only
	// while the takeover is still to do (a key expired and deleted after it
	// blocks nothing).
	for _, f := range []struct{ flag, path string }{{"tailscale-oauth-client-file", a.TailscaleOAuthClientFile}, {"headscale-api-key-file", a.HeadscaleAPIKeyFile}} {
		if f.path == "" || r.j.Done["name"] != "" {
			continue
		}
		if err := secretFileMode(r.path(f.path)); err != nil {
			return &UsageError{"setup: --" + f.flag + ": " + err.Error() + "; nothing was changed"}
		}
	}
	if a.Ingress == Tailnet && r.j.Done["config"] == "" {
		own, copied, err := r.tailnetKeys(a)
		clear(own)
		clear(copied)
		if err != nil {
			return &UsageError{"setup: --tailnet-auth-key-file: " + err.Error() + "; nothing was changed"}
		}
	}
	r.j.Answers = a
	return nil
}

// maxAuthKey bounds a tailnet auth key's file.
const maxAuthKey = 4096

// openAuthKey opens a tailnet auth key's file, and judges what it opened: a
// regular file, never through a symbolic link, not open to everyone.
func openAuthKey(p string) (*os.File, error) {
	// Said first, in words, as the open's own error would not.
	st, err := os.Lstat(p)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return nil, fmt.Errorf("%s: %w", p, fs.ErrNotExist)
	case err != nil:
		return nil, err
	case !st.Mode().IsRegular():
		return nil, fmt.Errorf("%s is not a regular file (give the file itself, not a symbolic link)", p)
	}
	f, err := os.OpenFile(p, os.O_RDONLY|noFollow|nonBlock, 0)
	if err != nil {
		return nil, err
	}
	st, err = f.Stat()
	switch {
	case err != nil:
	case !st.Mode().IsRegular():
		err = fmt.Errorf("%s is not a regular file", p)
	case st.Mode().Perm()&0o007 != 0:
		err = fmt.Errorf("%s has mode %04o (open to everyone): chmod 600 it", p, st.Mode().Perm())
	}
	if err != nil {
		_ = f.Close()
		return nil, err
	}
	return f, nil
}

// readAuthKey is an auth key file's key, never empty.
func readAuthKey(p string) ([]byte, error) {
	f, err := openAuthKey(p)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, maxAuthKey+1))
	switch {
	case err != nil:
	case len(b) > maxAuthKey:
		err = fmt.Errorf("%s is larger than a tailnet auth key", p)
	case len(bytes.TrimSpace(b)) == 0:
		err = fmt.Errorf("%s is empty", p)
	}
	if err != nil {
		clear(b)
		return nil, err
	}
	return b, nil
}

// tailnetKeys are the operator's tailnet auth key and varlatchd's copy of
// it, each nil when it is not there (the operator's may be gone once it was
// copied, and is the copy itself when that is the file they named). Both are
// judged as openAuthKey does, and two that differ are refused. The caller
// clears them.
func (r *run) tailnetKeys(a Answers) (own, copied []byte, err error) {
	copied, err = readAuthKey(r.path(TailnetAuthKey))
	switch {
	case errors.Is(err, fs.ErrNotExist):
		copied, err = nil, nil
	case err != nil:
		return nil, nil, err
	}
	if filepath.Clean(a.TailnetAuthKeyFile) == TailnetAuthKey {
		if copied == nil {
			err = fmt.Errorf("%s does not exist", TailnetAuthKey)
		}
		return nil, copied, err
	}
	own, err = readAuthKey(r.path(a.TailnetAuthKeyFile))
	switch {
	case errors.Is(err, fs.ErrNotExist) && copied != nil:
		return nil, copied, nil
	case err == nil && copied != nil && !bytes.Equal(bytes.TrimSpace(own), bytes.TrimSpace(copied)):
		err = fmt.Errorf("%s holds another key than %s: remove the one that is not this node's, then run setup again", TailnetAuthKey, a.TailnetAuthKeyFile)
	}
	if err != nil {
		clear(own)
		clear(copied)
		return nil, nil, err
	}
	return own, copied, nil
}

// tailnetKey gives varlatchd its copy of the tailnet auth key, in
// /etc/varlatch (root:varlatch, 0640): the operator's own file is wherever
// they keep it, often where the service's user cannot look, and that user
// and its group did not exist when it was written. A copy is made once, and
// never over another key. Its owner and mode are set on the file opened and
// judged, never by its name.
func (r *run) tailnetKey(gid int) error {
	a, dest := r.j.Answers, r.path(TailnetAuthKey)
	if a.Ingress != Tailnet || r.j.Done["config"] != "" {
		return nil
	}
	own, copied, err := r.tailnetKeys(a)
	defer clear(own)
	defer clear(copied)
	if err != nil {
		return &UsageError{"setup: --tailnet-auth-key-file: " + err.Error()}
	}
	if copied == nil {
		if err := createPrivate(dest, own); err != nil {
			return fmt.Errorf("setup: writing %s: %w", TailnetAuthKey, err)
		}
		if err := r.o.Say("Copied the tailnet auth key to " + TailnetAuthKey + " (root:" + User + ", 0640), which setup removes once the node has joined. varlatchd never reads your own file: delete it, unless you keep the key for a restore or a migration (they need a reusable key)."); err != nil {
			return err
		}
	}
	f, err := openAuthKey(dest)
	if err != nil {
		return fmt.Errorf("setup: the tailnet auth key: %w", err)
	}
	defer f.Close()
	if err := r.h.ChownFile(f, 0, gid); err != nil {
		return err
	}
	return f.Chmod(0o640)
}

// secretFileMode checks a credential file as varlatchd reads one, without
// reading it: there, a regular file and no symbolic link, readable by its
// owner alone (0600 or tighter). Setup runs on Linux only (host_other.go's
// SystemHost refuses everything elsewhere), so the mode is a Unix one.
func secretFileMode(p string) error {
	st, err := os.Lstat(p)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return fmt.Errorf("%s does not exist", p)
	case err != nil:
		return err
	case st.Mode()&fs.ModeSymlink != 0:
		return fmt.Errorf("%s is a symbolic link: give the regular file itself", p)
	case !st.Mode().IsRegular():
		return fmt.Errorf("%s is not a regular file", p)
	case st.Mode().Perm()&0o077 != 0:
		return fmt.Errorf("%s has mode %04o (accessible to group or others): tighten it to 0600, as varlatchd requires", p, st.Mode().Perm())
	}
	return nil
}

func jsonName(flag string) string {
	parts := strings.Split(flag, "-")
	for i := 1; i < len(parts); i++ {
		parts[i] = strings.ToUpper(parts[i][:1]) + parts[i][1:]
	}
	return strings.Join(parts, "")
}

// CloudComingSoon is what the wizard says when a hosted choice is picked
// while Varlatch Cloud is not open.
const CloudComingSoon = "Varlatch Cloud, our hosted off-site backup, isn't open yet. See https://varlatch.com/cloud to hear when it opens."

// askValid is AskValid with this run's questions.
func (r *run) askValid(question string, typed func(string) string, check func(string) error) (string, error) {
	return AskValid(r.o.Ask.Text, r.o.Say, question, typed, check)
}

// AskValid asks until the answer, read as typed, passes the check, and says
// what is wrong with one that does not: a typing mistake never ends the
// command that asks. varlatch login asks for its server with it too.
func AskValid(ask func(question, defaultValue string) (string, error), say func(string) error, question string, typed func(string) string, check func(string) error) (string, error) {
	for {
		v, err := ask(question, "")
		if err != nil {
			return "", err
		}
		v = typed(v)
		wrong := check(v)
		if wrong == nil {
			return v, nil
		}
		if err := say("That does not work: " + wrong.Error() + "."); err != nil {
			return "", err
		}
	}
}

// ask asks one question.
func (r *run) ask(a *Answers, question string) error {
	switch question {
	case "ingress":
		modes := []string{Public, Proxy, Localhost, Tailnet}
		i, err := r.o.Ask.Choose("How do people reach Varlatch?", []string{
			"A public domain: varlatchd serves HTTPS itself, with a Let's Encrypt certificate",
			"My own reverse proxy, in front of varlatchd's plain listener on this host",
			"This machine only: http://localhost",
			"A tailnet: varlatchd joins it as its own node",
		}, 0)
		if err != nil {
			return err
		}
		a.Ingress = modes[i]
		if a.Ingress == Public {
			email, err := r.askValid("Email address for the certificate authority's notices (empty for none)", strings.TrimSpace, func(v string) error {
				if v != "" && !emailAddress.MatchString(v) {
					return errors.New("must be an email address, or empty for none")
				}
				return nil
			})
			if err != nil {
				return err
			}
			a.ACMEEmail = email
		}
	case "public-url":
		what := "The address people open, such as https://varlatch.example.com"
		if a.Ingress == Tailnet {
			if err := r.o.Say("People open the dashboard through a proxy of yours in front of " + DefaultListen + " (tailscale serve is one), or through a tunnel to it as http://localhost:8686; the tailnet node serves the API."); err != nil {
				return err
			}
			what = "The address people open, such as https://varlatch.<your tailnet>.ts.net"
		}
		v, err := r.askValid(what, TypedAddress, func(v string) error {
			if v == "" {
				return errors.New("setup needs an address here")
			}
			return checkPublicURL(a.Ingress, v)
		})
		if err != nil {
			return err
		}
		a.PublicURL = v
	case "tailnet-auth-key-file":
		v, err := r.o.Ask.Text("The file holding a tailnet auth key for the node (copied to "+TailnetAuthKey+" for varlatchd, never shown)", "")
		if err != nil {
			return err
		}
		a.TailnetAuthKeyFile = v
	case "tailnet-https-port":
		on, err := r.o.Ask.Confirm("Let the dashboard read tailnet-protected values, over HTTPS on the tailnet (port "+DefaultTailnetHTTPSPort+")?", false)
		if err != nil {
			return err
		}
		a.TailnetHTTPSPort = Off
		if on {
			a.TailnetHTTPSPort = DefaultTailnetHTTPSPort
		}
	case "backups":
		// Varlatch Cloud is not open yet: the hosted choices say so and
		// ask again. --backups hosted still takes it.
		for {
			i, err := r.o.Ask.Choose("Where do backups go?", []string{
				"On this host only: copy the archives off it yourself",
				"To an off-server bucket (S3, B2 or compatible)",
				"To Varlatch Cloud, our hosted off-site backup (coming soon)",
				"To a bucket and to Varlatch Cloud (coming soon)",
			}, 0)
			if err != nil {
				return err
			}
			if i < 2 {
				a.Backups = []string{"host", "bucket"}[i]
				if a.Backups == "host" {
					return r.o.Say(HostBackupsOnly)
				}
				break
			}
			if err := r.o.Say(CloudComingSoon); err != nil {
				return err
			}
		}
	case "backup-destinations-file":
		v, err := r.o.Ask.Text("Existing destinations file (press Enter to set up a bucket now)", "")
		if err != nil {
			return err
		}
		if v == "" {
			r.newBucket = true
			v = bucketDestinations
		}
		a.BackupDestinationsFile = v
	}
	return nil
}

// user: the varlatch system user. One that exists already must be a system
// account (no login shell, a uid in the system range, in no group but its
// own: systemd gives varlatchd every supplementary group, docker's or
// wheel's included) unless the operator says to use it anyway
// (--accept-existing-user): varlatchd runs as it and owns the
// installation's data. Once the step is done, a rerun asks no more.
func (r *run) user() error {
	uid, _, found, err := r.h.LookupUser(User)
	if err != nil {
		return err
	}
	if !found {
		if err := r.o.Say("Creating the system user " + User + "."); err != nil {
			return err
		}
		return r.h.CreateUser(User)
	}
	if r.j.Done["user"] != "" {
		return nil
	}
	shell, err := r.h.LoginShell(User)
	if err != nil {
		return err
	}
	if uid == 0 {
		return fmt.Errorf("setup: the user %s exists with uid 0, root's: varlatchd never runs as root; remove or rename that user", User)
	}
	var notes []string
	switch base := path.Base(shell); {
	case shell == "":
		notes = append(notes, "it has no login shell set, so it logs in with /bin/sh")
	case base != "nologin" && base != "false":
		notes = append(notes, "its login shell is "+shell)
	}
	if most := r.h.SysUIDMax(); uid > most {
		notes = append(notes, fmt.Sprintf("its uid %d is above the system accounts' range (SYS_UID_MAX %d)", uid, most))
	}
	groups, err := r.h.SupplementaryGroups(User)
	if err != nil {
		return err
	}
	if len(groups) > 0 {
		notes = append(notes, "it is in the groups "+strings.Join(groups, ", ")+", which varlatchd would run with")
	}
	if len(notes) == 0 {
		return nil
	}
	what := "the user " + User + " exists and is not a system account: " + strings.Join(notes, "; ")
	if !r.o.AcceptExistingUser {
		return fmt.Errorf("setup: %s. varlatchd runs as it and owns the installation's data: if that account is meant for it, run setup again with --accept-existing-user; otherwise remove or rename it", what)
	}
	return r.o.Say("Using the existing user " + User + " as --accept-existing-user says, although " + what + ".")
}

// dataDir: /var/lib/varlatch, the user's, 0700, made before the probe
// measures its disk. A directory that holds a database setup did not make
// is refused: that is a restore (setup --restore, slice 6.4c).
func (r *run) dataDir() error {
	uid, gid, _, err := r.h.LookupUser(User)
	if err != nil {
		return err
	}
	dir := r.path(DataDir)
	if r.j.Done["data-dir"] == "" {
		if _, err := os.Stat(filepath.Join(dir, "varlatch.db")); err == nil {
			return fmt.Errorf("setup: %s already holds a database setup did not make: a restore is `varlatch setup --restore <archive>`; nothing was changed", DataDir)
		}
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		return err
	}
	return r.h.Chown(dir, uid, gid)
}

// probe: the data directory's fsync p99 against Decision 2's 10 ms, before
// the database is placed there; a slow disk is said with its measure, and
// setup continues only when the operator accepts.
func (r *run) probe(ctx context.Context) error {
	if p := r.j.Probe; p != nil && (p.Pass || p.Accepted) {
		return nil
	}
	if err := r.o.Say("Measuring the data directory's disk (5 seconds)."); err != nil {
		return err
	}
	res, err := r.h.Probe(ctx, r.path(DataDir))
	slow := errors.Is(err, diskprobe.ErrTooFewSamples)
	if err != nil && !slow {
		if errors.Is(err, diskprobe.ErrUnnamed) {
			return r.o.Say("The disk could not be measured on this filesystem; setup continues.")
		}
		return fmt.Errorf("setup: the fsync probe: %w", err)
	}
	rec := &ProbeRecord{AppendP99Ms: ms(res.Append.P99), RewriteP99Ms: ms(res.Rewrite.P99), Pass: res.Pass && !slow}
	r.j.Probe = rec
	if rec.Pass {
		return r.o.Say("The disk: " + res.String() + ".")
	}
	measure := res.String()
	if slow {
		measure = err.Error()
	}
	if err := r.o.Say("The data directory's disk is slow: " + measure + ". Every write waits for its fsync; network block storage is not supported."); err != nil {
		return err
	}
	accepted := r.o.AcceptSlowDisk
	if !accepted && r.o.Ask != nil {
		if accepted, err = r.o.Ask.Confirm("Continue on this disk anyway?", false); err != nil {
			return err
		}
	}
	if !accepted {
		_ = r.saveJournal()
		return fmt.Errorf("setup: the data directory's disk is slower than 10 ms at p99 (%s); put it on a faster disk, or run setup again with --accept-slow-disk", measure)
	}
	rec.Accepted = true
	return nil
}

// removeLeftovers removes from /etc/varlatch the temporary files a run
// that ended mid-write left (stagedName's: "." + one of the files setup
// writes there + "." + 12 hex digits + ".tmp", regular files only), and
// says how many. Nothing else there is touched.
func (r *run) removeLeftovers() error {
	dir := r.path(EtcDir)
	entries, err := os.ReadDir(dir)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	removed := 0
	for _, e := range entries {
		// The configuration's staged copy (config's ".setup") too: a run
		// killed between its write and its rename leaves it, and the next
		// writes it anew, but a run never repeated would keep it.
		if !e.Type().IsRegular() || !isStagedName(e.Name()) && e.Name() != filepath.Base(ConfigFile)+".setup" {
			continue
		}
		p := filepath.Join(dir, e.Name())
		if r.j.BucketStage != "" && (p == r.stagedBucketFile(bucketCredentials) || p == r.stagedBucketFile(bucketDestinations)) {
			continue
		}
		if err := os.Remove(p); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return err
		}
		removed++
	}
	if removed == 0 {
		return nil
	}
	if err := syncDir(dir); err != nil {
		return err
	}
	noun := "files"
	if removed == 1 {
		noun = "file"
	}
	return r.o.Say(fmt.Sprintf("Removed %d temporary %s an interrupted run left in %s.", removed, noun, EtcDir))
}

func ms(d time.Duration) float64 { return float64(d.Microseconds()) / 1000 }

// keys: the Root KEK and the backup key, made once: a key file setup made
// is never replaced; one the journal says it made but that is gone stops
// setup (the copies are the operator's to restore).
func (r *run) keys(ctx context.Context) error {
	if err := r.removeLeftovers(); err != nil {
		return err
	}
	if r.j.Restore != nil {
		if err := r.restoreKeys(ctx); err != nil {
			return err
		}
		return r.loadEncrypted()
	}
	for _, k := range []struct{ name, path string }{{"the Root KEK", RootKEK}, {"the backup key", BackupKey}} {
		at, err := r.keyFile(k.path)
		switch {
		case at != "" && r.j.Done["keys"] == "":
			// Not made by a run this journal knows of: said, so that an
			// operator who did not expect it can stop. One another machine
			// encrypted does not open, and nothing would start on it.
			key, err := r.readKey(ctx, k.path)
			clear(key)
			if err != nil {
				return err
			}
			if err := r.o.Say("Kept the existing " + strings.TrimPrefix(k.name, "the ") + " at " + at + "."); err != nil {
				return err
			}
			continue
		case at != "":
			continue
		case err != nil:
			return err
		case r.j.Done["keys"] != "":
			return fmt.Errorf("setup: %s (%s) it made is gone; put it back from your copy before running setup again, or the installation's data cannot be read", k.name, k.path)
		}
		if err := os.MkdirAll(r.path(EtcDir), 0o750); err != nil {
			return err
		}
		key := make([]byte, 32)
		if _, err := rand.Read(key); err != nil {
			return err
		}
		text := make([]byte, hex.EncodedLen(len(key))+1)
		hex.Encode(text, key)
		text[len(text)-1] = '\n'
		clear(key)
		err = r.createKey(ctx, k.path, text, "Made "+k.name)
		clear(text)
		if err != nil {
			return err
		}
	}
	return r.loadEncrypted()
}

// keyCopies: interactively, the two keys on the terminal, once; without a
// terminal, written to the files the operator named, 0600, never over
// another file.
func (r *run) keyCopies(ctx context.Context) error {
	if r.j.Done["key-copies"] != "" {
		return nil
	}
	if r.j.Restore != nil {
		return r.o.Say("The keys are the ones you gave: setup shows them nowhere and writes no copy.")
	}
	kek, err := r.readKey(ctx, RootKEK)
	if err != nil {
		return err
	}
	defer clear(kek)
	bek, err := r.readKey(ctx, BackupKey)
	if err != nil {
		return err
	}
	defer clear(bek)
	if r.o.Ask != nil && r.o.ShowKeys != nil {
		if err := r.o.ShowKeys(bytes.TrimSpace(kek), bytes.TrimSpace(bek)); err != nil {
			return err
		}
		return r.pasteBack(kek, bek)
	}
	if r.o.RootKEKOut == "" || r.o.BackupKeyOut == "" {
		return fmt.Errorf("%w: without a terminal the keys are written to files you name: give --root-kek-out <file> and --backup-key-out <file>", ErrNotAnswered)
	}
	for _, c := range []struct {
		out string
		key []byte
	}{{r.o.RootKEKOut, kek}, {r.o.BackupKeyOut, bek}} {
		if err := copyPrivate(c.out, c.key); err != nil {
			return err
		}
	}
	return r.o.Say("Wrote copies of the Root KEK to " + r.o.RootKEKOut + " and of the backup key to " + r.o.BackupKeyOut + " (0600): store them off this host, then delete them.")
}

// RenderConfig is varlatchd.conf for the answers: the same answers make the
// same file, byte for byte. No key and no key file: the unit hands the
// keys over as credentials (root_kek_file and backup_key_file default to
// them).
func RenderConfig(a Answers) []byte {
	var b strings.Builder
	b.WriteString("# varlatchd.conf, written by `varlatch setup` (its answers: " + Journal + ").\n")
	kek, bek := RootKEK, BackupKey
	if a.protection() != nil {
		kek, bek = credPath(kek), credPath(bek)
	}
	b.WriteString("# The keys are the unit's credentials (" + kek + ", " + bek + "); none is named here.\n")
	set := func(name, value string) {
		if value != "" {
			b.WriteString(name + " = " + value + "\n")
		}
	}
	set("listen", a.Listen)
	set("public_url", a.PublicURL)
	set("trusted_proxies", a.TrustedProxies)
	if a.Ingress == Public {
		set("listen_https", a.ListenHTTPS)
		set("listen_http_redirect", a.ListenHTTPRedirect)
		set("acme_email", a.ACMEEmail)
		set("acme_ca", a.ACMECA)
		set("acme_ca_root", a.ACMECARoot)
	}
	if a.Ingress == Tailnet {
		set("tailnet", "on")
		set("tailnet_hostname", a.TailnetHostname)
		set("tailnet_tags", a.TailnetTags)
		set("tailnet_port", a.TailnetPort)
		set("tailnet_auth_key_file", a.TailnetAuthKeyFile)
		set("tailnet_control_url", a.TailnetControlURL)
		if a.TailnetHTTPSPort != Off {
			set("tailnet_https_port", a.TailnetHTTPSPort)
		}
	}
	if a.HasBucket() {
		set("backup_destinations_file", a.BackupDestinationsFile)
		set("backup_destination", a.BackupDestination)
	}
	return []byte(b.String())
}

// config: varlatchd.conf (0640, root:varlatch), checked by varlatchd before
// it is put in place. A file already there is kept as it is (an operator's
// edit is theirs).
func (r *run) config() error {
	// /etc/varlatch: root's, readable by the service's group only (the
	// unit's user reads the configuration; the keys stay root's alone).
	_, gid, _, err := r.h.LookupUser(User)
	if err != nil {
		return err
	}
	if !r.keepEtc {
		etc := r.path(EtcDir)
		if err := os.Chmod(etc, 0o750); err != nil {
			return err
		}
		if err := r.h.Chown(etc, 0, gid); err != nil {
			return err
		}
	}
	if err := r.installBucket(gid); err != nil {
		return err
	}
	if err := r.tailnetKey(gid); err != nil {
		return err
	}
	answers := r.j.Answers
	if answers.Ingress == Tailnet {
		// varlatchd's copy, made above (or removed since the node joined).
		answers.TailnetAuthKeyFile = TailnetAuthKey
	}
	want := append(RenderConfig(answers), r.configExtra...)
	p := r.path(ConfigFile)
	got, err := os.ReadFile(p)
	switch {
	case err == nil && bytes.Equal(got, want):
		return nil
	case err == nil && answers.Backups == "hosted" && bytes.Equal(withoutSelection(got), want):
		// pair named the hosted destination (pair.go).
		return nil
	case err == nil:
		return r.o.Say("Kept " + ConfigFile + " as it is: it differs from what setup would write.")
	case !errors.Is(err, fs.ErrNotExist):
		return err
	}
	staged := p + ".setup"
	if err := writeStaged(staged, want, 0o640); err != nil {
		return err
	}
	if err := r.h.Chown(staged, 0, gid); err != nil {
		_ = os.Remove(staged)
		return err
	}
	if msg, err := r.h.CheckConfig(staged); err != nil || msg != "" {
		_ = os.Remove(staged)
		if err != nil {
			return err
		}
		return &UsageError{"setup: varlatchd refuses the configuration these answers make: " + msg}
	}
	if err := os.Rename(staged, p); err != nil {
		return err
	}
	return syncDir(filepath.Dir(p))
}

// unit: the varlatchd unit enabled and started; an active unit is left
// running (a rerun restarts nothing).
func (r *run) unit() error {
	if _, err := os.Stat(r.path(UnitFile)); err != nil {
		return fmt.Errorf("setup: %s is not installed: install.sh --server installs it", UnitFile)
	}
	if out, err := r.h.Systemctl("is-active", Unit); err == nil && strings.TrimSpace(out) == "active" {
		return nil
	}
	if err := r.o.Say("Starting " + Unit + "."); err != nil {
		return err
	}
	if out, err := r.h.Systemctl("daemon-reload"); err != nil {
		return fmt.Errorf("setup: systemctl daemon-reload: %v %s", err, oneLine(out))
	}
	if out, err := r.h.Systemctl("enable", "--now", Unit); err != nil {
		return fmt.Errorf("setup: systemctl enable --now %s: %v %s (journalctl -u varlatchd says why)", Unit, err, oneLine(out))
	}
	return nil
}

// ready: the installation answers /readyz on its plain listener.
func (r *run) ready(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	if err := r.h.Ready(ctx, r.j.Answers.Listen); err != nil {
		return fmt.Errorf("setup: varlatchd did not become ready on %s: %w (journalctl -u varlatchd says why)", r.j.Answers.Listen, err)
	}
	return r.o.Say("varlatchd is ready on " + r.j.Answers.Listen + " (" + r.j.Answers.PublicURL + ").")
}

func oneLine(s string) string {
	s = strings.Join(strings.Fields(s), " ")
	if len(s) > 300 {
		s = s[:300]
	}
	return s
}
