// SPDX-License-Identifier: AGPL-3.0-or-later

package daemon

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/varlatch/varlatch/go/lib/backup"
	"github.com/varlatch/varlatch/go/lib/backup/hosted"
	"github.com/varlatch/varlatch/go/lib/clouddir"
	"github.com/varlatch/varlatch/go/lib/replica"
	"github.com/varlatch/varlatch/go/lib/watch"
	"github.com/varlatch/varlatch/go/server/backups"
	"github.com/varlatch/varlatch/go/server/config"
	"github.com/varlatch/varlatch/go/server/replication"
	"github.com/varlatch/varlatch/go/server/watcher"
)

// `varlatchd admin cloud connect` connects this server to Varlatch Cloud
// with one code: hosted backup (backup pair), replication (replication
// enable) and the offline watcher (watcher pair), then a first backup. The
// service sees the two pairings and nothing new.

const (
	cloudUsage = "Usage: varlatchd admin cloud connect [--no-backup] [--endpoint <https origin>] [--watcher-endpoint <https origin>] [--name <name>] [--archive-store <origin>,<region>,<bucket>] (it asks for the code, or reads it from standard input)"
	// connectRecordFile is the last connect's record, beside varlatchd.conf
	// (or in the managed container's cloud directory).
	connectRecordFile = "cloud-connect.json"
	connectLockFile   = "cloud-connect.lock"
	// exitBackupsOnly: backups are connected and something else is not
	// (setup goes on: cmd/varlatch/internal/setup/pair.go).
	exitBackupsOnly = 3
)

// cloudCode is a Pairing Code's and a Watcher Pairing Code's random parts.
var cloudCode = regexp.MustCompile(`^vlcc_([A-Za-z0-9_-]{43})([A-Za-z0-9_-]{43})$`)

// connectRecord says which code the last connect used (its SHA-256, never the
// code) and what it has done. A half is connected by that code only while the
// credential in use is from the redemption recorded here.
type connectRecord struct {
	CodeSHA256 string `json:"codeSha256"`
	// The redemptions of its two halves, "" until their credentials are
	// installed.
	Backups    string `json:"backups,omitempty"`
	Monitoring string `json:"monitoring,omitempty"`
	// Replication turned on, the first backup made, and everything that was
	// asked for.
	Replication bool `json:"replication,omitempty"`
	Backup      bool `json:"backup,omitempty"`
	Done        bool `json:"done,omitempty"`
}

type connectOptions struct {
	pairOptions
	watcherEndpoint string
	noBackup        bool
}

func cloudArgs(rest []string) (o connectOptions, msg string) {
	if len(rest) == 0 || rest[0] != "connect" {
		return o, cloudUsage
	}
	var pair []string
	for i := 1; i < len(rest); i++ {
		switch {
		case rest[i] == "--no-backup":
			o.noBackup = true
		case rest[i] == "--watcher-endpoint" && i+1 < len(rest):
			origin, err := watch.Origin(rest[i+1])
			if err != nil {
				return o, cloudUsage
			}
			o.watcherEndpoint = origin
			i++
		default:
			pair = append(pair, rest[i])
		}
	}
	if o.pairOptions, msg = pairArgs(pair, false); msg != "" {
		return o, cloudUsage
	}
	if o.watcherEndpoint == "" {
		// Another service's code is never sent to the default watcher.
		if o.endpoint != backup.DefaultHostedEndpoint {
			return o, "varlatchd admin cloud connect: --endpoint names another service: give its --watcher-endpoint too; nothing was sent"
		}
		o.watcherEndpoint = defaultWatcherEndpoint
	}
	return o, ""
}

// connectAsRoot is whether this user may connect the server: root, or a
// managed container's one user (tests replace it).
var connectAsRoot = func() bool { return clouddir.Managed() || adminAsRoot() }

// Asking on the terminal that is standard input (tests replace them).
var (
	askCloudCode = func(stderr io.Writer) (code []byte, terminal bool, err error) {
		answers, terminal, err := readSecretLines(stderr, "Paste the code from Add a server in the portal (it is not shown): ")
		if err != nil || !terminal {
			return nil, terminal, err
		}
		return answers[0], true, nil
	}
	askYes = func(stderr io.Writer, question string) bool {
		fmt.Fprint(stderr, question+" [y/N] ")
		line, _ := bufio.NewReader(os.Stdin).ReadString('\n')
		return slices.Contains([]string{"y", "yes"}, strings.ToLower(strings.TrimSpace(line)))
	}
)

// readCloudCode is the two codes in the pasted one, and its SHA-256.
func readCloudCode(stderr io.Writer) (pairing, watching []byte, sum string, terminal bool, err error) {
	raw, terminal, err := askCloudCode(stderr)
	if err == nil && !terminal {
		raw, err = io.ReadAll(io.LimitReader(adminStdin(), 4<<10))
	}
	defer clear(raw)
	if err != nil {
		return nil, nil, "", terminal, err
	}
	code := bytes.TrimSpace(raw)
	m := cloudCode.FindSubmatch(code)
	if m == nil {
		return nil, nil, "", terminal, errors.New("paste the code from Add a server in the portal (it starts with vlcc_); nothing was sent")
	}
	h := sha256.Sum256(code)
	return append([]byte("vlbp_"), m[1]...), append([]byte("vlwp_"), m[2]...), hex.EncodeToString(h[:]), terminal, nil
}

func runCloudConnect(cfg *config.Config, configPath string, rest []string, stdout, stderr io.Writer) int {
	if abs, err := filepath.Abs(configPath); err == nil {
		configPath = abs
	}
	fail := func(err error) int {
		fmt.Fprintf(stderr, "varlatchd admin cloud connect: %s\n", err)
		return ExitFailure
	}
	o, msg := cloudArgs(rest)
	if msg != "" {
		fmt.Fprintln(stderr, msg)
		return 64
	}
	// Everything that can be refused here is, before the code is used.
	asked := o
	host, err := connectHost(cfg, configPath, &o, stderr)
	if err != nil {
		return fail(err)
	}
	cfg = host.cfg
	dir := clouddir.Dir(filepath.Dir(configPath))
	// One connect at a time, from what it finds connected to the end.
	unlock, err := watcher.LockFile(dir, connectLockFile, 0)
	if errors.Is(err, watcher.ErrBusy) {
		err = errors.New("another cloud connect is running: wait for it to end; nothing was changed")
	}
	if err != nil {
		return fail(err)
	}
	defer unlock()
	if err := guardSecretsHook(); err != nil {
		return fail(fmt.Errorf("cannot keep the code out of core dumps (%v); nothing was changed", err))
	}
	pairing, watching, sum, terminal, err := readCloudCode(stderr)
	defer clear(pairing)
	defer clear(watching)
	if err != nil {
		return fail(err)
	}
	// Read after the prompt: a pair or unpair may have run while it waited.
	if cfg, err = config.LoadHost(configPath, config.HostEnv(os.Getenv, configPath, adminAsRoot())); err != nil {
		return fail(err)
	}
	o = asked
	if host, err = connectHost(cfg, configPath, &o, stderr); err != nil {
		return fail(err)
	}
	cfg = host.cfg
	backupsNow, monitoringNow, err := cloudConnections(host, o.name)
	if err != nil {
		return fail(err)
	}
	rec, err := readConnectRecord(dir)
	if err != nil {
		return fail(err)
	}
	again := rec.CodeSHA256 == sum
	if !again {
		if backupsNow != "" || monitoringNow != "" {
			const already = "this server is already connected to Varlatch Cloud"
			if !terminal {
				return fail(errors.New(already + ": run sudo varlatch admin cloud connect in a terminal to connect it again; nothing was changed"))
			}
			fmt.Fprintln(stderr, already+". Connecting it again moves its backups, replication and offline monitoring to the account this code is from, and uploads the whole database again.")
			if !askYes(stderr, "Connect it again?") {
				return fail(errors.New("nothing was changed"))
			}
		}
		// The record of a code that is in use stays until this code's
		// credential is about to be installed: refused, that code can still
		// finish what it has left.
		replacing := rec.Backups != "" && rec.Backups == backupsNow
		rec = connectRecord{CodeSHA256: sum}
		if !replacing {
			if err := writeConnectRecord(dir, rec); err != nil {
				return fail(fmt.Errorf("%w; nothing was sent", err))
			}
		}
	}
	// What this code has already connected is not paired again.
	_, unfinished := os.Lstat(filepath.Join(dir, backup.PairingFile))
	paired := again && rec.Backups != "" && backupsNow == rec.Backups && unfinished != nil
	watched := again && rec.Monitoring != "" && monitoringNow == rec.Monitoring
	// Only what this code turned on: another pairing's credential may still
	// be the running one.
	replicating := paired && rec.Replication && replicationOn(cfg, configPath)
	portal := portalAt(o.endpoint)
	if rec.Done && (rec.Backup || o.noBackup) && paired && watched && replicating &&
		replicationProblem(cfg, configPath, portal) == nil && watcherProblem(cfg, configPath) == nil {
		fmt.Fprintln(stdout, "This server is already connected to Varlatch Cloud with this code.")
		return ExitOK
	}

	why := func(err error) string { return cloudRefusal(err, portal) }
	var lines []string
	failed, restart := false, false
	line := func(what, state string, ok bool) {
		lines = append(lines, fmt.Sprintf("  %-20s%s", what, state))
		failed = failed || !ok
	}
	result := func(what string, err error, needsRestart bool) {
		switch {
		case err == nil:
			line(what, "on", true)
		case needsRestart:
			restart = true
			line(what, "saved, but not on yet: a restart is needed ("+restartHint()+")", false)
		default:
			line(what, "not on: "+why(err), false)
		}
	}

	fmt.Fprintln(stderr, "Connecting backups.")
	var activate error
	if paired {
		e, err := host.Entry(o.name)
		if err == nil && e == nil {
			err = errors.New("backups were unpaired meanwhile: run this again")
		}
		if err != nil {
			return fail(err)
		}
		var running bool
		if running, activate = host.Activate(!e.Additional); !running && activate == nil {
			activate = errNotRunning
		}
	} else {
		// An interrupted pairing with another code is finished first, which
		// reads no code: this code's own pairing is then still to do.
		used := false
		code := func() ([]byte, error) {
			used = true
			return hosted.ReadCode(pairing)
		}
		o.installing = func(redemption string) error {
			// What the previous pairing had does not count for this one.
			rec.Backups, rec.Replication, rec.Backup, rec.Done = redemption, false, false, false
			return writeConnectRecord(dir, rec)
		}
		before, other := pendingPairing(dir, pairing)
		p, err := pairHosted(cfg, configPath, o.pairOptions, code, stderr)
		if err == nil && other && !used {
			p, err = pairHosted(cfg, configPath, o.pairOptions, code, stderr)
		}
		if err != nil {
			undoRefused(dir, pairing, before, err)
			if cloudNotOpen(err, o.endpoint) {
				return fail(errors.New(cloudNotOpenMessage(err)))
			}
			return fail(fmt.Errorf("backups are not connected: %s\nReplication and offline monitoring need backups, so they were not tried.", why(err)))
		}
		if activate = p.res.ActivateErr; activate == nil && !p.res.Running {
			activate = errNotRunning
		}
	}
	result("Backups", activate, true)

	err = nil
	if !replicating {
		fmt.Fprintln(stderr, "Connecting replication.")
		if _, err = setReplication(cfg, configPath, true, o.name); err == nil && !replicationStarts(cfg, configPath) {
			err = errors.New("varlatchd does not replicate yet (varlatch admin replication status)")
		}
		if err == nil {
			rec.Replication = true
			if err := writeConnectRecord(dir, rec); err != nil {
				return fail(err)
			}
		}
	}
	if err == nil {
		err = replicationProblem(cfg, configPath, portal)
	}
	result("Replication", err, err != nil && strings.Contains(err.Error(), replicationReasonUnavailable))

	err = nil
	needsRestart := false
	if !watched {
		fmt.Fprintln(stderr, "Connecting offline monitoring.")
		var w pairedWatcher
		if w, err = pairWatcher(configPath, o.watcherEndpoint, func() ([]byte, error) { return bytes.Clone(watching), nil }, func(redemption string) error {
			rec.Monitoring = redemption
			return writeConnectRecord(dir, rec)
		}, stderr); err == nil {
			err, needsRestart = w.reloadErr, true
			if err == nil && !w.running {
				err = errNotRunning
			}
		}
	} else {
		// It may have been saved without varlatchd hearing of it. One it
		// knows the watcher service is not watching is not reloaded, which
		// would forget that until the next answer.
		st, ok := runningWatcher(cfg, configPath)
		if !ok || !st.Enabled || st.PairAgain != "" || st.CredentialProblem != "" || watcherUnwatched(st) == nil {
			needsRestart = true
			var running bool
			if running, err = watcherReload(cfg, configPath); err == nil && !running {
				err = errNotRunning
			}
		}
	}
	if err == nil {
		if err = watcherProblem(cfg, configPath); err != nil {
			needsRestart = false
		}
	}
	result("Offline monitoring", err, needsRestart)

	switch {
	case activate != nil || o.noBackup:
	case paired && rec.Backup:
		line("Backup", "made earlier with this code", true)
	default:
		fmt.Fprintln(stderr, "Making a backup. This can take a few minutes.")
		state, ok := cloudBackup(cfg, configPath, o.name)
		line("Backup", state, ok)
		rec.Backup = ok
		if err := writeConnectRecord(dir, rec); err != nil {
			return fail(err)
		}
	}

	// A caller that keeps only one stream of a failed command keeps stderr.
	out := stdout
	if failed {
		out = stderr
		fmt.Fprintln(out, "Not everything is connected:")
	} else {
		fmt.Fprintln(out, "This server is connected to Varlatch Cloud:")
	}
	fmt.Fprintln(out, strings.Join(lines, "\n"))
	fmt.Fprintln(out, "Check that both keys, the Root KEK and the backup key, are stored somewhere other than this server.")
	if !failed {
		rec.Done = true
		if err := writeConnectRecord(dir, rec); err != nil {
			return fail(err)
		}
		return ExitOK
	}
	if restart {
		fmt.Fprintln(out, "Restart, then run this again with the same code.")
	} else {
		fmt.Fprintln(out, "What is on stays on. To finish, run this again with the same code, or with a new one after an hour.")
	}
	if activate == nil {
		return exitBackupsOnly
	}
	return ExitFailure
}

// connectHost is the host connect changes, with the checks it must pass
// before the code is used. It gives o the name of the hosted destination
// this server already has.
func connectHost(cfg *config.Config, configPath string, o *connectOptions, stderr io.Writer) (*hostedHost, error) {
	switch {
	case clouddir.InImage() && !clouddir.Managed():
		return nil, errors.New("this container is not in managed mode: it needs releases = managed and a /var/lib/varlatch-runtime volume (docs/operations/upgrade.md, Moving an existing container to managed mode); nothing was changed")
	case !connectAsRoot():
		return nil, errors.New("run it as root (sudo varlatch admin cloud connect); nothing was changed")
	}
	cfg, err := cloudReady(cfg, configPath)
	if err != nil {
		return nil, err
	}
	if cfg.BackupKeyFile == "" {
		return nil, errors.New("this server has no backup key: set backup_key_file in varlatchd.conf first (docs/operations/backup.md); nothing was changed")
	}
	if !controlAnswers(cfg.DataDir, 2*time.Second) {
		return nil, errors.New("varlatchd is not running: start it, then run this again; nothing was changed")
	}
	host := newHostedHost(cfg, configPath, stderr)
	f, err := host.read()
	if err != nil {
		return nil, err
	}
	for _, name := range f.Names() {
		if o.name == defaultHostedName && f.IsHosted(name) {
			o.name = name
		}
	}
	if _, err := host.Additional(o.name); err != nil {
		return nil, err
	}
	return host, host.checkConf(watcherSettings...)
}

// cloudConnections names the pairings this server has by their redemptions,
// "" for none.
func cloudConnections(host *hostedHost, name string) (backups, monitoring string, err error) {
	e, err := host.Entry(name)
	if err != nil {
		return "", "", err
	}
	if e != nil {
		backups = "unreadable"
		if c, err := hosted.ReadCredentialFile(e.CredentialPath(host.file)); err == nil {
			backups = c.Pairing
		}
	}
	if w := host.cfg.Watcher; w != nil {
		monitoring = "unreadable"
		if pairing, err := watcherPairing(w.CredentialFile); err == nil {
			monitoring = pairing
		}
	}
	return backups, monitoring, nil
}

var errNotRunning = errors.New("varlatchd is not running")

// maxPendingBytes bounds an interrupted pairing's record.
const maxPendingBytes = 64 << 10

// pendingPairing is the record of an interrupted backup pairing in dir, nil
// for none, and whether it used another code than pairing.
func pendingPairing(dir string, pairing []byte) (raw []byte, other bool) {
	d, err := backup.OpenTrusted(dir)
	if err != nil {
		return nil, false
	}
	defer d.Close()
	if raw, _, err = d.Read(backup.PairingFile, maxPendingBytes); err != nil || raw == nil {
		return nil, false
	}
	return raw, !pendingOf(raw, pairing)
}

// pendingOf is whether raw records a pairing with the code pairing.
func pendingOf(raw, pairing []byte) bool {
	var p hosted.Pending
	sum := sha256.Sum256(pairing)
	return json.Unmarshal(raw, &p) == nil && p.CodeSHA256 == hex.EncodeToString(sum[:])
}

// undoRefused puts the pending record back as it was before a backup pairing
// with the code pairing, once the service has refused that code for good:
// nothing was paired, so the pairing in use is as it was, and before, another
// code's interrupted pairing, can still resume its redemption. After any
// other error (a lost answer) the record stays, since the service may have
// switched.
func undoRefused(dir string, pairing, before []byte, err error) {
	var f *hosted.Failure
	if !errors.As(err, &f) || f.Kind != hosted.KindError || !slices.Contains([]hosted.Code{hosted.NotEntitled, hosted.PairingInvalid}, f.Code) {
		return
	}
	d, err := backup.OpenTrusted(dir)
	if err != nil {
		return
	}
	defer d.Close()
	removed, err := d.RemoveIf(backup.PairingFile, maxPendingBytes, func(_ fs.FileInfo, raw []byte) bool { return pendingOf(raw, pairing) })
	if err == nil && removed && before != nil && !pendingOf(before, pairing) {
		d.Write(backup.PairingFile, before, 0o600, -1, -1)
	}
}

func readConnectRecord(dir string) (rec connectRecord, err error) {
	d, err := backup.OpenTrusted(dir)
	if err != nil {
		return rec, err
	}
	defer d.Close()
	raw, _, err := d.Read(connectRecordFile, 4<<10)
	if err != nil || json.Unmarshal(raw, &rec) != nil {
		return connectRecord{}, err // a damaged record is as none: the code is asked about again
	}
	return rec, nil
}

func writeConnectRecord(dir string, rec connectRecord) error {
	d, err := backup.OpenTrusted(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	b, _ := json.Marshal(rec)
	return d.Write(connectRecordFile, append(b, '\n'), 0o600, -1, -1)
}

// runningReplication is the running varlatchd's.
func runningReplication(cfg *config.Config, configPath string) (st replication.Status, ok bool) {
	var out, errb bytes.Buffer
	ok = routeRunning(cfg, filepath.Dir(configPath), []string{"replication", "status", "--json"}, &out, &errb) == ExitOK &&
		json.Unmarshal(out.Bytes(), &st) == nil
	return st, ok
}

// replicationOn is whether the running varlatchd replicates with a
// credential it can use.
func replicationOn(cfg *config.Config, configPath string) bool {
	st, ok := runningReplication(cfg, configPath)
	return ok && st.Enabled && st.Capture == "on" && !slices.Contains(st.Degraded, "credential")
}

// replicationProblem is why nothing is sent although replication is turned
// on, nil when it is, or when the service only asked to wait.
func replicationProblem(cfg *config.Config, configPath, portal string) error {
	st, ok := runningReplication(cfg, configPath)
	switch {
	case !ok:
		return errNotRunning
	case st.Shipping == "active":
		return nil
	}
	switch st.Reason {
	case replication.ReasonRateLimited, replication.ReasonCloudBrake, replication.ReasonCloudPressure, replication.ReasonCloudMaintenance, replication.ReasonCloudTransient:
		return nil
	}
	if words := refusalWords(strings.TrimSuffix(st.Reason, "_cloud"), portal); words != "" {
		return errors.New(words)
	}
	return fmt.Errorf("varlatchd has paused it: %s (varlatch admin replication status)", st.ReasonText)
}

// replicationStarts is replicationOn, given a moment for varlatchd to take it.
func replicationStarts(cfg *config.Config, configPath string) bool {
	for range 20 {
		if replicationOn(cfg, configPath) {
			return true
		}
		time.Sleep(250 * time.Millisecond)
	}
	return false
}

// watcherProblem is why the running varlatchd cannot use the pairing it has
// taken, nil when it can.
func watcherProblem(cfg *config.Config, configPath string) error {
	st, ok := runningWatcher(cfg, configPath)
	if !ok {
		return errNotRunning
	}
	switch {
	case !st.Enabled:
		return errors.New("varlatchd has not turned it on")
	case st.CredentialProblem != "":
		return errors.New(st.CredentialProblem)
	}
	return watcherUnwatched(st)
}

// runningWatcher is the running varlatchd's watcher status.
func runningWatcher(cfg *config.Config, configPath string) (st watcher.Status, ok bool) {
	var out, errb bytes.Buffer
	ok = routeRunning(cfg, filepath.Dir(configPath), []string{"watcher", "status", "--json"}, &out, &errb) == ExitOK &&
		json.Unmarshal(out.Bytes(), &st) == nil
	return st, ok
}

// watcherUnwatched is why varlatchd knows it is not watched, nil when it is
// or has no answer yet.
func watcherUnwatched(st watcher.Status) error {
	if st.Coverage == watcher.CoverageSuspended || st.Coverage == watcher.CoverageNotWatched {
		return errors.New(st.Why)
	}
	return nil
}

// cloudBackup makes a backup and says how its delivery to name went. One
// still being sent is not a failure: varlatchd goes on with it.
func cloudBackup(cfg *config.Config, configPath, name string) (state string, ok bool) {
	var out, errb bytes.Buffer
	routeRunning(cfg, filepath.Dir(configPath), []string{"backup", "run", "--json"}, &out, &errb)
	var r backups.Result
	_ = json.Unmarshal(out.Bytes(), &r)
	why := strings.TrimSpace(errb.String())
	for _, h := range r.Hosted {
		switch {
		case h.Destination != name:
			continue
		case h.PairAgain:
		case h.State == hosted.StateDelivered:
			return "made and delivered", true
		case h.Recorded && slices.Contains([]string{hosted.StateQueued, hosted.StateAccepted, hosted.StateUploaded, hosted.StatePending}, h.State):
			return "made; varlatchd is still sending it (varlatch admin backup status)", true
		}
		why = h.Error
	}
	if why == "" {
		why = r.HostedError
	}
	return "failed: " + why, false
}

// cloudComingSoon is what connect says while Varlatch Cloud is not open.
const cloudComingSoon = "Varlatch Cloud, our hosted off-site backup, isn't open yet. See https://varlatch.com/cloud to hear when it opens."

// comingSoonEndpoint is the service that is not open yet (a variable for
// tests).
var comingSoonEndpoint = backup.DefaultHostedEndpoint

// cloudNotOpen (remove when Cloud opens) is whether a failed pairing with the service at endpoint
// means Varlatch Cloud is not open: it is the default service, and it could
// not be reached or answered as something other than the service (a page,
// a redirect, another protocol). A refusal in the service's own words is
// not, and another service keeps its own error.
func cloudNotOpen(err error, endpoint string) bool {
	var h *hosted.Failure
	if endpoint != comingSoonEndpoint || !errors.As(err, &h) {
		return false
	}
	switch h.Kind {
	case hosted.KindRetry:
		return h.Reason != "cancelled"
	case hosted.KindMalformed, hosted.KindUnsupported:
		return true
	}
	return false
}

// cloudNotOpenMessage is cloudComingSoon with the closed reason the service
// could not be reached for, so a server whose own network is down gets a
// hint. Remove it, with cloudNotOpen, in the release that opens Cloud.
func cloudNotOpenMessage(err error) string {
	msg := cloudComingSoon + " Nothing was connected."
	var h *hosted.Failure
	if errors.As(err, &h) && h.Reason != "" {
		msg += " (Details: " + h.Reason + ". If this server's network is down, fix that first.)"
	}
	return msg
}

// portalAt says where the portal of the hosted backup service at endpoint is.
func portalAt(endpoint string) string {
	if endpoint == backup.DefaultHostedEndpoint {
		endpoint = "https://cloud.varlatch.com"
	}
	return "at " + endpoint + "/portal/"
}

// cloudRefusal is a refusal in words for the person connecting, else the
// error's own. portal is where the portal is ("at https://...").
func cloudRefusal(err error, portal string) string {
	const badCode = "the code is wrong, expired or used: get a new one from Add a server in the portal"
	var h *hosted.Failure
	var w *watch.Failure
	var r *replica.WireError
	words := ""
	switch {
	case errors.As(err, &h):
		words = refusalWords(h.DetailReason, portal)
		if words == "" && h.Kind == hosted.KindError && slices.Contains([]hosted.Code{hosted.PairingInvalid, hosted.PairingSuperseded}, h.Code) {
			words = badCode
		}
	case errors.As(err, &w):
		words = refusalWords(w.DetailReason, portal)
		if words == "" && w.Kind == watch.KindError && slices.Contains([]watch.Code{watch.PairingInvalid, watch.PairingSuperseded}, w.Code) {
			words = badCode
		}
	case errors.As(err, &r):
		words = refusalWords(r.Reason, portal)
	}
	if words == "" {
		return err.Error()
	}
	return words
}

// refusalWords is what one of the service's refusal reasons (NOT_ENTITLED's
// and PAIRING_INVALID's details.reason) means, "" for another.
func refusalWords(reason, portal string) string {
	switch reason {
	case "not_entitled":
		return "your account has no active plan: subscribe in the portal, " + portal
	case "trial_used":
		return "this server already had a free trial: subscribe in the portal, " + portal
	case "server_limit":
		return "all the servers in your plan are in use: add one in the portal, " + portal
	case "capacity":
		return "Varlatch Cloud is not taking new servers now: contact support"
	case "watcher_disabled":
		return "offline monitoring is not in your plan: see the portal, " + portal
	case "no_verified_contact":
		return "confirm your contact address first: sign in to the portal, " + portal
	case "needs_bound_code":
		return "this server was watched before: turn monitoring on from its page in the portal, " + portal
	case "replication_disabled":
		return "replication is turned off for this server, or not in your plan: turn it on in the portal, " + portal
	case "decommissioned":
		return "this server was decommissioned: get a new code from Add a server in the portal, " + portal
	}
	return ""
}
