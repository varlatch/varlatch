// SPDX-License-Identifier: AGPL-3.0-or-later

package daemon

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/varlatch/varlatch/go/lib/clouddir"
	"github.com/varlatch/varlatch/go/lib/storage"
	"github.com/varlatch/varlatch/go/lib/watch"
	"github.com/varlatch/varlatch/go/server/audit"
	"github.com/varlatch/varlatch/go/server/config"
	"github.com/varlatch/varlatch/go/server/jsvalue"
	"github.com/varlatch/varlatch/go/server/outbound"
	"github.com/varlatch/varlatch/go/server/watcher"
	"github.com/varlatch/varlatch/go/server/write"
)

// The offline watcher's client on this host (ADR-0072 Decisions 6 and 7):
//
//	varlatchd admin watcher pair [--endpoint <https origin>]   (the Watcher Pairing Code on standard input)
//	varlatchd admin watcher unpair
//	varlatchd admin watcher status [--json]
//
// and, internal, through the socket: `watcher _reload`, which makes the
// running varlatchd take varlatchd.conf's watcher settings again. pair and
// unpair run as root, refused otherwise, and stay root: they write root's
// files beside varlatchd.conf (the credential file, the pending records,
// the unpair record) and varlatchd.conf itself, never the data
// directory. One at a time: each holds the pairing lock
// (watcher.LockPairing) from reading varlatchd.conf again through the
// running varlatchd's reload.

// defaultWatcherEndpoint is the watcher service's origin.
const defaultWatcherEndpoint = "https://watch.varlatch.com"

const watcherUsage = "Usage: varlatchd admin watcher pair [--endpoint <https origin>] (the Watcher Pairing Code on standard input) | unpair | status [--json]"

// watcherArgs checks `watcher ...`: the operation and pair's endpoint.
func watcherArgs(rest []string) (op, endpoint string, asJSON bool, msg string) {
	if len(rest) == 0 {
		return "", "", false, watcherUsage
	}
	op = rest[0]
	args := rest[1:]
	switch {
	case op == "pair" && len(args) == 2 && args[0] == "--endpoint":
		origin, err := watch.Origin(args[1])
		if err != nil {
			return "", "", false, watcherUsage + " (--endpoint: " + err.Error() + ")"
		}
		return op, origin, false, ""
	case op == "pair" && len(args) == 0:
		return op, "", false, ""
	case op == "unpair" && len(args) == 0, op == "_reload" && len(args) == 0:
		return op, "", false, ""
	case op == "status" && len(args) == 0:
		return op, "", false, ""
	case op == "status" && len(args) == 1 && args[0] == "--json":
		return op, "", true, ""
	}
	return "", "", false, watcherUsage
}

// startWatcher makes the running varlatchd's watcher service and starts
// its loop on its own goroutine (it never blocks request handling): off
// until varlatchd.conf says watcher = on. It ends with ctx.
func startWatcher(ctx context.Context, env *hostEnv, b *backend) (*watcher.Service, <-chan struct{}, error) {
	svc, err := watcher.New(watcher.Options{
		StateDir:   env.cfg.DataDir,
		ServiceGID: os.Getgid(),
		Ready: func(ctx context.Context) bool {
			schema, kek, inst := b.Ready(ctx)
			return schema && kek && inst
		},
		Held:           func() bool { return env.admission != nil && env.admission.Held() },
		InstallationID: b.InstallationID,
		HTTP:           watcherHTTP,
		Log:            env.log,
		Record:         watcherRecord(env),
	})
	if err != nil {
		return nil, nil, err
	}
	if err := svc.Configure(env.cfg.Watcher); err != nil {
		// A bad address is config.Parse's to refuse; nothing else stops a
		// start.
		env.log.Warn("watcher: "+err.Error(), "purpose", outbound.Watcher)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		svc.Run(ctx)
	}()
	return svc, done, nil
}

// runWatcherOp is `watcher status` and `watcher _reload` in a host
// environment: the running daemon's, or offline (no watcher runs then).
func runWatcherOp(env *hostEnv, rest []string, stdout, stderr io.Writer) int {
	op, _, asJSON, msg := watcherArgs(rest)
	if msg != "" || op == "pair" || op == "unpair" {
		fmt.Fprintln(stderr, watcherUsage)
		return 64
	}
	if op == "_reload" {
		if env.watcher == nil || env.configPath == "" {
			return ExitOK
		}
		next, err := config.Load(env.configPath)
		if err == nil {
			err = next.CloudError
		}
		if err != nil {
			fmt.Fprintf(stderr, "varlatchd admin watcher _reload: varlatchd.conf was not taken (nothing changed): %v\n", err)
			return ExitFailure
		}
		if err := env.watcher.Configure(next.Watcher); err != nil {
			fmt.Fprintf(stderr, "varlatchd admin watcher _reload: %v\n", err)
			return ExitFailure
		}
		return ExitOK
	}
	var st watcher.Status
	running := env.watcher != nil
	if running {
		st = env.watcher.Status()
	} else {
		st = offlineWatcherStatus(env.cfg)
	}
	if asJSON {
		b, _ := json.Marshal(struct {
			Running bool `json:"running"`
			watcher.Status
		}{running, st})
		fmt.Fprintln(stdout, string(b))
		return ExitOK
	}
	printWatcherStatus(stdout, st, running)
	return ExitOK
}

// watcherRecord records the watcher's transitions in the installation's audit
// log, as installation.restore_resumed is written: no Organization, no actor.
func watcherRecord(env *hostEnv) func(context.Context, watcher.Event) error {
	if env.store == nil {
		return nil
	}
	return func(ctx context.Context, e watcher.Event) error {
		meta := jsvalue.Object{}
		for _, m := range e.Meta {
			meta = append(meta, jsvalue.Member{Key: m.Key, Value: m.Value})
		}
		w := &write.Writer{Store: env.store, Gates: env.gates}
		return w.Job(ctx, nil, func(ctx context.Context, tx *storage.Tx) error {
			_, err := audit.Record(ctx, tx, audit.Event{Type: e.Type, Decision: audit.Info, Metadata: meta})
			return err
		})
	}
}

// offlineWatcherStatus is watcher.OfflineStatus of cfg.
func offlineWatcherStatus(cfg *config.Config) watcher.Status {
	return watcher.OfflineStatus(cfg.Watcher, cfg.DataDir)
}

func printWatcherStatus(w io.Writer, st watcher.Status, running bool) {
	if !st.Enabled {
		fmt.Fprintln(w, "Watcher: off (varlatch admin watcher pair turns it on).")
		return
	}
	fmt.Fprintf(w, "Watcher: %s\n", st.Endpoint)
	if !running {
		fmt.Fprintln(w, "varlatchd is not running: no beat is sent.")
	} else {
		fmt.Fprintln(w, "This host:")
		fmt.Fprintf(w, "  ready: %s, held: %s\n", yesNo(st.Ready), yesNo(st.Held))
		fmt.Fprintf(w, "  last beat sent: %s\n", orNever(st.LastSent))
		fmt.Fprintf(w, "  last beat accepted: %s\n", orNever(st.LastAccepted))
		if st.LastError != "" {
			fmt.Fprintf(w, "  last failure: %s\n", st.LastError)
		}
		fmt.Fprintln(w, "The watcher service says:")
		switch {
		case st.PairAgain != "":
			fmt.Fprintf(w, "  not watched: pair again with varlatch admin watcher pair (%s)\n", st.PairAgain)
		case st.Monitoring == "":
			fmt.Fprintln(w, "  nothing yet")
		default:
			line := "  " + st.Monitoring
			if st.Reason != "" {
				line += " (" + st.Reason + ")"
			}
			if st.Warning != "" {
				line += "; warning: " + st.Warning
			}
			fmt.Fprintln(w, line)
		}
	}
	if st.CredentialProblem != "" {
		fmt.Fprintf(w, "Credential file: %s\n", st.CredentialProblem)
	}
	if st.CredentialMode != "" {
		fmt.Fprintf(w, "Credential file: %s\n", st.CredentialMode)
	}
	if !running {
		return
	}
	switch st.Coverage {
	case watcher.CoverageWatched:
		fmt.Fprintln(w, "Being watched.")
	case watcher.CoverageSuspended:
		fmt.Fprintf(w, "Not being watched now: %s.\n", st.Why)
	case watcher.CoverageUnknown:
		fmt.Fprintf(w, "Not known yet whether this server is being watched: %s (after 15 minutes without one, it is not).\n", st.Why)
	default:
		fmt.Fprintf(w, "This server is not being watched: %s.\n", st.Why)
	}
}

func yesNo(b bool) string {
	if b {
		return "yes"
	}
	return "no"
}

func orNever(s string) string {
	if s == "" {
		return "never since varlatchd started"
	}
	return s
}

// watcherReload makes a running varlatchd take the watcher's settings
// again; running is false when none answers.
func watcherReload(cfg *config.Config, configPath string) (running bool, err error) {
	if !controlAnswers(cfg.DataDir, 2*time.Second) {
		return false, nil
	}
	var out, errb bytes.Buffer
	if route(cfg, filepath.Dir(configPath), []string{"watcher", "_reload"}, &out, &errb) != ExitOK {
		return true, errors.New(strings.TrimSpace(errb.String()))
	}
	return true, nil
}

// readWatcherCode reads the Watcher Pairing Code from standard input
// (never an argument).
func readWatcherCode(stdin io.Reader) ([]byte, error) {
	raw, err := io.ReadAll(io.LimitReader(stdin, 4<<10))
	if err != nil {
		clear(raw)
		return nil, err
	}
	return raw, nil
}

// watcherLockWait is how long pair or unpair waits for another to end.
var watcherLockWait = 30 * time.Second

// watcherAsRoot refuses pair and unpair unless they run as root: they write
// root's files and varlatchd.conf, whoever owns the installation.
func watcherAsRoot(op string, stderr io.Writer) bool {
	if clouddir.Managed() || adminAsRoot() {
		return true
	}
	fmt.Fprintf(stderr, "varlatchd admin watcher %s: run it as root (sudo varlatch admin watcher %s); nothing was changed\n", op, op)
	return false
}

// watcherSettings are the settings pair makes and unpair removes.
var watcherSettings = []string{"watcher", "watcher_endpoint", "watcher_credential_file"}

// lockedWatcherConf takes the pairing lock and reads varlatchd.conf again
// under it: what another pair or unpair left is what this one starts
// from.
func lockedWatcherConf(configPath string) (*config.Config, func(), error) {
	if _, err := cloudReady(nil, configPath); err != nil {
		return nil, nil, err
	}
	unlock, err := watcher.LockPairing(clouddir.Dir(filepath.Dir(configPath)), watcherLockWait)
	if err != nil {
		return nil, nil, err
	}
	cfg, err := config.LoadHost(configPath, config.HostEnv(os.Getenv, configPath, adminAsRoot()))
	if err == nil {
		err = cfg.CloudError
	}
	if err != nil {
		unlock()
		return nil, nil, fmt.Errorf("varlatchd.conf cannot be read again (nothing was changed): %w", err)
	}
	return cfg, unlock, nil
}

func runWatcherPair(cfg *config.Config, configPath string, rest []string, stdin io.Reader, stdout, stderr io.Writer) int {
	if abs, err := filepath.Abs(configPath); err == nil {
		configPath = abs
	}
	fail := func(err error) int {
		fmt.Fprintf(stderr, "varlatchd admin watcher pair: %s\n", err.Error())
		return ExitFailure
	}
	_, endpoint, _, msg := watcherArgs(append([]string{"pair"}, rest...))
	if msg != "" {
		fmt.Fprintln(stderr, msg)
		return 64
	}
	if !watcherAsRoot("pair", stderr) {
		return ExitFailure
	}
	p, err := pairWatcher(configPath, endpoint, func() ([]byte, error) { return readWatcherCode(stdin) }, nil, stderr)
	if err != nil {
		return fail(watcherPairFailure(err))
	}
	fmt.Fprintf(stdout, "Paired with the watcher service at %s (credential generation %d).\n", p.origin, p.res.Generation)
	fmt.Fprintf(stdout, "Portal: %s\n", p.res.PortalURL)
	switch {
	case p.reloadErr != nil:
		fmt.Fprintf(stderr, "varlatchd admin watcher pair: the pairing is saved, but the running varlatchd did not take it (%s): %s\n", p.reloadErr, restartHint())
	case p.running:
		fmt.Fprintln(stdout, "varlatchd sends its heartbeats now.")
	default:
		fmt.Fprintln(stdout, "varlatchd sends its heartbeats once it starts.")
	}
	return ExitOK
}

// pairedWatcher is a pairing pairWatcher made: whether varlatchd runs, and
// why it did not take the pairing.
type pairedWatcher struct {
	res       watcher.PairResult
	origin    string
	running   bool
	reloadErr error
}

// pairWatcher pairs this host with the watcher service at endpoint (the
// configured one, else the default, when it is ""), as root. installed, when
// not nil, is told the redemption whose credential varlatchd.conf now names,
// while its pending record is still there.
func pairWatcher(configPath, endpoint string, readCode func() ([]byte, error), installed func(redemption string) error, stderr io.Writer) (p pairedWatcher, err error) {
	cfg, unlock, err := lockedWatcherConf(configPath)
	if err != nil {
		return p, err
	}
	defer unlock()
	if endpoint == "" && cfg.Watcher != nil {
		endpoint = cfg.Watcher.Endpoint
	}
	if endpoint == "" {
		endpoint = defaultWatcherEndpoint
	}
	host := newHostedHost(cfg, configPath, stderr)
	if err := host.checkConf(watcherSettings...); err != nil {
		return p, err
	}
	id, err := installationID(cfg, configPath)
	if err != nil {
		return p, err
	}
	code, err := readCode()
	defer clear(code)
	if err != nil {
		return p, err
	}
	client, err := watch.NewClient(endpoint, watcherHTTP(), time.Now)
	if err != nil {
		return p, err
	}
	// root's (the service reads it through its group): the owner is set
	// when this process can (a test's is its own).
	uid := -1
	if os.Geteuid() == 0 {
		uid = 0
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	p.origin = client.Origin()
	p.res, err = watcher.Pair(ctx, watcher.PairOptions{
		ConfigDir: clouddir.Dir(filepath.Dir(configPath)), Endpoint: endpoint, InstallationID: id, Code: code, Client: client, UID: uid, GID: host.gid,
		Install: func(path string) error {
			if err := host.editConf(map[string]string{"watcher": "on", "watcher_endpoint": endpoint, "watcher_credential_file": path}, nil); err != nil || installed == nil {
				return err
			}
			redemption, err := watcherPairing(path)
			if err != nil {
				return err
			}
			return installed(redemption)
		},
	})
	if err == nil {
		p.running, p.reloadErr = watcherReload(cfg, configPath)
	}
	return p, err
}

// watcherPairing is the redemption the credential file at path is from.
func watcherPairing(path string) (string, error) {
	raw, err := os.ReadFile(path)
	defer clear(raw)
	if err != nil {
		return "", err
	}
	c, err := watcher.ParseCredential(raw)
	return c.Pairing, err
}

// watcherHTTP makes the watcher's client, for the beats and pair (tests
// replace it).
var watcherHTTP = func() *http.Client { return outbound.WatcherClient(outbound.WatcherOptions{}) }

// watcherPairFailure says what a refused redemption means.
func watcherPairFailure(err error) error {
	var f *watch.Failure
	if errors.As(err, &f) {
		if words := refusalWords(f.DetailReason, "where you got the code"); words != "" {
			return errors.New(words)
		}
	}
	switch {
	case watch.Is(err, watch.PairingInvalid):
		return fmt.Errorf("the Watcher Pairing Code is wrong, expired or used: get a new one in the portal (%w)", err)
	case watch.Is(err, watch.NotEntitled):
		return fmt.Errorf("the service is not taking this pairing now; nothing was paired and the code stays usable: run pair again later with the same code (%w)", err)
	case watch.Is(err, watch.PairingSuperseded):
		return fmt.Errorf("this server was paired again since, and the newer pairing stands: get a new Watcher Pairing Code to pair this host (%w)", err)
	case errors.Is(err, watcher.ErrCode):
		return err
	}
	if f != nil && (f.Kind == watch.KindRetry || f.Kind == watch.KindMalformed || f.Code == watch.PairingStaleAttempt || f.Code == watch.RateLimited || f.Code == watch.Maintenance || f.Code == watch.Internal) {
		return fmt.Errorf("%w: run pair again with the same code; it resumes this pairing", err)
	}
	return err
}

// runWatcherUnpair ends the pairing on this host. It can be run again after
// any interruption: a credential file outside the fixed place is recorded
// before varlatchd.conf loses the watcher's settings, and the files are
// removed from the fixed place and that record.
func runWatcherUnpair(cfg *config.Config, configPath string, stdout, stderr io.Writer) int {
	if abs, err := filepath.Abs(configPath); err == nil {
		configPath = abs
	}
	fail := func(err error) int {
		fmt.Fprintf(stderr, "varlatchd admin watcher unpair: %s\n", err.Error())
		return ExitFailure
	}
	if !watcherAsRoot("unpair", stderr) {
		return ExitFailure
	}
	cfg, unlock, err := lockedWatcherConf(configPath)
	if err != nil {
		return fail(err)
	}
	defer unlock()
	configDir := clouddir.Dir(filepath.Dir(configPath))
	host := newHostedHost(cfg, configPath, stderr)
	path := ""
	if cfg.Watcher != nil {
		path = cfg.Watcher.CredentialFile
		if err := watcher.BeginUnpair(configDir, path); err != nil {
			return fail(err)
		}
		if err := host.editConf(nil, watcherSettings); err != nil {
			return fail(err)
		}
	}
	// varlatchd stops beating before the file goes.
	if _, err := watcherReload(cfg, configPath); err != nil {
		fmt.Fprintf(stderr, "varlatchd admin watcher unpair: the running varlatchd did not take the change (%s): %s\n", err, restartHint())
	}
	removed, kept, err := watcher.FinishUnpair(configDir, path)
	if err != nil {
		return fail(err)
	}
	if cfg.Watcher == nil && !removed && len(kept) == 0 {
		fmt.Fprintln(stdout, "The watcher was not paired on this host: nothing was changed.")
		return ExitOK
	}
	for _, k := range kept {
		fmt.Fprintf(stderr, "varlatchd admin watcher unpair: %s is not a Watcher Credential file and was left alone\n", k)
	}
	fmt.Fprintln(stdout, "Unpaired the watcher: this host sends no more heartbeats.")
	fmt.Fprintln(stdout, "The watcher service will report this server as silent: stop watching it in the portal, which also revokes the Watcher Credential.")
	return ExitOK
}

// watcherAnswer is the status the dashboard shows. Off because the Cloud
// settings cannot be read is unknown, not off: the watcher may be paired.
func watcherAnswer(cfg *config.Config, st watcher.Status) ([]byte, error) {
	if !st.Enabled && cfg.CloudError != nil {
		return nil, cfg.CloudError
	}
	return json.Marshal(st)
}
