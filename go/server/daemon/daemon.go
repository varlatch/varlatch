// SPDX-License-Identifier: AGPL-3.0-or-later

// Package daemon is `varlatchd serve` (ADR-0059 step 3.2): it reads the
// configuration, opens the database with the storage engine, prepares the
// schema and the installation, checks the Root KEK against the
// installation's canary, and serves HTTP until SIGTERM or SIGINT.
package daemon

import (
	"context"
	"crypto/x509"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/sigstore/sigstore-go/pkg/root"

	"github.com/varlatch/varlatch/go/lib/backup"
	"github.com/varlatch/varlatch/go/lib/buildinfo"
	"github.com/varlatch/varlatch/go/lib/clouddir"
	"github.com/varlatch/varlatch/go/lib/envelope"
	"github.com/varlatch/varlatch/go/lib/keyenv"
	"github.com/varlatch/varlatch/go/lib/launcherchan"
	"github.com/varlatch/varlatch/go/lib/release"
	"github.com/varlatch/varlatch/go/lib/storage"
	"github.com/varlatch/varlatch/go/lib/storage/wal"
	"github.com/varlatch/varlatch/go/lib/upgradejournal"
	"github.com/varlatch/varlatch/go/lib/upgraderequest"
	"github.com/varlatch/varlatch/go/server/audit"
	"github.com/varlatch/varlatch/go/server/auditexport"
	"github.com/varlatch/varlatch/go/server/auth"
	"github.com/varlatch/varlatch/go/server/backups"
	"github.com/varlatch/varlatch/go/server/capabilities"
	"github.com/varlatch/varlatch/go/server/clientaddr"
	"github.com/varlatch/varlatch/go/server/config"
	"github.com/varlatch/varlatch/go/server/db"
	"github.com/varlatch/varlatch/go/server/db/query"
	"github.com/varlatch/varlatch/go/server/entry"
	"github.com/varlatch/varlatch/go/server/githubapps"
	"github.com/varlatch/varlatch/go/server/httpserver"
	"github.com/varlatch/varlatch/go/server/ids"
	"github.com/varlatch/varlatch/go/server/jsvalue"
	"github.com/varlatch/varlatch/go/server/kek"
	"github.com/varlatch/varlatch/go/server/maintenance"
	"github.com/varlatch/varlatch/go/server/notifyurl"
	"github.com/varlatch/varlatch/go/server/oauth"
	"github.com/varlatch/varlatch/go/server/oidc"
	"github.com/varlatch/varlatch/go/server/orgdeletion"
	"github.com/varlatch/varlatch/go/server/outbound"
	"github.com/varlatch/varlatch/go/server/publictls"
	"github.com/varlatch/varlatch/go/server/realtime"
	"github.com/varlatch/varlatch/go/server/replication"
	"github.com/varlatch/varlatch/go/server/security"
	"github.com/varlatch/varlatch/go/server/servecli"
	"github.com/varlatch/varlatch/go/server/syncs"
	"github.com/varlatch/varlatch/go/server/tailnet"
	"github.com/varlatch/varlatch/go/server/upgraderequests"
	"github.com/varlatch/varlatch/go/server/values"
	"github.com/varlatch/varlatch/go/server/web"
	"github.com/varlatch/varlatch/go/server/webhooks"
	"github.com/varlatch/varlatch/go/server/write"
)

// Exit statuses of `varlatchd serve`.
const (
	// ExitOK: stopped by SIGTERM or SIGINT, cleanly.
	ExitOK = 0
	// ExitFailure: anything a retry may fix (the disk, the database, the
	// network, a busy port); the unit restarts varlatchd.
	ExitFailure = 1
	// ExitConfig: a configuration error no retry can fix (EX_CONFIG): an
	// unparsable configuration file, an unknown or repeated setting, an
	// invalid value, missing or unparsable Root KEK material, and a Root KEK
	// that does not open this installation's canary (the installation was
	// read; the key is not its key). Never a failure to read the disk or the
	// database, or anything on DNS or the network: those may pass. The unit
	// has RestartPreventExitStatus=78, so systemd does not restart it.
	ExitConfig = 78
)

// `varlatchd admin kek verify`'s answer when the key is positively not this
// installation's: it holds a key, the database was read, and the key opens
// none of the installation's canaries (any Root KEK version). Only this
// exit status (with this line on stderr) says the key is wrong; any other
// failure exits 1 and says nothing about the key, so recovery steps remove
// a key file only on this one.
const (
	ExitKeyMismatch = 3
	KeyMismatchLine = "KEK verification failed: the key does not match this installation (exit status 3)."
)

// StopTimeout is how long a stop waits for requests in flight, within the
// unit's TimeoutStopSec (30 s), leaving time for the writer to commit.
const StopTimeout = 20 * time.Second

// How long a client may take, so a slow or stalled one cannot hold a
// connection open: the request line and headers (10 s), the whole request
// including its body (300 s, Node.js's requestTimeout, which bounded the
// TypeScript server), and an idle keep-alive connection between requests.
// A handler that streams a long response (server-sent events) clears its own
// read deadline. Variables so tests can shorten them.
var (
	readHeaderTimeout = 10 * time.Second
	readTimeout       = 300 * time.Second
	idleTimeout       = 120 * time.Second
)

// Options are what Serve needs besides the configuration file.
type Options struct {
	ConfigPath string
	Stderr     io.Writer
	// Ready, if set, receives the listener's address once it accepts
	// connections (tests).
	Ready func(addr net.Addr)
	// Signals, if set, replaces SIGTERM and SIGINT (tests).
	Signals <-chan os.Signal
}

// Serve runs the server and returns its exit status.
func Serve(opts Options) int { return serve(opts, nil) }

// hooks are what the benchmark build (the g9a build tag, bench_g9a.go) and
// tests add to serving; a production build has none. Everything else, the
// storage engine's settings included, is the production path's.
type hooks struct {
	// storage adds observers to the engine's options (a checkpoint log),
	// and may set the WAL bound a smoke plan names (or, in a test, a
	// shorter checkpoint period).
	storage func(*storage.Options)
	// prepare runs once the installation is verified, before the listener
	// opens (seeding).
	prepare func(ctx context.Context, store *storage.DB, rootKEK []byte, log *slog.Logger) error
	// wrap wraps the HTTP handler (the run's control routes).
	wrap func(http.Handler) http.Handler
	// stop ends serving, as a signal does.
	stop <-chan struct{}
	// stopped runs once the listener has shut down, before the database
	// closes (the run's last events); closed once the database has closed.
	stopped func()
	closed  func()
	// writer sees the daemon's write path once it exists (tests: an
	// external effect held open inside the daemon).
	writer func(*write.Writer)
	// backups tunes the backup service (tests: a slower sealing pace).
	backups func(*backups.Options)
	// outbound adds to the outbound policy's options before it is made
	// (the g9a build: the fake provider's certificate among the roots).
	outbound func(*outbound.Options)
	// sync sees the parts a converge engine is made of once they exist
	// (the g9a build drives its own engine's runs, sync = off).
	sync func(writer *write.Writer, approvals *auth.Service, policy *outbound.Policy)
	// beforeSubscribe runs as a dashboard asks for its live updates, admitted.
	beforeSubscribe func()
	// tailnetControl replaces the tailnet node's control server (tests: an
	// in-process one), and tailnetCerts where the browser endpoint's
	// certificate comes from (tests: a test CA, since a real one needs
	// Let's Encrypt).
	tailnetControl string
	tailnetCerts   tailnet.CertSource
	// publicTLS tunes public HTTPS's certificate manager (tests: Pebble's
	// root for its API, a short check interval and backoff), and
	// publicReady receives the HTTPS and plain HTTP listeners' addresses
	// (nil when that listener is off).
	publicTLS   func(*publictls.Options)
	publicReady func(https, http net.Addr)
	// kekEngine observes or instruments the daemon's rotation engine (tests:
	// deterministic crash points at each step of ADR-0066 1b).
	kekEngine func(*kek.Engine)
	// launcherConn overrides VARLATCH_LAUNCHER_FD for tests.
	launcherConn net.Conn
}

// productionStorage is the storage engine's options for serving: the
// defaults ADR-0059 Decision 2 fixes, and the realtime hub's commit hook.
// The g9a build compares its effective settings with these.
func productionStorage(path string, onCommit func()) storage.Options {
	return storage.Options{Path: path, OnCommit: onCommit}
}

// benchCommand is `varlatchd g9a`, in a build with the g9a tag only
// (bench_g9a.go); nil otherwise.
var benchCommand func(args []string, stderr io.Writer) int

// Bench runs `varlatchd g9a` (ADR-0059 G9a's benchmark build), or refuses in
// a build without it.
func Bench(args []string, stderr io.Writer) int {
	if benchCommand == nil {
		fmt.Fprintln(stderr, "varlatchd g9a: this varlatchd was built without the g9a build tag; the benchmark needs go build -tags g9a ./cmd/varlatchd")
		return 64
	}
	return benchCommand(args, stderr)
}

// observeSettings, when set (tests), receives the storage engine's
// effective settings each time serving opens the database.
var observeSettings func(storage.Settings)

func serve(opts Options, h *hooks) int {
	if h == nil {
		h = &hooks{}
	}
	if h.closed != nil {
		defer h.closed() // after every other deferred call: the database is closed
	}
	log := slog.New(slog.NewTextHandler(opts.Stderr, nil))
	fail := func(status int, msg string, args ...any) int {
		log.Error(msg, args...)
		return status
	}
	// A core dump or ptrace by another process of the same user would see
	// the Root KEK.
	if err := disableDumps(); err != nil {
		return fail(ExitFailure, "could not set PR_SET_DUMPABLE to 0", "error", err)
	}

	cfg, err := config.Load(opts.ConfigPath)
	if err != nil {
		var cerr *config.Error
		if errors.As(err, &cerr) {
			return fail(ExitConfig, "the configuration file is not valid; fix it and start varlatchd again", "file", opts.ConfigPath, "error", err)
		}
		return fail(ExitFailure, "cannot read the configuration file", "file", opts.ConfigPath, "error", err)
	}
	if cfg.CloudError != nil {
		log.Error("started without the Cloud settings: nothing is sent to the hosted backup service or the watcher they set up; run varlatchd doctor for the repair", "error", cfg.CloudError)
	}
	// Mid-upgrade, only the start the upgrade itself makes, held.
	configDir := filepath.Dir(opts.ConfigPath)
	upgrading, err := upgradeStart(configDir, buildinfo.Version)
	if err != nil {
		return fail(ExitConfig, "varlatchd does not start: "+err.Error())
	}
	launcherConn, err := openLauncherChannel(h.launcherConn)
	if err != nil {
		return fail(ExitConfig, "varlatchd does not start: invalid launcher channel: "+err.Error())
	}
	if launcherConn != nil {
		defer launcherConn.Close()
	}
	if st, err := os.Stat(cfg.DataDir); err != nil || !st.IsDir() {
		return fail(ExitFailure, "the data directory is not there", "dir", cfg.DataDir, "error", err)
	}
	// It holds the control socket and the lock: only this user may change
	// its entries (datadir_unix.go).
	dataDirID, err := checkServeDir(cfg.DataDir, os.Getuid())
	if err != nil {
		return fail(ExitConfig, "the data directory is not safe for the control socket and the lock file; fix its owner or mode and start varlatchd again", "error", err)
	}
	// One running owner of the data directory (feature-parity decision
	// 11): held until serve returns, after the database closed. Taken
	// before the key files are read: `admin kek promote` changes them only
	// while it holds this lock, so the keys read below are the ones it
	// left, never a mix from before and after it.
	unlock, err := lockDataDir(cfg.DataDir)
	if errors.Is(err, errLocked) {
		return fail(ExitFailure, "another varlatchd, or a varlatchd admin command running offline, holds this data directory's lock; refusing to start",
			"dir", cfg.DataDir, "lock", LockFile)
	}
	if err != nil {
		return fail(ExitFailure, "cannot lock the data directory", "dir", cfg.DataDir, "error", err)
	}
	defer unlock()
	if err := sameDir(cfg.DataDir, dataDirID); err != nil {
		return fail(ExitFailure, "the data directory changed while varlatchd took its lock", "error", err)
	}

	// The key files looked at before they are read (keyfiles.go).
	// root-kek-next is checked separately so an unusable stray or pending
	// next-key file is carried into kek.Load as ReadErr and only refuses start
	// when the rotation state needs it (ADR-0066 1b).
	nextKEKFile := cfg.NextRootKEKFile()
	for _, k := range [][2]string{{"the Root KEK file", cfg.RootKEKFile}, {"the backup key file", cfg.BackupKeyFile}} {
		loose, refuse := keyFileProblem(k[0], k[1], os.Getenv("CREDENTIALS_DIRECTORY"))
		if refuse != nil {
			return fail(ExitConfig, "varlatchd does not start: "+refuse.Error())
		}
		if loose != "" {
			log.Warn(loose)
		}
	}
	nextLoose, nextRefuse := keyFileProblem("the next Root KEK file", nextKEKFile, os.Getenv("CREDENTIALS_DIRECTORY"))
	if nextLoose != "" {
		log.Warn(nextLoose)
	}
	material, err := os.ReadFile(cfg.RootKEKFile)
	if err != nil {
		return fail(ExitFailure, "cannot read the Root KEK file", "file", cfg.RootKEKFile, "error", err)
	}
	rootKEK, err := envelope.ParseRootKEK(string(material))
	clear(material)
	if err != nil {
		return fail(ExitConfig, "the Root KEK file does not hold a Root KEK", "file", cfg.RootKEKFile, "error", err)
	}
	primaryFile := kek.KeyFile{Path: cfg.RootKEKFile, Present: true, Key: rootKEK}
	defer primaryFile.Clear()
	var nextFile kek.KeyFile
	if nextRefuse != nil {
		nextFile = kek.KeyFile{Path: nextKEKFile, Present: true, ReadErr: nextRefuse}
	} else {
		nextFile, err = kek.ReadKeyFile(nextKEKFile)
		if err != nil {
			nextFile = kek.KeyFile{Path: nextKEKFile, Present: true, ReadErr: err}
		}
	}
	defer nextFile.Clear()
	// No key in the environment (lib/keyenv): checked before anything is
	// opened, against the Root KEK(s) and, when one is configured, the BEK.
	keys := []keyenv.Key{{What: keyenv.RootKEK, Bytes: rootKEK}}
	if len(nextFile.Key) > 0 {
		keys = append(keys, keyenv.Key{What: keyenv.RootKEK, Bytes: nextFile.Key})
	}
	if cfg.BackupKeyFile != "" {
		if raw, err := os.ReadFile(cfg.BackupKeyFile); err == nil {
			if bek, err := backup.ParseKey(string(raw)); err == nil {
				keys = append(keys, keyenv.Key{What: keyenv.BEK, Bytes: bek})
				defer clear(bek)
			}
			clear(raw)
		}
	}
	if why := keyenv.Refusal(os.Environ(), keys...); why != "" {
		return fail(ExitConfig, why)
	}
	// Before SQLite is first used: without a place for its temporary files
	// the first larger write would fail, in a varlatchd that looks healthy.
	temp, err := storage.PrepareTemp(cfg.DataDir)
	if err != nil {
		return fail(ExitFailure, "varlatchd does not start: "+err.Error())
	}
	log.Info("SQLite's temporary files", "dir", temp)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	// The dashboard's live updates: woken by every commit (ADR-0059
	// Decision 4). The hub is made once the database is open; commits
	// before that have nobody to tell.
	var live atomic.Pointer[realtime.Hub]
	sopts := productionStorage(cfg.DatabasePath(), func() {
		if hub := live.Load(); hub != nil {
			hub.Notify()
		}
	})
	var repUnavail string
	cloudDir := clouddir.Dir(configDir)
	repCfg, repCfgExists, repCfgErr := replication.LoadConfig(cloudDir)
	if repCfgErr != nil {
		log.Error("replication unavailable: cannot read replication.json", "reason", "replication_unavailable", "error", repCfgErr)
		repUnavail = "cannot read replication.json: " + repCfgErr.Error()
	}
	repEnabled := repCfgErr == nil && repCfgExists && repCfg.Enabled
	repCol := replication.NewPageCollector(replication.CollectorOptions{})
	var resumeCursor *wal.Cursor
	if repEnabled {
		resumeCursor = replication.LoadResumeCursor(cfg.DataDir)
	} else {
		repCol.Disable()
	}
	sopts.Capture = &storage.CaptureOptions{
		Enabled:     repEnabled && repCfg.Capture,
		Consumer:    repCol,
		Resume:      resumeCursor,
		OnResultGen: repCol.HandleResult,
	}
	if h.storage != nil {
		h.storage(&sopts)
	}
	store, err := storage.Open(ctx, sopts)
	if err != nil {
		return fail(ExitFailure, "cannot open the database", "file", cfg.DatabasePath(), "error", err)
	}
	defer func() {
		if err := store.Close(); err != nil {
			log.Error("closing the database", "error", err)
		}
	}()
	var repSvc *replication.Service
	// The engine's effective settings, as it read them back from each
	// connection (ADR-0059 Decision 2): the durability pragmas, the WAL
	// bound, the batch size and the checkpoint period.
	settings := store.Settings()
	if b, err := json.Marshal(settings); err == nil {
		log.Info("storage settings", "settings", string(b))
	}
	// A conformance build warns when its host override is on.
	if conformanceWarnings != nil {
		conformanceWarnings(log)
	}
	if observeSettings != nil {
		observeSettings(settings)
	}
	// A restore that did not complete left its gate (or the gate cannot be
	// read): the database may be the restore's, half done. varlatchd
	// serves isolated, 503 MAINTENANCE, and touches nothing in it: no
	// schema, no installation, no canary check, until the restore is run
	// again (server/backups Restore).
	var inst installation
	rootKeys := envelope.NewKeyRing(1, rootKEK)
	var kekLoad kek.LoadResult
	var relabelled []kek.Relabelled
	if g, err := backup.ReadGate(cfg.DataDir); err != nil || g != nil && g.Kind == "restore" {
		log.Warn("a restore has not completed: varlatchd answers 503 MAINTENANCE and leaves the database as it is; run varlatchd admin backup restore again", "file", filepath.Join(cfg.DataDir, backup.GateFile))
	} else {
		// No restore is pending, and none runs (this process has the lock):
		// what a killed one left is a plain copy of a database.
		if err := backup.RemoveRestoreScratch(cfg.DataDir); err != nil {
			log.Warn("what an interrupted restore left in the data directory cannot be removed; it may hold a copy of the database: remove it", "dir", cfg.DataDir, "error", err)
		}
		// Off, it does nothing until a command turns it on, without a restart.
		if repCfgErr == nil {
			var rerr error
			repSvc, rerr = startReplicationInit(ctx, cloudDir, cfg, store, repCol, log)
			if rerr != nil {
				repUnavail = rerr.Error()
				repSvc = nil
			}
		}
		// In the image, a rollback-safe schema upgrade too (schemastart.go).
		if err := schemaAtStart(ctx, store, cfg, log); err != nil {
			return fail(ExitFailure, "the database cannot be used", "file", cfg.DatabasePath(), "error", err)
		}
		var created bool
		inst, created, err = ensureInstallation(ctx, store, rootKEK)
		if err != nil {
			return fail(ExitFailure, "cannot prepare the installation", "error", err)
		}
		if created {
			log.Info("installation initialized", "installationId", inst.ID)
		}
		kekLoad, err = kek.Load(ctx, store.Reader(), primaryFile, nextFile)
		if err != nil {
			var cerr *kek.LoadConfigError
			if errors.As(err, &cerr) {
				return fail(ExitConfig, cerr.Error())
			}
			return fail(ExitFailure, "cannot check the Root KEK", "error", err)
		}
		for _, w := range kekLoad.Warnings {
			log.Warn(w)
		}
		rootKeys = kekLoad.Ring
		defer rootKeys.Clear()
		_, rootKEK = rootKeys.Active()
		relab, err := kek.Relabel(ctx, store, rootKeys)
		if err != nil {
			var uerr *kek.UnopenableError
			if errors.As(err, &uerr) {
				return fail(ExitConfig, uerr.Error())
			}
			return fail(ExitFailure, "cannot check Organization KEK versions", "error", err)
		}
		relabelled = relab.Relabelled
		if len(relabelled) > 0 {
			ids := make([]string, len(relabelled))
			for i, r := range relabelled {
				ids[i] = r.OrganizationID
			}
			log.Info("relabelled Organization KEK versions to match the key that opened them", "count", len(relabelled), "organizations", ids)
		}
	}
	if h.prepare != nil && inst.ID != "" {
		if err := h.prepare(ctx, store, rootKEK, log); err != nil {
			return fail(ExitFailure, "preparing the run", "error", err)
		}
	}
	// The write path's gates, shared by requests and host commands
	// (go/server/write); host commands arrive on the control socket, open
	// before the listener so a command run once /readyz answers finds it.
	gates := write.NewGates()
	// The maintenance admission (a gate left open holds across a restart)
	// and the backup service, shared by requests, host commands and the
	// schedule.
	admission := maintenance.Open(cfg.DataDir, nil)
	if g, err := admission.Gate(); err != nil {
		log.Error("the maintenance gate cannot be read; varlatchd answers 503 MAINTENANCE until it is repaired", "file", filepath.Join(cfg.DataDir, backup.GateFile), "error", err)
	} else if g != nil {
		log.Warn("installation maintenance is active; varlatchd answers 503 MAINTENANCE until it ends", "kind", g.Kind, "lease", g.ID)
	}
	startOpen := make(chan struct{})
	var startOpenOnce sync.Once
	markStartOpen := func() {
		startOpenOnce.Do(func() { close(startOpen) })
	}
	if upgrading {
		admission.HoldForUpgrade()
		log.Warn("an upgrade is checking this varlatchd: it answers 503 MAINTENANCE and does nothing else until the upgrade is over; when none runs any more, sudo varlatch upgrade finishes or undoes it")
		// The upgrade's installation.upgraded, once its journal says it is
		// done (ADR-0065 Decision 7): this release serves after it.
		upgraded := &write.Writer{Store: store, Gates: gates}
		go endUpgradeHold(ctx, configDir, admission, log, func(j *upgradejournal.Journal) {
			markStartOpen()
			// Or its installation.upgrade_undone, on the release an undo
			// went back to (phase 2).
			noteJournal(ctx, upgraded, j, cfg.DataDir, buildinfo.Version, inst.ID, log)
		})
	} else if launcherConn != nil {
		// Started by the container launcher with a private channel (ADR-0076
		// Decision 6 step 9): stay held (503 to all except /healthz, no
		// background work) until the launcher sends open.
		admission.HoldForUpgrade()
		log.Info("started held for container launcher; waiting for open over private channel")
	} else {
		markStartOpen()
		if inst.ID != "" {
			// An upgrade done since the last start that this database has not
			// recorded yet (a start after the upgrade's own, or after a crash).
			noteUpgraded(ctx, &write.Writer{Store: store, Gates: gates}, configDir, cfg.DataDir, buildinfo.Version, inst.ID, log)
		}
	}
	// A restore's hold (backup.Hold): the workers that deliver or destroy
	// (below, admission.EnterWork) wait until the host operator resumes.
	if admission.Held() {
		log.Warn("the installation was restored from an archive and is held: its background work (sync, webhooks, audit export, organization deletion) does not run until varlatchd admin restore resume", "file", filepath.Join(cfg.DataDir, backup.HoldFile))
		// No upgrade plan approved before the restore goes on after it. The
		// restore removed it; one put back with the data directory goes here.
		if err := upgraderequest.RemovePlan(cfg.DataDir); err != nil {
			log.Warn("the upgrade plan in the data directory could not be removed; it is not run while the installation is held", "error", err)
		}
	}
	// Public HTTPS (step 6's decision 4), when listen_https is set: the
	// certificate manager first, so the listeners report can show it.
	var public *publictls.Manager
	if p := cfg.PublicHTTPS; p != nil {
		popts := publictls.Options{
			Host: p.Host, CA: p.CA, Email: p.Email, DataDir: cfg.DataDir,
			TLSPort: publictls.PortOf(p.Listen), HTTPPort: publictls.PortOf(p.RedirectListen), Log: log,
			// The issuance count, in the database: it survives a backup and
			// a restore (step 6 decision 16).
			Issuances: publictls.StoreIssuances{DB: store}, IssuanceLimit: publictls.LimitFor(p.CA),
		}
		popts.ListenHost, _, _ = net.SplitHostPort(p.Listen)
		if p.CARootFile != "" {
			pem, err := os.ReadFile(p.CARootFile)
			if err != nil {
				return fail(ExitFailure, "cannot read acme_ca_root", "file", p.CARootFile, "error", err)
			}
			roots := x509.NewCertPool()
			if !roots.AppendCertsFromPEM(pem) {
				return fail(ExitConfig, "acme_ca_root holds no PEM certificate", "file", p.CARootFile)
			}
			popts.CARoots = roots
		}
		if h.publicTLS != nil {
			h.publicTLS(&popts)
		}
		public, err = publictls.New(popts)
		if err != nil {
			return fail(ExitFailure, "public HTTPS", "error", err)
		}
		defer public.Close()
	}
	capRepair := &capabilities.Repair{}
	lstate := &launcherState{}
	env := &hostEnv{configPath: opts.ConfigPath, configDir: filepath.Dir(opts.ConfigPath), cfg: cfg, store: store, rootKEK: rootKEK, rootKeys: rootKeys, kekLoad: kekLoad, relabelled: relabelled, gates: gates, admission: admission, capabilityRepair: capRepair, log: log, tune: h.backups, public: public, launcher: lstate,
		serving: &atomic.Bool{}, ready: (&backend{store: store, rootKeys: rootKeys}).Ready, staging: newStaging(),
		// Host commands are served before the hub is made.
		endStreams: func() {
			if hub := live.Load(); hub != nil {
				hub.EndStreams()
			}
		}}
	env.replication = repSvc
	env.replicationUnavailable = repUnavail
	env.backups = newBackups(env)
	// The tailnet listener (step 4.13b), when tailnet = on: its node starts
	// now and joins its tailnet in the background; the ordinary listener
	// reports what it observes (GET /v1/installation/listeners).
	var tn *tailnetRunner
	if cfg.Tailnet != nil {
		var err error
		controlURL := cfg.Tailnet.ControlURL
		switch {
		case h.tailnetControl != "":
			controlURL = h.tailnetControl
		case testTailnetControl != "":
			// A crashpoint build's G5 gate only (tailnethook_crashpoint.go).
			controlURL = testTailnetControl
		}
		if tn, err = startTailnet(cfg, controlURL, h.tailnetCerts, log); err != nil {
			return fail(ExitFailure, "cannot start the tailnet node", "error", err)
		}
		env.tailnet = tn.manager
		env.node = tn
		// A start that fails after this point leaves the tailnet too.
		defer tn.stop(context.Background())
	}
	// The offline watcher's beats (ADR-0072 Decision 6), on their own
	// goroutine: off unless watcher = on; a missing or bad credential file
	// stops nothing but the beats. Published before the control socket
	// serves: a pair's reload then always reaches it.
	watcherSvc, watcherDone, err := startWatcher(ctx, env, &backend{store: store, rootKeys: rootKeys})
	if err != nil {
		return fail(ExitFailure, "watcher", "error", err)
	}
	env.watcher = watcherSvc
	defer func() { cancel(); <-watcherDone }()
	control, err := listenControl(env, log)
	if err != nil {
		return fail(ExitFailure, "cannot open the control socket in the data directory", "socket", ControlSocket, "error", err)
	}
	go control.serve(ctx)
	defer control.close()
	if err := sameDir(cfg.DataDir, dataDirID); err != nil {
		return fail(ExitFailure, "the data directory changed while varlatchd opened its control socket", "error", err)
	}

	var trusts func(string) bool
	if cfg.TrustedProxies != "" {
		tp, err := clientaddr.NewTrustedProxies(cfg.TrustedProxies, nil, log, nil)
		if err != nil {
			return fail(ExitConfig, "trusted_proxies", "error", err)
		}
		tp.Start(ctx, 10*time.Second)
		trusts = tp.Trusts
	}
	var accessOut io.Writer
	switch cfg.AccessLog {
	case "off":
	case "stdout":
		accessOut = os.Stdout
	default:
		f, err := os.OpenFile(cfg.AccessLog, os.O_WRONLY|os.O_CREATE|os.O_APPEND, 0o600)
		if err != nil {
			return fail(ExitFailure, "cannot open the access log", "file", cfg.AccessLog, "error", err)
		}
		defer f.Close()
		accessOut = f
	}

	hub := realtime.New(realtime.Options{Store: store, Log: log, BeforeSubscribe: h.beforeSubscribe})
	live.Store(hub)
	hubDone := make(chan struct{})
	go func() {
		defer close(hubDone)
		if err := hub.Run(ctx); err != nil {
			log.Error("realtime: the publisher stopped; live updates are unavailable until varlatchd restarts", "error", err)
		}
	}()
	defer func() { cancel(); <-hubDone }()
	// The read path of values (ADR-0059 step 3.6). Its report counts run
	// after their responses: a stop waits for them before the database
	// closes.
	approvals := auth.New(store, auth.Options{PublicURL: cfg.PublicURL, Log: log, RootKEK: rootKEK, RootKeys: rootKeys, PersonGate: gates.PersonGate})
	// OAuth connections (ADR-0062): one in the process, so a connection's
	// refreshes are shared. Its writer and its outbound policy are set below,
	// before anything is served.
	connections := &oauth.Service{RootKEK: rootKEK, RootKeys: rootKeys, Log: log, Admit: admission.Enter}
	readPath := values.New(store, rootKEK, values.Options{Log: log, Approvals: approvals, Gates: gates, Admit: admission.Enter, Tokens: connections, RootKeys: rootKeys})
	defer readPath.Settled()
	writer := &write.Writer{Store: store, Gates: gates}
	if h.writer != nil {
		h.writer(writer)
	}
	kekAdmit := func() (func(), error) {
		leave, ok := admission.Enter()
		if !ok {
			return nil, errors.New(MaintenanceRefusal)
		}
		return leave, nil
	}
	kekEngine := &kek.Engine{Writer: writer, RootKeys: rootKeys, Admit: kekAdmit, Now: time.Now, Log: log}
	if repSvc != nil {
		repSvc.ConfigureHostedShipping(inst.ID, replicaStorageClient)
		kekEngine.OnBeforeLeaveIdle = repSvc.BreakForKEKRotation
		kekEngine.OnRotationIdle = repSvc.OnKEKRotationIdle
		// Replication outlives ctx and the host commands in flight, so the
		// segment it seals as it stops holds what they and the stop wrote.
		repCtx, repCancel := context.WithCancel(context.Background())
		repDone := make(chan struct{})
		go func() { defer close(repDone); repSvc.Run(repCtx) }()
		defer func() { cancel(); control.close(); readPath.Settled(); repCancel(); <-repDone }()
	}
	if h.kekEngine != nil {
		h.kekEngine(kekEngine)
	}
	env.kekEngine = kekEngine
	// Record installation.kek_retired idempotently when booted with the active
	// Root KEK alone after finish (covers image restarts and crash after finish (d)).
	if kekLoad.RotationState == "idle" && kekLoad.InFlight == nil && !kekLoad.ActiveFromNext && !kekLoad.NextPresent {
		if retired, err := kek.RecordRetiredIfNeeded(ctx, writer); err != nil {
			log.Warn("kek: failed to record retired Root KEK audit event", "error", err)
		} else if len(retired) > 0 {
			log.Info("kek: recorded retired Root KEK versions", "versions", retired)
		}
	}
	// ADR-0066 1b: resume a rewrapping, verifying, or aborting rotation on start,
	// in the direction the root_kek_versions row says.
	if kekLoad.RotationState == "rewrapping" || kekLoad.RotationState == "verifying" || (kekLoad.InFlight != nil && kekLoad.InFlight.State == "aborting") {
		resumeDone := make(chan struct{})
		aborting := kekLoad.InFlight != nil && kekLoad.InFlight.State == "aborting"
		dir := "forward"
		if aborting {
			dir = "abort"
		}
		kekEngine.SetResumeStarted(dir)
		go func() {
			defer close(resumeDone)
			if aborting {
				log.Info("kek: resuming aborting Root KEK rotation at start")
				res, err := kekEngine.Abort(ctx, nil)
				kekEngine.SetResumeFinished(err)
				if err != nil {
					log.Error("kek: resumed Root KEK abort did not complete", "error", err)
				} else {
					log.Info("kek: resumed Root KEK abort completed", "fromVersion", res.FromVersion, "toVersion", res.ToVersion, "organizationsRewrappedBack", res.OrganizationsRewrappedBack)
				}
				return
			}
			log.Info("kek: resuming Root KEK rotation at start", "state", kekLoad.RotationState)
			res, err := kekEngine.Run(ctx, nil)
			kekEngine.SetResumeFinished(err)
			if err != nil {
				log.Error("kek: resumed Root KEK rotation did not complete", "error", err)
			} else {
				log.Info("kek: resumed Root KEK rotation switched", "fromVersion", res.FromVersion, "toVersion", res.ToVersion, "organizationsRewrapped", res.OrganizationsRewrapped)
			}
		}()
		defer func() { cancel(); <-resumeDone }()
	}
	// The Security Control report summary (feature-parity decision 10):
	// every minute, each hour's report counts become audit events once the
	// hour has been over for 10 minutes. A stop ends it before the
	// database closes.
	reportDone := make(chan struct{})
	go func() {
		defer close(reportDone)
		security.RunLoop(ctx, writer, security.SummaryInterval, time.Now, log, admission.Enter)
	}()
	defer func() { cancel(); <-reportDone }()
	// Scheduled backups (backup_interval). A stop ends a run in progress,
	// which removes its temporary files, before the database closes.
	backupDone := make(chan struct{})
	go func() {
		defer close(backupDone)
		env.backups.Loop(ctx)
	}()
	defer func() { cancel(); <-backupDone }()
	// The hosted deliveries' follow-up (ADR-0040): it does nothing while no
	// hosted destination is selected.
	deliveryDone := make(chan struct{})
	go func() {
		defer close(deliveryDone)
		// No command of this varlatchd runs yet: a verify-remote hold left
		// by a stopped one ends before anything else is decided.
		if err := env.backups.SweepOperations(ctx); err != nil {
			log.Warn("backup: the verify-remote holds could not be swept", "error", err)
		}
		env.backups.DeliveryLoop(ctx)
	}()
	defer func() { cancel(); <-deliveryDone }()
	// The outbound policy (ADR-0057), from outbound_allow (validated by
	// config.Parse).
	allow, err := outbound.ParseAllow(cfg.OutboundAllow)
	if err != nil {
		return fail(ExitConfig, "outbound_allow", "error", err)
	}
	policyOptions := outbound.Options{Log: log}
	if h.outbound != nil {
		h.outbound(&policyOptions)
	}
	policy := outbound.New(allow, policyOptions)
	defer policy.Close()
	// People's notification URLs (remote renewal alerts): a policy of their
	// own with an empty allow list, so the host operator's outbound_allow
	// never applies to them, and shorter connection limits. A stop drops
	// what waits and cuts short what is being sent before the policy and
	// the database close.
	notifyOptions := policyOptions
	notifyOptions.ConnectTimeout, notifyOptions.LookupTimeout = 5*time.Second, 5*time.Second
	notifyPolicy := outbound.New(nil, notifyOptions)
	defer notifyPolicy.Close()
	notify := &notifyurl.Service{Auth: approvals, RootKeys: approvals.RootKeys(), Policy: notifyPolicy, Log: log}
	defer notify.Close()
	// Remote renewal queues a committed request's alert here and drops it
	// when the request closes (ADR-0074 Decision 8).
	phones := &notifyurl.Push{Auth: approvals, RootKeys: approvals.RootKeys(), Policy: notifyPolicy, Log: log}
	if cfg.PublicURL != nil {
		phones.Dashboard = cfg.PublicURL.String()
	}
	defer phones.Close()
	approvals.SetRenewalNotifier(notifyurl.Notifiers{notify, phones})
	if h.sync != nil {
		h.sync(writer, approvals, policy)
	}
	// The OAuth connections' worker: a pass at once, then every minute. A stop
	// ends it, and waits for the refreshes in progress, before the policy and
	// the database close: an answer that replaced a refresh token is stored.
	connections.Writer, connections.Policy = writer, policy
	connectionsDone := make(chan struct{})
	go func() {
		defer close(connectionsDone)
		connections.RunLoop(ctx, oauth.Interval)
	}()
	defer func() { cancel(); connections.Close(); <-connectionsDone }()
	// Entry links that expired a day ago are forgotten (ADR-0063).
	entryDone := make(chan struct{})
	go func() {
		defer close(entryDone)
		entry.PruneLoop(ctx, store, log, admission.Enter)
	}()
	defer func() { cancel(); <-entryDone }()
	// Webhook delivery (feature-parity decision 10): a pass at once, then
	// every 30 seconds, through the outbound policy. A stop ends it before
	// the policy and the database close; an attempt cut short is not
	// recorded, and the next start sends it again.
	webhookDone := make(chan struct{})
	go func() {
		defer close(webhookDone)
		hooks := &webhooks.Service{Writer: writer, Approvals: approvals, RootKEK: rootKEK, RootKeys: rootKeys, Policy: policy, Log: log}
		hooks.RunLoop(ctx, webhooks.Interval, admission.EnterWork)
	}()
	defer func() { cancel(); <-webhookDone }()
	// The converge engine (ADR-0031, ADR-0050; feature-parity decision 7),
	// when the host left sync on: a pass at once, then every 30 seconds,
	// each Target under its lease, through the outbound policy. A stop ends
	// it before the policy and the database close; a run cut short keeps
	// its lease until it expires, as a crash would.
	if cfg.Sync {
		syncDone := make(chan struct{})
		go func() {
			defer close(syncDone)
			engine := &syncs.Service{Writer: writer, Approvals: approvals, RootKEK: rootKEK, RootKeys: rootKeys, Policy: policy, Adapters: cfg.SyncAdapters, Log: log}
			engine.RunLoop(ctx, syncs.SyncInterval, admission.EnterWork)
		}()
		defer func() { cancel(); <-syncDone }()
	} else {
		log.Info("sync targets disabled by sync = off (CLI mode remains available)")
	}
	// The sweep of move records and import allowances, whether or not the
	// host left sync on, so their 30-day retention holds either way: a pass
	// at once, then every minute. It is local: it has no outbound policy
	// and no adapter, so it sends nothing. A stop ends it before the
	// database closes.
	moveSweepDone := make(chan struct{})
	go func() {
		defer close(moveSweepDone)
		sweeper := &syncs.Service{Writer: writer, Log: log}
		sweeper.SweepLoop(ctx, syncs.SweepInterval, admission.EnterWork)
	}()
	defer func() { cancel(); <-moveSweepDone }()
	// The audit export worker (ADR-0056 Decisions 2 and 3), when the host
	// left the export on: a pass at once, then every minute, each export
	// under its lease and its gate, through the outbound policy. A stop
	// ends it before the policy and the database close; an upload cut
	// short is not recorded, and its plan is sent again.
	if cfg.AuditExport {
		exportDone := make(chan struct{})
		go func() {
			defer close(exportDone)
			worker := &auditexport.Service{Writer: writer, Approvals: approvals, RootKEK: rootKEK, RootKeys: rootKeys, Policy: policy, Now: time.Now, Enabled: true, Log: log}
			worker.RunLoop(ctx, auditexport.Interval, admission.EnterWork)
		}()
		defer func() { cancel(); <-exportDone }()
	}
	// Organization deletions that are due (ADR-0051 Decision 6), in every
	// serving varlatchd: a pass at once, then every minute, inside the
	// maintenance admission; each pass also ends audit export drains past
	// their deadline, whatever audit_export says. A stop ends it before the
	// policy and the database close; a deletion cut short rolls back and
	// runs again at the next start.
	deletionDone := make(chan struct{})
	go func() {
		defer close(deletionDone)
		drains := &auditexport.Service{Writer: writer, Approvals: approvals, RootKEK: rootKEK, RootKeys: rootKeys, Policy: policy, Now: time.Now, Log: log}
		deletions := &orgdeletion.Service{Writer: writer, Approvals: approvals, Drains: drains, Now: time.Now, Log: log}
		deletions.RunLoop(ctx, orgdeletion.Interval, admission.EnterWork)
	}()
	defer func() { cancel(); <-deletionDone }()
	// The GitHub App registration sweep (ADR-0054 amendment D): a pass at
	// once, then every minute, inside the maintenance admission; pending
	// conversions past their hour lose their key.
	sweepDone := make(chan struct{})
	go func() {
		defer close(sweepDone)
		apps := &githubapps.Service{Writer: writer, Approvals: approvals, RootKEK: rootKEK, RootKeys: rootKeys, Policy: policy, Now: time.Now, Log: log}
		apps.RunSweepLoop(ctx, githubapps.SweepInterval, admission.EnterWork)
	}()
	defer func() { cancel(); <-sweepDone }()
	// The uses of OIDC tokens exchanged once (ADR-0060), pruned once no
	// longer needed: a pass at once, then every hour, inside the
	// maintenance admission, so the table does not grow when no further
	// limited exchange prunes it.
	pruneDone := make(chan struct{})
	go func() {
		defer close(pruneDone)
		uses := &oidc.Service{Writer: writer, Log: log}
		uses.RunPruneLoop(ctx, oidc.PruneInterval, admission.EnterWork)
	}()
	defer func() { cancel(); <-pruneDone }()
	// A passkey's relying party is the public URL's host, and browsers
	// refuse an IP address as one: the dashboard cannot sign in there.
	if u := cfg.PublicURL; u != nil && net.ParseIP(u.Hostname()) != nil {
		log.Warn("public_url names an IP address, which browsers refuse as a passkey's relying party: the dashboard cannot sign in at it. Use a host name, such as http://localhost:8686 on this machine", "publicUrl", u.String())
	}
	// Upgrades asked for in the web app (ADR-0065 phase 2) on a systemd host,
	// or in a launcher-managed container (ADR-0076 L3b): on a container image,
	// Available() stays false until the launcher confirms managed mode with a
	// usable record over the private channel.
	var upgradeRequests *upgraderequests.Service
	var releaseChecker *upgraderequests.ReleaseChecker
	// A check under way ends when varlatchd stops, whose shutdown waits for requests.
	checkCtx, stopChecks := context.WithCancel(ctx)
	defer stopChecks()
	trustedRoot := func(ctx context.Context) (root.TrustedMaterial, error) {
		return release.LiveTrustedRootWith(ctx, filepath.Join(cfg.DataDir, "sigstore"), policy.Client(outbound.GitHub))
	}
	if !keyenv.InImage() {
		// The host checks for releases itself; varlatchd verifies one only to
		// compare it with what a plan's approval names.
		verifier := &upgraderequests.ReleaseChecker{DataDir: cfg.DataDir, Running: buildinfo.Version, Trusted: trustedRoot,
			Source: upgraderequests.GitHubSource{Downloader: release.Downloader{Hosts: release.GitHubHosts, Transport: policy.Transport(outbound.GitHub), UserAgent: "varlatchd/" + buildinfo.Version}}}
		upgradeRequests = &upgraderequests.Service{
			DataDir: cfg.DataDir, ConfigDir: configDir, Version: buildinfo.Version, Writer: writer, Approvals: approvals,
			Installation: (&backend{store: store, rootKEK: rootKEK, rootKeys: rootKeys}).InstallationID, Preflight: preflightOf(env, configDir, buildinfo.Version),
			Announce: hub.Announce, Now: time.Now, Log: log,
			Hosted: env.backups, Staging: env.staging, VerifiedSums: verifier.VerifiedSums,
		}
	} else {
		onDeny := func() { env.outboundGitHubDenied.Store(true) }
		relSrc := managedReleaseSource{state: lstate, policy: policy, userAgent: "varlatchd/" + buildinfo.Version, onOutboundDeny: onDeny}
		tufSrc := managedTUFSource{state: lstate, policy: policy, onOutboundDeny: onDeny}
		upgradeRequests = &upgraderequests.Service{
			DataDir: cfg.DataDir, ConfigDir: configDir, Version: buildinfo.Version, SchemaVersion: db.SchemaVersion, Writer: writer, Approvals: approvals,
			Installation:       (&backend{store: store, rootKEK: rootKEK, rootKeys: rootKeys}).InstallationID,
			Preflight:          preflightOf(env, configDir, buildinfo.Version),
			ContainerPreflight: containerPreflightOf(env, configDir, buildinfo.Version),
			ContainerMode:      true,
			LauncherStatus:     lstate.Status,
			ReleaseSource:      relSrc,
			TUFSource:          tufSrc,
			Announce:           hub.Announce, Now: time.Now, Log: log,
		}
		// The release check inside varlatchd in managed mode (ADR-0076
		// Decision 11): daily, and when an Installation Admin asks for it.
		// Waits for startOpen and exits immediately if not in managed mode.
		checker := &upgraderequests.ReleaseChecker{
			DataDir:          cfg.DataDir,
			Running:          buildinfo.Version,
			AllowPrereleases: os.Getenv("VARLATCH_RELEASES_PRERELEASE") == "1",
			Source:           relSrc,
			ListClient:       policy.Client(outbound.GitHub),
			UserAgent:        "varlatchd/" + buildinfo.Version,
			Trusted:          trustedRoot,
			AllowUnsigned: func() bool {
				st := lstate.Status()
				return st != nil && st.Unsigned && !st.Signed
			},
			Enabled: lstate.Managed,
			Now:     time.Now,
			Log:     log,
		}
		releaseChecker = checker
		checkDone := make(chan struct{})
		go func() {
			defer close(checkDone)
			// Wait for open first so unsigned-dev check uses authoritative channel state.
			select {
			case <-startOpen:
			case <-ctx.Done():
				return
			}
			if !lstate.Managed() {
				return
			}
			if checker.AllowUnsigned() {
				checker.ListURL = strings.TrimSpace(os.Getenv("VARLATCH_DEV_RELEASES_API_URL"))
			}
			checker.Open(checkCtx)
			openNow := make(chan struct{})
			close(openNow)
			checker.RunLoop(checkCtx, upgraderequests.DailyCheckInterval, 15*time.Second, openNow, admission.EnterWork)
		}()
		defer func() { cancel(); <-checkDone }()
	}
	watchDone := make(chan struct{})
	go func() { defer close(watchDone); upgradeRequests.Watch(ctx, admission.Enter) }()
	defer func() { cancel(); <-watchDone }()
	planDone := make(chan struct{})
	go func() {
		defer close(planDone)
		select {
		case <-startOpen:
			upgradeRequests.WatchPlan(ctx, admission.EnterWork)
		case <-ctx.Done():
		}
	}()
	defer func() { cancel(); <-planDone }()
	hopts := httpserver.Options{
		Outbound:        policy,
		Version:         buildinfo.Version,
		ReleaseCheckDir: cfg.DataDir,
		UpgradeHost:     upgradeHost(env, configDir),
		UpgradeRequests: upgradeRequests,
		ReleaseChecker:  releaseChecker,
		PublicURL:       cfg.PublicURL,
		Sync:            cfg.Sync,
		AuditExportOff:  !cfg.AuditExport,
		SyncAdapters:    cfg.SyncAdapters,
		ConnectApps:     cfg.ConnectApps,
		TrustedProxies:  trusts,
		AccessLog:       httpserver.NewAccessLog(accessOut),
		Web:             web.FS(),
		Backend:         &backend{store: store, rootKeys: rootKeys},
		Auth:            approvals,
		Realtime:        hub,
		Values:          readPath,
		OAuth:           connections,
		NotifyURL:       notify,
		Push:            phones,
		Writer:          writer,
		RootKEK:         rootKEK,
		RootKeys:        rootKeys,
		Maintenance:     admission,
		Held:            admission.Held,
		Capabilities:    capRepair,
		Backups:         env.backups,
		Replication:     func() *replication.Status { return replicationStatus(env) },
		Watcher:         func() ([]byte, error) { return watcherAnswer(cfg, watcherSvc.Status()) },
		Log:             log,
	}
	if public != nil {
		hopts.PublicListener = func() any { return public.Report() }
	}
	if cfg.ServeCLI {
		// serve_cli (ADR-0058 Decision 3; go/server/servecli): this
		// release's CLI and installers, from github.com through the
		// outbound policy, verified before anything is cached or served.
		o := servecli.Options{
			Version:  buildinfo.Version,
			Origin:   cfg.PublicURL.Scheme + "://" + cfg.PublicURL.Host,
			CacheDir: filepath.Join(cfg.DataDir, "cli"),
			Source: servecli.GitHub(release.Downloader{
				Hosts: release.GitHubHosts, Transport: policy.Transport(outbound.GitHub), UserAgent: "varlatchd/" + buildinfo.Version,
			}, buildinfo.Version),
			Trusted: func(ctx context.Context) (root.TrustedMaterial, error) {
				return release.LiveTrustedRootWith(ctx, filepath.Join(cfg.DataDir, "sigstore"), policy.Client(outbound.GitHub))
			},
		}
		if conformanceCLIRelease != nil {
			conformanceCLIRelease(&o, log)
		}
		var servedCLI atomic.Pointer[servecli.Manager]
		select {
		case <-startOpen:
			servedCLI.Store(servecli.Start(ctx, o, log))
		default:
			cliDone := make(chan struct{})
			go func() {
				defer close(cliDone)
				select {
				case <-startOpen:
					if ctx.Err() == nil {
						servedCLI.Store(servecli.Start(ctx, o, log))
					}
				case <-ctx.Done():
				}
			}()
			defer func() { cancel(); <-cliDone }()
		}
		hopts.CLI = func() http.Handler {
			if m := servedCLI.Load(); m != nil {
				if r := m.Current(); r != nil {
					return r
				}
			}
			return nil
		}
	}
	if tn != nil {
		hopts.TailnetListeners = tn.manager.Report
		if tn.cert != nil {
			hopts.BrowserEndpoint = tn.manager.BrowserEndpoint
		}
	}
	handler, err := httpserver.New(hopts)
	if err != nil {
		return fail(ExitFailure, "building the HTTP handler", "error", err)
	}
	var tailnetHandler, browserHandler http.Handler
	if tn != nil {
		// The same API, without the dashboard, the browser session, the
		// live updates, the public URL or proxies: every request is a
		// tailnet peer's, resolved from its connection.
		topts := hopts
		topts.PublicURL, topts.TrustedProxies, topts.Web, topts.Realtime, topts.ConnectApps = nil, nil, nil, nil, nil
		topts.Tailnet = &httpserver.TailnetListener{Resolve: tn.resolver.Resolve, Admit: tn.manager.Admit}
		th, err := httpserver.New(topts)
		if err != nil {
			return fail(ExitFailure, "building the tailnet listener's HTTP handler", "error", err)
		}
		tailnetHandler = th
		if b := tn.browserEndpoint(); b != nil {
			// The browser endpoint (ADR-0046): the same device check, over
			// HTTPS, for the allowlisted dashboard origins.
			topts.Tailnet = &httpserver.TailnetListener{Resolve: tn.resolver.Resolve, Admit: tn.manager.Admit, Browser: b}
			bh, err := httpserver.New(topts)
			if err != nil {
				return fail(ExitFailure, "building the browser endpoint's HTTP handler", "error", err)
			}
			browserHandler = bh
		}
	}
	if _, ok := web.Embedded(); !ok {
		log.Warn("this varlatchd was built without the dashboard; it serves a placeholder page (go generate ./server/web)")
	}
	ln, err := net.Listen("tcp", cfg.Listen)
	if err != nil {
		return fail(ExitFailure, "cannot listen", "address", cfg.Listen, "error", err)
	}
	var root http.Handler = handler
	if h.wrap != nil {
		root = h.wrap(handler)
	}
	srv := &http.Server{
		Handler:           root,
		ReadHeaderTimeout: readHeaderTimeout,
		ReadTimeout:       readTimeout,
		IdleTimeout:       idleTimeout,
		ErrorLog:          slog.NewLogLogger(log.Handler(), slog.LevelWarn),
		ConnContext:       httpserver.ConnContext,
	}
	// Shutdown waits for requests to finish, and an event stream does not
	// by itself: the hub ends every stream first.
	srv.RegisterOnShutdown(hub.Close)
	srv.RegisterOnShutdown(stopChecks)
	served := make(chan error, 1)
	go func() { served <- srv.Serve(ln) }()
	env.serving.Store(true)
	log.Info("varlatchd is serving", "version", buildinfo.Version, "address", ln.Addr().String(), "installationId", inst.ID)
	// Capabilities wait for the repair of what earlier releases'
	// retirements left live (capabilities.Repair): 503 MAINTENANCE until it
	// has run, inside the maintenance admission. It starts once the
	// listener serves, in bounded write jobs, so it never holds the start;
	// then every two seconds while it has not run: behind a gate, an
	// upgrade's hold or after a failure. A non-capture gate (a restore or
	// migration, or an unreadable gate) or an upgrade's hold makes it run
	// again; nothing changes behind a backup capture.
	repairDone := make(chan struct{})
	go func() {
		defer close(repairDone)
		capRepair.Loop(ctx, 2*time.Second, writer, admission.Enter, admission.InvalidatesRepair, time.Now, log)
	}()
	defer func() { cancel(); <-repairDone }()
	var publicServers []*http.Server
	publicDone := make(chan struct{})
	if public != nil {
		servers, err := servePublic(cfg, public, root, log, served, h)
		if err != nil {
			_ = srv.Close()
			return fail(ExitFailure, "cannot listen", "error", err)
		}
		publicServers = servers
		go func() {
			defer close(publicDone)
			select {
			case <-startOpen:
				if ctx.Err() == nil {
					public.Run(ctx)
				}
			case <-ctx.Done():
			}
		}()
	} else {
		close(publicDone)
	}
	if tn != nil {
		go tn.serve(ctx, tailnetHandler, browserHandler)
	}
	var launcherStop <-chan struct{}
	if launcherConn != nil {
		onLauncherOpen := func(auditInfo *launcherchan.UpgradeAudit, _ *launcherchan.Status) {
			markStartOpen()
			if auditInfo != nil && inst.ID != "" {
				noteLauncherUpgraded(ctx, writer, auditInfo, buildinfo.Version, inst.ID, log)
			}
		}
		lc, err := startLauncherChannel(ctx, launcherConn, env, lstate, upgrading, onLauncherOpen, log)
		if err != nil {
			_ = srv.Close()
			return fail(ExitFailure, "launcher channel handshake failed", "error", err)
		}
		defer lc.Close()
		launcherStop = lc.StopCh()
	}
	if opts.Ready != nil {
		opts.Ready(ln.Addr())
	}

	signals := opts.Signals
	if signals == nil {
		ch := make(chan os.Signal, 1)
		signal.Notify(ch, syscall.SIGTERM, syscall.SIGINT)
		defer signal.Stop(ch)
		signals = ch
	}
	select {
	case err := <-served:
		return fail(ExitFailure, "the listener stopped", "error", err)
	case sig := <-signals:
		log.Info("stopping", "signal", sig.String())
	case <-launcherStop:
		log.Info("stopping", "reason", "launcher stop")
	case <-h.stop:
		log.Info("stopping", "reason", "the run ended")
	}
	stopCtx, stopCancel := context.WithTimeout(context.Background(), StopTimeout)
	defer stopCancel()
	for _, ps := range publicServers {
		go func() { _ = ps.Shutdown(stopCtx) }()
	}
	if err := srv.Shutdown(stopCtx); err != nil {
		log.Warn("requests still in flight at the stop deadline were cut off", "error", err)
		_ = srv.Close()
	}
	for _, ps := range publicServers {
		if err := ps.Shutdown(stopCtx); err != nil {
			_ = ps.Close()
		}
	}
	if h.stopped != nil {
		h.stopped()
	}
	cancel()
	<-publicDone
	if tn != nil {
		tn.stop(stopCtx)
		<-tn.done
	}
	log.Info("stopped")
	return ExitOK
}

type installation struct {
	ID     string
	Canary envelope.Envelope
}

// ensureInstallation returns the installation, creating it with its KEK
// canary and its installation.initialized audit event on first start, in
// one write job, as the TypeScript server's ensureInstallation does.
func ensureInstallation(ctx context.Context, store *storage.DB, rootKEK []byte) (installation, bool, error) {
	var inst installation
	created := false
	err := store.Write(ctx, func(tx *storage.Tx) error {
		created = false
		q := query.New(tx)
		row, err := q.GetInstallation(ctx)
		if errors.Is(err, sql.ErrNoRows) {
			id := ids.New(ids.Installation)
			canary, err := envelope.NewCanary(rootKEK, id)
			if err != nil {
				return err
			}
			b, err := json.Marshal(canary)
			if err != nil {
				return err
			}
			if err := q.CreateInstallation(ctx, query.CreateInstallationParams{ID: id, KekCanary: string(b)}); err != nil {
				return err
			}
			now := time.Now().UnixMicro()
			if err := q.InsertRootKEKVersion(ctx, query.InsertRootKEKVersionParams{
				Version:     1,
				Canary:      string(b),
				State:       "active",
				CreatedAt:   now,
				ActivatedAt: sql.NullInt64{Int64: now, Valid: true},
			}); err != nil {
				return err
			}
			if _, err := audit.Record(ctx, tx, audit.Event{
				Type:     "installation.initialized",
				Decision: audit.Info,
				Metadata: jsvalue.Object{{Key: "installationId", Value: id}},
			}); err != nil {
				return err
			}
			inst, created = installation{ID: id, Canary: canary}, true
			return nil
		}
		if err != nil {
			return err
		}
		inst = installation{ID: row.ID}
		if err := json.Unmarshal([]byte(row.KekCanary), &inst.Canary); err != nil {
			return fmt.Errorf("the installation's canary is not an envelope: %w", err)
		}
		return nil
	})
	return inst, created, err
}

func verify(rootKEK []byte, inst installation) bool {
	return envelope.VerifyCanary(rootKEK, inst.Canary, inst.ID)
}

// NewBackend is the HTTP layer's Backend serve uses: the installation and
// readiness, read from store (the read path's parity tests use it).
func NewBackend(store *storage.DB, rootKEK []byte) httpserver.Backend {
	return &backend{store: store, rootKeys: envelope.NewKeyRing(1, rootKEK)}
}

// backend answers the HTTP layer's reads.
type backend struct {
	store    *storage.DB
	rootKEK  []byte
	rootKeys *envelope.KeyRing
}

func (b *backend) keys() *envelope.KeyRing { return envelope.EnsureKeyRing(b.rootKeys, b.rootKEK) }

func (b *backend) InstallationID(ctx context.Context) (string, error) {
	row, err := query.New(b.store.Reader()).GetInstallation(ctx)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	return row.ID, err
}

// Ready checks, as the TypeScript server's /readyz: the schema version is
// this build's, the loaded Root KEK opens the canary, the installation
// exists.
func (b *backend) Ready(ctx context.Context) (schema, kek, inst bool) {
	q := query.New(b.store.Reader())
	if v, err := q.GetSchemaVersion(ctx); err == nil {
		schema = v.Version == db.SchemaVersion || (v.Version > db.SchemaVersion && v.CompatibleFrom <= db.SchemaVersion)
	}
	row, err := q.GetInstallation(ctx)
	if err != nil {
		return schema, false, false
	}
	var canary envelope.Envelope
	if json.Unmarshal([]byte(row.KekCanary), &canary) == nil {
		if key, ok := b.keys().Key(row.RootKekVersion); ok {
			kek = envelope.VerifyCanary(key, canary, row.ID)
		}
	}
	return schema, kek, true
}
