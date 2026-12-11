// SPDX-License-Identifier: AGPL-3.0-or-later

package daemon

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/varlatch/varlatch/go/lib/backup"
	"github.com/varlatch/varlatch/go/lib/backup/hosted"
	"github.com/varlatch/varlatch/go/lib/envelope"
	"github.com/varlatch/varlatch/go/lib/storage"
	"github.com/varlatch/varlatch/go/server/backups"
	"github.com/varlatch/varlatch/go/server/capabilities"
	"github.com/varlatch/varlatch/go/server/config"
	"github.com/varlatch/varlatch/go/server/kek"
	"github.com/varlatch/varlatch/go/server/maintenance"
	"github.com/varlatch/varlatch/go/server/publictls"
	"github.com/varlatch/varlatch/go/server/replication"
	"github.com/varlatch/varlatch/go/server/tailnet"
	"github.com/varlatch/varlatch/go/server/upgraderequests"
	"github.com/varlatch/varlatch/go/server/watcher"
	"github.com/varlatch/varlatch/go/server/write"
)

// Host commands write through the daemon (feature-parity decision 11).
// The write path's gates are in the daemon's memory (go/server/write), so
// a command that wrote beside a running varlatchd could commit in the
// middle of an effect the daemon holds open. So:
//
//   - serve holds an exclusive lock on varlatchd.lock in the data
//     directory for its whole life (lockDataDir); a second serve, or a
//     serve while an offline command runs, refuses to start;
//   - serve listens on varlatchd.sock in the data directory (mode 0600)
//     and accepts a connection only from its own user or root (the peer's
//     credentials, SO_PEERCRED). A command sent there runs inside the
//     daemon, with its storage engine, its gates and its writer;
//   - `varlatchd admin ...` first tries the socket. If nothing answers, it
//     takes the lock without waiting: with it, it runs the same command
//     offline, in its own process; without it (a varlatchd holds the lock
//     but its socket does not answer) it refuses and writes nothing.

// The data directory's files of this mechanism.
const (
	ControlSocket = "varlatchd.sock"
	LockFile      = "varlatchd.lock"
)

var errLocked = errors.New("the data directory's lock is held")

// maxSocketPath is the longest path a Unix socket address holds on Linux
// (sun_path is 108 bytes, with its terminating NUL).
const maxSocketPath = 107

// controlTimeout bounds one command sent to the socket.
var controlTimeout = 5 * time.Minute

// hostEnv is what a host command runs with: the daemon's, or an offline
// command's own.
type hostEnv struct {
	cfg        *config.Config
	store      *storage.DB
	rootKEK    []byte
	rootKeys   *envelope.KeyRing
	kekLoad    kek.LoadResult
	kekEngine  *kek.Engine
	relabelled []kek.Relabelled
	gates      *write.Gates
	// admission is the maintenance gate, backups the backup service
	// (backup.go).
	admission *maintenance.Admission
	backups   *backups.Service
	// capabilityRepair is whether Capabilities may be admitted
	// (capabilities.Repair); a migration's transfer makes them wait again.
	capabilityRepair *capabilities.Repair
	log              *slog.Logger
	// watcher is the offline watcher's client, in a running varlatchd; nil
	// offline.
	watcher                *watcher.Service
	replication            *replication.Service
	replicationUnavailable string
	// tune adjusts the backup service's options (tests).
	tune func(*backups.Options)
	// tailnet is the tailnet node's pin and report, in a running varlatchd
	// with tailnet = on; nil otherwise. node is that varlatchd's tailnet
	// runner (the node itself, its hold and its certificate).
	tailnet *tailnet.Manager
	node    *tailnetRunner
	// public is public HTTPS's certificate manager, in a running varlatchd
	// with listen_https; nil otherwise.
	public *publictls.Manager
	// launcher holds the launcher-authoritative Status received over the
	// private channel (ADR-0076 L3b); nil when not started by the launcher.
	launcher *launcherState
	// outboundGitHubDenied is set when varlatchd's outbound policy refuses a
	// GitHub release check or download so the Release tab points to offline
	// `--from-dir` upload or a newer image.
	outboundGitHubDenied atomic.Bool
	// serving is set once the HTTP listener serves, in a running
	// varlatchd; nil offline. admin status reports it.
	serving *atomic.Bool
	// ready is the /readyz checks of a running varlatchd; nil offline.
	ready func(context.Context) (schema, kek, inst bool)
	// endStreams ends the dashboards' live updates, in a running varlatchd;
	// nil offline.
	endStreams func()
	// configPath is a running varlatchd's configuration file, which a
	// reload of the backup selection reads again; "" offline. configDir is
	// its directory, online and offline: the hosted detach record's place.
	configPath string
	configDir  string
	// staging is a running varlatchd's web upgrade read credentials, held
	// in memory for the snapshot run to claim (upgradecredential.go); nil
	// offline.
	staging *upgraderequests.Staging
}

type controlRequest struct {
	Args []string `json:"args"`
	// Secret is a read credential a host command hands over for this one
	// call (hostedremote.go): never an argument, never logged or kept.
	Secret []byte `json:"secret,omitempty"`
	// ReadCredentials is a bucket read key for this one call (a remote
	// check's), never written or logged.
	ReadCredentials *backup.ReadKey `json:"readCredentials,omitempty"`
}

type controlResponse struct {
	Stdout []byte `json:"stdout"`
	Stderr []byte `json:"stderr"`
	Status int    `json:"status"`
}

// controlServer serves host commands on the daemon's socket.
type controlServer struct {
	ln       *net.UnixListener
	env      *hostEnv
	log      *slog.Logger
	inFlight sync.WaitGroup
	// accepting is closed when the accept loop has returned: no handler is
	// registered after it.
	accepting chan struct{}
	// handled, when set (tests), runs as each handler starts.
	handled func()
}

// listenControl opens the socket. The caller holds the data directory's
// lock, so a socket file already there is a dead daemon's, and goes.
func listenControl(env *hostEnv, log *slog.Logger) (*controlServer, error) {
	path := filepath.Join(env.cfg.DataDir, ControlSocket)
	if len(path) > maxSocketPath {
		return nil, fmt.Errorf("the socket's path %s is longer than a Unix socket's %d bytes: give varlatchd a data directory with a shorter path", path, maxSocketPath)
	}
	if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	// The socket is created under a umask that keeps it the owner's only;
	// the mode is set again after, and the peer check is what decides.
	ln, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		return nil, err
	}
	if err := os.Chmod(path, 0o600); err != nil {
		_ = ln.Close()
		return nil, err
	}
	return &controlServer{ln: ln, env: env, log: log, accepting: make(chan struct{})}, nil
}

// serve accepts commands until the listener closes. Handlers are
// registered only here, on this goroutine, so once it returns no handler
// starts.
func (c *controlServer) serve(ctx context.Context) {
	defer close(c.accepting)
	for {
		conn, err := c.ln.AcceptUnix()
		if err != nil {
			return
		}
		c.inFlight.Add(1)
		go func() {
			defer c.inFlight.Done()
			defer conn.Close()
			if c.handled != nil {
				c.handled()
			}
			c.handle(ctx, conn)
		}()
	}
}

// close stops accepting, waits for the accept loop to return (a connection
// it accepted just before is registered by then), then for every command
// in flight: only then may the database close.
func (c *controlServer) close() {
	_ = c.ln.Close()
	<-c.accepting
	c.inFlight.Wait()
}

func peerAllowed(uid int) bool { return uid == 0 || uid == os.Getuid() }

// peerOfConn is peerUID; tests fake a root peer with it.
var peerOfConn = peerUID

func (c *controlServer) handle(ctx context.Context, conn *net.UnixConn) {
	uid, ok := peerOfConn(conn)
	if !ok || !peerAllowed(uid) {
		c.log.Warn("control socket: a connection from another user was refused", "uid", uid)
		return
	}
	_ = conn.SetDeadline(time.Now().Add(controlTimeout))
	req, ok := readControlRequest(conn)
	if !ok {
		return
	}
	defer clear(req.Secret)
	if req.ReadCredentials != nil {
		defer req.ReadCredentials.Clear()
	}
	// A secret is a read credential: at most its file's limit, refused
	// before anything runs.
	if len(req.Secret) > hosted.MaxReadCredentialBytes {
		_ = json.NewEncoder(conn).Encode(controlResponse{Stderr: []byte(fmt.Sprintf("varlatchd admin %s: the secret beside the command is larger than a read credential (%d bytes at most); nothing was run\n", req.Args[0], hosted.MaxReadCredentialBytes)), Status: 64})
		return
	}
	_ = conn.SetDeadline(time.Now().Add(commandTimeout(req.Args)))
	if checksRemote(req.Args) {
		// A remote check ends when its client hangs up (stopped, or gone):
		// nobody waits for it, and it holds the backup lock and an
		// admission slot like any admitted request (refused while
		// maintenance is active and counted in Busy).
		gone, hungUp := context.WithCancel(ctx)
		defer hungUp()
		defer watchHangUp(conn, hungUp)()
		ctx = context.WithValue(ctx, clientGoneKey{}, gone)
	}
	var stdout, stderr bytes.Buffer
	status := runHostWith(withPeer(withSecret(ctx, req.Secret), uid), c.env, req.Args, req.ReadCredentials, &stdout, &stderr)
	_ = json.NewEncoder(conn).Encode(controlResponse{Stdout: stdout.Bytes(), Stderr: stderr.Bytes(), Status: status})
}

// maxControlRequest bounds a request on the control socket.
const maxControlRequest = 2 << 20

// readControlRequest reads one request (a JSON document and a newline, the
// client then shuts its side) into a buffer it wipes once decoded: a read
// key in it is then only in the request's own slices, which the handler
// clears.
func readControlRequest(conn io.Reader) (controlRequest, bool) {
	buf := make([]byte, 0, 4096)
	defer func() { clear(buf[:cap(buf)]) }()
	chunk := make([]byte, 4096)
	defer clear(chunk)
	for len(buf) <= maxControlRequest {
		n, err := conn.Read(chunk)
		if len(buf)+n > cap(buf) {
			grown := make([]byte, len(buf), max(2*cap(buf), len(buf)+n))
			copy(grown, buf)
			clear(buf[:cap(buf)])
			buf = grown
		}
		buf = append(buf, chunk[:n]...)
		if bytes.IndexByte(chunk[:n], '\n') >= 0 || err != nil {
			break
		}
	}
	var req controlRequest
	if len(buf) > maxControlRequest || json.Unmarshal(bytes.TrimSpace(buf), &req) != nil || len(req.Args) == 0 {
		req.ReadCredentials.Clear()
		clear(req.Secret)
		return controlRequest{}, false
	}
	return req, true
}

// clientGoneKey is the context value of a command whose client may hang up:
// a context cancelled when it does.
type clientGoneKey struct{}

// checksRemote is whether args check a remote copy: verify-remote, and run
// --verify-remote, whose check ends when the client hangs up.
func checksRemote(args []string) bool {
	return len(args) >= 2 && args[0] == "backup" &&
		(args[1] == "verify-remote" || args[1] == "run" && slices.Contains(args[2:], "--verify-remote"))
}

// remoteCheckContext is ctx for a remote check: ended also when the
// command's client hangs up, when it is one that may (clientGoneKey).
func remoteCheckContext(ctx context.Context) (context.Context, context.CancelFunc) {
	ctx, cancel := context.WithCancel(ctx)
	if gone, ok := ctx.Value(clientGoneKey{}).(context.Context); ok {
		stop := context.AfterFunc(gone, cancel)
		return ctx, func() { stop(); cancel() }
	}
	return ctx, cancel
}

// controlAnswers is whether a varlatchd answers on the data directory dir's
// control socket (its own Unix socket, never a destination): the probe a
// command that must not run beside a running varlatchd makes first.
func controlAnswers(dir string, timeout time.Duration) bool {
	conn, err := net.DialTimeout("unix", filepath.Join(dir, ControlSocket), timeout)
	if err != nil {
		return false
	}
	_ = conn.Close()
	return true
}

// route runs a host command: through the daemon's socket, else offline
// under the lock, else not at all. args[0] is the command, configDir the
// configuration file's directory.
func route(cfg *config.Config, configDir string, args []string, stdout, stderr io.Writer) int {
	return routeCarrying(cfg, configDir, args, handover{}, stdout, stderr)
}

// routeWith is route carrying optional one-time credentials for this call
// alone (sent over the control socket, never written or logged).
func routeWith(cfg *config.Config, configDir string, args []string, creds *backup.ReadKey, stdout, stderr io.Writer) int {
	return routeCarrying(cfg, configDir, args, handover{creds: creds}, stdout, stderr)
}

// routeWithSecret is route with a secret handed over beside the arguments
// (a read credential, hostedremote.go): in the request to the daemon, or
// in the offline command's context.
func routeWithSecret(cfg *config.Config, configDir string, args []string, secret []byte, stdout, stderr io.Writer) int {
	return routeCarrying(cfg, configDir, args, handover{secret: secret}, stdout, stderr)
}

// handover is what a host command hands over for one call beside its
// arguments: a hosted read credential (secret) or a bucket read key
// (creds), never both.
type handover struct {
	secret []byte
	creds  *backup.ReadKey
}

// routeCarrying is route with h handed over.
func routeCarrying(cfg *config.Config, configDir string, args []string, h handover, stdout, stderr io.Writer) int {
	what := "varlatchd admin " + args[0]
	owner, id, err := checkClientDir(cfg.DataDir, os.Getuid())
	if err != nil {
		fmt.Fprintf(stderr, "%s: %v; nothing was sent or written\n", what, err)
		return ExitConfig
	}
	if uc, status := daemonConn(cfg, owner, what, stderr); status != ExitOK {
		return status
	} else if uc != nil {
		return viaSocketWith(uc, what, args, h, stdout, stderr)
	}
	if args[0] == "watcher" && len(args) > 1 && args[1] == "status" {
		// Offline, watcher status reads varlatchd.conf and the credential
		// file only: no data directory lock, nothing created (a root-owned
		// varlatchd.lock made before the first start would keep varlatchd
		// from starting).
		return runWatcherOp(&hostEnv{cfg: cfg, configDir: configDir}, args[1:], stdout, stderr)
	}
	if args[0] == "replication" && len(args) > 1 && args[1] == "status" {
		return runReplicationOp(&hostEnv{cfg: cfg, configDir: configDir}, args[1:], stdout, stderr)
	}
	// The lock comes first, as the TypeScript admin CLI takes its operator
	// lease before it reads the gate: flock needs varlatchd.lock to exist
	// (an empty file, no state), and a gate read before the lock could
	// change before the command runs (a daemon starting meanwhile).
	unlock, err := lockDataDir(cfg.DataDir)
	if errors.Is(err, errLocked) {
		fmt.Fprintf(stderr, "%s: a varlatchd holds the data directory %s, but its control socket does not answer; nothing was written. "+
			"Check that varlatchd is running and ready, then run the command again.\n", what, cfg.DataDir)
		return ExitFailure
	}
	if err != nil {
		fmt.Fprintf(stderr, "%s: cannot lock the data directory %s: %v\n", what, cfg.DataDir, err)
		return ExitFailure
	}
	defer unlock()
	if owner >= 0 {
		if err := sameDir(cfg.DataDir, id); err != nil {
			fmt.Fprintf(stderr, "%s: %v; nothing was written\n", what, err)
			return ExitFailure
		}
	}
	// Offline, nothing opens the database before it is needed: its first
	// use creates the schema and the installation.
	//   - The maintenance commands and backup status work on the data
	//     directory's files only (maintenance.json, backups/*.json).
	//   - Under a gate, a command that writes and a backup run are refused
	//     before the database is opened, as in the daemon.
	if fileOnly(args) {
		env := &hostEnv{cfg: cfg, configDir: configDir, admission: maintenance.Open(cfg.DataDir, nil), log: slog.New(slog.NewTextHandler(stderr, nil))}
		env.backups = newBackups(env)
		return runHostWith(withSecret(context.Background(), h.secret), env, args, h.creds, stdout, stderr)
	}
	// Mid-upgrade the database may be away, or one an undo discards.
	if err := upgradeOver(configDir); err != nil {
		fmt.Fprintf(stderr, "%s: %v; nothing was written\n", what, err)
		return ExitFailure
	}
	if maintenance.Open(cfg.DataDir, nil).Isolated() {
		switch {
		case writes(args[0]), args[0] == "restore":
			fmt.Fprintf(stderr, "%s: %s\n", what, MaintenanceRefusal)
			return ExitFailure
		case args[0] == "backup":
			if len(args) > 1 && args[1] == "verify-remote" {
				fmt.Fprintf(stderr, "%s %s: %s\n", what, args[1], backups.ErrMaintenanceRemote.Error())
			} else {
				fmt.Fprintf(stderr, "%s %s: %s\n", what, args[1], backups.ErrMaintenance.Error())
			}
			return ExitFailure
		}
	}
	if args[0] == "restore" {
		if _, err := os.Lstat(cfg.DatabasePath()); errors.Is(err, os.ErrNotExist) {
			return clearStaleHold(cfg.DataDir, stdout, stderr)
		}
	}
	env, status := openOffline(cfg, what, stderr)
	if env == nil {
		return status
	}
	env.configDir = configDir
	env.backups = newBackups(env)
	defer env.store.Close()
	return runHostWith(withSecret(context.Background(), h.secret), env, args, h.creds, stdout, stderr)
}

// daemonConn is a connection to the varlatchd answering on the data
// directory's control socket: nil (ExitOK) when none answers; a refusal,
// printed, when the process there is not the data directory's owner (or
// root), so a socket someone else put there is refused before anything is
// sent.
func daemonConn(cfg *config.Config, owner int, what string, stderr io.Writer) (*net.UnixConn, int) {
	path := filepath.Join(cfg.DataDir, ControlSocket)
	conn, err := net.DialTimeout("unix", path, 5*time.Second)
	if err != nil {
		return nil, ExitOK
	}
	uc := conn.(*net.UnixConn)
	if peer, ok := peerUID(uc); !ok || !serverPeerAllowed(peer, owner) {
		_ = uc.Close()
		fmt.Fprintf(stderr, "%s: the process on %s is not the data directory's owner (uid %d) or root; nothing was sent or written\n", what, path, owner)
		return nil, ExitConfig
	}
	return uc, ExitOK
}

// fileOnly reports whether a host command reads and writes only the data
// directory's files, never the database: the maintenance commands, backup
// and restore status, and the tailnet node's handoff commands
// (tailnetnode.go).
func fileOnly(args []string) bool {
	return args[0] == "maintenance" ||
		(args[0] == "backup" || args[0] == "restore") && len(args) > 1 && args[1] == "status" ||
		args[0] == "backup" && len(args) > 1 && args[1] == "_hosted" ||
		args[0] == "tailnet" && isNodeCmd(args[1:])
}

func viaSocket(conn *net.UnixConn, what string, args []string, stdout, stderr io.Writer) int {
	return viaSocketWith(conn, what, args, handover{}, stdout, stderr)
}

// viaSocketWith is viaSocket with h beside the arguments.
func viaSocketWith(conn *net.UnixConn, what string, args []string, h handover, stdout, stderr io.Writer) int {
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(commandTimeout(args)))
	// One encoding of the request, wiped once sent: a read key or a
	// secret in it is copied nowhere else this process controls.
	raw, err := json.Marshal(controlRequest{Args: args, Secret: h.secret, ReadCredentials: h.creds})
	if err == nil {
		raw = append(raw, '\n')
		_, err = conn.Write(raw)
	}
	clear(raw)
	if err != nil {
		fmt.Fprintf(stderr, "%s: the control socket: %v\n", what, err)
		return ExitFailure
	}
	_ = conn.CloseWrite()
	var resp controlResponse
	if err := json.NewDecoder(conn).Decode(&resp); err != nil {
		// Refused (another user), or the daemon stopped meanwhile: whether
		// the command ran is unknown.
		fmt.Fprintf(stderr, "%s: varlatchd's control socket gave no answer (%v); check varlatchd's log before running the command again\n", what, err)
		return ExitFailure
	}
	_, _ = stdout.Write(resp.Stdout)
	_, _ = stderr.Write(resp.Stderr)
	return resp.Status
}
