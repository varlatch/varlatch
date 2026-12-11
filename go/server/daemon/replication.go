// SPDX-License-Identifier: AGPL-3.0-or-later

package daemon

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/varlatch/varlatch/go/lib/backup"
	"github.com/varlatch/varlatch/go/lib/buildinfo"
	"github.com/varlatch/varlatch/go/lib/clouddir"
	"github.com/varlatch/varlatch/go/lib/replica"
	"github.com/varlatch/varlatch/go/lib/storage"
	"github.com/varlatch/varlatch/go/server/backups"
	"github.com/varlatch/varlatch/go/server/config"
	"github.com/varlatch/varlatch/go/server/db"
	"github.com/varlatch/varlatch/go/server/outbound"
	"github.com/varlatch/varlatch/go/server/replication"
)

const (
	replicationUsage             = "Usage: varlatchd admin replication enable [--destination <name>] | disable | capture on|off | status [--json] | self-check"
	replicationReasonUnavailable = "replication_unavailable"
)

// Test seams for ownership preservation and control transport injection.
var (
	repPreserveOwner        = preserveFileOwner
	repGeteuid              = os.Geteuid
	replicationTickInterval time.Duration
	replicaControlClient    = func(string) (replica.HTTPDoer, error) {
		return outbound.ReplicaControlClient(outbound.ReplicaOptions{Timeout: 30 * time.Second}), nil
	}
	replicaStorageClient = func(host, allow string) (replica.HTTPDoer, error) {
		return outbound.ReplicaStorageClient(outbound.ReplicaOptions{AllowedHost: host, StorageAllow: allow})
	}
)

func replicationArgs(rest []string) (op, dest string, on, asJSON bool, msg string) {
	if len(rest) == 0 {
		return "", "", false, false, replicationUsage
	}
	op = rest[0]
	args := rest[1:]
	switch {
	case op == "enable" && len(args) == 0:
		return op, "", false, false, ""
	case op == "enable" && len(args) == 2 && args[0] == "--destination" && backup.HostedNamePattern.MatchString(args[1]):
		return op, args[1], false, false, ""
	case op == "disable" && len(args) == 0, op == "status" && len(args) == 0, op == "_reload" && len(args) == 0:
		return op, "", false, false, ""
	case op == "self-check" && len(args) == 0:
		return op, "", false, false, ""
	case op == "capture" && len(args) == 1 && (args[0] == "on" || args[0] == "off"):
		return op, "", args[0] == "on", false, ""
	case op == "status" && len(args) == 1 && args[0] == "--json":
		return op, "", false, true, ""
	}
	return "", "", false, false, replicationUsage
}

func hasHostedReplicationDest(configDir string, cfg *config.Config) bool {
	destFile := cfg.BackupDestinationsFile
	if destFile == "" && configDir != "" {
		destFile = filepath.Join(configDir, defaultDestinationsFile)
	}
	_, err := replication.SelectHostedDestination(destFile, "")
	return err == nil || errors.Is(err, replication.ErrAmbiguousDestination)
}

func startReplicationInit(ctx context.Context, configDir string, cfg *config.Config, store *storage.DB, col *replication.PageCollector, log *slog.Logger) (*replication.Service, error) {
	disable := func() {
		if store != nil {
			store.SetCaptureEnabled(false)
			store.ResetCaptureCursor()
		}
		if col != nil {
			col.Disable()
		}
	}
	destFile := cfg.BackupDestinationsFile
	if destFile == "" && configDir != "" {
		if cand := filepath.Join(configDir, defaultDestinationsFile); func() bool { _, e := os.Stat(cand); return e == nil }() {
			destFile = cand
		}
	}
	svc, err := replication.NewService(replication.ServiceOptions{
		ConfigDir: configDir, DataDir: cfg.DataDir, DestinationsFile: destFile, ServiceGID: os.Getgid(), UserAgent: "varlatchd/" + buildinfo.Version,
		ControlClient: replicaControlClient, Logger: log, DB: store, Collector: col, TickInterval: replicationTickInterval,
		SelfCheckFreeSpace: backups.AvailableSpace,
		BEK:                func() (backup.BEK, error) { return replication.LoadBEKFile(cfg.BackupKeyFile) },
		ConfigJSON:         func() ([]byte, error) { return backups.ConfigurationJSON(cfg) },
		Release:            replica.Release{Version: buildinfo.Version, APIMajor: backups.APIMajor, DatabaseSchema: db.SchemaVersion},
	})
	if err != nil {
		disable()
		if log != nil {
			log.Error("replication unavailable: service init failed", "reason", replicationReasonUnavailable, "error", err)
		}
		return nil, fmt.Errorf("service init failed: %w", err)
	}
	if herr := store.WALHookError(); herr != nil && log != nil {
		log.Warn("replication: WAL hook registration failed; capture disabled (writes and backups unaffected)", "error", herr)
	}
	rec, rerr := svc.StartupRecover(ctx)
	if rerr != nil {
		disable()
		if log != nil {
			log.Error("replication unavailable: startup recovery failed", "reason", replicationReasonUnavailable, "error", rerr)
		}
		return nil, fmt.Errorf("startup recovery failed: %w", rerr)
	}
	if log != nil {
		log.Info("replication startup recovery", "action", rec.Action, "reason", rec.Reason, "orphansRemoved", rec.OrphansRemoved)
	}
	return svc, nil
}

// replicationTargetOwner returns the FileInfo whose uid/gid should own
// replication.json: when the file already exists (and is not root-owned while
// root runs over a service-owned data directory), preserve its owner/group;
// when root creates it (or rewrites a root-owned file over a service-owned
// data directory), give it to the data directory's service user.
func replicationTargetOwner(cfg *config.Config, existing fs.FileInfo) fs.FileInfo {
	if repGeteuid() == 0 && cfg != nil && cfg.DataDir != "" {
		if existing == nil || statOwner(existing) == 0 {
			if di, err := os.Stat(cfg.DataDir); err == nil && statOwner(di) > 0 {
				return di
			}
		}
	}
	return existing
}

func writeReplicationBytesAtomic(path string, data []byte, mode fs.FileMode, ownerInfo fs.FileInfo) error {
	f, err := os.CreateTemp(filepath.Dir(path), ".replication.json.*.tmp")
	if err != nil {
		return err
	}
	tmp := f.Name()
	cleanup := func() { _ = os.Remove(tmp) }
	if err := f.Chmod(mode); err != nil {
		_ = f.Close()
		cleanup()
		return err
	}
	if err := repPreserveOwner(ownerInfo, f); err != nil {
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
	return renameSynced(tmp, path)
}

func runReplicationCapture(cfg *config.Config, configPath string, on bool, stdout, stderr io.Writer) int {
	configDir := clouddir.Dir(filepath.Dir(configPath))
	cfg, err := cloudReady(cfg, configPath)
	if err != nil {
		fmt.Fprintf(stderr, "varlatchd admin replication capture: %s\n", err)
		return ExitFailure
	}
	repPath := filepath.Join(configDir, replication.ConfigFileName)

	prevInfo, statErr := os.Lstat(repPath)
	hadPrev := statErr == nil
	var prevBytes []byte
	if hadPrev {
		if !prevInfo.Mode().IsRegular() {
			fmt.Fprintf(stderr, "varlatchd admin replication capture: %s is not a regular file\n", repPath)
			return ExitFailure
		}
		var rerr error
		prevBytes, rerr = os.ReadFile(repPath)
		if rerr != nil {
			fmt.Fprintf(stderr, "varlatchd admin replication capture: %v\n", rerr)
			return ExitFailure
		}
	}

	repCfg, exists, err := replication.LoadConfig(configDir)
	if err != nil {
		fmt.Fprintf(stderr, "varlatchd admin replication capture: %v\n", err)
		return ExitFailure
	}
	if !exists || !repCfg.Enabled {
		fmt.Fprintf(stderr, "varlatchd admin replication capture: replication is not enabled (%s absent or disabled)\n", replication.ConfigFileName)
		return ExitFailure
	}
	repCfg.FormatVersion = replication.ConfigFormatVersion
	repCfg.Capture = on
	newBytes, err := json.Marshal(repCfg)
	if err != nil {
		fmt.Fprintf(stderr, "varlatchd admin replication capture: %v\n", err)
		return ExitFailure
	}
	newBytes = append(newBytes, '\n')

	ownerInfo := replicationTargetOwner(cfg, prevInfo)
	if err := writeReplicationBytesAtomic(repPath, newBytes, 0o600, ownerInfo); err != nil {
		fmt.Fprintf(stderr, "varlatchd admin replication capture: %v\n", err)
		return ExitFailure
	}

	if controlAnswers(cfg.DataDir, 2*time.Second) {
		var out, errb bytes.Buffer
		if route(cfg, configDir, []string{"replication", "_reload"}, &out, &errb) != ExitOK {
			if hadPrev {
				_ = writeReplicationBytesAtomic(repPath, prevBytes, prevInfo.Mode().Perm(), prevInfo)
			} else {
				_ = os.Remove(repPath)
			}
			fmt.Fprintf(stderr, "varlatchd admin replication capture: reload failed: %s\n", strings.TrimSpace(errb.String()))
			return ExitFailure
		}
	}
	mode := "off"
	if on {
		mode = "on"
	}
	fmt.Fprintf(stdout, "Replication capture: %s\n", mode)
	return ExitOK
}

func writeReplicationConfig(cfg *config.Config, configDir string, repCfg replication.Config) error {
	repPath := filepath.Join(configDir, replication.ConfigFileName)
	prev, err := os.Lstat(repPath)
	repCfg.FormatVersion = replication.ConfigFormatVersion
	if err == nil && !prev.Mode().IsRegular() {
		return fmt.Errorf("%s is not a regular file", repPath)
	}
	raw, merr := json.Marshal(repCfg)
	if merr != nil {
		return merr
	}
	return writeReplicationBytesAtomic(repPath, append(raw, '\n'), 0o600, replicationTargetOwner(cfg, prev))
}
func reloadRunningReplication(cfg *config.Config, configDir string) error {
	if controlAnswers(cfg.DataDir, 2*time.Second) {
		var out, errb bytes.Buffer
		if route(cfg, configDir, []string{"replication", "_reload"}, &out, &errb) != ExitOK {
			return fmt.Errorf("reload failed: %s", strings.TrimSpace(errb.String()))
		}
	}
	return nil
}
func writeAndReloadReplication(cfg *config.Config, configDir string, repCfg replication.Config, write bool) error {
	if write {
		if err := writeReplicationConfig(cfg, configDir, repCfg); err != nil {
			return err
		}
	}
	return reloadRunningReplication(cfg, configDir)
}
func enrolAndInstallReplica(cfg *config.Config, configPath, dest, instID string, gid int) (replication.EnrolResult, error) {
	ctrl, err := replicaControlClient("")
	if err != nil {
		return replication.EnrolResult{}, err
	}
	uid := -1
	if repGeteuid() == 0 {
		uid = 0
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	return replication.Enrol(ctx, replication.EnrolOptions{
		ConfigDir: clouddir.Dir(filepath.Dir(configPath)), DataDir: cfg.DataDir, DestinationsFile: destinationsPath(cfg, configPath),
		Destination: dest, InstallationID: instID, Control: ctrl, UserAgent: "varlatchd/" + buildinfo.Version,
		Mode: clouddir.FileMode(), UID: uid, GID: gid, Persist: true,
	})
}
func runReplicationToggle(cfg *config.Config, configPath string, enable bool, rest []string, stdout, stderr io.Writer) int {
	op := "disable"
	if enable {
		op = "enable"
	}
	if abs, err := filepath.Abs(configPath); err == nil {
		configPath = abs
	}
	if !clouddir.Managed() && !adminAsRoot() {
		fmt.Fprintf(stderr, "varlatchd admin replication %s: run it as root (sudo varlatch admin replication %s); nothing was changed\n", op, op)
		return ExitFailure
	}
	_, dest, _, _, msg := replicationArgs(append([]string{op}, rest...))
	if msg != "" {
		fmt.Fprintln(stderr, msg)
		return 64
	}
	configDir, res, nextCfg, err := clouddir.Dir(filepath.Dir(configPath)), replication.EnrolResult{}, replication.Config{}, error(nil)
	if cfg, err = cloudReady(cfg, configPath); err != nil {
		fmt.Fprintf(stderr, "varlatchd admin replication %s: %s\n", op, err)
		return ExitFailure
	}
	unlock, lerr := replication.LockConfigDir(configDir)
	if lerr != nil {
		fmt.Fprintf(stderr, "varlatchd admin replication %s: %s\n", op, lerr)
		return ExitFailure
	}
	if enable {
		gid := -1
		if st, serr := os.Stat(cfg.DataDir); serr == nil {
			if g, ok := backup.FileGID(st); ok {
				gid = g
			}
		}
		if instID, ierr := installationID(cfg, configPath); ierr != nil {
			err = ierr
		} else if res, err = enrolAndInstallReplica(cfg, configPath, dest, instID, gid); err == nil {
			nextCfg = replication.Config{Enabled: true, Capture: true, Destination: res.Destination}
		}
	} else if nextCfg, _, err = replication.LoadConfig(configDir); err == nil {
		nextCfg.Enabled, nextCfg.Capture = false, false
	}
	if err == nil {
		err = writeReplicationConfig(cfg, configDir, nextCfg)
	}
	unlock()
	if err == nil {
		err = reloadRunningReplication(cfg, configDir)
	}
	if err != nil {
		fmt.Fprintf(stderr, "varlatchd admin replication %s: %s\n", op, err)
		return ExitFailure
	}
	if enable {
		fmt.Fprintf(stdout, "Replication enabled for destination %s (generation %d).\n", res.Destination, res.BackupGeneration)
	} else {
		fmt.Fprintln(stdout, "Replication: disabled")
	}
	return ExitOK
}
func autoEnrolReplicaAfterPair(cfg *config.Config, configPath string, entry backup.HostedDestination, instID string, gid int, stdout, stderr io.Writer) {
	configDir := clouddir.Dir(filepath.Dir(configPath))
	unlock, lerr := replication.LockConfigDir(configDir)
	if lerr != nil {
		fmt.Fprintf(stderr, "varlatchd admin backup pair: warning: replication re-enrolment skipped (%s); run sudo varlatch admin replication enable later\n", lerr)
		return
	}
	repCfg, exists, err := replication.LoadConfig(configDir)
	if err != nil || !exists || !repCfg.Enabled || (repCfg.Destination != "" && repCfg.Destination != entry.Name) {
		unlock()
		return
	}
	res, err := enrolAndInstallReplica(cfg, configPath, entry.Name, instID, gid)
	unlock()
	if err != nil {
		fmt.Fprintf(stderr, "varlatchd admin backup pair: warning: replication re-enrolment failed (%s); backup pairing succeeded; run sudo varlatch admin replication enable later\n", err)
	} else {
		if err = reloadRunningReplication(cfg, configDir); err != nil {
			fmt.Fprintf(stderr, "varlatchd admin backup pair: warning: replication %s\n", err)
		}
		fmt.Fprintf(stdout, "Replication credential updated for %s (generation %d).\n", res.Destination, res.BackupGeneration)
	}
}

// cleanReplica turns replication to rec's destination off and removes its
// Replication Credential: a step of unpair, under the pairing lock, which a
// retry after any interruption runs again whole.
func cleanReplica(cfg *config.Config, configPath string, rec backup.DetachRecord, stderr io.Writer) error {
	configDir := clouddir.Dir(filepath.Dir(configPath))
	repCfg, exists, err := replication.LoadConfig(configDir)
	if err != nil {
		return fmt.Errorf("replication to %s is not turned off: %s: %w (correct or remove that file, then run unpair again)", rec.Name, filepath.Join(configDir, replication.ConfigFileName), err)
	}
	if exists && (repCfg.Destination == "" || repCfg.Destination == rec.Name) {
		// Reloaded also when an earlier try already wrote it: varlatchd may
		// not have taken it. One with no replication service has none to stop.
		write := repCfg.Enabled
		repCfg.Enabled, repCfg.Capture = false, false
		if err := writeAndReloadReplication(cfg, configDir, repCfg, write); err != nil && !strings.Contains(err.Error(), replicationReasonUnavailable+": ") {
			return fmt.Errorf("replication to %s is not turned off: %w; run unpair again (after restarting varlatchd if it keeps failing)", rec.Name, err)
		}
	}
	removed, err := replication.RemoveCredentialFile(configDir, func(c replication.ReplicaCredentialFile) bool {
		return c.BoundToOriginRef(rec.Endpoint, rec.InstallationRef)
	})
	if err != nil {
		return fmt.Errorf("the Replication Credential file is not removed: %w; run unpair again", err)
	}
	path := filepath.Join(configDir, replication.CredentialFileName)
	if _, err := os.Lstat(path); err == nil && !removed {
		fmt.Fprintf(stderr, "varlatchd admin backup unpair: %s is not this destination's Replication Credential file and was left alone\n", path)
	}
	return nil
}

func replicationStatus(env *hostEnv) *replication.Status {
	if env.replication != nil {
		st := env.replication.Status()
		return &st
	}
	if env.replicationUnavailable != "" {
		return &replication.Status{
			Enabled: true, Capture: "off", Shipping: "stopped",
			Reason: replicationReasonUnavailable, ReasonText: env.replicationUnavailable,
			Degraded: []string{"unavailable"},
		}
	}
	return nil
}

func runReplicationSelfCheck(ctx context.Context, env *hostEnv, stdout, stderr io.Writer) int {
	if env.replication == nil {
		fmt.Fprintln(stderr, "replication self-check needs a running replication service")
		return ExitFailure
	}
	ctx, cancel := context.WithTimeout(ctx, backups.RemoteVerifyTimeout)
	defer cancel()
	result, err := env.replication.SelfCheck(ctx)
	if err != nil {
		fmt.Fprintln(stderr, "replication self-check could not complete")
		return ExitFailure
	}
	fmt.Fprintf(stdout, "Replication self-check: %s\n", result.Status)
	if result.Status == "failed" {
		return ExitFailure
	}
	return ExitOK
}

func runReplicationOp(env *hostEnv, rest []string, stdout, stderr io.Writer) int {
	op, _, _, asJSON, msg := replicationArgs(rest)
	if msg != "" || op == "capture" || op == "enable" || op == "disable" {
		fmt.Fprintln(stderr, replicationUsage)
		return 64
	}
	if op == "_reload" {
		if env.replication == nil {
			msg := env.replicationUnavailable
			if msg == "" {
				msg = "live varlatchd has no replication service (files written; restart varlatchd to activate replication)"
			}
			fmt.Fprintf(stderr, "varlatchd admin replication _reload: %s: %s\n", replicationReasonUnavailable, msg)
			return ExitFailure
		}
		if err := env.replication.ReloadConfig(context.Background()); err != nil {
			if errors.Is(err, storage.ErrWALHookUnavailable) {
				st := env.replication.Status()
				fmt.Fprintf(stderr, "varlatchd admin replication _reload: %s: %s\n", st.Reason, st.ReasonText)
				return ExitFailure
			}
			fmt.Fprintf(stderr, "varlatchd admin replication _reload: %v\n", err)
			return ExitFailure
		}
		return ExitOK
	}
	var st replication.Status
	live := replicationStatus(env)
	running := live != nil
	if running {
		st = *live
	} else {
		st = replication.OfflineStatus(clouddir.Dir(env.configDir), env.cfg.DataDir)
	}
	if asJSON {
		b, _ := json.Marshal(struct {
			Running bool `json:"running"`
			replication.Status
		}{running, st})
		fmt.Fprintln(stdout, string(b))
		return ExitOK
	}
	if st.Reason == replicationReasonUnavailable {
		fmt.Fprintf(stdout, "replication: unavailable (%s)\n", st.ReasonText)
		return ExitOK
	}
	fmt.Fprintf(stdout, "Replication: enabled=%v capture=%s shipping=%s", st.Enabled, st.Capture, st.Shipping)
	if st.Reason != "" {
		fmt.Fprintf(stdout, " reason=%s (%s)", st.Reason, st.ReasonText)
	}
	if len(st.Degraded) > 0 {
		fmt.Fprintf(stdout, " degraded=%s", strings.Join(st.Degraded, ","))
	}
	fmt.Fprintf(stdout, " spool=%d objects (%d B)\n", st.SpoolObjects, st.SpoolBytes)
	if st.SelfCheck != nil {
		fmt.Fprintf(stdout, "Self-check: %s\n", st.SelfCheck.Status)
	}
	if st.CredentialAdvisory != "" {
		fmt.Fprintf(stdout, "Advisory: %s\n", st.CredentialAdvisory)
	}
	return ExitOK
}
