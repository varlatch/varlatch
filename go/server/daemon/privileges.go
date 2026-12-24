// SPDX-License-Identifier: AGPL-3.0-or-later

package daemon

import (
	"os"
	"path"
	"path/filepath"
	"slices"

	"github.com/varlatch/varlatch/go/lib/backup"
	"github.com/varlatch/varlatch/go/lib/preread"
	"github.com/varlatch/varlatch/go/lib/release"
	"github.com/varlatch/varlatch/go/lib/upgradejournal"
	"github.com/varlatch/varlatch/go/server/backups"
	"github.com/varlatch/varlatch/go/server/config"
	"github.com/varlatch/varlatch/go/server/tailnet"
)

// A host command run as root works in the data directory as its owner, the
// user varlatchd runs as: the directory is that user's, so what root wrote
// there by name could be led elsewhere by a link, and would be root's
// afterwards, where varlatchd could not open it. So `varlatchd admin`, once
// it has its configuration, opens what only root may read (keepForOwner),
// becomes the owner for good (becomeOwner), and then runs.

// staysRoot are the commands that keep root's identity: those that do not
// work in the data directory or write nothing there (kek, with the
// operator's key files; config check; doctor, which reads root's files;
// outbound check; cloud connect, as the pairings below; tailnet reaches, a probe in a temporary directory), and,
// where only root may change what its path leads to, schema upgrade of
// another database.
func staysRoot(cfg *config.Config, sub string, rest []string) bool {
	switch sub {
	case "kek":
		// relabel and rotate _db write to the database offline, so they drop
		// to the data directory's owner.
		if len(rest) > 0 && rest[0] == "relabel" {
			return false
		}
		if len(rest) > 1 && rest[0] == "rotate" && rest[1] == "_db" {
			return false
		}
		return true
	case "config", "doctor", "outbound", "cloud", "conformance-probe", "conformance-fixture":
		return true
	case "backup":
		// pair and unpair write root's files beside varlatchd.conf; what
		// they change in the data directory goes through the daemon, or a
		// child as its owner (hostedpair.go).
		// run --request claims a web upgrade's read credential, which
		// varlatchd gives to root alone (upgradecredential.go).
		return len(rest) > 0 && (rest[0] == "pair" || rest[0] == "unpair") || isRequestRun(rest)
	case "watcher":
		// pair and unpair write root's files beside varlatchd.conf, and
		// varlatchd.conf (watcher.go).
		return len(rest) > 0 && (rest[0] == "pair" || rest[0] == "unpair")
	case "replication":
		return len(rest) > 0 && (rest[0] == "capture" || rest[0] == "enable" || rest[0] == "disable")
	case "tailnet":
		return len(rest) > 0 && rest[0] == "reaches"
	case "schema":
		cmd, _, database, _ := schemaArguments(rest)
		return cmd == "upgrade" && database != "" && databaseIsRoots(cfg, database)
	}
	return false
}

// databaseIsRoots is whether database is root's own database: a file of root's,
// with no other name, in a directory that is root's alone, and not the
// configured one, whatever the path it is given by.
func databaseIsRoots(cfg *config.Config, database string) bool {
	info, err := os.Lstat(database)
	if err != nil || !info.Mode().IsRegular() || !rootsOnlyName(info) || !rootsAlone(filepath.Dir(database)) {
		return false
	}
	live, err := os.Stat(cfg.DatabasePath())
	return err != nil || !os.SameFile(info, live)
}

// leftovers are the names root-run commands of an earlier release (0.50.0
// before rc.4) made in the data directory, as path.Match patterns below it,
// that varlatchd opens or writes again: nothing else of root's there is
// given to its owner. The directories are varlatchd's own.
var leftovers = append([]string{
	config.DatabaseFile, config.DatabaseFile + "-wal", config.DatabaseFile + "-shm",
	LockFile, "migration.json", backup.GateFile, release.ReleaseCheckFile, ".migration-frozen-mig_*.db",
	tailnet.PinFile, tailnet.ListenersFile, tailnet.HoldFile, TakeoverFile, IssuanceFile,
	tailnet.StateDir, tailnet.StateDir + "/*", tailnet.StateDir + "/*/*", tailnet.StateDir + "/*/*/*",
	backups.Dir, backups.Dir + "/*.vltbak", backups.Dir + "/*.json",
	backups.Dir + "/.work-*", backups.Dir + "/.work-*/*", backups.Dir + "/.work-*/*/*",
	backups.Dir + "/.remote-*", backups.Dir + "/.remote-*/*", backups.Dir + "/.remote-*/*/*",
	backups.Dir + "/.bucket-test-*", backups.Dir + "/.bucket-test-*/*", backups.Dir + "/.bucket-test-*/*/*",
	"upgrades", "upgrades/*", "upgrades/*/snapshot.vltbak",
	"upgrades/*/db", "upgrades/*/db/" + config.DatabaseFile + "*", "upgrades/*/original", "upgrades/*/original/" + config.DatabaseFile + "*",
}, restoreScratch()...)

// restoreScratch is all a restore may leave, down to an archive it unpacked
// in a directory of its scratch's.
func restoreScratch() []string {
	var out []string
	for _, name := range backup.RestoreScratch {
		out = append(out, name, name+"/*", name+"/*/*", name+"/*/*/*")
	}
	return out
}

// isLeftover is whether a path below the data directory, slash-separated,
// is one of leftovers.
func isLeftover(rel string) bool {
	return slices.ContainsFunc(leftovers, func(p string) bool {
		ok, _ := path.Match(p, rel)
		return ok
	})
}

// keepForOwner keeps what a command reads outside the data directory open:
// the upgrade journal, the two keys, a backup's destination, a restore's
// archive and key, the tailnet's key and a name takeover's authority. One
// that cannot be opened is refused where it is used, as it would have been.
func keepForOwner(cfg *config.Config, configDir, sub string, rest []string) {
	preread.Keep(filepath.Join(configDir, upgradejournal.File), nil)
	noteBoundToUpgrade(configDir)
	if cfg.KeyProtection == nil {
		preread.Keep(cfg.RootKEKFile, nil)
		preread.Keep(cfg.NextRootKEKFile(), nil)
		preread.Keep(cfg.BackupKeyFile, nil)
	}
	if cfg.Tailnet != nil && sub == "tailnet" {
		preread.Keep(cfg.Tailnet.AuthKeyFile, nil)
	}
	switch sub {
	case "backup":
		if rest[0] == "restore" {
			args, _ := restoreArgs(rest[1:])
			preread.Keep(args["--in"], nil)
			preread.Keep(args["--backup-key-file"], nil)
			preread.Keep(args["--download-token-file"], preread.OpenRegular)
			preread.Keep(args["--read-key-file"], preread.OpenRegular)
			if dir := args["--replica-dir"]; dir != "" {
				keepReplicaDir(dir, args["--seq"])
			}
			return
		}
		// A read credential's file is root's: opened now, read after; a
		// regular file only, never waiting on a FIFO.
		if a, ok := parseRemoteArgs(rest, true); ok && a.file != "-" {
			preread.Keep(a.file, preread.OpenRegular)
		}
		if cfg.BackupDestinationsFile == "" {
			return
		}
		preread.Keep(cfg.BackupDestinationsFile, nil)
		if d, err := backup.ReadDestination(cfg.BackupDestinationsFile, cfg.BackupDestination); err == nil {
			credentials := d.WriteCredentialsFile
			if !filepath.IsAbs(credentials) {
				credentials = filepath.Join(filepath.Dir(cfg.BackupDestinationsFile), credentials)
			}
			preread.Keep(credentials, nil)
		}
	case "tailnet":
		c, _ := nodeArgs(rest)
		preread.Keep(c.oauthFile, checkedSecretFile)
		preread.Keep(c.headscaleKeyFile, checkedSecretFile)
	}
}

// rootOverOwner is whether root runs this over a data directory that is
// another user's.
func rootOverOwner(dataDir string) bool {
	if !adminAsRoot() {
		return false
	}
	st, err := os.Stat(dataDir)
	return err == nil && statOwner(st) > 0
}

// actsAsOwner is varlatchd's answer, in `admin config check`, that its host
// commands run as root work as the data directory's owner: setup refuses to
// restore with one that does not say so.
const actsAsOwner = true
