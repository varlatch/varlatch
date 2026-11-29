// SPDX-License-Identifier: AGPL-3.0-or-later

package daemon

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"time"

	"github.com/varlatch/varlatch/go/lib/backup"
	"github.com/varlatch/varlatch/go/lib/envelope"
	"github.com/varlatch/varlatch/go/lib/preread"
	"github.com/varlatch/varlatch/go/lib/storage"
	"github.com/varlatch/varlatch/go/server/config"
	"github.com/varlatch/varlatch/go/server/kek"
	"github.com/varlatch/varlatch/go/server/maintenance"
)

const kekRelabelUsage = "Usage: varlatchd admin kek relabel [--json] [--config <file>]"

func relabelArgs(rest []string) (asJSON bool, msg string) {
	for _, a := range rest {
		if a == "--json" && !asJSON {
			asJSON = true
			continue
		}
		return false, kekRelabelUsage
	}
	return asJSON, ""
}

// runKekRelabel is `varlatchd admin kek relabel` (ADR-0066 Decision 1e, 1f):
// runs offline (as root, dropped to the data directory's owner) and runs only
// 1e's relabelling check, without starting varlatchd or upgrading the schema.
// Used when an older release ran after a rollback on a rotated installation
// and created Organizations labelled version 1, blocking its pre-upgrade
// backup before returning to a rotation-aware release.
func runKekRelabel(cfg *config.Config, rest []string, stdout, stderr io.Writer) int {
	const what = "varlatchd admin kek relabel"
	asJSON, msg := relabelArgs(rest)
	if msg != "" {
		fmt.Fprintln(stderr, msg)
		return 64
	}
	fail := func(status int, format string, args ...any) int {
		fmt.Fprintf(stderr, what+": "+format+"\n", args...)
		return status
	}
	if maintenance.Open(cfg.DataDir, nil).Isolated() {
		return fail(ExitFailure, "%s", MaintenanceRefusal)
	}
	owner, id, err := checkClientDir(cfg.DataDir, os.Getuid())
	if err != nil {
		return fail(ExitConfig, "%v; nothing was written", err)
	}
	if conn, err := net.DialTimeout("unix", filepath.Join(cfg.DataDir, ControlSocket), 5*time.Second); err == nil {
		_ = conn.Close()
		return fail(ExitFailure, "varlatchd is running on %s: stop it before running relabel; nothing was written", cfg.DataDir)
	}
	unlock, err := lockDataDir(cfg.DataDir)
	if errors.Is(err, errLocked) {
		return fail(ExitFailure, "a varlatchd holds the data directory %s: stop it before running relabel; nothing was written", cfg.DataDir)
	}
	if err != nil {
		return fail(ExitFailure, "cannot lock the data directory %s: %v", cfg.DataDir, err)
	}
	defer unlock()
	if owner >= 0 {
		if err := sameDir(cfg.DataDir, id); err != nil {
			return fail(ExitFailure, "%v; nothing was written", err)
		}
	}
	if g, err := backup.ReadGate(cfg.DataDir); err != nil || g != nil && g.Kind == "restore" {
		return fail(ExitFailure, "a restore has not completed (%s): run varlatchd admin backup restore again first; nothing was written", filepath.Join(cfg.DataDir, backup.GateFile))
	}

	material, err := preread.ReadFile(cfg.RootKEKFile)
	if err != nil {
		return fail(ExitFailure, "cannot read the Root KEK file: %v", err)
	}
	rootKEK, err := envelope.ParseRootKEK(string(material))
	clear(material)
	if err != nil {
		return fail(ExitConfig, "the Root KEK file does not hold a Root KEK: %v", err)
	}
	primary := kek.KeyFile{Path: cfg.RootKEKFile, Present: true, Key: rootKEK}
	defer primary.Clear()
	next, err := kek.ReadKeyFile(cfg.NextRootKEKFile())
	if err != nil {
		return fail(ExitFailure, "cannot read the next Root KEK file: %v", err)
	}
	defer next.Clear()

	ctx := context.Background()
	store, err := storage.Open(ctx, storage.Options{Path: cfg.DatabasePath()})
	if err != nil {
		return fail(ExitFailure, "cannot open the database: %v", err)
	}
	defer store.Close()

	loaded, err := kek.Load(ctx, store.Reader(), primary, next)
	if err != nil {
		var cerr *kek.LoadConfigError
		if errors.As(err, &cerr) {
			return fail(ExitConfig, "%s", cerr.Error())
		}
		return fail(ExitFailure, "%v", err)
	}
	defer loaded.Ring.Clear()

	res, err := kek.Relabel(ctx, store, loaded.Ring)
	if err != nil {
		var uerr *kek.UnopenableError
		if errors.As(err, &uerr) {
			return fail(ExitConfig, "%s", uerr.Error())
		}
		return fail(ExitFailure, "%v", err)
	}
	if asJSON {
		return printJSON(stdout, stderr, what, res)
	}
	if len(res.Relabelled) == 0 {
		fmt.Fprintf(stdout, "Checked %d Organization(s) (%d destroyed skipped): all Root KEK version labels match.\n", res.Checked, res.Skipped)
		return ExitOK
	}
	fmt.Fprintf(stdout, "Checked %d Organization(s) (%d destroyed skipped): relabelled %d.\n", res.Checked, res.Skipped, len(res.Relabelled))
	for _, r := range res.Relabelled {
		fmt.Fprintf(stdout, "  %s: version %d -> %d\n", r.OrganizationID, r.FromVersion, r.ToVersion)
	}
	return ExitOK
}
