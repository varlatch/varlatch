// SPDX-License-Identifier: AGPL-3.0-or-later

package daemon

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"time"

	"github.com/varlatch/varlatch/go/lib/backup"
	"github.com/varlatch/varlatch/go/lib/buildinfo"
	"github.com/varlatch/varlatch/go/lib/keyenv"
	"github.com/varlatch/varlatch/go/lib/storage"
	"github.com/varlatch/varlatch/go/server/config"
	"github.com/varlatch/varlatch/go/server/db"
	"github.com/varlatch/varlatch/go/server/kek"
	"github.com/varlatch/varlatch/go/server/oidc/limits"
)

const schemaUsage = "Usage: varlatchd admin schema status [--json] [--config <file>] | varlatchd admin schema upgrade [--json] [--database <file>] [--config <file>] | varlatchd admin schema identity --database <file> [--json] [--config <file>]"

// schemaArgs checks `admin schema ...`'s arguments (--config taken out):
// --json, and for upgrade --database <file>.
func schemaArgs(rest []string) (cmd string, asJSON bool, msg string) {
	cmd, asJSON, _, msg = schemaArguments(rest)
	return cmd, asJSON, msg
}

func schemaArguments(rest []string) (cmd string, asJSON bool, database, msg string) {
	if len(rest) == 0 || rest[0] != "status" && rest[0] != "upgrade" && rest[0] != "identity" {
		return "", false, "", schemaUsage
	}
	for i := 1; i < len(rest); i++ {
		switch a := rest[i]; {
		case a == "--json" && !asJSON:
			asJSON = true
		case a == "--database" && rest[0] != "status" && database == "" && i+1 < len(rest) && rest[i+1] != "":
			database = rest[i+1]
			i++
		default:
			return "", false, "", schemaUsage
		}
	}
	if rest[0] == "identity" && database == "" {
		return "", false, "", schemaUsage
	}
	return rest[0], asJSON, database, ""
}

// schemaJSON is a schema version as `admin schema` prints it.
type schemaJSON struct {
	SchemaVersion  int64 `json:"schemaVersion"`
	CompatibleFrom int64 `json:"compatibleFrom"`
}

// databaseJSON is the database's recorded schema.
type databaseJSON struct {
	SchemaVersion    int64  `json:"schemaVersion"`
	CompatibleFrom   int64  `json:"compatibleFrom"`
	CreatedByRelease string `json:"createdByRelease"`
	UpdatedByRelease string `json:"updatedByRelease"`
}

// runSchema is `varlatchd admin schema status|upgrade` (ADR-0059 Decision
// 8; internal docs/design/go-step6.md 6.6a). Neither goes through the
// control socket: status reads the database read-only, whether or not
// varlatchd runs; upgrade changes the schema, so it runs only offline,
// under the data directory's lock, and never during an unfinished restore.
// `varlatch upgrade` runs it on a copy of the database first.
//
//	status    this varlatchd's schema, the database's, and whether it opens
//	          it as it is (exit 0) or needs an upgrade (exit 0, said)
//	upgrade   db.Upgrade: every step to this varlatchd's schema in one
//	          write job; nothing to do for the same schema, or a newer one
//	          this varlatchd may open
func runSchema(cfg *config.Config, rest []string, stdout, stderr io.Writer) int {
	cmd, asJSON, database, _ := schemaArguments(rest)
	what := "varlatchd admin schema " + cmd
	fail := func(status int, format string, args ...any) int {
		fmt.Fprintf(stderr, what+": "+format+"\n", args...)
		return status
	}
	if cmd == "identity" {
		id, err := readIdentity(cfg, database)
		if err != nil {
			return fail(ExitFailure, "%s: %v", database, err)
		}
		if asJSON {
			return printJSON(stdout, stderr, what, id)
		}
		fmt.Fprintf(stdout, "%s is the installation %s's, with %d audit events; %s last changed its schema.\n", database, id.Installation, id.History, id.Release)
		return ExitOK
	}
	binary := schemaJSON{db.SchemaVersion, db.CompatibleFrom}
	path := cfg.DatabasePath()
	if _, err := os.Stat(path); errors.Is(err, fs.ErrNotExist) && database == "" {
		if cmd == "upgrade" {
			return fail(ExitFailure, "there is no database at %s: nothing to upgrade (varlatchd creates it when it first starts)", path)
		}
		return printSchemaStatus(stdout, asJSON, cfg, binary, nil, kek.Status{}, nil)
	}
	if cmd == "status" {
		d, err := readSchema(path)
		if err != nil {
			return fail(ExitFailure, "%v", err)
		}
		var kst kek.Status
		var kerr error
		conn, oerr := openReadOnly(cfg)
		switch {
		case oerr != nil:
			kerr = oerr
		case conn == nil:
			kerr = errors.New("database is no longer readable")
		default:
			kst, kerr = kek.ReadStatus(context.Background(), conn, cfg.RootKEKFile, cfg.NextRootKEKFile(), kekRotateHost().dropInPresent())
			_ = conn.Close()
			if errors.Is(kerr, sql.ErrNoRows) {
				kerr = nil
			}
		}
		return printSchemaStatus(stdout, asJSON, cfg, binary, d, kst, kerr)
	}
	if database != "" {
		if copied, done := upgradeCopy(cfg, database, asJSON, binary, stdout, stderr); done {
			return copied
		}
	}

	owner, id, err := checkClientDir(cfg.DataDir, os.Getuid())
	if err != nil {
		return fail(ExitConfig, "%v; nothing was written", err)
	}
	if conn, err := net.DialTimeout("unix", filepath.Join(cfg.DataDir, ControlSocket), 5*time.Second); err == nil {
		_ = conn.Close()
		return fail(ExitFailure, "varlatchd is running on %s: stop it before an upgrade; nothing was written", cfg.DataDir)
	}
	unlock, err := lockDataDir(cfg.DataDir)
	if errors.Is(err, errLocked) {
		return fail(ExitFailure, "a varlatchd holds the data directory %s: stop it before an upgrade; nothing was written", cfg.DataDir)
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
	ctx := context.Background()
	store, err := storage.Open(ctx, storage.Options{Path: path})
	if err != nil {
		return fail(ExitFailure, "cannot open the database: %v", err)
	}
	if err := kek.CheckNoOpenRotation(ctx, store.Reader(), cfg.RootKEKFile, cfg.NextRootKEKFile(), kekRotateHost().dropInPresent()); err != nil {
		_ = store.Close()
		return fail(ExitFailure, "%v; nothing was changed", err)
	}
	up, err := db.Upgrade(ctx, store, buildinfo.Version)
	if cerr := store.Close(); err == nil && cerr != nil {
		err = cerr
	}
	if err != nil {
		return fail(ExitFailure, "%v; nothing was changed", err)
	}
	if asJSON {
		return printJSON(stdout, stderr, what, struct {
			Binary         schemaJSON `json:"binary"`
			From           int64      `json:"from"`
			To             int64      `json:"to"`
			CompatibleFrom int64      `json:"compatibleFrom"`
			Changed        bool       `json:"changed"`
		}{binary, up.From, up.To, up.CompatibleFrom, up.Changed})
	}
	switch {
	case up.Changed:
		fmt.Fprintf(stdout, "Upgraded the database's schema from version %d to %d (varlatchd of schema %d and later may open it).\n", up.From, up.To, up.CompatibleFrom)
	case up.From == db.SchemaVersion:
		fmt.Fprintf(stdout, "The database's schema is already version %d: nothing to do.\n", up.From)
	default:
		fmt.Fprintf(stdout, "The database's schema is version %d, newer than this varlatchd's %d, and this varlatchd may open it: nothing to do.\n", up.From, db.SchemaVersion)
	}
	return ExitOK
}

// identityJSON is whose a database is, and how far its history goes: its
// installation and its last audit position. `varlatch upgrade` compares an
// original with the copy in its place, and says which release one is of.
type identityJSON struct {
	Installation string `json:"installation"`
	History      int64  `json:"history"`
	// Release last changed its schema (created it, or upgraded it).
	Release string `json:"release"`
	// Root KEK version and open-rotation status (ADR-0066 1e).
	RootKEKVersion     int64  `json:"rootKekVersion,omitempty"`
	KeyRotationOpen    bool   `json:"keyRotationOpen,omitempty"`
	KeyRotationStatus  string `json:"keyRotationStatus,omitempty"`
	KeyRotationError   string `json:"keyRotationError,omitempty"`
	KeyRotationSummary string `json:"keyRotationSummary,omitempty"`
	// LimitedOIDCBindings are its live OIDC bindings that limit their
	// exchanges (ADR-0060), which a release before 0.51.0 reads as plain
	// claims: `varlatch upgrade --rollback` refuses to return to one
	// while any is live.
	LimitedOIDCBindings int64 `json:"limitedOidcBindings"`
}

// readIdentity reads a database's identity, its log with it, without
// changing it.
func readIdentity(cfg *config.Config, path string) (id identityJSON, err error) {
	if _, err := os.Stat(path); err != nil {
		return id, err
	}
	u := url.URL{Scheme: "file", Path: path, RawQuery: "mode=ro&_pragma=busy_timeout(5000)"}
	conn, err := sql.Open("sqlite", u.String())
	if err != nil {
		return id, err
	}
	defer conn.Close()
	if err := conn.QueryRow("SELECT id, root_kek_version FROM installation").Scan(&id.Installation, &id.RootKEKVersion); err != nil {
		return id, fmt.Errorf("its installation cannot be read: %w", err)
	}
	if err := conn.QueryRow("SELECT coalesce(max(event_order), 0) FROM audit_events").Scan(&id.History); err != nil {
		return id, fmt.Errorf("its audit events cannot be read: %w", err)
	}
	if err := conn.QueryRow("SELECT updated_by_release FROM schema_version WHERE singleton = 1").Scan(&id.Release); err != nil {
		return id, fmt.Errorf("its schema version cannot be read: %w", err)
	}
	var primaryPath, nextPath string
	var dropIn bool
	if cfg != nil {
		primaryPath = cfg.RootKEKFile
		nextPath = cfg.NextRootKEKFile()
		dropIn = kekRotateHost().dropInPresent()
	}
	kst, kerr := kek.ReadStatus(context.Background(), conn, primaryPath, nextPath, dropIn)
	switch {
	case kerr != nil:
		id.KeyRotationStatus = "unknown"
		id.KeyRotationError = kerr.Error()
	case kst.Open:
		id.KeyRotationOpen = true
		id.KeyRotationStatus = "open"
		id.KeyRotationSummary = kst.NextAction
	default:
		id.KeyRotationStatus = "idle"
	}
	if id.LimitedOIDCBindings, err = limits.CountLive(context.Background(), conn); err != nil {
		return id, fmt.Errorf("its OIDC bindings cannot be read: %w", err)
	}
	return id, nil
}

// readSchema reads the database's schema_version without changing
// anything: a read-only connection, beside a running varlatchd if there is
// one (WAL readers do not block its writer).
func readSchema(path string) (*databaseJSON, error) {
	u := url.URL{Scheme: "file", Path: path, RawQuery: "mode=ro&_pragma=busy_timeout(5000)"}
	conn, err := sql.Open("sqlite", u.String())
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	var present int
	if err := conn.QueryRow("SELECT count(*) FROM sqlite_schema WHERE type = 'table' AND name = 'schema_version'").Scan(&present); err != nil {
		return nil, fmt.Errorf("cannot read the database: %v", err)
	}
	if present == 0 {
		return nil, db.ErrNotVarlatch
	}
	var d databaseJSON
	if err := conn.QueryRow("SELECT version, compatible_from, created_by_release, updated_by_release FROM schema_version WHERE singleton = 1").
		Scan(&d.SchemaVersion, &d.CompatibleFrom, &d.CreatedByRelease, &d.UpdatedByRelease); err != nil {
		return nil, fmt.Errorf("cannot read the schema version: %v", err)
	}
	return &d, nil
}

func printSchemaStatus(stdout io.Writer, asJSON bool, cfg *config.Config, binary schemaJSON, d *databaseJSON, kst kek.Status, kerr error) int {
	dataDir := cfg.DataDir
	opens := d == nil || d.SchemaVersion == binary.SchemaVersion || d.SchemaVersion > binary.SchemaVersion && d.CompatibleFrom <= binary.SchemaVersion
	needsUpgrade := d != nil && d.SchemaVersion < binary.SchemaVersion
	if asJSON {
		var rotStatus, rotErr, rotSummary string
		if d != nil {
			switch {
			case kerr != nil:
				rotStatus = "unknown"
				rotErr = kerr.Error()
			case kst.Open:
				rotStatus = "open"
				rotSummary = kst.NextAction
			default:
				rotStatus = "idle"
			}
		}
		return printJSON(stdout, io.Discard, "", struct {
			Binary             schemaJSON    `json:"binary"`
			Database           *databaseJSON `json:"database"`
			Opens              bool          `json:"opens"`
			NeedsUpgrade       bool          `json:"needsUpgrade"`
			DataDir            string        `json:"dataDir"`
			RootKEKVersion     int64         `json:"rootKekVersion,omitempty"`
			KeyRotationOpen    bool          `json:"keyRotationOpen,omitempty"`
			KeyRotationStatus  string        `json:"keyRotationStatus,omitempty"`
			KeyRotationError   string        `json:"keyRotationError,omitempty"`
			KeyRotationSummary string        `json:"keyRotationSummary,omitempty"`
		}{binary, d, opens, needsUpgrade, dataDir, kst.ActiveVersion, kst.Open, rotStatus, rotErr, rotSummary})
	}
	fmt.Fprintf(stdout, "This varlatchd: schema version %d; a database it writes opens in varlatchd of schema %d and later.\n", binary.SchemaVersion, binary.CompatibleFrom)
	switch {
	case d == nil:
		fmt.Fprintln(stdout, "Database: none yet (varlatchd creates it when it first starts).")
	default:
		fmt.Fprintf(stdout, "Database: schema version %d, opens in varlatchd of schema %d and later; created by %s, last changed by %s.\n",
			d.SchemaVersion, d.CompatibleFrom, d.CreatedByRelease, d.UpdatedByRelease)
		switch {
		case needsUpgrade && keyenv.InImage() && db.RollbackSafeFrom(d.SchemaVersion):
			fmt.Fprintln(stdout, "It needs an upgrade, which is rollback-safe: this image's varlatchd applies it when it starts, and the previous image still opens the result.")
		case needsUpgrade && keyenv.InImage():
			fmt.Fprintln(stdout, "It needs an upgrade that is not rollback-safe: take a backup, stop varlatchd, and run varlatchd admin schema upgrade with this image.")
		case needsUpgrade:
			fmt.Fprintln(stdout, "It needs an upgrade: run varlatch upgrade.")
		case opens:
			fmt.Fprintln(stdout, "This varlatchd opens it as it is.")
		default:
			fmt.Fprintf(stdout, "This varlatchd cannot open it: it needs varlatchd of schema %d or later.\n", d.CompatibleFrom)
		}
	}
	return ExitOK
}

func printJSON(stdout, stderr io.Writer, what string, v any) int {
	b, err := json.Marshal(v)
	if err != nil {
		fmt.Fprintf(stderr, "%s: %v\n", what, err)
		return ExitFailure
	}
	fmt.Fprintln(stdout, string(b))
	return ExitOK
}

// upgradeCopy is `admin schema upgrade --database <file>`: the schema of a
// copy of the database, which `varlatch upgrade` runs with the new release
// before that copy takes the database's place (ADR-0059 Decision 8: the
// schema update runs on a copy first). No varlatchd uses a copy, so it is
// neither locked nor checked against a running one; a file that is the
// configured database itself (by any name) is not a copy, and takes the
// ordinary path (done false).
func upgradeCopy(cfg *config.Config, database string, asJSON bool, binary schemaJSON, stdout, stderr io.Writer) (int, bool) {
	const what = "varlatchd admin schema upgrade"
	fail := func(status int, format string, args ...any) (int, bool) {
		fmt.Fprintf(stderr, what+": "+format+"\n", args...)
		return status, true
	}
	info, err := os.Stat(database)
	if err != nil {
		return fail(ExitFailure, "the database copy %s: %v", database, err)
	}
	if !info.Mode().IsRegular() {
		return fail(ExitFailure, "the database copy %s is not a file", database)
	}
	if live, err := os.Stat(cfg.DatabasePath()); err == nil && os.SameFile(info, live) {
		if rootOverOwner(cfg.DataDir) {
			// Never as root in the directory of the user varlatchd runs as.
			return fail(ExitFailure, "%s is the installation's own database: run it without --database; nothing was changed", database)
		}
		return 0, false
	}
	ctx := context.Background()
	store, err := storage.Open(ctx, storage.Options{Path: database})
	if err != nil {
		return fail(ExitFailure, "cannot open the database copy: %v", err)
	}
	if err := kek.CheckNoOpenRotationDB(ctx, store.Reader()); err != nil {
		_ = store.Close()
		return fail(ExitFailure, "%v; nothing was changed", err)
	}
	up, err := db.Upgrade(ctx, store, buildinfo.Version)
	if cerr := store.Close(); err == nil && cerr != nil {
		err = cerr
	}
	if err != nil {
		return fail(ExitFailure, "%v; nothing was changed", err)
	}
	if asJSON {
		return printJSON(stdout, stderr, what, struct {
			Binary         schemaJSON `json:"binary"`
			From           int64      `json:"from"`
			To             int64      `json:"to"`
			CompatibleFrom int64      `json:"compatibleFrom"`
			Changed        bool       `json:"changed"`
		}{binary, up.From, up.To, up.CompatibleFrom, up.Changed}), true
	}
	fmt.Fprintf(stdout, "Upgraded the database copy's schema from version %d to %d.\n", up.From, up.To)
	return ExitOK, true
}
