// SPDX-License-Identifier: AGPL-3.0-or-later

package backups

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/varlatch/varlatch/go/lib/backup"
	"github.com/varlatch/varlatch/go/lib/envelope"
	"github.com/varlatch/varlatch/go/lib/release"
	"github.com/varlatch/varlatch/go/lib/replica"
	"github.com/varlatch/varlatch/go/lib/upgraderequest"
	"github.com/varlatch/varlatch/go/server/config"
	"github.com/varlatch/varlatch/go/server/db"
	"github.com/varlatch/varlatch/go/server/ids"
	"github.com/varlatch/varlatch/go/server/maintenance"
	"github.com/varlatch/varlatch/go/server/orgs"
	"github.com/varlatch/varlatch/go/server/replication"
	"github.com/varlatch/varlatch/go/server/write"
)

// target is a fresh data directory with the source's settings.
func (f *fixture) target(t *testing.T) *config.Config {
	t.Helper()
	cfg := *f.cfg
	cfg.DataDir = t.TempDir()
	return &cfg
}

func (f *fixture) bekOf(t *testing.T) backup.BEK {
	t.Helper()
	bek, err := backup.KeyBEK(f.bek)
	if err != nil {
		t.Fatal(err)
	}
	return bek
}

// queryOne reads one value from a database file.
func queryOne(t *testing.T, path, q string, args ...any) string {
	t.Helper()
	conn, err := sql.Open("sqlite", fileURI(path)+"?mode=ro")
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	var v sql.NullString
	if err := conn.QueryRow(q, args...).Scan(&v); err != nil {
		t.Fatalf("%s: %v", q, err)
	}
	return v.String
}

// listing is a directory's names.
func listing(t *testing.T, dir string) string {
	t.Helper()
	entries, _ := os.ReadDir(dir)
	var names []string
	for _, e := range entries {
		names = append(names, e.Name())
	}
	return strings.Join(names, " ")
}

// A restore onto a fresh data directory, from the archive and the two
// keys: the database is the snapshot, the installation and its canary are
// the archive's, installation.restored is the first new audit event, and
// nothing of the restore is left behind. Restoring again over the same
// installation works too.
func TestRestore(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t)
	f.exec(t, "CREATE TABLE marker (v TEXT) STRICT")
	f.exec(t, "INSERT INTO marker VALUES ('restored')")
	res, err := f.service(nil).Run(ctx)
	if err != nil {
		t.Fatal(err)
	}
	cfg := f.target(t)
	got, err := Restore(ctx, cfg, res.Path, f.bekOf(t), f.rootKEK, nil)
	if err != nil {
		t.Fatal(err)
	}
	if got.ArchiveID != res.ArchiveID || got.InstallationID != f.inst || got.CreatedAt != res.CreatedAt || got.Settings["listen"] != "127.0.0.1:8686" {
		t.Errorf("%+v", got)
	}
	if l := listing(t, cfg.DataDir); l != "restore-hold.json varlatch.db" {
		t.Errorf("the data directory holds %q", l)
	}
	if h, err := backup.ReadHold(cfg.DataDir); err != nil || h == nil || h.ArchiveID != res.ArchiveID || h.RestoredAt == "" {
		t.Errorf("the hold: %+v %v", h, err)
	}
	db := cfg.DatabasePath()
	if v := queryOne(t, db, "SELECT v FROM marker"); v != "restored" {
		t.Errorf("marker %q", v)
	}
	if id := queryOne(t, db, "SELECT id FROM installation"); id != f.inst {
		t.Errorf("installation %q", id)
	}
	if a := queryOne(t, db, "SELECT json_extract(metadata, '$.archiveId') FROM audit_events WHERE event_type = 'installation.restored' ORDER BY event_order DESC LIMIT 1"); a != res.ArchiveID {
		t.Errorf("installation.restored names %q", a)
	}
	if last := queryOne(t, db, "SELECT event_type FROM audit_events ORDER BY event_order DESC LIMIT 1"); last != "installation.restored" {
		t.Errorf("the last event is %q", last)
	}
	if _, err := Restore(ctx, cfg, res.Path, f.bekOf(t), f.rootKEK, nil); err != nil {
		t.Errorf("restoring again over the same installation: %v", err)
	}
}

// refuseRestored makes a database that refuses the event a restore records
// in it.
const refuseRestored = "CREATE TRIGGER refuse BEFORE INSERT ON audit_events WHEN NEW.event_type = 'installation.restored' BEGIN SELECT RAISE(ABORT, 'refused by the test'); END"

func TestRestoreReplica(t *testing.T) {
	ctx := t.Context()
	f := newFixture(t)
	f.exec(t, "CREATE TABLE replica_marker (v TEXT) STRICT")
	f.exec(t, "INSERT INTO replica_marker VALUES ('restored replica')")
	archive, err := f.service(nil).Run(ctx)
	if err != nil {
		t.Fatal(err)
	}
	bek := f.bekOf(t)
	defer bek.Clear()
	opened, err := backup.Open(archive.Path, bek, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer opened.Close()
	snapshot := opened.Path(backup.ComponentDatabase)
	conn, err := sql.Open("sqlite", fileURI(snapshot)+"?mode=ro&immutable=1")
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	var pageSize int
	if err := conn.QueryRowContext(ctx, "PRAGMA page_size").Scan(&pageSize); err != nil {
		t.Fatal(err)
	}
	tree, err := replica.BuildTreeFromFile(snapshot, pageSize, replica.MaxPageCount)
	if err != nil {
		t.Fatal(err)
	}
	tip, err := (replication.SQLiteTipInspector{Context: ctx, InstallationID: f.inst}).InspectTip(snapshot)
	if err != nil {
		t.Fatal(err)
	}
	chain, err := replica.NewChainID()
	if err != nil {
		t.Fatal(err)
	}
	salt, err := replication.NewChainSalt()
	if err != nil {
		t.Fatal(err)
	}
	chainKey, err := replica.DeriveChainKey(bek, salt)
	if err != nil {
		t.Fatal(err)
	}
	defer chainKey.Clear()
	dir := t.TempDir()
	settings, err := ConfigurationJSON(f.cfg)
	if err != nil {
		t.Fatal(err)
	}
	manifest := replica.BaseManifest{
		InstallationID: f.inst, ChainID: chain, HostTime: archive.CreatedAt,
		Release:  replica.Release{Version: "test", APIMajor: APIMajor, DatabaseSchema: db.SchemaVersion},
		PageSize: pageSize, PageCount: uint32(tree.Pages()), StateDigest: tree.Root(),
		AuditPosition: tip.AuditPosition, RequiredKeyVersions: tip.RequiredKeyVersions,
	}
	baseStats, err := replica.SealBase(filepath.Join(dir, "b.vltrep"), snapshot, settings, manifest, chainKey, salt, replica.SealBaseOptions{})
	if err != nil {
		t.Fatal(err)
	}
	source, err := replica.NewDirObjectSource(dir)
	if err != nil {
		t.Fatal(err)
	}
	cfg := f.target(t)
	target := replica.ExplicitTarget{ChainID: chain, Seq: new(uint64(0))}
	oldWork := filepath.Join(cfg.DataDir, backup.RestoreReplicaWork)
	if err := os.Mkdir(oldWork, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(oldWork, "replica.db"), []byte("prior interrupted copy"), 0o600); err != nil {
		t.Fatal(err)
	}
	wrongKey := bytes.Repeat([]byte{0xD5}, len(f.rootKEK))
	if _, err := RestoreReplica(ctx, cfg, source, target, bek, wrongKey, nil); err == nil || !strings.Contains(err.Error(), "canary") {
		t.Fatalf("wrong Root KEK: %v", err)
	}
	if got := listing(t, cfg.DataDir); got != "" {
		t.Fatalf("failed verification wrote restore state: %s", got)
	}
	restoreID := replica.RestoreID(chain, 0)
	if _, err := openRestoreGate(cfg.DataDir, restoreID, time.Now); err != nil {
		t.Fatal(err)
	}
	got, err := RestoreReplica(ctx, cfg, source, target, bek, f.rootKEK, nil)
	if err != nil {
		t.Fatal(err)
	}
	if got.ArchiveID != restoreID || got.InstallationID != f.inst || got.Settings["listen"] != f.cfg.Listen {
		t.Fatalf("restored copy: %+v", got)
	}
	if hold, err := backup.ReadHold(cfg.DataDir); err != nil || hold == nil || hold.ArchiveID != restoreID {
		t.Fatalf("restore hold: %+v, %v", hold, err)
	}
	if got := listing(t, cfg.DataDir); got != "restore-hold.json varlatch.db" {
		t.Fatalf("restore left extra files: %s", got)
	}
	if got := queryOne(t, cfg.DatabasePath(), "SELECT v FROM replica_marker"); got != "restored replica" {
		t.Fatalf("restored marker: %s", got)
	}
	if got := queryOne(t, cfg.DatabasePath(), "SELECT json_extract(metadata, '$.archiveId') FROM audit_events WHERE event_type = 'installation.restored'"); got != restoreID {
		t.Fatalf("restore audit ID: %s", got)
	}
	t.Run("equal verified positions favor the replica", func(t *testing.T) {
		cfg := f.target(t)
		choice, err := RestoreBestCopy(t.Context(), cfg, RestoreCopies{
			Archives: []string{archive.Path},
			Replicas: []RestoreReplicaSource{{ChainID: chain, Objects: source, Current: true}},
		}, bek, f.rootKEK, nil)
		if err != nil || choice.Selection.Chosen == nil || choice.Selection.Chosen.Kind != replica.CopyReplica ||
			choice.Restored.ArchiveID != restoreID || choice.Skipped != 0 {
			t.Fatalf("equal-position choice = %+v, %v", choice, err)
		}
	})
	t.Run("extraction and installation need one additional copy each", func(t *testing.T) {
		cfg := f.target(t)
		original := restoreAvailableSpace
		t.Cleanup(func() { restoreAvailableSpace = original })
		var extractionChecks, installationChecks int
		restoreAvailableSpace = func(path string) (int64, error) {
			if path == cfg.DataDir {
				installationChecks++
				return 1 << 30, nil
			}
			extractionChecks++
			return int64(tree.Pages())*int64(pageSize) + spaceMargin, nil
		}
		got, err := RestoreReplica(t.Context(), cfg, source, target, bek, f.rootKEK, nil)
		if err != nil || got.ArchiveID != restoreID || extractionChecks != 1 || installationChecks != 1 {
			t.Fatalf("restore = %+v, extraction checks = %d, install checks = %d, err = %v", got, extractionChecks, installationChecks, err)
		}
	})
	t.Run("broken replica falls back to the archive", func(t *testing.T) {
		cfg := f.target(t)
		choice, err := RestoreBestCopy(t.Context(), cfg, RestoreCopies{
			Archives: []string{archive.Path},
			Replicas: []RestoreReplicaSource{{ChainID: chain, Objects: &replica.MemoryObjectSource{BaseBytes: []byte("bad base")}, Current: true}},
		}, bek, f.rootKEK, nil)
		if err != nil || choice.Selection.Chosen == nil || choice.Selection.Chosen.Kind != replica.CopyArchive ||
			choice.Restored.ArchiveID != archive.ArchiveID || choice.Skipped != 1 {
			t.Fatalf("archive fallback = %+v, %v", choice, err)
		}
	})
	for _, tc := range []struct {
		name        string
		invalidTip  bool
		inspectOnly bool
	}{
		{name: "verified successor disqualifies failed segments"},
		{name: "invalid successor tip still disqualifies failed segments", invalidTip: true},
		{name: "authentication-only successor disqualifies failed segments", inspectOnly: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			base, err := os.ReadFile(filepath.Join(dir, "b.vltrep"))
			if err != nil {
				t.Fatal(err)
			}
			segment, _, err := replica.SealSegmentBytes(nil, pageSize, settings, replica.SegmentManifest{
				InstallationID: f.inst, ChainID: chain, Seq: 1, PrevSHA256: baseStats.SHA256,
				HostTime: manifest.HostTime, PageCount: manifest.PageCount, StateDigest: manifest.StateDigest,
				AuditPosition: manifest.AuditPosition, RequiredKeyVersions: manifest.RequiredKeyVersions,
			}, chainKey)
			if err != nil {
				t.Fatal(err)
			}
			successor := manifest
			successor.ChainID, err = replica.NewChainID()
			if err != nil {
				t.Fatal(err)
			}
			successor.FailedChainID = &chain
			if tc.invalidTip {
				// Seal an authentic replacement whose SQLite audit tip
				// disagrees with its claim, so Check 7 rejects publication.
				successor.AuditPosition.EventOrder++
				successor.AuditPosition.EventID = "different-event"
			}
			newSalt, err := replication.NewChainSalt()
			if err != nil {
				t.Fatal(err)
			}
			key, err := replica.DeriveChainKey(bek, newSalt)
			if err != nil {
				t.Fatal(err)
			}
			defer key.Clear()
			replacementDir := t.TempDir()
			if _, err := replica.SealBase(filepath.Join(replacementDir, "b.vltrep"), snapshot, settings, successor, key, newSalt, replica.SealBaseOptions{}); err != nil {
				t.Fatal(err)
			}
			replacement, err := replica.NewDirObjectSource(replacementDir)
			if err != nil {
				t.Fatal(err)
			}
			failed := &replica.MemoryObjectSource{BaseBytes: base, Segments: map[uint64][]byte{1: segment}}
			choice, err := RestoreBestCopy(t.Context(), f.target(t), RestoreCopies{
				Replicas: []RestoreReplicaSource{
					{ChainID: chain, Objects: failed},
					{ChainID: successor.ChainID, Objects: replacement, Current: true, InspectOnly: tc.inspectOnly},
				},
			}, bek, f.rootKEK, nil)
			want := successor.ChainID
			if tc.invalidTip || tc.inspectOnly {
				want = chain
			}
			if err != nil || choice.Selection.Chosen == nil || choice.Selection.Chosen.ChainID != want ||
				choice.Restored.ArchiveID != replica.RestoreID(want, 0) {
				t.Fatalf("replacement choice = %+v, %v", choice, err)
			}
		})
	}
	t.Run("reports the first bad segment and keeps the verified prefix", func(t *testing.T) {
		cfg := f.target(t)
		interrupted := filepath.Join(cfg.DataDir, backup.RestoreChoiceWork)
		if err := os.Mkdir(interrupted, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(interrupted, "replica-0.db"), []byte("old scratch"), 0o600); err != nil {
			t.Fatal(err)
		}
		base, err := os.ReadFile(filepath.Join(dir, "b.vltrep"))
		if err != nil {
			t.Fatal(err)
		}
		objects := &replica.MemoryObjectSource{BaseBytes: base, Segments: map[uint64][]byte{1: []byte("bad segment")}}
		choice, err := RestoreBestCopy(t.Context(), cfg, RestoreCopies{
			Replicas: []RestoreReplicaSource{{ChainID: chain, Objects: objects}},
		}, bek, f.rootKEK, nil)
		if err != nil || choice.Restored.ArchiveID != restoreID || len(choice.Issues) != 1 ||
			choice.Issues[0].Stopped == nil || choice.Issues[0].Stopped.Seq != 1 {
			t.Fatalf("prefix choice = %+v, %v", choice, err)
		}
		if _, err := os.Stat(interrupted); !os.IsNotExist(err) {
			t.Fatalf("interrupted scratch remained: %v", err)
		}
	})
	// A restore stopped where it opened its gate, at each route, then ended
	// by each route that restores the same point.
	archiveOnly := RestoreCopies{Archives: []string{archive.Path}}
	replicaOnly := RestoreCopies{Replicas: []RestoreReplicaSource{{ChainID: chain, Objects: source, Current: true}}}
	choose := func(copies RestoreCopies) func(*config.Config) error {
		return func(cfg *config.Config) error {
			_, err := RestoreBestCopy(t.Context(), cfg, copies, bek, f.rootKEK, nil)
			return err
		}
	}
	explicit := func(cfg *config.Config) error {
		_, err := RestoreReplica(t.Context(), cfg, source, target, bek, f.rootKEK, nil)
		return err
	}
	fromFile := func(cfg *config.Config) error {
		_, err := Restore(t.Context(), cfg, archive.Path, bek, f.rootKEK, nil)
		return err
	}
	type route struct {
		name string
		run  func(*config.Config) error
	}
	for _, point := range []struct {
		id            string
		routes, other []route
	}{
		{restoreID, []route{{"chosen replica", choose(replicaOnly)}, {"explicit replica", explicit}}, []route{{"archive file", fromFile}, {"chosen archive", choose(archiveOnly)}}},
		{archive.ArchiveID, []route{{"chosen archive", choose(archiveOnly)}, {"archive file", fromFile}}, []route{{"explicit replica", explicit}, {"chosen replica", choose(replicaOnly)}}},
	} {
		for _, stopped := range point.routes {
			for _, ends := range point.routes {
				t.Run("a "+stopped.name+" restore stopped at its gate, ended by "+ends.name, func(t *testing.T) {
					cfg := stoppedAtGate(t, f.target(t), stopped.run)
					left := listing(t, cfg.DataDir)
					if !strings.Contains(left, ".restore-") {
						t.Fatalf("the stopped restore left %q", left)
					}
					for _, name := range backup.RestoreScratch {
						if name != backup.RestoreStaged {
							_ = os.Mkdir(filepath.Join(cfg.DataDir, name), 0o700)
						}
					}
					for _, other := range point.other {
						if err := other.run(cfg); err == nil || !strings.Contains(err.Error(), "a restore of archive "+point.id+" has not completed") {
							t.Fatalf("another point, by %s: %v", other.name, err)
						}
					}
					if err := ends.run(cfg); err != nil {
						t.Fatal(err)
					}
					if got := listing(t, cfg.DataDir); got != "restore-hold.json varlatch.db" {
						t.Fatalf("the restore left %q", got)
					}
					if hold, err := backup.ReadHold(cfg.DataDir); err != nil || hold == nil || hold.ArchiveID != point.id {
						t.Fatalf("the hold: %+v, %v", hold, err)
					}
				})
			}
		}
	}
	t.Run("links in place of the scratch are removed, not followed", func(t *testing.T) {
		cfg := f.target(t)
		outside := t.TempDir()
		if err := os.WriteFile(filepath.Join(outside, "theirs"), []byte("kept"), 0o600); err != nil {
			t.Fatal(err)
		}
		for _, name := range backup.RestoreScratch {
			if err := os.Symlink(outside, filepath.Join(cfg.DataDir, name)); err != nil {
				t.Fatal(err)
			}
		}
		if err := explicit(cfg); err != nil {
			t.Fatal(err)
		}
		if got := listing(t, cfg.DataDir); got != "restore-hold.json varlatch.db" {
			t.Fatalf("the restore left %q", got)
		}
		if got := listing(t, outside); got != "theirs" {
			t.Fatalf("the links' directory holds %q", got)
		}
	})
	t.Run("a check that runs keeps its scratch", func(t *testing.T) {
		cfg := f.target(t)
		release, err := backup.LockRestoreCheck(cfg.DataDir)
		if err != nil {
			t.Fatal(err)
		}
		defer release()
		if _, err := CheckRestore(t.Context(), cfg, archive.Path, bek, f.rootKEK, false); !errors.Is(err, backup.ErrRestoreCheckRunning) {
			t.Fatalf("a second check: %v", err)
		}
		if err := explicit(cfg); err != nil {
			t.Fatal(err)
		}
		if got := listing(t, cfg.DataDir); got != ".restore-check restore-hold.json varlatch.db" {
			t.Fatalf("the directory holds %q", got)
		}
		release()
		if _, err := CheckRestore(t.Context(), cfg, archive.Path, bek, f.rootKEK, false); err != nil {
			t.Fatal(err)
		}
		if got := listing(t, cfg.DataDir); strings.Contains(got, ".restore") {
			t.Fatalf("after a check the directory holds %q", got)
		}
	})
	t.Run("scratch that cannot be removed keeps the gate open", func(t *testing.T) {
		if os.Getuid() == 0 {
			t.Skip("root removes anything")
		}
		cfg := f.target(t)
		stuck := filepath.Join(cfg.DataDir, backup.RestoreChoiceWork)
		if err := os.MkdirAll(filepath.Join(stuck, "x"), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(stuck, 0o500); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(stuck, 0o700) })
		if err := explicit(cfg); err == nil || !strings.Contains(err.Error(), backup.RestoreChoiceWork) {
			t.Fatalf("the restore: %v", err)
		}
		if g, err := backup.ReadGate(cfg.DataDir); err != nil || g == nil || g.Kind != "restore" {
			t.Fatalf("gate %+v, %v", g, err)
		}
		if err := os.Chmod(stuck, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := explicit(cfg); err != nil {
			t.Fatal(err)
		}
		if got := listing(t, cfg.DataDir); got != "restore-hold.json varlatch.db" {
			t.Fatalf("the restore left %q", got)
		}
	})
	t.Run("fork state refuses automatic restore", func(t *testing.T) {
		cfg := f.target(t)
		choice, err := RestoreBestCopy(t.Context(), cfg, RestoreCopies{
			Archives: []string{archive.Path}, ForkState: true,
		}, bek, f.rootKEK, nil)
		if err != nil || choice.Selection.Outcome != replica.OutcomeForked || choice.Selection.Chosen != nil || listing(t, cfg.DataDir) != "" {
			t.Fatalf("forked selection = %+v, %v", choice, err)
		}
	})
}

// stoppedAtGate is the data directory of a restore killed right after it
// opened its gate: a copy, taken there.
func stoppedAtGate(t *testing.T, cfg *config.Config, run func(*config.Config) error) *config.Config {
	t.Helper()
	killed := *cfg
	killed.DataDir = filepath.Join(t.TempDir(), "data")
	taken := 0
	testHookGateOpen = func() {
		taken++
		if err := os.CopyFS(killed.DataDir, os.DirFS(cfg.DataDir)); err != nil {
			t.Error(err)
		}
	}
	defer func() { testHookGateOpen = nil }()
	if err := run(cfg); err != nil {
		t.Fatal(err)
	}
	if g, err := backup.ReadGate(killed.DataDir); taken != 1 || err != nil || g == nil || g.Kind != "restore" {
		t.Fatalf("the restore was not stopped once at its gate: %d, %+v, %v", taken, g, err)
	}
	if err := os.Chmod(killed.DataDir, 0o700); err != nil {
		t.Fatal(err)
	}
	return &killed
}

// A restore ends an upgrade plan before it touches the database, and one
// killed before that, run again, does too.
func TestARestoreEndsAnUpgradePlan(t *testing.T) {
	f := newFixture(t)
	res, err := f.service(nil).Run(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	cfg := f.target(t)
	sums := strings.Repeat("ab", 32)
	plan, err := upgraderequest.NewPlan("upl_"+strings.Repeat("a", 26), "0.51.0", []release.PathStep{{Version: "0.52.0", SumsSHA256: sums}, {Version: "0.53.0", SumsSHA256: sums}},
		"idn_"+strings.Repeat("a", 26), false, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	// Files beside the database that this restore keeps.
	if err := upgraderequest.WritePlan(cfg.DataDir, plan); err != nil {
		t.Fatal(err)
	}
	restore := func(cfg *config.Config) error {
		_, err := Restore(t.Context(), cfg, res.Path, f.bekOf(t), f.rootKEK, nil)
		return err
	}
	killed := stoppedAtGate(t, cfg, restore)
	for name, c := range map[string]*config.Config{"restored": cfg, "killed at its gate": killed} {
		if c == killed {
			if p, err := upgraderequest.ReadPlan(c.DataDir); err != nil || p == nil {
				t.Fatalf("no plan to end: %+v %v", p, err)
			}
			if err := restore(c); err != nil {
				t.Fatal(err)
			}
		}
		if p, err := upgraderequest.ReadPlan(c.DataDir); p != nil || err != nil {
			t.Errorf("%s: the plan is still there: %+v %v", name, p, err)
		}
	}
}

// An archive whose components a restore cannot use, its manifest and its
// seal right: a backup's own check fails it, restore --check and Restore
// refuse it, and Restore has changed nothing.
func TestRestoreContents(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t)
	s := f.service(nil)
	res, err := s.Run(ctx)
	if err != nil {
		t.Fatal(err)
	}
	bek := f.bekOf(t)
	settings := func(text string) func(t *testing.T, o *backup.Opened) {
		return func(t *testing.T, o *backup.Opened) {
			if err := os.WriteFile(o.Path(backup.ComponentConfiguration), []byte(text), 0o600); err != nil {
				t.Fatal(err)
			}
		}
	}
	database := func(stmt string) func(t *testing.T, o *backup.Opened) {
		return func(t *testing.T, o *backup.Opened) {
			conn, err := sql.Open("sqlite", fileURI(o.Path(backup.ComponentDatabase)))
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			if _, err := conn.Exec(stmt); err != nil {
				t.Fatal(err)
			}
		}
	}
	other, err := envelope.NewCanary(envelope.GenerateKey(), f.inst)
	if err != nil {
		t.Fatal(err)
	}
	canary, _ := json.Marshal(other)
	const unreadable = "configuration.json cannot be read"
	for name, tc := range map[string]struct {
		damage func(t *testing.T, o *backup.Opened)
		why    string
	}{
		"no settings file":         {settings(""), unreadable},
		"settings cut short":       {settings(`{"formatVersion":1,"sett`), unreadable},
		"not an object":            {settings("[]"), unreadable},
		"null":                     {settings("null"), unreadable},
		"no format":                {settings(`{"settings":{}}`), unreadable},
		"no settings":              {settings(`{"formatVersion":1}`), unreadable},
		"a setting that is not":    {settings(`{"formatVersion":1,"settings":{"listen":1}}`), unreadable},
		"no installation":          {database("DELETE FROM installation"), "has no installation"},
		"another installation":     {database("UPDATE installation SET id = 'inst_another'"), "not its installation's"},
		"a canary of another key":  {database("UPDATE installation SET kek_canary = '" + string(canary) + "'"), "its canary did not verify"},
		"refusing the event":       {database(refuseRestored), "refused by the test"},
		"a canary that is none":    {database("UPDATE installation SET kek_canary = '{}'"), "its canary did not verify"},
		"the control, none of it":  {func(*testing.T, *backup.Opened) {}, ""},
		"later settings, the same": {settings(`{"formatVersion":2,"settings":{"later":"x"},"more":[1]}`), ""},
	} {
		t.Run(name, func(t *testing.T) {
			o, err := backup.Open(res.Path, bek, t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			defer o.Close()
			tc.damage(t, o)
			m := o.Manifest
			var paths []string
			for i, c := range m.Components {
				if m.Components[i], err = backup.Describe(c.Name, o.Path(c.Name)); err != nil {
					t.Fatal(err)
				}
				paths = append(paths, o.Path(c.Name))
			}
			manifest, _ := json.Marshal(m)
			archive := filepath.Join(t.TempDir(), "a.vltbak")
			if err := backup.Seal(archive, manifest, paths, bek, backup.SealOptions{}); err != nil {
				t.Fatal(err)
			}
			v, err := s.verify(ctx, res.ArchiveID, archive, bek, t.TempDir(), nil, true)
			whole := v.Integrity && v.Compatibility
			if err != nil || whole != (tc.why == "") || !v.KeyMatch {
				t.Errorf("its own check: %+v %v", v, err)
			}
			// A run's own check is the same but for a restore's writes.
			v, err = s.verify(ctx, res.ArchiveID, archive, bek, t.TempDir(), nil, false)
			if err != nil || v.Integrity != (tc.why == "" || tc.why == "refused by the test") || !v.Compatibility || !v.KeyMatch {
				t.Errorf("a run's own check: %+v %v", v, err)
			}
			cfg := f.target(t)
			refused := func(what string, err error) {
				t.Helper()
				if tc.why == "" && err != nil || tc.why != "" && (err == nil || !strings.Contains(err.Error(), tc.why)) {
					t.Errorf("%s: %v, want %q", what, err, tc.why)
				}
			}
			_, err = CheckRestore(ctx, cfg, archive, bek, f.rootKEK, false)
			refused("--check", err)
			if c, err := CheckRestore(ctx, cfg, archive, bek, f.rootKEK, true); tc.why != "" && err == nil && c.Restores {
				t.Error("--check --opens says this release restores it")
			}
			_, err = Restore(ctx, cfg, archive, bek, f.rootKEK, nil)
			refused("Restore", err)
			if l := listing(t, cfg.DataDir); tc.why != "" && l != "" {
				t.Errorf("a refused restore left %q", l)
			}
			// Over a database that is there: it stays, byte for byte, and
			// no gate is left.
			if tc.why == "" {
				return
			}
			cfg = f.target(t)
			if _, err := Restore(ctx, cfg, res.Path, bek, f.rootKEK, nil); err != nil {
				t.Fatal(err)
			}
			before, _ := os.ReadFile(cfg.DatabasePath())
			_, err = Restore(ctx, cfg, archive, bek, f.rootKEK, nil)
			refused("Restore over a database", err)
			after, _ := os.ReadFile(cfg.DatabasePath())
			if l := listing(t, cfg.DataDir); l != "restore-hold.json varlatch.db" || !bytes.Equal(before, after) {
				t.Errorf("a refused restore left %q, the database the same: %t", l, bytes.Equal(before, after))
			}
		})
	}
}

// An archive as 0.50.0-rc.1 to rc.3 sealed it, not compressed, is verified,
// checked and restored.
func TestRestoreUncompressed(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t)
	f.exec(t, "CREATE TABLE marker (v TEXT) STRICT")
	f.exec(t, "INSERT INTO marker VALUES ('restored')")
	s := f.service(nil)
	res, err := s.Run(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if info, err := os.Stat(res.Path); err != nil || res.Bytes != info.Size() || res.Bytes*4 > res.Capture.DumpBytes {
		t.Errorf("an archive of %d bytes (%d reported) of a database of %d (%v): not compressed", info.Size(), res.Bytes, res.Capture.DumpBytes, err)
	}
	o, err := backup.Open(res.Path, f.bekOf(t), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer o.Close()
	// With settings of more than a MiB, which those releases wrote as they
	// were.
	settings, _ := json.Marshal(Configuration{FormatVersion: 1, Settings: map[string]string{"outbound_allow": strings.Repeat("a.example,", 300_000)}})
	if err := os.WriteFile(o.Path(backup.ComponentConfiguration), settings, 0o600); err != nil {
		t.Fatal(err)
	}
	m := o.Manifest
	if m.Components[1], err = backup.Describe(backup.ComponentConfiguration, o.Path(backup.ComponentConfiguration)); err != nil {
		t.Fatal(err)
	}
	manifest, _ := json.Marshal(m)
	older := filepath.Join(t.TempDir(), "older.vltbak")
	if err := backup.Seal(older, manifest, []string{o.Path(backup.ComponentDatabase), o.Path(backup.ComponentConfiguration)}, f.bekOf(t), backup.SealOptions{Uncompressed: true}); err != nil {
		t.Fatal(err)
	}
	if v, err := s.verify(ctx, res.ArchiveID, older, f.bekOf(t), t.TempDir(), nil, true); err != nil || !v.Integrity || !v.Compatibility || !v.KeyMatch {
		t.Errorf("its verification: %+v %v", v, err)
	}
	cfg := f.target(t)
	if c, err := CheckRestore(ctx, cfg, older, f.bekOf(t), f.rootKEK, false); err != nil || !c.Restores || c.ArchiveID != res.ArchiveID {
		t.Errorf("its check: %+v %v", c, err)
	}
	if _, err := Restore(ctx, cfg, older, f.bekOf(t), f.rootKEK, nil); err != nil {
		t.Fatal(err)
	}
	if v := queryOne(t, cfg.DatabasePath(), "SELECT v FROM marker"); v != "restored" {
		t.Errorf("marker %q", v)
	}
}

// A restore of an archive with a live audit export (ADR-0056 Decision 5):
// the export continues in a new stream at its restored cursor, its
// pending plan replaced by that stream's manifest, and
// audit_export.stream_started (reason restored) follows
// installation.restored.
func TestRestoreRestartsAuditExportStreams(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t)
	f.exec(t, `INSERT INTO identities (id, kind, name) VALUES ('idn_a', 'human', 'Alice')`)
	org, err := orgs.Create(ctx, &write.Writer{Store: f.store, Gates: write.NewGates()}, f.rootKEK, "idn_a", "acme", "Acme")
	if err != nil {
		t.Fatal(err)
	}
	const id, stream = "aex_aaaaaaaaaaaaaaaaaaaaaaaaaa", "aes_aaaaaaaaaaaaaaaaaaaaaaaaaa"
	now := time.Now().UnixMicro()
	f.exec(t, `INSERT INTO audit_exports (id, organization_id, endpoint, region, bucket, prefix, path_style, credential_envelope, stream_id, stream_started_at,
		cursor_order, state, created_by) VALUES (?, ?, 'https://s3.example.test', 'us-east-1', 'bucket', 'p/', 1, '{}', ?, ?, 3, 'active', 'idn_a')`, id, org.ID, stream, now)
	f.exec(t, `INSERT INTO audit_export_plans (id, export_id, export_version, stream_id, generation, kind, object_name, body, sha256, md5, content_type, format_version, planned_at)
		VALUES ('aep_aaaaaaaaaaaaaaaaaaaaaaaaaa', ?, 1, ?, 0, 'manifest', 'p/x/stream.json', X'7B7D', ?, ?, 'application/json', 1, ?)`,
		id, stream, strings.Repeat("a", 64), strings.Repeat("b", 32), now)
	res, err := f.service(nil).Run(ctx)
	if err != nil {
		t.Fatal(err)
	}
	cfg := f.target(t)
	if _, err := Restore(ctx, cfg, res.Path, f.bekOf(t), f.rootKEK, nil); err != nil {
		t.Fatal(err)
	}
	db := cfg.DatabasePath()
	current := queryOne(t, db, "SELECT stream_id FROM audit_exports WHERE id = ?", id)
	manifest := queryOne(t, db, "SELECT CAST(body AS TEXT) FROM audit_export_plans WHERE export_id = ?", id)
	var m map[string]any
	if err := json.Unmarshal([]byte(manifest), &m); err != nil || current == stream || m["reason"] != "restored" || m["previousStreamId"] != stream ||
		m["startOrder"] != "3" || m["streamId"] != current || queryOne(t, db, "SELECT generation FROM audit_exports WHERE id = ?", id) != "1" {
		t.Errorf("stream %s, manifest %s: %v", current, manifest, err)
	}
	if got := queryOne(t, db, "SELECT group_concat(event_type, ' ') FROM (SELECT event_type FROM audit_events ORDER BY event_order DESC LIMIT 2)"); got != "audit_export.stream_started installation.restored" {
		t.Errorf("the last events: %q", got)
	}
}

// What a restore refuses before it changes anything.
func TestRestoreRefusals(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t)
	res, err := f.service(nil).Run(ctx)
	if err != nil {
		t.Fatal(err)
	}
	untouched := func(cfg *config.Config, what string) {
		t.Helper()
		if l := listing(t, cfg.DataDir); l != "" {
			t.Errorf("%s left %q", what, l)
		}
	}
	cfg := f.target(t)
	if _, err := Restore(ctx, cfg, res.Path, f.bekOf(t), envelope.GenerateKey(), nil); err == nil || !strings.Contains(err.Error(), "Root KEK does not open") {
		t.Errorf("another Root KEK: %v", err)
	}
	untouched(cfg, "another Root KEK")
	other, _ := backup.KeyBEK(envelope.GenerateKey())
	if _, err := Restore(ctx, cfg, res.Path, other, f.rootKEK, nil); err == nil {
		t.Error("another BEK opened the archive")
	}
	untouched(cfg, "another BEK")
	same, _ := backup.KeyBEK(f.rootKEK)
	if _, err := Restore(ctx, cfg, res.Path, same, f.rootKEK, nil); err == nil {
		t.Error("a BEK that is the Root KEK")
	}
	raw, _ := os.ReadFile(res.Path)
	raw[len(raw)/2] ^= 1
	bad := filepath.Join(t.TempDir(), "bad.vltbak")
	os.WriteFile(bad, raw, 0o600)
	if _, err := Restore(ctx, cfg, bad, f.bekOf(t), f.rootKEK, nil); err == nil {
		t.Error("a changed archive was restored")
	}
	untouched(cfg, "a changed archive")
	// CheckRestore refuses what Restore does, and leaves as little.
	for what, c := range map[string]struct {
		archive string
		bek     backup.BEK
		kek     []byte
	}{"another Root KEK": {res.Path, f.bekOf(t), envelope.GenerateKey()}, "another BEK": {res.Path, other, f.rootKEK}, "the same keys": {res.Path, same, f.rootKEK}, "a changed archive": {bad, f.bekOf(t), f.rootKEK}} {
		if _, err := CheckRestore(ctx, cfg, c.archive, c.bek, c.kek, true); err == nil {
			t.Errorf("a check took %s", what)
		}
		untouched(cfg, "a check of "+what)
	}
	if got, err := CheckRestore(ctx, cfg, res.Path, f.bekOf(t), f.rootKEK, false); err != nil || got.ArchiveID != res.ArchiveID || !got.Restores {
		t.Errorf("a check: %+v, %v", got, err)
	}
	untouched(cfg, "a check")
	// Another installation's data directory.
	g := newFixture(t)
	if _, err := CheckRestore(ctx, g.cfg, res.Path, f.bekOf(t), f.rootKEK, true); err == nil || !strings.Contains(err.Error(), "another installation") {
		t.Errorf("a check over another installation: %v", err)
	}
	if _, err := Restore(ctx, g.cfg, res.Path, f.bekOf(t), f.rootKEK, nil); err == nil || !strings.Contains(err.Error(), "another installation") || !strings.Contains(err.Error(), "move varlatch.db") {
		t.Errorf("over another installation: %v", err)
	}
	if _, err := os.Stat(filepath.Join(g.dir, backup.GateFile)); !os.IsNotExist(err) {
		t.Errorf("a refused restore opened a gate: %v", err)
	}
	// While a lease is open.
	a := maintenance.Open(cfg.DataDir, nil)
	lease, _ := a.Begin(60e9)
	if _, err := Restore(ctx, cfg, res.Path, f.bekOf(t), f.rootKEK, nil); err == nil || !strings.Contains(err.Error(), "another maintenance operation") {
		t.Errorf("during a lease: %v", err)
	}
	a.End(lease.ID)
}

// A restore that fails once it began to change the directory leaves its gate:
// a varlatchd that starts stays isolated. Running it again with the same
// archive resumes and completes it.
func TestFailedRestoreStaysIsolatedAndResumes(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t)
	res, err := f.service(nil).Run(ctx)
	if err != nil {
		t.Fatal(err)
	}
	bek := f.bekOf(t)
	cfg := f.target(t)
	// The old database's write-ahead log cannot be removed: the restore
	// fails once it began to change the directory.
	wal := cfg.DatabasePath() + "-wal"
	if err := os.MkdirAll(filepath.Join(wal, "x"), 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := Restore(ctx, cfg, res.Path, bek, f.rootKEK, nil); err == nil || !strings.Contains(err.Error(), "varlatch.db-wal") {
		t.Fatalf("a restore that cannot replace the database: %v", err)
	}
	if err := os.RemoveAll(wal); err != nil {
		t.Fatal(err)
	}
	g, err := backup.ReadGate(cfg.DataDir)
	if err != nil || g == nil || g.Kind != "restore" || *g.ArchiveID != res.ArchiveID || g.ExpiresAt != nil {
		t.Fatalf("gate %+v %v", g, err)
	}
	if !maintenance.Open(cfg.DataDir, nil).Isolated() {
		t.Error("a varlatchd starting now would not be isolated")
	}
	// Another archive is refused, with how to clear the gate.
	f.add(time.Hour)
	other, err := f.service(nil).Run(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Restore(ctx, cfg, other.Path, bek, f.rootKEK, nil); err == nil || !strings.Contains(err.Error(), "a restore of archive "+res.ArchiveID+" has not completed") || !strings.Contains(err.Error(), "remove maintenance.json") {
		t.Errorf("another archive after a failed restore: %v", err)
	}
	if _, err := Restore(ctx, cfg, res.Path, bek, f.rootKEK, nil); err != nil {
		t.Fatalf("the retry: %v", err)
	}
	if l := listing(t, cfg.DataDir); l != "restore-hold.json varlatch.db" {
		t.Errorf("after the retry the data directory holds %q", l)
	}
	if id := queryOne(t, cfg.DatabasePath(), "SELECT id FROM installation"); id != f.inst {
		t.Errorf("installation %q", id)
	}
}

// A database a later, rollback-safe release wrote, with this release back
// on it: its archives pass their check and restore. One whose
// compatible_from keeps this release out, and an older schema, do not.
func TestNewerSchema(t *testing.T) {
	ctx := context.Background()
	for _, c := range []struct {
		name                    string
		version, compatibleFrom int64
		ok                      bool
	}{
		{"newer, this release opens it", db.SchemaVersion + 1, db.SchemaVersion, true},
		{"newer, opens from long before", db.SchemaVersion + 5, 1, true},
		{"newer, this release does not", db.SchemaVersion + 1, db.SchemaVersion + 1, false},
		{"older", db.SchemaVersion - 1, 1, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := newFixture(t)
			f.exec(t, "UPDATE schema_version SET version = ?, compatible_from = ?", c.version, c.compatibleFrom)
			res, err := f.service(nil).Run(ctx)
			if !c.ok {
				if err == nil || !strings.Contains(err.Error(), "compatibility false") {
					t.Fatalf("%+v, %v", res, err)
				}
				return
			}
			if err != nil || !res.Verification.Compatibility {
				t.Fatalf("%+v, %v", res, err)
			}
			cfg := f.target(t)
			if _, err := Restore(ctx, cfg, res.Path, f.bekOf(t), f.rootKEK, nil); err != nil {
				t.Fatal(err)
			}
			if v := queryOne(t, cfg.DatabasePath(), "SELECT version FROM schema_version"); v != fmt.Sprint(c.version) {
				t.Errorf("the restored schema is %s", v)
			}
		})
	}
}

// resealed is an archive of f's with its database changed and its manifest
// naming schema, sealed again with f's keys.
func (f *fixture) resealed(t *testing.T, schema int, change ...string) string {
	t.Helper()
	ctx := context.Background()
	s := f.service(nil)
	res, err := s.Run(ctx)
	if err != nil {
		t.Fatal(err)
	}
	o, err := backup.Open(res.Path, f.bekOf(t), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer o.Close()
	snapshot, configuration := o.Path(backup.ComponentDatabase), o.Path(backup.ComponentConfiguration)
	meta, err := readMetadata(ctx, snapshot)
	if err != nil {
		t.Fatal(err)
	}
	conn, err := sql.Open("sqlite", fileURI(snapshot))
	if err != nil {
		t.Fatal(err)
	}
	for _, stmt := range change {
		if _, err := conn.Exec(stmt); err != nil {
			t.Fatal(err)
		}
	}
	conn.Close()
	meta.schemaVersion = schema
	manifest, err := s.manifest(ctx, ids.UUID(), res.CreatedAt, meta, snapshot, configuration)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "resealed.vltbak")
	if err := backup.Seal(path, manifest, []string{snapshot, configuration}, f.bekOf(t), backup.SealOptions{}); err != nil {
		t.Fatal(err)
	}
	return path
}

// An archive whose database is not of the schema its manifest names, or of
// one startup would refuse, is refused before the gate opens and the
// database is replaced.
func TestRestoreChecksTheArchivesSchema(t *testing.T) {
	ctx := context.Background()
	newer := fmt.Sprint(db.SchemaVersion + 1)
	current := fmt.Sprint(db.SchemaVersion)
	for _, c := range []struct {
		name   string
		schema int
		change []string
		ok     bool
	}{
		{"as made", db.SchemaVersion, nil, true},
		{"the manifest's is this release's, the database's too new", db.SchemaVersion, []string{"UPDATE schema_version SET version = " + newer + ", compatible_from = " + newer}, false},
		{"the manifest's is this release's, the database's newer", db.SchemaVersion, []string{"UPDATE schema_version SET version = " + newer + ", compatible_from = 1"}, false},
		{"the manifest's is newer, the database's this release's", db.SchemaVersion + 1, nil, false},
		{"both newer, this release opens it", db.SchemaVersion + 1, []string{"UPDATE schema_version SET version = " + newer + ", compatible_from = " + current}, true},
		{"both newer, this release does not", db.SchemaVersion + 1, []string{"UPDATE schema_version SET version = " + newer + ", compatible_from = " + newer}, false},
		{"no row", db.SchemaVersion, []string{"DELETE FROM schema_version"}, false},
		{"a view in its place", db.SchemaVersion, []string{"DROP TABLE schema_version", "CREATE VIEW schema_version AS SELECT 1 AS singleton, " + current + " AS version, 1 AS compatible_from"}, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := newFixture(t)
			archive := f.resealed(t, c.schema, c.change...)
			// Over a database that is there: the same installation's.
			cfg := f.target(t)
			if _, err := Restore(ctx, cfg, f.resealed(t, db.SchemaVersion), f.bekOf(t), f.rootKEK, nil); err != nil {
				t.Fatal(err)
			}
			before, err := os.ReadFile(cfg.DatabasePath())
			if err != nil {
				t.Fatal(err)
			}
			_, err = Restore(ctx, cfg, archive, f.bekOf(t), f.rootKEK, nil)
			if c.ok {
				if err != nil {
					t.Fatal(err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), "cannot restore an archive") {
				t.Fatalf("%v", err)
			}
			if after, err := os.ReadFile(cfg.DatabasePath()); err != nil || !bytes.Equal(before, after) {
				t.Errorf("the database was changed (%v)", err)
			}
			if l := listing(t, cfg.DataDir); l != backup.HoldFile+" varlatch.db" {
				t.Errorf("the data directory holds %q", l)
			}
		})
	}
}
