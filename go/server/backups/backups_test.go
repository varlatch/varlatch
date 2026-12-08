// SPDX-License-Identifier: AGPL-3.0-or-later

package backups

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"maps"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/varlatch/varlatch/go/lib/backup"
	"github.com/varlatch/varlatch/go/lib/buildinfo"
	"github.com/varlatch/varlatch/go/lib/envelope"
	"github.com/varlatch/varlatch/go/lib/storage"
	"github.com/varlatch/varlatch/go/server/config"
	"github.com/varlatch/varlatch/go/server/db"
	"github.com/varlatch/varlatch/go/server/db/query"
	"github.com/varlatch/varlatch/go/server/ids"
	"github.com/varlatch/varlatch/go/server/maintenance"
)

type fixture struct {
	dir     string
	cfg     *config.Config
	store   *storage.DB
	rootKEK []byte
	bek     []byte
	inst    string
	now     time.Time
	mu      sync.Mutex
}

func (f *fixture) clock() time.Time { f.mu.Lock(); defer f.mu.Unlock(); return f.now }
func (f *fixture) add(d time.Duration) {
	f.mu.Lock()
	f.now = f.now.Add(d)
	f.mu.Unlock()
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	return newFixtureIn(t, t.TempDir())
}

// newFixtureIn is newFixture with its data directory at dir.
func newFixtureIn(t *testing.T, dir string) *fixture {
	t.Helper()
	f := &fixture{dir: dir, rootKEK: envelope.GenerateKey(), bek: envelope.GenerateKey(), inst: ids.New(ids.Installation), now: time.Now().UTC().Truncate(time.Millisecond)}
	keyFile := filepath.Join(dir, "bek")
	if err := os.WriteFile(keyFile, []byte(hex.EncodeToString(f.bek)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	f.cfg = &config.Config{Listen: "127.0.0.1:8686", DataDir: dir, AccessLog: "off", Sync: true, BackupKeyFile: keyFile,
		BackupInterval: 24 * time.Hour, BackupKeep: 2, BackupDestination: "offsite"}
	ctx := context.Background()
	store, err := storage.Open(ctx, storage.Options{Path: f.cfg.DatabasePath()})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	f.store = store
	if _, err := db.Init(ctx, store, "0.50.0-test"); err != nil {
		t.Fatal(err)
	}
	canary, err := envelope.NewCanary(f.rootKEK, f.inst)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(canary)
	if err := store.Write(ctx, func(tx *storage.Tx) error {
		return query.New(tx).CreateInstallation(ctx, query.CreateInstallationParams{ID: f.inst, KekCanary: string(raw)})
	}); err != nil {
		t.Fatal(err)
	}
	return f
}

func (f *fixture) service(mod func(*Options)) *Service {
	o := Options{Config: f.cfg, Store: f.store, RootKEK: f.rootKEK, Now: f.clock, SealRate: -1,
		Snapshot: storage.SnapshotOptions{StepPages: 64, Pause: time.Millisecond}, Log: slog.New(slog.DiscardHandler)}
	if mod != nil {
		mod(&o)
	}
	return New(o)
}

func (f *fixture) exec(t *testing.T, stmt string, args ...any) {
	t.Helper()
	ctx := context.Background()
	if err := f.store.Write(ctx, func(tx *storage.Tx) error {
		_, err := tx.ExecContext(ctx, stmt, args...)
		return err
	}); err != nil {
		t.Fatal(err)
	}
}

// One run: the archive is a format-3 archive of the snapshot and the
// configuration, sealed with the BEK; it opens, its canary opens with the
// Root KEK, the snapshot is the database, and its status record says it
// was checked. Its temporary files are gone.
func TestRun(t *testing.T) {
	f := newFixture(t)
	f.exec(t, "CREATE TABLE marker (v TEXT) STRICT")
	f.exec(t, "INSERT INTO marker VALUES ('before the snapshot')")
	s := f.service(nil)
	res, err := s.Run(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if res.Path != filepath.Join(f.dir, Dir, res.ArchiveID+".vltbak") || res.Delivery != nil || res.UploadError != "" || len(res.Removed) != 0 {
		t.Errorf("%+v", res)
	}
	if !res.Verification.Integrity || !res.Verification.Compatibility || !res.Verification.KeyMatch || res.Verification.TargetRelease != buildinfo.Version {
		t.Errorf("verification %+v", res.Verification)
	}
	if res.Capture.Mode != "online" || res.Capture.DumpBytes == 0 {
		t.Errorf("capture %+v", res.Capture)
	}
	bek, _ := backup.KeyBEK(f.bek)
	o, err := backup.Open(res.Path, bek, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer o.Close()
	m := o.Manifest
	r, _ := m.GoRelease()
	if m.FormatVersion != backup.FormatGo || m.ArchiveID != res.ArchiveID || m.InstallationID != f.inst || m.CreatedAt != res.CreatedAt ||
		r != (backup.GoRelease{Version: buildinfo.Version, APIMajor: 1, DatabaseSchema: db.SchemaVersion}) || len(m.RequiredKeyVersions) != 1 || m.RequiredKeyVersions[0] != 1 {
		t.Errorf("manifest %s", o.ManifestJSON)
	}
	if !backup.CheckKeys(m, map[int][]byte{1: f.rootKEK}) {
		t.Error("the canary does not open with the Root KEK")
	}
	snap, err := sql.Open("sqlite", fileURI(o.Path(backup.ComponentDatabase))+"?mode=ro")
	if err != nil {
		t.Fatal(err)
	}
	var v string
	if err := snap.QueryRow("SELECT v FROM marker").Scan(&v); err != nil || v != "before the snapshot" {
		t.Errorf("the snapshot: %q %v", v, err)
	}
	snap.Close()
	var conf Configuration
	raw, _ := os.ReadFile(o.Path(backup.ComponentConfiguration))
	if err := json.Unmarshal(raw, &conf); err != nil || conf.FormatVersion != 1 || conf.Settings["listen"] != "127.0.0.1:8686" || conf.Settings["backup_keep"] != "2" {
		t.Errorf("configuration %s", raw)
	}
	for _, leak := range []string{f.dir, "bek", "root_kek", "data_dir", hex.EncodeToString(f.bek)} {
		if bytes.Contains(raw, []byte(leak)) {
			t.Errorf("the configuration holds %q: %s", leak, raw)
		}
	}
	st, err := s.Status()
	if err != nil || len(st.Archives) != 1 || st.Archives[0].ArchiveID != res.ArchiveID || st.Archives[0].Release != buildinfo.Version {
		t.Fatalf("%+v %v", st, err)
	}
	// Checked, but not delivered: no destination is configured.
	if strings.Join(st.Warnings, "|") != "Newest archive "+res.ArchiveID+" has not been delivered to a destination" {
		t.Errorf("warnings %q", st.Warnings)
	}
	entries, _ := os.ReadDir(filepath.Join(f.dir, Dir))
	var names []string
	for _, e := range entries {
		names = append(names, e.Name())
	}
	if strings.Join(names, " ") != res.ArchiveID+".json "+res.ArchiveID+".vltbak" {
		t.Errorf("the backups directory holds %v", names)
	}
	if info, _ := os.Stat(res.Path); info.Mode().Perm() != 0o600 {
		t.Errorf("archive mode %v", info.Mode())
	}
	js, err := s.StatusJSON()
	if err != nil || !bytes.HasPrefix(js, []byte(`{"archives":[{"archiveId":"`+res.ArchiveID+`","installationId":"`+f.inst+`"`)) {
		t.Errorf("status JSON %s %v", js, err)
	}
}

// Local retention keeps the newest backup_keep archives; the status
// records stay.
func TestRetention(t *testing.T) {
	f := newFixture(t)
	s := f.service(nil)
	var ids []string
	for i := 0; i < 4; i++ {
		res, err := s.Run(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		ids = append(ids, res.ArchiveID)
		if want := max(0, i+1-2); len(res.Removed) != min(1, want) {
			t.Errorf("run %d removed %v", i, res.Removed)
		}
		f.add(time.Hour)
	}
	for i, id := range ids {
		_, err := os.Stat(filepath.Join(f.dir, Dir, id+".vltbak"))
		if kept := i >= 2; kept != (err == nil) {
			t.Errorf("archive %d: kept %t, %v", i, kept, err)
		}
		if _, err := os.Stat(filepath.Join(f.dir, Dir, id+".json")); err != nil {
			t.Errorf("archive %d's status record: %v", i, err)
		}
	}
	if st, _ := s.Status(); len(st.Archives) != 4 || st.Archives[0].ArchiveID != ids[3] {
		t.Errorf("%+v", st.Archives)
	}
}

// Retention never removes a TypeScript-format archive (go-step7 decision
// 18) nor an archive without a status record Go wrote, however old: it
// counts and removes Go's own archives only. The status lists the
// TypeScript ones apart.
func TestRetentionLeavesTypeScriptArchives(t *testing.T) {
	f := newFixture(t)
	s := f.service(nil)
	backups := filepath.Join(f.dir, Dir)
	if err := os.MkdirAll(backups, 0o700); err != nil {
		t.Fatal(err)
	}
	old := f.clock().Add(-400 * 24 * time.Hour).Format("2006-01-02T15:04:05.000Z")
	ts := backup.StatusRecord{ArchiveID: "00000000-0000-4000-8000-0000000000aa", InstallationID: f.inst, CreatedAt: old, Release: "0.22.4", RequiredKeyVersions: []int{1}}
	if err := backup.SaveStatus(f.dir, ts); err != nil {
		t.Fatal(err)
	}
	unrecorded := "00000000-0000-4000-8000-0000000000bb"
	for _, id := range []string{ts.ArchiveID, unrecorded} {
		path := filepath.Join(backups, id+".vltbak")
		if err := os.WriteFile(path, []byte("an archive this installation did not make"), 0o600); err != nil {
			t.Fatal(err)
		}
		past := f.clock().Add(-400 * 24 * time.Hour)
		if err := os.Chtimes(path, past, past); err != nil {
			t.Fatal(err)
		}
	}
	var ids []string
	for i := 0; i < 4; i++ {
		res, err := s.Run(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		ids = append(ids, res.ArchiveID)
		for _, removed := range res.Removed {
			if removed == ts.ArchiveID || removed == unrecorded {
				t.Errorf("run %d removed %s", i, removed)
			}
		}
		f.add(time.Hour)
	}
	for _, id := range []string{ts.ArchiveID, unrecorded, ids[2], ids[3]} {
		if _, err := os.Stat(filepath.Join(backups, id+".vltbak")); err != nil {
			t.Errorf("%s: %v", id, err)
		}
	}
	for _, id := range ids[:2] {
		if _, err := os.Stat(filepath.Join(backups, id+".vltbak")); err == nil {
			t.Errorf("%s was kept beyond backup_keep", id)
		}
	}
	st, err := s.Status()
	if err != nil {
		t.Fatal(err)
	}
	if len(st.Archives) != 4 || len(st.TypeScriptArchives) != 1 || st.TypeScriptArchives[0].ArchiveID != ts.ArchiveID {
		t.Errorf("archives %d, typescriptArchives %+v", len(st.Archives), st.TypeScriptArchives)
	}
	js, err := s.StatusJSON()
	if err != nil || !bytes.Contains(js, []byte(`"typescriptArchives":[{"archiveId":"`+ts.ArchiveID+`"`)) {
		t.Errorf("status JSON %s %v", js, err)
	}
}

// What a run refuses before it writes anything.
func TestRefusals(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t)
	empty := func(t *testing.T) {
		t.Helper()
		entries, _ := os.ReadDir(filepath.Join(f.dir, Dir))
		if len(entries) != 0 {
			t.Errorf("a refused run left %d files", len(entries))
		}
	}
	noKey := *f.cfg
	noKey.BackupKeyFile = ""
	if _, err := New(Options{Config: &noKey, Store: f.store, RootKEK: f.rootKEK}).Run(ctx); !errors.Is(err, ErrNoKey) {
		t.Errorf("no key: %v", err)
	}
	same := filepath.Join(f.dir, "same")
	os.WriteFile(same, []byte(hex.EncodeToString(f.rootKEK)), 0o600)
	sameKey := *f.cfg
	sameKey.BackupKeyFile = same
	if _, err := New(Options{Config: &sameKey, Store: f.store, RootKEK: f.rootKEK}).Run(ctx); err == nil {
		t.Error("a BEK that is the Root KEK was used")
	}
	empty(t)

	a := maintenance.Open(f.dir, nil)
	g, err := a.Begin(time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.service(func(o *Options) { o.Admission = a }).Run(ctx); !errors.Is(err, ErrMaintenance) {
		t.Errorf("during maintenance: %v", err)
	}
	a.End(g.ID)

	var space *SpaceError
	if _, err := f.service(func(o *Options) { o.FreeSpace = func(string) (int64, error) { return 1 << 20, nil } }).Run(ctx); !errors.As(err, &space) || space.Available != 1<<20 || space.Need < spaceMargin {
		t.Errorf("no room: %v", err)
	}
	empty(t)

	f.exec(t, "UPDATE installation SET key_rotation_state = 'rewrapping'")
	if _, err := f.service(nil).Run(ctx); !errors.Is(err, ErrRotation) {
		t.Errorf("during a rotation: %v", err)
	}
	f.exec(t, "UPDATE installation SET key_rotation_state = 'idle'")
	f.exec(t, "INSERT INTO organizations (id, slug, name, wrapped_org_kek, root_kek_version) VALUES ('org_1', 'acme', 'Acme', '{}', 2)")
	if _, err := f.service(nil).Run(ctx); !errors.Is(err, ErrRewraps) {
		t.Errorf("with an Organization on a newer key version: %v", err)
	}
	f.exec(t, "UPDATE organizations SET root_kek_version = 1, key_rotation_state = 'rewrapping' WHERE id = 'org_1'")
	if _, err := f.service(nil).Run(ctx); !errors.Is(err, ErrRewraps) {
		t.Errorf("with a non-idle Organization on the active key version: %v", err)
	}
	f.exec(t, "DELETE FROM organizations")
	if _, err := f.service(func(o *Options) { o.RootKEK = envelope.GenerateKey() }).Run(ctx); err == nil {
		t.Error("a Root KEK that does not open the canary")
	}
	empty(t)

	// A killed run's files go; nothing else does.
	backups := filepath.Join(f.dir, Dir)
	os.MkdirAll(filepath.Join(backups, ".work-dead"), 0o700)
	os.WriteFile(filepath.Join(backups, ".work-dead", "varlatch.db"), []byte("x"), 0o600)
	os.WriteFile(filepath.Join(backups, "a.vltbak.0011223344556677.partial"), []byte("x"), 0o600)
	os.WriteFile(filepath.Join(backups, "operator-notes.txt"), []byte("x"), 0o600)
	if _, err := f.service(nil).Run(ctx); err != nil {
		t.Fatal(err)
	}
	for name, kept := range map[string]bool{".work-dead": false, "a.vltbak.0011223344556677.partial": false, "operator-notes.txt": true} {
		if _, err := os.Stat(filepath.Join(backups, name)); kept != (err == nil) {
			t.Errorf("%s: kept %t, %v", name, kept, err)
		}
	}
}

// An idle installation at Root KEK version 2 still refuses a backup when any
// organization remains on an older Root KEK version (the < branch of the
// bounded existence check), and succeeds once every organization matches.
func TestRefusesIdleInstallationWithOlderOrgVersion(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()

	f.exec(t, "UPDATE installation SET root_kek_version = 2, key_rotation_state = 'idle'")
	f.exec(t, "INSERT INTO organizations (id, slug, name, wrapped_org_kek, root_kek_version, key_rotation_state) VALUES ('org_cur', 'cur', 'Cur', '{}', 2, 'idle')")
	f.exec(t, "INSERT INTO organizations (id, slug, name, wrapped_org_kek, root_kek_version, key_rotation_state) VALUES ('org_old', 'old', 'Old', '{}', 1, 'idle')")

	svc := f.service(func(o *Options) { o.RootKeys = envelope.NewKeyRing(2, f.rootKEK) })

	if _, err := svc.Run(ctx); !errors.Is(err, ErrRewraps) {
		t.Fatalf("with an Organization on an older key version: got %v, want ErrRewraps", err)
	}

	f.exec(t, "UPDATE organizations SET root_kek_version = 2 WHERE id = 'org_old'")
	if _, err := svc.Run(ctx); err != nil {
		t.Fatalf("after bringing the older Organization to version 2: %v", err)
	}

	rows, err := f.store.Reader().QueryContext(ctx, "EXPLAIN QUERY PLAN "+outstandingOrganizationsQuery, 2, 2)
	if err != nil {
		t.Fatalf("EXPLAIN QUERY PLAN: %v", err)
	}
	defer rows.Close()
	var plan []string
	for rows.Next() {
		var id, parent, unused int
		var detail string
		if err := rows.Scan(&id, &parent, &unused, &detail); err != nil {
			t.Fatal(err)
		}
		plan = append(plan, detail)
		if detail == "SCAN organizations" || (strings.HasPrefix(detail, "SCAN organizations") && !strings.Contains(detail, "USING ")) {
			t.Errorf("unexpected table scan in query plan: %q", detail)
		}
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	joined := strings.Join(plan, "; ")
	for _, wantIdx := range []string{"organizations_root_kek_version_idx", "organizations_non_idle_idx"} {
		if !strings.Contains(joined, wantIdx) {
			t.Errorf("query plan %q does not use %s", joined, wantIdx)
		}
	}
	t.Logf("outstandingOrganizationsQuery plan: %s", joined)
}

// One run at a time, and a stop ends a run without leaving an archive.
func TestConcurrencyAndStop(t *testing.T) {
	f := newFixture(t)
	f.exec(t, "CREATE TABLE filler (v BLOB) STRICT")
	for i := 0; i < 8; i++ {
		f.exec(t, "INSERT INTO filler VALUES (randomblob(1048576))")
	}
	ctx, cancel := context.WithCancel(context.Background())
	sealing := make(chan struct{})
	s := f.service(func(o *Options) { o.SealRate = 1 << 20 })
	go func() {
		// Sealing 8 MiB at 1 MiB/s: stop it while it runs.
		for {
			if m, _ := filepath.Glob(filepath.Join(f.dir, Dir, ".work-*", "*.partial")); len(m) > 0 {
				close(sealing)
				return
			}
			time.Sleep(10 * time.Millisecond)
		}
	}()
	done := make(chan error, 1)
	go func() { _, err := s.Run(ctx); done <- err }()
	<-sealing
	if _, err := s.Run(context.Background()); !errors.Is(err, ErrRunning) {
		t.Errorf("a second run: %v", err)
	}
	cancel()
	if err := <-done; !errors.Is(err, context.Canceled) {
		t.Errorf("stopped run: %v", err)
	}
	if entries, _ := os.ReadDir(filepath.Join(f.dir, Dir)); len(entries) != 0 {
		t.Errorf("a stopped run left %v", entries)
	}
}

// fakeS3 takes PutObject requests.
type fakeS3 struct {
	mu      sync.Mutex
	objects map[string][]byte
	fail    bool
}

func (s *fakeS3) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.fail {
		w.WriteHeader(403)
		io.WriteString(w, `<?xml version="1.0"?><Error><Code>AccessDenied</Code><Message>no</Message></Error>`)
		return
	}
	if r.Method == http.MethodGet && (r.URL.RawQuery == "" || strings.HasPrefix(r.URL.RawQuery, "x-id=GetObject")) {
		b, ok := s.objects[r.URL.Path]
		if !ok {
			w.WriteHeader(404)
			io.WriteString(w, `<?xml version="1.0"?><Error><Code>NoSuchKey</Code><Message>no</Message></Error>`)
			return
		}
		w.Header().Set("ETag", `"etag"`)
		w.WriteHeader(200)
		_, _ = w.Write(b)
		return
	}
	if r.Method != http.MethodPut || r.URL.RawQuery != "" && !strings.HasPrefix(r.URL.RawQuery, "x-id=PutObject") {
		w.WriteHeader(400)
		return
	}
	b, _ := io.ReadAll(r.Body)
	s.objects[r.URL.Path] = b
	w.Header().Set("ETag", `"etag"`)
	w.WriteHeader(200)
}

// With a destination, the archive is uploaded under the prefix and the
// delivery recorded; a failed upload keeps the archive and its record.
func TestUpload(t *testing.T) {
	f := newFixture(t)
	fake := &fakeS3{objects: map[string][]byte{}}
	srv := httptest.NewServer(fake)
	defer srv.Close()
	conf := filepath.Join(f.dir, "conf")
	os.Mkdir(conf, 0o700)
	os.WriteFile(filepath.Join(conf, "destinations.json"), []byte(`{"offsite":{"endpoint":"`+srv.URL+`","region":"us-east-1","bucket":"b","writeCredentialsFile":"write.json"}}`), 0o600)
	os.WriteFile(filepath.Join(conf, "write.json"), []byte(`{"accessKeyId":"AKIDTEST","secretAccessKey":"not-a-secret"}`), 0o600)
	f.cfg.BackupDestinationsFile = filepath.Join(conf, "destinations.json")
	s := f.service(nil)
	res, err := s.Run(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	local, _ := os.ReadFile(res.Path)
	if got := fake.objects["/b/varlatch/"+res.ArchiveID+".vltbak"]; !bytes.Equal(got, local) {
		t.Errorf("uploaded %d bytes, archive %d: %v", len(got), len(local), keys(fake.objects))
	}
	if res.Delivery == nil || res.Delivery.Destination != "offsite" {
		t.Errorf("%+v", res)
	}
	st, _ := s.Status()
	if d := st.Archives[0].Delivery; d == nil || d.UploadedAt != res.Delivery.UploadedAt || !slices.Equal(st.Warnings, []string{backup.NoRemoteCheckYet}) {
		t.Errorf("%+v %q", d, st.Warnings)
	}

	fake.fail = true
	f.add(time.Hour)
	res, err = s.Run(context.Background())
	if err == nil || res.ArchiveID == "" || res.Delivery != nil || !strings.Contains(err.Error(), "Destination upload failed") || !strings.Contains(err.Error(), "local archive remains available") {
		t.Fatalf("%+v %v", res, err)
	}
	if _, err := os.Stat(res.Path); err != nil {
		t.Errorf("the archive went with the failed upload: %v", err)
	}
	st, _ = s.Status()
	if st.Archives[0].ArchiveID != res.ArchiveID || st.Archives[0].Delivery != nil || !strings.Contains(strings.Join(st.Warnings, "|"), "has not been delivered") {
		t.Errorf("%+v %q", st.Archives[0], st.Warnings)
	}
}

func keys(m map[string][]byte) []string {
	var out []string
	for k := range m {
		out = append(out, k)
	}
	return out
}

// The schedule: a backup at once when there is none, then one when the
// newest is backup_interval old; an hour after a failure; a minute while
// maintenance holds it back.
func TestSchedule(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t)
	a := maintenance.Open(f.dir, f.clock)
	s := f.service(func(o *Options) { o.Admission = a })
	if wait := s.tick(ctx); wait != 24*time.Hour {
		t.Fatalf("first tick: %s", wait)
	}
	f.add(10 * time.Hour)
	if wait := s.tick(ctx); wait != 14*time.Hour {
		t.Errorf("not due: %s", wait)
	}
	f.add(14 * time.Hour)
	g, _ := a.Begin(time.Hour)
	if wait := s.tick(ctx); wait != MaintenanceRetry {
		t.Errorf("during maintenance: %s", wait)
	}
	a.End(g.ID)
	f.cfg.BackupKeyFile = filepath.Join(f.dir, "missing")
	if wait := s.tick(ctx); wait != RetryAfter {
		t.Errorf("after a failure: %s", wait)
	}
	if st, _ := s.Status(); len(st.Archives) != 1 {
		t.Errorf("%d archives", len(st.Archives))
	}
}

// A data directory a migration imported into again (rolled back, its old
// data deleted, then migrated anew: #414 keeps Go's backups/) holds the
// earlier database's final archive record, two hours old, verified and
// delivered. It says nothing of this database's backups: the first is due
// at once, and until one exists the status warns of no archive within 48
// hours. Another installation's record neither. Once this database has its
// own, the schedule goes by it.
func TestScheduleAfterAMigrationImportedAgain(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t)
	s := f.service(nil)
	life, err := ReadLifecycle(ctx, f.store.Reader())
	if err != nil || life.InstallationID != f.inst || life.Since.IsZero() {
		t.Fatalf("the lifecycle: %+v %v", life, err)
	}
	stamp := func(d time.Duration) string { return f.clock().Add(d).Format("2006-01-02T15:04:05.000Z") }
	checked := &backup.Verification{Integrity: true, Compatibility: true, KeyMatch: true, CheckedAt: stamp(-2 * time.Hour), TargetRelease: "0.50.0"}
	for _, r := range []backup.StatusRecord{
		{ArchiveID: "00000000-0000-4000-8000-0000000000a1", InstallationID: f.inst, CreatedAt: stamp(-2 * time.Hour), Release: "0.50.0", RequiredKeyVersions: []int{1},
			Verification: checked, Delivery: &backup.Delivery{Destination: "offsite", UploadedAt: stamp(-2 * time.Hour), RemoteVerification: checked}},
		{ArchiveID: "00000000-0000-4000-8000-0000000000b1", InstallationID: "inst_other", CreatedAt: stamp(time.Second), Release: "0.50.0", RequiredKeyVersions: []int{1}, Verification: checked},
	} {
		if err := backup.SaveStatus(f.dir, r); err != nil {
			t.Fatal(err)
		}
	}
	st, err := s.Status()
	if err != nil || len(st.Archives) != 2 || !slices.Contains(st.Warnings, "No archive created within the last 48 hours") {
		t.Fatalf("before this database's first backup: %+v %v", st, err)
	}
	if wait := s.tick(ctx); wait != 24*time.Hour {
		t.Fatalf("the first tick: %s (not due by the earlier database's archive?)", wait)
	}
	st, err = s.Status()
	if err != nil || len(st.Archives) != 3 || slices.Contains(st.Warnings, "No archive created within the last 48 hours") {
		t.Fatalf("after it: %+v %v", st, err)
	}
	f.add(10 * time.Hour)
	if wait := s.tick(ctx); wait != 14*time.Hour {
		t.Errorf("by its own archive: %s", wait)
	}
}

// A run is admitted as a request is, in one step: a gate that opens while
// it runs sees it in Busy until it ends, and a run while the gate is open
// is refused.
func TestRunIsAdmitted(t *testing.T) {
	f := newFixture(t)
	f.exec(t, "CREATE TABLE filler (v BLOB) STRICT")
	for i := 0; i < 4; i++ {
		f.exec(t, "INSERT INTO filler VALUES (randomblob(1048576))")
	}
	a := maintenance.Open(f.dir, nil)
	s := f.service(func(o *Options) { o.Admission = a; o.SealRate = 2 << 20 })
	done := make(chan error, 1)
	go func() { _, err := s.Run(context.Background()); done <- err }()
	deadline := time.Now().Add(10 * time.Second)
	for a.Busy() == 0 {
		if time.Now().After(deadline) {
			t.Fatal("the run was never admitted")
		}
		time.Sleep(time.Millisecond)
	}
	g, err := a.Begin(time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if a.Busy() != 1 {
		t.Errorf("busy %d while the run continues under the gate", a.Busy())
	}
	if _, err := f.service(func(o *Options) { o.Admission = a }).Run(context.Background()); !errors.Is(err, ErrMaintenance) {
		t.Errorf("a run under the gate: %v", err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if a.Busy() != 0 {
		t.Errorf("busy %d after the run", a.Busy())
	}
	a.End(g.ID)
}

// The schedule while its timer is armed and the wall clock changes: every
// wait is at most Recheck, so a clock moved forward makes the overdue
// backup at the next look, within an hour; a clock moved back makes the
// newest archive look dated in the future, and a backup is taken at once,
// not when the clock catches up with it.
func TestScheduleUnderClockChanges(t *testing.T) {
	f := newFixture(t)
	timers := make(chan time.Duration, 1)
	fire := make(chan time.Time)
	s := f.service(func(o *Options) {
		o.StartDelay = 5 * time.Second
		o.After = func(d time.Duration) <-chan time.Time { timers <- d; return fire }
	})
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); s.Loop(ctx) }()
	defer func() { cancel(); <-done }()
	armed := func(want time.Duration) {
		t.Helper()
		select {
		case d := <-timers:
			if d != want {
				t.Fatalf("the timer was armed for %s, want %s", d, want)
			}
		case <-time.After(10 * time.Second):
			t.Fatal("the timer was not armed")
		}
	}
	archives := func() int {
		t.Helper()
		st, err := s.Status()
		if err != nil {
			t.Fatal(err)
		}
		return len(st.Archives)
	}

	armed(5 * time.Second)
	fire <- time.Time{} // the first look: no archive, one is taken
	armed(Recheck)
	if archives() != 1 {
		t.Fatalf("%d archives after the first look", archives())
	}
	// Armed for an hour; the clock moves 30 hours forward meanwhile.
	f.add(30 * time.Hour)
	fire <- time.Time{}
	armed(Recheck)
	if archives() != 2 {
		t.Fatalf("%d archives after the clock moved forward", archives())
	}
	// Not due: the next look is still within the hour.
	f.add(time.Hour)
	fire <- time.Time{}
	armed(Recheck)
	if archives() != 2 {
		t.Fatalf("%d archives an hour later", archives())
	}
	// The clock moves three days back while the timer is armed.
	f.add(-72 * time.Hour)
	fire <- time.Time{}
	armed(Recheck)
	if archives() != 3 {
		t.Fatalf("%d archives after the clock moved back", archives())
	}
	// And from there the schedule goes on by the new archive's age.
	f.add(time.Hour)
	fire <- time.Time{}
	armed(Recheck)
	if archives() != 3 {
		t.Fatalf("%d archives an hour after", archives())
	}
}

// heldS3 holds a bucket test's upload until release is closed; everything
// else it stores and serves.
type heldS3 struct {
	mu      sync.Mutex
	objects map[string][]byte
	held    chan struct{}
	release chan struct{}
}

func (s *heldS3) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodPut && strings.Contains(r.URL.Path, "/bucket-test/") {
		close(s.held)
		<-s.release
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	switch r.Method {
	case http.MethodPut:
		b, _ := io.ReadAll(r.Body)
		s.objects[r.URL.Path] = b
		w.Header().Set("ETag", `"etag"`)
	case http.MethodGet:
		w.Write(s.objects[r.URL.Path])
	}
}

// A backup run while a bucket test is uploading leaves the test's files
// alone (a run removes only a killed test's), and the test still gets its
// archive back; a bucket test while a maintenance gate is open is refused.
func TestBucketTestBesideARun(t *testing.T) {
	f := newFixture(t)
	fake := &heldS3{objects: map[string][]byte{}, held: make(chan struct{}), release: make(chan struct{})}
	srv := httptest.NewServer(fake)
	defer srv.Close()
	conf := filepath.Join(f.dir, "conf")
	os.Mkdir(conf, 0o700)
	os.WriteFile(filepath.Join(conf, "destinations.json"), []byte(`{"offsite":{"endpoint":"`+srv.URL+`","region":"us-east-1","bucket":"b","writeCredentialsFile":"write.json"}}`), 0o600)
	os.WriteFile(filepath.Join(conf, "write.json"), []byte(`{"accessKeyId":"AKIDTEST","secretAccessKey":"not-a-secret"}`), 0o600)
	f.cfg.BackupDestinationsFile = filepath.Join(conf, "destinations.json")
	a := maintenance.Open(f.dir, nil)
	s := f.service(func(o *Options) { o.Admission = a })

	// A killed test's directory, which the run removes.
	os.MkdirAll(filepath.Join(f.dir, Dir, bucketTestPrefix+"dead"), 0o700)
	type outcome struct {
		r   backup.BucketReport
		err error
	}
	done := make(chan outcome, 1)
	// The first run cleans up before the test starts.
	if _, err := s.Run(context.Background()); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(f.dir, Dir, bucketTestPrefix+"dead")); !os.IsNotExist(err) {
		t.Errorf("a killed test's directory stayed: %v", err)
	}
	go func() { r, err := s.TestBucket(context.Background()); done <- outcome{r, err} }()
	<-fake.held
	dirs, _ := filepath.Glob(filepath.Join(f.dir, Dir, bucketTestPrefix+"*"))
	if len(dirs) != 1 {
		t.Fatalf("the test's directory: %v", dirs)
	}
	f.add(time.Hour)
	if _, err := s.Run(context.Background()); err != nil {
		t.Fatalf("a run during the test: %v", err)
	}
	if _, err := os.Stat(dirs[0]); err != nil {
		t.Fatalf("the run removed the running test's directory: %v", err)
	}
	close(fake.release)
	o := <-done
	if o.err != nil || !o.r.Delivery.OK || !o.r.Recoverability.OK {
		t.Fatalf("%+v %v", o.r, o.err)
	}
	if _, err := os.Stat(dirs[0]); !os.IsNotExist(err) {
		t.Errorf("the test left its directory: %v", err)
	}

	g, err := a.Begin(time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.TestBucket(context.Background()); !errors.Is(err, ErrMaintenance) {
		t.Errorf("a bucket test during maintenance: %v", err)
	}
	a.End(g.ID)
}

// An archive keeps the tailnet listener's settings, never the auth key's
// file: the node enrols again where it is restored.
func TestConfigurationKeepsTheTailnetSettings(t *testing.T) {
	path := filepath.Join(t.TempDir(), "configuration.json")
	cfg := &config.Config{Listen: "127.0.0.1:8686", AccessLog: "stdout", BackupKeep: 7, BackupDestination: "offsite",
		Tailnet: &config.Tailnet{Hostname: "varlatch", Tags: []string{"tag:varlatch", "tag:prod"}, Port: 8687, AuthKeyFile: "/etc/varlatch/tailnet-auth-key",
			HTTPSPort: 8443, BrowserOrigins: []string{"https://dash.example.com", "http://localhost:5173"}}}
	if err := writeConfiguration(path, cfg); err != nil {
		t.Fatal(err)
	}
	raw, _ := os.ReadFile(path)
	var conf Configuration
	if err := json.Unmarshal(raw, &conf); err != nil || conf.Settings["tailnet"] != "on" || conf.Settings["tailnet_hostname"] != "varlatch" ||
		conf.Settings["tailnet_tags"] != "tag:varlatch,tag:prod" || conf.Settings["tailnet_port"] != "8687" || bytes.Contains(raw, []byte("tailnet-auth-key")) ||
		conf.Settings["tailnet_https_port"] != "8443" || conf.Settings["tailnet_browser_origins"] != "https://dash.example.com,http://localhost:5173" {
		t.Errorf("configuration %s", raw)
	}
}

// TestRunLeavesTheACMEStoreOut: with public HTTPS on, an archive holds
// its settings (listen_https, the redirect listener, the CA, the contact)
// and nothing of the ACME store in the data directory: two components,
// the snapshot and the configuration, and neither holds a byte of the
// account key or the certificate's key. A restored installation obtains
// its certificate again.
func TestRunLeavesTheACMEStoreOut(t *testing.T) {
	f := newFixture(t)
	f.cfg.PublicHTTPS = &config.PublicHTTPS{Host: "vault.example.com", Listen: ":443", RedirectListen: ":80",
		Email: "ops@example.com", CA: config.LetsEncryptDirectory, CARootFile: "/etc/varlatch/ca.pem"}
	// A store as certmagic leaves it: the account's key and the
	// certificate's, with markers no archive may hold. No key-shaped text
	// is written in this source (a secret scanner reads it): the PEM
	// header is put together here, and the markers are plain words.
	pemHeader := "-----BEGIN EC " + "PRIVATE KEY-----"
	pemFooter := "-----END EC " + "PRIVATE KEY-----"
	accountMarker, certKeyMarker, certMarker := "marker-account-key", "marker-certificate-key", "marker-certificate"
	pemOf := func(marker string) string { return pemHeader + "\n" + marker + "\n" + pemFooter + "\n" }
	markers := map[string]string{
		"acme/acme-v02.api.letsencrypt.org-directory/users/ops@example.com/ops.key":                        pemOf(accountMarker),
		"acme/certificates/acme-v02.api.letsencrypt.org-directory/vault.example.com/vault.example.com.key": pemOf(certKeyMarker),
		"acme/certificates/acme-v02.api.letsencrypt.org-directory/vault.example.com/vault.example.com.crt": certMarker,
	}
	for name, content := range markers {
		p := filepath.Join(f.dir, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	res, err := f.service(nil).Run(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	bek, _ := backup.KeyBEK(f.bek)
	o, err := backup.Open(res.Path, bek, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer o.Close()
	var names []string
	for _, c := range o.Manifest.Components {
		names = append(names, c.Name)
	}
	if !slices.Equal(names, []string{backup.ComponentDatabase, backup.ComponentConfiguration}) {
		t.Errorf("components %q", names)
	}
	for _, name := range names {
		raw, err := os.ReadFile(o.Path(name))
		if err != nil {
			t.Fatal(err)
		}
		for _, marker := range []string{accountMarker, certKeyMarker, certMarker, pemHeader, "PRIVATE " + "KEY"} {
			if bytes.Contains(raw, []byte(marker)) {
				t.Errorf("%s holds %s", name, marker)
			}
		}
	}
	if bytes.Contains(o.ManifestJSON, []byte("acme/")) {
		t.Errorf("the manifest names the store: %s", o.ManifestJSON)
	}
	var conf Configuration
	raw, _ := os.ReadFile(o.Path(backup.ComponentConfiguration))
	if err := json.Unmarshal(raw, &conf); err != nil {
		t.Fatal(err)
	}
	want := map[string]string{"listen_https": ":443", "listen_http_redirect": ":80", "acme_ca": config.LetsEncryptDirectory, "acme_email": "ops@example.com"}
	for k, v := range want {
		if conf.Settings[k] != v {
			t.Errorf("%s = %q, want %q", k, conf.Settings[k], v)
		}
	}
	if _, ok := conf.Settings["acme_ca_root"]; ok {
		t.Error("acme_ca_root, a path on this host, is in the archive")
	}
}

// The uploaded copy downloaded back and checked (varlatch migrate
// --finish's final archive): passed and recorded as the delivery's remote
// verification; a damaged remote copy, or an older archive at the new one's
// key, fails integrity; refused with no
// destination, and for an archive never uploaded.
func TestVerifyRemote(t *testing.T) {
	f := newFixture(t)
	fake := &fakeS3{objects: map[string][]byte{}}
	srv := httptest.NewServer(fake)
	defer srv.Close()
	s := f.service(nil)
	res, err := s.Run(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.VerifyRemote(context.Background(), res.ArchiveID); !errors.Is(err, ErrNoDestination) {
		t.Fatalf("no destination: %v", err)
	}
	conf := filepath.Join(f.dir, "conf")
	os.Mkdir(conf, 0o700)
	os.WriteFile(filepath.Join(conf, "destinations.json"), []byte(`{"offsite":{"endpoint":"`+srv.URL+`","region":"us-east-1","bucket":"b","writeCredentialsFile":"write.json"}}`), 0o600)
	os.WriteFile(filepath.Join(conf, "write.json"), []byte(`{"accessKeyId":"AKIDTEST","secretAccessKey":"not-a-secret"}`), 0o600)
	f.cfg.BackupDestinationsFile = filepath.Join(conf, "destinations.json")
	s = f.service(nil)
	if _, err := s.VerifyRemote(context.Background(), res.ArchiveID); err == nil || !strings.Contains(err.Error(), "no recorded upload") {
		t.Fatalf("never uploaded: %v", err)
	}
	// A killed verification's download directory: the next run removes it.
	killed := filepath.Join(f.dir, Dir, ".remote-"+res.ArchiveID)
	if err := os.MkdirAll(killed, 0o700); err != nil {
		t.Fatal(err)
	}
	up, err := s.Run(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(killed); !os.IsNotExist(err) {
		t.Errorf("a killed verification's directory after a run: %v", err)
	}
	v, err := s.VerifyRemote(context.Background(), up.ArchiveID)
	if err != nil || !v.Integrity || !v.Compatibility || !v.KeyMatch {
		t.Fatalf("the remote copy: %+v %v", v, err)
	}
	st, _ := s.Status()
	found := false
	for _, a := range st.Archives {
		if a.ArchiveID == up.ArchiveID && a.Delivery != nil && a.Delivery.RemoteVerification != nil && a.Delivery.RemoteVerification.Integrity {
			found = true
		}
	}
	if !found {
		t.Error("the remote verification was not recorded")
	}
	// An older archive, whole and sealed under the same keys, in the new
	// one's place: not that archive.
	f.add(time.Minute)
	newer, err := s.Run(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	key, newerKey := "/b/varlatch/"+up.ArchiveID+".vltbak", "/b/varlatch/"+newer.ArchiveID+".vltbak"
	fake.mu.Lock()
	own := fake.objects[newerKey]
	fake.objects[newerKey] = fake.objects[key]
	fake.mu.Unlock()
	if v, err := s.VerifyRemote(context.Background(), newer.ArchiveID); err != nil || v.Integrity || v.Compatibility || v.KeyMatch {
		t.Errorf("an older archive at the new one's key: %+v %v", v, err)
	}
	if st, _ := s.Status(); !slices.Contains(st.Warnings, "Remote copy of "+newer.ArchiveID+" failed its remote check") {
		t.Errorf("the status after it: %q", st.Warnings)
	}
	fake.mu.Lock()
	fake.objects[newerKey] = own
	fake.mu.Unlock()
	if v, err := s.VerifyRemote(context.Background(), newer.ArchiveID); err != nil || !v.Integrity || !v.Compatibility || !v.KeyMatch {
		t.Errorf("its own copy again: %+v %v", v, err)
	}
	fake.mu.Lock()
	b := fake.objects[key]
	b[len(b)/2] ^= 0xff
	fake.mu.Unlock()
	if v, err := s.VerifyRemote(context.Background(), up.ArchiveID); err != nil || v.Integrity {
		t.Errorf("a damaged remote copy: %+v %v", v, err)
	}
	if entries, _ := os.ReadDir(filepath.Join(f.dir, Dir)); len(entries) > 0 {
		for _, e := range entries {
			if strings.HasPrefix(e.Name(), ".remote-") {
				t.Errorf("the download is left: %s", e.Name())
			}
		}
	}
}

// authS3 enforces separate upload-only and read-only keys (matching SigV4
// Credential=<keyID>/...), counts GET requests, and optionally pauses a GET
// so tests can inspect maintenance admission while a download is in flight.
type authS3 struct {
	mu       sync.Mutex
	objects  map[string][]byte
	writeKey string
	readKey  string
	gets     int
	got      []string // the paths asked for with GET
	onGet    func()
}

func (s *authS3) callerKey(r *http.Request) string {
	auth := r.Header.Get("Authorization")
	_, rest, ok := strings.Cut(auth, "Credential=")
	if !ok {
		return ""
	}
	key, _, _ := strings.Cut(rest, "/")
	return key
}

func (s *authS3) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	key := s.callerKey(r)
	switch r.Method {
	case http.MethodPut:
		if key != s.writeKey {
			w.WriteHeader(403)
			io.WriteString(w, `<?xml version="1.0"?><Error><Code>AccessDenied</Code><Message>write denied</Message></Error>`)
			return
		}
		b, _ := io.ReadAll(r.Body)
		s.mu.Lock()
		s.objects[r.URL.Path] = b
		s.mu.Unlock()
		w.Header().Set("ETag", `"etag"`)
		w.WriteHeader(200)
	case http.MethodGet, http.MethodHead:
		s.mu.Lock()
		s.gets++
		if r.Method == http.MethodGet {
			s.got = append(s.got, r.URL.Path)
		}
		hook := s.onGet
		s.mu.Unlock()
		if hook != nil && r.Method == http.MethodGet {
			hook()
		}
		if key == s.writeKey {
			w.WriteHeader(403)
			io.WriteString(w, `<?xml version="1.0"?><Error><Code>AccessDenied</Code><Message>upload-only key</Message></Error>`)
			return
		}
		if key != s.readKey {
			w.WriteHeader(403)
			io.WriteString(w, `<?xml version="1.0"?><Error><Code>InvalidAccessKeyId</Code><Message>unknown key</Message></Error>`)
			return
		}
		s.mu.Lock()
		b, ok := s.objects[r.URL.Path]
		s.mu.Unlock()
		if !ok {
			w.WriteHeader(404)
			io.WriteString(w, `<?xml version="1.0"?><Error><Code>NoSuchKey</Code><Message>missing</Message></Error>`)
			return
		}
		w.Header().Set("ETag", `"etag"`)
		w.WriteHeader(200)
		if r.Method == http.MethodGet {
			_, _ = w.Write(b)
		}
	default:
		w.WriteHeader(400)
	}
}

// VerifyRemoteWith: separate upload-only and read-only keys, default archive
// selection (newest delivered of the live database's lifecycle), recording
// every failed retrieval (403, 404, rejected key), free-space refusal before
// download, and maintenance admission (gate refusal + Busy while running).
func TestVerifyRemoteWithReadKeyAndGuards(t *testing.T) {
	f := newFixture(t)
	writeID := strings.Join([]string{"upload", "only", "key"}, "-")
	writeSecret := strings.Join([]string{"upload", "secret", "val"}, "-")
	readID := strings.Join([]string{"read", "only", "key"}, "-")
	readSecret := strings.Join([]string{"read", "secret", "never", "echoed"}, "-")

	fake := &authS3{objects: map[string][]byte{}, writeKey: writeID, readKey: readID}
	srv := httptest.NewServer(fake)
	defer srv.Close()

	conf := filepath.Join(f.dir, "conf")
	if err := os.Mkdir(conf, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(conf, "destinations.json"), []byte(`{"offsite":{"endpoint":"`+srv.URL+`","region":"us-east-1","bucket":"b","writeCredentialsFile":"write.json"}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(conf, "write.json"), []byte(`{"accessKeyId":"`+writeID+`","secretAccessKey":"`+writeSecret+`"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	f.cfg.BackupDestinationsFile = filepath.Join(conf, "destinations.json")
	admission := maintenance.Open(f.dir, nil)
	s := f.service(func(o *Options) { o.Admission = admission })

	// No delivered archive yet -> ErrNoDeliveredArchive.
	if _, err := s.VerifyRemoteWith(context.Background(), "", nil); !errors.Is(err, ErrNoDeliveredArchive) {
		t.Fatalf("no delivered archive: %v", err)
	}

	// Upload one archive with the upload-only key.
	up, err := s.Run(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	// KeyAccess detects the write key is upload-only.
	if ka := s.KeyAccess(context.Background()); ka.Reads == nil || *ka.Reads {
		t.Fatalf("KeyAccess on upload-only key: %+v", ka)
	}
	// Status immediately warns that no remote copy has been checked yet.
	if st, err := s.Status(); err != nil || !slices.Contains(st.Warnings, backup.NoRemoteCheckYet) {
		t.Fatalf("status before remote check: %+v %v", st.Warnings, err)
	}

	// Verify with the upload-only key (nil readKey): the destination
	// refuses the key, which says nothing of the copy. It fails loudly and
	// records nothing: the archive stays unchecked, the warning stays.
	f.add(time.Minute)
	rres, err := s.VerifyRemoteWith(context.Background(), "", nil)
	var refused *RemoteRefusedError
	if !errors.As(err, &refused) || rres.Recorded || !strings.Contains(err.Error(), "the key cannot read the bucket") {
		t.Fatalf("upload-only key verify: %+v %v", rres, err)
	}
	if st, _ := s.Status(); !slices.Contains(st.Warnings, backup.NoRemoteCheckYet) || remoteVerificationOf(t, f, up.ArchiveID) != nil {
		t.Errorf("status after upload-only refusal: %q", st.Warnings)
	}

	// Verify with the read-only key succeeds, records passing verification,
	// clears the warning, and never puts the secret in output.
	f.add(time.Minute)
	readCreds := &backup.ReadKey{AccessKeyID: []byte(readID), SecretAccessKey: []byte(readSecret)}
	rres, err = s.VerifyRemoteWith(context.Background(), "", readCreds)
	if err != nil || rres.ArchiveID != up.ArchiveID || !rres.Passed() || !rres.Recorded {
		t.Fatalf("read-only key verify: %+v %v", rres, err)
	}
	if st, _ := s.Status(); len(st.Warnings) != 0 {
		t.Errorf("warnings after passing remote check: %q", st.Warnings)
	}
	passed := remoteVerificationOf(t, f, up.ArchiveID)

	// A rejected key is refused, never recorded (the earlier pass stands),
	// and its secret is never in the error.
	f.add(time.Minute)
	badSecret := strings.Join([]string{"bad", "secret", "must", "not", "leak"}, "-")
	badCreds := &backup.ReadKey{AccessKeyID: []byte("unknown-key"), SecretAccessKey: []byte(badSecret)}
	if _, err := s.VerifyRemoteWith(context.Background(), up.ArchiveID, badCreds); !errors.As(err, &refused) || strings.Contains(err.Error(), badSecret) {
		t.Fatalf("rejected key: %v", err)
	}
	if got := remoteVerificationOf(t, f, up.ArchiveID); got == nil || *got != *passed {
		t.Errorf("a rejected key changed the recorded check: %+v, was %+v", got, passed)
	}
	if st, _ := s.Status(); len(st.Warnings) != 0 {
		t.Errorf("status after rejected key: %q", st.Warnings)
	}
	// A key cleared before the check signs nothing.
	cleared := &backup.ReadKey{AccessKeyID: []byte(readID), SecretAccessKey: []byte(readSecret)}
	cleared.Clear()
	if _, err := s.VerifyRemoteWith(context.Background(), up.ArchiveID, cleared); err == nil {
		t.Fatal("a cleared key verified")
	}

	// Restore passing state, then delete the remote object (404 NoSuchKey)
	// and verify the 404 is recorded as a failed remote check.
	f.add(time.Minute)
	if _, err := s.VerifyRemoteWith(context.Background(), up.ArchiveID, readCreds); err != nil {
		t.Fatal(err)
	}
	f.add(time.Minute)
	keyPath := "/b/varlatch/" + up.ArchiveID + ".vltbak"
	fake.mu.Lock()
	savedObj := fake.objects[keyPath]
	delete(fake.objects, keyPath)
	fake.mu.Unlock()
	if rres, err := s.VerifyRemoteWith(context.Background(), up.ArchiveID, readCreds); err == nil || !strings.Contains(err.Error(), "NoSuchKey") || !rres.Recorded || rres.Passed() {
		t.Fatalf("404 retrieval: %+v %v", rres, err)
	}
	if st, _ := s.Status(); !slices.Contains(st.Warnings, "Remote copy of "+up.ArchiveID+" failed its remote check") {
		t.Errorf("status after 404: %q", st.Warnings)
	}
	fake.mu.Lock()
	fake.objects[keyPath] = savedObj
	fake.mu.Unlock()

	// Free-space refusal happens before any S3 GET and does not overwrite
	// the recorded remote verification.
	f.add(time.Minute)
	if _, err := s.VerifyRemoteWith(context.Background(), up.ArchiveID, readCreds); err != nil {
		t.Fatal(err)
	}
	getsBefore := fake.gets
	lowSpace := f.service(func(o *Options) {
		o.Admission = admission
		o.FreeSpace = func(string) (int64, error) { return 1 << 20, nil }
	})
	var rse *RemoteSpaceError
	if _, err := lowSpace.VerifyRemoteWith(context.Background(), up.ArchiveID, readCreds); !errors.As(err, &rse) {
		t.Fatalf("free-space refusal: %v", err)
	}
	if fake.gets != getsBefore {
		t.Errorf("download attempted despite low free space: gets %d -> %d", getsBefore, fake.gets)
	}
	if st, _ := s.Status(); len(st.Warnings) != 0 {
		t.Errorf("free-space refusal overwrote passing status: %q", st.Warnings)
	}

	// Maintenance admission: refused while a gate is open.
	gate, err := admission.Begin(time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.VerifyRemoteWith(context.Background(), up.ArchiveID, readCreds); !errors.Is(err, ErrMaintenanceRemote) {
		t.Fatalf("during maintenance gate: %v", err)
	}
	if err := admission.End(gate.ID); err != nil {
		t.Fatal(err)
	}

	// Maintenance admission: counted in admission.Busy() while running.
	inGet := make(chan struct{})
	releaseGet := make(chan struct{})
	fake.mu.Lock()
	fake.onGet = func() {
		close(inGet)
		<-releaseGet
	}
	fake.mu.Unlock()
	done := make(chan error, 1)
	go func() {
		_, err := s.VerifyRemoteWith(context.Background(), up.ArchiveID, readCreds)
		done <- err
	}()
	<-inGet
	if busy := admission.Busy(); busy != 1 {
		t.Errorf("admission.Busy() during remote verify = %d, want 1", busy)
	}
	close(releaseGet)
	if err := <-done; err != nil {
		t.Fatalf("admitted remote verify: %v", err)
	}
	if busy := admission.Busy(); busy != 0 {
		t.Errorf("admission.Busy() after remote verify = %d, want 0", busy)
	}
	fake.mu.Lock()
	fake.onGet = nil
	fake.mu.Unlock()

	// Default archive picks the newest delivered archive of the live
	// database's lifecycle, ignoring an earlier lifecycle's archive.
	f.add(time.Minute)
	earlierID := "00000000-0000-4000-8000-000000000099"
	if err := backup.SaveStatus(f.dir, backup.StatusRecord{
		ArchiveID: earlierID, InstallationID: "inst_other", CreatedAt: f.now.Add(time.Hour).UTC().Format("2006-01-02T15:04:05.000Z"),
		Release: "0.54.1", RequiredKeyVersions: []int{1},
		Verification: up.Verification, Delivery: &backup.Delivery{Destination: "offsite", UploadedAt: up.CreatedAt},
	}); err != nil {
		t.Fatal(err)
	}
	rres, err = s.VerifyRemoteWith(context.Background(), "", readCreds)
	if err != nil || rres.ArchiveID != up.ArchiveID {
		t.Fatalf("default archive picked wrong lifecycle: %+v %v", rres, err)
	}
}

// remoteVerificationOf is the archive id's recorded remote verification.
func remoteVerificationOf(t *testing.T, f *fixture, id string) *backup.Verification {
	t.Helper()
	st, err := backup.ReadStatus(f.dir, f.now)
	if err != nil {
		t.Fatal(err)
	}
	for _, a := range st.Archives {
		if a.ArchiveID == id && a.Delivery != nil {
			return a.Delivery.RemoteVerification
		}
	}
	t.Fatalf("no delivered record %s", id)
	return nil
}

// remoteFixture is a fixture with one archive delivered to "offsite" at a
// fake S3 that has an upload-only and a read-only key.
func remoteFixture(t *testing.T, mod func(*Options)) (*fixture, *Service, *authS3, Result, *backup.ReadKey) {
	t.Helper()
	f := newFixture(t)
	writeID := strings.Join([]string{"upload", "only", "key"}, "-")
	readID := strings.Join([]string{"read", "only", "key"}, "-")
	fake := &authS3{objects: map[string][]byte{}, writeKey: writeID, readKey: readID}
	srv := httptest.NewServer(fake)
	t.Cleanup(srv.Close)
	conf := filepath.Join(f.dir, "conf")
	if err := os.Mkdir(conf, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(conf, "destinations.json"), []byte(`{"offsite":{"endpoint":"`+srv.URL+`","region":"us-east-1","bucket":"b","writeCredentialsFile":"write.json"},"elsewhere":{"endpoint":"`+srv.URL+`","region":"us-east-1","bucket":"c","writeCredentialsFile":"write.json"}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(conf, "write.json"), []byte(`{"accessKeyId":"`+writeID+`","secretAccessKey":"s"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	f.cfg.BackupDestinationsFile = filepath.Join(conf, "destinations.json")
	s := f.service(mod)
	up, err := s.Run(context.Background())
	if err != nil || up.Delivery == nil {
		t.Fatalf("run: %+v %v", up, err)
	}
	f.add(time.Minute)
	return f, s, fake, up, &backup.ReadKey{AccessKeyID: []byte(readID), SecretAccessKey: []byte("r")}
}

// An archive delivered to another destination than the configured one is
// refused before anything is asked of a destination, and its record is
// left as it is; the default archive is the newest delivered to the
// configured destination.
func TestVerifyRemoteRefusesAnotherDestination(t *testing.T) {
	f, s, fake, up, readKey := remoteFixture(t, nil)
	// Record the archive as delivered elsewhere.
	rec := recordOf(t, f, up.ArchiveID)
	rec.Delivery.Destination = "elsewhere"
	if err := backup.SaveStatus(f.dir, rec); err != nil {
		t.Fatal(err)
	}
	before, _ := os.ReadFile(filepath.Join(f.dir, Dir, up.ArchiveID+".json"))
	gets := fake.gets
	var wrong *WrongDestinationError
	if _, err := s.VerifyRemoteWith(context.Background(), up.ArchiveID, readKey); !errors.As(err, &wrong) ||
		!strings.Contains(err.Error(), `"elsewhere"`) || !strings.Contains(err.Error(), `"offsite"`) {
		t.Fatalf("another destination: %v", err)
	}
	if err := s.CheckRemoteTarget(up.ArchiveID); !errors.As(err, &wrong) {
		t.Fatalf("CheckRemoteTarget: %v", err)
	}
	if ka := s.KeyAccessFor(context.Background(), up.ArchiveID); ka.Reads != nil || !strings.Contains(ka.Detail, "elsewhere") {
		t.Fatalf("KeyAccessFor probed another destination's archive: %+v", ka)
	}
	if fake.gets != gets {
		t.Errorf("the destination was asked: %d -> %d", gets, fake.gets)
	}
	if after, _ := os.ReadFile(filepath.Join(f.dir, Dir, up.ArchiveID+".json")); string(after) != string(before) {
		t.Errorf("the record changed:\n%s\n%s", before, after)
	}
	// With no archive delivered to the configured destination, the default
	// has none to check.
	if _, err := s.VerifyRemoteWith(context.Background(), "", readKey); !errors.Is(err, ErrNoDeliveredArchive) {
		t.Fatalf("default with none at the configured destination: %v", err)
	}
	// A pass recorded for the copy elsewhere does not clear the configured
	// destination's warning, nor does an earlier lifecycle's.
	rec.Delivery.RemoteVerification = &backup.Verification{Integrity: true, Compatibility: true, KeyMatch: true, TargetRelease: "x", CheckedAt: iso(f.now)}
	if err := backup.SaveStatus(f.dir, rec); err != nil {
		t.Fatal(err)
	}
	f.add(time.Minute)
	if _, err := s.Run(context.Background()); err != nil {
		t.Fatal(err)
	}
	if st, err := s.Status(); err != nil || !slices.Contains(st.Warnings, backup.NoRemoteCheckYet) {
		t.Fatalf("a check elsewhere hid the warning: %q %v", st.Warnings, err)
	}
}

// recordOf is the archive id's status record.
func recordOf(t *testing.T, f *fixture, id string) backup.StatusRecord {
	t.Helper()
	st, err := backup.ReadStatus(f.dir, f.now)
	if err != nil {
		t.Fatal(err)
	}
	for _, a := range st.Archives {
		if a.ArchiveID == id {
			return a
		}
	}
	t.Fatalf("no record %s", id)
	return backup.StatusRecord{}
}

// sealCopy replaces the delivered archive id's copy in the bucket with one
// sealed from its local archive, as release would have made it: the
// database at schema (compatible from compatibleFrom), the manifest naming
// release and that schema, then edit (when not nil) applied to the
// manifest. The status record is left as it is.
func sealCopy(t *testing.T, f *fixture, s *Service, fake *authS3, id string, schema, compatibleFrom int64, release string, edit func(*backup.Manifest)) {
	t.Helper()
	ctx := context.Background()
	o, err := backup.Open(filepath.Join(f.dir, Dir, id+".vltbak"), f.bekOf(t), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer o.Close()
	snapshot, configuration := o.Path(backup.ComponentDatabase), o.Path(backup.ComponentConfiguration)
	conn, err := sql.Open("sqlite", fileURI(snapshot))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := conn.Exec("UPDATE schema_version SET version = ?, compatible_from = ?", schema, compatibleFrom); err != nil {
		t.Fatal(err)
	}
	conn.Close()
	meta, err := readMetadata(ctx, snapshot)
	if err != nil || int64(meta.schemaVersion) != schema {
		t.Fatalf("the snapshot at schema %d: %+v %v", schema, meta, err)
	}
	raw, err := s.manifest(ctx, id, o.Manifest.CreatedAt, meta, snapshot, configuration)
	if err != nil {
		t.Fatal(err)
	}
	var m backup.Manifest
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatal(err)
	}
	if m.Release, err = json.Marshal(backup.GoRelease{Version: release, APIMajor: APIMajor, DatabaseSchema: int(schema)}); err != nil {
		t.Fatal(err)
	}
	if edit != nil {
		edit(&m)
	}
	if raw, err = json.Marshal(m); err != nil {
		t.Fatal(err)
	}
	sealed := filepath.Join(t.TempDir(), "copy.vltbak")
	if err := backup.Seal(sealed, raw, []string{snapshot, configuration}, f.bekOf(t), backup.SealOptions{}); err != nil {
		t.Fatal(err)
	}
	if raw, err = os.ReadFile(sealed); err != nil {
		t.Fatal(err)
	}
	fake.mu.Lock()
	fake.objects["/b/varlatch/"+id+".vltbak"] = raw
	fake.mu.Unlock()
}

// editRecord changes the archive id's status record in place, as another
// release would have written it (SaveStatus keeps no record's release).
func editRecord(t *testing.T, f *fixture, id string, edit func(*backup.StatusRecord)) {
	t.Helper()
	rec := recordOf(t, f, id)
	edit(&rec)
	raw, err := json.Marshal(rec)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(f.dir, Dir, id+".json"), raw, 0o600); err != nil {
		t.Fatal(err)
	}
}

// olderRelease made the archives olderSchemaCopy makes, at olderSchema.
const olderRelease = "0.55.0"

var olderSchema = int64(db.SchemaVersion - 2)

// olderSchemaCopy makes the delivered archive id one olderRelease made at
// olderSchema, on both sides: its copy in the bucket is sealed with that
// schema and a manifest naming that release, and its status record names
// that release.
func olderSchemaCopy(t *testing.T, f *fixture, s *Service, fake *authS3, id string) {
	t.Helper()
	sealCopy(t, f, s, fake, id, olderSchema, 1, olderRelease, nil)
	editRecord(t, f, id, func(r *backup.StatusRecord) { r.Release = olderRelease })
	if recordOf(t, f, id).Release != olderRelease {
		t.Fatal("the record's release was not changed")
	}
}

// downloadsOf is the objects the fake was asked for with GET since mark
// (a len of an earlier downloadsOf(fake, 0)).
func downloadsOf(fake *authS3, mark int) []string {
	fake.mu.Lock()
	defer fake.mu.Unlock()
	return slices.Clone(fake.got[mark:])
}

// records is every archive's status record file, by archive id.
func records(t *testing.T, f *fixture) map[string]string {
	t.Helper()
	out := map[string]string{}
	paths, err := filepath.Glob(filepath.Join(f.dir, Dir, "*.json"))
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range paths {
		raw, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		out[filepath.Base(p)] = string(raw)
	}
	return out
}

// noScratchLeft fails when a remote check left its scratch directory.
func noScratchLeft(t *testing.T, f *fixture) {
	t.Helper()
	if left, _ := filepath.Glob(filepath.Join(f.dir, Dir, ".remote-*")); len(left) > 0 {
		t.Errorf("scratch left: %v", left)
	}
}

// The default check goes past a newer archive whose copy holds an older
// database schema (downloaded, whole, of the right keys: nothing recorded
// for it) to the next delivered archive, and checks that one.
func TestVerifyRemoteDefaultSkipsAnArchiveOfAnOlderSchema(t *testing.T) {
	f, s, fake, up, readKey := remoteFixture(t, nil)
	newer, err := s.Run(context.Background())
	if err != nil || newer.Delivery == nil {
		t.Fatalf("run: %+v %v", newer, err)
	}
	f.add(time.Minute)
	olderSchemaCopy(t, f, s, fake, newer.ArchiveID)
	path := filepath.Join(f.dir, Dir, newer.ArchiveID+".json")
	before, _ := os.ReadFile(path)
	mark := len(downloadsOf(fake, 0))
	res, err := s.VerifyRemoteWith(context.Background(), "", readKey)
	if err != nil || res.ArchiveID != up.ArchiveID || !res.Passed() || !res.Recorded {
		t.Fatalf("the default: %+v %v (want %s, not %s)", res, err, up.ArchiveID, newer.ArchiveID)
	}
	want := []OlderArchive{{ArchiveID: newer.ArchiveID, Release: olderRelease, Schema: olderSchema}}
	if !slices.Equal(res.Skipped, want) {
		t.Errorf("skipped: %+v, want %+v", res.Skipped, want)
	}
	if got := downloadsOf(fake, mark); len(got) != 2 || !strings.Contains(got[0], newer.ArchiveID) || !strings.Contains(got[1], up.ArchiveID) {
		t.Errorf("downloads: %v", got)
	}
	if after, _ := os.ReadFile(path); string(after) != string(before) {
		t.Errorf("the skipped archive's record changed:\n%s\n%s", before, after)
	}
	noScratchLeft(t, f)
}

// With only copies of an older database schema delivered (the archives
// made before a schema upgrade), the default check downloads them, records
// nothing, and says no archive this release can check yet; so does a
// check of one named. A damaged copy of one is still a recorded failure,
// and once a backup is made, the default checks it.
func TestVerifyRemoteOnlyArchivesOfAnOlderSchema(t *testing.T) {
	f, s, fake, up, readKey := remoteFixture(t, nil)
	second, err := s.Run(context.Background())
	if err != nil || second.Delivery == nil {
		t.Fatalf("run: %+v %v", second, err)
	}
	f.add(time.Minute)
	olderSchemaCopy(t, f, s, fake, up.ArchiveID)
	olderSchemaCopy(t, f, s, fake, second.ArchiveID)
	before := records(t, f)

	mark := len(downloadsOf(fake, 0))
	var older *OlderSchemaError
	res, err := s.VerifyRemoteWith(context.Background(), "", readKey)
	if !errors.As(err, &older) || !older.Default || older.More || len(older.Archives) != 2 || res.ArchiveID != "" || res.Recorded {
		t.Fatalf("the default with only older copies: %+v %v", res, err)
	}
	for _, want := range []string{"No delivered archive this release can check yet", second.ArchiveID, up.ArchiveID,
		fmt.Sprintf("made by %s, database schema %d", olderRelease, olderSchema), fmt.Sprintf("restores database schema %d", db.SchemaVersion),
		"Run the check after the next backup", "nothing was recorded"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("the default's refusal %q lacks %q", err, want)
		}
	}
	if got := downloadsOf(fake, mark); len(got) != 2 {
		t.Errorf("downloads: %v", got)
	}

	res, err = s.VerifyRemoteWith(context.Background(), up.ArchiveID, readKey)
	if !errors.As(err, &older) || older.Default || res.Recorded {
		t.Fatalf("the older archive named: %+v %v", res, err)
	}
	for _, want := range []string{up.ArchiveID, fmt.Sprintf("holds database schema %d, made by %s", olderSchema, olderRelease), "this release cannot check it", "nothing was recorded"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("the named archive's refusal %q lacks %q", err, want)
		}
	}
	if after := records(t, f); !maps.Equal(after, before) {
		t.Errorf("records changed:\n%v\n%v", before, after)
	}
	if st, err := s.Status(); err != nil || !slices.Contains(st.Warnings, backup.NoRemoteCheckYet) || slices.ContainsFunc(st.Warnings, func(w string) bool { return strings.Contains(w, "failed") }) {
		t.Errorf("the status after the refusals: %q %v", st.Warnings, err)
	}
	noScratchLeft(t, f)

	// A damaged copy says something of the copy: recorded.
	fake.mu.Lock()
	b := fake.objects["/b/varlatch/"+up.ArchiveID+".vltbak"]
	b[len(b)/2] ^= 0xff
	fake.mu.Unlock()
	res, err = s.VerifyRemoteWith(context.Background(), up.ArchiveID, readKey)
	if err != nil || res.Verification.Integrity || !res.Recorded {
		t.Fatalf("a damaged copy: %+v %v", res, err)
	}
	if st, _ := s.Status(); !slices.Contains(st.Warnings, "Remote copy of "+up.ArchiveID+" failed its remote check") {
		t.Errorf("the status after a damaged copy: %q", st.Warnings)
	}

	// The next backup is this release's: the default checks it, and its
	// pass is the newest remote check.
	f.add(time.Minute)
	next, err := s.Run(context.Background())
	if err != nil || next.Delivery == nil {
		t.Fatalf("run: %+v %v", next, err)
	}
	f.add(time.Minute)
	res, err = s.VerifyRemoteWith(context.Background(), "", readKey)
	if err != nil || res.ArchiveID != next.ArchiveID || !res.Passed() || !res.Recorded || len(res.Skipped) != 0 {
		t.Fatalf("the default after the next backup: %+v %v", res, err)
	}
	if st, _ := s.Status(); slices.ContainsFunc(st.Warnings, func(w string) bool { return strings.Contains(w, "failed") }) {
		t.Errorf("the status after a newer pass: %q", st.Warnings)
	}
}

// One remote check downloads at most MaxRemoteDownloads copies of an older
// schema, the newest, then gives up: nothing recorded, no scratch left.
func TestVerifyRemoteDownloadsAtMostThreeOlderCopies(t *testing.T) {
	f, s, fake, up, readKey := remoteFixture(t, func(o *Options) { o.Config.BackupKeep = 10 })
	archives := []string{up.ArchiveID}
	for range 3 {
		r, err := s.Run(context.Background())
		if err != nil || r.Delivery == nil {
			t.Fatalf("run: %+v %v", r, err)
		}
		f.add(time.Minute)
		archives = append(archives, r.ArchiveID)
	}
	for _, id := range archives {
		olderSchemaCopy(t, f, s, fake, id)
	}
	before := records(t, f)
	mark := len(downloadsOf(fake, 0))
	var older *OlderSchemaError
	res, err := s.VerifyRemoteWith(context.Background(), "", readKey)
	if !errors.As(err, &older) || !older.Default || !older.More || len(older.Archives) != MaxRemoteDownloads || res.Recorded {
		t.Fatalf("four older copies: %+v %v", res, err)
	}
	got := downloadsOf(fake, mark)
	if len(got) != MaxRemoteDownloads {
		t.Fatalf("downloads: %v", got)
	}
	for i, id := range []string{archives[3], archives[2], archives[1]} {
		if !strings.Contains(got[i], id) || older.Archives[i].ArchiveID != id {
			t.Errorf("download %d: %s / %+v, want %s", i, got[i], older.Archives[i], id)
		}
	}
	if !strings.Contains(err.Error(), "Only the newest 3 were downloaded") || strings.Contains(err.Error(), up.ArchiveID) {
		t.Errorf("the refusal: %q", err)
	}
	if after := records(t, f); !maps.Equal(after, before) {
		t.Errorf("records changed:\n%v\n%v", before, after)
	}
	noScratchLeft(t, f)
}

// A copy whose manifest says otherwise than the archive's status record is
// another archive under its name: recorded as a failed check, never
// exempted for an older schema, and never passed.
func TestVerifyRemoteSameIDSubstitutionIsRecorded(t *testing.T) {
	for _, c := range []struct {
		name   string
		schema int64
		edit   func(*backup.Manifest)
		record func(*backup.StatusRecord)
	}{
		{"another creation time, older schema", olderSchema, func(m *backup.Manifest) {
			created, _ := time.Parse(time.RFC3339Nano, m.CreatedAt)
			m.CreatedAt = iso(created.Add(-time.Hour))
		}, nil},
		{"another creation time, this schema", db.SchemaVersion, func(m *backup.Manifest) {
			created, _ := time.Parse(time.RFC3339Nano, m.CreatedAt)
			m.CreatedAt = iso(created.Add(-time.Hour))
		}, nil},
		{"another release", olderSchema, nil, func(r *backup.StatusRecord) { r.Release = "0.54.1" }},
		{"another installation", olderSchema, nil, func(r *backup.StatusRecord) { r.InstallationID = ids.New(ids.Installation) }},
		{"other key versions", olderSchema, nil, func(r *backup.StatusRecord) { r.RequiredKeyVersions = append(r.RequiredKeyVersions, 9) }},
	} {
		t.Run(c.name, func(t *testing.T) {
			f, s, fake, up, readKey := remoteFixture(t, nil)
			release := olderRelease
			if c.schema == db.SchemaVersion {
				release = buildinfo.Version
			}
			sealCopy(t, f, s, fake, up.ArchiveID, c.schema, 1, release, c.edit)
			editRecord(t, f, up.ArchiveID, func(r *backup.StatusRecord) {
				r.Release = release
				if c.record != nil {
					c.record(r)
				}
			})
			res, err := s.VerifyRemoteWith(context.Background(), up.ArchiveID, readKey)
			if err != nil || !res.Recorded || res.Passed() || res.Verification.Integrity {
				t.Fatalf("%+v %v", res, err)
			}
			// Recorded in the archive's own record (one of another
			// installation is outside the live lifecycle's status).
			if v := recordOf(t, f, up.ArchiveID).Delivery.RemoteVerification; v == nil || v.Integrity || v.CheckedAt == "" {
				t.Errorf("the record: %+v", v)
			}
			if c.record == nil {
				if st, _ := s.Status(); !slices.Contains(st.Warnings, "Remote copy of "+up.ArchiveID+" failed its remote check") {
					t.Errorf("the status: %q", st.Warnings)
				}
			}
		})
	}
}

// A copy of a newer database schema this release does not open (outside
// its rollback-compatible range) is a failed compatibility check, recorded
// as before: no older release's archive explains it.
func TestVerifyRemoteNewerSchemaIsRecordedAsFailed(t *testing.T) {
	f, s, fake, up, readKey := remoteFixture(t, nil)
	newer := int64(db.SchemaVersion + 1)
	sealCopy(t, f, s, fake, up.ArchiveID, newer, newer, "0.99.0", nil)
	editRecord(t, f, up.ArchiveID, func(r *backup.StatusRecord) { r.Release = "0.99.0" })
	res, err := s.VerifyRemoteWith(context.Background(), up.ArchiveID, readKey)
	v := res.Verification
	if err != nil || !res.Recorded || !v.Integrity || !v.KeyMatch || v.Compatibility {
		t.Fatalf("a newer schema: %+v %v", res, err)
	}
	if st, _ := s.Status(); !slices.Contains(st.Warnings, "Remote copy of "+up.ArchiveID+" failed its remote check") {
		t.Errorf("the status: %q", st.Warnings)
	}
	// So does the default.
	res, err = s.VerifyRemoteWith(context.Background(), "", readKey)
	if err != nil || res.ArchiveID != up.ArchiveID || !res.Recorded || res.Verification.Compatibility {
		t.Fatalf("a newer schema, by default: %+v %v", res, err)
	}
}

// A copy larger than the data directory can unpack is refused before its
// components are written, even when its record (an old one, without
// capture statistics, its local archive gone) let today's small database
// stand for it; and the budget stops an unpacking that would grow past
// what was free when the check began, and a decryption that does. None is
// recorded, and the scratch is gone.
func TestVerifyRemoteSpaceBeforeAndDuringExtraction(t *testing.T) {
	var calls int
	free := func(int) int64 { return 1 << 40 }
	f, s, fake, up, readKey := remoteFixture(t, func(o *Options) {
		o.FreeSpace = func(string) (int64, error) { calls++; return free(calls), nil }
	})
	bek, err := backup.KeyBEK(f.bek)
	if err != nil {
		t.Fatal(err)
	}
	local := filepath.Join(f.dir, Dir, up.ArchiveID+".vltbak")
	// The copy at the destination: the same archive, its database 24 MiB
	// larger (zeros: the download stays small).
	opened, err := backup.Open(local, bek, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	big := filepath.Join(t.TempDir(), backup.ComponentDatabase)
	db, _ := os.ReadFile(opened.Path(backup.ComponentDatabase))
	if err := os.WriteFile(big, append(db, make([]byte, 24<<20)...), 0o600); err != nil {
		t.Fatal(err)
	}
	m := opened.Manifest
	m.Components = slices.Clone(m.Components)
	for i, c := range m.Components {
		if c.Name == backup.ComponentDatabase {
			if m.Components[i], err = backup.Describe(c.Name, big); err != nil {
				t.Fatal(err)
			}
		}
	}
	manifest, _ := json.Marshal(m)
	sealed := filepath.Join(t.TempDir(), "big.vltbak")
	if err := backup.Seal(sealed, manifest, []string{big, opened.Path(backup.ComponentConfiguration)}, bek, backup.SealOptions{}); err != nil {
		t.Fatal(err)
	}
	_ = opened.Close()
	raw, _ := os.ReadFile(sealed)
	fake.mu.Lock()
	fake.objects["/b/varlatch/"+up.ArchiveID+".vltbak"] = raw
	fake.mu.Unlock()
	// An old record: no capture statistics, the local archive gone.
	rec := recordOf(t, f, up.ArchiveID)
	rec.Capture = nil
	recRaw, _ := json.Marshal(rec)
	if err := os.WriteFile(filepath.Join(f.dir, Dir, up.ArchiveID+".json"), recRaw, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(local); err != nil {
		t.Fatal(err)
	}
	var dbBytes int64
	for _, suffix := range []string{"", "-wal"} {
		if st, err := os.Stat(f.cfg.DatabasePath() + suffix); err == nil {
			dbBytes += st.Size()
		}
	}
	if 3*dbBytes+(2<<20) >= 24<<20 {
		t.Fatalf("the test database (%d bytes) is too large for this test", dbBytes)
	}
	// Room for what today's database says, not for the copy's components.
	enough := RequiredRemoteSpace(dbBytes, dbBytes) + (2 << 20)
	scratch := filepath.Join(f.dir, Dir, ".remote-"+up.ArchiveID)
	check := func(what, stage string) {
		t.Helper()
		res, err := s.VerifyRemoteWith(context.Background(), up.ArchiveID, readKey)
		var space *RemoteSpaceError
		if !errors.As(err, &space) || space.Stage != stage || res.Recorded {
			t.Fatalf("%s: %+v %v", what, res, err)
		}
		if remoteVerificationOf(t, f, up.ArchiveID) != nil {
			t.Errorf("%s: recorded", what)
		}
		if _, err := os.Stat(scratch); !errors.Is(err, fs.ErrNotExist) {
			t.Errorf("%s: the scratch stayed: %v", what, err)
		}
	}
	// Free space stays what it was: refused once the manifest says how
	// much the components take, before any is written.
	calls = 0
	free = func(int) int64 { return enough }
	check("before extraction", "extract")
	// More free space shows up after the start: the budget, what was free
	// at the start, still stops it.
	calls = 0
	free = func(call int) int64 {
		if call == 1 {
			return enough
		}
		return 1 << 40
	}
	check("the budget", "budget")
	// The budget also stops the decryption itself.
	work := t.TempDir()
	keyed := &remoteBudget{s: s, dir: work, limit: 64 << 10}
	_, _, err = s.verifyIn(context.Background(), up.ArchiveID, sealed, bek, work, &backup.KeyCache{}, true, keyed, nil)
	var over *RemoteSpaceError
	if !errors.As(err, &over) || over.Stage != "budget" {
		t.Fatalf("decryption past the budget: %v", err)
	}
	if left, _ := os.ReadDir(work); len(left) != 0 {
		t.Errorf("the decryption left %d entries", len(left))
	}
	// With room for it, the same copy is checked (and recorded: it fails,
	// its database being another one's than its manifest's canaries say,
	// or passes; either is evidence about the copy).
	free = func(int) int64 { return 1 << 40 }
	if res, err := s.VerifyRemoteWith(context.Background(), up.ArchiveID, readKey); !res.Recorded {
		t.Fatalf("with room: %+v %v", res, err)
	}
}

// A verification stopped mid-download (its client gone), or past its own
// deadline, records nothing and releases the backup lock and its admission
// slot: the next backup runs, and a barrier's drain sees nothing busy.
func TestVerifyRemoteStoppedReleasesLockAndAdmission(t *testing.T) {
	var admission *maintenance.Admission
	f, s, fake, up, readKey := remoteFixture(t, func(o *Options) {
		admission = maintenance.Open(o.Config.DataDir, nil)
		o.Admission = admission
	})
	stall := func() (chan struct{}, chan struct{}) {
		inGet, release := make(chan struct{}), make(chan struct{})
		var once sync.Once
		fake.mu.Lock()
		fake.onGet = func() {
			once.Do(func() { close(inGet) })
			<-release
		}
		fake.mu.Unlock()
		return inGet, release
	}
	for _, c := range []struct {
		name string
		stop func(cancel context.CancelFunc)
		want error
	}{
		{"cancelled", func(cancel context.CancelFunc) { cancel() }, context.Canceled},
		{"deadline", func(context.CancelFunc) {}, context.DeadlineExceeded},
	} {
		t.Run(c.name, func(t *testing.T) {
			if c.want == context.DeadlineExceeded {
				saved := RemoteVerifyTimeout
				RemoteVerifyTimeout = 300 * time.Millisecond
				t.Cleanup(func() { RemoteVerifyTimeout = saved })
			}
			inGet, release := stall()
			defer close(release)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			done := make(chan error, 1)
			go func() {
				res, err := s.VerifyRemoteWith(ctx, up.ArchiveID, readKey)
				if res.Recorded {
					err = errors.New("recorded")
				}
				done <- err
			}()
			<-inGet
			if busy := admission.Busy(); busy != 1 {
				t.Errorf("busy during the check: %d", busy)
			}
			c.stop(cancel)
			select {
			case err := <-done:
				if !errors.Is(err, c.want) {
					t.Fatalf("stopped check: %v", err)
				}
			case <-time.After(20 * time.Second):
				t.Fatal("the check did not stop")
			}
			if busy := admission.Busy(); busy != 0 {
				t.Errorf("busy after the check: %d", busy)
			}
			if remoteVerificationOf(t, f, up.ArchiveID) != nil {
				t.Error("a stopped check was recorded")
			}
			fake.mu.Lock()
			fake.onGet = nil
			fake.mu.Unlock()
			f.add(time.Minute)
			if _, err := s.Run(context.Background()); err != nil {
				t.Fatalf("the backup after a stopped check: %v", err)
			}
		})
	}
}

// A full disk while a restore's writes are made in the unpacked copy
// (SQLITE_FULL, ENOSPC) or an unreadable free space is this host's failure,
// never the copy's; a refusal of the copy stays the copy's. (The budget's
// own stops, driven from inside the writes, are in stages_test.go, a
// verifystages build.)
func TestVerifyRemoteLocalFailuresAreClassified(t *testing.T) {
	f, s, _, _, _ := remoteFixture(t, nil)
	full := sqliteFullError(t)
	if !diskFull(full) {
		t.Fatalf("SQLITE_FULL is not a full disk: %v", full)
	}
	b := &remoteBudget{s: s, dir: t.TempDir(), limit: 1 << 30}
	var local *LocalError
	if err := b.reconcile(context.Background(), b.dir, func(context.Context, int64) error { return full }); !errors.As(err, &local) || !localFailure(err) {
		t.Fatalf("SQLITE_FULL in the writes: %v", err)
	}
	if err := b.reconcile(context.Background(), b.dir, func(context.Context, int64) error { return &fs.PathError{Op: "write", Path: "x", Err: syscall.ENOSPC} }); !localFailure(err) {
		t.Fatalf("ENOSPC in the writes: %v", err)
	}
	if err := b.reconcile(context.Background(), b.dir, func(context.Context, int64) error { return errors.New("no installation") }); err == nil || localFailure(err) {
		t.Fatalf("a refusal of the copy is the copy's: %v", err)
	}
	// The writes may grow the file by what the budget has left, no more.
	var growth int64
	_ = b.reconcile(context.Background(), b.dir, func(_ context.Context, g int64) error { growth = g; return nil })
	if growth != b.limit {
		t.Errorf("growth %d, want the budget's %d with nothing written yet", growth, b.limit)
	}
	// An unreadable free space before unpacking is this host's too.
	b.s = f.service(func(o *Options) { o.FreeSpace = func(string) (int64, error) { return 0, errors.New("statfs failed") } })
	if err := b.beforeExtract(func() int64 { return 0 })(1); !localFailure(err) {
		t.Fatalf("an unreadable free space: %v", err)
	}
}

// sqliteFullError is the error SQLite gives a write past PRAGMA
// max_page_count: SQLITE_FULL.
func sqliteFullError(t *testing.T) error {
	t.Helper()
	conn, err := sql.Open("sqlite", fileURI(filepath.Join(t.TempDir(), "full.db")))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.SetMaxOpenConns(1)
	for _, stmt := range []string{"CREATE TABLE t (b BLOB)", "PRAGMA max_page_count = 4"} {
		if _, err := conn.Exec(stmt); err != nil {
			t.Fatal(err)
		}
	}
	_, err = conn.Exec("INSERT INTO t VALUES (zeroblob(1048576))")
	if err == nil {
		t.Fatal("no SQLITE_FULL")
	}
	return err
}

// rollbackRecord is a status record as 0.54.1 and 0.55.0 decode it: every member
// it knows, and no other (it refuses unknown members). Kept as it was:
// a record this release writes must still decode with it.
type rollbackRecord struct {
	ArchiveID           string `json:"archiveId"`
	InstallationID      string `json:"installationId"`
	CreatedAt           string `json:"createdAt"`
	Release             string `json:"release"`
	RequiredKeyVersions []int  `json:"requiredKeyVersions"`
	Verification        *struct {
		Integrity     bool   `json:"integrity"`
		Compatibility bool   `json:"compatibility"`
		KeyMatch      bool   `json:"keyMatch"`
		TargetRelease string `json:"targetRelease"`
		CheckedAt     string `json:"checkedAt"`
	} `json:"verification,omitempty"`
	Delivery *struct {
		Destination        string `json:"destination"`
		UploadedAt         string `json:"uploadedAt"`
		RemoteVerification *struct {
			Integrity     bool   `json:"integrity"`
			Compatibility bool   `json:"compatibility"`
			KeyMatch      bool   `json:"keyMatch"`
			TargetRelease string `json:"targetRelease"`
			CheckedAt     string `json:"checkedAt"`
		} `json:"remoteVerification,omitempty"`
	} `json:"delivery,omitempty"`
	Capture *struct {
		Mode           string `json:"mode"`
		SnapshotHeldMs int64  `json:"snapshotHeldMs"`
		DumpMs         int64  `json:"dumpMs"`
		DumpBytes      int64  `json:"dumpBytes"`
	} `json:"capture,omitempty"`
	RetainUntil string `json:"retainUntil,omitempty"`
}

// Every record a remote check writes (a pass, a failed check, a copy not
// there) has the members 0.54.1, 0.55.0 and 0.56.0 know and no other, so a
// rollback to any of them reads this release's records; a check refused
// for an older schema leaves the record as it was.
func TestRemoteCheckRecordsStayReadableByTheRollbackRelease(t *testing.T) {
	f, s, fake, up, readKey := remoteFixture(t, nil)
	path := filepath.Join(f.dir, Dir, up.ArchiveID+".json")
	strict := func(what string) {
		t.Helper()
		raw, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		d := json.NewDecoder(bytes.NewReader(raw))
		d.DisallowUnknownFields()
		var r rollbackRecord
		if err := d.Decode(&r); err != nil || d.More() || r.Delivery == nil || r.Delivery.RemoteVerification == nil {
			t.Fatalf("%s: the previous release would not read %s: %v", what, raw, err)
		}
	}
	if res, err := s.VerifyRemoteWith(context.Background(), up.ArchiveID, readKey); err != nil || !res.Recorded {
		t.Fatalf("pass: %+v %v", res, err)
	}
	strict("a pass")
	f.add(time.Minute)
	fake.mu.Lock()
	for k := range fake.objects {
		delete(fake.objects, k)
	}
	fake.mu.Unlock()
	if res, err := s.VerifyRemoteWith(context.Background(), up.ArchiveID, readKey); err == nil || !res.Recorded {
		t.Fatalf("missing: %+v %v", res, err)
	}
	strict("a copy not there")
	// A copy of an older schema leaves the record as it was.
	f.add(time.Minute)
	olderSchemaCopy(t, f, s, fake, up.ArchiveID)
	before, _ := os.ReadFile(path)
	var older *OlderSchemaError
	if res, err := s.VerifyRemoteWith(context.Background(), up.ArchiveID, readKey); !errors.As(err, &older) || res.Recorded {
		t.Fatalf("older schema: %+v %v", res, err)
	}
	if after, _ := os.ReadFile(path); string(after) != string(before) {
		t.Fatalf("older schema: the record changed:\n%s\n%s", before, after)
	}
	strict("an older schema skipped")
}

// While a restore's hold stands, a backup is made and nothing is removed
// from this host; once resumed, backup_keep holds again.
func TestHeldKeepsEveryArchive(t *testing.T) {
	f := newFixture(t)
	if err := backup.WriteHold(f.dir, backup.Hold{ArchiveID: "archive-1", RestoredAt: "t"}); err != nil {
		t.Fatal(err)
	}
	admission := maintenance.Open(f.dir, nil)
	svc := f.service(func(o *Options) { o.Admission = admission })
	run := func() []string {
		t.Helper()
		f.now = f.now.Add(time.Hour)
		res, err := svc.Run(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		return res.Removed
	}
	for range 4 { // backup_keep is 2
		if removed := run(); removed == nil || len(removed) != 0 {
			t.Fatalf("removed %v while held", removed)
		}
	}
	if _, err := admission.Resume(func(*backup.Hold) error { return nil }); err != nil {
		t.Fatal(err)
	}
	if removed := run(); len(removed) != 3 {
		t.Errorf("removed %v once resumed, want 3", removed)
	}
}

// TestVerifyRemoteExactByteEqual proves ADR-0076 Decision 6 step 8's byte-equal
// read-back: VerifyRemoteExact passes when the downloaded object's SHA-256
// equals the local copy's SHA-256 and fails when the remote object's bytes
// differ (even if another valid archive or mutated bytes are served).
func TestVerifyRemoteExactByteEqual(t *testing.T) {
	f, s, fake, up, readKey := remoteFixture(t, nil)
	if len(up.SHA256) != 64 {
		t.Fatalf("expected 64-char hex SHA256 from Run, got %q", up.SHA256)
	}

	// Exact match passes and returns the matching SHA256.
	res, err := s.VerifyRemoteExact(context.Background(), up.ArchiveID, readKey, up.SHA256)
	if err != nil || !res.Passed() {
		t.Fatalf("VerifyRemoteExact matching copy: res=%+v err=%v", res, err)
	}
	if res.SHA256 != up.SHA256 {
		t.Fatalf("VerifyRemoteExact SHA256 = %q, want %q", res.SHA256, up.SHA256)
	}

	// Mutate the remote object by 1 byte -> byte-equal check MUST fail.
	fake.mu.Lock()
	for k, v := range fake.objects {
		mut := append([]byte(nil), v...)
		mut[len(mut)-1] ^= 0xff
		fake.objects[k] = mut
	}
	fake.mu.Unlock()

	f.add(time.Minute)
	failRes, failErr := s.VerifyRemoteExact(context.Background(), up.ArchiveID, readKey, up.SHA256)
	if failErr == nil || !strings.Contains(failErr.Error(), "does not match the local copy") {
		t.Fatalf("VerifyRemoteExact mutated copy = (%+v, %v), want SHA-256 mismatch error", failRes, failErr)
	}
	if failRes.Passed() || failRes.SHA256 == up.SHA256 {
		t.Fatalf("expected failed verification with different SHA256, got %+v", failRes)
	}
}
