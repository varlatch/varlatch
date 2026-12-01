// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build linux

package daemon

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/varlatch/varlatch/go/lib/envelope"
	"github.com/varlatch/varlatch/go/lib/keyenv"
	"github.com/varlatch/varlatch/go/lib/storage"
	"github.com/varlatch/varlatch/go/server/backups"
	"github.com/varlatch/varlatch/go/server/config"
	"github.com/varlatch/varlatch/go/server/custody"
	"github.com/varlatch/varlatch/go/server/db"
	"github.com/varlatch/varlatch/go/server/db/query"
	"github.com/varlatch/varlatch/go/server/doctor"
	"github.com/varlatch/varlatch/go/server/kek"
	"github.com/varlatch/varlatch/go/server/maintenance"
	"github.com/varlatch/varlatch/go/server/write"
)

// TestSchema9To10UpgradeAndRelabelWindow tests ADR-0066 1e:
//   - upgrade from schema 9 (schemastart's previousSchemaAt helper): refused
//     at image start since schema 11, and run by `admin schema upgrade`;
//   - rotate v1 -> v2 through the real `admin kek rotate begin|run|finish` CLI;
//   - simulate a pre-0.53.0 release creating an Organization wrapped under k2
//     with column default root_kek_version = 1 (running the actual 0.52.0 binary
//     and image rollback is a 0.53.0 release rehearsal step, not simulated here);
//   - verify backups refuse with ErrRewraps;
//   - verify starting a rotation-aware release relabels org_0520 from 1 -> 2,
//     records installation.kek_version_relabelled, and backups succeed again.
func TestSchema9To10UpgradeAndRelabelWindow(t *testing.T) {
	ctx := context.Background()
	bekFile := filepath.Join(t.TempDir(), "backup-key")
	if err := os.WriteFile(bekFile, []byte(hex.EncodeToString(envelope.GenerateKey())+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	in := newInstall(t, "backup_key_file = "+bekFile+"\n")
	r := start(t, in)
	r.stop(t)

	// Schema 9, as 0.52.0 left it. Step 10 (root_kek_versions) is
	// rollback-safe on its own, and 0.53.0's image ran it at start. From
	// schema 11 (the viewer role) on, an upgrade from 9 is not
	// rollback-safe as a whole: the image refuses it at start, changing
	// nothing, and `admin schema upgrade` runs it, as for any such release.
	for _, st := range db.Steps() {
		if st.To == 10 && st.CompatibleFrom > 9 {
			t.Fatalf("step 10 declares compatibleFrom %d: it was released rollback-safe from schema 9", st.CompatibleFrom)
		}
	}
	previousSchemaAt(t, in, 9)
	t.Setenv(keyenv.ImageMarker, "1")
	if code, logged := serveRefused(t, in); code != ExitFailure || !strings.Contains(logged, "is not rollback-safe") {
		t.Fatalf("the image upgraded schema 9 at start: %d %q", code, logged)
	}
	if got := readRecorded(t, in); got.version != 9 {
		t.Fatalf("the refused start changed the schema: %+v", got)
	}
	if code, out, errOut := runAdmin(t, "schema", "upgrade", "--config", in.conf); code != ExitOK {
		t.Fatalf("admin schema upgrade from schema 9: %d %q %q", code, out, errOut)
	}
	r = start(t, in)
	if got := readRecorded(t, in); got.version != db.SchemaVersion {
		t.Fatalf("not upgraded from schema 9: %+v", got)
	}
	assertReadyz(t, r.addr)
	r.stop(t)

	// Switch to fake systemd host for the real begin/run/finish CLI sequence.
	t.Setenv(keyenv.ImageMarker, "")
	sysDir := t.TempDir()
	unitPath := filepath.Join(sysDir, "varlatchd.service")
	dropInPath := filepath.Join(sysDir, "varlatchd.service.d", "rotation.conf")
	if err := os.WriteFile(unitPath, []byte("[Unit]\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	var activeDaemon *running
	origHost := kekRotateHost
	t.Cleanup(func() {
		kekRotateHost = origHost
		if activeDaemon != nil {
			activeDaemon.stop(t)
		}
	})
	kekRotateHost = func() *rotationHost {
		return &rotationHost{
			unitPath:   unitPath,
			dropInPath: dropInPath,
			unitName:   "varlatchd",
			systemctl: func(args ...string) ([]byte, error) {
				if len(args) >= 1 && args[0] == "is-active" {
					if activeDaemon != nil {
						return nil, nil
					}
					return nil, os.ErrNotExist
				}
				if len(args) >= 1 && args[0] == "restart" {
					if activeDaemon != nil {
						activeDaemon.stop(t)
						activeDaemon = nil
					}
					activeDaemon = start(t, in)
					return nil, nil
				}
				return nil, nil
			},
		}
	}

	activeDaemon = start(t, in)
	assertReadyz(t, activeDaemon.addr)

	escrowOut := filepath.Join(t.TempDir(), "v2-escrow")
	var out, errBuf bytes.Buffer
	if code := Admin([]string{"kek", "rotate", "begin", "--out", escrowOut, "--config", in.conf}, &out, &errBuf); code != ExitOK {
		t.Fatalf("rotate begin = %d out=%q err=%q", code, out.String(), errBuf.String())
	}
	out.Reset()
	errBuf.Reset()
	if code := Admin([]string{"kek", "rotate", "run", "--config", in.conf}, &out, &errBuf); code != ExitOK {
		t.Fatalf("rotate run = %d out=%q err=%q", code, out.String(), errBuf.String())
	}
	out.Reset()
	errBuf.Reset()
	if code := Admin([]string{"kek", "rotate", "finish", "--confirm-no-offhost-backup", "--config", in.conf}, &out, &errBuf); code != ExitOK {
		t.Fatalf("rotate finish = %d out=%q err=%q", code, out.String(), errBuf.String())
	}
	activeDaemon.stop(t)
	activeDaemon = nil

	k2 := readKeyHex(t, in.kekFile)

	// Simulate a pre-0.53.0 release creating an Organization wrapped under k2
	// with column default root_kek_version = 1.
	withStore(t, in, func(ctx context.Context, w *write.Writer) {
		_, env, err := envelope.WrapOrgKEK(k2, "org_0520")
		if err != nil {
			t.Fatal(err)
		}
		eb, _ := json.Marshal(env)
		if err := w.Job(ctx, nil, func(ctx context.Context, tx *storage.Tx) error {
			_, err := tx.ExecContext(ctx,
				`INSERT INTO organizations (id, slug, name, wrapped_org_kek) VALUES ('org_0520', 'org-0520', 'Created By Pre-0.53.0', ?)`,
				string(eb))
			return err
		}); err != nil {
			t.Fatal(err)
		}
	})

	// Backup refuses because org_0520 has root_kek_version=1 while installation is 2.
	store, err := storage.Open(ctx, storage.Options{Path: filepath.Join(in.data, "varlatch.db")})
	if err != nil {
		t.Fatal(err)
	}
	cfg := &config.Config{DataDir: in.data, RootKEKFile: in.kekFile, BackupKeyFile: bekFile, BackupKeep: 5}
	bSvc := backups.New(backups.Options{Config: cfg, Store: store, RootKEK: k2, RootKeys: envelope.NewKeyRing(2, k2), SealRate: -1, Snapshot: storage.Unpaced})
	if _, err := bSvc.Run(ctx); !errors.Is(err, backups.ErrRewraps) {
		_ = store.Close()
		t.Fatalf("backup with mislabelled org = %v, want ErrRewraps", err)
	}
	_ = store.Close()

	// Starting the rotation-aware release relabels org_0520 from 1 -> 2,
	// writes installation.kek_version_relabelled, and backups work again.
	r = start(t, in)
	assertReadyz(t, r.addr)
	out.Reset()
	errBuf.Reset()
	if code := Admin([]string{"backup", "run", "--config", in.conf}, &out, &errBuf); code != ExitOK {
		t.Fatalf("backup run after relabel failed: %d out=%q err=%q", code, out.String(), errBuf.String())
	}
	r.stop(t)

	// Assert both organizations.root_kek_version == 2 and the audit event.
	verifyStore, err := storage.Open(ctx, storage.Options{Path: filepath.Join(in.data, "varlatch.db")})
	if err != nil {
		t.Fatal(err)
	}
	defer verifyStore.Close()
	var orgVer int64
	if err := verifyStore.Reader().QueryRowContext(ctx, `SELECT root_kek_version FROM organizations WHERE id = 'org_0520'`).Scan(&orgVer); err != nil {
		t.Fatal(err)
	}
	if orgVer != 2 {
		t.Fatalf("org_0520 root_kek_version = %d, want 2", orgVer)
	}
	var auditMeta string
	if err := verifyStore.Reader().QueryRowContext(ctx, `SELECT metadata FROM audit_events WHERE event_type = 'installation.kek_version_relabelled'`).Scan(&auditMeta); err != nil {
		t.Fatalf("missing installation.kek_version_relabelled audit event: %v", err)
	}
	var meta struct {
		OrganizationID string `json:"organizationId"`
		FromVersion    int64  `json:"fromVersion"`
		ToVersion      int64  `json:"toVersion"`
	}
	if err := json.Unmarshal([]byte(auditMeta), &meta); err != nil {
		t.Fatalf("unmarshal audit metadata %q: %v", auditMeta, err)
	}
	if meta.OrganizationID != "org_0520" || meta.FromVersion != 1 || meta.ToVersion != 2 {
		t.Fatalf("unexpected relabel audit metadata: %+v", meta)
	}
}

func TestUpgradeSchemaMigrateGuardsDuringOpenRotation(t *testing.T) {
	ctx := context.Background()
	in := newInstall(t, "")
	r := start(t, in)

	// Idle live status reports keyRotationStatus="idle" and rootKekVersion=1.
	var out, errBuf bytes.Buffer
	if code := Admin([]string{"status", "--json", "--config", in.conf}, &out, &errBuf); code != ExitOK {
		t.Fatalf("admin status idle = %d err=%q", code, errBuf.String())
	}
	var liveSt struct {
		RootKEKVersion     int64  `json:"rootKekVersion"`
		KeyRotationOpen    bool   `json:"keyRotationOpen"`
		KeyRotationStatus  string `json:"keyRotationStatus"`
		KeyRotationSummary string `json:"keyRotationSummary"`
	}
	if err := json.Unmarshal(out.Bytes(), &liveSt); err != nil || liveSt.RootKEKVersion != 1 || liveSt.KeyRotationOpen || liveSt.KeyRotationStatus != "idle" {
		t.Fatalf("unexpected idle status JSON: %s (err=%v)", out.String(), err)
	}
	r.stop(t)

	// Put installation into idle+pending v2 state.
	k2 := envelope.GenerateKey()
	nextPath := filepath.Join(filepath.Dir(in.kekFile), "root-kek-next")
	if err := os.WriteFile(nextPath, []byte(hex.EncodeToString(k2)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	withStore(t, in, func(ctx context.Context, w *write.Writer) {
		inst, _ := query.New(w.Store.Reader()).GetInstallation(ctx)
		c2, _ := envelope.NewCanary(k2, inst.ID)
		c2Raw, _ := json.Marshal(c2)
		if _, err := kek.BeginRecord(ctx, w, nil, 2, string(c2Raw), "copy", time.Now); err != nil {
			t.Fatal(err)
		}
	})

	// 1. admin schema upgrade (in-place AND --database <copy>) MUST refuse.
	out.Reset()
	errBuf.Reset()
	if code := Admin([]string{"schema", "upgrade", "--config", in.conf}, &out, &errBuf); code == ExitOK || !strings.Contains(errBuf.String(), "rotate status") {
		t.Fatalf("schema upgrade during pending rotation = %d err=%q", code, errBuf.String())
	}
	dbCopy := filepath.Join(t.TempDir(), "copy.db")
	rawDB, err := os.ReadFile(filepath.Join(in.data, "varlatch.db"))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(dbCopy, rawDB, 0o600); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	errBuf.Reset()
	if code := Admin([]string{"schema", "upgrade", "--database", dbCopy, "--config", in.conf}, &out, &errBuf); code == ExitOK || !strings.Contains(errBuf.String(), "rotate status") {
		t.Fatalf("schema upgrade --database copy during pending rotation = %d err=%q", code, errBuf.String())
	}

	// 2. admin schema status --json and admin schema identity --json report open rotation.
	out.Reset()
	errBuf.Reset()
	if code := Admin([]string{"schema", "status", "--json", "--config", in.conf}, &out, &errBuf); code != ExitOK {
		t.Fatalf("schema status = %d err=%q", code, errBuf.String())
	}
	var st struct {
		RootKEKVersion     int64  `json:"rootKekVersion"`
		KeyRotationOpen    bool   `json:"keyRotationOpen"`
		KeyRotationStatus  string `json:"keyRotationStatus"`
		KeyRotationSummary string `json:"keyRotationSummary"`
	}
	if err := json.Unmarshal(out.Bytes(), &st); err != nil || !st.KeyRotationOpen || st.KeyRotationStatus != "open" || st.RootKEKVersion != 1 || st.KeyRotationSummary == "" {
		t.Fatalf("expected open rotation in schema status: %s", out.String())
	}

	out.Reset()
	errBuf.Reset()
	if code := Admin([]string{"schema", "identity", "--database", filepath.Join(in.data, "varlatch.db"), "--json", "--config", in.conf}, &out, &errBuf); code != ExitOK {
		t.Fatalf("schema identity = %d err=%q", code, errBuf.String())
	}
	var ident struct {
		RootKEKVersion     int64  `json:"rootKekVersion"`
		KeyRotationOpen    bool   `json:"keyRotationOpen"`
		KeyRotationStatus  string `json:"keyRotationStatus"`
		KeyRotationSummary string `json:"keyRotationSummary"`
	}
	if err := json.Unmarshal(out.Bytes(), &ident); err != nil || !ident.KeyRotationOpen || ident.KeyRotationStatus != "open" || ident.RootKEKVersion != 1 || ident.KeyRotationSummary == "" {
		t.Fatalf("expected open rotation in schema identity: %s", out.String())
	}

	// 3. Offline admin migrate export and import refuse during open rotation.
	out.Reset()
	errBuf.Reset()
	if code := Admin([]string{"migrate", "export", "--reverse", "--out", filepath.Join(t.TempDir(), "bundle.tar"), "--config", in.conf}, &out, &errBuf); code == ExitOK || !strings.Contains(errBuf.String(), "rotate status") {
		t.Fatalf("migrate export during pending rotation = %d err=%q", code, errBuf.String())
	}
	dummyBundle := filepath.Join(t.TempDir(), "in.bundle")
	_ = os.WriteFile(dummyBundle, []byte("x"), 0o600)
	out.Reset()
	errBuf.Reset()
	if code := Admin([]string{"migrate", "import", "--in", dummyBundle, "--config", in.conf}, &out, &errBuf); code == ExitOK || !strings.Contains(errBuf.String(), "rotate status") {
		t.Fatalf("migrate import during pending rotation = %d err=%q", code, errBuf.String())
	}

	// 4. Live admin status --json, admin migrate barrier, and upgradeHost reflect open rotation.
	r = start(t, in)
	out.Reset()
	errBuf.Reset()
	if code := Admin([]string{"status", "--json", "--config", in.conf}, &out, &errBuf); code != ExitOK {
		t.Fatalf("live status = %d err=%q", code, errBuf.String())
	}
	liveSt = struct {
		RootKEKVersion     int64  `json:"rootKekVersion"`
		KeyRotationOpen    bool   `json:"keyRotationOpen"`
		KeyRotationStatus  string `json:"keyRotationStatus"`
		KeyRotationSummary string `json:"keyRotationSummary"`
	}{}
	if err := json.Unmarshal(out.Bytes(), &liveSt); err != nil || !liveSt.KeyRotationOpen || liveSt.KeyRotationStatus != "open" || liveSt.KeyRotationSummary == "" {
		t.Fatalf("expected open rotation in live status JSON: %s", out.String())
	}
	out.Reset()
	errBuf.Reset()
	if code := Admin([]string{"migrate", "barrier", "--id", "mig_0001", "--config", in.conf}, &out, &errBuf); code == ExitOK || !strings.Contains(errBuf.String(), "rotate status") {
		t.Fatalf("migrate barrier during pending rotation = %d err=%q", code, errBuf.String())
	}
	r.stop(t)

	// 5. upgradeHost wiring: open rotation -> KeyRotationOpen=true; unreadable canary -> KeyRotationErr!=nil.
	cfg, err := config.Load(in.conf)
	if err != nil {
		t.Fatal(err)
	}
	store, err := storage.Open(ctx, storage.Options{Path: cfg.DatabasePath()})
	if err != nil {
		t.Fatal(err)
	}
	k1 := readKeyHex(t, in.kekFile)
	bSvc := backups.New(backups.Options{Config: cfg, Store: store, RootKEK: k1, RootKeys: envelope.NewKeyRing(1, k1)})
	env := &hostEnv{cfg: cfg, store: store, rootKEK: k1, rootKeys: envelope.NewKeyRing(1, k1), backups: bSvc, admission: maintenance.Open(cfg.DataDir, nil)}
	h := upgradeHost(env, filepath.Dir(in.conf))(ctx)
	if !h.KeyRotationOpen || h.KeyRotationErr != nil || h.KeyRotationSummary == "" {
		_ = store.Close()
		t.Fatalf("upgradeHost during pending rotation = %+v", h)
	}
	// Close the store so kek.ReadStatus errors -> KeyRotationErr must be set.
	_ = store.Close()
	hErr := upgradeHost(env, filepath.Dir(in.conf))(ctx)
	if hErr.KeyRotationErr == nil {
		t.Fatalf("upgradeHost with closed DB should set KeyRotationErr, got %+v", hErr)
	}

	// 6. Image schemaAtStart refuses schema upgrade when a stray root-kek-next exists.
	in2 := newInstall(t, "")
	r2 := start(t, in2)
	r2.stop(t)
	previousSchema(t, in2)
	strayNext := filepath.Join(filepath.Dir(in2.kekFile), "root-kek-next")
	_ = os.WriteFile(strayNext, []byte(hex.EncodeToString(envelope.GenerateKey())+"\n"), 0o600)
	t.Setenv(keyenv.ImageMarker, "1")
	var serveErr bytes.Buffer
	if code := Serve(Options{ConfigPath: in2.conf, Stderr: &serveErr}); code == ExitOK || !strings.Contains(serveErr.String(), "rotate status") {
		t.Fatalf("image schemaAtStart during stray root-kek-next = %d stderr=%q", code, serveErr.String())
	}
}

func TestCustodyCommandsAcrossRootKEKVersions(t *testing.T) {
	in := newInstall(t, "")
	r := start(t, in)
	r.stop(t)

	k1 := readKeyHex(t, in.kekFile)
	k2 := envelope.GenerateKey()
	k3 := envelope.GenerateKey()
	kRandom := envelope.GenerateKey()

	// Rotate v1 -> v2 (so v1=retired, v2=active) and start pending v3.
	withStore(t, in, func(ctx context.Context, w *write.Writer) {
		inst, err := query.New(w.Store.Reader()).GetInstallation(ctx)
		if err != nil {
			t.Fatal(err)
		}
		c2, _ := envelope.NewCanary(k2, inst.ID)
		c2Raw, _ := json.Marshal(c2)
		if _, err := kek.BeginRecord(ctx, w, nil, 2, string(c2Raw), "copy", time.Now); err != nil {
			t.Fatal(err)
		}
		ring := envelope.NewKeyRing(1, k1)
		ring.SetKey(2, k2)
		if _, err := (&kek.Engine{Writer: w, RootKeys: ring}).Run(ctx, nil); err != nil {
			t.Fatal(err)
		}
		c3, _ := envelope.NewCanary(k3, inst.ID)
		c3Raw, _ := json.Marshal(c3)
		if _, err := kek.BeginRecord(ctx, w, nil, 3, string(c3Raw), "copy", time.Now); err != nil {
			t.Fatal(err)
		}
	})
	// Place k2 in active root_kek_file.
	if err := os.WriteFile(in.kekFile, []byte(hex.EncodeToString(k2)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	writeKey := func(name string, k []byte) string {
		p := filepath.Join(t.TempDir(), name)
		if err := os.WriteFile(p, []byte(hex.EncodeToString(k)+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	writeBlob := func(name string, k []byte) (string, string) {
		blob, err := custody.Export(k, "passphrase-for-test-only")
		if err != nil {
			t.Fatal(err)
		}
		blobPath := filepath.Join(t.TempDir(), name)
		b, _ := json.Marshal(blob)
		if err := os.WriteFile(blobPath, b, 0o600); err != nil {
			t.Fatal(err)
		}
		passPath := filepath.Join(t.TempDir(), name+".pass")
		if err := os.WriteFile(passPath, []byte("passphrase-for-test-only\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		return blobPath, passPath
	}

	// 1. admin kek verify: active (v2), pending (v3), retired (v1) pass; random fails.
	for _, tc := range []struct {
		name      string
		key       []byte
		wantOK    bool
		wantSubst string
	}{
		{"active v2", k2, true, "matches this installation"},
		{"pending v3", k3, true, "version 3"},
		{"retired v1", k1, true, "version 1"},
		{"random key", kRandom, false, "verification failed"},
	} {
		t.Run("verify/"+tc.name, func(t *testing.T) {
			p := writeKey("k", tc.key)
			var out, errBuf bytes.Buffer
			code := Admin([]string{"kek", "verify", "--file", p, "--config", in.conf}, &out, &errBuf)
			if tc.wantOK {
				if code != ExitOK || !strings.Contains(out.String(), tc.wantSubst) {
					t.Fatalf("verify %s = %d out=%q err=%q", tc.name, code, out.String(), errBuf.String())
				}
			} else if code == ExitOK || !strings.Contains(errBuf.String(), tc.wantSubst) {
				t.Fatalf("verify %s = %d out=%q err=%q, want failure %q", tc.name, code, out.String(), errBuf.String(), tc.wantSubst)
			}
		})
	}

	// 2. admin kek restore:
	//    - refuses overwriting active root_kek_file with non-active version (v1 retired or v3 pending)
	//    - succeeds writing non-active version to a separate path, warning on stderr
	//    - succeeds for active v2
	//    - refuses random key
	for _, tc := range []struct {
		name     string
		key      []byte
		toActive bool
		wantOK   bool
		wantOut  string
		wantErr  string
	}{
		{"retired v1 to active path refused", k1, true, false, "", "refusing to overwrite"},
		{"pending v3 to active path refused", k3, true, false, "", "refusing to overwrite"},
		{"retired v1 to other path warns", k1, false, true, "version 1", "non-active Root KEK version 1"},
		{"pending v3 to other path warns", k3, false, true, "version 3", "non-active Root KEK version 3"},
		{"active v2 to other path clean", k2, false, true, "verified against the installation canary", ""},
		{"random key refused", kRandom, false, false, "", "does not match"},
	} {
		t.Run("restore/"+tc.name, func(t *testing.T) {
			blobPath, passPath := writeBlob("blob.json", tc.key)
			outPath := filepath.Join(t.TempDir(), "restored")
			if tc.toActive {
				outPath = in.kekFile
			}
			var out, errBuf bytes.Buffer
			code := Admin([]string{"kek", "restore", "--in", blobPath, "--out", outPath, "--passphrase-file", passPath, "--config", in.conf}, &out, &errBuf)
			if tc.wantOK {
				if code != ExitOK || !strings.Contains(out.String(), tc.wantOut) {
					t.Fatalf("restore %s = %d out=%q err=%q", tc.name, code, out.String(), errBuf.String())
				}
				if tc.wantErr != "" && !strings.Contains(errBuf.String(), tc.wantErr) {
					t.Fatalf("restore %s stderr=%q, want warning %q", tc.name, errBuf.String(), tc.wantErr)
				}
			} else if code == ExitOK || !strings.Contains(errBuf.String(), tc.wantErr) {
				t.Fatalf("restore %s = %d out=%q err=%q, want failure %q", tc.name, code, out.String(), errBuf.String(), tc.wantErr)
			}
		})
	}
	// Verify active root_kek_file still holds k2 after the refused overwrites.
	if got := readKeyHex(t, in.kekFile); !bytes.Equal(got, k2) {
		t.Fatal("active root_kek_file was modified after refused restore")
	}

	// 3. admin kek combine across active (v2), pending (v3), retired (v1), active overwrite refusal, and random refusal.
	for _, tc := range []struct {
		name     string
		key      []byte
		toActive bool
		wantOK   bool
		wantOut  string
		wantErr  string
	}{
		{"active v2", k2, false, true, "verified against the installation canary", ""},
		{"pending v3", k3, false, true, "version 3", "non-active Root KEK version 3"},
		{"retired v1", k1, false, true, "version 1", "non-active Root KEK version 1"},
		{"retired v1 to active path refused", k1, true, false, "", "refusing to overwrite"},
		{"random key refused", kRandom, false, false, "", "does not match"},
	} {
		t.Run("combine/"+tc.name, func(t *testing.T) {
			shares, _, err := custody.Split(tc.key, 3, 2)
			if err != nil {
				t.Fatal(err)
			}
			outPath := filepath.Join(t.TempDir(), "combined")
			if tc.toActive {
				outPath = in.kekFile
			}
			var out, errBuf bytes.Buffer
			code := Admin([]string{"kek", "combine", "--out", outPath, "--share", shares[0], "--share", shares[1], "--config", in.conf}, &out, &errBuf)
			if tc.wantOK {
				if code != ExitOK || !strings.Contains(out.String(), tc.wantOut) {
					t.Fatalf("combine %s = %d out=%q err=%q", tc.name, code, out.String(), errBuf.String())
				}
				if tc.wantErr != "" && !strings.Contains(errBuf.String(), tc.wantErr) {
					t.Fatalf("combine %s stderr=%q, want warning %q", tc.name, errBuf.String(), tc.wantErr)
				}
			} else if code == ExitOK || !strings.Contains(errBuf.String(), tc.wantErr) {
				t.Fatalf("combine %s = %d out=%q err=%q, want failure %q", tc.name, code, out.String(), errBuf.String(), tc.wantErr)
			}
		})
	}
}

// TestReadStatusFailureFailsClosedInDaemon verifies P3-1: when kek.ReadStatus
// returns an error, readIdentity, printSchemaStatus, and runStatus each emit
// keyRotationStatus="unknown" with a non-empty keyRotationError, and
// runDoctorLive populates RotationError (with Rotation=nil).
func TestReadStatusFailureFailsClosedInDaemon(t *testing.T) {
	ctx := context.Background()
	in := newInstall(t, "")
	r := start(t, in)
	r.stop(t)

	// Force kek.ReadStatus to fail while keeping installation, schema_version,
	// audit_events, and b.Ready intact: '[]' satisfies SQLite's json_valid CHECK
	// on root_kek_versions.canary, but fails json.Unmarshal into envelope.Envelope.
	withStore(t, in, func(ctx context.Context, w *write.Writer) {
		if err := w.Job(ctx, nil, func(ctx context.Context, tx *storage.Tx) error {
			_, err := tx.ExecContext(ctx, `UPDATE root_kek_versions SET canary = '[]' WHERE version = 1`)
			return err
		}); err != nil {
			t.Fatal(err)
		}
	})

	cfg, err := config.Load(in.conf)
	if err != nil {
		t.Fatal(err)
	}

	// 1. readIdentity (admin schema identity --json)
	var out, errBuf bytes.Buffer
	if code := Admin([]string{"schema", "identity", "--database", cfg.DatabasePath(), "--json", "--config", in.conf}, &out, &errBuf); code != ExitOK {
		t.Fatalf("schema identity = %d err=%q", code, errBuf.String())
	}
	var ident struct {
		KeyRotationStatus string `json:"keyRotationStatus"`
		KeyRotationError  string `json:"keyRotationError"`
	}
	if err := json.Unmarshal(out.Bytes(), &ident); err != nil || ident.KeyRotationStatus != "unknown" || ident.KeyRotationError == "" {
		t.Fatalf("readIdentity on ReadStatus failure = %s (err=%v), want keyRotationStatus=unknown + keyRotationError", out.String(), err)
	}

	// 2. printSchemaStatus (admin schema status --json)
	out.Reset()
	errBuf.Reset()
	if code := Admin([]string{"schema", "status", "--json", "--config", in.conf}, &out, &errBuf); code != ExitOK {
		t.Fatalf("schema status = %d err=%q", code, errBuf.String())
	}
	var st struct {
		KeyRotationStatus string `json:"keyRotationStatus"`
		KeyRotationError  string `json:"keyRotationError"`
	}
	if err := json.Unmarshal(out.Bytes(), &st); err != nil || st.KeyRotationStatus != "unknown" || st.KeyRotationError == "" {
		t.Fatalf("printSchemaStatus on ReadStatus failure = %s (err=%v), want keyRotationStatus=unknown + keyRotationError", out.String(), err)
	}

	// 3. runStatus (admin status --json) and 4. runDoctorLive
	store, err := storage.Open(ctx, storage.Options{Path: cfg.DatabasePath()})
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	k1 := readKeyHex(t, in.kekFile)
	ring := envelope.NewKeyRing(1, k1)
	b := &backend{store: store, rootKEK: k1, rootKeys: ring}
	var serving atomic.Bool
	serving.Store(true)
	env := &hostEnv{
		cfg:       cfg,
		store:     store,
		rootKEK:   k1,
		rootKeys:  ring,
		serving:   &serving,
		ready:     b.Ready,
		admission: maintenance.Open(cfg.DataDir, nil),
	}

	out.Reset()
	errBuf.Reset()
	if code := runStatus(ctx, env, []string{"--json"}, &out, &errBuf); code != ExitOK {
		t.Fatalf("runStatus = %d err=%q", code, errBuf.String())
	}
	var liveSt struct {
		KeyRotationStatus string `json:"keyRotationStatus"`
		KeyRotationError  string `json:"keyRotationError"`
	}
	if err := json.Unmarshal(out.Bytes(), &liveSt); err != nil || liveSt.KeyRotationStatus != "unknown" || liveSt.KeyRotationError == "" {
		t.Fatalf("runStatus on ReadStatus failure = %s (err=%v), want keyRotationStatus=unknown + keyRotationError", out.String(), err)
	}

	out.Reset()
	errBuf.Reset()
	if code := runDoctorLive(ctx, env, []string{"--live"}, &out, &errBuf); code != ExitOK {
		t.Fatalf("runDoctorLive = %d err=%q", code, errBuf.String())
	}
	var docLive doctor.Live
	if err := json.Unmarshal(out.Bytes(), &docLive); err != nil || docLive.Rotation != nil || docLive.RotationError == "" {
		t.Fatalf("runDoctorLive on ReadStatus failure = %s (err=%v), want Rotation=nil + RotationError!=empty", out.String(), err)
	}
}

// TestSameFilePathAndCustodyRefusalThroughSymlinks verifies P3-2: sameFilePath
// catches relative paths, symlinked files, symlinked parent directories, and
// dangling symlinks (including the lost-key case when root_kek_file is missing),
// and admin kek restore/combine refuse writing a non-active key through them.
func TestSameFilePathAndCustodyRefusalThroughSymlinks(t *testing.T) {
	base := t.TempDir()
	realDir := filepath.Join(base, "real-etc")
	if err := os.MkdirAll(realDir, 0o700); err != nil {
		t.Fatal(err)
	}
	dirLink := filepath.Join(base, "link-etc")
	if err := os.Symlink(realDir, dirLink); err != nil {
		t.Fatal(err)
	}
	activeFile := filepath.Join(realDir, "root-kek")
	otherFile := filepath.Join(realDir, "root-kek-v1")

	// 1. Existing file: relative path and symlinked file.
	if err := os.WriteFile(activeFile, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	wd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	relActive, err := filepath.Rel(wd, activeFile)
	if err != nil {
		t.Fatal(err)
	}
	if !sameFilePath(relActive, activeFile) {
		t.Fatalf("sameFilePath(%q, %q) = false, want true (relative path)", relActive, activeFile)
	}
	fileLink := filepath.Join(base, "file-link")
	if err := os.Symlink(activeFile, fileLink); err != nil {
		t.Fatal(err)
	}
	if !sameFilePath(fileLink, activeFile) {
		t.Fatalf("sameFilePath(%q, %q) = false, want true (symlinked file)", fileLink, activeFile)
	}
	if sameFilePath(otherFile, activeFile) {
		t.Fatalf("sameFilePath(%q, %q) = true, want false (distinct file)", otherFile, activeFile)
	}

	// 2. Lost-key case: root_kek_file is missing!
	if err := os.Remove(activeFile); err != nil {
		t.Fatal(err)
	}
	// Relative path to missing file
	if !sameFilePath(relActive, activeFile) {
		t.Fatalf("sameFilePath(%q, %q) = false, want true (relative missing)", relActive, activeFile)
	}
	// Symlinked parent directory reaching missing file
	viaDirLink := filepath.Join(dirLink, "root-kek")
	if !sameFilePath(viaDirLink, activeFile) {
		t.Fatalf("sameFilePath(%q, %q) = false, want true (symlinked dir, missing target)", viaDirLink, activeFile)
	}
	// Dangling symlink pointing directly to missing activeFile (fileLink now dangles!)
	if !sameFilePath(fileLink, activeFile) {
		t.Fatalf("sameFilePath(%q, %q) = false, want true (dangling symlink to missing target)", fileLink, activeFile)
	}
	// Relative dangling symlink pointing through symlinked directory to missing activeFile
	relDangling := filepath.Join(base, "rel-dangling")
	if err := os.Symlink(filepath.Join("link-etc", "root-kek"), relDangling); err != nil {
		t.Fatal(err)
	}
	if !sameFilePath(relDangling, activeFile) {
		t.Fatalf("sameFilePath(%q, %q) = false, want true (relative dangling symlink via symlinked dir)", relDangling, activeFile)
	}
	// Symlink into subdirectory of realDir followed by ../root-kek (missing file):
	// lexical Clean would collapse subLink/.. wrongly; component-wise resolution catches it.
	realSub := filepath.Join(realDir, "sub")
	if err := os.MkdirAll(realSub, 0o700); err != nil {
		t.Fatal(err)
	}
	elsewhere := filepath.Join(base, "elsewhere")
	if err := os.MkdirAll(elsewhere, 0o700); err != nil {
		t.Fatal(err)
	}
	subLink := filepath.Join(elsewhere, "sub-link")
	if err := os.Symlink(realSub, subLink); err != nil {
		t.Fatal(err)
	}
	// Use uncleaned string concatenation so filepath.Join does not lexically collapse sub-link/..
	dotDotViaSymlink := subLink + string(os.PathSeparator) + ".." + string(os.PathSeparator) + "root-kek"
	if !sameFilePath(dotDotViaSymlink, activeFile) {
		t.Fatalf("sameFilePath(%q, %q) = false, want true (link/../root-kek into keys dir)", dotDotViaSymlink, activeFile)
	}
	// Symlink loop does not hang and returns false
	loopA := filepath.Join(base, "loop-a")
	loopB := filepath.Join(base, "loop-b")
	_ = os.Symlink(loopB, loopA)
	_ = os.Symlink(loopA, loopB)
	if sameFilePath(loopA, activeFile) {
		t.Fatal("sameFilePath(loopA, activeFile) = true, want false")
	}

	// 3. End-to-end lost-key refusal via admin kek restore & combine through symlinked dir and dangling link.
	in := newInstall(t, "")
	r := start(t, in)
	r.stop(t)
	k1 := readKeyHex(t, in.kekFile)
	k2 := envelope.GenerateKey()
	withStore(t, in, func(ctx context.Context, w *write.Writer) {
		inst, _ := query.New(w.Store.Reader()).GetInstallation(ctx)
		c2, _ := envelope.NewCanary(k2, inst.ID)
		c2Raw, _ := json.Marshal(c2)
		if _, err := kek.BeginRecord(ctx, w, nil, 2, string(c2Raw), "copy", time.Now); err != nil {
			t.Fatal(err)
		}
		ring := envelope.NewKeyRing(1, k1)
		ring.SetKey(2, k2)
		if _, err := (&kek.Engine{Writer: w, RootKeys: ring}).Run(ctx, nil); err != nil {
			t.Fatal(err)
		}
	})
	// Simulate lost active key file!
	if err := os.Remove(in.kekFile); err != nil {
		t.Fatal(err)
	}
	kekDirLink := filepath.Join(t.TempDir(), "etc-link")
	if err := os.Symlink(filepath.Dir(in.kekFile), kekDirLink); err != nil {
		t.Fatal(err)
	}
	danglingOut := filepath.Join(t.TempDir(), "dangling-kek")
	if err := os.Symlink(in.kekFile, danglingOut); err != nil {
		t.Fatal(err)
	}

	blob, err := custody.Export(k1, "passphrase-for-test-only")
	if err != nil {
		t.Fatal(err)
	}
	blobPath := filepath.Join(t.TempDir(), "v1.json")
	bBytes, _ := json.Marshal(blob)
	_ = os.WriteFile(blobPath, bBytes, 0o600)
	passPath := filepath.Join(t.TempDir(), "pass")
	_ = os.WriteFile(passPath, []byte("passphrase-for-test-only\n"), 0o600)
	shares, _, err := custody.Split(k1, 3, 2)
	if err != nil {
		t.Fatal(err)
	}

	for _, target := range []struct {
		name string
		out  string
	}{
		{"symlinked_dir_lost_key", filepath.Join(kekDirLink, filepath.Base(in.kekFile))},
		{"dangling_symlink_lost_key", danglingOut},
	} {
		var out, errBuf bytes.Buffer
		if code := Admin([]string{"kek", "restore", "--in", blobPath, "--out", target.out, "--passphrase-file", passPath, "--config", in.conf}, &out, &errBuf); code == ExitOK || !strings.Contains(errBuf.String(), "refusing to overwrite") {
			t.Fatalf("restore %s = %d out=%q err=%q, want overwrite refusal", target.name, code, out.String(), errBuf.String())
		}
		out.Reset()
		errBuf.Reset()
		if code := Admin([]string{"kek", "combine", "--out", target.out, "--share", shares[0], "--share", shares[1], "--config", in.conf}, &out, &errBuf); code == ExitOK || !strings.Contains(errBuf.String(), "refusing to overwrite") {
			t.Fatalf("combine %s = %d out=%q err=%q, want overwrite refusal", target.name, code, out.String(), errBuf.String())
		}
	}
	if _, err := os.Stat(in.kekFile); !os.IsNotExist(err) {
		t.Fatal("missing active root_kek_file was created despite refusal")
	}
}
