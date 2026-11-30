// SPDX-License-Identifier: AGPL-3.0-or-later

package backups

import (
	"context"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/varlatch/varlatch/go/lib/backup"
	"github.com/varlatch/varlatch/go/lib/envelope"
	"github.com/varlatch/varlatch/go/lib/storage"
	"github.com/varlatch/varlatch/go/server/config"
	"github.com/varlatch/varlatch/go/server/db"
	"github.com/varlatch/varlatch/go/server/db/query"
	"github.com/varlatch/varlatch/go/server/kek"
	"github.com/varlatch/varlatch/go/server/write"
)

func TestBackupAndRestoreAcrossRootKEKRotation(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	dataDir := filepath.Join(dir, "data")
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		t.Fatal(err)
	}
	bekKey := envelope.GenerateKey()
	bekFile := filepath.Join(dir, "backup-key")
	if err := os.WriteFile(bekFile, []byte(hex.EncodeToString(bekKey)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	bek, err := backup.KeyBEK(bekKey)
	if err != nil {
		t.Fatal(err)
	}
	defer bek.Clear()

	cfg := &config.Config{
		Listen:        "127.0.0.1:0",
		DataDir:       dataDir,
		BackupKeyFile: bekFile,
		BackupKeep:    10,
	}
	store, err := storage.Open(ctx, storage.Options{Path: cfg.DatabasePath()})
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	if _, err := db.Init(ctx, store, "0.53.0-test"); err != nil {
		t.Fatal(err)
	}

	instID := "inst_bkp_rot_0000000000000001"
	k1 := envelope.GenerateKey()
	k2 := envelope.GenerateKey()
	c1, _ := envelope.NewCanary(k1, instID)
	c1Raw, _ := json.Marshal(c1)
	c2, _ := envelope.NewCanary(k2, instID)
	c2Raw, _ := json.Marshal(c2)
	now := time.Now().UTC().UnixMicro()

	if err := store.Write(ctx, func(tx *storage.Tx) error {
		q := query.New(tx)
		if err := q.CreateInstallation(ctx, query.CreateInstallationParams{ID: instID, KekCanary: string(c1Raw)}); err != nil {
			return err
		}
		if err := q.InsertRootKEKVersion(ctx, query.InsertRootKEKVersionParams{
			Version: 1, Canary: string(c1Raw), State: "active", CreatedAt: now,
			ActivatedAt: sql.NullInt64{Int64: now, Valid: true},
		}); err != nil {
			return err
		}
		_, env, err := envelope.WrapOrgKEK(k1, "org_rot")
		if err != nil {
			return err
		}
		eb, _ := json.Marshal(env)
		return q.InsertOrganization(ctx, query.InsertOrganizationParams{
			ID: "org_rot", Slug: "org-rot", Name: "Org Rot",
			WrappedOrgKek: sql.NullString{String: string(eb), Valid: true}, RootKekVersion: 1,
		})
	}); err != nil {
		t.Fatal(err)
	}

	ring := envelope.NewKeyRing(1, k1)
	svc := New(Options{
		Config:   cfg,
		Store:    store,
		RootKEK:  k1,
		RootKeys: ring,
		SealRate: -1,
		Snapshot: storage.Unpaced,
	})

	// 1. Archive under v1 succeeds.
	resV1, err := svc.Run(ctx)
	if err != nil {
		t.Fatalf("backup under v1 failed: %v", err)
	}

	// 2. Begin rotation (idle + pending v2): backups STILL succeed under v1 (ADR-0066 1b step 1).
	w := &write.Writer{Store: store, Gates: &write.Gates{}}
	if _, err := kek.BeginRecord(ctx, w, nil, 2, string(c2Raw), "copy", time.Now); err != nil {
		t.Fatal(err)
	}
	ring.SetKey(2, k2)
	ring.UpdateRotation(1, 2, 0, "idle", false, false)
	resPending, err := svc.Run(ctx)
	if err != nil {
		t.Fatalf("backup during idle+pending failed: %v", err)
	}
	// Restore the archive taken during idle+pending: k1 succeeds, k2 fails.
	rDirPending := filepath.Join(t.TempDir(), "restore-pending")
	_ = os.MkdirAll(rDirPending, 0o700)
	if _, err := Restore(ctx, &config.Config{DataDir: rDirPending}, resPending.Path, bek, k2, time.Now); err == nil {
		t.Fatal("idle+pending archive restored with k2")
	}
	if _, err := Restore(ctx, &config.Config{DataDir: rDirPending}, resPending.Path, bek, k1, time.Now); err != nil {
		t.Fatalf("idle+pending archive failed to restore with k1: %v", err)
	}

	// Backup refuses when BEK equals the pending key (k2) in the ring.
	bekPendingFile := filepath.Join(dir, "bek-equals-pending")
	if err := os.WriteFile(bekPendingFile, []byte(hex.EncodeToString(k2)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg.BackupKeyFile = bekPendingFile
	if _, err := svc.Run(ctx); err == nil {
		t.Fatal("backup accepted BEK equal to pending Root KEK k2")
	}
	cfg.BackupKeyFile = bekFile

	// 3. During rewrapping, backup MUST refuse with ErrRotation.
	eng := &kek.Engine{Writer: w, RootKeys: ring}
	rewrapCtx, cancelRewrap := context.WithCancel(ctx)
	if _, err := eng.Run(rewrapCtx, func(p kek.Progress) {
		if p.Phase == "rewrapping" {
			cancelRewrap()
		}
	}); !errors.Is(err, context.Canceled) {
		t.Fatalf("expected cancel in rewrapping, got %v", err)
	}
	if _, err := svc.Run(ctx); !errors.Is(err, ErrRotation) {
		t.Fatalf("backup during rewrapping = %v, want ErrRotation", err)
	}

	// 4. During verifying, backup MUST refuse with ErrRotation.
	verifyCtx, cancelVerify := context.WithCancel(ctx)
	if _, err := eng.Run(verifyCtx, func(p kek.Progress) {
		if p.Phase == "verifying" {
			cancelVerify()
		}
	}); !errors.Is(err, context.Canceled) {
		t.Fatalf("expected cancel in verifying, got %v", err)
	}
	if _, err := svc.Run(ctx); !errors.Is(err, ErrRotation) {
		t.Fatalf("backup during verifying = %v, want ErrRotation", err)
	}

	// 5. Complete switch to v2 (k1 still retired in ring, before finish!).
	if _, err := eng.Run(ctx, nil); err != nil {
		t.Fatalf("switch to v2 failed: %v", err)
	}

	// Backup refuses when BEK equals the retired key (k1) still in the ring.
	bekRetiredFile := filepath.Join(dir, "bek-equals-retired")
	if err := os.WriteFile(bekRetiredFile, []byte(hex.EncodeToString(k1)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg.BackupKeyFile = bekRetiredFile
	if _, err := svc.Run(ctx); err == nil {
		t.Fatal("backup accepted BEK equal to retired Root KEK k1")
	}
	cfg.BackupKeyFile = bekFile

	// 6. Backup right after switch succeeds under v2 (using RootKeys, even though Options.RootKEK was k1!).
	resV2, err := svc.Run(ctx)
	if err != nil {
		t.Fatalf("backup after switch under v2 failed: %v", err)
	}

	// 6b. TestBucket right after in-process switch ALSO uses RootKeys (not stale Options.RootKEK k1!).
	s3Stub := &fakeS3{objects: map[string][]byte{}}
	s3Srv := httptest.NewServer(s3Stub)
	defer s3Srv.Close()
	confDir := filepath.Join(dir, "bucket-conf")
	if err := os.MkdirAll(confDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(confDir, "destinations.json"), []byte(`{"offsite":{"endpoint":"`+s3Srv.URL+`","region":"us-east-1","bucket":"b","writeCredentialsFile":"write.json"}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(confDir, "write.json"), []byte(`{"accessKeyId":"AKIDTEST","secretAccessKey":"not-a-secret"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg.BackupDestination = "offsite"
	cfg.BackupDestinationsFile = filepath.Join(confDir, "destinations.json")
	brep, err := svc.TestBucket(ctx)
	if err != nil || !brep.Delivery.OK || !brep.Recoverability.OK {
		t.Fatalf("TestBucket after in-process switch = %+v, err=%v", brep, err)
	}

	// 6c. During an aborting rotation, backup MUST refuse with ErrRotation.
	k3 := envelope.GenerateKey()
	c3, _ := envelope.NewCanary(k3, instID)
	c3Raw, _ := json.Marshal(c3)
	if _, err := kek.BeginRecord(ctx, w, nil, 3, string(c3Raw), "copy", time.Now); err != nil {
		t.Fatal(err)
	}
	ring.SetKey(3, k3)
	if err := store.Write(ctx, func(tx *storage.Tx) error {
		_, err := tx.ExecContext(ctx, `UPDATE root_kek_versions SET state = 'aborting' WHERE version = 3`)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.Run(ctx); !errors.Is(err, ErrRotation) {
		t.Fatalf("backup during aborting row = %v, want ErrRotation", err)
	}
	// Clean up aborting row so remaining assertions stay self-contained.
	if err := store.Write(ctx, func(tx *storage.Tx) error {
		_, err := tx.ExecContext(ctx, `DELETE FROM root_kek_versions WHERE version = 3`)
		return err
	}); err != nil {
		t.Fatal(err)
	}

	// 7. Restore v1 archive: succeeds with k1, fails with k2.
	rDir1 := filepath.Join(t.TempDir(), "restore-v1")
	_ = os.MkdirAll(rDir1, 0o700)
	if _, err := Restore(ctx, &config.Config{DataDir: rDir1}, resV1.Path, bek, k2, time.Now); err == nil {
		t.Fatal("v1 archive restored with k2")
	}
	if _, err := Restore(ctx, &config.Config{DataDir: rDir1}, resV1.Path, bek, k1, time.Now); err != nil {
		t.Fatalf("v1 archive failed to restore with k1: %v", err)
	}

	// 8. Restore v2 archive: succeeds with k2, fails with k1.
	rDir2 := filepath.Join(t.TempDir(), "restore-v2")
	_ = os.MkdirAll(rDir2, 0o700)
	if _, err := Restore(ctx, &config.Config{DataDir: rDir2}, resV2.Path, bek, k1, time.Now); err == nil {
		t.Fatal("v2 archive restored with k1")
	}
	if _, err := Restore(ctx, &config.Config{DataDir: rDir2}, resV2.Path, bek, k2, time.Now); err != nil {
		t.Fatalf("v2 archive failed to restore with k2: %v", err)
	}
}

func TestBackupPreSchema10SnapshotFallback(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	dataDir := filepath.Join(dir, "data")
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		t.Fatal(err)
	}
	bekKey := envelope.GenerateKey()
	bekFile := filepath.Join(dir, "backup-key")
	if err := os.WriteFile(bekFile, []byte(hex.EncodeToString(bekKey)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := &config.Config{Listen: "127.0.0.1:0", DataDir: dataDir, BackupKeyFile: bekFile, BackupKeep: 5}
	store, err := storage.Open(ctx, storage.Options{Path: cfg.DatabasePath()})
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	if _, err := db.Init(ctx, store, "0.52.0-test"); err != nil {
		t.Fatal(err)
	}
	instID := "inst_pre10_000000000000000001"
	k1 := envelope.GenerateKey()
	c1, _ := envelope.NewCanary(k1, instID)
	c1Raw, _ := json.Marshal(c1)
	if err := store.Write(ctx, func(tx *storage.Tx) error {
		if err := query.New(tx).CreateInstallation(ctx, query.CreateInstallationParams{ID: instID, KekCanary: string(c1Raw)}); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx, `DROP TABLE root_kek_versions`)
		return err
	}); err != nil {
		t.Fatal(err)
	}

	svc := New(Options{
		Config:   cfg,
		Store:    store,
		RootKEK:  k1,
		RootKeys: envelope.NewKeyRing(1, k1),
		SealRate: -1,
		Snapshot: storage.Unpaced,
	})
	if _, err := svc.Run(ctx); err != nil {
		t.Fatalf("backup on pre-schema-10 DB (no root_kek_versions table) failed: %v", err)
	}
}

func TestReadMetadataFailsClosedOnRootKEKVersionsError(t *testing.T) {
	ctx := context.Background()
	cases := []struct {
		name       string
		replaceSQL string
		wantErr    string
	}{
		{
			name:       "missing_state_column",
			replaceSQL: `DROP TABLE root_kek_versions; CREATE TABLE root_kek_versions (version INTEGER PRIMARY KEY, canary TEXT)`,
			wantErr:    "read root_kek_versions",
		},
		{
			name:       "missing_canary_column",
			replaceSQL: `DROP TABLE root_kek_versions; CREATE TABLE root_kek_versions (version INTEGER PRIMARY KEY, state TEXT)`,
			wantErr:    "read root_kek_versions canary",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			dataDir := filepath.Join(dir, "data")
			if err := os.MkdirAll(dataDir, 0o700); err != nil {
				t.Fatal(err)
			}
			bekKey := envelope.GenerateKey()
			bekFile := filepath.Join(dir, "backup-key")
			if err := os.WriteFile(bekFile, []byte(hex.EncodeToString(bekKey)+"\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			cfg := &config.Config{Listen: "127.0.0.1:0", DataDir: dataDir, BackupKeyFile: bekFile, BackupKeep: 5}
			store, err := storage.Open(ctx, storage.Options{Path: cfg.DatabasePath()})
			if err != nil {
				t.Fatal(err)
			}
			defer store.Close()
			if _, err := db.Init(ctx, store, "0.53.0-test"); err != nil {
				t.Fatal(err)
			}
			instID := "inst_badver_0000000000000001"
			k1 := envelope.GenerateKey()
			c1, _ := envelope.NewCanary(k1, instID)
			c1Raw, _ := json.Marshal(c1)
			if err := store.Write(ctx, func(tx *storage.Tx) error {
				if err := query.New(tx).CreateInstallation(ctx, query.CreateInstallationParams{ID: instID, KekCanary: string(c1Raw)}); err != nil {
					return err
				}
				_, err := tx.ExecContext(ctx, tc.replaceSQL)
				return err
			}); err != nil {
				t.Fatal(err)
			}

			// Direct readMetadata check on a real checkpointed snapshot: MUST fail closed
			// (would have silently fallen back to installation.kek_canary under the old code).
			snapPath := filepath.Join(t.TempDir(), "snap.db")
			if _, err := store.Snapshot(ctx, snapPath, storage.Unpaced); err != nil {
				t.Fatal(err)
			}
			if _, err := readMetadata(ctx, snapPath); err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("readMetadata() err = %v, want substring %q", err, tc.wantErr)
			}

			// End-to-end backup Run check: MUST fail closed with the same root_kek_versions error.
			svc := New(Options{
				Config:   cfg,
				Store:    store,
				RootKEK:  k1,
				RootKeys: envelope.NewKeyRing(1, k1),
				SealRate: -1,
				Snapshot: storage.Unpaced,
			})
			if _, err := svc.Run(ctx); err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("svc.Run() err = %v, want fail-closed substring %q", err, tc.wantErr)
			}
		})
	}
}
