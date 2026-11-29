// SPDX-License-Identifier: AGPL-3.0-or-later

package backups

import (
	"context"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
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
	if _, err := svc.Run(ctx); err != nil {
		t.Fatalf("backup during idle+pending failed: %v", err)
	}

	// 3. During rewrapping, backup MUST refuse with ErrRotation.
	stopErr := errors.New("pause")
	eng := &kek.Engine{
		Writer:           w,
		RootKeys:         ring,
		AfterStartRewrap: func() error { return stopErr },
	}
	if _, err := eng.Run(ctx, nil); !errors.Is(err, stopErr) {
		t.Fatalf("expected pause in rewrapping, got %v", err)
	}
	if _, err := svc.Run(ctx); !errors.Is(err, ErrRotation) {
		t.Fatalf("backup during rewrapping = %v, want ErrRotation", err)
	}

	// 4. During verifying, backup MUST refuse with ErrRotation.
	eng2 := &kek.Engine{
		Writer:           w,
		RootKeys:         ring,
		AfterVerifyState: func() error { return stopErr },
	}
	if _, err := eng2.Run(ctx, nil); !errors.Is(err, stopErr) {
		t.Fatalf("expected pause in verifying, got %v", err)
	}
	if _, err := svc.Run(ctx); !errors.Is(err, ErrRotation) {
		t.Fatalf("backup during verifying = %v, want ErrRotation", err)
	}

	// 5. Complete switch to v2 (k1 still retired in ring, before finish!).
	if _, err := (&kek.Engine{Writer: w, RootKeys: ring}).Run(ctx, nil); err != nil {
		t.Fatalf("switch to v2 failed: %v", err)
	}

	// 6. Backup right after switch succeeds under v2 (using RootKeys, even though Options.RootKEK was k1!).
	resV2, err := svc.Run(ctx)
	if err != nil {
		t.Fatalf("backup after switch under v2 failed: %v", err)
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
