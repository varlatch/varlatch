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
	"testing"
	"time"

	"github.com/varlatch/varlatch/go/lib/envelope"
	"github.com/varlatch/varlatch/go/lib/keyenv"
	"github.com/varlatch/varlatch/go/lib/storage"
	"github.com/varlatch/varlatch/go/server/backups"
	"github.com/varlatch/varlatch/go/server/config"
	"github.com/varlatch/varlatch/go/server/custody"
	"github.com/varlatch/varlatch/go/server/db/query"
	"github.com/varlatch/varlatch/go/server/kek"
	"github.com/varlatch/varlatch/go/server/write"
)

// TestRollbackTo0520AndRelabelWindow tests ADR-0066 1e:
//   - upgrade schema 9 -> 10 in image mode (using schemastart's previousSchema helper);
//   - rotate to version 2 and finish;
//   - simulate rollback to 0.52.0 creating an Organization wrapped under k2
//     with default root_kek_version = 1;
//   - verify backups refuse with ErrRewraps;
//   - verify starting a rotation-aware release (or running offline `admin kek relabel`)
//     relabels it 1 -> 2 and backups succeed again.
func TestRollbackTo0520AndRelabelWindow(t *testing.T) {
	ctx := context.Background()
	bekFile := filepath.Join(t.TempDir(), "backup-key")
	if err := os.WriteFile(bekFile, []byte(hex.EncodeToString(envelope.GenerateKey())+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	in := newInstall(t, "backup_key_file = "+bekFile+"\n")
	r := start(t, in)
	r.stop(t)

	// Prove schema 10 rolls back cleanly to schema 9 (0.52.0) and upgrades back
	// to schema 10 at image start.
	previousSchema(t, in)
	t.Setenv(keyenv.ImageMarker, "1")
	r = start(t, in)
	assertReadyz(t, r.addr)
	r.stop(t)

	// Rotate from v1 to v2 and finish.
	k1 := readKeyHex(t, in.kekFile)
	k2 := envelope.GenerateKey()
	nextPath := filepath.Join(filepath.Dir(in.kekFile), "root-kek-next")
	if err := os.WriteFile(nextPath, []byte(hex.EncodeToString(k2)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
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
	})
	_ = os.WriteFile(in.kekFile, []byte(hex.EncodeToString(k2)+"\n"), 0o600)
	_ = os.Remove(nextPath)

	// Simulate 0.52.0 after rollback creating an Organization wrapped under k2
	// (the one key it knows) with column default root_kek_version = 1.
	withStore(t, in, func(ctx context.Context, w *write.Writer) {
		_, env, err := envelope.WrapOrgKEK(k2, "org_0520")
		if err != nil {
			t.Fatal(err)
		}
		eb, _ := json.Marshal(env)
		if err := w.Job(ctx, nil, func(ctx context.Context, tx *storage.Tx) error {
			_, err := tx.ExecContext(ctx,
				`INSERT INTO organizations (id, slug, name, wrapped_org_kek) VALUES ('org_0520', 'org-0520', 'Created By 0.52.0', ?)`,
				string(eb))
			return err
		}); err != nil {
			t.Fatal(err)
		}
	})

	// 0.52.0's backup check sees root_kek_version (1) != installation (2) and refuses with ErrRewraps!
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

	// Starting the rotation-aware release relabels org_0520 from 1 -> 2, and backups work again!
	r = start(t, in)
	assertReadyz(t, r.addr)
	var out, errBuf bytes.Buffer
	if code := Admin([]string{"backup", "run", "--config", in.conf}, &out, &errBuf); code != ExitOK {
		t.Fatalf("backup run after relabel failed: %d out=%q err=%q", code, out.String(), errBuf.String())
	}
	r.stop(t)
}

func TestUpgradeAndSchemaGuardsDuringOpenRotationAndCustodyRestoreVersion(t *testing.T) {
	in := newInstall(t, "")
	r := start(t, in)
	r.stop(t)

	k1 := readKeyHex(t, in.kekFile)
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

	// 1. admin schema upgrade MUST refuse while pending rotation is open.
	var out, errBuf bytes.Buffer
	if code := Admin([]string{"schema", "upgrade", "--config", in.conf}, &out, &errBuf); code == ExitOK || !strings.Contains(errBuf.String(), "rotate status") {
		t.Fatalf("schema upgrade during pending rotation = %d err=%q", code, errBuf.String())
	}

	// 2. admin schema status --json reports keyRotationOpen: true.
	out.Reset()
	errBuf.Reset()
	if code := Admin([]string{"schema", "status", "--json", "--config", in.conf}, &out, &errBuf); code != ExitOK {
		t.Fatalf("schema status = %d err=%q", code, errBuf.String())
	}
	var st struct {
		KeyRotationOpen bool `json:"keyRotationOpen"`
	}
	if err := json.Unmarshal(out.Bytes(), &st); err != nil || !st.KeyRotationOpen {
		t.Fatalf("expected keyRotationOpen=true in schema status: %s", out.String())
	}

	// 3. admin kek restore verifies a pending key (k2) against root_kek_versions!
	blob, err := custody.Export(k2, "passphrase-for-test-only")
	if err != nil {
		t.Fatal(err)
	}
	blobPath := filepath.Join(t.TempDir(), "v2.json")
	blobBytes, _ := json.Marshal(blob)
	_ = os.WriteFile(blobPath, blobBytes, 0o600)
	passFile := filepath.Join(t.TempDir(), "pass")
	_ = os.WriteFile(passFile, []byte("passphrase-for-test-only\n"), 0o600)
	restoredPath := filepath.Join(t.TempDir(), "restored-v2")
	out.Reset()
	errBuf.Reset()
	if code := Admin([]string{"kek", "restore", "--in", blobPath, "--out", restoredPath, "--passphrase-file", passFile, "--config", in.conf}, &out, &errBuf); code != ExitOK {
		t.Fatalf("admin kek restore of pending v2 failed: %d out=%q err=%q", code, out.String(), errBuf.String())
	}
	if !strings.Contains(out.String(), "version 2") {
		t.Fatalf("expected restore output to name version 2: %q", out.String())
	}

	// 4. Image schemaAtStart refuses schema upgrade when a stray root-kek-next exists.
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
	_ = k1
}
