// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build linux

package daemon

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/varlatch/varlatch/go/lib/envelope"
	"github.com/varlatch/varlatch/go/lib/storage"
	"github.com/varlatch/varlatch/go/server/db/query"
	"github.com/varlatch/varlatch/go/server/kek"
	"github.com/varlatch/varlatch/go/server/write"
)

func TestStartRelabelsAndAdminKekRelabel(t *testing.T) {
	in := newInstall(t, "")
	// First start initializes installation (v1) and root_kek_versions (v1 active).
	r := start(t, in)
	r.stop(t)

	k2 := envelope.GenerateKey()
	now := time.Now().UnixMicro()
	var instID string
	withStore(t, in, func(ctx context.Context, w *write.Writer) {
		q := query.New(w.Store.Reader())
		row, err := q.GetInstallation(ctx)
		if err != nil {
			t.Fatal(err)
		}
		instID = row.ID
		c2, err := envelope.NewCanary(k2, instID)
		if err != nil {
			t.Fatal(err)
		}
		b2, _ := json.Marshal(c2)
		if err := w.Job(ctx, nil, func(ctx context.Context, tx *storage.Tx) error {
			tq := query.New(tx)
			if _, err := tq.UpdateRootKEKVersionState(ctx, query.UpdateRootKEKVersionStateParams{
				State: "retired", ActivatedAt: sql.NullInt64{Int64: now, Valid: true}, RetiredAt: sql.NullInt64{Int64: now, Valid: true}, Version: 1,
			}); err != nil {
				return err
			}
			if err := tq.InsertRootKEKVersion(ctx, query.InsertRootKEKVersionParams{
				Version: 2, Canary: string(b2), State: "active", CreatedAt: now, ActivatedAt: sql.NullInt64{Int64: now, Valid: true},
			}); err != nil {
				return err
			}
			if err := tq.SwitchInstallationRootKEK(ctx, query.SwitchInstallationRootKEKParams{KekCanary: string(b2), RootKekVersion: 2}); err != nil {
				return err
			}
			// Simulate an older release after rollback creating an org wrapped under v2 but labelled 1.
			_, env, err := envelope.WrapOrgKEK(k2, "org_after_rollback")
			if err != nil {
				return err
			}
			eb, _ := json.Marshal(env)
			return tq.InsertOrganization(ctx, query.InsertOrganizationParams{
				ID: "org_after_rollback", Slug: "after-rollback", Name: "After Rollback",
				WrappedOrgKek: sql.NullString{String: string(eb), Valid: true}, RootKekVersion: 1,
			})
		}); err != nil {
			t.Fatal(err)
		}
	})
	// Install v2 as root-kek.
	if err := os.WriteFile(in.kekFile, []byte(hex.EncodeToString(k2)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	// 1. Offline `admin kek relabel --json` relabels org_after_rollback from 1 -> 2.
	var out, errBuf bytes.Buffer
	code := Admin([]string{"kek", "relabel", "--json", "--config", in.conf}, &out, &errBuf)
	if code != ExitOK {
		t.Fatalf("admin kek relabel exited %d: out=%q err=%q", code, out.String(), errBuf.String())
	}
	var res kek.RelabelResult
	if err := json.Unmarshal(out.Bytes(), &res); err != nil {
		t.Fatalf("unmarshal relabel output: %v (%q)", err, out.String())
	}
	if res.Checked != 1 || len(res.Relabelled) != 1 || res.Relabelled[0].OrganizationID != "org_after_rollback" || res.Relabelled[0].ToVersion != 2 {
		t.Fatalf("unexpected relabel result: %+v", res)
	}

	// 2. Add another mislabelled org and verify start-time relabelling fixes it automatically.
	withStore(t, in, func(ctx context.Context, w *write.Writer) {
		_, env, err := envelope.WrapOrgKEK(k2, "org_start_relabel")
		if err != nil {
			t.Fatal(err)
		}
		eb, _ := json.Marshal(env)
		if err := w.Job(ctx, nil, func(ctx context.Context, tx *storage.Tx) error {
			return query.New(tx).InsertOrganization(ctx, query.InsertOrganizationParams{
				ID: "org_start_relabel", Slug: "start-relabel", Name: "Start Relabel",
				WrappedOrgKek: sql.NullString{String: string(eb), Valid: true}, RootKekVersion: 1,
			})
		}); err != nil {
			t.Fatal(err)
		}
	})

	r2 := start(t, in)
	// While daemon runs, `admin kek relabel` refuses (offline only).
	out.Reset()
	errBuf.Reset()
	if code := Admin([]string{"kek", "relabel", "--config", in.conf}, &out, &errBuf); code == ExitOK || !strings.Contains(errBuf.String(), "running") {
		t.Fatalf("relabel while running = %d, err=%q", code, errBuf.String())
	}
	r2.stop(t)

	// Confirm org_start_relabel was relabelled to version 2 at start.
	conn, err := sql.Open("sqlite", "file:"+filepath.Join(in.data, "varlatch.db")+"?mode=ro")
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	var ver int64
	if err := conn.QueryRow("SELECT root_kek_version FROM organizations WHERE id = 'org_start_relabel'").Scan(&ver); err != nil || ver != 2 {
		t.Fatalf("org_start_relabel root_kek_version = %d, err = %v", ver, err)
	}

	// 3. Unopenable org causes start to exit 78 naming the org id.
	kUnknown := envelope.GenerateKey()
	withStore(t, in, func(ctx context.Context, w *write.Writer) {
		_, env, err := envelope.WrapOrgKEK(kUnknown, "org_broken_kek")
		if err != nil {
			t.Fatal(err)
		}
		eb, _ := json.Marshal(env)
		if err := w.Job(ctx, nil, func(ctx context.Context, tx *storage.Tx) error {
			return query.New(tx).InsertOrganization(ctx, query.InsertOrganizationParams{
				ID: "org_broken_kek", Slug: "broken-kek", Name: "Broken",
				WrappedOrgKek: sql.NullString{String: string(eb), Valid: true}, RootKekVersion: 2,
			})
		}); err != nil {
			t.Fatal(err)
		}
	})
	var serveErr bytes.Buffer
	if code := Serve(Options{ConfigPath: in.conf, Stderr: &serveErr}); code != ExitConfig || !strings.Contains(serveErr.String(), "org_broken_kek") {
		t.Fatalf("unopenable org start = %d, stderr=%q; want exit 78 naming org_broken_kek", code, serveErr.String())
	}
}

func TestStartWithValidNextKeyAndUnreadableStrayNext(t *testing.T) {
	in := newInstall(t, "")
	r := start(t, in)
	r.stop(t)

	// 1. Daemon starts cleanly when idle with a valid pending root-kek-next.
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
		c2, err := envelope.NewCanary(k2, inst.ID)
		if err != nil {
			t.Fatal(err)
		}
		b2, _ := json.Marshal(c2)
		if err := w.Job(ctx, nil, func(ctx context.Context, tx *storage.Tx) error {
			return query.New(tx).InsertRootKEKVersion(ctx, query.InsertRootKEKVersionParams{
				Version: 2, Canary: string(b2), State: "pending", CreatedAt: time.Now().UnixMicro(),
			})
		}); err != nil {
			t.Fatal(err)
		}
	})
	r2 := start(t, in)
	r2.stop(t)

	// 2. Non-regular stray root-kek-next (directory) warns and does NOT stop serve while idle.
	_ = os.Remove(nextPath)
	if err := os.Mkdir(nextPath, 0o700); err != nil {
		t.Fatal(err)
	}
	r3 := start(t, in)
	r3.stop(t)
	if !strings.Contains(r3.stderr.String(), "root-kek-next") {
		t.Fatalf("expected warning about unreadable root-kek-next, got %q", r3.stderr.String())
	}
}
