// SPDX-License-Identifier: AGPL-3.0-or-later

package kek

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/varlatch/varlatch/go/lib/envelope"
	"github.com/varlatch/varlatch/go/lib/storage"
	"github.com/varlatch/varlatch/go/server/db"
	"github.com/varlatch/varlatch/go/server/db/query"
)

func openTestDB(t *testing.T) (*storage.DB, string, []byte) {
	t.Helper()
	ctx := context.Background()
	store, err := storage.Open(ctx, storage.Options{Path: filepath.Join(t.TempDir(), "varlatch.db")})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	if _, err := db.Init(ctx, store, "0.53.0-test"); err != nil {
		t.Fatal(err)
	}
	instID := "inst_test0000000000000000000001"
	k1 := envelope.GenerateKey()
	c1, err := envelope.NewCanary(k1, instID)
	if err != nil {
		t.Fatal(err)
	}
	b1, _ := json.Marshal(c1)
	now := time.Date(2026, 12, 2, 12, 0, 0, 0, time.UTC).UnixMicro()
	if err := store.Write(ctx, func(tx *storage.Tx) error {
		q := query.New(tx)
		if err := q.CreateInstallation(ctx, query.CreateInstallationParams{ID: instID, KekCanary: string(b1)}); err != nil {
			return err
		}
		return q.InsertRootKEKVersion(ctx, query.InsertRootKEKVersionParams{
			Version: 1, Canary: string(b1), State: "active", CreatedAt: now,
			ActivatedAt: sql.NullInt64{Int64: now, Valid: true},
		})
	}); err != nil {
		t.Fatal(err)
	}
	return store, instID, k1
}

func addVersion(t *testing.T, store *storage.DB, instID string, version int64, key []byte, state string) string {
	t.Helper()
	ctx := context.Background()
	c, err := envelope.NewCanary(key, instID)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(c)
	now := time.Date(2026, 12, 2, 12, 0, 0, 0, time.UTC).UnixMicro()
	var activated, retired sql.NullInt64
	if state == "active" || state == "retired" {
		activated = sql.NullInt64{Int64: now, Valid: true}
	}
	if state == "retired" {
		retired = sql.NullInt64{Int64: now, Valid: true}
	}
	if err := store.Write(ctx, func(tx *storage.Tx) error {
		return query.New(tx).InsertRootKEKVersion(ctx, query.InsertRootKEKVersionParams{
			Version: version, Canary: string(b), State: state, CreatedAt: now, ActivatedAt: activated, RetiredAt: retired,
		})
	}); err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestLoadStatesAndErrors(t *testing.T) {
	ctx := context.Background()
	t.Run("never rotated wrong key preserves ADR-0019 message", func(t *testing.T) {
		store, _, _ := openTestDB(t)
		wrong := envelope.GenerateKey()
		_, err := Load(ctx, store.Reader(), KeyFile{Present: true, Key: wrong}, KeyFile{})
		var cerr *LoadConfigError
		if !errors.As(err, &cerr) || !strings.Contains(cerr.Error(), "does not open this installation's canary") {
			t.Fatalf("err = %v, want ADR-0019 canary message", err)
		}
	})

	t.Run("idle with stray root-kek-next warns and serves under active", func(t *testing.T) {
		store, _, k1 := openTestDB(t)
		stray := envelope.GenerateKey()
		res, err := Load(ctx, store.Reader(), KeyFile{Present: true, Key: k1}, KeyFile{Present: true, Key: stray})
		if err != nil {
			t.Fatal(err)
		}
		if !res.StrayNext || !res.NextWrong || !slices.Equal(res.Ring.LoadedVersions(), []int64{1}) || len(res.Warnings) == 0 {
			t.Fatalf("unexpected result: %+v", res)
		}
	})

	t.Run("idle with pending row and missing or wrong next warns and serves under active", func(t *testing.T) {
		store, instID, k1 := openTestDB(t)
		k2 := envelope.GenerateKey()
		addVersion(t, store, instID, 2, k2, "pending")

		// Missing next.
		res, err := Load(ctx, store.Reader(), KeyFile{Present: true, Key: k1}, KeyFile{})
		if err != nil {
			t.Fatal(err)
		}
		if !slices.Equal(res.Ring.LoadedVersions(), []int64{1}) || len(res.Warnings) == 0 {
			t.Fatalf("missing next: %+v", res)
		}
		// Wrong next.
		wrong := envelope.GenerateKey()
		res, err = Load(ctx, store.Reader(), KeyFile{Present: true, Key: k1}, KeyFile{Present: true, Key: wrong})
		if err != nil {
			t.Fatal(err)
		}
		if !res.NextWrong || !slices.Equal(res.Ring.LoadedVersions(), []int64{1}) || len(res.Warnings) == 0 {
			t.Fatalf("wrong next: %+v", res)
		}
		// Valid next.
		res, err = Load(ctx, store.Reader(), KeyFile{Present: true, Key: k1}, KeyFile{Present: true, Key: k2})
		if err != nil {
			t.Fatal(err)
		}
		if !slices.Equal(res.Ring.LoadedVersions(), []int64{1, 2}) || len(res.Warnings) != 0 {
			t.Fatalf("valid next: %+v", res)
		}
	})

	t.Run("rewrapping verifying and aborting require both keys", func(t *testing.T) {
		for _, tc := range []struct {
			name     string
			instSt   string
			verSt    string
			wantWord string
		}{
			{"rewrapping", "rewrapping", "pending", "rewrapping"},
			{"verifying", "verifying", "pending", "verifying"},
			{"aborting", "rewrapping", "aborting", "aborting"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				store, instID, k1 := openTestDB(t)
				k2 := envelope.GenerateKey()
				addVersion(t, store, instID, 2, k2, tc.verSt)
				if err := store.Write(ctx, func(tx *storage.Tx) error {
					return query.New(tx).UpdateInstallationRotationState(ctx, tc.instSt)
				}); err != nil {
					t.Fatal(err)
				}
				// Missing next -> LoadConfigError naming state & status command.
				_, err := Load(ctx, store.Reader(), KeyFile{Present: true, Key: k1}, KeyFile{})
				var cerr *LoadConfigError
				if !errors.As(err, &cerr) || !strings.Contains(cerr.Error(), tc.wantWord) || !strings.Contains(cerr.Error(), "rotate status") {
					t.Fatalf("missing next: got %v, want state %q", err, tc.wantWord)
				}
				// Both keys -> succeeds with both loaded.
				res, err := Load(ctx, store.Reader(), KeyFile{Present: true, Key: k1}, KeyFile{Present: true, Key: k2})
				if err != nil {
					t.Fatal(err)
				}
				if !slices.Equal(res.Ring.LoadedVersions(), []int64{1, 2}) {
					t.Fatalf("loaded = %v, want [1 2]", res.Ring.LoadedVersions())
				}
			})
		}
	})

	t.Run("after switch before finish: active from next, retired in primary, or missing next gives retired message", func(t *testing.T) {
		store, instID, k1 := openTestDB(t)
		k2 := envelope.GenerateKey()
		c2 := addVersion(t, store, instID, 2, k2, "active")
		now := time.Date(2026, 12, 2, 12, 0, 0, 0, time.UTC).UnixMicro()
		if err := store.Write(ctx, func(tx *storage.Tx) error {
			q := query.New(tx)
			if _, err := q.UpdateRootKEKVersionState(ctx, query.UpdateRootKEKVersionStateParams{
				State: "retired", ActivatedAt: sql.NullInt64{Int64: now, Valid: true}, RetiredAt: sql.NullInt64{Int64: now, Valid: true}, Version: 1,
			}); err != nil {
				return err
			}
			return q.SwitchInstallationRootKEK(ctx, query.SwitchInstallationRootKEKParams{KekCanary: c2, RootKekVersion: 2})
		}); err != nil {
			t.Fatal(err)
		}

		// Both files present (root-kek=v1, root-kek-next=v2): serves under v2 with v1 retired for HMACs.
		res, err := Load(ctx, store.Reader(), KeyFile{Present: true, Key: k1}, KeyFile{Present: true, Key: k2})
		if err != nil {
			t.Fatal(err)
		}
		if !res.ActiveFromNext || res.Ring.Rotation().Active != 2 || res.Ring.Rotation().Retired != 1 {
			t.Fatalf("after switch: %+v / %+v", res, res.Ring.Rotation())
		}
		// Finish (a) crash: both files hold v2.
		res, err = Load(ctx, store.Reader(), KeyFile{Present: true, Key: k2}, KeyFile{Present: true, Key: k2})
		if err != nil {
			t.Fatal(err)
		}
		if res.ActiveFromNext || !res.LeftoverNext || !slices.Equal(res.Ring.LoadedVersions(), []int64{2}) {
			t.Fatalf("finish (a) crash: %+v", res)
		}
		// Missing root-kek-next while root-kek still has retired v1: exact retired error naming date and commands.
		_, err = Load(ctx, store.Reader(), KeyFile{Present: true, Key: k1}, KeyFile{})
		var cerr *LoadConfigError
		if !errors.As(err, &cerr) || !strings.Contains(cerr.Error(), "retired by a rotation on 2026-12-02") || !strings.Contains(cerr.Error(), "rotate finish") {
			t.Fatalf("retired primary without next: got %v", err)
		}
	})
}

func TestRelabel(t *testing.T) {
	ctx := context.Background()
	store, instID, _ := openTestDB(t)
	k2 := envelope.GenerateKey()
	k3 := envelope.GenerateKey()
	c2 := addVersion(t, store, instID, 2, k2, "active")
	now := time.Now().UnixMicro()

	// Switch installation to v2.
	if err := store.Write(ctx, func(tx *storage.Tx) error {
		q := query.New(tx)
		_, _ = q.UpdateRootKEKVersionState(ctx, query.UpdateRootKEKVersionStateParams{
			State: "retired", ActivatedAt: sql.NullInt64{Int64: now, Valid: true}, RetiredAt: sql.NullInt64{Int64: now, Valid: true}, Version: 1,
		})
		return q.SwitchInstallationRootKEK(ctx, query.SwitchInstallationRootKEKParams{KekCanary: c2, RootKekVersion: 2})
	}); err != nil {
		t.Fatal(err)
	}

	insertOrg := func(id string, wrapKey []byte, label int64, destroyed bool) {
		t.Helper()
		if err := store.Write(ctx, func(tx *storage.Tx) error {
			if destroyed {
				_, err := tx.ExecContext(ctx,
					"INSERT INTO organizations (id, slug, name, wrapped_org_kek, deleted_at, org_kek_destroyed_at, root_kek_version) VALUES (?, ?, ?, NULL, ?, ?, ?)",
					id, id, id, now, now, label)
				return err
			}
			_, env, err := envelope.WrapOrgKEK(wrapKey, id)
			if err != nil {
				return err
			}
			b, _ := json.Marshal(env)
			return query.New(tx).InsertOrganization(ctx, query.InsertOrganizationParams{
				ID: id, Slug: id, Name: id, WrappedOrgKek: sql.NullString{String: string(b), Valid: true}, RootKekVersion: label,
			})
		}); err != nil {
			t.Fatal(err)
		}
	}

	// org_ok: wrapped under v2, labelled 2.
	insertOrg("org_ok", k2, 2, false)
	// org_mislabelled: created by an older release after rollback, wrapped under v2, labelled 1 (not loaded!).
	insertOrg("org_mislabelled", k2, 1, false)
	// org_destroyed: destroyed KEK, labelled 1 (must be skipped).
	insertOrg("org_destroyed", nil, 1, true)

	ring := envelope.NewKeyRing(2, k2)
	res, err := Relabel(ctx, store, ring)
	if err != nil {
		t.Fatal(err)
	}
	if res.Checked != 2 || res.Skipped != 1 || len(res.Relabelled) != 1 {
		t.Fatalf("Relabel = %+v", res)
	}
	if r := res.Relabelled[0]; r.OrganizationID != "org_mislabelled" || r.FromVersion != 1 || r.ToVersion != 2 {
		t.Fatalf("unexpected relabel entry: %+v", r)
	}
	// Verify DB row and audit event.
	var gotVer int64
	if err := store.Reader().QueryRowContext(ctx, "SELECT root_kek_version FROM organizations WHERE id = 'org_mislabelled'").Scan(&gotVer); err != nil || gotVer != 2 {
		t.Fatalf("org_mislabelled root_kek_version = %d, err = %v", gotVer, err)
	}
	var meta string
	if err := store.Reader().QueryRowContext(ctx, "SELECT metadata FROM audit_events WHERE event_type = ?", RelabelEvent).Scan(&meta); err != nil {
		t.Fatalf("audit event missing: %v", err)
	}
	if !strings.Contains(meta, `"organizationId":"org_mislabelled"`) || !strings.Contains(meta, `"fromVersion":1`) || !strings.Contains(meta, `"toVersion":2`) {
		t.Fatalf("unexpected audit metadata: %s", meta)
	}

	// Second run is a no-op.
	res2, err := Relabel(ctx, store, ring)
	if err != nil || len(res2.Relabelled) != 0 {
		t.Fatalf("second Relabel = %+v, %v", res2, err)
	}

	// Unopenable org (wrapped under k3, not loaded) returns UnopenableError naming org ID and next steps.
	insertOrg("org_unopenable", k3, 2, false)
	_, err = Relabel(ctx, store, ring)
	var uerr *UnopenableError
	if !errors.As(err, &uerr) || !slices.Equal(uerr.OrganizationIDs, []string{"org_unopenable"}) {
		t.Fatalf("unopenable err = %v, want UnopenableError([org_unopenable])", err)
	}
	if !strings.Contains(err.Error(), "admin kek verify") {
		t.Fatalf("UnopenableError should name next step: %q", err.Error())
	}
}

func TestRelabelTrialOpensWhenLabelVersionIsLoadedButWrong(t *testing.T) {
	ctx := context.Background()
	store, instID, k1 := openTestDB(t)
	k2 := envelope.GenerateKey()
	addVersion(t, store, instID, 2, k2, "active")

	// org_wrong_loaded: wrapped under k2, but labelled 1 — and BOTH v1 and v2 are loaded in ring!
	_, env, err := envelope.WrapOrgKEK(k2, "org_wrong_loaded")
	if err != nil {
		t.Fatal(err)
	}
	eb, _ := json.Marshal(env)
	if err := store.Write(ctx, func(tx *storage.Tx) error {
		return query.New(tx).InsertOrganization(ctx, query.InsertOrganizationParams{
			ID: "org_wrong_loaded", Slug: "wrong-loaded", Name: "Wrong Loaded",
			WrappedOrgKek: sql.NullString{String: string(eb), Valid: true}, RootKekVersion: 1,
		})
	}); err != nil {
		t.Fatal(err)
	}

	ring := envelope.NewKeyRing(2, k2)
	ring.SetKey(1, k1)
	res, err := Relabel(ctx, store, ring)
	if err != nil {
		t.Fatalf("Relabel: %v", err)
	}
	if len(res.Relabelled) != 1 || res.Relabelled[0].OrganizationID != "org_wrong_loaded" || res.Relabelled[0].FromVersion != 1 || res.Relabelled[0].ToVersion != 2 {
		t.Fatalf("unexpected relabel result: %+v", res)
	}
}

func TestLoadUnreadableNextSwappedFilesAndIdleAborting(t *testing.T) {
	ctx := context.Background()
	readErr := errors.New("permission denied")

	t.Run("unreadable root-kek-next in idle is ignored with warning", func(t *testing.T) {
		store, _, k1 := openTestDB(t)
		res, err := Load(ctx, store.Reader(),
			KeyFile{Path: "/etc/varlatch/root-kek", Present: true, Key: k1},
			KeyFile{Path: "/etc/varlatch/root-kek-next", Present: true, ReadErr: readErr},
		)
		if err != nil {
			t.Fatalf("expected idle start to succeed with unreadable stray root-kek-next, got %v", err)
		}
		if !res.StrayNext || !res.NextWrong || len(res.Warnings) == 0 {
			t.Fatalf("expected StrayNext+NextWrong+warning, got %+v", res)
		}
	})

	t.Run("unreadable root-kek-next in idle with pending warns and serves under active", func(t *testing.T) {
		store, instID, k1 := openTestDB(t)
		k2 := envelope.GenerateKey()
		addVersion(t, store, instID, 2, k2, "pending")
		res, err := Load(ctx, store.Reader(),
			KeyFile{Path: "/etc/varlatch/root-kek", Present: true, Key: k1},
			KeyFile{Path: "/etc/varlatch/root-kek-next", Present: true, ReadErr: readErr},
		)
		if err != nil {
			t.Fatalf("expected pending start to succeed with unreadable root-kek-next, got %v", err)
		}
		if !res.NextWrong || len(res.Warnings) == 0 {
			t.Fatalf("expected NextWrong+warning, got %+v", res)
		}
	})

	t.Run("unreadable root-kek-next when state needs both fails with LoadConfigError", func(t *testing.T) {
		store, instID, k1 := openTestDB(t)
		k2 := envelope.GenerateKey()
		addVersion(t, store, instID, 2, k2, "pending")
		if err := store.Write(ctx, func(tx *storage.Tx) error {
			return query.New(tx).UpdateInstallationRotationState(ctx, "rewrapping")
		}); err != nil {
			t.Fatal(err)
		}
		_, err := Load(ctx, store.Reader(),
			KeyFile{Path: "/etc/varlatch/root-kek", Present: true, Key: k1},
			KeyFile{Path: "/etc/varlatch/root-kek-next", Present: true, ReadErr: readErr},
		)
		var cerr *LoadConfigError
		if !errors.As(err, &cerr) || !strings.Contains(cerr.Error(), "permission denied") {
			t.Fatalf("expected LoadConfigError naming read error, got %v", err)
		}
	})

	t.Run("swapped files during rewrapping still load both versions", func(t *testing.T) {
		store, instID, k1 := openTestDB(t)
		k2 := envelope.GenerateKey()
		addVersion(t, store, instID, 2, k2, "pending")
		if err := store.Write(ctx, func(tx *storage.Tx) error {
			return query.New(tx).UpdateInstallationRotationState(ctx, "rewrapping")
		}); err != nil {
			t.Fatal(err)
		}
		// root-kek holds pending v2, root-kek-next holds active v1.
		res, err := Load(ctx, store.Reader(),
			KeyFile{Path: "/etc/varlatch/root-kek", Present: true, Key: k2},
			KeyFile{Path: "/etc/varlatch/root-kek-next", Present: true, Key: k1},
		)
		if err != nil {
			t.Fatalf("swapped files Load failed: %v", err)
		}
		if !res.ActiveFromNext || !slices.Equal(res.Ring.LoadedVersions(), []int64{1, 2}) {
			t.Fatalf("unexpected swapped files result: %+v", res)
		}
	})

	t.Run("idle installation with aborting row requires both keys", func(t *testing.T) {
		store, instID, k1 := openTestDB(t)
		k2 := envelope.GenerateKey()
		addVersion(t, store, instID, 2, k2, "aborting")
		// Missing next must fail even though installation.key_rotation_state is idle.
		if _, err := Load(ctx, store.Reader(), KeyFile{Path: "/etc/varlatch/root-kek", Present: true, Key: k1}, KeyFile{}); err == nil {
			t.Fatal("expected idle+aborting without next key to fail")
		}
		// With both keys, loads both with Aborting=true.
		res, err := Load(ctx, store.Reader(),
			KeyFile{Path: "/etc/varlatch/root-kek", Present: true, Key: k1},
			KeyFile{Path: "/etc/varlatch/root-kek-next", Present: true, Key: k2},
		)
		if err != nil {
			t.Fatalf("idle+aborting with both keys failed: %v", err)
		}
		if !res.Ring.Rotation().Aborting || !slices.Equal(res.Ring.LoadedVersions(), []int64{1, 2}) {
			t.Fatalf("unexpected idle+aborting rotation state: %+v", res.Ring.Rotation())
		}
	})
}
