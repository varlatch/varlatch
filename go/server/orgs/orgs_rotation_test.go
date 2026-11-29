// SPDX-License-Identifier: AGPL-3.0-or-later

package orgs

import (
	"context"
	"database/sql"
	"encoding/json"
	"path/filepath"
	"testing"
	"time"

	"github.com/varlatch/varlatch/go/lib/envelope"
	"github.com/varlatch/varlatch/go/lib/storage"
	"github.com/varlatch/varlatch/go/server/db"
	"github.com/varlatch/varlatch/go/server/db/query"
	"github.com/varlatch/varlatch/go/server/write"
)

// ADR-0066 1e: every new Organization gets its root_kek_version set explicitly:
// active while idle (with or without a pending row), pending while rewrapping
// or verifying forward, and active while aborting.
func TestCreateOrganizationRootKEKVersionByState(t *testing.T) {
	ctx := context.Background()
	store, err := storage.Open(ctx, storage.Options{Path: filepath.Join(t.TempDir(), "varlatch.db")})
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	if _, err := db.Init(ctx, store, "0.53.0-test"); err != nil {
		t.Fatal(err)
	}
	instID := "inst_orgsrot0000000000000000001"
	k1 := envelope.GenerateKey()
	k2 := envelope.GenerateKey()
	c1, _ := envelope.NewCanary(k1, instID)
	c2, _ := envelope.NewCanary(k2, instID)
	b1, _ := json.Marshal(c1)
	b2, _ := json.Marshal(c2)
	now := time.Now().UnixMicro()

	if err := store.Write(ctx, func(tx *storage.Tx) error {
		q := query.New(tx)
		if err := q.CreateInstallation(ctx, query.CreateInstallationParams{ID: instID, KekCanary: string(b1)}); err != nil {
			return err
		}
		if err := q.InsertRootKEKVersion(ctx, query.InsertRootKEKVersionParams{
			Version: 1, Canary: string(b1), State: "active", CreatedAt: now,
			ActivatedAt: sql.NullInt64{Int64: now, Valid: true},
		}); err != nil {
			return err
		}
		return q.CreateIdentity(ctx, query.CreateIdentityParams{ID: "idn_alice", Kind: "human", Name: "Alice"})
	}); err != nil {
		t.Fatal(err)
	}

	ring := envelope.NewKeyRing(1, k1)
	ring.SetKey(2, k2)
	w := &write.Writer{Store: store, Gates: write.NewGates()}

	checkCreate := func(slug string, wantVer int64, wantKey []byte) {
		t.Helper()
		o, err := CreateWithKeys(ctx, w, ring, "idn_alice", slug, "Org "+slug)
		if err != nil {
			t.Fatalf("%s: CreateWithKeys: %v", slug, err)
		}
		row, err := query.New(store.Reader()).RetrievalOrganization(ctx, o.ID)
		if err != nil {
			t.Fatalf("%s: read org: %v", slug, err)
		}
		if row.RootKekVersion != wantVer {
			t.Fatalf("%s: root_kek_version = %d, want %d", slug, row.RootKekVersion, wantVer)
		}
		var env envelope.Envelope
		if err := json.Unmarshal([]byte(row.WrappedOrgKek.String), &env); err != nil {
			t.Fatal(err)
		}
		orgKEK, err := envelope.UnwrapOrgKEK(wantKey, env, o.ID)
		if err != nil || len(orgKEK) != envelope.KeySize {
			t.Fatalf("%s: org KEK did not open with expected v%d key: %v", slug, wantVer, err)
		}
	}

	// 1. idle, no pending row -> v1.
	checkCreate("org-idle", 1, k1)

	// 2. idle, with pending row v2 -> v1.
	if err := store.Write(ctx, func(tx *storage.Tx) error {
		return query.New(tx).InsertRootKEKVersion(ctx, query.InsertRootKEKVersionParams{
			Version: 2, Canary: string(b2), State: "pending", CreatedAt: now,
		})
	}); err != nil {
		t.Fatal(err)
	}
	checkCreate("org-idle-pending", 1, k1)

	// 3. rewrapping forward -> v2.
	if err := store.Write(ctx, func(tx *storage.Tx) error {
		return query.New(tx).UpdateInstallationRotationState(ctx, "rewrapping")
	}); err != nil {
		t.Fatal(err)
	}
	checkCreate("org-rewrapping", 2, k2)

	// 4. verifying forward -> v2.
	if err := store.Write(ctx, func(tx *storage.Tx) error {
		return query.New(tx).UpdateInstallationRotationState(ctx, "verifying")
	}); err != nil {
		t.Fatal(err)
	}
	checkCreate("org-verifying", 2, k2)

	// 5. aborting (rewrapping back) -> v1.
	if err := store.Write(ctx, func(tx *storage.Tx) error {
		q := query.New(tx)
		if _, err := q.UpdateRootKEKVersionState(ctx, query.UpdateRootKEKVersionStateParams{State: "aborting", Version: 2}); err != nil {
			return err
		}
		return q.UpdateInstallationRotationState(ctx, "rewrapping")
	}); err != nil {
		t.Fatal(err)
	}
	checkCreate("org-aborting", 1, k1)
}
