// SPDX-License-Identifier: AGPL-3.0-or-later

package kek

import (
	"context"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/varlatch/varlatch/go/lib/envelope"
	"github.com/varlatch/varlatch/go/lib/storage"
	"github.com/varlatch/varlatch/go/server/custody"
	"github.com/varlatch/varlatch/go/server/db/query"
	"github.com/varlatch/varlatch/go/server/write"
)

func openTestStore(t *testing.T) (*storage.DB, []byte, string) {
	t.Helper()
	store, instID, k1 := openTestDB(t)
	return store, k1, instID
}

func writeKeyFile(t *testing.T, path string, key []byte) {
	t.Helper()
	if err := os.WriteFile(path, []byte(hex.EncodeToString(key)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
}

func testWriter(t *testing.T, store *storage.DB) *write.Writer {
	t.Helper()
	return &write.Writer{Store: store, Gates: &write.Gates{}}
}

func makeCanaryJSON(t *testing.T, key []byte, instID string) string {
	t.Helper()
	c, err := envelope.NewCanary(key, instID)
	if err != nil {
		t.Fatal(err)
	}
	b, err := json.Marshal(c)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func insertOrgWithValue(t *testing.T, store *storage.DB, key []byte, ver int64, orgID, slug string) (orgKEK []byte, valueEnv envelope.EncryptedValue) {
	t.Helper()
	ctx := context.Background()
	k, wrapped, err := envelope.WrapOrgKEK(key, orgID)
	if err != nil {
		t.Fatal(err)
	}
	wb, err := json.Marshal(wrapped)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Write(ctx, func(tx *storage.Tx) error {
		return query.New(tx).InsertOrganization(ctx, query.InsertOrganizationParams{
			ID:             orgID,
			Slug:           slug,
			Name:           slug,
			WrappedOrgKek:  sql.NullString{String: string(wb), Valid: true},
			RootKekVersion: ver,
		})
	}); err != nil {
		t.Fatal(err)
	}
	ev, err := envelope.EncryptValue(k, orgID, "val_1", "ver_1", []byte("secret-payload-"+orgID))
	if err != nil {
		t.Fatal(err)
	}
	return k, ev
}

func insertDestroyedOrg(t *testing.T, store *storage.DB, ver int64, orgID, slug string) {
	t.Helper()
	ctx := context.Background()
	if err := store.Write(ctx, func(tx *storage.Tx) error {
		now := time.Now().UnixMicro()
		_, err := tx.ExecContext(ctx,
			`INSERT INTO organizations (id, slug, name, wrapped_org_kek, org_kek_destroyed_at, deleted_at, root_kek_version) VALUES (?, ?, ?, NULL, ?, ?, ?)`,
			orgID, slug, slug, now, now, ver)
		return err
	}); err != nil {
		t.Fatal(err)
	}
}

func TestRotationFullLifecycleAndPostFinishIsolation(t *testing.T) {
	ctx := context.Background()
	store, k1, instID := openTestStore(t)
	w := testWriter(t, store)

	// Seed 2 live orgs + 1 destroyed org + 1 signing key + 1 draining audit export.
	_, ev1 := insertOrgWithValue(t, store, k1, 1, "org_a", "org-a")
	_, ev2 := insertOrgWithValue(t, store, k1, 1, "org_b", "org-b")
	insertDestroyedOrg(t, store, 1, "org_gone", "org-gone")

	jwtPlain := []byte(`{"kty":"EC","d":"test-private-key"}`)
	jwtEnv, err := envelope.Seal(k1, jwtPlain, envelope.JWTSigningKeyContext("sk_1"))
	if err != nil {
		t.Fatal(err)
	}
	jwtRaw, _ := json.Marshal(jwtEnv)

	drainPlain := []byte(`{"accessKeyId":"AK","secretAccessKey":"SK"}`)
	drainEnv, err := envelope.Seal(k1, drainPlain, envelope.AuditExportDrainContext("org_gone", "aex_1"))
	if err != nil {
		t.Fatal(err)
	}
	drainRaw, _ := json.Marshal(drainEnv)

	if err := store.Write(ctx, func(tx *storage.Tx) error {
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO identities (id, kind, name, installation_admin) VALUES ('idn_1', 'human', 'Admin', 1)`); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO signing_keys (id, algorithm, public_jwk, private_key_wrapped) VALUES (?, 'ES256', '{}', ?)`,
			"sk_1", string(jwtRaw)); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx,
			`INSERT INTO audit_exports (id, organization_id, endpoint, region, bucket, prefix, path_style, credential_envelope, stream_id, stream_started_at, cursor_order, state, drain_deadline, created_by)
			 VALUES (?, ?, 'https://s3.example', 'us-east-1', 'bkt', '', 0, ?, 'st_1', 1, 0, 'draining', ?, 'idn_1')`,
			"aex_1", "org_gone", string(drainRaw), time.Now().Add(time.Hour).UnixMicro())
		return err
	}); err != nil {
		t.Fatal(err)
	}

	// Step 1: Begin (inserts pending v2 + Custody Attestation in one tx).
	k2 := envelope.GenerateKey()
	c2JSON := makeCanaryJSON(t, k2, instID)
	beg, err := BeginRecord(ctx, w, nil, 2, c2JSON, "copy", time.Now)
	if err != nil {
		t.Fatalf("BeginRecord: %v", err)
	}
	if beg.FromVersion != 1 || beg.ToVersion != 2 || beg.Attestation.KeyVersion == nil || *beg.Attestation.KeyVersion != 2 {
		t.Fatalf("unexpected BeginRecord result: %+v", beg)
	}

	// Duplicate begin must be refused (both in command check and DB partial unique index).
	k3 := envelope.GenerateKey()
	if _, err := BeginRecord(ctx, w, nil, 3, makeCanaryJSON(t, k3, instID), "copy", time.Now); err == nil {
		t.Fatal("second BeginRecord while pending succeeded")
	}

	// Load both keys via Load.
	ring := envelope.NewKeyRing(1, k1)
	ring.SetKey(2, k2)
	eng := &Engine{Writer: w, RootKeys: ring}

	// During idle+pending, HMAC write key is still k1.
	if string(ring.HMACWriteKey()) != string(k1) {
		t.Fatal("HMACWriteKey before rewrapping should be k1")
	}

	var phases []string
	eng.AfterStartRewrap = func() error {
		// From start of rewrapping, HMAC write key is k2 and verify keys are [k2, k1].
		if string(ring.HMACWriteKey()) != string(k2) {
			t.Fatal("HMACWriteKey during rewrapping should be k2")
		}
		if len(ring.HMACVerifyKeys()) != 2 {
			t.Fatalf("HMACVerifyKeys during rewrapping len = %d, want 2", len(ring.HMACVerifyKeys()))
		}
		return nil
	}

	res, err := eng.Run(ctx, func(p Progress) { phases = append(phases, p.Phase) })
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if res.FromVersion != 1 || res.ToVersion != 2 || res.OrganizationsRewrapped != 3 || res.SigningKeysRewrapped != 1 || res.DrainsRewrapped != 1 {
		t.Fatalf("unexpected RunResult: %+v", res)
	}

	// After switch: k1 stays loaded as retired for HMAC checks; HMACWriteKey is k2.
	if st := ring.Rotation(); st.State != "idle" || st.Active != 2 || st.Retired != 1 {
		t.Fatalf("post-switch ring rotation = %+v", st)
	}
	if string(ring.HMACWriteKey()) != string(k2) || len(ring.HMACVerifyKeys()) != 2 {
		t.Fatal("post-switch HMAC keys wrong")
	}

	// Verify custody status now sees v2 attested.
	cs, err := custody.StatusOf(ctx, store.Reader())
	if err != nil {
		t.Fatal(err)
	}
	if cs.RootKEKVersion != 2 || cs.Attestations["root-kek"] == nil || *cs.Attestations["root-kek"].KeyVersion != 2 {
		t.Fatalf("post-switch custody status = %+v", cs)
	}

	// Verify old data still opens under k2, and k1 opens NOTHING current!
	inst, err := query.New(store.Reader()).GetInstallation(ctx)
	if err != nil {
		t.Fatal(err)
	}
	var activeCanary envelope.Envelope
	_ = json.Unmarshal([]byte(inst.KekCanary), &activeCanary)
	if !envelope.VerifyCanary(k2, activeCanary, instID) {
		t.Fatal("k2 does not open active canary")
	}
	if envelope.VerifyCanary(k1, activeCanary, instID) {
		t.Fatal("retired k1 still opens active canary")
	}

	orgs, err := query.New(store.Reader()).ListOrganizationsForKEK(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, o := range orgs {
		if o.RootKekVersion != 2 {
			t.Fatalf("org %s root_kek_version = %d, want 2", o.ID, o.RootKekVersion)
		}
		if !o.WrappedOrgKek.Valid {
			continue
		}
		var env envelope.Envelope
		_ = json.Unmarshal([]byte(o.WrappedOrgKek.String), &env)
		if _, err := envelope.UnwrapOrgKEK(k1, env, o.ID); err == nil {
			t.Fatalf("retired k1 still opens org %s KEK", o.ID)
		}
		orgK, err := envelope.UnwrapOrgKEK(k2, env, o.ID)
		if err != nil {
			t.Fatalf("active k2 failed to open org %s KEK: %v", o.ID, err)
		}
		var ev envelope.EncryptedValue
		if o.ID == "org_a" {
			ev = ev1
		} else {
			ev = ev2
		}
		plain, err := envelope.DecryptValue(orgK, o.ID, "val_1", "ver_1", ev)
		if err != nil || string(plain) != "secret-payload-"+o.ID {
			t.Fatalf("old value for %s failed to decrypt after rotation: %q %v", o.ID, plain, err)
		}
	}

	// Signing key and draining audit export open under k2, NOT k1.
	var skRaw string
	if err := store.Reader().QueryRow("SELECT private_key_wrapped FROM signing_keys WHERE id = 'sk_1'").Scan(&skRaw); err != nil {
		t.Fatal(err)
	}
	var skEnv envelope.Envelope
	_ = json.Unmarshal([]byte(skRaw), &skEnv)
	if _, err := envelope.Open(k1, skEnv, envelope.JWTSigningKeyContext("sk_1")); err == nil {
		t.Fatal("retired k1 still opens signing key")
	}
	if p, err := envelope.Open(k2, skEnv, envelope.JWTSigningKeyContext("sk_1")); err != nil || string(p) != string(jwtPlain) {
		t.Fatalf("k2 signing key open = %q %v", p, err)
	}

	var drRaw string
	if err := store.Reader().QueryRow("SELECT credential_envelope FROM audit_exports WHERE id = 'aex_1'").Scan(&drRaw); err != nil {
		t.Fatal(err)
	}
	var drEnv envelope.Envelope
	_ = json.Unmarshal([]byte(drRaw), &drEnv)
	if _, err := envelope.Open(k1, drEnv, envelope.AuditExportDrainContext("org_gone", "aex_1")); err == nil {
		t.Fatal("retired k1 still opens draining audit export")
	}
	if p, err := envelope.Open(k2, drEnv, envelope.AuditExportDrainContext("org_gone", "aex_1")); err != nil || string(p) != string(drainPlain) {
		t.Fatalf("k2 drain open = %q %v", p, err)
	}

	// RecordRetiredIfNeeded is idempotent.
	rec1, err := RecordRetiredIfNeeded(ctx, w)
	if err != nil || len(rec1) != 1 || rec1[0] != 1 {
		t.Fatalf("RecordRetiredIfNeeded first = %v %v", rec1, err)
	}
	rec2, err := RecordRetiredIfNeeded(ctx, w)
	if err != nil || len(rec2) != 0 {
		t.Fatalf("RecordRetiredIfNeeded second = %v %v", rec2, err)
	}

	// Verify audit events exist and contain zero key material.
	hex1, hex2 := hex.EncodeToString(k1), hex.EncodeToString(k2)
	rows, err := store.Reader().Query("SELECT event_type, COALESCE(metadata, '') FROM audit_events")
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	seen := map[string]int{}
	for rows.Next() {
		var typ, meta string
		if err := rows.Scan(&typ, &meta); err != nil {
			t.Fatal(err)
		}
		seen[typ]++
		if strings.Contains(meta, hex1) || strings.Contains(meta, hex2) {
			t.Fatalf("audit event %s leaked key material", typ)
		}
	}
	for _, want := range []string{"installation.custody_attested", RotationStartedEvent, RotatedEvent, RetiredEvent} {
		if seen[want] != 1 {
			t.Fatalf("audit event %s count = %d, want 1", want, seen[want])
		}
	}

	// Abort after switch must refuse.
	if _, err := eng.Abort(ctx, nil); !errors.Is(err, ErrNoInFlightRotation) {
		t.Fatalf("Abort after switch = %v, want ErrNoInFlightRotation", err)
	}
}

func TestRotationVerifyFailureStaysInVerifyingAndCanAbort(t *testing.T) {
	ctx := context.Background()
	store, k1, instID := openTestStore(t)
	w := testWriter(t, store)

	insertOrgWithValue(t, store, k1, 1, "org_ok", "org-ok")
	insertOrgWithValue(t, store, k1, 1, "org_corrupt", "org-corrupt")

	k2 := envelope.GenerateKey()
	if _, err := BeginRecord(ctx, w, nil, 2, makeCanaryJSON(t, k2, instID), "copy", time.Now); err != nil {
		t.Fatal(err)
	}
	ring := envelope.NewKeyRing(1, k1)
	ring.SetKey(2, k2)
	eng := &Engine{
		Writer:   w,
		RootKeys: ring,
		AfterVerifyState: func() error {
			// Corrupt org_corrupt's wrapped KEK right as verifying starts.
			return store.Write(ctx, func(tx *storage.Tx) error {
				_, err := tx.ExecContext(ctx, `UPDATE organizations SET wrapped_org_kek = json_set(wrapped_org_kek, '$.ciphertext', 'AAAA') WHERE id = 'org_corrupt'`)
				return err
			})
		},
	}

	_, err := eng.Run(ctx, nil)
	var ve *VerifyError
	if !errors.As(err, &ve) {
		t.Fatalf("expected *VerifyError, got %v", err)
	}
	if len(ve.OrganizationIDs) != 1 || ve.OrganizationIDs[0] != "org_corrupt" {
		t.Fatalf("VerifyError IDs = %v, want [org_corrupt]", ve.OrganizationIDs)
	}
	if strings.Contains(err.Error(), hex.EncodeToString(k1)) || strings.Contains(err.Error(), hex.EncodeToString(k2)) {
		t.Fatal("VerifyError leaked key material")
	}

	// Installation must remain in verifying, active version still 1.
	inst, err := query.New(store.Reader()).GetInstallation(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if inst.KeyRotationState != "verifying" || inst.RootKekVersion != 1 {
		t.Fatalf("after verify failure: state=%q ver=%d", inst.KeyRotationState, inst.RootKekVersion)
	}
}

func TestRotationAbortStates(t *testing.T) {
	ctx := context.Background()

	t.Run("abort from pending", func(t *testing.T) {
		store, k1, instID := openTestStore(t)
		w := testWriter(t, store)
		k2 := envelope.GenerateKey()
		if _, err := BeginRecord(ctx, w, nil, 2, makeCanaryJSON(t, k2, instID), "copy", time.Now); err != nil {
			t.Fatal(err)
		}
		ring := envelope.NewKeyRing(1, k1)
		eng := &Engine{Writer: w, RootKeys: ring}
		res, err := eng.Abort(ctx, nil)
		if err != nil {
			t.Fatalf("Abort from pending: %v", err)
		}
		if res.Stage != "pending" || res.OrganizationsRewrappedBack != 0 || res.HadHMACWindow {
			t.Fatalf("unexpected AbortResult: %+v", res)
		}
		if _, err := query.New(store.Reader()).GetInFlightRootKEKVersion(ctx); !errors.Is(err, sql.ErrNoRows) {
			t.Fatalf("pending row still exists: %v", err)
		}
	})

	t.Run("abort mid-rewrap and resume aborting", func(t *testing.T) {
		store, k1, instID := openTestStore(t)
		w := testWriter(t, store)
		insertOrgWithValue(t, store, k1, 1, "org_1", "org-1")
		insertOrgWithValue(t, store, k1, 1, "org_2", "org-2")
		insertDestroyedOrg(t, store, 1, "org_3", "org-3")

		k2 := envelope.GenerateKey()
		if _, err := BeginRecord(ctx, w, nil, 2, makeCanaryJSON(t, k2, instID), "copy", time.Now); err != nil {
			t.Fatal(err)
		}
		ring := envelope.NewKeyRing(1, k1)
		ring.SetKey(2, k2)

		// Stop after rewrapping 2 orgs to simulate crash mid-rewrap.
		stopErr := errors.New("simulated crash")
		eng := &Engine{
			Writer:   w,
			RootKeys: ring,
			AfterOrgRewrap: func(_ string, done, _ int) error {
				if done == 2 {
					return stopErr
				}
				return nil
			},
		}
		if _, err := eng.Run(ctx, nil); !errors.Is(err, stopErr) {
			t.Fatalf("Run = %v, want simulated crash", err)
		}

		// Start abort, simulate crash after marking aborting and moving 1 org back.
		engAbort1 := &Engine{
			Writer:   w,
			RootKeys: ring,
			AfterAbortOrg: func(_ string, done, _ int) error {
				if done == 1 {
					return stopErr
				}
				return nil
			},
		}
		if _, err := engAbort1.Abort(ctx, nil); !errors.Is(err, stopErr) {
			t.Fatalf("Abort1 = %v, want simulated crash", err)
		}
		// While aborting, forward Run MUST refuse (ADR 1b restart table).
		engForward := &Engine{Writer: w, RootKeys: ring}
		if _, err := engForward.Run(ctx, nil); err == nil {
			t.Fatal("Run succeeded while aborting")
		}
		// Ring must be in aborting state (HMACWriteKey back to k1).
		if string(ring.HMACWriteKey()) != string(k1) {
			t.Fatal("HMACWriteKey while aborting should be k1")
		}

		// Resume abort to completion.
		engAbort2 := &Engine{Writer: w, RootKeys: ring}
		res, err := engAbort2.Abort(ctx, nil)
		if err != nil {
			t.Fatalf("Abort2 resume: %v", err)
		}
		if res.FromVersion != 1 || res.ToVersion != 2 || !res.HadHMACWindow {
			t.Fatalf("unexpected resumed AbortResult: %+v", res)
		}

		// Every org must be back on v1 and openable under k1.
		orgs, err := query.New(store.Reader()).ListOrganizationsForKEK(ctx)
		if err != nil {
			t.Fatal(err)
		}
		for _, o := range orgs {
			if o.RootKekVersion != 1 {
				t.Fatalf("org %s still on version %d after abort", o.ID, o.RootKekVersion)
			}
			if o.WrappedOrgKek.Valid {
				var env envelope.Envelope
				_ = json.Unmarshal([]byte(o.WrappedOrgKek.String), &env)
				if _, err := envelope.UnwrapOrgKEK(k1, env, o.ID); err != nil {
					t.Fatalf("org %s did not open under k1 after abort: %v", o.ID, err)
				}
			}
		}
		inst, err := query.New(store.Reader()).GetInstallation(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if inst.KeyRotationState != "idle" || inst.RootKekVersion != 1 {
			t.Fatalf("after abort: state=%q ver=%d", inst.KeyRotationState, inst.RootKekVersion)
		}
		// After abort finishes, a new BeginRecord for version 2 works cleanly.
		k2b := envelope.GenerateKey()
		if _, err := BeginRecord(ctx, w, nil, 2, makeCanaryJSON(t, k2b, instID), "copy", time.Now); err != nil {
			t.Fatalf("BeginRecord after abort: %v", err)
		}
	})
}

func TestReadStatusDetectsAllStates(t *testing.T) {
	ctx := context.Background()
	store, k1, instID := openTestStore(t)
	w := testWriter(t, store)
	dir := t.TempDir()
	p1 := filepath.Join(dir, "root-kek")
	p2 := filepath.Join(dir, "root-kek-next")

	writeKeyFile(t, p1, k1)
	st, err := ReadStatus(ctx, store.Reader(), p1, p2, false)
	if err != nil {
		t.Fatal(err)
	}
	if st.Open || st.Unfinished || st.ActiveVersion != 1 {
		t.Fatalf("clean status: %+v", st)
	}

	// Stray root-kek-next with no pending row.
	k2 := envelope.GenerateKey()
	writeKeyFile(t, p2, k2)
	st, err = ReadStatus(ctx, store.Reader(), p1, p2, false)
	if err != nil {
		t.Fatal(err)
	}
	if !st.StrayNext || !st.Open {
		t.Fatalf("stray status: %+v", st)
	}

	// Begin -> pending with matching root-kek-next.
	if _, err := BeginRecord(ctx, w, nil, 2, makeCanaryJSON(t, k2, instID), "copy", time.Now); err != nil {
		t.Fatal(err)
	}
	st, err = ReadStatus(ctx, store.Reader(), p1, p2, true)
	if err != nil {
		t.Fatal(err)
	}
	if st.InFlightVersion != 2 || st.InFlightState != "pending" || st.NextWrong || !st.Open {
		t.Fatalf("pending status: %+v", st)
	}
}

// TestRotationKeyRingUpdatesAtomicallyWithinStateTx verifies ADR-0066 1c's
// timing invariant (P3-5): a write job that runs immediately after a state
// transition commits on storage.DB's single writer already observes the
// updated KeyRing HMACWriteKey, with zero gap between DB state and KeyRing.
func TestRotationKeyRingUpdatesAtomicallyWithinStateTx(t *testing.T) {
	ctx := context.Background()
	store, k1, instID := openTestStore(t)
	w := testWriter(t, store)
	insertOrgWithValue(t, store, k1, 1, "org_sync", "org-sync")

	k2 := envelope.GenerateKey()
	if _, err := BeginRecord(ctx, w, nil, 2, makeCanaryJSON(t, k2, instID), "copy", time.Now); err != nil {
		t.Fatal(err)
	}
	ring := envelope.NewKeyRing(1, k1)
	ring.SetKey(2, k2)

	// Observe the exact HMACWriteKey visible to the very next writer job after
	// idle -> rewrapping, and again after pending -> aborting.
	stopErr := errors.New("stop after transition")
	eng := &Engine{
		Writer:   w,
		RootKeys: ring,
		AfterStartRewrap: func() error {
			return w.Job(ctx, nil, func(ctx context.Context, tx *storage.Tx) error {
				inst, err := query.New(tx).GetInstallation(ctx)
				if err != nil {
					return err
				}
				if inst.KeyRotationState != "rewrapping" {
					t.Fatalf("expected DB state rewrapping, got %q", inst.KeyRotationState)
				}
				if string(ring.HMACWriteKey()) != string(k2) {
					t.Fatal("next writer tx after idle->rewrapping saw wrong HMACWriteKey")
				}
				return stopErr
			})
		},
		AfterAbortStart: func() error {
			return w.Job(ctx, nil, func(ctx context.Context, tx *storage.Tx) error {
				inf, err := query.New(tx).GetInFlightRootKEKVersion(ctx)
				if err != nil {
					return err
				}
				if inf.State != "aborting" {
					t.Fatalf("expected DB in-flight state aborting, got %q", inf.State)
				}
				if string(ring.HMACWriteKey()) != string(k1) {
					t.Fatal("next writer tx after pending->aborting saw wrong HMACWriteKey")
				}
				return stopErr
			})
		},
	}
	if _, err := eng.Run(ctx, nil); !errors.Is(err, stopErr) {
		t.Fatalf("Run = %v, want stopErr", err)
	}
	if _, err := eng.Abort(ctx, nil); !errors.Is(err, stopErr) {
		t.Fatalf("Abort = %v, want stopErr", err)
	}
}
